// Command servanago runs the admin UI and an embedded Caddy configured from SQLite.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/caddyserver/caddy/v2"
	_ "github.com/caddyserver/caddy/v2/modules/standard"

	_ "github.com/caddy-dns/cloudflare"
	"github.com/cloudflare/cloudflare-go/v7/option"

	"github.com/servanago/servanago/internal/apply"
	"github.com/servanago/servanago/internal/buildinfo"
	"github.com/servanago/servanago/internal/caddycfg"
	"github.com/servanago/servanago/internal/caddygate"
	"github.com/servanago/servanago/internal/caddygeoip"
	"github.com/servanago/servanago/internal/caddylog"
	"github.com/servanago/servanago/internal/caddywaf"
	"github.com/servanago/servanago/internal/cfdns"
	"github.com/servanago/servanago/internal/config"
	"github.com/servanago/servanago/internal/dnssync"
	"github.com/servanago/servanago/internal/geoip"
	"github.com/servanago/servanago/internal/probe"
	"github.com/servanago/servanago/internal/store"
	"github.com/servanago/servanago/internal/web"
)

func main() {
	cmd := run
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "helper":
			cmd = runHelper
		case "php-job":
			cmd = func() error { return runPHPJob(os.Args[2:]) }
		case "update":
			cmd = func() error { return runUpdate(os.Args[2:], os.Stdin, os.Stdout) }
		case "update-job":
			cmd = func() error { return runUpdateJob(os.Args[2:]) }
		case "backup-job":
			cmd = func() error { return runBackupJob(os.Args[2:]) }
		case "backup":
			cmd = func() error { return runBackup(os.Args[2:], os.Stdin, os.Stdout) }
		case "serve-static":
			cmd = func() error { return runServeStatic(os.Args[2:]) }
		case "import":
			cmd = func() error { return runImport(os.Args[2:], os.Stdout) }
		case "user":
			cmd = func() error { return runUser(os.Args[2:], terminalPassword, os.Stdout) }
		case "mcp":
			cmd = runMCP
		case "2fa-reset":
			cmd = func() error { return runReset(os.Args[2:], os.Stdout) }
		case "manifest":
			cmd = func() error { return runManifest(os.Args[2:], os.Stdout) }
		case "version":
			cmd = func() error { _, err := fmt.Println(buildinfo.Version); return err }
		}
	}
	if err := cmd(); err != nil {
		slog.Error("servanago failed", "error", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}
	st, err := store.Open(filepath.Join(cfg.DataDir, "servanago.db"))
	if err != nil {
		return err
	}
	defer st.Close()

	uiUpstream, err := loopbackDial(cfg.UIListen)
	if err != nil {
		return err
	}
	issuer := caddycfg.ACME
	if cfg.Issuer == "internal" { // ACME_ISSUER=internal: self-signed, used by e2e and offline setups
		issuer = caddycfg.Internal
	}
	// The gate module reads SQLite directly in the Caddy request path; without an installed
	// service every gated site fails closed with 503, never open.
	// Mail comes from the site's own row (provider, sender, sealed credential), unsealed only at send time.
	caddygate.Install(caddygate.New(st, func(siteID int64) (caddygate.Mailer, string, bool) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		site, err := st.GetSite(ctx, siteID)
		if err != nil {
			slog.Error("gate mail site", "site", siteID, "error", err)
			return nil, "", false
		}
		m, from, err := caddygate.SiteMailer(cfg.SecretKey, site)
		if err != nil {
			slog.Error("gate mail setup", "site", siteID, "error", err)
			return nil, "", false
		}
		return m, from, true
	}, cfg.SecretKey, cfg.HTTPSPort))
	// WAF events drain from the engine callbacks into the events table; a busy store drops
	// the event rather than stalling a request.
	caddywaf.StartEventWriter(func(ev caddywaf.WafEvent) {
		if ev.SiteID == 0 {
			return
		}
		if err := st.AddWafEvent(context.Background(), store.WafEvent{
			SiteID: ev.SiteID, TS: ev.TS, RuleID: ev.RuleID, Message: ev.Message, Phase: ev.Phase,
			Verdict: ev.Verdict, Tags: strings.Join(ev.Tags, " "), Host: ev.Host, Path: ev.Path,
			Client: ev.Client, Method: ev.Method,
		}); err != nil {
			slog.Warn("waf event write failed", "error", err)
		}
	})
	rt := wireGuard(cfg, st) // the guard registry is installed before Caddy loads a config that names its modules
	if rt.Traffic != nil {
		defer rt.Traffic.Close()
	}
	svc := apply.New(st, caddycfg.Options{
		UIHost: cfg.Host, UIUpstream: uiUpstream, Email: cfg.ACMEEmail, Staging: cfg.Staging,
		HTTPPort: cfg.HTTPPort, HTTPSPort: cfg.HTTPSPort, StoragePath: filepath.Join(cfg.DataDir, "caddy"),
		PropagationDelay: cfg.PropagationDelay, PropagationTimeout: cfg.PropagationTimeout, Resolvers: cfg.Resolvers,
		Issuer: issuer, HTTP01: !cfg.DNSEnabled(),
	})
	// The country-rule module shares the panel's GeoLite2 reader; the path comes from the settings
	// row (geoipupdate's business) and stays empty until the admin sets it on Settings.
	settings, err := st.GetSettings(context.Background())
	if err != nil {
		return err
	}
	gdb := geoip.New()
	gdb.Use(settings.GeoDB)
	caddygeoip.Install(&caddygeoip.Service{Lookup: gdb.Lookup})
	if err := svc.Start(context.Background()); err != nil {
		return err
	}
	defer func() { _ = caddy.Stop() }()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	rt.start(ctx)
	mon := probe.NewMonitor(st, net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.HTTPSPort)))
	mon.LogError = caddylog.Sink.LastError
	mon.OnBackend = func(slug, addr string, up bool) {
		word := map[bool]string{true: "is back up", false: "is down"}[up]
		rt.Svc.AlertKeyed("backend", slug, addr+word, "Backend "+addr+" "+word)
	}
	go mon.Run(ctx, 30*time.Second)
	// Cloudflare is optional: with no token there is no zone lookup and no DNS sync, and certificates use the default ACME challenges.
	var cf *cfdns.Client
	var dns *dnssync.Syncer
	if cfg.DNSEnabled() {
		var cfOpts []option.RequestOption
		if cfg.CFBaseURL != "" {
			cfOpts = append(cfOpts, option.WithBaseURL(cfg.CFBaseURL))
		}
		cf = cfdns.New(cfg.CloudflareToken, cfOpts...)
		dns = dnssync.New(cf, st)
		dns.Host = dnssync.HostSpec{Name: cfg.Host, IP: cfg.HostIP, IP6: cfg.HostIP6, Zone: cfg.HostZone}
		go func() { // never blocks startup; failures show on the dashboard card
			ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			if err := dns.ReconcileHost(ctx, false); err != nil {
				slog.Error("ui host dns", "error", err)
			}
		}()
	} else {
		slog.Info("CLOUDFLARE_API_TOKEN is not set: no DNS management, certificates use HTTP-01/TLS-ALPN (ports 80 and 443 must be reachable from the internet)")
	}
	if cfg.MCPToken != "" && !cfg.MCPPublic {
		slog.Info("MCP is local only: https://" + cfg.Host + "/mcp answers 404; set SERVANAGO_MCP_PUBLIC=true to allow remote clients (the stdio relay `servanago mcp` works without it)")
	}
	ui := web.New(web.Deps{Cfg: cfg, Store: st, Apply: svc, CF: cf, DNS: dns, Probe: mon, Logs: caddylog.Sink,
		Guard: rt.Svc, Traffic: rt.Traffic, Alerts: rt.Sender})
	ui.ShareGeo(gdb, settings) // the panel guard reuses the same reader and starts with the row's rule
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		ui.VerifyToken(ctx)
	}()
	svc.OnApplied = ui.CertExportKick
	go ui.RunExceptionSweep(ctx) // expired security exceptions are removed and audited
	go ui.RunCertExport(ctx)     // opted-in sites' certificates are copied to SERVANAGO_CERT_EXPORT_DIR
	go ui.RunPHPChecks(ctx)
	go ui.RunUpdateChecks(ctx)
	go ui.ResumeUpdate(ctx)     // an upgrade job's outcome becomes an audit row
	go ui.RunScans(ctx)         // close interrupted run rows first, then the daily sweep
	go ui.ReconcilePHP(ctx)     // SQLite is the desired state: write each user's default PHP files again
	go ui.ReconcileRuntime(ctx) // site units and users follow the stored sites
	go ui.RunBackupIngest(ctx)  // the backup job's result files become run history, audit rows and the banner
	go ui.ResumeBuild(ctx)      // a PHP build outlives the web process, so follow it (and install it) again
	srv := newUIServer(cfg.UIListen, ui.Handler())
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	slog.Info("servanago started", "ui_listen", cfg.UIListen, "host", cfg.Host)

	select {
	case err := <-errc:
		return fmt.Errorf("ui server: %w", err)
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdown); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("ui shutdown: %w", err)
	}
	return nil
}

// newUIServer bounds every phase of a connection: UI_LISTEN can be exposed for recovery, where a
// slow client must not hold a connection open forever. WriteTimeout leaves room for a probe round.
func newUIServer(addr string, h http.Handler) *http.Server {
	return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second}
}

// loopbackDial turns a listen address (maybe 0.0.0.0:8080) into the dial address Caddy proxies to.
func loopbackDial(listen string) (string, error) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "", fmt.Errorf("UI_LISTEN %q: %w", listen, err)
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port), nil
}
