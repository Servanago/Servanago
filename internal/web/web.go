// Package web is the server-rendered admin UI (html/template + htmx).
package web

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"embed"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/servanago/servanago/internal/alerts"
	"github.com/servanago/servanago/internal/caddylog"
	"github.com/servanago/servanago/internal/cfdns"
	"github.com/servanago/servanago/internal/config"
	"github.com/servanago/servanago/internal/dnssync"
	"github.com/servanago/servanago/internal/geoip"
	"github.com/servanago/servanago/internal/guard"
	"github.com/servanago/servanago/internal/probe"
	"github.com/servanago/servanago/internal/runtimes"
	"github.com/servanago/servanago/internal/store"
	"github.com/servanago/servanago/internal/trafficdb"
)

//go:embed templates static
var assets embed.FS

// Applier is the apply service: every config change goes through Mutate.
type Applier interface {
	Mutate(ctx context.Context, fn func(tx *store.Store) error) error
	StartupError() error
}

type Deps struct {
	Cfg   config.Config
	Store *store.Store
	Apply Applier
	CF    *cfdns.Client
	DNS   *dnssync.Syncer
	Probe *probe.Monitor
	Logs  *caddylog.Ring
	// Guard is the protection registry (bans, queue, live counters); Traffic the request log (nil = degraded); Alerts the sender used for test messages.
	Guard   *guard.Service
	Traffic *trafficdb.DB
	Alerts  *alerts.Sender
	// HelperSocket and Exec are test seams for node/php sites: the helper's socket (empty = helper.SocketPath)
	// and the runtime detector (nil = the real host).
	HelperSocket string
	Exec         runtimes.RunExec
	// HTTPGet fetches the php.net release feed (nil = a plain https client). A test seam.
	HTTPGet func(ctx context.Context, url string) ([]byte, error)
	// Version and UpdateKeys are test seams for the update check (empty = the build's version, the compiled-in keys).
	Version    string
	UpdateKeys []ed25519.PublicKey
	UpdateDir  string // the upgrade job's state directory (empty = helper.UpdateJobDir). A test seam.
}

type Server struct {
	deps       Deps
	pages      map[string]*template.Template
	auth       *authn
	startupErr func() error
	cfErr      atomic.Value // string; set by VerifyToken
	geo        *geoip.DB    // country-rules data source; nil-safe via geoOn() when unused
	geoRule    atomic.Value // geoRule (geoguard.go); set at start and by the settings save

	backupWarn atomic.Value // string; stale or failed backups for the banner (backups.go)
	certState  atomic.Value // certState; the last certificate export (certexport.go)
	certKick   chan struct{}
	downloads  sync.Map // one-use archive download links: token -> downloadGrant

	flashMu sync.Mutex
	flashes []string // one-time notices shown on the next page render

	docker dockerCache // the helper's container list (docker.go)

	// PHP (php.go): timings and network seams, overridden by tests.
	phpSettle time.Duration // wait after starting a switched site before judging it
	phpPoll   time.Duration // how often a running build is polled
	phpWatch  atomic.Bool   // one build watcher at a time
	healthGet func(ctx context.Context, host, path string) (int, error)
	sendMail  func(from, to, subject, body string) error

	// Host stats (hoststats.go): the sampler the strip and its poll render.
	hostSamples func(ctx context.Context) hostStats

	// Mail bridge (mail.go): the Postmark base URL test hook and verify-watch pacing.
	pmBase      string // empty = the real Postmark API (mail.go postmarkAdmin)
	applyInline bool   // test seam: run the detached DNS/verify pass in the request goroutine
	mailPoll    time.Duration
	mailTries   int // verification checks the detached watch makes
}

func (s *Server) flash(msg string) {
	s.flashMu.Lock()
	defer s.flashMu.Unlock()
	s.flashes = append(s.flashes, msg)
}

func (s *Server) takeFlashes() []string {
	s.flashMu.Lock()
	defer s.flashMu.Unlock()
	f := s.flashes
	s.flashes = nil
	return f
}

func New(d Deps) *Server {
	s := &Server{deps: d, pages: map[string]*template.Template{}, auth: newAuthn(), phpSettle: 3 * time.Second, phpPoll: 5 * time.Second, geo: geoip.New(), mailTries: 15, certKick: make(chan struct{}, 1)}
	s.healthGet, s.sendMail = s.localHealthGet, s.smtpMail
	s.hostSamples = s.realHostStats
	for _, p := range []string{"dashboard", "login", "login_totp", "security", "users", "audit", "settings", "domains", "dns", "dnszone", "mail", "scan", "scanrun", "siteedit", "siteview", "snippets", "logs", "help", "php", "reference", "backups", "updates", "wafrules", "traffic", "bans", "alerts"} {
		s.pages[p] = template.Must(template.New(p).Funcs(helpFuncs).ParseFS(assets, "templates/layout.html", "templates/deletedlg.html", "templates/"+p+".html"))
	}
	if d.Apply != nil {
		s.startupErr = d.Apply.StartupError
	}
	s.initUsers()
	s.warnUnreadableSeed()
	return s
}

// initUsers wires the session lookup and decides whether the UI is open. With no users and ADMIN_PASSWORD set,
// the first admin is created from it; once any user exists the variable is ignored. No users and no password
// keeps the UI open, as before.
func (s *Server) initUsers() {
	if s.deps.Store == nil {
		return
	}
	ctx := context.Background()
	s.auth.lookup = func(id int64) (store.User, bool) {
		u, err := s.deps.Store.GetUser(ctx, id)
		return u, err == nil
	}
	n, err := s.deps.Store.CountUsers(ctx)
	if err != nil {
		slog.Error("count users", "error", err)
		return
	}
	pw := strings.TrimSpace(s.deps.Cfg.AdminPassword) // like every stored password: no edge whitespace
	switch {
	case n == 0 && pw != "":
		name := normalizeUsername(s.deps.Cfg.AdminUser)
		if name == "" {
			name = "admin"
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcryptCost)
		if err == nil {
			_, err = s.deps.Store.CreateUser(ctx, name, string(hash))
		}
		if err != nil {
			slog.Error("create the first admin from ADMIN_PASSWORD", "error", err)
			return
		}
		slog.Info("created the first admin from ADMIN_PASSWORD", "user", name)
		n = 1
	case n > 0 && pw != "":
		slog.Info("ADMIN_PASSWORD is ignored: administrators already exist (manage them under Users)")
	}
	s.auth.on.Store(n > 0)
	if n == 0 {
		slog.Warn("no administrator exists and ADMIN_PASSWORD is not set: the web UI is open to anyone who can reach it")
		if s.deps.Cfg.TurnstileSecret != "" || s.deps.Cfg.SecretKey != "" {
			slog.Warn("2FA, passkeys and Turnstile are inactive while the UI is open")
		}
	}
}

// dnsOn reports whether Cloudflare is configured. Without it there is no zone lookup, no A-record sync and no DNS column.
func (s *Server) dnsOn() bool { return s.deps.CF != nil && s.deps.DNS != nil }

// VerifyToken checks the Cloudflare token once and records a failure for the UI banner.
func (s *Server) VerifyToken(ctx context.Context) {
	if !s.dnsOn() {
		return
	}
	if err := s.deps.CF.VerifyToken(ctx); err != nil {
		slog.Error("cloudflare token check failed", "error", err)
		s.cfErr.Store(err.Error())
		return
	}
	s.cfErr.Store("")
}

func (s *Server) Handler() http.Handler {
	static, _ := fs.Sub(assets, "static")
	mux := http.NewServeMux()
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.loginSubmit)
	mux.HandleFunc("POST /logout", s.logout)
	mux.HandleFunc("GET /login/totp", s.loginTOTPPage)
	mux.HandleFunc("POST /login/totp", s.loginTOTPSubmit)
	mux.HandleFunc("POST /login/passkey/begin", s.passkeyLoginBegin)
	mux.HandleFunc("POST /login/passkey/finish", s.passkeyLoginFinish)
	mux.Handle("GET /security", s.security(s.securityPage, true))
	mux.Handle("POST /security/totp/begin", s.security(s.totpBegin, true))
	mux.Handle("POST /security/totp/confirm", s.security(s.totpConfirm, true))
	mux.Handle("POST /security/totp/disable", s.security(s.totpDisable, false))
	mux.Handle("POST /security/backup-codes", s.security(s.backupRegenerate, false))
	mux.Handle("POST /security/passkeys/begin", s.security(s.passkeyRegisterBegin, true))
	mux.Handle("POST /security/passkeys/finish", s.security(s.passkeyRegisterFinish, true))
	mux.Handle("DELETE /security/passkeys/{id}", s.security(s.passkeyDelete, false))
	mux.Handle("POST /security/gate/revoke", s.security(s.revokeGateIdentity, false))
	mux.Handle("GET /audit", s.protected(s.auditPage))
	mux.Handle("GET /users", s.security(s.usersPage, false))
	mux.Handle("POST /users", s.security(s.addUser, false))
	mux.Handle("POST /users/{id}/password", s.security(s.setPassword, false))
	mux.Handle("POST /users/{id}/reset-2fa", s.security(s.resetSecondFactor, false))
	mux.Handle("POST /users/{id}/delete", s.security(s.removeUser, false))
	mux.Handle("GET /{$}", s.protected(s.dashboard))
	mux.Handle("GET /hoststats", s.protected(s.hostStatsPanel))
	mux.Handle("GET /help", s.protected(s.helpPage))
	mux.Handle("GET /settings", s.protected(settingsIndex))
	mux.Handle("GET /settings/{tab}", s.protected(s.settingsPage))
	mux.Handle("POST /settings/smtp", s.protected(s.saveSMTP))
	mux.Handle("POST /settings/scan", s.protected(s.saveScan))
	mux.Handle("POST /settings/geo", s.protected(s.saveGeo))
	mux.Handle("POST /settings/mail", s.protected(s.saveMail))
	mux.Handle("GET /mail", s.protected(s.mailPage))
	mux.Handle("POST /mail/provision", s.protected(s.mailProvision))
	mux.Handle("POST /mail/domains/{name}/verify", s.protected(s.mailDomainVerify))
	mux.Handle("POST /mail/domains/{name}/lmtp", s.protected(s.saveDomainLMTP))
	mux.Handle("POST /mail/domains/{name}/delete", s.protected(s.mailDomainRemove))
	mux.Handle("GET /scan", s.protected(s.scanPage))
	mux.Handle("GET /scan/runs/{id}", s.protected(s.scanRunPage))
	mux.Handle("POST /scan/sites/{id}", s.protected(s.startScanSite))
	mux.Handle("POST /sites/{id}/scan", s.protected(s.startScanSite))
	mux.Handle("POST /scan/hits/{hid}/{do}", s.protected(s.scanHitAction))
	mux.Handle("GET /backups", s.protected(s.backupsPage))
	mux.Handle("POST /backups/settings", s.protected(s.saveBackupSettings))
	mux.Handle("POST /backups/run", s.protected(s.runBackup))
	mux.Handle("POST /backups/sites/{id}", s.protected(s.saveSiteBackup))
	mux.Handle("POST /backups/sites/{id}/profiles", s.protected(s.addBackupProfile))
	mux.Handle("POST /backups/sites/{id}/profiles/delete", s.protected(s.deleteBackupProfile))
	mux.Handle("POST /backups/sites/{id}/volumes", s.protected(s.addBackupVolume))
	mux.Handle("POST /backups/sites/{id}/volumes/delete", s.protected(s.deleteBackupVolume))
	mux.Handle("POST /backups/download", s.protected(s.startDownload))
	mux.Handle("GET /backups/file/{token}", s.protected(s.downloadFile))
	mux.Handle("POST /backups/restore", s.protected(s.restoreBackup))
	mux.Handle("GET /status", s.protected(s.status))
	mux.Handle("GET /php", s.protected(s.phpPage))
	mux.Handle("GET /php/job", s.protected(s.phpJobPanel))
	mux.Handle("POST /php/builds", s.protected(s.phpBuild))
	mux.Handle("POST /php/builds/install", s.protected(s.phpInstall))
	mux.Handle("POST /php/builds/{label}/delete", s.protected(s.phpPrune))
	mux.Handle("POST /php/switch", s.protected(s.phpSwitch))
	mux.Handle("POST /php/defaults", s.protected(s.phpDefault))
	mux.Handle("POST /php/check", s.protected(s.phpCheckNow))
	mux.Handle("POST /php/composer", s.protected(s.phpComposer))
	mux.Handle("GET /updates", s.protected(s.updatesPage))
	mux.Handle("POST /updates/check", s.protected(s.updatesCheckNow))
	mux.Handle("POST /updates/upgrade", s.protected(s.upgradeNow))
	mux.Handle("GET /traffic", s.protected(s.trafficPage))
	mux.Handle("GET /traffic/snapshot", s.protected(s.trafficSnapshot))
	mux.Handle("GET /traffic/rows", s.protected(s.trafficRows))
	mux.Handle("GET /traffic/export", s.protected(s.trafficExport))
	mux.Handle("GET /bans", s.protected(s.bansPage))
	mux.Handle("POST /bans", s.protected(s.createBan))
	mux.Handle("POST /bans/delete", s.protected(s.deleteBan))
	mux.Handle("GET /alerts", s.protected(s.alertsPage))
	mux.Handle("POST /alerts", s.protected(s.createAlertDest))
	mux.Handle("POST /alerts/{id}/toggle", s.protected(s.toggleAlertDest))
	mux.Handle("POST /alerts/{id}/test", s.protected(s.testAlertDest))
	mux.Handle("POST /alerts/{id}/delete", s.protected(s.deleteAlertDest))
	mux.Handle("POST /sites/check", s.protected(s.checkConnection))
	mux.Handle("POST /settings/guard", s.protected(s.saveGuardSettings))
	mux.Handle("GET /logs", s.protected(s.logsPage))
	mux.Handle("GET /logs/rows", s.protected(s.logRows))
	mux.Handle("GET /domains", s.protected(s.domainsPage))
	mux.Handle("POST /domains", s.protected(s.addDomain))
	mux.Handle("PUT /domains/{id}", s.protected(s.updateDomain))
	mux.Handle("DELETE /domains/{id}", s.protected(s.deleteDomain))
	mux.Handle("GET /reference", s.protected(s.referencePage))
	mux.Handle("GET /snippets", s.protected(s.snippetsPage))
	mux.Handle("POST /snippets", s.protected(s.addSnippet))
	mux.Handle("PUT /snippets/{id}", s.protected(s.updateSnippet))
	mux.Handle("DELETE /snippets/{id}", s.protected(s.deleteSnippet))
	mux.Handle("GET /dns", s.protected(s.dnsZonesPage))
	mux.Handle("GET /dns/zones/{zid}", s.protected(s.dnsZonePage))
	mux.Handle("GET /dns/zones/{zid}/form", s.protected(s.dnsRecordForm))
	mux.Handle("POST /dns/zones/{zid}/records", s.protected(s.dnsRecordCreate))
	mux.Handle("PUT /dns/zones/{zid}/records/{rid}", s.protected(s.dnsRecordUpdate))
	mux.Handle("DELETE /dns/zones/{zid}/records/{rid}", s.protected(s.dnsRecordDelete))
	mux.Handle("GET /sites/new", s.protected(s.newSitePage))
	mux.Handle("POST /sites", s.protected(s.createSite))
	mux.Handle("GET /sites/{id}", s.protected(s.editSitePage))
	mux.Handle("GET /sites/{id}/{tab}", s.protected(s.siteTabPage))
	mux.Handle("GET /sites/{id}/waf/rules", s.protected(s.wafrulesPage))
	mux.Handle("PUT /sites/{id}", s.protected(s.updateSite))
	mux.Handle("DELETE /sites/{id}", s.protected(s.deleteSite))
	mux.Handle("POST /host/dns/resync", s.protected(s.hostDNS(false)))
	mux.Handle("POST /host/dns/takeover", s.protected(s.hostDNS(true)))
	mux.Handle("POST /sites/{id}/toggle", s.protected(s.toggleSite))
	mux.Handle("POST /sites/{id}/gate", s.protected(s.saveSiteGate))
	mux.Handle("POST /sites/{id}/access", s.protected(s.saveSiteAccess))
	mux.Handle("POST /sites/{id}/mail", s.protected(s.saveSiteMail))
	mux.Handle("POST /sites/{id}/snippets", s.protected(s.saveSiteSnippets))
	mux.Handle("POST /sites/{id}/routes", s.protected(s.saveSiteRoutes))
	mux.Handle("POST /sites/{id}/geo", s.protected(s.saveSiteGeo))
	mux.Handle("POST /sites/{id}/waf", s.protected(s.saveSiteWaf))
	mux.Handle("POST /sites/{id}/protection", s.protected(s.saveSiteProtection))
	mux.Handle("POST /sites/{id}/underattack", s.protected(s.setUnderAttack))
	mux.Handle("POST /sites/{id}/queue/release", s.protected(s.releaseQueue))
	mux.Handle("POST /sites/{id}/waf/excl", s.protected(s.saveWafExclusion))
	mux.Handle("POST /sites/{id}/waf/excl/delete", s.protected(s.undoWafExclusion))
	mux.Handle("POST /sites/{id}/dns-ip", s.protected(s.saveSiteDNSIP))
	mux.Handle("POST /sites/{id}/runtime/{do}", s.protected(s.siteRuntimeAction))
	mux.Handle("POST /sites/{id}/gate/grants", s.protected(s.addGateGrant))
	mux.Handle("POST /sites/{id}/gate/grants/delete", s.protected(s.removeGateGrant))
	mux.Handle("POST /sites/{id}/gate/test", s.protected(s.testGateMail))
	mux.Handle("POST /sites/{id}/dns/resync", s.protected(s.resyncDNS))
	mux.Handle("POST /sites/{id}/dns/takeover", s.protected(s.takeOverDNS))
	// /mcp authenticates with its own bearer token and carries no cookie, so the cookie-era CSRF check does not apply.
	top := http.NewServeMux()
	// The Postmark webhooks authenticate per domain with basic auth: no cookie, no CSRF.
	top.Handle("POST /_mailbridge/hook/{name}", s.geoGuard(http.HandlerFunc(s.mailHook)))
	top.Handle("POST /_mailbridge/events/{name}", s.geoGuard(http.HandlerFunc(s.mailEvents)))
	top.Handle("/mcp", s.geoGuard(s.mcpHandler()))
	top.Handle("/", s.geoGuard(s.csrf(mux)))
	return top
}

type page struct {
	Title      string
	Open       bool // no ADMIN_PASSWORD: UI is unauthenticated
	StartupErr string
	CFErr      string
	Flash      []string
	LoggedIn   bool
	Bare       bool   // sign-in pages: brand only, no app navigation
	Nav        string // nav entry to mark current (see navFor)
	ShowDNS    bool   // Cloudflare is configured: the DNS and Mail bridge entries appear
	ShowScan   bool   // a clamd socket is set: the Scan entry appears
	InMenu     bool   // the current page lives under the Menu button, not in the top bar
	BackupWarn string
	CertWarn   string // the certificate export failed (certexport.go)
	Data       any
}

// topNav is the set of nav entries shown in the top bar; every other page is reached through the Menu button.
var topNav = map[string]bool{"dashboard": true, "traffic": true, "scan": true, "bans": true, "alerts": true}

// navFor maps a page template to the nav entry that owns it: a site's editor, tabs and rules browser sit
// under Sites, a scan report under Scan, a DNS zone under DNS; every other page is its own entry.
func navFor(name string) string {
	switch name {
	case "siteedit", "siteview", "wafrules":
		return "dashboard"
	case "scanrun":
		return "scan"
	case "dnszone":
		return "dns"
	}
	return name
}

func (s *Server) render(w http.ResponseWriter, name string, status int, p page) {
	p.Open = !s.auth.enabled()
	p.LoggedIn = s.auth.enabled()
	p.Bare = name == "login" || name == "login_totp"
	p.Nav = navFor(name)
	p.InMenu = !p.Bare && !topNav[p.Nav]
	if !p.Bare {
		p.ShowDNS = s.dnsOn()
		if s.deps.Store != nil {
			if st, err := s.deps.Store.GetSettings(context.Background()); err == nil {
				p.ShowScan = st.ScanSocket != ""
			}
		}
	}
	p.Flash = s.takeFlashes()
	if !p.Bare {
		p.BackupWarn = s.backupWarnText()
		p.CertWarn = s.certExportState().Err
	}
	if s.startupErr != nil {
		if err := s.startupErr(); err != nil {
			p.StartupErr = err.Error()
		}
	}
	if v, ok := s.cfErr.Load().(string); ok {
		p.CFErr = v
	}
	var buf bytes.Buffer // a template error must not leave the browser with half a page and a 200
	if err := s.pages[name].ExecuteTemplate(&buf, "layout", p); err != nil {
		slog.Error("render page", "page", name, "error", err)
		http.Error(w, "This page failed to render. The error is in the ServanaGo log.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = buf.WriteTo(w)
}

// status renders just the routes table; the dashboard polls it every 10s.
func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	routes, err := s.siteRows(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.pages["dashboard"].ExecuteTemplate(w, "sites", routes); err != nil {
		slog.Error("render status", "error", err)
	}
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	domains, err := s.domainRows(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	routes, err := s.siteRows(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	host := s.hostCard(r.Context())
	items := s.checklist(r.Context(), routes, host)
	stats := s.hostSamples(r.Context())
	s.render(w, "dashboard", http.StatusOK, page{Title: "Dashboard", Data: struct {
		Domains   []domainRow
		Sites     []siteRow
		Host      *hostCard
		Checklist []checkItem
		SetupDone bool
		DNSOn     bool
		Runtimes  runtimes.Report
		HostStats hostStats
	}{domains, routes, host, items, setupDone(items), s.dnsOn(), s.detect(r.Context()), stats}})
}
