package web

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/servanago/servanago/internal/certexport"
	"github.com/servanago/servanago/internal/store"
)

// certexport.go: copies the certificates of sites that opted in (cert_export) to SERVANAGO_CERT_EXPORT_DIR. Runs at
// start, every 15 minutes (renewals happen weeks before expiry) and after every applied change (CertExportKick).

// certState is the last sync: what the site form and get_site show. Err is shown as a banner.
type certState struct {
	Res certexport.Result
	Err string
}

// CertExportKick asks the sync loop to run soon; it never blocks.
func (s *Server) CertExportKick() {
	select {
	case s.certKick <- struct{}{}:
	default:
	}
}

// RunCertExport runs until ctx ends. With the feature off (no directory) it returns at once.
func (s *Server) RunCertExport(ctx context.Context) {
	if s.deps.Cfg.CertExportDir == "" {
		return
	}
	t := time.NewTicker(15 * time.Minute)
	defer t.Stop()
	for {
		s.syncCertExport(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.certKick:
		}
	}
}

func (s *Server) certExportState() certState {
	v, _ := s.certState.Load().(certState)
	return v
}

func (s *Server) syncCertExport(ctx context.Context) {
	dir := s.deps.Cfg.CertExportDir
	sites, err := s.deps.Store.ListSites(ctx)
	if err != nil {
		slog.Error("cert export: list sites", "error", err)
		return
	}
	var hosts []string
	for _, x := range sites {
		if x.Enabled && x.CertExport {
			hosts = append(hosts, x.Hostnames...)
		}
	}
	prev := s.certExportState()
	if len(hosts) == 0 { // nothing opted in: remove what an earlier sync wrote, ignore a missing directory
		if err := certexport.Remove(dir); err != nil && !errors.Is(err, fs.ErrNotExist) {
			slog.Warn("cert export: remove", "error", err)
		}
		s.certState.Store(certState{})
		return
	}
	res, err := certexport.Sync(filepath.Join(s.deps.Cfg.DataDir, "caddy"), dir, hosts, time.Now())
	st := certState{Res: res}
	if err != nil {
		st.Err = err.Error()
		slog.Error("cert export", "error", err)
	}
	for h, e := range res.Hosts {
		if p, ok := prev.Res.Hosts[h]; !ok || p.SHA256 != e.SHA256 { // hostname and expiry only, never material
			_ = s.deps.Store.AddAudit(context.WithoutCancel(ctx), store.AuditEntry{At: time.Now().UTC().Format(time.RFC3339),
				Actor: "system", Action: "cert.exported", Target: h + " until " + e.NotAfter.UTC().Format("2006-01-02")})
		}
	}
	s.certState.Store(st)
}

// certSiteState reports one site's export: state off | pending | exported, and the earliest notAfter of its
// exported hostnames. The first return is the sentence the site form shows.
func (s *Server) certSiteState(x store.Site) (text, state string, first time.Time) {
	st := s.certExportState()
	if !x.CertExport || s.deps.Cfg.CertExportDir == "" {
		return "", "off", first
	}

	n := 0
	for _, h := range x.Hostnames {
		if e, ok := st.Res.Hosts[strings.ToLower(h)]; ok {
			n++
			if first.IsZero() || e.NotAfter.Before(first) {
				first = e.NotAfter
			}
		}
	}
	if n == 0 {
		return "Not exported yet: the files appear after Caddy has obtained the certificate.", "pending", first
	}
	return "Exported " + strconv.Itoa(n) + " of " + strconv.Itoa(len(x.Hostnames)) + " hostnames; the earliest expires " + first.UTC().Format("2006-01-02") + ".", "exported", first
}

// certMCPState is certSiteState for get_site: the state word and the earliest expiry (RFC 3339).
func (s *Server) certMCPState(x store.Site) (state, notAfter string) {
	_, state, first := s.certSiteState(x)
	if !first.IsZero() {
		notAfter = first.UTC().Format(time.RFC3339)
	}
	return state, notAfter
}
