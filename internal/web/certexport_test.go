package web

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// putCert writes a certmagic-layout pair for host under DATA_DIR/caddy.
func putCert(t *testing.T, dataDir, host string) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(k)
	d := filepath.Join(dataDir, "caddy", "certificates", "acme-v02.api.letsencrypt.org-directory", host)
	if err := os.MkdirAll(d, 0o700); err != nil {
		t.Fatal(err)
	}
	for ext, b := range map[string][]byte{".crt": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), ".key": pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})} {
		if err := os.WriteFile(filepath.Join(d, host+ext), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// cert_export through MCP: stored, kept by an update that does not mention it, exported once the certificate
// exists, removed again when the site opts out.
func TestMCPCertExportLifecycle(t *testing.T) {
	s, _ := runtimeServer(t)
	s.deps.Cfg.MCPToken = mcpToken
	s.deps.Cfg.DataDir = t.TempDir()
	s.deps.Cfg.CertExportDir = filepath.Join(t.TempDir(), "certs")
	if err := os.Mkdir(s.deps.Cfg.CertExportDir, 0o750); err != nil {
		t.Fatal(err)
	}
	sess := mcpSession(t, s, mcpToken)

	var made changed
	if err := call(t, sess, "create_site", map[string]any{"kind": "proxy", "hostnames": []string{"mail.example.com"}, "scheme": "http", "upstream_host": "127.0.0.1", "upstream_port": 8080, "cert_export": true}, &made); err != nil {
		t.Fatalf("create_site: %v", err)
	}
	if v := getSite(t, sess, made.ID); !v.CertExport || v.CertState != "pending" {
		t.Fatalf("after create: %+v", v)
	}
	if err := call(t, sess, "update_site", map[string]any{"id": made.ID, "notes": "x"}, nil); err != nil {
		t.Fatal(err)
	}
	if !getSite(t, sess, made.ID).CertExport {
		t.Fatal("an update that does not mention cert_export reset it")
	}

	putCert(t, s.deps.Cfg.DataDir, "mail.example.com")
	s.syncCertExport(context.Background())
	v := getSite(t, sess, made.ID)
	if v.CertState != "exported" || v.CertNotAfter == "" {
		t.Fatalf("after sync: %+v", v)
	}
	for _, ext := range []string{".crt", ".key"} {
		if _, err := os.Stat(filepath.Join(s.deps.Cfg.CertExportDir, "mail.example.com"+ext)); err != nil {
			t.Fatal(err)
		}
	}
	rows, _ := s.deps.Store.ListAudit(context.Background(), 20)
	found := false
	for _, a := range rows {
		found = found || (a.Action == "cert.exported" && strings.HasPrefix(a.Target, "mail.example.com"))
	}
	if !found {
		t.Fatalf("no cert.exported audit row: %+v", rows)
	}

	if err := call(t, sess, "update_site", map[string]any{"id": made.ID, "cert_export": false}, nil); err != nil {
		t.Fatal(err)
	}
	s.syncCertExport(context.Background())
	if _, err := os.Stat(filepath.Join(s.deps.Cfg.CertExportDir, "mail.example.com.key")); !os.IsNotExist(err) {
		t.Fatal("the key stayed after the site opted out")
	}
	if v := getSite(t, sess, made.ID); v.CertExport || v.CertState != "off" {
		t.Fatalf("after opt-out: %+v", v)
	}
}

// The editor shows the checkbox only when an export directory is configured, and renders to the end.
func TestSiteFormCertExportCheckbox(t *testing.T) {
	s, _ := runtimeServer(t)
	if body := s.do(req{path: "/sites/new"}).Body.String(); strings.Contains(body, `name="cert_export"`) {
		t.Fatal("checkbox shown with the export off")
	}
	s.deps.Cfg.CertExportDir = "/var/lib/servanago-certs"
	body := s.do(req{path: "/sites/new"}).Body.String()
	for _, want := range []string{`name="cert_export"`, `name="cert_export_form"`, "/var/lib/servanago-certs", ">Add site</button>", "</form>", "</html>"} {
		if !strings.Contains(body, want) {
			t.Errorf("editor lacks %q", want)
		}
	}
}
