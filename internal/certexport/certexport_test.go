package certexport

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

var now = time.Now()

// put writes a certmagic-layout pair for dirName under storage; names are the certificate's SANs.
func put(t *testing.T, storage, dirName string, names []string, notAfter time.Time) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: now.Add(-48 * time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(k)
	d := filepath.Join(storage, "certificates", "acme-v02.api.letsencrypt.org-directory", dirName)
	if err := os.MkdirAll(d, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(ext, typ string, b []byte) {
		if err := os.WriteFile(filepath.Join(d, dirName+ext), pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b}), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(".crt", "CERTIFICATE", der)
	write(".key", "EC PRIVATE KEY", kb)
}

func dirs(t *testing.T) (storage, out string) {
	t.Helper()
	root := t.TempDir()
	storage, out = filepath.Join(root, "caddy"), filepath.Join(root, "out")
	if err := os.Mkdir(out, 0o750); err != nil {
		t.Fatal(err)
	}
	return
}

func TestExportsAValidPairLoadably(t *testing.T) {
	st, out := dirs(t)
	put(t, st, "mail.example.com", []string{"mail.example.com"}, now.Add(30*24*time.Hour))
	res, err := Sync(st, out, []string{"mail.example.com"}, now)
	if err != nil || len(res.Hosts) != 1 || len(res.Pending) != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	if _, err := tls.LoadX509KeyPair(filepath.Join(out, "mail.example.com.crt"), filepath.Join(out, "mail.example.com.key")); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(out, "mail.example.com.key")); fi.Mode().Perm() != 0o640 {
		t.Fatalf("key mode %o", fi.Mode().Perm())
	}
}

func TestWildcardFallbackAndLatestNotAfterWins(t *testing.T) {
	st, out := dirs(t)
	put(t, st, "wildcard_.example.com", []string{"*.example.com"}, now.Add(60*24*time.Hour))
	res, _ := Sync(st, out, []string{"imap.example.com"}, now)
	if len(res.Hosts) != 1 {
		t.Fatalf("wildcard not used: %+v", res)
	}
	put(t, st, "imap.example.com", []string{"imap.example.com"}, now.Add(90*24*time.Hour)) // own cert lasts longer
	res, _ = Sync(st, out, []string{"imap.example.com"}, now)
	if got := res.Hosts["imap.example.com"].NotAfter; got.Before(now.Add(80 * 24 * time.Hour)) {
		t.Fatalf("kept the wildcard (%v) over the longer own certificate", got)
	}
}

func TestExpiredAndMismatchedPairsAreSkipped(t *testing.T) {
	st, out := dirs(t)
	put(t, st, "old.example.com", []string{"old.example.com"}, now.Add(-time.Hour))
	put(t, st, "bad.example.com", []string{"bad.example.com"}, now.Add(time.Hour))
	other := t.TempDir()
	put(t, other, "bad.example.com", []string{"bad.example.com"}, now.Add(time.Hour)) // a different key
	b, _ := os.ReadFile(filepath.Join(other, "certificates", "acme-v02.api.letsencrypt.org-directory", "bad.example.com", "bad.example.com.key"))
	if err := os.WriteFile(filepath.Join(st, "certificates", "acme-v02.api.letsencrypt.org-directory", "bad.example.com", "bad.example.com.key"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	put(t, st, "other.example.com", []string{"unrelated.example.net"}, now.Add(time.Hour)) // SAN does not cover the name
	res, err := Sync(st, out, []string{"old.example.com", "bad.example.com", "other.example.com", "none.example.com"}, now)
	if err != nil || len(res.Hosts) != 0 || len(res.Pending) != 4 {
		t.Fatalf("%+v %v", res, err)
	}
	if m, _ := filepath.Glob(filepath.Join(out, "*.key")); len(m) != 0 {
		t.Fatalf("exported %v", m)
	}
}

func TestIdenticalContentIsNotRewritten(t *testing.T) {
	st, out := dirs(t)
	put(t, st, "mail.example.com", []string{"mail.example.com"}, now.Add(time.Hour))
	if _, err := Sync(st, out, []string{"mail.example.com"}, now); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(out, "mail.example.com.crt")
	old := now.Add(-24 * time.Hour)
	if err := os.Chtimes(p, old, old); err != nil {
		t.Fatal(err)
	}
	if _, err := Sync(st, out, []string{"mail.example.com"}, now); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(p); fi.ModTime().After(old.Add(time.Minute)) {
		t.Fatal("identical certificate was rewritten")
	}
}

func TestRemovalTouchesOnlyManifestNames(t *testing.T) {
	st, out := dirs(t)
	put(t, st, "a.example.com", []string{"a.example.com"}, now.Add(time.Hour))
	if _, err := Sync(st, out, []string{"a.example.com"}, now); err != nil {
		t.Fatal(err)
	}
	stray := filepath.Join(out, "keep.example.com.key") // a file this package never wrote
	if err := os.WriteFile(stray, []byte("x"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := Sync(st, out, nil, now); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(out, "a.example.com.crt")); !os.IsNotExist(err) {
		t.Fatal("the dropped host's certificate stayed")
	}
	if _, err := os.Stat(stray); err != nil {
		t.Fatal("an unlisted file was removed")
	}
}

func TestManifestCannotWidenRemoval(t *testing.T) {
	st, out := dirs(t)
	if err := os.WriteFile(filepath.Join(out, ManifestName), []byte(`{"hosts":{"../victim":{}}}`), 0o640); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(filepath.Dir(out), "victim.crt")
	if err := os.WriteFile(victim, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Sync(st, out, nil, now); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatal("a crafted manifest name deleted a file outside the directory")
	}
}

func TestSymlinkTargetAndBadDirectoryAreRefused(t *testing.T) {
	st, out := dirs(t)
	put(t, st, "a.example.com", []string{"a.example.com"}, now.Add(time.Hour))
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("s"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(out, "a.example.com.key")); err != nil {
		t.Fatal(err)
	}
	if _, err := Sync(st, out, []string{"a.example.com"}, now); err == nil {
		t.Fatal("wrote through a symlink")
	}
	if b, _ := os.ReadFile(secret); string(b) != "s" {
		t.Fatal("the symlink target was overwritten")
	}

	open := filepath.Join(t.TempDir(), "open")
	if err := os.Mkdir(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Sync(st, open, []string{"a.example.com"}, now); err == nil {
		t.Fatal("exported into a world-readable directory")
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(out, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Sync(st, link, []string{"a.example.com"}, now); err == nil {
		t.Fatal("exported through a symlinked directory")
	}
}

func TestOnlyPlainHostnamesAreExported(t *testing.T) {
	st, out := dirs(t)
	res, err := Sync(st, out, []string{"*.example.com", "../x.example.com", "a/b.example.com", "localhost"}, now)
	if err != nil || len(res.Hosts)+len(res.Pending) != 0 {
		t.Fatalf("%+v %v", res, err)
	}
}
