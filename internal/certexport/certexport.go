// Package certexport copies the certificates Caddy holds for opted-in hostnames into a shared directory, so another
// service (group "certs") can load them. It only reads Caddy's certmagic file storage and only writes
// <host>.crt and <host>.key (plus a manifest) under the export directory.
package certexport

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// ManifestName is the only record of what this package wrote: removal deletes names listed in it, never others.
const ManifestName = ".servanago-export.json"

// Entry is one exported hostname.
type Entry struct {
	NotAfter time.Time `json:"not_after"`
	SHA256   string    `json:"sha256"` // of the .crt file
}

// Manifest lists the exported hostnames; the files are <host>.crt and <host>.key.
type Manifest struct {
	Hosts map[string]Entry `json:"hosts"`
}

// Result is what one Sync did.
type Result struct {
	Hosts   map[string]Entry // exported now (written or already current)
	Pending []string         // wanted but no usable certificate yet
}

var hostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// CheckDir refuses an export directory that is a symlink, not a directory, not ours or readable by "other".
func CheckDir(dir string) error {
	fi, err := os.Lstat(dir)
	switch {
	case err != nil:
		return fmt.Errorf("export directory: %w", err)
	case !fi.IsDir():
		return fmt.Errorf("export directory %s is not a directory (symlinks are refused)", dir)
	case fi.Mode().Perm()&0o007 != 0:
		return fmt.Errorf("export directory %s is accessible to everyone (mode %o): refusing to export keys", dir, fi.Mode().Perm())
	}
	if !ownedByUs(fi) {
		return fmt.Errorf("export directory %s is not owned by the servanago user", dir)
	}
	return nil
}

// Sync exports the certificates of hosts (wildcard names are skipped) from the certmagic storage under storage into
// dir, removes what an earlier sync wrote for hosts no longer wanted, and rewrites the manifest.
func Sync(storage, dir string, hosts []string, now time.Time) (Result, error) {
	res := Result{Hosts: map[string]Entry{}}
	if err := CheckDir(dir); err != nil {
		return res, err
	}
	old := readManifest(dir)
	want := map[string]bool{}
	var errs []error
	for _, h := range hosts {
		h = strings.ToLower(h)
		if !hostRe.MatchString(h) || want[h] {
			continue
		}
		want[h] = true
		crt, key, notAfter, ok := find(storage, h, now)
		if !ok {
			res.Pending = append(res.Pending, h)
			continue
		}
		sum := sha256.Sum256(crt)
		if err := writeIfChanged(dir, h+".key", key); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := writeIfChanged(dir, h+".crt", crt); err != nil {
			errs = append(errs, err)
			continue
		}
		res.Hosts[h] = Entry{NotAfter: notAfter, SHA256: hex.EncodeToString(sum[:])}
	}
	sort.Strings(res.Pending)
	for h := range old.Hosts { // only names the manifest lists are ever removed
		if !want[h] {
			errs = append(errs, removeQuiet(filepath.Join(dir, h+".crt")), removeQuiet(filepath.Join(dir, h+".key")))
		} else if _, ok := res.Hosts[h]; !ok { // wanted but now unusable (expired): keep the old files, keep them listed
			res.Hosts[h] = old.Hosts[h]
		}
	}
	b, _ := json.Marshal(Manifest{Hosts: res.Hosts})
	errs = append(errs, writeIfChanged(dir, ManifestName, b))
	return res, errors.Join(errs...)
}

// find picks, among the host's own certificate and its covering wildcard, the valid pair that lasts longest.
func find(storage, host string, now time.Time) (crtPEM, keyPEM []byte, notAfter time.Time, ok bool) {
	pats := []string{filepath.Join(storage, "certificates", "*", host, host+".crt")}
	if _, parent, found := strings.Cut(host, "."); found {
		pats = append(pats, filepath.Join(storage, "certificates", "*", "wildcard_."+parent, "wildcard_."+parent+".crt"))
	}
	for _, p := range pats {
		files, _ := filepath.Glob(p)
		for _, f := range files {
			c, err := os.ReadFile(f)
			if err != nil {
				continue
			}
			k, err := os.ReadFile(strings.TrimSuffix(f, ".crt") + ".key")
			if err != nil {
				continue
			}
			pair, err := tls.X509KeyPair(c, k) // the key must match the certificate
			if err != nil || len(pair.Certificate) == 0 {
				continue
			}
			leaf, err := x509.ParseCertificate(pair.Certificate[0])
			if err != nil || now.After(leaf.NotAfter) || now.Before(leaf.NotBefore) || leaf.VerifyHostname(host) != nil {
				continue
			}
			if !ok || leaf.NotAfter.After(notAfter) {
				crtPEM, keyPEM, notAfter, ok = c, k, leaf.NotAfter, true
			}
		}
	}
	return
}

// writeIfChanged replaces dir/name atomically (temp file, fsync, rename) unless the content is already there.
func writeIfChanged(dir, name string, data []byte) error {
	dst := filepath.Join(dir, name)
	if fi, err := os.Lstat(dst); err == nil {
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file: refusing to replace it", dst)
		}
		if cur, err := os.ReadFile(dst); err == nil && bytes.Equal(cur, data) {
			return nil
		}
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*") // O_EXCL
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o640); err != nil {
		tmp.Close()
		return err
	}
	if err := chgrpLikeDir(tmp, dir); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dst)
}

func removeQuiet(p string) error {
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func readManifest(dir string) Manifest {
	var m Manifest
	if b, err := os.ReadFile(filepath.Join(dir, ManifestName)); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	// A hand-edited manifest must not widen what removal may delete.
	for h := range m.Hosts {
		if !hostRe.MatchString(h) {
			delete(m.Hosts, h)
		}
	}
	return m
}

// Remove deletes everything the manifest lists (export turned off); other files stay.
func Remove(dir string) error {
	if err := CheckDir(dir); err != nil {
		return err
	}
	var errs []error
	for h := range readManifest(dir).Hosts {
		errs = append(errs, removeQuiet(filepath.Join(dir, h+".crt")), removeQuiet(filepath.Join(dir, h+".key")))
	}
	errs = append(errs, removeQuiet(filepath.Join(dir, ManifestName)))
	return errors.Join(errs...)
}
