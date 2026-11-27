package config

import (
	"errors"
	"path/filepath"
	"strings"
)

// validateExportDir checks the certificate export directory setting: empty means the feature is off. The path must be
// absolute and clean, must not be or sit under the data directory (its mode keeps other service users out), and must
// not be "/" or one of the trees static roots may not use either.
func validateExportDir(dir, dataDir string) error {
	if dir == "" {
		return nil
	}
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
		return errors.New("must be a clean absolute path other than /")
	}
	for _, d := range append([]string{dataDir}, deniedRoots...) {
		if d == "" {
			continue
		}
		if dir == d || strings.HasPrefix(dir, strings.TrimSuffix(d, "/")+"/") {
			return errors.New("must not be or sit under " + d)
		}
	}
	return nil
}
