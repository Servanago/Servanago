package certexport

import (
	"fmt"
	"os"
	"syscall"
)

func ownedByUs(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid()
}

// chgrpLikeDir gives the file the directory's group (the "certs" group); a no-op when it already has it.
func chgrpLikeDir(f *os.File, dir string) error {
	di, err := os.Stat(dir)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	d, ok1 := di.Sys().(*syscall.Stat_t)
	s, ok2 := fi.Sys().(*syscall.Stat_t)
	if !ok1 || !ok2 || d.Gid == s.Gid {
		return nil
	}
	if err := f.Chown(-1, int(d.Gid)); err != nil {
		return fmt.Errorf("set group on exported file: %w", err)
	}
	return nil
}
