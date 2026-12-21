//go:build unix

package platform

import (
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// OpenRestrictedSecretFile opens path atomically with O_NOFOLLOW|O_NONBLOCK and verifies via fstat
// that the opened descriptor is a regular file owned by the current effective user with no
// group/other permission bits (0600 or 0400). Eliminates Lstat->Open TOCTOU races.
func OpenRestrictedSecretFile(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open secret file %q: %w", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	if f == nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("wrap file descriptor for %q", path)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("secret file %q must be a regular file", path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		_ = f.Close()
		return nil, fmt.Errorf("secret file %q has overly permissive mode %04o (require 0600 or 0400)", path, info.Mode().Perm())
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if int(st.Uid) != os.Geteuid() {
			_ = f.Close()
			return nil, fmt.Errorf("secret file %q is owned by uid %d, expected current uid %d", path, st.Uid, os.Geteuid())
		}
	}
	return f, nil
}
