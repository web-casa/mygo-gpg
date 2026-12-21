//go:build windows

package platform

import (
	"fmt"
	"os"
)

// OpenRestrictedSecretFile opens path on Windows after rejecting symlinks/reparse points and
// non-regular files. Callers should store CI secrets in a user-private ACL directory.
func OpenRestrictedSecretFile(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing symlink secret file %q", path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("secret file %q must be a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("secret file %q must be a regular file", path)
	}
	return f, nil
}
