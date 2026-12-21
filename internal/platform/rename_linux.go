//go:build linux

package platform

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// RenameNoReplace atomically renames src to dst only if dst does not exist.
// It never falls back to a check-then-rename race.
func RenameNoReplace(src, dst string) error {
	err := unix.Renameat2(unix.AT_FDCWD, src, unix.AT_FDCWD, dst, unix.RENAME_NOREPLACE)
	if err == nil {
		return nil
	}
	if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP) {
		return fmt.Errorf("%w: %v", ErrAtomicNoReplaceUnsupported, err)
	}
	return err
}

// ReplaceFileAtomic atomically replaces dst with src via POSIX rename(2).
func ReplaceFileAtomic(src, dst string) error {
	return os.Rename(src, dst)
}
