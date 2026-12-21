//go:build darwin

package platform

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// RenameNoReplace atomically renames src to dst on macOS only if dst does not exist.
func RenameNoReplace(src, dst string) error {
	err := unix.RenamexNp(src, dst, unix.RENAME_EXCL)
	if err == nil {
		return nil
	}
	if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EINVAL) {
		return fmt.Errorf("%w: %v", ErrAtomicNoReplaceUnsupported, err)
	}
	return err
}

// ReplaceFileAtomic atomically replaces dst with src via POSIX rename(2).
func ReplaceFileAtomic(src, dst string) error {
	return os.Rename(src, dst)
}
