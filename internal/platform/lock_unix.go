//go:build unix

package platform

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// LockFile acquires an exclusive cooperative flock on lockPath.
// The lock file is fixed in place and never unlinked by callers.
func LockFile(lockPath string) (func() error, error) {
	dir := filepath.Dir(lockPath)
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		if mkErr := os.MkdirAll(dir, 0o700); mkErr != nil {
			return nil, mkErr
		}
	} else if err != nil {
		return nil, err
	}

	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file %s: %w", lockPath, err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("acquire lock %s: %w", lockPath, err)
	}
	unlocked := false
	return func() error {
		if unlocked {
			return nil
		}
		unlocked = true
		uErr := unix.Flock(int(f.Fd()), unix.LOCK_UN)
		cErr := f.Close()
		if uErr != nil {
			return uErr
		}
		return cErr
	}, nil
}

// SyncDir fsyncs a directory descriptor to persist rename/unlink metadata.
func SyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	sErr := d.Sync()
	cErr := d.Close()
	if sErr != nil {
		if errors.Is(sErr, unix.EINVAL) || errors.Is(sErr, unix.ENOTSUP) || errors.Is(sErr, unix.EOPNOTSUPP) {
			return fmt.Errorf("%w: %v", ErrDirSyncUnsupported, sErr)
		}
		return sErr
	}
	return cErr
}
