//go:build windows

package platform

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// LockFile acquires an exclusive cooperative Windows LockFileEx lock on lockPath.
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
	ol := new(windows.Overlapped)
	if err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, ol); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("acquire lock %s: %w", lockPath, err)
	}
	unlocked := false
	return func() error {
		if unlocked {
			return nil
		}
		unlocked = true
		uErr := windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, ol)
		cErr := f.Close()
		if uErr != nil {
			return uErr
		}
		return cErr
	}, nil
}

// SyncDir attempts FlushFileBuffers on the directory handle; returns ErrDirSyncUnsupported when
// the host privilege level or filesystem refuses unprivileged directory flush (never fakes success).
func SyncDir(dir string) error {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(
		p,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_INVALID_FUNCTION) {
			return ErrDirSyncUnsupported
		}
		return err
	}
	flushErr := windows.FlushFileBuffers(h)
	closeErr := windows.CloseHandle(h)
	if flushErr != nil {
		if errors.Is(flushErr, windows.ERROR_ACCESS_DENIED) || errors.Is(flushErr, windows.ERROR_INVALID_FUNCTION) {
			return ErrDirSyncUnsupported
		}
		return flushErr
	}
	return closeErr
}
