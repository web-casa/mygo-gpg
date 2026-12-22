//go:build unix

package platform

import (
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// OpenRegularFileNoSymlink opens path atomically with O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC and verifies
// via fstat on the live descriptor that it is a regular file (never a symlink, directory, FIFO, or device).
// Missing paths preserve os.ErrNotExist for callers using errors.Is.
func OpenRegularFileNoSymlink(path string) (*os.File, os.FileInfo, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, nil, fmt.Errorf("refusing symlink file %q: %w", path, err)
		}
		return nil, nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	if f == nil {
		_ = unix.Close(fd)
		return nil, nil, fmt.Errorf("wrap file descriptor for %q", path)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("refusing non-regular file %q", path)
	}
	return f, info, nil
}

// ReadRegularFileNoSymlink opens path atomically with O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC, verifies
// via fstat on the live descriptor that it is a regular file, and reads at most maxBytes bytes.
// Missing paths preserve os.ErrNotExist for callers using errors.Is.
func ReadRegularFileNoSymlink(path string, maxBytes int64) ([]byte, error) {
	if maxBytes < 0 {
		return nil, fmt.Errorf("invalid read limit %d", maxBytes)
	}
	f, _, err := OpenRegularFileNoSymlink(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("size limit exceeded (max %d bytes) for %q", maxBytes, path)
	}
	return data, nil
}
