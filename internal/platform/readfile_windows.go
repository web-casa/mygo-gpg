//go:build windows

package platform

import (
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/windows"
)

// OpenRegularFileNoSymlink opens path atomically with FILE_FLAG_OPEN_REPARSE_POINT and rejects
// reparse points/symlinks, directories, and non-disk handles on the live handle.
// Missing paths preserve os.ErrNotExist for callers using errors.Is.
func OpenRegularFileNoSymlink(path string) (*os.File, os.FileInfo, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, nil, fmt.Errorf("encode file path %q: %w", path, err)
	}
	h, err := windows.CreateFile(
		p,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil, nil, fmt.Errorf("open %q: %w", path, os.ErrNotExist)
		}
		return nil, nil, fmt.Errorf("open %q: %w", path, err)
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return nil, nil, fmt.Errorf("stat file handle %q: %w", path, err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)
		return nil, nil, fmt.Errorf("refusing symlink/reparse point file %q", path)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = windows.CloseHandle(h)
		return nil, nil, fmt.Errorf("refusing non-regular file %q", path)
	}
	if ft, err := windows.GetFileType(h); err != nil || ft != windows.FILE_TYPE_DISK {
		_ = windows.CloseHandle(h)
		return nil, nil, fmt.Errorf("refusing non-regular file %q", path)
	}
	f := os.NewFile(uintptr(h), path)
	if f == nil {
		_ = windows.CloseHandle(h)
		return nil, nil, fmt.Errorf("wrap Windows file handle for %q", path)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("stat file %q: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("refusing non-regular file %q", path)
	}
	return f, fi, nil
}

// ReadRegularFileNoSymlink opens path atomically with FILE_FLAG_OPEN_REPARSE_POINT, rejects
// reparse points/symlinks, directories, and non-disk handles on the live handle, and reads at
// most maxBytes bytes. Missing paths preserve os.ErrNotExist for callers using errors.Is.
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
