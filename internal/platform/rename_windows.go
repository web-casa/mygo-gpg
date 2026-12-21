//go:build windows

package platform

import (
	"golang.org/x/sys/windows"
)

// RenameNoReplace atomically renames src to dst on the same volume only if dst does not exist,
// requesting MOVEFILE_WRITE_THROUGH for durability.
func RenameNoReplace(src, dst string) error {
	srcPtr, err := windows.UTF16PtrFromString(src)
	if err != nil {
		return err
	}
	dstPtr, err := windows.UTF16PtrFromString(dst)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(srcPtr, dstPtr, windows.MOVEFILE_WRITE_THROUGH)
}
