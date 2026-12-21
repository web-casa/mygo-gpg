//go:build windows

package platform

import (
	"golang.org/x/sys/windows"
)

// RenameNoReplace atomically renames src to dst on the same volume only if dst does not exist.
// Neither MOVEFILE_REPLACE_EXISTING nor MOVEFILE_COPY_ALLOWED is set.
func RenameNoReplace(src, dst string) error {
	srcPtr, err := windows.UTF16PtrFromString(src)
	if err != nil {
		return err
	}
	dstPtr, err := windows.UTF16PtrFromString(dst)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(srcPtr, dstPtr, 0)
}
