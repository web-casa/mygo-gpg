//go:build windows

package platform

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	winSIDEveryone           = "S-1-1-0"
	winSIDAuthenticatedUsers = "S-1-5-11"
	winSIDBuiltinUsers       = "S-1-5-32-545"
)

func isBroadWindowsSID(sid string) bool {
	switch sid {
	case winSIDEveryone, winSIDAuthenticatedUsers, winSIDBuiltinUsers:
		return true
	default:
		return false
	}
}

func grantsWindowsReadAccess(mask windows.ACCESS_MASK) bool {
	const readFlags = windows.ACCESS_MASK(
		windows.FILE_READ_DATA |
			windows.FILE_GENERIC_READ |
			windows.GENERIC_READ |
			windows.GENERIC_ALL,
	)
	return mask&readFlags != 0
}

func verifyRestrictedSecretFileDACL(h windows.Handle, path string) error {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("inspect DACL for secret file %q: %w", path, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("read DACL for secret file %q: %w", path, err)
	}
	if dacl == nil {
		return fmt.Errorf("secret file %q has a null DACL (unrestricted access)", path)
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("read ACE %d for secret file %q: %w", i, path, err)
		}
		if ace == nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		if !grantsWindowsReadAccess(ace.Mask) {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		sidStr := sid.String()
		if isBroadWindowsSID(sidStr) {
			return fmt.Errorf("secret file %q grants read access to broad SID %s", path, sidStr)
		}
	}
	return nil
}

// OpenRestrictedSecretFile opens path directly via CreateFile with FILE_FLAG_OPEN_REPARSE_POINT
// (eliminating Lstat->Open TOCTOU), rejects symlinks/reparse points and directories, and checks
// the live handle's DACL to reject files readable by broad SIDs.
func OpenRestrictedSecretFile(path string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, fmt.Errorf("encode secret file path %q: %w", path, err)
	}
	h, err := windows.CreateFile(
		p,
		windows.GENERIC_READ|windows.READ_CONTROL,
		windows.FILE_SHARE_READ,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return nil, fmt.Errorf("open secret file %q: %w", path, err)
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("stat secret file handle %q: %w", path, err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("refusing symlink/reparse point secret file %q", path)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("secret file %q must be a regular file", path)
	}
	if err := verifyRestrictedSecretFileDACL(h, path); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	f := os.NewFile(uintptr(h), path)
	if f == nil {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("wrap Windows file handle for %q", path)
	}
	return f, nil
}
