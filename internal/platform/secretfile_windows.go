//go:build windows

package platform

import (
	"errors"
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	winSIDLocalSystem            = "S-1-5-18"
	winSIDBuiltinAdministrators  = "S-1-5-32-544"
	winACETypeAccessDeniedObject = 6
)

type winTokenOwner struct {
	Owner *windows.SID
}

func isAllowedWindowsFileOwner(fileOwnerSID, tokenUserSID, tokenOwnerSID string) bool {
	if fileOwnerSID == "" {
		return false
	}
	return (tokenUserSID != "" && fileOwnerSID == tokenUserSID) ||
		(tokenOwnerSID != "" && fileOwnerSID == tokenOwnerSID)
}

func isAllowedWindowsSecretSID(sid, tokenUserSID string) bool {
	if sid == "" {
		return false
	}
	if tokenUserSID != "" && sid == tokenUserSID {
		return true
	}
	return sid == winSIDLocalSystem || sid == winSIDBuiltinAdministrators
}

func grantsWindowsSensitiveAccess(mask windows.ACCESS_MASK) bool {
	// Enumerate individual sensitive rights instead of composite FILE_GENERIC_READ/WRITE
	// masks (which include SYNCHRONIZE=0x100000). Composite masks still match via their
	// constituent data/attribute/standard-right bits.
	const sensitiveFlags = windows.ACCESS_MASK(
		windows.FILE_READ_DATA |
			windows.FILE_READ_EA |
			windows.GENERIC_READ |
			windows.GENERIC_ALL |
			windows.FILE_WRITE_DATA |
			windows.FILE_APPEND_DATA |
			windows.FILE_WRITE_EA |
			windows.FILE_WRITE_ATTRIBUTES |
			windows.GENERIC_WRITE |
			windows.DELETE |
			windows.WRITE_DAC |
			windows.WRITE_OWNER |
			windows.STANDARD_RIGHTS_WRITE,
	)
	return mask&sensitiveFlags != 0
}

func classifyWindowsACEType(aceType uint8) (allow, skip bool) {
	switch aceType {
	case windows.ACCESS_DENIED_ACE_TYPE, winACETypeAccessDeniedObject:
		return false, true
	case windows.ACCESS_ALLOWED_ACE_TYPE:
		return true, false
	default:
		return false, false
	}
}

func getTokenOwnerSID(token windows.Token) (string, error) {
	var needed uint32
	err := windows.GetTokenInformation(token, windows.TokenOwner, nil, 0, &needed)
	if err != nil && !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
		return "", err
	}
	if needed < uint32(unsafe.Sizeof(winTokenOwner{})) {
		return "", errors.New("TokenOwner buffer size too small")
	}
	buf := make([]byte, needed)
	if err := windows.GetTokenInformation(token, windows.TokenOwner, &buf[0], needed, &needed); err != nil {
		return "", err
	}
	owner := (*winTokenOwner)(unsafe.Pointer(&buf[0]))
	if owner.Owner == nil || !owner.Owner.IsValid() {
		return "", errors.New("TokenOwner returned invalid SID")
	}
	return owner.Owner.String(), nil
}

func verifyRestrictedSecretFileDACL(h windows.Handle, path string) error {
	sd, err := windows.GetSecurityInfo(
		h,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return fmt.Errorf("inspect security descriptor for secret file %q: %w", path, err)
	}
	ownerSID, _, err := sd.Owner()
	if err != nil || ownerSID == nil || !ownerSID.IsValid() {
		return fmt.Errorf("read owner SID for secret file %q: %w", path, err)
	}

	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return fmt.Errorf("open current process token for secret file %q: %w", path, err)
	}
	defer func() { _ = token.Close() }()

	userInfo, err := token.GetTokenUser()
	if err != nil || userInfo == nil || userInfo.User.Sid == nil || !userInfo.User.Sid.IsValid() {
		return fmt.Errorf("read current token user SID for secret file %q: %w", path, err)
	}
	tokenUserSID := userInfo.User.Sid.String()
	tokenOwnerSID, err := getTokenOwnerSID(token)
	if err != nil {
		return fmt.Errorf("read current token owner SID for secret file %q: %w", path, err)
	}
	fileOwnerSID := ownerSID.String()
	if !isAllowedWindowsFileOwner(fileOwnerSID, tokenUserSID, tokenOwnerSID) {
		return fmt.Errorf("secret file %q is owned by unexpected SID %s (expected %s or %s)", path, fileOwnerSID, tokenUserSID, tokenOwnerSID)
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
		if ace == nil {
			return fmt.Errorf("secret file %q contains nil ACE %d", path, i)
		}
		hdr := (*windows.ACE_HEADER)(unsafe.Pointer(ace))
		isAllow, isSkip := classifyWindowsACEType(hdr.AceType)
		if isSkip {
			continue
		}
		if !isAllow {
			return fmt.Errorf("secret file %q contains unsupported ACE type %d (fail-closed)", path, hdr.AceType)
		}
		if !grantsWindowsSensitiveAccess(ace.Mask) {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.IsValid() {
			return fmt.Errorf("secret file %q contains invalid SID in ACE %d", path, i)
		}
		sidStr := sid.String()
		if !isAllowedWindowsSecretSID(sidStr, tokenUserSID) {
			return fmt.Errorf("secret file %q grants sensitive access (0x%x) to unauthorized SID %s", path, ace.Mask, sidStr)
		}
	}
	return nil
}

// OpenRestrictedSecretFile opens path directly via CreateFile with FILE_FLAG_OPEN_REPARSE_POINT
// (eliminating Lstat->Open TOCTOU), rejects symlinks/reparse points and directories, checks
// ownership, and strictly whitelists ACEs/SIDs with sensitive access on the live handle's DACL.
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
	if ft, err := windows.GetFileType(h); err != nil || ft != windows.FILE_TYPE_DISK {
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
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("stat secret file %q: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("secret file %q must be a regular file", path)
	}
	return f, nil
}
