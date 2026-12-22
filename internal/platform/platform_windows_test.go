//go:build windows

package platform

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsSecretFileACLHelpers(t *testing.T) {
	const userSID = "S-1-5-21-1000-2000-3000-1001"
	const adminSID = "S-1-5-32-544"
	const systemSID = "S-1-5-18"

	// Owner check allows current token user SID or token owner SID only.
	if !isAllowedWindowsFileOwner(userSID, userSID, adminSID) {
		t.Fatalf("expected token user SID to be allowed as file owner")
	}
	if !isAllowedWindowsFileOwner(adminSID, userSID, adminSID) {
		t.Fatalf("expected token owner SID to be allowed as file owner")
	}
	for _, bad := range []string{"", "S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-21-9-9-9-500"} {
		if isAllowedWindowsFileOwner(bad, userSID, adminSID) {
			t.Fatalf("expected SID %q to be rejected as file owner", bad)
		}
	}

	// Whitelist SID check permits ONLY {tokenUserSID, SYSTEM, BUILTIN\Administrators}.
	for _, okSID := range []string{userSID, systemSID, adminSID} {
		if !isAllowedWindowsSecretSID(okSID, userSID) {
			t.Fatalf("expected SID %s to be whitelisted", okSID)
		}
	}
	for _, deniedSID := range []string{
		"",
		"S-1-1-0",                        // Everyone
		"S-1-5-11",                       // Authenticated Users
		"S-1-5-32-545",                   // BUILTIN\Users
		"S-1-5-32-546",                   // BUILTIN\Guests
		"S-1-5-4",                        // INTERACTIVE
		"S-1-5-7",                        // ANONYMOUS LOGON
		"S-1-5-21-1000-2000-3000-1002",   // another local user
	} {
		if isAllowedWindowsSecretSID(deniedSID, userSID) {
			t.Fatalf("expected SID %q to be rejected by strict whitelist", deniedSID)
		}
	}

	// Sensitive access mask check covers read, write, append, delete, modify, DAC, owner, and STANDARD_RIGHTS_WRITE.
	for _, mask := range []windows.ACCESS_MASK{
		windows.FILE_READ_DATA,
		windows.FILE_GENERIC_READ,
		windows.GENERIC_READ,
		windows.GENERIC_ALL,
		windows.FILE_WRITE_DATA,
		windows.FILE_APPEND_DATA,
		windows.FILE_WRITE_EA,
		windows.FILE_WRITE_ATTRIBUTES,
		windows.FILE_GENERIC_WRITE,
		windows.GENERIC_WRITE,
		windows.DELETE,
		windows.WRITE_DAC,
		windows.WRITE_OWNER,
		windows.STANDARD_RIGHTS_WRITE,
		windows.STANDARD_RIGHTS_REQUIRED | windows.SYNCHRONIZE | 0x1FF, // FILE_ALL_ACCESS
	} {
		if !grantsWindowsSensitiveAccess(mask) {
			t.Fatalf("expected mask 0x%x to be classified as sensitive", mask)
		}
	}
	for _, mask := range []windows.ACCESS_MASK{
		windows.FILE_EXECUTE,
		windows.SYNCHRONIZE,
	} {
		if grantsWindowsSensitiveAccess(mask) {
			t.Fatalf("expected mask 0x%x not to be classified as sensitive", mask)
		}
	}

	// ACE type classification: DENY skipped, ALLOW checked, object-allow/callback/unknown fail-closed.
	if allow, skip := classifyWindowsACEType(windows.ACCESS_ALLOWED_ACE_TYPE); !allow || skip {
		t.Fatalf("unexpected classification for ACCESS_ALLOWED_ACE_TYPE")
	}
	if allow, skip := classifyWindowsACEType(windows.ACCESS_DENIED_ACE_TYPE); allow || !skip {
		t.Fatalf("unexpected classification for ACCESS_DENIED_ACE_TYPE")
	}
	if allow, skip := classifyWindowsACEType(winACETypeAccessDeniedObject); allow || !skip {
		t.Fatalf("unexpected classification for ACCESS_DENIED_OBJECT_ACE_TYPE")
	}
	for _, badType := range []uint8{5, 9, 10, 11, 13, 15, 255} { // ACCESS_ALLOWED_OBJECT_ACE_TYPE, callback ACEs, unknown
		if allow, skip := classifyWindowsACEType(badType); allow || skip {
			t.Fatalf("expected ACE type %d to fail-closed", badType)
		}
	}
}

func TestOpenRestrictedSecretFileWindowsDACLs(t *testing.T) {
	dir := t.TempDir()
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		t.Fatalf("OpenCurrentProcessToken failed: %v", err)
	}
	defer func() { _ = token.Close() }()
	userInfo, err := token.GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser failed: %v", err)
	}
	ownerSID := userInfo.User.Sid
	systemSID, err := windows.StringToSid(winSIDLocalSystem)
	if err != nil {
		t.Fatal(err)
	}
	adminsSID, err := windows.StringToSid(winSIDBuiltinAdministrators)
	if err != nil {
		t.Fatal(err)
	}

	applyProtectedDACL := func(t *testing.T, path string, entries []windows.EXPLICIT_ACCESS) {
		t.Helper()
		acl, err := windows.ACLFromEntries(entries, nil)
		if err != nil {
			t.Fatalf("ACLFromEntries failed: %v", err)
		}
		if err := windows.SetNamedSecurityInfo(
			path,
			windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
			nil,
			nil,
			acl,
			nil,
		); err != nil {
			t.Fatalf("SetNamedSecurityInfo failed: %v", err)
		}
	}

	// Owner + SYSTEM + BUILTIN\Administrators DACL must be accepted.
	ownerFile := filepath.Join(dir, "owner-system-admins.bin")
	if err := os.WriteFile(ownerFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	applyProtectedDACL(t, ownerFile, []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(ownerSID),
			},
		},
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(systemSID),
			},
		},
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_ALIAS,
				TrusteeValue: windows.TrusteeValueFromSID(adminsSID),
			},
		},
	})
	f, err := OpenRestrictedSecretFile(ownerFile)
	if err != nil {
		t.Fatalf("expected owner+SYSTEM+Administrators DACL file to be accepted: %v", err)
	}
	_ = f.Close()

	// Unauthorized SIDs with read OR write/delete/modify access must be rejected.
	for _, tc := range []struct {
		name string
		sid  string
		mask windows.ACCESS_MASK
	}{
		{"Everyone-read", "S-1-1-0", windows.GENERIC_READ},
		{"AuthenticatedUsers-read", "S-1-5-11", windows.GENERIC_READ},
		{"BuiltinUsers-read", "S-1-5-32-545", windows.GENERIC_READ},
		{"BuiltinGuests-write", "S-1-5-32-546", windows.FILE_WRITE_DATA},
		{"Interactive-delete", "S-1-5-4", windows.DELETE},
		{"Anonymous-append", "S-1-5-7", windows.FILE_APPEND_DATA},
	} {
		t.Run("reject-"+tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name+".bin")
			if err := os.WriteFile(p, []byte("secret"), 0o600); err != nil {
				t.Fatal(err)
			}
			otherSID, err := windows.StringToSid(tc.sid)
			if err != nil {
				t.Fatalf("StringToSid(%s) failed: %v", tc.sid, err)
			}
			applyProtectedDACL(t, p, []windows.EXPLICIT_ACCESS{
				{
					AccessPermissions: windows.GENERIC_ALL,
					AccessMode:        windows.GRANT_ACCESS,
					Trustee: windows.TRUSTEE{
						TrusteeForm:  windows.TRUSTEE_IS_SID,
						TrusteeType:  windows.TRUSTEE_IS_USER,
						TrusteeValue: windows.TrusteeValueFromSID(ownerSID),
					},
				},
				{
					AccessPermissions: tc.mask,
					AccessMode:        windows.GRANT_ACCESS,
					Trustee: windows.TRUSTEE{
						TrusteeForm:  windows.TRUSTEE_IS_SID,
						TrusteeType:  windows.TRUSTEE_IS_GROUP,
						TrusteeValue: windows.TrusteeValueFromSID(otherSID),
					},
				},
			})
			if f, err := OpenRestrictedSecretFile(p); err == nil {
				_ = f.Close()
				t.Fatalf("expected secret file granting 0x%x to %s (%s) to be rejected", tc.mask, tc.name, tc.sid)
			}
		})
	}

	// ReadRegularFileNoSymlink basic checks & os.ErrNotExist preservation.
	if got, err := ReadRegularFileNoSymlink(ownerFile, 64); err != nil || string(got) != "secret" {
		t.Fatalf("ReadRegularFileNoSymlink failed: got=%q err=%v", string(got), err)
	}
	if _, err := ReadRegularFileNoSymlink(ownerFile, 3); err == nil {
		t.Fatalf("expected oversized read to fail")
	}
	if _, err := ReadRegularFileNoSymlink(filepath.Join(dir, "missing.bin"), 64); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected os.ErrNotExist on missing file, got %v", err)
	}

	// Reject directory.
	subDir := filepath.Join(dir, "subdir")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if f, err := OpenRestrictedSecretFile(subDir); err == nil {
		_ = f.Close()
		t.Fatalf("expected directory to be rejected")
	}
	if _, err := ReadRegularFileNoSymlink(subDir, 64); err == nil {
		t.Fatalf("expected directory to be rejected by ReadRegularFileNoSymlink")
	}

	// Root path refusal on Windows.
	if _, err := ResolveDataDir(`C:\`); err == nil {
		t.Fatalf("expected C:\\ to be refused as data directory")
	}
}
