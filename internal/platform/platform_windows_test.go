//go:build windows

package platform

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsSecretFileACLHelpers(t *testing.T) {
	for _, sid := range []string{"S-1-1-0", "S-1-5-11", "S-1-5-32-545"} {
		if !isBroadWindowsSID(sid) {
			t.Fatalf("expected SID %s to be treated as broad", sid)
		}
	}
	for _, sid := range []string{"S-1-5-18", "S-1-5-32-544"} { // LOCAL SYSTEM, BUILTIN\Administrators
		if isBroadWindowsSID(sid) {
			t.Fatalf("expected SID %s not to be classified as broad", sid)
		}
	}
	for _, mask := range []windows.ACCESS_MASK{
		windows.FILE_READ_DATA,
		windows.FILE_GENERIC_READ,
		windows.GENERIC_READ,
		windows.GENERIC_ALL,
		windows.STANDARD_RIGHTS_REQUIRED | windows.SYNCHRONIZE | 0x1FF, // FILE_ALL_ACCESS
	} {
		if !grantsWindowsReadAccess(mask) {
			t.Fatalf("expected mask 0x%x to grant read access", mask)
		}
	}
	for _, mask := range []windows.ACCESS_MASK{
		windows.DELETE,
		windows.FILE_WRITE_ATTRIBUTES,
		windows.FILE_EXECUTE,
	} {
		if grantsWindowsReadAccess(mask) {
			t.Fatalf("expected mask 0x%x not to grant read access", mask)
		}
	}
}

func TestOpenRestrictedSecretFileWindowsDACLs(t *testing.T) {
	dir := t.TempDir()
	token := windows.GetCurrentProcessToken()
	userInfo, err := token.GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser failed: %v", err)
	}
	ownerSID := userInfo.User.Sid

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

	// Owner-only DACL must be accepted.
	ownerFile := filepath.Join(dir, "owner-only.bin")
	if err := os.WriteFile(ownerFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	applyProtectedDACL(t, ownerFile, []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Trustee: windows.TRUSTEE{
				TrusteeForm: windows.TRUSTEE_IS_SID,
				TrusteeType: windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(ownerSID),
			},
		},
	})
	f, err := OpenRestrictedSecretFile(ownerFile)
	if err != nil {
		t.Fatalf("expected owner-only DACL file to be accepted: %v", err)
	}
	_ = f.Close()

	// Broad SIDs with read access must be rejected: Everyone, Authenticated Users, BUILTIN\Users.
	for _, tc := range []struct {
		name string
		sid  string
	}{
		{"Everyone", "S-1-1-0"},
		{"AuthenticatedUsers", "S-1-5-11"},
		{"BuiltinUsers", "S-1-5-32-545"},
	} {
		t.Run("reject-"+tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name+".bin")
			if err := os.WriteFile(p, []byte("secret"), 0o600); err != nil {
				t.Fatal(err)
			}
			broadSID, err := windows.StringToSid(tc.sid)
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
					AccessPermissions: windows.GENERIC_READ,
					AccessMode:        windows.GRANT_ACCESS,
					Trustee: windows.TRUSTEE{
						TrusteeForm:  windows.TRUSTEE_IS_SID,
						TrusteeType:  windows.TRUSTEE_IS_GROUP,
						TrusteeValue: windows.TrusteeValueFromSID(broadSID),
					},
				},
			})
			if f, err := OpenRestrictedSecretFile(p); err == nil {
				_ = f.Close()
				t.Fatalf("expected secret file readable by %s (%s) to be rejected", tc.name, tc.sid)
			}
		})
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

	// Root path refusal on Windows.
	if _, err := ResolveDataDir(`C:\`); err == nil {
		t.Fatalf("expected C:\\ to be refused as data directory")
	}
}
