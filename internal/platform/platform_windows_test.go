//go:build windows

package platform

import (
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsSecretFileACLHelpers(t *testing.T) {
	for _, sid := range []string{"S-1-1-0", "S-1-5-11", "S-1-5-32-545"} {
		if !isBroadWindowsSID(sid) {
			t.Fatalf("expected SID %s to be treated as broad", sid)
		}
	}
	if isBroadWindowsSID("S-1-5-18") { // LOCAL SYSTEM
		t.Fatalf("expected S-1-5-18 not to be classified as broad SID")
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
	if grantsWindowsReadAccess(windows.DELETE) {
		t.Fatalf("expected DELETE-only mask not to grant read access")
	}
}
