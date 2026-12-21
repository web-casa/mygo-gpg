//go:build linux

package hwunlock

import "testing"

func TestHIDReportHasFIDOUsagePage(t *testing.T) {
	// Standard FIDO CTAP2 HID report descriptor (Usage Page 0xF1D0 = bytes 06 D0 F1).
	yubikeyDesc := []byte{
		0x06, 0xD0, 0xF1, // Usage Page (FIDO Alliance 0xF1D0)
		0x09, 0x01,       // Usage (U2F Authenticator Device)
		0xA1, 0x01,       // Collection (Application)
		0x09, 0x20,       // Usage (Input Report Data)
		0x15, 0x00,       // Logical Minimum (0)
		0x26, 0xFF, 0x00, // Logical Maximum (255)
		0x75, 0x08,       // Report Size (8)
		0x95, 0x40,       // Report Count (64)
		0x81, 0x02,       // Input (Data,Var,Abs)
		0xC0,             // End Collection
	}
	if !hidReportHasFIDOUsagePage(yubikeyDesc) {
		t.Fatal("expected FIDO Usage Page 0xF1D0 to be detected")
	}

	// Standard USB Keyboard descriptor (Usage Page 0x01 Generic Desktop).
	keyboardDesc := []byte{
		0x05, 0x01, // Usage Page (Generic Desktop)
		0x09, 0x06, // Usage (Keyboard)
		0xA1, 0x01, // Collection (Application)
		0x05, 0x07, // Usage Page (Key Codes)
		0xC0,
	}
	if hidReportHasFIDOUsagePage(keyboardDesc) {
		t.Fatal("keyboard descriptor must NOT match FIDO Usage Page")
	}

	// Malformed / truncated descriptor must not panic.
	if hidReportHasFIDOUsagePage([]byte{0x06, 0xD0}) {
		t.Fatal("truncated descriptor must return false")
	}
	if hidReportHasFIDOUsagePage([]byte{0xFE, 0x05, 0x01}) {
		t.Fatal("truncated long item must return false")
	}
}
