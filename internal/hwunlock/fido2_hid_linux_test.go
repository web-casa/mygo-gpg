//go:build linux

package hwunlock

import (
	"bytes"
	"context"
	"errors"
	"syscall"
	"testing"
)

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

	// Descriptor with a valid long item preceding the FIDO Usage Page (sizeCode == 3 -> 4 bytes too).
	withLongAnd4Byte := []byte{
		0xFE, 0x02, 0xAA, 0x01, 0x02, // Long item with 2-byte payload
		0x07, 0x01, 0x02, 0x03, 0x04, // 4-byte global item (sizeCode=3)
		0x06, 0xD0, 0xF1,             // Usage Page (0xF1D0)
	}
	if !hidReportHasFIDOUsagePage(withLongAnd4Byte) {
		t.Fatal("expected FIDO Usage Page after long & 4-byte items to be detected")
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
	if hidReportHasFIDOUsagePage([]byte{0xFE}) {
		t.Fatal("1-byte long item must return false")
	}
}

func TestLinuxHIDDeviceWriteReadCloseViaSocketpair(t *testing.T) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	dev := &linuxHIDDevice{fd: fds[0], path: "mock-hidraw"}
	peer := &linuxHIDDevice{fd: fds[1], path: "mock-peer"}
	defer func() {
		_ = dev.Close()
		_ = peer.Close()
	}()

	// Wrong packet size rejected.
	if err := dev.WritePacket(context.Background(), make([]byte, 16)); err == nil {
		t.Fatal("expected wrong packet size rejection")
	}

	// Valid 64-byte write prepends 0x00 report ID byte.
	want := bytes.Repeat([]byte{0xAB}, ctaphidPacketSize)
	if err := dev.WritePacket(context.Background(), want); err != nil {
		t.Fatalf("WritePacket: %v", err)
	}
	gotBuf := make([]byte, 1+ctaphidPacketSize)
	n, err := syscall.Read(peer.fd, gotBuf)
	if err != nil || n != 1+ctaphidPacketSize {
		t.Fatalf("peer read got n=%d err=%v", n, err)
	}
	if gotBuf[0] != 0x00 || !bytes.Equal(gotBuf[1:], want) {
		t.Fatal("report ID prefix or payload mismatch")
	}

	// ReadPacket reads incoming 64-byte packet cleanly.
	if _, err := syscall.Write(peer.fd, want); err != nil {
		t.Fatalf("peer write: %v", err)
	}
	got, err := dev.ReadPacket(context.Background())
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("ReadPacket got len=%d err=%v", len(got), err)
	}

	// Canceled ctx returns context.Canceled on WritePacket and ReadPacket.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := dev.WritePacket(ctx, want); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on WritePacket, got %v", err)
	}
	if _, err := dev.ReadPacket(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on ReadPacket, got %v", err)
	}

	// Double close is safe.
	if err := dev.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := dev.Close(); err != nil {
		t.Fatalf("second Close should be no-op, got %v", err)
	}
}

func TestLinuxProvidersSafeWithoutDevicesOrDBus(t *testing.T) {
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
	ss := NewLinuxSecretServiceProvider()
	if ss.Kind() != SlotKindLinuxSecretService || ss.TrustTier() != TrustTierOSConvenience {
		t.Fatalf("unexpected secret service metadata: %s/%s", ss.Kind(), ss.TrustTier())
	}
	capInfo := ss.Available()
	if capInfo.Available || capInfo.Reason == "" {
		t.Fatalf("expected unavailable Linux Secret Service without DBUS_SESSION_BUS_ADDRESS, got %+v", capInfo)
	}
	var opener LinuxHIDRAWOpener
	var _ MultiHIDOpener = opener
	_, _ = opener.Probe() // must not panic even when /dev/hidraw has no FIDO keys
	if dev, err := opener.Open(context.Background()); err == nil {
		_ = dev.Close()
	}

	// Secret Service Enroll/Unlock/Remove gracefully fail when D-Bus session bus is unavailable.
	rootKey := make([]byte, 32)
	slot := HardwareSlot{SlotID: "s1", Salt: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}
	if _, err := ss.Enroll(context.Background(), "v1", 1, "lbl", rootKey); !errors.Is(err, ErrProviderUnavailable) {
		t.Fatalf("expected ErrProviderUnavailable on Enroll without D-Bus, got %v", err)
	}
	if _, err := ss.Unlock(context.Background(), "v1", 1, slot, "unlock"); !errors.Is(err, ErrProviderUnavailable) {
		t.Fatalf("expected ErrProviderUnavailable on Unlock without D-Bus, got %v", err)
	}
	if err := ss.Remove(context.Background(), slot); err == nil {
		t.Fatal("expected Remove error without D-Bus")
	}
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ss.Enroll(cancelCtx, "v1", 1, "lbl", rootKey); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on Enroll, got %v", err)
	}
	if _, err := ss.Unlock(cancelCtx, "v1", 1, slot, "unlock"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on Unlock, got %v", err)
	}
	// Invalid DBUS_SESSION_BUS_ADDRESS yields unavailable with reason.
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent/mygo-gpg-dbus.sock")
	if c := ss.Available(); c.Available || c.Reason == "" {
		t.Fatalf("expected unavailable with invalid D-Bus address, got %+v", c)
	}
}
