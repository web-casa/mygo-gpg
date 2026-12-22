//go:build linux

package hwunlock

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/web-casa/mygo-gpg/internal/crypto"
)

const (
	dbusSecretsService    = "org.freedesktop.secrets"
	dbusSecretsPath       = dbus.ObjectPath("/org/freedesktop/secrets")
	dbusDefaultCollection = dbus.ObjectPath("/org/freedesktop/secrets/aliases/default")
	dbusServiceIface      = "org.freedesktop.Secret.Service"
	dbusCollectionIface   = "org.freedesktop.Secret.Collection"
	dbusItemIface         = "org.freedesktop.Secret.Item"
	dbusSessionIface      = "org.freedesktop.Secret.Session"
)

// dbusSecret matches org.freedesktop.Secret.Service's Secret struct `(oayays)`.
type dbusSecret struct {
	Session     dbus.ObjectPath
	Parameters  []byte
	Value       []byte
	ContentType string
}

// LinuxSecretServiceProvider stores a per-slot secret inside GNOME Keyring / KDE KWallet / KeePassXC
// over pure-Go D-Bus (CGO_ENABLED=0). Honestly labeled TrustTierOSConvenience (NEVER permitted for High-Security Per-Op).
type LinuxSecretServiceProvider struct{}

func NewLinuxSecretServiceProvider() *LinuxSecretServiceProvider {
	return &LinuxSecretServiceProvider{}
}

func (p *LinuxSecretServiceProvider) Kind() SlotKind       { return SlotKindLinuxSecretService }
func (p *LinuxSecretServiceProvider) TrustTier() TrustTier { return TrustTierOSConvenience }

func (p *LinuxSecretServiceProvider) Available() Capability {
	capOut := Capability{
		Kind:                 SlotKindLinuxSecretService,
		TrustTier:            TrustTierOSConvenience,
		DisplaysPromptReason: false,
	}
	if os.Getenv("DBUS_SESSION_BUS_ADDRESS") == "" {
		capOut.Reason = "DBUS_SESSION_BUS_ADDRESS is not set (no desktop session keyring)"
		return capOut
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		capOut.Reason = fmt.Sprintf("D-Bus session bus unavailable: %v", err)
		return capOut
	}
	defer func() { _ = conn.Close() }()

	var hasOwner bool
	if err := conn.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.NameHasOwner", 0, dbusSecretsService).Store(&hasOwner); err != nil || !hasOwner {
		capOut.Reason = "org.freedesktop.secrets service is not running (GNOME Keyring / KWallet)"
		return capOut
	}
	capOut.Available = true
	capOut.Reason = "Linux Secret Service D-Bus convenience store (not eligible for High-Security Per-Op)"
	return capOut
}

func (p *LinuxSecretServiceProvider) Enroll(ctx context.Context, vaultID string, keyEpoch uint64, label string, rootKey []byte) (*HardwareSlot, error) {
	if IsNonInteractive(ctx) {
		return nil, ErrNonInteractive
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	conn, session, closeSession, err := openSecretServiceSession(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrProviderUnavailable, err)
	}
	defer closeSession()

	slotID, err := crypto.NewUUIDv4()
	if err != nil {
		return nil, err
	}
	salt, err := crypto.RandomBytes(32)
	if err != nil {
		return nil, err
	}
	hwSecret, err := crypto.RandomBytes(32)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(hwSecret)

	if label == "" {
		label = "mygo-gpg Linux Keyring (" + slotID[:8] + ")"
	}

	attrs := map[string]string{
		"application": "mygo-gpg",
		"vault_id":    vaultID,
		"slot_id":     slotID,
	}
	props := map[string]dbus.Variant{
		"org.freedesktop.Secret.Item.Label":      dbus.MakeVariant(label),
		"org.freedesktop.Secret.Item.Attributes": dbus.MakeVariant(attrs),
	}
	secVal := []byte(base64.RawStdEncoding.EncodeToString(hwSecret))
	defer crypto.ZeroBytes(secVal)
	sec := dbusSecret{
		Session:     session,
		Parameters:  []byte{},
		Value:       secVal,
		ContentType: "text/plain",
	}

	var itemPath, promptPath dbus.ObjectPath
	coll := conn.Object(dbusSecretsService, dbusDefaultCollection)
	if err := coll.CallWithContext(ctx, dbusCollectionIface+".CreateItem", 0, props, sec, true).Store(&itemPath, &promptPath); err != nil {
		return nil, fmt.Errorf("secret service CreateItem failed: %w", err)
	}
	if promptPath != "/" && promptPath != "" {
		return nil, errors.New("linux secret service keyring is locked; unlock your desktop keyring first")
	}

	slot := HardwareSlot{
		SlotID:       slotID,
		Label:        label,
		Kind:         SlotKindLinuxSecretService,
		TrustTier:    TrustTierOSConvenience,
		CredentialID: string(itemPath),
		Salt:         base64.StdEncoding.EncodeToString(salt),
		CreatedAt:    time.Now().UTC(),
	}
	aad := SlotAAD(vaultID, keyEpoch, slot)
	kek, err := crypto.DeriveHKDF(hwSecret, salt, aad, 32)
	if err != nil {
		_ = p.Remove(ctx, slot)
		return nil, err
	}
	defer crypto.ZeroBytes(kek)

	box, err := crypto.EncryptWithAAD(kek, rootKey, aad)
	if err != nil {
		_ = p.Remove(ctx, slot)
		return nil, err
	}
	slot.WrappedRootKey = box
	return &slot, nil
}

func (p *LinuxSecretServiceProvider) Unlock(ctx context.Context, vaultID string, keyEpoch uint64, slot HardwareSlot, _ string) ([]byte, error) {
	if IsNonInteractive(ctx) {
		return nil, ErrNonInteractive
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	salt, err := base64.StdEncoding.DecodeString(slot.Salt)
	if err != nil {
		return nil, err
	}
	conn, session, closeSession, err := openSecretServiceSession(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrProviderUnavailable, err)
	}
	defer closeSession()

	attrs := map[string]string{
		"application": "mygo-gpg",
		"vault_id":    vaultID,
		"slot_id":     slot.SlotID,
	}
	svc := conn.Object(dbusSecretsService, dbusSecretsPath)
	var unlocked, locked []dbus.ObjectPath
	if err := svc.CallWithContext(ctx, dbusServiceIface+".SearchItems", 0, attrs).Store(&unlocked, &locked); err != nil {
		return nil, fmt.Errorf("secret service SearchItems failed: %w", err)
	}
	if len(unlocked) == 0 {
		if len(locked) > 0 {
			return nil, errors.New("linux secret service item is locked; unlock your desktop keyring first")
		}
		return nil, errors.New("linux secret service secret not found for this slot")
	}

	var secrets map[dbus.ObjectPath]dbusSecret
	if err := svc.CallWithContext(ctx, dbusServiceIface+".GetSecrets", 0, []dbus.ObjectPath{unlocked[0]}, session).Store(&secrets); err != nil {
		return nil, fmt.Errorf("secret service GetSecrets failed: %w", err)
	}
	sec, ok := secrets[unlocked[0]]
	if !ok || len(sec.Value) == 0 {
		return nil, errors.New("empty secret returned by Linux Secret Service")
	}
	defer crypto.ZeroBytes(sec.Value)

	hwSecret, err := base64.RawStdEncoding.DecodeString(string(sec.Value))
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(hwSecret)

	aad := SlotAAD(vaultID, keyEpoch, slot)
	kek, err := crypto.DeriveHKDF(hwSecret, salt, aad, 32)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(kek)

	return crypto.DecryptWithAAD(kek, slot.WrappedRootKey, aad)
}

func (p *LinuxSecretServiceProvider) Remove(ctx context.Context, slot HardwareSlot) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if slot.SlotID == "" {
		return nil
	}
	conn, _, closeSession, err := openSecretServiceSession(ctx)
	if err != nil {
		return fmt.Errorf("connect secret service for removal: %w", err)
	}
	defer closeSession()

	// Strictly discover items owned by mygo-gpg via SearchItems attributes rather than trusting
	// an arbitrary D-Bus object path from slot JSON.
	svc := conn.Object(dbusSecretsService, dbusSecretsPath)
	var unlocked, locked []dbus.ObjectPath
	attrs := map[string]string{
		"application": "mygo-gpg",
		"slot_id":     slot.SlotID,
	}
	if err := svc.CallWithContext(ctx, dbusServiceIface+".SearchItems", 0, attrs).Store(&unlocked, &locked); err != nil {
		return fmt.Errorf("secret service SearchItems for removal failed: %w", err)
	}
	if len(locked) > 0 && len(unlocked) == 0 {
		return errors.New("linux secret service collection is locked; unlock desktop keyring before removing slot")
	}

	var firstErr error
	for _, pth := range unlocked {
		if !strings.HasPrefix(string(pth), "/org/freedesktop/secrets/collection/") {
			continue
		}
		item := conn.Object(dbusSecretsService, pth)
		var prompt dbus.ObjectPath
		if err := item.CallWithContext(ctx, dbusItemIface+".Delete", 0).Store(&prompt); err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("delete secret service item %s: %w", pth, err)
			}
			continue
		}
		if prompt != "" && prompt != "/" {
			if firstErr == nil {
				firstErr = errors.New("linux secret service requires interactive unlock prompt to delete item")
			}
		}
	}
	return firstErr
}

func openSecretServiceSession(ctx context.Context) (*dbus.Conn, dbus.ObjectPath, func(), error) {
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		return nil, "", nil, err
	}
	svc := conn.Object(dbusSecretsService, dbusSecretsPath)
	var out dbus.Variant
	var session dbus.ObjectPath
	if err := svc.CallWithContext(ctx, dbusServiceIface+".OpenSession", 0, "plain", dbus.MakeVariant("")).Store(&out, &session); err != nil {
		_ = conn.Close()
		return nil, "", nil, err
	}
	cleanup := func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = conn.Object(dbusSecretsService, session).CallWithContext(closeCtx, dbusSessionIface+".Close", 0).Err
		_ = conn.Close()
	}
	return conn, session, cleanup, nil
}
