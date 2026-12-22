package app

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/web-casa/mygo-gpg/internal/backup"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

func TestHighSecurityPerOpNeverCachesRootKeyInRAM(t *testing.T) {
	mockHW := hwunlock.NewMockProvider(hwunlock.TrustTierHardware)
	mockConv := hwunlock.NewMockProvider(hwunlock.TrustTierOSConvenience)
	reg := hwunlock.NewRegistry(mockHW, mockConv)

	svc, err := NewService(t.TempDir(), reg)
	if err != nil {
		t.Fatal(err)
	}
	initRes, err := svc.InitVault(context.Background(), vault.InitOptions{
		Username: "alice",
		Password: "StrongMasterPass#2026!",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Generate an Ed25519 key while in standard mode.
	keySum, err := svc.GenerateKey(context.Background(), pgp.GenerateOptions{
		Name:   "Alice",
		Email:  "alice@example.com",
		Preset: pgp.PresetEd25519,
	}, true)
	if err != nil {
		t.Fatal(err)
	}

	// Enroll OS-convenience slot only -> enabling HighSecurityPerOp MUST fail!
	if _, err := svc.EnrollHardwareSlot(context.Background(), mockConv.Kind(), "OS Keychain"); err != nil {
		t.Fatal(err)
	}
	settings := vault.DefaultSettings()
	settings.HighSecurityPerOp = true
	if _, err := svc.UpdateSettings(context.Background(), settings); err == nil {
		t.Fatalf("expected HighSecurityPerOp to be rejected without a TrustTierHardware slot")
	}

	// Enroll genuine hardware slot -> enable HighSecurityPerOp -> rootKey MUST be wiped from RAM immediately!
	if _, err := svc.EnrollHardwareSlot(context.Background(), mockHW.Kind(), "Touch ID Secure Enclave"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.UpdateSettings(context.Background(), settings); err != nil {
		t.Fatalf("failed to enable HighSecurityPerOp with hardware slot: %v", err)
	}
	if svc.HasRootKeyInMemory() {
		t.Fatalf("CRITICAL: rootKey remained cached in RAM after enabling HighSecurityPerOp")
	}

	// Lock & unlock via password+TOTP -> rootKey MUST STILL NOT be cached in RAM!
	svc.Lock()
	code, _ := totp.GenerateCode(initRes.TOTPSecret, time.Now().UTC())
	if _, err := svc.UnlockPassword("alice", "StrongMasterPass#2026!", code); err != nil {
		t.Fatal(err)
	}
	if svc.HasRootKeyInMemory() {
		t.Fatalf("CRITICAL: rootKey was cached in RAM after password unlock in HighSecurityPerOp mode")
	}

	// Reading key list from non-sensitive index.json must NOT prompt hardware!
	beforeCalls := mockHW.UnlockCalls
	keys, defKey, err := svc.ListKeys()
	if err != nil || len(keys) != 1 || defKey != keySum.Fingerprint {
		t.Fatalf("ListKeys failed: %+v err=%v", keys, err)
	}
	if mockHW.UnlockCalls != beforeCalls {
		t.Fatalf("ListKeys should read index.json without triggering hardware prompt")
	}

	// Each sensitive operation MUST trigger hardware unlock once and leave rootKey wiped afterwards!
	signed, err := svc.SignTextClearsign(context.Background(), "high-sec message", "", "", "")
	if err != nil {
		t.Fatalf("SignTextClearsign in high-sec mode failed: %v", err)
	}
	if mockHW.UnlockCalls != beforeCalls+1 {
		t.Fatalf("expected 1 hardware prompt for clearsign, got %d", mockHW.UnlockCalls-beforeCalls)
	}
	if svc.HasRootKeyInMemory() {
		t.Fatalf("CRITICAL: rootKey leaked into RAM after high-sec clearsign")
	}

	vr, err := svc.VerifyTextClearsign(context.Background(), []byte(signed))
	if err != nil || !vr.Valid {
		t.Fatalf("VerifyTextClearsign failed: %+v err=%v", vr, err)
	}
	if mockHW.UnlockCalls != beforeCalls+2 {
		t.Fatalf("expected 2nd hardware prompt, got %d", mockHW.UnlockCalls-beforeCalls)
	}
	if svc.HasRootKeyInMemory() {
		t.Fatalf("CRITICAL: rootKey leaked into RAM after high-sec verify")
	}

	// Regression P1-5: Untrusted imported public key MUST NOT validate signatures as OK!
	extRec, _, err := pgp.GenerateKey(pgp.GenerateOptions{Name: "External", Email: "ext@example.com", Preset: pgp.PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	extPub, _ := pgp.ExportPublicKey(*extRec, true)
	if _, err := svc.ImportKeys(context.Background(), extPub, pgp.SourceImported, false); err != nil {
		t.Fatal(err)
	}
	_, extPriv, _, err := pgp.SelectSigningKey([]pgp.StoredKeyRecord{*extRec}, extRec.Fingerprint, "", "", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	extSigned, err := pgp.SignCleartext([]byte("untrusted sender"), extPriv)
	if err != nil {
		t.Fatal(err)
	}
	vUntrusted, err := svc.VerifyTextClearsign(context.Background(), extSigned)
	if err != nil {
		t.Fatal(err)
	}
	if vUntrusted.Valid {
		t.Fatalf("CRITICAL P1-5: untrusted imported public key validated signature as OK!")
	}

	// Regression BUG-009: ExportBackup in HighSecurityPerOp mode MUST trigger hardware confirmation!
	callsBeforeExp := mockHW.UnlockCalls
	bakCode, _ := totp.GenerateCode(initRes.TOTPSecret, time.Now().UTC())
	outBak := filepath.Join(t.TempDir(), "hs.mygogpg")
	if _, err := svc.ExportBackup(context.Background(), backup.ExportOptions{
		Password:           "StrongMasterPass#2026!",
		TOTPCode:           bakCode,
		OfflineRecoveryKey: initRes.OfflineRecoveryKey,
		OutputPath:         outBak,
		Overwrite:          false,
	}); err != nil {
		t.Fatalf("ExportBackup with hardware confirmation failed: %v", err)
	}
	if mockHW.UnlockCalls != callsBeforeExp+1 {
		t.Fatalf("BUG-009: ExportBackup in HighSecurityPerOp mode bypassed hardware confirmation! got %d want %d", mockHW.UnlockCalls-callsBeforeExp, 1)
	}

	// Regression Pi Shard3 P1-1: ChangePassword(rotateRootKey=true) in HighSecurityPerOp MUST prompt hardware first!
	callsBeforePw := mockHW.UnlockCalls
	if _, _, err := svc.ChangePassword(context.Background(), "StrongMasterPass#2026!", "RotatedMasterPass#2026!", true, ""); err != nil {
		t.Fatalf("ChangePassword with hardware confirmation failed: %v", err)
	}
	if mockHW.UnlockCalls != callsBeforePw+1 {
		t.Fatalf("CRITICAL Pi P1-1: ChangePassword(rotateRootKey=true) bypassed hardware confirmation!")
	}

	// SetFIDO2PINProvider smoke check (must not panic with or without a FIDO2Provider registered).
	svc.SetFIDO2PINProvider(func(ctx context.Context) (string, error) { return "1234", nil })
}
