package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/pquerna/otp/totp"
	"github.com/web-casa/mygo-gpg/internal/audit"
	"github.com/web-casa/mygo-gpg/internal/backup"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

type trackingHWProvider struct {
	*hwunlock.MockProvider
	mu      sync.Mutex
	removed []string
}

func (p *trackingHWProvider) Remove(ctx context.Context, slot hwunlock.HardwareSlot) error {
	p.mu.Lock()
	p.removed = append(p.removed, slot.SlotID)
	p.mu.Unlock()
	return p.MockProvider.Remove(ctx, slot)
}

func (p *trackingHWProvider) RemovedIDs() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, len(p.removed))
	copy(out, p.removed)
	return out
}

func TestPIP101UntrustedSecretKeyCannotVerifySignature(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _ := initTestService(t)
	tmp := t.TempDir()

	// Create a keypair with HasSecret=true, Trusted=false in the vault.
	genSum, err := svc.GenerateKey(ctx, pgp.GenerateOptions{
		Name:   "Untrusted Secret",
		Email:  "untrusted-sec@example.com",
		Preset: pgp.PresetEd25519,
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.TrustKey(ctx, genSum.Fingerprint, false); err != nil {
		t.Fatal(err)
	}

	var ent *openpgp.Entity
	var signSub *openpgp.Entity
	if err := svc.withSensitiveSession(ctx, "extract record", func(_ *vault.Store, _ []byte, _ *vault.Snapshot, payload *vault.VaultPayload) error {
		r, err := pgp.FindKeyRecord(payload.Keys, genSum.Fingerprint, true)
		if err != nil {
			return err
		}
		if !r.HasSecret || r.Trusted {
			t.Fatalf("precondition failed: HasSecret=%t Trusted=%t", r.HasSecret, r.Trusted)
		}
		ent, err = pgp.DecodeRecordPublic(*r)
		if err != nil {
			return err
		}
		signSub, err = pgp.DecodeRecord(*r, "")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	encOpts := pgp.EncryptOptions{
		Recipients: []*openpgp.Entity{ent},
		Signer:     signSub,
	}

	// DecryptText: must report IsSigned=true and SignatureValid=false!
	ctText, err := pgp.EncryptText(ctx, "secret message", encOpts)
	if err != nil {
		t.Fatal(err)
	}
	plain, txtRes, err := svc.DecryptText(ctx, []byte(ctText), "", "")
	if err != nil {
		t.Fatalf("DecryptText failed: %v", err)
	}
	if plain != "secret message" {
		t.Fatalf("unexpected plaintext: %q", plain)
	}
	if !txtRes.IsSigned || txtRes.SignatureValid {
		t.Fatalf("PI-P1-01: untrusted HasSecret key MUST NOT satisfy SignatureValid=true in DecryptText: %+v", txtRes)
	}

	// DecryptFileWithOptions(requireValidSig=true): must fail closed and leave no output file!
	plainFile := filepath.Join(tmp, "in.txt")
	encFile := filepath.Join(tmp, "in.txt.gpg")
	outFile := filepath.Join(tmp, "out.txt")
	if err := os.WriteFile(plainFile, []byte("file payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := pgp.EncryptFile(ctx, plainFile, encFile, encOpts); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.DecryptFileWithOptions(ctx, encFile, outFile, "", "", true, nil); err == nil {
		t.Fatal("PI-P1-01: DecryptFileWithOptions(requireValidSig=true) MUST reject untrusted HasSecret signer")
	}
	if _, err := os.Stat(outFile); !os.IsNotExist(err) {
		t.Fatalf("PI-P1-01: output file must not be created on rejected signature: %v", err)
	}

	// DecryptDirectory(requireValidSig=true): must fail closed and leave no target directory!
	srcDir := filepath.Join(tmp, "src")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "a.txt"), []byte("dir payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	encDir := filepath.Join(tmp, "src.tar.gz.gpg")
	outDir := filepath.Join(tmp, "out-dir")
	if _, err := pgp.EncryptDirectory(ctx, srcDir, encDir, encOpts); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.DecryptDirectory(ctx, encDir, outDir, "", "", true, nil); err == nil {
		t.Fatal("PI-P1-01: DecryptDirectory(requireValidSig=true) MUST reject untrusted HasSecret signer")
	}
	if _, err := os.Stat(outDir); !os.IsNotExist(err) {
		t.Fatalf("PI-P1-01: target dir must not be created on rejected signature: %v", err)
	}
}

func TestPIP108DeleteProfileAuthAndCrossProfileAudit(t *testing.T) {
	ctx := context.Background()
	hw := &trackingHWProvider{MockProvider: hwunlock.NewMockProvider(hwunlock.TrustTierHardware)}
	reg := hwunlock.NewRegistry(hw)
	dataDir := t.TempDir()
	svc, err := NewService(dataDir, reg)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Uninitialized profile can be deleted directly without credentials.
	pEmpty, err := svc.CreateProfile("Empty", "shield", "blue", false)
	if err != nil {
		t.Fatal(err)
	}
	polEmpty, err := svc.InspectProfileDeletePolicy(pEmpty.ID)
	if err != nil || polEmpty.Initialized {
		t.Fatalf("expected uninitialized policy, got %+v err=%v", polEmpty, err)
	}
	if _, err := svc.DeleteProfile(ctx, pEmpty.ID, DeleteProfileAuth{}); err != nil {
		t.Fatalf("deleting uninitialized profile failed: %v", err)
	}

	// 2. Normal initialized profile rejects empty/wrong password, allows correct password.
	pNormal, err := svc.CreateProfile("Normal", "shield", "blue", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.SelectProfile(pNormal.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InitVault(ctx, vault.InitOptions{Username: "bob", Password: "NormalPassword#2026!"}); err != nil {
		t.Fatal(err)
	}
	polNormal, err := svc.InspectProfileDeletePolicy(pNormal.ID)
	if err != nil || !polNormal.Initialized || polNormal.HighSecurityPerOp {
		t.Fatalf("unexpected normal policy: %+v err=%v", polNormal, err)
	}
	if _, err := svc.DeleteProfile(ctx, pNormal.ID, DeleteProfileAuth{}); !errors.Is(err, vault.ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials for unauthenticated delete, got %v", err)
	}
	if _, err := svc.DeleteProfile(ctx, pNormal.ID, DeleteProfileAuth{Password: "WrongPassword#2026!"}); !errors.Is(err, vault.ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials for wrong password delete, got %v", err)
	}
	if _, err := svc.DeleteProfile(ctx, pNormal.ID, DeleteProfileAuth{Password: "NormalPassword#2026!"}); err != nil {
		t.Fatalf("expected valid password delete to succeed, got %v", err)
	}

	// 3. HighSecurityPerOp profile rejects password-only, rejects canceled HW, allows HW-confirmed and cleans slot.
	pHS, err := svc.CreateProfile("HighSec", "shield", "red", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.SelectProfile(pHS.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InitVault(ctx, vault.InitOptions{Username: "carol", Password: "HighSecPassword#2026!"}); err != nil {
		t.Fatal(err)
	}
	slot, err := svc.EnrollHardwareSlot(ctx, hw.Kind(), "Carol YubiKey")
	if err != nil {
		t.Fatal(err)
	}
	hsCfg := vault.DefaultSettings()
	hsCfg.HighSecurityPerOp = true
	if _, err := svc.UpdateSettings(ctx, hsCfg); err != nil {
		t.Fatal(err)
	}
	polHS, err := svc.InspectProfileDeletePolicy(pHS.ID)
	if err != nil || !polHS.Initialized || !polHS.HighSecurityPerOp || !polHS.HasHardwareSlots {
		t.Fatalf("unexpected HS policy: %+v err=%v", polHS, err)
	}
	if _, err := svc.DeleteProfile(ctx, pHS.ID, DeleteProfileAuth{Password: "HighSecPassword#2026!"}); !errors.Is(err, hwunlock.ErrHighSecTierRequired) {
		t.Fatalf("PI-P1-08: password-only delete of HighSec vault MUST return ErrHighSecTierRequired, got %v", err)
	}
	hw.NextErr = hwunlock.ErrUserCanceled
	if _, err := svc.DeleteProfile(ctx, pHS.ID, DeleteProfileAuth{UseHardware: true}); !errors.Is(err, hwunlock.ErrUserCanceled) {
		t.Fatalf("expected ErrUserCanceled when HW cancels delete, got %v", err)
	}
	if _, err := svc.DeleteProfile(ctx, pHS.ID, DeleteProfileAuth{UseHardware: true}); err != nil {
		t.Fatalf("expected HW-confirmed delete to succeed, got %v", err)
	}
	removed := hw.RemovedIDs()
	if len(removed) != 1 || removed[0] != slot.SlotID {
		t.Fatalf("expected hardware slot %s cleaned up on delete, got %v", slot.SlotID, removed)
	}

	// Verify cross-profile audit log recorded all 3 deletions outside deleted vault dirs.
	audRes, err := audit.New(filepath.Join(dataDir, "profiles-audit.log")).List(20)
	if err != nil {
		t.Fatalf("read profiles-audit.log: %v", err)
	}
	if len(audRes.Events) != 3 {
		t.Fatalf("expected 3 profile.delete audit events, got %d: %+v", len(audRes.Events), audRes.Events)
	}
}

func TestPIP210PIP212HardwareCleanupAndHighSecChangePassword(t *testing.T) {
	ctx := context.Background()
	hw := &trackingHWProvider{MockProvider: hwunlock.NewMockProvider(hwunlock.TrustTierHardware)}
	reg := hwunlock.NewRegistry(hw)
	svc, err := NewService(t.TempDir(), reg)
	if err != nil {
		t.Fatal(err)
	}
	initRes, err := svc.InitVault(ctx, vault.InitOptions{
		Username: "alice",
		Password: "StrongMasterPass#2026!",
	})
	if err != nil {
		t.Fatal(err)
	}
	slot1, err := svc.EnrollHardwareSlot(ctx, hw.Kind(), "HW-1")
	if err != nil {
		t.Fatal(err)
	}
	hsCfg := vault.DefaultSettings()
	hsCfg.HighSecurityPerOp = true
	if _, err := svc.UpdateSettings(ctx, hsCfg); err != nil {
		t.Fatal(err)
	}

	// PI-P2-12: ChangePassword(rotateRootKey=false) in HighSecurityPerOp MUST require hardware!
	beforeCalls := hw.UnlockCalls
	hw.NextErr = hwunlock.ErrUserCanceled
	if _, _, err := svc.ChangePassword(ctx, "StrongMasterPass#2026!", "SecondMasterPass#2026!", false, ""); !errors.Is(err, hwunlock.ErrUserCanceled) {
		t.Fatalf("PI-P2-12: expected ChangePassword(rotateRootKey=false) to require HW, got %v", err)
	}
	if _, _, err := svc.ChangePassword(ctx, "StrongMasterPass#2026!", "SecondMasterPass#2026!", false, ""); err != nil {
		t.Fatalf("ChangePassword(rotateRootKey=false) with HW failed: %v", err)
	}
	if hw.UnlockCalls != beforeCalls+2 {
		t.Fatalf("expected 2 HW unlock calls (denied + allowed), got %d", hw.UnlockCalls-beforeCalls)
	}

	// PI-P2-10a: ChangePassword(rotateRootKey=true) cleans up slot1 via provider.Remove.
	newRecKey, _, err := svc.ChangePassword(ctx, "SecondMasterPass#2026!", "ThirdMasterPass#2026!", true, "")
	if err != nil {
		t.Fatalf("ChangePassword(rotateRootKey=true): %v", err)
	}
	if ids := hw.RemovedIDs(); len(ids) != 1 || ids[0] != slot1.SlotID {
		t.Fatalf("PI-P2-10: ChangePassword(rotateRootKey=true) did not remove slot1 %s, got %v", slot1.SlotID, ids)
	}

	// PI-P2-10b: RecoverWithOfflineKey cleans up enrolled slot2 via provider.Remove.
	slot2, err := svc.EnrollHardwareSlot(ctx, hw.Kind(), "HW-2")
	if err != nil {
		t.Fatal(err)
	}
	recRes, err := svc.RecoverWithOfflineKey(ctx, vault.OfflineRecoveryOptions{
		OfflineRecoveryKey: newRecKey,
		NewPassword:        "FourthMasterPass#2026!",
		RotateRecoveryKey:  true,
	})
	if err != nil {
		t.Fatalf("RecoverWithOfflineKey: %v", err)
	}
	if ids := hw.RemovedIDs(); len(ids) != 2 || ids[1] != slot2.SlotID {
		t.Fatalf("PI-P2-10: RecoverWithOfflineKey did not remove slot2 %s, got %v", slot2.SlotID, ids)
	}

	// PI-P2-10c: RestoreBackup cleans up enrolled slot3 via provider.Remove.
	bakPath := filepath.Join(t.TempDir(), "vault.mygogpg")
	code, _ := totp.GenerateCode(initRes.TOTPSecret, time.Now().UTC())
	if _, err := svc.ExportBackup(ctx, backup.ExportOptions{
		Password:           "FourthMasterPass#2026!",
		TOTPCode:           code,
		OfflineRecoveryKey: recRes.NewRecoveryKey,
		OutputPath:         bakPath,
		Overwrite:          false,
	}); err != nil {
		t.Fatalf("ExportBackup: %v", err)
	}
	slot3, err := svc.EnrollHardwareSlot(ctx, hw.Kind(), "HW-3")
	if err != nil {
		t.Fatal(err)
	}
	code2, _ := totp.GenerateCode(initRes.TOTPSecret, time.Now().UTC())
	if _, err := svc.RestoreBackup(ctx, backup.RestoreOptions{
		BackupPath:     bakPath,
		Mode:           backup.ModeNormal,
		Password:       "FourthMasterPass#2026!",
		SecondFactor:   code2,
		ForceOverwrite: true,
	}); err != nil {
		t.Fatalf("RestoreBackup: %v", err)
	}
	if ids := hw.RemovedIDs(); len(ids) != 3 || ids[2] != slot3.SlotID {
		t.Fatalf("PI-P2-10: RestoreBackup did not remove slot3 %s, got %v", slot3.SlotID, ids)
	}
}

func TestPIP213PIP214CanceledContextAbortsMutations(t *testing.T) {
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	// InitVault with canceled ctx must fail without initializing store.
	svcNew, err := NewService(t.TempDir(), hwunlock.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svcNew.InitVault(canceledCtx, vault.InitOptions{
		Username: "alice",
		Password: "StrongMasterPass#2026!",
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("PI-P2-14: expected InitVault to return context.Canceled, got %v", err)
	}
	if st, err := svcNew.Status(); err != nil || st.Initialized {
		t.Fatalf("PI-P2-14: canceled InitVault must not initialize vault: %+v err=%v", st, err)
	}

	// RecoverWithOfflineKey and ExportBackup with canceled ctx must fail without mutating or creating output.
	svc, initRes, _, _ := initTestService(t)
	if _, err := svc.RecoverWithOfflineKey(canceledCtx, vault.OfflineRecoveryOptions{
		OfflineRecoveryKey: initRes.OfflineRecoveryKey,
		NewPassword:        "NewStrongPass#2026!",
		RotateRecoveryKey:  true,
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("PI-P2-14: expected RecoverWithOfflineKey to return context.Canceled, got %v", err)
	}

	outBak := filepath.Join(t.TempDir(), "should-not-exist.mygogpg")
	code, _ := totp.GenerateCode(initRes.TOTPSecret, time.Now().UTC())
	if _, err := svc.ExportBackup(canceledCtx, backup.ExportOptions{
		Password:           "StrongMasterPass#2026!",
		TOTPCode:           code,
		OfflineRecoveryKey: initRes.OfflineRecoveryKey,
		OutputPath:         outBak,
		Overwrite:          false,
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("PI-P2-13: expected ExportBackup to return context.Canceled, got %v", err)
	}
	if _, err := os.Stat(outBak); !os.IsNotExist(err) {
		t.Fatalf("PI-P2-13: canceled ExportBackup must not create backup file: %v", err)
	}
}

func TestPIP215UnlockReturnsNilPayloadAndRootKey(t *testing.T) {
	ctx := context.Background()
	svc, initRes, hw, _ := initTestService(t)

	slot, err := svc.EnrollHardwareSlot(ctx, hw.Kind(), "Test HW")
	if err != nil {
		t.Fatal(err)
	}
	svc.Lock()

	code, err := totp.GenerateCode(initRes.TOTPSecret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	pwRes, err := svc.UnlockPassword("alice", "StrongMasterPass#2026!", code)
	if err != nil {
		t.Fatal(err)
	}
	if pwRes.RootKey != nil || pwRes.Payload != nil {
		t.Fatalf("PI-P2-15: UnlockPassword returned non-nil sensitive fields: rootKey=%v payload=%v", pwRes.RootKey != nil, pwRes.Payload != nil)
	}

	svc.Lock()
	hwRes, err := svc.UnlockHardware(ctx, slot.SlotID, "unlock test")
	if err != nil {
		t.Fatal(err)
	}
	if hwRes.RootKey != nil || hwRes.Payload != nil {
		t.Fatalf("PI-P2-15: UnlockHardware returned non-nil sensitive fields: rootKey=%v payload=%v", hwRes.RootKey != nil, hwRes.Payload != nil)
	}
}
