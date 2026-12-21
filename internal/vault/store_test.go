package vault

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/web-casa/mygo-gpg/internal/crypto"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
)

func TestProfilesStableUUIDRenameAndDelete(t *testing.T) {
	ps, err := NewProfileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p1, err := ps.Create("Work Signing", "shield", "blue", true)
	if err != nil {
		t.Fatal(err)
	}
	origDir, err := ps.VaultDir(p1.ID)
	if err != nil {
		t.Fatal(err)
	}
	renamed, err := ps.Rename(p1.ID, "Release Prod", "key", "emerald")
	if err != nil {
		t.Fatal(err)
	}
	if renamed.ID != p1.ID || renamed.Name != "Release Prod" {
		t.Fatalf("unexpected rename result: %+v", renamed)
	}
	afterDir, _ := ps.VaultDir(renamed.ID)
	if afterDir != origDir {
		t.Fatalf("vault UUID directory changed on rename: %s vs %s", origDir, afterDir)
	}
	if _, err := ps.Delete("Release Prod"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(origDir); !os.IsNotExist(err) {
		t.Fatalf("expected vault directory to be deleted")
	}
}

func TestStoreImmutableGenerationsRecoveryHardwareAndTamper(t *testing.T) {
	ps, err := NewProfileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	prof, err := ps.EnsureDefault()
	if err != nil {
		t.Fatal(err)
	}
	vdir, err := ps.VaultDir(prof.ID)
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(prof.ID, vdir)
	if err != nil {
		t.Fatal(err)
	}

	initRes, err := store.Init(InitOptions{
		Username: "release-bot",
		Password: "MasterPassword#2026!",
	})
	if err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	defer crypto.ZeroBytes(initRes.RootKey)

	if initRes.Snapshot.Pointer.CommitSeq != 1 || initRes.Snapshot.State.KeyEpoch != 1 {
		t.Fatalf("unexpected initial seq/epoch: %+v", initRes.Snapshot.Pointer)
	}

	// Simulate an interrupted uncommitted orphan generation dir gen-00000002 from a prior crash.
	orphanDir := filepath.Join(vdir, "generations", "gen-00000002")
	if err := os.MkdirAll(orphanDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(orphanDir, "state.json"), []byte("corrupt-partial"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Unlock with single-use recovery code should cleanly replace orphan gen-00000002 and mark code used.
	recCode := initRes.RecoveryCodes[0]
	unlockRes, err := store.UnlockWithPassword("release-bot", "MasterPassword#2026!", recCode)
	if err != nil {
		t.Fatalf("UnlockWithPassword with recovery code failed: %v", err)
	}
	crypto.ZeroBytes(unlockRes.RootKey)
	if !unlockRes.UsedRecoveryCode || unlockRes.RemainingCodes != 7 || unlockRes.Snapshot.Pointer.CommitSeq != 2 {
		t.Fatalf("unexpected recovery unlock result: used=%t rem=%d seq=%d", unlockRes.UsedRecoveryCode, unlockRes.RemainingCodes, unlockRes.Snapshot.Pointer.CommitSeq)
	}

	// Replaying the consumed recovery code MUST fail.
	if _, err := store.UnlockWithPassword("release-bot", "MasterPassword#2026!", recCode); err == nil {
		t.Fatalf("expected replayed recovery code to be rejected")
	}

	// Hardware slot trust tier enforcement: convenience slot cannot enable HighSecurityPerOp.
	mockConv := hwunlock.NewMockProvider(hwunlock.TrustTierOSConvenience)
	mockHW := hwunlock.NewMockProvider(hwunlock.TrustTierHardware)
	reg := hwunlock.NewRegistry(mockConv, mockHW)

	if _, _, err := store.EnrollHardwareSlot(context.Background(), reg, mockConv.Kind(), "OS Keychain", initRes.RootKey); err != nil {
		t.Fatalf("enroll convenience slot failed: %v", err)
	}
	if _, _, err := store.MutatePayload(initRes.RootKey, 0, func(state *State, _ *VaultPayload) error {
		state.Settings.HighSecurityPerOp = true
		return nil
	}); err == nil {
		t.Fatalf("expected HighSecurityPerOp to be rejected when only OS-convenience slot exists")
	}

	// Enroll genuine hardware-tier slot and enable HighSecurityPerOp.
	_, hwSum, err := store.EnrollHardwareSlot(context.Background(), reg, mockHW.Kind(), "Touch ID SE", initRes.RootKey)
	if err != nil {
		t.Fatalf("enroll hardware slot failed: %v", err)
	}
	if _, _, err := store.MutatePayload(initRes.RootKey, 0, func(state *State, _ *VaultPayload) error {
		state.Settings.HighSecurityPerOp = true
		return nil
	}); err != nil {
		t.Fatalf("enabling HighSecurityPerOp with hardware slot failed: %v", err)
	}

	// UnlockWithHardware with requireHardwareTier=true must reject convenience slot explicitly.
	if _, err := store.UnlockWithHardware(context.Background(), reg, "OS Keychain", "test", true); err == nil {
		t.Fatalf("expected convenience slot to be rejected for high-sec unlock")
	}
	hwUnlock, err := store.UnlockWithHardware(context.Background(), reg, hwSum.SlotID, "test", true)
	if err != nil {
		t.Fatalf("hardware unlock failed: %v", err)
	}
	crypto.ZeroBytes(hwUnlock.RootKey)

	// Removing last hardware slot while HighSecurityPerOp=true without compromised rotation must fail.
	if _, _, _, _, err := store.RemoveHardwareSlot(context.Background(), reg, hwSum.SlotID, initRes.RootKey, false, ""); err == nil {
		t.Fatalf("expected removal of last hardware slot while HighSecurityPerOp=true to fail")
	}

	// Optimistic concurrency guard on CommitTOTP.
	code, err := totp.GenerateCode(initRes.TOTPSecret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CommitTOTP(initRes.RootKey, 1, initRes.TOTPSecret, code); err != ErrConflict {
		t.Fatalf("expected ErrConflict for stale commitSeq, got %v", err)
	}

	// Offline recovery MUST rotate rootKey (keyEpoch++), invalidate all old hardware slots,
	// and purge all prior key_epoch generation directories from disk!
	recOut, err := store.RecoverWithOfflineKey(OfflineRecoveryOptions{
		OfflineRecoveryKey: initRes.OfflineRecoveryKey,
		NewPassword:        "RecoveredMaster#2026!",
		RotateRecoveryKey:  true,
	})
	if err != nil {
		t.Fatalf("RecoverWithOfflineKey failed: %v", err)
	}
	defer crypto.ZeroBytes(recOut.RootKey)
	if recOut.Snapshot.State.KeyEpoch != 2 || len(recOut.InvalidatedHWSlots) != 2 || recOut.NewRecoveryKey == "" {
		t.Fatalf("expected epoch=2, 2 invalidated slots, new recovery key; got epoch=%d inv=%v", recOut.Snapshot.State.KeyEpoch, recOut.InvalidatedHWSlots)
	}
	genEntries, _ := os.ReadDir(filepath.Join(vdir, "generations"))
	if len(genEntries) != 1 || genEntries[0].Name() != recOut.Snapshot.Pointer.Generation {
		t.Fatalf("expected old key_epoch generations to be purged, remaining: %d", len(genEntries))
	}

	// Regression P1-1: Offline tampering of state.json (e.g. changing auto_lock_minutes OR HighSecurityPerOp)
	// EVEN IF manifest.json SHA-256 is recomputed MUST fail vault.enc AEAD authentication!
	statePath := filepath.Join(recOut.Snapshot.GenDir, "state.json")
	origStateBytes, _ := os.ReadFile(statePath)
	manPath := filepath.Join(recOut.Snapshot.GenDir, "manifest.json")
	origManBytes, _ := os.ReadFile(manPath)

	tamperedState := recOut.Snapshot.State
	tamperedState.Settings.AutoLockMinutes = 0 // attempted disable of auto-lock offline
	tamperedStateBytes, _ := json.MarshalIndent(tamperedState, "", "  ")
	_ = os.WriteFile(statePath, tamperedStateBytes, 0o600)
	var man GenerationManifest
	_ = json.Unmarshal(origManBytes, &man)
	man.Files["state.json"] = FileDigest{SHA256: crypto.SHA256Hex(tamperedStateBytes), Size: int64(len(tamperedStateBytes))}
	newManBytes, _ := json.MarshalIndent(man, "", "  ")
	_ = os.WriteFile(manPath, newManBytes, 0o600)

	if _, _, err := store.DecryptPayload(recOut.RootKey); err == nil {
		t.Fatalf("CRITICAL Pi P1-1: tampered auto_lock_minutes with recomputed manifest passed vault.enc AEAD!")
	}
	// Restore clean state.json & manifest.json before continuing.
	_ = os.WriteFile(statePath, origStateBytes, 0o600)
	_ = os.WriteFile(manPath, origManBytes, 0o600)

	// Old password must fail after recovery.
	if _, err := store.UnlockWithPassword("release-bot", "MasterPassword#2026!", code); err == nil {
		t.Fatalf("expected old password to fail after offline recovery")
	}

	// Tampering with current generation's index.json MUST be caught by manifest verification,
	// AND ReplaceFromRestore MUST refuse to overwrite an unreadable/corrupted existing vault!
	idxPath := filepath.Join(recOut.Snapshot.GenDir, "index.json")
	if err := os.WriteFile(idxPath, []byte(`{"tampered":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReadSnapshot(); err == nil {
		t.Fatalf("expected manifest integrity check to catch tampered index.json")
	}
	if _, err := store.ReplaceFromRestore(recOut.Snapshot.State, VaultPayload{}, recOut.RootKey); err == nil {
		t.Fatalf("expected ReplaceFromRestore to refuse overwriting corrupted unreadable vault")
	}
}

func TestVaultPolicyV3SlotSpliceHighSecPurgeAndAntiRollback(t *testing.T) {
	ps, err := NewProfileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	prof, err := ps.EnsureDefault()
	if err != nil {
		t.Fatal(err)
	}
	vdir, err := ps.VaultDir(prof.ID)
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(prof.ID, vdir)
	if err != nil {
		t.Fatal(err)
	}

	initRes, err := store.Init(InitOptions{
		Username: "sec-user",
		Password: "InitialPassword#2026!",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(initRes.RootKey)

	// Verify RootKey is omitted from JSON serialization.
	initJSON, err := json.Marshal(initRes)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(initJSON), "RootKey") {
		t.Fatalf("RootKey must not serialize to JSON: %s", string(initJSON))
	}

	// Capture old password_slot before ChangePassword.
	oldPasswordSlot := initRes.Snapshot.State.PasswordSlot

	// ChangePassword WITHOUT rotating rootKey MUST still purge prior generations and bind new slot via policy-v3.
	changedSnap, sameRoot, _, _, err := store.ChangePassword("InitialPassword#2026!", "RotatedPassword#2026!", false, "", false)
	if err != nil {
		t.Fatalf("ChangePassword failed: %v", err)
	}
	defer crypto.ZeroBytes(sameRoot)

	genEntries, err := os.ReadDir(filepath.Join(vdir, "generations"))
	if err != nil {
		t.Fatal(err)
	}
	if len(genEntries) != 1 || genEntries[0].Name() != changedSnap.Pointer.Generation {
		t.Fatalf("expected ChangePassword to purge prior generations, remaining: %d", len(genEntries))
	}

	// Test 1: Splicing old password_slot into current state.json with recomputed manifest MUST fail AEAD decryption!
	statePath := filepath.Join(changedSnap.GenDir, "state.json")
	manPath := filepath.Join(changedSnap.GenDir, "manifest.json")
	origStateBytes, _ := os.ReadFile(statePath)
	origManBytes, _ := os.ReadFile(manPath)

	splicedState := changedSnap.State
	splicedState.PasswordSlot = oldPasswordSlot
	splicedStateBytes, _ := json.MarshalIndent(splicedState, "", "  ")
	_ = os.WriteFile(statePath, splicedStateBytes, 0o600)
	var man GenerationManifest
	_ = json.Unmarshal(origManBytes, &man)
	man.Files["state.json"] = FileDigest{SHA256: crypto.SHA256Hex(splicedStateBytes), Size: int64(len(splicedStateBytes))}
	newManBytes, _ := json.MarshalIndent(man, "", "  ")
	_ = os.WriteFile(manPath, newManBytes, 0o600)

	if _, _, err := store.DecryptPayload(sameRoot); err == nil {
		t.Fatalf("BUG-003: splicing old password_slot with recomputed manifest passed AEAD decryption!")
	}
	_ = os.WriteFile(statePath, origStateBytes, 0o600)
	_ = os.WriteFile(manPath, origManBytes, 0o600)

	// Test 2: TOTP replay guard rejects same TOTP code within the same 30s window on vault.unlock.
	code, err := totp.GenerateCode(initRes.TOTPSecret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	uRes, err := store.UnlockWithPassword("sec-user", "RotatedPassword#2026!", code)
	if err != nil {
		t.Fatalf("first UnlockWithPassword with valid TOTP failed: %v", err)
	}
	crypto.ZeroBytes(uRes.RootKey)
	if _, err := store.UnlockWithPassword("sec-user", "RotatedPassword#2026!", code); err == nil {
		t.Fatalf("expected replayed TOTP code on vault.unlock to be rejected")
	}

	// Test 3: Enabling HighSecurityPerOp purges prior generations immediately.
	mockHW := hwunlock.NewMockProvider(hwunlock.TrustTierHardware)
	reg := hwunlock.NewRegistry(mockHW)
	if _, _, err := store.EnrollHardwareSlot(context.Background(), reg, mockHW.Kind(), "SE Key", sameRoot); err != nil {
		t.Fatal(err)
	}
	// Save prior CURRENT pointer & generation dir for rollback test afterwards.
	prevSnap, err := store.ReadSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	oldGenBackup := filepath.Join(t.TempDir(), prevSnap.Pointer.Generation)
	if err := os.Rename(prevSnap.GenDir, oldGenBackup); err != nil {
		t.Fatal(err)
	}
	// Copy it back so we can confirm HighSecurityPerOp purges it on disk.
	oldGenCopy, err := os.ReadDir(oldGenBackup)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(prevSnap.GenDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range oldGenCopy {
		b, _ := os.ReadFile(filepath.Join(oldGenBackup, f.Name()))
		_ = os.WriteFile(filepath.Join(prevSnap.GenDir, f.Name()), b, 0o600)
	}

	hsSnap, _, err := store.MutatePayloadWithRegistry(sameRoot, 0, reg, func(state *State, _ *VaultPayload) error {
		state.Settings.HighSecurityPerOp = true
		return nil
	})
	if err != nil {
		t.Fatalf("enabling HighSecurityPerOp failed: %v", err)
	}
	genEntries, _ = os.ReadDir(filepath.Join(vdir, "generations"))
	if len(genEntries) != 1 || genEntries[0].Name() != hsSnap.Pointer.Generation {
		t.Fatalf("BUG-003: enabling HighSecurityPerOp did not purge prior generations, remaining: %d", len(genEntries))
	}

	// Test 4: Rolling CURRENT back to a lower commit_seq when highwater.json records higher commit_seq MUST fail decryption!
	if err := os.MkdirAll(prevSnap.GenDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range oldGenCopy {
		b, _ := os.ReadFile(filepath.Join(oldGenBackup, f.Name()))
		_ = os.WriteFile(filepath.Join(prevSnap.GenDir, f.Name()), b, 0o600)
	}
	oldPtrBytes, _ := json.MarshalIndent(prevSnap.Pointer, "", "  ")
	if err := os.WriteFile(store.currentPath(), oldPtrBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.DecryptPayload(sameRoot); err == nil || !strings.Contains(err.Error(), "rollback") {
		t.Fatalf("BUG-003: expected rollback detection error when CURRENT rolled back below highwater.json, got %v", err)
	}

	// Test 5: Numeric generation sorting handles 8-digit vs 9-digit sequences properly.
	if seq, ok := parseGenSeq("gen-100000000"); !ok || seq != 100000000 {
		t.Fatalf("unexpected parseGenSeq result: %d %t", seq, ok)
	}
	genDir := filepath.Join(vdir, "generations")
	for _, name := range []string{"gen-00000010", "gen-00000099", "gen-99999999", "gen-100000000"} {
		_ = os.MkdirAll(filepath.Join(genDir, name), 0o700)
	}
	store.pruneOldGenerationsUnlocked("gen-100000000", false)
	if _, err := os.Stat(filepath.Join(genDir, "gen-100000000")); err != nil {
		t.Fatalf("expected highest numeric generation gen-100000000 to be retained")
	}
	if _, err := os.Stat(filepath.Join(genDir, "gen-00000010")); !os.IsNotExist(err) {
		t.Fatalf("expected oldest numeric generation gen-00000010 to be pruned")
	}
}
