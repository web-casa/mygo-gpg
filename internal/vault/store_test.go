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

func TestVaultPolicyV3FieldByFieldTamperingAndHighWaterIntegrity(t *testing.T) {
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
		Username: "policy-user",
		Password: "PolicyPassword#2026!",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(initRes.RootKey)

	mockHW := hwunlock.NewMockProvider(hwunlock.TrustTierHardware)
	reg := hwunlock.NewRegistry(mockHW)
	_, hwSum, err := store.EnrollHardwareSlot(context.Background(), reg, mockHW.Kind(), "HW Key", initRes.RootKey)
	if err != nil {
		t.Fatal(err)
	}
	// Enable HighSecurityPerOp so we can also test tampering it to false.
	_, _, err = store.MutatePayloadWithRegistry(initRes.RootKey, 0, reg, func(state *State, _ *VaultPayload) error {
		state.Settings.HighSecurityPerOp = true
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// Verify RotateRecoveryCodes purges old generations immediately.
	if err := os.MkdirAll(filepath.Join(vdir, "generations", "gen-00000001"), 0o700); err != nil {
		t.Fatal(err)
	}
	snap, _, newOffline, err := store.RotateRecoveryCodes(initRes.RootKey, true)
	if err != nil {
		t.Fatalf("RotateRecoveryCodes failed: %v", err)
	}
	if newOffline == "" {
		t.Fatalf("expected new offline recovery key")
	}
	if entries, _ := os.ReadDir(filepath.Join(vdir, "generations")); len(entries) != 1 || entries[0].Name() != snap.Pointer.Generation {
		t.Fatalf("expected RotateRecoveryCodes to purge prior generations, remaining: %d", len(entries))
	}

	// Capture pristine files of current generation + CURRENT + highwater.json.
	curPtrBytes, _ := os.ReadFile(store.currentPath())
	hwBytes, _ := os.ReadFile(store.highWaterPath())
	statePath := filepath.Join(snap.GenDir, "state.json")
	idxPath := filepath.Join(snap.GenDir, "index.json")
	manPath := filepath.Join(snap.GenDir, "manifest.json")
	origState, _ := os.ReadFile(statePath)
	origIdx, _ := os.ReadFile(idxPath)
	origMan, _ := os.ReadFile(manPath)

	restore := func() {
		_ = os.WriteFile(store.currentPath(), curPtrBytes, 0o600)
		_ = os.WriteFile(store.highWaterPath(), hwBytes, 0o600)
		_ = os.WriteFile(statePath, origState, 0o600)
		_ = os.WriteFile(idxPath, origIdx, 0o600)
		_ = os.WriteFile(manPath, origMan, 0o600)
	}

	rewriteWithManifest := func(st State, idx VaultIndex, ptr CurrentPointer) {
		sb, err := json.MarshalIndent(st, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		ib, err := json.MarshalIndent(idx, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		pb, err := json.MarshalIndent(ptr, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		var man GenerationManifest
		if err := json.Unmarshal(origMan, &man); err != nil {
			t.Fatal(err)
		}
		man.KeyEpoch = ptr.KeyEpoch
		man.CommitSeq = ptr.CommitSeq
		man.Files["state.json"] = FileDigest{SHA256: crypto.SHA256Hex(sb), Size: int64(len(sb))}
		man.Files["index.json"] = FileDigest{SHA256: crypto.SHA256Hex(ib), Size: int64(len(ib))}
		mb, err := json.MarshalIndent(man, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(store.currentPath(), pb, 0o600)
		_ = os.WriteFile(statePath, sb, 0o600)
		_ = os.WriteFile(idxPath, ib, 0o600)
		_ = os.WriteFile(manPath, mb, 0o600)
	}

	// Field-by-field policy-v3 tampering with recomputed manifest MUST fail AEAD decryption.
	tamperCases := []struct {
		name  string
		apply func(st *State, idx *VaultIndex, ptr *CurrentPointer)
	}{
		{"PasswordSlot", func(st *State, _ *VaultIndex, _ *CurrentPointer) {
			st.PasswordSlot.Salt = "AAAA" + st.PasswordSlot.Salt
		}},
		{"RecoverySlot", func(st *State, _ *VaultIndex, _ *CurrentPointer) {
			st.RecoverySlot.Salt = "AAAA" + st.RecoverySlot.Salt
		}},
		{"RecoveryKeyHint", func(st *State, _ *VaultIndex, _ *CurrentPointer) {
			st.RecoveryKeyHint = "...DEADBEEF"
		}},
		{"HighSecurityPerOp", func(st *State, idx *VaultIndex, _ *CurrentPointer) {
			st.Settings.HighSecurityPerOp = false
			idx.Settings.HighSecurityPerOp = false
		}},
		{"HardwareSlots", func(st *State, _ *VaultIndex, _ *CurrentPointer) {
			if len(st.HardwareSlots) > 0 {
				st.HardwareSlots[0].CredentialID = "forged-cred-id"
			}
		}},
		{"KeyEpoch", func(st *State, idx *VaultIndex, ptr *CurrentPointer) {
			st.KeyEpoch++
			idx.KeyEpoch++
			ptr.KeyEpoch++
		}},
		{"CommitSeq", func(_ *State, idx *VaultIndex, ptr *CurrentPointer) {
			idx.CommitSeq++
			ptr.CommitSeq++
		}},
	}

	for _, tc := range tamperCases {
		t.Run("tamper-"+tc.name, func(t *testing.T) {
			defer restore()
			st := snap.State
			st.HardwareSlots = append([]hwunlock.HardwareSlot(nil), snap.State.HardwareSlots...)
			idx := snap.Index
			ptr := snap.Pointer
			tc.apply(&st, &idx, &ptr)
			rewriteWithManifest(st, idx, ptr)
			if _, _, err := store.DecryptPayload(initRes.RootKey); err == nil {
				t.Fatalf("tampering %s with recomputed manifest MUST fail decryption", tc.name)
			}
		})
	}

	// Direct manifest.json KeyEpoch/CommitSeq tamper (without touching CURRENT) fails header check.
	t.Run("manifest-header-mismatch", func(t *testing.T) {
		defer restore()
		var man GenerationManifest
		_ = json.Unmarshal(origMan, &man)
		man.CommitSeq++
		mb, _ := json.MarshalIndent(man, "", "  ")
		_ = os.WriteFile(manPath, mb, 0o600)
		if _, _, err := store.DecryptPayload(initRes.RootKey); err == nil {
			t.Fatalf("expected tampered manifest.json CommitSeq to fail")
		}
	})

	// High-water mark tampering, downgrading, HMAC forgery, corruption, vault_id mismatch MUST fail.
	t.Run("highwater-tamper-and-forge", func(t *testing.T) {
		var origHW highWaterMark
		if err := json.Unmarshal(hwBytes, &origHW); err != nil {
			t.Fatal(err)
		}

		// Downgrade commit_seq keeping old tag.
		t.Run("downgrade-seq", func(t *testing.T) {
			defer restore()
			hw := origHW
			hw.CommitSeq = 1
			b, _ := json.Marshal(hw)
			_ = os.WriteFile(store.highWaterPath(), b, 0o600)
			if _, _, err := store.DecryptPayload(initRes.RootKey); err == nil {
				t.Fatalf("expected downgraded highwater.json commit_seq to fail")
			}
		})

		// Forged HMAC tag.
		t.Run("forged-hmac", func(t *testing.T) {
			defer restore()
			hw := origHW
			hw.Tag = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
			b, _ := json.Marshal(hw)
			_ = os.WriteFile(store.highWaterPath(), b, 0o600)
			if _, _, err := store.DecryptPayload(initRes.RootKey); err == nil {
				t.Fatalf("expected forged highwater.json HMAC tag to fail")
			}
		})

		// Corrupted JSON.
		t.Run("corrupted-json", func(t *testing.T) {
			defer restore()
			_ = os.WriteFile(store.highWaterPath(), []byte("{not-valid-json"), 0o600)
			if _, _, err := store.DecryptPayload(initRes.RootKey); err == nil {
				t.Fatalf("expected corrupted highwater.json to fail")
			}
		})

		// Wrong vault_id.
		t.Run("wrong-vault-id", func(t *testing.T) {
			defer restore()
			hw := origHW
			hw.VaultID = "00000000-0000-4000-8000-000000000099"
			b, _ := json.Marshal(hw)
			_ = os.WriteFile(store.highWaterPath(), b, 0o600)
			if _, _, err := store.DecryptPayload(initRes.RootKey); err == nil {
				t.Fatalf("expected mismatched vault_id in highwater.json to fail")
			}
		})

		// KeyEpoch 0 forged.
		t.Run("forged-epoch-zero", func(t *testing.T) {
			defer restore()
			hw := origHW
			hw.KeyEpoch = 0
			b, _ := json.Marshal(hw)
			_ = os.WriteFile(store.highWaterPath(), b, 0o600)
			if _, _, err := store.DecryptPayload(initRes.RootKey); err == nil {
				t.Fatalf("expected forged key_epoch=0 in highwater.json to fail")
			}
		})

		// Deleted highwater.json: documents local defense-in-depth behavior (allowed as missing file).
		t.Run("deleted-highwater-allowed-for-legacy-compat", func(t *testing.T) {
			defer restore()
			if err := os.Remove(store.highWaterPath()); err != nil {
				t.Fatal(err)
			}
			if _, _, err := store.DecryptPayload(initRes.RootKey); err != nil {
				t.Fatalf("expected missing highwater.json to be tolerated for legacy compatibility, got %v", err)
			}
		})
	})

	// HighSecurityPerOp requires hwAuthorized=true for ChangePassword(rotateRootKey=true).
	if _, _, _, _, err := store.ChangePassword("PolicyPassword#2026!", "NewPolicyPass#2026!", true, "", false); err == nil {
		t.Fatalf("expected ChangePassword with rotateRootKey=true without hwAuthorized to fail in high-sec mode")
	}

	// RemoveHardwareSlot with compromised=true rotates rootKey (epoch++), invalidates slots, and purges old gens.
	if err := os.MkdirAll(filepath.Join(vdir, "generations", "gen-00000002"), 0o700); err != nil {
		t.Fatal(err)
	}
	rotSnap, newRoot, genRec, inv, err := store.RemoveHardwareSlot(context.Background(), reg, hwSum.SlotID, initRes.RootKey, true, "PolicyPassword#2026!")
	if err != nil {
		t.Fatalf("RemoveHardwareSlot compromised failed: %v", err)
	}
	defer crypto.ZeroBytes(newRoot)
	if rotSnap.State.KeyEpoch != 2 || len(inv) != 1 || genRec == "" {
		t.Fatalf("unexpected compromised removal result: epoch=%d inv=%v recEmpty=%t", rotSnap.State.KeyEpoch, inv, genRec == "")
	}
	if entries, _ := os.ReadDir(filepath.Join(vdir, "generations")); len(entries) != 1 || entries[0].Name() != rotSnap.Pointer.Generation {
		t.Fatalf("expected RemoveHardwareSlot to purge prior generations, remaining: %d", len(entries))
	}

	// Legitimate crash-recovery window: stale highwater.json from epoch 1 with old HMAC is allowed at epoch 2.
	if err := os.WriteFile(store.highWaterPath(), hwBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.DecryptPayload(newRoot); err != nil {
		t.Fatalf("expected stale lower-epoch highwater.json to be allowed after epoch rotation: %v", err)
	}

	// Non-compromised RemoveHardwareSlot also purges prior generations immediately.
	_, hw2, err := store.EnrollHardwareSlot(context.Background(), reg, mockHW.Kind(), "HW Key 2", newRoot)
	if err != nil {
		t.Fatal(err)
	}
	afterRm, _, _, _, err := store.RemoveHardwareSlot(context.Background(), reg, hw2.SlotID, newRoot, false, "")
	if err != nil {
		t.Fatalf("non-compromised RemoveHardwareSlot failed: %v", err)
	}
	if entries, _ := os.ReadDir(filepath.Join(vdir, "generations")); len(entries) != 1 || entries[0].Name() != afterRm.Pointer.Generation {
		t.Fatalf("expected non-compromised RemoveHardwareSlot to purge prior generations, remaining: %d", len(entries))
	}

	// ReplaceFromRestore rejects key_epoch downgrade.
	downgraded := afterRm.State
	downgraded.KeyEpoch = 1
	if _, err := store.ReplaceFromRestore(downgraded, VaultPayload{}, newRoot); err == nil {
		t.Fatalf("expected ReplaceFromRestore to reject key_epoch downgrade")
	}

	// ChangePassword with rotateRootKey=true and wrong existingRecoveryKey fails.
	if _, _, _, _, err := store.ChangePassword("PolicyPassword#2026!", "AnotherPass#2026!", true, "WRONG-KEY", true); err == nil {
		t.Fatalf("expected ChangePassword with wrong existingRecoveryKey to fail")
	}

	// ChangePassword with rotateRootKey=true reusing valid existingRecoveryKey succeeds.
	cpSnap, finalRoot, emittedRec, _, err := store.ChangePassword("PolicyPassword#2026!", "FinalPolicyPass#2026!", true, genRec, true)
	if err != nil {
		t.Fatalf("ChangePassword reusing valid existingRecoveryKey failed: %v", err)
	}
	defer crypto.ZeroBytes(finalRoot)
	if cpSnap.State.KeyEpoch != 3 || emittedRec != "" {
		t.Fatalf("expected epoch=3 and reused recovery key (emitted=''), got epoch=%d emitted=%q", cpSnap.State.KeyEpoch, emittedRec)
	}

	// Symlink guard on vault files (e.g. manifest.json).
	manFile := filepath.Join(cpSnap.GenDir, "manifest.json")
	tmpBackup := filepath.Join(t.TempDir(), "manifest.json")
	b, _ := os.ReadFile(manFile)
	_ = os.WriteFile(tmpBackup, b, 0o600)
	_ = os.Remove(manFile)
	_ = os.Symlink(tmpBackup, manFile)
	if _, err := store.ReadSnapshot(); err == nil {
		t.Fatalf("expected symlinked manifest.json to be rejected")
	}
}

func TestVaultEdgeCasesSettingsRestoreAndErrors(t *testing.T) {
	// Standalone Store path (outside vaults/<id>) uses .lock and .deleted inside vaultDir.
	vaultID, err := crypto.NewUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	standaloneDir := filepath.Join(t.TempDir(), "standalone-vault")
	store, err := NewStore(vaultID, standaloneDir)
	if err != nil {
		t.Fatal(err)
	}
	if store.VaultID() != vaultID || store.Dir() != standaloneDir {
		t.Fatalf("unexpected VaultID/Dir: %q %q", store.VaultID(), store.Dir())
	}
	if store.AuditPath() != filepath.Join(standaloneDir, "audit.log") {
		t.Fatalf("unexpected AuditPath: %q", store.AuditPath())
	}
	if store.LockPath() != filepath.Join(standaloneDir, ".lock") {
		t.Fatalf("unexpected standalone LockPath: %q", store.LockPath())
	}

	// Init validation guards.
	if _, err := store.Init(InitOptions{Username: "  ", Password: "ValidPassword#2026!"}); err == nil {
		t.Fatalf("expected empty username to fail Init")
	}
	if _, err := store.Init(InitOptions{Username: "u", Password: "short"}); err == nil {
		t.Fatalf("expected short password to fail Init")
	}
	// Init with extreme settings exercises sanitizeSettings clamping.
	extreme := VaultSettings{
		HighSecurityPerOp:     true, // forced false on Init
		AutoLockMinutes:       9999,
		ClipboardClearSeconds: 9999,
		ExpiryWarnDays:        9999,
		Language:              "fr-FR",
	}
	initRes, err := store.Init(InitOptions{
		Username: "edge-user",
		Password: "EdgePassword#2026!",
		Settings: &extreme,
	})
	if err != nil {
		t.Fatalf("Init with extreme settings failed: %v", err)
	}
	defer crypto.ZeroBytes(initRes.RootKey)
	gotSet := initRes.Snapshot.State.Settings
	if gotSet.HighSecurityPerOp || gotSet.AutoLockMinutes != 1440 || gotSet.ClipboardClearSeconds != 600 || gotSet.ExpiryWarnDays != 365 || gotSet.Language != "" {
		t.Fatalf("unexpected clamped settings: %+v", gotSet)
	}
	// Re-Init fails with ErrVaultAlreadyExists.
	if _, err := store.Init(InitOptions{Username: "edge-user", Password: "EdgePassword#2026!"}); err != ErrVaultAlreadyExists {
		t.Fatalf("expected ErrVaultAlreadyExists, got %v", err)
	}

	// Lower-bound sanitizeSettings clamping.
	if low := sanitizeSettings(VaultSettings{AutoLockMinutes: -5, ClipboardClearSeconds: -1, ExpiryWarnDays: -1, Language: "en-US"}); low.AutoLockMinutes != 0 || low.ClipboardClearSeconds != defaultClipClearSecs || low.ExpiryWarnDays != defaultExpiryWarnDays || low.Language != "en-US" {
		t.Fatalf("unexpected lower-clamped settings: %+v", low)
	}

	// parseGenSeq invalid cases.
	if _, ok := parseGenSeq("notgen-1"); ok {
		t.Fatalf("expected invalid prefix to fail parseGenSeq")
	}
	if _, ok := parseGenSeq("gen-abc"); ok {
		t.Fatalf("expected non-numeric suffix to fail parseGenSeq")
	}

	// UnlockWithPassword error branches.
	if _, err := store.UnlockWithPassword("wrong-user", "EdgePassword#2026!", "000000"); err != ErrInvalidCredentials {
		t.Fatalf("expected ErrInvalidCredentials for wrong username, got %v", err)
	}
	if _, err := store.UnlockWithPassword("edge-user", "WrongPassword#2026!", "000000"); err != ErrInvalidCredentials {
		t.Fatalf("expected ErrInvalidCredentials for wrong password, got %v", err)
	}
	if _, err := store.UnlockWithPassword("edge-user", "EdgePassword#2026!", "000000"); err != ErrInvalidSecondFactor {
		t.Fatalf("expected ErrInvalidSecondFactor for wrong code, got %v", err)
	}

	// CommitTOTP error and success.
	if _, err := store.CommitTOTP(initRes.RootKey, 0, initRes.TOTPSecret, "000000"); err == nil {
		t.Fatalf("expected CommitTOTP with invalid code to fail")
	}
	code, err := totp.GenerateCode(initRes.TOTPSecret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CommitTOTP(initRes.RootKey, 0, initRes.TOTPSecret, code); err != nil {
		t.Fatalf("CommitTOTP valid failed: %v", err)
	}

	// ChangePassword short new password and wrong current password.
	if _, _, _, _, err := store.ChangePassword("EdgePassword#2026!", "short", false, "", false); err == nil {
		t.Fatalf("expected short new password to fail ChangePassword")
	}
	if _, _, _, _, err := store.ChangePassword("WrongCurrent#2026!", "NewValidPass#2026!", false, "", false); err != ErrInvalidCredentials {
		t.Fatalf("expected ErrInvalidCredentials for wrong current password, got %v", err)
	}

	// UnlockWithHardware with no enrolled slots.
	mockHW := hwunlock.NewMockProvider(hwunlock.TrustTierHardware)
	reg := hwunlock.NewRegistry(mockHW)
	if _, err := store.UnlockWithHardware(context.Background(), reg, "", "test", false); err != ErrSlotNotFound {
		t.Fatalf("expected ErrSlotNotFound when no hardware slot exists, got %v", err)
	}
	if _, err := store.UnlockWithHardware(context.Background(), reg, "", "test", true); err != hwunlock.ErrHighSecTierRequired {
		t.Fatalf("expected ErrHighSecTierRequired when no hardware slot exists, got %v", err)
	}
	// RemoveHardwareSlot missing slot.
	if _, _, _, _, err := store.RemoveHardwareSlot(context.Background(), reg, "no-such-slot", initRes.RootKey, false, ""); err != ErrSlotNotFound {
		t.Fatalf("expected ErrSlotNotFound, got %v", err)
	}

	// RecoverWithOfflineKey validation errors and ResetTOTP=true success.
	if _, err := store.RecoverWithOfflineKey(OfflineRecoveryOptions{OfflineRecoveryKey: "", NewPassword: "NewRecovered#2026!"}); err == nil {
		t.Fatalf("expected empty recovery key error")
	}
	if _, err := store.RecoverWithOfflineKey(OfflineRecoveryOptions{OfflineRecoveryKey: initRes.OfflineRecoveryKey, NewPassword: "short"}); err == nil {
		t.Fatalf("expected short password error")
	}
	if _, err := store.RecoverWithOfflineKey(OfflineRecoveryOptions{OfflineRecoveryKey: "AAAA-BBBB-CCCC-DDDD", NewPassword: "NewRecovered#2026!"}); err != ErrInvalidCredentials {
		t.Fatalf("expected ErrInvalidCredentials for wrong recovery key, got %v", err)
	}
	recRes, err := store.RecoverWithOfflineKey(OfflineRecoveryOptions{
		OfflineRecoveryKey: initRes.OfflineRecoveryKey,
		NewPassword:        "NewRecovered#2026!",
		RotateRecoveryKey:  true,
		ResetTOTP:          true,
	})
	if err != nil {
		t.Fatalf("RecoverWithOfflineKey with ResetTOTP failed: %v", err)
	}
	defer crypto.ZeroBytes(recRes.RootKey)
	if recRes.NewTOTPSecret == "" || len(recRes.NewRecoveryCodes) != 8 || recRes.NewRecoveryKey == "" {
		t.Fatalf("expected rotated TOTP, 8 recovery codes, and new offline recovery key")
	}

	// ReplaceFromRestore into a brand-new vault succeeds, and higher-epoch restore purges old gens.
	freshID, _ := crypto.NewUUIDv4()
	freshStore, err := NewStore(freshID, filepath.Join(t.TempDir(), "fresh"))
	if err != nil {
		t.Fatal(err)
	}
	rSnap, err := freshStore.ReplaceFromRestore(recRes.Snapshot.State, VaultPayload{}, recRes.RootKey)
	if err != nil {
		t.Fatalf("ReplaceFromRestore into fresh vault failed: %v", err)
	}
	if rSnap.Pointer.CommitSeq != 1 || rSnap.State.VaultID != freshID {
		t.Fatalf("unexpected fresh restore snapshot: %+v", rSnap.Pointer)
	}
	higher := rSnap.State
	higher.KeyEpoch++
	rSnap2, err := freshStore.ReplaceFromRestore(higher, VaultPayload{}, recRes.RootKey)
	if err != nil || rSnap2.Pointer.CommitSeq != 2 {
		t.Fatalf("higher-epoch ReplaceFromRestore failed: err=%v snap=%+v", err, rSnap2)
	}

	// Corrupt CURRENT pointer cases.
	origCur, _ := os.ReadFile(freshStore.currentPath())
	_ = os.WriteFile(freshStore.currentPath(), []byte("{bad"), 0o600)
	if _, err := freshStore.ReadSnapshot(); err == nil {
		t.Fatalf("expected corrupt CURRENT JSON to fail")
	}
	badPtr := rSnap2.Pointer
	badPtr.VaultID = vaultID
	b, _ := json.Marshal(badPtr)
	_ = os.WriteFile(freshStore.currentPath(), b, 0o600)
	if _, err := freshStore.ReadSnapshot(); err == nil {
		t.Fatalf("expected CURRENT vault_id mismatch to fail")
	}
	badPtr = rSnap2.Pointer
	badPtr.Generation = "../escape"
	b, _ = json.Marshal(badPtr)
	_ = os.WriteFile(freshStore.currentPath(), b, 0o600)
	if _, err := freshStore.ReadSnapshot(); err == nil {
		t.Fatalf("expected invalid generation name to fail")
	}
	_ = os.WriteFile(freshStore.currentPath(), origCur, 0o600)
}
