package vault

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/web-casa/mygo-gpg/internal/crypto"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
)

func setupFlexibleRecoveryVault(t *testing.T, username, password string) (*Store, *InitResult, *hwunlock.Registry, *hwunlock.MockProvider, *hwunlock.MockProvider) {
	t.Helper()
	dir := t.TempDir()
	id, err := crypto.NewUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(id, filepath.Join(dir, "vault"))
	if err != nil {
		t.Fatal(err)
	}
	initRes, err := store.Init(InitOptions{
		Username: username,
		Password: password,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { crypto.ZeroBytes(initRes.RootKey) })

	hwProv := hwunlock.NewMockProvider(hwunlock.TrustTierHardware)
	convProv := hwunlock.NewMockProvider(hwunlock.TrustTierOSConvenience)
	reg := hwunlock.NewRegistry(hwProv, convProv)
	return store, initRes, reg, hwProv, convProv
}

func totpCodeNow(t *testing.T, secret string) string {
	t.Helper()
	code, err := totp.GenerateCode(secret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func TestRecoverWithHardwarePasswordResetAndTOTP(t *testing.T) {
	const oldPass = "OldMasterPass#2026!"
	const newPass = "NewMasterPass#2026!"
	store, initRes, reg, hwProv, _ := setupFlexibleRecoveryVault(t, "alice", oldPass)

	snapHW, hwSum, err := store.EnrollHardwareSlot(context.Background(), reg, hwProv.Kind(), "TouchID-1", initRes.RootKey)
	if err != nil {
		t.Fatal(err)
	}
	oldSlot := snapHW.State.HardwareSlots[0]

	// Also enroll a second hardware slot so we confirm ALL invalidated slots are cleaned up.
	if _, _, err := store.EnrollHardwareSlot(context.Background(), reg, hwProv.Kind(), "FIDO2-2", initRes.RootKey); err != nil {
		t.Fatal(err)
	}

	// Password reset + ResetTOTP without providing ExistingOfflineRecoveryKey ->
	// KeyEpoch++, fresh offline recovery key, old hardware slots cleaned, old password rejected.
	recRes, err := store.RecoverWithHardware(context.Background(), reg, HardwareRecoveryOptions{
		SlotID:      hwSum.SlotID,
		NewPassword: newPass,
		ResetTOTP:   true,
	})
	if err != nil {
		t.Fatalf("RecoverWithHardware password reset failed: %v", err)
	}
	defer crypto.ZeroBytes(recRes.RootKey)

	if recRes.Snapshot.State.KeyEpoch != snapHW.State.KeyEpoch+1 {
		t.Fatalf("expected KeyEpoch %d, got %d", snapHW.State.KeyEpoch+1, recRes.Snapshot.State.KeyEpoch)
	}
	if recRes.NewRecoveryKey == "" {
		t.Fatal("expected fresh offline recovery key to be issued when resetting password without existing offline key")
	}
	if recRes.NewTOTPSecret == "" || recRes.NewTOTPURL == "" || len(recRes.NewRecoveryCodes) != 8 {
		t.Fatalf("expected fresh TOTP and 8 recovery codes, got secret=%q url=%q codes=%d",
			recRes.NewTOTPSecret, recRes.NewTOTPURL, len(recRes.NewRecoveryCodes))
	}
	if len(recRes.InvalidatedHWSlots) != 2 || len(recRes.Snapshot.State.HardwareSlots) != 0 {
		t.Fatalf("expected 2 invalidated slots and 0 remaining, got invalidated=%v remaining=%d",
			recRes.InvalidatedHWSlots, len(recRes.Snapshot.State.HardwareSlots))
	}
	// Old hardware slot must be removed from provider.
	if _, err := hwProv.Unlock(context.Background(), store.VaultID(), snapHW.State.KeyEpoch, oldSlot, "test"); err == nil {
		t.Fatal("expected old hardware slot to be cleaned up from provider")
	}
	// Old password must fail; new password + new TOTP must succeed.
	if _, err := store.UnlockWithPassword("alice", oldPass, totpCodeNow(t, recRes.NewTOTPSecret)); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected old password rejected, got %v", err)
	}
	uRes, err := store.UnlockWithPassword("alice", newPass, totpCodeNow(t, recRes.NewTOTPSecret))
	if err != nil {
		t.Fatalf("expected new password + new TOTP unlock to succeed: %v", err)
	}
	crypto.ZeroBytes(uRes.RootKey)
}

func TestRecoverWithHardwareReuseExistingOfflineKey(t *testing.T) {
	const oldPass = "OldMasterPass#2026!"
	const newPass = "ReusedKeyPass#2026!"
	store, initRes, reg, hwProv, _ := setupFlexibleRecoveryVault(t, "alice", oldPass)

	if _, _, err := store.EnrollHardwareSlot(context.Background(), reg, hwProv.Kind(), "TouchID", initRes.RootKey); err != nil {
		t.Fatal(err)
	}

	// Wrong existing offline recovery key must fail.
	if _, err := store.RecoverWithHardware(context.Background(), reg, HardwareRecoveryOptions{
		NewPassword:                newPass,
		ExistingOfflineRecoveryKey: "AAAA-BBBB-CCCC-DDDD",
	}); err == nil {
		t.Fatal("expected wrong ExistingOfflineRecoveryKey to fail")
	}

	// Matching existing offline recovery key with RotateRecoveryKey=false keeps it without issuing a new one.
	recRes, err := store.RecoverWithHardware(context.Background(), reg, HardwareRecoveryOptions{
		NewPassword:                newPass,
		ExistingOfflineRecoveryKey: initRes.OfflineRecoveryKey,
		RotateRecoveryKey:          false,
	})
	if err != nil {
		t.Fatalf("RecoverWithHardware reusing offline key failed: %v", err)
	}
	defer crypto.ZeroBytes(recRes.RootKey)
	if recRes.NewRecoveryKey != "" {
		t.Fatalf("expected empty NewRecoveryKey when reusing verified offline key, got %q", recRes.NewRecoveryKey)
	}

	// Confirm the original offline recovery key still works on the new epoch.
	offRes, err := store.RecoverWithOfflineKey(OfflineRecoveryOptions{
		OfflineRecoveryKey: initRes.OfflineRecoveryKey,
		NewPassword:        "AfterOfflinePass#2026!",
	})
	if err != nil {
		t.Fatalf("expected original offline recovery key to remain valid: %v", err)
	}
	crypto.ZeroBytes(offRes.RootKey)
}

func TestRecoverWithHardwareTOTPOnlyPreservesCredentials(t *testing.T) {
	const pass = "KeepMyPassword#2026!"
	store, initRes, reg, hwProv, _ := setupFlexibleRecoveryVault(t, "alice", pass)

	snapHW, _, err := store.EnrollHardwareSlot(context.Background(), reg, hwProv.Kind(), "Passkey", initRes.RootKey)
	if err != nil {
		t.Fatal(err)
	}
	origEpoch := snapHW.State.KeyEpoch

	recRes, err := store.RecoverWithHardware(context.Background(), reg, HardwareRecoveryOptions{
		ResetTOTP: true,
	})
	if err != nil {
		t.Fatalf("TOTP-only hardware recovery failed: %v", err)
	}
	defer crypto.ZeroBytes(recRes.RootKey)

	if recRes.Snapshot.State.KeyEpoch != origEpoch {
		t.Fatalf("TOTP-only reset must keep KeyEpoch=%d, got %d", origEpoch, recRes.Snapshot.State.KeyEpoch)
	}
	if recRes.NewRecoveryKey != "" {
		t.Fatalf("TOTP-only reset must not rotate offline recovery key, got %q", recRes.NewRecoveryKey)
	}
	if len(recRes.Snapshot.State.HardwareSlots) != 1 {
		t.Fatalf("TOTP-only reset must keep hardware slots intact, got %d", len(recRes.Snapshot.State.HardwareSlots))
	}
	if len(recRes.NewRecoveryCodes) != 8 || recRes.NewTOTPSecret == initRes.TOTPSecret {
		t.Fatalf("expected fresh TOTP secret and 8 fresh recovery codes")
	}

	// Original password + NEW TOTP works; original password + OLD recovery code fails.
	if _, err := store.UnlockWithPassword("alice", pass, initRes.RecoveryCodes[0]); !errors.Is(err, ErrInvalidSecondFactor) {
		t.Fatalf("expected old recovery code rejected after TOTP reset, got %v", err)
	}
	uRes, err := store.UnlockWithPassword("alice", pass, totpCodeNow(t, recRes.NewTOTPSecret))
	if err != nil {
		t.Fatalf("expected original password + new TOTP unlock to succeed: %v", err)
	}
	crypto.ZeroBytes(uRes.RootKey)
}

func TestDisableHardwareRecoveryAndPolicyV5Tamper(t *testing.T) {
	const pass = "PolicyV5Pass#2026!"
	store, initRes, reg, hwProv, _ := setupFlexibleRecoveryVault(t, "alice", pass)

	if _, _, err := store.EnrollHardwareSlot(context.Background(), reg, hwProv.Kind(), "TouchID", initRes.RootKey); err != nil {
		t.Fatal(err)
	}

	// Verify legacy policy-v4 behavior when DisableHardwareRecovery == false.
	snapV4, err := store.ReadSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if snapV4.State.Settings.DisableHardwareRecovery || snapV4.Index.Settings.DisableHardwareRecovery {
		t.Fatal("expected DisableHardwareRecovery to default to false")
	}

	// Tamper v4 -> v5 (flip false -> true) with recomputed manifest -> MUST fail AEAD decryption!
	tState := snapV4.State
	tState.Settings.DisableHardwareRecovery = true
	tamperStateFile(t, snapV4, tState)
	if _, _, err := store.DecryptPayload(initRes.RootKey); err == nil {
		t.Fatal("expected flipping DisableHardwareRecovery false->true on policy-v4 vault to fail AEAD")
	}
	// Restore authentic state.json + manifest.json.
	tamperStateFile(t, snapV4, snapV4.State)
	if _, _, err := store.DecryptPayload(initRes.RootKey); err != nil {
		t.Fatalf("expected restored v4 state to decrypt: %v", err)
	}

	// Properly disable hardware recovery via MutatePayload (commits under policy-v5).
	snapV5, _, err := store.MutatePayload(initRes.RootKey, snapV4.Pointer.CommitSeq, func(st *State, _ *VaultPayload) error {
		st.Settings.DisableHardwareRecovery = true
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !snapV5.State.Settings.DisableHardwareRecovery || !snapV5.Index.Settings.DisableHardwareRecovery {
		t.Fatal("expected DisableHardwareRecovery=true in both state and index")
	}

	// RecoverWithHardware MUST return ErrHardwareRecoveryDisabled BEFORE invoking provider.Unlock!
	callsBefore := hwProv.UnlockCalls
	if _, err := store.RecoverWithHardware(context.Background(), reg, HardwareRecoveryOptions{
		NewPassword: "ShouldNeverWork#2026!",
	}); !errors.Is(err, ErrHardwareRecoveryDisabled) {
		t.Fatalf("expected ErrHardwareRecoveryDisabled, got %v", err)
	}
	if hwProv.UnlockCalls != callsBefore {
		t.Fatalf("expected zero hardware unlock prompts when disabled, got %d", hwProv.UnlockCalls-callsBefore)
	}

	// Tamper v5 -> v4 (flip DisableHardwareRecovery back to false / omit JSON field) + recomputed manifest -> MUST fail AEAD!
	rawMap := make(map[string]any)
	rawState, err := os.ReadFile(filepath.Join(snapV5.GenDir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(rawState, &rawMap); err != nil {
		t.Fatal(err)
	}
	settingsMap := rawMap["settings"].(map[string]any)
	delete(settingsMap, "disable_hardware_recovery")
	tamperedBytes, _ := json.MarshalIndent(rawMap, "", "  ")
	writeTamperedStateBytes(t, snapV5, tamperedBytes)
	if _, _, err := store.DecryptPayload(initRes.RootKey); err == nil {
		t.Fatal("expected stripping disable_hardware_recovery on policy-v5 vault to fail AEAD decryption")
	}
}

func TestRecoverWithHardwareRejectsConvenienceAndInvalidInputs(t *testing.T) {
	const pass = "RejectConvPass#2026!"
	store, initRes, reg, _, convProv := setupFlexibleRecoveryVault(t, "alice", pass)

	_, convSum, err := store.EnrollHardwareSlot(context.Background(), reg, convProv.Kind(), "OSKeychain", initRes.RootKey)
	if err != nil {
		t.Fatal(err)
	}

	// Convenience slot explicitly specified -> rejected.
	if _, err := store.RecoverWithHardware(context.Background(), reg, HardwareRecoveryOptions{
		SlotID:    convSum.SlotID,
		ResetTOTP: true,
	}); !errors.Is(err, hwunlock.ErrHighSecTierRequired) {
		t.Fatalf("expected ErrHighSecTierRequired for explicit convenience slot, got %v", err)
	}
	// Convenience slot auto-select -> rejected.
	if _, err := store.RecoverWithHardware(context.Background(), reg, HardwareRecoveryOptions{
		ResetTOTP: true,
	}); !errors.Is(err, hwunlock.ErrHighSecTierRequired) {
		t.Fatalf("expected ErrHighSecTierRequired when only convenience slot enrolled, got %v", err)
	}
	// Nil registry, no action, short password, explicit ResetPassword with empty NewPassword, missing slot.
	if _, err := store.RecoverWithHardware(context.Background(), nil, HardwareRecoveryOptions{ResetTOTP: true}); err == nil {
		t.Fatal("expected nil registry error")
	}
	if _, err := store.RecoverWithHardware(context.Background(), reg, HardwareRecoveryOptions{}); err == nil {
		t.Fatal("expected missing recovery action error")
	}
	if _, err := store.RecoverWithHardware(context.Background(), reg, HardwareRecoveryOptions{NewPassword: "short"}); err == nil {
		t.Fatal("expected short password error")
	}
	if _, err := store.RecoverWithHardware(context.Background(), reg, HardwareRecoveryOptions{ResetPassword: true, ResetTOTP: true}); err == nil {
		t.Fatal("expected ResetPassword=true with empty NewPassword to fail closed instead of falling through to TOTP-only")
	}
	if _, err := store.RecoverWithHardware(context.Background(), reg, HardwareRecoveryOptions{SlotID: "nonexistent", ResetTOTP: true}); !errors.Is(err, ErrSlotNotFound) {
		t.Fatalf("expected ErrSlotNotFound, got %v", err)
	}
}

func TestRecoveryCancellationAndPurgePriorGenerations(t *testing.T) {
	const pass = "CancelPurgePass#2026!"
	store, initRes, reg, hwProv, _ := setupFlexibleRecoveryVault(t, "alice", pass)

	snapHW, _, err := store.EnrollHardwareSlot(context.Background(), reg, hwProv.Kind(), "TouchID", initRes.RootKey)
	if err != nil {
		t.Fatal(err)
	}
	// Create an extra generation so we confirm purging removes multiple prior generations.
	if _, _, err := store.MutatePayload(initRes.RootKey, snapHW.Pointer.CommitSeq, func(st *State, _ *VaultPayload) error {
		st.Settings.ExpiryWarnDays = 40
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Pre-cancelled context on RecoverTOTPWithPasswordContext must abort without consuming recovery code.
	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := store.RecoverTOTPWithPasswordContext(cancelledCtx, "alice", pass, initRes.RecoveryCodes[0]); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on RecoverTOTPWithPasswordContext, got %v", err)
	}
	// Recovery code 0 must still be valid and rotating TOTP must purge ALL prior generations.
	recRes, err := store.RecoverTOTPWithPasswordContext(context.Background(), "alice", pass, initRes.RecoveryCodes[0])
	if err != nil {
		t.Fatalf("expected RecoverTOTPWithPasswordContext to succeed after cancelled attempt: %v", err)
	}
	defer crypto.ZeroBytes(recRes.RootKey)
	entries, err := os.ReadDir(store.generationsDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != recRes.Snapshot.Pointer.Generation {
		t.Fatalf("expected prior generations purged after RecoverTOTPWithPasswordContext, got %d entries", len(entries))
	}

	// Create another generation then verify CommitTOTP purges prior generations.
	if _, _, err := store.MutatePayload(initRes.RootKey, recRes.Snapshot.Pointer.CommitSeq, func(st *State, _ *VaultPayload) error {
		st.Settings.ExpiryWarnDays = 41
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	latestSnap, err := store.ReadSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	newCode := totpCodeNow(t, initRes.TOTPSecret)
	commitSnap, err := store.CommitTOTP(initRes.RootKey, latestSnap.Pointer.CommitSeq, initRes.TOTPSecret, newCode)
	if err != nil {
		t.Fatalf("CommitTOTP failed: %v", err)
	}
	entries, err = os.ReadDir(store.generationsDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != commitSnap.Pointer.Generation {
		t.Fatalf("expected prior generations purged after CommitTOTP, got %d entries", len(entries))
	}

	// Create another generation then verify RecoverWithHardware TOTP-only purges prior generations.
	if _, _, err := store.MutatePayload(initRes.RootKey, commitSnap.Pointer.CommitSeq, func(st *State, _ *VaultPayload) error {
		st.Settings.ExpiryWarnDays = 42
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	hwTotpRes, err := store.RecoverWithHardware(context.Background(), reg, HardwareRecoveryOptions{
		ResetTOTP: true,
	})
	if err != nil {
		t.Fatalf("RecoverWithHardware TOTP-only failed: %v", err)
	}
	defer crypto.ZeroBytes(hwTotpRes.RootKey)
	entries, err = os.ReadDir(store.generationsDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != hwTotpRes.Snapshot.Pointer.Generation {
		t.Fatalf("expected prior generations purged after RecoverWithHardware TOTP-only, got %d entries", len(entries))
	}

	// Cancelled context on RecoverWithHardware must fail closed without committing.
	beforeSeq := hwTotpRes.Snapshot.Pointer.CommitSeq
	if _, err := store.RecoverWithHardware(cancelledCtx, reg, HardwareRecoveryOptions{ResetTOTP: true}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on RecoverWithHardware, got %v", err)
	}
	afterSnap, err := store.ReadSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if afterSnap.Pointer.CommitSeq != beforeSeq {
		t.Fatalf("expected CommitSeq unchanged after cancelled RecoverWithHardware, got %d vs %d", afterSnap.Pointer.CommitSeq, beforeSeq)
	}
}

func TestRecoverWithHardwareNonInteractiveAndRollbackRejected(t *testing.T) {
	const pass = "NonIntPass#2026!"
	store, initRes, reg, hwProv, _ := setupFlexibleRecoveryVault(t, "alice", pass)
	snapHW, _, err := store.EnrollHardwareSlot(context.Background(), reg, hwProv.Kind(), "TouchID", initRes.RootKey)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := store.RecoverWithHardware(hwunlock.WithNonInteractive(context.Background()), reg, HardwareRecoveryOptions{
		ResetTOTP: true,
	}); !errors.Is(err, hwunlock.ErrNonInteractive) {
		t.Fatalf("expected ErrNonInteractive, got %v", err)
	}

	// Roll back CURRENT to seq 2 while highwater.json is at seq 3 -> RecoverWithHardware must fail closed.
	curGen2, err := os.ReadFile(store.currentPath())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.MutatePayload(initRes.RootKey, snapHW.Pointer.CommitSeq, func(st *State, _ *VaultPayload) error {
		st.Settings.ExpiryWarnDays = 45
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(store.currentPath(), curGen2, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RecoverWithHardware(context.Background(), reg, HardwareRecoveryOptions{
		NewPassword: "ShouldFailRollback#2026!",
	}); err == nil {
		t.Fatal("expected rollback detection error on RecoverWithHardware")
	}
}

func TestRecoverTOTPWithPassword(t *testing.T) {
	const pass = "TotpRecoverPass#2026!"
	store, initRes, reg, hwProv, _ := setupFlexibleRecoveryVault(t, "alice", pass)

	snapHW, _, err := store.EnrollHardwareSlot(context.Background(), reg, hwProv.Kind(), "TouchID", initRes.RootKey)
	if err != nil {
		t.Fatal(err)
	}
	origEpoch := snapHW.State.KeyEpoch

	// Reject wrong username, wrong password, plain TOTP code, and bogus recovery code.
	if _, err := store.RecoverTOTPWithPassword("bob", pass, initRes.RecoveryCodes[0]); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected wrong username rejected, got %v", err)
	}
	if _, err := store.RecoverTOTPWithPassword("alice", "WrongPassword#2026!", initRes.RecoveryCodes[0]); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected wrong password rejected, got %v", err)
	}
	if _, err := store.RecoverTOTPWithPassword("alice", pass, totpCodeNow(t, initRes.TOTPSecret)); !errors.Is(err, ErrInvalidSecondFactor) {
		t.Fatalf("expected plain TOTP code rejected for TOTP recovery, got %v", err)
	}
	if _, err := store.RecoverTOTPWithPassword("alice", pass, "AAAA-BBBB-CCCC-DDDD"); !errors.Is(err, ErrInvalidSecondFactor) {
		t.Fatalf("expected bogus recovery code rejected, got %v", err)
	}
	if _, err := store.RecoverTOTPWithPassword("alice", pass, ""); !errors.Is(err, ErrInvalidSecondFactor) {
		t.Fatalf("expected empty recovery code rejected, got %v", err)
	}

	// Valid password + unused recovery code succeeds and rotates TOTP + 8 recovery codes while keeping rootKey/slots.
	recRes, err := store.RecoverTOTPWithPassword("alice", pass, initRes.RecoveryCodes[0])
	if err != nil {
		t.Fatalf("RecoverTOTPWithPassword failed: %v", err)
	}
	defer crypto.ZeroBytes(recRes.RootKey)

	if recRes.Snapshot.State.KeyEpoch != origEpoch {
		t.Fatalf("expected KeyEpoch %d preserved, got %d", origEpoch, recRes.Snapshot.State.KeyEpoch)
	}
	if len(recRes.Snapshot.State.HardwareSlots) != 1 {
		t.Fatalf("expected hardware slot preserved, got %d", len(recRes.Snapshot.State.HardwareSlots))
	}
	if recRes.NewTOTPSecret == "" || recRes.NewTOTPSecret == initRes.TOTPSecret || len(recRes.NewRecoveryCodes) != 8 {
		t.Fatal("expected fresh TOTP secret and 8 fresh recovery codes")
	}

	// Old recovery codes are replaced and cannot be replayed.
	if _, err := store.RecoverTOTPWithPassword("alice", pass, initRes.RecoveryCodes[0]); !errors.Is(err, ErrInvalidSecondFactor) {
		t.Fatalf("expected consumed recovery code rejected, got %v", err)
	}
	// Unlock with original password + NEW TOTP works.
	uRes, err := store.UnlockWithPassword("alice", pass, totpCodeNow(t, recRes.NewTOTPSecret))
	if err != nil {
		t.Fatalf("expected unlock with new TOTP to succeed: %v", err)
	}
	crypto.ZeroBytes(uRes.RootKey)
}

func tamperStateFile(t *testing.T, snap *Snapshot, state State) {
	t.Helper()
	b, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeTamperedStateBytes(t, snap, b)
}

func writeTamperedStateBytes(t *testing.T, snap *Snapshot, stateBytes []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(snap.GenDir, "state.json"), stateBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	manPath := filepath.Join(snap.GenDir, "manifest.json")
	manBytes, err := os.ReadFile(manPath)
	if err != nil {
		t.Fatal(err)
	}
	var man GenerationManifest
	if err := json.Unmarshal(manBytes, &man); err != nil {
		t.Fatal(err)
	}
	man.Files["state.json"] = FileDigest{SHA256: crypto.SHA256Hex(stateBytes), Size: int64(len(stateBytes))}
	newMan, _ := json.MarshalIndent(man, "", "  ")
	if err := os.WriteFile(manPath, newMan, 0o600); err != nil {
		t.Fatal(err)
	}
}
