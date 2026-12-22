package vault

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/web-casa/mygo-gpg/internal/crypto"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
)

type failingRemoveProvider struct {
	*hwunlock.MockProvider
	removeErr error
}

func (f *failingRemoveProvider) Remove(_ context.Context, _ hwunlock.HardwareSlot) error {
	return f.removeErr
}

func TestPiP103HighWaterBypassAndLegacyCompat(t *testing.T) {
	dir := t.TempDir()
	id, err := crypto.NewUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	vdir := filepath.Join(dir, "vault")
	store, err := NewStore(id, vdir)
	if err != nil {
		t.Fatal(err)
	}

	initRes, err := store.Init(InitOptions{
		Username: "alice",
		Password: "StrongPassword#2026!",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(initRes.RootKey)

	if !initRes.Snapshot.State.HighWaterRequired || initRes.Snapshot.State.EpochStartCommitSeq != 1 || initRes.Snapshot.State.IndexDigest == "" {
		t.Fatalf("PI-P1-03/P2-06: expected v4 high-water and index fields on Init, got %+v", initRes.Snapshot.State)
	}

	hwEpoch1Raw, err := os.ReadFile(store.highWaterPath())
	if err != nil {
		t.Fatal(err)
	}

	// Missing highwater.json MUST fail closed on HighWaterRequired=true vault.
	if err := os.Remove(store.highWaterPath()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.DecryptPayload(initRes.RootKey); err == nil {
		t.Fatalf("PI-P1-03: expected missing highwater.json to fail closed")
	}
	if err := store.VerifyHighWaterMark(initRes.Snapshot, initRes.RootKey); err == nil {
		t.Fatalf("PI-P1-03: expected VerifyHighWaterMark to fail closed when highwater.json is missing")
	}
	if err := os.WriteFile(store.highWaterPath(), hwEpoch1Raw, 0o600); err != nil {
		t.Fatal(err)
	}

	// Rotate epoch (epoch 1 -> epoch 2, seq 1 -> seq 2): records PrevHighWaterSHA256.
	snap2, root2, _, _, err := store.ChangePassword("StrongPassword#2026!", "SecondPassword#2026!", true, "", false)
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(root2)
	if snap2.State.EpochStartCommitSeq != 2 || snap2.State.PrevHighWaterSHA256 != crypto.SHA256Hex(hwEpoch1Raw) {
		t.Fatalf("PI-P1-03: unexpected epoch rotation high-water anchor: %+v", snap2.State)
	}

	// Legitimate crash window: exact epoch-1 highwater.json bytes accepted at seq 2.
	hwEpoch2Raw, err := os.ReadFile(store.highWaterPath())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(store.highWaterPath(), hwEpoch1Raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.VerifyHighWaterMark(snap2, root2); err != nil {
		t.Fatalf("PI-P1-03: expected exact PrevHighWaterSHA256 crash window to pass: %v", err)
	}

	// Forged low-epoch highwater.json (different bytes / forged tag) MUST be rejected!
	forged, _ := json.Marshal(highWaterMark{
		VaultID:   id,
		KeyEpoch:  1,
		CommitSeq: 1,
		Tag:       "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
	})
	if err := os.WriteFile(store.highWaterPath(), forged, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.VerifyHighWaterMark(snap2, root2); err == nil {
		t.Fatalf("PI-P1-03: forged low-epoch highwater.json MUST be rejected!")
	}
	if err := os.WriteFile(store.highWaterPath(), hwEpoch2Raw, 0o600); err != nil {
		t.Fatal(err)
	}

	// Same-epoch commit seq 3 clears PrevHighWaterSHA256; old epoch-1 highwater.json must now fail!
	snap3, _, err := store.MutatePayload(root2, snap2.Pointer.CommitSeq, func(st *State, _ *VaultPayload) error {
		st.Settings.ExpiryWarnDays = 45
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if snap3.State.EpochStartCommitSeq != 2 || snap3.State.PrevHighWaterSHA256 != "" {
		t.Fatalf("PI-P1-03: expected same-epoch commit to keep EpochStartCommitSeq=2 and clear PrevHighWaterSHA256, got %+v", snap3.State)
	}
	hwEpoch2Seq3Raw, _ := os.ReadFile(store.highWaterPath())
	if err := os.WriteFile(store.highWaterPath(), hwEpoch1Raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.VerifyHighWaterMark(snap3, root2); err == nil {
		t.Fatalf("PI-P1-03: stale epoch-1 highwater.json MUST be rejected after same-epoch commit advanced past EpochStartCommitSeq")
	}
	_ = os.WriteFile(store.highWaterPath(), hwEpoch2Seq3Raw, 0o600)

	// Legacy policy-v3 state without HighWaterRequired still tolerates missing highwater.json.
	legacyState := snap3.State
	legacyState.HighWaterRequired = false
	legacyState.EpochStartCommitSeq = 0
	legacyState.PrevHighWaterSHA256 = ""
	legacyState.IndexDigest = ""
	legacySnap := &Snapshot{Pointer: snap3.Pointer, State: legacyState}
	if err := os.Remove(store.highWaterPath()); err != nil {
		t.Fatal(err)
	}
	if err := store.VerifyHighWaterMark(legacySnap, root2); err != nil {
		t.Fatalf("expected legacy !HighWaterRequired snapshot to tolerate missing highwater.json: %v", err)
	}
	// Restore highwater.json for downgrade test.
	_ = os.WriteFile(store.highWaterPath(), hwEpoch2Seq3Raw, 0o600)

	// Downgrade attack: stripping v4 fields from state.json + recomputing manifest MUST fail AEAD.
	tamperedState := snap3.State
	tamperedState.HighWaterRequired = false
	tamperedState.EpochStartCommitSeq = 0
	tamperedState.PrevHighWaterSHA256 = ""
	tamperedState.IndexDigest = ""
	tamperedStateBytes, _ := json.MarshalIndent(tamperedState, "", "  ")
	if err := os.WriteFile(filepath.Join(snap3.GenDir, "state.json"), tamperedStateBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	var man GenerationManifest
	manBytes, _ := os.ReadFile(filepath.Join(snap3.GenDir, "manifest.json"))
	_ = json.Unmarshal(manBytes, &man)
	man.Files["state.json"] = FileDigest{SHA256: crypto.SHA256Hex(tamperedStateBytes), Size: int64(len(tamperedStateBytes))}
	newManBytes, _ := json.MarshalIndent(man, "", "  ")
	_ = os.WriteFile(filepath.Join(snap3.GenDir, "manifest.json"), newManBytes, 0o600)
	if _, _, err := store.DecryptPayload(root2); err == nil {
		t.Fatalf("PI-P1-03: policy-v4 -> policy-v3 downgrade MUST fail AEAD decryption!")
	}
}

func TestPiP206IndexJSONAEADAuthentication(t *testing.T) {
	dir := t.TempDir()
	id, _ := crypto.NewUUIDv4()
	store, err := NewStore(id, filepath.Join(dir, "vault"))
	if err != nil {
		t.Fatal(err)
	}
	initRes, err := store.Init(InitOptions{
		Username: "bob",
		Password: "StrongPassword#2026!",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(initRes.RootKey)

	// Tamper index.json field not checked by username/settings equality, then recompute manifest.json.
	idxPath := filepath.Join(initRes.Snapshot.GenDir, "index.json")
	rawIdx, err := os.ReadFile(idxPath)
	if err != nil {
		t.Fatal(err)
	}
	var idx VaultIndex
	if err := json.Unmarshal(rawIdx, &idx); err != nil {
		t.Fatal(err)
	}
	idx.UnusedRecoveryCodes = 999
	idx.RecoveryKeyHint = "...TAMPERED"
	tamperedIdx, _ := json.MarshalIndent(idx, "", "  ")
	_ = os.WriteFile(idxPath, tamperedIdx, 0o600)

	manPath := filepath.Join(initRes.Snapshot.GenDir, "manifest.json")
	var man GenerationManifest
	manBytes, _ := os.ReadFile(manPath)
	_ = json.Unmarshal(manBytes, &man)
	man.Files["index.json"] = FileDigest{SHA256: crypto.SHA256Hex(tamperedIdx), Size: int64(len(tamperedIdx))}
	newManBytes, _ := json.MarshalIndent(man, "", "  ")
	_ = os.WriteFile(manPath, newManBytes, 0o600)

	if _, err := store.ReadSnapshot(); err == nil || !strings.Contains(err.Error(), "index.json") {
		t.Fatalf("PI-P2-06: expected index.json digest mismatch error, got %v", err)
	}
}

func TestPiP105PersistentTOTPReplayAcrossStoreRestart(t *testing.T) {
	dir := t.TempDir()
	id, _ := crypto.NewUUIDv4()
	vdir := filepath.Join(dir, "vault")
	store1, err := NewStore(id, vdir)
	if err != nil {
		t.Fatal(err)
	}
	initRes, err := store1.Init(InitOptions{
		Username: "carol",
		Password: "StrongPassword#2026!",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(initRes.RootKey)

	code, err := totp.GenerateCode(initRes.TOTPSecret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}

	// First unlock succeeds.
	u1, err := store1.UnlockWithPassword("carol", "StrongPassword#2026!", code)
	if err != nil {
		t.Fatalf("first unlock failed: %v", err)
	}
	crypto.ZeroBytes(u1.RootKey)

	// Replay file permissions and zero plaintext secret/code leakage.
	replayBytes, err := os.ReadFile(store1.totpReplayPath())
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(store1.totpReplayPath())
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm()&0o077 != 0 {
			t.Fatalf("totp_replay.json mode too permissive: %04o", info.Mode().Perm())
		}
	}
	if strings.Contains(string(replayBytes), initRes.TOTPSecret) || strings.Contains(string(replayBytes), code) {
		t.Fatalf("PI-P1-05: totp_replay.json leaked raw TOTP secret or code!")
	}

	// Brand-new Store instance (simulating SelectProfile / restart / CLI invocation) rejects replay!
	store2, err := NewStore(id, vdir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store2.UnlockWithPassword("carol", "StrongPassword#2026!", code); !errors.Is(err, ErrInvalidSecondFactor) {
		t.Fatalf("PI-P1-05: expected cross-Store TOTP replay to return ErrInvalidSecondFactor, got %v", err)
	}

	// Corrupted totp_replay.json fails closed.
	_ = os.WriteFile(store2.totpReplayPath(), []byte("{corrupt"), 0o600)
	if err := store2.CheckAndMarkTOTP("vault.unlock", initRes.TOTPSecret, "123456"); err == nil {
		t.Fatalf("PI-P1-05: expected corrupt totp_replay.json to fail closed")
	}

	// Symlink at totp_replay.json fails closed.
	_ = os.Remove(store2.totpReplayPath())
	target := filepath.Join(dir, "decoy.json")
	_ = os.WriteFile(target, []byte("{}"), 0o600)
	_ = os.Symlink(target, store2.totpReplayPath())
	if err := store2.CheckAndMarkTOTP("vault.unlock", initRes.TOTPSecret, "123456"); err == nil {
		t.Fatalf("PI-P1-05: expected symlink totp_replay.json to fail closed")
	}
}

func TestPiP207CurrentSymlinkRejected(t *testing.T) {
	dir := t.TempDir()
	id, _ := crypto.NewUUIDv4()
	vdir := filepath.Join(dir, "vault")
	store, err := NewStore(id, vdir)
	if err != nil {
		t.Fatal(err)
	}
	initRes, err := store.Init(InitOptions{
		Username: "dave",
		Password: "StrongPassword#2026!",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(initRes.RootKey)

	// Move real CURRENT aside and replace with symlink.
	realPtr := filepath.Join(dir, "real-current")
	curBytes, _ := os.ReadFile(store.currentPath())
	_ = os.WriteFile(realPtr, curBytes, 0o600)
	_ = os.Remove(store.currentPath())
	_ = os.Symlink(realPtr, store.currentPath())
	if _, err := store.ReadSnapshot(); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("PI-P2-07: expected symlink CURRENT rejection, got %v", err)
	}

	// Dangling symlink at CURRENT must fail closed (NOT ErrVaultNotInitialized).
	_ = os.Remove(store.currentPath())
	_ = os.Symlink(filepath.Join(dir, "missing-current"), store.currentPath())
	if _, err := store.ReadSnapshot(); err == nil || errors.Is(err, ErrVaultNotInitialized) || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("PI-P2-07: expected dangling symlink CURRENT rejection, got %v", err)
	}
}

func TestPiP208DanglingSymlinkTombstoneAndProfileDelete(t *testing.T) {
	dataDir := t.TempDir()
	ps, err := NewProfileStore(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	prof, err := ps.Create("Victim", "", "", true)
	if err != nil {
		t.Fatal(err)
	}
	vdir, _ := ps.VaultDir(prof.ID)
	store, err := NewStore(prof.ID, vdir)
	if err != nil {
		t.Fatal(err)
	}
	_, tombstonePath := vaultLockAndTombstonePaths(vdir, prof.ID)
	if err := os.MkdirAll(filepath.Dir(tombstonePath), 0o700); err != nil {
		t.Fatal(err)
	}

	// Dangling symlink at tombstone path MUST be treated as deleted by Store.checkDeleted / WithLock.
	if err := os.Symlink(filepath.Join(dataDir, "nonexistent-target"), tombstonePath); err != nil {
		t.Fatal(err)
	}
	if err := store.WithLock(func() error { return nil }); !errors.Is(err, ErrVaultDeleted) {
		t.Fatalf("PI-P2-08: expected dangling symlink tombstone to return ErrVaultDeleted, got %v", err)
	}

	// ProfileStore.Delete MUST reject symlink tombstone and roll back profiles.json.
	if _, err := ps.Delete(prof.ID); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("PI-P2-08: expected ProfileStore.Delete to reject symlink tombstone, got %v", err)
	}
	idx, err := ps.List()
	if err != nil || len(idx.Profiles) != 1 || idx.Profiles[0].ID != prof.ID {
		t.Fatalf("PI-P2-08: expected profiles.json rollback after symlink tombstone error, got %+v err=%v", idx, err)
	}

	// Directory at tombstone path MUST also be rejected and rolled back.
	_ = os.Remove(tombstonePath)
	if err := os.Mkdir(tombstonePath, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := ps.Delete(prof.ID); err == nil {
		t.Fatalf("PI-P2-08: expected ProfileStore.Delete to reject directory tombstone")
	}
	idx2, err := ps.List()
	if err != nil || len(idx2.Profiles) != 1 || idx2.Profiles[0].ID != prof.ID {
		t.Fatalf("PI-P2-08: expected profiles.json rollback after directory tombstone error, got %+v err=%v", idx2, err)
	}
}

func TestPiP205ReplaceFromRestoreRejectsEpochZero(t *testing.T) {
	id, _ := crypto.NewUUIDv4()
	store, err := NewStore(id, filepath.Join(t.TempDir(), "vault"))
	if err != nil {
		t.Fatal(err)
	}
	rootKey, _ := crypto.RandomBytes(32)
	defer crypto.ZeroBytes(rootKey)
	if _, err := store.ReplaceFromRestoreWithPolicy(State{VaultID: id, KeyEpoch: 0}, VaultPayload{}, rootKey, RestoreCommitPolicy{ForceOverwrite: true}); err == nil {
		t.Fatalf("PI-P2-05: expected ReplaceFromRestoreWithPolicy to reject KeyEpoch=0")
	}
}

func TestPiP210AndPiP212ChangePasswordHighSecAndHardwareCleanup(t *testing.T) {
	id, _ := crypto.NewUUIDv4()
	store, err := NewStore(id, filepath.Join(t.TempDir(), "vault"))
	if err != nil {
		t.Fatal(err)
	}
	initRes, err := store.Init(InitOptions{
		Username: "eve",
		Password: "StrongPassword#2026!",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(initRes.RootKey)

	mockHW := hwunlock.NewMockProvider(hwunlock.TrustTierHardware)
	reg := hwunlock.NewRegistry()
	reg.Register(mockHW)

	snapHW, hwSum, err := store.EnrollHardwareSlot(context.Background(), reg, mockHW.Kind(), "Main Key", initRes.RootKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.MutatePayloadWithRegistry(initRes.RootKey, snapHW.Pointer.CommitSeq, reg, func(st *State, _ *VaultPayload) error {
		st.Settings.HighSecurityPerOp = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// PI-P2-10: ChangePassword(rotateRootKey=false) MUST require hwAuthorized in HighSecurityPerOp!
	if _, _, _, _, err := store.ChangePassword("StrongPassword#2026!", "NewStrongPass#2026!", false, "", false); !errors.Is(err, hwunlock.ErrHighSecTierRequired) {
		t.Fatalf("PI-P2-10: expected ErrHighSecTierRequired for rotateRootKey=false without hwAuthorized, got %v", err)
	}

	// With hwAuthorized=true, rotateRootKey=false succeeds.
	if _, rk, _, _, err := store.ChangePassword("StrongPassword#2026!", "NewStrongPass#2026!", false, "", true); err != nil {
		t.Fatalf("ChangePassword(rotateRootKey=false, hwAuthorized=true) failed: %v", err)
	} else {
		crypto.ZeroBytes(rk)
	}

	// PI-P2-12: ChangePasswordWithRegistry(rotateRootKey=true) cleans up old MockProvider credential!
	snapBefore, err := store.ReadSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	origSlot := snapBefore.State.HardwareSlots[0]
	_, rk2, rec2, inv, err := store.ChangePasswordWithRegistry(context.Background(), reg, "NewStrongPass#2026!", "ThirdStrongPass#2026!", true, "", true)
	if err != nil {
		t.Fatalf("ChangePasswordWithRegistry failed: %v", err)
	}
	defer crypto.ZeroBytes(rk2)
	if len(inv) != 1 || inv[0] != hwSum.Label {
		t.Fatalf("expected invalidated slot %q, got %v", hwSum.Label, inv)
	}
	if _, err := mockHW.Unlock(context.Background(), id, snapBefore.State.KeyEpoch, origSlot, "test"); err == nil {
		t.Fatalf("PI-P2-12: expected MockProvider credential to be removed after ChangePasswordWithRegistry")
	}

	// Re-enroll and verify RecoverWithOfflineKeyWithRegistry also removes credential from provider.
	snapRe, _, err := store.EnrollHardwareSlot(context.Background(), reg, mockHW.Kind(), "Second Key", rk2)
	if err != nil {
		t.Fatal(err)
	}
	secondSlot := snapRe.State.HardwareSlots[0]
	recRes, err := store.RecoverWithOfflineKeyWithRegistry(context.Background(), reg, OfflineRecoveryOptions{
		OfflineRecoveryKey: rec2,
		NewPassword:        "FourthStrongPass#2026!",
		RotateRecoveryKey:  true,
	})
	if err != nil {
		t.Fatalf("RecoverWithOfflineKeyWithRegistry failed: %v", err)
	}
	defer crypto.ZeroBytes(recRes.RootKey)
	if _, err := mockHW.Unlock(context.Background(), id, snapRe.State.KeyEpoch, secondSlot, "test"); err == nil {
		t.Fatalf("PI-P2-12: expected MockProvider credential to be removed after RecoverWithOfflineKeyWithRegistry")
	}

	// CleanupHardwareSlots emits warnings for failing and unregistered providers.
	failReg := hwunlock.NewRegistry()
	failReg.Register(&failingRemoveProvider{MockProvider: mockHW, removeErr: errors.New("usb disconnected")})
	warns := CleanupHardwareSlots(context.Background(), failReg, []hwunlock.HardwareSlot{
		secondSlot,
		{SlotID: "unknown", Label: "MissingKind", Kind: "nonexistent"},
	})
	if len(warns) != 2 {
		t.Fatalf("PI-P2-12: expected 2 cleanup warnings, got %v", warns)
	}
}
