package vault

import (
	"context"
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

func TestShard2P01ConsecutiveHighWaterWriteFailuresAfterEpochRotation(t *testing.T) {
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
	const pass1 = "InitialStrongPass#2026!"
	const pass2 = "RotatedStrongPass#2026!"
	initRes, err := store.Init(InitOptions{
		Username: "alice",
		Password: pass1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(initRes.RootKey)

	hwEpoch1Raw, err := os.ReadFile(store.highWaterPath())
	if err != nil {
		t.Fatal(err)
	}
	hwEpoch1Hash := crypto.SHA256Hex(hwEpoch1Raw)

	// Inject persistent highwater.json write failure.
	origWrite := writeJSONAtomicFn
	failHW := true
	writeJSONAtomicFn = func(path string, value any, mode os.FileMode) (error, error) {
		if failHW && path == store.highWaterPath() {
			return nil, errors.New("simulated disk failure writing highwater.json")
		}
		return origWrite(path, value, mode)
	}
	t.Cleanup(func() { writeJSONAtomicFn = origWrite })

	// Commit 2 (epoch rotation 1 -> 2): highwater.json write FAILS.
	snap2, root2, _, _, err := store.ChangePassword(pass1, pass2, true, "", false)
	if err != nil {
		t.Fatalf("epoch-rotating ChangePassword failed: %v", err)
	}
	defer crypto.ZeroBytes(root2)
	if snap2.SyncWarning == "" {
		t.Fatalf("expected SyncWarning when highwater.json write failed on commit 2")
	}
	if snap2.State.PrevHighWaterSHA256 != hwEpoch1Hash {
		t.Fatalf("expected PrevHighWaterSHA256=%s on commit 2, got %q", hwEpoch1Hash, snap2.State.PrevHighWaterSHA256)
	}

	// Commit 3 (same-epoch settings update): highwater.json write FAILS AGAIN.
	snap3, _, err := store.MutatePayload(root2, snap2.Pointer.CommitSeq, func(st *State, _ *VaultPayload) error {
		st.Settings.ExpiryWarnDays = 45
		return nil
	})
	if err != nil {
		t.Fatalf("subsequent commit 3 failed: %v", err)
	}
	if snap3.SyncWarning == "" {
		t.Fatalf("expected SyncWarning when highwater.json write failed on commit 3")
	}
	if snap3.State.PrevHighWaterSHA256 != hwEpoch1Hash {
		t.Fatalf("S2-P0-1: expected PrevHighWaterSHA256 to remain %s while highwater.json still holds old epoch anchor, got %q",
			hwEpoch1Hash, snap3.State.PrevHighWaterSHA256)
	}

	// Vault MUST still unlock and decrypt cleanly despite consecutive highwater.json failures!
	code, err := totp.GenerateCode(initRes.TOTPSecret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	uRes, err := store.UnlockWithPassword("alice", pass2, code)
	if err != nil {
		t.Fatalf("S2-P0-1: vault bricked after consecutive highwater.json write failures: %v", err)
	}
	crypto.ZeroBytes(uRes.RootKey)

	if _, _, err := store.DecryptPayload(root2); err != nil {
		t.Fatalf("S2-P0-1: DecryptPayload failed after consecutive highwater.json write failures: %v", err)
	}

	// Commit 4: highwater.json write SUCCEEDS -> updates disk highwater.json to epoch 2 seq 4.
	failHW = false
	snap4, _, err := store.MutatePayload(root2, snap3.Pointer.CommitSeq, func(st *State, _ *VaultPayload) error {
		st.Settings.ExpiryWarnDays = 60
		return nil
	})
	if err != nil {
		t.Fatalf("commit 4 failed: %v", err)
	}
	if strings.Contains(strings.ToLower(snap4.SyncWarning), "high-water") || (runtime.GOOS != "windows" && snap4.SyncWarning != "") {
		t.Fatalf("unexpected SyncWarning on commit 4 after highwater recovery: %q", snap4.SyncWarning)
	}
	// On commit 4, disk still held old-epoch anchor before commit 4 finished, so PrevHighWaterSHA256
	// is cleared on commit 5 once disk highwater.json has moved off the old-epoch anchor.
	snap5, _, err := store.MutatePayload(root2, snap4.Pointer.CommitSeq, func(st *State, _ *VaultPayload) error {
		st.Settings.ExpiryWarnDays = 90
		return nil
	})
	if err != nil {
		t.Fatalf("commit 5 failed: %v", err)
	}
	if snap5.State.PrevHighWaterSHA256 != "" {
		t.Fatalf("S2-P0-1: expected PrevHighWaterSHA256 cleared on commit 5 after highwater.json moved off old anchor, got %q",
			snap5.State.PrevHighWaterSHA256)
	}
	// Restoring the stale epoch-1 highwater.json MUST now be rejected!
	if err := os.WriteFile(store.highWaterPath(), hwEpoch1Raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.VerifyHighWaterMark(snap5, root2); err == nil {
		t.Fatalf("S2-P0-1: expected stale epoch-1 highwater.json to be rejected once PrevHighWaterSHA256 is cleared")
	}
}

func TestShard2P11CrossScopeTOTPReplayRejectedOnStore(t *testing.T) {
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
	uRes, err := store.UnlockWithPassword("carol", "StrongPassword#2026!", code)
	if err != nil {
		t.Fatalf("vault.unlock failed: %v", err)
	}
	crypto.ZeroBytes(uRes.RootKey)

	if err := store.CheckAndMarkTOTP("backup.export", initRes.TOTPSecret, code); !errors.Is(err, ErrInvalidSecondFactor) {
		t.Fatalf("S2-P1-1: expected same TOTP code used for vault.unlock to be rejected for backup.export, got %v", err)
	}
	if err := store.CheckAndMarkTOTP("backup.restore:normal:"+id, initRes.TOTPSecret, code); !errors.Is(err, ErrInvalidSecondFactor) {
		t.Fatalf("S2-P1-1: expected same TOTP code used for vault.unlock to be rejected for backup.restore, got %v", err)
	}
}

func TestShard2P23VerifyOfflineKeyAndHighSecRecoverTOTP(t *testing.T) {
	dir := t.TempDir()
	id, err := crypto.NewUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(id, filepath.Join(dir, "vault"))
	if err != nil {
		t.Fatal(err)
	}
	const pass = "StrongPassword#2026!"
	initRes, err := store.Init(InitOptions{
		Username: "eve",
		Password: pass,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(initRes.RootKey)

	// VerifyOfflineRecoveryKey checks target vault's RecoverySlot cleanly.
	if err := store.VerifyOfflineRecoveryKey(initRes.OfflineRecoveryKey); err != nil {
		t.Fatalf("expected valid offline recovery key to pass VerifyOfflineRecoveryKey: %v", err)
	}
	if err := store.VerifyOfflineRecoveryKey("AAAA-BBBB-CCCC-DDDD"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected wrong offline recovery key to return ErrInvalidCredentials, got %v", err)
	}
	if err := store.VerifyOfflineRecoveryKey("   "); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected empty offline recovery key to return ErrInvalidCredentials, got %v", err)
	}

	// Enroll hardware slot and enable HighSecurityPerOp.
	reg := hwunlock.NewRegistry()
	mockHW := hwunlock.NewMockProvider(hwunlock.TrustTierHardware)
	reg.Register(mockHW)
	snapHW, _, err := store.EnrollHardwareSlot(context.Background(), reg, mockHW.Kind(), "Main Key", initRes.RootKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.MutatePayloadWithRegistry(initRes.RootKey, snapHW.Pointer.CommitSeq, reg, func(st *State, _ *VaultPayload) error {
		st.Settings.HighSecurityPerOp = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// hwAuthorized=false MUST fail closed with ErrHighSecTierRequired without consuming recovery code.
	if _, err := store.RecoverTOTPWithPasswordAuthorized(context.Background(), "eve", pass, initRes.RecoveryCodes[0], false); !errors.Is(err, hwunlock.ErrHighSecTierRequired) {
		t.Fatalf("S2-P2-3: expected ErrHighSecTierRequired with hwAuthorized=false, got %v", err)
	}
	if _, err := store.RecoverTOTPWithPasswordContext(context.Background(), "eve", pass, initRes.RecoveryCodes[0]); !errors.Is(err, hwunlock.ErrHighSecTierRequired) {
		t.Fatalf("S2-P2-3: expected ErrHighSecTierRequired from RecoverTOTPWithPasswordContext, got %v", err)
	}

	// With hwAuthorized=true, the exact same unconsumed recovery code MUST succeed.
	recRes, err := store.RecoverTOTPWithPasswordAuthorized(context.Background(), "eve", pass, initRes.RecoveryCodes[0], true)
	if err != nil {
		t.Fatalf("S2-P2-3: expected RecoverTOTPWithPasswordAuthorized(..., true) to succeed: %v", err)
	}
	crypto.ZeroBytes(recRes.RootKey)
}

func TestShard2P27ReadSnapshotWithEncryptedVaultAndHighWater(t *testing.T) {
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
		Username: "frank",
		Password: "StrongPassword#2026!",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(initRes.RootKey)

	snap, _, rawHW, err := store.ReadSnapshotWithEncryptedVaultAndHighWater()
	if err != nil {
		t.Fatalf("ReadSnapshotWithEncryptedVaultAndHighWater failed: %v", err)
	}
	if rawHW == nil {
		t.Fatalf("expected non-nil highwater bytes on initialized vault")
	}
	if err := store.VerifyHighWaterBytes(snap, initRes.RootKey, rawHW, false); err != nil {
		t.Fatalf("VerifyHighWaterBytes failed on valid highwater: %v", err)
	}
	if err := store.VerifyHighWaterBytes(snap, initRes.RootKey, nil, true); err == nil {
		t.Fatalf("expected VerifyHighWaterBytes to reject missing highwater on HighWaterRequired vault")
	}
}
