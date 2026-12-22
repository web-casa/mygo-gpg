package vault

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/web-casa/mygo-gpg/internal/crypto"
	"github.com/web-casa/mygo-gpg/internal/fsutil"
	"github.com/web-casa/mygo-gpg/internal/platform"
)

func TestCodexA01HighWaterWriteFailureKeepsCommittedCredentials(t *testing.T) {
	dir := t.TempDir()
	id, err := crypto.NewUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(id, filepath.Join(dir, "vault"))
	if err != nil {
		t.Fatal(err)
	}

	orig := writeJSONAtomicFn
	writeJSONAtomicFn = func(path string, value any, mode os.FileMode) (error, error) {
		if filepath.Base(path) == "highwater.json" {
			return nil, errors.New("injected highwater disk failure")
		}
		return orig(path, value, mode)
	}
	t.Cleanup(func() { writeJSONAtomicFn = orig })

	// PI-P1-03: On initial commit (when highwater.json does not yet exist), writing highwater.json
	// happens BEFORE CURRENT, so failure MUST abort cleanly without committing CURRENT.
	if _, err := store.Init(InitOptions{
		Username: "alice",
		Password: "StrongPassword#2026!",
	}); err == nil {
		t.Fatalf("PI-P1-03: expected Init to fail when initial highwater.json cannot be persisted")
	}
	if store.Initialized() {
		t.Fatalf("PI-P1-03: CURRENT must NOT exist when initial highwater.json failed")
	}

	// Normal Init succeeds with highwater.json persisted first.
	writeJSONAtomicFn = orig
	initRes, err := store.Init(InitOptions{
		Username: "alice",
		Password: "StrongPassword#2026!",
	})
	if err != nil {
		t.Fatalf("normal Init failed: %v", err)
	}
	defer crypto.ZeroBytes(initRes.RootKey)

	// CODEX-A-01: On subsequent commit (highwater.json already exists), failure updating
	// highwater.json after CURRENT MUST NOT discard committed credentials; it surfaces SyncWarning.
	writeJSONAtomicFn = func(path string, value any, mode os.FileMode) (error, error) {
		if filepath.Base(path) == "highwater.json" {
			return nil, errors.New("injected highwater disk failure")
		}
		return orig(path, value, mode)
	}
	snap2, newRoot, newRec, _, err := store.ChangePassword("StrongPassword#2026!", "NewStrongPassword#2026!", true, "", false)
	if err != nil {
		t.Fatalf("CODEX-A-01: subsequent ChangePassword must NOT discard committed credentials on highwater.json failure: %v", err)
	}
	defer crypto.ZeroBytes(newRoot)
	if newRec == "" {
		t.Fatalf("CODEX-A-01: expected newly issued recovery key to be returned")
	}
	if !strings.Contains(snap2.SyncWarning, "highwater") && !strings.Contains(snap2.SyncWarning, "high-water") {
		t.Fatalf("CODEX-A-01: expected high-water failure in SyncWarning, got %q", snap2.SyncWarning)
	}
	// Vault CURRENT must remain readable via authenticated PrevHighWaterSHA256 crash window.
	if _, _, err := store.DecryptPayload(newRoot); err != nil {
		t.Fatalf("expected committed vault to be readable after epoch rotation crash window: %v", err)
	}
}

func TestCodexA03DirSyncFailureDefersPruningEvenOnPurge(t *testing.T) {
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
		Username: "bob",
		Password: "StrongPassword#2026!",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(initRes.RootKey)
	gen1Dir := initRes.Snapshot.GenDir

	// 1. Genuine OS directory fsync failure (not ErrDirSyncUnsupported) MUST defer pruning
	// even when purgePriorEpochs is true (e.g. ChangePassword with rotateRootKey=true).
	origWrite := writeJSONAtomicFn
	writeJSONAtomicFn = func(path string, value any, mode os.FileMode) (error, error) {
		_, wErr := origWrite(path, value, mode)
		if wErr != nil {
			return nil, wErr
		}
		if filepath.Base(path) == "CURRENT" {
			return errors.New("simulated EIO syncing directory"), nil
		}
		return nil, nil
	}
	t.Cleanup(func() { writeJSONAtomicFn = origWrite })

	snap2, newRoot, _, _, err := store.ChangePassword("StrongPassword#2026!", "NewStrongPassword#2026!", true, "", false)
	if err != nil {
		t.Fatalf("ChangePassword failed: %v", err)
	}
	defer crypto.ZeroBytes(newRoot)

	if _, statErr := os.Stat(gen1Dir); statErr != nil {
		t.Fatalf("CODEX-A-03: expected gen-00000001 to be retained when dir fsync failed, got %v", statErr)
	}
	if !strings.Contains(snap2.SyncWarning, "deferred pruning") {
		t.Fatalf("CODEX-A-03: expected deferred pruning warning in SyncWarning, got %q", snap2.SyncWarning)
	}

	// 2. platform.ErrDirSyncUnsupported (unprivileged Windows NTFS) MUST still prune normally.
	writeJSONAtomicFn = func(path string, value any, mode os.FileMode) (error, error) {
		_, wErr := origWrite(path, value, mode)
		if wErr != nil {
			return nil, wErr
		}
		if filepath.Base(path) == "CURRENT" {
			return platform.ErrDirSyncUnsupported, nil
		}
		return nil, nil
	}
	snap3, newRoot3, _, _, err := store.ChangePassword("NewStrongPassword#2026!", "ThirdStrongPass#2026!", true, "", false)
	if err != nil {
		t.Fatalf("second ChangePassword failed: %v", err)
	}
	defer crypto.ZeroBytes(newRoot3)

	if _, statErr := os.Stat(gen1Dir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("CODEX-A-03: expected prior gen to be pruned on ErrDirSyncUnsupported, got %v", statErr)
	}
	if _, statErr := os.Stat(snap2.GenDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("CODEX-A-03: expected gen2 to be pruned on ErrDirSyncUnsupported, got %v", statErr)
	}
	if strings.Contains(snap3.SyncWarning, "deferred pruning") {
		t.Fatalf("did not expect deferred pruning warning on ErrDirSyncUnsupported, got %q", snap3.SyncWarning)
	}
}

func TestCodexA04ReplaceFromRestoreWithPolicy(t *testing.T) {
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

	nextState := initRes.Snapshot.State
	nextState.KeyEpoch++
	pwSlot, err := crypto.WrapKeyWithAAD("StrongPassword#2026!", initRes.RootKey, passwordSlotAAD(id, nextState.KeyEpoch))
	if err != nil {
		t.Fatal(err)
	}
	nextState.PasswordSlot = pwSlot

	// Refuses overwrite when ForceOverwrite is false.
	if _, err := store.ReplaceFromRestoreWithPolicy(nextState, VaultPayload{}, initRes.RootKey, RestoreCommitPolicy{
		ForceOverwrite: false,
	}); !errors.Is(err, ErrVaultAlreadyExists) {
		t.Fatalf("CODEX-A-04: expected ErrVaultAlreadyExists when ForceOverwrite=false, got %v", err)
	}

	// Returns ErrConflict when ExpectInitialized disagrees with on-disk state.
	if _, err := store.ReplaceFromRestoreWithPolicy(nextState, VaultPayload{}, initRes.RootKey, RestoreCommitPolicy{
		ForceOverwrite:    true,
		CheckExpected:     true,
		ExpectInitialized: false,
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("CODEX-A-04: expected ErrConflict on ExpectInitialized mismatch, got %v", err)
	}

	// Returns ErrConflict when ExpectedCommitSeq disagrees.
	if _, err := store.ReplaceFromRestoreWithPolicy(nextState, VaultPayload{}, initRes.RootKey, RestoreCommitPolicy{
		ForceOverwrite:    true,
		CheckExpected:     true,
		ExpectInitialized: true,
		ExpectedKeyEpoch:  initRes.Snapshot.State.KeyEpoch,
		ExpectedCommitSeq: initRes.Snapshot.Pointer.CommitSeq + 99,
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("CODEX-A-04: expected ErrConflict on ExpectedCommitSeq mismatch, got %v", err)
	}

	// Returns ErrConflict when ExpectedKeyEpoch disagrees.
	if _, err := store.ReplaceFromRestoreWithPolicy(nextState, VaultPayload{}, initRes.RootKey, RestoreCommitPolicy{
		ForceOverwrite:    true,
		CheckExpected:     true,
		ExpectInitialized: true,
		ExpectedKeyEpoch:  initRes.Snapshot.State.KeyEpoch + 1,
		ExpectedCommitSeq: initRes.Snapshot.Pointer.CommitSeq,
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("CODEX-A-04: expected ErrConflict on ExpectedKeyEpoch mismatch, got %v", err)
	}

	// Succeeds when all preconditions match.
	snap, err := store.ReplaceFromRestoreWithPolicy(nextState, VaultPayload{}, initRes.RootKey, RestoreCommitPolicy{
		ForceOverwrite:    true,
		CheckExpected:     true,
		ExpectInitialized: true,
		ExpectedKeyEpoch:  initRes.Snapshot.State.KeyEpoch,
		ExpectedCommitSeq: initRes.Snapshot.Pointer.CommitSeq,
	})
	if err != nil || snap.State.KeyEpoch != nextState.KeyEpoch {
		t.Fatalf("CODEX-A-04: expected matching policy restore to succeed, got snap=%+v err=%v", snap, err)
	}

	// Fresh store: ExpectInitialized=true returns ErrConflict.
	freshID, _ := crypto.NewUUIDv4()
	freshStore, err := NewStore(freshID, filepath.Join(dir, "fresh"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := freshStore.ReplaceFromRestoreWithPolicy(nextState, VaultPayload{}, initRes.RootKey, RestoreCommitPolicy{
		ForceOverwrite:    true,
		CheckExpected:     true,
		ExpectInitialized: true,
		ExpectedKeyEpoch:  1,
		ExpectedCommitSeq: 1,
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("CODEX-A-04: expected ErrConflict on fresh vault expecting initialized, got %v", err)
	}
}

func TestCodexA05CommitEnforcesReaderSizeLimits(t *testing.T) {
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
		Username: "dave",
		Password: "StrongPassword#2026!",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(initRes.RootKey)

	origSeq := initRes.Snapshot.Pointer.CommitSeq

	// Oversized state.json (> 4 MiB) MUST fail before writing generation files or updating CURRENT.
	if _, _, err := store.MutatePayload(initRes.RootKey, origSeq, func(state *State, _ *VaultPayload) error {
		state.RecoveryKeyHint = strings.Repeat("A", maxStateFileBytes+1)
		return nil
	}); err == nil || !strings.Contains(err.Error(), "state.json") {
		t.Fatalf("CODEX-A-05: expected state.json size-limit error, got %v", err)
	}

	// Oversized index.json (> 4 MiB) MUST fail before writing generation files or updating CURRENT.
	if _, _, err := store.MutatePayload(initRes.RootKey, origSeq, func(_ *State, payload *VaultPayload) error {
		payload.DefaultSigningKey = strings.Repeat("B", maxStateFileBytes+1)
		return nil
	}); err == nil || !strings.Contains(err.Error(), "index.json") {
		t.Fatalf("CODEX-A-05: expected index.json size-limit error, got %v", err)
	}

	// Vault must still point to untouched generation 1 and remain readable.
	cur, err := store.ReadSnapshot()
	if err != nil {
		t.Fatalf("vault unreadable after rejected oversized commits: %v", err)
	}
	if cur.Pointer.CommitSeq != origSeq {
		t.Fatalf("expected commit_seq to remain %d, got %d", origSeq, cur.Pointer.CommitSeq)
	}
	if _, err := os.Stat(filepath.Join(store.generationsDir(), "gen-00000002")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected rejected generation directory not to be left behind, got %v", err)
	}
}

func TestCodexA08ProfileDeleteRollsBackOnTombstoneFailure(t *testing.T) {
	dataDir := t.TempDir()
	ps, err := NewProfileStore(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	p1, err := ps.Create("Primary", "", "", true)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := ps.Create("Secondary", "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	v1Dir, _ := ps.VaultDir(p1.ID)
	_, tombstonePath := vaultLockAndTombstonePaths(v1Dir, p1.ID)

	// Case 1: writeTombstoneFn fails -> profiles.json MUST be rolled back (p1 still present & default).
	origWriteTombstone := writeTombstoneFn
	writeTombstoneFn = func(path string, data []byte, mode os.FileMode) error {
		return errors.New("injected tombstone write error")
	}
	t.Cleanup(func() { writeTombstoneFn = origWriteTombstone })

	if _, err := ps.Delete(p1.ID); err == nil {
		t.Fatalf("expected Delete to fail when tombstone write fails")
	}
	idx, err := ps.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(idx.Profiles) != 2 || idx.DefaultVaultID != p1.ID {
		t.Fatalf("CODEX-A-08: expected profiles.json rollback after tombstone write error, got %+v", idx)
	}
	if _, err := os.Stat(tombstonePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no tombstone left on write error, got %v", err)
	}

	// Case 2: tombstone write succeeds, syncDirFn fails -> newly created tombstone removed AND profiles.json rolled back.
	writeTombstoneFn = fsutil.WriteSyncedNewFile
	origSyncDir := syncDirFn
	syncDirFn = func(dir string) error {
		return errors.New("injected tombstone sync error")
	}
	t.Cleanup(func() { syncDirFn = origSyncDir })

	if _, err := ps.Delete(p1.ID); err == nil {
		t.Fatalf("expected Delete to fail when tombstone dir sync fails")
	}
	idx2, err := ps.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(idx2.Profiles) != 2 || idx2.DefaultVaultID != p1.ID {
		t.Fatalf("CODEX-A-08: expected profiles.json rollback after tombstone sync error, got %+v", idx2)
	}
	if _, err := os.Stat(tombstonePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("CODEX-A-08: expected newly created tombstone to be removed on sync failure, got %v", err)
	}

	// Restore hook and ensure normal Delete still works cleanly.
	syncDirFn = origSyncDir
	if _, err := ps.Delete(p2.ID); err != nil {
		t.Fatalf("expected normal Delete to succeed after rollback: %v", err)
	}
}
