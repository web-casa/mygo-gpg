package vault

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/web-casa/mygo-gpg/internal/crypto"
)

func TestProfileLifecycleValidationAndIsolation(t *testing.T) {
	dataDir := t.TempDir()
	ps, err := NewProfileStore(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if ps.DataDir() != filepath.Clean(dataDir) {
		t.Fatalf("unexpected DataDir: %q", ps.DataDir())
	}

	// Empty store: Resolve returns ErrProfileNotFound, List returns empty.
	if _, err := ps.Resolve(""); !errors.Is(err, ErrProfileNotFound) {
		t.Fatalf("expected ErrProfileNotFound on empty store, got %v", err)
	}
	emptyIdx, err := ps.List()
	if err != nil || len(emptyIdx.Profiles) != 0 {
		t.Fatalf("expected empty list, got %+v err=%v", emptyIdx, err)
	}

	// EnsureDefault creates "Default" once and is idempotent.
	def, err := ps.EnsureDefault()
	if err != nil {
		t.Fatalf("EnsureDefault failed: %v", err)
	}
	def2, err := ps.EnsureDefault()
	if err != nil || def2.ID != def.ID {
		t.Fatalf("EnsureDefault not idempotent: %+v vs %+v err=%v", def, def2, err)
	}

	// Duplicate name (case-insensitive) rejected.
	if _, err := ps.Create("default", "", "", false); !errors.Is(err, ErrProfileExists) {
		t.Fatalf("expected ErrProfileExists on duplicate name, got %v", err)
	}

	// Invalid profile names rejected.
	for _, bad := range []string{"", "   ", strings.Repeat("a", maxProfileNameLen+1), "a/b", `a\b`, "a\x00b", "a\nb", "a\tb"} {
		if _, err := ps.Create(bad, "", "", false); err == nil {
			t.Fatalf("expected invalid profile name %q to be rejected", bad)
		}
	}

	// Path traversal / invalid vault IDs rejected by VaultDir and NewStore.
	for _, badID := range []string{"", "..", "../escape", "not-a-uuid", "/etc/passwd", "00000000-0000-1000-8000-000000000000"} {
		if ValidateVaultID(badID) {
			t.Fatalf("expected invalid vault ID %q to be rejected", badID)
		}
		if _, err := ps.VaultDir(badID); err == nil {
			t.Fatalf("expected VaultDir(%q) to fail", badID)
		}
		if _, err := NewStore(badID, dataDir); err == nil {
			t.Fatalf("expected NewStore(%q) to fail", badID)
		}
	}

	// Create second profile and verify SetDefault, Rename, and duplicate Rename conflict.
	p2, err := ps.Create("Personal", "", "", false)
	if err != nil {
		t.Fatalf("Create Personal failed: %v", err)
	}
	if _, err := ps.Rename(p2.ID, "DEFAULT", "", ""); !errors.Is(err, ErrProfileExists) {
		t.Fatalf("expected ErrProfileExists renaming to existing name, got %v", err)
	}
	if _, err := ps.Rename("missing-id", "NewName", "", ""); !errors.Is(err, ErrProfileNotFound) {
		t.Fatalf("expected ErrProfileNotFound renaming missing profile, got %v", err)
	}
	if _, err := ps.SetDefault("missing-id"); !errors.Is(err, ErrProfileNotFound) {
		t.Fatalf("expected ErrProfileNotFound on SetDefault missing profile, got %v", err)
	}
	if _, err := ps.SetDefault("personal"); err != nil {
		t.Fatalf("SetDefault failed: %v", err)
	}
	resolved, err := ps.Resolve("")
	if err != nil || resolved.ID != p2.ID {
		t.Fatalf("expected default profile to be %s, got %+v err=%v", p2.ID, resolved, err)
	}

	// Verify strict data isolation between profiles.
	dir1, _ := ps.VaultDir(def.ID)
	dir2, _ := ps.VaultDir(p2.ID)
	s1, err := NewStore(def.ID, dir1)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := NewStore(p2.ID, dir2)
	if err != nil {
		t.Fatal(err)
	}
	r1, err := s1.Init(InitOptions{Username: "user-one", Password: "PasswordOne#2026!"})
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(r1.RootKey)
	r2, err := s2.Init(InitOptions{Username: "user-two", Password: "PasswordTwo#2026!"})
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(r2.RootKey)

	// Cross-profile rootKey decryption must fail.
	if _, _, err := s1.DecryptPayload(r2.RootKey); err == nil {
		t.Fatalf("expected profile 2 rootKey to fail decrypting profile 1")
	}
	if _, _, err := s2.DecryptPayload(r1.RootKey); err == nil {
		t.Fatalf("expected profile 1 rootKey to fail decrypting profile 2")
	}

	// Deleting active default promotes remaining profile.
	if _, err := ps.Delete(p2.ID); err != nil {
		t.Fatalf("Delete default profile failed: %v", err)
	}
	// Tombstone prevents reusing deleted Store instance!
	if _, err := s2.ReadSnapshot(); !errors.Is(err, ErrVaultDeleted) {
		t.Fatalf("expected ErrVaultDeleted on deleted store, got %v", err)
	}
	afterDel, err := ps.Resolve("")
	if err != nil || afterDel.ID != def.ID {
		t.Fatalf("expected remaining profile %s to become default, got %+v err=%v", def.ID, afterDel, err)
	}

	// Deleting the last profile clears DefaultVaultID and allows fresh EnsureDefault.
	if _, err := ps.Delete(def.ID); err != nil {
		t.Fatalf("Delete last profile failed: %v", err)
	}
	idxAfter, err := ps.List()
	if err != nil || len(idxAfter.Profiles) != 0 || idxAfter.DefaultVaultID != "" {
		t.Fatalf("expected empty profiles index after deleting last profile, got %+v err=%v", idxAfter, err)
	}
	if _, err := ps.Delete("nonexistent"); !errors.Is(err, ErrProfileNotFound) {
		t.Fatalf("expected ErrProfileNotFound deleting missing profile, got %v", err)
	}
	recreated, err := ps.EnsureDefault()
	if err != nil || recreated.ID == def.ID {
		t.Fatalf("expected fresh default profile with new UUID, got %+v err=%v", recreated, err)
	}

	// Corrupt profile ID in profiles.json must be rejected.
	if err := os.WriteFile(ps.indexPath(), []byte(`{"schema_version":1,"profiles":[{"id":"../evil","name":"x"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ps.List(); err == nil {
		t.Fatalf("expected corrupt profile ID in profiles.json to fail")
	}

	// Verify Resolve fallback when DefaultVaultID is empty or missing.
	validID, err := crypto.NewUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ps.indexPath(), []byte(`{"schema_version":0,"default_vault_id":"","profiles":[{"id":"`+validID+`","name":"Alpha"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	gotAlpha, err := ps.Resolve("")
	if err != nil || gotAlpha.ID != validID {
		t.Fatalf("expected fallback to first profile when DefaultVaultID empty, got %+v err=%v", gotAlpha, err)
	}
	if _, err := ps.Resolve("alpha"); err != nil {
		t.Fatalf("expected case-insensitive Resolve by name to succeed: %v", err)
	}
	if _, err := ps.Resolve(validID); err != nil {
		t.Fatalf("expected Resolve by ID to succeed: %v", err)
	}
	if _, err := ps.Resolve("nonexistent"); !errors.Is(err, ErrProfileNotFound) {
		t.Fatalf("expected ErrProfileNotFound for unknown name, got %v", err)
	}
	if err := os.WriteFile(ps.indexPath(), []byte(`{"schema_version":1,"default_vault_id":"00000000-0000-4000-8000-000000000099","profiles":[{"id":"`+validID+`","name":"Alpha"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ps.Resolve(""); !errors.Is(err, ErrProfileNotFound) {
		t.Fatalf("expected ErrProfileNotFound for dangling DefaultVaultID, got %v", err)
	}
	// EnsureDefault falls back to first profile when DefaultVaultID dangles.
	ensured, err := ps.EnsureDefault()
	if err != nil || ensured.ID != validID {
		t.Fatalf("expected EnsureDefault fallback to first profile, got %+v err=%v", ensured, err)
	}
	// Invalid JSON in profiles.json.
	if err := os.WriteFile(ps.indexPath(), []byte("{bad-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ps.List(); err == nil {
		t.Fatalf("expected malformed profiles.json to fail")
	}
}

func TestDeleteCheckedRunsPreCommitUnderLockAndAbortsCleanly(t *testing.T) {
	dataDir := t.TempDir()
	ps, err := NewProfileStore(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	prof, err := ps.Create("Checked", "shield", "blue", true)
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
	_, tombstonePath := vaultLockAndTombstonePaths(vdir, prof.ID)

	// 1. Aborting in preCommitCheck leaves profiles.json intact and writes no tombstone.
	sentinel := errors.New("pre-commit conflict")
	called := false
	removed, err := ps.DeleteChecked(prof.ID, func(target VaultProfile, lockedVDir string) error {
		called = true
		if target.ID != prof.ID || lockedVDir != vdir {
			t.Fatalf("unexpected target/vdir in preCommitCheck: %+v %q", target, lockedVDir)
		}
		// Must not deadlock calling ReadSnapshotAlreadyLocked while lock is held.
		if _, rErr := store.ReadSnapshotAlreadyLocked(); !errors.Is(rErr, ErrVaultNotInitialized) {
			t.Fatalf("expected ErrVaultNotInitialized from ReadSnapshotAlreadyLocked, got %v", rErr)
		}
		return sentinel
	})
	if !called {
		t.Fatal("expected preCommitCheck to be called")
	}
	if removed != nil || !errors.Is(err, sentinel) {
		t.Fatalf("expected abort with sentinel error, got removed=%+v err=%v", removed, err)
	}
	idx, err := ps.List()
	if err != nil || len(idx.Profiles) != 1 || idx.Profiles[0].ID != prof.ID {
		t.Fatalf("expected profiles.json unchanged after abort, got %+v err=%v", idx, err)
	}
	if _, lErr := os.Lstat(tombstonePath); !errors.Is(lErr, os.ErrNotExist) {
		t.Fatalf("expected no tombstone after preCommitCheck abort, got %v", lErr)
	}

	// 2. Existing regular tombstone returns ErrVaultDeleted before invoking preCommitCheck.
	if err := os.MkdirAll(filepath.Dir(tombstonePath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tombstonePath, []byte("deleted\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	calledAfterTombstone := false
	if _, err := ps.DeleteChecked(prof.ID, func(VaultProfile, string) error {
		calledAfterTombstone = true
		return nil
	}); !errors.Is(err, ErrVaultDeleted) {
		t.Fatalf("expected ErrVaultDeleted for existing regular tombstone, got %v", err)
	}
	if calledAfterTombstone {
		t.Fatal("preCommitCheck must not run when tombstone already exists")
	}
	if err := store.CheckNotDeleted(); !errors.Is(err, ErrVaultDeleted) {
		t.Fatalf("expected CheckNotDeleted to return ErrVaultDeleted on empty tombstoned vault, got %v", err)
	}
}
