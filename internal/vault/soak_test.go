package vault

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/web-casa/mygo-gpg/internal/crypto"
)

func TestVaultSoak100GenerationsAndConcurrency(t *testing.T) {
	commits := 100
	if testing.Short() {
		commits = 15
	}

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
		Username: "soak-user",
		Password: "SoakPassword#2026!",
	})
	if err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	defer crypto.ZeroBytes(initRes.RootKey)

	// Commit sequential generations (total = commits; crosses 10 in -short and 100 in full mode).
	var lastSnap *Snapshot
	for seq := 2; seq <= commits; seq++ {
		snap, _, err := store.MutatePayload(initRes.RootKey, uint64(seq-1), func(state *State, _ *VaultPayload) error {
			state.Settings.ExpiryWarnDays = 1 + (seq % 360)
			return nil
		})
		if err != nil {
			t.Fatalf("commit %d failed: %v", seq, err)
		}
		lastSnap = snap
	}

	if lastSnap.Pointer.CommitSeq != uint64(commits) {
		t.Fatalf("expected final commit_seq=%d, got %d", commits, lastSnap.Pointer.CommitSeq)
	}

	// Verify numeric pruning retains ONLY the latest keepOldGenerations (3) generations.
	entries, err := os.ReadDir(filepath.Join(vdir, "generations"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != keepOldGenerations {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("expected exactly %d retained generations, got %d: %v", keepOldGenerations, len(entries), names)
	}
	for i := range keepOldGenerations {
		wantSeq := commits - keepOldGenerations + 1 + i
		wantName := fmt.Sprintf("gen-%08d", wantSeq)
		if _, err := os.Stat(filepath.Join(vdir, "generations", wantName)); err != nil {
			t.Fatalf("expected retained generation %s to exist: %v", wantName, err)
		}
	}

	// 16-goroutine concurrent Lock/Unlock/Read/Status stress check under -race.
	var wg sync.WaitGroup
	errCh := make(chan error, 16*20)
	for g := range 16 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 10 {
				if !store.Initialized() {
					errCh <- fmt.Errorf("g%d/%d: Initialized() returned false", id, i)
					return
				}
				switch (id + i) % 4 {
				case 0:
					if _, err := store.ReadSnapshot(); err != nil {
						errCh <- fmt.Errorf("g%d/%d ReadSnapshot: %w", id, i, err)
					}
				case 1:
					if _, _, err := store.ReadSnapshotWithEncryptedVault(); err != nil {
						errCh <- fmt.Errorf("g%d/%d ReadSnapshotWithEncryptedVault: %w", id, i, err)
					}
				case 2:
					if _, _, err := store.DecryptPayload(initRes.RootKey); err != nil {
						errCh <- fmt.Errorf("g%d/%d DecryptPayload: %w", id, i, err)
					}
				case 3:
					if err := store.WithLock(func() error {
						_, err := store.readSnapshotUnlocked()
						return err
					}); err != nil {
						errCh <- fmt.Errorf("g%d/%d WithLock: %w", id, i, err)
					}
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent vault access error: %v", err)
	}
}
