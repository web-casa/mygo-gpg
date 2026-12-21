package vault

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/web-casa/mygo-gpg/internal/crypto"
)

// FuzzVaultManifest fuzzes arbitrary manifest.json and highwater.json payloads
// against readAndVerifyGenerationManifest and verifyHighWaterMark (must never panic).
func FuzzVaultManifest(f *testing.F) {
	f.Add([]byte("{}"), []byte("{}"))
	f.Add([]byte(`{"schema_version":1,"vault_id":"00000000-0000-4000-8000-000000000001","generation":"gen-00000001","commit_seq":1,"key_epoch":1,"files":{"state.json":{"sha256":"abc","size":10}}}`), []byte(`{"vault_id":"00000000-0000-4000-8000-000000000001","key_epoch":1,"commit_seq":1,"tag":"AAAA"}`))
	f.Add([]byte(`not-json`), []byte(`not-json`))
	f.Add([]byte(""), []byte(""))
	f.Add([]byte(`{"files":{"state.json":{"size":-1}}}`), []byte(`{"key_epoch":0,"commit_seq":9999999999999999999,"tag":""}`))

	vaultID := "00000000-0000-4000-8000-000000000001"
	rootKey, err := crypto.RandomBytes(32)
	if err != nil {
		f.Fatal(err)
	}
	dir := f.TempDir()
	store, err := NewStore(vaultID, dir)
	if err != nil {
		f.Fatal(err)
	}
	genDir := filepath.Join(store.generationsDir(), "gen-00000001")
	if err := os.MkdirAll(genDir, 0o700); err != nil {
		f.Fatal(err)
	}
	for _, name := range []string{"state.json", "vault.enc", "index.json"} {
		if err := os.WriteFile(filepath.Join(genDir, name), []byte("{}"), 0o600); err != nil {
			f.Fatal(err)
		}
	}
	ptr := CurrentPointer{
		SchemaVersion: vaultSchemaVersion,
		VaultID:       vaultID,
		CommitSeq:     1,
		KeyEpoch:      1,
		Generation:    "gen-00000001",
	}
	snap := &Snapshot{
		Pointer: ptr,
		State:   State{VaultID: vaultID, KeyEpoch: 1},
		GenDir:  genDir,
	}

	f.Fuzz(func(t *testing.T, manifestData, hwData []byte) {
		if err := os.WriteFile(filepath.Join(genDir, "manifest.json"), manifestData, 0o600); err != nil {
			t.Fatal(err)
		}
		_, _ = readAndVerifyGenerationManifest(genDir, ptr)

		if err := os.WriteFile(store.highWaterPath(), hwData, 0o600); err != nil {
			t.Fatal(err)
		}
		_ = store.verifyHighWaterMark(snap, rootKey)
	})
}
