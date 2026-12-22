//go:build !windows

package backup

import (
	"context"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/web-casa/mygo-gpg/internal/crypto"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

func TestShard2P26RejectsFIFOInputs(t *testing.T) {
	id, err := crypto.NewUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	targetStore, err := vault.NewStore(id, filepath.Join(t.TempDir(), "vault"))
	if err != nil {
		t.Fatal(err)
	}
	fifoPath := filepath.Join(t.TempDir(), "backup.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo failed: %v", err)
	}

	if _, err := Restore(RestoreOptions{
		BackupPath:  fifoPath,
		TargetStore: targetStore,
		Mode:        ModeNormal,
		Password:    "StrongPassword#2026!",
	}); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("S2-P2-6: expected Restore to reject FIFO without blocking, got %v", err)
	}
	if _, err := MigrateFromGPGTools(context.Background(), MigrateGPGToolsOptions{
		LegacyBackupPath: fifoPath,
		TargetStore:      targetStore,
		Password:         "StrongPassword#2026!",
	}); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("S2-P2-6: expected MigrateFromGPGTools to reject FIFO without blocking, got %v", err)
	}
}
