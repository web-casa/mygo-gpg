package backup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/web-casa/mygo-gpg/internal/crypto"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

func TestShard2P21FailedRestoreAndExportDoNotConsumeTOTP(t *testing.T) {
	ps, s1, dataDir, v1Dir, initRes, freshTOTP := setupInitializedVault(t)
	const goodPass = "MasterBackup#2026!"

	// 1. Export preflight failure (existing output without Overwrite) must NOT consume TOTP code.
	existingOut := filepath.Join(t.TempDir(), "existing.mygogpg")
	if err := os.WriteFile(existingOut, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	codeExport := freshTOTP()
	if _, err := Export(ExportOptions{
		Store:              s1,
		DataRootDir:        dataDir,
		Password:           goodPass,
		TOTPCode:           codeExport,
		OfflineRecoveryKey: initRes.OfflineRecoveryKey,
		OutputPath:         existingOut,
		Overwrite:          false,
	}); err == nil {
		t.Fatalf("expected Export to fail when output exists without Overwrite")
	}
	if _, err := os.Stat(filepath.Join(v1Dir, "totp_replay.json")); !os.IsNotExist(err) {
		t.Fatalf("S2-P2-1: failed Export preflight must not pollute totp_replay.json, stat err=%v", err)
	}
	// Exact same TOTP code must still succeed with Overwrite=true.
	if _, err := Export(ExportOptions{
		Store:              s1,
		DataRootDir:        dataDir,
		Password:           goodPass,
		TOTPCode:           codeExport,
		OfflineRecoveryKey: initRes.OfflineRecoveryKey,
		OutputPath:         existingOut,
		Overwrite:          true,
	}); err != nil {
		t.Fatalf("S2-P2-1: expected unconsumed TOTP code to succeed on retry Export: %v", err)
	}

	// 2. Restore failure (missing ForceOverwrite on initialized target) must NOT consume TOTP code.
	p2, err := ps.Create("Target", "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	v2Dir, err := ps.VaultDir(p2.ID)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := vault.NewStore(p2.ID, v2Dir)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := s2.Init(vault.InitOptions{Username: "target", Password: "TargetPassword#2026!"})
	if err != nil {
		t.Fatal(err)
	}
	crypto.ZeroBytes(r2.RootKey)

	codeRestore := freshTOTP()
	if _, err := Restore(RestoreOptions{
		BackupPath:     existingOut,
		TargetStore:    s2,
		Mode:           ModeNormal,
		Password:       goodPass,
		SecondFactor:   codeRestore,
		ForceOverwrite: false,
	}); err == nil || !strings.Contains(err.Error(), "ForceOverwrite") {
		t.Fatalf("expected Restore without ForceOverwrite to fail, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(v2Dir, "totp_replay.json")); !os.IsNotExist(err) {
		t.Fatalf("S2-P2-1: failed Restore without ForceOverwrite must not pollute TargetStore totp_replay.json, stat err=%v", err)
	}
	// Exact same TOTP code must succeed when ForceOverwrite=true is supplied!
	if _, err := Restore(RestoreOptions{
		BackupPath:     existingOut,
		TargetStore:    s2,
		Mode:           ModeNormal,
		Password:       goodPass,
		SecondFactor:   codeRestore,
		ForceOverwrite: true,
	}); err != nil {
		t.Fatalf("S2-P2-1: expected unconsumed TOTP code to succeed on retry Restore: %v", err)
	}
}

func TestShard2P25AndP26NilCtxAndNonRegularInputs(t *testing.T) {
	id, err := crypto.NewUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	targetStore, err := vault.NewStore(id, filepath.Join(t.TempDir(), "vault"))
	if err != nil {
		t.Fatal(err)
	}

	// Nil context must not panic in MigrateFromGPGTools.
	missingPath := filepath.Join(t.TempDir(), "missing.gpgvault")
	//nolint:staticcheck // intentionally verifying nil ctx normalization
	if _, err := MigrateFromGPGTools(nil, MigrateGPGToolsOptions{
		LegacyBackupPath: missingPath,
		TargetStore:      targetStore,
		Password:         "StrongPassword#2026!",
	}); err == nil {
		t.Fatalf("expected error for missing legacy backup path")
	}

	// Directory input must be rejected by both Restore and MigrateFromGPGTools.
	dirPath := t.TempDir()
	if _, err := Restore(RestoreOptions{
		BackupPath:  dirPath,
		TargetStore: targetStore,
		Mode:        ModeNormal,
		Password:    "StrongPassword#2026!",
	}); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("S2-P2-6: expected Restore to reject directory, got %v", err)
	}
	//nolint:staticcheck // intentionally verifying nil ctx normalization
	if _, err := MigrateFromGPGTools(nil, MigrateGPGToolsOptions{
		LegacyBackupPath: dirPath,
		TargetStore:      targetStore,
		Password:         "StrongPassword#2026!",
	}); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("S2-P2-6: expected MigrateFromGPGTools to reject directory, got %v", err)
	}
}
