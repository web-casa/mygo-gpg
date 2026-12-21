package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/web-casa/mygo-gpg/internal/crypto"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

func TestExportRestoreAllModesAndReadOnlySymlinkWarnings(t *testing.T) {
	dataDir := t.TempDir()
	ps, err := vault.NewProfileStore(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	p1, err := ps.EnsureDefault()
	if err != nil {
		t.Fatal(err)
	}
	v1Dir, _ := ps.VaultDir(p1.ID)
	s1, _ := vault.NewStore(p1.ID, v1Dir)

	keyRec, _, err := pgp.GenerateKey(pgp.GenerateOptions{Name: "Backup User", Email: "bak@example.com", Preset: pgp.PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	initRes, err := s1.Init(vault.InitOptions{
		Username:          "admin",
		Password:          "MasterBackup#2026!",
		InitialKeys:       []pgp.StoredKeyRecord{*keyRec},
		DefaultSigningKey: keyRec.Fingerprint,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(initRes.RootKey)

	freshTOTP := func() string {
		t.Helper()
		c, err := totp.GenerateCode(initRes.TOTPSecret, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	// Exporting INSIDE dataDir or vaultDir MUST be rejected!
	if _, err := Export(ExportOptions{
		Store:              s1,
		DataRootDir:        dataDir,
		ProfileName:        p1.Name,
		Password:           "MasterBackup#2026!",
		TOTPCode:           freshTOTP(),
		OfflineRecoveryKey: initRes.OfflineRecoveryKey,
		OutputPath:         filepath.Join(v1Dir, "evil.mygogpg"),
	}); err == nil {
		t.Fatalf("expected export inside vaultDir to be rejected")
	}

	backupDir := t.TempDir()
	backupPath := filepath.Join(backupDir, "vault.mygogpg")
	expRes, err := Export(ExportOptions{
		Store:              s1,
		DataRootDir:        dataDir,
		ProfileName:        p1.Name,
		Password:           "MasterBackup#2026!",
		TOTPCode:           freshTOTP(),
		OfflineRecoveryKey: initRes.OfflineRecoveryKey,
		OutputPath:         backupPath,
	})
	if err != nil || expRes.KeyCount != 1 {
		t.Fatalf("Export failed: %+v err=%v", expRes, err)
	}

	// Restore Mode 1: Normal into a brand-new profile (different VaultID -> issues fresh offline recovery key).
	p2, err := ps.Create("Restored Normal", "shield", "blue", false)
	if err != nil {
		t.Fatal(err)
	}
	v2Dir, _ := ps.VaultDir(p2.ID)
	s2, _ := vault.NewStore(p2.ID, v2Dir)
	r1, err := Restore(RestoreOptions{
		BackupPath:   backupPath,
		TargetStore:  s2,
		Mode:         ModeNormal,
		Username:     "admin",
		Password:     "MasterBackup#2026!",
		SecondFactor: freshTOTP(),
	})
	if err != nil || r1.KeyCount != 1 || r1.NewOfflineKey == "" {
		t.Fatalf("Restore(normal) into new profile failed: %+v err=%v", r1, err)
	}

	// Restore Mode 2: Recovery code on a READ-ONLY (0400) backup file MUST succeed AND emit explicit warning!
	roPath := filepath.Join(backupDir, "readonly.mygogpg")
	rawBak, _ := os.ReadFile(backupPath)
	_ = os.WriteFile(roPath, rawBak, 0o400)
	defer func() { _ = os.Chmod(roPath, 0o600) }()

	p3, _ := ps.Create("Restored ReadOnly", "shield", "amber", false)
	v3Dir, _ := ps.VaultDir(p3.ID)
	s3, _ := vault.NewStore(p3.ID, v3Dir)
	r2, err := Restore(RestoreOptions{
		BackupPath:             roPath,
		TargetStore:            s3,
		Mode:                   ModeRecovery,
		Username:               "admin",
		Password:               "MasterBackup#2026!",
		SecondFactor:           initRes.RecoveryCodes[0],
		UpdateBackupIfWritable: true,
	})
	if err != nil || !r2.RecoveryCodeUsed || r2.BackupUpdated || len(r2.Warnings) == 0 {
		t.Fatalf("expected read-only restore to succeed with warning, got %+v err=%v", r2, err)
	}

	// Restore Mode 3: Offline recovery key into fresh profile with new password + TOTP reset.
	p4, _ := ps.Create("Restored Offline", "key", "emerald", false)
	v4Dir, _ := ps.VaultDir(p4.ID)
	s4, _ := vault.NewStore(p4.ID, v4Dir)
	r3, err := Restore(RestoreOptions{
		BackupPath:         backupPath,
		TargetStore:        s4,
		Mode:               ModeOfflineRoot,
		OfflineRecoveryKey: initRes.OfflineRecoveryKey,
		NewPassword:        "BrandNewPassword#2026!",
		RotateRecoveryKey:  true,
		ResetTOTP:          true,
	})
	if err != nil || r3.NewOfflineKey == "" || r3.NewTOTPSecret == "" || len(r3.NewRecoveryCodes) != 8 {
		t.Fatalf("Restore(offline) failed: %+v err=%v", r3, err)
	}

	// Regression BUG-004: restoring over an already-initialized vault with ForceOverwrite=false MUST fail
	// and leave the existing vault intact; ForceOverwrite=true succeeds and preserves timestamped audit.log!
	existingAuditPath := s2.AuditPath()
	if err := os.WriteFile(existingAuditPath, []byte("{\"action\":\"existing\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	origSnap, err := s2.ReadSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Restore(RestoreOptions{
		BackupPath:   backupPath,
		TargetStore:  s2,
		Mode:         ModeNormal,
		Username:     "admin",
		Password:     "MasterBackup#2026!",
		SecondFactor: freshTOTP(),
	}); err == nil {
		t.Fatalf("BUG-004: expected Restore over initialized vault without ForceOverwrite to fail")
	}
	afterFailSnap, err := s2.ReadSnapshot()
	if err != nil || afterFailSnap.Pointer.CommitSeq != origSnap.Pointer.CommitSeq {
		t.Fatalf("BUG-004: rejected Restore mutated existing vault: %+v vs %+v", afterFailSnap, origSnap)
	}

	// Put a dummy audit log in a fresh export so inner.AuditLogBase64 is non-empty.
	_ = os.WriteFile(s1.AuditPath(), []byte("{\"action\":\"from-backup\"}\n"), 0o600)
	backupWithAuditPath := filepath.Join(backupDir, "vault-audit.mygogpg")
	if _, err := Export(ExportOptions{
		Store:              s1,
		DataRootDir:        dataDir,
		ProfileName:        p1.Name,
		Password:           "MasterBackup#2026!",
		TOTPCode:           freshTOTP(),
		OfflineRecoveryKey: initRes.OfflineRecoveryKey,
		OutputPath:         backupWithAuditPath,
	}); err != nil {
		t.Fatal(err)
	}

	rForce, err := Restore(RestoreOptions{
		BackupPath:     backupWithAuditPath,
		TargetStore:    s2,
		Mode:           ModeNormal,
		Username:       "admin",
		Password:       "MasterBackup#2026!",
		SecondFactor:   freshTOTP(),
		ForceOverwrite: true,
	})
	if err != nil {
		t.Fatalf("Restore with ForceOverwrite=true failed: %v", err)
	}
	_ = rForce
	matches, err := filepath.Glob(filepath.Join(v2Dir, "audit.log.pre-restore-*"))
	if err != nil || len(matches) == 0 {
		t.Fatalf("BUG-004: expected timestamped audit.log.pre-restore-* file, got matches=%v err=%v", matches, err)
	}
	prevAudit, _ := os.ReadFile(matches[0])
	if !strings.Contains(string(prevAudit), "existing") {
		t.Fatalf("unexpected preserved audit log content: %q", string(prevAudit))
	}
}

func TestMigrateLegacyGPGToolsWhitelistDropsConfAntiRCE(t *testing.T) {
	// Build a synthetic legacy gpgtools v2 .gpgvault containing a real OpenPGP key in classic secring.gpg
	// PLUS malicious gpg.conf, gpg-agent.conf, shell script, and symlink!
	rec, _, err := pgp.GenerateKey(pgp.GenerateOptions{Name: "Legacy User", Email: "legacy@example.com", Preset: pgp.PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	rawSec, err := pgp.ExportPrivateKey(*rec, "", "", true)
	if err != nil {
		t.Fatal(err)
	}

	var tarBuf bytes.Buffer
	gw := gzip.NewWriter(&tarBuf)
	tw := tar.NewWriter(gw)
	addFile := func(name string, body []byte) {
		_ = tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Size: int64(len(body)), Mode: 0o600})
		_, _ = tw.Write(body)
	}
	addFile("secring.gpg", rawSec)
	addFile("gpg.conf", []byte("load-extension /tmp/evil.so\n"))
	addFile("gpg-agent.conf", []byte("pinentry-program /bin/sh\n"))
	addFile("evil.sh", []byte("#!/bin/sh\necho pwned\n"))
	_ = tw.WriteHeader(&tar.Header{Name: "badlink", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd", Mode: 0o777})
	_ = tw.Close()
	_ = gw.Close()

	// Encrypt into legacy gpgtools v2 envelope format (UnwrapLegacyKey uses nil AAD; payload/vault use v2 string AAD).
	legacyPass := "LegacyVaultPass#2026!"
	rootKey, _ := crypto.RandomBytes(32)
	dataKey, _ := crypto.RandomBytes(32)

	wrapLegacy := func(secret string, material []byte) crypto.WrappedKey {
		salt, _ := crypto.RandomBytes(16)
		params := crypto.KDFParams{Time: 1, Memory: 8 * 1024, Threads: 1, KeyLen: 32}
		kek, _ := crypto.DeriveKey(secret, salt, params)
		box, _ := crypto.EncryptWithAAD(kek, material, nil)
		return crypto.WrappedKey{Salt: base64.StdEncoding.EncodeToString(salt), Params: params, Blob: box}
	}

	legVaultPlain, _ := json.Marshal(legacyVaultData{TOTPSecret: "JBSWY3DPEHPK3PXP"})
	encVault, _ := crypto.EncryptWithAAD(rootKey, legVaultPlain, []byte("gpgtools:vault:v2:legacyadmin"))

	legPayload := legacyPayload{
		State: legacyState{
			Version:           2,
			Username:          "legacyadmin",
			CreatedAt:         time.Now().UTC(),
			RootKeyByPassword: wrapLegacy(legacyPass, rootKey),
			RootKeyByRecovery: wrapLegacy("OFFLINE-REC", rootKey),
		},
		EncryptedVault: encVault,
		GPGHomeArchive: base64.StdEncoding.EncodeToString(tarBuf.Bytes()),
	}
	legPayloadBytes, _ := json.Marshal(legPayload)
	sealedPayload, _ := crypto.EncryptWithAAD(dataKey, legPayloadBytes, []byte("gpgtools:backup:v2:legacyadmin"))

	env := legacyEnvelope{
		Version:              2,
		Username:             "legacyadmin",
		ExportedAt:           time.Now().UTC(),
		DataKeyByPassword:    wrapLegacy(legacyPass, dataKey),
		DataKeyByRecoveryKey: wrapLegacy("OFFLINE-REC", dataKey),
		Payload:              sealedPayload,
	}
	envBytes, _ := json.Marshal(env)
	legPath := filepath.Join(t.TempDir(), "legacy.gpgvault")
	_ = os.WriteFile(legPath, envBytes, 0o600)

	// Run migration into a fresh mygo-gpg store!
	ps, _ := vault.NewProfileStore(t.TempDir())
	prof, _ := ps.EnsureDefault()
	vDir, _ := ps.VaultDir(prof.ID)
	targetStore, _ := vault.NewStore(prof.ID, vDir)

	res, err := MigrateFromGPGTools(context.Background(), MigrateGPGToolsOptions{
		LegacyBackupPath: legPath,
		TargetStore:      targetStore,
		Password:         legacyPass,
	})
	if err != nil {
		t.Fatalf("MigrateFromGPGTools failed: %v", err)
	}
	if res.ImportedKeys != 1 || res.SecretKeys != 1 || !res.PreservedTOTP || len(res.NewRecoveryCodes) != 8 || res.NewOfflineKey == "" {
		t.Fatalf("unexpected migration result: %+v", res)
	}
	// Verify all 4 unsafe files (gpg.conf, gpg-agent.conf, evil.sh, badlink) were strictly dropped!
	if len(res.DroppedUnsafeFiles) != 4 {
		t.Fatalf("expected 4 dropped unsafe files, got %v", res.DroppedUnsafeFiles)
	}
}
