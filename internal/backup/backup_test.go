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
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/web-casa/mygo-gpg/internal/crypto"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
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
	_ = os.Remove(filepath.Join(v1Dir, "totp_replay.json"))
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

	_ = os.Remove(filepath.Join(v2Dir, "totp_replay.json"))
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

func setupInitializedVault(t *testing.T) (*vault.ProfileStore, *vault.Store, string, string, *vault.InitResult, func() string) {
	t.Helper()
	dataDir := t.TempDir()
	ps, err := vault.NewProfileStore(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	p, err := ps.EnsureDefault()
	if err != nil {
		t.Fatal(err)
	}
	vDir, err := ps.VaultDir(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	s, err := vault.NewStore(p.ID, vDir)
	if err != nil {
		t.Fatal(err)
	}
	keyRec, _, err := pgp.GenerateKey(pgp.GenerateOptions{Name: "Matrix User", Email: "matrix@example.com", Preset: pgp.PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	initRes, err := s.Init(vault.InitOptions{
		Username:          "admin",
		Password:          "MasterBackup#2026!",
		InitialKeys:       []pgp.StoredKeyRecord{*keyRec},
		DefaultSigningKey: keyRec.Fingerprint,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { crypto.ZeroBytes(initRes.RootKey) })
	freshTOTP := func() string {
		t.Helper()
		c, err := totp.GenerateCode(initRes.TOTPSecret, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	return ps, s, dataDir, vDir, initRes, freshTOTP
}

func TestExportBoundaryConditions(t *testing.T) {
	_, s, dataDir, _, initRes, freshTOTP := setupInitializedVault(t)
	outDir := t.TempDir()
	const goodPass = "MasterBackup#2026!"

	// Nil store / empty path.
	if _, err := Export(ExportOptions{OutputPath: filepath.Join(outDir, "a.mygogpg")}); err == nil {
		t.Fatal("expected nil store error")
	}
	if _, err := Export(ExportOptions{Store: s, DataRootDir: dataDir, OutputPath: "  "}); err == nil {
		t.Fatal("expected empty output path error")
	}

	// Missing / wrong master password under explicit ExportAuthPassword.
	for _, pw := range []string{"", "WrongPassword#1234!"} {
		if _, err := Export(ExportOptions{
			Store: s, DataRootDir: dataDir, AuthMode: ExportAuthPassword, Password: pw, TOTPCode: freshTOTP(),
			OfflineRecoveryKey: initRes.OfflineRecoveryKey, OutputPath: filepath.Join(outDir, "badpw.mygogpg"),
		}); err == nil {
			t.Fatalf("expected export with password %q to fail", pw)
		}
	}
	// Missing / wrong TOTP.
	for _, code := range []string{"", "000000"} {
		if code == freshTOTP() {
			code = "999999"
		}
		if _, err := Export(ExportOptions{
			Store: s, DataRootDir: dataDir, Password: goodPass, TOTPCode: code,
			OfflineRecoveryKey: initRes.OfflineRecoveryKey, OutputPath: filepath.Join(outDir, "badtotp.mygogpg"),
		}); err == nil {
			t.Fatalf("expected export with TOTP %q to fail", code)
		}
	}
	// Empty offline recovery key is now allowed (simplified A2 password+TOTP export),
	// while a wrong non-empty offline recovery key MUST still be rejected!
	if _, err := Export(ExportOptions{
		Store: s, DataRootDir: dataDir, Password: goodPass, TOTPCode: freshTOTP(),
		OfflineRecoveryKey: "WRONG-OFFLINE-KEY-1234", OutputPath: filepath.Join(outDir, "badrk.mygogpg"),
	}); err == nil {
		t.Fatalf("expected export with wrong non-empty offline recovery key to fail")
	}
	if _, err := Export(ExportOptions{
		Store: s, DataRootDir: dataDir, Password: goodPass, TOTPCode: freshTOTP(),
		OfflineRecoveryKey: "", OutputPath: filepath.Join(outDir, "pwonly.mygogpg"),
	}); err != nil {
		t.Fatalf("expected simplified password+TOTP export without offline recovery key to succeed: %v", err)
	}

	// Export inside dataDir (not just vaultDir) rejected.
	if _, err := Export(ExportOptions{
		Store: s, DataRootDir: dataDir, Password: goodPass, TOTPCode: freshTOTP(),
		OfflineRecoveryKey: initRes.OfflineRecoveryKey, OutputPath: filepath.Join(dataDir, "nested", "evil.mygogpg"),
	}); err == nil {
		t.Fatal("expected export inside dataDir to be rejected")
	}

	// Valid export, then target exists without Overwrite=true -> reject, with Overwrite=true -> succeed.
	_ = os.Remove(filepath.Join(s.Dir(), "totp_replay.json"))
	bakPath := filepath.Join(outDir, "target.mygogpg")
	if _, err := Export(ExportOptions{
		Store: s, DataRootDir: dataDir, Password: goodPass, TOTPCode: freshTOTP(),
		OfflineRecoveryKey: initRes.OfflineRecoveryKey, OutputPath: bakPath,
	}); err != nil {
		t.Fatalf("initial Export failed: %v", err)
	}
	_ = os.Remove(filepath.Join(s.Dir(), "totp_replay.json"))
	if _, err := Export(ExportOptions{
		Store: s, DataRootDir: dataDir, Password: goodPass, TOTPCode: freshTOTP(),
		OfflineRecoveryKey: initRes.OfflineRecoveryKey, OutputPath: bakPath, Overwrite: false,
	}); err == nil {
		t.Fatal("expected Export over existing file without Overwrite=true to fail")
	}
	_ = os.Remove(filepath.Join(s.Dir(), "totp_replay.json"))
	if _, err := Export(ExportOptions{
		Store: s, DataRootDir: dataDir, Password: goodPass, TOTPCode: freshTOTP(),
		OfflineRecoveryKey: initRes.OfflineRecoveryKey, OutputPath: bakPath, Overwrite: true,
	}); err != nil {
		t.Fatalf("expected Export with Overwrite=true to succeed: %v", err)
	}

	// Symlink output path rejected.
	linkPath := filepath.Join(outDir, "link.mygogpg")
	if err := os.Symlink(bakPath, linkPath); err == nil {
		if _, err := Export(ExportOptions{
			Store: s, DataRootDir: dataDir, Password: goodPass, TOTPCode: freshTOTP(),
			OfflineRecoveryKey: initRes.OfflineRecoveryKey, OutputPath: linkPath, Overwrite: true,
		}); err == nil {
			t.Fatal("expected Export over symlink path to be rejected")
		}
	}

	// Read-only output directory atomic failure leaves no partial file (POSIX directory mode bits do not apply on Windows).
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		roDir := filepath.Join(outDir, "ro-dir")
		if err := os.MkdirAll(roDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(roDir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(roDir, 0o700) })
		roOut := filepath.Join(roDir, "fail.mygogpg")
		if _, err := Export(ExportOptions{
			Store: s, DataRootDir: dataDir, Password: goodPass, TOTPCode: freshTOTP(),
			OfflineRecoveryKey: initRes.OfflineRecoveryKey, OutputPath: roOut,
		}); err == nil {
			t.Fatal("expected Export into read-only directory to fail")
		}
		entries, err := os.ReadDir(roDir)
		if err != nil || len(entries) != 0 {
			t.Fatalf("expected ZERO partial files in read-only dir, found %v err=%v", entries, err)
		}
	}
}

func TestRestore3x2x2MatrixAndConsecutiveAuditPreservation(t *testing.T) {
	ps, s1, dataDir, _, initRes, freshTOTP := setupInitializedVault(t)
	const goodPass = "MasterBackup#2026!"
	backupDir := t.TempDir()
	_ = os.WriteFile(s1.AuditPath(), []byte("{\"action\":\"source-backup\"}\n"), 0o600)
	bakPath := filepath.Join(backupDir, "matrix.mygogpg")
	if _, err := Export(ExportOptions{
		Store: s1, DataRootDir: dataDir, Password: goodPass, TOTPCode: freshTOTP(),
		OfflineRecoveryKey: initRes.OfflineRecoveryKey, OutputPath: bakPath,
	}); err != nil {
		t.Fatal(err)
	}

	// 3 modes × 3 target states (empty, initialized without ForceOverwrite, initialized with ForceOverwrite)
	// × {RotateRecoveryKey, ResetTOTP} options for offline recovery.
	modes := []RestoreMode{ModeNormal, ModeRecovery, ModeOfflineRoot}
	type flagOpt struct {
		name      string
		rotRec    bool
		resetTOTP bool
	}
	for _, mode := range modes {
		for _, targetInit := range []string{"empty", "init_no_force", "init_force"} {
			flagCases := []flagOpt{{name: "default"}}
			if mode == ModeOfflineRoot && targetInit == "empty" {
				flagCases = []flagOpt{
					{name: "rot=0/totp=0", rotRec: false, resetTOTP: false},
					{name: "rot=1/totp=0", rotRec: true, resetTOTP: false},
					{name: "rot=0/totp=1", rotRec: false, resetTOTP: true},
					{name: "rot=1/totp=1", rotRec: true, resetTOTP: true},
				}
			} else if mode == ModeOfflineRoot && targetInit == "init_force" {
				flagCases = []flagOpt{
					{name: "rot=1/totp=1", rotRec: true, resetTOTP: true},
				}
			}
			for _, flags := range flagCases {
				name := string(mode) + "/" + targetInit + "/" + flags.name
				t.Run(name, func(t *testing.T) {
					p, err := ps.Create("m-"+strings.ReplaceAll(name, "/", "-"), "shield", "blue", false)
					if err != nil {
						t.Fatal(err)
					}
					vDir, _ := ps.VaultDir(p.ID)
					ts, _ := vault.NewStore(p.ID, vDir)

					var origSeq uint64
					if targetInit != "empty" {
						k, _, _ := pgp.GenerateKey(pgp.GenerateOptions{Name: "Existing", Email: "ex@example.com", Preset: pgp.PresetEd25519})
						ir, err := ts.Init(vault.InitOptions{Username: "other", Password: "ExistingPassword#2026!", InitialKeys: []pgp.StoredKeyRecord{*k}})
						if err != nil {
							t.Fatal(err)
						}
						crypto.ZeroBytes(ir.RootKey)
						sn, err := ts.ReadSnapshot()
						if err != nil {
							t.Fatal(err)
						}
						origSeq = sn.Pointer.CommitSeq
					}

					opts := RestoreOptions{
						BackupPath:         bakPath,
						TargetStore:        ts,
						Mode:               mode,
						Username:           "admin",
						Password:           goodPass,
						OfflineRecoveryKey: initRes.OfflineRecoveryKey,
						NewPassword:        "NewOfflinePass#2026!",
						RotateRecoveryKey:  flags.rotRec,
						ResetTOTP:          flags.resetTOTP,
						ForceOverwrite:     targetInit == "init_force",
					}
					switch mode {
					case ModeNormal:
						opts.SecondFactor = freshTOTP()
					case ModeRecovery:
						opts.SecondFactor = initRes.RecoveryCodes[0]
					}

					res, err := Restore(opts)
					if targetInit == "init_no_force" {
						if err == nil {
							t.Fatalf("expected initialized target without ForceOverwrite to fail")
						}
						sn, sErr := ts.ReadSnapshot()
						if sErr != nil || sn.Pointer.CommitSeq != origSeq {
							t.Fatalf("rejected restore mutated existing vault: %+v err=%v", sn, sErr)
						}
						return
					}
					if err != nil {
						t.Fatalf("Restore failed: %v", err)
					}
					if res.KeyCount != 1 {
						t.Fatalf("expected 1 restored key, got %+v", res)
					}
					if mode == ModeOfflineRoot {
						if flags.rotRec && res.NewOfflineKey == "" {
							t.Fatalf("expected NewOfflineKey when RotateRecoveryKey=true")
						}
						if !flags.rotRec && res.NewOfflineKey != "" {
							t.Fatalf("unexpected NewOfflineKey when RotateRecoveryKey=false")
						}
						if flags.resetTOTP && (res.NewTOTPSecret == "" || len(res.NewRecoveryCodes) != 8) {
							t.Fatalf("expected NewTOTPSecret & 8 recovery codes when ResetTOTP=true")
						}
						if !flags.resetTOTP && res.NewTOTPSecret != "" {
							t.Fatalf("unexpected NewTOTPSecret when ResetTOTP=false")
						}
					}
				})
			}
		}
	}

	// Consecutive force restores (3x) verifying audit.log.pre-restore-* are preserved without clobbering!
	pc, err := ps.Create("consecutive-audit", "shield", "green", false)
	if err != nil {
		t.Fatal(err)
	}
	vcDir, _ := ps.VaultDir(pc.ID)
	sc, _ := vault.NewStore(pc.ID, vcDir)
	for i := 1; i <= 3; i++ {
		if i > 1 {
			time.Sleep(10 * time.Millisecond)
			_ = os.Remove(filepath.Join(vcDir, "totp_replay.json"))
		}
		res, err := Restore(RestoreOptions{
			BackupPath:     bakPath,
			TargetStore:    sc,
			Mode:           ModeNormal,
			Username:       "admin",
			Password:       goodPass,
			SecondFactor:   freshTOTP(),
			ForceOverwrite: true,
		})
		if err != nil {
			t.Fatalf("restore #%d failed: %v", i, err)
		}
		_ = res
		// Overwrite audit.log with a unique marker so next force restore archives it.
		marker := "{\"seq\":" + string(rune('0'+i)) + "}\n"
		if err := os.WriteFile(sc.AuditPath(), []byte(marker), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// One final 4th restore to archive marker #3 as well -> expect 3 distinct pre-restore files!
	_ = os.Remove(filepath.Join(vcDir, "totp_replay.json"))
	if _, err := Restore(RestoreOptions{
		BackupPath:     bakPath,
		TargetStore:    sc,
		Mode:           ModeNormal,
		Username:       "admin",
		Password:       goodPass,
		SecondFactor:   freshTOTP(),
		ForceOverwrite: true,
	}); err != nil {
		t.Fatalf("restore #4 failed: %v", err)
	}
	matches, err := filepath.Glob(filepath.Join(vcDir, "audit.log.pre-restore-*"))
	if err != nil || len(matches) != 3 {
		t.Fatalf("expected 3 distinct audit.log.pre-restore-* files, got %d (%v) err=%v", len(matches), matches, err)
	}
	seen := make(map[string]bool)
	for _, m := range matches {
		b, err := os.ReadFile(m)
		if err != nil {
			t.Fatal(err)
		}
		seen[strings.TrimSpace(string(b))] = true
	}
	for i := 1; i <= 3; i++ {
		want := "{\"seq\":" + string(rune('0'+i)) + "}"
		if !seen[want] {
			t.Fatalf("missing archived audit marker %q in %v", want, seen)
		}
	}

	// Read-only 0444 backup file with UpdateBackupIfWritable=true emits non-fatal warning.
	ro0444 := filepath.Join(backupDir, "ro0444.mygogpg")
	rawBak, _ := os.ReadFile(bakPath)
	_ = os.WriteFile(ro0444, rawBak, 0o444)
	t.Cleanup(func() { _ = os.Chmod(ro0444, 0o600) })
	pRO, _ := ps.Create("ro0444", "shield", "red", false)
	vRODir, _ := ps.VaultDir(pRO.ID)
	sRO, _ := vault.NewStore(pRO.ID, vRODir)
	rRO, err := Restore(RestoreOptions{
		BackupPath:             ro0444,
		TargetStore:            sRO,
		Mode:                   ModeRecovery,
		Username:               "admin",
		Password:               goodPass,
		SecondFactor:           initRes.RecoveryCodes[1],
		UpdateBackupIfWritable: true,
	})
	if err != nil || !rRO.RecoveryCodeUsed || rRO.BackupUpdated || len(rRO.Warnings) == 0 {
		t.Fatalf("expected 0444 read-only backup restore to succeed with warning, got %+v err=%v", rRO, err)
	}

	// Writable backup file with UpdateBackupIfWritable=true persists consumed recovery code and blocks replay!
	rwPath := filepath.Join(backupDir, "writable.mygogpg")
	_ = os.WriteFile(rwPath, rawBak, 0o600)
	pRW, _ := ps.Create("rw-rec", "shield", "purple", false)
	vRWDir, _ := ps.VaultDir(pRW.ID)
	sRW, _ := vault.NewStore(pRW.ID, vRWDir)
	rRW, err := Restore(RestoreOptions{
		BackupPath:             rwPath,
		TargetStore:            sRW,
		Mode:                   ModeRecovery,
		Username:               "admin",
		Password:               goodPass,
		SecondFactor:           initRes.RecoveryCodes[2],
		UpdateBackupIfWritable: true,
	})
	if err != nil || !rRW.RecoveryCodeUsed || !rRW.BackupUpdated {
		t.Fatalf("expected writable backup to be updated, got %+v err=%v", rRW, err)
	}
	if _, err := Restore(RestoreOptions{
		BackupPath:   rwPath,
		TargetStore:  sRW,
		Mode:         ModeRecovery,
		Username:     "admin",
		Password:     goodPass,
		SecondFactor: initRes.RecoveryCodes[2],
	}); err == nil {
		t.Fatal("expected replaying consumed recovery code against updated backup to fail")
	}

	// Symlink backup file with UpdateBackupIfWritable=true succeeds with warning and leaves symlink untouched.
	symBak := filepath.Join(backupDir, "sym.mygogpg")
	if err := os.Symlink(bakPath, symBak); err == nil {
		pSym, _ := ps.Create("sym-rec", "shield", "teal", false)
		vSymDir, _ := ps.VaultDir(pSym.ID)
		sSym, _ := vault.NewStore(pSym.ID, vSymDir)
		rSym, err := Restore(RestoreOptions{
			BackupPath:             symBak,
			TargetStore:            sSym,
			Mode:                   ModeRecovery,
			Username:               "admin",
			Password:               goodPass,
			SecondFactor:           initRes.RecoveryCodes[3],
			UpdateBackupIfWritable: true,
		})
		if err != nil || rSym.BackupUpdated || len(rSym.Warnings) == 0 {
			t.Fatalf("expected symlink backup restore to warn and leave symlink untouched, got %+v err=%v", rSym, err)
		}
	}
}

func TestCorruptBackupFilesRejected(t *testing.T) {
	ps, s1, dataDir, _, initRes, freshTOTP := setupInitializedVault(t)
	const goodPass = "MasterBackup#2026!"
	dir := t.TempDir()
	bakPath := filepath.Join(dir, "good.mygogpg")
	if _, err := Export(ExportOptions{
		Store: s1, DataRootDir: dataDir, Password: goodPass, TOTPCode: freshTOTP(),
		OfflineRecoveryKey: initRes.OfflineRecoveryKey, OutputPath: bakPath,
	}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(bakPath)
	pT, _ := ps.Create("corrupt-target", "shield", "gray", false)
	vTDir, _ := ps.VaultDir(pT.ID)
	sT, _ := vault.NewStore(pT.ID, vTDir)

	// 1. Truncated header / payload.
	truncPath := filepath.Join(dir, "trunc.mygogpg")
	_ = os.WriteFile(truncPath, raw[:len(raw)/2], 0o600)
	if _, err := Restore(RestoreOptions{BackupPath: truncPath, TargetStore: sT, Mode: ModeNormal, Password: goodPass, SecondFactor: freshTOTP()}); err == nil {
		t.Fatal("expected truncated backup to fail")
	}

	// 2. Flipped ciphertext byte inside envelope.Payload.Ciphertext.
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	ctBytes, _ := base64.StdEncoding.DecodeString(env.Payload.Ciphertext)
	ctBytes[len(ctBytes)/2] ^= 0xFF
	envFlipped := env
	envFlipped.Payload.Ciphertext = base64.StdEncoding.EncodeToString(ctBytes)
	flipJSON, _ := json.Marshal(envFlipped)
	flipPath := filepath.Join(dir, "flip.mygogpg")
	_ = os.WriteFile(flipPath, flipJSON, 0o600)
	if _, err := Restore(RestoreOptions{BackupPath: flipPath, TargetStore: sT, Mode: ModeNormal, Password: goodPass, SecondFactor: freshTOTP()}); err == nil {
		t.Fatal("expected flipped ciphertext byte to fail authentication")
	}

	// 3. Wrong format / magic / version.
	for _, tc := range []struct {
		name string
		fmt  string
		ver  int
	}{
		{"wrong_magic", "evil-backup", 2},
		{"wrong_version", backupFormat, 3},
		{"zero_version", backupFormat, 0},
	} {
		bad := env
		bad.Format = tc.fmt
		bad.Version = tc.ver
		b, _ := json.Marshal(bad)
		p := filepath.Join(dir, tc.name+".mygogpg")
		_ = os.WriteFile(p, b, 0o600)
		if _, err := Restore(RestoreOptions{BackupPath: p, TargetStore: sT, Mode: ModeNormal, Password: goodPass, SecondFactor: freshTOTP()}); err == nil {
			t.Fatalf("expected %s to fail", tc.name)
		}
	}

	// 4. Forged/invalid restore inputs: nil store, wrong username, short NewPassword, bad mode, missing offline key, wrong TOTP.
	if _, err := Restore(RestoreOptions{BackupPath: bakPath}); err == nil {
		t.Fatal("expected nil store error")
	}
	if _, err := Restore(RestoreOptions{BackupPath: bakPath, TargetStore: sT, Mode: ModeNormal, Username: "wrong", Password: goodPass, SecondFactor: freshTOTP()}); err == nil {
		t.Fatal("expected wrong username error")
	}
	if _, err := Restore(RestoreOptions{BackupPath: bakPath, TargetStore: sT, Mode: ModeOfflineRoot, OfflineRecoveryKey: initRes.OfflineRecoveryKey, NewPassword: "short"}); err == nil {
		t.Fatal("expected short NewPassword error")
	}
	if _, err := Restore(RestoreOptions{BackupPath: bakPath, TargetStore: sT, Mode: "bogus", Password: goodPass}); err == nil {
		t.Fatal("expected bogus mode error")
	}
	if _, err := Restore(RestoreOptions{BackupPath: bakPath, TargetStore: sT, Mode: ModeOfflineRoot, NewPassword: "LongEnoughPassword#2026"}); err == nil {
		t.Fatal("expected missing offline recovery key error")
	}
	badTOTP := "000000"
	if badTOTP == freshTOTP() {
		badTOTP = "999999"
	}
	if _, err := Restore(RestoreOptions{BackupPath: bakPath, TargetStore: sT, Mode: ModeNormal, Username: "admin", Password: goodPass, SecondFactor: badTOTP}); err == nil {
		t.Fatal("expected wrong TOTP error")
	}
	if _, err := Restore(RestoreOptions{BackupPath: bakPath, TargetStore: sT, Mode: ModeRecovery, Username: "admin", Password: goodPass, SecondFactor: "INVALID-CODE"}); err == nil {
		t.Fatal("expected invalid recovery code error")
	}

	// 5. Malformed AuditLogBase64 inside authenticated envelope emits non-fatal warning rather than failing restore.
	backupSalt, err := base64.StdEncoding.DecodeString(env.BackupSalt)
	if err != nil {
		t.Fatal(err)
	}
	origRoot, err := crypto.UnwrapKeyWithAAD(goodPass, *env.RootKeyByPassword, vaultSlotAAD(env.VaultID, "password", env.KeyEpoch))
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(origRoot)
	dataKey, err := deriveV2BackupDataKey(origRoot, backupSalt, env.VaultID, env.KeyEpoch, env.CommitSeq)
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(dataKey)
	innerPlain, err := crypto.DecryptWithAAD(dataKey, env.Payload, envelopeV2PayloadAAD(env.VaultID, env.Username, env.KeyEpoch, env.CommitSeq, backupSalt, env.RootKeyByHardware))
	if err != nil {
		t.Fatal(err)
	}
	var inner InnerPayload
	if err := json.Unmarshal(innerPlain, &inner); err != nil {
		t.Fatal(err)
	}
	inner.AuditLogBase64 = "!!!not-base64!!!"
	modInner, _ := json.Marshal(inner)
	reSealed, err := crypto.EncryptWithAAD(dataKey, modInner, envelopeV2PayloadAAD(env.VaultID, env.Username, env.KeyEpoch, env.CommitSeq, backupSalt, env.RootKeyByHardware))
	if err != nil {
		t.Fatal(err)
	}
	badAuditEnv := env
	badAuditEnv.Payload = reSealed
	badAuditPath := filepath.Join(dir, "bad-audit.mygogpg")
	badAuditBytes, _ := json.Marshal(badAuditEnv)
	_ = os.WriteFile(badAuditPath, badAuditBytes, 0o600)
	pBA, _ := ps.Create("bad-audit-target", "shield", "pink", false)
	vBADir, _ := ps.VaultDir(pBA.ID)
	sBA, _ := vault.NewStore(pBA.ID, vBADir)
	rBA, err := Restore(RestoreOptions{BackupPath: badAuditPath, TargetStore: sBA, Mode: ModeNormal, Username: "admin", Password: goodPass, SecondFactor: freshTOTP()})
	if err != nil || len(rBA.Warnings) == 0 {
		t.Fatalf("expected non-fatal warning for malformed AuditLogBase64, got %+v err=%v", rBA, err)
	}

	// 6. Export with non-existent audit.log succeeds cleanly.
	_ = os.Remove(filepath.Join(s1.Dir(), "totp_replay.json"))
	_ = os.Remove(s1.AuditPath())
	noAuditPath := filepath.Join(dir, "no-audit.mygogpg")
	if _, err := Export(ExportOptions{
		Store: s1, DataRootDir: dataDir, Password: goodPass, TOTPCode: freshTOTP(),
		OfflineRecoveryKey: initRes.OfflineRecoveryKey, OutputPath: noAuditPath,
	}); err != nil {
		t.Fatalf("Export without audit.log failed: %v", err)
	}

	// 7. Export when audit.log cannot be read (e.g. directory) emits non-fatal warning rather than failing export.
	if err := os.MkdirAll(s1.AuditPath(), 0o700); err == nil {
		_ = os.Remove(filepath.Join(s1.Dir(), "totp_replay.json"))
		warnAuditPath := filepath.Join(dir, "warn-audit.mygogpg")
		expWarn, err := Export(ExportOptions{
			Store: s1, DataRootDir: dataDir, Password: goodPass, TOTPCode: freshTOTP(),
			OfflineRecoveryKey: initRes.OfflineRecoveryKey, OutputPath: warnAuditPath,
		})
		if err != nil || len(expWarn.Warnings) == 0 {
			t.Fatalf("expected non-fatal audit warning on Export, got %+v err=%v", expWarn, err)
		}
		_ = os.Remove(s1.AuditPath())
	}

	// 8. Export v2 retains TrustTierHardware slots in RootKeyByHardware and strips inner vault slots cleanly.
	snap, box, err := s1.ReadSnapshotWithEncryptedVault()
	if err != nil {
		t.Fatal(err)
	}
	rk, err := crypto.UnwrapKeyWithAAD(goodPass, snap.State.PasswordSlot, vaultSlotAAD(snap.State.VaultID, "password", snap.State.KeyEpoch))
	if err != nil {
		t.Fatal(err)
	}
	plainVault, err := crypto.DecryptWithAAD(rk, box, vault.PayloadAAD(snap.State, snap.Pointer.CommitSeq))
	if err != nil {
		t.Fatal(err)
	}
	var vp vault.VaultPayload
	_ = json.Unmarshal(plainVault, &vp)
	hwState := snap.State
	hwState.HardwareSlots = []hwunlock.HardwareSlot{{SlotID: "hw-1", Label: "Test TouchID", TrustTier: hwunlock.TrustTierHardware}}
	hwState.Settings.HighSecurityPerOp = true
	if _, err := s1.ReplaceFromRestore(hwState, vp, rk); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(s1.Dir(), "totp_replay.json"))
	hwBakPath := filepath.Join(dir, "hw-v2.mygogpg")
	expHW, err := Export(ExportOptions{
		Store: s1, DataRootDir: dataDir, Password: goodPass, TOTPCode: freshTOTP(),
		OfflineRecoveryKey: initRes.OfflineRecoveryKey, OutputPath: hwBakPath,
	})
	if err != nil || expHW.EnvelopeVersion != 2 || expHW.HardwareSlotsIncluded != 1 {
		t.Fatalf("expected v2 Export to include 1 hardware slot, got %+v err=%v", expHW, err)
	}
	crypto.ZeroBytes(rk)
	crypto.ZeroBytes(plainVault)
}
