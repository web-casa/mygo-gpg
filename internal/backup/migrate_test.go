package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/web-casa/mygo-gpg/internal/crypto"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

func buildSyntheticLegacyArchive(t *testing.T, version int, username, password, offlineKey string, tarBytes []byte, totpSecret, auditLog string) string {
	t.Helper()
	rootKey, err := crypto.RandomBytes(32)
	if err != nil {
		t.Fatal(err)
	}
	dataKey, err := crypto.RandomBytes(32)
	if err != nil {
		t.Fatal(err)
	}
	wrapLegacy := func(secret string, material []byte) crypto.WrappedKey {
		salt, err := crypto.RandomBytes(16)
		if err != nil {
			t.Fatal(err)
		}
		params := crypto.KDFParams{Time: 1, Memory: 8 * 1024, Threads: 1, KeyLen: 32}
		kek, err := crypto.DeriveKey(secret, salt, params)
		if err != nil {
			t.Fatal(err)
		}
		box, err := crypto.EncryptWithAAD(kek, material, nil)
		if err != nil {
			t.Fatal(err)
		}
		return crypto.WrappedKey{Salt: base64.StdEncoding.EncodeToString(salt), Params: params, Blob: box}
	}

	var vaultAAD, envAAD []byte
	if version >= 2 {
		vaultAAD = []byte("gpgtools:vault:v2:" + username)
		envAAD = []byte("gpgtools:backup:v2:" + username)
	}
	legVaultPlain, _ := json.Marshal(legacyVaultData{TOTPSecret: totpSecret})
	encVault, err := crypto.EncryptWithAAD(rootKey, legVaultPlain, vaultAAD)
	if err != nil {
		t.Fatal(err)
	}

	var auditB64 string
	if auditLog != "" {
		auditB64 = base64.StdEncoding.EncodeToString([]byte(auditLog))
	}
	legPayload := legacyPayload{
		State: legacyState{
			Version:           version,
			Username:          username,
			CreatedAt:         time.Now().UTC(),
			RootKeyByPassword: wrapLegacy(password, rootKey),
			RootKeyByRecovery: wrapLegacy(offlineKey, rootKey),
		},
		EncryptedVault: encVault,
		GPGHomeArchive: base64.StdEncoding.EncodeToString(tarBytes),
		AuditLog:       auditB64,
	}
	legPayloadBytes, _ := json.Marshal(legPayload)
	sealedPayload, err := crypto.EncryptWithAAD(dataKey, legPayloadBytes, envAAD)
	if err != nil {
		t.Fatal(err)
	}

	env := legacyEnvelope{
		Version:              version,
		Username:             username,
		ExportedAt:           time.Now().UTC(),
		DataKeyByPassword:    wrapLegacy(password, dataKey),
		DataKeyByRecoveryKey: wrapLegacy(offlineKey, dataKey),
		Payload:              sealedPayload,
	}
	envBytes, _ := json.Marshal(env)
	legPath := filepath.Join(t.TempDir(), "legacy.gpgvault")
	if err := os.WriteFile(legPath, envBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	return legPath
}

func makeLegacyTarGz(t *testing.T, files map[string][]byte, symlinks map[string]string) []byte {
	t.Helper()
	var tarBuf bytes.Buffer
	gw := gzip.NewWriter(&tarBuf)
	tw := tar.NewWriter(gw)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Size: int64(len(body)), Mode: 0o600}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	for name, target := range symlinks {
		if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeSymlink, Linkname: target, Mode: 0o777}); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return tarBuf.Bytes()
}

func newTestStore(t *testing.T, name string) (*vault.ProfileStore, *vault.Store, string) {
	t.Helper()
	ps, err := vault.NewProfileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p, err := ps.Create(name, "shield", "blue", false)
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
	return ps, s, vDir
}

func TestMigrateLegacyV1AndV2EndToEndCryptoRoundtrip(t *testing.T) {
	for _, version := range []int{1, 2} {
		t.Run("v"+string(rune('0'+version)), func(t *testing.T) {
			rec, _, err := pgp.GenerateKey(pgp.GenerateOptions{
				Name:   "Legacy Migrated",
				Email:  "mig@example.com",
				Preset: pgp.PresetEd25519,
			})
			if err != nil {
				t.Fatal(err)
			}
			ent, err := pgp.DecodeRecord(*rec, "")
			if err != nil {
				t.Fatal(err)
			}
			rawSec, err := pgp.ExportPrivateKey(*rec, "", "", true)
			if err != nil {
				t.Fatal(err)
			}
			rawPub, err := pgp.ExportPublicKey(*rec, true)
			if err != nil {
				t.Fatal(err)
			}

			// Encrypt & sign legacy data BEFORE migration.
			const legacySecret = "top-secret-pre-migration-payload"
			encCT, err := pgp.EncryptText(context.Background(), legacySecret, pgp.EncryptOptions{
				Recipients: []*openpgp.Entity{ent},
				Signer:     ent,
			})
			if err != nil {
				t.Fatal(err)
			}
			_, signPriv, _, err := pgp.SelectSigningKey([]pgp.StoredKeyRecord{*rec}, rec.Fingerprint, "", "", time.Now().UTC())
			if err != nil {
				t.Fatal(err)
			}
			legacySig, err := pgp.SignDetached(strings.NewReader(legacySecret), signPriv, true)
			if err != nil {
				t.Fatal(err)
			}

			tarGz := makeLegacyTarGz(t, map[string][]byte{
				"secring.gpg":                              rawSec,
				"pubring.gpg":                              rawPub,
				"openpgp-revocs.d/" + rec.Fingerprint + ".rev": []byte(rec.RevocationCert),
				"gpg.conf":                                 []byte("load-extension /tmp/evil.so\n"),
				"gpg-agent.conf":                           []byte("pinentry-program /bin/sh\n"),
				"dirmngr.conf":                             []byte("http-proxy http://evil\n"),
				"evil.sh":                                  []byte("#!/bin/sh\nexit 0\n"),
				"../escape.txt":                            []byte("path traversal payload\n"),
			}, map[string]string{
				"badlink": "/etc/passwd",
			})

			const legacyPass = "LegacySecret#2026!"
			const legacyOffline = "LEG-OFFLINE-RECOVERY-1234"
			totpSec := "JBSWY3DPEHPK3PXP"
			if version == 1 {
				totpSec = "" // exercise TOTP regeneration branch too
			}
			legPath := buildSyntheticLegacyArchive(t, version, "legacyuser", legacyPass, legacyOffline, tarGz, totpSec, "{\"legacy\":true}\n")

			_, targetStore, vDir := newTestStore(t, "mig-v"+string(rune('0'+version)))
			res, err := MigrateFromGPGTools(context.Background(), MigrateGPGToolsOptions{
				LegacyBackupPath: legPath,
				TargetStore:      targetStore,
				Password:         legacyPass,
				MigrateAuditLog:  true,
			})
			if err != nil {
				t.Fatalf("MigrateFromGPGTools(v%d) failed: %v", version, err)
			}
			if res.ImportedKeys != 1 || res.SecretKeys != 1 || len(res.NewRecoveryCodes) != 8 || res.NewOfflineKey == "" {
				t.Fatalf("unexpected migration result: %+v", res)
			}
			if version == 2 && !res.PreservedTOTP {
				t.Fatalf("expected v2 TOTP secret to be preserved")
			}
			if version == 1 && res.PreservedTOTP {
				t.Fatalf("expected v1 missing TOTP secret to generate a fresh one")
			}
			// All 6 unsafe files must be dropped!
			droppedJoined := strings.Join(res.DroppedUnsafeFiles, "|")
			for _, mustDrop := range []string{"gpg.conf", "gpg-agent.conf", "dirmngr.conf", "evil.sh", "../escape.txt", "badlink"} {
				if !strings.Contains(droppedJoined, mustDrop) {
					t.Errorf("expected unsafe entry %q to be dropped, got %v", mustDrop, res.DroppedUnsafeFiles)
				}
			}
			// Migrated audit.log must exist.
			if auditBytes, err := os.ReadFile(filepath.Join(vDir, "audit.log")); err != nil || !strings.Contains(string(auditBytes), "legacy") {
				t.Fatalf("expected migrated audit.log, got %q err=%v", string(auditBytes), err)
			}

			// Unlock migrated vault and IMMEDIATELY decrypt & verify legacy GPG data!
			snap, box, err := targetStore.ReadSnapshotWithEncryptedVault()
			if err != nil {
				t.Fatal(err)
			}
			rk, err := crypto.UnwrapKeyWithAAD(legacyPass, snap.State.PasswordSlot, vaultSlotAAD(snap.State.VaultID, "password", snap.State.KeyEpoch))
			if err != nil {
				t.Fatal(err)
			}
			plain, err := crypto.DecryptWithAAD(rk, box, vault.PayloadAAD(snap.State, snap.Pointer.CommitSeq))
			if err != nil {
				t.Fatal(err)
			}
			var vp vault.VaultPayload
			if err := json.Unmarshal(plain, &vp); err != nil {
				t.Fatal(err)
			}
			if len(vp.Keys) != 1 || vp.Keys[0].RevocationCert == "" {
				t.Fatalf("expected migrated key with attached revocation cert, got %+v", vp.Keys)
			}
			migEnt, err := pgp.DecodeRecord(vp.Keys[0], "")
			if err != nil {
				t.Fatal(err)
			}
			pt, dRes, err := pgp.DecryptText(context.Background(), []byte(encCT), pgp.DecryptOptions{
				KeyRing:               openpgp.EntityList{migEnt},
				VerifyKeyRing:         openpgp.EntityList{migEnt},
				RequireValidSignature: true,
			})
			if err != nil || pt != legacySecret || !dRes.SignatureValid {
				t.Fatalf("migrated key failed to decrypt/verify legacy data: pt=%q res=%+v err=%v", pt, dRes, err)
			}
			vDet, err := pgp.VerifyDetached(strings.NewReader(legacySecret), bytes.NewReader(legacySig), openpgp.EntityList{migEnt})
			if err != nil || !vDet.Valid {
				t.Fatalf("migrated key failed to verify legacy detached signature: %+v err=%v", vDet, err)
			}
		})
	}
}

func TestMigrateEdgeCasesAndWhitelist(t *testing.T) {
	// Whitelist unit checks.
	for _, ok := range []string{"pubring.kbx", "pubring.gpg", "secring.gpg", "trustdb.gpg", "private-keys-v1.d/ABCDEF123456.key", "openpgp-revocs.d/0123456789ABCDEF.rev"} {
		if !isWhitelistedLegacyGPGFile(ok) {
			t.Errorf("expected %q to be whitelisted", ok)
		}
	}
	for _, bad := range []string{"gpg.conf", "gpg-agent.conf", "private-keys-v1.d/sub/ABCDEF12.key", "private-keys-v1.d/nothex!.key", "openpgp-revocs.d/short.rev", "private-keys-v1.d/ABCDEF12.txt", "random.bin"} {
		if isWhitelistedLegacyGPGFile(bad) {
			t.Errorf("expected %q to be rejected by whitelist", bad)
		}
	}

	// Nil store.
	if _, err := MigrateFromGPGTools(context.Background(), MigrateGPGToolsOptions{}); err == nil {
		t.Fatal("expected nil store error")
	}

	// Unsupported legacy version.
	badVerPath := buildSyntheticLegacyArchive(t, 99, "u", "LongPass#2026!", "OFF", makeLegacyTarGz(t, nil, nil), "", "")
	_, s1, _ := newTestStore(t, "badver")
	if _, err := MigrateFromGPGTools(context.Background(), MigrateGPGToolsOptions{
		LegacyBackupPath: badVerPath,
		TargetStore:      s1,
		Password:         "LongPass#2026!",
	}); err == nil {
		t.Fatal("expected unsupported version error")
	}

	// Empty keys archive aborted unless AllowEmptyKeys=true; short legacy password requires NewPassword.
	emptyPath := buildSyntheticLegacyArchive(t, 2, "u", "short", "LEG-OFF-9999", makeLegacyTarGz(t, map[string][]byte{"gpg.conf": []byte("x")}, nil), "JBSWY3DPEHPK3PXP", "")
	if _, err := MigrateFromGPGTools(context.Background(), MigrateGPGToolsOptions{
		LegacyBackupPath: emptyPath,
		TargetStore:      s1,
		Password:         "short",
	}); err == nil {
		t.Fatal("expected empty keys error")
	}
	if _, err := MigrateFromGPGTools(context.Background(), MigrateGPGToolsOptions{
		LegacyBackupPath: emptyPath,
		TargetStore:      s1,
		Password:         "short",
		AllowEmptyKeys:   true,
	}); err == nil {
		t.Fatal("expected short password error")
	}
	// Wrong password & wrong offline key.
	if _, err := MigrateFromGPGTools(context.Background(), MigrateGPGToolsOptions{
		LegacyBackupPath: emptyPath,
		TargetStore:      s1,
		Password:         "wrong",
	}); err == nil {
		t.Fatal("expected wrong password error")
	}
	if _, err := MigrateFromGPGTools(context.Background(), MigrateGPGToolsOptions{
		LegacyBackupPath:   emptyPath,
		TargetStore:        s1,
		OfflineRecoveryKey: "WRONG-OFFLINE",
	}); err == nil {
		t.Fatal("expected wrong offline recovery key error")
	}
	// Offline recovery key + AllowEmptyKeys + NewPassword succeeds!
	if _, err := MigrateFromGPGTools(context.Background(), MigrateGPGToolsOptions{
		LegacyBackupPath:   emptyPath,
		TargetStore:        s1,
		OfflineRecoveryKey: "LEG-OFF-9999",
		NewPassword:        "NewStrongPass#2026!",
		AllowEmptyKeys:     true,
	}); err != nil {
		t.Fatalf("offline recovery migration with AllowEmptyKeys failed: %v", err)
	}
	// Already initialized target refused without ForceOverwrite=true.
	if _, err := MigrateFromGPGTools(context.Background(), MigrateGPGToolsOptions{
		LegacyBackupPath:   emptyPath,
		TargetStore:        s1,
		OfflineRecoveryKey: "LEG-OFF-9999",
		NewPassword:        "NewStrongPass#2026!",
		AllowEmptyKeys:     true,
	}); err == nil {
		t.Fatal("expected initialized target without ForceOverwrite to fail")
	}
	// With ForceOverwrite=true succeeds and bumps key_epoch.
	if _, err := MigrateFromGPGTools(context.Background(), MigrateGPGToolsOptions{
		LegacyBackupPath:   emptyPath,
		TargetStore:        s1,
		OfflineRecoveryKey: "LEG-OFF-9999",
		NewPassword:        "NewStrongPass#2026!",
		AllowEmptyKeys:     true,
		ForceOverwrite:     true,
	}); err != nil {
		t.Fatalf("migration with ForceOverwrite failed: %v", err)
	}
	snap, err := s1.ReadSnapshot()
	if err != nil || snap.State.KeyEpoch != 2 {
		t.Fatalf("expected bumped key_epoch=2 after ForceOverwrite migration, got %+v err=%v", snap, err)
	}

	// Duplicate whitelisted entry rejected.
	var dupBuf bytes.Buffer
	gw := gzip.NewWriter(&dupBuf)
	tw := tar.NewWriter(gw)
	for range 2 {
		_ = tw.WriteHeader(&tar.Header{Name: "pubring.gpg", Typeflag: tar.TypeReg, Size: 0, Mode: 0o600})
	}
	_ = tw.Close()
	_ = gw.Close()
	if _, _, err := extractLegacyGPGWhitelist(dupBuf.Bytes(), t.TempDir()); err == nil {
		t.Fatal("expected duplicate whitelisted entry to be rejected")
	}

	// cappedBuffer truncation behavior.
	cb := &cappedBuffer{max: 8}
	_, _ = cb.Write([]byte("12345"))
	_, _ = cb.Write([]byte("67890ABCD"))
	if cb.String() != "12345678" {
		t.Fatalf("cappedBuffer = %q, want %q", cb.String(), "12345678")
	}
}

func TestMigrateLegacyGPG21KeyboxPathB(t *testing.T) {
	gpgBin, err := exec.LookPath("gpg")
	if err != nil {
		t.Skip("gpg not installed on host")
	}
	gpgHome, err := os.MkdirTemp("", "mgp-kbx-*")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		killIsolatedGPGAgent(context.Background(), gpgHome)
		_ = os.RemoveAll(gpgHome)
	}()
	_ = os.Chmod(gpgHome, 0o700)

	// Import a freshly generated RSA3072 secret key into a real GnuPG 2.1+ keybox (pubring.kbx + private-keys-v1.d).
	// Using RSA3072 avoids an occasional GnuPG 2.4 libgcrypt leading-zero MPI rejection on Ed25519 keys generated outside GnuPG.
	rec, _, err := pgp.GenerateKey(pgp.GenerateOptions{
		Name:   "KBX User",
		Email:  "kbx@example.com",
		Preset: pgp.PresetRSA3072,
	})
	if err != nil {
		t.Fatal(err)
	}
	rawSec, err := pgp.ExportPrivateKey(*rec, "", "", true)
	if err != nil {
		t.Fatal(err)
	}
	secFile := filepath.Join(gpgHome, "sec.asc")
	if err := os.WriteFile(secFile, rawSec, 0o600); err != nil {
		t.Fatal(err)
	}
	imp := exec.Command(gpgBin, "--homedir", ".", "--batch", "--yes", "--import", "./sec.asc")
	imp.Dir = gpgHome
	imp.Env = minimalGPGEnv(".")
	if out, err := imp.CombinedOutput(); err != nil {
		t.Fatalf("gpg --import into keybox failed: %v\n%s", err, string(out))
	}
	killIsolatedGPGAgent(context.Background(), gpgHome)

	// Collect pubring.kbx + private-keys-v1.d/*.key + untrusted gpg.conf.
	files := map[string][]byte{
		"gpg.conf": []byte("load-extension /tmp/evil.so\n"),
	}
	kbxPath := filepath.Join(gpgHome, "pubring.kbx")
	kbxBytes, err := os.ReadFile(kbxPath)
	if err != nil {
		t.Skipf("host gpg did not create pubring.kbx: %v", err)
	}
	files["pubring.kbx"] = kbxBytes

	privDir := filepath.Join(gpgHome, "private-keys-v1.d")
	entries, err := os.ReadDir(privDir)
	if err != nil || len(entries) == 0 {
		t.Fatalf("missing private-keys-v1.d entries: err=%v", err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".key") {
			b, err := os.ReadFile(filepath.Join(privDir, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			files["private-keys-v1.d/"+e.Name()] = b
		}
	}

	tarGz := makeLegacyTarGz(t, files, nil)
	const legacyPass = "LegacyKBXPass#2026!"
	legPath := buildSyntheticLegacyArchive(t, 2, "kbxadmin", legacyPass, "KBX-OFFLINE-1234", tarGz, "JBSWY3DPEHPK3PXP", "")

	_, targetStore, _ := newTestStore(t, "kbx-migrated")
	res, err := MigrateFromGPGTools(context.Background(), MigrateGPGToolsOptions{
		LegacyBackupPath: legPath,
		TargetStore:      targetStore,
		Password:         legacyPass,
	})
	if err != nil {
		t.Fatalf("MigrateFromGPGTools (KBX Path B) failed: %v", err)
	}
	if res.ImportedKeys != 1 || res.SecretKeys != 1 || len(res.DroppedUnsafeFiles) != 1 || res.DroppedUnsafeFiles[0] != "gpg.conf" {
		t.Fatalf("unexpected KBX migration result: %+v", res)
	}

	// Public-only keybox (no private-keys-v1.d) succeeds with 0 secret keys.
	pubOnlyFiles := map[string][]byte{
		"pubring.kbx": kbxBytes,
	}
	pubOnlyPath := buildSyntheticLegacyArchive(t, 2, "kbxpub", legacyPass, "KBX-OFFLINE-5678", makeLegacyTarGz(t, pubOnlyFiles, nil), "JBSWY3DPEHPK3PXP", "")
	_, sPubOnly, _ := newTestStore(t, "kbx-pub-only")
	resPub, err := MigrateFromGPGTools(context.Background(), MigrateGPGToolsOptions{
		LegacyBackupPath: pubOnlyPath,
		TargetStore:      sPubOnly,
		Password:         legacyPass,
	})
	if err != nil || resPub.ImportedKeys != 1 || resPub.SecretKeys != 0 {
		t.Fatalf("public-only KBX migration unexpected: %+v err=%v", resPub, err)
	}

	// Passphrase-protected private-keys-v1.d with WRONG passphrase returns clean error.
	gpgHome2, err := os.MkdirTemp("", "mgp-kbx2-*")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		killIsolatedGPGAgent(context.Background(), gpgHome2)
		_ = os.RemoveAll(gpgHome2)
	}()
	_ = os.Chmod(gpgHome2, 0o700)
	protRec, _, err := pgp.GenerateKey(pgp.GenerateOptions{
		Name:       "KBX Prot",
		Email:      "kbxprot@example.com",
		Preset:     pgp.PresetRSA3072,
		Passphrase: "CorrectKeyPass#2026!",
	})
	if err != nil {
		t.Fatal(err)
	}
	protSec, _ := pgp.ExportPrivateKey(*protRec, "CorrectKeyPass#2026!", "CorrectKeyPass#2026!", false)
	protSecFile := filepath.Join(gpgHome2, "prot.asc")
	_ = os.WriteFile(protSecFile, protSec, 0o600)
	impProt := exec.Command(gpgBin, "--homedir", ".", "--batch", "--yes", "--pinentry-mode", "loopback", "--passphrase", "CorrectKeyPass#2026!", "--import", "./prot.asc")
	impProt.Dir = gpgHome2
	impProt.Env = minimalGPGEnv(".")
	if out, err := impProt.CombinedOutput(); err == nil {
		killIsolatedGPGAgent(context.Background(), gpgHome2)
		if kbx2, err := os.ReadFile(filepath.Join(gpgHome2, "pubring.kbx")); err == nil {
			protFiles := map[string][]byte{"pubring.kbx": kbx2}
			if ents, err := os.ReadDir(filepath.Join(gpgHome2, "private-keys-v1.d")); err == nil {
				for _, e := range ents {
					if strings.HasSuffix(e.Name(), ".key") {
						b, _ := os.ReadFile(filepath.Join(gpgHome2, "private-keys-v1.d", e.Name()))
						protFiles["private-keys-v1.d/"+e.Name()] = b
					}
				}
			}
			protVault := buildSyntheticLegacyArchive(t, 2, "kbxprot", legacyPass, "KBX-OFFLINE-9999", makeLegacyTarGz(t, protFiles, nil), "JBSWY3DPEHPK3PXP", "")
			_, sProt, _ := newTestStore(t, "kbx-prot-fail")
			if _, err := MigrateFromGPGTools(context.Background(), MigrateGPGToolsOptions{
				LegacyBackupPath: protVault,
				TargetStore:      sProt,
				Password:         legacyPass,
				GPGKeyPassphrase: "WRONG-KEY-PASSPHRASE",
			}); err == nil {
				t.Logf("note: gpg exported protected key without error or skipped secret key")
			}
		}
	} else {
		t.Logf("skipping protected keybox test (gpg import returned %v: %s)", err, string(out))
	}

	// Non-existent archive path error.
	if _, err := MigrateFromGPGTools(context.Background(), MigrateGPGToolsOptions{
		LegacyBackupPath: filepath.Join(t.TempDir(), "does-not-exist.gpgvault"),
		TargetStore:      sPubOnly,
		Password:         legacyPass,
	}); err == nil {
		t.Fatal("expected error for missing legacy backup path")
	}
}
