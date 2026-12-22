package app

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/web-casa/mygo-gpg/internal/apt"
	"github.com/web-casa/mygo-gpg/internal/backup"
	"github.com/web-casa/mygo-gpg/internal/crypto"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

func initTestService(t *testing.T) (*Service, *vault.InitResult, *hwunlock.MockProvider, *hwunlock.MockProvider) {
	t.Helper()
	mockHW := hwunlock.NewMockProvider(hwunlock.TrustTierHardware)
	mockConv := hwunlock.NewMockProvider(hwunlock.TrustTierOSConvenience)
	reg := hwunlock.NewRegistry(mockHW, mockConv)
	svc, err := NewService(t.TempDir(), reg)
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.InitVault(context.Background(), vault.InitOptions{
		Username: "alice",
		Password: "StrongMasterPass#2026!",
	})
	if err != nil {
		t.Fatal(err)
	}
	return svc, res, mockHW, mockConv
}

func TestHighSecurityPerOpFullEnforcementAndAntiLockout(t *testing.T) {
	ctx := context.Background()
	svc, initRes, mockHW, mockConv := initTestService(t)
	tmp := t.TempDir()

	// Generate a key and prepare file & dir artifacts BEFORE enabling HighSecurityPerOp.
	keySum, err := svc.GenerateKey(ctx, pgp.GenerateOptions{
		Name:   "Alice HS",
		Email:  "alice-hs@example.com",
		Preset: pgp.PresetEd25519,
	}, true)
	if err != nil {
		t.Fatal(err)
	}

	plainFile := filepath.Join(tmp, "plain.txt")
	encFile := filepath.Join(tmp, "plain.txt.gpg")
	decFile := filepath.Join(tmp, "dec.txt")
	sigFile := filepath.Join(tmp, "plain.txt.asc")
	_ = os.WriteFile(plainFile, []byte("top secret payload"), 0o600)

	if _, err := svc.EncryptFile(ctx, plainFile, encFile, EncryptRequest{
		Recipients: []string{keySum.Fingerprint},
		SignerKey:  keySum.Fingerprint,
	}, nil); err != nil {
		t.Fatalf("EncryptFile: %v", err)
	}

	srcDir := filepath.Join(tmp, "srcdir")
	_ = os.MkdirAll(srcDir, 0o700)
	_ = os.WriteFile(filepath.Join(srcDir, "a.txt"), []byte("dir content"), 0o600)
	encDir := filepath.Join(tmp, "dir.tar.gz.gpg")
	if _, err := svc.EncryptDirectory(ctx, srcDir, encDir, EncryptRequest{
		Recipients: []string{keySum.Fingerprint},
		SignerKey:  keySum.Fingerprint,
	}, nil); err != nil {
		t.Fatalf("EncryptDirectory: %v", err)
	}

	// 1. OS-convenience slot alone MUST NOT satisfy HighSecurityPerOp.
	if _, err := svc.EnrollHardwareSlot(ctx, mockConv.Kind(), "OS Keychain"); err != nil {
		t.Fatal(err)
	}
	hsSettings := vault.DefaultSettings()
	hsSettings.HighSecurityPerOp = true
	if _, err := svc.UpdateSettings(ctx, hsSettings); !errors.Is(err, hwunlock.ErrHighSecTierRequired) {
		t.Fatalf("expected ErrHighSecTierRequired with os_convenience only, got %v", err)
	}

	// 2. Enroll hardware slot -> enable HighSecurityPerOp succeeds & wipes RAM rootKey.
	hwSlot, err := svc.EnrollHardwareSlot(ctx, mockHW.Kind(), "YubiKey Bio")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.UpdateSettings(ctx, hsSettings); err != nil {
		t.Fatalf("UpdateSettings(HighSecurityPerOp=true): %v", err)
	}
	if svc.HasRootKeyInMemory() {
		t.Fatal("rootKey must be wiped after enabling HighSecurityPerOp")
	}

	// 3. Removing the LAST hardware slot while HighSecurityPerOp is enabled MUST fail (anti-lockout)!
	mockHW.NextErr = nil
	if _, _, err := svc.RemoveHardwareSlot(ctx, hwSlot.SlotID, false, ""); err == nil || (!errors.Is(err, hwunlock.ErrHighSecTierRequired) && !strings.Contains(err.Error(), "last hardware-tier slot")) {
		t.Fatalf("expected anti-lockout error removing last HW slot, got %v", err)
	}

	// 4. Verify EVERY sensitive op fails when hardware denies/cancels AND triggers hardware confirmation!
	bakOut := filepath.Join(tmp, "hs.mygogpg")
	freshTOTP := func() string {
		c, _ := totp.GenerateCode(initRes.TOTPSecret, time.Now().UTC())
		return c
	}

	ops := []struct {
		name string
		fn   func() error
	}{
		{"DecryptFile", func() error {
			_, err := svc.DecryptFile(ctx, encFile, decFile, "", "", nil)
			return err
		}},
		{"DecryptDirectory", func() error {
			_, err := svc.DecryptDirectory(ctx, encDir, filepath.Join(tmp, "out-dir-denied"), "", "", true, nil)
			return err
		}},
		{"SignFileDetached", func() error {
			_, err := svc.SignFileDetached(ctx, plainFile, sigFile, "", "", "", true)
			return err
		}},
		{"ExportBackup", func() error {
			_, err := svc.ExportBackup(ctx, backup.ExportOptions{
				Password:           "StrongMasterPass#2026!",
				TOTPCode:           freshTOTP(),
				OfflineRecoveryKey: initRes.OfflineRecoveryKey,
				OutputPath:         bakOut,
				Overwrite:          false,
			})
			return err
		}},
		{"ChangePassword(rotateRootKey=true)", func() error {
			_, _, err := svc.ChangePassword(ctx, "StrongMasterPass#2026!", "NewMasterPass#2026!", true, "")
			return err
		}},
		{"RotateSigningSubkey", func() error {
			_, err := svc.RotateSigningSubkey(ctx, keySum.Fingerprint, pgp.PresetEd25519, 30*24*time.Hour, "")
			return err
		}},
		{"RotateEncryptionSubkey", func() error {
			_, err := svc.RotateEncryptionSubkey(ctx, keySum.Fingerprint, pgp.PresetEd25519, 30*24*time.Hour, "")
			return err
		}},
		{"RevokeSubkey", func() error {
			_, err := svc.RevokeSubkey(ctx, keySum.Fingerprint, keySum.Subkeys[0].Fingerprint, "superseded", "test", "")
			return err
		}},
	}

	for _, op := range ops {
		t.Run("denied_"+op.name, func(t *testing.T) {
			before := mockHW.UnlockCalls
			mockHW.NextErr = hwunlock.ErrUserCanceled
			err := op.fn()
			if !errors.Is(err, hwunlock.ErrUserCanceled) {
				t.Fatalf("%s: expected ErrUserCanceled when HW denies, got %v", op.name, err)
			}
			if mockHW.UnlockCalls != before+1 {
				t.Fatalf("%s: expected exactly 1 HW confirmation prompt, got %d", op.name, mockHW.UnlockCalls-before)
			}
			if svc.HasRootKeyInMemory() {
				t.Fatalf("%s: rootKey must never stay cached in RAM", op.name)
			}
		})
	}

	// 5. Same sensitive ops succeed when hardware confirms!
	if _, err := svc.DecryptFile(ctx, encFile, decFile, "", "", nil); err != nil {
		t.Fatalf("DecryptFile with HW confirmation: %v", err)
	}
	gotDec, _ := os.ReadFile(decFile)
	if string(gotDec) != "top secret payload" {
		t.Fatalf("DecryptFile content mismatch: %q", string(gotDec))
	}
	if _, err := svc.DecryptDirectory(ctx, encDir, filepath.Join(tmp, "out-dir-ok"), "", "", true, nil); err != nil {
		t.Fatalf("DecryptDirectory with HW confirmation: %v", err)
	}
	if _, err := svc.SignFileDetached(ctx, plainFile, sigFile, "", "", "", true); err != nil {
		t.Fatalf("SignFileDetached with HW confirmation: %v", err)
	}
	if _, err := svc.RotateSigningSubkey(ctx, keySum.Fingerprint, pgp.PresetEd25519, 90*24*time.Hour, ""); err != nil {
		t.Fatalf("RotateSigningSubkey with HW confirmation: %v", err)
	}
	if _, err := svc.UnlockHardware(ctx, hwSlot.SlotID, "Unlock with HW"); err != nil {
		t.Fatalf("UnlockHardware: %v", err)
	}
	if svc.HasRootKeyInMemory() {
		t.Fatal("rootKey must remain nil after UnlockHardware in HighSecurityPerOp mode")
	}

	// 6. Status() reports HighSecurityPerOp=true and RootKeyCachedInRAM=false.
	st, err := svc.Status()
	if err != nil || !st.HighSecurityPerOp || st.RootKeyCachedInRAM || !st.Unlocked {
		t.Fatalf("unexpected Status: %+v err=%v", st, err)
	}
	if svc.DataDir() == "" || svc.HWRegistry() == nil {
		t.Fatal("expected non-empty DataDir and non-nil HWRegistry")
	}

	// 7. RestoreBackup (non-offline) on HighSecurityPerOp vault requires live HW confirmation!
	if _, err := svc.ExportBackup(ctx, backup.ExportOptions{
		Password:           "StrongMasterPass#2026!",
		TOTPCode:           freshTOTP(),
		OfflineRecoveryKey: initRes.OfflineRecoveryKey,
		OutputPath:         bakOut,
		Overwrite:          true,
	}); err != nil {
		t.Fatalf("ExportBackup for restore test: %v", err)
	}
	mockHW.NextErr = hwunlock.ErrUserCanceled
	if _, err := svc.RestoreBackup(ctx, backup.RestoreOptions{
		BackupPath:     bakOut,
		Mode:           backup.ModeNormal,
		Password:       "StrongMasterPass#2026!",
		SecondFactor:   freshTOTP(),
		ForceOverwrite: true,
	}); !errors.Is(err, hwunlock.ErrUserCanceled) {
		t.Fatalf("expected RestoreBackup denied when HW cancels, got %v", err)
	}
	if _, err := svc.RestoreBackup(ctx, backup.RestoreOptions{
		BackupPath:     bakOut,
		Mode:           backup.ModeNormal,
		Password:       "StrongMasterPass#2026!",
		SecondFactor:   freshTOTP(),
		ForceOverwrite: true,
	}); err != nil {
		t.Fatalf("RestoreBackup with HW confirmation: %v", err)
	}
	if svc.HasRootKeyInMemory() {
		t.Fatal("RestoreBackup must lock session and wipe rootKey")
	}
}

func TestMultiProfileOrchestrationAndIsolation(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	svc, err := NewService(dataDir, hwunlock.NewRegistry(hwunlock.NewMockProvider(hwunlock.TrustTierHardware)))
	if err != nil {
		t.Fatal(err)
	}

	pWork, err := svc.CreateProfile("Work", "briefcase", "blue", true)
	if err != nil {
		t.Fatal(err)
	}
	pPersonal, err := svc.CreateProfile("Personal", "home", "green", false)
	if err != nil {
		t.Fatal(err)
	}

	// Initialize Work profile & generate 1 key.
	if err := svc.SelectProfile(pWork.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InitVault(ctx, vault.InitOptions{Username: "work-user", Password: "WorkPassword#2026!"}); err != nil {
		t.Fatal(err)
	}
	workKey, err := svc.GenerateKey(ctx, pgp.GenerateOptions{Name: "Work Key", Email: "work@example.com", Preset: pgp.PresetEd25519}, true)
	if err != nil {
		t.Fatal(err)
	}

	// Switch to Personal profile & initialize with distinct key.
	if err := svc.SelectProfile("Personal"); err != nil {
		t.Fatal(err)
	}
	if svc.HasRootKeyInMemory() {
		t.Fatal("SelectProfile must lock previous session and wipe rootKey")
	}
	if _, err := svc.InitVault(ctx, vault.InitOptions{Username: "personal-user", Password: "PersonalPassword#2026!"}); err != nil {
		t.Fatal(err)
	}
	persKey, err := svc.GenerateKey(ctx, pgp.GenerateOptions{Name: "Personal Key", Email: "personal@example.com", Preset: pgp.PresetEd25519}, true)
	if err != nil {
		t.Fatal(err)
	}

	// Verify strict key & audit isolation!
	pKeys, pDef, err := svc.ListKeys()
	if err != nil || len(pKeys) != 1 || pDef != persKey.Fingerprint {
		t.Fatalf("Personal keys leaked or wrong: %+v def=%s err=%v", pKeys, pDef, err)
	}
	pAudit, err := svc.ListAudit(20)
	if err != nil || len(pAudit.Events) == 0 {
		t.Fatalf("Personal audit failed: %+v err=%v", pAudit, err)
	}
	for _, ev := range pAudit.Events {
		if ev.Account == "work-user" {
			t.Fatalf("Work audit event leaked into Personal profile: %+v", ev)
		}
	}

	// Rename active profile & set default.
	renamed, err := svc.RenameProfile(pPersonal.ID, "Home", "star", "purple")
	if err != nil || renamed.Name != "Home" {
		t.Fatalf("RenameProfile failed: %+v err=%v", renamed, err)
	}
	if st, err := svc.Status(); err != nil || st.Profile == nil || st.Profile.Name != "Home" {
		t.Fatalf("active profile did not reflect rename: %+v err=%v", st, err)
	}
	if _, err := svc.SetDefaultProfile("Home"); err != nil {
		t.Fatalf("SetDefaultProfile: %v", err)
	}
	idx, err := svc.ListProfiles()
	if err != nil || idx.DefaultVaultID != pPersonal.ID {
		t.Fatalf("unexpected default profile: %+v err=%v", idx, err)
	}

	// Switch back to Work -> still has only workKey.
	if err := svc.SelectProfile(pWork.ID); err != nil {
		t.Fatal(err)
	}
	wKeys, wDef, err := svc.ListKeys()
	if err != nil || len(wKeys) != 1 || wDef != workKey.Fingerprint {
		t.Fatalf("Work keys mismatch: %+v def=%s err=%v", wKeys, wDef, err)
	}

	// Delete active profile locks session and removes it from listing.
	if _, err := svc.DeleteProfile(ctx, pWork.ID, DeleteProfileAuth{Password: "WorkPassword#2026!"}); err != nil {
		t.Fatalf("DeleteProfile: %v", err)
	}
	if svc.HasRootKeyInMemory() {
		t.Fatal("DeleteProfile must lock active session")
	}
	idxAfter, err := svc.ListProfiles()
	if err != nil || len(idxAfter.Profiles) != 1 || idxAfter.Profiles[0].ID != pPersonal.ID {
		t.Fatalf("unexpected profiles after delete: %+v err=%v", idxAfter, err)
	}
}

func TestCryptoOpsAndIndependentPassphraseLifecycle(t *testing.T) {
	ctx := context.Background()
	svc, initRes, _, _ := initTestService(t)
	tmp := t.TempDir()

	const keyPass = "IndepKeyPass#2026!"
	sum, err := svc.GenerateKey(ctx, pgp.GenerateOptions{
		Name:       "Indep User",
		Email:      "indep@example.com",
		Preset:     pgp.PresetEd25519,
		Passphrase: keyPass,
	}, true)
	if err != nil {
		t.Fatal(err)
	}

	// Without keyPass, signing/exporting priv MUST fail!
	if _, err := svc.SignTextClearsign(ctx, "hi", sum.Fingerprint, "", ""); err == nil {
		t.Fatal("expected SignTextClearsign to fail without independent key passphrase")
	}
	if _, _, err := svc.ExportPrivateKey(ctx, sum.Fingerprint, "", "ExportPass#2026!", false); err == nil {
		t.Fatal("expected ExportPrivateKey to fail without independent key passphrase")
	}

	// With keyPass: EncryptText / DecryptText / Clearsign / VerifyClearsign / SignDetached / VerifyDetached!
	ct, err := svc.EncryptText(ctx, "hello encrypted world", EncryptRequest{
		Recipients:       []string{sum.Fingerprint},
		SignerKey:        sum.Fingerprint,
		SignerPassphrase: keyPass,
		Armor:            true,
		Compress:         true,
	})
	if err != nil {
		t.Fatalf("EncryptText: %v", err)
	}
	pt, decRes, err := svc.DecryptText(ctx, []byte(ct), keyPass, "")
	if err != nil || pt != "hello encrypted world" || !decRes.IsSigned || !decRes.SignatureValid {
		t.Fatalf("DecryptText failed: %q res=%+v err=%v", pt, decRes, err)
	}

	// Symmetric EncryptText / DecryptText.
	symCT, err := svc.EncryptText(ctx, "sym secret", EncryptRequest{SymmetricPassphrase: "SymPass#2026!", Armor: true})
	if err != nil {
		t.Fatalf("symmetric EncryptText: %v", err)
	}
	symPT, _, err := svc.DecryptText(ctx, []byte(symCT), "", "SymPass#2026!")
	if err != nil || symPT != "sym secret" {
		t.Fatalf("symmetric DecryptText: %q err=%v", symPT, err)
	}

	cs, err := svc.SignTextClearsign(ctx, "clearsign me", sum.Fingerprint, "", keyPass)
	if err != nil {
		t.Fatalf("SignTextClearsign: %v", err)
	}
	vCS, err := svc.VerifyTextClearsign(ctx, []byte(cs))
	if err != nil || !vCS.Valid {
		t.Fatalf("VerifyTextClearsign: %+v err=%v", vCS, err)
	}

	dataFile := filepath.Join(tmp, "doc.txt")
	_ = os.WriteFile(dataFile, []byte("detached doc"), 0o600)
	sigPath, err := svc.SignFileDetached(ctx, dataFile, "", sum.Fingerprint, "", keyPass, true)
	if err != nil {
		t.Fatalf("SignFileDetached: %v", err)
	}
	vDet, err := svc.VerifyFileDetached(ctx, dataFile, sigPath)
	if err != nil || !vDet.Valid {
		t.Fatalf("VerifyFileDetached: %+v err=%v", vDet, err)
	}

	// ExportPublicKey / ExportPrivateKey / ExportRevocationCert / SetDefaultSigningKey / TrustKey.
	pubBytes, fpr, err := svc.ExportPublicKey(ctx, sum.Fingerprint, true)
	if err != nil || fpr != sum.Fingerprint || len(pubBytes) == 0 {
		t.Fatalf("ExportPublicKey: fpr=%s len=%d err=%v", fpr, len(pubBytes), err)
	}
	privBytes, _, err := svc.ExportPrivateKey(ctx, sum.Fingerprint, keyPass, "ExportPass#2026!", false)
	if err != nil || !strings.Contains(string(privBytes), "BEGIN PGP PRIVATE KEY BLOCK") {
		t.Fatalf("ExportPrivateKey failed: err=%v", err)
	}
	revCert, _, err := svc.ExportRevocationCert(ctx, sum.Fingerprint)
	if err != nil || revCert == "" {
		t.Fatalf("ExportRevocationCert failed: err=%v", err)
	}
	if _, err := svc.SetDefaultSigningKey(ctx, sum.Fingerprint); err != nil {
		t.Fatalf("SetDefaultSigningKey: %v", err)
	}
	if _, err := svc.TrustKey(ctx, sum.Fingerprint, false); err != nil {
		t.Fatalf("TrustKey(false): %v", err)
	}
	if _, err := svc.EncryptText(ctx, "should fail", EncryptRequest{Recipients: []string{sum.Fingerprint}}); err == nil {
		t.Fatal("expected EncryptText to reject untrusted recipient")
	}
	if _, err := svc.TrustKey(ctx, sum.Fingerprint, true); err != nil {
		t.Fatalf("TrustKey(true): %v", err)
	}

	// Rotate signing & encryption subkeys, then revoke the old subkey.
	rot1, err := svc.RotateSigningSubkey(ctx, sum.Fingerprint, pgp.PresetEd25519, 180*24*time.Hour, keyPass)
	if err != nil {
		t.Fatalf("RotateSigningSubkey: %v", err)
	}
	rot2, err := svc.RotateEncryptionSubkey(ctx, sum.Fingerprint, pgp.PresetEd25519, 180*24*time.Hour, keyPass)
	if err != nil || len(rot2.Subkeys) <= len(rot1.Subkeys) {
		t.Fatalf("RotateEncryptionSubkey: %+v err=%v", rot2, err)
	}
	if _, err := svc.RevokeSubkey(ctx, sum.Fingerprint, rot2.Subkeys[0].Fingerprint, "superseded", "rotated", keyPass); err != nil {
		t.Fatalf("RevokeSubkey: %v", err)
	}

	// TOTP rotation, Recovery code rotation, Offline recovery, Restore, DeleteKey.
	pending, err := svc.BeginRotateTOTP(ctx)
	if err != nil {
		t.Fatalf("BeginRotateTOTP: %v", err)
	}
	code, _ := totp.GenerateCode(pending.Secret, time.Now().UTC())
	if err := svc.CommitRotateTOTP(ctx, pending.ExpectedCommitSeq, pending.Secret, code); err != nil {
		t.Fatalf("CommitRotateTOTP: %v", err)
	}
	codes, newOff, err := svc.RotateRecoveryCodes(ctx, true)
	if err != nil || len(codes) != 8 || newOff == "" {
		t.Fatalf("RotateRecoveryCodes: len=%d off=%q err=%v", len(codes), newOff, err)
	}
	if _, err := svc.RecoverWithOfflineKey(ctx, vault.OfflineRecoveryOptions{
		OfflineRecoveryKey: newOff,
		NewPassword:        "RecoveredPass#2026!",
		RotateRecoveryKey:  true,
	}); err != nil {
		t.Fatalf("RecoverWithOfflineKey: %v", err)
	}
	_ = initRes
	if _, err := svc.DeleteKey(ctx, sum.Fingerprint); err != nil {
		t.Fatalf("DeleteKey: %v", err)
	}
	keys, _, err := svc.ListKeys()
	if err != nil || len(keys) != 0 {
		t.Fatalf("expected 0 keys after DeleteKey, got %d err=%v", len(keys), err)
	}
}

func TestServiceRPMAndAPTWrappers(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _ := initTestService(t)
	tmp := t.TempDir()

	if _, err := svc.GenerateKey(ctx, pgp.GenerateOptions{
		Name:   "Pkg Bot",
		Email:  "pkg@example.com",
		Preset: pgp.PresetEd25519,
	}, true); err != nil {
		t.Fatal(err)
	}

	// repomd sign/verify works everywhere (pure Go, no external tools needed).
	repomd := filepath.Join(tmp, "repomd.xml")
	_ = os.WriteFile(repomd, []byte("<repomd/>"), 0o644)
	sigPath, err := svc.SignRepomd(ctx, repomd, "", "", "", "")
	if err != nil {
		t.Fatalf("SignRepomd: %v", err)
	}
	vr, err := svc.VerifyRepomd(ctx, repomd, sigPath)
	if err != nil || !vr.Valid {
		t.Fatalf("VerifyRepomd: %+v err=%v", vr, err)
	}

	// RPM sign/verify when rpmbuild is available.
	if rpmbuildBin, err := exec.LookPath("rpmbuild"); err == nil {
		topDir := filepath.Join(tmp, "rpmbuild")
		for _, sub := range []string{"BUILD", "RPMS", "SOURCES", "SPECS", "SRPMS", "BUILDROOT"} {
			_ = os.MkdirAll(filepath.Join(topDir, sub), 0o755)
		}
		spec := "Name: mygo-app-test\nVersion: 1.0.0\nRelease: 1\nSummary: test\nLicense: MIT\nBuildArch: noarch\n%description\ntest\n%install\nmkdir -p %{buildroot}/usr/share/mygo-app-test\necho ok > %{buildroot}/usr/share/mygo-app-test/ok\n%files\n/usr/share/mygo-app-test/ok\n"
		specPath := filepath.Join(topDir, "SPECS", "t.spec")
		_ = os.WriteFile(specPath, []byte(spec), 0o644)
		if out, err := exec.Command(rpmbuildBin, "--define", "_topdir "+topDir, "-bb", specPath).CombinedOutput(); err != nil {
			t.Fatalf("rpmbuild: %v\n%s", err, string(out))
		}
		matches, _ := filepath.Glob(filepath.Join(topDir, "RPMS", "noarch", "*.rpm"))
		signedRPM := filepath.Join(tmp, "signed.rpm")
		if _, err := svc.SignRPM(ctx, matches[0], signedRPM, "", "", ""); err != nil {
			t.Fatalf("SignRPM: %v", err)
		}
		vRPM, err := svc.VerifyRPM(ctx, signedRPM)
		if err != nil || vRPM.OverallStatus != "OK" {
			t.Fatalf("VerifyRPM: %+v err=%v", vRPM, err)
		}
	}

	// APT wrappers when dpkg-deb is available.
	if dpkgDeb, err := exec.LookPath("dpkg-deb"); err == nil {
		pkgRoot := filepath.Join(tmp, "debroot")
		_ = os.MkdirAll(filepath.Join(pkgRoot, "DEBIAN"), 0o755)
		_ = os.Chmod(pkgRoot, 0o755)
		_ = os.Chmod(filepath.Join(pkgRoot, "DEBIAN"), 0o755)
		_ = os.WriteFile(filepath.Join(pkgRoot, "DEBIAN", "control"), []byte("Package: mygo-apt-test\nVersion: 1.0.0\nArchitecture: all\nMaintainer: a@b.com\nDescription: test\n"), 0o644)
		debPath := filepath.Join(tmp, "mygo-apt-test_1.0.0_all.deb")
		if out, err := exec.Command(dpkgDeb, "--build", pkgRoot, debPath).CombinedOutput(); err != nil {
			t.Fatalf("dpkg-deb: %v\n%s", err, string(out))
		}
		info, err := svc.InspectDeb(debPath)
		if err != nil || info.Package != "mygo-apt-test" {
			t.Fatalf("InspectDeb: %+v err=%v", info, err)
		}
		repoRoot := filepath.Join(tmp, "aptrepo")
		if _, err := svc.BuildAndSignAPTRepo(ctx, apt.BuildRepoOptions{
			RepoRoot:        repoRoot,
			DebSources:      []string{debPath},
			Layout:          apt.LayoutStandard,
			Suite:           "stable",
			Component:       "main",
			CopyDebsToPool:  true,
			PubKeyArmorName: "repo.asc",
		}, "", "", ""); err != nil {
			t.Fatalf("BuildAndSignAPTRepo: %v", err)
		}
		vRepo, err := svc.VerifyAPTRepo(ctx, repoRoot, "stable", true)
		if err != nil || !vRepo.Valid {
			t.Fatalf("VerifyAPTRepo: %+v err=%v", vRepo, err)
		}
	}
}

func TestCIHelpersPrecedenceAndValidation(t *testing.T) {
	tmp := t.TempDir()
	rec, _, err := pgp.GenerateKey(pgp.GenerateOptions{Name: "CI Bot", Email: "ci@example.com", Preset: pgp.PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	privPass, _ := pgp.ExportPrivateKey(*rec, "", "FilePass#2026!", false)
	pubBytes, _ := pgp.ExportPublicKey(*rec, true)

	keyFile := filepath.Join(tmp, "ci.key")
	envKeyFile := filepath.Join(tmp, "env.key")
	passFile := filepath.Join(tmp, "ci.pass")
	envPassFile := filepath.Join(tmp, "env.pass")
	pubFile := filepath.Join(tmp, "ci.pub")
	badFile := filepath.Join(tmp, "bad.key")
	_ = os.WriteFile(keyFile, privPass, 0o600)
	_ = os.WriteFile(envKeyFile, []byte("not-a-valid-key"), 0o600)
	_ = os.WriteFile(passFile, []byte("FilePass#2026!\n"), 0o600)
	_ = os.WriteFile(envPassFile, []byte("WrongEnvFilePass\n"), 0o600)
	_ = os.WriteFile(pubFile, pubBytes, 0o644)
	_ = os.WriteFile(badFile, []byte("garbage"), 0o600)

	// Missing env and arg.
	t.Setenv(EnvCIKeyFile, "")
	t.Setenv(EnvCIPassphraseFile, "")
	t.Setenv(EnvCIPassphrase, "")
	if _, err := LoadCISigningKey("", "", ""); err == nil {
		t.Fatal("expected error when no key file or env set")
	}
	if _, err := LoadCIDecryptKeyRing("", ""); err == nil {
		t.Fatal("expected error when no decrypt key file or env set")
	}
	if _, err := LoadCIPublicKeyRing(nil); err == nil {
		t.Fatal("expected error when pubkey list is empty")
	}
	if _, err := ReadRestrictedSecretFile("", 1024); err == nil {
		t.Fatal("expected error for empty secret file path")
	}

	// File arg overrides env vars (even when env vars point to invalid key/wrong passphrase!).
	t.Setenv(EnvCIKeyFile, envKeyFile)
	t.Setenv(EnvCIPassphraseFile, envPassFile)
	t.Setenv(EnvCIPassphrase, "WrongEnvPass")
	mat, err := LoadCISigningKey(keyFile, passFile, "")
	if err != nil || mat.Record.Fingerprint != rec.Fingerprint {
		t.Fatalf("expected explicit file flags to override env vars, got err=%v", err)
	}

	// Env fallback works when file args are empty.
	t.Setenv(EnvCIKeyFile, keyFile)
	t.Setenv(EnvCIPassphraseFile, passFile)
	if _, err := LoadCIDecryptKeyRing("", ""); err != nil {
		t.Fatalf("LoadCIDecryptKeyRing via env failed: %v", err)
	}

	// Env plaintext passphrase fallback when passphrase file unset.
	t.Setenv(EnvCIPassphraseFile, "")
	t.Setenv(EnvCIPassphrase, "FilePass#2026!")
	if got, err := ResolveCIPassphrase(""); err != nil || got != "FilePass#2026!" {
		t.Fatalf("ResolveCIPassphrase env fallback got %q err=%v", got, err)
	}

	// Missing file & bad key.
	if _, err := LoadCISigningKey(filepath.Join(tmp, "missing.key"), passFile, ""); err == nil {
		t.Fatal("expected missing key file error")
	}
	if _, err := LoadCISigningKey(badFile, passFile, ""); err == nil {
		t.Fatal("expected bad key parse error")
	}
	if _, err := LoadCIPublicKeyRing([]string{filepath.Join(tmp, "missing.pub")}); err == nil {
		t.Fatal("expected missing pubkey error")
	}
	if _, err := LoadCIPublicKeyRing([]string{badFile}); err == nil {
		t.Fatal("expected bad pubkey error")
	}
	if _, err := LoadCIPublicKeyRing([]string{pubFile}); err != nil {
		t.Fatalf("LoadCIPublicKeyRing valid failed: %v", err)
	}

	// Broad permissions rejected on Unix.
	if runtime.GOOS != "windows" {
		wide := filepath.Join(tmp, "wide.key")
		_ = os.WriteFile(wide, privPass, 0o644)
		_ = os.Chmod(wide, 0o644)
		if _, err := LoadCISigningKey(wide, passFile, ""); err == nil {
			t.Fatal("expected broad permissions 0644 to be rejected")
		}
	}
}

func TestLookupKeyAndCheckUpdatesErrorPaths(t *testing.T) {
	// Read-only LookupKeyByEmail on fresh data dir MUST NOT create any profile/vault directories!
	// (Note: vault.ProfileStore.Resolve creates only an empty advisory profiles.lock file.)
	dataDir := t.TempDir()
	svc, err := NewService(dataDir, hwunlock.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.LookupKeyByEmail(context.Background(), "not-an-email"); err == nil {
		t.Fatal("expected invalid email error")
	}
	entries, _ := os.ReadDir(dataDir)
	for _, e := range entries {
		if e.Name() != "profiles.lock" {
			t.Fatalf("LookupKeyByEmail must not create profile/vault files on disk, found %v", entries)
		}
	}

	// CheckUpdates with canceled ctx fails immediately without network wait.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := svc.CheckUpdates(ctx); err == nil {
		t.Fatal("expected CheckUpdates to fail on canceled context")
	}
}

func TestMigrateGPGToolsAndRemoveCompromisedSlot(t *testing.T) {
	ctx := context.Background()
	svc, initRes, mockHW, _ := initTestService(t)

	// Enroll hardware slot and remove it as compromised (rotates rootKey & issues new offline key).
	hwSlot, err := svc.EnrollHardwareSlot(ctx, mockHW.Kind(), "Lost YubiKey")
	if err != nil {
		t.Fatal(err)
	}
	newRec, inv, err := svc.RemoveHardwareSlot(ctx, hwSlot.SlotID, true, "StrongMasterPass#2026!")
	if err != nil || newRec == "" || len(inv) != 1 {
		t.Fatalf("RemoveHardwareSlot(compromised=true) failed: newRec=%q inv=%v err=%v", newRec, inv, err)
	}

	// Migrate legacy gpgtools backup into a fresh service.
	legRec, _, err := pgp.GenerateKey(pgp.GenerateOptions{Name: "Legacy", Email: "leg@example.com", Preset: pgp.PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	rawSec, _ := pgp.ExportPrivateKey(*legRec, "", "", true)
	var tarBuf bytes.Buffer
	gw := gzip.NewWriter(&tarBuf)
	tw := tar.NewWriter(gw)
	_ = tw.WriteHeader(&tar.Header{Name: "secring.gpg", Typeflag: tar.TypeReg, Size: int64(len(rawSec)), Mode: 0o600})
	_, _ = tw.Write(rawSec)
	_ = tw.Close()
	_ = gw.Close()

	wrap := func(secret string, mat []byte) crypto.WrappedKey {
		salt, _ := crypto.RandomBytes(16)
		params := crypto.KDFParams{Time: 1, Memory: 8 * 1024, Threads: 1, KeyLen: 32}
		kek, _ := crypto.DeriveKey(secret, salt, params)
		box, _ := crypto.EncryptWithAAD(kek, mat, nil)
		return crypto.WrappedKey{Salt: base64.StdEncoding.EncodeToString(salt), Params: params, Blob: box}
	}
	rk, _ := crypto.RandomBytes(32)
	dk, _ := crypto.RandomBytes(32)
	lv, _ := json.Marshal(map[string]any{"totp_secret": "JBSWY3DPEHPK3PXP"})
	ev, _ := crypto.EncryptWithAAD(rk, lv, []byte("gpgtools:vault:v2:legadmin"))
	lp, _ := json.Marshal(map[string]any{
		"state": map[string]any{
			"version":              2,
			"username":             "legadmin",
			"created_at":           time.Now().UTC(),
			"root_key_by_password": wrap("LegacyPass#2026!", rk),
			"root_key_by_recovery": wrap("OFF", rk),
		},
		"encrypted_vault":  ev,
		"gpg_home_archive": base64.StdEncoding.EncodeToString(tarBuf.Bytes()),
	})
	sp, _ := crypto.EncryptWithAAD(dk, lp, []byte("gpgtools:backup:v2:legadmin"))
	env, _ := json.Marshal(map[string]any{
		"version":                 2,
		"username":                "legadmin",
		"exported_at":             time.Now().UTC(),
		"data_key_by_password":    wrap("LegacyPass#2026!", dk),
		"data_key_by_recovery_key": wrap("OFF", dk),
		"payload":                 sp,
	})
	legPath := filepath.Join(t.TempDir(), "legacy.gpgvault")
	_ = os.WriteFile(legPath, env, 0o600)

	migSvc, _ := NewService(t.TempDir(), hwunlock.NewRegistry())
	res, err := migSvc.MigrateGPGToolsBackup(ctx, backup.MigrateGPGToolsOptions{
		LegacyBackupPath: legPath,
		Password:         "LegacyPass#2026!",
	})
	if err != nil || res.ImportedKeys != 1 {
		t.Fatalf("MigrateGPGToolsBackup: %+v err=%v", res, err)
	}
	_ = initRes
}

func TestKeyringScale32KeysSearchLatency(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _ := initTestService(t)

	const total = 32
	var targetFpr string
	for i := range total {
		sum, err := svc.GenerateKey(ctx, pgp.GenerateOptions{
			Name:   fmt.Sprintf("Key User %02d", i),
			Email:  fmt.Sprintf("user%02d@example.com", i),
			Preset: pgp.PresetEd25519,
		}, i == 0)
		if err != nil {
			t.Fatalf("GenerateKey %d: %v", i, err)
		}
		if i == total-1 {
			targetFpr = sum.Fingerprint
		}
	}

	start := time.Now()
	keys, _, err := svc.ListKeys()
	elapsed := time.Since(start)
	if err != nil || len(keys) != total {
		t.Fatalf("ListKeys got %d keys err=%v", len(keys), err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("ListKeys latency too high for %d keys: %v", total, elapsed)
	}

	// Targeted export & sign on the last key in a 32-key vault must stay snappy.
	start = time.Now()
	if _, fpr, err := svc.ExportPublicKey(ctx, targetFpr, true); err != nil || fpr != targetFpr {
		t.Fatalf("ExportPublicKey(%s): %v", targetFpr, err)
	}
	if _, err := svc.SignTextClearsign(ctx, "scale check", targetFpr, "", ""); err != nil {
		t.Fatalf("SignTextClearsign(%s): %v", targetFpr, err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("crypto lookup/sign latency too high for %d keys: %v", total, time.Since(start))
	}
}
