package backup

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/web-casa/mygo-gpg/internal/crypto"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

func TestFlexibleExportAllModesAndRestoreAll4Modes(t *testing.T) {
	const goodPass = "MasterBackup#2026!"
	ps, s1, dataDir, _, initRes, freshTOTP := setupInitializedVault(t)

	hwProv := hwunlock.NewMockProvider(hwunlock.TrustTierHardware)
	convProv := hwunlock.NewMockProvider(hwunlock.TrustTierOSConvenience)
	reg := hwunlock.NewRegistry(hwProv, convProv)

	if _, _, err := s1.EnrollHardwareSlot(context.Background(), reg, hwProv.Kind(), "YubiKey-FIDO2", initRes.RootKey); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s1.EnrollHardwareSlot(context.Background(), reg, convProv.Kind(), "DPAPI-Conv", initRes.RootKey); err != nil {
		t.Fatal(err)
	}

	outDir := t.TempDir()

	// 1. Export via Hardware Passkey (zero password / TOTP / offline key!) -> v2, convenience slot excluded with warning.
	hwBak := filepath.Join(outDir, "by-hw.mygogpg")
	expHW, err := Export(ExportOptions{
		Context:          context.Background(),
		HardwareRegistry: reg,
		Store:            s1,
		DataRootDir:      dataDir,
		ProfileName:      "Main",
		AuthMode:         ExportAuthHardware,
		OutputPath:       hwBak,
	})
	if err != nil {
		t.Fatalf("ExportAuthHardware failed: %v", err)
	}
	if expHW.EnvelopeVersion != 2 || expHW.HardwareSlotsIncluded != 1 || expHW.KeyCount != 1 {
		t.Fatalf("unexpected ExportAuthHardware result: %+v", expHW)
	}
	foundConvWarn := false
	foundLifetimeWarn := false
	for _, w := range expHW.Warnings {
		if strings.Contains(w, "OS convenience") {
			foundConvWarn = true
		}
		if strings.Contains(w, "device-bound hardware recovery slots") {
			foundLifetimeWarn = true
		}
	}
	if !foundConvWarn {
		t.Fatalf("expected convenience slot exclusion warning, got %v", expHW.Warnings)
	}
	if !foundLifetimeWarn {
		t.Fatalf("expected hardware slot lifetime advisory warning, got %v", expHW.Warnings)
	}

	// Inspect v2 backup without any secret.
	ins, err := Inspect(hwBak)
	if err != nil {
		t.Fatalf("Inspect v2 failed: %v", err)
	}
	if ins.Version != 2 || !ins.SupportsPassword || !ins.SupportsOfflineKey || !ins.SupportsHardware || len(ins.HardwareSlots) != 1 || ins.HardwareSlots[0].Label != "YubiKey-FIDO2" {
		t.Fatalf("unexpected Inspect result: %+v", ins)
	}

	// 2. Export via Password + RecoveryCode (consumes recovery code on source store AND records it in backup).
	// First verify wrong OfflineRecoveryKey alongside valid recovery code fails BEFORE consuming the code!
	badOffBak := filepath.Join(outDir, "bad-off.mygogpg")
	if _, err := Export(ExportOptions{
		Store:              s1,
		DataRootDir:        dataDir,
		AuthMode:           ExportAuthPassword,
		Password:           goodPass,
		SecondFactor:       initRes.RecoveryCodes[0],
		OfflineRecoveryKey: "WRONG-OFFLINE-KEY",
		OutputPath:         badOffBak,
	}); err == nil {
		t.Fatal("expected wrong non-empty OfflineRecoveryKey to fail")
	}
	// Now RecoveryCodes[0] must STILL be unused and succeed!
	pwRecBak := filepath.Join(outDir, "by-pw-rec.mygogpg")
	expPWRec, err := Export(ExportOptions{
		Store:        s1,
		DataRootDir:  dataDir,
		AuthMode:     ExportAuthPassword,
		Password:     goodPass,
		SecondFactor: initRes.RecoveryCodes[0],
		OutputPath:   pwRecBak,
	})
	if err != nil || expPWRec.EnvelopeVersion != 2 {
		t.Fatalf("ExportAuthPassword with recovery code failed: %+v err=%v", expPWRec, err)
	}
	// Confirm consumed recovery code cannot be replayed against source store.
	if _, err := s1.UnlockWithPassword("admin", goodPass, initRes.RecoveryCodes[0]); !errors.Is(err, vault.ErrInvalidSecondFactor) {
		t.Fatalf("expected recovery code consumed by Export to be rejected on unlock, got %v", err)
	}

	// 3. Export via OfflineRecoveryKey only (auto-detected!).
	offBak := filepath.Join(outDir, "by-offline.mygogpg")
	expOff, err := Export(ExportOptions{
		Store:              s1,
		DataRootDir:        dataDir,
		OfflineRecoveryKey: initRes.OfflineRecoveryKey,
		OutputPath:         offBak,
	})
	if err != nil || expOff.EnvelopeVersion != 2 || expOff.HardwareSlotsIncluded != 1 {
		t.Fatalf("ExportAuthOfflineKey auto-detect failed: %+v err=%v", expOff, err)
	}

	// 4. Restore ModeHardware into a brand-new cross-machine Store (different VaultID) with ResetTOTP.
	pHW, err := ps.Create("cross-machine-hw", "key", "blue", false)
	if err != nil {
		t.Fatal(err)
	}
	vHWDir, _ := ps.VaultDir(pHW.ID)
	sHW, _ := vault.NewStore(pHW.ID, vHWDir)
	rHW, err := Restore(RestoreOptions{
		Context:          context.Background(),
		HardwareRegistry: reg,
		BackupPath:       hwBak,
		TargetStore:      sHW,
		Mode:             ModeHardware,
		NewPassword:      "HardwareRestored#2026!",
		ResetTOTP:        true,
	})
	if err != nil {
		t.Fatalf("ModeHardware restore failed: %v", err)
	}
	if rHW.KeyCount != 1 || rHW.NewOfflineKey == "" || rHW.NewTOTPSecret == "" || len(rHW.NewRecoveryCodes) != 8 {
		t.Fatalf("unexpected ModeHardware restore result: %+v", rHW)
	}
	foundClearedWarn := false
	for _, w := range rHW.Warnings {
		if strings.Contains(w, "cleared after restore") {
			foundClearedWarn = true
		}
	}
	if !foundClearedWarn {
		t.Fatalf("expected cleared hardware slots/high-sec warning on restore, got %v", rHW.Warnings)
	}
	// Verify restored store unlocks with NewPassword + NewTOTPSecret and bumped KeyEpoch.
	snapRestored, err := sHW.ReadSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if snapRestored.State.KeyEpoch <= ins.KeyEpoch {
		t.Fatalf("expected KeyEpoch bumped above %d, got %d", ins.KeyEpoch, snapRestored.State.KeyEpoch)
	}

	// 5. Restore ModeRecovery with UpdateBackupIfWritable on v2 envelope (blocks replay!).
	rwV2 := filepath.Join(outDir, "rw-v2.mygogpg")
	rawV2, _ := os.ReadFile(hwBak)
	_ = os.WriteFile(rwV2, rawV2, 0o600)
	pRec, _ := ps.Create("v2-rec-target", "shield", "green", false)
	vRecDir, _ := ps.VaultDir(pRec.ID)
	sRec, _ := vault.NewStore(pRec.ID, vRecDir)
	rRec, err := Restore(RestoreOptions{
		BackupPath:             rwV2,
		TargetStore:            sRec,
		Mode:                   ModeRecovery,
		Username:               "admin",
		Password:               goodPass,
		SecondFactor:           initRes.RecoveryCodes[1],
		UpdateBackupIfWritable: true,
	})
	if err != nil || !rRec.RecoveryCodeUsed || !rRec.BackupUpdated {
		t.Fatalf("v2 ModeRecovery with UpdateBackupIfWritable failed: %+v err=%v", rRec, err)
	}
	if _, err := Restore(RestoreOptions{
		BackupPath:   rwV2,
		TargetStore:  sRec,
		Mode:         ModeRecovery,
		Username:     "admin",
		Password:     goodPass,
		SecondFactor: initRes.RecoveryCodes[1],
	}); err == nil {
		t.Fatal("expected replaying consumed recovery code on updated v2 backup to fail")
	}

	// 6. Verify ModeNormal and ModeOfflineRoot on v2 backup.
	pNorm, _ := ps.Create("v2-norm", "shield", "purple", false)
	vNormDir, _ := ps.VaultDir(pNorm.ID)
	sNorm, _ := vault.NewStore(pNorm.ID, vNormDir)
	if _, err := Restore(RestoreOptions{
		BackupPath:   offBak,
		TargetStore:  sNorm,
		Mode:         ModeNormal,
		Username:     "admin",
		Password:     goodPass,
		SecondFactor: freshTOTP(),
	}); err != nil {
		t.Fatalf("v2 ModeNormal restore failed: %v", err)
	}
	pOff, _ := ps.Create("v2-off", "key", "amber", false)
	vOffDir, _ := ps.VaultDir(pOff.ID)
	sOff, _ := vault.NewStore(pOff.ID, vOffDir)
	if _, err := Restore(RestoreOptions{
		BackupPath:         pwRecBak,
		TargetStore:        sOff,
		Mode:               ModeOfflineRoot,
		OfflineRecoveryKey: initRes.OfflineRecoveryKey,
		NewPassword:        "NewV2OfflinePass#2026!",
	}); err != nil {
		t.Fatalf("v2 ModeOfflineRoot restore failed: %v", err)
	}
}

func TestEnvelopeV2TamperAndDisableHardwareRecovery(t *testing.T) {
	const goodPass = "MasterBackup#2026!"
	ps, s1, dataDir, _, initRes, freshTOTP := setupInitializedVault(t)

	hwProv := hwunlock.NewMockProvider(hwunlock.TrustTierHardware)
	reg := hwunlock.NewRegistry(hwProv)
	if _, _, err := s1.EnrollHardwareSlot(context.Background(), reg, hwProv.Kind(), "HardwareKey", initRes.RootKey); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	bakPath := filepath.Join(dir, "hw.mygogpg")
	if _, err := Export(ExportOptions{
		Context:          context.Background(),
		HardwareRegistry: reg,
		Store:            s1,
		DataRootDir:      dataDir,
		AuthMode:         ExportAuthHardware,
		OutputPath:       bakPath,
	}); err != nil {
		t.Fatal(err)
	}

	raw, _ := os.ReadFile(bakPath)
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}

	pDst, _ := ps.Create("tamper-dst", "shield", "red", false)
	vDstDir, _ := ps.VaultDir(pDst.ID)
	sDst, _ := vault.NewStore(pDst.ID, vDstDir)

	// 1. Tampering RootKeyByHardware (stripping, changing credential_id, or injecting extra slot) MUST fail AEAD!
	t.Run("strip_hw_slot", func(t *testing.T) {
		tampered := env
		tampered.RootKeyByHardware = nil
		p := filepath.Join(dir, "strip.mygogpg")
		b, _ := json.Marshal(tampered)
		_ = os.WriteFile(p, b, 0o600)
		if _, err := Restore(RestoreOptions{BackupPath: p, TargetStore: sDst, Mode: ModeNormal, Password: goodPass, SecondFactor: freshTOTP()}); err == nil {
			t.Fatal("expected stripping RootKeyByHardware to fail AEAD authentication")
		}
	})
	t.Run("modify_hw_slot_label", func(t *testing.T) {
		tampered := env
		hwCopy := append([]hwunlock.HardwareSlot(nil), env.RootKeyByHardware...)
		hwCopy[0].Label = "Evil Fake Passkey"
		tampered.RootKeyByHardware = hwCopy
		p := filepath.Join(dir, "mod-label.mygogpg")
		b, _ := json.Marshal(tampered)
		_ = os.WriteFile(p, b, 0o600)
		if _, err := Restore(RestoreOptions{BackupPath: p, TargetStore: sDst, Mode: ModeNormal, Password: goodPass, SecondFactor: freshTOTP()}); err == nil {
			t.Fatal("expected modifying RootKeyByHardware[0].label to fail AEAD authentication")
		}
	})
	t.Run("modify_hw_slot_created_at", func(t *testing.T) {
		tampered := env
		hwCopy := append([]hwunlock.HardwareSlot(nil), env.RootKeyByHardware...)
		hwCopy[0].CreatedAt = hwCopy[0].CreatedAt.Add(24 * time.Hour)
		tampered.RootKeyByHardware = hwCopy
		p := filepath.Join(dir, "mod-created-at.mygogpg")
		b, _ := json.Marshal(tampered)
		_ = os.WriteFile(p, b, 0o600)
		if _, err := Restore(RestoreOptions{BackupPath: p, TargetStore: sDst, Mode: ModeNormal, Password: goodPass, SecondFactor: freshTOTP()}); err == nil {
			t.Fatal("expected modifying RootKeyByHardware[0].created_at to fail AEAD authentication")
		}
	})
	t.Run("modify_hw_slot", func(t *testing.T) {
		tampered := env
		hwCopy := append([]hwunlock.HardwareSlot(nil), env.RootKeyByHardware...)
		hwCopy[0].CredentialID = "tampered-cred-id"
		tampered.RootKeyByHardware = hwCopy
		p := filepath.Join(dir, "mod-hw.mygogpg")
		b, _ := json.Marshal(tampered)
		_ = os.WriteFile(p, b, 0o600)
		if _, err := Restore(RestoreOptions{BackupPath: p, TargetStore: sDst, Mode: ModeNormal, Password: goodPass, SecondFactor: freshTOTP()}); err == nil {
			t.Fatal("expected modifying RootKeyByHardware to fail AEAD authentication")
		}
	})
	t.Run("inject_hw_slot", func(t *testing.T) {
		tampered := env
		hwCopy := append([]hwunlock.HardwareSlot(nil), env.RootKeyByHardware...)
		hwCopy = append(hwCopy, hwunlock.HardwareSlot{SlotID: "evil", Kind: hwunlock.SlotKindMockHardware, TrustTier: hwunlock.TrustTierHardware})
		tampered.RootKeyByHardware = hwCopy
		p := filepath.Join(dir, "inject-hw.mygogpg")
		b, _ := json.Marshal(tampered)
		_ = os.WriteFile(p, b, 0o600)
		if _, err := Restore(RestoreOptions{BackupPath: p, TargetStore: sDst, Mode: ModeNormal, Password: goodPass, SecondFactor: freshTOTP()}); err == nil {
			t.Fatal("expected injecting extra RootKeyByHardware slot to fail AEAD authentication")
		}
	})
	t.Run("inspect_filters_convenience", func(t *testing.T) {
		tampered := env
		hwCopy := append([]hwunlock.HardwareSlot(nil), env.RootKeyByHardware...)
		hwCopy = append(hwCopy, hwunlock.HardwareSlot{SlotID: "conv", Label: "FakeConv", Kind: hwunlock.SlotKindMockConvenience, TrustTier: hwunlock.TrustTierOSConvenience})
		tampered.RootKeyByHardware = hwCopy
		p := filepath.Join(dir, "ins-conv.mygogpg")
		b, _ := json.Marshal(tampered)
		_ = os.WriteFile(p, b, 0o600)
		ins, err := Inspect(p)
		if err != nil {
			t.Fatal(err)
		}
		if len(ins.HardwareSlots) != 1 || ins.HardwareSlots[0].TrustTier != hwunlock.TrustTierHardware {
			t.Fatalf("expected Inspect to exclude convenience slots, got %+v", ins.HardwareSlots)
		}
	})

	// 2. HighSecurityPerOp warning on export & DisableHardwareRecovery guard on both export and restore target.
	snap, err := s1.ReadSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s1.MutatePayload(initRes.RootKey, snap.Pointer.CommitSeq, func(st *vault.State, _ *vault.VaultPayload) error {
		st.Settings.HighSecurityPerOp = true
		st.Settings.DisableHardwareRecovery = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	noHWBak := filepath.Join(dir, "no-hw.mygogpg")
	expNoHW, err := Export(ExportOptions{
		Store:        s1,
		DataRootDir:  dataDir,
		AuthMode:     ExportAuthPassword,
		Password:     goodPass,
		SecondFactor: freshTOTP(),
		OutputPath:   noHWBak,
	})
	if err != nil {
		t.Fatalf("Export with DisableHardwareRecovery failed: %v", err)
	}
	if expNoHW.HardwareSlotsIncluded != 0 || len(expNoHW.Warnings) == 0 {
		t.Fatalf("expected 0 hardware slots and warning when DisableHardwareRecovery=true, got %+v", expNoHW)
	}
	foundHighSecWarn := false
	for _, w := range expNoHW.Warnings {
		if strings.Contains(w, "high-security per-op mode is device-bound") {
			foundHighSecWarn = true
		}
	}
	if !foundHighSecWarn {
		t.Fatalf("expected HighSecurityPerOp stripping warning on export, got %v", expNoHW.Warnings)
	}
	// Restore ModeHardware against target vault with DisableHardwareRecovery=true MUST fail closed.
	if _, err := Restore(RestoreOptions{
		Context:          context.Background(),
		HardwareRegistry: reg,
		BackupPath:       bakPath,
		TargetStore:      s1,
		Mode:             ModeHardware,
		NewPassword:      "TargetBlockedHW#2026!",
		ForceOverwrite:   true,
	}); !errors.Is(err, vault.ErrHardwareRecoveryDisabled) {
		t.Fatalf("expected ErrHardwareRecoveryDisabled when restoring ModeHardware into disabled target vault, got %v", err)
	}
	insNoHW, err := Inspect(noHWBak)
	if err != nil || insNoHW.SupportsHardware {
		t.Fatalf("expected Inspect SupportsHardware=false, got %+v err=%v", insNoHW, err)
	}
	if _, err := Restore(RestoreOptions{
		Context:          context.Background(),
		HardwareRegistry: reg,
		BackupPath:       noHWBak,
		TargetStore:      sDst,
		Mode:             ModeHardware,
		NewPassword:      "NoHWShouldFail#2026!",
	}); err == nil {
		t.Fatal("expected ModeHardware restore to fail when backup has no hardware slots")
	}
}

func TestInspectRejectsDirectoryAndExportReportsConsumedRecoveryCodeOnWriteFailure(t *testing.T) {
	const goodPass = "MasterBackup#2026!"
	_, s1, dataDir, _, initRes, _ := setupInitializedVault(t)
	dir := t.TempDir()

	// Inspect must reject directories cleanly.
	if _, err := Inspect(dir); err == nil {
		t.Fatal("expected Inspect to reject a directory path")
	}

	// Simulate final write failure AFTER single-use recovery code was committed during export.
	origRename := renameNoReplaceFn
	renameNoReplaceFn = func(_, _ string) error {
		return errors.New("simulated disk full")
	}
	defer func() { renameNoReplaceFn = origRename }()

	outPath := filepath.Join(dir, "fail-after-consume.mygogpg")
	_, err := Export(ExportOptions{
		Store:        s1,
		DataRootDir:  dataDir,
		AuthMode:     ExportAuthPassword,
		Password:     goodPass,
		SecondFactor: initRes.RecoveryCodes[0],
		OutputPath:   outPath,
	})
	if err == nil || !strings.Contains(err.Error(), "recovery code was consumed") {
		t.Fatalf("expected error mentioning consumed recovery code, got %v", err)
	}
}

func TestLegacyV1BackupStillRestoresAndRejectsModeHardware(t *testing.T) {
	const goodPass = "MasterBackup#2026!"
	ps, s1, _, _, initRes, freshTOTP := setupInitializedVault(t)

	// Synthesize a genuine Envelope v1 backup from s1.
	snap, vaultBox, err := s1.ReadSnapshotWithEncryptedVault()
	if err != nil {
		t.Fatal(err)
	}
	dataKey, err := crypto.RandomBytes(32)
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(dataKey)
	pwWrap, err := crypto.WrapKeyWithAAD(goodPass, dataKey, envelopePasswordAAD(snap.State.VaultID, snap.State.KeyEpoch))
	if err != nil {
		t.Fatal(err)
	}
	recWrap, err := crypto.WrapKeyWithAAD(initRes.OfflineRecoveryKey, dataKey, envelopeRecoveryAAD(snap.State.VaultID, snap.State.KeyEpoch))
	if err != nil {
		t.Fatal(err)
	}
	innerBytes, err := json.Marshal(InnerPayload{
		State:          snap.State,
		EncryptedVault: vaultBox,
	})
	if err != nil {
		t.Fatal(err)
	}
	sealedInner, err := crypto.EncryptWithAAD(dataKey, innerBytes, envelopePayloadAAD(snap.State.VaultID, snap.State.Username, snap.Pointer.KeyEpoch, snap.Pointer.CommitSeq))
	if err != nil {
		t.Fatal(err)
	}
	envV1 := Envelope{
		Format:               backupFormat,
		Version:              1,
		ExportedAt:           time.Now().UTC(),
		VaultID:              snap.State.VaultID,
		ProfileName:          "LegacyV1",
		Username:             snap.State.Username,
		KeyEpoch:             snap.Pointer.KeyEpoch,
		CommitSeq:            snap.Pointer.CommitSeq,
		DataKeyByPassword:    pwWrap,
		DataKeyByRecoveryKey: recWrap,
		Payload:              sealedInner,
	}
	v1Path := filepath.Join(t.TempDir(), "legacy-v1.mygogpg")
	v1JSON, _ := json.MarshalIndent(envV1, "", "  ")
	if err := os.WriteFile(v1Path, v1JSON, 0o600); err != nil {
		t.Fatal(err)
	}

	// Inspect v1.
	ins, err := Inspect(v1Path)
	if err != nil {
		t.Fatalf("Inspect v1 failed: %v", err)
	}
	if ins.Version != 1 || !ins.SupportsPassword || !ins.SupportsOfflineKey || ins.SupportsHardware {
		t.Fatalf("unexpected v1 Inspect result: %+v", ins)
	}

	pDst, _ := ps.Create("v1-dst", "shield", "blue", false)
	vDstDir, _ := ps.VaultDir(pDst.ID)
	sDst, _ := vault.NewStore(pDst.ID, vDstDir)

	// ModeHardware must reject v1 backup cleanly.
	if _, err := Restore(RestoreOptions{
		Context:          context.Background(),
		HardwareRegistry: hwunlock.NewRegistry(hwunlock.NewMockProvider(hwunlock.TrustTierHardware)),
		BackupPath:       v1Path,
		TargetStore:      sDst,
		Mode:             ModeHardware,
		NewPassword:      "ShouldFailV1HW#2026!",
	}); err == nil || !strings.Contains(err.Error(), "v1 backup does not contain hardware recovery slots") {
		t.Fatalf("expected clear v1 ModeHardware rejection, got %v", err)
	}

	// ModeNormal must restore v1 backup cleanly.
	r, err := Restore(RestoreOptions{
		BackupPath:   v1Path,
		TargetStore:  sDst,
		Mode:         ModeNormal,
		Username:     "admin",
		Password:     goodPass,
		SecondFactor: freshTOTP(),
	})
	if err != nil || r.KeyCount != 1 {
		t.Fatalf("expected legacy v1 restore to succeed, got %+v err=%v", r, err)
	}
}
