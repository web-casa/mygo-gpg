package backup

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/web-casa/mygo-gpg/internal/audit"
	"github.com/web-casa/mygo-gpg/internal/crypto"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

func TestPiP104ExportRejectsRolledBackVault(t *testing.T) {
	_, s1, dataDir, v1Dir, initRes, freshTOTP := setupInitializedVault(t)
	const goodPass = "MasterBackup#2026!"

	curGen1, err := os.ReadFile(filepath.Join(v1Dir, "CURRENT"))
	if err != nil {
		t.Fatal(err)
	}
	// Commit seq 2 so highwater.json advances to seq 2 while gen-00000001 still exists.
	if _, _, err := s1.MutatePayload(initRes.RootKey, initRes.Snapshot.Pointer.CommitSeq, func(st *vault.State, _ *vault.VaultPayload) error {
		st.Settings.ExpiryWarnDays = 60
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Roll CURRENT back to seq 1 keeping seq-2 highwater.json.
	if err := os.WriteFile(filepath.Join(v1Dir, "CURRENT"), curGen1, 0o600); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(t.TempDir(), "rollback.mygogpg")
	if _, err := Export(ExportOptions{
		Store:              s1,
		DataRootDir:        dataDir,
		Password:           goodPass,
		TOTPCode:           freshTOTP(),
		OfflineRecoveryKey: initRes.OfflineRecoveryKey,
		OutputPath:         outPath,
	}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "rollback") {
		t.Fatalf("PI-P1-04: expected rollback error on Export, got %v", err)
	}
	if _, statErr := os.Stat(outPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("PI-P1-04: rolled-back export must not produce output file")
	}

	// Missing highwater.json on HighWaterRequired vault also rejects Export.
	_ = os.Remove(filepath.Join(v1Dir, "totp_replay.json"))
	_ = os.Remove(filepath.Join(v1Dir, "highwater.json"))
	if _, err := Export(ExportOptions{
		Store:              s1,
		DataRootDir:        dataDir,
		Password:           goodPass,
		TOTPCode:           freshTOTP(),
		OfflineRecoveryKey: initRes.OfflineRecoveryKey,
		OutputPath:         outPath,
	}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "high-water") {
		t.Fatalf("PI-P1-04: expected Export to fail with high-water error when highwater.json is missing, got %v", err)
	}
}

func TestPiP105BackupExportAndRestoreTOTPReplay(t *testing.T) {
	ps, s1, dataDir, v1Dir, initRes, _ := setupInitializedVault(t)
	const goodPass = "MasterBackup#2026!"
	codeExport, err := totp.GenerateCode(initRes.TOTPSecret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}

	bakPath := filepath.Join(t.TempDir(), "replay.mygogpg")
	if _, err := Export(ExportOptions{
		Store:              s1,
		DataRootDir:        dataDir,
		Password:           goodPass,
		TOTPCode:           codeExport,
		OfflineRecoveryKey: initRes.OfflineRecoveryKey,
		OutputPath:         bakPath,
	}); err != nil {
		t.Fatalf("initial Export failed: %v", err)
	}

	// Reopening a brand-new Store instance must still reject replayed export TOTP code!
	s1Reopened, err := vault.NewStore(s1.VaultID(), v1Dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Export(ExportOptions{
		Store:              s1Reopened,
		DataRootDir:        dataDir,
		Password:           goodPass,
		TOTPCode:           codeExport,
		OfflineRecoveryKey: initRes.OfflineRecoveryKey,
		OutputPath:         filepath.Join(t.TempDir(), "replay2.mygogpg"),
	}); !errors.Is(err, vault.ErrInvalidSecondFactor) {
		t.Fatalf("PI-P1-05: expected cross-Store Export TOTP replay rejection, got %v", err)
	}

	// First-time Restore into a non-existent TargetStore directory MUST succeed cleanly.
	// Generate codeRestore right before Restore (never using now-30s before slow Argon2id Export,
	// which would cross a 30s TOTP step boundary and land at -2 steps).
	freshID, _ := crypto.NewUUIDv4()
	freshDir := filepath.Join(t.TempDir(), "nonexistent-yet", "vault")
	target1, err := vault.NewStore(freshID, freshDir)
	if err != nil {
		t.Fatal(err)
	}
	codeRestore, err := totp.GenerateCode(initRes.TOTPSecret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Restore(RestoreOptions{
		BackupPath:   bakPath,
		TargetStore:  target1,
		Mode:         ModeNormal,
		Username:     "admin",
		Password:     goodPass,
		SecondFactor: codeRestore,
	}); err != nil {
		t.Fatalf("PI-P1-05: expected first-time Restore into non-existent dir to succeed, got %v", err)
	}

	// Reopening a brand-new Store on the same TargetStore dir must reject replayed Restore TOTP!
	target2, err := vault.NewStore(freshID, freshDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Restore(RestoreOptions{
		BackupPath:     bakPath,
		TargetStore:    target2,
		Mode:           ModeNormal,
		Username:       "admin",
		Password:       goodPass,
		SecondFactor:   codeRestore,
		ForceOverwrite: true,
	}); !errors.Is(err, vault.ErrInvalidSecondFactor) {
		t.Fatalf("PI-P1-05: expected cross-Store Restore TOTP replay rejection, got %v", err)
	}

	_ = ps
}

func TestPiP205RestoreWeakPasswordAndInnerMetadataMismatch(t *testing.T) {
	ps, s1, dataDir, _, initRes, freshTOTP := setupInitializedVault(t)
	const goodPass = "MasterBackup#2026!"
	dir := t.TempDir()
	bakPath := filepath.Join(dir, "good.mygogpg")
	if _, err := Export(ExportOptions{
		Store:              s1,
		DataRootDir:        dataDir,
		Password:           goodPass,
		TOTPCode:           freshTOTP(),
		OfflineRecoveryKey: initRes.OfflineRecoveryKey,
		OutputPath:         bakPath,
	}); err != nil {
		t.Fatal(err)
	}

	pT, _ := ps.Create("p205-target", "shield", "blue", false)
	vTDir, _ := ps.VaultDir(pT.ID)
	sT, _ := vault.NewStore(pT.ID, vTDir)

	// Weak password (< 12 chars) rejected for ModeNormal and ModeRecovery.
	for _, mode := range []RestoreMode{ModeNormal, ModeRecovery} {
		if _, err := Restore(RestoreOptions{
			BackupPath:   bakPath,
			TargetStore:  sT,
			Mode:         mode,
			Password:     "short123",
			SecondFactor: initRes.RecoveryCodes[0],
		}); err == nil || !strings.Contains(err.Error(), "12 characters") {
			t.Fatalf("PI-P2-05: expected short password error for mode %s, got %v", mode, err)
		}
	}

	raw, _ := os.ReadFile(bakPath)
	var env Envelope
	_ = json.Unmarshal(raw, &env)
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
	var baseInner InnerPayload
	_ = json.Unmarshal(innerPlain, &baseInner)

	for _, tc := range []struct {
		name string
		mod  func(*InnerPayload)
	}{
		{"epoch-zero", func(in *InnerPayload) { in.State.KeyEpoch = 0 }},
		{"epoch-mismatch", func(in *InnerPayload) { in.State.KeyEpoch = env.KeyEpoch + 5 }},
		{"vault-id-mismatch", func(in *InnerPayload) { in.State.VaultID = "00000000-0000-4000-8000-000000000099" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mod := baseInner
			tc.mod(&mod)
			modBytes, _ := json.Marshal(mod)
			reSealed, err := crypto.EncryptWithAAD(dataKey, modBytes, envelopeV2PayloadAAD(env.VaultID, env.Username, env.KeyEpoch, env.CommitSeq, backupSalt, env.RootKeyByHardware))
			if err != nil {
				t.Fatal(err)
			}
			badEnv := env
			badEnv.Payload = reSealed
			badBytes, _ := json.Marshal(badEnv)
			badPath := filepath.Join(dir, tc.name+".mygogpg")
			_ = os.WriteFile(badPath, badBytes, 0o600)
			if _, err := Restore(RestoreOptions{
				BackupPath:   badPath,
				TargetStore:  sT,
				Mode:         ModeNormal,
				Password:     goodPass,
				SecondFactor: freshTOTP(),
			}); err == nil || !strings.Contains(err.Error(), "metadata mismatch") {
				t.Fatalf("PI-P2-05: expected inner metadata mismatch for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestPiP212RestoreCleansUpTargetHardwareSlots(t *testing.T) {
	ps, s1, dataDir, _, initRes, freshTOTP := setupInitializedVault(t)
	const goodPass = "MasterBackup#2026!"
	bakPath := filepath.Join(t.TempDir(), "clean-hw.mygogpg")
	if _, err := Export(ExportOptions{
		Store:              s1,
		DataRootDir:        dataDir,
		Password:           goodPass,
		TOTPCode:           freshTOTP(),
		OfflineRecoveryKey: initRes.OfflineRecoveryKey,
		OutputPath:         bakPath,
	}); err != nil {
		t.Fatal(err)
	}

	pDst, _ := ps.Create("hw-dst", "shield", "red", false)
	vDstDir, _ := ps.VaultDir(pDst.ID)
	sDst, _ := vault.NewStore(pDst.ID, vDstDir)
	dstInit, err := sDst.Init(vault.InitOptions{Username: "dst-user", Password: goodPass})
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(dstInit.RootKey)

	mockHW := hwunlock.NewMockProvider(hwunlock.TrustTierHardware)
	reg := hwunlock.NewRegistry()
	reg.Register(mockHW)
	snapHW, _, err := sDst.EnrollHardwareSlot(context.Background(), reg, mockHW.Kind(), "Target HW", dstInit.RootKey)
	if err != nil {
		t.Fatal(err)
	}
	oldSlot := snapHW.State.HardwareSlots[0]

	// Overwrite with Restore passing HardwareRegistry -> old hardware slot must be removed from provider!
	if _, err := Restore(RestoreOptions{
		Context:          context.Background(),
		HardwareRegistry: reg,
		BackupPath:       bakPath,
		TargetStore:      sDst,
		Mode:             ModeNormal,
		Username:         "admin",
		Password:         goodPass,
		SecondFactor:     freshTOTP(),
		ForceOverwrite:   true,
	}); err != nil {
		t.Fatalf("Restore with HardwareRegistry failed: %v", err)
	}
	if _, err := mockHW.Unlock(context.Background(), sDst.VaultID(), snapHW.State.KeyEpoch, oldSlot, "test"); err == nil {
		t.Fatalf("PI-P2-12: expected overwritten target hardware slot to be removed from MockProvider")
	}

	// Overwrite again with empty registry -> cleanup warning surfaced in RestoreResult.Warnings.
	snapRe, _, err := sDst.EnrollHardwareSlot(context.Background(), reg, mockHW.Kind(), "Target HW 2", dstInit.RootKey)
	if err == nil {
		t.Fatalf("expected old dstInit.RootKey not to decrypt after restore rotated rootKey")
	}
	_ = snapRe
	uRes, err := sDst.UnlockWithPassword("admin", goodPass, initRes.RecoveryCodes[0])
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(uRes.RootKey)
	if _, _, err := sDst.EnrollHardwareSlot(context.Background(), reg, mockHW.Kind(), "Target HW 2", uRes.RootKey); err != nil {
		t.Fatal(err)
	}
	resEmptyReg, err := Restore(RestoreOptions{
		Context:            context.Background(),
		HardwareRegistry:   hwunlock.NewRegistry(),
		BackupPath:         bakPath,
		TargetStore:        sDst,
		Mode:               ModeOfflineRoot,
		OfflineRecoveryKey: initRes.OfflineRecoveryKey,
		NewPassword:        goodPass,
		ForceOverwrite:     true,
	})
	if err != nil {
		t.Fatalf("Restore with empty registry failed: %v", err)
	}
	foundWarn := false
	for _, w := range resEmptyReg.Warnings {
		if strings.Contains(w, "provider unavailable") {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Fatalf("PI-P2-12: expected cleanup warning for missing provider, got %v", resEmptyReg.Warnings)
	}
}

func TestPiP107RestoreConcurrentAuditAppendIntegrity(t *testing.T) {
	ps, s1, dataDir, _, initRes, freshTOTP := setupInitializedVault(t)
	const goodPass = "MasterBackup#2026!"
	if err := audit.New(s1.AuditPath()).Append(s1.VaultID(), "admin", "src-entry", "ok", nil); err != nil {
		t.Fatal(err)
	}
	bakPath := filepath.Join(t.TempDir(), "audit-race.mygogpg")
	if _, err := Export(ExportOptions{
		Store:              s1,
		DataRootDir:        dataDir,
		Password:           goodPass,
		TOTPCode:           freshTOTP(),
		OfflineRecoveryKey: initRes.OfflineRecoveryKey,
		OutputPath:         bakPath,
	}); err != nil {
		t.Fatal(err)
	}

	pDst, _ := ps.Create("audit-race-dst", "shield", "green", false)
	vDstDir, _ := ps.VaultDir(pDst.ID)
	sDst, _ := vault.NewStore(pDst.ID, vDstDir)
	dstInit, err := sDst.Init(vault.InitOptions{Username: "dst-user", Password: goodPass})
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(dstInit.RootKey)

	dstAudit := audit.New(sDst.AuditPath())
	if err := dstAudit.Append(sDst.VaultID(), "dst-user", "pre-existing", "ok", nil); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	stop := make(chan struct{})
	appended := 0
	var mu sync.Mutex
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				if err := dstAudit.Append(sDst.VaultID(), "dst-user", "concurrent", "ok", nil); err == nil {
					mu.Lock()
					appended++
					mu.Unlock()
				}
			}
		}
	}()

	_, err = Restore(RestoreOptions{
		BackupPath:     bakPath,
		TargetStore:    sDst,
		Mode:           ModeNormal,
		Username:       "admin",
		Password:       goodPass,
		SecondFactor:   freshTOTP(),
		ForceOverwrite: true,
	})
	close(stop)
	wg.Wait()
	if err != nil {
		t.Fatalf("Restore failed: %v", err)
	}

	listRes, err := dstAudit.List(10000)
	if err != nil || listRes.SkippedLines != 0 || len(listRes.Events) == 0 {
		t.Fatalf("PI-P1-07: expected valid JSONL audit log after concurrent restore, got len=%d skipped=%d err=%v", len(listRes.Events), listRes.SkippedLines, err)
	}
}
