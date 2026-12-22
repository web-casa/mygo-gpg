package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/web-casa/mygo-gpg/internal/apt"
	"github.com/web-casa/mygo-gpg/internal/backup"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

type hookedHWProvider struct {
	*hwunlock.MockProvider
	mu       sync.Mutex
	reasons  []string
	onUnlock func(promptReason string)
}

func (h *hookedHWProvider) Unlock(ctx context.Context, vaultID string, keyEpoch uint64, slot hwunlock.HardwareSlot, promptReason string) ([]byte, error) {
	h.mu.Lock()
	h.reasons = append(h.reasons, promptReason)
	cb := h.onUnlock
	h.mu.Unlock()
	if cb != nil {
		cb(promptReason)
	}
	return h.MockProvider.Unlock(ctx, vaultID, keyEpoch, slot, promptReason)
}

func (h *hookedHWProvider) LastReason() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.reasons) == 0 {
		return ""
	}
	return h.reasons[len(h.reasons)-1]
}

func TestS3P01RestoreBackupOfflineRootHighSec(t *testing.T) {
	ctx := context.Background()

	// Victim vault with HighSecurityPerOp=true.
	victimDir := t.TempDir()
	victimHW := hwunlock.NewMockProvider(hwunlock.TrustTierHardware)
	victimReg := hwunlock.NewRegistry(victimHW)
	victimSvc, err := NewService(victimDir, victimReg)
	if err != nil {
		t.Fatal(err)
	}
	victimInit, err := victimSvc.InitVault(ctx, vault.InitOptions{
		Username: "victim",
		Password: "VictimStrongPass#2026!",
	})
	if err != nil {
		t.Fatal(err)
	}
	victimKey, err := victimSvc.GenerateKey(ctx, pgp.GenerateOptions{
		Name:   "Victim",
		Email:  "victim@example.com",
		Preset: pgp.PresetEd25519,
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := victimSvc.EnrollHardwareSlot(ctx, victimHW.Kind(), "Victim HW"); err != nil {
		t.Fatal(err)
	}
	cfg := vault.DefaultSettings()
	cfg.HighSecurityPerOp = true
	if _, err := victimSvc.UpdateSettings(ctx, cfg); err != nil {
		t.Fatal(err)
	}

	victimBak := filepath.Join(t.TempDir(), "victim.mygogpg")
	if _, err := victimSvc.ExportBackup(ctx, backup.ExportOptions{
		AuthMode:           backup.ExportAuthOfflineKey,
		OfflineRecoveryKey: victimInit.OfflineRecoveryKey,
		OutputPath:         victimBak,
	}); err != nil {
		t.Fatalf("export victim backup: %v", err)
	}

	// Attacker vault with its own offline recovery key & backup.
	attackerSvc, err := NewService(t.TempDir(), hwunlock.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	attackerInit, err := attackerSvc.InitVault(ctx, vault.InitOptions{
		Username: "attacker",
		Password: "AttackerStrongPass#2026!",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := attackerSvc.GenerateKey(ctx, pgp.GenerateOptions{
		Name:   "Attacker",
		Email:  "attacker@example.com",
		Preset: pgp.PresetEd25519,
	}, true); err != nil {
		t.Fatal(err)
	}
	attackerBak := filepath.Join(t.TempDir(), "attacker.mygogpg")
	if _, err := attackerSvc.ExportBackup(ctx, backup.ExportOptions{
		AuthMode:           backup.ExportAuthOfflineKey,
		OfflineRecoveryKey: attackerInit.OfflineRecoveryKey,
		OutputPath:         attackerBak,
	}); err != nil {
		t.Fatalf("export attacker backup: %v", err)
	}

	// Reopen victim vault WITHOUT hardware available.
	victimNoHWSvc, err := NewService(victimDir, hwunlock.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}

	// 1. Attacker backup + attacker's offline recovery key + ForceOverwrite=true MUST fail closed!
	if _, err := victimNoHWSvc.RestoreBackup(ctx, backup.RestoreOptions{
		BackupPath:         attackerBak,
		Mode:               backup.ModeOfflineRoot,
		OfflineRecoveryKey: attackerInit.OfflineRecoveryKey,
		NewPassword:        "OverwrittenPass#2026!",
		ForceOverwrite:     true,
	}); err == nil {
		t.Fatal("S3-P0-1: attacker offline recovery key bypassed HighSecurityPerOp vault overwrite gate")
	}

	// Confirm victim vault is untouched.
	st, err := victimNoHWSvc.Status()
	if err != nil {
		t.Fatal(err)
	}
	if st.Index == nil || st.Index.Username != "victim" {
		t.Fatalf("S3-P0-1: victim vault username corrupted: %+v", st.Index)
	}
	keys, _, err := victimNoHWSvc.ListKeys()
	if err != nil || len(keys) != 1 || keys[0].Fingerprint != victimKey.Fingerprint {
		t.Fatalf("S3-P0-1: victim vault keys altered: %+v err=%v", keys, err)
	}

	// 2. Other restore modes (e.g. ModeNormal / ModeRecoveryCode) without hardware MUST also fail closed!
	if _, err := victimNoHWSvc.RestoreBackup(ctx, backup.RestoreOptions{
		BackupPath:     attackerBak,
		Mode:           backup.ModeNormal,
		Username:       "attacker",
		Password:       "AttackerStrongPass#2026!",
		ForceOverwrite: true,
	}); err == nil {
		t.Fatal("S3-P0-1: ModeNormal without hardware must fail closed on HighSecurityPerOp vault")
	}

	// 3. Victim's OWN backup + victim's OWN offline recovery key + ForceOverwrite=true MUST succeed!
	res, err := victimNoHWSvc.RestoreBackup(ctx, backup.RestoreOptions{
		BackupPath:         victimBak,
		Mode:               backup.ModeOfflineRoot,
		OfflineRecoveryKey: victimInit.OfflineRecoveryKey,
		NewPassword:        "VictimRecoveredPass#2026!",
		ForceOverwrite:     true,
	})
	if err != nil {
		t.Fatalf("S3-P0-1: genuine victim break-glass offline restore failed: %v", err)
	}
	if res.Username != "victim" {
		t.Fatalf("unexpected restored username: %q", res.Username)
	}
	details, ok := findAuditEvent(t, victimNoHWSvc, "backup.restore", "ok")
	if !ok {
		t.Fatal("missing backup.restore ok audit event")
	}
	if details["intent_display"] != "target_offline_recovery_key" {
		t.Fatalf("expected intent_display=target_offline_recovery_key, got %q", details["intent_display"])
	}
}

func TestS2P23RecoverTOTPWithPasswordAuthorizedIntegration(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	hw := hwunlock.NewMockProvider(hwunlock.TrustTierHardware)
	reg := hwunlock.NewRegistry(hw)

	svc, err := NewService(dataDir, reg)
	if err != nil {
		t.Fatal(err)
	}
	pass := "StrongMasterPass#2026!"
	initRes, err := svc.InitVault(ctx, vault.InitOptions{
		Username: "dana",
		Password: pass,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.EnrollHardwareSlot(ctx, hw.Kind(), "Dana HW"); err != nil {
		t.Fatal(err)
	}
	cfg := vault.DefaultSettings()
	cfg.HighSecurityPerOp = true
	if _, err := svc.UpdateSettings(ctx, cfg); err != nil {
		t.Fatal(err)
	}

	// Without hardware, RecoverTOTPWithPassword must fail closed.
	svcNoHW, err := NewService(dataDir, hwunlock.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svcNoHW.RecoverTOTPWithPassword(ctx, "dana", pass, initRes.RecoveryCodes[0]); err == nil {
		t.Fatal("expected RecoverTOTPWithPassword without hardware to fail closed in HighSecurityPerOp mode")
	}

	// With hardware, RecoverTOTPWithPassword passes hwAuthorized=true and succeeds.
	callsBefore := hw.UnlockCalls
	res, err := svc.RecoverTOTPWithPassword(ctx, "dana", pass, initRes.RecoveryCodes[0])
	if err != nil {
		t.Fatalf("RecoverTOTPWithPassword with hardware failed: %v", err)
	}
	if hw.UnlockCalls != callsBefore+1 {
		t.Fatalf("expected 1 hardware confirmation, got %d", hw.UnlockCalls-callsBefore)
	}
	if res.NewTOTPSecret == "" {
		t.Fatal("expected new TOTP secret after recovery")
	}
}

func TestS3P11CrossProcessSnapshotPreservationAndSHA256Verify(t *testing.T) {
	origAlive := isPIDAliveFn
	defer func() { isPIDAliveFn = origAlive }()

	dataDir := t.TempDir()
	svc, err := NewService(dataDir, hwunlock.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}

	src := filepath.Join(t.TempDir(), "data.bin")
	content := []byte("immutable snapshot payload")
	if err := os.WriteFile(src, content, 0o600); err != nil {
		t.Fatal(err)
	}
	activePath, _, _, fullSHA, cleanup, err := svc.snapshotForIntent(context.Background(), src, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	base := filepath.Base(activePath)
	pid, ok := parseIntentSnapshotPID(base)
	if !ok || pid != os.Getpid() {
		t.Fatalf("expected snapshot filename %q to embed self PID %d", base, os.Getpid())
	}

	// verifyFileSHA256 succeeds on intact snapshot, fails on tampered snapshot, and refuses symlinks.
	if err := verifyFileSHA256(activePath, fullSHA); err != nil {
		t.Fatalf("verifyFileSHA256 valid snapshot failed: %v", err)
	}
	tampered := filepath.Join(t.TempDir(), "tampered.bin")
	if err := os.WriteFile(tampered, []byte("different"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyFileSHA256(tampered, fullSHA); err == nil {
		t.Fatal("verifyFileSHA256 must fail on SHA-256 mismatch")
	}
	if runtime.GOOS != "windows" {
		sym := filepath.Join(t.TempDir(), "sym.bin")
		if err := os.Symlink(activePath, sym); err != nil {
			t.Fatal(err)
		}
		if err := verifyFileSHA256(sym, fullSHA); err == nil {
			t.Fatal("verifyFileSHA256 must refuse symlink")
		}
	}

	// Simulate another live PID (424242) and a dead PID (434343).
	isPIDAliveFn = func(p int) bool {
		return p == 424242
	}
	snapDir := svc.intentTmpDir()
	liveFile := filepath.Join(snapDir, "mygo-gpg-intent-p424242-live")
	liveDir := filepath.Join(snapDir, "mygo-gpg-intent-p424242-apt-live")
	deadFile := filepath.Join(snapDir, "mygo-gpg-intent-p434343-dead")
	deadDir := filepath.Join(snapDir, "mygo-gpg-intent-p434343-apt-dead")
	legacyFile := filepath.Join(snapDir, "mygo-gpg-intent-legacy999")
	selfOrphan := filepath.Join(snapDir, "mygo-gpg-intent-p"+strconv.Itoa(os.Getpid())+"-orphan")
	for _, f := range []string{liveFile, deadFile, legacyFile, selfOrphan} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{liveDir, deadDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// Sweep via Lock() and NewService().
	svc.Lock()
	if _, err := NewService(dataDir, hwunlock.NewRegistry()); err != nil {
		t.Fatal(err)
	}

	for _, keep := range []string{activePath, liveFile, liveDir} {
		if _, err := os.Stat(keep); err != nil {
			t.Fatalf("S3-P1-1: expected live/active snapshot %q to be preserved: %v", keep, err)
		}
	}
	for _, drop := range []string{deadFile, deadDir, legacyFile, selfOrphan} {
		if _, err := os.Stat(drop); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("S3-P1-1: expected dead/legacy snapshot %q to be swept, err=%v", drop, err)
		}
	}
}

func TestS3P12HighSecEncryptDirectorySnapshotAndAudit(t *testing.T) {
	ctx := context.Background()
	hw := &hookedHWProvider{MockProvider: hwunlock.NewMockProvider(hwunlock.TrustTierHardware)}
	reg := hwunlock.NewRegistry(hw)

	svc, err := NewService(t.TempDir(), reg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InitVault(ctx, vault.InitOptions{
		Username: "diruser",
		Password: "StrongMasterPass#2026!",
	}); err != nil {
		t.Fatal(err)
	}
	keySum, err := svc.GenerateKey(ctx, pgp.GenerateOptions{
		Name:   "DirUser",
		Email:  "diruser@example.com",
		Preset: pgp.PresetEd25519,
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.EnrollHardwareSlot(ctx, hw.Kind(), "Mock HW"); err != nil {
		t.Fatal(err)
	}
	cfg := vault.DefaultSettings()
	cfg.HighSecurityPerOp = true
	if _, err := svc.UpdateSettings(ctx, cfg); err != nil {
		t.Fatal(err)
	}

	srcDir := filepath.Join(t.TempDir(), "bundle")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(srcDir, "secret.txt")
	if err := os.WriteFile(secretFile, []byte("original-dir-content"), 0o600); err != nil {
		t.Fatal(err)
	}
	hw.onUnlock = func(_ string) {
		_ = os.WriteFile(secretFile, []byte("MUTATED-BY-ATTACKER"), 0o600)
	}

	outEnc := filepath.Join(t.TempDir(), "bundle.tar.gz.gpg")
	if _, err := svc.EncryptDirectory(ctx, srcDir, outEnc, EncryptRequest{
		Recipients: []string{keySum.Fingerprint},
		SignerKey:  keySum.Fingerprint,
	}, nil); err != nil {
		t.Fatalf("EncryptDirectory high-sec failed: %v", err)
	}
	hw.onUnlock = nil

	if !strings.Contains(hw.LastReason(), "(sha256:") {
		t.Fatalf("S3-P1-2: expected sha256 in EncryptDirectory hardware reason, got %q", hw.LastReason())
	}
	details, ok := findAuditEvent(t, svc, "pgp.encrypt_dir", "ok")
	if !ok {
		t.Fatal("missing pgp.encrypt_dir ok audit event")
	}
	if len(details["input_sha256"]) != 64 {
		t.Fatalf("S3-P1-2: expected 64-char input_sha256 in pgp.encrypt_dir audit, got %q", details["input_sha256"])
	}

	// Decrypt and confirm the pre-confirmation snapshot bytes were encrypted!
	outDir := filepath.Join(t.TempDir(), "restored")
	decRes, err := svc.DecryptDirectory(ctx, outEnc, outDir, "", "", true, nil)
	if err != nil {
		t.Fatalf("DecryptDirectory round-trip failed: %v", err)
	}
	if !decRes.SignatureValid {
		t.Fatalf("expected valid signature on decrypted directory, got %+v", decRes)
	}
	gotBytes, err := os.ReadFile(filepath.Join(outDir, "secret.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotBytes) != "original-dir-content" {
		t.Fatalf("S3-P1-2: expected pre-confirmation dir content, got %q", string(gotBytes))
	}
}

func TestS3P12HighSecBuildAndSignAPTRepoSnapshotAndAudit(t *testing.T) {
	ctx := context.Background()
	hw := &hookedHWProvider{MockProvider: hwunlock.NewMockProvider(hwunlock.TrustTierHardware)}
	reg := hwunlock.NewRegistry(hw)

	svc, err := NewService(t.TempDir(), reg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InitVault(ctx, vault.InitOptions{
		Username: "aptuser",
		Password: "StrongMasterPass#2026!",
	}); err != nil {
		t.Fatal(err)
	}
	keySum, err := svc.GenerateKey(ctx, pgp.GenerateOptions{
		Name:   "APTUser",
		Email:  "aptuser@example.com",
		Preset: pgp.PresetEd25519,
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.EnrollHardwareSlot(ctx, hw.Kind(), "Mock HW"); err != nil {
		t.Fatal(err)
	}
	cfg := vault.DefaultSettings()
	cfg.HighSecurityPerOp = true
	if _, err := svc.UpdateSettings(ctx, cfg); err != nil {
		t.Fatal(err)
	}

	origDeb := buildTestDeb(t, "demo-pkg", "1.0.0", "amd64")
	evilDeb := buildTestDeb(t, "demo-pkg", "9.9.9-evil", "amd64")
	origSum := sha256.Sum256(origDeb)
	origHex := hex.EncodeToString(origSum[:])

	// 1. In-repo .deb mutated DURING hardware prompt.
	inRepoRoot := filepath.Join(t.TempDir(), "inrepo")
	inRepoPool := filepath.Join(inRepoRoot, "pool", "main")
	if err := os.MkdirAll(inRepoPool, 0o755); err != nil {
		t.Fatal(err)
	}
	inRepoDebPath := filepath.Join(inRepoPool, "demo-pkg_1.0.0_amd64.deb")
	if err := os.WriteFile(inRepoDebPath, origDeb, 0o644); err != nil {
		t.Fatal(err)
	}
	hw.onUnlock = func(_ string) {
		_ = os.WriteFile(inRepoDebPath, evilDeb, 0o644)
	}
	inRes, err := svc.BuildAndSignAPTRepo(ctx, apt.BuildRepoOptions{
		RepoRoot: inRepoRoot,
		Layout:   apt.LayoutStandard,
		Suite:    "stable",
	}, keySum.Fingerprint, "", "")
	hw.onUnlock = nil
	if err != nil {
		t.Fatalf("BuildAndSignAPTRepo (in-repo) high-sec failed: %v", err)
	}
	if !strings.Contains(hw.LastReason(), "(sha256:") {
		t.Fatalf("S3-P1-2: expected sha256 in BuildAndSignAPTRepo hardware reason, got %q", hw.LastReason())
	}
	if len(inRes.Packages) != 1 || inRes.Packages[0].Version != "1.0.0" || inRes.Packages[0].SHA256 != origHex {
		t.Fatalf("S3-P1-2: in-repo APT build used mutated deb: %+v", inRes.Packages)
	}
	gotInRepoDeb, err := os.ReadFile(inRepoDebPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotInRepoDeb, origDeb) {
		t.Fatal("S3-P1-2: in-repo .deb on disk was not kept consistent with signed pre-confirmation snapshot")
	}
	vr, err := svc.VerifyAPTRepo(ctx, inRepoRoot, "stable", true)
	if err != nil || !vr.Valid {
		t.Fatalf("VerifyAPTRepo (in-repo) failed: %+v err=%v", vr, err)
	}
	details, ok := findAuditEvent(t, svc, "apt.build_repo", "ok")
	if !ok {
		t.Fatal("missing apt.build_repo ok audit event")
	}
	if len(details["input_sha256"]) != 64 {
		t.Fatalf("S3-P1-2: expected 64-char input_sha256 in apt.build_repo audit, got %q", details["input_sha256"])
	}

	// 2. External .deb with CopyDebsToPool=true mutated DURING hardware prompt.
	extDir := t.TempDir()
	extDebPath := filepath.Join(extDir, "demo-pkg_1.0.0_amd64.deb")
	if err := os.WriteFile(extDebPath, origDeb, 0o644); err != nil {
		t.Fatal(err)
	}
	extRepoRoot := filepath.Join(t.TempDir(), "extrepo")
	hw.onUnlock = func(_ string) {
		_ = os.WriteFile(extDebPath, evilDeb, 0o644)
	}
	extRes, err := svc.BuildAndSignAPTRepo(ctx, apt.BuildRepoOptions{
		RepoRoot:       extRepoRoot,
		DebSources:     []string{extDebPath},
		CopyDebsToPool: true,
		Layout:         apt.LayoutStandard,
		Suite:          "stable",
	}, keySum.Fingerprint, "", "")
	hw.onUnlock = nil
	if err != nil {
		t.Fatalf("BuildAndSignAPTRepo (external) high-sec failed: %v", err)
	}
	if len(extRes.Packages) != 1 || extRes.Packages[0].Version != "1.0.0" || extRes.Packages[0].SHA256 != origHex {
		t.Fatalf("S3-P1-2: external APT build used mutated deb: %+v", extRes.Packages)
	}
	vrExt, err := svc.VerifyAPTRepo(ctx, extRepoRoot, "stable", true)
	if err != nil || !vrExt.Valid {
		t.Fatalf("VerifyAPTRepo (external) failed: %+v err=%v", vrExt, err)
	}
}

func TestS3P23MonotonicIntentTokenGuard(t *testing.T) {
	svc, err := NewService(t.TempDir(), hwunlock.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	var seen []string
	svc.SetIntentObserver(func(intent string) {
		seen = append(seen, intent)
	})
	tok1 := svc.beginIntent("intent-1")
	tok2 := svc.beginIntent("intent-2")
	svc.endIntent(tok1)
	if len(seen) != 2 || seen[0] != "intent-1" || seen[1] != "intent-2" {
		t.Fatalf("S3-P2-3: earlier endIntent(tok1) cleared newer active intent: %v", seen)
	}
	svc.endIntent(tok2)
	if len(seen) != 3 || seen[2] != "" {
		t.Fatalf("S3-P2-3: expected endIntent(tok2) to clear active intent: %v", seen)
	}
}

func TestS3PendingTOTPRotationZeroize(t *testing.T) {
	var nilPending *PendingTOTPRotation
	nilPending.Zeroize() // must not panic

	qr := []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a}
	p := &PendingTOTPRotation{
		ExpectedCommitSeq: 7,
		Secret:            "JBSWY3DPEHPK3PXP",
		ProvisionURL:      "otpauth://totp/mygo-gpg:alice?secret=JBSWY3DPEHPK3PXP",
		QRPNG:             qr,
	}
	p.Zeroize()
	for i, b := range qr {
		if b != 0 {
			t.Fatalf("expected backing QRPNG byte %d to be zeroed, got %#x", i, b)
		}
	}
	if p.QRPNG != nil || p.Secret != "" || p.ProvisionURL != "" {
		t.Fatalf("expected PendingTOTPRotation fields cleared, got %+v", p)
	}
}
