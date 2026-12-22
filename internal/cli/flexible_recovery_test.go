package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/web-casa/mygo-gpg/internal/app"
	"github.com/web-casa/mygo-gpg/internal/backup"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/prompt"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

type hwCLIRunner struct {
	t       *testing.T
	dataDir string
	reg     *hwunlock.Registry
}

func (r *hwCLIRunner) run(stdin string, args ...string) (stdout, stderr string, err error) {
	r.t.Helper()
	if stdin != "" {
		prompt.SetReader(strings.NewReader(stdin))
	} else {
		// Fail fast if a command unexpectedly prompts when zero prompts are expected.
		prompt.SetReader(strings.NewReader(""))
	}
	defer prompt.SetReader(nil)
	var out, errOut bytes.Buffer
	fullArgs := append([]string{"--data-dir", r.dataDir}, args...)
	err = Execute(fullArgs, &out, &errOut, r.reg)
	return out.String(), errOut.String(), err
}

func (r *hwCLIRunner) mustRunJSON(stdin string, args ...string) map[string]any {
	r.t.Helper()
	full := append(append([]string(nil), args...), "--json")
	stdout, stderr, err := r.run(stdin, full...)
	if err != nil {
		r.t.Fatalf("command %v failed: %v\nstdout=%s\nstderr=%s", args, err, stdout, stderr)
	}
	var env jsonEnvelope
	if jErr := json.Unmarshal([]byte(stdout), &env); jErr != nil {
		r.t.Fatalf("command %v invalid JSON: %v\nstdout=%q", args, jErr, stdout)
	}
	if env.SchemaVersion != 1 || !env.OK {
		r.t.Fatalf("command %v unexpected JSON envelope: %+v", args, env)
	}
	m, _ := env.Data.(map[string]any)
	return m
}

func (r *hwCLIRunner) mustFailJSON(stdin string, args ...string) jsonEnvelope {
	r.t.Helper()
	full := append(append([]string(nil), args...), "--json")
	stdout, _, err := r.run(stdin, full...)
	var silent *SilentExitError
	if !errors.As(err, &silent) || silent.ExitCode != 1 {
		r.t.Fatalf("command %v expected SilentExitError(1), got %v (stdout=%q)", args, err, stdout)
	}
	var env jsonEnvelope
	if jErr := json.Unmarshal([]byte(stdout), &env); jErr != nil {
		r.t.Fatalf("command %v failure did not emit valid JSON: %v\nstdout=%q", args, jErr, stdout)
	}
	if env.SchemaVersion != 1 || env.OK || env.Error == "" {
		r.t.Fatalf("command %v expected schema_version=1 ok=false with error, got %+v", args, env)
	}
	return env
}

func assertNoSecretLeaks(t *testing.T, v any) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"RootKey", "Snapshot", "PasswordSlot", "RecoverySlot", "root_key", "password_slot", "recovery_slot"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("JSON output leaked forbidden field %q: %s", forbidden, string(raw))
		}
	}
}

func TestCLIFlexibleRecoveryHardwareAndPasswordModes(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	workDir := t.TempDir()
	hw := hwunlock.NewMockProvider(hwunlock.TrustTierHardware)
	reg := hwunlock.NewRegistry(hw)
	r := &hwCLIRunner{t: t, dataDir: dataDir, reg: reg}

	const masterPw = "FlexMasterPass#2026!"
	const newMasterPw = "FlexRotatedPass#2026!"

	svc, err := app.NewService(dataDir, reg)
	if err != nil {
		t.Fatal(err)
	}
	initRes, err := svc.InitVault(ctx, vault.InitOptions{Username: "alice", Password: masterPw})
	if err != nil {
		t.Fatal(err)
	}
	slot, err := svc.EnrollHardwareSlot(ctx, hw.Kind(), "Alice TouchID")
	if err != nil {
		t.Fatal(err)
	}
	svc.Lock()

	// Check initial status exposes allow_hardware_recovery=true.
	statusData := r.mustRunJSON("", "vault", "status")
	if allow, ok := statusData["allow_hardware_recovery"].(bool); !ok || !allow {
		t.Fatalf("expected vault status allow_hardware_recovery=true, got %+v", statusData)
	}
	if out, _, err := r.run("", "vault", "status"); err != nil || !strings.Contains(out, "allow_hardware_recovery=true") {
		t.Fatalf("expected human vault status to show allow_hardware_recovery=true, got %q err=%v", out, err)
	}

	// Check vault settings read works locked.
	setData := r.mustRunJSON("", "vault", "settings")
	if allow, ok := setData["allow_hardware_recovery"].(bool); !ok || !allow {
		t.Fatalf("expected vault settings allow_hardware_recovery=true, got %+v", setData)
	}

	// 1. Fail-closed validation checks.
	r.mustFailJSON("", "vault", "recover", "--mode", "bogus")
	r.mustFailJSON("", "vault", "recover", "--mode", "offline", "--totp-only")
	r.mustFailJSON("", "vault", "recover", "--mode", "password", "--slot", slot.SlotID)
	r.mustFailJSON("", "vault", "recover", "--mode", "hardware", "--username", "alice")

	// 2. vault recover --mode hardware --totp-only (zero prompts, keeps password/offline key/hw slot intact!).
	callsBefore := hw.UnlockCalls
	totpOnlyData := r.mustRunJSON("", "vault", "recover", "--mode", "hardware", "--slot", slot.SlotID, "--totp-only")
	assertNoSecretLeaks(t, totpOnlyData)
	if hw.UnlockCalls != callsBefore+1 {
		t.Fatalf("expected 1 hardware unlock call for --totp-only, got %d", hw.UnlockCalls-callsBefore)
	}
	newTOTPSecret1, _ := totpOnlyData["new_totp_secret"].(string)
	newTOTPURL1, _ := totpOnlyData["new_totp_url"].(string)
	newCodesAny1, _ := totpOnlyData["new_recovery_codes"].([]any)
	if newTOTPSecret1 == "" || !strings.HasPrefix(newTOTPURL1, "otpauth://") || len(newCodesAny1) == 0 {
		t.Fatalf("expected fresh TOTP secret, URL, and recovery codes, got %+v", totpOnlyData)
	}
	if _, hasNewRec := totpOnlyData["new_offline_recovery_key"]; hasNewRec {
		t.Fatalf("expected --totp-only not to rotate offline recovery key: %+v", totpOnlyData)
	}
	if inv, _ := totpOnlyData["invalidated_hw_slots"].([]any); len(inv) != 0 {
		t.Fatalf("expected --totp-only to preserve hardware slots, got invalidated=%+v", inv)
	}
	// Verify original master password + new TOTP still unlock.
	verifySvc, err := app.NewService(dataDir, reg)
	if err != nil {
		t.Fatal(err)
	}
	code1, err := totp.GenerateCode(newTOTPSecret1, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifySvc.UnlockPassword("alice", masterPw, code1); err != nil {
		t.Fatalf("expected original password + new TOTP to unlock after --totp-only: %v", err)
	}
	verifySvc.Lock()

	// 3. vault recover --mode password (Master Password + One-Time Recovery Code -> TOTP reset).
	firstCode := newCodesAny1[0].(string)
	// Wrong username rejected.
	r.mustFailJSON(masterPw+"\n"+firstCode+"\n", "vault", "recover", "--mode", "password", "--username", "mallory")
	// Default username from vault index succeeds.
	pwRecData := r.mustRunJSON(masterPw+"\n"+firstCode+"\n", "vault", "recover", "--mode", "password")
	assertNoSecretLeaks(t, pwRecData)
	newTOTPSecret2, _ := pwRecData["new_totp_secret"].(string)
	newCodesAny2, _ := pwRecData["new_recovery_codes"].([]any)
	if newTOTPSecret2 == "" || newTOTPSecret2 == newTOTPSecret1 || len(newCodesAny2) == 0 {
		t.Fatalf("expected fresh TOTP secret & codes from --mode password, got %+v", pwRecData)
	}
	// Replaying old recovery code must fail.
	r.mustFailJSON(masterPw+"\n"+firstCode+"\n", "vault", "recover", "--mode", "password", "--username", "alice")
	// Explicit --username with human output works.
	secondCode := newCodesAny2[0].(string)
	humanOut, _, err := r.run(masterPw+"\n"+secondCode+"\n", "vault", "recover", "--mode", "password", "--username", "alice")
	if err != nil || !strings.Contains(humanOut, "Vault TOTP reset") || !strings.Contains(humanOut, "New TOTP Secret:") || !strings.Contains(humanOut, "New TOTP URL:") {
		t.Fatalf("unexpected human output for --mode password: err=%v out=%q", err, humanOut)
	}
	// Extract latest TOTP secret from human output for settings update.
	var latestTOTP string
	for line := range strings.SplitSeq(humanOut, "\n") {
		if after, ok := strings.CutPrefix(strings.TrimSpace(line), "New TOTP Secret: "); ok {
			latestTOTP = strings.TrimSpace(after)
			break
		}
	}
	if latestTOTP == "" {
		t.Fatalf("could not parse latest TOTP secret from output: %q", humanOut)
	}

	// 4. vault settings --allow-hardware-recovery=false blocks hardware recovery.
	pwFile := filepath.Join(workDir, "vault.pw")
	if err := os.WriteFile(pwFile, []byte(masterPw+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MYGO_GPG_VAULT_PASSWORD_FILE", pwFile)
	curCode, err := totp.GenerateCode(latestTOTP, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	updSet := r.mustRunJSON(curCode+"\n", "vault", "settings", "--allow-hardware-recovery=false")
	if allow, ok := updSet["allow_hardware_recovery"].(bool); !ok || allow {
		t.Fatalf("expected allow_hardware_recovery=false after update, got %+v", updSet)
	}
	if dis, ok := updSet["disable_hardware_recovery"].(bool); !ok || !dis {
		t.Fatalf("expected disable_hardware_recovery=true after update, got %+v", updSet)
	}
	// Hardware recovery must now be blocked.
	blockEnv := r.mustFailJSON("", "vault", "recover", "--mode", "hardware", "--totp-only")
	if !strings.Contains(blockEnv.Error, vault.ErrHardwareRecoveryDisabled.Error()) {
		t.Fatalf("expected ErrHardwareRecoveryDisabled, got %+v", blockEnv)
	}
	// Re-enable allow_hardware_recovery=true.
	if matches, err := filepath.Glob(filepath.Join(dataDir, "vaults", "*", "totp_replay.json")); err == nil {
		for _, m := range matches {
			_ = os.Remove(m)
		}
	}
	reCode, err := totp.GenerateCode(latestTOTP, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	setHuman, _, err := r.run(reCode+"\n", "vault", "settings", "--allow-hardware-recovery=true")
	if err != nil || !strings.Contains(setHuman, "Allow Hardware Recovery: true") {
		t.Fatalf("expected human settings output with Allow Hardware Recovery: true, err=%v out=%q", err, setHuman)
	}

	// 5. vault recover --mode hardware fails closed on --rotate-recovery-key=false and short passwords.
	noRotEnv := r.mustFailJSON(newMasterPw+"\n"+newMasterPw+"\n", "vault", "recover", "--mode", "hardware", "--rotate-recovery-key=false")
	if !strings.Contains(noRotEnv.Error, "always issues a new offline recovery key") {
		t.Fatalf("expected clear --rotate-recovery-key=false error, got %+v", noRotEnv)
	}
	callsBefore = hw.UnlockCalls
	shortEnv := r.mustFailJSON("short\nshort\n", "vault", "recover", "--mode", "hardware")
	if !strings.Contains(shortEnv.Error, "at least 12 characters") || hw.UnlockCalls != callsBefore {
		t.Fatalf("expected short password rejection before hardware prompt, got %+v calls=%d", shortEnv, hw.UnlockCalls-callsBefore)
	}

	// 6. vault recover --mode hardware (full password reset + TOTP reset + offline key rotation).
	recData := r.mustRunJSON(newMasterPw+"\n"+newMasterPw+"\n", "vault", "recover", "--mode", "hardware", "--reset-totp", "--rotate-recovery-key")
	assertNoSecretLeaks(t, recData)
	if recKey, _ := recData["new_offline_recovery_key"].(string); recKey == "" || recKey == initRes.OfflineRecoveryKey {
		t.Fatalf("expected rotated offline recovery key, got %+v", recData)
	}
	if totpSec, _ := recData["new_totp_secret"].(string); totpSec == "" {
		t.Fatalf("expected new_totp_secret on hardware reset, got %+v", recData)
	}
	if inv, _ := recData["invalidated_hw_slots"].([]any); len(inv) != 1 {
		t.Fatalf("expected 1 invalidated hardware slot after password reset, got %+v", inv)
	}
}

func TestCLIBackupExportInspectAndHardwareRestore(t *testing.T) {
	ctx := context.Background()
	srcDir := t.TempDir()
	dstDir := t.TempDir()
	workDir := t.TempDir()
	hw := hwunlock.NewMockProvider(hwunlock.TrustTierHardware)
	reg := hwunlock.NewRegistry(hw)
	srcRunner := &hwCLIRunner{t: t, dataDir: srcDir, reg: reg}

	const masterPw = "BackupMasterPass#2026!"
	const restoredPw = "RestoredMasterPass#2026!"

	svc, err := app.NewService(srcDir, reg)
	if err != nil {
		t.Fatal(err)
	}
	initRes, err := svc.InitVault(ctx, vault.InitOptions{Username: "bob", Password: masterPw})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.GenerateKey(ctx, pgp.GenerateOptions{
		Name:   "Bob Release",
		Email:  "bob@example.com",
		Preset: pgp.PresetEd25519,
	}, true); err != nil {
		t.Fatal(err)
	}
	slot, err := svc.EnrollHardwareSlot(ctx, hw.Kind(), "Bob Passkey")
	if err != nil {
		t.Fatal(err)
	}
	svc.Lock()

	freshTOTP := func() string {
		if matches, err := filepath.Glob(filepath.Join(srcDir, "vaults", "*", "totp_replay.json")); err == nil {
			for _, m := range matches {
				_ = os.Remove(m)
			}
		}
		c, err := totp.GenerateCode(initRes.TOTPSecret, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	bakHW := filepath.Join(workDir, "hw.mygogpg")
	bakAuto := filepath.Join(workDir, "auto.mygogpg")
	bakPW := filepath.Join(workDir, "pw.mygogpg")
	bakOff := filepath.Join(workDir, "off.mygogpg")

	// Fail-closed flag checks.
	srcRunner.mustFailJSON("", "backup", "export", "--auth", "invalid", bakHW)
	srcRunner.mustFailJSON("", "backup", "export", "--auth", "password", "--slot", slot.SlotID, bakPW)
	srcRunner.mustFailJSON("", "backup", "export", "--auth", "offline", "--slot", slot.SlotID, bakOff)

	// 1. backup export --auth hardware (zero prompts!).
	callsBefore := hw.UnlockCalls
	expHW := srcRunner.mustRunJSON("", "backup", "export", "--auth", "hardware", "--slot", slot.SlotID, bakHW)
	if hw.UnlockCalls != callsBefore+1 {
		t.Fatalf("expected 1 hardware unlock call for --auth hardware, got %d", hw.UnlockCalls-callsBefore)
	}
	if int(expHW["envelope_version"].(float64)) != 2 || int(expHW["hw_slots_included"].(float64)) != 1 {
		t.Fatalf("expected envelope_version=2 hw_slots_included=1, got %+v", expHW)
	}

	// 2. backup export --auth auto (auto-selects hardware when available, zero prompts!).
	callsBefore = hw.UnlockCalls
	expAuto := srcRunner.mustRunJSON("", "backup", "export", bakAuto)
	if hw.UnlockCalls != callsBefore+1 {
		t.Fatalf("expected --auth auto to pick hardware slot when available, got %d calls", hw.UnlockCalls-callsBefore)
	}
	if int(expAuto["envelope_version"].(float64)) != 2 || int(expAuto["hw_slots_included"].(float64)) != 1 {
		t.Fatalf("unexpected --auth auto result: %+v", expAuto)
	}

	// 3. backup export --auth password (NO offline recovery key prompt!) prints warnings clearly in human output.
	pwHuman, _, err := srcRunner.run(masterPw+"\n"+freshTOTP()+"\n", "backup", "export", "--auth", "password", bakPW)
	if err != nil || !strings.Contains(pwHuman, "v2") || !strings.Contains(pwHuman, "hw_slots_included=1") || !strings.Contains(pwHuman, "Warning:") {
		t.Fatalf("expected backup export --auth password human output with v2, hw_slots_included=1, and Warning:, err=%v out=%q", err, pwHuman)
	}

	// 4. backup export --auth offline (NO password or TOTP prompt!).
	expOff := srcRunner.mustRunJSON(initRes.OfflineRecoveryKey+"\n", "backup", "export", "--auth", "offline", bakOff)
	if int(expOff["envelope_version"].(float64)) != 2 || int(expOff["hw_slots_included"].(float64)) != 1 {
		t.Fatalf("unexpected --auth offline result: %+v", expOff)
	}

	// 5. backup inspect <file.mygogpg> (works locked on fresh data dir!).
	dstRunner := &hwCLIRunner{t: t, dataDir: dstDir, reg: reg}
	inspData := dstRunner.mustRunJSON("", "backup", "inspect", bakHW)
	if inspData["format"] != "mygogpg-backup" || int(inspData["version"].(float64)) != 2 || inspData["username"] != "bob" {
		t.Fatalf("unexpected backup inspect JSON: %+v", inspData)
	}
	if inspData["supports_password"] != true || inspData["supports_offline_key"] != true || inspData["supports_hardware"] != true {
		t.Fatalf("expected all three restore methods supported, got %+v", inspData)
	}
	hwSlots, _ := inspData["hardware_slots"].([]any)
	if len(hwSlots) != 1 {
		t.Fatalf("expected 1 hardware slot in inspect output, got %+v", inspData)
	}
	inspHuman, _, err := dstRunner.run("", "backup", "inspect", bakHW)
	if err != nil || !strings.Contains(inspHuman, "mygogpg-backup (v2)") || !strings.Contains(inspHuman, "hardware") || !strings.Contains(inspHuman, "Bob Passkey") {
		t.Fatalf("unexpected backup inspect human output: err=%v out=%q", err, inspHuman)
	}

	// 6. backup restore fail-closed validation checks.
	dstRunner.mustFailJSON("", "backup", "restore", "--mode", "bogus", bakHW)
	dstRunner.mustFailJSON("", "backup", "restore", "--mode", string(backup.ModeNormal), "--slot", slot.SlotID, bakHW)
	noRotRestore := dstRunner.mustFailJSON(restoredPw+"\n"+restoredPw+"\n", "backup", "restore", "--mode", "hardware", "--rotate-recovery-key=false", bakHW)
	if !strings.Contains(noRotRestore.Error, "always issues a new offline recovery key") {
		t.Fatalf("expected clear --rotate-recovery-key=false error on backup restore, got %+v", noRotRestore)
	}

	// 7. backup restore --mode hardware into a fresh vault (zero old password/TOTP/offline key prompts!).
	callsBefore = hw.UnlockCalls
	restData := dstRunner.mustRunJSON(restoredPw+"\n"+restoredPw+"\n", "backup", "restore", "--mode", "hardware", "--slot", slot.SlotID, "--reset-totp", bakHW)
	assertNoSecretLeaks(t, restData)
	if hw.UnlockCalls != callsBefore+1 {
		t.Fatalf("expected 1 hardware unlock call on backup restore --mode hardware, got %d", hw.UnlockCalls-callsBefore)
	}
	if restData["username"] != "bob" || int(restData["key_count"].(float64)) != 1 {
		t.Fatalf("unexpected restore result: %+v", restData)
	}
	newOff, _ := restData["new_offline_recovery_key"].(string)
	newTOTPSec, _ := restData["new_totp_secret"].(string)
	newTOTPURL, _ := restData["new_totp_url"].(string)
	newCodes, _ := restData["new_recovery_codes"].([]any)
	if newOff == "" || newTOTPSec == "" || !strings.HasPrefix(newTOTPURL, "otpauth://") || len(newCodes) == 0 {
		t.Fatalf("expected new offline key, TOTP secret/URL, and recovery codes on hardware restore, got %+v", restData)
	}

	// Verify restored vault unlocks with new password + new TOTP.
	restoredSvc, err := app.NewService(dstDir, reg)
	if err != nil {
		t.Fatal(err)
	}
	restCode, err := totp.GenerateCode(newTOTPSec, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restoredSvc.UnlockPassword("bob", restoredPw, restCode); err != nil {
		t.Fatalf("expected restored vault to unlock with new password + new TOTP: %v", err)
	}
	restoredSvc.Lock()
}
