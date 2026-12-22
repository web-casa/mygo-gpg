package ui

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	mui "github.com/egoist/mygo/ui"
	"github.com/pquerna/otp/totp"
	"github.com/web-casa/mygo-gpg/internal/app"
	"github.com/web-casa/mygo-gpg/internal/backup"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/i18n"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

func initTestVaultWithHardware(t *testing.T, lang string) (*App, *app.Service, *vault.InitResult, *hwunlock.Registry) {
	t.Helper()
	reg := hwunlock.NewRegistry()
	reg.Register(hwunlock.NewMockProvider(hwunlock.TrustTierHardware))
	a, svc, _ := newTestApp(t, reg, lang)
	initRes, err := svc.InitVault(context.Background(), vault.InitOptions{
		Username: "alice",
		Password: "Original-Strong-Password-2026!",
	})
	if err != nil {
		t.Fatalf("InitVault: %v", err)
	}
	if _, err := svc.GenerateKey(context.Background(), pgp.GenerateOptions{
		Name:   "Alice Signer",
		Email:  "alice@example.com",
		Preset: pgp.PresetEd25519,
	}, true); err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := svc.EnrollHardwareSlot(context.Background(), hwunlock.SlotKindMockHardware, "Test Passkey"); err != nil {
		t.Fatalf("EnrollHardwareSlot: %v", err)
	}
	a.RefreshAll()
	return a, svc, initRes, reg
}

func TestRecoverModalHardwareTOTPOnlyAndResetPassword(t *testing.T) {
	a, svc, initRes, _ := initTestVaultWithHardware(t, "en-US")
	tt := mui.NewTester(a.Render, 920, 620)
	svc.Lock()
	a.RefreshAll()
	tt.Frame()

	// 1. Open via lock-screen button -> should smart-default to "hardware" mode.
	if err := tt.Click(i18n.T(i18n.LangEN, "overview.unlock.offline_btn")); err != nil {
		t.Fatalf("click lock-screen recover button: %v", err)
	}
	tt.Frame()
	if !a.modalOfflineRecOpen.Peek() || a.recoverMode.Peek() != "hardware" {
		t.Fatalf("expected recover modal open in hardware mode, open=%t mode=%q", a.modalOfflineRecOpen.Peek(), a.recoverMode.Peek())
	}

	// Select TOTP-only recovery -> zero password required -> opens RecoveryOutputModal with new TOTP + 8 codes.
	if err := tt.Click(i18n.T(i18n.LangEN, "modal.recover.hw_action.totp_only")); err != nil {
		t.Fatalf("select totp_only: %v", err)
	}
	tt.Frame()
	if err := tt.Click(i18n.T(i18n.LangEN, "modal.recover.submit_hw")); err != nil {
		t.Fatalf("submit hardware totp_only: %v", err)
	}
	tt.Frame()

	newTOTPSecret := a.recoveryOutTOTPSecret.Peek()
	newCodes := a.recoveryOutCodes.Peek()
	if !a.modalRecoveryOutOpen.Peek() || newTOTPSecret == "" || newTOTPSecret == initRes.TOTPSecret || len(newCodes) != 8 {
		t.Fatalf("expected fresh TOTP secret + 8 recovery codes; open=%t sec=%q orig=%q codes=%d",
			a.modalRecoveryOutOpen.Peek(), newTOTPSecret, initRes.TOTPSecret, len(newCodes))
	}
	if a.recoveryOutTOTPBitmap.Peek() == nil {
		t.Fatal("expected TOTP QR bitmap populated")
	}
	if err := tt.Click("Done"); err != nil {
		t.Fatalf("click Done: %v", err)
	}
	tt.Frame()

	// Verify original password still works with the NEW TOTP secret!
	svc.Lock()
	a.RefreshAll()
	newCode, err := totp.GenerateCode(newTOTPSecret, time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	if _, err := svc.UnlockPassword("alice", "Original-Strong-Password-2026!", newCode); err != nil {
		t.Fatalf("expected original password + new TOTP to unlock after totp_only reset: %v", err)
	}

	// 2. Passkey Hardware Master Password reset -> new password works, old rejected, fresh offline recovery key issued.
	svc.Lock()
	a.RefreshAll()
	tt.Frame()

	a.openRecoverModal()
	tt.Frame()
	a.recoverHWAction.Set("reset_password")
	a.recoverNewPwd1.Set("Brand-New-HW-Password-2026!")
	a.recoverNewPwd2.Set("Brand-New-HW-Password-2026!")
	a.recoverHWResetTOTP.Set(true)
	tt.Frame()
	if err := tt.Click(i18n.T(i18n.LangEN, "modal.recover.submit_hw")); err != nil {
		t.Fatalf("submit hardware reset_password: %v", err)
	}
	tt.Frame()

	freshOffKey := a.recoveryOutOffline.Peek()
	freshTOTP := a.recoveryOutTOTPSecret.Peek()
	if !a.modalRecoveryOutOpen.Peek() || freshOffKey == "" || freshTOTP == "" || len(a.recoveryOutCodes.Peek()) != 8 {
		t.Fatalf("expected fresh offline key + TOTP + 8 codes after hw password reset; open=%t off=%q totp=%q codes=%d",
			a.modalRecoveryOutOpen.Peek(), freshOffKey, freshTOTP, len(a.recoveryOutCodes.Peek()))
	}
	if err := tt.Click("Done"); err != nil {
		t.Fatalf("click Done: %v", err)
	}
	tt.Frame()

	svc.Lock()
	a.RefreshAll()
	freshCode, err := totp.GenerateCode(freshTOTP, time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	if _, err := svc.UnlockPassword("alice", "Original-Strong-Password-2026!", freshCode); err == nil {
		t.Fatal("expected old password to be rejected after hardware password reset")
	}
	if _, err := svc.UnlockPassword("alice", "Brand-New-HW-Password-2026!", freshCode); err != nil {
		t.Fatalf("expected new password to unlock after hardware password reset: %v", err)
	}
	assertNoReactivityBugs(t, tt)
}

func TestRecoverModalHardwareDisabledAndPasswordRecoveryCode(t *testing.T) {
	a, svc, initRes, _ := initTestVaultWithHardware(t, "en-US")
	tt := mui.NewTester(a.Render, 920, 620)
	tt.Frame()

	// 1. Toggle settings.allow_hw_recovery = false and persist!
	a.route.Set("audit")
	a.auditTab.Set(1)
	tt.Frame()
	if !a.setAllowHWRecovery.Peek() {
		t.Fatal("expected setAllowHWRecovery to default to true")
	}
	a.setAllowHWRecovery.Set(false)
	a.saveVaultSettings()
	tt.Frame()
	st, err := svc.Status()
	if err != nil || st.Index == nil || !st.Index.Settings.DisableHardwareRecovery {
		t.Fatalf("expected DisableHardwareRecovery=true persisted, err=%v st=%+v", err, st)
	}

	// Lock and verify modal shows hw_disabled warning and blocks recovery.
	svc.Lock()
	a.RefreshAll()
	tt.Frame()
	a.openRecoverModal()
	tt.Frame()
	// Since hardware recovery is disabled, openRecoverModal defaults to offline.
	if a.recoverMode.Peek() != "offline" {
		t.Fatalf("expected openRecoverModal to fall back to offline when hw recovery disabled, got %q", a.recoverMode.Peek())
	}
	if err := tt.Click(i18n.T(i18n.LangEN, "modal.recover.mode.hardware")); err != nil {
		t.Fatalf("click hardware chip: %v", err)
	}
	tt.Frame()
	if !tt.HasText(i18n.T(i18n.LangEN, "modal.recover.hw_disabled")) {
		t.Fatalf("expected hw_disabled warning banner, texts=%v", tt.Texts())
	}
	// Direct submit attempt must be blocked and display error banner.
	a.submitRecoverModal()
	tt.Frame()
	if a.recoverFormErr.Peek() != i18n.T(i18n.LangEN, "modal.recover.hw_disabled") {
		t.Fatalf("expected submit blocked with hw_disabled error, got %q", a.recoverFormErr.Peek())
	}

	// 2. Switch to Password + Recovery Code mode and reset TOTP!
	if err := tt.Click(i18n.T(i18n.LangEN, "modal.recover.mode.password_totp")); err != nil {
		t.Fatalf("click password_totp chip: %v", err)
	}
	tt.Frame()
	if a.recoverUsername.Peek() != "alice" {
		t.Fatalf("expected username pre-filled with 'alice', got %q", a.recoverUsername.Peek())
	}
	a.recoverCurPass.Set("Original-Strong-Password-2026!")
	a.recoverCode.Set(initRes.RecoveryCodes[0])
	tt.Frame()
	if err := tt.Click(i18n.T(i18n.LangEN, "modal.recover.submit_totp")); err != nil {
		t.Fatalf("submit password_totp: %v", err)
	}
	tt.Frame()

	newTOTPSecret := a.recoveryOutTOTPSecret.Peek()
	if !a.modalRecoveryOutOpen.Peek() || newTOTPSecret == "" || newTOTPSecret == initRes.TOTPSecret || len(a.recoveryOutCodes.Peek()) != 8 {
		t.Fatalf("expected RecoveryOutputModal with new TOTP + 8 codes; open=%t sec=%q codes=%d",
			a.modalRecoveryOutOpen.Peek(), newTOTPSecret, len(a.recoveryOutCodes.Peek()))
	}

	// Verify drafts were scrubbed.
	if a.recoverCurPass.Peek() != "" || a.recoverCode.Peek() != "" {
		t.Fatal("expected recovery drafts scrubbed after success")
	}

	// Escape scrubbing check.
	a.modalOfflineRecOpen.Set(true)
	a.recoverOffKey.Set("SECRET-DRAFT-OFFLINE")
	a.recoverNewPwd1.Set("TempDraft-Password-2026!")
	a.recoverNewPwd2.Set("TempDraft-Password-2026!")
	tt.Frame()
	tt.Key(0, mui.KeyEscape)
	tt.Frame()
	if a.recoverOffKey.Peek() != "" || a.recoverNewPwd1.Peek() != "" || a.recoverNewPwd2.Peek() != "" {
		t.Fatal("Escape must scrub all recovery modal draft fields")
	}
	assertNoReactivityBugs(t, tt)
}

func TestBackupHardwareExportInspectRestoreAndPasswordNoOfflineKey(t *testing.T) {
	a, svc, initRes, _ := initTestVaultWithHardware(t, "en-US")
	tt := mui.NewTester(a.Render, 1080, 760)
	dir := t.TempDir()

	// 1. Export via Password + TOTP WITHOUT Offline Recovery Key!
	pwBackupPath := filepath.Join(dir, "pw-only.mygogpg")
	code, err := totp.GenerateCode(initRes.TOTPSecret, time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	a.route.Set("backup")
	a.backupExportAuthMode.Set(string(backup.ExportAuthPassword))
	a.backupExportPath.Set(pwBackupPath)
	a.backupExportPass.Set("Original-Strong-Password-2026!")
	a.backupExportTOTP.Set(code)
	a.backupExportOffline.Set("")
	tt.Frame()
	if err := tt.Click(i18n.T(i18n.LangEN, "backup.export.btn")); err != nil {
		t.Fatalf("click export (password-only): %v", err)
	}
	tt.Frame()
	if !strings.Contains(a.backupStatusMsg.Peek(), "Backup exported:") || !strings.Contains(a.backupStatusMsg.Peek(), "v2") {
		t.Fatalf("expected password-only export success with v2 info, got %q", a.backupStatusMsg.Peek())
	}

	// 2. Export via Hardware Passkey (zero password/TOTP/offline key needed!).
	hwBackupPath := filepath.Join(dir, "hw-passkey.mygogpg")
	a.backupExportAuthMode.Set(string(backup.ExportAuthHardware))
	a.backupExportPath.Set(hwBackupPath)
	a.backupExportPass.Set("")
	a.backupExportTOTP.Set("")
	a.backupExportOffline.Set("")
	a.backupExportOverwrite.Set(true)
	tt.Frame()
	if err := tt.Click(i18n.T(i18n.LangEN, "backup.export.btn")); err != nil {
		t.Fatalf("click export (hardware): %v", err)
	}
	tt.Frame()
	if !strings.Contains(a.backupStatusMsg.Peek(), "Backup exported:") || !strings.Contains(a.backupStatusMsg.Peek(), "1 hardware slot") {
		t.Fatalf("expected hardware export success with 1 hardware slot, got %q", a.backupStatusMsg.Peek())
	}

	// 3. Switch to a brand new profile, Inspect backup, and Restore via Hardware Passkey!
	freshProf, err := svc.CreateProfile("Fresh Restore", "shield", "#2563eb", false)
	if err != nil {
		t.Fatalf("CreateProfile: %v", err)
	}
	if err := a.SwitchProfile(freshProf.ID); err != nil {
		t.Fatalf("SwitchProfile: %v", err)
	}
	a.route.Set("backup")
	a.backupRestorePath.Set(hwBackupPath)
	tt.Frame()
	if err := tt.Click(i18n.T(i18n.LangEN, "backup.restore.inspect_btn")); err != nil {
		t.Fatalf("click inspect: %v", err)
	}
	tt.Frame()
	info := a.backupInspectResult.Peek()
	if info == nil || info.Version != 2 || !info.SupportsHardware || len(info.HardwareSlots) != 1 {
		t.Fatalf("unexpected InspectResult: %+v", info)
	}
	if !tt.HasText("Envelope v2") || !tt.HasText("HW slots: 1") {
		t.Fatalf("expected inspect metadata pills rendered, texts=%v", tt.Texts())
	}

	if err := tt.Click(i18n.T(i18n.LangEN, "backup.restore.mode.hardware")); err != nil {
		t.Fatalf("select hardware restore mode: %v", err)
	}
	a.backupRestoreNewPwd.Set("Restored-HW-Password-2026!")
	a.backupRestoreNewPwd2.Set("Restored-HW-Password-2026!")
	a.backupRestoreResetTOTP.Set(true)
	a.backupRestoreRotOffKey.Set(true)
	tt.Frame()
	var restoreClickErr error
	for range 8 {
		if restoreClickErr = tt.Click(i18n.T(i18n.LangEN, "backup.restore.btn")); restoreClickErr == nil {
			break
		}
		tt.Scroll(mui.Point{X: 600, Y: 400}, 0, 140)
		tt.Frame()
	}
	if restoreClickErr != nil {
		t.Fatalf("click Restore Backup (hardware): %v", restoreClickErr)
	}
	tt.Frame()

	if !a.modalRecoveryOutOpen.Peek() || a.recoveryOutOffline.Peek() == "" || a.recoveryOutTOTPSecret.Peek() == "" {
		t.Fatalf("expected new offline recovery key & TOTP in RecoveryOutputModal after ModeHardware restore; open=%t off=%q totp=%q",
			a.modalRecoveryOutOpen.Peek(), a.recoveryOutOffline.Peek(), a.recoveryOutTOTPSecret.Peek())
	}
	if err := tt.Click("Done"); err != nil {
		t.Fatalf("click Done: %v", err)
	}
	tt.Frame()
	assertNoReactivityBugs(t, tt)
}

func TestRecoverModalResponsiveNoClipping(t *testing.T) {
	a, svc, _, _ := initTestVaultWithHardware(t, "en-US")
	svc.Lock()
	a.RefreshAll()

	for _, vp := range []struct{ w, h float32 }{{780, 560}, {920, 620}} {
		for _, mode := range []string{"hardware", "password_totp", "offline"} {
			tt := mui.NewTester(a.Render, vp.w, vp.h)
			a.openRecoverModal()
			a.recoverMode.Set(mode)
			a.recoverHWAction.Set("reset_password")
			a.recoverFormErr.Set("Sample validation error message")
			tt.Frame()

			titleRect, ok := tt.Find(i18n.T(i18n.LangEN, "modal.recover.title"))
			if !ok {
				t.Fatalf("vp=%.0fx%.0f mode=%s: modal title not found", vp.w, vp.h, mode)
			}
			cancelRect, ok := tt.Find(i18n.T(i18n.LangEN, "common.cancel"))
			if !ok {
				t.Fatalf("vp=%.0fx%.0f mode=%s: Cancel button not found", vp.w, vp.h, mode)
			}
			if titleRect.Y < 0 || titleRect.Y+titleRect.H > vp.h {
				t.Fatalf("vp=%.0fx%.0f mode=%s: header clipped: %+v", vp.w, vp.h, mode, titleRect)
			}
			if cancelRect.Y < 0 || cancelRect.Y+cancelRect.H > vp.h {
				t.Fatalf("vp=%.0fx%.0f mode=%s: footer clipped: %+v", vp.w, vp.h, mode, cancelRect)
			}
			assertNoReactivityBugs(t, tt)
		}
	}
}

func TestRecoverModalEmptyPasswordDoesNotTriggerTOTPOnlyAndHighSecHint(t *testing.T) {
	a, svc, initRes, _ := initTestVaultWithHardware(t, "en-US")
	tt := mui.NewTester(a.Render, 920, 620)
	tt.Frame()

	// Enable HighSecurityPerOp so we can also verify the password_totp hint.
	a.setHighSecPerOp.Set(true)
	a.saveVaultSettings()
	tt.Frame()

	svc.Lock()
	a.RefreshAll()
	a.openRecoverModal()
	tt.Frame()

	// 1. Hardware + reset_password with empty password (and short < 12 char password) must fail validation
	// and MUST NOT fall through to TOTP-only recovery!
	a.recoverMode.Set("hardware")
	a.recoverHWAction.Set("reset_password")
	for _, bad := range []string{"", "short123"} {
		a.recoverNewPwd1.Set(bad)
		a.recoverNewPwd2.Set(bad)
		tt.Frame()
		if err := tt.Click(i18n.T(i18n.LangEN, "modal.recover.submit_hw")); err != nil {
			t.Fatalf("submit hw reset_password (%q): %v", bad, err)
		}
		tt.Frame()
		wantErr := i18n.T(i18n.LangEN, "modal.recover.new_pass_required")
		if a.recoverFormErr.Peek() != wantErr {
			t.Fatalf("bad=%q: expected error %q, got %q", bad, wantErr, a.recoverFormErr.Peek())
		}
		if a.modalRecoveryOutOpen.Peek() || a.recoveryOutTOTPSecret.Peek() != "" {
			t.Fatalf("bad=%q: empty/short password MUST NOT trigger TOTP-only recovery", bad)
		}
	}

	// Verify original password + original TOTP still unlocks untouched.
	code, err := totp.GenerateCode(initRes.TOTPSecret, time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	if _, err := svc.UnlockPassword("alice", "Original-Strong-Password-2026!", code); err != nil {
		t.Fatalf("original credentials should still unlock: %v", err)
	}

	// 2. password_totp mode shows subtle High-Security Per-Op hint when enabled.
	if err := tt.Click(i18n.T(i18n.LangEN, "modal.recover.mode.password_totp")); err != nil {
		t.Fatalf("click password_totp chip: %v", err)
	}
	tt.Frame()
	if !tt.HasText(i18n.T(i18n.LangEN, "modal.recover.password_totp_highsec_hint")) {
		t.Fatalf("expected high-security per-op hint in password_totp mode, texts=%v", tt.Texts())
	}
	assertNoReactivityBugs(t, tt)
}

func TestBackupWarningsAuthIsolationAndPathBoundInspect(t *testing.T) {
	a, svc, initRes, _ := initTestVaultWithHardware(t, "en-US")
	tt := mui.NewTester(a.Render, 1080, 820)
	dir := t.TempDir()

	// 1. Enter invalid offline key draft in offline_key mode, then switch to password mode chip.
	// Switching must clear the inactive offline draft AND password export must succeed without sending it!
	outPath := filepath.Join(dir, "isolated-pw.mygogpg")
	a.route.Set("backup")
	a.backupExportPath.Set(outPath)
	a.backupExportAuthMode.Set(string(backup.ExportAuthOfflineKey))
	a.backupExportOffline.Set("INVALID-OFFLINE-KEY-DRAFT-9999")
	tt.Frame()

	if err := tt.Click(i18n.T(i18n.LangEN, "backup.export.auth.password")); err != nil {
		t.Fatalf("switch to password export chip: %v", err)
	}
	tt.Frame()
	if a.backupExportOffline.Peek() != "" {
		t.Fatalf("expected offline draft cleared when switching export auth mode chip, got %q", a.backupExportOffline.Peek())
	}

	// Even if a stale draft somehow existed directly on the signal, password mode must ignore it!
	a.backupExportOffline.Set("STALE-INVALID-OFFLINE-KEY")
	code, err := totp.GenerateCode(initRes.TOTPSecret, time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	a.backupExportPass.Set("Original-Strong-Password-2026!")
	a.backupExportTOTP.Set(code)
	tt.Frame()
	if err := tt.Click(i18n.T(i18n.LangEN, "backup.export.btn")); err != nil {
		t.Fatalf("click export (password): %v", err)
	}
	tt.Frame()
	if !strings.Contains(a.backupStatusMsg.Peek(), "Backup exported:") {
		t.Fatalf("expected password export to ignore stale offline draft and succeed, got %q", a.backupStatusMsg.Peek())
	}
	// Real warning for device-bound hardware slot MUST be visibly rendered in amber warning callout!
	if len(a.backupExportWarnings.Peek()) == 0 {
		t.Fatal("expected backup export warnings populated for vault with hardware slot")
	}
	if !tt.HasText(i18n.T(i18n.LangEN, "backup.export.warnings_title")) {
		t.Fatalf("expected export warnings callout title visible, texts=%v", tt.Texts())
	}
	if !tt.HasText(a.backupExportWarnings.Peek()[0]) {
		t.Fatalf("expected export warning text %q visible", a.backupExportWarnings.Peek()[0])
	}

	// 2. Inspect backup A, verify metadata pills visible, then verify hardware restore mode hides
	// misleading "Rotate Offline Key" checkbox and shows hw_rotates_note instead.
	freshProf, err := svc.CreateProfile("PathBound Restore", "shield", "#2563eb", false)
	if err != nil {
		t.Fatalf("CreateProfile: %v", err)
	}
	if err := a.SwitchProfile(freshProf.ID); err != nil {
		t.Fatalf("SwitchProfile: %v", err)
	}
	a.route.Set("backup")
	a.backupRestorePath.Set(outPath)
	tt.Frame()
	if err := tt.Click(i18n.T(i18n.LangEN, "backup.restore.inspect_btn")); err != nil {
		t.Fatalf("click inspect: %v", err)
	}
	tt.Frame()
	if a.activeInspectResultPeek() == nil || !tt.HasText("Envelope v2") {
		t.Fatalf("expected inspect pills rendered for inspected path, inspectPath=%q", a.backupInspectPath.Peek())
	}
	if err := tt.Click(i18n.T(i18n.LangEN, "backup.restore.mode.hardware")); err != nil {
		t.Fatalf("click hardware restore mode: %v", err)
	}
	tt.Frame()
	if tt.HasText(i18n.T(i18n.LangEN, "backup.restore.rotate_offline")) {
		t.Fatal("hardware restore mode MUST NOT render misleading Rotate Offline Key checkbox")
	}
	if !tt.HasText(i18n.T(i18n.LangEN, "backup.restore.hw_rotates_note")) {
		t.Fatal("hardware restore mode must render hw_rotates_note")
	}

	// 3. Manually typing a different restore path MUST invalidate activeInspectResult() immediately!
	otherPath := filepath.Join(dir, "different-uninspected.mygogpg")
	a.backupRestorePath.Set(otherPath)
	tt.Frame()
	if a.activeInspectResultPeek() != nil {
		t.Fatal("expected activeInspectResultPeek() nil when restore path differs from inspected path")
	}
	if tt.HasText("Envelope v2") {
		t.Fatal("stale metadata pills from backup A MUST disappear when path changes to backup B")
	}

	// 4. Restore backup A (re-point path back to outPath) and verify restore warnings are visibly rendered!
	a.backupRestorePath.Set(outPath)
	a.backupRestoreNewPwd.Set("Restored-Strong-Pass-2026!")
	a.backupRestoreNewPwd2.Set("Restored-Strong-Pass-2026!")
	a.backupRestoreResetTOTP.Set(true)
	tt.Frame()
	var restoreClickErr error
	for range 8 {
		if restoreClickErr = tt.Click(i18n.T(i18n.LangEN, "backup.restore.btn")); restoreClickErr == nil {
			break
		}
		tt.Scroll(mui.Point{X: 600, Y: 400}, 0, 140)
		tt.Frame()
	}
	if restoreClickErr != nil {
		t.Fatalf("click Restore Backup: %v", restoreClickErr)
	}
	tt.Frame()
	if !a.modalRecoveryOutOpen.Peek() {
		t.Fatal("expected recovery output modal open after hardware restore")
	}
	if err := tt.Click("Done"); err != nil {
		t.Fatalf("click Done: %v", err)
	}
	tt.Frame()
	if len(a.backupRestoreWarnings.Peek()) == 0 {
		t.Fatal("expected restore warnings populated for backup containing hardware slot")
	}
	tt.Scroll(mui.Point{X: 600, Y: 400}, 0, -500)
	tt.Frame()
	if !tt.HasText(i18n.T(i18n.LangEN, "backup.restore.warnings_title")) {
		t.Fatalf("expected restore warnings callout title visible, texts=%v", tt.Texts())
	}
	if !tt.HasText(a.backupRestoreWarnings.Peek()[0]) {
		t.Fatalf("expected restore warning text %q visible", a.backupRestoreWarnings.Peek()[0])
	}
	assertNoReactivityBugs(t, tt)
}
