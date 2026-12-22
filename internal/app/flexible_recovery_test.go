package app

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/web-casa/mygo-gpg/internal/backup"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

func assertAuditNoSecrets(t *testing.T, svc *Service, secrets ...string) {
	t.Helper()
	res, err := svc.ListAudit(200)
	if err != nil {
		t.Fatalf("ListAudit failed: %v", err)
	}
	for _, ev := range res.Events {
		for _, sec := range secrets {
			sec = strings.TrimSpace(sec)
			if sec == "" {
				continue
			}
			if strings.Contains(ev.Account, sec) || strings.Contains(ev.Action, sec) {
				t.Fatalf("audit event %s leaked secret in header: %+v", ev.Action, ev)
			}
			for k, v := range ev.Details {
				if strings.Contains(k, sec) || strings.Contains(v, sec) {
					t.Fatalf("audit event %s leaked secret in detail %q: %q", ev.Action, k, v)
				}
			}
		}
	}
}

func findAuditEvent(t *testing.T, svc *Service, action, status string) (map[string]string, bool) {
	t.Helper()
	res, err := svc.ListAudit(200)
	if err != nil {
		t.Fatalf("ListAudit failed: %v", err)
	}
	for i := len(res.Events) - 1; i >= 0; i-- {
		ev := res.Events[i]
		if ev.Action == action && ev.Status == status {
			return ev.Details, true
		}
	}
	return nil, false
}

func TestRecoverWithHardwareStandardAndHighSec(t *testing.T) {
	ctx := context.Background()

	t.Run("totp_only_high_sec_never_caches_root_key", func(t *testing.T) {
		mockHW := hwunlock.NewMockProvider(hwunlock.TrustTierHardware)
		reg := hwunlock.NewRegistry(mockHW)
		svc, err := NewService(t.TempDir(), reg)
		if err != nil {
			t.Fatal(err)
		}
		var intents []string
		svc.SetIntentObserverWithChannel("app_ui_only", func(intent string) {
			intents = append(intents, intent)
		})

		initRes, err := svc.InitVault(ctx, vault.InitOptions{
			Username: "alice",
			Password: "StrongMasterPass#2026!",
		})
		if err != nil {
			t.Fatal(err)
		}
		slot, err := svc.EnrollHardwareSlot(ctx, mockHW.Kind(), "Main Passkey")
		if err != nil {
			t.Fatal(err)
		}
		settings := vault.DefaultSettings()
		settings.HighSecurityPerOp = true
		if _, err := svc.UpdateSettings(ctx, settings); err != nil {
			t.Fatal(err)
		}
		if svc.HasRootKeyInMemory() {
			t.Fatal("rootKey must be wiped after enabling HighSecurityPerOp")
		}

		svc.Lock()
		st, err := svc.Status()
		if err != nil {
			t.Fatal(err)
		}
		if st.Index == nil || st.Index.Settings.DisableHardwareRecovery {
			t.Fatalf("expected DisableHardwareRecovery=false on locked status: %+v", st.Index)
		}

		intents = nil
		recRes, err := svc.RecoverWithHardware(ctx, vault.HardwareRecoveryOptions{
			SlotID:    slot.SlotID,
			ResetTOTP: true,
		})
		if err != nil {
			t.Fatalf("RecoverWithHardware TOTP-only in high-sec failed: %v", err)
		}
		if recRes.NewTOTPSecret == "" || len(recRes.NewRecoveryCodes) == 0 {
			t.Fatalf("expected fresh TOTP secret and recovery codes")
		}
		if svc.HasRootKeyInMemory() {
			t.Fatal("CRITICAL: HasRootKeyInMemory() must be false after high-sec TOTP-only RecoverWithHardware")
		}
		st, err = svc.Status()
		if err != nil || !st.Unlocked || !st.HighSecurityPerOp || st.RootKeyCachedInRAM {
			t.Fatalf("unexpected status after high-sec TOTP-only recovery: %+v err=%v", st, err)
		}
		if len(intents) < 2 || !strings.Contains(intents[0], "Recover vault via hardware Passkey") || intents[len(intents)-1] != "" {
			t.Fatalf("expected intent observer notify+clear, got %v", intents)
		}

		// Subsequent high-sec op still triggers hardware prompt.
		beforeCalls := mockHW.UnlockCalls
		if _, err := svc.GenerateKey(ctx, pgp.GenerateOptions{
			Name:   "Alice",
			Email:  "alice@example.com",
			Preset: pgp.PresetEd25519,
		}, true); err != nil {
			t.Fatalf("GenerateKey after high-sec TOTP recovery failed: %v", err)
		}
		if mockHW.UnlockCalls != beforeCalls+1 {
			t.Fatalf("expected 1 hardware prompt after TOTP-only recovery, got %d", mockHW.UnlockCalls-beforeCalls)
		}

		details, ok := findAuditEvent(t, svc, "vault.recover_hardware", "ok")
		if !ok {
			t.Fatal("missing vault.recover_hardware ok audit event")
		}
		if details["reset_password"] != "false" || details["reset_totp"] != "true" || details["invalidated_hw_slots"] != "0" {
			t.Fatalf("unexpected audit details: %+v", details)
		}
		if details["intent_display"] != "app_ui_only" && details["intent_display"] != "os_biometric_dialog" {
			t.Fatalf("expected honest intent_display, got %q", details["intent_display"])
		}
		assertAuditNoSecrets(t, svc,
			"StrongMasterPass#2026!",
			initRes.OfflineRecoveryKey,
			initRes.TOTPSecret,
			recRes.NewTOTPSecret,
			recRes.NewRecoveryCodes[0],
		)
	})

	t.Run("totp_only_standard_caches_root_key", func(t *testing.T) {
		mockHW := hwunlock.NewMockProvider(hwunlock.TrustTierHardware)
		reg := hwunlock.NewRegistry(mockHW)
		svc, err := NewService(t.TempDir(), reg)
		if err != nil {
			t.Fatal(err)
		}
		initRes, err := svc.InitVault(ctx, vault.InitOptions{
			Username: "bob",
			Password: "StrongMasterPass#2026!",
		})
		if err != nil {
			t.Fatal(err)
		}
		slot, err := svc.EnrollHardwareSlot(ctx, mockHW.Kind(), "Bob Passkey")
		if err != nil {
			t.Fatal(err)
		}
		svc.Lock()

		recRes, err := svc.RecoverWithHardware(ctx, vault.HardwareRecoveryOptions{
			SlotID:    slot.SlotID,
			ResetTOTP: true,
		})
		if err != nil {
			t.Fatalf("RecoverWithHardware TOTP-only standard failed: %v", err)
		}
		if !svc.HasRootKeyInMemory() {
			t.Fatal("expected rootKey cached in RAM after standard-mode RecoverWithHardware TOTP-only")
		}
		if recRes.Snapshot.State.KeyEpoch != initRes.Snapshot.State.KeyEpoch {
			t.Fatalf("expected KeyEpoch unchanged for TOTP-only recovery")
		}
		assertAuditNoSecrets(t, svc, "StrongMasterPass#2026!", initRes.OfflineRecoveryKey, recRes.NewTOTPSecret, recRes.NewRecoveryCodes[0])
	})

	t.Run("password_reset_in_high_sec_and_standard", func(t *testing.T) {
		for _, highSec := range []bool{false, true} {
			name := "standard"
			if highSec {
				name = "high_sec"
			}
			t.Run(name, func(t *testing.T) {
				mockHW := hwunlock.NewMockProvider(hwunlock.TrustTierHardware)
				reg := hwunlock.NewRegistry(mockHW)
				svc, err := NewService(t.TempDir(), reg)
				if err != nil {
					t.Fatal(err)
				}
				var intents []string
				svc.SetIntentObserverWithChannel("cli_stderr", func(intent string) {
					intents = append(intents, intent)
				})
				initRes, err := svc.InitVault(ctx, vault.InitOptions{
					Username: "carol",
					Password: "OldMasterPassword#2026!",
				})
				if err != nil {
					t.Fatal(err)
				}
				slot, err := svc.EnrollHardwareSlot(ctx, mockHW.Kind(), "Carol Passkey")
				if err != nil {
					t.Fatal(err)
				}
				if highSec {
					settings := vault.DefaultSettings()
					settings.HighSecurityPerOp = true
					if _, err := svc.UpdateSettings(ctx, settings); err != nil {
						t.Fatal(err)
					}
				}
				svc.Lock()

				recRes, err := svc.RecoverWithHardware(ctx, vault.HardwareRecoveryOptions{
					SlotID:            slot.SlotID,
					NewPassword:       "NewMasterPassword#2026!",
					ResetTOTP:         true,
					RotateRecoveryKey: true,
				})
				if err != nil {
					t.Fatalf("RecoverWithHardware password reset failed: %v", err)
				}
				if recRes.Snapshot.State.KeyEpoch != initRes.Snapshot.State.KeyEpoch+1 {
					t.Fatalf("expected KeyEpoch incremented, got %d", recRes.Snapshot.State.KeyEpoch)
				}
				if recRes.Snapshot.State.Settings.HighSecurityPerOp {
					t.Fatal("expected HighSecurityPerOp disabled after password reset")
				}
				if !svc.HasRootKeyInMemory() {
					t.Fatal("expected new rootKey cached in RAM after password reset disables HighSecurityPerOp")
				}
				if len(recRes.InvalidatedHWSlots) != 1 {
					t.Fatalf("expected 1 invalidated hw slot, got %v", recRes.InvalidatedHWSlots)
				}
				if len(intents) < 2 || !strings.Contains(intents[0], "Recover vault via hardware Passkey") || intents[len(intents)-1] != "" {
					t.Fatalf("expected intent notify+clear, got %v", intents)
				}

				details, ok := findAuditEvent(t, svc, "vault.recover_hardware", "ok")
				if !ok {
					t.Fatal("missing vault.recover_hardware ok audit event")
				}
				if details["reset_password"] != "true" || details["reset_totp"] != "true" ||
					details["rotate_recovery_key"] != "true" || details["invalidated_hw_slots"] != "1" {
					t.Fatalf("unexpected audit details: %+v", details)
				}
				if details["intent_display"] != "cli_stderr" && details["intent_display"] != "os_biometric_dialog" {
					t.Fatalf("expected honest intent_display, got %q", details["intent_display"])
				}
				assertAuditNoSecrets(t, svc,
					"OldMasterPassword#2026!",
					"NewMasterPassword#2026!",
					initRes.OfflineRecoveryKey,
					recRes.NewRecoveryKey,
					initRes.TOTPSecret,
					recRes.NewTOTPSecret,
					recRes.NewRecoveryCodes[0],
				)
			})
		}
	})
}

func TestRecoverWithHardwareBlockedWhenDisabled(t *testing.T) {
	ctx := context.Background()
	for _, highSec := range []bool{false, true} {
		name := "standard"
		if highSec {
			name = "high_sec"
		}
		t.Run(name, func(t *testing.T) {
			mockHW := hwunlock.NewMockProvider(hwunlock.TrustTierHardware)
			reg := hwunlock.NewRegistry(mockHW)
			svc, err := NewService(t.TempDir(), reg)
			if err != nil {
				t.Fatal(err)
			}
			var intents []string
			svc.SetIntentObserverWithChannel("app_ui_only", func(intent string) {
				intents = append(intents, intent)
			})
			if _, err := svc.InitVault(ctx, vault.InitOptions{
				Username: "dave",
				Password: "StrongMasterPass#2026!",
			}); err != nil {
				t.Fatal(err)
			}
			slot, err := svc.EnrollHardwareSlot(ctx, mockHW.Kind(), "Dave Passkey")
			if err != nil {
				t.Fatal(err)
			}
			settings := vault.DefaultSettings()
			settings.HighSecurityPerOp = highSec
			settings.DisableHardwareRecovery = true
			updated, err := svc.UpdateSettings(ctx, settings)
			if err != nil {
				t.Fatalf("UpdateSettings failed: %v", err)
			}
			if !updated.DisableHardwareRecovery {
				t.Fatal("expected DisableHardwareRecovery=true after UpdateSettings")
			}

			svc.Lock()
			st, err := svc.Status()
			if err != nil {
				t.Fatal(err)
			}
			if st.Index == nil || !st.Index.Settings.DisableHardwareRecovery {
				t.Fatalf("expected locked Status().Index.Settings.DisableHardwareRecovery=true, got %+v", st.Index)
			}

			intents = nil
			callsBefore := mockHW.UnlockCalls
			_, err = svc.RecoverWithHardware(ctx, vault.HardwareRecoveryOptions{
				SlotID:      slot.SlotID,
				NewPassword: "BrandNewMasterPass#2026!",
			})
			if !errors.Is(err, vault.ErrHardwareRecoveryDisabled) {
				t.Fatalf("expected ErrHardwareRecoveryDisabled, got %v", err)
			}
			if mockHW.UnlockCalls != callsBefore {
				t.Fatalf("disabled hardware recovery must not prompt hardware")
			}
			if len(intents) != 0 {
				t.Fatalf("disabled hardware recovery must not flash intent observer, got %v", intents)
			}
			details, ok := findAuditEvent(t, svc, "vault.recover_hardware", "error")
			if !ok {
				t.Fatal("missing vault.recover_hardware error audit event")
			}
			if details["intent_display"] != "none" {
				t.Fatalf("expected intent_display=none when blocked before prompt, got %q", details["intent_display"])
			}
			assertAuditNoSecrets(t, svc, "StrongMasterPass#2026!", "BrandNewMasterPass#2026!")
		})
	}
}

func TestRecoverTOTPWithPasswordStandardAndHighSec(t *testing.T) {
	ctx := context.Background()
	for _, highSec := range []bool{false, true} {
		name := "standard"
		if highSec {
			name = "high_sec"
		}
		t.Run(name, func(t *testing.T) {
			dataDir := t.TempDir()
			mockHW := hwunlock.NewMockProvider(hwunlock.TrustTierHardware)
			reg := hwunlock.NewRegistry(mockHW)
			svc, err := NewService(dataDir, reg)
			if err != nil {
				t.Fatal(err)
			}
			var intents []string
			svc.SetIntentObserverWithChannel("app_ui_only", func(intent string) {
				intents = append(intents, intent)
			})
			initRes, err := svc.InitVault(ctx, vault.InitOptions{
				Username: "eve",
				Password: "StrongMasterPass#2026!",
			})
			if err != nil {
				t.Fatal(err)
			}
			if highSec {
				if _, err := svc.EnrollHardwareSlot(ctx, mockHW.Kind(), "Eve Passkey"); err != nil {
					t.Fatal(err)
				}
				settings := vault.DefaultSettings()
				settings.HighSecurityPerOp = true
				if _, err := svc.UpdateSettings(ctx, settings); err != nil {
					t.Fatal(err)
				}
			}

			svc.Lock()
			if highSec {
				// Without available hardware provider, RecoverTOTPWithPassword MUST fail closed and keep TOTP/codes intact.
				noHWSvc, err := NewService(dataDir, hwunlock.NewRegistry())
				if err != nil {
					t.Fatal(err)
				}
				if _, err := noHWSvc.RecoverTOTPWithPassword(ctx, "eve", "StrongMasterPass#2026!", initRes.RecoveryCodes[0]); err == nil {
					t.Fatal("CRITICAL: expected RecoverTOTPWithPassword under HighSecurityPerOp without hardware to fail closed")
				}
				// Verify original TOTP & recovery code 0 were NOT rotated/consumed.
				origCode, _ := totp.GenerateCode(initRes.TOTPSecret, time.Now().UTC())
				if _, err := svc.UnlockPassword("eve", "StrongMasterPass#2026!", origCode); err != nil {
					t.Fatalf("expected original TOTP to remain valid after failed high-sec recovery: %v", err)
				}
				svc.Lock()
			}

			intents = nil
			callsBefore := mockHW.UnlockCalls
			recRes, err := svc.RecoverTOTPWithPassword(ctx, "eve", "StrongMasterPass#2026!", initRes.RecoveryCodes[0])
			if err != nil {
				t.Fatalf("RecoverTOTPWithPassword failed: %v", err)
			}
			if recRes.NewTOTPSecret == "" || len(recRes.NewRecoveryCodes) == 0 {
				t.Fatal("expected fresh TOTP secret and recovery codes")
			}
			if highSec {
				if mockHW.UnlockCalls != callsBefore+1 {
					t.Fatalf("expected 1 live hardware prompt under HighSecurityPerOp, got %d", mockHW.UnlockCalls-callsBefore)
				}
				if len(intents) < 2 || !strings.Contains(intents[0], "High-Security Per-Op") || intents[len(intents)-1] != "" {
					t.Fatalf("expected intent observer notify+clear under HighSecurityPerOp, got %v", intents)
				}
				if svc.HasRootKeyInMemory() {
					t.Fatal("CRITICAL: HasRootKeyInMemory() must be false after RecoverTOTPWithPassword in high-sec mode")
				}
			} else {
				if mockHW.UnlockCalls != callsBefore {
					t.Fatalf("expected 0 hardware prompts in standard mode, got %d", mockHW.UnlockCalls-callsBefore)
				}
				if !svc.HasRootKeyInMemory() {
					t.Fatal("expected rootKey cached in RAM after RecoverTOTPWithPassword in standard mode")
				}
			}
			st, err := svc.Status()
			if err != nil || !st.Unlocked || st.HighSecurityPerOp != highSec || st.RootKeyCachedInRAM == highSec {
				t.Fatalf("unexpected status after RecoverTOTPWithPassword: %+v err=%v", st, err)
			}

			// Verify new TOTP secret unlocks cleanly.
			svc.Lock()
			newCode, _ := totp.GenerateCode(recRes.NewTOTPSecret, time.Now().UTC())
			if _, err := svc.UnlockPassword("eve", "StrongMasterPass#2026!", newCode); err != nil {
				t.Fatalf("unlock with new TOTP failed: %v", err)
			}

			details, ok := findAuditEvent(t, svc, "vault.recover_totp", "ok")
			if !ok {
				t.Fatal("missing vault.recover_totp ok audit event")
			}
			if highSec {
				if details["intent_display"] != "app_ui_only" && details["intent_display"] != "os_biometric_dialog" {
					t.Fatalf("expected honest intent_display in high-sec vault.recover_totp audit, got %q", details["intent_display"])
				}
			} else if details["intent_display"] != "none" {
				t.Fatalf("expected intent_display=none in standard vault.recover_totp audit, got %q", details["intent_display"])
			}
			assertAuditNoSecrets(t, svc,
				"StrongMasterPass#2026!",
				initRes.OfflineRecoveryKey,
				initRes.TOTPSecret,
				initRes.RecoveryCodes[0],
				recRes.NewTOTPSecret,
				recRes.NewRecoveryCodes[0],
			)
		})
	}
}

func TestFlexibleBackupExportInspectAndHardwareRestore(t *testing.T) {
	ctx := context.Background()
	mockHW := hwunlock.NewMockProvider(hwunlock.TrustTierHardware)
	reg := hwunlock.NewRegistry(mockHW)

	svc, err := NewService(t.TempDir(), reg)
	if err != nil {
		t.Fatal(err)
	}
	var intents []string
	svc.SetIntentObserverWithChannel("app_ui_only", func(intent string) {
		intents = append(intents, intent)
	})

	initRes, err := svc.InitVault(ctx, vault.InitOptions{
		Username: "frank",
		Password: "StrongMasterPass#2026!",
	})
	if err != nil {
		t.Fatal(err)
	}
	keySum, err := svc.GenerateKey(ctx, pgp.GenerateOptions{
		Name:   "Frank",
		Email:  "frank@example.com",
		Preset: pgp.PresetEd25519,
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	slot, err := svc.EnrollHardwareSlot(ctx, mockHW.Kind(), "Frank Passkey")
	if err != nil {
		t.Fatal(err)
	}

	tmpOut := t.TempDir()

	// 1. Export via hardware Passkey.
	bakHW := filepath.Join(tmpOut, "hw.mygogpg")
	intents = nil
	callsBefore := mockHW.UnlockCalls
	expHW, err := svc.ExportBackup(ctx, backup.ExportOptions{
		AuthMode:       backup.ExportAuthHardware,
		HardwareSlotID: slot.SlotID,
		OutputPath:     bakHW,
	})
	if err != nil {
		t.Fatalf("ExportBackup hardware failed: %v", err)
	}
	if mockHW.UnlockCalls != callsBefore+1 {
		t.Fatalf("expected 1 hardware prompt for ExportAuthHardware, got %d", mockHW.UnlockCalls-callsBefore)
	}
	if expHW.EnvelopeVersion != 2 || expHW.HardwareSlotsIncluded != 1 || expHW.KeyCount != 1 {
		t.Fatalf("unexpected hardware export result: %+v", expHW)
	}
	if len(intents) < 2 || !strings.Contains(intents[0], "Export encrypted vault backup") || intents[len(intents)-1] != "" {
		t.Fatalf("expected intent notify+clear for hardware export, got %v", intents)
	}
	expDetails, ok := findAuditEvent(t, svc, "backup.export", "ok")
	if !ok {
		t.Fatal("missing backup.export ok audit event")
	}
	if expDetails["auth_mode"] != string(backup.ExportAuthHardware) ||
		expDetails["envelope_version"] != "2" ||
		expDetails["hw_slots_included"] != "1" ||
		expDetails["key_count"] != "1" ||
		expDetails["output"] != "hw.mygogpg" {
		t.Fatalf("unexpected backup.export audit details: %+v", expDetails)
	}
	if expDetails["intent_display"] != "app_ui_only" && expDetails["intent_display"] != "os_biometric_dialog" {
		t.Fatalf("expected honest intent_display for hardware export, got %q", expDetails["intent_display"])
	}

	// 2. Export via password + TOTP (without offline recovery key).
	bakPW := filepath.Join(tmpOut, "pw_totp.mygogpg")
	code, _ := totp.GenerateCode(initRes.TOTPSecret, time.Now().UTC())
	if _, err := svc.ExportBackup(ctx, backup.ExportOptions{
		AuthMode:   backup.ExportAuthPassword,
		Password:   "StrongMasterPass#2026!",
		TOTPCode:   code,
		OutputPath: bakPW,
	}); err != nil {
		t.Fatalf("ExportBackup password+TOTP failed: %v", err)
	}

	// 3. Export via password + recovery code (without offline recovery key).
	bakRC := filepath.Join(tmpOut, "pw_rc.mygogpg")
	if _, err := svc.ExportBackup(ctx, backup.ExportOptions{
		AuthMode:     backup.ExportAuthPassword,
		Password:     "StrongMasterPass#2026!",
		SecondFactor: initRes.RecoveryCodes[0],
		OutputPath:   bakRC,
	}); err != nil {
		t.Fatalf("ExportBackup password+recovery_code failed: %v", err)
	}

	// 4. Export via offline recovery key.
	bakOff := filepath.Join(tmpOut, "offline.mygogpg")
	if _, err := svc.ExportBackup(ctx, backup.ExportOptions{
		AuthMode:           backup.ExportAuthOfflineKey,
		OfflineRecoveryKey: initRes.OfflineRecoveryKey,
		OutputPath:         bakOff,
	}); err != nil {
		t.Fatalf("ExportBackup offline_key failed: %v", err)
	}

	// Audit log for source service must contain zero secrets.
	assertAuditNoSecrets(t, svc,
		"StrongMasterPass#2026!",
		initRes.OfflineRecoveryKey,
		initRes.TOTPSecret,
		initRes.RecoveryCodes[0],
	)

	// 5. InspectBackup while locked AND on a brand-new uninitialized service.
	svc.Lock()
	info, err := svc.InspectBackup(bakHW)
	if err != nil {
		t.Fatalf("InspectBackup while locked failed: %v", err)
	}
	if !info.SupportsHardware || !info.SupportsPassword || !info.SupportsOfflineKey || len(info.HardwareSlots) != 1 || info.Version != 2 {
		t.Fatalf("unexpected InspectBackup result: %+v", info)
	}

	// Brand-new profile/service sharing the same hardware provider.
	restoreSvc, err := NewService(t.TempDir(), reg)
	if err != nil {
		t.Fatal(err)
	}
	var restoreIntents []string
	restoreSvc.SetIntentObserverWithChannel("app_ui_only", func(intent string) {
		restoreIntents = append(restoreIntents, intent)
	})
	infoNew, err := restoreSvc.InspectBackup(bakHW)
	if err != nil || infoNew.Username != "frank" {
		t.Fatalf("InspectBackup on uninitialized service failed: %+v err=%v", infoNew, err)
	}

	// 6. RestoreBackup via ModeHardware into brand-new service.
	callsBeforeRestore := mockHW.UnlockCalls
	restRes, err := restoreSvc.RestoreBackup(ctx, backup.RestoreOptions{
		BackupPath:     bakHW,
		Mode:           backup.ModeHardware,
		HardwareSlotID: slot.SlotID,
		NewPassword:    "RestoredMasterPass#2026!",
		ResetTOTP:      true,
	})
	if err != nil {
		t.Fatalf("RestoreBackup ModeHardware failed: %v", err)
	}
	if mockHW.UnlockCalls != callsBeforeRestore+1 {
		t.Fatalf("expected 1 hardware prompt for ModeHardware restore, got %d", mockHW.UnlockCalls-callsBeforeRestore)
	}
	if restRes.KeyCount != 1 || restRes.NewTOTPSecret == "" {
		t.Fatalf("unexpected restore result: %+v", restRes)
	}
	if len(restoreIntents) < 2 || !strings.Contains(restoreIntents[0], "Restore encrypted vault backup") || restoreIntents[len(restoreIntents)-1] != "" {
		t.Fatalf("expected intent notify+clear for hardware restore, got %v", restoreIntents)
	}

	// Must remain locked post-restore.
	st, err := restoreSvc.Status()
	if err != nil || st.Unlocked {
		t.Fatalf("expected restored vault locked, got %+v err=%v", st, err)
	}

	restDetails, ok := findAuditEvent(t, restoreSvc, "backup.restore", "ok")
	if !ok {
		t.Fatal("missing backup.restore ok audit event")
	}
	if restDetails["mode"] != string(backup.ModeHardware) {
		t.Fatalf("expected mode=hardware in backup.restore audit, got %+v", restDetails)
	}
	if restDetails["intent_display"] != "app_ui_only" && restDetails["intent_display"] != "os_biometric_dialog" {
		t.Fatalf("expected honest intent_display in backup.restore audit, got %q", restDetails["intent_display"])
	}

	// Unlock restored vault and confirm key survived.
	restCode, _ := totp.GenerateCode(restRes.NewTOTPSecret, time.Now().UTC())
	if _, err := restoreSvc.UnlockPassword("frank", "RestoredMasterPass#2026!", restCode); err != nil {
		t.Fatalf("UnlockPassword after hardware restore failed: %v", err)
	}
	keys, _, err := restoreSvc.ListKeys()
	if err != nil || len(keys) != 1 || keys[0].Fingerprint != keySum.Fingerprint {
		t.Fatalf("restored keys mismatch: %+v err=%v", keys, err)
	}
	assertAuditNoSecrets(t, restoreSvc,
		"StrongMasterPass#2026!",
		"RestoredMasterPass#2026!",
		initRes.OfflineRecoveryKey,
		restRes.NewOfflineKey,
		initRes.TOTPSecret,
		restRes.NewTOTPSecret,
		restRes.NewRecoveryCodes[0],
	)
}
