package ui

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Cyenoch/mygoicons/lucide"
	"github.com/egoist/mygo"
	s "github.com/egoist/mygo/style"
	mui "github.com/egoist/mygo/ui"
	"github.com/web-casa/mygo-gpg/internal/backup"
	"github.com/web-casa/mygo-gpg/internal/i18n"
)

func (a *App) renderBackupView() {
	isUnlocked := func() bool {
		st := a.status.Get()
		return st != nil && st.Unlocked
	}
	isInit := func() bool {
		st := a.status.Get()
		return st != nil && st.Initialized
	}

	mui.ScrollView().Style(stPageScroll).Children(func() {
		mui.Column().Style(stPageBody).Children(func() {
			mui.Show(func() bool { return a.backupStatusMsg.Get() != "" }, func() {
				mui.Row().Style(stBannerSuccess).Children(func() {
					mui.Icon(lucide.CheckCircle()).Style(stIcon16)
					mui.Text(a.backupStatusMsg).Style(s.FontSize(12), s.Grow(1))
				})
			})

			// Card 1: Export .mygogpg Single-File Backup.
			uiCard(func() {
				mui.Text(a.tr("backup.export.title")).Style(stTitleMD)
				mui.Text(a.tr("backup.export.desc")).Style(stMuted)

				uiFormField(a.tr("backup.export.out_path"), func() {
					mui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
						mui.TextInput(a.backupExportPath).Label(a.tr("backup.export.out_path")).Style(s.Grow(1))
						mui.Button(a.tr("common.browse")).OnClick(func() {
							a.saveFileDialog(mygo.SaveDialogOptions{
								Title:       a.t("backup.export.out_path"),
								DefaultPath: "vault-backup.mygogpg",
								Filters:     []mygo.FileFilter{{Name: "mygo-gpg Backup", Extensions: []string{"mygogpg"}}},
							}, func(p string) { a.backupExportPath.Set(p) })
						})
					})
				})

				mui.Row().Style(s.Gap(12), s.Width(s.Fill)).Children(func() {
					uiFormField(a.tr("backup.export.password"), func() {
						mui.TextInput(a.backupExportPass).Password(true).Label(a.tr("backup.export.password")).Style(s.Width(s.Fill))
					})
					uiFormField(a.tr("backup.export.totp"), func() {
						mui.TextInput(a.backupExportTOTP).Label(a.tr("backup.export.totp")).Placeholder("123456").Style(s.Width(s.Fill))
					})
				})

				uiFormField(a.tr("backup.export.offline_key"), func() {
					mui.TextInput(a.backupExportOffline).Password(true).Label(a.tr("backup.export.offline_key")).Style(s.Width(s.Fill))
				})

				uiCheckboxRow(a.backupExportOverwrite, a.tr("backup.export.overwrite"))

				mui.PrimaryButton(a.tr("backup.export.btn")).
					Disabled(func() bool { return !isInit() || a.busy.Get() }).
					OnClick(func() {
						outPath := strings.TrimSpace(a.backupExportPath.Peek())
						if outPath == "" {
							a.toastError(errors.New("backup output path is required"))
							return
						}
						pw := a.backupExportPass.Peek()
						totp := strings.TrimSpace(a.backupExportTOTP.Peek())
						offKey := strings.TrimSpace(a.backupExportOffline.Peek())
						overwrite := a.backupExportOverwrite.Peek()
						a.runAsync("backup.export.btn", func(ctx context.Context, post func(func())) error {
							res, err := a.svc.ExportBackup(ctx, pw, totp, offKey, outPath, overwrite)
							if err != nil {
								return err
							}
							post(func() {
								a.backupExportPass.Set("")
								a.backupExportTOTP.Set("")
								a.backupExportOffline.Set("")
								a.backupStatusMsg.Set(fmt.Sprintf("Backup exported: %s (%d keys)", res.Path, res.KeyCount))
							})
							return nil
						}, nil)
					})
			})

			// Card 2: Restore .mygogpg Archive (3 Modes).
			uiCard(func() {
				mui.Text(a.tr("backup.restore.title")).Style(stTitleMD)
				uiFormField(a.tr("backup.restore.in_path"), func() {
					mui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
						mui.TextInput(a.backupRestorePath).Label(a.tr("backup.restore.in_path")).Style(s.Grow(1))
						mui.Button(a.tr("common.browse")).OnClick(func() {
							a.openFileDialog(mygo.OpenDialogOptions{
								Title:   a.t("backup.restore.in_path"),
								Filters: []mygo.FileFilter{{Name: "mygo-gpg Backup", Extensions: []string{"mygogpg"}}},
							}, func(paths []string) { a.backupRestorePath.Set(paths[0]) })
						})
					})
				})

				uiFormField(a.tr("backup.restore.mode"), func() {
					mui.SelectNamed(a.backupRestoreMode, []string{
						string(backup.ModeNormal),
						string(backup.ModeRecovery),
						string(backup.ModeOfflineRoot),
					}, func(v string) string {
						l := a.lang.Get()
						switch backup.RestoreMode(v) {
						case backup.ModeRecovery:
							return i18n.T(l, "backup.restore.mode.new")
						case backup.ModeOfflineRoot:
							return i18n.T(l, "backup.restore.mode.offline")
						default:
							return i18n.T(l, "backup.restore.mode.full")
						}
					}).Label(a.tr("backup.restore.mode")).Style(s.Width(s.Fill))
				})

				mui.Show(func() bool { return a.backupRestoreMode.Get() == string(backup.ModeOfflineRoot) }, func() {
					mui.Row().Style(s.Gap(12), s.Width(s.Fill)).Children(func() {
						uiFormField(a.tr("modal.offline.key"), func() {
							mui.TextInput(a.backupRestoreOffKey).Password(true).Label(a.tr("modal.offline.key")).Style(s.Width(s.Fill))
						})
						uiFormField(a.tr("backup.restore.new_pass"), func() {
							mui.TextInput(a.backupRestoreNewPwd).Password(true).Label(a.tr("backup.restore.new_pass")).Style(s.Width(s.Fill))
						})
					})
				}, func() {
					mui.Row().Style(s.Gap(12), s.Width(s.Fill)).Children(func() {
						uiFormField(a.tr("overview.unlock.username"), func() {
							mui.TextInput(a.backupRestoreUser).Label(a.tr("overview.unlock.username")).Style(s.Width(s.Fill))
						})
						uiFormField(a.tr("backup.export.password"), func() {
							mui.TextInput(a.backupRestorePass).Password(true).Label(a.tr("backup.export.password")).Style(s.Width(s.Fill))
						})
						uiFormField(a.tr("backup.export.totp"), func() {
							mui.TextInput(a.backupRestoreTOTP).Label(a.tr("backup.export.totp")).Style(s.Width(s.Fill))
						})
					})
				})

				uiCheckboxRow(a.restoreForceOverwrite, a.tr("backup.restore.force"))

				mui.Button(a.tr("backup.restore.btn")).
					Disabled(a.busy).
					OnClick(func() {
						inPath := strings.TrimSpace(a.backupRestorePath.Peek())
						if inPath == "" {
							a.toastError(errors.New("backup archive path is required"))
							return
						}
						mode := backup.RestoreMode(a.backupRestoreMode.Peek())
						opts := backup.RestoreOptions{
							BackupPath:             inPath,
							Mode:                   mode,
							Username:               strings.TrimSpace(a.backupRestoreUser.Peek()),
							Password:               a.backupRestorePass.Peek(),
							SecondFactor:           strings.TrimSpace(a.backupRestoreTOTP.Peek()),
							OfflineRecoveryKey:     strings.TrimSpace(a.backupRestoreOffKey.Peek()),
							NewPassword:            a.backupRestoreNewPwd.Peek(),
							ResetTOTP:              mode == backup.ModeOfflineRoot,
							UpdateBackupIfWritable: true,
							ForceOverwrite:         a.restoreForceOverwrite.Peek(),
						}
						a.runAsync("backup.restore.btn", func(ctx context.Context, post func(func())) error {
							res, err := a.svc.RestoreBackup(ctx, opts)
							if err != nil {
								return err
							}
							qrBmp := decodeTOTPQRBitmap(res.NewTOTPURL)
							post(func() {
								hasNewSecrets := len(res.NewRecoveryCodes) > 0 || res.NewOfflineKey != "" || res.NewTOTPSecret != "" || res.NewTOTPURL != ""
								// RestoreBackup locks the vault on backend; scrub all old UI drafts & clipboard!
								a.scrubSensitiveUIState(false)
								msg := fmt.Sprintf("Restored vault %s (%d keys, mode=%s)", res.Username, res.KeyCount, res.Mode)
								if len(res.Warnings) > 0 {
									msg += " | Warnings: " + strings.Join(res.Warnings, "; ")
								}
								a.backupStatusMsg.Set(msg)
								if hasNewSecrets {
									a.recoveryOutTOTPSecret.Set(res.NewTOTPSecret)
									a.recoveryOutTOTPURL.Set(res.NewTOTPURL)
									a.recoveryOutTOTPBitmap.Set(qrBmp)
									a.recoveryOutCodes.Set(res.NewRecoveryCodes)
									a.recoveryOutOffline.Set(res.NewOfflineKey)
									a.modalRecoveryOutOpen.Set(true)
								}
							})
							return nil
						}, nil)
					})
			})

			// Card 3: Legacy gpgtools Safe Migration.
			uiCard(func() {
				mui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					mui.Column().Style(s.Gap(4), s.Grow(1)).Children(func() {
						mui.Text(a.tr("backup.migrate.title")).Style(stTitleMD)
						mui.Text(a.tr("backup.migrate.desc")).Style(stMuted)
					})
					mui.Button(a.tr("backup.migrate.btn")).OnClick(func() {
						a.migrateResult.Set(nil)
						a.migrateQRBitmap.Set(nil)
						a.modalMigrateOpen.Set(true)
					})
				})
			})

			// Card 4: Credentials & Recovery Rotation.
			uiCard(func() {
				mui.Text(a.tr("backup.creds.title")).Style(stTitleMD)
				mui.Row().Style(s.Gap(10), s.Wrap(true)).Children(func() {
					mui.Button(a.tr("backup.creds.change_pass")).
						Disabled(func() bool { return !isInit() || a.busy.Get() }).
						OnClick(func() { a.modalChangePassOpen.Set(true) })

					mui.Button(a.tr("backup.creds.rotate_totp")).
						Disabled(func() bool { return !isUnlocked() || a.busy.Get() }).
						OnClick(func() { a.beginTOTPRotationFlow() })

					mui.Button(a.tr("backup.creds.rotate_rec")).
						Disabled(func() bool { return !isUnlocked() || a.busy.Get() }).
						OnClick(func() {
							a.runAsync("backup.creds.rotate_rec", func(ctx context.Context, post func(func())) error {
								codes, offKey, err := a.svc.RotateRecoveryCodes(ctx, false)
								if err != nil {
									return err
								}
								post(func() {
									a.recoveryOutTOTPSecret.Set("")
									a.recoveryOutTOTPURL.Set("")
									a.recoveryOutTOTPBitmap.Set(nil)
									a.recoveryOutCodes.Set(codes)
									a.recoveryOutOffline.Set(offKey)
									a.modalRecoveryOutOpen.Set(true)
								})
								return nil
							}, nil)
						})
				})
			})
		})
	})
}

func (a *App) beginTOTPRotationFlow() {
	a.runAsync("backup.creds.rotate_totp", func(ctx context.Context, post func(func())) error {
		pending, err := a.svc.BeginRotateTOTP(ctx)
		if err != nil {
			return err
		}
		var bmp *mui.Bitmap
		if len(pending.QRPNG) > 0 {
			bmp, _ = mui.DecodeBitmap(pending.QRPNG)
		}
		post(func() {
			a.pendingTOTP.Set(pending)
			a.pendingTOTPBitmap.Set(bmp)
			a.modalRotateTOTPOpen.Set(true)
		})
		return nil
	}, nil)
}
