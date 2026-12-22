package ui

import (
	"context"
	"errors"
	"strings"

	"github.com/Cyenoch/mygoicons/lucide"
	"github.com/egoist/mygo"
	s "github.com/egoist/mygo/style"
	mui "github.com/egoist/mygo/ui"
	"github.com/web-casa/mygo-gpg/internal/backup"
	"github.com/web-casa/mygo-gpg/internal/crypto"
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
			mui.Dynamic(func() {
				expWarns := a.backupExportWarnings.Get()
				if len(expWarns) == 0 {
					return
				}
				mui.Column().Style(stBannerWarning, s.Direction(s.Vertical), s.Align(s.Start), s.Gap(4), s.Width(s.Fill)).Children(func() {
					mui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
						mui.Icon(lucide.AlertTriangle()).Style(stIcon16)
						mui.Text(a.tr("backup.export.warnings_title")).Style(s.FontSize(12), s.FontWeight(s.Semibold))
					})
					for _, w := range expWarns {
						mui.Text("• " + w).Style(s.FontSize(12))
					}
				})
			})
			mui.Dynamic(func() {
				resWarns := a.backupRestoreWarnings.Get()
				if len(resWarns) == 0 {
					return
				}
				mui.Column().Style(stBannerWarning, s.Direction(s.Vertical), s.Align(s.Start), s.Gap(4), s.Width(s.Fill)).Children(func() {
					mui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
						mui.Icon(lucide.AlertTriangle()).Style(stIcon16)
						mui.Text(a.tr("backup.restore.warnings_title")).Style(s.FontSize(12), s.FontWeight(s.Semibold))
					})
					for _, w := range resWarns {
						mui.Text("• " + w).Style(s.FontSize(12))
					}
				})
			})

			// Card 1: Export .mygogpg Single-File Backup (Any-1-of-3 Verification).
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

				mui.Dynamic(func() {
					authMode := a.backupExportAuthMode.Get()
					if authMode != string(backup.ExportAuthHardware) && authMode != string(backup.ExportAuthOfflineKey) {
						authMode = string(backup.ExportAuthPassword)
					}
					hwSlots := hardwareRecoverySlots(a.status.Get())
					curSlotID := a.backupExportHWSlotID.Get()
					if len(hwSlots) > 0 {
						found := false
						for _, sl := range hwSlots {
							if sl.SlotID == curSlotID {
								found = true
								break
							}
						}
						if !found {
							curSlotID = hwSlots[0].SlotID
						}
					}

					uiFormField(a.tr("backup.export.auth_mode"), func() {
						mui.Row().Style(s.Gap(6), s.Wrap(true), s.Width(s.Fill)).Children(func() {
							ghChipButton(a.tr("backup.export.auth.password"), authMode == string(backup.ExportAuthPassword), func() {
								a.backupExportHWSlotID.Set("")
								a.backupExportOffline.Set("")
								a.backupExportAuthMode.Set(string(backup.ExportAuthPassword))
							})
							ghChipButton(a.tr("backup.export.auth.hardware"), authMode == string(backup.ExportAuthHardware), func() {
								a.backupExportPass.Set("")
								a.backupExportTOTP.Set("")
								a.backupExportOffline.Set("")
								a.backupExportAuthMode.Set(string(backup.ExportAuthHardware))
								if len(hwSlots) > 0 && a.backupExportHWSlotID.Peek() == "" {
									a.backupExportHWSlotID.Set(hwSlots[0].SlotID)
								}
							})
							ghChipButton(a.tr("backup.export.auth.offline"), authMode == string(backup.ExportAuthOfflineKey), func() {
								a.backupExportPass.Set("")
								a.backupExportTOTP.Set("")
								a.backupExportHWSlotID.Set("")
								a.backupExportAuthMode.Set(string(backup.ExportAuthOfflineKey))
							})
						})
					})

					switch backup.ExportAuthMode(authMode) {
					case backup.ExportAuthHardware:
						if len(hwSlots) == 0 {
							mui.Row().Style(stBannerWarning, s.Width(s.Fill)).Children(func() {
								mui.Icon(lucide.Fingerprint()).Style(stIcon16)
								mui.Text(a.tr("backup.export.hw_no_slots")).Style(s.FontSize(12), s.Grow(1))
							})
						} else {
							if len(hwSlots) > 1 {
								uiFormField(a.tr("backup.export.hw_slot_label"), func() {
									mui.Row().Style(s.Gap(6), s.Wrap(true), s.Width(s.Fill)).Children(func() {
										for _, item := range hwSlots {
											sl := item
											ghChipButton(sl.Label, curSlotID == sl.SlotID, func() {
												a.backupExportHWSlotID.Set(sl.SlotID)
											})
										}
									})
								})
							}
							mui.Row().Style(stBannerAccent, s.Width(s.Fill)).Children(func() {
								mui.Icon(lucide.Fingerprint()).Style(stIcon16)
								mui.Text(a.tr("backup.export.hw_hint")).Style(s.FontSize(12), s.Grow(1))
							})
						}

					case backup.ExportAuthOfflineKey:
						uiFormField(a.tr("backup.export.offline_key"), func() {
							mui.TextInput(a.backupExportOffline).Password(true).Label(a.tr("backup.export.offline_key")).Style(s.Width(s.Fill))
						})

					default: // ExportAuthPassword
						mui.Row().Style(s.Gap(12), s.Width(s.Fill)).Children(func() {
							uiFormField(a.tr("backup.export.password"), func() {
								mui.TextInput(a.backupExportPass).Password(true).Label(a.tr("backup.export.password")).Style(s.Width(s.Fill))
							})
							uiFormField(a.tr("backup.export.totp"), func() {
								mui.TextInput(a.backupExportTOTP).Password(true).Label(a.tr("backup.export.totp")).Placeholder("123456").Style(s.Width(s.Fill))
							})
						})
						mui.Text(a.tr("backup.export.pw_hint")).Style(stSmall)
					}

					uiCheckboxRow(a.backupExportOverwrite, a.tr("backup.export.overwrite"))

					exportDisabled := !isInit() || a.busy.Get() || (authMode == string(backup.ExportAuthHardware) && len(hwSlots) == 0)
					mui.PrimaryButton(a.tr("backup.export.btn")).
						Disabled(exportDisabled).
						OnClick(func() {
							outPath := strings.TrimSpace(a.backupExportPath.Peek())
							if outPath == "" {
								a.toastError(errors.New(a.t("backup.export.err_path_required")))
								return
							}
							mode := backup.ExportAuthMode(authMode)
							opts := backup.ExportOptions{
								AuthMode:   mode,
								OutputPath: outPath,
								Overwrite:  a.backupExportOverwrite.Peek(),
							}
							switch mode {
							case backup.ExportAuthHardware:
								if len(hwSlots) == 0 {
									a.toastError(errors.New(a.t("backup.export.hw_no_slots")))
									return
								}
								opts.HardwareSlotID = curSlotID
							case backup.ExportAuthOfflineKey:
								opts.OfflineRecoveryKey = strings.TrimSpace(a.backupExportOffline.Peek())
							default:
								opts.Password = a.backupExportPass.Peek()
								totp := strings.TrimSpace(a.backupExportTOTP.Peek())
								opts.TOTPCode = totp
								opts.SecondFactor = totp
							}
							a.backupExportWarnings.Set(nil)
							a.backupRestoreWarnings.Set(nil)
							a.runAsync("backup.export.btn", func(ctx context.Context, post func(func())) error {
								res, err := a.svc.ExportBackup(ctx, opts)
								if err != nil {
									return err
								}
								post(func() {
									a.backupExportPass.Set("")
									a.backupExportTOTP.Set("")
									a.backupExportOffline.Set("")
									a.backupExportWarnings.Set(res.Warnings)
									a.backupStatusMsg.Set(a.tf("backup.export.success", res.Path, res.KeyCount, res.EnvelopeVersion, res.HardwareSlotsIncluded))
								})
								return nil
							}, nil)
						})
				})
			})

			// Card 2: Restore .mygogpg Archive (4 Modes with Inspect Metadata).
			uiCard(func() {
				mui.Text(a.tr("backup.restore.title")).Style(stTitleMD)
				uiFormField(a.tr("backup.restore.in_path"), func() {
					mui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
						mui.TextInput(a.backupRestorePath).Label(a.tr("backup.restore.in_path")).Style(s.Grow(1))
						mui.Button(a.tr("common.browse")).OnClick(func() {
							a.openFileDialog(mygo.OpenDialogOptions{
								Title:   a.t("backup.restore.in_path"),
								Filters: []mygo.FileFilter{{Name: "mygo-gpg Backup", Extensions: []string{"mygogpg"}}},
							}, func(paths []string) {
								a.backupRestorePath.Set(paths[0])
								a.inspectBackupPath(paths[0])
							})
						})
						mui.Button(a.tr("backup.restore.inspect_btn")).
							Disabled(a.busy).
							OnClick(func() {
								a.inspectBackupPath(a.backupRestorePath.Peek())
							})
					})
				})

				mui.Show(func() bool { return a.backupInspectErr.Get() != "" }, func() {
					mui.Row().Style(stBannerDanger).Children(func() {
						mui.Icon(lucide.AlertTriangle()).Style(stIcon16)
						mui.Text(a.backupInspectErr).Style(s.FontSize(12), s.Grow(1))
					})
				})

				mui.Dynamic(func() {
					info := a.activeInspectResult()
					if info != nil {
						mui.Row().Style(stSubCard, s.Direction(s.Horizontal), s.Align(s.Center), s.Wrap(true), s.Gap(8), s.Width(s.Fill)).Children(func() {
							uiPill(i18n.Tf(a.lang.Get(), "backup.restore.inspect.version", info.Version), toneAccent)
							if info.Username != "" {
								uiPill(info.Username, toneMuted)
							}
							if info.SupportsHardware {
								uiPill(a.tr("backup.restore.inspect.method_hw"), toneSuccess)
							}
							if info.SupportsPassword {
								uiPill(a.tr("backup.restore.inspect.method_pw"), toneMuted)
							}
							if info.SupportsOfflineKey {
								uiPill(a.tr("backup.restore.inspect.method_offline"), toneMuted)
							}
							if len(info.HardwareSlots) > 0 {
								uiPill(i18n.Tf(a.lang.Get(), "backup.restore.inspect.hw_slots", len(info.HardwareSlots)), toneAccent)
							}
						})
					}

					curMode := a.backupRestoreMode.Get()
					if curMode != string(backup.ModeHardware) && curMode != string(backup.ModeRecovery) && curMode != string(backup.ModeOfflineRoot) {
						curMode = string(backup.ModeNormal)
					}
					hwSlots := hardwareSlotsFromInspect(info)
					curHWSlotID := a.backupRestoreHWSlotID.Get()
					if len(hwSlots) > 0 {
						found := false
						for _, sl := range hwSlots {
							if sl.SlotID == curHWSlotID {
								found = true
								break
							}
						}
						if !found {
							curHWSlotID = hwSlots[0].SlotID
						}
					} else {
						curHWSlotID = ""
					}

					uiFormField(a.tr("backup.restore.mode"), func() {
						mui.Row().Style(s.Gap(6), s.Wrap(true), s.Width(s.Fill)).Children(func() {
							ghChipButton(a.tr("backup.restore.mode.hardware"), curMode == string(backup.ModeHardware), func() {
								a.backupRestoreMode.Set(string(backup.ModeHardware))
							})
							ghChipButton(a.tr("backup.restore.mode.full"), curMode == string(backup.ModeNormal), func() {
								a.backupRestoreMode.Set(string(backup.ModeNormal))
							})
							ghChipButton(a.tr("backup.restore.mode.new"), curMode == string(backup.ModeRecovery), func() {
								a.backupRestoreMode.Set(string(backup.ModeRecovery))
							})
							ghChipButton(a.tr("backup.restore.mode.offline"), curMode == string(backup.ModeOfflineRoot), func() {
								a.backupRestoreMode.Set(string(backup.ModeOfflineRoot))
							})
						})
					})

					switch backup.RestoreMode(curMode) {
					case backup.ModeHardware:
						if info != nil && !info.SupportsHardware {
							mui.Row().Style(stBannerWarning, s.Width(s.Fill)).Children(func() {
								mui.Icon(lucide.AlertTriangle()).Style(stIcon16)
								mui.Text(a.tr("backup.restore.hw_not_supported")).Style(s.FontSize(12), s.Grow(1))
							})
						}
						if len(hwSlots) > 1 {
							uiFormField(a.tr("backup.restore.hw_slot_label"), func() {
								mui.Row().Style(s.Gap(6), s.Wrap(true), s.Width(s.Fill)).Children(func() {
									for _, item := range hwSlots {
										sl := item
										ghChipButton(sl.Label, curHWSlotID == sl.SlotID, func() {
											a.backupRestoreHWSlotID.Set(sl.SlotID)
										})
									}
								})
							})
						}
						mui.Row().Style(s.Gap(12), s.Width(s.Fill)).Children(func() {
							uiFormField(a.tr("backup.restore.new_pass"), func() {
								mui.TextInput(a.backupRestoreNewPwd).Password(true).Label(a.tr("backup.restore.new_pass")).Style(s.Width(s.Fill))
							})
							uiFormField(a.tr("backup.restore.new_pass2"), func() {
								mui.TextInput(a.backupRestoreNewPwd2).Password(true).Label(a.tr("backup.restore.new_pass2")).Style(s.Width(s.Fill))
							})
						})
						uiCheckboxRow(a.backupRestoreResetTOTP, a.tr("backup.restore.reset_totp"))
						mui.Row().Style(stBannerAccent, s.Width(s.Fill)).Children(func() {
							mui.Icon(lucide.Info()).Style(stIcon16)
							mui.Text(a.tr("backup.restore.hw_rotates_note")).Style(s.FontSize(12), s.Grow(1))
						})

					case backup.ModeOfflineRoot:
						mui.Row().Style(s.Gap(12), s.Width(s.Fill)).Children(func() {
							uiFormField(a.tr("modal.offline.key"), func() {
								mui.TextInput(a.backupRestoreOffKey).Password(true).Label(a.tr("modal.offline.key")).Style(s.Width(s.Fill))
							})
							uiFormField(a.tr("backup.restore.new_pass"), func() {
								mui.TextInput(a.backupRestoreNewPwd).Password(true).Label(a.tr("backup.restore.new_pass")).Style(s.Width(s.Fill))
							})
						})
						uiCheckboxRow(a.backupRestoreRotOffKey, a.tr("backup.restore.rotate_offline"))

					default: // ModeNormal, ModeRecovery
						mui.Row().Style(s.Gap(12), s.Width(s.Fill)).Children(func() {
							uiFormField(a.tr("overview.unlock.username"), func() {
								mui.TextInput(a.backupRestoreUser).Label(a.tr("overview.unlock.username")).Style(s.Width(s.Fill))
							})
							uiFormField(a.tr("backup.export.password"), func() {
								mui.TextInput(a.backupRestorePass).Password(true).Label(a.tr("backup.export.password")).Style(s.Width(s.Fill))
							})
							uiFormField(a.tr("backup.export.totp"), func() {
								mui.TextInput(a.backupRestoreTOTP).Password(true).Label(a.tr("backup.export.totp")).Style(s.Width(s.Fill))
							})
						})
					}

					uiCheckboxRow(a.restoreForceOverwrite, a.tr("backup.restore.force"))

					mui.Button(a.tr("backup.restore.btn")).
						Disabled(a.busy).
						OnClick(func() {
							inPath := strings.TrimSpace(a.backupRestorePath.Peek())
							if inPath == "" {
								a.toastError(errors.New(a.t("backup.restore.err_path_required")))
								return
							}
							mode := backup.RestoreMode(curMode)
							newPwd := a.backupRestoreNewPwd.Peek()
							newPwd2 := a.backupRestoreNewPwd2.Peek()
							if mode == backup.ModeHardware {
								if len(newPwd) < 12 {
									a.toastError(errors.New(a.t("backup.restore.new_pass_required")))
									return
								}
								if newPwd != newPwd2 {
									a.toastError(errors.New(a.t("modal.init.pass_mismatch")))
									return
								}
							} else if mode == backup.ModeOfflineRoot && newPwd2 != "" && newPwd != newPwd2 {
								a.toastError(errors.New(a.t("modal.init.pass_mismatch")))
								return
							}
							opts := backup.RestoreOptions{
								BackupPath:     inPath,
								Mode:           mode,
								ForceOverwrite: a.restoreForceOverwrite.Peek(),
							}
							switch mode {
							case backup.ModeHardware:
								var hwSlotID string
								if activeInfo := a.activeInspectResultPeek(); activeInfo != nil {
									activeSlots := hardwareSlotsFromInspect(activeInfo)
									selected := a.backupRestoreHWSlotID.Peek()
									if len(activeSlots) > 0 {
										hwSlotID = activeSlots[0].SlotID
										for _, sl := range activeSlots {
											if sl.SlotID == selected {
												hwSlotID = sl.SlotID
												break
											}
										}
									}
								}
								opts.HardwareSlotID = hwSlotID
								opts.NewPassword = newPwd
								opts.ResetTOTP = a.backupRestoreResetTOTP.Peek()
								opts.RotateRecoveryKey = true
							case backup.ModeOfflineRoot:
								opts.OfflineRecoveryKey = strings.TrimSpace(a.backupRestoreOffKey.Peek())
								opts.NewPassword = newPwd
								opts.ResetTOTP = true
								opts.RotateRecoveryKey = a.backupRestoreRotOffKey.Peek()
							case backup.ModeRecovery:
								opts.Username = strings.TrimSpace(a.backupRestoreUser.Peek())
								opts.Password = a.backupRestorePass.Peek()
								opts.SecondFactor = strings.TrimSpace(a.backupRestoreTOTP.Peek())
								opts.UpdateBackupIfWritable = true
							default: // backup.ModeNormal
								opts.Username = strings.TrimSpace(a.backupRestoreUser.Peek())
								opts.Password = a.backupRestorePass.Peek()
								opts.SecondFactor = strings.TrimSpace(a.backupRestoreTOTP.Peek())
							}
							a.backupRestoreWarnings.Set(nil)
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
									a.backupStatusMsg.Set(a.tf("backup.restore.success", res.Username, res.KeyCount, res.Mode))
									a.backupRestoreWarnings.Set(res.Warnings)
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

func (a *App) activeInspectResult() *backup.InspectResult {
	info := a.backupInspectResult.Get()
	if info == nil {
		return nil
	}
	curPath := strings.TrimSpace(a.backupRestorePath.Get())
	if curPath == "" || curPath != a.backupInspectPath.Get() {
		return nil
	}
	return info
}

func (a *App) activeInspectResultPeek() *backup.InspectResult {
	info := a.backupInspectResult.Peek()
	if info == nil {
		return nil
	}
	curPath := strings.TrimSpace(a.backupRestorePath.Peek())
	if curPath == "" || curPath != a.backupInspectPath.Peek() {
		return nil
	}
	return info
}

func (a *App) inspectBackupPath(rawPath string) {
	p := strings.TrimSpace(rawPath)
	a.backupInspectErr.Set("")
	a.backupInspectResult.Set(nil)
	a.backupInspectPath.Set("")
	a.backupRestoreHWSlotID.Set("")
	if p == "" {
		a.backupInspectErr.Set(a.t("backup.restore.err_path_required"))
		return
	}
	a.runAsync("backup.restore.inspect_btn", func(_ context.Context, post func(func())) error {
		info, err := a.svc.InspectBackup(p)
		post(func() {
			if strings.TrimSpace(a.backupRestorePath.Peek()) != p {
				return
			}
			if err != nil {
				a.backupInspectErr.Set(err.Error())
				return
			}
			a.backupInspectPath.Set(p)
			a.backupInspectResult.Set(info)
			if hwSlots := hardwareSlotsFromInspect(info); len(hwSlots) > 0 {
				a.backupRestoreHWSlotID.Set(hwSlots[0].SlotID)
			}
		})
		return nil
	}, nil)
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
			if prev := a.pendingTOTP.Peek(); prev != nil && prev != pending {
				crypto.ZeroBytes(prev.QRPNG)
				prev.QRPNG = nil
				prev.Secret = ""
				prev.ProvisionURL = ""
			}
			a.pendingTOTP.Set(pending)
			a.pendingTOTPBitmap.Set(bmp)
			a.modalRotateTOTPOpen.Set(true)
		})
		return nil
	}, nil)
}
