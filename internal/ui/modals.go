package ui

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Cyenoch/mygoicons/lucide"
	"github.com/egoist/mygo"
	s "github.com/egoist/mygo/style"
	mui "github.com/egoist/mygo/ui"
	"github.com/web-casa/mygo-gpg/internal/app"
	"github.com/web-casa/mygo-gpg/internal/auth"
	"github.com/web-casa/mygo-gpg/internal/backup"
	"github.com/web-casa/mygo-gpg/internal/crypto"
	"github.com/web-casa/mygo-gpg/internal/fsutil"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/i18n"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/platform"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

func decodeTOTPQRBitmap(totpURL string) *mui.Bitmap {
	if strings.TrimSpace(totpURL) == "" {
		return nil
	}
	pngBytes, err := auth.RenderQRCodePNG(totpURL, 220)
	if err != nil {
		return nil
	}
	bmp, err := mui.DecodeBitmap(pngBytes)
	if err != nil {
		return nil
	}
	return bmp
}

func (a *App) renderModals() {
	a.renderInitVaultModal()
	a.renderGenerateKeyModal()
	a.renderImportKeyModal()
	a.renderWKDLookupModal()
	a.renderExportPrivateKeyModal()
	a.renderExportGitHubModal()
	a.renderRotateSubkeyModal()
	a.renderRevokeSubkeyModal()
	a.renderRemoveHWSlotModal()
	a.renderFIDO2PINModal()
	a.renderChangePasswordModal()
	a.renderRotateTOTPModal()
	a.renderRecoveryOutputModal()
	a.renderRecoverModal()
	a.renderMigrateGPGToolsModal()
	a.renderProfileModal()
	a.renderDeleteConfirms()
}

func (a *App) renderInitVaultModal() {
	mui.Dialog(a.modalInitOpen, func(panel mui.Element) {
		panel.Label(a.tr("modal.init.title")).Style(s.Width(540), s.MaxWidth(600), s.MaxHeight(520), s.Padding(22), s.Gap(12), s.Radius(14))

		username := mui.NewSignal("admin")
		pass1 := mui.NewSignal("")
		pass2 := mui.NewSignal("")
		genKey := mui.NewSignal(true)
		keyName := mui.NewSignal("Release Signer")
		keyEmail := mui.NewSignal("release@example.com")
		formErr := mui.NewSignal("")
		mui.OnCleanup(func() {
			pass1.Set("")
			pass2.Set("")
		})

		mui.Dynamic(func() {
			res := a.initResult.Get()
			if res != nil {
				mui.Text(a.tr("modal.init.done_title")).Style(stTitleLG, s.NoShrink(true))
				mui.ScrollView().Style(s.Grow(1), s.MinHeight(0), s.MaxHeight(340), s.Width(s.Fill)).Children(func() {
					mui.Column().Style(s.Gap(12), s.Width(s.Fill), s.Padding(0, 8, 0, 0)).Children(func() {
						mui.Row().Style(stBannerWarning).Children(func() {
							mui.Icon(lucide.AlertTriangle()).Style(stIcon16)
							mui.Text(a.tr("modal.init.done_warn")).Style(s.FontSize(12), s.Grow(1))
						})

						if bmp := a.initQRBitmap.Get(); bmp != nil {
							mui.Row().Style(s.Justify(s.Center), s.Padding(6, 0)).Children(func() {
								mui.Box().Style(s.Padding(8), s.Radius(10), s.Background(s.Hex("#ffffff"))).Children(func() {
									mui.Image(bmp).Style(s.Width(176), s.Height(176))
								})
							})
						}

						uiFormField(a.tr("modal.init.totp_secret"), func() {
							mui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
								mui.Text(res.TOTPSecret).Style(stMonoBlock, s.Grow(1)).Selectable()
								mui.Button(a.tr("common.copy")).OnClick(func() { a.CopyConcealed(res.TOTPSecret) })
							})
						})
						uiFormField(a.tr("modal.init.offline_key"), func() {
							mui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
								mui.Text(res.OfflineRecoveryKey).Style(stMonoBlock, s.Grow(1)).Selectable()
								mui.Button(a.tr("common.copy")).OnClick(func() { a.CopyConcealed(res.OfflineRecoveryKey) })
							})
						})
						uiFormField(a.tr("modal.init.recovery_codes"), func() {
							joined := strings.Join(res.RecoveryCodes, "\n")
							mui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
								mui.Text(joined).Style(stMonoBlock, s.Width(s.Fill)).Selectable()
								mui.Button(a.tr("common.copy_concealed")).OnClick(func() { a.CopyConcealed(joined) })
							})
						})
					})
				})
				mui.Column().Style(s.NoShrink(true), s.Width(s.Fill), s.Gap(8)).Children(func() {
					uiCheckboxRow(a.initResultAck, a.tr("modal.init.ack_saved"))
					mui.Row().Style(s.Gap(8), s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						mui.Button(a.tr("modal.init.save_kit")).OnClick(func() {
							user := ""
							if res.Snapshot != nil {
								user = res.Snapshot.State.Username
							}
							a.saveRecoveryKitFile("mygo-gpg-recovery-kit.txt", "Vault Init Recovery Kit", user, res.TOTPSecret, res.TOTPProvisionURL, res.OfflineRecoveryKey, res.RecoveryCodes)
						})
						mui.PrimaryButton(a.tr("common.done")).
							Disabled(func() bool { return !a.initResultAck.Get() }).
							OnClick(func() {
								a.initResult.Set(nil)
								a.initQRBitmap.Set(nil)
								a.initResultAck.Set(false)
								a.modalInitOpen.Set(false)
							})
					})
				})
				return
			}

			mui.Text(a.tr("modal.init.title")).Style(stTitleLG, s.NoShrink(true))
			mui.ScrollView().Style(s.MaxHeight(480), s.Width(s.Fill), s.MinHeight(0)).Children(func() {
				mui.Column().Style(s.Gap(12), s.Width(s.Fill), s.Padding(0, 8, 0, 0)).Children(func() {
					mui.Show(func() bool { return formErr.Get() != "" }, func() {
						mui.Row().Style(stBannerDanger).Children(func() {
							mui.Text(formErr).Style(s.FontSize(12))
						})
					})
					uiFormField(a.tr("modal.init.username"), func() {
						mui.TextInput(username).Label(a.tr("modal.init.username")).Style(s.Width(s.Fill))
					})
					uiFormField(a.tr("modal.init.password"), func() {
						mui.TextInput(pass1).Password(true).Label(a.tr("modal.init.password")).Style(s.Width(s.Fill))
					})
					uiFormField(a.tr("modal.init.password2"), func() {
						mui.TextInput(pass2).Password(true).Label(a.tr("modal.init.password2")).Style(s.Width(s.Fill))
					})
					uiCheckboxRow(genKey, a.tr("modal.init.gen_key"))
					mui.Show(genKey, func() {
						mui.Row().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
							uiFormField(a.tr("modal.init.key_name"), func() {
								mui.TextInput(keyName).Label(a.tr("modal.init.key_name")).Style(s.Width(s.Fill))
							})
							uiFormField(a.tr("modal.init.key_email"), func() {
								mui.TextInput(keyEmail).Label(a.tr("modal.init.key_email")).Style(s.Width(s.Fill))
							})
						})
					})
				})
			})
			mui.Row().Style(s.Gap(8), s.Justify(s.End), s.Width(s.Fill), s.NoShrink(true)).Children(func() {
				mui.Button(a.tr("common.cancel")).Disabled(a.busy).OnClick(func() { a.modalInitOpen.Set(false) })
				mui.PrimaryButton(a.tr("modal.init.submit")).Disabled(a.busy).OnClick(func() {
					if pass1.Peek() != pass2.Peek() {
						formErr.Set(a.t("modal.init.pass_mismatch"))
						return
					}
					formErr.Set("")
					opts := vault.InitOptions{
						Username: strings.TrimSpace(username.Peek()),
						Password: pass1.Peek(),
					}
					shouldGen := genKey.Peek()
					kName := strings.TrimSpace(keyName.Peek())
					kEmail := strings.TrimSpace(keyEmail.Peek())
					a.runAsync("modal.init.submit", func(ctx context.Context, post func(func())) error {
						if shouldGen {
							rec, _, err := pgp.GenerateKey(pgp.GenerateOptions{
								Name:   kName,
								Email:  kEmail,
								Preset: pgp.PresetEd25519,
							})
							if err != nil {
								return err
							}
							opts.InitialKeys = []pgp.StoredKeyRecord{*rec}
							opts.DefaultSigningKey = rec.Fingerprint
						}
						res, err := a.svc.InitVault(ctx, opts)
						if err != nil {
							return err
						}
						var bmp *mui.Bitmap
						if pngBytes, qErr := auth.RenderQRCodePNG(res.TOTPProvisionURL, 220); qErr == nil {
							bmp, _ = mui.DecodeBitmap(pngBytes)
						}
						post(func() {
							pass1.Set("")
							pass2.Set("")
							a.initResultAck.Set(false)
							a.initQRBitmap.Set(bmp)
							a.initResult.Set(res)
							// Re-open if user accidentally dismissed via Escape during Argon2id/keygen.
							a.modalInitOpen.Set(true)
						})
						return nil
					}, func(err error) {
						if err != nil {
							formErr.Set(err.Error())
							a.toastError(err)
						}
					})
				})
			})
		})
	})
}

func (a *App) renderGenerateKeyModal() {
	mui.Dialog(a.modalGenKeyOpen, func(panel mui.Element) {
		panel.Label(a.tr("modal.genkey.title")).Style(s.Width(480), s.Padding(22), s.Gap(12), s.Radius(14))

		name := mui.NewSignal("")
		email := mui.NewSignal("")
		comment := mui.NewSignal("")
		preset := mui.NewSignal(string(pgp.PresetEd25519))
		expiryYears := mui.NewSignal("3")
		setDefault := mui.NewSignal(true)
		formErr := mui.NewSignal("")

		mui.Text(a.tr("modal.genkey.title")).Style(stTitleLG)
		mui.Show(func() bool { return formErr.Get() != "" }, func() {
			mui.Row().Style(stBannerDanger).Children(func() { mui.Text(formErr).Style(s.FontSize(12)) })
		})
		uiFormField(a.tr("modal.genkey.name"), func() {
			mui.TextInput(name).Label(a.tr("modal.genkey.name")).Style(s.Width(s.Fill))
		})
		uiFormField(a.tr("modal.genkey.email"), func() {
			mui.TextInput(email).Label(a.tr("modal.genkey.email")).Style(s.Width(s.Fill))
		})
		uiFormField(a.tr("modal.genkey.comment"), func() {
			mui.TextInput(comment).Label(a.tr("modal.genkey.comment")).Style(s.Width(s.Fill))
		})
		mui.Row().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
			mui.Column().Style(s.Grow(1), s.Gap(5)).Children(func() {
				mui.Text(a.tr("modal.genkey.preset")).Style(stLabel)
				mui.SelectNamed(preset, []string{
					string(pgp.PresetEd25519),
					string(pgp.PresetRSA3072),
					string(pgp.PresetRSA4096),
					string(pgp.PresetPQCHybrid),
					string(pgp.PresetPQCHigh),
				}, func(v string) string {
					return i18n.T(a.lang.Get(), presetLabelKey(v))
				}).Label(a.tr("modal.genkey.preset")).Style(s.Width(s.Fill))
			})
			uiFormField(a.tr("modal.genkey.expiry"), func() {
				mui.TextInput(expiryYears).Label(a.tr("modal.genkey.expiry")).Style(s.Width(s.Fill))
			})
		})
		mui.Show(func() bool {
			p := preset.Get()
			return p == string(pgp.PresetPQCHybrid) || p == string(pgp.PresetPQCHigh)
		}, func() {
			mui.Row().Style(stBannerAccent, s.Width(s.Fill)).Children(func() {
				mui.Icon(lucide.ShieldCheck()).Style(stIcon18)
				mui.Text(a.tr("modal.genkey.pqc_info")).Style(s.FontSize(12), s.Grow(1))
			})
		})
		uiCheckboxRow(setDefault, a.tr("modal.genkey.set_default"))
		mui.Row().Style(s.Gap(8), s.Justify(s.End), s.Width(s.Fill)).Children(func() {
			mui.Button(a.tr("common.cancel")).Disabled(a.busy).OnClick(func() { a.modalGenKeyOpen.Set(false) })
			mui.PrimaryButton(a.tr("modal.genkey.submit")).Disabled(a.busy).OnClick(func() {
				yrs, err := a.parseIntInRange(expiryYears.Peek(), "modal.genkey.expiry", 0, 50)
				if err != nil {
					formErr.Set(err.Error())
					return
				}
				formErr.Set("")
				opts := pgp.GenerateOptions{
					Name:    strings.TrimSpace(name.Peek()),
					Email:   strings.TrimSpace(email.Peek()),
					Comment: strings.TrimSpace(comment.Peek()),
					Preset:  pgp.KeyPreset(preset.Peek()),
				}
				if yrs > 0 {
					opts.PrimaryLifetime = time.Duration(yrs) * 365 * 24 * time.Hour
				}
				makeDef := setDefault.Peek()
				a.runAsync("modal.genkey.submit", func(ctx context.Context, post func(func())) error {
					sum, err := a.svc.GenerateKey(ctx, opts, makeDef)
					if err != nil {
						return err
					}
					post(func() {
						if sum != nil {
							a.selectedKeyFpr.Set(sum.Fingerprint)
						}
						a.modalGenKeyOpen.Set(false)
					})
					return nil
				}, func(err error) {
					if err != nil {
						formErr.Set(err.Error())
						a.toastError(err)
					}
				})
			})
		})
	})
}

func (a *App) renderImportKeyModal() {
	mui.Dialog(a.modalImportKeyOpen, func(panel mui.Element) {
		panel.Label(a.tr("modal.import.title")).Style(s.Width(540), s.Padding(22), s.Gap(12), s.Radius(14))

		rawText := mui.NewSignal("")
		filePath := mui.NewSignal("")
		trust := mui.NewSignal(false)
		mui.OnCleanup(func() {
			rawText.Set("")
		})

		mui.Text(a.tr("modal.import.title")).Style(stTitleLG)
		mui.Text(a.tr("modal.import.desc")).Style(stMuted)
		mui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
			mui.TextInput(filePath).Placeholder(".asc / .gpg").Label(a.tr("modal.import.from_file")).Style(s.Grow(1))
			mui.Button(a.tr("modal.import.from_file")).OnClick(func() {
				a.openFileDialog(mygo.OpenDialogOptions{
					Title:   a.t("modal.import.from_file"),
					Filters: []mygo.FileFilter{{Name: "OpenPGP Keys", Extensions: []string{"asc", "gpg", "pgp", "key"}}},
				}, func(paths []string) { filePath.Set(paths[0]) })
			})
		})
		mui.TextArea(rawText).
			Placeholder("-----BEGIN PGP PUBLIC KEY BLOCK-----").
			Label(a.tr("modal.import.title")).
			Style(s.Width(s.Fill), s.Height(160), s.Font("monospace"), s.FontSize(11))
		uiCheckboxRow(trust, a.tr("modal.import.trust"))
		mui.Row().Style(s.Gap(8), s.Justify(s.End), s.Width(s.Fill)).Children(func() {
			mui.Button(a.tr("common.cancel")).Disabled(a.busy).OnClick(func() { a.modalImportKeyOpen.Set(false) })
			mui.PrimaryButton(a.tr("modal.import.submit")).Disabled(a.busy).OnClick(func() {
				fp := strings.TrimSpace(filePath.Peek())
				txt := rawText.Peek()
				tr := trust.Peek()
				emptyErr := a.t("modal.import_key.err_empty")
				a.runAsync("modal.import.submit", func(ctx context.Context, post func(func())) error {
					var data []byte
					if fp != "" {
						var err error
						data, err = platform.ReadRegularFileNoSymlink(fp, 4<<20)
						if err != nil {
							return err
						}
					} else {
						data = []byte(txt)
					}
					if len(strings.TrimSpace(string(data))) == 0 {
						return errors.New(emptyErr)
					}
					imported, err := a.svc.ImportKeys(ctx, data, pgp.SourceImported, tr)
					if err != nil {
						return err
					}
					post(func() {
						rawText.Set("")
						if len(imported) > 0 {
							a.selectedKeyFpr.Set(imported[0].Fingerprint)
						}
						a.modalImportKeyOpen.Set(false)
					})
					return nil
				}, nil)
			})
		})
	})
}

func (a *App) renderWKDLookupModal() {
	mui.Dialog(a.modalWKDOpen, func(panel mui.Element) {
		panel.Label(a.tr("modal.wkd.title")).Style(s.Width(560), s.Padding(22), s.Gap(12), s.Radius(14))

		email := mui.NewSignal("")
		conflictAck := mui.NewSignal(false)
		lookupErr := mui.NewSignal("")
		mui.OnCleanup(func() {
			lookupErr.Set("")
		})

		mui.Text(a.tr("modal.wkd.title")).Style(stTitleLG)
		mui.Text(a.tr("modal.wkd.desc")).Style(stMuted)
		mui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
			mui.TextInput(email).Label(a.tr("modal.wkd.email")).Placeholder("user@example.com").Style(s.Grow(1))
			mui.PrimaryButton(a.tr("modal.wkd.lookup")).Disabled(a.busy).OnClick(func() {
				em := strings.TrimSpace(email.Peek())
				conflictAck.Set(false)
				lookupErr.Set("")
				a.wkdResult.Set(nil)
				a.runAsync("modal.wkd.lookup", func(ctx context.Context, post func(func())) error {
					res, err := a.svc.LookupKeyByEmail(ctx, em)
					if err != nil {
						return err
					}
					post(func() { a.wkdResult.Set(res) })
					return nil
				}, func(err error) {
					if err != nil {
						lookupErr.Set(err.Error())
						a.toastError(err)
					}
				})
			})
		})

		mui.Show(func() bool { return lookupErr.Get() != "" }, func() {
			mui.Row().Style(stBannerDanger).Children(func() {
				mui.Text(lookupErr).Style(s.FontSize(12))
			})
		})

		mui.Dynamic(func() {
			res := a.wkdResult.Get()
			if res == nil {
				return
			}
			mui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
				if res.FingerprintConflict {
					mui.Column().Style(stBannerDanger, s.Direction(s.Vertical), s.Align(s.Start), s.Gap(6)).Children(func() {
						mui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
							mui.Icon(lucide.ShieldAlert()).Style(stIcon18)
							mui.Text(a.tr("modal.wkd.conflict")).Style(s.FontSize(12), s.FontWeight(s.Semibold), s.Grow(1))
						})
						if res.ExistingFingerprint != "" {
							mui.Text("Local:  " + formatFingerprint(res.ExistingFingerprint)).Style(s.Font("monospace"), s.FontSize(11))
							mui.Text("Remote: " + formatFingerprint(res.Summary.Fingerprint)).Style(s.Font("monospace"), s.FontSize(11))
						}
					})
					uiCheckboxRow(conflictAck, a.tr("modal.wkd.conflict_ack"))
				}
				mui.Column().Style(stSubCard).Children(func() {
					mui.Text(res.Summary.UserID).Style(stTitleMD)
					mui.Text(formatFingerprint(res.Summary.Fingerprint)).Style(s.Font("monospace"), s.FontSize(12)).Selectable()
					mui.Row().Style(s.Gap(6)).Children(func() {
						uiPill(string(res.Source), toneAccent)
						uiPill(res.Summary.Algorithm, toneMuted)
						uiPill(a.tr("common.untrusted"), toneWarning)
					})
				})
				st := a.status.Get()
				unlocked := st != nil && st.Unlocked
				mui.PrimaryButton(a.tr("modal.wkd.import_untrusted")).
					Disabled(func() bool {
						return !unlocked || a.busy.Get() || (res.FingerprintConflict && !conflictAck.Get())
					}).
					OnClick(func() {
						mat := []byte(res.Record.ArmoredMaterial)
						src := res.Source
						a.runAsync("modal.wkd.import_untrusted", func(ctx context.Context, post func(func())) error {
							imported, err := a.svc.ImportKeys(ctx, mat, src, false)
							if err != nil {
								return err
							}
							post(func() {
								if len(imported) > 0 {
									a.selectedKeyFpr.Set(imported[0].Fingerprint)
								}
								a.modalWKDOpen.Set(false)
							})
							return nil
						}, nil)
					})
			})
		})

		mui.Row().Style(s.Justify(s.End), s.Width(s.Fill)).Children(func() {
			mui.Button(a.tr("common.close")).OnClick(func() { a.modalWKDOpen.Set(false) })
		})
	})
}

func (a *App) renderExportPrivateKeyModal() {
	mui.Dialog(a.modalExportPrivOpen, func(panel mui.Element) {
		panel.Label(a.tr("modal.export_priv.title")).Style(s.Width(500), s.MaxWidth(560), s.MaxHeight(520), s.Padding(20), s.Gap(12), s.Radius(14))

		subkeysOnly := mui.NewSignal(false)
		includeDecrypt := mui.NewSignal(false)
		keyPass := mui.NewSignal("")
		pass1 := mui.NewSignal("")
		pass2 := mui.NewSignal("")
		outPath := mui.NewSignal("")
		formErr := mui.NewSignal("")
		mui.OnCleanup(func() {
			keyPass.Set("")
			pass1.Set("")
			pass2.Set("")
		})

		mui.Text(a.tr("modal.export_priv.title")).Style(stTitleLG, s.NoShrink(true))
		mui.ScrollView().Style(s.Grow(1), s.MinHeight(0), s.MaxHeight(380), s.Width(s.Fill)).Children(func() {
			mui.Column().Style(s.Gap(12), s.Width(s.Fill), s.Padding(0, 8, 0, 0)).Children(func() {
				mui.Text(a.tr("modal.export_priv.desc")).Style(stMuted)
				mui.Show(func() bool { return formErr.Get() != "" }, func() {
					mui.Row().Style(stBannerDanger).Children(func() { mui.Text(formErr).Style(s.FontSize(12)) })
				})
				uiCheckboxRow(subkeysOnly, a.tr("modal.export_priv.subkeys_only"))
				mui.Show(subkeysOnly, func() {
					mui.Column().Style(s.Padding(0, 0, 0, 24), s.Width(s.Fill)).Children(func() {
						uiCheckboxRow(includeDecrypt, a.tr("modal.export_priv.include_decrypt"))
					})
				})
				uiFormField(a.tr("modal.export_priv.key_pass"), func() {
					mui.TextInput(keyPass).Password(true).Label(a.tr("modal.export_priv.key_pass")).Style(s.Width(s.Fill))
				})
				uiFormField(a.tr("modal.export_priv.pass"), func() {
					mui.TextInput(pass1).Password(true).Label(a.tr("modal.export_priv.pass")).Style(s.Width(s.Fill))
				})
				uiFormField(a.tr("modal.export_priv.pass2"), func() {
					mui.TextInput(pass2).Password(true).Label(a.tr("modal.export_priv.pass2")).Style(s.Width(s.Fill))
				})
				uiFormField(a.tr("modal.export_priv.out_path"), func() {
					mui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
						mui.TextInput(outPath).Label(a.tr("modal.export_priv.out_path")).Style(s.Grow(1))
						mui.Button(a.tr("common.browse")).OnClick(func() {
							a.saveFileDialog(mygo.SaveDialogOptions{
								Title:       a.t("modal.export_priv.out_path"),
								DefaultPath: "private-key.asc",
								Filters:     []mygo.FileFilter{{Name: "Armored Private Key", Extensions: []string{"asc"}}},
							}, func(p string) { outPath.Set(p) })
						})
					})
				})
			})
		})
		mui.Row().Style(s.Gap(8), s.Justify(s.End), s.Width(s.Fill), s.NoShrink(true)).Children(func() {
			mui.Button(a.tr("common.cancel")).Disabled(a.busy).OnClick(func() { a.modalExportPrivOpen.Set(false) })
			mui.PrimaryButton(a.tr("modal.export_priv.submit")).Disabled(a.busy).OnClick(func() {
				p1 := pass1.Peek()
				p2 := pass2.Peek()
				if p1 == "" || strings.TrimSpace(p1) == "" || len(p1) < 12 || strings.ContainsAny(p1, "\x00\r\n") {
					formErr.Set(a.t("modal.export_priv.err_pass_short"))
					return
				}
				if p1 != p2 {
					formErr.Set(a.t("modal.init.pass_mismatch"))
					return
				}
				dest := strings.TrimSpace(outPath.Peek())
				if dest == "" {
					formErr.Set(a.t("modal.export_key.err_output_required"))
					return
				}
				fpr := a.selectedKeyFpr.Peek()
				kp := keyPass.Peek()
				ep := p1
				mode := pgp.ExportModeFull
				incDec := false
				if subkeysOnly.Peek() {
					mode = pgp.ExportModeSigningSubkeysOnly
					incDec = includeDecrypt.Peek()
				}
				formErr.Set("")
				a.runAsync("modal.export_priv.submit", func(ctx context.Context, post func(func())) error {
					res, err := a.svc.ExportPrivateKeyWithOptions(ctx, fpr, pgp.ExportPrivateKeyOptions{
						UnlockPassphrase: kp,
						ExportPassphrase: ep,
						Mode:             mode,
						IncludeDecrypt:   incDec,
					})
					if err != nil {
						return err
					}
					defer crypto.ZeroBytes(res.Armored)
					if _, err := fsutil.WriteFileAtomic(dest, res.Armored, 0o600); err != nil {
						return err
					}
					post(func() {
						keyPass.Set("")
						pass1.Set("")
						pass2.Set("")
						a.modalExportPrivOpen.Set(false)
						a.toastInfo(a.tf("keys.exported_to", dest))
					})
					return nil
				}, func(err error) {
					if err != nil {
						formErr.Set(err.Error())
						a.toastError(err)
					}
				})
			})
		})
	})
}

func ghChipButton[L mui.StringValue](label L, active bool, onClick func()) {
	btnStyle := s.Of(s.FontSize(12), s.Padding(5, 10), s.Radius(7))
	if active {
		btnStyle = s.Of(btnStyle, s.Background(colorAccentBg), s.TextColor(colorAccentFg), s.BorderWidth(1), s.BorderColor(s.Palette.Accent))
	}
	mui.Button(label).Style(btnStyle).OnClick(onClick)
}

func parseSubkeyIDList(raw string) []string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n'
	})
	var out []string
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func (a *App) renderExportGitHubModal() {
	mui.Dialog(a.modalExportGitHubOpen, func(panel mui.Element) {
		panel.Label(a.tr("modal.export_github.title")).Style(s.Width(600), s.MaxWidth(640), s.MaxHeight(520), s.Padding(20), s.Gap(12), s.Radius(14))

		mui.OnCleanup(func() {
			a.clearExportGitHubSecrets()
		})

		mui.Dynamic(func() {
			res := a.modalExportGitHubResult.Get()
			if res != nil {
				a.renderExportGitHubResultView(res)
				return
			}
			a.renderExportGitHubConfigView()
		})
	})
}

func (a *App) renderExportGitHubConfigView() {
	k := a.selectedKey()
	curScope := a.ghExportScope.Get()
	curTpl := a.ghExportTemplate.Get()
	curDelivery := a.ghExportDelivery.Get()
	curEncoding := a.ghExportEncoding.Get()
	autoPass := a.ghExportAutoPass.Get()

	// Pinned Header
	mui.Column().Style(s.Gap(4), s.Width(s.Fill), s.NoShrink(true)).Children(func() {
		mui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
			mui.Icon(lucide.ShieldCheck()).Style(stIcon18, s.TextColor(s.Palette.Accent))
			mui.Text(a.tr("modal.export_github.title")).Style(stTitleLG)
		})
		mui.Text(a.tr("modal.export_github.desc")).Style(stMuted)
	})

	// Pinned Error Banner (always visible without scrolling)
	if errMsg := a.ghExportFormErr.Get(); errMsg != "" {
		mui.Row().Style(stBannerDanger, s.Width(s.Fill), s.NoShrink(true)).Children(func() {
			mui.Text(errMsg).Style(s.FontSize(12), s.Grow(1))
		})
	}

	// Scrollable Body
	mui.ScrollView().Style(s.Grow(1), s.MinHeight(0), s.MaxHeight(360), s.Width(s.Fill)).Children(func() {
		mui.Column().Style(s.Gap(12), s.Width(s.Fill), s.Padding(0, 8, 0, 0)).Children(func() {
			// Inline amber warning when v6/PQC key is paired with legacy templates.
			if k != nil && isKeyV6OrPQC(*k) && (curTpl == string(app.GitHubTemplateRPMSign) || curTpl == string(app.GitHubTemplateAPTRepo) || curTpl == string(app.GitHubTemplateGPGCompat)) {
				mui.Row().Style(stBannerWarning, s.Width(s.Fill)).Children(func() {
					mui.Icon(lucide.AlertTriangle()).Style(stIcon16)
					mui.Text(a.tr("modal.export_github.v6_warn")).Style(s.FontSize(12), s.Grow(1))
				})
			}

			// Scope selector
			uiFormField(a.tr("modal.export_github.scope.label"), func() {
				mui.Row().Style(s.Gap(6), s.Wrap(true), s.Width(s.Fill)).Children(func() {
					ghChipButton(a.tr("modal.export_github.scope.signing"), curScope == "signing", func() {
						a.ghExportScope.Set("signing")
						if a.ghExportTemplate.Peek() == string(app.GitHubTemplateCIDecrypt) {
							a.ghExportTemplate.Set(string(app.GitHubTemplateFileSign))
						}
					})
					if curTpl == string(app.GitHubTemplateCIDecrypt) {
						ghChipButton(a.tr("modal.export_github.scope.decrypt"), curScope == "decrypt", func() {
							a.ghExportScope.Set("decrypt")
						})
					}
					ghChipButton(a.tr("modal.export_github.scope.signing_decrypt"), curScope == "signing_decrypt", func() {
						a.ghExportScope.Set("signing_decrypt")
					})
					ghChipButton(a.tr("modal.export_github.scope.selected"), curScope == "selected", func() {
						a.ghExportScope.Set("selected")
					})
				})
			})

			if curScope == "selected" {
				mui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
					var activeSubs []pgp.SubkeySummary
					if k != nil {
						for _, sk := range k.Subkeys {
							if sk.HasSecret && sk.Status == "active" {
								activeSubs = append(activeSubs, sk)
							}
						}
					}
					if len(activeSubs) > 0 {
						selectedRaw := a.ghExportSubkeyID.Get()
						selectedList := parseSubkeyIDList(selectedRaw)
						mui.Row().Style(s.Gap(6), s.Wrap(true), s.Width(s.Fill)).Children(func() {
							for _, item := range activeSubs {
								sub := item
								isSelected := false
								for _, id := range selectedList {
									if strings.EqualFold(id, sub.Fingerprint) || strings.EqualFold(id, sub.KeyID) {
										isSelected = true
										break
									}
								}
								chipLabel := fmt.Sprintf("%s (%s)", subkeyDisplayID(sub), sub.Capabilities)
								ghChipButton(chipLabel, isSelected, func() {
									cur := parseSubkeyIDList(a.ghExportSubkeyID.Peek())
									var next []string
									found := false
									for _, id := range cur {
										if strings.EqualFold(id, sub.Fingerprint) || strings.EqualFold(id, sub.KeyID) {
											found = true
											continue
										}
										next = append(next, id)
									}
									if !found {
										next = append(next, sub.Fingerprint)
									}
									a.ghExportSubkeyID.Set(strings.Join(next, ","))
								})
							}
						})
					} else {
						mui.Text(a.tr("modal.export_github.subkey_none")).Style(stSmall)
					}
					uiFormField(a.tr("modal.export_github.subkey_input"), func() {
						mui.TextInput(a.ghExportSubkeyID).
							Placeholder("FINGERPRINT / KEYID").
							Label(a.tr("modal.export_github.subkey_input")).
							Style(s.Width(s.Fill))
					})
				})
			}

			// Template selector
			uiFormField(a.tr("modal.export_github.template.label"), func() {
				mui.Row().Style(s.Gap(6), s.Wrap(true), s.Width(s.Fill)).Children(func() {
					tpls := []struct {
						id  string
						key string
					}{
						{string(app.GitHubTemplateFileSign), "modal.export_github.template.file_sign"},
						{string(app.GitHubTemplateRPMSign), "modal.export_github.template.rpm_sign"},
						{string(app.GitHubTemplateAPTRepo), "modal.export_github.template.apt_repo"},
						{string(app.GitHubTemplateCIDecrypt), "modal.export_github.template.ci_decrypt"},
						{string(app.GitHubTemplateGPGCompat), "modal.export_github.template.gpg_compat"},
					}
					for _, tp := range tpls {
						tID := tp.id
						ghChipButton(a.tr(tp.key), curTpl == tID, func() {
							a.ghExportTemplate.Set(tID)
							if tID == string(app.GitHubTemplateCIDecrypt) {
								if a.ghExportScope.Peek() == "signing" {
									a.ghExportScope.Set("decrypt")
								}
							} else if a.ghExportScope.Peek() == "decrypt" {
								a.ghExportScope.Set("signing")
							}
						})
					}
				})
			})

			// Key encoding selector
			uiFormField(a.tr("modal.export_github.encoding.label"), func() {
				mui.Row().Style(s.Gap(6), s.Wrap(true), s.Width(s.Fill)).Children(func() {
					ghChipButton(a.tr("modal.export_github.encoding.armor"), curEncoding != string(app.GitHubEncodingBase64), func() {
						a.ghExportEncoding.Set(string(app.GitHubEncodingArmor))
					})
					ghChipButton(a.tr("modal.export_github.encoding.base64"), curEncoding == string(app.GitHubEncodingBase64), func() {
						a.ghExportEncoding.Set(string(app.GitHubEncodingBase64))
					})
				})
			})

			// Delivery mode selector
			envLabelKey := "modal.export_github.delivery.env_armor"
			if curEncoding == string(app.GitHubEncodingBase64) {
				envLabelKey = "modal.export_github.delivery.env_b64"
			}
			uiFormField(a.tr("modal.export_github.delivery.label"), func() {
				mui.Row().Style(s.Gap(6), s.Wrap(true), s.Width(s.Fill)).Children(func() {
					ghChipButton(a.tr(envLabelKey), curDelivery == string(app.GitHubDeliveryEnv) || curDelivery == string(app.GitHubDeliveryEnvB64), func() {
						a.ghExportDelivery.Set(string(app.GitHubDeliveryEnv))
					})
					ghChipButton(a.tr("modal.export_github.delivery.file_0600"), curDelivery == string(app.GitHubDeliveryFile0600), func() {
						a.ghExportDelivery.Set(string(app.GitHubDeliveryFile0600))
					})
				})
			})

			// Optional GitHub repo slug
			uiFormField(a.tr("modal.export_github.repo_slug"), func() {
				mui.TextInput(a.ghExportRepoSlug).
					Placeholder("owner/repo").
					Label(a.tr("modal.export_github.repo_slug")).
					Style(s.Width(s.Fill))
			})

			// Auto-generate passphrase checkbox (default true)
			uiCheckboxRow(a.ghExportAutoPass, a.tr("modal.export_github.auto_pass"))
			if !autoPass {
				mui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
					uiFormField(a.tr("modal.export_github.custom_pass"), func() {
						mui.TextInput(a.ghExportCustomPass1).
							Password(true).
							Label(a.tr("modal.export_github.custom_pass")).
							Style(s.Width(s.Fill))
					})
					uiFormField(a.tr("modal.export_github.custom_pass2"), func() {
						mui.TextInput(a.ghExportCustomPass2).
							Password(true).
							Label(a.tr("modal.export_github.custom_pass2")).
							Style(s.Width(s.Fill))
					})
				})
			}

			// Key unlock passphrase (shown when key is passphrase-protected)
			if k != nil && k.PassphraseProtected {
				uiFormField(a.tr("modal.export_github.key_pass"), func() {
					mui.TextInput(a.ghExportKeyPass).
						Password(true).
						Label(a.tr("modal.export_github.key_pass")).
						Style(s.Width(s.Fill))
				})
			}
		})
	})

	// Pinned Footer
	mui.Row().Style(s.Gap(8), s.Justify(s.End), s.Width(s.Fill), s.NoShrink(true)).Children(func() {
		mui.Button(a.tr("common.cancel")).Disabled(a.busy).OnClick(func() {
			a.clearExportGitHubSecrets()
			a.modalExportGitHubOpen.Set(false)
		})
		mui.PrimaryButton(a.tr("modal.export_github.submit")).Disabled(a.busy).OnClick(func() {
			scope := a.ghExportScope.Peek()
			auto := a.ghExportAutoPass.Peek()
			customPass := ""
			if !auto {
				p1 := a.ghExportCustomPass1.Peek()
				p2 := a.ghExportCustomPass2.Peek()
				if p1 == "" {
					a.ghExportFormErr.Set(a.t("modal.export_github.pass_required"))
					return
				}
				if strings.TrimSpace(p1) == "" || len(p1) < 12 {
					a.ghExportFormErr.Set(a.t("modal.export_github.err_pass_short"))
					return
				}
				if p1 != p2 {
					a.ghExportFormErr.Set(a.t("modal.export_github.pass_mismatch"))
					return
				}
				customPass = p1
			}
			var subkeyIDs []string
			if scope == "selected" {
				subkeyIDs = parseSubkeyIDList(a.ghExportSubkeyID.Peek())
				if len(subkeyIDs) == 0 {
					a.ghExportFormErr.Set(a.t("modal.export_github.subkey_required"))
					return
				}
			}
			a.ghExportFormErr.Set("")
			req := app.ExportForGitHubRequest{
				KeyQuery:               a.selectedKeyFpr.Peek(),
				KeyPassphrase:          a.ghExportKeyPass.Peek(),
				CustomExportPassphrase: customPass,
				SubkeyIDs:              subkeyIDs,
				IncludeDecrypt:         scope == "signing_decrypt",
				Template:               app.GitHubWorkflowTemplate(a.ghExportTemplate.Peek()),
				DeliveryMode:           app.GitHubSecretDeliveryMode(a.ghExportDelivery.Peek()),
				KeyEncoding:            app.GitHubKeyEncoding(a.ghExportEncoding.Peek()),
				RepoSlug:               strings.TrimSpace(a.ghExportRepoSlug.Peek()),
			}
			a.runAsync("modal.export_github.submit", func(ctx context.Context, post func(func())) error {
				expRes, err := a.svc.ExportForGitHub(ctx, req)
				if err != nil {
					return err
				}
				post(func() {
					if prev := a.modalExportGitHubResult.Peek(); prev != nil && prev != expRes {
						prev.Zeroize()
					}
					a.ghExportKeyPass.Set("")
					a.ghExportCustomPass1.Set("")
					a.ghExportCustomPass2.Set("")
					a.ghExportShowSecret.Set(false)
					a.ghExportSnippetTab.Set("yaml")
					a.ghExportEncoding.Set(string(expRes.KeyEncoding))
					a.modalExportGitHubResult.Set(expRes)
					a.modalExportGitHubOpen.Set(true)
				})
				return nil
			}, func(err error) {
				if err != nil {
					a.ghExportFormErr.Set(err.Error())
					a.toastError(err)
				}
			})
		})
	})
}

func maskSecretValue(val string, show bool) string {
	if show {
		if len(val) > 96 {
			return val[:96] + "…"
		}
		return val
	}
	return "••••••••••••"
}

func (a *App) renderExportGitHubResultView(res *app.ExportForGitHubResult) {
	show := a.ghExportShowSecret.Get()
	tab := a.ghExportSnippetTab.Get()
	lang := a.lang.Get()
	enc := res.KeyEncoding
	if enc == "" {
		enc = app.GitHubEncodingArmor
	}
	isArmor := enc == app.GitHubEncodingArmor

	switchEncoding := func(target app.GitHubKeyEncoding) {
		cur := a.modalExportGitHubResult.Peek()
		if cur == nil {
			return
		}
		curEnc := cur.KeyEncoding
		if curEnc == "" {
			curEnc = app.GitHubEncodingArmor
		}
		if curEnc == target {
			return
		}
		nextRes, err := cur.WithEncoding(target)
		if err != nil {
			a.ghExportFormErr.Set(err.Error())
			a.toastError(err)
			return
		}
		a.ghExportFormErr.Set("")
		a.ghExportEncoding.Set(string(target))
		a.modalExportGitHubResult.Set(nextRes)
		cur.Zeroize()
	}

	// Pinned Header
	mui.Row().Style(s.Gap(8), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Width(s.Fill), s.NoShrink(true)).Children(func() {
		mui.Row().Style(s.Gap(8), s.Align(s.Center), s.Grow(1), s.MinWidth(0)).Children(func() {
			mui.Icon(lucide.ShieldCheck()).Style(stIcon18, s.TextColor(colorSuccessFg))
			mui.Text(a.tr("modal.export_github.result_title")).Style(stTitleLG)
		})
		toggleKey := "modal.export_github.show_secret"
		if show {
			toggleKey = "modal.export_github.hide_secret"
		}
		mui.Button(a.tr(toggleKey)).Style(s.FontSize(12), s.Padding(5, 10)).OnClick(func() {
			a.ghExportShowSecret.Set(!a.ghExportShowSecret.Peek())
		})
	})

	// Pinned Error Banner (e.g. if instant encoding switch fails)
	if errMsg := a.ghExportFormErr.Get(); errMsg != "" {
		mui.Row().Style(stBannerDanger, s.Width(s.Fill), s.NoShrink(true)).Children(func() {
			mui.Text(errMsg).Style(s.FontSize(12), s.Grow(1))
		})
	}

	// Scrollable Body
	mui.ScrollView().Style(s.Grow(1), s.MinHeight(0), s.MaxHeight(370), s.Width(s.Fill)).Children(func() {
		mui.Column().Style(s.Gap(12), s.Width(s.Fill), s.Padding(0, 8, 0, 0)).Children(func() {
			// Instant one-click encoding toggle bar (re-packages without re-exporting / re-prompting)
			mui.Row().Style(s.Gap(6), s.Wrap(true), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ghChipButton(a.tr("modal.export_github.encoding.toggle_armor"), isArmor, func() {
					switchEncoding(app.GitHubEncodingArmor)
				})
				ghChipButton(a.tr("modal.export_github.encoding.toggle_base64"), !isArmor, func() {
					switchEncoding(app.GitHubEncodingBase64)
				})
			})

			// Security badge row
			mui.Row().Style(s.Gap(6), s.Wrap(true), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				if res.PrimaryStripped {
					uiPill(a.tr("modal.export_github.badge_stripped"), toneSuccess)
				}
				if isArmor {
					uiPill(a.tr("modal.export_github.encoding.badge_armor"), toneAccent)
				} else {
					uiPill(a.tr("modal.export_github.encoding.badge_base64"), toneMuted)
				}
				if res.KeyVersion == 6 {
					uiPill("v6", toneAccent)
				} else {
					uiPill("v4", toneMuted)
				}
				if res.PostQuantum {
					uiPill(a.tr("keys.badge.pqc"), toneAccent)
				}
				for _, sk := range res.ExportedSubkeys {
					uiPill(fmt.Sprintf("%s (%s)", subkeyDisplayID(sk), sk.Capabilities), toneMuted)
				}
			})

			// Warnings callout
			if len(res.Warnings) > 0 {
				mui.Column().Style(stBannerWarning, s.Direction(s.Vertical), s.Align(s.Start), s.Gap(4), s.Width(s.Fill)).Children(func() {
					for _, w := range res.Warnings {
						mui.Text(w).Style(s.FontSize(12))
					}
				})
			}

			// Secret 1: Stripped private key (raw ASCII Armor or Base64)
			mui.Column().Style(stSubCard, s.Width(s.Fill)).Children(func() {
				mui.Row().Style(s.Gap(8), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Width(s.Fill)).Children(func() {
					mui.Row().Style(s.Gap(6), s.Align(s.Center), s.Wrap(true)).Children(func() {
						mui.Text(res.KeySecretName).Style(s.Font("monospace"), s.FontSize(12), s.FontWeight(s.Semibold))
						uiPill(i18n.Tf(lang, "modal.export_github.len_chars", len(res.KeySecretValue)), toneMuted)
					})
					mui.Button(a.tr("modal.export_github.copy_key_secret")).
						Style(s.FontSize(12), s.Padding(4, 10)).
						OnClick(func() { a.CopyConcealed(res.KeySecretValue) })
				})
				hintKey := "modal.export_github.encoding.hint_armor"
				if !isArmor {
					hintKey = "modal.export_github.encoding.hint_base64"
				}
				mui.Text(a.tr(hintKey)).Style(stSmall)
				keyTruncated := show && len(res.KeySecretValue) > 96
				keyPreview := mui.Text(maskSecretValue(res.KeySecretValue, show)).Style(stMonoBlock, s.Width(s.Fill))
				if keyTruncated {
					mui.Text(a.tr("modal.export_github.preview_truncated")).Style(stSmall)
				} else {
					keyPreview.Selectable()
				}
			})

			// Secret 2: Export passphrase
			mui.Column().Style(stSubCard, s.Width(s.Fill)).Children(func() {
				mui.Row().Style(s.Gap(8), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Width(s.Fill)).Children(func() {
					mui.Row().Style(s.Gap(6), s.Align(s.Center), s.Wrap(true)).Children(func() {
						mui.Text(res.PassphraseSecretName).Style(s.Font("monospace"), s.FontSize(12), s.FontWeight(s.Semibold))
						if res.PassphraseAutoGenerated {
							uiPill(a.tr("modal.export_github.pass_auto_badge"), toneSuccess)
						} else {
							uiPill(a.tr("modal.export_github.pass_custom_badge"), toneWarning)
						}
					})
					mui.Button(a.tr("modal.export_github.copy_pass_secret")).
						Style(s.FontSize(12), s.Padding(4, 10)).
						OnClick(func() { a.CopyConcealed(res.PassphraseSecretValue) })
				})
				passTruncated := show && len(res.PassphraseSecretValue) > 96
				passPreview := mui.Text(maskSecretValue(res.PassphraseSecretValue, show)).Style(stMonoBlock, s.Width(s.Fill))
				if passTruncated {
					mui.Text(a.tr("modal.export_github.preview_truncated")).Style(stSmall)
				} else {
					passPreview.Selectable()
				}
			})

			// Non-secret variables
			uiFormField(a.tr("modal.export_github.vars_title"), func() {
				mui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
					mui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						mui.Text(fmt.Sprintf("%s=%s", res.FingerprintVarName, res.PrimaryFingerprint)).
							Style(stMonoBlock, s.Grow(1), s.FontSize(11)).Selectable()
						mui.Button(a.tr("common.copy")).
							Style(s.FontSize(11), s.Padding(4, 8)).
							OnClick(func() { a.CopyConcealed(res.PrimaryFingerprint) })
					})
					if res.SubkeyIDValue != "" {
						mui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
							mui.Text(fmt.Sprintf("%s=%s", res.SubkeyVarName, res.SubkeyIDValue)).
								Style(stMonoBlock, s.Grow(1), s.FontSize(11)).Selectable()
							mui.Button(a.tr("common.copy")).
								Style(s.FontSize(11), s.Padding(4, 8)).
								OnClick(func() { a.CopyConcealed(res.SubkeyIDValue) })
						})
					}
				})
			})

			// Snippet preview section with tab toggle
			uiFormField(a.tr("modal.export_github.snippet.label"), func() {
				mui.Column().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
					mui.Row().Style(s.Gap(6), s.Wrap(true), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Width(s.Fill)).Children(func() {
						mui.Row().Style(s.Gap(6)).Children(func() {
							ghChipButton(a.tr("modal.export_github.tab.yaml"), tab != "gh", func() {
								a.ghExportSnippetTab.Set("yaml")
							})
							ghChipButton(a.tr("modal.export_github.tab.gh"), tab == "gh", func() {
								a.ghExportSnippetTab.Set("gh")
							})
						})
						mui.Row().Style(s.Gap(6), s.Wrap(true), s.Align(s.Center)).Children(func() {
							if tab == "gh" {
								mui.Button(a.tr("modal.export_github.copy_gh")).
									Style(s.FontSize(11), s.Padding(4, 8)).
									OnClick(func() { a.CopyConcealed(res.GHCLIScript) })
							} else {
								mui.Button(a.tr("modal.export_github.copy_yaml")).
									Style(s.FontSize(11), s.Padding(4, 8)).
									OnClick(func() { a.CopyConcealed(res.WorkflowYAML) })
							}
							if isArmor {
								mui.Button(a.tr("modal.export_github.save_asc")).
									Style(s.FontSize(11), s.Padding(4, 8)).
									OnClick(func() { a.saveGitHubAscFile() })
							}
							mui.Button(a.tr("modal.export_github.save_env")).
								Style(s.FontSize(11), s.Padding(4, 8)).
								OnClick(func() { a.saveGitHubEnvFile(nil, "") })
						})
					})
					snippet := res.WorkflowYAML
					if tab == "gh" {
						snippet = res.GHCLIScript
					}
					mui.Text(snippet).Style(stMonoBlock, s.Width(s.Fill), s.FontSize(11)).Selectable()
				})
			})
		})
	})

	// Pinned Footer
	mui.Row().Style(s.Gap(8), s.Justify(s.End), s.Width(s.Fill), s.NoShrink(true)).Children(func() {
		mui.Button(a.tr("modal.export_github.reconfigure")).OnClick(func() {
			if prev := a.modalExportGitHubResult.Peek(); prev != nil {
				prev.Zeroize()
			}
			a.ghExportFormErr.Set("")
			a.ghExportShowSecret.Set(false)
			a.modalExportGitHubResult.Set(nil)
		})
		mui.PrimaryButton(a.tr("modal.export_github.done_clear")).OnClick(func() {
			a.clearExportGitHubSecrets()
			a.modalExportGitHubOpen.Set(false)
		})
	})
}

func (a *App) saveGitHubAscFile() {
	if a.hooks.SaveDialog == nil {
		a.toastInfo(a.t("common.no_dialog_support"))
		return
	}
	a.saveFileDialog(mygo.SaveDialogOptions{
		Title:       a.t("modal.export_github.save_asc"),
		DefaultPath: "mygo-gpg-ci.asc",
		Filters:     []mygo.FileFilter{{Name: "OpenPGP Armored Key", Extensions: []string{"asc"}}},
	}, func(dest string) {
		var data []byte
		if cur := a.modalExportGitHubResult.Peek(); cur != nil {
			if len(cur.KeyArmoredBytes) > 0 {
				data = slices.Clone(cur.KeyArmoredBytes)
			} else if cur.KeyArmored != "" {
				data = []byte(cur.KeyArmored)
			}
		}
		if len(data) == 0 {
			return
		}
		handedOff := false
		defer func() {
			if !handedOff {
				crypto.ZeroBytes(data)
			}
		}()
		handedOff = a.runAsync("modal.export_github.save_asc", func(_ context.Context, _ func(func())) error {
			defer crypto.ZeroBytes(data)
			_, err := fsutil.WriteFileAtomic(dest, data, 0o600)
			return err
		}, func(err error) {
			if err != nil {
				a.toastError(err)
				return
			}
			a.toastInfo(a.tf("modal.export_github.asc_saved", dest))
		})
		if !handedOff {
			a.toastInfo(a.t("toolbar.busy"))
		}
	})
}

func (a *App) saveGitHubEnvFile(raw []byte, fallback string) {
	if a.hooks.SaveDialog == nil {
		a.toastInfo(a.t("common.no_dialog_support"))
		return
	}
	a.saveFileDialog(mygo.SaveDialogOptions{
		Title:       a.t("modal.export_github.save_env"),
		DefaultPath: "mygo-gpg-ci.env",
		Filters:     []mygo.FileFilter{{Name: "Environment File", Extensions: []string{"env"}}},
	}, func(dest string) {
		var data []byte
		if cur := a.modalExportGitHubResult.Peek(); cur != nil {
			if len(cur.EnvFileBytes) > 0 {
				data = slices.Clone(cur.EnvFileBytes)
			} else if cur.EnvFileContent != "" {
				data = []byte(cur.EnvFileContent)
			}
		}
		if len(data) == 0 {
			if len(raw) > 0 {
				data = slices.Clone(raw)
			} else if fallback != "" {
				data = []byte(fallback)
			}
		}
		if len(data) == 0 {
			return
		}
		handedOff := false
		defer func() {
			if !handedOff {
				crypto.ZeroBytes(data)
			}
		}()
		handedOff = a.runAsync("modal.export_github.save_env", func(_ context.Context, _ func(func())) error {
			defer crypto.ZeroBytes(data)
			_, err := fsutil.WriteFileAtomic(dest, data, 0o600)
			return err
		}, func(err error) {
			if err != nil {
				a.toastError(err)
				return
			}
			a.toastInfo(a.tf("modal.export_github.env_saved", dest))
		})
		if !handedOff {
			a.toastInfo(a.t("toolbar.busy"))
		}
	})
}

func formatRecoveryKitBytes(title, username, totpSecret, totpURL, offlineKey string, codes []string) []byte {
	const (
		header     = "=== mygo-gpg Recovery Kit ===\n"
		typePrefix = "Type: "
		userPrefix = "Username: "
		genPrefix  = "Generated: "
		notice     = "Store this file offline in a secure location.\n\n"
		totpHdr    = "TOTP Base32 Secret:\n"
		totpURLHdr = "TOTP Provisioning URL:\n"
		offlineHdr = "Offline Recovery Key:\n"
		codesHdr   = "One-Time Recovery Codes:\n"
	)
	generated := time.Now().UTC().Format(time.RFC3339)

	total := len(header) + len(genPrefix) + len(generated) + 1 + len(notice)
	if title != "" {
		total += len(typePrefix) + len(title) + 1
	}
	if username != "" {
		total += len(userPrefix) + len(username) + 1
	}
	if totpSecret != "" {
		total += len(totpHdr) + len(totpSecret) + 2
	}
	if totpURL != "" {
		total += len(totpURLHdr) + len(totpURL) + 2
	}
	if offlineKey != "" {
		total += len(offlineHdr) + len(offlineKey) + 2
	}
	if len(codes) > 0 {
		total += len(codesHdr)
		for _, c := range codes {
			total += len(c) + 1
		}
	}

	out := make([]byte, 0, total)
	out = append(out, header...)
	if title != "" {
		out = append(out, typePrefix...)
		out = append(out, title...)
		out = append(out, '\n')
	}
	if username != "" {
		out = append(out, userPrefix...)
		out = append(out, username...)
		out = append(out, '\n')
	}
	out = append(out, genPrefix...)
	out = append(out, generated...)
	out = append(out, '\n')
	out = append(out, notice...)
	if totpSecret != "" {
		out = append(out, totpHdr...)
		out = append(out, totpSecret...)
		out = append(out, '\n', '\n')
	}
	if totpURL != "" {
		out = append(out, totpURLHdr...)
		out = append(out, totpURL...)
		out = append(out, '\n', '\n')
	}
	if offlineKey != "" {
		out = append(out, offlineHdr...)
		out = append(out, offlineKey...)
		out = append(out, '\n', '\n')
	}
	if len(codes) > 0 {
		out = append(out, codesHdr...)
		for _, c := range codes {
			out = append(out, c...)
			out = append(out, '\n')
		}
	}
	return out
}

func (a *App) saveRecoveryKitFile(defaultName, title, username, totpSecret, totpURL, offlineKey string, codes []string) {
	if a.hooks.SaveDialog == nil {
		a.toastInfo(a.t("common.no_dialog_support"))
		return
	}
	a.saveFileDialog(mygo.SaveDialogOptions{
		Title:       a.t("modal.init.save_kit"),
		DefaultPath: defaultName,
		Filters:     []mygo.FileFilter{{Name: "Text File", Extensions: []string{"txt"}}},
	}, func(dest string) {
		data := formatRecoveryKitBytes(title, username, totpSecret, totpURL, offlineKey, codes)
		if len(data) == 0 {
			return
		}
		handedOff := false
		defer func() {
			if !handedOff {
				crypto.ZeroBytes(data)
			}
		}()
		handedOff = a.runAsync("modal.init.save_kit", func(_ context.Context, _ func(func())) error {
			defer crypto.ZeroBytes(data)
			_, err := fsutil.WriteFileAtomic(dest, data, 0o600)
			return err
		}, func(err error) {
			if err != nil {
				a.toastError(err)
				return
			}
			a.toastInfo(a.tf("modal.init.kit_saved", dest))
		})
		if !handedOff {
			a.toastInfo(a.t("toolbar.busy"))
		}
	})
}

func (a *App) renderRotateSubkeyModal() {
	mui.DialogFor(a.modalRotateSubMode, func(mode string, panel mui.Element) {
		titleKey := "modal.rot_sub.title_sign"
		if mode == "encrypt" {
			titleKey = "modal.rot_sub.title_enc"
		}
		panel.Label(a.tr(titleKey)).Style(s.Width(480), s.Padding(22), s.Gap(12), s.Radius(14))

		presetOpts, initPreset := rotatePresetOptionsForKey(a.selectedKeyPeek())
		preset := mui.NewSignal(initPreset)
		days := mui.NewSignal("365")
		keyPass := mui.NewSignal("")
		formErr := mui.NewSignal("")
		mui.OnCleanup(func() { keyPass.Set("") })

		mui.Text(a.tr(titleKey)).Style(stTitleLG)
		mui.Show(func() bool { return formErr.Get() != "" }, func() {
			mui.Row().Style(stBannerDanger).Children(func() { mui.Text(formErr).Style(s.FontSize(12)) })
		})
		mui.SelectNamed(preset, presetOpts, func(v string) string {
			return i18n.T(a.lang.Get(), presetLabelKey(v))
		}).Label(a.tr("modal.genkey.preset")).Style(s.Width(s.Fill))
		uiFormField(a.tr("modal.rot_sub.expire_days"), func() {
			mui.TextInput(days).Label(a.tr("modal.rot_sub.expire_days")).Style(s.Width(s.Fill))
		})
		uiFormField(a.tr("crypto.key_pass"), func() {
			mui.TextInput(keyPass).Password(true).Label(a.tr("crypto.key_pass")).Style(s.Width(s.Fill))
		})
		mui.Row().Style(s.Gap(8), s.Justify(s.End), s.Width(s.Fill)).Children(func() {
			mui.Button(a.tr("common.cancel")).Disabled(a.busy).OnClick(func() { a.modalRotateSubMode.Set("") })
			mui.PrimaryButton(a.tr("modal.rot_sub.submit")).Disabled(a.busy).OnClick(func() {
				d, err := a.parseIntInRange(days.Peek(), "modal.rot_sub.expire_days", 1, 3650)
				if err != nil {
					formErr.Set(err.Error())
					return
				}
				formErr.Set("")
				fpr := a.selectedKeyFpr.Peek()
				pr := pgp.KeyPreset(preset.Peek())
				kp := keyPass.Peek()
				dur := time.Duration(d) * 24 * time.Hour
				a.runAsync(titleKey, func(ctx context.Context, post func(func())) error {
					var err error
					if mode == "encrypt" {
						_, err = a.svc.RotateEncryptionSubkey(ctx, fpr, pr, dur, kp)
					} else {
						_, err = a.svc.RotateSigningSubkey(ctx, fpr, pr, dur, kp)
					}
					if err != nil {
						return err
					}
					post(func() {
						keyPass.Set("")
						a.modalRotateSubMode.Set("")
					})
					return nil
				}, func(err error) {
					if err != nil {
						formErr.Set(err.Error())
						a.toastError(err)
					}
				})
			})
		})
	})
}

func (a *App) renderRevokeSubkeyModal() {
	mui.DialogFor(a.modalRevokeSubFpr, func(subFpr string, panel mui.Element) {
		panel.Label(a.tr("modal.rev_sub.title")).Style(s.Width(460), s.Padding(22), s.Gap(12), s.Radius(14))

		reason := mui.NewSignal("superseded")
		desc := mui.NewSignal("Rotated via mygo-gpg")
		keyPass := mui.NewSignal("")
		mui.OnCleanup(func() { keyPass.Set("") })

		mui.Text(a.tr("modal.rev_sub.title")).Style(stTitleLG)
		mui.Text(formatFingerprint(subFpr)).Style(stMonoBlock)
		mui.Select(reason, []string{"superseded", "compromised", "retired", "unspecified"}).
			Label(a.tr("modal.rev_sub.reason")).Style(s.Width(s.Fill))
		uiFormField(a.tr("modal.rev_sub.desc"), func() {
			mui.TextInput(desc).Label(a.tr("modal.rev_sub.desc")).Style(s.Width(s.Fill))
		})
		uiFormField(a.tr("crypto.key_pass"), func() {
			mui.TextInput(keyPass).Password(true).Label(a.tr("crypto.key_pass")).Style(s.Width(s.Fill))
		})
		mui.Row().Style(s.Gap(8), s.Justify(s.End), s.Width(s.Fill)).Children(func() {
			mui.Button(a.tr("common.cancel")).Disabled(a.busy).OnClick(func() { a.modalRevokeSubFpr.Set("") })
			mui.Button(a.tr("modal.rev_sub.submit")).Style(stDangerBtn).Disabled(a.busy).OnClick(func() {
				keyFpr := a.selectedKeyFpr.Peek()
				r := reason.Peek()
				d := desc.Peek()
				kp := keyPass.Peek()
				a.runAsync("modal.rev_sub.submit", func(ctx context.Context, post func(func())) error {
					if _, err := a.svc.RevokeSubkey(ctx, keyFpr, subFpr, r, d, kp); err != nil {
						return err
					}
					post(func() {
						keyPass.Set("")
						a.modalRevokeSubFpr.Set("")
					})
					return nil
				}, nil)
			})
		})
	})
}

func (a *App) renderRemoveHWSlotModal() {
	mui.DialogFor(a.modalRemoveHWSlotID, func(slotID string, panel mui.Element) {
		panel.Label(a.tr("modal.rm_hw.title")).Style(s.Width(480), s.Padding(22), s.Gap(12), s.Radius(14))

		compromised := mui.NewSignal(false)
		curPass := mui.NewSignal("")
		formErr := mui.NewSignal("")
		mui.OnCleanup(func() { curPass.Set("") })

		mui.Text(a.tr("modal.rm_hw.title")).Style(stTitleLG)
		mui.Text(slotID).Style(stMonoBlock)
		mui.Show(func() bool { return formErr.Get() != "" }, func() {
			mui.Row().Style(stBannerDanger).Children(func() { mui.Text(formErr).Style(s.FontSize(12)) })
		})
		uiCheckboxRow(compromised, a.tr("modal.rm_hw.compromised"))
		mui.Show(compromised, func() {
			uiFormField(a.tr("modal.rm_hw.cur_pass"), func() {
				mui.TextInput(curPass).Password(true).Label(a.tr("modal.rm_hw.cur_pass")).Style(s.Width(s.Fill))
			})
		})
		mui.Row().Style(s.Gap(8), s.Justify(s.End), s.Width(s.Fill)).Children(func() {
			mui.Button(a.tr("common.cancel")).Disabled(a.busy).OnClick(func() { a.modalRemoveHWSlotID.Set("") })
			mui.Button(a.tr("modal.rm_hw.submit")).Style(stDangerBtn).Disabled(a.busy).OnClick(func() {
				comp := compromised.Peek()
				pw := curPass.Peek()
				if comp && pw == "" {
					formErr.Set(a.t("modal.rotate_root.err_password_required"))
					return
				}
				formErr.Set("")
				a.runAsync("settings.hw.remove", func(ctx context.Context, post func(func())) error {
					newOffKey, _, err := a.svc.RemoveHardwareSlot(ctx, slotID, comp, pw)
					if err != nil {
						return err
					}
					post(func() {
						curPass.Set("")
						a.modalRemoveHWSlotID.Set("")
						if newOffKey != "" {
							a.recoveryOutTOTPSecret.Set("")
							a.recoveryOutTOTPURL.Set("")
							a.recoveryOutTOTPBitmap.Set(nil)
							a.recoveryOutCodes.Set(nil)
							a.recoveryOutOffline.Set(newOffKey)
							a.modalRecoveryOutOpen.Set(true)
						}
					})
					return nil
				}, func(err error) {
					if err != nil {
						formErr.Set(err.Error())
						a.toastError(err)
					}
				})
			})
		})
	})
}

func (a *App) renderFIDO2PINModal() {
	mui.Dialog(a.modalFIDO2PINOpen, func(panel mui.Element) {
		panel.Label(a.tr("modal.fido2_pin.title")).Style(s.Width(420), s.Padding(22), s.Gap(12), s.Radius(14))

		mui.OnCleanup(func() {
			a.fido2PINInput.Set("")
			a.resolveFIDO2PIN("", hwunlock.ErrUserCanceled)
		})

		mui.Row().Style(s.Gap(10), s.Align(s.Center)).Children(func() {
			mui.Icon(lucide.KeyRound()).Style(stIcon18, s.TextColor(s.Palette.Accent))
			mui.Text(a.tr("modal.fido2_pin.title")).Style(stTitleLG)
		})
		mui.Text(a.tr("modal.fido2_pin.desc")).Style(stMuted)

		uiFormField(a.tr("modal.fido2_pin.label"), func() {
			mui.TextInput(a.fido2PINInput).
				Password(true).
				Placeholder(a.tr("modal.fido2_pin.placeholder")).
				OnSubmit(func() { a.submitFIDO2PIN() }).
				Label(a.tr("modal.fido2_pin.label")).
				Style(s.Width(s.Fill))
		})

		mui.Row().Style(s.Gap(8), s.Justify(s.End), s.Width(s.Fill)).Children(func() {
			mui.Button(a.tr("common.cancel")).OnClick(func() { a.cancelFIDO2PIN() })
			mui.PrimaryButton(a.tr("modal.fido2_pin.submit")).
				Disabled(func() bool { return len(a.fido2PINInput.Get()) == 0 }).
				OnClick(func() { a.submitFIDO2PIN() })
		})
	})
}

func (a *App) renderChangePasswordModal() {
	mui.Dialog(a.modalChangePassOpen, func(panel mui.Element) {
		panel.Label(a.tr("modal.chpass.title")).Style(s.Width(460), s.Padding(22), s.Gap(12), s.Radius(14))

		curPwd := mui.NewSignal("")
		newPwd1 := mui.NewSignal("")
		newPwd2 := mui.NewSignal("")
		rotRK := mui.NewSignal(false)
		formErr := mui.NewSignal("")
		mui.OnCleanup(func() {
			curPwd.Set("")
			newPwd1.Set("")
			newPwd2.Set("")
		})

		mui.Text(a.tr("modal.chpass.title")).Style(stTitleLG)
		mui.Show(func() bool { return formErr.Get() != "" }, func() {
			mui.Row().Style(stBannerDanger).Children(func() { mui.Text(formErr).Style(s.FontSize(12)) })
		})
		uiFormField(a.tr("modal.chpass.current"), func() {
			mui.TextInput(curPwd).Password(true).Label(a.tr("modal.chpass.current")).Style(s.Width(s.Fill))
		})
		uiFormField(a.tr("modal.chpass.new1"), func() {
			mui.TextInput(newPwd1).Password(true).Label(a.tr("modal.chpass.new1")).Style(s.Width(s.Fill))
		})
		uiFormField(a.tr("modal.chpass.new2"), func() {
			mui.TextInput(newPwd2).Password(true).Label(a.tr("modal.chpass.new2")).Style(s.Width(s.Fill))
		})
		uiCheckboxRow(rotRK, a.tr("modal.chpass.rotate_rk"))
		mui.Row().Style(s.Gap(8), s.Justify(s.End), s.Width(s.Fill)).Children(func() {
			mui.Button(a.tr("common.cancel")).Disabled(a.busy).OnClick(func() { a.modalChangePassOpen.Set(false) })
			mui.PrimaryButton(a.tr("modal.chpass.submit")).Disabled(a.busy).OnClick(func() {
				if newPwd1.Peek() != newPwd2.Peek() {
					formErr.Set(a.t("modal.init.pass_mismatch"))
					return
				}
				c := curPwd.Peek()
				n := newPwd1.Peek()
				rk := rotRK.Peek()
				a.runAsync("modal.chpass.submit", func(ctx context.Context, post func(func())) error {
					newRecKey, _, err := a.svc.ChangePassword(ctx, c, n, rk, "")
					if err != nil {
						return err
					}
					post(func() {
						curPwd.Set("")
						newPwd1.Set("")
						newPwd2.Set("")
						a.modalChangePassOpen.Set(false)
						if newRecKey != "" {
							a.recoveryOutTOTPSecret.Set("")
							a.recoveryOutTOTPURL.Set("")
							a.recoveryOutTOTPBitmap.Set(nil)
							a.recoveryOutCodes.Set(nil)
							a.recoveryOutOffline.Set(newRecKey)
							a.modalRecoveryOutOpen.Set(true)
						}
					})
					return nil
				}, func(err error) {
					if err != nil {
						formErr.Set(err.Error())
						a.toastError(err)
					}
				})
			})
		})
	})
}

func (a *App) renderRotateTOTPModal() {
	mui.Dialog(a.modalRotateTOTPOpen, func(panel mui.Element) {
		panel.Label(a.tr("modal.totp.title")).Style(s.Width(480), s.Padding(22), s.Gap(12), s.Radius(14))

		verifyCode := mui.NewSignal("")
		mui.OnCleanup(func() {
			verifyCode.Set("")
			a.clearPendingTOTP()
		})

		mui.Text(a.tr("modal.totp.title")).Style(stTitleLG)
		mui.Text(a.tr("modal.totp.step1_desc")).Style(stMuted)

		mui.Dynamic(func() {
			p := a.pendingTOTP.Get()
			if p == nil {
				return
			}
			if bmp := a.pendingTOTPBitmap.Get(); bmp != nil {
				mui.Row().Style(s.Justify(s.Center), s.Padding(6, 0)).Children(func() {
					mui.Box().Style(s.Padding(8), s.Radius(10), s.Background(s.Hex("#ffffff"))).Children(func() {
						mui.Image(bmp).Style(s.Width(176), s.Height(176))
					})
				})
			}
			uiFormField(a.tr("modal.init.totp_secret"), func() {
				mui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
					mui.Text(p.Secret).Style(stMonoBlock, s.Grow(1)).Selectable()
					mui.Button(a.tr("common.copy")).OnClick(func() { a.CopyConcealed(p.Secret) })
				})
			})
		})

		uiFormField(a.tr("modal.totp.verify_code"), func() {
			mui.OneTimeCodeInput(verifyCode).Length(6).Label(a.tr("modal.totp.verify_code"))
		})

		mui.Row().Style(s.Gap(8), s.Justify(s.End), s.Width(s.Fill)).Children(func() {
			mui.Button(a.tr("common.cancel")).Disabled(a.busy).OnClick(func() {
				a.clearPendingTOTP()
				a.modalRotateTOTPOpen.Set(false)
			})
			mui.PrimaryButton(a.tr("modal.totp.commit")).Disabled(a.busy).OnClick(func() {
				p := a.pendingTOTP.Peek()
				if p == nil {
					return
				}
				code := strings.TrimSpace(verifyCode.Peek())
				a.runAsync("modal.totp.commit", func(ctx context.Context, post func(func())) error {
					if err := a.svc.CommitRotateTOTP(ctx, p.ExpectedCommitSeq, p.Secret, code); err != nil {
						return err
					}
					post(func() {
						verifyCode.Set("")
						a.clearPendingTOTP()
						a.modalRotateTOTPOpen.Set(false)
						a.toastInfo(a.t("common.done"))
					})
					return nil
				}, nil)
			})
		})
	})
}

func (a *App) renderRecoveryOutputModal() {
	mui.Dialog(a.modalRecoveryOutOpen, func(panel mui.Element) {
		panel.Label(a.tr("modal.init.recovery_codes")).Style(s.Width(500), s.MaxHeight(520), s.Padding(22), s.Gap(12), s.Radius(14))

		mui.OnCleanup(func() {
			a.clearRecoveryOutputSecrets()
		})

		mui.Text(a.tr("modal.init.done_title")).Style(stTitleLG, s.NoShrink(true))
		mui.ScrollView().Style(s.MaxHeight(480), s.Width(s.Fill), s.MinHeight(0)).Children(func() {
			mui.Column().Style(s.Gap(12), s.Width(s.Fill), s.Padding(0, 8, 0, 0)).Children(func() {
				mui.Row().Style(stBannerWarning).Children(func() {
					mui.Icon(lucide.AlertTriangle()).Style(stIcon16)
					mui.Text(a.tr("modal.init.done_warn")).Style(s.FontSize(12), s.Grow(1))
				})
				mui.Dynamic(func() {
					sec := a.recoveryOutTOTPSecret.Get()
					totpURL := a.recoveryOutTOTPURL.Get()
					if sec != "" || totpURL != "" {
						if bmp := a.recoveryOutTOTPBitmap.Get(); bmp != nil {
							mui.Row().Style(s.Justify(s.Center), s.Padding(6, 0)).Children(func() {
								mui.Box().Style(s.Padding(8), s.Radius(10), s.Background(s.Hex("#ffffff"))).Children(func() {
									mui.Image(bmp).Style(s.Width(176), s.Height(176))
								})
							})
						}
						if sec != "" {
							uiFormField(a.tr("modal.init.totp_secret"), func() {
								mui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
									mui.Text(sec).Style(stMonoBlock, s.Grow(1)).Selectable()
									mui.Button(a.tr("common.copy")).OnClick(func() { a.CopyConcealed(sec) })
								})
							})
						}
					}
					if off := a.recoveryOutOffline.Get(); off != "" {
						uiFormField(a.tr("modal.init.offline_key"), func() {
							mui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
								mui.Text(off).Style(stMonoBlock, s.Grow(1)).Selectable()
								mui.Button(a.tr("common.copy")).OnClick(func() { a.CopyConcealed(off) })
							})
						})
					}
					if codes := a.recoveryOutCodes.Get(); len(codes) > 0 {
						joined := strings.Join(codes, "\n")
						uiFormField(a.tr("modal.init.recovery_codes"), func() {
							mui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
								mui.Text(joined).Style(stMonoBlock, s.Width(s.Fill)).Selectable()
								mui.Button(a.tr("common.copy_concealed")).OnClick(func() { a.CopyConcealed(joined) })
							})
						})
					}
				})
			})
		})
		mui.Row().Style(s.Justify(s.End), s.Width(s.Fill), s.NoShrink(true)).Children(func() {
			mui.PrimaryButton(a.tr("common.done")).OnClick(func() {
				a.clearRecoveryOutputSecrets()
				a.modalRecoveryOutOpen.Set(false)
			})
		})
	})
}

func (a *App) renderRecoverModal() {
	mui.Dialog(a.modalOfflineRecOpen, func(panel mui.Element) {
		panel.Label(a.tr("modal.recover.title")).Style(s.Width(540), s.MaxWidth(600), s.MaxHeight(520), s.Padding(20), s.Gap(10), s.Radius(14))

		mui.OnCleanup(func() {
			a.clearRecoverDrafts()
		})

		mui.Dynamic(func() {
			st := a.status.Get()
			mode := a.recoverMode.Get()
			if mode != "hardware" && mode != "password_totp" && mode != "offline" {
				mode = "offline"
			}
			hwDisabled := st != nil && st.Index != nil && st.Index.Settings.DisableHardwareRecovery
			hwSlots := hardwareRecoverySlots(st)
			curSlotID := a.recoverHWSlotID.Get()
			if len(hwSlots) > 0 {
				matched := false
				for _, sl := range hwSlots {
					if sl.SlotID == curSlotID {
						matched = true
						break
					}
				}
				if !matched {
					curSlotID = hwSlots[0].SlotID
				}
			}
			hwAction := a.recoverHWAction.Get()
			if hwAction != "totp_only" {
				hwAction = "reset_password"
			}

			// Pinned Header
			mui.Column().Style(s.Gap(8), s.Width(s.Fill), s.NoShrink(true)).Children(func() {
				mui.Text(a.tr("modal.recover.title")).Style(stTitleLG)
				mui.Row().Style(s.Gap(6), s.Wrap(true), s.Width(s.Fill)).Children(func() {
					ghChipButton(a.tr("modal.recover.mode.hardware"), mode == "hardware", func() {
						a.recoverFormErr.Set("")
						a.recoverMode.Set("hardware")
						if len(hwSlots) > 0 && a.recoverHWSlotID.Peek() == "" {
							a.recoverHWSlotID.Set(hwSlots[0].SlotID)
						}
					})
					ghChipButton(a.tr("modal.recover.mode.password_totp"), mode == "password_totp", func() {
						a.recoverFormErr.Set("")
						if a.recoverUsername.Peek() == "" && st != nil && st.Index != nil && st.Index.Username != "" {
							a.recoverUsername.Set(st.Index.Username)
						}
						a.recoverMode.Set("password_totp")
					})
					ghChipButton(a.tr("modal.recover.mode.offline"), mode == "offline", func() {
						a.recoverFormErr.Set("")
						a.recoverMode.Set("offline")
					})
				})
			})

			// Pinned Error Banner
			if errMsg := a.recoverFormErr.Get(); errMsg != "" {
				mui.Row().Style(stBannerDanger, s.Width(s.Fill), s.NoShrink(true)).Children(func() {
					mui.Icon(lucide.AlertTriangle()).Style(stIcon16)
					mui.Text(errMsg).Style(s.FontSize(12), s.Grow(1))
				})
			}

			// Scrollable Body
			mui.ScrollView().Style(s.Grow(1), s.MinHeight(0), s.MaxHeight(340), s.Width(s.Fill)).Children(func() {
				mui.Column().Style(s.Gap(12), s.Width(s.Fill), s.Padding(0, 8, 0, 0)).Children(func() {
					switch mode {
					case "hardware":
						if hwDisabled {
							mui.Row().Style(stBannerWarning, s.Width(s.Fill)).Children(func() {
								mui.Icon(lucide.ShieldAlert()).Style(stIcon16)
								mui.Text(a.tr("modal.recover.hw_disabled")).Style(s.FontSize(12), s.Grow(1))
							})
							return
						}
						if len(hwSlots) == 0 {
							mui.Row().Style(stBannerWarning, s.Width(s.Fill)).Children(func() {
								mui.Icon(lucide.Fingerprint()).Style(stIcon16)
								mui.Text(a.tr("modal.recover.hw_no_slots")).Style(s.FontSize(12), s.Grow(1))
							})
							return
						}
						if len(hwSlots) > 1 {
							uiFormField(a.tr("modal.recover.hw_slot_label"), func() {
								mui.Row().Style(s.Gap(6), s.Wrap(true), s.Width(s.Fill)).Children(func() {
									for _, item := range hwSlots {
										sl := item
										ghChipButton(sl.Label, curSlotID == sl.SlotID, func() {
											a.recoverHWSlotID.Set(sl.SlotID)
										})
									}
								})
							})
						}
						uiFormField(a.tr("modal.recover.hw_action_label"), func() {
							mui.Row().Style(s.Gap(6), s.Wrap(true), s.Width(s.Fill)).Children(func() {
								ghChipButton(a.tr("modal.recover.hw_action.reset_password"), hwAction == "reset_password", func() {
									a.recoverFormErr.Set("")
									a.recoverHWAction.Set("reset_password")
								})
								ghChipButton(a.tr("modal.recover.hw_action.totp_only"), hwAction == "totp_only", func() {
									a.recoverFormErr.Set("")
									a.recoverHWAction.Set("totp_only")
								})
							})
						})
						if hwAction == "reset_password" {
							uiFormField(a.tr("modal.offline.new_pass"), func() {
								mui.TextInput(a.recoverNewPwd1).Password(true).Label(a.tr("modal.offline.new_pass")).Style(s.Width(s.Fill))
							})
							uiFormField(a.tr("modal.offline.new_pass2"), func() {
								mui.TextInput(a.recoverNewPwd2).Password(true).Label(a.tr("modal.offline.new_pass2")).Style(s.Width(s.Fill))
							})
							uiCheckboxRow(a.recoverHWResetTOTP, a.tr("modal.recover.reset_totp"))
							mui.Row().Style(stBannerAccent, s.Width(s.Fill)).Children(func() {
								mui.Icon(lucide.Info()).Style(stIcon16)
								mui.Text(a.tr("modal.recover.hw_reset_pw_note")).Style(s.FontSize(12), s.Grow(1))
							})
						} else {
							mui.Row().Style(stBannerAccent, s.Width(s.Fill)).Children(func() {
								mui.Icon(lucide.Fingerprint()).Style(stIcon16)
								mui.Text(a.tr("modal.recover.hw_totp_only_note")).Style(s.FontSize(12), s.Grow(1))
							})
						}

					case "password_totp":
						mui.Text(a.tr("modal.recover.pw_totp_desc")).Style(stMuted)
						if st != nil && st.Index != nil && st.Index.Settings.HighSecurityPerOp {
							mui.Row().Style(stBannerAccent, s.Width(s.Fill)).Children(func() {
								mui.Icon(lucide.Fingerprint()).Style(stIcon16)
								mui.Text(a.tr("modal.recover.password_totp_highsec_hint")).Style(s.FontSize(12), s.Grow(1))
							})
						}
						uiFormField(a.tr("overview.unlock.username"), func() {
							mui.TextInput(a.recoverUsername).Label(a.tr("overview.unlock.username")).Style(s.Width(s.Fill))
						})
						uiFormField(a.tr("overview.unlock.password"), func() {
							mui.TextInput(a.recoverCurPass).Password(true).Label(a.tr("overview.unlock.password")).Style(s.Width(s.Fill))
						})
						uiFormField(a.tr("overview.unlock.recovery"), func() {
							mui.TextInput(a.recoverCode).Password(true).Placeholder("XXXX-XXXX-XXXX-XXXX").Label(a.tr("overview.unlock.recovery")).Style(s.Width(s.Fill), s.Font("monospace"))
						})

					default: // "offline"
						uiFormField(a.tr("modal.offline.key"), func() {
							mui.TextInput(a.recoverOffKey).Password(true).Label(a.tr("modal.offline.key")).Style(s.Width(s.Fill))
						})
						uiFormField(a.tr("modal.offline.new_pass"), func() {
							mui.TextInput(a.recoverNewPwd1).Password(true).Label(a.tr("modal.offline.new_pass")).Style(s.Width(s.Fill))
						})
						uiFormField(a.tr("modal.offline.new_pass2"), func() {
							mui.TextInput(a.recoverNewPwd2).Password(true).Label(a.tr("modal.offline.new_pass2")).Style(s.Width(s.Fill))
						})
						uiCheckboxRow(a.recoverOffRotateKey, a.tr("modal.recover.rotate_offline_key"))
						uiCheckboxRow(a.recoverOffResetTOTP, a.tr("modal.recover.reset_totp"))
					}
				})
			})

			// Pinned Footer
			submitKey := "modal.offline.submit"
			submitDisabled := a.busy.Get()
			switch mode {
			case "hardware":
				submitKey = "modal.recover.submit_hw"
				if hwDisabled || len(hwSlots) == 0 {
					submitDisabled = true
				}
			case "password_totp":
				submitKey = "modal.recover.submit_totp"
			}

			mui.Row().Style(s.Gap(8), s.Justify(s.End), s.Width(s.Fill), s.NoShrink(true)).Children(func() {
				mui.Button(a.tr("common.cancel")).Disabled(a.busy).OnClick(func() {
					a.clearRecoverDrafts()
					a.modalOfflineRecOpen.Set(false)
				})
				mui.PrimaryButton(a.tr(submitKey)).Disabled(submitDisabled).OnClick(func() {
					a.submitRecoverModal()
				})
			})
		})
	})
}

func (a *App) submitRecoverModal() {
	mode := a.recoverMode.Peek()
	if mode != "hardware" && mode != "password_totp" && mode != "offline" {
		mode = "offline"
	}
	a.recoverFormErr.Set("")

	showResult := func(res *vault.OfflineRecoveryResult) {
		qrBmp := decodeTOTPQRBitmap(res.NewTOTPURL)
		hasSecrets := res.NewTOTPSecret != "" || res.NewTOTPURL != "" || res.NewRecoveryKey != "" || len(res.NewRecoveryCodes) > 0
		a.clearRecoverDrafts()
		a.modalOfflineRecOpen.Set(false)
		if hasSecrets {
			a.recoveryOutTOTPSecret.Set(res.NewTOTPSecret)
			a.recoveryOutTOTPURL.Set(res.NewTOTPURL)
			a.recoveryOutTOTPBitmap.Set(qrBmp)
			a.recoveryOutCodes.Set(res.NewRecoveryCodes)
			a.recoveryOutOffline.Set(res.NewRecoveryKey)
			a.modalRecoveryOutOpen.Set(true)
		} else {
			a.toastInfo(a.t("modal.recover.success"))
		}
	}

	switch mode {
	case "hardware":
		st := a.status.Peek()
		if st != nil && st.Index != nil && st.Index.Settings.DisableHardwareRecovery {
			a.recoverFormErr.Set(a.t("modal.recover.hw_disabled"))
			return
		}
		hwSlots := hardwareRecoverySlots(st)
		if len(hwSlots) == 0 {
			a.recoverFormErr.Set(a.t("modal.recover.hw_no_slots"))
			return
		}
		slotID := a.recoverHWSlotID.Peek()
		if slotID == "" {
			slotID = hwSlots[0].SlotID
		}
		action := a.recoverHWAction.Peek()
		opts := vault.HardwareRecoveryOptions{
			SlotID: slotID,
		}
		if action == "totp_only" {
			opts.ResetPassword = false
			opts.NewPassword = ""
			opts.ResetTOTP = true
			opts.RotateRecoveryKey = false
		} else {
			np1 := a.recoverNewPwd1.Peek()
			np2 := a.recoverNewPwd2.Peek()
			if len(np1) < 12 {
				a.recoverFormErr.Set(a.t("modal.recover.new_pass_required"))
				return
			}
			if np1 != np2 {
				a.recoverFormErr.Set(a.t("modal.init.pass_mismatch"))
				return
			}
			opts.ResetPassword = true
			opts.NewPassword = np1
			opts.ResetTOTP = a.recoverHWResetTOTP.Peek()
			opts.RotateRecoveryKey = true
		}
		a.runAsync("modal.recover.submit_hw", func(ctx context.Context, post func(func())) error {
			res, err := a.svc.RecoverWithHardware(ctx, opts)
			if err != nil {
				return err
			}
			post(func() { showResult(res) })
			return nil
		}, func(err error) {
			if err != nil {
				a.recoverFormErr.Set(err.Error())
				a.toastError(err)
			}
		})

	case "password_totp":
		user := strings.TrimSpace(a.recoverUsername.Peek())
		pw := a.recoverCurPass.Peek()
		code := strings.TrimSpace(a.recoverCode.Peek())
		if pw == "" {
			a.recoverFormErr.Set(a.t("modal.recover.pw_required"))
			return
		}
		if code == "" {
			a.recoverFormErr.Set(a.t("modal.recover.code_required"))
			return
		}
		a.runAsync("modal.recover.submit_totp", func(ctx context.Context, post func(func())) error {
			res, err := a.svc.RecoverTOTPWithPassword(ctx, user, pw, code)
			if err != nil {
				return err
			}
			post(func() { showResult(res) })
			return nil
		}, func(err error) {
			if err != nil {
				a.recoverFormErr.Set(err.Error())
				a.toastError(err)
			}
		})

	default: // "offline"
		np1 := a.recoverNewPwd1.Peek()
		np2 := a.recoverNewPwd2.Peek()
		if np1 != np2 {
			a.recoverFormErr.Set(a.t("modal.init.pass_mismatch"))
			return
		}
		opts := vault.OfflineRecoveryOptions{
			OfflineRecoveryKey: strings.TrimSpace(a.recoverOffKey.Peek()),
			NewPassword:        np1,
			RotateRecoveryKey:  a.recoverOffRotateKey.Peek(),
			ResetTOTP:          a.recoverOffResetTOTP.Peek(),
		}
		a.runAsync("modal.offline.submit", func(ctx context.Context, post func(func())) error {
			res, err := a.svc.RecoverWithOfflineKey(ctx, opts)
			if err != nil {
				return err
			}
			post(func() { showResult(res) })
			return nil
		}, func(err error) {
			if err != nil {
				a.recoverFormErr.Set(err.Error())
				a.toastError(err)
			}
		})
	}
}

func (a *App) renderMigrateGPGToolsModal() {
	mui.Dialog(a.modalMigrateOpen, func(panel mui.Element) {
		panel.Label(a.tr("modal.migrate.title")).Style(s.Width(540), s.MaxHeight(520), s.Padding(22), s.Gap(12), s.Radius(14))

		legacyPath := mui.NewSignal("")
		oldPass := mui.NewSignal("")
		newPass := mui.NewSignal("")
		force := mui.NewSignal(false)
		mui.OnCleanup(func() {
			oldPass.Set("")
			newPass.Set("")
		})

		mui.Dynamic(func() {
			res := a.migrateResult.Get()
			if res != nil {
				mui.Text(a.tr("modal.init.done_title")).Style(stTitleLG, s.NoShrink(true))
				mui.ScrollView().Style(s.Grow(1), s.MinHeight(0), s.MaxHeight(340), s.Width(s.Fill)).Children(func() {
					mui.Column().Style(s.Gap(12), s.Width(s.Fill), s.Padding(0, 8, 0, 0)).Children(func() {
						mui.Text(func() string {
							return i18n.Tf(a.lang.Get(), "modal.migrate.result_summary", res.ImportedKeys, res.SecretKeys, res.Username)
						}).Style(stTitleMD)
						if len(res.DroppedUnsafeFiles) > 0 {
							mui.Row().Style(stBannerWarning).Children(func() {
								mui.Icon(lucide.ShieldAlert()).Style(stIcon16)
								mui.Text(i18n.Tf(a.lang.Get(), "modal.migrate.dropped_warn", len(res.DroppedUnsafeFiles), strings.Join(res.DroppedUnsafeFiles, ", "))).Style(s.FontSize(12), s.Grow(1))
							})
						}
						if res.NewTOTPSecret != "" || res.NewTOTPURL != "" {
							if bmp := a.migrateQRBitmap.Get(); bmp != nil {
								mui.Row().Style(s.Justify(s.Center), s.Padding(6, 0)).Children(func() {
									mui.Box().Style(s.Padding(8), s.Radius(10), s.Background(s.Hex("#ffffff"))).Children(func() {
										mui.Image(bmp).Style(s.Width(176), s.Height(176))
									})
								})
							}
							if res.NewTOTPSecret != "" {
								uiFormField(a.tr("modal.init.totp_secret"), func() {
									mui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
										mui.Text(res.NewTOTPSecret).Style(stMonoBlock, s.Grow(1)).Selectable()
										mui.Button(a.tr("common.copy")).OnClick(func() { a.CopyConcealed(res.NewTOTPSecret) })
									})
								})
							}
						}
						uiFormField(a.tr("modal.init.offline_key"), func() {
							mui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
								mui.Text(res.NewOfflineKey).Style(stMonoBlock, s.Grow(1)).Selectable()
								mui.Button(a.tr("common.copy")).OnClick(func() { a.CopyConcealed(res.NewOfflineKey) })
							})
						})
						uiFormField(a.tr("modal.init.recovery_codes"), func() {
							joined := strings.Join(res.NewRecoveryCodes, "\n")
							mui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
								mui.Text(joined).Style(stMonoBlock, s.Width(s.Fill)).Selectable()
								mui.Button(a.tr("common.copy_concealed")).OnClick(func() { a.CopyConcealed(joined) })
							})
						})
					})
				})
				mui.Column().Style(s.NoShrink(true), s.Width(s.Fill), s.Gap(8)).Children(func() {
					uiCheckboxRow(a.migrateResultAck, a.tr("modal.init.ack_saved"))
					mui.Row().Style(s.Gap(8), s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						mui.Button(a.tr("modal.init.save_kit")).OnClick(func() {
							a.saveRecoveryKitFile("mygo-gpg-migrated-recovery-kit.txt", "Migrated Vault Recovery Kit", res.Username, res.NewTOTPSecret, res.NewTOTPURL, res.NewOfflineKey, res.NewRecoveryCodes)
						})
						mui.PrimaryButton(a.tr("common.done")).
							Disabled(func() bool { return !a.migrateResultAck.Get() }).
							OnClick(func() {
								a.migrateResult.Set(nil)
								a.migrateQRBitmap.Set(nil)
								a.migrateResultAck.Set(false)
								a.modalMigrateOpen.Set(false)
							})
					})
				})
				return
			}

			mui.Text(a.tr("modal.migrate.title")).Style(stTitleLG, s.NoShrink(true))
			mui.ScrollView().Style(s.MaxHeight(480), s.Width(s.Fill), s.MinHeight(0)).Children(func() {
				mui.Column().Style(s.Gap(12), s.Width(s.Fill), s.Padding(0, 8, 0, 0)).Children(func() {
					uiFormField(a.tr("modal.migrate.file"), func() {
						mui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
							mui.TextInput(legacyPath).Label(a.tr("modal.migrate.file")).Style(s.Grow(1))
							mui.Button(a.tr("common.browse")).OnClick(func() {
								a.openFileDialog(mygo.OpenDialogOptions{
									Title:   a.t("modal.migrate.file"),
									Filters: []mygo.FileFilter{{Name: "Legacy gpgtools Backup", Extensions: []string{"gpgvault"}}},
								}, func(paths []string) { legacyPath.Set(paths[0]) })
							})
						})
					})
					uiFormField(a.tr("modal.migrate.old_pass"), func() {
						mui.TextInput(oldPass).Password(true).Label(a.tr("modal.migrate.old_pass")).Style(s.Width(s.Fill))
					})
					uiFormField(a.tr("modal.migrate.new_pass"), func() {
						mui.TextInput(newPass).Password(true).Label(a.tr("modal.migrate.new_pass")).Style(s.Width(s.Fill))
					})
					uiCheckboxRow(force, a.tr("modal.migrate.force"))
				})
			})
			mui.Row().Style(s.Gap(8), s.Justify(s.End), s.Width(s.Fill), s.NoShrink(true)).Children(func() {
				mui.Button(a.tr("common.cancel")).Disabled(a.busy).OnClick(func() { a.modalMigrateOpen.Set(false) })
				mui.PrimaryButton(a.tr("modal.migrate.submit")).Disabled(a.busy).OnClick(func() {
					opts := backup.MigrateGPGToolsOptions{
						LegacyBackupPath: strings.TrimSpace(legacyPath.Peek()),
						Password:         oldPass.Peek(),
						NewPassword:      newPass.Peek(),
						ForceOverwrite:   force.Peek(),
					}
					a.runAsync("modal.migrate.submit", func(ctx context.Context, post func(func())) error {
						res, err := a.svc.MigrateGPGToolsBackup(ctx, opts)
						if err != nil {
							return err
						}
						qrBmp := decodeTOTPQRBitmap(res.NewTOTPURL)
						post(func() {
							oldPass.Set("")
							newPass.Set("")
							a.scrubSensitiveUIState(true)
							a.migrateResultAck.Set(false)
							a.migrateQRBitmap.Set(qrBmp)
							a.migrateResult.Set(res)
							a.modalMigrateOpen.Set(true)
						})
						return nil
					}, nil)
				})
			})
		})
	})
}

func (a *App) renderProfileModal() {
	mui.DialogFor(a.modalProfileMode, func(mode string, panel mui.Element) {
		titleKey := "modal.profile.create_title"
		initName := ""
		if mode == "rename" {
			titleKey = "modal.profile.rename_title"
			initName = a.modalProfileInitName.Peek()
		}
		panel.Label(a.tr(titleKey)).Style(s.Width(420), s.Padding(22), s.Gap(12), s.Radius(14))

		name := mui.NewSignal(initName)
		makeDef := mui.NewSignal(false)
		formErr := mui.NewSignal("")

		mui.Text(a.tr(titleKey)).Style(stTitleLG)
		mui.Show(func() bool { return formErr.Get() != "" }, func() {
			mui.Row().Style(stBannerDanger, s.Width(s.Fill)).Children(func() {
				mui.Icon(lucide.AlertTriangle()).Style(stIcon16)
				mui.Text(formErr).Style(s.FontSize(12), s.Grow(1))
			})
		})
		uiFormField(a.tr("modal.profile.name"), func() {
			mui.TextInput(name).Label(a.tr("modal.profile.name")).Style(s.Width(s.Fill))
		})
		if mode == "create" {
			uiCheckboxRow(makeDef, a.tr("modal.profile.make_default"))
		}
		mui.Row().Style(s.Gap(8), s.Justify(s.End), s.Width(s.Fill)).Children(func() {
			mui.Button(a.tr("common.cancel")).Disabled(a.busy).OnClick(func() {
				a.modalProfileInitName.Set("")
				a.modalProfileTargetID.Set("")
				a.modalProfileMode.Set("")
			})
			mui.PrimaryButton(a.tr("common.save")).Disabled(a.busy).OnClick(func() {
				n := strings.TrimSpace(name.Peek())
				if n == "" {
					formErr.Set(a.t("modal.profile.name_required"))
					return
				}
				formErr.Set("")
				if mode == "rename" {
					prof, err := a.svc.RenameProfile(a.modalProfileTargetID.Peek(), n, "", "")
					if err != nil {
						formErr.Set(err.Error())
						a.toastError(err)
						return
					}
					a.modalProfileInitName.Set("")
					a.modalProfileTargetID.Set("")
					a.modalProfileMode.Set("")
					a.RefreshAll()
					a.toastInfo(a.tf("modal.profile.renamed", prof.Name))
					return
				}
				prof, err := a.svc.CreateProfile(n, "shield", "#2563eb", makeDef.Peek())
				if err != nil {
					formErr.Set(err.Error())
					a.toastError(err)
					return
				}
				if err := a.SwitchProfile(prof.ID); err != nil {
					formErr.Set(err.Error())
					a.toastError(err)
					return
				}
				a.modalProfileInitName.Set("")
				a.modalProfileTargetID.Set("")
				a.modalProfileMode.Set("")
				a.toastInfo(a.tf("modal.profile.created", prof.Name))
			})
		})
	})
}

// renderDeleteConfirms uses reactive ui.Dialog instead of static AlertDialog so button labels
// hot-switch immediately between zh-CN and en-US.
func (a *App) renderDeleteConfirms() {
	mui.Dialog(a.alertDeleteKeyOpen, func(panel mui.Element) {
		panel.Label(a.tr("keys.delete.confirm_title")).Style(s.Width(420), s.Padding(22), s.Gap(12), s.Radius(14))
		mui.Text(a.tr("keys.delete.confirm_title")).Style(stTitleLG)
		mui.Text(func() string {
			return i18n.Tf(a.lang.Get(), "keys.delete.confirm_msg", a.keyIDForFingerprint(a.alertDeleteKeyFpr.Get()))
		}).Style(stMuted)
		mui.Row().Style(s.Gap(8), s.Justify(s.End), s.Width(s.Fill)).Children(func() {
			mui.Button(a.tr("common.cancel")).Disabled(a.busy).OnClick(func() { a.alertDeleteKeyOpen.Set(false) })
			mui.Button(a.tr("common.delete")).Style(stDangerBtn).Disabled(a.busy).OnClick(func() {
				fpr := a.alertDeleteKeyFpr.Peek()
				a.alertDeleteKeyOpen.Set(false)
				a.runAsync("keys.btn.delete", func(ctx context.Context, _ func(func())) error {
					_, err := a.svc.DeleteKey(ctx, fpr)
					return err
				}, nil)
			})
		})
	})

	mui.Dialog(a.alertDeleteProfOpen, func(panel mui.Element) {
		panel.Label(a.tr("modal.profile.del_title")).Style(s.Width(460), s.MaxHeight(520), s.Padding(22), s.Gap(12), s.Radius(14))

		formErr := mui.NewSignal("")
		mui.OnCleanup(func() {
			a.alertDeleteProfPass.Set("")
			a.alertDeleteProfConfirmName.Set("")
			formErr.Set("")
		})

		mui.Text(a.tr("modal.profile.del_title")).Style(stTitleLG, s.NoShrink(true))
		mui.ScrollView().Style(s.Grow(1), s.MinHeight(0), s.MaxHeight(360), s.Width(s.Fill)).Children(func() {
			mui.Column().Style(s.Gap(12), s.Width(s.Fill), s.Padding(0, 6, 0, 0)).Children(func() {
				mui.Text(func() string {
					return i18n.Tf(a.lang.Get(), "modal.profile.del_msg", a.alertDeleteProfName.Get())
				}).Style(stMuted)

				mui.Show(func() bool { return formErr.Get() != "" }, func() {
					mui.Row().Style(stBannerDanger, s.Width(s.Fill)).Children(func() {
						mui.Icon(lucide.AlertTriangle()).Style(stIcon16)
						mui.Text(formErr).Style(s.FontSize(12), s.Grow(1))
					})
				})

				mui.Show(a.alertDeleteProfIsLast, func() {
					mui.Row().Style(stBannerDanger, s.Width(s.Fill)).Children(func() {
						mui.Icon(lucide.AlertTriangle()).Style(stIcon16)
						mui.Text(a.tr("modal.profile.del_last_warn")).Style(s.FontSize(12), s.Grow(1))
					})
				})

				mui.Dynamic(func() {
					isCorrupt := a.alertDeleteProfCorrupt.Get()
					isInit := a.alertDeleteProfInit.Get()
					isHighSec := a.alertDeleteProfHighSec.Get()
					hasHW := a.alertDeleteProfHasHW.Get()
					useHW := a.alertDeleteProfUseHW.Get()

					if isCorrupt {
						mui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
							mui.Row().Style(stBannerDanger, s.Width(s.Fill)).Children(func() {
								mui.Icon(lucide.ShieldAlert()).Style(stIcon16)
								mui.Column().Style(s.Gap(2), s.Grow(1), s.MinWidth(0)).Children(func() {
									mui.Text(a.tr("modal.profile.del_corrupt_warn")).Style(s.FontSize(12), s.FontWeight(s.Semibold))
									if reason := a.alertDeleteProfCorruptReason.Get(); reason != "" {
										mui.Text(reason).Style(s.Font("monospace"), s.FontSize(11))
									}
								})
							})
							uiFormField(a.tr("modal.profile.del_corrupt_confirm_label"), func() {
								mui.TextInput(a.alertDeleteProfConfirmName).
									Placeholder(a.alertDeleteProfName.Get).
									Label(a.tr("modal.profile.del_corrupt_confirm_label")).
									Style(s.Width(s.Fill))
							})
						})
						return
					}

					if !isInit {
						return
					}

					if isHighSec {
						mui.Row().Style(stBannerWarning, s.Width(s.Fill)).Children(func() {
							mui.Icon(lucide.ShieldAlert()).Style(stIcon16)
							mui.Text(a.tr("modal.profile.del_highsec_warn")).Style(s.FontSize(12), s.Grow(1))
						})
						return
					}

					// Normal initialized vault: optional Passkey HW toggle when hardware slots exist.
					mui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
						if hasHW {
							mui.Row().Style(s.Gap(6), s.Wrap(true), s.Width(s.Fill)).Children(func() {
								ghChipButton(a.tr("modal.profile.del_auth_pass"), !useHW, func() {
									formErr.Set("")
									a.alertDeleteProfUseHW.Set(false)
								})
								ghChipButton(a.tr("modal.profile.del_auth_hw"), useHW, func() {
									formErr.Set("")
									a.alertDeleteProfUseHW.Set(true)
								})
							})
						}
						if useHW {
							mui.Row().Style(stBannerAccent, s.Width(s.Fill)).Children(func() {
								mui.Icon(lucide.Fingerprint()).Style(stIcon16)
								mui.Text(a.tr("modal.profile.del_hw_hint")).Style(s.FontSize(12), s.Grow(1))
							})
						} else {
							uiFormField(a.tr("modal.profile.del_pass_label"), func() {
								mui.TextInput(a.alertDeleteProfPass).
									Password(true).
									Label(a.tr("modal.profile.del_pass_label")).
									Style(s.Width(s.Fill))
							})
						}
					})
				})
			})
		})
		mui.Row().Style(s.Gap(8), s.Justify(s.End), s.Width(s.Fill), s.NoShrink(true)).Children(func() {
			mui.Button(a.tr("common.cancel")).Disabled(a.busy).OnClick(func() {
				formErr.Set("")
				a.resetDeleteProfileState()
			})
			delLabel := func() string {
				if !a.alertDeleteProfCorrupt.Get() && a.alertDeleteProfInit.Get() && (a.alertDeleteProfHighSec.Get() || a.alertDeleteProfUseHW.Get()) {
					return i18n.T(a.lang.Get(), "modal.profile.del_confirm_hw")
				}
				return i18n.T(a.lang.Get(), "common.delete")
			}
			mui.Button(delLabel).Style(stDangerBtn).Disabled(a.busy).OnClick(func() {
				id := a.alertDeleteProfID.Peek()
				targetName := a.alertDeleteProfName.Peek()
				isCorrupt := a.alertDeleteProfCorrupt.Peek()
				isInit := a.alertDeleteProfInit.Peek()
				isHighSec := a.alertDeleteProfHighSec.Peek()
				useHW := !isCorrupt && isInit && (isHighSec || a.alertDeleteProfUseHW.Peek())
				pw := a.alertDeleteProfPass.Peek()
				confirmName := strings.TrimSpace(a.alertDeleteProfConfirmName.Peek())

				var authOpts app.DeleteProfileAuth
				if isCorrupt {
					if confirmName != targetName {
						formErr.Set(a.tf("modal.profile.del_corrupt_mismatch", targetName))
						return
					}
					authOpts.ConfirmCorruptName = confirmName
				} else if isInit && !useHW {
					if pw == "" {
						formErr.Set(a.t("modal.profile.del_pass_required"))
						return
					}
					authOpts.Password = pw
				} else if isInit && useHW {
					authOpts.UseHardware = true
				}
				formErr.Set("")
				wasActive := false
				if st := a.status.Peek(); st != nil && st.Profile != nil && st.Profile.ID == id {
					wasActive = true
				}
				deletedName := targetName
				a.runAsync("modal.profile.del_title", func(ctx context.Context, post func(func())) error {
					removed, err := a.svc.DeleteProfile(ctx, id, authOpts)
					if removed != nil {
						post(func() {
							formErr.Set("")
							a.resetDeleteProfileState()
							if wasActive {
								a.scrubSensitiveUIState(false)
								a.unlockUser.Set("")
								a.route.Set("overview")
							}
							if err == nil {
								a.toastInfo(a.tf("modal.profile.deleted", deletedName))
							} else {
								a.RefreshAll()
							}
						})
					}
					return err
				}, func(err error) {
					if err != nil {
						if a.alertDeleteProfOpen.Peek() {
							formErr.Set(err.Error())
						}
						a.toastError(err)
					}
				})
			})
		})
	})
}
