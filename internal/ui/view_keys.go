package ui

import (
	"context"
	"fmt"
	"strings"

	"github.com/Cyenoch/mygoicons/lucide"
	"github.com/egoist/mygo"
	s "github.com/egoist/mygo/style"
	mui "github.com/egoist/mygo/ui"
	"github.com/web-casa/mygo-gpg/internal/fsutil"
	"github.com/web-casa/mygo-gpg/internal/i18n"
	"github.com/web-casa/mygo-gpg/internal/pgp"
)

func (a *App) renderKeysView() {
	mui.Column().Style(s.Grow(1), s.MinWidth(0), s.MinHeight(0), s.Padding(18, 22), s.Gap(14)).Children(func() {
		// Top Action & Search Toolbar.
		mui.Row().Style(s.Gap(10), s.Align(s.Center), s.NoShrink(true), s.Width(s.Fill)).Children(func() {
			mui.TextInput(a.keySearch).
				Placeholder(a.tr("keys.search_placeholder")).
				Label(a.tr("keys.search_placeholder")).
				Style(s.Grow(1))

			isUnlocked := func() bool {
				st := a.status.Get()
				return st != nil && st.Unlocked
			}
			mui.PrimaryButton(a.tr("keys.btn.generate")).
				Disabled(func() bool { return !isUnlocked() || a.busy.Get() }).
				OnClick(func() { a.modalGenKeyOpen.Set(true) })
			mui.Button(a.tr("keys.btn.import")).
				Disabled(func() bool { return !isUnlocked() || a.busy.Get() }).
				OnClick(func() { a.modalImportKeyOpen.Set(true) })
			mui.Button(a.tr("keys.btn.wkd")).
				Disabled(a.busy).
				OnClick(func() {
					a.wkdResult.Set(nil)
					a.modalWKDOpen.Set(true)
				})
		})

		// Master-Detail Split Pane.
		mui.Row().Style(s.Grow(1), s.MinWidth(0), s.MinHeight(0), s.Gap(16), s.Align(s.Stretch)).Children(func() {
			// Left Key List Column.
			mui.ScrollView().Style(s.Width(320), s.NoShrink(true), s.Radius(12), s.Background(colorCardBg), s.BorderWidth(1), s.BorderColor(s.Palette.Border)).Children(func() {
				mui.Column().Style(s.Padding(10), s.Gap(6), s.Width(s.Fill)).Children(func() {
					mui.Dynamic(func() {
						all := a.keys.Get()
						query := strings.ToLower(strings.TrimSpace(a.keySearch.Get()))
						defFpr := a.defaultSigningKey.Get()
						selFpr := a.selectedKeyFpr.Get()

						var filtered []pgp.KeySummary
						for _, k := range all {
							if query == "" ||
								strings.Contains(strings.ToLower(k.UserID), query) ||
								strings.Contains(strings.ToLower(k.Fingerprint), query) ||
								strings.Contains(strings.ToLower(k.Algorithm), query) {
								filtered = append(filtered, k)
							}
						}
						if len(filtered) == 0 {
							mui.Column().Style(s.Padding(20, 12), s.Align(s.Center), s.Gap(8)).Children(func() {
								mui.Icon(lucide.KeyRound()).Style(stIcon24, s.TextColor(s.Palette.TextMuted))
								mui.Text(a.tr("keys.empty")).Style(stMuted, s.TextAlign(s.Center))
							})
							return
						}
						for _, item := range filtered {
							k := item
							selected := strings.EqualFold(k.Fingerprint, selFpr)
							isDef := strings.EqualFold(k.Fingerprint, defFpr)
							rowStyle := s.Of(
								s.Padding(10, 12), s.Radius(9), s.Gap(5), s.Width(s.Fill),
								s.BorderWidth(1), s.BorderColor(s.Transparent),
								s.Hover(s.Background(s.Palette.SurfaceHover)),
							)
							if selected {
								rowStyle = s.Of(rowStyle, s.Background(colorAccentBg), s.BorderColor(s.Palette.Accent))
							}
							mui.Column().Style(rowStyle).Focusable().OnClick(func() {
								a.selectedKeyFpr.Set(k.Fingerprint)
							}).Children(func() {
								mui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
									uid := k.UserID
									if uid == "" {
										uid = keyDisplayID(k)
									}
									mui.Text(uid).Style(s.FontSize(13), s.FontWeight(s.Semibold), s.Grow(1), s.SingleLine(true))
									if isDef {
										uiPill(a.tr("common.default"), toneAccent)
									}
								})
								mui.Text(keyDisplayID(k)).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.TextMuted))
								mui.Row().Style(s.Gap(5), s.Wrap(true)).Children(func() {
									ver := effectiveKeyVersion(k)
									if ver == 6 {
										uiPill("v6", toneAccent)
									} else {
										uiPill("v4", toneMuted)
									}
									if k.PostQuantum {
										uiPill(a.tr("keys.badge.pqc"), toneAccent)
									}
									uiPill(k.Algorithm, toneMuted)
									if k.HasSecret {
										uiPill(a.tr("common.secret_key"), toneAccent)
									} else {
										uiPill(a.tr("common.public_key"), toneMuted)
									}
									if k.PrimarySecretStripped {
										uiPill(a.tr("keys.badge.subkeys_only"), toneWarning)
									}
									if k.Trusted {
										uiPill(a.tr("common.trusted"), toneSuccess)
									} else {
										uiPill(a.tr("common.untrusted"), toneWarning)
									}
									if k.Status == "revoked" {
										uiPill(a.tr("common.revoked"), toneDanger)
									} else if k.Status == "expired" {
										uiPill(a.tr("common.expired"), toneDanger)
									} else if k.ExpiringSoon {
										uiPill(a.tr("common.expiring_soon"), toneWarning)
									}
								})
							})
						}
					})
				})
			})

			// Right Key Detail Inspector.
			mui.ScrollView().Style(s.Grow(1), s.MinWidth(0), s.MinHeight(0)).Children(func() {
				mui.Column().Style(s.Gap(14), s.Width(s.Fill)).Children(func() {
					mui.Dynamic(func() {
						sel := a.selectedKey()
						if sel == nil {
							uiCard(func() {
								mui.Column().Style(s.Padding(28, 16), s.Align(s.Center), s.Gap(8)).Children(func() {
									mui.Icon(lucide.Key()).Style(stIcon24, s.TextColor(s.Palette.TextMuted))
									mui.Text(a.tr("keys.select_hint")).Style(stMuted)
								})
							})
							return
						}
						a.renderKeyDetail(*sel)
					})
				})
			})
		})
	})
}

func (a *App) selectedKey() *pgp.KeySummary {
	selFpr := a.selectedKeyFpr.Get()
	for _, k := range a.keys.Get() {
		if strings.EqualFold(k.Fingerprint, selFpr) {
			cp := k
			return &cp
		}
	}
	return nil
}

func (a *App) selectedKeyPeek() *pgp.KeySummary {
	selFpr := a.selectedKeyFpr.Peek()
	for _, k := range a.keys.Peek() {
		if strings.EqualFold(k.Fingerprint, selFpr) {
			cp := k
			return &cp
		}
	}
	return nil
}

func (a *App) renderKeyDetail(k pgp.KeySummary) {
	st := a.status.Get()
	unlocked := st != nil && st.Unlocked
	isDef := strings.EqualFold(a.defaultSigningKey.Get(), k.Fingerprint)

	// Primary Identity & Fingerprint Card.
	uiCard(func() {
		mui.Row().Style(s.Gap(10), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Width(s.Fill)).Children(func() {
			mui.Column().Style(s.Gap(3), s.Grow(1), s.MinWidth(0)).Children(func() {
				mui.Text(k.UserID).Style(stTitleLG)
				mui.Row().Style(s.Gap(6), s.Wrap(true)).Children(func() {
					if effectiveKeyVersion(k) == 6 {
						uiPill("v6", toneAccent)
					} else {
						uiPill("v4", toneMuted)
					}
					if k.PostQuantum {
						uiPill(a.tr("keys.badge.pqc"), toneAccent)
					}
					uiPill(k.Algorithm, toneMuted)
					if k.Capabilities != "" {
						uiPill(k.Capabilities, toneMuted)
					}
					if k.HasSecret {
						uiPill(a.tr("common.secret_key"), toneAccent)
					} else {
						uiPill(a.tr("common.public_key"), toneMuted)
					}
					if k.PrimarySecretStripped {
						uiPill(a.tr("keys.badge.subkeys_only"), toneWarning)
					}
					if k.Trusted {
						uiPill(a.tr("common.trusted"), toneSuccess)
					} else {
						uiPill(a.tr("common.untrusted"), toneWarning)
					}
					if isDef {
						uiPill(a.tr("common.default"), toneAccent)
					}
					switch k.Status {
					case "revoked":
						uiPill(a.tr("common.revoked"), toneDanger)
					case "expired":
						uiPill(a.tr("common.expired"), toneDanger)
					default:
						if k.ExpiringSoon {
							uiPill(a.tr("common.expiring_soon"), toneWarning)
						} else {
							uiPill(a.tr("common.active"), toneSuccess)
						}
					}
				})
			})
		})

		// Primary Fingerprint Box + Concealed Copy.
		mui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
			fpLabelKey := "keys.fingerprint"
			if effectiveKeyVersion(k) == 6 {
				fpLabelKey = "keys.fingerprint_v6"
			}
			mui.Text(a.tr(fpLabelKey)).Style(stLabel)
			mui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				mui.Text(formatFingerprint(k.Fingerprint)).Style(stMonoBlock, s.Grow(1)).Selectable()
				mui.Button(a.tr("common.copy")).OnClick(func() {
					a.CopyConcealed(k.Fingerprint)
				})
			})
		})

		// Metadata Grid.
		mui.Row().Style(s.Gap(20), s.Wrap(true)).Children(func() {
			mui.Column().Style(s.Gap(2)).Children(func() {
				mui.Text(a.tr("keys.created")).Style(stSmall)
				mui.Text(k.CreatedAt.Local().Format("2006-01-02 15:04")).Style(s.FontSize(12), s.FontWeight(s.Medium))
			})
			mui.Column().Style(s.Gap(2)).Children(func() {
				mui.Text(a.tr("keys.expires")).Style(stSmall)
				mui.Text(func() string {
					if k.ExpiresAt == nil {
						return i18n.T(a.lang.Get(), "keys.never_expires")
					}
					return k.ExpiresAt.Local().Format("2006-01-02")
				}).Style(s.FontSize(12), s.FontWeight(s.Medium))
			})
			mui.Column().Style(s.Gap(2)).Children(func() {
				mui.Text(a.tr("keys.source")).Style(stSmall)
				mui.Text(string(k.Source)).Style(s.FontSize(12), s.FontWeight(s.Medium))
			})
		})

		mui.Divider()

		// Key Operations Action Bar.
		mui.Row().Style(s.Gap(8), s.Wrap(true)).Children(func() {
			if k.HasSecret && !isDef {
				mui.PrimaryButton(a.tr("keys.btn.set_default")).
					Disabled(func() bool { return !unlocked || a.busy.Get() }).
					OnClick(func() {
						a.runAsync("keys.btn.set_default", func(ctx context.Context, _ func(func())) error {
							_, err := a.svc.SetDefaultSigningKey(ctx, k.Fingerprint)
							return err
						}, nil)
					})
			}

			trustLabelKey := "keys.btn.trust"
			if k.Trusted {
				trustLabelKey = "keys.btn.untrust"
			}
			mui.Button(a.tr(trustLabelKey)).
				Disabled(func() bool { return !unlocked || a.busy.Get() }).
				OnClick(func() {
					targetTrust := !k.Trusted
					a.runAsync(trustLabelKey, func(ctx context.Context, _ func(func())) error {
						_, err := a.svc.TrustKey(ctx, k.Fingerprint, targetTrust)
						return err
					}, nil)
				})

			mui.Button(a.tr("keys.btn.export_pub_asc")).
				Disabled(func() bool { return !unlocked || a.busy.Get() }).
				OnClick(func() { a.exportPublicKeyFlow(k.Fingerprint, true) })

			mui.Button(a.tr("keys.btn.export_pub_gpg")).
				Disabled(func() bool { return !unlocked || a.busy.Get() }).
				OnClick(func() { a.exportPublicKeyFlow(k.Fingerprint, false) })

			if k.HasSecret {
				mui.Button(a.tr("keys.btn.export_priv")).
					Disabled(func() bool { return !unlocked || a.busy.Get() }).
					OnClick(func() { a.modalExportPrivOpen.Set(true) })
				mui.PrimaryButton(a.tr("keys.btn.export_github")).
					Disabled(func() bool { return !unlocked || a.busy.Get() }).
					OnClick(func() { a.openExportGitHubModal() })
			}
			if k.HasRevocationCert {
				mui.Button(a.tr("keys.btn.export_rev")).
					Disabled(func() bool { return !unlocked || a.busy.Get() }).
					OnClick(func() { a.exportRevocationFlow(k.Fingerprint) })
			}

			mui.Button(a.tr("keys.btn.delete")).
				Style(stDangerBtn).
				Disabled(func() bool { return !unlocked || a.busy.Get() }).
				OnClick(func() {
					a.alertDeleteKeyFpr.Set(k.Fingerprint)
					a.alertDeleteKeyOpen.Set(true)
				})
		})
	})

	// Subkeys Management Card.
	uiCard(func() {
		mui.Row().Style(s.Gap(8), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Width(s.Fill)).Children(func() {
			mui.Text(a.tr("keys.subkeys.title")).Style(stTitleMD)
			if k.HasSecret {
				mui.Row().Style(s.Gap(8)).Children(func() {
					mui.Button(a.tr("keys.btn.rotate_sign")).
						Style(s.FontSize(12), s.Padding(5, 10)).
						Disabled(func() bool { return !unlocked || a.busy.Get() || k.PrimarySecretStripped }).
						OnClick(func() { a.modalRotateSubMode.Set("sign") })
					mui.Button(a.tr("keys.btn.rotate_enc")).
						Style(s.FontSize(12), s.Padding(5, 10)).
						Disabled(func() bool { return !unlocked || a.busy.Get() || k.PrimarySecretStripped }).
						OnClick(func() { a.modalRotateSubMode.Set("encrypt") })
				})
			}
		})
		if k.PrimarySecretStripped {
			mui.Row().Style(stBannerWarning, s.Width(s.Fill)).Children(func() {
				mui.Icon(lucide.AlertTriangle()).Style(stIcon16)
				mui.Text(a.tr("keys.subkeys.offline_primary_note")).Style(s.FontSize(12), s.Grow(1))
			})
		}

		if len(k.Subkeys) == 0 {
			mui.Text(a.tr("keys.subkeys.empty")).Style(stMuted)
			return
		}
		mui.Column().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
			for _, item := range k.Subkeys {
				sub := item
				mui.Row().Style(stSubCard, s.Direction(s.Horizontal), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Width(s.Fill)).Children(func() {
					mui.Column().Style(s.Gap(4), s.Grow(1), s.MinWidth(0)).Children(func() {
						mui.Row().Style(s.Gap(6), s.Align(s.Center), s.Wrap(true)).Children(func() {
							mui.Text(subkeyDisplayID(sub)).Style(s.Font("monospace"), s.FontSize(12), s.FontWeight(s.Semibold))
							if effectiveSubkeyVersion(sub) == 6 {
								uiPill("v6", toneAccent)
							} else {
								uiPill("v4", toneMuted)
							}
							if sub.PostQuantum {
								uiPill(a.tr("keys.badge.pqc"), toneAccent)
							}
							uiPill(sub.Algorithm, toneMuted)
							if sub.Capabilities != "" {
								uiPill(sub.Capabilities, toneAccent)
							}
							switch sub.Status {
							case "revoked":
								uiPill(a.tr("common.revoked"), toneDanger)
							case "expired":
								uiPill(a.tr("common.expired"), toneDanger)
							default:
								if sub.ExpiringSoon {
									uiPill(a.tr("common.expiring_soon"), toneWarning)
								} else {
									uiPill(a.tr("common.active"), toneSuccess)
								}
							}
						})
						mui.Text(func() string {
							exp := i18n.T(a.lang.Get(), "keys.never_expires")
							if sub.ExpiresAt != nil {
								exp = sub.ExpiresAt.Local().Format("2006-01-02")
							}
							return fmt.Sprintf("%s · %s: %s", formatFingerprint(sub.Fingerprint), i18n.T(a.lang.Get(), "keys.expires"), exp)
						}).Style(stSmall)
					})

					if k.HasSecret && sub.Status != "revoked" {
						mui.Button(a.tr("keys.btn.revoke_subkey")).
							Style(s.FontSize(11), s.Padding(4, 10), stDangerBtn).
							Disabled(func() bool { return !unlocked || a.busy.Get() || k.PrimarySecretStripped }).
							OnClick(func() {
								a.modalRevokeSubFpr.Set(sub.Fingerprint)
							})
					}
				})
			}
		})
	})
}

func (a *App) exportPublicKeyFlow(fpr string, armored bool) {
	ext := "asc"
	if !armored {
		ext = "gpg"
	}
	defaultName := fmt.Sprintf("key-%s.%s", a.keyIDForFingerprint(fpr), ext)
	if a.hooks.SaveDialog == nil {
		// Headless/no-dialog fallback: copy ASCII armor to concealed clipboard when armored.
		if armored {
			a.runAsync("keys.btn.export_pub_asc", func(ctx context.Context, post func(func())) error {
				data, _, err := a.svc.ExportPublicKey(ctx, fpr, true)
				if err != nil {
					return err
				}
				post(func() { a.CopyConcealed(string(data)) })
				return nil
			}, nil)
		} else {
			a.toastInfo(a.t("common.no_dialog_support"))
		}
		return
	}
	titleKey := "keys.btn.export_pub_asc"
	if !armored {
		titleKey = "keys.btn.export_pub_gpg"
	}
	a.saveFileDialog(mygo.SaveDialogOptions{
		Title:       a.t(titleKey),
		DefaultPath: defaultName,
		Filters:     []mygo.FileFilter{{Name: "OpenPGP Public Key", Extensions: []string{ext}}},
	}, func(savePath string) {
		a.runAsync(titleKey, func(ctx context.Context, _ func(func())) error {
			data, _, err := a.svc.ExportPublicKey(ctx, fpr, armored)
			if err != nil {
				return err
			}
			_, err = fsutil.WriteFileAtomic(savePath, data, 0o644)
			return err
		}, func(err error) {
			if err != nil {
				a.toastError(err)
				return
			}
			a.toastInfo(a.tf("keys.exported_to", savePath))
		})
	})
}

func (a *App) exportRevocationFlow(fpr string) {
	defaultName := fmt.Sprintf("revoke-%s.asc", a.keyIDForFingerprint(fpr))
	if a.hooks.SaveDialog == nil {
		a.runAsync("keys.btn.export_rev", func(ctx context.Context, post func(func())) error {
			rev, _, err := a.svc.ExportRevocationCert(ctx, fpr)
			if err != nil {
				return err
			}
			post(func() { a.CopyConcealed(rev) })
			return nil
		}, nil)
		return
	}
	a.saveFileDialog(mygo.SaveDialogOptions{
		Title:       a.t("keys.btn.export_rev"),
		DefaultPath: defaultName,
		Filters:     []mygo.FileFilter{{Name: "OpenPGP Revocation Certificate", Extensions: []string{"asc"}}},
	}, func(savePath string) {
		a.runAsync("keys.btn.export_rev", func(ctx context.Context, _ func(func())) error {
			rev, _, err := a.svc.ExportRevocationCert(ctx, fpr)
			if err != nil {
				return err
			}
			_, err = fsutil.WriteFileAtomic(savePath, []byte(rev), 0o600)
			return err
		}, func(err error) {
			if err != nil {
				a.toastError(err)
				return
			}
			a.toastInfo(a.tf("keys.exported_to", savePath))
		})
	})
}
