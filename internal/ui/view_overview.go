package ui

import (
	"context"
	"fmt"
	"strings"

	"github.com/Cyenoch/mygoicons/lucide"
	s "github.com/egoist/mygo/style"
	mui "github.com/egoist/mygo/ui"
	"github.com/web-casa/mygo-gpg/internal/i18n"
)

func (a *App) renderOverviewView() {
	mui.ScrollView().Style(stPageScroll).Children(func() {
		mui.Column().Style(stPageBody).Children(func() {
			mui.Dynamic(func() {
				st := a.status.Get()
				if st == nil || !st.Initialized {
					a.renderFirstRunWelcome()
					return
				}
				if !st.Unlocked {
					a.renderUnlockGate()
					return
				}
				a.renderUnlockedDashboard()
			})
		})
	})
}

func (a *App) renderFirstRunWelcome() {
	mui.Column().Style(s.MaxWidth(760), s.Gap(20), s.Margin(12, 0)).Children(func() {
		mui.Row().Style(s.Gap(14), s.Align(s.Center)).Children(func() {
			mui.Box().Style(s.Padding(12), s.Radius(14), s.Background(colorAccentBg), s.TextColor(colorAccentFg)).Children(func() {
				mui.Icon(lucide.ShieldCheck()).Style(s.Width(28), s.Height(28))
			})
			mui.Column().Style(s.Gap(4)).Children(func() {
				mui.Text(a.tr("overview.welcome.title")).Style(stTitleXL)
				mui.Text(a.tr("overview.welcome.subtitle")).Style(stMuted)
			})
		})

		mui.Row().Style(s.Gap(16), s.Align(s.Stretch), s.Width(s.Fill)).Children(func() {
			// Card 1: Initialize New Vault
			uiCard(func() {
				mui.Row().Style(s.Gap(10), s.Align(s.Center)).Children(func() {
					mui.Icon(lucide.KeyRound()).Style(stIcon18, s.TextColor(s.Palette.Accent))
					mui.Text(a.tr("overview.init.card.title")).Style(stTitleMD)
				})
				mui.Text(a.tr("overview.init.card.desc")).Style(stMuted)
				mui.Spacer()
				mui.PrimaryButton(a.tr("overview.init.card.btn")).Style(s.MinHeight(36)).OnClick(func() {
					a.initResult.Set(nil)
					a.initQRBitmap.Set(nil)
					a.modalInitOpen.Set(true)
				})
			}).Style(s.Grow(1), s.Width(0), s.AlignSelf(s.Stretch))

			// Card 2: Safe Legacy Migration
			uiCard(func() {
				mui.Row().Style(s.Gap(10), s.Align(s.Center)).Children(func() {
					mui.Icon(lucide.Archive()).Style(stIcon18, s.TextColor(colorWarningFg))
					mui.Text(a.tr("overview.migrate.card.title")).Style(stTitleMD)
				})
				mui.Text(a.tr("overview.migrate.card.desc")).Style(stMuted)
				mui.Spacer()
				mui.Button(a.tr("overview.migrate.card.btn")).Style(s.MinHeight(36)).OnClick(func() {
					a.migrateResult.Set(nil)
					a.migrateQRBitmap.Set(nil)
					a.modalMigrateOpen.Set(true)
				})
			}).Style(s.Grow(1), s.Width(0), s.AlignSelf(s.Stretch))
		})
	})
}

func (a *App) renderUnlockGate() {
	doUnlock := func() {
		user := strings.TrimSpace(a.unlockUser.Peek())
		pass := a.unlockPass.Peek()
		code := strings.TrimSpace(a.unlockCode.Peek())
		a.unlockError.Set("")
		a.runAsync("overview.unlock.btn", func(_ context.Context, _ func(func())) error {
			_, err := a.svc.UnlockPassword(user, pass, code)
			return err
		}, func(err error) {
			if err != nil {
				a.unlockError.Set(err.Error())
				a.toastError(err)
				return
			}
			a.unlockPass.Set("")
			a.unlockShowPass.Set(false)
			a.unlockCode.Set("")
			a.unlockError.Set("")
			a.toastInfo(a.t("overview.unlock.success"))
		})
	}

	mui.Column().Style(s.Width(s.Fill), s.Align(s.Center), s.Padding(18, 0)).Children(func() {
		a.renderCredentialsLostBanner()
		uiCard(func() {
			mui.Row().Style(s.Gap(12), s.Align(s.Center)).Children(func() {
				mui.Box().Style(s.Padding(10), s.Radius(12), s.Background(colorWarningBg), s.TextColor(colorWarningFg)).Children(func() {
					mui.Icon(lucide.Lock()).Style(stIcon24)
				})
				mui.Column().Style(s.Gap(2), s.Grow(1)).Children(func() {
					mui.Text(a.tr("overview.unlock.title")).Style(stTitleLG)
					mui.Text(func() string {
						name := "Default"
						if st := a.status.Get(); st != nil && st.Profile != nil {
							name = st.Profile.Name
						}
						return i18n.Tf(a.lang.Get(), "overview.unlock.subtitle", name)
					}).Style(stMuted)
				})
			})

			mui.Show(func() bool { return a.unlockError.Get() != "" }, func() {
				mui.Row().Style(stBannerDanger).Children(func() {
					mui.Icon(lucide.AlertTriangle()).Style(stIcon16)
					mui.Text(a.unlockError).Style(s.FontSize(12), s.Grow(1))
				})
			})

			uiFormField(a.tr("overview.unlock.username"), func() {
				mui.TextInput(a.unlockUser).
					Label(a.tr("overview.unlock.username")).
					Placeholder("admin").
					Style(s.Width(s.Fill))
			})

			uiFormField(a.tr("overview.unlock.password"), func() {
				mui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					mui.TextInput(a.unlockPass).
						Password(func() bool { return !a.unlockShowPass.Get() }).
						OnSubmit(doUnlock).
						Label(a.tr("overview.unlock.password")).
						Style(s.Grow(1))
					mui.Button("").
						Label(func() string {
							if a.unlockShowPass.Get() {
								return i18n.T(a.lang.Get(), "common.hide_password")
							}
							return i18n.T(a.lang.Get(), "common.show_password")
						}).
						Style(s.Padding(7, 9)).
						OnClick(func() { a.unlockShowPass.Set(!a.unlockShowPass.Peek()) }).
						Children(func() {
							mui.Show(a.unlockShowPass, func() {
								mui.Icon(lucide.EyeOff()).Style(stIcon16)
							}, func() {
								mui.Icon(lucide.Eye()).Style(stIcon16)
							})
						})
				})
			})

			mui.Show(a.unlockUseRecovery, func() {
				uiFormField(a.tr("overview.unlock.recovery"), func() {
					mui.TextInput(a.unlockCode).
						Placeholder("XXXX-XXXX-XXXX-XXXX").
						OnSubmit(doUnlock).
						Label(a.tr("overview.unlock.recovery")).
						Style(s.Width(s.Fill), s.Font("monospace"))
				})
			}, func() {
				uiFormField(a.tr("overview.unlock.totp"), func() {
					mui.OneTimeCodeInput(a.unlockCode).
						Length(6).
						OnSubmit(doUnlock).
						Label(a.tr("overview.unlock.totp"))
				})
			})

			mui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				mui.PrimaryButton(a.tr("overview.unlock.btn")).
					Disabled(a.busy).
					OnClick(doUnlock).
					Style(s.Grow(1))
			})

			// Hardware Biometrics / Passkey Unlock Button (visible whenever at least one HW slot is enrolled).
			mui.Show(func() bool {
				st := a.status.Get()
				return st != nil && st.Index != nil && len(st.Index.HardwareSlots) > 0
			}, func() {
				mui.Button(a.tr("overview.unlock.hw_btn")).
					Disabled(a.busy).
					Style(s.Width(s.Fill)).
					OnClick(func() {
						a.unlockError.Set("")
						a.runAsync("overview.unlock.hw_btn", func(ctx context.Context, _ func(func())) error {
							_, err := a.svc.UnlockHardware(ctx, "", "Unlock mygo-gpg Vault")
							return err
						}, func(err error) {
							if err != nil {
								a.unlockError.Set(err.Error())
								a.toastError(err)
								return
							}
							a.unlockPass.Set("")
							a.unlockShowPass.Set(false)
							a.unlockCode.Set("")
							a.unlockError.Set("")
							a.toastInfo(a.t("overview.unlock.success"))
						})
					})
			})

			mui.Divider()

			mui.Column().Style(s.Gap(8), s.Align(s.Stretch), s.Width(s.Fill)).Children(func() {
				mui.Button(func() string {
					if a.unlockUseRecovery.Get() {
						return i18n.T(a.lang.Get(), "overview.unlock.use_totp")
					}
					return i18n.T(a.lang.Get(), "overview.unlock.use_recovery")
				}).Style(s.FontSize(12), s.Padding(6, 10), s.Width(s.Fill)).OnClick(func() {
					a.unlockCode.Set("")
					a.unlockUseRecovery.Set(!a.unlockUseRecovery.Peek())
				})

				mui.Button(a.tr("overview.unlock.offline_btn")).
					Style(s.FontSize(12), s.Padding(6, 10), s.Width(s.Fill)).
					OnClick(func() { a.openRecoverModal() })
			})
		}).Style(s.Width(460), s.MaxWidth(520))
	})
}

func (a *App) renderCredentialsLostBanner() {
	mui.Show(a.pendingCredentialsLostWarn, func() {
		mui.Row().Style(stBannerDanger, s.Width(s.Fill)).Children(func() {
			mui.Icon(lucide.ShieldAlert()).Style(stIcon18)
			mui.Text(a.tr("overview.dash.creds_lost_warn")).Style(s.FontSize(12), s.FontWeight(s.Medium), s.Grow(1))
			mui.Button(a.tr("overview.dash.dismiss")).Style(s.Padding(4, 10), s.FontSize(12)).OnClick(func() {
				a.pendingCredentialsLostWarn.Set(false)
			})
		})
	})
}

func (a *App) renderUnlockedDashboard() {
	a.renderCredentialsLostBanner()

	// Pending One-Time Recovery Credentials Reminder Banner (in case user dismissed modal via Escape).
	mui.Show(func() bool {
		return a.initResult.Get() != nil || a.migrateResult.Get() != nil
	}, func() {
		mui.Row().Style(stBannerWarning).Children(func() {
			mui.Icon(lucide.AlertTriangle()).Style(stIcon18)
			mui.Text(a.tr("overview.dash.pending_secrets")).Style(s.FontSize(13), s.FontWeight(s.Medium), s.Grow(1))
			mui.PrimaryButton(a.tr("overview.dash.view_secrets")).Style(s.Padding(4, 10), s.FontSize(12)).OnClick(func() {
				if a.initResult.Peek() != nil {
					a.modalInitOpen.Set(true)
				} else if a.migrateResult.Peek() != nil {
					a.modalMigrateOpen.Set(true)
				}
			})
		})
	})

	// High-Security Per-Op Notice Banner.
	mui.Show(func() bool {
		st := a.status.Get()
		return st != nil && st.HighSecurityPerOp
	}, func() {
		mui.Row().Style(stBannerAccent).Children(func() {
			mui.Icon(lucide.Fingerprint()).Style(stIcon18)
			mui.Text(a.tr("overview.dash.high_sec_note")).Style(s.FontSize(13), s.FontWeight(s.Medium), s.Grow(1))
		})
	})

	// Expiry Warning Banner.
	mui.Show(func() bool { return countExpiringKeys(a.keys.Get()) > 0 }, func() {
		mui.Row().Style(stBannerWarning).Children(func() {
			mui.Icon(lucide.AlertTriangle()).Style(stIcon18)
			mui.Text(func() string {
				return i18n.Tf(a.lang.Get(), "overview.dash.expiry_alert", countExpiringKeys(a.keys.Get()))
			}).Style(s.FontSize(13), s.Grow(1))
			mui.Button(a.tr("nav.keys")).Style(s.Padding(4, 10), s.FontSize(12)).OnClick(func() {
				a.route.Set("keys")
			})
		})
	})

	// KPI Metrics Row.
	mui.Row().Style(s.Gap(14), s.Width(s.Fill)).Children(func() {
		// Vault State KPI
		uiCard(func() {
			mui.Text(a.tr("overview.dash.status")).Style(stLabel)
			mui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
				uiPill(func() string {
					st := a.status.Get()
					l := a.lang.Get()
					if st != nil && st.HighSecurityPerOp {
						return i18n.T(l, "sidebar.high_sec")
					}
					return i18n.T(l, "sidebar.unlocked")
				}, toneSuccess)
			})
			mui.Text(func() string {
				fpr := a.defaultSigningKey.Get()
				if fpr == "" {
					return i18n.T(a.lang.Get(), "overview.dash.no_default_key")
				}
				return i18n.Tf(a.lang.Get(), "overview.dash.default_signer", a.keyIDForFingerprint(fpr))
			}).Style(stSmall)
		}).Style(s.Grow(1), s.Width(0))

		// Managed Keys KPI
		uiCard(func() {
			mui.Text(a.tr("overview.dash.keys")).Style(stLabel)
			mui.Text(func() string { return fmt.Sprintf("%d", len(a.keys.Get())) }).Style(stTitleXL)
			mui.Text(a.tr("nav.keys")).Style(stSmall)
		}).Style(s.Grow(1), s.Width(0))

		// Expiring Keys KPI
		uiCard(func() {
			mui.Text(a.tr("overview.dash.expiring")).Style(stLabel)
			mui.Text(func() string { return fmt.Sprintf("%d", countExpiringKeys(a.keys.Get())) }).Style(stTitleXL)
			mui.Text(a.tr("common.expiring_soon")).Style(stSmall)
		}).Style(s.Grow(1), s.Width(0))

		// Hardware Slots KPI
		uiCard(func() {
			mui.Text(a.tr("overview.dash.hardware")).Style(stLabel)
			mui.Text(func() string {
				if st := a.status.Get(); st != nil && st.Index != nil {
					return fmt.Sprintf("%d", len(st.Index.HardwareSlots))
				}
				return "0"
			}).Style(stTitleXL)
			mui.Text(a.tr("settings.hw.tier_hardware")).Style(stSmall)
			mui.Button(a.tr("overview.dash.hardware_setup")).
				Style(s.Padding(4, 8), s.FontSize(11)).
				OnClick(func() {
					a.auditTab.Set(1)
					a.route.Set("audit")
				})
		}).Style(s.Grow(1), s.Width(0))
	})

	// Quick Actions Card.
	uiCard(func() {
		mui.Text(a.tr("overview.dash.quick_actions")).Style(stTitleMD)
		mui.Row().Style(s.Gap(10), s.Wrap(true)).Children(func() {
			mui.PrimaryButton(a.tr("keys.btn.generate")).OnClick(func() {
				a.route.Set("keys")
				a.modalGenKeyOpen.Set(true)
			})
			mui.Button(a.tr("crypto.tab.text")).OnClick(func() {
				a.cryptoTab.Set(0)
				a.route.Set("crypto")
			})
			mui.Button(a.tr("crypto.tab.files")).OnClick(func() {
				a.cryptoTab.Set(1)
				a.route.Set("crypto")
			})
			mui.Button(a.tr("nav.packages")).OnClick(func() {
				a.route.Set("packages")
			})
			mui.Button(a.tr("backup.export.btn")).OnClick(func() {
				a.route.Set("backup")
			})
		})
	})

	// Recent Audit Events Preview Card.
	uiCard(func() {
		mui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
			mui.Text(a.tr("overview.dash.recent_audit")).Style(stTitleMD)
			mui.Button(a.tr("nav.audit")).Style(s.Padding(4, 10), s.FontSize(12)).OnClick(func() {
				a.auditTab.Set(0)
				a.route.Set("audit")
			})
		})
		mui.Dynamic(func() {
			events := a.auditEntries.Get()
			if len(events) == 0 {
				mui.Text(a.tr("overview.dash.no_audit")).Style(stMuted)
				return
			}
			limit := min(6, len(events))
			mui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
				for _, ev := range events[:limit] {
					tone := toneSuccess
					if ev.Status != "ok" {
						tone = toneDanger
					}
					mui.Row().Style(s.Gap(10), s.Align(s.Center), s.Padding(6, 10), s.Radius(7), s.Background(s.Palette.Surface)).Children(func() {
						mui.Text(ev.Timestamp.Local().Format("2006-01-02 15:04:05")).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.NoShrink(true))
						mui.Text(ev.Action).Style(s.FontSize(12), s.FontWeight(s.Medium), s.Grow(1))
						uiPill(ev.Status, tone)
					})
				}
			})
		})
	})
}
