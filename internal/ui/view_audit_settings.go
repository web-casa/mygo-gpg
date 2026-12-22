package ui

import (
	"context"
	"sort"
	"strings"

	"github.com/Cyenoch/mygoicons/lucide"
	s "github.com/egoist/mygo/style"
	mui "github.com/egoist/mygo/ui"
	"github.com/web-casa/mygo-gpg/internal/buildinfo"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/i18n"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

func (a *App) renderAuditSettingsView() {
	mui.ScrollView().Style(stPageScroll).Children(func() {
		mui.Column().Style(stPageBody).Children(func() {
			mui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				a.uiTabs(a.auditTab, "audit.tab.logs", "audit.tab.settings")
			})

			mui.TabPanels(a.auditTab, a.renderAuditLogTab, a.renderSettingsTab)
		})
	})
}

func (a *App) renderAuditLogTab() {
	uiCard(func() {
		mui.Row().Style(s.Gap(10), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
			mui.TextInput(a.auditFilter).
				Placeholder(a.tr("audit.filter_placeholder")).
				Label(a.tr("audit.filter_placeholder")).
				Style(s.Grow(1))
			mui.Button(a.tr("common.refresh")).OnClick(func() { a.RefreshAll() })
		})

		mui.Show(func() bool { return a.auditMalformed.Get() > 0 }, func() {
			mui.Row().Style(stBannerWarning).Children(func() {
				mui.Icon(lucide.AlertTriangle()).Style(stIcon16)
				mui.Text(func() string {
					return i18n.Tf(a.lang.Get(), "audit.malformed_warn", a.auditMalformed.Get())
				}).Style(s.FontSize(12))
			})
		})

		mui.Dynamic(func() {
			events := a.auditEntries.Get()
			q := strings.ToLower(strings.TrimSpace(a.auditFilter.Get()))
			var matched int
			mui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
				for _, ev := range events {
					details := formatAuditDetails(ev.Details)
					if q != "" &&
						!strings.Contains(strings.ToLower(ev.Action), q) &&
						!strings.Contains(strings.ToLower(ev.Account), q) &&
						!strings.Contains(strings.ToLower(ev.Status), q) &&
						!strings.Contains(strings.ToLower(details), q) {
						continue
					}
					matched++
					tone := toneSuccess
					if ev.Status != "ok" {
						tone = toneDanger
					}
					mui.Row().Style(stSubCard, s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(10), s.Padding(8, 12)).Children(func() {
						mui.Text(ev.Timestamp.Local().Format("2006-01-02 15:04:05")).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.NoShrink(true))
						mui.Column().Style(s.Grow(1), s.Gap(2), s.MinWidth(0)).Children(func() {
							mui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
								mui.Text(ev.Action).Style(s.FontSize(12), s.FontWeight(s.Semibold))
								if ev.Account != "" {
									mui.Text(ev.Account).Style(stSmall)
								}
							})
							if details != "" {
								mui.Text(details).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.TextMuted))
							}
						})
						uiPill(ev.Status, tone)
					})
				}
				if matched == 0 {
					mui.Text(a.tr("audit.empty")).Style(stMuted)
				}
			})
		})
	})
}

func (a *App) renderSettingsTab() {
	isUnlocked := func() bool {
		st := a.status.Get()
		return st != nil && st.Unlocked
	}

	// Card 1: Multi-Vault Profiles.
	uiCard(func() {
		mui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
			mui.Text(a.tr("settings.profiles.title")).Style(stTitleMD)
			mui.PrimaryButton(a.tr("sidebar.new_profile")).Disabled(a.busy).OnClick(func() {
				a.modalProfileTargetID.Set("")
				a.modalProfileMode.Set("create")
			})
		})

		mui.Dynamic(func() {
			pIdx := a.profiles.Get()
			st := a.status.Get()
			activeID := ""
			if st != nil && st.Profile != nil {
				activeID = st.Profile.ID
			}
			if pIdx == nil || len(pIdx.Profiles) == 0 {
				return
			}
			mui.Column().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
				for _, item := range pIdx.Profiles {
					p := item
					isActive := p.ID == activeID
					isDefault := p.ID == pIdx.DefaultVaultID
					mui.Row().Style(stSubCard, s.Direction(s.Horizontal), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Width(s.Fill)).Children(func() {
						mui.Row().Style(s.Gap(8), s.Align(s.Center), s.Grow(1), s.MinWidth(0)).Children(func() {
							mui.Icon(lucide.Shield()).Style(stIcon16, s.TextColor(s.Palette.Accent))
							mui.Text(p.Name).Style(s.FontSize(13), s.FontWeight(s.Semibold))
							mui.Text(p.ID).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.TextMuted))
							if isActive {
								uiPill(a.tr("common.active"), toneSuccess)
							}
							if isDefault {
								uiPill(a.tr("common.default"), toneAccent)
							}
						})
						mui.Row().Style(s.Gap(6)).Children(func() {
							if !isActive {
								mui.Button(a.tr("settings.profiles.switch")).Disabled(a.busy).Style(s.Padding(4, 10), s.FontSize(12)).OnClick(func() {
									if err := a.SwitchProfile(p.ID); err != nil {
										a.toastError(err)
									}
								})
							}
							if !isDefault {
								mui.Button(a.tr("settings.profiles.default")).Disabled(a.busy).Style(s.Padding(4, 10), s.FontSize(12)).OnClick(func() {
									if _, err := a.svc.SetDefaultProfile(p.ID); err != nil {
										a.toastError(err)
										return
									}
									a.RefreshAll()
								})
							}
							mui.Button(a.tr("settings.profiles.rename")).Disabled(a.busy).Style(s.Padding(4, 10), s.FontSize(12)).OnClick(func() {
								a.modalProfileTargetID.Set(p.ID)
								a.modalProfileMode.Set("rename")
							})
							if len(pIdx.Profiles) > 1 {
								mui.Button(a.tr("common.delete")).Disabled(a.busy).Style(s.Padding(4, 10), s.FontSize(12), stDangerBtn).OnClick(func() {
									policy, err := a.svc.InspectProfileDeletePolicy(p.ID)
									if err != nil {
										a.toastError(err)
										return
									}
									a.alertDeleteProfPass.Set("")
									a.alertDeleteProfInit.Set(policy.Initialized)
									a.alertDeleteProfHighSec.Set(policy.HighSecurityPerOp)
									a.alertDeleteProfID.Set(p.ID)
									a.alertDeleteProfName.Set(p.Name)
									a.alertDeleteProfOpen.Set(true)
								})
							}
						})
					})
				}
			})
		})
	})

	// Card 2: Security, Locking, Clipboard & High-Security Per-Op.
	uiCard(func() {
		mui.Text(a.tr("settings.security.title")).Style(stTitleMD)
		mui.Show(func() bool { return a.settingsErr.Get() != "" }, func() {
			mui.Row().Style(stBannerDanger).Children(func() {
				mui.Icon(lucide.AlertTriangle()).Style(stIcon16)
				mui.Text(a.settingsErr).Style(s.FontSize(12), s.Grow(1))
			})
		})
		mui.Row().Style(s.Gap(12), s.Width(s.Fill)).Children(func() {
			uiFormField(a.tr("settings.auto_lock"), func() {
				mui.TextInput(a.setAutoLockMin).Label(a.tr("settings.auto_lock")).Style(s.Width(s.Fill))
			})
			uiFormField(a.tr("settings.clip_clear"), func() {
				mui.TextInput(a.setClipClearSec).Label(a.tr("settings.clip_clear")).Style(s.Width(s.Fill))
			})
		})

		uiSwitchRow(a.setCloseToTray, a.tr("settings.close_to_tray"), a.tr("settings.close_to_tray_desc"))
		mui.Divider()
		uiSwitchRow(a.setHighSecPerOp, a.tr("settings.high_sec"), a.tr("settings.high_sec_desc"))
		mui.Divider()
		uiSwitchRow(a.setAllowHWRecovery, a.tr("settings.allow_hw_recovery"), a.tr("settings.allow_hw_recovery_desc"))

		mui.PrimaryButton(a.tr("settings.save_btn")).
			Disabled(func() bool { return !isUnlocked() || a.busy.Get() }).
			OnClick(func() { a.saveVaultSettings() })
	})

	// Card 3: Hardware Unlock Capabilities & Slots.
	uiCard(func() {
		mui.Text(a.tr("settings.hw.title")).Style(stTitleMD)

		mui.Text(a.tr("settings.hw.caps")).Style(stLabel)
		mui.Dynamic(func() {
			st := a.status.Get()
			if st == nil || len(st.HardwareCaps) == 0 {
				mui.Text(a.tr("settings.hw.no_slots")).Style(stMuted)
				return
			}
			mui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
				for _, capItem := range st.HardwareCaps {
					c := capItem
					tierTone := toneMuted
					tierKey := "settings.hw.tier_platform"
					if c.TrustTier == hwunlock.TrustTierHardware {
						tierTone = toneAccent
						tierKey = "settings.hw.tier_hardware"
					}
					mui.Row().Style(stSubCard, s.Direction(s.Horizontal), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
						mui.Column().Style(s.Gap(2), s.Grow(1)).Children(func() {
							mui.Row().Style(s.Gap(6), s.Align(s.Center), s.Wrap(true)).Children(func() {
								mui.Text(hwKindDisplayName(c.Kind)).Style(s.FontSize(13), s.FontWeight(s.Semibold))
								uiPill(a.tr(tierKey), tierTone)
								if c.Available {
									uiPill(a.tr("common.active"), toneSuccess)
								} else {
									uiPill(a.tr("settings.hw.unavailable"), toneWarning)
								}
							})
							if c.Reason != "" {
								if !c.Available {
									mui.Text(c.Reason).Style(s.FontSize(12), s.TextColor(colorWarningFg))
								} else {
									mui.Text(c.Reason).Style(stSmall)
								}
							}
						})
						if c.Available {
							mui.Button(a.tr("settings.hw.enroll")).
								Disabled(func() bool { return !isUnlocked() || a.busy.Get() }).
								OnClick(func() {
									a.runAsync("settings.hw.enroll", func(ctx context.Context, _ func(func())) error {
										_, err := a.svc.EnrollHardwareSlot(ctx, c.Kind, hwKindDisplayName(c.Kind))
										return err
									}, nil)
								})
						}
					})
				}
			})
		})

		mui.Divider()
		mui.Text(a.tr("settings.hw.slots")).Style(stLabel)
		mui.Dynamic(func() {
			st := a.status.Get()
			if st == nil || st.Index == nil || len(st.Index.HardwareSlots) == 0 {
				mui.Text(a.tr("settings.hw.no_slots")).Style(stMuted)
				return
			}
			mui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
				for _, item := range st.Index.HardwareSlots {
					slot := item
					mui.Row().Style(stSubCard, s.Direction(s.Horizontal), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
						mui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
							mui.Icon(lucide.Fingerprint()).Style(stIcon16, s.TextColor(s.Palette.Accent))
							mui.Text(slot.Label).Style(s.FontSize(13), s.FontWeight(s.Medium))
							uiPill(string(slot.Kind), toneMuted)
							uiPill(string(slot.TrustTier), toneAccent)
						})
						mui.Button(a.tr("settings.hw.remove")).
							Style(s.Padding(4, 10), s.FontSize(12), stDangerBtn).
							Disabled(func() bool { return !isUnlocked() || a.busy.Get() }).
							OnClick(func() {
								a.modalRemoveHWSlotID.Set(slot.SlotID)
							})
					})
				}
			})
		})
	})

	// Card 4: Language & Manual Updates.
	uiCard(func() {
		mui.Text(a.tr("settings.app.title")).Style(stTitleMD)
		mui.Row().Style(s.Gap(12), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Width(s.Fill)).Children(func() {
			mui.Text(a.tr("settings.app.language")).Style(s.FontSize(13), s.FontWeight(s.Medium))
			mui.Row().Style(s.Gap(8)).Children(func() {
				mui.Button("简体中文").OnClick(func() { a.SetLanguage(i18n.LangZH) })
				mui.Button("English").OnClick(func() { a.SetLanguage(i18n.LangEN) })
			})
		})
		mui.Divider()
		mui.Row().Style(s.Gap(12), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Width(s.Fill)).Children(func() {
			mui.Column().Style(s.Gap(2)).Children(func() {
				mui.Text(func() string {
					return i18n.Tf(a.lang.Get(), "settings.app.version", buildinfo.Version)
				}).Style(s.FontSize(13), s.FontWeight(s.Medium))
				mui.Show(func() bool { return a.updateInfo.Get() != nil }, func() {
					mui.Text(func() string {
						info := a.updateInfo.Get()
						if info == nil {
							return ""
						}
						if info.UpdateAvail {
							return i18n.Tf(a.lang.Get(), "settings.app.update_avail", info.TagName, buildinfo.Version)
						}
						return i18n.Tf(a.lang.Get(), "settings.app.up_to_date", buildinfo.Version)
					}).Style(stSmall)
				})
			})
			mui.Button(a.tr("settings.app.check_updates")).
				Disabled(a.busy).
				OnClick(func() { a.triggerUpdateCheck() })
		})
	})
}

func (a *App) saveVaultSettings() {
	a.settingsErr.Set("")
	autoMin, err := a.parseIntInRange(a.setAutoLockMin.Peek(), "settings.auto_lock", 0, 1440)
	if err != nil {
		a.settingsErr.Set(err.Error())
		a.toastError(err)
		return
	}
	clipSec, err := a.parseIntInRange(a.setClipClearSec.Peek(), "settings.clip_clear", 5, 600)
	if err != nil {
		a.settingsErr.Set(err.Error())
		a.toastError(err)
		return
	}
	cfg := vault.DefaultSettings()
	if st := a.status.Peek(); st != nil && st.Index != nil {
		cfg = st.Index.Settings
	}
	cfg.AutoLockMinutes = autoMin
	cfg.ClipboardClearSeconds = clipSec
	cfg.CloseToTray = a.setCloseToTray.Peek()
	cfg.HighSecurityPerOp = a.setHighSecPerOp.Peek()
	cfg.DisableHardwareRecovery = !a.setAllowHWRecovery.Peek()
	cfg.Language = string(a.lang.Peek())

	a.runAsync("settings.save_btn", func(ctx context.Context, _ func(func())) error {
		_, err := a.svc.UpdateSettings(ctx, cfg)
		return err
	}, func(err error) {
		if err != nil {
			a.settingsErr.Set(err.Error())
			a.toastError(err)
			return
		}
		a.settingsErr.Set("")
		a.toastInfo(a.t("common.save"))
	})
}

func hwKindDisplayName(kind hwunlock.SlotKind) string {
	switch kind {
	case hwunlock.SlotKindMacOSTouchID:
		return "macOS Touch ID (Secure Enclave)"
	case hwunlock.SlotKindWindowsHelloPRF:
		return "Windows Hello (WebAuthn PRF)"
	case hwunlock.SlotKindWindowsDPAPI, hwunlock.SlotKindWindowsHelloTPM:
		return "Windows DPAPI (OS Convenience, non-TPM)"
	case hwunlock.SlotKindFIDO2HMACSecret:
		return "FIDO2 / Passkey Security Key (CTAP2 hmac-secret)"
	case hwunlock.SlotKindLinuxSecretService:
		return "Linux Secret Service (OS Convenience)"
	case hwunlock.SlotKindMockHardware:
		return "Mock Hardware Authenticator"
	case hwunlock.SlotKindMockConvenience:
		return "Mock OS Convenience Store"
	default:
		return string(kind)
	}
}

func formatAuditDetails(d map[string]string) string {
	if len(d) == 0 {
		return ""
	}
	keys := make([]string, 0, len(d))
	for k := range d {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+d[k])
	}
	return strings.Join(parts, "  ")
}
