package ui

import (
	"context"
	"fmt"

	"github.com/Cyenoch/mygoicons/lucide"
	s "github.com/egoist/mygo/style"
	mui "github.com/egoist/mygo/ui"
	"github.com/egoist/mygo/ui/command"
	"github.com/web-casa/mygo-gpg/internal/buildinfo"
	"github.com/web-casa/mygo-gpg/internal/i18n"
)

// Render mounts the complete 1Password + macOS Vibrancy native GPU desktop application.
func (a *App) Render() {
	c := mui.Current()
	a.bindContext(c)
	a.FlushPendingScrub()
	mui.OnCleanup(func() {
		a.clip.Cancel()
		a.ctxMu.Lock()
		if a.lockCancel != nil {
			a.lockCancel()
			a.lockCancel = nil
		}
		a.ctxMu.Unlock()
	})

	// Vibrancy setup: transparent root where OS vibrancy shows behind the sidebar;
	// opaque fallback surface on Linux or unsupported displays.
	vibrant := c.Vibrancy()
	c.Root().Style(s.Dynamic(func() s.Attr {
		if vibrant.Get() {
			return s.Background(s.Transparent)
		}
		return s.Background(colorPaneBg)
	}))
	bar := c.TitleBar()

	// Global keyboard shortcuts (Cmd on macOS, Ctrl on Windows/Linux).
	mui.Shortcut(mui.Cmd, mui.KeyK, func() { a.OpenCommandPalette() })
	mui.Shortcut(mui.Cmd, mui.KeyL, func() {
		if st := a.status.Peek(); st != nil && st.Unlocked {
			a.LockNow()
		}
	})
	mui.Shortcut(mui.Cmd, mui.Key1, func() { a.route.Set("overview") })
	mui.Shortcut(mui.Cmd, mui.Key2, func() { a.route.Set("keys") })
	mui.Shortcut(mui.Cmd, mui.Key3, func() { a.route.Set("crypto") })
	mui.Shortcut(mui.Cmd, mui.Key4, func() { a.route.Set("packages") })
	mui.Shortcut(mui.Cmd, mui.Key5, func() { a.route.Set("backup") })
	mui.Shortcut(mui.Cmd, mui.Key6, func() { a.route.Set("audit") })

	// Main horizontal split: translucent sidebar + 1px divider + opaque content pane.
	mui.Row().Style(stRootRow).Children(func() {
		mui.Row().Style(s.Dynamic(func() s.Attr {
			if a.sidebarCollapsed.Get() {
				return stSideClipHidden
			}
			return stSideClip
		})).Children(func() {
			mui.Column().Style(s.Dynamic(func() s.Attr {
				st := stSideBody
				if !vibrant.Get() {
					st = s.Of(st, s.Background(colorSidebarFall))
				}
				if a.sidebarCollapsed.Get() {
					st = s.Of(st, stSideHidden)
				}
				return st
			})).Children(func() {
				a.renderSidebar(vibrant)
			})
		})

		mui.Show(func() bool { return !a.sidebarCollapsed.Get() }, func() {
			mui.Box().Style(stDividerV)
		})

		a.renderMainPane(bar)
	})

	// Floating sidebar collapse/expand toggle next to macOS traffic lights / left inset.
	toggleLabel := func() string {
		if a.sidebarCollapsed.Get() {
			return i18n.T(a.lang.Get(), "sidebar.show")
		}
		return i18n.T(a.lang.Get(), "sidebar.hide")
	}
	mui.Box().
		Style(s.Dynamic(func() s.Attr { return s.Of(stSidebarToggle, s.Left(bar.Get().Left+8)) })).
		Role(mui.RoleButton).Focusable().Label(toggleLabel).Tooltip(toggleLabel).
		OnClick(func() { a.sidebarCollapsed.Set(!a.sidebarCollapsed.Peek()) }).
		Children(func() { mui.Icon(lucide.PanelLeft()).Style(stIcon16) })

	// Global Command Palette (Cmd+K / Ctrl+K).
	a.renderCommandPalette()

	// Modal dialogs & wizards host.
	a.renderModals()
}

func (a *App) renderSidebar(vibrant mui.Reader[bool]) {
	// Draggable top chrome area clearing macOS traffic lights.
	mui.Row().Style(s.Height(titleBarHeight), s.NoShrink(true), s.Align(s.Center), s.Padding(0, 12, 0, 14)).
		DragWindow().
		Children(func() {
			mui.Spacer()
			mui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
				mui.Icon(lucide.ShieldCheck()).Style(stIcon16, s.TextColor(s.Palette.Accent))
				mui.Text("mygo-gpg").Style(s.FontSize(13), s.FontWeight(s.Bold))
			})
		})

	// Multi-Vault Profile Switcher card at top of sidebar.
	mui.Column().Style(s.Padding(0, 12, 10, 12), s.Gap(6), s.NoShrink(true)).Children(func() {
		mui.Watch(a.activeProfileID.Get, func(newID, prevID string) {
			if newID == "" || newID == prevID {
				return
			}
			if st := a.status.Peek(); st != nil && st.Profile != nil && st.Profile.ID == newID {
				return
			}
			a.postUI(func() {
				if st := a.status.Peek(); st != nil && st.Profile != nil && st.Profile.ID == newID {
					return
				}
				if err := a.SwitchProfile(newID); err != nil {
					a.toastError(err)
				}
			})
		})

		profOpts := mui.NewMemoFunc(func() []string {
			p := a.profiles.Get()
			if p == nil || len(p.Profiles) == 0 {
				return nil
			}
			ids := make([]string, 0, len(p.Profiles))
			for _, item := range p.Profiles {
				ids = append(ids, item.ID)
			}
			return ids
		}, nil)

		hasActiveProfile := func() bool {
			p := a.profiles.Get()
			return p != nil && len(p.Profiles) > 0 && a.activeProfileID.Get() != ""
		}

		// Row 1: full-width Profile dropdown so long vault names are never squeezed.
		mui.Show(hasActiveProfile, func() {
			mui.SelectNamed(a.activeProfileID, profOpts, func(id string) string {
				if p := a.profiles.Get(); p != nil {
					for _, item := range p.Profiles {
						if item.ID == id {
							return item.Name
						}
					}
				}
				return id
			}).Disabled(a.busy).Label(a.tr("sidebar.profiles")).Style(s.Width(s.Fill), s.MinWidth(0))
		}, func() {
			mui.Row().Style(
				s.Width(s.Fill), s.MinWidth(0), s.Align(s.Center), s.Gap(6),
				s.Padding(6, 10), s.Radius(7),
				s.Background(s.Palette.Surface),
				s.BorderWidth(1), s.BorderColor(s.Palette.Border),
			).Children(func() {
				mui.Icon(lucide.Shield()).Style(stIcon16, s.TextColor(s.Palette.TextMuted))
				mui.Text(a.tr("sidebar.default_profile")).Style(s.FontSize(13), s.FontWeight(s.Medium), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
			})
		})

		// Row 2: compact vault management action row.
		mui.Row().Style(s.Gap(6), s.Width(s.Fill), s.Align(s.Center)).Children(func() {
			mui.Button("").Label(a.tr("sidebar.new_profile")).Tooltip(a.tr("sidebar.new_profile")).
				Disabled(a.busy).
				Style(s.Grow(1), s.MinWidth(0), s.Padding(4, 8), s.Gap(4), s.FontSize(11)).
				OnClick(func() { a.openCreateProfileModal() }).
				Children(func() {
					mui.Icon(lucide.Plus()).Style(stIcon16)
					mui.Text(a.tr("sidebar.new_profile")).Style(s.FontSize(11), s.FontWeight(s.Medium), s.SingleLine(true))
				})

			mui.Show(hasActiveProfile, func() {
				mui.Button("").Label(a.tr("sidebar.rename_profile")).Tooltip(a.tr("sidebar.rename_profile")).
					Disabled(a.busy).
					Style(s.Padding(5, 7), s.NoShrink(true)).
					OnClick(func() {
						if id, name := a.activeProfileInfo(); id != "" {
							a.openRenameProfileModal(id, name)
						}
					}).
					Children(func() { mui.Icon(lucide.Pencil()).Style(stIcon16) })

				mui.Button("").Label(a.tr("sidebar.delete_profile")).Tooltip(a.tr("sidebar.delete_profile")).
					Disabled(a.busy).
					Style(s.Padding(5, 7), s.NoShrink(true), stDangerBtn).
					OnClick(func() {
						if id, name := a.activeProfileInfo(); id != "" {
							a.openDeleteProfileModal(id, name)
						}
					}).
					Children(func() { mui.Icon(lucide.Trash2()).Style(stIcon16) })
			})
		})
	})

	// Primary Navigation Sidebar.
	mui.Sidebar(a.route, func() {
		mui.SidebarSection(a.tr("nav.section.vault"), nil, func() {
			mui.SidebarItem("overview", lucide.Shield(), a.tr("nav.overview")).Children(func() {
				mui.Show(func() bool {
					st := a.status.Get()
					return st != nil && st.HighSecurityPerOp
				}, func() {
					uiPill("HW", toneDanger)
				})
			})
			mui.SidebarItem("keys", lucide.KeyRound(), a.tr("nav.keys")).Children(func() {
				mui.Show(func() bool { return countExpiringKeys(a.keys.Get()) > 0 }, func() {
					uiPill(func() string { return fmt.Sprintf("%d!", countExpiringKeys(a.keys.Get())) }, toneWarning)
				})
			})
			mui.SidebarItem("crypto", lucide.FileLock(), a.tr("nav.crypto"))
			mui.SidebarItem("packages", lucide.Package(), a.tr("nav.packages"))
		})
		mui.SidebarSection(a.tr("nav.section.security"), nil, func() {
			mui.SidebarItem("backup", lucide.Archive(), a.tr("nav.backup"))
			mui.SidebarItem("audit", lucide.Settings(), a.tr("nav.audit"))
		})
	}).Label("Navigation").Style(s.Dynamic(func() s.Attr {
		if vibrant.Get() {
			return s.Of(s.Grow(1), s.Background(s.Transparent))
		}
		return s.Grow(1)
	}))

	// Bottom Security Status & Clipboard Countdown Footer.
	mui.Column().Style(s.Padding(10, 12, 14, 12), s.Gap(8), s.NoShrink(true)).Children(func() {
		mui.Divider()

		// Concealed Clipboard Auto-Clear Pill (visible only while armed).
		mui.Show(func() bool { return a.clip.Remaining().Get() > 0 }, func() {
			mui.Row().Style(
				s.Padding(7, 10), s.Radius(8), s.Gap(6), s.Align(s.Center),
				s.Background(colorAccentBg), s.TextColor(colorAccentFg),
			).Children(func() {
				mui.Icon(lucide.Copy()).Style(stIcon16)
				mui.Text(func() string {
					return i18n.Tf(a.lang.Get(), "sidebar.clip_clear_in", a.clip.Remaining().Get())
				}).Style(s.FontSize(11), s.FontWeight(s.Medium), s.Grow(1))
				mui.Button(a.tr("sidebar.clip_clear_now")).
					Style(s.Padding(2, 7), s.FontSize(11)).
					OnClick(func() {
						if a.clip.ClearNowIfOwned() {
							a.toastInfo(a.t("common.clipboard_cleared"))
						}
					})
			})
		})

		// Lock Status & Auto-Lock Countdown Card.
		mui.Row().Style(s.Padding(8, 10), s.Radius(9), s.Gap(8), s.Align(s.Center), s.Background(s.Palette.Surface), s.BorderWidth(1), s.BorderColor(s.Palette.Border)).Children(func() {
			mui.Show(func() bool {
				st := a.status.Get()
				return st != nil && st.Unlocked
			}, func() {
				mui.Icon(lucide.Unlock()).Style(stIcon16, s.TextColor(colorSuccessFg))
			}, func() {
				mui.Icon(lucide.Lock()).Style(stIcon16, s.TextColor(colorWarningFg))
			})
			mui.Column().Style(s.Grow(1), s.Gap(1), s.MinWidth(0)).Children(func() {
				mui.Text(func() string {
					st := a.status.Get()
					l := a.lang.Get()
					if st == nil || !st.Unlocked {
						return i18n.T(l, "sidebar.locked")
					}
					if st.HighSecurityPerOp {
						return i18n.T(l, "sidebar.high_sec")
					}
					return i18n.T(l, "sidebar.unlocked")
				}).Style(s.FontSize(12), s.FontWeight(s.Semibold), s.SingleLine(true))
				mui.Show(func() bool { return a.autoLockSeconds.Get() > 0 }, func() {
					mui.Text(func() string {
						return i18n.Tf(a.lang.Get(), "sidebar.auto_lock_in", formatMMSS(a.autoLockSeconds.Get()))
					}).Style(stSmall)
				})
			})
			mui.Show(func() bool {
				st := a.status.Get()
				return st != nil && st.Unlocked
			}, func() {
				mui.Button("").Label(a.tr("toolbar.lock_now")).Tooltip(a.tr("toolbar.lock_now")).
					Style(s.Padding(5, 7)).
					OnClick(func() { a.LockNow() }).
					Children(func() { mui.Icon(lucide.Lock()).Style(stIcon16) })
			})
		})
	})
}

func (a *App) renderMainPane(bar mui.Reader[mui.TitleBar]) {
	mui.Column().Style(s.Grow(1), s.MinWidth(0), s.MinHeight(0), s.Background(colorPaneBg)).Children(func() {
		// Top Draggable Titlebar / Action Header.
		mui.Row().Style(s.Dynamic(func() s.Attr {
			left := float32(22)
			if a.sidebarCollapsed.Get() {
				left += bar.Get().Left + 38
			}
			return s.Of(stHeaderRow, s.Padding(0, bar.Get().Right+18, 0, left), s.Background(colorCardBg))
		})).DragWindow().Children(func() {
			mui.Text(func() string {
				l := a.lang.Get()
				switch a.route.Get() {
				case "keys":
					return i18n.T(l, "keys.title")
				case "crypto":
					return i18n.T(l, "crypto.title")
				case "packages":
					return i18n.T(l, "pkg.title")
				case "backup":
					return i18n.T(l, "backup.title")
				case "audit":
					return i18n.T(l, "audit.title")
				default:
					return i18n.T(l, "nav.overview")
				}
			}).Style(s.FontSize(15), s.FontWeight(s.Bold), s.NoWrap(true))

			mui.Spacer()

			// Busy Spinner Indicator.
			mui.Show(a.busy, func() {
				mui.Row().Style(s.Gap(6), s.Align(s.Center), s.Padding(4, 10), s.Radius(999), s.Background(colorAccentBg), s.TextColor(colorAccentFg)).Children(func() {
					mui.Spinner().Style(s.Width(14), s.Height(14))
					mui.Text(func() string {
						if lbl := a.busyLabel.Get(); lbl != "" {
							return lbl
						}
						return i18n.T(a.lang.Get(), "toolbar.busy")
					}).Style(s.FontSize(11), s.FontWeight(s.Medium))
				})
			})

			// Command Palette Trigger Pill (Cmd+K / Ctrl+K).
			mui.Button("").Label(a.tr("cmd.palette.label")).
				Style(s.Padding(5, 10), s.Gap(8), s.TextColor(s.Palette.TextMuted)).
				OnClick(func() { a.OpenCommandPalette() }).
				Children(func() {
					mui.Icon(lucide.Search()).Style(stIcon16)
					mui.Text(a.tr("toolbar.search_hint")).Style(s.FontSize(12))
					mui.Text(mui.ShortcutText(mui.Cmd, mui.KeyK)).Style(s.FontSize(11), s.Padding(1, 5), s.Radius(4), s.Background(s.Palette.SurfaceHover))
				})

			// Quick Language Toggle (中文 <-> EN).
			mui.Button(a.tr("toolbar.lang_switch")).
				Label(a.tr("cmd.switch_lang")).
				Style(s.Padding(5, 10), s.FontSize(12)).
				OnClick(func() {
					if a.lang.Peek() == i18n.LangZH {
						a.SetLanguage(i18n.LangEN)
					} else {
						a.SetLanguage(i18n.LangZH)
					}
				})

			// Quick Lock Button when unlocked.
			mui.Show(func() bool {
				st := a.status.Get()
				return st != nil && st.Unlocked
			}, func() {
				mui.Button(a.tr("toolbar.lock_now")).
					Style(s.Padding(5, 10), s.FontSize(12)).
					OnClick(func() { a.LockNow() })
			})
		})

		mui.Divider()

		// App-level operation intent banner (visible while awaiting hardware confirmation on platforms
		// such as Windows Hello / FIDO2 whose OS dialogs do not display promptReason).
		mui.Show(func() bool { return a.opIntent.Get() != "" }, func() {
			mui.Column().Style(s.Padding(10, 22, 0, 22), s.NoShrink(true)).Children(func() {
				mui.Row().Style(stBannerAccent, s.Width(s.Fill)).Children(func() {
					mui.Icon(lucide.Fingerprint()).Style(stIcon18)
					mui.Column().Style(s.Gap(2), s.Grow(1), s.MinWidth(0)).Children(func() {
						mui.Text(func() string {
							return i18n.T(a.lang.Get(), "intent.banner_title") + " " + a.opIntent.Get()
						}).Style(s.FontSize(12), s.FontWeight(s.Semibold)).Selectable()
						mui.Text(a.tr("intent.banner_app_only_note")).Style(s.FontSize(11))
					})
				})
			})
		})

		// Main Route Body.
		mui.Column().Style(s.Grow(1), s.MinWidth(0), s.MinHeight(0)).Children(func() {
			mui.Dynamic(func() {
				switch a.route.Get() {
				case "keys":
					a.renderKeysView()
				case "crypto":
					a.renderCryptoView()
				case "packages":
					a.renderPackagesView()
				case "backup":
					a.renderBackupView()
				case "audit":
					a.renderAuditSettingsView()
				default:
					a.renderOverviewView()
				}
			})
		})
	})
}

func (a *App) renderCommandPalette() {
	items := mui.NewMemoFunc(func() []command.Item {
		l := a.lang.Get()
		st := a.status.Get()
		unlocked := st != nil && st.Unlocked
		pIdx := a.profiles.Get()
		hasActiveProfile := pIdx != nil && len(pIdx.Profiles) > 0 && a.activeProfileID.Get() != ""
		return []command.Item{
			{ID: "nav:overview", Title: i18n.T(l, "nav.overview"), Keywords: "home unlock dashboard vault", Shortcut: command.Shortcut{Mods: mui.Cmd, Key: mui.Key1}},
			{ID: "nav:keys", Title: i18n.T(l, "nav.keys"), Keywords: "gpg pgp subkey fingerprint wkd", Shortcut: command.Shortcut{Mods: mui.Cmd, Key: mui.Key2}},
			{ID: "nav:crypto", Title: i18n.T(l, "nav.crypto"), Keywords: "encrypt decrypt clearsign verify file folder", Shortcut: command.Shortcut{Mods: mui.Cmd, Key: mui.Key3}},
			{ID: "nav:packages", Title: i18n.T(l, "nav.packages"), Keywords: "rpm repomd deb apt repository sign", Shortcut: command.Shortcut{Mods: mui.Cmd, Key: mui.Key4}},
			{ID: "nav:backup", Title: i18n.T(l, "nav.backup"), Keywords: "export restore mygogpg gpgvault migrate totp recovery", Shortcut: command.Shortcut{Mods: mui.Cmd, Key: mui.Key5}},
			{ID: "nav:audit", Title: i18n.T(l, "nav.audit"), Keywords: "audit log settings profile high security hardware", Shortcut: command.Shortcut{Mods: mui.Cmd, Key: mui.Key6}},
			{ID: "act:profile_new", Title: i18n.T(l, "cmd.profile_new"), Keywords: "vault profile create new add"},
			{ID: "act:profile_rename", Title: i18n.T(l, "cmd.profile_rename"), Keywords: "vault profile rename edit name", Disabled: !hasActiveProfile},
			{ID: "act:profile_delete", Title: i18n.T(l, "cmd.profile_delete"), Keywords: "vault profile delete remove destroy", Disabled: !hasActiveProfile},
			{ID: "act:lock", Title: i18n.T(l, "cmd.lock"), Keywords: "lock zeroize", Disabled: !unlocked, Shortcut: command.Shortcut{Mods: mui.Cmd, Key: mui.KeyL}},
			{ID: "act:genkey", Title: i18n.T(l, "cmd.generate_key"), Keywords: "ed25519 rsa keygen", Disabled: !unlocked},
			{ID: "act:importkey", Title: i18n.T(l, "cmd.import_key"), Keywords: "import asc gpg", Disabled: !unlocked},
			{ID: "act:wkd", Title: i18n.T(l, "cmd.wkd_lookup"), Keywords: "wkd keyserver openpgp email"},
			{ID: "act:sidebar", Title: i18n.T(l, "cmd.toggle_sidebar"), Keywords: "sidebar collapse"},
			{ID: "act:lang", Title: i18n.T(l, "cmd.switch_lang"), Keywords: "language chinese english i18n 中文"},
			{ID: "act:updates", Title: i18n.T(l, "cmd.check_updates"), Keywords: "update github release version"},
		}
	}, nil)

	command.Palette(a.pal, items, func(id string) {
		switch id {
		case "nav:overview":
			a.route.Set("overview")
		case "nav:keys":
			a.route.Set("keys")
		case "nav:crypto":
			a.route.Set("crypto")
		case "nav:packages":
			a.route.Set("packages")
		case "nav:backup":
			a.route.Set("backup")
		case "nav:audit":
			a.route.Set("audit")
		case "act:profile_new":
			a.openCreateProfileModal()
		case "act:profile_rename":
			if id, name := a.activeProfileInfo(); id != "" {
				a.openRenameProfileModal(id, name)
			}
		case "act:profile_delete":
			if id, name := a.activeProfileInfo(); id != "" {
				a.openDeleteProfileModal(id, name)
			}
		case "act:lock":
			a.LockNow()
		case "act:genkey":
			a.route.Set("keys")
			a.modalGenKeyOpen.Set(true)
		case "act:importkey":
			a.route.Set("keys")
			a.modalImportKeyOpen.Set(true)
		case "act:wkd":
			a.wkdResult.Set(nil)
			a.modalWKDOpen.Set(true)
		case "act:sidebar":
			a.sidebarCollapsed.Set(!a.sidebarCollapsed.Peek())
		case "act:lang":
			if a.lang.Peek() == i18n.LangZH {
				a.SetLanguage(i18n.LangEN)
			} else {
				a.SetLanguage(i18n.LangZH)
			}
		case "act:updates":
			a.triggerUpdateCheck()
		}
	})
}

func (a *App) triggerUpdateCheck() {
	a.runAsync("settings.app.check_updates", func(ctx context.Context, post func(func())) error {
		info, err := a.svc.CheckUpdates(ctx)
		if err != nil {
			return err
		}
		post(func() { a.updateInfo.Set(info) })
		return nil
	}, func(err error) {
		if err != nil {
			a.toastError(err)
			return
		}
		if info := a.updateInfo.Peek(); info != nil {
			if info.UpdateAvail {
				a.toastInfo(a.tf("settings.app.update_avail", info.TagName, buildinfo.Version))
			} else {
				a.toastInfo(a.tf("settings.app.up_to_date", buildinfo.Version))
			}
		}
	})
}
