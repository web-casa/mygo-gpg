package ui

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/Cyenoch/mygoicons/lucide"
	"github.com/egoist/mygo"
	s "github.com/egoist/mygo/style"
	mui "github.com/egoist/mygo/ui"
	"github.com/web-casa/mygo-gpg/internal/apt"
	"github.com/web-casa/mygo-gpg/internal/i18n"
)

func (a *App) renderPackagesView() {
	mui.ScrollView().Style(stPageScroll).Children(func() {
		mui.Column().Style(stPageBody).Children(func() {
			mui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				a.uiTabs(a.pkgTab, "pkg.tab.rpm", "pkg.tab.apt")
			})

			mui.TabPanels(a.pkgTab, a.renderRPMTab, a.renderAPTTab)
		})
	})
}

func (a *App) isSelectedSignerV6OrPQC(selection string) bool {
	fpr := strings.TrimSpace(selection)
	if fpr == "__default__" {
		fpr = a.defaultSigningKey.Get()
	}
	if fpr == "" {
		return false
	}
	for _, k := range a.keys.Get() {
		if strings.EqualFold(k.Fingerprint, fpr) {
			return isKeyV6OrPQC(k)
		}
	}
	return false
}

func (a *App) packageKeyDisplayName(fpr string, emptyKey string) string {
	l := a.lang.Get()
	if fpr == "" {
		return i18n.T(l, emptyKey)
	}
	if fpr == "__default__" {
		defFpr := a.defaultSigningKey.Get()
		for _, k := range a.keys.Get() {
			if strings.EqualFold(k.Fingerprint, defFpr) && isKeyV6OrPQC(k) {
				return i18n.T(l, "crypto.signer.default") + " " + i18n.T(l, "pkg.signer_v6_suffix")
			}
		}
		return i18n.T(l, "crypto.signer.default")
	}
	for _, k := range a.keys.Get() {
		if strings.EqualFold(k.Fingerprint, fpr) {
			base := fmt.Sprintf("%s (%s)", k.UserID, keyDisplayID(k))
			if isKeyV6OrPQC(k) {
				return base + " " + i18n.T(l, "pkg.signer_v6_suffix")
			}
			return base
		}
	}
	return shortKeyID(fpr)
}

func (a *App) renderRPMTab() {
	isUnlocked := func() bool {
		st := a.status.Get()
		return st != nil && st.Unlocked
	}
	rpmSignerIsV6 := func() bool {
		return a.isSelectedSignerV6OrPQC(a.rpmSigner.Get())
	}
	signOpts := a.signingKeyOptions()

	// RPM Batch Sign & Verify Card.
	uiCard(func() {
		uiDropZone(a.rpmDropOver, lucide.Package(), a.tr("pkg.rpm.drop_title"), a.tr("pkg.rpm.drop_hint"), func(files []string) {
			a.appendUniquePaths(a.rpmFiles, files, ".rpm")
		})

		mui.Show(rpmSignerIsV6, func() {
			mui.Row().Style(stBannerWarning, s.Width(s.Fill)).Children(func() {
				mui.Icon(lucide.AlertTriangle()).Style(stIcon18)
				mui.Text(a.tr("pkg.v6_guard_warn")).Style(s.FontSize(12), s.Grow(1))
			})
		})

		mui.Row().Style(s.Gap(12), s.Width(s.Fill), s.Wrap(true)).Children(func() {
			mui.Column().Style(s.Grow(1), s.MinWidth(220), s.Gap(5)).Children(func() {
				mui.Text(a.tr("crypto.signer")).Style(stLabel)
				mui.SelectNamed(a.rpmSigner, signOpts, func(v string) string {
					return a.packageKeyDisplayName(v, "crypto.signer.none")
				}).Label(a.tr("crypto.signer")).Style(s.Width(s.Fill))
			})
			mui.Column().Style(s.Grow(1), s.MinWidth(200), s.Gap(5)).Children(func() {
				mui.Text(a.tr("crypto.key_pass")).Style(stLabel)
				mui.TextInput(a.rpmKeyPass).Password(true).Label(a.tr("crypto.key_pass")).Style(s.Width(s.Fill))
			})
		})

		mui.Row().Style(s.Gap(8), s.Wrap(true)).Children(func() {
			mui.Button(a.tr("pkg.rpm.add_files")).OnClick(func() {
				a.openFileDialog(mygo.OpenDialogOptions{
					Title:    a.t("pkg.rpm.add_files"),
					Multiple: true,
					Filters:  []mygo.FileFilter{{Name: "RPM Packages", Extensions: []string{"rpm"}}},
				}, func(paths []string) {
					a.appendUniquePaths(a.rpmFiles, paths, ".rpm")
				})
			})
			mui.PrimaryButton(a.tr("pkg.rpm.batch_sign")).
				Disabled(func() bool { return !isUnlocked() || a.busy.Get() || len(a.rpmFiles.Get()) == 0 || rpmSignerIsV6() }).
				OnClick(func() { a.doBatchRPM(true) })
			mui.Button(a.tr("pkg.rpm.batch_verify")).
				Disabled(func() bool { return !isUnlocked() || a.busy.Get() || len(a.rpmFiles.Get()) == 0 }).
				OnClick(func() { a.doBatchRPM(false) })
			mui.Button(a.tr("common.clear")).
				Disabled(func() bool { return len(a.rpmFiles.Get()) == 0 && len(a.rpmResults.Get()) == 0 }).
				OnClick(func() {
					a.rpmFiles.Set(nil)
					a.rpmResults.Set(nil)
				})
		})

		// Queued RPM Files.
		mui.Dynamic(func() {
			list := a.rpmFiles.Get()
			if len(list) == 0 {
				mui.Text(a.tr("pkg.rpm.queue_empty")).Style(stMuted)
				return
			}
			mui.Column().Style(s.Gap(5), s.Width(s.Fill)).Children(func() {
				for _, p := range list {
					path := p
					mui.Row().Style(stSubCard, s.Direction(s.Horizontal), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Padding(7, 10)).Children(func() {
						mui.Text(path).Style(s.Font("monospace"), s.FontSize(12), s.Grow(1), s.SingleLine(true))
						mui.Button("").Label(a.tr("common.delete")).Style(s.Padding(3, 6)).OnClick(func() {
							a.removePath(a.rpmFiles, path)
						}).Children(func() { mui.Icon(lucide.X()).Style(stIcon16) })
					})
				}
			})
		})

		// RPM Batch Results.
		mui.Show(func() bool { return len(a.rpmResults.Get()) > 0 }, func() {
			mui.Column().Style(s.Gap(5), s.Width(s.Fill)).Children(func() {
				mui.Dynamic(func() {
					for _, line := range a.rpmResults.Get() {
						mui.Text(line).Style(stMonoBlock, s.Width(s.Fill)).Selectable()
					}
				})
			})
		})
	})

	// repomd.xml Card.
	uiCard(func() {
		mui.Text(a.tr("pkg.rpm.repomd_title")).Style(stTitleMD)
		uiFormField(a.tr("pkg.rpm.repomd_path"), func() {
			mui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
				mui.TextInput(a.repomdPath).Label(a.tr("pkg.rpm.repomd_path")).Style(s.Grow(1))
				mui.Button(a.tr("common.browse")).OnClick(func() {
					a.openFileDialog(mygo.OpenDialogOptions{
						Title:   a.t("pkg.rpm.repomd_path"),
						Filters: []mygo.FileFilter{{Name: "XML", Extensions: []string{"xml"}}},
					}, func(paths []string) { a.repomdPath.Set(paths[0]) })
				})
			})
		})
		mui.Row().Style(s.Gap(8)).Children(func() {
			mui.PrimaryButton(a.tr("pkg.rpm.sign_repomd")).
				Disabled(func() bool { return !isUnlocked() || a.busy.Get() || rpmSignerIsV6() }).
				OnClick(func() {
					p := strings.TrimSpace(a.repomdPath.Peek())
					if p == "" {
						a.toastError(errors.New("repomd.xml path is required"))
						return
					}
					signer := a.resolveSignerSelection(a.rpmSigner.Peek())
					kp := a.rpmKeyPass.Peek()
					a.runAsync("pkg.rpm.sign_repomd", func(ctx context.Context, post func(func())) error {
						out, err := a.svc.SignRepomd(ctx, p, "", signer, "", kp)
						if err != nil {
							return err
						}
						post(func() { a.repomdResult.Set("Signed -> " + out) })
						return nil
					}, nil)
				})
			mui.Button(a.tr("pkg.rpm.verify_repomd")).
				Disabled(func() bool { return !isUnlocked() || a.busy.Get() }).
				OnClick(func() {
					p := strings.TrimSpace(a.repomdPath.Peek())
					if p == "" {
						a.toastError(errors.New("repomd.xml path is required"))
						return
					}
					a.runAsync("pkg.rpm.verify_repomd", func(ctx context.Context, post func(func())) error {
						vr, err := a.svc.VerifyRepomd(ctx, p, p+".asc")
						if err != nil {
							return err
						}
						post(func() {
							a.repomdResult.Set(fmt.Sprintf("repomd.xml.asc valid=%t | status=%s | signer=%s", vr.Valid, vr.Status, vr.SignerFingerprint))
						})
						return nil
					}, nil)
				})
		})
		mui.Show(func() bool { return a.repomdResult.Get() != "" }, func() {
			mui.Text(a.repomdResult).Style(stMonoBlock, s.Width(s.Fill)).Selectable()
		})
	})
}

func (a *App) doBatchRPM(sign bool) {
	files := append([]string(nil), a.rpmFiles.Peek()...)
	if len(files) == 0 {
		return
	}
	signer := a.resolveSignerSelection(a.rpmSigner.Peek())
	kp := a.rpmKeyPass.Peek()
	labelKey := "pkg.rpm.batch_verify"
	if sign {
		labelKey = "pkg.rpm.batch_sign"
	}
	a.runAsync(labelKey, func(ctx context.Context, post func(func())) error {
		results := make([]string, 0, len(files))
		for _, f := range files {
			if sign {
				sr, err := a.svc.SignRPM(ctx, f, "", signer, "", kp)
				if err != nil {
					results = append(results, fmt.Sprintf("[ERR] %s: %v", filepath.Base(f), err))
					continue
				}
				results = append(results, fmt.Sprintf("[SIGNED] %s (%s-%s-%s.%s) | %s+%s",
					filepath.Base(f), sr.Package.Name, sr.Package.Version, sr.Package.Release, sr.Package.Arch,
					sr.HeaderSigTag, sr.PayloadSigTag))
			} else {
				vr, err := a.svc.VerifyRPM(ctx, f)
				if err != nil {
					results = append(results, fmt.Sprintf("[ERR] %s: %v", filepath.Base(f), err))
					continue
				}
				results = append(results, formatRPMVerifyLine(filepath.Base(f), vr))
			}
		}
		post(func() { a.rpmResults.Set(results) })
		return nil
	}, nil)
}

func (a *App) renderAPTTab() {
	isUnlocked := func() bool {
		st := a.status.Get()
		return st != nil && st.Unlocked
	}
	aptSignerIsV6 := func() bool {
		return a.isSelectedSignerV6OrPQC(a.aptSigner.Get())
	}
	signOpts := a.signingKeyOptions()

	// Card 1: .deb Package Inspector.
	uiCard(func() {
		mui.Text(a.tr("pkg.deb.inspect_title")).Style(stTitleMD)
		uiFormField(a.tr("pkg.deb.inspect_path"), func() {
			mui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
				mui.TextInput(a.debInspectPath).Label(a.tr("pkg.deb.inspect_path")).Style(s.Grow(1))
				mui.Button(a.tr("common.browse")).OnClick(func() {
					a.openFileDialog(mygo.OpenDialogOptions{
						Title:   a.t("pkg.deb.inspect_path"),
						Filters: []mygo.FileFilter{{Name: "Debian Packages", Extensions: []string{"deb"}}},
					}, func(paths []string) { a.debInspectPath.Set(paths[0]) })
				})
				mui.Button(a.tr("pkg.deb.inspect_btn")).
					Disabled(a.busy).
					OnClick(func() {
						p := strings.TrimSpace(a.debInspectPath.Peek())
						if p == "" {
							a.toastError(errors.New(".deb file path is required"))
							return
						}
						a.runAsync("pkg.deb.inspect_btn", func(_ context.Context, post func(func())) error {
							deb, err := a.svc.InspectDeb(p)
							if err != nil {
								return err
							}
							post(func() { a.debInspectResult.Set(deb) })
							return nil
						}, nil)
					})
			})
		})
		mui.Dynamic(func() {
			deb := a.debInspectResult.Get()
			if deb == nil {
				return
			}
			summary := fmt.Sprintf("Package: %s\nVersion: %s\nArchitecture: %s\nSize: %d bytes\nSHA256: %s",
				deb.Package, deb.Version, deb.Architecture, deb.Size, deb.SHA256)
			mui.Text(summary).Style(stMonoBlock, s.Width(s.Fill)).Selectable()
		})
	})

	// Card 2: Build & Sign APT Repository.
	uiCard(func() {
		mui.Text(a.tr("pkg.apt.build_title")).Style(stTitleMD)
		uiDropZone(a.aptDropOver, lucide.Database(), a.tr("pkg.apt.drop_title"), a.tr("pkg.apt.drop_hint"), func(files []string) {
			a.appendUniquePaths(a.aptDebFiles, files, ".deb")
		})

		mui.Row().Style(s.Gap(8)).Children(func() {
			mui.Button(a.tr("pkg.apt.add_debs")).OnClick(func() {
				a.openFileDialog(mygo.OpenDialogOptions{
					Title:    a.t("pkg.apt.add_debs"),
					Multiple: true,
					Filters:  []mygo.FileFilter{{Name: "Debian Packages", Extensions: []string{"deb"}}},
				}, func(paths []string) { a.appendUniquePaths(a.aptDebFiles, paths, ".deb") })
			})
			mui.Button(a.tr("common.clear")).
				Disabled(func() bool { return len(a.aptDebFiles.Get()) == 0 }).
				OnClick(func() { a.aptDebFiles.Set(nil) })
		})

		mui.Dynamic(func() {
			list := a.aptDebFiles.Get()
			if len(list) == 0 {
				return
			}
			mui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
				for _, p := range list {
					path := p
					mui.Row().Style(stSubCard, s.Direction(s.Horizontal), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Padding(6, 10)).Children(func() {
						mui.Text(path).Style(s.Font("monospace"), s.FontSize(12), s.Grow(1), s.SingleLine(true))
						mui.Button("").Label(a.tr("common.delete")).Style(s.Padding(3, 6)).OnClick(func() {
							a.removePath(a.aptDebFiles, path)
						}).Children(func() { mui.Icon(lucide.X()).Style(stIcon16) })
					})
				}
			})
		})

		// Explicit visible APT Signing Key & Key Passphrase controls.
		mui.Show(aptSignerIsV6, func() {
			mui.Row().Style(stBannerWarning, s.Width(s.Fill)).Children(func() {
				mui.Icon(lucide.AlertTriangle()).Style(stIcon18)
				mui.Text(a.tr("pkg.v6_guard_warn")).Style(s.FontSize(12), s.Grow(1))
			})
		})

		mui.Row().Style(s.Gap(12), s.Width(s.Fill), s.Wrap(true)).Children(func() {
			mui.Column().Style(s.Grow(1), s.MinWidth(220), s.Gap(5)).Children(func() {
				mui.Text(a.tr("crypto.signer")).Style(stLabel)
				mui.SelectNamed(a.aptSigner, signOpts, func(v string) string {
					return a.packageKeyDisplayName(v, "crypto.signer.none")
				}).Label(a.tr("crypto.signer")).Style(s.Width(s.Fill))
			})
			mui.Column().Style(s.Grow(1), s.MinWidth(200), s.Gap(5)).Children(func() {
				mui.Text(a.tr("crypto.key_pass")).Style(stLabel)
				mui.TextInput(a.aptKeyPass).Password(true).Label(a.tr("crypto.key_pass")).Style(s.Width(s.Fill))
			})
		})

		mui.Row().Style(s.Gap(12), s.Width(s.Fill), s.Align(s.End)).Children(func() {
			mui.Column().Style(s.Width(270), s.NoShrink(true), s.Gap(5)).Children(func() {
				mui.Text(a.tr("pkg.apt.layout")).Style(stLabel)
				mui.SelectNamed(a.aptLayout, []string{string(apt.LayoutStandard), string(apt.LayoutFlat)}, func(v string) string {
					if v == string(apt.LayoutFlat) {
						return i18n.T(a.lang.Get(), "pkg.apt.layout.flat")
					}
					return i18n.T(a.lang.Get(), "pkg.apt.layout.standard")
				}).Label(a.tr("pkg.apt.layout")).Style(s.Width(s.Fill))
			})
			mui.Column().Style(s.Grow(1), s.MinWidth(0), s.Gap(5)).Children(func() {
				mui.Text(a.tr("pkg.apt.out_dir")).Style(stLabel)
				mui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
					mui.TextInput(a.aptOutDir).Label(a.tr("pkg.apt.out_dir")).Style(s.Grow(1), s.MinWidth(0))
					mui.Button(a.tr("common.browse_dir")).OnClick(func() {
						a.openFileDialog(mygo.OpenDialogOptions{Title: a.t("pkg.apt.out_dir"), Directory: true}, func(paths []string) {
							a.aptOutDir.Set(paths[0])
						})
					})
				})
			})
		})

		mui.Row().Style(s.Gap(12), s.Width(s.Fill)).Children(func() {
			uiFormField(a.tr("pkg.apt.suite"), func() {
				mui.TextInput(a.aptSuite).Label(a.tr("pkg.apt.suite")).Style(s.Width(s.Fill))
			})
			uiFormField(a.tr("pkg.apt.codename"), func() {
				mui.TextInput(a.aptCodename).Label(a.tr("pkg.apt.codename")).Style(s.Width(s.Fill))
			})
			uiFormField(a.tr("pkg.apt.component"), func() {
				mui.TextInput(a.aptComponent).Label(a.tr("pkg.apt.component")).Style(s.Width(s.Fill))
			})
		})

		mui.Row().Style(s.Gap(12), s.Width(s.Fill)).Children(func() {
			uiFormField(a.tr("pkg.apt.origin"), func() {
				mui.TextInput(a.aptOrigin).Label(a.tr("pkg.apt.origin")).Style(s.Width(s.Fill))
			})
			uiFormField(a.tr("pkg.apt.label"), func() {
				mui.TextInput(a.aptLabel).Label(a.tr("pkg.apt.label")).Style(s.Width(s.Fill))
			})
			uiFormField(a.tr("pkg.apt.valid_days"), func() {
				mui.TextInput(a.aptValidDays).Label(a.tr("pkg.apt.valid_days")).Style(s.Width(s.Fill))
			})
		})

		uiCheckboxRow(a.aptExportPubKey, a.tr("pkg.apt.export_pubkey"))

		mui.PrimaryButton(a.tr("pkg.apt.build_btn")).
			Disabled(func() bool { return !isUnlocked() || a.busy.Get() || aptSignerIsV6() }).
			OnClick(func() { a.doBuildAPTRepo() })

		mui.Show(func() bool { return a.aptBuildResult.Get() != "" }, func() {
			mui.Text(a.aptBuildResult).Style(stMonoBlock, s.Width(s.Fill)).Selectable()
		})
	})

	// Card 3: Verify APT Repository.
	uiCard(func() {
		mui.Text(a.tr("pkg.apt.verify_title")).Style(stTitleMD)
		mui.Row().Style(s.Gap(12), s.Width(s.Fill)).Children(func() {
			uiFormField(a.tr("pkg.apt.verify_dir"), func() {
				mui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
					mui.TextInput(a.aptVerifyDir).Label(a.tr("pkg.apt.verify_dir")).Style(s.Grow(1))
					mui.Button(a.tr("common.browse_dir")).OnClick(func() {
						a.openFileDialog(mygo.OpenDialogOptions{Title: a.t("pkg.apt.verify_dir"), Directory: true}, func(paths []string) {
							a.aptVerifyDir.Set(paths[0])
						})
					})
				})
			})
			uiFormField(a.tr("pkg.apt.verify_suite"), func() {
				mui.TextInput(a.aptVerifySuite).Label(a.tr("pkg.apt.verify_suite")).Style(s.Width(s.Fill))
			})
		})
		uiCheckboxRow(a.aptVerifyDebs, a.tr("pkg.apt.verify_debs"))
		mui.Button(a.tr("pkg.apt.verify_btn")).
			Disabled(func() bool { return !isUnlocked() || a.busy.Get() }).
			OnClick(func() {
				dir := strings.TrimSpace(a.aptVerifyDir.Peek())
				suite := strings.TrimSpace(a.aptVerifySuite.Peek())
				checkDebs := a.aptVerifyDebs.Peek()
				if dir == "" {
					a.toastError(errors.New("repository directory is required"))
					return
				}
				a.runAsync("pkg.apt.verify_btn", func(ctx context.Context, post func(func())) error {
					vr, err := a.svc.VerifyAPTRepo(ctx, dir, suite, checkDebs)
					if err != nil {
						return err
					}
					post(func() {
						a.aptVerifyResult.Set(fmt.Sprintf("APT Verify: valid=%t status=%s layout=%s validUntilOK=%t indexChecks=%d",
							vr.Valid, vr.Status, vr.Layout, vr.ValidUntilOK, len(vr.IndexChecks)))
					})
					return nil
				}, nil)
			})
		mui.Show(func() bool { return a.aptVerifyResult.Get() != "" }, func() {
			mui.Text(a.aptVerifyResult).Style(stMonoBlock, s.Width(s.Fill)).Selectable()
		})
	})
}

func (a *App) doBuildAPTRepo() {
	outDir := strings.TrimSpace(a.aptOutDir.Peek())
	debs := append([]string(nil), a.aptDebFiles.Peek()...)
	if outDir == "" || len(debs) == 0 {
		a.toastError(errors.New("output repository directory and at least one .deb file are required"))
		return
	}
	days, err := a.parseIntInRange(a.aptValidDays.Peek(), "pkg.apt.valid_days", 0, 3650)
	if err != nil {
		a.toastError(err)
		return
	}
	opts := apt.BuildRepoOptions{
		RepoRoot:       outDir,
		DebSources:     debs,
		Layout:         apt.RepoLayout(a.aptLayout.Peek()),
		Suite:          strings.TrimSpace(a.aptSuite.Peek()),
		Codename:       strings.TrimSpace(a.aptCodename.Peek()),
		Component:      strings.TrimSpace(a.aptComponent.Peek()),
		Origin:         strings.TrimSpace(a.aptOrigin.Peek()),
		Label:          strings.TrimSpace(a.aptLabel.Peek()),
		CopyDebsToPool: true,
	}
	if days > 0 {
		opts.ValidFor = time.Duration(days) * 24 * time.Hour
	}
	if a.aptExportPubKey.Peek() {
		opts.PubKeyArmorName = "repo.asc"
		opts.PubKeyBinName = "repo.gpg"
	}
	signer := a.resolveSignerSelection(a.aptSigner.Peek())
	kp := a.aptKeyPass.Peek()

	a.runAsync("pkg.apt.build_btn", func(ctx context.Context, post func(func())) error {
		res, err := a.svc.BuildAndSignAPTRepo(ctx, opts, signer, "", kp)
		if err != nil {
			return err
		}
		post(func() {
			a.aptVerifyDir.Set(res.RepoRoot)
			a.aptVerifySuite.Set(res.Suite)
			a.aptBuildResult.Set(fmt.Sprintf("APT Repo Built: layout=%s packages=%d\nInRelease: %s\nRelease.gpg: %s",
				res.Layout, res.PackageCount, res.InReleasePath, res.ReleaseGPG))
		})
		return nil
	}, nil)
}

func (a *App) appendUniquePaths(sig *mui.Signal[[]string], incoming []string, extFilter string) {
	cur := append([]string(nil), sig.Peek()...)
	seen := make(map[string]bool, len(cur))
	for _, p := range cur {
		seen[p] = true
	}
	for _, p := range incoming {
		if extFilter != "" && !strings.HasSuffix(strings.ToLower(p), extFilter) {
			continue
		}
		if !seen[p] {
			seen[p] = true
			cur = append(cur, p)
		}
	}
	sig.Set(cur)
}

func (a *App) removePath(sig *mui.Signal[[]string], target string) {
	cur := sig.Peek()
	out := make([]string, 0, len(cur))
	for _, p := range cur {
		if p != target {
			out = append(out, p)
		}
	}
	sig.Set(out)
}
