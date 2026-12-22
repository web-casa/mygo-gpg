package ui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Cyenoch/mygoicons/lucide"
	"github.com/egoist/mygo"
	s "github.com/egoist/mygo/style"
	mui "github.com/egoist/mygo/ui"
	"github.com/web-casa/mygo-gpg/internal/app"
	"github.com/web-casa/mygo-gpg/internal/i18n"
)

func (a *App) renderCryptoView() {
	mui.ScrollView().Style(stPageScroll).Children(func() {
		mui.Column().Style(stPageBody).Children(func() {
			mui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				a.uiTabs(a.cryptoTab, "crypto.tab.text", "crypto.tab.files")
			})

			mui.TabPanels(a.cryptoTab, a.renderTextCryptoTab, a.renderFileCryptoTab)
		})
	})
}

func (a *App) trustedRecipientOptions() *mui.Memo[[]string] {
	return mui.NewMemoFunc(func() []string {
		out := []string{""}
		for _, k := range a.keys.Get() {
			if k.Trusted && k.Status == "active" {
				out = append(out, k.Fingerprint)
			}
		}
		return out
	}, nil)
}

func (a *App) signingKeyOptions() *mui.Memo[[]string] {
	return mui.NewMemoFunc(func() []string {
		out := []string{"__default__", ""}
		for _, k := range a.keys.Get() {
			if k.HasSecret && k.Status == "active" {
				out = append(out, k.Fingerprint)
			}
		}
		return out
	}, nil)
}

func (a *App) keyDisplayName(fpr string, emptyKey string) string {
	l := a.lang.Get()
	if fpr == "" {
		return i18n.T(l, emptyKey)
	}
	if fpr == "__default__" {
		return i18n.T(l, "crypto.signer.default")
	}
	for _, k := range a.keys.Get() {
		if strings.EqualFold(k.Fingerprint, fpr) {
			suffix := ""
			ver := effectiveKeyVersion(k)
			if ver == 6 && k.PostQuantum {
				suffix = " [v6 PQC]"
			} else if ver == 6 {
				suffix = " [v6]"
			} else if k.PostQuantum {
				suffix = " [PQC]"
			}
			return fmt.Sprintf("%s (%s)%s", k.UserID, keyDisplayID(k), suffix)
		}
	}
	return shortKeyID(fpr)
}

func (a *App) renderTextCryptoTab() {
	isUnlocked := func() bool {
		st := a.status.Get()
		return st != nil && st.Unlocked
	}
	recOpts := a.trustedRecipientOptions()
	signOpts := a.signingKeyOptions()

	uiCard(func() {
		mui.Row().Style(s.Gap(14), s.Width(s.Fill), s.Wrap(true)).Children(func() {
			mui.Column().Style(s.Grow(1), s.MinWidth(220), s.Gap(5)).Children(func() {
				mui.Text(a.tr("crypto.recipient")).Style(stLabel)
				mui.SelectNamed(a.textRecipient, recOpts, func(v string) string {
					return a.keyDisplayName(v, "crypto.recipient.none")
				}).Label(a.tr("crypto.recipient")).Style(s.Width(s.Fill))
			})
			mui.Column().Style(s.Grow(1), s.MinWidth(220), s.Gap(5)).Children(func() {
				mui.Text(a.tr("crypto.signer")).Style(stLabel)
				mui.SelectNamed(a.textSigner, signOpts, func(v string) string {
					return a.keyDisplayName(v, "crypto.signer.none")
				}).Label(a.tr("crypto.signer")).Style(s.Width(s.Fill))
			})
		})

		mui.Row().Style(s.Gap(14), s.Width(s.Fill)).Children(func() {
			uiFormField(a.tr("crypto.sym_pass"), func() {
				mui.TextInput(a.textSymPass).Password(true).Label(a.tr("crypto.sym_pass")).Style(s.Width(s.Fill))
			})
			uiFormField(a.tr("crypto.key_pass"), func() {
				mui.TextInput(a.textKeyPass).Password(true).Label(a.tr("crypto.key_pass")).Style(s.Width(s.Fill))
			})
		})

		// Action Buttons.
		mui.Row().Style(s.Gap(8), s.Wrap(true), s.Width(s.Fill)).Children(func() {
			mui.PrimaryButton(a.tr("crypto.btn.encrypt")).
				Disabled(func() bool { return !isUnlocked() || a.busy.Get() }).
				OnClick(func() {
					src := a.textInput.Peek()
					req := a.buildEncryptReq(true)
					a.textVerifyStatus.Set("")
					a.textVerifyKind.Set(verifyNone)
					a.runAsync("crypto.btn.encrypt", func(ctx context.Context, post func(func())) error {
						out, err := a.svc.EncryptText(ctx, src, req)
						if err != nil {
							return err
						}
						post(func() {
							a.textOutput.Set(out)
							a.textSymPass.Set("")
							a.textKeyPass.Set("")
						})
						return nil
					}, nil)
				})

			mui.Button(a.tr("crypto.btn.decrypt")).
				Disabled(func() bool { return !isUnlocked() || a.busy.Get() }).
				OnClick(func() {
					src := a.textInput.Peek()
					kp := a.textKeyPass.Peek()
					sp := a.textSymPass.Peek()
					a.runAsync("crypto.btn.decrypt", func(ctx context.Context, post func(func())) error {
						plain, res, err := a.svc.DecryptText(ctx, []byte(src), kp, sp)
						if err != nil {
							return err
						}
						post(func() {
							a.textOutput.Set(plain)
							a.textSymPass.Set("")
							a.textKeyPass.Set("")
							switch {
							case res != nil && res.IsSigned && res.SignatureValid:
								a.textVerifyKind.Set(verifyValid)
								a.textVerifyStatus.Set(a.tf("crypto.sig.valid", shortKeyID(res.SignerFpr)))
							case res != nil && res.IsSigned && !res.SignatureValid:
								reason := res.SignatureError
								if reason == "" {
									reason = "unverified"
								}
								a.textVerifyKind.Set(verifyInvalid)
								a.textVerifyStatus.Set(a.tf("crypto.sig.invalid", reason))
							default:
								a.textVerifyKind.Set(verifyUnsigned)
								a.textVerifyStatus.Set(a.t("crypto.sig.unsigned"))
							}
						})
						return nil
					}, nil)
				})

			mui.Button(a.tr("crypto.btn.clearsign")).
				Disabled(func() bool { return !isUnlocked() || a.busy.Get() }).
				OnClick(func() {
					src := a.textInput.Peek()
					signer := a.resolveSignerSelection(a.textSigner.Peek())
					kp := a.textKeyPass.Peek()
					a.textVerifyStatus.Set("")
					a.textVerifyKind.Set(verifyNone)
					a.runAsync("crypto.btn.clearsign", func(ctx context.Context, post func(func())) error {
						out, err := a.svc.SignTextClearsign(ctx, src, signer, "", kp)
						if err != nil {
							return err
						}
						post(func() {
							a.textOutput.Set(out)
							a.textKeyPass.Set("")
						})
						return nil
					}, nil)
				})

			mui.Button(a.tr("crypto.btn.verify")).
				Disabled(func() bool { return !isUnlocked() || a.busy.Get() }).
				OnClick(func() {
					src := a.textInput.Peek()
					a.runAsync("crypto.btn.verify", func(ctx context.Context, post func(func())) error {
						res, err := a.svc.VerifyTextClearsign(ctx, []byte(src))
						if err != nil {
							return err
						}
						post(func() {
							if res.Valid {
								a.textOutput.Set(res.Plaintext)
								a.textVerifyKind.Set(verifyValid)
								a.textVerifyStatus.Set(a.tf("crypto.sig.valid", shortKeyID(res.SignerFingerprint)))
							} else {
								// [S1-P2-3] Never place untrusted plaintext into output on invalid signature.
								a.textOutput.Set("")
								reason := res.Status
								if res.Error != "" {
									reason = res.Status + ": " + res.Error
								}
								a.textVerifyKind.Set(verifyInvalid)
								a.textVerifyStatus.Set(a.tf("crypto.sig.invalid", reason))
							}
						})
						return nil
					}, nil)
				})

			mui.Spacer()

			mui.Button(a.tr("crypto.btn.swap")).OnClick(func() {
				out := a.textOutput.Peek()
				if out != "" {
					a.textInput.Set(out)
					a.textOutput.Set("")
					a.textVerifyStatus.Set("")
					a.textVerifyKind.Set(verifyNone)
				}
			})

			mui.Button(a.tr("common.clear")).OnClick(func() {
				a.textInput.Set("")
				a.textOutput.Set("")
				a.textVerifyStatus.Set("")
				a.textVerifyKind.Set(verifyNone)
			})
		})

		// Verification Status Banner (distinct Valid / Invalid / Unsigned styling).
		mui.Show(func() bool { return a.textVerifyStatus.Get() != "" }, func() {
			mui.Row().Style(s.Dynamic(func() s.Attr {
				switch a.textVerifyKind.Get() {
				case verifyValid:
					return stBannerSuccess
				case verifyInvalid:
					return stBannerDanger
				default:
					return stBannerWarning
				}
			})).Children(func() {
				mui.Show(func() bool { return a.textVerifyKind.Get() == verifyValid }, func() {
					mui.Icon(lucide.CheckCircle()).Style(stIcon16)
				}, func() {
					mui.Icon(lucide.AlertTriangle()).Style(stIcon16)
				})
				mui.Text(a.textVerifyStatus).Style(s.FontSize(12), s.FontWeight(s.Medium))
			})
		})

		// Dual-Pane Input & Output Areas.
		mui.Row().Style(s.Gap(14), s.Width(s.Fill), s.Align(s.Stretch)).Children(func() {
			mui.Column().Style(s.Grow(1), s.Width(0), s.Gap(6)).Children(func() {
				mui.Text(a.tr("crypto.source_text")).Style(stLabel)
				mui.TextArea(a.textInput).
					Label(a.tr("crypto.source_text")).
					Style(s.Width(s.Fill), s.Height(240), s.Font("monospace"), s.FontSize(12))
			})
			mui.Column().Style(s.Grow(1), s.Width(0), s.Gap(6)).Children(func() {
				mui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					mui.Text(a.tr("crypto.result_text")).Style(stLabel)
					mui.Button(a.tr("common.copy_concealed")).
						Style(s.Padding(3, 9), s.FontSize(11)).
						Disabled(func() bool { return a.textOutput.Get() == "" }).
						OnClick(func() { a.CopyConcealed(a.textOutput.Peek()) })
				})
				mui.TextArea(a.textOutput).
					ReadOnly(true).
					Label(a.tr("crypto.result_text")).
					Style(s.Width(s.Fill), s.Height(240), s.Font("monospace"), s.FontSize(12))
			})
		})
	})
}

func (a *App) renderFileCryptoTab() {
	isUnlocked := func() bool {
		st := a.status.Get()
		return st != nil && st.Unlocked
	}
	recOpts := a.trustedRecipientOptions()
	signOpts := a.signingKeyOptions()

	uiCard(func() {
		uiDropZone(a.fileDropOver, lucide.UploadCloud(), a.tr("crypto.file.drop_title"), a.tr("crypto.file.drop_hint"), func(files []string) {
			if len(files) > 0 {
				a.fileInputPath.Set(files[0])
			}
		})

		uiFormField(a.tr("crypto.file.input_path"), func() {
			mui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
				mui.TextInput(a.fileInputPath).Label(a.tr("crypto.file.input_path")).Style(s.Grow(1))
				mui.Button(a.tr("common.browse_file")).OnClick(func() {
					a.openFileDialog(mygo.OpenDialogOptions{Title: a.t("crypto.file.input_path")}, func(paths []string) {
						a.fileInputPath.Set(paths[0])
					})
				})
				mui.Button(a.tr("common.browse_dir")).OnClick(func() {
					a.openFileDialog(mygo.OpenDialogOptions{Title: a.t("crypto.file.input_path"), Directory: true}, func(paths []string) {
						a.fileInputPath.Set(paths[0])
					})
				})
			})
		})

		mui.Row().Style(s.Gap(12), s.Width(s.Fill)).Children(func() {
			uiFormField(a.tr("crypto.file.output_path"), func() {
				mui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
					mui.TextInput(a.fileOutputPath).Label(a.tr("crypto.file.output_path")).Style(s.Grow(1))
					mui.Button(a.tr("common.browse")).OnClick(func() {
						a.saveFileDialog(mygo.SaveDialogOptions{Title: a.t("crypto.file.output_path")}, func(p string) {
							a.fileOutputPath.Set(p)
						})
					})
				})
			})
			uiFormField(a.tr("crypto.file.sig_path"), func() {
				mui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
					mui.TextInput(a.fileSigPath).Label(a.tr("crypto.file.sig_path")).Style(s.Grow(1))
					mui.Button(a.tr("common.browse")).OnClick(func() {
						a.openFileDialog(mygo.OpenDialogOptions{
							Title:   a.t("crypto.file.sig_path"),
							Filters: []mygo.FileFilter{{Name: "PGP Signatures", Extensions: []string{"asc", "sig"}}},
						}, func(paths []string) {
							a.fileSigPath.Set(paths[0])
						})
					})
				})
			})
		})

		mui.Row().Style(s.Gap(14), s.Width(s.Fill)).Children(func() {
			mui.Column().Style(s.Grow(1), s.Gap(5)).Children(func() {
				mui.Text(a.tr("crypto.recipient")).Style(stLabel)
				mui.SelectNamed(a.textRecipient, recOpts, func(v string) string {
					return a.keyDisplayName(v, "crypto.recipient.none")
				}).Label(a.tr("crypto.recipient")).Style(s.Width(s.Fill))
			})
			mui.Column().Style(s.Grow(1), s.Gap(5)).Children(func() {
				mui.Text(a.tr("crypto.signer")).Style(stLabel)
				mui.SelectNamed(a.textSigner, signOpts, func(v string) string {
					return a.keyDisplayName(v, "crypto.signer.none")
				}).Label(a.tr("crypto.signer")).Style(s.Width(s.Fill))
			})
		})

		mui.Row().Style(s.Gap(18), s.Wrap(true)).Children(func() {
			uiCheckboxRow(a.fileArmor, a.tr("crypto.file.armor"))
			uiCheckboxRow(a.fileRequireSig, a.tr("crypto.file.require_sig"))
		})

		// Progress Bar while busy.
		mui.Show(a.busy, func() {
			mui.ProgressBar(a.progress).Style(s.Width(s.Fill))
		})

		mui.Row().Style(s.Gap(8), s.Wrap(true)).Children(func() {
			mui.PrimaryButton(a.tr("crypto.file.btn_encrypt")).
				Disabled(func() bool { return !isUnlocked() || a.busy.Get() }).
				OnClick(func() { a.doEncryptFileOrDir() })

			mui.Button(a.tr("crypto.file.btn_decrypt")).
				Disabled(func() bool { return !isUnlocked() || a.busy.Get() }).
				OnClick(func() { a.doDecryptFileOrDir() })

			mui.Button(a.tr("crypto.file.btn_sign")).
				Disabled(func() bool { return !isUnlocked() || a.busy.Get() }).
				OnClick(func() { a.doSignFileDetached() })

			mui.Button(a.tr("crypto.file.btn_verify")).
				Disabled(func() bool { return !isUnlocked() || a.busy.Get() }).
				OnClick(func() { a.doVerifyFileDetached() })
		})

		mui.Show(func() bool { return a.fileResultText.Get() != "" }, func() {
			mui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
				mui.Text(a.tr("crypto.file.result")).Style(stLabel)
				mui.Text(a.fileResultText).Style(stMonoBlock, s.Width(s.Fill)).Selectable()
			})
		})
	})
}

func (a *App) buildEncryptReq(armor bool) app.EncryptRequest {
	req := app.EncryptRequest{
		SymmetricPassphrase: a.textSymPass.Peek(),
		SignerPassphrase:    a.textKeyPass.Peek(),
		Armor:               armor,
		Compress:            true,
	}
	if rec := strings.TrimSpace(a.textRecipient.Peek()); rec != "" {
		req.Recipients = []string{rec}
	}
	if len(req.Recipients) > 0 || req.SymmetricPassphrase == "" {
		if signer := a.resolveSignerSelection(a.textSigner.Peek()); signer != "" {
			req.SignerKey = signer
		}
	}
	return req
}

func (a *App) resolveSignerSelection(sel string) string {
	switch strings.TrimSpace(sel) {
	case "":
		return ""
	case "__default__":
		return a.defaultSigningKey.Peek()
	default:
		return sel
	}
}

func newThrottledProgressCallback(total int64, post func(func()), set func(float64)) func(int64) {
	var (
		mu       sync.Mutex
		lastPost time.Time
		lastFrac = -1.0
	)
	return func(done int64) {
		if total <= 0 {
			return
		}
		frac := min(1.0, float64(done)/float64(total))
		if frac < 0 {
			frac = 0
		}
		now := time.Now()
		mu.Lock()
		if lastFrac >= 1.0 {
			mu.Unlock()
			return
		}
		shouldPost := lastFrac < 0 || frac >= 1.0 || frac-lastFrac >= 0.01 || now.Sub(lastPost) >= 100*time.Millisecond
		if !shouldPost {
			mu.Unlock()
			return
		}
		lastPost = now
		lastFrac = frac
		mu.Unlock()
		post(func() { set(frac) })
	}
}

func (a *App) doEncryptFileOrDir() {
	inPath := strings.TrimSpace(a.fileInputPath.Peek())
	if inPath == "" {
		a.toastError(errors.New(a.t("crypto.file.err_input_required")))
		return
	}
	outPath := strings.TrimSpace(a.fileOutputPath.Peek())
	armor := a.fileArmor.Peek()
	req := a.buildEncryptReq(armor)

	a.runAsync("crypto.file.btn_encrypt", func(ctx context.Context, post func(func())) error {
		info, err := os.Stat(inPath)
		if err != nil {
			return err
		}
		progressCb := newThrottledProgressCallback(info.Size(), post, a.progress.Set)
		if info.IsDir() {
			if outPath == "" {
				outPath = strings.TrimRight(inPath, string(filepath.Separator)) + ".tar.gz.gpg"
				if armor {
					outPath = strings.TrimRight(inPath, string(filepath.Separator)) + ".tar.gz.asc"
				}
			}
			n, err := a.svc.EncryptDirectory(ctx, inPath, outPath, req, progressCb)
			if err != nil {
				return err
			}
			post(func() {
				a.textSymPass.Set("")
				a.textKeyPass.Set("")
				a.fileResultText.Set(a.tf("crypto.file.encrypted_dir", outPath, n))
			})
			return nil
		}
		if outPath == "" {
			ext := ".gpg"
			if armor {
				ext = ".asc"
			}
			outPath = inPath + ext
		}
		n, err := a.svc.EncryptFile(ctx, inPath, outPath, req, progressCb)
		if err != nil {
			return err
		}
		post(func() {
			a.textSymPass.Set("")
			a.textKeyPass.Set("")
			a.fileResultText.Set(a.tf("crypto.file.encrypted_file", outPath, n))
		})
		return nil
	}, nil)
}

func (a *App) doDecryptFileOrDir() {
	inPath := strings.TrimSpace(a.fileInputPath.Peek())
	if inPath == "" {
		a.toastError(errors.New(a.t("crypto.file.err_input_required")))
		return
	}
	outPath := strings.TrimSpace(a.fileOutputPath.Peek())
	kp := a.textKeyPass.Peek()
	sp := a.textSymPass.Peek()
	reqSig := a.fileRequireSig.Peek()

	a.runAsync("crypto.file.btn_decrypt", func(ctx context.Context, post func(func())) error {
		var total int64
		if info, sErr := os.Stat(inPath); sErr == nil {
			total = info.Size()
		}
		progressCb := newThrottledProgressCallback(total, post, a.progress.Set)
		lower := strings.ToLower(inPath)
		if strings.HasSuffix(lower, ".tar.gz.gpg") || strings.HasSuffix(lower, ".tar.gz.asc") {
			if outPath == "" {
				outPath = strings.TrimSuffix(strings.TrimSuffix(inPath, ".gpg"), ".asc")
				outPath = strings.TrimSuffix(outPath, ".tar.gz") + "-extracted"
			}
			res, err := a.svc.DecryptDirectory(ctx, inPath, outPath, kp, sp, reqSig, progressCb)
			if err != nil {
				return err
			}
			post(func() {
				a.textSymPass.Set("")
				a.textKeyPass.Set("")
				a.fileResultText.Set(a.tf("crypto.file.decrypted_dir", outPath, res.BytesWritten, res.IsSigned, res.SignatureValid))
			})
			return nil
		}
		if outPath == "" {
			outPath = strings.TrimSuffix(strings.TrimSuffix(inPath, ".gpg"), ".asc")
			if outPath == inPath {
				outPath = inPath + ".decrypted"
			}
		}
		res, err := a.svc.DecryptFileWithOptions(ctx, inPath, outPath, kp, sp, reqSig, progressCb)
		if err != nil {
			return err
		}
		post(func() {
			a.textSymPass.Set("")
			a.textKeyPass.Set("")
			a.fileResultText.Set(a.tf("crypto.file.decrypted_file", outPath, res.BytesWritten, res.IsSigned, res.SignatureValid))
		})
		return nil
	}, nil)
}

func (a *App) doSignFileDetached() {
	inPath := strings.TrimSpace(a.fileInputPath.Peek())
	if inPath == "" {
		a.toastError(errors.New(a.t("crypto.file.err_input_required")))
		return
	}
	sigOut := strings.TrimSpace(a.fileSigPath.Peek())
	signer := a.resolveSignerSelection(a.textSigner.Peek())
	kp := a.textKeyPass.Peek()
	armored := a.fileArmor.Peek()

	a.runAsync("crypto.file.btn_sign", func(ctx context.Context, post func(func())) error {
		out, err := a.svc.SignFileDetached(ctx, inPath, sigOut, signer, "", kp, armored)
		if err != nil {
			return err
		}
		post(func() {
			a.textKeyPass.Set("")
			a.fileSigPath.Set(out)
			a.fileResultText.Set(a.tf("crypto.file.detached_created", out))
		})
		return nil
	}, nil)
}

func (a *App) doVerifyFileDetached() {
	inPath := strings.TrimSpace(a.fileInputPath.Peek())
	sigPath := strings.TrimSpace(a.fileSigPath.Peek())
	if inPath == "" || sigPath == "" {
		a.toastError(errors.New(a.t("crypto.file.err_verify_required")))
		return
	}
	a.runAsync("crypto.file.btn_verify", func(ctx context.Context, post func(func())) error {
		res, err := a.svc.VerifyFileDetached(ctx, inPath, sigPath)
		if err != nil {
			return err
		}
		post(func() {
			a.fileResultText.Set(a.tf("crypto.file.detached_verified", res.Valid, res.Status, res.SignerFingerprint))
		})
		return nil
	}, nil)
}
