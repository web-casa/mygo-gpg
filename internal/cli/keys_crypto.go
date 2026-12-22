package cli

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/web-casa/mygo-gpg/internal/app"
	"github.com/web-casa/mygo-gpg/internal/apt"
	"github.com/web-casa/mygo-gpg/internal/backup"
	"github.com/web-casa/mygo-gpg/internal/crypto"
	"github.com/web-casa/mygo-gpg/internal/fsutil"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/prompt"
	"github.com/web-casa/mygo-gpg/internal/rpm"
	"golang.org/x/term"
)

func resolveKeyPassphrase(ctx context.Context, keyPassFile string, promptKeyPass bool) (string, error) {
	keyPassFile = strings.TrimSpace(keyPassFile)
	if keyPassFile != "" && promptKeyPass {
		return "", errors.New("--key-passphrase-file and --key-passphrase are mutually exclusive")
	}
	if keyPassFile != "" {
		raw, err := app.ReadRestrictedSecretFile(keyPassFile, 4096)
		if err != nil {
			return "", fmt.Errorf("read key passphrase file: %w", err)
		}
		defer crypto.ZeroBytes(raw)
		return strings.TrimRight(string(raw), "\r\n"), nil
	}
	if promptKeyPass {
		return prompt.ReadSecretContext(ctx, "Private key passphrase")
	}
	return "", nil
}

func isKeyPassphraseRequired(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "requires its independent passphrase") ||
		strings.Contains(msg, "private key is encrypted")
}

func canPromptKeyPassphrase(ctx context.Context, keyPassFile string, promptKeyPass bool) bool {
	return !prompt.IsNonInteractiveContext(ctx) && strings.TrimSpace(keyPassFile) == "" && !promptKeyPass && term.IsTerminal(int(os.Stdin.Fd()))
}

func callWithKeyPassphraseRetry[T any](ctx context.Context, keyPassFile string, promptKeyPass bool, fn func(keyPass string) (T, error)) (T, error) {
	keyPass, err := resolveKeyPassphrase(ctx, keyPassFile, promptKeyPass)
	if err != nil {
		var zero T
		return zero, err
	}
	res, err := fn(keyPass)
	if err != nil && isKeyPassphraseRequired(err) && canPromptKeyPassphrase(ctx, keyPassFile, promptKeyPass) {
		keyPass, promptErr := prompt.ReadSecretContext(ctx, "Private key passphrase")
		if promptErr != nil {
			var zero T
			return zero, promptErr
		}
		return fn(keyPass)
	}
	return res, err
}

func addKeyPassphraseFlags(cmd *cobra.Command, keyPassFile *string, promptKeyPass *bool) {
	cmd.Flags().StringVar(keyPassFile, "key-passphrase-file", "", "0600 file containing the private key's independent passphrase")
	cmd.Flags().BoolVar(promptKeyPass, "key-passphrase", false, "Prompt interactively for the private key's independent passphrase")
}

// ---- key ----

func (rc *rootContext) newKeyCmd() *cobra.Command {
	keyCmd := &cobra.Command{
		Use:   "key",
		Short: "Manage OpenPGP v4/v6 keys, subkeys, revocations, and WKD lookup",
	}

	keyCmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List keys from the non-sensitive Vault index",
		RunE: func(_ *cobra.Command, _ []string) error {
			svc, err := rc.openService()
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			keys, defKey, err := svc.ListKeys()
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			return rc.emitOK(map[string]any{"default_signing_key": defKey, "keys": keys}, func(w io.Writer) {
				if len(keys) == 0 {
					writeLine(w, "No keys in vault.")
					return
				}
				for _, k := range keys {
					star := " "
					if strings.EqualFold(k.Fingerprint, defKey) {
						star = "*"
					}
					kind := "pub"
					if k.HasSecret {
						kind = "sec"
					}
					verLabel := "v4"
					if k.KeyVersion == 6 {
						verLabel = "v6"
					}
					if k.PostQuantum {
						verLabel += " [PQC]"
					}
					writef(w, "%s [%s] %-8s %-15s %-8s %s  %s (subkeys=%d)\n", star, kind, verLabel, k.Algorithm, k.Status, k.Fingerprint, k.UserID, len(k.Subkeys))
				}
			})
		},
	})

	var name, email, comment, preset string
	var setDefault, protectPassphrase bool
	genCmd := &cobra.Command{
		Use:   "generate",
		Short: "Generate an OpenPGP v4/v6 keypair (ed25519, rsa3072, rsa4096, pqc-hybrid, pqc-high)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			svc, err := rc.openService()
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			if err := rc.unlockForCommand(cmd.Context(), svc); err != nil {
				return rc.emitFail(nil, err, nil)
			}
			defer svc.Lock()

			var keyPass string
			if protectPassphrase {
				keyPass, err = prompt.ReadConfirmedSecretContext(cmd.Context(), "Independent key passphrase", "Confirm key passphrase")
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
			}
			sum, err := svc.GenerateKey(cmd.Context(), pgp.GenerateOptions{
				Name:       name,
				Email:      email,
				Comment:    comment,
				Preset:     pgp.KeyPreset(preset),
				Passphrase: keyPass,
			}, setDefault)
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			return rc.emitOK(sum, func(w io.Writer) {
				writef(w, "Generated %s key %s (%s)\n", sum.Algorithm, sum.Fingerprint, sum.UserID)
			})
		},
	}
	genCmd.Flags().StringVar(&name, "name", "", "Key user name")
	genCmd.Flags().StringVar(&email, "email", "", "Key email address")
	genCmd.Flags().StringVar(&comment, "comment", "", "Optional UID comment")
	genCmd.Flags().StringVar(&preset, "preset", string(pgp.PresetEd25519), "Key algorithm preset: ed25519 | rsa3072 | rsa4096 | pqc-hybrid | pqc-high")
	genCmd.Flags().BoolVar(&setDefault, "default", true, "Set as default signing key")
	genCmd.Flags().BoolVar(&protectPassphrase, "independent-passphrase", false, "Prompt for an optional independent passphrase for this private key")
	keyCmd.AddCommand(genCmd)

	var trustImported bool
	importCmd := &cobra.Command{
		Use:   "import <key-file>",
		Short: "Import an ASCII-armored (.asc) or binary (.gpg) OpenPGP key",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := fsutil.ReadFileLimited(args[0], 4<<20)
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			svc, err := rc.openService()
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			if err := rc.unlockForCommand(cmd.Context(), svc); err != nil {
				return rc.emitFail(nil, err, nil)
			}
			defer svc.Lock()

			sums, err := svc.ImportKeys(cmd.Context(), raw, pgp.SourceImported, trustImported)
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			return rc.emitOK(sums, func(w io.Writer) {
				for _, s := range sums {
					writef(w, "Imported %s (%s)\n", s.Fingerprint, s.UserID)
				}
			})
		},
	}
	importCmd.Flags().BoolVar(&trustImported, "trust", false, "Explicitly mark imported key(s) as trusted after verifying fingerprint")
	keyCmd.AddCommand(importCmd)

	{
		var exportOut string
		var exportBinary bool
		expPubCmd := &cobra.Command{
			Use:   "export-pub [key-id]",
			Short: "Export a public key (.asc or binary .gpg)",
			Args:  cobra.MaximumNArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				svc, err := rc.openService()
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				if err := rc.unlockForCommand(cmd.Context(), svc); err != nil {
					return rc.emitFail(nil, err, nil)
				}
				defer svc.Lock()
				q := ""
				if len(args) == 1 {
					q = args[0]
				}
				data, fpr, err := svc.ExportPublicKey(cmd.Context(), q, !exportBinary)
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				if exportOut != "" {
					if _, err := fsutil.WriteFileAtomic(exportOut, data, 0o644); err != nil {
						return rc.emitFail(nil, err, nil)
					}
					return rc.emitOK(map[string]any{"fingerprint": fpr, "output": exportOut}, func(w io.Writer) {
						writef(w, "Exported public key %s to %s\n", fpr, exportOut)
					})
				}
				if exportBinary {
					return rc.emitOK(map[string]any{
						"fingerprint": fpr,
						"format":      "binary",
						"base64":      base64.StdEncoding.EncodeToString(data),
					}, func(w io.Writer) {
						_, _ = w.Write(data)
					})
				}
				return rc.emitOK(map[string]any{
					"fingerprint": fpr,
					"format":      "armored",
					"armored":     string(data),
				}, func(w io.Writer) {
					_, _ = w.Write(data)
				})
			},
		}
		expPubCmd.Flags().StringVarP(&exportOut, "output", "o", "", "Write exported public key to file")
		expPubCmd.Flags().BoolVar(&exportBinary, "binary", false, "Export raw binary OpenPGP format (.gpg)")
		keyCmd.AddCommand(expPubCmd)
	}

	{
		var exportOut, keyPassFile string
		var promptKeyPass bool
		expPrivCmd := &cobra.Command{
			Use:   "export-priv [key-id]",
			Short: "Export a private key (requires mandatory export passphrase)",
			Args:  cobra.MaximumNArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				if exportOut == "" {
					return rc.emitFail(nil, errors.New("--output is required when exporting private keys"), nil)
				}
				svc, err := rc.openService()
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				if err := rc.unlockForCommand(cmd.Context(), svc); err != nil {
					return rc.emitFail(nil, err, nil)
				}
				defer svc.Lock()
				q := ""
				if len(args) == 1 {
					q = args[0]
				}
				exportPass, err := prompt.ReadConfirmedSecretContext(cmd.Context(), "Export encryption passphrase (required)", "Confirm export passphrase")
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				type exportResult struct {
					data []byte
					fpr  string
				}
				res, err := callWithKeyPassphraseRetry(cmd.Context(), keyPassFile, promptKeyPass, func(keyPass string) (exportResult, error) {
					d, f, e := svc.ExportPrivateKey(cmd.Context(), q, keyPass, exportPass, false)
					return exportResult{data: d, fpr: f}, e
				})
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				if _, err := fsutil.WriteFileAtomic(exportOut, res.data, 0o600); err != nil {
					return rc.emitFail(nil, err, nil)
				}
				return rc.emitOK(map[string]any{"fingerprint": res.fpr, "output": exportOut}, func(w io.Writer) {
					writef(w, "Exported passphrase-protected private key %s to %s (0600)\n", res.fpr, exportOut)
				})
			},
		}
		expPrivCmd.Flags().StringVarP(&exportOut, "output", "o", "", "Output file path (0600)")
		addKeyPassphraseFlags(expPrivCmd, &keyPassFile, &promptKeyPass)
		keyCmd.AddCommand(expPrivCmd)
	}

	{
		var role, subPreset, keyPassFile string
		var expireDays int
		var promptKeyPass bool
		rotSubCmd := &cobra.Command{
			Use:   "rotate-subkey [fingerprint-or-query]",
			Short: "Rotate a signing or encryption subkey for an existing OpenPGP key",
			Args:  cobra.MaximumNArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				roleNorm := strings.ToLower(strings.TrimSpace(role))
				if roleNorm != "sign" && roleNorm != "encrypt" {
					return rc.emitFail(nil, fmt.Errorf("invalid --role %q (expected sign or encrypt)", role), nil)
				}
				if expireDays < 0 {
					return rc.emitFail(nil, errors.New("--expire-days must be >= 0"), nil)
				}
				lifetime := time.Duration(expireDays) * 24 * time.Hour
				q := ""
				if len(args) == 1 {
					q = args[0]
				}
				svc, err := rc.openService()
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				if err := rc.unlockForCommand(cmd.Context(), svc); err != nil {
					return rc.emitFail(nil, err, nil)
				}
				defer svc.Lock()
				sum, err := callWithKeyPassphraseRetry(cmd.Context(), keyPassFile, promptKeyPass, func(keyPass string) (*pgp.KeySummary, error) {
					if roleNorm == "encrypt" {
						return svc.RotateEncryptionSubkey(cmd.Context(), q, pgp.KeyPreset(subPreset), lifetime, keyPass)
					}
					return svc.RotateSigningSubkey(cmd.Context(), q, pgp.KeyPreset(subPreset), lifetime, keyPass)
				})
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				return rc.emitOK(sum, func(w io.Writer) {
					writef(w, "Rotated %s subkey for %s (%s, subkeys=%d)\n", roleNorm, sum.Fingerprint, sum.UserID, len(sum.Subkeys))
				})
			},
		}
		rotSubCmd.Flags().StringVar(&role, "role", "sign", "Subkey role to rotate: sign or encrypt")
		rotSubCmd.Flags().StringVar(&subPreset, "preset", "", "Subkey algorithm preset (default: auto-infer from primary key): ed25519 | rsa3072 | rsa4096 | pqc-hybrid | pqc-high")
		rotSubCmd.Flags().IntVar(&expireDays, "expire-days", 365, "Subkey lifetime in days (0 for no expiry)")
		addKeyPassphraseFlags(rotSubCmd, &keyPassFile, &promptKeyPass)
		keyCmd.AddCommand(rotSubCmd)
	}

	keyCmd.AddCommand(&cobra.Command{
		Use:   "lookup <email>",
		Short: "Manually search WKD / keys.openpgp.org for a public key (does NOT auto-trust)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			res, err := svc.LookupKeyByEmail(cmd.Context(), args[0])
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			return rc.emitOK(res, func(w io.Writer) {
				writef(w, "Found via %s: %s (%s)\n", res.Source, res.Summary.Fingerprint, res.Summary.UserID)
				if res.FingerprintConflict {
					writef(w, "WARNING: Fingerprint conflict with existing key %s!\n", res.ExistingFingerprint)
				}
			})
		},
	})

	return keyCmd
}

// ---- pgp (general crypto) ----

func (rc *rootContext) newPGPCmd() *cobra.Command {
	pgpCmd := &cobra.Command{
		Use:   "pgp",
		Short: "General OpenPGP text, file, and directory encrypt/decrypt/sign/verify",
	}

	{
		var recipients []string
		var signerKey, outPath, keyPassFile string
		var armorOut, compressOut, symmetric, promptKeyPass bool
		encCmd := &cobra.Command{
			Use:   "encrypt <input-file>",
			Short: "Stream-encrypt a file using recipient public key(s) or symmetric passphrase",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				if strings.TrimSpace(signerKey) == "" && (strings.TrimSpace(keyPassFile) != "" || promptKeyPass) {
					return rc.emitFail(nil, errors.New("--key-passphrase-file/--key-passphrase require --sign-as"), nil)
				}
				if symmetric && strings.TrimSpace(signerKey) != "" {
					return rc.emitFail(nil, errors.New("--symmetric cannot be combined with --sign-as"), nil)
				}
				svc, err := rc.openService()
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				if err := rc.unlockForCommand(cmd.Context(), svc); err != nil {
					return rc.emitFail(nil, err, nil)
				}
				defer svc.Lock()
				var symPass string
				if symmetric {
					symPass, err = prompt.ReadConfirmedSecretContext(cmd.Context(), "Symmetric encryption passphrase", "Confirm passphrase")
					if err != nil {
						return rc.emitFail(nil, err, nil)
					}
				}
				dst := outPath
				if dst == "" {
					if armorOut {
						dst = args[0] + ".asc"
					} else {
						dst = args[0] + ".gpg"
					}
				}
				var n int64
				if strings.TrimSpace(signerKey) != "" {
					n, err = callWithKeyPassphraseRetry(cmd.Context(), keyPassFile, promptKeyPass, func(keyPass string) (int64, error) {
						return svc.EncryptFile(cmd.Context(), args[0], dst, app.EncryptRequest{
							Recipients:          recipients,
							SignerKey:           signerKey,
							SignerPassphrase:    keyPass,
							SymmetricPassphrase: symPass,
							Armor:               armorOut,
							Compress:            compressOut,
						}, nil)
					})
				} else {
					n, err = svc.EncryptFile(cmd.Context(), args[0], dst, app.EncryptRequest{
						Recipients:          recipients,
						SymmetricPassphrase: symPass,
						Armor:               armorOut,
						Compress:            compressOut,
					}, nil)
				}
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				return rc.emitOK(map[string]any{"output": dst, "bytes": n}, func(w io.Writer) {
					writef(w, "Encrypted %s -> %s (%d bytes)\n", args[0], dst, n)
				})
			},
		}
		encCmd.Flags().StringArrayVarP(&recipients, "recipient", "r", nil, "Recipient key fingerprint/ID (repeatable)")
		encCmd.Flags().StringVar(&signerKey, "sign-as", "", "Optionally sign while encrypting")
		encCmd.Flags().StringVarP(&outPath, "output", "o", "", "Output file path")
		encCmd.Flags().BoolVar(&armorOut, "armor", false, "ASCII-armored output (.asc)")
		encCmd.Flags().BoolVar(&compressOut, "compress", true, "Compress plaintext before encrypting")
		encCmd.Flags().BoolVar(&symmetric, "symmetric", false, "Encrypt symmetrically with a passphrase")
		addKeyPassphraseFlags(encCmd, &keyPassFile, &promptKeyPass)
		pgpCmd.AddCommand(encCmd)
	}

	{
		var outPath, keyPassFile string
		var symmetric, requireValidSig, promptKeyPass bool
		decCmd := &cobra.Command{
			Use:   "decrypt <input-file>",
			Short: "Safely decrypt a file (staging first until full MDC/AEAD auth passes)",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				if outPath == "" {
					return rc.emitFail(nil, errors.New("--output is required"), nil)
				}
				svc, err := rc.openService()
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				if err := rc.unlockForCommand(cmd.Context(), svc); err != nil {
					return rc.emitFail(nil, err, nil)
				}
				defer svc.Lock()
				var symPass string
				if symmetric {
					symPass, err = prompt.ReadSecretContext(cmd.Context(), "Symmetric decryption passphrase")
					if err != nil {
						return rc.emitFail(nil, err, nil)
					}
				}
				res, err := callWithKeyPassphraseRetry(cmd.Context(), keyPassFile, promptKeyPass, func(keyPass string) (*pgp.DecryptResult, error) {
					return svc.DecryptFileWithOptions(cmd.Context(), args[0], outPath, keyPass, symPass, requireValidSig, nil)
				})
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				return rc.emitOK(res, func(w io.Writer) {
					writef(w, "Decrypted -> %s (%d bytes, signed=%t valid=%t)\n", outPath, res.BytesWritten, res.IsSigned, res.SignatureValid)
				})
			},
		}
		decCmd.Flags().StringVarP(&outPath, "output", "o", "", "Output file path")
		decCmd.Flags().BoolVar(&symmetric, "symmetric", false, "Prompt for symmetric decryption passphrase")
		decCmd.Flags().BoolVar(&requireValidSig, "require-valid-sig", false, "Reject unsigned or invalidly signed payloads")
		addKeyPassphraseFlags(decCmd, &keyPassFile, &promptKeyPass)
		pgpCmd.AddCommand(decCmd)
	}

	{
		var recipients []string
		var signerKey, outPath, keyPassFile string
		var armorOut, promptKeyPass bool
		encDirCmd := &cobra.Command{
			Use:   "encrypt-dir <src-dir>",
			Short: "Archive a directory to tar.gz and encrypt it in a single streaming pipeline",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				if strings.TrimSpace(signerKey) == "" && (strings.TrimSpace(keyPassFile) != "" || promptKeyPass) {
					return rc.emitFail(nil, errors.New("--key-passphrase-file/--key-passphrase require --sign-as"), nil)
				}
				if outPath == "" {
					outPath = strings.TrimRight(args[0], "/\\") + ".tar.gz.gpg"
				}
				svc, err := rc.openService()
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				if err := rc.unlockForCommand(cmd.Context(), svc); err != nil {
					return rc.emitFail(nil, err, nil)
				}
				defer svc.Lock()
				var n int64
				if strings.TrimSpace(signerKey) != "" {
					n, err = callWithKeyPassphraseRetry(cmd.Context(), keyPassFile, promptKeyPass, func(keyPass string) (int64, error) {
						return svc.EncryptDirectory(cmd.Context(), args[0], outPath, app.EncryptRequest{
							Recipients:       recipients,
							SignerKey:        signerKey,
							SignerPassphrase: keyPass,
							Armor:            armorOut,
						}, nil)
					})
				} else {
					n, err = svc.EncryptDirectory(cmd.Context(), args[0], outPath, app.EncryptRequest{
						Recipients: recipients,
						Armor:      armorOut,
					}, nil)
				}
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				return rc.emitOK(map[string]any{"output": outPath, "bytes": n}, func(w io.Writer) {
					writef(w, "Encrypted directory %s -> %s\n", args[0], outPath)
				})
			},
		}
		encDirCmd.Flags().StringArrayVarP(&recipients, "recipient", "r", nil, "Recipient key fingerprint/ID")
		encDirCmd.Flags().StringVar(&signerKey, "sign-as", "", "Optionally sign archive")
		encDirCmd.Flags().StringVarP(&outPath, "output", "o", "", "Output archive path")
		encDirCmd.Flags().BoolVar(&armorOut, "armor", false, "ASCII-armored output")
		addKeyPassphraseFlags(encDirCmd, &keyPassFile, &promptKeyPass)
		pgpCmd.AddCommand(encDirCmd)
	}

	{
		var outPath, keyPassFile string
		var requireValidSig, promptKeyPass bool
		decDirCmd := &cobra.Command{
			Use:   "decrypt-dir <encrypted-archive>",
			Short: "Safely decrypt, authenticate, and extract an encrypted directory archive",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				if outPath == "" {
					return rc.emitFail(nil, errors.New("--output target directory is required"), nil)
				}
				svc, err := rc.openService()
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				if err := rc.unlockForCommand(cmd.Context(), svc); err != nil {
					return rc.emitFail(nil, err, nil)
				}
				defer svc.Lock()
				res, err := callWithKeyPassphraseRetry(cmd.Context(), keyPassFile, promptKeyPass, func(keyPass string) (*pgp.DecryptResult, error) {
					return svc.DecryptDirectory(cmd.Context(), args[0], outPath, keyPass, "", requireValidSig, nil)
				})
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				return rc.emitOK(res, func(w io.Writer) {
					writef(w, "Decrypted and extracted -> %s (%d archive bytes)\n", outPath, res.BytesWritten)
				})
			},
		}
		decDirCmd.Flags().StringVarP(&outPath, "output", "o", "", "Target directory path (must not already exist)")
		decDirCmd.Flags().BoolVar(&requireValidSig, "require-valid-sig", false, "Reject unsigned or invalidly signed archives")
		addKeyPassphraseFlags(decDirCmd, &keyPassFile, &promptKeyPass)
		pgpCmd.AddCommand(decDirCmd)
	}

	return pgpCmd
}

// ---- rpm ----

func (rc *rootContext) newRPMCmd() *cobra.Command {
	rpmCmd := &cobra.Command{
		Use:   "rpm",
		Short: "Pure Go RPM package and repomd.xml signing & verification",
	}

	var keyID, subkeyID, outPath string
	{
		var keyPassFile string
		var promptKeyPass, allowV6Exp bool
		signCmd := &cobra.Command{
			Use:   "sign <package.rpm>...",
			Short: "Sign one or more RPM packages in pure Go",
			Args:  cobra.MinimumNArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				svc, err := rc.openService()
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				if err := rc.unlockForCommand(cmd.Context(), svc); err != nil {
					return rc.emitFail(nil, err, nil)
				}
				defer svc.Lock()
				if len(args) > 1 && outPath != "" {
					return rc.emitFail(nil, errors.New("--output can only be used with a single RPM file"), nil)
				}
				keyPass, err := resolveKeyPassphrase(cmd.Context(), keyPassFile, promptKeyPass)
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				promptedFallback := false
				signOpts := rpm.SignOptions{AllowV6Experimental: allowV6Exp}
				results := make([]any, 0, len(args))
				for _, f := range args {
					res, err := svc.SignRPMWithOptions(cmd.Context(), f, outPath, keyID, subkeyID, keyPass, signOpts)
					if err != nil && !promptedFallback && isKeyPassphraseRequired(err) && canPromptKeyPassphrase(cmd.Context(), keyPassFile, promptKeyPass) {
						promptedFallback = true
						var pErr error
						keyPass, pErr = prompt.ReadSecretContext(cmd.Context(), "Private key passphrase")
						if pErr != nil {
							return rc.emitFail(results, pErr, nil)
						}
						res, err = svc.SignRPMWithOptions(cmd.Context(), f, outPath, keyID, subkeyID, keyPass, signOpts)
					}
					if err != nil {
						return rc.emitFail(results, err, nil)
					}
					results = append(results, res)
				}
				return rc.emitOK(results, func(w io.Writer) {
					writef(w, "Signed %d RPM package(s) cleanly.\n", len(results))
				})
			},
		}
		signCmd.Flags().StringVar(&keyID, "key", "", "Signing key fingerprint/ID (defaults to Vault default)")
		signCmd.Flags().StringVar(&subkeyID, "subkey", "", "Optional explicit signing subkey")
		signCmd.Flags().StringVarP(&outPath, "output", "o", "", "Optional output RPM path (single file only)")
		signCmd.Flags().BoolVar(&allowV6Exp, "allow-v6-experimental", false, "Allow experimental OpenPGP v6 / PQC RPM signing (requires strong PAYLOADDIGEST)")
		addKeyPassphraseFlags(signCmd, &keyPassFile, &promptKeyPass)
		rpmCmd.AddCommand(signCmd)
	}

	verifyCmd := &cobra.Command{
		Use:   "verify <package.rpm>...",
		Short: "Verify RPM signatures and digests against Vault keyring",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			if err := rc.unlockForCommand(cmd.Context(), svc); err != nil {
				return rc.emitFail(nil, err, nil)
			}
			defer svc.Lock()
			var results []any
			var firstErr error
			for _, f := range args {
				res, err := svc.VerifyRPM(cmd.Context(), f)
				if err != nil {
					return rc.emitFail(results, err, nil)
				}
				results = append(results, res)
				if res.OverallStatus != "OK" && firstErr == nil {
					firstErr = fmt.Errorf("%s: %s (%s)", f, res.OverallStatus, res.Error)
				}
			}
			if firstErr != nil {
				return rc.emitFail(results, firstErr, nil)
			}
			return rc.emitOK(results, func(w io.Writer) {
				writef(w, "Verified %d RPM package(s): all OK.\n", len(results))
			})
		},
	}
	rpmCmd.AddCommand(verifyCmd)

	{
		var keyPassFile string
		var promptKeyPass, allowV6Exp bool
		signRepomdCmd := &cobra.Command{
			Use:   "sign-repomd <repomd.xml>",
			Short: "Create repomd.xml.asc detached signature",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				svc, err := rc.openService()
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				if err := rc.unlockForCommand(cmd.Context(), svc); err != nil {
					return rc.emitFail(nil, err, nil)
				}
				defer svc.Lock()
				signOpts := rpm.SignOptions{AllowV6Experimental: allowV6Exp}
				sigPath, err := callWithKeyPassphraseRetry(cmd.Context(), keyPassFile, promptKeyPass, func(keyPass string) (string, error) {
					return svc.SignRepomdWithOptions(cmd.Context(), args[0], outPath, keyID, subkeyID, keyPass, signOpts)
				})
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				return rc.emitOK(map[string]any{"signature": sigPath}, func(w io.Writer) {
					writef(w, "Signed repomd -> %s\n", sigPath)
				})
			},
		}
		signRepomdCmd.Flags().StringVar(&keyID, "key", "", "Signing key fingerprint/ID")
		signRepomdCmd.Flags().StringVar(&subkeyID, "subkey", "", "Optional explicit signing subkey")
		signRepomdCmd.Flags().StringVarP(&outPath, "output", "o", "", "Output signature path (default <file>.asc)")
		signRepomdCmd.Flags().BoolVar(&allowV6Exp, "allow-v6-experimental", false, "Allow experimental OpenPGP v6 / PQC repomd.xml signing")
		addKeyPassphraseFlags(signRepomdCmd, &keyPassFile, &promptKeyPass)
		rpmCmd.AddCommand(signRepomdCmd)
	}

	return rpmCmd
}

// ---- apt ----

func (rc *rootContext) newAPTCmd() *cobra.Command {
	aptCmd := &cobra.Command{
		Use:   "apt",
		Short: "Pure Go .deb inspection and Debian/Ubuntu APT repository signing & verification",
	}

	aptCmd.AddCommand(&cobra.Command{
		Use:   "inspect-deb <file.deb>",
		Short: "Inspect a .deb package's control metadata and digests in pure Go",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			pkg, err := apt.InspectDeb(args[0])
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			return rc.emitOK(pkg, func(w io.Writer) {
				writef(w, "%s %s (%s) — %d bytes, SHA256=%s\n", pkg.Package, pkg.Version, pkg.Architecture, pkg.Size, pkg.SHA256)
			})
		},
	})

	var layout, suite, codename, component, origin, label, desc, keyID, subkeyID, pubAsc, pubGpg, keyPassFile string
	var debSources []string
	var copyDebs, promptKeyPass, allowV6Exp bool
	var validDays int
	buildCmd := &cobra.Command{
		Use:   "build-repo <repo-root>",
		Short: "Generate Packages/Packages.gz/Release and sign InRelease + Release.gpg",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			if err := rc.unlockForCommand(cmd.Context(), svc); err != nil {
				return rc.emitFail(nil, err, nil)
			}
			defer svc.Lock()
			var validFor time.Duration
			if validDays > 0 {
				validFor = time.Duration(validDays) * 24 * time.Hour
			}
			res, err := callWithKeyPassphraseRetry(cmd.Context(), keyPassFile, promptKeyPass, func(keyPass string) (*apt.BuildRepoResult, error) {
				return svc.BuildAndSignAPTRepo(cmd.Context(), apt.BuildRepoOptions{
					RepoRoot:            args[0],
					DebSources:          debSources,
					Layout:              apt.RepoLayout(layout),
					Suite:               suite,
					Codename:            codename,
					Component:           component,
					Origin:              origin,
					Label:               label,
					Description:         desc,
					ValidFor:            validFor,
					CopyDebsToPool:      copyDebs,
					PubKeyArmorName:     pubAsc,
					PubKeyBinName:       pubGpg,
					AllowV6Experimental: allowV6Exp,
				}, keyID, subkeyID, keyPass)
			})
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			return rc.emitOK(res, func(w io.Writer) {
				writef(w, "Built & signed %s APT repo (%d packages): %s\n", res.Layout, res.PackageCount, res.InReleasePath)
			})
		},
	}
	buildCmd.Flags().StringVar(&layout, "layout", string(apt.LayoutStandard), "Repository layout: standard or flat")
	buildCmd.Flags().StringVar(&suite, "suite", "stable", "APT suite name (standard layout)")
	buildCmd.Flags().StringVar(&codename, "codename", "", "APT codename (defaults to suite)")
	buildCmd.Flags().StringVar(&component, "component", "main", "APT component (standard layout)")
	buildCmd.Flags().StringVar(&origin, "origin", "", "Release Origin header")
	buildCmd.Flags().StringVar(&label, "label", "", "Release Label header")
	buildCmd.Flags().StringVar(&desc, "description", "", "Release Description header")
	buildCmd.Flags().StringArrayVar(&debSources, "deb", nil, "Path(s) to .deb files or directories")
	buildCmd.Flags().BoolVar(&copyDebs, "copy-debs", false, "Copy external .deb files into repo pool")
	buildCmd.Flags().IntVar(&validDays, "valid-days", 0, "Optional Valid-Until expiry in days")
	buildCmd.Flags().StringVar(&pubAsc, "export-asc", "", "Optional armored repo pubkey filename (e.g. repo.asc)")
	buildCmd.Flags().StringVar(&pubGpg, "export-gpg", "", "Optional binary repo pubkey filename (e.g. repo.gpg)")
	buildCmd.Flags().StringVar(&keyID, "key", "", "Signing key fingerprint/ID")
	buildCmd.Flags().StringVar(&subkeyID, "subkey", "", "Optional explicit signing subkey")
	buildCmd.Flags().BoolVar(&allowV6Exp, "allow-v6-experimental", false, "Allow experimental OpenPGP v6 / PQC APT repository signing")
	addKeyPassphraseFlags(buildCmd, &keyPassFile, &promptKeyPass)
	aptCmd.AddCommand(buildCmd)

	var verifySuite string
	var verifyDebs bool
	verifyRepoCmd := &cobra.Command{
		Use:   "verify-repo <repo-root>",
		Short: "Verify APT repo InRelease, Release.gpg, Valid-Until, and SHA-256 index checksums",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			if err := rc.unlockForCommand(cmd.Context(), svc); err != nil {
				return rc.emitFail(nil, err, nil)
			}
			defer svc.Lock()
			res, err := svc.VerifyAPTRepo(cmd.Context(), args[0], verifySuite, verifyDebs)
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			if !res.Valid {
				return rc.emitFail(res, errors.New(res.Error), nil)
			}
			return rc.emitOK(res, func(w io.Writer) {
				writef(w, "APT repo %s (%s) verified OK (%d index files checked).\n", res.RepoRoot, res.Layout, len(res.IndexChecks))
			})
		},
	}
	verifyRepoCmd.Flags().StringVar(&verifySuite, "suite", "", "APT suite (auto-detected if omitted)")
	verifyRepoCmd.Flags().BoolVar(&verifyDebs, "verify-debs", true, "Also verify SHA-256 of every referenced .deb file")
	aptCmd.AddCommand(verifyRepoCmd)

	return aptCmd
}

// ---- backup & migrate ----

func (rc *rootContext) newBackupCmd() *cobra.Command {
	backupCmd := &cobra.Command{
		Use:   "backup",
		Short: "Export and restore single-file .mygogpg encrypted Vault backups",
	}

	var overwriteBackup bool
	expBakCmd := &cobra.Command{
		Use:   "export <output.mygogpg>",
		Short: "Export an encrypted .mygogpg backup (verifies password, TOTP, and offline recovery key)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			pw, err := prompt.ReadSecretContext(cmd.Context(), "Vault master password")
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			totpCode, err := prompt.ReadSecretContext(cmd.Context(), "TOTP 6-digit code")
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			recKey, err := prompt.ReadSecretContext(cmd.Context(), "Offline recovery key")
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			res, err := svc.ExportBackup(cmd.Context(), pw, totpCode, recKey, args[0], overwriteBackup)
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			return rc.emitOK(res, func(w io.Writer) {
				writef(w, "Exported vault backup to %s (%d keys)\n", res.Path, res.KeyCount)
				for _, warn := range res.Warnings {
					writef(w, "Warning: %s\n", warn)
				}
			})
		},
	}
	expBakCmd.Flags().BoolVar(&overwriteBackup, "overwrite", false, "Allow overwriting an existing backup file")
	backupCmd.AddCommand(expBakCmd)

	var mode string
	var rotateRec, resetTOTP, forceOverwrite bool
	restoreCmd := &cobra.Command{
		Use:   "restore <backup.mygogpg>",
		Short: "Restore a Vault from a .mygogpg backup (normal, recovery_code, or offline_recovery_key)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			opts := backup.RestoreOptions{
				BackupPath:             args[0],
				Mode:                   backup.RestoreMode(mode),
				RotateRecoveryKey:      rotateRec,
				ResetTOTP:              resetTOTP,
				UpdateBackupIfWritable: true,
				ForceOverwrite:         forceOverwrite,
			}
			switch opts.Mode {
			case backup.ModeOfflineRoot:
				opts.OfflineRecoveryKey, err = prompt.ReadSecretContext(cmd.Context(), "Offline recovery key")
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				opts.NewPassword, err = prompt.ReadConfirmedSecretContext(cmd.Context(), "New master password (>=12 chars)", "Confirm new master password")
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
			default:
				opts.Password, err = prompt.ReadSecretContext(cmd.Context(), "Backup master password")
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				opts.SecondFactor, err = prompt.ReadSecretContext(cmd.Context(), "TOTP or recovery code")
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
			}
			res, err := svc.RestoreBackup(cmd.Context(), opts)
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			return rc.emitOK(res, func(w io.Writer) {
				writef(w, "Restored vault %s for %s (%d keys)\n", res.VaultID, res.Username, res.KeyCount)
				if res.NewOfflineKey != "" {
					writef(w, "New Offline Recovery Key: %s\n", res.NewOfflineKey)
				}
				for _, warn := range res.Warnings {
					writef(w, "Warning: %s\n", warn)
				}
			})
		},
	}
	restoreCmd.Flags().StringVar(&mode, "mode", string(backup.ModeNormal), "Restore mode: normal, recovery_code, offline_recovery_key")
	restoreCmd.Flags().BoolVar(&rotateRec, "rotate-recovery-key", true, "Rotate offline recovery key on offline restore")
	restoreCmd.Flags().BoolVar(&resetTOTP, "reset-totp", false, "Reset TOTP on offline restore")
	restoreCmd.Flags().BoolVar(&forceOverwrite, "force", false, "Allow overwriting an already-initialized target vault")
	backupCmd.AddCommand(restoreCmd)

	return backupCmd
}

func (rc *rootContext) newMigrateCmd() *cobra.Command {
	migrateCmd := &cobra.Command{
		Use:   "migrate",
		Short: "Migrate keys from legacy gpgtools .gpgvault backups",
	}
	var useOffline, migrateAudit, keyPassPrompt, forceOverwrite bool
	gpgtoolsCmd := &cobra.Command{
		Use:   "gpgtools <legacy.gpgvault>",
		Short: "Safely migrate a legacy gpgtools v1/v2 .gpgvault backup (whitelist-only anti-RCE extraction)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			opts := backup.MigrateGPGToolsOptions{
				LegacyBackupPath: args[0],
				MigrateAuditLog:  migrateAudit,
				ForceOverwrite:   forceOverwrite,
			}
			if useOffline {
				opts.OfflineRecoveryKey, err = prompt.ReadSecretContext(cmd.Context(), "Legacy offline recovery key")
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				opts.NewPassword, err = prompt.ReadConfirmedSecretContext(cmd.Context(), "New mygo-gpg master password (>=12 chars)", "Confirm new password")
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
			} else {
				opts.Password, err = prompt.ReadSecretContext(cmd.Context(), "Legacy .gpgvault password")
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				if len(opts.Password) < 12 {
					opts.NewPassword, err = prompt.ReadConfirmedSecretContext(cmd.Context(), "New mygo-gpg master password (>=12 chars)", "Confirm new password")
					if err != nil {
						return rc.emitFail(nil, err, nil)
					}
				}
			}
			if keyPassPrompt {
				opts.GPGKeyPassphrase, err = prompt.ReadSecretContext(cmd.Context(), "Legacy GPG key passphrase")
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
			}
			res, err := svc.MigrateGPGToolsBackup(cmd.Context(), opts)
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			return rc.emitOK(res, func(w io.Writer) {
				writef(w, "Migrated %d key(s) (%d secret) into vault %s\n", res.ImportedKeys, res.SecretKeys, res.VaultID)
				writef(w, "New Offline Recovery Key: %s\n", res.NewOfflineKey)
				if res.NewTOTPSecret != "" {
					writef(w, "New TOTP Secret: %s\n", res.NewTOTPSecret)
					if res.NewTOTPURL != "" {
						writef(w, "New TOTP URL: %s\n", res.NewTOTPURL)
					}
				}
				if len(res.DroppedUnsafeFiles) > 0 {
					writef(w, "Dropped %d non-whitelisted legacy file(s) for security.\n", len(res.DroppedUnsafeFiles))
				}
			})
		},
	}
	gpgtoolsCmd.Flags().BoolVar(&useOffline, "offline-recovery", false, "Decrypt legacy .gpgvault with its offline recovery key")
	gpgtoolsCmd.Flags().BoolVar(&migrateAudit, "migrate-audit", true, "Migrate legacy audit log")
	gpgtoolsCmd.Flags().BoolVar(&keyPassPrompt, "key-passphrase", false, "Prompt for legacy GPG private key passphrase")
	gpgtoolsCmd.Flags().BoolVar(&forceOverwrite, "force", false, "Allow overwriting an already-initialized target vault")
	migrateCmd.AddCommand(gpgtoolsCmd)
	return migrateCmd
}
