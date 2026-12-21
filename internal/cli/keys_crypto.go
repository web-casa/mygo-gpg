package cli

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/web-casa/mygo-pgp/internal/app"
	"github.com/web-casa/mygo-pgp/internal/apt"
	"github.com/web-casa/mygo-pgp/internal/backup"
	"github.com/web-casa/mygo-pgp/internal/fsutil"
	"github.com/web-casa/mygo-pgp/internal/pgp"
	"github.com/web-casa/mygo-pgp/internal/prompt"
)

// ---- key ----

func (rc *rootContext) newKeyCmd() *cobra.Command {
	keyCmd := &cobra.Command{
		Use:   "key",
		Short: "Manage OpenPGP v4 keys, subkeys, revocations, and WKD lookup",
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
					writef(w, "%s [%s] %-7s %-8s %s  %s (subkeys=%d)\n", star, kind, k.Algorithm, k.Status, k.Fingerprint, k.UserID, len(k.Subkeys))
				}
			})
		},
	})

	var name, email, comment, preset string
	var setDefault, protectPassphrase bool
	genCmd := &cobra.Command{
		Use:   "generate",
		Short: "Generate an OpenPGP v4 keypair (Ed25519+Cv25519 default, or RSA-3072/RSA-4096)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			svc, err := rc.openService()
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			if err := rc.unlockForCommand(svc); err != nil {
				return rc.emitFail(nil, err, nil)
			}
			defer svc.Lock()

			var keyPass string
			if protectPassphrase {
				keyPass, err = prompt.ReadConfirmedSecret("Independent key passphrase", "Confirm key passphrase")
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
	genCmd.Flags().StringVar(&preset, "preset", string(pgp.PresetEd25519), "Key algorithm preset: ed25519, rsa3072, rsa4096")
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
			if err := rc.unlockForCommand(svc); err != nil {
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
				if err := rc.unlockForCommand(svc); err != nil {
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
				return rc.emitOK(map[string]any{"fingerprint": fpr, "armored": string(data)}, func(w io.Writer) {
					_, _ = w.Write(data)
				})
			},
		}
		expPubCmd.Flags().StringVarP(&exportOut, "output", "o", "", "Write exported public key to file")
		expPubCmd.Flags().BoolVar(&exportBinary, "binary", false, "Export raw binary OpenPGP format (.gpg)")
		keyCmd.AddCommand(expPubCmd)
	}

	{
		var exportOut string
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
				if err := rc.unlockForCommand(svc); err != nil {
					return rc.emitFail(nil, err, nil)
				}
				defer svc.Lock()
				q := ""
				if len(args) == 1 {
					q = args[0]
				}
				exportPass, err := prompt.ReadConfirmedSecret("Export encryption passphrase (required)", "Confirm export passphrase")
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				data, fpr, err := svc.ExportPrivateKey(cmd.Context(), q, "", exportPass, false)
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				if _, err := fsutil.WriteFileAtomic(exportOut, data, 0o600); err != nil {
					return rc.emitFail(nil, err, nil)
				}
				return rc.emitOK(map[string]any{"fingerprint": fpr, "output": exportOut}, func(w io.Writer) {
					writef(w, "Exported passphrase-protected private key %s to %s (0600)\n", fpr, exportOut)
				})
			},
		}
		expPrivCmd.Flags().StringVarP(&exportOut, "output", "o", "", "Output file path (0600)")
		keyCmd.AddCommand(expPrivCmd)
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

	var recipients []string
	var signerKey, outPath string
	var armorOut, compressOut, symmetric bool
	encCmd := &cobra.Command{
		Use:   "encrypt <input-file>",
		Short: "Stream-encrypt a file using recipient public key(s) or symmetric passphrase",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			if err := rc.unlockForCommand(svc); err != nil {
				return rc.emitFail(nil, err, nil)
			}
			defer svc.Lock()
			var symPass string
			if symmetric {
				symPass, err = prompt.ReadConfirmedSecret("Symmetric encryption passphrase", "Confirm passphrase")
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
			n, err := svc.EncryptFile(cmd.Context(), args[0], dst, app.EncryptRequest{
				Recipients:          recipients,
				SignerKey:           signerKey,
				SymmetricPassphrase: symPass,
				Armor:               armorOut,
				Compress:            compressOut,
			}, nil)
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
	pgpCmd.AddCommand(encCmd)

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
			if err := rc.unlockForCommand(svc); err != nil {
				return rc.emitFail(nil, err, nil)
			}
			defer svc.Lock()
			var symPass string
			if symmetric {
				symPass, err = prompt.ReadSecret("Symmetric decryption passphrase")
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
			}
			res, err := svc.DecryptFile(cmd.Context(), args[0], outPath, "", symPass, nil)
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
	pgpCmd.AddCommand(decCmd)

	encDirCmd := &cobra.Command{
		Use:   "encrypt-dir <src-dir>",
		Short: "Archive a directory to tar.gz and encrypt it in a single streaming pipeline",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if outPath == "" {
				outPath = strings.TrimRight(args[0], "/\\") + ".tar.gz.gpg"
			}
			svc, err := rc.openService()
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			if err := rc.unlockForCommand(svc); err != nil {
				return rc.emitFail(nil, err, nil)
			}
			defer svc.Lock()
			n, err := svc.EncryptDirectory(cmd.Context(), args[0], outPath, app.EncryptRequest{
				Recipients: recipients,
				SignerKey:  signerKey,
				Armor:      armorOut,
			}, nil)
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
	pgpCmd.AddCommand(encDirCmd)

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
			if err := rc.unlockForCommand(svc); err != nil {
				return rc.emitFail(nil, err, nil)
			}
			defer svc.Lock()
			res, err := svc.DecryptDirectory(cmd.Context(), args[0], outPath, "", "", true, nil)
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			return rc.emitOK(res, func(w io.Writer) {
				writef(w, "Decrypted and extracted -> %s (%d archive bytes)\n", outPath, res.BytesWritten)
			})
		},
	}
	decDirCmd.Flags().StringVarP(&outPath, "output", "o", "", "Target directory path (must not already exist)")
	pgpCmd.AddCommand(decDirCmd)

	return pgpCmd
}

// ---- rpm ----

func (rc *rootContext) newRPMCmd() *cobra.Command {
	rpmCmd := &cobra.Command{
		Use:   "rpm",
		Short: "Pure Go RPM package and repomd.xml signing & verification",
	}

	var keyID, subkeyID, outPath string
	signCmd := &cobra.Command{
		Use:   "sign <package.rpm>...",
		Short: "Sign one or more RPM packages in pure Go",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			if err := rc.unlockForCommand(svc); err != nil {
				return rc.emitFail(nil, err, nil)
			}
			defer svc.Lock()
			if len(args) > 1 && outPath != "" {
				return rc.emitFail(nil, errors.New("--output can only be used with a single RPM file"), nil)
			}
			results := make([]any, 0, len(args))
			for _, f := range args {
				res, err := svc.SignRPM(cmd.Context(), f, outPath, keyID, subkeyID, "")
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
	rpmCmd.AddCommand(signCmd)

	verifyCmd := &cobra.Command{
		Use:   "verify <package.rpm>...",
		Short: "Verify RPM signatures and digests against Vault keyring",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			if err := rc.unlockForCommand(svc); err != nil {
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

	signRepomdCmd := &cobra.Command{
		Use:   "sign-repomd <repomd.xml>",
		Short: "Create repomd.xml.asc detached signature",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			if err := rc.unlockForCommand(svc); err != nil {
				return rc.emitFail(nil, err, nil)
			}
			defer svc.Lock()
			sigPath, err := svc.SignRepomd(cmd.Context(), args[0], outPath, keyID, subkeyID, "")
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
	rpmCmd.AddCommand(signRepomdCmd)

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

	var layout, suite, codename, component, origin, label, desc, keyID, subkeyID, pubAsc, pubGpg string
	var debSources []string
	var copyDebs bool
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
			if err := rc.unlockForCommand(svc); err != nil {
				return rc.emitFail(nil, err, nil)
			}
			defer svc.Lock()
			var validFor time.Duration
			if validDays > 0 {
				validFor = time.Duration(validDays) * 24 * time.Hour
			}
			res, err := svc.BuildAndSignAPTRepo(cmd.Context(), apt.BuildRepoOptions{
				RepoRoot:        args[0],
				DebSources:      debSources,
				Layout:          apt.RepoLayout(layout),
				Suite:           suite,
				Codename:        codename,
				Component:       component,
				Origin:          origin,
				Label:           label,
				Description:     desc,
				ValidFor:        validFor,
				CopyDebsToPool:  copyDebs,
				PubKeyArmorName: pubAsc,
				PubKeyBinName:   pubGpg,
			}, keyID, subkeyID, "")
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
			if err := rc.unlockForCommand(svc); err != nil {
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
		Short: "Export and restore single-file .mygopgp encrypted Vault backups",
	}

	var overwriteBackup bool
	expBakCmd := &cobra.Command{
		Use:   "export <output.mygopgp>",
		Short: "Export an encrypted .mygopgp backup (verifies password, TOTP, and offline recovery key)",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			pw, err := prompt.ReadSecret("Vault master password")
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			totpCode, err := prompt.ReadSecret("TOTP 6-digit code")
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			recKey, err := prompt.ReadSecret("Offline recovery key")
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			res, err := svc.ExportBackup(pw, totpCode, recKey, args[0], overwriteBackup)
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
	var rotateRec, resetTOTP bool
	restoreCmd := &cobra.Command{
		Use:   "restore <backup.mygopgp>",
		Short: "Restore a Vault from a .mygopgp backup (normal, recovery_code, or offline_recovery_key)",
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
			}
			switch opts.Mode {
			case backup.ModeOfflineRoot:
				opts.OfflineRecoveryKey, err = prompt.ReadSecret("Offline recovery key")
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				opts.NewPassword, err = prompt.ReadConfirmedSecret("New master password (>=12 chars)", "Confirm new master password")
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
			default:
				opts.Password, err = prompt.ReadSecret("Backup master password")
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				opts.SecondFactor, err = prompt.ReadSecret("TOTP or recovery code")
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
				opts.OfflineRecoveryKey, err = prompt.ReadSecret("Legacy offline recovery key")
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				opts.NewPassword, err = prompt.ReadConfirmedSecret("New mygo-pgp master password (>=12 chars)", "Confirm new password")
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
			} else {
				opts.Password, err = prompt.ReadSecret("Legacy .gpgvault password")
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				if len(opts.Password) < 12 {
					opts.NewPassword, err = prompt.ReadConfirmedSecret("New mygo-pgp master password (>=12 chars)", "Confirm new password")
					if err != nil {
						return rc.emitFail(nil, err, nil)
					}
				}
			}
			if keyPassPrompt {
				opts.GPGKeyPassphrase, err = prompt.ReadSecret("Legacy GPG key passphrase")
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
