package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/spf13/cobra"
	"github.com/web-casa/mygo-gpg/internal/app"
	"github.com/web-casa/mygo-gpg/internal/apt"
	"github.com/web-casa/mygo-gpg/internal/fsutil"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/rpm"
)

// newCICmd builds the strictly isolated Headless CI command tree:
// - NEVER reads or mutates any local Vault or profile state.
// - FORBIDS plaintext password CLI flags (reads secrets only from 0600 non-symlink files or controlled env vars).
// - Each subcommand declares its own scoped flag variables to prevent cross-command flag clobbering.
func (rc *rootContext) newCICmd() *cobra.Command {
	ciCmd := &cobra.Command{
		Use:   "ci",
		Short: "Headless CI mode (vault-free pure Go signing/verifying/encrypt/decrypt via 0600 files or env: MYGO_GPG_CI_KEY_FILE, MYGO_GPG_CI_KEY, MYGO_GPG_CI_KEY_B64)",
		Long: "Headless CI mode operates strictly without any local Vault or profile state.\n\n" +
			"Private key resolution precedence:\n" +
			"  1. --key-file (0600 non-symlink file)\n" +
			"  2. MYGO_GPG_CI_KEY_FILE (0600 non-symlink file)\n" +
			"  3. MYGO_GPG_CI_KEY (raw multi-line ASCII-armored OpenPGP key)\n" +
			"  4. MYGO_GPG_CI_KEY_B64 (Base64-encoded armored or binary OpenPGP key)\n\n" +
			"Passphrase resolution precedence:\n" +
			"  1. --passphrase-file (0600 non-symlink file)\n" +
			"  2. MYGO_GPG_CI_PASSPHRASE_FILE (0600 non-symlink file)\n" +
			"  3. MYGO_GPG_CI_PASSPHRASE",
	}

	// ci rpm-sign
	{
		var keyFile, passFile, subkeyID, outPath string
		var allowV6Exp bool
		rpmSign := &cobra.Command{
			Use:   "rpm-sign <package.rpm>...",
			Short: "Sign RPM package(s) in headless CI mode",
			Args:  cobra.MinimumNArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				if len(args) > 1 && outPath != "" {
					return rc.emitFail(nil, errors.New("--output can only be used with a single RPM file"), nil)
				}
				mat, err := app.LoadCISigningKey(keyFile, passFile, subkeyID)
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				if !allowV6Exp && ((mat.Entity != nil && pgp.IsV6OrPostQuantumKey(mat.Entity.PrimaryKey)) || (mat.PrivateKey != nil && pgp.IsV6OrPostQuantumKey(&mat.PrivateKey.PublicKey))) {
					return rc.emitFail(nil, pgp.ErrV6PackageSigningUnsupported, nil)
				}
				signOpts := rpm.SignOptions{AllowV6Experimental: allowV6Exp}
				results := make([]*rpm.SignResult, 0, len(args))
				for _, f := range args {
					res, err := rpm.SignFileWithOptions(cmd.Context(), f, outPath, mat.PrivateKey, signOpts)
					if err != nil {
						return rc.emitFail(results, err, nil)
					}
					results = append(results, res)
				}
				return rc.emitOK(results, func(w io.Writer) {
					writef(w, "CI signed %d RPM package(s).\n", len(results))
				})
			},
		}
		rpmSign.Flags().StringVar(&keyFile, "key-file", "", "0600 private key file (or MYGO_GPG_CI_KEY_FILE / MYGO_GPG_CI_KEY / MYGO_GPG_CI_KEY_B64)")
		rpmSign.Flags().StringVar(&passFile, "passphrase-file", "", "0600 passphrase file (or MYGO_GPG_CI_PASSPHRASE_FILE / MYGO_GPG_CI_PASSPHRASE)")
		rpmSign.Flags().StringVar(&subkeyID, "subkey", "", "Optional signing subkey ID")
		rpmSign.Flags().StringVarP(&outPath, "output", "o", "", "Optional output path (single file)")
		rpmSign.Flags().BoolVar(&allowV6Exp, "allow-v6-experimental", false, "Allow experimental OpenPGP v6 / PQC RPM signing (requires strong PAYLOADDIGEST)")
		ciCmd.AddCommand(rpmSign)
	}

	// ci rpm-verify
	{
		var pubKeyFiles []string
		rpmVerify := &cobra.Command{
			Use:   "rpm-verify <package.rpm>...",
			Short: "Verify RPM package(s) against public key file(s) in headless CI mode",
			Args:  cobra.MinimumNArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				kr, err := app.LoadCIPublicKeyRing(pubKeyFiles)
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				results := make([]*rpm.VerifyResult, 0, len(args))
				var firstErr error
				for _, f := range args {
					res, err := rpm.VerifyFile(cmd.Context(), f, kr)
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
					writef(w, "CI verified %d RPM package(s): OK.\n", len(results))
				})
			},
		}
		rpmVerify.Flags().StringArrayVar(&pubKeyFiles, "pubkey", nil, "Public key file (.asc or .gpg, repeatable)")
		ciCmd.AddCommand(rpmVerify)
	}

	// ci repomd-sign
	{
		var keyFile, passFile, subkeyID, outPath string
		var allowV6Exp bool
		repomdSign := &cobra.Command{
			Use:   "repomd-sign <repomd.xml>",
			Short: "Sign repomd.xml -> repomd.xml.asc in headless CI mode",
			Args:  cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, args []string) error {
				mat, err := app.LoadCISigningKey(keyFile, passFile, subkeyID)
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				if !allowV6Exp && ((mat.Entity != nil && pgp.IsV6OrPostQuantumKey(mat.Entity.PrimaryKey)) || (mat.PrivateKey != nil && pgp.IsV6OrPostQuantumKey(&mat.PrivateKey.PublicKey))) {
					return rc.emitFail(nil, pgp.ErrV6PackageSigningUnsupported, nil)
				}
				sigPath, err := rpm.SignRepomdWithOptions(args[0], outPath, mat.PrivateKey, rpm.SignOptions{AllowV6Experimental: allowV6Exp})
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				return rc.emitOK(map[string]any{"signature": sigPath}, func(w io.Writer) {
					writef(w, "CI signed repomd -> %s\n", sigPath)
				})
			},
		}
		repomdSign.Flags().StringVar(&keyFile, "key-file", "", "0600 private key file (or MYGO_GPG_CI_KEY_FILE / MYGO_GPG_CI_KEY / MYGO_GPG_CI_KEY_B64)")
		repomdSign.Flags().StringVar(&passFile, "passphrase-file", "", "0600 passphrase file")
		repomdSign.Flags().StringVar(&subkeyID, "subkey", "", "Optional signing subkey ID")
		repomdSign.Flags().StringVarP(&outPath, "output", "o", "", "Output signature path")
		repomdSign.Flags().BoolVar(&allowV6Exp, "allow-v6-experimental", false, "Allow experimental OpenPGP v6 / PQC repomd.xml signing")
		ciCmd.AddCommand(repomdSign)
	}

	// ci repomd-verify
	{
		var pubKeyFiles []string
		var sigFile string
		repomdVerify := &cobra.Command{
			Use:   "repomd-verify <repomd.xml>",
			Short: "Verify repomd.xml.asc in headless CI mode",
			Args:  cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, args []string) error {
				kr, err := app.LoadCIPublicKeyRing(pubKeyFiles)
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				res, err := rpm.VerifyRepomd(args[0], sigFile, kr)
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				if !res.Valid {
					return rc.emitFail(res, fmt.Errorf("repomd verification failed: %s (%s)", res.Status, res.Error), nil)
				}
				return rc.emitOK(res, func(w io.Writer) {
					writef(w, "CI verified repomd signature OK (%s).\n", res.SignerFingerprint)
				})
			},
		}
		repomdVerify.Flags().StringArrayVar(&pubKeyFiles, "pubkey", nil, "Public key file (.asc or .gpg)")
		repomdVerify.Flags().StringVar(&sigFile, "sig", "", "Detached signature file (default <repomd>.asc)")
		ciCmd.AddCommand(repomdVerify)
	}

	// ci apt-build
	{
		var keyFile, passFile, subkeyID, layout, suite, codename, component, origin, label, desc, pubAsc, pubGpg string
		var debSources []string
		var copyDebs, allowV6Exp bool
		var validDays int
		aptBuild := &cobra.Command{
			Use:   "apt-build <repo-root>",
			Short: "Build and sign an APT repository in headless CI mode",
			Args:  cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, args []string) error {
				mat, err := app.LoadCISigningKey(keyFile, passFile, subkeyID)
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				if !allowV6Exp && ((mat.Entity != nil && pgp.IsV6OrPostQuantumKey(mat.Entity.PrimaryKey)) || (mat.PrivateKey != nil && pgp.IsV6OrPostQuantumKey(&mat.PrivateKey.PublicKey))) {
					return rc.emitFail(nil, pgp.ErrV6PackageSigningUnsupported, nil)
				}
				var validFor time.Duration
				if validDays > 0 {
					validFor = time.Duration(validDays) * 24 * time.Hour
				}
				opts := apt.BuildRepoOptions{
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
				}
				if pubAsc != "" || pubGpg != "" {
					cp := mat.Record
					opts.ExportPubKey = &cp
				}
				res, err := apt.BuildAndSignRepo(opts, mat.PrivateKey)
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				return rc.emitOK(res, func(w io.Writer) {
					writef(w, "CI built & signed APT repo (%d packages): %s\n", res.PackageCount, res.InReleasePath)
				})
			},
		}
		aptBuild.Flags().StringVar(&keyFile, "key-file", "", "0600 private key file (or MYGO_GPG_CI_KEY_FILE / MYGO_GPG_CI_KEY / MYGO_GPG_CI_KEY_B64)")
		aptBuild.Flags().StringVar(&passFile, "passphrase-file", "", "0600 passphrase file")
		aptBuild.Flags().StringVar(&subkeyID, "subkey", "", "Optional signing subkey ID")
		aptBuild.Flags().StringVar(&layout, "layout", string(apt.LayoutStandard), "standard or flat")
		aptBuild.Flags().StringVar(&suite, "suite", "stable", "APT suite")
		aptBuild.Flags().StringVar(&codename, "codename", "", "APT codename")
		aptBuild.Flags().StringVar(&component, "component", "main", "APT component")
		aptBuild.Flags().StringVar(&origin, "origin", "", "Origin header")
		aptBuild.Flags().StringVar(&label, "label", "", "Label header")
		aptBuild.Flags().StringVar(&desc, "description", "", "Description header")
		aptBuild.Flags().StringArrayVar(&debSources, "deb", nil, ".deb files or directories")
		aptBuild.Flags().BoolVar(&copyDebs, "copy-debs", false, "Copy external .deb files into repo pool")
		aptBuild.Flags().IntVar(&validDays, "valid-days", 0, "Optional Valid-Until duration in days")
		aptBuild.Flags().StringVar(&pubAsc, "export-asc", "", "Optional armored repo pubkey filename")
		aptBuild.Flags().StringVar(&pubGpg, "export-gpg", "", "Optional binary repo pubkey filename")
		aptBuild.Flags().BoolVar(&allowV6Exp, "allow-v6-experimental", false, "Allow experimental OpenPGP v6 / PQC APT repository signing")
		ciCmd.AddCommand(aptBuild)
	}

	// ci apt-verify
	{
		var pubKeyFiles []string
		var suite string
		var verifyDebs bool
		aptVerify := &cobra.Command{
			Use:   "apt-verify <repo-root>",
			Short: "Verify an APT repository in headless CI mode",
			Args:  cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, args []string) error {
				kr, err := app.LoadCIPublicKeyRing(pubKeyFiles)
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				res, err := apt.VerifyRepo(args[0], suite, kr, verifyDebs)
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				if !res.Valid {
					return rc.emitFail(res, errors.New(res.Error), nil)
				}
				return rc.emitOK(res, func(w io.Writer) {
					writef(w, "CI verified APT repo OK (%d index files).\n", len(res.IndexChecks))
				})
			},
		}
		aptVerify.Flags().StringArrayVar(&pubKeyFiles, "pubkey", nil, "Public key file (.asc or .gpg)")
		aptVerify.Flags().StringVar(&suite, "suite", "", "APT suite (auto-detected if omitted)")
		aptVerify.Flags().BoolVar(&verifyDebs, "verify-debs", true, "Verify SHA-256 of listed .deb files")
		ciCmd.AddCommand(aptVerify)
	}

	// ci sign (detached file signature)
	{
		var keyFile, passFile, subkeyID, outPath string
		var armorSig bool
		signCmd := &cobra.Command{
			Use:   "sign <file>",
			Short: "Create detached OpenPGP signature in headless CI mode",
			Args:  cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, args []string) error {
				mat, err := app.LoadCISigningKey(keyFile, passFile, subkeyID)
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				f, err := os.Open(args[0])
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				sigBytes, signErr := pgp.SignDetached(f, mat.PrivateKey, armorSig)
				_ = f.Close()
				if signErr != nil {
					return rc.emitFail(nil, signErr, nil)
				}
				dst := outPath
				if dst == "" {
					if armorSig {
						dst = args[0] + ".asc"
					} else {
						dst = args[0] + ".sig"
					}
				}
				if _, err := fsutil.WriteFileAtomic(dst, sigBytes, 0o644); err != nil {
					return rc.emitFail(nil, err, nil)
				}
				return rc.emitOK(map[string]any{"signature": dst}, func(w io.Writer) {
					writef(w, "CI signed %s -> %s\n", args[0], dst)
				})
			},
		}
		signCmd.Flags().StringVar(&keyFile, "key-file", "", "0600 private key file (or MYGO_GPG_CI_KEY_FILE / MYGO_GPG_CI_KEY / MYGO_GPG_CI_KEY_B64)")
		signCmd.Flags().StringVar(&passFile, "passphrase-file", "", "0600 passphrase file")
		signCmd.Flags().StringVar(&subkeyID, "subkey", "", "Optional signing subkey ID")
		signCmd.Flags().StringVarP(&outPath, "output", "o", "", "Output signature path")
		signCmd.Flags().BoolVar(&armorSig, "armor", true, "ASCII-armored detached signature")
		ciCmd.AddCommand(signCmd)
	}

	// ci verify (detached file signature)
	{
		var pubKeyFiles []string
		verifyCmd := &cobra.Command{
			Use:   "verify <file> <signature-file>",
			Short: "Verify detached OpenPGP signature in headless CI mode",
			Args:  cobra.ExactArgs(2),
			RunE: func(_ *cobra.Command, args []string) error {
				kr, err := app.LoadCIPublicKeyRing(pubKeyFiles)
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				df, err := os.Open(args[0])
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				defer func() { _ = df.Close() }()
				sf, err := os.Open(args[1])
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				defer func() { _ = sf.Close() }()
				res, err := pgp.VerifyDetached(df, sf, kr)
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				if !res.Valid {
					return rc.emitFail(res, fmt.Errorf("signature verification failed: %s (%s)", res.Status, res.Error), nil)
				}
				return rc.emitOK(res, func(w io.Writer) {
					writef(w, "CI verified detached signature OK (%s).\n", res.SignerFingerprint)
				})
			},
		}
		verifyCmd.Flags().StringArrayVar(&pubKeyFiles, "pubkey", nil, "Public key file (.asc or .gpg)")
		ciCmd.AddCommand(verifyCmd)
	}

	// ci encrypt
	{
		var pubKeyFiles []string
		var keyFile, passFile, subkeyID, outPath string
		var signOut, armorOut, compressOut bool
		encCmd := &cobra.Command{
			Use:   "encrypt <file>",
			Short: "Encrypt a file to recipient public key(s) in headless CI mode",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				recipients, err := app.LoadCIPublicKeyRing(pubKeyFiles)
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				var signer *openpgp.Entity
				var signerSubkey *packet.PrivateKey
				if signOut || strings.TrimSpace(keyFile) != "" || strings.TrimSpace(passFile) != "" || strings.TrimSpace(subkeyID) != "" || strings.TrimSpace(os.Getenv(app.EnvCIKeyFile)) != "" || strings.TrimSpace(os.Getenv(app.EnvCIKey)) != "" || strings.TrimSpace(os.Getenv(app.EnvCIKeyB64)) != "" {
					mat, err := app.LoadCISigningKey(keyFile, passFile, subkeyID)
					if err != nil {
						return rc.emitFail(nil, err, nil)
					}
					signer = mat.Entity
					signerSubkey = mat.PrivateKey
				}
				dst := outPath
				if dst == "" {
					if armorOut {
						dst = args[0] + ".asc"
					} else {
						dst = args[0] + ".gpg"
					}
				}
				n, err := pgp.EncryptFile(cmd.Context(), args[0], dst, pgp.EncryptOptions{
					Recipients:   recipients,
					Signer:       signer,
					SignerSubkey: signerSubkey,
					Armor:        armorOut,
					Compress:     compressOut,
				})
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				return rc.emitOK(map[string]any{"output": dst, "bytes": n}, func(w io.Writer) {
					writef(w, "CI encrypted %s -> %s (%d bytes)\n", args[0], dst, n)
				})
			},
		}
		encCmd.Flags().StringArrayVar(&pubKeyFiles, "pubkey", nil, "Recipient public key file (.asc or .gpg, repeatable)")
		encCmd.Flags().BoolVar(&signOut, "sign", false, "Sign encrypted payload using --key-file, MYGO_GPG_CI_KEY_FILE, MYGO_GPG_CI_KEY, or MYGO_GPG_CI_KEY_B64")
		encCmd.Flags().StringVar(&keyFile, "key-file", "", "Optional 0600 signing key file (or MYGO_GPG_CI_KEY_FILE / MYGO_GPG_CI_KEY / MYGO_GPG_CI_KEY_B64)")
		encCmd.Flags().StringVar(&passFile, "passphrase-file", "", "Optional 0600 passphrase file")
		encCmd.Flags().StringVar(&subkeyID, "subkey", "", "Optional signing subkey ID")
		encCmd.Flags().StringVarP(&outPath, "output", "o", "", "Output encrypted file path")
		encCmd.Flags().BoolVar(&armorOut, "armor", false, "ASCII-armored output")
		encCmd.Flags().BoolVar(&compressOut, "compress", true, "Compress plaintext")
		ciCmd.AddCommand(encCmd)
	}

	// ci decrypt
	{
		var keyFile, passFile, outPath string
		var pubKeyFiles []string
		var requireValidSig, allowUnverifiedSig bool
		decCmd := &cobra.Command{
			Use:   "decrypt <file>",
			Short: "Safely decrypt a file in headless CI mode (staging first until MDC/AEAD and signature checks pass)",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				if outPath == "" {
					return rc.emitFail(nil, errors.New("--output is required"), nil)
				}
				if requireValidSig && allowUnverifiedSig {
					return rc.emitFail(nil, errors.New("--require-valid-sig and --allow-unverified-sig are mutually exclusive"), nil)
				}
				if requireValidSig && len(pubKeyFiles) == 0 {
					return rc.emitFail(nil, errors.New("--require-valid-sig requires at least one --pubkey"), nil)
				}
				kr, err := app.LoadCIDecryptKeyRing(keyFile, passFile)
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				var verifyKR openpgp.EntityList
				if len(pubKeyFiles) > 0 {
					verifyKR, err = app.LoadCIPublicKeyRing(pubKeyFiles)
					if err != nil {
						return rc.emitFail(nil, err, nil)
					}
				}
				requireSig := requireValidSig || (len(pubKeyFiles) > 0 && !allowUnverifiedSig)
				res, err := pgp.DecryptFileSafe(cmd.Context(), args[0], outPath, pgp.DecryptOptions{
					KeyRing:               kr,
					VerifyKeyRing:         verifyKR,
					RequireValidSignature: requireSig,
				})
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				return rc.emitOK(res, func(w io.Writer) {
					writef(w, "CI decrypted -> %s (%d bytes, signed=%t valid=%t)\n", outPath, res.BytesWritten, res.IsSigned, res.SignatureValid)
				})
			},
		}
		decCmd.Flags().StringVar(&keyFile, "key-file", "", "0600 private key file (or MYGO_GPG_CI_KEY_FILE / MYGO_GPG_CI_KEY / MYGO_GPG_CI_KEY_B64)")
		decCmd.Flags().StringVar(&passFile, "passphrase-file", "", "0600 passphrase file")
		decCmd.Flags().StringArrayVar(&pubKeyFiles, "pubkey", nil, "Optional signer public key file(s) for verification (fail-closed unless --allow-unverified-sig is set)")
		decCmd.Flags().BoolVar(&requireValidSig, "require-valid-sig", false, "Require a valid signature (requires --pubkey)")
		decCmd.Flags().BoolVar(&allowUnverifiedSig, "allow-unverified-sig", false, "Explicitly opt out of fail-closed signature verification when --pubkey is supplied")
		decCmd.Flags().StringVarP(&outPath, "output", "o", "", "Output plaintext file path")
		ciCmd.AddCommand(decCmd)
	}

	return ciCmd
}
