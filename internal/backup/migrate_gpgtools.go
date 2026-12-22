package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/web-casa/mygo-gpg/internal/audit"
	"github.com/web-casa/mygo-gpg/internal/auth"
	"github.com/web-casa/mygo-gpg/internal/crypto"
	"github.com/web-casa/mygo-gpg/internal/fsutil"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

const (
	maxLegacyArchiveBytes = 128 << 20 // 128 MiB
	maxLegacyFileBytes    = 32 << 20  // 32 MiB
	maxLegacyEntries      = 2048
)

// Legacy gpgtools v1/v2 backup schemas.
type legacyEnvelope struct {
	Version              int               `json:"version"`
	Username             string            `json:"username"`
	ExportedAt           time.Time         `json:"exported_at"`
	DataKeyByPassword    crypto.WrappedKey `json:"data_key_by_password"`
	DataKeyByRecoveryKey crypto.WrappedKey `json:"data_key_by_recovery_key"`
	Payload              crypto.SealedBox  `json:"payload"`
}

type legacyState struct {
	Version           int               `json:"version"`
	Username          string            `json:"username"`
	CreatedAt         time.Time         `json:"created_at"`
	RootKeyByPassword crypto.WrappedKey `json:"root_key_by_password"`
	RootKeyByRecovery crypto.WrappedKey `json:"root_key_by_recovery"`
	RecoveryKeyHint   string            `json:"recovery_key_hint"`
}

type legacyPayload struct {
	State          legacyState      `json:"state"`
	EncryptedVault crypto.SealedBox `json:"encrypted_vault"`
	GPGHomeArchive string           `json:"gpg_home_archive"`
	AuditLog       string           `json:"audit_log,omitempty"`
}

type legacyVaultData struct {
	TOTPSecret    string                    `json:"totp_secret"`
	RecoveryCodes []auth.RecoveryCodeRecord `json:"recovery_codes"`
}

type MigrateGPGToolsOptions struct {
	LegacyBackupPath   string
	TargetStore        *vault.Store
	Password           string // Legacy backup password (when using password mode)
	OfflineRecoveryKey string // Optional: decrypt legacy backup via offline recovery key instead of password
	NewPassword        string // Optional new password for the migrated mygo-gpg vault (defaults to Password)
	GPGKeyPassphrase   string // Optional passphrase if legacy GPG secret keys were individually passphrase-protected
	MigrateAuditLog    bool
	AllowEmptyKeys     bool // Explicitly permit committing a vault even if legacy backup contained 0 keys
	ForceOverwrite     bool // Explicitly permit overwriting an already-initialized target vault
}

type MigrateGPGToolsResult struct {
	VaultID            string   `json:"vault_id"`
	Username           string   `json:"username"`
	ImportedKeys       int      `json:"imported_keys"`
	SecretKeys         int      `json:"secret_keys"`
	DroppedUnsafeFiles []string `json:"dropped_unsafe_files,omitempty"`
	NewRecoveryCodes   []string `json:"new_recovery_codes"`
	NewOfflineKey      string   `json:"new_offline_recovery_key"`
	NewTOTPSecret      string   `json:"new_totp_secret,omitempty"`
	NewTOTPURL         string   `json:"new_totp_url,omitempty"`
	PreservedTOTP      bool     `json:"preserved_totp"`
	Warnings           []string `json:"warnings,omitempty"`
}

// MigrateFromGPGTools safely imports a legacy gpgtools v1/v2 .gpgvault backup into a modern
// mygo-gpg Vault. It strictly whitelists keyring files (dropping all *.conf/scripts/sockets to
// prevent GnuPG config RCE), extracts standard OpenPGP keys, rotates to a brand-new rootKey,
// and upgrades recovery codes to 80-bit Argon2id.
func MigrateFromGPGTools(ctx context.Context, opts MigrateGPGToolsOptions) (*MigrateGPGToolsResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.TargetStore == nil {
		return nil, errors.New("target vault store is required")
	}
	// Check target store state BEFORE decrypting/extracting so we never silently overwrite an existing vault.
	keyEpoch := uint64(1)
	var existingEpoch, existingCommitSeq uint64
	targetAlreadyInit := false
	if existingSnap, sErr := opts.TargetStore.ReadSnapshot(); sErr == nil {
		if !opts.ForceOverwrite {
			return nil, errors.New("target vault is already initialized; pass --force (or select a new profile) to overwrite")
		}
		existingEpoch = existingSnap.State.KeyEpoch
		existingCommitSeq = existingSnap.Pointer.CommitSeq
		targetAlreadyInit = true
		keyEpoch = existingSnap.State.KeyEpoch + 1
	} else if !errors.Is(sErr, vault.ErrVaultNotInitialized) {
		return nil, fmt.Errorf("cannot safely inspect target vault before migration: %w", sErr)
	}

	// Follow symlinks while rejecting directories, FIFOs, and device nodes.
	srcInfo, err := os.Stat(opts.LegacyBackupPath)
	if err != nil {
		return nil, err
	}
	if !srcInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("legacy backup path %q must be a regular file", opts.LegacyBackupPath)
	}
	raw, err := fsutil.ReadFileLimited(opts.LegacyBackupPath, maxEnvelopeBytes)
	if err != nil {
		return nil, err
	}
	var env legacyEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("parse legacy .gpgvault envelope: %w", err)
	}
	if env.Version != 1 && env.Version != 2 {
		return nil, fmt.Errorf("unsupported legacy .gpgvault version %d (expected 1 or 2)", env.Version)
	}

	var dataKey []byte
	var usedOffline bool
	if strings.TrimSpace(opts.OfflineRecoveryKey) != "" {
		usedOffline = true
		dataKey, err = unwrapLegacyRecovery(opts.OfflineRecoveryKey, env.DataKeyByRecoveryKey)
		if err != nil {
			return nil, errors.New("invalid legacy offline recovery key")
		}
	} else {
		dataKey, err = crypto.UnwrapLegacyKey(opts.Password, env.DataKeyByPassword)
		if err != nil {
			return nil, errors.New("invalid legacy backup password")
		}
	}
	defer crypto.ZeroBytes(dataKey)

	var envAAD []byte
	if env.Version >= 2 {
		envAAD = []byte("gpgtools:backup:v2:" + env.Username)
	}
	payloadBytes, err := crypto.DecryptWithAAD(dataKey, env.Payload, envAAD)
	if err != nil {
		return nil, errors.New("failed to authenticate legacy .gpgvault payload")
	}
	defer crypto.ZeroBytes(payloadBytes)

	var legPayload legacyPayload
	if err := json.Unmarshal(payloadBytes, &legPayload); err != nil {
		return nil, fmt.Errorf("parse legacy .gpgvault payload: %w", err)
	}

	var legRootKey []byte
	if usedOffline {
		legRootKey, err = unwrapLegacyRecovery(opts.OfflineRecoveryKey, legPayload.State.RootKeyByRecovery)
	} else {
		legRootKey, err = crypto.UnwrapLegacyKey(opts.Password, legPayload.State.RootKeyByPassword)
	}
	if err != nil {
		return nil, errors.New("failed to unwrap legacy vault root key")
	}
	defer crypto.ZeroBytes(legRootKey)

	var vaultAAD []byte
	if legPayload.State.Version >= 2 {
		vaultAAD = []byte("gpgtools:vault:v2:" + legPayload.State.Username)
	}
	legVaultPlain, err := crypto.DecryptWithAAD(legRootKey, legPayload.EncryptedVault, vaultAAD)
	if err != nil {
		return nil, errors.New("failed to decrypt legacy vault.enc")
	}
	var legData legacyVaultData
	unmarshalErr := json.Unmarshal(legVaultPlain, &legData)
	crypto.ZeroBytes(legVaultPlain)
	if unmarshalErr != nil {
		return nil, fmt.Errorf("parse legacy vault data: %w", unmarshalErr)
	}

	archiveBytes, err := base64.StdEncoding.DecodeString(legPayload.GPGHomeArchive)
	if err != nil {
		return nil, fmt.Errorf("decode legacy gpg_home_archive: %w", err)
	}
	if int64(len(archiveBytes)) > maxLegacyArchiveBytes {
		return nil, fmt.Errorf("legacy gpg_home_archive exceeds %d byte cap", maxLegacyArchiveBytes)
	}

	// Extract ONLY strictly whitelisted keyring files into a short-path isolated temp directory.
	shortTmp, err := os.MkdirTemp("", "mgp-mig-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(shortTmp) }()
	if err := os.Chmod(shortTmp, 0o700); err != nil {
		return nil, err
	}

	extracted, dropped, err := extractLegacyGPGWhitelist(archiveBytes, shortTmp)
	if err != nil {
		return nil, err
	}

	records, warnings, err := extractKeysFromLegacyDir(ctx, shortTmp, extracted, opts.GPGKeyPassphrase)
	if err != nil {
		return nil, err
	}
	if len(records) == 0 && !opts.AllowEmptyKeys {
		return nil, errors.New("no OpenPGP keys could be extracted from legacy .gpgvault backup (aborted to avoid committing an empty vault)")
	}

	// Build brand-new mygo-gpg generation with rotated rootKey, 80-bit Argon2id recovery codes,
	// and a fresh offline recovery key.
	newPassword := opts.NewPassword
	if newPassword == "" {
		newPassword = opts.Password
	}
	if len(newPassword) < 12 {
		return nil, errors.New("target vault password must be at least 12 characters (provide --new-password if legacy password was shorter)")
	}

	freshRootKey, err := crypto.RandomBytes(32)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(freshRootKey)

	newCodes, newCodeRecords, err := auth.GenerateRecoveryCodes()
	if err != nil {
		return nil, err
	}
	newOfflineKey, err := auth.GenerateOfflineRecoveryKey()
	if err != nil {
		return nil, err
	}

	targetVaultID := opts.TargetStore.VaultID()
	pwSlot, err := crypto.WrapKeyWithAAD(newPassword, freshRootKey, vaultSlotAAD(targetVaultID, "password", keyEpoch))
	if err != nil {
		return nil, err
	}
	recSlot, err := crypto.WrapKeyWithAAD(auth.CanonicalOfflineRecoveryKey(newOfflineKey), freshRootKey, vaultSlotAAD(targetVaultID, "recovery", keyEpoch))
	if err != nil {
		return nil, err
	}

	totpSecret := legData.TOTPSecret
	preservedTOTP := totpSecret != ""
	var newTOTPSecret, newTOTPURL string
	if totpSecret == "" {
		sec, u, err := auth.GenerateTOTPSecret("mygo-gpg", legPayload.State.Username)
		if err != nil {
			return nil, err
		}
		totpSecret = sec
		newTOTPSecret = sec
		newTOTPURL = u
		warnings = append(warnings, "legacy backup had no TOTP secret; generated a new TOTP secret")
	}

	defaultSignFpr := ""
	secretCount := 0
	for _, r := range records {
		if r.HasSecret {
			secretCount++
			if defaultSignFpr == "" {
				defaultSignFpr = r.Fingerprint
			}
		}
	}

	now := time.Now().UTC()
	newState := vault.State{
		SchemaVersion:   1,
		VaultID:         targetVaultID,
		Username:        legPayload.State.Username,
		KeyEpoch:        keyEpoch,
		CreatedAt:       now,
		UpdatedAt:       now,
		PasswordSlot:    pwSlot,
		RecoverySlot:    recSlot,
		RecoveryKeyHint: auth.HintRecoveryKey(newOfflineKey),
		Settings:        vault.DefaultSettings(),
	}
	newPayload := vault.VaultPayload{
		TOTPSecret:        totpSecret,
		RecoveryCodes:     newCodeRecords,
		Keys:              records,
		DefaultSigningKey: defaultSignFpr,
	}

	// Decode legacy audit log and preserve/commit/replace under a single continuous audit.lock
	// so concurrent Append calls cannot be silently lost.
	var auditBytes []byte
	auditPath := opts.TargetStore.AuditPath()
	if opts.MigrateAuditLog && legPayload.AuditLog != "" {
		if int64(base64.StdEncoding.DecodedLen(len(legPayload.AuditLog))) > maxAuditBytes {
			warnings = append(warnings, fmt.Sprintf("legacy audit.log exceeds %d byte cap and was skipped", maxAuditBytes))
		} else if decoded, decErr := base64.StdEncoding.DecodeString(legPayload.AuditLog); decErr != nil {
			warnings = append(warnings, fmt.Sprintf("legacy audit.log could not be decoded (%v) and was skipped", decErr))
		} else if int64(len(decoded)) > maxAuditBytes {
			warnings = append(warnings, fmt.Sprintf("legacy audit.log exceeds %d byte cap and was skipped", maxAuditBytes))
		} else {
			auditBytes = decoded
		}
	}

	policy := vault.RestoreCommitPolicy{
		ForceOverwrite:    opts.ForceOverwrite,
		CheckExpected:     true,
		ExpectInitialized: targetAlreadyInit,
		ExpectedKeyEpoch:  existingEpoch,
		ExpectedCommitSeq: existingCommitSeq,
	}
	var snap *vault.Snapshot
	var preservedAuditName string
	enteredCommit := false
	committed := false
	commitFn := func() error {
		enteredCommit = true
		var cErr error
		snap, cErr = opts.TargetStore.ReplaceFromRestoreWithPolicy(newState, newPayload, freshRootKey, policy)
		if cErr != nil {
			return cErr
		}
		committed = true
		return nil
	}
	if auditBytes != nil {
		var syncWarn error
		preservedAuditName, syncWarn, err = audit.PreserveCommitAndReplace(auditPath, "pre-migrate", maxAuditBytes, auditBytes, commitFn)
		if !committed && err != nil {
			if !enteredCommit {
				return nil, fmt.Errorf("preserve existing audit.log before migration: %w", err)
			}
			return nil, err
		}
		if preservedAuditName != "" {
			warnings = append(warnings, fmt.Sprintf("previous audit.log preserved at %s before migrating legacy audit history", preservedAuditName))
		}
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("could not migrate legacy audit.log: %v", err))
		} else if syncWarn != nil {
			warnings = append(warnings, fmt.Sprintf("sync audit.log directory after migration: %v", syncWarn))
		}
	} else {
		if err = commitFn(); err != nil {
			return nil, err
		}
	}
	if snap != nil && snap.SyncWarning != "" {
		warnings = append(warnings, snap.SyncWarning)
	}

	return &MigrateGPGToolsResult{
		VaultID:            snap.Pointer.VaultID,
		Username:           newState.Username,
		ImportedKeys:       len(records),
		SecretKeys:         secretCount,
		DroppedUnsafeFiles: dropped,
		NewRecoveryCodes:   newCodes,
		NewOfflineKey:      newOfflineKey,
		NewTOTPSecret:      newTOTPSecret,
		NewTOTPURL:         newTOTPURL,
		PreservedTOTP:      preservedTOTP,
		Warnings:           warnings,
	}, nil
}

func unwrapLegacyRecovery(input string, wrapped crypto.WrappedKey) ([]byte, error) {
	canonical := auth.CanonicalOfflineRecoveryKey(input)
	if canonical != "" {
		if key, err := crypto.UnwrapLegacyKey(canonical, wrapped); err == nil {
			return key, nil
		}
	}
	if input != "" && input != canonical {
		if key, err := crypto.UnwrapLegacyKey(input, wrapped); err == nil {
			return key, nil
		}
	}
	return nil, errors.New("invalid legacy offline recovery key")
}

// isWhitelistedLegacyGPGFile strictly permits ONLY known safe keyring data files,
// rejecting all *.conf files (gpg.conf, gpg-agent.conf, dirmngr.conf, etc.), scripts, and sockets.
func isWhitelistedLegacyGPGFile(slashRel string) bool {
	switch slashRel {
	case "pubring.kbx", "pubring.gpg", "secring.gpg", "trustdb.gpg":
		return true
	}
	if strings.HasPrefix(slashRel, "private-keys-v1.d/") {
		base := strings.TrimPrefix(slashRel, "private-keys-v1.d/")
		return !strings.Contains(base, "/") && strings.HasSuffix(base, ".key") && isHexFilename(strings.TrimSuffix(base, ".key"))
	}
	if strings.HasPrefix(slashRel, "openpgp-revocs.d/") {
		base := strings.TrimPrefix(slashRel, "openpgp-revocs.d/")
		return !strings.Contains(base, "/") && strings.HasSuffix(base, ".rev") && isHexFilename(strings.TrimSuffix(base, ".rev"))
	}
	return false
}

func isHexFilename(s string) bool {
	if len(s) < 8 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		isDigit := c >= '0' && c <= '9'
		isLowerHex := c >= 'a' && c <= 'f'
		isUpperHex := c >= 'A' && c <= 'F'
		if !isDigit && !isLowerHex && !isUpperHex {
			return false
		}
	}
	return true
}

func extractLegacyGPGWhitelist(archiveBytes []byte, destDir string) (extracted []string, dropped []string, err error) {
	gr, err := gzip.NewReader(bytes.NewReader(archiveBytes))
	if err != nil {
		return nil, nil, fmt.Errorf("open legacy gpg archive: %w", err)
	}
	defer func() { _ = gr.Close() }()

	// Bound total decompressed bytes so skipped non-whitelisted entries cannot cause a gzip bomb.
	tr := tar.NewReader(fsutil.NewBoundedReader(gr, maxLegacyArchiveBytes+(4<<20)))
	entries := 0
	var totalBytes int64
	seen := make(map[string]bool)

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("read legacy gpg archive: %w", err)
		}
		entries++
		if entries > maxLegacyEntries {
			return nil, nil, errors.New("legacy gpg archive exceeds entry count limit")
		}

		cleanRel, skip, vErr := fsutil.ValidateArchiveEntryPath(hdr.Name, 8)
		if vErr != nil {
			dropped = append(dropped, hdr.Name)
			continue
		}
		if skip {
			continue
		}
		slashRel := filepath.ToSlash(cleanRel)
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			dropped = append(dropped, slashRel)
			continue
		}
		if !isWhitelistedLegacyGPGFile(slashRel) {
			dropped = append(dropped, slashRel)
			continue
		}
		if seen[slashRel] {
			return nil, nil, fmt.Errorf("duplicate whitelisted entry %q in legacy archive", slashRel)
		}
		seen[slashRel] = true

		dstPath := filepath.Join(destDir, cleanRel)
		if err := os.MkdirAll(filepath.Dir(dstPath), 0o700); err != nil {
			return nil, nil, err
		}
		f, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
		if err != nil {
			return nil, nil, err
		}
		rem := maxLegacyArchiveBytes - totalBytes
		lim := int64(maxLegacyFileBytes)
		if rem < lim {
			lim = rem
		}
		n, copyErr := fsutil.CopyLimited(f, tr, lim)
		closeErr := f.Close()
		if copyErr != nil {
			return nil, nil, fmt.Errorf("extract legacy %q: %w", slashRel, copyErr)
		}
		if closeErr != nil {
			return nil, nil, closeErr
		}
		totalBytes += n
		extracted = append(extracted, slashRel)
	}
	return extracted, dropped, nil
}

func extractKeysFromLegacyDir(ctx context.Context, gpgHome string, extracted []string, keyPassphrase string) ([]pgp.StoredKeyRecord, []string, error) {
	var warnings []string
	byFpr := make(map[string]pgp.StoredKeyRecord)

	hasKBX := false
	hasClassicSec := false
	hasClassicPub := false
	for _, f := range extracted {
		switch f {
		case "pubring.kbx":
			hasKBX = true
		case "secring.gpg":
			hasClassicSec = true
		case "pubring.gpg":
			hasClassicPub = true
		}
	}

	// Path A: Try pure Go parsing for classic RFC 4880 secring.gpg / pubring.gpg first.
	// Secret keys default to Trusted=true; external public-only keys default to Trusted=false for review.
	if hasClassicSec {
		raw, err := fsutil.ReadFileLimited(filepath.Join(gpgHome, "secring.gpg"), maxLegacyFileBytes)
		if err != nil {
			return nil, warnings, fmt.Errorf("read legacy secring.gpg: %w", err)
		}
		if len(bytes.TrimSpace(raw)) > 0 {
			recs, pErr := pgp.ParseKeyMaterial(raw, pgp.SourceMigrated, true)
			if pErr != nil {
				return nil, warnings, fmt.Errorf("parse legacy secring.gpg: %w", pErr)
			}
			for _, r := range recs {
				r.Trusted = r.HasSecret
				byFpr[r.Fingerprint] = r
			}
		}
	}
	if hasClassicPub {
		raw, err := fsutil.ReadFileLimited(filepath.Join(gpgHome, "pubring.gpg"), maxLegacyFileBytes)
		if err != nil {
			return nil, warnings, fmt.Errorf("read legacy pubring.gpg: %w", err)
		}
		if len(bytes.TrimSpace(raw)) > 0 {
			recs, pErr := pgp.ParseKeyMaterial(raw, pgp.SourceMigrated, false)
			if pErr != nil {
				return nil, warnings, fmt.Errorf("parse legacy pubring.gpg: %w", pErr)
			}
			for _, r := range recs {
				if _, exists := byFpr[r.Fingerprint]; !exists {
					r.Trusted = r.HasSecret
					byFpr[r.Fingerprint] = r
				}
			}
		}
	}

	// Path B: For GnuPG 2.1+ keybox (pubring.kbx + private-keys-v1.d), use isolated hardened host gpg if present.
	if hasKBX {
		gpgBin, lookErr := exec.LookPath("gpg")
		if lookErr != nil {
			return nil, warnings, errors.New("legacy GnuPG 2.1+ keybox migration requires host `gpg` binary (or export armored .asc keys first)")
		}
		defer killIsolatedGPGAgent(ctx, gpgHome)

		hasPrivDir := false
		for _, f := range extracted {
			if strings.HasPrefix(f, "private-keys-v1.d/") {
				hasPrivDir = true
				break
			}
		}

		secBytes, secErr := runIsolatedGPGExport(ctx, gpgBin, gpgHome, true, keyPassphrase)
		if secErr != nil {
			if hasPrivDir {
				return nil, warnings, fmt.Errorf("export secret keys from legacy keybox failed: %w", secErr)
			}
			warnings = append(warnings, fmt.Sprintf("no secret keys exported from legacy keybox: %v", secErr))
		} else if len(bytes.TrimSpace(secBytes)) > 0 {
			recs, pErr := pgp.ParseKeyMaterial(secBytes, pgp.SourceMigrated, true)
			if pErr != nil {
				return nil, warnings, fmt.Errorf("parse migrated secret keys: %w", pErr)
			}
			for _, r := range recs {
				r.Trusted = r.HasSecret
				byFpr[r.Fingerprint] = r
			}
		} else if hasPrivDir {
			return nil, warnings, errors.New("legacy archive contained private-keys-v1.d files but gpg exported no secret keys (check --key-passphrase)")
		}

		pubBytes, pubErr := runIsolatedGPGExport(ctx, gpgBin, gpgHome, false, "")
		if pubErr != nil {
			return nil, warnings, fmt.Errorf("export public keys from legacy keybox failed: %w", pubErr)
		}
		if len(bytes.TrimSpace(pubBytes)) > 0 {
			recs, pErr := pgp.ParseKeyMaterial(pubBytes, pgp.SourceMigrated, false)
			if pErr != nil {
				return nil, warnings, fmt.Errorf("parse migrated public keys: %w", pErr)
			}
			for _, r := range recs {
				if _, exists := byFpr[r.Fingerprint]; !exists {
					r.Trusted = false
					byFpr[r.Fingerprint] = r
				}
			}
		}
	}

	// Attach any whitelisted pre-generated revocation certificates from openpgp-revocs.d/<FPR>.rev.
	revDir := filepath.Join(gpgHome, "openpgp-revocs.d")
	if entries, err := os.ReadDir(revDir); err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".rev") {
				continue
			}
			fpr := strings.ToUpper(strings.TrimSuffix(e.Name(), ".rev"))
			if rec, ok := byFpr[fpr]; ok && rec.RevocationCert == "" {
				if revBytes, rErr := fsutil.ReadFileLimited(filepath.Join(revDir, e.Name()), 64*1024); rErr == nil {
					rec.RevocationCert = string(revBytes)
					byFpr[fpr] = rec
				}
			}
		}
	}

	out := make([]pgp.StoredKeyRecord, 0, len(byFpr))
	for _, r := range byFpr {
		out = append(out, r)
	}
	return out, warnings, nil
}

func minimalGPGEnv(gpgHome string) []string {
	env := []string{
		"GNUPGHOME=" + gpgHome,
		"HOME=" + gpgHome,
		"LC_ALL=C",
		"LANG=C",
	}
	if p := os.Getenv("PATH"); p != "" {
		env = append(env, "PATH="+p)
	}
	if tmp := os.Getenv("TMPDIR"); tmp != "" {
		env = append(env, "TMPDIR="+tmp)
	}
	return env
}

func runIsolatedGPGExport(ctx context.Context, gpgBin, gpgHome string, secret bool, passphrase string) ([]byte, error) {
	args := []string{
		"--homedir", ".",
		"--no-options",
		"--no-tty",
		"--batch",
		"--yes",
		"--armor",
	}
	if secret {
		args = append(args, "--pinentry-mode", "loopback", "--passphrase-fd", "0", "--export-secret-keys")
	} else {
		args = append(args, "--export")
	}
	cmd := exec.CommandContext(ctx, gpgBin, args...)
	cmd.Dir = gpgHome
	cmd.Env = minimalGPGEnv(".")
	if secret {
		cmd.Stdin = strings.NewReader(passphrase + "\n")
	}
	var stdout bytes.Buffer
	stderr := &cappedBuffer{max: 64 * 1024}
	cmd.Stdout = &stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		crypto.ZeroBytes(stdout.Bytes())
		return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

type cappedBuffer struct {
	buf bytes.Buffer
	max int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	rem := c.max - c.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			c.buf.Write(p[:rem])
		} else {
			c.buf.Write(p)
		}
	}
	return len(p), nil
}

func (c *cappedBuffer) String() string { return c.buf.String() }

func killIsolatedGPGAgent(ctx context.Context, gpgHome string) {
	if ctx == nil {
		ctx = context.Background()
	}
	gpgconfBin, err := exec.LookPath("gpgconf")
	if err != nil {
		return
	}
	// Detach from caller cancellation so isolated gpg-agent is ALWAYS stopped before temp dir removal.
	killCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(killCtx, gpgconfBin, "--homedir", ".", "--kill", "gpg-agent")
	cmd.Dir = gpgHome
	cmd.Env = minimalGPGEnv(".")
	_ = cmd.Run()
}
