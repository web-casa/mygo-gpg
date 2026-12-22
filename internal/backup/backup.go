package backup

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/web-casa/mygo-gpg/internal/audit"
	"github.com/web-casa/mygo-gpg/internal/auth"
	"github.com/web-casa/mygo-gpg/internal/crypto"
	"github.com/web-casa/mygo-gpg/internal/fsutil"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/platform"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

const (
	backupFormat     = "mygogpg-backup"
	backupVersionV1  = 1
	backupVersion    = 2
	maxEnvelopeBytes = 128 << 20 // 128 MiB
	maxAuditBytes    = 32 << 20  // 32 MiB
	maxPayloadBytes  = 64 << 20  // 64 MiB
)

type ExportAuthMode string

const (
	ExportAuthAuto       ExportAuthMode = ""
	ExportAuthHardware   ExportAuthMode = "hardware"
	ExportAuthPassword   ExportAuthMode = "password"
	ExportAuthOfflineKey ExportAuthMode = "offline_key"
)

type RestoreMode string

const (
	ModeNormal      RestoreMode = "normal"
	ModeRecovery    RestoreMode = "recovery_code"
	ModeOfflineRoot RestoreMode = "offline_recovery_key"
	ModeHardware    RestoreMode = "hardware"
)

// Envelope is the single-file .mygogpg encrypted backup format (v2 current, v1 legacy readable).
type Envelope struct {
	Format      string    `json:"format"`
	Version     int       `json:"version"`
	ExportedAt  time.Time `json:"exported_at"`
	VaultID     string    `json:"vault_id"`
	ProfileName string    `json:"profile_name,omitempty"`
	Username    string    `json:"username"`
	KeyEpoch    uint64    `json:"key_epoch"`
	CommitSeq   uint64    `json:"commit_seq"`
	// v1 fields (kept for backward-compatible reading of v1 backups)
	DataKeyByPassword    crypto.WrappedKey `json:"data_key_by_password,omitempty"`
	DataKeyByRecoveryKey crypto.WrappedKey `json:"data_key_by_recovery_key,omitempty"`
	// v2 fields
	BackupSalt           string                  `json:"backup_salt,omitempty"`
	RootKeyByPassword    *crypto.WrappedKey      `json:"root_key_by_password,omitempty"`
	RootKeyByRecoveryKey *crypto.WrappedKey      `json:"root_key_by_recovery_key,omitempty"`
	RootKeyByHardware    []hwunlock.HardwareSlot `json:"root_key_by_hardware,omitempty"`
	Payload              crypto.SealedBox        `json:"payload"`
}

// InspectResult summarizes non-sensitive outer metadata of a .mygogpg backup envelope.
type InspectResult struct {
	Format             string                      `json:"format"`
	Version            int                         `json:"version"`
	VaultID            string                      `json:"vault_id"`
	ProfileName        string                      `json:"profile_name,omitempty"`
	Username           string                      `json:"username"`
	ExportedAt         time.Time                   `json:"exported_at"`
	KeyEpoch           uint64                      `json:"key_epoch"`
	CommitSeq          uint64                      `json:"commit_seq"`
	SupportsPassword   bool                        `json:"supports_password"`
	SupportsOfflineKey bool                        `json:"supports_offline_key"`
	SupportsHardware   bool                        `json:"supports_hardware"`
	HardwareSlots      []vault.HardwareSlotSummary `json:"hardware_slots,omitempty"`
}

// InnerPayload is authenticated inside Envelope.Payload via a backup dataKey.
type InnerPayload struct {
	State          vault.State      `json:"state"`
	EncryptedVault crypto.SealedBox `json:"encrypted_vault"`
	AuditLogBase64 string           `json:"audit_log_base64,omitempty"`
}

type ExportOptions struct {
	Context            context.Context
	HardwareRegistry   *hwunlock.Registry
	Store              *vault.Store
	DataRootDir        string
	ProfileName        string
	AuthMode           ExportAuthMode
	HardwareSlotID     string
	Password           string
	TOTPCode           string
	SecondFactor       string // TOTP or single-use recovery code (falls back to TOTPCode when empty)
	OfflineRecoveryKey string
	OutputPath         string
	Overwrite          bool
}

type ExportResult struct {
	Path                  string    `json:"path"`
	ExportedAt            time.Time `json:"exported_at"`
	VaultID               string    `json:"vault_id"`
	KeyCount              int       `json:"key_count"`
	EnvelopeVersion       int       `json:"envelope_version"`
	HardwareSlotsIncluded int       `json:"hardware_slots_included"`
	Warnings              []string  `json:"warnings,omitempty"`
}

type RestoreOptions struct {
	Context                context.Context
	HardwareRegistry       *hwunlock.Registry
	BackupPath             string
	TargetStore            *vault.Store
	Mode                   RestoreMode
	HardwareSlotID         string
	Username               string
	Password               string
	SecondFactor           string // TOTP or single-use recovery code
	OfflineRecoveryKey     string
	NewPassword            string // Required for ModeOfflineRoot and ModeHardware
	RotateRecoveryKey      bool   // Optional for ModeOfflineRoot and ModeHardware
	ResetTOTP              bool   // Optional for ModeOfflineRoot and ModeHardware
	UpdateBackupIfWritable bool   // When true and ModeRecovery, tries to mark recovery code used in regular writable backup file
	ForceOverwrite         bool   // Required to overwrite an already-initialized target vault
}

type RestoreResult struct {
	VaultID          string      `json:"vault_id"`
	Username         string      `json:"username"`
	Mode             RestoreMode `json:"mode"`
	RestoredAt       time.Time   `json:"restored_at"`
	KeyCount         int         `json:"key_count"`
	RecoveryCodeUsed bool        `json:"recovery_code_used"`
	RemainingCodes   int         `json:"remaining_codes"`
	BackupUpdated    bool        `json:"backup_updated"`
	NewOfflineKey    string      `json:"new_offline_recovery_key,omitempty"`
	NewTOTPSecret    string      `json:"new_totp_secret,omitempty"`
	NewTOTPURL       string      `json:"new_totp_url,omitempty"`
	NewRecoveryCodes []string    `json:"new_recovery_codes,omitempty"`
	Warnings         []string    `json:"warnings,omitempty"`
}

func envelopePasswordAAD(vaultID string, keyEpoch uint64) []byte {
	return crypto.BuildAAD("mygogpg", "backup", "v1", "password", vaultID, strconv.FormatUint(keyEpoch, 10))
}

func envelopeRecoveryAAD(vaultID string, keyEpoch uint64) []byte {
	return crypto.BuildAAD("mygogpg", "backup", "v1", "recovery", vaultID, strconv.FormatUint(keyEpoch, 10))
}

func envelopePayloadAAD(vaultID, username string, keyEpoch, commitSeq uint64) []byte {
	return crypto.BuildAAD(
		"mygogpg", "backup", "v1", "payload",
		vaultID, username,
		strconv.FormatUint(keyEpoch, 10),
		strconv.FormatUint(commitSeq, 10),
	)
}

func deriveV2BackupDataKey(rootKey, backupSalt []byte, vaultID string, keyEpoch, commitSeq uint64) ([]byte, error) {
	info := crypto.BuildAAD(
		"mygogpg", "backup", "v2", "datakey",
		vaultID,
		strconv.FormatUint(keyEpoch, 10),
		strconv.FormatUint(commitSeq, 10),
	)
	return crypto.DeriveHKDF(rootKey, backupSalt, info, 32)
}

func hardwareSlotsCanonicalDigest(slots []hwunlock.HardwareSlot) string {
	cp := make([]hwunlock.HardwareSlot, len(slots))
	copy(cp, slots)
	sort.Slice(cp, func(i, j int) bool {
		return cp[i].SlotID < cp[j].SlotID
	})
	fields := make([]string, 0, 1+len(cp)*9)
	fields = append(fields, strconv.Itoa(len(cp)))
	for _, sl := range cp {
		fields = append(fields,
			sl.SlotID,
			sl.Label,
			string(sl.Kind),
			string(sl.TrustTier),
			sl.CredentialID,
			sl.Salt,
			sl.CreatedAt.UTC().Format(time.RFC3339Nano),
			crypto.SHA256Hex(crypto.BuildAAD(sl.WrappedRootKey.Nonce, sl.WrappedRootKey.Ciphertext)),
			crypto.SHA256Hex([]byte(sl.ExternalBlob)),
		)
	}
	return crypto.SHA256Hex(crypto.BuildAAD(fields...))
}

func envelopeV2PayloadAAD(vaultID, username string, keyEpoch, commitSeq uint64, backupSalt []byte, hwSlots []hwunlock.HardwareSlot) []byte {
	return crypto.BuildAAD(
		"mygogpg", "backup", "v2", "payload",
		vaultID, username,
		strconv.FormatUint(keyEpoch, 10),
		strconv.FormatUint(commitSeq, 10),
		base64.StdEncoding.EncodeToString(backupSalt),
		hardwareSlotsCanonicalDigest(hwSlots),
	)
}

func wrappedKeyEqual(a, b crypto.WrappedKey) bool {
	return a.Salt == b.Salt &&
		a.Params == b.Params &&
		a.Blob.Nonce == b.Blob.Nonce &&
		a.Blob.Ciphertext == b.Blob.Ciphertext
}

func selectHardwareSlot(slots []hwunlock.HardwareSlot, reg *hwunlock.Registry, slotID string) (hwunlock.HardwareSlot, hwunlock.Provider, error) {
	for _, slot := range slots {
		if slotID != "" && slot.SlotID != slotID && !strings.EqualFold(slot.Label, slotID) {
			continue
		}
		if slot.TrustTier != hwunlock.TrustTierHardware {
			if slotID != "" {
				return hwunlock.HardwareSlot{}, nil, hwunlock.ErrHighSecTierRequired
			}
			continue
		}
		prov, err := reg.Get(slot.Kind)
		if err != nil {
			if slotID != "" {
				return hwunlock.HardwareSlot{}, nil, err
			}
			continue
		}
		if prov.TrustTier() != hwunlock.TrustTierHardware {
			if slotID != "" {
				return hwunlock.HardwareSlot{}, nil, hwunlock.ErrHighSecTierRequired
			}
			continue
		}
		return slot, prov, nil
	}
	if slotID != "" {
		return hwunlock.HardwareSlot{}, nil, vault.ErrSlotNotFound
	}
	return hwunlock.HardwareSlot{}, nil, hwunlock.ErrHighSecTierRequired
}

func vaultSlotAAD(vaultID, kind string, keyEpoch uint64) []byte {
	return crypto.BuildAAD("mygogpg", "v1", "slot", vaultID, kind, strconv.FormatUint(keyEpoch, 10))
}

// Inspect reads only the unencrypted outer metadata of a .mygogpg backup envelope without
// requiring any credentials or touching the vault.
func Inspect(backupPath string) (*InspectResult, error) {
	info, err := os.Stat(backupPath)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("backup path %q is not a regular file", backupPath)
	}
	raw, err := fsutil.ReadFileLimited(backupPath, maxEnvelopeBytes)
	if err != nil {
		return nil, err
	}
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("parse .mygogpg backup: %w", err)
	}
	if env.Format != backupFormat || (env.Version != backupVersionV1 && env.Version != backupVersion) {
		return nil, fmt.Errorf("unsupported backup format %q version %d", env.Format, env.Version)
	}
	res := &InspectResult{
		Format:      env.Format,
		Version:     env.Version,
		VaultID:     env.VaultID,
		ProfileName: env.ProfileName,
		Username:    env.Username,
		ExportedAt:  env.ExportedAt,
		KeyEpoch:    env.KeyEpoch,
		CommitSeq:   env.CommitSeq,
	}
	if env.Version == backupVersionV1 {
		res.SupportsPassword = env.DataKeyByPassword.Blob.Ciphertext != ""
		res.SupportsOfflineKey = env.DataKeyByRecoveryKey.Blob.Ciphertext != ""
		return res, nil
	}
	res.SupportsPassword = env.RootKeyByPassword != nil && env.RootKeyByPassword.Blob.Ciphertext != ""
	res.SupportsOfflineKey = env.RootKeyByRecoveryKey != nil && env.RootKeyByRecoveryKey.Blob.Ciphertext != ""
	for _, sl := range env.RootKeyByHardware {
		if sl.TrustTier != hwunlock.TrustTierHardware {
			continue
		}
		res.HardwareSlots = append(res.HardwareSlots, vault.HardwareSlotSummary{
			SlotID:    sl.SlotID,
			Label:     sl.Label,
			Kind:      sl.Kind,
			TrustTier: sl.TrustTier,
			CreatedAt: sl.CreatedAt,
		})
	}
	res.SupportsHardware = len(res.HardwareSlots) > 0
	return res, nil
}

// Export creates a consistent, single-file .mygogpg encrypted backup from the current immutable
// generation + audit.log. Refuses to write inside the vault or application data directory.
func Export(opts ExportOptions) (*ExportResult, error) {
	if opts.Store == nil {
		return nil, errors.New("target vault store is required")
	}
	if strings.TrimSpace(opts.OutputPath) == "" {
		return nil, errors.New("backup output path is required")
	}
	if err := validateExportOutputPath(opts.OutputPath, opts.Store.Dir(), opts.DataRootDir); err != nil {
		return nil, err
	}
	return exportLocked(opts)
}

func preflightExportDestination(outputPath string, overwrite bool) error {
	if info, lErr := os.Lstat(outputPath); lErr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to export backup over symlink path %q", outputPath)
		}
		if info.IsDir() {
			return fmt.Errorf("backup output path %q is a directory", outputPath)
		}
		if !overwrite {
			return fmt.Errorf("backup output path %q already exists (pass --overwrite to replace)", outputPath)
		}
	} else if !errors.Is(lErr, os.ErrNotExist) {
		return fmt.Errorf("inspect backup output path %q: %w", outputPath, lErr)
	}
	dir := filepath.Dir(outputPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("prepare backup output directory %q: %w", dir, err)
	}
	dirInfo, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("inspect backup output directory %q: %w", dir, err)
	}
	if !dirInfo.IsDir() {
		return fmt.Errorf("backup output parent %q is not a directory", dir)
	}
	probe, err := os.CreateTemp(dir, ".bak-preflight-*")
	if err != nil {
		return fmt.Errorf("backup output directory %q is not writable: %w", dir, err)
	}
	probeName := probe.Name()
	_ = probe.Close()
	_ = os.Remove(probeName)
	return nil
}

func exportLocked(opts ExportOptions) (retRes *ExportResult, retErr error) {
	recoveryCodeConsumed := false
	defer func() {
		if recoveryCodeConsumed && retErr != nil {
			retErr = fmt.Errorf("single-use recovery code was consumed before export failed: %w", retErr)
		}
	}()

	// Reject symlink destination path explicitly.
	if info, lErr := os.Lstat(opts.OutputPath); lErr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("refusing to export backup over symlink path %q", opts.OutputPath)
		}
		if !opts.Overwrite {
			return nil, fmt.Errorf("backup output path %q already exists (pass --overwrite to replace)", opts.OutputPath)
		}
	}

	// Determine export auth mode (auto-detect when ExportAuthAuto).
	authMode := opts.AuthMode
	if authMode == ExportAuthAuto {
		switch {
		case opts.HardwareSlotID != "" || (opts.Password == "" && opts.OfflineRecoveryKey == "" && opts.HardwareRegistry != nil):
			authMode = ExportAuthHardware
		case opts.Password == "" && opts.OfflineRecoveryKey != "":
			authMode = ExportAuthOfflineKey
		default:
			authMode = ExportAuthPassword
		}
	}

	var snap *vault.Snapshot
	var vaultBox crypto.SealedBox
	var rawHW []byte
	var rootKey []byte
	var plainVault []byte
	var payload vault.VaultPayload
	var err error

	switch authMode {
	case ExportAuthHardware:
		if opts.HardwareRegistry == nil {
			return nil, errors.New("hardware unlock registry is required for hardware backup export")
		}
		initialSnap, _, _, rErr := opts.Store.ReadSnapshotWithEncryptedVaultAndHighWater()
		if rErr != nil {
			return nil, rErr
		}
		matchedSlot, prov, sErr := selectHardwareSlot(initialSnap.State.HardwareSlots, opts.HardwareRegistry, opts.HardwareSlotID)
		if sErr != nil {
			return nil, sErr
		}
		ctx := opts.Context
		if ctx == nil {
			ctx = context.Background()
		}
		if hwunlock.IsNonInteractive(ctx) {
			return nil, hwunlock.ErrNonInteractive
		}
		rootKey, err = prov.Unlock(ctx, initialSnap.State.VaultID, initialSnap.State.KeyEpoch, matchedSlot, "Export mygo-gpg encrypted backup")
		if err != nil {
			return nil, err
		}
		defer crypto.ZeroBytes(rootKey)

		// Re-read verified snapshot, vault.enc, and highwater.json atomically after interactive prompt.
		snap, vaultBox, rawHW, err = opts.Store.ReadSnapshotWithEncryptedVaultAndHighWater()
		if err != nil {
			return nil, err
		}
		if snap.State.KeyEpoch != initialSnap.State.KeyEpoch {
			return nil, vault.ErrConflict
		}
		slotStillPresent := false
		wantAAD := hwunlock.SlotAAD(snap.State.VaultID, initialSnap.State.KeyEpoch, matchedSlot)
		for _, curSlot := range snap.State.HardwareSlots {
			if curSlot.SlotID == matchedSlot.SlotID &&
				bytes.Equal(hwunlock.SlotAAD(snap.State.VaultID, snap.State.KeyEpoch, curSlot), wantAAD) &&
				curSlot.Salt == matchedSlot.Salt &&
				curSlot.TrustTier == hwunlock.TrustTierHardware {
				slotStillPresent = true
				break
			}
		}
		if !slotStillPresent {
			return nil, vault.ErrSlotNotFound
		}
		plainVault, err = crypto.DecryptWithAAD(rootKey, vaultBox, vault.PayloadAAD(snap.State, snap.Pointer.CommitSeq))
		if err != nil {
			return nil, vault.ErrInvalidCredentials
		}
		defer func() { crypto.ZeroBytes(plainVault) }()
		if err := opts.Store.VerifyHighWaterBytes(snap, rootKey, rawHW, rawHW == nil); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(plainVault, &payload); err != nil {
			return nil, fmt.Errorf("parse decrypted vault payload: %w", err)
		}

	case ExportAuthPassword:
		snap, vaultBox, rawHW, err = opts.Store.ReadSnapshotWithEncryptedVaultAndHighWater()
		if err != nil {
			return nil, err
		}
		rootKey, err = crypto.UnwrapKeyWithAAD(opts.Password, snap.State.PasswordSlot, vaultSlotAAD(snap.State.VaultID, "password", snap.State.KeyEpoch))
		if err != nil {
			return nil, vault.ErrInvalidCredentials
		}
		defer crypto.ZeroBytes(rootKey)

		plainVault, err = crypto.DecryptWithAAD(rootKey, vaultBox, vault.PayloadAAD(snap.State, snap.Pointer.CommitSeq))
		if err != nil {
			return nil, vault.ErrInvalidCredentials
		}
		defer func() { crypto.ZeroBytes(plainVault) }()
		if err := opts.Store.VerifyHighWaterBytes(snap, rootKey, rawHW, rawHW == nil); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(plainVault, &payload); err != nil {
			return nil, fmt.Errorf("parse decrypted vault payload: %w", err)
		}

		// Legacy compatibility: if caller also supplied a non-empty OfflineRecoveryKey, strictly verify it
		// BEFORE consuming any TOTP replay slot or single-use recovery code.
		if canonicalRec := auth.CanonicalOfflineRecoveryKey(opts.OfflineRecoveryKey); canonicalRec != "" {
			recRootKey, rErr := crypto.UnwrapKeyWithAAD(canonicalRec, snap.State.RecoverySlot, vaultSlotAAD(snap.State.VaultID, "recovery", snap.State.KeyEpoch))
			if rErr != nil || subtle.ConstantTimeCompare(recRootKey, rootKey) != 1 {
				crypto.ZeroBytes(recRootKey)
				return nil, errors.New("offline recovery key verification failed")
			}
			crypto.ZeroBytes(recRootKey)
		}

		sf := opts.SecondFactor
		if sf == "" {
			sf = opts.TOTPCode
		}
		if auth.ValidateTOTP(payload.TOTPSecret, sf) {
			// Preflight destination writability & overwrite policy BEFORE consuming the TOTP replay slot.
			if err := preflightExportDestination(opts.OutputPath, opts.Overwrite); err != nil {
				return nil, err
			}
			if err := opts.Store.CheckAndMarkTOTP("backup.export", payload.TOTPSecret, sf); err != nil {
				return nil, err
			}
		} else {
			matched, updatedCodes, recErr := auth.ConsumeRecoveryCode(payload.RecoveryCodes, sf)
			if recErr != nil {
				return nil, recErr
			}
			if !matched {
				return nil, vault.ErrInvalidSecondFactor
			}
			// Preflight destination writability & overwrite policy BEFORE consuming the single-use recovery code.
			if err := preflightExportDestination(opts.OutputPath, opts.Overwrite); err != nil {
				return nil, err
			}
			// Commit consumed recovery code before exporting so the backup also records it as used.
			if _, _, err := opts.Store.MutatePayload(rootKey, snap.Pointer.CommitSeq, func(_ *vault.State, vp *vault.VaultPayload) error {
				vp.RecoveryCodes = updatedCodes
				return nil
			}); err != nil {
				return nil, err
			}
			recoveryCodeConsumed = true
			snap, vaultBox, rawHW, err = opts.Store.ReadSnapshotWithEncryptedVaultAndHighWater()
			if err != nil {
				return nil, err
			}
			crypto.ZeroBytes(plainVault)
			plainVault, err = crypto.DecryptWithAAD(rootKey, vaultBox, vault.PayloadAAD(snap.State, snap.Pointer.CommitSeq))
			if err != nil {
				return nil, err
			}
			if err := opts.Store.VerifyHighWaterBytes(snap, rootKey, rawHW, rawHW == nil); err != nil {
				return nil, err
			}
			payload = vault.VaultPayload{}
			if err := json.Unmarshal(plainVault, &payload); err != nil {
				return nil, fmt.Errorf("parse updated vault payload: %w", err)
			}
		}

	case ExportAuthOfflineKey:
		canonicalRec := auth.CanonicalOfflineRecoveryKey(opts.OfflineRecoveryKey)
		if canonicalRec == "" {
			return nil, errors.New("offline recovery key is required")
		}
		snap, vaultBox, rawHW, err = opts.Store.ReadSnapshotWithEncryptedVaultAndHighWater()
		if err != nil {
			return nil, err
		}
		rootKey, err = crypto.UnwrapKeyWithAAD(canonicalRec, snap.State.RecoverySlot, vaultSlotAAD(snap.State.VaultID, "recovery", snap.State.KeyEpoch))
		if err != nil {
			return nil, vault.ErrInvalidCredentials
		}
		defer crypto.ZeroBytes(rootKey)

		plainVault, err = crypto.DecryptWithAAD(rootKey, vaultBox, vault.PayloadAAD(snap.State, snap.Pointer.CommitSeq))
		if err != nil {
			return nil, vault.ErrInvalidCredentials
		}
		defer func() { crypto.ZeroBytes(plainVault) }()
		if err := opts.Store.VerifyHighWaterBytes(snap, rootKey, rawHW, rawHW == nil); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(plainVault, &payload); err != nil {
			return nil, fmt.Errorf("parse decrypted vault payload: %w", err)
		}

	default:
		return nil, fmt.Errorf("unsupported export auth mode %q", authMode)
	}

	var warnings []string
	var auditB64 string
	auditData, auditErr := fsutil.ReadFileLimited(opts.Store.AuditPath(), maxAuditBytes)
	if auditErr == nil {
		auditB64 = base64.StdEncoding.EncodeToString(auditData)
	} else if !errors.Is(auditErr, os.ErrNotExist) {
		warnings = append(warnings, fmt.Sprintf("audit log omitted from backup: %v", auditErr))
	}

	// Build RootKeyByHardware strictly from TrustTierHardware slots unless vault policy disables it.
	var rootKeyByHW []hwunlock.HardwareSlot
	if snap.State.Settings.DisableHardwareRecovery {
		if len(snap.State.HardwareSlots) > 0 {
			warnings = append(warnings, "hardware backup recovery slots omitted because DisableHardwareRecovery is enabled by vault policy")
		}
	} else {
		skippedConvenience := 0
		for _, sl := range snap.State.HardwareSlots {
			if sl.TrustTier == hwunlock.TrustTierHardware {
				rootKeyByHW = append(rootKeyByHW, sl)
			} else {
				skippedConvenience++
			}
		}
		if skippedConvenience > 0 {
			warnings = append(warnings, fmt.Sprintf("%d OS convenience unlock slot(s) excluded from backup (only hardware-tier slots are included)", skippedConvenience))
		}
	}
	if len(rootKeyByHW) > 0 {
		warnings = append(warnings, "device-bound hardware recovery slots (Touch ID / Windows Hello) in this backup become invalid if removed or reset on this device; re-export a fresh backup after password recovery or hardware slot changes (FIDO2 keys remain portable)")
	}
	if snap.State.Settings.HighSecurityPerOp {
		warnings = append(warnings, "high-security per-op mode is device-bound and will not be automatically re-enabled upon restore; re-enroll hardware and re-enable high-security mode after restoring")
	}

	// Strip device-bound hardware slots from portable inner vault copy and re-authenticate vaultBox
	// against the stripped backupState policy digest so Restore verifies AAD cleanly.
	// DisableHardwareRecovery is intentionally preserved.
	backupState := snap.State
	backupVaultBox := vaultBox
	if len(backupState.HardwareSlots) > 0 || backupState.Settings.HighSecurityPerOp {
		backupState.HardwareSlots = nil
		backupState.Settings.HighSecurityPerOp = false
		backupState.HighWaterRequired = false
		backupState.EpochStartCommitSeq = 0
		backupState.PrevHighWaterSHA256 = ""
		backupState.IndexDigest = ""
		reBox, reErr := crypto.EncryptWithAAD(rootKey, plainVault, vault.PayloadAAD(backupState, snap.Pointer.CommitSeq))
		if reErr != nil {
			return nil, reErr
		}
		backupVaultBox = reBox
	}

	backupSalt, err := crypto.RandomBytes(32)
	if err != nil {
		return nil, err
	}
	dataKey, err := deriveV2BackupDataKey(rootKey, backupSalt, snap.State.VaultID, snap.Pointer.KeyEpoch, snap.Pointer.CommitSeq)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(dataKey)

	innerBytes, err := json.Marshal(InnerPayload{
		State:          backupState,
		EncryptedVault: backupVaultBox,
		AuditLogBase64: auditB64,
	})
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(innerBytes)

	sealedInner, err := crypto.EncryptWithAAD(dataKey, innerBytes, envelopeV2PayloadAAD(snap.State.VaultID, snap.State.Username, snap.Pointer.KeyEpoch, snap.Pointer.CommitSeq, backupSalt, rootKeyByHW))
	if err != nil {
		return nil, err
	}

	pwSlotCopy := snap.State.PasswordSlot
	recSlotCopy := snap.State.RecoverySlot
	now := time.Now().UTC()
	env := Envelope{
		Format:               backupFormat,
		Version:              backupVersion,
		ExportedAt:           now,
		VaultID:              snap.State.VaultID,
		ProfileName:          opts.ProfileName,
		Username:             snap.State.Username,
		KeyEpoch:             snap.Pointer.KeyEpoch,
		CommitSeq:            snap.Pointer.CommitSeq,
		BackupSalt:           base64.StdEncoding.EncodeToString(backupSalt),
		RootKeyByPassword:    &pwSlotCopy,
		RootKeyByRecoveryKey: &recSlotCopy,
		RootKeyByHardware:    rootKeyByHW,
		Payload:              sealedInner,
	}

	envJSON, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, err
	}
	if opts.Overwrite {
		if syncWarn, err := fsutil.WriteFileAtomic(opts.OutputPath, envJSON, 0o600); err != nil {
			return nil, err
		} else if syncWarn != nil {
			warnings = append(warnings, syncWarn.Error())
		}
	} else {
		if syncWarn, err := writeFileAtomicNoReplace(opts.OutputPath, envJSON, 0o600); err != nil {
			return nil, err
		} else if syncWarn != nil {
			warnings = append(warnings, syncWarn.Error())
		}
	}

	return &ExportResult{
		Path:                  opts.OutputPath,
		ExportedAt:            now,
		VaultID:               snap.State.VaultID,
		KeyCount:              len(payload.Keys),
		EnvelopeVersion:       backupVersion,
		HardwareSlotsIncluded: len(rootKeyByHW),
		Warnings:              warnings,
	}, nil
}

var renameNoReplaceFn = platform.RenameNoReplace

func writeFileAtomicNoReplace(path string, data []byte, mode os.FileMode) (error, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(dir, ".bak-tmp-*")
	if err != nil {
		return nil, err
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	if err := renameNoReplaceFn(tmpName, path); err != nil {
		if errors.Is(err, platform.ErrAtomicNoReplaceUnsupported) {
			if linkErr := os.Link(tmpName, path); linkErr != nil {
				if errors.Is(linkErr, os.ErrExist) {
					return nil, fmt.Errorf("backup output path %q already exists (pass --overwrite to replace)", path)
				}
				return nil, fmt.Errorf("persist %s without overwrite (atomic link fallback failed): %w", path, linkErr)
			}
			_ = os.Remove(tmpName)
		} else if errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("backup output path %q already exists (pass --overwrite to replace)", path)
		} else {
			return nil, fmt.Errorf("persist %s without overwrite: %w", path, err)
		}
	}
	committed = true
	if dirErr := platform.SyncDir(dir); dirErr != nil {
		return fmt.Errorf("sync directory %s after exporting backup: %w", dir, dirErr), nil
	}
	return nil, nil
}

// Restore decrypts a .mygogpg backup (v1 or v2) in one of four modes (normal, recovery_code,
// offline_recovery_key, hardware) and commits it atomically into TargetStore. Read-only/symlink
// backup files are never rejected; explicit warnings are emitted if a consumed recovery code could
// not be persisted back into the backup file.
func Restore(opts RestoreOptions) (*RestoreResult, error) {
	if opts.TargetStore == nil {
		return nil, errors.New("target vault store is required")
	}
	// Follow symlinks (read-only symlink backups remain valid) while rejecting directories, FIFOs, and device nodes.
	backupInfo, err := os.Stat(opts.BackupPath)
	if err != nil {
		return nil, err
	}
	if !backupInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("backup path %q must be a regular file", opts.BackupPath)
	}
	raw, err := fsutil.ReadFileLimited(opts.BackupPath, maxEnvelopeBytes)
	if err != nil {
		return nil, err
	}
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("parse .mygogpg backup: %w", err)
	}
	if env.Format != backupFormat || (env.Version != backupVersionV1 && env.Version != backupVersion) {
		return nil, fmt.Errorf("unsupported backup format %q version %d", env.Format, env.Version)
	}

	mode := opts.Mode
	if mode == "" {
		mode = ModeNormal
	}

	var dataKey []byte
	var origRootKey []byte
	var backupSalt []byte
	var canonicalRec string
	var inner InnerPayload

	if env.Version == backupVersionV1 {
		switch mode {
		case ModeNormal, ModeRecovery:
			if opts.Username != "" && strings.TrimSpace(opts.Username) != env.Username {
				return nil, vault.ErrInvalidCredentials
			}
			if len(opts.Password) < 12 {
				return nil, errors.New("master password must be at least 12 characters")
			}
			dataKey, err = crypto.UnwrapKeyWithAAD(opts.Password, env.DataKeyByPassword, envelopePasswordAAD(env.VaultID, env.KeyEpoch))
			if err != nil {
				return nil, vault.ErrInvalidCredentials
			}
		case ModeOfflineRoot:
			canonicalRec = auth.CanonicalOfflineRecoveryKey(opts.OfflineRecoveryKey)
			if canonicalRec == "" {
				return nil, errors.New("offline recovery key is required")
			}
			if len(opts.NewPassword) < 12 {
				return nil, errors.New("new master password must be at least 12 characters")
			}
			dataKey, err = crypto.UnwrapKeyWithAAD(canonicalRec, env.DataKeyByRecoveryKey, envelopeRecoveryAAD(env.VaultID, env.KeyEpoch))
			if err != nil {
				return nil, vault.ErrInvalidCredentials
			}
		case ModeHardware:
			return nil, errors.New("v1 backup does not contain hardware recovery slots")
		default:
			return nil, fmt.Errorf("unsupported restore mode %q", mode)
		}
		defer crypto.ZeroBytes(dataKey)

		innerPlain, err := crypto.DecryptWithAAD(dataKey, env.Payload, envelopePayloadAAD(env.VaultID, env.Username, env.KeyEpoch, env.CommitSeq))
		if err != nil {
			return nil, errors.New("failed to authenticate backup payload")
		}
		defer crypto.ZeroBytes(innerPlain)

		if err := json.Unmarshal(innerPlain, &inner); err != nil {
			return nil, fmt.Errorf("parse inner backup payload: %w", err)
		}
		if inner.State.KeyEpoch == 0 || inner.State.KeyEpoch != env.KeyEpoch || inner.State.VaultID != env.VaultID {
			return nil, errors.New("backup inner state metadata mismatch against envelope header")
		}

		if mode == ModeOfflineRoot {
			origRootKey, err = crypto.UnwrapKeyWithAAD(canonicalRec, inner.State.RecoverySlot, vaultSlotAAD(env.VaultID, "recovery", env.KeyEpoch))
		} else {
			origRootKey, err = crypto.UnwrapKeyWithAAD(opts.Password, inner.State.PasswordSlot, vaultSlotAAD(env.VaultID, "password", env.KeyEpoch))
		}
		if err != nil {
			return nil, vault.ErrInvalidCredentials
		}
		defer crypto.ZeroBytes(origRootKey)
	} else {
		// Envelope v2
		backupSalt, err = base64.StdEncoding.DecodeString(env.BackupSalt)
		if err != nil || len(backupSalt) != 32 {
			return nil, errors.New("invalid or missing v2 backup salt")
		}
		if env.RootKeyByPassword == nil || env.RootKeyByRecoveryKey == nil {
			return nil, errors.New("v2 backup envelope is missing required key slots")
		}
		switch mode {
		case ModeNormal, ModeRecovery:
			if opts.Username != "" && strings.TrimSpace(opts.Username) != env.Username {
				return nil, vault.ErrInvalidCredentials
			}
			if len(opts.Password) < 12 {
				return nil, errors.New("master password must be at least 12 characters")
			}
			origRootKey, err = crypto.UnwrapKeyWithAAD(opts.Password, *env.RootKeyByPassword, vaultSlotAAD(env.VaultID, "password", env.KeyEpoch))
			if err != nil {
				return nil, vault.ErrInvalidCredentials
			}
		case ModeOfflineRoot:
			canonicalRec = auth.CanonicalOfflineRecoveryKey(opts.OfflineRecoveryKey)
			if canonicalRec == "" {
				return nil, errors.New("offline recovery key is required")
			}
			if len(opts.NewPassword) < 12 {
				return nil, errors.New("new master password must be at least 12 characters")
			}
			origRootKey, err = crypto.UnwrapKeyWithAAD(canonicalRec, *env.RootKeyByRecoveryKey, vaultSlotAAD(env.VaultID, "recovery", env.KeyEpoch))
			if err != nil {
				return nil, vault.ErrInvalidCredentials
			}
		case ModeHardware:
			if opts.HardwareRegistry == nil {
				return nil, errors.New("hardware unlock registry is required for hardware backup restore")
			}
			if len(opts.NewPassword) < 12 {
				return nil, errors.New("new master password must be at least 12 characters")
			}
			if existingSnap, sErr := opts.TargetStore.ReadSnapshot(); sErr == nil {
				if existingSnap.State.Settings.DisableHardwareRecovery {
					return nil, vault.ErrHardwareRecoveryDisabled
				}
			} else if !errors.Is(sErr, vault.ErrVaultNotInitialized) {
				return nil, fmt.Errorf("cannot safely inspect existing target vault before restore: %w", sErr)
			}
			if len(env.RootKeyByHardware) == 0 {
				return nil, errors.New("backup does not contain any hardware recovery slots")
			}
			matchedSlot, prov, sErr := selectHardwareSlot(env.RootKeyByHardware, opts.HardwareRegistry, opts.HardwareSlotID)
			if sErr != nil {
				return nil, sErr
			}
			ctx := opts.Context
			if ctx == nil {
				ctx = context.Background()
			}
			if hwunlock.IsNonInteractive(ctx) {
				return nil, hwunlock.ErrNonInteractive
			}
			origRootKey, err = prov.Unlock(ctx, env.VaultID, env.KeyEpoch, matchedSlot, "Restore mygo-gpg encrypted backup")
			if err != nil {
				return nil, err
			}
			canonicalRec = auth.CanonicalOfflineRecoveryKey(opts.OfflineRecoveryKey)
		default:
			return nil, fmt.Errorf("unsupported restore mode %q", mode)
		}
		defer crypto.ZeroBytes(origRootKey)

		dataKey, err = deriveV2BackupDataKey(origRootKey, backupSalt, env.VaultID, env.KeyEpoch, env.CommitSeq)
		if err != nil {
			return nil, err
		}
		defer crypto.ZeroBytes(dataKey)

		innerPlain, err := crypto.DecryptWithAAD(dataKey, env.Payload, envelopeV2PayloadAAD(env.VaultID, env.Username, env.KeyEpoch, env.CommitSeq, backupSalt, env.RootKeyByHardware))
		if err != nil {
			return nil, errors.New("failed to authenticate backup payload")
		}
		defer crypto.ZeroBytes(innerPlain)

		if err := json.Unmarshal(innerPlain, &inner); err != nil {
			return nil, fmt.Errorf("parse inner backup payload: %w", err)
		}
		if inner.State.KeyEpoch == 0 ||
			inner.State.KeyEpoch != env.KeyEpoch ||
			inner.State.VaultID != env.VaultID ||
			inner.State.Username != env.Username ||
			!wrappedKeyEqual(inner.State.PasswordSlot, *env.RootKeyByPassword) ||
			!wrappedKeyEqual(inner.State.RecoverySlot, *env.RootKeyByRecoveryKey) {
			return nil, errors.New("backup inner state metadata mismatch against envelope header")
		}
	}

	plainVault, err := crypto.DecryptWithAAD(origRootKey, inner.EncryptedVault, vault.PayloadAAD(inner.State, env.CommitSeq))
	if err != nil {
		return nil, errors.New("failed to decrypt inner vault.enc")
	}
	if int64(len(plainVault)) > maxPayloadBytes {
		crypto.ZeroBytes(plainVault)
		return nil, fmt.Errorf("restored vault payload exceeds maximum allowed size (%d bytes)", maxPayloadBytes)
	}
	var payload vault.VaultPayload
	unmarshalErr := json.Unmarshal(plainVault, &payload)
	crypto.ZeroBytes(plainVault)
	if unmarshalErr != nil {
		return nil, fmt.Errorf("parse restored vault payload: %w", unmarshalErr)
	}

	// Validate target vault state BEFORE consuming any TOTP replay slot or single-use recovery code
	// so rejected restores (e.g. missing ForceOverwrite or DisableHardwareRecovery) never pollute
	// totp_replay.json or waste recovery codes.
	var existingEpoch, existingCommitSeq uint64
	var existingSlots []hwunlock.HardwareSlot
	var existingHighSec, existingDisableHWRecovery bool
	targetAlreadyInit := false
	if existingSnap, sErr := opts.TargetStore.ReadSnapshot(); sErr == nil {
		existingEpoch = existingSnap.State.KeyEpoch
		existingCommitSeq = existingSnap.Pointer.CommitSeq
		existingSlots = append([]hwunlock.HardwareSlot(nil), existingSnap.State.HardwareSlots...)
		existingHighSec = existingSnap.State.Settings.HighSecurityPerOp
		existingDisableHWRecovery = existingSnap.State.Settings.DisableHardwareRecovery
		targetAlreadyInit = true
	} else if !errors.Is(sErr, vault.ErrVaultNotInitialized) {
		return nil, fmt.Errorf("cannot safely inspect existing target vault before restore: %w", sErr)
	}
	if targetAlreadyInit && !opts.ForceOverwrite {
		return nil, errors.New("target vault is already initialized; refusing to overwrite without ForceOverwrite")
	}
	if mode == ModeHardware && targetAlreadyInit && existingDisableHWRecovery {
		return nil, vault.ErrHardwareRecoveryDisabled
	}

	var warnings []string
	recoveryUsed := false
	switch mode {
	case ModeNormal:
		if !auth.ValidateTOTP(payload.TOTPSecret, opts.SecondFactor) {
			return nil, vault.ErrInvalidSecondFactor
		}
		if err := opts.TargetStore.CheckAndMarkTOTP("backup.restore:normal:"+env.VaultID, payload.TOTPSecret, opts.SecondFactor); err != nil {
			return nil, err
		}
	case ModeRecovery:
		matched, updatedCodes, recErr := auth.ConsumeRecoveryCode(payload.RecoveryCodes, opts.SecondFactor)
		if recErr != nil {
			return nil, recErr
		}
		if !matched {
			return nil, vault.ErrInvalidSecondFactor
		}
		payload.RecoveryCodes = updatedCodes
		recoveryUsed = true
	}

	// Determine target rootKey, keyEpoch, and slots.
	// If the target store is already initialized (even with the same VaultID!), ALWAYS bump
	// key_epoch above max(existing.KeyEpoch, inner.State.KeyEpoch) and rotate rootKey so older
	// backups can NEVER downgrade key_epoch or revive previously compromised/invalidated slots!
	targetVaultID := opts.TargetStore.VaultID()
	newState := inner.State
	newState.VaultID = targetVaultID
	newState.HardwareSlots = nil
	newState.Settings.HighSecurityPerOp = false

	if len(env.RootKeyByHardware) > 0 || len(existingSlots) > 0 || (targetAlreadyInit && existingHighSec) {
		warnings = append(warnings, "device-bound hardware slots and high-security per-op mode are cleared after restore; re-enroll hardware devices and re-enable high-security mode if desired")
	}

	var targetRootKey []byte
	var newOfflineKey string
	var newTOTPSecret, newTOTPURL string
	var newRecoveryCodes []string

	mustRotateRoot := (mode == ModeOfflineRoot) || (mode == ModeHardware) || (targetVaultID != env.VaultID) || targetAlreadyInit
	if mustRotateRoot {
		targetRootKey, err = crypto.RandomBytes(32)
		if err != nil {
			return nil, err
		}
		defer crypto.ZeroBytes(targetRootKey)

		baseEpoch := inner.State.KeyEpoch
		if existingEpoch > baseEpoch {
			baseEpoch = existingEpoch
		}
		newState.KeyEpoch = baseEpoch + 1

		pw := opts.Password
		if mode == ModeOfflineRoot || mode == ModeHardware {
			pw = opts.NewPassword
		}
		pwSlot, err := crypto.WrapKeyWithAAD(pw, targetRootKey, vaultSlotAAD(targetVaultID, "password", newState.KeyEpoch))
		if err != nil {
			return nil, err
		}
		newState.PasswordSlot = pwSlot

		recSecret := canonicalRec
		if mode == ModeHardware && recSecret != "" && !opts.RotateRecoveryKey {
			verifyKey, vErr := crypto.UnwrapKeyWithAAD(recSecret, inner.State.RecoverySlot, vaultSlotAAD(env.VaultID, "recovery", env.KeyEpoch))
			if vErr != nil || subtle.ConstantTimeCompare(verifyKey, origRootKey) != 1 {
				crypto.ZeroBytes(verifyKey)
				return nil, errors.New("provided offline recovery key does not match backup vault")
			}
			crypto.ZeroBytes(verifyKey)
		}
		if (mode != ModeOfflineRoot && mode != ModeHardware) || opts.RotateRecoveryKey || recSecret == "" {
			generated, gErr := auth.GenerateOfflineRecoveryKey()
			if gErr != nil {
				return nil, gErr
			}
			newOfflineKey = generated
			recSecret = auth.CanonicalOfflineRecoveryKey(generated)
			if mode != ModeOfflineRoot && mode != ModeHardware {
				warnings = append(warnings, "rootKey rotated during restore; a new offline recovery key has been issued and must be saved")
			}
		}
		recSlot, err := crypto.WrapKeyWithAAD(recSecret, targetRootKey, vaultSlotAAD(targetVaultID, "recovery", newState.KeyEpoch))
		if err != nil {
			return nil, err
		}
		newState.RecoverySlot = recSlot
		newState.RecoveryKeyHint = auth.HintRecoveryKey(recSecret)

		if (mode == ModeOfflineRoot || mode == ModeHardware) && opts.ResetTOTP {
			sec, u, err := auth.GenerateTOTPSecret("mygo-gpg", newState.Username)
			if err != nil {
				return nil, err
			}
			codes, records, err := auth.GenerateRecoveryCodes()
			if err != nil {
				return nil, err
			}
			payload.TOTPSecret = sec
			payload.RecoveryCodes = records
			newTOTPSecret = sec
			newTOTPURL = u
			newRecoveryCodes = codes
		}
	} else {
		targetRootKey = make([]byte, len(origRootKey))
		copy(targetRootKey, origRootKey)
		defer crypto.ZeroBytes(targetRootKey)
	}

	// Decode backup audit log (check DecodedLen BEFORE allocating) and preserve/commit/replace
	// under a single continuous audit.lock so concurrent Append calls cannot be silently lost.
	var auditBytes []byte
	auditPath := opts.TargetStore.AuditPath()
	if inner.AuditLogBase64 != "" {
		if int64(base64.StdEncoding.DecodedLen(len(inner.AuditLogBase64))) > maxAuditBytes {
			warnings = append(warnings, fmt.Sprintf("audit log in backup exceeds %d byte cap and was skipped", maxAuditBytes))
		} else if decoded, decErr := base64.StdEncoding.DecodeString(inner.AuditLogBase64); decErr != nil {
			warnings = append(warnings, fmt.Sprintf("audit log in backup could not be decoded (%v) and was skipped", decErr))
		} else if int64(len(decoded)) > maxAuditBytes {
			warnings = append(warnings, fmt.Sprintf("audit log in backup exceeds %d byte cap and was skipped", maxAuditBytes))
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
		snap, cErr = opts.TargetStore.ReplaceFromRestoreWithPolicy(newState, payload, targetRootKey, policy)
		if cErr != nil {
			return cErr
		}
		committed = true
		return nil
	}
	if auditBytes != nil {
		var syncWarn error
		preservedAuditName, syncWarn, err = audit.PreserveCommitAndReplace(auditPath, "pre-restore", maxAuditBytes, auditBytes, commitFn)
		if !committed && err != nil {
			if !enteredCommit {
				return nil, fmt.Errorf("preserve existing audit.log before restore: %w", err)
			}
			return nil, err
		}
		if preservedAuditName != "" {
			warnings = append(warnings, fmt.Sprintf("previous audit.log preserved at %s before restoring backup audit history", preservedAuditName))
		}
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("could not restore audit.log: %v", err))
		} else if syncWarn != nil {
			warnings = append(warnings, fmt.Sprintf("sync audit.log directory after restore: %v", syncWarn))
		}
	} else {
		if err = commitFn(); err != nil {
			return nil, err
		}
	}
	if snap != nil && snap.SyncWarning != "" {
		warnings = append(warnings, snap.SyncWarning)
	}

	if opts.HardwareRegistry != nil && len(existingSlots) > 0 {
		cleanupCtx := opts.Context
		if cleanupCtx == nil {
			cleanupCtx = context.Background()
		}
		warnings = append(warnings, vault.CleanupHardwareSlots(cleanupCtx, opts.HardwareRegistry, existingSlots)...)
	}

	backupUpdated := false
	if recoveryUsed {
		if opts.UpdateBackupIfWritable {
			if updated, warn := tryMarkRecoveryUsedInBackup(opts.BackupPath, env, inner, payload, origRootKey, dataKey, backupSalt); updated {
				backupUpdated = true
			} else if warn != "" {
				warnings = append(warnings, warn)
			}
		} else {
			warnings = append(warnings, "a single-use recovery code was consumed during restore; rotate or destroy old backup copies so the consumed code cannot be replayed against older backups")
		}
	}

	return &RestoreResult{
		VaultID:          snap.Pointer.VaultID,
		Username:         newState.Username,
		Mode:             mode,
		RestoredAt:       time.Now().UTC(),
		KeyCount:         len(payload.Keys),
		RecoveryCodeUsed: recoveryUsed,
		RemainingCodes:   snap.Index.UnusedRecoveryCodes,
		BackupUpdated:    backupUpdated,
		NewOfflineKey:    newOfflineKey,
		NewTOTPSecret:    newTOTPSecret,
		NewTOTPURL:       newTOTPURL,
		NewRecoveryCodes: newRecoveryCodes,
		Warnings:         warnings,
	}, nil
}

func tryMarkRecoveryUsedInBackup(backupPath string, env Envelope, inner InnerPayload, updatedPayload vault.VaultPayload, origRootKey, dataKey, backupSalt []byte) (bool, string) {
	info, err := os.Lstat(backupPath)
	if err != nil {
		return false, fmt.Sprintf("backup file could not be inspected to mark recovery code used (%v); replace or destroy this backup file", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, "backup path is a symlink and was left unmodified; rotate recovery codes and export a fresh backup"
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o200 == 0 {
		return false, "backup file is read-only and was left unmodified; rotate recovery codes and export a fresh backup"
	}

	plainVault, err := json.Marshal(updatedPayload)
	if err != nil {
		return false, "could not re-encode backup payload; export a fresh backup"
	}
	defer crypto.ZeroBytes(plainVault)

	reBox, err := crypto.EncryptWithAAD(origRootKey, plainVault, vault.PayloadAAD(inner.State, env.CommitSeq))
	if err != nil {
		return false, "could not re-encrypt backup payload; export a fresh backup"
	}
	inner.EncryptedVault = reBox
	innerBytes, err := json.Marshal(inner)
	if err != nil {
		return false, "could not re-encode inner backup; export a fresh backup"
	}
	defer crypto.ZeroBytes(innerBytes)

	var aad []byte
	if env.Version == backupVersion {
		aad = envelopeV2PayloadAAD(env.VaultID, env.Username, env.KeyEpoch, env.CommitSeq, backupSalt, env.RootKeyByHardware)
	} else {
		aad = envelopePayloadAAD(env.VaultID, env.Username, env.KeyEpoch, env.CommitSeq)
	}
	sealedInner, err := crypto.EncryptWithAAD(dataKey, innerBytes, aad)
	if err != nil {
		return false, "could not re-seal backup envelope; export a fresh backup"
	}
	env.Payload = sealedInner
	if _, err := fsutil.WriteJSONAtomic(backupPath, env, info.Mode().Perm()); err != nil {
		return false, fmt.Sprintf("backup file could not be updated (%v); rotate recovery codes and export a fresh backup", err)
	}
	return true, ""
}

func validateExportOutputPath(outputPath, vaultDir, dataRootDir string) error {
	absOut, err := filepath.Abs(outputPath)
	if err != nil {
		return err
	}
	resolvedOut := resolveNearestExisting(absOut)
	for _, protected := range []string{vaultDir, dataRootDir} {
		if strings.TrimSpace(protected) == "" {
			continue
		}
		absProt, err := filepath.Abs(protected)
		if err != nil {
			continue
		}
		resolvedProt := resolveNearestExisting(absProt)
		if fsutil.IsWithinDir(resolvedOut, resolvedProt) {
			return fmt.Errorf("refusing to write backup inside protected vault/data directory (%s)", resolvedProt)
		}
	}
	return nil
}

func resolveNearestExisting(path string) string {
	cur := filepath.Clean(path)
	var suffix []string
	for {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			for i := len(suffix) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, suffix[i])
			}
			return filepath.Clean(resolved)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(path)
		}
		suffix = append(suffix, filepath.Base(cur))
		cur = parent
	}
}
