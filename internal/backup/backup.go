package backup

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
	backupFormat      = "mygogpg-backup"
	backupVersion     = 1
	maxEnvelopeBytes  = 128 << 20 // 128 MiB
	maxAuditBytes     = 32 << 20  // 32 MiB
	maxPayloadBytes   = 64 << 20  // 64 MiB
)

type RestoreMode string

const (
	ModeNormal      RestoreMode = "normal"
	ModeRecovery    RestoreMode = "recovery_code"
	ModeOfflineRoot RestoreMode = "offline_recovery_key"
)

// Envelope is the single-file .mygogpg encrypted backup format.
type Envelope struct {
	Format               string            `json:"format"`
	Version              int               `json:"version"`
	ExportedAt           time.Time         `json:"exported_at"`
	VaultID              string            `json:"vault_id"`
	ProfileName          string            `json:"profile_name,omitempty"`
	Username             string            `json:"username"`
	KeyEpoch             uint64            `json:"key_epoch"`
	CommitSeq            uint64            `json:"commit_seq"`
	DataKeyByPassword    crypto.WrappedKey `json:"data_key_by_password"`
	DataKeyByRecoveryKey crypto.WrappedKey `json:"data_key_by_recovery_key"`
	Payload              crypto.SealedBox  `json:"payload"`
}

// InnerPayload is authenticated inside Envelope.Payload via a random 32-byte backup dataKey.
type InnerPayload struct {
	State          vault.State      `json:"state"`
	EncryptedVault crypto.SealedBox `json:"encrypted_vault"`
	AuditLogBase64 string           `json:"audit_log_base64,omitempty"`
}

type ExportOptions struct {
	Store              *vault.Store
	DataRootDir        string
	ProfileName        string
	Password           string
	TOTPCode           string
	OfflineRecoveryKey string
	OutputPath         string
	Overwrite          bool
}

type ExportResult struct {
	Path       string    `json:"path"`
	ExportedAt time.Time `json:"exported_at"`
	VaultID    string    `json:"vault_id"`
	KeyCount   int       `json:"key_count"`
	Warnings   []string  `json:"warnings,omitempty"`
}

type RestoreOptions struct {
	Context                 context.Context
	HardwareRegistry        *hwunlock.Registry
	BackupPath              string
	TargetStore             *vault.Store
	Mode                    RestoreMode
	Username                string
	Password                string
	SecondFactor            string // TOTP or single-use recovery code
	OfflineRecoveryKey      string
	NewPassword             string // Required for ModeOfflineRoot
	RotateRecoveryKey       bool   // Optional for ModeOfflineRoot
	ResetTOTP               bool   // Optional for ModeOfflineRoot
	UpdateBackupIfWritable  bool   // When true and ModeRecovery, tries to mark recovery code used in regular writable backup file
	ForceOverwrite          bool   // Required to overwrite an already-initialized target vault
}

type RestoreResult struct {
	VaultID             string      `json:"vault_id"`
	Username            string      `json:"username"`
	Mode                RestoreMode `json:"mode"`
	RestoredAt          time.Time   `json:"restored_at"`
	KeyCount            int         `json:"key_count"`
	RecoveryCodeUsed    bool        `json:"recovery_code_used"`
	RemainingCodes      int         `json:"remaining_codes"`
	BackupUpdated       bool        `json:"backup_updated"`
	NewOfflineKey       string      `json:"new_offline_recovery_key,omitempty"`
	NewTOTPSecret       string      `json:"new_totp_secret,omitempty"`
	NewTOTPURL          string      `json:"new_totp_url,omitempty"`
	NewRecoveryCodes    []string    `json:"new_recovery_codes,omitempty"`
	Warnings            []string    `json:"warnings,omitempty"`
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

func vaultSlotAAD(vaultID, kind string, keyEpoch uint64) []byte {
	return crypto.BuildAAD("mygogpg", "v1", "slot", vaultID, kind, strconv.FormatUint(keyEpoch, 10))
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

func exportLocked(opts ExportOptions) (*ExportResult, error) {
	// Reject symlink destination path explicitly.
	if info, lErr := os.Lstat(opts.OutputPath); lErr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("refusing to export backup over symlink path %q", opts.OutputPath)
		}
		if !opts.Overwrite {
			return nil, fmt.Errorf("backup output path %q already exists (pass --overwrite to replace)", opts.OutputPath)
		}
	}

	// Read verified immutable generation snapshot AND vault.enc atomically under a single vault.lock.
	snap, vaultBox, err := opts.Store.ReadSnapshotWithEncryptedVault()
	if err != nil {
		return nil, err
	}
	// Verify password -> rootKey -> payload -> TOTP -> offlineRecoveryKey.
	rootKey, err := crypto.UnwrapKeyWithAAD(opts.Password, snap.State.PasswordSlot, vaultSlotAAD(snap.State.VaultID, "password", snap.State.KeyEpoch))
	if err != nil {
		return nil, vault.ErrInvalidCredentials
	}
	defer crypto.ZeroBytes(rootKey)

	plainVault, err := crypto.DecryptWithAAD(rootKey, vaultBox, vault.PayloadAAD(snap.State, snap.Pointer.CommitSeq))
	if err != nil {
		return nil, vault.ErrInvalidCredentials
	}
	if err := opts.Store.VerifyHighWaterMark(snap, rootKey); err != nil {
		crypto.ZeroBytes(plainVault)
		return nil, err
	}
	var payload vault.VaultPayload
	unmarshalErr := json.Unmarshal(plainVault, &payload)
	if unmarshalErr != nil {
		crypto.ZeroBytes(plainVault)
		return nil, fmt.Errorf("parse decrypted vault payload: %w", unmarshalErr)
	}
	defer crypto.ZeroBytes(plainVault)

	if !auth.ValidateTOTP(payload.TOTPSecret, opts.TOTPCode) {
		return nil, errors.New("invalid TOTP code")
	}
	if err := opts.Store.CheckAndMarkTOTP("backup.export", payload.TOTPSecret, opts.TOTPCode); err != nil {
		return nil, err
	}

	canonicalRec := auth.CanonicalOfflineRecoveryKey(opts.OfflineRecoveryKey)
	if canonicalRec == "" {
		return nil, errors.New("offline recovery key is required to verify backup recoverability")
	}
	recRootKey, err := crypto.UnwrapKeyWithAAD(canonicalRec, snap.State.RecoverySlot, vaultSlotAAD(snap.State.VaultID, "recovery", snap.State.KeyEpoch))
	if err != nil || subtle.ConstantTimeCompare(recRootKey, rootKey) != 1 {
		crypto.ZeroBytes(recRootKey)
		return nil, errors.New("offline recovery key verification failed")
	}
	crypto.ZeroBytes(recRootKey)

	var warnings []string
	var auditB64 string
	auditData, auditErr := fsutil.ReadFileLimited(opts.Store.AuditPath(), maxAuditBytes)
	if auditErr == nil {
		auditB64 = base64.StdEncoding.EncodeToString(auditData)
	} else if !errors.Is(auditErr, os.ErrNotExist) {
		warnings = append(warnings, fmt.Sprintf("audit log omitted from backup: %v", auditErr))
	}

	// Strip device-bound hardware slots from portable backup copy and re-authenticate vaultBox
	// against the stripped backupState policy digest so Restore verifies AAD cleanly.
	backupState := snap.State
	backupVaultBox := vaultBox
	if len(backupState.HardwareSlots) > 0 || backupState.Settings.HighSecurityPerOp {
		if len(backupState.HardwareSlots) > 0 {
			warnings = append(warnings, fmt.Sprintf("%d hardware unlock slot(s) are device-bound and excluded from portable backup", len(backupState.HardwareSlots)))
		}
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

	dataKey, err := crypto.RandomBytes(32)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(dataKey)

	pwWrapped, err := crypto.WrapKeyWithAAD(opts.Password, dataKey, envelopePasswordAAD(snap.State.VaultID, snap.State.KeyEpoch))
	if err != nil {
		return nil, err
	}
	recWrapped, err := crypto.WrapKeyWithAAD(canonicalRec, dataKey, envelopeRecoveryAAD(snap.State.VaultID, snap.State.KeyEpoch))
	if err != nil {
		return nil, err
	}

	innerBytes, err := json.Marshal(InnerPayload{
		State:          backupState,
		EncryptedVault: backupVaultBox,
		AuditLogBase64: auditB64,
	})
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(innerBytes)

	sealedInner, err := crypto.EncryptWithAAD(dataKey, innerBytes, envelopePayloadAAD(snap.State.VaultID, snap.State.Username, snap.Pointer.KeyEpoch, snap.Pointer.CommitSeq))
	if err != nil {
		return nil, err
	}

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
		DataKeyByPassword:    pwWrapped,
		DataKeyByRecoveryKey: recWrapped,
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
		Path:       opts.OutputPath,
		ExportedAt: now,
		VaultID:    snap.State.VaultID,
		KeyCount:   len(payload.Keys),
		Warnings:   warnings,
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

// Restore decrypts a .mygogpg backup in one of three modes (normal, recovery_code, offline_recovery_key)
// and commits it atomically into TargetStore. Read-only/symlink backup files are never rejected;
// explicit warnings are emitted if a consumed recovery code could not be persisted back into the backup file.
func Restore(opts RestoreOptions) (*RestoreResult, error) {
	if opts.TargetStore == nil {
		return nil, errors.New("target vault store is required")
	}
	raw, err := fsutil.ReadFileLimited(opts.BackupPath, maxEnvelopeBytes)
	if err != nil {
		return nil, err
	}
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("parse .mygogpg backup: %w", err)
	}
	if env.Format != backupFormat || env.Version != backupVersion {
		return nil, fmt.Errorf("unsupported backup format %q version %d", env.Format, env.Version)
	}

	mode := opts.Mode
	if mode == "" {
		mode = ModeNormal
	}

	var dataKey []byte
	var canonicalRec string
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
	default:
		return nil, fmt.Errorf("unsupported restore mode %q", mode)
	}
	defer crypto.ZeroBytes(dataKey)

	innerPlain, err := crypto.DecryptWithAAD(dataKey, env.Payload, envelopePayloadAAD(env.VaultID, env.Username, env.KeyEpoch, env.CommitSeq))
	if err != nil {
		return nil, errors.New("failed to authenticate backup payload")
	}
	defer crypto.ZeroBytes(innerPlain)

	var inner InnerPayload
	if err := json.Unmarshal(innerPlain, &inner); err != nil {
		return nil, fmt.Errorf("parse inner backup payload: %w", err)
	}
	if inner.State.KeyEpoch == 0 || inner.State.KeyEpoch != env.KeyEpoch || inner.State.VaultID != env.VaultID {
		return nil, errors.New("backup inner state metadata mismatch against envelope header")
	}

	var origRootKey []byte
	if mode == ModeOfflineRoot {
		origRootKey, err = crypto.UnwrapKeyWithAAD(canonicalRec, inner.State.RecoverySlot, vaultSlotAAD(env.VaultID, "recovery", env.KeyEpoch))
	} else {
		origRootKey, err = crypto.UnwrapKeyWithAAD(opts.Password, inner.State.PasswordSlot, vaultSlotAAD(env.VaultID, "password", env.KeyEpoch))
	}
	if err != nil {
		return nil, vault.ErrInvalidCredentials
	}
	defer crypto.ZeroBytes(origRootKey)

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

	var existingEpoch, existingCommitSeq uint64
	var existingSlots []hwunlock.HardwareSlot
	targetAlreadyInit := false
	if existingSnap, sErr := opts.TargetStore.ReadSnapshot(); sErr == nil {
		existingEpoch = existingSnap.State.KeyEpoch
		existingCommitSeq = existingSnap.Pointer.CommitSeq
		existingSlots = append([]hwunlock.HardwareSlot(nil), existingSnap.State.HardwareSlots...)
		targetAlreadyInit = true
	} else if !errors.Is(sErr, vault.ErrVaultNotInitialized) {
		return nil, fmt.Errorf("cannot safely inspect existing target vault before restore: %w", sErr)
	}
	if targetAlreadyInit && !opts.ForceOverwrite {
		return nil, errors.New("target vault is already initialized; refusing to overwrite without ForceOverwrite")
	}

	var targetRootKey []byte
	var newOfflineKey string
	var newTOTPSecret, newTOTPURL string
	var newRecoveryCodes []string

	mustRotateRoot := (mode == ModeOfflineRoot) || (targetVaultID != env.VaultID) || targetAlreadyInit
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
		if mode == ModeOfflineRoot {
			pw = opts.NewPassword
		}
		pwSlot, err := crypto.WrapKeyWithAAD(pw, targetRootKey, vaultSlotAAD(targetVaultID, "password", newState.KeyEpoch))
		if err != nil {
			return nil, err
		}
		newState.PasswordSlot = pwSlot

		recSecret := canonicalRec
		if mode != ModeOfflineRoot || opts.RotateRecoveryKey || recSecret == "" {
			generated, gErr := auth.GenerateOfflineRecoveryKey()
			if gErr != nil {
				return nil, gErr
			}
			newOfflineKey = generated
			recSecret = auth.CanonicalOfflineRecoveryKey(generated)
			if mode != ModeOfflineRoot {
				warnings = append(warnings, "rootKey rotated during restore; a new offline recovery key has been issued and must be saved")
			}
		}
		recSlot, err := crypto.WrapKeyWithAAD(recSecret, targetRootKey, vaultSlotAAD(targetVaultID, "recovery", newState.KeyEpoch))
		if err != nil {
			return nil, err
		}
		newState.RecoverySlot = recSlot
		newState.RecoveryKeyHint = auth.HintRecoveryKey(recSecret)

		if mode == ModeOfflineRoot && opts.ResetTOTP {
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
			if updated, warn := tryMarkRecoveryUsedInBackup(opts.BackupPath, env, inner, payload, origRootKey, dataKey); updated {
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

func tryMarkRecoveryUsedInBackup(backupPath string, env Envelope, inner InnerPayload, updatedPayload vault.VaultPayload, origRootKey, dataKey []byte) (bool, string) {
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

	sealedInner, err := crypto.EncryptWithAAD(dataKey, innerBytes, envelopePayloadAAD(env.VaultID, env.Username, env.KeyEpoch, env.CommitSeq))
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
