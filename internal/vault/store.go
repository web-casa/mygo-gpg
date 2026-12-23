package vault

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/web-casa/mygo-gpg/internal/auth"
	"github.com/web-casa/mygo-gpg/internal/crypto"
	"github.com/web-casa/mygo-gpg/internal/fsutil"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/platform"
)

const (
	vaultSchemaVersion    = 1
	maxVaultFileBytes     = 64 << 20 // 64 MiB
	maxStateFileBytes     = 4 << 20  // 4 MiB
	keepOldGenerations    = 3
	defaultAutoLockMin    = 15
	defaultClipClearSecs  = 30
	defaultExpiryWarnDays = 30
	deletedTombstoneName  = ".deleted"
)

var (
	ErrVaultNotInitialized = errors.New("vault is not initialized")
	ErrVaultAlreadyExists  = errors.New("vault is already initialized")
	ErrVaultDeleted        = errors.New("vault profile has been deleted")
	ErrConflict            = errors.New("vault state changed concurrently; please retry")
	ErrInvalidCredentials       = errors.New("invalid vault credentials")
	ErrInvalidSecondFactor      = errors.New("invalid TOTP code or recovery code")
	ErrSlotNotFound             = errors.New("hardware unlock slot not found")
	ErrHardwareRecoveryDisabled = errors.New("hardware Passkey emergency recovery is disabled by vault security policy")
	generationNamePattern  = regexp.MustCompile(`^gen-[0-9]{8,}$`)
	writeJSONAtomicFn      = fsutil.WriteJSONAtomic
	writeTombstoneFn       = fsutil.WriteSyncedNewFile
	syncDirFn              = platform.SyncDir
)

type CurrentPointer struct {
	SchemaVersion int       `json:"schema_version"`
	VaultID       string    `json:"vault_id"`
	CommitSeq     uint64    `json:"commit_seq"`
	KeyEpoch      uint64    `json:"key_epoch"`
	Generation    string    `json:"generation"`
	UpdatedAt     time.Time `json:"updated_at"`
}

type FileDigest struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type GenerationManifest struct {
	SchemaVersion int                   `json:"schema_version"`
	VaultID       string                `json:"vault_id"`
	Generation    string                `json:"generation"`
	CommitSeq     uint64                `json:"commit_seq"`
	KeyEpoch      uint64                `json:"key_epoch"`
	Files         map[string]FileDigest `json:"files"`
}

type VaultSettings struct {
	HighSecurityPerOp       bool   `json:"high_security_per_op"`
	DisableHardwareRecovery bool   `json:"disable_hardware_recovery,omitempty"`
	AutoLockMinutes         int    `json:"auto_lock_minutes"`
	CloseToTray             bool   `json:"close_to_tray"`
	ClipboardClearSeconds   int    `json:"clipboard_clear_seconds"`
	ExpiryWarnDays          int    `json:"expiry_warn_days"`
	Language                string `json:"language"` // "", "zh-CN", "en-US"
}

func DefaultSettings() VaultSettings {
	return VaultSettings{
		HighSecurityPerOp:       false,
		DisableHardwareRecovery: false,
		AutoLockMinutes:         defaultAutoLockMin,
		CloseToTray:             true,
		ClipboardClearSeconds:   defaultClipClearSecs,
		ExpiryWarnDays:          defaultExpiryWarnDays,
		Language:                "",
	}
}

type State struct {
	SchemaVersion       int                     `json:"schema_version"`
	VaultID             string                  `json:"vault_id"`
	Username            string                  `json:"username"`
	KeyEpoch            uint64                  `json:"key_epoch"`
	CreatedAt           time.Time               `json:"created_at"`
	UpdatedAt           time.Time               `json:"updated_at"`
	PasswordSlot        crypto.WrappedKey       `json:"password_slot"`
	RecoverySlot        crypto.WrappedKey       `json:"recovery_slot"`
	RecoveryKeyHint     string                  `json:"recovery_key_hint"`
	HardwareSlots       []hwunlock.HardwareSlot `json:"hardware_slots,omitempty"`
	Settings            VaultSettings           `json:"settings"`
	HighWaterRequired   bool                    `json:"high_water_required,omitempty"`
	EpochStartCommitSeq uint64                  `json:"epoch_start_commit_seq,omitempty"`
	PrevHighWaterSHA256 string                  `json:"prev_high_water_sha256,omitempty"`
	IndexDigest         string                  `json:"index_digest,omitempty"`
}

type VaultPayload struct {
	TOTPSecret        string                    `json:"totp_secret"`
	RecoveryCodes     []auth.RecoveryCodeRecord `json:"recovery_codes"`
	Keys              []pgp.StoredKeyRecord     `json:"keys"`
	DefaultSigningKey string                    `json:"default_signing_key,omitempty"`
}

type HardwareSlotSummary struct {
	SlotID    string             `json:"slot_id"`
	Label     string             `json:"label"`
	Kind      hwunlock.SlotKind  `json:"kind"`
	TrustTier hwunlock.TrustTier `json:"trust_tier"`
	CreatedAt time.Time          `json:"created_at"`
}

// VaultIndex is a non-sensitive display snapshot stored alongside vault.enc so that
// high-security per-op vaults can render full UI views without keeping rootKey in memory.
type VaultIndex struct {
	SchemaVersion       int                   `json:"schema_version"`
	VaultID             string                `json:"vault_id"`
	Username            string                `json:"username"`
	CommitSeq           uint64                `json:"commit_seq"`
	KeyEpoch            uint64                `json:"key_epoch"`
	Settings            VaultSettings         `json:"settings"`
	DefaultSigningKey   string                `json:"default_signing_key,omitempty"`
	RecoveryKeyHint     string                `json:"recovery_key_hint"`
	UnusedRecoveryCodes int                   `json:"unused_recovery_codes"`
	HardwareSlots       []HardwareSlotSummary `json:"hardware_slots,omitempty"`
	Keys                []pgp.KeySummary      `json:"keys,omitempty"`
	UpdatedAt           time.Time             `json:"updated_at"`
}

// Snapshot represents a verified immutable generation loaded from disk.
type Snapshot struct {
	Pointer     CurrentPointer
	State       State
	Index       VaultIndex
	GenDir      string
	SyncWarning string
}

// Store manages one Vault directory using immutable generation commits under .lock.
type Store struct {
	vaultID  string
	vaultDir string
}

func NewStore(vaultID, vaultDir string) (*Store, error) {
	if !ValidateVaultID(vaultID) {
		return nil, fmt.Errorf("invalid vault ID %q", vaultID)
	}
	abs, err := platform.ResolveDataDir(vaultDir)
	if err != nil {
		return nil, err
	}
	return &Store{
		vaultID:  vaultID,
		vaultDir: abs,
	}, nil
}

func vaultLockAndTombstonePaths(vaultDir, vaultID string) (lockPath, tombstonePath string) {
	parent := filepath.Dir(vaultDir)
	if filepath.Base(parent) == "vaults" {
		locksDir := filepath.Join(filepath.Dir(parent), "locks")
		return filepath.Join(locksDir, vaultID+".lock"), filepath.Join(locksDir, vaultID+".deleted")
	}
	return filepath.Join(vaultDir, ".lock"), filepath.Join(vaultDir, deletedTombstoneName)
}

func (s *Store) VaultID() string   { return s.vaultID }
func (s *Store) Dir() string       { return s.vaultDir }
func (s *Store) LockPath() string {
	lp, _ := vaultLockAndTombstonePaths(s.vaultDir, s.vaultID)
	return lp
}
func (s *Store) tombstonePath() string {
	_, tp := vaultLockAndTombstonePaths(s.vaultDir, s.vaultID)
	return tp
}
func (s *Store) AuditPath() string { return filepath.Join(s.vaultDir, "audit.log") }
func (s *Store) currentPath() string {
	return filepath.Join(s.vaultDir, "CURRENT")
}
func (s *Store) highWaterPath() string {
	return filepath.Join(s.vaultDir, "highwater.json")
}
func (s *Store) totpReplayPath() string {
	return filepath.Join(s.vaultDir, "totp_replay.json")
}
func (s *Store) generationsDir() string {
	return filepath.Join(s.vaultDir, "generations")
}

const maxTOTPReplayEntries = 4096

// CheckAndMarkTOTP enforces persistent, cross-Store/cross-restart TOTP replay protection
// backed by a 0600 totp_replay.json file under vault.lock (storing only SHA-256 digests).
func (s *Store) CheckAndMarkTOTP(scope, secret, code string) error {
	return s.WithLock(func() error {
		return s.checkAndMarkTOTPUnlocked(scope, secret, code, time.Now().UTC())
	})
}

func (s *Store) checkAndMarkTOTPUnlocked(scope, secret, code string, now time.Time) error {
	if strings.TrimSpace(code) == "" {
		return ErrInvalidSecondFactor
	}
	seen := make(map[string]time.Time)
	raw, err := platform.ReadRegularFileNoSymlink(s.totpReplayPath(), maxStateFileBytes)
	if err == nil {
		if jErr := json.Unmarshal(raw, &seen); jErr != nil {
			return fmt.Errorf("parse TOTP replay guard state: %w", jErr)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read TOTP replay guard state: %w", err)
	}
	if seen == nil {
		seen = make(map[string]time.Time)
	}
	if !auth.CheckAndMarkMap(seen, scope, secret, code, now) {
		return fmt.Errorf("%w: TOTP code already used", ErrInvalidSecondFactor)
	}
	if len(seen) > maxTOTPReplayEntries {
		return errors.New("TOTP replay guard capacity exceeded; wait for window expiration")
	}
	if err := os.MkdirAll(s.vaultDir, 0o700); err != nil {
		return fmt.Errorf("prepare vault directory for TOTP replay guard: %w", err)
	}
	if _, wErr := writeJSONAtomicFn(s.totpReplayPath(), seen, 0o600); wErr != nil {
		return fmt.Errorf("persist TOTP replay guard state: %w", wErr)
	}
	return nil
}

type highWaterMark struct {
	VaultID   string `json:"vault_id"`
	KeyEpoch  uint64 `json:"key_epoch"`
	CommitSeq uint64 `json:"commit_seq"`
	Tag       string `json:"tag"`
}

func computeHighWaterTag(rootKey []byte, vaultID string, keyEpoch, commitSeq uint64) (string, error) {
	macKey, err := crypto.DeriveHKDF(rootKey, nil, []byte("mygogpg-highwater-v1"), 32)
	if err != nil {
		return "", err
	}
	defer crypto.ZeroBytes(macKey)
	mac := hmac.New(sha256.New, macKey)
	mac.Write(crypto.BuildAAD("mygogpg-highwater-v1", vaultID, strconv.FormatUint(keyEpoch, 10), strconv.FormatUint(commitSeq, 10)))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil)), nil
}

func (s *Store) WithLock(fn func() error) error {
	if deleted, err := s.checkDeleted(); err != nil {
		return err
	} else if deleted {
		return ErrVaultDeleted
	}
	unlock, err := platform.LockFile(s.LockPath())
	if err != nil {
		return err
	}
	defer func() { _ = unlock() }()
	if deleted, err := s.checkDeleted(); err != nil {
		return err
	} else if deleted {
		return ErrVaultDeleted
	}
	return fn()
}

func (s *Store) checkDeleted() (bool, error) {
	_, err := os.Lstat(s.tombstonePath())
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	// Fail-closed on unexpected filesystem errors inspecting tombstone.
	return false, fmt.Errorf("inspect vault deletion tombstone: %w", err)
}

func (s *Store) Initialized() bool {
	_, err := os.Lstat(s.currentPath())
	return err == nil
}

func passwordSlotAAD(vaultID string, keyEpoch uint64) []byte {
	return crypto.BuildAAD("mygogpg", "v1", "slot", vaultID, "password", strconv.FormatUint(keyEpoch, 10))
}

func recoverySlotAAD(vaultID string, keyEpoch uint64) []byte {
	return crypto.BuildAAD("mygogpg", "v1", "slot", vaultID, "recovery", strconv.FormatUint(keyEpoch, 10))
}

// StatePolicyDigest produces a canonical SHA-256 commitment over ALL security-relevant plaintext
// fields in state.json (username, complete VaultSettings, every bound hardware slot's
// ID/Kind/TrustTier/CredentialID/ExternalBlob, and v4 high-water / index commitments) so any offline
// tampering with state.json, index.json, or manifest.json fails vault.enc AEAD decryption.
func StatePolicyDigest(state State) string {
	slots := make([]hwunlock.HardwareSlot, len(state.HardwareSlots))
	copy(slots, state.HardwareSlots)
	sort.Slice(slots, func(i, j int) bool {
		return slots[i].SlotID < slots[j].SlotID
	})
	useV4 := state.HighWaterRequired ||
		state.EpochStartCommitSeq != 0 ||
		state.PrevHighWaterSHA256 != "" ||
		state.IndexDigest != ""
	useV5 := state.Settings.DisableHardwareRecovery
	versionTag := "policy-v3"
	extraCap := 0
	if useV5 {
		versionTag = "policy-v5"
		extraCap = 5
	} else if useV4 {
		versionTag = "policy-v4"
		extraCap = 4
	}
	fields := make([]string, 0, 24+extraCap+len(slots)*5)
	fields = append(fields,
		versionTag,
		state.Username,
		strconv.FormatBool(state.Settings.HighSecurityPerOp),
		strconv.Itoa(state.Settings.AutoLockMinutes),
		strconv.Itoa(state.Settings.ClipboardClearSeconds),
		strconv.FormatBool(state.Settings.CloseToTray),
		strconv.Itoa(state.Settings.ExpiryWarnDays),
		state.Settings.Language,
		state.PasswordSlot.Salt,
		state.PasswordSlot.Blob.Nonce,
		state.PasswordSlot.Blob.Ciphertext,
		strconv.FormatUint(uint64(state.PasswordSlot.Params.Time), 10),
		strconv.FormatUint(uint64(state.PasswordSlot.Params.Memory), 10),
		strconv.FormatUint(uint64(state.PasswordSlot.Params.Threads), 10),
		strconv.FormatUint(uint64(state.PasswordSlot.Params.KeyLen), 10),
		state.RecoverySlot.Salt,
		state.RecoverySlot.Blob.Nonce,
		state.RecoverySlot.Blob.Ciphertext,
		strconv.FormatUint(uint64(state.RecoverySlot.Params.Time), 10),
		strconv.FormatUint(uint64(state.RecoverySlot.Params.Memory), 10),
		strconv.FormatUint(uint64(state.RecoverySlot.Params.Threads), 10),
		strconv.FormatUint(uint64(state.RecoverySlot.Params.KeyLen), 10),
		state.RecoveryKeyHint,
		strconv.Itoa(len(slots)),
	)
	for _, sl := range slots {
		fields = append(fields, sl.SlotID, string(sl.Kind), string(sl.TrustTier), sl.CredentialID, crypto.SHA256Hex([]byte(sl.ExternalBlob)))
	}
	if useV4 || useV5 {
		fields = append(fields,
			strconv.FormatBool(state.HighWaterRequired),
			strconv.FormatUint(state.EpochStartCommitSeq, 10),
			state.PrevHighWaterSHA256,
			state.IndexDigest,
		)
	}
	if useV5 {
		fields = append(fields, strconv.FormatBool(state.Settings.DisableHardwareRecovery))
	}
	return crypto.SHA256Hex(crypto.BuildAAD(fields...))
}

// PayloadAAD returns the canonical length-prefixed AEAD AAD authenticating vault.enc against
// vaultID, keyEpoch, commitSeq, and the critical security policy in state.json.
func PayloadAAD(state State, commitSeq uint64) []byte {
	return crypto.BuildAAD(
		"mygogpg", "v1", "vault",
		state.VaultID,
		strconv.FormatUint(state.KeyEpoch, 10),
		strconv.FormatUint(commitSeq, 10),
		StatePolicyDigest(state),
	)
}

func vaultPayloadAAD(state State, commitSeq uint64) []byte {
	return PayloadAAD(state, commitSeq)
}

type InitOptions struct {
	Username          string
	Password          string
	Settings          *VaultSettings
	InitialKeys       []pgp.StoredKeyRecord
	DefaultSigningKey string
}

type InitResult struct {
	Snapshot           *Snapshot
	TOTPSecret         string
	TOTPProvisionURL   string
	RecoveryCodes      []string
	OfflineRecoveryKey string
	RootKey            []byte `json:"-"` // Caller must ZeroBytes when done (or drop in high-sec mode).
}

// Init creates generation 1 for a brand-new vault.
func (s *Store) Init(opts InitOptions) (*InitResult, error) {
	username := strings.TrimSpace(opts.Username)
	if username == "" {
		return nil, errors.New("username is required")
	}
	if len(opts.Password) < 12 {
		return nil, errors.New("master password must be at least 12 characters")
	}

	var result *InitResult
	err := s.WithLock(func() error {
		if s.Initialized() {
			return ErrVaultAlreadyExists
		}
		if err := os.MkdirAll(s.generationsDir(), 0o700); err != nil {
			return err
		}

		rootKey, err := crypto.RandomBytes(32)
		if err != nil {
			return err
		}
		keyEpoch := uint64(1)
		commitSeq := uint64(1)

		totpSecret, totpURL, err := auth.GenerateTOTPSecret("mygo-gpg", username)
		if err != nil {
			crypto.ZeroBytes(rootKey)
			return err
		}
		recoveryCodes, recoveryRecords, err := auth.GenerateRecoveryCodes()
		if err != nil {
			crypto.ZeroBytes(rootKey)
			return err
		}
		offlineKey, err := auth.GenerateOfflineRecoveryKey()
		if err != nil {
			crypto.ZeroBytes(rootKey)
			return err
		}

		pwSlot, err := crypto.WrapKeyWithAAD(opts.Password, rootKey, passwordSlotAAD(s.vaultID, keyEpoch))
		if err != nil {
			crypto.ZeroBytes(rootKey)
			return err
		}
		recSlot, err := crypto.WrapKeyWithAAD(auth.CanonicalOfflineRecoveryKey(offlineKey), rootKey, recoverySlotAAD(s.vaultID, keyEpoch))
		if err != nil {
			crypto.ZeroBytes(rootKey)
			return err
		}

		settings := DefaultSettings()
		if opts.Settings != nil {
			settings = sanitizeSettings(*opts.Settings)
			settings.HighSecurityPerOp = false // Cannot enable before a hardware slot is enrolled.
		}

		now := time.Now().UTC()
		state := State{
			SchemaVersion:   vaultSchemaVersion,
			VaultID:         s.vaultID,
			Username:        username,
			KeyEpoch:        keyEpoch,
			CreatedAt:       now,
			UpdatedAt:       now,
			PasswordSlot:    pwSlot,
			RecoverySlot:    recSlot,
			RecoveryKeyHint: auth.HintRecoveryKey(offlineKey),
			Settings:        settings,
		}
		payload := VaultPayload{
			TOTPSecret:        totpSecret,
			RecoveryCodes:     recoveryRecords,
			Keys:              opts.InitialKeys,
			DefaultSigningKey: opts.DefaultSigningKey,
		}

		snap, err := s.commitGenerationUnlocked(commitSeq, state, payload, rootKey, false)
		if err != nil {
			crypto.ZeroBytes(rootKey)
			return err
		}
		result = &InitResult{
			Snapshot:           snap,
			TOTPSecret:         totpSecret,
			TOTPProvisionURL:   totpURL,
			RecoveryCodes:      recoveryCodes,
			OfflineRecoveryKey: offlineKey,
			RootKey:            rootKey,
		}
		return nil
	})
	return result, err
}

// CheckNotDeleted verifies that the vault has not been tombstoned as deleted (including empty
// uninitialized directories). It holds the vault lock without creating any vault data files.
func (s *Store) CheckNotDeleted() error {
	return s.WithLock(func() error { return nil })
}

// ReadSnapshot loads and verifies the CURRENT immutable generation (manifest + SHA-256 digests).
func (s *Store) ReadSnapshot() (*Snapshot, error) {
	var snap *Snapshot
	err := s.WithLock(func() error {
		var err error
		snap, err = s.ReadSnapshotAlreadyLocked()
		return err
	})
	return snap, err
}

// ReadSnapshotAlreadyLocked performs the same tombstone check and snapshot verification as
// ReadSnapshot for callers that ALREADY hold locks/<id>.lock (such as ProfileStore.DeleteChecked).
func (s *Store) ReadSnapshotAlreadyLocked() (*Snapshot, error) {
	if deleted, err := s.checkDeleted(); err != nil {
		return nil, err
	} else if deleted {
		return nil, ErrVaultDeleted
	}
	return s.readSnapshotUnlocked()
}

func (s *Store) readSnapshotUnlocked() (*Snapshot, error) {
	snap, _, err := s.readSnapshotAndEncBytesUnlocked()
	return snap, err
}

func (s *Store) readSnapshotAndEncBytesUnlocked() (*Snapshot, []byte, error) {
	rawPtr, err := platform.ReadRegularFileNoSymlink(s.currentPath(), maxStateFileBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, ErrVaultNotInitialized
		}
		return nil, nil, err
	}
	var ptr CurrentPointer
	if err := json.Unmarshal(rawPtr, &ptr); err != nil {
		return nil, nil, fmt.Errorf("parse CURRENT pointer: %w", err)
	}
	if ptr.VaultID != s.vaultID {
		return nil, nil, fmt.Errorf("CURRENT pointer vault_id mismatch: got %q want %q", ptr.VaultID, s.vaultID)
	}
	if !generationNamePattern.MatchString(ptr.Generation) {
		return nil, nil, fmt.Errorf("invalid generation name %q", ptr.Generation)
	}

	genDir := filepath.Join(s.generationsDir(), ptr.Generation)
	verifiedFiles, err := readAndVerifyGenerationManifest(genDir, ptr)
	if err != nil {
		return nil, nil, err
	}

	var state State
	if err := json.Unmarshal(verifiedFiles["state.json"], &state); err != nil {
		return nil, nil, fmt.Errorf("parse state.json: %w", err)
	}
	if state.VaultID != s.vaultID || state.KeyEpoch != ptr.KeyEpoch {
		return nil, nil, errors.New("state.json vault_id or key_epoch mismatch against CURRENT pointer")
	}
	if state.IndexDigest != "" {
		if subtle.ConstantTimeCompare([]byte(crypto.SHA256Hex(verifiedFiles["index.json"])), []byte(state.IndexDigest)) != 1 {
			return nil, nil, errors.New("index.json integrity digest mismatch against authenticated state.json")
		}
	}

	var idx VaultIndex
	if err := json.Unmarshal(verifiedFiles["index.json"], &idx); err != nil {
		return nil, nil, fmt.Errorf("parse index.json: %w", err)
	}
	if idx.VaultID != s.vaultID || idx.CommitSeq != ptr.CommitSeq || idx.KeyEpoch != ptr.KeyEpoch {
		return nil, nil, errors.New("index.json metadata mismatch against CURRENT pointer")
	}
	if idx.Username != state.Username || idx.Settings != state.Settings {
		return nil, nil, errors.New("index.json security settings or username mismatch against state.json")
	}
	// Normalize legacy index.json entries that predate the key_version field.
	// Runs strictly after state.IndexDigest verification so raw bytes stay untouched.
	for i := range idx.Keys {
		if idx.Keys[i].KeyVersion == 0 {
			switch len(idx.Keys[i].Fingerprint) {
			case 64:
				idx.Keys[i].KeyVersion = 6
			case 40:
				idx.Keys[i].KeyVersion = 4
			}
		}
		for j := range idx.Keys[i].Subkeys {
			if idx.Keys[i].Subkeys[j].KeyVersion == 0 {
				switch len(idx.Keys[i].Subkeys[j].Fingerprint) {
				case 64:
					idx.Keys[i].Subkeys[j].KeyVersion = 6
				case 40:
					idx.Keys[i].Subkeys[j].KeyVersion = 4
				}
			}
		}
	}

	return &Snapshot{
		Pointer: ptr,
		State:   state,
		Index:   idx,
		GenDir:  genDir,
	}, verifiedFiles["vault.enc"], nil
}

// readAndVerifyGenerationManifest reads each generation file ONCE with strict symlink rejection
// and size limits, verifying exact byte length & SHA-256 against manifest.json (eliminates
// hash-vs-read TOCTOU and unbounded /dev/zero lock DoS).
func readAndVerifyGenerationManifest(genDir string, ptr CurrentPointer) (map[string][]byte, error) {
	manPath := filepath.Join(genDir, "manifest.json")
	manBytes, err := readRegularNoSymlink(manPath, maxStateFileBytes)
	if err != nil {
		return nil, fmt.Errorf("read generation manifest: %w", err)
	}
	var man GenerationManifest
	if err := json.Unmarshal(manBytes, &man); err != nil {
		return nil, fmt.Errorf("parse generation manifest: %w", err)
	}
	if man.VaultID != ptr.VaultID || man.Generation != ptr.Generation || man.CommitSeq != ptr.CommitSeq || man.KeyEpoch != ptr.KeyEpoch {
		return nil, errors.New("generation manifest header does not match CURRENT pointer")
	}
	limits := map[string]int64{
		"state.json": maxStateFileBytes,
		"index.json": maxStateFileBytes,
		"vault.enc":  maxVaultFileBytes,
	}
	out := make(map[string][]byte, len(limits))
	for _, name := range []string{"state.json", "vault.enc", "index.json"} {
		expected, ok := man.Files[name]
		if !ok {
			return nil, fmt.Errorf("generation manifest missing entry %q", name)
		}
		maxCap := limits[name]
		if expected.Size < 0 || expected.Size > maxCap {
			return nil, fmt.Errorf("generation manifest size for %q (%d) exceeds safety limit", name, expected.Size)
		}
		data, err := readRegularNoSymlink(filepath.Join(genDir, name), expected.Size)
		if err != nil {
			return nil, fmt.Errorf("read generation file %q: %w", name, err)
		}
		if int64(len(data)) != expected.Size || crypto.SHA256Hex(data) != expected.SHA256 {
			return nil, fmt.Errorf("integrity verification failed for %s/%s", ptr.Generation, name)
		}
		out[name] = data
	}
	return out, nil
}

func readRegularNoSymlink(path string, limit int64) ([]byte, error) {
	return platform.ReadRegularFileNoSymlink(path, limit)
}

// ReadSnapshotWithEncryptedVault reads and verifies CURRENT + manifest + state + index + vault.enc
// all under a single vault.lock acquisition so concurrent commits cannot prune the generation mid-read.
func (s *Store) ReadSnapshotWithEncryptedVault() (*Snapshot, crypto.SealedBox, error) {
	var snap *Snapshot
	var box crypto.SealedBox
	err := s.WithLock(func() error {
		var encBytes []byte
		var err error
		snap, encBytes, err = s.readSnapshotAndEncBytesUnlocked()
		if err != nil {
			return err
		}
		if err := json.Unmarshal(encBytes, &box); err != nil {
			return fmt.Errorf("parse vault.enc: %w", err)
		}
		return nil
	})
	return snap, box, err
}

func (s *Store) decryptPayloadUnlocked(snap *Snapshot, rootKey []byte) (*VaultPayload, error) {
	encBytes, err := readRegularNoSymlink(filepath.Join(snap.GenDir, "vault.enc"), maxVaultFileBytes)
	if err != nil {
		return nil, err
	}
	return s.decryptPayloadFromBytes(snap, encBytes, rootKey)
}

func (s *Store) decryptPayloadFromBytes(snap *Snapshot, encBytes, rootKey []byte) (*VaultPayload, error) {
	var box crypto.SealedBox
	if err := json.Unmarshal(encBytes, &box); err != nil {
		return nil, fmt.Errorf("parse vault.enc: %w", err)
	}
	aad := vaultPayloadAAD(snap.State, snap.Pointer.CommitSeq)
	plain, err := crypto.DecryptWithAAD(rootKey, box, aad)
	if err != nil {
		return nil, ErrInvalidCredentials
	}
	defer crypto.ZeroBytes(plain)

	if err := s.verifyHighWaterMark(snap, rootKey); err != nil {
		return nil, err
	}

	var payload VaultPayload
	if err := json.Unmarshal(plain, &payload); err != nil {
		return nil, fmt.Errorf("parse decrypted vault payload: %w", err)
	}
	return &payload, nil
}

// ReadSnapshotWithEncryptedVaultAndHighWater reads and verifies CURRENT + manifest + state + index +
// vault.enc together with the raw highwater.json bytes under a single vault.lock acquisition so
// concurrent commits cannot race between snapshot read and high-water verification.
// If highwater.json does not exist, rawHW is nil (an existing 0-byte file returns a non-nil empty slice).
func (s *Store) ReadSnapshotWithEncryptedVaultAndHighWater() (*Snapshot, crypto.SealedBox, []byte, error) {
	var snap *Snapshot
	var box crypto.SealedBox
	var rawHW []byte
	err := s.WithLock(func() error {
		var encBytes []byte
		var err error
		snap, encBytes, err = s.readSnapshotAndEncBytesUnlocked()
		if err != nil {
			return err
		}
		if err := json.Unmarshal(encBytes, &box); err != nil {
			return fmt.Errorf("parse vault.enc: %w", err)
		}
		hwBytes, hwErr := readRegularNoSymlink(s.highWaterPath(), maxStateFileBytes)
		if hwErr != nil {
			if errors.Is(hwErr, os.ErrNotExist) {
				rawHW = nil
				return nil
			}
			return fmt.Errorf("inspect vault high-water mark: %w", hwErr)
		}
		if hwBytes == nil {
			hwBytes = []byte{}
		}
		rawHW = hwBytes
		return nil
	})
	return snap, box, rawHW, err
}

// VerifyHighWaterBytes verifies raw highwater.json bytes (read atomically alongside snap)
// against snap and rootKey. Set hwNotExist=true when highwater.json was absent on disk.
func (s *Store) VerifyHighWaterBytes(snap *Snapshot, rootKey []byte, rawHW []byte, hwNotExist bool) error {
	if snap == nil {
		return errors.New("snapshot is required to verify high-water mark")
	}
	return s.verifyHighWaterBytes(snap, rootKey, rawHW, hwNotExist)
}

// VerifyHighWaterMark verifies the vault's on-disk highwater.json against snap and rootKey.
func (s *Store) VerifyHighWaterMark(snap *Snapshot, rootKey []byte) error {
	if snap == nil {
		return errors.New("snapshot is required to verify high-water mark")
	}
	return s.verifyHighWaterMark(snap, rootKey)
}

func (s *Store) verifyHighWaterMark(snap *Snapshot, rootKey []byte) error {
	hwRaw, hwErr := readRegularNoSymlink(s.highWaterPath(), maxStateFileBytes)
	if hwErr != nil {
		if errors.Is(hwErr, os.ErrNotExist) {
			return s.verifyHighWaterBytes(snap, rootKey, nil, true)
		}
		return fmt.Errorf("inspect vault high-water mark: %w", hwErr)
	}
	return s.verifyHighWaterBytes(snap, rootKey, hwRaw, false)
}

func (s *Store) verifyHighWaterBytes(snap *Snapshot, rootKey []byte, hwRaw []byte, hwNotExist bool) error {
	if hwNotExist {
		if snap.State.HighWaterRequired {
			return errors.New("vault high-water mark missing but required by authenticated state")
		}
		return nil
	}
	var hw highWaterMark
	if err := json.Unmarshal(hwRaw, &hw); err != nil {
		return fmt.Errorf("vault high-water mark corrupted or tampered: %w", err)
	}
	if hw.VaultID != s.vaultID {
		return fmt.Errorf("vault high-water mark vault_id mismatch: got %q want %q", hw.VaultID, s.vaultID)
	}
	if hw.KeyEpoch == 0 {
		return errors.New("vault high-water mark contains invalid key_epoch 0")
	}
	expectedTag, err := computeHighWaterTag(rootKey, hw.VaultID, hw.KeyEpoch, hw.CommitSeq)
	if err != nil {
		return fmt.Errorf("compute high-water mark tag: %w", err)
	}
	gotBytes, err1 := base64.StdEncoding.DecodeString(hw.Tag)
	expBytes, err2 := base64.StdEncoding.DecodeString(expectedTag)
	if err1 != nil || err2 != nil || !hmac.Equal(gotBytes, expBytes) {
		// Allow a stale lower-epoch high-water mark during the genuine epoch-rotation
		// crash window (including consecutive commits where highwater.json writes failed)
		// whose exact raw bytes were authenticated in state.json (PrevHighWaterSHA256).
		if snap.State.PrevHighWaterSHA256 != "" &&
			snap.State.KeyEpoch > hw.KeyEpoch &&
			snap.Pointer.CommitSeq >= snap.State.EpochStartCommitSeq &&
			subtle.ConstantTimeCompare([]byte(crypto.SHA256Hex(hwRaw)), []byte(snap.State.PrevHighWaterSHA256)) == 1 {
			return nil
		}
		return fmt.Errorf("vault high-water mark integrity verification failed (epoch=%d seq=%d)", hw.KeyEpoch, hw.CommitSeq)
	}
	if snap.State.KeyEpoch < hw.KeyEpoch || (snap.State.KeyEpoch == hw.KeyEpoch && snap.Pointer.CommitSeq < hw.CommitSeq) {
		return fmt.Errorf("vault rollback detected: epoch=%d seq=%d is behind high-water mark epoch=%d seq=%d",
			snap.State.KeyEpoch, snap.Pointer.CommitSeq, hw.KeyEpoch, hw.CommitSeq)
	}
	return nil
}

// DecryptPayload decrypts the current generation's vault.enc using rootKey.
func (s *Store) DecryptPayload(rootKey []byte) (*Snapshot, *VaultPayload, error) {
	var snap *Snapshot
	var payload *VaultPayload
	err := s.WithLock(func() error {
		var err error
		snap, err = s.readSnapshotUnlocked()
		if err != nil {
			return err
		}
		payload, err = s.decryptPayloadUnlocked(snap, rootKey)
		return err
	})
	return snap, payload, err
}

type UnlockResult struct {
	Snapshot         *Snapshot
	Payload          *VaultPayload
	RootKey          []byte `json:"-"`
	UsedRecoveryCode bool
	RemainingCodes   int
	UsedHardwareSlot *HardwareSlotSummary
}

// UnlockWithPassword verifies username, password, and TOTP (or single-use 80-bit recovery code).
// If a recovery code is consumed, a new immutable generation is atomically committed under .lock.
func (s *Store) UnlockWithPassword(username, password, secondFactor string) (*UnlockResult, error) {
	var res *UnlockResult
	err := s.WithLock(func() error {
		snap, err := s.readSnapshotUnlocked()
		if err != nil {
			return err
		}
		if strings.TrimSpace(username) != "" && strings.TrimSpace(username) != snap.State.Username {
			return ErrInvalidCredentials
		}
		rootKey, err := crypto.UnwrapKeyWithAAD(password, snap.State.PasswordSlot, passwordSlotAAD(s.vaultID, snap.State.KeyEpoch))
		if err != nil {
			return ErrInvalidCredentials
		}
		payload, err := s.decryptPayloadUnlocked(snap, rootKey)
		if err != nil {
			crypto.ZeroBytes(rootKey)
			return err
		}

		usedRecovery := false
		now := time.Now().UTC()
		if auth.ValidateTOTP(payload.TOTPSecret, secondFactor) {
			if err := s.checkAndMarkTOTPUnlocked("vault.unlock", payload.TOTPSecret, secondFactor, now); err != nil {
				crypto.ZeroBytes(rootKey)
				return err
			}
		} else {
			matched, updatedCodes, recErr := auth.ConsumeRecoveryCode(payload.RecoveryCodes, secondFactor)
			if recErr != nil {
				crypto.ZeroBytes(rootKey)
				return recErr
			}
			if !matched {
				crypto.ZeroBytes(rootKey)
				return ErrInvalidSecondFactor
			}
			usedRecovery = true
			payload.RecoveryCodes = updatedCodes
			snap.State.UpdatedAt = now
			newSnap, commitErr := s.commitGenerationUnlocked(snap.Pointer.CommitSeq+1, snap.State, *payload, rootKey, false)
			if commitErr != nil {
				crypto.ZeroBytes(rootKey)
				return commitErr
			}
			snap = newSnap
		}

		res = &UnlockResult{
			Snapshot:         snap,
			Payload:          payload,
			RootKey:          rootKey,
			UsedRecoveryCode: usedRecovery,
			RemainingCodes:   countUnusedRecoveryCodes(payload.RecoveryCodes),
		}
		return nil
	})
	return res, err
}

// UnlockWithHardware unwraps rootKey via a registered hardware/OS provider for slotID.
// When requireHardwareTier is true, TrustTierOSConvenience slots are rejected.
func (s *Store) UnlockWithHardware(ctx context.Context, registry *hwunlock.Registry, slotID, promptReason string, requireHardwareTier bool) (*UnlockResult, error) {
	// Read snapshot first without holding vault lock across interactive biometric UI wait.
	snap, err := s.ReadSnapshot()
	if err != nil {
		return nil, err
	}
	var matched *hwunlock.HardwareSlot
	for i := range snap.State.HardwareSlots {
		slot := snap.State.HardwareSlots[i]
		if slotID == "" || slot.SlotID == slotID || strings.EqualFold(slot.Label, slotID) {
			if requireHardwareTier && slot.TrustTier != hwunlock.TrustTierHardware {
				if slotID != "" {
					return nil, hwunlock.ErrHighSecTierRequired
				}
				continue
			}
			cp := slot
			matched = &cp
			break
		}
	}
	if matched == nil {
		if requireHardwareTier {
			return nil, hwunlock.ErrHighSecTierRequired
		}
		return nil, ErrSlotNotFound
	}
	provider, err := registry.Get(matched.Kind)
	if err != nil {
		return nil, err
	}
	if requireHardwareTier && provider.TrustTier() != hwunlock.TrustTierHardware {
		return nil, hwunlock.ErrHighSecTierRequired
	}

	rootKey, err := provider.Unlock(ctx, s.vaultID, snap.State.KeyEpoch, *matched, promptReason)
	if err != nil {
		return nil, err
	}
	// Re-read latest snapshot under lock, verify the exact slot still exists with identical AAD,
	// and decrypt payload (prevents concurrent non-compromised slot removal from still succeeding!).
	var res *UnlockResult
	err = s.WithLock(func() error {
		latest, encBytes, err := s.readSnapshotAndEncBytesUnlocked()
		if err != nil {
			return err
		}
		if latest.State.KeyEpoch != snap.State.KeyEpoch {
			return ErrConflict
		}
		slotStillPresent := false
		wantAAD := hwunlock.SlotAAD(s.vaultID, snap.State.KeyEpoch, *matched)
		for _, curSlot := range latest.State.HardwareSlots {
			if curSlot.SlotID == matched.SlotID &&
				bytes.Equal(hwunlock.SlotAAD(s.vaultID, latest.State.KeyEpoch, curSlot), wantAAD) &&
				curSlot.Salt == matched.Salt {
				if requireHardwareTier && curSlot.TrustTier != hwunlock.TrustTierHardware {
					return hwunlock.ErrHighSecTierRequired
				}
				slotStillPresent = true
				break
			}
		}
		if !slotStillPresent {
			return ErrSlotNotFound
		}
		payload, err := s.decryptPayloadFromBytes(latest, encBytes, rootKey)
		if err != nil {
			return err
		}
		summary := summarizeHardwareSlot(*matched)
		res = &UnlockResult{
			Snapshot:         latest,
			Payload:          payload,
			RootKey:          rootKey,
			RemainingCodes:   countUnusedRecoveryCodes(payload.RecoveryCodes),
			UsedHardwareSlot: &summary,
		}
		return nil
	})
	if err != nil {
		crypto.ZeroBytes(rootKey)
		return nil, err
	}
	return res, nil
}

// MutatePayload acquires vault.lock, verifies optional expectedCommitSeq, decrypts the current payload,
// invokes mutateFn, and commits a brand-new immutable generation atomically.
func (s *Store) MutatePayload(rootKey []byte, expectedCommitSeq uint64, mutateFn func(state *State, payload *VaultPayload) error) (*Snapshot, *VaultPayload, error) {
	return s.MutatePayloadWithRegistry(rootKey, expectedCommitSeq, nil, mutateFn)
}

// MutatePayloadWithRegistry behaves like MutatePayload and cross-checks hardware provider availability
// and TrustTierHardware via registry whenever HighSecurityPerOp is enabled.
func (s *Store) MutatePayloadWithRegistry(rootKey []byte, expectedCommitSeq uint64, registry *hwunlock.Registry, mutateFn func(state *State, payload *VaultPayload) error) (*Snapshot, *VaultPayload, error) {
	return s.mutatePayloadWithOptions(rootKey, expectedCommitSeq, registry, false, mutateFn)
}

func (s *Store) mutatePayloadWithOptions(rootKey []byte, expectedCommitSeq uint64, registry *hwunlock.Registry, forcePurge bool, mutateFn func(state *State, payload *VaultPayload) error) (*Snapshot, *VaultPayload, error) {
	var newSnap *Snapshot
	var updatedPayload *VaultPayload
	err := s.WithLock(func() error {
		snap, encBytes, err := s.readSnapshotAndEncBytesUnlocked()
		if err != nil {
			return err
		}
		if expectedCommitSeq > 0 && snap.Pointer.CommitSeq != expectedCommitSeq {
			return ErrConflict
		}
		payload, err := s.decryptPayloadFromBytes(snap, encBytes, rootKey)
		if err != nil {
			return err
		}
		stateCopy := snap.State
		if err := mutateFn(&stateCopy, payload); err != nil {
			return err
		}
		if stateCopy.Settings.HighSecurityPerOp && !hasHardwareTierSlot(stateCopy.HardwareSlots, registry) {
			return hwunlock.ErrHighSecTierRequired
		}
		stateCopy.Settings = sanitizeSettings(stateCopy.Settings)
		stateCopy.UpdatedAt = time.Now().UTC()
		purgePrior := forcePurge || (!snap.State.Settings.HighSecurityPerOp && stateCopy.Settings.HighSecurityPerOp)
		committed, err := s.commitGenerationUnlocked(snap.Pointer.CommitSeq+1, stateCopy, *payload, rootKey, purgePrior)
		if err != nil {
			return err
		}
		newSnap = committed
		updatedPayload = payload
		return nil
	})
	return newSnap, updatedPayload, err
}

// CleanupHardwareSlots attempts provider.Remove on each invalidated hardware slot and returns
// warning messages for any slot whose provider is unavailable or failed to remove.
func CleanupHardwareSlots(ctx context.Context, reg *hwunlock.Registry, slots []hwunlock.HardwareSlot) []string {
	if reg == nil || len(slots) == 0 {
		return nil
	}
	var warnings []string
	for _, sl := range slots {
		p, err := reg.Get(sl.Kind)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("hardware slot %q (%s) provider unavailable for cleanup: %v", sl.Label, sl.Kind, err))
			continue
		}
		if err := p.Remove(ctx, sl); err != nil {
			warnings = append(warnings, fmt.Sprintf("failed to remove hardware slot %q (%s) from provider: %v", sl.Label, sl.Kind, err))
		}
	}
	return warnings
}

// ChangePassword rotates the master password slot. When rotateRootKey is true, it increments keyEpoch,
// generates a fresh 32-byte rootKey, invalidates old hardware slots, and re-wraps the recovery slot.
// If HighSecurityPerOp is enabled, hwAuthorized MUST be true (verified via TrustTierHardware by caller)
// for ALL password changes.
func (s *Store) ChangePassword(currentPassword, newPassword string, rotateRootKey bool, existingRecoveryKey string, hwAuthorized bool) (*Snapshot, []byte, string, []string, error) {
	return s.ChangePasswordWithRegistry(context.Background(), nil, currentPassword, newPassword, rotateRootKey, existingRecoveryKey, hwAuthorized)
}

// ChangePasswordWithRegistry behaves like ChangePassword and, when reg is non-nil and rootKey rotates,
// calls CleanupHardwareSlots outside vault.lock for any invalidated hardware slots.
func (s *Store) ChangePasswordWithRegistry(ctx context.Context, reg *hwunlock.Registry, currentPassword, newPassword string, rotateRootKey bool, existingRecoveryKey string, hwAuthorized bool) (*Snapshot, []byte, string, []string, error) {
	if len(newPassword) < 12 {
		return nil, nil, "", nil, errors.New("new master password must be at least 12 characters")
	}
	var outSnap *Snapshot
	var outRootKey []byte
	var newRecoveryKey string
	var invalidatedSlots []string
	var slotsToClean []hwunlock.HardwareSlot

	err := s.WithLock(func() error {
		snap, encBytes, err := s.readSnapshotAndEncBytesUnlocked()
		if err != nil {
			return err
		}
		if snap.State.Settings.HighSecurityPerOp && !hwAuthorized {
			return hwunlock.ErrHighSecTierRequired
		}
		oldRootKey, err := crypto.UnwrapKeyWithAAD(currentPassword, snap.State.PasswordSlot, passwordSlotAAD(s.vaultID, snap.State.KeyEpoch))
		if err != nil {
			return ErrInvalidCredentials
		}
		defer crypto.ZeroBytes(oldRootKey)

		payload, err := s.decryptPayloadFromBytes(snap, encBytes, oldRootKey)
		if err != nil {
			return err
		}

		stateCopy := snap.State
		nextRootKey := make([]byte, len(oldRootKey))
		copy(nextRootKey, oldRootKey)

		if rotateRootKey {
			fresh, err := crypto.RandomBytes(32)
			if err != nil {
				crypto.ZeroBytes(nextRootKey)
				return err
			}
			crypto.ZeroBytes(nextRootKey)
			nextRootKey = fresh
			stateCopy.KeyEpoch++

			slotsToClean = append([]hwunlock.HardwareSlot(nil), stateCopy.HardwareSlots...)
			for _, hs := range stateCopy.HardwareSlots {
				invalidatedSlots = append(invalidatedSlots, hs.Label)
			}
			stateCopy.HardwareSlots = nil
			stateCopy.Settings.HighSecurityPerOp = false

			recSecret := auth.CanonicalOfflineRecoveryKey(existingRecoveryKey)
			if recSecret != "" {
				// Verify provided existingRecoveryKey matches old recovery slot before reusing.
				verifyKey, vErr := crypto.UnwrapKeyWithAAD(recSecret, snap.State.RecoverySlot, recoverySlotAAD(s.vaultID, snap.State.KeyEpoch))
				if vErr != nil {
					crypto.ZeroBytes(nextRootKey)
					return errors.New("provided offline recovery key does not match current vault")
				}
				crypto.ZeroBytes(verifyKey)
			} else {
				generated, gErr := auth.GenerateOfflineRecoveryKey()
				if gErr != nil {
					crypto.ZeroBytes(nextRootKey)
					return gErr
				}
				newRecoveryKey = generated
				recSecret = auth.CanonicalOfflineRecoveryKey(generated)
			}
			recSlot, err := crypto.WrapKeyWithAAD(recSecret, nextRootKey, recoverySlotAAD(s.vaultID, stateCopy.KeyEpoch))
			if err != nil {
				crypto.ZeroBytes(nextRootKey)
				return err
			}
			stateCopy.RecoverySlot = recSlot
			stateCopy.RecoveryKeyHint = auth.HintRecoveryKey(recSecret)
		}

		pwSlot, err := crypto.WrapKeyWithAAD(newPassword, nextRootKey, passwordSlotAAD(s.vaultID, stateCopy.KeyEpoch))
		if err != nil {
			crypto.ZeroBytes(nextRootKey)
			return err
		}
		stateCopy.PasswordSlot = pwSlot
		stateCopy.UpdatedAt = time.Now().UTC()

		committed, err := s.commitGenerationUnlocked(snap.Pointer.CommitSeq+1, stateCopy, *payload, nextRootKey, true)
		if err != nil {
			crypto.ZeroBytes(nextRootKey)
			return err
		}
		outSnap = committed
		outRootKey = nextRootKey
		return nil
	})
	if err != nil {
		return nil, nil, "", nil, err
	}
	if reg != nil && len(slotsToClean) > 0 {
		for _, w := range CleanupHardwareSlots(ctx, reg, slotsToClean) {
			outSnap.SyncWarning = appendWarning(outSnap.SyncWarning, w)
		}
	}
	return outSnap, outRootKey, newRecoveryKey, invalidatedSlots, nil
}

type OfflineRecoveryOptions struct {
	OfflineRecoveryKey string
	NewPassword        string
	RotateRecoveryKey  bool
	ResetTOTP          bool
}

type OfflineRecoveryResult struct {
	Snapshot           *Snapshot
	RootKey            []byte `json:"-"`
	NewRecoveryKey     string
	NewTOTPSecret      string
	NewTOTPURL         string
	NewRecoveryCodes   []string
	InvalidatedHWSlots []string
}

// RecoverWithOfflineKey unlocks the vault using the offline recovery key, ALWAYS rotates rootKey
// (keyEpoch++) to invalidate compromised/old password and hardware slots, sets a new master password,
// and optionally rotates the offline recovery key and TOTP+recovery codes.
func (s *Store) RecoverWithOfflineKey(opts OfflineRecoveryOptions) (*OfflineRecoveryResult, error) {
	return s.RecoverWithOfflineKeyWithRegistry(context.Background(), nil, opts)
}

// RecoverWithOfflineKeyWithRegistry behaves like RecoverWithOfflineKey and, when reg is non-nil,
// calls CleanupHardwareSlots outside vault.lock for any invalidated hardware slots.
func (s *Store) RecoverWithOfflineKeyWithRegistry(ctx context.Context, reg *hwunlock.Registry, opts OfflineRecoveryOptions) (*OfflineRecoveryResult, error) {
	canonicalRec := auth.CanonicalOfflineRecoveryKey(opts.OfflineRecoveryKey)
	if canonicalRec == "" {
		return nil, errors.New("offline recovery key is required")
	}
	if len(opts.NewPassword) < 12 {
		return nil, errors.New("new master password must be at least 12 characters")
	}

	var res *OfflineRecoveryResult
	var slotsToClean []hwunlock.HardwareSlot
	err := s.WithLock(func() error {
		snap, err := s.readSnapshotUnlocked()
		if err != nil {
			return err
		}
		oldRootKey, err := crypto.UnwrapKeyWithAAD(canonicalRec, snap.State.RecoverySlot, recoverySlotAAD(s.vaultID, snap.State.KeyEpoch))
		if err != nil {
			return ErrInvalidCredentials
		}
		defer crypto.ZeroBytes(oldRootKey)

		payload, err := s.decryptPayloadUnlocked(snap, oldRootKey)
		if err != nil {
			return err
		}

		newRootKey, err := crypto.RandomBytes(32)
		if err != nil {
			return err
		}

		stateCopy := snap.State
		stateCopy.KeyEpoch++
		slotsToClean = append([]hwunlock.HardwareSlot(nil), stateCopy.HardwareSlots...)
		var invalidated []string
		for _, hs := range stateCopy.HardwareSlots {
			invalidated = append(invalidated, hs.Label)
		}
		stateCopy.HardwareSlots = nil
		stateCopy.Settings.HighSecurityPerOp = false

		nextRecKey := canonicalRec
		var issuedRecKey string
		if opts.RotateRecoveryKey {
			generated, err := auth.GenerateOfflineRecoveryKey()
			if err != nil {
				crypto.ZeroBytes(newRootKey)
				return err
			}
			issuedRecKey = generated
			nextRecKey = auth.CanonicalOfflineRecoveryKey(generated)
		}

		pwSlot, err := crypto.WrapKeyWithAAD(opts.NewPassword, newRootKey, passwordSlotAAD(s.vaultID, stateCopy.KeyEpoch))
		if err != nil {
			crypto.ZeroBytes(newRootKey)
			return err
		}
		recSlot, err := crypto.WrapKeyWithAAD(nextRecKey, newRootKey, recoverySlotAAD(s.vaultID, stateCopy.KeyEpoch))
		if err != nil {
			crypto.ZeroBytes(newRootKey)
			return err
		}
		stateCopy.PasswordSlot = pwSlot
		stateCopy.RecoverySlot = recSlot
		stateCopy.RecoveryKeyHint = auth.HintRecoveryKey(nextRecKey)
		stateCopy.UpdatedAt = time.Now().UTC()

		var newTOTPSecret, newTOTPURL string
		var newCodes []string
		if opts.ResetTOTP {
			sec, u, err := auth.GenerateTOTPSecret("mygo-gpg", stateCopy.Username)
			if err != nil {
				crypto.ZeroBytes(newRootKey)
				return err
			}
			codes, records, err := auth.GenerateRecoveryCodes()
			if err != nil {
				crypto.ZeroBytes(newRootKey)
				return err
			}
			payload.TOTPSecret = sec
			payload.RecoveryCodes = records
			newTOTPSecret = sec
			newTOTPURL = u
			newCodes = codes
		}

		committed, err := s.commitGenerationUnlocked(snap.Pointer.CommitSeq+1, stateCopy, *payload, newRootKey, true)
		if err != nil {
			crypto.ZeroBytes(newRootKey)
			return err
		}
		res = &OfflineRecoveryResult{
			Snapshot:           committed,
			RootKey:            newRootKey,
			NewRecoveryKey:     issuedRecKey,
			NewTOTPSecret:      newTOTPSecret,
			NewTOTPURL:         newTOTPURL,
			NewRecoveryCodes:   newCodes,
			InvalidatedHWSlots: invalidated,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if reg != nil && len(slotsToClean) > 0 {
		for _, w := range CleanupHardwareSlots(ctx, reg, slotsToClean) {
			res.Snapshot.SyncWarning = appendWarning(res.Snapshot.SyncWarning, w)
		}
	}
	return res, nil
}

type HardwareRecoveryOptions struct {
	SlotID                     string
	ResetPassword              bool
	NewPassword                string
	ResetTOTP                  bool
	RotateRecoveryKey          bool
	ExistingOfflineRecoveryKey string
}

// RecoverWithHardware unlocks the vault via a TrustTierHardware Passkey slot (when allowed by
// vault security policy) and performs either:
//   - Master password reset (ResetPassword or NewPassword != ""): rotates rootKey (keyEpoch++),
//     invalidates old hardware slots, re-wraps NewPassword, re-wraps existing verified offline
//     recovery key or issues a fresh 256-bit offline recovery key, and optionally resets TOTP +
//     recovery codes.
//   - TOTP-only reset (!ResetPassword && NewPassword == "" && ResetTOTP): keeps rootKey, master
//     password, offline recovery key, and hardware slots intact while issuing a fresh TOTP secret +
//     recovery codes (and purging prior generations containing old TOTP/recovery codes).
func (s *Store) RecoverWithHardware(ctx context.Context, reg *hwunlock.Registry, opts HardwareRecoveryOptions) (*OfflineRecoveryResult, error) {
	if reg == nil {
		return nil, errors.New("hardware unlock registry is required")
	}
	wantPasswordReset := opts.ResetPassword || opts.NewPassword != ""
	if !wantPasswordReset && !opts.ResetTOTP {
		return nil, errors.New("specify at least one recovery action (reset password or reset TOTP)")
	}
	if wantPasswordReset && len(opts.NewPassword) < 12 {
		return nil, errors.New("new master password must be at least 12 characters")
	}

	// Step 1: pre-hardware policy & slot check without holding vault.lock across biometric prompt.
	snap, err := s.ReadSnapshot()
	if err != nil {
		return nil, err
	}
	if snap.State.Settings.DisableHardwareRecovery {
		return nil, ErrHardwareRecoveryDisabled
	}

	var matched *hwunlock.HardwareSlot
	var provider hwunlock.Provider
	for i := range snap.State.HardwareSlots {
		slot := snap.State.HardwareSlots[i]
		if opts.SlotID != "" && slot.SlotID != opts.SlotID && !strings.EqualFold(slot.Label, opts.SlotID) {
			continue
		}
		if slot.TrustTier != hwunlock.TrustTierHardware {
			if opts.SlotID != "" {
				return nil, hwunlock.ErrHighSecTierRequired
			}
			continue
		}
		p, pErr := reg.Get(slot.Kind)
		if pErr != nil {
			if opts.SlotID != "" {
				return nil, pErr
			}
			continue
		}
		if p.TrustTier() != hwunlock.TrustTierHardware {
			if opts.SlotID != "" {
				return nil, hwunlock.ErrHighSecTierRequired
			}
			continue
		}
		cp := slot
		matched = &cp
		provider = p
		break
	}
	if matched == nil {
		if opts.SlotID != "" {
			return nil, ErrSlotNotFound
		}
		return nil, hwunlock.ErrHighSecTierRequired
	}

	if hwunlock.IsNonInteractive(ctx) {
		return nil, hwunlock.ErrNonInteractive
	}

	// Step 2: live hardware unlock outside vault.lock.
	promptReason := "Reset mygo-gpg TOTP"
	if wantPasswordReset {
		promptReason = "Recover mygo-gpg vault credentials"
	}
	oldRootKey, err := provider.Unlock(ctx, s.vaultID, snap.State.KeyEpoch, *matched, promptReason)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(oldRootKey)

	// Step 3: atomic mutation under vault.lock.
	var res *OfflineRecoveryResult
	var slotsToClean []hwunlock.HardwareSlot
	err = s.WithLock(func() error {
		latest, encBytes, err := s.readSnapshotAndEncBytesUnlocked()
		if err != nil {
			return err
		}
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		if latest.State.KeyEpoch != snap.State.KeyEpoch {
			return ErrConflict
		}
		if latest.State.Settings.DisableHardwareRecovery {
			return ErrHardwareRecoveryDisabled
		}
		slotStillPresent := false
		wantAAD := hwunlock.SlotAAD(s.vaultID, snap.State.KeyEpoch, *matched)
		for _, curSlot := range latest.State.HardwareSlots {
			if curSlot.SlotID == matched.SlotID &&
				bytes.Equal(hwunlock.SlotAAD(s.vaultID, latest.State.KeyEpoch, curSlot), wantAAD) &&
				curSlot.Salt == matched.Salt {
				if curSlot.TrustTier != hwunlock.TrustTierHardware {
					return hwunlock.ErrHighSecTierRequired
				}
				slotStillPresent = true
				break
			}
		}
		if !slotStillPresent {
			return ErrSlotNotFound
		}

		// Authenticates PayloadAAD (including policy-v5 if tampered) and verifies high-water mark.
		payload, err := s.decryptPayloadFromBytes(latest, encBytes, oldRootKey)
		if err != nil {
			return err
		}

		stateCopy := latest.State
		var outRootKey []byte
		var issuedRecKey string
		var invalidated []string
		var newTOTPSecret, newTOTPURL string
		var newCodes []string
		purgePrior := false

		if wantPasswordReset {
			newRootKey, err := crypto.RandomBytes(32)
			if err != nil {
				return err
			}
			outRootKey = newRootKey
			purgePrior = true

			stateCopy.KeyEpoch++
			slotsToClean = append([]hwunlock.HardwareSlot(nil), stateCopy.HardwareSlots...)
			for _, hs := range stateCopy.HardwareSlots {
				invalidated = append(invalidated, hs.Label)
			}
			stateCopy.HardwareSlots = nil
			stateCopy.Settings.HighSecurityPerOp = false

			pwSlot, err := crypto.WrapKeyWithAAD(opts.NewPassword, newRootKey, passwordSlotAAD(s.vaultID, stateCopy.KeyEpoch))
			if err != nil {
				crypto.ZeroBytes(newRootKey)
				return err
			}
			stateCopy.PasswordSlot = pwSlot

			recSecret := auth.CanonicalOfflineRecoveryKey(opts.ExistingOfflineRecoveryKey)
			if recSecret != "" && !opts.RotateRecoveryKey {
				verifyKey, vErr := crypto.UnwrapKeyWithAAD(recSecret, latest.State.RecoverySlot, recoverySlotAAD(s.vaultID, latest.State.KeyEpoch))
				if vErr != nil || subtle.ConstantTimeCompare(verifyKey, oldRootKey) != 1 {
					crypto.ZeroBytes(verifyKey)
					crypto.ZeroBytes(newRootKey)
					return errors.New("provided offline recovery key does not match current vault")
				}
				crypto.ZeroBytes(verifyKey)
			} else {
				generated, gErr := auth.GenerateOfflineRecoveryKey()
				if gErr != nil {
					crypto.ZeroBytes(newRootKey)
					return gErr
				}
				issuedRecKey = generated
				recSecret = auth.CanonicalOfflineRecoveryKey(generated)
			}
			recSlot, err := crypto.WrapKeyWithAAD(recSecret, newRootKey, recoverySlotAAD(s.vaultID, stateCopy.KeyEpoch))
			if err != nil {
				crypto.ZeroBytes(newRootKey)
				return err
			}
			stateCopy.RecoverySlot = recSlot
			stateCopy.RecoveryKeyHint = auth.HintRecoveryKey(recSecret)
		} else {
			outRootKey = make([]byte, len(oldRootKey))
			copy(outRootKey, oldRootKey)
		}

		if opts.ResetTOTP {
			purgePrior = true
			sec, u, err := auth.GenerateTOTPSecret("mygo-gpg", stateCopy.Username)
			if err != nil {
				crypto.ZeroBytes(outRootKey)
				return err
			}
			codes, records, err := auth.GenerateRecoveryCodes()
			if err != nil {
				crypto.ZeroBytes(outRootKey)
				return err
			}
			payload.TOTPSecret = sec
			payload.RecoveryCodes = records
			newTOTPSecret = sec
			newTOTPURL = u
			newCodes = codes
		}

		if ctx != nil && ctx.Err() != nil {
			crypto.ZeroBytes(outRootKey)
			return ctx.Err()
		}
		stateCopy.UpdatedAt = time.Now().UTC()
		committed, err := s.commitGenerationUnlocked(latest.Pointer.CommitSeq+1, stateCopy, *payload, outRootKey, purgePrior)
		if err != nil {
			crypto.ZeroBytes(outRootKey)
			return err
		}
		res = &OfflineRecoveryResult{
			Snapshot:           committed,
			RootKey:            outRootKey,
			NewRecoveryKey:     issuedRecKey,
			NewTOTPSecret:      newTOTPSecret,
			NewTOTPURL:         newTOTPURL,
			NewRecoveryCodes:   newCodes,
			InvalidatedHWSlots: invalidated,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(slotsToClean) > 0 {
		for _, w := range CleanupHardwareSlots(ctx, reg, slotsToClean) {
			res.Snapshot.SyncWarning = appendWarning(res.Snapshot.SyncWarning, w)
		}
	}
	return res, nil
}

// VerifyOfflineRecoveryKey verifies that offlineKey unwraps the vault's current RecoverySlot.
// The unwrapped root key is immediately zeroed in memory.
func (s *Store) VerifyOfflineRecoveryKey(offlineKey string) error {
	canonical := auth.CanonicalOfflineRecoveryKey(offlineKey)
	if canonical == "" {
		return ErrInvalidCredentials
	}
	return s.WithLock(func() error {
		snap, err := s.readSnapshotUnlocked()
		if err != nil {
			return err
		}
		rootKey, err := crypto.UnwrapKeyWithAAD(canonical, snap.State.RecoverySlot, recoverySlotAAD(s.vaultID, snap.State.KeyEpoch))
		if err != nil {
			return ErrInvalidCredentials
		}
		crypto.ZeroBytes(rootKey)
		return nil
	})
}

// RecoverTOTPWithPassword verifies master password and an unused single-use recovery code,
// consumes the recovery code, and issues a fresh TOTP secret + fresh recovery codes while keeping
// rootKey, master password, offline recovery key, and hardware slots intact.
func (s *Store) RecoverTOTPWithPassword(username, password, recoveryCode string) (*OfflineRecoveryResult, error) {
	return s.RecoverTOTPWithPasswordContext(context.Background(), username, password, recoveryCode)
}

// RecoverTOTPWithPasswordContext behaves like RecoverTOTPWithPassword and honors ctx cancellation
// before committing the rotated TOTP generation. On HighSecurityPerOp vaults it fails closed with
// hwunlock.ErrHighSecTierRequired; hardware-authorized callers must use RecoverTOTPWithPasswordAuthorized.
func (s *Store) RecoverTOTPWithPasswordContext(ctx context.Context, username, password, recoveryCode string) (*OfflineRecoveryResult, error) {
	return s.RecoverTOTPWithPasswordAuthorized(ctx, username, password, recoveryCode, false)
}

// RecoverTOTPWithPasswordAuthorized behaves like RecoverTOTPWithPasswordContext and enforces
// HighSecurityPerOp inside the vault lock: when the vault has HighSecurityPerOp enabled and
// hwAuthorized is false, it returns hwunlock.ErrHighSecTierRequired without verifying or consuming
// the recovery code.
func (s *Store) RecoverTOTPWithPasswordAuthorized(ctx context.Context, username, password, recoveryCode string, hwAuthorized bool) (*OfflineRecoveryResult, error) {
	if strings.TrimSpace(recoveryCode) == "" {
		return nil, ErrInvalidSecondFactor
	}
	var res *OfflineRecoveryResult
	err := s.WithLock(func() error {
		snap, encBytes, err := s.readSnapshotAndEncBytesUnlocked()
		if err != nil {
			return err
		}
		if snap.State.Settings.HighSecurityPerOp && !hwAuthorized {
			return hwunlock.ErrHighSecTierRequired
		}
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		if u := strings.TrimSpace(username); u != "" && subtle.ConstantTimeCompare([]byte(u), []byte(snap.State.Username)) != 1 {
			return ErrInvalidCredentials
		}
		rootKey, err := crypto.UnwrapKeyWithAAD(password, snap.State.PasswordSlot, passwordSlotAAD(s.vaultID, snap.State.KeyEpoch))
		if err != nil {
			return ErrInvalidCredentials
		}
		payload, err := s.decryptPayloadFromBytes(snap, encBytes, rootKey)
		if err != nil {
			crypto.ZeroBytes(rootKey)
			return err
		}
		matched, _, recErr := auth.ConsumeRecoveryCode(payload.RecoveryCodes, recoveryCode)
		if recErr != nil {
			crypto.ZeroBytes(rootKey)
			return recErr
		}
		if !matched {
			crypto.ZeroBytes(rootKey)
			return ErrInvalidSecondFactor
		}

		sec, u, err := auth.GenerateTOTPSecret("mygo-gpg", snap.State.Username)
		if err != nil {
			crypto.ZeroBytes(rootKey)
			return err
		}
		codes, records, err := auth.GenerateRecoveryCodes()
		if err != nil {
			crypto.ZeroBytes(rootKey)
			return err
		}
		payload.TOTPSecret = sec
		payload.RecoveryCodes = records

		if ctx != nil && ctx.Err() != nil {
			crypto.ZeroBytes(rootKey)
			return ctx.Err()
		}
		stateCopy := snap.State
		stateCopy.UpdatedAt = time.Now().UTC()
		committed, err := s.commitGenerationUnlocked(snap.Pointer.CommitSeq+1, stateCopy, *payload, rootKey, true)
		if err != nil {
			crypto.ZeroBytes(rootKey)
			return err
		}
		res = &OfflineRecoveryResult{
			Snapshot:         committed,
			RootKey:          rootKey,
			NewTOTPSecret:    sec,
			NewTOTPURL:       u,
			NewRecoveryCodes: codes,
		}
		return nil
	})
	return res, err
}

// EnrollHardwareSlot binds a new biometric/Passkey device to the current keyEpoch.
func (s *Store) EnrollHardwareSlot(ctx context.Context, registry *hwunlock.Registry, kind hwunlock.SlotKind, label string, rootKey []byte) (*Snapshot, *HardwareSlotSummary, error) {
	label = strings.TrimSpace(label)
	if label == "" {
		label = string(kind)
	}
	provider, err := registry.Get(kind)
	if err != nil {
		return nil, nil, err
	}
	snap, err := s.ReadSnapshot()
	if err != nil {
		return nil, nil, err
	}
	// Perform interactive enrollment outside vault.lock.
	slot, err := provider.Enroll(ctx, s.vaultID, snap.State.KeyEpoch, label, rootKey)
	if err != nil {
		return nil, nil, err
	}
	// Commit under lock, verifying keyEpoch didn't change mid-enrollment.
	var committed *Snapshot
	err = s.WithLock(func() error {
		latest, err := s.readSnapshotUnlocked()
		if err != nil {
			return err
		}
		if latest.State.KeyEpoch != snap.State.KeyEpoch {
			return ErrConflict
		}
		payload, err := s.decryptPayloadUnlocked(latest, rootKey)
		if err != nil {
			return err
		}
		stateCopy := latest.State
		slot.TrustTier = provider.TrustTier()
		stateCopy.HardwareSlots = append(stateCopy.HardwareSlots, *slot)
		stateCopy.UpdatedAt = time.Now().UTC()
		c, err := s.commitGenerationUnlocked(latest.Pointer.CommitSeq+1, stateCopy, *payload, rootKey, false)
		if err != nil {
			return err
		}
		committed = c
		return nil
	})
	if err != nil {
		_ = provider.Remove(ctx, *slot)
		return nil, nil, err
	}
	sum := summarizeHardwareSlot(*slot)
	return committed, &sum, nil
}

// RemoveHardwareSlot removes a bound hardware slot. If compromised is true, callers MUST supply
// currentPassword so rootKey rotates (keyEpoch++), invalidating any cloned/stolen slot blobs.
func (s *Store) RemoveHardwareSlot(ctx context.Context, registry *hwunlock.Registry, slotID string, rootKey []byte, compromised bool, currentPassword string) (*Snapshot, []byte, string, []string, error) {
	var slotsToClean []hwunlock.HardwareSlot
	var outSnap *Snapshot
	var outRootKey []byte
	var newRecoveryKey string
	var invalidated []string

	err := s.WithLock(func() error {
		snap, encBytes, err := s.readSnapshotAndEncBytesUnlocked()
		if err != nil {
			return err
		}
		idx := -1
		var targetSlot hwunlock.HardwareSlot
		for i, sl := range snap.State.HardwareSlots {
			if sl.SlotID == slotID || strings.EqualFold(sl.Label, slotID) {
				idx = i
				targetSlot = sl
				break
			}
		}
		if idx < 0 {
			return ErrSlotNotFound
		}

		if compromised {
			if currentPassword == "" {
				return errors.New("current master password is required to rotate rootKey when removing a compromised hardware slot")
			}
			verifiedRoot, err := crypto.UnwrapKeyWithAAD(currentPassword, snap.State.PasswordSlot, passwordSlotAAD(s.vaultID, snap.State.KeyEpoch))
			if err != nil {
				return ErrInvalidCredentials
			}
			defer crypto.ZeroBytes(verifiedRoot)

			payload, err := s.decryptPayloadFromBytes(snap, encBytes, verifiedRoot)
			if err != nil {
				return err
			}
			freshRoot, err := crypto.RandomBytes(32)
			if err != nil {
				return err
			}
			stateCopy := snap.State
			stateCopy.KeyEpoch++
			// Clean provider credentials for ALL invalidated slots, not just the single selected slot!
			slotsToClean = append([]hwunlock.HardwareSlot(nil), stateCopy.HardwareSlots...)
			for _, sl := range stateCopy.HardwareSlots {
				invalidated = append(invalidated, sl.Label)
			}
			stateCopy.HardwareSlots = nil
			stateCopy.Settings.HighSecurityPerOp = false

			genRec, err := auth.GenerateOfflineRecoveryKey()
			if err != nil {
				crypto.ZeroBytes(freshRoot)
				return err
			}
			pwSlot, err := crypto.WrapKeyWithAAD(currentPassword, freshRoot, passwordSlotAAD(s.vaultID, stateCopy.KeyEpoch))
			if err != nil {
				crypto.ZeroBytes(freshRoot)
				return err
			}
			recSlot, err := crypto.WrapKeyWithAAD(auth.CanonicalOfflineRecoveryKey(genRec), freshRoot, recoverySlotAAD(s.vaultID, stateCopy.KeyEpoch))
			if err != nil {
				crypto.ZeroBytes(freshRoot)
				return err
			}
			stateCopy.PasswordSlot = pwSlot
			stateCopy.RecoverySlot = recSlot
			stateCopy.RecoveryKeyHint = auth.HintRecoveryKey(genRec)
			stateCopy.UpdatedAt = time.Now().UTC()

			c, err := s.commitGenerationUnlocked(snap.Pointer.CommitSeq+1, stateCopy, *payload, freshRoot, true)
			if err != nil {
				crypto.ZeroBytes(freshRoot)
				return err
			}
			outSnap = c
			outRootKey = freshRoot
			newRecoveryKey = genRec
			return nil
		}

		payload, err := s.decryptPayloadFromBytes(snap, encBytes, rootKey)
		if err != nil {
			return err
		}
		stateCopy := snap.State
		remaining := append(append([]hwunlock.HardwareSlot(nil), stateCopy.HardwareSlots[:idx]...), stateCopy.HardwareSlots[idx+1:]...)
		if stateCopy.Settings.HighSecurityPerOp && !hasHardwareTierSlot(remaining, registry) {
			return errors.New("cannot remove the last hardware-tier slot while high-security per-operation confirmation is enabled; disable high-security mode first")
		}
		stateCopy.HardwareSlots = remaining
		stateCopy.UpdatedAt = time.Now().UTC()
		c, err := s.commitGenerationUnlocked(snap.Pointer.CommitSeq+1, stateCopy, *payload, rootKey, true)
		if err != nil {
			return err
		}
		slotsToClean = []hwunlock.HardwareSlot{targetSlot}
		outSnap = c
		return nil
	})
	if err != nil {
		return nil, nil, "", nil, err
	}

	if registry != nil {
		for _, sl := range slotsToClean {
			if p, pErr := registry.Get(sl.Kind); pErr == nil {
				_ = p.Remove(ctx, sl)
			}
		}
	}
	return outSnap, outRootKey, newRecoveryKey, invalidated, nil
}

// RotateRecoveryCodes replaces the 8 single-use recovery codes and optionally rotates the offline recovery key.
func (s *Store) RotateRecoveryCodes(rootKey []byte, rotateOfflineKey bool) (*Snapshot, []string, string, error) {
	codes, records, err := auth.GenerateRecoveryCodes()
	if err != nil {
		return nil, nil, "", err
	}
	var newOffline string
	if rotateOfflineKey {
		newOffline, err = auth.GenerateOfflineRecoveryKey()
		if err != nil {
			return nil, nil, "", err
		}
	}
	snap, _, err := s.mutatePayloadWithOptions(rootKey, 0, nil, true, func(state *State, payload *VaultPayload) error {
		payload.RecoveryCodes = records
		if rotateOfflineKey {
			recSlot, err := crypto.WrapKeyWithAAD(auth.CanonicalOfflineRecoveryKey(newOffline), rootKey, recoverySlotAAD(s.vaultID, state.KeyEpoch))
			if err != nil {
				return err
			}
			state.RecoverySlot = recSlot
			state.RecoveryKeyHint = auth.HintRecoveryKey(newOffline)
		}
		return nil
	})
	return snap, codes, newOffline, err
}

// CommitTOTP commits a pre-generated and user-verified TOTP secret with optimistic commitSeq guard,
// purging prior generations so the superseded TOTP secret is removed immediately.
func (s *Store) CommitTOTP(rootKey []byte, expectedCommitSeq uint64, newSecret, verificationCode string) (*Snapshot, error) {
	if !auth.ValidateTOTP(newSecret, verificationCode) {
		return nil, errors.New("TOTP verification code is invalid")
	}
	snap, _, err := s.mutatePayloadWithOptions(rootKey, expectedCommitSeq, nil, true, func(_ *State, payload *VaultPayload) error {
		payload.TOTPSecret = newSecret
		return nil
	})
	return snap, err
}

// RestoreCommitPolicy controls atomic on-disk preconditions verified under the vault lock
// before committing a restored or migrated generation.
type RestoreCommitPolicy struct {
	ForceOverwrite    bool
	ExpectInitialized bool
	ExpectedKeyEpoch  uint64
	ExpectedCommitSeq uint64
	CheckExpected     bool
}

// ReplaceFromRestore writes a fully-prepared state+payload under rootKey as a new generation
// (used during backup restore or migration). Refuses to overwrite a corrupted existing vault
// (only ErrVaultNotInitialized starts at seq 1) and rejects key_epoch downgrades.
func (s *Store) ReplaceFromRestore(state State, payload VaultPayload, rootKey []byte) (*Snapshot, error) {
	return s.ReplaceFromRestoreWithPolicy(state, payload, rootKey, RestoreCommitPolicy{ForceOverwrite: true})
}

// ReplaceFromRestoreWithPolicy atomically validates policy preconditions under the vault lock
// and writes a fully-prepared state+payload under rootKey as a new generation.
func (s *Store) ReplaceFromRestoreWithPolicy(newState State, payload VaultPayload, rootKey []byte, policy RestoreCommitPolicy) (*Snapshot, error) {
	if newState.KeyEpoch == 0 {
		return nil, errors.New("invalid key_epoch 0 during restore")
	}
	var snap *Snapshot
	err := s.WithLock(func() error {
		if err := os.MkdirAll(s.generationsDir(), 0o700); err != nil {
			return err
		}
		nextSeq := uint64(1)
		purgePrior := false
		existing, rErr := s.readSnapshotUnlocked()
		if rErr == nil {
			if !policy.ForceOverwrite {
				return fmt.Errorf("%w: refusing to overwrite without ForceOverwrite", ErrVaultAlreadyExists)
			}
			if policy.CheckExpected {
				if !policy.ExpectInitialized ||
					existing.State.KeyEpoch != policy.ExpectedKeyEpoch ||
					existing.Pointer.CommitSeq != policy.ExpectedCommitSeq {
					return ErrConflict
				}
			}
			if newState.KeyEpoch < existing.State.KeyEpoch {
				return fmt.Errorf("refusing key_epoch downgrade from %d to %d during restore", existing.State.KeyEpoch, newState.KeyEpoch)
			}
			if newState.KeyEpoch > existing.State.KeyEpoch {
				purgePrior = true
			}
			nextSeq = existing.Pointer.CommitSeq + 1
		} else if errors.Is(rErr, ErrVaultNotInitialized) {
			if policy.CheckExpected && policy.ExpectInitialized {
				return ErrConflict
			}
		} else {
			return fmt.Errorf("cannot safely replace existing vault with unreadable current state: %w", rErr)
		}
		newState.VaultID = s.vaultID
		newState.SchemaVersion = vaultSchemaVersion
		newState.Settings = sanitizeSettings(newState.Settings)
		if newState.Settings.HighSecurityPerOp && !hasHardwareTierSlot(newState.HardwareSlots, nil) {
			newState.Settings.HighSecurityPerOp = false
		}
		newState.UpdatedAt = time.Now().UTC()
		var err error
		snap, err = s.commitGenerationUnlocked(nextSeq, newState, payload, rootKey, purgePrior)
		return err
	})
	return snap, err
}

func appendWarning(cur, msg string) string {
	if msg == "" {
		return cur
	}
	if cur == "" {
		return msg
	}
	return cur + "; " + msg
}

func (s *Store) commitGenerationUnlocked(commitSeq uint64, state State, payload VaultPayload, rootKey []byte, purgePriorEpochs bool) (*Snapshot, error) {
	genName := fmt.Sprintf("gen-%08d", commitSeq)
	genDir := filepath.Join(s.generationsDir(), genName)

	// Guard: NEVER remove a directory that CURRENT already points to!
	hasPrevPtr := false
	prevEpoch := uint64(0)
	if curBytes, err := platform.ReadRegularFileNoSymlink(s.currentPath(), maxStateFileBytes); err == nil {
		var curPtr CurrentPointer
		if json.Unmarshal(curBytes, &curPtr) == nil {
			if curPtr.Generation == genName {
				return nil, fmt.Errorf("refusing to overwrite active CURRENT generation %s", genName)
			}
			hasPrevPtr = true
			prevEpoch = curPtr.KeyEpoch
		}
	}

	now := time.Now().UTC()
	state.SchemaVersion = vaultSchemaVersion
	state.VaultID = s.vaultID
	state.HighWaterRequired = true

	if commitSeq == 1 || !hasPrevPtr || prevEpoch != state.KeyEpoch || state.EpochStartCommitSeq == 0 {
		state.EpochStartCommitSeq = commitSeq
		state.PrevHighWaterSHA256 = ""
		if hasPrevPtr && prevEpoch < state.KeyEpoch {
			oldHWRaw, hwErr := platform.ReadRegularFileNoSymlink(s.highWaterPath(), maxStateFileBytes)
			if hwErr == nil {
				state.PrevHighWaterSHA256 = crypto.SHA256Hex(oldHWRaw)
			} else if !errors.Is(hwErr, os.ErrNotExist) {
				return nil, fmt.Errorf("read prior high-water mark before epoch rotation: %w", hwErr)
			}
		}
	} else if commitSeq > state.EpochStartCommitSeq && state.PrevHighWaterSHA256 != "" {
		// Only clear the prior-epoch high-water anchor once disk highwater.json has actually
		// moved off the old-epoch anchor (so consecutive high-water write failures never brick the vault).
		curHWRaw, hwErr := platform.ReadRegularFileNoSymlink(s.highWaterPath(), maxStateFileBytes)
		if hwErr == nil && crypto.SHA256Hex(curHWRaw) != state.PrevHighWaterSHA256 {
			state.PrevHighWaterSHA256 = ""
		}
	}

	// Build and marshal index.json BEFORE sealing vault.enc so IndexDigest is AEAD-authenticated.
	idx := buildIndex(state, payload, commitSeq, now)
	indexBytes, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return nil, err
	}
	state.IndexDigest = crypto.SHA256Hex(indexBytes)

	// Encrypt vault payload bound to (vaultID, keyEpoch, commitSeq, statePolicyDigest).
	plainPayload, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	aad := vaultPayloadAAD(state, commitSeq)
	box, encErr := crypto.EncryptWithAAD(rootKey, plainPayload, aad)
	crypto.ZeroBytes(plainPayload)
	if encErr != nil {
		return nil, encErr
	}
	vaultEncBytes, err := json.MarshalIndent(box, "", "  ")
	if err != nil {
		return nil, err
	}

	stateBytes, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return nil, err
	}

	manifest := GenerationManifest{
		SchemaVersion: vaultSchemaVersion,
		VaultID:       s.vaultID,
		Generation:    genName,
		CommitSeq:     commitSeq,
		KeyEpoch:      state.KeyEpoch,
		Files: map[string]FileDigest{
			"state.json": {SHA256: crypto.SHA256Hex(stateBytes), Size: int64(len(stateBytes))},
			"vault.enc":  {SHA256: crypto.SHA256Hex(vaultEncBytes), Size: int64(len(vaultEncBytes))},
			"index.json": {SHA256: crypto.SHA256Hex(indexBytes), Size: int64(len(indexBytes))},
		},
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}

	// Enforce reader byte-size limits BEFORE writing generation files or updating CURRENT
	// so an unreadable generation can never be committed.
	if int64(len(vaultEncBytes)) > maxVaultFileBytes {
		return nil, fmt.Errorf("serialized vault.enc exceeds maximum size (%d > %d bytes)", len(vaultEncBytes), maxVaultFileBytes)
	}
	if int64(len(stateBytes)) > maxStateFileBytes {
		return nil, fmt.Errorf("serialized state.json exceeds maximum size (%d > %d bytes)", len(stateBytes), maxStateFileBytes)
	}
	if int64(len(indexBytes)) > maxStateFileBytes {
		return nil, fmt.Errorf("serialized index.json exceeds maximum size (%d > %d bytes)", len(indexBytes), maxStateFileBytes)
	}
	if int64(len(manifestBytes)) > maxStateFileBytes {
		return nil, fmt.Errorf("serialized manifest.json exceeds maximum size (%d > %d bytes)", len(manifestBytes), maxStateFileBytes)
	}

	// Compute high-water HMAC tag BEFORE replacing CURRENT so tag errors abort cleanly pre-commit.
	tag, tagErr := computeHighWaterTag(rootKey, s.vaultID, state.KeyEpoch, commitSeq)
	if tagErr != nil {
		return nil, fmt.Errorf("compute high-water mark tag: %w", tagErr)
	}
	hw := highWaterMark{
		VaultID:   s.vaultID,
		KeyEpoch:  state.KeyEpoch,
		CommitSeq: commitSeq,
		Tag:       tag,
	}

	// If an uncommitted orphan dir with this sequence exists from a previous crash, clear it first.
	if _, statErr := os.Stat(genDir); statErr == nil {
		if err := os.RemoveAll(genDir); err != nil {
			return nil, fmt.Errorf("clean interrupted generation %s: %w", genName, err)
		}
	}
	if err := os.Mkdir(genDir, 0o700); err != nil {
		return nil, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.RemoveAll(genDir)
		}
	}()

	if err := fsutil.WriteSyncedNewFile(filepath.Join(genDir, "state.json"), stateBytes, 0o600); err != nil {
		return nil, err
	}
	if err := fsutil.WriteSyncedNewFile(filepath.Join(genDir, "vault.enc"), vaultEncBytes, 0o600); err != nil {
		return nil, err
	}
	if err := fsutil.WriteSyncedNewFile(filepath.Join(genDir, "index.json"), indexBytes, 0o600); err != nil {
		return nil, err
	}
	if err := fsutil.WriteSyncedNewFile(filepath.Join(genDir, "manifest.json"), manifestBytes, 0o600); err != nil {
		return nil, err
	}
	if err := syncDirFn(genDir); err != nil && !errors.Is(err, platform.ErrDirSyncUnsupported) {
		return nil, err
	}
	if err := syncDirFn(s.generationsDir()); err != nil && !errors.Is(err, platform.ErrDirSyncUnsupported) {
		return nil, err
	}

	ptr := CurrentPointer{
		SchemaVersion: vaultSchemaVersion,
		VaultID:       s.vaultID,
		CommitSeq:     commitSeq,
		KeyEpoch:      state.KeyEpoch,
		Generation:    genName,
		UpdatedAt:     now,
	}

	_, hwStatErr := os.Lstat(s.highWaterPath())
	hwExists := hwStatErr == nil
	var syncWarnStr string

	// On initial commit (or when highwater.json does not yet exist / CURRENT is absent), persist
	// highwater.json BEFORE CURRENT so CURRENT never exists without a required highwater.json.
	if !hwExists || !hasPrevPtr {
		hwWarn, hwErr := writeJSONAtomicFn(s.highWaterPath(), hw, 0o600)
		if hwErr != nil {
			return nil, fmt.Errorf("persist initial high-water mark: %w", hwErr)
		}
		if hwWarn != nil {
			syncWarnStr = appendWarning(syncWarnStr, hwWarn.Error())
		}
	}

	syncWarn, err := writeJSONAtomicFn(s.currentPath(), ptr, 0o600)
	if err != nil {
		return nil, err
	}
	committed = true

	if syncWarn != nil {
		syncWarnStr = appendWarning(syncWarnStr, syncWarn.Error())
	}

	// On subsequent commits where highwater.json already exists, CURRENT is already committed:
	// never discard the committed Snapshot or newly issued credentials if highwater.json update
	// fails; surface the failure via SyncWarning.
	if hwExists && hasPrevPtr {
		if hwWarn, hwErr := writeJSONAtomicFn(s.highWaterPath(), hw, 0o600); hwErr != nil {
			syncWarnStr = appendWarning(syncWarnStr, fmt.Sprintf("persist high-water mark: %v", hwErr))
		} else if hwWarn != nil {
			syncWarnStr = appendWarning(syncWarnStr, hwWarn.Error())
		}
	}

	// Only prune prior generations when directory fsync succeeded or is natively unsupported on the
	// host OS (e.g. unprivileged Windows NTFS where ReplaceFileAtomic already uses MOVEFILE_WRITE_THROUGH).
	// On a genuine OS directory fsync failure, defer pruning so a crash cannot leave an unsynced
	// CURRENT pointing to a deleted generation.
	if syncWarn == nil || errors.Is(syncWarn, platform.ErrDirSyncUnsupported) {
		s.pruneOldGenerationsUnlocked(genName, purgePriorEpochs)
	} else {
		syncWarnStr = appendWarning(syncWarnStr, "deferred pruning prior generations because directory fsync failed")
	}

	return &Snapshot{
		Pointer:     ptr,
		State:       state,
		Index:       idx,
		GenDir:      genDir,
		SyncWarning: syncWarnStr,
	}, nil
}

func (s *Store) pruneOldGenerationsUnlocked(currentGen string, purgeAllPrior bool) {
	entries, err := os.ReadDir(s.generationsDir())
	if err != nil {
		return
	}
	var gens []string
	for _, e := range entries {
		if e.IsDir() && generationNamePattern.MatchString(e.Name()) {
			gens = append(gens, e.Name())
		}
	}
	sort.Slice(gens, func(i, j int) bool {
		si, oki := parseGenSeq(gens[i])
		sj, okj := parseGenSeq(gens[j])
		if oki && okj && si != sj {
			return si < sj
		}
		return gens[i] < gens[j]
	})
	var toDelete []string
	if purgeAllPrior {
		toDelete = gens
	} else {
		if len(gens) <= keepOldGenerations {
			return
		}
		toDelete = gens[:len(gens)-keepOldGenerations]
	}
	for _, g := range toDelete {
		if g == currentGen {
			continue
		}
		_ = os.RemoveAll(filepath.Join(s.generationsDir(), g))
	}
}

func parseGenSeq(name string) (uint64, bool) {
	if !strings.HasPrefix(name, "gen-") {
		return 0, false
	}
	seq, err := strconv.ParseUint(strings.TrimPrefix(name, "gen-"), 10, 64)
	if err != nil {
		return 0, false
	}
	return seq, true
}

func buildIndex(state State, payload VaultPayload, commitSeq uint64, now time.Time) VaultIndex {
	warnDays := state.Settings.ExpiryWarnDays
	if warnDays <= 0 {
		warnDays = defaultExpiryWarnDays
	}
	keys := make([]pgp.KeySummary, 0, len(payload.Keys))
	for _, rec := range payload.Keys {
		entity, err := pgp.DecodeRecordPublic(rec)
		if err != nil {
			continue
		}
		keys = append(keys, pgp.SummarizeEntity(entity, rec, now, warnDays))
	}
	hwSummaries := make([]HardwareSlotSummary, 0, len(state.HardwareSlots))
	for _, sl := range state.HardwareSlots {
		hwSummaries = append(hwSummaries, summarizeHardwareSlot(sl))
	}
	return VaultIndex{
		SchemaVersion:       vaultSchemaVersion,
		VaultID:             state.VaultID,
		Username:            state.Username,
		CommitSeq:           commitSeq,
		KeyEpoch:            state.KeyEpoch,
		Settings:            state.Settings,
		DefaultSigningKey:   payload.DefaultSigningKey,
		RecoveryKeyHint:     state.RecoveryKeyHint,
		UnusedRecoveryCodes: countUnusedRecoveryCodes(payload.RecoveryCodes),
		HardwareSlots:       hwSummaries,
		Keys:                keys,
		UpdatedAt:           now,
	}
}

func summarizeHardwareSlot(sl hwunlock.HardwareSlot) HardwareSlotSummary {
	return HardwareSlotSummary{
		SlotID:    sl.SlotID,
		Label:     sl.Label,
		Kind:      sl.Kind,
		TrustTier: sl.TrustTier,
		CreatedAt: sl.CreatedAt,
	}
}

func hasHardwareTierSlot(slots []hwunlock.HardwareSlot, registry *hwunlock.Registry) bool {
	for _, sl := range slots {
		if sl.TrustTier != hwunlock.TrustTierHardware {
			continue
		}
		if registry != nil {
			p, err := registry.Get(sl.Kind)
			if err != nil || p.TrustTier() != hwunlock.TrustTierHardware {
				continue
			}
		}
		return true
	}
	return false
}

func countUnusedRecoveryCodes(records []auth.RecoveryCodeRecord) int {
	n := 0
	for _, r := range records {
		if r.UsedAt == nil {
			n++
		}
	}
	return n
}

func sanitizeSettings(in VaultSettings) VaultSettings {
	if in.AutoLockMinutes < 0 {
		in.AutoLockMinutes = 0
	}
	if in.AutoLockMinutes > 1440 {
		in.AutoLockMinutes = 1440
	}
	if in.ClipboardClearSeconds <= 0 {
		in.ClipboardClearSeconds = defaultClipClearSecs
	}
	if in.ClipboardClearSeconds > 600 {
		in.ClipboardClearSeconds = 600
	}
	if in.ExpiryWarnDays <= 0 {
		in.ExpiryWarnDays = defaultExpiryWarnDays
	}
	if in.ExpiryWarnDays > 365 {
		in.ExpiryWarnDays = 365
	}
	if in.Language != "" && in.Language != "zh-CN" && in.Language != "en-US" {
		in.Language = ""
	}
	return in
}
