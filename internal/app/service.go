package app

import (
	"context"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/web-casa/mygo-gpg/internal/audit"
	"github.com/web-casa/mygo-gpg/internal/auth"
	"github.com/web-casa/mygo-gpg/internal/backup"
	"github.com/web-casa/mygo-gpg/internal/buildinfo"
	"github.com/web-casa/mygo-gpg/internal/crypto"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

var (
	ErrVaultLocked = errors.New("vault is locked; unlock first")
)

type Status struct {
	DataDir            string                     `json:"data_dir"`
	Profile            *vault.VaultProfile        `json:"profile,omitempty"`
	Initialized        bool                       `json:"initialized"`
	Unlocked           bool                       `json:"unlocked"`
	HighSecurityPerOp  bool                       `json:"high_security_per_op"`
	RootKeyCachedInRAM bool                       `json:"root_key_cached_in_ram"`
	AutoLockRemaining  int                        `json:"auto_lock_remaining_seconds,omitempty"`
	Index              *vault.VaultIndex          `json:"index,omitempty"`
	HardwareCaps       []hwunlock.Capability      `json:"hardware_capabilities,omitempty"`
}

type SessionMeta struct {
	Intent        string
	IntentDisplay string // "os_biometric_dialog", "app_ui_only", "cli_stderr", "none", or "session_cached"
}

type snapshotExpectation struct {
	path   string
	sha256 string
}

type preparedHighSec struct {
	promptReason string
	verify       []snapshotExpectation
	cleanup      func()
}

type highSecPreparer func(store *vault.Store) (preparedHighSec, error)

type Service struct {
	profiles   *vault.ProfileStore
	hwRegistry *hwunlock.Registry

	mu             sync.Mutex
	sessionGen     uint64 // Monotonic generation incremented on Lock() / SelectProfile() to reject stale concurrent activations
	activeProfile  *vault.VaultProfile
	activeStore    *vault.Store
	unlocked       bool
	highSecMode    bool
	highSecSlotID  string
	rootKey        []byte               // ALWAYS nil when locked OR when highSecMode == true!
	authSettings   *vault.VaultSettings // Authenticated from vault.State.Settings on unlock/refresh
	index          *vault.VaultIndex
	lastActivity   time.Time
	intentObserver func(intent string)
	intentChannel  string

	intentMu    sync.Mutex
	intentToken uint64

	intentSnapMu    sync.Mutex
	activeSnapshots map[string]struct{}
}

func NewService(dataDir string, hwRegistry *hwunlock.Registry) (*Service, error) {
	ps, err := vault.NewProfileStore(dataDir)
	if err != nil {
		return nil, err
	}
	if hwRegistry == nil {
		hwRegistry = hwunlock.NewRegistry()
	}
	svc := &Service{
		profiles:        ps,
		hwRegistry:      hwRegistry,
		activeSnapshots: make(map[string]struct{}),
	}
	// Select default profile if one already exists (without creating files eagerly).
	if prof, err := ps.Resolve(""); err == nil && prof != nil {
		_ = svc.SelectProfile(prof.ID)
	}
	svc.sweepStaleIntentSnapshots()
	return svc, nil
}

func (s *Service) DataDir() string {
	return s.profiles.DataDir()
}

func (s *Service) HWRegistry() *hwunlock.Registry {
	return s.hwRegistry
}

// SetFIDO2PINProvider registers an interactive PIN callback for PIN-only CTAP2 FIDO2 devices.
func (s *Service) SetFIDO2PINProvider(fn hwunlock.FIDO2PINProvider) {
	if s.hwRegistry != nil {
		s.hwRegistry.SetFIDO2PINProvider(fn)
	}
}

// SetIntentObserver registers a callback notified with the current operation intent string
// while a high-security operation awaits hardware confirmation (cleared to "" when finished).
func (s *Service) SetIntentObserver(fn func(intent string)) {
	s.SetIntentObserverWithChannel("app_ui_only", fn)
}

// SetIntentObserverWithChannel registers a callback and records the honest display channel
// (e.g. "app_ui_only" for desktop UI, "cli_stderr" for CLI) in audit logs when the hardware
// prompt itself cannot show the operation reason.
func (s *Service) SetIntentObserverWithChannel(channel string, fn func(intent string)) {
	s.mu.Lock()
	s.intentObserver = fn
	if fn == nil {
		s.intentChannel = ""
	} else {
		s.intentChannel = strings.TrimSpace(channel)
	}
	s.mu.Unlock()
}

func (s *Service) intentDisplayForKind(kind hwunlock.SlotKind, hasSlot bool) string {
	s.mu.Lock()
	ch := s.intentChannel
	s.mu.Unlock()
	if !hasSlot {
		return intentDisplayForSlot(nil, s.hwRegistry, ch)
	}
	return intentDisplayForSlot(&hwunlock.HardwareSlot{Kind: kind}, s.hwRegistry, ch)
}

func (s *Service) notifyIntent(intent string) {
	s.mu.Lock()
	fn := s.intentObserver
	s.mu.Unlock()
	if fn != nil {
		fn(intent)
	}
}

func (s *Service) beginIntent(intent string) uint64 {
	s.intentMu.Lock()
	defer s.intentMu.Unlock()
	s.intentToken++
	tok := s.intentToken
	s.notifyIntent(intent)
	return tok
}

func (s *Service) endIntent(token uint64) {
	s.intentMu.Lock()
	defer s.intentMu.Unlock()
	if s.intentToken != token {
		return
	}
	s.notifyIntent("")
}

func (s *Service) effectiveKeyHint(keyQuery string) string {
	if q := strings.TrimSpace(keyQuery); q != "" {
		return q
	}
	s.mu.Lock()
	store := s.activeStore
	var cached string
	if s.index != nil {
		cached = s.index.DefaultSigningKey
	}
	s.mu.Unlock()
	if store != nil {
		if snap, err := store.ReadSnapshot(); err == nil && snap.Index.DefaultSigningKey != "" {
			return snap.Index.DefaultSigningKey
		}
	}
	return cached
}

func (s *Service) auditSnapshotErrorWithStore(store *vault.Store, action, intent string, err error) {
	s.mu.Lock()
	account := ""
	if s.activeStore == store && s.index != nil {
		account = s.index.Username
	}
	s.mu.Unlock()
	if store == nil {
		return
	}
	if account == "" {
		if snap, sErr := store.ReadSnapshot(); sErr == nil {
			account = snap.State.Username
		}
	}
	details := map[string]string{"error": err.Error()}
	if intent != "" {
		details["intent"] = intent
	}
	s.auditLog(store, account, action, "error", details)
}

// HasRootKeyInMemory reports whether raw rootKey material is currently resident in memory.
// Must ALWAYS be false when locked or when High-Security Per-Operation mode is enabled.
func (s *Service) HasRootKeyInMemory() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.rootKey) > 0
}

// ---- Multi-Vault Profile Management ----

func (s *Service) ListProfiles() (*vault.ProfilesIndex, error) {
	return s.profiles.List()
}

func (s *Service) CreateProfile(name, icon, color string, makeDefault bool) (*vault.VaultProfile, error) {
	prof, err := s.profiles.Create(name, icon, color, makeDefault)
	if err != nil {
		return nil, err
	}
	return prof, nil
}

func (s *Service) RenameProfile(idOrName, newName, icon, color string) (*vault.VaultProfile, error) {
	prof, err := s.profiles.Rename(idOrName, newName, icon, color)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	if s.activeProfile != nil && s.activeProfile.ID == prof.ID {
		cp := *prof
		s.activeProfile = &cp
	}
	s.mu.Unlock()
	return prof, nil
}

func (s *Service) SetDefaultProfile(idOrName string) (*vault.VaultProfile, error) {
	return s.profiles.SetDefault(idOrName)
}

type DeleteProfileAuth struct {
	Password       string
	UseHardware    bool
	HardwareSlotID string
}

type ProfileDeletePolicy struct {
	Initialized       bool `json:"initialized"`
	HighSecurityPerOp bool `json:"high_security_per_op"`
	HasHardwareSlots  bool `json:"has_hardware_slots"`
}

func (s *Service) InspectProfileDeletePolicy(idOrName string) (*ProfileDeletePolicy, error) {
	prof, err := s.profiles.Resolve(idOrName)
	if err != nil {
		return nil, err
	}
	vdir, err := s.profiles.VaultDir(prof.ID)
	if err != nil {
		return nil, err
	}
	targetStore, err := vault.NewStore(prof.ID, vdir)
	if err != nil {
		return nil, err
	}
	if !targetStore.Initialized() {
		return &ProfileDeletePolicy{Initialized: false}, nil
	}
	snap, err := targetStore.ReadSnapshot()
	if err != nil {
		return nil, err
	}
	return &ProfileDeletePolicy{
		Initialized:       true,
		HighSecurityPerOp: snap.State.Settings.HighSecurityPerOp,
		HasHardwareSlots:  len(snap.State.HardwareSlots) > 0,
	}, nil
}

func (s *Service) DeleteProfile(ctx context.Context, idOrName string, authOpts DeleteProfileAuth) (*vault.VaultProfile, error) {
	prof, err := s.profiles.Resolve(idOrName)
	if err != nil {
		return nil, err
	}
	vdir, err := s.profiles.VaultDir(prof.ID)
	if err != nil {
		return nil, err
	}
	targetStore, err := vault.NewStore(prof.ID, vdir)
	if err != nil {
		return nil, err
	}

	initialized := targetStore.Initialized()
	account := ""
	highSec := false
	if initialized {
		snap, err := targetStore.ReadSnapshot()
		if err != nil {
			return nil, err
		}
		if ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		account = snap.State.Username
		highSec = snap.State.Settings.HighSecurityPerOp
		delIntent := formatOpIntent("Delete vault profile", prof.Name, "", "")
		delIntentDisplay := "session_cached"
		if highSec {
			if !authOpts.UseHardware && strings.TrimSpace(authOpts.HardwareSlotID) == "" {
				s.auditLog(targetStore, account, "profile.delete", "error", map[string]string{"name": prof.Name, "intent": delIntent, "error": hwunlock.ErrHighSecTierRequired.Error()})
				return nil, hwunlock.ErrHighSecTierRequired
			}
			tok := s.beginIntent(delIntent)
			hwRes, hwErr := targetStore.UnlockWithHardware(ctx, s.hwRegistry, authOpts.HardwareSlotID, delIntent, true)
			s.endIntent(tok)
			if hwErr != nil {
				s.auditLog(targetStore, account, "profile.delete", "error", map[string]string{"name": prof.Name, "intent": delIntent, "error": hwErr.Error()})
				return nil, hwErr
			}
			if hwRes.UsedHardwareSlot != nil {
				delIntentDisplay = s.intentDisplayForKind(hwRes.UsedHardwareSlot.Kind, true)
			} else {
				delIntentDisplay = s.intentDisplayForKind("", false)
			}
			crypto.ZeroBytes(hwRes.RootKey)
			hwRes.RootKey = nil
			hwRes.Payload = nil
		} else if authOpts.UseHardware {
			tok := s.beginIntent(delIntent)
			hwRes, hwErr := targetStore.UnlockWithHardware(ctx, s.hwRegistry, authOpts.HardwareSlotID, delIntent, false)
			s.endIntent(tok)
			if hwErr != nil {
				s.auditLog(targetStore, account, "profile.delete", "error", map[string]string{"name": prof.Name, "intent": delIntent, "error": hwErr.Error()})
				return nil, hwErr
			}
			if hwRes.UsedHardwareSlot != nil {
				delIntentDisplay = s.intentDisplayForKind(hwRes.UsedHardwareSlot.Kind, true)
			} else {
				delIntentDisplay = s.intentDisplayForKind("", false)
			}
			crypto.ZeroBytes(hwRes.RootKey)
			hwRes.RootKey = nil
			hwRes.Payload = nil
		} else {
			if authOpts.Password == "" {
				s.auditLog(targetStore, account, "profile.delete", "error", map[string]string{"name": prof.Name, "error": "master password required"})
				return nil, fmt.Errorf("master password is required to delete initialized vault: %w", vault.ErrInvalidCredentials)
			}
			aad := crypto.BuildAAD("mygogpg", "v1", "slot", prof.ID, "password", strconv.FormatUint(snap.State.KeyEpoch, 10))
			rk, uErr := crypto.UnwrapKeyWithAAD(authOpts.Password, snap.State.PasswordSlot, aad)
			if uErr != nil {
				s.auditLog(targetStore, account, "profile.delete", "error", map[string]string{"name": prof.Name, "error": vault.ErrInvalidCredentials.Error()})
				return nil, vault.ErrInvalidCredentials
			}
			_, _, decErr := targetStore.DecryptPayload(rk)
			crypto.ZeroBytes(rk)
			if decErr != nil {
				s.auditLog(targetStore, account, "profile.delete", "error", map[string]string{"name": prof.Name, "error": decErr.Error()})
				return nil, decErr
			}
		}
		if ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if len(snap.State.HardwareSlots) > 0 {
			_ = vault.CleanupHardwareSlots(ctx, s.hwRegistry, snap.State.HardwareSlots)
		}
		_ = audit.New(filepath.Join(s.profiles.DataDir(), "profiles-audit.log")).Append(
			prof.ID, account, "profile.delete", "ok",
			map[string]string{
				"name":           prof.Name,
				"initialized":    fmt.Sprintf("%t", initialized),
				"high_sec":       fmt.Sprintf("%t", highSec),
				"intent":         delIntent,
				"intent_display": delIntentDisplay,
			},
		)
	} else {
		_ = audit.New(filepath.Join(s.profiles.DataDir(), "profiles-audit.log")).Append(
			prof.ID, account, "profile.delete", "ok",
			map[string]string{
				"name":        prof.Name,
				"initialized": "false",
				"high_sec":    "false",
			},
		)
	}

	s.mu.Lock()
	if s.activeProfile != nil && s.activeProfile.ID == prof.ID {
		s.lockLocked()
		s.activeProfile = nil
		s.activeStore = nil
	}
	s.mu.Unlock()
	return s.profiles.Delete(prof.ID)
}

func (s *Service) SelectProfile(idOrName string) error {
	prof, err := s.profiles.Resolve(idOrName)
	if err != nil {
		return err
	}
	vdir, err := s.profiles.VaultDir(prof.ID)
	if err != nil {
		return err
	}
	store, err := vault.NewStore(prof.ID, vdir)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.lockLocked()
	cp := *prof
	s.activeProfile = &cp
	s.activeStore = store
	if snap, err := store.ReadSnapshot(); err == nil {
		idxCopy := snap.Index
		s.index = &idxCopy
	}
	s.mu.Unlock()
	s.sweepStaleIntentSnapshots()
	return nil
}

func (s *Service) ensureActiveStoreLocked() (*vault.VaultProfile, *vault.Store, error) {
	if s.activeStore != nil && s.activeProfile != nil {
		return s.activeProfile, s.activeStore, nil
	}
	prof, err := s.profiles.EnsureDefault()
	if err != nil {
		return nil, nil, err
	}
	vdir, err := s.profiles.VaultDir(prof.ID)
	if err != nil {
		return nil, nil, err
	}
	store, err := vault.NewStore(prof.ID, vdir)
	if err != nil {
		return nil, nil, err
	}
	cp := *prof
	s.activeProfile = &cp
	s.activeStore = store
	return s.activeProfile, s.activeStore, nil
}

// ---- Session Locking & Status ----

func (s *Service) Lock() {
	s.mu.Lock()
	s.lockLocked()
	s.mu.Unlock()
	s.sweepStaleIntentSnapshots()
}

func (s *Service) lockLocked() {
	s.sessionGen++
	if len(s.rootKey) > 0 {
		crypto.ZeroBytes(s.rootKey)
		s.rootKey = nil
	}
	s.unlocked = false
	s.highSecMode = false
	s.highSecSlotID = ""
	s.authSettings = nil
	s.index = nil
	s.lastActivity = time.Time{}
}

func (s *Service) isSessionExpiredLocked() bool {
	if !s.unlocked || s.authSettings == nil {
		return false
	}
	mins := s.authSettings.AutoLockMinutes
	if mins <= 0 {
		return false
	}
	return time.Since(s.lastActivity) > time.Duration(mins)*time.Minute
}

func (s *Service) Status() (*Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.isSessionExpiredLocked() {
		s.lockLocked()
	}

	st := &Status{
		DataDir:            s.profiles.DataDir(),
		Unlocked:           s.unlocked,
		HighSecurityPerOp:  s.highSecMode,
		RootKeyCachedInRAM: len(s.rootKey) > 0,
		HardwareCaps:       s.hwRegistry.Capabilities(),
	}
	if s.activeProfile != nil {
		cp := *s.activeProfile
		st.Profile = &cp
	}
	if s.activeStore != nil {
		st.Initialized = s.activeStore.Initialized()
		if st.Initialized {
			if snap, err := s.activeStore.ReadSnapshot(); err == nil {
				idxCopy := snap.Index
				s.index = &idxCopy
				st.Index = &idxCopy
				st.HighSecurityPerOp = snap.State.Settings.HighSecurityPerOp
				// Cross-process high-security policy check: wipe cached RAM rootKey immediately if enabled externally.
				if snap.State.Settings.HighSecurityPerOp {
					if len(s.rootKey) > 0 {
						crypto.ZeroBytes(s.rootKey)
						s.rootKey = nil
					}
					s.highSecMode = true
					st.RootKeyCachedInRAM = false
				} else if s.highSecMode && !s.unlocked {
					s.highSecMode = false
					s.highSecSlotID = ""
				}
				if s.unlocked && s.authSettings != nil && s.authSettings.AutoLockMinutes > 0 {
					rem := time.Duration(s.authSettings.AutoLockMinutes)*time.Minute - time.Since(s.lastActivity)
					if rem > 0 {
						secs := int(math.Ceil(rem.Seconds()))
						if secs < 1 {
							secs = 1
						}
						st.AutoLockRemaining = secs
					}
				}
			}
		}
	}
	return st, nil
}

func (s *Service) auditLog(store *vault.Store, account, action, status string, details map[string]string) {
	if store == nil {
		return
	}
	_ = audit.New(store.AuditPath()).Append(store.VaultID(), account, action, status, details)
}

// ---- Vault Initialization & Authentication ----

func (s *Service) InitVault(ctx context.Context, opts vault.InitOptions) (*vault.InitResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	s.mu.Lock()
	_, store, err := s.ensureActiveStoreLocked()
	gen := s.sessionGen
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}

	res, err := store.Init(opts)
	if err != nil {
		s.auditLog(store, opts.Username, "vault.init", "error", map[string]string{"error": err.Error()})
		return nil, err
	}
	defer func() {
		crypto.ZeroBytes(res.RootKey)
		res.RootKey = nil
	}()

	s.mu.Lock()
	if s.sessionGen == gen && s.activeStore == store {
		s.lockLocked()
		s.unlocked = true
		s.highSecMode = false
		s.rootKey = make([]byte, len(res.RootKey))
		copy(s.rootKey, res.RootKey)
		setCopy := res.Snapshot.State.Settings
		s.authSettings = &setCopy
		idxCopy := res.Snapshot.Index
		s.index = &idxCopy
		s.lastActivity = time.Now().UTC()
	}
	s.mu.Unlock()

	s.auditLog(store, res.Snapshot.State.Username, "vault.init", "ok", map[string]string{"keys": fmt.Sprintf("%d", len(opts.InitialKeys))})
	return res, nil
}

func (s *Service) UnlockPassword(username, password, secondFactor string) (*vault.UnlockResult, error) {
	s.mu.Lock()
	_, store, err := s.ensureActiveStoreLocked()
	gen := s.sessionGen
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}

	res, err := store.UnlockWithPassword(username, password, secondFactor)
	if err != nil {
		s.auditLog(store, username, "vault.unlock.password", "error", map[string]string{"error": err.Error()})
		return nil, err
	}
	defer func() {
		crypto.ZeroBytes(res.RootKey)
		res.RootKey = nil
		res.Payload = nil
	}()

	if !s.activateSessionIfCurrent(gen, store, res, "") {
		return nil, vault.ErrConflict
	}

	details := map[string]string{"high_sec": fmt.Sprintf("%t", res.Snapshot.State.Settings.HighSecurityPerOp)}
	if res.UsedRecoveryCode {
		details["used_recovery_code"] = "true"
		details["remaining_codes"] = fmt.Sprintf("%d", res.RemainingCodes)
	}
	s.auditLog(store, res.Snapshot.State.Username, "vault.unlock.password", "ok", details)
	return res, nil
}

func (s *Service) UnlockHardware(ctx context.Context, slotID, promptReason string) (*vault.UnlockResult, error) {
	s.mu.Lock()
	_, store, err := s.ensureActiveStoreLocked()
	gen := s.sessionGen
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if promptReason == "" {
		promptReason = "Unlock mygo-gpg Vault"
	}

	snap, err := store.ReadSnapshot()
	if err != nil {
		return nil, err
	}
	requireHW := snap.State.Settings.HighSecurityPerOp

	res, err := store.UnlockWithHardware(ctx, s.hwRegistry, slotID, promptReason, requireHW)
	if err != nil {
		s.auditLog(store, snap.State.Username, "vault.unlock.hardware", "error", map[string]string{"error": err.Error()})
		return nil, err
	}
	defer func() {
		crypto.ZeroBytes(res.RootKey)
		res.RootKey = nil
		res.Payload = nil
	}()

	usedSlotID := ""
	if res.UsedHardwareSlot != nil {
		usedSlotID = res.UsedHardwareSlot.SlotID
	}
	if !s.activateSessionIfCurrent(gen, store, res, usedSlotID) {
		return nil, vault.ErrConflict
	}

	s.auditLog(store, res.Snapshot.State.Username, "vault.unlock.hardware", "ok", map[string]string{
		"slot":     usedSlotID,
		"high_sec": fmt.Sprintf("%t", res.Snapshot.State.Settings.HighSecurityPerOp),
	})
	return res, nil
}

func (s *Service) activateSessionIfCurrent(expectedGen uint64, expectedStore *vault.Store, res *vault.UnlockResult, preferredHWSlotID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sessionGen != expectedGen || s.activeStore != expectedStore {
		return false
	}
	s.lockLocked()
	s.unlocked = true
	setCopy := res.Snapshot.State.Settings
	s.authSettings = &setCopy
	idxCopy := res.Snapshot.Index
	s.index = &idxCopy
	s.lastActivity = time.Now().UTC()

	// CRITICAL SECURITY INVARIANT:
	// Under High-Security Per-Operation confirmation, rootKey is NEVER retained in RAM!
	if res.Snapshot.State.Settings.HighSecurityPerOp {
		s.highSecMode = true
		s.highSecSlotID = preferredHWSlotID
		s.rootKey = nil
		return true
	}
	s.highSecMode = false
	s.rootKey = make([]byte, len(res.RootKey))
	copy(s.rootKey, res.RootKey)
	return true
}

// withSensitiveSession executes fn with a live rootKey + decrypted VaultPayload.
// In High-Security Per-Operation mode, it prompts a TrustTierHardware device on EVERY call
// and immediately zeros the ephemeral rootKey on return.
func (s *Service) withSensitiveSession(ctx context.Context, promptReason string, fn func(store *vault.Store, rootKey []byte, snap *vault.Snapshot, payload *vault.VaultPayload) error) error {
	return s.withSensitiveSessionEx(ctx, promptReason, func(store *vault.Store, rootKey []byte, snap *vault.Snapshot, payload *vault.VaultPayload, _ SessionMeta) error {
		return fn(store, rootKey, snap, payload)
	})
}

func (s *Service) withSensitiveSessionEx(ctx context.Context, promptReason string, fn func(store *vault.Store, rootKey []byte, snap *vault.Snapshot, payload *vault.VaultPayload, meta SessionMeta) error) error {
	return s.withSensitiveSessionPrepared(ctx, promptReason, nil, fn)
}

func (s *Service) withSensitiveSessionPrepared(ctx context.Context, promptReason string, prepareHighSec highSecPreparer, fn func(store *vault.Store, rootKey []byte, snap *vault.Snapshot, payload *vault.VaultPayload, meta SessionMeta) error) error {
	s.mu.Lock()
	if !s.unlocked || s.activeStore == nil {
		s.mu.Unlock()
		return ErrVaultLocked
	}
	if s.isSessionExpiredLocked() {
		s.lockLocked()
		s.mu.Unlock()
		return ErrVaultLocked
	}
	store := s.activeStore
	gen := s.sessionGen
	highSec := s.highSecMode
	hwSlotID := s.highSecSlotID
	var rkCopy []byte
	if !highSec {
		if len(s.rootKey) == 0 {
			s.lockLocked()
			s.mu.Unlock()
			return ErrVaultLocked
		}
		rkCopy = make([]byte, len(s.rootKey))
		copy(rkCopy, s.rootKey)
	}
	s.mu.Unlock()

	var snap *vault.Snapshot
	var payload *vault.VaultPayload
	meta := SessionMeta{
		Intent:        promptReason,
		IntentDisplay: "session_cached",
	}
	if !highSec {
		var err error
		snap, payload, err = store.DecryptPayload(rkCopy)
		if err != nil {
			crypto.ZeroBytes(rkCopy)
			return err
		}
		// Re-check session validity, expiration, and caller cancellation right after DecryptPayload
		// and before executing fn (or upgrading to per-op hardware unlock).
		s.mu.Lock()
		expired := s.unlocked && s.sessionGen == gen && s.activeStore == store && s.isSessionExpiredLocked()
		if expired {
			s.lockLocked()
		}
		stillValid := s.unlocked && s.sessionGen == gen && s.activeStore == store && !expired
		// Cross-process high-security upgrade check BEFORE executing fn:
		// If another process enabled HighSecurityPerOp on disk, wipe RAM rootKey immediately
		// and fall through to mandatory snapshot preparation + per-operation hardware unlock!
		if stillValid && snap.State.Settings.HighSecurityPerOp {
			crypto.ZeroBytes(s.rootKey)
			s.rootKey = nil
			s.highSecMode = true
		}
		s.mu.Unlock()
		if ctx != nil && ctx.Err() != nil {
			crypto.ZeroBytes(rkCopy)
			return ctx.Err()
		}
		if !stillValid {
			crypto.ZeroBytes(rkCopy)
			return ErrVaultLocked
		}
		if snap.State.Settings.HighSecurityPerOp {
			crypto.ZeroBytes(rkCopy)
			rkCopy = nil
			highSec = true
		}
	}
	if highSec {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		var verifyList []snapshotExpectation
		if prepareHighSec != nil {
			prep, err := prepareHighSec(store)
			if err != nil {
				return err
			}
			if prep.cleanup != nil {
				defer prep.cleanup()
			}
			if strings.TrimSpace(prep.promptReason) != "" {
				promptReason = prep.promptReason
			}
			verifyList = prep.verify
		}
		if promptReason == "" {
			promptReason = "Authorize sensitive mygo-gpg operation"
		}
		meta.Intent = promptReason
		tok := s.beginIntent(promptReason)
		defer s.endIntent(tok)
		unlockRes, err := store.UnlockWithHardware(ctx, s.hwRegistry, hwSlotID, promptReason, true)
		if err != nil {
			return err
		}
		defer func() {
			crypto.ZeroBytes(unlockRes.RootKey)
			unlockRes.RootKey = nil
			unlockRes.Payload = nil
		}()
		for _, exp := range verifyList {
			if vErr := verifyFileSHA256(exp.path, exp.sha256); vErr != nil {
				return fmt.Errorf("high-security snapshot integrity check failed: %w", vErr)
			}
		}
		if unlockRes.UsedHardwareSlot != nil {
			meta.IntentDisplay = s.intentDisplayForKind(unlockRes.UsedHardwareSlot.Kind, true)
		} else {
			meta.IntentDisplay = s.intentDisplayForKind("", false)
		}
		rkCopy = unlockRes.RootKey
		snap = unlockRes.Snapshot
		payload = unlockRes.Payload

		// Verify session was not locked or switched while waiting for interactive hardware confirmation!
		s.mu.Lock()
		stillValid := s.unlocked && s.sessionGen == gen && s.activeStore == store
		s.mu.Unlock()
		if !stillValid {
			crypto.ZeroBytes(rkCopy)
			return vault.ErrConflict
		}
	}
	defer crypto.ZeroBytes(rkCopy)

	opErr := fn(store, rkCopy, snap, payload, meta)

	// Refresh authenticated settings & non-sensitive index only if session hasn't been locked/switched.
	if latest, err := store.ReadSnapshot(); err == nil {
		s.mu.Lock()
		if s.unlocked && s.sessionGen == gen && s.activeStore == store {
			idxCopy := latest.Index
			s.index = &idxCopy
			setCopy := latest.State.Settings
			s.authSettings = &setCopy
			s.lastActivity = time.Now().UTC()
			if latest.State.Settings.HighSecurityPerOp {
				crypto.ZeroBytes(s.rootKey)
				s.rootKey = nil
				s.highSecMode = true
			} else if s.highSecMode && !latest.State.Settings.HighSecurityPerOp {
				// Bidirectional sync when HighSecurityPerOp is explicitly disabled via hardware-authorized UpdateSettings.
				s.highSecMode = false
				s.highSecSlotID = ""
				if len(rkCopy) > 0 && latest.State.KeyEpoch == snap.State.KeyEpoch {
					s.rootKey = make([]byte, len(rkCopy))
					copy(s.rootKey, rkCopy)
				}
			}
		}
		s.mu.Unlock()
	}
	return opErr
}

// ---- Vault Security Mutations ----

func (s *Service) ChangePassword(ctx context.Context, currentPassword, newPassword string, rotateRootKey bool, existingRecoveryKey string) (newRecKey string, invalidatedSlots []string, err error) {
	if ctx != nil && ctx.Err() != nil {
		return "", nil, ctx.Err()
	}
	s.mu.Lock()
	_, store, err := s.ensureActiveStoreLocked()
	gen := s.sessionGen
	hwSlotID := s.highSecSlotID
	s.mu.Unlock()
	if err != nil {
		return "", nil, err
	}

	// Enforce High-Security Per-Op policy: any password change requires hardware confirmation!
	hwAuthorized := false
	verb := "Change master password"
	if rotateRootKey {
		verb = "Change master password & rotate rootKey"
	}
	pwIntent := formatOpIntent(verb, "", "", "")
	pwIntentDisplay := "session_cached"
	if snap, sErr := store.ReadSnapshot(); sErr == nil && snap.State.Settings.HighSecurityPerOp {
		pwIntent = formatOpIntent(verb, snap.State.Username, "", "")
		tok := s.beginIntent(pwIntent)
		hwRes, hwErr := store.UnlockWithHardware(ctx, s.hwRegistry, hwSlotID, pwIntent, true)
		s.endIntent(tok)
		if hwErr != nil {
			s.auditLog(store, snap.State.Username, "vault.change_password", "error", map[string]string{"intent": pwIntent, "error": hwErr.Error()})
			return "", nil, hwErr
		}
		if hwRes.UsedHardwareSlot != nil {
			pwIntentDisplay = s.intentDisplayForKind(hwRes.UsedHardwareSlot.Kind, true)
		} else {
			pwIntentDisplay = s.intentDisplayForKind("", false)
		}
		crypto.ZeroBytes(hwRes.RootKey)
		hwRes.RootKey = nil
		hwRes.Payload = nil
		hwAuthorized = true
	}
	if ctx != nil && ctx.Err() != nil {
		return "", nil, ctx.Err()
	}

	snap, freshRoot, recKey, invSlots, err := store.ChangePasswordWithRegistry(ctx, s.hwRegistry, currentPassword, newPassword, rotateRootKey, existingRecoveryKey, hwAuthorized)
	if err != nil {
		s.auditLog(store, "", "vault.change_password", "error", map[string]string{"intent": pwIntent, "intent_display": pwIntentDisplay, "error": err.Error()})
		return "", nil, err
	}
	defer crypto.ZeroBytes(freshRoot)

	s.mu.Lock()
	if s.unlocked && s.sessionGen == gen && s.activeStore == store {
		idxCopy := snap.Index
		s.index = &idxCopy
		setCopy := snap.State.Settings
		s.authSettings = &setCopy
		s.lastActivity = time.Now().UTC()
		if snap.State.Settings.HighSecurityPerOp {
			crypto.ZeroBytes(s.rootKey)
			s.rootKey = nil
			s.highSecMode = true
		} else {
			crypto.ZeroBytes(s.rootKey)
			s.rootKey = make([]byte, len(freshRoot))
			copy(s.rootKey, freshRoot)
			s.highSecMode = false
		}
	}
	s.mu.Unlock()

	s.auditLog(store, snap.State.Username, "vault.change_password", "ok", map[string]string{
		"rotate_root_key": fmt.Sprintf("%t", rotateRootKey),
		"intent":          pwIntent,
		"intent_display":  pwIntentDisplay,
	})
	return recKey, invSlots, nil
}

func (s *Service) RecoverWithOfflineKey(ctx context.Context, opts vault.OfflineRecoveryOptions) (*vault.OfflineRecoveryResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	s.mu.Lock()
	_, store, err := s.ensureActiveStoreLocked()
	gen := s.sessionGen
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	res, err := store.RecoverWithOfflineKeyWithRegistry(ctx, s.hwRegistry, opts)
	if err != nil {
		s.auditLog(store, "", "vault.recover_offline", "error", map[string]string{"error": err.Error()})
		return nil, err
	}
	defer func() {
		crypto.ZeroBytes(res.RootKey)
		res.RootKey = nil
	}()

	s.mu.Lock()
	if s.sessionGen == gen && s.activeStore == store {
		s.lockLocked()
		s.unlocked = true
		s.highSecMode = false
		s.rootKey = make([]byte, len(res.RootKey))
		copy(s.rootKey, res.RootKey)
		setCopy := res.Snapshot.State.Settings
		s.authSettings = &setCopy
		idxCopy := res.Snapshot.Index
		s.index = &idxCopy
		s.lastActivity = time.Now().UTC()
	}
	s.mu.Unlock()

	s.auditLog(store, res.Snapshot.State.Username, "vault.recover_offline", "ok", map[string]string{
		"key_epoch": fmt.Sprintf("%d", res.Snapshot.State.KeyEpoch),
	})
	return res, nil
}

func (s *Service) matchHardwareSlot(snap *vault.Snapshot, slotID string) (hwunlock.HardwareSlot, bool) {
	if snap == nil {
		return hwunlock.HardwareSlot{}, false
	}
	for _, slot := range snap.State.HardwareSlots {
		if slotID != "" && slot.SlotID != slotID && !strings.EqualFold(slot.Label, slotID) {
			continue
		}
		if slot.TrustTier != hwunlock.TrustTierHardware {
			continue
		}
		if s.hwRegistry != nil {
			p, err := s.hwRegistry.Get(slot.Kind)
			if err != nil || p.TrustTier() != hwunlock.TrustTierHardware {
				continue
			}
		}
		return slot, true
	}
	return hwunlock.HardwareSlot{}, false
}

func (s *Service) intentDisplayForBackupSlot(slots []vault.HardwareSlotSummary, slotID string) string {
	for _, slot := range slots {
		if slotID != "" && slot.SlotID != slotID && !strings.EqualFold(slot.Label, slotID) {
			continue
		}
		if slot.TrustTier != hwunlock.TrustTierHardware {
			continue
		}
		if s.hwRegistry != nil {
			p, err := s.hwRegistry.Get(slot.Kind)
			if err != nil || p.TrustTier() != hwunlock.TrustTierHardware {
				continue
			}
		}
		return s.intentDisplayForKind(slot.Kind, true)
	}
	return s.intentDisplayForKind("", false)
}

func effectiveExportAuthMode(opts backup.ExportOptions) backup.ExportAuthMode {
	if opts.AuthMode != backup.ExportAuthAuto {
		return opts.AuthMode
	}
	switch {
	case opts.HardwareSlotID != "" || (opts.Password == "" && opts.OfflineRecoveryKey == ""):
		return backup.ExportAuthHardware
	case opts.Password == "" && opts.OfflineRecoveryKey != "":
		return backup.ExportAuthOfflineKey
	default:
		return backup.ExportAuthPassword
	}
}

func (s *Service) RecoverWithHardware(ctx context.Context, opts vault.HardwareRecoveryOptions) (*vault.OfflineRecoveryResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	s.mu.Lock()
	_, store, err := s.ensureActiveStoreLocked()
	gen := s.sessionGen
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}

	snap, snapErr := store.ReadSnapshot()
	account := ""
	if snapErr == nil {
		account = snap.State.Username
	}
	hwIntent := formatOpIntent("Recover vault via hardware Passkey", account, "", "")
	hwIntentDisplay := "none"
	matchedSlotID := ""
	wantPasswordReset := opts.ResetPassword || opts.NewPassword != ""
	willPrompt := snapErr == nil &&
		!snap.State.Settings.DisableHardwareRecovery &&
		(wantPasswordReset || opts.ResetTOTP) &&
		(!wantPasswordReset || len(opts.NewPassword) >= 12)
	if willPrompt {
		if slot, ok := s.matchHardwareSlot(snap, opts.SlotID); ok {
			matchedSlotID = slot.SlotID
			hwIntentDisplay = s.intentDisplayForKind(slot.Kind, true)
		} else {
			hwIntentDisplay = s.intentDisplayForKind("", false)
		}
		tok := s.beginIntent(hwIntent)
		defer s.endIntent(tok)
	}

	res, err := store.RecoverWithHardware(ctx, s.hwRegistry, opts)
	if err != nil {
		s.auditLog(store, account, "vault.recover_hardware", "error", map[string]string{
			"reset_password":      fmt.Sprintf("%t", wantPasswordReset),
			"reset_totp":          fmt.Sprintf("%t", opts.ResetTOTP),
			"rotate_recovery_key": fmt.Sprintf("%t", opts.RotateRecoveryKey),
			"intent":              hwIntent,
			"intent_display":      hwIntentDisplay,
			"error":               err.Error(),
		})
		return nil, err
	}
	defer func() {
		crypto.ZeroBytes(res.RootKey)
		res.RootKey = nil
	}()

	s.mu.Lock()
	if s.sessionGen == gen && s.activeStore == store {
		s.lockLocked()
		s.unlocked = true
		setCopy := res.Snapshot.State.Settings
		s.authSettings = &setCopy
		idxCopy := res.Snapshot.Index
		s.index = &idxCopy
		s.lastActivity = time.Now().UTC()
		if res.Snapshot.State.Settings.HighSecurityPerOp {
			s.highSecMode = true
			s.highSecSlotID = matchedSlotID
			s.rootKey = nil
		} else {
			s.highSecMode = false
			s.rootKey = make([]byte, len(res.RootKey))
			copy(s.rootKey, res.RootKey)
		}
	}
	s.mu.Unlock()

	s.auditLog(store, res.Snapshot.State.Username, "vault.recover_hardware", "ok", map[string]string{
		"reset_password":       fmt.Sprintf("%t", wantPasswordReset),
		"reset_totp":           fmt.Sprintf("%t", opts.ResetTOTP),
		"rotate_recovery_key":  fmt.Sprintf("%t", opts.RotateRecoveryKey),
		"key_epoch":            fmt.Sprintf("%d", res.Snapshot.State.KeyEpoch),
		"invalidated_hw_slots": fmt.Sprintf("%d", len(res.InvalidatedHWSlots)),
		"intent":               hwIntent,
		"intent_display":       hwIntentDisplay,
	})
	return res, nil
}

func (s *Service) RecoverTOTPWithPassword(ctx context.Context, username, password, recoveryCode string) (*vault.OfflineRecoveryResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	s.mu.Lock()
	_, store, err := s.ensureActiveStoreLocked()
	gen := s.sessionGen
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}

	totpIntent := formatOpIntent("Reset vault TOTP (High-Security Per-Op)", username, "", "")
	totpIntentDisplay := "none"
	matchedSlotID := ""
	hwAuthorized := false
	if snap, snapErr := store.ReadSnapshot(); snapErr == nil && snap.State.Settings.HighSecurityPerOp {
		totpIntent = formatOpIntent("Reset vault TOTP (High-Security Per-Op)", snap.State.Username, "", "")
		errDisplay := s.intentDisplayForKind("", false)
		if slot, ok := s.matchHardwareSlot(snap, ""); ok {
			errDisplay = s.intentDisplayForKind(slot.Kind, true)
		}
		tok := s.beginIntent(totpIntent)
		hwRes, hwErr := store.UnlockWithHardware(ctx, s.hwRegistry, "", "Reset vault TOTP (High-Security Per-Op)", true)
		s.endIntent(tok)
		if hwErr != nil {
			s.auditLog(store, snap.State.Username, "vault.recover_totp", "error", map[string]string{
				"intent":         totpIntent,
				"intent_display": errDisplay,
				"error":          hwErr.Error(),
			})
			return nil, hwErr
		}
		hwAuthorized = true
		if hwRes.UsedHardwareSlot != nil {
			matchedSlotID = hwRes.UsedHardwareSlot.SlotID
			totpIntentDisplay = s.intentDisplayForKind(hwRes.UsedHardwareSlot.Kind, true)
		} else {
			totpIntentDisplay = s.intentDisplayForKind("", false)
		}
		crypto.ZeroBytes(hwRes.RootKey)
		hwRes.RootKey = nil
		hwRes.Payload = nil
		if ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
	} else if snapErr != nil && !errors.Is(snapErr, vault.ErrVaultNotInitialized) {
		s.auditLog(store, username, "vault.recover_totp", "error", map[string]string{
			"intent_display": totpIntentDisplay,
			"error":          snapErr.Error(),
		})
		return nil, snapErr
	}

	res, err := store.RecoverTOTPWithPasswordAuthorized(ctx, username, password, recoveryCode, hwAuthorized)
	if err != nil {
		details := map[string]string{
			"intent_display": totpIntentDisplay,
			"error":          err.Error(),
		}
		if totpIntentDisplay != "none" {
			details["intent"] = totpIntent
		}
		s.auditLog(store, username, "vault.recover_totp", "error", details)
		return nil, err
	}
	defer func() {
		crypto.ZeroBytes(res.RootKey)
		res.RootKey = nil
	}()

	s.mu.Lock()
	if s.sessionGen == gen && s.activeStore == store {
		s.lockLocked()
		s.unlocked = true
		setCopy := res.Snapshot.State.Settings
		s.authSettings = &setCopy
		idxCopy := res.Snapshot.Index
		s.index = &idxCopy
		s.lastActivity = time.Now().UTC()
		if res.Snapshot.State.Settings.HighSecurityPerOp {
			s.highSecMode = true
			s.highSecSlotID = matchedSlotID
			s.rootKey = nil
		} else {
			s.highSecMode = false
			s.rootKey = make([]byte, len(res.RootKey))
			copy(s.rootKey, res.RootKey)
		}
	}
	s.mu.Unlock()

	okDetails := map[string]string{
		"key_epoch":      fmt.Sprintf("%d", res.Snapshot.State.KeyEpoch),
		"high_sec":       fmt.Sprintf("%t", res.Snapshot.State.Settings.HighSecurityPerOp),
		"intent_display": totpIntentDisplay,
	}
	if totpIntentDisplay != "none" {
		okDetails["intent"] = totpIntent
	}
	s.auditLog(store, res.Snapshot.State.Username, "vault.recover_totp", "ok", okDetails)
	return res, nil
}

type PendingTOTPRotation struct {
	ExpectedCommitSeq uint64 `json:"expected_commit_seq"`
	Secret            string `json:"secret"`
	ProvisionURL      string `json:"provision_url"`
	QRPNG             []byte `json:"qr_png,omitempty"`
}

// Zeroize clears sensitive TOTP secret material and rendered QR PNG bytes from memory.
func (p *PendingTOTPRotation) Zeroize() {
	if p == nil {
		return
	}
	crypto.ZeroBytes(p.QRPNG)
	p.QRPNG = nil
	p.Secret = ""
	p.ProvisionURL = ""
}

func (s *Service) BeginRotateTOTP(ctx context.Context) (*PendingTOTPRotation, error) {
	var pending *PendingTOTPRotation
	err := s.withSensitiveSession(ctx, "Prepare TOTP rotation", func(_ *vault.Store, _ []byte, snap *vault.Snapshot, _ *vault.VaultPayload) error {
		sec, u, err := auth.GenerateTOTPSecret("mygo-gpg", snap.State.Username)
		if err != nil {
			return err
		}
		png, _ := auth.RenderQRCodePNG(u, 256)
		pending = &PendingTOTPRotation{
			ExpectedCommitSeq: snap.Pointer.CommitSeq,
			Secret:            sec,
			ProvisionURL:      u,
			QRPNG:             png,
		}
		return nil
	})
	return pending, err
}

func (s *Service) CommitRotateTOTP(ctx context.Context, expectedCommitSeq uint64, newSecret, verifyCode string) error {
	return s.withSensitiveSession(ctx, "Commit TOTP rotation", func(store *vault.Store, rootKey []byte, snap *vault.Snapshot, _ *vault.VaultPayload) error {
		_, err := store.CommitTOTP(rootKey, expectedCommitSeq, newSecret, verifyCode)
		if err != nil {
			s.auditLog(store, snap.State.Username, "vault.rotate_totp", "error", map[string]string{"error": err.Error()})
			return err
		}
		s.auditLog(store, snap.State.Username, "vault.rotate_totp", "ok", nil)
		return nil
	})
}

func (s *Service) RotateRecoveryCodes(ctx context.Context, rotateOfflineKey bool) (codes []string, newOfflineKey string, err error) {
	err = s.withSensitiveSession(ctx, "Rotate recovery codes", func(store *vault.Store, rootKey []byte, snap *vault.Snapshot, _ *vault.VaultPayload) error {
		var rErr error
		_, codes, newOfflineKey, rErr = store.RotateRecoveryCodes(rootKey, rotateOfflineKey)
		if rErr != nil {
			s.auditLog(store, snap.State.Username, "vault.rotate_recovery", "error", map[string]string{"error": rErr.Error()})
			return rErr
		}
		s.auditLog(store, snap.State.Username, "vault.rotate_recovery", "ok", map[string]string{
			"rotate_offline": fmt.Sprintf("%t", rotateOfflineKey),
		})
		return nil
	})
	return codes, newOfflineKey, err
}

func (s *Service) UpdateSettings(ctx context.Context, settings vault.VaultSettings) (*vault.VaultSettings, error) {
	var out vault.VaultSettings
	err := s.withSensitiveSession(ctx, "Update vault security settings", func(store *vault.Store, rootKey []byte, snap *vault.Snapshot, _ *vault.VaultPayload) error {
		newSnap, _, err := store.MutatePayloadWithRegistry(rootKey, 0, s.hwRegistry, func(state *vault.State, _ *vault.VaultPayload) error {
			state.Settings = settings
			return nil
		})
		if err != nil {
			s.auditLog(store, snap.State.Username, "vault.update_settings", "error", map[string]string{"error": err.Error()})
			return err
		}
		out = newSnap.State.Settings
		s.auditLog(store, snap.State.Username, "vault.update_settings", "ok", map[string]string{
			"high_security_per_op":      fmt.Sprintf("%t", out.HighSecurityPerOp),
			"disable_hardware_recovery": fmt.Sprintf("%t", out.DisableHardwareRecovery),
			"auto_lock_minutes":         fmt.Sprintf("%d", out.AutoLockMinutes),
		})
		return nil
	})
	return &out, err
}

func (s *Service) EnrollHardwareSlot(ctx context.Context, kind hwunlock.SlotKind, label string) (*vault.HardwareSlotSummary, error) {
	var sum *vault.HardwareSlotSummary
	err := s.withSensitiveSession(ctx, "Enroll hardware unlock device", func(store *vault.Store, rootKey []byte, snap *vault.Snapshot, _ *vault.VaultPayload) error {
		_, enrolled, err := store.EnrollHardwareSlot(ctx, s.hwRegistry, kind, label, rootKey)
		if err != nil {
			s.auditLog(store, snap.State.Username, "vault.hw.enroll", "error", map[string]string{"kind": string(kind), "error": err.Error()})
			return err
		}
		sum = enrolled
		s.auditLog(store, snap.State.Username, "vault.hw.enroll", "ok", map[string]string{
			"kind":   string(enrolled.Kind),
			"tier":   string(enrolled.TrustTier),
			"slot":   enrolled.SlotID,
		})
		return nil
	})
	return sum, err
}

func (s *Service) RemoveHardwareSlot(ctx context.Context, slotID string, compromised bool, currentPassword string) (newOfflineKey string, invalidated []string, err error) {
	s.mu.Lock()
	capturedGen := s.sessionGen
	s.mu.Unlock()
	err = s.withSensitiveSession(ctx, "Remove hardware unlock device", func(store *vault.Store, rootKey []byte, snap *vault.Snapshot, _ *vault.VaultPayload) error {
		newSnap, freshRoot, recKey, inv, rErr := store.RemoveHardwareSlot(ctx, s.hwRegistry, slotID, rootKey, compromised, currentPassword)
		if rErr != nil {
			s.auditLog(store, snap.State.Username, "vault.hw.remove", "error", map[string]string{"slot": slotID, "error": rErr.Error()})
			return rErr
		}
		newOfflineKey = recKey
		invalidated = inv
		if len(freshRoot) > 0 {
			defer crypto.ZeroBytes(freshRoot)
			s.mu.Lock()
			if s.unlocked && s.sessionGen == capturedGen && s.activeStore == store {
				crypto.ZeroBytes(s.rootKey)
				s.highSecMode = false
				s.highSecSlotID = ""
				s.rootKey = make([]byte, len(freshRoot))
				copy(s.rootKey, freshRoot)
				setCopy := newSnap.State.Settings
				s.authSettings = &setCopy
				idxCopy := newSnap.Index
				s.index = &idxCopy
			}
			s.mu.Unlock()
		}
		s.auditLog(store, snap.State.Username, "vault.hw.remove", "ok", map[string]string{
			"slot":        slotID,
			"compromised": fmt.Sprintf("%t", compromised),
		})
		return nil
	})
	return newOfflineKey, invalidated, err
}

// ---- Backup, Restore & Legacy Migration ----

func (s *Service) InspectBackup(backupPath string) (*backup.InspectResult, error) {
	return backup.Inspect(backupPath)
}

func (s *Service) ExportBackup(ctx context.Context, opts backup.ExportOptions) (*backup.ExportResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	s.mu.Lock()
	prof, store, err := s.ensureActiveStoreLocked()
	hwSlotID := s.highSecSlotID
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}

	opts.Context = ctx
	opts.HardwareRegistry = s.hwRegistry
	opts.Store = store
	opts.DataRootDir = s.profiles.DataDir()
	opts.ProfileName = prof.Name

	authMode := effectiveExportAuthMode(opts)
	usesHardware := authMode == backup.ExportAuthHardware
	snap, snapErr := store.ReadSnapshot()
	account := ""
	highSec := false
	if snapErr == nil {
		account = snap.State.Username
		highSec = snap.State.Settings.HighSecurityPerOp
	}

	exportIntent := formatOpIntent("Export encrypted vault backup", filepath.Base(opts.OutputPath), "", "")
	exportIntentDisplay := "session_cached"
	if usesHardware {
		if opts.HardwareSlotID == "" && highSec {
			opts.HardwareSlotID = hwSlotID
		}
		if slot, ok := s.matchHardwareSlot(snap, opts.HardwareSlotID); ok {
			exportIntentDisplay = s.intentDisplayForKind(slot.Kind, true)
		} else {
			exportIntentDisplay = s.intentDisplayForKind("", false)
		}
		tok := s.beginIntent(exportIntent)
		defer s.endIntent(tok)
	} else if highSec {
		errDisplay := s.intentDisplayForKind("", false)
		if slot, ok := s.matchHardwareSlot(snap, hwSlotID); ok {
			errDisplay = s.intentDisplayForKind(slot.Kind, true)
		}
		tok := s.beginIntent(exportIntent)
		hwRes, hwErr := store.UnlockWithHardware(ctx, s.hwRegistry, hwSlotID, exportIntent, true)
		s.endIntent(tok)
		if hwErr != nil {
			s.auditLog(store, account, "backup.export", "error", map[string]string{
				"output":         filepath.Base(opts.OutputPath),
				"auth_mode":      string(authMode),
				"intent":         exportIntent,
				"intent_display": errDisplay,
				"error":          hwErr.Error(),
			})
			return nil, hwErr
		}
		if hwRes.UsedHardwareSlot != nil {
			exportIntentDisplay = s.intentDisplayForKind(hwRes.UsedHardwareSlot.Kind, true)
		} else {
			exportIntentDisplay = s.intentDisplayForKind("", false)
		}
		crypto.ZeroBytes(hwRes.RootKey)
		hwRes.RootKey = nil
		hwRes.Payload = nil
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}

	res, err := backup.Export(opts)
	if err != nil {
		s.auditLog(store, account, "backup.export", "error", map[string]string{
			"output":         filepath.Base(opts.OutputPath),
			"auth_mode":      string(authMode),
			"intent":         exportIntent,
			"intent_display": exportIntentDisplay,
			"error":          err.Error(),
		})
		return nil, err
	}
	s.auditLog(store, account, "backup.export", "ok", map[string]string{
		"output":            filepath.Base(res.Path),
		"auth_mode":         string(authMode),
		"envelope_version":  fmt.Sprintf("%d", res.EnvelopeVersion),
		"hw_slots_included": fmt.Sprintf("%d", res.HardwareSlotsIncluded),
		"key_count":         fmt.Sprintf("%d", res.KeyCount),
		"intent":            exportIntent,
		"intent_display":    exportIntentDisplay,
	})
	return res, nil
}

func (s *Service) RestoreBackup(ctx context.Context, opts backup.RestoreOptions) (*backup.RestoreResult, error) {
	s.mu.Lock()
	_, store, err := s.ensureActiveStoreLocked()
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	restoreIntent := formatOpIntent("Restore encrypted vault backup", filepath.Base(opts.BackupPath), "", "")
	restoreIntentDisplay := "session_cached"
	// Protect High-Security Per-Op vaults against unauthorized overwrite across ALL restore modes.
	// ModeOfflineRoot bypasses hardware confirmation ONLY if the caller proves possession of the
	// TARGET vault's own 256-bit offline recovery key.
	if existing, sErr := store.ReadSnapshot(); sErr == nil && existing.State.Settings.HighSecurityPerOp {
		authorizedByTargetOfflineKey := false
		if opts.Mode == backup.ModeOfflineRoot && store.VerifyOfflineRecoveryKey(opts.OfflineRecoveryKey) == nil {
			authorizedByTargetOfflineKey = true
			restoreIntentDisplay = "target_offline_recovery_key"
		}
		if !authorizedByTargetOfflineKey {
			errDisplay := s.intentDisplayForKind("", false)
			if slot, ok := s.matchHardwareSlot(existing, ""); ok {
				errDisplay = s.intentDisplayForKind(slot.Kind, true)
			}
			tok := s.beginIntent(restoreIntent)
			hwRes, hwErr := store.UnlockWithHardware(ctx, s.hwRegistry, "", restoreIntent, true)
			s.endIntent(tok)
			if hwErr != nil {
				s.auditLog(store, opts.Username, "backup.restore", "error", map[string]string{
					"mode":           string(opts.Mode),
					"intent":         restoreIntent,
					"intent_display": errDisplay,
					"error":          hwErr.Error(),
				})
				return nil, hwErr
			}
			if hwRes.UsedHardwareSlot != nil {
				restoreIntentDisplay = s.intentDisplayForKind(hwRes.UsedHardwareSlot.Kind, true)
			} else {
				restoreIntentDisplay = s.intentDisplayForKind("", false)
			}
			crypto.ZeroBytes(hwRes.RootKey)
			hwRes.RootKey = nil
			hwRes.Payload = nil
		}
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if opts.Mode == backup.ModeHardware {
		if info, iErr := backup.Inspect(opts.BackupPath); iErr == nil {
			restoreIntentDisplay = s.intentDisplayForBackupSlot(info.HardwareSlots, opts.HardwareSlotID)
		} else {
			restoreIntentDisplay = s.intentDisplayForKind("", false)
		}
		tok := s.beginIntent(restoreIntent)
		defer s.endIntent(tok)
	}
	opts.Context = ctx
	opts.HardwareRegistry = s.hwRegistry
	opts.TargetStore = store
	res, err := backup.Restore(opts)
	if err != nil {
		s.auditLog(store, opts.Username, "backup.restore", "error", map[string]string{"mode": string(opts.Mode), "intent": restoreIntent, "intent_display": restoreIntentDisplay, "error": err.Error()})
		return nil, err
	}
	// Require explicit re-unlock after restore.
	s.Lock()
	s.auditLog(store, res.Username, "backup.restore", "ok", map[string]string{
		"mode":           string(res.Mode),
		"keys":           fmt.Sprintf("%d", res.KeyCount),
		"intent":         restoreIntent,
		"intent_display": restoreIntentDisplay,
	})
	return res, nil
}

func (s *Service) MigrateGPGToolsBackup(ctx context.Context, opts backup.MigrateGPGToolsOptions) (*backup.MigrateGPGToolsResult, error) {
	s.mu.Lock()
	_, store, err := s.ensureActiveStoreLocked()
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	migrateIntent := formatOpIntent("Migrate legacy GPGTools backup", filepath.Base(opts.LegacyBackupPath), "", "")
	migrateIntentDisplay := "session_cached"
	if existing, sErr := store.ReadSnapshot(); sErr == nil && existing.State.Settings.HighSecurityPerOp {
		if !opts.ForceOverwrite {
			return nil, errors.New("target vault is initialized in High-Security mode; pass --force and complete hardware confirmation to overwrite")
		}
		tok := s.beginIntent(migrateIntent)
		hwRes, hwErr := store.UnlockWithHardware(ctx, s.hwRegistry, "", migrateIntent, true)
		s.endIntent(tok)
		if hwErr != nil {
			s.auditLog(store, existing.State.Username, "migrate.gpgtools", "error", map[string]string{"intent": migrateIntent, "error": hwErr.Error()})
			return nil, hwErr
		}
		if hwRes.UsedHardwareSlot != nil {
			migrateIntentDisplay = s.intentDisplayForKind(hwRes.UsedHardwareSlot.Kind, true)
		} else {
			migrateIntentDisplay = s.intentDisplayForKind("", false)
		}
		crypto.ZeroBytes(hwRes.RootKey)
		hwRes.RootKey = nil
		hwRes.Payload = nil
	}
	opts.TargetStore = store
	res, err := backup.MigrateFromGPGTools(ctx, opts)
	if err != nil {
		s.auditLog(store, "", "migrate.gpgtools", "error", map[string]string{"intent": migrateIntent, "intent_display": migrateIntentDisplay, "error": err.Error()})
		return nil, err
	}
	s.Lock()
	s.auditLog(store, res.Username, "migrate.gpgtools", "ok", map[string]string{
		"imported_keys":  fmt.Sprintf("%d", res.ImportedKeys),
		"secret_keys":    fmt.Sprintf("%d", res.SecretKeys),
		"dropped_files":  fmt.Sprintf("%d", len(res.DroppedUnsafeFiles)),
		"intent":         migrateIntent,
		"intent_display": migrateIntentDisplay,
	})
	return res, nil
}

// ---- Audit & Manual Update Check ----

func (s *Service) ListAudit(limit int) (audit.ListResult, error) {
	s.mu.Lock()
	_, store, err := s.ensureActiveStoreLocked()
	s.mu.Unlock()
	if err != nil {
		return audit.ListResult{}, err
	}
	return audit.New(store.AuditPath()).List(limit)
}

func (s *Service) CheckUpdates(ctx context.Context) (*buildinfo.ReleaseInfo, error) {
	return buildinfo.CheckLatestRelease(ctx, buildinfo.Version, buildinfo.DefaultRepo)
}

// ListKeys returns non-sensitive key summaries from index.json without requiring rootKey in RAM!
func (s *Service) ListKeys() ([]pgp.KeySummary, string, error) {
	s.mu.Lock()
	_, store, err := s.ensureActiveStoreLocked()
	s.mu.Unlock()
	if err != nil {
		return nil, "", err
	}
	snap, err := store.ReadSnapshot()
	if err != nil {
		return nil, "", err
	}
	return snap.Index.Keys, snap.Index.DefaultSigningKey, nil
}

// listKeysReadOnly inspects the active/default vault's index.json WITHOUT creating any profile or
// directory on disk (used by read-only operations like LookupKeyByEmail).
func (s *Service) listKeysReadOnly() []pgp.KeySummary {
	s.mu.Lock()
	store := s.activeStore
	s.mu.Unlock()
	if store == nil {
		prof, err := s.profiles.Resolve("")
		if err != nil || prof == nil {
			return nil
		}
		vdir, err := s.profiles.VaultDir(prof.ID)
		if err != nil {
			return nil
		}
		store, err = vault.NewStore(prof.ID, vdir)
		if err != nil {
			return nil
		}
	}
	snap, err := store.ReadSnapshot()
	if err != nil {
		return nil
	}
	return snap.Index.Keys
}

func resolveTargetSigningKey(payload *vault.VaultPayload, keyQuery string) string {
	keyQuery = strings.TrimSpace(keyQuery)
	if keyQuery != "" {
		return keyQuery
	}
	return payload.DefaultSigningKey
}
