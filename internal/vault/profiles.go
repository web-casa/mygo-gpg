package vault

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/web-casa/mygo-gpg/internal/crypto"
	"github.com/web-casa/mygo-gpg/internal/fsutil"
	"github.com/web-casa/mygo-gpg/internal/platform"
)

const (
	profilesSchemaVersion = 1
	maxProfilesFileBytes  = 4 << 20 // 4 MiB
	maxProfileNameLen     = 64
)

var (
	ErrProfileNotFound = errors.New("vault profile not found")
	ErrProfileExists   = errors.New("vault profile name already exists")
	vaultIDPattern     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
)

type VaultProfile struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Icon      string    `json:"icon,omitempty"`
	Color     string    `json:"color,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type ProfilesIndex struct {
	SchemaVersion  int            `json:"schema_version"`
	DefaultVaultID string         `json:"default_vault_id"`
	Profiles       []VaultProfile `json:"profiles"`
}

// ProfileStore manages Multi-Vault profiles under a data directory.
// Lock ordering invariant: always acquire profiles.lock BEFORE any vault/.lock.
type ProfileStore struct {
	dataDir string
}

func NewProfileStore(dataDir string) (*ProfileStore, error) {
	resolved, err := platform.ResolveDataDir(dataDir)
	if err != nil {
		return nil, err
	}
	return &ProfileStore{dataDir: resolved}, nil
}

func (ps *ProfileStore) DataDir() string {
	return ps.dataDir
}

func (ps *ProfileStore) lockPath() string {
	return filepath.Join(ps.dataDir, "profiles.lock")
}

func (ps *ProfileStore) indexPath() string {
	return filepath.Join(ps.dataDir, "profiles.json")
}

func (ps *ProfileStore) VaultDir(vaultID string) (string, error) {
	if !ValidateVaultID(vaultID) {
		return "", fmt.Errorf("invalid vault ID %q", vaultID)
	}
	return filepath.Join(ps.dataDir, "vaults", vaultID), nil
}

func ValidateVaultID(id string) bool {
	return vaultIDPattern.MatchString(id)
}

func ValidateProfileName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", errors.New("profile name cannot be empty")
	}
	if len(name) > maxProfileNameLen {
		return "", fmt.Errorf("profile name exceeds %d bytes", maxProfileNameLen)
	}
	if strings.ContainsAny(name, "\x00\r\n\t/\\") {
		return "", errors.New("profile name contains disallowed control or path characters")
	}
	return name, nil
}

func (ps *ProfileStore) withLock(fn func() error) error {
	unlock, err := platform.LockFile(ps.lockPath())
	if err != nil {
		return err
	}
	defer func() { _ = unlock() }()
	return fn()
}

func (ps *ProfileStore) loadUnlocked() (*ProfilesIndex, error) {
	data, err := fsutil.ReadFileLimited(ps.indexPath(), maxProfilesFileBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &ProfilesIndex{SchemaVersion: profilesSchemaVersion}, nil
		}
		return nil, err
	}
	var idx ProfilesIndex
	if err := json.Unmarshal(data, &idx); err != nil {
		return nil, fmt.Errorf("parse profiles index: %w", err)
	}
	if idx.SchemaVersion == 0 {
		idx.SchemaVersion = profilesSchemaVersion
	}
	for _, p := range idx.Profiles {
		if !ValidateVaultID(p.ID) {
			return nil, fmt.Errorf("corrupt profile ID %q in profiles.json", p.ID)
		}
	}
	return &idx, nil
}

func (ps *ProfileStore) saveUnlocked(idx *ProfilesIndex) error {
	idx.SchemaVersion = profilesSchemaVersion
	_, err := fsutil.WriteJSONAtomic(ps.indexPath(), idx, 0o600)
	return err
}

func (ps *ProfileStore) List() (*ProfilesIndex, error) {
	var out *ProfilesIndex
	err := ps.withLock(func() error {
		idx, err := ps.loadUnlocked()
		if err != nil {
			return err
		}
		sort.SliceStable(idx.Profiles, func(i, j int) bool {
			return idx.Profiles[i].CreatedAt.Before(idx.Profiles[j].CreatedAt)
		})
		out = idx
		return nil
	})
	return out, err
}

func (ps *ProfileStore) Resolve(idOrName string) (*VaultProfile, error) {
	idOrName = strings.TrimSpace(idOrName)
	var found *VaultProfile
	err := ps.withLock(func() error {
		idx, err := ps.loadUnlocked()
		if err != nil {
			return err
		}
		if idOrName == "" {
			if idx.DefaultVaultID == "" {
				if len(idx.Profiles) == 0 {
					return ErrProfileNotFound
				}
				p := idx.Profiles[0]
				found = &p
				return nil
			}
			for _, p := range idx.Profiles {
				if p.ID == idx.DefaultVaultID {
					cp := p
					found = &cp
					return nil
				}
			}
			return ErrProfileNotFound
		}
		for _, p := range idx.Profiles {
			if p.ID == idOrName || strings.EqualFold(p.Name, idOrName) {
				cp := p
				found = &cp
				return nil
			}
		}
		return fmt.Errorf("%w: %s", ErrProfileNotFound, idOrName)
	})
	return found, err
}

// EnsureDefault returns the default profile or creates one ("Default") if none exist.
func (ps *ProfileStore) EnsureDefault() (*VaultProfile, error) {
	var prof *VaultProfile
	err := ps.withLock(func() error {
		idx, err := ps.loadUnlocked()
		if err != nil {
			return err
		}
		if len(idx.Profiles) > 0 {
			for _, p := range idx.Profiles {
				if p.ID == idx.DefaultVaultID {
					cp := p
					prof = &cp
					return nil
				}
			}
			cp := idx.Profiles[0]
			prof = &cp
			return nil
		}
		created, err := ps.createUnlocked(idx, "Default", "shield", "blue", true)
		if err != nil {
			return err
		}
		prof = created
		return nil
	})
	return prof, err
}

func (ps *ProfileStore) Create(name, icon, color string, makeDefault bool) (*VaultProfile, error) {
	cleanName, err := ValidateProfileName(name)
	if err != nil {
		return nil, err
	}
	var prof *VaultProfile
	err = ps.withLock(func() error {
		idx, err := ps.loadUnlocked()
		if err != nil {
			return err
		}
		created, err := ps.createUnlocked(idx, cleanName, icon, color, makeDefault)
		if err != nil {
			return err
		}
		prof = created
		return nil
	})
	return prof, err
}

func (ps *ProfileStore) createUnlocked(idx *ProfilesIndex, name, icon, color string, makeDefault bool) (*VaultProfile, error) {
	for _, existing := range idx.Profiles {
		if strings.EqualFold(existing.Name, name) {
			return nil, fmt.Errorf("%w: %s", ErrProfileExists, name)
		}
	}
	id, err := crypto.NewUUIDv4()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	if strings.TrimSpace(icon) == "" {
		icon = "shield"
	}
	if strings.TrimSpace(color) == "" {
		color = "blue"
	}
	p := VaultProfile{
		ID:        id,
		Name:      name,
		Icon:      strings.TrimSpace(icon),
		Color:     strings.TrimSpace(color),
		CreatedAt: now,
		UpdatedAt: now,
	}
	vdir, err := ps.VaultDir(id)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(vdir, 0o700); err != nil {
		return nil, err
	}
	idx.Profiles = append(idx.Profiles, p)
	if makeDefault || idx.DefaultVaultID == "" {
		idx.DefaultVaultID = p.ID
	}
	if err := ps.saveUnlocked(idx); err != nil {
		return nil, err
	}
	return &p, nil
}

// Rename updates only display metadata in profiles.json; the underlying UUID directory never moves.
func (ps *ProfileStore) Rename(idOrName, newName, icon, color string) (*VaultProfile, error) {
	cleanName, err := ValidateProfileName(newName)
	if err != nil {
		return nil, err
	}
	var updated *VaultProfile
	err = ps.withLock(func() error {
		idx, err := ps.loadUnlocked()
		if err != nil {
			return err
		}
		targetIdx := -1
		for i, p := range idx.Profiles {
			if p.ID == idOrName || strings.EqualFold(p.Name, idOrName) {
				targetIdx = i
				break
			}
		}
		if targetIdx < 0 {
			return fmt.Errorf("%w: %s", ErrProfileNotFound, idOrName)
		}
		for i, p := range idx.Profiles {
			if i != targetIdx && strings.EqualFold(p.Name, cleanName) {
				return fmt.Errorf("%w: %s", ErrProfileExists, cleanName)
			}
		}
		idx.Profiles[targetIdx].Name = cleanName
		if strings.TrimSpace(icon) != "" {
			idx.Profiles[targetIdx].Icon = strings.TrimSpace(icon)
		}
		if strings.TrimSpace(color) != "" {
			idx.Profiles[targetIdx].Color = strings.TrimSpace(color)
		}
		idx.Profiles[targetIdx].UpdatedAt = time.Now().UTC()
		if err := ps.saveUnlocked(idx); err != nil {
			return err
		}
		cp := idx.Profiles[targetIdx]
		updated = &cp
		return nil
	})
	return updated, err
}

func (ps *ProfileStore) SetDefault(idOrName string) (*VaultProfile, error) {
	var selected *VaultProfile
	err := ps.withLock(func() error {
		idx, err := ps.loadUnlocked()
		if err != nil {
			return err
		}
		for _, p := range idx.Profiles {
			if p.ID == idOrName || strings.EqualFold(p.Name, idOrName) {
				idx.DefaultVaultID = p.ID
				if err := ps.saveUnlocked(idx); err != nil {
					return err
				}
				cp := p
				selected = &cp
				return nil
			}
		}
		return fmt.Errorf("%w: %s", ErrProfileNotFound, idOrName)
	})
	return selected, err
}

// Delete acquires profiles.lock -> locks/<id>.lock (kept outside vaults/<id> so directory rename
// never alters lock inode identity), removes the profile from profiles.json, writes a persistent
// locks/<id>.deleted tombstone, moves vaults/<id> into .trash/ while still holding the vault lock,
// and cleans up the trashed directory afterwards.
func (ps *ProfileStore) Delete(idOrName string) (*VaultProfile, error) {
	return ps.DeleteChecked(idOrName, nil)
}

// DeleteChecked behaves like Delete, and additionally verifies the existing tombstone state and
// executes preCommitCheck (while holding profiles.lock -> locks/<id>.lock) BEFORE mutating
// profiles.json or writing the deletion tombstone.
func (ps *ProfileStore) DeleteChecked(idOrName string, preCommitCheck func(target VaultProfile, vdir string) error) (*VaultProfile, error) {
	var removed *VaultProfile
	var trashDir string
	err := ps.withLock(func() error {
		idx, err := ps.loadUnlocked()
		if err != nil {
			return err
		}
		targetIdx := -1
		for i, p := range idx.Profiles {
			if p.ID == idOrName || strings.EqualFold(p.Name, idOrName) {
				targetIdx = i
				break
			}
		}
		if targetIdx < 0 {
			return fmt.Errorf("%w: %s", ErrProfileNotFound, idOrName)
		}
		target := idx.Profiles[targetIdx]
		vdir, err := ps.VaultDir(target.ID)
		if err != nil {
			return err
		}
		lockPath, tombstonePath := vaultLockAndTombstonePaths(vdir, target.ID)

		// Respect strict lock ordering: profiles.lock -> locks/<id>.lock.
		unlockVault, err := platform.LockFile(lockPath)
		if err != nil {
			return err
		}
		defer func() { _ = unlockVault() }()

		// Validate any pre-existing tombstone BEFORE mutating profiles.json or running preCommitCheck.
		if info, lErr := os.Lstat(tombstonePath); lErr == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return errors.New("validate existing vault deletion tombstone: tombstone path is a symlink")
			}
			if !info.Mode().IsRegular() {
				return errors.New("validate existing vault deletion tombstone: tombstone path is not a regular file")
			}
			return ErrVaultDeleted
		} else if !errors.Is(lErr, os.ErrNotExist) {
			return fmt.Errorf("inspect vault deletion tombstone: %w", lErr)
		}

		if preCommitCheck != nil {
			if err := preCommitCheck(target, vdir); err != nil {
				return err
			}
		}

		// Snapshot prior index with an independent slice backing array so we can roll back
		// profiles.json if creating or syncing the deletion tombstone fails.
		prevIdx := *idx
		prevIdx.Profiles = append([]VaultProfile(nil), idx.Profiles...)

		// 1. Remove from profiles.json first so a crash never leaves a tombstone blocking an indexed profile.
		idx.Profiles = append(idx.Profiles[:targetIdx], idx.Profiles[targetIdx+1:]...)
		if idx.DefaultVaultID == target.ID {
			if len(idx.Profiles) > 0 {
				idx.DefaultVaultID = idx.Profiles[0].ID
			} else {
				idx.DefaultVaultID = ""
			}
		}
		if saveErr := ps.saveUnlocked(idx); saveErr != nil {
			return saveErr
		}

		// 2. Persist tombstone beside the external lock file so any waiting Store immediately observes ErrVaultDeleted.
		tombstoneCreated := false
		if tErr := writeTombstoneFn(tombstonePath, []byte(time.Now().UTC().Format(time.RFC3339Nano)+"\n"), 0o600); tErr != nil {
			if errors.Is(tErr, os.ErrExist) {
				info, lErr := os.Lstat(tombstonePath)
				if lErr != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
					detail := "tombstone path is not a regular file"
					if lErr != nil {
						detail = lErr.Error()
					} else if info.Mode()&os.ModeSymlink != 0 {
						detail = "tombstone path is a symlink"
					}
					if rbErr := ps.saveUnlocked(&prevIdx); rbErr != nil {
						return fmt.Errorf("validate existing vault deletion tombstone (%s) (rollback profiles.json failed: %v)", detail, rbErr)
					}
					return fmt.Errorf("validate existing vault deletion tombstone: %s", detail)
				}
			} else {
				if rbErr := ps.saveUnlocked(&prevIdx); rbErr != nil {
					return fmt.Errorf("write vault deletion tombstone: %w (rollback profiles.json failed: %v)", tErr, rbErr)
				}
				return fmt.Errorf("write vault deletion tombstone: %w", tErr)
			}
		} else {
			tombstoneCreated = true
		}
		if sErr := syncDirFn(filepath.Dir(tombstonePath)); sErr != nil && !errors.Is(sErr, platform.ErrDirSyncUnsupported) {
			var rmErr error
			if tombstoneCreated {
				if err := os.Remove(tombstonePath); err != nil && !errors.Is(err, os.ErrNotExist) {
					rmErr = err
				}
			}
			rbErr := ps.saveUnlocked(&prevIdx)
			if rmErr != nil || rbErr != nil {
				return fmt.Errorf("sync vault deletion tombstone directory: %w (rollback remove tombstone failed: %v; rollback profiles.json failed: %v)", sErr, rmErr, rbErr)
			}
			return fmt.Errorf("sync vault deletion tombstone directory: %w", sErr)
		}

		// 3. Move vault directory into .trash/ while STILL holding locks/<id>.lock (lock is outside vdir!).
		// If moving fails (e.g., locked directory on Windows), do NOT fall back to unlocked os.RemoveAll(vdir);
		// keep the tombstone in place and report the cleanup failure clearly.
		trashRoot := filepath.Join(ps.dataDir, ".trash")
		if mkErr := os.MkdirAll(trashRoot, 0o700); mkErr != nil {
			removed = &target
			return fmt.Errorf("profile deleted and tombstoned, but failed to prepare trash directory for %q: %w", vdir, mkErr)
		}
		candidate := filepath.Join(trashRoot, fmt.Sprintf("%s-%d", target.ID, time.Now().UTC().UnixNano()))
		if renErr := os.Rename(vdir, candidate); renErr == nil {
			trashDir = candidate
		} else if !errors.Is(renErr, os.ErrNotExist) {
			removed = &target
			return fmt.Errorf("profile deleted and tombstoned, but failed to move vault directory %q to trash: %w", vdir, renErr)
		}
		removed = &target
		return nil
	})
	if err != nil {
		return removed, err
	}
	if trashDir != "" {
		_ = os.RemoveAll(trashDir)
	}
	return removed, nil
}
