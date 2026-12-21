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

	"github.com/web-casa/mygo-pgp/internal/crypto"
	"github.com/web-casa/mygo-pgp/internal/fsutil"
	"github.com/web-casa/mygo-pgp/internal/platform"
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

// Delete writes a persistent .deleted tombstone inside the vault under (profiles.lock -> vault.lock),
// removes the profile from profiles.json, and moves the vault directory into .trash/ before cleanup
// so concurrent Store handles immediately observe ErrVaultDeleted and cannot race with RemoveAll.
func (ps *ProfileStore) Delete(idOrName string) (*VaultProfile, error) {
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
		// Respect strict lock ordering: profiles.lock -> vault.lock.
		unlockVault, err := platform.LockFile(filepath.Join(vdir, ".lock"))
		if err != nil {
			return err
		}

		// Write tombstone so any concurrent holder acquiring .lock sees ErrVaultDeleted.
		tombstone := filepath.Join(vdir, deletedTombstoneName)
		_ = fsutil.WriteSyncedNewFile(tombstone, []byte(time.Now().UTC().Format(time.RFC3339Nano)+"\n"), 0o600)
		_ = platform.SyncDir(vdir)

		idx.Profiles = append(idx.Profiles[:targetIdx], idx.Profiles[targetIdx+1:]...)
		if idx.DefaultVaultID == target.ID {
			if len(idx.Profiles) > 0 {
				idx.DefaultVaultID = idx.Profiles[0].ID
			} else {
				idx.DefaultVaultID = ""
			}
		}
		saveErr := ps.saveUnlocked(idx)
		if saveErr != nil {
			_ = os.Remove(tombstone)
			_ = unlockVault()
			return saveErr
		}
		// Release vault.lock before renaming/moving vdir (required on Windows where open handles block rename).
		_ = unlockVault()

		trashRoot := filepath.Join(ps.dataDir, ".trash")
		if mkErr := os.MkdirAll(trashRoot, 0o700); mkErr == nil {
			candidate := filepath.Join(trashRoot, fmt.Sprintf("%s-%d", target.ID, time.Now().UTC().UnixNano()))
			if renErr := os.Rename(vdir, candidate); renErr == nil {
				trashDir = candidate
			} else {
				trashDir = vdir
			}
		} else {
			trashDir = vdir
		}
		removed = &target
		return nil
	})
	if err != nil {
		return nil, err
	}
	if trashDir != "" {
		_ = os.RemoveAll(trashDir)
	}
	return removed, nil
}
