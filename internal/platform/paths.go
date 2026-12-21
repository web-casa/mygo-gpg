package platform

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const AppDirName = "mygo-pgp"

// ErrAtomicNoReplaceUnsupported indicates the host OS/filesystem cannot guarantee atomic non-replacing rename.
var ErrAtomicNoReplaceUnsupported = errors.New("atomic non-replacing rename is not supported on this filesystem")

// ErrDirSyncUnsupported indicates the host OS/filesystem does not permit unprivileged directory fsync.
var ErrDirSyncUnsupported = errors.New("directory fsync is not supported on this filesystem or privilege level")

// DefaultDataDir resolves the canonical per-OS application data root without ever falling back to CWD.
func DefaultDataDir() (string, error) {
	switch runtime.GOOS {
	case "linux":
		if xdg := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); xdg != "" && filepath.IsAbs(xdg) {
			return filepath.Clean(filepath.Join(xdg, AppDirName)), nil
		}
		home, err := os.UserHomeDir()
		if err != nil || strings.TrimSpace(home) == "" {
			return "", fmt.Errorf("unable to resolve home directory: %w", err)
		}
		return filepath.Clean(filepath.Join(home, ".local", "share", AppDirName)), nil
	case "darwin":
		cfg, err := os.UserConfigDir()
		if err != nil || strings.TrimSpace(cfg) == "" {
			return "", fmt.Errorf("unable to resolve macOS Application Support directory: %w", err)
		}
		return filepath.Clean(filepath.Join(cfg, AppDirName)), nil
	case "windows":
		if local := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); local != "" && filepath.IsAbs(local) {
			return filepath.Clean(filepath.Join(local, AppDirName)), nil
		}
		cfg, err := os.UserConfigDir()
		if err != nil || strings.TrimSpace(cfg) == "" {
			return "", fmt.Errorf("unable to resolve Windows AppData directory: %w", err)
		}
		return filepath.Clean(filepath.Join(cfg, AppDirName)), nil
	default:
		cfg, err := os.UserConfigDir()
		if err != nil || strings.TrimSpace(cfg) == "" {
			return "", fmt.Errorf("unable to resolve data directory: %w", err)
		}
		return filepath.Clean(filepath.Join(cfg, AppDirName)), nil
	}
}

// ResolveDataDir normalizes an explicit override or resolves DefaultDataDir.
func ResolveDataDir(override string) (string, error) {
	override = strings.TrimSpace(override)
	if override == "" {
		return DefaultDataDir()
	}
	abs, err := filepath.Abs(override)
	if err != nil {
		return "", fmt.Errorf("resolve data directory %q: %w", override, err)
	}
	abs = filepath.Clean(abs)
	if abs == "" || abs == string(filepath.Separator) || (len(abs) == 3 && abs[1] == ':' && (abs[2] == '\\' || abs[2] == '/')) {
		return "", fmt.Errorf("refusing filesystem root as data directory: %q", abs)
	}
	return abs, nil
}
