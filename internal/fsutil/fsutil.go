package fsutil

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/web-casa/mygo-gpg/internal/platform"
)

// ErrLimitExceeded indicates a stream or file exceeded its configured size bound.
var ErrLimitExceeded = errors.New("size limit exceeded")

// WriteFileAtomic writes data atomically to path using a temp file in the same directory.
// If Rename succeeds but syncing the parent directory fails, err is nil and syncWarn is non-nil.
func WriteFileAtomic(path string, data []byte, mode os.FileMode) (syncWarn error, err error) {
	dir := filepath.Dir(path)
	if _, statErr := os.Stat(dir); errors.Is(statErr, os.ErrNotExist) {
		if mkErr := os.MkdirAll(dir, 0o700); mkErr != nil {
			return nil, mkErr
		}
	} else if statErr != nil {
		return nil, statErr
	}

	temp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return nil, err
	}
	tempName := temp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tempName)
		}
	}()

	if err := temp.Chmod(mode); err != nil {
		_ = temp.Close()
		return nil, err
	}
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return nil, err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return nil, err
	}
	if err := temp.Close(); err != nil {
		return nil, err
	}
	if err := platform.ReplaceFileAtomic(tempName, path); err != nil {
		return nil, fmt.Errorf("persist %s: %w", path, err)
	}
	committed = true

	if dirErr := platform.SyncDir(dir); dirErr != nil {
		return fmt.Errorf("sync directory %s after committing %s: %w", dir, path, dirErr), nil
	}
	return nil, nil
}

// WriteJSONAtomic marshals value as indented JSON and persists it atomically.
func WriteJSONAtomic(path string, value any, mode os.FileMode) (syncWarn error, err error) {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return nil, err
	}
	return WriteFileAtomic(path, data, mode)
}

// WriteSyncedNewFile creates a brand-new file (O_EXCL), writes data, fsyncs, and closes it.
// Intended for writing immutable generation files before committing a generation pointer.
func WriteSyncedNewFile(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(path)
		}
	}()
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	ok = true
	return nil
}

// ReadFileLimited reads up to limit bytes from path, returning ErrLimitExceeded if larger.
func ReadFileLimited(path string, limit int64) ([]byte, error) {
	if limit < 0 {
		return nil, fmt.Errorf("invalid read limit %d", limit)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	data, readErr := ReadAllLimited(f, limit)
	closeErr := f.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	return data, nil
}

// ReadAllLimited reads up to limit bytes from r, returning ErrLimitExceeded if more data remains.
func ReadAllLimited(r io.Reader, limit int64) ([]byte, error) {
	if limit < 0 {
		return nil, fmt.Errorf("invalid read limit %d", limit)
	}
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w (max %d bytes)", ErrLimitExceeded, limit)
	}
	return data, nil
}

// CopyLimited copies up to limit bytes from src to dst without writing past limit.
// If src has additional bytes beyond limit, it returns ErrLimitExceeded.
func CopyLimited(dst io.Writer, src io.Reader, limit int64) (int64, error) {
	if limit < 0 {
		return 0, fmt.Errorf("invalid copy limit %d", limit)
	}
	n, err := io.Copy(dst, io.LimitReader(src, limit))
	if err != nil {
		return n, err
	}
	if n == limit {
		var probe [1]byte
		for range 100 {
			extra, readErr := src.Read(probe[:])
			if extra > 0 {
				return n, fmt.Errorf("%w (max %d bytes)", ErrLimitExceeded, limit)
			}
			if errors.Is(readErr, io.EOF) {
				return n, nil
			}
			if readErr != nil {
				return n, readErr
			}
		}
		return n, io.ErrNoProgress
	}
	return n, nil
}

// HashFileSHA256 returns the lowercase hex SHA-256 digest and byte size of path.
func HashFileSHA256(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	h := sha256.New()
	n, copyErr := io.Copy(h, f)
	closeErr := f.Close()
	if copyErr != nil {
		return "", 0, copyErr
	}
	if closeErr != nil {
		return "", 0, closeErr
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// ReplaceEnv deduplicates base environment entries by the first '=' and applies overrides.
// An override with an empty value removes that key from the resulting environment.
func ReplaceEnv(base []string, overrides map[string]string) []string {
	merged := make(map[string]string, len(base)+len(overrides))
	for _, entry := range base {
		idx := strings.IndexByte(entry, '=')
		if idx <= 0 {
			continue
		}
		merged[entry[:idx]] = entry[idx+1:]
	}
	for k, v := range overrides {
		if k == "" {
			continue
		}
		if v == "" {
			delete(merged, k)
			continue
		}
		merged[k] = v
	}
	keys := make([]string, 0, len(merged))
	for k := range merged {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+merged[k])
	}
	return out
}

// SafeArgPath prefixes relative paths beginning with '-' with "./".
func SafeArgPath(path string) string {
	if strings.HasPrefix(path, "-") {
		return "./" + path
	}
	return path
}

// IsWithinDir reports whether target equals dir or resides inside dir (lexically).
func IsWithinDir(target, dir string) bool {
	rel, err := filepath.Rel(dir, target)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}
