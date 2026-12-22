package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/web-casa/mygo-gpg/internal/fsutil"
	"github.com/web-casa/mygo-gpg/internal/platform"
)

const (
	defaultLimit          = 50
	maxLimit              = 10000
	maxAuditLineBytes     = 1 << 20  // 1 MiB
	defaultMaxAuditBytes  = 32 << 20 // 32 MiB
)

type Event struct {
	Timestamp time.Time         `json:"timestamp"`
	VaultID   string            `json:"vault_id,omitempty"`
	Account   string            `json:"account"`
	Action    string            `json:"action"`
	Status    string            `json:"status"`
	Details   map[string]string `json:"details,omitempty"`
}

type ListResult struct {
	Events       []Event `json:"events"`
	SkippedLines int     `json:"skipped_lines"`
}

type Logger struct {
	Path string
}

func New(path string) Logger {
	return Logger{Path: path}
}

func lockPath(auditPath string) string {
	return auditPath + ".lock"
}

func withLock(auditPath string, fn func() error) error {
	unlock, err := platform.LockFile(lockPath(auditPath))
	if err != nil {
		return err
	}
	defer func() { _ = unlock() }()
	return fn()
}

func (l Logger) Append(vaultID, account, action, status string, details map[string]string) error {
	payload, err := json.Marshal(Event{
		Timestamp: time.Now().UTC(),
		VaultID:   vaultID,
		Account:   account,
		Action:    action,
		Status:    status,
		Details:   details,
	})
	if err != nil {
		return err
	}
	return withLock(l.Path, func() error {
		if err := os.MkdirAll(filepath.Dir(l.Path), 0o700); err != nil {
			return err
		}
		f, err := os.OpenFile(l.Path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		_, writeErr := f.Write(append(payload, '\n'))
		closeErr := f.Close()
		if writeErr != nil {
			return writeErr
		}
		return closeErr
	})
}

// PreserveExisting acquires the shared audit advisory lock and, if auditPath exists and is
// non-empty, copies its contents to a unique timestamped sibling file named
// "<base>.<backupPrefix>-<UTC-ts>" (with a nanosecond suffix on collision).
func PreserveExisting(auditPath, backupPrefix string, maxBytes int64) (preservedName string, err error) {
	if maxBytes <= 0 {
		maxBytes = defaultMaxAuditBytes
	}
	err = withLock(auditPath, func() error {
		var pErr error
		preservedName, pErr = preserveExistingUnlocked(auditPath, backupPrefix, maxBytes)
		return pErr
	})
	return preservedName, err
}

func preserveExistingUnlocked(auditPath, backupPrefix string, maxBytes int64) (string, error) {
	info, statErr := os.Stat(auditPath)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return "", nil
		}
		return "", statErr
	}
	if !info.IsDir() && info.Size() == 0 {
		return "", nil
	}
	prevBytes, rErr := fsutil.ReadFileLimited(auditPath, maxBytes)
	if rErr != nil {
		return "", rErr
	}
	if strings.TrimSpace(backupPrefix) == "" {
		backupPrefix = "pre-restore"
	}
	dir := filepath.Dir(auditPath)
	base := filepath.Base(auditPath)
	stamp := time.Now().UTC().Format("20060102-150405")
	for attempt := range 32 {
		name := fmt.Sprintf("%s.%s-%s", base, backupPrefix, stamp)
		if attempt > 0 {
			name = fmt.Sprintf("%s.%s-%s-%09d", base, backupPrefix, stamp, time.Now().UTC().Nanosecond()+attempt)
		}
		backupPath := filepath.Join(dir, name)
		wErr := fsutil.WriteSyncedNewFile(backupPath, prevBytes, 0o600)
		if wErr == nil {
			if sErr := platform.SyncDir(dir); sErr != nil && !errors.Is(sErr, platform.ErrDirSyncUnsupported) {
				return name, fmt.Errorf("sync directory %s after preserving %s: %w", dir, name, sErr)
			}
			return name, nil
		}
		if errors.Is(wErr, os.ErrExist) {
			continue
		}
		return "", fmt.Errorf("preserve existing audit log at %s: %w", name, wErr)
	}
	return "", fmt.Errorf("could not allocate unique backup name for %s", base)
}

// ReplaceLocked atomically replaces auditPath while holding the shared audit advisory lock.
func ReplaceLocked(auditPath string, newContent []byte) (syncWarn error, err error) {
	err = withLock(auditPath, func() error {
		var wErr error
		syncWarn, wErr = fsutil.WriteFileAtomic(auditPath, newContent, 0o600)
		return wErr
	})
	return syncWarn, err
}

// PreserveAndReplace preserves any existing non-empty auditPath as "<base>.<backupPrefix>-<UTC-ts>"
// and atomically replaces auditPath with newContent under a single advisory lock acquisition.
func PreserveAndReplace(auditPath string, newContent []byte, backupPrefix string) (preservedName string, syncWarn error, err error) {
	err = withLock(auditPath, func() error {
		var pErr error
		preservedName, pErr = preserveExistingUnlocked(auditPath, backupPrefix, defaultMaxAuditBytes)
		if pErr != nil {
			return pErr
		}
		var wErr error
		syncWarn, wErr = fsutil.WriteFileAtomic(auditPath, newContent, 0o600)
		return wErr
	})
	return preservedName, syncWarn, err
}

// PreserveCommitAndReplace holds the shared audit advisory lock continuously across
// preserveExistingUnlocked -> commitFn() -> atomic replacement of auditPath with newContent.
// If commitFn returns an error, any newly created preserved backup file is removed.
// If newContent is nil, auditPath is preserved and commitFn runs without replacing auditPath.
func PreserveCommitAndReplace(auditPath, backupPrefix string, maxBytes int64, newContent []byte, commitFn func() error) (preservedName string, syncWarn error, err error) {
	if maxBytes <= 0 {
		maxBytes = defaultMaxAuditBytes
	}
	err = withLock(auditPath, func() error {
		var pErr error
		preservedName, pErr = preserveExistingUnlocked(auditPath, backupPrefix, maxBytes)
		if pErr != nil {
			return pErr
		}
		if commitFn != nil {
			if cErr := commitFn(); cErr != nil {
				if preservedName != "" {
					_ = os.Remove(filepath.Join(filepath.Dir(auditPath), preservedName))
					preservedName = ""
				}
				return cErr
			}
		}
		if newContent != nil {
			var wErr error
			syncWarn, wErr = fsutil.WriteFileAtomic(auditPath, newContent, 0o600)
			if wErr != nil {
				return wErr
			}
		}
		return nil
	})
	return preservedName, syncWarn, err
}

func (l Logger) List(limit int) (ListResult, error) {
	if limit <= 0 {
		limit = defaultLimit
	}
	if limit > maxLimit {
		limit = maxLimit
	}
	f, err := os.Open(l.Path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ListResult{}, nil
		}
		return ListResult{}, err
	}
	defer func() { _ = f.Close() }()

	reader := bufio.NewReaderSize(f, 64*1024)
	ring := make([]Event, limit)
	count := 0
	next := 0
	skipped := 0

	for {
		line, tooLong, readErr := readLineBounded(reader, maxAuditLineBytes)
		if tooLong {
			skipped++
		} else if len(line) > 0 {
			var ev Event
			if err := json.Unmarshal(line, &ev); err != nil {
				skipped++
			} else {
				ring[next] = ev
				next = (next + 1) % limit
				if count < limit {
					count++
				}
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return ListResult{}, readErr
		}
	}

	events := make([]Event, 0, count)
	if count > 0 {
		start := 0
		if count == limit {
			start = next
		}
		for i := range count {
			events = append(events, ring[(start+i)%limit])
		}
	}
	return ListResult{Events: events, SkippedLines: skipped}, nil
}

func readLineBounded(r *bufio.Reader, maxBytes int) ([]byte, bool, error) {
	var buf []byte
	for {
		chunk, sliceErr := r.ReadSlice('\n')
		if len(buf)+len(chunk) > maxBytes {
			if errors.Is(sliceErr, bufio.ErrBufferFull) {
				if drainErr := drainLine(r); drainErr != nil {
					return nil, true, drainErr
				}
				return nil, true, nil
			}
			return nil, true, sliceErr
		}
		buf = append(buf, chunk...)
		if sliceErr == nil {
			break
		}
		if errors.Is(sliceErr, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(sliceErr, io.EOF) {
			return bytes.TrimSpace(buf), false, io.EOF
		}
		return nil, false, sliceErr
	}
	return bytes.TrimSpace(buf), false, nil
}

func drainLine(r *bufio.Reader) error {
	for {
		_, err := r.ReadSlice('\n')
		if err == nil {
			return nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return err
	}
}

func FormatDetails(details map[string]string) string {
	if len(details) == 0 {
		return "-"
	}
	keys := make([]string, 0, len(details))
	for k := range details {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+details[k])
	}
	return strings.Join(parts, " ")
}
