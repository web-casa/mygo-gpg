package app

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/web-casa/mygo-gpg/internal/fsutil"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/platform"
)

var (
	isPIDAliveFn          = isPIDAlive
	globalIntentSnapMu    sync.Mutex
	globalActiveSnapshots = make(map[string]struct{})
)

const (
	maxIntentSnapshotBytes = int64(2 << 30) // 2 GiB safety limit for immutable high-sec snapshots
	maxIntentRunes         = 160
	intentSnapshotBufBytes = 64 << 10 // 64 KiB streaming copy buffer
	intentSnapshotPrefix   = "mygo-gpg-intent-"
)

func ensurePrivateIntentTempDir(tempDir string) (string, error) {
	if strings.TrimSpace(tempDir) == "" {
		return os.TempDir(), nil
	}
	if info, err := os.Lstat(tempDir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("refusing symlink intent temp directory %q", tempDir)
		}
		if !info.IsDir() {
			return "", fmt.Errorf("intent temp path %q is not a directory", tempDir)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("stat intent temp directory: %w", err)
	}
	if err := os.MkdirAll(tempDir, 0o700); err != nil {
		return "", fmt.Errorf("create intent temp directory: %w", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(tempDir, 0o700); err != nil {
			return "", fmt.Errorf("chmod intent temp directory: %w", err)
		}
	}
	return tempDir, nil
}

// snapshotRegularFileForIntent atomically rejects symlinks, reparse points, directories, FIFOs,
// and non-regular files, captures origMode from fstat, copies srcPath once into a private 0600
// temp file inside tempDir (created 0700 when specified, otherwise os.TempDir()) while computing
// its full 64-char SHA-256 hex digest, and returns an idempotent cleanup function.
func snapshotRegularFileForIntent(ctx context.Context, tempDir, srcPath string, maxBytes int64) (snapPath string, origMode os.FileMode, size int64, fullSHA256 string, cleanup func(), err error) {
	return snapshotRegularFileForIntentTracked(ctx, tempDir, srcPath, maxBytes, nil, nil)
}

func snapshotRegularFileForIntentTracked(
	ctx context.Context,
	tempDir, srcPath string,
	maxBytes int64,
	onCreate func(path string) func(),
	createLock *sync.Mutex,
) (snapPath string, origMode os.FileMode, size int64, fullSHA256 string, cleanup func(), err error) {
	if ctx != nil && ctx.Err() != nil {
		return "", 0, 0, "", func() {}, ctx.Err()
	}
	if maxBytes <= 0 {
		maxBytes = maxIntentSnapshotBytes
	}

	src, info, err := platform.OpenRegularFileNoSymlink(srcPath)
	if err != nil {
		return "", 0, 0, "", func() {}, err
	}
	defer func() { _ = src.Close() }()

	if !info.Mode().IsRegular() {
		return "", 0, 0, "", func() {}, fmt.Errorf("refusing non-regular file %q", srcPath)
	}
	origMode = info.Mode().Perm()
	if info.Size() > maxBytes {
		return "", 0, 0, "", func() {}, fmt.Errorf("file %q exceeds high-security snapshot limit (%d bytes)", srcPath, maxBytes)
	}

	resolvedDir, err := ensurePrivateIntentTempDir(tempDir)
	if err != nil {
		return "", 0, 0, "", func() {}, err
	}

	var tmp *os.File
	var unregister func()
	if createLock != nil {
		createLock.Lock()
	}
	prefix := fmt.Sprintf("%sp%d-", intentSnapshotPrefix, os.Getpid())
	tmp, err = os.CreateTemp(resolvedDir, prefix+"*")
	if err == nil && onCreate != nil {
		unregister = onCreate(tmp.Name())
	}
	if createLock != nil {
		createLock.Unlock()
	}
	if err != nil {
		return "", 0, 0, "", func() {}, fmt.Errorf("create high-security snapshot: %w", err)
	}
	tmpPath := tmp.Name()
	var once sync.Once
	clean := func() {
		once.Do(func() {
			_ = os.Remove(tmpPath)
			if unregister != nil {
				unregister()
			}
		})
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		clean()
		return "", 0, 0, "", func() {}, fmt.Errorf("chmod high-security snapshot: %w", err)
	}

	h := sha256.New()
	buf := make([]byte, intentSnapshotBufBytes)
	var total int64
	for {
		if ctx != nil && ctx.Err() != nil {
			_ = tmp.Close()
			clean()
			return "", 0, 0, "", func() {}, ctx.Err()
		}
		n, rErr := src.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > maxBytes {
				_ = tmp.Close()
				clean()
				return "", 0, 0, "", func() {}, fmt.Errorf("file %q exceeded high-security snapshot limit (%d bytes)", srcPath, maxBytes)
			}
			chunk := buf[:n]
			if _, wErr := h.Write(chunk); wErr != nil {
				_ = tmp.Close()
				clean()
				return "", 0, 0, "", func() {}, wErr
			}
			written := 0
			for written < len(chunk) {
				nw, wErr := tmp.Write(chunk[written:])
				if wErr != nil {
					_ = tmp.Close()
					clean()
					return "", 0, 0, "", func() {}, fmt.Errorf("write high-security snapshot: %w", wErr)
				}
				written += nw
			}
		}
		if rErr != nil {
			if errors.Is(rErr, io.EOF) {
				break
			}
			_ = tmp.Close()
			clean()
			return "", 0, 0, "", func() {}, fmt.Errorf("read source for high-security snapshot: %w", rErr)
		}
	}
	if err := tmp.Close(); err != nil {
		clean()
		return "", 0, 0, "", func() {}, fmt.Errorf("finalize high-security snapshot: %w", err)
	}
	return tmpPath, origMode, total, hex.EncodeToString(h.Sum(nil)), clean, nil
}

func (s *Service) intentTmpDir() string {
	return filepath.Join(s.profiles.DataDir(), ".tmp-intent")
}

func (s *Service) trackIntentSnapshotPath(p string) func() {
	if s.activeSnapshots == nil {
		s.activeSnapshots = make(map[string]struct{})
	}
	s.activeSnapshots[p] = struct{}{}
	globalIntentSnapMu.Lock()
	globalActiveSnapshots[p] = struct{}{}
	globalIntentSnapMu.Unlock()
	return func() {
		s.intentSnapMu.Lock()
		delete(s.activeSnapshots, p)
		globalIntentSnapMu.Lock()
		delete(globalActiveSnapshots, p)
		globalIntentSnapMu.Unlock()
		s.intentSnapMu.Unlock()
	}
}

func (s *Service) snapshotForIntent(ctx context.Context, srcPath string, maxBytes int64) (snapPath string, origMode os.FileMode, size int64, fullSHA256 string, cleanup func(), err error) {
	return snapshotRegularFileForIntentTracked(
		ctx,
		s.intentTmpDir(),
		srcPath,
		maxBytes,
		s.trackIntentSnapshotPath,
		&s.intentSnapMu,
	)
}

type limitedCountingWriter struct {
	w        io.Writer
	maxBytes int64
	written  int64
}

func (l *limitedCountingWriter) Write(p []byte) (int, error) {
	if l.maxBytes > 0 && l.written+int64(len(p)) > l.maxBytes {
		return 0, fmt.Errorf("high-security directory snapshot exceeds limit (%d bytes)", l.maxBytes)
	}
	n, err := l.w.Write(p)
	l.written += int64(n)
	return n, err
}

// snapshotDirForIntent archives srcDir into a tracked 0600 .tar.gz snapshot inside the
// vault-private .tmp-intent directory while computing its exact SHA-256 hex digest.
func (s *Service) snapshotDirForIntent(ctx context.Context, srcDir string, maxBytes int64) (snapPath string, size int64, fullSHA256 string, cleanup func(), err error) {
	if ctx != nil && ctx.Err() != nil {
		return "", 0, "", func() {}, ctx.Err()
	}
	if maxBytes <= 0 {
		maxBytes = maxIntentSnapshotBytes
	}
	info, err := os.Lstat(srcDir)
	if err != nil {
		return "", 0, "", func() {}, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", 0, "", func() {}, fmt.Errorf("refusing symlink directory %q", srcDir)
	}
	if !info.IsDir() {
		return "", 0, "", func() {}, fmt.Errorf("source path %q is not a directory", srcDir)
	}
	resolvedDir, err := ensurePrivateIntentTempDir(s.intentTmpDir())
	if err != nil {
		return "", 0, "", func() {}, err
	}
	prefix := fmt.Sprintf("%sp%d-", intentSnapshotPrefix, os.Getpid())
	s.intentSnapMu.Lock()
	tmp, err := os.CreateTemp(resolvedDir, prefix+"*.tar.gz")
	var unregister func()
	if err == nil {
		unregister = s.trackIntentSnapshotPath(tmp.Name())
	}
	s.intentSnapMu.Unlock()
	if err != nil {
		return "", 0, "", func() {}, fmt.Errorf("create high-security directory snapshot: %w", err)
	}
	tmpPath := tmp.Name()
	var once sync.Once
	clean := func() {
		once.Do(func() {
			_ = os.Remove(tmpPath)
			if unregister != nil {
				unregister()
			}
		})
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		clean()
		return "", 0, "", func() {}, fmt.Errorf("chmod high-security directory snapshot: %w", err)
	}
	h := sha256.New()
	cw := &limitedCountingWriter{w: io.MultiWriter(tmp, h), maxBytes: maxBytes}
	if err := fsutil.ArchiveDirectoryTarGz(ctx, srcDir, cw, fsutil.DefaultArchiveLimits(), false); err != nil {
		_ = tmp.Close()
		clean()
		return "", 0, "", func() {}, err
	}
	if err := tmp.Close(); err != nil {
		clean()
		return "", 0, "", func() {}, fmt.Errorf("finalize high-security directory snapshot: %w", err)
	}
	return tmpPath, cw.written, hex.EncodeToString(h.Sum(nil)), clean, nil
}

// mkIntentTempDir creates a tracked 0700 staging directory inside the vault-private .tmp-intent directory.
func (s *Service) mkIntentTempDir(ctx context.Context, tag string) (dirPath string, cleanup func(), err error) {
	if ctx != nil && ctx.Err() != nil {
		return "", func() {}, ctx.Err()
	}
	resolvedDir, err := ensurePrivateIntentTempDir(s.intentTmpDir())
	if err != nil {
		return "", func() {}, err
	}
	prefix := fmt.Sprintf("%sp%d-", intentSnapshotPrefix, os.Getpid())
	if strings.TrimSpace(tag) != "" {
		prefix += tag + "-"
	}
	s.intentSnapMu.Lock()
	dir, err := os.MkdirTemp(resolvedDir, prefix+"*")
	var unregister func()
	if err == nil {
		unregister = s.trackIntentSnapshotPath(dir)
	}
	s.intentSnapMu.Unlock()
	if err != nil {
		return "", func() {}, fmt.Errorf("create high-security staging dir: %w", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(dir, 0o700); err != nil {
			_ = os.RemoveAll(dir)
			if unregister != nil {
				unregister()
			}
			return "", func() {}, fmt.Errorf("chmod high-security staging dir: %w", err)
		}
	}
	var once sync.Once
	clean := func() {
		once.Do(func() {
			_ = os.RemoveAll(dir)
			if unregister != nil {
				unregister()
			}
		})
	}
	return dir, clean, nil
}

// parseIntentSnapshotPID parses PID from filenames formatted as "mygo-gpg-intent-p<pid>-...".
func parseIntentSnapshotPID(name string) (int, bool) {
	prefix := intentSnapshotPrefix + "p"
	if !strings.HasPrefix(name, prefix) {
		return 0, false
	}
	rest := name[len(prefix):]
	dash := strings.IndexByte(rest, '-')
	if dash <= 0 {
		return 0, false
	}
	pidStr := rest[:dash]
	for i := 0; i < len(pidStr); i++ {
		if pidStr[i] < '0' || pidStr[i] > '9' {
			return 0, false
		}
	}
	pid, err := strconv.Atoi(pidStr)
	if err != nil || pid <= 0 {
		return 0, false
	}
	return pid, true
}

// verifyFileSHA256 verifies that path is a regular (non-symlink) file whose SHA-256 matches expectedHex.
func verifyFileSHA256(path, expectedHex string) error {
	want := strings.ToLower(strings.TrimSpace(expectedHex))
	if want == "" {
		return nil
	}
	f, info, err := platform.OpenRegularFileNoSymlink(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing non-regular snapshot %q", path)
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("hash snapshot %q: %w", path, err)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return fmt.Errorf("snapshot SHA-256 mismatch for %q: expected %s, got %s", path, abbrevSHA256(want), abbrevSHA256(got))
	}
	return nil
}

// sweepStaleIntentSnapshots removes orphaned mygo-gpg-intent-* files/dirs inside the vault-private
// .tmp-intent directory that are not tracked as active by this Service instance and do not belong
// to another live process.
func (s *Service) sweepStaleIntentSnapshots() {
	dir := s.intentTmpDir()
	s.intentSnapMu.Lock()
	defer s.intentSnapMu.Unlock()
	globalIntentSnapMu.Lock()
	defer globalIntentSnapMu.Unlock()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	selfPID := os.Getpid()
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, intentSnapshotPrefix) {
			continue
		}
		full := filepath.Join(dir, name)
		if _, active := s.activeSnapshots[full]; active {
			continue
		}
		if _, active := globalActiveSnapshots[full]; active {
			continue
		}
		if pid, ok := parseIntentSnapshotPID(name); ok && pid != selfPID && isPIDAliveFn(pid) {
			continue
		}
		if entry.IsDir() {
			_ = os.RemoveAll(full)
		} else {
			_ = os.Remove(full)
		}
	}
}

func bytesSHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// abbrevSHA256 returns the first 16 hex characters followed by an ellipsis so users clearly see
// the digest displayed in prompts is abbreviated.
func abbrevSHA256(fullHex string) string {
	s := strings.ToLower(strings.TrimSpace(fullHex))
	if len(s) >= 16 {
		return s[:16] + "…"
	}
	return s
}

func intentKeyHint(keyQuery string) string {
	s := strings.TrimSpace(pgp.SanitizeUIDDisplay(keyQuery))
	if s == "" {
		return ""
	}
	compact := strings.ReplaceAll(s, " ", "")
	if isHexString(compact) && len(compact) >= 8 {
		return "…" + strings.ToUpper(compact[len(compact)-8:])
	}
	runes := []rune(s)
	if len(runes) > 24 {
		return string(runes[:23]) + "…"
	}
	return s
}

func isHexString(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

func truncateRunes(s string, maxLen int) string {
	if maxLen <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= maxLen {
		return s
	}
	r := []rune(s)
	if maxLen == 1 {
		return "…"
	}
	return string(r[:maxLen-1]) + "…"
}

// formatOpIntent builds a sanitized, bounded (<=160 runes) human-readable operation intent summary
// suitable for biometric dialogs and app-level confirmation banners.
func formatOpIntent(verb, target, fullSHA256, keyHint string) string {
	v := strings.TrimSpace(pgp.SanitizeUIDDisplay(verb))
	tgt := strings.TrimSpace(pgp.SanitizeUIDDisplay(target))
	kh := intentKeyHint(keyHint)
	if v == "" {
		v = "Authorize operation"
	}

	var suffix strings.Builder
	if strings.TrimSpace(fullSHA256) != "" {
		suffix.WriteString(" (sha256:")
		suffix.WriteString(abbrevSHA256(fullSHA256))
		suffix.WriteString(")")
	}
	if kh != "" {
		suffix.WriteString(" [key ")
		suffix.WriteString(kh)
		suffix.WriteString("]")
	}
	suf := suffix.String()

	if tgt != "" {
		// Reserve space for ` "..."` around target plus suffix so the digest and key hint stay intact.
		targetBudget := maxIntentRunes - utf8.RuneCountInString(v) - utf8.RuneCountInString(suf) - 3
		if targetBudget >= 4 {
			tgt = truncateRunes(tgt, targetBudget)
			return truncateRunes(v+` "`+tgt+`"`+suf, maxIntentRunes)
		}
	}
	return truncateRunes(v+suf, maxIntentRunes)
}

// intentDisplayForSlot reports whether the hardware unlock provider for slot displays promptReason
// inside its OS/hardware dialog ("os_biometric_dialog"), falls back to the registered observer
// channel (e.g. "app_ui_only" or "cli_stderr"), or honestly reports "none" when no channel exists.
func intentDisplayForSlot(slot *hwunlock.HardwareSlot, reg *hwunlock.Registry, observerChannel string) string {
	if slot != nil && reg != nil {
		if p, err := reg.Get(slot.Kind); err == nil && p.Available().DisplaysPromptReason {
			return "os_biometric_dialog"
		}
	}
	if ch := strings.TrimSpace(observerChannel); ch != "" {
		return ch
	}
	return "none"
}

func auditWithIntent(details map[string]string, meta SessionMeta, inputSHA256 string) map[string]string {
	out := make(map[string]string, len(details)+3)
	for k, v := range details {
		out[k] = v
	}
	if meta.Intent != "" {
		out["intent"] = meta.Intent
	}
	if meta.IntentDisplay != "" {
		out["intent_display"] = meta.IntentDisplay
	}
	if inputSHA256 != "" {
		out["input_sha256"] = inputSHA256
	}
	return out
}
