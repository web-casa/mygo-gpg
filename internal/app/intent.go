package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/platform"
)

const (
	maxIntentSnapshotBytes = int64(2 << 30) // 2 GiB safety limit for immutable high-sec snapshots
	maxIntentRunes         = 160
	intentSnapshotBufBytes = 64 << 10 // 64 KiB streaming copy buffer
)

// snapshotRegularFileForIntent atomically rejects symlinks, reparse points, directories, FIFOs,
// and non-regular files, copies srcPath once into a private 0600 temp file while computing its
// full 64-char SHA-256 hex digest, and returns an idempotent cleanup function.
func snapshotRegularFileForIntent(ctx context.Context, srcPath string, maxBytes int64) (snapPath string, size int64, fullSHA256 string, cleanup func(), err error) {
	if ctx != nil && ctx.Err() != nil {
		return "", 0, "", func() {}, ctx.Err()
	}
	if maxBytes <= 0 {
		maxBytes = maxIntentSnapshotBytes
	}

	src, info, err := platform.OpenRegularFileNoSymlink(srcPath)
	if err != nil {
		return "", 0, "", func() {}, err
	}
	defer func() { _ = src.Close() }()

	if !info.Mode().IsRegular() {
		return "", 0, "", func() {}, fmt.Errorf("refusing non-regular file %q", srcPath)
	}
	if info.Size() > maxBytes {
		return "", 0, "", func() {}, fmt.Errorf("file %q exceeds high-security snapshot limit (%d bytes)", srcPath, maxBytes)
	}

	tmp, err := os.CreateTemp("", "mygo-gpg-intent-*")
	if err != nil {
		return "", 0, "", func() {}, fmt.Errorf("create high-security snapshot: %w", err)
	}
	tmpPath := tmp.Name()
	var once sync.Once
	clean := func() {
		once.Do(func() {
			_ = os.Remove(tmpPath)
		})
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		clean()
		return "", 0, "", func() {}, fmt.Errorf("chmod high-security snapshot: %w", err)
	}

	h := sha256.New()
	buf := make([]byte, intentSnapshotBufBytes)
	var total int64
	for {
		if ctx != nil && ctx.Err() != nil {
			_ = tmp.Close()
			clean()
			return "", 0, "", func() {}, ctx.Err()
		}
		n, rErr := src.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > maxBytes {
				_ = tmp.Close()
				clean()
				return "", 0, "", func() {}, fmt.Errorf("file %q exceeded high-security snapshot limit (%d bytes)", srcPath, maxBytes)
			}
			chunk := buf[:n]
			if _, wErr := h.Write(chunk); wErr != nil {
				_ = tmp.Close()
				clean()
				return "", 0, "", func() {}, wErr
			}
			written := 0
			for written < len(chunk) {
				nw, wErr := tmp.Write(chunk[written:])
				if wErr != nil {
					_ = tmp.Close()
					clean()
					return "", 0, "", func() {}, fmt.Errorf("write high-security snapshot: %w", wErr)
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
			return "", 0, "", func() {}, fmt.Errorf("read source for high-security snapshot: %w", rErr)
		}
	}
	if err := tmp.Close(); err != nil {
		clean()
		return "", 0, "", func() {}, fmt.Errorf("finalize high-security snapshot: %w", err)
	}
	return tmpPath, total, hex.EncodeToString(h.Sum(nil)), clean, nil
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
// inside its OS/hardware dialog ("os_biometric_dialog") or relies on app UI visibility ("app_ui_only").
func intentDisplayForSlot(slot *hwunlock.HardwareSlot, reg *hwunlock.Registry) string {
	if slot == nil || reg == nil {
		return "app_ui_only"
	}
	p, err := reg.Get(slot.Kind)
	if err != nil {
		return "app_ui_only"
	}
	if p.Available().DisplaysPromptReason {
		return "os_biometric_dialog"
	}
	return "app_ui_only"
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
