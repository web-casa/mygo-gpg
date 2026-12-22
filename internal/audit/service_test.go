package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/web-casa/mygo-gpg/internal/platform"
)

func TestLoggerAppendAndListRoundTrip(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "nested", "audit.log")
	logger := New(logPath)

	// Missing file returns empty result with no error.
	res, err := logger.List(10)
	if err != nil {
		t.Fatalf("List on missing file failed: %v", err)
	}
	if len(res.Events) != 0 || res.SkippedLines != 0 {
		t.Fatalf("expected empty result for missing file, got %+v", res)
	}

	// Empty file returns empty result.
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err = logger.List(10)
	if err != nil {
		t.Fatalf("List on empty file failed: %v", err)
	}
	if len(res.Events) != 0 || res.SkippedLines != 0 {
		t.Fatalf("expected empty result for empty file, got %+v", res)
	}

	// Append 65 sequential entries (exceeds defaultLimit=50).
	const total = 65
	for i := range total {
		err := logger.Append(
			"vault-1",
			"alice",
			fmt.Sprintf("action-%03d", i),
			"ok",
			map[string]string{"seq": fmt.Sprintf("%d", i), "kind": "test"},
		)
		if err != nil {
			t.Fatalf("Append %d failed: %v", i, err)
		}
	}

	// Verify strict POSIX file permissions on Unix (Windows uses ACLs rather than POSIX mode bits).
	if runtime.GOOS != "windows" {
		info, err := os.Stat(logPath)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm()&0o077 != 0 {
			t.Fatalf("audit log permissions too permissive: %04o", info.Mode().Perm())
		}
	}

	// Default limit (limit<=0) returns latest 50 entries in chronological order.
	res, err = logger.List(0)
	if err != nil {
		t.Fatalf("List(0) failed: %v", err)
	}
	if res.SkippedLines != 0 || len(res.Events) != defaultLimit {
		t.Fatalf("expected %d events and 0 skipped, got %d events and %d skipped", defaultLimit, len(res.Events), res.SkippedLines)
	}
	if res.Events[0].Action != "action-015" || res.Events[defaultLimit-1].Action != "action-064" {
		t.Fatalf("unexpected ring buffer window: first=%q last=%q", res.Events[0].Action, res.Events[defaultLimit-1].Action)
	}

	// Reopen logger and append more entries to verify continuity.
	reopened := New(logPath)
	if err := reopened.Append("vault-1", "alice", "after-reopen", "ok", nil); err != nil {
		t.Fatalf("Append after reopen failed: %v", err)
	}
	res, err = reopened.List(maxLimit + 500) // triggers maxLimit clamp
	if err != nil {
		t.Fatalf("List(maxLimit+500) failed: %v", err)
	}
	if len(res.Events) != total+1 || res.SkippedLines != 0 {
		t.Fatalf("expected %d events after reopen, got %d (skipped=%d)", total+1, len(res.Events), res.SkippedLines)
	}
	if res.Events[len(res.Events)-1].Action != "after-reopen" {
		t.Fatalf("expected last event 'after-reopen', got %q", res.Events[len(res.Events)-1].Action)
	}
	if res.Events[0].Timestamp.IsZero() {
		t.Fatalf("expected non-zero timestamp")
	}
}

func TestLoggerCorruptTamperedTruncatedAndOversizedLines(t *testing.T) {
	evBytes := func(action string) []byte {
		b, err := json.Marshal(Event{
			Timestamp: time.Now().UTC(),
			VaultID:   "vault-1",
			Account:   "bob",
			Action:    action,
			Status:    "ok",
		})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	first := evBytes("first")
	middle := evBytes("middle")
	last := evBytes("last")

	t.Run("single-byte tamper in first middle last", func(t *testing.T) {
		cases := []struct {
			name   string
			target int
		}{
			{"first", 0},
			{"middle", 1},
			{"last", 2},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				lines := [][]byte{append([]byte(nil), first...), append([]byte(nil), middle...), append([]byte(nil), last...)}
				// Corrupt opening brace with 'X'.
				lines[tc.target][0] = 'X'
				var raw bytes.Buffer
				for _, l := range lines {
					raw.Write(l)
					raw.WriteByte('\n')
				}
				p := filepath.Join(t.TempDir(), "audit.log")
				if err := os.WriteFile(p, raw.Bytes(), 0o600); err != nil {
					t.Fatal(err)
				}
				res, err := New(p).List(10)
				if err != nil {
					t.Fatalf("List failed: %v", err)
				}
				if len(res.Events) != 2 || res.SkippedLines != 1 {
					t.Fatalf("expected 2 valid events and 1 skipped line, got events=%d skipped=%d", len(res.Events), res.SkippedLines)
				}
			})
		}
	})

	t.Run("truncated trailing line without newline", func(t *testing.T) {
		var raw bytes.Buffer
		raw.Write(first)
		raw.WriteByte('\n')
		raw.Write(middle[:len(middle)/2]) // truncated, no trailing newline
		p := filepath.Join(t.TempDir(), "audit.log")
		if err := os.WriteFile(p, raw.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := New(p).List(10)
		if err != nil {
			t.Fatalf("List failed: %v", err)
		}
		if len(res.Events) != 1 || res.SkippedLines != 1 {
			t.Fatalf("expected 1 valid event and 1 skipped truncated line, got events=%d skipped=%d", len(res.Events), res.SkippedLines)
		}
	})

	t.Run("valid trailing line without newline and blank lines", func(t *testing.T) {
		var raw bytes.Buffer
		raw.WriteString("\n   \n")
		raw.Write(first)
		raw.WriteString("\n\n")
		raw.Write(last) // no trailing newline
		p := filepath.Join(t.TempDir(), "audit.log")
		if err := os.WriteFile(p, raw.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := New(p).List(10)
		if err != nil {
			t.Fatalf("List failed: %v", err)
		}
		if len(res.Events) != 2 || res.SkippedLines != 0 {
			t.Fatalf("expected 2 valid events and 0 skipped, got events=%d skipped=%d", len(res.Events), res.SkippedLines)
		}
	})

	t.Run("deleted middle line and swapped lines parse as JSONL", func(t *testing.T) {
		// NOTE: internal/audit currently implements plain JSONL without a hash chain,
		// so deleting or swapping valid JSONL lines still parses with SkippedLines=0.
		var deleted bytes.Buffer
		deleted.Write(first)
		deleted.WriteByte('\n')
		deleted.Write(last)
		deleted.WriteByte('\n')
		p1 := filepath.Join(t.TempDir(), "deleted.log")
		if err := os.WriteFile(p1, deleted.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := New(p1).List(10)
		if err != nil || len(res.Events) != 2 || res.Events[0].Action != "first" || res.Events[1].Action != "last" {
			t.Fatalf("unexpected deleted-line result: res=%+v err=%v", res, err)
		}

		var swapped bytes.Buffer
		swapped.Write(middle)
		swapped.WriteByte('\n')
		swapped.Write(first)
		swapped.WriteByte('\n')
		p2 := filepath.Join(t.TempDir(), "swapped.log")
		if err := os.WriteFile(p2, swapped.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		res, err = New(p2).List(10)
		if err != nil || len(res.Events) != 2 || res.Events[0].Action != "middle" || res.Events[1].Action != "first" {
			t.Fatalf("unexpected swapped-line result: res=%+v err=%v", res, err)
		}
	})

	t.Run("oversized line over 1 MiB is drained and skipped", func(t *testing.T) {
		// Exceed maxAuditLineBytes by > 2 * 64 KiB so bufio.ErrBufferFull triggers drainLine().
		oversized := strings.Repeat("a", maxAuditLineBytes+192*1024)
		var raw bytes.Buffer
		raw.Write(first)
		raw.WriteByte('\n')
		raw.WriteString(oversized)
		raw.WriteByte('\n')
		raw.Write(last)
		raw.WriteByte('\n')
		// Also test oversized trailing line without newline (EOF during drain).
		raw.WriteString(strings.Repeat("b", maxAuditLineBytes+192*1024))

		p := filepath.Join(t.TempDir(), "oversized.log")
		if err := os.WriteFile(p, raw.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := New(p).List(10)
		if err != nil {
			t.Fatalf("List with oversized lines failed: %v", err)
		}
		if len(res.Events) != 2 || res.SkippedLines != 2 {
			t.Fatalf("expected 2 valid events and 2 skipped oversized lines, got events=%d skipped=%d", len(res.Events), res.SkippedLines)
		}
		if res.Events[0].Action != "first" || res.Events[1].Action != "last" {
			t.Fatalf("unexpected surrounding events: %+v", res.Events)
		}
	})

	t.Run("line just over maxAuditLineBytes ending at newline in single chunk", func(t *testing.T) {
		// Force buf+chunk > maxAuditLineBytes with sliceErr==nil.
		padding := strings.Repeat("z", maxAuditLineBytes)
		var raw bytes.Buffer
		raw.WriteString(padding)
		raw.WriteByte('\n')
		raw.Write(first)
		raw.WriteByte('\n')
		p := filepath.Join(t.TempDir(), "exact-over.log")
		if err := os.WriteFile(p, raw.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := New(p).List(10)
		if err != nil {
			t.Fatalf("List failed: %v", err)
		}
		if len(res.Events) != 1 || res.SkippedLines != 1 {
			t.Fatalf("expected 1 valid and 1 skipped, got events=%d skipped=%d", len(res.Events), res.SkippedLines)
		}
	})
}

func TestLoggerErrorPaths(t *testing.T) {
	dir := t.TempDir()

	// Parent path is a regular file -> MkdirAll fails.
	fileAsDir := filepath.Join(dir, "file")
	if err := os.WriteFile(fileAsDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := New(filepath.Join(fileAsDir, "audit.log")).Append("v", "u", "a", "ok", nil); err == nil {
		t.Fatalf("expected Append error when parent is a file")
	}

	// Target path is a directory -> OpenFile / Read fails.
	targetDir := filepath.Join(dir, "adir")
	if err := os.Mkdir(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := New(targetDir).Append("v", "u", "a", "ok", nil); err == nil {
		t.Fatalf("expected Append error when target is a directory")
	}
	if _, err := New(targetDir).List(10); err == nil {
		t.Fatalf("expected List error when target is a directory")
	}
}

func TestLoggerConcurrentAppendsRace(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "concurrent.log")
	logger := New(logPath)

	const goroutines = 12
	const perG = 15
	var wg sync.WaitGroup
	errCh := make(chan error, goroutines*perG)

	for g := range goroutines {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range perG {
				if err := logger.Append("vault-c", fmt.Sprintf("user-%d", id), "op", "ok", map[string]string{"i": fmt.Sprintf("%d", i)}); err != nil {
					errCh <- err
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatalf("concurrent Append failed: %v", err)
	}

	res, err := logger.List(goroutines * perG * 2)
	if err != nil {
		t.Fatalf("List after concurrent appends failed: %v", err)
	}
	if res.SkippedLines != 0 || len(res.Events) != goroutines*perG {
		t.Fatalf("expected %d events and 0 skipped, got %d events and %d skipped", goroutines*perG, len(res.Events), res.SkippedLines)
	}
}

func TestFormatDetails(t *testing.T) {
	if got := FormatDetails(nil); got != "-" {
		t.Fatalf("expected '-' for nil map, got %q", got)
	}
	if got := FormatDetails(map[string]string{}); got != "-" {
		t.Fatalf("expected '-' for empty map, got %q", got)
	}
	if got := FormatDetails(map[string]string{"z": "last", "a": "first", "m": "mid"}); got != "a=first m=mid z=last" {
		t.Fatalf("unexpected formatted details: %q", got)
	}
}

func TestPreserveReplaceAndAdvisoryLockCoordination(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")

	// Missing file -> PreserveExisting is a no-op.
	name, err := PreserveExisting(logPath, "pre-restore", 0)
	if err != nil || name != "" {
		t.Fatalf("expected no-op on missing audit log, got name=%q err=%v", name, err)
	}

	// Empty file -> PreserveExisting is a no-op.
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	name, err = PreserveExisting(logPath, "pre-restore", 0)
	if err != nil || name != "" {
		t.Fatalf("expected no-op on empty audit log, got name=%q err=%v", name, err)
	}

	// Populate and preserve twice rapidly -> distinct sibling backup files without clobbering.
	if err := os.WriteFile(logPath, []byte("old-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	name1, err := PreserveExisting(logPath, "pre-migrate", 1024)
	if err != nil || !strings.HasPrefix(name1, "audit.log.pre-migrate-") {
		t.Fatalf("unexpected preserve name1=%q err=%v", name1, err)
	}
	if err := os.WriteFile(logPath, []byte("old-2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	name2, syncWarn2, err := PreserveAndReplace(logPath, []byte("new-3\n"), "pre-migrate")
	if err != nil || !strings.HasPrefix(name2, "audit.log.pre-migrate-") || name2 == name1 {
		t.Fatalf("expected distinct preserve name2, got name1=%q name2=%q err=%v", name1, name2, err)
	}
	if syncWarn2 != nil && (runtime.GOOS != "windows" || !errors.Is(syncWarn2, platform.ErrDirSyncUnsupported)) {
		t.Fatalf("unexpected syncWarn2 from PreserveAndReplace: %v", syncWarn2)
	}
	if got, err := os.ReadFile(filepath.Join(dir, name1)); err != nil || string(got) != "old-1\n" {
		t.Fatalf("expected old-1 preserved, got %q err=%v", string(got), err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, name2)); err != nil || string(got) != "old-2\n" {
		t.Fatalf("expected old-2 preserved, got %q err=%v", string(got), err)
	}
	if got, err := os.ReadFile(logPath); err != nil || string(got) != "new-3\n" {
		t.Fatalf("expected replaced content new-3, got %q err=%v", string(got), err)
	}

	// ReplaceLocked writes atomically under lock (Windows tolerates ErrDirSyncUnsupported non-fatal warning).
	if syncWarn, err := ReplaceLocked(logPath, []byte("replaced-4\n")); err != nil || (syncWarn != nil && (runtime.GOOS != "windows" || !errors.Is(syncWarn, platform.ErrDirSyncUnsupported))) {
		t.Fatalf("ReplaceLocked failed: syncWarn=%v err=%v", syncWarn, err)
	}
	if got, err := os.ReadFile(logPath); err != nil || string(got) != "replaced-4\n" {
		t.Fatalf("expected replaced-4, got %q err=%v", string(got), err)
	}

	// Directory at audit path fails closed.
	dirLog := filepath.Join(dir, "audit-dir")
	if err := os.Mkdir(dirLog, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := PreserveExisting(dirLog, "pre-restore", 1024); err == nil {
		t.Fatalf("expected PreserveExisting to fail on directory audit path")
	}
}
