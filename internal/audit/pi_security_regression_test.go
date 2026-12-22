package audit

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPiP107PreserveCommitAndReplaceHoldsLockContinuously(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	logger := New(logPath)

	if err := logger.Append("v1", "alice", "before-restore", "ok", nil); err != nil {
		t.Fatal(err)
	}

	appendDone := make(chan error, 1)
	commitStarted := make(chan struct{})
	newContent := []byte(`{"timestamp":"2026-01-01T00:00:00Z","vault_id":"v1","account":"alice","action":"restored-entry","status":"ok"}` + "\n")

	var preserved string
	var err error
	done := make(chan struct{})
	go func() {
		defer close(done)
		preserved, _, err = PreserveCommitAndReplace(logPath, "pre-restore", 1024*1024, newContent, func() error {
			close(commitStarted)
			go func() {
				appendDone <- logger.Append("v1", "alice", "concurrent-during-restore", "ok", nil)
			}()
			// Wait briefly: concurrent Append MUST stay blocked on audit.lock!
			select {
			case aErr := <-appendDone:
				t.Errorf("PI-P1-07: concurrent Append bypassed audit.lock during PreserveCommitAndReplace (err=%v)", aErr)
				appendDone <- aErr
			case <-time.After(150 * time.Millisecond):
			}
			return nil
		})
	}()
	<-commitStarted
	<-done
	if err != nil {
		t.Fatalf("PreserveCommitAndReplace failed: %v", err)
	}
	if preserved == "" || !strings.HasPrefix(preserved, "audit.log.pre-restore-") {
		t.Fatalf("expected preserved backup name, got %q", preserved)
	}

	// Wait for blocked Append to finish after lock release.
	if aErr := <-appendDone; aErr != nil {
		t.Fatalf("concurrent Append failed after lock release: %v", aErr)
	}

	// Existing pre-restore entry must be preserved.
	prevBytes, err := os.ReadFile(filepath.Join(dir, preserved))
	if err != nil || !strings.Contains(string(prevBytes), "before-restore") {
		t.Fatalf("expected preserved file to contain before-restore, got %q err=%v", string(prevBytes), err)
	}

	// Restored entry AND concurrent Append MUST both be present (concurrent Append NOT overwritten!).
	res, err := logger.List(10)
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	if len(res.Events) != 2 || res.SkippedLines != 0 {
		t.Fatalf("PI-P1-07: expected 2 events (restored + concurrent), got %+v", res)
	}
	if res.Events[0].Action != "restored-entry" || res.Events[1].Action != "concurrent-during-restore" {
		t.Fatalf("PI-P1-07: unexpected event ordering: %+v", res.Events)
	}

	// commitFn failure MUST clean up newly created preserved sibling and leave audit.log intact.
	beforeCommitFail, _ := filepath.Glob(filepath.Join(dir, "audit.log.pre-fail-*"))
	if pName, _, cErr := PreserveCommitAndReplace(logPath, "pre-fail", 1024*1024, []byte("should-not-write\n"), func() error {
		return errors.New("simulated commit failure")
	}); cErr == nil || pName != "" {
		t.Fatalf("expected commit error and empty preservedName, got pName=%q err=%v", pName, cErr)
	}
	afterCommitFail, _ := filepath.Glob(filepath.Join(dir, "audit.log.pre-fail-*"))
	if len(beforeCommitFail) != len(afterCommitFail) {
		t.Fatalf("expected preserved backup file to be cleaned up on commitFn failure: %v", afterCommitFail)
	}
	cur, err := logger.List(10)
	if err != nil || len(cur.Events) != 2 {
		t.Fatalf("expected audit.log untouched after commitFn failure, got %+v err=%v", cur, err)
	}

	// nil newContent preserves without overwriting audit.log.
	pNil, _, err := PreserveCommitAndReplace(logPath, "pre-nil", 1024*1024, nil, func() error { return nil })
	if err != nil || pNil == "" {
		t.Fatalf("expected nil newContent to preserve cleanly, got pNil=%q err=%v", pNil, err)
	}
	curAfterNil, err := logger.List(10)
	if err != nil || len(curAfterNil.Events) != 2 {
		t.Fatalf("expected audit.log unchanged when newContent is nil, got %+v err=%v", curAfterNil, err)
	}
}
