package auth

import (
	"sync"
	"testing"
	"time"
)

func TestTOTPReplayGuard(t *testing.T) {
	g := NewTOTPReplayGuard()
	base := time.Unix(1700000010, 0).UTC()
	secret := "JBSWY3DPEHPK3PXP"

	// First use succeeds.
	if !g.CheckAndMark("vault.unlock", secret, "123456", base) {
		t.Fatalf("expected first TOTP use to succeed")
	}
	// Replay in same scope and 30s step fails.
	if g.CheckAndMark("vault.unlock", secret, "123456", base.Add(5*time.Second)) {
		t.Fatalf("expected replayed TOTP in same scope and step to be rejected")
	}
	// Distinct scope succeeds.
	if !g.CheckAndMark("backup.export", secret, "123456", base) {
		t.Fatalf("expected same TOTP in distinct scope to succeed")
	}
	// Empty code rejected.
	if g.CheckAndMark("vault.unlock", secret, "   ", base) {
		t.Fatalf("expected empty code to be rejected")
	}
	// After 180s retention expires, old entries are cleaned up.
	later := base.Add(181 * time.Second)
	if !g.CheckAndMark("vault.unlock", secret, "123456", later) {
		t.Fatalf("expected TOTP use after expiry window to succeed")
	}
	g.mu.Lock()
	remaining := len(g.seen)
	g.mu.Unlock()
	if remaining != 1 {
		t.Fatalf("expected expired entries to be purged, got %d remaining", remaining)
	}

	// Concurrent safety check under -race: exactly one goroutine wins.
	var wg sync.WaitGroup
	wins := 0
	var winMu sync.Mutex
	concTime := later.Add(60 * time.Second)
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if g.CheckAndMark("vault.unlock", secret, "654321", concTime) {
				winMu.Lock()
				wins++
				winMu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("expected exactly 1 winning goroutine in TOTPReplayGuard, got %d", wins)
	}
}
