package ui

import (
	"crypto/sha256"
	"crypto/subtle"
	"sync"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/transfer"
	mui "github.com/egoist/mygo/ui"
)

// ClipboardBackend abstracts system clipboard operations so headless UI tests
// can verify concealed writes and hash-checked auto-clear deterministically.
type ClipboardBackend interface {
	WriteConcealed(text string) error
	ReadText() string
	Clear()
}

// MyGoClipboard implements ClipboardBackend using mygo.Clipboard with Concealed=true
// (macOS org.nspasteboard.ConcealedType, Windows ExcludeClipboardContentFromMonitorProcessing,
// Linux KDE x-kde-passwordManagerHint).
type MyGoClipboard struct{}

func (MyGoClipboard) WriteConcealed(text string) error {
	return mygo.Clipboard.Write(transfer.TextData(text), mygo.ClipboardOptions{Concealed: true})
}

func (MyGoClipboard) ReadText() string {
	return mygo.Clipboard.ReadText()
}

func (MyGoClipboard) Clear() {
	mygo.Clipboard.Clear()
}

// TimerScheduler schedules callbacks on the UI clock (wired to c.After in views/tests).
type TimerScheduler func(d time.Duration, fn func()) (cancel func())

// SecureClipboard writes confidential text using platform concealed hints and clears the
// clipboard after TTL ONLY if the clipboard still contains the exact SHA-256 digest we wrote.
type SecureClipboard struct {
	mu        sync.Mutex
	backend   ClipboardBackend
	schedule  TimerScheduler
	onCleared func()

	armed        bool
	savedHash    [32]byte
	gen          uint64
	cancel       func()
	remainingVal int
	remaining    *mui.Signal[int]
}

// NewSecureClipboard constructs a SecureClipboard backed by backend (defaults to MyGoClipboard).
func NewSecureClipboard(backend ClipboardBackend, onCleared func()) *SecureClipboard {
	if backend == nil {
		backend = MyGoClipboard{}
	}
	return &SecureClipboard{
		backend:   backend,
		onCleared: onCleared,
		remaining: mui.NewSignal(0),
	}
}

// BindScheduler connects the clipboard auto-clear countdown to the UI window's clock (c.After).
func (sc *SecureClipboard) BindScheduler(fn TimerScheduler) {
	sc.mu.Lock()
	sc.schedule = fn
	sc.mu.Unlock()
}

// Remaining returns a reactive signal containing seconds left until clipboard auto-clear (0 when idle).
func (sc *SecureClipboard) Remaining() *mui.Signal[int] {
	return sc.remaining
}

// CopySensitive writes text with platform concealed hints and starts an auto-clear timer.
// ttlSeconds <= 0 disables auto-clear while still writing concealed.
func (sc *SecureClipboard) CopySensitive(text string, ttlSeconds int) error {
	if err := sc.backend.WriteConcealed(text); err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(text))

	sc.mu.Lock()
	if sc.cancel != nil {
		sc.cancel()
		sc.cancel = nil
	}
	sc.gen++
	gen := sc.gen
	sc.savedHash = digest
	sc.armed = true
	sched := sc.schedule
	sc.mu.Unlock()

	if ttlSeconds <= 0 {
		sc.mu.Lock()
		sc.remainingVal = 0
		sc.mu.Unlock()
		sc.remaining.Set(0)
		return nil
	}

	sc.mu.Lock()
	sc.remainingVal = ttlSeconds
	sc.mu.Unlock()
	sc.remaining.Set(ttlSeconds)
	if sched != nil {
		sc.scheduleTick(gen, ttlSeconds)
	}
	return nil
}

func (sc *SecureClipboard) scheduleTick(gen uint64, secsLeft int) {
	sc.mu.Lock()
	if !sc.armed || sc.gen != gen || sc.schedule == nil {
		sc.mu.Unlock()
		return
	}
	sched := sc.schedule
	sc.mu.Unlock()

	cancel := sched(time.Second, func() {
		sc.mu.Lock()
		if !sc.armed || sc.gen != gen {
			sc.mu.Unlock()
			return
		}
		sc.cancel = nil
		next := secsLeft - 1
		if next > 0 {
			sc.remainingVal = next
			sc.mu.Unlock()
			sc.remaining.Set(next)
			sc.scheduleTick(gen, next)
			return
		}
		// Expired: verify current clipboard still matches savedHash before clearing!
		expected := sc.savedHash
		sc.disarmLocked(true)
		sc.remainingVal = 0
		cb := sc.onCleared
		sc.mu.Unlock()

		sc.remaining.Set(0)
		if sc.clearIfHashMatches(expected) && cb != nil {
			cb()
		}
	})

	sc.mu.Lock()
	if sc.armed && sc.gen == gen {
		sc.cancel = cancel
	} else if cancel != nil {
		cancel()
	}
	sc.mu.Unlock()
}

// ClearNowIfOwned immediately clears the system clipboard ONLY if its current content matches
// the last sensitive text we copied (called on Vault Lock, Clear button, and App Quit on the UI thread).
func (sc *SecureClipboard) ClearNowIfOwned() bool {
	return sc.clearNowIfOwned(true)
}

// ClearNowIfOwnedAsync immediately clears the system clipboard if its current content matches
// the last sensitive text we copied, without mutating reactive UI signals. Safe to call from
// any thread (e.g. OS power/tray/quit callbacks). Call SyncRemaining on the UI thread afterwards.
func (sc *SecureClipboard) ClearNowIfOwnedAsync() bool {
	return sc.clearNowIfOwned(false)
}

// SyncRemaining pushes the latest internal countdown value into the reactive Remaining signal.
// Must be called on the UI thread.
func (sc *SecureClipboard) SyncRemaining() {
	sc.mu.Lock()
	val := sc.remainingVal
	sc.mu.Unlock()
	sc.remaining.Set(val)
}

func (sc *SecureClipboard) clearNowIfOwned(onUIThread bool) bool {
	sc.mu.Lock()
	if !sc.armed {
		sc.mu.Unlock()
		return false
	}
	expected := sc.savedHash
	sc.disarmLocked(onUIThread)
	sc.remainingVal = 0
	sc.mu.Unlock()

	if onUIThread {
		sc.remaining.Set(0)
	}
	return sc.clearIfHashMatches(expected)
}

// Cancel stops any running countdown timer without touching the clipboard (used on view teardown).
// Must be called on the UI thread because the underlying timer cancel hook belongs to the UI loop.
func (sc *SecureClipboard) Cancel() {
	sc.mu.Lock()
	cancel := sc.cancel
	sc.cancel = nil
	sc.disarmLocked(false)
	sc.remainingVal = 0
	sc.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	sc.remaining.Set(0)
}

func (sc *SecureClipboard) disarmLocked(cancelTimer bool) {
	sc.gen++
	if cancelTimer && sc.cancel != nil {
		sc.cancel()
		sc.cancel = nil
	}
	sc.armed = false
	for i := range sc.savedHash {
		sc.savedHash[i] = 0
	}
}

func (sc *SecureClipboard) clearIfHashMatches(expected [32]byte) bool {
	current := sc.backend.ReadText()
	if current == "" {
		return false
	}
	actual := sha256.Sum256([]byte(current))
	if subtle.ConstantTimeCompare(actual[:], expected[:]) == 1 {
		sc.backend.Clear()
		return true
	}
	return false
}
