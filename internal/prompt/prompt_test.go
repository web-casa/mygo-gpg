package prompt

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

type countingReader struct {
	calls atomic.Int64
	err   error
}

func (c *countingReader) Read([]byte) (int, error) {
	c.calls.Add(1)
	if c.err != nil {
		return 0, c.err
	}
	return 0, errors.New("reader must not be called")
}

func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stderr = w
	defer func() { os.Stderr = orig }()

	fn()

	if err := w.Close(); err != nil {
		t.Fatalf("close stderr writer: %v", err)
	}
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, r); err != nil {
		t.Fatalf("read captured stderr: %v", err)
	}
	_ = r.Close()
	return buf.String()
}

func TestPipedMultiPromptDoesNotSwallowLinesAndDetectsEOF(t *testing.T) {
	SetReader(strings.NewReader("pass-one\npass-one\n123456\n"))
	defer SetReader(nil)

	pw, err := ReadConfirmedSecret("pw", "confirm")
	if err != nil || pw != "pass-one" {
		t.Fatalf("ReadConfirmedSecret failed: %q err=%v", pw, err)
	}
	totp, err := ReadSecret("totp")
	if err != nil || totp != "123456" {
		t.Fatalf("second ReadSecret swallowed line: got %q err=%v", totp, err)
	}
	if _, err := ReadSecret("eof"); err == nil {
		t.Fatalf("expected explicit error on immediate EOF with zero bytes")
	}
}

func TestReadLineAndEOFWithPartialLine(t *testing.T) {
	SetReader(strings.NewReader("  alice  \r\npartial-no-newline"))
	defer SetReader(nil)

	line, err := ReadLine("user")
	if err != nil || line != "alice" {
		t.Fatalf("ReadLine = %q, err=%v; want \"alice\"", line, err)
	}
	partial, err := ReadSecret("tail")
	if err != nil || partial != "partial-no-newline" {
		t.Fatalf("EOF partial line = %q, err=%v", partial, err)
	}
	if _, err := ReadLine("empty-eof"); err == nil {
		t.Fatal("expected error on empty EOF in ReadLine")
	}
}

func TestReadSecretCRLFStrippingAndConfirmedMismatch(t *testing.T) {
	SetReader(strings.NewReader("secret\r\nfirst\r\nsecond\r\n"))
	defer SetReader(nil)

	got, err := ReadSecret("s")
	if err != nil || got != "secret" {
		t.Fatalf("CRLF stripping failed: got %q err=%v", got, err)
	}
	if _, err := ReadConfirmedSecret("p1", "p2"); err == nil || !strings.Contains(err.Error(), "do not match") {
		t.Fatalf("expected mismatch error, got %v", err)
	}
}

func TestReadConfirmedSecretEOFErrorsAndNonEOFReturn(t *testing.T) {
	SetReader(strings.NewReader(""))
	defer SetReader(nil)
	if _, err := ReadConfirmedSecret("p1", "p2"); err == nil {
		t.Fatal("expected error on EOF at first prompt")
	}

	SetReader(strings.NewReader("only-first\n"))
	if _, err := ReadConfirmedSecret("p1", "p2"); err == nil {
		t.Fatal("expected error on EOF at second prompt")
	}

	boom := errors.New("broken pipe")
	SetReader(errReader{err: boom})
	if _, err := ReadSecret("boom"); !errors.Is(err, boom) {
		t.Fatalf("expected underlying reader error %v, got %v", boom, err)
	}

	// EOF reader directly.
	SetReader(errReader{err: io.EOF})
	if _, err := ReadSecret("eof"); err == nil {
		t.Fatal("expected explicit error on io.EOF")
	}
}

func TestSetReaderNilResetsToStdin(t *testing.T) {
	SetReader(strings.NewReader("custom\n"))
	SetReader(nil)

	stdinMu.Lock()
	isStdin := stdinSource == os.Stdin
	stdinMu.Unlock()
	if !isStdin {
		t.Fatal("expected SetReader(nil) to reset stdinSource to os.Stdin")
	}
}

func TestNonInteractiveContextDoesNotWriteOrRead(t *testing.T) {
	cr := &countingReader{}
	SetReader(cr)
	defer SetReader(nil)

	ctx := WithNonInteractive(context.Background())
	if !IsNonInteractiveContext(ctx) {
		t.Fatal("expected WithNonInteractive context to report non-interactive")
	}
	if IsNonInteractiveContext(nil) { //nolint:staticcheck // SA1012: intentionally test nil context handling
		t.Fatal("expected nil context to be interactive when global flag is false")
	}
	if !IsNonInteractiveContext(WithNonInteractive(nil)) { //nolint:staticcheck // SA1012: intentionally test nil context handling
		t.Fatal("expected WithNonInteractive(nil) to report non-interactive")
	}

	stderr := captureStderr(t, func() {
		if _, err := ReadLineContext(ctx, "Vault username"); !errors.Is(err, ErrNonInteractivePrompt) || !strings.Contains(err.Error(), "Vault username") {
			t.Fatalf("ReadLineContext err = %v; want ErrNonInteractivePrompt with label", err)
		}
		if _, err := ReadSecretContext(ctx, "Master password"); !errors.Is(err, ErrNonInteractivePrompt) || !strings.Contains(err.Error(), "Master password") {
			t.Fatalf("ReadSecretContext err = %v; want ErrNonInteractivePrompt with label", err)
		}
		if _, err := ReadConfirmedSecretContext(ctx, "New password", "Confirm password"); !errors.Is(err, ErrNonInteractivePrompt) || !strings.Contains(err.Error(), "New password") {
			t.Fatalf("ReadConfirmedSecretContext err = %v; want ErrNonInteractivePrompt with label", err)
		}
	})

	if stderr != "" {
		t.Fatalf("expected nothing written to stderr in non-interactive mode, got %q", stderr)
	}
	if got := cr.calls.Load(); got != 0 {
		t.Fatalf("expected reader not to be called in non-interactive mode, got %d calls", got)
	}
}

func TestSetNonInteractiveRestoreAndGlobalOverride(t *testing.T) {
	cr := &countingReader{}
	SetReader(cr)
	defer SetReader(nil)

	if IsNonInteractive() {
		t.Fatal("expected default global non-interactive mode to be false")
	}
	restore := SetNonInteractive(true)
	if !IsNonInteractive() || !IsNonInteractiveContext(context.Background()) || !IsNonInteractiveContext(nil) { //nolint:staticcheck // SA1012: intentionally test nil context handling
		t.Fatal("expected global non-interactive mode to be active")
	}

	stderr := captureStderr(t, func() {
		if _, err := ReadLine("user"); !errors.Is(err, ErrNonInteractivePrompt) {
			t.Fatalf("ReadLine err = %v; want ErrNonInteractivePrompt", err)
		}
		if _, err := ReadSecret("pass"); !errors.Is(err, ErrNonInteractivePrompt) {
			t.Fatalf("ReadSecret err = %v; want ErrNonInteractivePrompt", err)
		}
		if _, err := ReadConfirmedSecret("p1", "p2"); !errors.Is(err, ErrNonInteractivePrompt) {
			t.Fatalf("ReadConfirmedSecret err = %v; want ErrNonInteractivePrompt", err)
		}
	})
	if stderr != "" {
		t.Fatalf("expected no stderr output with global non-interactive mode, got %q", stderr)
	}
	if cr.calls.Load() != 0 {
		t.Fatalf("expected 0 reader calls with global non-interactive mode, got %d", cr.calls.Load())
	}

	restore()
	if IsNonInteractive() {
		t.Fatal("expected restore() to revert global non-interactive mode to false")
	}

	// Verify restore is idempotent and does not clobber subsequent changes.
	restore2 := SetNonInteractive(true)
	defer restore2()
	restore()
	if !IsNonInteractive() {
		t.Fatal("expected second call to earlier restore() to be a no-op")
	}
	restore2()
	if IsNonInteractive() {
		t.Fatal("expected restore2() to revert to false")
	}

	// Interactive prompt works again after restore.
	SetReader(strings.NewReader("ok-user\n"))
	got, err := ReadLine("user")
	if err != nil || got != "ok-user" {
		t.Fatalf("ReadLine after restore = %q, err=%v; want \"ok-user\"", got, err)
	}
}

func TestCanceledContextAbortsBeforeWriteOrRead(t *testing.T) {
	cr := &countingReader{}
	SetReader(cr)
	defer SetReader(nil)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	// Even when non-interactive is also set, canceled ctx should return ctx.Err() first.
	niCanceledCtx := WithNonInteractive(ctx)

	stderr := captureStderr(t, func() {
		if _, err := ReadLineContext(ctx, "line"); !errors.Is(err, context.Canceled) {
			t.Fatalf("ReadLineContext err = %v; want context.Canceled", err)
		}
		if _, err := ReadSecretContext(ctx, "secret"); !errors.Is(err, context.Canceled) {
			t.Fatalf("ReadSecretContext err = %v; want context.Canceled", err)
		}
		if _, err := ReadConfirmedSecretContext(ctx, "p1", "p2"); !errors.Is(err, context.Canceled) {
			t.Fatalf("ReadConfirmedSecretContext err = %v; want context.Canceled", err)
		}
		if _, err := ReadSecretContext(niCanceledCtx, "secret"); !errors.Is(err, context.Canceled) {
			t.Fatalf("ReadSecretContext(non-interactive+canceled) err = %v; want context.Canceled", err)
		}
	})
	if stderr != "" {
		t.Fatalf("expected no stderr output for canceled context, got %q", stderr)
	}
	if cr.calls.Load() != 0 {
		t.Fatalf("expected 0 reader calls for canceled context, got %d", cr.calls.Load())
	}
}

func TestConcurrentMixedInteractiveAndNonInteractiveContexts(t *testing.T) {
	const workers = 16
	var lines strings.Builder
	for i := 0; i < workers; i++ {
		lines.WriteString("tok\n")
	}
	SetReader(strings.NewReader(lines.String()))
	defer SetReader(nil)

	var wg sync.WaitGroup
	errs := make(chan error, workers*2)
	var interactiveOK atomic.Int64
	var nonInteractiveBlocked atomic.Int64

	for i := 0; i < workers; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			got, err := ReadSecretContext(context.Background(), "interactive")
			if err != nil {
				errs <- err
				return
			}
			if got != "tok" {
				errs <- errors.New("unexpected interactive token: " + got)
				return
			}
			interactiveOK.Add(1)
		}()
		go func() {
			defer wg.Done()
			ctx := WithNonInteractive(context.Background())
			_, err := ReadSecretContext(ctx, "non-interactive")
			if !errors.Is(err, ErrNonInteractivePrompt) {
				errs <- err
				return
			}
			nonInteractiveBlocked.Add(1)
		}()
	}

	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent prompt error: %v", err)
	}
	if interactiveOK.Load() != workers {
		t.Fatalf("interactiveOK = %d, want %d", interactiveOK.Load(), workers)
	}
	if nonInteractiveBlocked.Load() != workers {
		t.Fatalf("nonInteractiveBlocked = %d, want %d", nonInteractiveBlocked.Load(), workers)
	}
}

func TestConcurrentSetNonInteractiveRaceSafety(t *testing.T) {
	defer SetNonInteractive(false)()
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			restore := SetNonInteractive(i%2 == 0)
			_ = IsNonInteractive()
			_ = IsNonInteractiveContext(context.Background())
			_ = IsNonInteractiveContext(WithNonInteractive(context.Background()))
			restore()
		}(i)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_ = IsNonInteractive()
				_ = IsNonInteractiveContext(nil) //nolint:staticcheck // SA1012: intentionally test nil context handling
			}
		}()
	}
	wg.Wait()
}

func TestReadConfirmedSecretContextHappyAndMismatch(t *testing.T) {
	SetReader(strings.NewReader("alpha\nalpha\nbeta\ngamma\n"))
	defer SetReader(nil)

	got, err := ReadConfirmedSecretContext(context.Background(), "p1", "p2")
	if err != nil || got != "alpha" {
		t.Fatalf("ReadConfirmedSecretContext = %q, err=%v; want \"alpha\"", got, err)
	}
	if _, err := ReadConfirmedSecretContext(context.Background(), "p1", "p2"); err == nil || !strings.Contains(err.Error(), "do not match") {
		t.Fatalf("expected mismatch error, got %v", err)
	}
}
