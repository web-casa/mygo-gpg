package prompt

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/term"
)

// ErrNonInteractivePrompt is returned when a prompt is requested while non-interactive mode is active.
var ErrNonInteractivePrompt = errors.New("interactive prompt is disabled in non-interactive mode")

type nonInteractiveCtxKey struct{}

var (
	nonInteractive atomic.Bool

	stdinMu     sync.Mutex
	stdinReader *bufio.Reader
	stdinSource io.Reader = os.Stdin
)

// WithNonInteractive returns a derived context that disables interactive prompts.
func WithNonInteractive(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, nonInteractiveCtxKey{}, true)
}

// IsNonInteractive reports whether process-level non-interactive mode is enabled.
func IsNonInteractive() bool {
	return nonInteractive.Load()
}

// IsNonInteractiveContext reports whether ctx or the process-level flag disables interactive prompts.
func IsNonInteractiveContext(ctx context.Context) bool {
	if nonInteractive.Load() {
		return true
	}
	if ctx == nil {
		return false
	}
	enabled, _ := ctx.Value(nonInteractiveCtxKey{}).(bool)
	return enabled
}

// SetNonInteractive toggles process-level non-interactive mode in a concurrency-safe manner
// and returns a restore function that reverts to the previous setting.
func SetNonInteractive(enabled bool) (restore func()) {
	prev := nonInteractive.Swap(enabled)
	var once sync.Once
	return func() {
		once.Do(func() {
			nonInteractive.Store(prev)
		})
	}
}

func checkPromptAllowed(ctx context.Context, label string) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if IsNonInteractiveContext(ctx) {
		return fmt.Errorf("%w: %s", ErrNonInteractivePrompt, label)
	}
	return nil
}

// SetReader overrides the non-TTY input reader (intended for tests and piped harnesses).
func SetReader(r io.Reader) {
	stdinMu.Lock()
	defer stdinMu.Unlock()
	if r == nil {
		r = os.Stdin
	}
	stdinSource = r
	stdinReader = bufio.NewReader(r)
}

func sharedReaderLocked() *bufio.Reader {
	if stdinReader == nil {
		stdinReader = bufio.NewReader(stdinSource)
	}
	return stdinReader
}

func readNonTTYLine() (string, error) {
	stdinMu.Lock()
	defer stdinMu.Unlock()
	line, err := sharedReaderLocked().ReadString('\n')
	if err != nil {
		if errors.Is(err, io.EOF) {
			if len(line) == 0 {
				return "", errors.New("no input available on stdin")
			}
			return line, nil
		}
		return "", err
	}
	return line, nil
}

// ReadLineContext prompts for a line on stderr and reads from stdin (reusing one buffered reader for pipes).
func ReadLineContext(ctx context.Context, label string) (string, error) {
	if err := checkPromptAllowed(ctx, label); err != nil {
		return "", err
	}
	_, _ = fmt.Fprintf(os.Stderr, "%s: ", label)
	line, err := readNonTTYLine()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// ReadLine prompts for a line on stderr and reads from stdin (reusing one buffered reader for pipes).
func ReadLine(label string) (string, error) {
	return ReadLineContext(context.Background(), label)
}

// ReadSecretContext prompts for a password, TOTP, or recovery code with echo disabled when stdin is a terminal.
func ReadSecretContext(ctx context.Context, label string) (string, error) {
	if err := checkPromptAllowed(ctx, label); err != nil {
		return "", err
	}
	_, _ = fmt.Fprintf(os.Stderr, "%s: ", label)
	stdinMu.Lock()
	isDefaultStdin := stdinSource == os.Stdin
	stdinMu.Unlock()
	if isDefaultStdin {
		fd := int(os.Stdin.Fd())
		if term.IsTerminal(fd) {
			raw, err := term.ReadPassword(fd)
			_, _ = fmt.Fprintln(os.Stderr)
			if err != nil {
				return "", err
			}
			return string(raw), nil
		}
	}
	line, err := readNonTTYLine()
	if err != nil {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// ReadSecret prompts for a password, TOTP, or recovery code with echo disabled when stdin is a terminal.
func ReadSecret(label string) (string, error) {
	return ReadSecretContext(context.Background(), label)
}

// ReadConfirmedSecretContext prompts twice and ensures both inputs match.
func ReadConfirmedSecretContext(ctx context.Context, label, confirmLabel string) (string, error) {
	first, err := ReadSecretContext(ctx, label)
	if err != nil {
		return "", err
	}
	second, err := ReadSecretContext(ctx, confirmLabel)
	if err != nil {
		return "", err
	}
	if first != second {
		return "", errors.New("inputs do not match")
	}
	return first, nil
}

// ReadConfirmedSecret prompts twice and ensures both inputs match.
func ReadConfirmedSecret(label, confirmLabel string) (string, error) {
	return ReadConfirmedSecretContext(context.Background(), label, confirmLabel)
}
