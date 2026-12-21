package prompt

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"golang.org/x/term"
)

var (
	stdinMu     sync.Mutex
	stdinReader *bufio.Reader
	stdinSource io.Reader = os.Stdin
)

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

// ReadLine prompts for a line on stderr and reads from stdin (reusing one buffered reader for pipes).
func ReadLine(label string) (string, error) {
	_, _ = fmt.Fprintf(os.Stderr, "%s: ", label)
	line, err := readNonTTYLine()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// ReadSecret prompts for a password, TOTP, or recovery code with echo disabled when stdin is a terminal.
func ReadSecret(label string) (string, error) {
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

// ReadConfirmedSecret prompts twice and ensures both inputs match.
func ReadConfirmedSecret(label, confirmLabel string) (string, error) {
	first, err := ReadSecret(label)
	if err != nil {
		return "", err
	}
	second, err := ReadSecret(confirmLabel)
	if err != nil {
		return "", err
	}
	if first != second {
		return "", errors.New("inputs do not match")
	}
	return first, nil
}
