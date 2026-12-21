package prompt

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

// ReadLine prompts for a line on stderr and reads from stdin (falling back to non-TTY cleanly).
func ReadLine(label string) (string, error) {
	_, _ = fmt.Fprintf(os.Stderr, "%s: ", label)
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// ReadSecret prompts for a password or secret with echo disabled when stdin is a terminal.
func ReadSecret(label string) (string, error) {
	_, _ = fmt.Fprintf(os.Stderr, "%s: ", label)
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		raw, err := term.ReadPassword(fd)
		_, _ = fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		return string(raw), nil
	}
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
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
