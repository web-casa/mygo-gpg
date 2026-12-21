package prompt

import (
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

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
