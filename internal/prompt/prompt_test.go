package prompt

import (
	"strings"
	"testing"
)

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
