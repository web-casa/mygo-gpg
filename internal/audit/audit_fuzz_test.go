package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// FuzzAuditVerify feeds arbitrary bytes into Logger.List and readLineBounded.
// It must never panic or exceed the requested event limit.
func FuzzAuditVerify(f *testing.F) {
	f.Add([]byte(""))
	f.Add([]byte(`{"timestamp":"2026-01-01T00:00:00Z","account":"alice","action":"unlock","status":"ok"}` + "\n"))
	f.Add([]byte("{corrupt}\n\nnull\n[]\n\"str\"\n123\n"))
	f.Add([]byte(strings.Repeat("x", 70000)))
	f.Add([]byte("\x00\xff\xfe\r\n{\"a\":\"b\"}\n"))

	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, data []byte) {
		p := filepath.Join(dir, "fuzz.log")
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		const limit = 16
		res, err := New(p).List(limit)
		if err != nil {
			t.Fatalf("unexpected error reading regular fuzz file: %v", err)
		}
		if len(res.Events) > limit {
			t.Fatalf("List returned %d events exceeding limit %d", len(res.Events), limit)
		}
		if res.SkippedLines < 0 {
			t.Fatalf("negative SkippedLines: %d", res.SkippedLines)
		}
	})
}
