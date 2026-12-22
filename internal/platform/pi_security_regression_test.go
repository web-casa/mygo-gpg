//go:build unix

package platform

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestPiP207ReadRegularFileNoSymlink(t *testing.T) {
	dir := t.TempDir()

	// Regular file succeeds.
	good := filepath.Join(dir, "regular.json")
	if err := os.WriteFile(good, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadRegularFileNoSymlink(good, 16)
	if err != nil || string(got) != "hello" {
		t.Fatalf("ReadRegularFileNoSymlink regular file failed: got=%q err=%v", string(got), err)
	}

	// Exact size bound succeeds; maxBytes+1 fails.
	if _, err := ReadRegularFileNoSymlink(good, 5); err != nil {
		t.Fatalf("expected exact limit read to succeed: %v", err)
	}
	if _, err := ReadRegularFileNoSymlink(good, 4); err == nil || !strings.Contains(err.Error(), "size limit") {
		t.Fatalf("expected size limit error, got %v", err)
	}
	if _, err := ReadRegularFileNoSymlink(good, -1); err == nil {
		t.Fatalf("expected negative maxBytes error")
	}

	// Symlink to regular file rejected.
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegularFileNoSymlink(link, 16); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("PI-P2-07: expected symlink rejection, got %v", err)
	}

	// Dangling symlink rejected (NOT treated as os.ErrNotExist!).
	dangling := filepath.Join(dir, "dangling.json")
	if err := os.Symlink(filepath.Join(dir, "missing-target"), dangling); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegularFileNoSymlink(dangling, 16); err == nil || errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("PI-P2-07: expected dangling symlink rejection (not ErrNotExist), got %v", err)
	}

	// Directory rejected.
	subDir := filepath.Join(dir, "subdir")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegularFileNoSymlink(subDir, 16); err == nil {
		t.Fatalf("PI-P2-07: expected directory rejection")
	}

	// FIFO rejected without blocking.
	fifo := filepath.Join(dir, "pipe.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("Mkfifo failed: %v", err)
	}
	if _, err := ReadRegularFileNoSymlink(fifo, 16); err == nil {
		t.Fatalf("PI-P2-07: expected FIFO rejection")
	}

	// Missing file preserves os.ErrNotExist.
	if _, err := ReadRegularFileNoSymlink(filepath.Join(dir, "nope.json"), 16); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("PI-P2-07: expected os.ErrNotExist on missing file, got %v", err)
	}
}
