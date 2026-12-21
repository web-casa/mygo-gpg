//go:build unix

package platform

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOpenRestrictedSecretFileUnix(t *testing.T) {
	dir := t.TempDir()

	// Valid 0600 file succeeds.
	good := filepath.Join(dir, "secret.bin")
	if err := os.WriteFile(good, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := OpenRestrictedSecretFile(good)
	if err != nil {
		t.Fatalf("expected 0600 file to succeed: %v", err)
	}
	_ = f.Close()

	// Overly permissive 0644 file fails.
	badMode := filepath.Join(dir, "world.bin")
	if err := os.WriteFile(badMode, []byte("nope"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(badMode, 0o644); err != nil {
		t.Fatal(err)
	}
	if f, err := OpenRestrictedSecretFile(badMode); err == nil {
		_ = f.Close()
		t.Fatalf("expected 0644 secret file to be rejected")
	}

	// Symlink fails.
	link := filepath.Join(dir, "link.bin")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if f, err := OpenRestrictedSecretFile(link); err == nil {
		_ = f.Close()
		t.Fatalf("expected symlink secret file to be rejected")
	}
}
