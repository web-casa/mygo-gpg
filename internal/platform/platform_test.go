//go:build unix

package platform

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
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

	// Valid 0400 read-only file succeeds.
	ro := filepath.Join(dir, "readonly.bin")
	if err := os.WriteFile(ro, []byte("ro"), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ro, 0o400); err != nil {
		t.Fatal(err)
	}
	f, err = OpenRestrictedSecretFile(ro)
	if err != nil {
		t.Fatalf("expected 0400 file to succeed: %v", err)
	}
	_ = f.Close()

	// Reject overly permissive modes: 0644, 0640, 0604.
	for _, tc := range []struct {
		name string
		mode os.FileMode
	}{
		{"0644", 0o644},
		{"0640", 0o640},
		{"0604", 0o604},
	} {
		t.Run("reject-"+tc.name, func(t *testing.T) {
			p := filepath.Join(dir, "bad-"+tc.name+".bin")
			if err := os.WriteFile(p, []byte("nope"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(p, tc.mode); err != nil {
				t.Fatal(err)
			}
			if f, err := OpenRestrictedSecretFile(p); err == nil {
				_ = f.Close()
				t.Fatalf("expected mode %s secret file to be rejected", tc.name)
			}
		})
	}

	// Reject symlink.
	link := filepath.Join(dir, "link.bin")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if f, err := OpenRestrictedSecretFile(link); err == nil {
		_ = f.Close()
		t.Fatalf("expected symlink secret file to be rejected")
	}

	// Reject directory.
	subDir := filepath.Join(dir, "adir")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if f, err := OpenRestrictedSecretFile(subDir); err == nil {
		_ = f.Close()
		t.Fatalf("expected directory to be rejected")
	}

	// Reject FIFO (named pipe) without blocking.
	fifo := filepath.Join(dir, "pipe.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("Mkfifo failed: %v", err)
	}
	if f, err := OpenRestrictedSecretFile(fifo); err == nil {
		_ = f.Close()
		t.Fatalf("expected FIFO secret file to be rejected")
	}

	// Missing file returns error.
	if f, err := OpenRestrictedSecretFile(filepath.Join(dir, "missing.bin")); err == nil {
		_ = f.Close()
		t.Fatalf("expected missing file to fail")
	}
}

func TestLockFileGoroutineMutualExclusion(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "nested", "vault.lock")

	var inCritical atomic.Int32
	var maxConcurrent atomic.Int32
	var wg sync.WaitGroup
	const workers = 10

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			unlock, err := LockFile(lockPath)
			if err != nil {
				t.Errorf("LockFile failed: %v", err)
				return
			}
			cur := inCritical.Add(1)
			for {
				prev := maxConcurrent.Load()
				if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(15 * time.Millisecond)
			inCritical.Add(-1)
			if err := unlock(); err != nil {
				t.Errorf("unlock failed: %v", err)
			}
			// Double unlock must be a safe no-op.
			if err := unlock(); err != nil {
				t.Errorf("double unlock failed: %v", err)
			}
		}()
	}
	wg.Wait()

	if maxConcurrent.Load() != 1 {
		t.Fatalf("lock mutual exclusion violated: max concurrent holders = %d", maxConcurrent.Load())
	}

	// LockFile error paths: parent is a regular file, lockPath is a directory.
	dir := t.TempDir()
	fileAsDir := filepath.Join(dir, "file")
	if err := os.WriteFile(fileAsDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LockFile(filepath.Join(fileAsDir, "vault.lock")); err == nil {
		t.Fatalf("expected LockFile error when parent is a file")
	}
	lockAsDir := filepath.Join(dir, "adir")
	if err := os.Mkdir(lockAsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := LockFile(lockAsDir); err == nil {
		t.Fatalf("expected LockFile error when lockPath is a directory")
	}
}

// TestHelperLockProbe is invoked via os.Args re-exec to verify cross-process exclusive flock semantics.
func TestHelperLockProbe(t *testing.T) {
	if os.Getenv("MYGO_TEST_LOCK_HELPER") != "1" {
		return
	}
	lockPath := os.Getenv("MYGO_TEST_LOCK_PATH")
	mode := os.Getenv("MYGO_TEST_LOCK_MODE")
	if mode == "try" {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			os.Exit(2)
		}
		defer func() { _ = f.Close() }()
		if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
			if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
				os.Exit(10) // expected: lock held by parent
			}
			os.Exit(3)
		}
		_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
		os.Exit(0)
	}
	unlock, err := LockFile(lockPath)
	if err != nil {
		os.Exit(4)
	}
	if err := unlock(); err != nil {
		os.Exit(5)
	}
	os.Exit(0)
}

func TestLockFileSubprocessExclusionAndRelease(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "subproc.lock")
	unlock, err := LockFile(lockPath)
	if err != nil {
		t.Fatalf("parent LockFile failed: %v", err)
	}

	// While parent holds exclusive flock, subprocess non-blocking LOCK_EX must fail with EWOULDBLOCK (exit 10).
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperLockProbe$")
	cmd.Env = append(os.Environ(),
		"MYGO_TEST_LOCK_HELPER=1",
		"MYGO_TEST_LOCK_PATH="+lockPath,
		"MYGO_TEST_LOCK_MODE=try",
	)
	runErr := cmd.Run()
	var exitErr *exec.ExitError
	if !errors.As(runErr, &exitErr) || exitErr.ExitCode() != 10 {
		t.Fatalf("expected child non-blocking lock attempt to exit 10 (EWOULDBLOCK), got err=%v", runErr)
	}

	// Release lock; child must now acquire and release cleanly (exit 0).
	if err := unlock(); err != nil {
		t.Fatalf("parent unlock failed: %v", err)
	}
	cmd2 := exec.Command(os.Args[0], "-test.run=^TestHelperLockProbe$")
	cmd2.Env = append(os.Environ(),
		"MYGO_TEST_LOCK_HELPER=1",
		"MYGO_TEST_LOCK_PATH="+lockPath,
		"MYGO_TEST_LOCK_MODE=blocking",
	)
	if out, err := cmd2.CombinedOutput(); err != nil {
		t.Fatalf("expected child to acquire released lock, got err=%v out=%s", err, string(out))
	}
}

func TestReplaceFileAtomicRenameNoReplaceAndSyncDir(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.txt")
	dst := filepath.Join(dir, "dst.txt")

	if err := os.WriteFile(src, []byte("v1"), 0o600); err != nil {
		t.Fatal(err)
	}
	// RenameNoReplace succeeds when dst does not exist.
	if err := RenameNoReplace(src, dst); err != nil {
		t.Fatalf("RenameNoReplace to missing dst failed: %v", err)
	}
	if err := os.WriteFile(src, []byte("v2"), 0o600); err != nil {
		t.Fatal(err)
	}
	// RenameNoReplace refuses to overwrite existing dst.
	if err := RenameNoReplace(src, dst); err == nil {
		t.Fatalf("expected RenameNoReplace to fail when dst exists")
	}
	got, _ := os.ReadFile(dst)
	if !bytes.Equal(got, []byte("v1")) {
		t.Fatalf("dst was unexpectedly overwritten: %q", got)
	}

	// ReplaceFileAtomic overwrites existing dst.
	if err := ReplaceFileAtomic(src, dst); err != nil {
		t.Fatalf("ReplaceFileAtomic overwrite failed: %v", err)
	}
	got, _ = os.ReadFile(dst)
	if !bytes.Equal(got, []byte("v2")) {
		t.Fatalf("expected overwritten content v2, got %q", got)
	}

	// ReplaceFileAtomic missing source fails.
	if err := ReplaceFileAtomic(filepath.Join(dir, "missing"), dst); err == nil {
		t.Fatalf("expected ReplaceFileAtomic with missing source to fail")
	}

	// SyncDir succeeds on real dir and fails on missing dir.
	if err := SyncDir(dir); err != nil {
		t.Fatalf("SyncDir failed on temp dir: %v", err)
	}
	if err := SyncDir(filepath.Join(dir, "does-not-exist")); err == nil {
		t.Fatalf("expected SyncDir to fail on missing dir")
	}
}

func TestPathsDefaultAndResolveDataDir(t *testing.T) {
	customDir := filepath.Join(t.TempDir(), "custom")
	got, err := ResolveDataDir("  " + customDir + "  ")
	if err != nil || got != filepath.Clean(customDir) {
		t.Fatalf("unexpected ResolveDataDir(custom): %q err=%v", got, err)
	}

	// Refuse filesystem root.
	if _, err := ResolveDataDir("/"); err == nil {
		t.Fatalf("expected '/' to be refused as data directory")
	}

	// Empty override resolves to DefaultDataDir.
	if runtime.GOOS == "linux" {
		xdgDir := filepath.Join(t.TempDir(), "xdg-data")
		t.Setenv("XDG_DATA_HOME", xdgDir)
		def, err := ResolveDataDir("")
		if err != nil {
			t.Fatalf("ResolveDataDir('') failed: %v", err)
		}
		want := filepath.Join(xdgDir, AppDirName)
		if def != want {
			t.Fatalf("expected XDG_DATA_HOME resolution %q, got %q", want, def)
		}

		// Relative XDG_DATA_HOME must be ignored in favor of $HOME/.local/share.
		fakeHome := t.TempDir()
		t.Setenv("XDG_DATA_HOME", "relative/path")
		t.Setenv("HOME", fakeHome)
		def, err = DefaultDataDir()
		if err != nil {
			t.Fatalf("DefaultDataDir fallback failed: %v", err)
		}
		wantHome := filepath.Join(fakeHome, ".local", "share", AppDirName)
		if def != wantHome {
			t.Fatalf("expected HOME fallback %q, got %q", wantHome, def)
		}

		// Empty HOME and relative XDG_DATA_HOME returns error (never falls back to CWD).
		t.Setenv("HOME", "")
		if _, err := DefaultDataDir(); err == nil {
			t.Fatalf("expected DefaultDataDir to fail when HOME is empty and XDG_DATA_HOME is relative")
		}
	} else {
		def, err := ResolveDataDir("")
		if err != nil || !strings.HasSuffix(def, AppDirName) {
			t.Fatalf("unexpected DefaultDataDir on %s: %q err=%v", runtime.GOOS, def, err)
		}
	}
}
