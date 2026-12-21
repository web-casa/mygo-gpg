package fsutil

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/web-casa/mygo-gpg/internal/platform"
)

func TestWriteFileAtomicPermissionsAndErrorCleanup(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "sub", "secret.dat")

	syncWarn, err := WriteFileAtomic(target, []byte("hello"), 0o600)
	if err != nil {
		t.Fatalf("WriteFileAtomic failed: %v", err)
	}
	if syncWarn != nil {
		if runtime.GOOS != "windows" || !errors.Is(syncWarn, platform.ErrDirSyncUnsupported) {
			t.Fatalf("unexpected syncWarn: %v", syncWarn)
		}
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(target)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("expected mode 0600, got %04o", info.Mode().Perm())
		}
	}

	// Overwrite with new data.
	if _, err := WriteFileAtomic(target, []byte("updated"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic overwrite failed: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "updated" {
		t.Fatalf("unexpected overwritten content %q err=%v", got, err)
	}

	// Error path: target is an existing directory -> ReplaceFileAtomic fails and .tmp-* is cleaned up!
	dirTarget := filepath.Join(dir, "existing-dir")
	if err := os.Mkdir(dirTarget, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteFileAtomic(dirTarget, []byte("nope"), 0o600); err == nil {
		t.Fatalf("expected WriteFileAtomic to fail when target is a directory")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Fatalf("temp file %q was not cleaned up on failure", e.Name())
		}
	}

	// Error path: read-only parent directory (POSIX directory mode bits do not apply on Windows; skipped when root).
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		roDir := filepath.Join(dir, "ro")
		if err := os.Mkdir(roDir, 0o500); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Chmod(roDir, 0o700) }()
		if _, err := WriteFileAtomic(filepath.Join(roDir, "file.txt"), []byte("x"), 0o600); err == nil {
			t.Fatalf("expected WriteFileAtomic to fail in read-only directory")
		}
		roEntries, _ := os.ReadDir(roDir)
		if len(roEntries) != 0 {
			t.Fatalf("expected no temp files left in read-only directory, got %d", len(roEntries))
		}
	}

	// Error path: parent is a regular file.
	fileAsParent := filepath.Join(dir, "regular")
	if err := os.WriteFile(fileAsParent, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteFileAtomic(filepath.Join(fileAsParent, "child"), []byte("x"), 0o600); err == nil {
		t.Fatalf("expected WriteFileAtomic to fail when parent is a file")
	}
}

func TestWriteJSONAtomicAndWriteSyncedNewFile(t *testing.T) {
	dir := t.TempDir()
	jsonPath := filepath.Join(dir, "data.json")
	payload := map[string]string{"k": "v"}
	if _, err := WriteJSONAtomic(jsonPath, payload, 0o600); err != nil {
		t.Fatalf("WriteJSONAtomic failed: %v", err)
	}
	raw, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]string
	if err := json.Unmarshal(raw, &decoded); err != nil || decoded["k"] != "v" {
		t.Fatalf("unexpected decoded JSON: %+v err=%v", decoded, err)
	}
	// Unmarshalable value fails.
	if _, err := WriteJSONAtomic(filepath.Join(dir, "bad.json"), make(chan int), 0o600); err == nil {
		t.Fatalf("expected WriteJSONAtomic to fail for chan value")
	}

	// WriteSyncedNewFile creates file once and refuses overwrite (O_EXCL).
	newFile := filepath.Join(dir, "gen.bin")
	if err := WriteSyncedNewFile(newFile, []byte("immutable"), 0o600); err != nil {
		t.Fatalf("WriteSyncedNewFile failed: %v", err)
	}
	if err := WriteSyncedNewFile(newFile, []byte("overwrite"), 0o600); !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected O_EXCL ErrExist on second write, got %v", err)
	}
	if err := WriteSyncedNewFile(filepath.Join(dir, "no-such-dir", "f.bin"), []byte("x"), 0o600); err == nil {
		t.Fatalf("expected WriteSyncedNewFile error for missing parent dir")
	}
}

type zeroReadThenEOF struct{ n int }

func (z *zeroReadThenEOF) Read(p []byte) (int, error) {
	if z.n == 0 {
		z.n++
		copy(p, "ab")
		return 2, nil
	}
	return 0, nil
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

func TestReadFileLimitedReadAllLimitedAndHash(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sample.bin")
	data := []byte("0123456789")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := ReadFileLimited(p, 10)
	if err != nil || string(got) != string(data) {
		t.Fatalf("ReadFileLimited exact failed: got=%q err=%v", got, err)
	}
	if _, err := ReadFileLimited(p, 9); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded, got %v", err)
	}
	if _, err := ReadFileLimited(p, -1); err == nil {
		t.Fatalf("expected negative limit error")
	}
	if _, err := ReadFileLimited(filepath.Join(dir, "missing.bin"), 10); err == nil {
		t.Fatalf("expected missing file error")
	}
	if _, err := ReadAllLimited(strings.NewReader("x"), -1); err == nil {
		t.Fatalf("expected ReadAllLimited negative limit error")
	}
	if _, err := ReadAllLimited(errReader{err: errors.New("boom")}, 10); err == nil {
		t.Fatalf("expected ReadAllLimited reader error")
	}

	var dst bytes.Buffer
	if _, err := CopyLimited(&dst, &zeroReadThenEOF{}, 2); !errors.Is(err, io.ErrNoProgress) {
		t.Fatalf("expected io.ErrNoProgress from endless 0-byte reads, got %v", err)
	}
	if _, err := CopyLimited(&dst, errReader{err: errors.New("read-fail")}, 2); err == nil {
		t.Fatalf("expected CopyLimited to propagate reader error")
	}

	hash, size, err := HashFileSHA256(p)
	if err != nil {
		t.Fatalf("HashFileSHA256 failed: %v", err)
	}
	sum := sha256.Sum256(data)
	if size != int64(len(data)) || hash != hex.EncodeToString(sum[:]) {
		t.Fatalf("unexpected hash/size: %q %d", hash, size)
	}
	if _, _, err := HashFileSHA256(filepath.Join(dir, "missing.bin")); err == nil {
		t.Fatalf("expected HashFileSHA256 missing file error")
	}
	if _, _, err := HashFileSHA256(dir); err == nil {
		t.Fatalf("expected HashFileSHA256 error on directory")
	}
}

func TestReplaceEnvSafeArgPathAndIsWithinDir(t *testing.T) {
	got := ReplaceEnv(
		[]string{"A=1", "B=old", "BADENTRY", "B=dup", "C=remove"},
		map[string]string{"B": "new", "C": "", "D": "added", "": "ignored"},
	)
	want := []string{"A=1", "B=new", "D=added"}
	if !slices.Equal(got, want) {
		t.Fatalf("unexpected ReplaceEnv result: got=%v want=%v", got, want)
	}

	if SafeArgPath("-evil.txt") != "./-evil.txt" {
		t.Fatalf("expected SafeArgPath to prefix leading dash")
	}
	if SafeArgPath("normal.txt") != "normal.txt" {
		t.Fatalf("expected SafeArgPath to leave normal path unchanged")
	}

	base := filepath.Join(t.TempDir(), "root")
	if !IsWithinDir(base, base) {
		t.Fatalf("expected dir to be within itself")
	}
	if !IsWithinDir(filepath.Join(base, "a", "b"), base) {
		t.Fatalf("expected child path to be within dir")
	}
	if IsWithinDir(filepath.Join(filepath.Dir(base), "root-sibling"), base) {
		t.Fatalf("expected sibling prefix collision to return false")
	}
	if IsWithinDir(filepath.Join(base, "..", "escape"), base) {
		t.Fatalf("expected traversal outside dir to return false")
	}
}
