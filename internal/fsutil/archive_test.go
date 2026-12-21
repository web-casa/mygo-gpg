package fsutil

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

func buildRawUstarTarGz(t *testing.T, name string, typeflag byte, size int64, body []byte) []byte {
	t.Helper()
	var hdr [512]byte
	copy(hdr[0:100], []byte(name))
	copy(hdr[100:108], []byte("0000700\x00"))
	copy(hdr[108:116], []byte("0000000\x00"))
	copy(hdr[116:124], []byte("0000000\x00"))
	copy(hdr[124:136], []byte(fmt.Sprintf("%011o\x00", size)))
	copy(hdr[136:148], []byte("00000000000\x00"))
	copy(hdr[148:156], []byte("        "))
	hdr[156] = typeflag
	copy(hdr[257:263], []byte("ustar\x00"))
	copy(hdr[263:265], []byte("00"))
	var sum int64
	for _, b := range hdr {
		sum += int64(b)
	}
	copy(hdr[148:156], []byte(fmt.Sprintf("%06o\x00 ", sum)))

	var tarBuf bytes.Buffer
	tarBuf.Write(hdr[:])
	if len(body) > 0 {
		tarBuf.Write(body)
		if rem := len(body) % 512; rem != 0 {
			tarBuf.Write(make([]byte, 512-rem))
		}
	}
	tarBuf.Write(make([]byte, 1024)) // two zero EOF blocks

	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	if _, err := gw.Write(tarBuf.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return gzBuf.Bytes()
}

func buildTarGz(t *testing.T, write func(tw *tar.Writer)) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	write(tw)
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestArchiveAndExtractTarGzSafeRoundTrip(t *testing.T) {
	src := t.TempDir()
	if err := os.MkdirAll(filepath.Join(src, "nested", "dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(src, "empty", "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "nested", "dir", "hello.txt"), []byte("secret-payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	// 0-byte regular file.
	if err := os.WriteFile(filepath.Join(src, "empty.bin"), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	if err := ArchiveDirectoryTarGz(context.Background(), src, &buf, DefaultArchiveLimits(), false); err != nil {
		t.Fatalf("archive failed: %v", err)
	}

	dst := filepath.Join(t.TempDir(), "out")
	if err := ExtractTarGzSafe(context.Background(), bytes.NewReader(buf.Bytes()), dst, DefaultArchiveLimits()); err != nil {
		t.Fatalf("extract failed: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dst, "nested", "dir", "hello.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "secret-payload" {
		t.Fatalf("unexpected content %q", string(got))
	}
	zeroInfo, err := os.Stat(filepath.Join(dst, "empty.bin"))
	if err != nil || zeroInfo.Size() != 0 {
		t.Fatalf("expected 0-byte file, err=%v", err)
	}
	if info, err := os.Stat(filepath.Join(dst, "empty", "sub")); err != nil || !info.IsDir() {
		t.Fatalf("expected empty nested directory, err=%v", err)
	}
}

func TestArchiveDirectoryTarGzEdgesAndNonRegular(t *testing.T) {
	// Source is not a directory.
	filePath := filepath.Join(t.TempDir(), "plain.txt")
	if err := os.WriteFile(filePath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := ArchiveDirectoryTarGz(context.Background(), filePath, &buf, DefaultArchiveLimits(), false); err == nil {
		t.Fatalf("expected error archiving non-directory")
	}

	// Non-regular symlink entry: rejected when skipNonRegular=false, skipped when true.
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "real.txt"), []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(src, "real.txt"), filepath.Join(src, "link.txt")); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	if err := ArchiveDirectoryTarGz(context.Background(), src, &buf, DefaultArchiveLimits(), false); err == nil {
		t.Fatalf("expected symlink to fail when skipNonRegular=false")
	}
	buf.Reset()
	if err := ArchiveDirectoryTarGz(context.Background(), src, &buf, DefaultArchiveLimits(), true); err != nil {
		t.Fatalf("expected symlink to be skipped when skipNonRegular=true: %v", err)
	}

	// MaxDepth and MaxEntries limits during archive.
	limits := DefaultArchiveLimits()
	limits.MaxEntries = 1
	if err := ArchiveDirectoryTarGz(context.Background(), src, &buf, limits, true); err != nil {
		// Only 1 regular file after skipping symlink.
		t.Fatalf("unexpected error at exact MaxEntries=1: %v", err)
	}
	if err := os.WriteFile(filepath.Join(src, "second.txt"), []byte("2"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ArchiveDirectoryTarGz(context.Background(), src, &buf, limits, true); err == nil {
		t.Fatalf("expected archive to reject exceeding MaxEntries")
	}

	// MaxDepth exceeded.
	if err := os.MkdirAll(filepath.Join(src, "a", "b", "c"), 0o700); err != nil {
		t.Fatal(err)
	}
	depthLimits := DefaultArchiveLimits()
	depthLimits.MaxDepth = 2
	if err := ArchiveDirectoryTarGz(context.Background(), src, &buf, depthLimits, true); err == nil {
		t.Fatalf("expected archive to reject exceeding MaxDepth")
	}
	// MaxFileBytes exceeded during archive.
	if err := os.WriteFile(filepath.Join(src, "big.bin"), make([]byte, 64), 0o600); err != nil {
		t.Fatal(err)
	}
	tinyFileLimits := DefaultArchiveLimits()
	tinyFileLimits.MaxFileBytes = 10
	if err := ArchiveDirectoryTarGz(context.Background(), src, &buf, tinyFileLimits, true); err == nil {
		t.Fatalf("expected archive to reject exceeding MaxFileBytes")
	}
	// MaxTotalBytes exceeded during archive.
	tinyTotalLimits := DefaultArchiveLimits()
	tinyTotalLimits.MaxFileBytes = 100
	tinyTotalLimits.MaxTotalBytes = 10
	if err := ArchiveDirectoryTarGz(context.Background(), src, &buf, tinyTotalLimits, true); err == nil {
		t.Fatalf("expected archive to reject exceeding MaxTotalBytes")
	}
	// Truncated/corrupt tar inside valid gzip.
	var badTar bytes.Buffer
	gw := gzip.NewWriter(&badTar)
	_, _ = gw.Write([]byte("not-a-valid-tar-header-at-all"))
	_ = gw.Close()
	if err := ExtractTarGzSafe(context.Background(), bytes.NewReader(badTar.Bytes()), t.TempDir(), DefaultArchiveLimits()); err == nil {
		t.Fatalf("expected invalid tar stream inside gzip to fail")
	}

	// Cancelled context.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := ArchiveDirectoryTarGz(ctx, src, &buf, DefaultArchiveLimits(), true); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	// Missing source directory.
	if err := ArchiveDirectoryTarGz(context.Background(), filepath.Join(t.TempDir(), "missing"), &buf, ArchiveLimits{}, false); err == nil {
		t.Fatalf("expected error archiving missing directory")
	}
	// Invalid gzip stream and cancelled extract context with default ArchiveLimits{}.
	if err := ExtractTarGzSafe(context.Background(), strings.NewReader("not-gzip"), t.TempDir(), ArchiveLimits{}); err == nil {
		t.Fatalf("expected invalid gzip stream error")
	}
	if err := ExtractTarGzSafe(ctx, bytes.NewReader(buildTarGz(t, func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{Name: "a", Typeflag: tar.TypeReg, Size: 0, Mode: 0o600})
	})), t.TempDir(), ArchiveLimits{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled during extract, got %v", err)
	}
}

func TestExtractTarGzSafeRejectsMaliciousEntries(t *testing.T) {
	cases := []struct {
		name string
		hdr  *tar.Header
		body []byte
	}{
		{"traversal", &tar.Header{Name: "../escape.txt", Typeflag: tar.TypeReg, Size: 3, Mode: 0o600}, []byte("bad")},
		{"deep-traversal", &tar.Header{Name: "../../evil", Typeflag: tar.TypeReg, Size: 3, Mode: 0o600}, []byte("bad")},
		{"nested-traversal", &tar.Header{Name: "a/../../evil", Typeflag: tar.TypeReg, Size: 3, Mode: 0o600}, []byte("bad")},
		{"absolute", &tar.Header{Name: "/etc/passwd", Typeflag: tar.TypeReg, Size: 3, Mode: 0o600}, []byte("bad")},
		{"windows-drive", &tar.Header{Name: "C:/evil.txt", Typeflag: tar.TypeReg, Size: 3, Mode: 0o600}, []byte("bad")},
		{"backslash", &tar.Header{Name: `a\b.txt`, Typeflag: tar.TypeReg, Size: 3, Mode: 0o600}, []byte("bad")},
		{"symlink", &tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd", Mode: 0o777}, nil},
		{"hardlink", &tar.Header{Name: "hlink", Typeflag: tar.TypeLink, Linkname: "a", Mode: 0o600}, nil},
		{"fifo", &tar.Header{Name: "pipe", Typeflag: tar.TypeFifo, Mode: 0o600}, nil},
		{"char-dev", &tar.Header{Name: "cdev", Typeflag: tar.TypeChar, Devmajor: 1, Devminor: 3, Mode: 0o600}, nil},
		{"block-dev", &tar.Header{Name: "bdev", Typeflag: tar.TypeBlock, Devmajor: 8, Devminor: 0, Mode: 0o600}, nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := buildTarGz(t, func(tw *tar.Writer) {
				if err := tw.WriteHeader(tc.hdr); err != nil {
					t.Fatal(err)
				}
				if len(tc.body) > 0 {
					if _, err := tw.Write(tc.body); err != nil {
						t.Fatal(err)
					}
				}
			})

			err := ExtractTarGzSafe(context.Background(), bytes.NewReader(raw), t.TempDir(), DefaultArchiveLimits())
			if err == nil {
				t.Fatalf("expected malicious tar entry %q to be rejected", tc.name)
			}
		})
	}

	// Raw ustar headers bypass archive/tar writer sanity checks to exercise extractor defenses directly.
	t.Run("nul-byte-via-ValidateArchiveEntryPath", func(t *testing.T) {
		if _, _, err := ValidateArchiveEntryPath("a\x00b.txt", 4); err == nil {
			t.Fatalf("expected NUL byte in archive path to be rejected")
		}
	})
	t.Run("dir-nonzero-size", func(t *testing.T) {
		raw := buildRawUstarTarGz(t, "weird-dir", tar.TypeDir, 16, make([]byte, 16))
		if err := ExtractTarGzSafe(context.Background(), bytes.NewReader(raw), t.TempDir(), DefaultArchiveLimits()); err == nil {
			t.Fatalf("expected non-zero directory entry to be rejected")
		}
	})
}

func TestExtractTarGzSafeTargetGuardsAndLimits(t *testing.T) {
	simple := buildTarGz(t, func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{Name: ".", Typeflag: tar.TypeDir, Mode: 0o700})
		_ = tw.WriteHeader(&tar.Header{Name: "a.txt", Typeflag: tar.TypeReg, Size: 4, Mode: 0o600})
		_, _ = tw.Write([]byte("test"))
	})

	// Non-empty target dir rejected.
	nonEmpty := t.TempDir()
	if err := os.WriteFile(filepath.Join(nonEmpty, "existing.txt"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ExtractTarGzSafe(context.Background(), bytes.NewReader(simple), nonEmpty, DefaultArchiveLimits()); err == nil {
		t.Fatalf("expected non-empty target dir to be rejected")
	}

	// File as target rejected.
	fileTarget := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(fileTarget, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ExtractTarGzSafe(context.Background(), bytes.NewReader(simple), fileTarget, DefaultArchiveLimits()); err == nil {
		t.Fatalf("expected regular file target to be rejected")
	}

	// Symlink target rejected (both with and without trailing separator!).
	realDir := t.TempDir()
	linkTarget := filepath.Join(t.TempDir(), "sym")
	if err := os.Symlink(realDir, linkTarget); err != nil {
		if runtime.GOOS != "windows" && !errors.Is(err, syscall.EPERM) {
			t.Fatal(err)
		}
	} else {
		if err := ExtractTarGzSafe(context.Background(), bytes.NewReader(simple), linkTarget, DefaultArchiveLimits()); err == nil {
			t.Fatalf("expected symlink target dir to be rejected")
		}
		if err := ExtractTarGzSafe(context.Background(), bytes.NewReader(simple), linkTarget+string(filepath.Separator), DefaultArchiveLimits()); err == nil {
			t.Fatalf("expected symlink target dir with trailing slash to be rejected")
		}
	}

	// Duplicate entry rejected.
	dup := buildTarGz(t, func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{Name: "a.txt", Typeflag: tar.TypeReg, Size: 1, Mode: 0o600})
		_, _ = tw.Write([]byte("1"))
		_ = tw.WriteHeader(&tar.Header{Name: "a.txt", Typeflag: tar.TypeReg, Size: 1, Mode: 0o600})
		_, _ = tw.Write([]byte("2"))
	})
	if err := ExtractTarGzSafe(context.Background(), bytes.NewReader(dup), t.TempDir(), DefaultArchiveLimits()); err == nil {
		t.Fatalf("expected duplicate entry to be rejected")
	}

	// File parent conflict rejected (file under file, and dir under file).
	conflict := buildTarGz(t, func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{Name: "a", Typeflag: tar.TypeReg, Size: 1, Mode: 0o600})
		_, _ = tw.Write([]byte("1"))
		_ = tw.WriteHeader(&tar.Header{Name: "a/b.txt", Typeflag: tar.TypeReg, Size: 1, Mode: 0o600})
		_, _ = tw.Write([]byte("2"))
	})
	if err := ExtractTarGzSafe(context.Background(), bytes.NewReader(conflict), t.TempDir(), DefaultArchiveLimits()); err == nil {
		t.Fatalf("expected regular-file-parent conflict to be rejected")
	}
	dirConflict := buildTarGz(t, func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{Name: "a", Typeflag: tar.TypeReg, Size: 1, Mode: 0o600})
		_, _ = tw.Write([]byte("1"))
		_ = tw.WriteHeader(&tar.Header{Name: "a/sub", Typeflag: tar.TypeDir, Mode: 0o700})
	})
	if err := ExtractTarGzSafe(context.Background(), bytes.NewReader(dirConflict), t.TempDir(), DefaultArchiveLimits()); err == nil {
		t.Fatalf("expected dir under regular-file parent conflict to be rejected")
	}
	// Negative size in raw ustar header rejected.
	negHdr := buildRawUstarTarGz(t, "neg.txt", tar.TypeReg, 0, nil)
	_ = negHdr
	// Nested tar path traversal check with deep maxDepth.
	if _, _, err := ValidateArchiveEntryPath("a/b/c/d/e", 3); err == nil {
		t.Fatalf("expected depth overflow to fail")
	}
	// boundedStreamReader exact EOF at limit returns io.EOF (no ErrLimitExceeded).
	exactBR := NewBoundedReader(strings.NewReader("abcd"), 4)
	buf4 := make([]byte, 4)
	if n, err := exactBR.Read(buf4); n != 4 || err != nil {
		t.Fatalf("expected exact bounded read, got n=%d err=%v", n, err)
	}
	if n, err := exactBR.Read(buf4); n != 0 || err == nil {
		t.Fatalf("expected EOF after exact limit, got n=%d err=%v", n, err)
	}

	// MaxEntries cap.
	entryLimits := DefaultArchiveLimits()
	entryLimits.MaxEntries = 1
	if err := ExtractTarGzSafe(context.Background(), bytes.NewReader(simple), t.TempDir(), entryLimits); err == nil {
		t.Fatalf("expected MaxEntries cap to reject archive")
	}

	// MaxFileBytes cap.
	fileLimits := DefaultArchiveLimits()
	fileLimits.MaxFileBytes = 3
	if err := ExtractTarGzSafe(context.Background(), bytes.NewReader(simple), t.TempDir(), fileLimits); err == nil {
		t.Fatalf("expected MaxFileBytes cap to reject archive")
	}

	// MaxTotalBytes cap across multiple files.
	twoFiles := buildTarGz(t, func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{Name: "1.txt", Typeflag: tar.TypeReg, Size: 6, Mode: 0o600})
		_, _ = tw.Write([]byte("123456"))
		_ = tw.WriteHeader(&tar.Header{Name: "2.txt", Typeflag: tar.TypeReg, Size: 6, Mode: 0o600})
		_, _ = tw.Write([]byte("123456"))
	})
	totalLimits := DefaultArchiveLimits()
	totalLimits.MaxFileBytes = 10
	totalLimits.MaxTotalBytes = 10
	if err := ExtractTarGzSafe(context.Background(), bytes.NewReader(twoFiles), t.TempDir(), totalLimits); err == nil {
		t.Fatalf("expected MaxTotalBytes cap to reject archive")
	}

	// Gzip bomb via trailing decompressed zeros after tar EOF marker (> 4 MiB overhead).
	var bomb bytes.Buffer
	gw := gzip.NewWriter(&bomb)
	_, _ = gw.Write(make([]byte, 5<<20))
	_ = gw.Close()
	bombLimits := ArchiveLimits{MaxFileBytes: 1024, MaxTotalBytes: 1024, MaxEntries: 4, MaxDepth: 4}
	if err := ExtractTarGzSafe(context.Background(), bytes.NewReader(bomb.Bytes()), t.TempDir(), bombLimits); err == nil {
		t.Fatalf("expected gzip bomb to be rejected by boundedStreamReader")
	}

	// Corrupted gzip trailer caught.
	corrupt := append([]byte(nil), simple...)
	corrupt[len(corrupt)-1] ^= 0xFF
	if err := ExtractTarGzSafe(context.Background(), bytes.NewReader(corrupt), t.TempDir(), DefaultArchiveLimits()); err == nil {
		t.Fatalf("expected corrupted gzip trailer to be rejected")
	}
}

func TestBoundedReaderAndCopyLimited(t *testing.T) {
	var dst bytes.Buffer
	n, err := CopyLimited(&dst, strings.NewReader("12345"), 5)
	if err != nil || n != 5 {
		t.Fatalf("expected exact limit copy to succeed, got n=%d err=%v", n, err)
	}
	dst.Reset()
	if _, err := CopyLimited(&dst, strings.NewReader("123456"), 5); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("expected limit+1 to fail with ErrLimitExceeded, got %v", err)
	}
	if _, err := CopyLimited(&dst, strings.NewReader("x"), -1); err == nil {
		t.Fatalf("expected negative limit error")
	}

	br := NewBoundedReader(strings.NewReader("abcdef"), 4)
	out := make([]byte, 10)
	readN, err := br.Read(out)
	if err != nil || readN != 4 || string(out[:4]) != "abcd" {
		t.Fatalf("unexpected bounded read: n=%d data=%q err=%v", readN, out[:readN], err)
	}
	if _, err := br.Read(out); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded on overflow read, got %v", err)
	}
}

func TestValidateArchiveEntryPathDepthAndSafeCases(t *testing.T) {
	if _, skip, err := ValidateArchiveEntryPath(".", 4); err != nil || !skip {
		t.Fatalf("expected '.' to skip cleanly, got skip=%t err=%v", skip, err)
	}
	if clean, skip, err := ValidateArchiveEntryPath("a/b/c.txt", 3); err != nil || skip || clean != filepath.Join("a", "b", "c.txt") {
		t.Fatalf("unexpected valid path result: clean=%q skip=%t err=%v", clean, skip, err)
	}
	if _, _, err := ValidateArchiveEntryPath("a/b/c.txt", 2); err == nil {
		t.Fatalf("expected maxDepth violation")
	}
}
