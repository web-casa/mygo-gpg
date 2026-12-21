package fsutil

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestArchiveAndExtractTarGzSafeRoundTrip(t *testing.T) {
	src := t.TempDir()
	if err := os.MkdirAll(filepath.Join(src, "nested", "dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "nested", "dir", "hello.txt"), []byte("secret-payload"), 0o600); err != nil {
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
}

func TestExtractTarGzSafeRejectsMaliciousEntries(t *testing.T) {
	cases := []struct {
		name string
		hdr  *tar.Header
		body []byte
	}{
		{"traversal", &tar.Header{Name: "../escape.txt", Typeflag: tar.TypeReg, Size: 3, Mode: 0o600}, []byte("bad")},
		{"absolute", &tar.Header{Name: "/etc/passwd", Typeflag: tar.TypeReg, Size: 3, Mode: 0o600}, []byte("bad")},
		{"windows-drive", &tar.Header{Name: "C:/evil.txt", Typeflag: tar.TypeReg, Size: 3, Mode: 0o600}, []byte("bad")},
		{"backslash", &tar.Header{Name: `a\b.txt`, Typeflag: tar.TypeReg, Size: 3, Mode: 0o600}, []byte("bad")},
		{"symlink", &tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd", Mode: 0o777}, nil},
		{"hardlink", &tar.Header{Name: "hlink", Typeflag: tar.TypeLink, Linkname: "a", Mode: 0o600}, nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			gw := gzip.NewWriter(&buf)
			tw := tar.NewWriter(gw)
			if err := tw.WriteHeader(tc.hdr); err != nil {
				t.Fatal(err)
			}
			if len(tc.body) > 0 {
				if _, err := tw.Write(tc.body); err != nil {
					t.Fatal(err)
				}
			}
			_ = tw.Close()
			_ = gw.Close()

			err := ExtractTarGzSafe(context.Background(), bytes.NewReader(buf.Bytes()), t.TempDir(), DefaultArchiveLimits())
			if err == nil {
				t.Fatalf("expected malicious tar entry %q to be rejected", tc.name)
			}
		})
	}
}

func TestCopyLimitedExactBoundaryAndOverflow(t *testing.T) {
	var dst bytes.Buffer
	n, err := CopyLimited(&dst, strings.NewReader("12345"), 5)
	if err != nil || n != 5 {
		t.Fatalf("expected exact limit copy to succeed, got n=%d err=%v", n, err)
	}
	dst.Reset()
	if _, err := CopyLimited(&dst, strings.NewReader("123456"), 5); err == nil {
		t.Fatalf("expected limit+1 to fail with ErrLimitExceeded")
	}
}
