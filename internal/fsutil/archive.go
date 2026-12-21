package fsutil

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

type ArchiveLimits struct {
	MaxFileBytes  int64
	MaxTotalBytes int64
	MaxEntries    int
	MaxDepth      int
	FileMode      os.FileMode
	DirMode       os.FileMode
}

func DefaultArchiveLimits() ArchiveLimits {
	return ArchiveLimits{
		MaxFileBytes:  256 << 20, // 256 MiB
		MaxTotalBytes: 1 << 30,   // 1 GiB
		MaxEntries:    16384,
		MaxDepth:      32,
		FileMode:      0o600,
		DirMode:       0o700,
	}
}

// ArchiveDirectoryTarGz streams a directory into dst as a gzipped tar archive.
// Only regular files and directories are archived; symlinks, FIFOs, sockets, and devices are rejected
// unless skipNonRegular is true.
func ArchiveDirectoryTarGz(ctx context.Context, srcDir string, dst io.Writer, limits ArchiveLimits, skipNonRegular bool) error {
	info, err := os.Stat(srcDir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", srcDir)
	}
	if limits.MaxEntries <= 0 {
		limits = DefaultArchiveLimits()
	}

	gw := gzip.NewWriter(dst)
	tw := tar.NewWriter(gw)
	entryCount := 0
	var totalBytes int64

	walkErr := filepath.WalkDir(srcDir, func(current string, entry fs.DirEntry, wErr error) error {
		if wErr != nil {
			return wErr
		}
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		rel, err := filepath.Rel(srcDir, current)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		slashRel := filepath.ToSlash(rel)
		if limits.MaxDepth > 0 && strings.Count(slashRel, "/")+1 > limits.MaxDepth {
			return fmt.Errorf("archive path %q exceeds maximum depth (%d)", slashRel, limits.MaxDepth)
		}

		typ := entry.Type()
		if !typ.IsDir() && !typ.IsRegular() {
			if skipNonRegular {
				return nil
			}
			return fmt.Errorf("unsupported non-regular filesystem entry %q", slashRel)
		}

		entryCount++
		if entryCount > limits.MaxEntries {
			return fmt.Errorf("archive exceeds maximum entry count (%d)", limits.MaxEntries)
		}

		fi, err := entry.Info()
		if err != nil {
			return err
		}
		hdr, err := tar.FileInfoHeader(fi, "")
		if err != nil {
			return err
		}
		hdr.Name = slashRel
		if typ.IsDir() {
			hdr.Mode = int64(limits.DirMode)
		} else {
			hdr.Mode = int64(limits.FileMode)
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if typ.IsDir() {
			return nil
		}

		remaining := limits.MaxTotalBytes - totalBytes
		perFile := limits.MaxFileBytes
		if remaining < perFile {
			perFile = remaining
		}
		f, err := os.Open(current)
		if err != nil {
			return err
		}
		fStat, statErr := f.Stat()
		if statErr != nil {
			_ = f.Close()
			return statErr
		}
		if !fStat.Mode().IsRegular() || !os.SameFile(fi, fStat) {
			_ = f.Close()
			return fmt.Errorf("archive source %q changed or is no longer a regular file during archival", slashRel)
		}
		n, copyErr := CopyLimited(tw, f, perFile)
		closeErr := f.Close()
		if copyErr != nil {
			return fmt.Errorf("archive %q: %w", slashRel, copyErr)
		}
		if closeErr != nil {
			return closeErr
		}
		totalBytes += n
		return nil
	})
	if walkErr != nil {
		_ = tw.Close()
		_ = gw.Close()
		return walkErr
	}
	if err := tw.Close(); err != nil {
		_ = gw.Close()
		return err
	}
	return gw.Close()
}

// ExtractTarGzSafe extracts a gzipped tar archive into a clean target directory with strict
// path-traversal, symlink/hardlink, duplicate-entry, conflict, and decompression-bomb protections.
func ExtractTarGzSafe(ctx context.Context, src io.Reader, targetDir string, limits ArchiveLimits) error {
	if limits.MaxEntries <= 0 {
		limits = DefaultArchiveLimits()
	}
	if limits.DirMode == 0 {
		limits.DirMode = 0o700
	}
	if limits.FileMode == 0 {
		limits.FileMode = 0o600
	}
	targetDir = filepath.Clean(targetDir)
	if info, lErr := os.Lstat(targetDir); lErr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to extract into symlink directory %q", targetDir)
		}
		if !info.IsDir() {
			return fmt.Errorf("extract target %q exists and is not a directory", targetDir)
		}
		entries, rErr := os.ReadDir(targetDir)
		if rErr != nil {
			return rErr
		}
		if len(entries) > 0 {
			return fmt.Errorf("refusing to extract into non-empty target directory %q", targetDir)
		}
	} else if !errors.Is(lErr, os.ErrNotExist) {
		return lErr
	}
	if err := os.MkdirAll(targetDir, limits.DirMode); err != nil {
		return err
	}

	gr, err := gzip.NewReader(src)
	if err != nil {
		return err
	}
	// Cap total decompressed stream bytes (content + tar header overhead) to prevent gzip bombs
	// via malformed non-zero directory entries or skipped padding.
	maxStreamBytes := limits.MaxTotalBytes + int64(limits.MaxEntries)*1024 + (4 << 20)
	bounded := &boundedStreamReader{r: gr, remaining: maxStreamBytes}
	tr := tar.NewReader(bounded)
	seen := make(map[string]byte)
	entryCount := 0
	var totalBytes int64

	for {
		if ctx != nil && ctx.Err() != nil {
			_ = gr.Close()
			return ctx.Err()
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			_ = gr.Close()
			return err
		}
		entryCount++
		if entryCount > limits.MaxEntries {
			_ = gr.Close()
			return fmt.Errorf("archive exceeds maximum entry count (%d)", limits.MaxEntries)
		}

		cleanRel, skip, err := ValidateArchiveEntryPath(hdr.Name, limits.MaxDepth)
		if err != nil {
			_ = gr.Close()
			return err
		}
		if skip {
			continue
		}
		if _, dup := seen[cleanRel]; dup {
			_ = gr.Close()
			return fmt.Errorf("duplicate archive entry %q", hdr.Name)
		}
		dest := filepath.Join(targetDir, cleanRel)

		switch hdr.Typeflag {
		case tar.TypeDir:
			if hdr.Size != 0 {
				_ = gr.Close()
				return fmt.Errorf("archive directory entry %q has non-zero size %d", hdr.Name, hdr.Size)
			}
			seen[cleanRel] = tar.TypeDir
			if err := checkNoFileParent(seen, cleanRel); err != nil {
				_ = gr.Close()
				return err
			}
			if err := os.MkdirAll(dest, limits.DirMode); err != nil {
				_ = gr.Close()
				return err
			}
			if err := os.Chmod(dest, limits.DirMode); err != nil {
				_ = gr.Close()
				return err
			}
		case tar.TypeReg:
			seen[cleanRel] = tar.TypeReg
			if err := checkNoFileParent(seen, cleanRel); err != nil {
				_ = gr.Close()
				return err
			}
			if hdr.Size < 0 || hdr.Size > limits.MaxFileBytes {
				_ = gr.Close()
				return fmt.Errorf("archive entry %q exceeds maximum file size", hdr.Name)
			}
			if err := os.MkdirAll(filepath.Dir(dest), limits.DirMode); err != nil {
				_ = gr.Close()
				return err
			}
			f, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_EXCL, limits.FileMode)
			if err != nil {
				_ = gr.Close()
				return err
			}
			remaining := limits.MaxTotalBytes - totalBytes
			perFile := limits.MaxFileBytes
			if remaining < perFile {
				perFile = remaining
			}
			n, copyErr := CopyLimited(f, tr, perFile)
			closeErr := f.Close()
			if copyErr != nil {
				_ = gr.Close()
				return fmt.Errorf("extract %q: %w", hdr.Name, copyErr)
			}
			if closeErr != nil {
				_ = gr.Close()
				return closeErr
			}
			totalBytes += n
		default:
			_ = gr.Close()
			return fmt.Errorf("unsupported archive entry type %d for %q", hdr.Typeflag, hdr.Name)
		}
	}
	// Drain remaining gzip bytes through bounded reader until EOF so compress/gzip verifies
	// the CRC32 and ISIZE trailer (tar.Reader stops at the two-zero-block EOF marker before trailer).
	if _, err := io.Copy(io.Discard, bounded); err != nil {
		_ = gr.Close()
		return fmt.Errorf("verify archive gzip trailer: %w", err)
	}
	if err := gr.Close(); err != nil {
		return fmt.Errorf("verify archive gzip stream: %w", err)
	}
	return nil
}

// ValidateArchiveEntryPath validates tar paths across Unix and Windows rules, rejecting
// absolute paths, drive prefixes, UNC paths, backslashes, NUL bytes, traversal, and excessive depth.
func ValidateArchiveEntryPath(name string, maxDepth int) (clean string, skip bool, err error) {
	if strings.ContainsAny(name, "\x00\\") {
		return "", false, fmt.Errorf("unsafe archive path %q", name)
	}
	if strings.HasPrefix(name, "/") || (len(name) >= 2 && name[1] == ':') {
		return "", false, fmt.Errorf("unsafe absolute or drive-qualified archive path %q", name)
	}
	cleaned := filepath.Clean(filepath.FromSlash(name))
	if cleaned == "." {
		return "", true, nil
	}
	if !filepath.IsLocal(cleaned) {
		return "", false, fmt.Errorf("unsafe archive path %q", name)
	}
	slashClean := filepath.ToSlash(cleaned)
	if maxDepth > 0 && strings.Count(slashClean, "/")+1 > maxDepth {
		return "", false, fmt.Errorf("archive path %q exceeds maximum depth (%d)", name, maxDepth)
	}
	return cleaned, false, nil
}

func checkNoFileParent(seen map[string]byte, rel string) error {
	parent := filepath.Dir(rel)
	for parent != "." && parent != "" {
		if typ, ok := seen[parent]; ok && typ == tar.TypeReg {
			return fmt.Errorf("archive path conflict: %q has regular file parent %q", rel, parent)
		}
		next := filepath.Dir(parent)
		if next == parent {
			break
		}
		parent = next
	}
	return nil
}

// NewBoundedReader returns an io.Reader that returns ErrLimitExceeded if more than limit bytes
// are read from r, preventing decompression bombs across skipped tar entries.
func NewBoundedReader(r io.Reader, limit int64) io.Reader {
	return &boundedStreamReader{r: r, remaining: limit}
}

type boundedStreamReader struct {
	r         io.Reader
	remaining int64
}

func (b *boundedStreamReader) Read(p []byte) (int, error) {
	if b.remaining <= 0 {
		var probe [1]byte
		n, err := b.r.Read(probe[:])
		if n > 0 {
			return 0, ErrLimitExceeded
		}
		return 0, err
	}
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.r.Read(p)
	b.remaining -= int64(n)
	return n, err
}
