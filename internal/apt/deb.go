package apt

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
	"github.com/web-casa/mygo-gpg/internal/fsutil"
)

const (
	arMagicHeader     = "!<arch>\n"
	arMemberHdrSize   = 60
	maxControlArchive = 16 << 20 // 16 MiB compressed control archive cap
	maxControlFile    = 1 << 20  // 1 MiB decompressed control file cap
)

type DebField struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type DebPackage struct {
	FilePath     string     `json:"file_path"`
	Filename     string     `json:"filename"` // Relative path written to APT Packages index
	Package      string     `json:"package"`
	Version      string     `json:"version"`
	Architecture string     `json:"architecture"`
	Fields       []DebField `json:"fields"`
	Size         int64      `json:"size"`
	MD5          string     `json:"md5"`
	SHA1         string     `json:"sha1"`
	SHA256       string     `json:"sha256"`
	SHA512       string     `json:"sha512"`
}

// InspectDeb parses a .deb archive in pure Go (strict Unix ar framing, debian-binary 2.0 check,
// control.tar[.gz|.xz|.zst] decompression, deb822 control parsing) while computing file digests in a single stream.
func InspectDeb(path string) (*DebPackage, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	hMD5 := md5.New()
	hSHA1 := sha1.New()
	hSHA256 := sha256.New()
	hSHA512 := sha512.New()
	var totalRead int64
	tee := &countingTeeReader{
		r: io.TeeReader(f, io.MultiWriter(hMD5, hSHA1, hSHA256, hSHA512)),
		n: &totalRead,
	}

	magic := make([]byte, len(arMagicHeader))
	if _, err := io.ReadFull(tee, magic); err != nil {
		return nil, fmt.Errorf("read deb ar magic: %w", err)
	}
	if string(magic) != arMagicHeader {
		return nil, errors.New("not a valid .deb file (missing Unix ar magic header)")
	}

	sawDebianBinary := false
	sawControlArchive := false
	sawDataArchive := false
	var controlBytes []byte

	for {
		hdr := make([]byte, arMemberHdrSize)
		_, err := io.ReadFull(tee, hdr)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read ar member header: %w", err)
		}
		if hdr[58] != '`' || hdr[59] != '\n' {
			return nil, errors.New("corrupt ar member header terminator")
		}
		name := strings.TrimSpace(string(hdr[0:16]))
		name = strings.TrimSuffix(name, "/")
		sizeStr := strings.TrimSpace(string(hdr[48:58]))
		memberSize, err := strconv.ParseInt(sizeStr, 10, 64)
		if err != nil || memberSize < 0 {
			return nil, fmt.Errorf("invalid ar member %q size %q", name, sizeStr)
		}

		lr := io.LimitReader(tee, memberSize)
		switch name {
		case "debian-binary":
			if sawDebianBinary {
				return nil, errors.New("duplicate debian-binary member in .deb")
			}
			raw, err := fsutil.ReadAllLimited(lr, 64)
			if err != nil {
				return nil, fmt.Errorf("read debian-binary: %w", err)
			}
			if int64(len(raw)) != memberSize {
				return nil, fmt.Errorf("truncated ar member %q (got %d of %d bytes)", name, len(raw), memberSize)
			}
			ver := strings.TrimSpace(string(raw))
			if !strings.HasPrefix(ver, "2.") {
				return nil, fmt.Errorf("unsupported debian-binary version %q", ver)
			}
			sawDebianBinary = true
		case "control.tar", "control.tar.gz", "control.tar.xz", "control.tar.zst":
			if !sawDebianBinary {
				return nil, errors.New("control archive appeared before debian-binary")
			}
			if sawControlArchive {
				return nil, fmt.Errorf("duplicate control archive member %q in .deb", name)
			}
			if memberSize > maxControlArchive {
				return nil, fmt.Errorf("control archive %q exceeds %d byte limit", name, maxControlArchive)
			}
			compressed, err := fsutil.ReadAllLimited(lr, maxControlArchive)
			if err != nil {
				return nil, fmt.Errorf("read %s: %w", name, err)
			}
			if int64(len(compressed)) != memberSize {
				return nil, fmt.Errorf("truncated ar member %q (got %d of %d bytes)", name, len(compressed), memberSize)
			}
			controlBytes, err = extractControlFromTar(name, compressed)
			if err != nil {
				return nil, err
			}
			sawControlArchive = true
		case "data.tar", "data.tar.gz", "data.tar.xz", "data.tar.zst", "data.tar.bz2", "data.tar.lzma":
			if !sawControlArchive {
				return nil, errors.New("data archive appeared before control archive")
			}
			if sawDataArchive {
				return nil, fmt.Errorf("duplicate data archive member %q in .deb", name)
			}
			if memberSize == 0 {
				return nil, fmt.Errorf("empty data archive member %q in .deb", name)
			}
			drained, err := io.Copy(io.Discard, lr)
			if err != nil {
				return nil, fmt.Errorf("drain ar member %q: %w", name, err)
			}
			if drained != memberSize {
				return nil, fmt.Errorf("truncated ar member %q (got %d of %d bytes)", name, drained, memberSize)
			}
			sawDataArchive = true
		default:
			if strings.HasPrefix(name, "data.tar") || strings.HasPrefix(name, "control.tar") {
				return nil, fmt.Errorf("unsupported .deb archive member %q", name)
			}
			drained, err := io.Copy(io.Discard, lr)
			if err != nil {
				return nil, fmt.Errorf("drain ar member %q: %w", name, err)
			}
			if drained != memberSize {
				return nil, fmt.Errorf("truncated ar member %q (got %d of %d bytes)", name, drained, memberSize)
			}
		}

		// Standard Unix ar aligns odd-sized members with a single trailing '\n' pad byte.
		if memberSize%2 == 1 {
			var pad [1]byte
			if _, pErr := io.ReadFull(tee, pad[:]); pErr != nil {
				return nil, fmt.Errorf("missing ar alignment pad after odd-sized member %q: %w", name, pErr)
			}
		}
	}

	if !sawDebianBinary {
		return nil, errors.New("missing debian-binary member in .deb")
	}
	if len(controlBytes) == 0 {
		return nil, errors.New("missing control file inside .deb control archive")
	}
	if !sawDataArchive {
		return nil, errors.New("missing data.tar* member in .deb")
	}

	fields, err := ParseDeb822(controlBytes)
	if err != nil {
		return nil, fmt.Errorf("parse deb control file: %w", err)
	}
	pkgName := getDebField(fields, "Package")
	version := getDebField(fields, "Version")
	arch := getDebField(fields, "Architecture")
	if pkgName == "" || version == "" || arch == "" {
		return nil, errors.New("deb control file missing required Package, Version, or Architecture field")
	}

	pkg := &DebPackage{
		FilePath:     path,
		Package:      pkgName,
		Version:      version,
		Architecture: arch,
		Fields:       fields,
		Size:         totalRead,
		MD5:          hex.EncodeToString(hMD5.Sum(nil)),
		SHA1:         hex.EncodeToString(hSHA1.Sum(nil)),
		SHA256:       hex.EncodeToString(hSHA256.Sum(nil)),
		SHA512:       hex.EncodeToString(hSHA512.Sum(nil)),
	}
	if err := ValidateDebPackageFields(*pkg); err != nil {
		return nil, err
	}
	return pkg, nil
}

func extractControlFromTar(memberName string, data []byte) ([]byte, error) {
	var tarStream io.Reader
	var closer func() error

	switch memberName {
	case "control.tar":
		tarStream = bytes.NewReader(data)
	case "control.tar.gz":
		gr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("open %s: %w", memberName, err)
		}
		tarStream = gr
		closer = gr.Close
	case "control.tar.xz":
		xr, err := xz.ReaderConfig{DictCap: maxControlArchive}.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("open %s: %w", memberName, err)
		}
		tarStream = xr
	case "control.tar.zst":
		zr, err := zstd.NewReader(
			bytes.NewReader(data),
			zstd.WithDecoderMaxWindow(maxControlArchive),
			zstd.WithDecoderMaxMemory(2*maxControlArchive),
			zstd.WithDecoderConcurrency(1),
		)
		if err != nil {
			return nil, fmt.Errorf("open %s: %w", memberName, err)
		}
		tarStream = zr
		closer = func() error { zr.Close(); return nil }
	default:
		return nil, fmt.Errorf("unsupported control archive %q", memberName)
	}
	if closer != nil {
		defer func() { _ = closer() }()
	}

	// Bound total decompressed bytes across the entire control archive to prevent decompression bombs.
	tr := tar.NewReader(fsutil.NewBoundedReader(tarStream, maxControlArchive))
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read %s tar entry: %w", memberName, err)
		}
		clean := strings.TrimPrefix(hdr.Name, "./")
		if clean == "control" && hdr.Typeflag == tar.TypeReg {
			return fsutil.ReadAllLimited(tr, maxControlFile)
		}
	}
	return nil, fmt.Errorf("control file not found inside %s", memberName)
}

// validateDebControlText rejects bare CR, NUL, DEL, and illegal C0/C1 control characters.
func validateDebControlText(s, label string) error {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b == '\r' || b == 0x00 || b == 0x7f || (b < 0x20 && b != '\t') {
			return fmt.Errorf("disallowed control character 0x%02x in deb822 %s", b, label)
		}
	}
	for _, r := range s {
		if r >= 0x80 && r <= 0x9f {
			return fmt.Errorf("disallowed C1 control character U+%04X in deb822 %s", r, label)
		}
	}
	return nil
}

func validateDebFieldName(name string) error {
	if name == "" {
		return errors.New("empty deb822 field name")
	}
	if name[0] == '-' || name[0] == '#' {
		return fmt.Errorf("invalid deb822 field name %q", name)
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		if b <= 0x20 || b >= 0x7f || b == ':' {
			return fmt.Errorf("invalid character 0x%02x in deb822 field name %q", b, name)
		}
	}
	return nil
}

// ValidateDebPackageFields enforces strict deb822 control-field and Filename hygiene
// before rendering an APT Packages stanza (rejecting bare CR, NUL, C0/C1/DEL control chars,
// invalid field names, and unindented newline injection).
func ValidateDebPackageFields(pkg DebPackage) error {
	if pkg.Filename != "" {
		if err := validateDebControlText(pkg.Filename, "Filename"); err != nil {
			return err
		}
		if strings.ContainsAny(pkg.Filename, "\n\t") || strings.HasPrefix(pkg.Filename, " ") || strings.HasPrefix(pkg.Filename, "-") {
			return fmt.Errorf("unsafe deb Filename %q", pkg.Filename)
		}
	}
	for _, f := range pkg.Fields {
		if err := validateDebFieldName(f.Name); err != nil {
			return err
		}
		lines := strings.Split(f.Value, "\n")
		for i, line := range lines {
			if err := validateDebControlText(line, f.Name); err != nil {
				return err
			}
			if i > 0 && !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
				return fmt.Errorf("unindented newline injection in deb822 field %q", f.Name)
			}
		}
	}
	return nil
}

// ParseDeb822 parses a single Debian RFC 822 / deb822 control stanza preserving multiline values
// (such as Description continuation lines and " ." blank-line markers).
func ParseDeb822(raw []byte) ([]DebField, error) {
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 64*1024), maxControlFile)

	var fields []DebField
	for scanner.Scan() {
		line := scanner.Text()
		if err := validateDebControlText(line, "line"); err != nil {
			return nil, err
		}
		if strings.TrimSpace(line) == "" {
			if len(fields) > 0 {
				break
			}
			continue
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			if len(fields) == 0 {
				return nil, errors.New("unexpected continuation line before any deb822 field")
			}
			fields[len(fields)-1].Value += "\n" + line
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			return nil, fmt.Errorf("malformed deb822 line %q", line)
		}
		name := line[:colon]
		if err := validateDebFieldName(name); err != nil {
			return nil, err
		}
		value := strings.TrimSpace(line[colon+1:])
		fields = append(fields, DebField{Name: name, Value: value})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(fields) == 0 {
		return nil, errors.New("empty deb822 control stanza")
	}
	return fields, nil
}

func getDebField(fields []DebField, key string) string {
	for _, f := range fields {
		if strings.EqualFold(f.Name, key) {
			return strings.TrimSpace(f.Value)
		}
	}
	return ""
}

func sanitizeStanzaSingleLine(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\r' || r == '\n' || r == 0x00 || r == 0x7f || (r < 0x20 && r != '\t') || (r >= 0x80 && r <= 0x9f) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func sanitizeStanzaFieldName(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c >= 0x7f || c == ':' {
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func sanitizeStanzaValue(s string) string {
	var cleaned strings.Builder
	cleaned.Grow(len(s))
	for _, r := range s {
		if r == '\r' || r == 0x00 || r == 0x7f || (r < 0x20 && r != '\t' && r != '\n') || (r >= 0x80 && r <= 0x9f) {
			continue
		}
		cleaned.WriteRune(r)
	}
	lines := strings.Split(cleaned.String(), "\n")
	for i := 1; i < len(lines); i++ {
		if lines[i] == "" {
			lines[i] = " ."
		} else if !strings.HasPrefix(lines[i], " ") && !strings.HasPrefix(lines[i], "\t") {
			lines[i] = " " + lines[i]
		}
	}
	return strings.Join(lines, "\n")
}

// RenderPackagesStanza formats a DebPackage into a canonical APT Packages stanza.
func RenderPackagesStanza(pkg DebPackage) string {
	var b strings.Builder
	skip := map[string]bool{
		"filename": true,
		"size":     true,
		"md5sum":   true,
		"sha1":     true,
		"sha256":   true,
		"sha512":   true,
	}
	// Emit all control fields except Description last (conventional APT ordering).
	var descField *DebField
	for i := range pkg.Fields {
		f := pkg.Fields[i]
		safeName := sanitizeStanzaFieldName(f.Name)
		if safeName == "" || safeName[0] == '-' || safeName[0] == '#' {
			continue
		}
		lower := strings.ToLower(safeName)
		if skip[lower] {
			continue
		}
		safeVal := sanitizeStanzaValue(f.Value)
		if lower == "description" {
			cp := DebField{Name: safeName, Value: safeVal}
			descField = &cp
			continue
		}
		fmt.Fprintf(&b, "%s: %s\n", safeName, safeVal)
	}
	fmt.Fprintf(&b, "Filename: %s\n", sanitizeStanzaSingleLine(pkg.Filename))
	fmt.Fprintf(&b, "Size: %d\n", pkg.Size)
	fmt.Fprintf(&b, "MD5sum: %s\n", sanitizeStanzaSingleLine(pkg.MD5))
	fmt.Fprintf(&b, "SHA1: %s\n", sanitizeStanzaSingleLine(pkg.SHA1))
	fmt.Fprintf(&b, "SHA256: %s\n", sanitizeStanzaSingleLine(pkg.SHA256))
	fmt.Fprintf(&b, "SHA512: %s\n", sanitizeStanzaSingleLine(pkg.SHA512))
	if descField != nil {
		fmt.Fprintf(&b, "%s: %s\n", descField.Name, descField.Value)
	}
	b.WriteByte('\n')
	return b.String()
}

type countingTeeReader struct {
	r io.Reader
	n *int64
}

func (c *countingTeeReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	*c.n += int64(n)
	return n, err
}
