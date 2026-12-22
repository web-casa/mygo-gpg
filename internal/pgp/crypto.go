package pgp

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/web-casa/mygo-gpg/internal/fsutil"
	"github.com/web-casa/mygo-gpg/internal/platform"
)

const (
	defaultStreamBufSize      = 64 * 1024
	defaultMaxDecompressBytes = int64(2 << 30) // 2 GiB safety cap against compression bombs
)

type ProgressFunc func(processedBytes int64)

type EncryptOptions struct {
	Recipients   []*openpgp.Entity
	Signer       *openpgp.Entity
	SignerSubkey *packet.PrivateKey
	// SymmetricPassphrase enables password-based symmetric encryption when set (and Recipients is empty).
	SymmetricPassphrase string
	Armor               bool
	Compress            bool
	FileName            string
	OnProgress          ProgressFunc
}

type DecryptOptions struct {
	KeyRing               openpgp.EntityList
	SymmetricPassphrase   string
	VerifyKeyRing         openpgp.EntityList
	RequireValidSignature bool
	OnProgress            ProgressFunc
}

type DecryptResult struct {
	BytesWritten     int64     `json:"bytes_written"`
	IsSigned         bool      `json:"is_signed"`
	SignatureValid   bool      `json:"signature_valid"`
	SignerFpr        string    `json:"signer_fingerprint,omitempty"`
	SignerUID        string    `json:"signer_uid,omitempty"`
	SignatureError   string    `json:"signature_error,omitempty"`
	LiteralFileName  string    `json:"literal_file_name,omitempty"`
	DecryptedModTime time.Time `json:"decrypted_mod_time,omitempty"`
}

func encryptConfig(compress, useSEIPDv2 bool, signerPub *packet.PublicKey, now time.Time) *packet.Config {
	cfg := &packet.Config{
		DefaultHash:   PreferredSignatureHash(signerPub),
		DefaultCipher: packet.CipherAES256,
		V6Keys:        signerPub != nil && signerPub.Version == 6,
		Time:          func() time.Time { return now },
	}
	if useSEIPDv2 {
		cfg.AEADConfig = &packet.AEADConfig{DefaultMode: packet.AEADModeOCB}
	}
	if compress {
		cfg.DefaultCompressionAlgo = packet.CompressionZLIB
	} else {
		cfg.DefaultCompressionAlgo = packet.CompressionNone
	}
	return cfg
}

func decryptConfig() *packet.Config {
	maxDecomp := defaultMaxDecompressBytes
	return &packet.Config{
		DefaultHash:                          crypto.SHA256,
		InsecureAllowUnauthenticatedMessages: false, // Mandate MDC/AEAD authentication.
		MaxDecompressedMessageSize:           &maxDecomp,
	}
}

// EncryptStream encrypts src into dst via public-key encryption (optionally signed) or symmetric passphrase.
func EncryptStream(ctx context.Context, dst io.Writer, src io.Reader, opts EncryptOptions) (int64, error) {
	if len(opts.Recipients) == 0 && opts.SymmetricPassphrase == "" {
		return 0, errors.New("at least one recipient key or a symmetric passphrase is required")
	}
	if len(opts.Recipients) == 0 && (opts.Signer != nil || opts.SignerSubkey != nil) {
		return 0, errors.New("symmetric encryption cannot be combined with signing")
	}
	now := time.Now().UTC().Truncate(time.Second)
	var anyPQ, allPQ, allSEIPDv2 bool
	if len(opts.Recipients) > 0 {
		allPQ = true
		allSEIPDv2 = true
		for _, r := range opts.Recipients {
			if r == nil || r.PrimaryKey == nil {
				return 0, errors.New("recipient key is nil")
			}
			if err := ValidatePublicKeyPolicy(r.PrimaryKey); err != nil {
				return 0, fmt.Errorf("recipient %s primary key rejected by algorithm policy: %w", FingerprintHex(r.PrimaryKey), err)
			}
			encKey, ok := r.EncryptionKey(now)
			if !ok || encKey.PublicKey == nil {
				return 0, fmt.Errorf("recipient %s has no valid encryption key", FingerprintHex(r.PrimaryKey))
			}
			if err := ValidatePublicKeyPolicy(encKey.PublicKey); err != nil {
				return 0, fmt.Errorf("recipient %s encryption subkey rejected by algorithm policy: %w", FingerprintHex(r.PrimaryKey), err)
			}
			if encKey.SelfSignature != nil && !IsStrongSignatureHash(encKey.SelfSignature.Hash) {
				return 0, fmt.Errorf("recipient %s encryption subkey binding signature uses weak or disallowed hash: %s", FingerprintHex(r.PrimaryKey), encKey.SelfSignature.Hash)
			}
			if encKey.PublicKey.IsPQ() {
				anyPQ = true
			} else {
				allPQ = false
			}
			primarySelfSig, _ := r.PrimarySelfSignature()
			if primarySelfSig == nil || !primarySelfSig.SEIPDv2 {
				allSEIPDv2 = false
			}
		}
		if anyPQ && (!allPQ || !allSEIPDv2) {
			return 0, errors.New("refusing to mix post-quantum and classical or non-SEIPDv2 recipients in a single ciphertext")
		}
	}
	useSEIPDv2 := len(opts.Recipients) > 0 && allSEIPDv2

	if opts.SignerSubkey != nil && opts.Signer == nil {
		return 0, errors.New("signer entity is required when SignerSubkey is specified")
	}
	signer := opts.Signer
	if len(opts.Recipients) > 0 && opts.Signer != nil && opts.SignerSubkey != nil {
		var err error
		signer, err = scopeSignerEntity(opts.Signer, opts.SignerSubkey)
		if err != nil {
			return 0, err
		}
	}
	var signerPub *packet.PublicKey
	if opts.SignerSubkey != nil {
		signerPub = &opts.SignerSubkey.PublicKey
	} else if opts.Signer != nil {
		signerPub = opts.Signer.PrimaryKey
	}
	out := dst
	var armorWriter io.WriteCloser
	if opts.Armor {
		var err error
		// Per RFC 9580 §6.1, omit the legacy CRC-24 footer on SEIPDv2 messages; retain it on SEIPDv1.
		armorWriter, err = armor.EncodeWithChecksumOption(dst, "PGP MESSAGE", nil, !useSEIPDv2)
		if err != nil {
			return 0, err
		}
		out = armorWriter
	}

	hints := &openpgp.FileHints{
		IsBinary: true,
		FileName: filepath.Base(opts.FileName),
		ModTime:  now,
	}
	cfg := encryptConfig(opts.Compress, useSEIPDv2, signerPub, now)

	var plainWriter io.WriteCloser
	var err error
	if len(opts.Recipients) > 0 {
		plainWriter, err = openpgp.Encrypt(out, opts.Recipients, signer, hints, cfg)
	} else {
		plainWriter, err = openpgp.SymmetricallyEncrypt(out, []byte(opts.SymmetricPassphrase), hints, cfg)
	}
	if err != nil {
		if armorWriter != nil {
			_ = armorWriter.Close()
		}
		return 0, err
	}

	n, copyErr := copyWithContext(ctx, plainWriter, src, opts.OnProgress)
	closePlainErr := plainWriter.Close()
	var closeArmorErr error
	if armorWriter != nil {
		closeArmorErr = armorWriter.Close()
	}
	if copyErr != nil {
		return n, copyErr
	}
	if closePlainErr != nil {
		return n, closePlainErr
	}
	if closeArmorErr != nil {
		return n, closeArmorErr
	}
	return n, nil
}

func EncryptText(ctx context.Context, plaintext string, opts EncryptOptions) (string, error) {
	opts.Armor = true
	var out bytes.Buffer
	if _, err := EncryptStream(ctx, &out, strings.NewReader(plaintext), opts); err != nil {
		return "", err
	}
	return out.String(), nil
}

// DecryptText decrypts an armored or binary PGP message in memory and returns plaintext only after
// full MDC/AEAD authentication succeeds.
func DecryptText(ctx context.Context, ciphertext []byte, opts DecryptOptions) (string, *DecryptResult, error) {
	var out bytes.Buffer
	res, err := decryptStreamInto(ctx, &out, bytes.NewReader(ciphertext), opts)
	if err != nil {
		return "", nil, err
	}
	return out.String(), res, nil
}

// EncryptFile streams inputPath into a temp file beside outputPath and atomically renames on success.
func EncryptFile(ctx context.Context, inputPath, outputPath string, opts EncryptOptions) (int64, error) {
	in, err := os.Open(inputPath)
	if err != nil {
		return 0, err
	}
	defer func() {
		if in != nil {
			_ = in.Close()
		}
	}()

	if opts.FileName == "" {
		opts.FileName = filepath.Base(inputPath)
	}
	dir := filepath.Dir(outputPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return 0, err
	}
	tmp, err := os.CreateTemp(dir, ".pgp-enc-*")
	if err != nil {
		return 0, err
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return 0, err
	}
	n, err := EncryptStream(ctx, tmp, in, opts)
	if err != nil {
		_ = tmp.Close()
		return n, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return n, err
	}
	if err := tmp.Close(); err != nil {
		return n, err
	}
	_ = in.Close()
	in = nil
	if err := platform.ReplaceFileAtomic(tmpName, outputPath); err != nil {
		return n, err
	}
	committed = true
	_ = platform.SyncDir(dir)
	return n, nil
}

// DecryptFileSafe streams decryption into a private 0600 staging file in outputPath's directory
// and atomically commits to outputPath ONLY after complete MDC/AEAD authentication succeeds.
// Unauthenticated or truncated plaintext is never exposed at outputPath.
func DecryptFileSafe(ctx context.Context, inputPath, outputPath string, opts DecryptOptions) (*DecryptResult, error) {
	in, err := os.Open(inputPath)
	if err != nil {
		return nil, err
	}
	defer func() {
		if in != nil {
			_ = in.Close()
		}
	}()

	dir := filepath.Dir(outputPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(dir, ".pgp-dec-*")
	if err != nil {
		return nil, err
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	res, err := decryptStreamInto(ctx, tmp, in, opts)
	if err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	_ = in.Close()
	in = nil
	if err := platform.ReplaceFileAtomic(tmpName, outputPath); err != nil {
		return nil, err
	}
	committed = true
	_ = platform.SyncDir(dir)
	return res, nil
}

// EncryptDirectory archives srcDir into a safe tar.gz stream and encrypts it into outputPath.
func EncryptDirectory(ctx context.Context, srcDir, outputPath string, opts EncryptOptions) (int64, error) {
	pr, pw := io.Pipe()
	archErrCh := make(chan error, 1)
	go func() {
		err := fsutil.ArchiveDirectoryTarGz(ctx, srcDir, pw, fsutil.DefaultArchiveLimits(), false)
		_ = pw.CloseWithError(err)
		archErrCh <- err
	}()

	dir := filepath.Dir(outputPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		_ = pr.Close()
		return 0, err
	}
	tmp, err := os.CreateTemp(dir, ".pgp-direnc-*")
	if err != nil {
		_ = pr.Close()
		return 0, err
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = pr.Close()
		return 0, err
	}
	if opts.FileName == "" {
		opts.FileName = filepath.Base(srcDir) + ".tar.gz"
	}
	// Archive is already gzip-compressed; disable redundant OpenPGP compression.
	opts.Compress = false
	n, encErr := EncryptStream(ctx, tmp, pr, opts)
	_ = pr.Close()
	archErr := <-archErrCh
	if archErr != nil {
		_ = tmp.Close()
		return n, archErr
	}
	if encErr != nil {
		_ = tmp.Close()
		return n, encErr
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return n, err
	}
	if err := tmp.Close(); err != nil {
		return n, err
	}
	if err := platform.ReplaceFileAtomic(tmpName, outputPath); err != nil {
		return n, err
	}
	committed = true
	_ = platform.SyncDir(dir)
	return n, nil
}

// DecryptDirectorySafe first decrypts and fully authenticates the encrypted tar.gz into a private
// staging file, then extracts it safely into a staging directory before atomic non-replacing commit.
// When requireValidSig is true, unsigned or invalid-signature archives are rejected during staging
// before any extraction. Even when requireValidSig is false, signed archives with invalid/untrusted
// signatures are refused.
func DecryptDirectorySafe(ctx context.Context, inputPath, targetDir string, opts DecryptOptions, requireValidSig bool) (*DecryptResult, error) {
	if requireValidSig {
		opts.RequireValidSignature = true
	}
	parent := filepath.Dir(targetDir)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return nil, err
	}
	stageArchive, err := os.CreateTemp(parent, ".pgp-dirdec-*")
	if err != nil {
		return nil, err
	}
	stageArchivePath := stageArchive.Name()
	_ = stageArchive.Close()
	defer func() { _ = os.Remove(stageArchivePath) }()

	res, err := DecryptFileSafe(ctx, inputPath, stageArchivePath, opts)
	if err != nil {
		return nil, err
	}
	if (requireValidSig && !res.SignatureValid) || (res.IsSigned && !res.SignatureValid) {
		return res, fmt.Errorf("refusing to extract directory archive with invalid/untrusted or missing signature: %s", res.SignatureError)
	}

	stageDir, err := os.MkdirTemp(parent, ".pgp-dirextract-*")
	if err != nil {
		return res, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.RemoveAll(stageDir)
		}
	}()
	if err := os.Chmod(stageDir, 0o700); err != nil {
		return res, err
	}

	archFile, err := os.Open(stageArchivePath)
	if err != nil {
		return res, err
	}
	extractErr := fsutil.ExtractTarGzSafe(ctx, archFile, stageDir, fsutil.DefaultArchiveLimits())
	_ = archFile.Close()
	if extractErr != nil {
		return res, extractErr
	}
	if err := platform.RenameNoReplace(stageDir, targetDir); err != nil {
		return res, fmt.Errorf("commit extracted directory to %s: %w", targetDir, err)
	}
	committed = true
	_ = platform.SyncDir(parent)
	return res, nil
}

func decryptStreamInto(ctx context.Context, dst io.Writer, src io.Reader, opts DecryptOptions) (*DecryptResult, error) {
	if opts.RequireValidSignature && len(opts.VerifyKeyRing) == 0 {
		return nil, errors.New("valid signature required, but no trusted verification keyring was supplied")
	}

	// Peek first bytes to detect ASCII armor cleanly while streaming the rest.
	peekBuf := make([]byte, 64)
	pn, peekErr := io.ReadFull(src, peekBuf)
	if peekErr != nil && !errors.Is(peekErr, io.EOF) && !errors.Is(peekErr, io.ErrUnexpectedEOF) {
		return nil, peekErr
	}
	combined := io.MultiReader(bytes.NewReader(peekBuf[:pn]), src)
	br := bufio.NewReader(combined)

	var strictArmor *strictArmorDecoder
	var packetReader *bufio.Reader
	if bytes.HasPrefix(bytes.TrimSpace(peekBuf[:pn]), []byte("-----BEGIN PGP ")) {
		dec, err := newStrictArmorDecoder(br)
		if err != nil {
			return nil, fmt.Errorf("decode armored PGP message: %w", err)
		}
		strictArmor = dec
		packetReader = bufio.NewReader(dec.body)
	} else {
		packetReader = br
	}
	boundary := newSingleMessageBoundaryReader(packetReader)

	keyring := opts.KeyRing
	var trustedPrimary map[string]bool
	if opts.VerifyKeyRing != nil {
		trustedPrimary = make(map[string]bool, len(opts.VerifyKeyRing))
		for _, ent := range opts.VerifyKeyRing {
			if ent != nil && ent.PrimaryKey != nil {
				trustedPrimary[FingerprintHex(ent.PrimaryKey)] = true
			}
		}
		if len(opts.VerifyKeyRing) > 0 {
			merged := make(openpgp.EntityList, 0, len(opts.KeyRing)+len(opts.VerifyKeyRing))
			merged = append(merged, opts.KeyRing...)
			merged = append(merged, opts.VerifyKeyRing...)
			keyring = merged
		}
	}

	prompted := false
	promptFn := func(keys []openpgp.Key, symmetric bool) ([]byte, error) {
		if prompted {
			return nil, errors.New("decryption passphrase rejected")
		}
		prompted = true
		if symmetric && opts.SymmetricPassphrase != "" {
			return []byte(opts.SymmetricPassphrase), nil
		}
		return nil, errors.New("matching decryption key or passphrase is unavailable")
	}

	md, err := openpgp.ReadMessage(boundary, keyring, promptFn, decryptConfig())
	if err != nil {
		return nil, fmt.Errorf("decrypt OpenPGP message: %w", err)
	}
	if !md.IsEncrypted {
		return nil, errors.New("refusing to decrypt unencrypted OpenPGP message")
	}
	// Consume entire UnverifiedBody to trigger MDC/AEAD verification and signature verification at EOF.
	n, err := copyWithContext(ctx, dst, md.UnverifiedBody, opts.OnProgress)
	if err != nil {
		return nil, fmt.Errorf("authenticate/read decrypted OpenPGP stream: %w", err)
	}

	// Reject any trailing bytes after the OpenPGP message boundary (garbage or concatenated message).
	if err := boundary.checkNoTrailing(); err != nil {
		return nil, err
	}
	if strictArmor != nil {
		if err := strictArmor.finish(); err != nil {
			return nil, err
		}
	}

	res := &DecryptResult{
		BytesWritten: n,
		IsSigned:     md.IsSigned,
	}
	if md.LiteralData != nil {
		res.LiteralFileName = md.LiteralData.FileName
		if md.LiteralData.Time > 0 {
			res.DecryptedModTime = time.Unix(int64(md.LiteralData.Time), 0).UTC()
		}
	}
	if md.IsSigned {
		if md.SignatureError != nil {
			res.SignatureValid = false
			res.SignatureError = md.SignatureError.Error()
		} else if md.Signature != nil && !IsStrongSignatureHash(md.Signature.Hash) {
			res.SignatureValid = false
			res.SignatureError = fmt.Sprintf("weak or disallowed signature hash algorithm: %s", md.Signature.Hash)
		} else if md.SignedBy != nil && md.SignedBy.Entity != nil {
			res.SignerFpr = FingerprintHex(md.SignedBy.PublicKey)
			if id := md.SignedBy.Entity.PrimaryIdentity(); id != nil {
				res.SignerUID = SanitizeUIDDisplay(id.Name)
			}
			now := time.Now().UTC()
			if trustedPrimary != nil && !trustedPrimary[FingerprintHex(md.SignedBy.Entity.PrimaryKey)] {
				res.SignatureValid = false
				res.SignatureError = "signer key is not in trusted verification keyring"
			} else if status, reason := validateSignatureSemantics(md.Signature, md.SignedBy.Entity, md.SignedBy.PublicKey, now); status != "OK" {
				res.SignatureValid = false
				res.SignatureError = reason
			} else {
				res.SignatureValid = true
			}
		} else {
			res.SignatureValid = false
			if trustedPrimary != nil {
				res.SignatureError = "signer key is not in trusted verification keyring"
			} else {
				res.SignatureError = "unknown signing key"
			}
		}
	}
	if opts.RequireValidSignature && (!res.IsSigned || !res.SignatureValid) {
		if !res.IsSigned {
			return nil, errors.New("decrypted file is unsigned, but valid signature is required")
		}
		return nil, fmt.Errorf("decrypted file signature is invalid (%s), aborting before commit", res.SignatureError)
	}
	return res, nil
}

const maxArmorLineBytes = 4096

type strictArmorLineReader struct {
	br          *bufio.Reader
	blockType   string
	buf         []byte
	eof         bool
	sawChecksum bool
	sawEnd      bool
}

func (l *strictArmorLineReader) Read(p []byte) (int, error) {
	if l.eof {
		return 0, io.EOF
	}
	if len(l.buf) > 0 {
		n := copy(p, l.buf)
		l.buf = l.buf[n:]
		return n, nil
	}
	line, err := readArmorLine(l.br, maxArmorLineBytes)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return 0, errors.New("unexpected EOF before PGP armor END line")
		}
		return 0, err
	}
	line = bytes.Trim(line, " \t\r")
	if len(line) == 0 {
		return 0, errors.New("unexpected blank line inside PGP armor body")
	}
	if bytes.HasPrefix(line, []byte("-----END ")) {
		want := "-----END " + l.blockType + "-----"
		if string(line) != want {
			return 0, fmt.Errorf("mismatched PGP armor END line: got %q, want %q", string(line), want)
		}
		l.sawEnd = true
		l.eof = true
		return 0, io.EOF
	}
	// RFC 9580 §6.1: recognize an optional leading '=' checksum line and stop base64 feeding
	// without rejecting solely on absent, mismatched, or malformed CRC-24 checksums.
	if line[0] == '=' {
		l.sawChecksum = true
		l.eof = true
		return 0, io.EOF
	}
	if len(line) > 96 {
		return 0, errors.New("PGP armor base64 line exceeds maximum length")
	}
	n := copy(p, line)
	if n < len(line) {
		l.buf = append(l.buf[:0], line[n:]...)
	}
	return n, nil
}

type strictArmorDecoder struct {
	br        *bufio.Reader
	blockType string
	lineR     strictArmorLineReader
	body      io.Reader
}

func newStrictArmorDecoder(br *bufio.Reader) (*strictArmorDecoder, error) {
	var line []byte
	var err error
	for {
		line, err = readArmorLine(br, maxArmorLineBytes)
		if err != nil {
			return nil, err
		}
		trimmed := bytes.Trim(line, " \t\r")
		if len(trimmed) == 0 {
			continue
		}
		line = trimmed
		break
	}
	const prefix = "-----BEGIN "
	const suffix = "-----"
	if !bytes.HasPrefix(line, []byte(prefix)) || !bytes.HasSuffix(line, []byte(suffix)) || len(line) <= len(prefix)+len(suffix) {
		return nil, errors.New("invalid PGP armor BEGIN line")
	}
	blockType := string(line[len(prefix) : len(line)-len(suffix)])
	if !strings.HasPrefix(blockType, "PGP ") {
		return nil, fmt.Errorf("unsupported PGP armor type %q", blockType)
	}
	// Consume optional armor header lines until the separating blank line.
	for {
		hdr, err := readArmorLine(br, maxArmorLineBytes)
		if err != nil {
			return nil, errors.New("unexpected EOF in PGP armor headers")
		}
		hdr = bytes.Trim(hdr, " \t\r")
		if len(hdr) == 0 {
			break
		}
		if bytes.IndexByte(hdr, ':') <= 0 {
			return nil, fmt.Errorf("malformed PGP armor header line %q", string(hdr))
		}
	}
	d := &strictArmorDecoder{
		br:        br,
		blockType: blockType,
	}
	d.lineR = strictArmorLineReader{br: br, blockType: blockType}
	d.body = base64.NewDecoder(base64.StdEncoding, &d.lineR)
	return d, nil
}

func (d *strictArmorDecoder) finish() error {
	// If base64 decoding stopped before observing the checksum/END line (e.g., due to an optional
	// CRC-24 line or trailing bytes inside the armor block), require the very next line to be END.
	if !d.lineR.sawEnd {
		want := "-----END " + d.blockType + "-----"
		line, err := readArmorLine(d.br, maxArmorLineBytes)
		if err != nil {
			return fmt.Errorf("missing PGP armor END line (%s)", want)
		}
		trimmed := bytes.Trim(line, " \t\r")
		if string(trimmed) != want {
			return fmt.Errorf("unexpected trailing data inside PGP armor block before %s", want)
		}
		d.lineR.sawEnd = true
	}
	var buf [256]byte
	for {
		n, err := d.br.Read(buf[:])
		for i := range n {
			b := buf[i]
			if b != ' ' && b != '\t' && b != '\r' && b != '\n' {
				return errors.New("unexpected trailing data after PGP armor block")
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

func readArmorLine(br *bufio.Reader, maxLen int) ([]byte, error) {
	var out []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(out)+len(frag) > maxLen {
			return nil, errors.New("PGP armor line exceeds maximum length")
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			out = append(out, frag...)
			continue
		}
		if err != nil {
			if errors.Is(err, io.EOF) && len(out)+len(frag) > 0 {
				out = append(out, frag...)
				return out, nil
			}
			return nil, err
		}
		out = append(out, frag...)
		if len(out) > 0 && out[len(out)-1] == '\n' {
			out = out[:len(out)-1]
		}
		return out, nil
	}
}

// singleMessageBoundaryReader forwards exactly one top-level OpenPGP message (header packets plus
// the terminating SEIPD/AEAD/SymEnc/Compressed/Literal/Signature sequence) so that trailing bytes
// or a second concatenated message are never silently swallowed by openpgp.ReadMessage.
type singleMessageBoundaryReader struct {
	br                *bufio.Reader
	hdrBuf            []byte
	remaining         int64
	isPartial         bool
	stopAfterPacket   bool
	opsCount          int
	inLiteralAfterOPS bool
	indeterminate     bool
	passthrough       bool
	done              bool
}

func newSingleMessageBoundaryReader(br *bufio.Reader) *singleMessageBoundaryReader {
	return &singleMessageBoundaryReader{br: br}
}

func (b *singleMessageBoundaryReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(b.hdrBuf) > 0 {
		n := copy(p, b.hdrBuf)
		b.hdrBuf = b.hdrBuf[n:]
		return n, nil
	}
	if b.passthrough || b.indeterminate {
		return b.br.Read(p)
	}
	if b.done {
		return 0, io.EOF
	}
	for b.remaining == 0 {
		if b.isPartial {
			var raw [5]byte
			length, partial, rawLen, err := readOpenPGPNewLength(b.br, raw[:])
			if err != nil {
				return 0, err
			}
			b.hdrBuf = append(b.hdrBuf[:0], raw[:rawLen]...)
			b.remaining = length
			b.isPartial = partial
			n := copy(p, b.hdrBuf)
			b.hdrBuf = b.hdrBuf[n:]
			return n, nil
		}
		if err := b.readNextPacketHeader(); err != nil {
			return 0, err
		}
		if len(b.hdrBuf) > 0 {
			n := copy(p, b.hdrBuf)
			b.hdrBuf = b.hdrBuf[n:]
			return n, nil
		}
		if b.passthrough || b.indeterminate {
			return b.br.Read(p)
		}
		if b.done {
			return 0, io.EOF
		}
	}
	toRead := int64(len(p))
	if toRead > b.remaining {
		toRead = b.remaining
	}
	n, err := b.br.Read(p[:int(toRead)])
	b.remaining -= int64(n)
	if b.remaining == 0 && !b.isPartial && b.stopAfterPacket {
		b.done = true
	}
	if n < int(toRead) && errors.Is(err, io.EOF) {
		return n, io.ErrUnexpectedEOF
	}
	return n, err
}

func (b *singleMessageBoundaryReader) readNextPacketHeader() error {
	tagByte, err := b.br.ReadByte()
	if err != nil {
		return err
	}
	b.hdrBuf = append(b.hdrBuf[:0], tagByte)
	if tagByte&0x80 == 0 {
		b.passthrough = true
		return nil
	}
	var tag uint8
	var length int64
	var isPartial bool
	if tagByte&0x40 == 0 {
		// Old format packet header (RFC 4880 section 4.2.1).
		tag = (tagByte & 0x3f) >> 2
		lenType := tagByte & 0x03
		if lenType == 3 {
			b.indeterminate = true
			return nil
		}
		lenBytes := 1 << lenType
		var lb [4]byte
		if _, err := io.ReadFull(b.br, lb[:lenBytes]); err != nil {
			if errors.Is(err, io.EOF) {
				return io.ErrUnexpectedEOF
			}
			return err
		}
		b.hdrBuf = append(b.hdrBuf, lb[:lenBytes]...)
		for i := range lenBytes {
			length = (length << 8) | int64(lb[i])
		}
	} else {
		// New format packet header (RFC 4880 section 4.2.2).
		tag = tagByte & 0x3f
		var raw [5]byte
		var rawLen int
		length, isPartial, rawLen, err = readOpenPGPNewLength(b.br, raw[:])
		if err != nil {
			return err
		}
		b.hdrBuf = append(b.hdrBuf, raw[:rawLen]...)
	}

	b.remaining = length
	b.isPartial = isPartial
	switch tag {
	case 1, 3, 10: // PKESK, SKESK, Marker
		b.stopAfterPacket = false
	case 9, 18, 20, 8: // SymEnc, SEIPD, AEAD, Compressed
		b.stopAfterPacket = true
	case 4: // OnePassSignature
		b.opsCount++
		b.stopAfterPacket = false
	case 11: // LiteralData
		if b.opsCount > 0 {
			b.inLiteralAfterOPS = true
			b.stopAfterPacket = false
		} else {
			b.stopAfterPacket = true
		}
	case 2: // Signature
		if b.inLiteralAfterOPS && b.opsCount > 0 {
			b.opsCount--
			b.stopAfterPacket = b.opsCount == 0
		} else {
			b.passthrough = true
			return nil
		}
	default:
		b.passthrough = true
		return nil
	}
	if b.remaining == 0 && !b.isPartial && b.stopAfterPacket {
		b.done = true
	}
	return nil
}

func readOpenPGPNewLength(br *bufio.Reader, raw []byte) (length int64, isPartial bool, rawLen int, err error) {
	b0, err := br.ReadByte()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return 0, false, 0, io.ErrUnexpectedEOF
		}
		return 0, false, 0, err
	}
	raw[0] = b0
	switch {
	case b0 < 192:
		return int64(b0), false, 1, nil
	case b0 < 224:
		b1, err := br.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return 0, false, 0, io.ErrUnexpectedEOF
			}
			return 0, false, 0, err
		}
		raw[1] = b1
		return ((int64(b0) - 192) << 8) + int64(b1) + 192, false, 2, nil
	case b0 < 255:
		return int64(1) << (b0 & 0x1f), true, 1, nil
	default:
		if _, err := io.ReadFull(br, raw[1:5]); err != nil {
			if errors.Is(err, io.EOF) {
				return 0, false, 0, io.ErrUnexpectedEOF
			}
			return 0, false, 0, err
		}
		l := int64(raw[1])<<24 | int64(raw[2])<<16 | int64(raw[3])<<8 | int64(raw[4])
		return l, false, 5, nil
	}
}

func (b *singleMessageBoundaryReader) checkNoTrailing() error {
	if b.indeterminate {
		return nil
	}
	if len(b.hdrBuf) > 0 || b.remaining > 0 {
		return errors.New("unexpected trailing data after OpenPGP message")
	}
	_, err := b.br.ReadByte()
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err != nil {
		return err
	}
	return errors.New("unexpected trailing data after OpenPGP message")
}

func scopeSignerEntity(signer *openpgp.Entity, selected *packet.PrivateKey) (*openpgp.Entity, error) {
	wantFpr := FingerprintHex(&selected.PublicKey)
	if wantFpr == "" {
		return nil, errors.New("selected signing key has empty fingerprint")
	}
	scoped := *signer
	if signer.PrimaryKey != nil && FingerprintHex(signer.PrimaryKey) == wantFpr {
		scoped.PrivateKey = selected
		scoped.Subkeys = nil
		return &scoped, nil
	}
	for _, sk := range signer.Subkeys {
		if sk.PublicKey != nil && FingerprintHex(sk.PublicKey) == wantFpr {
			matched := sk
			matched.PrivateKey = selected
			scoped.Subkeys = []openpgp.Subkey{matched}
			return &scoped, nil
		}
	}
	return nil, fmt.Errorf("selected signing subkey %s not found on signer entity %s", wantFpr, FingerprintHex(signer.PrimaryKey))
}

func copyWithContext(ctx context.Context, dst io.Writer, src io.Reader, onProgress ProgressFunc) (int64, error) {
	buf := make([]byte, defaultStreamBufSize)
	var total int64
	for {
		if ctx != nil && ctx.Err() != nil {
			return total, ctx.Err()
		}
		nr, rErr := src.Read(buf)
		if nr > 0 {
			nw, wErr := dst.Write(buf[:nr])
			total += int64(nw)
			if onProgress != nil {
				onProgress(total)
			}
			if wErr != nil {
				return total, wErr
			}
			if nw != nr {
				return total, io.ErrShortWrite
			}
		}
		if rErr != nil {
			if errors.Is(rErr, io.EOF) {
				return total, nil
			}
			return total, rErr
		}
	}
}
