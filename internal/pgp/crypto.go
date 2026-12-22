package pgp

import (
	"bytes"
	"context"
	"crypto"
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

func encryptConfig(compress bool) *packet.Config {
	cfg := &packet.Config{
		DefaultHash:   crypto.SHA256,
		DefaultCipher: packet.CipherAES256,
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
	signer := opts.Signer
	if len(opts.Recipients) > 0 && opts.Signer != nil && opts.SignerSubkey != nil {
		var err error
		signer, err = scopeSignerEntity(opts.Signer, opts.SignerSubkey)
		if err != nil {
			return 0, err
		}
	}
	out := dst
	var armorWriter io.WriteCloser
	if opts.Armor {
		var err error
		armorWriter, err = armor.Encode(dst, "PGP MESSAGE", nil)
		if err != nil {
			return 0, err
		}
		out = armorWriter
	}

	hints := &openpgp.FileHints{
		IsBinary: true,
		FileName: filepath.Base(opts.FileName),
		ModTime:  time.Now().UTC(),
	}
	cfg := encryptConfig(opts.Compress)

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
	if err := os.Rename(tmpName, outputPath); err != nil {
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
	// Peek first bytes to detect ASCII armor cleanly while streaming the rest.
	peekBuf := make([]byte, 64)
	pn, peekErr := io.ReadFull(src, peekBuf)
	if peekErr != nil && !errors.Is(peekErr, io.EOF) && !errors.Is(peekErr, io.ErrUnexpectedEOF) {
		return nil, peekErr
	}
	combined := io.MultiReader(bytes.NewReader(peekBuf[:pn]), src)
	bodyReader := combined
	if bytes.HasPrefix(bytes.TrimSpace(peekBuf[:pn]), []byte("-----BEGIN PGP ")) {
		block, err := armor.Decode(combined)
		if err != nil {
			return nil, fmt.Errorf("decode armored PGP message: %w", err)
		}
		bodyReader = block.Body
	}

	keyring := opts.KeyRing
	var trustedPrimary map[string]bool
	if len(opts.VerifyKeyRing) > 0 {
		trustedPrimary = make(map[string]bool, len(opts.VerifyKeyRing))
		for _, ent := range opts.VerifyKeyRing {
			if ent != nil && ent.PrimaryKey != nil {
				trustedPrimary[FingerprintHex(ent.PrimaryKey)] = true
			}
		}
		merged := make(openpgp.EntityList, 0, len(opts.KeyRing)+len(opts.VerifyKeyRing))
		merged = append(merged, opts.KeyRing...)
		merged = append(merged, opts.VerifyKeyRing...)
		keyring = merged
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

	md, err := openpgp.ReadMessage(bodyReader, keyring, promptFn, decryptConfig())
	if err != nil {
		return nil, fmt.Errorf("decrypt OpenPGP message: %w", err)
	}
	// Consume entire UnverifiedBody to trigger MDC/AEAD verification and signature verification at EOF.
	n, err := copyWithContext(ctx, dst, md.UnverifiedBody, opts.OnProgress)
	if err != nil {
		return nil, fmt.Errorf("authenticate/read decrypted OpenPGP stream: %w", err)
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
