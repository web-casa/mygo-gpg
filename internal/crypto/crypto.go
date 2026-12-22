package crypto

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	MinKDFTime    uint32 = 1
	MaxKDFTime    uint32 = 6
	MinKDFMemory  uint32 = 8 * 1024   // 8 MiB
	MaxKDFMemory  uint32 = 128 * 1024 // 128 MiB
	MinKDFThreads uint8  = 1
	MaxKDFThreads uint8  = 8
	MinSaltLength int    = 8
	MaxSaltLength int    = 1024
)

type KDFParams struct {
	Time    uint32 `json:"time"`
	Memory  uint32 `json:"memory"`
	Threads uint8  `json:"threads"`
	KeyLen  uint32 `json:"key_len"`
}

type SealedBox struct {
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

type WrappedKey struct {
	Salt   string    `json:"salt"`
	Params KDFParams `json:"params"`
	Blob   SealedBox `json:"blob"`
}

func DefaultKDFParams() KDFParams {
	return KDFParams{
		Time:    3,
		Memory:  64 * 1024,
		Threads: 4,
		KeyLen:  chacha20poly1305.KeySize,
	}
}

// RecoveryCodeKDFParams uses bounded Argon2id parameters tuned for verifying 80-bit recovery codes
// while keeping full 8-code scan latency responsive.
func RecoveryCodeKDFParams() KDFParams {
	return KDFParams{
		Time:    2,
		Memory:  16 * 1024,
		Threads: 2,
		KeyLen:  chacha20poly1305.KeySize,
	}
}

func ValidateKDFParams(params KDFParams) error {
	if params.Time < MinKDFTime || params.Time > MaxKDFTime {
		return fmt.Errorf("invalid KDF time parameter %d", params.Time)
	}
	if params.Memory < MinKDFMemory || params.Memory > MaxKDFMemory {
		return fmt.Errorf("invalid KDF memory parameter %d", params.Memory)
	}
	if params.Threads < MinKDFThreads || params.Threads > MaxKDFThreads {
		return fmt.Errorf("invalid KDF threads parameter %d", params.Threads)
	}
	if params.KeyLen != chacha20poly1305.KeySize {
		return fmt.Errorf("invalid KDF key length %d", params.KeyLen)
	}
	return nil
}

// BuildAAD encodes domain-separation fields with big-endian uint32 length prefixes
// to prevent delimiter collisions across arbitrary usernames, IDs, or slot labels.
func BuildAAD(fields ...string) []byte {
	total := 0
	for _, f := range fields {
		total += 4 + len(f)
	}
	out := make([]byte, 0, total)
	var lenBuf [4]byte
	for _, f := range fields {
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(f)))
		out = append(out, lenBuf[:]...)
		out = append(out, f...)
	}
	return out
}

func ZeroBytes(buf []byte) {
	for i := range buf {
		buf[i] = 0
	}
}

func RandomBytes(length int) ([]byte, error) {
	if length <= 0 {
		return nil, fmt.Errorf("invalid random length %d", length)
	}
	buf := make([]byte, length)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func NewUUIDv4() (string, error) {
	b, err := RandomBytes(16)
	if err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func DeriveKey(secret string, salt []byte, params KDFParams) ([]byte, error) {
	if err := ValidateKDFParams(params); err != nil {
		return nil, err
	}
	if len(salt) < MinSaltLength || len(salt) > MaxSaltLength {
		return nil, fmt.Errorf("invalid KDF salt length %d", len(salt))
	}
	secBytes := []byte(secret)
	defer ZeroBytes(secBytes)
	return argon2.IDKey(secBytes, salt, params.Time, params.Memory, params.Threads, params.KeyLen), nil
}

func DeriveHKDF(secret, salt, info []byte, length int) ([]byte, error) {
	if len(secret) == 0 {
		return nil, errors.New("HKDF secret is empty")
	}
	if length <= 0 || length > 255*sha256.Size {
		return nil, fmt.Errorf("invalid HKDF output length %d", length)
	}
	r := hkdf.New(sha256.New, secret, salt, info)
	out := make([]byte, length)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil, err
	}
	return out, nil
}

func EncryptWithAAD(key, plaintext, aad []byte) (SealedBox, error) {
	if len(key) != chacha20poly1305.KeySize {
		return SealedBox{}, errors.New("invalid encryption key length")
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return SealedBox{}, err
	}
	nonce, err := RandomBytes(chacha20poly1305.NonceSizeX)
	if err != nil {
		return SealedBox{}, err
	}
	ciphertext := aead.Seal(nil, nonce, plaintext, aad)
	return SealedBox{
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ciphertext),
	}, nil
}

func DecryptWithAAD(key []byte, box SealedBox, aad []byte) ([]byte, error) {
	if len(key) != chacha20poly1305.KeySize {
		return nil, errors.New("invalid decryption key length")
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	nonce, err := base64.StdEncoding.DecodeString(box.Nonce)
	if err != nil {
		return nil, fmt.Errorf("invalid nonce encoding: %w", err)
	}
	if len(nonce) != chacha20poly1305.NonceSizeX {
		return nil, errors.New("invalid nonce length")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(box.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("invalid ciphertext encoding: %w", err)
	}
	if len(ciphertext) < aead.Overhead() {
		return nil, errors.New("unable to decrypt protected data")
	}
	plaintext, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, errors.New("unable to decrypt protected data")
	}
	return plaintext, nil
}

// WrapKeyWithAAD performs a single Argon2id derivation followed by HKDF domain separation
// and XChaCha20-Poly1305 authenticated wrapping bound to aad.
func WrapKeyWithAAD(secret string, keyMaterial, aad []byte) (WrappedKey, error) {
	salt, err := RandomBytes(16)
	if err != nil {
		return WrappedKey{}, err
	}
	params := DefaultKDFParams()
	master, err := DeriveKey(secret, salt, params)
	if err != nil {
		return WrappedKey{}, err
	}
	defer ZeroBytes(master)

	kek, err := DeriveHKDF(master, salt, aad, chacha20poly1305.KeySize)
	if err != nil {
		return WrappedKey{}, err
	}
	defer ZeroBytes(kek)

	box, err := EncryptWithAAD(kek, keyMaterial, aad)
	if err != nil {
		return WrappedKey{}, err
	}
	return WrappedKey{
		Salt:   base64.StdEncoding.EncodeToString(salt),
		Params: params,
		Blob:   box,
	}, nil
}

// UnwrapKeyWithAAD reverses WrapKeyWithAAD with strict KDF validation and AAD authentication.
func UnwrapKeyWithAAD(secret string, wrapped WrappedKey, aad []byte) ([]byte, error) {
	salt, err := base64.StdEncoding.DecodeString(wrapped.Salt)
	if err != nil {
		return nil, fmt.Errorf("invalid wrapped key salt: %w", err)
	}
	master, err := DeriveKey(secret, salt, wrapped.Params)
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(master)

	kek, err := DeriveHKDF(master, salt, aad, chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(kek)

	return DecryptWithAAD(kek, wrapped.Blob, aad)
}

// UnwrapLegacyKey decrypts a legacy gpgtools WrappedKey (direct Argon2id KEK with nil AAD).
func UnwrapLegacyKey(secret string, wrapped WrappedKey) ([]byte, error) {
	salt, err := base64.StdEncoding.DecodeString(wrapped.Salt)
	if err != nil {
		return nil, fmt.Errorf("invalid legacy wrapped key salt: %w", err)
	}
	kek, err := DeriveKey(secret, salt, wrapped.Params)
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(kek)
	return DecryptWithAAD(kek, wrapped.Blob, nil)
}
