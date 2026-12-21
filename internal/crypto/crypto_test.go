package crypto

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

func TestBuildAADPreventsDelimiterCollisions(t *testing.T) {
	a := BuildAAD("mygogpg", "a:b", "c")
	b := BuildAAD("mygogpg", "a", "b:c")
	if bytes.Equal(a, b) {
		t.Fatalf("BuildAAD collided across distinct field splits")
	}
	if len(BuildAAD()) != 0 {
		t.Fatalf("expected empty BuildAAD to return 0 bytes")
	}
	if !bytes.Equal(BuildAAD("x"), []byte{0, 0, 0, 1, 'x'}) {
		t.Fatalf("unexpected BuildAAD encoding: %v", BuildAAD("x"))
	}
}

func TestValidateKDFParamsAndDeriveKeyBounds(t *testing.T) {
	valid := RecoveryCodeKDFParams()
	if err := ValidateKDFParams(valid); err != nil {
		t.Fatalf("expected RecoveryCodeKDFParams to be valid: %v", err)
	}
	if err := ValidateKDFParams(DefaultKDFParams()); err != nil {
		t.Fatalf("expected DefaultKDFParams to be valid: %v", err)
	}

	cases := []struct {
		name string
		mod  func(*KDFParams)
	}{
		{"time-zero", func(p *KDFParams) { p.Time = 0 }},
		{"time-too-high", func(p *KDFParams) { p.Time = MaxKDFTime + 1 }},
		{"memory-too-low", func(p *KDFParams) { p.Memory = MinKDFMemory - 1 }},
		{"memory-too-high", func(p *KDFParams) { p.Memory = MaxKDFMemory + 1 }},
		{"threads-zero", func(p *KDFParams) { p.Threads = 0 }},
		{"threads-too-high", func(p *KDFParams) { p.Threads = MaxKDFThreads + 1 }},
		{"keylen-wrong", func(p *KDFParams) { p.KeyLen = 16 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := valid
			tc.mod(&p)
			if err := ValidateKDFParams(p); err == nil {
				t.Fatalf("expected ValidateKDFParams to reject %s", tc.name)
			}
			if _, err := DeriveKey("secret", make([]byte, 16), p); err == nil {
				t.Fatalf("expected DeriveKey to reject %s", tc.name)
			}
		})
	}

	// Salt length bounds.
	if _, err := DeriveKey("secret", make([]byte, MinSaltLength-1), valid); err == nil {
		t.Fatalf("expected short salt to be rejected")
	}
	if _, err := DeriveKey("secret", make([]byte, MaxSaltLength+1), valid); err == nil {
		t.Fatalf("expected oversized salt to be rejected")
	}

	// Valid fast derivation is deterministic.
	fast := KDFParams{Time: MinKDFTime, Memory: MinKDFMemory, Threads: MinKDFThreads, KeyLen: chacha20poly1305.KeySize}
	salt := bytes.Repeat([]byte{0x42}, MinSaltLength)
	k1, err := DeriveKey("pw", salt, fast)
	if err != nil {
		t.Fatalf("DeriveKey valid failed: %v", err)
	}
	k2, err := DeriveKey("pw", salt, fast)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k1, k2) || len(k1) != chacha20poly1305.KeySize {
		t.Fatalf("DeriveKey not deterministic or wrong length")
	}
}

func TestDeriveHKDFDomainSeparationAndErrors(t *testing.T) {
	secret := bytes.Repeat([]byte{0xAB}, 32)
	salt1 := bytes.Repeat([]byte{0x01}, 16)
	salt2 := bytes.Repeat([]byte{0x02}, 16)

	kA, err := DeriveHKDF(secret, salt1, []byte("info-a"), 32)
	if err != nil {
		t.Fatal(err)
	}
	kB, err := DeriveHKDF(secret, salt1, []byte("info-b"), 32)
	if err != nil {
		t.Fatal(err)
	}
	kC, err := DeriveHKDF(secret, salt2, []byte("info-a"), 32)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(kA, kB) {
		t.Fatalf("HKDF outputs collided for different info")
	}
	if bytes.Equal(kA, kC) {
		t.Fatalf("HKDF outputs collided for different salt")
	}
	if bytes.Equal(kB, kC) {
		t.Fatalf("HKDF outputs collided across salt/info")
	}

	// Max legal length.
	if out, err := DeriveHKDF(secret, nil, []byte("max"), 255*sha256.Size); err != nil || len(out) != 255*sha256.Size {
		t.Fatalf("expected max HKDF length to succeed, got len=%d err=%v", len(out), err)
	}
	// Error branches.
	if _, err := DeriveHKDF(nil, salt1, []byte("x"), 32); err == nil {
		t.Fatalf("expected empty HKDF secret error")
	}
	if _, err := DeriveHKDF(secret, salt1, []byte("x"), 0); err == nil {
		t.Fatalf("expected zero HKDF length error")
	}
	if _, err := DeriveHKDF(secret, salt1, []byte("x"), -1); err == nil {
		t.Fatalf("expected negative HKDF length error")
	}
	if _, err := DeriveHKDF(secret, salt1, []byte("x"), 255*sha256.Size+1); err == nil {
		t.Fatalf("expected oversized HKDF length error")
	}
}

func TestEncryptDecryptWithAADEdgeCases(t *testing.T) {
	key, err := RandomBytes(chacha20poly1305.KeySize)
	if err != nil {
		t.Fatal(err)
	}
	wrongKey, err := RandomBytes(chacha20poly1305.KeySize)
	if err != nil {
		t.Fatal(err)
	}
	aad := BuildAAD("domain", "v1")

	// Wrong key length.
	if _, err := EncryptWithAAD(key[:16], []byte("hi"), aad); err == nil {
		t.Fatalf("expected EncryptWithAAD short key error")
	}
	if _, err := DecryptWithAAD(key[:16], SealedBox{}, aad); err == nil {
		t.Fatalf("expected DecryptWithAAD short key error")
	}

	// Empty plaintext round-trip.
	emptyBox, err := EncryptWithAAD(key, []byte{}, aad)
	if err != nil {
		t.Fatalf("EncryptWithAAD empty plaintext failed: %v", err)
	}
	emptyGot, err := DecryptWithAAD(key, emptyBox, aad)
	if err != nil || len(emptyGot) != 0 {
		t.Fatalf("expected empty plaintext round-trip, got len=%d err=%v", len(emptyGot), err)
	}

	// Non-empty plaintext & tamper cases.
	box, err := EncryptWithAAD(key, []byte("top-secret"), aad)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecryptWithAAD(key, box, aad)
	if err != nil || string(got) != "top-secret" {
		t.Fatalf("unexpected decrypt result: %q err=%v", got, err)
	}

	// Wrong key.
	if _, err := DecryptWithAAD(wrongKey, box, aad); err == nil {
		t.Fatalf("expected wrong key to fail")
	}
	// Wrong AAD.
	if _, err := DecryptWithAAD(key, box, BuildAAD("domain", "v2")); err == nil {
		t.Fatalf("expected wrong AAD to fail")
	}
	// Invalid base64 nonce.
	if _, err := DecryptWithAAD(key, SealedBox{Nonce: "!!!", Ciphertext: box.Ciphertext}, aad); err == nil {
		t.Fatalf("expected invalid base64 nonce to fail")
	}
	// Wrong nonce length.
	if _, err := DecryptWithAAD(key, SealedBox{Nonce: base64.StdEncoding.EncodeToString([]byte("short")), Ciphertext: box.Ciphertext}, aad); err == nil {
		t.Fatalf("expected wrong nonce length to fail")
	}
	// Invalid base64 ciphertext.
	if _, err := DecryptWithAAD(key, SealedBox{Nonce: box.Nonce, Ciphertext: "!!!"}, aad); err == nil {
		t.Fatalf("expected invalid base64 ciphertext to fail")
	}
	// Flipped nonce bit.
	rawNonce, _ := base64.StdEncoding.DecodeString(box.Nonce)
	rawNonce[0] ^= 0x01
	if _, err := DecryptWithAAD(key, SealedBox{Nonce: base64.StdEncoding.EncodeToString(rawNonce), Ciphertext: box.Ciphertext}, aad); err == nil {
		t.Fatalf("expected flipped nonce bit to fail")
	}
	// Truncated ciphertext (below overhead).
	rawCT, _ := base64.StdEncoding.DecodeString(box.Ciphertext)
	if _, err := DecryptWithAAD(key, SealedBox{Nonce: box.Nonce, Ciphertext: base64.StdEncoding.EncodeToString(rawCT[:8])}, aad); err == nil {
		t.Fatalf("expected truncated ciphertext below overhead to fail")
	}
	// Truncated ciphertext (1 byte short of full).
	if _, err := DecryptWithAAD(key, SealedBox{Nonce: box.Nonce, Ciphertext: base64.StdEncoding.EncodeToString(rawCT[:len(rawCT)-1])}, aad); err == nil {
		t.Fatalf("expected truncated ciphertext to fail")
	}
}

func TestWrapUnwrapKeyWithAADAndTamperDetection(t *testing.T) {
	keyMaterial, err := RandomBytes(32)
	if err != nil {
		t.Fatal(err)
	}
	aad := BuildAAD("mygogpg", "v1", "slot", "vault-1", "password", "1")
	wrapped, err := WrapKeyWithAAD("correct-horse-battery-staple", keyMaterial, aad)
	if err != nil {
		t.Fatal(err)
	}

	got, err := UnwrapKeyWithAAD("correct-horse-battery-staple", wrapped, aad)
	if err != nil {
		t.Fatalf("expected unwrap to succeed: %v", err)
	}
	if !bytes.Equal(got, keyMaterial) {
		t.Fatalf("unwrapped key mismatch")
	}

	// Wrong AAD must fail.
	if _, err := UnwrapKeyWithAAD("correct-horse-battery-staple", wrapped, BuildAAD("mygogpg", "v1", "slot", "vault-1", "password", "2")); err == nil {
		t.Fatalf("expected wrong epoch AAD to fail")
	}
	// Wrong password must fail.
	if _, err := UnwrapKeyWithAAD("wrong-password-1234", wrapped, aad); err == nil {
		t.Fatalf("expected wrong password to fail")
	}
	// Out-of-bounds KDF params must fail before running Argon2id.
	bad := wrapped
	bad.Params.Memory = MaxKDFMemory + 1
	if _, err := UnwrapKeyWithAAD("correct-horse-battery-staple", bad, aad); err == nil {
		t.Fatalf("expected oversized KDF memory to be rejected")
	}
	// Invalid base64 salt.
	badSalt := wrapped
	badSalt.Salt = "not-base64!!!"
	if _, err := UnwrapKeyWithAAD("correct-horse-battery-staple", badSalt, aad); err == nil {
		t.Fatalf("expected invalid base64 salt to be rejected")
	}

	// ZeroBytes on nil, empty, and populated slices.
	ZeroBytes(nil)
	ZeroBytes([]byte{})
	ZeroBytes(got)
	for _, b := range got {
		if b != 0 {
			t.Fatalf("ZeroBytes failed to zero buffer")
		}
	}
}

func TestUnwrapLegacyKey(t *testing.T) {
	salt := bytes.Repeat([]byte{0x19}, 16)
	params := KDFParams{Time: MinKDFTime, Memory: MinKDFMemory, Threads: MinKDFThreads, KeyLen: chacha20poly1305.KeySize}
	kek, err := DeriveKey("legacy-pw", salt, params)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("legacy-root-key-material-32bytes")
	box, err := EncryptWithAAD(kek, payload, nil)
	if err != nil {
		t.Fatal(err)
	}
	wrapped := WrappedKey{
		Salt:   base64.StdEncoding.EncodeToString(salt),
		Params: params,
		Blob:   box,
	}
	got, err := UnwrapLegacyKey("legacy-pw", wrapped)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("UnwrapLegacyKey failed: err=%v", err)
	}
	if _, err := UnwrapLegacyKey("wrong-pw", wrapped); err == nil {
		t.Fatalf("expected wrong password to fail UnwrapLegacyKey")
	}
	wrapped.Salt = "!!!"
	if _, err := UnwrapLegacyKey("legacy-pw", wrapped); err == nil {
		t.Fatalf("expected invalid salt to fail UnwrapLegacyKey")
	}
	wrapped.Salt = base64.StdEncoding.EncodeToString(salt)
	wrapped.Params.Time = 0
	if _, err := UnwrapLegacyKey("legacy-pw", wrapped); err == nil {
		t.Fatalf("expected invalid params to fail UnwrapLegacyKey")
	}
}

func TestRandomBytesUUIDAndSHA256Hex(t *testing.T) {
	if _, err := RandomBytes(0); err == nil {
		t.Fatalf("expected RandomBytes(0) error")
	}
	if _, err := RandomBytes(-5); err == nil {
		t.Fatalf("expected RandomBytes(-5) error")
	}

	uuidRe := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	seen := make(map[string]struct{})
	for range 32 {
		id, err := NewUUIDv4()
		if err != nil {
			t.Fatal(err)
		}
		if !uuidRe.MatchString(id) {
			t.Fatalf("invalid UUIDv4 format: %q", id)
		}
		if _, dup := seen[id]; dup {
			t.Fatalf("duplicate UUIDv4 generated: %q", id)
		}
		seen[id] = struct{}{}
	}

	h := SHA256Hex([]byte("hello"))
	want := sha256.Sum256([]byte("hello"))
	if h != hex.EncodeToString(want[:]) || h != strings.ToLower(h) {
		t.Fatalf("unexpected SHA256Hex: %q", h)
	}
}
