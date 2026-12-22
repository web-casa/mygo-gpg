package crypto

import (
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

func TestPiP204TightenedKDFBounds(t *testing.T) {
	if MaxKDFMemory != 128*1024 {
		t.Fatalf("PI-P2-04: expected MaxKDFMemory=131072, got %d", MaxKDFMemory)
	}
	if MaxKDFTime != 6 {
		t.Fatalf("PI-P2-04: expected MaxKDFTime=6, got %d", MaxKDFTime)
	}
	if MaxKDFThreads != 8 {
		t.Fatalf("PI-P2-04: expected MaxKDFThreads=8, got %d", MaxKDFThreads)
	}

	atMax := KDFParams{
		Time:    MaxKDFTime,
		Memory:  MaxKDFMemory,
		Threads: MaxKDFThreads,
		KeyLen:  chacha20poly1305.KeySize,
	}
	if err := ValidateKDFParams(atMax); err != nil {
		t.Fatalf("expected boundary KDF params to be valid: %v", err)
	}

	salt := make([]byte, 16)
	for _, tc := range []struct {
		name   string
		params KDFParams
	}{
		{"memory-over-128MiB", KDFParams{Time: 3, Memory: 128*1024 + 1, Threads: 4, KeyLen: chacha20poly1305.KeySize}},
		{"time-over-6", KDFParams{Time: 7, Memory: 64 * 1024, Threads: 4, KeyLen: chacha20poly1305.KeySize}},
		{"threads-over-8", KDFParams{Time: 3, Memory: 64 * 1024, Threads: 9, KeyLen: chacha20poly1305.KeySize}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateKDFParams(tc.params); err == nil {
				t.Fatalf("PI-P2-04: expected ValidateKDFParams to reject %s", tc.name)
			}
			if _, err := DeriveKey("secret", salt, tc.params); err == nil {
				t.Fatalf("PI-P2-04: expected DeriveKey to reject %s", tc.name)
			}
		})
	}
}
