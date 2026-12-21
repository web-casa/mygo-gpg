package crypto

import (
	"bytes"
	"testing"
)

func TestBuildAADPreventsDelimiterCollisions(t *testing.T) {
	a := BuildAAD("mygogpg", "a:b", "c")
	b := BuildAAD("mygogpg", "a", "b:c")
	if bytes.Equal(a, b) {
		t.Fatalf("BuildAAD collided across distinct field splits")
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

	ZeroBytes(got)
	for _, b := range got {
		if b != 0 {
			t.Fatalf("ZeroBytes failed to zero buffer")
		}
	}
}
