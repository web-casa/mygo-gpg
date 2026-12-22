package rpm

import (
	"context"
	"crypto"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/web-casa/mygo-gpg/internal/pgp"
)

func TestGAP103SignFileWithOptionsOutputMode(t *testing.T) {
	rec, _, err := pgp.GenerateKey(pgp.GenerateOptions{
		Name:   "RPMMode",
		Email:  "rpmmode@example.com",
		Preset: pgp.PresetEd25519,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, priv, _, err := pgp.SelectSigningKey([]pgp.StoredKeyRecord{*rec}, rec.Fingerprint, "", "", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}

	tmp := t.TempDir()
	payload := []byte("rpm-mode-test-payload")
	mainEntries := map[int]headerEntry{
		mainTagName:    makeStringEntry("mode-pkg"),
		mainTagVersion: makeStringEntry("1.0.0"),
		mainTagRelease: makeStringEntry("1"),
		mainTagArch:    makeStringEntry("noarch"),
	}
	inPath := filepath.Join(tmp, "snapshot.rpm")
	if err := os.WriteFile(inPath, makeSyntheticRPM(3, mainEntries, map[int]headerEntry{}, payload), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(inPath, 0o600); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(tmp, "signed.rpm")
	if _, err := SignFileWithOptions(context.Background(), inPath, outPath, priv, SignOptions{
		OutputMode: 0o644,
	}); err != nil {
		t.Fatalf("SignFileWithOptions failed: %v", err)
	}
	st, err := os.Stat(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() == 0 {
		t.Fatalf("GA-P1-03: expected non-empty output RPM")
	}
	if runtime.GOOS != "windows" {
		if got := st.Mode().Perm(); got != 0o644 {
			t.Fatalf("GA-P1-03: expected output RPM mode 0644 (even under umask 077), got %04o", got)
		}
	}
}

func TestGAP207ValidateSignerSemanticsHashAndBackSig(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	rec, _, err := pgp.GenerateKey(pgp.GenerateOptions{
		Name:   "RPMBackSig",
		Email:  "rpmbs@example.com",
		Preset: pgp.PresetEd25519,
	})
	if err != nil {
		t.Fatal(err)
	}
	ent, err := pgp.DecodeRecord(*rec, "")
	if err != nil {
		t.Fatal(err)
	}
	var signSub *int
	for i := range ent.Subkeys {
		if ent.Subkeys[i].Sig != nil && ent.Subkeys[i].Sig.FlagSign {
			idx := i
			signSub = &idx
			break
		}
	}
	if signSub == nil {
		t.Fatal("missing signing subkey")
	}
	sk := &ent.Subkeys[*signSub]
	sig := &packet.Signature{CreationTime: now, Hash: crypto.SHA256}

	// Baseline: valid key passes.
	if st, reason := validateSignerSemantics(ent, sk.PublicKey, sk, sig, now); st != "OK" {
		t.Fatalf("expected baseline OK, got %s (%s)", st, reason)
	}

	// 1. Weak SHA-1 primary self-signature MUST fail.
	selfSig, _ := ent.PrimarySelfSignature()
	origSelfHash := selfSig.Hash
	selfSig.Hash = crypto.SHA1
	if st, reason := validateSignerSemantics(ent, sk.PublicKey, sk, sig, now); st != "FAILED" || !strings.Contains(strings.ToLower(reason), "weak") {
		t.Fatalf("GA-P2-07: expected FAILED for SHA-1 primary self-sig, got %s (%s)", st, reason)
	}
	selfSig.Hash = origSelfHash

	// 2. Weak SHA-1 subkey binding signature MUST fail.
	origSubHash := sk.Sig.Hash
	sk.Sig.Hash = crypto.SHA1
	if st, reason := validateSignerSemantics(ent, sk.PublicKey, sk, sig, now); st != "FAILED" || !strings.Contains(strings.ToLower(reason), "weak") {
		t.Fatalf("GA-P2-07: expected FAILED for SHA-1 subkey binding sig, got %s (%s)", st, reason)
	}
	sk.Sig.Hash = origSubHash

	// 3. Missing 0x19 EmbeddedSignature back-signature MUST fail.
	origEmbed := sk.Sig.EmbeddedSignature
	sk.Sig.EmbeddedSignature = nil
	if st, reason := validateSignerSemantics(ent, sk.PublicKey, sk, sig, now); st != "FAILED" || !strings.Contains(reason, "0x19") {
		t.Fatalf("GA-P2-07: expected FAILED for missing 0x19 back-signature, got %s (%s)", st, reason)
	}
	sk.Sig.EmbeddedSignature = origEmbed

	// 4. Expired 0x19 EmbeddedSignature back-signature MUST return EXPIRED.
	expiredEmbed := *origEmbed
	expiredEmbed.CreationTime = now.Add(-2 * time.Hour)
	life := uint32(60)
	expiredEmbed.SigLifetimeSecs = &life
	sk.Sig.EmbeddedSignature = &expiredEmbed
	if st, reason := validateSignerSemantics(ent, sk.PublicKey, sk, sig, now); st != "EXPIRED" || !strings.Contains(reason, "0x19") {
		t.Fatalf("GA-P2-07: expected EXPIRED for expired 0x19 back-signature, got %s (%s)", st, reason)
	}
	sk.Sig.EmbeddedSignature = origEmbed
}
