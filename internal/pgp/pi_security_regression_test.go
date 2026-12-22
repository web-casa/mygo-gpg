package pgp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/dsa" //nolint:staticcheck // SA1019: intentionally construct a weak DSA-1024 key to verify policy rejection
	"crypto/rand"
	"crypto/rsa"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

func buildTestEntityFromPriv(t *testing.T, name, email string, priv *packet.PrivateKey, now time.Time) *openpgp.Entity {
	t.Helper()
	uid := packet.NewUserId(name, "", email)
	cfg := &packet.Config{
		DefaultHash: crypto.SHA256,
		Time:        func() time.Time { return now },
	}
	flags := true
	selfSig := &packet.Signature{
		CreationTime: now,
		SigType:      packet.SigTypePositiveCert,
		PubKeyAlgo:   priv.PubKeyAlgo,
		Hash:         crypto.SHA256,
		FlagsValid:   flags,
		FlagCertify:  true,
		FlagSign:     true,
		IssuerKeyId:  &priv.KeyId,
	}
	if err := selfSig.SignUserId(uid.Id, &priv.PublicKey, priv, cfg); err != nil {
		t.Fatalf("SignUserId(%v): %v", priv.PubKeyAlgo, err)
	}
	return &openpgp.Entity{
		PrimaryKey: &priv.PublicKey,
		PrivateKey: priv,
		Identities: map[string]*openpgp.Identity{
			uid.Id: {
				Name:          uid.Id,
				UserId:        uid,
				SelfSignature: selfSig,
				Signatures:    []*packet.Signature{selfSig},
			},
		},
	}
}

func makeWeakRSAEntity(t *testing.T, bits int, now time.Time) *openpgp.Entity {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	pk := packet.NewRSAPrivateKey(now, key)
	return buildTestEntityFromPriv(t, "Weak RSA", "weak-rsa@example.com", pk, now)
}

func makeWeakDSA1024Entity(t *testing.T, now time.Time) *openpgp.Entity {
	t.Helper()
	var params dsa.Parameters
	if err := dsa.GenerateParameters(&params, rand.Reader, dsa.L1024N160); err != nil {
		t.Fatal(err)
	}
	var priv dsa.PrivateKey
	priv.Parameters = params
	if err := dsa.GenerateKey(&priv, rand.Reader); err != nil {
		t.Fatal(err)
	}
	pk := packet.NewDSAPrivateKey(now, &priv)
	return buildTestEntityFromPriv(t, "Weak DSA", "weak-dsa@example.com", pk, now)
}

func TestPiP101RequireValidSignatureAndEmptyVerifyKeyRing(t *testing.T) {
	ctx := context.Background()
	rec, _, err := GenerateKey(GenerateOptions{Name: "PI101", Email: "pi101@example.com", Preset: PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	ent, err := DecodeRecord(*rec, "")
	if err != nil {
		t.Fatal(err)
	}
	ct, err := EncryptText(ctx, "secret-payload", EncryptOptions{
		Recipients: []*openpgp.Entity{ent},
		Signer:     ent,
	})
	if err != nil {
		t.Fatal(err)
	}

	// RequireValidSignature=true with VerifyKeyRing=nil MUST fail closed even when signer is in KeyRing.
	if _, _, err := DecryptText(ctx, []byte(ct), DecryptOptions{
		KeyRing:               openpgp.EntityList{ent},
		VerifyKeyRing:         nil,
		RequireValidSignature: true,
	}); err == nil || !strings.Contains(err.Error(), "no trusted verification keyring") {
		t.Fatalf("PI-P1-01: expected fail-closed error with nil VerifyKeyRing, got %v", err)
	}

	// RequireValidSignature=true with empty non-nil VerifyKeyRing MUST fail closed.
	if _, _, err := DecryptText(ctx, []byte(ct), DecryptOptions{
		KeyRing:               openpgp.EntityList{ent},
		VerifyKeyRing:         openpgp.EntityList{},
		RequireValidSignature: true,
	}); err == nil || !strings.Contains(err.Error(), "no trusted verification keyring") {
		t.Fatalf("PI-P1-01: expected fail-closed error with empty non-nil VerifyKeyRing, got %v", err)
	}

	// RequireValidSignature=false with empty non-nil VerifyKeyRing enforces zero trusted signers.
	plain, res, err := DecryptText(ctx, []byte(ct), DecryptOptions{
		KeyRing:               openpgp.EntityList{ent},
		VerifyKeyRing:         openpgp.EntityList{},
		RequireValidSignature: false,
	})
	if err != nil {
		t.Fatalf("PI-P1-01: expected decrypt to succeed when RequireValidSignature=false, got %v", err)
	}
	if plain != "secret-payload" || !res.IsSigned || res.SignatureValid {
		t.Fatalf("PI-P1-01: expected SignatureValid=false with empty non-nil VerifyKeyRing, got plain=%q res=%+v", plain, res)
	}
	if !strings.Contains(res.SignatureError, "not in trusted verification keyring") {
		t.Fatalf("PI-P1-01: unexpected SignatureError: %q", res.SignatureError)
	}
}

func TestPiP201PublicKeyAlgorithmPolicy(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	// Explicitly check RFC 9580 and PQC algorithms are accepted by ValidatePublicKeyPolicy.
	for _, tc := range []struct {
		name string
		algo packet.PublicKeyAlgorithm
	}{
		{"Ed25519", packet.PubKeyAlgoEd25519},
		{"Ed448", packet.PubKeyAlgoEd448},
		{"X25519", packet.PubKeyAlgoX25519},
		{"X448", packet.PubKeyAlgoX448},
		{"ML-DSA-65+Ed25519", packet.PubKeyAlgoMldsa65Ed25519},
		{"ML-DSA-87+Ed448", packet.PubKeyAlgoMldsa87Ed448},
		{"ML-KEM-768+X25519", packet.PubKeyAlgoMlkem768X25519},
		{"ML-KEM-1024+X448", packet.PubKeyAlgoMlkem1024X448},
		{"SLH-DSA-SHAKE-128s", packet.PubKeyAlgoSlhdsaShake128s},
		{"SLH-DSA-SHAKE-128f", packet.PubKeyAlgoSlhdsaShake128f},
		{"SLH-DSA-SHAKE-256s", packet.PubKeyAlgoSlhdsaShake256s},
	} {
		if err := ValidatePublicKeyPolicy(&packet.PublicKey{PubKeyAlgo: tc.algo}); err != nil {
			t.Errorf("PI-P2-01: expected %s (%d) to be accepted, got %v", tc.name, tc.algo, err)
		}
	}

	// Nil, ElGamal, and unknown algorithms must be rejected fail-closed.
	if err := ValidatePublicKeyPolicy(nil); err == nil {
		t.Error("expected nil public key to be rejected")
	}
	if err := ValidatePublicKeyPolicy(&packet.PublicKey{PubKeyAlgo: packet.PubKeyAlgoElGamal}); err == nil {
		t.Error("expected ElGamal to be rejected")
	}
	if err := ValidatePublicKeyPolicy(&packet.PublicKey{PubKeyAlgo: packet.PublicKeyAlgorithm(250)}); err == nil {
		t.Error("expected unknown algorithm 250 to be rejected")
	}

	recipRec, _, err := GenerateKey(GenerateOptions{Name: "Recip", Email: "recip@example.com", Preset: PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	recipEnt, err := DecodeRecord(*recipRec, "")
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("policy enforcement payload\n")

	// Weak keys: RSA-1024 and DSA-1024 MUST be rejected in detached, clearsign, and decrypt paths.
	weakCases := []struct {
		name string
		ent  *openpgp.Entity
	}{
		{"rsa1024", makeWeakRSAEntity(t, 1024, now)},
		{"dsa1024", makeWeakDSA1024Entity(t, now)},
	}
	for _, wc := range weakCases {
		t.Run("reject_"+wc.name, func(t *testing.T) {
			if err := ValidatePublicKeyPolicy(wc.ent.PrimaryKey); err == nil {
				t.Fatalf("expected ValidatePublicKeyPolicy to reject %s", wc.name)
			}
			kr := openpgp.EntityList{wc.ent}
			det, err := SignDetached(bytes.NewReader(payload), wc.ent.PrivateKey, true)
			if err != nil {
				t.Fatal(err)
			}
			vDet, err := VerifyDetached(bytes.NewReader(payload), bytes.NewReader(det), kr)
			if err != nil || vDet.Valid || vDet.Status != "FAILED" {
				t.Fatalf("expected detached %s to return FAILED, got %+v err=%v", wc.name, vDet, err)
			}
			clr, err := SignCleartext(payload, wc.ent.PrivateKey)
			if err != nil {
				t.Fatal(err)
			}
			vClr, err := VerifyCleartext(clr, kr)
			if err != nil || vClr.Valid || vClr.Status != "FAILED" {
				t.Fatalf("expected clearsign %s to return FAILED, got %+v err=%v", wc.name, vClr, err)
			}
			ct, err := EncryptText(ctx, string(payload), EncryptOptions{
				Recipients: []*openpgp.Entity{recipEnt},
				Signer:     wc.ent,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := DecryptText(ctx, []byte(ct), DecryptOptions{
				KeyRing:               openpgp.EntityList{recipEnt},
				VerifyKeyRing:         kr,
				RequireValidSignature: true,
			}); err == nil {
				t.Fatalf("expected DecryptText to reject %s signature", wc.name)
			}
		})
	}

	// Strong keys: RSA-2048 and Ed25519 MUST be accepted.
	rsa2048Ent := makeWeakRSAEntity(t, 2048, now)
	for _, sc := range []struct {
		name string
		ent  *openpgp.Entity
	}{
		{"rsa2048", rsa2048Ent},
		{"ed25519", recipEnt},
	} {
		t.Run("accept_"+sc.name, func(t *testing.T) {
			if err := ValidatePublicKeyPolicy(sc.ent.PrimaryKey); err != nil {
				t.Fatalf("expected ValidatePublicKeyPolicy to accept %s, got %v", sc.name, err)
			}
			kr := openpgp.EntityList{sc.ent}
			det, err := SignDetached(bytes.NewReader(payload), sc.ent.PrivateKey, true)
			if err != nil {
				t.Fatal(err)
			}
			if vDet, err := VerifyDetached(bytes.NewReader(payload), bytes.NewReader(det), kr); err != nil || !vDet.Valid {
				t.Fatalf("expected %s detached sig to pass, got %+v err=%v", sc.name, vDet, err)
			}
			clr, err := SignCleartext(payload, sc.ent.PrivateKey)
			if err != nil {
				t.Fatal(err)
			}
			if vClr, err := VerifyCleartext(clr, kr); err != nil || !vClr.Valid {
				t.Fatalf("expected %s clearsign to pass, got %+v err=%v", sc.name, vClr, err)
			}
		})
	}
}

func TestPiP202RejectTrailingDataArmoredAndBinary(t *testing.T) {
	ctx := context.Background()
	rec, _, err := GenerateKey(GenerateOptions{Name: "TrailTest", Email: "trail@example.com", Preset: PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	ent, err := DecodeRecord(*rec, "")
	if err != nil {
		t.Fatal(err)
	}
	opts := DecryptOptions{
		KeyRing:               openpgp.EntityList{ent},
		VerifyKeyRing:         openpgp.EntityList{ent},
		RequireValidSignature: true,
	}

	for _, signed := range []bool{false, true} {
		var signer *openpgp.Entity
		if signed {
			signer = ent
		}
		encOpts := EncryptOptions{Recipients: []*openpgp.Entity{ent}, Signer: signer}
		curDecOpts := DecryptOptions{KeyRing: openpgp.EntityList{ent}}
		if signed {
			curDecOpts = opts
		}
		label := map[bool]string{false: "unsigned", true: "signed"}[signed]

		t.Run("armored_"+label, func(t *testing.T) {
			var ct1, ct2 bytes.Buffer
			encOpts.Armor = true
			if _, err := EncryptStream(ctx, &ct1, strings.NewReader("msg-1"), encOpts); err != nil {
				t.Fatal(err)
			}
			if _, err := EncryptStream(ctx, &ct2, strings.NewReader("msg-2"), encOpts); err != nil {
				t.Fatal(err)
			}

			// Valid armored message with trailing whitespace/newlines MUST pass.
			withWS := append(append([]byte(nil), ct1.Bytes()...), []byte("\r\n  \t \n\n")...)
			pt, _, err := DecryptText(ctx, withWS, curDecOpts)
			if err != nil || pt != "msg-1" {
				t.Fatalf("expected valid armored message with trailing whitespace to pass, got pt=%q err=%v", pt, err)
			}

			// Trailing garbage after END line MUST be rejected.
			withGarbage := append(append([]byte(nil), ct1.Bytes()...), []byte("\nGARBAGE\n")...)
			if _, _, err := DecryptText(ctx, withGarbage, curDecOpts); err == nil {
				t.Fatalf("expected armored message with trailing garbage to be rejected")
			}

			// Concatenated second armored message MUST be rejected.
			concat := append(append([]byte(nil), ct1.Bytes()...), ct2.Bytes()...)
			if _, _, err := DecryptText(ctx, concat, curDecOpts); err == nil {
				t.Fatalf("expected concatenated second armored message to be rejected")
			}

			// Concatenated binary message smuggled INSIDE the same base64 armor block MUST be rejected.
			var bin1, bin2 bytes.Buffer
			encOpts.Armor = false
			if _, err := EncryptStream(ctx, &bin1, strings.NewReader("inner-1"), encOpts); err != nil {
				t.Fatal(err)
			}
			if _, err := EncryptStream(ctx, &bin2, strings.NewReader("inner-2"), encOpts); err != nil {
				t.Fatal(err)
			}
			var smuggled bytes.Buffer
			aw, err := armor.Encode(&smuggled, "PGP MESSAGE", nil)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = aw.Write(bin1.Bytes())
			_, _ = aw.Write(bin2.Bytes())
			_ = aw.Close()
			if _, _, err := DecryptText(ctx, smuggled.Bytes(), curDecOpts); err == nil {
				t.Fatalf("expected second binary message inside armor block to be rejected")
			}
		})

		t.Run("binary_"+label, func(t *testing.T) {
			tmp := t.TempDir()
			in1 := filepath.Join(tmp, "in1.txt")
			in2 := filepath.Join(tmp, "in2.txt")
			enc1 := filepath.Join(tmp, "m1.gpg")
			enc2 := filepath.Join(tmp, "m2.gpg")
			_ = os.WriteFile(in1, []byte("bin-msg-1"), 0o600)
			_ = os.WriteFile(in2, []byte("bin-msg-2"), 0o600)
			encOpts.Armor = false
			if _, err := EncryptFile(ctx, in1, enc1, encOpts); err != nil {
				t.Fatal(err)
			}
			if _, err := EncryptFile(ctx, in2, enc2, encOpts); err != nil {
				t.Fatal(err)
			}
			b1, _ := os.ReadFile(enc1)
			b2, _ := os.ReadFile(enc2)

			// Valid binary message passes.
			if res, err := DecryptFileSafe(ctx, enc1, filepath.Join(tmp, "ok.txt"), curDecOpts); err != nil || res.BytesWritten != 9 {
				t.Fatalf("expected valid binary message to pass, got res=%+v err=%v", res, err)
			}

			// Binary trailing garbage rejected and leaves no output.
			garbPath := filepath.Join(tmp, "garb.gpg")
			garbOut := filepath.Join(tmp, "garb.out")
			_ = os.WriteFile(garbPath, append(append([]byte(nil), b1...), []byte("X")...), 0o600)
			if _, err := DecryptFileSafe(ctx, garbPath, garbOut, curDecOpts); err == nil {
				t.Fatalf("expected binary message with trailing garbage to be rejected")
			}
			if _, err := os.Stat(garbOut); !os.IsNotExist(err) {
				t.Fatalf("rejected binary decrypt must not create output file")
			}

			// Concatenated second binary message rejected.
			concatPath := filepath.Join(tmp, "concat.gpg")
			concatOut := filepath.Join(tmp, "concat.out")
			_ = os.WriteFile(concatPath, append(append([]byte(nil), b1...), b2...), 0o600)
			if _, err := DecryptFileSafe(ctx, concatPath, concatOut, curDecOpts); err == nil {
				t.Fatalf("expected concatenated second binary message to be rejected")
			}
			if _, err := os.Stat(concatOut); !os.IsNotExist(err) {
				t.Fatalf("rejected concatenated binary decrypt must not create output file")
			}
		})
	}
}
