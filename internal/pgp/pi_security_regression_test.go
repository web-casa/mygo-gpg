package pgp

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto"
	"crypto/dsa" //nolint:staticcheck // SA1019: intentionally construct a weak DSA-1024 key to verify policy rejection
	"crypto/rand"
	"crypto/rsa"
	"io"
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

type bufWriteCloser struct {
	bytes.Buffer
}

func (bufWriteCloser) Close() error { return nil }

func serializeUnencryptedLiteralPacket(t *testing.T, payload []byte) []byte {
	t.Helper()
	var buf bufWriteCloser
	w, err := packet.SerializeLiteral(&buf, true, "plain.txt", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func serializeUnencryptedCompressedPacket(t *testing.T, payload []byte) []byte {
	t.Helper()
	lit := serializeUnencryptedLiteralPacket(t, payload)
	var buf bytes.Buffer
	// Packet tag 8 (Compressed Data), old-format header with 1-byte length or partial; use new-format packet header.
	var inner bytes.Buffer
	inner.WriteByte(byte(packet.CompressionZLIB))
	zw := zlib.NewWriter(&inner)
	if _, err := zw.Write(lit); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	body := inner.Bytes()
	// New-format packet tag 8 = 0xC0 | 8 = 0xC8
	buf.WriteByte(0xC8)
	buf.WriteByte(byte(len(body)))
	buf.Write(body)
	return buf.Bytes()
}

func serializeUnencryptedSignedMessage(t *testing.T, signer *openpgp.Entity, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := openpgp.Sign(&buf, signer, &openpgp.FileHints{IsBinary: true, FileName: "signed.txt"}, &packet.Config{DefaultHash: crypto.SHA256})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestS1P11RejectUnencryptedOpenPGPMessages(t *testing.T) {
	ctx := context.Background()
	rec, _, err := GenerateKey(GenerateOptions{Name: "Unenc", Email: "unenc@example.com", Preset: PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	ent, err := DecodeRecord(*rec, "")
	if err != nil {
		t.Fatal(err)
	}
	opts := DecryptOptions{
		KeyRing:       openpgp.EntityList{ent},
		VerifyKeyRing: openpgp.EntityList{ent},
	}

	cases := []struct {
		name string
		data []byte
	}{
		{"literal_only", serializeUnencryptedLiteralPacket(t, []byte("unencrypted literal"))},
		{"compressed_unencrypted", serializeUnencryptedCompressedPacket(t, []byte("unencrypted compressed"))},
		{"signed_only_unencrypted", serializeUnencryptedSignedMessage(t, ent, []byte("unencrypted signed"))},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := DecryptText(ctx, tc.data, opts); err == nil || !strings.Contains(err.Error(), "unencrypted") {
				t.Fatalf("DecryptText(%s): expected unencrypted rejection, got %v", tc.name, err)
			}

			tmp := t.TempDir()
			inPath := filepath.Join(tmp, "in.gpg")
			outFile := filepath.Join(tmp, "out.txt")
			outDir := filepath.Join(tmp, "out_dir")
			if err := os.WriteFile(inPath, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}

			if _, err := DecryptFileSafe(ctx, inPath, outFile, opts); err == nil || !strings.Contains(err.Error(), "unencrypted") {
				t.Fatalf("DecryptFileSafe(%s): expected unencrypted rejection, got %v", tc.name, err)
			}
			if _, err := os.Stat(outFile); !os.IsNotExist(err) {
				t.Fatalf("DecryptFileSafe(%s): must not create output file on rejection", tc.name)
			}

			if _, err := DecryptDirectorySafe(ctx, inPath, outDir, opts, false); err == nil || !strings.Contains(err.Error(), "unencrypted") {
				t.Fatalf("DecryptDirectorySafe(%s): expected unencrypted rejection, got %v", tc.name, err)
			}
			if _, err := os.Stat(outDir); !os.IsNotExist(err) {
				t.Fatalf("DecryptDirectorySafe(%s): must not create output directory on rejection", tc.name)
			}
		})
	}
}

func TestS1P22EncryptStreamRejectsSignerSubkeyWithoutSigner(t *testing.T) {
	rec, _, err := GenerateKey(GenerateOptions{Name: "SubOnly", Email: "sub@example.com", Preset: PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	ent, err := DecodeRecord(*rec, "")
	if err != nil {
		t.Fatal(err)
	}
	var signSub *openpgp.Subkey
	for i := range ent.Subkeys {
		if ent.Subkeys[i].Sig != nil && ent.Subkeys[i].Sig.FlagSign {
			signSub = &ent.Subkeys[i]
			break
		}
	}
	if signSub == nil {
		t.Fatal("expected signing subkey")
	}

	var dst bytes.Buffer
	_, err = EncryptStream(context.Background(), &dst, strings.NewReader("hello"), EncryptOptions{
		Recipients:   []*openpgp.Entity{ent},
		Signer:       nil,
		SignerSubkey: signSub.PrivateKey,
	})
	if err == nil || !strings.Contains(err.Error(), "signer entity is required") {
		t.Fatalf("expected error when SignerSubkey != nil && Signer == nil, got %v", err)
	}
	if dst.Len() != 0 {
		t.Fatalf("expected zero ciphertext written on error, got %d bytes", dst.Len())
	}
	// Also test symmetric path with SignerSubkey != nil && Signer == nil.
	if _, err := EncryptStream(context.Background(), io.Discard, strings.NewReader("hello"), EncryptOptions{
		SymmetricPassphrase: "test-passphrase-value",
		SignerSubkey:        signSub.PrivateKey,
	}); err == nil {
		t.Fatal("expected symmetric EncryptStream with SignerSubkey and nil Signer to fail")
	}
}

func TestS1P23VerifyCleartextSeparatesUnverifiedPlaintext(t *testing.T) {
	rec, _, err := GenerateKey(GenerateOptions{Name: "Clr", Email: "clr@example.com", Preset: PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	_, priv, _, err := SelectSigningKey([]StoredKeyRecord{*rec}, rec.Fingerprint, "", "", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	kr, err := BuildPublicKeyRing([]StoredKeyRecord{*rec})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := SignCleartext([]byte("authentic message\n"), priv)
	if err != nil {
		t.Fatal(err)
	}

	// Valid signature: Plaintext populated, UnverifiedPlaintext empty.
	okRes, err := VerifyCleartext(signed, kr)
	if err != nil || !okRes.Valid {
		t.Fatalf("expected valid cleartext verification, got %+v err=%v", okRes, err)
	}
	if okRes.Plaintext != "authentic message\n" || okRes.UnverifiedPlaintext != "" {
		t.Fatalf("unexpected valid plaintext fields: plaintext=%q unverified=%q", okRes.Plaintext, okRes.UnverifiedPlaintext)
	}

	// Invalid signature (tampered body): Plaintext empty, UnverifiedPlaintext holds untrusted body.
	tampered := bytes.Replace(signed, []byte("authentic message"), []byte("forged message"), 1)
	badRes, err := VerifyCleartext(tampered, kr)
	if err != nil || badRes.Valid {
		t.Fatalf("expected invalid cleartext verification, got %+v err=%v", badRes, err)
	}
	if badRes.Plaintext != "" {
		t.Fatalf("expected empty Plaintext on invalid cleartext sig, got %q", badRes.Plaintext)
	}
	if badRes.UnverifiedPlaintext != "forged message\n" {
		t.Fatalf("expected UnverifiedPlaintext to hold tampered text, got %q", badRes.UnverifiedPlaintext)
	}

	// Unknown signer: Plaintext empty, UnverifiedPlaintext holds untrusted body.
	noKeyRes, err := VerifyCleartext(signed, openpgp.EntityList{})
	if err != nil || noKeyRes.Valid || noKeyRes.Status != "NOKEY" {
		t.Fatalf("expected NOKEY cleartext verification, got %+v err=%v", noKeyRes, err)
	}
	if noKeyRes.Plaintext != "" || noKeyRes.UnverifiedPlaintext != "authentic message\n" {
		t.Fatalf("unexpected NOKEY plaintext fields: plaintext=%q unverified=%q", noKeyRes.Plaintext, noKeyRes.UnverifiedPlaintext)
	}
}

func TestS1P28SelectSigningKeyRevokedIdentityAndWeakBindingHash(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	// 1. Revoked primary identity MUST be rejected.
	rec, _, err := GenerateKey(GenerateOptions{Name: "RevID", Email: "revid@example.com", Preset: PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	ent, err := DecodeRecord(*rec, "")
	if err != nil {
		t.Fatal(err)
	}
	id := ent.PrimaryIdentity()
	revSig := &packet.Signature{
		SigType:      packet.SigTypeCertificationRevocation,
		PubKeyAlgo:   ent.PrimaryKey.PubKeyAlgo,
		Hash:         crypto.SHA256,
		CreationTime: now.Add(time.Second),
		IssuerKeyId:  &ent.PrimaryKey.KeyId,
	}
	if err := revSig.SignUserId(id.UserId.Id, ent.PrimaryKey, ent.PrivateKey, &packet.Config{DefaultHash: crypto.SHA256, Time: func() time.Time { return now.Add(time.Second) }}); err != nil {
		t.Fatal(err)
	}
	id.Signatures = append(id.Signatures, revSig)
	armoredRevID, err := SerializeEntityArmored(ent, true)
	if err != nil {
		t.Fatal(err)
	}
	revIDRec := *rec
	revIDRec.ArmoredMaterial = armoredRevID
	if _, _, _, err := SelectSigningKey([]StoredKeyRecord{revIDRec}, revIDRec.Fingerprint, "", "", now.Add(2*time.Second)); err == nil || !strings.Contains(err.Error(), "primary identity") {
		t.Fatalf("expected revoked primary identity rejection, got %v", err)
	}

	// 2. Weak primary self-signature hash (SHA-1) MUST be rejected.
	weakSelfEnt, err := openpgp.NewEntity("WeakSelf", "", "weakself@example.com", &packet.Config{
		Algorithm:   packet.PubKeyAlgoEdDSA,
		Curve:       packet.Curve25519,
		V6Keys:      false,
		DefaultHash: crypto.SHA256,
		Time:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	weakID := weakSelfEnt.PrimaryIdentity()
	weakID.SelfSignature.Hash = crypto.SHA224
	if err := weakID.SelfSignature.SignUserId(weakID.UserId.Id, weakSelfEnt.PrimaryKey, weakSelfEnt.PrivateKey, &packet.Config{
		V6Keys:      false,
		DefaultHash: crypto.SHA224,
		Time:        func() time.Time { return now.Add(time.Second) },
	}); err != nil {
		t.Fatal(err)
	}
	armoredWeakSelf, err := SerializeEntityArmored(weakSelfEnt, true)
	if err != nil {
		t.Fatal(err)
	}
	weakSelfRec := StoredKeyRecord{
		Fingerprint:     FingerprintHex(weakSelfEnt.PrimaryKey),
		HasSecret:       true,
		Source:          SourceImported,
		Trusted:         true,
		ArmoredMaterial: armoredWeakSelf,
		AddedAt:         now,
		UpdatedAt:       now,
	}
	if _, _, _, err := SelectSigningKey([]StoredKeyRecord{weakSelfRec}, weakSelfRec.Fingerprint, "", "", now); err == nil || !strings.Contains(err.Error(), "weak or disallowed hash") {
		t.Fatalf("expected weak self-sig hash rejection, got %v", err)
	}

	// 3. Weak subkey binding signature hash (SHA-1) MUST be rejected when explicitly selected AND skipped in auto-select.
	recSub, _, err := GenerateKey(GenerateOptions{Name: "WeakSub", Email: "weaksub@example.com", Preset: PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	entSub, err := DecodeRecord(*recSub, "")
	if err != nil {
		t.Fatal(err)
	}
	var signSub *openpgp.Subkey
	for i := range entSub.Subkeys {
		if entSub.Subkeys[i].Sig != nil && entSub.Subkeys[i].Sig.FlagSign {
			signSub = &entSub.Subkeys[i]
			break
		}
	}
	if signSub == nil {
		t.Fatal("expected signing subkey")
	}
	weakCfg := &packet.Config{V6Keys: false, DefaultHash: crypto.SHA224, Time: func() time.Time { return now.Add(time.Second) }}
	signSub.Sig.Hash = crypto.SHA224
	signSub.Sig.CreationTime = now.Add(time.Second)
	if err := signSub.Sig.SignKey(signSub.PublicKey, entSub.PrivateKey, weakCfg); err != nil {
		t.Fatal(err)
	}
	armoredWeakSub, err := SerializeEntityArmored(entSub, true)
	if err != nil {
		t.Fatal(err)
	}
	weakSubRec := *recSub
	weakSubRec.ArmoredMaterial = armoredWeakSub
	if _, _, _, err := SelectSigningKey([]StoredKeyRecord{weakSubRec}, weakSubRec.Fingerprint, FingerprintHex(signSub.PublicKey), "", now.Add(2*time.Second)); err == nil || !strings.Contains(err.Error(), "weak or disallowed hash") {
		t.Fatalf("expected weak subkey binding sig hash rejection, got %v", err)
	}
	// Auto-select must skip the weak-hash subkey (either returning an error if primary cannot sign,
	// or falling back to primary rather than selecting the weak-hash subkey).
	if _, gotPriv, _, err := SelectSigningKey([]StoredKeyRecord{weakSubRec}, weakSubRec.Fingerprint, "", "", now.Add(2*time.Second)); err == nil && FingerprintHex(&gotPriv.PublicKey) == FingerprintHex(signSub.PublicKey) {
		t.Fatal("expected auto-select to skip subkey with weak binding signature hash")
	}
}

func TestS1P29NonPQCOpenPGPv6Rotation(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	for _, tc := range []struct {
		name     string
		algo     packet.PublicKeyAlgorithm
		wantPres KeyPreset
	}{
		{"v6_ed25519", packet.PubKeyAlgoEd25519, PresetPQCHybrid},
		{"v6_ed448", packet.PubKeyAlgoEd448, PresetPQCHigh},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &packet.Config{
				Algorithm:     tc.algo,
				V6Keys:        true,
				DefaultHash:   crypto.SHA256,
				DefaultCipher: packet.CipherAES256,
				AEADConfig:    &packet.AEADConfig{DefaultMode: packet.AEADModeOCB},
				S2KConfig:     argon2S2KConfig(),
				Time:          func() time.Time { return now },
			}
			ent, err := openpgp.NewEntity("V6NonPQC", "", tc.name+"@example.com", cfg)
			if err != nil {
				t.Fatalf("NewEntity(%s): %v", tc.name, err)
			}
			if got := inferPreset(ent.PrimaryKey); got != tc.wantPres {
				t.Fatalf("inferPreset(%s) = %q, want %q", tc.name, got, tc.wantPres)
			}
			armored, err := SerializeEntityArmored(ent, true)
			if err != nil {
				t.Fatal(err)
			}
			rec := StoredKeyRecord{
				Fingerprint:     FingerprintHex(ent.PrimaryKey),
				HasSecret:       true,
				Source:          SourceImported,
				Trusted:         true,
				ArmoredMaterial: armored,
				AddedAt:         now,
				UpdatedAt:       now,
			}

			// Rotating with empty preset must succeed with a same-version v6 subkey.
			rotRec, rotSum, err := RotateSigningSubkey(rec, "", 30*24*time.Hour, "")
			if err != nil {
				t.Fatalf("RotateSigningSubkey(%s, empty preset) failed: %v", tc.name, err)
			}
			if len(rotSum.Subkeys) < 2 {
				t.Fatalf("expected rotated signing subkey to be added, got %d subkeys", len(rotSum.Subkeys))
			}
			lastSub := rotSum.Subkeys[len(rotSum.Subkeys)-1]
			if lastSub.KeyVersion != 6 {
				t.Fatalf("expected rotated subkey version 6, got %d", lastSub.KeyVersion)
			}

			// Rotating encryption subkey with empty preset must also succeed with v6.
			_, rotEncSum, err := RotateEncryptionSubkey(*rotRec, "", 30*24*time.Hour, "")
			if err != nil {
				t.Fatalf("RotateEncryptionSubkey(%s, empty preset) failed: %v", tc.name, err)
			}
			if rotEncSum.Subkeys[len(rotEncSum.Subkeys)-1].KeyVersion != 6 {
				t.Fatalf("expected rotated encryption subkey version 6, got %d", rotEncSum.Subkeys[len(rotEncSum.Subkeys)-1].KeyVersion)
			}

			// Explicit v4 preset MUST still be rejected.
			if _, _, err := RotateSigningSubkey(rec, PresetEd25519, 30*24*time.Hour, ""); err == nil {
				t.Fatalf("expected v4 preset rotation on v6 key %s to be rejected", tc.name)
			}
		})
	}
}

func TestS1P213SanitizeUIDDisplayLineSeparators(t *testing.T) {
	got := SanitizeUIDDisplay("Alice\u2028Bob\u2029Carol <a@example.com>")
	want := "AliceBobCarol <a@example.com>"
	if got != want {
		t.Fatalf("SanitizeUIDDisplay = %q, want %q", got, want)
	}
}
