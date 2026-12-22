package pgp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// encodeV4DualIssuerRSASig crafts a valid cryptographic OpenPGP v4 binary detached signature
// signed by signerRSA, carrying hashedFpr in the hashed IssuerFingerprint subpacket (type 33)
// and unhashedKeyID in the unhashed IssuerKeyId subpacket (type 16).
func encodeV4DualIssuerRSASig(t *testing.T, payload []byte, signerRSA *rsa.PrivateKey, now time.Time, hashedFpr []byte, unhashedKeyID uint64) []byte {
	t.Helper()
	if len(hashedFpr) != 20 {
		t.Fatalf("expected 20-byte v4 fingerprint, got %d", len(hashedFpr))
	}

	var hashed bytes.Buffer
	// Subpacket 2: Signature Creation Time (4 bytes)
	hashed.WriteByte(5) // length = type(1) + payload(4)
	hashed.WriteByte(2)
	var ts [4]byte
	binary.BigEndian.PutUint32(ts[:], uint32(now.Unix()))
	hashed.Write(ts[:])
	// Subpacket 33: Issuer Fingerprint (version 4 + 20-byte fingerprint)
	hashed.WriteByte(22) // length = type(1) + ver(1) + fpr(20)
	hashed.WriteByte(33)
	hashed.WriteByte(4)
	hashed.Write(hashedFpr)

	var unhashed bytes.Buffer
	// Subpacket 16: Issuer Key ID (8 bytes)
	unhashed.WriteByte(9) // length = type(1) + keyID(8)
	unhashed.WriteByte(16)
	var kid [8]byte
	binary.BigEndian.PutUint64(kid[:], unhashedKeyID)
	unhashed.Write(kid[:])

	var sigHeader bytes.Buffer
	sigHeader.WriteByte(4)                      // v4
	sigHeader.WriteByte(byte(packet.SigTypeBinary)) // 0x00 binary document
	sigHeader.WriteByte(byte(packet.PubKeyAlgoRSA)) // 1 RSA
	sigHeader.WriteByte(8)                      // SHA-256
	var hlen [2]byte
	binary.BigEndian.PutUint16(hlen[:], uint16(hashed.Len()))
	sigHeader.Write(hlen[:])
	sigHeader.Write(hashed.Bytes())

	h := sha256.New()
	h.Write(payload)
	h.Write(sigHeader.Bytes())
	// v4 trailer: 0x04, 0xff, uint32(len(sigHeader))
	h.Write([]byte{0x04, 0xff})
	var trLen [4]byte
	binary.BigEndian.PutUint32(trLen[:], uint32(sigHeader.Len()))
	h.Write(trLen[:])
	digest := h.Sum(nil)

	rawSig, err := rsa.SignPKCS1v15(rand.Reader, signerRSA, crypto.SHA256, digest)
	if err != nil {
		t.Fatalf("rsa.SignPKCS1v15: %v", err)
	}
	sigInt := new(big.Int).SetBytes(rawSig)
	sigBytes := sigInt.Bytes()
	sigBits := uint16(sigInt.BitLen())

	var body bytes.Buffer
	body.Write(sigHeader.Bytes())
	var ulen [2]byte
	binary.BigEndian.PutUint16(ulen[:], uint16(unhashed.Len()))
	body.Write(ulen[:])
	body.Write(unhashed.Bytes())
	body.Write(digest[:2]) // left 16 bits of hash
	var blen [2]byte
	binary.BigEndian.PutUint16(blen[:], sigBits)
	body.Write(blen[:])
	body.Write(sigBytes)

	// New-format packet header for tag 2 (Signature).
	var pkt bytes.Buffer
	pkt.WriteByte(0xc0 | 2)
	if body.Len() < 192 {
		pkt.WriteByte(byte(body.Len()))
	} else {
		n := body.Len() - 192
		pkt.WriteByte(byte((n >> 8) + 192))
		pkt.WriteByte(byte(n & 0xff))
	}
	pkt.Write(body.Bytes())
	return pkt.Bytes()
}

func TestGAP101SymmetricEncryptRejectsSigner(t *testing.T) {
	ctx := context.Background()
	rec, _, err := GenerateKey(GenerateOptions{Name: "SymSigner", Email: "sym@example.com", Preset: PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	ent, signPriv, _, err := SelectSigningKey([]StoredKeyRecord{*rec}, rec.Fingerprint, "", "", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if _, err := EncryptStream(ctx, &out, strings.NewReader("secret"), EncryptOptions{
		SymmetricPassphrase: "StrongPass#2026!",
		Signer:              ent,
	}); err == nil || !strings.Contains(err.Error(), "symmetric encryption cannot be combined with signing") {
		t.Fatalf("GA-P1-01: expected error for symmetric + Signer, got %v", err)
	}

	if _, err := EncryptStream(ctx, &out, strings.NewReader("secret"), EncryptOptions{
		SymmetricPassphrase: "StrongPass#2026!",
		SignerSubkey:        signPriv,
	}); err == nil || !strings.Contains(err.Error(), "symmetric encryption cannot be combined with signing") {
		t.Fatalf("GA-P1-01: expected error for symmetric + SignerSubkey, got %v", err)
	}
}

func TestGAP102RejectConflictingDualIssuerSubpackets(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	// Build a single entity with a strong primary key (Ed25519), strong signing subkey S2 (Ed25519),
	// and a weak signing subkey S1 (RSA-1024).
	rec, _, err := GenerateKey(GenerateOptions{Name: "DualIssuer", Email: "dual@example.com", Preset: PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	ent, err := DecodeRecord(*rec, "")
	if err != nil {
		t.Fatal(err)
	}
	var strongSub *openpgp.Subkey
	for i := range ent.Subkeys {
		if ent.Subkeys[i].Sig != nil && ent.Subkeys[i].Sig.FlagSign {
			strongSub = &ent.Subkeys[i]
			break
		}
	}
	if strongSub == nil {
		t.Fatal("missing strong signing subkey S2")
	}

	rsa1024, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	weakPriv := packet.NewRSAPrivateKey(now, rsa1024)
	weakPriv.IsSubkey = true
	weakPriv.IsSubkey = true
	weakBind := &packet.Signature{
		CreationTime: now,
		SigType:      packet.SigTypeSubkeyBinding,
		PubKeyAlgo:   ent.PrimaryKey.PubKeyAlgo,
		Hash:         crypto.SHA256,
		FlagsValid:   true,
		FlagSign:     true,
		IssuerKeyId:  &ent.PrimaryKey.KeyId,
	}
	weakEmbed := &packet.Signature{
		CreationTime: now,
		SigType:      packet.SigTypePrimaryKeyBinding,
		PubKeyAlgo:   weakPriv.PubKeyAlgo,
		Hash:         crypto.SHA256,
		IssuerKeyId:  &weakPriv.KeyId,
	}
	cfg := &packet.Config{
		DefaultHash: crypto.SHA256,
		Time:        func() time.Time { return now },
	}
	if err := weakEmbed.CrossSignKey(&weakPriv.PublicKey, ent.PrimaryKey, weakPriv, cfg); err != nil {
		t.Fatalf("CrossSignKey weak subkey: %v", err)
	}
	weakBind.EmbeddedSignature = weakEmbed
	if err := weakBind.SignKey(&weakPriv.PublicKey, ent.PrivateKey, cfg); err != nil {
		t.Fatalf("SignKey weak subkey: %v", err)
	}
	ent.Subkeys = append(ent.Subkeys, openpgp.Subkey{
		PublicKey:  &weakPriv.PublicKey,
		PrivateKey: weakPriv,
		Sig:        weakBind,
	})

	payload := []byte("dual-issuer-payload\n")
	// Craft v4 signature: hashed IssuerFingerprint = S2 (strong), unhashed IssuerKeyId = S1 (weak RSA-1024),
	// cryptographically signed by S1.
	crafted := encodeV4DualIssuerRSASig(t, payload, rsa1024, now, strongSub.PublicKey.Fingerprint, weakPriv.KeyId)

	vr, err := VerifyDetached(bytes.NewReader(payload), bytes.NewReader(crafted), openpgp.EntityList{ent})
	if err != nil {
		t.Fatalf("VerifyDetached returned unexpected error: %v", err)
	}
	if vr.Valid || vr.Status != "FAILED" || !strings.Contains(vr.Error, "conflicts with issuer key ID") {
		t.Fatalf("GA-P1-02: expected FAILED dual-issuer conflict, got %+v", vr)
	}

	// Also verify a strong RSA-2048 signer with a conflicting hashed strong fingerprint is rejected.
	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	strongRSAPriv := packet.NewRSAPrivateKey(now, rsa2048)
	strongRSAEnt := buildTestEntityFromPriv(t, "StrongRSA", "srsa@example.com", strongRSAPriv, now)
	craftedCross := encodeV4DualIssuerRSASig(t, payload, rsa2048, now, strongSub.PublicKey.Fingerprint, strongRSAPriv.KeyId)
	vrCross, err := VerifyDetached(bytes.NewReader(payload), bytes.NewReader(craftedCross), openpgp.EntityList{ent, strongRSAEnt})
	if err != nil {
		t.Fatalf("VerifyDetached cross-entity error: %v", err)
	}
	if vrCross.Valid || vrCross.Status != "FAILED" || !strings.Contains(vrCross.Error, "conflicts with issuer key ID") {
		t.Fatalf("GA-P1-02: expected FAILED cross-entity dual-issuer conflict, got %+v", vrCross)
	}

	// Legitimate v4 (Ed25519) and v6 (PQC-hybrid) signatures MUST still pass.
	for _, preset := range []KeyPreset{PresetEd25519, PresetPQCHybrid} {
		r, _, err := GenerateKey(GenerateOptions{Name: "Valid-" + string(preset), Email: "v@example.com", Preset: preset})
		if err != nil {
			t.Fatal(err)
		}
		e, priv, _, err := SelectSigningKey([]StoredKeyRecord{*r}, r.Fingerprint, "", "", time.Now().UTC())
		if err != nil {
			t.Fatalf("SelectSigningKey(%s): %v", preset, err)
		}
		sig, err := SignDetached(bytes.NewReader(payload), priv, true)
		if err != nil {
			t.Fatalf("SignDetached(%s): %v", preset, err)
		}
		res, err := VerifyDetached(bytes.NewReader(payload), bytes.NewReader(sig), openpgp.EntityList{e})
		if err != nil || !res.Valid || res.Status != "OK" {
			t.Fatalf("GA-P1-02: legitimate %s signature must pass, got %+v err=%v", preset, res, err)
		}
	}
}

func TestGAP204EncryptDirectoryOverwritesAtomically(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "hello.txt"), []byte("atomic-dir-v2"), 0o600); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(tmp, "archive.tar.gz.gpg")
	if err := os.WriteFile(outPath, []byte("pre-existing-stale-content"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := EncryptDirectory(ctx, srcDir, outPath, EncryptOptions{
		SymmetricPassphrase: "DirPass#2026!",
	}); err != nil {
		t.Fatalf("GA-P2-04: EncryptDirectory failed overwriting existing output: %v", err)
	}

	extractDir := filepath.Join(tmp, "extracted")
	if _, err := DecryptDirectorySafe(ctx, outPath, extractDir, DecryptOptions{
		SymmetricPassphrase: "DirPass#2026!",
	}, false); err != nil {
		t.Fatalf("DecryptDirectorySafe failed: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(extractDir, "hello.txt"))
	if err != nil || string(got) != "atomic-dir-v2" {
		t.Fatalf("unexpected extracted content: %q err=%v", got, err)
	}
}

func TestGAP206PublicKeyPolicyOnEncryptAndSelectSigningKey(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	// Weak RSA-1024 recipient MUST be rejected by EncryptStream.
	weakRSA := makeWeakRSAEntity(t, 1024, now)
	var ct bytes.Buffer
	if _, err := EncryptStream(ctx, &ct, strings.NewReader("data"), EncryptOptions{
		Recipients: []*openpgp.Entity{weakRSA},
	}); err == nil || !strings.Contains(err.Error(), "algorithm policy") {
		t.Fatalf("GA-P2-06: expected EncryptStream to reject RSA-1024 recipient, got %v", err)
	}

	// Weak RSA-1024 and DSA-1024 MUST be rejected by SelectSigningKey.
	for name, ent := range map[string]*openpgp.Entity{
		"rsa1024": weakRSA,
		"dsa1024": makeWeakDSA1024Entity(t, now),
	} {
		armored, err := SerializeEntityArmored(ent, true)
		if err != nil {
			t.Fatal(err)
		}
		rec := StoredKeyRecord{
			Fingerprint:     FingerprintHex(ent.PrimaryKey),
			HasSecret:       true,
			ArmoredMaterial: armored,
		}
		if _, _, _, err := SelectSigningKey([]StoredKeyRecord{rec}, rec.Fingerprint, "", "", now); err == nil || !strings.Contains(err.Error(), "algorithm policy") {
			t.Fatalf("GA-P2-06: expected SelectSigningKey to reject %s, got %v", name, err)
		}
	}

	// Strong presets (Ed25519/Cv25519 ECDH, RSA-3072, PQC-hybrid) MUST pass both SelectSigningKey and EncryptStream.
	for _, preset := range []KeyPreset{PresetEd25519, PresetRSA3072, PresetPQCHybrid} {
		rec, _, err := GenerateKey(GenerateOptions{Name: "Strong-" + string(preset), Email: "s@example.com", Preset: preset})
		if err != nil {
			t.Fatal(err)
		}
		ent, _, _, err := SelectSigningKey([]StoredKeyRecord{*rec}, rec.Fingerprint, "", "", time.Now().UTC())
		if err != nil {
			t.Fatalf("GA-P2-06: expected SelectSigningKey(%s) to succeed, got %v", preset, err)
		}
		var out bytes.Buffer
		if _, err := EncryptStream(ctx, &out, strings.NewReader("ok"), EncryptOptions{
			Recipients: []*openpgp.Entity{ent},
		}); err != nil {
			t.Fatalf("GA-P2-06: expected EncryptStream(%s) to succeed, got %v", preset, err)
		}
	}

	// RSA-2048 encryption key MUST pass ValidatePublicKeyPolicy.
	rsa2048 := makeWeakRSAEntity(t, 2048, now)
	if err := ValidatePublicKeyPolicy(rsa2048.PrimaryKey); err != nil {
		t.Fatalf("expected RSA-2048 to pass policy: %v", err)
	}
	// ECDH without curve OID MUST fail closed.
	if err := ValidatePublicKeyPolicy(&packet.PublicKey{PubKeyAlgo: packet.PubKeyAlgoECDH}); err == nil {
		t.Fatal("expected ECDH key without curve OID to fail policy")
	}
}

func TestGAP208UnambiguousCrossBucketKeyLookup(t *testing.T) {
	// Key A has KeyID 0x0102030405060708; Key B has a 20-byte fingerprint starting with 0102030405060708.
	shared16 := "0102030405060708"
	fprA, err := hex.DecodeString("AAAAAAAAAAAAAAAAAAAAAAAA" + shared16)
	if err != nil {
		t.Fatal(err)
	}
	fprB, err := hex.DecodeString(shared16 + "BBBBBBBBBBBBBBBBBBBBBBBB")
	if err != nil {
		t.Fatal(err)
	}
	if len(fprA) != 20 || len(fprB) != 20 {
		t.Fatalf("bad test fingerprint lengths: %d %d", len(fprA), len(fprB))
	}
	kidA := binary.BigEndian.Uint64(fprA[12:20])
	kidB := binary.BigEndian.Uint64(fprB[12:20])

	entA := &openpgp.Entity{PrimaryKey: &packet.PublicKey{Version: 4, Fingerprint: fprA, KeyId: kidA}}
	entB := &openpgp.Entity{PrimaryKey: &packet.PublicKey{Version: 4, Fingerprint: fprB, KeyId: kidB}}
	recA := StoredKeyRecord{Fingerprint: strings.ToUpper(hex.EncodeToString(fprA)), HasSecret: true}
	recB := StoredKeyRecord{Fingerprint: strings.ToUpper(hex.EncodeToString(fprB)), HasSecret: true}

	// 16-hex query matching key A's KeyID AND key B's fingerprint prefix MUST return ambiguity error.
	if _, err := matchKeyRecord([]StoredKeyRecord{recA, recB}, []*openpgp.Entity{entA, entB}, shared16, shared16); err == nil || !strings.Contains(strings.ToLower(err.Error()), "ambiguous") {
		t.Fatalf("GA-P2-08: expected ambiguity error for cross-bucket 16-hex match, got %v", err)
	}

	// Full 40-hex fingerprint MUST match unambiguously.
	gotA, err := matchKeyRecord([]StoredKeyRecord{recA, recB}, []*openpgp.Entity{entA, entB}, recA.Fingerprint, recA.Fingerprint)
	if err != nil || gotA.Fingerprint != recA.Fingerprint {
		t.Fatalf("GA-P2-08: expected full fingerprint to match recA unambiguously, got %v err=%v", gotA, err)
	}

	// Same collision on subkeys inside findSubkeyIndex MUST return ambiguity error.
	combined := &openpgp.Entity{
		PrimaryKey: entA.PrimaryKey,
		Subkeys: []openpgp.Subkey{
			{PublicKey: entA.PrimaryKey},
			{PublicKey: entB.PrimaryKey},
		},
	}
	if _, err := findSubkeyIndex(combined, shared16); err == nil || !strings.Contains(strings.ToLower(err.Error()), "ambiguous") {
		t.Fatalf("GA-P2-08: expected ambiguity error in findSubkeyIndex, got %v", err)
	}
	if idx, err := findSubkeyIndex(combined, recB.Fingerprint); err != nil || idx != 1 {
		t.Fatalf("GA-P2-08: expected full fingerprint in findSubkeyIndex to return 1, got %d err=%v", idx, err)
	}
}
