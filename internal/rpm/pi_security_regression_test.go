package rpm

import (
	"bytes"
	"context"
	"crypto"
	"crypto/dsa" //nolint:staticcheck // SA1019: intentionally construct a weak DSA-1024 key to verify policy rejection
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/web-casa/mygo-gpg/internal/pgp"
)

func buildSyntheticMainHeader(name, ver, rel, arch string, payload []byte) []byte {
	payloadHash := sha256.Sum256(payload)
	var algoBuf [4]byte
	binary.BigEndian.PutUint32(algoBuf[:], rpmHashSHA256)
	entries := []struct {
		tag int32
		ent headerEntry
	}{
		{mainTagName, makeStringEntry(name)},
		{mainTagVersion, makeStringEntry(ver)},
		{mainTagRelease, makeStringEntry(rel)},
		{mainTagArch, makeStringEntry(arch)},
		{mainTagPayloadDigest, makeStringEntry(hex.EncodeToString(payloadHash[:]))},
		{mainTagPayloadDigestAlgo, headerEntry{DataType: rpmTypeInt32, Count: 1, Contents: algoBuf[:]}},
	}

	var idx, data bytes.Buffer
	for _, e := range entries {
		if align, ok := rpmTypeAlign[e.ent.DataType]; ok {
			if rem := data.Len() % align; rem != 0 {
				data.Write(make([]byte, align-rem))
			}
		}
		item := headerIndexEntry{
			Tag:      e.tag,
			DataType: e.ent.DataType,
			Offset:   int32(data.Len()),
			Count:    e.ent.Count,
		}
		_ = binary.Write(&idx, binary.BigEndian, &item)
		data.Write(e.ent.Contents)
	}
	intro := headerIntro{
		Magic:   rpmHeaderMagic,
		Entries: uint32(len(entries)),
		Size:    uint32(data.Len()),
	}
	var out bytes.Buffer
	_ = binary.Write(&out, binary.BigEndian, &intro)
	out.Write(idx.Bytes())
	out.Write(data.Bytes())
	return out.Bytes()
}

func buildSyntheticSignedRPMv4(t *testing.T, priv *packet.PrivateKey) string {
	t.Helper()
	payload := []byte("synthetic-rpm-payload-for-policy-test")
	mainHdr := buildSyntheticMainHeader("policy-pkg", "1.0.0", "1", "noarch", payload)
	hdrSum := sha256.Sum256(mainHdr)
	now := time.Now().UTC().Truncate(time.Second)

	hHdr := sha256.New()
	hHdr.Write(mainHdr)
	hdrSig, err := createRPMPGPSignature(hHdr, priv, now)
	if err != nil {
		t.Fatal(err)
	}
	hComb := sha256.New()
	hComb.Write(mainHdr)
	hComb.Write(payload)
	combSig, err := createRPMPGPSignature(hComb, priv, now)
	if err != nil {
		t.Fatal(err)
	}

	sigEntries := map[int]headerEntry{
		sigTagSHA256: makeStringEntry(hex.EncodeToString(hdrSum[:])),
	}
	if priv.PubKeyAlgo == packet.PubKeyAlgoRSA || priv.PubKeyAlgo == packet.PubKeyAlgoRSASignOnly {
		sigEntries[sigTagRSA] = headerEntry{DataType: rpmTypeBin, Count: int32(len(hdrSig)), Contents: hdrSig}
		sigEntries[sigTagPGP] = headerEntry{DataType: rpmTypeBin, Count: int32(len(combSig)), Contents: combSig}
	} else {
		sigEntries[sigTagDSA] = headerEntry{DataType: rpmTypeBin, Count: int32(len(hdrSig)), Contents: hdrSig}
		sigEntries[sigTagGPG] = headerEntry{DataType: rpmTypeBin, Count: int32(len(combSig)), Contents: combSig}
	}
	sigHdrBytes, err := serializeSignatureHeader(sigEntries)
	if err != nil {
		t.Fatal(err)
	}
	lead := make([]byte, rpmLeadSize)
	copy(lead[:4], rpmLeadMagic[:])
	lead[4] = 3 // RPM v4 lead major

	outPath := filepath.Join(t.TempDir(), "policy.rpm")
	var buf bytes.Buffer
	buf.Write(lead)
	buf.Write(sigHdrBytes)
	buf.Write(mainHdr)
	buf.Write(payload)
	if err := os.WriteFile(outPath, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return outPath
}

func makeRPMEntity(t *testing.T, name, email string, priv *packet.PrivateKey, now time.Time) *openpgp.Entity {
	t.Helper()
	uid := packet.NewUserId(name, "", email)
	cfg := &packet.Config{DefaultHash: crypto.SHA256, Time: func() time.Time { return now }}
	selfSig := &packet.Signature{
		CreationTime: now,
		SigType:      packet.SigTypePositiveCert,
		PubKeyAlgo:   priv.PubKeyAlgo,
		Hash:         crypto.SHA256,
		FlagsValid:   true,
		FlagCertify:  true,
		FlagSign:     true,
		IssuerKeyId:  &priv.KeyId,
	}
	if err := selfSig.SignUserId(uid.Id, &priv.PublicKey, priv, cfg); err != nil {
		t.Fatal(err)
	}
	return &openpgp.Entity{
		PrimaryKey: &priv.PublicKey,
		PrivateKey: priv,
		Identities: map[string]*openpgp.Identity{
			uid.Id: {Name: uid.Id, UserId: uid, SelfSignature: selfSig, Signatures: []*packet.Signature{selfSig}},
		},
	}
}

func TestPiP201RPMPublicKeyAlgorithmPolicy(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	// 1. RSA-1024 MUST be rejected.
	rsa1024Key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	rsa1024Ent := makeRPMEntity(t, "WeakRSA", "wrsa@example.com", packet.NewRSAPrivateKey(now, rsa1024Key), now)
	rsa1024RPM := buildSyntheticSignedRPMv4(t, rsa1024Ent.PrivateKey)
	resRSA1024, err := VerifyFile(context.Background(), rsa1024RPM, openpgp.EntityList{rsa1024Ent})
	if err != nil || resRSA1024.OverallStatus != "FAILED" {
		t.Fatalf("PI-P2-01: expected RSA-1024 RPM verify to return FAILED, got %+v err=%v", resRSA1024, err)
	}

	// 2. DSA-1024 MUST be rejected.
	var params dsa.Parameters
	if err := dsa.GenerateParameters(&params, rand.Reader, dsa.L1024N160); err != nil {
		t.Fatal(err)
	}
	var dsaPriv dsa.PrivateKey
	dsaPriv.Parameters = params
	if err := dsa.GenerateKey(&dsaPriv, rand.Reader); err != nil {
		t.Fatal(err)
	}
	dsaEnt := makeRPMEntity(t, "WeakDSA", "wdsa@example.com", packet.NewDSAPrivateKey(now, &dsaPriv), now)
	dsaRPM := buildSyntheticSignedRPMv4(t, dsaEnt.PrivateKey)
	resDSA, err := VerifyFile(context.Background(), dsaRPM, openpgp.EntityList{dsaEnt})
	if err != nil || resDSA.OverallStatus != "FAILED" {
		t.Fatalf("PI-P2-01: expected DSA-1024 RPM verify to return FAILED, got %+v err=%v", resDSA, err)
	}

	// 3. RSA-2048 MUST be accepted.
	rsa2048Key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsa2048Ent := makeRPMEntity(t, "OKRSA", "okrsa@example.com", packet.NewRSAPrivateKey(now, rsa2048Key), now)
	rsa2048RPM := buildSyntheticSignedRPMv4(t, rsa2048Ent.PrivateKey)
	resRSA2048, err := VerifyFile(context.Background(), rsa2048RPM, openpgp.EntityList{rsa2048Ent})
	if err != nil || resRSA2048.OverallStatus != "OK" {
		t.Fatalf("PI-P2-01: expected RSA-2048 RPM verify to return OK, got %+v err=%v", resRSA2048, err)
	}

	// 4. Ed25519 MUST be accepted.
	edRec, _, err := pgp.GenerateKey(pgp.GenerateOptions{Name: "OKEd", Email: "oked@example.com", Preset: pgp.PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	_, edPriv, _, err := pgp.SelectSigningKey([]pgp.StoredKeyRecord{*edRec}, edRec.Fingerprint, "", "", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	edKR, err := pgp.BuildPublicKeyRing([]pgp.StoredKeyRecord{*edRec})
	if err != nil {
		t.Fatal(err)
	}
	edRPM := buildSyntheticSignedRPMv4(t, edPriv)
	resEd, err := VerifyFile(context.Background(), edRPM, edKR)
	if err != nil || resEd.OverallStatus != "OK" {
		t.Fatalf("PI-P2-01: expected Ed25519 RPM verify to return OK, got %+v err=%v", resEd, err)
	}
}

func TestS1P12RPMv6WithoutPayloadDigestRejectedEvenWithV4Key(t *testing.T) {
	// Build a synthetic RPM v6 (lead[4] == 4) main header with NO PAYLOADDIGEST tags.
	entries := []struct {
		tag int32
		ent headerEntry
	}{
		{mainTagName, makeStringEntry("rpmv6-nodigest")},
		{mainTagVersion, makeStringEntry("1.0.0")},
		{mainTagRelease, makeStringEntry("1")},
		{mainTagArch, makeStringEntry("noarch")},
	}
	var idx, data bytes.Buffer
	for _, e := range entries {
		item := headerIndexEntry{Tag: e.tag, DataType: e.ent.DataType, Offset: int32(data.Len()), Count: e.ent.Count}
		_ = binary.Write(&idx, binary.BigEndian, &item)
		data.Write(e.ent.Contents)
	}
	var mainHdr bytes.Buffer
	_ = binary.Write(&mainHdr, binary.BigEndian, headerIntro{Magic: rpmHeaderMagic, Entries: uint32(len(entries)), Size: uint32(data.Len())})
	mainHdr.Write(idx.Bytes())
	mainHdr.Write(data.Bytes())

	sigHdr, err := serializeSignatureHeader(map[int]headerEntry{
		sigTagSHA256: makeStringEntry(func() string { s := sha256.Sum256(mainHdr.Bytes()); return hex.EncodeToString(s[:]) }()),
	})
	if err != nil {
		t.Fatal(err)
	}
	lead := make([]byte, rpmLeadSize)
	copy(lead[:4], rpmLeadMagic[:])
	lead[4] = 4 // RPM v6 lead major

	rpmPath := filepath.Join(t.TempDir(), "v6-nodigest.rpm")
	var buf bytes.Buffer
	buf.Write(lead)
	buf.Write(sigHdr)
	buf.Write(mainHdr.Bytes())
	buf.WriteString("payload-bytes")
	if err := os.WriteFile(rpmPath, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	edRec, _, err := pgp.GenerateKey(pgp.GenerateOptions{Name: "V4Ed", Email: "v4ed@example.com", Preset: pgp.PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	_, edPriv, _, err := pgp.SelectSigningKey([]pgp.StoredKeyRecord{*edRec}, edRec.Fingerprint, "", "", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}

	outPath := filepath.Join(t.TempDir(), "signed.rpm")
	_, err = SignFile(context.Background(), rpmPath, outPath, edPriv)
	if err == nil || !strings.Contains(err.Error(), "PAYLOADDIGEST") {
		t.Fatalf("expected RPM v6 header-only signing without PAYLOADDIGEST to fail closed, got %v", err)
	}
	if _, statErr := os.Stat(outPath); !os.IsNotExist(statErr) {
		t.Fatalf("rejected RPM v6 signing must not create output file")
	}
}

func TestS1P21RPMMultiCandidateDoesNotMutateHasher(t *testing.T) {
	// Build two distinct Ed25519 keys forced to share the exact same KeyId (via synthetic collision).
	rec1, _, err := pgp.GenerateKey(pgp.GenerateOptions{Name: "Decoy", Email: "decoy@example.com", Preset: pgp.PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	rec2, _, err := pgp.GenerateKey(pgp.GenerateOptions{Name: "Real", Email: "real@example.com", Preset: pgp.PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	ent1, err := pgp.DecodeRecord(*rec1, "")
	if err != nil {
		t.Fatal(err)
	}
	ent2, err := pgp.DecodeRecord(*rec2, "")
	if err != nil {
		t.Fatal(err)
	}
	// Make ent1's primary key match ent2's KeyId/Fingerprint so findVerificationCandidates returns [ent1, ent2].
	ent1.PrimaryKey.KeyId = ent2.PrimaryKey.KeyId
	ent1.PrimaryKey.Fingerprint = append([]byte(nil), ent2.PrimaryKey.Fingerprint...)

	rpmPath := buildSyntheticSignedRPMv4(t, ent2.PrivateKey)
	res, err := VerifyFile(context.Background(), rpmPath, openpgp.EntityList{ent1, ent2})
	if err != nil {
		t.Fatalf("VerifyFile returned error: %v", err)
	}
	if res.OverallStatus != "OK" {
		t.Fatalf("expected multi-candidate RPM verify to succeed with candidate #2, got %+v", res)
	}
}

func TestS1P26RPMReadParsedHeaderRejectsUnknownTypeAndOverlap(t *testing.T) {
	// 1. Unknown DataType (99).
	var badType bytes.Buffer
	_ = binary.Write(&badType, binary.BigEndian, headerIntro{Magic: rpmHeaderMagic, Entries: 1, Size: 4})
	_ = binary.Write(&badType, binary.BigEndian, headerIndexEntry{Tag: 1000, DataType: 99, Offset: 0, Count: 1})
	badType.Write([]byte{1, 2, 3, 4})
	if _, err := readParsedHeader(&badType, false); err == nil || !strings.Contains(err.Error(), "unknown data type") {
		t.Fatalf("expected unknown data type error, got %v", err)
	}

	// 2. Overlapping byte spans between tag 1000 [0..6) and tag 1001 [3..7).
	var overlap bytes.Buffer
	_ = binary.Write(&overlap, binary.BigEndian, headerIntro{Magic: rpmHeaderMagic, Entries: 2, Size: 8})
	_ = binary.Write(&overlap, binary.BigEndian, headerIndexEntry{Tag: 1000, DataType: rpmTypeString, Offset: 0, Count: 1})
	_ = binary.Write(&overlap, binary.BigEndian, headerIndexEntry{Tag: 1001, DataType: rpmTypeString, Offset: 3, Count: 1})
	overlap.Write([]byte{'a', 'b', 'c', 'd', 'e', 0, 0, 0})
	if _, err := readParsedHeader(&overlap, false); err == nil || !strings.Contains(err.Error(), "overlapping") {
		t.Fatalf("expected overlapping data spans error, got %v", err)
	}
}

func TestS1P27RPMValidateSignerSemanticsCriticalNotation(t *testing.T) {
	crit := []*packet.Notation{{Name: "unknown@example.com", Value: []byte("1"), IsCritical: true}}

	// 1. Critical notation on primary self-sig.
	rec1, _, err := pgp.GenerateKey(pgp.GenerateOptions{Name: "CritSelf", Email: "cs@example.com", Preset: pgp.PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	ent1, err := pgp.DecodeRecord(*rec1, "")
	if err != nil {
		t.Fatal(err)
	}
	evalTime1 := ent1.PrimaryKey.CreationTime.Add(time.Second)
	selfSig, _ := ent1.PrimarySelfSignature()
	selfSig.Notations = crit
	if st, _ := validateSignerSemantics(ent1, ent1.PrimaryKey, nil, &packet.Signature{CreationTime: evalTime1, Hash: crypto.SHA256}, evalTime1); st != "FAILED" {
		t.Fatalf("expected FAILED for critical notation on selfSig, got %s", st)
	}

	// 2. Critical notation on subkey binding sig.
	rec2, _, err := pgp.GenerateKey(pgp.GenerateOptions{Name: "CritSub", Email: "csub@example.com", Preset: pgp.PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	ent2, err := pgp.DecodeRecord(*rec2, "")
	if err != nil {
		t.Fatal(err)
	}
	var sk *openpgp.Subkey
	for i := range ent2.Subkeys {
		if ent2.Subkeys[i].Sig != nil && ent2.Subkeys[i].Sig.FlagSign {
			sk = &ent2.Subkeys[i]
			break
		}
	}
	evalTime2 := sk.PublicKey.CreationTime.Add(time.Second)
	sk.Sig.Notations = crit
	if st, _ := validateSignerSemantics(ent2, sk.PublicKey, sk, &packet.Signature{CreationTime: evalTime2, Hash: crypto.SHA256}, evalTime2); st != "FAILED" {
		t.Fatalf("expected FAILED for critical notation on subkey.Sig, got %s", st)
	}

	// 3. Critical notation on subkey embedded back-sig (0x19).
	sk.Sig.Notations = nil
	sk.Sig.EmbeddedSignature.Notations = crit
	if st, _ := validateSignerSemantics(ent2, sk.PublicKey, sk, &packet.Signature{CreationTime: evalTime2, Hash: crypto.SHA256}, evalTime2); st != "FAILED" {
		t.Fatalf("expected FAILED for critical notation on subkey.Sig.EmbeddedSignature, got %s", st)
	}
}
