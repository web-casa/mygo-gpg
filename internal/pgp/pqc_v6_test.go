package pgp

import (
	"bytes"
	"context"
	"crypto"
	"encoding/hex"
	"fmt"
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

func hasArmorCRC24Line(armored string) bool {
	for _, line := range strings.Split(armored, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "=") && len(trimmed) >= 2 {
			return true
		}
	}
	return false
}

func injectArmorChecksumLine(t *testing.T, armored, crcLine string) string {
	t.Helper()
	lines := strings.Split(armored, "\n")
	out := make([]string, 0, len(lines)+1)
	inserted := false
	for _, line := range lines {
		if !inserted && strings.HasPrefix(strings.TrimSpace(line), "-----END ") {
			out = append(out, crcLine)
			inserted = true
		}
		out = append(out, line)
	}
	if !inserted {
		t.Fatalf("no END armor line found")
	}
	return strings.Join(out, "\n")
}

func computeCRC24Line(armored string) string {
	block, err := armor.Decode(strings.NewReader(armored))
	if err != nil {
		panic(err)
	}
	data, err := io.ReadAll(block.Body)
	if err != nil {
		panic(err)
	}
	const initCRC = uint32(0xB704CE)
	const poly = uint32(0x1864CFB)
	crc := initCRC
	for _, b := range data {
		crc ^= uint32(b) << 16
		for range 8 {
			crc <<= 1
			if crc&0x1000000 != 0 {
				crc ^= poly
			}
		}
		crc &= 0xFFFFFF
	}
	raw := []byte{byte(crc >> 16), byte(crc >> 8), byte(crc)}
	// Encode base64 using standard encoding (3 bytes -> 4 chars).
	const enc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	out := []byte{
		'=',
		enc[raw[0]>>2],
		enc[((raw[0]&0x03)<<4)|(raw[1]>>4)],
		enc[((raw[1]&0x0f)<<2)|(raw[2]>>6)],
		enc[raw[2]&0x3f],
	}
	return string(out)
}

func TestSHA3RegisteredAndStrongHashAllowlist(t *testing.T) {
	if !crypto.SHA3_256.Available() {
		t.Fatal("expected crypto.SHA3_256.Available() == true")
	}
	if !crypto.SHA3_512.Available() {
		t.Fatal("expected crypto.SHA3_512.Available() == true")
	}
	for _, h := range []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512, crypto.SHA3_256, crypto.SHA3_512} {
		if !IsStrongSignatureHash(h) {
			t.Fatalf("expected %s to be allowed", h)
		}
	}
	for _, h := range []crypto.Hash{crypto.MD5, crypto.SHA1, crypto.RIPEMD160, crypto.SHA224} {
		if IsStrongSignatureHash(h) {
			t.Fatalf("expected weak hash %s to be rejected", h)
		}
	}
}

func TestPQCV6FullLifecycle(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		preset          KeyPreset
		wantPrimaryAlgo string
		wantEncAlgo     string
		wantHash        crypto.Hash
	}{
		{PresetPQCHybrid, "mldsa65-ed25519", "mlkem768-x25519", crypto.SHA256},
		{PresetPQCHigh, "mldsa87-ed448", "mlkem1024-x448", crypto.SHA512},
	}

	for _, tc := range cases {
		t.Run(string(tc.preset), func(t *testing.T) {
			pass := "V6Argon2Pass!2026"
			// 1. Generate key with independent passphrase (AEAD + Argon2S2K) and without passphrase.
			recPlain, sumPlain, err := GenerateKey(GenerateOptions{
				Name:   "PQC Plain",
				Email:  string(tc.preset) + "-plain@example.com",
				Preset: tc.preset,
			})
			if err != nil {
				t.Fatalf("GenerateKey(%s, plain): %v", tc.preset, err)
			}
			rec, sum, err := GenerateKey(GenerateOptions{
				Name:       "PQC Protected",
				Email:      string(tc.preset) + "@example.com",
				Preset:     tc.preset,
				Passphrase: pass,
			})
			if err != nil {
				t.Fatalf("GenerateKey(%s, protected): %v", tc.preset, err)
			}

			// Verify metadata, 64-char fingerprint, RFC 9580 KeyID = first 8 bytes, and NO CRC-24 footer.
			for _, pair := range []struct {
				r *StoredKeyRecord
				s *KeySummary
			}{{recPlain, sumPlain}, {rec, sum}} {
				if pair.s.KeyVersion != 6 {
					t.Fatalf("expected KeyVersion 6, got %d", pair.s.KeyVersion)
				}
				if !pair.s.PostQuantum {
					t.Fatalf("expected PostQuantum=true on KeySummary")
				}
				if pair.s.Algorithm != tc.wantPrimaryAlgo {
					t.Fatalf("expected primary algo %q, got %q", tc.wantPrimaryAlgo, pair.s.Algorithm)
				}
				if len(pair.s.Fingerprint) != 64 {
					t.Fatalf("expected 64-hex v6 fingerprint, got %d (%q)", len(pair.s.Fingerprint), pair.s.Fingerprint)
				}
				if pair.s.KeyID != pair.s.Fingerprint[:16] {
					t.Fatalf("expected RFC 9580 v6 KeyID = first 16 hex of fpr, got keyID=%s fpr=%s", pair.s.KeyID, pair.s.Fingerprint)
				}
				if hasArmorCRC24Line(pair.r.ArmoredMaterial) {
					t.Fatalf("RFC 9580 §6.1: v6 armored private key MUST omit CRC-24 line")
				}
				if hasArmorCRC24Line(pair.r.RevocationCert) {
					t.Fatalf("RFC 9580 §6.1: v6 armored revocation certificate MUST omit CRC-24 line")
				}
				pubArmored, err := ExportPublicKey(*pair.r, true)
				if err != nil {
					t.Fatal(err)
				}
				if hasArmorCRC24Line(string(pubArmored)) {
					t.Fatalf("RFC 9580 §6.1: v6 armored public key MUST omit CRC-24 line")
				}
				if len(pair.s.Subkeys) < 2 {
					t.Fatalf("expected encryption + signing subkeys, got %d", len(pair.s.Subkeys))
				}
				foundEnc, foundSign := false, false
				for _, sk := range pair.s.Subkeys {
					if sk.KeyVersion != 6 || !sk.PostQuantum {
						t.Fatalf("expected v6 PQ subkey, got %+v", sk)
					}
					if sk.Algorithm == tc.wantEncAlgo && strings.Contains(sk.Capabilities, "e") {
						foundEnc = true
					}
					if sk.Algorithm == tc.wantPrimaryAlgo && strings.Contains(sk.Capabilities, "s") {
						foundSign = true
					}
				}
				if !foundEnc || !foundSign {
					t.Fatalf("missing expected subkeys (enc=%v sign=%v): %+v", foundEnc, foundSign, pair.s.Subkeys)
				}
			}

			// Verify wrong passphrase rejected, right passphrase unlocks AEAD+Argon2 protected v6 key.
			if _, err := DecodeRecord(*rec, "wrong-pass"); err == nil {
				t.Fatal("expected wrong passphrase to fail on v6 Argon2+AEAD private key")
			}
			ent, err := DecodeRecord(*rec, pass)
			if err != nil {
				t.Fatalf("DecodeRecord v6 protected: %v", err)
			}
			if !IsV6OrPostQuantumKey(ent.PrimaryKey) {
				t.Fatal("expected IsV6OrPostQuantumKey true")
			}
			if ent.SelfSignature == nil || !ent.SelfSignature.SEIPDv2 {
				t.Fatal("expected v6 direct self-signature to advertise SEIPDv2")
			}
			if len(ent.Subkeys) < 2 || ent.Subkeys[1].Sig == nil || ent.Subkeys[1].Sig.EmbeddedSignature == nil {
				t.Fatal("expected v6 signing subkey to include 0x19 primary-key binding back-signature")
			}

			// Verify v6 lookup by exact 64-char fpr, KeyID, 10-hex prefix, and 10-hex suffix.
			for _, q := range []string{sum.Fingerprint, sum.KeyID, sum.Fingerprint[:10], sum.Fingerprint[len(sum.Fingerprint)-10:]} {
				found, err := FindKeyRecord([]StoredKeyRecord{*rec, *recPlain}, q, true)
				if err != nil || found.Fingerprint != sum.Fingerprint {
					t.Fatalf("FindKeyRecord(%q) failed: found=%v err=%v", q, found, err)
				}
			}

			// Export private key with new passphrase -> verify AEAD+Argon2 re-encryption and no CRC-24.
			expPass := "ExportV6Pass!2026"
			expPriv, err := ExportPrivateKey(*rec, pass, expPass, false)
			if err != nil {
				t.Fatalf("ExportPrivateKey v6: %v", err)
			}
			if hasArmorCRC24Line(string(expPriv)) {
				t.Fatal("exported v6 private key must omit CRC-24")
			}
			parsedExp, err := ParseKeyMaterial(expPriv, SourceImported, false)
			if err != nil || len(parsedExp) != 1 || !parsedExp[0].PassphraseProtected {
				t.Fatalf("ParseKeyMaterial exported v6 failed: %+v err=%v", parsedExp, err)
			}
			if _, err := DecodeRecord(parsedExp[0], expPass); err != nil {
				t.Fatalf("DecodeRecord exported v6 failed: %v", err)
			}

			// 2. Wire-level inspection: PKESK v6 + SEIPDv2 (version 2) + AES-256!
			pubEnt, err := DecodeRecordPublic(*rec)
			if err != nil {
				t.Fatal(err)
			}
			_, signPriv, _, err := SelectSigningKey([]StoredKeyRecord{*rec}, sum.Fingerprint, "", pass, time.Now().UTC())
			if err != nil {
				t.Fatalf("SelectSigningKey v6: %v", err)
			}

			ctArmored, err := EncryptText(ctx, "hello post-quantum world", EncryptOptions{
				Recipients:   []*openpgp.Entity{pubEnt},
				Signer:       ent,
				SignerSubkey: signPriv,
			})
			if err != nil {
				t.Fatalf("EncryptText(%s): %v", tc.preset, err)
			}
			if hasArmorCRC24Line(ctArmored) {
				t.Fatalf("RFC 9580 §6.1: SEIPDv2 armored ciphertext MUST omit CRC-24")
			}
			block, err := armor.Decode(strings.NewReader(ctArmored))
			if err != nil {
				t.Fatalf("armor.Decode SEIPDv2: %v", err)
			}
			pr := packet.NewReader(block.Body)
			sawPKESKv6, sawSEIPDv2AES256 := false, false
		packetLoop:
			for {
				pkt, err := pr.Next()
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatalf("parse encrypted packet stream: %v", err)
				}
				switch p := pkt.(type) {
				case *packet.EncryptedKey:
					if p.Version == 6 {
						sawPKESKv6 = true
					}
				case *packet.SymmetricallyEncrypted:
					if p.Version == 2 && p.Cipher == packet.CipherAES256 && p.Mode == packet.AEADModeOCB {
						sawSEIPDv2AES256 = true
					}
					break packetLoop
				}
			}
			if !sawPKESKv6 || !sawSEIPDv2AES256 {
				t.Fatalf("expected PKESK v6 + SEIPDv2 AES-256 on wire, got pkeskV6=%v seipdv2AES256=%v", sawPKESKv6, sawSEIPDv2AES256)
			}

			// 3. Decrypt text + RFC 9580 §6.1 CRC-24 tolerance (none, valid, wrong, malformed) + boundary checks.
			decOpts := DecryptOptions{
				KeyRing:               openpgp.EntityList{ent},
				VerifyKeyRing:         openpgp.EntityList{pubEnt},
				RequireValidSignature: true,
			}
			validCRC := computeCRC24Line(ctArmored)
			for _, crcCase := range []struct {
				name string
				ct   string
			}{
				{"no_crc", ctArmored},
				{"valid_crc", injectArmorChecksumLine(t, ctArmored, validCRC)},
				{"wrong_crc", injectArmorChecksumLine(t, ctArmored, "=AAAA")},
				{"malformed_crc", injectArmorChecksumLine(t, ctArmored, "=BAD!CRC!LONG")},
			} {
				pt, res, err := DecryptText(ctx, []byte(crcCase.ct), decOpts)
				if err != nil || pt != "hello post-quantum world" || !res.SignatureValid {
					t.Fatalf("CRC case %s failed: pt=%q res=%+v err=%v", crcCase.name, pt, res, err)
				}
			}
			// Trailing garbage after END, non-END after '=', and blank line inside body MUST still fail!
			if _, _, err := DecryptText(ctx, []byte(ctArmored+"\nGARBAGE\n"), decOpts); err == nil {
				t.Fatal("expected trailing garbage after v6 armor END to fail")
			}
			afterCRC := strings.Replace(injectArmorChecksumLine(t, ctArmored, "=AAAA"), "=AAAA\n-----END PGP MESSAGE-----", "=AAAA\nEXTRA\n-----END PGP MESSAGE-----", 1)
			if _, _, err := DecryptText(ctx, []byte(afterCRC), decOpts); err == nil {
				t.Fatal("expected non-END line after CRC line to fail")
			}
			lines := strings.Split(ctArmored, "\n")
			withBlank := strings.Join(append(lines[:4], append([]string{""}, lines[4:]...)...), "\n")
			if _, _, err := DecryptText(ctx, []byte(withBlank), decOpts); err == nil {
				t.Fatal("expected blank line inside v6 armor body to fail")
			}

			// 4. Encrypt/decrypt file (binary & armored, signed & unsigned) + trailing binary garbage rejected.
			tmp := t.TempDir()
			inFile := filepath.Join(tmp, "payload.bin")
			_ = os.WriteFile(inFile, []byte("binary PQC file contents"), 0o600)
			for _, armored := range []bool{false, true} {
				for _, signed := range []bool{false, true} {
					encPath := filepath.Join(tmp, fmt.Sprintf("out_%v_%v.pgp", armored, signed))
					decPath := filepath.Join(tmp, fmt.Sprintf("dec_%v_%v.bin", armored, signed))
					eOpts := EncryptOptions{Recipients: []*openpgp.Entity{pubEnt}, Armor: armored}
					dOpts := DecryptOptions{KeyRing: openpgp.EntityList{ent}}
					if signed {
						eOpts.Signer = ent
						eOpts.SignerSubkey = signPriv
						dOpts.VerifyKeyRing = openpgp.EntityList{pubEnt}
						dOpts.RequireValidSignature = true
					}
					if _, err := EncryptFile(ctx, inFile, encPath, eOpts); err != nil {
						t.Fatalf("EncryptFile(armored=%v,signed=%v): %v", armored, signed, err)
					}
					if _, err := DecryptFileSafe(ctx, encPath, decPath, dOpts); err != nil {
						t.Fatalf("DecryptFileSafe(armored=%v,signed=%v): %v", armored, signed, err)
					}
					got, _ := os.ReadFile(decPath)
					if string(got) != "binary PQC file contents" {
						t.Fatalf("file roundtrip mismatch: %q", string(got))
					}
					if !armored {
						raw, _ := os.ReadFile(encPath)
						garb := filepath.Join(tmp, fmt.Sprintf("garb_%v.gpg", signed))
						_ = os.WriteFile(garb, append(raw, 'Z'), 0o600)
						if _, err := DecryptFileSafe(ctx, garb, filepath.Join(tmp, "should-not-exist"), dOpts); err == nil {
							t.Fatal("expected binary v6 trailing garbage to be rejected")
						}
					}
				}
			}

			// 5. Encrypt/decrypt directory (signed).
			srcDir := filepath.Join(tmp, "srcdir")
			_ = os.MkdirAll(srcDir, 0o700)
			_ = os.WriteFile(filepath.Join(srcDir, "a.txt"), []byte("dir pqc"), 0o600)
			dirEnc := filepath.Join(tmp, "dir.gpg")
			dirOut := filepath.Join(tmp, "dir-out")
			if _, err := EncryptDirectory(ctx, srcDir, dirEnc, EncryptOptions{
				Recipients:   []*openpgp.Entity{pubEnt},
				Signer:       ent,
				SignerSubkey: signPriv,
			}); err != nil {
				t.Fatalf("EncryptDirectory v6: %v", err)
			}
			if _, err := DecryptDirectorySafe(ctx, dirEnc, dirOut, decOpts, true); err != nil {
				t.Fatalf("DecryptDirectorySafe v6: %v", err)
			}
			dirBytes, _ := os.ReadFile(filepath.Join(dirOut, "a.txt"))
			if string(dirBytes) != "dir pqc" {
				t.Fatalf("directory roundtrip mismatch: %q", string(dirBytes))
			}

			// 6. Detached sign & verify (armored without CRC-24 + binary), verify packet hash & version.
			payload := []byte("RFC 9580 detached payload\n")
			kr := openpgp.EntityList{pubEnt}
			for _, armored := range []bool{true, false} {
				sigBytes, err := SignDetached(bytes.NewReader(payload), signPriv, armored)
				if err != nil {
					t.Fatalf("SignDetached(armored=%v): %v", armored, err)
				}
				if armored && hasArmorCRC24Line(string(sigBytes)) {
					t.Fatal("v6 armored detached signature must omit CRC-24")
				}
				var sigReader io.Reader = bytes.NewReader(sigBytes)
				if armored {
					b, err := armor.Decode(sigReader)
					if err != nil {
						t.Fatal(err)
					}
					sigReader = b.Body
				}
				pkt, err := packet.Read(sigReader)
				if err != nil {
					t.Fatal(err)
				}
				s := pkt.(*packet.Signature)
				// go-crypto rejects subpacket 16 (Issuer Key ID) in v6 signatures on parse and derives
				// s.IssuerKeyId in memory from the first 8 bytes of the 32-byte v6 IssuerFingerprint.
				if s.Version != 6 || s.Hash != tc.wantHash || s.IssuerKeyVersion != 6 || len(s.IssuerFingerprint) != 32 || s.IssuerKeyId == nil || *s.IssuerKeyId != signPriv.KeyId {
					t.Fatalf("unexpected v6 detached signature packet: ver=%d hash=%s issuerVer=%d kid=%v wantKid=%x fprLen=%d", s.Version, s.Hash, s.IssuerKeyVersion, s.IssuerKeyId, signPriv.KeyId, len(s.IssuerFingerprint))
				}
				vr, err := VerifyDetached(bytes.NewReader(payload), bytes.NewReader(sigBytes), kr)
				if err != nil || !vr.Valid || vr.Status != "OK" {
					t.Fatalf("VerifyDetached(armored=%v) failed: %+v err=%v", armored, vr, err)
				}
			}

			// 7. Cleartext sign (NO Hash: header, NO CRC-24) & verify.
			clr, err := SignCleartext(payload, signPriv)
			if err != nil {
				t.Fatalf("SignCleartext v6: %v", err)
			}
			if bytes.Contains(clr, []byte("\nHash:")) {
				t.Fatalf("RFC 9580 §6.2.2.3: v6 cleartext signature MUST omit Hash header, got:\n%s", string(clr))
			}
			if hasArmorCRC24Line(string(clr)) {
				t.Fatalf("RFC 9580 §6.1: v6 cleartext signature MUST omit CRC-24")
			}
			vClr, err := VerifyCleartext(clr, kr)
			if err != nil || !vClr.Valid || vClr.Status != "OK" {
				t.Fatalf("VerifyCleartext v6 failed: %+v err=%v", vClr, err)
			}

			// 8. Rotate signing subkey, rotate encryption subkey, revoke subkey, reject cross-version rotation.
			if _, _, err := RotateSigningSubkey(*rec, PresetEd25519, DefaultSubkeyLifetime, pass); err == nil {
				t.Fatal("expected cross-version v6<-v4 signing rotation to fail")
			}
			if _, _, err := RotateEncryptionSubkey(*rec, PresetRSA3072, DefaultSubkeyLifetime, pass); err == nil {
				t.Fatal("expected cross-version v6<-v4 encryption rotation to fail")
			}
			rotSign, rotSignSum, err := RotateSigningSubkey(*rec, "", DefaultSubkeyLifetime, pass)
			if err != nil {
				t.Fatalf("RotateSigningSubkey v6: %v", err)
			}
			if len(rotSignSum.Subkeys) != len(sum.Subkeys)+1 {
				t.Fatalf("expected signing subkey count to increment")
			}
			rotEnc, rotEncSum, err := RotateEncryptionSubkey(*rotSign, tc.preset, DefaultSubkeyLifetime, pass)
			if err != nil {
				t.Fatalf("RotateEncryptionSubkey v6: %v", err)
			}
			if len(rotEncSum.Subkeys) != len(rotSignSum.Subkeys)+1 {
				t.Fatalf("expected encryption subkey count to increment")
			}
			revTarget := rotEncSum.Subkeys[len(rotEncSum.Subkeys)-1].Fingerprint
			_, revSum, err := RevokeSubkey(*rotEnc, revTarget, "retired", "rotated out", pass)
			if err != nil {
				t.Fatalf("RevokeSubkey v6: %v", err)
			}
			if revSum.Subkeys[len(revSum.Subkeys)-1].Status != "revoked" {
				t.Fatalf("expected revoked subkey status, got %s", revSum.Subkeys[len(revSum.Subkeys)-1].Status)
			}
		})
	}
}

func TestPQCAntiDowngradeAndImportedV4HybridSubkey(t *testing.T) {
	ctx := context.Background()
	v4Rec, _, err := GenerateKey(GenerateOptions{Name: "Classic", Email: "classic@example.com", Preset: PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	pqcRec, _, err := GenerateKey(GenerateOptions{Name: "PQ", Email: "pq@example.com", Preset: PresetPQCHybrid})
	if err != nil {
		t.Fatal(err)
	}
	v4Ent, err := DecodeRecordPublic(*v4Rec)
	if err != nil {
		t.Fatal(err)
	}
	pqcEnt, err := DecodeRecordPublic(*pqcRec)
	if err != nil {
		t.Fatal(err)
	}

	// Mixing v4 classical + v6 PQC recipients MUST fail closed.
	if _, err := EncryptText(ctx, "do not downgrade", EncryptOptions{
		Recipients: []*openpgp.Entity{v4Ent, pqcEnt},
	}); err == nil {
		t.Fatal("expected mixed v4 + PQC recipients to be rejected fail-closed")
	}

	// Cross-version rotation v4<-v6 MUST fail closed.
	if _, _, err := RotateSigningSubkey(*v4Rec, PresetPQCHybrid, DefaultSubkeyLifetime, ""); err == nil {
		t.Fatal("expected cross-version v4<-v6 signing rotation to fail")
	}

	// Imported v4 primary key with ML-KEM-768+X25519 encryption subkey (RFC 9980):
	// recognized as PostQuantum=true on KeySummary, KeyVersion=4; rejected if SEIPDv2=false,
	// accepted with SEIPDv2 if SEIPDv2=true.
	now := time.Now().UTC().Truncate(time.Second)
	v4Created := now.Add(-2 * time.Second)
	mlkemCreated := now.Add(-1 * time.Second)
	v4Cfg, err := keyConfigForPreset(PresetEd25519, DefaultPrimaryLifetime, v4Created)
	if err != nil {
		t.Fatal(err)
	}
	v4Hybrid, err := openpgp.NewEntity("V4Hybrid", "", "v4hybrid@example.com", v4Cfg)
	if err != nil {
		t.Fatal(err)
	}
	mlkemCfg := &packet.Config{
		Algorithm:       packet.PubKeyAlgoMlkem768X25519,
		DefaultHash:     crypto.SHA256,
		DefaultCipher:   packet.CipherAES256,
		V6Keys:          false,
		KeyLifetimeSecs: uint32(DefaultSubkeyLifetime / time.Second),
		Time:            func() time.Time { return mlkemCreated },
	}
	if err := v4Hybrid.AddEncryptionSubkey(mlkemCfg); err != nil {
		t.Fatalf("AddEncryptionSubkey(ML-KEM-768+X25519 on v4): %v", err)
	}
	armored, err := SerializeEntityArmored(v4Hybrid, false)
	if err != nil {
		t.Fatal(err)
	}
	imported, err := ParseKeyMaterial([]byte(armored), SourceImported, true)
	if err != nil || len(imported) != 1 {
		t.Fatalf("ParseKeyMaterial(v4+MLKEM): %v", err)
	}
	impEnt, err := DecodeRecordPublic(imported[0])
	if err != nil {
		t.Fatal(err)
	}
	sum := SummarizeEntity(impEnt, imported[0], now, DefaultExpiryWarnDays)
	if sum.KeyVersion != 4 || !sum.PostQuantum {
		t.Fatalf("expected imported v4+MLKEM to have KeyVersion=4 and PostQuantum=true, got %+v", sum)
	}
	if encKey, ok := impEnt.EncryptionKey(now); !ok || !encKey.PublicKey.IsPQ() {
		t.Fatalf("expected EncryptionKey(now) to select ML-KEM-768+X25519 subkey, ok=%v algo=%v", ok, encKey.PublicKey)
	}
	// Verify primary key itself is NOT marked PQ while the ML-KEM subkey IS marked PQ.
	if IsPostQuantumAlgorithm(impEnt.PrimaryKey.PubKeyAlgo) {
		t.Fatal("v4 primary should not be PQ")
	}
	if !sum.Subkeys[len(sum.Subkeys)-1].PostQuantum {
		t.Fatal("expected ML-KEM subkey PostQuantum=true")
	}
	// Without SEIPDv2 advertisement on primary self-sig, EncryptStream refuses PQ without SEIPDv2!
	selfSig, _ := impEnt.PrimarySelfSignature()
	if selfSig == nil {
		t.Fatal("expected v4 self-signature")
	}
	selfSig.SEIPDv2 = false
	if _, err := EncryptText(ctx, "should fail", EncryptOptions{
		Recipients: []*openpgp.Entity{impEnt},
	}); err == nil {
		t.Fatal("expected PQ encryption to recipient without SEIPDv2 to fail closed")
	}
	// Confirm hex encoding of fingerprint is valid 40-char v4.
	if _, err := hex.DecodeString(sum.Fingerprint); err != nil || len(sum.Fingerprint) != 40 {
		t.Fatalf("expected 40-char hex v4 fingerprint, got %q", sum.Fingerprint)
	}
}
