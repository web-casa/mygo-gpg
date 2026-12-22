package pgp

import (
	"bytes"
	"context"
	"crypto"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

func TestGenerateRotateRevokeAndCrossVerifyGPGV(t *testing.T) {
	for _, preset := range []KeyPreset{PresetEd25519, PresetRSA3072} {
		t.Run(string(preset), func(t *testing.T) {
			rec, sum, err := GenerateKey(GenerateOptions{
				Name:   "Test Signer",
				Email:  "signer@example.com",
				Preset: preset,
			})
			if err != nil {
				t.Fatalf("GenerateKey(%s) failed: %v", preset, err)
			}
			if !rec.HasSecret || rec.RevocationCert == "" || len(sum.Subkeys) < 2 {
				t.Fatalf("unexpected generated key summary: %+v", sum)
			}

			// Private export without passphrase must fail unless explicitly forced.
			if _, err := ExportPrivateKey(*rec, "", "", false); err == nil {
				t.Fatalf("expected private export without passphrase to be rejected")
			}
			encPriv, err := ExportPrivateKey(*rec, "", "ExportPass#2026", false)
			if err != nil || !bytes.Contains(encPriv, []byte("BEGIN PGP PRIVATE KEY BLOCK")) {
				t.Fatalf("passphrase-protected private export failed: %v", err)
			}

			// Select signing subkey and create detached & cleartext signatures.
			_, priv, _, err := SelectSigningKey([]StoredKeyRecord{*rec}, rec.Fingerprint, "", "", time.Now().UTC())
			if err != nil {
				t.Fatalf("SelectSigningKey failed: %v", err)
			}
			payload := []byte("hello pure go OpenPGP v4 signing\nline 2\n")
			detSig, err := SignDetached(bytes.NewReader(payload), priv, true)
			if err != nil {
				t.Fatalf("SignDetached failed: %v", err)
			}
			clearSig, err := SignCleartext(payload, priv)
			if err != nil {
				t.Fatalf("SignCleartext failed: %v", err)
			}

			kr, err := BuildPublicKeyRing([]StoredKeyRecord{*rec})
			if err != nil {
				t.Fatal(err)
			}
			vDet, err := VerifyDetached(bytes.NewReader(payload), bytes.NewReader(detSig), kr)
			if err != nil || !vDet.Valid {
				t.Fatalf("VerifyDetached failed: %+v err=%v", vDet, err)
			}
			vClr, err := VerifyCleartext(clearSig, kr)
			if err != nil || !vClr.Valid {
				t.Fatalf("VerifyCleartext failed: %+v err=%v", vClr, err)
			}
			// Regression Pi P1-1: Unsigned prefix or trailing content must be rejected!
			prefixed := append([]byte("UNSIGNED SMUGGLED PREFIX\n"), clearSig...)
			if vPref, err := VerifyCleartext(prefixed, kr); err != nil || vPref.Valid {
				t.Fatalf("expected VerifyCleartext to reject unsigned prefix, got %+v err=%v", vPref, err)
			}
			suffixed := append(append([]byte(nil), clearSig...), []byte("\nUNSIGNED TRAILING\n")...)
			if vSuff, err := VerifyCleartext(suffixed, kr); err != nil || vSuff.Valid {
				t.Fatalf("expected VerifyCleartext to reject unsigned suffix, got %+v err=%v", vSuff, err)
			}

			// Cross-verify against real host gpgv if installed!
			if gpgvPath, err := exec.LookPath("gpgv"); err == nil {
				tmp := t.TempDir()
				binPub, err := ExportPublicKey(*rec, false)
				if err != nil {
					t.Fatal(err)
				}
				krPath := filepath.Join(tmp, "pub.gpg")
				dataPath := filepath.Join(tmp, "data.txt")
				sigPath := filepath.Join(tmp, "data.txt.asc")
				clrPath := filepath.Join(tmp, "clear.asc")
				_ = os.WriteFile(krPath, binPub, 0o600)
				_ = os.WriteFile(dataPath, payload, 0o600)
				_ = os.WriteFile(sigPath, detSig, 0o600)
				_ = os.WriteFile(clrPath, clearSig, 0o600)

				// Run gpgv with cmd.Dir = tmp and relative paths so MSYS2/Git-for-Windows gpgv.exe
				// does not misinterpret Windows drive letters (C:\...) as a key resource URL scheme.
				cmd := exec.Command(gpgvPath, "--keyring", "./pub.gpg", "data.txt.asc", "data.txt")
				cmd.Dir = tmp
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("real gpgv failed on %s detached sig: %v\n%s", preset, err, string(out))
				}
				cmd2 := exec.Command(gpgvPath, "--keyring", "./pub.gpg", "clear.asc")
				cmd2.Dir = tmp
				if out, err := cmd2.CombinedOutput(); err != nil {
					t.Fatalf("real gpgv failed on %s cleartext sig: %v\n%s", preset, err, string(out))
				}
			}

			// Rotate signing subkey and revoke old signing subkey.
			rotated, rotSum, err := RotateSigningSubkey(*rec, preset, 365*24*time.Hour, "")
			if err != nil {
				t.Fatalf("RotateSigningSubkey failed: %v", err)
			}
			if len(rotSum.Subkeys) != len(sum.Subkeys)+1 {
				t.Fatalf("expected subkey count to grow by 1, got %d", len(rotSum.Subkeys))
			}
			oldSignFpr := FingerprintHex(&priv.PublicKey)
			revoked, revSum, err := RevokeSubkey(*rotated, oldSignFpr, "superseded", "rotated key", "")
			if err != nil {
				t.Fatalf("RevokeSubkey failed: %v", err)
			}
			foundRevoked := false
			for _, sk := range revSum.Subkeys {
				if sk.Fingerprint == oldSignFpr && sk.Status == "revoked" {
					foundRevoked = true
				}
			}
			if !foundRevoked {
				t.Fatalf("expected old subkey %s to be marked revoked", oldSignFpr)
			}
			// Verifying signature made by revoked subkey must report REVOKED!
			krRev, _ := BuildPublicKeyRing([]StoredKeyRecord{*revoked})
			vAfterRev, err := VerifyDetached(bytes.NewReader(payload), bytes.NewReader(detSig), krRev)
			if err != nil || vAfterRev.Valid || vAfterRev.Status != "REVOKED" {
				t.Fatalf("expected REVOKED status after subkey revocation, got %+v err=%v", vAfterRev, err)
			}
		})
	}
}

func TestEncryptDecryptFileStagingAndDirectory(t *testing.T) {
	rec, _, err := GenerateKey(GenerateOptions{Name: "Alice", Email: "alice@example.com", Preset: PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	ent, err := DecodeRecord(*rec, "")
	if err != nil {
		t.Fatal(err)
	}

	tmp := t.TempDir()
	inFile := filepath.Join(tmp, "plain.bin")
	encFile := filepath.Join(tmp, "plain.bin.gpg")
	decFile := filepath.Join(tmp, "restored.bin")
	content := bytes.Repeat([]byte("mygo-gpg-stream-check-"), 4096)
	if err := os.WriteFile(inFile, content, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := EncryptFile(context.Background(), inFile, encFile, EncryptOptions{
		Recipients: []*openpgp.Entity{ent},
		Signer:     ent,
		Compress:   true,
	}); err != nil {
		t.Fatalf("EncryptFile failed: %v", err)
	}
	res, err := DecryptFileSafe(context.Background(), encFile, decFile, DecryptOptions{KeyRing: openpgp.EntityList{ent}})
	if err != nil || !res.IsSigned || !res.SignatureValid {
		t.Fatalf("DecryptFileSafe failed: res=%+v err=%v", res, err)
	}
	got, _ := os.ReadFile(decFile)
	if !bytes.Equal(got, content) {
		t.Fatalf("decrypted file content mismatch")
	}

	// Staging safety: corrupt ciphertext tail (MDC) and verify target output is NEVER created.
	rawEnc, _ := os.ReadFile(encFile)
	rawEnc[len(rawEnc)-5] ^= 0xff
	tamperedEnc := filepath.Join(tmp, "tampered.gpg")
	_ = os.WriteFile(tamperedEnc, rawEnc, 0o600)
	untouchedOut := filepath.Join(tmp, "should-not-exist.bin")
	if _, err := DecryptFileSafe(context.Background(), tamperedEnc, untouchedOut, DecryptOptions{KeyRing: openpgp.EntityList{ent}}); err == nil {
		t.Fatalf("expected tampered ciphertext to fail MDC authentication")
	}
	if _, statErr := os.Stat(untouchedOut); !os.IsNotExist(statErr) {
		t.Fatalf("unauthenticated output file must never be exposed at target path")
	}

	// Directory encrypt & decrypt roundtrip.
	srcDir := filepath.Join(tmp, "folder")
	_ = os.MkdirAll(filepath.Join(srcDir, "sub"), 0o700)
	_ = os.WriteFile(filepath.Join(srcDir, "sub", "note.txt"), []byte("folder-secret"), 0o600)
	dirEnc := filepath.Join(tmp, "folder.tar.gz.gpg")
	if _, err := EncryptDirectory(context.Background(), srcDir, dirEnc, EncryptOptions{
		Recipients: []*openpgp.Entity{ent},
		Signer:     ent,
	}); err != nil {
		t.Fatalf("EncryptDirectory failed: %v", err)
	}
	extractDir := filepath.Join(tmp, "extracted")
	dRes, err := DecryptDirectorySafe(context.Background(), dirEnc, extractDir, DecryptOptions{KeyRing: openpgp.EntityList{ent}, VerifyKeyRing: openpgp.EntityList{ent}}, true)
	if err != nil || !dRes.SignatureValid {
		t.Fatalf("DecryptDirectorySafe failed: res=%+v err=%v", dRes, err)
	}
	noteBytes, err := os.ReadFile(filepath.Join(extractDir, "sub", "note.txt"))
	if err != nil || string(noteBytes) != "folder-secret" {
		t.Fatalf("extracted folder content mismatch: %q err=%v", string(noteBytes), err)
	}
}

func TestSSRFBlockedIPs(t *testing.T) {
	blocked := []string{"127.0.0.1", "0.1.2.3", "10.0.0.1", "100.100.100.200", "172.16.5.1", "192.168.1.10", "169.254.169.254", "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1", "64:ff9b::1"}
	for _, s := range blocked {
		if !isBlockedIP(net.ParseIP(s)) {
			t.Fatalf("expected IP %s to be blocked by SSRF filter", s)
		}
	}
	if isBlockedIP(net.ParseIP("93.184.216.34")) {
		t.Fatalf("public IP should not be blocked")
	}
	sanitized := SanitizeUIDDisplay("Alice \x1b[31mEvil\x1b]52;c;YmFk\x07\u202e\x00\n<a@b.com>")
	if strings.Contains(sanitized, "\x1b") || strings.Contains(sanitized, "YmFk") || strings.Contains(sanitized, "\u202e") {
		t.Fatalf("SanitizeUIDDisplay failed to strip ANSI CSI/OSC or BiDi RLO: %q", sanitized)
	}
}

func TestDecryptDirectoryUnsignedBypassRegression(t *testing.T) {
	rec, _, err := GenerateKey(GenerateOptions{Name: "Dir User", Email: "dir@example.com", Preset: PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	ent, err := DecodeRecord(*rec, "")
	if err != nil {
		t.Fatal(err)
	}

	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "secret.txt"), []byte("top-secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Unsigned encrypted directory archive.
	unsignedEnc := filepath.Join(tmp, "unsigned.tar.gz.gpg")
	if _, err := EncryptDirectory(context.Background(), srcDir, unsignedEnc, EncryptOptions{
		Recipients: []*openpgp.Entity{ent},
	}); err != nil {
		t.Fatalf("EncryptDirectory(unsigned) failed: %v", err)
	}

	// Unsigned archive MUST be rejected when requireValidSig=true and targetDir must NOT be created.
	rejectedDir := filepath.Join(tmp, "out-rejected")
	if _, err := DecryptDirectorySafe(context.Background(), unsignedEnc, rejectedDir, DecryptOptions{KeyRing: openpgp.EntityList{ent}, VerifyKeyRing: openpgp.EntityList{ent}}, true); err == nil {
		t.Fatalf("BUG-001: expected unsigned directory archive to be rejected when requireValidSig=true")
	}
	if _, statErr := os.Stat(rejectedDir); !os.IsNotExist(statErr) {
		t.Fatalf("BUG-001: targetDir must not be created when unsigned archive is rejected")
	}

	// Unsigned archive MUST succeed when requireValidSig=false.
	allowedDir := filepath.Join(tmp, "out-allowed")
	if res, err := DecryptDirectorySafe(context.Background(), unsignedEnc, allowedDir, DecryptOptions{KeyRing: openpgp.EntityList{ent}}, false); err != nil || res.IsSigned {
		t.Fatalf("expected unsigned directory archive to succeed when requireValidSig=false, got res=%+v err=%v", res, err)
	}

	// Validly signed archive MUST succeed when requireValidSig=true.
	signedEnc := filepath.Join(tmp, "signed.tar.gz.gpg")
	if _, err := EncryptDirectory(context.Background(), srcDir, signedEnc, EncryptOptions{
		Recipients: []*openpgp.Entity{ent},
		Signer:     ent,
	}); err != nil {
		t.Fatalf("EncryptDirectory(signed) failed: %v", err)
	}
	signedDir := filepath.Join(tmp, "out-signed")
	if res, err := DecryptDirectorySafe(context.Background(), signedEnc, signedDir, DecryptOptions{KeyRing: openpgp.EntityList{ent}, VerifyKeyRing: openpgp.EntityList{ent}}, true); err != nil || !res.SignatureValid {
		t.Fatalf("expected validly signed directory archive to succeed, got res=%+v err=%v", res, err)
	}
}

func TestSignatureSemanticsRevokedSubkeyAndExpiredSignatures(t *testing.T) {
	// 1. Encrypted file signed by a signing subkey that is subsequently revoked.
	rec, _, err := GenerateKey(GenerateOptions{Name: "Subkey Test", Email: "sub@example.com", Preset: PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	ent, err := DecodeRecord(*rec, "")
	if err != nil {
		t.Fatal(err)
	}
	_, signPriv, _, err := SelectSigningKey([]StoredKeyRecord{*rec}, rec.Fingerprint, "", "", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	oldSignFpr := FingerprintHex(&signPriv.PublicKey)

	tmp := t.TempDir()
	inFile := filepath.Join(tmp, "msg.txt")
	encFile := filepath.Join(tmp, "msg.txt.gpg")
	_ = os.WriteFile(inFile, []byte("signed-by-soon-revoked-subkey"), 0o600)
	if _, err := EncryptFile(context.Background(), inFile, encFile, EncryptOptions{
		Recipients: []*openpgp.Entity{ent},
		Signer:     ent,
	}); err != nil {
		t.Fatalf("EncryptFile failed: %v", err)
	}

	// Revoke the signing subkey and decrypt with the updated entity in the keyring.
	revRec, _, err := RevokeSubkey(*rec, oldSignFpr, "compromised", "test subkey revocation", "")
	if err != nil {
		t.Fatalf("RevokeSubkey failed: %v", err)
	}
	revEnt, err := DecodeRecord(*revRec, "")
	if err != nil {
		t.Fatal(err)
	}
	decFile := filepath.Join(tmp, "msg.dec")
	dRes, err := DecryptFileSafe(context.Background(), encFile, decFile, DecryptOptions{KeyRing: openpgp.EntityList{revEnt}})
	if err != nil {
		t.Fatalf("DecryptFileSafe unexpectedly failed hard without RequireValidSignature: %v", err)
	}
	if dRes.SignatureValid || !strings.Contains(strings.ToLower(dRes.SignatureError), "revoked") {
		t.Fatalf("BUG-002: expected revoked signing subkey to yield SignatureValid=false (revoked), got %+v", dRes)
	}

	// 2. Detached & cleartext signatures with expired SigLifetimeSecs -> Status == EXPIRED & Valid == false.
	past := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
	lifetime := uint32(60) // expired nearly 2 hours ago
	payload := []byte("expired signature test\n")
	cfg := signingPacketConfig(&signPriv.PublicKey, past)

	hDet := crypto.SHA256.New()
	_, _ = hDet.Write(payload)
	expDetSig := &packet.Signature{
		SigType:           packet.SigTypeBinary,
		PubKeyAlgo:        signPriv.PubKeyAlgo,
		Hash:              crypto.SHA256,
		CreationTime:      past,
		SigLifetimeSecs:   &lifetime,
		IssuerKeyId:       &signPriv.KeyId,
		IssuerFingerprint: signPriv.Fingerprint,
	}
	if err := expDetSig.Sign(hDet, signPriv, cfg); err != nil {
		t.Fatal(err)
	}
	var detBuf bytes.Buffer
	aw, err := armor.Encode(&detBuf, openpgp.SignatureType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := expDetSig.Serialize(aw); err != nil {
		t.Fatal(err)
	}
	_ = aw.Close()

	kr, err := BuildPublicKeyRing([]StoredKeyRecord{*rec})
	if err != nil {
		t.Fatal(err)
	}
	vDet, err := VerifyDetached(bytes.NewReader(payload), bytes.NewReader(detBuf.Bytes()), kr)
	if err != nil || vDet.Valid || vDet.Status != "EXPIRED" {
		t.Fatalf("BUG-002: expected detached expired signature to return EXPIRED, got %+v err=%v", vDet, err)
	}

	// Cleartext signature with expired SigLifetimeSecs.
	hClr := crypto.SHA256.New()
	norm := bytes.ReplaceAll(payload, []byte("\r\n"), []byte("\n"))
	lines := bytes.Split(norm, []byte("\n"))
	var clrBuf bytes.Buffer
	clrBuf.WriteString("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n")
	for i, line := range lines {
		if i > 0 {
			_, _ = hClr.Write([]byte("\r\n"))
		}
		_, _ = hClr.Write(bytes.TrimRight(line, " \t"))
		clrBuf.Write(line)
		clrBuf.WriteByte('\n')
	}
	expClrSig := &packet.Signature{
		Version:           signPriv.Version,
		SigType:           packet.SigTypeText,
		PubKeyAlgo:        signPriv.PubKeyAlgo,
		Hash:              crypto.SHA256,
		CreationTime:      past,
		SigLifetimeSecs:   &lifetime,
		IssuerKeyId:       &signPriv.KeyId,
		IssuerKeyVersion:  uint8(signPriv.Version),
		IssuerFingerprint: signPriv.Fingerprint,
	}
	if err := expClrSig.Sign(hClr, signPriv, cfg); err != nil {
		t.Fatal(err)
	}
	aw2, err := armor.Encode(&clrBuf, openpgp.SignatureType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := expClrSig.Serialize(aw2); err != nil {
		t.Fatal(err)
	}
	_ = aw2.Close()
	clrBuf.WriteByte('\n')

	vClr, err := VerifyCleartext(clrBuf.Bytes(), kr)
	if err != nil || vClr.Valid || vClr.Status != "EXPIRED" {
		t.Fatalf("BUG-002: expected cleartext expired signature to return EXPIRED, got %+v err=%v", vClr, err)
	}
}

func makeCleartextWithCustomSig(t *testing.T, payload []byte, signer *packet.PrivateKey, creation time.Time, lifetimeSecs *uint32, hashAlgo crypto.Hash) []byte {
	t.Helper()
	norm := bytes.ReplaceAll(payload, []byte("\r\n"), []byte("\n"))
	lines := bytes.Split(norm, []byte("\n"))
	h := hashAlgo.New()
	var buf bytes.Buffer
	hashName := strings.ToUpper(strings.ReplaceAll(hashAlgo.String(), "-", ""))
	buf.WriteString("-----BEGIN PGP SIGNED MESSAGE-----\nHash: " + hashName + "\n\n")
	for i, line := range lines {
		if i > 0 {
			_, _ = h.Write([]byte("\r\n"))
		}
		_, _ = h.Write(bytes.TrimRight(line, " \t"))
		if bytes.HasPrefix(line, []byte("-")) {
			buf.WriteString("- ")
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	sig := &packet.Signature{
		Version:           signer.Version,
		SigType:           packet.SigTypeText,
		PubKeyAlgo:        signer.PubKeyAlgo,
		Hash:              hashAlgo,
		CreationTime:      creation,
		SigLifetimeSecs:   lifetimeSecs,
		IssuerKeyId:       &signer.KeyId,
		IssuerKeyVersion:  uint8(signer.Version),
		IssuerFingerprint: signer.Fingerprint,
	}
	if err := sig.Sign(h, signer, signingPacketConfig(&signer.PublicKey, creation)); err != nil {
		t.Fatal(err)
	}
	aw, err := armor.Encode(&buf, openpgp.SignatureType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := sig.Serialize(aw); err != nil {
		t.Fatal(err)
	}
	_ = aw.Close()
	buf.WriteByte('\n')
	return buf.Bytes()
}

func TestSignatureSemanticsFullMatrix(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	past := now.Add(-48 * time.Hour)
	payload := []byte("matrix signature semantics payload\n")

	// Helper to encrypt a file & directory signed by a given entity.
	encryptBoth := func(t *testing.T, recipient, signer *openpgp.Entity) (encFile, encDir string) {
		t.Helper()
		tmp := t.TempDir()
		inFile := filepath.Join(tmp, "in.bin")
		_ = os.WriteFile(inFile, payload, 0o600)
		encFile = filepath.Join(tmp, "in.bin.gpg")
		if _, err := EncryptFile(context.Background(), inFile, encFile, EncryptOptions{
			Recipients: []*openpgp.Entity{recipient},
			Signer:     signer,
		}); err != nil {
			t.Fatalf("EncryptFile: %v", err)
		}
		srcDir := filepath.Join(tmp, "dir")
		_ = os.MkdirAll(srcDir, 0o700)
		_ = os.WriteFile(filepath.Join(srcDir, "a.txt"), payload, 0o600)
		encDir = filepath.Join(tmp, "dir.tar.gz.gpg")
		if _, err := EncryptDirectory(context.Background(), srcDir, encDir, EncryptOptions{
			Recipients: []*openpgp.Entity{recipient},
			Signer:     signer,
		}); err != nil {
			t.Fatalf("EncryptDirectory: %v", err)
		}
		return encFile, encDir
	}

	// Subtest 1: Subkey lacking FlagSign (e.g., encryption subkey used directly in validateSignatureSemantics).
	t.Run("subkey_lacking_flagsign", func(t *testing.T) {
		rec, _, err := GenerateKey(GenerateOptions{Name: "NoSignSub", Email: "nosign@example.com", Preset: PresetEd25519})
		if err != nil {
			t.Fatal(err)
		}
		ent, err := DecodeRecord(*rec, "")
		if err != nil {
			t.Fatal(err)
		}
		var encSub *openpgp.Subkey
		for i := range ent.Subkeys {
			if ent.Subkeys[i].Sig != nil && !ent.Subkeys[i].Sig.FlagSign {
				encSub = &ent.Subkeys[i]
				break
			}
		}
		if encSub == nil {
			t.Fatal("missing encryption-only subkey")
		}
		// Craft a signature issued by the non-signing subkey's fingerprint.
		sig := &packet.Signature{
			CreationTime:      now,
			IssuerKeyId:       &encSub.PublicKey.KeyId,
			IssuerFingerprint: encSub.PublicKey.Fingerprint,
		}
		st, reason := validateSignatureSemantics(sig, ent, encSub.PublicKey, now)
		if st != "FAILED" || !strings.Contains(strings.ToLower(reason), "signing capability") {
			t.Fatalf("expected FAILED for non-signing subkey, got status=%s reason=%q", st, reason)
		}
	})

	// Subtest 2: Expired signing subkey (while primary is still valid).
	t.Run("expired_subkey", func(t *testing.T) {
		primaryCfg, err := keyConfigForPreset(PresetEd25519, 365*24*time.Hour, past)
		if err != nil {
			t.Fatal(err)
		}
		ent, err := openpgp.NewEntity("ExpSub", "", "expsub@example.com", primaryCfg)
		if err != nil {
			t.Fatal(err)
		}
		subCfg, _ := keyConfigForPreset(PresetEd25519, 3600*time.Second, past) // expired ~47h ago
		if err := ent.AddSigningSubkey(subCfg); err != nil {
			t.Fatal(err)
		}
		var signSub *packet.PrivateKey
		for _, sk := range ent.Subkeys {
			if sk.Sig != nil && sk.Sig.FlagSign {
				signSub = sk.PrivateKey
				break
			}
		}
		kr := openpgp.EntityList{ent}
		// Detached
		detSig, err := SignDetached(bytes.NewReader(payload), signSub, true)
		if err != nil {
			t.Fatal(err)
		}
		vDet, err := VerifyDetached(bytes.NewReader(payload), bytes.NewReader(detSig), kr)
		if err != nil || vDet.Valid || vDet.Status != "EXPIRED" {
			t.Fatalf("expected EXPIRED detached sig for expired subkey, got %+v err=%v", vDet, err)
		}
		// Cleartext
		clrSig, err := SignCleartext(payload, signSub)
		if err != nil {
			t.Fatal(err)
		}
		vClr, err := VerifyCleartext(clrSig, kr)
		if err != nil || vClr.Valid || vClr.Status != "EXPIRED" {
			t.Fatalf("expected EXPIRED clearsign for expired subkey, got %+v err=%v", vClr, err)
		}
		// Semantics check directly
		st, _ := validateSignatureSemantics(nil, ent, &signSub.PublicKey, now)
		if st != "EXPIRED" {
			t.Fatalf("expected EXPIRED from validateSignatureSemantics, got %s", st)
		}
		// Decrypt file & directory using fresh recipient + expired signer entity
		recipRec, _, _ := GenerateKey(GenerateOptions{Name: "Recip", Email: "recip@example.com", Preset: PresetEd25519})
		recipEnt, _ := DecodeRecord(*recipRec, "")
		encFile, encDir := encryptBoth(t, recipEnt, ent)
		tmp := t.TempDir()
		outFile := filepath.Join(tmp, "out.bin")
		// Note: openpgp.Encrypt may skip expired signing subkey or sign with primary; check semantics if signed.
		dRes, err := DecryptFileSafe(context.Background(), encFile, outFile, DecryptOptions{
			KeyRing:               openpgp.EntityList{recipEnt},
			VerifyKeyRing:         kr,
			RequireValidSignature: false,
		})
		if err == nil && dRes.IsSigned && dRes.SignatureValid && dRes.SignerFpr == FingerprintHex(&signSub.PublicKey) {
			t.Fatalf("expected expired signing subkey %s not to verify as valid: %+v", FingerprintHex(&signSub.PublicKey), dRes)
		}
		_ = encDir
	})

	// Subtest 3: Revoked signing subkey across file decrypt (req=true/false), dir decrypt (req=true/false), detached, clearsign.
	t.Run("revoked_subkey", func(t *testing.T) {
		rec, _, err := GenerateKey(GenerateOptions{Name: "RevSub", Email: "revsub@example.com", Preset: PresetEd25519})
		if err != nil {
			t.Fatal(err)
		}
		ent, _ := DecodeRecord(*rec, "")
		curNow := time.Now().UTC()
		_, priv, _, err := SelectSigningKey([]StoredKeyRecord{*rec}, rec.Fingerprint, "", "", curNow)
		if err != nil {
			t.Fatal(err)
		}
		signFpr := FingerprintHex(&priv.PublicKey)
		detSig, _ := SignDetached(bytes.NewReader(payload), priv, true)
		clrSig, _ := SignCleartext(payload, priv)
		encFile, encDir := encryptBoth(t, ent, ent)

		revRec, _, err := RevokeSubkey(*rec, signFpr, "compromised", "revoked in matrix test", "")
		if err != nil {
			t.Fatal(err)
		}
		revEnt, _ := DecodeRecord(*revRec, "")
		revKR := openpgp.EntityList{revEnt}

		if vDet, err := VerifyDetached(bytes.NewReader(payload), bytes.NewReader(detSig), revKR); err != nil || vDet.Valid || vDet.Status != "REVOKED" {
			t.Fatalf("expected REVOKED detached, got %+v err=%v", vDet, err)
		}
		if vClr, err := VerifyCleartext(clrSig, revKR); err != nil || vClr.Valid || vClr.Status != "REVOKED" {
			t.Fatalf("expected REVOKED clearsign, got %+v err=%v", vClr, err)
		}

		tmp := t.TempDir()
		// File decrypt require=false -> succeeds with SignatureValid=false
		resF, err := DecryptFileSafe(context.Background(), encFile, filepath.Join(tmp, "f1"), DecryptOptions{KeyRing: revKR, RequireValidSignature: false})
		if err != nil || resF.SignatureValid || !strings.Contains(strings.ToLower(resF.SignatureError), "revoked") {
			t.Fatalf("file decrypt req=false unexpected: %+v err=%v", resF, err)
		}
		// File decrypt require=true -> fails & leaves no output
		reqOut := filepath.Join(tmp, "f2")
		if _, err := DecryptFileSafe(context.Background(), encFile, reqOut, DecryptOptions{KeyRing: revKR, VerifyKeyRing: revKR, RequireValidSignature: true}); err == nil {
			t.Fatalf("expected file decrypt req=true to fail for revoked subkey")
		}
		if _, err := os.Stat(reqOut); !os.IsNotExist(err) {
			t.Fatalf("rejected file decrypt must not create output")
		}
		// Dir decrypt require=false & true -> BOTH refuse invalid signature on signed archive!
		for _, req := range []bool{false, true} {
			dOut := filepath.Join(tmp, "dir-"+map[bool]string{true: "req", false: "opt"}[req])
			var vkr openpgp.EntityList
			if req {
				vkr = revKR
			}
			if _, err := DecryptDirectorySafe(context.Background(), encDir, dOut, DecryptOptions{KeyRing: revKR, VerifyKeyRing: vkr}, req); err == nil {
				t.Fatalf("expected dir decrypt req=%v to refuse revoked subkey signature", req)
			}
			if _, err := os.Stat(dOut); !os.IsNotExist(err) {
				t.Fatalf("rejected dir decrypt must not create targetDir")
			}
		}
	})

	// Subtest 4: Revoked primary key.
	t.Run("revoked_primary", func(t *testing.T) {
		rec, _, err := GenerateKey(GenerateOptions{Name: "RevPrim", Email: "revprim@example.com", Preset: PresetEd25519})
		if err != nil {
			t.Fatal(err)
		}
		ent, _ := DecodeRecord(*rec, "")
		curNow := time.Now().UTC()
		_, priv, _, err := SelectSigningKey([]StoredKeyRecord{*rec}, rec.Fingerprint, "", "", curNow)
		if err != nil {
			t.Fatal(err)
		}
		detSig, err := SignDetached(bytes.NewReader(payload), priv, true)
		if err != nil {
			t.Fatal(err)
		}
		clrSig, err := SignCleartext(payload, priv)
		if err != nil {
			t.Fatal(err)
		}
		encFile, encDir := encryptBoth(t, ent, ent)

		if err := ent.RevokeKey(packet.KeyCompromised, "primary revoked", signingPacketConfig(ent.PrimaryKey, curNow)); err != nil {
			t.Fatal(err)
		}
		revKR := openpgp.EntityList{ent}

		if vDet, err := VerifyDetached(bytes.NewReader(payload), bytes.NewReader(detSig), revKR); err != nil || vDet.Valid || vDet.Status != "REVOKED" {
			t.Fatalf("expected REVOKED detached for revoked primary, got %+v err=%v", vDet, err)
		}
		if vClr, err := VerifyCleartext(clrSig, revKR); err != nil || vClr.Valid || vClr.Status != "REVOKED" {
			t.Fatalf("expected REVOKED clearsign for revoked primary, got %+v err=%v", vClr, err)
		}
		tmp := t.TempDir()
		if _, err := DecryptFileSafe(context.Background(), encFile, filepath.Join(tmp, "f-req"), DecryptOptions{KeyRing: revKR, VerifyKeyRing: revKR, RequireValidSignature: true}); err == nil {
			t.Fatalf("expected file decrypt req=true to fail for revoked primary")
		}
		resOpt, err := DecryptFileSafe(context.Background(), encFile, filepath.Join(tmp, "f-opt"), DecryptOptions{KeyRing: revKR, RequireValidSignature: false})
		if err != nil || resOpt.SignatureValid || !strings.Contains(strings.ToLower(resOpt.SignatureError), "revoked") {
			t.Fatalf("expected file decrypt req=false to report revoked, got %+v err=%v", resOpt, err)
		}
		if _, err := DecryptDirectorySafe(context.Background(), encDir, filepath.Join(tmp, "d"), DecryptOptions{KeyRing: revKR, VerifyKeyRing: revKR}, true); err == nil {
			t.Fatalf("expected dir decrypt to reject revoked primary")
		}
	})

	// Subtest 5: Expired primary key & expired subkey binding signature.
	t.Run("expired_primary_and_binding_sig", func(t *testing.T) {
		pCfg, _ := keyConfigForPreset(PresetEd25519, 3600*time.Second, past)
		ent, err := openpgp.NewEntity("ExpPrim", "", "expprim@example.com", pCfg)
		if err != nil {
			t.Fatal(err)
		}
		sCfg, _ := keyConfigForPreset(PresetEd25519, 365*24*time.Hour, past)
		if err := ent.AddSigningSubkey(sCfg); err != nil {
			t.Fatal(err)
		}
		var signSub *packet.PrivateKey
		for _, sk := range ent.Subkeys {
			if sk.Sig != nil && sk.Sig.FlagSign {
				signSub = sk.PrivateKey
				break
			}
		}
		detSig, _ := SignDetached(bytes.NewReader(payload), signSub, true)
		clrSig, _ := SignCleartext(payload, signSub)
		kr := openpgp.EntityList{ent}
		if vDet, err := VerifyDetached(bytes.NewReader(payload), bytes.NewReader(detSig), kr); err != nil || vDet.Valid || vDet.Status != "EXPIRED" {
			t.Fatalf("expected EXPIRED detached for expired primary, got %+v err=%v", vDet, err)
		}
		if vClr, err := VerifyCleartext(clrSig, kr); err != nil || vClr.Valid || vClr.Status != "EXPIRED" {
			t.Fatalf("expected EXPIRED clearsign for expired primary, got %+v err=%v", vClr, err)
		}

		// Subkey binding signature expired (SigLifetimeSecs on sk.Sig expired).
		pCfg2, _ := keyConfigForPreset(PresetEd25519, 365*24*time.Hour, past)
		ent2, err := openpgp.NewEntity("ExpBind", "", "expbind@example.com", pCfg2)
		if err != nil {
			t.Fatal(err)
		}
		sCfg2, _ := keyConfigForPreset(PresetEd25519, 365*24*time.Hour, past)
		if err := ent2.AddSigningSubkey(sCfg2); err != nil {
			t.Fatal(err)
		}
		shortLife := uint32(60)
		var signSub2 *openpgp.Subkey
		for i := range ent2.Subkeys {
			if ent2.Subkeys[i].Sig != nil && ent2.Subkeys[i].Sig.FlagSign {
				signSub2 = &ent2.Subkeys[i]
				break
			}
		}
		signSub2.Sig.SigLifetimeSecs = &shortLife
		signSub2.Sig.CreationTime = past
		if err := signSub2.Sig.SignKey(signSub2.PublicKey, ent2.PrivateKey, sCfg2); err != nil {
			t.Fatal(err)
		}
		st, reason := validateSignatureSemantics(nil, ent2, signSub2.PublicKey, now)
		if st != "EXPIRED" || !strings.Contains(strings.ToLower(reason), "expired") {
			t.Fatalf("expected EXPIRED for expired binding sig, got %s (%q)", st, reason)
		}
		// Primary key expired self-sig check via SelectSigningKey.
		expArm, _ := SerializeEntityArmored(ent, true)
		expRec := StoredKeyRecord{Fingerprint: FingerprintHex(ent.PrimaryKey), HasSecret: true, ArmoredMaterial: expArm, Trusted: true}
		if _, _, _, err := SelectSigningKey([]StoredKeyRecord{expRec}, expRec.Fingerprint, "", "", now); err == nil {
			t.Fatalf("expected SelectSigningKey to reject expired primary key")
		}
	})

	// Subtest 6: Unknown signer & invalid signature across file/dir/detached/clearsign.
	t.Run("unknown_and_invalid_signature", func(t *testing.T) {
		aliceRec, _, _ := GenerateKey(GenerateOptions{Name: "Alice", Email: "alice@example.com", Preset: PresetEd25519})
		bobRec, _, _ := GenerateKey(GenerateOptions{Name: "Bob", Email: "bob@example.com", Preset: PresetEd25519})
		aliceEnt, _ := DecodeRecord(*aliceRec, "")
		bobEnt, _ := DecodeRecord(*bobRec, "")
		curNow := time.Now().UTC()
		_, bobPriv, _, err := SelectSigningKey([]StoredKeyRecord{*bobRec}, bobRec.Fingerprint, "", "", curNow)
		if err != nil {
			t.Fatal(err)
		}

		aliceKR := openpgp.EntityList{aliceEnt}
		bobDet, err := SignDetached(bytes.NewReader(payload), bobPriv, true)
		if err != nil {
			t.Fatalf("SignDetached(bob): %v", err)
		}
		bobClr, err := SignCleartext(payload, bobPriv)
		if err != nil {
			t.Fatalf("SignCleartext(bob): %v", err)
		}

		if vDet, err := VerifyDetached(bytes.NewReader(payload), bytes.NewReader(bobDet), aliceKR); err != nil || vDet.Valid || vDet.Status != "NOKEY" {
			t.Fatalf("expected NOKEY detached for unknown signer, got %+v err=%v", vDet, err)
		}
		if vClr, err := VerifyCleartext(bobClr, aliceKR); err != nil || vClr.Valid || vClr.Status != "NOKEY" {
			t.Fatalf("expected NOKEY clearsign for unknown signer, got %+v err=%v", vClr, err)
		}

		// File & dir encrypted for Alice, signed by Bob (Bob not in VerifyKeyRing).
		encFile, encDir := encryptBoth(t, aliceEnt, bobEnt)
		tmp := t.TempDir()
		resF, err := DecryptFileSafe(context.Background(), encFile, filepath.Join(tmp, "unk-f"), DecryptOptions{KeyRing: aliceKR, RequireValidSignature: false})
		if err != nil || !resF.IsSigned || resF.SignatureValid {
			t.Fatalf("expected file decrypt with unknown signer to report SignatureValid=false, got %+v err=%v", resF, err)
		}
		if _, err := DecryptFileSafe(context.Background(), encFile, filepath.Join(tmp, "unk-f-req"), DecryptOptions{KeyRing: aliceKR, VerifyKeyRing: aliceKR, RequireValidSignature: true}); err == nil {
			t.Fatalf("expected file decrypt req=true with unknown signer to fail")
		}
		if _, err := DecryptDirectorySafe(context.Background(), encDir, filepath.Join(tmp, "unk-d"), DecryptOptions{KeyRing: aliceKR}, false); err == nil {
			t.Fatalf("expected dir decrypt to reject unknown signer on signed archive")
		}

		// Invalid detached signature (wrong payload).
		bobKR := openpgp.EntityList{bobEnt}
		if vBad, err := VerifyDetached(bytes.NewReader([]byte("tampered")), bytes.NewReader(bobDet), bobKR); err != nil || vBad.Valid || vBad.Status != "FAILED" {
			t.Fatalf("expected FAILED detached on wrong payload, got %+v err=%v", vBad, err)
		}
		// Malformed armored detached sig.
		if vMal, err := VerifyDetached(bytes.NewReader(payload), strings.NewReader("-----BEGIN PGP SIGNATURE-----\n\n!!!bad!!!\n-----END PGP SIGNATURE-----\n"), bobKR); err != nil || vMal.Valid || vMal.Status != "FAILED" {
			t.Fatalf("expected FAILED on malformed armored sig, got %+v err=%v", vMal, err)
		}
		// Binary detached signature roundtrip.
		binDet, err := SignDetached(bytes.NewReader(payload), bobPriv, false)
		if err != nil {
			t.Fatal(err)
		}
		if vBin, err := VerifyDetached(bytes.NewReader(payload), bytes.NewReader(binDet), bobKR); err != nil || !vBin.Valid {
			t.Fatalf("expected valid binary detached sig, got %+v err=%v", vBin, err)
		}
	})
}

func TestClearsignNormalizationAndGPGInterop(t *testing.T) {
	rec, _, err := GenerateKey(GenerateOptions{Name: "Clear Test", Email: "clear@example.com", Preset: PresetEd25519})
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
	gpgPath, _ := exec.LookPath("gpg")
	var gpgHome string
	if gpgPath != "" {
		// Use a short directory path (macOS gpg-agent socket has a 104-byte SUN_LEN limit) and
		// relative paths from cmd.Dir (Windows MSYS2 gpg rejects drive-letter paths).
		baseTmp := ""
		if runtime.GOOS != "windows" {
			baseTmp = "/tmp"
		}
		var mkErr error
		gpgHome, mkErr = os.MkdirTemp(baseTmp, "mgp-cs-*")
		if mkErr != nil {
			t.Fatal(mkErr)
		}
		_ = os.Chmod(gpgHome, 0o700)
		t.Cleanup(func() {
			if gpgconf, lErr := exec.LookPath("gpgconf"); lErr == nil {
				kc := exec.Command(gpgconf, "--homedir", ".", "--kill", "gpg-agent")
				kc.Dir = gpgHome
				_ = kc.Run()
			}
			_ = os.RemoveAll(gpgHome)
		})
		pubBin, err := ExportPublicKey(*rec, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(gpgHome, "pub.gpg"), pubBin, 0o600); err != nil {
			t.Fatal(err)
		}
		imp := exec.Command(gpgPath, "--homedir", ".", "--batch", "--yes", "--import", "./pub.gpg")
		imp.Dir = gpgHome
		if out, err := imp.CombinedOutput(); err != nil {
			t.Fatalf("gpg --import failed: %v\n%s", err, string(out))
		}
	}

	cases := []struct {
		name string
		msg  string
	}{
		{"crlf", "line one\r\nline two\r\nline three"},
		{"lf", "line one\nline two\nline three\n"},
		{"trailing_spaces_tabs", "alpha   \t \nbeta\t\t\ngamma \n"},
		{"dash_escaped", "- foo\n- - bar\n-- baz\nnormal\n"},
		{"empty_message", ""},
		{"utf8_emoji_zwj", "你好世界 🌍👨‍👩‍👧‍👦 café\u200bzero-width\nline 2 🚀\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			signed, err := SignCleartext([]byte(tc.msg), priv)
			if err != nil {
				t.Fatalf("SignCleartext failed: %v", err)
			}
			v, err := VerifyCleartext(signed, kr)
			if err != nil || !v.Valid {
				t.Fatalf("VerifyCleartext failed: %+v err=%v", v, err)
			}
			// Cross-verify with real gpg --verify if installed.
			if gpgPath != "" {
				msgName := "msg_" + tc.name + ".asc"
				_ = os.WriteFile(filepath.Join(gpgHome, msgName), signed, 0o600)
				cmd := exec.Command(gpgPath, "--homedir", ".", "--batch", "--verify", "./"+msgName)
				cmd.Dir = gpgHome
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("real gpg --verify failed on %s: %v\n%s\nmsg:\n%s", tc.name, err, string(out), string(signed))
				}
			}
			// Tamper a non-trailing byte (if message is non-empty) and ensure verification fails.
			if tc.msg != "" {
				headerEnd := bytes.Index(signed, []byte("\n\n"))
				if headerEnd > 0 && headerEnd+3 < len(signed) {
					tampered := append([]byte(nil), signed...)
					idx := headerEnd + 2
					for idx < len(tampered) && (tampered[idx] == ' ' || tampered[idx] == '\t' || tampered[idx] == '\n' || tampered[idx] == '\r') {
						idx++
					}
					if idx < len(tampered) {
						tampered[idx] ^= 0x01
						vT, err := VerifyCleartext(tampered, kr)
						if err != nil || vT.Valid {
							t.Fatalf("expected tampered clearsign (%s) to fail, got %+v err=%v", tc.name, vT, err)
						}
					}
				}
			}
		})
	}

	// Per RFC 9580 §6.2.2.3, valid Hash header values are informational and ignored during verification
	// (cryptographic signature packet hash + IsStrongSignatureHash are authoritative), while unknown
	// headers remain rejected.
	signedOK, err := SignCleartext([]byte("hash check\n"), priv)
	if err != nil {
		t.Fatal(err)
	}
	diffHdr := bytes.Replace(signedOK, []byte("Hash: SHA256"), []byte("Hash: SHA512"), 1)
	if vDiff, err := VerifyCleartext(diffHdr, kr); err != nil || !vDiff.Valid {
		t.Fatalf("expected RFC 9580 cleartext verify to ignore valid Hash header mismatch, got %+v err=%v", vDiff, err)
	}
	unknownHdr := bytes.Replace(signedOK, []byte("Hash: SHA256"), []byte("X-Evil: nope"), 1)
	if vUnk, err := VerifyCleartext(unknownHdr, kr); err != nil || vUnk.Valid {
		t.Fatalf("expected unknown cleartext header to fail, got %+v err=%v", vUnk, err)
	}
	emptyHdr := bytes.Replace(signedOK, []byte("Hash: SHA256"), []byte("Hash: "), 1)
	if vEmpty, err := VerifyCleartext(emptyHdr, kr); err != nil || vEmpty.Valid {
		t.Fatalf("expected empty Hash cleartext header to fail, got %+v err=%v", vEmpty, err)
	}

	// Weak hash (SHA-1) clearsign rejected.
	weakClr := makeCleartextWithCustomSig(t, []byte("weak hash\n"), priv, time.Now().UTC().Truncate(time.Second), nil, crypto.SHA1)
	if vWeak, err := VerifyCleartext(weakClr, kr); err != nil || vWeak.Valid {
		t.Fatalf("expected SHA-1 clearsign to be rejected, got %+v err=%v", vWeak, err)
	}
}

func TestMultiRecipientSymmetricAndEmptyFile(t *testing.T) {
	edRec, _, err := GenerateKey(GenerateOptions{Name: "Ed", Email: "ed@example.com", Preset: PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	rsa3Rec, _, err := GenerateKey(GenerateOptions{Name: "RSA3", Email: "rsa3@example.com", Preset: PresetRSA3072})
	if err != nil {
		t.Fatal(err)
	}
	rsa4Rec, _, err := GenerateKey(GenerateOptions{Name: "RSA4", Email: "rsa4@example.com", Preset: PresetRSA4096})
	if err != nil {
		t.Fatal(err)
	}
	otherRec, _, err := GenerateKey(GenerateOptions{Name: "Other", Email: "other@example.com", Preset: PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}

	edEnt, _ := DecodeRecord(*edRec, "")
	rsa3Ent, _ := DecodeRecord(*rsa3Rec, "")
	rsa4Ent, _ := DecodeRecord(*rsa4Rec, "")
	otherEnt, _ := DecodeRecord(*otherRec, "")

	const secret = "multi-recipient secret across Ed25519, RSA3072, RSA4096!"
	ct, err := EncryptText(context.Background(), secret, EncryptOptions{
		Recipients: []*openpgp.Entity{edEnt, rsa3Ent, rsa4Ent},
		Signer:     edEnt,
	})
	if err != nil {
		t.Fatalf("multi-recipient EncryptText failed: %v", err)
	}
	for name, ent := range map[string]*openpgp.Entity{"ed25519": edEnt, "rsa3072": rsa3Ent, "rsa4096": rsa4Ent} {
		pt, res, err := DecryptText(context.Background(), []byte(ct), DecryptOptions{
			KeyRing:       openpgp.EntityList{ent},
			VerifyKeyRing: openpgp.EntityList{edEnt},
		})
		if err != nil || pt != secret || !res.SignatureValid {
			t.Fatalf("recipient %s failed to decrypt: pt=%q res=%+v err=%v", name, pt, res, err)
		}
	}
	if _, _, err := DecryptText(context.Background(), []byte(ct), DecryptOptions{KeyRing: openpgp.EntityList{otherEnt}}); err == nil {
		t.Fatalf("unrelated recipient MUST fail to decrypt multi-recipient ciphertext")
	}

	// Symmetric encryption: valid, wrong passphrase, empty passphrase.
	symCT, err := EncryptText(context.Background(), secret, EncryptOptions{SymmetricPassphrase: "Correct-Horse-Battery-Staple"})
	if err != nil {
		t.Fatalf("symmetric EncryptText failed: %v", err)
	}
	pt, res, err := DecryptText(context.Background(), []byte(symCT), DecryptOptions{SymmetricPassphrase: "Correct-Horse-Battery-Staple"})
	if err != nil || pt != secret || res.IsSigned {
		t.Fatalf("symmetric DecryptText failed: pt=%q res=%+v err=%v", pt, res, err)
	}
	if _, _, err := DecryptText(context.Background(), []byte(symCT), DecryptOptions{SymmetricPassphrase: "wrong-passphrase"}); err == nil {
		t.Fatalf("expected wrong symmetric passphrase to fail")
	}
	if _, _, err := DecryptText(context.Background(), []byte(symCT), DecryptOptions{SymmetricPassphrase: ""}); err == nil {
		t.Fatalf("expected empty symmetric passphrase to fail")
	}
	if _, err := EncryptText(context.Background(), secret, EncryptOptions{}); err == nil {
		t.Fatalf("expected EncryptText with no recipients and empty passphrase to fail")
	}

	// 0-byte empty file encrypt & decrypt (public-key & symmetric).
	tmp := t.TempDir()
	emptyIn := filepath.Join(tmp, "empty.bin")
	_ = os.WriteFile(emptyIn, nil, 0o600)
	emptyEnc := filepath.Join(tmp, "empty.bin.gpg")
	emptyDec := filepath.Join(tmp, "empty.dec")
	if n, err := EncryptFile(context.Background(), emptyIn, emptyEnc, EncryptOptions{Recipients: []*openpgp.Entity{edEnt}}); err != nil || n != 0 {
		t.Fatalf("EncryptFile(0-byte) failed: n=%d err=%v", n, err)
	}
	if dRes, err := DecryptFileSafe(context.Background(), emptyEnc, emptyDec, DecryptOptions{KeyRing: openpgp.EntityList{edEnt}}); err != nil || dRes.BytesWritten != 0 {
		t.Fatalf("DecryptFileSafe(0-byte) failed: res=%+v err=%v", dRes, err)
	}
	gotEmpty, err := os.ReadFile(emptyDec)
	if err != nil || len(gotEmpty) != 0 {
		t.Fatalf("expected 0-byte decrypted file, got len=%d err=%v", len(gotEmpty), err)
	}
}

func TestKeyManagementRotateRevokeQueryExportEdgeCases(t *testing.T) {
	// Invalid GenerateKey inputs.
	if _, _, err := GenerateKey(GenerateOptions{Name: "", Email: "a@b.com"}); err == nil {
		t.Fatal("expected empty name error")
	}
	if _, _, err := GenerateKey(GenerateOptions{Name: "A", Email: "invalid"}); err == nil {
		t.Fatal("expected invalid email error")
	}
	if _, _, err := GenerateKey(GenerateOptions{Name: "A", Email: "a@b.com", Preset: "rsa1024"}); err == nil {
		t.Fatal("expected invalid preset error")
	}

	// Generate passphrase-protected key.
	rec, sum, err := GenerateKey(GenerateOptions{
		Name:       "Protected User",
		Email:      "prot@example.com",
		Preset:     PresetEd25519,
		Passphrase: "KeyPass#2026!",
	})
	if err != nil || !rec.PassphraseProtected || !sum.HasRevocationCert {
		t.Fatalf("GenerateKey(protected) failed: err=%v sum=%+v", err, sum)
	}
	// Wrong / missing passphrase rejected.
	if _, err := DecodeRecord(*rec, ""); err == nil {
		t.Fatal("expected missing passphrase error")
	}
	if _, err := DecodeRecord(*rec, "wrong"); err == nil {
		t.Fatal("expected wrong passphrase error")
	}
	// Rotate signing & encryption subkeys while passphrase-protected.
	rotSign, sumSign, err := RotateSigningSubkey(*rec, "", 365*24*time.Hour, "KeyPass#2026!")
	if err != nil || len(sumSign.Subkeys) != len(sum.Subkeys)+1 {
		t.Fatalf("RotateSigningSubkey(protected) failed: err=%v", err)
	}
	rotEnc, sumEnc, err := RotateEncryptionSubkey(*rotSign, "", 365*24*time.Hour, "KeyPass#2026!")
	if err != nil || len(sumEnc.Subkeys) != len(sumSign.Subkeys)+1 {
		t.Fatalf("RotateEncryptionSubkey(protected) failed: err=%v", err)
	}
	// Export public (armored & binary) and private (with export passphrase & unencrypted forbidden).
	pubAsc, err := ExportPublicKey(*rotEnc, true)
	if err != nil || !bytes.Contains(pubAsc, []byte("BEGIN PGP PUBLIC KEY BLOCK")) {
		t.Fatalf("ExportPublicKey(armored) failed: %v", err)
	}
	pubBin, err := ExportPublicKey(*rotEnc, false)
	if err != nil || len(pubBin) == 0 {
		t.Fatalf("ExportPublicKey(binary) failed: %v", err)
	}
	// Import/parse armored & binary public keys.
	parsedAsc, err := ParseKeyMaterial(pubAsc, SourceImported, false)
	if err != nil || len(parsedAsc) != 1 || parsedAsc[0].HasSecret {
		t.Fatalf("ParseKeyMaterial(armored pub) failed: %+v err=%v", parsedAsc, err)
	}
	parsedBin, err := ParseKeyMaterial(pubBin, SourceImported, false)
	if err != nil || len(parsedBin) != 1 || parsedBin[0].Fingerprint != rotEnc.Fingerprint {
		t.Fatalf("ParseKeyMaterial(binary pub) failed: %+v err=%v", parsedBin, err)
	}
	if _, err := ParseKeyMaterial([]byte("   "), SourceImported, false); err == nil {
		t.Fatal("expected empty key material error")
	}
	if _, err := ReadPublicEntityFromBytes(bytes.NewReader(pubBin)); err != nil {
		t.Fatalf("ReadPublicEntityFromBytes(binary) failed: %v", err)
	}
	if _, err := ReadPublicEntityFromBytes(bytes.NewReader(pubAsc)); err != nil {
		t.Fatalf("ReadPublicEntityFromBytes(armored) failed: %v", err)
	}

	// BuildTrustedPublicKeyRing skips untrusted records.
	trustedKR, err := BuildTrustedPublicKeyRing([]StoredKeyRecord{*rotEnc, parsedAsc[0]})
	if err != nil || len(trustedKR) != 1 {
		t.Fatalf("expected only 1 trusted key in BuildTrustedPublicKeyRing, got %d err=%v", len(trustedKR), err)
	}

	// ExportPrivateKey error on public-only record & passphrase export roundtrip.
	if _, err := ExportPrivateKey(parsedAsc[0], "", "pw", false); err == nil {
		t.Fatal("expected error exporting private key from public-only record")
	}
	exportedPriv, err := ExportPrivateKey(*rotEnc, "KeyPass#2026!", "NewExport#2026!", false)
	if err != nil {
		t.Fatalf("ExportPrivateKey failed: %v", err)
	}
	reimported, err := ParseKeyMaterial(exportedPriv, SourceImported, true)
	if err != nil || !reimported[0].PassphraseProtected {
		t.Fatalf("ParseKeyMaterial(exported priv) failed: %+v err=%v", reimported, err)
	}
	if _, err := DecodeRecord(reimported[0], "NewExport#2026!"); err != nil {
		t.Fatalf("DecodeRecord with new export passphrase failed: %v", err)
	}

	// FindKeyRecord exact, 0x keyID, suffix, empty single vs multi, missing.
	if _, err := FindKeyRecord([]StoredKeyRecord{*rotEnc}, "", true); err != nil {
		t.Fatalf("FindKeyRecord empty single failed: %v", err)
	}
	if _, err := FindKeyRecord([]StoredKeyRecord{*rotEnc}, "0x"+sumEnc.KeyID, true); err != nil {
		t.Fatalf("FindKeyRecord 0x keyID failed: %v", err)
	}
	if _, err := FindKeyRecord([]StoredKeyRecord{*rotEnc}, rotEnc.Fingerprint[len(rotEnc.Fingerprint)-8:], true); err != nil {
		t.Fatalf("FindKeyRecord suffix failed: %v", err)
	}
	if _, err := FindKeyRecord([]StoredKeyRecord{*rotEnc}, "DEADBEEFDEADBEEF", true); err == nil {
		t.Fatal("expected not found error")
	}
	if _, err := FindKeyRecord([]StoredKeyRecord{parsedAsc[0]}, "", true); err == nil {
		t.Fatal("expected no matching secret key error")
	}
	if _, err := FindKeyRecord([]StoredKeyRecord{*rotEnc, *rotEnc}, "", true); err == nil {
		t.Fatal("expected ambiguous empty query error")
	}

	// ParseRevokeReason valid & invalid.
	for _, r := range []string{"", "0", "unspecified", "1", "compromised", "2", "superseded", "3", "unused", "retired"} {
		if _, _, err := ParseRevokeReason(r); err != nil {
			t.Errorf("ParseRevokeReason(%q) failed: %v", r, err)
		}
	}
	if _, _, err := ParseRevokeReason("bogus"); err == nil {
		t.Error("expected invalid revoke reason error")
	}

	// RevokeSubkey validation errors + double revoke rejection.
	subFpr := sumEnc.Subkeys[1].Fingerprint
	if _, _, err := RevokeSubkey(*rotEnc, subFpr, "unused", "bad\nline", "KeyPass#2026!"); err == nil {
		t.Fatal("expected newline description error")
	}
	revOnce, _, err := RevokeSubkey(*rotEnc, subFpr, "retired", "rotated", "KeyPass#2026!")
	if err != nil {
		t.Fatalf("RevokeSubkey failed: %v", err)
	}
	if _, _, err := RevokeSubkey(*revOnce, subFpr, "retired", "again", "KeyPass#2026!"); err == nil {
		t.Fatal("expected already revoked error")
	}
	if _, _, err := RevokeSubkey(parsedAsc[0], subFpr, "unused", "no secret", ""); err == nil {
		t.Fatal("expected cannot revoke without private key error")
	}

	// SelectSigningKey with explicit valid subkey and non-signing subkey.
	if _, _, _, err := SelectSigningKey([]StoredKeyRecord{*rotEnc}, rotEnc.Fingerprint, subFpr, "KeyPass#2026!", time.Now().UTC()); err != nil {
		t.Fatalf("SelectSigningKey explicit signing subkey failed: %v", err)
	}
	encSubFpr := sumEnc.Subkeys[0].Fingerprint
	if _, _, _, err := SelectSigningKey([]StoredKeyRecord{*rotEnc}, rotEnc.Fingerprint, encSubFpr, "KeyPass#2026!", time.Now().UTC()); err == nil {
		t.Fatal("expected error when selecting non-signing subkey")
	}
}

func TestLargeStreamingTailByteTamperNoLeakedFiles(t *testing.T) {
	sizeMB := 50
	if testing.Short() {
		sizeMB = 8
	}
	totalBytes := int64(sizeMB) << 20

	rec, _, err := GenerateKey(GenerateOptions{Name: "Tail Tamper", Email: "tail@example.com", Preset: PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	ent, err := DecodeRecord(*rec, "")
	if err != nil {
		t.Fatal(err)
	}

	tmp := t.TempDir()
	srcFile := filepath.Join(tmp, "big.bin")
	chunk := bytes.Repeat([]byte("TAIL-TAMPER-CHECK-0123456789ABCD"), 32*1024)
	f, err := os.Create(srcFile)
	if err != nil {
		t.Fatal(err)
	}
	var written int64
	for written < totalBytes {
		toWrite := chunk
		if rem := totalBytes - written; rem < int64(len(toWrite)) {
			toWrite = toWrite[:rem]
		}
		nw, err := f.Write(toWrite)
		if err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		written += int64(nw)
	}
	_ = f.Close()

	// Helper: flip the VERY LAST byte of a file in place.
	flipLastByte := func(path string) {
		t.Helper()
		fp, err := os.OpenFile(path, os.O_RDWR, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = fp.Close() }()
		st, err := fp.Stat()
		if err != nil || st.Size() == 0 {
			t.Fatalf("bad encrypted file: err=%v", err)
		}
		var b [1]byte
		if _, err := fp.ReadAt(b[:], st.Size()-1); err != nil {
			t.Fatal(err)
		}
		b[0] ^= 0xFF
		if _, err := fp.WriteAt(b[:], st.Size()-1); err != nil {
			t.Fatal(err)
		}
	}

	// 1. File encrypt -> flip VERY LAST byte -> decrypt MUST fail and leave ZERO output or staging files!
	encFile := filepath.Join(tmp, "big.bin.gpg")
	if _, err := EncryptFile(context.Background(), srcFile, encFile, EncryptOptions{
		Recipients: []*openpgp.Entity{ent},
		Signer:     ent,
		Compress:   false,
	}); err != nil {
		t.Fatalf("EncryptFile(%dMB): %v", sizeMB, err)
	}
	flipLastByte(encFile)

	outFileDir := filepath.Join(tmp, "file-out")
	_ = os.MkdirAll(outFileDir, 0o700)
	targetFile := filepath.Join(outFileDir, "recovered.bin")
	if _, err := DecryptFileSafe(context.Background(), encFile, targetFile, DecryptOptions{KeyRing: openpgp.EntityList{ent}}); err == nil {
		t.Fatalf("expected tail-byte tampered %dMB file decrypt to fail", sizeMB)
	}
	entries, err := os.ReadDir(outFileDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected ZERO leftover output or staging files in %s, found %v", outFileDir, entries)
	}

	// 2. Directory encrypt -> flip VERY LAST byte -> decrypt MUST fail and leave ZERO target dir or staging files!
	srcDir := filepath.Join(tmp, "src-dir")
	_ = os.MkdirAll(srcDir, 0o700)
	if err := os.Rename(srcFile, filepath.Join(srcDir, "big.bin")); err != nil {
		t.Fatal(err)
	}
	encDir := filepath.Join(tmp, "big-dir.tar.gz.gpg")
	if _, err := EncryptDirectory(context.Background(), srcDir, encDir, EncryptOptions{
		Recipients: []*openpgp.Entity{ent},
		Signer:     ent,
	}); err != nil {
		t.Fatalf("EncryptDirectory(%dMB): %v", sizeMB, err)
	}
	flipLastByte(encDir)

	outDirParent := filepath.Join(tmp, "dir-out")
	_ = os.MkdirAll(outDirParent, 0o700)
	targetDir := filepath.Join(outDirParent, "extracted")
	if _, err := DecryptDirectorySafe(context.Background(), encDir, targetDir, DecryptOptions{KeyRing: openpgp.EntityList{ent}, VerifyKeyRing: openpgp.EntityList{ent}}, true); err == nil {
		t.Fatalf("expected tail-byte tampered %dMB directory decrypt to fail", sizeMB)
	}
	dirEntries, err := os.ReadDir(outDirParent)
	if err != nil {
		t.Fatal(err)
	}
	if len(dirEntries) != 0 {
		t.Fatalf("expected ZERO leftover target or staging files in %s, found %v", outDirParent, dirEntries)
	}
}

func TestKeyHelpersAndCancellationEdgeCases(t *testing.T) {
	// inferPreset & AlgoName & nil FingerprintHex/KeyIDHex.
	if inferPreset(nil) != PresetEd25519 {
		t.Error("expected Ed25519 default for nil public key")
	}
	for _, tc := range []struct {
		algo packet.PublicKeyAlgorithm
		want string
	}{
		{packet.PubKeyAlgoRSA, "rsa"},
		{packet.PubKeyAlgoEdDSA, "ed25519"},
		{packet.PubKeyAlgoECDH, "cv25519"},
		{packet.PubKeyAlgoECDSA, "ecdsa"},
		{packet.PubKeyAlgoDSA, "dsa"},
		{packet.PublicKeyAlgorithm(250), "algo-250"},
	} {
		if got := AlgoName(tc.algo); got != tc.want {
			t.Errorf("AlgoName(%v) = %q, want %q", tc.algo, got, tc.want)
		}
	}
	if FingerprintHex(nil) != "" || KeyIDHex(nil) != "" {
		t.Error("expected empty strings for nil public key")
	}

	// SanitizeUIDDisplay OSC with ST (ESC \) and unknown escape sequence.
	s := SanitizeUIDDisplay("A\x1b]0;title\x1b\\B\x1bXC\u200bD")
	if s != "ABCD" {
		t.Errorf("SanitizeUIDDisplay = %q, want %q", s, "ABCD")
	}

	// GenerateRevocationCertificate errors on nil & encrypted keys.
	if _, err := GenerateRevocationCertificate(nil, packet.NoReason, "", time.Now()); err == nil {
		t.Error("expected nil entity error")
	}
	rec, _, err := GenerateKey(GenerateOptions{Name: "LockTest", Email: "lock@example.com", Preset: PresetRSA3072, Passphrase: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	lockedEnt, err := DecodeRecordPublic(*rec)
	if err != nil {
		t.Fatal(err)
	}
	if inferPreset(lockedEnt.PrimaryKey) != PresetRSA3072 {
		t.Errorf("expected inferPreset=rsa3072, got %s", inferPreset(lockedEnt.PrimaryKey))
	}
	if _, err := GenerateRevocationCertificate(lockedEnt, packet.NoReason, "", time.Now()); err == nil {
		t.Error("expected encrypted key error")
	}
	// Rotate with empty preset infers RSA3072.
	if _, _, err := RotateSigningSubkey(*rec, "", 0, "pw"); err != nil {
		t.Fatalf("RotateSigningSubkey infer rsa3072 failed: %v", err)
	}
	// SignDetached & SignCleartext with nil / locked key.
	if _, err := SignDetached(strings.NewReader("x"), nil, true); err == nil {
		t.Error("expected nil key error")
	}
	if _, err := SignDetached(strings.NewReader("x"), lockedEnt.PrivateKey, true); err == nil {
		t.Error("expected locked key error")
	}
	if _, err := SignCleartext([]byte("x"), nil); err == nil {
		t.Error("expected nil key error")
	}
	if _, err := SignCleartext([]byte("x"), lockedEnt.PrivateKey); err == nil {
		t.Error("expected locked key error")
	}
	// SummarizeEntity expiring_soon branch.
	soonRec, _, err := GenerateKey(GenerateOptions{
		Name:            "Soon",
		Email:           "soon@example.com",
		Preset:          PresetEd25519,
		PrimaryLifetime: 2 * 24 * time.Hour,
		SigningLifetime: 2 * 24 * time.Hour,
		EncryptLifetime: 2 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	soonEnt, _ := DecodeRecord(*soonRec, "")
	soonSum := SummarizeEntity(soonEnt, *soonRec, time.Now().UTC(), 30)
	if !soonSum.ExpiringSoon || soonSum.Status != "active" {
		t.Errorf("expected ExpiringSoon=true and active status, got %+v", soonSum)
	}
	// Cancelled context during EncryptFile.
	tmp := t.TempDir()
	inPath := filepath.Join(tmp, "in.txt")
	_ = os.WriteFile(inPath, []byte("hello"), 0o600)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := EncryptFile(ctx, inPath, filepath.Join(tmp, "out.gpg"), EncryptOptions{Recipients: []*openpgp.Entity{soonEnt}}); err == nil {
		t.Error("expected canceled context error in EncryptFile")
	}
	// findSubkeyIndex error paths.
	if _, err := findSubkeyIndex(soonEnt, ""); err == nil {
		t.Error("expected error for empty subkey query")
	}
	if _, err := findSubkeyIndex(soonEnt, "0000000000000000"); err == nil {
		t.Error("expected error for missing subkey")
	}
}

func TestCodexDomainBRegressions(t *testing.T) {
	ctx := context.Background()

	// Helper keys: Alice (recipient/untrusted signer), Bob (trusted verifier), Carol (other).
	aliceRec, _, err := GenerateKey(GenerateOptions{Name: "Alice", Email: "alice@example.com", Preset: PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	bobRec, _, err := GenerateKey(GenerateOptions{Name: "Bob", Email: "bob@example.com", Preset: PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	aliceEnt, err := DecodeRecord(*aliceRec, "")
	if err != nil {
		t.Fatal(err)
	}
	bobEnt, err := DecodeRecord(*bobRec, "")
	if err != nil {
		t.Fatal(err)
	}
	bobPub, err := DecodeRecordPublic(*bobRec)
	if err != nil {
		t.Fatal(err)
	}

	// CODEX-B-01: DecryptText MUST enforce RequireValidSignature (unsigned and invalid signatures).
	unsignedCT, err := EncryptText(ctx, "secret-unsigned", EncryptOptions{
		Recipients: []*openpgp.Entity{aliceEnt},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := DecryptText(ctx, []byte(unsignedCT), DecryptOptions{
		KeyRing:               openpgp.EntityList{aliceEnt},
		VerifyKeyRing:         openpgp.EntityList{bobPub},
		RequireValidSignature: true,
	}); err == nil || err.Error() != "decrypted file is unsigned, but valid signature is required" {
		t.Fatalf("CODEX-B-01 unsigned DecryptText: expected exact unsigned error, got %v", err)
	}

	// CODEX-B-02: Decryption key in KeyRing MUST NOT impersonate a trusted key absent from VerifyKeyRing.
	selfSignedCT, err := EncryptText(ctx, "self-signed-msg", EncryptOptions{
		Recipients: []*openpgp.Entity{aliceEnt},
		Signer:     aliceEnt,
	})
	if err != nil {
		t.Fatal(err)
	}
	plain, res, err := DecryptText(ctx, []byte(selfSignedCT), DecryptOptions{
		KeyRing:       openpgp.EntityList{aliceEnt},
		VerifyKeyRing: openpgp.EntityList{bobPub},
	})
	if err != nil {
		t.Fatalf("CODEX-B-02 non-required verify decrypt should succeed: %v", err)
	}
	if plain != "self-signed-msg" || !res.IsSigned || res.SignatureValid || res.SignatureError != "signer key is not in trusted verification keyring" {
		t.Fatalf("CODEX-B-02 unexpected result: plain=%q res=%+v", plain, res)
	}
	if _, _, err := DecryptText(ctx, []byte(selfSignedCT), DecryptOptions{
		KeyRing:               openpgp.EntityList{aliceEnt},
		VerifyKeyRing:         openpgp.EntityList{bobPub},
		RequireValidSignature: true,
	}); err == nil || !strings.Contains(err.Error(), "signer key is not in trusted verification keyring") {
		t.Fatalf("CODEX-B-01+02 expected untrusted signer rejection in DecryptText, got %v", err)
	}
	// Signer actually present in VerifyKeyRing MUST verify as valid.
	bobSignedCT, err := EncryptText(ctx, "trusted-msg", EncryptOptions{
		Recipients: []*openpgp.Entity{aliceEnt},
		Signer:     bobEnt,
	})
	if err != nil {
		t.Fatal(err)
	}
	plain, res, err = DecryptText(ctx, []byte(bobSignedCT), DecryptOptions{
		KeyRing:               openpgp.EntityList{aliceEnt},
		VerifyKeyRing:         openpgp.EntityList{bobPub},
		RequireValidSignature: true,
	})
	if err != nil || plain != "trusted-msg" || !res.SignatureValid {
		t.Fatalf("expected trusted signer to pass VerifyKeyRing check, got plain=%q res=%+v err=%v", plain, res, err)
	}

	// BONUS-WIN-01: EncryptFile & DecryptFileSafe overwrite existing destination (incl. inputPath == outputPath).
	tmp := t.TempDir()
	inPath := filepath.Join(tmp, "data.bin")
	outPath := filepath.Join(tmp, "data.bin.pgp")
	if err := os.WriteFile(inPath, []byte("original-payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outPath, []byte("stale-ciphertext"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := EncryptFile(ctx, inPath, outPath, EncryptOptions{Recipients: []*openpgp.Entity{aliceEnt}}); err != nil {
		t.Fatalf("EncryptFile overwrite failed: %v", err)
	}
	if _, err := DecryptFileSafe(ctx, outPath, inPath, DecryptOptions{KeyRing: openpgp.EntityList{aliceEnt}}); err != nil {
		t.Fatalf("DecryptFileSafe overwrite failed: %v", err)
	}
	gotBytes, err := os.ReadFile(inPath)
	if err != nil || string(gotBytes) != "original-payload" {
		t.Fatalf("DecryptFileSafe overwrite content mismatch: %q err=%v", string(gotBytes), err)
	}
	// In-place overwrite (inputPath == outputPath).
	if _, err := EncryptFile(ctx, inPath, inPath, EncryptOptions{Recipients: []*openpgp.Entity{aliceEnt}}); err != nil {
		t.Fatalf("EncryptFile in-place failed: %v", err)
	}
	if _, err := DecryptFileSafe(ctx, inPath, inPath, DecryptOptions{KeyRing: openpgp.EntityList{aliceEnt}}); err != nil {
		t.Fatalf("DecryptFileSafe in-place failed: %v", err)
	}
	gotBytes, err = os.ReadFile(inPath)
	if err != nil || string(gotBytes) != "original-payload" {
		t.Fatalf("DecryptFileSafe in-place content mismatch: %q err=%v", string(gotBytes), err)
	}

	// CODEX-B-06 & CODEX-C-08: Same-second signing subkey rotation tie-breaker + EncryptOptions.SignerSubkey.
	fixedTime := time.Now().UTC().Truncate(time.Second)
	cfg, err := keyConfigForPreset(PresetEd25519, DefaultSubkeyLifetime, fixedTime)
	if err != nil {
		t.Fatal(err)
	}
	dualEnt, err := openpgp.NewEntity("DualSign", "", "dual@example.com", cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := dualEnt.AddSigningSubkey(cfg); err != nil {
		t.Fatal(err)
	}
	firstSignSK := dualEnt.Subkeys[len(dualEnt.Subkeys)-1].PrivateKey
	if err := dualEnt.AddSigningSubkey(cfg); err != nil {
		t.Fatal(err)
	}
	secondSignSK := dualEnt.Subkeys[len(dualEnt.Subkeys)-1].PrivateKey
	if !firstSignSK.CreationTime.Equal(secondSignSK.CreationTime) {
		t.Fatalf("expected equal CreationTime in test setup: %v vs %v", firstSignSK.CreationTime, secondSignSK.CreationTime)
	}
	dualArmor, err := SerializeEntityArmored(dualEnt, true)
	if err != nil {
		t.Fatal(err)
	}
	dualRec := StoredKeyRecord{
		Fingerprint:     FingerprintHex(dualEnt.PrimaryKey),
		HasSecret:       true,
		Source:          SourceManaged,
		Trusted:         true,
		ArmoredMaterial: dualArmor,
		AddedAt:         fixedTime,
		UpdatedAt:       fixedTime,
	}
	_, selectedSK, _, err := SelectSigningKey([]StoredKeyRecord{dualRec}, dualRec.Fingerprint, "", "", fixedTime)
	if err != nil {
		t.Fatalf("SelectSigningKey failed: %v", err)
	}
	wantSecondFpr := FingerprintHex(&secondSignSK.PublicKey)
	if FingerprintHex(&selectedSK.PublicKey) != wantSecondFpr {
		t.Fatalf("CODEX-B-06: expected later-added same-second subkey %s, got %s", wantSecondFpr, FingerprintHex(&selectedSK.PublicKey))
	}

	// CODEX-C-08: Encrypting with SignerSubkey pointing to the FIRST (non-default) signing subkey MUST sign with it.
	wantFirstFpr := FingerprintHex(&firstSignSK.PublicKey)
	ctFirstSubkey, err := EncryptText(ctx, "signed-by-first-subkey", EncryptOptions{
		Recipients:   []*openpgp.Entity{aliceEnt},
		Signer:       dualEnt,
		SignerSubkey: firstSignSK,
	})
	if err != nil {
		t.Fatalf("EncryptText with SignerSubkey failed: %v", err)
	}
	plain, res, err = DecryptText(ctx, []byte(ctFirstSubkey), DecryptOptions{
		KeyRing:       openpgp.EntityList{aliceEnt},
		VerifyKeyRing: openpgp.EntityList{dualEnt},
	})
	if err != nil || plain != "signed-by-first-subkey" || !res.SignatureValid {
		t.Fatalf("CODEX-C-08 decrypt failed: plain=%q res=%+v err=%v", plain, res, err)
	}
	if res.SignerFpr != wantFirstFpr {
		t.Fatalf("CODEX-C-08: expected signature from subkey %s, got %s", wantFirstFpr, res.SignerFpr)
	}
	// Passing SignerSubkey for the primary key signs with the primary key.
	wantPrimaryFpr := FingerprintHex(dualEnt.PrimaryKey)
	ctPrimary, err := EncryptText(ctx, "signed-by-primary", EncryptOptions{
		Recipients:   []*openpgp.Entity{aliceEnt},
		Signer:       dualEnt,
		SignerSubkey: dualEnt.PrivateKey,
	})
	if err != nil {
		t.Fatalf("EncryptText with primary SignerSubkey failed: %v", err)
	}
	_, res, err = DecryptText(ctx, []byte(ctPrimary), DecryptOptions{
		KeyRing:       openpgp.EntityList{aliceEnt},
		VerifyKeyRing: openpgp.EntityList{dualEnt},
	})
	if err != nil || !res.SignatureValid || res.SignerFpr != wantPrimaryFpr {
		t.Fatalf("CODEX-C-08 primary signer mismatch: want %s got res=%+v err=%v", wantPrimaryFpr, res, err)
	}
	// Passing a SignerSubkey not belonging to Signer MUST return an error.
	if _, err := EncryptText(ctx, "bad-subkey", EncryptOptions{
		Recipients:   []*openpgp.Entity{aliceEnt},
		Signer:       dualEnt,
		SignerSubkey: bobEnt.PrivateKey,
	}); err == nil {
		t.Fatal("CODEX-C-08 expected error when SignerSubkey is not on Signer")
	}
}
