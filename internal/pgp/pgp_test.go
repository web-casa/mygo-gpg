package pgp

import (
	"bytes"
	"context"
	"crypto"
	"net"
	"os"
	"os/exec"
	"path/filepath"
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
	dRes, err := DecryptDirectorySafe(context.Background(), dirEnc, extractDir, DecryptOptions{KeyRing: openpgp.EntityList{ent}}, true)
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
	if _, err := DecryptDirectorySafe(context.Background(), unsignedEnc, rejectedDir, DecryptOptions{KeyRing: openpgp.EntityList{ent}}, true); err == nil {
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
	if res, err := DecryptDirectorySafe(context.Background(), signedEnc, signedDir, DecryptOptions{KeyRing: openpgp.EntityList{ent}}, true); err != nil || !res.SignatureValid {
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
	cfg := signingPacketConfig(past)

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
