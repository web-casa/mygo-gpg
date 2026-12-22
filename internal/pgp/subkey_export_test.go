package pgp

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

func TestGenerateCIStrongPassphrase(t *testing.T) {
	seen := make(map[string]bool)
	for i := range 25 {
		p, err := GenerateCIStrongPassphrase()
		if err != nil {
			t.Fatalf("iter %d: %v", i, err)
		}
		if len(p) != 32 {
			t.Fatalf("expected length 32, got %d (%q)", len(p), p)
		}
		if seen[p] {
			t.Fatalf("duplicate passphrase generated: %q", p)
		}
		seen[p] = true
		var hasUpper, hasLower, hasDigit, hasSym bool
		for _, r := range p {
			if unicode.IsSpace(r) || strings.ContainsRune("'\"$`\\/", r) {
				t.Fatalf("forbidden character %q in passphrase %q", r, p)
			}
			switch {
			case strings.ContainsRune(ciPassUpper, r):
				hasUpper = true
			case strings.ContainsRune(ciPassLower, r):
				hasLower = true
			case strings.ContainsRune(ciPassDigits, r):
				hasDigit = true
			case strings.ContainsRune(ciPassSymbols, r):
				hasSym = true
			default:
				t.Fatalf("unexpected character %q in passphrase %q", r, p)
			}
		}
		if !hasUpper || !hasLower || !hasDigit || !hasSym {
			t.Fatalf("passphrase %q missing character class (U=%v L=%v D=%v S=%v)", p, hasUpper, hasLower, hasDigit, hasSym)
		}
	}
}

func TestSubkeyExportV4AndV6PQC(t *testing.T) {
	presets := []struct {
		name   string
		preset KeyPreset
		wantV  int
		wantPQ bool
	}{
		{"ed25519-v4", PresetEd25519, 4, false},
		{"rsa3072-v4", PresetRSA3072, 4, false},
		{"pqc-hybrid-v6", PresetPQCHybrid, 6, true},
		{"pqc-high-v6", PresetPQCHigh, 6, true},
	}

	for _, tc := range presets {
		t.Run(tc.name, func(t *testing.T) {
			rec, sum, err := GenerateKey(GenerateOptions{
				Name:   "CI Bot",
				Email:  "ci@example.com",
				Preset: tc.preset,
			})
			if err != nil {
				t.Fatalf("GenerateKey(%s): %v", tc.preset, err)
			}

			exportPass, err := GenerateCIStrongPassphrase()
			if err != nil {
				t.Fatal(err)
			}

			// Default signing-subkeys export (excludes encryption subkey).
			res, err := ExportPrivateKeyWithOptions(*rec, ExportPrivateKeyOptions{
				ExportPassphrase: exportPass,
				Mode:             ExportModeSigningSubkeysOnly,
			})
			if err != nil {
				t.Fatalf("ExportPrivateKeyWithOptions: %v", err)
			}
			if !res.PrimaryStripped {
				t.Fatal("expected PrimaryStripped=true")
			}
			if res.KeyVersion != tc.wantV {
				t.Fatalf("got KeyVersion=%d, want %d", res.KeyVersion, tc.wantV)
			}
			if res.PostQuantum != tc.wantPQ {
				t.Fatalf("got PostQuantum=%v, want %v", res.PostQuantum, tc.wantPQ)
			}
			if res.PrimaryFingerprint != sum.Fingerprint {
				t.Fatalf("primary fingerprint mismatch: %s != %s", res.PrimaryFingerprint, sum.Fingerprint)
			}
			if strings.ContainsAny(res.Base64, "\r\n ") {
				t.Fatal("Base64 output must be single-line without whitespace")
			}
			decodedB64, err := base64.StdEncoding.DecodeString(res.Base64)
			if err != nil {
				t.Fatalf("invalid Base64 output: %v", err)
			}
			if !bytes.Equal(decodedB64, res.Armored) {
				t.Fatal("Base64 decoded bytes do not match Armored bytes")
			}
			if len(res.ExportedSubkeys) != 1 {
				t.Fatalf("expected exactly 1 signing subkey, got %d", len(res.ExportedSubkeys))
			}
			if !strings.Contains(res.ExportedSubkeys[0].Capabilities, "s") {
				t.Fatalf("expected signing capability on exported subkey, got %q", res.ExportedSubkeys[0].Capabilities)
			}

			// Verify raw exported packet structure: GNU dummy primary, no primary secret, binding sig + 0x19 back-sig valid.
			parsed, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(res.Armored))
			if err != nil {
				t.Fatalf("ReadArmoredKeyRing: %v", err)
			}
			if len(parsed) != 1 {
				t.Fatalf("expected 1 entity, got %d", len(parsed))
			}
			ent := parsed[0]
			if ent.PrivateKey == nil || !ent.PrivateKey.Dummy() || ent.PrivateKey.PrivateKey != nil {
				t.Fatalf("expected GNU dummy primary with nil PrivateKey material, got dummy=%v priv=%v",
					ent.PrivateKey != nil && ent.PrivateKey.Dummy(), ent.PrivateKey != nil && ent.PrivateKey.PrivateKey != nil)
			}
			if len(ent.Subkeys) != 1 {
				t.Fatalf("expected 1 subkey in parsed entity, got %d", len(ent.Subkeys))
			}
			sk := ent.Subkeys[0]
			if sk.PrivateKey == nil || sk.PrivateKey.Dummy() || !sk.PrivateKey.Encrypted {
				t.Fatal("expected encrypted non-dummy signing subkey")
			}
			if sk.Sig == nil || sk.Sig.EmbeddedSignature == nil {
				t.Fatal("expected signing subkey binding signature with 0x19 embedded back-signature")
			}
			// VerifyKeySignature verifies BOTH the subkey binding signature AND the embedded 0x19 cross-signature.
			if err := ent.PrimaryKey.VerifyKeySignature(sk.PublicKey, sk.Sig); err != nil {
				t.Fatalf("subkey binding signature / 0x19 back-signature invalid: %v", err)
			}

			// Parse back into StoredKeyRecord and verify subkeys-only metadata.
			imported, err := ParseKeyMaterial(res.Armored, SourceImported, true)
			if err != nil {
				t.Fatalf("ParseKeyMaterial: %v", err)
			}
			if len(imported) != 1 {
				t.Fatalf("expected 1 imported record, got %d", len(imported))
			}
			impRec := imported[0]
			if !impRec.HasSecret || !impRec.PrimarySecretStripped || !impRec.PassphraseProtected {
				t.Fatalf("unexpected flags on imported subkeys-only record: HasSecret=%v Stripped=%v Protected=%v",
					impRec.HasSecret, impRec.PrimarySecretStripped, impRec.PassphraseProtected)
			}
			impSum := SummarizeEntity(ent, impRec, time.Now().UTC(), DefaultExpiryWarnDays)
			if !impSum.PrimarySecretStripped || !impSum.HasSecret {
				t.Fatalf("unexpected KeySummary flags: %+v", impSum)
			}

			// Wrong passphrase fails.
			if _, _, _, err := SelectSigningKey(imported, "", "", "wrong-pass", time.Now().UTC()); err == nil {
				t.Fatal("expected wrong passphrase to fail")
			}

			// Correct passphrase succeeds and signs; verify against original primary public key.
			_, priv, _, err := SelectSigningKey(imported, "", "", exportPass, time.Now().UTC())
			if err != nil {
				t.Fatalf("SelectSigningKey with valid passphrase: %v", err)
			}
			payload := []byte("release tarball payload for " + tc.name)
			sig, err := SignDetached(bytes.NewReader(payload), priv, true)
			if err != nil {
				t.Fatalf("SignDetached: %v", err)
			}
			origPubRing, err := BuildPublicKeyRing([]StoredKeyRecord{*rec})
			if err != nil {
				t.Fatal(err)
			}
			vr, err := VerifyDetached(bytes.NewReader(payload), bytes.NewReader(sig), origPubRing)
			if err != nil || !vr.Valid {
				t.Fatalf("VerifyDetached against original primary public key failed: err=%v vr=%+v", err, vr)
			}

			// Primary-key-only operations must return ErrPrimarySecretStripped.
			if _, _, err := RotateSigningSubkey(impRec, tc.preset, DefaultSubkeyLifetime, exportPass); !errors.Is(err, ErrPrimarySecretStripped) {
				t.Fatalf("RotateSigningSubkey expected ErrPrimarySecretStripped, got %v", err)
			}
			if _, _, err := RotateEncryptionSubkey(impRec, tc.preset, DefaultSubkeyLifetime, exportPass); !errors.Is(err, ErrPrimarySecretStripped) {
				t.Fatalf("RotateEncryptionSubkey expected ErrPrimarySecretStripped, got %v", err)
			}
			if _, _, err := RevokeSubkey(impRec, res.ExportedSubkeys[0].Fingerprint, "3", "test", exportPass); !errors.Is(err, ErrPrimarySecretStripped) {
				t.Fatalf("RevokeSubkey expected ErrPrimarySecretStripped, got %v", err)
			}
			unlockedImp, err := DecodeRecord(impRec, exportPass)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := GenerateRevocationCertificate(unlockedImp, packet.NoReason, "test", time.Now().UTC()); !errors.Is(err, ErrPrimarySecretStripped) {
				t.Fatalf("GenerateRevocationCertificate expected ErrPrimarySecretStripped, got %v", err)
			}

			// Primary secret material (raw serialized scalar) must NOT appear in exported bytes.
			if tc.wantV == 4 && tc.preset == PresetEd25519 {
				origEnt, err := DecodeRecord(*rec, "")
				if err != nil {
					t.Fatal(err)
				}
				var origPrivBuf bytes.Buffer
				if err := origEnt.PrivateKey.Serialize(&origPrivBuf); err != nil {
					t.Fatal(err)
				}
				if bytes.Contains(res.Armored, origPrivBuf.Bytes()) {
					t.Fatal("primary private key packet leaked into exported output")
				}
			}
		})
	}
}

func TestSubkeyExportSelectionAndIncludeDecrypt(t *testing.T) {
	rec, sum, err := GenerateKey(GenerateOptions{
		Name:   "Select Tester",
		Email:  "select@example.com",
		Preset: PresetEd25519,
	})
	if err != nil {
		t.Fatal(err)
	}
	var encFpr, signFpr string
	for _, sk := range sum.Subkeys {
		if strings.Contains(sk.Capabilities, "e") {
			encFpr = sk.Fingerprint
		}
		if strings.Contains(sk.Capabilities, "s") {
			signFpr = sk.Fingerprint
		}
	}
	if encFpr == "" || signFpr == "" {
		t.Fatalf("expected both encryption and signing subkeys, got %+v", sum.Subkeys)
	}

	// IncludeDecrypt adds encryption subkey alongside signing subkey.
	withDec, err := ExportPrivateKeyWithOptions(*rec, ExportPrivateKeyOptions{
		ExportPassphrase: "StrongExportPass#2026!",
		Mode:             ExportModeSigningSubkeysOnly,
		IncludeDecrypt:   true,
	})
	if err != nil {
		t.Fatalf("IncludeDecrypt export: %v", err)
	}
	if len(withDec.ExportedSubkeys) != 2 {
		t.Fatalf("expected 2 subkeys with IncludeDecrypt, got %d", len(withDec.ExportedSubkeys))
	}

	// Verify decrypt works with imported subkeys-only key.
	origPubRing, err := BuildPublicKeyRing([]StoredKeyRecord{*rec})
	if err != nil {
		t.Fatal(err)
	}
	ct, err := EncryptText(context.Background(), "secret ci payload", EncryptOptions{
		Recipients: origPubRing,
		Armor:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	impWithDec, err := ParseKeyMaterial(withDec.Armored, SourceImported, true)
	if err != nil {
		t.Fatal(err)
	}
	decEnt, err := DecodeRecord(impWithDec[0], "StrongExportPass#2026!")
	if err != nil {
		t.Fatal(err)
	}
	pt, _, err := DecryptText(context.Background(), []byte(ct), DecryptOptions{KeyRing: openpgp.EntityList{decEnt}})
	if err != nil || pt != "secret ci payload" {
		t.Fatalf("decrypt with subkeys-only key failed: err=%v pt=%q", err, pt)
	}

	// ExportModeAllSubkeys exports both active subkeys.
	allRes, err := ExportPrivateKeyWithOptions(*rec, ExportPrivateKeyOptions{
		ExportPassphrase: "StrongExportPass#2026!",
		Mode:             ExportModeAllSubkeys,
	})
	if err != nil || len(allRes.ExportedSubkeys) != 2 || !allRes.PrimaryStripped {
		t.Fatalf("ExportModeAllSubkeys unexpected result: err=%v count=%d stripped=%v", err, len(allRes.ExportedSubkeys), allRes.PrimaryStripped)
	}

	// Explicit SubkeyIDs with empty Mode strips primary and exports only requested encryption subkey.
	onlyEnc, err := ExportPrivateKeyWithOptions(*rec, ExportPrivateKeyOptions{
		ExportPassphrase: "StrongExportPass#2026!",
		SubkeyIDs:        []string{encFpr},
	})
	if err != nil {
		t.Fatalf("selected encryption subkey export: %v", err)
	}
	if !onlyEnc.PrimaryStripped || len(onlyEnc.ExportedSubkeys) != 1 || onlyEnc.ExportedSubkeys[0].Fingerprint != encFpr {
		t.Fatalf("unexpected selected export result: %+v", onlyEnc)
	}

	// Rejects empty SubkeyIDs in selected-subkeys mode, invalid ID, and revoked subkey.
	if _, err := ExportPrivateKeyWithOptions(*rec, ExportPrivateKeyOptions{
		ExportPassphrase: "StrongExportPass#2026!",
		Mode:             ExportModeSelectedSubkeys,
	}); err == nil {
		t.Fatal("expected error for empty SubkeyIDs")
	}
	if _, err := ExportPrivateKeyWithOptions(*rec, ExportPrivateKeyOptions{
		ExportPassphrase: "StrongExportPass#2026!",
		Mode:             ExportModeSelectedSubkeys,
		SubkeyIDs:        []string{"DEADBEEFDEADBEEF"},
	}); err == nil {
		t.Fatal("expected error for nonexistent subkey ID")
	}

	// Rejects revoked subkey selection, and fails closed when no active signing subkey remains!
	revRec, _, err := RevokeSubkey(*rec, signFpr, "3", "retire signing subkey", "")
	if err != nil {
		t.Fatalf("RevokeSubkey: %v", err)
	}
	if _, err := ExportPrivateKeyWithOptions(*revRec, ExportPrivateKeyOptions{
		ExportPassphrase: "StrongExportPass#2026!",
		Mode:             ExportModeSelectedSubkeys,
		SubkeyIDs:        []string{signFpr},
	}); err == nil {
		t.Fatal("expected error exporting revoked subkey")
	}
	// Crucial fail-closed check: primary key is active and can certify/sign, yet NO active signing subkey exists!
	if _, err := ExportPrivateKeyWithOptions(*revRec, ExportPrivateKeyOptions{
		ExportPassphrase: "StrongExportPass#2026!",
		Mode:             ExportModeSigningSubkeysOnly,
	}); err == nil {
		t.Fatal("expected fail-closed error when no active signing subkey exists")
	}

	// Require export passphrase unless AllowUnencryptedDangerous is set.
	if _, err := ExportPrivateKeyWithOptions(*rec, ExportPrivateKeyOptions{
		Mode: ExportModeSigningSubkeysOnly,
	}); err == nil {
		t.Fatal("expected error when export passphrase is empty")
	}

	// Primary-only key (no signing subkey) created via openpgp.NewEntity fails closed!
	now := time.Now().UTC().Truncate(time.Second)
	cfg, err := keyConfigForPreset(PresetEd25519, DefaultPrimaryLifetime, now)
	if err != nil {
		t.Fatal(err)
	}
	primaryOnlyEnt, err := openpgp.NewEntity("Primary Only", "", "po@example.com", cfg)
	if err != nil {
		t.Fatal(err)
	}
	poArmored, err := SerializeEntityArmored(primaryOnlyEnt, true)
	if err != nil {
		t.Fatal(err)
	}
	poRecs, err := ParseKeyMaterial([]byte(poArmored), SourceImported, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ExportPrivateKeyWithOptions(poRecs[0], ExportPrivateKeyOptions{
		ExportPassphrase: "StrongExportPass#2026!",
		Mode:             ExportModeSigningSubkeysOnly,
	}); err == nil {
		t.Fatal("expected fail-closed error for primary-only key with no signing subkey")
	}
}

func TestSubkeyExportRealGPGInterop(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("MSYS2 gpg on Windows does not accept native Windows GNUPGHOME paths; verified on Linux & macOS")
	}
	gpgBin, err := exec.LookPath("gpg")
	if err != nil {
		t.Skip("gpg not installed on host")
	}

	rec, _, err := GenerateKey(GenerateOptions{
		Name:   "GPG Interop CI",
		Email:  "gpg-ci@example.com",
		Preset: PresetEd25519,
	})
	if err != nil {
		t.Fatal(err)
	}
	pass, err := GenerateCIStrongPassphrase()
	if err != nil {
		t.Fatal(err)
	}
	res, err := ExportPrivateKeyWithOptions(*rec, ExportPrivateKeyOptions{
		ExportPassphrase: pass,
		Mode:             ExportModeSigningSubkeysOnly,
	})
	if err != nil {
		t.Fatalf("ExportPrivateKeyWithOptions: %v", err)
	}

	// Use a short /tmp path so gpg-agent Unix domain sockets stay well under macOS 104-byte UNIX_PATH_MAX.
	gpgHome, err := os.MkdirTemp("/tmp", "mgpg-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if gpgconfBin, err := exec.LookPath("gpgconf"); err == nil {
			_ = exec.Command(gpgconfBin, "--homedir", gpgHome, "--kill", "gpg-agent").Run()
		}
		_ = os.RemoveAll(gpgHome)
	})
	if err := os.Chmod(gpgHome, 0o700); err != nil {
		t.Fatal(err)
	}
	runGPG := func(stdin []byte, args ...string) string {
		t.Helper()
		cmd := exec.Command(gpgBin, append([]string{"--homedir", gpgHome, "--batch", "--no-tty"}, args...)...)
		cmd.Stdin = bytes.NewReader(stdin)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("gpg %v failed: %v\noutput:\n%s", args, err, string(out))
		}
		return string(out)
	}

	// Import subkeys-only secret key into isolated GNUPGHOME.
	runGPG(res.Armored, "--import")

	// Verify human-readable listing shows sec# (offline primary key) and ssb (signing subkey present).
	human := runGPG(nil, "--list-secret-keys")
	if !strings.Contains(human, "sec#") {
		t.Fatalf("expected gpg --list-secret-keys to show sec# (offline primary), got:\n%s", human)
	}
	if !strings.Contains(human, "ssb ") {
		t.Fatalf("expected gpg --list-secret-keys to show ssb (active signing subkey), got:\n%s", human)
	}
	// Verify --with-colons token field (field 15, 0-indexed 14) is '#' for sec and '+' for ssb.
	colons := runGPG(nil, "--list-secret-keys", "--with-colons")
	var sawOfflineSec, sawPresentSsb bool
	for _, line := range strings.Split(colons, "\n") {
		fields := strings.Split(line, ":")
		if len(fields) <= 14 {
			continue
		}
		if fields[0] == "sec" && fields[14] == "#" {
			sawOfflineSec = true
		}
		if fields[0] == "ssb" && fields[14] == "+" {
			sawPresentSsb = true
		}
		if fields[0] == "ssb" && fields[14] == "#" {
			t.Fatalf("did not expect stripped signing subkey in colon output:\n%s", colons)
		}
	}
	if !sawOfflineSec || !sawPresentSsb {
		t.Fatalf("expected sec field[14]='#' and ssb field[14]='+' in colon output (sec=%v ssb=%v):\n%s", sawOfflineSec, sawPresentSsb, colons)
	}

	// Sign a file with gpg using the generated passphrase and verify with both gpg and mygo-gpg.
	dataPath := filepath.Join(t.TempDir(), "artifact.bin")
	sigPath := dataPath + ".asc"
	data := []byte("real gpg interop payload 2026")
	if err := os.WriteFile(dataPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	runGPG([]byte(pass), "--pinentry-mode", "loopback", "--passphrase-fd", "0", "--yes", "--armor", "--detach-sign", "-o", sigPath, dataPath)
	runGPG(nil, "--verify", sigPath, dataPath)

	sigBytes, err := os.ReadFile(sigPath)
	if err != nil {
		t.Fatal(err)
	}
	origPubRing, err := BuildPublicKeyRing([]StoredKeyRecord{*rec})
	if err != nil {
		t.Fatal(err)
	}
	vr, err := VerifyDetached(bytes.NewReader(data), bytes.NewReader(sigBytes), origPubRing)
	if err != nil || !vr.Valid {
		t.Fatalf("mygo-gpg failed to verify gpg subkey signature: err=%v vr=%+v", err, vr)
	}
}

func makeDualUseTestKeyRecord(t *testing.T) (StoredKeyRecord, string) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	cfg, err := keyConfigForPreset(PresetRSA3072, DefaultPrimaryLifetime, now)
	if err != nil {
		t.Fatal(err)
	}
	ent, err := openpgp.NewEntity("Dual Use", "", "dual@example.com", cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(ent.Subkeys) == 0 {
		if err := ent.AddEncryptionSubkey(cfg); err != nil {
			t.Fatal(err)
		}
	}
	if len(ent.Subkeys) != 1 {
		t.Fatalf("expected 1 subkey, got %d", len(ent.Subkeys))
	}
	sk := &ent.Subkeys[0]
	backSig := &packet.Signature{
		SigType:      packet.SigTypePrimaryKeyBinding,
		PubKeyAlgo:   sk.PublicKey.PubKeyAlgo,
		Hash:         cfg.Hash(),
		CreationTime: now,
		IssuerKeyId:  &sk.PublicKey.KeyId,
	}
	if err := backSig.CrossSignKey(sk.PublicKey, ent.PrimaryKey, sk.PrivateKey, cfg); err != nil {
		t.Fatalf("sign primary key binding back-sig: %v", err)
	}
	sk.Sig.FlagSign = true
	sk.Sig.FlagEncryptCommunications = true
	sk.Sig.FlagEncryptStorage = true
	sk.Sig.EmbeddedSignature = backSig
	sk.Sig.CreationTime = now
	if err := sk.Sig.SignKey(sk.PublicKey, ent.PrivateKey, cfg); err != nil {
		t.Fatalf("re-sign dual-use subkey binding: %v", err)
	}
	armored, err := SerializeEntityArmored(ent, true)
	if err != nil {
		t.Fatal(err)
	}
	recs, err := ParseKeyMaterial([]byte(armored), SourceImported, true)
	if err != nil || len(recs) != 1 {
		t.Fatalf("ParseKeyMaterial dual-use: err=%v len=%d", err, len(recs))
	}
	return recs[0], FingerprintHex(sk.PublicKey)
}

func TestSubkeyExportDualUseSubkeyProtection(t *testing.T) {
	rec, dualFpr := makeDualUseTestKeyRecord(t)

	// 1. signing-subkeys without IncludeDecrypt MUST fail closed on dual-use subkey.
	_, err := ExportPrivateKeyWithOptions(rec, ExportPrivateKeyOptions{
		ExportPassphrase: "StrongExportPass#2026!",
		Mode:             ExportModeSigningSubkeysOnly,
		IncludeDecrypt:   false,
	})
	if err == nil {
		t.Fatal("expected fail-closed error when only active signing subkey is dual-use (sign+encrypt)")
	}
	if !strings.Contains(err.Error(), "also carries encryption capability") || !strings.Contains(err.Error(), "--include-decrypt") {
		t.Fatalf("unexpected dual-use error message: %v", err)
	}

	// 2. signing-subkeys WITH IncludeDecrypt MUST succeed and export dual-use subkey exactly once.
	withDec, err := ExportPrivateKeyWithOptions(rec, ExportPrivateKeyOptions{
		ExportPassphrase: "StrongExportPass#2026!",
		Mode:             ExportModeSigningSubkeysOnly,
		IncludeDecrypt:   true,
	})
	if err != nil {
		t.Fatalf("dual-use export with IncludeDecrypt=true failed: %v", err)
	}
	if !withDec.PrimaryStripped || len(withDec.ExportedSubkeys) != 1 {
		t.Fatalf("expected 1 deduplicated dual-use subkey with PrimaryStripped=true, got stripped=%v count=%d", withDec.PrimaryStripped, len(withDec.ExportedSubkeys))
	}
	if withDec.ExportedSubkeys[0].Fingerprint != dualFpr {
		t.Fatalf("expected dual subkey %s, got %s", dualFpr, withDec.ExportedSubkeys[0].Fingerprint)
	}
	if !strings.Contains(withDec.ExportedSubkeys[0].Capabilities, "s") || !strings.Contains(withDec.ExportedSubkeys[0].Capabilities, "e") {
		t.Fatalf("expected both 's' and 'e' capabilities, got %q", withDec.ExportedSubkeys[0].Capabilities)
	}

	// 3. Explicit SubkeyIDs selection MUST succeed.
	explicitRes, err := ExportPrivateKeyWithOptions(rec, ExportPrivateKeyOptions{
		ExportPassphrase: "StrongExportPass#2026!",
		SubkeyIDs:        []string{dualFpr},
	})
	if err != nil {
		t.Fatalf("dual-use explicit SubkeyIDs export failed: %v", err)
	}
	if !explicitRes.PrimaryStripped || len(explicitRes.ExportedSubkeys) != 1 || explicitRes.ExportedSubkeys[0].Fingerprint != dualFpr {
		t.Fatalf("unexpected explicit dual-use result: %+v", explicitRes)
	}
}
