package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/pquerna/otp/totp"
	"github.com/web-casa/mygo-gpg/internal/app"
	"github.com/web-casa/mygo-gpg/internal/auth"
	"github.com/web-casa/mygo-gpg/internal/crypto"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/pgp"
)

func TestCodexC08AndC09CIEncryptSubkeyAndSigningActivation(t *testing.T) {
	tmp := t.TempDir()
	ctx := context.Background()

	// Create a key and rotate its signing subkey so we have two distinct signing subkeys.
	rec, _, err := pgp.GenerateKey(pgp.GenerateOptions{
		Name:   "CI Subkey",
		Email:  "ci-sub@example.com",
		Preset: pgp.PresetEd25519,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec, _, err = pgp.RotateSigningSubkey(*rec, pgp.PresetEd25519, 365*24*time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}
	ent, err := pgp.DecodeRecord(*rec, "")
	if err != nil {
		t.Fatal(err)
	}
	var signSubkeys []string
	for _, sk := range ent.Subkeys {
		if sk.Sig != nil && sk.Sig.FlagSign && sk.PublicKey != nil {
			signSubkeys = append(signSubkeys, pgp.FingerprintHex(sk.PublicKey))
		}
	}
	if len(signSubkeys) < 2 {
		t.Fatalf("expected at least 2 signing subkeys, got %v", signSubkeys)
	}
	// Explicitly select the OLDER (non-default) signing subkey to prove --subkey is honored.
	targetSubkeyFpr := signSubkeys[0]
	targetSubkeyID := targetSubkeyFpr[len(targetSubkeyFpr)-16:]

	privBytes, err := pgp.ExportPrivateKey(*rec, "", "CIPass#2026!", false)
	if err != nil {
		t.Fatal(err)
	}
	pubBytes, err := pgp.ExportPublicKey(*rec, true)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(tmp, "ci.key")
	passPath := filepath.Join(tmp, "ci.pass")
	pubPath := filepath.Join(tmp, "ci.pub.asc")
	inFile := filepath.Join(tmp, "payload.bin")
	_ = os.WriteFile(keyPath, privBytes, 0o600)
	_ = os.WriteFile(passPath, []byte("CIPass#2026!\n"), 0o600)
	_ = os.WriteFile(pubPath, pubBytes, 0o644)
	_ = os.WriteFile(inFile, []byte("codex ci encrypt test"), 0o644)

	runJSON := func(args ...string) (jsonEnvelope, error) {
		var out, errOut bytes.Buffer
		err := Execute(append(args, "--json"), &out, &errOut, hwunlock.NewRegistry())
		var env jsonEnvelope
		if jErr := json.Unmarshal(out.Bytes(), &env); jErr != nil {
			t.Fatalf("invalid JSON for %v: %q (%v)", args, out.String(), jErr)
		}
		return env, err
	}

	// Ensure MYGO_GPG_CI_KEY_FILE starts empty.
	t.Setenv(app.EnvCIKeyFile, "")
	t.Setenv(app.EnvCIPassphraseFile, "")
	t.Setenv(app.EnvCIPassphrase, "")

	// CODEX-C-08: ci encrypt --subkey must sign with the explicitly selected subkey.
	encSub := filepath.Join(tmp, "subkey.gpg")
	env, err := runJSON("ci", "encrypt", "--pubkey", pubPath, "--key-file", keyPath, "--passphrase-file", passPath, "--subkey", targetSubkeyID, "-o", encSub, inFile)
	if err != nil || !env.OK {
		t.Fatalf("CODEX-C-08 ci encrypt --subkey failed: env=%+v err=%v", env, err)
	}
	ctBytes, err := os.ReadFile(encSub)
	if err != nil {
		t.Fatal(err)
	}
	_, decRes, err := pgp.DecryptText(ctx, ctBytes, pgp.DecryptOptions{
		KeyRing: openpgp.EntityList{ent},
	})
	if err != nil || !decRes.IsSigned || !decRes.SignatureValid {
		t.Fatalf("CODEX-C-08 decrypt failed: res=%+v err=%v", decRes, err)
	}
	if !strings.EqualFold(decRes.SignerFpr, targetSubkeyFpr) {
		t.Fatalf("CODEX-C-08: expected signature from subkey %s, got %s", targetSubkeyFpr, decRes.SignerFpr)
	}

	// CODEX-C-09: --sign, --passphrase-file, or --subkey without key source MUST fail cleanly.
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"sign_without_key", []string{"ci", "encrypt", "--pubkey", pubPath, "--sign", "-o", filepath.Join(tmp, "f1.gpg"), inFile}},
		{"passphrase_without_key", []string{"ci", "encrypt", "--pubkey", pubPath, "--passphrase-file", passPath, "-o", filepath.Join(tmp, "f2.gpg"), inFile}},
		{"subkey_without_key", []string{"ci", "encrypt", "--pubkey", pubPath, "--subkey", targetSubkeyID, "-o", filepath.Join(tmp, "f3.gpg"), inFile}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, err := runJSON(tc.args...)
			if err == nil || env.OK {
				t.Fatalf("CODEX-C-09 %s: expected error, got env=%+v err=%v", tc.name, env, err)
			}
			if !strings.Contains(env.Error, app.EnvCIKeyFile) {
				t.Fatalf("CODEX-C-09 %s: expected error mentioning %s, got %q", tc.name, app.EnvCIKeyFile, env.Error)
			}
		})
	}

	// CODEX-C-09: unsigned when no signing flags or env are set.
	encUnsigned := filepath.Join(tmp, "unsigned.gpg")
	env, err = runJSON("ci", "encrypt", "--pubkey", pubPath, "-o", encUnsigned, inFile)
	if err != nil || !env.OK {
		t.Fatalf("unsigned ci encrypt failed: env=%+v err=%v", env, err)
	}
	ctUnsigned, _ := os.ReadFile(encUnsigned)
	_, decUnsigned, err := pgp.DecryptText(ctx, ctUnsigned, pgp.DecryptOptions{KeyRing: openpgp.EntityList{ent}})
	if err != nil || decUnsigned.IsSigned {
		t.Fatalf("expected unsigned ciphertext, got res=%+v err=%v", decUnsigned, err)
	}

	// CODEX-C-09: MYGO_GPG_CI_KEY_FILE triggers signing even without --key-file or --sign.
	t.Setenv(app.EnvCIKeyFile, keyPath)
	t.Setenv(app.EnvCIPassphraseFile, passPath)
	encEnv := filepath.Join(tmp, "env-signed.gpg")
	env, err = runJSON("ci", "encrypt", "--pubkey", pubPath, "-o", encEnv, inFile)
	if err != nil || !env.OK {
		t.Fatalf("CODEX-C-09 env-triggered ci encrypt failed: env=%+v err=%v", env, err)
	}
	ctEnv, _ := os.ReadFile(encEnv)
	_, decEnv, err := pgp.DecryptText(ctx, ctEnv, pgp.DecryptOptions{KeyRing: openpgp.EntityList{ent}})
	if err != nil || !decEnv.IsSigned || !decEnv.SignatureValid {
		t.Fatalf("CODEX-C-09: expected env-triggered signed ciphertext, got res=%+v err=%v", decEnv, err)
	}
}

func TestCodexC10ExportPubJSONFormatAndBinaryLossless(t *testing.T) {
	dataDir := t.TempDir()
	r := &cliRunner{t: t, dataDir: dataDir}
	const masterPw = "StrongMasterPass#2026!"
	pwFile := filepath.Join(t.TempDir(), "pw.txt")
	_ = os.WriteFile(pwFile, []byte(masterPw+"\n"), 0o600)
	t.Setenv("MYGO_GPG_VAULT_PASSWORD_FILE", pwFile)

	initData := r.mustRunJSON(masterPw+"\n"+masterPw+"\n", "vault", "init", "--username", "alice")
	totpSecret := initData["totp_secret"].(string)
	freshTOTP := func() string {
		if matches, err := filepath.Glob(filepath.Join(dataDir, "vaults", "*", "totp_replay.json")); err == nil {
			for _, m := range matches {
				_ = os.Remove(m)
			}
		}
		code, err := totp.GenerateCode(totpSecret, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		return code
	}

	genData := r.mustRunJSON(freshTOTP()+"\n", "key", "generate", "--name", "Alice", "--email", "alice@example.com")
	fpr := genData["fingerprint"].(string)

	// Armored JSON output: backward-compatible "armored" field + "format": "armored".
	armData := r.mustRunJSON(freshTOTP()+"\n", "key", "export-pub", fpr)
	if armData["format"] != "armored" {
		t.Fatalf("CODEX-C-10: expected format=armored, got %+v", armData)
	}
	armStr, _ := armData["armored"].(string)
	if !strings.Contains(armStr, "BEGIN PGP PUBLIC KEY BLOCK") {
		t.Fatalf("CODEX-C-10: expected armored block, got %q", armStr)
	}

	// Binary JSON output: "format": "binary" + lossless "base64" matching raw human stdout bytes.
	binData := r.mustRunJSON(freshTOTP()+"\n", "key", "export-pub", "--binary", fpr)
	if binData["format"] != "binary" {
		t.Fatalf("CODEX-C-10: expected format=binary, got %+v", binData)
	}
	if _, hasArmored := binData["armored"]; hasArmored {
		t.Fatalf("CODEX-C-10: binary JSON MUST NOT contain armored field: %+v", binData)
	}
	b64, ok := binData["base64"].(string)
	if !ok || b64 == "" {
		t.Fatalf("CODEX-C-10: missing base64 field in binary JSON: %+v", binData)
	}
	decoded, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(decoded) == 0 {
		t.Fatalf("CODEX-C-10: invalid base64 payload: err=%v len=%d", err, len(decoded))
	}

	rawOut, errOut, err := r.run(freshTOTP()+"\n", "key", "export-pub", "--binary", fpr)
	if err != nil {
		t.Fatalf("binary export-pub human stdout failed: %v stderr=%s", err, errOut)
	}
	if !bytes.Equal([]byte(rawOut), decoded) {
		t.Fatalf("CODEX-C-10: decoded JSON base64 (%d bytes) did not match raw binary stdout (%d bytes)", len(decoded), len(rawOut))
	}
}

func TestCodexA06MigrateGPGToolsHumanOutputPrintsTOTP(t *testing.T) {
	workDir := t.TempDir()
	legPath := buildSyntheticLegacyBackupNoTOTP(t, workDir, "LegacyPass#2026!")

	migRunner := &cliRunner{t: t, dataDir: t.TempDir()}
	out, errOut, err := migRunner.run("LegacyPass#2026!\n", "migrate", "gpgtools", legPath)
	if err != nil {
		t.Fatalf("migrate gpgtools human output failed: %v stdout=%q stderr=%q", err, out, errOut)
	}
	if !strings.Contains(out, "New TOTP Secret: ") {
		t.Fatalf("CODEX-A-06: expected human output to print New TOTP Secret, got:\n%s", out)
	}
	if !strings.Contains(out, "New TOTP URL: otpauth://totp/") {
		t.Fatalf("CODEX-A-06: expected human output to print New TOTP URL, got:\n%s", out)
	}

	// Extract secret from output and verify it validates against auth.ValidateTOTP.
	var secret string
	for line := range strings.SplitSeq(out, "\n") {
		if after, ok := strings.CutPrefix(strings.TrimSpace(line), "New TOTP Secret: "); ok {
			secret = strings.TrimSpace(after)
			break
		}
	}
	code, err := totp.GenerateCode(secret, time.Now().UTC())
	if err != nil || !auth.ValidateTOTP(secret, code) {
		t.Fatalf("CODEX-A-06: printed TOTP secret %q invalid: err=%v", secret, err)
	}
}

func buildSyntheticLegacyBackupNoTOTP(t *testing.T, dir, legacyPass string) string {
	t.Helper()
	rec, _, err := pgp.GenerateKey(pgp.GenerateOptions{Name: "LegacyNoTOTP", Email: "leg-nototp@example.com", Preset: pgp.PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	rawSec, _ := pgp.ExportPrivateKey(*rec, "", "", true)
	var tarBuf bytes.Buffer
	gw := gzip.NewWriter(&tarBuf)
	tw := tar.NewWriter(gw)
	_ = tw.WriteHeader(&tar.Header{Name: "secring.gpg", Typeflag: tar.TypeReg, Size: int64(len(rawSec)), Mode: 0o600})
	_, _ = tw.Write(rawSec)
	_ = tw.Close()
	_ = gw.Close()

	wrap := func(secret string, mat []byte) crypto.WrappedKey {
		salt, _ := crypto.RandomBytes(16)
		params := crypto.KDFParams{Time: 1, Memory: 8 * 1024, Threads: 1, KeyLen: 32}
		kek, _ := crypto.DeriveKey(secret, salt, params)
		box, _ := crypto.EncryptWithAAD(kek, mat, nil)
		return crypto.WrappedKey{Salt: base64.StdEncoding.EncodeToString(salt), Params: params, Blob: box}
	}
	rk, _ := crypto.RandomBytes(32)
	dk, _ := crypto.RandomBytes(32)
	lv, _ := json.Marshal(map[string]any{}) // No totp_secret!
	ev, _ := crypto.EncryptWithAAD(rk, lv, []byte("gpgtools:vault:v2:legadmin"))
	lp, _ := json.Marshal(map[string]any{
		"state": map[string]any{
			"version":              2,
			"username":             "legadmin",
			"created_at":           time.Now().UTC(),
			"root_key_by_password": wrap(legacyPass, rk),
			"root_key_by_recovery": wrap("OFF", rk),
		},
		"encrypted_vault":  ev,
		"gpg_home_archive": base64.StdEncoding.EncodeToString(tarBuf.Bytes()),
	})
	sp, _ := crypto.EncryptWithAAD(dk, lp, []byte("gpgtools:backup:v2:legadmin"))
	env, _ := json.Marshal(map[string]any{
		"version":                  2,
		"username":                 "legadmin",
		"exported_at":              time.Now().UTC(),
		"data_key_by_password":     wrap(legacyPass, dk),
		"data_key_by_recovery_key": wrap("OFF", dk),
		"payload":                  sp,
	})
	p := filepath.Join(dir, "legacy-nototp.gpgvault")
	if err := os.WriteFile(p, env, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
