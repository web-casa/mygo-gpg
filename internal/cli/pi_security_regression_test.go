package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/pquerna/otp/totp"
	"github.com/web-casa/mygo-gpg/internal/app"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/prompt"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

func TestPIP102CIDecryptFailClosedSignatureVerification(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	// Create recipient key and an unrelated attacker signing key.
	recipRec, _, err := pgp.GenerateKey(pgp.GenerateOptions{Name: "Recip", Email: "recip@example.com", Preset: pgp.PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	otherRec, _, err := pgp.GenerateKey(pgp.GenerateOptions{Name: "Other", Email: "other@example.com", Preset: pgp.PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}

	const keyPass = "CIKeyPass#2026!"
	recipPriv, err := pgp.ExportPrivateKey(*recipRec, "", keyPass, false)
	if err != nil {
		t.Fatal(err)
	}
	recipPub, err := pgp.ExportPublicKey(*recipRec, true)
	if err != nil {
		t.Fatal(err)
	}

	keyPath := filepath.Join(tmp, "recip.key")
	passPath := filepath.Join(tmp, "recip.pass")
	pubPath := filepath.Join(tmp, "recip.pub")
	if err := os.WriteFile(keyPath, recipPriv, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(passPath, []byte(keyPass+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubPath, recipPub, 0o644); err != nil {
		t.Fatal(err)
	}

	recipPubEnt, err := pgp.DecodeRecordPublic(*recipRec)
	if err != nil {
		t.Fatal(err)
	}
	recipPrivEnt, err := pgp.DecodeRecord(*recipRec, "")
	if err != nil {
		t.Fatal(err)
	}
	otherPrivEnt, err := pgp.DecodeRecord(*otherRec, "")
	if err != nil {
		t.Fatal(err)
	}

	plain := filepath.Join(tmp, "payload.txt")
	if err := os.WriteFile(plain, []byte("release-binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	unsignedEnc := filepath.Join(tmp, "unsigned.gpg")
	badSigEnc := filepath.Join(tmp, "badsig.gpg")
	validSigEnc := filepath.Join(tmp, "validsig.gpg")
	if _, err := pgp.EncryptFile(ctx, plain, unsignedEnc, pgp.EncryptOptions{Recipients: openpgp.EntityList{recipPubEnt}}); err != nil {
		t.Fatal(err)
	}
	if _, err := pgp.EncryptFile(ctx, plain, badSigEnc, pgp.EncryptOptions{Recipients: openpgp.EntityList{recipPubEnt}, Signer: otherPrivEnt}); err != nil {
		t.Fatal(err)
	}
	if _, err := pgp.EncryptFile(ctx, plain, validSigEnc, pgp.EncryptOptions{Recipients: openpgp.EntityList{recipPubEnt}, Signer: recipPrivEnt}); err != nil {
		t.Fatal(err)
	}

	runCLI := func(args ...string) (string, error) {
		var out, errOut bytes.Buffer
		err := Execute(args, &out, &errOut, hwunlock.NewRegistry())
		return out.String(), err
	}

	// 1. --pubkey rejects unsigned payload AND leaves no output file.
	outUnsigned := filepath.Join(tmp, "out-unsigned.txt")
	if _, err := runCLI("ci", "decrypt", "--json", "--key-file", keyPath, "--passphrase-file", passPath, "--pubkey", pubPath, "-o", outUnsigned, unsignedEnc); err == nil {
		t.Fatal("PI-P1-02: ci decrypt --pubkey MUST reject unsigned payload")
	}
	if _, err := os.Stat(outUnsigned); !os.IsNotExist(err) {
		t.Fatalf("PI-P1-02: output file must not be written for unsigned payload: %v", err)
	}

	// 2. --pubkey rejects invalid/wrong-key signed payload AND leaves no output file.
	outBad := filepath.Join(tmp, "out-bad.txt")
	if _, err := runCLI("ci", "decrypt", "--json", "--key-file", keyPath, "--passphrase-file", passPath, "--pubkey", pubPath, "-o", outBad, badSigEnc); err == nil {
		t.Fatal("PI-P1-02: ci decrypt --pubkey MUST reject invalidly signed payload")
	}
	if _, err := os.Stat(outBad); !os.IsNotExist(err) {
		t.Fatalf("PI-P1-02: output file must not be written for invalidly signed payload: %v", err)
	}

	// 3. --pubkey succeeds on validly signed payload.
	outValid := filepath.Join(tmp, "out-valid.txt")
	if stdout, err := runCLI("ci", "decrypt", "--json", "--key-file", keyPath, "--passphrase-file", passPath, "--pubkey", pubPath, "-o", outValid, validSigEnc); err != nil {
		t.Fatalf("ci decrypt valid signed failed: %v (%s)", err, stdout)
	}
	got, err := os.ReadFile(outValid)
	if err != nil || string(got) != "release-binary" {
		t.Fatalf("unexpected decrypted output: %q err=%v", string(got), err)
	}

	// 4. --allow-unverified-sig explicitly opts out when --pubkey is supplied.
	outOptOut := filepath.Join(tmp, "out-optout.txt")
	if stdout, err := runCLI("ci", "decrypt", "--json", "--key-file", keyPath, "--passphrase-file", passPath, "--pubkey", pubPath, "--allow-unverified-sig", "-o", outOptOut, unsignedEnc); err != nil {
		t.Fatalf("ci decrypt --allow-unverified-sig failed: %v (%s)", err, stdout)
	}

	// 5. Flag validation errors.
	if _, err := runCLI("ci", "decrypt", "--json", "--key-file", keyPath, "--passphrase-file", passPath, "--require-valid-sig", "-o", filepath.Join(tmp, "x"), unsignedEnc); err == nil {
		t.Fatal("expected error for --require-valid-sig without --pubkey")
	}
	if _, err := runCLI("ci", "decrypt", "--json", "--key-file", keyPath, "--passphrase-file", passPath, "--pubkey", pubPath, "--require-valid-sig", "--allow-unverified-sig", "-o", filepath.Join(tmp, "y"), unsignedEnc); err == nil {
		t.Fatal("expected conflict error for --require-valid-sig + --allow-unverified-sig")
	}
}

func TestPIP108CLIProfileDeleteAuth(t *testing.T) {
	ctx := context.Background()
	hw := hwunlock.NewMockProvider(hwunlock.TrustTierHardware)
	reg := hwunlock.NewRegistry(hw)
	dataDir := t.TempDir()
	tmp := t.TempDir()

	svc, err := app.NewService(dataDir, reg)
	if err != nil {
		t.Fatal(err)
	}
	pEmpty, err := svc.CreateProfile("Empty", "shield", "blue", false)
	if err != nil {
		t.Fatal(err)
	}
	pNormal, err := svc.CreateProfile("Normal", "shield", "blue", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.SelectProfile(pNormal.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InitVault(ctx, vault.InitOptions{Username: "bob", Password: "NormalPassword#2026!"}); err != nil {
		t.Fatal(err)
	}
	pHS, err := svc.CreateProfile("HighSec", "shield", "red", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.SelectProfile(pHS.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InitVault(ctx, vault.InitOptions{Username: "carol", Password: "HighSecPassword#2026!"}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.EnrollHardwareSlot(ctx, hw.Kind(), "Carol HW"); err != nil {
		t.Fatal(err)
	}
	hsCfg := vault.DefaultSettings()
	hsCfg.HighSecurityPerOp = true
	if _, err := svc.UpdateSettings(ctx, hsCfg); err != nil {
		t.Fatal(err)
	}

	run := func(args ...string) error {
		var out, errOut bytes.Buffer
		return Execute(append([]string{"--data-dir", dataDir, "--json"}, args...), &out, &errOut, reg)
	}

	// Uninitialized profile deletes cleanly with --yes.
	if err := run("profile", "delete", pEmpty.Name, "--yes"); err != nil {
		t.Fatalf("delete empty profile failed: %v", err)
	}

	// Normal initialized profile: wrong --password-file fails, right --password-file succeeds.
	wrongPW := filepath.Join(tmp, "wrong.pw")
	rightPW := filepath.Join(tmp, "right.pw")
	_ = os.WriteFile(wrongPW, []byte("WrongPassword#2026!\n"), 0o600)
	_ = os.WriteFile(rightPW, []byte("NormalPassword#2026!\n"), 0o600)
	if err := run("profile", "delete", pNormal.Name, "--yes", "--password-file", wrongPW); err == nil {
		t.Fatal("expected wrong --password-file to fail")
	}
	if err := run("profile", "delete", pNormal.Name, "--yes", "--password-file", rightPW); err != nil {
		t.Fatalf("expected right --password-file to succeed: %v", err)
	}

	// HighSec profile: --password-file rejected, --hardware succeeds.
	hsPW := filepath.Join(tmp, "hs.pw")
	_ = os.WriteFile(hsPW, []byte("HighSecPassword#2026!\n"), 0o600)
	if err := run("profile", "delete", pHS.Name, "--yes", "--password-file", hsPW); err == nil {
		t.Fatal("expected --password-file to be rejected for HighSec vault")
	}
	if err := run("profile", "delete", pHS.Name, "--yes", "--hardware"); err != nil {
		t.Fatalf("expected --hardware delete for HighSec vault to succeed: %v", err)
	}
}

func TestPIP216RotateTOTPJSONContract(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	tmp := t.TempDir()
	const masterPw = "RotateTOTPPass#2026!"

	svc, err := app.NewService(dataDir, hwunlock.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	initRes, err := svc.InitVault(ctx, vault.InitOptions{Username: "alice", Password: masterPw})
	if err != nil {
		t.Fatal(err)
	}
	pwFile := filepath.Join(tmp, "vault.pw")
	if err := os.WriteFile(pwFile, []byte(masterPw+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MYGO_GPG_VAULT_PASSWORD_FILE", pwFile)

	curCode, err := totp.GenerateCode(initRes.TOTPSecret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	dr := &dynamicTOTPReader{errBuf: &errBuf, re: regexp.MustCompile(`New TOTP Secret:\s+([A-Z2-7]+)`)}
	prompt.SetReader(io.MultiReader(strings.NewReader(curCode+"\n"), dr))
	defer prompt.SetReader(nil)

	if err := Execute([]string{"--data-dir", dataDir, "vault", "rotate-totp", "--json"}, &out, &errBuf, hwunlock.NewRegistry()); err != nil {
		t.Fatalf("vault rotate-totp failed: %v\nstdout=%s\nstderr=%s", err, out.String(), errBuf.String())
	}
	var env jsonEnvelope
	if err := json.Unmarshal(out.Bytes(), &env); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out.String())
	}
	data, ok := env.Data.(map[string]any)
	if !ok {
		t.Fatalf("expected object data, got %T", env.Data)
	}
	if data["rotated"] != true {
		t.Fatalf("expected rotated=true, got %+v", data)
	}
	sec, _ := data["totp_secret"].(string)
	url, _ := data["provision_url"].(string)
	if sec == "" || !strings.HasPrefix(url, "otpauth://") {
		t.Fatalf("PI-P2-16: expected totp_secret and provision_url in JSON output, got %+v", data)
	}
}

func TestPIP217PGPSubcommandsHaveIndependentFlags(t *testing.T) {
	rc := &rootContext{out: io.Discard, errOut: io.Discard, hwRegistry: hwunlock.NewRegistry()}
	pgpCmd := rc.newPGPCmd()
	sub := map[string]func(string, string) error{}
	for _, c := range pgpCmd.Commands() {
		cmd := c
		sub[cmd.Name()] = func(flag, val string) error {
			return cmd.Flags().Set(flag, val)
		}
	}
	if err := sub["encrypt"]("output", "enc.gpg"); err != nil {
		t.Fatal(err)
	}
	for _, c := range pgpCmd.Commands() {
		if c.Name() == "encrypt" {
			continue
		}
		if got := c.Flags().Lookup("output").Value.String(); got != "" {
			t.Fatalf("PI-P2-17: setting --output on pgp encrypt bled into pgp %s (%q)", c.Name(), got)
		}
	}
}
