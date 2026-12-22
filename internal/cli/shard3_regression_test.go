package cli

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/web-casa/mygo-gpg/internal/app"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

func TestS3P21CIEncryptImplicitSignWithKeyB64(t *testing.T) {
	f := newCLIExportTestFixture(t)
	keySum := f.generateKey(t, "CI B64 Encrypt Sign", "cib64@example.com", pgp.PresetEd25519, true)

	pubPath := filepath.Join(f.workDir, "recipient.asc")
	if _, _, err := f.execWithRecovery(t, "key", "export-pub", keySum.Fingerprint, "-o", pubPath); err != nil {
		t.Fatalf("export-pub failed: %v", err)
	}

	keyPath := filepath.Join(f.workDir, "ci-key.asc")
	passPath := filepath.Join(f.workDir, "ci-pass.txt")
	keyPass := "CISignPass#2026!"
	if err := os.WriteFile(passPath, []byte(keyPass), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.execWithRecovery(
		t, "key", "export-priv", keySum.Fingerprint,
		"--export-passphrase-file", passPath, "-o", keyPath,
	); err != nil {
		t.Fatalf("export-priv failed: %v", err)
	}
	rawKey, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	t.Setenv(app.EnvCIKeyFile, "")
	t.Setenv(app.EnvCIPassphraseFile, "")
	t.Setenv(app.EnvCIKeyB64, base64.StdEncoding.EncodeToString(rawKey))
	t.Setenv(app.EnvCIPassphrase, keyPass)

	plainPath := filepath.Join(f.workDir, "msg.txt")
	encPath := filepath.Join(f.workDir, "msg.gpg")
	decPath := filepath.Join(f.workDir, "msg.dec.txt")
	if err := os.WriteFile(plainPath, []byte("signed-via-key-b64"), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	// NO --sign and NO --key-file: MYGO_GPG_CI_KEY_B64 must trigger implicit signing symmetrically with MYGO_GPG_CI_KEY_FILE.
	if err := Execute([]string{"--non-interactive", "--json", "ci", "encrypt", "--pubkey", pubPath, "-o", encPath, plainPath}, &out, &errOut, f.reg); err != nil {
		t.Fatalf("ci encrypt with MYGO_GPG_CI_KEY_B64 failed: %v\nstdout=%s\nstderr=%s", err, out.String(), errOut.String())
	}

	out.Reset()
	errOut.Reset()
	if err := Execute([]string{"--non-interactive", "--json", "ci", "decrypt", "--pubkey", pubPath, "--require-valid-sig", "-o", decPath, encPath}, &out, &errOut, f.reg); err != nil {
		t.Fatalf("S3-P2-1: expected MYGO_GPG_CI_KEY_B64 ciphertext to be signed & verified: %v\nstdout=%s\nstderr=%s", err, out.String(), errOut.String())
	}
	got, err := os.ReadFile(decPath)
	if err != nil || string(got) != "signed-via-key-b64" {
		t.Fatalf("decrypted content mismatch: %q err=%v", string(got), err)
	}
}

func TestS3P22NonInteractiveVaultUnlockWithTOTPFile(t *testing.T) {
	dataDir := t.TempDir()
	workDir := t.TempDir()
	reg := hwunlock.NewRegistry()
	svc, err := app.NewService(dataDir, reg)
	if err != nil {
		t.Fatal(err)
	}
	pass := "StrongMasterPass#2026!"
	initRes, err := svc.InitVault(t.Context(), vault.InitOptions{
		Username: "totp-file-user",
		Password: pass,
	})
	if err != nil {
		t.Fatal(err)
	}
	keySum, err := svc.GenerateKey(t.Context(), pgp.GenerateOptions{
		Name:   "TOTP File User",
		Email:  "totpfile@example.com",
		Preset: pgp.PresetEd25519,
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	svc.Lock()

	pwFile := filepath.Join(workDir, "vault.pw")
	if err := os.WriteFile(pwFile, []byte(pass+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(initRes.TOTPSecret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	totpFile := filepath.Join(workDir, "totp.code")
	if err := os.WriteFile(totpFile, []byte(code+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MYGO_GPG_VAULT_PASSWORD_FILE", pwFile)
	t.Setenv("MYGO_GPG_VAULT_TOTP_FILE", totpFile)

	var out, errOut bytes.Buffer
	if err := Execute([]string{"--data-dir", dataDir, "--non-interactive", "--json", "key", "list"}, &out, &errOut, reg); err != nil {
		t.Fatalf("S3-P2-2: --non-interactive key list with MYGO_GPG_VAULT_TOTP_FILE failed: %v\nstdout=%s\nstderr=%s", err, out.String(), errOut.String())
	}

	// key export-pub invokes unlockForCommand, proving MYGO_GPG_VAULT_TOTP_FILE actually unlocks non-interactively.
	pubOut := filepath.Join(workDir, "exported.asc")
	out.Reset()
	errOut.Reset()
	if err := Execute([]string{"--data-dir", dataDir, "--non-interactive", "--json", "key", "export-pub", keySum.Fingerprint, "-o", pubOut}, &out, &errOut, reg); err != nil {
		t.Fatalf("S3-P2-2: --non-interactive key export-pub with MYGO_GPG_VAULT_TOTP_FILE failed: %v\nstdout=%s\nstderr=%s", err, out.String(), errOut.String())
	}
	if data, err := os.ReadFile(pubOut); err != nil || len(data) == 0 {
		t.Fatalf("expected exported public key file, err=%v len=%d", err, len(data))
	}
}
