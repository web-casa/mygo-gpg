package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/web-casa/mygo-gpg/internal/app"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/prompt"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

type cliExportTestFixture struct {
	dataDir       string
	workDir       string
	pwFile        string
	recoveryCodes []string
	recIdx        int
	reg           *hwunlock.Registry
}

func newCLIExportTestFixture(t *testing.T) *cliExportTestFixture {
	t.Helper()
	dataDir := t.TempDir()
	workDir := t.TempDir()
	reg := hwunlock.NewRegistry()
	svc, err := app.NewService(dataDir, reg)
	if err != nil {
		t.Fatal(err)
	}
	initRes, err := svc.InitVault(context.Background(), vault.InitOptions{
		Username: "gh-export-test",
		Password: "StrongMasterPass#2026!",
	})
	if err != nil {
		t.Fatal(err)
	}
	svc.Lock()

	pwFile := filepath.Join(workDir, "vault.pw")
	if err := os.WriteFile(pwFile, []byte("StrongMasterPass#2026!\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MYGO_GPG_VAULT_PASSWORD_FILE", pwFile)

	return &cliExportTestFixture{
		dataDir:       dataDir,
		workDir:       workDir,
		pwFile:        pwFile,
		recoveryCodes: initRes.RecoveryCodes,
		reg:           reg,
	}
}

func (f *cliExportTestFixture) generateKey(t *testing.T, name, email string, preset pgp.KeyPreset, setDefault bool) *pgp.KeySummary {
	t.Helper()
	svc, err := app.NewService(f.dataDir, f.reg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.UnlockPassword("gh-export-test", "StrongMasterPass#2026!", f.nextRecoveryCode(t)); err != nil {
		t.Fatal(err)
	}
	defer svc.Lock()
	sum, err := svc.GenerateKey(context.Background(), pgp.GenerateOptions{
		Name:   name,
		Email:  email,
		Preset: preset,
	}, setDefault)
	if err != nil {
		t.Fatal(err)
	}
	return sum
}

func (f *cliExportTestFixture) nextRecoveryCode(t *testing.T) string {
	t.Helper()
	if f.recIdx >= len(f.recoveryCodes) {
		svc, err := app.NewService(f.dataDir, f.reg)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.UnlockPassword("gh-export-test", "StrongMasterPass#2026!", f.recoveryCodes[0]); err != nil {
			t.Fatalf("unexpected exhaustion of recovery codes: %v", err)
		}
		t.Fatal("ran out of recovery codes in test fixture")
	}
	code := f.recoveryCodes[f.recIdx]
	f.recIdx++
	return code
}

func (f *cliExportTestFixture) execWithRecovery(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	prompt.SetReader(strings.NewReader(f.nextRecoveryCode(t) + "\n"))
	defer prompt.SetReader(nil)

	fullArgs := append([]string{"--data-dir", f.dataDir}, args...)
	var out, errOut bytes.Buffer
	err := Execute(fullArgs, &out, &errOut, f.reg)
	return out.String(), errOut.String(), err
}

func parseEnvFile(t *testing.T, path string) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read env file %s: %v", path, err)
	}
	out := make(map[string]string)
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("malformed env line: %q", line)
		}
		if strings.HasPrefix(v, "'") && strings.HasSuffix(v, "'") && len(v) >= 2 {
			v = v[1 : len(v)-1]
			v = strings.ReplaceAll(v, `'\''`, `'`)
		}
		out[k] = v
	}
	return out
}

func assertMode0600(t *testing.T, path string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected mode 0600 on %s, got %04o", path, perm)
	}
}

func TestCLIExportPrivSubkeysOnlyAndBase64(t *testing.T) {
	f := newCLIExportTestFixture(t)
	keySum := f.generateKey(t, "Release Signer", "rel@example.com", pgp.PresetEd25519, true)

	// Rotate/add a signing subkey so the key has both signing and encryption subkeys.
	svc, err := app.NewService(f.dataDir, f.reg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.UnlockPassword("gh-export-test", "StrongMasterPass#2026!", f.nextRecoveryCode(t)); err != nil {
		t.Fatal(err)
	}
	keySum, err = svc.RotateSigningSubkey(context.Background(), keySum.Fingerprint, pgp.PresetEd25519, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	svc.Lock()

	var encSubkeyFpr string
	for _, sk := range keySum.Subkeys {
		if strings.Contains(sk.Capabilities, "e") {
			encSubkeyFpr = sk.Fingerprint
		}
	}
	if encSubkeyFpr == "" {
		t.Fatalf("expected key %s to have an encryption subkey, got %+v", keySum.Fingerprint, keySum.Subkeys)
	}

	expPassFile := filepath.Join(f.workDir, "export.pass")
	if err := os.WriteFile(expPassFile, []byte("ExportSubPass#2026!\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. --subkeys-only (armored)
	subAsc := filepath.Join(f.workDir, "sub.asc")
	stdout, stderr, err := f.execWithRecovery(t, "--json", "key", "export-priv", keySum.Fingerprint, "--subkeys-only", "--export-passphrase-file", expPassFile, "-o", subAsc)
	if err != nil {
		t.Fatalf("export-priv --subkeys-only failed: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
	}
	assertMode0600(t, subAsc)
	var env jsonEnvelope
	if err := json.Unmarshal([]byte(stdout), &env); err != nil || !env.OK {
		t.Fatalf("unexpected JSON: %s (%v)", stdout, err)
	}
	data := env.Data.(map[string]any)
	if data["mode"] != "signing-subkeys" || data["primary_stripped"] != true || data["format"] != "armored" {
		t.Fatalf("unexpected export-priv metadata: %+v", data)
	}
	subkeys := data["exported_subkeys"].([]any)
	if len(subkeys) != 1 {
		t.Fatalf("expected 1 exported signing subkey, got %v", subkeys)
	}
	rawSubAsc, _ := os.ReadFile(subAsc)
	el, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(rawSubAsc))
	if err != nil || len(el) != 1 {
		t.Fatalf("failed to parse exported sub.asc: %v", err)
	}
	if el[0].PrivateKey == nil || !el[0].PrivateKey.Dummy() {
		t.Fatal("expected GNU dummy primary key in sub.asc")
	}

	// 2. --subkeys-only --base64
	subB64 := filepath.Join(f.workDir, "sub.b64")
	stdout, stderr, err = f.execWithRecovery(t, "--json", "key", "export-priv", keySum.Fingerprint, "--subkeys-only", "--base64", "--export-passphrase-file", expPassFile, "-o", subB64)
	if err != nil {
		t.Fatalf("export-priv --base64 failed: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
	}
	assertMode0600(t, subB64)
	if err := json.Unmarshal([]byte(stdout), &env); err != nil || !env.OK {
		t.Fatalf("unexpected JSON: %s", stdout)
	}
	if env.Data.(map[string]any)["format"] != "base64" {
		t.Fatalf("expected format=base64, got %+v", env.Data)
	}
	b64Bytes, _ := os.ReadFile(subB64)
	b64Str := strings.TrimSpace(string(b64Bytes))
	if strings.ContainsAny(b64Str, "\r\n") {
		t.Fatalf("expected single-line base64 output, got multiline: %q", b64Str)
	}
	decoded, err := base64.StdEncoding.DecodeString(b64Str)
	if err != nil {
		t.Fatalf("decode base64 output failed: %v", err)
	}
	if !bytes.Contains(decoded, []byte("BEGIN PGP PRIVATE KEY BLOCK")) {
		t.Fatal("decoded base64 does not contain armored private key")
	}

	// 3. --subkeys-only --include-decrypt
	subBoth := filepath.Join(f.workDir, "sub-both.asc")
	stdout, stderr, err = f.execWithRecovery(t, "--json", "key", "export-priv", keySum.Fingerprint, "--subkeys-only", "--include-decrypt", "--export-passphrase-file", expPassFile, "-o", subBoth)
	if err != nil {
		t.Fatalf("export-priv --include-decrypt failed: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
	}
	assertMode0600(t, subBoth)
	if err := json.Unmarshal([]byte(stdout), &env); err != nil || !env.OK {
		t.Fatalf("unexpected JSON: %s", stdout)
	}
	if got := len(env.Data.(map[string]any)["exported_subkeys"].([]any)); got != 2 {
		t.Fatalf("expected 2 exported subkeys (sign+enc), got %d (%+v)", got, env.Data)
	}

	// 4. --subkey <encSubkeyFpr>
	encOnly := filepath.Join(f.workDir, "enc-only.asc")
	stdout, stderr, err = f.execWithRecovery(t, "--json", "key", "export-priv", keySum.Fingerprint, "--subkey", encSubkeyFpr, "--export-passphrase-file", expPassFile, "-o", encOnly)
	if err != nil {
		t.Fatalf("export-priv --subkey failed: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
	}
	if err := json.Unmarshal([]byte(stdout), &env); err != nil || !env.OK {
		t.Fatalf("unexpected JSON: %s", stdout)
	}
	data = env.Data.(map[string]any)
	if data["mode"] != "selected-subkeys" || data["primary_stripped"] != true {
		t.Fatalf("unexpected selected-subkeys metadata: %+v", data)
	}
	if got := data["exported_subkeys"].([]any); len(got) != 1 || got[0].(string) != encSubkeyFpr {
		t.Fatalf("expected only %s, got %v", encSubkeyFpr, got)
	}

	// 5. Reject --include-decrypt without --subkeys-only
	badOut := filepath.Join(f.workDir, "should-not-exist.asc")
	var outBuf, errBuf bytes.Buffer
	var silent *SilentExitError
	err = Execute([]string{"--data-dir", f.dataDir, "--json", "key", "export-priv", keySum.Fingerprint, "--include-decrypt", "--export-passphrase-file", expPassFile, "-o", badOut}, &outBuf, &errBuf, f.reg)
	if !errors.As(err, &silent) || silent.ExitCode != 1 {
		t.Fatalf("expected SilentExitError(1) for --include-decrypt without --subkeys-only, got %v", err)
	}
	if err := json.Unmarshal(outBuf.Bytes(), &env); err != nil || env.OK || !strings.Contains(env.Error, "--subkeys-only") {
		t.Fatalf("unexpected error envelope: %s", outBuf.String())
	}

	// 6. Reject --include-decrypt combined with --subkey
	outBuf.Reset()
	errBuf.Reset()
	err = Execute([]string{"--data-dir", f.dataDir, "--json", "key", "export-priv", keySum.Fingerprint, "--subkey", encSubkeyFpr, "--include-decrypt", "--export-passphrase-file", expPassFile, "-o", badOut}, &outBuf, &errBuf, f.reg)
	if !errors.As(err, &silent) || silent.ExitCode != 1 {
		t.Fatalf("expected SilentExitError(1) for --include-decrypt with --subkey, got %v", err)
	}

	// 7. Backward-compatible default full export
	fullAsc := filepath.Join(f.workDir, "full.asc")
	stdout, stderr, err = f.execWithRecovery(t, "--json", "key", "export-priv", keySum.Fingerprint, "--export-passphrase-file", expPassFile, "-o", fullAsc)
	if err != nil {
		t.Fatalf("default export-priv failed: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
	}
	assertMode0600(t, fullAsc)
	if err := json.Unmarshal([]byte(stdout), &env); err != nil || !env.OK {
		t.Fatalf("unexpected JSON: %s", stdout)
	}
	data = env.Data.(map[string]any)
	if data["mode"] != "full" || data["primary_stripped"] != false || data["format"] != "armored" {
		t.Fatalf("unexpected default full export metadata: %+v", data)
	}
}

func TestCLIGitHubExportEndToEndEnvB64RoundTrip(t *testing.T) {
	f := newCLIExportTestFixture(t)
	keySum := f.generateKey(t, "CI Bot", "ci-bot@example.com", pgp.PresetEd25519, true)

	// Export public key for verification / encryption.
	pubPath := filepath.Join(f.workDir, "ci-bot.pub.asc")
	if stdout, stderr, err := f.execWithRecovery(t, "key", "export-pub", keySum.Fingerprint, "-o", pubPath); err != nil {
		t.Fatalf("export-pub failed: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
	}

	// Export signing subkey package to ci.env with --json -> stdout must remain redacted!
	signEnvPath := filepath.Join(f.workDir, "ci-sign.env")
	stdout, stderr, err := f.execWithRecovery(
		t, "--json", "key", "export-github", keySum.Fingerprint,
		"--template", "rpm-sign", "--delivery", "env-b64", "--repo", "web-casa/mygo-gpg",
		"--format", "env", "-o", signEnvPath,
	)
	if err != nil {
		t.Fatalf("export-github signing failed: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
	}
	assertMode0600(t, signEnvPath)

	signEnv := parseEnvFile(t, signEnvPath)
	keyB64 := signEnv[app.EnvCIKeyB64]
	keyPass := signEnv[app.EnvCIPassphrase]
	if keyB64 == "" || keyPass == "" {
		t.Fatalf("missing CI secret vars in %s: %+v", signEnvPath, signEnv)
	}
	if strings.Contains(stdout, keyB64) || strings.Contains(stdout, keyPass) {
		t.Fatalf("export-github -o ci.env --json leaked secrets to stdout: %s", stdout)
	}
	var env jsonEnvelope
	if err := json.Unmarshal([]byte(stdout), &env); err != nil || !env.OK {
		t.Fatalf("unexpected JSON: %s", stdout)
	}
	if env.Data.(map[string]any)["secrets_redacted"] != true {
		t.Fatalf("expected secrets_redacted=true when -o is set without --show-secrets, got %+v", env.Data)
	}

	// Set env vars with ZERO private key files on disk and run ci sign + ci rpm-sign!
	t.Setenv(app.EnvCIKeyFile, "")
	t.Setenv(app.EnvCIPassphraseFile, "")
	t.Setenv(app.EnvCIKeyB64, keyB64)
	t.Setenv(app.EnvCIPassphrase, keyPass)

	sampleFile := filepath.Join(f.workDir, "release.tar.gz")
	sigFile := filepath.Join(f.workDir, "release.tar.gz.asc")
	_ = os.WriteFile(sampleFile, []byte("mygo-gpg v0.3.0 release artifact"), 0o644)

	var out, errOut bytes.Buffer
	if err := Execute([]string{"--non-interactive", "--json", "ci", "sign", "-o", sigFile, sampleFile}, &out, &errOut, f.reg); err != nil {
		t.Fatalf("ci sign via MYGO_GPG_CI_KEY_B64 failed: %v\nstdout=%s\nstderr=%s", err, out.String(), errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if err := Execute([]string{"--non-interactive", "--json", "ci", "verify", "--pubkey", pubPath, sampleFile, sigFile}, &out, &errOut, f.reg); err != nil {
		t.Fatalf("ci verify failed: %v\nstdout=%s\nstderr=%s", err, out.String(), errOut.String())
	}

	rpmIn := filepath.Join(f.workDir, "demo.rpm")
	rpmOut := filepath.Join(f.workDir, "demo-signed.rpm")
	_ = os.WriteFile(rpmIn, buildCLITestRPMv6(t, "demo", []byte("rpm payload bytes")), 0o644)
	out.Reset()
	errOut.Reset()
	if err := Execute([]string{"--non-interactive", "--json", "ci", "rpm-sign", "-o", rpmOut, rpmIn}, &out, &errOut, f.reg); err != nil {
		t.Fatalf("ci rpm-sign via MYGO_GPG_CI_KEY_B64 failed: %v\nstdout=%s\nstderr=%s", err, out.String(), errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if err := Execute([]string{"--non-interactive", "--json", "ci", "rpm-verify", "--pubkey", pubPath, rpmOut}, &out, &errOut, f.reg); err != nil {
		t.Fatalf("ci rpm-verify failed: %v\nstdout=%s\nstderr=%s", err, out.String(), errOut.String())
	}

	// Encrypt a file to the public key, export --template ci-decrypt, and decrypt via env vars only!
	plainFile := filepath.Join(f.workDir, "secret-payload.txt")
	encFile := filepath.Join(f.workDir, "secret-payload.gpg")
	decFile := filepath.Join(f.workDir, "secret-payload.dec.txt")
	_ = os.WriteFile(plainFile, []byte("top-secret CI artifact"), 0o644)

	out.Reset()
	errOut.Reset()
	if err := Execute([]string{"--non-interactive", "--json", "ci", "encrypt", "--pubkey", pubPath, "-o", encFile, plainFile}, &out, &errOut, f.reg); err != nil {
		t.Fatalf("ci encrypt failed: %v\nstdout=%s\nstderr=%s", err, out.String(), errOut.String())
	}

	decEnvPath := filepath.Join(f.workDir, "ci-decrypt.env")
	stdout, stderr, err = f.execWithRecovery(
		t, "--json", "key", "export-github", keySum.Fingerprint,
		"--template", "ci-decrypt", "--format", "env", "-o", decEnvPath,
	)
	if err != nil {
		t.Fatalf("export-github ci-decrypt failed: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
	}
	assertMode0600(t, decEnvPath)

	decEnv := parseEnvFile(t, decEnvPath)
	t.Setenv(app.EnvCIKeyB64, decEnv[app.EnvCIKeyB64])
	t.Setenv(app.EnvCIPassphrase, decEnv[app.EnvCIPassphrase])

	out.Reset()
	errOut.Reset()
	if err := Execute([]string{"--non-interactive", "--json", "ci", "decrypt", "-o", decFile, encFile}, &out, &errOut, f.reg); err != nil {
		t.Fatalf("ci decrypt via MYGO_GPG_CI_KEY_B64 failed: %v\nstdout=%s\nstderr=%s", err, out.String(), errOut.String())
	}
	gotDec, _ := os.ReadFile(decFile)
	if string(gotDec) != "top-secret CI artifact" {
		t.Fatalf("decrypted content mismatch: %q", string(gotDec))
	}
}

func TestCLIGitHubExportSecretRedactionAndFormats(t *testing.T) {
	f := newCLIExportTestFixture(t)
	keySum := f.generateKey(t, "Redaction Test", "redact@example.com", pgp.PresetEd25519, true)

	// 1. --json without -o/--secrets-out/--show-secrets fails closed (durability guard).
	var outBuf, errBuf bytes.Buffer
	var silent *SilentExitError
	err := Execute([]string{"--data-dir", f.dataDir, "--json", "key", "export-github", keySum.Fingerprint}, &outBuf, &errBuf, f.reg)
	if !errors.As(err, &silent) || silent.ExitCode != 1 {
		t.Fatalf("expected SilentExitError(1) for summary without output/secrets-out/show-secrets, got %v", err)
	}
	var env jsonEnvelope
	if err := json.Unmarshal(outBuf.Bytes(), &env); err != nil || env.OK || !strings.Contains(env.Error, "--secrets-out") {
		t.Fatalf("unexpected durability error envelope: %s", outBuf.String())
	}

	// 1b. --json -o ci.env redacts secrets and records output path.
	summaryEnvPath := filepath.Join(f.workDir, "summary.env")
	stdout, stderr, err := f.execWithRecovery(t, "--json", "key", "export-github", keySum.Fingerprint, "-o", summaryEnvPath)
	if err != nil {
		t.Fatalf("export-github --json -o failed: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
	}
	assertMode0600(t, summaryEnvPath)
	if err := json.Unmarshal([]byte(stdout), &env); err != nil || !env.OK {
		t.Fatalf("unexpected JSON: %s", stdout)
	}
	m := env.Data.(map[string]any)
	if m["secrets_redacted"] != true || m["output"] != summaryEnvPath {
		t.Fatalf("expected secrets_redacted=true and output=%s, got %+v", summaryEnvPath, m)
	}
	for _, k := range []string{"key_secret_value", "passphrase_secret_value", "env_file_content"} {
		if _, exists := m[k]; exists {
			t.Fatalf("secret field %q must be omitted without --show-secrets", k)
		}
	}

	// 2. --json --show-secrets includes secrets.
	stdout, stderr, err = f.execWithRecovery(t, "--json", "key", "export-github", keySum.Fingerprint, "--show-secrets")
	if err != nil {
		t.Fatalf("export-github --json --show-secrets failed: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
	}
	if err := json.Unmarshal([]byte(stdout), &env); err != nil || !env.OK {
		t.Fatalf("unexpected JSON: %s", stdout)
	}
	m = env.Data.(map[string]any)
	if m["key_secret_value"] == "" || m["passphrase_secret_value"] == "" || m["env_file_content"] == "" {
		t.Fatalf("expected secret fields with --show-secrets, got %+v", m)
	}

	// 3. --format env without -o or --show-secrets fails closed.
	outBuf.Reset()
	errBuf.Reset()
	err = Execute([]string{"--data-dir", f.dataDir, "--json", "key", "export-github", "--format", "env"}, &outBuf, &errBuf, f.reg)
	if !errors.As(err, &silent) || silent.ExitCode != 1 {
		t.Fatalf("expected SilentExitError(1) for --format env without -o/--show-secrets, got %v", err)
	}
	if err := json.Unmarshal(outBuf.Bytes(), &env); err != nil || env.OK || !strings.Contains(env.Error, "--show-secrets") {
		t.Fatalf("unexpected error envelope: %s", outBuf.String())
	}

	// 4. Unknown --format fails closed.
	outBuf.Reset()
	errBuf.Reset()
	err = Execute([]string{"--data-dir", f.dataDir, "--json", "key", "export-github", "--format", "bogus"}, &outBuf, &errBuf, f.reg)
	if !errors.As(err, &silent) || silent.ExitCode != 1 {
		t.Fatalf("expected SilentExitError(1) for invalid --format, got %v", err)
	}

	// 5. Mutually exclusive --custom-passphrase and --export-passphrase-file.
	outBuf.Reset()
	errBuf.Reset()
	err = Execute([]string{"--data-dir", f.dataDir, "--json", "key", "export-github", "--custom-passphrase", "--export-passphrase-file", f.pwFile}, &outBuf, &errBuf, f.reg)
	if !errors.As(err, &silent) || silent.ExitCode != 1 {
		t.Fatalf("expected SilentExitError(1) for conflicting passphrase flags, got %v", err)
	}

	// 6. --format yaml -o wf.yml without --secrets-out/--show-secrets fails closed; same path fails closed.
	yamlPath := filepath.Join(f.workDir, "sign.yml")
	outBuf.Reset()
	errBuf.Reset()
	err = Execute([]string{"--data-dir", f.dataDir, "--json", "key", "export-github", keySum.Fingerprint, "--format", "yaml", "-o", yamlPath}, &outBuf, &errBuf, f.reg)
	if !errors.As(err, &silent) || silent.ExitCode != 1 {
		t.Fatalf("expected SilentExitError(1) for --format yaml -o without --secrets-out/--show-secrets, got %v", err)
	}
	outBuf.Reset()
	errBuf.Reset()
	err = Execute([]string{"--data-dir", f.dataDir, "--json", "key", "export-github", keySum.Fingerprint, "--format", "yaml", "-o", yamlPath, "--secrets-out", yamlPath}, &outBuf, &errBuf, f.reg)
	if !errors.As(err, &silent) || silent.ExitCode != 1 {
		t.Fatalf("expected SilentExitError(1) when --secrets-out equals --output for yaml, got %v", err)
	}

	// 6b. --format yaml -o wf.yml --secrets-out ci.env writes 0644 and 0600 cleanly.
	yamlSecretsPath := filepath.Join(f.workDir, "sign-ci.env")
	stdout, stderr, err = f.execWithRecovery(t, "--json", "key", "export-github", keySum.Fingerprint, "--format", "yaml", "-o", yamlPath, "--secrets-out", yamlSecretsPath)
	if err != nil {
		t.Fatalf("export-github yaml --secrets-out failed: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
	}
	if err := json.Unmarshal([]byte(stdout), &env); err != nil || !env.OK {
		t.Fatalf("unexpected JSON: %s", stdout)
	}
	if env.Data.(map[string]any)["secrets_output"] != yamlSecretsPath {
		t.Fatalf("expected secrets_output=%s in JSON, got %+v", yamlSecretsPath, env.Data)
	}
	yamlBytes, _ := os.ReadFile(yamlPath)
	if !strings.Contains(string(yamlBytes), "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1") {
		t.Fatalf("unexpected workflow YAML: %s", string(yamlBytes))
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(yamlPath); err != nil || fi.Mode().Perm() != 0o644 {
			t.Fatalf("expected 0644 on workflow YAML %s, got err=%v mode=%v", yamlPath, err, fi.Mode().Perm())
		}
	}
	assertMode0600(t, yamlSecretsPath)

	ghScriptPath := filepath.Join(f.workDir, "upload.sh")
	ghSecretsPath := filepath.Join(f.workDir, "upload-ci.env")
	if stdout, stderr, err := f.execWithRecovery(t, "key", "export-github", keySum.Fingerprint, "--format", "gh-script", "--repo", "web-casa/mygo-gpg", "-o", ghScriptPath, "--secrets-out", ghSecretsPath); err != nil {
		t.Fatalf("export-github gh-script failed: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
	}
	assertMode0600(t, ghScriptPath)
	assertMode0600(t, ghSecretsPath)
	ghBytes, _ := os.ReadFile(ghScriptPath)
	if !strings.Contains(string(ghBytes), "gh secret set MYGO_GPG_CI_KEY_B64 -R web-casa/mygo-gpg") {
		t.Fatalf("unexpected gh script: %s", string(ghBytes))
	}

	// 7. Human summary with --secrets-out and without --show-secrets masks secret values.
	humanSecretsPath := filepath.Join(f.workDir, "human-ci.env")
	stdout, stderr, err = f.execWithRecovery(t, "key", "export-github", keySum.Fingerprint, "--export-passphrase-file", f.pwFile, "--secrets-out", humanSecretsPath)
	if err != nil {
		t.Fatalf("export-github summary failed: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
	}
	assertMode0600(t, humanSecretsPath)
	if !strings.Contains(stdout, "<redacted,") || strings.Contains(stdout, "StrongMasterPass#2026!") {
		t.Fatalf("expected redacted human summary without passphrase leak, got:\n%s", stdout)
	}
	if !strings.Contains(stdout, humanSecretsPath) {
		t.Fatalf("expected human summary to mention %s, got:\n%s", humanSecretsPath, stdout)
	}
}

func TestCLIGitHubExportV6PQCWarnings(t *testing.T) {
	f := newCLIExportTestFixture(t)
	keySum := f.generateKey(t, "PQC Signer", "pqc@example.com", pgp.PresetPQCHybrid, true)

	pqcEnvPath := filepath.Join(f.workDir, "pqc-ci.env")
	stdout, stderr, err := f.execWithRecovery(t, "--json", "key", "export-github", keySum.Fingerprint, "--template", "rpm-sign", "--secrets-out", pqcEnvPath)
	if err != nil {
		t.Fatalf("export-github PQC JSON failed: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
	}
	assertMode0600(t, pqcEnvPath)
	var env jsonEnvelope
	if err := json.Unmarshal([]byte(stdout), &env); err != nil || !env.OK {
		t.Fatalf("unexpected JSON: %s", stdout)
	}
	m := env.Data.(map[string]any)
	if m["key_version"] != float64(6) || m["post_quantum"] != true || m["primary_stripped"] != true {
		t.Fatalf("expected v6 PQC stripped metadata, got %+v", m)
	}
	warnings := m["warnings"].([]any)
	if len(warnings) == 0 || !strings.Contains(strings.ToLower(warnings[0].(string)), "v6/pqc") {
		t.Fatalf("expected v6/PQC warning in JSON output, got %+v", warnings)
	}

	// Human summary for gpg-compat also surfaces warning.
	pqcCompatEnv := filepath.Join(f.workDir, "pqc-compat.env")
	stdout, stderr, err = f.execWithRecovery(t, "key", "export-github", keySum.Fingerprint, "--template", "gpg-compat", "--secrets-out", pqcCompatEnv)
	if err != nil {
		t.Fatalf("export-github PQC human failed: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
	}
	assertMode0600(t, pqcCompatEnv)
	if !strings.Contains(stdout, "Warnings:") || !strings.Contains(stdout, "GnuPG < 2.5") {
		t.Fatalf("expected GnuPG v6/PQC warning in human output, got:\n%s", stdout)
	}
}

func extractMygoCLICommandArgs(t *testing.T, yamlText string) []string {
	t.Helper()
	for _, line := range strings.Split(yamlText, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "mygo-gpg-cli ") {
			fields := strings.Fields(trimmed)
			if len(fields) < 2 {
				t.Fatalf("malformed generated CLI command: %q", trimmed)
			}
			return fields[1:]
		}
	}
	t.Fatalf("no mygo-gpg-cli command found in workflow YAML:\n%s", yamlText)
	return nil
}

func TestCLIGitHubExportGeneratedWorkflowCommandsExecute(t *testing.T) {
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	runDir := t.TempDir()
	if err := os.Chdir(runDir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	// Prepare real artifacts matching the generated workflow paths.
	if err := os.MkdirAll(filepath.Join(runDir, "dist", "apt"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "dist", "pkg.rpm"), buildCLITestRPMv6(t, "wf-pkg", []byte("rpm payload")), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "dist", "apt", "wf-deb_1.0.0_amd64.deb"), buildCLITestDeb(t, "wf-deb", "1.0.0", "amd64"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "dist", "artifact.tar.gz"), []byte("release archive bytes"), 0o644); err != nil {
		t.Fatal(err)
	}

	templates := []string{"rpm-sign", "apt-repo", "file-sign", "ci-decrypt"}
	deliveries := []string{"env-b64", "file-0600"}

	var out, errOut bytes.Buffer
	for _, tmpl := range templates {
		f := newCLIExportTestFixture(t)
		keySum := f.generateKey(t, "WF Exec Bot", "wf-exec@example.com", pgp.PresetEd25519, true)
		if tmpl == "ci-decrypt" {
			pubPath := filepath.Join(f.workDir, "wf-exec.pub.asc")
			if stdout, stderr, err := f.execWithRecovery(t, "key", "export-pub", keySum.Fingerprint, "-o", pubPath); err != nil {
				t.Fatalf("export-pub failed: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
			}
			plainSrc := filepath.Join(f.workDir, "secrets.plain")
			if err := os.WriteFile(plainSrc, []byte("ci secret plaintext"), 0o644); err != nil {
				t.Fatal(err)
			}
			out.Reset()
			errOut.Reset()
			if err := Execute([]string{"--non-interactive", "ci", "encrypt", "--pubkey", pubPath, "-o", filepath.Join(runDir, "secrets.enc"), plainSrc}, &out, &errOut, f.reg); err != nil {
				t.Fatalf("ci encrypt failed: %v\nstdout=%s\nstderr=%s", err, out.String(), errOut.String())
			}
		}

		for _, deliv := range deliveries {
			t.Run(tmpl+"/"+deliv, func(t *testing.T) {
				if deliv == "file-0600" && runtime.GOOS == "windows" {
					t.Skip("0600 file permission check differs on windows")
				}
				wfPath := filepath.Join(f.workDir, tmpl+"-"+deliv+".yml")
				envPath := filepath.Join(f.workDir, tmpl+"-"+deliv+".env")
				stdout, stderr, err := f.execWithRecovery(
					t, "key", "export-github", keySum.Fingerprint,
					"--template", tmpl, "--delivery", deliv,
					"--format", "yaml", "-o", wfPath, "--secrets-out", envPath,
				)
				if err != nil {
					t.Fatalf("export-github(%s,%s) failed: %v\nstdout=%s\nstderr=%s", tmpl, deliv, err, stdout, stderr)
				}
				wfBytes, err := os.ReadFile(wfPath)
				if err != nil {
					t.Fatal(err)
				}
				envMap := parseEnvFile(t, envPath)
				rawArgs := extractMygoCLICommandArgs(t, string(wfBytes))

				keyFile := filepath.Join(t.TempDir(), "ci.key")
				t.Setenv(app.EnvCIKeyFile, "")
				t.Setenv(app.EnvCIPassphraseFile, "")
				t.Setenv(app.EnvCIPassphrase, envMap[app.EnvCIPassphrase])
				if deliv == "file-0600" {
					t.Setenv(app.EnvCIKeyB64, "")
					decoded, err := base64.StdEncoding.DecodeString(envMap[app.EnvCIKeyB64])
					if err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(keyFile, decoded, 0o600); err != nil {
						t.Fatal(err)
					}
					for i, a := range rawArgs {
						if a == `"${KEY_FILE}"` {
							rawArgs[i] = keyFile
						}
					}
				} else {
					t.Setenv(app.EnvCIKeyB64, envMap[app.EnvCIKeyB64])
				}

				// Clean previous outputs for idempotent verification.
				_ = os.Remove(filepath.Join(runDir, "dist", "pkg-signed.rpm"))
				_ = os.Remove(filepath.Join(runDir, "dist", "artifact.tar.gz.asc"))
				_ = os.Remove(filepath.Join(runDir, "secrets.dec"))

				execArgs := append([]string{"--non-interactive"}, rawArgs...)
				out.Reset()
				errOut.Reset()
				if err := Execute(execArgs, &out, &errOut, f.reg); err != nil {
					t.Fatalf("generated command %v failed: %v\nstdout=%s\nstderr=%s", execArgs, err, out.String(), errOut.String())
				}

				switch tmpl {
				case "rpm-sign":
					if _, err := os.Stat(filepath.Join(runDir, "dist", "pkg-signed.rpm")); err != nil {
						t.Fatalf("expected signed RPM output: %v", err)
					}
				case "apt-repo":
					if _, err := os.Stat(filepath.Join(runDir, "dist", "apt", "dists", "stable", "InRelease")); err != nil {
						t.Fatalf("expected APT InRelease output: %v", err)
					}
				case "file-sign":
					if _, err := os.Stat(filepath.Join(runDir, "dist", "artifact.tar.gz.asc")); err != nil {
						t.Fatalf("expected detached signature output: %v", err)
					}
				case "ci-decrypt":
					got, err := os.ReadFile(filepath.Join(runDir, "secrets.dec"))
					if err != nil || string(got) != "ci secret plaintext" {
						t.Fatalf("unexpected decrypted output: err=%v got=%q", err, string(got))
					}
				}
			})
		}
	}
}
