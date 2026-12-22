package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/web-casa/mygo-gpg/internal/app"
	"github.com/web-casa/mygo-gpg/internal/crypto"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/prompt"
)

type cliRunner struct {
	t       *testing.T
	dataDir string
}

func (r *cliRunner) run(stdin string, args ...string) (stdout, stderr string, err error) {
	r.t.Helper()
	if stdin != "" {
		prompt.SetReader(strings.NewReader(stdin))
		defer prompt.SetReader(nil)
	}
	var out, errOut bytes.Buffer
	fullArgs := append([]string{"--data-dir", r.dataDir}, args...)
	err = Execute(fullArgs, &out, &errOut, hwunlock.NewRegistry())
	return out.String(), errOut.String(), err
}

func (r *cliRunner) mustRunJSON(stdin string, args ...string) map[string]any {
	r.t.Helper()
	full := append(append([]string(nil), args...), "--json")
	stdout, stderr, err := r.run(stdin, full...)
	if err != nil {
		r.t.Fatalf("command %v failed: %v\nstdout=%s\nstderr=%s", args, err, stdout, stderr)
	}
	var env jsonEnvelope
	if jErr := json.Unmarshal([]byte(stdout), &env); jErr != nil {
		r.t.Fatalf("command %v invalid JSON: %v\nstdout=%q", args, jErr, stdout)
	}
	if env.SchemaVersion != 1 || !env.OK {
		r.t.Fatalf("command %v unexpected JSON envelope: %+v", args, env)
	}
	m, _ := env.Data.(map[string]any)
	return m
}

func (r *cliRunner) mustFailJSON(stdin string, args ...string) jsonEnvelope {
	r.t.Helper()
	full := append(append([]string(nil), args...), "--json")
	stdout, _, err := r.run(stdin, full...)
	var silent *SilentExitError
	if !errors.As(err, &silent) || silent.ExitCode != 1 {
		r.t.Fatalf("command %v expected SilentExitError(1), got %v (stdout=%q)", args, err, stdout)
	}
	var env jsonEnvelope
	if jErr := json.Unmarshal([]byte(stdout), &env); jErr != nil {
		r.t.Fatalf("command %v failure did not emit valid JSON: %v\nstdout=%q", args, jErr, stdout)
	}
	if env.SchemaVersion != 1 || env.OK || env.Error == "" {
		r.t.Fatalf("command %v expected schema_version=1 ok=false with error, got %+v", args, env)
	}
	return env
}

// dynamicTOTPReader reads the newly printed TOTP secret from errBuf and responds with a live 6-digit code.
type dynamicTOTPReader struct {
	errBuf *bytes.Buffer
	re     *regexp.Regexp
	done   bool
}

func (d *dynamicTOTPReader) Read(p []byte) (int, error) {
	if d.done {
		return 0, io.EOF
	}
	m := d.re.FindStringSubmatch(d.errBuf.String())
	if len(m) < 2 {
		return 0, errors.New("TOTP secret not found in stderr output")
	}
	code, err := totp.GenerateCode(m[1], time.Now().UTC())
	if err != nil {
		return 0, err
	}
	d.done = true
	return copy(p, code+"\n"), nil
}

func TestCLIMatrixAllVaultProfileAuditKeyPGPBackupMigrateCommands(t *testing.T) {
	dataDir := t.TempDir()
	workDir := t.TempDir()
	r := &cliRunner{t: t, dataDir: dataDir}
	const masterPw = "MasterCLISecret#2026!"
	const newMasterPw = "RotatedCLISecret#2026!"

	// 1. version (JSON + human)
	r.mustRunJSON("", "version")
	if out, _, err := r.run("", "version"); err != nil || !strings.Contains(out, "mygo-gpg ") {
		t.Fatalf("version human output failed: %q err=%v", out, err)
	}

	// 2. profile {list,create,rename,default,delete}
	r.mustRunJSON("", "profile", "list")
	if out, _, err := r.run("", "profile", "list"); err != nil || !strings.Contains(out, "No vault profiles") {
		t.Fatalf("profile list empty human output failed: %q err=%v", out, err)
	}
	profMain := r.mustRunJSON("", "profile", "create", "Main", "--icon", "shield", "--color", "blue", "--default")
	mainID := profMain["id"].(string)
	r.mustRunJSON("", "profile", "create", "Scratch")
	r.mustRunJSON("", "profile", "rename", "Scratch", "Temp")
	r.mustRunJSON("", "profile", "default", mainID)
	// delete without --yes MUST fail with clean JSON error!
	r.mustFailJSON("", "profile", "delete", "Temp")
	r.mustRunJSON("", "profile", "delete", "Temp", "--yes")
	if out, _, err := r.run("", "profile", "list"); err != nil || !strings.Contains(out, "Main") {
		t.Fatalf("profile list human output failed: %q err=%v", out, err)
	}

	// 3. vault {status,init,rotate-totp,rotate-recovery,change-password,recover}
	r.mustRunJSON("", "vault", "status")
	initData := r.mustRunJSON(masterPw+"\n"+masterPw+"\n", "vault", "init", "--username", "admin")
	totpSecret := initData["totp_secret"].(string)
	offlineKey := initData["offline_recovery_key"].(string)
	recCodesAny := initData["recovery_codes"].([]any)
	firstRecCode := recCodesAny[0].(string)

	// Verify snake_case DTO & zero leak of RootKey/Snapshot.
	rawInitJSON, _ := json.Marshal(initData)
	for _, forbidden := range []string{"RootKey", "Snapshot", "root_key", "password_slot"} {
		if strings.Contains(string(rawInitJSON), forbidden) {
			t.Fatalf("vault init JSON leaked %q", forbidden)
		}
	}
	if out, _, err := r.run("", "vault", "status"); err != nil || !strings.Contains(out, "Initialized: true") {
		t.Fatalf("vault status human output failed: %q err=%v", out, err)
	}

	freshTOTP := func() string {
		if matches, err := filepath.Glob(filepath.Join(dataDir, "vaults", "*", "totp_replay.json")); err == nil {
			for _, m := range matches {
				_ = os.Remove(m)
			}
		}
		c, err := totp.GenerateCode(totpSecret, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	// Use MYGO_GPG_VAULT_PASSWORD_FILE for vault password so stdin only carries TOTP / confirmations!
	pwFile := filepath.Join(workDir, "vault.pw")
	_ = os.WriteFile(pwFile, []byte(masterPw+"\n"), 0o600)
	t.Setenv("MYGO_GPG_VAULT_PASSWORD_FILE", pwFile)

	// vault rotate-totp (dynamic reader extracts new secret from stderr!)
	{
		var out, errBuf bytes.Buffer
		dr := &dynamicTOTPReader{errBuf: &errBuf, re: regexp.MustCompile(`New TOTP Secret:\s+([A-Z2-7]+)`)}
		// First send current TOTP for unlock, then dynamic TOTP for confirmation.
		pr := io.MultiReader(strings.NewReader(freshTOTP()+"\n"), dr)
		prompt.SetReader(pr)
		err := Execute([]string{"--data-dir", dataDir, "vault", "rotate-totp", "--json"}, &out, &errBuf, hwunlock.NewRegistry())
		prompt.SetReader(nil)
		if err != nil {
			t.Fatalf("vault rotate-totp failed: %v\nstdout=%s\nstderr=%s", err, out.String(), errBuf.String())
		}
		m := dr.re.FindStringSubmatch(errBuf.String())
		if len(m) < 2 {
			t.Fatalf("vault rotate-totp did not emit new secret: %s", errBuf.String())
		}
		totpSecret = m[1]
	}

	// vault rotate-recovery
	rotRec := r.mustRunJSON(freshTOTP()+"\n", "vault", "rotate-recovery", "--rotate-offline-key")
	if rotRec["new_offline_recovery_key"].(string) != "" {
		offlineKey = rotRec["new_offline_recovery_key"].(string)
	}
	if codes, ok := rotRec["recovery_codes"].([]any); ok && len(codes) > 0 {
		firstRecCode = codes[0].(string)
	}

	// 4. key {list,generate,import,export-pub,export-priv,rotate-subkey,lookup}
	r.mustRunJSON("", "key", "list")
	if out, _, err := r.run("", "key", "list"); err != nil || !strings.Contains(out, "No keys in vault") {
		t.Fatalf("key list empty human output failed: %q err=%v", out, err)
	}

	// Generate default Ed25519 key (no independent passphrase).
	k1 := r.mustRunJSON(freshTOTP()+"\n", "key", "generate", "--name", "Release Bot", "--email", "rel@example.com", "--preset", "ed25519")
	fpr1 := k1["fingerprint"].(string)

	// Generate second key with --independent-passphrase!
	const keyPass = "IndepKeyPass#2026!"
	keyPassFile := filepath.Join(workDir, "indep.pass")
	_ = os.WriteFile(keyPassFile, []byte(keyPass+"\n"), 0o600)
	k2 := r.mustRunJSON(freshTOTP()+"\n"+keyPass+"\n"+keyPass+"\n", "key", "generate", "--name", "Indep Bot", "--email", "indep@example.com", "--preset", "ed25519", "--independent-passphrase", "--default=false")
	fpr2 := k2["fingerprint"].(string)

	// key export-pub (armored to file + stdout human)
	pubPath := filepath.Join(workDir, "rel.pub.asc")
	r.mustRunJSON(freshTOTP()+"\n", "key", "export-pub", fpr1, "-o", pubPath)
	if out, _, err := r.run(freshTOTP()+"\n", "key", "export-pub", fpr1); err != nil || !strings.Contains(out, "BEGIN PGP PUBLIC KEY BLOCK") {
		t.Fatalf("key export-pub stdout failed: err=%v", err)
	}

	// key export-priv with --key-passphrase-file
	privPath := filepath.Join(workDir, "indep.priv.asc")
	r.mustRunJSON(freshTOTP()+"\nExportPass#2026!\nExportPass#2026!\n", "key", "export-priv", fpr2, "--key-passphrase-file", keyPassFile, "-o", privPath)

	// key import (external pubkey)
	extRec, _, err := pgp.GenerateKey(pgp.GenerateOptions{Name: "Ext", Email: "ext@example.com", Preset: pgp.PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	extPub, _ := pgp.ExportPublicKey(*extRec, true)
	extPubPath := filepath.Join(workDir, "ext.asc")
	_ = os.WriteFile(extPubPath, extPub, 0o644)
	if stdout, stderr, err := r.run(freshTOTP()+"\n", "key", "import", "--trust", "--json", extPubPath); err != nil {
		t.Fatalf("key import failed: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
	}

	// key rotate-subkey (with --key-passphrase-file)
	r.mustRunJSON(freshTOTP()+"\n", "key", "rotate-subkey", fpr2, "--role", "sign", "--preset", "ed25519", "--expire-days", "90", "--key-passphrase-file", keyPassFile)
	r.mustFailJSON(freshTOTP()+"\n", "key", "rotate-subkey", fpr1, "--role", "invalid")

	// key lookup (invalid email emits clean JSON error)
	r.mustFailJSON("", "key", "lookup", "not-an-email")

	// 5. pgp {encrypt,decrypt,encrypt-dir,decrypt-dir}
	plainFile := filepath.Join(workDir, "secret.txt")
	encFile := filepath.Join(workDir, "secret.txt.asc")
	decFile := filepath.Join(workDir, "secret.dec.txt")
	_ = os.WriteFile(plainFile, []byte("pgp cli matrix secret"), 0o600)

	// Missing --output rejected.
	r.mustFailJSON("", "pgp", "decrypt", encFile)
	r.mustFailJSON("", "pgp", "decrypt-dir", filepath.Join(workDir, "x.tar.gz.gpg"))

	// Signed + armored encrypt -> decrypt with --require-valid-sig!
	r.mustRunJSON(freshTOTP()+"\n", "pgp", "encrypt", "-r", fpr1, "--sign-as", fpr2, "--key-passphrase-file", keyPassFile, "--armor", "-o", encFile, plainFile)
	r.mustRunJSON(freshTOTP()+"\n", "pgp", "decrypt", "--require-valid-sig", "-o", decFile, encFile)
	if b, _ := os.ReadFile(decFile); string(b) != "pgp cli matrix secret" {
		t.Fatalf("pgp decrypt mismatch: %q", string(b))
	}

	// Symmetric encrypt/decrypt!
	symEnc := filepath.Join(workDir, "sym.asc")
	symDec := filepath.Join(workDir, "sym.dec")
	r.mustRunJSON(freshTOTP()+"\nSymCLISecret\nSymCLISecret\n", "pgp", "encrypt", "--symmetric", "--armor", "-o", symEnc, plainFile)
	r.mustRunJSON(freshTOTP()+"\nSymCLISecret\n", "pgp", "decrypt", "--symmetric", "-o", symDec, symEnc)
	if b, _ := os.ReadFile(symDec); string(b) != "pgp cli matrix secret" {
		t.Fatalf("pgp symmetric decrypt mismatch: %q", string(b))
	}

	// Unsigned dir reject with --require-valid-sig!
	srcDir := filepath.Join(workDir, "dirsrc")
	_ = os.MkdirAll(srcDir, 0o700)
	_ = os.WriteFile(filepath.Join(srcDir, "hello.txt"), []byte("dir hi"), 0o600)
	unsigDirArc := filepath.Join(workDir, "unsig.tar.gz.gpg")
	sigDirArc := filepath.Join(workDir, "sig.tar.gz.gpg")
	r.mustRunJSON(freshTOTP()+"\n", "pgp", "encrypt-dir", "-r", fpr1, "-o", unsigDirArc, srcDir)
	r.mustFailJSON(freshTOTP()+"\n", "pgp", "decrypt-dir", "--require-valid-sig", "-o", filepath.Join(workDir, "out-unsig"), unsigDirArc)
	// Signed dir encrypt-dir -> decrypt-dir --require-valid-sig succeeds!
	r.mustRunJSON(freshTOTP()+"\n", "pgp", "encrypt-dir", "-r", fpr1, "--sign-as", fpr1, "-o", sigDirArc, srcDir)
	r.mustRunJSON(freshTOTP()+"\n", "pgp", "decrypt-dir", "--require-valid-sig", "-o", filepath.Join(workDir, "out-sig"), sigDirArc)

	// 6. rpm {sign,verify,sign-repomd}
	repomd := filepath.Join(workDir, "repomd.xml")
	_ = os.WriteFile(repomd, []byte("<repomd/>"), 0o644)
	r.mustRunJSON(freshTOTP()+"\n", "rpm", "sign-repomd", "-o", repomd+".asc", repomd)
	if rpmbuildBin, err := exec.LookPath("rpmbuild"); err == nil {
		topDir := filepath.Join(workDir, "rpmbuild")
		for _, sub := range []string{"BUILD", "RPMS", "SOURCES", "SPECS", "SRPMS", "BUILDROOT"} {
			_ = os.MkdirAll(filepath.Join(topDir, sub), 0o755)
		}
		spec := "Name: mygo-cli-rpm\nVersion: 1.0.0\nRelease: 1\nSummary: cli\nLicense: MIT\nBuildArch: noarch\n%description\ncli\n%install\nmkdir -p %{buildroot}/usr/share/mygo-cli-rpm\necho ok > %{buildroot}/usr/share/mygo-cli-rpm/ok\n%files\n/usr/share/mygo-cli-rpm/ok\n"
		specPath := filepath.Join(topDir, "SPECS", "cli.spec")
		_ = os.WriteFile(specPath, []byte(spec), 0o644)
		if out, err := exec.Command(rpmbuildBin, "--define", "_topdir "+topDir, "-bb", specPath).CombinedOutput(); err != nil {
			t.Fatalf("rpmbuild failed: %v\n%s", err, string(out))
		}
		matches, _ := filepath.Glob(filepath.Join(topDir, "RPMS", "noarch", "*.rpm"))
		signedRPM := filepath.Join(workDir, "cli-signed.rpm")
		r.mustRunJSON(freshTOTP()+"\n", "rpm", "sign", "-o", signedRPM, matches[0])
		r.mustRunJSON(freshTOTP()+"\n", "rpm", "verify", signedRPM)
	}

	// 7. apt {inspect-deb,build-repo,verify-repo}
	if dpkgDeb, err := exec.LookPath("dpkg-deb"); err == nil {
		pkgRoot := filepath.Join(workDir, "debroot")
		_ = os.MkdirAll(filepath.Join(pkgRoot, "DEBIAN"), 0o755)
		_ = os.Chmod(pkgRoot, 0o755)
		_ = os.Chmod(filepath.Join(pkgRoot, "DEBIAN"), 0o755)
		_ = os.WriteFile(filepath.Join(pkgRoot, "DEBIAN", "control"), []byte("Package: mygo-cli-deb\nVersion: 1.0.0\nArchitecture: all\nMaintainer: a@b.com\nDescription: test\n"), 0o644)
		debPath := filepath.Join(workDir, "mygo-cli-deb_1.0.0_all.deb")
		if out, err := exec.Command(dpkgDeb, "--build", pkgRoot, debPath).CombinedOutput(); err != nil {
			t.Fatalf("dpkg-deb failed: %v\n%s", err, string(out))
		}
		r.mustRunJSON("", "apt", "inspect-deb", debPath)
		repoRoot := filepath.Join(workDir, "aptrepo")
		r.mustRunJSON(freshTOTP()+"\n", "apt", "build-repo", "--layout", "standard", "--suite", "stable", "--component", "main", "--deb", debPath, "--copy-debs", repoRoot)
		r.mustRunJSON(freshTOTP()+"\n", "apt", "verify-repo", "--suite", "stable", repoRoot)
	}

	// 8. backup {export,restore} (including --overwrite, --force missing reject, --force succeed, recovery_code & offline_recovery_key modes!)
	bakPath := filepath.Join(workDir, "vault.mygogpg")
	r.mustRunJSON(masterPw+"\n"+freshTOTP()+"\n"+offlineKey+"\n", "backup", "export", bakPath)
	// Without --overwrite fails!
	r.mustFailJSON(masterPw+"\n"+freshTOTP()+"\n"+offlineKey+"\n", "backup", "export", bakPath)
	// With --overwrite succeeds!
	r.mustRunJSON(masterPw+"\n"+freshTOTP()+"\n"+offlineKey+"\n", "backup", "export", "--overwrite", bakPath)

	// Restore over initialized vault WITHOUT --force MUST fail!
	r.mustFailJSON(masterPw+"\n"+freshTOTP()+"\n", "backup", "restore", bakPath)
	// Restore with --mode recovery_code AND --force succeeds!
	r.mustRunJSON(masterPw+"\n"+firstRecCode+"\n", "backup", "restore", "--mode", "recovery_code", "--force", bakPath)
	// Restore with --mode offline_recovery_key AND --force succeeds!
	resOff := r.mustRunJSON(offlineKey+"\n"+newMasterPw+"\n"+newMasterPw+"\n", "backup", "restore", "--mode", "offline_recovery_key", "--force", bakPath)
	if v, ok := resOff["new_offline_key"].(string); ok && v != "" {
		offlineKey = v
	}

	// 9. vault change-password & vault recover (verify zero leak!)
	chgRes := r.mustRunJSON(newMasterPw+"\n"+masterPw+"\n"+masterPw+"\n", "vault", "change-password", "--rotate-root-key")
	if v, ok := chgRes["new_offline_recovery_key"].(string); ok && v != "" {
		offlineKey = v
	}
	recData := r.mustRunJSON(offlineKey+"\n"+newMasterPw+"\n"+newMasterPw+"\n", "vault", "recover")
	rawRecJSON, _ := json.Marshal(recData)
	for _, forbidden := range []string{"RootKey", "Snapshot", "root_key", "password_slot"} {
		if strings.Contains(string(rawRecJSON), forbidden) {
			t.Fatalf("vault recover JSON leaked %q", forbidden)
		}
	}

	// 10. audit list (JSON + human)
	r.mustRunJSON("", "audit", "list", "--limit", "10")
	if out, _, err := r.run("", "audit", "list", "--limit", "5"); err != nil || !strings.Contains(out, "vault.") {
		t.Fatalf("audit list human output failed: %q err=%v", out, err)
	}

	// 11. migrate gpgtools (into a fresh profile!)
	legPath := buildSyntheticLegacyBackup(t, workDir, "LegacyPass#2026!")
	migDir := t.TempDir()
	migRunner := &cliRunner{t: t, dataDir: migDir}
	migRes := migRunner.mustRunJSON("LegacyPass#2026!\n", "migrate", "gpgtools", legPath)
	if int(migRes["imported_keys"].(float64)) != 1 {
		t.Fatalf("expected 1 migrated key, got %+v", migRes)
	}

	// 12. Extra error/human-output coverage: SilentExitError, unknown flag w/ --json, human error, --profile, export-pub --binary.
	// Step 9 (`vault recover`) rotated the master password to newMasterPw, so update pwFile.
	_ = os.WriteFile(pwFile, []byte(newMasterPw+"\n"), 0o600)
	if out, _, err := r.run(freshTOTP()+"\n", "key", "export-pub", "--binary", "-o", filepath.Join(workDir, "rel.gpg"), fpr1); err != nil || !strings.Contains(out, "Exported public key") {
		t.Fatalf("key export-pub --binary human output failed: %q err=%v", out, err)
	}
	if out, _, err := r.run(newMasterPw+"\n"+masterPw+"\n"+masterPw+"\n", "vault", "change-password"); err != nil || !strings.Contains(out, "Master password updated") {
		t.Fatalf("vault change-password human output failed: %q err=%v", out, err)
	}
	_ = os.WriteFile(pwFile, []byte(masterPw+"\n"), 0o600)
	if out, _, err := r.run("", "key", "lookup", "not-an-email"); err == nil {
		t.Fatalf("expected key lookup error, got %q", out)
	}
	r.mustFailJSON("", "--no-such-flag")
	if _, errOut, err := r.run("", "profile", "delete", "Main"); err == nil || !strings.Contains(errOut, "Error:") {
		t.Fatalf("expected human error on stderr, got stderr=%q err=%v", errOut, err)
	} else {
		var se *SilentExitError
		if !errors.As(err, &se) || se.Error() == "" || se.Unwrap() == nil {
			t.Fatalf("unexpected SilentExitError methods: %+v", se)
		}
	}
	r.mustRunJSON("", "--profile", "Main", "key", "list")
	if out, _, err := r.run("", "key", "list"); err != nil || !strings.Contains(out, fpr1) {
		t.Fatalf("key list human output failed: %q err=%v", out, err)
	}
	r.mustFailJSON("", "ci", "decrypt", filepath.Join(workDir, "missing.gpg"))
	r.mustFailJSON("", "ci", "verify", filepath.Join(workDir, "missing"), filepath.Join(workDir, "missing.asc"))
	r.mustFailJSON("", "ci", "rpm-verify", filepath.Join(workDir, "missing.rpm"))
	r.mustFailJSON("", "ci", "repomd-verify", filepath.Join(workDir, "missing.xml"))
	r.mustFailJSON("", "ci", "apt-verify", filepath.Join(workDir, "missing-repo"))
	r.mustFailJSON("", "ci", "rpm-sign", "-o", "out.rpm", "a.rpm", "b.rpm")
	r.mustFailJSON("", "ci", "sign", filepath.Join(workDir, "missing.bin"))
	r.mustFailJSON("", "ci", "encrypt", filepath.Join(workDir, "missing.bin"))
	r.mustFailJSON("", "ci", "apt-build", filepath.Join(workDir, "missing-repo"))
	r.mustFailJSON("", "ci", "repomd-sign", filepath.Join(workDir, "missing.xml"))
	r.mustFailJSON("", "pgp", "encrypt", "--key-passphrase", plainFile)
	r.mustFailJSON("", "pgp", "encrypt-dir", "--key-passphrase", srcDir)
	r.mustFailJSON("", "rpm", "sign", "-o", "out.rpm", "a.rpm", "b.rpm")
}

func buildSyntheticLegacyBackup(t *testing.T, dir, legacyPass string) string {
	t.Helper()
	rec, _, err := pgp.GenerateKey(pgp.GenerateOptions{Name: "Legacy", Email: "leg@example.com", Preset: pgp.PresetEd25519})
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
	lv, _ := json.Marshal(map[string]any{"totp_secret": "JBSWY3DPEHPK3PXP"})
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
	p := filepath.Join(dir, "legacy.gpgvault")
	_ = os.WriteFile(p, env, 0o600)
	return p
}

func TestHeadlessCIAll10SubcommandsIsolationPrecedenceAndConcurrency(t *testing.T) {
	// Strict vault isolation: fresh HOME & XDG_DATA_HOME must remain completely EMPTY!
	isolatedHome := t.TempDir()
	isolatedXDG := t.TempDir()
	t.Setenv("HOME", isolatedHome)
	t.Setenv("XDG_DATA_HOME", isolatedXDG)

	tmp := t.TempDir()
	rec, _, err := pgp.GenerateKey(pgp.GenerateOptions{Name: "CI Full", Email: "ci-full@example.com", Preset: pgp.PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	privBytes, _ := pgp.ExportPrivateKey(*rec, "", "CIPass#2026!", false)
	pubBytes, _ := pgp.ExportPublicKey(*rec, true)

	keyPath := filepath.Join(tmp, "ci.key")
	passPath := filepath.Join(tmp, "ci.pass")
	pubPath := filepath.Join(tmp, "ci.pub.asc")
	_ = os.WriteFile(keyPath, privBytes, 0o600)
	_ = os.WriteFile(passPath, []byte("CIPass#2026!\n"), 0o600)
	_ = os.WriteFile(pubPath, pubBytes, 0o644)

	runCI := func(args ...string) string {
		t.Helper()
		var out, errOut bytes.Buffer
		if err := Execute(append(args, "--json"), &out, &errOut, hwunlock.NewRegistry()); err != nil {
			t.Fatalf("ci cmd %v failed: %v\nstdout=%s\nstderr=%s", args, err, out.String(), errOut.String())
		}
		var env jsonEnvelope
		if err := json.Unmarshal(out.Bytes(), &env); err != nil || env.SchemaVersion != 1 || !env.OK {
			t.Fatalf("ci cmd %v unexpected JSON: %s", args, out.String())
		}
		return out.String()
	}

	// Env vs --key-file precedence: poison env var, verify explicit --key-file wins!
	t.Setenv(app.EnvCIKeyFile, filepath.Join(tmp, "nonexistent.key"))
	t.Setenv(app.EnvCIPassphraseFile, filepath.Join(tmp, "nonexistent.pass"))

	// 1 & 2: ci sign + ci verify
	sample := filepath.Join(tmp, "artifact.bin")
	sig := filepath.Join(tmp, "artifact.bin.asc")
	_ = os.WriteFile(sample, []byte("ci artifact"), 0o644)
	runCI("ci", "sign", "--key-file", keyPath, "--passphrase-file", passPath, "-o", sig, sample)
	runCI("ci", "verify", "--pubkey", pubPath, sample, sig)

	// 3 & 4: ci encrypt + ci decrypt
	enc := filepath.Join(tmp, "artifact.enc")
	dec := filepath.Join(tmp, "artifact.dec")
	runCI("ci", "encrypt", "--pubkey", pubPath, "--key-file", keyPath, "--passphrase-file", passPath, "-o", enc, sample)
	runCI("ci", "decrypt", "--key-file", keyPath, "--passphrase-file", passPath, "--pubkey", pubPath, "-o", dec, enc)

	// 5 & 6: ci repomd-sign + ci repomd-verify
	repomd := filepath.Join(tmp, "repomd.xml")
	_ = os.WriteFile(repomd, []byte("<repomd/>"), 0o644)
	runCI("ci", "repomd-sign", "--key-file", keyPath, "--passphrase-file", passPath, "-o", repomd+".asc", repomd)
	runCI("ci", "repomd-verify", "--pubkey", pubPath, "--sig", repomd+".asc", repomd)

	// 7 & 8: ci rpm-sign + ci rpm-verify
	if rpmbuildBin, err := exec.LookPath("rpmbuild"); err == nil {
		topDir := filepath.Join(tmp, "rpmbuild")
		for _, sub := range []string{"BUILD", "RPMS", "SOURCES", "SPECS", "SRPMS", "BUILDROOT"} {
			_ = os.MkdirAll(filepath.Join(topDir, sub), 0o755)
		}
		spec := "Name: mygo-ci-rpm\nVersion: 1.0.0\nRelease: 1\nSummary: ci\nLicense: MIT\nBuildArch: noarch\n%description\nci\n%install\nmkdir -p %{buildroot}/usr/share/mygo-ci-rpm\necho ok > %{buildroot}/usr/share/mygo-ci-rpm/ok\n%files\n/usr/share/mygo-ci-rpm/ok\n"
		specPath := filepath.Join(topDir, "SPECS", "ci.spec")
		_ = os.WriteFile(specPath, []byte(spec), 0o644)
		if out, err := exec.Command(rpmbuildBin, "--define", "_topdir "+topDir, "-bb", specPath).CombinedOutput(); err != nil {
			t.Fatalf("rpmbuild failed: %v\n%s", err, string(out))
		}
		matches, _ := filepath.Glob(filepath.Join(topDir, "RPMS", "noarch", "*.rpm"))
		signedRPM := filepath.Join(tmp, "ci-signed.rpm")
		runCI("ci", "rpm-sign", "--key-file", keyPath, "--passphrase-file", passPath, "-o", signedRPM, matches[0])
		runCI("ci", "rpm-verify", "--pubkey", pubPath, signedRPM)
	}

	// 9 & 10: ci apt-build + ci apt-verify
	if dpkgDeb, err := exec.LookPath("dpkg-deb"); err == nil {
		pkgRoot := filepath.Join(tmp, "debroot")
		_ = os.MkdirAll(filepath.Join(pkgRoot, "DEBIAN"), 0o755)
		_ = os.Chmod(pkgRoot, 0o755)
		_ = os.Chmod(filepath.Join(pkgRoot, "DEBIAN"), 0o755)
		_ = os.WriteFile(filepath.Join(pkgRoot, "DEBIAN", "control"), []byte("Package: mygo-ci-deb\nVersion: 1.0.0\nArchitecture: all\nMaintainer: a@b.com\nDescription: test\n"), 0o644)
		debPath := filepath.Join(tmp, "mygo-ci-deb_1.0.0_all.deb")
		if out, err := exec.Command(dpkgDeb, "--build", pkgRoot, debPath).CombinedOutput(); err != nil {
			t.Fatalf("dpkg-deb failed: %v\n%s", err, string(out))
		}
		repoRoot := filepath.Join(tmp, "ci-apt-repo")
		runCI("ci", "apt-build", "--key-file", keyPath, "--passphrase-file", passPath, "--layout", "standard", "--suite", "stable", "--component", "main", "--deb", debPath, "--copy-debs", "--export-asc", "repo.asc", repoRoot)
		runCI("ci", "apt-verify", "--pubkey", pubPath, "--suite", "stable", repoRoot)
	}

	// 8 concurrent `ci sign` invocations: zero lock contention, zero race, all verify OK!
	const nWorkers = 8
	var wg sync.WaitGroup
	errCh := make(chan error, nWorkers)
	for i := range nWorkers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			inFile := filepath.Join(tmp, fmt.Sprintf("conc-%d.bin", idx))
			outSig := inFile + ".asc"
			if err := os.WriteFile(inFile, []byte(fmt.Sprintf("payload-%d", idx)), 0o644); err != nil {
				errCh <- err
				return
			}
			var out, errOut bytes.Buffer
			if err := Execute([]string{"ci", "sign", "--json", "--key-file", keyPath, "--passphrase-file", passPath, "-o", outSig, inFile}, &out, &errOut, hwunlock.NewRegistry()); err != nil {
				errCh <- fmt.Errorf("worker %d sign: %w (%s)", idx, err, out.String())
				return
			}
			out.Reset()
			errOut.Reset()
			if err := Execute([]string{"ci", "verify", "--json", "--pubkey", pubPath, inFile, outSig}, &out, &errOut, hwunlock.NewRegistry()); err != nil {
				errCh <- fmt.Errorf("worker %d verify: %w (%s)", idx, err, out.String())
				return
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// Verify strict Vault isolation: HOME and XDG_DATA_HOME MUST have zero files created!
	for label, dir := range map[string]string{"HOME": isolatedHome, "XDG_DATA_HOME": isolatedXDG} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("Headless CI violated Vault isolation in %s: found %v", label, entries)
		}
	}
}
