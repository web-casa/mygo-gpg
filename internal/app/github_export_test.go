package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/web-casa/mygo-gpg/internal/apt"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/rpm"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

func setupGitHubExportTestService(t *testing.T, preset pgp.KeyPreset, keyPass string) (*Service, *capturingHWProvider, *pgp.KeySummary) {
	t.Helper()
	ctx := context.Background()
	hw := &capturingHWProvider{MockProvider: hwunlock.NewMockProvider(hwunlock.TrustTierHardware)}
	reg := hwunlock.NewRegistry(hw)

	svc, err := NewService(t.TempDir(), reg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InitVault(ctx, vault.InitOptions{
		Username: "alice",
		Password: "StrongMasterPass#2026!",
	}); err != nil {
		t.Fatal(err)
	}
	sum, err := svc.GenerateKey(ctx, pgp.GenerateOptions{
		Name:       "Release Bot",
		Email:      "release@example.com",
		Preset:     preset,
		Passphrase: keyPass,
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	return svc, hw, sum
}

// assertNoSecretsInYAMLRun checks that no `${{ secrets.` expression appears inside any `run:` block.
func assertNoSecretsInYAMLRun(t *testing.T, yamlText string) {
	t.Helper()
	lines := strings.Split(yamlText, "\n")
	inRun := false
	runIndent := -1
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if strings.HasPrefix(trimmed, "run:") {
			inRun = true
			runIndent = indent
			if strings.Contains(trimmed, "${{ secrets.") {
				t.Fatalf("line %d: secret interpolated directly in run: line: %q", i+1, line)
			}
			continue
		}
		if inRun {
			if trimmed != "" && indent <= runIndent {
				inRun = false
			} else if strings.Contains(line, "${{ secrets.") {
				t.Fatalf("line %d: secret interpolated directly inside run: block: %q", i+1, line)
			}
		}
	}
}

func TestCIKeyB64PrecedenceAndSubkeysOnlyOps(t *testing.T) {
	ctx := context.Background()
	svc, _, sum := setupGitHubExportTestService(t, pgp.PresetEd25519, "")

	expRes, err := svc.ExportForGitHub(ctx, ExportForGitHubRequest{
		KeyQuery:       sum.Fingerprint,
		IncludeDecrypt: true,
		Template:       GitHubTemplateFileSign,
	})
	if err != nil {
		t.Fatalf("ExportForGitHub: %v", err)
	}

	// 1. Test invalid & oversized MYGO_GPG_CI_KEY_B64 rejection.
	t.Setenv(EnvCIKeyFile, "")
	t.Setenv(EnvCIPassphraseFile, "")
	t.Setenv(EnvCIPassphrase, expRes.PassphraseSecretValue)
	t.Setenv(EnvCIKeyB64, "!!!not-valid-base64!!!")
	if _, err := LoadCISigningKey("", "", ""); err == nil {
		t.Fatal("expected error for invalid base64")
	}
	t.Setenv(EnvCIKeyB64, strings.Repeat("A", base64.StdEncoding.EncodedLen(maxCIKeyBytes)+128))
	if _, err := LoadCISigningKey("", "", ""); err == nil {
		t.Fatal("expected error for oversized base64")
	}

	// 2. Test valid wrapped MYGO_GPG_CI_KEY_B64 works for signing, RPM sign, APT build, and decrypt.
	wrapped := expRes.KeySecretValue[:40] + "\n" + expRes.KeySecretValue[40:]
	t.Setenv(EnvCIKeyB64, wrapped)

	mat, err := LoadCISigningKey("", "", "")
	if err != nil {
		t.Fatalf("LoadCISigningKey from B64: %v", err)
	}
	if !mat.Record.PrimarySecretStripped {
		t.Fatal("expected PrimarySecretStripped=true from B64 subkeys-only key")
	}

	// Detached file sign + verify.
	pubRecs, err := pgp.ParseKeyMaterial([]byte(expRes.PublicKeyArmored), pgp.SourceImported, true)
	if err != nil {
		t.Fatal(err)
	}
	pubRing, err := pgp.BuildPublicKeyRing(pubRecs)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("ci artifact payload")
	sig, err := pgp.SignDetached(bytes.NewReader(payload), mat.PrivateKey, true)
	if err != nil {
		t.Fatalf("SignDetached: %v", err)
	}
	if vr, err := pgp.VerifyDetached(bytes.NewReader(payload), bytes.NewReader(sig), pubRing); err != nil || !vr.Valid {
		t.Fatalf("VerifyDetached failed: err=%v vr=%+v", err, vr)
	}

	// RPM sign + verify.
	tmp := t.TempDir()
	rpmIn := filepath.Join(tmp, "app.rpm")
	rpmOut := filepath.Join(tmp, "app-signed.rpm")
	if err := os.WriteFile(rpmIn, buildTestRPMv6(t, "ci-rpm", []byte("rpm payload")), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := rpm.SignFileWithOptions(ctx, rpmIn, rpmOut, mat.PrivateKey, rpm.SignOptions{}); err != nil {
		t.Fatalf("rpm.SignFileWithOptions: %v", err)
	}
	if vr, err := rpm.VerifyFile(ctx, rpmOut, pubRing); err != nil || vr.OverallStatus != "OK" {
		t.Fatalf("rpm.VerifyFile failed: err=%v vr=%+v", err, vr)
	}

	// APT build + verify.
	repoRoot := filepath.Join(tmp, "apt")
	debDir := filepath.Join(tmp, "debs")
	if err := os.MkdirAll(debDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(debDir, "ci-pkg_1.0.0_amd64.deb"), buildTestDeb(t, "ci-pkg", "1.0.0", "amd64"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := apt.BuildAndSignRepo(apt.BuildRepoOptions{
		RepoRoot:       repoRoot,
		DebSources:     []string{filepath.Join(debDir, "ci-pkg_1.0.0_amd64.deb")},
		Suite:          "stable",
		Component:      "main",
		CopyDebsToPool: true,
	}, mat.PrivateKey); err != nil {
		t.Fatalf("apt.BuildAndSignRepo: %v", err)
	}
	if vr, err := apt.VerifyRepo(repoRoot, "stable", pubRing, false); err != nil || !vr.Valid {
		t.Fatalf("apt.VerifyRepo failed: err=%v vr=%+v", err, vr)
	}

	// CI decrypt with LoadCIDecryptKeyRing from MYGO_GPG_CI_KEY_B64.
	ct, err := pgp.EncryptText(ctx, "secret deploy token", pgp.EncryptOptions{
		Recipients: pubRing,
		Armor:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	decRing, err := LoadCIDecryptKeyRing("", "")
	if err != nil {
		t.Fatalf("LoadCIDecryptKeyRing from B64: %v", err)
	}
	pt, _, err := pgp.DecryptText(ctx, []byte(ct), pgp.DecryptOptions{KeyRing: decRing})
	if err != nil || pt != "secret deploy token" {
		t.Fatalf("DecryptText failed: err=%v pt=%q", err, pt)
	}

	// 3. Test precedence: --key-file > MYGO_GPG_CI_KEY_FILE > MYGO_GPG_CI_KEY_B64.
	if runtime.GOOS != "windows" {
		badFile := filepath.Join(tmp, "bad-env.key")
		if err := os.WriteFile(badFile, []byte("not-a-pgp-key"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv(EnvCIKeyFile, badFile)
		if _, err := LoadCISigningKey("", "", ""); err == nil {
			t.Fatal("expected MYGO_GPG_CI_KEY_FILE to take precedence over MYGO_GPG_CI_KEY_B64")
		}

		goodFile := filepath.Join(tmp, "good.key")
		if err := os.WriteFile(goodFile, []byte(expRes.KeyArmored), 0o600); err != nil {
			t.Fatal(err)
		}
		if mat2, err := LoadCISigningKey(goodFile, "", ""); err != nil || mat2.Record.Fingerprint != sum.Fingerprint {
			t.Fatalf("expected explicit keyFile to take precedence over MYGO_GPG_CI_KEY_FILE: err=%v", err)
		}
	}
}

func TestCIKeyB64WithV6PQCSubkeysOnly(t *testing.T) {
	ctx := context.Background()
	svc, _, sum := setupGitHubExportTestService(t, pgp.PresetPQCHybrid, "")

	expRes, err := svc.ExportForGitHub(ctx, ExportForGitHubRequest{
		KeyQuery: sum.Fingerprint,
		Template: GitHubTemplateCIDecrypt,
	})
	if err != nil {
		t.Fatalf("ExportForGitHub(v6 ci-decrypt): %v", err)
	}
	if !expRes.PrimaryStripped || !expRes.PostQuantum || expRes.KeyVersion != 6 {
		t.Fatalf("unexpected v6 metadata: stripped=%v pq=%v ver=%d", expRes.PrimaryStripped, expRes.PostQuantum, expRes.KeyVersion)
	}
	if len(expRes.ExportedSubkeys) != 1 || !strings.Contains(expRes.ExportedSubkeys[0].Capabilities, "e") {
		t.Fatalf("expected only encryption subkey for ci-decrypt template, got %+v", expRes.ExportedSubkeys)
	}

	t.Setenv(EnvCIKeyFile, "")
	t.Setenv(EnvCIPassphraseFile, "")
	t.Setenv(EnvCIKeyB64, expRes.KeySecretValue)
	t.Setenv(EnvCIPassphrase, expRes.PassphraseSecretValue)

	decRing, err := LoadCIDecryptKeyRing("", "")
	if err != nil {
		t.Fatalf("LoadCIDecryptKeyRing(v6 B64): %v", err)
	}
	pubRecs, err := pgp.ParseKeyMaterial([]byte(expRes.PublicKeyArmored), pgp.SourceImported, true)
	if err != nil {
		t.Fatal(err)
	}
	pubRing, err := pgp.BuildPublicKeyRing(pubRecs)
	if err != nil {
		t.Fatal(err)
	}
	ct, err := pgp.EncryptText(ctx, "pqc ci secret", pgp.EncryptOptions{Recipients: pubRing, Armor: true})
	if err != nil {
		t.Fatal(err)
	}
	pt, _, err := pgp.DecryptText(ctx, []byte(ct), pgp.DecryptOptions{KeyRing: decRing})
	if err != nil || pt != "pqc ci secret" {
		t.Fatalf("v6 DecryptText failed: err=%v pt=%q", err, pt)
	}
}

func TestExportForGitHubTemplatesDeliveryWarningsAndAudit(t *testing.T) {
	ctx := context.Background()
	svc, hw, sum := setupGitHubExportTestService(t, pgp.PresetPQCHybrid, "VaultKeyPass#2026!")

	// Enroll hardware slot & enable HighSecurityPerOp to verify hardware confirmation fires.
	if _, err := svc.EnrollHardwareSlot(ctx, hw.Kind(), "Hardware Mock"); err != nil {
		t.Fatal(err)
	}
	settings := vault.DefaultSettings()
	settings.HighSecurityPerOp = true
	if _, err := svc.UpdateSettings(ctx, settings); err != nil {
		t.Fatal(err)
	}
	beforeCount := hw.ReasonCount()

	templates := []GitHubWorkflowTemplate{
		GitHubTemplateRPMSign,
		GitHubTemplateAPTRepo,
		GitHubTemplateFileSign,
		GitHubTemplateCIDecrypt,
		GitHubTemplateGPGCompat,
	}
	deliveries := []GitHubSecretDeliveryMode{
		GitHubDeliveryEnvB64,
		GitHubDeliveryFile0600,
	}

	var generatedSecrets []string
	for _, tmpl := range templates {
		for _, deliv := range deliveries {
			res, err := svc.ExportForGitHub(ctx, ExportForGitHubRequest{
				KeyQuery:      sum.Fingerprint,
				KeyPassphrase: "VaultKeyPass#2026!",
				Template:      tmpl,
				DeliveryMode:  deliv,
				RepoSlug:      "web-casa/example-repo",
			})
			if err != nil {
				t.Fatalf("ExportForGitHub(%s, %s): %v", tmpl, deliv, err)
			}
			generatedSecrets = append(generatedSecrets, res.PassphraseSecretValue, res.KeySecretValue)

			if !res.PrimaryStripped || !res.PassphraseAutoGenerated {
				t.Fatalf("(%s,%s): expected stripped=true autoPass=true", tmpl, deliv)
			}
			assertNoSecretsInYAMLRun(t, res.WorkflowYAML)
			if !strings.Contains(res.WorkflowYAML, "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1") {
				t.Fatalf("(%s,%s): expected SHA-pinned node24 actions/checkout", tmpl, deliv)
			}
			if deliv == GitHubDeliveryFile0600 || tmpl == GitHubTemplateGPGCompat {
				if !strings.Contains(res.WorkflowYAML, "umask 077") || !strings.Contains(res.WorkflowYAML, "trap 'rm -f") {
					t.Fatalf("(%s,%s): missing umask 077 or EXIT trap in YAML:\n%s", tmpl, deliv, res.WorkflowYAML)
				}
			}
			if strings.Contains(res.GHCLIScript, res.PassphraseSecretValue) || strings.Contains(res.GHCLIScript, res.KeySecretValue) {
				t.Fatalf("(%s,%s): GHCLIScript must NOT embed raw secret values!", tmpl, deliv)
			}
			if !strings.Contains(res.GHCLIScript, "-R web-casa/example-repo") {
				t.Fatalf("(%s,%s): expected -R web-casa/example-repo in GHCLIScript", tmpl, deliv)
			}
			if tmpl == GitHubTemplateRPMSign || tmpl == GitHubTemplateAPTRepo || tmpl == GitHubTemplateGPGCompat {
				if len(res.Warnings) == 0 {
					t.Fatalf("(%s,%s): expected v6/PQC warning", tmpl, deliv)
				}
			}
			if tmpl == GitHubTemplateRPMSign || tmpl == GitHubTemplateAPTRepo {
				if !strings.Contains(res.WorkflowYAML, "--allow-v6-experimental") {
					t.Fatalf("(%s,%s): expected --allow-v6-experimental for v6 key", tmpl, deliv)
				}
			}
			if tmpl == GitHubTemplateGPGCompat {
				if res.KeySecretName != "GPG_PRIVATE_KEY_B64" || res.PassphraseSecretName != "GPG_PASSPHRASE" {
					t.Fatalf("unexpected gpg-compat secret names: %s / %s", res.KeySecretName, res.PassphraseSecretName)
				}
			} else if res.KeySecretName != EnvCIKeyB64 || res.PassphraseSecretName != EnvCIPassphrase {
				t.Fatalf("unexpected mygo-gpg secret names: %s / %s", res.KeySecretName, res.PassphraseSecretName)
			}
		}
	}

	if hw.ReasonCount() <= beforeCount {
		t.Fatal("expected HighSecurityPerOp hardware unlock prompt to trigger for ExportForGitHub")
	}
	if !strings.Contains(hw.LastReason(), "Export GitHub Secrets") {
		t.Fatalf("unexpected hardware unlock intent reason: %q", hw.LastReason())
	}

	// Verify RepoSlug injection rejected.
	if _, err := svc.ExportForGitHub(ctx, ExportForGitHubRequest{
		KeyQuery:      sum.Fingerprint,
		KeyPassphrase: "VaultKeyPass#2026!",
		RepoSlug:      "owner/repo; rm -rf /",
	}); err == nil {
		t.Fatal("expected invalid RepoSlug injection attempt to fail")
	}

	// Verify custom passphrase sets PassphraseAutoGenerated=false and round-trips through bash read_env via stub gh.
	customPass := `Tricky'Pass\Word$123!&*`
	customRes, err := svc.ExportForGitHub(ctx, ExportForGitHubRequest{
		KeyQuery:               sum.Fingerprint,
		KeyPassphrase:          "VaultKeyPass#2026!",
		CustomExportPassphrase: customPass,
		Template:               GitHubTemplateFileSign,
	})
	if err != nil {
		t.Fatalf("custom passphrase export: %v", err)
	}
	if customRes.PassphraseAutoGenerated || customRes.PassphraseSecretValue != customPass {
		t.Fatalf("unexpected custom passphrase state: auto=%v", customRes.PassphraseAutoGenerated)
	}
	if runtime.GOOS != "windows" {
		if bashBin, err := exec.LookPath("bash"); err == nil {
			tmpDir := t.TempDir()
			binDir := filepath.Join(tmpDir, "bin")
			if err := os.MkdirAll(binDir, 0o700); err != nil {
				t.Fatal(err)
			}
			recordDir := filepath.Join(tmpDir, "recorded")
			if err := os.MkdirAll(recordDir, 0o700); err != nil {
				t.Fatal(err)
			}
			invokedLog := filepath.Join(tmpDir, "gh-invoked.log")
			ghStub := `#!/usr/bin/env bash
set -euo pipefail
echo "$*" >> "$GH_INVOKED_LOG"
if [[ "$1" == "secret" && "$2" == "set" ]]; then
  cat > "$GH_RECORD_DIR/$3"
fi
`
			if err := os.WriteFile(filepath.Join(binDir, "gh"), []byte(ghStub), 0o755); err != nil {
				t.Fatal(err)
			}
			scriptPath := filepath.Join(tmpDir, "upload.sh")
			if err := os.WriteFile(scriptPath, []byte(customRes.GHCLIScript), 0o700); err != nil {
				t.Fatal(err)
			}
			runEnv := append(os.Environ(),
				"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
				"GH_RECORD_DIR="+recordDir,
				"GH_INVOKED_LOG="+invokedLog,
			)

			// (a) Full happy path with tricky custom passphrase.
			envFile := filepath.Join(tmpDir, "ci.env")
			if err := os.WriteFile(envFile, []byte(customRes.EnvFileContent), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(bashBin, scriptPath, envFile)
			cmd.Env = runEnv
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("gh script happy path failed: %v\n%s", err, string(out))
			}
			gotKey, err := os.ReadFile(filepath.Join(recordDir, EnvCIKeyB64))
			if err != nil || string(gotKey) != customRes.KeySecretValue {
				t.Fatalf("uploaded key mismatch: err=%v gotLen=%d wantLen=%d", err, len(gotKey), len(customRes.KeySecretValue))
			}
			gotPass, err := os.ReadFile(filepath.Join(recordDir, EnvCIPassphrase))
			if err != nil || string(gotPass) != customPass {
				t.Fatalf("uploaded passphrase mismatch: err=%v got=%q want=%q", err, string(gotPass), customPass)
			}

			// (b) Missing .env file -> exits non-zero and NEVER invokes gh.
			_ = os.Remove(invokedLog)
			missingEnv := filepath.Join(tmpDir, "does-not-exist.env")
			cmdMissing := exec.Command(bashBin, scriptPath, missingEnv)
			cmdMissing.Env = runEnv
			if err := cmdMissing.Run(); err == nil {
				t.Fatal("expected gh script to exit non-zero for missing .env file")
			}
			if _, err := os.Stat(invokedLog); err == nil {
				logBytes, _ := os.ReadFile(invokedLog)
				t.Fatalf("gh must NOT be invoked for missing .env file, log=%q", string(logBytes))
			}

			// (c) .env file missing MYGO_GPG_CI_PASSPHRASE -> exits non-zero and NEVER invokes gh.
			_ = os.Remove(invokedLog)
			partialEnv := filepath.Join(tmpDir, "partial.env")
			var partialLines []string
			for _, line := range strings.Split(customRes.EnvFileContent, "\n") {
				if strings.HasPrefix(line, EnvCIPassphrase+"=") {
					continue
				}
				partialLines = append(partialLines, line)
			}
			if err := os.WriteFile(partialEnv, []byte(strings.Join(partialLines, "\n")), 0o600); err != nil {
				t.Fatal(err)
			}
			cmdPartial := exec.Command(bashBin, scriptPath, partialEnv)
			cmdPartial.Env = runEnv
			if err := cmdPartial.Run(); err == nil {
				t.Fatal("expected gh script to exit non-zero when MYGO_GPG_CI_PASSPHRASE is missing")
			}
			if _, err := os.Stat(invokedLog); err == nil {
				logBytes, _ := os.ReadFile(invokedLog)
				t.Fatalf("gh must NOT be invoked when passphrase is missing, log=%q", string(logBytes))
			}
		}
	}

	// Verify ExportPrivateKeyWithOptions writes key.export_priv audit event.
	expPriv, err := svc.ExportPrivateKeyWithOptions(ctx, sum.Fingerprint, pgp.ExportPrivateKeyOptions{
		UnlockPassphrase: "VaultKeyPass#2026!",
		ExportPassphrase: "AnotherStrongPass#2026!",
		Mode:             pgp.ExportModeSigningSubkeysOnly,
	})
	if err != nil || !expPriv.PrimaryStripped {
		t.Fatalf("ExportPrivateKeyWithOptions failed: err=%v", err)
	}

	// Verify audit log records key.export_github and key.export_priv with ZERO secret leakage.
	logs, err := svc.ListAudit(100)
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	if logs.SkippedLines != 0 || len(logs.Events) == 0 {
		t.Fatalf("unexpected audit list result: %+v", logs)
	}
	rawAudit, err := json.Marshal(logs.Events)
	if err != nil {
		t.Fatalf("marshal audit events: %v", err)
	}
	auditStr := string(rawAudit)
	if !strings.Contains(auditStr, "key.export_github") || !strings.Contains(auditStr, "key.export_priv") {
		t.Fatalf("expected key.export_github and key.export_priv events in audit log:\n%s", auditStr)
	}
	for _, secret := range append(generatedSecrets, customPass, "VaultKeyPass#2026!", "AnotherStrongPass#2026!") {
		if secret != "" && strings.Contains(auditStr, secret) {
			t.Fatalf("audit log leaked secret material!")
		}
	}
}

func TestImportKeyPreventsSecretDowngrade(t *testing.T) {
	ctx := context.Background()
	svc, _, sum := setupGitHubExportTestService(t, pgp.PresetEd25519, "")

	var signFpr, encFpr string
	for _, sk := range sum.Subkeys {
		if strings.Contains(sk.Capabilities, "s") {
			signFpr = sk.Fingerprint
		}
		if strings.Contains(sk.Capabilities, "e") {
			encFpr = sk.Fingerprint
		}
	}
	if signFpr == "" || encFpr == "" {
		t.Fatalf("expected sign and enc subkeys, got %+v", sum.Subkeys)
	}

	fullPriv, _, err := svc.ExportPrivateKey(ctx, sum.Fingerprint, "", "FullBackupPass#2026!", false)
	if err != nil {
		t.Fatalf("ExportPrivateKey full: %v", err)
	}
	pubKey, _, err := svc.ExportPublicKey(ctx, sum.Fingerprint, true)
	if err != nil {
		t.Fatalf("ExportPublicKey: %v", err)
	}
	strippedSign, err := svc.ExportPrivateKeyWithOptions(ctx, sum.Fingerprint, pgp.ExportPrivateKeyOptions{
		ExportPassphrase: "StrippedPass#2026!",
		Mode:             pgp.ExportModeSigningSubkeysOnly,
	})
	if err != nil {
		t.Fatalf("ExportPrivateKeyWithOptions sign-only: %v", err)
	}
	strippedBoth, err := svc.ExportPrivateKeyWithOptions(ctx, sum.Fingerprint, pgp.ExportPrivateKeyOptions{
		ExportPassphrase: "StrippedPass#2026!",
		Mode:             pgp.ExportModeSigningSubkeysOnly,
		IncludeDecrypt:   true,
	})
	if err != nil {
		t.Fatalf("ExportPrivateKeyWithOptions sign+enc: %v", err)
	}

	// 1. full -> stripped MUST be rejected and full key remains intact.
	if _, err := svc.ImportKeys(ctx, strippedSign.Armored, pgp.SourceImported, true); err == nil || !strings.Contains(err.Error(), "would discard primary private key") {
		t.Fatalf("expected downgrade error full->stripped, got %v", err)
	}
	keys, _, err := svc.ListKeys()
	if err != nil || len(keys) != 1 || keys[0].PrimarySecretStripped || !keys[0].HasSecret {
		t.Fatalf("full key must remain intact after rejected downgrade: err=%v keys=%+v", err, keys)
	}

	// 2. public-only over full MUST still preserve full secret key.
	if _, err := svc.ImportKeys(ctx, pubKey, pgp.SourceImported, true); err != nil {
		t.Fatalf("public-only import over full should preserve existing secret key, got err=%v", err)
	}
	keys, _, err = svc.ListKeys()
	if err != nil || len(keys) != 1 || !keys[0].HasSecret || keys[0].PrimarySecretStripped {
		t.Fatalf("full key must remain preserved after public-only import: err=%v keys=%+v", err, keys)
	}

	// 3. stripped(sign+enc) -> stripped(sign-only) MUST be rejected.
	if _, err := svc.DeleteKey(ctx, sum.Fingerprint); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ImportKeys(ctx, strippedBoth.Armored, pgp.SourceImported, true); err != nil {
		t.Fatalf("import strippedBoth: %v", err)
	}
	if _, err := svc.ImportKeys(ctx, strippedSign.Armored, pgp.SourceImported, true); err == nil || !strings.Contains(err.Error(), "missing existing secret subkey "+encFpr) {
		t.Fatalf("expected downgrade error stripped(sign+enc)->stripped(sign-only), got %v", err)
	}

	// 4. stripped(sign-only) -> full MUST succeed and upgrade.
	if _, err := svc.DeleteKey(ctx, sum.Fingerprint); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ImportKeys(ctx, strippedSign.Armored, pgp.SourceImported, true); err != nil {
		t.Fatalf("import strippedSign: %v", err)
	}
	if _, err := svc.ImportKeys(ctx, fullPriv, pgp.SourceImported, true); err != nil {
		t.Fatalf("upgrade stripped(sign-only)->full failed: %v", err)
	}
	keys, _, err = svc.ListKeys()
	if err != nil || len(keys) != 1 || !keys[0].HasSecret || keys[0].PrimarySecretStripped {
		t.Fatalf("expected upgraded full key after importing full over stripped: err=%v keys=%+v", err, keys)
	}
}

func TestExportForGitHubCustomPassphraseStrengthAndZeroize(t *testing.T) {
	ctx := context.Background()
	svc, _, sum := setupGitHubExportTestService(t, pgp.PresetEd25519, "")

	// Reject < 12 chars and whitespace-only.
	if _, err := svc.ExportForGitHub(ctx, ExportForGitHubRequest{
		KeyQuery:               sum.Fingerprint,
		CustomExportPassphrase: "shortpass",
		Template:               GitHubTemplateFileSign,
	}); err == nil || !strings.Contains(err.Error(), "at least 12 characters") {
		t.Fatalf("expected min-length error for short custom passphrase, got %v", err)
	}
	if _, err := svc.ExportForGitHub(ctx, ExportForGitHubRequest{
		KeyQuery:               sum.Fingerprint,
		CustomExportPassphrase: "            ",
		Template:               GitHubTemplateFileSign,
	}); err == nil || !strings.Contains(err.Error(), "whitespace-only") {
		t.Fatalf("expected whitespace-only error, got %v", err)
	}

	// 12-char passphrase succeeds and emits advisory < 16 warning.
	res, err := svc.ExportForGitHub(ctx, ExportForGitHubRequest{
		KeyQuery:               sum.Fingerprint,
		CustomExportPassphrase: "TwelveChars1",
		Template:               GitHubTemplateFileSign,
	})
	if err != nil {
		t.Fatalf("expected 12-char passphrase to succeed, got %v", err)
	}
	if len(res.Warnings) == 0 || !strings.Contains(strings.Join(res.Warnings, " "), "shorter than 16") {
		t.Fatalf("expected < 16 advisory warning, got %v", res.Warnings)
	}
	if len(res.KeyArmoredBytes) == 0 || len(res.EnvFileBytes) == 0 {
		t.Fatal("expected populated KeyArmoredBytes and EnvFileBytes")
	}

	// Hold references to underlying backing arrays and verify Zeroize overwrites them in place.
	keyBuf := res.KeyArmoredBytes
	envBuf := res.EnvFileBytes
	res.Zeroize()
	for i, b := range keyBuf {
		if b != 0 {
			t.Fatalf("KeyArmoredBytes[%d] not zeroized: %d", i, b)
		}
	}
	for i, b := range envBuf {
		if b != 0 {
			t.Fatalf("EnvFileBytes[%d] not zeroized: %d", i, b)
		}
	}
	if res.KeySecretValue != "" || res.KeyArmored != "" || res.PassphraseSecretValue != "" || res.EnvFileContent != "" {
		t.Fatal("expected string fields cleared after Zeroize()")
	}
	if res.KeyArmoredBytes != nil || res.EnvFileBytes != nil {
		t.Fatal("expected byte slice fields nil after Zeroize()")
	}
}

func TestExportForGitHubTemplateCapabilitiesAndDualUse(t *testing.T) {
	ctx := context.Background()
	svc, _, sum := setupGitHubExportTestService(t, pgp.PresetEd25519, "")

	var signFpr, encFpr string
	for _, sk := range sum.Subkeys {
		if strings.Contains(sk.Capabilities, "s") {
			signFpr = sk.Fingerprint
		}
		if strings.Contains(sk.Capabilities, "e") {
			encFpr = sk.Fingerprint
		}
	}

	// 1. ci-decrypt with IncludeDecrypt=true exports BOTH signing and encryption subkeys.
	bothRes, err := svc.ExportForGitHub(ctx, ExportForGitHubRequest{
		KeyQuery:       sum.Fingerprint,
		IncludeDecrypt: true,
		Template:       GitHubTemplateCIDecrypt,
	})
	if err != nil {
		t.Fatalf("ci-decrypt + IncludeDecrypt=true failed: %v", err)
	}
	if len(bothRes.ExportedSubkeys) != 2 {
		t.Fatalf("expected 2 subkeys for ci-decrypt + IncludeDecrypt=true, got %+v", bothRes.ExportedSubkeys)
	}

	// 2. Signing template with explicit encryption-only subkey MUST fail closed.
	if _, err := svc.ExportForGitHub(ctx, ExportForGitHubRequest{
		KeyQuery:  sum.Fingerprint,
		SubkeyIDs: []string{encFpr},
		Template:  GitHubTemplateFileSign,
	}); err == nil || !strings.Contains(err.Error(), "do not have signing capability") {
		t.Fatalf("expected capability mismatch error for enc subkey with file-sign, got %v", err)
	}

	// 3. ci-decrypt with explicit signing-only subkey MUST fail closed.
	if _, err := svc.ExportForGitHub(ctx, ExportForGitHubRequest{
		KeyQuery:  sum.Fingerprint,
		SubkeyIDs: []string{signFpr},
		Template:  GitHubTemplateCIDecrypt,
	}); err == nil || !strings.Contains(err.Error(), "do not have encryption/decryption capability") {
		t.Fatalf("expected capability mismatch error for sign subkey with ci-decrypt, got %v", err)
	}

	// 4. Dual-use (sign+encrypt) subkey: !IncludeDecrypt fails closed; IncludeDecrypt / explicit SubkeyIDs succeed with warning.
	now := time.Now().UTC().Truncate(time.Second)
	entCfg := &packet.Config{
		Algorithm:              packet.PubKeyAlgoRSA,
		RSABits:                3072,
		Time:                   func() time.Time { return now },
		KeyLifetimeSecs:        uint32((365 * 24 * time.Hour).Seconds()),
		DefaultCipher:          packet.CipherAES256,
		DefaultCompressionAlgo: packet.CompressionNone,
	}
	dualEnt, err := openpgp.NewEntity("Dual GH", "", "dual-gh@example.com", entCfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(dualEnt.Subkeys) == 0 {
		if err := dualEnt.AddEncryptionSubkey(entCfg); err != nil {
			t.Fatal(err)
		}
	}
	sk := &dualEnt.Subkeys[0]
	backSig := &packet.Signature{
		SigType:      packet.SigTypePrimaryKeyBinding,
		PubKeyAlgo:   sk.PublicKey.PubKeyAlgo,
		Hash:         entCfg.Hash(),
		CreationTime: now,
		IssuerKeyId:  &sk.PublicKey.KeyId,
	}
	if err := backSig.CrossSignKey(sk.PublicKey, dualEnt.PrimaryKey, sk.PrivateKey, entCfg); err != nil {
		t.Fatal(err)
	}
	sk.Sig.FlagSign = true
	sk.Sig.FlagEncryptCommunications = true
	sk.Sig.FlagEncryptStorage = true
	sk.Sig.EmbeddedSignature = backSig
	sk.Sig.CreationTime = now
	if err := sk.Sig.SignKey(sk.PublicKey, dualEnt.PrivateKey, entCfg); err != nil {
		t.Fatal(err)
	}
	dualArmored, err := pgp.SerializeEntityArmored(dualEnt, true)
	if err != nil {
		t.Fatal(err)
	}
	dualSums, err := svc.ImportKeys(ctx, []byte(dualArmored), pgp.SourceImported, true)
	if err != nil || len(dualSums) != 1 {
		t.Fatalf("ImportKeys dual: err=%v sums=%+v", err, dualSums)
	}
	dualPrimaryFpr := dualSums[0].Fingerprint
	dualSubFpr := pgp.FingerprintHex(sk.PublicKey)

	if _, err := svc.ExportForGitHub(ctx, ExportForGitHubRequest{
		KeyQuery:       dualPrimaryFpr,
		Template:       GitHubTemplateFileSign,
		IncludeDecrypt: false,
	}); err == nil || !strings.Contains(err.Error(), "also carries encryption capability") {
		t.Fatalf("expected dual-use fail-closed error, got %v", err)
	}

	dualExp, err := svc.ExportForGitHub(ctx, ExportForGitHubRequest{
		KeyQuery:  dualPrimaryFpr,
		SubkeyIDs: []string{dualSubFpr},
		Template:  GitHubTemplateFileSign,
	})
	if err != nil {
		t.Fatalf("explicit dual-use export failed: %v", err)
	}
	if !strings.Contains(strings.Join(dualExp.Warnings, " "), "Encryption/decryption subkey material is included") {
		t.Fatalf("expected decryption capability warning for explicit dual-use subkey export, got %v", dualExp.Warnings)
	}
}
