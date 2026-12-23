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

	// 1. Test missing error mentions all 4 sources, and invalid/oversized MYGO_GPG_CI_KEY_B64 rejection.
	t.Setenv(EnvCIKeyFile, "")
	t.Setenv(EnvCIKey, "")
	t.Setenv(EnvCIKeyB64, "")
	t.Setenv(EnvCIPassphraseFile, "")
	t.Setenv(EnvCIPassphrase, expRes.PassphraseSecretValue)
	if _, err := LoadCISigningKey("", "", ""); err == nil ||
		!strings.Contains(err.Error(), "--key-file") ||
		!strings.Contains(err.Error(), EnvCIKeyFile) ||
		!strings.Contains(err.Error(), EnvCIKey) ||
		!strings.Contains(err.Error(), EnvCIKeyB64) {
		t.Fatalf("expected missing key error mentioning all 4 sources, got %v", err)
	}
	t.Setenv(EnvCIKeyB64, "!!!not-valid-base64!!!")
	if _, err := LoadCISigningKey("", "", ""); err == nil {
		t.Fatal("expected error for invalid base64")
	}
	t.Setenv(EnvCIKeyB64, strings.Repeat("A", base64.StdEncoding.EncodedLen(maxCIKeyBytes)+128))
	if _, err := LoadCISigningKey("", "", ""); err == nil {
		t.Fatal("expected error for oversized base64")
	}

	// 2. Test valid wrapped MYGO_GPG_CI_KEY_B64 works for signing, RPM sign, APT build, and decrypt.
	if expRes.KeyEncoding != GitHubEncodingArmor {
		t.Fatalf("expected default KeyEncoding=%q, got %q", GitHubEncodingArmor, expRes.KeyEncoding)
	}
	wrapped := expRes.KeyBase64[:40] + "\n" + expRes.KeyBase64[40:]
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
	t.Setenv(EnvCIKey, "")
	t.Setenv(EnvCIPassphraseFile, "")
	t.Setenv(EnvCIKeyB64, expRes.KeyBase64)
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

func TestCIKeyRawArmorEnvAndPrecedence(t *testing.T) {
	ctx := context.Background()

	// v4 signing + decrypt via raw ASCII Armor in MYGO_GPG_CI_KEY (with surrounding whitespace).
	v4Svc, _, v4Sum := setupGitHubExportTestService(t, pgp.PresetEd25519, "")
	v4Exp, err := v4Svc.ExportForGitHub(ctx, ExportForGitHubRequest{
		KeyQuery:       v4Sum.Fingerprint,
		IncludeDecrypt: true,
		Template:       GitHubTemplateFileSign,
	})
	if err != nil {
		t.Fatalf("v4 ExportForGitHub: %v", err)
	}
	if v4Exp.KeyEncoding != GitHubEncodingArmor || v4Exp.KeySecretName != EnvCIKey || v4Exp.KeySecretValue != v4Exp.KeyArmored {
		t.Fatalf("unexpected v4 armor export: enc=%q secret=%q", v4Exp.KeyEncoding, v4Exp.KeySecretName)
	}

	t.Setenv(EnvCIKeyFile, "")
	t.Setenv(EnvCIKeyB64, "")
	t.Setenv(EnvCIPassphraseFile, "")
	t.Setenv(EnvCIPassphrase, v4Exp.PassphraseSecretValue)

	// Oversized MYGO_GPG_CI_KEY (> 4 MiB) MUST be rejected.
	t.Setenv(EnvCIKey, strings.Repeat("X", maxCIKeyBytes+1))
	if _, err := LoadCISigningKey("", "", ""); err == nil || !strings.Contains(err.Error(), "exceeds maximum allowed size") {
		t.Fatalf("expected oversized %s error, got %v", EnvCIKey, err)
	}

	// Valid wrapped/padded raw armor key works for LoadCISigningKey and LoadCIDecryptKeyRing.
	t.Setenv(EnvCIKey, "\n  "+v4Exp.KeyArmored+"  \n")
	mat, err := LoadCISigningKey("", "", "")
	if err != nil {
		t.Fatalf("LoadCISigningKey(v4 armor): %v", err)
	}
	if !mat.Record.PrimarySecretStripped {
		t.Fatal("expected PrimarySecretStripped=true from raw armor subkeys-only key")
	}
	v4PubRecs, err := pgp.ParseKeyMaterial([]byte(v4Exp.PublicKeyArmored), pgp.SourceImported, true)
	if err != nil {
		t.Fatal(err)
	}
	v4PubRing, err := pgp.BuildPublicKeyRing(v4PubRecs)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("raw armor env sign payload")
	sig, err := pgp.SignDetached(bytes.NewReader(payload), mat.PrivateKey, true)
	if err != nil {
		t.Fatalf("SignDetached: %v", err)
	}
	if vr, err := pgp.VerifyDetached(bytes.NewReader(payload), bytes.NewReader(sig), v4PubRing); err != nil || !vr.Valid {
		t.Fatalf("VerifyDetached failed: err=%v vr=%+v", err, vr)
	}
	v4CT, err := pgp.EncryptText(ctx, "v4 raw armor secret", pgp.EncryptOptions{Recipients: v4PubRing, Armor: true})
	if err != nil {
		t.Fatal(err)
	}
	v4DecRing, err := LoadCIDecryptKeyRing("", "")
	if err != nil {
		t.Fatalf("LoadCIDecryptKeyRing(v4 armor): %v", err)
	}
	if pt, _, err := pgp.DecryptText(ctx, []byte(v4CT), pgp.DecryptOptions{KeyRing: v4DecRing}); err != nil || pt != "v4 raw armor secret" {
		t.Fatalf("v4 DecryptText failed: err=%v pt=%q", err, pt)
	}

	// v6/PQC signing + decrypt via raw ASCII Armor in MYGO_GPG_CI_KEY.
	v6Svc, _, v6Sum := setupGitHubExportTestService(t, pgp.PresetPQCHybrid, "")
	v6Exp, err := v6Svc.ExportForGitHub(ctx, ExportForGitHubRequest{
		KeyQuery:       v6Sum.Fingerprint,
		IncludeDecrypt: true,
		Template:       GitHubTemplateCIDecrypt,
	})
	if err != nil {
		t.Fatalf("v6 ExportForGitHub: %v", err)
	}
	t.Setenv(EnvCIKey, "\n"+v6Exp.KeyArmored+"\n")
	t.Setenv(EnvCIPassphrase, v6Exp.PassphraseSecretValue)
	v6Mat, err := LoadCISigningKey("", "", "")
	if err != nil {
		t.Fatalf("LoadCISigningKey(v6 armor): %v", err)
	}
	v6PubRecs, err := pgp.ParseKeyMaterial([]byte(v6Exp.PublicKeyArmored), pgp.SourceImported, true)
	if err != nil {
		t.Fatal(err)
	}
	v6PubRing, err := pgp.BuildPublicKeyRing(v6PubRecs)
	if err != nil {
		t.Fatal(err)
	}
	v6Sig, err := pgp.SignDetached(bytes.NewReader(payload), v6Mat.PrivateKey, true)
	if err != nil {
		t.Fatalf("v6 SignDetached: %v", err)
	}
	if vr, err := pgp.VerifyDetached(bytes.NewReader(payload), bytes.NewReader(v6Sig), v6PubRing); err != nil || !vr.Valid {
		t.Fatalf("v6 VerifyDetached failed: err=%v vr=%+v", err, vr)
	}
	v6CT, err := pgp.EncryptText(ctx, "v6 raw armor secret", pgp.EncryptOptions{Recipients: v6PubRing, Armor: true})
	if err != nil {
		t.Fatal(err)
	}
	v6DecRing, err := LoadCIDecryptKeyRing("", "")
	if err != nil {
		t.Fatalf("LoadCIDecryptKeyRing(v6 armor): %v", err)
	}
	if pt, _, err := pgp.DecryptText(ctx, []byte(v6CT), pgp.DecryptOptions{KeyRing: v6DecRing}); err != nil || pt != "v6 raw armor secret" {
		t.Fatalf("v6 DecryptText failed: err=%v pt=%q", err, pt)
	}

	// Full 4-tier precedence: --key-file > MYGO_GPG_CI_KEY_FILE > MYGO_GPG_CI_KEY > MYGO_GPG_CI_KEY_B64.
	t.Setenv(EnvCIPassphrase, v4Exp.PassphraseSecretValue)
	t.Setenv(EnvCIKeyB64, v4Exp.KeyBase64)
	t.Setenv(EnvCIKey, "not-a-valid-armored-key")
	if _, err := LoadCISigningKey("", "", ""); err == nil {
		t.Fatal("expected MYGO_GPG_CI_KEY to take precedence over MYGO_GPG_CI_KEY_B64")
	}
	t.Setenv(EnvCIKey, "   \n\t  ")
	if matB64, err := LoadCISigningKey("", "", ""); err != nil || matB64.Record.Fingerprint != v4Sum.Fingerprint {
		t.Fatalf("expected whitespace-only MYGO_GPG_CI_KEY to fall through to MYGO_GPG_CI_KEY_B64: err=%v", err)
	}

	if runtime.GOOS != "windows" {
		tmp := t.TempDir()
		badFile := filepath.Join(tmp, "bad.key")
		goodFile := filepath.Join(tmp, "good.key")
		if err := os.WriteFile(badFile, []byte("not-a-pgp-key"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(goodFile, []byte(v4Exp.KeyArmored), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv(EnvCIKey, v4Exp.KeyArmored)
		t.Setenv(EnvCIKeyFile, badFile)
		if _, err := LoadCISigningKey("", "", ""); err == nil {
			t.Fatal("expected MYGO_GPG_CI_KEY_FILE to take precedence over MYGO_GPG_CI_KEY")
		}
		if matFile, err := LoadCISigningKey(goodFile, "", ""); err != nil || matFile.Record.Fingerprint != v4Sum.Fingerprint {
			t.Fatalf("expected explicit --key-file to take precedence over MYGO_GPG_CI_KEY_FILE: err=%v", err)
		}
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
	pairIdx := 0
	for _, tmpl := range templates {
		for _, deliv := range deliveries {
			primaryEnc := GitHubEncodingArmor
			altEnc := GitHubEncodingBase64
			if pairIdx%2 == 1 {
				primaryEnc = GitHubEncodingBase64
				altEnc = GitHubEncodingArmor
			}
			pairIdx++

			baseRes, err := svc.ExportForGitHub(ctx, ExportForGitHubRequest{
				KeyQuery:      sum.Fingerprint,
				KeyPassphrase: "VaultKeyPass#2026!",
				Template:      tmpl,
				DeliveryMode:  deliv,
				KeyEncoding:   primaryEnc,
				RepoSlug:      "web-casa/example-repo",
			})
			if err != nil {
				t.Fatalf("ExportForGitHub(%s, %s, %s): %v", tmpl, deliv, primaryEnc, err)
			}
			altRes, err := baseRes.WithEncoding(altEnc)
			if err != nil {
				t.Fatalf("WithEncoding(%s, %s, %s): %v", tmpl, deliv, altEnc, err)
			}
			for _, res := range []*ExportForGitHubResult{baseRes, altRes} {
				enc := res.KeyEncoding
				generatedSecrets = append(generatedSecrets, res.PassphraseSecretValue, res.KeySecretValue, res.KeyArmored, res.KeyBase64)

				if !res.PrimaryStripped || !res.PassphraseAutoGenerated {
					t.Fatalf("(%s,%s,%s): expected stripped=true autoPass=true", tmpl, deliv, enc)
				}
				if res.RepoSlug != "web-casa/example-repo" {
					t.Fatalf("(%s,%s,%s): unexpected repoSlug=%q", tmpl, deliv, enc, res.RepoSlug)
				}
				assertNoSecretsInYAMLRun(t, res.WorkflowYAML)
				if !strings.Contains(res.WorkflowYAML, "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1") {
					t.Fatalf("(%s,%s,%s): expected SHA-pinned node24 actions/checkout", tmpl, deliv, enc)
				}
				if deliv == GitHubDeliveryFile0600 || tmpl == GitHubTemplateGPGCompat {
					if !strings.Contains(res.WorkflowYAML, "umask 077") || !strings.Contains(res.WorkflowYAML, "trap 'rm -f") {
						t.Fatalf("(%s,%s,%s): missing umask 077 or EXIT trap in YAML:\n%s", tmpl, deliv, enc, res.WorkflowYAML)
					}
					if enc == GitHubEncodingArmor {
						if strings.Contains(res.WorkflowYAML, "base64 -d") {
							t.Fatalf("(%s,%s,%s): armor workflow must NOT call base64 -d:\n%s", tmpl, deliv, enc, res.WorkflowYAML)
						}
						if !strings.Contains(res.WorkflowYAML, `printf '%s\n' "${`+res.KeySecretName+`}" > "${KEY_FILE}"`) {
							t.Fatalf("(%s,%s,%s): missing armor printf in YAML:\n%s", tmpl, deliv, enc, res.WorkflowYAML)
						}
					} else {
						if !strings.Contains(res.WorkflowYAML, `printf '%s' "${`+res.KeySecretName+`}" | base64 -d > "${KEY_FILE}"`) {
							t.Fatalf("(%s,%s,%s): missing base64 -d printf in YAML:\n%s", tmpl, deliv, enc, res.WorkflowYAML)
						}
					}
				} else if strings.Contains(res.WorkflowYAML, "base64 -d") {
					t.Fatalf("(%s,%s,%s): direct env workflow must NOT call base64 -d:\n%s", tmpl, deliv, enc, res.WorkflowYAML)
				}
				if strings.Contains(res.GHCLIScript, res.PassphraseSecretValue) || strings.Contains(res.GHCLIScript, res.KeySecretValue) {
					t.Fatalf("(%s,%s,%s): GHCLIScript must NOT embed raw secret values!", tmpl, deliv, enc)
				}
				if !strings.Contains(res.GHCLIScript, "-R web-casa/example-repo") {
					t.Fatalf("(%s,%s,%s): expected -R web-casa/example-repo in GHCLIScript", tmpl, deliv, enc)
				}
				if enc == GitHubEncodingArmor {
					if !strings.Contains(res.GHCLIScript, "< mygo-gpg-ci.asc") {
						t.Fatalf("(%s,%s,%s): expected .asc upload hint in GHCLIScript", tmpl, deliv, enc)
					}
				} else if strings.Contains(res.GHCLIScript, "< mygo-gpg-ci.asc") {
					t.Fatalf("(%s,%s,%s): base64 GHCLIScript should not show .asc upload hint", tmpl, deliv, enc)
				}
				if tmpl == GitHubTemplateRPMSign || tmpl == GitHubTemplateAPTRepo || tmpl == GitHubTemplateGPGCompat {
					if len(res.Warnings) == 0 {
						t.Fatalf("(%s,%s,%s): expected v6/PQC warning", tmpl, deliv, enc)
					}
				}
				if tmpl == GitHubTemplateRPMSign || tmpl == GitHubTemplateAPTRepo {
					if !strings.Contains(res.WorkflowYAML, "--allow-v6-experimental") {
						t.Fatalf("(%s,%s,%s): expected --allow-v6-experimental for v6 key", tmpl, deliv, enc)
					}
				}
				if tmpl == GitHubTemplateGPGCompat {
					wantKey := "GPG_PRIVATE_KEY"
					if enc == GitHubEncodingBase64 {
						wantKey = "GPG_PRIVATE_KEY_B64"
					}
					if res.KeySecretName != wantKey || res.PassphraseSecretName != "GPG_PASSPHRASE" {
						t.Fatalf("unexpected gpg-compat secret names for %s: %s / %s", enc, res.KeySecretName, res.PassphraseSecretName)
					}
				} else {
					wantKey := EnvCIKey
					if enc == GitHubEncodingBase64 {
						wantKey = EnvCIKeyB64
					}
					if res.KeySecretName != wantKey || res.PassphraseSecretName != EnvCIPassphrase {
						t.Fatalf("unexpected mygo-gpg secret names for %s: %s / %s", enc, res.KeySecretName, res.PassphraseSecretName)
					}
				}
				if enc == GitHubEncodingArmor && res.KeySecretValue != res.KeyArmored {
					t.Fatalf("(%s,%s,%s): expected KeySecretValue == KeyArmored", tmpl, deliv, enc)
				}
				if enc == GitHubEncodingBase64 && res.KeySecretValue != res.KeyBase64 {
					t.Fatalf("(%s,%s,%s): expected KeySecretValue == KeyBase64", tmpl, deliv, enc)
				}
			}
		}
	}

	// Verify default empty DeliveryMode+KeyEncoding produces env+armor (MYGO_GPG_CI_KEY),
	// explicit DeliveryMode=env with empty KeyEncoding keeps env+armor, and legacy DeliveryMode=env-b64
	// with empty KeyEncoding infers base64 (MYGO_GPG_CI_KEY_B64).
	defaultRes, err := svc.ExportForGitHub(ctx, ExportForGitHubRequest{
		KeyQuery:      sum.Fingerprint,
		KeyPassphrase: "VaultKeyPass#2026!",
		Template:      GitHubTemplateFileSign,
	})
	if err != nil {
		t.Fatalf("ExportForGitHub(default): %v", err)
	}
	if defaultRes.DeliveryMode != GitHubDeliveryEnv || defaultRes.KeyEncoding != GitHubEncodingArmor || defaultRes.KeySecretName != EnvCIKey {
		t.Fatalf("unexpected default result: delivery=%q encoding=%q secret=%q", defaultRes.DeliveryMode, defaultRes.KeyEncoding, defaultRes.KeySecretName)
	}

	aliasRes, err := svc.ExportForGitHub(ctx, ExportForGitHubRequest{
		KeyQuery:      sum.Fingerprint,
		KeyPassphrase: "VaultKeyPass#2026!",
		Template:      GitHubTemplateFileSign,
		DeliveryMode:  GitHubDeliveryEnv,
	})
	if err != nil {
		t.Fatalf("ExportForGitHub(env): %v", err)
	}
	if aliasRes.DeliveryMode != GitHubDeliveryEnv || aliasRes.KeyEncoding != GitHubEncodingArmor || aliasRes.KeySecretName != EnvCIKey {
		t.Fatalf("unexpected env result: delivery=%q encoding=%q secret=%q", aliasRes.DeliveryMode, aliasRes.KeyEncoding, aliasRes.KeySecretName)
	}

	legacyB64Res, err := svc.ExportForGitHub(ctx, ExportForGitHubRequest{
		KeyQuery:      sum.Fingerprint,
		KeyPassphrase: "VaultKeyPass#2026!",
		Template:      GitHubTemplateFileSign,
		DeliveryMode:  GitHubDeliveryEnvB64,
	})
	if err != nil {
		t.Fatalf("ExportForGitHub(legacy env-b64): %v", err)
	}
	if legacyB64Res.DeliveryMode != GitHubDeliveryEnvB64 || legacyB64Res.KeyEncoding != GitHubEncodingBase64 || legacyB64Res.KeySecretName != EnvCIKeyB64 {
		t.Fatalf("unexpected legacy env-b64 result: delivery=%q encoding=%q secret=%q", legacyB64Res.DeliveryMode, legacyB64Res.KeyEncoding, legacyB64Res.KeySecretName)
	}

	// Verify unknown KeyEncoding fails closed.
	if _, err := svc.ExportForGitHub(ctx, ExportForGitHubRequest{
		KeyQuery:      sum.Fingerprint,
		KeyPassphrase: "VaultKeyPass#2026!",
		KeyEncoding:   GitHubKeyEncoding("hex"),
	}); err == nil {
		t.Fatal("expected unsupported KeyEncoding to fail closed")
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

	// Verify custom passphrase sets PassphraseAutoGenerated=false and round-trips through bash read_env via stub gh
	// for BOTH armor (multi-line ASCII Armor) AND base64 (single-line) encodings.
	customPass := `Tricky'Pass\Word$123!&*`
	customArmorRes, err := svc.ExportForGitHub(ctx, ExportForGitHubRequest{
		KeyQuery:               sum.Fingerprint,
		KeyPassphrase:          "VaultKeyPass#2026!",
		CustomExportPassphrase: customPass,
		Template:               GitHubTemplateFileSign,
		KeyEncoding:            GitHubEncodingArmor,
	})
	if err != nil {
		t.Fatalf("custom passphrase armor export: %v", err)
	}
	if customArmorRes.PassphraseAutoGenerated || customArmorRes.PassphraseSecretValue != customPass {
		t.Fatalf("unexpected custom passphrase state: auto=%v", customArmorRes.PassphraseAutoGenerated)
	}
	customB64Res, err := customArmorRes.WithEncoding(GitHubEncodingBase64)
	if err != nil {
		t.Fatalf("WithEncoding(base64): %v", err)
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
			runEnv := append(os.Environ(),
				"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
				"GH_RECORD_DIR="+recordDir,
				"GH_INVOKED_LOG="+invokedLog,
			)

			// (a) Armor happy path: byte-for-byte exact multi-line ASCII Armor + tricky custom passphrase.
			armorScript := filepath.Join(tmpDir, "upload-armor.sh")
			armorEnvFile := filepath.Join(tmpDir, "ci-armor.env")
			if err := os.WriteFile(armorScript, []byte(customArmorRes.GHCLIScript), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(armorEnvFile, []byte(customArmorRes.EnvFileContent), 0o600); err != nil {
				t.Fatal(err)
			}
			cmdArmor := exec.Command(bashBin, armorScript, armorEnvFile)
			cmdArmor.Env = runEnv
			if out, err := cmdArmor.CombinedOutput(); err != nil {
				t.Fatalf("gh script armor happy path failed: %v\n%s", err, string(out))
			}
			gotArmorKey, err := os.ReadFile(filepath.Join(recordDir, EnvCIKey))
			if err != nil || string(gotArmorKey) != customArmorRes.KeyArmored {
				t.Fatalf("uploaded armor key mismatch: err=%v gotLen=%d wantLen=%d", err, len(gotArmorKey), len(customArmorRes.KeyArmored))
			}
			if !strings.HasPrefix(string(gotArmorKey), "-----BEGIN PGP PRIVATE KEY BLOCK-----") {
				t.Fatalf("uploaded armor key missing PGP header")
			}
			gotArmorPass, err := os.ReadFile(filepath.Join(recordDir, EnvCIPassphrase))
			if err != nil || string(gotArmorPass) != customPass {
				t.Fatalf("uploaded armor passphrase mismatch: err=%v got=%q want=%q", err, string(gotArmorPass), customPass)
			}

			// (b) Base64 happy path: byte-for-byte exact single-line Base64 + tricky custom passphrase.
			b64Script := filepath.Join(tmpDir, "upload-b64.sh")
			b64EnvFile := filepath.Join(tmpDir, "ci-b64.env")
			if err := os.WriteFile(b64Script, []byte(customB64Res.GHCLIScript), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(b64EnvFile, []byte(customB64Res.EnvFileContent), 0o600); err != nil {
				t.Fatal(err)
			}
			cmdB64 := exec.Command(bashBin, b64Script, b64EnvFile)
			cmdB64.Env = runEnv
			if out, err := cmdB64.CombinedOutput(); err != nil {
				t.Fatalf("gh script base64 happy path failed: %v\n%s", err, string(out))
			}
			gotB64Key, err := os.ReadFile(filepath.Join(recordDir, EnvCIKeyB64))
			if err != nil || string(gotB64Key) != customB64Res.KeyBase64 {
				t.Fatalf("uploaded base64 key mismatch: err=%v gotLen=%d wantLen=%d", err, len(gotB64Key), len(customB64Res.KeyBase64))
			}
			gotB64Pass, err := os.ReadFile(filepath.Join(recordDir, EnvCIPassphrase))
			if err != nil || string(gotB64Pass) != customPass {
				t.Fatalf("uploaded base64 passphrase mismatch: err=%v got=%q want=%q", err, string(gotB64Pass), customPass)
			}

			// (c) Missing .env file -> exits non-zero and NEVER invokes gh.
			_ = os.Remove(invokedLog)
			missingEnv := filepath.Join(tmpDir, "does-not-exist.env")
			cmdMissing := exec.Command(bashBin, armorScript, missingEnv)
			cmdMissing.Env = runEnv
			if err := cmdMissing.Run(); err == nil {
				t.Fatal("expected gh script to exit non-zero for missing .env file")
			}
			if _, err := os.Stat(invokedLog); err == nil {
				logBytes, _ := os.ReadFile(invokedLog)
				t.Fatalf("gh must NOT be invoked for missing .env file, log=%q", string(logBytes))
			}

			// (d) .env file missing MYGO_GPG_CI_PASSPHRASE -> exits non-zero and NEVER invokes gh.
			_ = os.Remove(invokedLog)
			partialEnv := filepath.Join(tmpDir, "partial.env")
			var partialLines []string
			for _, line := range strings.Split(customArmorRes.EnvFileContent, "\n") {
				if strings.HasPrefix(line, EnvCIPassphrase+"=") {
					continue
				}
				partialLines = append(partialLines, line)
			}
			if err := os.WriteFile(partialEnv, []byte(strings.Join(partialLines, "\n")), 0o600); err != nil {
				t.Fatal(err)
			}
			cmdPartial := exec.Command(bashBin, armorScript, partialEnv)
			cmdPartial.Env = runEnv
			if err := cmdPartial.Run(); err == nil {
				t.Fatal("expected gh script to exit non-zero when MYGO_GPG_CI_PASSPHRASE is missing")
			}
			if _, err := os.Stat(invokedLog); err == nil {
				logBytes, _ := os.ReadFile(invokedLog)
				t.Fatalf("gh must NOT be invoked when passphrase is missing, log=%q", string(logBytes))
			}

			// (e) Truncated multi-line .env file (unclosed quote) -> exits non-zero and NEVER invokes gh.
			_ = os.Remove(invokedLog)
			truncEnv := filepath.Join(tmpDir, "truncated.env")
			truncLines := strings.Split(customArmorRes.EnvFileContent, "\n")
			if len(truncLines) > 5 {
				truncLines = truncLines[:5]
			}
			if err := os.WriteFile(truncEnv, []byte(strings.Join(truncLines, "\n")), 0o600); err != nil {
				t.Fatal(err)
			}
			cmdTrunc := exec.Command(bashBin, armorScript, truncEnv)
			cmdTrunc.Env = runEnv
			if err := cmdTrunc.Run(); err == nil {
				t.Fatal("expected gh script to exit non-zero for truncated multi-line .env file")
			}
			if _, err := os.Stat(invokedLog); err == nil {
				logBytes, _ := os.ReadFile(invokedLog)
				t.Fatalf("gh must NOT be invoked for truncated .env file, log=%q", string(logBytes))
			}

			// (f) CRLF (.env with \r\n line endings) AND missing final newline for BOTH armor and base64.
			toCRLFNoTrailingNL := func(s string) string {
				s = strings.TrimRight(s, "\r\n")
				return strings.ReplaceAll(s, "\n", "\r\n")
			}
			armorCRLFEnv := filepath.Join(tmpDir, "ci-armor-crlf.env")
			if err := os.WriteFile(armorCRLFEnv, []byte(toCRLFNoTrailingNL(customArmorRes.EnvFileContent)), 0o600); err != nil {
				t.Fatal(err)
			}
			_ = os.Remove(filepath.Join(recordDir, EnvCIKey))
			_ = os.Remove(filepath.Join(recordDir, EnvCIPassphrase))
			cmdArmorCRLF := exec.Command(bashBin, armorScript, armorCRLFEnv)
			cmdArmorCRLF.Env = runEnv
			if out, err := cmdArmorCRLF.CombinedOutput(); err != nil {
				t.Fatalf("gh script armor CRLF failed: %v\n%s", err, string(out))
			}
			gotArmorCRLFKey, err := os.ReadFile(filepath.Join(recordDir, EnvCIKey))
			if err != nil || string(gotArmorCRLFKey) != customArmorRes.KeyArmored {
				t.Fatalf("uploaded CRLF armor key mismatch: err=%v gotLen=%d wantLen=%d", err, len(gotArmorCRLFKey), len(customArmorRes.KeyArmored))
			}
			gotArmorCRLFPass, err := os.ReadFile(filepath.Join(recordDir, EnvCIPassphrase))
			if err != nil || string(gotArmorCRLFPass) != customPass {
				t.Fatalf("uploaded CRLF armor passphrase mismatch: err=%v got=%q want=%q", err, string(gotArmorCRLFPass), customPass)
			}

			b64CRLFEnv := filepath.Join(tmpDir, "ci-b64-crlf.env")
			if err := os.WriteFile(b64CRLFEnv, []byte(toCRLFNoTrailingNL(customB64Res.EnvFileContent)), 0o600); err != nil {
				t.Fatal(err)
			}
			_ = os.Remove(filepath.Join(recordDir, EnvCIKeyB64))
			_ = os.Remove(filepath.Join(recordDir, EnvCIPassphrase))
			cmdB64CRLF := exec.Command(bashBin, b64Script, b64CRLFEnv)
			cmdB64CRLF.Env = runEnv
			if out, err := cmdB64CRLF.CombinedOutput(); err != nil {
				t.Fatalf("gh script base64 CRLF failed: %v\n%s", err, string(out))
			}
			gotB64CRLFKey, err := os.ReadFile(filepath.Join(recordDir, EnvCIKeyB64))
			if err != nil || string(gotB64CRLFKey) != customB64Res.KeyBase64 {
				t.Fatalf("uploaded CRLF base64 key mismatch: err=%v gotLen=%d wantLen=%d", err, len(gotB64CRLFKey), len(customB64Res.KeyBase64))
			}
			gotB64CRLFPass, err := os.ReadFile(filepath.Join(recordDir, EnvCIPassphrase))
			if err != nil || string(gotB64CRLFPass) != customPass {
				t.Fatalf("uploaded CRLF base64 passphrase mismatch: err=%v got=%q want=%q", err, string(gotB64CRLFPass), customPass)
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

	// Verify audit log records key.export_github (including key_encoding) and key.export_priv with ZERO secret leakage.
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
	if !strings.Contains(auditStr, `"key_encoding":"armor"`) || !strings.Contains(auditStr, `"key_encoding":"base64"`) {
		t.Fatalf("expected key_encoding details in audit log:\n%s", auditStr)
	}
	for _, secret := range append(generatedSecrets, customPass, "VaultKeyPass#2026!", "AnotherStrongPass#2026!") {
		if secret != "" && strings.Contains(auditStr, secret) {
			t.Fatalf("audit log leaked secret material!")
		}
	}
}

func TestExportForGitHubWithEncodingAndZeroizeIsolation(t *testing.T) {
	ctx := context.Background()
	svc, _, sum := setupGitHubExportTestService(t, pgp.PresetEd25519, "")

	armorRes, err := svc.ExportForGitHub(ctx, ExportForGitHubRequest{
		KeyQuery:     sum.Fingerprint,
		Template:     GitHubTemplateFileSign,
		DeliveryMode: GitHubDeliveryFile0600,
		RepoSlug:     "web-casa/demo",
	})
	if err != nil {
		t.Fatalf("ExportForGitHub: %v", err)
	}
	if armorRes.KeyEncoding != GitHubEncodingArmor || armorRes.KeySecretName != EnvCIKey || armorRes.KeyBase64 == "" {
		t.Fatalf("unexpected initial armorRes: enc=%q name=%q b64Len=%d", armorRes.KeyEncoding, armorRes.KeySecretName, len(armorRes.KeyBase64))
	}

	b64Res, err := armorRes.WithEncoding(GitHubEncodingBase64)
	if err != nil {
		t.Fatalf("WithEncoding(base64): %v", err)
	}
	if b64Res.KeyEncoding != GitHubEncodingBase64 || b64Res.DeliveryMode != GitHubDeliveryFile0600 || b64Res.KeySecretName != EnvCIKeyB64 || b64Res.KeySecretValue != armorRes.KeyBase64 {
		t.Fatalf("unexpected b64Res: enc=%q delivery=%q name=%q", b64Res.KeyEncoding, b64Res.DeliveryMode, b64Res.KeySecretName)
	}
	if armorRes.DeliveryMode != GitHubDeliveryFile0600 {
		t.Fatalf("expected file-0600 preserved on armorRes, got %q", armorRes.DeliveryMode)
	}

	// Direct env delivery toggles between GitHubDeliveryEnv and GitHubDeliveryEnvB64.
	envArmorRes, err := svc.ExportForGitHub(ctx, ExportForGitHubRequest{
		KeyQuery:     sum.Fingerprint,
		Template:     GitHubTemplateFileSign,
		DeliveryMode: GitHubDeliveryEnv,
	})
	if err != nil {
		t.Fatalf("ExportForGitHub(env): %v", err)
	}
	if envArmorRes.DeliveryMode != GitHubDeliveryEnv || envArmorRes.KeyEncoding != GitHubEncodingArmor {
		t.Fatalf("unexpected envArmorRes: delivery=%q enc=%q", envArmorRes.DeliveryMode, envArmorRes.KeyEncoding)
	}
	envB64Res, err := envArmorRes.WithEncoding(GitHubEncodingBase64)
	if err != nil {
		t.Fatalf("envArmorRes.WithEncoding(base64): %v", err)
	}
	if envB64Res.DeliveryMode != GitHubDeliveryEnvB64 || envB64Res.KeyEncoding != GitHubEncodingBase64 {
		t.Fatalf("expected env-b64/base64, got delivery=%q enc=%q", envB64Res.DeliveryMode, envB64Res.KeyEncoding)
	}
	envArmorRes2, err := envB64Res.WithEncoding(GitHubEncodingArmor)
	if err != nil {
		t.Fatalf("envB64Res.WithEncoding(armor): %v", err)
	}
	if envArmorRes2.DeliveryMode != GitHubDeliveryEnv || envArmorRes2.KeyEncoding != GitHubEncodingArmor {
		t.Fatalf("expected env/armor round-trip, got delivery=%q enc=%q", envArmorRes2.DeliveryMode, envArmorRes2.KeyEncoding)
	}
	if b64Res.RepoSlug != "web-casa/demo" || !strings.Contains(b64Res.GHCLIScript, "-R web-casa/demo") {
		t.Fatalf("expected RepoSlug preserved in b64Res")
	}
	if !strings.Contains(b64Res.WorkflowYAML, "base64 -d") || !strings.Contains(b64Res.EnvFileContent, EnvCIKeyB64+"=") {
		t.Fatalf("expected base64 workflow & env content in b64Res")
	}
	// Original result must remain unchanged.
	if armorRes.KeyEncoding != GitHubEncodingArmor || armorRes.KeySecretName != EnvCIKey {
		t.Fatal("WithEncoding mutated original armorRes")
	}

	// Switch back to armor.
	armorRes2, err := b64Res.WithEncoding(GitHubEncodingArmor)
	if err != nil {
		t.Fatalf("WithEncoding(armor): %v", err)
	}
	if armorRes2.KeySecretName != EnvCIKey || armorRes2.KeySecretValue != armorRes.KeyArmored || strings.Contains(armorRes2.WorkflowYAML, "base64 -d") {
		t.Fatalf("unexpected round-tripped armorRes2")
	}

	// Invalid encoding fails closed.
	if _, err := armorRes.WithEncoding(GitHubKeyEncoding("raw")); err == nil {
		t.Fatal("expected invalid encoding error from WithEncoding")
	}

	// Zeroizing armorRes MUST NOT zeroize b64Res or armorRes2 byte buffers.
	armorKeyCopy := append([]byte(nil), b64Res.KeyArmoredBytes...)
	armorEnvCopy := append([]byte(nil), b64Res.EnvFileBytes...)
	armorRes.Zeroize()
	if armorRes.KeyBase64 != "" {
		t.Fatal("expected KeyBase64 cleared after Zeroize()")
	}
	if _, err := armorRes.WithEncoding(GitHubEncodingBase64); err == nil {
		t.Fatal("expected WithEncoding on zeroized result to fail closed")
	}
	if !bytes.Equal(b64Res.KeyArmoredBytes, armorKeyCopy) || !bytes.Equal(b64Res.EnvFileBytes, armorEnvCopy) {
		t.Fatal("Zeroize() on original corrupted derived b64Res buffers")
	}
	if b64Res.KeySecretValue == "" || armorRes2.KeySecretValue == "" {
		t.Fatal("Zeroize() on original cleared derived result strings")
	}
	b64Res.Zeroize()
	if !bytes.Equal(armorRes2.KeyArmoredBytes, armorKeyCopy) {
		t.Fatal("Zeroize() on b64Res corrupted armorRes2 buffers")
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
	if res.KeySecretValue != "" || res.KeyArmored != "" || res.KeyBase64 != "" || res.PassphraseSecretValue != "" || res.EnvFileContent != "" {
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

	// 3b. Mutual exclusion: explicit SubkeyIDs + IncludeDecrypt=true MUST fail closed.
	if _, err := svc.ExportForGitHub(ctx, ExportForGitHubRequest{
		KeyQuery:       sum.Fingerprint,
		SubkeyIDs:      []string{signFpr},
		IncludeDecrypt: true,
		Template:       GitHubTemplateFileSign,
	}); err == nil || !strings.Contains(err.Error(), "cannot combine explicit SubkeyIDs with IncludeDecrypt") {
		t.Fatalf("expected SubkeyIDs + IncludeDecrypt error, got %v", err)
	}

	// 3c. Role-aware SubkeyIDValue selection regardless of SubkeyIDs input order.
	gpgCompatOrdered, err := svc.ExportForGitHub(ctx, ExportForGitHubRequest{
		KeyQuery:  sum.Fingerprint,
		SubkeyIDs: []string{encFpr, signFpr},
		Template:  GitHubTemplateGPGCompat,
	})
	if err != nil {
		t.Fatalf("gpg-compat with [enc, sign] failed: %v", err)
	}
	if gpgCompatOrdered.SubkeyIDValue != signFpr {
		t.Fatalf("expected gpg-compat SubkeyIDValue=%s (sign), got %s", signFpr, gpgCompatOrdered.SubkeyIDValue)
	}
	ciDecryptOrdered, err := svc.ExportForGitHub(ctx, ExportForGitHubRequest{
		KeyQuery:  sum.Fingerprint,
		SubkeyIDs: []string{signFpr, encFpr},
		Template:  GitHubTemplateCIDecrypt,
	})
	if err != nil {
		t.Fatalf("ci-decrypt with [sign, enc] failed: %v", err)
	}
	if ciDecryptOrdered.SubkeyIDValue != encFpr {
		t.Fatalf("expected ci-decrypt SubkeyIDValue=%s (enc), got %s", encFpr, ciDecryptOrdered.SubkeyIDValue)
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
