package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

func TestHeadlessCICLIJSONAndPermissionEnforcement(t *testing.T) {
	tmp := t.TempDir()
	rec, _, err := pgp.GenerateKey(pgp.GenerateOptions{Name: "CI Signer", Email: "ci@example.com", Preset: pgp.PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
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
	sampleFile := filepath.Join(tmp, "artifact.bin")
	sigPath := filepath.Join(tmp, "artifact.bin.asc")

	_ = os.WriteFile(keyPath, privBytes, 0o644) // Intentionally too permissive first!
	if runtime.GOOS != "windows" {
		_ = os.Chmod(keyPath, 0o644) // Ensure 0644 even under umask 077!
	}
	_ = os.WriteFile(passPath, []byte("CIPass#2026!\n"), 0o600)
	_ = os.WriteFile(pubPath, pubBytes, 0o644)
	_ = os.WriteFile(sampleFile, []byte("release binary bytes"), 0o644)

	// 1. Restricted key file enforcement MUST fail with clean JSON envelope + SilentExitError(1).
	// On Unix we enforce 0600 mode bits; on Windows (where POSIX 0644/0600 bits do not exist)
	// we enforce rejecting directories / reparse points via CreateFile + GetFileInformationByHandle.
	var out, errOut bytes.Buffer
	var silent *SilentExitError
	badKeyArg := keyPath
	if runtime.GOOS == "windows" {
		badKeyArg = tmp // directory must be rejected by OpenRestrictedSecretFile
	}
	err = Execute([]string{"ci", "sign", "--json", "--key-file", badKeyArg, "--passphrase-file", passPath, "-o", sigPath, sampleFile}, &out, &errOut, hwunlock.NewRegistry())
	if !errors.As(err, &silent) || silent.ExitCode != 1 {
		t.Fatalf("expected SilentExitError(1) for restricted key check (%s), got %v", runtime.GOOS, err)
	}
	var env jsonEnvelope
	if jErr := json.Unmarshal(out.Bytes(), &env); jErr != nil {
		t.Fatalf("expected valid JSON stdout on failure, got: %q (%v)", out.String(), jErr)
	}
	if env.SchemaVersion != 1 || env.OK {
		t.Fatalf("expected schema_version=1 ok=false, got %+v", env)
	}

	// 2. Fix key permissions to 0600 -> CI sign & verify succeed with clean JSON!
	_ = os.Chmod(keyPath, 0o600)
	out.Reset()
	errOut.Reset()
	if err := Execute([]string{"ci", "sign", "--json", "--key-file", keyPath, "--passphrase-file", passPath, "-o", sigPath, sampleFile}, &out, &errOut, hwunlock.NewRegistry()); err != nil {
		t.Fatalf("ci sign failed: %v\nstdout=%s\nstderr=%s", err, out.String(), errOut.String())
	}
	if err := json.Unmarshal(out.Bytes(), &env); err != nil || !env.OK {
		t.Fatalf("unexpected ci sign JSON: %s", out.String())
	}

	out.Reset()
	errOut.Reset()
	if err := Execute([]string{"ci", "verify", "--json", "--pubkey", pubPath, sampleFile, sigPath}, &out, &errOut, hwunlock.NewRegistry()); err != nil {
		t.Fatalf("ci verify failed: %v\nstdout=%s", err, out.String())
	}
	if err := json.Unmarshal(out.Bytes(), &env); err != nil || !env.OK {
		t.Fatalf("unexpected ci verify JSON: %s", out.String())
	}

	// 3. Tamper artifact -> ci verify MUST return exit code 1 + clean JSON ok=false!
	_ = os.WriteFile(sampleFile, []byte("tampered binary bytes"), 0o644)
	out.Reset()
	errOut.Reset()
	err = Execute([]string{"ci", "verify", "--json", "--pubkey", pubPath, sampleFile, sigPath}, &out, &errOut, hwunlock.NewRegistry())
	if !errors.As(err, &silent) || silent.ExitCode != 1 {
		t.Fatalf("expected exit code 1 on tampered verify, got %v", err)
	}
	if err := json.Unmarshal(out.Bytes(), &env); err != nil || env.OK {
		t.Fatalf("expected clean JSON ok=false on tampered verify, got: %s", out.String())
	}

	// 4. CI encrypt & decrypt round-trip with --json!
	encPath := filepath.Join(tmp, "artifact.bin.gpg")
	decPath := filepath.Join(tmp, "artifact.dec.bin")
	out.Reset()
	errOut.Reset()
	if err := Execute([]string{"ci", "encrypt", "--json", "--pubkey", pubPath, "-o", encPath, sampleFile}, &out, &errOut, hwunlock.NewRegistry()); err != nil {
		t.Fatalf("ci encrypt failed: %v\n%s", err, out.String())
	}
	out.Reset()
	errOut.Reset()
	if err := Execute([]string{"ci", "decrypt", "--json", "--key-file", keyPath, "--passphrase-file", passPath, "-o", decPath, encPath}, &out, &errOut, hwunlock.NewRegistry()); err != nil {
		t.Fatalf("ci decrypt failed: %v\n%s", err, out.String())
	}
	gotDec, _ := os.ReadFile(decPath)
	if string(gotDec) != "tampered binary bytes" {
		t.Fatalf("ci decrypt content mismatch: %q", string(gotDec))
	}
}

func TestREADMECommandTreeAndFlags(t *testing.T) {
	cases := [][]string{
		{"vault", "init", "--username", "admin"},
		{"key", "generate", "--name", "Release", "--email", "release@example.com", "--preset", "ed25519"},
		{"key", "generate", "--preset", "pqc-hybrid"},
		{"key", "list"},
		{"key", "rotate-subkey", "deadbeef", "--role", "sign"},
		{"key", "rotate-subkey", "deadbeef", "--role", "sign", "--preset", "ed25519", "--expire-days", "365", "--key-passphrase"},
		{"pgp", "encrypt", "-r", "deadbeef", "--sign-as", "deadbeef", "--key-passphrase-file", "p", "-o", "secret.txt.gpg", "secret.txt"},
		{"pgp", "decrypt", "--require-valid-sig", "--key-passphrase-file", "p", "-o", "secret.txt", "secret.txt.gpg"},
		{"pgp", "encrypt-dir", "-r", "deadbeef", "--sign-as", "deadbeef", "--key-passphrase", "-o", "archive.tar.gz.gpg", "./src"},
		{"pgp", "decrypt-dir", "--require-valid-sig", "--key-passphrase", "-o", "./out", "archive.tar.gz.gpg"},
		{"rpm", "sign", "--key-passphrase-file", "p", "pkg.rpm"},
		{"rpm", "sign", "--allow-v6-experimental", "pkg.rpm"},
		{"rpm", "verify", "pkg.rpm"},
		{"rpm", "sign-repomd", "--key-passphrase", "repomd.xml"},
		{"apt", "build-repo", "--layout", "standard", "--suite", "stable", "--component", "main", "--deb", "./debs", "--key-passphrase-file", "p", "./apt-repo"},
		{"apt", "verify-repo", "--suite", "stable", "./apt-repo"},
		{"backup", "export", "vault.mygogpg"},
		{"backup", "restore", "--force", "vault.mygogpg"},
		{"ci", "sign", "--key-file", "key.asc", "--passphrase-file", "pass.txt", "-o", "file.asc", "file.bin"},
		{"--non-interactive", "--json", "ci", "decrypt", "--key-file", "key.asc", "--pubkey", "signer.asc", "-o", "out.bin", "payload.gpg"},
	}

	for _, args := range cases {
		var out, errOut bytes.Buffer
		root := NewRootCmd(&out, &errOut, hwunlock.NewRegistry())
		cmd, flags, err := root.Find(args)
		if err != nil {
			t.Fatalf("root.Find(%v) failed: %v", args, err)
		}
		if cmd == root {
			t.Fatalf("root.Find(%v) resolved to root command instead of subcommand", args)
		}
		if err := cmd.ParseFlags(flags); err != nil {
			t.Fatalf("ParseFlags(%v) on %q failed: %v", flags, cmd.CommandPath(), err)
		}
		if err := cmd.ValidateArgs(cmd.Flags().Args()); err != nil {
			t.Fatalf("ValidateArgs(%v) on %q failed: %v", cmd.Flags().Args(), cmd.CommandPath(), err)
		}
	}
}

func TestVaultSanitizedJSONDTOs(t *testing.T) {
	dir := t.TempDir()
	store, err := vault.NewStore("11111111-1111-4111-8111-111111111111", dir)
	if err != nil {
		t.Fatal(err)
	}
	initRes, err := store.Init(vault.InitOptions{
		Username: "admin",
		Password: "StrongMasterPassword#2026!",
	})
	if err != nil {
		t.Fatal(err)
	}

	initJSON, err := json.Marshal(newVaultInitResponse(initRes))
	if err != nil {
		t.Fatal(err)
	}
	var initMap map[string]any
	if err := json.Unmarshal(initJSON, &initMap); err != nil {
		t.Fatal(err)
	}
	expectedInitKeys := []string{
		"vault_id", "username", "key_epoch", "commit_seq",
		"totp_secret", "totp_provision_url", "recovery_codes", "offline_recovery_key",
	}
	if len(initMap) != len(expectedInitKeys) {
		t.Errorf("vault init DTO key count mismatch: got %d want %d (%s)", len(initMap), len(expectedInitKeys), string(initJSON))
	}
	for _, k := range expectedInitKeys {
		if _, ok := initMap[k]; !ok {
			t.Errorf("vault init DTO missing key %q: %s", k, string(initJSON))
		}
	}
	for _, forbidden := range []string{"RootKey", "Snapshot", "PasswordSlot", "RecoverySlot", "root_key", "password_slot", "recovery_slot"} {
		if strings.Contains(string(initJSON), forbidden) {
			t.Errorf("vault init DTO leaked forbidden field %q: %s", forbidden, string(initJSON))
		}
	}

	// Verify omitempty on recover DTO when optional fields are absent.
	recMinRes, err := store.RecoverWithOfflineKey(vault.OfflineRecoveryOptions{
		OfflineRecoveryKey: initRes.OfflineRecoveryKey,
		NewPassword:        "MidMasterPassword#2026!",
		RotateRecoveryKey:  false,
		ResetTOTP:          false,
	})
	if err != nil {
		t.Fatal(err)
	}
	recMinJSON, err := json.Marshal(newVaultRecoverResponse(recMinRes))
	if err != nil {
		t.Fatal(err)
	}
	var recMinMap map[string]any
	if err := json.Unmarshal(recMinJSON, &recMinMap); err != nil {
		t.Fatal(err)
	}
	if len(recMinMap) != 5 {
		t.Errorf("minimal vault recover DTO should have 5 keys, got %d (%s)", len(recMinMap), string(recMinJSON))
	}

	recRes, err := store.RecoverWithOfflineKey(vault.OfflineRecoveryOptions{
		OfflineRecoveryKey: initRes.OfflineRecoveryKey,
		NewPassword:        "NewMasterPassword#2026!",
		RotateRecoveryKey:  true,
		ResetTOTP:          true,
	})
	if err != nil {
		t.Fatal(err)
	}
	recJSON, err := json.Marshal(newVaultRecoverResponse(recRes))
	if err != nil {
		t.Fatal(err)
	}
	var recMap map[string]any
	if err := json.Unmarshal(recJSON, &recMap); err != nil {
		t.Fatal(err)
	}
	expectedRecKeys := []string{
		"vault_id", "username", "key_epoch", "commit_seq",
		"invalidated_hw_slots", "new_offline_recovery_key",
		"new_totp_secret", "new_totp_url", "new_recovery_codes",
	}
	if len(recMap) != len(expectedRecKeys) {
		t.Errorf("vault recover DTO key count mismatch: got %d want %d (%s)", len(recMap), len(expectedRecKeys), string(recJSON))
	}
	for _, k := range expectedRecKeys {
		if _, ok := recMap[k]; !ok {
			t.Errorf("vault recover DTO missing key %q: %s", k, string(recJSON))
		}
	}
	for _, forbidden := range []string{"RootKey", "Snapshot", "PasswordSlot", "RecoverySlot", "root_key", "password_slot", "recovery_slot"} {
		if strings.Contains(string(recJSON), forbidden) {
			t.Errorf("vault recover DTO leaked forbidden field %q: %s", forbidden, string(recJSON))
		}
	}
}
