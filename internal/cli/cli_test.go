package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/pgp"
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
