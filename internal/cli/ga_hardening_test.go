package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/web-casa/mygo-gpg/internal/app"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/prompt"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

func TestGAP101CLIEncryptRejectsSymmetricWithSignAs(t *testing.T) {
	tmp := t.TempDir()
	inFile := filepath.Join(tmp, "plain.txt")
	if err := os.WriteFile(inFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	err := Execute([]string{"--json", "pgp", "encrypt", "--symmetric", "--sign-as", "deadbeef", inFile}, &out, &errOut, hwunlock.NewRegistry())
	var silent *SilentExitError
	if !errors.As(err, &silent) || silent.ExitCode != 1 {
		t.Fatalf("expected SilentExitError(1), got %v", err)
	}
	var env jsonEnvelope
	if jErr := json.Unmarshal(out.Bytes(), &env); jErr != nil {
		t.Fatalf("expected valid JSON stdout, got %q (%v)", out.String(), jErr)
	}
	if env.OK || !strings.Contains(env.Error, "--symmetric cannot be combined with --sign-as") {
		t.Fatalf("GA-P1-01: unexpected JSON error envelope: %+v", env)
	}
}

func TestGAP105CLIOpenServiceEmitsIntentToStderrWithoutPollutingJSON(t *testing.T) {
	dataDir := t.TempDir()
	workDir := t.TempDir()
	hw := hwunlock.NewMockProvider(hwunlock.TrustTierHardware)
	hw.DisplaysPromptReason = false
	reg := hwunlock.NewRegistry(hw)

	svc, err := app.NewService(dataDir, reg)
	if err != nil {
		t.Fatal(err)
	}
	initRes, err := svc.InitVault(context.Background(), vault.InitOptions{
		Username: "cli-hs",
		Password: "StrongMasterPass#2026!",
	})
	if err != nil {
		t.Fatal(err)
	}
	keySum, err := svc.GenerateKey(context.Background(), pgp.GenerateOptions{
		Name:   "CLI HS",
		Email:  "clihs@example.com",
		Preset: pgp.PresetEd25519,
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.EnrollHardwareSlot(context.Background(), hw.Kind(), "Mock HW"); err != nil {
		t.Fatal(err)
	}
	cfg := vault.DefaultSettings()
	cfg.HighSecurityPerOp = true
	if _, err := svc.UpdateSettings(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	svc.Lock()

	pwFile := filepath.Join(workDir, "vault.pw")
	if err := os.WriteFile(pwFile, []byte("StrongMasterPass#2026!\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MYGO_GPG_VAULT_PASSWORD_FILE", pwFile)

	rpmPath := filepath.Join(workDir, "intent-cli.rpm")
	outRPM := filepath.Join(workDir, "intent-cli-signed.rpm")
	if err := os.WriteFile(rpmPath, buildCLITestRPMv6(t, "intent-cli", []byte("cli intent payload")), 0o644); err != nil {
		t.Fatal(err)
	}

	prompt.SetReader(strings.NewReader(initRes.RecoveryCodes[0] + "\n"))
	defer prompt.SetReader(nil)

	var out, errOut bytes.Buffer
	if err := Execute([]string{"--data-dir", dataDir, "--json", "rpm", "sign", "--key", keySum.Fingerprint, "-o", outRPM, rpmPath}, &out, &errOut, reg); err != nil {
		t.Fatalf("rpm sign failed: %v\nstdout=%s\nstderr=%s", err, out.String(), errOut.String())
	}
	var env jsonEnvelope
	if err := json.Unmarshal(out.Bytes(), &env); err != nil || !env.OK {
		t.Fatalf("GA-P1-05: expected clean JSON stdout ok=true, got %q (%v)", out.String(), err)
	}
	if !strings.Contains(errOut.String(), "[High-Security Confirmation]") || !strings.Contains(errOut.String(), "intent-cli.rpm") || !strings.Contains(errOut.String(), "sha256:") {
		t.Fatalf("GA-P1-05: expected stderr intent banner with filename & sha256, got %q", errOut.String())
	}

	// Verify audit log honestly recorded cli_stderr.
	audSvc, err := app.NewService(dataDir, reg)
	if err != nil {
		t.Fatal(err)
	}
	aud, err := audSvc.ListAudit(20)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ev := range aud.Events {
		if ev.Action == "rpm.sign" && ev.Status == "ok" && ev.Details["intent_display"] == "cli_stderr" {
			found = true
		}
	}
	if !found {
		t.Fatalf("GA-P1-05: expected rpm.sign audit record with intent_display=cli_stderr, got %+v", aud.Events)
	}
}

func TestGAP201RotateSubkeyAutoInfersPQCHybridPreset(t *testing.T) {
	dataDir := t.TempDir()
	workDir := t.TempDir()
	reg := hwunlock.NewRegistry()

	svc, err := app.NewService(dataDir, reg)
	if err != nil {
		t.Fatal(err)
	}
	initRes, err := svc.InitVault(context.Background(), vault.InitOptions{
		Username: "rot-cli",
		Password: "StrongMasterPass#2026!",
	})
	if err != nil {
		t.Fatal(err)
	}
	keySum, err := svc.GenerateKey(context.Background(), pgp.GenerateOptions{
		Name:   "Rotate Hybrid",
		Email:  "rot@example.com",
		Preset: pgp.PresetPQCHybrid,
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	origSubkeys := len(keySum.Subkeys)
	svc.Lock()

	pwFile := filepath.Join(workDir, "vault.pw")
	if err := os.WriteFile(pwFile, []byte("StrongMasterPass#2026!\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MYGO_GPG_VAULT_PASSWORD_FILE", pwFile)
	prompt.SetReader(strings.NewReader(initRes.RecoveryCodes[0] + "\n"))
	defer prompt.SetReader(nil)

	var out, errOut bytes.Buffer
	if err := Execute([]string{"--data-dir", dataDir, "--json", "key", "rotate-subkey", keySum.Fingerprint, "--role", "sign"}, &out, &errOut, reg); err != nil {
		t.Fatalf("GA-P2-01: rotate-subkey without --preset failed on pqc-hybrid key: %v\nstdout=%s\nstderr=%s", err, out.String(), errOut.String())
	}
	var env jsonEnvelope
	if err := json.Unmarshal(out.Bytes(), &env); err != nil || !env.OK {
		t.Fatalf("unexpected JSON output: %q (%v)", out.String(), err)
	}
	data := env.Data.(map[string]any)
	subkeys := data["subkeys"].([]any)
	if len(subkeys) != origSubkeys+1 {
		t.Fatalf("expected %d subkeys after rotation, got %d", origSubkeys+1, len(subkeys))
	}
}

func TestGAP203ConcurrentNonInteractiveAndInteractiveIsolation(t *testing.T) {
	restore := prompt.SetNonInteractive(false)
	defer restore()
	// Empty reader makes interactive prompts return io.EOF deterministically without blocking or racing SetReader.
	prompt.SetReader(strings.NewReader(""))
	defer prompt.SetReader(nil)

	reg := hwunlock.NewRegistry()
	const workers = 16
	var wg sync.WaitGroup
	errs := make(chan string, workers*2)

	for i := 0; i < workers; i++ {
		ni := i%2 == 0
		dir := t.TempDir()
		wg.Add(1)
		go func(nonInteractive bool, dataDir string) {
			defer wg.Done()
			args := []string{"--data-dir", dataDir, "--json"}
			if nonInteractive {
				args = append(args, "--non-interactive")
			} else {
				args = append(args, "--non-interactive=false")
			}
			args = append(args, "vault", "init", "--username", "user")
			var out, errOut bytes.Buffer
			_ = Execute(args, &out, &errOut, reg)
			var env jsonEnvelope
			if err := json.Unmarshal(out.Bytes(), &env); err != nil {
				errs <- "invalid json: " + out.String()
				return
			}
			if nonInteractive && !strings.Contains(env.Error, prompt.ErrNonInteractivePrompt.Error()) {
				errs <- "non-interactive run leaked interactive behavior: " + env.Error
			}
			if !nonInteractive && strings.Contains(env.Error, prompt.ErrNonInteractivePrompt.Error()) {
				errs <- "interactive run was polluted by concurrent --non-interactive: " + env.Error
			}
		}(ni, dir)
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Error("GA-P2-03:", msg)
	}
	if prompt.IsNonInteractive() {
		t.Fatal("global prompt.IsNonInteractive() must remain false")
	}
}

func TestGAP203ArgsWantJSONBoolParsing(t *testing.T) {
	cases := []struct {
		args []string
		want bool
	}{
		{[]string{"--json"}, true},
		{[]string{"--json=true"}, true},
		{[]string{"--json=1"}, true},
		{[]string{"--json=t"}, true},
		{[]string{"--json=TRUE"}, true},
		{[]string{"--json=false"}, false},
		{[]string{"--json=0"}, false},
		{[]string{"--json=f"}, false},
		{[]string{"--json=FALSE"}, false},
		{[]string{"--json", "--json=false"}, false},
		{[]string{"--json=false", "--json=1"}, true},
		{[]string{"--json=invalid"}, false},
		{[]string{"--", "--json"}, false},
		{[]string{"--json=true", "--", "--json=false"}, true},
	}
	for _, tc := range cases {
		if got := argsWantJSON(tc.args); got != tc.want {
			t.Fatalf("argsWantJSON(%v) = %v, want %v", tc.args, got, tc.want)
		}
	}

	reg := hwunlock.NewRegistry()
	for _, jsonArg := range []string{"--json=1", "--json=TRUE"} {
		var out, errOut bytes.Buffer
		err := Execute([]string{jsonArg, "--no-such-flag"}, &out, &errOut, reg)
		if err == nil {
			t.Fatalf("expected parse error for %s", jsonArg)
		}
		var env jsonEnvelope
		if jErr := json.Unmarshal(out.Bytes(), &env); jErr != nil || env.OK || env.SchemaVersion != 1 {
			t.Fatalf("expected valid JSON error envelope for %s, got stdout=%q err=%v", jsonArg, out.String(), jErr)
		}
		if errOut.Len() != 0 {
			t.Fatalf("expected empty stderr for %s parse error, got %q", jsonArg, errOut.String())
		}
	}

	for _, jsonArg := range []string{"--json=false", "--json=0"} {
		var out, errOut bytes.Buffer
		err := Execute([]string{jsonArg, "--no-such-flag"}, &out, &errOut, reg)
		if err == nil {
			t.Fatalf("expected parse error for %s", jsonArg)
		}
		if out.Len() != 0 {
			t.Fatalf("expected empty stdout for %s parse error, got %q", jsonArg, out.String())
		}
		if !strings.Contains(errOut.String(), "Error:") {
			t.Fatalf("expected plain stderr error for %s, got %q", jsonArg, errOut.String())
		}
	}
}
