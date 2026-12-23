package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/web-casa/mygo-gpg/internal/app"
	"github.com/web-casa/mygo-gpg/internal/audit"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

func TestCLIProfileRenameAndDeleteEnhancements(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	tmp := t.TempDir()
	hw := hwunlock.NewMockProvider(hwunlock.TrustTierHardware)
	reg := hwunlock.NewRegistry(hw)

	runJSON := func(args ...string) (jsonEnvelope, error) {
		var out, errOut bytes.Buffer
		err := Execute(append([]string{"--data-dir", dataDir, "--json"}, args...), &out, &errOut, reg)
		var env jsonEnvelope
		if jErr := json.Unmarshal(out.Bytes(), &env); jErr != nil {
			t.Fatalf("invalid JSON for %v: %v (stdout=%q stderr=%q err=%v)", args, jErr, out.String(), errOut.String(), err)
		}
		return env, err
	}

	svc, err := app.NewService(dataDir, reg)
	if err != nil {
		t.Fatal(err)
	}
	pHealthy, err := svc.CreateProfile("Healthy", "shield", "blue", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.SelectProfile(pHealthy.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InitVault(ctx, vault.InitOptions{Username: "alice", Password: "HealthyPassword#2026!"}); err != nil {
		t.Fatal(err)
	}
	slot, err := svc.EnrollHardwareSlot(ctx, hw.Kind(), "Alice HW")
	if err != nil {
		t.Fatal(err)
	}
	svc.Lock()

	// 1. profile rename updates display name and records audit log.
	env, err := runJSON("profile", "rename", "Healthy", "HealthyRenamed")
	if err != nil || !env.OK {
		t.Fatalf("profile rename failed: env=%+v err=%v", env, err)
	}
	audRes, err := audit.New(filepath.Join(dataDir, "profiles-audit.log")).List(10)
	if err != nil {
		t.Fatal(err)
	}
	var sawRename bool
	for _, ev := range audRes.Events {
		if ev.Action == "profile.rename" && ev.Details["old_name"] == "Healthy" && ev.Details["new_name"] == "HealthyRenamed" {
			sawRename = true
		}
	}
	if !sawRename {
		t.Fatalf("expected profile.rename audit entry, got %+v", audRes.Events)
	}

	// 2. --force-corrupt MUST fail closed on a healthy vault.
	env, err = runJSON("profile", "delete", "HealthyRenamed", "--yes", "--force-corrupt")
	if err == nil || env.OK || !strings.Contains(env.Error, "--force-corrupt is only allowed") {
		t.Fatalf("expected --force-corrupt to fail closed on healthy vault, env=%+v err=%v", env, err)
	}

	// 3. Normal initialized vault: delete with --hardware --slot succeeds.
	env, err = runJSON("profile", "delete", "HealthyRenamed", "--yes", "--hardware", "--slot", slot.SlotID)
	if err != nil || !env.OK {
		t.Fatalf("expected --hardware --slot delete on normal initialized vault to succeed, env=%+v err=%v", env, err)
	}

	// 4. Corrupted vault: --force-corrupt without --yes fails; with --yes --password-file fails; with --yes --force-corrupt succeeds.
	pCorrupt, err := svc.CreateProfile("CorruptOne", "shield", "orange", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.SelectProfile(pCorrupt.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InitVault(ctx, vault.InitOptions{Username: "bob", Password: "CorruptPassword#2026!"}); err != nil {
		t.Fatal(err)
	}
	vdir := filepath.Join(dataDir, "vaults", pCorrupt.ID)
	if err := os.WriteFile(filepath.Join(vdir, "CURRENT"), []byte("bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	pwFile := filepath.Join(tmp, "pw.txt")
	if err := os.WriteFile(pwFile, []byte("CorruptPassword#2026!\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env, err = runJSON("profile", "delete", pCorrupt.Name, "--force-corrupt")
	if err == nil || env.OK {
		t.Fatalf("expected --force-corrupt without --yes to fail, env=%+v err=%v", env, err)
	}
	env, err = runJSON("profile", "delete", pCorrupt.Name, "--yes", "--force-corrupt", "--password-file", pwFile)
	if err == nil || env.OK {
		t.Fatalf("expected --force-corrupt combined with --password-file to fail, env=%+v err=%v", env, err)
	}
	// Without --force-corrupt, CLI should fail cleanly telling caller about --force-corrupt.
	env, err = runJSON("profile", "delete", pCorrupt.Name, "--yes")
	if err == nil || env.OK || !strings.Contains(env.Error, "--force-corrupt") {
		t.Fatalf("expected corrupted delete without --force-corrupt to guide caller, env=%+v err=%v", env, err)
	}
	// Delete last profile with --yes --force-corrupt succeeds!
	env, err = runJSON("profile", "delete", pCorrupt.Name, "--yes", "--force-corrupt")
	if err != nil || !env.OK {
		t.Fatalf("expected --yes --force-corrupt delete to succeed, env=%+v err=%v", env, err)
	}

	// Verify 0 profiles remain.
	env, err = runJSON("profile", "list")
	if err != nil || !env.OK {
		t.Fatalf("profile list failed: env=%+v err=%v", env, err)
	}
	dataMap, _ := env.Data.(map[string]any)
	if profiles, ok := dataMap["profiles"].([]any); ok && len(profiles) != 0 {
		t.Fatalf("expected 0 profiles after deleting last profile, got %v", profiles)
	}

	// 5. Deleting active uninitialized last profile via CLI succeeds.
	pLast, err := svc.CreateProfile("OnlyEmpty", "shield", "blue", true)
	if err != nil {
		t.Fatal(err)
	}
	env, err = runJSON("profile", "delete", pLast.Name, "--yes")
	if err != nil || !env.OK {
		t.Fatalf("expected deleting last uninitialized profile via CLI to succeed, env=%+v err=%v", env, err)
	}
}

func TestCLIProfileListAndVaultStatusSanitizeControlSequences(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	reg := hwunlock.NewRegistry()
	svc, err := app.NewService(dataDir, reg)
	if err != nil {
		t.Fatal(err)
	}
	dirtyName := "Work\x1b[31mEvil\x1b[0m"
	dirtyIcon := "shield\x1b]0;pwn\x07"
	dirtyColor := "blue\x1b[2J"
	dirtyUser := "alice\x1b[31mPWN\x1b[0m"
	prof, err := svc.CreateProfile(dirtyName, dirtyIcon, dirtyColor, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.SelectProfile(prof.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InitVault(ctx, vault.InitOptions{
		Username: dirtyUser,
		Password: "SanitizePassword#2026!",
	}); err != nil {
		t.Fatal(err)
	}

	var listOut, listErr bytes.Buffer
	if err := Execute([]string{"--data-dir", dataDir, "profile", "list"}, &listOut, &listErr, reg); err != nil {
		t.Fatalf("profile list failed: %v (stderr=%q)", err, listErr.String())
	}
	if strings.ContainsRune(listOut.String(), '\x1b') || strings.ContainsRune(listOut.String(), '\x07') {
		t.Fatalf("profile list output leaked control/ANSI sequences: %q", listOut.String())
	}

	var statusOut, statusErr bytes.Buffer
	if err := Execute([]string{"--data-dir", dataDir, "vault", "status"}, &statusOut, &statusErr, reg); err != nil {
		t.Fatalf("vault status failed: %v (stderr=%q)", err, statusErr.String())
	}
	if strings.ContainsRune(statusOut.String(), '\x1b') || strings.ContainsRune(statusOut.String(), '\x07') {
		t.Fatalf("vault status output leaked control/ANSI sequences: %q", statusOut.String())
	}
}

func TestCLIProfileDeleteBindsToProfileID(t *testing.T) {
	dataDir := t.TempDir()
	reg := hwunlock.NewRegistry()
	svc, err := app.NewService(dataDir, reg)
	if err != nil {
		t.Fatal(err)
	}
	p1, err := svc.CreateProfile("BindTarget", "shield", "blue", true)
	if err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if err := Execute([]string{"--data-dir", dataDir, "--json", "profile", "delete", p1.Name, "--yes"}, &out, &errOut, reg); err != nil {
		t.Fatalf("profile delete failed: %v (stdout=%q stderr=%q)", err, out.String(), errOut.String())
	}
	var env jsonEnvelope
	if err := json.Unmarshal(out.Bytes(), &env); err != nil || !env.OK {
		t.Fatalf("unexpected delete response: %q err=%v", out.String(), err)
	}
	dataMap, _ := env.Data.(map[string]any)
	if dataMap["id"] != p1.ID {
		t.Fatalf("expected deleted profile id %s, got %+v", p1.ID, dataMap)
	}
}
