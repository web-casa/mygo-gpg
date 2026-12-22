package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/web-casa/mygo-gpg/internal/app"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/prompt"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

func buildCLITestRPMv6(t *testing.T, name string, payload []byte) []byte {
	t.Helper()
	pSum := sha256.Sum256(payload)
	type item struct {
		tag int32
		typ int32
		raw []byte
	}
	serialize := func(entries []item) []byte {
		sort.Slice(entries, func(i, j int) bool { return entries[i].tag < entries[j].tag })
		var store, idx bytes.Buffer
		for _, e := range entries {
			off := int32(store.Len())
			store.Write(e.raw)
			_ = binary.Write(&idx, binary.BigEndian, e.tag)
			_ = binary.Write(&idx, binary.BigEndian, e.typ)
			_ = binary.Write(&idx, binary.BigEndian, off)
			_ = binary.Write(&idx, binary.BigEndian, int32(1))
		}
		var hdr bytes.Buffer
		_ = binary.Write(&hdr, binary.BigEndian, uint32(0x8eade801))
		_ = binary.Write(&hdr, binary.BigEndian, uint32(0))
		_ = binary.Write(&hdr, binary.BigEndian, uint32(len(entries)))
		_ = binary.Write(&hdr, binary.BigEndian, uint32(store.Len()))
		hdr.Write(idx.Bytes())
		hdr.Write(store.Bytes())
		return hdr.Bytes()
	}
	mainHdr := serialize([]item{
		{1000, 6, append([]byte(name), 0)},
		{1001, 6, append([]byte("0.2.0"), 0)},
		{1002, 6, append([]byte("1"), 0)},
		{1022, 6, append([]byte("noarch"), 0)},
		{5092, 6, append([]byte(hex.EncodeToString(pSum[:])), 0)},
	})
	hSum := sha256.Sum256(mainHdr)
	sigHdr := serialize([]item{{273, 6, append([]byte(hex.EncodeToString(hSum[:])), 0)}})
	if pad := (8 - len(sigHdr)%8) % 8; pad > 0 {
		sigHdr = append(sigHdr, make([]byte, pad)...)
	}
	var lead [96]byte
	copy(lead[0:4], []byte{0xed, 0xab, 0xee, 0xdb})
	lead[4] = 4
	var out bytes.Buffer
	out.Write(lead[:])
	out.Write(sigHdr)
	out.Write(mainHdr)
	out.Write(payload)
	return out.Bytes()
}

func buildCLITestDeb(t *testing.T, pkg, ver, arch string) []byte {
	t.Helper()
	var ar bytes.Buffer
	ar.WriteString("!<arch>\n")
	writeMember := func(name string, data []byte) {
		fmt.Fprintf(&ar, "%-16s%-12d%-6d%-6d%-8s%-10d`\n", name, 0, 0, 0, "100644", len(data))
		ar.Write(data)
		if len(data)%2 == 1 {
			ar.WriteByte('\n')
		}
	}
	ctrl := fmt.Sprintf("Package: %s\nVersion: %s\nArchitecture: %s\nMaintainer: Test <t@example.com>\nDescription: test pkg\n", pkg, ver, arch)
	var gzCtrl, gzData bytes.Buffer
	gw := gzip.NewWriter(&gzCtrl)
	tw := tar.NewWriter(gw)
	_ = tw.WriteHeader(&tar.Header{Name: "./control", Mode: 0o644, Size: int64(len(ctrl))})
	_, _ = tw.Write([]byte(ctrl))
	_ = tw.Close()
	_ = gw.Close()
	dw := gzip.NewWriter(&gzData)
	dtw := tar.NewWriter(dw)
	_ = dtw.Close()
	_ = dw.Close()
	writeMember("debian-binary", []byte("2.0\n"))
	writeMember("control.tar.gz", gzCtrl.Bytes())
	writeMember("data.tar.gz", gzData.Bytes())
	return ar.Bytes()
}

func TestNonInteractiveFlagEnvPrecedenceAndHardwareGuard(t *testing.T) {
	dataDir := t.TempDir()
	mockHW := hwunlock.NewMockProvider(hwunlock.TrustTierHardware)
	reg := hwunlock.NewRegistry(mockHW)

	// Prepare an initialized high-sec vault for hardware delete guard test.
	svc, err := app.NewService(dataDir, reg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InitVault(context.Background(), vault.InitOptions{
		Username: "admin",
		Password: "StrongMasterPass#2026!",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.EnrollHardwareSlot(context.Background(), mockHW.Kind(), "Mock SE"); err != nil {
		t.Fatal(err)
	}
	cfg := vault.DefaultSettings()
	cfg.HighSecurityPerOp = true
	if _, err := svc.UpdateSettings(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	profIdx, err := svc.ListProfiles()
	if err != nil || len(profIdx.Profiles) == 0 {
		t.Fatalf("ListProfiles failed: %v", err)
	}
	profID := profIdx.Profiles[0].ID
	svc.Lock()

	// Ensure previous non-interactive state is false.
	restorePrev := prompt.SetNonInteractive(false)
	defer restorePrev()

	runJSON := func(args ...string) (jsonEnvelope, error) {
		var out, errOut bytes.Buffer
		err := Execute(args, &out, &errOut, reg)
		var env jsonEnvelope
		if jErr := json.Unmarshal(out.Bytes(), &env); jErr != nil {
			t.Fatalf("args=%v expected valid JSON stdout, got %q (%v)", args, out.String(), jErr)
		}
		return env, err
	}

	// 1. --non-interactive fails fast on password prompt (vault init on fresh dir).
	freshDir := t.TempDir()
	env, err := runJSON("--data-dir", freshDir, "--json", "--non-interactive", "vault", "init", "--username", "bot")
	if err == nil || env.OK || !strings.Contains(env.Error, prompt.ErrNonInteractivePrompt.Error()) {
		t.Fatalf("expected non-interactive prompt error on vault init, env=%+v err=%v", env, err)
	}
	if prompt.IsNonInteractive() {
		t.Fatal("Execute must restore prompt.IsNonInteractive() after failure")
	}

	// 2. --non-interactive fails fast on hardware unlock (profile delete --yes --hardware).
	beforeCalls := mockHW.UnlockCalls
	env, err = runJSON("--data-dir", dataDir, "--json", "--non-interactive", "profile", "delete", "--yes", "--hardware", profID)
	if err == nil || env.OK || !strings.Contains(env.Error, hwunlock.ErrNonInteractive.Error()) {
		t.Fatalf("expected hwunlock.ErrNonInteractive on hardware profile delete, env=%+v err=%v", env, err)
	}
	if mockHW.UnlockCalls != beforeCalls {
		t.Fatalf("hardware provider Unlock must not be called in non-interactive mode (calls=%d)", mockHW.UnlockCalls-beforeCalls)
	}

	// 3. MYGO_GPG_NON_INTERACTIVE=1 fails fast on delete password prompt (non-highsec vault).
	stdDir := t.TempDir()
	stdSvc, err := app.NewService(stdDir, reg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stdSvc.InitVault(context.Background(), vault.InitOptions{
		Username: "std",
		Password: "StrongMasterPass#2026!",
	}); err != nil {
		t.Fatal(err)
	}
	stdIdx, _ := stdSvc.ListProfiles()
	stdProfID := stdIdx.Profiles[0].ID
	stdSvc.Lock()

	t.Setenv("MYGO_GPG_NON_INTERACTIVE", "1")
	env, err = runJSON("--data-dir", stdDir, "--json", "profile", "delete", "--yes", stdProfID)
	if err == nil || env.OK || !strings.Contains(env.Error, prompt.ErrNonInteractivePrompt.Error()) {
		t.Fatalf("expected env MYGO_GPG_NON_INTERACTIVE=1 to block delete password prompt, env=%+v err=%v", env, err)
	}
	if prompt.IsNonInteractive() {
		t.Fatal("Execute must restore prompt.IsNonInteractive() after env-driven non-interactive failure")
	}

	// 4. --non-interactive=false overrides MYGO_GPG_NON_INTERACTIVE=1 and succeeds reading piped prompt!
	prompt.SetReader(strings.NewReader("StrongMasterPass#2026!\n"))
	defer prompt.SetReader(nil)
	env, err = runJSON("--data-dir", stdDir, "--json", "--non-interactive=false", "profile", "delete", "--yes", stdProfID)
	if err != nil || !env.OK {
		t.Fatalf("expected --non-interactive=false to override MYGO_GPG_NON_INTERACTIVE=1, env=%+v err=%v", env, err)
	}

	// 5. Flag parse error in --json mode still returns structured JSON error and cleans up state.
	var silent *SilentExitError
	env, err = runJSON("--json", "--non-interactive", "--no-such-flag")
	if !errors.As(err, &silent) || silent.ExitCode != 1 || env.OK || env.SchemaVersion != 1 {
		t.Fatalf("expected structured JSON error on parse failure, env=%+v err=%v", env, err)
	}
	if prompt.IsNonInteractive() {
		t.Fatal("Execute must restore prompt.IsNonInteractive() after flag parse error")
	}
}

func TestPQCPresetsAndAllSixAllowV6ExperimentalFlags(t *testing.T) {
	dataDir := t.TempDir()
	workDir := t.TempDir()
	reg := hwunlock.NewRegistry()

	svc, err := app.NewService(dataDir, reg)
	if err != nil {
		t.Fatal(err)
	}
	initRes, err := svc.InitVault(context.Background(), vault.InitOptions{
		Username: "pqc-cli",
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

	// Generate pqc-hybrid and pqc-high keys through CLI using distinct single-use recovery codes
	// (avoids hitting persistent TOTP replay guard within the same 30s window).
	recIdx := 0
	runWithRecovery := func(args ...string) (string, string, error) {
		code := initRes.RecoveryCodes[recIdx]
		recIdx++
		prompt.SetReader(strings.NewReader(code + "\n"))
		defer prompt.SetReader(nil)
		var out, errOut bytes.Buffer
		err := Execute(append([]string{"--data-dir", dataDir}, args...), &out, &errOut, reg)
		return out.String(), errOut.String(), err
	}

	outStr, errStr, err := runWithRecovery("--json", "key", "generate", "--name", "Hybrid CLI", "--email", "hyb@example.com", "--preset", "pqc-hybrid")
	if err != nil {
		t.Fatalf("key generate pqc-hybrid failed: %v\nstdout=%s\nstderr=%s", err, outStr, errStr)
	}
	var genEnv jsonEnvelope
	if err := json.Unmarshal([]byte(outStr), &genEnv); err != nil || !genEnv.OK {
		t.Fatalf("unexpected key generate JSON: %s", outStr)
	}
	genData := genEnv.Data.(map[string]any)
	hybridFpr := genData["fingerprint"].(string)
	if len(hybridFpr) != 64 || genData["post_quantum"] != true {
		t.Fatalf("expected 64-char PQC key, got %+v", genData)
	}

	outStr, errStr, err = runWithRecovery("--json", "key", "generate", "--name", "High CLI", "--email", "high@example.com", "--preset", "pqc-high")
	if err != nil {
		t.Fatalf("key generate pqc-high failed: %v\nstdout=%s\nstderr=%s", err, outStr, errStr)
	}

	// key list human output must show "v6 [PQC]"!
	var listOut, listErr bytes.Buffer
	if err := Execute([]string{"--data-dir", dataDir, "key", "list"}, &listOut, &listErr, reg); err != nil {
		t.Fatalf("key list failed: %v", err)
	}
	if !strings.Contains(listOut.String(), "v6 [PQC]") {
		t.Fatalf("expected key list human table to include 'v6 [PQC]', got:\n%s", listOut.String())
	}

	// Prepare RPM, repomd, DEB fixtures.
	rpmPath := filepath.Join(workDir, "cli-v6.rpm")
	if err := os.WriteFile(rpmPath, buildCLITestRPMv6(t, "cli-v6", []byte("cli payload")), 0o644); err != nil {
		t.Fatal(err)
	}
	repomdPath := filepath.Join(workDir, "repomd.xml")
	if err := os.WriteFile(repomdPath, []byte("<repomd/>\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	debPath := filepath.Join(workDir, "cli_1.0.0_all.deb")
	if err := os.WriteFile(debPath, buildCLITestDeb(t, "cli", "1.0.0", "all"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Vault CLI commands: reject by default, succeed with --allow-v6-experimental!
	if _, _, err := runWithRecovery("--json", "rpm", "sign", "--key", hybridFpr, "-o", filepath.Join(workDir, "bad.rpm"), rpmPath); err == nil {
		t.Fatal("expected rpm sign to reject v6 key by default")
	}
	if _, _, err := runWithRecovery("--json", "rpm", "sign", "--key", hybridFpr, "--allow-v6-experimental", "-o", filepath.Join(workDir, "ok.rpm"), rpmPath); err != nil {
		t.Fatalf("rpm sign --allow-v6-experimental failed: %v", err)
	}
	if _, _, err := runWithRecovery("--json", "rpm", "sign-repomd", "--key", hybridFpr, "-o", filepath.Join(workDir, "bad.asc"), repomdPath); err == nil {
		t.Fatal("expected rpm sign-repomd to reject v6 key by default")
	}
	if _, _, err := runWithRecovery("--json", "rpm", "sign-repomd", "--key", hybridFpr, "--allow-v6-experimental", "-o", filepath.Join(workDir, "ok.asc"), repomdPath); err != nil {
		t.Fatalf("rpm sign-repomd --allow-v6-experimental failed: %v", err)
	}
	if _, _, err := runWithRecovery("--json", "apt", "build-repo", "--key", hybridFpr, "--deb", debPath, "--copy-debs", filepath.Join(workDir, "apt-bad")); err == nil {
		t.Fatal("expected apt build-repo to reject v6 key by default")
	}
	if _, _, err := runWithRecovery("--json", "apt", "build-repo", "--key", hybridFpr, "--allow-v6-experimental", "--deb", debPath, "--copy-debs", filepath.Join(workDir, "apt-ok")); err != nil {
		t.Fatalf("apt build-repo --allow-v6-experimental failed: %v", err)
	}

	// Headless CI commands: ci rpm-sign, ci repomd-sign, ci apt-build!
	pqcRec, _, err := pgp.GenerateKey(pgp.GenerateOptions{Name: "CI PQC", Email: "cipqc@example.com", Preset: pgp.PresetPQCHybrid})
	if err != nil {
		t.Fatal(err)
	}
	privBytes, err := pgp.ExportPrivateKey(*pqcRec, "", "CIPQCPass#2026!", false)
	if err != nil {
		t.Fatal(err)
	}
	ciKey := filepath.Join(workDir, "ci-pqc.key")
	ciPass := filepath.Join(workDir, "ci-pqc.pass")
	if err := os.WriteFile(ciKey, privBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ciPass, []byte("CIPQCPass#2026!\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	runCI := func(args ...string) error {
		var out, errOut bytes.Buffer
		return Execute(args, &out, &errOut, reg)
	}
	if err := runCI("ci", "rpm-sign", "--json", "--key-file", ciKey, "--passphrase-file", ciPass, "-o", filepath.Join(workDir, "ci-bad.rpm"), rpmPath); err == nil {
		t.Fatal("expected ci rpm-sign to reject v6 key by default")
	}
	if err := runCI("ci", "rpm-sign", "--json", "--key-file", ciKey, "--passphrase-file", ciPass, "--allow-v6-experimental", "-o", filepath.Join(workDir, "ci-ok.rpm"), rpmPath); err != nil {
		t.Fatalf("ci rpm-sign --allow-v6-experimental failed: %v", err)
	}
	if err := runCI("ci", "repomd-sign", "--json", "--key-file", ciKey, "--passphrase-file", ciPass, "-o", filepath.Join(workDir, "ci-bad.asc"), repomdPath); err == nil {
		t.Fatal("expected ci repomd-sign to reject v6 key by default")
	}
	if err := runCI("ci", "repomd-sign", "--json", "--key-file", ciKey, "--passphrase-file", ciPass, "--allow-v6-experimental", "-o", filepath.Join(workDir, "ci-ok.asc"), repomdPath); err != nil {
		t.Fatalf("ci repomd-sign --allow-v6-experimental failed: %v", err)
	}
	if err := runCI("ci", "apt-build", "--json", "--key-file", ciKey, "--passphrase-file", ciPass, "--deb", debPath, "--copy-debs", filepath.Join(workDir, "ci-apt-bad")); err == nil {
		t.Fatal("expected ci apt-build to reject v6 key by default")
	}
	if err := runCI("ci", "apt-build", "--json", "--key-file", ciKey, "--passphrase-file", ciPass, "--allow-v6-experimental", "--deb", debPath, "--copy-debs", filepath.Join(workDir, "ci-apt-ok")); err != nil {
		t.Fatalf("ci apt-build --allow-v6-experimental failed: %v", err)
	}
}
