package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/rpm"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

func TestGAP103HighSecRPMSignPreservesMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are Unix-specific")
	}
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
	keySum, err := svc.GenerateKey(ctx, pgp.GenerateOptions{
		Name:   "Alice",
		Email:  "alice@example.com",
		Preset: pgp.PresetEd25519,
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.EnrollHardwareSlot(ctx, hw.Kind(), "Hardware Mock"); err != nil {
		t.Fatal(err)
	}
	settings := vault.DefaultSettings()
	settings.HighSecurityPerOp = true
	if _, err := svc.UpdateSettings(ctx, settings); err != nil {
		t.Fatal(err)
	}

	tmp := t.TempDir()
	rpmBytes := buildTestRPMv6(t, "perm-pkg", []byte("rpm payload for mode test"))

	// 1. In-place signing of 0644 RPM must keep 0644.
	inPlacePath := filepath.Join(tmp, "inplace.rpm")
	if err := os.WriteFile(inPlacePath, rpmBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(inPlacePath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SignRPM(ctx, inPlacePath, "", keySum.Fingerprint, "", ""); err != nil {
		t.Fatalf("SignRPM in-place: %v", err)
	}
	info, err := os.Stat(inPlacePath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("GA-P1-03: in-place high-sec RPM sign downgraded mode from 0644 to %04o", info.Mode().Perm())
	}

	// 2. Explicit output path signing of 0644 RPM must produce 0644.
	srcPath := filepath.Join(tmp, "src-0644.rpm")
	dstPath := filepath.Join(tmp, "dst-0644.rpm")
	if err := os.WriteFile(srcPath, rpmBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(srcPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SignRPMWithOptions(ctx, srcPath, dstPath, keySum.Fingerprint, "", "", rpm.SignOptions{}); err != nil {
		t.Fatalf("SignRPMWithOptions explicit output: %v", err)
	}
	info, err = os.Stat(dstPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("GA-P1-03: explicit output high-sec RPM sign downgraded mode from 0644 to %04o", info.Mode().Perm())
	}

	// 3. Explicit output path signing of 0640 RPM must preserve 0640.
	src640 := filepath.Join(tmp, "src-0640.rpm")
	dst640 := filepath.Join(tmp, "dst-0640.rpm")
	if err := os.WriteFile(src640, rpmBytes, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(src640, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SignRPMWithOptions(ctx, src640, dst640, keySum.Fingerprint, "", "", rpm.SignOptions{}); err != nil {
		t.Fatalf("SignRPMWithOptions 0640: %v", err)
	}
	info, err = os.Stat(dst640)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("GA-P1-03: expected preserved 0640 mode, got %04o", info.Mode().Perm())
	}
}

func TestGAP104CrossProcessHighSecUpgradeSnapshotsBeforeHardwareUnlock(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	hw := &capturingHWProvider{MockProvider: hwunlock.NewMockProvider(hwunlock.TrustTierHardware)}
	hw.DisplaysPromptReason = false
	reg := hwunlock.NewRegistry(hw)

	svcA, err := NewService(dataDir, reg)
	if err != nil {
		t.Fatal(err)
	}
	initRes, err := svcA.InitVault(ctx, vault.InitOptions{
		Username: "bob",
		Password: "StrongMasterPass#2026!",
	})
	if err != nil {
		t.Fatal(err)
	}
	keySum, err := svcA.GenerateKey(ctx, pgp.GenerateOptions{
		Name:   "Bob",
		Email:  "bob@example.com",
		Preset: pgp.PresetEd25519,
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svcA.EnrollHardwareSlot(ctx, hw.Kind(), "Mock HW"); err != nil {
		t.Fatal(err)
	}

	// Open second Service instance pointing at same dataDir and unlock in standard mode.
	svcB, err := NewService(dataDir, reg)
	if err != nil {
		t.Fatal(err)
	}
	code, _ := totp.GenerateCode(initRes.TOTPSecret, time.Now().UTC())
	if _, err := svcB.UnlockPassword("bob", "StrongMasterPass#2026!", code); err != nil {
		t.Fatal(err)
	}
	if !svcB.HasRootKeyInMemory() {
		t.Fatal("expected svcB to start with cached rootKey before cross-process upgrade")
	}

	// Enable HighSecurityPerOp via svcA (simulating another process).
	cfg := vault.DefaultSettings()
	cfg.HighSecurityPerOp = true
	if _, err := svcA.UpdateSettings(ctx, cfg); err != nil {
		t.Fatal(err)
	}

	tmp := t.TempDir()
	rpmFile := filepath.Join(tmp, "upgrade-test.rpm")
	rpmBytes := buildTestRPMv6(t, "upgrade-test", []byte("cross-process upgrade payload"))
	if err := os.WriteFile(rpmFile, rpmBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(rpmFile, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	wantSHA := bytesSHA256Hex(rpmBytes)

	// Without calling svcB.Status(), call svcB.SignRPM directly!
	outRPM := filepath.Join(tmp, "upgrade-signed.rpm")
	beforeCalls := hw.ReasonCount()
	if _, err := svcB.SignRPM(ctx, rpmFile, outRPM, keySum.Fingerprint, "", ""); err != nil {
		t.Fatalf("svcB.SignRPM after cross-process upgrade: %v", err)
	}
	if svcB.HasRootKeyInMemory() {
		t.Fatal("GA-P1-04: svcB must wipe RAM rootKey after cross-process HighSecurityPerOp upgrade")
	}
	if hw.ReasonCount() != beforeCalls+1 {
		t.Fatalf("GA-P1-04: expected 1 hardware unlock call, got %d", hw.ReasonCount()-beforeCalls)
	}
	reason := hw.LastReason()
	wantAbbrev := "sha256:" + wantSHA[:16] + "…"
	if !strings.Contains(reason, "upgrade-test.rpm") || !strings.Contains(reason, wantAbbrev) {
		t.Fatalf("GA-P1-04: expected hardware prompt reason to include snapshot SHA-256 %q, got %q", wantAbbrev, reason)
	}
	if runtime.GOOS != "windows" {
		snapDirInfo, err := os.Stat(filepath.Join(dataDir, ".tmp-intent"))
		if err != nil {
			t.Fatalf("expected vault-private .tmp-intent dir to exist: %v", err)
		}
		if snapDirInfo.Mode().Perm() != 0o700 {
			t.Fatalf("expected .tmp-intent mode 0700, got %04o", snapDirInfo.Mode().Perm())
		}
		outInfo, err := os.Stat(outRPM)
		if err != nil {
			t.Fatal(err)
		}
		if outInfo.Mode().Perm() != 0o644 {
			t.Fatalf("GA-P1-03/04: expected signed RPM mode 0644, got %04o", outInfo.Mode().Perm())
		}
	}

	aud, err := svcB.ListAudit(20)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ev := range aud.Events {
		if ev.Action == "rpm.sign" && ev.Status == "ok" && ev.Details["input_sha256"] == wantSHA && ev.Details["intent_display"] == "none" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected rpm.sign audit event with full input_sha256 and intent_display=none, got %+v", aud.Events)
	}

	// Symlink rejection on cross-process upgrade must abort BEFORE hardware prompt!
	if runtime.GOOS != "windows" {
		svcC, err := NewService(dataDir, reg)
		if err != nil {
			t.Fatal(err)
		}
		// Reset to standard mode via svcA, unlock svcC, then upgrade again via svcA.
		cfg.HighSecurityPerOp = false
		if _, err := svcA.UpdateSettings(ctx, cfg); err != nil {
			t.Fatal(err)
		}
		code2, _ := totp.GenerateCode(initRes.TOTPSecret, time.Now().UTC().Add(30*time.Second))
		// Use a recovery code instead to stay within current wall clock.
		_ = code2
		if _, err := svcC.UnlockPassword("bob", "StrongMasterPass#2026!", initRes.RecoveryCodes[0]); err != nil {
			t.Fatal(err)
		}
		cfg.HighSecurityPerOp = true
		if _, err := svcA.UpdateSettings(ctx, cfg); err != nil {
			t.Fatal(err)
		}
		sym := filepath.Join(tmp, "link.rpm")
		if err := os.Symlink(rpmFile, sym); err != nil {
			t.Fatal(err)
		}
		callsBefore := hw.ReasonCount()
		if _, err := svcC.SignRPM(ctx, sym, filepath.Join(tmp, "never.rpm"), keySum.Fingerprint, "", ""); err == nil {
			t.Fatal("expected symlink to fail closed on cross-process upgrade")
		}
		if hw.ReasonCount() != callsBefore {
			t.Fatalf("GA-P1-04: hardware prompt MUST NOT fire when prepareHighSec rejects symlink")
		}
	}
}

func TestGAP104SweepStaleIntentSnapshotsPreservesActive(t *testing.T) {
	svc, err := NewService(t.TempDir(), hwunlock.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(t.TempDir(), "payload.bin")
	if err := os.WriteFile(src, []byte("active snapshot bytes"), 0o644); err != nil {
		t.Fatal(err)
	}

	activePath, _, _, _, cleanup, err := svc.snapshotForIntent(context.Background(), src, 1<<20)
	if err != nil {
		t.Fatalf("snapshotForIntent: %v", err)
	}
	defer cleanup()

	snapDir := svc.intentTmpDir()
	stalePath := filepath.Join(snapDir, "mygo-gpg-intent-stale999")
	otherPath := filepath.Join(snapDir, "unrelated.tmp")
	if err := os.WriteFile(stalePath, []byte("orphan"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(otherPath, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}

	svc.Lock()

	if _, err := os.Stat(stalePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected stale snapshot to be swept on Lock(), err=%v", err)
	}
	if _, err := os.Stat(activePath); err != nil {
		t.Fatalf("expected active snapshot to be preserved on Lock(), err=%v", err)
	}
	if _, err := os.Stat(otherPath); err != nil {
		t.Fatalf("expected unrelated file to be preserved on Lock(), err=%v", err)
	}

	cleanup()
	if _, err := os.Stat(activePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected active snapshot to be removed on cleanup(), err=%v", err)
	}
}

func TestGAP105IntentDisplayChannelsHonest(t *testing.T) {
	ctx := context.Background()
	hw := &capturingHWProvider{MockProvider: hwunlock.NewMockProvider(hwunlock.TrustTierHardware)}
	reg := hwunlock.NewRegistry(hw)

	svc, err := NewService(t.TempDir(), reg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InitVault(ctx, vault.InitOptions{
		Username: "carol",
		Password: "StrongMasterPass#2026!",
	}); err != nil {
		t.Fatal(err)
	}
	keySum, err := svc.GenerateKey(ctx, pgp.GenerateOptions{
		Name:   "Carol",
		Email:  "carol@example.com",
		Preset: pgp.PresetEd25519,
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.EnrollHardwareSlot(ctx, hw.Kind(), "Mock HW"); err != nil {
		t.Fatal(err)
	}
	cfg := vault.DefaultSettings()
	cfg.HighSecurityPerOp = true
	if _, err := svc.UpdateSettings(ctx, cfg); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name         string
		displaysOS   bool
		setupObs     func()
		wantDisplay  string
		wantObserver bool
	}{
		{
			name:        "no_observer_no_os_dialog",
			displaysOS:  false,
			setupObs:    func() { svc.SetIntentObserver(nil) },
			wantDisplay: "none",
		},
		{
			name:         "app_ui_only",
			displaysOS:   false,
			setupObs:     func() {}, // set inside loop to capture
			wantDisplay:  "app_ui_only",
			wantObserver: true,
		},
		{
			name:         "cli_stderr",
			displaysOS:   false,
			setupObs:     func() {},
			wantDisplay:  "cli_stderr",
			wantObserver: true,
		},
		{
			name:         "os_biometric_dialog",
			displaysOS:   true,
			setupObs:     func() {},
			wantDisplay:  "os_biometric_dialog",
			wantObserver: true,
		},
		{
			name:        "unregistered_back_to_none",
			displaysOS:  false,
			setupObs:    func() { svc.SetIntentObserverWithChannel("cli_stderr", nil) },
			wantDisplay: "none",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hw.DisplaysPromptReason = tc.displaysOS
			var seen []string
			switch tc.name {
			case "app_ui_only":
				svc.SetIntentObserver(func(intent string) {
					if intent != "" {
						seen = append(seen, intent)
					}
				})
			case "cli_stderr", "os_biometric_dialog":
				svc.SetIntentObserverWithChannel("cli_stderr", func(intent string) {
					if intent != "" {
						seen = append(seen, intent)
					}
				})
			default:
				tc.setupObs()
			}
			if _, err := svc.EncryptText(ctx, "msg-"+tc.name, EncryptRequest{
				Recipients: []string{keySum.Fingerprint},
				Armor:      true,
			}); err != nil {
				t.Fatalf("EncryptText(%s): %v", tc.name, err)
			}
			if tc.wantObserver && len(seen) == 0 {
				t.Fatalf("expected observer to be invoked for %s", tc.name)
			}
			aud, err := svc.ListAudit(5)
			if err != nil {
				t.Fatal(err)
			}
			var got string
			for i := len(aud.Events) - 1; i >= 0; i-- {
				if aud.Events[i].Action == "pgp.encrypt_text" && aud.Events[i].Status == "ok" {
					got = aud.Events[i].Details["intent_display"]
					break
				}
			}
			if got != tc.wantDisplay {
				t.Fatalf("GA-P1-05(%s): expected intent_display=%q, got %q", tc.name, tc.wantDisplay, got)
			}
		})
	}
}

func TestGAP101SymmetricWithSignerRejected(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _ := initTestService(t)
	keySum, err := svc.GenerateKey(ctx, pgp.GenerateOptions{
		Name:   "SymTest",
		Email:  "sym@example.com",
		Preset: pgp.PresetEd25519,
	}, true)
	if err != nil {
		t.Fatal(err)
	}

	req := EncryptRequest{
		SymmetricPassphrase: "StrongSymPassword#2026!",
		SignerKey:           keySum.Fingerprint,
		Armor:               true,
	}
	if _, err := svc.EncryptText(ctx, "hello", req); err == nil || !strings.Contains(err.Error(), "symmetric encryption cannot be combined with signing") {
		t.Fatalf("GA-P1-01: expected EncryptText symmetric+signer error, got %v", err)
	}

	tmp := t.TempDir()
	inFile := filepath.Join(tmp, "in.txt")
	outFile := filepath.Join(tmp, "out.asc")
	if err := os.WriteFile(inFile, []byte("hello file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.EncryptFile(ctx, inFile, outFile, req, nil); err == nil || !strings.Contains(err.Error(), "symmetric encryption cannot be combined with signing") {
		t.Fatalf("GA-P1-01: expected EncryptFile symmetric+signer error, got %v", err)
	}

	// Pure symmetric encryption without signer must still succeed.
	pureSym := EncryptRequest{
		SymmetricPassphrase: "StrongSymPassword#2026!",
		Armor:               true,
	}
	ct, err := svc.EncryptText(ctx, "pure sym ok", pureSym)
	if err != nil {
		t.Fatalf("pure symmetric EncryptText failed: %v", err)
	}
	plain, _, err := svc.DecryptText(ctx, []byte(ct), "", "StrongSymPassword#2026!")
	if err != nil || plain != "pure sym ok" {
		t.Fatalf("pure symmetric round-trip failed: plain=%q err=%v", plain, err)
	}
}
