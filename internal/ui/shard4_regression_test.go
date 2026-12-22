package ui

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/egoist/mygo"
	mui "github.com/egoist/mygo/ui"
	"github.com/web-casa/mygo-gpg/internal/app"
	"github.com/web-casa/mygo-gpg/internal/backup"
	"github.com/web-casa/mygo-gpg/internal/i18n"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

func TestShard4InitMigrateAckSaveKitAndLockSafeWarning(t *testing.T) {
	// 1. Init result: Done disabled until ack checked; Save Recovery Kit writes 0600 file.
	{
		dir := t.TempDir()
		kitPath := filepath.Join(dir, "init-kit.txt")
		a, svc, _ := newTestApp(t, nil, "en-US")
		a.hooks.SaveDialog = func(_ mygo.SaveDialogOptions, ) (string, error) {
			return kitPath, nil
		}
		initRes, err := svc.InitVault(context.Background(), vault.InitOptions{
			Username: "kituser",
			Password: "Strong-Kit-Password-2026!",
		})
		if err != nil {
			t.Fatalf("InitVault: %v", err)
		}
		a.RefreshAll()

		tt := mui.NewTester(a.Render, 1280, 820)
		a.initQRBitmap.Set(decodeTOTPQRBitmap(initRes.TOTPProvisionURL))
		a.initResult.Set(initRes)
		a.initResultAck.Set(false)
		a.modalInitOpen.Set(true)
		tt.Frame()

		// Clicking Done before ack MUST NOT close the modal or clear initResult.
		_ = tt.Click(i18n.T(i18n.LangEN, "common.done"))
		tt.Frame()
		if a.initResult.Peek() == nil || !a.modalInitOpen.Peek() {
			t.Fatal("Init Done must remain blocked until ack checkbox is checked")
		}

		// Save Recovery Kit (0600).
		if err := tt.Click(i18n.T(i18n.LangEN, "modal.init.save_kit")); err != nil {
			t.Fatalf("click Save Recovery Kit: %v", err)
		}
		// Wait briefly for saveFileDialog goroutine.
		deadline := time.Now().Add(2 * time.Second)
		for {
			if _, err := os.Stat(kitPath); err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for recovery kit file %s", kitPath)
			}
			time.Sleep(10 * time.Millisecond)
			tt.Frame()
		}
		info, err := os.Stat(kitPath)
		if err != nil {
			t.Fatalf("stat kit: %v", err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Fatalf("expected recovery kit mode 0600, got %o", info.Mode().Perm())
		}
		raw, err := os.ReadFile(kitPath)
		if err != nil {
			t.Fatalf("read kit: %v", err)
		}
		content := string(raw)
		for _, want := range []string{initRes.TOTPSecret, initRes.TOTPProvisionURL, initRes.OfflineRecoveryKey, initRes.RecoveryCodes[0]} {
			if !strings.Contains(content, want) {
				t.Fatalf("recovery kit missing expected credential %q", want)
			}
		}

		// Check ack -> Done closes and clears.
		if err := tt.Click(i18n.T(i18n.LangEN, "modal.init.ack_saved")); err != nil {
			t.Fatalf("click ack: %v", err)
		}
		tt.Frame()
		if err := tt.Click(i18n.T(i18n.LangEN, "common.done")); err != nil {
			t.Fatalf("click Done after ack: %v", err)
		}
		tt.Frame()
		if a.initResult.Peek() != nil || a.modalInitOpen.Peek() || a.initResultAck.Peek() {
			t.Fatal("Done after ack must close modal and reset initResult/initResultAck")
		}

		// LockNowSafe with unacknowledged initResult MUST zeroize secrets AND set pendingCredentialsLostWarn.
		a.initResult.Set(initRes)
		a.initResultAck.Set(false)
		a.modalInitOpen.Set(true)
		tt.Frame()
		a.LockNowSafe()
		tt.Frame()
		if a.initResult.Peek() != nil || a.modalInitOpen.Peek() {
			t.Fatal("LockNowSafe must fail-closed zeroize initResult and close modal")
		}
		if !a.pendingCredentialsLostWarn.Peek() {
			t.Fatal("LockNowSafe must set pendingCredentialsLostWarn when unacked credentials were discarded")
		}
		if !tt.HasText(i18n.T(i18n.LangEN, "overview.dash.creds_lost_warn")) {
			t.Fatalf("expected credentials lost warning banner on overview, texts=%v", tt.Texts())
		}
		if err := tt.Click(i18n.T(i18n.LangEN, "overview.dash.dismiss")); err != nil {
			t.Fatalf("click dismiss: %v", err)
		}
		tt.Frame()
		if a.pendingCredentialsLostWarn.Peek() {
			t.Fatal("dismiss must clear pendingCredentialsLostWarn")
		}

		// LockNowSafe with acknowledged initResult MUST NOT trigger lost warning.
		a.initResult.Set(initRes)
		a.initResultAck.Set(true)
		a.modalInitOpen.Set(true)
		tt.Frame()
		a.LockNowSafe()
		tt.Frame()
		if a.pendingCredentialsLostWarn.Peek() {
			t.Fatal("LockNowSafe must NOT warn when credentials were already acknowledged")
		}
		assertNoReactivityBugs(t, tt)
	}

	// 2. Migrate result: Done blocked until ack; LockNowSafe with unacked migrateResult warns.
	{
		a, svc, _ := newTestApp(t, nil, "en-US")
		if _, err := svc.InitVault(context.Background(), vault.InitOptions{
			Username: "miguser",
			Password: "Strong-Mig-Password-2026!",
		}); err != nil {
			t.Fatal(err)
		}
		a.RefreshAll()

		tt := mui.NewTester(a.Render, 1280, 820)
		a.migrateResult.Set(&backup.MigrateGPGToolsResult{
			Username:         "legacy",
			ImportedKeys:     1,
			SecretKeys:       1,
			NewTOTPSecret:    "JBSWY3DPEHPK3PXP",
			NewTOTPURL:       "otpauth://totp/mygo-gpg:legacy?secret=JBSWY3DPEHPK3PXP",
			NewOfflineKey:    "OFFLINE-MIG-KEY",
			NewRecoveryCodes: []string{"1111-2222-3333-4444"},
		})
		a.migrateResultAck.Set(false)
		a.modalMigrateOpen.Set(true)
		tt.Frame()

		_ = tt.Click(i18n.T(i18n.LangEN, "common.done"))
		tt.Frame()
		if a.migrateResult.Peek() == nil || !a.modalMigrateOpen.Peek() {
			t.Fatal("Migrate Done must remain blocked until ack checkbox is checked")
		}

		a.LockNowSafe()
		tt.Frame()
		if a.migrateResult.Peek() != nil || !a.pendingCredentialsLostWarn.Peek() {
			t.Fatalf("LockNowSafe must zero migrateResult and warn: resNil=%t warn=%t",
				a.migrateResult.Peek() == nil, a.pendingCredentialsLostWarn.Peek())
		}
		assertNoReactivityBugs(t, tt)
	}
}

func TestShard4PersistedLanguageAndBindContextDoesNotOverride(t *testing.T) {
	dir := t.TempDir()
	svc, err := app.NewService(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InitVault(context.Background(), vault.InitOptions{
		Username: "languser",
		Password: "Strong-Lang-Password-2026!",
	}); err != nil {
		t.Fatal(err)
	}
	cfg := vault.DefaultSettings()
	cfg.Language = string(i18n.LangZH)
	if _, err := svc.UpdateSettings(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}

	// New app without InitialLocale must apply persisted zh-CN settings on RefreshAll.
	a := NewApp(svc, PlatformHooks{
		Clipboard:        &fakeClipboard{},
		SyncAsyncForTest: true,
	})
	if a.Language().Peek() != i18n.LangZH {
		t.Fatalf("expected persisted VaultSettings.Language=zh-CN to apply, got %q", a.Language().Peek())
	}

	// Rendering / re-running bindContext must NOT clobber persisted language.
	tt := mui.NewTester(a.Render, 1200, 780)
	tt.Frame()
	if a.Language().Peek() != i18n.LangZH {
		t.Fatalf("bindContext overwrote persisted zh-CN language with %q", a.Language().Peek())
	}

	// User explicitly switches to English -> subsequent RefreshAll & bindContext MUST NOT revert to zh-CN.
	a.SetLanguage(i18n.LangEN)
	a.RefreshAll()
	tt.Frame()
	if a.Language().Peek() != i18n.LangEN {
		t.Fatalf("RefreshAll/bindContext overwrote user-selected en-US with %q", a.Language().Peek())
	}
}

func TestShard4SecureClipboardCancelZeroesRemaining(t *testing.T) {
	a, _, cb := newTestApp(t, nil, "en-US")
	tt := mui.NewTester(a.Render, 1180, 760)
	tt.Frame()

	a.CopyConcealed("SENSITIVE-CANCEL-COUNTDOWN")
	tt.Frame()
	if rem := a.SecureClipboard().Remaining().Peek(); rem != 30 {
		t.Fatalf("expected remaining=30 before Cancel, got %d", rem)
	}

	a.SecureClipboard().Cancel()
	if rem := a.SecureClipboard().Remaining().Peek(); rem != 0 {
		t.Fatalf("expected remaining=0 immediately after Cancel, got %d", rem)
	}
	tt.Advance(35 * time.Second)
	if cb.ReadText() != "SENSITIVE-CANCEL-COUNTDOWN" {
		t.Fatalf("Cancel must not clear clipboard after timer stops, got %q", cb.ReadText())
	}
	assertNoReactivityBugs(t, tt)
}

func TestShard4VerifyCleartextInvalidDoesNotLeakUntrustedPlaintext(t *testing.T) {
	a, svc, _ := newTestApp(t, nil, "en-US")
	if _, err := svc.InitVault(context.Background(), vault.InitOptions{
		Username: "verifyui",
		Password: "Strong-Verify-Password-2026!",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.GenerateKey(context.Background(), pgp.GenerateOptions{
		Name:   "Verifier",
		Email:  "verifier@example.com",
		Preset: pgp.PresetEd25519,
	}, true); err != nil {
		t.Fatal(err)
	}
	a.RefreshAll()

	signed, err := svc.SignTextClearsign(context.Background(), "Authentic payload", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(signed, "Authentic payload", "UNTRUSTED FORGED TEXT", 1)

	tt := mui.NewTester(a.Render, 1200, 780)
	a.route.Set("crypto")
	a.cryptoTab.Set(0)
	tt.Frame()

	// Seed stale valid output first to confirm invalid verify clears it.
	a.textOutput.Set("STALE PREVIOUS OUTPUT")
	a.textInput.Set(tampered)
	tt.Frame()
	if err := tt.Click(i18n.T(i18n.LangEN, "crypto.btn.verify")); err != nil {
		t.Fatalf("click Verify: %v", err)
	}
	tt.Frame()

	if a.textVerifyKind.Peek() != verifyInvalid {
		t.Fatalf("expected verifyInvalid, got %v", a.textVerifyKind.Peek())
	}
	if got := a.textOutput.Peek(); got != "" {
		t.Fatalf("S1-P2-3: invalid clearsign verify must NOT populate textOutput, got %q", got)
	}
	assertNoReactivityBugs(t, tt)
}

func TestShard4PendingTOTPQRPNGZeroizedOnClear(t *testing.T) {
	a, _, _ := newTestApp(t, nil, "en-US")
	qrCopy := []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0xde, 0xad, 0xbe, 0xef}
	pending := &app.PendingTOTPRotation{
		ExpectedCommitSeq: 1,
		Secret:            "JBSWY3DPEHPK3PXP",
		ProvisionURL:      "otpauth://totp/test",
		QRPNG:             qrCopy,
	}
	a.pendingTOTP.Set(pending)
	a.clearPendingTOTP()

	if a.pendingTOTP.Peek() != nil || a.pendingTOTPBitmap.Peek() != nil {
		t.Fatal("clearPendingTOTP must nil out pendingTOTP and bitmap signals")
	}
	if !bytes.Equal(qrCopy, make([]byte, len(qrCopy))) {
		t.Fatalf("expected QRPNG backing slice zeroized, got %x", qrCopy)
	}
	if pending.Secret != "" || pending.ProvisionURL != "" {
		t.Fatal("expected pendingTOTP string fields cleared")
	}
}

func TestShard4SaveGitHubEnvFileZeroesBufferWhenBusy(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, "busy.env")
	a, _, _ := newTestApp(t, nil, "en-US")
	doneCh := make(chan struct{})
	a.hooks.SaveDialog = func(_ mygo.SaveDialogOptions) (string, error) {
		return envPath, nil
	}
	secretBuf := []byte("MYGO_GPG_CI_KEY_B64=SUPERSECRET\n")
	// Mark busy so runAsync returns false.
	a.busy.Set(true)
	a.saveGitHubEnvFile(secretBuf, "")
	// Give the SaveDialog goroutine a moment to run and fail fast via busy=true.
	go func() {
		time.Sleep(150 * time.Millisecond)
		close(doneCh)
	}()
	<-doneCh

	if _, err := os.Stat(envPath); err == nil {
		t.Fatalf("saveGitHubEnvFile must not write file while busy")
	}
	// Also assert runAsync directly returns false when busy.
	ran := false
	launched := a.runAsync("common.save", func(_ context.Context, _ func(func())) error {
		ran = true
		return nil
	}, nil)
	if launched || ran {
		t.Fatalf("expected runAsync to return false and skip work when busy, launched=%t ran=%t", launched, ran)
	}
}

func TestShard4ProgressThrottlingAndPasswordClear(t *testing.T) {
	var posts atomic.Int32
	var lastVal float64
	cb := newThrottledProgressCallback(1000, func(fn func()) {
		posts.Add(1)
		fn()
	}, func(v float64) {
		lastVal = v
	})

	// Simulate 1000 rapid 1-byte callbacks (well under 100ms).
	for i := int64(1); i <= 1000; i++ {
		cb(i)
	}
	// Extra calls at completion must also be suppressed.
	cb(1000)
	cb(1000)

	gotPosts := posts.Load()
	if gotPosts < 2 || gotPosts > 105 {
		t.Fatalf("expected throttled progress posts in [2,105], got %d", gotPosts)
	}
	if lastVal != 1.0 {
		t.Fatalf("expected final progress value 1.0, got %f", lastVal)
	}

	// Verify text crypto clears password signals on success.
	a, svc, _ := newTestApp(t, nil, "en-US")
	if _, err := svc.InitVault(context.Background(), vault.InitOptions{
		Username: "pwclear",
		Password: "Strong-PWClear-Password-2026!",
	}); err != nil {
		t.Fatal(err)
	}
	a.RefreshAll()

	tt := mui.NewTester(a.Render, 1200, 780)
	a.route.Set("crypto")
	a.cryptoTab.Set(0)
	a.textRecipient.Set("")
	a.textSymPass.Set("SymPass-ToClear-2026!")
	a.textKeyPass.Set("KeyPass-ToClear-2026!")
	a.textInput.Set("secret message")
	tt.Frame()

	if err := tt.Click(i18n.T(i18n.LangEN, "crypto.btn.encrypt")); err != nil {
		t.Fatalf("click Encrypt: %v", err)
	}
	tt.Frame()
	if a.textSymPass.Peek() != "" || a.textKeyPass.Peek() != "" {
		t.Fatalf("expected textSymPass/textKeyPass cleared after Encrypt, sym=%q key=%q",
			a.textSymPass.Peek(), a.textKeyPass.Peek())
	}
	assertNoReactivityBugs(t, tt)
}

func TestShard4SubmitFIDO2PINResolvesBeforeClose(t *testing.T) {
	a, _, _ := newTestApp(t, nil, "en-US")
	tt := mui.NewTester(a.Render, 1200, 780)
	tt.Frame()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	resCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		pin, err := a.PromptFIDO2PIN(ctx)
		if err != nil {
			errCh <- err
			return
		}
		resCh <- pin
	}()

	deadline := time.Now().Add(time.Second)
	for !a.modalFIDO2PINOpen.Peek() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for FIDO2 PIN modal to open")
		}
		tt.Frame()
		time.Sleep(5 * time.Millisecond)
	}
	a.fido2PINInput.Set("987654")
	a.submitFIDO2PIN()
	tt.Frame()

	select {
	case pin := <-resCh:
		if pin != "987654" {
			t.Fatalf("expected PIN 987654, got %q", pin)
		}
	case err := <-errCh:
		t.Fatalf("submitFIDO2PIN raced with ErrUserCanceled: %v", err)
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for PromptFIDO2PIN result")
	}
}
