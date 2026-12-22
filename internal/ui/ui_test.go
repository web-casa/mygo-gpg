package ui

import (
	"bytes"
	"context"
	"errors"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	mui "github.com/egoist/mygo/ui"
	"github.com/pquerna/otp/totp"
	"github.com/web-casa/mygo-gpg/internal/app"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/i18n"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

type fakeClipboard struct {
	mu             sync.Mutex
	text           string
	concealedCount int
	clearCount     int
}

func (f *fakeClipboard) WriteConcealed(text string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.text = text
	f.concealedCount++
	return nil
}

func (f *fakeClipboard) ReadText() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.text
}

func (f *fakeClipboard) Clear() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.text = ""
	f.clearCount++
}

func (f *fakeClipboard) SetExternal(text string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.text = text
}

func newTestApp(t *testing.T, reg *hwunlock.Registry, locale string) (*App, *app.Service, *fakeClipboard) {
	t.Helper()
	svc, err := app.NewService(t.TempDir(), reg)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	cb := &fakeClipboard{}
	a := NewApp(svc, PlatformHooks{
		Clipboard:        cb,
		InitialLocale:    locale,
		SyncAsyncForTest: true,
	})
	return a, svc, cb
}

func assertNoReactivityBugs(t *testing.T, tt *mui.Tester) {
	t.Helper()
	if u := tt.Untracked(); len(u) > 0 {
		t.Errorf("untracked reactive reads detected:\n%s", strings.Join(u, "\n"))
	}
	if w := tt.OwnedWrites(); len(w) > 0 {
		t.Errorf("owned signal writes inside view/effect/binding detected:\n%s", strings.Join(w, "\n"))
	}
	if se := tt.StaticEffects(); len(se) > 0 {
		t.Errorf("static effects reading no signals detected:\n%s", strings.Join(se, "\n"))
	}
}

func TestBuildTrayIconPNG(t *testing.T) {
	raw := BuildTrayIconPNG()
	if len(raw) == 0 {
		t.Fatal("BuildTrayIconPNG returned empty bytes")
	}
	img, err := png.Decode(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("decode tray PNG: %v", err)
	}
	b := img.Bounds()
	if b.Dx() != 32 || b.Dy() != 32 {
		t.Fatalf("unexpected tray icon size: %dx%d", b.Dx(), b.Dy())
	}
}

func TestSecureClipboardConcealedAndHashGuardedAutoClear(t *testing.T) {
	a, _, cb := newTestApp(t, nil, "en-US")
	tt := mui.NewTester(a.Render, 1180, 760)
	tt.Frame()

	a.CopyConcealed("SUPER-SECRET-RECOVERY-KEY-1234")
	tt.Frame()

	if cb.concealedCount != 1 {
		t.Fatalf("expected 1 concealed clipboard write, got %d", cb.concealedCount)
	}
	if got := cb.ReadText(); got != "SUPER-SECRET-RECOVERY-KEY-1234" {
		t.Fatalf("clipboard text mismatch: %q", got)
	}
	if rem := a.clip.Remaining().Peek(); rem != 30 {
		t.Fatalf("expected 30s countdown, got %d", rem)
	}

	tt.Advance(15 * time.Second)
	if cb.ReadText() == "" || cb.clearCount != 0 {
		t.Fatalf("clipboard cleared too early at 15s: clearCount=%d", cb.clearCount)
	}

	tt.Advance(16 * time.Second)
	if cb.clearCount != 1 || cb.ReadText() != "" || a.clip.Remaining().Peek() != 0 {
		t.Fatalf("expected clipboard auto-cleared after 30s; clearCount=%d text=%q", cb.clearCount, cb.ReadText())
	}

	// Copy sensitive secret, then user copies newer non-sensitive text -> timer MUST NOT wipe it!
	a.CopyConcealed("ANOTHER-SECRET-9999")
	tt.Frame()
	cb.SetExternal("user-copied-normal-url")
	tt.Advance(35 * time.Second)
	if cb.clearCount != 1 || cb.ReadText() != "user-copied-normal-url" {
		t.Fatalf("clipboard clear wiped user's newer content! clearCount=%d text=%q", cb.clearCount, cb.ReadText())
	}

	assertNoReactivityBugs(t, tt)
}

func TestFullInteractiveDesktopFlowHeadless(t *testing.T) {
	a, svc, cb := newTestApp(t, nil, "en-US")
	tt := mui.NewTester(a.Render, 1200, 780)
	tt.Frame()

	if !tt.HasText("Welcome to mygo-gpg") {
		t.Fatalf("expected welcome screen, got texts: %v", tt.Texts())
	}

	if err := tt.Click("Initialize Vault"); err != nil {
		t.Fatalf("click Initialize Vault: %v", err)
	}
	if err := tt.Click("Master Password (12+ chars recommended)"); err != nil {
		t.Fatalf("click password1: %v", err)
	}
	tt.Type("Correct-Horse-Battery-99!")
	if err := tt.Click("Confirm Master Password"); err != nil {
		t.Fatalf("click password2: %v", err)
	}
	tt.Type("Correct-Horse-Battery-99!")
	if err := tt.Click("Create Vault"); err != nil {
		t.Fatalf("click Create Vault: %v", err)
	}
	tt.Frame()

	initRes := a.initResult.Peek()
	if initRes == nil || initRes.TOTPSecret == "" || len(initRes.RecoveryCodes) != 8 {
		t.Fatalf("expected init result with TOTP + 8 recovery codes, got %+v", initRes)
	}
	totpSecret := initRes.TOTPSecret
	if a.initQRBitmap.Peek() == nil {
		t.Fatal("expected decoded TOTP QR bitmap in init wizard")
	}

	if err := tt.Click(i18n.T(i18n.LangEN, "modal.init.ack_saved")); err != nil {
		t.Fatalf("click ack checkbox: %v", err)
	}
	tt.Frame()
	if err := tt.Click("Done"); err != nil {
		t.Fatalf("click Done: %v", err)
	}
	tt.Frame()

	if !tt.HasText("Managed Keys") || len(a.keys.Peek()) != 1 {
		t.Fatalf("expected unlocked dashboard with 1 key")
	}

	if err := tt.Click("Keyring"); err != nil {
		t.Fatalf("click Keyring: %v", err)
	}
	tt.Frame()
	if err := tt.Click("Copy"); err != nil {
		t.Fatalf("click Copy fingerprint: %v", err)
	}
	if cb.ReadText() != a.keys.Peek()[0].Fingerprint {
		t.Fatalf("expected fingerprint on clipboard, got %q", cb.ReadText())
	}

	// Text Clearsign -> Verify Valid -> Tamper -> Verify Invalid!
	if err := tt.Click("Text & File Crypto"); err != nil {
		t.Fatalf("click Text & File Crypto: %v", err)
	}
	tt.Frame()
	a.textInput.Set("Hello MyGo GPG Native GPU UI!")
	tt.Frame()

	if err := tt.Click("Clearsign"); err != nil {
		t.Fatalf("click Clearsign: %v", err)
	}
	tt.Frame()
	signed := a.textOutput.Peek()
	if !strings.Contains(signed, "-----BEGIN PGP SIGNED MESSAGE-----") {
		t.Fatalf("expected clearsigned output, got: %q", signed)
	}

	if err := tt.Click("Move Output to Input"); err != nil {
		t.Fatalf("click Swap: %v", err)
	}
	if err := tt.Click("Verify"); err != nil {
		t.Fatalf("click Verify: %v", err)
	}
	tt.Frame()
	if a.textVerifyKind.Peek() != verifyValid {
		t.Fatalf("expected valid clearsign verification, kind=%v status=%q", a.textVerifyKind.Peek(), a.textVerifyStatus.Peek())
	}

	// Tamper clearsigned body and verify MUST show verifyInvalid + "INVALID", NEVER "Valid"!
	tampered := strings.Replace(signed, "Native GPU UI", "TAMPERED BODY", 1)
	a.textInput.Set(tampered)
	tt.Frame()
	if err := tt.Click("Verify"); err != nil {
		t.Fatalf("click Verify tampered: %v", err)
	}
	tt.Frame()
	if a.textVerifyKind.Peek() != verifyInvalid || strings.Contains(a.textVerifyStatus.Peek(), "Valid Signature") {
		t.Fatalf("tampered signature must report verifyInvalid, got kind=%v status=%q", a.textVerifyKind.Peek(), a.textVerifyStatus.Peek())
	}

	// Command Palette + Language hot-switch updates palette AND delete confirm dialogs!
	tt.Key(mui.Cmd, mui.KeyK)
	tt.Frame()
	if !a.pal.Open.Peek() {
		t.Fatal("expected Cmd+K to open command palette")
	}
	tt.Type("Audit")
	tt.Key(0, mui.KeyEnter)
	tt.Frame()
	if a.route.Peek() != "audit" {
		t.Fatalf("expected command palette to navigate to audit, got %q", a.route.Peek())
	}

	if err := tt.Click("中文"); err != nil {
		t.Fatalf("click language toggle: %v", err)
	}
	tt.Frame()
	if a.lang.Peek() != i18n.LangZH || a.pal.Label != "命令面板" {
		t.Fatalf("expected zh-CN language and updated palette label, got lang=%q label=%q", a.lang.Peek(), a.pal.Label)
	}

	// Open Delete Key confirm dialog after switching to Chinese -> buttons MUST be Chinese!
	a.alertDeleteKeyFpr.Set(a.keys.Peek()[0].Fingerprint)
	a.alertDeleteKeyOpen.Set(true)
	tt.Frame()
	if !tt.HasText("确认删除密钥？") || !tt.HasText("取消") || !tt.HasText("删除") {
		t.Fatalf("delete confirm dialog must reflect zh-CN after language hot-switch, texts=%v", tt.Texts())
	}

	// Lock vault -> must close open modals, wipe RAM rootKey, scrub text buffers & clipboard!
	a.LockNow()
	tt.Frame()
	if a.alertDeleteKeyOpen.Peek() {
		t.Fatal("LockNow must close open dialogs")
	}
	if svc.HasRootKeyInMemory() {
		t.Fatal("rootKey must be wiped from memory after Lock")
	}
	if a.textInput.Peek() != "" || a.textOutput.Peek() != "" || cb.ReadText() != "" {
		t.Fatal("crypto buffers and owned clipboard must be scrubbed on Lock")
	}

	// Re-unlock via password + TOTP code.
	code, err := totp.GenerateCode(totpSecret, time.Now().UTC())
	if err != nil {
		t.Fatalf("totp.GenerateCode: %v", err)
	}
	a.unlockPass.Set("Correct-Horse-Battery-99!")
	a.unlockCode.Set(code)
	tt.Frame()
	if err := tt.Click("解锁保险库"); err != nil {
		t.Fatalf("click Unlock Vault: %v", err)
	}
	tt.Frame()
	if st := a.status.Peek(); st == nil || !st.Unlocked {
		t.Fatalf("expected vault unlocked after valid password+TOTP, err=%q", a.unlockError.Peek())
	}

	assertNoReactivityBugs(t, tt)
}

func TestHighSecurityPerOpZeroRAMRootKeyAndAutoLockTimer(t *testing.T) {
	reg := hwunlock.NewRegistry()
	mockHW := hwunlock.NewMockProvider(hwunlock.TrustTierHardware)
	reg.Register(mockHW)

	a, svc, _ := newTestApp(t, reg, "en-US")
	if _, err := svc.InitVault(context.Background(), vault.InitOptions{
		Username: "secadmin",
		Password: "Ultra-Strong-Password-2026!",
	}); err != nil {
		t.Fatalf("InitVault: %v", err)
	}

	ctx := context.Background()
	if _, err := svc.EnrollHardwareSlot(ctx, hwunlock.SlotKindMockHardware, "Mock Secure Enclave"); err != nil {
		t.Fatalf("EnrollHardwareSlot: %v", err)
	}
	cfg := vault.DefaultSettings()
	cfg.HighSecurityPerOp = true
	cfg.AutoLockMinutes = 1
	if _, err := svc.UpdateSettings(ctx, cfg); err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}
	svc.Lock()
	a.RefreshAll()

	tt := mui.NewTester(a.Render, 1200, 780)
	tt.Frame()

	a.unlockPass.Set("leftover-typed-password")
	a.unlockShowPass.Set(true)
	if err := tt.Click("Unlock with Biometrics / Passkey"); err != nil {
		t.Fatalf("click hardware unlock: %v", err)
	}
	tt.Frame()

	if a.unlockPass.Peek() != "" || a.unlockShowPass.Peek() {
		t.Fatal("hardware unlock must scrub typed password and reset show-password toggle")
	}
	st := a.status.Peek()
	if st == nil || !st.Unlocked || !st.HighSecurityPerOp || svc.HasRootKeyInMemory() {
		t.Fatalf("expected High-Security unlocked status with zero RAM rootKey, got %+v", st)
	}

	tt.Advance(65 * time.Second)
	if st := a.status.Peek(); st != nil && st.Unlocked {
		t.Fatal("expected vault to auto-lock after 1 minute virtual clock advance")
	}

	assertNoReactivityBugs(t, tt)
}

func TestRealAsyncStaleResultDroppedAfterLockAndProfileSwitch(t *testing.T) {
	svc, err := app.NewService(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	if _, err := svc.InitVault(context.Background(), vault.InitOptions{
		Username: "raceuser",
		Password: "Race-Test-Password-2026!",
	}); err != nil {
		t.Fatalf("InitVault: %v", err)
	}
	prof2, err := svc.CreateProfile("Work Vault", "shield", "#2563eb", false)
	if err != nil {
		t.Fatalf("CreateProfile: %v", err)
	}

	cb := &fakeClipboard{}
	// Real goroutine async mode (SyncAsyncForTest: false)!
	a := NewApp(svc, PlatformHooks{
		Clipboard:        cb,
		InitialLocale:    "en-US",
		SyncAsyncForTest: false,
	})
	tt := mui.NewTester(a.Render, 1180, 760)
	tt.Frame()

	started := make(chan struct{})
	release := make(chan struct{})
	done := make(chan struct{})

	a.runAsync("crypto.btn.decrypt", func(_ context.Context, post func(func())) error {
		close(started)
		<-release
		// Simulate an op that ignores ctx cancellation and tries to post stale plaintext!
		post(func() { a.textOutput.Set("STALE-SECRET-PLAINTEXT-MUST-NOT-APPEAR") })
		close(done)
		return nil
	}, func(_ error) {
		a.textOutput.Set("STALE-ONDONE-MUST-NOT-RUN")
	})

	<-started
	// Lock while the async goroutine is still in flight!
	a.LockNow()
	close(release)
	<-done
	// Drain posted UI callbacks.
	tt.Frame()
	tt.Frame()

	if got := a.textOutput.Peek(); got != "" {
		t.Fatalf("stale async callback leaked plaintext after LockNow: %q", got)
	}

	// Now verify SwitchProfile scrubs sensitive UI fields and owned clipboard!
	a.textOutput.Set("PROFILE-1-PLAINTEXT")
	a.CopyConcealed("PROFILE-1-CLIPBOARD-SECRET")
	a.modalExportPrivOpen.Set(true)
	if err := a.SwitchProfile(prof2.ID); err != nil {
		t.Fatalf("SwitchProfile: %v", err)
	}
	tt.Frame()
	if a.textOutput.Peek() != "" || cb.ReadText() != "" || a.modalExportPrivOpen.Peek() {
		t.Fatalf("SwitchProfile failed to scrub state: text=%q clip=%q modal=%t",
			a.textOutput.Peek(), cb.ReadText(), a.modalExportPrivOpen.Peek())
	}

	assertNoReactivityBugs(t, tt)
}

func TestSingleFileRequireValidSigAndSettingsValidation(t *testing.T) {
	a, svc, _ := newTestApp(t, nil, "en-US")
	if _, err := svc.InitVault(context.Background(), vault.InitOptions{
		Username: "siguser",
		Password: "Sig-Test-Password-2026!",
	}); err != nil {
		t.Fatalf("InitVault: %v", err)
	}
	if _, err := svc.GenerateKey(context.Background(), pgp.GenerateOptions{
		Name:   "Sig Tester",
		Email:  "sig@example.com",
		Preset: pgp.PresetEd25519,
	}, true); err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	a.RefreshAll()

	tt := mui.NewTester(a.Render, 1200, 780)
	tt.Frame()

	// 1. Encrypt an UNSIGNED file symmetrically, then decrypt with fileRequireSig=true -> MUST FAIL CLOSED and leave no output file!
	dir := t.TempDir()
	plainPath := filepath.Join(dir, "secret.txt")
	encPath := filepath.Join(dir, "secret.txt.gpg")
	decPath := filepath.Join(dir, "secret.dec.txt")
	if err := os.WriteFile(plainPath, []byte("top-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.EncryptFile(context.Background(), plainPath, encPath, app.EncryptRequest{
		SymmetricPassphrase: "file-sym-pass",
	}, nil); err != nil {
		t.Fatalf("EncryptFile: %v", err)
	}

	a.fileInputPath.Set(encPath)
	a.fileOutputPath.Set(decPath)
	a.textSymPass.Set("file-sym-pass")
	a.fileRequireSig.Set(true)
	a.doDecryptFileOrDir()
	tt.Frame()

	if _, err := os.Stat(decPath); !os.IsNotExist(err) {
		t.Fatalf("unsigned decrypted file must NEVER be committed when fileRequireSig=true, stat err=%v", err)
	}

	// 2. Settings numeric validation: invalid "abc" must NOT silently save AutoLockMinutes=0!
	a.setAutoLockMin.Set("abc")
	a.saveVaultSettings()
	tt.Frame()
	if a.settingsErr.Peek() == "" {
		t.Fatal("expected validation error for non-numeric AutoLockMinutes")
	}
	st, err := svc.Status()
	if err != nil || st.Index.Settings.AutoLockMinutes == 0 {
		t.Fatalf("invalid AutoLockMinutes must NOT disable auto-lock! got %+v", st.Index.Settings)
	}

	assertNoReactivityBugs(t, tt)
}

func TestDragAndDropFilesIntoCryptoAndRPMViews(t *testing.T) {
	a, svc, _ := newTestApp(t, nil, "en-US")
	if _, err := svc.InitVault(context.Background(), vault.InitOptions{
		Username: "dropuser",
		Password: "Drop-Test-Password-2026!",
	}); err != nil {
		t.Fatalf("InitVault: %v", err)
	}
	a.RefreshAll()

	tt := mui.NewTester(a.Render, 1200, 780)
	tt.Frame()

	if err := tt.Click("Text & File Crypto"); err != nil {
		t.Fatalf("click crypto: %v", err)
	}
	if err := tt.Click("Files & Directories"); err != nil {
		t.Fatalf("click Files tab: %v", err)
	}
	tt.Frame()
	box, ok := tt.Find("Drop a file or folder here")
	if !ok {
		t.Fatal("file drop zone not found")
	}
	tt.DropFiles(mui.Point{X: box.X + box.W/2, Y: box.Y + box.H/2}, "/tmp/release-archive.tar.gz")
	if got := a.fileInputPath.Peek(); got != "/tmp/release-archive.tar.gz" {
		t.Fatalf("expected dropped file path in input, got %q", got)
	}

	if err := tt.Click("RPM & DEB/APT"); err != nil {
		t.Fatalf("click packages: %v", err)
	}
	tt.Frame()
	rpmBox, ok := tt.Find("Drop one or more .rpm packages here")
	if !ok {
		t.Fatal("RPM drop zone not found")
	}
	tt.DropFiles(mui.Point{X: rpmBox.X + rpmBox.W/2, Y: rpmBox.Y + rpmBox.H/2}, "/tmp/a-1.0.x86_64.rpm", "/tmp/b-2.0.noarch.rpm", "/tmp/ignored.txt")
	if got := a.rpmFiles.Peek(); len(got) != 2 {
		t.Fatalf("expected 2 .rpm files queued (ignoring .txt), got %v", got)
	}

	assertNoReactivityBugs(t, tt)
}

func TestPromptFIDO2PINSubmitAndCancel(t *testing.T) {
	a, _, _ := newTestApp(t, nil, "en-US")
	tt := mui.NewTester(a.Render, 1200, 780)
	tt.Frame()

	type pinRes struct {
		pin string
		err error
	}
	waitOpen := func(want bool) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			tt.Frame()
			if a.modalFIDO2PINOpen.Peek() == want {
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for modalFIDO2PINOpen=%t", want)
	}
	recv := func(ch <-chan pinRes) pinRes {
		t.Helper()
		select {
		case r := <-ch:
			return r
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for PromptFIDO2PIN result")
			return pinRes{}
		}
	}

	// 1. Successful submit + concurrent prompt rejection + input scrubbed.
	ch := make(chan pinRes, 1)
	go func() {
		pin, err := a.PromptFIDO2PIN(context.Background())
		ch <- pinRes{pin: pin, err: err}
	}()
	waitOpen(true)

	if _, err := a.PromptFIDO2PIN(context.Background()); err == nil {
		t.Fatal("expected concurrent PromptFIDO2PIN call to be rejected")
	}

	if err := tt.Click("FIDO2 PIN"); err != nil {
		t.Fatalf("click FIDO2 PIN input: %v", err)
	}
	tt.Type("654321")
	tt.Frame()
	if err := tt.Click("Submit PIN"); err != nil {
		t.Fatalf("click Submit PIN: %v", err)
	}
	tt.Frame()

	if r := recv(ch); r.err != nil || r.pin != "654321" {
		t.Fatalf("expected submitted PIN 654321, got pin=%q err=%v", r.pin, r.err)
	}
	if a.fido2PINInput.Peek() != "" || a.modalFIDO2PINOpen.Peek() {
		t.Fatalf("PIN input must be scrubbed and modal closed after submit: input=%q open=%t",
			a.fido2PINInput.Peek(), a.modalFIDO2PINOpen.Peek())
	}

	// 2. Cancel button returns ErrUserCanceled and scrubs input.
	ch2 := make(chan pinRes, 1)
	go func() {
		pin, err := a.PromptFIDO2PIN(context.Background())
		ch2 <- pinRes{pin: pin, err: err}
	}()
	waitOpen(true)
	a.fido2PINInput.Set("999999")
	tt.Frame()
	if err := tt.Click("Cancel"); err != nil {
		t.Fatalf("click Cancel: %v", err)
	}
	tt.Frame()
	if r := recv(ch2); !errors.Is(r.err, hwunlock.ErrUserCanceled) || r.pin != "" {
		t.Fatalf("expected ErrUserCanceled on Cancel, got pin=%q err=%v", r.pin, r.err)
	}
	if a.fido2PINInput.Peek() != "" {
		t.Fatalf("PIN input must be scrubbed after Cancel, got %q", a.fido2PINInput.Peek())
	}

	// 3. Escape key dismissal returns ErrUserCanceled and scrubs input.
	ch3 := make(chan pinRes, 1)
	go func() {
		pin, err := a.PromptFIDO2PIN(context.Background())
		ch3 <- pinRes{pin: pin, err: err}
	}()
	waitOpen(true)
	a.fido2PINInput.Set("888888")
	tt.Frame()
	tt.Key(0, mui.KeyEscape)
	tt.Frame()
	if r := recv(ch3); !errors.Is(r.err, hwunlock.ErrUserCanceled) || r.pin != "" {
		t.Fatalf("expected ErrUserCanceled on Escape, got pin=%q err=%v", r.pin, r.err)
	}
	if a.fido2PINInput.Peek() != "" {
		t.Fatalf("PIN input must be scrubbed after Escape, got %q", a.fido2PINInput.Peek())
	}

	// 4. Context cancellation returns context.Canceled and closes modal.
	ctx, cancel := context.WithCancel(context.Background())
	ch4 := make(chan pinRes, 1)
	go func() {
		pin, err := a.PromptFIDO2PIN(ctx)
		ch4 <- pinRes{pin: pin, err: err}
	}()
	waitOpen(true)
	a.fido2PINInput.Set("777777")
	cancel()
	if r := recv(ch4); !errors.Is(r.err, context.Canceled) || r.pin != "" {
		t.Fatalf("expected context.Canceled, got pin=%q err=%v", r.pin, r.err)
	}
	waitOpen(false)
	if a.fido2PINInput.Peek() != "" {
		t.Fatalf("PIN input must be scrubbed after ctx cancel, got %q", a.fido2PINInput.Peek())
	}

	// 5. LockNow cancels pending PIN prompt cleanly with ErrUserCanceled.
	ch5 := make(chan pinRes, 1)
	go func() {
		pin, err := a.PromptFIDO2PIN(context.Background())
		ch5 <- pinRes{pin: pin, err: err}
	}()
	waitOpen(true)
	a.LockNow()
	tt.Frame()
	if r := recv(ch5); !errors.Is(r.err, hwunlock.ErrUserCanceled) || r.pin != "" {
		t.Fatalf("expected ErrUserCanceled on LockNow, got pin=%q err=%v", r.pin, r.err)
	}

	assertNoReactivityBugs(t, tt)
}

func TestVisualAndBackupForceRegressions(t *testing.T) {
	a, svc, _ := newTestApp(t, nil, "en-US")
	tt := mui.NewTester(a.Render, 1180, 760)
	tt.Frame()

	// Empty data-dir shows Default placeholder instead of blank profile select.
	if !tt.HasText("Default") {
		t.Fatalf("expected Default placeholder on empty data-dir, texts=%v", tt.Texts())
	}
	if a.pal.Height < 360 {
		t.Fatalf("command palette height too small for 7 commands: %v", a.pal.Height)
	}

	// Welcome dual-card bottom button Y parity in EN.
	b1, ok1 := tt.Find("Initialize Vault")
	b2, ok2 := tt.Find("Migrate .gpgvault")
	if !ok1 || !ok2 {
		t.Fatalf("welcome buttons not found: ok1=%t ok2=%t", ok1, ok2)
	}
	if b1.Y+b1.H != b2.Y+b2.H || b1.Y != b2.Y {
		t.Fatalf("EN welcome card buttons misaligned: b1=%+v b2=%+v", b1, b2)
	}

	// Check ZH welcome card parity & Default placeholder.
	a.SetLanguage(i18n.LangZH)
	tt.Frame()
	if !tt.HasText("默认配置") {
		t.Fatalf("expected 默认配置 placeholder on empty data-dir in zh-CN, texts=%v", tt.Texts())
	}
	zb1, zok1 := tt.Find("开始初始化")
	zb2, zok2 := tt.Find("导入旧版备份")
	if !zok1 || !zok2 {
		t.Fatalf("ZH welcome buttons not found: ok1=%t ok2=%t", zok1, zok2)
	}
	if zb1.Y+zb1.H != zb2.Y+zb2.H || zb1.Y != zb2.Y {
		t.Fatalf("ZH welcome card buttons misaligned: zb1=%+v zb2=%+v", zb1, zb2)
	}

	// Initialize vault, lock it, and verify locked card secondary buttons are stacked without overflow.
	a.SetLanguage(i18n.LangEN)
	if _, err := svc.InitVault(context.Background(), vault.InitOptions{
		Username: "uivault",
		Password: "Strong-UI-Password-2026!",
	}); err != nil {
		t.Fatalf("InitVault: %v", err)
	}
	svc.Lock()
	a.RefreshAll()
	tt.Frame()

	rBtn, rok := tt.Find("Use One-Time Recovery Code")
	oBtn, ook := tt.Find("Recover with Offline Recovery Key")
	if !rok || !ook {
		t.Fatalf("locked card recovery buttons not found: rok=%t ook=%t texts=%v", rok, ook, tt.Texts())
	}
	if oBtn.Y <= rBtn.Y {
		t.Fatalf("expected recovery buttons stacked vertically, got rBtn=%+v oBtn=%+v", rBtn, oBtn)
	}
	if rBtn.W != oBtn.W || rBtn.X != oBtn.X {
		t.Fatalf("expected stacked recovery buttons aligned full card width, got rBtn=%+v oBtn=%+v", rBtn, oBtn)
	}

	// Verify Backup restoreForceOverwrite default=false and resets on LockNow.
	if a.restoreForceOverwrite.Peek() {
		t.Fatal("restoreForceOverwrite must default to false")
	}
	a.restoreForceOverwrite.Set(true)
	a.LockNow()
	if a.restoreForceOverwrite.Peek() {
		t.Fatal("restoreForceOverwrite must reset to false on LockNow")
	}

	assertNoReactivityBugs(t, tt)
}
