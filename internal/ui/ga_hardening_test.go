package ui

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	mui "github.com/egoist/mygo/ui"
	"github.com/web-casa/mygo-gpg/internal/backup"
	"github.com/web-casa/mygo-gpg/internal/i18n"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

func TestGAP101BuildEncryptReqClearsDefaultSignerForSymmetricOnly(t *testing.T) {
	a, svc, _ := newTestApp(t, nil, "en-US")
	if _, err := svc.InitVault(context.Background(), vault.InitOptions{
		Username: "symui",
		Password: "StrongMasterPass#2026!",
	}); err != nil {
		t.Fatal(err)
	}
	keySum, err := svc.GenerateKey(context.Background(), pgp.GenerateOptions{
		Name:   "Sym UI",
		Email:  "symui@example.com",
		Preset: pgp.PresetEd25519,
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	a.RefreshAll()

	// Default dropdown is "__default__" pointing to keySum.
	if a.textSigner.Peek() != "__default__" {
		t.Fatalf("expected default textSigner=__default__, got %q", a.textSigner.Peek())
	}

	// Symmetric-only: no recipient, non-empty symmetric passphrase -> SignerKey MUST be empty!
	a.textRecipient.Set("")
	a.textSymPass.Set("SymmetricOnlyPass#2026!")
	req := a.buildEncryptReq(true)
	if req.SignerKey != "" {
		t.Fatalf("GA-P1-01: expected empty SignerKey for symmetric-only UI encryption, got %q", req.SignerKey)
	}
	ct, err := svc.EncryptText(context.Background(), "ui symmetric text", req)
	if err != nil {
		t.Fatalf("GA-P1-01: symmetric-only EncryptText from UI req failed: %v", err)
	}
	plain, _, err := svc.DecryptText(context.Background(), []byte(ct), "", "SymmetricOnlyPass#2026!")
	if err != nil || plain != "ui symmetric text" {
		t.Fatalf("symmetric-only decrypt mismatch: plain=%q err=%v", plain, err)
	}

	// Asymmetric (recipient set) -> SignerKey SHOULD remain populated.
	a.textRecipient.Set(keySum.Fingerprint)
	a.textSymPass.Set("")
	asymReq := a.buildEncryptReq(true)
	if asymReq.SignerKey != keySum.Fingerprint {
		t.Fatalf("expected SignerKey=%s for asymmetric encrypt, got %q", keySum.Fingerprint, asymReq.SignerKey)
	}

	// Recipient + symmetric passphrase -> SignerKey SHOULD remain populated (not symmetric-only).
	a.textSymPass.Set("CombinedPass#2026!")
	combReq := a.buildEncryptReq(true)
	if combReq.SignerKey != keySum.Fingerprint {
		t.Fatalf("expected SignerKey=%s when recipient is set, got %q", keySum.Fingerprint, combReq.SignerKey)
	}
}

func TestGAP202PackagesViewReactsToDefaultSigningKeySwitch(t *testing.T) {
	a, svc, _ := newTestApp(t, nil, "en-US")
	if _, err := svc.InitVault(context.Background(), vault.InitOptions{
		Username: "pkgreact",
		Password: "StrongMasterPass#2026!",
	}); err != nil {
		t.Fatal(err)
	}
	v4Sum, err := svc.GenerateKey(context.Background(), pgp.GenerateOptions{
		Name:   "V4 Signer",
		Email:  "v4@example.com",
		Preset: pgp.PresetEd25519,
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	v6Sum, err := svc.GenerateKey(context.Background(), pgp.GenerateOptions{
		Name:   "V6 Signer",
		Email:  "v6@example.com",
		Preset: pgp.PresetPQCHybrid,
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	a.RefreshAll()

	tt := mui.NewTester(a.Render, 1180, 760)
	a.route.Set("packages")
	a.pkgTab.Set(0)
	a.rpmFiles.Set([]string{"/tmp/example.rpm"})
	tt.Frame()

	warnText := i18n.T(i18n.LangEN, "pkg.v6_guard_warn")
	if tt.HasText(warnText) {
		t.Fatal("expected no v6 warning banner when defaultSigningKey is v4")
	}

	// Switch defaultSigningKey to v6 without modifying rpmSigner/aptSigner ("__default__").
	a.defaultSigningKey.Set(v6Sum.Fingerprint)
	tt.Frame()
	if !tt.HasText(warnText) {
		t.Fatal("GA-P2-02: expected RPM tab v6 warning banner to appear reactively when defaultSigningKey switches to v6")
	}
	// Check APT tab too.
	a.pkgTab.Set(1)
	tt.Frame()
	if !tt.HasText(warnText) {
		t.Fatal("GA-P2-02: expected APT tab v6 warning banner to appear reactively when defaultSigningKey switches to v6")
	}

	// Switch back to v4 -> warning banner must disappear reactively.
	a.defaultSigningKey.Set(v4Sum.Fingerprint)
	tt.Frame()
	if tt.HasText(warnText) {
		t.Fatal("GA-P2-02: expected APT tab v6 warning banner to clear reactively when defaultSigningKey switches back to v4")
	}
	a.pkgTab.Set(0)
	tt.Frame()
	if tt.HasText(warnText) {
		t.Fatal("GA-P2-02: expected RPM tab v6 warning banner to clear reactively when defaultSigningKey switches back to v4")
	}
	assertNoReactivityBugs(t, tt)
}

func TestGAP205ImportKeyModalRejectsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on Windows")
	}
	a, svc, _ := newTestApp(t, nil, "en-US")
	if _, err := svc.InitVault(context.Background(), vault.InitOptions{
		Username: "imp",
		Password: "StrongMasterPass#2026!",
	}); err != nil {
		t.Fatal(err)
	}
	a.RefreshAll()

	rec, _, err := pgp.GenerateKey(pgp.GenerateOptions{
		Name:   "Symlink Key",
		Email:  "symkey@example.com",
		Preset: pgp.PresetEd25519,
	})
	if err != nil {
		t.Fatal(err)
	}
	pubArmor, err := pgp.ExportPublicKey(*rec, true)
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	realKey := filepath.Join(tmp, "real.asc")
	symKey := filepath.Join(tmp, "evil-link.asc")
	if err := os.WriteFile(realKey, pubArmor, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realKey, symKey); err != nil {
		t.Fatal(err)
	}

	tt := mui.NewTester(a.Render, 1180, 760)
	a.route.Set("keys")
	a.modalImportKeyOpen.Set(true)
	tt.Frame()

	if err := tt.Click(i18n.T(i18n.LangEN, "modal.import.from_file")); err != nil {
		t.Fatalf("click import file input: %v", err)
	}
	tt.Type(symKey)
	tt.Frame()
	if err := tt.Click(i18n.T(i18n.LangEN, "modal.import.submit")); err != nil {
		t.Fatalf("click import submit: %v", err)
	}
	tt.Frame()

	if !a.modalImportKeyOpen.Peek() {
		t.Fatal("GA-P2-05: import modal must stay open when symlink file is rejected")
	}
	keys, _, err := svc.ListKeys()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 0 {
		t.Fatalf("GA-P2-05: symlink key MUST NOT be imported into vault, got %d keys", len(keys))
	}
	assertNoReactivityBugs(t, tt)
}

func TestGAP209CompactViewportScrollableModals(t *testing.T) {
	viewports := []struct {
		w, h float32
	}{
		{780, 560},
		{920, 620},
	}

	for _, vp := range viewports {
		t.Run(fmt.Sprintf("%.0fx%.0f", vp.w, vp.h), func(t *testing.T) {
			a, svc, _ := newTestApp(t, nil, "en-US")
			initRes, err := svc.InitVault(context.Background(), vault.InitOptions{
				Username: "compact",
				Password: "StrongMasterPass#2026!",
			})
			if err != nil {
				t.Fatal(err)
			}
			a.RefreshAll()

			tt := mui.NewTester(a.Render, vp.w, vp.h)
			tt.Frame()

			// 1. Init modal (form state).
			a.modalInitOpen.Set(true)
			tt.Frame()
			if !tt.HasText(i18n.T(i18n.LangEN, "modal.init.title")) {
				t.Fatalf("init modal title missing at %.0fx%.0f", vp.w, vp.h)
			}
			// Init modal (result state with QR bitmap & 8 recovery codes).
			a.initQRBitmap.Set(decodeTOTPQRBitmap(initRes.TOTPProvisionURL))
			a.initResult.Set(initRes)
			tt.Frame()
			if !tt.HasText(initRes.TOTPSecret) || !tt.HasText(initRes.OfflineRecoveryKey) {
				t.Fatalf("init modal result secrets missing at %.0fx%.0f", vp.w, vp.h)
			}
			if err := tt.Click(i18n.T(i18n.LangEN, "modal.init.ack_saved")); err != nil {
				t.Fatalf("init modal ack checkbox not clickable at %.0fx%.0f: %v", vp.w, vp.h, err)
			}
			tt.Frame()
			if err := tt.Click(i18n.T(i18n.LangEN, "common.done")); err != nil {
				t.Fatalf("init modal Done button not clickable at %.0fx%.0f: %v", vp.w, vp.h, err)
			}
			tt.Frame()

			// 2. Recovery output modal.
			a.recoveryOutTOTPSecret.Set(initRes.TOTPSecret)
			a.recoveryOutTOTPURL.Set(initRes.TOTPProvisionURL)
			a.recoveryOutTOTPBitmap.Set(decodeTOTPQRBitmap(initRes.TOTPProvisionURL))
			a.recoveryOutOffline.Set(initRes.OfflineRecoveryKey)
			a.recoveryOutCodes.Set(initRes.RecoveryCodes)
			a.modalRecoveryOutOpen.Set(true)
			tt.Frame()
			if !tt.HasText(initRes.OfflineRecoveryKey) || !tt.HasText(i18n.T(i18n.LangEN, "modal.init.done_title")) {
				t.Fatalf("recovery output modal missing content at %.0fx%.0f", vp.w, vp.h)
			}
			if err := tt.Click(i18n.T(i18n.LangEN, "common.done")); err != nil {
				t.Fatalf("recovery output modal Done button not clickable at %.0fx%.0f: %v", vp.w, vp.h, err)
			}
			tt.Frame()

			// 3. Migrate GPGTools modal (form & result states).
			a.modalMigrateOpen.Set(true)
			tt.Frame()
			if !tt.HasText(i18n.T(i18n.LangEN, "modal.migrate.title")) {
				t.Fatalf("migrate modal title missing at %.0fx%.0f", vp.w, vp.h)
			}
			a.migrateQRBitmap.Set(decodeTOTPQRBitmap(initRes.TOTPProvisionURL))
			a.migrateResult.Set(&backup.MigrateGPGToolsResult{
				Username:           "legacy",
				ImportedKeys:       2,
				SecretKeys:         1,
				NewTOTPSecret:      initRes.TOTPSecret,
				NewTOTPURL:         initRes.TOTPProvisionURL,
				NewOfflineKey:      initRes.OfflineRecoveryKey,
				NewRecoveryCodes:   initRes.RecoveryCodes,
				DroppedUnsafeFiles: []string{"gpg.conf", "gpg-agent.conf"},
			})
			tt.Frame()
			if !tt.HasText(initRes.OfflineRecoveryKey) || !tt.HasText("gpg.conf") {
				t.Fatalf("migrate modal result missing content at %.0fx%.0f", vp.w, vp.h)
			}
			if err := tt.Click(i18n.T(i18n.LangEN, "modal.init.ack_saved")); err != nil {
				t.Fatalf("migrate modal ack checkbox not clickable at %.0fx%.0f: %v", vp.w, vp.h, err)
			}
			tt.Frame()
			if err := tt.Click(i18n.T(i18n.LangEN, "common.done")); err != nil {
				t.Fatalf("migrate modal Done button not clickable at %.0fx%.0f: %v", vp.w, vp.h, err)
			}
			tt.Frame()

			assertNoReactivityBugs(t, tt)
		})
	}
}
