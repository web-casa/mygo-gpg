package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	mui "github.com/egoist/mygo/ui"
	"github.com/web-casa/mygo-gpg/internal/i18n"
	"github.com/web-casa/mygo-gpg/internal/pgp"
)

func TestExportPrivateKeyModalPassphrasePolicy(t *testing.T) {
	a, _, _, keySum := initTestVaultWithEd25519(t, "en-US")
	tt := mui.NewTester(a.Render, 920, 620)
	a.route.Set("keys")
	a.selectedKeyFpr.Set(keySum.Fingerprint)
	a.modalExportPrivOpen.Set(true)
	tt.Frame()

	shortErr := i18n.T(i18n.LangEN, "modal.export_priv.err_pass_short")
	mismatchErr := i18n.T(i18n.LangEN, "modal.init.pass_mismatch")
	outPath := filepath.Join(t.TempDir(), "priv.asc")

	setField := func(label, val string) {
		if err := tt.Click(label); err != nil {
			t.Fatalf("click field %q: %v", label, err)
		}
		tt.Key(mui.Cmd, mui.KeyA)
		tt.Key(0, mui.KeyBackspace)
		if val != "" {
			tt.Type(val)
		}
	}

	setField(i18n.T(i18n.LangEN, "modal.export_priv.out_path"), outPath)

	// 1. Whitespace-only (>=12 spaces) rejected with inline error.
	setField(i18n.T(i18n.LangEN, "modal.export_priv.pass"), "            ")
	setField(i18n.T(i18n.LangEN, "modal.export_priv.pass2"), "            ")
	if err := tt.Click(i18n.T(i18n.LangEN, "modal.export_priv.submit")); err != nil {
		t.Fatalf("submit whitespace pass: %v", err)
	}
	tt.Frame()
	if !tt.HasText(shortErr) {
		t.Fatalf("expected inline short passphrase error for whitespace-only input, texts=%v", tt.Texts())
	}
	if !a.modalExportPrivOpen.Peek() {
		t.Fatal("modal must stay open for whitespace-only passphrase")
	}
	if _, err := os.Stat(outPath); !os.IsNotExist(err) {
		t.Fatalf("expected no output file for whitespace-only passphrase, err=%v", err)
	}

	// 2. Short (<12 chars) rejected with inline error.
	setField(i18n.T(i18n.LangEN, "modal.export_priv.pass"), "short123")
	setField(i18n.T(i18n.LangEN, "modal.export_priv.pass2"), "short123")
	if err := tt.Click(i18n.T(i18n.LangEN, "modal.export_priv.submit")); err != nil {
		t.Fatalf("submit short pass: %v", err)
	}
	tt.Frame()
	if !tt.HasText(shortErr) {
		t.Fatalf("expected inline short passphrase error for <12-char input, texts=%v", tt.Texts())
	}
	if _, err := os.Stat(outPath); !os.IsNotExist(err) {
		t.Fatalf("expected no output file for <12-char passphrase, err=%v", err)
	}

	// 3. Mismatch rejected with inline error.
	setField(i18n.T(i18n.LangEN, "modal.export_priv.pass"), "ValidExport#2026!")
	setField(i18n.T(i18n.LangEN, "modal.export_priv.pass2"), "OtherExport#2026!")
	if err := tt.Click(i18n.T(i18n.LangEN, "modal.export_priv.submit")); err != nil {
		t.Fatalf("submit mismatch pass: %v", err)
	}
	tt.Frame()
	if !tt.HasText(mismatchErr) {
		t.Fatalf("expected inline mismatch error, texts=%v", tt.Texts())
	}

	// 4. Valid >=12-char matching passphrase succeeds.
	setField(i18n.T(i18n.LangEN, "modal.export_priv.pass"), "ValidExport#2026!")
	setField(i18n.T(i18n.LangEN, "modal.export_priv.pass2"), "ValidExport#2026!")
	if err := tt.Click(i18n.T(i18n.LangEN, "modal.export_priv.submit")); err != nil {
		t.Fatalf("submit valid pass: %v", err)
	}
	tt.Frame()
	if a.modalExportPrivOpen.Peek() {
		t.Fatal("expected export private key modal to close after valid export")
	}
	if _, err := os.Stat(outPath); err != nil {
		t.Fatalf("expected exported private key file at %s: %v", outPath, err)
	}

	assertNoReactivityBugs(t, tt)
}

func TestClearExportGitHubSecretsClearsRepoSlug(t *testing.T) {
	a, _, _, _ := initTestVaultWithEd25519(t, "en-US")

	a.ghExportRepoSlug.Set("org/secret-repo")
	a.clearExportGitHubSecrets()
	if got := a.ghExportRepoSlug.Peek(); got != "" {
		t.Fatalf("clearExportGitHubSecrets must clear ghExportRepoSlug, got %q", got)
	}

	a.ghExportRepoSlug.Set("org/another-repo")
	a.openExportGitHubModal()
	if got := a.ghExportRepoSlug.Peek(); got != "" {
		t.Fatalf("openExportGitHubModal must clear ghExportRepoSlug, got %q", got)
	}
}

func TestWKDLookupModalClearsStaleResultAndShowsInlineError(t *testing.T) {
	a, _, _ := newTestApp(t, nil, "en-US")
	tt := mui.NewTester(a.Render, 960, 680)

	// Pre-populate stale lookup result.
	a.wkdResult.Set(&pgp.LookupResult{
		Source: pgp.SourceWKD,
		Summary: pgp.KeySummary{
			Fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567",
			UserID:      "Stale User <stale@example.com>",
			Algorithm:   "Ed25519",
		},
		Record: pgp.StoredKeyRecord{
			ArmoredMaterial: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nstale\n-----END PGP PUBLIC KEY BLOCK-----",
		},
	})
	a.modalWKDOpen.Set(true)
	tt.Frame()
	if !tt.HasText("Stale User <stale@example.com>") {
		t.Fatalf("expected stale result visible before failing lookup, texts=%v", tt.Texts())
	}

	// Trigger a failing lookup (invalid email).
	if err := tt.Click(i18n.T(i18n.LangEN, "modal.wkd.email")); err != nil {
		t.Fatalf("click email input: %v", err)
	}
	tt.Type("not-an-email")
	if err := tt.Click(i18n.T(i18n.LangEN, "modal.wkd.lookup")); err != nil {
		t.Fatalf("click lookup: %v", err)
	}
	tt.Frame()

	if a.wkdResult.Peek() != nil {
		t.Fatalf("expected stale wkdResult cleared on failed lookup, got %+v", a.wkdResult.Peek())
	}
	if tt.HasText("Stale User <stale@example.com>") {
		t.Fatal("stale user ID must not remain visible after failed lookup")
	}
	if tt.HasText(i18n.T(i18n.LangEN, "modal.wkd.import_untrusted")) {
		t.Fatal("import button must not remain visible after failed lookup")
	}
	if len(tt.Texts()) == 0 {
		t.Fatal("expected dialog texts present")
	}
	// Verify an inline error message is rendered (any non-empty text beyond static modal labels).
	foundErr := false
	for _, txt := range tt.Texts() {
		if strings.Contains(strings.ToLower(txt), "invalid") || strings.Contains(strings.ToLower(txt), "email") && txt != i18n.T(i18n.LangEN, "modal.wkd.email") && txt != i18n.T(i18n.LangEN, "modal.wkd.desc") {
			foundErr = true
			break
		}
	}
	if !foundErr {
		t.Fatalf("expected inline WKD lookup error in modal, texts=%v", tt.Texts())
	}

	assertNoReactivityBugs(t, tt)
}

func TestFormatRecoveryKitBytesSingleAllocation(t *testing.T) {
	out := formatRecoveryKitBytes(
		"Vault Recovery",
		"alice",
		"JBSWY3DPEHPK3PXP",
		"otpauth://totp/mygo-gpg:alice?secret=JBSWY3DPEHPK3PXP",
		"OFFLINE-KEY-1234",
		[]string{"CODE-0001", "CODE-0002"},
	)
	if len(out) == 0 {
		t.Fatal("expected non-empty recovery kit bytes")
	}
	if len(out) != cap(out) {
		t.Fatalf("expected exact single allocation (len == cap), got len=%d cap=%d", len(out), cap(out))
	}
	s := string(out)
	for _, want := range []string{
		"=== mygo-gpg Recovery Kit ===",
		"Type: Vault Recovery",
		"Username: alice",
		"TOTP Base32 Secret:\nJBSWY3DPEHPK3PXP",
		"TOTP Provisioning URL:\notpauth://totp/mygo-gpg:alice?secret=JBSWY3DPEHPK3PXP",
		"Offline Recovery Key:\nOFFLINE-KEY-1234",
		"One-Time Recovery Codes:\nCODE-0001\nCODE-0002\n",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("recovery kit missing %q\ngot:\n%s", want, s)
		}
	}
}
