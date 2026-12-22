package ui

import (
	"context"
	"strings"
	"testing"

	mui "github.com/egoist/mygo/ui"
	"github.com/web-casa/mygo-gpg/internal/i18n"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

func TestFormatFingerprintAndKeyIDForV4AndV6(t *testing.T) {
	v4 := "0123456789abcdef0123456789abcdef01234567"
	gotV4 := formatFingerprint(v4)
	if strings.Contains(gotV4, "\n") {
		t.Fatalf("v4 fingerprint must stay single line, got %q", gotV4)
	}
	if len(strings.Split(gotV4, " ")) != 10 {
		t.Fatalf("expected 10 groups of 4 hex for v4, got %q", gotV4)
	}
	if shortKeyID(v4) != "89ABCDEF01234567" {
		t.Fatalf("unexpected v4 shortKeyID: %q", shortKeyID(v4))
	}

	v6 := "00112233445566778899aabbccddeeff0123456789abcdef0123456789abcdef"
	gotV6 := formatFingerprint(v6)
	lines := strings.Split(gotV6, "\n")
	if len(lines) != 2 {
		t.Fatalf("v6 64-char fingerprint must format as 2 lines, got %q", gotV6)
	}
	for i, line := range lines {
		if len(strings.Split(line, " ")) != 8 {
			t.Fatalf("expected 8 groups on line %d, got %q", i, line)
		}
	}
	if shortKeyID(v6) != "0011223344556677" {
		t.Fatalf("expected RFC 9580 leftmost 16 hex for v6 shortKeyID, got %q", shortKeyID(v6))
	}

	// keyDisplayID prefers explicit KeySummary.KeyID.
	ks := pgp.KeySummary{KeyID: "AABBCCDDEEFF0011", Fingerprint: v6, KeyVersion: 6, PostQuantum: true}
	if keyDisplayID(ks) != "AABBCCDDEEFF0011" {
		t.Fatalf("expected keyDisplayID to prefer KeySummary.KeyID, got %q", keyDisplayID(ks))
	}
}

func TestRotateSubkeyPresetFilteringAndPackageV6Guard(t *testing.T) {
	v4Key := &pgp.KeySummary{KeyVersion: 4, Fingerprint: strings.Repeat("A", 40), Algorithm: "ed25519"}
	optsV4, initV4 := rotatePresetOptionsForKey(v4Key)
	if len(optsV4) != 3 || initV4 != string(pgp.PresetEd25519) {
		t.Fatalf("unexpected v4 rotate presets: opts=%v init=%s", optsV4, initV4)
	}

	v6Key := &pgp.KeySummary{KeyVersion: 6, PostQuantum: true, Fingerprint: strings.Repeat("B", 64), Algorithm: "mldsa65-ed25519"}
	optsV6, initV6 := rotatePresetOptionsForKey(v6Key)
	if len(optsV6) != 2 || optsV6[0] != string(pgp.PresetPQCHybrid) || optsV6[1] != string(pgp.PresetPQCHigh) || initV6 != string(pgp.PresetPQCHybrid) {
		t.Fatalf("unexpected v6 rotate presets: opts=%v init=%s", optsV6, initV6)
	}

	v6High := &pgp.KeySummary{KeyVersion: 6, PostQuantum: true, Fingerprint: strings.Repeat("C", 64), Algorithm: "mldsa87-ed448"}
	_, initHigh := rotatePresetOptionsForKey(v6High)
	if initHigh != string(pgp.PresetPQCHigh) {
		t.Fatalf("expected pqc-high initial preset for mldsa87-ed448 key, got %s", initHigh)
	}
}

func TestUIViewsRenderPQCBadgesGenerateModalPackageGuardAndIntentBanner(t *testing.T) {
	a, svc, _ := newTestApp(t, nil, "en-US")
	if _, err := svc.InitVault(context.Background(), vault.InitOptions{
		Username: "alice",
		Password: "StrongMasterPass#2026!",
	}); err != nil {
		t.Fatal(err)
	}
	v6Sum, err := svc.GenerateKey(context.Background(), pgp.GenerateOptions{
		Name:   "Alice PQC",
		Email:  "alice-pqc@example.com",
		Preset: pgp.PresetPQCHybrid,
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	a.RefreshAll()

	tt := mui.NewTester(a.Render, 1180, 760)
	tt.Frame()

	// 1. Keyring view shows v6 + PQC badges and 2-line 64-char fingerprint.
	a.route.Set("keys")
	a.selectedKeyFpr.Set(v6Sum.Fingerprint)
	tt.Frame()
	if !tt.HasText("v6") || !tt.HasText("PQC") {
		t.Fatal("expected Keyring view to show 'v6' and 'PQC' badges")
	}
	if !tt.HasText(formatFingerprint(v6Sum.Fingerprint)) {
		t.Fatal("expected Keyring view to render formatted 2-line 64-char v6 fingerprint")
	}
	if !tt.HasText(i18n.T(i18n.LangEN, "keys.fingerprint_v6")) {
		t.Fatal("expected v6 fingerprint label")
	}

	// 2. Generate key modal opens with 5-preset selector and PQC info banner when selected.
	a.modalGenKeyOpen.Set(true)
	tt.Frame()
	if !tt.HasText(i18n.T(i18n.LangEN, "modal.genkey.preset")) {
		t.Fatal("expected algorithm preset label in generate modal")
	}
	a.modalGenKeyOpen.Set(false)
	tt.Frame()

	// 3. Rotate subkey modal opens cleanly for v6 key without crashing.
	a.modalRotateSubMode.Set("sign")
	tt.Frame()
	if !tt.HasText(i18n.T(i18n.LangEN, "modal.genkey.preset.pqc_hybrid")) {
		t.Fatal("expected rotate subkey modal to default to pqc-hybrid for v6 key")
	}
	a.modalRotateSubMode.Set("")
	tt.Frame()

	// 4. Packages view shows v6 guard banner & annotates signer dropdown with [v6 PQC ...].
	if !a.isSelectedSignerV6OrPQC("__default__") {
		t.Fatal("expected default v6 signing key to be detected by isSelectedSignerV6OrPQC")
	}
	if got := a.packageKeyDisplayName("__default__", "crypto.signer.none"); !strings.Contains(got, "[v6 PQC") {
		t.Fatalf("expected packageKeyDisplayName to contain [v6 PQC, got %q", got)
	}
	a.route.Set("packages")
	a.rpmFiles.Set([]string{"/tmp/demo.rpm"})
	tt.Frame()
	if !tt.HasText(i18n.T(i18n.LangEN, "pkg.v6_guard_warn")) {
		t.Fatal("expected RPM tab to show v6 guard warning banner")
	}
	if !a.isSelectedSignerV6OrPQC(a.rpmSigner.Get()) {
		t.Fatal("expected rpmSigner to resolve to v6 key")
	}
	// Switch to APT tab and verify warning banner is displayed there too.
	a.pkgTab.Set(1)
	tt.Frame()
	if !tt.HasText(i18n.T(i18n.LangEN, "pkg.v6_guard_warn")) {
		t.Fatal("expected APT tab to show v6 guard warning banner")
	}

	// 5. Intent banner renders honestly when opIntent is set.
	a.opIntent.Set(`Sign RPM "pkg-1.0.rpm" (sha256:0123456789abcdef…) [key …A1B2C3D4]`)
	tt.Frame()
	if !tt.HasText(`Sign RPM "pkg-1.0.rpm"`) || !tt.HasText(i18n.T(i18n.LangEN, "intent.banner_app_only_note")) {
		t.Fatal("expected opIntent banner and app-only notice to be visible")
	}
	assertNoReactivityBugs(t, tt)
}

func TestNewI18nKeysENZHParity(t *testing.T) {
	cats := i18n.Catalogs()
	en := cats[i18n.LangEN]
	zh := cats[i18n.LangZH]
	required := []string{
		"modal.genkey.preset.ed25519",
		"modal.genkey.preset.rsa3072",
		"modal.genkey.preset.rsa4096",
		"modal.genkey.preset.pqc_hybrid",
		"modal.genkey.preset.pqc_high",
		"modal.genkey.pqc_info",
		"keys.fingerprint_v6",
		"keys.badge.pqc",
		"pkg.v6_guard_warn",
		"pkg.signer_v6_suffix",
		"intent.banner_title",
		"intent.banner_app_only_note",
	}
	for _, k := range required {
		if en[k] == "" || zh[k] == "" {
			t.Fatalf("missing translation for %q: en=%q zh=%q", k, en[k], zh[k])
		}
	}
}
