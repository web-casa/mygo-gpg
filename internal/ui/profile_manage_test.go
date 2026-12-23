package ui

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	mui "github.com/egoist/mygo/ui"
	"github.com/web-casa/mygo-gpg/internal/app"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/i18n"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

func TestProfileSidebarRenamePreFillErrorsAndDropdownUpdate(t *testing.T) {
	a, svc, _ := newTestApp(t, nil, "en-US")
	p1, err := svc.CreateProfile("Alpha Vault", "shield", "blue", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateProfile("Beta Vault", "shield", "green", false); err != nil {
		t.Fatal(err)
	}
	if err := svc.SelectProfile(p1.ID); err != nil {
		t.Fatal(err)
	}
	a.RefreshAll()

	tt := mui.NewTester(a.Render, 1080, 720)
	tt.Frame()

	// Verify sidebar dropdown currently shows "Alpha Vault".
	if !tt.HasText("Alpha Vault") {
		t.Fatalf("expected sidebar dropdown to show Alpha Vault, texts=%v", tt.Texts())
	}

	// Open Rename modal from sidebar action row.
	if err := tt.Click(i18n.T(i18n.LangEN, "sidebar.rename_profile")); err != nil {
		t.Fatalf("click sidebar rename: %v (texts=%v)", err, tt.Texts())
	}
	tt.Frame()
	if a.modalProfileMode.Peek() != "rename" || a.modalProfileInitName.Peek() != "Alpha Vault" {
		t.Fatalf("expected rename modal pre-filled with Alpha Vault; mode=%q init=%q",
			a.modalProfileMode.Peek(), a.modalProfileInitName.Peek())
	}
	if !tt.HasText("Alpha Vault") {
		t.Fatalf("expected rename modal input to display pre-filled Alpha Vault, texts=%v", tt.Texts())
	}

	// Clear name -> Save should display inline name_required error and stay open.
	if err := tt.Click(i18n.T(i18n.LangEN, "modal.profile.name")); err != nil {
		t.Fatalf("focus profile name: %v", err)
	}
	tt.Key(mui.Cmd, mui.KeyA)
	tt.Key(0, mui.KeyBackspace)
	if err := tt.Click(i18n.T(i18n.LangEN, "common.save")); err != nil {
		t.Fatalf("click save empty: %v", err)
	}
	tt.Frame()
	if a.modalProfileMode.Peek() != "rename" {
		t.Fatal("expected rename modal to remain open on empty name")
	}
	if !tt.HasText(i18n.T(i18n.LangEN, "modal.profile.name_required")) {
		t.Fatalf("expected inline name_required error, texts=%v", tt.Texts())
	}

	// Duplicate name ("Beta Vault") -> inline backend error and stay open.
	if err := tt.Click(i18n.T(i18n.LangEN, "modal.profile.name")); err != nil {
		t.Fatalf("focus profile name for duplicate: %v", err)
	}
	tt.Key(mui.Cmd, mui.KeyA)
	tt.Type("Beta Vault")
	if err := tt.Click(i18n.T(i18n.LangEN, "common.save")); err != nil {
		t.Fatalf("click save duplicate: %v", err)
	}
	tt.Frame()
	if a.modalProfileMode.Peek() != "rename" {
		t.Fatal("expected rename modal to remain open on duplicate name")
	}
	// Backend error text must appear inside the danger banner (contains "already exists" or "Beta Vault").
	foundDupErr := false
	for _, txt := range tt.Texts() {
		lo := strings.ToLower(txt)
		if strings.Contains(lo, "exist") || strings.Contains(lo, "duplicate") || strings.Contains(lo, "already") {
			foundDupErr = true
			break
		}
	}
	if !foundDupErr {
		t.Fatalf("expected inline duplicate name error in modal, texts=%v", tt.Texts())
	}

	// Valid new name -> modal closes and sidebar dropdown updates immediately.
	if err := tt.Click(i18n.T(i18n.LangEN, "modal.profile.name")); err != nil {
		t.Fatalf("focus profile name for valid rename: %v", err)
	}
	tt.Key(mui.Cmd, mui.KeyA)
	tt.Type("Gamma Vault")
	if err := tt.Click(i18n.T(i18n.LangEN, "common.save")); err != nil {
		t.Fatalf("click save valid rename: %v", err)
	}
	tt.Frame()
	if a.modalProfileMode.Peek() != "" {
		t.Fatalf("expected rename modal closed, got mode=%q", a.modalProfileMode.Peek())
	}
	if a.modalProfileInitName.Peek() != "" {
		t.Fatalf("expected modalProfileInitName cleared after rename, got %q", a.modalProfileInitName.Peek())
	}
	if !tt.HasText("Gamma Vault") {
		t.Fatalf("expected sidebar dropdown to update immediately to Gamma Vault, texts=%v", tt.Texts())
	}

	// Sidebar delete button opens delete modal cleanly.
	if err := tt.Click(i18n.T(i18n.LangEN, "sidebar.delete_profile")); err != nil {
		t.Fatalf("click sidebar delete: %v", err)
	}
	tt.Frame()
	if !a.alertDeleteProfOpen.Peek() || a.alertDeleteProfID.Peek() != p1.ID {
		t.Fatalf("expected delete modal open for %s; open=%t id=%q",
			p1.ID, a.alertDeleteProfOpen.Peek(), a.alertDeleteProfID.Peek())
	}

	assertNoReactivityBugs(t, tt)
}

func TestProfileDeleteLastRemainingVaultAndEmptyState(t *testing.T) {
	a, svc, _ := newTestApp(t, nil, "en-US")
	pOnly, err := svc.CreateProfile("Solo Vault", "shield", "blue", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.SelectProfile(pOnly.ID); err != nil {
		t.Fatal(err)
	}
	a.RefreshAll()

	tt := mui.NewTester(a.Render, 1080, 720)
	a.route.Set("audit")
	a.auditTab.Set(1)
	tt.Frame()

	// Delete button MUST be visible in Settings even when len(Profiles) == 1.
	if _, ok := tt.Find(i18n.T(i18n.LangEN, "common.delete")); !ok {
		t.Fatalf("expected Delete button visible when only 1 profile exists, texts=%v", tt.Texts())
	}
	if err := tt.Click(i18n.T(i18n.LangEN, "common.delete")); err != nil {
		t.Fatalf("click Delete on last vault: %v", err)
	}
	tt.Frame()
	if !a.alertDeleteProfIsLast.Peek() {
		t.Fatal("expected alertDeleteProfIsLast=true for sole remaining profile")
	}
	if !tt.HasText(i18n.T(i18n.LangEN, "modal.profile.del_last_warn")) {
		t.Fatalf("expected del_last_warn banner in modal, texts=%v", tt.Texts())
	}

	// Confirm delete (uninitialized vault requires no password).
	if err := tt.Click(i18n.T(i18n.LangEN, "common.delete")); err != nil {
		t.Fatalf("confirm delete last vault: %v", err)
	}
	tt.Frame()

	if a.alertDeleteProfOpen.Peek() {
		t.Fatal("expected delete modal closed after deleting last vault")
	}
	if p := a.profiles.Peek(); p != nil && len(p.Profiles) != 0 {
		t.Fatalf("expected 0 profiles remaining, got %d", len(p.Profiles))
	}
	if a.activeProfileID.Peek() != "" {
		t.Fatalf("expected empty activeProfileID after deleting last vault, got %q", a.activeProfileID.Peek())
	}
	if a.route.Peek() != "overview" {
		t.Fatalf("expected route reset to overview, got %q", a.route.Peek())
	}
	if !tt.HasText(i18n.T(i18n.LangEN, "overview.welcome.title")) {
		t.Fatalf("expected uninitialized welcome overview after deleting last vault, texts=%v", tt.Texts())
	}

	// Settings → Multi-Vault Profiles shows clear empty hint instead of blank card.
	a.route.Set("audit")
	a.auditTab.Set(1)
	tt.Frame()
	if !tt.HasText(i18n.T(i18n.LangEN, "settings.profiles.empty")) {
		t.Fatalf("expected settings.profiles.empty hint when 0 profiles exist, texts=%v", tt.Texts())
	}

	assertNoReactivityBugs(t, tt)
}

func TestProfileDeleteActiveAutoSwitchesToRemainingDefault(t *testing.T) {
	ctx := context.Background()
	a, svc, _ := newTestApp(t, nil, "en-US")

	pDef, err := svc.CreateProfile("Default Vault", "shield", "blue", true)
	if err != nil {
		t.Fatal(err)
	}
	pActive, err := svc.CreateProfile("Active Throwaway", "shield", "red", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.SelectProfile(pActive.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InitVault(ctx, vault.InitOptions{Username: "alice", Password: "Throwaway-Password-2026!"}); err != nil {
		t.Fatal(err)
	}
	a.RefreshAll()

	tt := mui.NewTester(a.Render, 1080, 720)
	a.textOutput.Set("SENSITIVE-IN-ACTIVE")
	tt.Frame()

	// Delete the currently active vault via sidebar button + master password.
	if err := tt.Click(i18n.T(i18n.LangEN, "sidebar.delete_profile")); err != nil {
		t.Fatalf("click sidebar delete active vault: %v", err)
	}
	tt.Frame()
	if a.alertDeleteProfIsLast.Peek() {
		t.Fatal("must not set isLast when 2 profiles exist")
	}
	if err := tt.Click(i18n.T(i18n.LangEN, "modal.profile.del_pass_label")); err != nil {
		t.Fatalf("focus delete password field: %v", err)
	}
	tt.Type("Throwaway-Password-2026!")
	if err := tt.Click(i18n.T(i18n.LangEN, "common.delete")); err != nil {
		t.Fatalf("confirm delete active vault: %v", err)
	}
	tt.Frame()

	if a.alertDeleteProfOpen.Peek() {
		t.Fatal("expected delete modal closed after deleting active vault")
	}
	if a.textOutput.Peek() != "" {
		t.Fatalf("expected sensitive UI state scrubbed after deleting active vault, got %q", a.textOutput.Peek())
	}
	if a.activeProfileID.Peek() != pDef.ID {
		t.Fatalf("expected auto-switch to remaining default %s, got %q", pDef.ID, a.activeProfileID.Peek())
	}
	if a.route.Peek() != "overview" {
		t.Fatalf("expected route overview after active vault deletion, got %q", a.route.Peek())
	}
	if !tt.HasText("Default Vault") {
		t.Fatalf("expected sidebar dropdown to show Default Vault after auto-switch, texts=%v", tt.Texts())
	}

	assertNoReactivityBugs(t, tt)
}

func TestProfileDeleteNormalVaultViaHardwareToggleChip(t *testing.T) {
	ctx := context.Background()
	hw := hwunlock.NewMockProvider(hwunlock.TrustTierHardware)
	reg := hwunlock.NewRegistry(hw)

	a, svc, _ := newTestApp(t, reg, "en-US")
	pKeep, err := svc.CreateProfile("Keeper", "shield", "blue", true)
	if err != nil {
		t.Fatal(err)
	}
	pNormHW, err := svc.CreateProfile("Normal With HW", "shield", "green", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.SelectProfile(pNormHW.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InitVault(ctx, vault.InitOptions{Username: "hwuser", Password: "Normal-HW-Password-2026!"}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.EnrollHardwareSlot(ctx, hw.Kind(), "Mock Yubi"); err != nil {
		t.Fatal(err)
	}
	a.RefreshAll()

	tt := mui.NewTester(a.Render, 1080, 720)
	tt.Frame()

	// Open delete modal for normal initialized vault that has hardware slots.
	a.openDeleteProfileModal(pNormHW.ID, pNormHW.Name)
	tt.Frame()
	if !a.alertDeleteProfInit.Peek() || a.alertDeleteProfHighSec.Peek() || !a.alertDeleteProfHasHW.Peek() {
		t.Fatalf("unexpected policy flags: init=%t hs=%t hasHW=%t",
			a.alertDeleteProfInit.Peek(), a.alertDeleteProfHighSec.Peek(), a.alertDeleteProfHasHW.Peek())
	}
	if a.alertDeleteProfUseHW.Peek() {
		t.Fatal("normal (non-high-sec) vault should default to password auth, not HW")
	}
	if !tt.HasText(i18n.T(i18n.LangEN, "modal.profile.del_auth_pass")) || !tt.HasText(i18n.T(i18n.LangEN, "modal.profile.del_auth_hw")) {
		t.Fatalf("expected HW/Password toggle chips, texts=%v", tt.Texts())
	}

	// Switch to Hardware Passkey toggle chip (no password needed!).
	if err := tt.Click(i18n.T(i18n.LangEN, "modal.profile.del_auth_hw")); err != nil {
		t.Fatalf("click Hardware Passkey toggle chip: %v", err)
	}
	tt.Frame()
	if !tt.HasText(i18n.T(i18n.LangEN, "modal.profile.del_hw_hint")) {
		t.Fatalf("expected del_hw_hint banner when HW toggle active, texts=%v", tt.Texts())
	}
	if err := tt.Click(i18n.T(i18n.LangEN, "modal.profile.del_confirm_hw")); err != nil {
		t.Fatalf("click Confirm with Hardware & Delete: %v (texts=%v)", err, tt.Texts())
	}
	tt.Frame()

	if _, err := svc.InspectProfileDeletePolicy(pNormHW.ID); err == nil {
		t.Fatal("expected Normal With HW profile to be deleted via hardware auth")
	}
	if a.activeProfileID.Peek() != pKeep.ID {
		t.Fatalf("expected auto-switch to %s, got %q", pKeep.ID, a.activeProfileID.Peek())
	}

	assertNoReactivityBugs(t, tt)
}

func TestProfileDeleteCorruptedVaultConfirmationAndMismatchError(t *testing.T) {
	dataDir := t.TempDir()
	svc, err := app.NewService(dataDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := NewApp(svc, PlatformHooks{
		Clipboard:        &fakeClipboard{},
		InitialLocale:    "en-US",
		SyncAsyncForTest: true,
	})

	pGood, err := svc.CreateProfile("Healthy Vault", "shield", "blue", true)
	if err != nil {
		t.Fatal(err)
	}
	pBad, err := svc.CreateProfile("Broken Vault", "shield", "red", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.SelectProfile(pGood.ID); err != nil {
		t.Fatal(err)
	}
	// Inject a corrupted CURRENT pointer file so InspectProfileDeletePolicy reports Corrupted=true.
	badDir := filepath.Join(dataDir, "vaults", pBad.ID)
	if err := os.WriteFile(filepath.Join(badDir, "CURRENT"), []byte("{not-valid-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.RefreshAll()

	tt := mui.NewTester(a.Render, 1080, 720)
	tt.Frame()

	a.openDeleteProfileModal(pBad.ID, pBad.Name)
	tt.Frame()
	if !a.alertDeleteProfCorrupt.Peek() {
		t.Fatal("expected alertDeleteProfCorrupt=true")
	}
	reason := a.alertDeleteProfCorruptReason.Peek()
	if reason == "" {
		t.Fatal("expected non-empty corrupt reason")
	}
	if !tt.HasText(i18n.T(i18n.LangEN, "modal.profile.del_corrupt_warn")) {
		t.Fatalf("expected corrupt warning banner, texts=%v", tt.Texts())
	}
	if !tt.HasText(reason) {
		t.Fatalf("expected corrupt reason %q displayed in modal, texts=%v", reason, tt.Texts())
	}

	// Mismatched confirmation name -> inline error and modal stays open.
	if err := tt.Click(i18n.T(i18n.LangEN, "modal.profile.del_corrupt_confirm_label")); err != nil {
		t.Fatalf("focus corrupt confirm input: %v", err)
	}
	tt.Type("Wrong Name")
	if err := tt.Click(i18n.T(i18n.LangEN, "common.delete")); err != nil {
		t.Fatalf("submit mismatched corrupt name: %v", err)
	}
	tt.Frame()
	if !a.alertDeleteProfOpen.Peek() {
		t.Fatal("corrupt delete modal must stay open on mismatched name")
	}
	wantErr := i18n.Tf(i18n.LangEN, "modal.profile.del_corrupt_mismatch", pBad.Name)
	if !tt.HasText(wantErr) {
		t.Fatalf("expected mismatch error %q, texts=%v", wantErr, tt.Texts())
	}

	// Exact confirmation name -> deletes corrupted vault cleanly.
	if err := tt.Click(i18n.T(i18n.LangEN, "modal.profile.del_corrupt_confirm_label")); err != nil {
		t.Fatalf("refocus corrupt confirm input: %v", err)
	}
	tt.Key(mui.Cmd, mui.KeyA)
	tt.Type(pBad.Name)
	if err := tt.Click(i18n.T(i18n.LangEN, "common.delete")); err != nil {
		t.Fatalf("submit exact corrupt name: %v", err)
	}
	tt.Frame()

	if a.alertDeleteProfOpen.Peek() {
		t.Fatal("expected corrupt delete modal closed after deletion")
	}
	if _, err := svc.InspectProfileDeletePolicy(pBad.ID); err == nil {
		t.Fatal("expected corrupted vault to be deleted")
	}
	if a.activeProfileID.Peek() != pGood.ID {
		t.Fatalf("expected healthy vault %s active, got %q", pGood.ID, a.activeProfileID.Peek())
	}

	assertNoReactivityBugs(t, tt)
}

func TestProfileSettingsCardNoOverflowAcrossCompactViewports(t *testing.T) {
	a, svc, _ := newTestApp(t, nil, "en-US")
	longName := "Production Release Signing Vault 2026"
	p, err := svc.CreateProfile(longName, "shield", "blue", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.SelectProfile(p.ID); err != nil {
		t.Fatal(err)
	}
	a.RefreshAll()

	for _, vp := range []struct{ w, h float32 }{
		{780, 560},
		{920, 620},
		{1080, 720},
	} {
		tt := mui.NewTester(a.Render, vp.w, vp.h)
		a.route.Set("audit")
		a.auditTab.Set(1)
		tt.Frame()

		// Both Rename and Delete buttons on the Settings card must be visible inside viewport bounds.
		renRect, ok := tt.Find(i18n.T(i18n.LangEN, "settings.profiles.rename"))
		if !ok {
			t.Fatalf("vp=%.0fx%.0f: Rename button not found, texts=%v", vp.w, vp.h, tt.Texts())
		}
		delRect, ok := tt.Find(i18n.T(i18n.LangEN, "common.delete"))
		if !ok {
			t.Fatalf("vp=%.0fx%.0f: Delete button not found, texts=%v", vp.w, vp.h, tt.Texts())
		}
		for name, r := range map[string]mui.Rect{"Rename": renRect, "Delete": delRect} {
			if r.X < 0 || r.X+r.W > vp.w || r.Y < 0 || r.Y+r.H > vp.h {
				t.Fatalf("vp=%.0fx%.0f: %s button overflows viewport: rect=%+v", vp.w, vp.h, name, r)
			}
		}

		// Also verify sidebar action buttons fit cleanly within sidebar bounds.
		for _, key := range []string{"sidebar.new_profile", "sidebar.rename_profile", "sidebar.delete_profile"} {
			lbl := i18n.T(i18n.LangEN, key)
			r, ok := tt.Find(lbl)
			if !ok {
				t.Fatalf("vp=%.0fx%.0f: sidebar button %q not found", vp.w, vp.h, lbl)
			}
			if r.X < 0 || r.X+r.W > sidebarWidth || r.Y < 0 || r.Y+r.H > vp.h {
				t.Fatalf("vp=%.0fx%.0f: sidebar button %q overflows sidebar/viewport: rect=%+v (sidebarWidth=%d)",
					vp.w, vp.h, lbl, r, sidebarWidth)
			}
		}
		assertNoReactivityBugs(t, tt)
	}
}

func TestCommandPaletteProfileCommands(t *testing.T) {
	a, svc, _ := newTestApp(t, nil, "en-US")
	tt := mui.NewTester(a.Render, 1080, 720)
	tt.Frame()

	dispatch := func(query string) {
		t.Helper()
		a.OpenCommandPalette()
		tt.Frame()
		tt.Type(query)
		tt.Frame()
		tt.Key(0, mui.KeyEnter)
		tt.Frame()
	}

	// With 0 profiles, New Vault Profile works; Rename & Delete appear in palette and are disabled (no-op).
	a.OpenCommandPalette()
	tt.Frame()
	if !tt.HasText(i18n.T(i18n.LangEN, "cmd.profile_new")) ||
		!tt.HasText(i18n.T(i18n.LangEN, "cmd.profile_rename")) ||
		!tt.HasText(i18n.T(i18n.LangEN, "cmd.profile_delete")) {
		t.Fatalf("expected all 3 profile commands in Command Palette, texts=%v", tt.Texts())
	}
	tt.Key(0, mui.KeyEscape)
	tt.Frame()

	dispatch(i18n.T(i18n.LangEN, "cmd.profile_rename"))
	if a.modalProfileMode.Peek() != "" {
		t.Fatalf("expected disabled cmd.profile_rename to be a no-op with 0 profiles, got mode=%q", a.modalProfileMode.Peek())
	}
	a.pal.Open.Set(false)
	tt.Frame()

	dispatch(i18n.T(i18n.LangEN, "cmd.profile_delete"))
	if a.alertDeleteProfOpen.Peek() {
		t.Fatal("expected disabled cmd.profile_delete to be a no-op with 0 profiles")
	}
	a.pal.Open.Set(false)
	tt.Frame()

	dispatch(i18n.T(i18n.LangEN, "cmd.profile_new"))
	if a.modalProfileMode.Peek() != "create" {
		t.Fatalf("expected create modal opened via palette, got mode=%q", a.modalProfileMode.Peek())
	}
	a.modalProfileMode.Set("")
	tt.Frame()

	// Now create a profile and verify Rename & Delete palette commands open their modals.
	p, err := svc.CreateProfile("Palette Vault", "shield", "blue", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.SelectProfile(p.ID); err != nil {
		t.Fatal(err)
	}
	a.RefreshAll()
	tt.Frame()

	dispatch(i18n.T(i18n.LangEN, "cmd.profile_rename"))
	if a.modalProfileMode.Peek() != "rename" || a.modalProfileInitName.Peek() != "Palette Vault" {
		t.Fatalf("expected rename modal opened for Palette Vault, got mode=%q init=%q",
			a.modalProfileMode.Peek(), a.modalProfileInitName.Peek())
	}
	a.modalProfileMode.Set("")
	tt.Frame()

	dispatch(i18n.T(i18n.LangEN, "cmd.profile_delete"))
	if !a.alertDeleteProfOpen.Peek() || a.alertDeleteProfID.Peek() != p.ID {
		t.Fatalf("expected delete modal opened for %s via palette, open=%t id=%q",
			p.ID, a.alertDeleteProfOpen.Peek(), a.alertDeleteProfID.Peek())
	}

	assertNoReactivityBugs(t, tt)
}
