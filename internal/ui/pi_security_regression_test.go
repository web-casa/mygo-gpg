package ui

import (
	"context"
	"testing"
	"time"

	mui "github.com/egoist/mygo/ui"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

func TestPIP108DeleteProfileModalAuthAndScrub(t *testing.T) {
	ctx := context.Background()
	hw := hwunlock.NewMockProvider(hwunlock.TrustTierHardware)
	reg := hwunlock.NewRegistry(hw)

	a, svc, _ := newTestApp(t, reg, "en-US")
	pNormal, err := svc.CreateProfile("Normal", "shield", "blue", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.SelectProfile(pNormal.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InitVault(ctx, vault.InitOptions{Username: "bob", Password: "NormalPassword#2026!"}); err != nil {
		t.Fatal(err)
	}
	pHS, err := svc.CreateProfile("HighSec", "shield", "red", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.SelectProfile(pHS.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InitVault(ctx, vault.InitOptions{Username: "carol", Password: "HighSecPassword#2026!"}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.EnrollHardwareSlot(ctx, hw.Kind(), "Carol HW"); err != nil {
		t.Fatal(err)
	}
	hsCfg := vault.DefaultSettings()
	hsCfg.HighSecurityPerOp = true
	if _, err := svc.UpdateSettings(ctx, hsCfg); err != nil {
		t.Fatal(err)
	}
	a.RefreshAll()

	tt := mui.NewTester(a.Render, 1280, 820)
	a.route.Set("audit")
	a.auditTab.Set(1)
	tt.Frame()

	// Open delete modal for Normal initialized profile via state signals matching the Settings button flow.
	polNorm, err := svc.InspectProfileDeletePolicy(pNormal.ID)
	if err != nil || !polNorm.Initialized || polNorm.HighSecurityPerOp {
		t.Fatalf("unexpected normal policy: %+v err=%v", polNorm, err)
	}
	a.alertDeleteProfID.Set(pNormal.ID)
	a.alertDeleteProfName.Set(pNormal.Name)
	a.alertDeleteProfInit.Set(polNorm.Initialized)
	a.alertDeleteProfHighSec.Set(polNorm.HighSecurityPerOp)
	a.alertDeleteProfPass.Set("typed-secret-pass")
	a.alertDeleteProfOpen.Set(true)
	tt.Frame()

	// LockNow must close dialog and scrub alertDeleteProfPass!
	a.LockNow()
	tt.Frame()
	if a.alertDeleteProfOpen.Peek() || a.alertDeleteProfPass.Peek() != "" {
		t.Fatalf("PI-P1-08: LockNow must close delete modal and scrub password, open=%t pass=%q",
			a.alertDeleteProfOpen.Peek(), a.alertDeleteProfPass.Peek())
	}

	// Open delete modal for HighSec profile and confirm hardware button label appears.
	polHS, err := svc.InspectProfileDeletePolicy(pHS.ID)
	if err != nil || !polHS.HighSecurityPerOp {
		t.Fatalf("unexpected HS policy: %+v err=%v", polHS, err)
	}
	a.alertDeleteProfID.Set(pHS.ID)
	a.alertDeleteProfName.Set(pHS.Name)
	a.alertDeleteProfInit.Set(polHS.Initialized)
	a.alertDeleteProfHighSec.Set(polHS.HighSecurityPerOp)
	a.alertDeleteProfOpen.Set(true)
	tt.Frame()

	if err := tt.Click("Confirm with Hardware & Delete"); err != nil {
		t.Fatalf("click Confirm with Hardware & Delete: %v (texts=%v)", err, tt.Texts())
	}
	tt.Frame()
	if _, err := svc.InspectProfileDeletePolicy(pHS.ID); err == nil {
		t.Fatal("expected HighSec profile to be deleted after hardware confirmation")
	}

	assertNoReactivityBugs(t, tt)
}

func TestPIP109WallClockAutoLockAndLockNowSafePendingScrub(t *testing.T) {
	a, svc, _ := newTestApp(t, nil, "en-US")
	if _, err := svc.InitVault(context.Background(), vault.InitOptions{
		Username: "timeruser",
		Password: "Timer-Strong-Password-2026!",
	}); err != nil {
		t.Fatal(err)
	}
	a.RefreshAll()

	tt := mui.NewTester(a.Render, 1200, 780)
	tt.Frame()

	// 1. Simulate backend wall-clock lock expiry while UI countdown is still far above 1.
	a.textOutput.Set("SENSITIVE-OUTPUT")
	a.unlockPass.Set("SENSITIVE-PASS")
	a.autoLockSeconds.Set(600)
	svc.Lock() // Backend reports Unlocked=false just like after real wall-clock expiry in Status().
	// [S4-P2-2] Auto-lock tick avoids 1Hz disk reads and syncs backend Status() every 30s (or at rem<=1 / wall-clock jump).
	tt.Advance(30 * time.Second)
	tt.Frame()

	if a.textOutput.Peek() != "" || a.unlockPass.Peek() != "" {
		t.Fatalf("PI-P1-09: wall-clock tick must immediately LockNow and scrub plaintexts: out=%q pass=%q",
			a.textOutput.Peek(), a.unlockPass.Peek())
	}
	if st := a.status.Peek(); st != nil && st.Unlocked {
		t.Fatal("PI-P1-09: expected UI status locked after backend expiry")
	}

	// 2. LockNowSafe sets pendingScrub; FlushPendingScrub / Render scrubs synchronously before paint.
	a.textOutput.Set("PRE-SLEEP-PLAINTEXT")
	a.unlockPass.Set("PRE-SLEEP-PASS")
	a.alertDeleteProfPass.Set("PRE-SLEEP-DEL-PASS")
	a.LockNowSafe()
	if !a.pendingScrub.Load() {
		t.Fatal("PI-P1-09: LockNowSafe must set pendingScrub=true before UI post drains")
	}
	a.FlushPendingScrub()
	if a.pendingScrub.Load() {
		t.Fatal("PI-P1-09: FlushPendingScrub must clear pendingScrub")
	}
	if a.textOutput.Peek() != "" || a.unlockPass.Peek() != "" || a.alertDeleteProfPass.Peek() != "" {
		t.Fatalf("PI-P1-09: FlushPendingScrub failed to scrub UI signals: out=%q pass=%q del=%q",
			a.textOutput.Peek(), a.unlockPass.Peek(), a.alertDeleteProfPass.Peek())
	}

	assertNoReactivityBugs(t, tt)
}
