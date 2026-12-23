package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/web-casa/mygo-gpg/internal/audit"
	"github.com/web-casa/mygo-gpg/internal/crypto"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

func TestDeleteActiveProfileAutoSwitchesAndLastProfileLifecycle(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	svc, err := NewService(dataDir, hwunlock.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}

	p1, err := svc.CreateProfile("Primary", "shield", "blue", true)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := svc.CreateProfile("Secondary", "key", "green", false)
	if err != nil {
		t.Fatal(err)
	}

	if err := svc.SelectProfile(p2.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InitVault(ctx, vault.InitOptions{
		Username: "sec",
		Password: "SecondaryPassword#2026!",
	}); err != nil {
		t.Fatal(err)
	}

	st, err := svc.Status()
	if err != nil {
		t.Fatal(err)
	}
	if st.Profile == nil || st.Profile.ID != p2.ID || !st.Unlocked {
		t.Fatalf("expected active unlocked profile %s, got %+v", p2.ID, st)
	}

	polP2, err := svc.InspectProfileDeletePolicy(p2.ID)
	if err != nil {
		t.Fatal(err)
	}
	if polP2.ProfileID != p2.ID || polP2.ProfileName != p2.Name || !polP2.Initialized || polP2.IsLastProfile || polP2.Corrupted {
		t.Fatalf("unexpected policy for p2: %+v", polP2)
	}

	// Delete active profile p2 -> must auto-switch to remaining default p1 and lock session.
	if _, err := svc.DeleteProfile(ctx, p2.ID, DeleteProfileAuth{Password: "SecondaryPassword#2026!"}); err != nil {
		t.Fatalf("delete active profile p2 failed: %v", err)
	}
	st, err = svc.Status()
	if err != nil {
		t.Fatal(err)
	}
	if st.Profile == nil || st.Profile.ID != p1.ID {
		t.Fatalf("expected auto-switch to remaining profile %s, got %+v", p1.ID, st.Profile)
	}
	if st.Unlocked || svc.HasRootKeyInMemory() {
		t.Fatalf("expected locked session after deleting active profile, got unlocked=%v ram=%v", st.Unlocked, svc.HasRootKeyInMemory())
	}

	// Delete the LAST remaining profile p1.
	polP1, err := svc.InspectProfileDeletePolicy(p1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if polP1.ProfileID != p1.ID || polP1.ProfileName != p1.Name || polP1.Initialized || !polP1.IsLastProfile || polP1.Corrupted {
		t.Fatalf("unexpected policy for last profile p1: %+v", polP1)
	}
	if _, err := svc.DeleteProfile(ctx, p1.ID, DeleteProfileAuth{}); err != nil {
		t.Fatalf("delete last profile p1 failed: %v", err)
	}

	st, err = svc.Status()
	if err != nil {
		t.Fatal(err)
	}
	if st.Profile != nil || st.Initialized || st.Unlocked {
		t.Fatalf("expected empty status after deleting last profile, got %+v", st)
	}
	list, err := svc.ListProfiles()
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Profiles) != 0 {
		t.Fatalf("expected 0 remaining profiles, got %d", len(list.Profiles))
	}

	// Subsequent InitVault must cleanly create a fresh "Default" profile.
	if _, err := svc.InitVault(ctx, vault.InitOptions{
		Username: "fresh",
		Password: "FreshDefaultPassword#2026!",
	}); err != nil {
		t.Fatalf("InitVault after deleting last profile failed: %v", err)
	}
	st, err = svc.Status()
	if err != nil {
		t.Fatal(err)
	}
	if st.Profile == nil || st.Profile.Name != "Default" || st.Profile.ID == p1.ID || !st.Initialized || !st.Unlocked {
		t.Fatalf("expected fresh Default profile after re-init, got %+v", st)
	}
}

func TestDeleteNormalInitializedProfileWithHardwareAndWrongPassword(t *testing.T) {
	ctx := context.Background()
	hw := &trackingHWProvider{MockProvider: hwunlock.NewMockProvider(hwunlock.TrustTierHardware)}
	reg := hwunlock.NewRegistry(hw)
	dataDir := t.TempDir()
	svc, err := NewService(dataDir, reg)
	if err != nil {
		t.Fatal(err)
	}

	// Profile A: deleted via UseHardware: true.
	pA, err := svc.CreateProfile("NormHWA", "shield", "blue", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.SelectProfile(pA.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InitVault(ctx, vault.InitOptions{Username: "alice", Password: "NormalPassword#2026!"}); err != nil {
		t.Fatal(err)
	}
	slotA, err := svc.EnrollHardwareSlot(ctx, hw.Kind(), "Alice HW")
	if err != nil {
		t.Fatal(err)
	}
	polA, err := svc.InspectProfileDeletePolicy(pA.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !polA.Initialized || polA.HighSecurityPerOp || !polA.HasHardwareSlots {
		t.Fatalf("unexpected normal HW policy: %+v", polA)
	}
	if _, err := svc.DeleteProfile(ctx, pA.ID, DeleteProfileAuth{Password: "WrongPassword#2026!"}); !errors.Is(err, vault.ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials for wrong password, got %v", err)
	}
	if _, err := svc.DeleteProfile(ctx, pA.ID, DeleteProfileAuth{UseHardware: true}); err != nil {
		t.Fatalf("expected normal initialized profile delete with UseHardware to succeed: %v", err)
	}

	// Profile B: deleted via HardwareSlotID alone (UseHardware left false).
	pB, err := svc.CreateProfile("NormHWB", "shield", "teal", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.SelectProfile(pB.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InitVault(ctx, vault.InitOptions{Username: "bob", Password: "NormalPassword#2026!"}); err != nil {
		t.Fatal(err)
	}
	slotB, err := svc.EnrollHardwareSlot(ctx, hw.Kind(), "Bob HW")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.DeleteProfile(ctx, pB.ID, DeleteProfileAuth{HardwareSlotID: slotB.SlotID}); err != nil {
		t.Fatalf("expected normal initialized profile delete with HardwareSlotID to succeed: %v", err)
	}

	removed := hw.RemovedIDs()
	if len(removed) != 2 || removed[0] != slotA.SlotID || removed[1] != slotB.SlotID {
		t.Fatalf("expected hardware slots [%s %s] cleaned up, got %v", slotA.SlotID, slotB.SlotID, removed)
	}
}

func TestDeleteCorruptedProfileAndAntiBypassSecurity(t *testing.T) {
	ctx := context.Background()
	hw := &trackingHWProvider{MockProvider: hwunlock.NewMockProvider(hwunlock.TrustTierHardware)}
	reg := hwunlock.NewRegistry(hw)
	dataDir := t.TempDir()
	svc, err := NewService(dataDir, reg)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Healthy normal vault: ConfirmCorruptName MUST NOT bypass password/hardware auth!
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
	if _, err := svc.DeleteProfile(ctx, pHealthy.ID, DeleteProfileAuth{ConfirmCorruptName: pHealthy.Name}); !errors.Is(err, vault.ErrInvalidCredentials) {
		t.Fatalf("SECURITY: ConfirmCorruptName bypassed auth on healthy vault, got err=%v", err)
	}

	// 2. Healthy High-Security vault: ConfirmCorruptName MUST NOT bypass hardware auth!
	pHS, err := svc.CreateProfile("HealthyHS", "shield", "red", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.SelectProfile(pHS.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InitVault(ctx, vault.InitOptions{Username: "carol", Password: "HealthyHSPassword#2026!"}); err != nil {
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
	if _, err := svc.DeleteProfile(ctx, pHS.ID, DeleteProfileAuth{
		Password:           "HealthyHSPassword#2026!",
		ConfirmCorruptName: pHS.Name,
	}); !errors.Is(err, hwunlock.ErrHighSecTierRequired) {
		t.Fatalf("SECURITY: ConfirmCorruptName bypassed High-Sec auth, got err=%v", err)
	}

	// 3. Corrupted CURRENT pointer.
	pCorrupt, err := svc.CreateProfile("BrokenCURRENT", "shield", "orange", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.SelectProfile(pCorrupt.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InitVault(ctx, vault.InitOptions{Username: "dave", Password: "BrokenPassword#2026!"}); err != nil {
		t.Fatal(err)
	}
	vdir := filepath.Join(dataDir, "vaults", pCorrupt.ID)
	if err := os.WriteFile(filepath.Join(vdir, "CURRENT"), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	pol, err := svc.InspectProfileDeletePolicy(pCorrupt.ID)
	if err != nil {
		t.Fatalf("InspectProfileDeletePolicy on corrupted vault should succeed, got %v", err)
	}
	if !pol.Initialized || !pol.Corrupted || pol.CorruptReason == "" || pol.ProfileID != pCorrupt.ID || pol.ProfileName != pCorrupt.Name {
		t.Fatalf("expected corrupted policy for %s, got %+v", pCorrupt.Name, pol)
	}
	if _, err := svc.DeleteProfile(ctx, pCorrupt.ID, DeleteProfileAuth{}); err == nil {
		t.Fatal("expected corrupted delete without ConfirmCorruptName to fail")
	}
	if _, err := svc.DeleteProfile(ctx, pCorrupt.ID, DeleteProfileAuth{ConfirmCorruptName: "WrongName"}); err == nil {
		t.Fatal("expected corrupted delete with wrong ConfirmCorruptName to fail")
	}
	if _, err := svc.DeleteProfile(ctx, pCorrupt.ID, DeleteProfileAuth{ConfirmCorruptName: pCorrupt.Name}); err != nil {
		t.Fatalf("expected corrupted delete with exact name to succeed, got %v", err)
	}

	// 4. Missing CURRENT while generations/ still has artifacts must also be flagged as corrupted (not silently uninitialized).
	pMissingCur, err := svc.CreateProfile("MissingCurrent", "shield", "yellow", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.SelectProfile(pMissingCur.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InitVault(ctx, vault.InitOptions{Username: "eve", Password: "MissingCurPassword#2026!"}); err != nil {
		t.Fatal(err)
	}
	vdirMissing := filepath.Join(dataDir, "vaults", pMissingCur.ID)
	if err := os.Remove(filepath.Join(vdirMissing, "CURRENT")); err != nil {
		t.Fatal(err)
	}
	polMissing, err := svc.InspectProfileDeletePolicy(pMissingCur.ID)
	if err != nil {
		t.Fatalf("InspectProfileDeletePolicy on missing CURRENT failed: %v", err)
	}
	if !polMissing.Initialized || !polMissing.Corrupted {
		t.Fatalf("expected missing CURRENT with remaining generations/ to be marked Corrupted, got %+v", polMissing)
	}
	if _, err := svc.DeleteProfile(ctx, pMissingCur.ID, DeleteProfileAuth{}); err == nil {
		t.Fatal("expected delete of missing-CURRENT vault with generations/ to require ConfirmCorruptName")
	}
	if _, err := svc.DeleteProfile(ctx, pMissingCur.ID, DeleteProfileAuth{ConfirmCorruptName: pMissingCur.Name}); err != nil {
		t.Fatalf("expected force-corrupt delete of missing-CURRENT vault to succeed, got %v", err)
	}

	// Verify profiles-audit.log recorded corrupted: true entries.
	audRes, err := audit.New(filepath.Join(dataDir, "profiles-audit.log")).List(20)
	if err != nil {
		t.Fatalf("read profiles-audit.log: %v", err)
	}
	var corruptLogged int
	for _, ev := range audRes.Events {
		if ev.Action == "profile.delete" && ev.Status == "ok" && ev.Details["corrupted"] == "true" && ev.Details["corrupt_reason"] != "" {
			corruptLogged++
		}
	}
	if corruptLogged != 2 {
		t.Fatalf("expected 2 corrupted profile.delete audit events, got %d (%+v)", corruptLogged, audRes.Events)
	}
}

func TestRenameProfileUpdatesStatusAndAuditLog(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	svc, err := NewService(dataDir, hwunlock.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	prof, err := svc.CreateProfile("WorkOld", "shield", "blue", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.SelectProfile(prof.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InitVault(ctx, vault.InitOptions{Username: "alice", Password: "RenamePassword#2026!"}); err != nil {
		t.Fatal(err)
	}

	renamed, err := svc.RenameProfile(prof.ID, "WorkNew", "star", "purple")
	if err != nil {
		t.Fatalf("RenameProfile failed: %v", err)
	}
	if renamed.Name != "WorkNew" || renamed.ID != prof.ID {
		t.Fatalf("unexpected renamed profile: %+v", renamed)
	}
	st, err := svc.Status()
	if err != nil {
		t.Fatal(err)
	}
	if st.Profile == nil || st.Profile.Name != "WorkNew" {
		t.Fatalf("expected Status().Profile.Name == WorkNew, got %+v", st.Profile)
	}

	audRes, err := audit.New(filepath.Join(dataDir, "profiles-audit.log")).List(10)
	if err != nil {
		t.Fatalf("read profiles-audit.log: %v", err)
	}
	found := false
	for _, ev := range audRes.Events {
		if ev.Action == "profile.rename" && ev.Status == "ok" &&
			ev.VaultID == prof.ID &&
			ev.Details["old_name"] == "WorkOld" &&
			ev.Details["new_name"] == "WorkNew" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected profile.rename audit event with old_name/new_name, got %+v", audRes.Events)
	}
}

type hookUnlockHWProvider struct {
	*trackingHWProvider
	onUnlock func(ctx context.Context, vaultID string, keyEpoch uint64, slot hwunlock.HardwareSlot, rootKey []byte)
}

func (p *hookUnlockHWProvider) Unlock(ctx context.Context, vaultID string, keyEpoch uint64, slot hwunlock.HardwareSlot, reason string) ([]byte, error) {
	rk, err := p.MockProvider.Unlock(ctx, vaultID, keyEpoch, slot, reason)
	if err != nil {
		return nil, err
	}
	if p.onUnlock != nil {
		p.onUnlock(ctx, vaultID, keyEpoch, slot, rk)
	}
	return rk, nil
}

func TestTombstonedEmptyVaultReturnsErrVaultDeleted(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	svc, err := NewService(dataDir, hwunlock.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	prof, err := svc.CreateProfile("EmptyTombstoned", "shield", "blue", true)
	if err != nil {
		t.Fatal(err)
	}
	tombstone := filepath.Join(dataDir, "locks", prof.ID+".deleted")
	if err := os.MkdirAll(filepath.Dir(tombstone), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tombstone, []byte("deleted\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InspectProfileDeletePolicy(prof.ID); !errors.Is(err, vault.ErrVaultDeleted) {
		t.Fatalf("expected ErrVaultDeleted from InspectProfileDeletePolicy on tombstoned empty vault, got %v", err)
	}
	if _, err := svc.DeleteProfile(ctx, prof.ID, DeleteProfileAuth{}); !errors.Is(err, vault.ErrVaultDeleted) {
		t.Fatalf("expected ErrVaultDeleted from DeleteProfile on tombstoned empty vault, got %v", err)
	}
}

func TestDeleteProfileAtomicChecksAndHardwarePreservationOnFailure(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	hook := &hookUnlockHWProvider{
		trackingHWProvider: &trackingHWProvider{MockProvider: hwunlock.NewMockProvider(hwunlock.TrustTierHardware)},
	}
	reg := hwunlock.NewRegistry(hook)
	svc, err := NewService(dataDir, reg)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Concurrent policy change between hardware auth and DeleteChecked commit MUST fail closed
	//    and leave hardware slots untouched and still unlockable.
	pRace, err := svc.CreateProfile("PolicyRace", "shield", "blue", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.SelectProfile(pRace.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InitVault(ctx, vault.InitOptions{Username: "alice", Password: "RacePassword#2026!"}); err != nil {
		t.Fatal(err)
	}
	slotRace, err := svc.EnrollHardwareSlot(ctx, hook.Kind(), "Race HW")
	if err != nil {
		t.Fatal(err)
	}
	vdirRace := filepath.Join(dataDir, "vaults", pRace.ID)
	storeRace, err := vault.NewStore(pRace.ID, vdirRace)
	if err != nil {
		t.Fatal(err)
	}
	hook.onUnlock = func(_ context.Context, _ string, _ uint64, _ hwunlock.HardwareSlot, rk []byte) {
		_, _, _ = storeRace.MutatePayloadWithRegistry(rk, 0, reg, func(st *vault.State, _ *vault.VaultPayload) error {
			st.Settings.HighSecurityPerOp = true
			return nil
		})
	}
	if _, err := svc.DeleteProfile(ctx, pRace.ID, DeleteProfileAuth{UseHardware: true, HardwareSlotID: slotRace.SlotID}); !errors.Is(err, vault.ErrConflict) {
		t.Fatalf("expected ErrConflict when policy changed between auth and commit, got %v", err)
	}
	hook.onUnlock = nil
	if ids := hook.RemovedIDs(); len(ids) != 0 {
		t.Fatalf("hardware slot MUST NOT be removed on failed DeleteProfile, got removed=%v", ids)
	}
	if res, err := storeRace.UnlockWithHardware(ctx, reg, slotRace.SlotID, "verify still unlockable", true); err != nil {
		t.Fatalf("expected hardware slot to remain unlockable after failed DeleteProfile: %v", err)
	} else {
		crypto.ZeroBytes(res.RootKey)
	}

	// 2. Failed DeleteProfile when a directory tombstone exists at tombstone path:
	//    hardware slot MUST remain untouched and still unlockable.
	pDirTomb, err := svc.CreateProfile("DirTombstone", "shield", "red", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.SelectProfile(pDirTomb.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InitVault(ctx, vault.InitOptions{Username: "bob", Password: "TombPassword#2026!"}); err != nil {
		t.Fatal(err)
	}
	slotTomb, err := svc.EnrollHardwareSlot(ctx, hook.Kind(), "Tomb HW")
	if err != nil {
		t.Fatal(err)
	}
	vdirTomb := filepath.Join(dataDir, "vaults", pDirTomb.ID)
	storeTomb, err := vault.NewStore(pDirTomb.ID, vdirTomb)
	if err != nil {
		t.Fatal(err)
	}
	tombPath := filepath.Join(dataDir, "locks", pDirTomb.ID+".deleted")
	hook.onUnlock = func(_ context.Context, _ string, _ uint64, _ hwunlock.HardwareSlot, _ []byte) {
		_ = os.MkdirAll(filepath.Dir(tombPath), 0o700)
		_ = os.Mkdir(tombPath, 0o700)
	}
	_, delErr := svc.DeleteProfile(ctx, pDirTomb.ID, DeleteProfileAuth{UseHardware: true, HardwareSlotID: slotTomb.SlotID})
	hook.onUnlock = nil
	if delErr == nil {
		t.Fatal("expected DeleteProfile to fail when directory tombstone appears before commit")
	}
	if ids := hook.RemovedIDs(); len(ids) != 0 {
		t.Fatalf("hardware slot MUST NOT be removed when DeleteProfile fails, got removed=%v", ids)
	}
	// Remove injected directory tombstone and confirm slot is STILL unlockable.
	_ = os.Remove(tombPath)
	if res, err := storeTomb.UnlockWithHardware(ctx, reg, slotTomb.SlotID, "verify still unlockable", true); err != nil {
		t.Fatalf("expected hardware slot to remain unlockable after DeleteProfile failure: %v", err)
	} else {
		crypto.ZeroBytes(res.RootKey)
	}

	audRes, err := audit.New(filepath.Join(dataDir, "profiles-audit.log")).List(20)
	if err != nil {
		t.Fatalf("read profiles-audit.log: %v", err)
	}
	var errCount int
	for _, ev := range audRes.Events {
		if ev.Action == "profile.delete" && ev.Status == "error" && ev.VaultID == pRace.ID {
			errCount++
		}
	}
	if errCount == 0 {
		t.Fatalf("expected profile.delete error audit entry for %s (DeleteChecked failure), got %+v", pRace.ID, audRes.Events)
	}

	// 3. selectProfileIfUnchanged must NOT clobber a concurrent SelectProfile.
	svc.mu.Lock()
	svc.lockLocked()
	svc.activeProfile = nil
	svc.activeStore = nil
	staleGen := svc.sessionGen
	svc.mu.Unlock()
	if err := svc.SelectProfile(pRace.ID); err != nil {
		t.Fatal(err)
	}
	svc.selectProfileIfUnchanged(staleGen, pDirTomb.ID)
	st, err := svc.Status()
	if err != nil {
		t.Fatal(err)
	}
	if st.Profile == nil || st.Profile.ID != pRace.ID {
		t.Fatalf("selectProfileIfUnchanged clobbered concurrent SelectProfile: got %+v want %s", st.Profile, pRace.ID)
	}
}

func TestDeleteProfileConcurrentInitFailsClosed(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	svc, err := NewService(dataDir, hwunlock.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	prof, err := svc.CreateProfile("UninitRace", "shield", "green", true)
	if err != nil {
		t.Fatal(err)
	}
	vdir := filepath.Join(dataDir, "vaults", prof.ID)
	store, err := vault.NewStore(prof.ID, vdir)
	if err != nil {
		t.Fatal(err)
	}
	// Verify DeleteChecked's uninitialized invariant directly under lock without re-acquiring locks/<id>.lock.
	_, err = svc.profiles.DeleteChecked(prof.ID, func(_ vault.VaultProfile, lockedVDir string) error {
		if wErr := os.WriteFile(filepath.Join(lockedVDir, "CURRENT"), []byte("{}"), 0o600); wErr != nil {
			t.Fatalf("write CURRENT sentinel: %v", wErr)
		}
		if store.Initialized() || hasCorruptVaultArtifacts(lockedVDir) {
			return vault.ErrConflict
		}
		return nil
	})
	if !errors.Is(err, vault.ErrConflict) {
		t.Fatalf("expected ErrConflict when vault artifacts appear concurrently, got %v", err)
	}
	list, err := svc.ListProfiles()
	if err != nil || len(list.Profiles) != 1 || list.Profiles[0].ID != prof.ID {
		t.Fatalf("expected profile preserved after concurrent init abort, got %+v err=%v", list, err)
	}
	// Suppress unused warning on ctx if needed.
	_ = ctx
}

func TestChangePasswordRotateRootKeyClearsStaleHighSecSlotID(t *testing.T) {
	ctx := context.Background()
	hw := hwunlock.NewMockProvider(hwunlock.TrustTierHardware)
	reg := hwunlock.NewRegistry(hw)
	svc, err := NewService(t.TempDir(), reg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InitVault(ctx, vault.InitOptions{
		Username: "alice",
		Password: "FirstPassword#2026!",
	}); err != nil {
		t.Fatal(err)
	}
	slot1, err := svc.EnrollHardwareSlot(ctx, hw.Kind(), "Slot 1")
	if err != nil {
		t.Fatal(err)
	}
	cfg := vault.DefaultSettings()
	cfg.HighSecurityPerOp = true
	if _, err := svc.UpdateSettings(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	// Re-unlock with hardware so s.highSecSlotID is cached to slot1.SlotID.
	svc.Lock()
	if _, err := svc.UnlockHardware(ctx, slot1.SlotID, "unlock with slot1"); err != nil {
		t.Fatalf("UnlockHardware(slot1) failed: %v", err)
	}
	svc.mu.Lock()
	cachedBefore := svc.highSecSlotID
	svc.mu.Unlock()
	if cachedBefore != slot1.SlotID {
		t.Fatalf("expected cached highSecSlotID=%s, got %q", slot1.SlotID, cachedBefore)
	}

	// Rotate rootKey -> invalidates slot1 and disables HighSecurityPerOp.
	if _, inv, err := svc.ChangePassword(ctx, "FirstPassword#2026!", "SecondPassword#2026!", true, ""); err != nil {
		t.Fatalf("ChangePassword(rotateRootKey=true) failed: %v", err)
	} else if len(inv) != 1 || inv[0] != slot1.Label {
		t.Fatalf("expected slot1 invalidated, got %v", inv)
	}
	svc.mu.Lock()
	cachedAfter := svc.highSecSlotID
	svc.mu.Unlock()
	if cachedAfter != "" {
		t.Fatalf("expected stale highSecSlotID cleared after ChangePassword(rotateRootKey=true), got %q", cachedAfter)
	}

	// Re-enroll slot2, re-enable HighSecurityPerOp, and run a sensitive op.
	slot2, err := svc.EnrollHardwareSlot(ctx, hw.Kind(), "Slot 2")
	if err != nil {
		t.Fatalf("re-enroll slot2 failed: %v", err)
	}
	if slot2.SlotID == slot1.SlotID {
		t.Fatalf("expected fresh slot ID != %s", slot1.SlotID)
	}
	cfg2 := vault.DefaultSettings()
	cfg2.HighSecurityPerOp = true
	if _, err := svc.UpdateSettings(ctx, cfg2); err != nil {
		t.Fatalf("re-enable HighSecurityPerOp failed: %v", err)
	}
	codes, _, err := svc.RotateRecoveryCodes(ctx, false)
	if err != nil {
		t.Fatalf("sensitive op after rotate+re-enroll failed (stale slot ID?): %v", err)
	}
	if len(codes) == 0 || !strings.Contains(codes[0], "-") {
		t.Fatalf("unexpected rotated recovery codes: %v", codes)
	}
}
