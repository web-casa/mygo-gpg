package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

func TestCodexC03InitAndRecoverPreserveCredentialsOnConcurrentLockOrSwitch(t *testing.T) {
	// 1. InitVault with concurrent Lock() after store.Init commits on disk.
	t.Run("init_concurrent_lock", func(t *testing.T) {
		svc, err := NewService(t.TempDir(), hwunlock.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.profiles.EnsureDefault(); err != nil {
			t.Fatal(err)
		}
		if err := svc.SelectProfile(""); err != nil {
			t.Fatal(err)
		}
		svc.mu.Lock()
		store := svc.activeStore
		svc.mu.Unlock()

		var (
			initRes *vault.InitResult
			initErr error
			wg      sync.WaitGroup
		)
		wg.Add(1)
		go func() {
			defer wg.Done()
			initRes, initErr = svc.InitVault(context.Background(), vault.InitOptions{
				Username: "alice",
				Password: "StrongMasterPass#2026!",
			})
		}()
		time.Sleep(5 * time.Millisecond)
		svc.Lock()
		wg.Wait()
		if initErr != nil {
			t.Fatalf("CODEX-C-03: InitVault failed on concurrent Lock(): %v", initErr)
		}
		if initRes == nil || initRes.TOTPSecret == "" || initRes.OfflineRecoveryKey == "" || len(initRes.RecoveryCodes) != 8 {
			t.Fatalf("InitVault missing one-time credentials: %+v", initRes)
		}
		if initRes.RootKey != nil {
			t.Fatalf("expected InitVault to zero and clear res.RootKey")
		}
		if !store.Initialized() {
			t.Fatalf("expected store to be initialized")
		}
	})

	// 2. InitVault with guaranteed post-commit sessionGen mismatch via holding a freshly unlocked
	//    lock only after InitVault enters store.Init (Argon2id takes ~50-200ms).
	t.Run("init_guaranteed_gen_mismatch", func(t *testing.T) {
		svc, err := NewService(t.TempDir(), hwunlock.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}
		profA, err := svc.CreateProfile("Alpha", "", "", true)
		if err != nil {
			t.Fatal(err)
		}
		profB, err := svc.CreateProfile("Beta", "", "", false)
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.SelectProfile(profA.ID); err != nil {
			t.Fatal(err)
		}
		svc.mu.Lock()
		storeA := svc.activeStore
		svc.mu.Unlock()

		var (
			initRes *vault.InitResult
			initErr error
			wg      sync.WaitGroup
		)
		wg.Add(1)
		go func() {
			defer wg.Done()
			initRes, initErr = svc.InitVault(context.Background(), vault.InitOptions{
				Username: "alice",
				Password: "StrongMasterPass#2026!",
			})
		}()

		// Give InitVault a brief head start to capture storeA & gen and enter Argon2id KDF,
		// then switch active profile to Beta before store.Init finishes committing.
		deadline := time.Now().Add(5 * time.Second)
		switched := false
		for time.Now().Before(deadline) {
			if storeA.Initialized() {
				break
			}
			// Wait a tiny bit so InitVault has released svc.mu and started store.Init.
			time.Sleep(5 * time.Millisecond)
			if !switched {
				if err := svc.SelectProfile(profB.ID); err != nil {
					t.Fatal(err)
				}
				switched = true
			}
		}
		wg.Wait()

		if initErr != nil {
			t.Fatalf("CODEX-C-03: InitVault MUST NOT fail/discard credentials after commit when profile changed: %v", initErr)
		}
		if initRes == nil || initRes.TOTPSecret == "" || initRes.OfflineRecoveryKey == "" || len(initRes.RecoveryCodes) != 8 {
			t.Fatalf("CODEX-C-03: expected complete one-time credentials, got %+v", initRes)
		}
		if initRes.RootKey != nil {
			t.Fatalf("expected res.RootKey to be cleared")
		}
		// Audit log must have been written to storeA.
		if !storeA.Initialized() {
			t.Fatalf("expected storeA to be initialized")
		}
		entries, err := svc.profiles.VaultDir(profA.ID)
		if err != nil || entries == "" {
			t.Fatalf("unexpected vault dir error: %v", err)
		}
		// Active session must remain on Beta (locked), NOT overwritten by Alpha!
		if switched {
			st, err := svc.Status()
			if err != nil {
				t.Fatal(err)
			}
			if st.Profile == nil || st.Profile.ID != profB.ID {
				t.Fatalf("CODEX-C-03: active profile clobbered! got %+v want %s", st.Profile, profB.ID)
			}
			if st.Unlocked || svc.HasRootKeyInMemory() {
				t.Fatalf("CODEX-C-03: Beta session MUST remain locked with no rootKey in RAM")
			}
		}
		// Credentials returned by InitVault MUST successfully unlock Alpha.
		if err := svc.SelectProfile(profA.ID); err != nil {
			t.Fatal(err)
		}
		code, err := totp.GenerateCode(initRes.TOTPSecret, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.UnlockPassword("alice", "StrongMasterPass#2026!", code); err != nil {
			t.Fatalf("returned one-time credentials failed to unlock Alpha: %v", err)
		}
		auditRes, err := svc.ListAudit(20)
		if err != nil {
			t.Fatal(err)
		}
		foundInitOK := false
		for _, e := range auditRes.Events {
			if e.Action == "vault.init" && e.Status == "ok" {
				foundInitOK = true
				break
			}
		}
		if !foundInitOK {
			t.Fatalf("expected vault.init ok audit entry on storeA, got %+v", auditRes.Events)
		}
	})

	// 3. RecoverWithOfflineKey with concurrent Lock() during Argon2id/commit MUST still return credentials.
	t.Run("recover_concurrent_lock", func(t *testing.T) {
		svc, initRes, _, _ := initTestService(t)
		svc.Lock()

		var (
			recRes *vault.OfflineRecoveryResult
			recErr error
			wg     sync.WaitGroup
		)
		wg.Add(1)
		go func() {
			defer wg.Done()
			recRes, recErr = svc.RecoverWithOfflineKey(context.Background(), vault.OfflineRecoveryOptions{
				OfflineRecoveryKey: initRes.OfflineRecoveryKey,
				NewPassword:        "RecoveredMaster#2026!",
				RotateRecoveryKey:  true,
				ResetTOTP:          true,
			})
		}()

		time.Sleep(5 * time.Millisecond)
		svc.Lock()
		wg.Wait()

		if recErr != nil {
			t.Fatalf("CODEX-C-03: RecoverWithOfflineKey MUST NOT return ErrConflict after commit: %v", recErr)
		}
		if recRes == nil || recRes.NewRecoveryKey == "" || recRes.NewTOTPSecret == "" || len(recRes.NewRecoveryCodes) != 8 {
			t.Fatalf("CODEX-C-03: expected complete one-time recovery credentials, got %+v", recRes)
		}
		if recRes.RootKey != nil {
			t.Fatalf("expected res.RootKey to be cleared")
		}
		// Must be unlockable with the returned credentials!
		code, err := totp.GenerateCode(recRes.NewTOTPSecret, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.UnlockPassword("alice", "RecoveredMaster#2026!", code); err != nil {
			t.Fatalf("failed to unlock vault with returned recovery credentials: %v", err)
		}
	})

	// 4. Deterministic post-commit gen mismatch check for RecoverWithOfflineKey (switching profile).
	t.Run("recover_profile_switch_preserves_locked_target", func(t *testing.T) {
		svc, err := NewService(t.TempDir(), hwunlock.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}
		profA, err := svc.CreateProfile("Alpha", "", "", true)
		if err != nil {
			t.Fatal(err)
		}
		profB, err := svc.CreateProfile("Beta", "", "", false)
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.SelectProfile(profA.ID); err != nil {
			t.Fatal(err)
		}
		initRes, err := svc.InitVault(context.Background(), vault.InitOptions{
			Username: "alice",
			Password: "StrongMasterPass#2026!",
		})
		if err != nil {
			t.Fatal(err)
		}
		svc.Lock()

		var (
			recRes *vault.OfflineRecoveryResult
			recErr error
			wg     sync.WaitGroup
		)
		wg.Add(1)
		go func() {
			defer wg.Done()
			recRes, recErr = svc.RecoverWithOfflineKey(context.Background(), vault.OfflineRecoveryOptions{
				OfflineRecoveryKey: initRes.OfflineRecoveryKey,
				NewPassword:        "RecoveredMaster#2026!",
				RotateRecoveryKey:  true,
				ResetTOTP:          true,
			})
		}()
		time.Sleep(5 * time.Millisecond)
		if err := svc.SelectProfile(profB.ID); err != nil {
			t.Fatal(err)
		}
		wg.Wait()

		if recErr != nil {
			t.Fatalf("CODEX-C-03: RecoverWithOfflineKey returned error after profile switch: %v", recErr)
		}
		if recRes == nil || recRes.NewRecoveryKey == "" || recRes.NewTOTPSecret == "" || len(recRes.NewRecoveryCodes) != 8 {
			t.Fatalf("CODEX-C-03: missing one-time recovery credentials: %+v", recRes)
		}
		if recRes.RootKey != nil {
			t.Fatalf("expected res.RootKey to be cleared")
		}
		st, err := svc.Status()
		if err != nil {
			t.Fatal(err)
		}
		if st.Profile == nil || st.Profile.ID != profB.ID || st.Unlocked || svc.HasRootKeyInMemory() {
			t.Fatalf("CODEX-C-03: expected Beta locked without rootKey, got %+v mem=%t", st, svc.HasRootKeyInMemory())
		}
	})
}

func TestCodexC04WithSensitiveSessionRechecksAfterDecrypt(t *testing.T) {
	svc, _, _, _ := initTestService(t)

	// 1. Pre-cancelled ctx MUST abort after DecryptPayload without executing fn.
	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	called := false
	err := svc.withSensitiveSession(cancelledCtx, "test", func(_ *vault.Store, _ []byte, _ *vault.Snapshot, _ *vault.VaultPayload) error {
		called = true
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("CODEX-C-04: expected context.Canceled, got %v", err)
	}
	if called {
		t.Fatalf("CODEX-C-04: fn MUST NOT run when context is canceled")
	}

	// 2. Concurrent Lock() while withSensitiveSession runs in normal mode: no race, clean errors only.
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				svc.Lock()
			}
		}
	}()
	for range 50 {
		err := svc.withSensitiveSession(context.Background(), "race", func(_ *vault.Store, _ []byte, _ *vault.Snapshot, _ *vault.VaultPayload) error {
			return nil
		})
		if err != nil && !errors.Is(err, ErrVaultLocked) {
			close(stop)
			wg.Wait()
			t.Fatalf("unexpected error during concurrent lock: %v", err)
		}
	}
	close(stop)
	wg.Wait()

	// 3. Expired session returns ErrVaultLocked and wipes rootKey.
	svc2, _, _, _ := initTestService(t)
	svc2.mu.Lock()
	svc2.authSettings.AutoLockMinutes = 1
	svc2.lastActivity = time.Now().UTC().Add(-2 * time.Minute)
	svc2.mu.Unlock()
	called = false
	err = svc2.withSensitiveSession(context.Background(), "expired", func(_ *vault.Store, _ []byte, _ *vault.Snapshot, _ *vault.VaultPayload) error {
		called = true
		return nil
	})
	if !errors.Is(err, ErrVaultLocked) || called || svc2.HasRootKeyInMemory() {
		t.Fatalf("expected ErrVaultLocked, called=false, no rootKey; got err=%v called=%t mem=%t", err, called, svc2.HasRootKeyInMemory())
	}
}

func TestCodexC05StatusAutoLockRemainingCeilSubSecond(t *testing.T) {
	svc, _, _, _ := initTestService(t)

	svc.mu.Lock()
	setCopy := *svc.authSettings
	setCopy.AutoLockMinutes = 1
	svc.authSettings = &setCopy
	// Leave ~250ms remaining before expiry so int(rem.Seconds()) would have truncated to 0.
	svc.lastActivity = time.Now().UTC().Add(-(time.Minute - 250*time.Millisecond))
	svc.mu.Unlock()

	st, err := svc.Status()
	if err != nil {
		t.Fatal(err)
	}
	if !st.Unlocked {
		t.Fatalf("expected session to still be unlocked with ~250ms remaining")
	}
	if st.AutoLockRemaining != 1 {
		t.Fatalf("CODEX-C-05: expected AutoLockRemaining=1 for sub-second positive duration, got %d", st.AutoLockRemaining)
	}
}

func TestCodexC07ProtectedKeyErrorPropagationAndFallback(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _ := initTestService(t)
	tmp := t.TempDir()

	// Import a passphrase-protected key AND keep a second unlocked key in the same vault.
	const keyPass = "IndependentKey#2026!"
	protectedRec, protectedSum, err := pgp.GenerateKey(pgp.GenerateOptions{
		Name:       "Protected",
		Email:      "protected@example.com",
		Preset:     pgp.PresetEd25519,
		Passphrase: keyPass,
	})
	if err != nil {
		t.Fatal(err)
	}
	rawProtected, err := pgp.ExportPrivateKey(*protectedRec, keyPass, keyPass, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ImportKeys(ctx, rawProtected, pgp.SourceImported, true); err != nil {
		t.Fatal(err)
	}
	unlockedSum, err := svc.GenerateKey(ctx, pgp.GenerateOptions{
		Name:   "Unlocked",
		Email:  "unlocked@example.com",
		Preset: pgp.PresetEd25519,
	}, true)
	if err != nil {
		t.Fatal(err)
	}

	// Prepare text, file, and directory encrypted to the protected key.
	ctText, err := svc.EncryptText(ctx, "secret text", EncryptRequest{
		Recipients: []string{protectedSum.Fingerprint},
	})
	if err != nil {
		t.Fatal(err)
	}
	plainFile := filepath.Join(tmp, "plain.txt")
	encFile := filepath.Join(tmp, "plain.txt.gpg")
	decFile := filepath.Join(tmp, "dec.txt")
	if err := os.WriteFile(plainFile, []byte("secret file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.EncryptFile(ctx, plainFile, encFile, EncryptRequest{
		Recipients: []string{protectedSum.Fingerprint},
	}, nil); err != nil {
		t.Fatal(err)
	}
	srcDir := filepath.Join(tmp, "src")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "item.txt"), []byte("secret dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	encDir := filepath.Join(tmp, "src.tar.gz.gpg")
	decDir := filepath.Join(tmp, "dec-dir")
	if _, err := svc.EncryptDirectory(ctx, srcDir, encDir, EncryptRequest{
		Recipients: []string{protectedSum.Fingerprint},
	}, nil); err != nil {
		t.Fatal(err)
	}

	// Empty passphrase MUST surface "requires its independent passphrase" on all 3 paths.
	if _, _, err := svc.DecryptText(ctx, []byte(ctText), "", ""); err == nil || !strings.Contains(strings.ToLower(err.Error()), "requires its independent passphrase") {
		t.Fatalf("CODEX-C-07 DecryptText empty pass: got %v", err)
	}
	if _, err := svc.DecryptFileWithOptions(ctx, encFile, decFile, "", "", false, nil); err == nil || !strings.Contains(strings.ToLower(err.Error()), "requires its independent passphrase") {
		t.Fatalf("CODEX-C-07 DecryptFileWithOptions empty pass: got %v", err)
	}
	if _, err := svc.DecryptDirectory(ctx, encDir, decDir, "", "", false, nil); err == nil || !strings.Contains(strings.ToLower(err.Error()), "requires its independent passphrase") {
		t.Fatalf("CODEX-C-07 DecryptDirectory empty pass: got %v", err)
	}

	// Wrong passphrase MUST surface "invalid passphrase for key".
	if _, _, err := svc.DecryptText(ctx, []byte(ctText), "WrongPass#999!", ""); err == nil || !strings.Contains(strings.ToLower(err.Error()), "invalid passphrase for key") {
		t.Fatalf("CODEX-C-07 DecryptText wrong pass: got %v", err)
	}

	// Correct passphrase MUST succeed on all 3 paths.
	gotText, _, err := svc.DecryptText(ctx, []byte(ctText), keyPass, "")
	if err != nil || gotText != "secret text" {
		t.Fatalf("DecryptText with keyPass failed: got %q err=%v", gotText, err)
	}
	if _, err := svc.DecryptFileWithOptions(ctx, encFile, decFile, keyPass, "", false, nil); err != nil {
		t.Fatalf("DecryptFileWithOptions with keyPass failed: %v", err)
	}
	if _, err := svc.DecryptDirectory(ctx, encDir, decDir, keyPass, "", false, nil); err != nil {
		t.Fatalf("DecryptDirectory with keyPass failed: %v", err)
	}

	// Decryption targeting the UNLOCKED key MUST succeed even with empty keyPassphrase
	// while the protected key sits in the same keyring!
	ctUnlocked, err := svc.EncryptText(ctx, "unlocked text", EncryptRequest{
		Recipients: []string{unlockedSum.Fingerprint},
	})
	if err != nil {
		t.Fatal(err)
	}
	gotUnlocked, _, err := svc.DecryptText(ctx, []byte(ctUnlocked), "", "")
	if err != nil || gotUnlocked != "unlocked text" {
		t.Fatalf("CODEX-C-07: unrelated protected key broke unlocked decryption: got %q err=%v", gotUnlocked, err)
	}
	encUnlockedFile := filepath.Join(tmp, "unlocked.gpg")
	decUnlockedFile := filepath.Join(tmp, "unlocked.dec")
	if _, err := svc.EncryptFile(ctx, plainFile, encUnlockedFile, EncryptRequest{
		Recipients: []string{unlockedSum.Fingerprint},
	}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.DecryptFileWithOptions(ctx, encUnlockedFile, decUnlockedFile, "", "", false, nil); err != nil {
		t.Fatalf("CODEX-C-07: unrelated protected key broke unlocked file decryption: %v", err)
	}
}

func TestCodexC08BuildEncryptOptsHonorsSelectedSignerSubkey(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _ := initTestService(t)

	keySum, err := svc.GenerateKey(ctx, pgp.GenerateOptions{
		Name:   "Subkey Signer",
		Email:  "subkey@example.com",
		Preset: pgp.PresetEd25519,
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	// Rotate signing subkey so there are multiple signing subkeys distinct from the primary key.
	if _, err := svc.RotateSigningSubkey(ctx, keySum.Fingerprint, pgp.PresetEd25519, 365*24*time.Hour, ""); err != nil {
		t.Fatal(err)
	}

	var wantSubkeyFpr string
	if err := svc.withSensitiveSession(ctx, "inspect selected subkey", func(_ *vault.Store, _ []byte, _ *vault.Snapshot, payload *vault.VaultPayload) error {
		_, priv, _, err := pgp.SelectSigningKey(payload.Keys, keySum.Fingerprint, "", "", time.Now().UTC())
		if err != nil {
			return err
		}
		wantSubkeyFpr = pgp.FingerprintHex(&priv.PublicKey)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if wantSubkeyFpr == "" || strings.EqualFold(wantSubkeyFpr, keySum.Fingerprint) {
		t.Fatalf("expected active signing subkey distinct from primary %s, got %q", keySum.Fingerprint, wantSubkeyFpr)
	}

	ct, err := svc.EncryptText(ctx, "hello subkey", EncryptRequest{
		Recipients: []string{keySum.Fingerprint},
		SignerKey:  keySum.Fingerprint,
	})
	if err != nil {
		t.Fatal(err)
	}
	plain, res, err := svc.DecryptText(ctx, []byte(ct), "", "")
	if err != nil || plain != "hello subkey" {
		t.Fatalf("DecryptText failed: plain=%q err=%v", plain, err)
	}
	if !res.IsSigned || !res.SignatureValid {
		t.Fatalf("expected valid signature, got %+v", res)
	}
	if !strings.EqualFold(res.SignerFpr, wantSubkeyFpr) {
		t.Fatalf("CODEX-C-08: expected EncryptText to sign with subkey %s, got %s", wantSubkeyFpr, res.SignerFpr)
	}
}
