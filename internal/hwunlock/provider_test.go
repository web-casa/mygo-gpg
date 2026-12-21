package hwunlock

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/web-casa/mygo-gpg/internal/crypto"
)

func TestRegistryAndMockProviderTrustTierContract(t *testing.T) {
	hw := NewMockProvider(TrustTierHardware)
	conv := NewMockProvider(TrustTierOSConvenience)

	if hw.Kind() != SlotKindMockHardware || hw.TrustTier() != TrustTierHardware {
		t.Fatalf("unexpected hw provider metadata: kind=%s tier=%s", hw.Kind(), hw.TrustTier())
	}
	if conv.Kind() != SlotKindMockConvenience || conv.TrustTier() != TrustTierOSConvenience {
		t.Fatalf("unexpected conv provider metadata: kind=%s tier=%s", conv.Kind(), conv.TrustTier())
	}

	// Nil registry must fail gracefully.
	var nilReg *Registry
	if caps := nilReg.Capabilities(); caps != nil {
		t.Fatalf("expected nil capabilities for nil registry, got %+v", caps)
	}
	if _, err := nilReg.Get(SlotKindMockHardware); !errors.Is(err, ErrProviderUnavailable) {
		t.Fatalf("expected ErrProviderUnavailable on nil registry, got %v", err)
	}
	nilReg.SetFIDO2PINProvider(nil) // must not panic

	reg := NewRegistry(hw, nil)
	reg.Register(nil) // must be ignored safely
	reg.Register(conv)

	// Capabilities reports both providers.
	caps := reg.Capabilities()
	if len(caps) != 2 {
		t.Fatalf("expected 2 capabilities, got %d (%+v)", len(caps), caps)
	}
	seen := map[SlotKind]TrustTier{}
	for _, c := range caps {
		if !c.Available {
			t.Fatalf("expected capability %s available: %+v", c.Kind, c)
		}
		seen[c.Kind] = c.TrustTier
	}
	if seen[SlotKindMockHardware] != TrustTierHardware || seen[SlotKindMockConvenience] != TrustTierOSConvenience {
		t.Fatalf("unexpected trust tiers in capabilities: %+v", seen)
	}

	// Unknown provider kind -> ErrProviderUnavailable.
	if _, err := reg.Get(SlotKind("nonexistent")); !errors.Is(err, ErrProviderUnavailable) {
		t.Fatalf("expected ErrProviderUnavailable for unknown kind, got %v", err)
	}

	// Unavailable provider reports graceful reason.
	conv.AvailableFlag = false
	if c := conv.Available(); c.Available || c.Reason == "" {
		t.Fatalf("expected unavailable capability with reason, got %+v", c)
	}
	if _, err := reg.Get(conv.Kind()); !errors.Is(err, ErrProviderUnavailable) {
		t.Fatalf("expected ErrProviderUnavailable when AvailableFlag=false, got %v", err)
	}

	// SetFIDO2PINProvider propagates to registered FIDO2Provider.
	fp := NewFIDO2Provider(nil)
	reg.Register(fp)
	called := false
	reg.SetFIDO2PINProvider(func(context.Context) (string, error) {
		called = true
		return "9999", nil
	})
	if fn := fp.getPINProvider(); fn == nil {
		t.Fatal("expected SetFIDO2PINProvider to attach PIN callback")
	} else if pin, err := fn(context.Background()); err != nil || pin != "9999" || !called {
		t.Fatalf("unexpected PIN callback result: %q err=%v called=%v", pin, err, called)
	}

	// Full Enroll / Unlock / Remove lifecycle on MockProvider.
	rootKey, err := crypto.RandomBytes(32)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	slot, err := hw.Enroll(ctx, "vault-1", 2, "Mock Key", rootKey)
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	got, err := hw.Unlock(ctx, "vault-1", 2, *slot, "Confirm")
	if err != nil || !bytes.Equal(got, rootKey) {
		t.Fatalf("Unlock mismatch: err=%v equal=%v", err, bytes.Equal(got, rootKey))
	}
	if hw.UnlockCalls != 1 {
		t.Fatalf("expected UnlockCalls=1, got %d", hw.UnlockCalls)
	}
	// Canceled ctx & NextErr propagation.
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := hw.Enroll(cancelCtx, "vault-1", 2, "Mock", rootKey); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on Enroll, got %v", err)
	}
	if _, err := hw.Unlock(cancelCtx, "vault-1", 2, *slot, "Confirm"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on Unlock, got %v", err)
	}
	hw.NextErr = ErrUserCanceled
	if _, err := hw.Enroll(ctx, "vault-1", 2, "Mock", rootKey); !errors.Is(err, ErrUserCanceled) {
		t.Fatalf("expected ErrUserCanceled on Enroll NextErr, got %v", err)
	}
	hw.NextErr = ErrUserCanceled
	if _, err := hw.Unlock(ctx, "vault-1", 2, *slot, "Confirm"); !errors.Is(err, ErrUserCanceled) {
		t.Fatalf("expected ErrUserCanceled on Unlock NextErr, got %v", err)
	}
	// Remove wipes secret so subsequent Unlock fails.
	if err := hw.Remove(ctx, *slot); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if _, err := hw.Unlock(ctx, "vault-1", 2, *slot, "Confirm"); err == nil {
		t.Fatal("expected Unlock after Remove to fail")
	}
	// FIDO2Provider with nil opener reports unavailable gracefully.
	if c := fp.Available(); c.Available || c.Reason == "" {
		t.Fatalf("expected nil-opener FIDO2Provider unavailable with reason, got %+v", c)
	}
	if _, err := fp.Enroll(ctx, "v", 1, "l", rootKey); !errors.Is(err, ErrProviderUnavailable) {
		t.Fatalf("expected ErrProviderUnavailable on nil-opener Enroll, got %v", err)
	}
	if _, err := fp.Unlock(ctx, "v", 1, *slot, "r"); !errors.Is(err, ErrProviderUnavailable) {
		t.Fatalf("expected ErrProviderUnavailable on nil-opener Unlock, got %v", err)
	}
	if err := fp.Remove(ctx, *slot); err != nil {
		t.Fatalf("expected nil error on FIDO2 Remove, got %v", err)
	}
}
