package hwunlock

import (
	"context"
	"errors"
	"testing"
)

func TestNonInteractiveGuardAndDisplaysPromptReason(t *testing.T) {
	hwMock := NewMockProvider(TrustTierHardware)
	convMock := NewMockProvider(TrustTierOSConvenience)
	if !hwMock.Available().DisplaysPromptReason {
		t.Fatal("expected hardware mock default DisplaysPromptReason=true")
	}
	if convMock.Available().DisplaysPromptReason {
		t.Fatal("expected convenience mock default DisplaysPromptReason=false")
	}
	hwMock.DisplaysPromptReason = false
	if hwMock.Available().DisplaysPromptReason {
		t.Fatal("expected configurable DisplaysPromptReason=false on mock")
	}
	hwMock.DisplaysPromptReason = true

	// FIDO2 never displays promptReason on OS/device prompt.
	fido := NewFIDO2Provider(nil)
	if fido.Available().DisplaysPromptReason {
		t.Fatal("expected FIDO2Provider DisplaysPromptReason=false")
	}

	reg := NewRegistry(hwMock, convMock, fido)
	niCtx := WithNonInteractive(context.Background())
	if !IsNonInteractive(niCtx) {
		t.Fatal("expected IsNonInteractive(niCtx) == true")
	}
	if IsNonInteractive(context.Background()) {
		t.Fatal("expected IsNonInteractive(background) == false")
	}

	rootKey := make([]byte, 32)
	if _, err := reg.Enroll(niCtx, SlotKindMockHardware, "v1", 1, "test", rootKey); !errors.Is(err, ErrNonInteractive) {
		t.Fatalf("expected ErrNonInteractive from Registry.Enroll, got %v", err)
	}
	slot, err := reg.Enroll(context.Background(), SlotKindMockHardware, "v1", 1, "test", rootKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Unlock(niCtx, "v1", 1, *slot, "reason"); !errors.Is(err, ErrNonInteractive) {
		t.Fatalf("expected ErrNonInteractive from Registry.Unlock, got %v", err)
	}
	if hwMock.UnlockCalls != 0 {
		t.Fatalf("expected non-interactive Unlock not to touch provider, calls=%d", hwMock.UnlockCalls)
	}

	// Direct FIDO2 provider calls and PIN callback also fail fast with ErrNonInteractive.
	if _, err := fido.Enroll(niCtx, "v1", 1, "fido", rootKey); !errors.Is(err, ErrNonInteractive) {
		t.Fatalf("expected ErrNonInteractive from FIDO2Provider.Enroll, got %v", err)
	}
	if _, err := fido.Unlock(niCtx, "v1", 1, HardwareSlot{Kind: SlotKindFIDO2HMACSecret}, "reason"); !errors.Is(err, ErrNonInteractive) {
		t.Fatalf("expected ErrNonInteractive from FIDO2Provider.Unlock, got %v", err)
	}
	pinCalled := false
	if _, err := ctap2ObtainPinToken(niCtx, nil, 0, 2, func(context.Context) (string, error) {
		pinCalled = true
		return "123456", nil
	}); !errors.Is(err, ErrNonInteractive) || pinCalled {
		t.Fatalf("expected ErrNonInteractive without calling pinProvider, err=%v called=%v", err, pinCalled)
	}
}
