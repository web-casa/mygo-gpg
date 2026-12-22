package hwunlock

import (
	"context"
	"testing"
)

type stubDPAPIProvider struct {
	available bool
}

func (s *stubDPAPIProvider) Kind() SlotKind       { return SlotKindWindowsDPAPI }
func (s *stubDPAPIProvider) TrustTier() TrustTier { return TrustTierOSConvenience }
func (s *stubDPAPIProvider) Available() Capability {
	return Capability{Kind: SlotKindWindowsDPAPI, TrustTier: TrustTierOSConvenience, Available: s.available}
}
func (s *stubDPAPIProvider) Enroll(_ context.Context, _ string, _ uint64, _ string, _ []byte) (*HardwareSlot, error) {
	return &HardwareSlot{Kind: SlotKindWindowsDPAPI, TrustTier: TrustTierOSConvenience}, nil
}
func (s *stubDPAPIProvider) Unlock(_ context.Context, _ string, _ uint64, slot HardwareSlot, _ string) ([]byte, error) {
	return []byte(slot.Kind), nil
}
func (s *stubDPAPIProvider) Remove(_ context.Context, _ HardwareSlot) error { return nil }

func TestPiP211WindowsDPAPILegacyAliasCompatibility(t *testing.T) {
	stub := &stubDPAPIProvider{available: true}
	reg := NewRegistry(stub)

	// Direct lookup by new honest kind works.
	p, err := reg.Get(SlotKindWindowsDPAPI)
	if err != nil {
		t.Fatalf("PI-P2-11: Get(SlotKindWindowsDPAPI) failed: %v", err)
	}
	if p.Kind() != SlotKindWindowsDPAPI || p.TrustTier() != TrustTierOSConvenience {
		t.Fatalf("unexpected provider metadata: kind=%s tier=%s", p.Kind(), p.TrustTier())
	}

	// Legacy alias lookup MUST resolve transparently to SlotKindWindowsDPAPI provider.
	legacyP, err := reg.Get(SlotKindWindowsHelloTPM)
	if err != nil {
		t.Fatalf("PI-P2-11: Get(SlotKindWindowsHelloTPM) legacy alias failed: %v", err)
	}
	if legacyP != p {
		t.Fatalf("PI-P2-11: expected legacy alias to resolve to the registered SlotKindWindowsDPAPI provider")
	}

	// Capabilities reports only the honest SlotKindWindowsDPAPI kind.
	caps := reg.Capabilities()
	if len(caps) != 1 || caps[0].Kind != SlotKindWindowsDPAPI || caps[0].TrustTier != TrustTierOSConvenience {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}

	// SlotAAD preserves distinct legacy vs new kind values without colliding.
	legacySlot := HardwareSlot{SlotID: "s1", Kind: SlotKindWindowsHelloTPM, TrustTier: TrustTierOSConvenience}
	newSlot := HardwareSlot{SlotID: "s1", Kind: SlotKindWindowsDPAPI, TrustTier: TrustTierOSConvenience}
	if string(SlotAAD("v1", 1, legacySlot)) == string(SlotAAD("v1", 1, newSlot)) {
		t.Fatal("expected distinct SlotAAD between legacy and new slot kinds")
	}
}
