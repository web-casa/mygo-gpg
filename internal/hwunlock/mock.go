package hwunlock

import (
	"context"
	"encoding/base64"
	"errors"
	"sync"
	"time"

	"github.com/web-casa/mygo-gpg/internal/crypto"
)

// MockProvider implements an in-memory software provider for deterministic M1/M2 testing of both
// hardware-tier and OS-convenience-tier enrollment, unlock, cancellation, and high-security flows.
type MockProvider struct {
	kind                 SlotKind
	tier                 TrustTier
	mu                   sync.Mutex
	secrets              map[string][]byte // slotID -> simulated hardware PRF secret
	NextErr              error
	AvailableFlag        bool
	DisplaysPromptReason bool
	UnlockCalls          int
}

func NewMockProvider(tier TrustTier) *MockProvider {
	kind := SlotKindMockHardware
	if tier == TrustTierOSConvenience {
		kind = SlotKindMockConvenience
	}
	return &MockProvider{
		kind:                 kind,
		tier:                 tier,
		secrets:              make(map[string][]byte),
		AvailableFlag:        true,
		DisplaysPromptReason: tier == TrustTierHardware,
	}
}

func (m *MockProvider) Kind() SlotKind       { return m.kind }
func (m *MockProvider) TrustTier() TrustTier { return m.tier }

func (m *MockProvider) Available() Capability {
	m.mu.Lock()
	defer m.mu.Unlock()
	reason := ""
	if !m.AvailableFlag {
		reason = "disabled by test"
	}
	return Capability{
		Kind:                 m.kind,
		TrustTier:            m.tier,
		Available:            m.AvailableFlag,
		DisplaysPromptReason: m.DisplaysPromptReason,
		Reason:               reason,
	}
}

func (m *MockProvider) Enroll(ctx context.Context, vaultID string, keyEpoch uint64, label string, rootKey []byte) (*HardwareSlot, error) {
	if IsNonInteractive(ctx) {
		return nil, ErrNonInteractive
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.NextErr != nil {
		err := m.NextErr
		m.NextErr = nil
		return nil, err
	}
	slotID, err := crypto.NewUUIDv4()
	if err != nil {
		return nil, err
	}
	credID, err := crypto.NewUUIDv4()
	if err != nil {
		return nil, err
	}
	salt, err := crypto.RandomBytes(32)
	if err != nil {
		return nil, err
	}
	hwSecret, err := crypto.RandomBytes(32)
	if err != nil {
		return nil, err
	}

	slot := HardwareSlot{
		SlotID:       slotID,
		Label:        label,
		Kind:         m.kind,
		TrustTier:    m.tier,
		CredentialID: credID,
		Salt:         base64.StdEncoding.EncodeToString(salt),
		CreatedAt:    time.Now().UTC(),
	}
	aad := SlotAAD(vaultID, keyEpoch, slot)
	kek, err := crypto.DeriveHKDF(hwSecret, salt, aad, 32)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(kek)

	box, err := crypto.EncryptWithAAD(kek, rootKey, aad)
	if err != nil {
		return nil, err
	}
	slot.WrappedRootKey = box
	m.secrets[slotID] = hwSecret
	return &slot, nil
}

func (m *MockProvider) Unlock(ctx context.Context, vaultID string, keyEpoch uint64, slot HardwareSlot, _ string) ([]byte, error) {
	if IsNonInteractive(ctx) {
		return nil, ErrNonInteractive
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.UnlockCalls++
	if m.NextErr != nil {
		err := m.NextErr
		m.NextErr = nil
		return nil, err
	}
	hwSecret, ok := m.secrets[slot.SlotID]
	if !ok {
		return nil, errors.New("mock hardware credential not found")
	}
	salt, err := base64.StdEncoding.DecodeString(slot.Salt)
	if err != nil {
		return nil, err
	}
	aad := SlotAAD(vaultID, keyEpoch, slot)
	kek, err := crypto.DeriveHKDF(hwSecret, salt, aad, 32)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(kek)
	return crypto.DecryptWithAAD(kek, slot.WrappedRootKey, aad)
}

func (m *MockProvider) Remove(_ context.Context, slot HardwareSlot) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.secrets[slot.SlotID]; ok {
		crypto.ZeroBytes(s)
		delete(m.secrets, slot.SlotID)
	}
	return nil
}
