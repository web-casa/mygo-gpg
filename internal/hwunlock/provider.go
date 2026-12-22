package hwunlock

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/web-casa/mygo-gpg/internal/crypto"
)

// TrustTier distinguishes hardware-enforced cryptographic wrapping from OS keychain convenience storage.
type TrustTier string

const (
	// TrustTierHardware denotes genuine hardware-bound wrapping (e.g. Apple Secure Enclave Touch ID,
	// Windows Hello WebAuthn PRF, FIDO2 CTAP2 hmac-secret). Eligible for per-operation high-security confirmation.
	TrustTierHardware TrustTier = "hardware"
	// TrustTierOSConvenience denotes OS-level keychain/DPAPI convenience storage without independent
	// per-operation hardware cryptographic binding. Never permitted as high-security per-op confirmation root.
	TrustTierOSConvenience TrustTier = "os_convenience"
)

type SlotKind string

const (
	SlotKindMacOSTouchID    SlotKind = "macos_touchid"
	SlotKindWindowsHelloPRF SlotKind = "windows_hello_prf"
	SlotKindWindowsDPAPI    SlotKind = "windows_dpapi"
	// SlotKindWindowsHelloTPM is a deprecated legacy alias for SlotKindWindowsDPAPI,
	// retained so existing vaults with windows_hello_tpm slots continue unlocking and removing.
	SlotKindWindowsHelloTPM    SlotKind = "windows_hello_tpm"
	SlotKindFIDO2HMACSecret    SlotKind = "fido2_hmac_secret"
	SlotKindLinuxSecretService SlotKind = "linux_secret_service"
	SlotKindMockHardware       SlotKind = "mock_hardware"
	SlotKindMockConvenience    SlotKind = "mock_convenience"
)

var (
	ErrProviderUnavailable = errors.New("hardware unlock provider is not available on this host")
	ErrUserCanceled        = errors.New("hardware unlock canceled by user")
	ErrHighSecTierRequired = errors.New("high-security per-operation confirmation requires a hardware-backed unlock slot")
	ErrNonInteractive      = errors.New("hardware unlock interaction is disabled in non-interactive mode")
)

type nonInteractiveCtxKey struct{}

// WithNonInteractive marks ctx so hardware unlock enrollment, unlock, and PIN prompts fail fast
// without touching OS biometric APIs or HID devices.
func WithNonInteractive(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, nonInteractiveCtxKey{}, true)
}

// IsNonInteractive reports whether ctx disables hardware unlock interaction.
func IsNonInteractive(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(nonInteractiveCtxKey{}).(bool)
	return v
}

type Capability struct {
	Kind                 SlotKind  `json:"kind"`
	TrustTier            TrustTier `json:"trust_tier"`
	Available            bool      `json:"available"`
	DisplaysPromptReason bool      `json:"displays_prompt_reason"`
	Reason               string    `json:"reason,omitempty"`
}

// HardwareSlot stores the public metadata and wrapped rootKey blob for a bound biometric/Passkey device.
type HardwareSlot struct {
	SlotID         string           `json:"slot_id"`
	Label          string           `json:"label"`
	Kind           SlotKind         `json:"kind"`
	TrustTier      TrustTier        `json:"trust_tier"`
	CredentialID   string           `json:"credential_id,omitempty"`
	Salt           string           `json:"salt,omitempty"`
	WrappedRootKey crypto.SealedBox `json:"wrapped_root_key,omitempty"`
	ExternalBlob   string           `json:"external_blob,omitempty"` // e.g. Secure Enclave ECIES ciphertext
	CreatedAt      time.Time        `json:"created_at"`
}

// SlotAAD returns the canonical length-prefixed AAD for a hardware unlock slot,
// binding TrustTier and ExternalBlob digest in addition to vaultID, slotID, kind, credentialID, and keyEpoch.
func SlotAAD(vaultID string, keyEpoch uint64, slot HardwareSlot) []byte {
	credDigest := crypto.SHA256Hex([]byte(slot.CredentialID))
	extDigest := crypto.SHA256Hex([]byte(slot.ExternalBlob))
	return crypto.BuildAAD(
		"mygogpg", "v1", "slot",
		vaultID, "hardware",
		slot.SlotID, string(slot.Kind), string(slot.TrustTier), credDigest, extDigest,
		strconv.FormatUint(keyEpoch, 10),
	)
}

type Provider interface {
	Kind() SlotKind
	TrustTier() TrustTier
	Available() Capability
	Enroll(ctx context.Context, vaultID string, keyEpoch uint64, label string, rootKey []byte) (*HardwareSlot, error)
	Unlock(ctx context.Context, vaultID string, keyEpoch uint64, slot HardwareSlot, promptReason string) ([]byte, error)
	Remove(ctx context.Context, slot HardwareSlot) error
}

type Registry struct {
	mu        sync.RWMutex
	providers map[SlotKind]Provider
}

func NewRegistry(providers ...Provider) *Registry {
	r := &Registry{providers: make(map[SlotKind]Provider, len(providers))}
	for _, p := range providers {
		if p != nil {
			r.providers[p.Kind()] = p
		}
	}
	return r
}

func (r *Registry) Register(p Provider) {
	if p == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.providers[p.Kind()] = p
}

// SetFIDO2PINProvider registers an interactive PIN prompt on any registered CTAP2 FIDO2Provider.
func (r *Registry) SetFIDO2PINProvider(fn FIDO2PINProvider) {
	if r == nil {
		return
	}
	r.mu.RLock()
	var targets []*FIDO2Provider
	for _, p := range r.providers {
		if fp, ok := p.(*FIDO2Provider); ok {
			targets = append(targets, fp)
		}
	}
	r.mu.RUnlock()
	for _, fp := range targets {
		fp.SetPINProvider(fn)
	}
}

func (r *Registry) Get(kind SlotKind) (Provider, error) {
	if r == nil {
		return nil, fmt.Errorf("%w: %s", ErrProviderUnavailable, kind)
	}
	r.mu.RLock()
	p, ok := r.providers[kind]
	if !ok && kind == SlotKindWindowsHelloTPM {
		p, ok = r.providers[SlotKindWindowsDPAPI]
	}
	r.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrProviderUnavailable, kind)
	}
	capInfo := p.Available()
	if !capInfo.Available {
		return nil, fmt.Errorf("%w (%s): %s", ErrProviderUnavailable, kind, capInfo.Reason)
	}
	return p, nil
}

func (r *Registry) Capabilities() []Capability {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	list := make([]Provider, 0, len(r.providers))
	for _, p := range r.providers {
		list = append(list, p)
	}
	r.mu.RUnlock()
	out := make([]Capability, 0, len(list))
	for _, p := range list {
		out = append(out, p.Available())
	}
	return out
}

// Enroll dispatches enrollment to the provider for kind unless ctx forbids interaction.
func (r *Registry) Enroll(ctx context.Context, kind SlotKind, vaultID string, keyEpoch uint64, label string, rootKey []byte) (*HardwareSlot, error) {
	if IsNonInteractive(ctx) {
		return nil, ErrNonInteractive
	}
	p, err := r.Get(kind)
	if err != nil {
		return nil, err
	}
	return p.Enroll(ctx, vaultID, keyEpoch, label, rootKey)
}

// Unlock dispatches unlock to the provider for slot.Kind unless ctx forbids interaction.
func (r *Registry) Unlock(ctx context.Context, vaultID string, keyEpoch uint64, slot HardwareSlot, promptReason string) ([]byte, error) {
	if IsNonInteractive(ctx) {
		return nil, ErrNonInteractive
	}
	p, err := r.Get(slot.Kind)
	if err != nil {
		return nil, err
	}
	return p.Unlock(ctx, vaultID, keyEpoch, slot, promptReason)
}
