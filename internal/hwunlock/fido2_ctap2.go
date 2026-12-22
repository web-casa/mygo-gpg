package hwunlock

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"sync"
	"time"

	"github.com/web-casa/mygo-gpg/internal/crypto"
)

// CTAPHID & CTAP2 protocol constants (FIDO Alliance CTAP 2.1 specification).
const (
	ctaphidPacketSize = 64
	ctaphidBroadcast  = uint32(0xFFFFFFFF)

	ctaphidCmdInit      = byte(0x86)
	ctaphidCmdCBOR      = byte(0x90)
	ctaphidCmdCancel    = byte(0x91)
	ctaphidCmdError     = byte(0xBF)
	ctaphidCmdKeepalive = byte(0xBB)

	ctap2CmdMakeCredential = byte(0x01)
	ctap2CmdGetAssertion   = byte(0x02)
	ctap2CmdGetInfo        = byte(0x04)
	ctap2CmdClientPIN      = byte(0x06)

	ctap2StatusOK                = byte(0x00)
	ctap2StatusOperationDenied   = byte(0x27)
	ctap2StatusKeepaliveCancel   = byte(0x2D)
	ctap2StatusNoCredentials     = byte(0x2E)
	ctap2StatusPINInvalid        = byte(0x31)
	ctap2StatusPINBlocked        = byte(0x32)
	ctap2StatusPINAuthInvalid    = byte(0x33)
	ctap2StatusPINAuthBlocked    = byte(0x34)
	ctap2StatusPINNotSet         = byte(0x35)
	ctap2StatusPINRequired       = byte(0x36)
	ctap2StatusActionTimeout     = byte(0x3A)
	ctap2StatusUPRequired        = byte(0x3B)
	ctap2StatusUVBlocked         = byte(0x3C)

	maxCTAP2PINAttempts = 3
	defaultFIDO2Timeout = 60 * time.Second

	fido2RPID   = "mygo-gpg.local"
	fido2RPName = "mygo-gpg"
)

var (
	errCTAP2PINInvalid            = errors.New("FIDO2 ClientPIN is incorrect")
	errCTAP2PINBlocked            = errors.New("FIDO2 ClientPIN is blocked (too many failed attempts; reset required)")
	errCTAP2PINAuthBlocked        = errors.New("FIDO2 ClientPIN authentication is temporarily blocked (remove and reinsert security key)")
	errCTAP2UVBlocked             = errors.New("FIDO2 user verification is locked/blocked")
	errCTAP2NoCredentials         = errors.New("FIDO2 credential not recognized by attached security key")
	errCTAP2UnsupportedCapability = errors.New("attached FIDO2 authenticator lacks required capability")
)

func isAbortFIDO2Error(err error) bool {
	return errors.Is(err, ErrUserCanceled) ||
		errors.Is(err, ErrNonInteractive) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, errCTAP2PINBlocked) ||
		errors.Is(err, errCTAP2PINAuthBlocked) ||
		errors.Is(err, errCTAP2UVBlocked)
}

// HIDDevice represents an open raw 64-byte CTAPHID transport (real /dev/hidraw or test simulator).
type HIDDevice interface {
	WritePacket(ctx context.Context, pkt []byte) error
	ReadPacket(ctx context.Context) ([]byte, error)
	Close() error
}

// HIDOpener discovers and opens a FIDO2 CTAP2 authenticator HID device.
type HIDOpener interface {
	Probe() (available bool, reason string)
	Open(ctx context.Context) (HIDDevice, error)
}

// MultiHIDOpener optionally enumerates all attached FIDO2 CTAP2 authenticators so Unlock
// can skip keys that do not recognize the slot credential (CTAP2_ERR_NO_CREDENTIALS).
type MultiHIDOpener interface {
	HIDOpener
	Enumerate(ctx context.Context) ([]func(context.Context) (HIDDevice, error), error)
}

// FIDO2PINProvider supplies a user PIN for PIN-only CTAP2 authenticators that lack built-in UV.
type FIDO2PINProvider func(ctx context.Context) (string, error)

// FIDO2Provider implements cross-platform CTAP2 hmac-secret hardware unlock (TrustTierHardware).
type FIDO2Provider struct {
	opener      HIDOpener
	pinMu       sync.RWMutex
	pinProvider FIDO2PINProvider
}

func NewFIDO2Provider(opener HIDOpener) *FIDO2Provider {
	return &FIDO2Provider{opener: opener}
}

// WithPINProvider configures an optional PIN callback for PIN-only FIDO2 security keys.
func (p *FIDO2Provider) WithPINProvider(fn FIDO2PINProvider) *FIDO2Provider {
	p.SetPINProvider(fn)
	return p
}

// SetPINProvider replaces the PIN callback safely for concurrent callers.
func (p *FIDO2Provider) SetPINProvider(fn FIDO2PINProvider) {
	p.pinMu.Lock()
	p.pinProvider = fn
	p.pinMu.Unlock()
}

func (p *FIDO2Provider) getPINProvider() FIDO2PINProvider {
	p.pinMu.RLock()
	fn := p.pinProvider
	p.pinMu.RUnlock()
	return fn
}

func (p *FIDO2Provider) Kind() SlotKind       { return SlotKindFIDO2HMACSecret }
func (p *FIDO2Provider) TrustTier() TrustTier { return TrustTierHardware }

func (p *FIDO2Provider) Available() Capability {
	capOut := Capability{
		Kind:                 SlotKindFIDO2HMACSecret,
		TrustTier:            TrustTierHardware,
		DisplaysPromptReason: false,
	}
	if p.opener == nil {
		capOut.Reason = "no FIDO2 HID transport configured on this platform"
		return capOut
	}
	ok, reason := p.opener.Probe()
	capOut.Available = ok
	capOut.Reason = reason
	return capOut
}

func (p *FIDO2Provider) Enroll(ctx context.Context, vaultID string, keyEpoch uint64, label string, rootKey []byte) (*HardwareSlot, error) {
	if IsNonInteractive(ctx) {
		return nil, ErrNonInteractive
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultFIDO2Timeout)
		defer cancel()
	}
	if p.opener == nil {
		return nil, ErrProviderUnavailable
	}
	if multi, ok := p.opener.(MultiHIDOpener); ok {
		openFns, err := multi.Enumerate(ctx)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrProviderUnavailable, err)
		}
		if len(openFns) == 0 {
			return nil, fmt.Errorf("%w: no FIDO2 device found", ErrProviderUnavailable)
		}
		var lastErr error
		var openedAny bool
		for _, openFn := range openFns {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			dev, err := openFn(ctx)
			if err != nil {
				lastErr = err
				continue
			}
			openedAny = true
			slot, err := p.enrollWithDevice(ctx, dev, vaultID, keyEpoch, label, rootKey)
			_ = dev.Close()
			if err == nil {
				return slot, nil
			}
			if isAbortFIDO2Error(err) {
				return nil, err
			}
			lastErr = err
		}
		if !openedAny && lastErr != nil {
			return nil, fmt.Errorf("%w: %v", ErrProviderUnavailable, lastErr)
		}
		return nil, lastErr
	}

	dev, err := p.opener.Open(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrProviderUnavailable, err)
	}
	defer func() { _ = dev.Close() }()

	return p.enrollWithDevice(ctx, dev, vaultID, keyEpoch, label, rootKey)
}

func (p *FIDO2Provider) enrollWithDevice(ctx context.Context, dev HIDDevice, vaultID string, keyEpoch uint64, label string, rootKey []byte) (*HardwareSlot, error) {
	cid, err := ctaphidInit(ctx, dev)
	if err != nil {
		return nil, err
	}
	info, err := ctap2GetInfo(ctx, dev, cid)
	if err != nil {
		return nil, err
	}
	if !info.HasHMACSecret {
		return nil, fmt.Errorf("%w: attached FIDO2 authenticator does not support the hmac-secret extension", errCTAP2UnsupportedCapability)
	}
	if !info.HasInternalUV && !info.HasClientPIN {
		return nil, fmt.Errorf("%w: FIDO2 security key has neither built-in user verification (UV) nor ClientPIN configured; set a FIDO2 PIN before enrolling for hardware-tier unlock", errCTAP2UnsupportedCapability)
	}

	slotID, err := crypto.NewUUIDv4()
	if err != nil {
		return nil, err
	}
	salt, err := crypto.RandomBytes(32)
	if err != nil {
		return nil, err
	}
	if label == "" {
		label = "FIDO2 Security Key (" + slotID[:8] + ")"
	}

	pinProvider := p.getPINProvider()
	credID, err := ctap2MakeHMACSecretCredential(ctx, dev, cid, slotID, label, info, pinProvider)
	if err != nil {
		return nil, err
	}

	hwSecret, err := ctap2GetHMACSecret(ctx, dev, cid, credID, salt, info, pinProvider)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(hwSecret)

	slot := HardwareSlot{
		SlotID:       slotID,
		Label:        label,
		Kind:         SlotKindFIDO2HMACSecret,
		TrustTier:    TrustTierHardware,
		CredentialID: base64.RawURLEncoding.EncodeToString(credID),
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
	return &slot, nil
}

func (p *FIDO2Provider) Unlock(ctx context.Context, vaultID string, keyEpoch uint64, slot HardwareSlot, _ string) ([]byte, error) {
	if IsNonInteractive(ctx) {
		return nil, ErrNonInteractive
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultFIDO2Timeout)
		defer cancel()
	}
	if p.opener == nil {
		return nil, ErrProviderUnavailable
	}
	credID, err := base64.RawURLEncoding.DecodeString(slot.CredentialID)
	if err != nil || len(credID) == 0 {
		return nil, errors.New("invalid FIDO2 credential ID in slot")
	}
	salt, err := base64.StdEncoding.DecodeString(slot.Salt)
	if err != nil || len(salt) != 32 {
		return nil, errors.New("invalid 32-byte hmac-secret salt in slot")
	}

	if multi, ok := p.opener.(MultiHIDOpener); ok {
		openFns, err := multi.Enumerate(ctx)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrProviderUnavailable, err)
		}
		if len(openFns) == 0 {
			return nil, fmt.Errorf("%w: no FIDO2 device found", ErrProviderUnavailable)
		}
		var lastErr error
		var openedAny bool
		for _, openFn := range openFns {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			dev, err := openFn(ctx)
			if err != nil {
				lastErr = err
				continue
			}
			openedAny = true
			rootKey, err := p.unlockWithDevice(ctx, dev, vaultID, keyEpoch, slot, credID, salt)
			_ = dev.Close()
			if err == nil {
				return rootKey, nil
			}
			if isAbortFIDO2Error(err) {
				return nil, err
			}
			lastErr = err
		}
		if !openedAny && lastErr != nil {
			return nil, fmt.Errorf("%w: %v", ErrProviderUnavailable, lastErr)
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, errCTAP2NoCredentials
	}

	dev, err := p.opener.Open(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrProviderUnavailable, err)
	}
	defer func() { _ = dev.Close() }()

	return p.unlockWithDevice(ctx, dev, vaultID, keyEpoch, slot, credID, salt)
}

func (p *FIDO2Provider) unlockWithDevice(ctx context.Context, dev HIDDevice, vaultID string, keyEpoch uint64, slot HardwareSlot, credID, salt []byte) ([]byte, error) {
	cid, err := ctaphidInit(ctx, dev)
	if err != nil {
		return nil, err
	}
	info, err := ctap2GetInfo(ctx, dev, cid)
	if err != nil {
		return nil, err
	}
	if !info.HasHMACSecret {
		return nil, fmt.Errorf("%w: attached FIDO2 authenticator does not support hmac-secret", errCTAP2UnsupportedCapability)
	}
	if !info.HasInternalUV && !info.HasClientPIN {
		return nil, fmt.Errorf("%w: FIDO2 security key lacks user verification (UV) and ClientPIN", errCTAP2UnsupportedCapability)
	}

	hwSecret, err := ctap2GetHMACSecret(ctx, dev, cid, credID, salt, info, p.getPINProvider())
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(hwSecret)

	aad := SlotAAD(vaultID, keyEpoch, slot)
	kek, err := crypto.DeriveHKDF(hwSecret, salt, aad, 32)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(kek)

	return crypto.DecryptWithAAD(kek, slot.WrappedRootKey, aad)
}

func (p *FIDO2Provider) Remove(_ context.Context, _ HardwareSlot) error { return nil }

// ---- CTAPHID Framing Layer ----

func ctaphidInit(ctx context.Context, dev HIDDevice) (uint32, error) {
	nonce, err := crypto.RandomBytes(8)
	if err != nil {
		return 0, err
	}
	resp, err := ctaphidExchange(ctx, dev, ctaphidBroadcast, ctaphidCmdInit, nonce)
	if err != nil {
		return 0, fmt.Errorf("CTAPHID_INIT failed: %w", err)
	}
	if len(resp) < 17 || !bytes.Equal(resp[:8], nonce) {
		return 0, errors.New("CTAPHID_INIT response nonce mismatch")
	}
	cid := binary.BigEndian.Uint32(resp[8:12])
	if cid == 0 || cid == ctaphidBroadcast {
		return 0, fmt.Errorf("invalid allocated CTAPHID channel 0x%08x", cid)
	}
	return cid, nil
}

func ctaphidExchange(ctx context.Context, dev HIDDevice, cid uint32, cmd byte, payload []byte) ([]byte, error) {
	if len(payload) > 7609 {
		return nil, errors.New("CTAPHID payload exceeds maximum frame capacity")
	}
	// Send INIT packet (7-byte header + up to 57 bytes payload).
	pkt := make([]byte, ctaphidPacketSize)
	binary.BigEndian.PutUint32(pkt[0:4], cid)
	pkt[4] = cmd
	binary.BigEndian.PutUint16(pkt[5:7], uint16(len(payload)))
	n := copy(pkt[7:], payload)
	if err := dev.WritePacket(ctx, pkt); err != nil {
		return nil, err
	}

	// Send CONT packets (5-byte header + up to 59 bytes payload each).
	seq := byte(0)
	for offset := n; offset < len(payload); seq++ {
		if seq > 127 {
			return nil, errors.New("CTAPHID sequence overflow")
		}
		cp := make([]byte, ctaphidPacketSize)
		binary.BigEndian.PutUint32(cp[0:4], cid)
		cp[4] = seq
		written := copy(cp[5:], payload[offset:])
		offset += written
		if err := dev.WritePacket(ctx, cp); err != nil {
			return nil, err
		}
	}

	// Receive response (skipping KEEPALIVE status packets while waiting for touch/UV).
	for {
		if ctx != nil && ctx.Err() != nil {
			_ = ctaphidSendCancel(dev, cid)
			return nil, ErrUserCanceled
		}
		first, err := dev.ReadPacket(ctx)
		if err != nil {
			if ctx != nil && ctx.Err() != nil {
				_ = ctaphidSendCancel(dev, cid)
				return nil, ErrUserCanceled
			}
			return nil, err
		}
		if len(first) < 7 {
			continue
		}
		respCID := binary.BigEndian.Uint32(first[0:4])
		if respCID != cid {
			continue
		}
		respCmd := first[4]
		if respCmd == ctaphidCmdKeepalive {
			continue
		}
		if respCmd == ctaphidCmdError {
			code := byte(0)
			if len(first) > 7 {
				code = first[7]
			}
			return nil, fmt.Errorf("CTAPHID transport error 0x%02x", code)
		}
		if respCmd != cmd {
			continue
		}
		totalLen := int(binary.BigEndian.Uint16(first[5:7]))
		if totalLen > 7609 {
			return nil, errors.New("CTAPHID response exceeds max length")
		}
		out := make([]byte, 0, totalLen)
		take := min(totalLen, len(first)-7)
		out = append(out, first[7:7+take]...)

		expSeq := byte(0)
		for len(out) < totalLen {
			cont, err := dev.ReadPacket(ctx)
			if err != nil {
				if ctx != nil && ctx.Err() != nil {
					_ = ctaphidSendCancel(dev, cid)
					return nil, ErrUserCanceled
				}
				return nil, err
			}
			if len(cont) < 5 || binary.BigEndian.Uint32(cont[0:4]) != cid {
				continue
			}
			if cont[4] == ctaphidCmdKeepalive {
				continue
			}
			if cont[4] != expSeq {
				return nil, fmt.Errorf("CTAPHID out-of-order sequence: got %d want %d", cont[4], expSeq)
			}
			expSeq++
			rem := totalLen - len(out)
			chunk := min(rem, len(cont)-5)
			out = append(out, cont[5:5+chunk]...)
		}
		return out, nil
	}
}

func ctaphidSendCancel(dev HIDDevice, cid uint32) error {
	pkt := make([]byte, ctaphidPacketSize)
	binary.BigEndian.PutUint32(pkt[0:4], cid)
	pkt[4] = ctaphidCmdCancel
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	return dev.WritePacket(ctx, pkt)
}

func ctap2Call(ctx context.Context, dev HIDDevice, cid uint32, ctapCmd byte, cborBody []byte) ([]byte, error) {
	req := make([]byte, 1+len(cborBody))
	req[0] = ctapCmd
	copy(req[1:], cborBody)
	resp, err := ctaphidExchange(ctx, dev, cid, ctaphidCmdCBOR, req)
	if err != nil {
		return nil, err
	}
	if len(resp) == 0 {
		return nil, errors.New("empty CTAP2 response")
	}
	status := resp[0]
	if status != ctap2StatusOK {
		return nil, mapCTAP2Status(status)
	}
	return resp[1:], nil
}

func mapCTAP2Status(status byte) error {
	switch status {
	case ctap2StatusOperationDenied, ctap2StatusKeepaliveCancel, ctap2StatusActionTimeout:
		return ErrUserCanceled
	case ctap2StatusPINInvalid:
		return errCTAP2PINInvalid
	case ctap2StatusPINBlocked:
		return errCTAP2PINBlocked
	case ctap2StatusPINAuthInvalid:
		return errors.New("FIDO2 PIN/UV auth parameter is invalid")
	case ctap2StatusPINAuthBlocked:
		return errCTAP2PINAuthBlocked
	case ctap2StatusPINNotSet:
		return errors.New("FIDO2 ClientPIN is not set on this security key")
	case ctap2StatusPINRequired:
		return errors.New("FIDO2 authenticator requires a PIN or built-in user verification")
	case ctap2StatusNoCredentials:
		return errCTAP2NoCredentials
	case ctap2StatusUPRequired:
		return errors.New("FIDO2 authenticator requires user presence touch")
	case ctap2StatusUVBlocked:
		return errCTAP2UVBlocked
	default:
		return fmt.Errorf("CTAP2 error 0x%02x", status)
	}
}

// ---- CTAP2 Commands & hmac-secret Protocol ----

type ctap2Info struct {
	HasHMACSecret bool
	HasInternalUV bool
	HasClientPIN  bool
	PinProtocol   int // 1 or 2
}

func ctap2GetInfo(ctx context.Context, dev HIDDevice, cid uint32) (*ctap2Info, error) {
	raw, err := ctap2Call(ctx, dev, cid, ctap2CmdGetInfo, nil)
	if err != nil {
		return nil, err
	}
	val, err := cborDecode(raw)
	if err != nil {
		return nil, fmt.Errorf("decode GetInfo CBOR: %w", err)
	}
	m, ok := val.(map[any]any)
	if !ok {
		return nil, errors.New("unexpected GetInfo CBOR root type")
	}
	out := &ctap2Info{PinProtocol: 1}
	if exts, ok := m[int64(2)].([]any); ok {
		for _, e := range exts {
			if s, ok := e.(string); ok && s == "hmac-secret" {
				out.HasHMACSecret = true
			}
		}
	}
	if opts, ok := m[int64(4)].(map[any]any); ok {
		if uv, ok := opts["uv"].(bool); ok && uv {
			out.HasInternalUV = true
		}
		if cp, ok := opts["clientPin"].(bool); ok && cp {
			out.HasClientPIN = true
		}
	}
	if protos, ok := m[int64(6)].([]any); ok {
		for _, pr := range protos {
			if n, ok := pr.(int64); ok && (n == 1 || n == 2) {
				if int(n) > out.PinProtocol {
					out.PinProtocol = int(n)
				}
			}
		}
	}
	return out, nil
}

func ctap2ObtainPinToken(ctx context.Context, dev HIDDevice, cid uint32, pinProto int, pinProvider FIDO2PINProvider) ([]byte, error) {
	if IsNonInteractive(ctx) {
		return nil, ErrNonInteractive
	}
	if pinProvider == nil {
		return nil, errors.New("FIDO2 security key requires a ClientPIN (no built-in biometric UV and no PIN provider configured)")
	}
	var lastPIN string
	for attempt := range maxCTAP2PINAttempts {
		if ctx != nil && ctx.Err() != nil {
			return nil, ErrUserCanceled
		}
		pin, err := pinProvider(ctx)
		if err != nil {
			return nil, err
		}
		if pin == "" {
			return nil, errors.New("FIDO2 ClientPIN cannot be empty")
		}
		// Prevent silent lockout loops when a non-interactive provider keeps returning the same wrong PIN.
		if attempt > 0 && pin == lastPIN {
			return nil, fmt.Errorf("CTAP2 getPinToken failed: %w", errCTAP2PINInvalid)
		}
		lastPIN = pin
		token, err := attemptCTAP2PinToken(ctx, dev, cid, pinProto, pin)
		if err == nil {
			return token, nil
		}
		if !errors.Is(err, errCTAP2PINInvalid) || attempt == maxCTAP2PINAttempts-1 {
			return nil, err
		}
	}
	return nil, fmt.Errorf("CTAP2 getPinToken failed: %w", errCTAP2PINInvalid)
}

func attemptCTAP2PinToken(ctx context.Context, dev HIDDevice, cid uint32, pinProto int, pin string) ([]byte, error) {
	peerPub, err := ctap2GetKeyAgreement(ctx, dev, cid, pinProto)
	if err != nil {
		return nil, err
	}
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	sharedZ, err := priv.ECDH(peerPub)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(sharedZ)

	encKey, _, err := deriveCTAP2SharedKeys(sharedZ, pinProto)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(encKey)

	pinHash := sha256.Sum256([]byte(pin))
	defer crypto.ZeroBytes(pinHash[:])
	pinHash16 := pinHash[:16]
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, err
	}
	var pinHashEnc []byte
	if pinProto == 2 {
		iv, err := crypto.RandomBytes(aes.BlockSize)
		if err != nil {
			return nil, err
		}
		ct := make([]byte, aes.BlockSize)
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, pinHash16)
		pinHashEnc = append(iv, ct...)
	} else {
		iv := make([]byte, aes.BlockSize)
		pinHashEnc = make([]byte, aes.BlockSize)
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(pinHashEnc, pinHash16)
	}

	reqBody, err := cborEncode(map[any]any{
		int64(1): int64(pinProto),
		int64(2): int64(5), // getPinToken
		int64(3): ecdhPublicKeyToCOSE(priv.PublicKey()),
		int64(6): pinHashEnc,
	})
	if err != nil {
		return nil, err
	}
	raw, err := ctap2Call(ctx, dev, cid, ctap2CmdClientPIN, reqBody)
	if err != nil {
		return nil, fmt.Errorf("CTAP2 getPinToken failed: %w", err)
	}
	val, err := cborDecode(raw)
	if err != nil {
		return nil, err
	}
	m, ok := val.(map[any]any)
	if !ok {
		return nil, errors.New("invalid getPinToken CBOR response")
	}
	encToken, ok := m[int64(2)].([]byte)
	if !ok || len(encToken) == 0 {
		return nil, errors.New("getPinToken missing encrypted pinUvAuthToken")
	}
	return decryptCTAP2PinToken(encKey, encToken, pinProto)
}

func decryptCTAP2PinToken(encKey, encToken []byte, pinProto int) ([]byte, error) {
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, err
	}
	var iv, ct []byte
	if pinProto == 2 {
		if len(encToken) < 2*aes.BlockSize || (len(encToken)-aes.BlockSize)%aes.BlockSize != 0 {
			return nil, errors.New("invalid CTAP2 Protocol 2 pinToken length")
		}
		iv = encToken[:aes.BlockSize]
		ct = encToken[aes.BlockSize:]
	} else {
		if len(encToken) < aes.BlockSize || len(encToken)%aes.BlockSize != 0 {
			return nil, errors.New("invalid CTAP2 Protocol 1 pinToken length")
		}
		iv = make([]byte, aes.BlockSize)
		ct = encToken
	}
	plain := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, ct)
	return plain, nil
}

func computeCTAP2AuthParam(pinToken, msg []byte, pinProto int) []byte {
	mac := hmac.New(sha256.New, pinToken)
	mac.Write(msg)
	sum := mac.Sum(nil)
	if pinProto == 1 {
		return sum[:16]
	}
	return sum
}

func ctap2GetKeyAgreement(ctx context.Context, dev HIDDevice, cid uint32, pinProto int) (*ecdh.PublicKey, error) {
	kaReq, err := cborEncode(map[any]any{
		int64(1): int64(pinProto),
		int64(2): int64(2), // getKeyAgreement
	})
	if err != nil {
		return nil, err
	}
	kaRaw, err := ctap2Call(ctx, dev, cid, ctap2CmdClientPIN, kaReq)
	if err != nil {
		return nil, fmt.Errorf("CTAP2 getKeyAgreement failed: %w", err)
	}
	kaVal, err := cborDecode(kaRaw)
	if err != nil {
		return nil, err
	}
	kaMap, ok := kaVal.(map[any]any)
	if !ok {
		return nil, errors.New("invalid getKeyAgreement CBOR response")
	}
	peerCOSE, ok := kaMap[int64(1)].(map[any]any)
	if !ok {
		return nil, errors.New("getKeyAgreement missing COSE key")
	}
	return coseToECDHPublicKey(peerCOSE)
}

func ctap2MakeHMACSecretCredential(ctx context.Context, dev HIDDevice, cid uint32, slotID, label string, info *ctap2Info, pinProvider FIDO2PINProvider) ([]byte, error) {
	challenge, err := crypto.RandomBytes(32)
	if err != nil {
		return nil, err
	}
	clientHash := sha256.Sum256(challenge)
	optsMap := map[any]any{"rk": false}
	if info.HasInternalUV {
		optsMap["uv"] = true
	}
	params := map[any]any{
		int64(1): clientHash[:],
		int64(2): map[any]any{"id": fido2RPID, "name": fido2RPName},
		int64(3): map[any]any{"id": []byte(slotID), "name": label, "displayName": label},
		int64(4): []any{
			map[any]any{"type": "public-key", "alg": int64(-7)},   // ES256
			map[any]any{"type": "public-key", "alg": int64(-8)},   // EdDSA
			map[any]any{"type": "public-key", "alg": int64(-257)}, // RS256
		},
		int64(6): map[any]any{"hmac-secret": true},
		int64(7): optsMap,
	}
	if !info.HasInternalUV && info.HasClientPIN {
		pinToken, err := ctap2ObtainPinToken(ctx, dev, cid, info.PinProtocol, pinProvider)
		if err != nil {
			return nil, err
		}
		defer crypto.ZeroBytes(pinToken)
		params[int64(8)] = computeCTAP2AuthParam(pinToken, clientHash[:], info.PinProtocol)
		params[int64(9)] = int64(info.PinProtocol)
	}
	body, err := cborEncode(params)
	if err != nil {
		return nil, err
	}
	raw, err := ctap2Call(ctx, dev, cid, ctap2CmdMakeCredential, body)
	if err != nil {
		return nil, err
	}
	val, err := cborDecode(raw)
	if err != nil {
		return nil, fmt.Errorf("decode MakeCredential CBOR: %w", err)
	}
	m, ok := val.(map[any]any)
	if !ok {
		return nil, errors.New("unexpected MakeCredential CBOR root")
	}
	authData, ok := m[int64(2)].([]byte)
	if !ok {
		return nil, errors.New("MakeCredential missing authData")
	}
	return extractCredentialIDFromAuthData(authData)
}

func extractCredentialIDFromAuthData(authData []byte) ([]byte, error) {
	if len(authData) < 55 {
		return nil, errors.New("authenticator data too short to contain credential ID")
	}
	flags := authData[32]
	if flags&0x40 == 0 {
		return nil, errors.New("authenticator data missing attested credential flag (AT)")
	}
	credLen := int(binary.BigEndian.Uint16(authData[53:55]))
	if credLen == 0 || 55+credLen > len(authData) {
		return nil, errors.New("invalid attested credential ID length")
	}
	out := make([]byte, credLen)
	copy(out, authData[55:55+credLen])
	return out, nil
}

func ctap2GetHMACSecret(ctx context.Context, dev HIDDevice, cid uint32, credID, salt []byte, info *ctap2Info, pinProvider FIDO2PINProvider) ([]byte, error) {
	if len(salt) != 32 {
		return nil, errors.New("hmac-secret requires a 32-byte salt")
	}
	pinProto := info.PinProtocol
	peerPub, err := ctap2GetKeyAgreement(ctx, dev, cid, pinProto)
	if err != nil {
		return nil, err
	}

	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	sharedZ, err := priv.ECDH(peerPub)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(sharedZ)

	encKey, hmacKey, err := deriveCTAP2SharedKeys(sharedZ, pinProto)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(encKey)
	defer crypto.ZeroBytes(hmacKey)

	saltEnc, saltAuth, err := encryptCTAP2Salt(encKey, hmacKey, salt, pinProto)
	if err != nil {
		return nil, err
	}

	challenge, err := crypto.RandomBytes(32)
	if err != nil {
		return nil, err
	}
	clientHash := sha256.Sum256(challenge)
	hmacExt := map[any]any{
		int64(1): ecdhPublicKeyToCOSE(priv.PublicKey()),
		int64(2): saltEnc,
		int64(3): saltAuth,
	}
	if pinProto == 2 {
		hmacExt[int64(4)] = int64(2)
	}
	optsMap := map[any]any{"up": true}
	if info.HasInternalUV {
		optsMap["uv"] = true
	}
	reqMap := map[any]any{
		int64(1): fido2RPID,
		int64(2): clientHash[:],
		int64(3): []any{
			map[any]any{"type": "public-key", "id": credID},
		},
		int64(4): map[any]any{"hmac-secret": hmacExt},
		int64(5): optsMap,
	}
	if !info.HasInternalUV && info.HasClientPIN {
		pinToken, err := ctap2ObtainPinToken(ctx, dev, cid, pinProto, pinProvider)
		if err != nil {
			return nil, err
		}
		defer crypto.ZeroBytes(pinToken)
		reqMap[int64(6)] = computeCTAP2AuthParam(pinToken, clientHash[:], pinProto)
		reqMap[int64(7)] = int64(pinProto)
	}
	assertReq, err := cborEncode(reqMap)
	if err != nil {
		return nil, err
	}
	assertRaw, err := ctap2Call(ctx, dev, cid, ctap2CmdGetAssertion, assertReq)
	if err != nil {
		return nil, err
	}
	assertVal, err := cborDecode(assertRaw)
	if err != nil {
		return nil, err
	}
	assertMap, ok := assertVal.(map[any]any)
	if !ok {
		return nil, errors.New("invalid GetAssertion CBOR response")
	}
	authData, ok := assertMap[int64(2)].([]byte)
	if !ok {
		return nil, errors.New("GetAssertion missing authData")
	}
	encOutput, err := extractHMACSecretOutputFromAuthData(authData)
	if err != nil {
		return nil, err
	}
	return decryptCTAP2Output(encKey, encOutput, pinProto)
}

func extractHMACSecretOutputFromAuthData(authData []byte) ([]byte, error) {
	if len(authData) < 37 {
		return nil, errors.New("assertion authData too short")
	}
	flags := authData[32]
	if flags&0x01 == 0 || flags&0x04 == 0 {
		return nil, errors.New("authenticator assertion did not verify user presence and user verification (UP+UV required)")
	}
	if flags&0x80 == 0 {
		return nil, errors.New("assertion authData has no extensions (ED flag unset)")
	}
	offset := 37
	if flags&0x40 != 0 {
		// Skip attestedCredentialData if present.
		if len(authData) < 55 {
			return nil, errors.New("truncated attestedCredentialData")
		}
		credLen := int(binary.BigEndian.Uint16(authData[53:55]))
		offset = 55 + credLen
		if offset >= len(authData) {
			return nil, errors.New("invalid attestedCredentialData offset")
		}
		_, consumed, err := cborDecodePrefix(authData[offset:])
		if err != nil {
			return nil, err
		}
		offset += consumed
	}
	extVal, err := cborDecode(authData[offset:])
	if err != nil {
		return nil, fmt.Errorf("decode authData extensions: %w", err)
	}
	extMap, ok := extVal.(map[any]any)
	if !ok {
		return nil, errors.New("invalid authData extension map")
	}
	out, ok := extMap["hmac-secret"].([]byte)
	if !ok || len(out) < 32 {
		return nil, errors.New("hmac-secret output missing from authenticator assertion")
	}
	return out, nil
}

func deriveCTAP2SharedKeys(sharedZ []byte, pinProto int) (encKey, hmacKey []byte, err error) {
	if pinProto == 2 {
		// CTAP 2.1 PIN/UV Auth Protocol Two: separate HKDF-SHA-256 keys.
		zeroSalt := make([]byte, 32)
		hmacKey, err = crypto.DeriveHKDF(sharedZ, zeroSalt, []byte("CTAP2 HMAC key"), 32)
		if err != nil {
			return nil, nil, err
		}
		encKey, err = crypto.DeriveHKDF(sharedZ, zeroSalt, []byte("CTAP2 AES key"), 32)
		if err != nil {
			crypto.ZeroBytes(hmacKey)
			return nil, nil, err
		}
		return encKey, hmacKey, nil
	}
	// CTAP 2.0 PIN/UV Auth Protocol One: SHA-256(sharedZ) used for both AES-256-CBC and HMAC-SHA-256.
	sum := sha256.Sum256(sharedZ)
	encKey = append([]byte(nil), sum[:]...)
	hmacKey = append([]byte(nil), sum[:]...)
	return encKey, hmacKey, nil
}

func encryptCTAP2Salt(encKey, hmacKey, salt []byte, pinProto int) (saltEnc, saltAuth []byte, err error) {
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, nil, err
	}
	if pinProto == 2 {
		iv, err := crypto.RandomBytes(aes.BlockSize)
		if err != nil {
			return nil, nil, err
		}
		ct := make([]byte, len(salt))
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, salt)
		saltEnc = append(iv, ct...)
		mac := hmac.New(sha256.New, hmacKey)
		mac.Write(saltEnc)
		saltAuth = mac.Sum(nil) // Full 32-byte HMAC for Protocol 2
		return saltEnc, saltAuth, nil
	}
	// Protocol 1: all-zero IV, truncated 16-byte HMAC.
	iv := make([]byte, aes.BlockSize)
	saltEnc = make([]byte, len(salt))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(saltEnc, salt)
	mac := hmac.New(sha256.New, hmacKey)
	mac.Write(saltEnc)
	saltAuth = mac.Sum(nil)[:16]
	return saltEnc, saltAuth, nil
}

func decryptCTAP2Output(encKey, encOutput []byte, pinProto int) ([]byte, error) {
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, err
	}
	var iv, ct []byte
	if pinProto == 2 {
		if len(encOutput) < aes.BlockSize+32 || (len(encOutput)-aes.BlockSize)%aes.BlockSize != 0 {
			return nil, errors.New("invalid CTAP2 Protocol 2 hmac-secret ciphertext length")
		}
		iv = encOutput[:aes.BlockSize]
		ct = encOutput[aes.BlockSize:]
	} else {
		if len(encOutput) < 32 || len(encOutput)%aes.BlockSize != 0 {
			return nil, errors.New("invalid CTAP2 Protocol 1 hmac-secret ciphertext length")
		}
		iv = make([]byte, aes.BlockSize)
		ct = encOutput
	}
	plain := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, ct)
	secret := plain[:32]
	if isAllZero(secret) {
		crypto.ZeroBytes(plain)
		return nil, errors.New("authenticator returned invalid all-zero hmac-secret output")
	}
	return secret, nil
}

func isAllZero(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc == 0
}

func coseToECDHPublicKey(cose map[any]any) (*ecdh.PublicKey, error) {
	xBytes, ok1 := cose[int64(-2)].([]byte)
	yBytes, ok2 := cose[int64(-3)].([]byte)
	if !ok1 || !ok2 || len(xBytes) != 32 || len(yBytes) != 32 {
		return nil, errors.New("invalid P-256 COSE key coordinates")
	}
	uncompressed := make([]byte, 65)
	uncompressed[0] = 0x04
	copy(uncompressed[1:33], xBytes)
	copy(uncompressed[33:65], yBytes)
	return ecdh.P256().NewPublicKey(uncompressed)
}

func ecdhPublicKeyToCOSE(pub *ecdh.PublicKey) map[any]any {
	raw := pub.Bytes() // 0x04 || X(32) || Y(32)
	return map[any]any{
		int64(1):  int64(2),   // kty: EC2
		int64(3):  int64(-25), // alg: ECDH-ES+HKDF-256
		int64(-1): int64(1),   // crv: P-256
		int64(-2): append([]byte(nil), raw[1:33]...),
		int64(-3): append([]byte(nil), raw[33:65]...),
	}
}

// ---- Minimal Deterministic RFC 8949 Canonical CBOR Codec ----

func cborEncode(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := cborWrite(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func cborWrite(w *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case int:
		return cborWriteInt(w, int64(x))
	case int64:
		return cborWriteInt(w, x)
	case uint64:
		cborWriteMajor(w, 0, x)
		return nil
	case bool:
		if x {
			w.WriteByte(0xF5)
		} else {
			w.WriteByte(0xF4)
		}
		return nil
	case []byte:
		cborWriteMajor(w, 2, uint64(len(x)))
		w.Write(x)
		return nil
	case string:
		cborWriteMajor(w, 3, uint64(len(x)))
		w.WriteString(x)
		return nil
	case []any:
		cborWriteMajor(w, 4, uint64(len(x)))
		for _, item := range x {
			if err := cborWrite(w, item); err != nil {
				return err
			}
		}
		return nil
	case map[any]any:
		type kv struct {
			kb []byte
			v  any
		}
		entries := make([]kv, 0, len(x))
		for k, val := range x {
			kb, err := cborEncode(k)
			if err != nil {
				return err
			}
			entries = append(entries, kv{kb: kb, v: val})
		}
		// CTAP2 canonical CBOR sorting (FIDO CTAP §6):
		// 1) Major type ascending, 2) Encoded key byte length ascending, 3) Lexicographical byte order.
		sort.Slice(entries, func(i, j int) bool {
			mi := entries[i].kb[0] >> 5
			mj := entries[j].kb[0] >> 5
			if mi != mj {
				return mi < mj
			}
			if len(entries[i].kb) != len(entries[j].kb) {
				return len(entries[i].kb) < len(entries[j].kb)
			}
			return bytes.Compare(entries[i].kb, entries[j].kb) < 0
		})
		cborWriteMajor(w, 5, uint64(len(entries)))
		for _, e := range entries {
			w.Write(e.kb)
			if err := cborWrite(w, e.v); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("unsupported CBOR type %T", v)
	}
}

func cborWriteInt(w *bytes.Buffer, n int64) error {
	if n >= 0 {
		cborWriteMajor(w, 0, uint64(n))
	} else {
		cborWriteMajor(w, 1, uint64(-1-n))
	}
	return nil
}

func cborWriteMajor(w *bytes.Buffer, major byte, val uint64) {
	prefix := major << 5
	switch {
	case val < 24:
		w.WriteByte(prefix | byte(val))
	case val <= 0xFF:
		w.WriteByte(prefix | 24)
		w.WriteByte(byte(val))
	case val <= 0xFFFF:
		w.WriteByte(prefix | 25)
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(val))
		w.Write(b[:])
	case val <= 0xFFFFFFFF:
		w.WriteByte(prefix | 26)
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(val))
		w.Write(b[:])
	default:
		w.WriteByte(prefix | 27)
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], val)
		w.Write(b[:])
	}
}

func cborDecode(data []byte) (any, error) {
	v, consumed, err := cborDecodePrefix(data)
	if err != nil {
		return nil, err
	}
	if consumed != len(data) {
		return nil, fmt.Errorf("CBOR payload contains %d trailing byte(s)", len(data)-consumed)
	}
	return v, nil
}

func cborDecodePrefix(data []byte) (any, int, error) {
	r := &cborReader{data: data}
	v, err := r.readValue(0)
	return v, r.pos, err
}

type cborReader struct {
	data []byte
	pos  int
}

func (r *cborReader) readByte() (byte, error) {
	if r.pos >= len(r.data) {
		return 0, io.ErrUnexpectedEOF
	}
	b := r.data[r.pos]
	r.pos++
	return b, nil
}

func (r *cborReader) readArg(ai byte) (uint64, error) {
	switch {
	case ai < 24:
		return uint64(ai), nil
	case ai == 24:
		b, err := r.readByte()
		return uint64(b), err
	case ai == 25:
		if r.pos+2 > len(r.data) {
			return 0, io.ErrUnexpectedEOF
		}
		v := binary.BigEndian.Uint16(r.data[r.pos : r.pos+2])
		r.pos += 2
		return uint64(v), nil
	case ai == 26:
		if r.pos+4 > len(r.data) {
			return 0, io.ErrUnexpectedEOF
		}
		v := binary.BigEndian.Uint32(r.data[r.pos : r.pos+4])
		r.pos += 4
		return uint64(v), nil
	case ai == 27:
		if r.pos+8 > len(r.data) {
			return 0, io.ErrUnexpectedEOF
		}
		v := binary.BigEndian.Uint64(r.data[r.pos : r.pos+8])
		r.pos += 8
		return v, nil
	default:
		return 0, fmt.Errorf("unsupported CBOR additional info %d", ai)
	}
}

func (r *cborReader) readValue(depth int) (any, error) {
	if depth > 32 {
		return nil, errors.New("CBOR nesting depth exceeded")
	}
	ib, err := r.readByte()
	if err != nil {
		return nil, err
	}
	major := ib >> 5
	ai := ib & 0x1F
	switch major {
	case 0: // unsigned int
		u, err := r.readArg(ai)
		if err != nil {
			return nil, err
		}
		if u > math.MaxInt64 {
			return u, nil
		}
		return int64(u), nil
	case 1: // negative int
		u, err := r.readArg(ai)
		if err != nil {
			return nil, err
		}
		if u > math.MaxInt64 {
			return nil, errors.New("CBOR negative integer overflows int64")
		}
		return -1 - int64(u), nil
	case 2: // byte string
		n, err := r.readArg(ai)
		if err != nil {
			return nil, err
		}
		if n > uint64(len(r.data)-r.pos) {
			return nil, io.ErrUnexpectedEOF
		}
		out := append([]byte(nil), r.data[r.pos:r.pos+int(n)]...)
		r.pos += int(n)
		return out, nil
	case 3: // text string
		n, err := r.readArg(ai)
		if err != nil {
			return nil, err
		}
		if n > uint64(len(r.data)-r.pos) {
			return nil, io.ErrUnexpectedEOF
		}
		s := string(r.data[r.pos : r.pos+int(n)])
		r.pos += int(n)
		return s, nil
	case 4: // array
		n, err := r.readArg(ai)
		if err != nil {
			return nil, err
		}
		if n > 4096 {
			return nil, errors.New("CBOR array too large")
		}
		arr := make([]any, 0, int(n))
		for i := uint64(0); i < n; i++ {
			item, err := r.readValue(depth + 1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, item)
		}
		return arr, nil
	case 5: // map
		n, err := r.readArg(ai)
		if err != nil {
			return nil, err
		}
		if n > 4096 {
			return nil, errors.New("CBOR map too large")
		}
		m := make(map[any]any, int(n))
		for i := uint64(0); i < n; i++ {
			k, err := r.readValue(depth + 1)
			if err != nil {
				return nil, err
			}
			// Guard against unhashable/non-comparable keys (e.g. []byte, []any, map) that would panic map insertion!
			switch k.(type) {
			case int64, uint64, string:
			default:
				return nil, fmt.Errorf("unsupported CBOR map key type %T", k)
			}
			if _, exists := m[k]; exists {
				return nil, fmt.Errorf("duplicate CBOR map key %v", k)
			}
			v, err := r.readValue(depth + 1)
			if err != nil {
				return nil, err
			}
			m[k] = v
		}
		return m, nil
	case 7: // simple/bool/null
		switch ai {
		case 20:
			return false, nil
		case 21:
			return true, nil
		case 22, 23:
			return nil, nil
		default:
			return nil, fmt.Errorf("unsupported CBOR simple value %d", ai)
		}
	default:
		return nil, fmt.Errorf("unsupported CBOR major type %d", major)
	}
}
