//go:build windows

package hwunlock

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/web-casa/mygo-gpg/internal/crypto"
	"golang.org/x/sys/windows"
)

// Windows WebAuthn API (webauthn.dll) constants matching Microsoft webauthn.h.
const (
	webauthnMinAPIVersionForPRF = uint32(4)

	webauthnRPEntityVersion1   = uint32(1)
	webauthnUserEntityVersion1 = uint32(1)
	webauthnClientDataVersion1 = uint32(1)
	webauthnCoseParamVersion1  = uint32(1)
	webauthnCredentialVersion1 = uint32(1)

	webauthnMakeCredOptionsVersion4     = uint32(4)
	webauthnGetAssertionOptionsVersion6 = uint32(6)

	webauthnFlagHmacSecretValues = uint32(0x00100000) // WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG

	webauthnAttachmentPlatform      = uint32(1)
	webauthnAttachmentCrossPlatform = uint32(2)

	webauthnUVRequired  = uint32(1)
	webauthnAttestNone  = uint32(1)
	webauthnCoseES256   = int32(-7)
	webauthnCoseRS256   = int32(-257)
	webauthnTimeoutMS   = uint32(60000)

	// HRESULTs returned on user cancellation.
	hrCanceled       = uint32(0x800704C7) // HRESULT_FROM_WIN32(ERROR_CANCELLED)
	hrNTEUserCancel  = uint32(0x80090036) // NTE_USER_CANCELLED
	errWin32Canceled = uint32(1223)

	cryptProtectUIForbidden = uint32(0x01)
	webauthnRPID            = "mygo-gpg.local"
)

type webauthnRPEntityInfo struct {
	Version uint32
	ID      *uint16
	Name    *uint16
	Icon    *uint16
}

type webauthnUserEntityInfo struct {
	Version     uint32
	IDLen       uint32
	ID          *byte
	Name        *uint16
	Icon        *uint16
	DisplayName *uint16
}

type webauthnCoseParam struct {
	Version        uint32
	CredentialType *uint16
	Alg            int32
}

type webauthnCoseParams struct {
	Count  uint32
	Params *webauthnCoseParam
}

type webauthnClientData struct {
	Version        uint32
	ClientDataLen  uint32
	ClientDataJSON *byte
	HashAlgID      *uint16
}

type webauthnCredential struct {
	Version        uint32
	IDLen          uint32
	ID             *byte
	CredentialType *uint16
}

type webauthnCredentials struct {
	Count       uint32
	Credentials *webauthnCredential
}

type webauthnExtension struct {
	Identifier *uint16
	DataLen    uint32
	Data       unsafe.Pointer
}

type webauthnExtensions struct {
	Count      uint32
	Extensions *webauthnExtension
}

type webauthnHmacSecretSalt struct {
	FirstLen  uint32
	First     *byte
	SecondLen uint32
	Second    *byte
}

type webauthnHmacSecretSaltValues struct {
	GlobalHmacSalt *webauthnHmacSecretSalt
	CredListCount  uint32
	CredList       uintptr
}

type webauthnMakeCredOptionsV4 struct {
	Version                 uint32
	TimeoutMilliseconds     uint32
	CredentialList          webauthnCredentials
	Extensions              webauthnExtensions
	AuthenticatorAttachment uint32
	RequireResidentKey      int32
	UserVerification        uint32
	AttestationConveyance   uint32
	Flags                   uint32
	CancellationID          *windows.GUID
	ExcludeCredentialList   uintptr
	EnterpriseAttestation   uint32
	LargeBlobSupport        uint32
	PreferResidentKey       int32
}

type webauthnGetAssertionOptionsV6 struct {
	Version                 uint32
	TimeoutMilliseconds     uint32
	CredentialList          webauthnCredentials
	Extensions              webauthnExtensions
	AuthenticatorAttachment uint32
	UserVerification        uint32
	Flags                   uint32
	U2fAppID                *uint16
	UsedU2fAppID            *int32
	CancellationID          *windows.GUID
	AllowCredentialList     uintptr
	CredLargeBlobOperation  uint32
	CredLargeBlobLen        uint32
	CredLargeBlob           *byte
	HmacSecretSaltValues    *webauthnHmacSecretSaltValues
	BrowserInPrivateMode    int32
}

type webauthnCredentialAttestation struct {
	Version               uint32
	FormatType            *uint16
	AuthenticatorDataLen  uint32
	AuthenticatorData     *byte
	AttestationLen        uint32
	Attestation           *byte
	AttestationDecodeType uint32
	AttestationDecode     uintptr
	AttestationObjectLen  uint32
	AttestationObject     *byte
	CredentialIDLen       uint32
	CredentialID          *byte
}

type webauthnAssertionV3 struct {
	Version              uint32
	AuthenticatorDataLen uint32
	AuthenticatorData    *byte
	SignatureLen         uint32
	Signature            *byte
	Credential           webauthnCredential
	UserIDLen            uint32
	UserID               *byte
	Extensions           webauthnExtensions
	CredLargeBlobLen     uint32
	CredLargeBlob        *byte
	CredLargeBlobStatus  uint32
	HmacSecret           *webauthnHmacSecretSalt
}

var (
	modWebAuthn           = windows.NewLazySystemDLL("webauthn.dll")
	procGetAPIVersion     = modWebAuthn.NewProc("WebAuthNGetApiVersionNumber")
	procIsPlatformAvail   = modWebAuthn.NewProc("WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable")
	procMakeCredential    = modWebAuthn.NewProc("WebAuthNAuthenticatorMakeCredential")
	procGetAssertion      = modWebAuthn.NewProc("WebAuthNAuthenticatorGetAssertion")
	procFreeAttestation   = modWebAuthn.NewProc("WebAuthNFreeCredentialAttestation")
	procFreeAssertion     = modWebAuthn.NewProc("WebAuthNFreeAssertion")
	procGetCancellationID = modWebAuthn.NewProc("WebAuthNGetCancellationId")
	procCancelOp          = modWebAuthn.NewProc("WebAuthNCancelCurrentOperation")

	modUser32           = windows.NewLazySystemDLL("user32.dll")
	procGetForegroundHW = modUser32.NewProc("GetForegroundWindow")

	modCrypt32           = windows.NewLazySystemDLL("crypt32.dll")
	procCryptProtect     = modCrypt32.NewProc("CryptProtectData")
	procCryptUnprotect   = modCrypt32.NewProc("CryptUnprotectData")
)

type dataBlob struct {
	Size uint32
	Data *byte
}

// WindowsWebAuthnProvider implements hardware-backed WebAuthn hmac-secret/PRF unlock on Windows 11+
// for both Platform Windows Hello (SlotKindWindowsHelloPRF) and Cross-Platform FIDO2 keys (SlotKindFIDO2HMACSecret).
type WindowsWebAuthnProvider struct {
	kind       SlotKind
	attachment uint32
}

func NewWindowsHelloPRFProvider() *WindowsWebAuthnProvider {
	return &WindowsWebAuthnProvider{
		kind:       SlotKindWindowsHelloPRF,
		attachment: webauthnAttachmentPlatform,
	}
}

func NewWindowsFIDO2Provider() *WindowsWebAuthnProvider {
	return &WindowsWebAuthnProvider{
		kind:       SlotKindFIDO2HMACSecret,
		attachment: webauthnAttachmentCrossPlatform,
	}
}

func (p *WindowsWebAuthnProvider) Kind() SlotKind       { return p.kind }
func (p *WindowsWebAuthnProvider) TrustTier() TrustTier { return TrustTierHardware }

func (p *WindowsWebAuthnProvider) Available() Capability {
	capOut := Capability{
		Kind:                 p.kind,
		TrustTier:            TrustTierHardware,
		DisplaysPromptReason: false,
	}
	if err := modWebAuthn.Load(); err != nil {
		capOut.Reason = "webauthn.dll is not available on this Windows version"
		return capOut
	}
	ver, _, _ := procGetAPIVersion.Call()
	if uint32(ver) < webauthnMinAPIVersionForPRF {
		capOut.Reason = fmt.Sprintf("Windows WebAuthn API v%d detected; API v4+ (Windows 11 22H2+) is required for hmac-secret PRF", uint32(ver))
		return capOut
	}
	if p.attachment == webauthnAttachmentPlatform {
		var avail int32
		hr, _, _ := procIsPlatformAvail.Call(uintptr(unsafe.Pointer(&avail)))
		if uint32(hr) != 0 || avail == 0 {
			capOut.Reason = "Windows Hello platform authenticator is not configured on this device"
			return capOut
		}
	}
	capOut.Available = true
	return capOut
}

func (p *WindowsWebAuthnProvider) Enroll(ctx context.Context, vaultID string, keyEpoch uint64, label string, rootKey []byte) (*HardwareSlot, error) {
	if IsNonInteractive(ctx) {
		return nil, ErrNonInteractive
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if capInfo := p.Available(); !capInfo.Available {
		return nil, fmt.Errorf("%w: %s", ErrProviderUnavailable, capInfo.Reason)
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
		label = "mygo-gpg Windows Hello (" + slotID[:8] + ")"
	}

	credID, err := p.makeCredential(ctx, slotID, label)
	if err != nil {
		return nil, err
	}

	// Immediately run assertion with our fresh 32-byte salt to obtain the deterministic hardware PRF secret.
	hwSecret, err := p.getPRFSecret(ctx, credID, salt)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(hwSecret)

	slot := HardwareSlot{
		SlotID:       slotID,
		Label:        label,
		Kind:         p.kind,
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

func (p *WindowsWebAuthnProvider) Unlock(ctx context.Context, vaultID string, keyEpoch uint64, slot HardwareSlot, _ string) ([]byte, error) {
	if IsNonInteractive(ctx) {
		return nil, ErrNonInteractive
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if capInfo := p.Available(); !capInfo.Available {
		return nil, fmt.Errorf("%w: %s", ErrProviderUnavailable, capInfo.Reason)
	}
	credID, err := base64.RawURLEncoding.DecodeString(slot.CredentialID)
	if err != nil || len(credID) == 0 {
		return nil, errors.New("invalid WebAuthn credential ID in slot")
	}
	salt, err := base64.StdEncoding.DecodeString(slot.Salt)
	if err != nil || len(salt) != 32 {
		return nil, errors.New("invalid 32-byte PRF salt in slot")
	}

	hwSecret, err := p.getPRFSecret(ctx, credID, salt)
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

func (p *WindowsWebAuthnProvider) Remove(_ context.Context, _ HardwareSlot) error {
	// WebAuthn non-resident credentials hold no server-side secret; removing the slot from Vault state revokes access.
	return nil
}

func (p *WindowsWebAuthnProvider) makeCredential(ctx context.Context, slotID, label string) ([]byte, error) {
	challenge, err := crypto.RandomBytes(32)
	if err != nil {
		return nil, err
	}
	clientJSON, err := json.Marshal(map[string]string{
		"type":      "webauthn.create",
		"challenge": base64.RawURLEncoding.EncodeToString(challenge),
		"origin":    "https://" + webauthnRPID,
	})
	if err != nil {
		return nil, err
	}

	rpIDPtr, _ := windows.UTF16PtrFromString(webauthnRPID)
	rpNamePtr, _ := windows.UTF16PtrFromString("mygo-gpg")
	userNamePtr, _ := windows.UTF16PtrFromString(label)
	pubKeyPtr, _ := windows.UTF16PtrFromString("public-key")
	sha256Ptr, _ := windows.UTF16PtrFromString("SHA-256")
	hmacExtPtr, _ := windows.UTF16PtrFromString("hmac-secret")

	rpInfo := webauthnRPEntityInfo{Version: webauthnRPEntityVersion1, ID: rpIDPtr, Name: rpNamePtr}
	userIDBytes := []byte(slotID)
	userInfo := webauthnUserEntityInfo{
		Version:     webauthnUserEntityVersion1,
		IDLen:       uint32(len(userIDBytes)),
		ID:          &userIDBytes[0],
		Name:        userNamePtr,
		DisplayName: userNamePtr,
	}
	coseList := []webauthnCoseParam{
		{Version: webauthnCoseParamVersion1, CredentialType: pubKeyPtr, Alg: webauthnCoseES256},
		{Version: webauthnCoseParamVersion1, CredentialType: pubKeyPtr, Alg: webauthnCoseRS256},
	}
	coseParams := webauthnCoseParams{Count: uint32(len(coseList)), Params: &coseList[0]}
	clientData := webauthnClientData{
		Version:        webauthnClientDataVersion1,
		ClientDataLen:  uint32(len(clientJSON)),
		ClientDataJSON: &clientJSON[0],
		HashAlgID:      sha256Ptr,
	}
	hmacEnable := int32(1)
	exts := []webauthnExtension{{
		Identifier: hmacExtPtr,
		DataLen:    uint32(unsafe.Sizeof(hmacEnable)),
		Data:       unsafe.Pointer(&hmacEnable),
	}}

	cancelID, stopCancel := watchWebAuthnCancel(ctx)
	defer stopCancel()

	opts := webauthnMakeCredOptionsV4{
		Version:                 webauthnMakeCredOptionsVersion4,
		TimeoutMilliseconds:     webauthnTimeoutMS,
		Extensions:              webauthnExtensions{Count: uint32(len(exts)), Extensions: &exts[0]},
		AuthenticatorAttachment: p.attachment,
		RequireResidentKey:      0,
		UserVerification:        webauthnUVRequired,
		AttestationConveyance:   webauthnAttestNone,
		CancellationID:          cancelID,
	}

	hwnd, _, _ := procGetForegroundHW.Call()
	var attest *webauthnCredentialAttestation
	hr, _, _ := procMakeCredential.Call(
		hwnd,
		uintptr(unsafe.Pointer(&rpInfo)),
		uintptr(unsafe.Pointer(&userInfo)),
		uintptr(unsafe.Pointer(&coseParams)),
		uintptr(unsafe.Pointer(&clientData)),
		uintptr(unsafe.Pointer(&opts)),
		uintptr(unsafe.Pointer(&attest)),
	)
	runtime.KeepAlive(rpIDPtr)
	runtime.KeepAlive(rpNamePtr)
	runtime.KeepAlive(userNamePtr)
	runtime.KeepAlive(pubKeyPtr)
	runtime.KeepAlive(sha256Ptr)
	runtime.KeepAlive(hmacExtPtr)
	runtime.KeepAlive(userIDBytes)
	runtime.KeepAlive(coseList)
	runtime.KeepAlive(clientJSON)
	runtime.KeepAlive(exts)

	if uint32(hr) != 0 {
		return nil, mapWebAuthnHR(uint32(hr))
	}
	if attest == nil {
		return nil, errors.New("WebAuthNAuthenticatorMakeCredential returned nil attestation")
	}
	defer procFreeAttestation.Call(uintptr(unsafe.Pointer(attest)))

	if attest.CredentialIDLen == 0 || attest.CredentialID == nil {
		return nil, errors.New("Windows WebAuthn returned empty credential ID")
	}
	credID := make([]byte, attest.CredentialIDLen)
	copy(credID, unsafe.Slice(attest.CredentialID, attest.CredentialIDLen))
	return credID, nil
}

func (p *WindowsWebAuthnProvider) getPRFSecret(ctx context.Context, credID, salt []byte) ([]byte, error) {
	challenge, err := crypto.RandomBytes(32)
	if err != nil {
		return nil, err
	}
	clientJSON, err := json.Marshal(map[string]string{
		"type":      "webauthn.get",
		"challenge": base64.RawURLEncoding.EncodeToString(challenge),
		"origin":    "https://" + webauthnRPID,
	})
	if err != nil {
		return nil, err
	}

	rpIDPtr, _ := windows.UTF16PtrFromString(webauthnRPID)
	pubKeyPtr, _ := windows.UTF16PtrFromString("public-key")
	sha256Ptr, _ := windows.UTF16PtrFromString("SHA-256")

	allowCred := webauthnCredential{
		Version:        webauthnCredentialVersion1,
		IDLen:          uint32(len(credID)),
		ID:             &credID[0],
		CredentialType: pubKeyPtr,
	}
	clientData := webauthnClientData{
		Version:        webauthnClientDataVersion1,
		ClientDataLen:  uint32(len(clientJSON)),
		ClientDataJSON: &clientJSON[0],
		HashAlgID:      sha256Ptr,
	}
	globalSalt := webauthnHmacSecretSalt{
		FirstLen: uint32(len(salt)),
		First:    &salt[0],
	}
	saltVals := webauthnHmacSecretSaltValues{
		GlobalHmacSalt: &globalSalt,
	}

	cancelID, stopCancel := watchWebAuthnCancel(ctx)
	defer stopCancel()

	opts := webauthnGetAssertionOptionsV6{
		Version:                 webauthnGetAssertionOptionsVersion6,
		TimeoutMilliseconds:     webauthnTimeoutMS,
		CredentialList:          webauthnCredentials{Count: 1, Credentials: &allowCred},
		AuthenticatorAttachment: p.attachment,
		UserVerification:        webauthnUVRequired,
		Flags:                   webauthnFlagHmacSecretValues,
		CancellationID:          cancelID,
		HmacSecretSaltValues:    &saltVals,
	}

	hwnd, _, _ := procGetForegroundHW.Call()
	var assertion *webauthnAssertionV3
	hr, _, _ := procGetAssertion.Call(
		hwnd,
		uintptr(unsafe.Pointer(rpIDPtr)),
		uintptr(unsafe.Pointer(&clientData)),
		uintptr(unsafe.Pointer(&opts)),
		uintptr(unsafe.Pointer(&assertion)),
	)
	runtime.KeepAlive(rpIDPtr)
	runtime.KeepAlive(pubKeyPtr)
	runtime.KeepAlive(sha256Ptr)
	runtime.KeepAlive(allowCred)
	runtime.KeepAlive(clientJSON)
	runtime.KeepAlive(globalSalt)
	runtime.KeepAlive(saltVals)

	if uint32(hr) != 0 {
		return nil, mapWebAuthnHR(uint32(hr))
	}
	if assertion == nil {
		return nil, errors.New("WebAuthNAuthenticatorGetAssertion returned nil assertion")
	}
	defer procFreeAssertion.Call(uintptr(unsafe.Pointer(assertion)))

	if assertion.Version < 3 || assertion.HmacSecret == nil || assertion.HmacSecret.FirstLen == 0 || assertion.HmacSecret.First == nil {
		return nil, errors.New("authenticator did not return an hmac-secret PRF output (ensure Windows Hello / FIDO2 key supports PRF)")
	}
	rawSlice := unsafe.Slice(assertion.HmacSecret.First, assertion.HmacSecret.FirstLen)
	out := make([]byte, len(rawSlice))
	copy(out, rawSlice)
	crypto.ZeroBytes(rawSlice)
	return out, nil
}

func watchWebAuthnCancel(ctx context.Context) (*windows.GUID, func()) {
	var guid windows.GUID
	hr, _, _ := procGetCancellationID.Call(uintptr(unsafe.Pointer(&guid)))
	if uint32(hr) != 0 {
		return nil, func() {}
	}
	if ctx == nil {
		return &guid, func() {}
	}
	var completed atomic.Bool
	done := make(chan struct{})
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		select {
		case <-ctx.Done():
			if !completed.Load() {
				_, _, _ = procCancelOp.Call(uintptr(unsafe.Pointer(&guid)))
			}
		case <-done:
		}
	}()
	return &guid, func() {
		completed.Store(true)
		close(done)
		<-exited
	}
}

func mapWebAuthnHR(hr uint32) error {
	if hr == hrCanceled || hr == hrNTEUserCancel || hr == errWin32Canceled {
		return ErrUserCanceled
	}
	return fmt.Errorf("Windows WebAuthn failed (HRESULT 0x%08X)", hr)
}

// WindowsDPAPIProvider implements SlotKindWindowsDPAPI using Windows DPAPI current-user protection
// with per-slot AAD entropy. Honestly labeled TrustTierOSConvenience (NEVER eligible for High-Security Per-Op).
type WindowsDPAPIProvider struct{}

func NewWindowsDPAPIProvider() *WindowsDPAPIProvider { return &WindowsDPAPIProvider{} }

func (p *WindowsDPAPIProvider) Kind() SlotKind       { return SlotKindWindowsDPAPI }
func (p *WindowsDPAPIProvider) TrustTier() TrustTier { return TrustTierOSConvenience }

func (p *WindowsDPAPIProvider) Available() Capability {
	if err := modCrypt32.Load(); err != nil {
		return Capability{Kind: p.Kind(), TrustTier: p.TrustTier(), Available: false, DisplaysPromptReason: false, Reason: err.Error()}
	}
	return Capability{
		Kind:                 p.Kind(),
		TrustTier:            p.TrustTier(),
		Available:            true,
		DisplaysPromptReason: false,
		Reason:               "Windows DPAPI current-user convenience store (not eligible for High-Security Per-Op)",
	}
}

func (p *WindowsDPAPIProvider) Enroll(ctx context.Context, vaultID string, keyEpoch uint64, label string, rootKey []byte) (*HardwareSlot, error) {
	if IsNonInteractive(ctx) {
		return nil, ErrNonInteractive
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	slotID, err := crypto.NewUUIDv4()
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
	defer crypto.ZeroBytes(hwSecret)

	if label == "" {
		label = "Windows DPAPI Convenience (" + slotID[:8] + ")"
	}
	entropy := crypto.BuildAAD("mygogpg", "dpapi", "v1", vaultID, slotID)
	protected, err := dpapiProtect(hwSecret, entropy)
	if err != nil {
		return nil, err
	}

	slot := HardwareSlot{
		SlotID:       slotID,
		Label:        label,
		Kind:         SlotKindWindowsDPAPI,
		TrustTier:    TrustTierOSConvenience,
		CredentialID: "dpapi:" + slotID,
		Salt:         base64.StdEncoding.EncodeToString(salt),
		ExternalBlob: base64.StdEncoding.EncodeToString(protected),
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

func (p *WindowsDPAPIProvider) Unlock(ctx context.Context, vaultID string, keyEpoch uint64, slot HardwareSlot, _ string) ([]byte, error) {
	if IsNonInteractive(ctx) {
		return nil, ErrNonInteractive
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	salt, err := base64.StdEncoding.DecodeString(slot.Salt)
	if err != nil {
		return nil, err
	}
	protected, err := base64.StdEncoding.DecodeString(slot.ExternalBlob)
	if err != nil || len(protected) == 0 {
		return nil, errors.New("missing DPAPI blob")
	}
	entropy := crypto.BuildAAD("mygogpg", "dpapi", "v1", vaultID, slot.SlotID)
	hwSecret, err := dpapiUnprotect(protected, entropy)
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

func (p *WindowsDPAPIProvider) Remove(_ context.Context, _ HardwareSlot) error { return nil }

func dpapiProtect(plain, entropy []byte) ([]byte, error) {
	if len(plain) == 0 {
		return nil, errors.New("dpapi plaintext cannot be empty")
	}
	inBlob := dataBlob{Size: uint32(len(plain)), Data: &plain[0]}
	var entBlob *dataBlob
	if len(entropy) > 0 {
		entBlob = &dataBlob{Size: uint32(len(entropy)), Data: &entropy[0]}
	}
	var outBlob dataBlob
	r1, _, err := procCryptProtect.Call(
		uintptr(unsafe.Pointer(&inBlob)),
		0,
		uintptr(unsafe.Pointer(entBlob)),
		0,
		0,
		uintptr(cryptProtectUIForbidden),
		uintptr(unsafe.Pointer(&outBlob)),
	)
	runtime.KeepAlive(plain)
	runtime.KeepAlive(entropy)
	if r1 == 0 {
		return nil, fmt.Errorf("CryptProtectData failed: %w", err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(outBlob.Data)))
	out := make([]byte, outBlob.Size)
	copy(out, unsafe.Slice(outBlob.Data, outBlob.Size))
	return out, nil
}

func dpapiUnprotect(cipher, entropy []byte) ([]byte, error) {
	if len(cipher) == 0 {
		return nil, errors.New("dpapi ciphertext cannot be empty")
	}
	inBlob := dataBlob{Size: uint32(len(cipher)), Data: &cipher[0]}
	var entBlob *dataBlob
	if len(entropy) > 0 {
		entBlob = &dataBlob{Size: uint32(len(entropy)), Data: &entropy[0]}
	}
	var outBlob dataBlob
	r1, _, err := procCryptUnprotect.Call(
		uintptr(unsafe.Pointer(&inBlob)),
		0,
		uintptr(unsafe.Pointer(entBlob)),
		0,
		0,
		uintptr(cryptProtectUIForbidden),
		uintptr(unsafe.Pointer(&outBlob)),
	)
	runtime.KeepAlive(cipher)
	runtime.KeepAlive(entropy)
	if r1 == 0 {
		return nil, fmt.Errorf("CryptUnprotectData failed: %w", err)
	}
	defer func() {
		buf := unsafe.Slice(outBlob.Data, outBlob.Size)
		crypto.ZeroBytes(buf)
		_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(outBlob.Data)))
	}()
	out := make([]byte, outBlob.Size)
	copy(out, unsafe.Slice(outBlob.Data, outBlob.Size))
	return out, nil
}
