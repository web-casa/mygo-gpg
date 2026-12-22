//go:build darwin && !ios

package hwunlock

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/ebitengine/purego"
	"github.com/ebitengine/purego/objc"
	"github.com/web-casa/mygo-gpg/internal/crypto"
)

const (
	laPolicyBiometrics = int64(1) // LAPolicyDeviceOwnerAuthenticationWithBiometrics

	kCFStringEncodingUTF8 = uint32(0x08000100)
	kCFNumberSInt32Type   = int64(3)

	// SecAccessControlCreateFlags
	kSecAccessControlBiometryCurrentSet = uint64(1 << 3)  // 0x8
	kSecAccessControlPrivateKeyUsage    = uint64(1 << 30) // 0x40000000

	// Common OSStatus / LAError codes
	errSecSuccess            = int32(0)
	errSecUserCanceled       = int32(-128)
	errSecAuthFailed         = int32(-25293)
	errSecItemNotFound       = int32(-25300)
	errSecMissingEntitlement = int32(-34018)
	laErrorUserCancel        = int64(-2)
	laErrorSystemCancel      = int64(-4)
	laErrorAppCancel         = int64(-9)

	macOSTouchIDTagPrefix = "com.web-casa.mygo-gpg.se."
)

type darwinSecAPI struct {
	ready bool
	err   error

	// CoreFoundation functions
	cfRelease               func(cf uintptr)
	cfDataCreate            func(alloc uintptr, bytes *byte, length int64) uintptr
	cfDataGetLength         func(data uintptr) int64
	cfDataGetBytePtr        func(data uintptr) uintptr
	cfDictCreateMutable     func(alloc uintptr, cap int64, keyCB, valCB uintptr) uintptr
	cfDictSetValue          func(dict, key, val uintptr)
	cfNumberCreate          func(alloc uintptr, numType int64, valPtr unsafe.Pointer) uintptr
	cfStringCreateWithCStr  func(alloc uintptr, cstr *byte, enc uint32) uintptr
	cfStringGetCString      func(str uintptr, buf *byte, bufLen int64, enc uint32) bool
	cfErrorGetCode          func(err uintptr) int64
	cfErrorCopyDescription  func(err uintptr) uintptr

	// CoreFoundation constants
	kCFTypeDictionaryKeyCallBacks   uintptr
	kCFTypeDictionaryValueCallBacks uintptr
	kCFBooleanTrue                  uintptr

	// Security.framework functions
	secAccessControlCreate func(alloc uintptr, protection uintptr, flags uint64, errOut *uintptr) uintptr
	secKeyCreateRandomKey  func(params uintptr, errOut *uintptr) uintptr
	secKeyCopyPublicKey    func(key uintptr) uintptr
	secKeyCreateEncrypted  func(key, alg, plaintext uintptr, errOut *uintptr) uintptr
	secKeyCreateDecrypted  func(key, alg, ciphertext uintptr, errOut *uintptr) uintptr
	secItemCopyMatching    func(query uintptr, result *uintptr) int32
	secItemDelete          func(query uintptr) int32

	// Security.framework CFStringRef constants
	kSecClass                                     uintptr
	kSecClassKey                                  uintptr
	kSecAttrKeyType                               uintptr
	kSecAttrKeyTypeECSECPrimeRandom               uintptr
	kSecAttrKeySizeInBits                         uintptr
	kSecAttrTokenID                               uintptr
	kSecAttrTokenIDSecureEnclave                  uintptr
	kSecPrivateKeyAttrs                           uintptr
	kSecAttrIsPermanent                           uintptr
	kSecAttrApplicationTag                        uintptr
	kSecAttrLabel                                 uintptr
	kSecAttrAccessControl                         uintptr
	kSecAttrKeyClass                              uintptr
	kSecAttrKeyClassPrivate                       uintptr
	kSecUseDataProtectionKeychain                 uintptr
	kSecUseAuthenticationContext                  uintptr
	kSecReturnRef                                 uintptr
	kSecAttrAccessibleWhenUnlockedThisDeviceOnly  uintptr
	kSecKeyAlgECIESCofactorVarIVX963SHA256AESGCM  uintptr

	// LocalAuthentication ObjC class & selectors
	laContextClass         objc.Class
	nsAutoreleasePoolClass objc.Class
	selAlloc               objc.SEL
	selInit                objc.SEL
	selRelease             objc.SEL
	selDrain               objc.SEL
	selInvalidate          objc.SEL
	selCanEvaluate         objc.SEL
	selSetLocalizedReason  objc.SEL
	selSetReuseDuration    objc.SEL
}

var loadDarwinSec = sync.OnceValue(func() *darwinSecAPI {
	api := &darwinSecAPI{}
	libCF, err := purego.Dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_GLOBAL|purego.RTLD_NOW)
	if err != nil {
		api.err = fmt.Errorf("dlopen CoreFoundation: %w", err)
		return api
	}
	libSec, err := purego.Dlopen("/System/Library/Frameworks/Security.framework/Security", purego.RTLD_GLOBAL|purego.RTLD_NOW)
	if err != nil {
		api.err = fmt.Errorf("dlopen Security: %w", err)
		return api
	}
	if _, err := purego.Dlopen("/System/Library/Frameworks/LocalAuthentication.framework/LocalAuthentication", purego.RTLD_GLOBAL|purego.RTLD_NOW); err != nil {
		api.err = fmt.Errorf("dlopen LocalAuthentication: %w", err)
		return api
	}

	purego.RegisterLibFunc(&api.cfRelease, libCF, "CFRelease")
	purego.RegisterLibFunc(&api.cfDataCreate, libCF, "CFDataCreate")
	purego.RegisterLibFunc(&api.cfDataGetLength, libCF, "CFDataGetLength")
	purego.RegisterLibFunc(&api.cfDataGetBytePtr, libCF, "CFDataGetBytePtr")
	purego.RegisterLibFunc(&api.cfDictCreateMutable, libCF, "CFDictionaryCreateMutable")
	purego.RegisterLibFunc(&api.cfDictSetValue, libCF, "CFDictionarySetValue")
	purego.RegisterLibFunc(&api.cfNumberCreate, libCF, "CFNumberCreate")
	purego.RegisterLibFunc(&api.cfStringCreateWithCStr, libCF, "CFStringCreateWithCString")
	purego.RegisterLibFunc(&api.cfStringGetCString, libCF, "CFStringGetCString")
	purego.RegisterLibFunc(&api.cfErrorGetCode, libCF, "CFErrorGetCode")
	purego.RegisterLibFunc(&api.cfErrorCopyDescription, libCF, "CFErrorCopyDescription")

	var symErr error
	symAddr := func(lib uintptr, name string) uintptr {
		if symErr != nil {
			return 0
		}
		p, e := purego.Dlsym(lib, name)
		if e != nil {
			symErr = fmt.Errorf("dlsym %s: %w", name, e)
			return 0
		}
		return p
	}
	cfRef := func(lib uintptr, name string) uintptr {
		addr := symAddr(lib, name)
		if addr == 0 {
			return 0
		}
		return *(*uintptr)(*(*unsafe.Pointer)(unsafe.Pointer(&addr)))
	}

	// kCFTypeDictionary*CallBacks are exported C structs, so use their symbol addresses directly.
	api.kCFTypeDictionaryKeyCallBacks = symAddr(libCF, "kCFTypeDictionaryKeyCallBacks")
	api.kCFTypeDictionaryValueCallBacks = symAddr(libCF, "kCFTypeDictionaryValueCallBacks")
	api.kCFBooleanTrue = cfRef(libCF, "kCFBooleanTrue")

	purego.RegisterLibFunc(&api.secAccessControlCreate, libSec, "SecAccessControlCreateWithFlags")
	purego.RegisterLibFunc(&api.secKeyCreateRandomKey, libSec, "SecKeyCreateRandomKey")
	purego.RegisterLibFunc(&api.secKeyCopyPublicKey, libSec, "SecKeyCopyPublicKey")
	purego.RegisterLibFunc(&api.secKeyCreateEncrypted, libSec, "SecKeyCreateEncryptedData")
	purego.RegisterLibFunc(&api.secKeyCreateDecrypted, libSec, "SecKeyCreateDecryptedData")
	purego.RegisterLibFunc(&api.secItemCopyMatching, libSec, "SecItemCopyMatching")
	purego.RegisterLibFunc(&api.secItemDelete, libSec, "SecItemDelete")

	api.kSecClass = cfRef(libSec, "kSecClass")
	api.kSecClassKey = cfRef(libSec, "kSecClassKey")
	api.kSecAttrKeyType = cfRef(libSec, "kSecAttrKeyType")
	api.kSecAttrKeyTypeECSECPrimeRandom = cfRef(libSec, "kSecAttrKeyTypeECSECPrimeRandom")
	api.kSecAttrKeySizeInBits = cfRef(libSec, "kSecAttrKeySizeInBits")
	api.kSecAttrTokenID = cfRef(libSec, "kSecAttrTokenID")
	api.kSecAttrTokenIDSecureEnclave = cfRef(libSec, "kSecAttrTokenIDSecureEnclave")
	api.kSecPrivateKeyAttrs = cfRef(libSec, "kSecPrivateKeyAttrs")
	api.kSecAttrIsPermanent = cfRef(libSec, "kSecAttrIsPermanent")
	api.kSecAttrApplicationTag = cfRef(libSec, "kSecAttrApplicationTag")
	api.kSecAttrLabel = cfRef(libSec, "kSecAttrLabel")
	api.kSecAttrAccessControl = cfRef(libSec, "kSecAttrAccessControl")
	api.kSecAttrKeyClass = cfRef(libSec, "kSecAttrKeyClass")
	api.kSecAttrKeyClassPrivate = cfRef(libSec, "kSecAttrKeyClassPrivate")
	api.kSecUseDataProtectionKeychain = cfRef(libSec, "kSecUseDataProtectionKeychain")
	api.kSecUseAuthenticationContext = cfRef(libSec, "kSecUseAuthenticationContext")
	api.kSecReturnRef = cfRef(libSec, "kSecReturnRef")
	api.kSecAttrAccessibleWhenUnlockedThisDeviceOnly = cfRef(libSec, "kSecAttrAccessibleWhenUnlockedThisDeviceOnly")
	api.kSecKeyAlgECIESCofactorVarIVX963SHA256AESGCM = cfRef(libSec, "kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM")

	if symErr != nil {
		api.err = symErr
		return api
	}

	api.laContextClass = objc.GetClass("LAContext")
	api.nsAutoreleasePoolClass = objc.GetClass("NSAutoreleasePool")
	if api.laContextClass == 0 || api.nsAutoreleasePoolClass == 0 {
		api.err = errors.New("Objective-C runtime classes LAContext/NSAutoreleasePool unavailable")
		return api
	}
	api.selAlloc = objc.RegisterName("alloc")
	api.selInit = objc.RegisterName("init")
	api.selRelease = objc.RegisterName("release")
	api.selDrain = objc.RegisterName("drain")
	api.selInvalidate = objc.RegisterName("invalidate")
	api.selCanEvaluate = objc.RegisterName("canEvaluatePolicy:error:")
	api.selSetLocalizedReason = objc.RegisterName("setLocalizedReason:")
	api.selSetReuseDuration = objc.RegisterName("setTouchIDAuthenticationAllowableReuseDuration:")

	api.ready = true
	return api
})

func (api *darwinSecAPI) withPool(fn func()) {
	// NSAutoreleasePool is strictly thread-local; pin goroutine to one OS thread until drained.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	pool := objc.ID(api.nsAutoreleasePoolClass).Send(api.selAlloc).Send(api.selInit)
	defer pool.Send(api.selDrain)
	fn()
}

func (api *darwinSecAPI) safeRelease(cf uintptr) {
	if cf != 0 {
		api.cfRelease(cf)
	}
}

func (api *darwinSecAPI) cfString(s string) uintptr {
	clean := strings.ToValidUTF8(s, "")
	b := append([]byte(clean), 0)
	ref := api.cfStringCreateWithCStr(0, &b[0], kCFStringEncodingUTF8)
	runtime.KeepAlive(b)
	return ref
}

func (api *darwinSecAPI) cfData(b []byte) uintptr {
	if len(b) == 0 {
		var zero byte
		return api.cfDataCreate(0, &zero, 0)
	}
	ref := api.cfDataCreate(0, &b[0], int64(len(b)))
	runtime.KeepAlive(b)
	return ref
}

func (api *darwinSecAPI) goBytes(cfData uintptr) []byte {
	if cfData == 0 {
		return nil
	}
	n := api.cfDataGetLength(cfData)
	if n <= 0 {
		return nil
	}
	ptr := api.cfDataGetBytePtr(cfData)
	if ptr == 0 {
		return nil
	}
	src := unsafe.Slice((*byte)(*(*unsafe.Pointer)(unsafe.Pointer(&ptr))), n)
	out := make([]byte, n)
	copy(out, src)
	return out
}

func (api *darwinSecAPI) cfNumber32(v int32) uintptr {
	val := v
	return api.cfNumberCreate(0, kCFNumberSInt32Type, unsafe.Pointer(&val))
}

func (api *darwinSecAPI) cfDict() uintptr {
	return api.cfDictCreateMutable(0, 0, api.kCFTypeDictionaryKeyCallBacks, api.kCFTypeDictionaryValueCallBacks)
}

func (api *darwinSecAPI) cfErrorToGo(cfErr uintptr) error {
	if cfErr == 0 {
		return errors.New("macOS Security framework error")
	}
	code := api.cfErrorGetCode(cfErr)
	if code == int64(errSecUserCanceled) || code == laErrorUserCancel || code == laErrorSystemCancel || code == laErrorAppCancel {
		return ErrUserCanceled
	}
	desc := ""
	if cfDesc := api.cfErrorCopyDescription(cfErr); cfDesc != 0 {
		buf := make([]byte, 512)
		if api.cfStringGetCString(cfDesc, &buf[0], int64(len(buf)), kCFStringEncodingUTF8) {
			for i, c := range buf {
				if c == 0 {
					desc = string(buf[:i])
					break
				}
			}
		}
		api.cfRelease(cfDesc)
	}
	if code == int64(errSecMissingEntitlement) {
		return fmt.Errorf("macOS Secure Enclave entitlement missing (OSStatus -34018): sign the app with Apple Development/Developer ID + keychain-access-groups (scripts/sign-macos-local.sh): %s", desc)
	}
	if desc != "" {
		return fmt.Errorf("macOS Security error (%d): %s", code, desc)
	}
	return fmt.Errorf("macOS Security error (%d)", code)
}

// MacOSTouchIDProvider implements genuine Apple Secure Enclave P-256 ECIES key wrapping
// gated by live Touch ID biometrics (TrustTierHardware, zero reuse duration, CGO_ENABLED=0).
type MacOSTouchIDProvider struct{}

func NewMacOSTouchIDProvider() *MacOSTouchIDProvider { return &MacOSTouchIDProvider{} }

func (p *MacOSTouchIDProvider) Kind() SlotKind       { return SlotKindMacOSTouchID }
func (p *MacOSTouchIDProvider) TrustTier() TrustTier { return TrustTierHardware }

func (p *MacOSTouchIDProvider) Available() Capability {
	capOut := Capability{
		Kind:                 SlotKindMacOSTouchID,
		TrustTier:            TrustTierHardware,
		DisplaysPromptReason: true,
	}
	api := loadDarwinSec()
	if !api.ready {
		capOut.Reason = fmt.Sprintf("macOS frameworks unavailable: %v", api.err)
		return capOut
	}
	var ok bool
	var reason string
	api.withPool(func() {
		laCtx := objc.ID(api.laContextClass).Send(api.selAlloc).Send(api.selInit)
		if laCtx == 0 {
			reason = "failed to allocate LAContext"
			return
		}
		defer func() {
			laCtx.Send(api.selInvalidate)
			laCtx.Send(api.selRelease)
		}()
		var nsErr uintptr
		canEval := objc.Send[bool](laCtx, api.selCanEvaluate, laPolicyBiometrics, unsafe.Pointer(&nsErr))
		if !canEval {
			if nsErr != 0 {
				reason = api.cfErrorToGo(nsErr).Error()
			} else {
				reason = "Touch ID biometrics are unavailable or not enrolled on this Mac"
			}
			return
		}
		// Verify Secure Enclave access control creation succeeds.
		var acErr uintptr
		ac := api.secAccessControlCreate(0, api.kSecAttrAccessibleWhenUnlockedThisDeviceOnly, kSecAccessControlBiometryCurrentSet|kSecAccessControlPrivateKeyUsage, &acErr)
		if ac == 0 {
			if acErr != 0 {
				reason = api.cfErrorToGo(acErr).Error()
				api.cfRelease(acErr)
			} else {
				reason = "SecAccessControlCreateWithFlags failed"
			}
			return
		}
		api.safeRelease(ac)

		// Probe Data Protection Keychain entitlement with a read-only dummy lookup
		// so unsigned/CLI binaries without keychain-access-groups honestly report unavailable.
		probeTag := api.cfData([]byte(macOSTouchIDTagPrefix + "entitlement-probe"))
		defer api.safeRelease(probeTag)
		probeQuery := api.cfDict()
		defer api.safeRelease(probeQuery)
		api.cfDictSetValue(probeQuery, api.kSecClass, api.kSecClassKey)
		api.cfDictSetValue(probeQuery, api.kSecAttrApplicationTag, probeTag)
		api.cfDictSetValue(probeQuery, api.kSecUseDataProtectionKeychain, api.kCFBooleanTrue)
		var probeOut uintptr
		st := api.secItemCopyMatching(probeQuery, &probeOut)
		api.safeRelease(probeOut)
		if st == errSecMissingEntitlement {
			reason = "macOS Secure Enclave entitlement missing (OSStatus -34018): sign .app with Apple certificate + embedded Mac provisioning profile"
			return
		}
		ok = true
	})
	capOut.Available = ok
	capOut.Reason = reason
	return capOut
}

func (p *MacOSTouchIDProvider) Enroll(ctx context.Context, vaultID string, keyEpoch uint64, label string, rootKey []byte) (*HardwareSlot, error) {
	if IsNonInteractive(ctx) {
		return nil, ErrNonInteractive
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	api := loadDarwinSec()
	if !api.ready {
		return nil, fmt.Errorf("%w: %v", ErrProviderUnavailable, api.err)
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

	tag := macOSTouchIDTagPrefix + slotID
	if label == "" {
		label = "mygo-gpg Touch ID (" + slotID[:8] + ")"
	}

	var eciesCiphertext []byte
	var opErr error
	createdKey := false
	api.withPool(func() {
		var acErr uintptr
		ac := api.secAccessControlCreate(0, api.kSecAttrAccessibleWhenUnlockedThisDeviceOnly, kSecAccessControlBiometryCurrentSet|kSecAccessControlPrivateKeyUsage, &acErr)
		if ac == 0 {
			opErr = api.cfErrorToGo(acErr)
			if acErr != 0 {
				api.cfRelease(acErr)
			}
			return
		}
		defer api.cfRelease(ac)

		tagData := api.cfData([]byte(tag))
		defer api.safeRelease(tagData)
		labelStr := api.cfString(label)
		if labelStr == 0 {
			opErr = errors.New("failed to encode Secure Enclave label as CFString")
			return
		}
		defer api.safeRelease(labelStr)
		bitsNum := api.cfNumber32(256)
		defer api.safeRelease(bitsNum)

		privAttrs := api.cfDict()
		defer api.cfRelease(privAttrs)
		api.cfDictSetValue(privAttrs, api.kSecAttrIsPermanent, api.kCFBooleanTrue)
		api.cfDictSetValue(privAttrs, api.kSecAttrApplicationTag, tagData)
		api.cfDictSetValue(privAttrs, api.kSecAttrLabel, labelStr)
		api.cfDictSetValue(privAttrs, api.kSecAttrAccessControl, ac)

		params := api.cfDict()
		defer api.cfRelease(params)
		api.cfDictSetValue(params, api.kSecAttrKeyType, api.kSecAttrKeyTypeECSECPrimeRandom)
		api.cfDictSetValue(params, api.kSecAttrKeySizeInBits, bitsNum)
		api.cfDictSetValue(params, api.kSecAttrTokenID, api.kSecAttrTokenIDSecureEnclave)
		api.cfDictSetValue(params, api.kSecUseDataProtectionKeychain, api.kCFBooleanTrue)
		api.cfDictSetValue(params, api.kSecPrivateKeyAttrs, privAttrs)

		var keyErr uintptr
		privKey := api.secKeyCreateRandomKey(params, &keyErr)
		if privKey == 0 {
			opErr = api.cfErrorToGo(keyErr)
			if keyErr != 0 {
				api.cfRelease(keyErr)
			}
			return
		}
		createdKey = true
		defer api.cfRelease(privKey)

		pubKey := api.secKeyCopyPublicKey(privKey)
		if pubKey == 0 {
			opErr = errors.New("SecKeyCopyPublicKey returned nil for Secure Enclave key")
			return
		}
		defer api.cfRelease(pubKey)

		plainCF := api.cfData(hwSecret)
		defer api.cfRelease(plainCF)
		var encErr uintptr
		cipherCF := api.secKeyCreateEncrypted(pubKey, api.kSecKeyAlgECIESCofactorVarIVX963SHA256AESGCM, plainCF, &encErr)
		if cipherCF == 0 {
			opErr = api.cfErrorToGo(encErr)
			if encErr != 0 {
				api.cfRelease(encErr)
			}
			return
		}
		defer api.cfRelease(cipherCF)
		eciesCiphertext = api.goBytes(cipherCF)
	})
	if opErr != nil {
		if createdKey {
			_ = p.Remove(ctx, HardwareSlot{CredentialID: tag})
		}
		return nil, opErr
	}

	slot := HardwareSlot{
		SlotID:       slotID,
		Label:        label,
		Kind:         SlotKindMacOSTouchID,
		TrustTier:    TrustTierHardware,
		CredentialID: tag,
		Salt:         base64.StdEncoding.EncodeToString(salt),
		ExternalBlob: base64.StdEncoding.EncodeToString(eciesCiphertext),
		CreatedAt:    time.Now().UTC(),
	}
	aad := SlotAAD(vaultID, keyEpoch, slot)
	kek, err := crypto.DeriveHKDF(hwSecret, salt, aad, 32)
	if err != nil {
		_ = p.Remove(ctx, slot)
		return nil, err
	}
	defer crypto.ZeroBytes(kek)

	box, err := crypto.EncryptWithAAD(kek, rootKey, aad)
	if err != nil {
		_ = p.Remove(ctx, slot)
		return nil, err
	}
	slot.WrappedRootKey = box
	return &slot, nil
}

func (p *MacOSTouchIDProvider) Unlock(ctx context.Context, vaultID string, keyEpoch uint64, slot HardwareSlot, promptReason string) ([]byte, error) {
	if IsNonInteractive(ctx) {
		return nil, ErrNonInteractive
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	api := loadDarwinSec()
	if !api.ready {
		return nil, fmt.Errorf("%w: %v", ErrProviderUnavailable, api.err)
	}
	if strings.TrimSpace(slot.CredentialID) == "" {
		return nil, errors.New("missing Secure Enclave credential tag")
	}
	salt, err := base64.StdEncoding.DecodeString(slot.Salt)
	if err != nil {
		return nil, fmt.Errorf("decode slot salt: %w", err)
	}
	eciesCipher, err := base64.StdEncoding.DecodeString(slot.ExternalBlob)
	if err != nil || len(eciesCipher) == 0 {
		return nil, errors.New("missing Secure Enclave ECIES blob")
	}
	if promptReason == "" {
		promptReason = "Unlock mygo-gpg Vault"
	}

	var hwSecret []byte
	var opErr error
	api.withPool(func() {
		laCtx := objc.ID(api.laContextClass).Send(api.selAlloc).Send(api.selInit)
		if laCtx == 0 {
			opErr = errors.New("failed to allocate LAContext")
			return
		}
		defer func() {
			laCtx.Send(api.selInvalidate)
			laCtx.Send(api.selRelease)
		}()
		// CRITICAL: Zero reuse duration ensures Touch ID prompts live on every operation!
		laCtx.Send(api.selSetReuseDuration, float64(0))
		cfReason := api.cfString(promptReason)
		if cfReason == 0 {
			opErr = errors.New("failed to encode Touch ID prompt reason as CFString")
			return
		}
		defer api.safeRelease(cfReason)
		laCtx.Send(api.selSetLocalizedReason, objc.ID(cfReason))

		// Cancel an in-flight Touch ID sheet cleanly if ctx is canceled, joining goroutine before laCtx release.
		var finished atomic.Bool
		var cancelDone chan struct{}
		var cancelExited chan struct{}
		if ctx != nil {
			cancelDone = make(chan struct{})
			cancelExited = make(chan struct{})
			go func() {
				defer close(cancelExited)
				select {
				case <-ctx.Done():
					if !finished.Load() {
						laCtx.Send(api.selInvalidate)
					}
				case <-cancelDone:
				}
			}()
		}
		defer func() {
			finished.Store(true)
			if cancelDone != nil {
				close(cancelDone)
				<-cancelExited
			}
		}()

		tagData := api.cfData([]byte(slot.CredentialID))
		defer api.cfRelease(tagData)

		query := api.cfDict()
		defer api.cfRelease(query)
		api.cfDictSetValue(query, api.kSecClass, api.kSecClassKey)
		api.cfDictSetValue(query, api.kSecAttrKeyClass, api.kSecAttrKeyClassPrivate)
		api.cfDictSetValue(query, api.kSecAttrApplicationTag, tagData)
		api.cfDictSetValue(query, api.kSecAttrTokenID, api.kSecAttrTokenIDSecureEnclave)
		api.cfDictSetValue(query, api.kSecUseDataProtectionKeychain, api.kCFBooleanTrue)
		api.cfDictSetValue(query, api.kSecUseAuthenticationContext, uintptr(laCtx))
		api.cfDictSetValue(query, api.kSecReturnRef, api.kCFBooleanTrue)

		var privKey uintptr
		status := api.secItemCopyMatching(query, &privKey)
		if status != errSecSuccess || privKey == 0 {
			if status == errSecUserCanceled {
				opErr = ErrUserCanceled
			} else if status == errSecMissingEntitlement {
				opErr = errors.New("macOS Secure Enclave entitlement missing (OSStatus -34018)")
			} else {
				opErr = fmt.Errorf("SecItemCopyMatching failed (OSStatus %d)", status)
			}
			return
		}
		defer api.cfRelease(privKey)

		cipherCF := api.cfData(eciesCipher)
		defer api.cfRelease(cipherCF)
		var decErr uintptr
		plainCF := api.secKeyCreateDecrypted(privKey, api.kSecKeyAlgECIESCofactorVarIVX963SHA256AESGCM, cipherCF, &decErr)
		if plainCF == 0 {
			opErr = api.cfErrorToGo(decErr)
			if decErr != 0 {
				api.cfRelease(decErr)
			}
			return
		}
		defer api.cfRelease(plainCF)
		hwSecret = api.goBytes(plainCF)
	})
	if opErr != nil {
		return nil, opErr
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

func (p *MacOSTouchIDProvider) Remove(_ context.Context, slot HardwareSlot) error {
	api := loadDarwinSec()
	if !api.ready || slot.CredentialID == "" {
		return nil
	}
	var status int32
	api.withPool(func() {
		tagData := api.cfData([]byte(slot.CredentialID))
		defer api.cfRelease(tagData)
		query := api.cfDict()
		defer api.cfRelease(query)
		api.cfDictSetValue(query, api.kSecClass, api.kSecClassKey)
		api.cfDictSetValue(query, api.kSecAttrApplicationTag, tagData)
		api.cfDictSetValue(query, api.kSecUseDataProtectionKeychain, api.kCFBooleanTrue)
		status = api.secItemDelete(query)
	})
	if status != errSecSuccess && status != errSecItemNotFound {
		return fmt.Errorf("SecItemDelete failed (OSStatus %d)", status)
	}
	return nil
}
