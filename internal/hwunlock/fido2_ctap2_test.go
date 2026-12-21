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
	"encoding/binary"
	"errors"
	"testing"

	"github.com/web-casa/mygo-gpg/internal/crypto"
)

// fakeCTAP2Device simulates a real USB-HID FIDO2 CTAP2 authenticator supporting
// CTAPHID_INIT, multi-packet CONT framing, KEEPALIVE, GetInfo, ClientPIN getKeyAgreement,
// MakeCredential(hmac-secret), and GetAssertion(hmac-secret) for both Protocol 1 and 2.
type fakeCTAP2Device struct {
	pinProto      int
	pinOnly       bool
	upOnly        bool
	clearUVFlag   bool
	expectedPIN   string
	pinToken      []byte
	denyNext      bool
	authKey       *ecdh.PrivateKey
	credSecret    []byte
	allocatedCID  uint32
	rxBuf         []byte
	rxCmd         byte
	rxCID         uint32
	rxExpectedLen int
	rxNextSeq     byte
	txQueue       [][]byte
}

func newFakeCTAP2Device(t *testing.T, pinProto int) *fakeCTAP2Device {
	t.Helper()
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	credSec, err := crypto.RandomBytes(32)
	if err != nil {
		t.Fatal(err)
	}
	pinTok, err := crypto.RandomBytes(32)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeCTAP2Device{
		pinProto:     pinProto,
		pinToken:     pinTok,
		authKey:      k,
		credSecret:   credSec,
		allocatedCID: 0x01020304,
	}
}

func (f *fakeCTAP2Device) WritePacket(_ context.Context, pkt []byte) error {
	if len(pkt) != ctaphidPacketSize {
		return errors.New("bad packet len")
	}
	cid := binary.BigEndian.Uint32(pkt[0:4])
	cmdOrSeq := pkt[4]
	if cmdOrSeq&0x80 != 0 {
		f.rxCID = cid
		f.rxCmd = cmdOrSeq
		f.rxExpectedLen = int(binary.BigEndian.Uint16(pkt[5:7]))
		f.rxNextSeq = 0
		take := min(f.rxExpectedLen, len(pkt)-7)
		f.rxBuf = append([]byte(nil), pkt[7:7+take]...)
	} else {
		if cid != f.rxCID || cmdOrSeq != f.rxNextSeq {
			return errors.New("out-of-order cont packet")
		}
		f.rxNextSeq++
		rem := f.rxExpectedLen - len(f.rxBuf)
		take := min(rem, len(pkt)-5)
		f.rxBuf = append(f.rxBuf, pkt[5:5+take]...)
	}
	if len(f.rxBuf) == f.rxExpectedLen {
		f.handleMessage(f.rxCID, f.rxCmd, f.rxBuf)
	}
	return nil
}

func (f *fakeCTAP2Device) ReadPacket(_ context.Context) ([]byte, error) {
	if len(f.txQueue) == 0 {
		return nil, errors.New("empty tx queue")
	}
	pkt := f.txQueue[0]
	f.txQueue = f.txQueue[1:]
	return pkt, nil
}

func (f *fakeCTAP2Device) Close() error { return nil }

func (f *fakeCTAP2Device) enqueueResponse(cid uint32, cmd byte, payload []byte, withKeepalive bool) {
	if withKeepalive {
		ka := make([]byte, ctaphidPacketSize)
		binary.BigEndian.PutUint32(ka[0:4], cid)
		ka[4] = ctaphidCmdKeepalive
		binary.BigEndian.PutUint16(ka[5:7], 1)
		ka[7] = 0x02 // UP_NEEDED
		f.txQueue = append(f.txQueue, ka)
	}
	first := make([]byte, ctaphidPacketSize)
	binary.BigEndian.PutUint32(first[0:4], cid)
	first[4] = cmd
	binary.BigEndian.PutUint16(first[5:7], uint16(len(payload)))
	n := copy(first[7:], payload)
	f.txQueue = append(f.txQueue, first)

	seq := byte(0)
	for off := n; off < len(payload); seq++ {
		cp := make([]byte, ctaphidPacketSize)
		binary.BigEndian.PutUint32(cp[0:4], cid)
		cp[4] = seq
		written := copy(cp[5:], payload[off:])
		off += written
		f.txQueue = append(f.txQueue, cp)
	}
}

func (f *fakeCTAP2Device) handleMessage(cid uint32, cmd byte, payload []byte) {
	if cmd == ctaphidCmdInit {
		resp := make([]byte, 17)
		copy(resp[0:8], payload[:8])
		binary.BigEndian.PutUint32(resp[8:12], f.allocatedCID)
		resp[12] = 2 // protocol version
		f.enqueueResponse(ctaphidBroadcast, ctaphidCmdInit, resp, false)
		return
	}
	if cmd != ctaphidCmdCBOR || len(payload) == 0 {
		return
	}
	ctapCmd := payload[0]
	body := payload[1:]
	if f.denyNext && (ctapCmd == ctap2CmdMakeCredential || ctapCmd == ctap2CmdGetAssertion) {
		f.denyNext = false
		f.enqueueResponse(cid, ctaphidCmdCBOR, []byte{ctap2StatusOperationDenied}, true)
		return
	}
	switch ctapCmd {
	case ctap2CmdGetInfo:
		opts := map[any]any{"uv": !f.pinOnly && !f.upOnly}
		if f.pinOnly {
			opts["clientPin"] = true
		}
		info, _ := cborEncode(map[any]any{
			int64(1): []any{"FIDO_2_0", "FIDO_2_1"},
			int64(2): []any{"hmac-secret"},
			int64(4): opts,
			int64(6): []any{int64(f.pinProto)},
		})
		f.enqueueResponse(cid, ctaphidCmdCBOR, append([]byte{ctap2StatusOK}, info...), false)

	case ctap2CmdClientPIN:
		reqVal, _ := cborDecode(body)
		reqMap := reqVal.(map[any]any)
		subCmd := reqMap[int64(2)].(int64)
		if subCmd == 5 { // getPinToken
			clientPub, _ := coseToECDHPublicKey(reqMap[int64(3)].(map[any]any))
			sharedZ, _ := f.authKey.ECDH(clientPub)
			encKey, _, _ := deriveCTAP2SharedKeys(sharedZ, f.pinProto)
			gotHash, err := decryptCTAP2PinToken(encKey, reqMap[int64(6)].([]byte), f.pinProto)
			wantHash := sha256.Sum256([]byte(f.expectedPIN))
			if err != nil || !bytes.Equal(gotHash[:16], wantHash[:16]) {
				f.enqueueResponse(cid, ctaphidCmdCBOR, []byte{0x31}, false)
				return
			}
			block, _ := aes.NewCipher(encKey)
			var encTok []byte
			if f.pinProto == 2 {
				iv, _ := crypto.RandomBytes(aes.BlockSize)
				ct := make([]byte, len(f.pinToken))
				cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, f.pinToken)
				encTok = append(iv, ct...)
			} else {
				iv := make([]byte, aes.BlockSize)
				encTok = make([]byte, len(f.pinToken))
				cipher.NewCBCEncrypter(block, iv).CryptBlocks(encTok, f.pinToken)
			}
			resp, _ := cborEncode(map[any]any{int64(2): encTok})
			f.enqueueResponse(cid, ctaphidCmdCBOR, append([]byte{ctap2StatusOK}, resp...), false)
			return
		}
		resp, _ := cborEncode(map[any]any{
			int64(1): ecdhPublicKeyToCOSE(f.authKey.PublicKey()),
		})
		f.enqueueResponse(cid, ctaphidCmdCBOR, append([]byte{ctap2StatusOK}, resp...), false)

	case ctap2CmdMakeCredential:
		if f.pinOnly {
			reqVal, _ := cborDecode(body)
			reqMap := reqVal.(map[any]any)
			clientHash := reqMap[int64(1)].([]byte)
			gotParam, ok := reqMap[int64(8)].([]byte)
			if !ok || !hmac.Equal(gotParam, computeCTAP2AuthParam(f.pinToken, clientHash, f.pinProto)) {
				f.enqueueResponse(cid, ctaphidCmdCBOR, []byte{ctap2StatusPINRequired}, false)
				return
			}
		}
		credID := []byte("simulated-fido2-cred-id-1234567890")
		rpHash := sha256.Sum256([]byte(fido2RPID))
		authData := make([]byte, 0, 55+len(credID)+32)
		authData = append(authData, rpHash[:]...)
		authData = append(authData, 0x45) // UP | UV | AT
		authData = append(authData, 0, 0, 0, 1)
		authData = append(authData, make([]byte, 16)...) // AAGUID
		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(credID)))
		authData = append(authData, lenBuf[:]...)
		authData = append(authData, credID...)
		pubCBOR, _ := cborEncode(ecdhPublicKeyToCOSE(f.authKey.PublicKey()))
		authData = append(authData, pubCBOR...)
		resp, _ := cborEncode(map[any]any{
			int64(1): "none",
			int64(2): authData,
			int64(3): map[any]any{},
		})
		f.enqueueResponse(cid, ctaphidCmdCBOR, append([]byte{ctap2StatusOK}, resp...), true)

	case ctap2CmdGetAssertion:
		val, _ := cborDecode(body)
		reqMap := val.(map[any]any)
		if f.pinOnly {
			clientHash := reqMap[int64(2)].([]byte)
			gotParam, ok := reqMap[int64(6)].([]byte)
			if !ok || !hmac.Equal(gotParam, computeCTAP2AuthParam(f.pinToken, clientHash, f.pinProto)) {
				f.enqueueResponse(cid, ctaphidCmdCBOR, []byte{ctap2StatusPINRequired}, false)
				return
			}
		}
		exts := reqMap[int64(4)].(map[any]any)
		hExt := exts["hmac-secret"].(map[any]any)
		clientCOSE := hExt[int64(1)].(map[any]any)
		saltEnc := hExt[int64(2)].([]byte)
		saltAuth := hExt[int64(3)].([]byte)

		clientPub, err := coseToECDHPublicKey(clientCOSE)
		if err != nil {
			f.enqueueResponse(cid, ctaphidCmdCBOR, []byte{0x12}, false)
			return
		}
		sharedZ, _ := f.authKey.ECDH(clientPub)
		encKey, hmacKey, _ := deriveCTAP2SharedKeys(sharedZ, f.pinProto)

		// Verify saltAuth MAC.
		mac := hmac.New(sha256.New, hmacKey)
		mac.Write(saltEnc)
		wantMAC := mac.Sum(nil)
		if f.pinProto == 1 {
			wantMAC = wantMAC[:16]
		}
		if !hmac.Equal(saltAuth, wantMAC) {
			f.enqueueResponse(cid, ctaphidCmdCBOR, []byte{0x31}, false)
			return
		}

		// Decrypt salt and evaluate deterministic HMAC-SHA-256(credSecret, salt).
		salt, err := decryptCTAP2Output(encKey, saltEnc, f.pinProto)
		if err != nil {
			f.enqueueResponse(cid, ctaphidCmdCBOR, []byte{0x12}, false)
			return
		}
		outMac := hmac.New(sha256.New, f.credSecret)
		outMac.Write(salt)
		prfOut := outMac.Sum(nil)

		// Encrypt prfOut back to client using encKey.
		block, _ := aes.NewCipher(encKey)
		var encOut []byte
		if f.pinProto == 2 {
			iv, _ := crypto.RandomBytes(aes.BlockSize)
			ct := make([]byte, len(prfOut))
			cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, prfOut)
			encOut = append(iv, ct...)
		} else {
			iv := make([]byte, aes.BlockSize)
			encOut = make([]byte, len(prfOut))
			cipher.NewCBCEncrypter(block, iv).CryptBlocks(encOut, prfOut)
		}

		rpHash := sha256.Sum256([]byte(fido2RPID))
		extCBOR, _ := cborEncode(map[any]any{"hmac-secret": encOut})
		authData := make([]byte, 0, 37+len(extCBOR))
		authData = append(authData, rpHash[:]...)
		flags := byte(0x85) // UP | UV | ED
		if f.clearUVFlag {
			flags = 0x81 // UP | ED (missing UV!)
		}
		authData = append(authData, flags)
		authData = append(authData, 0, 0, 0, 2)
		authData = append(authData, extCBOR...)

		resp, _ := cborEncode(map[any]any{
			int64(2): authData,
			int64(3): []byte("dummy-sig"),
		})
		f.enqueueResponse(cid, ctaphidCmdCBOR, append([]byte{ctap2StatusOK}, resp...), true)
	}
}

type fakeOpener struct {
	dev *fakeCTAP2Device
}

func (o fakeOpener) Probe() (bool, string)              { return true, "simulated FIDO2" }
func (o fakeOpener) Open(context.Context) (HIDDevice, error) { return o.dev, nil }

func TestFIDO2CTAP2HMACSecretRoundtripBothProtocols(t *testing.T) {
	for _, proto := range []int{1, 2} {
		t.Run(string(rune('0'+proto)), func(t *testing.T) {
			dev := newFakeCTAP2Device(t, proto)
			prov := NewFIDO2Provider(fakeOpener{dev: dev})

			if prov.TrustTier() != TrustTierHardware {
				t.Fatalf("FIDO2 must be TrustTierHardware, got %q", prov.TrustTier())
			}
			if !prov.Available().Available {
				t.Fatal("expected simulated FIDO2 available")
			}

			rootKey, err := crypto.RandomBytes(32)
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			slot, err := prov.Enroll(ctx, "vault-fido", 3, "YubiKey 5C", rootKey)
			if err != nil {
				t.Fatalf("Enroll (proto %d): %v", proto, err)
			}
			if slot.TrustTier != TrustTierHardware || slot.Kind != SlotKindFIDO2HMACSecret {
				t.Fatalf("unexpected slot metadata: %+v", slot)
			}

			// Unlock must recover exact rootKey.
			gotKey, err := prov.Unlock(ctx, "vault-fido", 3, *slot, "Sign release")
			if err != nil {
				t.Fatalf("Unlock (proto %d): %v", proto, err)
			}
			if !bytes.Equal(gotKey, rootKey) {
				t.Fatal("recovered rootKey does not match original")
			}

			// Wrong keyEpoch MUST fail AAD verification!
			if _, err := prov.Unlock(ctx, "vault-fido", 4, *slot, "Sign release"); err == nil {
				t.Fatal("expected AAD mismatch failure on stale keyEpoch")
			}

			// User denial/cancel maps to ErrUserCanceled!
			dev.denyNext = true
			if _, err := prov.Unlock(ctx, "vault-fido", 3, *slot, "Sign release"); !errors.Is(err, ErrUserCanceled) {
				t.Fatalf("expected ErrUserCanceled on user denial, got %v", err)
			}
		})
	}
}

func TestFIDO2PINOnlyAuthenticatorFlow(t *testing.T) {
	dev := newFakeCTAP2Device(t, 2)
	dev.pinOnly = true
	dev.expectedPIN = "246810"

	rootKey, _ := crypto.RandomBytes(32)
	ctx := context.Background()

	// Without PIN provider -> clear error.
	provNoPIN := NewFIDO2Provider(fakeOpener{dev: dev})
	if _, err := provNoPIN.Enroll(ctx, "v-pin", 1, "YubiKey PIN", rootKey); err == nil {
		t.Fatal("expected PIN-only authenticator to fail without PIN provider")
	}

	// With PIN provider -> full Enroll & Unlock roundtrip succeeds!
	provWithPIN := NewFIDO2Provider(fakeOpener{dev: dev}).WithPINProvider(func(context.Context) (string, error) {
		return "246810", nil
	})
	slot, err := provWithPIN.Enroll(ctx, "v-pin", 1, "YubiKey PIN", rootKey)
	if err != nil {
		t.Fatalf("PIN-only Enroll: %v", err)
	}
	got, err := provWithPIN.Unlock(ctx, "v-pin", 1, *slot, "Unlock")
	if err != nil {
		t.Fatalf("PIN-only Unlock: %v", err)
	}
	if !bytes.Equal(got, rootKey) {
		t.Fatal("PIN-only recovered rootKey mismatch")
	}
}

func TestCBORCanonicalVectorAndMalformedInputs(t *testing.T) {
	// Independent CTAP2 canonical CBOR vector:
	// Major type 0 (uint 100 -> 0x18 0x64, 2 bytes) MUST precede Major type 1 (nint -1 -> 0x20, 1 byte),
	// which MUST precede Major type 3 (text "a" -> 0x61 0x61)!
	encoded, err := cborEncode(map[any]any{
		"a":        int64(3),
		int64(-1):  int64(2),
		int64(100): int64(1),
	})
	if err != nil {
		t.Fatalf("cborEncode: %v", err)
	}
	want := []byte{
		0xA3,       // map(3)
		0x18, 0x64, // key 100 (major 0)
		0x01,       // val 1
		0x20,       // key -1 (major 1)
		0x02,       // val 2
		0x61, 'a',  // key "a" (major 3)
		0x03,       // val 3
	}
	if !bytes.Equal(encoded, want) {
		t.Fatalf("CTAP2 canonical CBOR ordering mismatch:\n got: %x\nwant: %x", encoded, want)
	}

	// Non-comparable map key ([]byte) MUST return error, NEVER panic!
	badByteKeyMap := []byte{0xA1, 0x41, 0xFF, 0x01} // { h'FF': 1 }
	if _, err := cborDecode(badByteKeyMap); err == nil {
		t.Fatal("expected error for non-comparable byte-string map key")
	}

	// Trailing bytes MUST be rejected!
	if _, err := cborDecode([]byte{0x01, 0x02}); err == nil {
		t.Fatal("expected error for trailing CBOR bytes")
	}

	// Duplicate map keys MUST be rejected!
	dupKeyMap := []byte{0xA2, 0x01, 0x01, 0x01, 0x02} // { 1: 1, 1: 2 }
	if _, err := cborDecode(dupKeyMap); err == nil {
		t.Fatal("expected error for duplicate CBOR map keys")
	}

	// Negative integer overflowing int64 (major 1, 8-byte arg 0xFFFFFFFFFFFFFFFF) MUST be rejected!
	negOverflow := []byte{0x3B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}
	if _, err := cborDecode(negOverflow); err == nil {
		t.Fatal("expected error for negative integer int64 overflow")
	}
}

func TestCBORCanonicalCodecRoundtrip(t *testing.T) {
	in := map[any]any{
		int64(1):   "text",
		int64(-2):  []byte{0xDE, 0xAD, 0xBE, 0xEF},
		"nested":   map[any]any{"b": true, "a": false, "n": int64(300)},
		"list":     []any{int64(0), int64(-25), "hmac-secret"},
	}
	encoded, err := cborEncode(in)
	if err != nil {
		t.Fatalf("cborEncode: %v", err)
	}
	decoded, err := cborDecode(encoded)
	if err != nil {
		t.Fatalf("cborDecode: %v", err)
	}
	m, ok := decoded.(map[any]any)
	if !ok || m[int64(1)] != "text" {
		t.Fatalf("unexpected decoded map: %#v", decoded)
	}
	if !bytes.Equal(m[int64(-2)].([]byte), []byte{0xDE, 0xAD, 0xBE, 0xEF}) {
		t.Fatal("byte string mismatch")
	}
}

func TestFIDO2RejectsUPOnlyDeviceAndUnverifiedAssertion(t *testing.T) {
	ctx := context.Background()
	rootKey, err := crypto.RandomBytes(32)
	if err != nil {
		t.Fatal(err)
	}

	// 1. UP-only authenticator (neither built-in UV nor ClientPIN) MUST be rejected for TrustTierHardware.
	upOnlyDev := newFakeCTAP2Device(t, 2)
	upOnlyDev.upOnly = true
	provUPOnly := NewFIDO2Provider(fakeOpener{dev: upOnlyDev})
	if _, err := provUPOnly.Enroll(ctx, "v-up", 1, "UP-Only Key", rootKey); err == nil {
		t.Fatal("expected UP-only FIDO2 device to be rejected during Enroll")
	}

	// 2. Assertion missing UV bit (0x04) in authData[32] MUST be rejected on Unlock!
	dev := newFakeCTAP2Device(t, 2)
	prov := NewFIDO2Provider(fakeOpener{dev: dev})
	slot, err := prov.Enroll(ctx, "v-uv", 1, "YubiKey Bio", rootKey)
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	dev.clearUVFlag = true
	if _, err := prov.Unlock(ctx, "v-uv", 1, *slot, "Unlock"); err == nil {
		t.Fatal("expected Unlock to reject assertion missing UV flag in authData")
	}

	// 3. Direct unit check on extractHMACSecretOutputFromAuthData for missing UP or UV flags.
	extCBOR, _ := cborEncode(map[any]any{"hmac-secret": make([]byte, 32)})
	for _, tc := range []struct {
		name  string
		flags byte
	}{
		{"missing UV (UP|ED)", 0x81},
		{"missing UP (UV|ED)", 0x84},
		{"missing ED (UP|UV)", 0x05},
	} {
		ad := make([]byte, 0, 37+len(extCBOR))
		ad = append(ad, make([]byte, 32)...)
		ad = append(ad, tc.flags, 0, 0, 0, 1)
		ad = append(ad, extCBOR...)
		if _, err := extractHMACSecretOutputFromAuthData(ad); err == nil {
			t.Fatalf("%s: expected extractHMACSecretOutputFromAuthData error", tc.name)
		}
	}
}

func TestDefaultRegistryTrustTiers(t *testing.T) {
	reg := DefaultRegistry()
	caps := reg.Capabilities()
	if len(caps) == 0 {
		t.Fatal("DefaultRegistry should expose at least one platform capability on Linux/macOS/Windows")
	}
	for _, c := range caps {
		switch c.Kind {
		case SlotKindMacOSTouchID, SlotKindWindowsHelloPRF, SlotKindFIDO2HMACSecret:
			if c.TrustTier != TrustTierHardware {
				t.Errorf("%s must be TrustTierHardware, got %s", c.Kind, c.TrustTier)
			}
		case SlotKindLinuxSecretService, SlotKindWindowsHelloTPM:
			if c.TrustTier != TrustTierOSConvenience {
				t.Errorf("%s must be TrustTierOSConvenience, got %s", c.Kind, c.TrustTier)
			}
		}
	}
}
