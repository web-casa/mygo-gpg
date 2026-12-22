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
	"io"
	"strings"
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
		case SlotKindLinuxSecretService, SlotKindWindowsDPAPI, SlotKindWindowsHelloTPM:
			if c.TrustTier != TrustTierOSConvenience {
				t.Errorf("%s must be TrustTierOSConvenience, got %s", c.Kind, c.TrustTier)
			}
		}
	}
}

// scriptHIDDevice replays a scripted sequence of raw CTAPHID frames and records writes.
type scriptHIDDevice struct {
	reads   [][]byte
	readErr error
	readIdx int
	writes  [][]byte
	closed  bool
}

func (s *scriptHIDDevice) WritePacket(_ context.Context, pkt []byte) error {
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	s.writes = append(s.writes, cp)
	return nil
}

func (s *scriptHIDDevice) ReadPacket(_ context.Context) ([]byte, error) {
	if s.readIdx < len(s.reads) {
		p := s.reads[s.readIdx]
		s.readIdx++
		return p, nil
	}
	if s.readErr != nil {
		return nil, s.readErr
	}
	return nil, io.EOF
}

func (s *scriptHIDDevice) Close() error {
	s.closed = true
	return nil
}

func makeHIDFrame(cid uint32, cmd byte, payload []byte) []byte {
	pkt := make([]byte, ctaphidPacketSize)
	binary.BigEndian.PutUint32(pkt[0:4], cid)
	pkt[4] = cmd
	binary.BigEndian.PutUint16(pkt[5:7], uint16(len(payload)))
	copy(pkt[7:], payload)
	return pkt
}

func makeHIDCont(cid uint32, seq byte, payload []byte) []byte {
	pkt := make([]byte, ctaphidPacketSize)
	binary.BigEndian.PutUint32(pkt[0:4], cid)
	pkt[4] = seq
	copy(pkt[5:], payload)
	return pkt
}

func TestCTAP2ErrorStatusMatrixAndPINRetryFlow(t *testing.T) {
	// 1. Complete status code mapping matrix.
	cases := []struct {
		status byte
		wantIs error
		substr string
	}{
		{ctap2StatusOperationDenied, ErrUserCanceled, ""},
		{ctap2StatusKeepaliveCancel, ErrUserCanceled, ""},
		{ctap2StatusActionTimeout, ErrUserCanceled, ""},
		{ctap2StatusPINInvalid, errCTAP2PINInvalid, "incorrect"},
		{ctap2StatusPINBlocked, nil, "blocked"},
		{ctap2StatusPINAuthInvalid, nil, "auth parameter"},
		{ctap2StatusPINAuthBlocked, nil, "temporarily blocked"},
		{ctap2StatusPINNotSet, nil, "not set"},
		{ctap2StatusPINRequired, nil, "requires a PIN"},
		{ctap2StatusNoCredentials, nil, "not recognized"},
		{ctap2StatusUPRequired, nil, "presence touch"},
		{ctap2StatusUVBlocked, nil, "locked/blocked"},
		{0x7F, nil, "0x7f"},
	}
	for _, tc := range cases {
		err := mapCTAP2Status(tc.status)
		if err == nil {
			t.Fatalf("status 0x%02x returned nil error", tc.status)
		}
		if tc.wantIs != nil && !errors.Is(err, tc.wantIs) {
			t.Fatalf("status 0x%02x: got %v, want errors.Is(%v)", tc.status, err, tc.wantIs)
		}
		if tc.substr != "" && !strings.Contains(err.Error(), tc.substr) {
			t.Fatalf("status 0x%02x: %q missing substring %q", tc.status, err.Error(), tc.substr)
		}
	}

	// 2. PIN_INVALID interactive retry flow: wrong PIN on attempt 1 -> right PIN on attempt 2 -> succeeds!
	dev := newFakeCTAP2Device(t, 2)
	dev.pinOnly = true
	dev.expectedPIN = "246810"
	attempts := 0
	prov := NewFIDO2Provider(fakeOpener{dev: dev}).WithPINProvider(func(context.Context) (string, error) {
		attempts++
		if attempts == 1 {
			return "000000", nil
		}
		return "246810", nil
	})
	rootKey, _ := crypto.RandomBytes(32)
	slot, err := prov.Enroll(context.Background(), "v-retry", 1, "YubiKey Retry", rootKey)
	if err != nil {
		t.Fatalf("expected PIN retry to succeed, got %v", err)
	}
	// MakeCredential tries wrong PIN (1) -> corrected PIN (2), then GetAssertion fetches PIN (3).
	if attempts != 3 {
		t.Fatalf("expected 3 PIN calls on Enroll (1 wrong + 1 retry + 1 assertion), got %d", attempts)
	}
	got, err := prov.Unlock(context.Background(), "v-retry", 1, *slot, "Unlock")
	if err != nil || !bytes.Equal(got, rootKey) {
		t.Fatalf("Unlock after retry failed: err=%v", err)
	}

	// 3. Static wrong PIN MUST stop immediately on attempt 2 (same PIN guard) and NOT loop!
	staticAttempts := 0
	provBad := NewFIDO2Provider(fakeOpener{dev: dev}).WithPINProvider(func(context.Context) (string, error) {
		staticAttempts++
		return "999999", nil
	})
	if _, err := provBad.Enroll(context.Background(), "v-badpin", 1, "Bad PIN", rootKey); !errors.Is(err, errCTAP2PINInvalid) {
		t.Fatalf("expected errCTAP2PINInvalid, got %v", err)
	}
	if staticAttempts != 2 {
		t.Fatalf("expected same-PIN guard to stop after 2 attempts, got %d", staticAttempts)
	}
}

func TestCTAP2MissingHMACSecretAndAllZeroOrShortSecretRejection(t *testing.T) {
	// 1. Authenticator missing hmac-secret extension MUST be rejected.
	dev := newFakeCTAP2Device(t, 2)
	noHMACInfo, _ := cborEncode(map[any]any{
		int64(1): []any{"FIDO_2_0"},
		int64(2): []any{"credProtect"},
		int64(4): map[any]any{"uv": true},
		int64(6): []any{int64(2)},
	})
	// Serve INIT + GetInfo(without hmac-secret) using scriptHIDDevice wrapped via fakeGetInfoOpener.
	initResp := make([]byte, 17)
	binary.BigEndian.PutUint32(initResp[8:12], 0x11223344)
	script := &noHMACDevice{infoPayload: append([]byte{ctap2StatusOK}, noHMACInfo...)}
	prov := NewFIDO2Provider(noHMACOpener{dev: script})
	rootKey, _ := crypto.RandomBytes(32)
	if _, err := prov.Enroll(context.Background(), "v-nohmac", 1, "NoHMAC", rootKey); err == nil || !strings.Contains(err.Error(), "hmac-secret") {
		t.Fatalf("expected missing hmac-secret error, got %v", err)
	}
	// Also test Unlock path with valid slot format against no-hmac-secret device.
	fakeSlot := HardwareSlot{
		SlotID:       "s1",
		Kind:         SlotKindFIDO2HMACSecret,
		TrustTier:    TrustTierHardware,
		CredentialID: base64.RawURLEncoding.EncodeToString([]byte("cred")),
		Salt:         base64.StdEncoding.EncodeToString(make([]byte, 32)),
	}
	if _, err := prov.Unlock(context.Background(), "v-nohmac", 1, fakeSlot, "Unlock"); err == nil || !strings.Contains(err.Error(), "hmac-secret") {
		t.Fatalf("expected Unlock missing hmac-secret error, got %v", err)
	}

	// 2. All-zero decrypted hmac-secret MUST be rejected (Protocol 1 & Protocol 2)!
	encKey, _ := crypto.RandomBytes(32)
	block, _ := aes.NewCipher(encKey)
	zeroPlain := make([]byte, 32)
	for _, proto := range []int{1, 2} {
		var iv, encOut []byte
		ct := make([]byte, 32)
		if proto == 2 {
			iv, _ = crypto.RandomBytes(aes.BlockSize)
			cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, zeroPlain)
			encOut = append(iv, ct...)
		} else {
			iv = make([]byte, aes.BlockSize)
			cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, zeroPlain)
			encOut = ct
		}
		if _, err := decryptCTAP2Output(encKey, encOut, proto); err == nil || !strings.Contains(err.Error(), "all-zero") {
			t.Fatalf("proto %d: expected all-zero hmac-secret rejection, got %v", proto, err)
		}
	}

	// 3. Short hmac-secret ciphertext MUST be rejected (Protocol 1 & Protocol 2)!
	if _, err := decryptCTAP2Output(encKey, make([]byte, 16), 1); err == nil {
		t.Fatal("expected short proto 1 ciphertext rejection")
	}
	if _, err := decryptCTAP2Output(encKey, make([]byte, 32), 2); err == nil {
		t.Fatal("expected short proto 2 ciphertext rejection")
	}
	// Short hmac-secret field inside authData MUST be rejected.
	shortExt, _ := cborEncode(map[any]any{"hmac-secret": make([]byte, 16)})
	ad := make([]byte, 0, 37+len(shortExt))
	ad = append(ad, make([]byte, 32)...)
	ad = append(ad, 0x85, 0, 0, 0, 1)
	ad = append(ad, shortExt...)
	if _, err := extractHMACSecretOutputFromAuthData(ad); err == nil {
		t.Fatal("expected short hmac-secret authData rejection")
	}

	// 4. Abrupt disconnect (io.EOF) and ctx cancel timeout during Enroll/Unlock.
	_ = dev
	eofProv := NewFIDO2Provider(noHMACOpener{dev: &scriptHIDDevice{readErr: io.EOF}})
	if _, err := eofProv.Enroll(context.Background(), "v-eof", 1, "EOF", rootKey); !errors.Is(err, io.EOF) {
		t.Fatalf("expected io.EOF on abrupt disconnect, got %v", err)
	}
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := eofProv.Enroll(cancelCtx, "v-cancel", 1, "Cancel", rootKey); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

type noHMACDevice struct {
	infoPayload []byte
	txQueue     [][]byte
}

func (d *noHMACDevice) WritePacket(_ context.Context, pkt []byte) error {
	cmd := pkt[4]
	if cmd == ctaphidCmdInit {
		resp := make([]byte, 17)
		copy(resp[0:8], pkt[7:15])
		binary.BigEndian.PutUint32(resp[8:12], 0x11223344)
		resp[12] = 2
		d.txQueue = append(d.txQueue, makeHIDFrame(ctaphidBroadcast, ctaphidCmdInit, resp))
		return nil
	}
	if cmd == ctaphidCmdCBOR {
		d.txQueue = append(d.txQueue, makeHIDFrame(0x11223344, ctaphidCmdCBOR, d.infoPayload))
	}
	return nil
}

func (d *noHMACDevice) ReadPacket(_ context.Context) ([]byte, error) {
	if len(d.txQueue) == 0 {
		return nil, io.EOF
	}
	p := d.txQueue[0]
	d.txQueue = d.txQueue[1:]
	return p, nil
}

func (d *noHMACDevice) Close() error { return nil }

type noHMACOpener struct{ dev HIDDevice }

func (o noHMACOpener) Probe() (bool, string)                   { return true, "mock" }
func (o noHMACOpener) Open(context.Context) (HIDDevice, error) { return o.dev, nil }

func TestCTAPHIDFramingEdgeCases(t *testing.T) {
	const cid = uint32(0x0A0B0C0D)

	// 1. Multi-packet continuation frames with repeated KEEPALIVE (UP_NEEDED), mismatched CID, and truncated packet interspersed.
	payload := bytes.Repeat([]byte{0x42, 0x99}, 70) // 140 bytes -> INIT (57) + CONT0 (59) + CONT1 (24)
	dev := &scriptHIDDevice{
		reads: [][]byte{
			{0x01, 0x02},                                         // truncated first packet (<7 bytes) -> ignored
			makeHIDFrame(0xDEADBEEF, ctaphidCmdCBOR, []byte{1}),  // mismatched CID -> ignored
			makeHIDFrame(cid, ctaphidCmdKeepalive, []byte{0x02}), // KEEPALIVE UP_NEEDED -> ignored
			makeHIDFrame(cid, ctaphidCmdKeepalive, []byte{0x02}), // repeated KEEPALIVE UP_NEEDED -> ignored
			makeHIDFrame(cid, ctaphidCmdCBOR, payload),           // INIT with first 57 bytes
			{0x01, 0x02, 0x03},                                   // truncated cont packet (<5 bytes) -> ignored
			makeHIDFrame(0xDEADBEEF, 0x00, payload[57:116]),      // mismatched CID cont -> ignored
			makeHIDFrame(cid, ctaphidCmdKeepalive, []byte{0x02}), // mid-transfer KEEPALIVE -> ignored
			makeHIDCont(cid, 0, payload[57:116]),                 // CONT seq 0
			makeHIDCont(cid, 1, payload[116:]),                   // CONT seq 1
		},
	}
	got, err := ctaphidExchange(context.Background(), dev, cid, ctaphidCmdCBOR, []byte{ctap2CmdGetInfo})
	if err != nil {
		t.Fatalf("expected multi-packet exchange to succeed, got %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("reassembled payload mismatch: got len=%d want len=%d", len(got), len(payload))
	}

	// 2. Out-of-order SEQ in continuation packet MUST fail!
	oooDev := &scriptHIDDevice{
		reads: [][]byte{
			makeHIDFrame(cid, ctaphidCmdCBOR, payload),
			makeHIDCont(cid, 2, payload[57:116]), // wrong SEQ (want 0, got 2)
		},
	}
	if _, err := ctaphidExchange(context.Background(), oooDev, cid, ctaphidCmdCBOR, []byte{ctap2CmdGetInfo}); err == nil || !strings.Contains(err.Error(), "out-of-order") {
		t.Fatalf("expected out-of-order sequence error, got %v", err)
	}

	// 3. Oversized request payload (>7609) & oversized response length (>7609) MUST fail!
	if _, err := ctaphidExchange(context.Background(), &scriptHIDDevice{}, cid, ctaphidCmdCBOR, make([]byte, 7610)); err == nil {
		t.Fatal("expected oversized request payload rejection")
	}
	oversizeResp := make([]byte, ctaphidPacketSize)
	binary.BigEndian.PutUint32(oversizeResp[0:4], cid)
	oversizeResp[4] = ctaphidCmdCBOR
	binary.BigEndian.PutUint16(oversizeResp[5:7], 7610)
	if _, err := ctaphidExchange(context.Background(), &scriptHIDDevice{reads: [][]byte{oversizeResp}}, cid, ctaphidCmdCBOR, []byte{0x04}); err == nil || !strings.Contains(err.Error(), "exceeds max length") {
		t.Fatalf("expected oversized response length rejection, got %v", err)
	}

	// 4. CTAPHID transport error frame (0xBF).
	errFrame := makeHIDFrame(cid, ctaphidCmdError, []byte{0x04})
	if _, err := ctaphidExchange(context.Background(), &scriptHIDDevice{reads: [][]byte{errFrame}}, cid, ctaphidCmdCBOR, []byte{0x04}); err == nil || !strings.Contains(err.Error(), "transport error") {
		t.Fatalf("expected CTAPHID transport error, got %v", err)
	}

	// 5. Abrupt EOF mid-continuation frame.
	eofContDev := &scriptHIDDevice{
		reads:   [][]byte{makeHIDFrame(cid, ctaphidCmdCBOR, payload)},
		readErr: io.EOF,
	}
	if _, err := ctaphidExchange(context.Background(), eofContDev, cid, ctaphidCmdCBOR, []byte{0x04}); !errors.Is(err, io.EOF) {
		t.Fatalf("expected io.EOF mid-continuation, got %v", err)
	}

	// 6. Canceled context sends CTAPHID_CANCEL and returns ErrUserCanceled.
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	cancelDev := &scriptHIDDevice{}
	if _, err := ctaphidExchange(cancelCtx, cancelDev, cid, ctaphidCmdCBOR, []byte{0x04}); !errors.Is(err, ErrUserCanceled) {
		t.Fatalf("expected ErrUserCanceled on canceled ctx, got %v", err)
	}
	if len(cancelDev.writes) < 2 || cancelDev.writes[len(cancelDev.writes)-1][4] != ctaphidCmdCancel {
		t.Fatal("expected CTAPHID_CANCEL packet to be sent on cancellation")
	}

	// 7. Invalid CTAPHID_INIT response (nonce mismatch & invalid CID 0 / broadcast).
	badNonce := &scriptHIDDevice{reads: [][]byte{makeHIDFrame(ctaphidBroadcast, ctaphidCmdInit, make([]byte, 17))}}
	if _, err := ctaphidInit(context.Background(), badNonce); err == nil {
		t.Fatal("expected CTAPHID_INIT nonce mismatch error")
	}
}

func TestCTAP2AdditionalProtocolAndCBORCoverage(t *testing.T) {
	// Protocol 1 PIN-only full roundtrip.
	dev1 := newFakeCTAP2Device(t, 1)
	dev1.pinOnly = true
	dev1.expectedPIN = "112233"
	prov1 := NewFIDO2Provider(fakeOpener{dev: dev1}).WithPINProvider(func(context.Context) (string, error) {
		return "112233", nil
	})
	rootKey, _ := crypto.RandomBytes(32)
	slot1, err := prov1.Enroll(context.Background(), "v-p1", 1, "P1 PIN", rootKey)
	if err != nil {
		t.Fatalf("proto 1 PIN-only Enroll: %v", err)
	}
	if got, err := prov1.Unlock(context.Background(), "v-p1", 1, *slot1, "Unlock"); err != nil || !bytes.Equal(got, rootKey) {
		t.Fatalf("proto 1 PIN-only Unlock failed: %v", err)
	}

	// Empty PIN and provider error stop immediately.
	if _, err := ctap2ObtainPinToken(context.Background(), dev1, 1, 2, func(context.Context) (string, error) {
		return "", nil
	}); err == nil {
		t.Fatal("expected empty PIN error")
	}
	provErr := errors.New("prompt canceled")
	if _, err := ctap2ObtainPinToken(context.Background(), dev1, 1, 2, func(context.Context) (string, error) {
		return "", provErr
	}); !errors.Is(err, provErr) {
		t.Fatalf("expected provider error %v, got %v", provErr, err)
	}

	// decryptCTAP2PinToken invalid lengths for Proto 1 & 2.
	encKey, _ := crypto.RandomBytes(32)
	if _, err := decryptCTAP2PinToken(encKey, make([]byte, 15), 1); err == nil {
		t.Fatal("expected proto 1 invalid pinToken length error")
	}
	if _, err := decryptCTAP2PinToken(encKey, make([]byte, 16), 2); err == nil {
		t.Fatal("expected proto 2 invalid pinToken length error")
	}

	// extractCredentialIDFromAuthData edge cases.
	if _, err := extractCredentialIDFromAuthData(make([]byte, 10)); err == nil {
		t.Fatal("expected short authData error")
	}
	noAT := make([]byte, 60)
	if _, err := extractCredentialIDFromAuthData(noAT); err == nil {
		t.Fatal("expected missing AT flag error")
	}
	badLen := make([]byte, 60)
	badLen[32] = 0x40
	badLen[53] = 0x00
	badLen[54] = 0xFF
	if _, err := extractCredentialIDFromAuthData(badLen); err == nil {
		t.Fatal("expected invalid credID len error")
	}

	// extractHMACSecretOutputFromAuthData with AT flag set (0x40 | 0x05 | 0x80 = 0xC5).
	pubCBOR, _ := cborEncode(ecdhPublicKeyToCOSE(dev1.authKey.PublicKey()))
	extCBOR, _ := cborEncode(map[any]any{"hmac-secret": bytes.Repeat([]byte{0xAA}, 32)})
	ad := make([]byte, 0, 55+4+len(pubCBOR)+len(extCBOR))
	ad = append(ad, make([]byte, 32)...)
	ad = append(ad, 0xC5, 0, 0, 0, 1)
	ad = append(ad, make([]byte, 16)...)
	ad = append(ad, 0, 4, 'c', 'r', 'e', 'd')
	ad = append(ad, pubCBOR...)
	ad = append(ad, extCBOR...)
	if out, err := extractHMACSecretOutputFromAuthData(ad); err != nil || len(out) != 32 {
		t.Fatalf("expected AT+ED assertion parsing to succeed, got len=%d err=%v", len(out), err)
	}

	// coseToECDHPublicKey invalid coordinates.
	if _, err := coseToECDHPublicKey(map[any]any{}); err == nil {
		t.Fatal("expected invalid COSE key error")
	}

	// CBOR coverage: uint64, int, 1/2/4/8-byte sizes, null/simple, depth overflow, oversized array/map, unsupported type.
	cborObj := map[any]any{
		int64(1):     int(42),
		int64(2):     uint64(1 << 40),
		int64(3):     uint64(0x123456),
		int64(4):     uint64(0x1234),
		int64(5):     uint64(0xAB),
		int64(6):     int64(-100000),
		"bool_true":  true,
		"bool_false": false,
	}
	raw, err := cborEncode(cborObj)
	if err != nil {
		t.Fatalf("cborEncode extended types: %v", err)
	}
	if _, err := cborDecode(raw); err != nil {
		t.Fatalf("cborDecode extended types: %v", err)
	}
	if _, err := cborEncode(struct{}{}); err == nil {
		t.Fatal("expected unsupported CBOR encode type error")
	}
	if _, err := cborDecode([]byte{0xF6}); err != nil { // null
		t.Fatalf("expected CBOR null decode ok, got %v", err)
	}
	if _, err := cborDecode([]byte{0xFE}); err == nil { // unsupported simple
		t.Fatal("expected unsupported simple value error")
	}
	if _, err := cborDecode([]byte{0x9A, 0x00, 0x00, 0x20, 0x00}); err == nil { // array len 8192
		t.Fatal("expected oversized CBOR array error")
	}
	if _, err := cborDecode([]byte{0xBA, 0x00, 0x00, 0x20, 0x00}); err == nil { // map len 8192
		t.Fatal("expected oversized CBOR map error")
	}
	if _, err := cborDecode([]byte{0xC0, 0x01}); err == nil { // unsupported major type 6 (tag)
		t.Fatal("expected unsupported major type error")
	}
	// Deeply nested arrays (>32).
	deep := append(bytes.Repeat([]byte{0x81}, 35), 0x00)
	if _, err := cborDecode(deep); err == nil {
		t.Fatal("expected CBOR nesting depth error")
	}
	// Truncated 1/2/4/8-byte integer args.
	for _, trunc := range [][]byte{{0x18}, {0x19, 0x01}, {0x1A, 0x01, 0x02}, {0x1B, 0x01, 0x02, 0x03}} {
		if _, err := cborDecode(trunc); err == nil {
			t.Fatalf("expected truncated CBOR arg error for %x", trunc)
		}
	}
}

type noCredCTAP2Device struct {
	fakeCTAP2Device
	closed bool
}

func (f *noCredCTAP2Device) Close() error {
	f.closed = true
	return nil
}

func (f *noCredCTAP2Device) WritePacket(_ context.Context, pkt []byte) error {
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
		f.rxNextSeq++
		rem := f.rxExpectedLen - len(f.rxBuf)
		take := min(rem, len(pkt)-5)
		f.rxBuf = append(f.rxBuf, pkt[5:5+take]...)
	}
	if len(f.rxBuf) == f.rxExpectedLen {
		if f.rxCmd == ctaphidCmdCBOR && len(f.rxBuf) > 0 && f.rxBuf[0] == ctap2CmdGetAssertion {
			f.enqueueResponse(f.rxCID, ctaphidCmdCBOR, []byte{ctap2StatusNoCredentials}, false)
			return nil
		}
		f.handleMessage(f.rxCID, f.rxCmd, f.rxBuf)
	}
	return nil
}

type multiFakeOpener struct {
	devs   []HIDDevice
	opened []bool
}

func (m *multiFakeOpener) Probe() (bool, string)               { return true, "multi fake" }
func (m *multiFakeOpener) Open(context.Context) (HIDDevice, error) { return m.devs[0], nil }
func (m *multiFakeOpener) Enumerate(context.Context) ([]func(context.Context) (HIDDevice, error), error) {
	m.opened = make([]bool, len(m.devs))
	fns := make([]func(context.Context) (HIDDevice, error), len(m.devs))
	for i := range m.devs {
		idx := i
		fns[i] = func(context.Context) (HIDDevice, error) {
			m.opened[idx] = true
			return m.devs[idx], nil
		}
	}
	return fns, nil
}

func TestFIDO2MultiDeviceUnlockFallback(t *testing.T) {
	ctx := context.Background()
	rootKey, err := crypto.RandomBytes(32)
	if err != nil {
		t.Fatal(err)
	}

	// Enroll on device 2.
	dev2 := newFakeCTAP2Device(t, 2)
	slot, err := NewFIDO2Provider(fakeOpener{dev: dev2}).Enroll(ctx, "v-multi", 1, "Backup Key", rootKey)
	if err != nil {
		t.Fatalf("Enroll on dev2 failed: %v", err)
	}

	// Device 1 returns CTAP2_ERR_NO_CREDENTIALS -> Unlock must close device 1 and succeed on device 2!
	base1 := newFakeCTAP2Device(t, 2)
	dev1 := &noCredCTAP2Device{fakeCTAP2Device: *base1}
	opener := &multiFakeOpener{devs: []HIDDevice{dev1, dev2}}
	prov := NewFIDO2Provider(opener)
	got, err := prov.Unlock(ctx, "v-multi", 1, *slot, "Unlock")
	if err != nil || !bytes.Equal(got, rootKey) {
		t.Fatalf("CODEX-B-08 expected multi-device unlock to succeed on dev2, got err=%v", err)
	}
	if !dev1.closed || !opener.opened[0] || !opener.opened[1] {
		t.Fatalf("CODEX-B-08 expected dev1 opened+closed and dev2 opened, got closed=%v opened=%v", dev1.closed, opener.opened)
	}

	// User cancellation on device 1 MUST abort immediately without opening device 2!
	cancelDev1 := newFakeCTAP2Device(t, 2)
	cancelDev1.denyNext = true
	cancelOpener := &multiFakeOpener{devs: []HIDDevice{cancelDev1, dev2}}
	if _, err := NewFIDO2Provider(cancelOpener).Unlock(ctx, "v-multi", 1, *slot, "Unlock"); !errors.Is(err, ErrUserCanceled) {
		t.Fatalf("CODEX-B-08 expected immediate ErrUserCanceled, got %v", err)
	}
	if cancelOpener.opened[1] {
		t.Fatal("CODEX-B-08 must NOT continue to device 2 after ErrUserCanceled")
	}

	// Both devices returning CTAP2_ERR_NO_CREDENTIALS surfaces errCTAP2NoCredentials.
	baseA := newFakeCTAP2Device(t, 2)
	baseB := newFakeCTAP2Device(t, 2)
	noneOpener := &multiFakeOpener{devs: []HIDDevice{
		&noCredCTAP2Device{fakeCTAP2Device: *baseA},
		&noCredCTAP2Device{fakeCTAP2Device: *baseB},
	}}
	if _, err := NewFIDO2Provider(noneOpener).Unlock(ctx, "v-multi", 1, *slot, "Unlock"); !errors.Is(err, errCTAP2NoCredentials) {
		t.Fatalf("CODEX-B-08 expected errCTAP2NoCredentials when no key matches, got %v", err)
	}
}

type pinBlockedCTAP2Device struct {
	fakeCTAP2Device
	closed bool
}

func (d *pinBlockedCTAP2Device) WritePacket(_ context.Context, pkt []byte) error {
	cid := binary.BigEndian.Uint32(pkt[0:4])
	if pkt[4] == ctaphidCmdInit {
		nonce := pkt[7:15]
		var resp [17]byte
		copy(resp[:8], nonce)
		binary.BigEndian.PutUint32(resp[8:12], d.allocatedCID)
		d.enqueueResponse(cid, ctaphidCmdInit, resp[:], false)
		return nil
	}
	d.enqueueResponse(cid, ctaphidCmdCBOR, []byte{ctap2StatusPINBlocked}, false)
	return nil
}

func (d *pinBlockedCTAP2Device) Close() error {
	d.closed = true
	return nil
}

func TestS1P210FIDO2MultiDeviceCapabilityFallbackAndPINBlockedAbort(t *testing.T) {
	ctx := context.Background()
	rootKey, err := crypto.RandomBytes(32)
	if err != nil {
		t.Fatal(err)
	}

	noHMACInfo, _ := cborEncode(map[any]any{
		int64(1): []any{"FIDO_2_0"},
		int64(2): []any{"credProtect"},
		int64(4): map[any]any{"uv": true},
	})
	noHMACPayload := append([]byte{ctap2StatusOK}, noHMACInfo...)

	// 1. Multi-device Enroll skips device 1 (missing hmac-secret) and succeeds on device 2!
	validEnrollDev := newFakeCTAP2Device(t, 2)
	enrollOpener := &multiFakeOpener{devs: []HIDDevice{
		&noHMACDevice{infoPayload: noHMACPayload},
		validEnrollDev,
	}}
	slot, err := NewFIDO2Provider(enrollOpener).Enroll(ctx, "v-cap", 1, "Fallback Key", rootKey)
	if err != nil {
		t.Fatalf("expected multi-device Enroll fallback to succeed on dev2, got %v", err)
	}
	if !enrollOpener.opened[0] || !enrollOpener.opened[1] {
		t.Fatalf("expected both devices tried during Enroll fallback, got opened=%v", enrollOpener.opened)
	}

	// 2. Multi-device Unlock skips device 1 (missing hmac-secret) and succeeds on device 2!
	unlockOpener := &multiFakeOpener{devs: []HIDDevice{
		&noHMACDevice{infoPayload: noHMACPayload},
		validEnrollDev,
	}}
	got, err := NewFIDO2Provider(unlockOpener).Unlock(ctx, "v-cap", 1, *slot, "Unlock")
	if err != nil || !bytes.Equal(got, rootKey) {
		t.Fatalf("expected multi-device Unlock fallback to succeed on dev2, got err=%v", err)
	}
	if !unlockOpener.opened[0] || !unlockOpener.opened[1] {
		t.Fatalf("expected both devices tried during Unlock fallback, got opened=%v", unlockOpener.opened)
	}

	// 3. PIN-blocked error on device 1 MUST abort immediately without opening device 2!
	blockedDev := &pinBlockedCTAP2Device{fakeCTAP2Device: *newFakeCTAP2Device(t, 2)}
	blockedOpener := &multiFakeOpener{devs: []HIDDevice{blockedDev, validEnrollDev}}
	if _, err := NewFIDO2Provider(blockedOpener).Unlock(ctx, "v-cap", 1, *slot, "Unlock"); !errors.Is(err, errCTAP2PINBlocked) {
		t.Fatalf("expected immediate errCTAP2PINBlocked abort, got %v", err)
	}
	if blockedOpener.opened[1] {
		t.Fatal("must NOT continue to device 2 after errCTAP2PINBlocked")
	}
}
