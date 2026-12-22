package pgp

import (
	"bytes"
	"crypto"
	_ "crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	pgperrors "github.com/ProtonMail/go-crypto/openpgp/errors"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/web-casa/mygo-gpg/internal/fsutil"
)

const maxSignatureBytes = 1 << 20 // 1 MiB

// IsStrongSignatureHash enforces a modern digest allowlist (SHA-256/384/512 and SHA3-256/512),
// rejecting MD5, SHA-1, RIPEMD-160, and SHA-224.
func IsStrongSignatureHash(h crypto.Hash) bool {
	switch h {
	case crypto.SHA256, crypto.SHA384, crypto.SHA512, crypto.SHA3_256, crypto.SHA3_512:
		return true
	default:
		return false
	}
}

type VerifySignatureResult struct {
	Valid             bool      `json:"valid"`
	Status            string    `json:"status"` // OK, NOKEY, REVOKED, EXPIRED, FAILED
	SignerFingerprint string    `json:"signer_fingerprint,omitempty"`
	SignerKeyID       string    `json:"signer_key_id,omitempty"`
	SignerUID         string    `json:"signer_uid,omitempty"`
	SignedAt          time.Time `json:"signed_at,omitempty"`
	Error             string    `json:"error,omitempty"`
}

type VerifyCleartextResult struct {
	VerifySignatureResult
	Plaintext           string `json:"plaintext,omitempty"`
	UnverifiedPlaintext string `json:"unverified_plaintext,omitempty"`
}

func signingPacketConfig(signerPub *packet.PublicKey, now time.Time) *packet.Config {
	nonDet := false
	isV6 := signerPub != nil && signerPub.Version == 6
	return &packet.Config{
		DefaultHash:                         PreferredSignatureHash(signerPub),
		V6Keys:                              isV6,
		Time:                                func() time.Time { return now },
		NonDeterministicSignaturesViaNotation: &nonDet, // Maximize compatibility with gpgv / apt / rpm verifiers.
	}
}

// SignDetached produces an ASCII-armored or binary OpenPGP v4 or v6 detached signature over src.
// Per RFC 9580 §6.1, armored v6 signatures omit the legacy CRC-24 checksum line.
func SignDetached(src io.Reader, signerKey *packet.PrivateKey, armored bool) ([]byte, error) {
	if signerKey == nil {
		return nil, errors.New("signing private key is required")
	}
	if signerKey.Encrypted {
		return nil, errors.New("signing private key is locked")
	}
	now := time.Now().UTC().Truncate(time.Second)
	isV6 := signerKey.Version == 6
	hashAlgo := PreferredSignatureHash(&signerKey.PublicKey)
	cfg := signingPacketConfig(&signerKey.PublicKey, now)

	sig := &packet.Signature{
		Version:           signerKey.Version,
		SigType:           packet.SigTypeBinary,
		PubKeyAlgo:        signerKey.PubKeyAlgo,
		Hash:              hashAlgo,
		CreationTime:      now,
		IssuerKeyVersion:  uint8(signerKey.Version),
		IssuerFingerprint: signerKey.Fingerprint,
	}
	if !isV6 {
		sig.IssuerKeyId = &signerKey.KeyId
	}
	h, err := sig.PrepareSign(cfg)
	if err != nil {
		return nil, fmt.Errorf("prepare detached signature: %w", err)
	}
	if _, err := io.Copy(h, src); err != nil {
		return nil, err
	}
	if err := sig.Sign(h, signerKey, cfg); err != nil {
		return nil, fmt.Errorf("create detached signature: %w", err)
	}
	var out bytes.Buffer
	if armored {
		w, err := armor.EncodeWithChecksumOption(&out, openpgp.SignatureType, nil, !isV6)
		if err != nil {
			return nil, err
		}
		if err := sig.Serialize(w); err != nil {
			_ = w.Close()
			return nil, err
		}
		if err := w.Close(); err != nil {
			return nil, err
		}
		out.WriteByte('\n')
		return out.Bytes(), nil
	}
	if err := sig.Serialize(&out); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// VerifyDetached validates an armored or binary detached OpenPGP signature against keyring.
func VerifyDetached(signed, signature io.Reader, keyring openpgp.EntityList) (*VerifySignatureResult, error) {
	sigBytes, err := fsutil.ReadAllLimited(signature, maxSignatureBytes)
	if err != nil {
		return nil, err
	}
	sigReader := bytes.NewReader(sigBytes)
	var sig *packet.Signature
	var signer *openpgp.Entity
	if bytes.Contains(sigBytes, []byte("-----BEGIN PGP SIGNATURE-----")) {
		block, err := armor.Decode(sigReader)
		if err != nil {
			return &VerifySignatureResult{Status: "FAILED", Error: "invalid armored signature: " + err.Error()}, nil
		}
		sig, signer, err = openpgp.VerifyDetachedSignature(keyring, signed, block.Body, &packet.Config{})
		return classifySigVerify(sig, signer, err, sigBytes), nil
	}
	sig, signer, err = openpgp.VerifyDetachedSignature(keyring, signed, sigReader, &packet.Config{})
	return classifySigVerify(sig, signer, err, sigBytes), nil
}

// SignCleartext generates a standards-compliant cleartext-signed document.
// For OpenPGP v4 keys it emits a Hash header and CRC-24 footer for universal gpgv/apt
// compatibility. For OpenPGP v6 keys (RFC 9580 §6.1 / §6.2.2.3) it omits both the Hash
// header line and the legacy CRC-24 armor checksum.
func SignCleartext(plaintext []byte, signerKey *packet.PrivateKey) ([]byte, error) {
	if signerKey == nil {
		return nil, errors.New("signing private key is required")
	}
	if signerKey.Encrypted {
		return nil, errors.New("signing private key is locked")
	}
	now := time.Now().UTC().Truncate(time.Second)
	isV6 := signerKey.Version == 6
	hashAlgo := PreferredSignatureHash(&signerKey.PublicKey)
	cfg := signingPacketConfig(&signerKey.PublicKey, now)

	sig := &packet.Signature{
		Version:           signerKey.Version,
		SigType:           packet.SigTypeText,
		PubKeyAlgo:        signerKey.PubKeyAlgo,
		Hash:              hashAlgo,
		CreationTime:      now,
		IssuerKeyVersion:  uint8(signerKey.Version),
		IssuerFingerprint: signerKey.Fingerprint,
	}
	if !isV6 {
		sig.IssuerKeyId = &signerKey.KeyId
	}
	h, err := sig.PrepareSign(cfg)
	if err != nil {
		return nil, fmt.Errorf("prepare cleartext signature: %w", err)
	}

	// RFC 4880 Section 7.1 / RFC 9580 Section 7.1 canonicalization:
	// - Normalize CRLF -> LF, split into lines.
	// - Hash each line trimmed of trailing SP/TAB, separated by CRLF (no CRLF after final line).
	// - Output dash-escaped lines followed by a single LF separator before the armor header.
	normalized := bytes.ReplaceAll(plaintext, []byte("\r\n"), []byte("\n"))
	lines := bytes.Split(normalized, []byte("\n"))

	var out bytes.Buffer
	out.WriteString("-----BEGIN PGP SIGNED MESSAGE-----\n")
	if !isV6 {
		fmt.Fprintf(&out, "Hash: %s\n", strings.ReplaceAll(hashAlgo.String(), "-", ""))
	}
	out.WriteByte('\n')

	for i, line := range lines {
		if i > 0 {
			_, _ = h.Write([]byte("\r\n"))
		}
		trimmed := bytes.TrimRight(line, " \t")
		_, _ = h.Write(trimmed)

		if bytes.HasPrefix(line, []byte("-")) {
			out.WriteString("- ")
		}
		out.Write(line)
		out.WriteByte('\n')
	}

	if err := sig.Sign(h, signerKey, cfg); err != nil {
		return nil, fmt.Errorf("create cleartext signature: %w", err)
	}

	w, err := armor.EncodeWithChecksumOption(&out, openpgp.SignatureType, nil, !isV6)
	if err != nil {
		return nil, err
	}
	if err := sig.Serialize(w); err != nil {
		_ = w.Close()
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	out.WriteByte('\n')
	return out.Bytes(), nil
}

// VerifyCleartext decodes and verifies an OpenPGP cleartext-signed message (such as APT InRelease).
// Rejects arbitrary unsigned prefixes before the BEGIN header, disallowed cleartext headers, and
// trailing data after END. Per RFC 9580 §6.2.2.3, valid Hash header values are not required to
// match the signature packet's cryptographic hash algorithm.
func VerifyCleartext(signed []byte, keyring openpgp.EntityList) (*VerifyCleartextResult, error) {
	trimmedStart := bytes.TrimLeft(signed, "\r\n")
	if !bytes.HasPrefix(trimmedStart, []byte("-----BEGIN PGP SIGNED MESSAGE-----")) {
		return &VerifyCleartextResult{
			VerifySignatureResult: VerifySignatureResult{
				Status: "FAILED",
				Error:  "unexpected unsigned prefix before PGP cleartext header",
			},
		}, nil
	}
	block, rest := clearsign.Decode(trimmedStart)
	if block == nil {
		return &VerifyCleartextResult{
			VerifySignatureResult: VerifySignatureResult{
				Status: "FAILED",
				Error:  "no valid PGP clearsigned block found",
			},
		}, nil
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return &VerifyCleartextResult{
			VerifySignatureResult: VerifySignatureResult{
				Status: "FAILED",
				Error:  "unexpected trailing data after PGP cleartext signature block",
			},
		}, nil
	}
	sig, signer, err := openpgp.VerifyDetachedSignature(keyring, bytes.NewReader(block.Bytes), block.ArmoredSignature.Body, &packet.Config{})
	vr := classifySigVerify(sig, signer, err, nil)
	res := &VerifyCleartextResult{
		VerifySignatureResult: *vr,
	}
	if vr.Valid {
		res.Plaintext = string(block.Plaintext)
	} else {
		res.UnverifiedPlaintext = string(block.Plaintext)
	}
	return res, nil
}

func classifySigVerify(sig *packet.Signature, signer *openpgp.Entity, err error, rawSig []byte) *VerifySignatureResult {
	res := &VerifySignatureResult{}
	if sig != nil {
		res.SignedAt = sig.CreationTime.UTC()
		if sig.IssuerKeyId != nil {
			res.SignerKeyID = strings.ToUpper(fmt.Sprintf("%016X", *sig.IssuerKeyId))
		}
		if len(sig.IssuerFingerprint) > 0 {
			res.SignerFingerprint = strings.ToUpper(fmt.Sprintf("%X", sig.IssuerFingerprint))
		}
	} else if len(rawSig) > 0 {
		if kid, fpr := extractSignatureIssuer(rawSig); kid != "" || fpr != "" {
			res.SignerKeyID = kid
			res.SignerFingerprint = fpr
		}
	}

	if err != nil {
		msg := err.Error()
		lower := strings.ToLower(msg)
		if errors.Is(err, pgperrors.ErrUnknownIssuer) || strings.Contains(lower, "unknown entity") || strings.Contains(lower, "unknown issuer") {
			res.Status = "NOKEY"
			res.Error = msg
			return res
		}
		if errors.Is(err, pgperrors.ErrKeyRevoked) || strings.Contains(lower, "revoked") {
			res.Status = "REVOKED"
			res.Error = msg
			return res
		}
		if errors.Is(err, pgperrors.ErrSignatureExpired) || errors.Is(err, pgperrors.ErrKeyExpired) || strings.Contains(lower, "expired") {
			res.Status = "EXPIRED"
			res.Error = msg
			return res
		}
		res.Status = "FAILED"
		res.Error = msg
		return res
	}
	if sig != nil && !IsStrongSignatureHash(sig.Hash) {
		res.Status = "FAILED"
		res.Error = fmt.Sprintf("weak or disallowed signature hash algorithm: %s", sig.Hash)
		return res
	}
	if signer == nil {
		res.Status = "NOKEY"
		res.Error = "unknown signing key"
		return res
	}
	if issuerSubpacketsConflict(sig, signer) {
		res.Status = "FAILED"
		res.Error = "signature issuer fingerprint conflicts with issuer key ID"
		return res
	}

	now := time.Now().UTC()
	res.SignerFingerprint = FingerprintHex(signer.PrimaryKey)
	res.SignerKeyID = KeyIDHex(signer.PrimaryKey)
	if id := signer.PrimaryIdentity(); id != nil {
		res.SignerUID = SanitizeUIDDisplay(id.Name)
	}
	var signingPub *packet.PublicKey
	if sig != nil {
		if sk := matchSigningSubkey(sig, signer, nil); sk != nil {
			signingPub = sk.PublicKey
			res.SignerFingerprint = FingerprintHex(sk.PublicKey)
			res.SignerKeyID = KeyIDHex(sk.PublicKey)
		} else if sig.IssuerKeyId != nil {
			signingPub = findEntityKeyByKeyID(signer, *sig.IssuerKeyId)
		} else if len(sig.IssuerFingerprint) > 0 {
			signingPub = findEntityKeyByFingerprint(signer, sig.IssuerFingerprint)
		}
	}
	if signingPub == nil {
		signingPub = signer.PrimaryKey
	}
	if status, reason := validateSignatureSemantics(sig, signer, signingPub, now); status != "OK" {
		res.Status = status
		res.Error = reason
		return res
	}
	res.Valid = true
	res.Status = "OK"
	return res
}

func findEntityKeyByFingerprint(signer *openpgp.Entity, fpr []byte) *packet.PublicKey {
	if signer == nil || len(fpr) == 0 {
		return nil
	}
	if signer.PrimaryKey != nil && bytes.Equal(signer.PrimaryKey.Fingerprint, fpr) {
		return signer.PrimaryKey
	}
	for i := range signer.Subkeys {
		if signer.Subkeys[i].PublicKey != nil && bytes.Equal(signer.Subkeys[i].PublicKey.Fingerprint, fpr) {
			return signer.Subkeys[i].PublicKey
		}
	}
	return nil
}

func findEntityKeyByKeyID(signer *openpgp.Entity, keyID uint64) *packet.PublicKey {
	if signer == nil {
		return nil
	}
	if signer.PrimaryKey != nil && signer.PrimaryKey.KeyId == keyID {
		return signer.PrimaryKey
	}
	for i := range signer.Subkeys {
		if signer.Subkeys[i].PublicKey != nil && signer.Subkeys[i].PublicKey.KeyId == keyID {
			return signer.Subkeys[i].PublicKey
		}
	}
	return nil
}

func issuerSubpacketsConflict(sig *packet.Signature, signer *openpgp.Entity) bool {
	if sig == nil || sig.IssuerKeyId == nil || len(sig.IssuerFingerprint) == 0 {
		return false
	}
	switch len(sig.IssuerFingerprint) {
	case 20:
		if binary.BigEndian.Uint64(sig.IssuerFingerprint[12:20]) != *sig.IssuerKeyId {
			return true
		}
	case 32:
		if binary.BigEndian.Uint64(sig.IssuerFingerprint[0:8]) != *sig.IssuerKeyId {
			return true
		}
	}
	if signer != nil {
		fprKey := findEntityKeyByFingerprint(signer, sig.IssuerFingerprint)
		kidKey := findEntityKeyByKeyID(signer, *sig.IssuerKeyId)
		if fprKey != nil && fprKey.KeyId != *sig.IssuerKeyId {
			return true
		}
		if kidKey != nil && !bytes.Equal(kidKey.Fingerprint, sig.IssuerFingerprint) {
			return true
		}
		if fprKey != kidKey {
			return true
		}
	}
	return false
}

func matchSigningSubkey(sig *packet.Signature, signer *openpgp.Entity, signingPub *packet.PublicKey) *openpgp.Subkey {
	if signer == nil {
		return nil
	}
	for i := range signer.Subkeys {
		sk := &signer.Subkeys[i]
		if signingPub != nil && len(signingPub.Fingerprint) > 0 {
			if bytes.Equal(sk.PublicKey.Fingerprint, signingPub.Fingerprint) {
				return sk
			}
			continue
		}
		if sig != nil {
			if len(sig.IssuerFingerprint) > 0 && sig.IssuerKeyId != nil {
				if bytes.Equal(sk.PublicKey.Fingerprint, sig.IssuerFingerprint) && sk.PublicKey.KeyId == *sig.IssuerKeyId {
					return sk
				}
			} else if len(sig.IssuerFingerprint) > 0 {
				if bytes.Equal(sk.PublicKey.Fingerprint, sig.IssuerFingerprint) {
					return sk
				}
			} else if sig.IssuerKeyId != nil && sk.PublicKey.KeyId == *sig.IssuerKeyId {
				return sk
			}
		}
	}
	return nil
}

// ValidatePublicKeyPolicy enforces the unified OpenPGP public key algorithm and minimum
// strength policy across verification paths, rejecting weak/deprecated algorithms while
// allowing modern RFC 9580 and PQC algorithms supported by ProtonMail/go-crypto.
func ValidatePublicKeyPolicy(pk *packet.PublicKey) error {
	if pk == nil {
		return errors.New("public key is nil")
	}
	switch pk.PubKeyAlgo {
	case packet.PubKeyAlgoDSA:
		return errors.New("disallowed weak/deprecated public key algorithm: DSA")
	case packet.PubKeyAlgoElGamal:
		return errors.New("disallowed weak/deprecated public key algorithm: ElGamal")
	case packet.PubKeyAlgoRSA, packet.PubKeyAlgoRSASignOnly, packet.PubKeyAlgoRSAEncryptOnly:
		bits, err := pk.BitLength()
		if err != nil {
			return fmt.Errorf("unable to determine RSA key length: %w", err)
		}
		if bits < 2048 {
			return fmt.Errorf("RSA key length %d bits is below minimum policy of 2048 bits", bits)
		}
		return nil
	case packet.PubKeyAlgoECDSA:
		bits, err := pk.BitLength()
		if err != nil {
			return fmt.Errorf("unable to determine ECDSA key length: %w", err)
		}
		if bits < 256 {
			return fmt.Errorf("ECDSA key length %d bits is below minimum policy of 256 bits", bits)
		}
		return nil
	case packet.PubKeyAlgoECDH:
		if pk.PublicKey == nil {
			return errors.New("ECDH public key material is missing")
		}
		curve, err := pk.Curve()
		if err != nil {
			return fmt.Errorf("unable to determine ECDH curve: %w", err)
		}
		switch curve {
		case packet.Curve25519, packet.Curve448,
			packet.CurveNistP256, packet.CurveNistP384, packet.CurveNistP521,
			packet.CurveSecP256k1,
			packet.CurveBrainpoolP256, packet.CurveBrainpoolP384, packet.CurveBrainpoolP512:
		default:
			return fmt.Errorf("unsupported or disallowed ECDH curve: %s", curve)
		}
		bits, err := pk.BitLength()
		if err != nil {
			return fmt.Errorf("unable to determine ECDH key length: %w", err)
		}
		if bits < 256 {
			return fmt.Errorf("ECDH key length %d bits is below minimum policy of 256 bits", bits)
		}
		return nil
	case packet.PubKeyAlgoEdDSA,
		packet.PubKeyAlgoEd25519, packet.PubKeyAlgoEd448,
		packet.PubKeyAlgoX25519, packet.PubKeyAlgoX448,
		packet.PubKeyAlgoMldsa65Ed25519, packet.PubKeyAlgoMldsa87Ed448,
		packet.PubKeyAlgoMlkem768X25519, packet.PubKeyAlgoMlkem1024X448,
		packet.PubKeyAlgoSlhdsaShake128s, packet.PubKeyAlgoSlhdsaShake128f, packet.PubKeyAlgoSlhdsaShake256s:
		return nil
	default:
		return fmt.Errorf("unsupported or disallowed public key algorithm: %s", AlgoName(pk.PubKeyAlgo))
	}
}

// validateSignatureSemantics checks signature expiration, primary key/identity revocation and expiry,
// public key algorithm/strength policy, and signing subkey revocation, expiry, binding-signature expiry,
// and signing capability flag.
func validateSignatureSemantics(sig *packet.Signature, signer *openpgp.Entity, signingPub *packet.PublicKey, now time.Time) (status, reason string) {
	if sig != nil && sig.SigExpired(now) {
		return "EXPIRED", "signature has expired"
	}
	if signer == nil {
		return "NOKEY", "unknown signing key"
	}
	if issuerSubpacketsConflict(sig, signer) {
		return "FAILED", "signature issuer fingerprint conflicts with issuer key ID"
	}
	if err := ValidatePublicKeyPolicy(signer.PrimaryKey); err != nil {
		return "FAILED", "signing primary key rejected by algorithm policy: " + err.Error()
	}
	if signer.Revoked(now) {
		return "REVOKED", "signing primary key is revoked"
	}
	if primaryID := signer.PrimaryIdentity(); primaryID != nil && primaryID.Revoked(now) {
		return "REVOKED", "signing primary identity is revoked"
	}
	if primaryExpired(signer, now) {
		return "EXPIRED", "signing primary key is expired"
	}
	if sk := matchSigningSubkey(sig, signer, signingPub); sk != nil {
		if sk.Revoked(now) {
			return "REVOKED", "signing subkey is revoked"
		}
		if subkeyExpired(*sk, now) {
			return "EXPIRED", "signing subkey is expired"
		}
		if sk.Sig == nil || sk.Sig.SigExpired(now) {
			return "EXPIRED", "signing subkey binding signature has expired"
		}
		if !IsStrongSignatureHash(sk.Sig.Hash) {
			return "FAILED", fmt.Sprintf("signing subkey binding signature uses weak or disallowed hash: %s", sk.Sig.Hash)
		}
		if sk.Sig.FlagsValid && !sk.Sig.FlagSign {
			return "FAILED", "signing subkey does not have signing capability"
		}
		if err := ValidatePublicKeyPolicy(sk.PublicKey); err != nil {
			return "FAILED", "signing subkey rejected by algorithm policy: " + err.Error()
		}
		return "OK", ""
	}
	if signingPub != nil && signingPub != signer.PrimaryKey {
		if err := ValidatePublicKeyPolicy(signingPub); err != nil {
			return "FAILED", "signing key rejected by algorithm policy: " + err.Error()
		}
	}
	if selfSig, _ := signer.PrimarySelfSignature(); selfSig != nil && selfSig.FlagsValid && !selfSig.FlagSign {
		return "FAILED", "signing primary key does not have signing capability"
	}
	return "OK", ""
}

func extractSignatureIssuer(rawSig []byte) (keyID, fpr string) {
	var r io.Reader = bytes.NewReader(rawSig)
	if bytes.Contains(rawSig, []byte("-----BEGIN PGP SIGNATURE-----")) {
		block, err := armor.Decode(r)
		if err != nil {
			return "", ""
		}
		r = block.Body
	}
	pr := packet.NewReader(r)
	pkt, err := pr.Next()
	if err != nil {
		return "", ""
	}
	sig, ok := pkt.(*packet.Signature)
	if !ok {
		return "", ""
	}
	if sig.IssuerKeyId != nil {
		keyID = strings.ToUpper(fmt.Sprintf("%016X", *sig.IssuerKeyId))
	}
	if len(sig.IssuerFingerprint) > 0 {
		fpr = strings.ToUpper(fmt.Sprintf("%X", sig.IssuerFingerprint))
	}
	return keyID, fpr
}
