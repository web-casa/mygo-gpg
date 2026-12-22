package rpm

import (
	"bytes"
	"context"
	"crypto"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/web-casa/mygo-gpg/internal/fsutil"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/platform"
)

const (
	rpmLeadSize    = 96
	rpmHeaderMagic = uint32(0x8eade801)
	rpmMaxTags     = 0xffff
	rpmMaxHdrBytes = 64 << 20 // 64 MiB max header size

	// RPM tag data types
	rpmTypeNull        int32 = 0
	rpmTypeChar        int32 = 1
	rpmTypeInt8        int32 = 2
	rpmTypeInt16       int32 = 3
	rpmTypeInt32       int32 = 4
	rpmTypeInt64       int32 = 5
	rpmTypeString      int32 = 6
	rpmTypeBin         int32 = 7
	rpmTypeStringArray int32 = 8
	rpmTypeI18NString  int32 = 9

	// Region tags
	rpmTagHeaderSignatures = 62
	rpmTagHeaderImmutable  = 63
	rpmTagHeaderRegions    = 64

	// Signature header tags (raw tag numbers in signature header)
	sigTagDSA             = 267 // DSA / ECDSA / EdDSA header-only signature
	sigTagRSA             = 268 // RSA header-only signature
	sigTagSHA1            = 269 // SHA-1 hex digest of main header
	sigTagLongSize        = 270 // uint64 header + compressed payload size
	sigTagLongArchiveSize = 271 // uint64 uncompressed payload size
	sigTagSHA256          = 273 // SHA-256 hex digest of main header
	sigTagOpenPGP         = 278 // RPM v6 STRING_ARRAY of base64-encoded OpenPGP header signature packets
	sigTagSHA3_256        = 279 // RPM v6 SHA3-256 hex digest of main header
	sigTagSize            = 1000
	sigTagPGP             = 1002 // RSA header+payload signature
	sigTagMD5             = 1004 // MD5 raw 16 bytes of header+payload
	sigTagGPG             = 1005 // DSA / ECDSA / EdDSA header+payload signature
	sigTagPayloadSize     = 1007
	sigTagReservedSpace   = 1008

	// Main header tags
	mainTagName              = 1000
	mainTagVersion           = 1001
	mainTagRelease           = 1002
	mainTagArch              = 1022
	mainTagPayloadDigest     = 5092 // RPM v4 PAYLOADDIGEST / RPM v6 PAYLOADSHA256
	mainTagPayloadDigestAlgo = 5093 // RPM v4 PAYLOADDIGESTALGO (obsolete in RPM v6)
	mainTagPayloadSHA512     = 5121 // RPM v6 PAYLOADSHA512
	mainTagPayloadSHA3_256   = 5123 // RPM v6 PAYLOADSHA3_256

	// RPM PGP hash algo IDs (RFC 4880)
	rpmHashMD5    = 1
	rpmHashSHA1   = 2
	rpmHashSHA256 = 8
	rpmHashSHA384 = 9
	rpmHashSHA512 = 10
	rpmHashSHA224 = 11
)

var rpmLeadMagic = [4]byte{0xed, 0xab, 0xee, 0xdb}

var rpmTypeAlign = map[int32]int{
	rpmTypeInt16: 2,
	rpmTypeInt32: 4,
	rpmTypeInt64: 8,
}

var rpmTypeSize = map[int32]int{
	rpmTypeNull:  0,
	rpmTypeChar:  1,
	rpmTypeInt8:  1,
	rpmTypeInt16: 2,
	rpmTypeInt32: 4,
	rpmTypeInt64: 8,
	rpmTypeBin:   1,
}

type headerIntro struct {
	Magic    uint32
	Reserved uint32
	Entries  uint32
	Size     uint32
}

type headerIndexEntry struct {
	Tag      int32
	DataType int32
	Offset   int32
	Count    int32
}

type headerEntry struct {
	DataType int32
	Count    int32
	Contents []byte
}

type parsedHeader struct {
	Entries map[int]headerEntry
	Raw     []byte // Exact raw bytes as read from disk (including trailing 8-byte padding if signature header)
}

type PackageInfo struct {
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
	Release string `json:"release,omitempty"`
	Arch    string `json:"arch,omitempty"`
}

type SignatureDetail struct {
	Tag               string    `json:"tag"`      // RSA, DSA, PGP, GPG
	Coverage          string    `json:"coverage"` // header, header+payload
	Algorithm         string    `json:"algorithm,omitempty"`
	HashAlgorithm     string    `json:"hash_algorithm,omitempty"`
	Status            string    `json:"status"` // OK, NOKEY, REVOKED, EXPIRED, FAILED
	SignerKeyID       string    `json:"signer_key_id,omitempty"`
	SignerFingerprint string    `json:"signer_fingerprint,omitempty"`
	SignerUID         string    `json:"signer_uid,omitempty"`
	SignedAt          time.Time `json:"signed_at,omitempty"`
	Error             string    `json:"error,omitempty"`
}

type DigestChecks struct {
	HeaderSHA256  string `json:"header_sha256,omitempty"`  // OK, FAILED, ABSENT
	HeaderSHA1    string `json:"header_sha1,omitempty"`    // OK, FAILED, ABSENT
	PayloadDigest string `json:"payload_digest,omitempty"` // OK, FAILED, ABSENT
	LegacyMD5     string `json:"legacy_md5,omitempty"`     // OK, FAILED, ABSENT
}

type VerifyResult struct {
	File          string            `json:"file"`
	Supported     bool              `json:"supported"`
	OverallStatus string            `json:"overall_status"` // OK, UNSIGNED, NOKEY, REVOKED, EXPIRED, FAILED, UNSUPPORTED
	Package       PackageInfo       `json:"package"`
	Digests       DigestChecks      `json:"digests"`
	Signatures    []SignatureDetail `json:"signatures,omitempty"`
	Error         string            `json:"error,omitempty"`
}

type SignResult struct {
	File              string      `json:"file"`
	OutputFile        string      `json:"output_file"`
	Package           PackageInfo `json:"package"`
	HeaderSigTag      string      `json:"header_sig_tag"`
	PayloadSigTag     string      `json:"payload_sig_tag"`
	SignerKeyID       string      `json:"signer_key_id"`
	SignerFingerprint string      `json:"signer_fingerprint"`
	SignedAt          time.Time   `json:"signed_at"`
}

// SignOptions configures RPM package and repomd signing behavior.
type SignOptions struct {
	// AllowV6Experimental permits experimental OpenPGP v6 / post-quantum signing into
	// RPMSIGTAG_OPENPGP (tag 278) when the RPM carries a strong PAYLOADDIGEST.
	AllowV6Experimental bool
	// OutputMode overrides the output RPM file permissions when non-zero (e.g. when
	// signing from a 0600 temporary snapshot). When zero, the source file mode is preserved.
	OutputMode os.FileMode
}

// SignFile signs an RPM v4 or v6 package in pure Go, preserving the original Lead, Main Header bytes,
// and Compressed Payload bytes verbatim. For RPM v3/v4 (lead major 3), it writes RSA+PGP or DSA+GPG
// tags; for RPM v6 (lead major 4), it writes RPMSIGTAG_OPENPGP (tag 278) header signatures.
// OpenPGP v6 / post-quantum keys are rejected by default; use SignFileWithOptions to opt in.
func SignFile(ctx context.Context, inputPath, outputPath string, signerKey *packet.PrivateKey) (*SignResult, error) {
	return SignFileWithOptions(ctx, inputPath, outputPath, signerKey, SignOptions{})
}

// SignFileWithOptions signs an RPM v4 or v6 package with explicit options.
func SignFileWithOptions(ctx context.Context, inputPath, outputPath string, signerKey *packet.PrivateKey, opts SignOptions) (*SignResult, error) {
	if signerKey == nil {
		return nil, errors.New("signing private key is required")
	}
	if signerKey.Encrypted {
		return nil, errors.New("signing private key is locked")
	}
	isV6OrPQ := pgp.IsV6OrPostQuantumKey(&signerKey.PublicKey)
	if isV6OrPQ && !opts.AllowV6Experimental {
		return nil, pgp.ErrV6PackageSigningUnsupported
	}
	if outputPath == "" {
		outputPath = inputPath
	}

	in, err := os.Open(inputPath)
	if err != nil {
		return nil, err
	}
	inClosed := false
	defer func() {
		if !inClosed {
			_ = in.Close()
		}
	}()

	lead, sigHdr, mainHdr, payloadOffset, err := parseRPMHeaders(in)
	if err != nil {
		return nil, err
	}

	// Verify existing digests and compute header-only & header+payload SHA-256 digests for signing.
	hdrHash := sha256.New()
	hdrHash.Write(mainHdr.Raw)
	combHash := sha256.New()
	combHash.Write(mainHdr.Raw)

	headerSHA1 := sha1.Sum(mainHdr.Raw)
	headerSHA256 := sha256.Sum256(mainHdr.Raw)
	headerSHA3_256 := sha3.Sum256(mainHdr.Raw)
	md5Hash := md5.New()
	md5Hash.Write(mainHdr.Raw)

	// Verify existing header digests if present before signing.
	if expected, ok := sigHdr.getString(sigTagSHA256); ok && expected != "" {
		if !strings.EqualFold(expected, hex.EncodeToString(headerSHA256[:])) {
			return nil, errors.New("input RPM main header SHA-256 digest mismatch")
		}
	}
	if expected, ok := sigHdr.getString(sigTagSHA3_256); ok && expected != "" {
		if !strings.EqualFold(expected, hex.EncodeToString(headerSHA3_256[:])) {
			return nil, errors.New("input RPM main header SHA3-256 digest mismatch")
		}
	}
	if expected, ok := sigHdr.getString(sigTagSHA1); ok && expected != "" {
		if !strings.EqualFold(expected, hex.EncodeToString(headerSHA1[:])) {
			return nil, errors.New("input RPM main header SHA-1 digest mismatch")
		}
	}

	payloadChecks := getMainPayloadDigestChecks(mainHdr)
	hasStrongPayloadDigest := false
	for _, pc := range payloadChecks {
		if pc.strong {
			hasStrongPayloadDigest = true
			break
		}
	}
	isRPMv6 := lead[4] == 4
	if (isRPMv6 || isV6OrPQ) && !hasStrongPayloadDigest {
		return nil, errors.New("RPM header-only signing (RPM v6 or OpenPGP v6/PQC) requires a strong (SHA-256, SHA-512, or SHA3-256) PAYLOADDIGEST in the main header")
	}
	payloadPass1Hash := sha256.New()
	writers := []io.Writer{combHash, md5Hash, payloadPass1Hash}
	for i := range payloadChecks {
		writers = append(writers, payloadChecks[i].hasher)
	}
	payloadLen, err := copyWithCtx(ctx, io.MultiWriter(writers...), in)
	if err != nil {
		return nil, fmt.Errorf("read RPM payload: %w", err)
	}
	payloadPass1Sum := payloadPass1Hash.Sum(nil)
	for _, pc := range payloadChecks {
		got := hex.EncodeToString(pc.hasher.Sum(nil))
		if !strings.EqualFold(got, pc.expected) {
			return nil, fmt.Errorf("input RPM payload %s digest mismatch", pc.name)
		}
	}

	useOpenPGPTag := isRPMv6 || isV6OrPQ
	now := time.Now().UTC().Truncate(time.Second)
	hdrSigBytes, err := createRPMPGPSignatureForData(mainHdr.Raw, signerKey, now)
	if err != nil {
		return nil, fmt.Errorf("create RPM header signature: %w", err)
	}
	var combSigBytes []byte
	if !useOpenPGPTag {
		combSigBytes, err = createRPMPGPSignature(combHash, signerKey, now)
		if err != nil {
			return nil, fmt.Errorf("create RPM header+payload signature: %w", err)
		}
	}

	// Build updated signature header entries.
	updatedEntries := make(map[int]headerEntry, len(sigHdr.Entries)+4)
	for tag, ent := range sigHdr.Entries {
		if tag < rpmTagHeaderRegions || tag == sigTagReservedSpace {
			continue
		}
		updatedEntries[tag] = ent
	}

	// Ensure integrity digests are up-to-date.
	updatedEntries[sigTagSHA256] = makeStringEntry(hex.EncodeToString(headerSHA256[:]))
	if _, hasSHA3 := updatedEntries[sigTagSHA3_256]; hasSHA3 {
		updatedEntries[sigTagSHA3_256] = makeStringEntry(hex.EncodeToString(headerSHA3_256[:]))
	}
	if !isRPMv6 {
		updatedEntries[sigTagSHA1] = makeStringEntry(hex.EncodeToString(headerSHA1[:]))
		updatedEntries[sigTagMD5] = headerEntry{DataType: rpmTypeBin, Count: 16, Contents: md5Hash.Sum(nil)}
	}

	totalHeaderPayload := uint64(len(mainHdr.Raw)) + uint64(payloadLen)
	if !isRPMv6 && totalHeaderPayload <= 0xffffffff {
		var szBuf [4]byte
		binary.BigEndian.PutUint32(szBuf[:], uint32(totalHeaderPayload))
		updatedEntries[sigTagSize] = headerEntry{DataType: rpmTypeInt32, Count: 1, Contents: szBuf[:]}
	}
	if _, hasLong := updatedEntries[sigTagLongSize]; hasLong || isRPMv6 || totalHeaderPayload > 0xffffffff {
		var lszBuf [8]byte
		binary.BigEndian.PutUint64(lszBuf[:], totalHeaderPayload)
		updatedEntries[sigTagLongSize] = headerEntry{DataType: rpmTypeInt64, Count: 1, Contents: lszBuf[:]}
	}

	// Clear old signature tags and write format/algorithm-matched RPM signature tags.
	delete(updatedEntries, sigTagRSA)
	delete(updatedEntries, sigTagDSA)
	delete(updatedEntries, sigTagPGP)
	delete(updatedEntries, sigTagGPG)
	delete(updatedEntries, sigTagOpenPGP)

	var headerTagName, payloadTagName string
	if useOpenPGPTag {
		headerTagName = "OPENPGP"
		updatedEntries[sigTagOpenPGP] = makeStringArrayEntry([]string{base64.StdEncoding.EncodeToString(hdrSigBytes)})
	} else {
		headerTagName, payloadTagName = "RSA", "PGP"
		switch signerKey.PubKeyAlgo {
		case packet.PubKeyAlgoRSA, packet.PubKeyAlgoRSASignOnly:
			updatedEntries[sigTagRSA] = headerEntry{DataType: rpmTypeBin, Count: int32(len(hdrSigBytes)), Contents: hdrSigBytes}
			updatedEntries[sigTagPGP] = headerEntry{DataType: rpmTypeBin, Count: int32(len(combSigBytes)), Contents: combSigBytes}
		case packet.PubKeyAlgoEdDSA, packet.PubKeyAlgoECDSA, packet.PubKeyAlgoDSA:
			headerTagName, payloadTagName = "DSA", "GPG"
			updatedEntries[sigTagDSA] = headerEntry{DataType: rpmTypeBin, Count: int32(len(hdrSigBytes)), Contents: hdrSigBytes}
			updatedEntries[sigTagGPG] = headerEntry{DataType: rpmTypeBin, Count: int32(len(combSigBytes)), Contents: combSigBytes}
		default:
			return nil, fmt.Errorf("unsupported OpenPGP signing algorithm for RPM: %v", signerKey.PubKeyAlgo)
		}
	}

	newSigHeaderBytes, err := serializeSignatureHeader(updatedEntries)
	if err != nil {
		return nil, err
	}

	// Stream Lead + New Signature Header + verbatim Main Header + verbatim Payload into temp file and rename atomically.
	outDir := filepath.Dir(outputPath)
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(outDir, ".rpm-sign-*")
	if err != nil {
		return nil, err
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpName)
		}
	}()

	// Preserve source file mode or explicit OutputMode override (default 0644).
	mode := os.FileMode(0o644)
	if opts.OutputMode != 0 {
		mode = opts.OutputMode.Perm()
	} else if st, stErr := in.Stat(); stErr == nil {
		mode = st.Mode().Perm()
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if _, err := tmp.Write(lead); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if _, err := tmp.Write(newSigHeaderBytes); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if _, err := tmp.Write(mainHdr.Raw); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if _, err := in.Seek(payloadOffset, io.SeekStart); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	payloadPass2Hash := sha256.New()
	payloadLen2, err := copyWithCtx(ctx, io.MultiWriter(tmp, payloadPass2Hash), in)
	if err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if payloadLen2 != payloadLen || !bytes.Equal(payloadPass1Sum, payloadPass2Hash.Sum(nil)) {
		_ = tmp.Close()
		return nil, errors.New("input RPM file was modified concurrently during signing; aborted")
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	// Close the input handle BEFORE atomic replacement so Windows in-place signing (outputPath == inputPath)
	// does not fail with ERROR_ACCESS_DENIED while replacing an open file.
	inClosed = true
	if err := in.Close(); err != nil {
		return nil, err
	}
	if err := platform.ReplaceFileAtomic(tmpName, outputPath); err != nil {
		return nil, err
	}
	committed = true
	_ = platform.SyncDir(outDir)

	return &SignResult{
		File:              inputPath,
		OutputFile:        outputPath,
		Package:           extractPackageInfo(mainHdr),
		HeaderSigTag:      headerTagName,
		PayloadSigTag:     payloadTagName,
		SignerKeyID:       pgp.KeyIDHex(&signerKey.PublicKey),
		SignerFingerprint: pgp.FingerprintHex(&signerKey.PublicKey),
		SignedAt:          now,
	}, nil
}

// VerifyFile performs complete pure Go verification of an RPM v4 package:
// header digests (SHA256/SHA1), payload digest (PAYLOADDIGEST/legacy MD5), and all OpenPGP
// header-only and header+payload signatures against keyring (including key expiry and revocation checks).
func VerifyFile(ctx context.Context, path string, keyring openpgp.EntityList) (*VerifyResult, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	res := &VerifyResult{
		File:      path,
		Supported: true,
	}

	_, sigHdr, mainHdr, _, err := parseRPMHeaders(f)
	if err != nil {
		if errors.Is(err, ErrUnsupportedRPM) {
			res.Supported = false
			res.OverallStatus = "UNSUPPORTED"
			res.Error = err.Error()
			return res, nil
		}
		res.OverallStatus = "FAILED"
		res.Error = err.Error()
		return res, nil
	}
	res.Package = extractPackageInfo(mainHdr)

	// 1. Verify Main Header digests.
	hdrSHA256 := sha256.Sum256(mainHdr.Raw)
	hdrSHA1 := sha1.Sum(mainHdr.Raw)
	digestsOK := true

	if exp, ok := sigHdr.getString(sigTagSHA256); ok && exp != "" {
		if strings.EqualFold(exp, hex.EncodeToString(hdrSHA256[:])) {
			res.Digests.HeaderSHA256 = "OK"
		} else {
			res.Digests.HeaderSHA256 = "FAILED"
			digestsOK = false
		}
	} else {
		res.Digests.HeaderSHA256 = "ABSENT"
	}

	if exp, ok := sigHdr.getString(sigTagSHA1); ok && exp != "" {
		if strings.EqualFold(exp, hex.EncodeToString(hdrSHA1[:])) {
			res.Digests.HeaderSHA1 = "OK"
		} else {
			res.Digests.HeaderSHA1 = "FAILED"
			digestsOK = false
		}
	} else {
		res.Digests.HeaderSHA1 = "ABSENT"
	}

	if exp, ok := sigHdr.getString(sigTagSHA3_256); ok && exp != "" {
		hdrSHA3 := sha3.Sum256(mainHdr.Raw)
		if !strings.EqualFold(exp, hex.EncodeToString(hdrSHA3[:])) {
			digestsOK = false
		}
	}

	// 2. Collect signature packets and prepare streaming hashes.
	type pendingSig struct {
		tagName  string
		coverage string
		pkt      *packet.Signature
		hasher   hash.Hash
		parseErr string
	}
	var pending []pendingSig
	var payloadWriters []io.Writer

	sigSpec := []struct {
		tag      int
		name     string
		coverage string
		withBody bool
	}{
		{sigTagRSA, "RSA", "header", false},
		{sigTagDSA, "DSA", "header", false},
		{sigTagPGP, "PGP", "header+payload", true},
		{sigTagGPG, "GPG", "header+payload", true},
	}

	for _, sp := range sigSpec {
		rawSig, ok := sigHdr.getBytes(sp.tag)
		if !ok || len(rawSig) == 0 {
			continue
		}
		pkt, pErr := parseSinglePGPSignature(rawSig)
		if pErr != nil {
			pending = append(pending, pendingSig{tagName: sp.name, coverage: sp.coverage, parseErr: pErr.Error()})
			continue
		}
		if !pkt.Hash.Available() || !pgp.IsStrongSignatureHash(pkt.Hash) {
			pending = append(pending, pendingSig{tagName: sp.name, coverage: sp.coverage, pkt: pkt, parseErr: fmt.Sprintf("weak or unsupported signature hash %v", pkt.Hash)})
			continue
		}
		if pkt.SigType != packet.SigTypeBinary {
			pending = append(pending, pendingSig{tagName: sp.name, coverage: sp.coverage, pkt: pkt, parseErr: fmt.Sprintf("unexpected RPM signature type 0x%02x", pkt.SigType)})
			continue
		}
		if hasCriticalNotation(pkt) {
			pending = append(pending, pendingSig{tagName: sp.name, coverage: sp.coverage, pkt: pkt, parseErr: "signature contains unsupported critical notation"})
			continue
		}
		h, pErr := pkt.PrepareVerify()
		if pErr != nil {
			pending = append(pending, pendingSig{tagName: sp.name, coverage: sp.coverage, pkt: pkt, parseErr: fmt.Sprintf("prepare signature verification: %v", pErr)})
			continue
		}
		h.Write(mainHdr.Raw)
		if sp.withBody {
			payloadWriters = append(payloadWriters, h)
		}
		pending = append(pending, pendingSig{tagName: sp.name, coverage: sp.coverage, pkt: pkt, hasher: h})
	}

	// RPM v6 RPMSIGTAG_OPENPGP (tag 278): STRING_ARRAY of base64-encoded header-only OpenPGP signatures.
	if openPGPSigs, ok := sigHdr.getStringArray(sigTagOpenPGP); ok {
		for _, b64Sig := range openPGPSigs {
			rawSig, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(b64Sig))
			if decErr != nil || len(rawSig) == 0 {
				pending = append(pending, pendingSig{tagName: "OPENPGP", coverage: "header", parseErr: fmt.Sprintf("invalid base64 OPENPGP signature: %v", decErr)})
				continue
			}
			pkt, pErr := parseSinglePGPSignature(rawSig)
			if pErr != nil {
				pending = append(pending, pendingSig{tagName: "OPENPGP", coverage: "header", parseErr: pErr.Error()})
				continue
			}
			if !pkt.Hash.Available() || !pgp.IsStrongSignatureHash(pkt.Hash) {
				pending = append(pending, pendingSig{tagName: "OPENPGP", coverage: "header", pkt: pkt, parseErr: fmt.Sprintf("weak or unsupported signature hash %v", pkt.Hash)})
				continue
			}
			if pkt.SigType != packet.SigTypeBinary {
				pending = append(pending, pendingSig{tagName: "OPENPGP", coverage: "header", pkt: pkt, parseErr: fmt.Sprintf("unexpected RPM signature type 0x%02x", pkt.SigType)})
				continue
			}
			if hasCriticalNotation(pkt) {
				pending = append(pending, pendingSig{tagName: "OPENPGP", coverage: "header", pkt: pkt, parseErr: "signature contains unsupported critical notation"})
				continue
			}
			h, pErr := pkt.PrepareVerify()
			if pErr != nil {
				pending = append(pending, pendingSig{tagName: "OPENPGP", coverage: "header", pkt: pkt, parseErr: fmt.Sprintf("prepare signature verification: %v", pErr)})
				continue
			}
			h.Write(mainHdr.Raw)
			pending = append(pending, pendingSig{tagName: "OPENPGP", coverage: "header", pkt: pkt, hasher: h})
		}
	}

	// 3. Prepare payload integrity hashers (RPM v4 PAYLOADDIGEST/ALGO + RPM v6 PAYLOADSHA256/512/SHA3_256).
	payloadChecks := getMainPayloadDigestChecks(mainHdr)
	for i := range payloadChecks {
		payloadWriters = append(payloadWriters, payloadChecks[i].hasher)
	}
	legacyMD5Expected, hasLegacyMD5 := sigHdr.getBytes(sigTagMD5)
	var legacyMD5Hasher hash.Hash
	if hasLegacyMD5 && len(legacyMD5Expected) == md5.Size {
		legacyMD5Hasher = md5.New()
		legacyMD5Hasher.Write(mainHdr.Raw)
		payloadWriters = append(payloadWriters, legacyMD5Hasher)
	}

	// Stream payload once across all hashers.
	if len(payloadWriters) > 0 {
		if _, err := copyWithCtx(ctx, io.MultiWriter(payloadWriters...), f); err != nil {
			res.OverallStatus = "FAILED"
			res.Error = fmt.Sprintf("read RPM payload: %v", err)
			return res, nil
		}
	}

	strongPayloadDigestOK := false
	if len(payloadChecks) > 0 {
		allPayloadOK := true
		anyStrong := false
		for _, pc := range payloadChecks {
			if strings.EqualFold(hex.EncodeToString(pc.hasher.Sum(nil)), pc.expected) {
				if pc.strong {
					anyStrong = true
				}
			} else {
				allPayloadOK = false
			}
		}
		if allPayloadOK {
			res.Digests.PayloadDigest = "OK"
			strongPayloadDigestOK = anyStrong
		} else {
			res.Digests.PayloadDigest = "FAILED"
			digestsOK = false
		}
	} else {
		res.Digests.PayloadDigest = "ABSENT"
	}

	if legacyMD5Hasher != nil {
		if bytes.Equal(legacyMD5Hasher.Sum(nil), legacyMD5Expected) {
			res.Digests.LegacyMD5 = "OK"
		} else {
			res.Digests.LegacyMD5 = "FAILED"
			digestsOK = false
		}
	} else {
		res.Digests.LegacyMD5 = "ABSENT"
	}

	if !digestsOK {
		res.OverallStatus = "FAILED"
		res.Error = "RPM header or payload digest verification failed"
		return res, nil
	}

	if len(pending) == 0 {
		res.OverallStatus = "UNSIGNED"
		res.Error = "RPM package contains no OpenPGP signatures"
		return res, nil
	}

	now := time.Now().UTC()
	anyFailed := false
	anyRevoked := false
	anyExpired := false
	anyNoKey := false
	allOK := true
	hasValidHeaderSig := false
	hasValidPayloadSig := false

	for _, ps := range pending {
		detail := SignatureDetail{
			Tag:      ps.tagName,
			Coverage: ps.coverage,
		}
		if ps.pkt != nil {
			detail.Algorithm = pgp.AlgoName(ps.pkt.PubKeyAlgo)
			detail.HashAlgorithm = ps.pkt.Hash.String()
			detail.SignedAt = ps.pkt.CreationTime.UTC()
			if ps.pkt.IssuerKeyId != nil {
				detail.SignerKeyID = strings.ToUpper(fmt.Sprintf("%016X", *ps.pkt.IssuerKeyId))
			}
			if len(ps.pkt.IssuerFingerprint) > 0 {
				detail.SignerFingerprint = strings.ToUpper(hex.EncodeToString(ps.pkt.IssuerFingerprint))
			}
		}
		if ps.parseErr != "" {
			detail.Status = "FAILED"
			detail.Error = ps.parseErr
			anyFailed = true
			allOK = false
			res.Signatures = append(res.Signatures, detail)
			continue
		}

		candidates := findVerificationCandidates(ps.pkt, keyring)
		if len(candidates) == 0 {
			detail.Status = "NOKEY"
			detail.Error = "matching public key not found in keyring"
			anyNoKey = true
			allOK = false
			res.Signatures = append(res.Signatures, detail)
			continue
		}

		var matchedCand *verifyCandidate
		var lastVerifyErr error
		for i := range candidates {
			c := &candidates[i]
			cloner, ok := ps.hasher.(hash.Cloner)
			if !ok {
				lastVerifyErr = fmt.Errorf("hash %s does not support state cloning", ps.pkt.Hash)
				break
			}
			candHasher, cloneErr := cloner.Clone()
			if cloneErr != nil {
				lastVerifyErr = cloneErr
				break
			}
			if err := c.pubKey.VerifySignature(candHasher, ps.pkt); err == nil {
				matchedCand = c
				break
			} else {
				lastVerifyErr = err
			}
		}
		if matchedCand == nil {
			detail.Status = "FAILED"
			detail.Error = fmt.Sprintf("invalid cryptographic signature: %v", lastVerifyErr)
			anyFailed = true
			allOK = false
			res.Signatures = append(res.Signatures, detail)
			continue
		}

		detail.SignerKeyID = pgp.KeyIDHex(matchedCand.pubKey)
		detail.SignerFingerprint = pgp.FingerprintHex(matchedCand.pubKey)
		if id := matchedCand.entity.PrimaryIdentity(); id != nil {
			detail.SignerUID = pgp.SanitizeUIDDisplay(id.Name)
		}

		// Complete OpenPGP v4 semantic validation (expiry, revocation, UID revocation, FlagSign).
		status, reason := validateSignerSemantics(matchedCand.entity, matchedCand.pubKey, matchedCand.subkey, ps.pkt, now)
		detail.Status = status
		detail.Error = reason
		switch status {
		case "OK":
			if ps.coverage == "header+payload" {
				hasValidPayloadSig = true
			} else {
				hasValidHeaderSig = true
			}
		case "REVOKED":
			anyRevoked = true
			allOK = false
		case "EXPIRED":
			anyExpired = true
			allOK = false
		default:
			anyFailed = true
			allOK = false
		}
		res.Signatures = append(res.Signatures, detail)
	}

	switch {
	case anyFailed:
		res.OverallStatus = "FAILED"
		res.Error = "one or more RPM signatures failed verification"
	case anyRevoked:
		res.OverallStatus = "REVOKED"
		res.Error = "RPM signed by a revoked key"
	case anyExpired:
		res.OverallStatus = "EXPIRED"
		res.Error = "RPM signed by an expired key or expired signature"
	case anyNoKey:
		res.OverallStatus = "NOKEY"
		res.Error = "public key not found in keyring"
	case allOK && (hasValidPayloadSig || (hasValidHeaderSig && strongPayloadDigestOK)):
		res.OverallStatus = "OK"
	default:
		res.OverallStatus = "FAILED"
		res.Error = "RPM payload is not cryptographically bound by a header+payload signature or signed SHA-256+ PAYLOADDIGEST"
	}
	return res, nil
}

// SignRepomd creates repomd.xml.asc next to repomdPath (or at explicit outPath) via pure Go OpenPGP.
// OpenPGP v6 / post-quantum keys are rejected by default; use SignRepomdWithOptions to opt in.
func SignRepomd(repomdPath, outPath string, signerKey *packet.PrivateKey) (string, error) {
	return SignRepomdWithOptions(repomdPath, outPath, signerKey, SignOptions{})
}

// SignRepomdWithOptions creates repomd.xml.asc with explicit signing options.
func SignRepomdWithOptions(repomdPath, outPath string, signerKey *packet.PrivateKey, opts SignOptions) (string, error) {
	if signerKey == nil {
		return "", errors.New("signing private key is required")
	}
	if signerKey.Encrypted {
		return "", errors.New("signing private key is locked")
	}
	if pgp.IsV6OrPostQuantumKey(&signerKey.PublicKey) && !opts.AllowV6Experimental {
		return "", pgp.ErrV6PackageSigningUnsupported
	}
	if outPath == "" {
		outPath = repomdPath + ".asc"
	}
	f, err := os.Open(repomdPath)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()

	sigBytes, err := pgp.SignDetached(f, signerKey, true)
	if err != nil {
		return "", err
	}
	if _, err := fsutil.WriteFileAtomic(outPath, sigBytes, 0o644); err != nil {
		return "", err
	}
	return outPath, nil
}

// VerifyRepomd verifies repomdPath against sigPath (default repomdPath + ".asc") using keyring.
func VerifyRepomd(repomdPath, sigPath string, keyring openpgp.EntityList) (*pgp.VerifySignatureResult, error) {
	if sigPath == "" {
		sigPath = repomdPath + ".asc"
	}
	dataFile, err := os.Open(repomdPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dataFile.Close() }()

	sigFile, err := os.Open(sigPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = sigFile.Close() }()

	return pgp.VerifyDetached(dataFile, sigFile, keyring)
}

var ErrUnsupportedRPM = errors.New("unsupported RPM package format")

func parseRPMHeaders(r io.ReadSeeker) (lead []byte, sigHdr, mainHdr *parsedHeader, payloadOffset int64, err error) {
	if _, err = r.Seek(0, io.SeekStart); err != nil {
		return nil, nil, nil, 0, err
	}
	lead = make([]byte, rpmLeadSize)
	if _, err = io.ReadFull(r, lead); err != nil {
		return nil, nil, nil, 0, fmt.Errorf("read RPM lead: %w", err)
	}
	if !bytes.Equal(lead[:4], rpmLeadMagic[:]) {
		return nil, nil, nil, 0, fmt.Errorf("%w: invalid RPM magic bytes", ErrUnsupportedRPM)
	}
	// RPM v3/v4 lead major version is 3; RPM v6 uses lead major version 4.
	if lead[4] != 3 && lead[4] != 4 {
		return nil, nil, nil, 0, fmt.Errorf("%w: RPM lead major version %d (only RPM v3/v4/v6 supported)", ErrUnsupportedRPM, lead[4])
	}
	sigHdr, err = readParsedHeader(r, true)
	if err != nil {
		return nil, nil, nil, 0, fmt.Errorf("read RPM signature header: %w", err)
	}
	mainHdr, err = readParsedHeader(r, false)
	if err != nil {
		return nil, nil, nil, 0, fmt.Errorf("read RPM main header: %w", err)
	}
	payloadOffset = int64(len(lead) + len(sigHdr.Raw) + len(mainHdr.Raw))
	return lead, sigHdr, mainHdr, payloadOffset, nil
}

func readParsedHeader(r io.Reader, pad8 bool) (*parsedHeader, error) {
	var rawBuf bytes.Buffer
	tr := io.TeeReader(r, &rawBuf)

	var intro headerIntro
	if err := binary.Read(tr, binary.BigEndian, &intro); err != nil {
		return nil, err
	}
	if intro.Magic != rpmHeaderMagic {
		return nil, fmt.Errorf("%w: invalid header magic 0x%08x", ErrUnsupportedRPM, intro.Magic)
	}
	if intro.Entries > rpmMaxTags || intro.Size > rpmMaxHdrBytes {
		return nil, errors.New("RPM header dimensions exceed safety bounds")
	}

	indexBytes := make([]byte, int(intro.Entries)*16)
	if _, err := io.ReadFull(tr, indexBytes); err != nil {
		return nil, err
	}

	dataSize := int(intro.Size)
	paddedSize := dataSize
	if pad8 {
		paddedSize = (dataSize + 7) / 8 * 8
	}
	data := make([]byte, paddedSize)
	if _, err := io.ReadFull(tr, data); err != nil {
		return nil, err
	}

	type dataSpan struct {
		tag   int32
		start int
		end   int
	}
	spans := make([]dataSpan, 0, intro.Entries)
	entries := make(map[int]headerEntry, intro.Entries)
	idxReader := bytes.NewReader(indexBytes)
	for i := range int(intro.Entries) {
		var item headerIndexEntry
		if err := binary.Read(idxReader, binary.BigEndian, &item); err != nil {
			return nil, err
		}
		if item.DataType < rpmTypeNull || item.DataType > rpmTypeI18NString {
			return nil, fmt.Errorf("RPM header tag %d has unknown data type %d", item.Tag, item.DataType)
		}
		if item.Offset < 0 || int(item.Offset) > dataSize || item.Count < 0 {
			return nil, fmt.Errorf("RPM header tag %d has invalid offset/count", item.Tag)
		}
		var end int
		if sz, fixed := rpmTypeSize[item.DataType]; fixed {
			end64 := int64(item.Offset) + int64(sz)*int64(item.Count)
			if end64 < int64(item.Offset) || end64 > int64(dataSize) {
				return nil, fmt.Errorf("RPM header tag %d truncated or overflows header", item.Tag)
			}
			end = int(end64)
		} else {
			// NUL-terminated string / string array / i18n string
			if int(item.Count) > dataSize-int(item.Offset) {
				return nil, fmt.Errorf("RPM string tag %d count exceeds remaining header bytes", item.Tag)
			}
			end = int(item.Offset)
			for range int(item.Count) {
				rel := bytes.IndexByte(data[end:dataSize], 0)
				if rel < 0 {
					return nil, fmt.Errorf("RPM string tag %d missing NUL terminator", item.Tag)
				}
				end += rel + 1
			}
		}
		if i == 0 && item.Tag < rpmTagHeaderRegions {
			// Region tag (preserved logically, re-emitted cleanly during signing)
			continue
		}
		if _, dup := entries[int(item.Tag)]; dup {
			return nil, fmt.Errorf("duplicate RPM header tag %d", item.Tag)
		}
		if end > int(item.Offset) {
			spans = append(spans, dataSpan{tag: item.Tag, start: int(item.Offset), end: end})
		}
		// Slice into immutable data buffer directly (avoid 3x memory amplification on large RPM headers).
		entries[int(item.Tag)] = headerEntry{
			DataType: item.DataType,
			Count:    item.Count,
			Contents: data[item.Offset:end:end],
		}
	}
	if len(spans) > 1 {
		sort.Slice(spans, func(i, j int) bool {
			if spans[i].start != spans[j].start {
				return spans[i].start < spans[j].start
			}
			return spans[i].end < spans[j].end
		})
		for i := 1; i < len(spans); i++ {
			if spans[i].start < spans[i-1].end {
				return nil, fmt.Errorf("RPM header tags %d and %d have overlapping data spans", spans[i-1].tag, spans[i].tag)
			}
		}
	}

	return &parsedHeader{
		Entries: entries,
		Raw:     rawBuf.Bytes(),
	}, nil
}

func serializeSignatureHeader(entries map[int]headerEntry) ([]byte, error) {
	tags := make([]int, 0, len(entries))
	for tag := range entries {
		if tag < rpmTagHeaderRegions {
			continue
		}
		tags = append(tags, tag)
	}
	sort.Ints(tags)

	indexBuf := bytes.NewBuffer(make([]byte, 0, (len(tags)+1)*16))
	dataBuf := bytes.NewBuffer(nil)

	for _, tag := range tags {
		ent := entries[tag]
		if align, ok := rpmTypeAlign[ent.DataType]; ok {
			if rem := dataBuf.Len() % align; rem != 0 {
				dataBuf.Write(make([]byte, align-rem))
			}
		}
		item := headerIndexEntry{
			Tag:      int32(tag),
			DataType: ent.DataType,
			Offset:   int32(dataBuf.Len()),
			Count:    ent.Count,
		}
		if err := binary.Write(indexBuf, binary.BigEndian, &item); err != nil {
			return nil, err
		}
		dataBuf.Write(ent.Contents)
	}

	// Append immutable region tag entry FIRST in index table, pointing to trailing 16-byte trailer.
	regionTrailer := headerIndexEntry{
		Tag:      rpmTagHeaderSignatures,
		DataType: rpmTypeBin,
		Offset:   int32(-16 * (len(tags) + 1)),
		Count:    16,
	}
	regionEntry := headerIndexEntry{
		Tag:      rpmTagHeaderSignatures,
		DataType: rpmTypeBin,
		Offset:   int32(dataBuf.Len()),
		Count:    16,
	}
	if err := binary.Write(dataBuf, binary.BigEndian, &regionTrailer); err != nil {
		return nil, err
	}

	intro := headerIntro{
		Magic:    rpmHeaderMagic,
		Reserved: 0,
		Entries:  uint32(len(tags) + 1),
		Size:     uint32(dataBuf.Len()),
	}

	var out bytes.Buffer
	if err := binary.Write(&out, binary.BigEndian, &intro); err != nil {
		return nil, err
	}
	if err := binary.Write(&out, binary.BigEndian, &regionEntry); err != nil {
		return nil, err
	}
	out.Write(indexBuf.Bytes())
	out.Write(dataBuf.Bytes())

	// Pad signature header data section to an 8-byte boundary.
	if rem := dataBuf.Len() % 8; rem != 0 {
		out.Write(make([]byte, 8-rem))
	}
	return out.Bytes(), nil
}

func createRPMPGPSignatureForData(data []byte, key *packet.PrivateKey, now time.Time) ([]byte, error) {
	nonDet := false
	isV6 := key.Version == 6
	hashAlgo := pgp.PreferredSignatureHash(&key.PublicKey)
	cfg := &packet.Config{
		DefaultHash:                         hashAlgo,
		V6Keys:                              isV6,
		Time:                                func() time.Time { return now },
		NonDeterministicSignaturesViaNotation: &nonDet,
	}
	sig := &packet.Signature{
		Version:           key.Version,
		SigType:           packet.SigTypeBinary,
		CreationTime:      now,
		PubKeyAlgo:        key.PubKeyAlgo,
		Hash:              hashAlgo,
		IssuerKeyVersion:  uint8(key.Version),
		IssuerFingerprint: key.Fingerprint,
	}
	if !isV6 {
		sig.IssuerKeyId = &key.KeyId
	}
	h, err := sig.PrepareSign(cfg)
	if err != nil {
		return nil, err
	}
	h.Write(data)
	if err := sig.Sign(h, key, cfg); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := sig.Serialize(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func createRPMPGPSignature(h hash.Hash, key *packet.PrivateKey, now time.Time) ([]byte, error) {
	nonDet := false
	isV6 := key.Version == 6
	hashAlgo := pgp.PreferredSignatureHash(&key.PublicKey)
	cfg := &packet.Config{
		DefaultHash:                         hashAlgo,
		V6Keys:                              isV6,
		Time:                                func() time.Time { return now },
		NonDeterministicSignaturesViaNotation: &nonDet,
	}
	sig := &packet.Signature{
		Version:           key.Version,
		SigType:           packet.SigTypeBinary,
		CreationTime:      now,
		PubKeyAlgo:        key.PubKeyAlgo,
		Hash:              hashAlgo,
		IssuerKeyVersion:  uint8(key.Version),
		IssuerFingerprint: key.Fingerprint,
	}
	if !isV6 {
		sig.IssuerKeyId = &key.KeyId
	}
	if err := sig.Sign(h, key, cfg); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := sig.Serialize(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func parseSinglePGPSignature(raw []byte) (*packet.Signature, error) {
	r := bytes.NewReader(raw)
	pkt, err := packet.Read(r)
	if err != nil {
		return nil, err
	}
	if r.Len() > 0 {
		return nil, errors.New("trailing bytes after OpenPGP signature packet")
	}
	sig, ok := pkt.(*packet.Signature)
	if !ok {
		return nil, errors.New("RPM signature tag does not contain an OpenPGP signature packet")
	}
	return sig, nil
}

type verifyCandidate struct {
	entity *openpgp.Entity
	pubKey *packet.PublicKey
	subkey *openpgp.Subkey
}

func hasCriticalNotation(sig *packet.Signature) bool {
	if sig == nil {
		return false
	}
	for _, n := range sig.Notations {
		if n.IsCritical {
			return true
		}
	}
	return false
}

func findVerificationCandidates(sig *packet.Signature, keyring openpgp.EntityList) []verifyCandidate {
	var out []verifyCandidate
	for _, entity := range keyring {
		if sig.CheckKeyIdOrFingerprint(entity.PrimaryKey) {
			out = append(out, verifyCandidate{entity: entity, pubKey: entity.PrimaryKey})
		}
		for i := range entity.Subkeys {
			sk := &entity.Subkeys[i]
			if sig.CheckKeyIdOrFingerprint(sk.PublicKey) {
				out = append(out, verifyCandidate{entity: entity, pubKey: sk.PublicKey, subkey: sk})
			}
		}
	}
	return out
}

func validateSignerSemantics(entity *openpgp.Entity, pubKey *packet.PublicKey, subkey *openpgp.Subkey, sig *packet.Signature, now time.Time) (string, string) {
	if sig.SigExpired(now) {
		return "EXPIRED", "RPM signature packet has expired"
	}
	if err := pgp.ValidatePublicKeyPolicy(entity.PrimaryKey); err != nil {
		return "FAILED", "signing primary key rejected by algorithm policy: " + err.Error()
	}
	if err := pgp.ValidatePublicKeyPolicy(pubKey); err != nil {
		return "FAILED", "signing key rejected by algorithm policy: " + err.Error()
	}
	if entity.Revoked(now) {
		return "REVOKED", "signing primary key is revoked"
	}
	primaryID := entity.PrimaryIdentity()
	if primaryID != nil && primaryID.Revoked(now) {
		return "REVOKED", "signing primary identity is revoked"
	}
	selfSig, _ := entity.PrimarySelfSignature()
	if selfSig == nil {
		return "FAILED", "signing primary key lacks valid self-signature"
	}
	if !pgp.IsStrongSignatureHash(selfSig.Hash) {
		return "FAILED", fmt.Sprintf("signing primary key self-signature uses weak or disallowed hash: %s", selfSig.Hash)
	}
	if hasCriticalNotation(selfSig) {
		return "FAILED", "signing primary key self-signature contains unsupported critical notation"
	}
	if selfSig.SigExpired(now) {
		return "EXPIRED", "primary key self-signature has expired"
	}
	if selfSig.KeyLifetimeSecs != nil && *selfSig.KeyLifetimeSecs > 0 {
		exp := entity.PrimaryKey.CreationTime.Add(time.Duration(*selfSig.KeyLifetimeSecs) * time.Second)
		if exp.Before(now) {
			return "EXPIRED", "signing primary key is expired"
		}
	}

	if subkey != nil {
		if subkey.Revoked(now) {
			return "REVOKED", "signing subkey is revoked"
		}
		if subkey.Sig == nil {
			return "FAILED", "signing subkey lacks binding signature"
		}
		if !pgp.IsStrongSignatureHash(subkey.Sig.Hash) {
			return "FAILED", fmt.Sprintf("signing subkey binding signature uses weak or disallowed hash: %s", subkey.Sig.Hash)
		}
		if hasCriticalNotation(subkey.Sig) {
			return "FAILED", "signing subkey binding signature contains unsupported critical notation"
		}
		if subkey.Sig.SigExpired(now) {
			return "EXPIRED", "signing subkey binding signature has expired"
		}
		if subkey.Sig.FlagsValid && !subkey.Sig.FlagSign {
			return "FAILED", "subkey does not have signing capability"
		}
		if subkey.Sig.EmbeddedSignature == nil {
			return "FAILED", "signing subkey lacks required primary-key binding back-signature (0x19)"
		}
		if hasCriticalNotation(subkey.Sig.EmbeddedSignature) {
			return "FAILED", "signing subkey back-signature (0x19) contains unsupported critical notation"
		}
		if subkey.Sig.EmbeddedSignature.SigExpired(now) {
			return "EXPIRED", "signing subkey back-signature (0x19) has expired"
		}
		if subkey.Sig.KeyLifetimeSecs != nil && *subkey.Sig.KeyLifetimeSecs > 0 {
			exp := subkey.PublicKey.CreationTime.Add(time.Duration(*subkey.Sig.KeyLifetimeSecs) * time.Second)
			if exp.Before(now) {
				return "EXPIRED", "signing subkey is expired"
			}
		}
		return "OK", ""
	}

	if selfSig != nil && selfSig.FlagsValid && !selfSig.FlagSign {
		return "FAILED", "primary key does not have signing capability"
	}
	_ = pubKey
	return "OK", ""
}

func (h *parsedHeader) getBytes(tag int) ([]byte, bool) {
	ent, ok := h.Entries[tag]
	if !ok || ent.DataType != rpmTypeBin {
		return nil, false
	}
	return ent.Contents, true
}

func (h *parsedHeader) getString(tag int) (string, bool) {
	ent, ok := h.Entries[tag]
	if !ok || (ent.DataType != rpmTypeString && ent.DataType != rpmTypeStringArray && ent.DataType != rpmTypeI18NString) {
		return "", false
	}
	parts := bytes.Split(ent.Contents, []byte{0})
	if len(parts) == 0 {
		return "", false
	}
	return string(parts[0]), true
}

func (h *parsedHeader) getStringArray(tag int) ([]string, bool) {
	ent, ok := h.Entries[tag]
	if !ok || (ent.DataType != rpmTypeStringArray && ent.DataType != rpmTypeString) || ent.Count <= 0 {
		return nil, false
	}
	parts := bytes.Split(ent.Contents, []byte{0})
	n := int(ent.Count)
	if n > len(parts) {
		n = len(parts)
	}
	out := make([]string, 0, n)
	for i := range n {
		out = append(out, string(parts[i]))
	}
	return out, true
}

func (h *parsedHeader) getUint32(tag int) (uint32, bool) {
	ent, ok := h.Entries[tag]
	if !ok || ent.DataType != rpmTypeInt32 || len(ent.Contents) < 4 {
		return 0, false
	}
	return binary.BigEndian.Uint32(ent.Contents[:4]), true
}

func makeStringEntry(s string) headerEntry {
	b := append([]byte(s), 0)
	return headerEntry{
		DataType: rpmTypeString,
		Count:    1,
		Contents: b,
	}
}

func makeStringArrayEntry(vals []string) headerEntry {
	var buf bytes.Buffer
	for _, v := range vals {
		buf.WriteString(v)
		buf.WriteByte(0)
	}
	return headerEntry{
		DataType: rpmTypeStringArray,
		Count:    int32(len(vals)),
		Contents: buf.Bytes(),
	}
}

type payloadDigestCheck struct {
	name     string
	expected string
	hasher   hash.Hash
	strong   bool
}

func getMainPayloadDigestChecks(mainHdr *parsedHeader) []payloadDigestCheck {
	var checks []payloadDigestCheck

	if digest, ok := mainHdr.getString(mainTagPayloadDigest); ok && digest != "" {
		if algo, hasAlgo := mainHdr.getUint32(mainTagPayloadDigestAlgo); hasAlgo {
			var h crypto.Hash
			switch algo {
			case rpmHashMD5:
				h = crypto.MD5
			case rpmHashSHA1:
				h = crypto.SHA1
			case rpmHashSHA256:
				h = crypto.SHA256
			case rpmHashSHA384:
				h = crypto.SHA384
			case rpmHashSHA512:
				h = crypto.SHA512
			case rpmHashSHA224:
				h = crypto.SHA224
			}
			if h != 0 && h.Available() {
				checks = append(checks, payloadDigestCheck{
					name:     h.String(),
					expected: digest,
					hasher:   h.New(),
					strong:   pgp.IsStrongSignatureHash(h),
				})
			}
		} else if len(digest) == sha256.Size*2 {
			// RPM v6 obsoleted tag 5093 (PAYLOADDIGESTALGO) and defines tag 5092 directly as PAYLOADSHA256.
			checks = append(checks, payloadDigestCheck{
				name:     "SHA-256",
				expected: digest,
				hasher:   sha256.New(),
				strong:   true,
			})
		}
	}

	if digest, ok := mainHdr.getString(mainTagPayloadSHA512); ok && digest != "" {
		checks = append(checks, payloadDigestCheck{
			name:     "SHA-512",
			expected: digest,
			hasher:   sha512.New(),
			strong:   true,
		})
	}

	if digest, ok := mainHdr.getString(mainTagPayloadSHA3_256); ok && digest != "" {
		checks = append(checks, payloadDigestCheck{
			name:     "SHA3-256",
			expected: digest,
			hasher:   sha3.New256(),
			strong:   true,
		})
	}

	return checks
}

func extractPackageInfo(mainHdr *parsedHeader) PackageInfo {
	name, _ := mainHdr.getString(mainTagName)
	ver, _ := mainHdr.getString(mainTagVersion)
	rel, _ := mainHdr.getString(mainTagRelease)
	arch, _ := mainHdr.getString(mainTagArch)
	return PackageInfo{
		Name:    name,
		Version: ver,
		Release: rel,
		Arch:    arch,
	}
}

func copyWithCtx(ctx context.Context, dst io.Writer, src io.Reader) (int64, error) {
	buf := make([]byte, 64*1024)
	var total int64
	for {
		if ctx != nil && ctx.Err() != nil {
			return total, ctx.Err()
		}
		nr, rErr := src.Read(buf)
		if nr > 0 {
			nw, wErr := dst.Write(buf[:nr])
			total += int64(nw)
			if wErr != nil {
				return total, wErr
			}
			if nw != nr {
				return total, io.ErrShortWrite
			}
		}
		if rErr != nil {
			if errors.Is(rErr, io.EOF) {
				return total, nil
			}
			return total, rErr
		}
	}
}
