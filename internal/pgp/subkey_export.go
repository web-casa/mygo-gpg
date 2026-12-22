package pgp

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// ErrPrimarySecretStripped is returned when an operation requires the primary private key
// (e.g. rotating/revoking subkeys or generating a revocation certificate) on a subkeys-only key
// whose primary private key is an offline GNU dummy stub.
var ErrPrimarySecretStripped = errors.New("primary private key is offline/stripped (subkeys-only key)")

// PrivateKeyExportMode controls which secret key packets are included when exporting a private key.
type PrivateKeyExportMode string

const (
	ExportModeFull               PrivateKeyExportMode = "full"
	ExportModeSigningSubkeysOnly PrivateKeyExportMode = "signing-subkeys"
	ExportModeAllSubkeys         PrivateKeyExportMode = "all-subkeys"
	ExportModeSelectedSubkeys    PrivateKeyExportMode = "selected-subkeys"
)

const (
	ciPassphraseLength = 32
	ciPassUpper        = "ABCDEFGHJKLMNPQRSTUVWXYZ"
	ciPassLower        = "abcdefghijkmnopqrstuvwxyz"
	ciPassDigits       = "23456789"
	ciPassSymbols      = "!@#%^&*-_=+"
	ciPassAlphabet     = ciPassUpper + ciPassLower + ciPassDigits + ciPassSymbols
)

// ExportPrivateKeyOptions configures private key export including least-privilege subkey stripping.
type ExportPrivateKeyOptions struct {
	UnlockPassphrase          string
	ExportPassphrase          string
	Mode                      PrivateKeyExportMode
	SubkeyIDs                 []string
	IncludeDecrypt            bool
	AllowUnencryptedDangerous bool
	Now                       time.Time
}

// ExportPrivateKeyResult contains the exported private key in armored and single-line Base64 forms
// along with metadata describing what was included or stripped.
type ExportPrivateKeyResult struct {
	Armored            []byte
	Base64             string
	PrimaryFingerprint string
	Mode               PrivateKeyExportMode
	PrimaryStripped    bool
	ExportedSubkeys    []SubkeySummary
	KeyVersion         int
	PostQuantum        bool
}

// GenerateCIStrongPassphrase generates a cryptographically random 32-character passphrase drawn
// via unbiased rejection sampling from a shell-safe high-entropy alphabet (~195 bits of entropy)
// containing at least one uppercase letter, lowercase letter, digit, and symbol.
func GenerateCIStrongPassphrase() (string, error) {
	buf := make([]byte, ciPassphraseLength)

	pick := func(alphabet string) (byte, error) {
		n := len(alphabet)
		limit := 256 - (256 % n)
		var b [1]byte
		for {
			if _, err := rand.Read(b[:]); err != nil {
				return 0, fmt.Errorf("generate random passphrase: %w", err)
			}
			if int(b[0]) < limit {
				return alphabet[int(b[0])%n], nil
			}
		}
	}

	required := []string{ciPassUpper, ciPassLower, ciPassDigits, ciPassSymbols}
	for i, set := range required {
		ch, err := pick(set)
		if err != nil {
			return "", err
		}
		buf[i] = ch
	}
	for i := len(required); i < ciPassphraseLength; i++ {
		ch, err := pick(ciPassAlphabet)
		if err != nil {
			return "", err
		}
		buf[i] = ch
	}

	// Fisher-Yates shuffle using unbiased rejection sampling.
	for i := len(buf) - 1; i > 0; i-- {
		span := i + 1
		limit := 256 - (256 % span)
		var b [1]byte
		for {
			if _, err := rand.Read(b[:]); err != nil {
				return "", fmt.Errorf("shuffle random passphrase: %w", err)
			}
			if int(b[0]) < limit {
				j := int(b[0]) % span
				buf[i], buf[j] = buf[j], buf[i]
				break
			}
		}
	}

	return string(buf), nil
}

// ExportPrivateKeyWithOptions exports a managed private key either in full or with its primary
// private key stripped to a standard GNU dummy stub (S2K mode 101 / "GNU\x01").
// When stripping the primary key, this function fails closed rather than falling back to the
// primary key or exporting unselected/revoked/expired subkeys.
func ExportPrivateKeyWithOptions(rec StoredKeyRecord, opts ExportPrivateKeyOptions) (*ExportPrivateKeyResult, error) {
	if !rec.HasSecret {
		return nil, errors.New("selected key has no secret material")
	}
	if opts.ExportPassphrase == "" && !opts.AllowUnencryptedDangerous {
		return nil, errors.New("export passphrase is required when exporting private keys")
	}

	mode := opts.Mode
	if mode == "" {
		if len(opts.SubkeyIDs) > 0 {
			mode = ExportModeSelectedSubkeys
		} else {
			mode = ExportModeFull
		}
	}
	switch mode {
	case ExportModeFull, ExportModeSigningSubkeysOnly, ExportModeAllSubkeys, ExportModeSelectedSubkeys:
	default:
		return nil, fmt.Errorf("unsupported private key export mode %q", mode)
	}

	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC().Truncate(time.Second)
	}

	entity, err := DecodeRecord(rec, opts.UnlockPassphrase)
	if err != nil {
		return nil, err
	}

	if mode == ExportModeFull {
		if opts.ExportPassphrase != "" {
			cfg := secretProtectionConfig(entity.PrimaryKey, now)
			if err := entity.EncryptPrivateKeys([]byte(opts.ExportPassphrase), cfg); err != nil {
				return nil, fmt.Errorf("encrypt exported private key: %w", err)
			}
		}
		armored, err := SerializeEntityArmored(entity, true)
		if err != nil {
			return nil, err
		}
		primaryStripped := entity.PrivateKey != nil && entity.PrivateKey.Dummy()
		summaryRec := rec
		summaryRec.PrimarySecretStripped = primaryStripped
		summaryRec.PassphraseProtected = opts.ExportPassphrase != ""
		summary := SummarizeEntity(entity, summaryRec, now, DefaultExpiryWarnDays)
		var exportedSubkeys []SubkeySummary
		for _, sk := range summary.Subkeys {
			if sk.HasSecret {
				exportedSubkeys = append(exportedSubkeys, sk)
			}
		}
		armoredBytes := []byte(armored)
		return &ExportPrivateKeyResult{
			Armored:            armoredBytes,
			Base64:             base64.StdEncoding.EncodeToString(armoredBytes),
			PrimaryFingerprint: FingerprintHex(entity.PrimaryKey),
			Mode:               mode,
			PrimaryStripped:    primaryStripped,
			ExportedSubkeys:    exportedSubkeys,
			KeyVersion:         entity.PrimaryKey.Version,
			PostQuantum:        IsV6OrPostQuantumKey(entity.PrimaryKey) || summary.PostQuantum,
		}, nil
	}

	// Subkeys-only export: strip primary private key to GNU dummy stub and fail closed on any issue.
	if entity.Revoked(now) {
		return nil, fmt.Errorf("primary key %s is revoked", rec.Fingerprint)
	}
	if primaryID := entity.PrimaryIdentity(); primaryID != nil && primaryID.Revoked(now) {
		return nil, fmt.Errorf("primary identity of key %s is revoked", rec.Fingerprint)
	}
	if primaryExpired(entity, now) {
		return nil, fmt.Errorf("primary key %s is expired", rec.Fingerprint)
	}
	if err := ValidatePublicKeyPolicy(entity.PrimaryKey); err != nil {
		return nil, fmt.Errorf("primary key %s rejected by algorithm policy: %w", rec.Fingerprint, err)
	}

	selectedIndices, err := selectSubkeysForExport(entity, mode, opts.SubkeyIDs, opts.IncludeDecrypt, now)
	if err != nil {
		return nil, err
	}

	selectedSubkeys := make([]openpgp.Subkey, 0, len(selectedIndices))
	for _, idx := range selectedIndices {
		sk := entity.Subkeys[idx]
		if err := ValidatePublicKeyPolicy(sk.PublicKey); err != nil {
			return nil, fmt.Errorf("subkey %s rejected by algorithm policy: %w", FingerprintHex(sk.PublicKey), err)
		}
		selectedSubkeys = append(selectedSubkeys, sk)
	}

	dummyPrimary, err := makeDummyPrivateKey(entity.PrimaryKey)
	if err != nil {
		return nil, fmt.Errorf("construct GNU dummy primary key: %w", err)
	}

	strippedEntity := &openpgp.Entity{
		PrimaryKey:  entity.PrimaryKey,
		PrivateKey:  dummyPrimary,
		Identities:  entity.Identities,
		Signatures:  entity.Signatures,
		Revocations: entity.Revocations,
		Subkeys:     selectedSubkeys,
	}

	if opts.ExportPassphrase != "" {
		cfg := secretProtectionConfig(entity.PrimaryKey, now)
		if err := strippedEntity.EncryptPrivateKeys([]byte(opts.ExportPassphrase), cfg); err != nil {
			return nil, fmt.Errorf("encrypt exported subkey(s): %w", err)
		}
	}

	armored, err := SerializeEntityArmored(strippedEntity, true)
	if err != nil {
		return nil, err
	}

	// Sanity-verify the serialized output parses back with a GNU dummy primary and exact subkey count.
	parsedCheck, err := openpgp.ReadArmoredKeyRing(strings.NewReader(armored))
	if err != nil || len(parsedCheck) != 1 {
		return nil, fmt.Errorf("internal verification failed: exported subkeys-only key could not be re-parsed: %w", err)
	}
	checked := parsedCheck[0]
	if checked.PrivateKey == nil || !checked.PrivateKey.Dummy() || checked.PrivateKey.PrivateKey != nil {
		return nil, errors.New("internal verification failed: exported primary key is not a GNU dummy stub")
	}
	if len(checked.Subkeys) != len(selectedSubkeys) {
		return nil, fmt.Errorf("internal verification failed: expected %d exported subkeys, got %d", len(selectedSubkeys), len(checked.Subkeys))
	}

	summaryRec := StoredKeyRecord{
		Fingerprint:           FingerprintHex(entity.PrimaryKey),
		HasSecret:             true,
		PrimarySecretStripped: true,
		PassphraseProtected:   opts.ExportPassphrase != "",
		Source:                rec.Source,
		Trusted:               rec.Trusted,
	}
	summary := SummarizeEntity(strippedEntity, summaryRec, now, DefaultExpiryWarnDays)
	armoredBytes := []byte(armored)

	return &ExportPrivateKeyResult{
		Armored:            armoredBytes,
		Base64:             base64.StdEncoding.EncodeToString(armoredBytes),
		PrimaryFingerprint: FingerprintHex(entity.PrimaryKey),
		Mode:               mode,
		PrimaryStripped:    true,
		ExportedSubkeys:    summary.Subkeys,
		KeyVersion:         entity.PrimaryKey.Version,
		PostQuantum:        IsV6OrPostQuantumKey(entity.PrimaryKey) || summary.PostQuantum,
	}, nil
}

func selectSubkeysForExport(
	entity *openpgp.Entity,
	mode PrivateKeyExportMode,
	subkeyIDs []string,
	includeDecrypt bool,
	now time.Time,
) ([]int, error) {
	isActiveSecret := func(sk openpgp.Subkey) bool {
		return sk.PrivateKey != nil &&
			!sk.PrivateKey.Dummy() &&
			sk.Sig != nil &&
			!sk.Revoked(now) &&
			!subkeyExpired(sk, now)
	}

	pickNewest := func(match func(sk openpgp.Subkey) bool) (int, bool) {
		var candidates []int
		for i, sk := range entity.Subkeys {
			if isActiveSecret(sk) && match(sk) {
				candidates = append(candidates, i)
			}
		}
		if len(candidates) == 0 {
			return -1, false
		}
		sort.SliceStable(candidates, func(i, j int) bool {
			ti := entity.Subkeys[candidates[i]].PublicKey.CreationTime
			tj := entity.Subkeys[candidates[j]].PublicKey.CreationTime
			if !ti.Equal(tj) {
				return ti.After(tj)
			}
			return candidates[i] > candidates[j]
		})
		return candidates[0], true
	}

	switch mode {
	case ExportModeSigningSubkeysOnly:
		var selected []int
		seen := make(map[int]bool)
		if !includeDecrypt {
			signIdx, ok := pickNewest(func(sk openpgp.Subkey) bool {
				return sk.Sig.FlagSign && !sk.Sig.FlagEncryptCommunications && !sk.Sig.FlagEncryptStorage
			})
			if !ok {
				if dualIdx, hasDual := pickNewest(func(sk openpgp.Subkey) bool {
					return sk.Sig.FlagSign && (sk.Sig.FlagEncryptCommunications || sk.Sig.FlagEncryptStorage)
				}); hasDual {
					return nil, fmt.Errorf("active signing subkey %s also carries encryption capability; pass --include-decrypt or select it explicitly to acknowledge exporting decryption material", FingerprintHex(entity.Subkeys[dualIdx].PublicKey))
				}
				return nil, errors.New("no active signing subkey available; rotate/add a signing subkey first or export full private key explicitly")
			}
			selected = append(selected, signIdx)
			seen[signIdx] = true
			return selected, nil
		}

		signIdx, ok := pickNewest(func(sk openpgp.Subkey) bool {
			return sk.Sig.FlagSign
		})
		if !ok {
			return nil, errors.New("no active signing subkey available; rotate/add a signing subkey first or export full private key explicitly")
		}
		selected = append(selected, signIdx)
		seen[signIdx] = true

		encIdx, ok := pickNewest(func(sk openpgp.Subkey) bool {
			return sk.Sig.FlagEncryptCommunications || sk.Sig.FlagEncryptStorage
		})
		if !ok {
			return nil, errors.New("no active encryption subkey available to include for decryption")
		}
		if !seen[encIdx] {
			selected = append(selected, encIdx)
		}
		return selected, nil

	case ExportModeAllSubkeys:
		var selected []int
		for i, sk := range entity.Subkeys {
			if isActiveSecret(sk) {
				selected = append(selected, i)
			}
		}
		if len(selected) == 0 {
			return nil, errors.New("no active secret subkeys available to export")
		}
		return selected, nil

	case ExportModeSelectedSubkeys:
		if len(subkeyIDs) == 0 {
			return nil, errors.New("at least one subkey ID is required for selected-subkeys export")
		}
		var selected []int
		seen := make(map[int]bool, len(subkeyIDs))
		for _, q := range subkeyIDs {
			idx, err := findSubkeyIndex(entity, q)
			if err != nil {
				return nil, err
			}
			if seen[idx] {
				continue
			}
			sk := entity.Subkeys[idx]
			skFpr := FingerprintHex(sk.PublicKey)
			if sk.PrivateKey == nil || sk.PrivateKey.Dummy() {
				return nil, fmt.Errorf("subkey %s has no private key material", skFpr)
			}
			if sk.Revoked(now) {
				return nil, fmt.Errorf("subkey %s is revoked", skFpr)
			}
			if subkeyExpired(sk, now) {
				return nil, fmt.Errorf("subkey %s is expired", skFpr)
			}
			if sk.Sig == nil {
				return nil, fmt.Errorf("subkey %s is missing binding signature", skFpr)
			}
			seen[idx] = true
			selected = append(selected, idx)
		}
		return selected, nil

	default:
		return nil, fmt.Errorf("unsupported subkey export mode %q", mode)
	}
}

// makeDummyPrivateKey constructs a standard OpenPGP Secret-Key packet (tag 5) containing the
// primary public key material followed by a GNU Dummy S2K extension (mode 101 / "GNU\x01")
// for either OpenPGP v4 or v6 (RFC 9580) keys, including large post-quantum public keys.
func makeDummyPrivateKey(pub *packet.PublicKey) (*packet.PrivateKey, error) {
	if pub == nil {
		return nil, errors.New("primary public key is nil")
	}
	var pubBuf bytes.Buffer
	if err := pub.Serialize(&pubBuf); err != nil {
		return nil, fmt.Errorf("serialize primary public key: %w", err)
	}
	pubBody, err := extractSinglePacketBody(pubBuf.Bytes())
	if err != nil {
		return nil, fmt.Errorf("extract primary public key body: %w", err)
	}

	var dummySuffix []byte
	switch pub.Version {
	case 4:
		// S2KSHA1 (254), cipher=0 (none), s2k=[GnuS2K(101), hash=0, 'G', 'N', 'U', 1]
		dummySuffix = []byte{byte(packet.S2KSHA1), 0, 101, 0, 'G', 'N', 'U', 1}
	case 6:
		// S2KSHA1 (254), optionalLen=8, cipher=0 (none), s2kLen=6, s2k=[GnuS2K(101), hash=0, 'G', 'N', 'U', 1]
		dummySuffix = []byte{byte(packet.S2KSHA1), 8, 0, 6, 101, 0, 'G', 'N', 'U', 1}
	default:
		return nil, fmt.Errorf("unsupported OpenPGP key version %d for GNU dummy primary key", pub.Version)
	}

	bodyLen := len(pubBody) + len(dummySuffix)
	var framed bytes.Buffer
	framed.Grow(1 + 5 + bodyLen)
	// New-format packet header for tag 5 (Secret-Key Packet): 0x80 | 0x40 | 5 = 0xC5.
	framed.WriteByte(0x80 | 0x40 | 5)
	writeNewFormatLength(&framed, bodyLen)
	framed.Write(pubBody)
	framed.Write(dummySuffix)

	pkt, err := packet.Read(bytes.NewReader(framed.Bytes()))
	if err != nil {
		return nil, fmt.Errorf("parse constructed GNU dummy private key: %w", err)
	}
	dummy, ok := pkt.(*packet.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("expected *packet.PrivateKey, got %T", pkt)
	}
	if !dummy.Dummy() {
		return nil, errors.New("constructed primary key is not recognized as GNU dummy")
	}
	if dummy.PrivateKey != nil || dummy.Encrypted {
		return nil, errors.New("constructed GNU dummy key unexpectedly contains secret material")
	}
	if !bytes.Equal(dummy.Fingerprint, pub.Fingerprint) {
		return nil, errors.New("constructed GNU dummy key fingerprint mismatch")
	}
	return dummy, nil
}

// extractSinglePacketBody parses an OpenPGP old- or new-format packet header and returns its body.
func extractSinglePacketBody(raw []byte) ([]byte, error) {
	if len(raw) < 2 {
		return nil, errors.New("packet too short")
	}
	tagByte := raw[0]
	if tagByte&0x80 == 0 {
		return nil, errors.New("invalid OpenPGP packet tag byte (MSB not set)")
	}
	if tagByte&0x40 == 0 {
		// Old format packet
		lengthType := tagByte & 0x03
		if lengthType == 3 {
			return raw[1:], nil
		}
		lenBytes := 1 << lengthType
		if len(raw) < 1+lenBytes {
			return nil, errors.New("truncated old-format packet length")
		}
		var length int
		for i := range lenBytes {
			length = (length << 8) | int(raw[1+i])
		}
		end := 1 + lenBytes + length
		if end > len(raw) {
			return nil, errors.New("truncated old-format packet body")
		}
		return raw[1+lenBytes : end], nil
	}

	// New format packet
	b0 := raw[1]
	var hdrLen, bodyLen int
	switch {
	case b0 < 192:
		hdrLen = 2
		bodyLen = int(b0)
	case b0 < 224:
		if len(raw) < 3 {
			return nil, errors.New("truncated 2-octet new-format packet length")
		}
		hdrLen = 3
		bodyLen = ((int(b0) - 192) << 8) + int(raw[2]) + 192
	case b0 == 255:
		if len(raw) < 6 {
			return nil, errors.New("truncated 5-octet new-format packet length")
		}
		hdrLen = 6
		bodyLen = int(binary.BigEndian.Uint32(raw[2:6]))
	default:
		return nil, errors.New("partial body length packet is not supported for public key header")
	}
	if bodyLen < 0 || hdrLen+bodyLen > len(raw) {
		return nil, errors.New("truncated new-format packet body")
	}
	return raw[hdrLen : hdrLen+bodyLen], nil
}

func writeNewFormatLength(buf *bytes.Buffer, length int) {
	switch {
	case length < 192:
		buf.WriteByte(byte(length))
	case length < 8384:
		l := length - 192
		buf.WriteByte(byte(192 + (l >> 8)))
		buf.WriteByte(byte(l))
	default:
		var b [5]byte
		b[0] = 255
		binary.BigEndian.PutUint32(b[1:], uint32(length))
		buf.Write(b[:])
	}
}
