package pgp

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/ProtonMail/go-crypto/openpgp/s2k"
	"github.com/web-casa/mygo-gpg/internal/fsutil"
)

type KeyPreset string

const (
	PresetEd25519   KeyPreset = "ed25519"    // OpenPGP v4 EdDSA + Cv25519 (default modern)
	PresetRSA3072   KeyPreset = "rsa3072"    // OpenPGP v4 RSA-3072 (broad legacy RPM compatibility)
	PresetRSA4096   KeyPreset = "rsa4096"    // OpenPGP v4 RSA-4096
	PresetPQCHybrid KeyPreset = "pqc-hybrid" // OpenPGP v6 ML-DSA-65+Ed25519 + ML-KEM-768+X25519
	PresetPQCHigh   KeyPreset = "pqc-high"   // OpenPGP v6 ML-DSA-87+Ed448 + ML-KEM-1024+X448

	DefaultPrimaryLifetime = 3 * 365 * 24 * time.Hour
	DefaultSubkeyLifetime  = 365 * 24 * time.Hour
	DefaultExpiryWarnDays  = 30

	minSuffixQueryLen    = 8
	maxRevokeDescription = 256
)

// ErrV6PackageSigningUnsupported is returned when an OpenPGP v6 or post-quantum key is used for
// RPM/APT signing without explicit experimental opt-in.
var ErrV6PackageSigningUnsupported = errors.New("target RPM/APT verifiers may not support OpenPGP v6/post-quantum signatures; use a v4 key or pass --allow-v6-experimental if your target verifier supports v6/PQC")

// IsPostQuantumAlgorithm reports whether algo is a post-quantum or PQC-hybrid OpenPGP algorithm.
func IsPostQuantumAlgorithm(algo packet.PublicKeyAlgorithm) bool {
	switch algo {
	case packet.PubKeyAlgoMldsa65Ed25519,
		packet.PubKeyAlgoMldsa87Ed448,
		packet.PubKeyAlgoMlkem768X25519,
		packet.PubKeyAlgoMlkem1024X448,
		packet.PubKeyAlgoSlhdsaShake128s,
		packet.PubKeyAlgoSlhdsaShake128f,
		packet.PubKeyAlgoSlhdsaShake256s:
		return true
	default:
		return false
	}
}

// IsV6OrPostQuantumKey reports whether pk uses OpenPGP v6 format or a post-quantum algorithm.
func IsV6OrPostQuantumKey(pk *packet.PublicKey) bool {
	return pk != nil && (pk.Version == 6 || IsPostQuantumAlgorithm(pk.PubKeyAlgo))
}

// IsV6Preset reports whether preset generates OpenPGP v6 post-quantum keys.
func IsV6Preset(preset KeyPreset) bool {
	return preset == PresetPQCHybrid || preset == PresetPQCHigh
}

// PreferredSignatureHash returns SHA-512 for high-security 256-bit-category algorithms and SHA-256 otherwise.
func PreferredSignatureHash(pk *packet.PublicKey) crypto.Hash {
	if pk != nil {
		switch pk.PubKeyAlgo {
		case packet.PubKeyAlgoMldsa87Ed448, packet.PubKeyAlgoEd448, packet.PubKeyAlgoSlhdsaShake256s:
			return crypto.SHA512
		}
	}
	return crypto.SHA256
}

type KeySource string

const (
	SourceManaged   KeySource = "managed"
	SourceImported  KeySource = "imported"
	SourceWKD       KeySource = "wkd"
	SourceKeyserver KeySource = "keyserver"
	SourceMigrated  KeySource = "migrated"
)

type GenerateOptions struct {
	Name            string
	Email           string
	Comment         string
	Preset          KeyPreset
	PrimaryLifetime time.Duration
	SigningLifetime time.Duration
	EncryptLifetime time.Duration
	// Optional independent passphrase protecting this specific private key inside the vault.
	// When empty, the private key is protected solely by the vault's rootKey encryption layer.
	Passphrase string
}

type StoredKeyRecord struct {
	Fingerprint           string    `json:"fingerprint"`
	HasSecret             bool      `json:"has_secret"`
	PrimarySecretStripped bool      `json:"primary_secret_stripped,omitempty"`
	PassphraseProtected   bool      `json:"passphrase_protected"`
	Source                KeySource `json:"source"`
	Trusted               bool      `json:"trusted"`
	ArmoredMaterial       string    `json:"armored_material"`
	RevocationCert        string    `json:"revocation_cert,omitempty"`
	AddedAt               time.Time `json:"added_at"`
	UpdatedAt             time.Time `json:"updated_at"`
}

type KeySummary struct {
	Fingerprint           string          `json:"fingerprint"`
	KeyID                 string          `json:"key_id"`
	KeyVersion            int             `json:"key_version,omitempty"`
	PostQuantum           bool            `json:"post_quantum,omitempty"`
	UserID                string          `json:"user_id"`
	Algorithm             string          `json:"algorithm"`
	Status                string          `json:"status"` // active, expired, revoked
	HasSecret             bool            `json:"has_secret"`
	PrimarySecretStripped bool            `json:"primary_secret_stripped,omitempty"`
	PassphraseProtected   bool            `json:"passphrase_protected"`
	HasRevocationCert     bool            `json:"has_revocation_cert"`
	Source                KeySource       `json:"source"`
	Trusted               bool            `json:"trusted"`
	CreatedAt             time.Time       `json:"created_at"`
	ExpiresAt             *time.Time      `json:"expires_at,omitempty"`
	ExpiringSoon          bool            `json:"expiring_soon"`
	Capabilities          string          `json:"capabilities"`
	Subkeys               []SubkeySummary `json:"subkeys"`
}

type SubkeySummary struct {
	Fingerprint  string     `json:"fingerprint"`
	KeyID        string     `json:"key_id"`
	KeyVersion   int        `json:"key_version,omitempty"`
	PostQuantum  bool       `json:"post_quantum,omitempty"`
	Algorithm    string     `json:"algorithm"`
	Status       string     `json:"status"` // active, expired, revoked
	CreatedAt    time.Time  `json:"created_at"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	ExpiringSoon bool       `json:"expiring_soon"`
	Capabilities string     `json:"capabilities"`
	HasSecret    bool       `json:"has_secret"`
}

func ParseRevokeReason(value string) (packet.ReasonForRevocation, string, error) {
	v := strings.ToLower(strings.TrimSpace(value))
	switch v {
	case "", "3", "unused", "no-longer-used", "retired":
		return packet.KeyRetired, "3", nil
	case "0", "unspecified":
		return packet.NoReason, "0", nil
	case "1", "compromised":
		return packet.KeyCompromised, "1", nil
	case "2", "superseded":
		return packet.KeySuperseded, "2", nil
	default:
		return 0, "", fmt.Errorf("unsupported revocation reason %q (use 0/unspecified, 1/compromised, 2/superseded, 3/unused)", value)
	}
}

func argon2S2KConfig() *s2k.Config {
	return &s2k.Config{
		S2KMode: s2k.Argon2S2K,
		Argon2Config: &s2k.Argon2Config{
			NumberOfPasses:      3,
			DegreeOfParallelism: 4,
			Memory:              64 * 1024,
		},
	}
}

func secretProtectionConfig(pk *packet.PublicKey, now time.Time) *packet.Config {
	isV6 := pk != nil && pk.Version == 6
	cfg := &packet.Config{
		DefaultHash:   PreferredSignatureHash(pk),
		DefaultCipher: packet.CipherAES256,
		V6Keys:        isV6,
		Time:          func() time.Time { return now },
	}
	if isV6 {
		cfg.AEADConfig = &packet.AEADConfig{DefaultMode: packet.AEADModeOCB}
		cfg.S2KConfig = argon2S2KConfig()
	} else {
		cfg.S2KConfig = &s2k.Config{
			Hash:     crypto.SHA256,
			S2KCount: 16777216,
		}
	}
	return cfg
}

func keyConfigForPreset(preset KeyPreset, lifetime time.Duration, now time.Time) (*packet.Config, error) {
	cfg := &packet.Config{
		DefaultHash:   crypto.SHA256,
		DefaultCipher: packet.CipherAES256,
		V6Keys:        false, // Lock OpenPGP v4 for universal gpgv / RPM / APT compatibility.
		Time:          func() time.Time { return now },
		S2KConfig: &s2k.Config{
			Hash:     crypto.SHA256,
			S2KCount: 16777216,
		},
	}
	if lifetime > 0 {
		cfg.KeyLifetimeSecs = uint32(lifetime / time.Second)
	}
	switch preset {
	case "", PresetEd25519:
		cfg.Algorithm = packet.PubKeyAlgoEdDSA
		cfg.Curve = packet.Curve25519
	case PresetRSA3072:
		cfg.Algorithm = packet.PubKeyAlgoRSA
		cfg.RSABits = 3072
	case PresetRSA4096:
		cfg.Algorithm = packet.PubKeyAlgoRSA
		cfg.RSABits = 4096
	case PresetPQCHybrid:
		cfg.V6Keys = true
		cfg.Algorithm = packet.PubKeyAlgoMldsa65Ed25519
		cfg.DefaultHash = crypto.SHA256
		cfg.DefaultCipher = packet.CipherAES256
		cfg.AEADConfig = &packet.AEADConfig{DefaultMode: packet.AEADModeOCB}
		cfg.S2KConfig = argon2S2KConfig()
	case PresetPQCHigh:
		cfg.V6Keys = true
		cfg.Algorithm = packet.PubKeyAlgoMldsa87Ed448
		cfg.DefaultHash = crypto.SHA512
		cfg.DefaultCipher = packet.CipherAES256
		cfg.AEADConfig = &packet.AEADConfig{DefaultMode: packet.AEADModeOCB}
		cfg.S2KConfig = argon2S2KConfig()
	default:
		return nil, fmt.Errorf("unsupported key preset %q (use ed25519, rsa3072, rsa4096, pqc-hybrid, or pqc-high)", preset)
	}
	return cfg, nil
}

// GenerateKey creates an OpenPGP v4 or v6 PQC-hybrid keypair with:
// - Primary key (default 3y),
// - Encryption subkey (default 1y),
// - Dedicated signing subkey with 0x19 primary-key back-signature (default 1y),
// - Standalone ASCII-armored primary revocation certificate.
func GenerateKey(opts GenerateOptions) (*StoredKeyRecord, *KeySummary, error) {
	name := SanitizeUIDComponent(opts.Name)
	email := SanitizeUIDComponent(opts.Email)
	comment := SanitizeUIDComponent(opts.Comment)
	if name == "" {
		return nil, nil, errors.New("key name is required")
	}
	if email == "" || !strings.Contains(email, "@") {
		return nil, nil, errors.New("valid key email is required")
	}
	if opts.Preset == "" {
		opts.Preset = PresetEd25519
	}
	if opts.PrimaryLifetime == 0 {
		opts.PrimaryLifetime = DefaultPrimaryLifetime
	}
	if opts.SigningLifetime == 0 {
		opts.SigningLifetime = DefaultSubkeyLifetime
	}
	if opts.EncryptLifetime == 0 {
		opts.EncryptLifetime = DefaultSubkeyLifetime
	}

	now := time.Now().UTC().Truncate(time.Second)
	primaryCfg, err := keyConfigForPreset(opts.Preset, opts.PrimaryLifetime, now)
	if err != nil {
		return nil, nil, err
	}

	entity, err := openpgp.NewEntity(name, comment, email, primaryCfg)
	if err != nil {
		return nil, nil, fmt.Errorf("generate primary OpenPGP key: %w", err)
	}

	// Adjust initial encryption subkey lifetime to EncryptLifetime if different from primary.
	if len(entity.Subkeys) > 0 && opts.EncryptLifetime != opts.PrimaryLifetime {
		encLifetime := uint32(opts.EncryptLifetime / time.Second)
		encCfg, err := keyConfigForPreset(opts.Preset, opts.EncryptLifetime, now)
		if err != nil {
			return nil, nil, err
		}
		entity.Subkeys[0].Sig.KeyLifetimeSecs = &encLifetime
		if err := entity.Subkeys[0].Sig.SignKey(entity.Subkeys[0].PublicKey, entity.PrivateKey, encCfg); err != nil {
			return nil, nil, fmt.Errorf("re-sign encryption subkey lifetime: %w", err)
		}
	}

	// Add dedicated signing subkey (ProtonMail/go-crypto automatically attaches 0x19 back-signature).
	signCfg, err := keyConfigForPreset(opts.Preset, opts.SigningLifetime, now)
	if err != nil {
		return nil, nil, err
	}
	if err := entity.AddSigningSubkey(signCfg); err != nil {
		return nil, nil, fmt.Errorf("add signing subkey: %w", err)
	}

	// Build standalone revocation certificate without mutating the live entity.
	revCert, err := GenerateRevocationCertificate(entity, packet.NoReason, "Pre-generated primary key revocation certificate", now)
	if err != nil {
		return nil, nil, fmt.Errorf("generate revocation certificate: %w", err)
	}

	protected := false
	if opts.Passphrase != "" {
		if err := entity.EncryptPrivateKeys([]byte(opts.Passphrase), primaryCfg); err != nil {
			return nil, nil, fmt.Errorf("encrypt private key with independent passphrase: %w", err)
		}
		protected = true
	}

	armored, err := SerializeEntityArmored(entity, true)
	if err != nil {
		return nil, nil, err
	}
	fpr := FingerprintHex(entity.PrimaryKey)
	rec := &StoredKeyRecord{
		Fingerprint:         fpr,
		HasSecret:           true,
		PassphraseProtected: protected,
		Source:              SourceManaged,
		Trusted:             true,
		ArmoredMaterial:     armored,
		RevocationCert:      revCert,
		AddedAt:             now,
		UpdatedAt:           now,
	}
	summary := SummarizeEntity(entity, *rec, now, DefaultExpiryWarnDays)
	return rec, &summary, nil
}

// GenerateRevocationCertificate creates a standalone ASCII-armored primary key revocation certificate
// without marking the input entity as revoked.
func GenerateRevocationCertificate(entity *openpgp.Entity, reason packet.ReasonForRevocation, reasonText string, now time.Time) (string, error) {
	if entity == nil || entity.PrivateKey == nil {
		return "", errors.New("primary private key is required to generate revocation certificate")
	}
	if entity.PrivateKey.Dummy() {
		return "", ErrPrimarySecretStripped
	}
	if entity.PrivateKey.Encrypted {
		return "", errors.New("primary private key must be unlocked before generating revocation certificate")
	}
	isV6 := entity.PrimaryKey.Version == 6
	hashAlgo := PreferredSignatureHash(entity.PrimaryKey)
	revSig := &packet.Signature{
		Version:              entity.PrimaryKey.Version,
		SigType:              packet.SigTypeKeyRevocation,
		PubKeyAlgo:           entity.PrimaryKey.PubKeyAlgo,
		Hash:                 hashAlgo,
		CreationTime:         now,
		IssuerKeyVersion:     uint8(entity.PrimaryKey.Version),
		IssuerFingerprint:    entity.PrimaryKey.Fingerprint,
		RevocationReason:     &reason,
		RevocationReasonText: reasonText,
	}
	if !isV6 {
		revSig.IssuerKeyId = &entity.PrimaryKey.KeyId
	}
	if err := revSig.RevokeKey(entity.PrimaryKey, entity.PrivateKey, &packet.Config{
		DefaultHash: hashAlgo,
		V6Keys:      isV6,
		Time:        func() time.Time { return now },
	}); err != nil {
		return "", err
	}
	var buf bytes.Buffer
	w, err := armor.EncodeWithChecksumOption(&buf, openpgp.PublicKeyType, map[string]string{
		"Comment": "OpenPGP revocation certificate generated by mygo-gpg",
	}, !isV6)
	if err != nil {
		return "", err
	}
	if err := revSig.Serialize(w); err != nil {
		_ = w.Close()
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// RotateSigningSubkey appends a fresh signing subkey with 0x19 back-signature.
func RotateSigningSubkey(rec StoredKeyRecord, preset KeyPreset, lifetime time.Duration, passphrase string) (*StoredKeyRecord, *KeySummary, error) {
	if rec.PrimarySecretStripped {
		return nil, nil, ErrPrimarySecretStripped
	}
	entity, err := DecodeRecord(rec, passphrase)
	if err != nil {
		return nil, nil, err
	}
	if entity.PrivateKey != nil && entity.PrivateKey.Dummy() {
		return nil, nil, ErrPrimarySecretStripped
	}
	if !rec.HasSecret || entity.PrivateKey == nil {
		return nil, nil, errors.New("cannot rotate subkey without primary private key")
	}
	if preset == "" {
		preset = inferPreset(entity.PrimaryKey)
	}
	if err := validateSameVersionRotation(entity.PrimaryKey, preset); err != nil {
		return nil, nil, err
	}
	if lifetime <= 0 {
		lifetime = DefaultSubkeyLifetime
	}
	now := time.Now().UTC().Truncate(time.Second)
	cfg, err := keyConfigForRotation(entity.PrimaryKey, preset, lifetime, now)
	if err != nil {
		return nil, nil, err
	}
	if err := entity.AddSigningSubkey(cfg); err != nil {
		return nil, nil, fmt.Errorf("add rotated signing subkey: %w", err)
	}
	return reserializeUpdatedSecret(entity, rec, cfg, passphrase, now)
}

// RotateEncryptionSubkey appends a fresh encryption subkey while preserving older encryption subkeys
// so historical ciphertexts remain decryptable.
func RotateEncryptionSubkey(rec StoredKeyRecord, preset KeyPreset, lifetime time.Duration, passphrase string) (*StoredKeyRecord, *KeySummary, error) {
	if rec.PrimarySecretStripped {
		return nil, nil, ErrPrimarySecretStripped
	}
	entity, err := DecodeRecord(rec, passphrase)
	if err != nil {
		return nil, nil, err
	}
	if entity.PrivateKey != nil && entity.PrivateKey.Dummy() {
		return nil, nil, ErrPrimarySecretStripped
	}
	if !rec.HasSecret || entity.PrivateKey == nil {
		return nil, nil, errors.New("cannot rotate subkey without primary private key")
	}
	if preset == "" {
		preset = inferPreset(entity.PrimaryKey)
	}
	if err := validateSameVersionRotation(entity.PrimaryKey, preset); err != nil {
		return nil, nil, err
	}
	if lifetime <= 0 {
		lifetime = DefaultSubkeyLifetime
	}
	now := time.Now().UTC().Truncate(time.Second)
	cfg, err := keyConfigForRotation(entity.PrimaryKey, preset, lifetime, now)
	if err != nil {
		return nil, nil, err
	}
	if err := entity.AddEncryptionSubkey(cfg); err != nil {
		return nil, nil, fmt.Errorf("add rotated encryption subkey: %w", err)
	}
	return reserializeUpdatedSecret(entity, rec, cfg, passphrase, now)
}

func keyConfigForRotation(primary *packet.PublicKey, preset KeyPreset, lifetime time.Duration, now time.Time) (*packet.Config, error) {
	if primary != nil && primary.Version == 6 && !IsPostQuantumAlgorithm(primary.PubKeyAlgo) {
		switch primary.PubKeyAlgo {
		case packet.PubKeyAlgoEd25519, packet.PubKeyAlgoEd448:
			cfg := &packet.Config{
				DefaultHash:   PreferredSignatureHash(primary),
				DefaultCipher: packet.CipherAES256,
				V6Keys:        true,
				Algorithm:     primary.PubKeyAlgo,
				Time:          func() time.Time { return now },
				AEADConfig:    &packet.AEADConfig{DefaultMode: packet.AEADModeOCB},
				S2KConfig:     argon2S2KConfig(),
			}
			if lifetime > 0 {
				cfg.KeyLifetimeSecs = uint32(lifetime / time.Second)
			}
			return cfg, nil
		}
	}
	return keyConfigForPreset(preset, lifetime, now)
}

func validateSameVersionRotation(primary *packet.PublicKey, preset KeyPreset) error {
	isV6Key := primary != nil && primary.Version == 6
	isV6Preset := IsV6Preset(preset)
	if isV6Key != isV6Preset {
		presetVer := "v4"
		if isV6Preset {
			presetVer = "v6"
		}
		return fmt.Errorf("cannot rotate OpenPGP v%d primary key using %s preset %q (same-version rotation required)", primary.Version, presetVer, preset)
	}
	return nil
}

// RevokeSubkey creates a cryptographic subkey revocation signature on the matched subkey.
func RevokeSubkey(rec StoredKeyRecord, subkeyQuery, reasonInput, description, passphrase string) (*StoredKeyRecord, *KeySummary, error) {
	if len(description) > maxRevokeDescription || strings.ContainsAny(description, "\r\n\x00") {
		return nil, nil, errors.New("revocation description must be a single line up to 256 bytes")
	}
	reason, _, err := ParseRevokeReason(reasonInput)
	if err != nil {
		return nil, nil, err
	}
	if rec.PrimarySecretStripped {
		return nil, nil, ErrPrimarySecretStripped
	}
	entity, err := DecodeRecord(rec, passphrase)
	if err != nil {
		return nil, nil, err
	}
	if entity.PrivateKey != nil && entity.PrivateKey.Dummy() {
		return nil, nil, ErrPrimarySecretStripped
	}
	if !rec.HasSecret || entity.PrivateKey == nil {
		return nil, nil, errors.New("cannot revoke subkey without primary private key")
	}
	subIdx, err := findSubkeyIndex(entity, subkeyQuery)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().UTC().Truncate(time.Second)
	if entity.Subkeys[subIdx].Revoked(now) {
		return nil, nil, fmt.Errorf("subkey %s is already revoked", FingerprintHex(entity.Subkeys[subIdx].PublicKey))
	}
	cfg := secretProtectionConfig(entity.PrimaryKey, now)
	if err := entity.RevokeSubkey(&entity.Subkeys[subIdx], reason, description, cfg); err != nil {
		return nil, nil, fmt.Errorf("revoke subkey: %w", err)
	}
	return reserializeUpdatedSecret(entity, rec, cfg, passphrase, now)
}

func reserializeUpdatedSecret(entity *openpgp.Entity, rec StoredKeyRecord, cfg *packet.Config, passphrase string, now time.Time) (*StoredKeyRecord, *KeySummary, error) {
	if rec.PassphraseProtected {
		if passphrase == "" {
			return nil, nil, errors.New("passphrase is required to re-encrypt protected private key")
		}
		if err := entity.EncryptPrivateKeys([]byte(passphrase), cfg); err != nil {
			return nil, nil, err
		}
	}
	armored, err := SerializeEntityArmored(entity, true)
	if err != nil {
		return nil, nil, err
	}
	updated := rec
	updated.ArmoredMaterial = armored
	updated.UpdatedAt = now
	summary := SummarizeEntity(entity, updated, now, DefaultExpiryWarnDays)
	return &updated, &summary, nil
}

// ParseKeyMaterial parses armored or binary OpenPGP public/private keys into StoredKeyRecords.
func ParseKeyMaterial(data []byte, source KeySource, trusted bool) ([]StoredKeyRecord, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("key material is empty")
	}
	var entities openpgp.EntityList
	var err error
	if bytes.Contains(data, []byte("-----BEGIN PGP ")) {
		entities, err = openpgp.ReadArmoredKeyRing(bytes.NewReader(data))
	} else {
		entities, err = openpgp.ReadKeyRing(bytes.NewReader(data))
	}
	if err != nil {
		return nil, fmt.Errorf("parse OpenPGP key material: %w", err)
	}
	if len(entities) == 0 {
		return nil, errors.New("no OpenPGP keys found in input")
	}
	now := time.Now().UTC()
	out := make([]StoredKeyRecord, 0, len(entities))
	for _, entity := range entities {
		primaryHasSecret := entity.PrivateKey != nil && !entity.PrivateKey.Dummy()
		primaryStripped := entity.PrivateKey != nil && entity.PrivateKey.Dummy()
		hasSubkeySecret := false
		for _, sk := range entity.Subkeys {
			if sk.PrivateKey != nil && !sk.PrivateKey.Dummy() {
				hasSubkeySecret = true
				break
			}
		}
		hasSecret := primaryHasSecret || hasSubkeySecret
		protected := primaryHasSecret && entity.PrivateKey.Encrypted
		if hasSecret && !protected {
			for _, sk := range entity.Subkeys {
				if sk.PrivateKey != nil && !sk.PrivateKey.Dummy() && sk.PrivateKey.Encrypted {
					protected = true
					break
				}
			}
		}
		armored, err := SerializeEntityArmored(entity, hasSecret)
		if err != nil {
			return nil, err
		}
		out = append(out, StoredKeyRecord{
			Fingerprint:           FingerprintHex(entity.PrimaryKey),
			HasSecret:             hasSecret,
			PrimarySecretStripped: primaryStripped,
			PassphraseProtected:   protected,
			Source:                source,
			Trusted:               trusted,
			ArmoredMaterial:       armored,
			AddedAt:               now,
			UpdatedAt:             now,
		})
	}
	return out, nil
}

// SerializeEntityArmored serializes an entity as ASCII-armored public or private key block
// without mutating existing encrypted private keys.
func SerializeEntityArmored(entity *openpgp.Entity, includePrivate bool) (string, error) {
	var buf bytes.Buffer
	blockType := openpgp.PublicKeyType
	if includePrivate {
		blockType = openpgp.PrivateKeyType
	}
	doChecksum := entity == nil || entity.PrimaryKey == nil || entity.PrimaryKey.Version < 6
	w, err := armor.EncodeWithChecksumOption(&buf, blockType, nil, doChecksum)
	if err != nil {
		return "", err
	}
	if includePrivate {
		if err := entity.SerializePrivateWithoutSigning(w, nil); err != nil {
			_ = w.Close()
			return "", err
		}
	} else {
		if err := entity.Serialize(w); err != nil {
			_ = w.Close()
			return "", err
		}
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// ExportPublicKey writes the public portion of rec in ASCII armor or raw binary (.gpg) format.
func ExportPublicKey(rec StoredKeyRecord, armored bool) ([]byte, error) {
	entity, err := DecodeRecordPublic(rec)
	if err != nil {
		return nil, err
	}
	if armored {
		s, err := SerializeEntityArmored(entity, false)
		return []byte(s), err
	}
	var buf bytes.Buffer
	if err := entity.Serialize(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ExportPrivateKey exports a managed private key. By default exportPassphrase is mandatory so private
// keys never leave the vault unencrypted unless allowUnencryptedDangerous is explicitly set.
func ExportPrivateKey(rec StoredKeyRecord, unlockPassphrase, exportPassphrase string, allowUnencryptedDangerous bool) ([]byte, error) {
	res, err := ExportPrivateKeyWithOptions(rec, ExportPrivateKeyOptions{
		UnlockPassphrase:          unlockPassphrase,
		ExportPassphrase:          exportPassphrase,
		Mode:                      ExportModeFull,
		AllowUnencryptedDangerous: allowUnencryptedDangerous,
	})
	if err != nil {
		return nil, err
	}
	return res.Armored, nil
}

// DecodeRecordPublic parses rec into an openpgp.Entity without decrypting protected private keys.
func DecodeRecordPublic(rec StoredKeyRecord) (*openpgp.Entity, error) {
	entities, err := openpgp.ReadArmoredKeyRing(strings.NewReader(rec.ArmoredMaterial))
	if err != nil {
		return nil, fmt.Errorf("decode stored key %s: %w", rec.Fingerprint, err)
	}
	if len(entities) == 0 {
		return nil, fmt.Errorf("stored key %s contains no OpenPGP entities", rec.Fingerprint)
	}
	return entities[0], nil
}

// DecodeRecord parses rec and decrypts private keys using passphrase when protected.
func DecodeRecord(rec StoredKeyRecord, passphrase string) (*openpgp.Entity, error) {
	entity, err := DecodeRecordPublic(rec)
	if err != nil {
		return nil, err
	}
	if rec.HasSecret {
		needsDecrypt := entity.PrivateKey != nil && !entity.PrivateKey.Dummy() && entity.PrivateKey.Encrypted
		if !needsDecrypt {
			for _, sk := range entity.Subkeys {
				if sk.PrivateKey != nil && !sk.PrivateKey.Dummy() && sk.PrivateKey.Encrypted {
					needsDecrypt = true
					break
				}
			}
		}
		if needsDecrypt {
			if passphrase == "" {
				return nil, fmt.Errorf("key %s requires its independent passphrase", rec.Fingerprint)
			}
			if err := entity.DecryptPrivateKeys([]byte(passphrase)); err != nil {
				return nil, fmt.Errorf("invalid passphrase for key %s", rec.Fingerprint)
			}
		}
	}
	return entity, nil
}

// BuildPublicKeyRing decodes all records into an openpgp.EntityList.
func BuildPublicKeyRing(records []StoredKeyRecord) (openpgp.EntityList, error) {
	list := make(openpgp.EntityList, 0, len(records))
	for _, rec := range records {
		entity, err := DecodeRecordPublic(rec)
		if err != nil {
			return nil, err
		}
		list = append(list, entity)
	}
	return list, nil
}

// BuildTrustedPublicKeyRing decodes ONLY records with Trusted == true for cryptographic verification.
func BuildTrustedPublicKeyRing(records []StoredKeyRecord) (openpgp.EntityList, error) {
	list := make(openpgp.EntityList, 0, len(records))
	for _, rec := range records {
		if !rec.Trusted {
			continue
		}
		entity, err := DecodeRecordPublic(rec)
		if err != nil {
			return nil, err
		}
		list = append(list, entity)
	}
	return list, nil
}

// SelectSigningKey resolves an active, non-expired, non-revoked signing key (preferring newest active
// signing subkey unless subkeyQuery is explicitly specified).
func SelectSigningKey(records []StoredKeyRecord, keyQuery, subkeyQuery, passphrase string, now time.Time) (*openpgp.Entity, *packet.PrivateKey, StoredKeyRecord, error) {
	rec, err := FindKeyRecord(records, keyQuery, true)
	if err != nil {
		return nil, nil, StoredKeyRecord{}, err
	}
	entity, err := DecodeRecord(*rec, passphrase)
	if err != nil {
		return nil, nil, StoredKeyRecord{}, err
	}
	if entity.Revoked(now) {
		return nil, nil, StoredKeyRecord{}, fmt.Errorf("primary key %s is revoked", rec.Fingerprint)
	}
	if primaryExpired(entity, now) {
		return nil, nil, StoredKeyRecord{}, fmt.Errorf("primary key %s is expired", rec.Fingerprint)
	}
	primaryID := entity.PrimaryIdentity()
	if primaryID != nil && primaryID.Revoked(now) {
		return nil, nil, StoredKeyRecord{}, fmt.Errorf("primary identity of key %s is revoked", rec.Fingerprint)
	}
	selfSig, _ := entity.PrimarySelfSignature()
	if selfSig != nil && !IsStrongSignatureHash(selfSig.Hash) {
		return nil, nil, StoredKeyRecord{}, fmt.Errorf("primary key %s self-signature uses weak or disallowed hash: %s", rec.Fingerprint, selfSig.Hash)
	}
	if err := ValidatePublicKeyPolicy(entity.PrimaryKey); err != nil {
		return nil, nil, StoredKeyRecord{}, fmt.Errorf("primary key %s rejected by algorithm policy: %w", rec.Fingerprint, err)
	}

	var selectedPriv *packet.PrivateKey
	if strings.TrimSpace(subkeyQuery) != "" {
		idx, err := findSubkeyIndex(entity, subkeyQuery)
		if err != nil {
			return nil, nil, StoredKeyRecord{}, err
		}
		sk := entity.Subkeys[idx]
		if sk.PrivateKey == nil || sk.PrivateKey.Dummy() {
			return nil, nil, StoredKeyRecord{}, fmt.Errorf("subkey %s has no private key material", FingerprintHex(sk.PublicKey))
		}
		if sk.Revoked(now) || subkeyExpired(sk, now) {
			return nil, nil, StoredKeyRecord{}, fmt.Errorf("subkey %s is revoked or expired", FingerprintHex(sk.PublicKey))
		}
		if sk.Sig == nil || !sk.Sig.FlagSign {
			return nil, nil, StoredKeyRecord{}, fmt.Errorf("subkey %s does not have signing capability", FingerprintHex(sk.PublicKey))
		}
		if !IsStrongSignatureHash(sk.Sig.Hash) {
			return nil, nil, StoredKeyRecord{}, fmt.Errorf("subkey %s binding signature uses weak or disallowed hash: %s", FingerprintHex(sk.PublicKey), sk.Sig.Hash)
		}
		selectedPriv = sk.PrivateKey
	} else {
		// Prefer newest active signing subkey; on same-second ties prefer the later-added subkey.
		type indexedSubkey struct {
			sk  openpgp.Subkey
			idx int
		}
		var candidates []indexedSubkey
		for i, sk := range entity.Subkeys {
			if sk.PrivateKey == nil || sk.PrivateKey.Dummy() || sk.Revoked(now) || subkeyExpired(sk, now) {
				continue
			}
			if sk.Sig != nil && sk.Sig.FlagSign && IsStrongSignatureHash(sk.Sig.Hash) {
				candidates = append(candidates, indexedSubkey{sk: sk, idx: i})
			}
		}
		if len(candidates) > 0 {
			sort.SliceStable(candidates, func(i, j int) bool {
				ti := candidates[i].sk.PublicKey.CreationTime
				tj := candidates[j].sk.PublicKey.CreationTime
				if !ti.Equal(tj) {
					return ti.After(tj)
				}
				return candidates[i].idx > candidates[j].idx
			})
			selectedPriv = candidates[0].sk.PrivateKey
		} else if entity.PrivateKey != nil && !entity.PrivateKey.Dummy() {
			// Fallback to primary key only if it itself has signing capability.
			if selfSig != nil && selfSig.FlagSign {
				selectedPriv = entity.PrivateKey
			}
		}
	}
	if selectedPriv == nil {
		if entity.PrivateKey != nil && entity.PrivateKey.Dummy() {
			return nil, nil, StoredKeyRecord{}, fmt.Errorf("%w: no active signing subkey found on %s", ErrPrimarySecretStripped, rec.Fingerprint)
		}
		return nil, nil, StoredKeyRecord{}, fmt.Errorf("no active signing key/subkey found on %s", rec.Fingerprint)
	}
	if err := ValidatePublicKeyPolicy(&selectedPriv.PublicKey); err != nil {
		return nil, nil, StoredKeyRecord{}, fmt.Errorf("signing key %s rejected by algorithm policy: %w", FingerprintHex(&selectedPriv.PublicKey), err)
	}
	return entity, selectedPriv, *rec, nil
}

// FindKeyRecord resolves a key by exact fingerprint/keyID, 0x-prefixed hex, or >=8 hex suffix with ambiguity checks.
func FindKeyRecord(records []StoredKeyRecord, query string, secretOnly bool) (*StoredKeyRecord, error) {
	query = strings.TrimSpace(query)
	var pool []StoredKeyRecord
	for _, r := range records {
		if secretOnly && !r.HasSecret {
			continue
		}
		pool = append(pool, r)
	}
	if query == "" {
		if len(pool) == 1 {
			c := pool[0]
			return &c, nil
		}
		if len(pool) == 0 {
			return nil, errors.New("no matching keys available")
		}
		return nil, errors.New("multiple keys available; specify a fingerprint or key ID")
	}

	norm := normalizeKeyQuery(query)
	entities := make([]*openpgp.Entity, len(pool))
	for i, r := range pool {
		if ent, err := DecodeRecordPublic(r); err == nil {
			entities[i] = ent
		}
	}
	return matchKeyRecord(pool, entities, query, norm)
}

func matchKeyRecord(pool []StoredKeyRecord, entities []*openpgp.Entity, query, norm string) (*StoredKeyRecord, error) {
	isFullFpr := (len(norm) == 40 || len(norm) == 64) && isHex(norm)
	var exactFull []StoredKeyRecord
	seenFull := make(map[string]bool)
	var matches []StoredKeyRecord
	seenMatch := make(map[string]bool)
	for i, r := range pool {
		entity := entities[i]
		if entity == nil {
			continue
		}
		dedupKey := r.Fingerprint
		if dedupKey == "" {
			dedupKey = fmt.Sprintf("#%d", i)
		}
		if isFullFpr && entityMatchesFullFingerprint(entity, norm) {
			if !seenFull[dedupKey] {
				seenFull[dedupKey] = true
				exactFull = append(exactFull, r)
			}
			continue
		}
		if entityMatchesExact(entity, norm) || entityMatchesSuffix(entity, norm) {
			if !seenMatch[dedupKey] {
				seenMatch[dedupKey] = true
				matches = append(matches, r)
			}
		}
	}
	if isFullFpr && len(exactFull) > 0 {
		if len(exactFull) == 1 {
			c := exactFull[0]
			return &c, nil
		}
		return nil, fmt.Errorf("ambiguous key query %q matches %d keys", query, len(exactFull))
	}
	if len(matches) == 1 {
		c := matches[0]
		return &c, nil
	}
	if len(matches) > 1 {
		return nil, fmt.Errorf("ambiguous key query %q matches %d keys; provide a longer fingerprint", query, len(matches))
	}
	return nil, fmt.Errorf("key %q not found", query)
}

func SummarizeEntity(entity *openpgp.Entity, rec StoredKeyRecord, now time.Time, warnDays int) KeySummary {
	if warnDays <= 0 {
		warnDays = DefaultExpiryWarnDays
	}
	warnThreshold := now.Add(time.Duration(warnDays) * 24 * time.Hour)

	uid := ""
	if primaryID := entity.PrimaryIdentity(); primaryID != nil {
		uid = SanitizeUIDDisplay(primaryID.Name)
	}
	var expiresAt *time.Time
	caps := "c"
	if selfSig, _ := entity.PrimarySelfSignature(); selfSig != nil {
		if selfSig.KeyLifetimeSecs != nil && *selfSig.KeyLifetimeSecs > 0 {
			exp := entity.PrimaryKey.CreationTime.Add(time.Duration(*selfSig.KeyLifetimeSecs) * time.Second).UTC()
			expiresAt = &exp
		}
		caps = formatCaps(selfSig)
	}

	status := "active"
	if entity.Revoked(now) {
		status = "revoked"
	} else if expiresAt != nil && expiresAt.Before(now) {
		status = "expired"
	}
	expiringSoon := status == "active" && expiresAt != nil && expiresAt.Before(warnThreshold)

	isPQ := IsPostQuantumAlgorithm(entity.PrimaryKey.PubKeyAlgo)
	subkeys := make([]SubkeySummary, 0, len(entity.Subkeys))
	for _, sk := range entity.Subkeys {
		var skExp *time.Time
		skCaps := ""
		if sk.Sig != nil {
			if sk.Sig.KeyLifetimeSecs != nil && *sk.Sig.KeyLifetimeSecs > 0 {
				exp := sk.PublicKey.CreationTime.Add(time.Duration(*sk.Sig.KeyLifetimeSecs) * time.Second).UTC()
				skExp = &exp
			}
			skCaps = formatCaps(sk.Sig)
		}
		skStatus := "active"
		if sk.Revoked(now) {
			skStatus = "revoked"
		} else if skExp != nil && skExp.Before(now) {
			skStatus = "expired"
		}
		skSoon := skStatus == "active" && skExp != nil && skExp.Before(warnThreshold)
		if skSoon {
			expiringSoon = true
		}
		skPQ := IsPostQuantumAlgorithm(sk.PublicKey.PubKeyAlgo)
		if skPQ && skStatus != "revoked" {
			isPQ = true
		}
		subkeys = append(subkeys, SubkeySummary{
			Fingerprint:  FingerprintHex(sk.PublicKey),
			KeyID:        KeyIDHex(sk.PublicKey),
			KeyVersion:   sk.PublicKey.Version,
			PostQuantum:  skPQ,
			Algorithm:    AlgoName(sk.PublicKey.PubKeyAlgo),
			Status:       skStatus,
			CreatedAt:    sk.PublicKey.CreationTime.UTC(),
			ExpiresAt:    skExp,
			ExpiringSoon: skSoon,
			Capabilities: skCaps,
			HasSecret:    sk.PrivateKey != nil && !sk.PrivateKey.Dummy(),
		})
	}

	return KeySummary{
		Fingerprint:           FingerprintHex(entity.PrimaryKey),
		KeyID:                 KeyIDHex(entity.PrimaryKey),
		KeyVersion:            entity.PrimaryKey.Version,
		PostQuantum:           isPQ,
		UserID:                uid,
		Algorithm:             AlgoName(entity.PrimaryKey.PubKeyAlgo),
		Status:                status,
		HasSecret:             rec.HasSecret,
		PrimarySecretStripped: rec.PrimarySecretStripped || (entity.PrivateKey != nil && entity.PrivateKey.Dummy()),
		PassphraseProtected:   rec.PassphraseProtected,
		HasRevocationCert:     rec.RevocationCert != "",
		Source:                rec.Source,
		Trusted:               rec.Trusted,
		CreatedAt:             entity.PrimaryKey.CreationTime.UTC(),
		ExpiresAt:             expiresAt,
		ExpiringSoon:          expiringSoon,
		Capabilities:          caps,
		Subkeys:               subkeys,
	}
}

func FingerprintHex(pk *packet.PublicKey) string {
	if pk == nil {
		return ""
	}
	return strings.ToUpper(hex.EncodeToString(pk.Fingerprint))
}

func KeyIDHex(pk *packet.PublicKey) string {
	if pk == nil {
		return ""
	}
	return strings.ToUpper(fmt.Sprintf("%016X", pk.KeyId))
}

func AlgoName(algo packet.PublicKeyAlgorithm) string {
	switch algo {
	case packet.PubKeyAlgoRSA, packet.PubKeyAlgoRSAEncryptOnly, packet.PubKeyAlgoRSASignOnly:
		return "rsa"
	case packet.PubKeyAlgoEdDSA:
		return "ed25519"
	case packet.PubKeyAlgoECDH:
		return "cv25519"
	case packet.PubKeyAlgoECDSA:
		return "ecdsa"
	case packet.PubKeyAlgoDSA:
		return "dsa"
	case packet.PubKeyAlgoEd25519:
		return "ed25519-v6"
	case packet.PubKeyAlgoEd448:
		return "ed448-v6"
	case packet.PubKeyAlgoX25519:
		return "x25519"
	case packet.PubKeyAlgoX448:
		return "x448"
	case packet.PubKeyAlgoMldsa65Ed25519:
		return "mldsa65-ed25519"
	case packet.PubKeyAlgoMldsa87Ed448:
		return "mldsa87-ed448"
	case packet.PubKeyAlgoMlkem768X25519:
		return "mlkem768-x25519"
	case packet.PubKeyAlgoMlkem1024X448:
		return "mlkem1024-x448"
	case packet.PubKeyAlgoSlhdsaShake128s:
		return "slhdsa-128s"
	case packet.PubKeyAlgoSlhdsaShake128f:
		return "slhdsa-128f"
	case packet.PubKeyAlgoSlhdsaShake256s:
		return "slhdsa-256s"
	default:
		return fmt.Sprintf("algo-%d", algo)
	}
}

// SanitizeUIDDisplay strips ANSI CSI/OSC escape sequences, C0/C1 control characters,
// and Unicode format/BiDi/zero-width/line-and-paragraph separator characters (Cf, Zl, Zp) from untrusted display strings.
func SanitizeUIDDisplay(s string) string {
	var b strings.Builder
	runes := []rune(s)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if r == 0x1b {
			if i+1 < len(runes) {
				next := runes[i+1]
				switch next {
				case '[': // CSI: ESC [ ... 0x40..0x7E
					i += 2
					for i < len(runes) && (runes[i] < 0x40 || runes[i] > 0x7e) {
						i++
					}
					continue
				case ']': // OSC: ESC ] ... BEL (0x07) or ST (ESC \)
					i += 2
					for i < len(runes) {
						if runes[i] == 0x07 {
							break
						}
						if runes[i] == 0x1b && i+1 < len(runes) && runes[i+1] == '\\' {
							i++
							break
						}
						i++
					}
					continue
				default:
					i++
					continue
				}
			}
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func SanitizeUIDComponent(s string) string {
	return SanitizeUIDDisplay(s)
}

func inferPreset(pk *packet.PublicKey) KeyPreset {
	if pk == nil {
		return PresetEd25519
	}
	switch pk.PubKeyAlgo {
	case packet.PubKeyAlgoMldsa65Ed25519:
		return PresetPQCHybrid
	case packet.PubKeyAlgoMldsa87Ed448:
		return PresetPQCHigh
	case packet.PubKeyAlgoEd25519:
		if pk.Version == 6 {
			return PresetPQCHybrid
		}
		return PresetEd25519
	case packet.PubKeyAlgoEd448:
		if pk.Version == 6 {
			return PresetPQCHigh
		}
		return PresetEd25519
	case packet.PubKeyAlgoRSA:
		if bits, err := pk.BitLength(); err == nil && bits >= 4096 {
			return PresetRSA4096
		}
		return PresetRSA3072
	default:
		if pk.Version == 6 {
			return PresetPQCHybrid
		}
		return PresetEd25519
	}
}

func formatCaps(sig *packet.Signature) string {
	var out strings.Builder
	if sig.FlagCertify {
		out.WriteByte('c')
	}
	if sig.FlagSign {
		out.WriteByte('s')
	}
	if sig.FlagEncryptCommunications || sig.FlagEncryptStorage {
		out.WriteByte('e')
	}
	if sig.FlagAuthenticate {
		out.WriteByte('a')
	}
	return out.String()
}

func primaryExpired(entity *openpgp.Entity, now time.Time) bool {
	selfSig, _ := entity.PrimarySelfSignature()
	if selfSig == nil {
		return false
	}
	if selfSig.SigExpired(now) {
		return true
	}
	if selfSig.KeyLifetimeSecs == nil || *selfSig.KeyLifetimeSecs == 0 {
		return false
	}
	exp := entity.PrimaryKey.CreationTime.Add(time.Duration(*selfSig.KeyLifetimeSecs) * time.Second)
	return exp.Before(now)
}

func subkeyExpired(sk openpgp.Subkey, now time.Time) bool {
	if sk.Sig == nil {
		return false
	}
	if sk.Sig.SigExpired(now) {
		return true
	}
	if sk.Sig.KeyLifetimeSecs == nil || *sk.Sig.KeyLifetimeSecs == 0 {
		return false
	}
	exp := sk.PublicKey.CreationTime.Add(time.Duration(*sk.Sig.KeyLifetimeSecs) * time.Second)
	return exp.Before(now)
}

func findSubkeyIndex(entity *openpgp.Entity, query string) (int, error) {
	norm := normalizeKeyQuery(query)
	if norm == "" {
		return -1, fmt.Errorf("subkey %q not found", query)
	}
	isFullFpr := (len(norm) == 40 || len(norm) == 64) && isHex(norm)
	var exactFull []int
	var matches []int
	seenMatch := make(map[int]bool)
	for idx, sk := range entity.Subkeys {
		fpr := FingerprintHex(sk.PublicKey)
		kid := KeyIDHex(sk.PublicKey)
		if isFullFpr && strings.EqualFold(fpr, norm) {
			exactFull = append(exactFull, idx)
			continue
		}
		isExact := strings.EqualFold(fpr, norm) || strings.EqualFold(kid, norm)
		isAffix := len(norm) >= minSuffixQueryLen && isHex(norm) && (strings.HasSuffix(fpr, norm) || strings.HasPrefix(fpr, norm))
		if (isExact || isAffix) && !seenMatch[idx] {
			seenMatch[idx] = true
			matches = append(matches, idx)
		}
	}
	if isFullFpr && len(exactFull) > 0 {
		if len(exactFull) == 1 {
			return exactFull[0], nil
		}
		return -1, fmt.Errorf("ambiguous subkey query %q matches %d subkeys", query, len(exactFull))
	}
	if len(matches) == 1 {
		return matches[0], nil
	}
	if len(matches) > 1 {
		return -1, fmt.Errorf("ambiguous subkey query %q matches %d subkeys; provide a longer fingerprint", query, len(matches))
	}
	return -1, fmt.Errorf("subkey %q not found", query)
}

func entityMatchesFullFingerprint(e *openpgp.Entity, norm string) bool {
	if strings.EqualFold(FingerprintHex(e.PrimaryKey), norm) {
		return true
	}
	for _, sk := range e.Subkeys {
		if strings.EqualFold(FingerprintHex(sk.PublicKey), norm) {
			return true
		}
	}
	return false
}

func normalizeKeyQuery(q string) string {
	q = strings.ToUpper(strings.TrimSpace(q))
	q = strings.TrimPrefix(q, "0X")
	return strings.ReplaceAll(q, " ", "")
}

func isHex(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'A' || r > 'F') {
			return false
		}
	}
	return true
}

func entityMatchesExact(e *openpgp.Entity, norm string) bool {
	if strings.EqualFold(FingerprintHex(e.PrimaryKey), norm) || strings.EqualFold(KeyIDHex(e.PrimaryKey), norm) {
		return true
	}
	for _, sk := range e.Subkeys {
		if strings.EqualFold(FingerprintHex(sk.PublicKey), norm) || strings.EqualFold(KeyIDHex(sk.PublicKey), norm) {
			return true
		}
	}
	return false
}

func entityMatchesSuffix(e *openpgp.Entity, norm string) bool {
	if len(norm) < minSuffixQueryLen || !isHex(norm) {
		return false
	}
	primaryFpr := FingerprintHex(e.PrimaryKey)
	if strings.HasSuffix(primaryFpr, norm) || strings.HasPrefix(primaryFpr, norm) {
		return true
	}
	for _, sk := range e.Subkeys {
		skFpr := FingerprintHex(sk.PublicKey)
		if strings.HasSuffix(skFpr, norm) || strings.HasPrefix(skFpr, norm) {
			return true
		}
	}
	return false
}

// ReadPublicEntityFromBytes parses a single public entity for quick inspection (bounded to 4 MiB).
func ReadPublicEntityFromBytes(r io.Reader) (*openpgp.Entity, error) {
	data, err := fsutil.ReadAllLimited(r, 4<<20)
	if err != nil {
		return nil, err
	}
	var list openpgp.EntityList
	if bytes.Contains(data, []byte("-----BEGIN PGP ")) {
		list, err = openpgp.ReadArmoredKeyRing(bytes.NewReader(data))
	} else {
		list, err = openpgp.ReadKeyRing(bytes.NewReader(data))
	}
	if err != nil || len(list) == 0 {
		return nil, fmt.Errorf("unable to parse OpenPGP entity: %w", err)
	}
	return list[0], nil
}
