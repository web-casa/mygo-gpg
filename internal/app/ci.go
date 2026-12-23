package app

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/web-casa/mygo-gpg/internal/crypto"
	"github.com/web-casa/mygo-gpg/internal/fsutil"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/platform"
)

const (
	EnvCIKeyFile        = "MYGO_GPG_CI_KEY_FILE"
	EnvCIKey            = "MYGO_GPG_CI_KEY"
	EnvCIKeyB64         = "MYGO_GPG_CI_KEY_B64"
	EnvCIPassphraseFile = "MYGO_GPG_CI_PASSPHRASE_FILE"
	EnvCIPassphrase     = "MYGO_GPG_CI_PASSPHRASE"

	maxCIKeyBytes        = 4 << 20 // 4 MiB
	maxCIPassphraseBytes = 4096
)

type CISigningMaterial struct {
	Entity     *openpgp.Entity
	PrivateKey *packet.PrivateKey
	Record     pgp.StoredKeyRecord
}

// ReadRestrictedSecretFile opens and reads a secret file (private key or passphrase file) for
// Headless CI mode using platform-specific atomic O_NOFOLLOW + fstat uid/mode checks on Unix
// to eliminate Lstat->Open TOCTOU races.
func ReadRestrictedSecretFile(path string, maxBytes int64) ([]byte, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("secret file path is empty")
	}
	f, err := platform.OpenRestrictedSecretFile(path)
	if err != nil {
		return nil, err
	}
	data, readErr := fsutil.ReadAllLimited(f, maxBytes)
	closeErr := f.Close()
	if readErr != nil {
		crypto.ZeroBytes(data)
		return nil, readErr
	}
	if closeErr != nil {
		crypto.ZeroBytes(data)
		return nil, closeErr
	}
	return data, nil
}

// loadCIKeyBytes resolves Headless CI private key material in strict precedence order:
//  1. Explicit keyFile parameter (0600 restricted file)
//  2. MYGO_GPG_CI_KEY_FILE environment variable (0600 restricted file)
//  3. MYGO_GPG_CI_KEY environment variable (raw ASCII-armored OpenPGP key in memory)
//  4. MYGO_GPG_CI_KEY_B64 environment variable (Base64-encoded armored/binary key in memory)
func loadCIKeyBytes(keyFile string) ([]byte, error) {
	keyFile = strings.TrimSpace(keyFile)
	if keyFile != "" {
		data, err := ReadRestrictedSecretFile(keyFile, maxCIKeyBytes)
		if err != nil {
			return nil, fmt.Errorf("read CI key file: %w", err)
		}
		return data, nil
	}
	if envFile := strings.TrimSpace(os.Getenv(EnvCIKeyFile)); envFile != "" {
		data, err := ReadRestrictedSecretFile(envFile, maxCIKeyBytes)
		if err != nil {
			return nil, fmt.Errorf("read CI key file: %w", err)
		}
		return data, nil
	}
	if envRaw := strings.TrimSpace(os.Getenv(EnvCIKey)); envRaw != "" {
		if len(envRaw) > maxCIKeyBytes {
			return nil, fmt.Errorf("%s exceeds maximum allowed size (%d bytes)", EnvCIKey, maxCIKeyBytes)
		}
		buf := make([]byte, len(envRaw))
		copy(buf, envRaw)
		return buf, nil
	}
	if envB64 := strings.TrimSpace(os.Getenv(EnvCIKeyB64)); envB64 != "" {
		maxEncoded := base64.StdEncoding.EncodedLen(maxCIKeyBytes) + 64
		if len(envB64) > maxEncoded {
			return nil, fmt.Errorf("%s exceeds maximum allowed size (%d bytes)", EnvCIKeyB64, maxEncoded)
		}
		compact := strings.NewReplacer("\r", "", "\n", "").Replace(envB64)
		decoded, err := base64.StdEncoding.DecodeString(compact)
		if err != nil {
			return nil, fmt.Errorf("decode %s: %w", EnvCIKeyB64, err)
		}
		if len(decoded) == 0 {
			crypto.ZeroBytes(decoded)
			return nil, fmt.Errorf("%s decoded to empty key material", EnvCIKeyB64)
		}
		if len(decoded) > maxCIKeyBytes {
			crypto.ZeroBytes(decoded)
			return nil, fmt.Errorf("%s decoded key exceeds maximum allowed size (%d bytes)", EnvCIKeyB64, maxCIKeyBytes)
		}
		return decoded, nil
	}
	return nil, fmt.Errorf("CI private key is required (--key-file, %s, %s, or %s)", EnvCIKeyFile, EnvCIKey, EnvCIKeyB64)
}

// LoadCISigningKey loads a signing key for Headless CI mode without touching any local Vault.
// Passphrase is read strictly from a 0600 passphrase file or controlled environment variable — never CLI flags.
func LoadCISigningKey(keyFile, passphraseFile, subkeyQuery string) (*CISigningMaterial, error) {
	keyBytes, err := loadCIKeyBytes(keyFile)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(keyBytes)
	passphrase, err := ResolveCIPassphrase(passphraseFile)
	if err != nil {
		return nil, err
	}
	records, err := pgp.ParseKeyMaterial(keyBytes, pgp.SourceImported, true)
	if err != nil {
		return nil, err
	}
	ent, priv, rec, err := pgp.SelectSigningKey(records, "", subkeyQuery, passphrase, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	return &CISigningMaterial{
		Entity:     ent,
		PrivateKey: priv,
		Record:     rec,
	}, nil
}

// LoadCIDecryptKeyRing loads one or more restricted key files (or MYGO_GPG_CI_KEY / MYGO_GPG_CI_KEY_B64) for Headless CI decryption.
func LoadCIDecryptKeyRing(keyFile, passphraseFile string) (openpgp.EntityList, error) {
	keyBytes, err := loadCIKeyBytes(keyFile)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(keyBytes)
	passphrase, err := ResolveCIPassphrase(passphraseFile)
	if err != nil {
		return nil, err
	}
	records, err := pgp.ParseKeyMaterial(keyBytes, pgp.SourceImported, true)
	if err != nil {
		return nil, err
	}
	out := make(openpgp.EntityList, 0, len(records))
	for _, r := range records {
		ent, err := pgp.DecodeRecord(r, passphrase)
		if err != nil {
			return nil, err
		}
		out = append(out, ent)
	}
	return out, nil
}

// LoadCIPublicKeyRing reads one or more public key files (.asc or .gpg) for Headless CI verification/encryption.
func LoadCIPublicKeyRing(pubKeyFiles []string) (openpgp.EntityList, error) {
	if len(pubKeyFiles) == 0 {
		return nil, errors.New("at least one public key file (--pubkey) is required")
	}
	var out openpgp.EntityList
	for _, p := range pubKeyFiles {
		raw, err := fsutil.ReadFileLimited(p, maxCIKeyBytes)
		if err != nil {
			return nil, fmt.Errorf("read public key %q: %w", p, err)
		}
		records, err := pgp.ParseKeyMaterial(raw, pgp.SourceImported, true)
		if err != nil {
			return nil, fmt.Errorf("parse public key %q: %w", p, err)
		}
		for _, r := range records {
			ent, err := pgp.DecodeRecordPublic(r)
			if err != nil {
				return nil, err
			}
			out = append(out, ent)
		}
	}
	return out, nil
}

// ResolveCIPassphrase loads a CI passphrase from --passphrase-file, MYGO_GPG_CI_PASSPHRASE_FILE,
// or MYGO_GPG_CI_PASSPHRASE (in that precedence order). Empty string is valid for unprotected keys.
func ResolveCIPassphrase(passphraseFile string) (string, error) {
	if strings.TrimSpace(passphraseFile) == "" {
		passphraseFile = strings.TrimSpace(os.Getenv(EnvCIPassphraseFile))
	}
	if passphraseFile != "" {
		raw, err := ReadRestrictedSecretFile(passphraseFile, maxCIPassphraseBytes)
		if err != nil {
			return "", fmt.Errorf("read CI passphrase file: %w", err)
		}
		defer crypto.ZeroBytes(raw)
		return strings.TrimRight(string(raw), "\r\n"), nil
	}
	return os.Getenv(EnvCIPassphrase), nil
}
