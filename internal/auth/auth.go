package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/pquerna/otp/totp"
	qrcode "github.com/skip2/go-qrcode"
	"github.com/web-casa/mygo-gpg/internal/crypto"
)

const (
	recoveryCodeCount = 8
	recoveryCodeBytes = 10 // 80-bit entropy (16 base32 chars -> XXXX-XXXX-XXXX-XXXX)
	qrDefaultSize     = 256
)

type RecoveryCodeRecord struct {
	Scheme string           `json:"scheme"` // "argon2id" (default) or "sha256" (legacy import verification only)
	Salt   string           `json:"salt"`
	Hash   string           `json:"hash"`
	Params crypto.KDFParams `json:"params,omitempty"`
	UsedAt *time.Time       `json:"used_at,omitempty"`
}

func GenerateTOTPSecret(issuer, username string) (secret string, provisioningURL string, err error) {
	if strings.TrimSpace(issuer) == "" {
		issuer = "mygo-gpg"
	}
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      issuer,
		AccountName: username,
	})
	if err != nil {
		return "", "", err
	}
	return key.Secret(), key.URL(), nil
}

func ValidateTOTP(secret, code string) bool {
	return totp.Validate(strings.TrimSpace(code), secret)
}

const totpReplayRetention = 180 * time.Second

// TOTPReplayGuard prevents replay of the exact same TOTP code within the retention window
// (including across 30-second step boundaries under ±1 step skew) across all operation scopes
// for the same TOTP secret (RFC 6238 single-use enforcement).
type TOTPReplayGuard struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func NewTOTPReplayGuard() *TOTPReplayGuard {
	return &TOTPReplayGuard{seen: make(map[string]time.Time)}
}

// CheckAndMark records sha256(secret||0x00||trimmedCode) and returns false if already
// seen within the 180-second retention window across any scope. The scope parameter is retained
// for caller compatibility and ignored for replay-key isolation so a single TOTP code cannot be
// replayed across different operations (e.g. vault.unlock -> backup.export -> backup.restore).
// Entries older than 180 seconds are purged.
func (g *TOTPReplayGuard) CheckAndMark(scope, secret, code string, now time.Time) bool {
	if g == nil {
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.seen == nil {
		g.seen = make(map[string]time.Time)
	}
	return CheckAndMarkMap(g.seen, scope, secret, code, now)
}

// CheckAndMarkMap purges entries older than the 180-second retention window from seen, checks
// whether sha256(secret||0x00||trimmedCode) was already recorded, and inserts it if not.
// The scope parameter is retained for backward compatibility and ignored in the replay key to
// enforce RFC 6238 single-use per-secret protection across all operation scopes.
// No raw secrets or TOTP codes are stored in seen.
func CheckAndMarkMap(seen map[string]time.Time, scope, secret, code string, now time.Time) bool {
	_ = scope
	trimmed := strings.TrimSpace(code)
	if trimmed == "" || seen == nil {
		return false
	}
	now = now.UTC()
	h := sha256.New()
	_, _ = h.Write([]byte(secret))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(trimmed))
	key := fmt.Sprintf("totp:%x", h.Sum(nil))

	cutoff := now.Add(-totpReplayRetention)
	for k, ts := range seen {
		if ts.Before(cutoff) {
			delete(seen, k)
		}
	}
	if _, exists := seen[key]; exists {
		return false
	}
	seen[key] = now
	return true
}

// RenderQRCodePNG generates a PNG QR code image for TOTP enrollment or public fingerprint sharing.
func RenderQRCodePNG(content string, size int) ([]byte, error) {
	if strings.TrimSpace(content) == "" {
		return nil, errors.New("QR content is empty")
	}
	if size <= 0 {
		size = qrDefaultSize
	}
	return qrcode.Encode(content, qrcode.Medium, size)
}

func GenerateRecoveryCodes() ([]string, []RecoveryCodeRecord, error) {
	codes := make([]string, 0, recoveryCodeCount)
	records := make([]RecoveryCodeRecord, 0, recoveryCodeCount)
	for range recoveryCodeCount {
		raw := make([]byte, recoveryCodeBytes)
		if _, err := rand.Read(raw); err != nil {
			return nil, nil, err
		}
		code := formatCode(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw))
		crypto.ZeroBytes(raw)
		record, err := hashRecoveryCode(code)
		if err != nil {
			return nil, nil, err
		}
		codes = append(codes, code)
		records = append(records, record)
	}
	return codes, records, nil
}

// ConsumeRecoveryCode verifies code against unused records in constant time and returns a deep copy
// with the matched record marked used.
func ConsumeRecoveryCode(records []RecoveryCodeRecord, code string) (bool, []RecoveryCodeRecord, error) {
	cloned := cloneRecoveryRecords(records)
	normalized := NormalizeRecoveryCode(code)
	if normalized == "" {
		return false, cloned, nil
	}

	matchedIdx := -1
	for idx, record := range cloned {
		if record.UsedAt != nil {
			continue
		}
		salt, err := base64.StdEncoding.DecodeString(record.Salt)
		if err != nil {
			return false, nil, fmt.Errorf("invalid recovery code salt: %w", err)
		}
		expected, err := base64.StdEncoding.DecodeString(record.Hash)
		if err != nil {
			return false, nil, fmt.Errorf("invalid recovery code hash: %w", err)
		}
		if len(expected) != sha256.Size {
			return false, nil, fmt.Errorf("invalid recovery code hash length %d", len(expected))
		}
		var candidate [sha256.Size]byte
		switch record.Scheme {
		case "argon2id":
			if record.Params.Memory > 64*1024 || record.Params.Time > 4 || record.Params.Threads < 1 || record.Params.Threads > 4 {
				return false, nil, fmt.Errorf("recovery code KDF parameters exceed safe bounds (memory=%d time=%d threads=%d)", record.Params.Memory, record.Params.Time, record.Params.Threads)
			}
			derived, err := crypto.DeriveKey(normalized, salt, record.Params)
			if err != nil {
				return false, nil, err
			}
			candidate = sha256.Sum256(derived)
			crypto.ZeroBytes(derived)
		case "", "sha256":
			h := sha256.New()
			_, _ = h.Write(salt)
			_, _ = h.Write([]byte(normalized))
			h.Sum(candidate[:0])
		default:
			return false, nil, fmt.Errorf("unsupported recovery code scheme %q", record.Scheme)
		}
		if subtle.ConstantTimeCompare(candidate[:], expected) == 1 && matchedIdx == -1 {
			matchedIdx = idx
		}
	}
	if matchedIdx >= 0 {
		now := time.Now().UTC()
		cloned[matchedIdx].UsedAt = &now
		return true, cloned, nil
	}
	return false, cloned, nil
}

func GenerateOfflineRecoveryKey() (string, error) {
	raw, err := crypto.RandomBytes(32)
	if err != nil {
		return "", err
	}
	defer crypto.ZeroBytes(raw)
	return formatCode(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)), nil
}

func HintRecoveryKey(key string) string {
	normalized := NormalizeRecoveryCode(key)
	if len(normalized) < 16 {
		return "..."
	}
	return fmt.Sprintf("...%s", normalized[len(normalized)-8:])
}

func NormalizeRecoveryCode(code string) string {
	code = strings.ToUpper(strings.TrimSpace(code))
	return strings.NewReplacer("-", "", " ", "", "\t", "", "\r", "", "\n", "").Replace(code)
}

func CanonicalOfflineRecoveryKey(key string) string {
	normalized := NormalizeRecoveryCode(key)
	if normalized == "" {
		return ""
	}
	return formatCode(normalized)
}

func formatCode(code string) string {
	var parts []string
	for len(code) > 4 {
		parts = append(parts, code[:4])
		code = code[4:]
	}
	if code != "" {
		parts = append(parts, code)
	}
	return strings.Join(parts, "-")
}

func hashRecoveryCode(code string) (RecoveryCodeRecord, error) {
	salt, err := crypto.RandomBytes(16)
	if err != nil {
		return RecoveryCodeRecord{}, err
	}
	params := crypto.RecoveryCodeKDFParams()
	derived, err := crypto.DeriveKey(NormalizeRecoveryCode(code), salt, params)
	if err != nil {
		return RecoveryCodeRecord{}, err
	}
	sum := sha256.Sum256(derived)
	crypto.ZeroBytes(derived)
	return RecoveryCodeRecord{
		Scheme: "argon2id",
		Salt:   base64.StdEncoding.EncodeToString(salt),
		Hash:   base64.StdEncoding.EncodeToString(sum[:]),
		Params: params,
	}, nil
}

func cloneRecoveryRecords(records []RecoveryCodeRecord) []RecoveryCodeRecord {
	out := make([]RecoveryCodeRecord, len(records))
	for i, r := range records {
		out[i] = r
		if r.UsedAt != nil {
			t := *r.UsedAt
			out[i].UsedAt = &t
		}
	}
	return out
}
