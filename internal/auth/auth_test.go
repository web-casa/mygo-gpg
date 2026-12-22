package auth

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"image/png"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/web-casa/mygo-gpg/internal/crypto"
)

func TestGenerateAndValidateTOTPWindow(t *testing.T) {
	secret, url, err := GenerateTOTPSecret("  ", "alice@example.com")
	if err != nil {
		t.Fatalf("GenerateTOTPSecret failed: %v", err)
	}
	if secret == "" || !strings.Contains(url, "issuer=mygo-gpg") || !strings.Contains(url, "alice") {
		t.Fatalf("unexpected TOTP secret/url: secret=%q url=%q", secret, url)
	}

	// Retry once if the wall clock crossed a 30s boundary between generating codes and validating.
	for attempt := range 2 {
		now := time.Now().UTC()
		startStep := now.Unix() / 30

		cMinus30, err := totp.GenerateCode(secret, now.Add(-30*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		cZero, err := totp.GenerateCode(secret, now)
		if err != nil {
			t.Fatal(err)
		}
		cPlus30, err := totp.GenerateCode(secret, now.Add(30*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		cMinus60, err := totp.GenerateCode(secret, now.Add(-60*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		cPlus60, err := totp.GenerateCode(secret, now.Add(60*time.Second))
		if err != nil {
			t.Fatal(err)
		}

		okM30 := ValidateTOTP(secret, cMinus30)
		ok0 := ValidateTOTP(secret, "  "+cZero+"  ")
		okP30 := ValidateTOTP(secret, cPlus30)
		okM60 := ValidateTOTP(secret, cMinus60)
		okP60 := ValidateTOTP(secret, cPlus60)

		if time.Now().UTC().Unix()/30 != startStep && attempt == 0 {
			continue
		}
		if !okM30 {
			t.Fatalf("expected -30s TOTP code to be accepted")
		}
		if !ok0 {
			t.Fatalf("expected 0s TOTP code (with whitespace) to be accepted")
		}
		if !okP30 {
			t.Fatalf("expected +30s TOTP code to be accepted")
		}
		if okM60 {
			t.Fatalf("expected -60s TOTP code to be rejected")
		}
		if okP60 {
			t.Fatalf("expected +60s TOTP code to be rejected")
		}
		break
	}

	// Invalid base32 secret and empty code must return false (never panic).
	if ValidateTOTP("!!!not-base32!!!", "123456") {
		t.Fatalf("expected invalid base32 secret to be rejected")
	}
	if ValidateTOTP(secret, "") {
		t.Fatalf("expected empty TOTP code to be rejected")
	}
}

func TestTOTPReplayGuard(t *testing.T) {
	// Nil receiver is a no-op returning true.
	var nilGuard *TOTPReplayGuard
	if !nilGuard.CheckAndMark("s", "k", "123456", time.Now()) {
		t.Fatalf("expected nil guard to allow")
	}

	// Zero-value guard lazily initializes its map.
	zeroGuard := &TOTPReplayGuard{}
	base := time.Unix(1700000010, 0).UTC()
	secret := "JBSWY3DPEHPK3PXP"
	if !zeroGuard.CheckAndMark("vault.unlock", secret, "111111", base) {
		t.Fatalf("expected zero-value guard to initialize and succeed")
	}

	g := NewTOTPReplayGuard()
	// First use succeeds.
	if !g.CheckAndMark("vault.unlock", secret, "123456", base) {
		t.Fatalf("expected first TOTP use to succeed")
	}
	// Replay in same scope and 30s step fails.
	if g.CheckAndMark("vault.unlock", secret, "123456", base.Add(5*time.Second)) {
		t.Fatalf("expected replayed TOTP in same scope and step to be rejected")
	}
	// CODEX-A-07: Replay across a 30-second step boundary (t=29s -> t=31s) with the exact same code
	// MUST be rejected (keyed without wall-clock step to block ±1 step skew replays).
	stepStart := time.Unix(1700000010, 0).UTC() // 1700000010 % 30 == 0
	t29 := stepStart.Add(29 * time.Second)
	t31 := stepStart.Add(31 * time.Second)
	if t29.Unix()/30 == t31.Unix()/30 {
		t.Fatalf("test setup error: expected t29 and t31 in distinct 30s steps")
	}
	if !g.CheckAndMark("vault.unlock", secret, "246810", t29) {
		t.Fatalf("expected first TOTP use at t=29s to succeed")
	}
	if g.CheckAndMark("vault.unlock", secret, "246810", t31) {
		t.Fatalf("CODEX-A-07: expected cross-step-boundary TOTP replay (t=29s -> t=31s) to be rejected")
	}
	// Also reject replay at exactly 180s boundary (only >180s expires).
	if g.CheckAndMark("vault.unlock", secret, "246810", t29.Add(180*time.Second)) {
		t.Fatalf("expected TOTP replay within 180s retention window to be rejected")
	}
	// Distinct scope succeeds.
	if !g.CheckAndMark("backup.export", secret, "123456", base) {
		t.Fatalf("expected same TOTP in distinct scope to succeed")
	}
	// Empty code rejected.
	if g.CheckAndMark("vault.unlock", secret, "   ", base) {
		t.Fatalf("expected empty code to be rejected")
	}
	// After 180s retention expires, old entries are cleaned up.
	later := t29.Add(181 * time.Second)
	if !g.CheckAndMark("vault.unlock", secret, "123456", later) {
		t.Fatalf("expected TOTP use after expiry window to succeed")
	}
	g.mu.Lock()
	remaining := len(g.seen)
	g.mu.Unlock()
	if remaining != 1 {
		t.Fatalf("expected expired entries to be purged, got %d remaining", remaining)
	}

	// Concurrent safety check under -race: exactly one goroutine wins.
	var wg sync.WaitGroup
	wins := 0
	var winMu sync.Mutex
	concTime := later.Add(60 * time.Second)
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if g.CheckAndMark("vault.unlock", secret, "654321", concTime) {
				winMu.Lock()
				wins++
				winMu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("expected exactly 1 winning goroutine in TOTPReplayGuard, got %d", wins)
	}
}

func TestRenderQRCodePNG(t *testing.T) {
	if _, err := RenderQRCodePNG("", 256); err == nil {
		t.Fatalf("expected error for empty QR content")
	}
	if _, err := RenderQRCodePNG("   \t\n", 0); err == nil {
		t.Fatalf("expected error for whitespace-only QR content")
	}

	pngBytes, err := RenderQRCodePNG("otpauth://totp/mygo-gpg:alice?secret=JBSWY3DPEHPK3PXP", 0)
	if err != nil {
		t.Fatalf("RenderQRCodePNG failed: %v", err)
	}
	if !bytes.HasPrefix(pngBytes, []byte("\x89PNG\r\n\x1a\n")) {
		t.Fatalf("output is not a valid PNG header")
	}
	img, err := png.Decode(bytes.NewReader(pngBytes))
	if err != nil {
		t.Fatalf("png.Decode failed: %v", err)
	}
	if img.Bounds().Dx() != qrDefaultSize || img.Bounds().Dy() != qrDefaultSize {
		t.Fatalf("expected default QR size %d, got %dx%d", qrDefaultSize, img.Bounds().Dx(), img.Bounds().Dy())
	}
}

func TestRecoveryCodesLifecycleAndErrorBranches(t *testing.T) {
	codes, records, err := GenerateRecoveryCodes()
	if err != nil {
		t.Fatalf("GenerateRecoveryCodes failed: %v", err)
	}
	if len(codes) != recoveryCodeCount || len(records) != recoveryCodeCount {
		t.Fatalf("expected %d recovery codes, got %d/%d", recoveryCodeCount, len(codes), len(records))
	}

	seen := make(map[string]struct{}, len(codes))
	for _, c := range codes {
		// 80-bit entropy -> 16 base32 chars formatted as XXXX-XXXX-XXXX-XXXX.
		if len(c) != 19 || strings.Count(c, "-") != 3 {
			t.Fatalf("unexpected recovery code format: %q", c)
		}
		if _, dup := seen[c]; dup {
			t.Fatalf("duplicate recovery code generated: %q", c)
		}
		seen[c] = struct{}{}
	}

	// Empty input returns false without modifying records.
	ok, out, err := ConsumeRecoveryCode(records, "  -- \t\n ")
	if err != nil || ok {
		t.Fatalf("expected empty recovery code to fail cleanly, got ok=%t err=%v", ok, err)
	}
	if out[0].UsedAt != nil {
		t.Fatalf("expected no record marked used for empty input")
	}

	// Invalid code returns false.
	ok, _, err = ConsumeRecoveryCode(records, "AAAA-BBBB-CCCC-DDDD")
	if err != nil || ok {
		t.Fatalf("expected invalid recovery code to be rejected, got ok=%t err=%v", ok, err)
	}

	// Case, hyphen, and whitespace normalization works and returns deep copy.
	mangled := " " + strings.ToLower(strings.ReplaceAll(codes[2], "-", " \t")) + "\n"
	ok, updated, err := ConsumeRecoveryCode(records, mangled)
	if err != nil || !ok {
		t.Fatalf("expected normalized recovery code to match, got ok=%t err=%v", ok, err)
	}
	if updated[2].UsedAt == nil {
		t.Fatalf("expected matched record to be marked used")
	}
	if records[2].UsedAt != nil {
		t.Fatalf("expected original records slice not to be mutated")
	}

	// Replaying used code fails.
	ok, _, err = ConsumeRecoveryCode(updated, codes[2])
	if err != nil || ok {
		t.Fatalf("expected replayed recovery code to be rejected, got ok=%t err=%v", ok, err)
	}

	// Legacy sha256 scheme verification.
	salt := []byte("0123456789abcdef")
	h := sha256.New()
	_, _ = h.Write(salt)
	_, _ = h.Write([]byte("ABCD1234EFGH5678"))
	legacyRecs := []RecoveryCodeRecord{{
		Scheme: "sha256",
		Salt:   base64.StdEncoding.EncodeToString(salt),
		Hash:   base64.StdEncoding.EncodeToString(h.Sum(nil)),
	}}
	ok, legacyOut, err := ConsumeRecoveryCode(legacyRecs, "abcd-1234 efgh-5678")
	if err != nil || !ok || legacyOut[0].UsedAt == nil {
		t.Fatalf("expected legacy sha256 recovery code to verify, got ok=%t err=%v", ok, err)
	}

	// Malformed record error branches.
	badSalt := []RecoveryCodeRecord{{Scheme: "sha256", Salt: "!!!", Hash: base64.StdEncoding.EncodeToString(make([]byte, 32))}}
	if _, _, err := ConsumeRecoveryCode(badSalt, "ABCD"); err == nil {
		t.Fatalf("expected invalid salt error")
	}
	badHash := []RecoveryCodeRecord{{Scheme: "sha256", Salt: base64.StdEncoding.EncodeToString(salt), Hash: "!!!"}}
	if _, _, err := ConsumeRecoveryCode(badHash, "ABCD"); err == nil {
		t.Fatalf("expected invalid hash error")
	}
	shortHash := []RecoveryCodeRecord{{Scheme: "sha256", Salt: base64.StdEncoding.EncodeToString(salt), Hash: base64.StdEncoding.EncodeToString(make([]byte, 8))}}
	if _, _, err := ConsumeRecoveryCode(shortHash, "ABCD"); err == nil {
		t.Fatalf("expected invalid hash length error")
	}
	badScheme := []RecoveryCodeRecord{{Scheme: "md5", Salt: base64.StdEncoding.EncodeToString(salt), Hash: base64.StdEncoding.EncodeToString(make([]byte, 32))}}
	if _, _, err := ConsumeRecoveryCode(badScheme, "ABCD"); err == nil {
		t.Fatalf("expected unsupported scheme error")
	}
	hugeKDF := []RecoveryCodeRecord{{
		Scheme: "argon2id",
		Salt:   base64.StdEncoding.EncodeToString(salt),
		Hash:   base64.StdEncoding.EncodeToString(make([]byte, 32)),
		Params: crypto.KDFParams{Memory: 128 * 1024, Time: 2, Threads: 1, KeyLen: 32},
	}}
	if _, _, err := ConsumeRecoveryCode(hugeKDF, "ABCD"); err == nil {
		t.Fatalf("expected oversized KDF memory error")
	}
	badKDF := []RecoveryCodeRecord{{
		Scheme: "argon2id",
		Salt:   base64.StdEncoding.EncodeToString(salt),
		Hash:   base64.StdEncoding.EncodeToString(make([]byte, 32)),
		Params: crypto.KDFParams{Memory: 16 * 1024, Time: 2, Threads: 1, KeyLen: 16},
	}}
	if _, _, err := ConsumeRecoveryCode(badKDF, "ABCD"); err == nil {
		t.Fatalf("expected invalid KDF params error")
	}
}

func TestOfflineRecoveryKeyFormattingAndHint(t *testing.T) {
	k1, err := GenerateOfflineRecoveryKey()
	if err != nil {
		t.Fatalf("GenerateOfflineRecoveryKey failed: %v", err)
	}
	k2, err := GenerateOfflineRecoveryKey()
	if err != nil {
		t.Fatal(err)
	}
	if k1 == k2 {
		t.Fatalf("expected unique offline recovery keys")
	}
	// 32 bytes -> 52 base32 chars -> 13 groups of 4 joined by 12 hyphens = 64 chars.
	if len(k1) != 64 || strings.Count(k1, "-") != 12 {
		t.Fatalf("unexpected offline recovery key format (len=%d): %q", len(k1), k1)
	}

	mangled := strings.ToLower(strings.ReplaceAll(k1, "-", " "))
	if CanonicalOfflineRecoveryKey(mangled) != k1 {
		t.Fatalf("CanonicalOfflineRecoveryKey failed to round-trip")
	}
	if CanonicalOfflineRecoveryKey("  --- \n") != "" {
		t.Fatalf("expected empty canonical key for delimiter-only input")
	}

	hint := HintRecoveryKey(k1)
	norm := NormalizeRecoveryCode(k1)
	if hint != "..."+norm[len(norm)-8:] {
		t.Fatalf("unexpected HintRecoveryKey: %q", hint)
	}
	if HintRecoveryKey("SHORT") != "..." {
		t.Fatalf("expected '...' hint for short key, got %q", HintRecoveryKey("SHORT"))
	}
}
