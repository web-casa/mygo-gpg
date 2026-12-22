package auth

import (
	"encoding/base64"
	"testing"
	"time"

	"github.com/web-casa/mygo-gpg/internal/crypto"
)

func TestPiP204RecoveryCodeThreadBounds(t *testing.T) {
	salt := base64.StdEncoding.EncodeToString(make([]byte, 16))
	hash := base64.StdEncoding.EncodeToString(make([]byte, 32))

	for _, tc := range []struct {
		name   string
		params crypto.KDFParams
	}{
		{"threads-zero", crypto.KDFParams{Memory: 16 * 1024, Time: 2, Threads: 0, KeyLen: 32}},
		{"threads-five", crypto.KDFParams{Memory: 16 * 1024, Time: 2, Threads: 5, KeyLen: 32}},
		{"memory-over-64MiB", crypto.KDFParams{Memory: 64*1024 + 1, Time: 2, Threads: 2, KeyLen: 32}},
		{"time-over-4", crypto.KDFParams{Memory: 16 * 1024, Time: 5, Threads: 2, KeyLen: 32}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recs := []RecoveryCodeRecord{{
				Scheme: "argon2id",
				Salt:   salt,
				Hash:   hash,
				Params: tc.params,
			}}
			if _, _, err := ConsumeRecoveryCode(recs, "ABCD-EFGH-IJKL-MNOP"); err == nil {
				t.Fatalf("PI-P2-04: expected ConsumeRecoveryCode to reject %s", tc.name)
			}
		})
	}
}

func TestPiP105CheckAndMarkMapCrossStepAndExpiry(t *testing.T) {
	if CheckAndMarkMap(nil, "s", "k", "123456", time.Now()) {
		t.Fatalf("expected nil map to return false")
	}
	seen := make(map[string]time.Time)
	base := time.Unix(1700000010, 0).UTC()
	if CheckAndMarkMap(seen, "backup.export", "SECRET", "  ", base) {
		t.Fatalf("expected empty code to return false")
	}
	if !CheckAndMarkMap(seen, "backup.export", "SECRET", "123456", base.Add(29*time.Second)) {
		t.Fatalf("expected first use to succeed")
	}
	if CheckAndMarkMap(seen, "backup.export", "SECRET", "123456", base.Add(31*time.Second)) {
		t.Fatalf("expected cross-step replay to be rejected")
	}
	if CheckAndMarkMap(seen, "backup.restore:normal:v1", "SECRET", "123456", base.Add(31*time.Second)) {
		t.Fatalf("expected cross-scope replay for same secret to be rejected")
	}
	if !CheckAndMarkMap(seen, "backup.export", "OTHER_SECRET", "123456", base.Add(31*time.Second)) {
		t.Fatalf("expected distinct secret to be allowed")
	}
	if !CheckAndMarkMap(seen, "backup.export", "SECRET", "123456", base.Add(220*time.Second)) {
		t.Fatalf("expected expired entry to be purged and accepted again")
	}
	if len(seen) != 1 {
		t.Fatalf("expected expired entries to be purged, got %d", len(seen))
	}
}
