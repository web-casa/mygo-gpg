package rpm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/web-casa/mygo-gpg/internal/pgp"
)

func TestPQCV6RPMDefaultGuardAndExperimentalOpenPGP(t *testing.T) {
	ctx := context.Background()
	workDir := t.TempDir()
	payload := []byte("rpm v6 pqc payload bytes")
	pSum := sha256.Sum256(payload)

	v6Main := map[int]headerEntry{
		mainTagName:          makeStringEntry("pqc-pkg"),
		mainTagVersion:       makeStringEntry("0.2.0"),
		mainTagRelease:       makeStringEntry("1"),
		mainTagArch:          makeStringEntry("noarch"),
		mainTagPayloadDigest: makeStringEntry(hex.EncodeToString(pSum[:])),
	}
	v6MainRaw := serializeMainHeaderForTest(t, v6Main)
	hSum := sha256.Sum256(v6MainRaw)
	rpmPath := filepath.Join(workDir, "pqc.rpm")
	if err := os.WriteFile(rpmPath, makeSyntheticRPM(4, v6Main, map[int]headerEntry{
		sigTagSHA256: makeStringEntry(hex.EncodeToString(hSum[:])),
	}, payload), 0o644); err != nil {
		t.Fatal(err)
	}

	// RPM without strong PAYLOADDIGEST must fail closed even with AllowV6Experimental=true.
	noDigestMain := map[int]headerEntry{
		mainTagName:    makeStringEntry("no-digest-pkg"),
		mainTagVersion: makeStringEntry("0.2.0"),
		mainTagRelease: makeStringEntry("1"),
		mainTagArch:    makeStringEntry("noarch"),
	}
	noDigestRaw := serializeMainHeaderForTest(t, noDigestMain)
	ndSum := sha256.Sum256(noDigestRaw)
	noDigestRPM := filepath.Join(workDir, "no-digest.rpm")
	if err := os.WriteFile(noDigestRPM, makeSyntheticRPM(4, noDigestMain, map[int]headerEntry{
		sigTagSHA256: makeStringEntry(hex.EncodeToString(ndSum[:])),
	}, payload), 0o644); err != nil {
		t.Fatal(err)
	}

	repomdPath := filepath.Join(workDir, "repomd.xml")
	_ = os.WriteFile(repomdPath, []byte("<repomd/>\n"), 0o644)

	for _, preset := range []pgp.KeyPreset{pgp.PresetPQCHybrid, pgp.PresetPQCHigh} {
		t.Run(string(preset), func(t *testing.T) {
			rec, sum, err := pgp.GenerateKey(pgp.GenerateOptions{
				Name:   "RPM PQC",
				Email:  string(preset) + "@example.com",
				Preset: preset,
			})
			if err != nil {
				t.Fatal(err)
			}
			ent, priv, _, err := pgp.SelectSigningKey([]pgp.StoredKeyRecord{*rec}, sum.Fingerprint, "", "", time.Now().UTC())
			if err != nil {
				t.Fatal(err)
			}
			kr := openpgp.EntityList{ent}

			// Default SignFile and SignRepomd MUST fail closed.
			if _, err := SignFile(ctx, rpmPath, filepath.Join(workDir, "blocked.rpm"), priv); !errors.Is(err, pgp.ErrV6PackageSigningUnsupported) {
				t.Fatalf("expected ErrV6PackageSigningUnsupported from SignFile, got %v", err)
			}
			if _, err := SignRepomd(repomdPath, filepath.Join(workDir, "blocked.asc"), priv); !errors.Is(err, pgp.ErrV6PackageSigningUnsupported) {
				t.Fatalf("expected ErrV6PackageSigningUnsupported from SignRepomd, got %v", err)
			}

			// Missing strong PAYLOADDIGEST MUST fail closed even with AllowV6Experimental=true.
			if _, err := SignFileWithOptions(ctx, noDigestRPM, filepath.Join(workDir, "nd-out.rpm"), priv, SignOptions{AllowV6Experimental: true}); err == nil {
				t.Fatal("expected experimental v6 RPM signing without strong PAYLOADDIGEST to fail")
			}

			// AllowV6Experimental=true signs into RPMSIGTAG_OPENPGP (tag 278) and VerifyFile returns OK!
			outRPM := filepath.Join(workDir, string(preset)+"-signed.rpm")
			signRes, err := SignFileWithOptions(ctx, rpmPath, outRPM, priv, SignOptions{AllowV6Experimental: true})
			if err != nil {
				t.Fatalf("SignFileWithOptions(%s): %v", preset, err)
			}
			if signRes.HeaderSigTag != "OPENPGP" || signRes.PayloadSigTag != "" {
				t.Fatalf("expected OPENPGP header-only tag, got header=%q payload=%q", signRes.HeaderSigTag, signRes.PayloadSigTag)
			}
			verRes, err := VerifyFile(ctx, outRPM, kr)
			if err != nil || verRes.OverallStatus != "OK" {
				t.Fatalf("VerifyFile(%s) failed: %+v err=%v", preset, verRes, err)
			}
			if len(verRes.Signatures) != 1 || verRes.Signatures[0].Tag != "OPENPGP" || verRes.Signatures[0].Status != "OK" {
				t.Fatalf("unexpected signature details: %+v", verRes.Signatures)
			}

			// Experimental SignRepomdWithOptions + VerifyRepomd.
			ascPath, err := SignRepomdWithOptions(repomdPath, filepath.Join(workDir, string(preset)+".asc"), priv, SignOptions{AllowV6Experimental: true})
			if err != nil {
				t.Fatalf("SignRepomdWithOptions(%s): %v", preset, err)
			}
			vmd, err := VerifyRepomd(repomdPath, ascPath, kr)
			if err != nil || !vmd.Valid || vmd.Status != "OK" {
				t.Fatalf("VerifyRepomd(%s) failed: %+v err=%v", preset, vmd, err)
			}
		})
	}
}
