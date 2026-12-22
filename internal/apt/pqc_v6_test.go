package apt

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/web-casa/mygo-gpg/internal/pgp"
)

func TestPQCV6APTDefaultGuardAndExperimentalSigning(t *testing.T) {
	debDir := t.TempDir()
	debPath := filepath.Join(debDir, "pqc-demo_1.0.0_all.deb")
	control := "Package: pqc-demo\nVersion: 1.0.0\nArchitecture: all\nMaintainer: Test <t@example.com>\nDescription: PQC test\n"
	if err := os.WriteFile(debPath, buildSyntheticDeb(t, "control.tar.gz", control, true), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, preset := range []pgp.KeyPreset{pgp.PresetPQCHybrid, pgp.PresetPQCHigh} {
		t.Run(string(preset), func(t *testing.T) {
			rec, sum, err := pgp.GenerateKey(pgp.GenerateOptions{
				Name:   "APT PQC",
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

			blockedRoot := filepath.Join(t.TempDir(), "blocked-repo")
			if _, err := BuildAndSignRepo(BuildRepoOptions{
				RepoRoot:       blockedRoot,
				DebSources:     []string{debPath},
				Layout:         LayoutStandard,
				Suite:          "stable",
				Component:      "main",
				CopyDebsToPool: true,
			}, priv); !errors.Is(err, pgp.ErrV6PackageSigningUnsupported) {
				t.Fatalf("expected ErrV6PackageSigningUnsupported by default, got %v", err)
			}
			if _, err := os.Stat(blockedRoot); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("expected blocked repo root not to be created, stat err=%v", err)
			}

			expRoot := filepath.Join(t.TempDir(), "exp-repo")
			res, err := BuildAndSignRepo(BuildRepoOptions{
				RepoRoot:            expRoot,
				DebSources:          []string{debPath},
				Layout:              LayoutStandard,
				Suite:               "stable",
				Component:           "main",
				CopyDebsToPool:      true,
				AllowV6Experimental: true,
			}, priv)
			if err != nil {
				t.Fatalf("BuildAndSignRepo(%s, experimental): %v", preset, err)
			}
			if len(res.Warnings) == 0 {
				t.Fatal("expected experimental warning in BuildRepoResult.Warnings")
			}
			vr, err := VerifyRepo(expRoot, "stable", openpgp.EntityList{ent}, true)
			if err != nil || !vr.Valid || vr.Status != "OK" {
				t.Fatalf("VerifyRepo(%s) failed: %+v err=%v", preset, vr, err)
			}
		})
	}
}
