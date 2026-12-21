package apt

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/web-casa/mygo-gpg/internal/pgp"
)

func buildTestDeb(t *testing.T, dir, pkgName, version, arch, compression string) string {
	t.Helper()
	dpkgDeb, err := exec.LookPath("dpkg-deb")
	if err != nil {
		t.Skip("dpkg-deb not installed on host")
	}
	root := filepath.Join(dir, pkgName+"-"+version+"-"+arch+"-"+compression)
	debianDir := filepath.Join(root, "DEBIAN")
	if err := os.MkdirAll(debianDir, 0o755); err != nil {
		t.Fatal(err)
	}
	shareDir := filepath.Join(root, "usr", "share", pkgName)
	if err := os.MkdirAll(shareDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Explicitly enforce 0755 permissions so dpkg-deb succeeds even under umask 077.
	for _, p := range []string{root, debianDir, filepath.Join(root, "usr"), filepath.Join(root, "usr", "share"), shareDir} {
		if err := os.Chmod(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	control := fmt.Sprintf(`Package: %s
Version: %s
Section: utils
Priority: optional
Architecture: %s
Maintainer: Release Bot <apt@example.com>
Description: Test package for mygo-gpg pure Go APT engine
 This is a multi-line description paragraph.
 .
 Second paragraph preserved via deb822 continuation lines.
`, pkgName, version, arch)
	if err := os.WriteFile(filepath.Join(root, "DEBIAN", "control"), []byte(control), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "usr", "share", pkgName, "info.txt"), []byte("hello deb "+compression+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	outDeb := filepath.Join(dir, fmt.Sprintf("%s_%s_%s_%s.deb", pkgName, version, arch, compression))
	args := []string{"-Z" + compression, "--build", root, outDeb}
	cmd := exec.Command(dpkgDeb, args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("dpkg-deb -Z%s failed: %v\n%s", compression, err, string(out))
	}
	return outDeb
}

func TestInspectDebAllCompressionsAndAPTRepoCrossVerifyRealAptGet(t *testing.T) {
	debDir := t.TempDir()

	// Build real .deb packages using all 4 compression modes: gzip, xz, zstd, none!
	debGz := buildTestDeb(t, debDir, "mygo-demo-gz", "1.0.0-1", "arm64", "gzip")
	debXz := buildTestDeb(t, debDir, "mygo-demo-xz", "1.1.0-1", "amd64", "xz")
	debZst := buildTestDeb(t, debDir, "mygo-demo-zst", "1.2.0-1", "all", "zstd")
	debNone := buildTestDeb(t, debDir, "mygo-demo-none", "1.3.0-1", "arm64", "none")

	for _, tc := range []struct {
		path string
		pkg  string
		arch string
	}{
		{debGz, "mygo-demo-gz", "arm64"},
		{debXz, "mygo-demo-xz", "amd64"},
		{debZst, "mygo-demo-zst", "all"},
		{debNone, "mygo-demo-none", "arm64"},
	} {
		info, err := InspectDeb(tc.path)
		if err != nil {
			t.Fatalf("InspectDeb(%s) failed: %v", tc.pkg, err)
		}
		if info.Package != tc.pkg || info.Architecture != tc.arch || len(info.SHA256) != 64 {
			t.Fatalf("unexpected deb info: %+v", info)
		}
		desc := getDebField(info.Fields, "Description")
		if !strings.Contains(desc, "\n .\n Second paragraph") {
			t.Fatalf("multiline deb822 Description lost continuation: %q", desc)
		}
	}

	gpgvBin, _ := exec.LookPath("gpgv")
	aptGetBin, _ := exec.LookPath("apt-get")

	for _, preset := range []pgp.KeyPreset{pgp.PresetEd25519, pgp.PresetRSA3072} {
		t.Run(string(preset), func(t *testing.T) {
			rec, _, err := pgp.GenerateKey(pgp.GenerateOptions{
				Name:   "APT Release Bot",
				Email:  "apt-" + string(preset) + "@example.com",
				Preset: preset,
			})
			if err != nil {
				t.Fatal(err)
			}
			_, priv, _, err := pgp.SelectSigningKey([]pgp.StoredKeyRecord{*rec}, rec.Fingerprint, "", "", time.Now().UTC())
			if err != nil {
				t.Fatal(err)
			}
			kr, err := pgp.BuildPublicKeyRing([]pgp.StoredKeyRecord{*rec})
			if err != nil {
				t.Fatal(err)
			}

			// 1. Standard layout: dists/bookworm/main/binary-<arch>/
			stdRoot := filepath.Join(t.TempDir(), "std-repo")
			buildRes, err := BuildAndSignRepo(BuildRepoOptions{
				RepoRoot:        stdRoot,
				DebSources:      []string{debGz, debXz, debZst, debNone},
				Layout:          LayoutStandard,
				Suite:           "bookworm",
				Component:       "main",
				Origin:          "mygo-gpg",
				Label:           "mygo-gpg-test",
				Description:     "Pure Go signed APT repository",
				ValidFor:        7 * 24 * time.Hour,
				CopyDebsToPool:  true,
				ExportPubKey:    rec,
				PubKeyArmorName: "repo.asc",
				PubKeyBinName:   "repo.gpg",
			}, priv)
			if err != nil {
				t.Fatalf("BuildAndSignRepo(standard, %s) failed: %v", preset, err)
			}
			if buildRes.PackageCount != 4 || buildRes.PubKeyGPGPath == "" || buildRes.PubKeyAscPath == "" {
				t.Fatalf("unexpected BuildRepoResult: %+v", buildRes)
			}

			// Pure Go VerifyRepo -> OK (including all .debs)
			vRes, err := VerifyRepo(stdRoot, "bookworm", kr, true)
			if err != nil || !vRes.Valid || vRes.Status != "OK" || vRes.DebChecksCount != 4 {
				t.Fatalf("VerifyRepo(standard, %s) failed: %+v err=%v", preset, vRes, err)
			}

			// Real gpgv verification of BOTH InRelease and Release.gpg!
			if gpgvBin != "" {
				if out, err := exec.Command(gpgvBin, "--keyring", buildRes.PubKeyGPGPath, buildRes.InReleasePath).CombinedOutput(); err != nil {
					t.Fatalf("real gpgv rejected InRelease (%s): %v\n%s", preset, err, string(out))
				}
				if out, err := exec.Command(gpgvBin, "--keyring", buildRes.PubKeyGPGPath, buildRes.ReleaseGPG, buildRes.ReleasePath).CombinedOutput(); err != nil {
					t.Fatalf("real gpgv rejected Release.gpg (%s): %v\n%s", preset, err, string(out))
				}
			}

			// Isolated REAL Debian 13 `apt-get update` against our pure-Go signed file:// repository!
			if aptGetBin != "" {
				aptRoot := t.TempDir()
				for _, d := range []string{"etc/apt/sources.list.d", "etc/apt/preferences.d", "var/lib/apt/lists/partial", "var/cache/apt/archives/partial", "var/lib/dpkg"} {
					_ = os.MkdirAll(filepath.Join(aptRoot, d), 0o755)
				}
				_ = os.WriteFile(filepath.Join(aptRoot, "var/lib/dpkg/status"), nil, 0o644)
				sourcesList := filepath.Join(aptRoot, "etc/apt/sources.list")
				line := fmt.Sprintf("deb [signed-by=%s] file:%s bookworm main\n", buildRes.PubKeyGPGPath, stdRoot)
				_ = os.WriteFile(sourcesList, []byte(line), 0o644)

				cmd := exec.Command(aptGetBin,
					"-o", "Dir::Etc::sourcelist="+sourcesList,
					"-o", "Dir::Etc::sourceparts="+filepath.Join(aptRoot, "etc/apt/sources.list.d"),
					"-o", "Dir::Etc::preferencesparts="+filepath.Join(aptRoot, "etc/apt/preferences.d"),
					"-o", "Dir::State="+filepath.Join(aptRoot, "var/lib/apt"),
					"-o", "Dir::State::status="+filepath.Join(aptRoot, "var/lib/dpkg/status"),
					"-o", "Dir::Cache="+filepath.Join(aptRoot, "var/cache/apt"),
					"-o", "APT::Architectures::=arm64",
					"-o", "APT::Architectures::=amd64",
					"-o", "Acquire::AllowInsecureRepositories=false",
					"update",
				)
				out, err := cmd.CombinedOutput()
				t.Logf("real apt-get update (%s):\n%s", preset, string(out))
				if err != nil {
					t.Fatalf("real apt-get update REJECTED pure Go %s APT repo: %v\n%s", preset, err, string(out))
				}
			}

			// Tamper Packages file -> VerifyRepo MUST fail!
			pkgIdx := filepath.Join(stdRoot, "dists", "bookworm", "main", "binary-arm64", "Packages")
			origIdx, _ := os.ReadFile(pkgIdx)
			_ = os.WriteFile(pkgIdx, append(origIdx, []byte("\n# tampered\n")...), 0o644)
			vTamper, err := VerifyRepo(stdRoot, "bookworm", kr, true)
			if err != nil || vTamper.Valid || vTamper.Status != "FAILED" {
				t.Fatalf("expected VerifyRepo to fail on tampered Packages, got %+v err=%v", vTamper, err)
			}

			// 2. Flat layout build & verify
			flatRoot := filepath.Join(t.TempDir(), "flat-repo")
			if _, err := BuildAndSignRepo(BuildRepoOptions{
				RepoRoot:       flatRoot,
				DebSources:     []string{debGz, debZst},
				Layout:         LayoutFlat,
				Origin:         "mygo-gpg-flat",
				CopyDebsToPool: true,
			}, priv); err != nil {
				t.Fatalf("BuildAndSignRepo(flat) failed: %v", err)
			}
			vFlat, err := VerifyRepo(flatRoot, "", kr, true)
			if err != nil || !vFlat.Valid || vFlat.Layout != LayoutFlat || vFlat.DebChecksCount != 2 {
				t.Fatalf("VerifyRepo(flat) failed: %+v err=%v", vFlat, err)
			}

			// Regression P1-4 & P2-7: suite traversal and deb822 newline injection must be rejected!
			if _, err := VerifyRepo(stdRoot, "../../etc", kr, false); err == nil {
				t.Fatalf("expected suite path traversal to be rejected")
			}
			if _, err := BuildAndSignRepo(BuildRepoOptions{
				RepoRoot:       filepath.Join(t.TempDir(), "inject-repo"),
				DebSources:     []string{debGz},
				Layout:         LayoutFlat,
				Origin:         "good\nSuite: injected",
				CopyDebsToPool: true,
			}, priv); err == nil {
				t.Fatalf("expected deb822 newline injection in Origin to be rejected")
			}
		})
	}
}
