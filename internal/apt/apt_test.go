package apt

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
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

func appendArMember(buf *bytes.Buffer, name string, data []byte, includePad bool) {
	hdr := fmt.Sprintf("%-16s%-12d%-6d%-6d%-8o%-10d`\n", name, 0, 0, 0, 0o100644, len(data))
	buf.WriteString(hdr)
	buf.Write(data)
	if includePad && len(data)%2 == 1 {
		buf.WriteByte('\n')
	}
}

func buildTarWithOptionalControl(t testing.TB, controlContent string, includeControl bool) []byte {
	t.Helper()
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	if includeControl {
		body := []byte(controlContent)
		if err := tw.WriteHeader(&tar.Header{Name: "./control", Typeflag: tar.TypeReg, Size: int64(len(body)), Mode: 0o644}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	} else {
		body := []byte("not control")
		if err := tw.WriteHeader(&tar.Header{Name: "./other", Typeflag: tar.TypeReg, Size: int64(len(body)), Mode: 0o644}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return tarBuf.Bytes()
}

func buildSyntheticDeb(t testing.TB, controlMemberName, controlContent string, includeControl bool) []byte {
	t.Helper()
	rawTar := buildTarWithOptionalControl(t, controlContent, includeControl)
	var compressed []byte
	switch controlMemberName {
	case "control.tar":
		compressed = rawTar
	case "control.tar.gz":
		var b bytes.Buffer
		gw := gzip.NewWriter(&b)
		_, _ = gw.Write(rawTar)
		_ = gw.Close()
		compressed = b.Bytes()
	case "control.tar.xz":
		var b bytes.Buffer
		xw, err := xz.NewWriter(&b)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = xw.Write(rawTar)
		if err := xw.Close(); err != nil {
			t.Fatal(err)
		}
		compressed = b.Bytes()
	case "control.tar.zst":
		var b bytes.Buffer
		zw, err := zstd.NewWriter(&b)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = zw.Write(rawTar)
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		compressed = b.Bytes()
	default:
		t.Fatalf("unsupported control member name %q", controlMemberName)
	}

	var ar bytes.Buffer
	ar.WriteString(arMagicHeader)
	appendArMember(&ar, "debian-binary", []byte("2.0\n"), true)
	appendArMember(&ar, controlMemberName, compressed, true)
	appendArMember(&ar, "data.tar", buildTarWithOptionalControl(t, "", false), true)
	return ar.Bytes()
}

func TestInspectDebControlFormatsAndMalformedInputs(t *testing.T) {
	dir := t.TempDir()
	validControl := "Package: synth-pkg\nVersion: 1.0.0\nArchitecture: amd64\nDescription: line 1\n line 2\n"

	// All 4 control archive formats succeed in pure Go (no external tools required!).
	for _, member := range []string{"control.tar", "control.tar.gz", "control.tar.xz", "control.tar.zst"} {
		t.Run("valid_"+member, func(t *testing.T) {
			p := filepath.Join(dir, member+".deb")
			_ = os.WriteFile(p, buildSyntheticDeb(t, member, validControl, true), 0o644)
			info, err := InspectDeb(p)
			if err != nil {
				t.Fatalf("InspectDeb(%s) failed: %v", member, err)
			}
			if info.Package != "synth-pkg" || info.Version != "1.0.0" || info.Architecture != "amd64" {
				t.Fatalf("unexpected deb metadata: %+v", info)
			}
		})
	}

	// Missing control file inside control.tar.gz.
	missCtrl := filepath.Join(dir, "missing-control.deb")
	_ = os.WriteFile(missCtrl, buildSyntheticDeb(t, "control.tar.gz", "", false), 0o644)
	if _, err := InspectDeb(missCtrl); err == nil {
		t.Fatal("expected error for missing control file")
	}

	// Missing required fields (Package / Version / Architecture).
	for name, ctrl := range map[string]string{
		"no_package": "Version: 1.0\nArchitecture: amd64\n",
		"no_version": "Package: a\nArchitecture: amd64\n",
		"no_arch":    "Package: a\nVersion: 1.0\n",
	} {
		p := filepath.Join(dir, name+".deb")
		_ = os.WriteFile(p, buildSyntheticDeb(t, "control.tar.gz", ctrl, true), 0o644)
		if _, err := InspectDeb(p); err == nil {
			t.Errorf("expected error for %s", name)
		}
	}

	// Corrupt ar magic, truncated ar, corrupt header terminator, invalid size, missing members, out-of-order.
	validBytes := buildSyntheticDeb(t, "control.tar.gz", validControl, true)
	badCases := map[string][]byte{
		"corrupt_magic":   []byte("BADMAGIC\n" + string(validBytes[8:])),
		"truncated_magic": []byte("!<ar"),
		"truncated_body":  validBytes[:len(validBytes)-10],
		"bad_terminator": func() []byte {
			b := append([]byte(nil), validBytes...)
			b[8+58] = 'X'
			return b
		}(),
		"bad_size": func() []byte {
			var ar bytes.Buffer
			ar.WriteString(arMagicHeader)
			fmt.Fprintf(&ar, "%-16s%-12d%-6d%-6d%-8o%-10s`\n", "debian-binary", 0, 0, 0, 0o100644, "notanumber")
			return ar.Bytes()
		}(),
		"bad_debian_ver": func() []byte {
			var ar bytes.Buffer
			ar.WriteString(arMagicHeader)
			appendArMember(&ar, "debian-binary", []byte("9.9\n"), true)
			return ar.Bytes()
		}(),
		"missing_debian_binary": func() []byte {
			var ar bytes.Buffer
			ar.WriteString(arMagicHeader)
			appendArMember(&ar, "control.tar", buildTarWithOptionalControl(t, validControl, true), true)
			return ar.Bytes()
		}(),
		"missing_data_tar": func() []byte {
			var ar bytes.Buffer
			ar.WriteString(arMagicHeader)
			appendArMember(&ar, "debian-binary", []byte("2.0\n"), true)
			appendArMember(&ar, "control.tar", buildTarWithOptionalControl(t, validControl, true), true)
			return ar.Bytes()
		}(),
		"empty_data_tar": func() []byte {
			var ar bytes.Buffer
			ar.WriteString(arMagicHeader)
			appendArMember(&ar, "debian-binary", []byte("2.0\n"), true)
			appendArMember(&ar, "control.tar", buildTarWithOptionalControl(t, validControl, true), true)
			appendArMember(&ar, "data.tar", nil, true)
			return ar.Bytes()
		}(),
		"missing_odd_pad": func() []byte {
			var ar bytes.Buffer
			ar.WriteString(arMagicHeader)
			appendArMember(&ar, "debian-binary", []byte("2.0"), false) // 3 bytes, no trailing '\n'
			return ar.Bytes()
		}(),
		"duplicate_debian_binary": func() []byte {
			var ar bytes.Buffer
			ar.WriteString(arMagicHeader)
			appendArMember(&ar, "debian-binary", []byte("2.0\n"), true)
			appendArMember(&ar, "debian-binary", []byte("2.0\n"), true)
			return ar.Bytes()
		}(),
		"data_before_control": func() []byte {
			var ar bytes.Buffer
			ar.WriteString(arMagicHeader)
			appendArMember(&ar, "debian-binary", []byte("2.0\n"), true)
			appendArMember(&ar, "data.tar", []byte("abc"), true)
			return ar.Bytes()
		}(),
	}
	for name, data := range badCases {
		p := filepath.Join(dir, name+".deb")
		_ = os.WriteFile(p, data, 0o644)
		if _, err := InspectDeb(p); err == nil {
			t.Errorf("expected InspectDeb to reject %s", name)
		}
	}

	// ParseDeb822 error cases.
	for name, raw := range map[string]string{
		"empty":                  "",
		"continuation_no_field":  " continued line\n",
		"missing_colon":          "NoColonHere\n",
		"space_in_field_name":    "Bad Name: value\n",
	} {
		if _, err := ParseDeb822([]byte(raw)); err == nil {
			t.Errorf("expected ParseDeb822 to reject %s", name)
		}
	}
}

func TestBuildAndVerifyRepoMultiArchMultiVersionTamperAndExpiry(t *testing.T) {
	debDir := t.TempDir()
	writeDeb := func(filename, pkg, ver, arch string) string {
		p := filepath.Join(debDir, filename)
		ctrl := fmt.Sprintf("Package: %s\nVersion: %s\nArchitecture: %s\nMaintainer: Bot <b@example.com>\nDescription: %s %s\n", pkg, ver, arch, pkg, ver)
		_ = os.WriteFile(p, buildSyntheticDeb(t, "control.tar.gz", ctrl, true), 0o644)
		return p
	}
	debAmd1 := writeDeb("app_1.0_amd64.deb", "app", "1.0", "amd64")
	debAmd2 := writeDeb("app_2.0_amd64.deb", "app", "2.0", "amd64")
	debArm := writeDeb("app_1.0_arm64.deb", "app", "1.0", "arm64")
	debAll := writeDeb("app-common_1.0_all.deb", "app-common", "1.0", "all")

	rec, _, err := pgp.GenerateKey(pgp.GenerateOptions{Name: "APT Pure", Email: "aptpure@example.com", Preset: pgp.PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	otherRec, _, err := pgp.GenerateKey(pgp.GenerateOptions{Name: "Other", Email: "other@example.com", Preset: pgp.PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	_, priv, _, _ := pgp.SelectSigningKey([]pgp.StoredKeyRecord{*rec}, rec.Fingerprint, "", "", time.Now().UTC())
	kr, _ := pgp.BuildPublicKeyRing([]pgp.StoredKeyRecord{*rec})
	otherKR, _ := pgp.BuildPublicKeyRing([]pgp.StoredKeyRecord{*otherRec})

	// Standard layout with multi-arch + multi-version + CopyDebsToPool + pubkey exports.
	stdRoot := filepath.Join(t.TempDir(), "std")
	res, err := BuildAndSignRepo(BuildRepoOptions{
		RepoRoot:        stdRoot,
		DebSources:      []string{debAmd1, debAmd2, debArm, debAll},
		Layout:          LayoutStandard,
		Suite:           "stable",
		Component:       "main",
		Origin:          "test",
		Label:           "test",
		Description:     "multi-arch repo",
		ValidFor:        24 * time.Hour,
		CopyDebsToPool:  true,
		ExportPubKey:    rec,
		PubKeyArmorName: "repo.asc",
		PubKeyBinName:   "repo.gpg",
	}, priv)
	if err != nil {
		t.Fatalf("BuildAndSignRepo failed: %v", err)
	}
	if res.PackageCount != 4 || len(res.Architectures) != 2 {
		t.Fatalf("unexpected BuildRepoResult: %+v", res)
	}

	// Auto-detect single-suite standard layout when suite=""!
	vAuto, err := VerifyRepo(stdRoot, "", kr, true)
	if err != nil || !vAuto.Valid || vAuto.Layout != LayoutStandard || vAuto.Suite != "stable" || vAuto.DebChecksCount != 4 {
		t.Fatalf("VerifyRepo auto-detect failed: %+v err=%v", vAuto, err)
	}
	// Wrong keyring -> NOKEY.
	if vWrong, err := VerifyRepo(stdRoot, "stable", otherKR, false); err != nil || vWrong.Valid || vWrong.Status != "NOKEY" {
		t.Fatalf("expected NOKEY with wrong keyring, got %+v err=%v", vWrong, err)
	}
	// Real gpgv cross-verification if installed (use relative paths from stdRoot for Windows MSYS2 gpgv compatibility).
	if gpgvBin, err := exec.LookPath("gpgv"); err == nil {
		relKey, _ := filepath.Rel(stdRoot, res.PubKeyGPGPath)
		relInRel, _ := filepath.Rel(stdRoot, res.InReleasePath)
		relSig, _ := filepath.Rel(stdRoot, res.ReleaseGPG)
		relRel, _ := filepath.Rel(stdRoot, res.ReleasePath)
		cmd1 := exec.Command(gpgvBin, "--keyring", "./"+filepath.ToSlash(relKey), "./"+filepath.ToSlash(relInRel))
		cmd1.Dir = stdRoot
		if out, err := cmd1.CombinedOutput(); err != nil {
			t.Fatalf("gpgv rejected InRelease: %v\n%s", err, string(out))
		}
		cmd2 := exec.Command(gpgvBin, "--keyring", "./"+filepath.ToSlash(relKey), "./"+filepath.ToSlash(relSig), "./"+filepath.ToSlash(relRel))
		cmd2.Dir = stdRoot
		if out, err := cmd2.CombinedOutput(); err != nil {
			t.Fatalf("gpgv rejected Release.gpg: %v\n%s", err, string(out))
		}
	}

	// Independent 1-byte tamper tests: InRelease, Release.gpg, Packages.gz, and a .deb (verifyDebs=true vs false).
	flipOneByte := func(path string) func() {
		orig, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		tamp := append([]byte(nil), orig...)
		tamp[len(tamp)/2] ^= 0x01
		if err := os.WriteFile(path, tamp, 0o644); err != nil {
			t.Fatal(err)
		}
		return func() { _ = os.WriteFile(path, orig, 0o644) }
	}

	// 1. InRelease 1-byte tamper.
	restore := flipOneByte(res.InReleasePath)
	if v, err := VerifyRepo(stdRoot, "stable", kr, false); err != nil || v.Valid {
		t.Errorf("expected InRelease 1-byte tamper to fail, got %+v err=%v", v, err)
	}
	restore()

	// 2. Release.gpg 1-byte tamper.
	restore = flipOneByte(res.ReleaseGPG)
	if v, err := VerifyRepo(stdRoot, "stable", kr, false); err != nil || v.Valid {
		t.Errorf("expected Release.gpg 1-byte tamper to fail, got %+v err=%v", v, err)
	}
	restore()

	// 3. Packages.gz 1-byte tamper.
	pkgGz := filepath.Join(stdRoot, "dists", "stable", "main", "binary-amd64", "Packages.gz")
	restore = flipOneByte(pkgGz)
	if v, err := VerifyRepo(stdRoot, "stable", kr, false); err != nil || v.Valid {
		t.Errorf("expected Packages.gz 1-byte tamper to fail, got %+v err=%v", v, err)
	}
	restore()

	// 4. .deb 1-byte tamper: verifyDebs=true MUST fail; verifyDebs=false passes (only checks indices).
	poolDeb := filepath.Join(stdRoot, "pool", "main", "app_1.0_amd64.deb")
	restore = flipOneByte(poolDeb)
	if v, err := VerifyRepo(stdRoot, "stable", kr, true); err != nil || v.Valid {
		t.Errorf("expected .deb 1-byte tamper with verifyDebs=true to fail, got %+v err=%v", v, err)
	}
	if v, err := VerifyRepo(stdRoot, "stable", kr, false); err != nil || !v.Valid {
		t.Errorf("expected .deb 1-byte tamper with verifyDebs=false to still pass index checks, got %+v err=%v", v, err)
	}
	restore()

	// Expired Valid-Until rejection!
	expiredRoot := filepath.Join(t.TempDir(), "expired")
	expRes, err := BuildAndSignRepo(BuildRepoOptions{
		RepoRoot:       expiredRoot,
		DebSources:     []string{debAll},
		Layout:         LayoutFlat,
		CopyDebsToPool: true,
	}, priv)
	if err != nil {
		t.Fatal(err)
	}
	relBytes, _ := os.ReadFile(expRes.ReleasePath)
	pastLine := "Valid-Until: " + time.Now().UTC().Add(-24*time.Hour).Format("Mon, 02 Jan 2006 15:04:05 UTC") + "\n"
	expiredRel := append([]byte(pastLine), relBytes...)
	_ = os.WriteFile(expRes.ReleasePath, expiredRel, 0o644)
	expInRel, _ := pgp.SignCleartext(expiredRel, priv)
	expGPG, _ := pgp.SignDetached(bytes.NewReader(expiredRel), priv, true)
	_ = os.WriteFile(expRes.InReleasePath, expInRel, 0o644)
	_ = os.WriteFile(expRes.ReleaseGPG, expGPG, 0o644)
	if vExp, err := VerifyRepo(expiredRoot, "", kr, false); err != nil || vExp.Valid || vExp.Status != "EXPIRED" || vExp.ValidUntilOK {
		t.Fatalf("expected EXPIRED for expired Valid-Until, got %+v err=%v", vExp, err)
	}

	// BuildAndSignRepo error cases.
	if _, err := BuildAndSignRepo(BuildRepoOptions{RepoRoot: t.TempDir(), DebSources: []string{debAll}}, nil); err == nil {
		t.Fatal("expected nil key error")
	}
	locked := *priv
	locked.Encrypted = true
	if _, err := BuildAndSignRepo(BuildRepoOptions{RepoRoot: t.TempDir(), DebSources: []string{debAll}}, &locked); err == nil {
		t.Fatal("expected locked key error")
	}
	if _, err := BuildAndSignRepo(BuildRepoOptions{RepoRoot: " ", DebSources: []string{debAll}}, priv); err == nil {
		t.Fatal("expected empty root error")
	}
	if _, err := BuildAndSignRepo(BuildRepoOptions{RepoRoot: t.TempDir(), DebSources: []string{debAll}, Layout: "bogus"}, priv); err == nil {
		t.Fatal("expected invalid layout error")
	}
	if _, err := BuildAndSignRepo(BuildRepoOptions{RepoRoot: t.TempDir(), DebSources: []string{debAll}, CopyDebsToPool: false}, priv); err == nil {
		t.Fatal("expected external deb without CopyDebsToPool to fail")
	}
	// Duplicate identical deb skipped cleanly; conflicting basename refused!
	if _, err := BuildAndSignRepo(BuildRepoOptions{
		RepoRoot:       filepath.Join(t.TempDir(), "dup"),
		DebSources:     []string{debAll, debAll},
		Layout:         LayoutFlat,
		CopyDebsToPool: true,
	}, priv); err != nil {
		t.Fatalf("expected identical duplicate deb to be skipped cleanly: %v", err)
	}
	conflictDir := t.TempDir()
	conflictDeb := filepath.Join(conflictDir, "app_1.0_amd64.deb")
	_ = os.WriteFile(conflictDeb, buildSyntheticDeb(t, "control.tar.gz", "Package: app\nVersion: 9.9\nArchitecture: amd64\n", true), 0o644)
	if _, err := BuildAndSignRepo(BuildRepoOptions{
		RepoRoot:       filepath.Join(t.TempDir(), "conflict"),
		DebSources:     []string{debAmd1, conflictDeb},
		Layout:         LayoutFlat,
		CopyDebsToPool: true,
	}, priv); err == nil {
		t.Fatal("expected conflicting deb basename to fail")
	}
	// Missing InRelease & Release.gpg rejected.
	noSigDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(noSigDir, "Release"), relBytes, 0o644)
	if v, err := VerifyRepo(noSigDir, "", kr, false); err != nil || v.Valid || v.Status != "FAILED" {
		t.Fatalf("expected FAILED when InRelease and Release.gpg are absent, got %+v err=%v", v, err)
	}
	// parseAPTTime formats & error.
	if _, err := parseAPTTime("not-a-date"); err == nil {
		t.Fatal("expected parseAPTTime error")
	}
	if _, err := parseAPTTime("Mon, 02 Jan 2026 15:04:05 UTC"); err != nil {
		t.Fatalf("parseAPTTime valid failed: %v", err)
	}

	// VerifyPackagesDebs with Packages.xz and Packages.zst + unsupported format.
	pkgPlain, _ := os.ReadFile(filepath.Join(expiredRoot, "Packages"))
	var xzBuf bytes.Buffer
	xw, _ := xz.NewWriter(&xzBuf)
	_, _ = xw.Write(pkgPlain)
	_ = xw.Close()
	xzPath := filepath.Join(expiredRoot, "Packages.xz")
	_ = os.WriteFile(xzPath, xzBuf.Bytes(), 0o644)
	if n, err := verifyPackagesDebs(expiredRoot, xzPath, "xz", map[string]verifiedDebMeta{}); err != nil || n != 1 {
		t.Fatalf("verifyPackagesDebs(xz) failed: n=%d err=%v", n, err)
	}
	var zstBuf bytes.Buffer
	zw, _ := zstd.NewWriter(&zstBuf)
	_, _ = zw.Write(pkgPlain)
	_ = zw.Close()
	zstPath := filepath.Join(expiredRoot, "Packages.zst")
	_ = os.WriteFile(zstPath, zstBuf.Bytes(), 0o644)
	if n, err := verifyPackagesDebs(expiredRoot, zstPath, "zst", map[string]verifiedDebMeta{}); err != nil || n != 1 {
		t.Fatalf("verifyPackagesDebs(zst) failed: n=%d err=%v", n, err)
	}
	if _, err := verifyPackagesDebs(expiredRoot, zstPath, "bz2", map[string]verifiedDebMeta{}); err == nil {
		t.Fatal("expected unsupported Packages format error")
	}

	// Symlink inside APT repo MUST be refused by VerifyRepo.
	symRoot := filepath.Join(t.TempDir(), "sym-repo")
	symRes, err := BuildAndSignRepo(BuildRepoOptions{
		RepoRoot:       symRoot,
		DebSources:     []string{debAll},
		Layout:         LayoutFlat,
		CopyDebsToPool: true,
	}, priv)
	if err != nil {
		t.Fatal(err)
	}
	_ = symRes
	poolDebSym := filepath.Join(symRoot, "app-common_1.0_all.deb")
	_ = os.Remove(poolDebSym)
	if err := os.Symlink(debAll, poolDebSym); err == nil {
		if v, err := VerifyRepo(symRoot, "", kr, true); err != nil || v.Valid || v.Status != "FAILED" {
			t.Fatalf("expected symlink deb inside repo to be refused, got %+v err=%v", v, err)
		}
	}

	// Directory scan in BuildAndSignRepo + Arch: all-only repo + VerifyRepo edge cases.
	dirRepo := filepath.Join(t.TempDir(), "dir-repo")
	_ = os.MkdirAll(dirRepo, 0o755)
	_ = os.WriteFile(filepath.Join(dirRepo, "only_all.deb"), buildSyntheticDeb(t, "control.tar.gz", "Package: onlyall\nVersion: 1.0\nArchitecture: all\n", true), 0o644)
	dirRes, err := BuildAndSignRepo(BuildRepoOptions{
		RepoRoot:   dirRepo,
		DebSources: nil, // defaults to repoRoot
		Layout:     LayoutStandard,
		Suite:      "unstable",
		Component:  "contrib",
	}, priv)
	if err != nil || len(dirRes.Architectures) != 1 || dirRes.Architectures[0] != "all" {
		t.Fatalf("BuildAndSignRepo(all-only dir scan) failed: res=%+v err=%v", dirRes, err)
	}

	// Non-.deb file source rejected.
	notDeb := filepath.Join(t.TempDir(), "readme.txt")
	_ = os.WriteFile(notDeb, []byte("hi"), 0o644)
	if _, err := collectDebPaths([]string{notDeb}, t.TempDir()); err == nil {
		t.Fatal("expected non-.deb file error")
	}

	// InRelease plaintext mismatch with Release rejected.
	mismatchRoot := filepath.Join(t.TempDir(), "mismatch")
	mmRes, err := BuildAndSignRepo(BuildRepoOptions{
		RepoRoot:       mismatchRoot,
		DebSources:     []string{debAll},
		Layout:         LayoutFlat,
		CopyDebsToPool: true,
	}, priv)
	if err != nil {
		t.Fatal(err)
	}
	altInRel, _ := pgp.SignCleartext([]byte("Suite: different\nSHA256:\n"), priv)
	_ = os.WriteFile(mmRes.InReleasePath, altInRel, 0o644)
	if v, err := VerifyRepo(mismatchRoot, "", kr, false); err != nil || v.Valid || v.Status != "FAILED" {
		t.Fatalf("expected InRelease mismatch with Release to fail, got %+v err=%v", v, err)
	}

	// Missing SHA256 section & duplicate SHA256 section & invalid Valid-Until & malformed hash line.
	signCustomRelease := func(content string) string {
		r := filepath.Join(t.TempDir(), "custom-rel")
		_ = os.MkdirAll(r, 0o755)
		b := []byte(content)
		_ = os.WriteFile(filepath.Join(r, "Release"), b, 0o644)
		inR, _ := pgp.SignCleartext(b, priv)
		_ = os.WriteFile(filepath.Join(r, "InRelease"), inR, 0o644)
		return r
	}
	for name, body := range map[string]string{
		"missing_sha256":  "Suite: stable\n",
		"dup_sha256":      "SHA256:\n a 1 b\nSHA256:\n a 1 b\n",
		"bad_valid_until": "Valid-Until: not-a-time\nSHA256:\n a 1 b\n",
		"bad_hash_line":   "SHA256:\n onlytwo fields\n",
		"bad_size":        "SHA256:\n abc notnum Packages\n",
		"unsafe_path":     "SHA256:\n abc 1 ../escape\n",
		"missing_file":    "SHA256:\n " + strings.Repeat("a", 64) + " 1 nonexistent\n",
	} {
		r := signCustomRelease(body)
		if v, err := VerifyRepo(r, "", kr, false); err != nil || v.Valid {
			t.Errorf("expected custom Release %s to fail, got %+v err=%v", name, v, err)
		}
	}

	// pickPreferredIndex ordering.
	best := pickPreferredIndex([]pkgIndexSource{{format: "zst"}, {format: "xz"}, {format: "gz"}, {format: ""}})
	if best.format != "" {
		t.Fatalf("expected plain format preferred, got %q", best.format)
	}

	// verifyPackagesDebs error cases: corrupt gz/xz/zst, missing fields, unsafe Filename, invalid Size, mismatched hash.
	badGz := filepath.Join(expiredRoot, "bad.gz")
	_ = os.WriteFile(badGz, []byte("not gzip"), 0o644)
	if _, err := verifyPackagesDebs(expiredRoot, badGz, "gz", map[string]verifiedDebMeta{}); err == nil {
		t.Error("expected error for corrupt gz Packages")
	}
	badXz := filepath.Join(expiredRoot, "bad.xz")
	_ = os.WriteFile(badXz, []byte("not xz"), 0o644)
	if _, err := verifyPackagesDebs(expiredRoot, badXz, "xz", map[string]verifiedDebMeta{}); err == nil {
		t.Error("expected error for corrupt xz Packages")
	}
	badZst := filepath.Join(expiredRoot, "bad.zst")
	_ = os.WriteFile(badZst, []byte("not zst"), 0o644)
	if _, err := verifyPackagesDebs(expiredRoot, badZst, "zst", map[string]verifiedDebMeta{}); err == nil {
		t.Error("expected error for corrupt zst Packages")
	}
	for name, content := range map[string]string{
		"missing_fields": "Package: x\n",
		"unsafe_path":    "Filename: ../evil.deb\nSize: 1\nSHA256: abc\n",
		"bad_size":       "Filename: x.deb\nSize: notnum\nSHA256: abc\n",
		"missing_deb":    "Filename: nonexistent.deb\nSize: 1\nSHA256: abc\n",
	} {
		p := filepath.Join(expiredRoot, "Packages."+name)
		_ = os.WriteFile(p, []byte(content), 0o644)
		if _, err := verifyPackagesDebs(expiredRoot, p, "", map[string]verifiedDebMeta{}); err == nil {
			t.Errorf("expected verifyPackagesDebs(%s) to fail", name)
		}
	}

	// BuildAndSignRepo with existing conflicting .deb already on disk at destination path.
	preConfRoot := filepath.Join(t.TempDir(), "preconf")
	_ = os.MkdirAll(preConfRoot, 0o755)
	_ = os.WriteFile(filepath.Join(preConfRoot, "app_1.0_amd64.deb"), buildSyntheticDeb(t, "control.tar.gz", "Package: other\nVersion: 0.1\nArchitecture: amd64\n", true), 0o644)
	if _, err := BuildAndSignRepo(BuildRepoOptions{
		RepoRoot:       preConfRoot,
		DebSources:     []string{debAmd1},
		Layout:         LayoutFlat,
		CopyDebsToPool: true,
	}, priv); err == nil {
		t.Fatal("expected error refusing to overwrite existing conflicting .deb on disk")
	}

	// BuildAndSignRepo with explicit Architectures + Codename + missing source directory.
	if _, err := BuildAndSignRepo(BuildRepoOptions{
		RepoRoot:   filepath.Join(t.TempDir(), "nosrc"),
		DebSources: []string{filepath.Join(t.TempDir(), "does-not-exist")},
		Layout:     LayoutFlat,
	}, priv); err == nil {
		t.Fatal("expected error for missing source path")
	}
	if _, err := BuildAndSignRepo(BuildRepoOptions{
		RepoRoot:      filepath.Join(t.TempDir(), "explarch"),
		DebSources:    []string{debAmd1},
		Layout:        LayoutStandard,
		Suite:         "trixie",
		Codename:      "trixie",
		Component:     "main",
		Architectures: []string{"amd64", "arm64"},
		CopyDebsToPool: true,
	}, priv); err != nil {
		t.Fatalf("BuildAndSignRepo explicit Architectures failed: %v", err)
	}

	// InspectDeb: duplicate control archive, duplicate data archive, unsupported data.tar.lzo.
	dupCtrlDeb := filepath.Join(t.TempDir(), "dupctrl.deb")
	var ar1 bytes.Buffer
	ar1.WriteString(arMagicHeader)
	appendArMember(&ar1, "debian-binary", []byte("2.0\n"), true)
	appendArMember(&ar1, "control.tar", buildTarWithOptionalControl(t, "Package: a\nVersion: 1\nArchitecture: all\n", true), true)
	appendArMember(&ar1, "control.tar", buildTarWithOptionalControl(t, "Package: a\nVersion: 1\nArchitecture: all\n", true), true)
	_ = os.WriteFile(dupCtrlDeb, ar1.Bytes(), 0o644)
	if _, err := InspectDeb(dupCtrlDeb); err == nil {
		t.Error("expected duplicate control archive error")
	}
	unsupDataDeb := filepath.Join(t.TempDir(), "unsup.deb")
	var ar2 bytes.Buffer
	ar2.WriteString(arMagicHeader)
	appendArMember(&ar2, "debian-binary", []byte("2.0\n"), true)
	appendArMember(&ar2, "control.tar", buildTarWithOptionalControl(t, "Package: a\nVersion: 1\nArchitecture: all\n", true), true)
	appendArMember(&ar2, "data.tar.lzo", []byte("fake"), true)
	_ = os.WriteFile(unsupDataDeb, ar2.Bytes(), 0o644)
	if _, err := InspectDeb(unsupDataDeb); err == nil {
		t.Error("expected unsupported data archive error")
	}

	// CODEX-B-03: duplicate Filename stanzas with conflicting Size/SHA256 MUST fail.
	conflictPkg := filepath.Join(expiredRoot, "Packages.conflict")
	pkgInfo, err := InspectDeb(debAll)
	if err != nil {
		t.Fatal(err)
	}
	debBytes, err := os.ReadFile(debAll)
	if err != nil {
		t.Fatal(err)
	}
	relDebName := "dup_test.deb"
	if err := os.WriteFile(filepath.Join(expiredRoot, relDebName), debBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	dupSame := fmt.Sprintf("Filename: %s\nSize: %d\nSHA256: %s\n\nFilename: ./%s\nSize: %d\nSHA256: %s\n",
		relDebName, pkgInfo.Size, pkgInfo.SHA256,
		relDebName, pkgInfo.Size, strings.ToUpper(pkgInfo.SHA256),
	)
	_ = os.WriteFile(conflictPkg, []byte(dupSame), 0o644)
	if n, err := verifyPackagesDebs(expiredRoot, conflictPkg, "", map[string]verifiedDebMeta{}); err != nil || n != 1 {
		t.Fatalf("CODEX-B-03 matching duplicates should pass once: n=%d err=%v", n, err)
	}
	dupConflictHash := fmt.Sprintf("Filename: %s\nSize: %d\nSHA256: %s\n\nFilename: ./%s\nSize: %d\nSHA256: %s\n",
		relDebName, pkgInfo.Size, pkgInfo.SHA256,
		relDebName, pkgInfo.Size, strings.Repeat("0", 64),
	)
	_ = os.WriteFile(conflictPkg, []byte(dupConflictHash), 0o644)
	if _, err := verifyPackagesDebs(expiredRoot, conflictPkg, "", map[string]verifiedDebMeta{}); err == nil || !strings.Contains(err.Error(), "conflicting metadata for duplicate package path") {
		t.Fatalf("CODEX-B-03 expected conflicting duplicate SHA256 error, got %v", err)
	}
	dupConflictSize := fmt.Sprintf("Filename: %s\nSize: %d\nSHA256: %s\n\nFilename: %s\nSize: %d\nSHA256: %s\n",
		relDebName, pkgInfo.Size, pkgInfo.SHA256,
		relDebName, pkgInfo.Size+1, pkgInfo.SHA256,
	)
	_ = os.WriteFile(conflictPkg, []byte(dupConflictSize), 0o644)
	if _, err := verifyPackagesDebs(expiredRoot, conflictPkg, "", map[string]verifiedDebMeta{}); err == nil || !strings.Contains(err.Error(), "conflicting metadata for duplicate package path") {
		t.Fatalf("CODEX-B-03 expected conflicting duplicate Size error, got %v", err)
	}

	// CODEX-B-04: BuildAndSignRepo with CopyDebsToPool=false MUST reject symlink .deb inside repoRoot.
	symBuildRoot := filepath.Join(t.TempDir(), "sym-build")
	_ = os.MkdirAll(symBuildRoot, 0o755)
	linkPath := filepath.Join(symBuildRoot, "linked.deb")
	if err := os.Symlink(debAll, linkPath); err == nil {
		if _, err := BuildAndSignRepo(BuildRepoOptions{
			RepoRoot:       symBuildRoot,
			DebSources:     []string{symBuildRoot},
			Layout:         LayoutFlat,
			CopyDebsToPool: false,
		}, priv); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("CODEX-B-04 expected symlink rejection during BuildAndSignRepo, got %v", err)
		}
	}

	// CODEX-B-05: InRelease-only repositories (standard and flat) MUST verify cleanly.
	inRelStdRoot := filepath.Join(t.TempDir(), "inrel-std")
	stdRes, err := BuildAndSignRepo(BuildRepoOptions{
		RepoRoot:       inRelStdRoot,
		DebSources:     []string{debAmd1},
		Layout:         LayoutStandard,
		Suite:          "stable",
		Component:      "main",
		ValidFor:       24 * time.Hour,
		CopyDebsToPool: true,
	}, priv)
	if err != nil {
		t.Fatalf("build std repo for InRelease-only test: %v", err)
	}
	_ = os.Remove(stdRes.ReleasePath)
	_ = os.Remove(stdRes.ReleaseGPG)
	vrStd, err := VerifyRepo(inRelStdRoot, "", kr, true)
	if err != nil || !vrStd.Valid || vrStd.Status != "OK" || vrStd.Layout != LayoutStandard || vrStd.Suite != "stable" || vrStd.DebChecksCount != 1 {
		t.Fatalf("CODEX-B-05 standard InRelease-only verify failed: vr=%+v err=%v", vrStd, err)
	}

	inRelFlatRoot := filepath.Join(t.TempDir(), "inrel-flat")
	flatRes, err := BuildAndSignRepo(BuildRepoOptions{
		RepoRoot:       inRelFlatRoot,
		DebSources:     []string{debAll},
		Layout:         LayoutFlat,
		CopyDebsToPool: true,
	}, priv)
	if err != nil {
		t.Fatalf("build flat repo for InRelease-only test: %v", err)
	}
	_ = os.Remove(flatRes.ReleasePath)
	_ = os.Remove(flatRes.ReleaseGPG)
	vrFlat, err := VerifyRepo(inRelFlatRoot, "", kr, true)
	if err != nil || !vrFlat.Valid || vrFlat.Status != "OK" || vrFlat.Layout != LayoutFlat || vrFlat.DebChecksCount != 1 {
		t.Fatalf("CODEX-B-05 flat InRelease-only verify failed: vr=%+v err=%v", vrFlat, err)
	}
	// Tampering InRelease body MUST fail verification.
	inRelRaw, _ := os.ReadFile(flatRes.InReleasePath)
	tampered := bytes.Replace(inRelRaw, []byte("Packages"), []byte("Packagex"), 1)
	_ = os.WriteFile(flatRes.InReleasePath, tampered, 0o644)
	if vrBad, err := VerifyRepo(inRelFlatRoot, "", kr, true); err != nil || vrBad.Valid || vrBad.Status == "OK" {
		t.Fatalf("CODEX-B-05 tampered InRelease-only should fail: vr=%+v err=%v", vrBad, err)
	}
}
