package rpm

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/web-casa/mygo-gpg/internal/pgp"
)

func buildTestRPM(t *testing.T, outDir string) string {
	t.Helper()
	rpmbuildBin, err := exec.LookPath("rpmbuild")
	if err != nil {
		t.Skip("rpmbuild not installed on host")
	}
	topDir := filepath.Join(outDir, "rpmbuild")
	for _, sub := range []string{"BUILD", "RPMS", "SOURCES", "SPECS", "SRPMS", "BUILDROOT"} {
		if err := os.MkdirAll(filepath.Join(topDir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	spec := `Name: mygo-gpg-testpkg
Version: 1.2.3
Release: 1
Summary: Test package for mygo-gpg pure Go RPM signing
License: MIT
BuildArch: noarch

%description
Minimal test RPM package built cleanly during unit tests.

%install
mkdir -p %{buildroot}/usr/share/mygo-gpg-testpkg
echo "hello from mygo-gpg rpm test" > %{buildroot}/usr/share/mygo-gpg-testpkg/README.txt

%files
/usr/share/mygo-gpg-testpkg/README.txt
`
	specPath := filepath.Join(topDir, "SPECS", "test.spec")
	if err := os.WriteFile(specPath, []byte(spec), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(rpmbuildBin,
		"--define", "_topdir "+topDir,
		"-bb", specPath,
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("rpmbuild failed: %v\n%s", err, string(out))
	}
	matches, err := filepath.Glob(filepath.Join(topDir, "RPMS", "noarch", "*.rpm"))
	if err != nil || len(matches) == 0 {
		t.Fatalf("no built RPM found: %v", err)
	}
	return matches[0]
}

func TestPureGoRPMSignAndVerifyBidirectionalWithRealRPM(t *testing.T) {
	rpmBin, err := exec.LookPath("rpm")
	if err != nil {
		t.Skip("rpm binary not installed on host")
	}
	rpmsignBin, _ := exec.LookPath("rpmsign")
	gpgBin, _ := exec.LookPath("gpg")
	gpgconfBin, _ := exec.LookPath("gpgconf")

	unsignedRPM := buildTestRPM(t, t.TempDir())

	// Unsigned RPM must report UNSIGNED (never OK).
	vUnsigned, err := VerifyFile(context.Background(), unsignedRPM, nil)
	if err != nil || vUnsigned.OverallStatus != "UNSIGNED" || !vUnsigned.Supported {
		t.Fatalf("expected UNSIGNED for fresh rpmbuild package, got %+v err=%v", vUnsigned, err)
	}
	if vUnsigned.Package.Name != "mygo-gpg-testpkg" || vUnsigned.Package.Version != "1.2.3" {
		t.Fatalf("unexpected parsed RPM metadata: %+v", vUnsigned.Package)
	}

	for _, preset := range []pgp.KeyPreset{pgp.PresetRSA3072, pgp.PresetEd25519} {
		t.Run(string(preset), func(t *testing.T) {
			rec, _, err := pgp.GenerateKey(pgp.GenerateOptions{
				Name:   "RPM Release Bot",
				Email:  "rpm-" + string(preset) + "@example.com",
				Preset: preset,
			})
			if err != nil {
				t.Fatalf("GenerateKey(%s): %v", preset, err)
			}
			_, priv, _, err := pgp.SelectSigningKey([]pgp.StoredKeyRecord{*rec}, rec.Fingerprint, "", "", time.Now().UTC())
			if err != nil {
				t.Fatal(err)
			}
			kr, err := pgp.BuildPublicKeyRing([]pgp.StoredKeyRecord{*rec})
			if err != nil {
				t.Fatal(err)
			}

			workDir := t.TempDir()
			signedPath := filepath.Join(workDir, "signed-"+string(preset)+".rpm")

			// 1. Pure Go SignFile
			sRes, err := SignFile(context.Background(), unsignedRPM, signedPath, priv)
			if err != nil {
				t.Fatalf("SignFile(%s) failed: %v", preset, err)
			}
			t.Logf("signed %s with tags %s+%s", preset, sRes.HeaderSigTag, sRes.PayloadSigTag)

			// 2. Pure Go VerifyFile -> OK
			vRes, err := VerifyFile(context.Background(), signedPath, kr)
			if err != nil || vRes.OverallStatus != "OK" {
				t.Fatalf("VerifyFile(%s) failed: %+v err=%v", preset, vRes, err)
			}
			wantSigs := 2
			if sRes.HeaderSigTag == "OPENPGP" {
				wantSigs = 1 // RPM v6 uses header-only RPMSIGTAG_OPENPGP bound to SHA-256 PAYLOADDIGEST
			}
			if len(vRes.Signatures) != wantSigs {
				t.Fatalf("expected %d RPM signature(s) for tag %s, got %d", wantSigs, sRes.HeaderSigTag, len(vRes.Signatures))
			}

			// 3. Cross-verify our pure-Go signed RPM with REAL host `rpm --checksig -v`!
			pubAsc, err := pgp.ExportPublicKey(*rec, true)
			if err != nil {
				t.Fatal(err)
			}
			pubPath := filepath.Join(workDir, "RPM-GPG-KEY.asc")
			_ = os.WriteFile(pubPath, pubAsc, 0o644)
			rpmDB := filepath.Join(workDir, "rpmdb")
			_ = os.MkdirAll(rpmDB, 0o700)

			impCmd := exec.Command(rpmBin, "--dbpath", rpmDB, "--import", pubPath)
			if out, err := impCmd.CombinedOutput(); err != nil {
				t.Fatalf("rpm --import (%s) failed: %v\n%s", preset, err, string(out))
			}
			chkCmd := exec.Command(rpmBin, "--dbpath", rpmDB, "--checksig", "-v", signedPath)
			chkOut, chkErr := chkCmd.CombinedOutput()
			t.Logf("real rpm --checksig -v (%s):\n%s", preset, string(chkOut))
			if chkErr != nil {
				t.Fatalf("real rpm --checksig -v REJECTED pure Go %s RPM signature: %v\n%s", preset, chkErr, string(chkOut))
			}
			if !strings.Contains(string(chkOut), "Header") || !strings.Contains(string(chkOut), ": OK") {
				t.Fatalf("unexpected rpm --checksig output:\n%s", string(chkOut))
			}

			// 4. Tamper payload last byte -> Pure Go VerifyFile MUST report FAILED!
			rawSigned, _ := os.ReadFile(signedPath)
			rawSigned[len(rawSigned)-1] ^= 0xff
			tamperedPath := filepath.Join(workDir, "tampered.rpm")
			_ = os.WriteFile(tamperedPath, rawSigned, 0o644)
			vTamper, err := VerifyFile(context.Background(), tamperedPath, kr)
			if err != nil || vTamper.OverallStatus != "FAILED" {
				t.Fatalf("expected FAILED for tampered RPM, got %+v err=%v", vTamper, err)
			}

			// 5. Empty keyring -> NOKEY
			vNoKey, err := VerifyFile(context.Background(), signedPath, nil)
			if err != nil || vNoKey.OverallStatus != "NOKEY" {
				t.Fatalf("expected NOKEY with empty keyring, got %+v err=%v", vNoKey, err)
			}

			// 6. Repomd.xml pure Go sign + verify + real gpgv check
			repomdPath := filepath.Join(workDir, "repomd.xml")
			_ = os.WriteFile(repomdPath, []byte("<repomd><revision>123</revision></repomd>\n"), 0o644)
			sigPath, err := SignRepomd(repomdPath, "", priv)
			if err != nil {
				t.Fatalf("SignRepomd failed: %v", err)
			}
			vRepo, err := VerifyRepomd(repomdPath, sigPath, kr)
			if err != nil || !vRepo.Valid {
				t.Fatalf("VerifyRepomd failed: %+v err=%v", vRepo, err)
			}

			// 7. Reverse direction: real `rpmsign --addsign` -> Pure Go `VerifyFile`!
			if rpmsignBin != "" && gpgBin != "" {
				shortGPG, err := os.MkdirTemp("", "mgp-rpmsign-*")
				if err != nil {
					t.Fatal(err)
				}
				defer func() {
					if gpgconfBin != "" {
						c := exec.Command(gpgconfBin, "--homedir", shortGPG, "--kill", "gpg-agent")
						c.Env = append(os.Environ(), "GNUPGHOME="+shortGPG)
						_ = c.Run()
					}
					_ = os.RemoveAll(shortGPG)
				}()
				_ = os.Chmod(shortGPG, 0o700)

				_ = os.WriteFile(filepath.Join(shortGPG, "gpg.conf"), []byte("batch\npinentry-mode loopback\n"), 0o600)

				rawPriv, err := pgp.ExportPrivateKey(*rec, "", "", true)
				if err != nil {
					t.Fatal(err)
				}
				privFile := filepath.Join(shortGPG, "sec.asc")
				_ = os.WriteFile(privFile, rawPriv, 0o600)

				impGPG := exec.Command(gpgBin, "--homedir", shortGPG, "--batch", "--yes", "--import", privFile)
				impGPG.Env = append(os.Environ(), "GNUPGHOME="+shortGPG)
				if out, err := impGPG.CombinedOutput(); err != nil {
					t.Fatalf("gpg --import failed: %v\n%s", err, string(out))
				}

				rpmSignCopy := filepath.Join(workDir, "by-rpmsign.rpm")
				origBytes, _ := os.ReadFile(unsignedRPM)
				_ = os.WriteFile(rpmSignCopy, origBytes, 0o644)

				// Use host RPM's native __gpg_sign_cmd (avoids RPM 4.x argv[0] vs RPM 6.0 argv incompatibility).
				rsCmd := exec.Command(rpmsignBin,
					"--define", "_gpg_name "+rec.Fingerprint,
					"--define", "_gpg_path "+shortGPG,
					"--addsign", rpmSignCopy,
				)
				rsCmd.Env = append(os.Environ(), "GNUPGHOME="+shortGPG)
				if out, err := rsCmd.CombinedOutput(); err != nil {
					t.Fatalf("real rpmsign (%s) failed: %v\n%s", preset, err, string(out))
				}

				vFromReal, err := VerifyFile(context.Background(), rpmSignCopy, kr)
				if err != nil || vFromReal.OverallStatus != "OK" {
					t.Fatalf("pure Go VerifyFile failed on real rpmsign (%s) output: %+v err=%v", preset, vFromReal, err)
				}
			}
		})
	}
}

// Regression P0-1: An RPM containing ONLY a header-only signature and NO strong PAYLOADDIGEST
// (allowing arbitrary payload swapping) MUST be rejected as FAILED, never OK!
func TestVerifyFileRejectsHeaderOnlySigWithoutStrongPayloadBinding(t *testing.T) {
	rec, _, err := pgp.GenerateKey(pgp.GenerateOptions{
		Name:   "Header Only Tester",
		Email:  "hdr@example.com",
		Preset: pgp.PresetEd25519,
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

	// Synthesize a minimal RPM v4 with NO PAYLOADDIGEST in main header and ONLY header-only SIG_DSA.
	lead := make([]byte, rpmLeadSize)
	copy(lead[:4], rpmLeadMagic[:])
	lead[4] = 3

	mainEntries := map[int]headerEntry{
		mainTagName:    makeStringEntry("forged-payload-test"),
		mainTagVersion: makeStringEntry("1.0"),
		mainTagRelease: makeStringEntry("1"),
		mainTagArch:    makeStringEntry("noarch"),
	}
	mainRaw := serializeMainHeaderForTest(t, mainEntries)

	h := sha256.New()
	h.Write(mainRaw)
	hdrSig, err := createRPMPGPSignature(h, priv, time.Now().UTC().Truncate(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	hdrDigest := sha256.Sum256(mainRaw)
	sigEntries := map[int]headerEntry{
		sigTagSHA256: makeStringEntry(hex.EncodeToString(hdrDigest[:])),
		sigTagDSA:    {DataType: rpmTypeBin, Count: int32(len(hdrSig)), Contents: hdrSig},
	}
	sigRaw, err := serializeSignatureHeader(sigEntries)
	if err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	buf.Write(lead)
	buf.Write(sigRaw)
	buf.Write(mainRaw)
	buf.WriteString("ATTACKER-INJECTED-PAYLOAD-BYTES")

	rpmPath := filepath.Join(t.TempDir(), "header-only-unbound.rpm")
	if err := os.WriteFile(rpmPath, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := VerifyFile(context.Background(), rpmPath, kr)
	if err != nil {
		t.Fatal(err)
	}
	if res.Digests.HeaderSHA256 != "OK" {
		t.Fatalf("expected HeaderSHA256=OK so signature binding check runs, got %+v", res)
	}
	if res.OverallStatus == "OK" {
		t.Fatalf("CRITICAL P0-1: header-only RPM without strong payload digest or header+payload sig passed as OK!")
	}
	if res.OverallStatus != "FAILED" {
		t.Fatalf("expected FAILED for unbound payload RPM, got %+v", res)
	}
}

// Regression Pi P0-1: An expired primary key with a non-expired signing subkey MUST report EXPIRED
// (previously `selfSig, err := entity.PrimarySelfSignature()` mistook *Identity for error!).
func TestVerifyFileRejectsExpiredPrimaryKeyWithActiveSubkey(t *testing.T) {
	past := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Second)
	primaryCfg := &packet.Config{
		DefaultHash:     crypto.SHA256,
		DefaultCipher:   packet.CipherAES256,
		Algorithm:       packet.PubKeyAlgoEdDSA,
		Curve:           packet.Curve25519,
		V6Keys:          false,
		KeyLifetimeSecs: 3600, // Primary expired 47 hours ago
		Time:            func() time.Time { return past },
	}
	ent, err := openpgp.NewEntity("Expired Primary", "", "exp@example.com", primaryCfg)
	if err != nil {
		t.Fatal(err)
	}
	subCfg := &packet.Config{
		DefaultHash:     crypto.SHA256,
		DefaultCipher:   packet.CipherAES256,
		Algorithm:       packet.PubKeyAlgoEdDSA,
		Curve:           packet.Curve25519,
		V6Keys:          false,
		KeyLifetimeSecs: 365 * 24 * 3600, // Subkey valid well into future
		Time:            func() time.Time { return past },
	}
	if err := ent.AddSigningSubkey(subCfg); err != nil {
		t.Fatal(err)
	}
	var signSub *packet.PrivateKey
	for _, sk := range ent.Subkeys {
		if sk.Sig != nil && sk.Sig.FlagSign && sk.PrivateKey != nil {
			signSub = sk.PrivateKey
			break
		}
	}
	if signSub == nil {
		t.Fatal("missing signing subkey")
	}

	// Build minimal RPM v4 signed with the expired primary's active subkey.
	lead := make([]byte, rpmLeadSize)
	copy(lead[:4], rpmLeadMagic[:])
	lead[4] = 3
	mainRaw := serializeMainHeaderForTest(t, map[int]headerEntry{
		mainTagName:    makeStringEntry("expired-primary-pkg"),
		mainTagVersion: makeStringEntry("1.0"),
		mainTagRelease: makeStringEntry("1"),
		mainTagArch:    makeStringEntry("noarch"),
	})
	payload := []byte("rpm-payload-data")
	combHash := sha256.New()
	combHash.Write(mainRaw)
	combHash.Write(payload)
	combSig, err := createRPMPGPSignature(combHash, signSub, time.Now().UTC().Truncate(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	hdrDigest := sha256.Sum256(mainRaw)
	sigRaw, err := serializeSignatureHeader(map[int]headerEntry{
		sigTagSHA256: makeStringEntry(hex.EncodeToString(hdrDigest[:])),
		sigTagGPG:    {DataType: rpmTypeBin, Count: int32(len(combSig)), Contents: combSig},
	})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	buf.Write(lead)
	buf.Write(sigRaw)
	buf.Write(mainRaw)
	buf.Write(payload)
	rpmPath := filepath.Join(t.TempDir(), "expired-primary.rpm")
	if err := os.WriteFile(rpmPath, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := VerifyFile(context.Background(), rpmPath, openpgp.EntityList{ent})
	if err != nil {
		t.Fatal(err)
	}
	if res.Digests.HeaderSHA256 != "OK" {
		t.Fatalf("expected HeaderSHA256=OK, got %+v", res)
	}
	if res.OverallStatus != "EXPIRED" {
		t.Fatalf("CRITICAL Pi P0-1: expected EXPIRED for expired primary key, got %+v", res)
	}
}

// TestRPMv6OpenPGPSignVerifyAndTamper verifies pure Go signing & verification of RPM v6 packages
// (lead major version 4 + RPMSIGTAG_OPENPGP tag 278 + SHA-256 PAYLOADDIGEST) on all hosts.
func TestRPMv6OpenPGPSignVerifyAndTamper(t *testing.T) {
	rec, _, err := pgp.GenerateKey(pgp.GenerateOptions{
		Name:   "RPM v6 Signer",
		Email:  "rpmv6@example.com",
		Preset: pgp.PresetEd25519,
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

	payload := []byte("rpm-v6-compressed-payload-bytes")
	payloadSum := sha256.Sum256(payload)

	lead := make([]byte, rpmLeadSize)
	copy(lead[:4], rpmLeadMagic[:])
	lead[4] = 4 // RPM v6 lead major version

	// Real RPM 6.0 packages omit legacy tag 5093 (PAYLOADDIGESTALGO) and store SHA-256 directly in tag 5092.
	mainRaw := serializeMainHeaderForTest(t, map[int]headerEntry{
		mainTagName:          makeStringEntry("rpmv6-pkg"),
		mainTagVersion:       makeStringEntry("2.0.0"),
		mainTagRelease:       makeStringEntry("1"),
		mainTagArch:          makeStringEntry("noarch"),
		mainTagPayloadDigest: makeStringEntry(hex.EncodeToString(payloadSum[:])),
	})
	hdrDigest := sha256.Sum256(mainRaw)
	sigRaw, err := serializeSignatureHeader(map[int]headerEntry{
		sigTagSHA256: makeStringEntry(hex.EncodeToString(hdrDigest[:])),
	})
	if err != nil {
		t.Fatal(err)
	}

	workDir := t.TempDir()
	unsignedPath := filepath.Join(workDir, "unsigned-v6.rpm")
	var buf bytes.Buffer
	buf.Write(lead)
	buf.Write(sigRaw)
	buf.Write(mainRaw)
	buf.Write(payload)
	if err := os.WriteFile(unsignedPath, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	vUnsig, err := VerifyFile(context.Background(), unsignedPath, nil)
	if err != nil || !vUnsig.Supported || vUnsig.OverallStatus != "UNSIGNED" {
		t.Fatalf("expected UNSIGNED for fresh RPM v6, got %+v err=%v", vUnsig, err)
	}

	signedPath := filepath.Join(workDir, "signed-v6.rpm")
	sRes, err := SignFile(context.Background(), unsignedPath, signedPath, priv)
	if err != nil {
		t.Fatalf("SignFile(v6) failed: %v", err)
	}
	if sRes.HeaderSigTag != "OPENPGP" {
		t.Fatalf("expected HeaderSigTag=OPENPGP for RPM v6, got %q", sRes.HeaderSigTag)
	}

	vOK, err := VerifyFile(context.Background(), signedPath, kr)
	if err != nil || vOK.OverallStatus != "OK" || len(vOK.Signatures) != 1 || vOK.Signatures[0].Tag != "OPENPGP" {
		t.Fatalf("VerifyFile(v6) failed: %+v err=%v", vOK, err)
	}

	// Tamper payload -> must fail via PAYLOADDIGEST bound by signed header!
	rawSigned, _ := os.ReadFile(signedPath)
	rawSigned[len(rawSigned)-1] ^= 0xFF
	tamperedPath := filepath.Join(workDir, "tampered-v6.rpm")
	_ = os.WriteFile(tamperedPath, rawSigned, 0o644)
	vTamper, err := VerifyFile(context.Background(), tamperedPath, kr)
	if err != nil || vTamper.OverallStatus != "FAILED" {
		t.Fatalf("expected FAILED for tampered RPM v6 payload, got %+v err=%v", vTamper, err)
	}
}

func serializeMainHeaderForTest(t *testing.T, entries map[int]headerEntry) []byte {
	t.Helper()
	padded, err := serializeSignatureHeader(entries)
	if err != nil {
		t.Fatal(err)
	}
	// Trim trailing 8-byte signature-header alignment padding so Main Header length matches intro.Size exactly.
	var intro headerIntro
	if err := binary.Read(bytes.NewReader(padded[:16]), binary.BigEndian, &intro); err != nil {
		t.Fatal(err)
	}
	exactLen := 16 + int(intro.Entries)*16 + int(intro.Size)
	return padded[:exactLen]
}

func TestReadParsedHeaderRejectsHugeStringTagCount(t *testing.T) {
	var buf bytes.Buffer
	intro := headerIntro{
		Magic:   rpmHeaderMagic,
		Entries: 1,
		Size:    4,
	}
	if err := binary.Write(&buf, binary.BigEndian, &intro); err != nil {
		t.Fatal(err)
	}
	item := headerIndexEntry{
		Tag:      1000,
		DataType: rpmTypeStringArray,
		Offset:   0,
		Count:    math.MaxInt32,
	}
	if err := binary.Write(&buf, binary.BigEndian, &item); err != nil {
		t.Fatal(err)
	}
	buf.Write([]byte{'a', 0, 'b', 0})

	start := time.Now()
	_, err := readParsedHeader(&buf, false)
	if err == nil || !strings.Contains(err.Error(), "exceeds remaining header bytes") {
		t.Fatalf("expected instant rejection for huge string tag count, got err=%v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("readParsedHeader took too long on crafted huge Count: %v", time.Since(start))
	}
}
