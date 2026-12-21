package rpm

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/base64"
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

func makeSyntheticRPM(leadMajor byte, mainEntries, sigEntries map[int]headerEntry, payload []byte) []byte {
	lead := make([]byte, rpmLeadSize)
	copy(lead[:4], rpmLeadMagic[:])
	lead[4] = leadMajor

	// Build main header without trailing 8-byte signature padding.
	padded, err := serializeSignatureHeader(mainEntries)
	if err != nil {
		panic(err)
	}
	var intro headerIntro
	if err := binary.Read(bytes.NewReader(padded[:16]), binary.BigEndian, &intro); err != nil {
		panic(err)
	}
	mainRaw := padded[:16+int(intro.Entries)*16+int(intro.Size)]

	hdrDigest := sha256.Sum256(mainRaw)
	if sigEntries == nil {
		sigEntries = map[int]headerEntry{}
	}
	if _, ok := sigEntries[sigTagSHA256]; !ok {
		sigEntries[sigTagSHA256] = makeStringEntry(hex.EncodeToString(hdrDigest[:]))
	}
	sigRaw, err := serializeSignatureHeader(sigEntries)
	if err != nil {
		panic(err)
	}

	var buf bytes.Buffer
	buf.Write(lead)
	buf.Write(sigRaw)
	buf.Write(mainRaw)
	buf.Write(payload)
	return buf.Bytes()
}

func TestRPMSignVerifyAllPresetsResignPassphraseAndSubkey(t *testing.T) {
	rpmBin, _ := exec.LookPath("rpm")
	payload := []byte("synthetic-rpm-payload-for-all-presets-0123456789")
	pSum := sha256.Sum256(payload)
	baseMain := map[int]headerEntry{
		mainTagName:              makeStringEntry("multi-preset-pkg"),
		mainTagVersion:           makeStringEntry("3.0.0"),
		mainTagRelease:           makeStringEntry("2"),
		mainTagArch:              makeStringEntry("noarch"),
		mainTagPayloadDigest:     makeStringEntry(hex.EncodeToString(pSum[:])),
		mainTagPayloadDigestAlgo: {DataType: rpmTypeInt32, Count: 1, Contents: []byte{0, 0, 0, rpmHashSHA256}},
	}
	workDir := t.TempDir()
	rpmV4Path := filepath.Join(workDir, "base-v4.rpm")
	rpmV6Path := filepath.Join(workDir, "base-v6.rpm")
	_ = os.WriteFile(rpmV4Path, makeSyntheticRPM(3, baseMain, nil, payload), 0o644)
	_ = os.WriteFile(rpmV6Path, makeSyntheticRPM(4, map[int]headerEntry{
		mainTagName:          makeStringEntry("multi-preset-v6"),
		mainTagVersion:       makeStringEntry("6.0.0"),
		mainTagRelease:       makeStringEntry("1"),
		mainTagArch:          makeStringEntry("noarch"),
		mainTagPayloadDigest: makeStringEntry(hex.EncodeToString(pSum[:])),
	}, nil, payload), 0o644)

	// Include real rpmbuild artifact if available for host `rpm --checksig -v`.
	var realRPM string
	if _, err := exec.LookPath("rpmbuild"); err == nil && rpmBin != "" {
		realRPM = buildTestRPM(t, workDir)
	}

	var prevV4Signed, prevV6Signed string
	for _, preset := range []pgp.KeyPreset{pgp.PresetEd25519, pgp.PresetRSA3072, pgp.PresetRSA4096} {
		t.Run(string(preset), func(t *testing.T) {
			const keyPass = "RPMKeyPass#2026!"
			rec, sum, err := pgp.GenerateKey(pgp.GenerateOptions{
				Name:       "RPM " + string(preset),
				Email:      "rpm-" + string(preset) + "@example.com",
				Preset:     preset,
				Passphrase: keyPass,
			})
			if err != nil {
				t.Fatal(err)
			}
			// Explicit signing subkey with independent passphrase.
			signSubFpr := sum.Subkeys[1].Fingerprint
			_, priv, _, err := pgp.SelectSigningKey([]pgp.StoredKeyRecord{*rec}, rec.Fingerprint, signSubFpr, keyPass, time.Now().UTC())
			if err != nil {
				t.Fatal(err)
			}
			kr, err := pgp.BuildPublicKeyRing([]pgp.StoredKeyRecord{*rec})
			if err != nil {
				t.Fatal(err)
			}

			// Sign RPM v4 (or RE-SIGN previous preset's signed RPM v4!).
			inV4 := rpmV4Path
			if prevV4Signed != "" {
				inV4 = prevV4Signed
			}
			outV4 := filepath.Join(workDir, "v4-"+string(preset)+".rpm")
			if _, err := SignFile(context.Background(), inV4, outV4, priv); err != nil {
				t.Fatalf("SignFile(v4, %s): %v", preset, err)
			}
			vRes4, err := VerifyFile(context.Background(), outV4, kr)
			if err != nil || vRes4.OverallStatus != "OK" {
				t.Fatalf("VerifyFile(v4, %s): %+v err=%v", preset, vRes4, err)
			}
			prevV4Signed = outV4

			// Sign RPM v6 (or RE-SIGN previous preset's signed RPM v6!).
			inV6 := rpmV6Path
			if prevV6Signed != "" {
				inV6 = prevV6Signed
			}
			outV6 := filepath.Join(workDir, "v6-"+string(preset)+".rpm")
			sRes6, err := SignFile(context.Background(), inV6, outV6, priv)
			if err != nil || sRes6.HeaderSigTag != "OPENPGP" {
				t.Fatalf("SignFile(v6, %s): res=%+v err=%v", preset, sRes6, err)
			}
			vRes6, err := VerifyFile(context.Background(), outV6, kr)
			if err != nil || vRes6.OverallStatus != "OK" {
				t.Fatalf("VerifyFile(v6, %s): %+v err=%v", preset, vRes6, err)
			}
			prevV6Signed = outV6

			// Cross-verify real rpmbuild package with host `rpm --checksig -v` if available.
			if realRPM != "" {
				signedReal := filepath.Join(workDir, "real-"+string(preset)+".rpm")
				if _, err := SignFile(context.Background(), realRPM, signedReal, priv); err != nil {
					t.Fatalf("SignFile(real, %s): %v", preset, err)
				}
				pubAsc, _ := pgp.ExportPublicKey(*rec, true)
				pubPath := filepath.Join(workDir, "pub-"+string(preset)+".asc")
				_ = os.WriteFile(pubPath, pubAsc, 0o644)
				rpmDB := filepath.Join(workDir, "rpmdb-"+string(preset))
				_ = os.MkdirAll(rpmDB, 0o700)
				if out, err := exec.Command(rpmBin, "--dbpath", rpmDB, "--import", pubPath).CombinedOutput(); err != nil {
					t.Fatalf("rpm --import failed: %v\n%s", err, string(out))
				}
				if out, err := exec.Command(rpmBin, "--dbpath", rpmDB, "--checksig", "-v", signedReal).CombinedOutput(); err != nil {
					t.Fatalf("rpm --checksig -v rejected %s: %v\n%s", preset, err, string(out))
				}
				realRPM = signedReal // next preset re-signs!
			}
		})
	}
}

func TestRPMTamperMalformedAndRepomd(t *testing.T) {
	rec, _, err := pgp.GenerateKey(pgp.GenerateOptions{Name: "Tamper Key", Email: "tamper@example.com", Preset: pgp.PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	otherRec, _, err := pgp.GenerateKey(pgp.GenerateOptions{Name: "Wrong Key", Email: "wrong@example.com", Preset: pgp.PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	_, priv, _, _ := pgp.SelectSigningKey([]pgp.StoredKeyRecord{*rec}, rec.Fingerprint, "", "", time.Now().UTC())
	kr, _ := pgp.BuildPublicKeyRing([]pgp.StoredKeyRecord{*rec})
	otherKR, _ := pgp.BuildPublicKeyRing([]pgp.StoredKeyRecord{*otherRec})

	payload := []byte("rpm-tamper-payload-data-bytes")
	pSum := sha256.Sum256(payload)
	workDir := t.TempDir()
	unsignedPath := filepath.Join(workDir, "u.rpm")
	rawUnsigned := makeSyntheticRPM(3, map[int]headerEntry{
		mainTagName:              makeStringEntry("tamper-pkg"),
		mainTagVersion:           makeStringEntry("1.0"),
		mainTagRelease:           makeStringEntry("1"),
		mainTagArch:              makeStringEntry("noarch"),
		mainTagPayloadDigest:     makeStringEntry(hex.EncodeToString(pSum[:])),
		mainTagPayloadDigestAlgo: {DataType: rpmTypeInt32, Count: 1, Contents: []byte{0, 0, 0, rpmHashSHA256}},
	}, nil, payload)
	_ = os.WriteFile(unsignedPath, rawUnsigned, 0o644)

	signedPath := filepath.Join(workDir, "s.rpm")
	if _, err := SignFile(context.Background(), unsignedPath, signedPath, priv); err != nil {
		t.Fatal(err)
	}
	rawSigned, _ := os.ReadFile(signedPath)

	// Locate header & payload boundaries cleanly.
	_, sigHdr, mainHdr, payloadOff, err := parseRPMHeaders(bytes.NewReader(rawSigned))
	if err != nil {
		t.Fatal(err)
	}
	sigEnd := rpmLeadSize + len(sigHdr.Raw)
	mainEnd := int(payloadOff)

	tamperRegions := []struct {
		name   string
		offset int
		want   string
	}{
		{"lead_magic", 0, "UNSUPPORTED"},
		{"lead_version", 4, "UNSUPPORTED"},
		{"sig_header_byte", rpmLeadSize + 20, "FAILED"},
		{"main_header_byte", sigEnd + len(mainHdr.Raw) - 10, "FAILED"},
		{"payload_byte", mainEnd + 2, "FAILED"},
	}
	for _, tc := range tamperRegions {
		b := append([]byte(nil), rawSigned...)
		b[tc.offset] ^= 0xFF
		p := filepath.Join(workDir, tc.name+".rpm")
		_ = os.WriteFile(p, b, 0o644)
		res, err := VerifyFile(context.Background(), p, kr)
		if err != nil || res.OverallStatus != tc.want {
			t.Errorf("tamper %s: expected %s, got %+v err=%v", tc.name, tc.want, res, err)
		}
	}

	// Truncated header at multiple cut points.
	for _, cut := range []int{0, 10, rpmLeadSize, rpmLeadSize + 8, sigEnd + 8} {
		p := filepath.Join(workDir, "trunc.rpm")
		_ = os.WriteFile(p, rawSigned[:cut], 0o644)
		res, err := VerifyFile(context.Background(), p, kr)
		if err != nil || res.OverallStatus == "OK" {
			t.Errorf("truncated (%d bytes) should fail, got %+v err=%v", cut, res, err)
		}
	}

	// Huge intro.Entries & intro.Size rejected instantly.
	for _, tc := range []struct {
		name    string
		entries uint32
		size    uint32
	}{
		{"huge_entries", rpmMaxTags + 1, 16},
		{"huge_size", 1, rpmMaxHdrBytes + 1},
	} {
		var hbuf bytes.Buffer
		_ = binary.Write(&hbuf, binary.BigEndian, headerIntro{Magic: rpmHeaderMagic, Entries: tc.entries, Size: tc.size})
		if _, err := readParsedHeader(&hbuf, false); err == nil {
			t.Errorf("expected %s to be rejected", tc.name)
		}
	}

	// SignFile rejects nil / locked key.
	if _, err := SignFile(context.Background(), unsignedPath, signedPath, nil); err == nil {
		t.Fatal("expected nil key error")
	}
	lockedKey := *priv
	lockedKey.Encrypted = true
	if _, err := SignFile(context.Background(), unsignedPath, signedPath, &lockedKey); err == nil {
		t.Fatal("expected locked key error")
	}

	// SignFile rejects input RPM with corrupted existing header/payload digest.
	badHdrRPM := filepath.Join(workDir, "bad-hdr-digest.rpm")
	_ = os.WriteFile(badHdrRPM, makeSyntheticRPM(3, map[int]headerEntry{
		mainTagName: makeStringEntry("bad-hdr"),
	}, map[int]headerEntry{
		sigTagSHA256: makeStringEntry(strings.Repeat("0", 64)),
	}, payload), 0o644)
	if _, err := SignFile(context.Background(), badHdrRPM, filepath.Join(workDir, "out.rpm"), priv); err == nil {
		t.Fatal("expected SignFile to reject mismatched header SHA-256")
	}
	badPayRPM := filepath.Join(workDir, "bad-pay-digest.rpm")
	_ = os.WriteFile(badPayRPM, makeSyntheticRPM(3, map[int]headerEntry{
		mainTagName:              makeStringEntry("bad-pay"),
		mainTagPayloadDigest:     makeStringEntry(strings.Repeat("0", 64)),
		mainTagPayloadDigestAlgo: {DataType: rpmTypeInt32, Count: 1, Contents: []byte{0, 0, 0, rpmHashSHA256}},
	}, nil, payload), 0o644)
	if _, err := SignFile(context.Background(), badPayRPM, filepath.Join(workDir, "out.rpm"), priv); err == nil {
		t.Fatal("expected SignFile to reject mismatched payload digest")
	}

	// repomd.xml sign + valid verify + tampered repomd.xml reject + wrong key reject.
	repomdPath := filepath.Join(workDir, "repomd.xml")
	_ = os.WriteFile(repomdPath, []byte("<repomd><revision>42</revision></repomd>\n"), 0o644)
	sigPath, err := SignRepomd(repomdPath, "", priv)
	if err != nil {
		t.Fatal(err)
	}
	if vOK, err := VerifyRepomd(repomdPath, sigPath, kr); err != nil || !vOK.Valid {
		t.Fatalf("VerifyRepomd valid failed: %+v err=%v", vOK, err)
	}
	if vWrong, err := VerifyRepomd(repomdPath, sigPath, otherKR); err != nil || vWrong.Valid {
		t.Fatalf("VerifyRepomd wrong key should fail: %+v err=%v", vWrong, err)
	}
	_ = os.WriteFile(repomdPath, []byte("<repomd><revision>43</revision></repomd>\n"), 0o644)
	if vTamp, err := VerifyRepomd(repomdPath, sigPath, kr); err != nil || vTamp.Valid {
		t.Fatalf("VerifyRepomd tampered repomd.xml should fail: %+v err=%v", vTamp, err)
	}
	if _, err := VerifyRepomd(filepath.Join(workDir, "missing.xml"), "", kr); err == nil {
		t.Fatal("expected error for missing repomd.xml")
	}
}

func TestRPMSignatureSemanticsRevokedExpiredAndWeakHash(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	past := now.Add(-48 * time.Hour)
	payload := []byte("rpm-semantics-payload")
	pSum := sha256.Sum256(payload)
	mainEntries := map[int]headerEntry{
		mainTagName:              makeStringEntry("sem-pkg"),
		mainTagVersion:           makeStringEntry("1.0"),
		mainTagRelease:           makeStringEntry("1"),
		mainTagArch:              makeStringEntry("noarch"),
		mainTagPayloadDigest:     makeStringEntry(hex.EncodeToString(pSum[:])),
		mainTagPayloadDigestAlgo: {DataType: rpmTypeInt32, Count: 1, Contents: []byte{0, 0, 0, rpmHashSHA256}},
	}
	workDir := t.TempDir()
	unsignedPath := filepath.Join(workDir, "u.rpm")
	_ = os.WriteFile(unsignedPath, makeSyntheticRPM(3, mainEntries, nil, payload), 0o644)

	// 1. Revoked signing subkey -> REVOKED.
	rec, _, _ := pgp.GenerateKey(pgp.GenerateOptions{Name: "RevSub", Email: "rev@example.com", Preset: pgp.PresetEd25519})
	_, priv, _, _ := pgp.SelectSigningKey([]pgp.StoredKeyRecord{*rec}, rec.Fingerprint, "", "", now)
	signedPath := filepath.Join(workDir, "revsub.rpm")
	_, err := SignFile(context.Background(), unsignedPath, signedPath, priv)
	if err != nil {
		t.Fatal(err)
	}
	revRec, _, _ := pgp.RevokeSubkey(*rec, pgp.FingerprintHex(&priv.PublicKey), "compromised", "test", "")
	revKR, _ := pgp.BuildPublicKeyRing([]pgp.StoredKeyRecord{*revRec})
	if res, err := VerifyFile(context.Background(), signedPath, revKR); err != nil || res.OverallStatus != "REVOKED" {
		t.Fatalf("expected REVOKED for revoked subkey, got %+v err=%v", res, err)
	}

	// 2. Revoked primary key -> REVOKED.
	ent, _ := pgp.DecodeRecord(*rec, "")
	if err := ent.RevokeKey(packet.KeyCompromised, "primary rev", &packet.Config{DefaultHash: crypto.SHA256, Time: func() time.Time { return now }}); err != nil {
		t.Fatal(err)
	}
	if res, err := VerifyFile(context.Background(), signedPath, openpgp.EntityList{ent}); err != nil || res.OverallStatus != "REVOKED" {
		t.Fatalf("expected REVOKED for revoked primary, got %+v err=%v", res, err)
	}

	// 3. Expired signing subkey -> EXPIRED.
	pCfg := &packet.Config{DefaultHash: crypto.SHA256, Algorithm: packet.PubKeyAlgoEdDSA, Curve: packet.Curve25519, KeyLifetimeSecs: 365 * 24 * 3600, Time: func() time.Time { return past }}
	expSubEnt, err := openpgp.NewEntity("ExpSub", "", "expsub@example.com", pCfg)
	if err != nil {
		t.Fatal(err)
	}
	sCfg := &packet.Config{DefaultHash: crypto.SHA256, Algorithm: packet.PubKeyAlgoEdDSA, Curve: packet.Curve25519, KeyLifetimeSecs: 3600, Time: func() time.Time { return past }}
	if err := expSubEnt.AddSigningSubkey(sCfg); err != nil {
		t.Fatal(err)
	}
	var expSubPriv *packet.PrivateKey
	for _, sk := range expSubEnt.Subkeys {
		if sk.Sig != nil && sk.Sig.FlagSign {
			expSubPriv = sk.PrivateKey
		}
	}
	expSigned := filepath.Join(workDir, "expsub.rpm")
	if _, err := SignFile(context.Background(), unsignedPath, expSigned, expSubPriv); err != nil {
		t.Fatal(err)
	}
	if res, err := VerifyFile(context.Background(), expSigned, openpgp.EntityList{expSubEnt}); err != nil || res.OverallStatus != "EXPIRED" {
		t.Fatalf("expected EXPIRED for expired subkey, got %+v err=%v", res, err)
	}

	// 4. Critical notation & trailing bytes in parseSinglePGPSignature / VerifyFile.
	if _, err := parseSinglePGPSignature([]byte("not-a-valid-packet")); err == nil {
		t.Fatal("expected error for invalid PGP packet")
	}
	var trailingSig bytes.Buffer
	h := sha256.New()
	rawSig, _ := createRPMPGPSignature(h, priv, now)
	trailingSig.Write(rawSig)
	trailingSig.WriteString("extra")
	if _, err := parseSinglePGPSignature(trailingSig.Bytes()); err == nil {
		t.Fatal("expected error for trailing bytes after OpenPGP signature packet")
	}

	// 5. Critical notation rejected by VerifyFile.
	critSig := &packet.Signature{
		SigType:           packet.SigTypeBinary,
		CreationTime:      now,
		PubKeyAlgo:        priv.PubKeyAlgo,
		Hash:              crypto.SHA256,
		IssuerKeyId:       &priv.KeyId,
		IssuerFingerprint: priv.Fingerprint,
		Notations:         []*packet.Notation{{Name: "evil@example.com", Value: []byte("1"), IsCritical: true}},
	}
	mainRaw := serializeMainHeaderForTest(t, mainEntries)
	hc := sha256.New()
	hc.Write(mainRaw)
	hc.Write(payload)
	if err := critSig.Sign(hc, priv, &packet.Config{DefaultHash: crypto.SHA256, Time: func() time.Time { return now }}); err != nil {
		t.Fatal(err)
	}
	var critBuf bytes.Buffer
	if err := critSig.Serialize(&critBuf); err != nil {
		t.Fatal(err)
	}
	critRPM := filepath.Join(workDir, "crit.rpm")
	_ = os.WriteFile(critRPM, makeSyntheticRPM(3, mainEntries, map[int]headerEntry{
		sigTagGPG: {DataType: rpmTypeBin, Count: int32(critBuf.Len()), Contents: critBuf.Bytes()},
	}, payload), 0o644)
	kr, _ := pgp.BuildPublicKeyRing([]pgp.StoredKeyRecord{*rec})
	if res, err := VerifyFile(context.Background(), critRPM, kr); err != nil || res.OverallStatus != "FAILED" {
		t.Fatalf("expected FAILED for critical notation, got %+v err=%v", res, err)
	}

	// 6. Weak hash (SHA-1) signature rejected by VerifyFile.
	// Build a valid v4 SHA-256 signature packet and rewrite its hash algorithm byte (index 5) to SHA-1 (2).
	hw := sha256.New()
	hw.Write(mainRaw)
	hw.Write(payload)
	rawWeakSig, err := createRPMPGPSignature(hw, priv, now)
	if err != nil {
		t.Fatal(err)
	}
	// Old-format / new-format OpenPGP v4 signature packet: find version=4, sigType=0, pubKeyAlgo, hashAlgo=8.
	weakSigBytes := append([]byte(nil), rawWeakSig...)
	patched := false
	for i := 0; i+4 < len(weakSigBytes); i++ {
		if weakSigBytes[i] == 4 && weakSigBytes[i+1] == byte(packet.SigTypeBinary) && weakSigBytes[i+2] == byte(priv.PubKeyAlgo) && weakSigBytes[i+3] == rpmHashSHA256 {
			weakSigBytes[i+3] = rpmHashSHA1
			patched = true
			break
		}
	}
	if !patched {
		t.Fatal("failed to locate hash algorithm byte in serialized OpenPGP v4 signature packet")
	}
	weakRPM := filepath.Join(workDir, "weak.rpm")
	_ = os.WriteFile(weakRPM, makeSyntheticRPM(3, mainEntries, map[int]headerEntry{
		sigTagGPG: {DataType: rpmTypeBin, Count: int32(len(weakSigBytes)), Contents: weakSigBytes},
	}, payload), 0o644)
	if res, err := VerifyFile(context.Background(), weakRPM, kr); err != nil || res.OverallStatus != "FAILED" {
		t.Fatalf("expected FAILED for SHA-1 RPM signature, got %+v err=%v", res, err)
	}

	// 6b. VerifyFile rejects RPM with mismatched MD5 legacy digest, mismatched SHA-1 header digest, and invalid sigTag type.
	badMD5RPM := filepath.Join(workDir, "bad-md5.rpm")
	_ = os.WriteFile(badMD5RPM, makeSyntheticRPM(3, mainEntries, map[int]headerEntry{
		sigTagMD5: {DataType: rpmTypeBin, Count: 16, Contents: make([]byte, 16)},
	}, payload), 0o644)
	if res, err := VerifyFile(context.Background(), badMD5RPM, kr); err != nil || res.OverallStatus != "FAILED" || res.Digests.LegacyMD5 != "FAILED" {
		t.Fatalf("expected FAILED LegacyMD5, got %+v err=%v", res, err)
	}
	badSHA1RPM := filepath.Join(workDir, "bad-sha1.rpm")
	_ = os.WriteFile(badSHA1RPM, makeSyntheticRPM(3, mainEntries, map[int]headerEntry{
		sigTagSHA1: makeStringEntry(strings.Repeat("0", 40)),
	}, payload), 0o644)
	if res, err := VerifyFile(context.Background(), badSHA1RPM, kr); err != nil || res.OverallStatus != "FAILED" || res.Digests.HeaderSHA1 != "FAILED" {
		t.Fatalf("expected FAILED HeaderSHA1, got %+v err=%v", res, err)
	}
	badPayDigRPM := filepath.Join(workDir, "bad-pay-dig.rpm")
	_ = os.WriteFile(badPayDigRPM, makeSyntheticRPM(3, map[int]headerEntry{
		mainTagName:              makeStringEntry("badpay"),
		mainTagPayloadDigest:     makeStringEntry(strings.Repeat("a", 64)),
		mainTagPayloadDigestAlgo: {DataType: rpmTypeInt32, Count: 1, Contents: []byte{0, 0, 0, rpmHashSHA256}},
	}, nil, payload), 0o644)
	if res, err := VerifyFile(context.Background(), badPayDigRPM, kr); err != nil || res.OverallStatus != "FAILED" || res.Digests.PayloadDigest != "FAILED" {
		t.Fatalf("expected FAILED PayloadDigest, got %+v err=%v", res, err)
	}
	// Duplicate header tag rejected by readParsedHeader.
	var dupBuf bytes.Buffer
	_ = binary.Write(&dupBuf, binary.BigEndian, headerIntro{Magic: rpmHeaderMagic, Entries: 2, Size: 8})
	_ = binary.Write(&dupBuf, binary.BigEndian, headerIndexEntry{Tag: 1000, DataType: rpmTypeInt32, Offset: 0, Count: 1})
	_ = binary.Write(&dupBuf, binary.BigEndian, headerIndexEntry{Tag: 1000, DataType: rpmTypeInt32, Offset: 4, Count: 1})
	dupBuf.Write(make([]byte, 8))
	if _, err := readParsedHeader(&dupBuf, false); err == nil {
		t.Fatal("expected duplicate RPM header tag error")
	}
	// Fixed-size tag overflow rejected by readParsedHeader.
	var ovfBuf bytes.Buffer
	_ = binary.Write(&ovfBuf, binary.BigEndian, headerIntro{Magic: rpmHeaderMagic, Entries: 1, Size: 4})
	_ = binary.Write(&ovfBuf, binary.BigEndian, headerIndexEntry{Tag: 1000, DataType: rpmTypeInt64, Offset: 0, Count: 2})
	ovfBuf.Write(make([]byte, 4))
	if _, err := readParsedHeader(&ovfBuf, false); err == nil {
		t.Fatal("expected fixed-size tag overflow error")
	}

	// 7. RPM v6 with SHA3-256 header digest + PAYLOADSHA512 + PAYLOADSHA3_256 + SignFile in-place (outputPath=="").
	p512 := sha512.Sum512(payload)
	p3 := sha3.Sum256(payload)
	v6Main := map[int]headerEntry{
		mainTagName:             makeStringEntry("v6-strong"),
		mainTagVersion:          makeStringEntry("6.1"),
		mainTagRelease:          makeStringEntry("1"),
		mainTagArch:             makeStringEntry("noarch"),
		mainTagPayloadDigest:    makeStringEntry(hex.EncodeToString(pSum[:])),
		mainTagPayloadSHA512:    makeStringEntry(hex.EncodeToString(p512[:])),
		mainTagPayloadSHA3_256:  makeStringEntry(hex.EncodeToString(p3[:])),
	}
	v6MainRaw := serializeMainHeaderForTest(t, v6Main)
	h3 := sha3.Sum256(v6MainRaw)
	v6Path := filepath.Join(workDir, "v6-multi-digest.rpm")
	_ = os.WriteFile(v6Path, makeSyntheticRPM(4, v6Main, map[int]headerEntry{
		sigTagSHA3_256: makeStringEntry(hex.EncodeToString(h3[:])),
	}, payload), 0o644)
	if _, err := SignFile(context.Background(), v6Path, "", priv); err != nil {
		t.Fatalf("SignFile(v6, in-place) failed: %v", err)
	}
	if res, err := VerifyFile(context.Background(), v6Path, kr); err != nil || res.OverallStatus != "OK" {
		t.Fatalf("VerifyFile(v6 multi-digest) failed: %+v err=%v", res, err)
	}

	// 8. RPM v6 invalid base64 OPENPGP tag rejected as FAILED.
	badB64RPM := filepath.Join(workDir, "v6-bad-b64.rpm")
	_ = os.WriteFile(badB64RPM, makeSyntheticRPM(4, v6Main, map[int]headerEntry{
		sigTagOpenPGP: makeStringArrayEntry([]string{"!!!not-base64!!!"}),
	}, payload), 0o644)
	if res, err := VerifyFile(context.Background(), badB64RPM, kr); err != nil || res.OverallStatus != "FAILED" {
		t.Fatalf("expected FAILED for invalid base64 OPENPGP tag, got %+v err=%v", res, err)
	}
	// RPM v6 valid base64 with non-signature bytes rejected.
	badPktRPM := filepath.Join(workDir, "v6-bad-pkt.rpm")
	_ = os.WriteFile(badPktRPM, makeSyntheticRPM(4, v6Main, map[int]headerEntry{
		sigTagOpenPGP: makeStringArrayEntry([]string{base64.StdEncoding.EncodeToString([]byte("badpkt"))}),
	}, payload), 0o644)
	if res, err := VerifyFile(context.Background(), badPktRPM, kr); err != nil || res.OverallStatus != "FAILED" {
		t.Fatalf("expected FAILED for invalid packet in OPENPGP tag, got %+v err=%v", res, err)
	}

	// 9. validateSignerSemantics: non-signing subkey, revoked primary identity, expired sig packet.
	freshEnt, err := pgp.DecodeRecord(*rec, "")
	if err != nil {
		t.Fatal(err)
	}
	var encSub *openpgp.Subkey
	for i := range freshEnt.Subkeys {
		if freshEnt.Subkeys[i].Sig != nil && !freshEnt.Subkeys[i].Sig.FlagSign {
			encSub = &freshEnt.Subkeys[i]
			break
		}
	}
	if encSub != nil {
		if st, _ := validateSignerSemantics(freshEnt, encSub.PublicKey, encSub, critSig, now); st != "FAILED" {
			t.Errorf("expected FAILED for non-signing subkey, got %s", st)
		}
	}
	expLife := uint32(60)
	expSig := &packet.Signature{CreationTime: past, SigLifetimeSecs: &expLife}
	if st, _ := validateSignerSemantics(freshEnt, freshEnt.PrimaryKey, nil, expSig, now); st != "EXPIRED" {
		t.Errorf("expected EXPIRED for expired sig packet, got %s", st)
	}
	// SignRepomd error cases.
	locked := *priv
	locked.Encrypted = true
	if _, err := SignRepomd(filepath.Join(workDir, "missing.xml"), "", priv); err == nil {
		t.Fatal("expected error for missing repomd.xml")
	}
	dummyXML := filepath.Join(workDir, "dummy.xml")
	_ = os.WriteFile(dummyXML, []byte("<r/>"), 0o644)
	if _, err := SignRepomd(dummyXML, "", &locked); err == nil {
		t.Fatal("expected error for locked key in SignRepomd")
	}
	// getMainPayloadDigestChecks across RPM v4 hash algorithms.
	for _, algo := range []uint32{rpmHashMD5, rpmHashSHA1, rpmHashSHA224, rpmHashSHA256, rpmHashSHA384, rpmHashSHA512} {
		hdr := &parsedHeader{Entries: map[int]headerEntry{
			mainTagPayloadDigest:     makeStringEntry("deadbeef"),
			mainTagPayloadDigestAlgo: {DataType: rpmTypeInt32, Count: 1, Contents: []byte{0, 0, 0, byte(algo)}},
		}}
		if len(getMainPayloadDigestChecks(hdr)) != 1 {
			t.Errorf("expected digest check for algo %d", algo)
		}
	}
	// VerifyFile missing file error.
	if _, err := VerifyFile(context.Background(), filepath.Join(workDir, "nope.rpm"), kr); err == nil {
		t.Fatal("expected error for missing RPM file")
	}
	// Canceled context in copyWithCtx.
	cCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := copyWithCtx(cCtx, bytes.NewBuffer(nil), bytes.NewReader(payload)); err == nil {
		t.Fatal("expected context canceled error from copyWithCtx")
	}
}
