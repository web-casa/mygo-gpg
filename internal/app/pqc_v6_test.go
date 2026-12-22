package app

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"archive/tar"

	"github.com/pquerna/otp/totp"
	"github.com/web-casa/mygo-gpg/internal/apt"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/rpm"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

type capturingHWProvider struct {
	*hwunlock.MockProvider
	mu      sync.Mutex
	reasons []string
}

func (c *capturingHWProvider) Unlock(ctx context.Context, vaultID string, keyEpoch uint64, slot hwunlock.HardwareSlot, promptReason string) ([]byte, error) {
	c.mu.Lock()
	c.reasons = append(c.reasons, promptReason)
	c.mu.Unlock()
	return c.MockProvider.Unlock(ctx, vaultID, keyEpoch, slot, promptReason)
}

func (c *capturingHWProvider) LastReason() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.reasons) == 0 {
		return ""
	}
	return c.reasons[len(c.reasons)-1]
}

func (c *capturingHWProvider) ReasonCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.reasons)
}

func buildTestRPMv6(t *testing.T, name string, payload []byte) []byte {
	t.Helper()
	pSum := sha256.Sum256(payload)
	strEntry := func(tag int32, val string) (int32, int32, []byte) {
		return tag, 6, append([]byte(val), 0)
	}
	type item struct {
		tag int32
		typ int32
		raw []byte
	}
	serialize := func(entries []item) []byte {
		sort.Slice(entries, func(i, j int) bool { return entries[i].tag < entries[j].tag })
		var store bytes.Buffer
		var idx bytes.Buffer
		for _, e := range entries {
			off := int32(store.Len())
			store.Write(e.raw)
			_ = binary.Write(&idx, binary.BigEndian, e.tag)
			_ = binary.Write(&idx, binary.BigEndian, e.typ)
			_ = binary.Write(&idx, binary.BigEndian, off)
			_ = binary.Write(&idx, binary.BigEndian, int32(1))
		}
		var hdr bytes.Buffer
		_ = binary.Write(&hdr, binary.BigEndian, uint32(0x8eade801))
		_ = binary.Write(&hdr, binary.BigEndian, uint32(0))
		_ = binary.Write(&hdr, binary.BigEndian, uint32(len(entries)))
		_ = binary.Write(&hdr, binary.BigEndian, uint32(store.Len()))
		hdr.Write(idx.Bytes())
		hdr.Write(store.Bytes())
		return hdr.Bytes()
	}

	mainHdr := serialize([]item{
		{1000, 6, append([]byte(name), 0)},
		{1001, 6, append([]byte("0.2.0"), 0)},
		{1002, 6, append([]byte("1"), 0)},
		{1022, 6, append([]byte("noarch"), 0)},
		{5092, 6, append([]byte(hex.EncodeToString(pSum[:])), 0)},
	})
	_ = strEntry
	hSum := sha256.Sum256(mainHdr)
	sigHdr := serialize([]item{
		{273, 6, append([]byte(hex.EncodeToString(hSum[:])), 0)},
	})
	if pad := (8 - len(sigHdr)%8) % 8; pad > 0 {
		sigHdr = append(sigHdr, make([]byte, pad)...)
	}

	var lead [96]byte
	copy(lead[0:4], []byte{0xed, 0xab, 0xee, 0xdb})
	lead[4] = 4 // RPM v6 lead major
	lead[5] = 0
	var out bytes.Buffer
	out.Write(lead[:])
	out.Write(sigHdr)
	out.Write(mainHdr)
	out.Write(payload)
	return out.Bytes()
}

func buildTestDeb(t *testing.T, pkg, ver, arch string) []byte {
	t.Helper()
	var ar bytes.Buffer
	ar.WriteString("!<arch>\n")
	writeMember := func(name string, data []byte) {
		fmt.Fprintf(&ar, "%-16s%-12d%-6d%-6d%-8s%-10d`\n", name, 0, 0, 0, "100644", len(data))
		ar.Write(data)
		if len(data)%2 == 1 {
			ar.WriteByte('\n')
		}
	}
	ctrl := fmt.Sprintf("Package: %s\nVersion: %s\nArchitecture: %s\nMaintainer: Test <t@example.com>\nDescription: test pkg\n", pkg, ver, arch)
	var gzCtrl bytes.Buffer
	gw := gzip.NewWriter(&gzCtrl)
	tw := tar.NewWriter(gw)
	_ = tw.WriteHeader(&tar.Header{Name: "./control", Mode: 0o644, Size: int64(len(ctrl))})
	_, _ = tw.Write([]byte(ctrl))
	_ = tw.Close()
	_ = gw.Close()

	var gzData bytes.Buffer
	dw := gzip.NewWriter(&gzData)
	dtw := tar.NewWriter(dw)
	_ = dtw.Close()
	_ = dw.Close()

	writeMember("debian-binary", []byte("2.0\n"))
	writeMember("control.tar.gz", gzCtrl.Bytes())
	writeMember("data.tar.gz", gzData.Bytes())
	return ar.Bytes()
}

func TestHighSecImmutableSnapshotIntentAndHonestAuditDisplay(t *testing.T) {
	ctx := context.Background()
	hw := &capturingHWProvider{MockProvider: hwunlock.NewMockProvider(hwunlock.TrustTierHardware)}
	reg := hwunlock.NewRegistry(hw)

	svc, err := NewService(t.TempDir(), reg)
	if err != nil {
		t.Fatal(err)
	}
	initRes, err := svc.InitVault(ctx, vault.InitOptions{
		Username: "alice",
		Password: "StrongMasterPass#2026!",
	})
	if err != nil {
		t.Fatal(err)
	}
	keySum, err := svc.GenerateKey(ctx, pgp.GenerateOptions{
		Name:   "Alice",
		Email:  "alice@example.com",
		Preset: pgp.PresetEd25519,
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.EnrollHardwareSlot(ctx, hw.Kind(), "Hardware Mock"); err != nil {
		t.Fatal(err)
	}
	settings := vault.DefaultSettings()
	settings.HighSecurityPerOp = true
	if _, err := svc.UpdateSettings(ctx, settings); err != nil {
		t.Fatal(err)
	}
	if svc.HasRootKeyInMemory() {
		t.Fatal("rootKey must not be cached in high-sec mode")
	}

	tmp := t.TempDir()
	rpmFile := filepath.Join(tmp, "pkg-1.0.rpm")
	rpmBytes := buildTestRPMv6(t, "pkg-1.0", []byte("immutable payload bytes"))
	if err := os.WriteFile(rpmFile, rpmBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(rpmFile, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	wantSHA := bytesSHA256Hex(rpmBytes)

	// 1. Symlink and directory inputs MUST fail closed WITHOUT triggering hardware prompt!
	before := hw.ReasonCount()
	if runtime.GOOS != "windows" {
		symPath := filepath.Join(tmp, "evil-link.rpm")
		if err := os.Symlink(rpmFile, symPath); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.SignRPM(ctx, symPath, filepath.Join(tmp, "out.rpm"), "", "", ""); err == nil {
			t.Fatal("expected symlink input to be rejected fail-closed")
		}
	}
	if _, err := svc.SignRPM(ctx, tmp, filepath.Join(tmp, "out.rpm"), "", "", ""); err == nil {
		t.Fatal("expected directory input to be rejected fail-closed")
	}
	if _, err := svc.EncryptFile(ctx, tmp, filepath.Join(tmp, "enc.gpg"), EncryptRequest{Recipients: []string{keySum.Fingerprint}}, nil); err == nil {
		t.Fatal("expected directory EncryptFile input to be rejected fail-closed")
	}
	if hw.ReasonCount() != before {
		t.Fatalf("expected 0 hardware prompts on rejected non-regular inputs, got %d", hw.ReasonCount()-before)
	}

	// 2. Snapshot helper creates 0600 file, captures origMode, and idempotent cleanup deletes it.
	snapDir := filepath.Join(tmp, ".tmp-intent")
	snapPath, origMode, sz, digest, cleanup, err := snapshotRegularFileForIntent(ctx, snapDir, rpmFile, 1<<20)
	if err != nil {
		t.Fatalf("snapshotRegularFileForIntent: %v", err)
	}
	if sz != int64(len(rpmBytes)) || digest != wantSHA {
		cleanup()
		t.Fatalf("snapshot mismatch: sz=%d digest=%s", sz, digest)
	}
	if runtime.GOOS != "windows" {
		if origMode != 0o644 {
			cleanup()
			t.Fatalf("expected origMode 0644, got %o", origMode)
		}
		dirInfo, err := os.Stat(snapDir)
		if err != nil {
			cleanup()
			t.Fatal(err)
		}
		if dirInfo.Mode().Perm() != 0o700 {
			cleanup()
			t.Fatalf("expected 0700 .tmp-intent dir, got %o", dirInfo.Mode().Perm())
		}
		info, err := os.Stat(snapPath)
		if err != nil {
			cleanup()
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			cleanup()
			t.Fatalf("expected 0600 temp snapshot, got %o", info.Mode().Perm())
		}
	}
	cleanup()
	cleanup() // idempotent
	if _, err := os.Stat(snapPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected temp snapshot to be deleted after cleanup, err=%v", err)
	}

	// 3. SignRPM with DisplaysPromptReason=true -> promptReason has basename + abbrev sha256 + key hint; audit records full 64-char input_sha256 & os_biometric_dialog!
	var observedIntents []string
	svc.SetIntentObserver(func(intent string) {
		if intent != "" {
			observedIntents = append(observedIntents, intent)
		}
	})
	hw.DisplaysPromptReason = true
	if _, err := svc.SignRPM(ctx, rpmFile, "", keySum.Fingerprint, "", ""); err != nil {
		t.Fatalf("SignRPM high-sec in-place: %v", err)
	}
	lastReason := hw.LastReason()
	wantAbbrev := "sha256:" + wantSHA[:16] + "…"
	wantKeyHint := "…" + strings.ToUpper(keySum.Fingerprint[len(keySum.Fingerprint)-8:])
	if !strings.Contains(lastReason, "pkg-1.0.rpm") || !strings.Contains(lastReason, wantAbbrev) || !strings.Contains(lastReason, wantKeyHint) {
		t.Fatalf("unexpected promptReason %q (want basename, %q, %q)", lastReason, wantAbbrev, wantKeyHint)
	}
	if len(observedIntents) == 0 || observedIntents[len(observedIntents)-1] != lastReason {
		t.Fatalf("expected intent observer to receive %q, got %v", lastReason, observedIntents)
	}

	// 4. Switch DisplaysPromptReason=false (like Windows Hello / FIDO2) -> audit MUST honestly log app_ui_only!
	hw.DisplaysPromptReason = false
	plainFile := filepath.Join(tmp, "secret.txt")
	plainContent := []byte("top secret bytes for high-sec encryption")
	if err := os.WriteFile(plainFile, plainContent, 0o644); err != nil {
		t.Fatal(err)
	}
	encFile := filepath.Join(tmp, "secret.txt.gpg")
	if _, err := svc.EncryptFile(ctx, plainFile, encFile, EncryptRequest{Recipients: []string{keySum.Fingerprint}}, nil); err != nil {
		t.Fatalf("EncryptFile high-sec: %v", err)
	}
	plainSHA := bytesSHA256Hex(plainContent)

	// 5. DecryptText privacy requirement: NEVER log decrypted plaintext or plaintext SHA-256!
	secretText := "VERY-SENSITIVE-PLAINTEXT-TOKEN-998877"
	secretTextSHA := bytesSHA256Hex([]byte(secretText))
	ct, err := svc.EncryptText(ctx, secretText, EncryptRequest{Recipients: []string{keySum.Fingerprint}, Armor: true})
	if err != nil {
		t.Fatalf("EncryptText: %v", err)
	}
	ctSHA := bytesSHA256Hex([]byte(ct))
	decPlain, _, err := svc.DecryptText(ctx, []byte(ct), "", "")
	if err != nil || decPlain != secretText {
		t.Fatalf("DecryptText mismatch: %q err=%v", decPlain, err)
	}

	aud, err := svc.ListAudit(50)
	if err != nil {
		t.Fatal(err)
	}
	sawRPMSign, sawEncFile, sawDecText := false, false, false
	for _, ev := range aud.Events {
		switch ev.Action {
		case "rpm.sign":
			if ev.Status == "ok" && ev.Details["input_sha256"] == wantSHA && ev.Details["intent_display"] == "os_biometric_dialog" && ev.Details["intent"] != "" {
				sawRPMSign = true
			}
		case "pgp.encrypt_file":
			if ev.Status == "ok" && ev.Details["input_sha256"] == plainSHA && ev.Details["intent_display"] == "app_ui_only" && ev.Details["intent"] != "" {
				sawEncFile = true
			}
		case "pgp.decrypt_text":
			if ev.Status == "ok" {
				if ev.Details["ciphertext_sha256"] != ctSHA || ev.Details["intent_display"] != "app_ui_only" {
					t.Fatalf("unexpected decrypt_text audit details: %+v", ev.Details)
				}
				for k, v := range ev.Details {
					if strings.Contains(v, secretText) || strings.Contains(v, secretTextSHA) || strings.Contains(v, secretTextSHA[:16]) {
						t.Fatalf("PRIVACY VIOLATION: decrypt_text audit field %s leaked plaintext or plaintext hash: %q", k, v)
					}
				}
				sawDecText = true
			}
		}
	}
	if !sawRPMSign || !sawEncFile || !sawDecText {
		t.Fatalf("missing expected audit records: rpm=%v encFile=%v decText=%v", sawRPMSign, sawEncFile, sawDecText)
	}

	// Verify EncryptFile preserved original literal filename (not temp snapPath).
	decOut := filepath.Join(tmp, "decrypted.txt")
	decRes, err := svc.DecryptFileWithOptions(ctx, encFile, decOut, "", "", false, nil)
	if err != nil {
		t.Fatalf("DecryptFileWithOptions: %v", err)
	}
	if decRes.LiteralFileName != "secret.txt" {
		t.Fatalf("expected LiteralFileName=secret.txt, got %q", decRes.LiteralFileName)
	}

	// Verify unlock with TOTP in high-sec still works cleanly without caching rootKey.
	svc.Lock()
	code, _ := totp.GenerateCode(initRes.TOTPSecret, time.Now().UTC())
	if _, err := svc.UnlockPassword("alice", "StrongMasterPass#2026!", code); err != nil {
		t.Fatal(err)
	}
	if svc.HasRootKeyInMemory() {
		t.Fatal("rootKey must not be cached in RAM")
	}
}

func TestServicePQCV6RoundTripAndPackageGuards(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _ := initTestService(t)
	tmp := t.TempDir()

	rpmPath := filepath.Join(tmp, "v6pkg.rpm")
	if err := os.WriteFile(rpmPath, buildTestRPMv6(t, "v6pkg", []byte("pqc rpm payload")), 0o644); err != nil {
		t.Fatal(err)
	}
	repomdPath := filepath.Join(tmp, "repomd.xml")
	if err := os.WriteFile(repomdPath, []byte("<repomd/>\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	debPath := filepath.Join(tmp, "demo_1.0.0_all.deb")
	if err := os.WriteFile(debPath, buildTestDeb(t, "demo", "1.0.0", "all"), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, preset := range []pgp.KeyPreset{pgp.PresetPQCHybrid, pgp.PresetPQCHigh} {
		t.Run(string(preset), func(t *testing.T) {
			sum, err := svc.GenerateKey(ctx, pgp.GenerateOptions{
				Name:   "PQC " + string(preset),
				Email:  string(preset) + "@example.com",
				Preset: preset,
			}, true)
			if err != nil {
				t.Fatalf("GenerateKey(%s): %v", preset, err)
			}
			if sum.KeyVersion != 6 || !sum.PostQuantum || len(sum.Fingerprint) != 64 {
				t.Fatalf("unexpected PQC KeySummary: %+v", sum)
			}

			// Text encrypt/decrypt & clearsign/verify roundtrip.
			ct, err := svc.EncryptText(ctx, "hello "+string(preset), EncryptRequest{
				Recipients: []string{sum.Fingerprint},
				SignerKey:  sum.Fingerprint,
				Armor:      true,
			})
			if err != nil {
				t.Fatalf("EncryptText(%s): %v", preset, err)
			}
			plain, res, err := svc.DecryptText(ctx, []byte(ct), "", "")
			if err != nil || plain != "hello "+string(preset) || !res.IsSigned || !res.SignatureValid {
				t.Fatalf("DecryptText(%s) failed: plain=%q res=%+v err=%v", preset, plain, res, err)
			}
			cs, err := svc.SignTextClearsign(ctx, "clearsign "+string(preset), sum.Fingerprint, "", "")
			if err != nil {
				t.Fatalf("SignTextClearsign(%s): %v", preset, err)
			}
			vr, err := svc.VerifyTextClearsign(ctx, []byte(cs))
			if err != nil || !vr.Valid {
				t.Fatalf("VerifyTextClearsign(%s) failed: %+v err=%v", preset, vr, err)
			}

			// RPM & repomd & APT must reject v6 by default.
			if _, err := svc.SignRPM(ctx, rpmPath, filepath.Join(tmp, "blocked.rpm"), sum.Fingerprint, "", ""); !errors.Is(err, pgp.ErrV6PackageSigningUnsupported) {
				t.Fatalf("expected ErrV6PackageSigningUnsupported from SignRPM, got %v", err)
			}
			if _, err := svc.SignRepomd(ctx, repomdPath, filepath.Join(tmp, "blocked.asc"), sum.Fingerprint, "", ""); !errors.Is(err, pgp.ErrV6PackageSigningUnsupported) {
				t.Fatalf("expected ErrV6PackageSigningUnsupported from SignRepomd, got %v", err)
			}
			if _, err := svc.BuildAndSignAPTRepo(ctx, apt.BuildRepoOptions{
				RepoRoot:       filepath.Join(tmp, "blocked-apt-"+string(preset)),
				DebSources:     []string{debPath},
				Layout:         apt.LayoutStandard,
				Suite:          "stable",
				CopyDebsToPool: true,
			}, sum.Fingerprint, "", ""); !errors.Is(err, pgp.ErrV6PackageSigningUnsupported) {
				t.Fatalf("expected ErrV6PackageSigningUnsupported from BuildAndSignAPTRepo, got %v", err)
			}

			// With AllowV6Experimental: true all 3 succeed and record experimental_v6=true in audit!
			signedRPM := filepath.Join(tmp, string(preset)+"-signed.rpm")
			if _, err := svc.SignRPMWithOptions(ctx, rpmPath, signedRPM, sum.Fingerprint, "", "", rpm.SignOptions{AllowV6Experimental: true}); err != nil {
				t.Fatalf("SignRPMWithOptions(%s): %v", preset, err)
			}
			if vRPM, err := svc.VerifyRPM(ctx, signedRPM); err != nil || vRPM.OverallStatus != "OK" {
				t.Fatalf("VerifyRPM(%s): %+v err=%v", preset, vRPM, err)
			}
			sigPath := filepath.Join(tmp, string(preset)+"-repomd.xml.asc")
			if _, err := svc.SignRepomdWithOptions(ctx, repomdPath, sigPath, sum.Fingerprint, "", "", rpm.SignOptions{AllowV6Experimental: true}); err != nil {
				t.Fatalf("SignRepomdWithOptions(%s): %v", preset, err)
			}
			if vRep, err := svc.VerifyRepomd(ctx, repomdPath, sigPath); err != nil || !vRep.Valid {
				t.Fatalf("VerifyRepomd(%s): %+v err=%v", preset, vRep, err)
			}
			aptRoot := filepath.Join(tmp, "exp-apt-"+string(preset))
			if _, err := svc.BuildAndSignAPTRepo(ctx, apt.BuildRepoOptions{
				RepoRoot:            aptRoot,
				DebSources:          []string{debPath},
				Layout:              apt.LayoutStandard,
				Suite:               "stable",
				CopyDebsToPool:      true,
				AllowV6Experimental: true,
			}, sum.Fingerprint, "", ""); err != nil {
				t.Fatalf("BuildAndSignAPTRepo(%s): %v", preset, err)
			}
			if vApt, err := svc.VerifyAPTRepo(ctx, aptRoot, "stable", true); err != nil || !vApt.Valid {
				t.Fatalf("VerifyAPTRepo(%s): %+v err=%v", preset, vApt, err)
			}
		})
	}

	aud, err := svc.ListAudit(100)
	if err != nil {
		t.Fatal(err)
	}
	expCounts := map[string]int{}
	for _, ev := range aud.Events {
		if ev.Status == "ok" && ev.Details["experimental_v6"] == "true" {
			expCounts[ev.Action]++
		}
	}
	for _, action := range []string{"rpm.sign", "rpm.sign_repomd", "apt.build_repo"} {
		if expCounts[action] < 2 {
			t.Fatalf("expected >=2 experimental_v6=true audit events for %s, got %d", action, expCounts[action])
		}
	}
}
