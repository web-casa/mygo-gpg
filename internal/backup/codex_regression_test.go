package backup

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/web-casa/mygo-gpg/internal/auth"
	"github.com/web-casa/mygo-gpg/internal/crypto"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/platform"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

func TestCodexA02RestorePreservesAuditBeforeCommit(t *testing.T) {
	dataDir := t.TempDir()
	ps, err := vault.NewProfileStore(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	srcProf, err := ps.Create("src", "shield", "blue", true)
	if err != nil {
		t.Fatal(err)
	}
	srcDir, _ := ps.VaultDir(srcProf.ID)
	srcStore, _ := vault.NewStore(srcProf.ID, srcDir)

	keyRec, _, err := pgp.GenerateKey(pgp.GenerateOptions{Name: "A02", Email: "a02@example.com", Preset: pgp.PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	initRes, err := srcStore.Init(vault.InitOptions{
		Username:          "admin",
		Password:          "MasterPass#2026!",
		InitialKeys:       []pgp.StoredKeyRecord{*keyRec},
		DefaultSigningKey: keyRec.Fingerprint,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(initRes.RootKey)

	if err := os.WriteFile(srcStore.AuditPath(), []byte("{\"action\":\"src-event\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(initRes.TOTPSecret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	bakPath := filepath.Join(t.TempDir(), "a02.mygogpg")
	if _, err := Export(ExportOptions{
		Store:              srcStore,
		DataRootDir:        dataDir,
		ProfileName:        srcProf.Name,
		Password:           "MasterPass#2026!",
		TOTPCode:           code,
		OfflineRecoveryKey: initRes.OfflineRecoveryKey,
		OutputPath:         bakPath,
	}); err != nil {
		t.Fatal(err)
	}

	// Target vault is initialized AND has an unreadable directory at audit.log.
	dstProf, err := ps.Create("dst", "shield", "red", false)
	if err != nil {
		t.Fatal(err)
	}
	dstDir, _ := ps.VaultDir(dstProf.ID)
	dstStore, _ := vault.NewStore(dstProf.ID, dstDir)
	dstInit, err := dstStore.Init(vault.InitOptions{
		Username: "existing-user",
		Password: "ExistingPass#2026!",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(dstInit.RootKey)
	if err := os.Mkdir(dstStore.AuditPath(), 0o700); err != nil {
		t.Fatal(err)
	}

	code2, err := totp.GenerateCode(initRes.TOTPSecret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	_, err = Restore(RestoreOptions{
		BackupPath:     bakPath,
		TargetStore:    dstStore,
		Mode:           ModeNormal,
		Username:       "admin",
		Password:       "MasterPass#2026!",
		SecondFactor:   code2,
		ForceOverwrite: true,
	})
	if err == nil || !strings.Contains(err.Error(), "preserve existing audit.log before restore") {
		t.Fatalf("CODEX-A-02: expected pre-commit audit preserve error, got %v", err)
	}

	// Target vault MUST remain untouched!
	afterSnap, err := dstStore.ReadSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if afterSnap.State.Username != "existing-user" ||
		afterSnap.State.KeyEpoch != dstInit.Snapshot.State.KeyEpoch ||
		afterSnap.Pointer.CommitSeq != dstInit.Snapshot.Pointer.CommitSeq {
		t.Fatalf("CODEX-A-02: target vault was mutated despite audit preserve failure: %+v", afterSnap)
	}
}

func TestCodexA06AndA09MigrateReturnsNewTOTPAndPreservesAudit(t *testing.T) {
	keyRec, _, err := pgp.GenerateKey(pgp.GenerateOptions{
		Name:   "Legacy NoTOTP",
		Email:  "nototp@example.com",
		Preset: pgp.PresetEd25519,
	})
	if err != nil {
		t.Fatal(err)
	}
	rawPub, err := pgp.DecodeRecordPublic(*keyRec)
	if err != nil {
		t.Fatal(err)
	}
	var pubBuf []byte
	{
		var b strings.Builder
		if err := rawPub.Serialize(&byteWriter{&b}); err != nil {
			t.Fatal(err)
		}
		pubBuf = []byte(b.String())
	}

	tarBytes := makeLegacyTarGz(t, map[string][]byte{
		"pubring.gpg": pubBuf,
	}, nil)
	// Legacy backup with EMPTY totp_secret and a non-empty audit log.
	legPath := buildSyntheticLegacyArchive(t, 2, "legacy-user", "LegacyPass#2026!", "OFFL-INE1-KEY2-3456-7890-ABCD", tarBytes, "", "legacy-audit-entry\n")

	dataDir := t.TempDir()
	ps, err := vault.NewProfileStore(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	p, err := ps.Create("mig-target", "shield", "blue", true)
	if err != nil {
		t.Fatal(err)
	}
	vDir, _ := ps.VaultDir(p.ID)
	store, _ := vault.NewStore(p.ID, vDir)

	// Pre-initialize target vault with existing audit.log to verify CODEX-A-09 pre-migrate preservation.
	initRes, err := store.Init(vault.InitOptions{
		Username: "old-owner",
		Password: "OldOwnerPass#2026!",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(initRes.RootKey)
	if err := os.WriteFile(store.AuditPath(), []byte("pre-existing-audit-content\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := MigrateFromGPGTools(context.Background(), MigrateGPGToolsOptions{
		LegacyBackupPath: legPath,
		TargetStore:      store,
		Password:         "LegacyPass#2026!",
		MigrateAuditLog:  true,
		ForceOverwrite:   true,
	})
	if err != nil {
		t.Fatalf("MigrateFromGPGTools failed: %v", err)
	}

	// CODEX-A-06: NewTOTPSecret and NewTOTPURL MUST be returned when legacy backup lacked TOTP.
	if res.PreservedTOTP {
		t.Fatalf("expected PreservedTOTP=false when legacy backup had no TOTP secret")
	}
	if res.NewTOTPSecret == "" || !strings.HasPrefix(res.NewTOTPURL, "otpauth://totp/") {
		t.Fatalf("CODEX-A-06: expected generated NewTOTPSecret and NewTOTPURL, got secret=%q url=%q", res.NewTOTPSecret, res.NewTOTPURL)
	}
	code, err := totp.GenerateCode(res.NewTOTPSecret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if !auth.ValidateTOTP(res.NewTOTPSecret, code) {
		t.Fatalf("expected generated NewTOTPSecret to produce valid TOTP code")
	}
	unlockRes, err := store.UnlockWithPassword("legacy-user", "LegacyPass#2026!", code)
	if err != nil {
		t.Fatalf("CODEX-A-06: failed to unlock migrated vault with returned NewTOTPSecret: %v", err)
	}
	crypto.ZeroBytes(unlockRes.RootKey)

	// CODEX-A-09: existing audit.log preserved as audit.log.pre-migrate-* and legacy audit migrated.
	matches, err := filepath.Glob(filepath.Join(vDir, "audit.log.pre-migrate-*"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("CODEX-A-09: expected 1 audit.log.pre-migrate-* file, got %v err=%v", matches, err)
	}
	if prev, err := os.ReadFile(matches[0]); err != nil || string(prev) != "pre-existing-audit-content\n" {
		t.Fatalf("CODEX-A-09: unexpected pre-migrate audit content: %q err=%v", string(prev), err)
	}
	if cur, err := os.ReadFile(store.AuditPath()); err != nil || string(cur) != "legacy-audit-entry\n" {
		t.Fatalf("CODEX-A-09: unexpected migrated audit content: %q err=%v", string(cur), err)
	}

	// Verify ForceOverwrite=false is rejected cleanly against the now-initialized target.
	if _, err := MigrateFromGPGTools(context.Background(), MigrateGPGToolsOptions{
		LegacyBackupPath: legPath,
		TargetStore:      store,
		Password:         "LegacyPass#2026!",
		ForceOverwrite:   false,
	}); err == nil {
		t.Fatalf("expected migration without ForceOverwrite to refuse overwriting initialized vault")
	}
}

type byteWriter struct{ b *strings.Builder }

func (w *byteWriter) Write(p []byte) (int, error) { return w.b.Write(p) }

func TestCodexA10NoReplaceFallbackUsesAtomicLink(t *testing.T) {
	orig := renameNoReplaceFn
	renameNoReplaceFn = func(_, _ string) error {
		return platform.ErrAtomicNoReplaceUnsupported
	}
	t.Cleanup(func() { renameNoReplaceFn = orig })

	dir := t.TempDir()
	dst := filepath.Join(dir, "export.mygogpg")

	// 1. Fresh destination succeeds via os.Link and cleans up temp file.
	if _, err := writeFileAtomicNoReplace(dst, []byte("backup-v1"), 0o600); err != nil {
		t.Fatalf("CODEX-A-10: expected os.Link fallback to succeed on fresh path: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil || string(got) != "backup-v1" {
		t.Fatalf("unexpected exported content: %q err=%v", string(got), err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(dst)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm()&0o077 != 0 {
			t.Fatalf("exported file permissions too permissive: %04o", info.Mode().Perm())
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected temp file to be removed after os.Link, got %d entries (err=%v)", len(entries), err)
	}

	// 2. Existing destination fails atomically with already-exists error, preserving original bytes.
	if _, err := writeFileAtomicNoReplace(dst, []byte("backup-v2"), 0o600); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("CODEX-A-10: expected already-exists error on existing path, got %v", err)
	}
	gotAfter, err := os.ReadFile(dst)
	if err != nil || string(gotAfter) != "backup-v1" {
		t.Fatalf("CODEX-A-10: existing backup was clobbered: %q err=%v", string(gotAfter), err)
	}
	entries, err = os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected temp file to be cleaned up on conflict, got %d entries (err=%v)", len(entries), err)
	}
}
