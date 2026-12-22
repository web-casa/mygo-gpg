package vault

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/web-casa/mygo-gpg/internal/crypto"
	"github.com/web-casa/mygo-gpg/internal/pgp"
)

func TestPQCV6KeyMetadataPreservedInIndexAcrossCommits(t *testing.T) {
	ps, err := NewProfileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	prof, err := ps.EnsureDefault()
	if err != nil {
		t.Fatal(err)
	}
	vdir, err := ps.VaultDir(prof.ID)
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(prof.ID, vdir)
	if err != nil {
		t.Fatal(err)
	}

	hybridRec, _, err := pgp.GenerateKey(pgp.GenerateOptions{
		Name:   "Hybrid",
		Email:  "hybrid@example.com",
		Preset: pgp.PresetPQCHybrid,
	})
	if err != nil {
		t.Fatal(err)
	}
	highRec, _, err := pgp.GenerateKey(pgp.GenerateOptions{
		Name:   "High",
		Email:  "high@example.com",
		Preset: pgp.PresetPQCHigh,
	})
	if err != nil {
		t.Fatal(err)
	}

	initRes, err := store.Init(InitOptions{
		Username:          "pqc-user",
		Password:          "StrongMasterPass#2026!",
		InitialKeys:       []pgp.StoredKeyRecord{*hybridRec},
		DefaultSigningKey: hybridRec.Fingerprint,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(initRes.RootKey)

	// Commit a second generation adding pqc-high key.
	if _, _, err := store.MutatePayload(initRes.RootKey, 0, func(_ *State, payload *VaultPayload) error {
		payload.Keys = append(payload.Keys, *highRec)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Re-open snapshot fresh from disk and confirm KeyVersion==6 and PostQuantum==true persisted in index.json.
	snap, err := store.ReadSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Index.Keys) != 2 {
		t.Fatalf("expected 2 keys in index.json, got %d", len(snap.Index.Keys))
	}
	for _, ks := range snap.Index.Keys {
		if ks.KeyVersion != 6 {
			t.Fatalf("expected KeyVersion=6 for %s (%s), got %d", ks.UserID, ks.Algorithm, ks.KeyVersion)
		}
		if !ks.PostQuantum {
			t.Fatalf("expected PostQuantum=true for %s (%s)", ks.UserID, ks.Algorithm)
		}
		if len(ks.Fingerprint) != 64 {
			t.Fatalf("expected 64-char fingerprint, got %d", len(ks.Fingerprint))
		}
		if len(ks.Subkeys) < 2 {
			t.Fatalf("expected >=2 subkeys for %s, got %d", ks.Algorithm, len(ks.Subkeys))
		}
		for _, sk := range ks.Subkeys {
			if sk.KeyVersion != 6 || !sk.PostQuantum {
				t.Fatalf("expected v6 PQ subkey on %s, got %+v", ks.Algorithm, sk)
			}
		}
	}
}

func TestLegacyIndexMissingKeyVersionNormalizedWithoutBreakingDigest(t *testing.T) {
	ps, err := NewProfileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	prof, err := ps.EnsureDefault()
	if err != nil {
		t.Fatal(err)
	}
	vdir, err := ps.VaultDir(prof.ID)
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(prof.ID, vdir)
	if err != nil {
		t.Fatal(err)
	}

	initRes, err := store.Init(InitOptions{
		Username: "legacy-user",
		Password: "StrongMasterPass#2026!",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(initRes.RootKey)

	// Craft a legacy index.json omitting key_version on both 40-char v4 and 64-char v6 keys + subkeys.
	v4Fpr := "0123456789ABCDEF0123456789ABCDEF01234567"
	v4Sub := "1123456789ABCDEF0123456789ABCDEF01234567"
	v6Fpr := "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"
	v6Sub := "FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210"

	snap := initRes.Snapshot
	now := time.Now().UTC().Truncate(time.Second)
	legacyIdx := map[string]any{
		"schema_version":        snap.Index.SchemaVersion,
		"vault_id":              snap.Index.VaultID,
		"username":              snap.Index.Username,
		"commit_seq":            snap.Index.CommitSeq,
		"key_epoch":             snap.Index.KeyEpoch,
		"settings":              snap.Index.Settings,
		"recovery_key_hint":     snap.Index.RecoveryKeyHint,
		"unused_recovery_codes": snap.Index.UnusedRecoveryCodes,
		"updated_at":            now,
		"keys": []map[string]any{
			{
				"fingerprint": v4Fpr,
				"key_id":      v4Fpr[24:],
				"user_id":     "Legacy V4 <v4@example.com>",
				"algorithm":   "ed25519",
				"status":      "active",
				"has_secret":  true,
				"source":      "managed",
				"trusted":     true,
				"created_at":  now,
				"subkeys": []map[string]any{
					{
						"fingerprint":  v4Sub,
						"key_id":       v4Sub[24:],
						"algorithm":    "cv25519",
						"status":       "active",
						"created_at":   now,
						"capabilities": "e",
						"has_secret":   true,
					},
				},
			},
			{
				"fingerprint":  v6Fpr,
				"key_id":       v6Fpr[:16],
				"post_quantum": true,
				"user_id":      "Legacy V6 <v6@example.com>",
				"algorithm":    "mldsa65-ed25519",
				"status":       "active",
				"has_secret":   true,
				"source":       "managed",
				"trusted":      true,
				"created_at":   now,
				"subkeys": []map[string]any{
					{
						"fingerprint":  v6Sub,
						"key_id":       v6Sub[:16],
						"post_quantum": true,
						"algorithm":    "mlkem768-x25519",
						"status":       "active",
						"created_at":   now,
						"capabilities": "e",
						"has_secret":   true,
					},
				},
			},
		},
	}

	// Read decrypted payload BEFORE replacing index.json on disk.
	_, payload, err := store.DecryptPayload(initRes.RootKey)
	if err != nil {
		t.Fatal(err)
	}

	idxBytes, err := json.MarshalIndent(legacyIdx, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	idxPath := filepath.Join(snap.GenDir, "index.json")
	if err := os.WriteFile(idxPath, idxBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// Update state.IndexDigest, re-encrypt vault.enc with updated AAD, and update manifest.json
	// so state.IndexDigest genuinely authenticates the raw legacy index.json bytes lacking key_version.
	newState := snap.State
	newState.IndexDigest = crypto.SHA256Hex(idxBytes)
	stateBytes, err := json.MarshalIndent(newState, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snap.GenDir, "state.json"), stateBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(payloadBytes)
	box, err := crypto.EncryptWithAAD(initRes.RootKey, payloadBytes, vaultPayloadAAD(newState, snap.Pointer.CommitSeq))
	if err != nil {
		t.Fatal(err)
	}
	encBytes, err := json.Marshal(box)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snap.GenDir, "vault.enc"), encBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	man := GenerationManifest{
		SchemaVersion: vaultSchemaVersion,
		VaultID:       snap.Pointer.VaultID,
		Generation:    snap.Pointer.Generation,
		CommitSeq:     snap.Pointer.CommitSeq,
		KeyEpoch:      snap.Pointer.KeyEpoch,
		Files: map[string]FileDigest{
			"state.json": {SHA256: crypto.SHA256Hex(stateBytes), Size: int64(len(stateBytes))},
			"index.json": {SHA256: crypto.SHA256Hex(idxBytes), Size: int64(len(idxBytes))},
			"vault.enc":  {SHA256: crypto.SHA256Hex(encBytes), Size: int64(len(encBytes))},
		},
	}
	manBytes, err := json.MarshalIndent(man, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snap.GenDir, "manifest.json"), manBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// ReadSnapshot must verify raw IndexDigest untouched AND normalize missing KeyVersion to 4/6.
	loaded, err := store.ReadSnapshot()
	if err != nil {
		t.Fatalf("ReadSnapshot failed on legacy index.json: %v", err)
	}
	if len(loaded.Index.Keys) != 2 {
		t.Fatalf("expected 2 keys, got %d", len(loaded.Index.Keys))
	}
	if loaded.Index.Keys[0].KeyVersion != 4 || loaded.Index.Keys[0].Subkeys[0].KeyVersion != 4 {
		t.Fatalf("expected v4 derived for legacy 40-char key/subkey, got primary=%d sub=%d",
			loaded.Index.Keys[0].KeyVersion, loaded.Index.Keys[0].Subkeys[0].KeyVersion)
	}
	if loaded.Index.Keys[1].KeyVersion != 6 || loaded.Index.Keys[1].Subkeys[0].KeyVersion != 6 {
		t.Fatalf("expected v6 derived for legacy 64-char key/subkey, got primary=%d sub=%d",
			loaded.Index.Keys[1].KeyVersion, loaded.Index.Keys[1].Subkeys[0].KeyVersion)
	}
}
