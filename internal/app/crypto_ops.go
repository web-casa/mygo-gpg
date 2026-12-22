package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/web-casa/mygo-gpg/internal/apt"
	"github.com/web-casa/mygo-gpg/internal/fsutil"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/platform"
	"github.com/web-casa/mygo-gpg/internal/rpm"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

// ---- OpenPGP Key Management ----

func (s *Service) GenerateKey(ctx context.Context, opts pgp.GenerateOptions, setDefault bool) (*pgp.KeySummary, error) {
	target := strings.TrimSpace(opts.Email)
	if target == "" {
		target = strings.TrimSpace(opts.Name)
	}
	intent := formatOpIntent("Generate "+string(opts.Preset)+" key", target, "", "")
	var summary *pgp.KeySummary
	err := s.withSensitiveSessionEx(ctx, intent, func(store *vault.Store, rootKey []byte, snap *vault.Snapshot, _ *vault.VaultPayload, meta SessionMeta) error {
		rec, sum, err := pgp.GenerateKey(opts)
		if err != nil {
			s.auditLog(store, snap.State.Username, "key.generate", "error", auditWithIntent(map[string]string{"error": err.Error(), "preset": string(opts.Preset)}, meta, ""))
			return err
		}
		_, _, err = store.MutatePayload(rootKey, 0, func(_ *vault.State, payload *vault.VaultPayload) error {
			payload.Keys = upsertKeyRecord(payload.Keys, *rec)
			if setDefault || payload.DefaultSigningKey == "" {
				payload.DefaultSigningKey = rec.Fingerprint
			}
			return nil
		})
		if err != nil {
			s.auditLog(store, snap.State.Username, "key.generate", "error", auditWithIntent(map[string]string{"error": err.Error(), "preset": string(opts.Preset)}, meta, ""))
			return err
		}
		summary = sum
		s.auditLog(store, snap.State.Username, "key.generate", "ok", auditWithIntent(map[string]string{
			"fingerprint": rec.Fingerprint,
			"preset":      string(opts.Preset),
		}, meta, ""))
		return nil
	})
	return summary, err
}

func (s *Service) ImportKeys(ctx context.Context, rawMaterial []byte, source pgp.KeySource, trusted bool) ([]pgp.KeySummary, error) {
	if source == "" {
		source = pgp.SourceImported
	}
	parsed, err := pgp.ParseKeyMaterial(rawMaterial, source, trusted)
	if err != nil {
		return nil, err
	}
	var summaries []pgp.KeySummary
	err = s.withSensitiveSession(ctx, "Import OpenPGP keys into vault", func(store *vault.Store, rootKey []byte, snap *vault.Snapshot, _ *vault.VaultPayload) error {
		newSnap, _, err := store.MutatePayload(rootKey, 0, func(_ *vault.State, payload *vault.VaultPayload) error {
			for _, rec := range parsed {
				for _, existing := range payload.Keys {
					if strings.EqualFold(existing.Fingerprint, rec.Fingerprint) {
						if err := validateKeyImportNoSecretDowngrade(existing, rec); err != nil {
							return err
						}
						break
					}
				}
				payload.Keys = upsertKeyRecord(payload.Keys, rec)
				if rec.HasSecret && payload.DefaultSigningKey == "" {
					payload.DefaultSigningKey = rec.Fingerprint
				}
			}
			return nil
		})
		if err != nil {
			s.auditLog(store, snap.State.Username, "key.import", "error", map[string]string{"error": err.Error()})
			return err
		}
		importedFprs := make(map[string]bool, len(parsed))
		for _, r := range parsed {
			importedFprs[r.Fingerprint] = true
		}
		for _, ks := range newSnap.Index.Keys {
			if importedFprs[ks.Fingerprint] {
				summaries = append(summaries, ks)
			}
		}
		s.auditLog(store, snap.State.Username, "key.import", "ok", map[string]string{
			"count":  fmt.Sprintf("%d", len(parsed)),
			"source": string(source),
		})
		return nil
	})
	return summaries, err
}

func (s *Service) ExportPublicKey(ctx context.Context, keyQuery string, armored bool) ([]byte, string, error) {
	var out []byte
	var fpr string
	err := s.withSensitiveSession(ctx, "Export public key", func(_ *vault.Store, _ []byte, _ *vault.Snapshot, payload *vault.VaultPayload) error {
		rec, err := pgp.FindKeyRecord(payload.Keys, resolveTargetSigningKey(payload, keyQuery), false)
		if err != nil {
			return err
		}
		b, err := pgp.ExportPublicKey(*rec, armored)
		if err != nil {
			return err
		}
		out = b
		fpr = rec.Fingerprint
		return nil
	})
	return out, fpr, err
}

func (s *Service) ExportPrivateKey(ctx context.Context, keyQuery, keyPassphrase, exportPassphrase string, allowUnencryptedDangerous bool) ([]byte, string, error) {
	intent := formatOpIntent("Export private key", "", "", s.effectiveKeyHint(keyQuery))
	var out []byte
	var fpr string
	err := s.withSensitiveSessionEx(ctx, intent, func(store *vault.Store, _ []byte, snap *vault.Snapshot, payload *vault.VaultPayload, meta SessionMeta) error {
		rec, err := pgp.FindKeyRecord(payload.Keys, resolveTargetSigningKey(payload, keyQuery), true)
		if err != nil {
			return err
		}
		b, err := pgp.ExportPrivateKey(*rec, keyPassphrase, exportPassphrase, allowUnencryptedDangerous)
		if err != nil {
			s.auditLog(store, snap.State.Username, "key.export_private", "error", auditWithIntent(map[string]string{"fingerprint": rec.Fingerprint, "error": err.Error()}, meta, ""))
			return err
		}
		out = b
		fpr = rec.Fingerprint
		s.auditLog(store, snap.State.Username, "key.export_private", "ok", auditWithIntent(map[string]string{"fingerprint": rec.Fingerprint}, meta, ""))
		return nil
	})
	return out, fpr, err
}

func (s *Service) ExportPrivateKeyWithOptions(ctx context.Context, keyQuery string, opts pgp.ExportPrivateKeyOptions) (*pgp.ExportPrivateKeyResult, error) {
	effectiveMode := opts.Mode
	if effectiveMode == "" {
		if len(opts.SubkeyIDs) > 0 {
			effectiveMode = pgp.ExportModeSelectedSubkeys
		} else {
			effectiveMode = pgp.ExportModeFull
		}
	}
	verb := "Export private key"
	if effectiveMode != pgp.ExportModeFull {
		verb = "Export subkeys-only private key"
	}
	intent := formatOpIntent(verb, "", "", s.effectiveKeyHint(keyQuery))
	var res *pgp.ExportPrivateKeyResult
	err := s.withSensitiveSessionEx(ctx, intent, func(store *vault.Store, _ []byte, snap *vault.Snapshot, payload *vault.VaultPayload, meta SessionMeta) error {
		rec, err := pgp.FindKeyRecord(payload.Keys, resolveTargetSigningKey(payload, keyQuery), true)
		if err != nil {
			return err
		}
		r, err := pgp.ExportPrivateKeyWithOptions(*rec, opts)
		if err != nil {
			s.auditLog(store, snap.State.Username, "key.export_priv", "error", auditWithIntent(map[string]string{
				"fingerprint": rec.Fingerprint,
				"mode":        string(effectiveMode),
				"error":       err.Error(),
			}, meta, ""))
			return err
		}
		res = r
		s.auditLog(store, snap.State.Username, "key.export_priv", "ok", auditWithIntent(map[string]string{
			"fingerprint":      r.PrimaryFingerprint,
			"mode":             string(r.Mode),
			"primary_stripped": strconv.FormatBool(r.PrimaryStripped),
			"exported_subkeys": joinSubkeyIDs(r.ExportedSubkeys),
		}, meta, ""))
		return nil
	})
	return res, err
}

func (s *Service) ExportRevocationCert(ctx context.Context, keyQuery string) (string, string, error) {
	var rev string
	var fpr string
	err := s.withSensitiveSession(ctx, "Export revocation certificate", func(store *vault.Store, _ []byte, snap *vault.Snapshot, payload *vault.VaultPayload) error {
		rec, err := pgp.FindKeyRecord(payload.Keys, resolveTargetSigningKey(payload, keyQuery), true)
		if err != nil {
			return err
		}
		if rec.RevocationCert == "" {
			return fmt.Errorf("key %s does not have a pre-generated revocation certificate", rec.Fingerprint)
		}
		rev = rec.RevocationCert
		fpr = rec.Fingerprint
		s.auditLog(store, snap.State.Username, "key.export_revocation", "ok", map[string]string{"fingerprint": rec.Fingerprint})
		return nil
	})
	return rev, fpr, err
}

func (s *Service) SetDefaultSigningKey(ctx context.Context, keyQuery string) (string, error) {
	var fpr string
	err := s.withSensitiveSession(ctx, "Set default signing key", func(store *vault.Store, rootKey []byte, snap *vault.Snapshot, _ *vault.VaultPayload) error {
		_, _, err := store.MutatePayload(rootKey, 0, func(_ *vault.State, payload *vault.VaultPayload) error {
			rec, err := pgp.FindKeyRecord(payload.Keys, keyQuery, true)
			if err != nil {
				return err
			}
			payload.DefaultSigningKey = rec.Fingerprint
			fpr = rec.Fingerprint
			return nil
		})
		if err != nil {
			return err
		}
		s.auditLog(store, snap.State.Username, "key.set_default", "ok", map[string]string{"fingerprint": fpr})
		return nil
	})
	return fpr, err
}

func (s *Service) TrustKey(ctx context.Context, keyQuery string, trusted bool) (string, error) {
	var fpr string
	err := s.withSensitiveSession(ctx, "Update key trust status", func(store *vault.Store, rootKey []byte, snap *vault.Snapshot, _ *vault.VaultPayload) error {
		_, _, err := store.MutatePayload(rootKey, 0, func(_ *vault.State, payload *vault.VaultPayload) error {
			rec, err := pgp.FindKeyRecord(payload.Keys, keyQuery, false)
			if err != nil {
				return err
			}
			rec.Trusted = trusted
			rec.UpdatedAt = time.Now().UTC()
			payload.Keys = upsertKeyRecord(payload.Keys, *rec)
			fpr = rec.Fingerprint
			return nil
		})
		if err != nil {
			return err
		}
		s.auditLog(store, snap.State.Username, "key.trust", "ok", map[string]string{"fingerprint": fpr, "trusted": fmt.Sprintf("%t", trusted)})
		return nil
	})
	return fpr, err
}

func (s *Service) DeleteKey(ctx context.Context, keyQuery string) (string, error) {
	intent := formatOpIntent("Delete key", "", "", s.effectiveKeyHint(keyQuery))
	var fpr string
	err := s.withSensitiveSessionEx(ctx, intent, func(store *vault.Store, rootKey []byte, snap *vault.Snapshot, _ *vault.VaultPayload, meta SessionMeta) error {
		_, _, err := store.MutatePayload(rootKey, 0, func(_ *vault.State, payload *vault.VaultPayload) error {
			rec, err := pgp.FindKeyRecord(payload.Keys, keyQuery, false)
			if err != nil {
				return err
			}
			fpr = rec.Fingerprint
			filtered := make([]pgp.StoredKeyRecord, 0, len(payload.Keys)-1)
			for _, k := range payload.Keys {
				if !strings.EqualFold(k.Fingerprint, fpr) {
					filtered = append(filtered, k)
				}
			}
			payload.Keys = filtered
			if strings.EqualFold(payload.DefaultSigningKey, fpr) {
				payload.DefaultSigningKey = ""
				for _, k := range payload.Keys {
					if k.HasSecret {
						payload.DefaultSigningKey = k.Fingerprint
						break
					}
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		s.auditLog(store, snap.State.Username, "key.delete", "ok", auditWithIntent(map[string]string{"fingerprint": fpr}, meta, ""))
		return nil
	})
	return fpr, err
}

func (s *Service) RotateSigningSubkey(ctx context.Context, keyQuery string, preset pgp.KeyPreset, lifetime time.Duration, keyPassphrase string) (*pgp.KeySummary, error) {
	intent := formatOpIntent("Rotate signing subkey", string(preset), "", s.effectiveKeyHint(keyQuery))
	var sum *pgp.KeySummary
	err := s.withSensitiveSessionEx(ctx, intent, func(store *vault.Store, rootKey []byte, snap *vault.Snapshot, _ *vault.VaultPayload, meta SessionMeta) error {
		_, _, err := store.MutatePayload(rootKey, 0, func(_ *vault.State, payload *vault.VaultPayload) error {
			rec, err := pgp.FindKeyRecord(payload.Keys, resolveTargetSigningKey(payload, keyQuery), true)
			if err != nil {
				return err
			}
			updated, summary, err := pgp.RotateSigningSubkey(*rec, preset, lifetime, keyPassphrase)
			if err != nil {
				return err
			}
			payload.Keys = upsertKeyRecord(payload.Keys, *updated)
			sum = summary
			return nil
		})
		if err != nil {
			s.auditLog(store, snap.State.Username, "key.rotate_signing_subkey", "error", auditWithIntent(map[string]string{"error": err.Error()}, meta, ""))
			return err
		}
		s.auditLog(store, snap.State.Username, "key.rotate_signing_subkey", "ok", auditWithIntent(map[string]string{"fingerprint": sum.Fingerprint, "preset": string(preset)}, meta, ""))
		return nil
	})
	return sum, err
}

func (s *Service) RotateEncryptionSubkey(ctx context.Context, keyQuery string, preset pgp.KeyPreset, lifetime time.Duration, keyPassphrase string) (*pgp.KeySummary, error) {
	intent := formatOpIntent("Rotate encryption subkey", string(preset), "", s.effectiveKeyHint(keyQuery))
	var sum *pgp.KeySummary
	err := s.withSensitiveSessionEx(ctx, intent, func(store *vault.Store, rootKey []byte, snap *vault.Snapshot, _ *vault.VaultPayload, meta SessionMeta) error {
		_, _, err := store.MutatePayload(rootKey, 0, func(_ *vault.State, payload *vault.VaultPayload) error {
			rec, err := pgp.FindKeyRecord(payload.Keys, resolveTargetSigningKey(payload, keyQuery), true)
			if err != nil {
				return err
			}
			updated, summary, err := pgp.RotateEncryptionSubkey(*rec, preset, lifetime, keyPassphrase)
			if err != nil {
				return err
			}
			payload.Keys = upsertKeyRecord(payload.Keys, *updated)
			sum = summary
			return nil
		})
		if err != nil {
			s.auditLog(store, snap.State.Username, "key.rotate_encryption_subkey", "error", auditWithIntent(map[string]string{"error": err.Error()}, meta, ""))
			return err
		}
		s.auditLog(store, snap.State.Username, "key.rotate_encryption_subkey", "ok", auditWithIntent(map[string]string{"fingerprint": sum.Fingerprint, "preset": string(preset)}, meta, ""))
		return nil
	})
	return sum, err
}

func (s *Service) RevokeSubkey(ctx context.Context, keyQuery, subkeyQuery, reason, description, keyPassphrase string) (*pgp.KeySummary, error) {
	intent := formatOpIntent("Revoke subkey", intentKeyHint(subkeyQuery), "", s.effectiveKeyHint(keyQuery))
	var sum *pgp.KeySummary
	err := s.withSensitiveSessionEx(ctx, intent, func(store *vault.Store, rootKey []byte, snap *vault.Snapshot, _ *vault.VaultPayload, meta SessionMeta) error {
		_, _, err := store.MutatePayload(rootKey, 0, func(_ *vault.State, payload *vault.VaultPayload) error {
			rec, err := pgp.FindKeyRecord(payload.Keys, resolveTargetSigningKey(payload, keyQuery), true)
			if err != nil {
				return err
			}
			updated, summary, err := pgp.RevokeSubkey(*rec, subkeyQuery, reason, description, keyPassphrase)
			if err != nil {
				return err
			}
			payload.Keys = upsertKeyRecord(payload.Keys, *updated)
			sum = summary
			return nil
		})
		if err != nil {
			s.auditLog(store, snap.State.Username, "key.revoke_subkey", "error", auditWithIntent(map[string]string{"error": err.Error()}, meta, ""))
			return err
		}
		s.auditLog(store, snap.State.Username, "key.revoke_subkey", "ok", auditWithIntent(map[string]string{"fingerprint": sum.Fingerprint, "subkey": subkeyQuery}, meta, ""))
		return nil
	})
	return sum, err
}

// LookupKeyByEmail performs an explicit user-initiated WKD / keys.openpgp.org public key lookup.
// Reads existing key summaries from non-sensitive index.json without creating any profile/files on
// disk so conflict detection works even while locked or uninitialized. Returned keys are NEVER auto-trusted.
func (s *Service) LookupKeyByEmail(ctx context.Context, email string) (*pgp.LookupResult, error) {
	existing := s.listKeysReadOnly()
	return pgp.LookupPublicKeyByEmail(ctx, email, existing)
}

// ---- General OpenPGP Encrypt / Decrypt / Sign / Verify ----

type EncryptRequest struct {
	Recipients          []string
	SignerKey           string
	SignerPassphrase    string
	SymmetricPassphrase string
	Armor               bool
	Compress            bool
}

func (s *Service) EncryptText(ctx context.Context, plaintext string, req EncryptRequest) (string, error) {
	ptSHA := bytesSHA256Hex([]byte(plaintext))
	keyHint := ""
	if strings.TrimSpace(req.SignerKey) != "" {
		keyHint = s.effectiveKeyHint(req.SignerKey)
	}
	intent := formatOpIntent(fmt.Sprintf("Encrypt text (%d B)", len(plaintext)), "", ptSHA, keyHint)
	var out string
	err := s.withSensitiveSessionEx(ctx, intent, func(store *vault.Store, _ []byte, snap *vault.Snapshot, payload *vault.VaultPayload, meta SessionMeta) error {
		opts, err := buildEncryptOpts(payload, req)
		if err != nil {
			return err
		}
		ct, err := pgp.EncryptText(ctx, plaintext, opts)
		if err != nil {
			s.auditLog(store, snap.State.Username, "pgp.encrypt_text", "error", auditWithIntent(map[string]string{
				"error":       err.Error(),
				"input_bytes": strconv.Itoa(len(plaintext)),
			}, meta, ""))
			return err
		}
		out = ct
		s.auditLog(store, snap.State.Username, "pgp.encrypt_text", "ok", auditWithIntent(map[string]string{
			"recipients":  fmt.Sprintf("%d", len(opts.Recipients)),
			"input_bytes": strconv.Itoa(len(plaintext)),
		}, meta, ""))
		return nil
	})
	return out, err
}

func (s *Service) DecryptText(ctx context.Context, ciphertext []byte, keyPassphrase, symmetricPassphrase string) (string, *pgp.DecryptResult, error) {
	// Privacy requirement (Codex P1-1): bind and audit ONLY ciphertext digest & length — NEVER decrypted plaintext or plaintext hash.
	ctSHA := bytesSHA256Hex(ciphertext)
	intent := formatOpIntent(fmt.Sprintf("Decrypt text (%d B)", len(ciphertext)), "", ctSHA, "")
	var plain string
	var res *pgp.DecryptResult
	err := s.withSensitiveSessionEx(ctx, intent, func(store *vault.Store, _ []byte, snap *vault.Snapshot, payload *vault.VaultPayload, meta SessionMeta) error {
		opts, protectedKeyErr := buildDecryptOpts(payload, keyPassphrase, symmetricPassphrase)
		p, r, err := pgp.DecryptText(ctx, ciphertext, opts)
		if err != nil {
			err = wrapDecryptError(err, protectedKeyErr)
			s.auditLog(store, snap.State.Username, "pgp.decrypt_text", "error", auditWithIntent(map[string]string{
				"error":             err.Error(),
				"ciphertext_bytes":  strconv.Itoa(len(ciphertext)),
				"ciphertext_sha256": ctSHA,
			}, meta, ""))
			return err
		}
		plain = p
		res = r
		s.auditLog(store, snap.State.Username, "pgp.decrypt_text", "ok", auditWithIntent(map[string]string{
			"signed":            fmt.Sprintf("%t", r.IsSigned),
			"ciphertext_bytes":  strconv.Itoa(len(ciphertext)),
			"ciphertext_sha256": ctSHA,
		}, meta, ""))
		return nil
	})
	return plain, res, err
}

func (s *Service) EncryptFile(ctx context.Context, inputPath, outputPath string, req EncryptRequest, onProgress pgp.ProgressFunc) (int64, error) {
	srcPath := inputPath
	inputSHA := ""
	keyHint := ""
	if strings.TrimSpace(req.SignerKey) != "" {
		keyHint = s.effectiveKeyHint(req.SignerKey)
	}
	baseName := filepath.Base(inputPath)
	intent := formatOpIntent("Encrypt file", baseName, "", keyHint)
	prepareHighSec := func(store *vault.Store) (preparedHighSec, error) {
		snapPath, _, _, fullSHA, cleanup, err := s.snapshotForIntent(ctx, inputPath, maxIntentSnapshotBytes)
		if err != nil {
			s.auditSnapshotErrorWithStore(store, "pgp.encrypt_file", intent, err)
			return preparedHighSec{}, err
		}
		srcPath = snapPath
		inputSHA = fullSHA
		return preparedHighSec{
			promptReason: formatOpIntent("Encrypt file", baseName, fullSHA, keyHint),
			verify:       []snapshotExpectation{{path: snapPath, sha256: fullSHA}},
			cleanup:      cleanup,
		}, nil
	}
	var n int64
	err := s.withSensitiveSessionPrepared(ctx, intent, prepareHighSec, func(store *vault.Store, _ []byte, snap *vault.Snapshot, payload *vault.VaultPayload, meta SessionMeta) error {
		opts, err := buildEncryptOpts(payload, req)
		if err != nil {
			return err
		}
		opts.FileName = baseName
		opts.OnProgress = onProgress
		written, err := pgp.EncryptFile(ctx, srcPath, outputPath, opts)
		if err != nil {
			s.auditLog(store, snap.State.Username, "pgp.encrypt_file", "error", auditWithIntent(map[string]string{"error": err.Error()}, meta, inputSHA))
			return err
		}
		n = written
		s.auditLog(store, snap.State.Username, "pgp.encrypt_file", "ok", auditWithIntent(map[string]string{"bytes": fmt.Sprintf("%d", written)}, meta, inputSHA))
		return nil
	})
	return n, err
}

func (s *Service) DecryptFile(ctx context.Context, inputPath, outputPath, keyPassphrase, symmetricPassphrase string, onProgress pgp.ProgressFunc) (*pgp.DecryptResult, error) {
	return s.DecryptFileWithOptions(ctx, inputPath, outputPath, keyPassphrase, symmetricPassphrase, false, onProgress)
}

func (s *Service) DecryptFileWithOptions(ctx context.Context, inputPath, outputPath, keyPassphrase, symmetricPassphrase string, requireValidSig bool, onProgress pgp.ProgressFunc) (*pgp.DecryptResult, error) {
	srcPath := inputPath
	inputSHA := ""
	baseName := filepath.Base(inputPath)
	intent := formatOpIntent("Decrypt file", baseName, "", "")
	prepareHighSec := func(store *vault.Store) (preparedHighSec, error) {
		snapPath, _, _, fullSHA, cleanup, err := s.snapshotForIntent(ctx, inputPath, maxIntentSnapshotBytes)
		if err != nil {
			s.auditSnapshotErrorWithStore(store, "pgp.decrypt_file", intent, err)
			return preparedHighSec{}, err
		}
		srcPath = snapPath
		inputSHA = fullSHA
		return preparedHighSec{
			promptReason: formatOpIntent("Decrypt file", baseName, fullSHA, ""),
			verify:       []snapshotExpectation{{path: snapPath, sha256: fullSHA}},
			cleanup:      cleanup,
		}, nil
	}
	var res *pgp.DecryptResult
	err := s.withSensitiveSessionPrepared(ctx, intent, prepareHighSec, func(store *vault.Store, _ []byte, snap *vault.Snapshot, payload *vault.VaultPayload, meta SessionMeta) error {
		opts, protectedKeyErr := buildDecryptOpts(payload, keyPassphrase, symmetricPassphrase)
		opts.RequireValidSignature = requireValidSig
		opts.OnProgress = onProgress
		r, err := pgp.DecryptFileSafe(ctx, srcPath, outputPath, opts)
		if err != nil {
			err = wrapDecryptError(err, protectedKeyErr)
			s.auditLog(store, snap.State.Username, "pgp.decrypt_file", "error", auditWithIntent(map[string]string{"error": err.Error()}, meta, inputSHA))
			return err
		}
		res = r
		s.auditLog(store, snap.State.Username, "pgp.decrypt_file", "ok", auditWithIntent(map[string]string{"bytes": fmt.Sprintf("%d", r.BytesWritten)}, meta, inputSHA))
		return nil
	})
	return res, err
}

func (s *Service) EncryptDirectory(ctx context.Context, srcDir, outputPath string, req EncryptRequest, onProgress pgp.ProgressFunc) (int64, error) {
	keyHint := ""
	if strings.TrimSpace(req.SignerKey) != "" {
		keyHint = s.effectiveKeyHint(req.SignerKey)
	}
	baseName := filepath.Base(srcDir)
	intent := formatOpIntent("Encrypt directory", baseName, "", keyHint)
	snapArchivePath := ""
	inputSHA := ""
	prepareHighSec := func(store *vault.Store) (preparedHighSec, error) {
		snapPath, _, fullSHA, cleanup, err := s.snapshotDirForIntent(ctx, srcDir, maxIntentSnapshotBytes)
		if err != nil {
			s.auditSnapshotErrorWithStore(store, "pgp.encrypt_dir", intent, err)
			return preparedHighSec{}, err
		}
		snapArchivePath = snapPath
		inputSHA = fullSHA
		return preparedHighSec{
			promptReason: formatOpIntent("Encrypt directory", baseName, fullSHA, keyHint),
			verify:       []snapshotExpectation{{path: snapPath, sha256: fullSHA}},
			cleanup:      cleanup,
		}, nil
	}
	var n int64
	err := s.withSensitiveSessionPrepared(ctx, intent, prepareHighSec, func(store *vault.Store, _ []byte, snap *vault.Snapshot, payload *vault.VaultPayload, meta SessionMeta) error {
		opts, err := buildEncryptOpts(payload, req)
		if err != nil {
			return err
		}
		opts.OnProgress = onProgress
		var written int64
		if snapArchivePath != "" {
			// Match pgp.EncryptDirectory metadata & compression settings exactly.
			if opts.FileName == "" {
				opts.FileName = baseName + ".tar.gz"
			}
			opts.Compress = false
			written, err = pgp.EncryptFile(ctx, snapArchivePath, outputPath, opts)
		} else {
			written, err = pgp.EncryptDirectory(ctx, srcDir, outputPath, opts)
		}
		if err != nil {
			s.auditLog(store, snap.State.Username, "pgp.encrypt_dir", "error", auditWithIntent(map[string]string{"error": err.Error()}, meta, inputSHA))
			return err
		}
		n = written
		s.auditLog(store, snap.State.Username, "pgp.encrypt_dir", "ok", auditWithIntent(map[string]string{"bytes": fmt.Sprintf("%d", written)}, meta, inputSHA))
		return nil
	})
	return n, err
}

func (s *Service) DecryptDirectory(ctx context.Context, inputPath, targetDir, keyPassphrase, symmetricPassphrase string, requireValidSig bool, onProgress pgp.ProgressFunc) (*pgp.DecryptResult, error) {
	srcPath := inputPath
	inputSHA := ""
	baseName := filepath.Base(inputPath)
	intent := formatOpIntent("Decrypt directory", baseName, "", "")
	prepareHighSec := func(store *vault.Store) (preparedHighSec, error) {
		snapPath, _, _, fullSHA, cleanup, err := s.snapshotForIntent(ctx, inputPath, maxIntentSnapshotBytes)
		if err != nil {
			s.auditSnapshotErrorWithStore(store, "pgp.decrypt_dir", intent, err)
			return preparedHighSec{}, err
		}
		srcPath = snapPath
		inputSHA = fullSHA
		return preparedHighSec{
			promptReason: formatOpIntent("Decrypt directory", baseName, fullSHA, ""),
			verify:       []snapshotExpectation{{path: snapPath, sha256: fullSHA}},
			cleanup:      cleanup,
		}, nil
	}
	var res *pgp.DecryptResult
	err := s.withSensitiveSessionPrepared(ctx, intent, prepareHighSec, func(store *vault.Store, _ []byte, snap *vault.Snapshot, payload *vault.VaultPayload, meta SessionMeta) error {
		opts, protectedKeyErr := buildDecryptOpts(payload, keyPassphrase, symmetricPassphrase)
		opts.RequireValidSignature = requireValidSig
		opts.OnProgress = onProgress
		r, err := pgp.DecryptDirectorySafe(ctx, srcPath, targetDir, opts, requireValidSig)
		if err != nil {
			err = wrapDecryptError(err, protectedKeyErr)
			s.auditLog(store, snap.State.Username, "pgp.decrypt_dir", "error", auditWithIntent(map[string]string{"error": err.Error()}, meta, inputSHA))
			return err
		}
		res = r
		s.auditLog(store, snap.State.Username, "pgp.decrypt_dir", "ok", auditWithIntent(map[string]string{"bytes": fmt.Sprintf("%d", r.BytesWritten)}, meta, inputSHA))
		return nil
	})
	return res, err
}

func (s *Service) SignTextClearsign(ctx context.Context, text, keyQuery, subkeyQuery, keyPassphrase string) (string, error) {
	textSHA := bytesSHA256Hex([]byte(text))
	intent := formatOpIntent(fmt.Sprintf("Clearsign text (%d B)", len(text)), "", textSHA, s.effectiveKeyHint(keyQuery))
	var out string
	err := s.withSensitiveSessionEx(ctx, intent, func(store *vault.Store, _ []byte, snap *vault.Snapshot, payload *vault.VaultPayload, meta SessionMeta) error {
		_, priv, rec, err := pgp.SelectSigningKey(payload.Keys, resolveTargetSigningKey(payload, keyQuery), subkeyQuery, keyPassphrase, time.Now().UTC())
		if err != nil {
			return err
		}
		signed, err := pgp.SignCleartext([]byte(text), priv)
		if err != nil {
			s.auditLog(store, snap.State.Username, "pgp.clearsign", "error", auditWithIntent(map[string]string{
				"error":       err.Error(),
				"input_bytes": strconv.Itoa(len(text)),
			}, meta, ""))
			return err
		}
		out = string(signed)
		s.auditLog(store, snap.State.Username, "pgp.clearsign", "ok", auditWithIntent(map[string]string{
			"fingerprint": rec.Fingerprint,
			"input_bytes": strconv.Itoa(len(text)),
		}, meta, ""))
		return nil
	})
	return out, err
}

func (s *Service) VerifyTextClearsign(ctx context.Context, signedText []byte) (*pgp.VerifyCleartextResult, error) {
	var res *pgp.VerifyCleartextResult
	err := s.withSensitiveSession(ctx, "Verify clearsigned text", func(_ *vault.Store, _ []byte, _ *vault.Snapshot, payload *vault.VaultPayload) error {
		kr, err := pgp.BuildTrustedPublicKeyRing(payload.Keys)
		if err != nil {
			return err
		}
		r, err := pgp.VerifyCleartext(signedText, kr)
		if err != nil {
			return err
		}
		res = r
		return nil
	})
	return res, err
}

func (s *Service) SignFileDetached(ctx context.Context, inputPath, sigOutputPath, keyQuery, subkeyQuery, keyPassphrase string, armored bool) (string, error) {
	if sigOutputPath == "" {
		if armored {
			sigOutputPath = inputPath + ".asc"
		} else {
			sigOutputPath = inputPath + ".sig"
		}
	}
	srcPath := inputPath
	inputSHA := ""
	keyHint := s.effectiveKeyHint(keyQuery)
	baseName := filepath.Base(inputPath)
	intent := formatOpIntent("Sign file", baseName, "", keyHint)
	prepareHighSec := func(store *vault.Store) (preparedHighSec, error) {
		snapPath, _, _, fullSHA, cleanup, err := s.snapshotForIntent(ctx, inputPath, maxIntentSnapshotBytes)
		if err != nil {
			s.auditSnapshotErrorWithStore(store, "pgp.sign_detached", intent, err)
			return preparedHighSec{}, err
		}
		srcPath = snapPath
		inputSHA = fullSHA
		return preparedHighSec{
			promptReason: formatOpIntent("Sign file", baseName, fullSHA, keyHint),
			verify:       []snapshotExpectation{{path: snapPath, sha256: fullSHA}},
			cleanup:      cleanup,
		}, nil
	}
	err := s.withSensitiveSessionPrepared(ctx, intent, prepareHighSec, func(store *vault.Store, _ []byte, snap *vault.Snapshot, payload *vault.VaultPayload, meta SessionMeta) error {
		_, priv, rec, err := pgp.SelectSigningKey(payload.Keys, resolveTargetSigningKey(payload, keyQuery), subkeyQuery, keyPassphrase, time.Now().UTC())
		if err != nil {
			return err
		}
		f, err := os.Open(srcPath)
		if err != nil {
			return err
		}
		sigBytes, signErr := pgp.SignDetached(f, priv, armored)
		_ = f.Close()
		if signErr != nil {
			s.auditLog(store, snap.State.Username, "pgp.sign_detached", "error", auditWithIntent(map[string]string{"error": signErr.Error()}, meta, inputSHA))
			return signErr
		}
		if _, err := fsutil.WriteFileAtomic(sigOutputPath, sigBytes, 0o644); err != nil {
			return err
		}
		s.auditLog(store, snap.State.Username, "pgp.sign_detached", "ok", auditWithIntent(map[string]string{"fingerprint": rec.Fingerprint}, meta, inputSHA))
		return nil
	})
	return sigOutputPath, err
}

func (s *Service) VerifyFileDetached(ctx context.Context, inputPath, sigPath string) (*pgp.VerifySignatureResult, error) {
	var res *pgp.VerifySignatureResult
	err := s.withSensitiveSession(ctx, "Verify detached file signature", func(_ *vault.Store, _ []byte, _ *vault.Snapshot, payload *vault.VaultPayload) error {
		kr, err := pgp.BuildTrustedPublicKeyRing(payload.Keys)
		if err != nil {
			return err
		}
		df, err := os.Open(inputPath)
		if err != nil {
			return err
		}
		defer func() { _ = df.Close() }()
		sf, err := os.Open(sigPath)
		if err != nil {
			return err
		}
		defer func() { _ = sf.Close() }()
		r, err := pgp.VerifyDetached(df, sf, kr)
		if err != nil {
			return err
		}
		res = r
		return nil
	})
	return res, err
}

// ---- Pure Go RPM Signing & Verification ----

func (s *Service) SignRPM(ctx context.Context, inputPath, outputPath, keyQuery, subkeyQuery, keyPassphrase string) (*rpm.SignResult, error) {
	return s.SignRPMWithOptions(ctx, inputPath, outputPath, keyQuery, subkeyQuery, keyPassphrase, rpm.SignOptions{})
}

func (s *Service) SignRPMWithOptions(ctx context.Context, inputPath, outputPath, keyQuery, subkeyQuery, keyPassphrase string, opts rpm.SignOptions) (*rpm.SignResult, error) {
	outPath := outputPath
	if outPath == "" {
		outPath = inputPath
	}
	srcPath := inputPath
	inputSHA := ""
	var snapMode os.FileMode
	keyHint := s.effectiveKeyHint(keyQuery)
	baseName := filepath.Base(inputPath)
	intent := formatOpIntent("Sign RPM", baseName, "", keyHint)
	prepareHighSec := func(store *vault.Store) (preparedHighSec, error) {
		snapPath, origMode, _, fullSHA, cleanup, err := s.snapshotForIntent(ctx, inputPath, maxIntentSnapshotBytes)
		if err != nil {
			s.auditSnapshotErrorWithStore(store, "rpm.sign", intent, err)
			return preparedHighSec{}, err
		}
		srcPath = snapPath
		snapMode = origMode
		inputSHA = fullSHA
		return preparedHighSec{
			promptReason: formatOpIntent("Sign RPM", baseName, fullSHA, keyHint),
			verify:       []snapshotExpectation{{path: snapPath, sha256: fullSHA}},
			cleanup:      cleanup,
		}, nil
	}
	var res *rpm.SignResult
	err := s.withSensitiveSessionPrepared(ctx, intent, prepareHighSec, func(store *vault.Store, _ []byte, snap *vault.Snapshot, payload *vault.VaultPayload, meta SessionMeta) error {
		ent, priv, rec, err := pgp.SelectSigningKey(payload.Keys, resolveTargetSigningKey(payload, keyQuery), subkeyQuery, keyPassphrase, time.Now().UTC())
		if err != nil {
			return err
		}
		if !opts.AllowV6Experimental && ((ent != nil && pgp.IsV6OrPostQuantumKey(ent.PrimaryKey)) || pgp.IsV6OrPostQuantumKey(&priv.PublicKey)) {
			err := pgp.ErrV6PackageSigningUnsupported
			s.auditLog(store, snap.State.Username, "rpm.sign", "error", auditWithIntent(map[string]string{"error": err.Error()}, meta, inputSHA))
			return err
		}
		signOpts := opts
		if snapMode != 0 && signOpts.OutputMode == 0 {
			signOpts.OutputMode = snapMode
		}
		r, err := rpm.SignFileWithOptions(ctx, srcPath, outPath, priv, signOpts)
		if err != nil {
			details := map[string]string{"error": err.Error()}
			if opts.AllowV6Experimental {
				details["experimental_v6"] = "true"
			}
			s.auditLog(store, snap.State.Username, "rpm.sign", "error", auditWithIntent(details, meta, inputSHA))
			return err
		}
		res = r
		details := map[string]string{
			"package":     r.Package.Name,
			"fingerprint": rec.Fingerprint,
			"tags":        r.HeaderSigTag + "+" + r.PayloadSigTag,
		}
		if opts.AllowV6Experimental {
			details["experimental_v6"] = "true"
		}
		s.auditLog(store, snap.State.Username, "rpm.sign", "ok", auditWithIntent(details, meta, inputSHA))
		return nil
	})
	return res, err
}

func (s *Service) VerifyRPM(ctx context.Context, path string) (*rpm.VerifyResult, error) {
	var res *rpm.VerifyResult
	err := s.withSensitiveSession(ctx, "Verify RPM package", func(_ *vault.Store, _ []byte, _ *vault.Snapshot, payload *vault.VaultPayload) error {
		kr, err := pgp.BuildTrustedPublicKeyRing(payload.Keys)
		if err != nil {
			return err
		}
		r, err := rpm.VerifyFile(ctx, path, kr)
		if err != nil {
			return err
		}
		res = r
		return nil
	})
	return res, err
}

func (s *Service) SignRepomd(ctx context.Context, repomdPath, outPath, keyQuery, subkeyQuery, keyPassphrase string) (string, error) {
	return s.SignRepomdWithOptions(ctx, repomdPath, outPath, keyQuery, subkeyQuery, keyPassphrase, rpm.SignOptions{})
}

func (s *Service) SignRepomdWithOptions(ctx context.Context, repomdPath, outPath, keyQuery, subkeyQuery, keyPassphrase string, opts rpm.SignOptions) (string, error) {
	sigOutPath := outPath
	if sigOutPath == "" {
		sigOutPath = repomdPath + ".asc"
	}
	srcPath := repomdPath
	inputSHA := ""
	keyHint := s.effectiveKeyHint(keyQuery)
	baseName := filepath.Base(repomdPath)
	intent := formatOpIntent("Sign repomd", baseName, "", keyHint)
	prepareHighSec := func(store *vault.Store) (preparedHighSec, error) {
		snapPath, _, _, fullSHA, cleanup, err := s.snapshotForIntent(ctx, repomdPath, maxIntentSnapshotBytes)
		if err != nil {
			s.auditSnapshotErrorWithStore(store, "rpm.sign_repomd", intent, err)
			return preparedHighSec{}, err
		}
		srcPath = snapPath
		inputSHA = fullSHA
		return preparedHighSec{
			promptReason: formatOpIntent("Sign repomd", baseName, fullSHA, keyHint),
			verify:       []snapshotExpectation{{path: snapPath, sha256: fullSHA}},
			cleanup:      cleanup,
		}, nil
	}
	var sigPath string
	err := s.withSensitiveSessionPrepared(ctx, intent, prepareHighSec, func(store *vault.Store, _ []byte, snap *vault.Snapshot, payload *vault.VaultPayload, meta SessionMeta) error {
		ent, priv, rec, err := pgp.SelectSigningKey(payload.Keys, resolveTargetSigningKey(payload, keyQuery), subkeyQuery, keyPassphrase, time.Now().UTC())
		if err != nil {
			return err
		}
		if !opts.AllowV6Experimental && ((ent != nil && pgp.IsV6OrPostQuantumKey(ent.PrimaryKey)) || pgp.IsV6OrPostQuantumKey(&priv.PublicKey)) {
			err := pgp.ErrV6PackageSigningUnsupported
			s.auditLog(store, snap.State.Username, "rpm.sign_repomd", "error", auditWithIntent(map[string]string{"error": err.Error()}, meta, inputSHA))
			return err
		}
		p, err := rpm.SignRepomdWithOptions(srcPath, sigOutPath, priv, opts)
		if err != nil {
			details := map[string]string{"error": err.Error()}
			if opts.AllowV6Experimental {
				details["experimental_v6"] = "true"
			}
			s.auditLog(store, snap.State.Username, "rpm.sign_repomd", "error", auditWithIntent(details, meta, inputSHA))
			return err
		}
		sigPath = p
		details := map[string]string{"fingerprint": rec.Fingerprint}
		if opts.AllowV6Experimental {
			details["experimental_v6"] = "true"
		}
		s.auditLog(store, snap.State.Username, "rpm.sign_repomd", "ok", auditWithIntent(details, meta, inputSHA))
		return nil
	})
	return sigPath, err
}

func (s *Service) VerifyRepomd(ctx context.Context, repomdPath, sigPath string) (*pgp.VerifySignatureResult, error) {
	var res *pgp.VerifySignatureResult
	err := s.withSensitiveSession(ctx, "Verify RPM repomd.xml.asc", func(_ *vault.Store, _ []byte, _ *vault.Snapshot, payload *vault.VaultPayload) error {
		kr, err := pgp.BuildTrustedPublicKeyRing(payload.Keys)
		if err != nil {
			return err
		}
		r, err := rpm.VerifyRepomd(repomdPath, sigPath, kr)
		if err != nil {
			return err
		}
		res = r
		return nil
	})
	return res, err
}

// ---- Pure Go DEB & APT Repository Signing & Verification ----

func (s *Service) InspectDeb(path string) (*apt.DebPackage, error) {
	return apt.InspectDeb(path)
}

type stagedInRepoDeb struct {
	rel        string
	stagedPath string
	sha256     string
	mode       os.FileMode
}

func discoverDebInputsForIntent(sources []string, repoRoot string) ([]string, error) {
	if len(sources) == 0 {
		sources = []string{repoRoot}
	}
	seen := make(map[string]bool)
	var out []string
	for _, src := range sources {
		info, err := os.Lstat(src)
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("refusing symlink APT input %q", src)
		}
		if !info.IsDir() {
			if !info.Mode().IsRegular() {
				return nil, fmt.Errorf("refusing non-regular APT input %q", src)
			}
			if !strings.HasSuffix(strings.ToLower(src), ".deb") {
				return nil, fmt.Errorf("%s is not a .deb file", src)
			}
			abs, err := filepath.Abs(src)
			if err != nil {
				return nil, err
			}
			if !seen[abs] {
				seen[abs] = true
				out = append(out, abs)
			}
			continue
		}
		err = filepath.WalkDir(src, func(p string, d fs.DirEntry, wErr error) error {
			if wErr != nil {
				return wErr
			}
			if !strings.HasSuffix(strings.ToLower(d.Name()), ".deb") {
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 {
				return fmt.Errorf("refusing symlink .deb file %q", p)
			}
			if d.IsDir() {
				return nil
			}
			if !d.Type().IsRegular() {
				return fmt.Errorf("refusing non-regular .deb file %q", p)
			}
			abs, err := filepath.Abs(p)
			if err != nil {
				return err
			}
			if !seen[abs] {
				seen[abs] = true
				out = append(out, abs)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(out)
	return out, nil
}

func copyFileAtomicWithMode(src, dst string, mode os.FileMode) error {
	if mode == 0 {
		mode = 0o644
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".apt-commit-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := io.Copy(tmp, in); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := platform.ReplaceFileAtomic(tmpName, dst); err != nil {
		return err
	}
	committed = true
	return nil
}

func rewriteAPTRepoPath(path, stageRoot, realRoot string) string {
	if path == "" {
		return ""
	}
	if path == stageRoot {
		return realRoot
	}
	rel, err := filepath.Rel(stageRoot, path)
	if err != nil || strings.HasPrefix(rel, "..") {
		return path
	}
	return filepath.Join(realRoot, rel)
}

func (s *Service) BuildAndSignAPTRepo(ctx context.Context, opts apt.BuildRepoOptions, keyQuery, subkeyQuery, keyPassphrase string) (*apt.BuildRepoResult, error) {
	dist := strings.TrimSpace(opts.Suite)
	if dist == "" {
		dist = strings.TrimSpace(opts.Codename)
	}
	target := filepath.Base(opts.RepoRoot)
	if dist != "" {
		target = target + " (" + dist + ")"
	}
	keyHint := s.effectiveKeyHint(keyQuery)
	intent := formatOpIntent("Build & sign APT repo", target, "", keyHint)

	var absRepoRoot string
	var stageRepoRoot string
	var stageDebPaths []string
	var inRepoDebs []stagedInRepoDeb
	var manifestSHA string

	prepareHighSec := func(store *vault.Store) (preparedHighSec, error) {
		if strings.TrimSpace(opts.RepoRoot) == "" {
			err := errors.New("repository root directory is required")
			s.auditSnapshotErrorWithStore(store, "apt.build_repo", intent, err)
			return preparedHighSec{}, err
		}
		absRoot, err := filepath.Abs(opts.RepoRoot)
		if err != nil {
			s.auditSnapshotErrorWithStore(store, "apt.build_repo", intent, err)
			return preparedHighSec{}, err
		}
		layout := opts.Layout
		if layout == "" {
			layout = apt.LayoutStandard
		}
		component := strings.TrimSpace(opts.Component)
		if layout == apt.LayoutStandard && component == "" {
			component = "main"
		}
		debPaths, err := discoverDebInputsForIntent(opts.DebSources, absRoot)
		if err != nil {
			s.auditSnapshotErrorWithStore(store, "apt.build_repo", intent, err)
			return preparedHighSec{}, err
		}
		if len(debPaths) == 0 {
			err := errors.New("no .deb packages found to index")
			s.auditSnapshotErrorWithStore(store, "apt.build_repo", intent, err)
			return preparedHighSec{}, err
		}

		stageDir, cleanup, err := s.mkIntentTempDir(ctx, "apt")
		if err != nil {
			s.auditSnapshotErrorWithStore(store, "apt.build_repo", intent, err)
			return preparedHighSec{}, err
		}
		tmpRepoRoot := filepath.Join(stageDir, "repo")
		if err := os.MkdirAll(tmpRepoRoot, 0o700); err != nil {
			cleanup()
			s.auditSnapshotErrorWithStore(store, "apt.build_repo", intent, err)
			return preparedHighSec{}, err
		}

		type manifestEntry struct {
			label  string
			sha256 string
		}
		entries := make([]manifestEntry, 0, len(debPaths))
		verifications := make([]snapshotExpectation, 0, len(debPaths))
		debSourcesStaged := make([]string, 0, len(debPaths))
		inRepo := make([]stagedInRepoDeb, 0, len(debPaths))

		for idx, srcPath := range debPaths {
			tmpSnap, origMode, _, fullSHA, tmpClean, err := snapshotRegularFileForIntent(ctx, stageDir, srcPath, maxIntentSnapshotBytes)
			if err != nil {
				cleanup()
				s.auditSnapshotErrorWithStore(store, "apt.build_repo", intent, err)
				return preparedHighSec{}, err
			}
			var stagedPath string
			var label string
			if fsutil.IsWithinDir(srcPath, absRoot) {
				rel, rErr := filepath.Rel(absRoot, srcPath)
				if rErr != nil {
					tmpClean()
					cleanup()
					s.auditSnapshotErrorWithStore(store, "apt.build_repo", intent, rErr)
					return preparedHighSec{}, rErr
				}
				stagedPath = filepath.Join(tmpRepoRoot, rel)
				label = filepath.ToSlash(rel)
				inRepo = append(inRepo, stagedInRepoDeb{
					rel:        rel,
					stagedPath: stagedPath,
					sha256:     fullSHA,
					mode:       origMode,
				})
			} else {
				if !opts.CopyDebsToPool {
					tmpClean()
					cleanup()
					err := fmt.Errorf("deb package %q is outside repo root %q (enable CopyDebsToPool or place packages inside repo root)", srcPath, absRoot)
					s.auditSnapshotErrorWithStore(store, "apt.build_repo", intent, err)
					return preparedHighSec{}, err
				}
				base := filepath.Base(srcPath)
				destDir := absRoot
				if layout == apt.LayoutStandard {
					destDir = filepath.Join(absRoot, "pool", component)
				}
				destPath := filepath.Join(destDir, base)
				if existingHash, _, statErr := fsutil.HashFileSHA256(destPath); statErr == nil && existingHash != fullSHA {
					tmpClean()
					cleanup()
					err := fmt.Errorf("refusing to overwrite existing conflicting .deb at %s", destPath)
					s.auditSnapshotErrorWithStore(store, "apt.build_repo", intent, err)
					return preparedHighSec{}, err
				}
				stagedPath = filepath.Join(stageDir, "ext", strconv.Itoa(idx), base)
				label = "ext/" + base
			}
			if err := os.MkdirAll(filepath.Dir(stagedPath), 0o700); err != nil {
				tmpClean()
				cleanup()
				s.auditSnapshotErrorWithStore(store, "apt.build_repo", intent, err)
				return preparedHighSec{}, err
			}
			if err := os.Rename(tmpSnap, stagedPath); err != nil {
				tmpClean()
				cleanup()
				s.auditSnapshotErrorWithStore(store, "apt.build_repo", intent, err)
				return preparedHighSec{}, err
			}
			debSourcesStaged = append(debSourcesStaged, stagedPath)
			entries = append(entries, manifestEntry{label: label, sha256: fullSHA})
			verifications = append(verifications, snapshotExpectation{path: stagedPath, sha256: fullSHA})
		}

		sort.Slice(entries, func(i, j int) bool {
			if entries[i].label != entries[j].label {
				return entries[i].label < entries[j].label
			}
			return entries[i].sha256 < entries[j].sha256
		})
		mh := sha256.New()
		for _, e := range entries {
			_, _ = fmt.Fprintf(mh, "%s\x00%s\n", e.label, e.sha256)
		}
		fullManifestSHA := hex.EncodeToString(mh.Sum(nil))

		absRepoRoot = absRoot
		stageRepoRoot = tmpRepoRoot
		stageDebPaths = debSourcesStaged
		inRepoDebs = inRepo
		manifestSHA = fullManifestSHA

		return preparedHighSec{
			promptReason: formatOpIntent("Build & sign APT repo", target, fullManifestSHA, keyHint),
			verify:       verifications,
			cleanup:      cleanup,
		}, nil
	}

	var res *apt.BuildRepoResult
	err := s.withSensitiveSessionPrepared(ctx, intent, prepareHighSec, func(store *vault.Store, _ []byte, snap *vault.Snapshot, payload *vault.VaultPayload, meta SessionMeta) error {
		ent, priv, rec, err := pgp.SelectSigningKey(payload.Keys, resolveTargetSigningKey(payload, keyQuery), subkeyQuery, keyPassphrase, time.Now().UTC())
		if err != nil {
			return err
		}
		if !opts.AllowV6Experimental && ((ent != nil && pgp.IsV6OrPostQuantumKey(ent.PrimaryKey)) || pgp.IsV6OrPostQuantumKey(&priv.PublicKey)) {
			err := pgp.ErrV6PackageSigningUnsupported
			s.auditLog(store, snap.State.Username, "apt.build_repo", "error", auditWithIntent(map[string]string{"error": err.Error()}, meta, manifestSHA))
			return err
		}
		buildOpts := opts
		if buildOpts.PubKeyArmorName != "" || buildOpts.PubKeyBinName != "" {
			cp := rec
			buildOpts.ExportPubKey = &cp
		}
		if stageRepoRoot != "" {
			buildOpts.RepoRoot = stageRepoRoot
			buildOpts.DebSources = stageDebPaths
		}
		r, err := apt.BuildAndSignRepo(buildOpts, priv)
		if err != nil {
			details := map[string]string{"error": err.Error()}
			if opts.AllowV6Experimental {
				details["experimental_v6"] = "true"
			}
			s.auditLog(store, snap.State.Username, "apt.build_repo", "error", auditWithIntent(details, meta, manifestSHA))
			return err
		}
		if stageRepoRoot != "" {
			if err := os.MkdirAll(absRepoRoot, 0o755); err != nil {
				return err
			}
			// Commit pool/root .deb copies (external .debs copied into stageRepoRoot).
			for _, pkg := range r.Packages {
				rel := filepath.FromSlash(pkg.Filename)
				srcDeb := filepath.Join(stageRepoRoot, rel)
				dstDeb := filepath.Join(absRepoRoot, rel)
				if existingHash, _, statErr := fsutil.HashFileSHA256(dstDeb); statErr == nil && existingHash == pkg.SHA256 {
					continue
				}
				mode := os.FileMode(0o644)
				for _, d := range inRepoDebs {
					if d.rel == rel {
						mode = d.mode
						break
					}
				}
				if err := copyFileAtomicWithMode(srcDeb, dstDeb, mode); err != nil {
					return err
				}
			}
			// Commit generated metadata, signatures, and optional exported pubkeys atomically.
			rewrittenGen := make([]string, 0, len(r.Generated))
			for _, gen := range r.Generated {
				dst := rewriteAPTRepoPath(gen, stageRepoRoot, absRepoRoot)
				if err := copyFileAtomicWithMode(gen, dst, 0o644); err != nil {
					return err
				}
				rewrittenGen = append(rewrittenGen, dst)
			}
			r.RepoRoot = absRepoRoot
			r.ReleasePath = rewriteAPTRepoPath(r.ReleasePath, stageRepoRoot, absRepoRoot)
			r.InReleasePath = rewriteAPTRepoPath(r.InReleasePath, stageRepoRoot, absRepoRoot)
			r.ReleaseGPG = rewriteAPTRepoPath(r.ReleaseGPG, stageRepoRoot, absRepoRoot)
			r.PubKeyAscPath = rewriteAPTRepoPath(r.PubKeyAscPath, stageRepoRoot, absRepoRoot)
			r.PubKeyGPGPath = rewriteAPTRepoPath(r.PubKeyGPGPath, stageRepoRoot, absRepoRoot)
			r.Generated = rewrittenGen
		}
		res = r
		details := map[string]string{
			"layout":      string(r.Layout),
			"packages":    fmt.Sprintf("%d", r.PackageCount),
			"fingerprint": rec.Fingerprint,
		}
		if opts.AllowV6Experimental {
			details["experimental_v6"] = "true"
		}
		s.auditLog(store, snap.State.Username, "apt.build_repo", "ok", auditWithIntent(details, meta, manifestSHA))
		return nil
	})
	return res, err
}

func (s *Service) VerifyAPTRepo(ctx context.Context, repoRoot, suite string, verifyDebs bool) (*apt.VerifyRepoResult, error) {
	var res *apt.VerifyRepoResult
	err := s.withSensitiveSession(ctx, "Verify APT repository", func(_ *vault.Store, _ []byte, _ *vault.Snapshot, payload *vault.VaultPayload) error {
		kr, err := pgp.BuildTrustedPublicKeyRing(payload.Keys)
		if err != nil {
			return err
		}
		r, err := apt.VerifyRepo(repoRoot, suite, kr, verifyDebs)
		if err != nil {
			return err
		}
		res = r
		return nil
	})
	return res, err
}

// ---- Helpers ----

// validateKeyImportNoSecretDowngrade rejects importing a record that would discard an existing
// primary private key or any existing non-dummy secret subkey of the same fingerprint.
func validateKeyImportNoSecretDowngrade(existing, incoming pgp.StoredKeyRecord) error {
	if !existing.HasSecret || !incoming.HasSecret {
		return nil
	}
	if !existing.PrimarySecretStripped && incoming.PrimarySecretStripped {
		return fmt.Errorf("refusing to overwrite full private key %s with a subkeys-only import (would discard primary private key)", existing.Fingerprint)
	}
	existingEnt, err := pgp.DecodeRecordPublic(existing)
	if err != nil {
		return err
	}
	incomingEnt, err := pgp.DecodeRecordPublic(incoming)
	if err != nil {
		return err
	}
	incomingSecrets := make(map[string]bool, len(incomingEnt.Subkeys))
	for _, sk := range incomingEnt.Subkeys {
		if sk.PrivateKey != nil && !sk.PrivateKey.Dummy() {
			incomingSecrets[strings.ToUpper(pgp.FingerprintHex(sk.PublicKey))] = true
		}
	}
	for _, sk := range existingEnt.Subkeys {
		if sk.PrivateKey != nil && !sk.PrivateKey.Dummy() {
			fpr := strings.ToUpper(pgp.FingerprintHex(sk.PublicKey))
			if !incomingSecrets[fpr] {
				return fmt.Errorf("refusing to overwrite secret key %s with an import missing existing secret subkey %s", existing.Fingerprint, fpr)
			}
		}
	}
	return nil
}

func upsertKeyRecord(list []pgp.StoredKeyRecord, rec pgp.StoredKeyRecord) []pgp.StoredKeyRecord {
	out := make([]pgp.StoredKeyRecord, len(list))
	copy(out, list)
	for i, existing := range out {
		if strings.EqualFold(existing.Fingerprint, rec.Fingerprint) {
			// Preserve existing secret material if importing public update only.
			if existing.HasSecret && !rec.HasSecret {
				return out
			}
			if rec.RevocationCert == "" && existing.RevocationCert != "" {
				rec.RevocationCert = existing.RevocationCert
			}
			out[i] = rec
			return out
		}
	}
	return append(out, rec)
}

func buildEncryptOpts(payload *vault.VaultPayload, req EncryptRequest) (pgp.EncryptOptions, error) {
	opts := pgp.EncryptOptions{
		SymmetricPassphrase: req.SymmetricPassphrase,
		Armor:               req.Armor,
		Compress:            req.Compress,
	}
	if len(req.Recipients) > 0 {
		recipients := make([]*openpgp.Entity, 0, len(req.Recipients))
		for _, q := range req.Recipients {
			rec, err := pgp.FindKeyRecord(payload.Keys, q, false)
			if err != nil {
				return opts, fmt.Errorf("recipient %q: %w", q, err)
			}
			if !rec.Trusted {
				return opts, fmt.Errorf("recipient key %s is not marked trusted; verify its full fingerprint and trust it first", rec.Fingerprint)
			}
			ent, err := pgp.DecodeRecordPublic(*rec)
			if err != nil {
				return opts, err
			}
			recipients = append(recipients, ent)
		}
		opts.Recipients = recipients
	}
	if len(opts.Recipients) == 0 && opts.SymmetricPassphrase != "" && strings.TrimSpace(req.SignerKey) != "" {
		return opts, errors.New("symmetric encryption cannot be combined with signing")
	}
	if strings.TrimSpace(req.SignerKey) != "" {
		ent, priv, _, err := pgp.SelectSigningKey(payload.Keys, req.SignerKey, "", req.SignerPassphrase, time.Now().UTC())
		if err != nil {
			return opts, err
		}
		opts.Signer = ent
		opts.SignerSubkey = priv
	}
	if len(opts.Recipients) == 0 && (opts.Signer != nil || opts.SignerSubkey != nil) {
		return opts, errors.New("symmetric encryption cannot be combined with signing")
	}
	if len(opts.Recipients) == 0 && opts.SymmetricPassphrase == "" {
		return opts, errors.New("specify at least one recipient key or a symmetric passphrase")
	}
	return opts, nil
}

func isKeyPassphraseError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "requires its independent passphrase") ||
		strings.Contains(msg, "invalid passphrase for key") ||
		strings.Contains(msg, "unlock private key") ||
		strings.Contains(msg, "private key is encrypted")
}

func wrapDecryptError(err, protectedKeyErr error) error {
	if err == nil || protectedKeyErr == nil {
		return err
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "matching decryption key or passphrase is unavailable") ||
		strings.Contains(msg, "no valid decryption key") {
		return fmt.Errorf("%w: %w", protectedKeyErr, err)
	}
	return err
}

func buildDecryptOpts(payload *vault.VaultPayload, keyPassphrase, symmetricPassphrase string) (opts pgp.DecryptOptions, protectedKeyErr error) {
	keyring := make(openpgp.EntityList, 0, len(payload.Keys))
	verifyRing := make(openpgp.EntityList, 0, len(payload.Keys))
	for _, rec := range payload.Keys {
		if rec.HasSecret {
			ent, err := pgp.DecodeRecord(rec, keyPassphrase)
			if err == nil {
				keyring = append(keyring, ent)
				if rec.Trusted {
					if pubEnt, pErr := pgp.DecodeRecordPublic(rec); pErr == nil {
						verifyRing = append(verifyRing, pubEnt)
					}
				}
				continue
			}
			if isKeyPassphraseError(err) && protectedKeyErr == nil {
				protectedKeyErr = err
			}
		}
		if rec.Trusted {
			if ent, err := pgp.DecodeRecordPublic(rec); err == nil {
				keyring = append(keyring, ent)
				verifyRing = append(verifyRing, ent)
			}
		}
	}
	return pgp.DecryptOptions{
		KeyRing:             keyring,
		VerifyKeyRing:       verifyRing,
		SymmetricPassphrase: symmetricPassphrase,
	}, protectedKeyErr
}
