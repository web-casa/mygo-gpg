package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/web-casa/mygo-gpg/internal/apt"
	"github.com/web-casa/mygo-gpg/internal/fsutil"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/rpm"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

// ---- OpenPGP Key Management ----

func (s *Service) GenerateKey(ctx context.Context, opts pgp.GenerateOptions, setDefault bool) (*pgp.KeySummary, error) {
	var summary *pgp.KeySummary
	err := s.withSensitiveSession(ctx, "Generate OpenPGP keypair", func(store *vault.Store, rootKey []byte, snap *vault.Snapshot, _ *vault.VaultPayload) error {
		rec, sum, err := pgp.GenerateKey(opts)
		if err != nil {
			s.auditLog(store, snap.State.Username, "key.generate", "error", map[string]string{"error": err.Error()})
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
			s.auditLog(store, snap.State.Username, "key.generate", "error", map[string]string{"error": err.Error()})
			return err
		}
		summary = sum
		s.auditLog(store, snap.State.Username, "key.generate", "ok", map[string]string{
			"fingerprint": rec.Fingerprint,
			"preset":      string(opts.Preset),
		})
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
	var out []byte
	var fpr string
	err := s.withSensitiveSession(ctx, "Export private key", func(store *vault.Store, _ []byte, snap *vault.Snapshot, payload *vault.VaultPayload) error {
		rec, err := pgp.FindKeyRecord(payload.Keys, resolveTargetSigningKey(payload, keyQuery), true)
		if err != nil {
			return err
		}
		b, err := pgp.ExportPrivateKey(*rec, keyPassphrase, exportPassphrase, allowUnencryptedDangerous)
		if err != nil {
			s.auditLog(store, snap.State.Username, "key.export_private", "error", map[string]string{"fingerprint": rec.Fingerprint, "error": err.Error()})
			return err
		}
		out = b
		fpr = rec.Fingerprint
		s.auditLog(store, snap.State.Username, "key.export_private", "ok", map[string]string{"fingerprint": rec.Fingerprint})
		return nil
	})
	return out, fpr, err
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
	var fpr string
	err := s.withSensitiveSession(ctx, "Delete key from vault", func(store *vault.Store, rootKey []byte, snap *vault.Snapshot, _ *vault.VaultPayload) error {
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
		s.auditLog(store, snap.State.Username, "key.delete", "ok", map[string]string{"fingerprint": fpr})
		return nil
	})
	return fpr, err
}

func (s *Service) RotateSigningSubkey(ctx context.Context, keyQuery string, preset pgp.KeyPreset, lifetime time.Duration, keyPassphrase string) (*pgp.KeySummary, error) {
	var sum *pgp.KeySummary
	err := s.withSensitiveSession(ctx, "Rotate signing subkey", func(store *vault.Store, rootKey []byte, snap *vault.Snapshot, _ *vault.VaultPayload) error {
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
			s.auditLog(store, snap.State.Username, "key.rotate_signing_subkey", "error", map[string]string{"error": err.Error()})
			return err
		}
		s.auditLog(store, snap.State.Username, "key.rotate_signing_subkey", "ok", map[string]string{"fingerprint": sum.Fingerprint})
		return nil
	})
	return sum, err
}

func (s *Service) RotateEncryptionSubkey(ctx context.Context, keyQuery string, preset pgp.KeyPreset, lifetime time.Duration, keyPassphrase string) (*pgp.KeySummary, error) {
	var sum *pgp.KeySummary
	err := s.withSensitiveSession(ctx, "Rotate encryption subkey", func(store *vault.Store, rootKey []byte, snap *vault.Snapshot, _ *vault.VaultPayload) error {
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
			s.auditLog(store, snap.State.Username, "key.rotate_encryption_subkey", "error", map[string]string{"error": err.Error()})
			return err
		}
		s.auditLog(store, snap.State.Username, "key.rotate_encryption_subkey", "ok", map[string]string{"fingerprint": sum.Fingerprint})
		return nil
	})
	return sum, err
}

func (s *Service) RevokeSubkey(ctx context.Context, keyQuery, subkeyQuery, reason, description, keyPassphrase string) (*pgp.KeySummary, error) {
	var sum *pgp.KeySummary
	err := s.withSensitiveSession(ctx, "Revoke OpenPGP subkey", func(store *vault.Store, rootKey []byte, snap *vault.Snapshot, _ *vault.VaultPayload) error {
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
			s.auditLog(store, snap.State.Username, "key.revoke_subkey", "error", map[string]string{"error": err.Error()})
			return err
		}
		s.auditLog(store, snap.State.Username, "key.revoke_subkey", "ok", map[string]string{"fingerprint": sum.Fingerprint, "subkey": subkeyQuery})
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
	var out string
	err := s.withSensitiveSession(ctx, "Encrypt text message", func(store *vault.Store, _ []byte, snap *vault.Snapshot, payload *vault.VaultPayload) error {
		opts, err := buildEncryptOpts(payload, req)
		if err != nil {
			return err
		}
		ct, err := pgp.EncryptText(ctx, plaintext, opts)
		if err != nil {
			s.auditLog(store, snap.State.Username, "pgp.encrypt_text", "error", map[string]string{"error": err.Error()})
			return err
		}
		out = ct
		s.auditLog(store, snap.State.Username, "pgp.encrypt_text", "ok", map[string]string{"recipients": fmt.Sprintf("%d", len(opts.Recipients))})
		return nil
	})
	return out, err
}

func (s *Service) DecryptText(ctx context.Context, ciphertext []byte, keyPassphrase, symmetricPassphrase string) (string, *pgp.DecryptResult, error) {
	var plain string
	var res *pgp.DecryptResult
	err := s.withSensitiveSession(ctx, "Decrypt text message", func(store *vault.Store, _ []byte, snap *vault.Snapshot, payload *vault.VaultPayload) error {
		opts, protectedKeyErr := buildDecryptOpts(payload, keyPassphrase, symmetricPassphrase)
		p, r, err := pgp.DecryptText(ctx, ciphertext, opts)
		if err != nil {
			err = wrapDecryptError(err, protectedKeyErr)
			s.auditLog(store, snap.State.Username, "pgp.decrypt_text", "error", map[string]string{"error": err.Error()})
			return err
		}
		plain = p
		res = r
		s.auditLog(store, snap.State.Username, "pgp.decrypt_text", "ok", map[string]string{"signed": fmt.Sprintf("%t", r.IsSigned)})
		return nil
	})
	return plain, res, err
}

func (s *Service) EncryptFile(ctx context.Context, inputPath, outputPath string, req EncryptRequest, onProgress pgp.ProgressFunc) (int64, error) {
	var n int64
	err := s.withSensitiveSession(ctx, "Encrypt file", func(store *vault.Store, _ []byte, snap *vault.Snapshot, payload *vault.VaultPayload) error {
		opts, err := buildEncryptOpts(payload, req)
		if err != nil {
			return err
		}
		opts.OnProgress = onProgress
		written, err := pgp.EncryptFile(ctx, inputPath, outputPath, opts)
		if err != nil {
			s.auditLog(store, snap.State.Username, "pgp.encrypt_file", "error", map[string]string{"error": err.Error()})
			return err
		}
		n = written
		s.auditLog(store, snap.State.Username, "pgp.encrypt_file", "ok", map[string]string{"bytes": fmt.Sprintf("%d", written)})
		return nil
	})
	return n, err
}

func (s *Service) DecryptFile(ctx context.Context, inputPath, outputPath, keyPassphrase, symmetricPassphrase string, onProgress pgp.ProgressFunc) (*pgp.DecryptResult, error) {
	return s.DecryptFileWithOptions(ctx, inputPath, outputPath, keyPassphrase, symmetricPassphrase, false, onProgress)
}

func (s *Service) DecryptFileWithOptions(ctx context.Context, inputPath, outputPath, keyPassphrase, symmetricPassphrase string, requireValidSig bool, onProgress pgp.ProgressFunc) (*pgp.DecryptResult, error) {
	var res *pgp.DecryptResult
	err := s.withSensitiveSession(ctx, "Decrypt file", func(store *vault.Store, _ []byte, snap *vault.Snapshot, payload *vault.VaultPayload) error {
		opts, protectedKeyErr := buildDecryptOpts(payload, keyPassphrase, symmetricPassphrase)
		opts.RequireValidSignature = requireValidSig
		opts.OnProgress = onProgress
		r, err := pgp.DecryptFileSafe(ctx, inputPath, outputPath, opts)
		if err != nil {
			err = wrapDecryptError(err, protectedKeyErr)
			s.auditLog(store, snap.State.Username, "pgp.decrypt_file", "error", map[string]string{"error": err.Error()})
			return err
		}
		res = r
		s.auditLog(store, snap.State.Username, "pgp.decrypt_file", "ok", map[string]string{"bytes": fmt.Sprintf("%d", r.BytesWritten)})
		return nil
	})
	return res, err
}

func (s *Service) EncryptDirectory(ctx context.Context, srcDir, outputPath string, req EncryptRequest, onProgress pgp.ProgressFunc) (int64, error) {
	var n int64
	err := s.withSensitiveSession(ctx, "Encrypt directory archive", func(store *vault.Store, _ []byte, snap *vault.Snapshot, payload *vault.VaultPayload) error {
		opts, err := buildEncryptOpts(payload, req)
		if err != nil {
			return err
		}
		opts.OnProgress = onProgress
		written, err := pgp.EncryptDirectory(ctx, srcDir, outputPath, opts)
		if err != nil {
			s.auditLog(store, snap.State.Username, "pgp.encrypt_dir", "error", map[string]string{"error": err.Error()})
			return err
		}
		n = written
		s.auditLog(store, snap.State.Username, "pgp.encrypt_dir", "ok", map[string]string{"bytes": fmt.Sprintf("%d", written)})
		return nil
	})
	return n, err
}

func (s *Service) DecryptDirectory(ctx context.Context, inputPath, targetDir, keyPassphrase, symmetricPassphrase string, requireValidSig bool, onProgress pgp.ProgressFunc) (*pgp.DecryptResult, error) {
	var res *pgp.DecryptResult
	err := s.withSensitiveSession(ctx, "Decrypt and extract directory archive", func(store *vault.Store, _ []byte, snap *vault.Snapshot, payload *vault.VaultPayload) error {
		opts, protectedKeyErr := buildDecryptOpts(payload, keyPassphrase, symmetricPassphrase)
		opts.RequireValidSignature = requireValidSig
		opts.OnProgress = onProgress
		r, err := pgp.DecryptDirectorySafe(ctx, inputPath, targetDir, opts, requireValidSig)
		if err != nil {
			err = wrapDecryptError(err, protectedKeyErr)
			s.auditLog(store, snap.State.Username, "pgp.decrypt_dir", "error", map[string]string{"error": err.Error()})
			return err
		}
		res = r
		s.auditLog(store, snap.State.Username, "pgp.decrypt_dir", "ok", map[string]string{"bytes": fmt.Sprintf("%d", r.BytesWritten)})
		return nil
	})
	return res, err
}

func (s *Service) SignTextClearsign(ctx context.Context, text, keyQuery, subkeyQuery, keyPassphrase string) (string, error) {
	var out string
	err := s.withSensitiveSession(ctx, "Clearsign text message", func(store *vault.Store, _ []byte, snap *vault.Snapshot, payload *vault.VaultPayload) error {
		_, priv, rec, err := pgp.SelectSigningKey(payload.Keys, resolveTargetSigningKey(payload, keyQuery), subkeyQuery, keyPassphrase, time.Now().UTC())
		if err != nil {
			return err
		}
		signed, err := pgp.SignCleartext([]byte(text), priv)
		if err != nil {
			s.auditLog(store, snap.State.Username, "pgp.clearsign", "error", map[string]string{"error": err.Error()})
			return err
		}
		out = string(signed)
		s.auditLog(store, snap.State.Username, "pgp.clearsign", "ok", map[string]string{"fingerprint": rec.Fingerprint})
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
	err := s.withSensitiveSession(ctx, "Create detached file signature", func(store *vault.Store, _ []byte, snap *vault.Snapshot, payload *vault.VaultPayload) error {
		_, priv, rec, err := pgp.SelectSigningKey(payload.Keys, resolveTargetSigningKey(payload, keyQuery), subkeyQuery, keyPassphrase, time.Now().UTC())
		if err != nil {
			return err
		}
		f, err := os.Open(inputPath)
		if err != nil {
			return err
		}
		sigBytes, signErr := pgp.SignDetached(f, priv, armored)
		_ = f.Close()
		if signErr != nil {
			s.auditLog(store, snap.State.Username, "pgp.sign_detached", "error", map[string]string{"error": signErr.Error()})
			return signErr
		}
		if _, err := fsutil.WriteFileAtomic(sigOutputPath, sigBytes, 0o644); err != nil {
			return err
		}
		s.auditLog(store, snap.State.Username, "pgp.sign_detached", "ok", map[string]string{"fingerprint": rec.Fingerprint})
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
	var res *rpm.SignResult
	err := s.withSensitiveSession(ctx, "Sign RPM package", func(store *vault.Store, _ []byte, snap *vault.Snapshot, payload *vault.VaultPayload) error {
		_, priv, rec, err := pgp.SelectSigningKey(payload.Keys, resolveTargetSigningKey(payload, keyQuery), subkeyQuery, keyPassphrase, time.Now().UTC())
		if err != nil {
			return err
		}
		r, err := rpm.SignFile(ctx, inputPath, outputPath, priv)
		if err != nil {
			s.auditLog(store, snap.State.Username, "rpm.sign", "error", map[string]string{"error": err.Error()})
			return err
		}
		res = r
		s.auditLog(store, snap.State.Username, "rpm.sign", "ok", map[string]string{
			"package":     r.Package.Name,
			"fingerprint": rec.Fingerprint,
			"tags":        r.HeaderSigTag + "+" + r.PayloadSigTag,
		})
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
	var sigPath string
	err := s.withSensitiveSession(ctx, "Sign RPM repomd.xml", func(store *vault.Store, _ []byte, snap *vault.Snapshot, payload *vault.VaultPayload) error {
		_, priv, rec, err := pgp.SelectSigningKey(payload.Keys, resolveTargetSigningKey(payload, keyQuery), subkeyQuery, keyPassphrase, time.Now().UTC())
		if err != nil {
			return err
		}
		p, err := rpm.SignRepomd(repomdPath, outPath, priv)
		if err != nil {
			s.auditLog(store, snap.State.Username, "rpm.sign_repomd", "error", map[string]string{"error": err.Error()})
			return err
		}
		sigPath = p
		s.auditLog(store, snap.State.Username, "rpm.sign_repomd", "ok", map[string]string{"fingerprint": rec.Fingerprint})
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

func (s *Service) BuildAndSignAPTRepo(ctx context.Context, opts apt.BuildRepoOptions, keyQuery, subkeyQuery, keyPassphrase string) (*apt.BuildRepoResult, error) {
	var res *apt.BuildRepoResult
	err := s.withSensitiveSession(ctx, "Build and sign APT repository", func(store *vault.Store, _ []byte, snap *vault.Snapshot, payload *vault.VaultPayload) error {
		_, priv, rec, err := pgp.SelectSigningKey(payload.Keys, resolveTargetSigningKey(payload, keyQuery), subkeyQuery, keyPassphrase, time.Now().UTC())
		if err != nil {
			return err
		}
		if opts.PubKeyArmorName != "" || opts.PubKeyBinName != "" {
			cp := rec
			opts.ExportPubKey = &cp
		}
		r, err := apt.BuildAndSignRepo(opts, priv)
		if err != nil {
			s.auditLog(store, snap.State.Username, "apt.build_repo", "error", map[string]string{"error": err.Error()})
			return err
		}
		res = r
		s.auditLog(store, snap.State.Username, "apt.build_repo", "ok", map[string]string{
			"layout":      string(r.Layout),
			"packages":    fmt.Sprintf("%d", r.PackageCount),
			"fingerprint": rec.Fingerprint,
		})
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
				return opts, fmt.Errorf("recipient key %s is not marked trusted; verify its 40-char fingerprint and trust it first", rec.Fingerprint)
			}
			ent, err := pgp.DecodeRecordPublic(*rec)
			if err != nil {
				return opts, err
			}
			recipients = append(recipients, ent)
		}
		opts.Recipients = recipients
	}
	if strings.TrimSpace(req.SignerKey) != "" {
		ent, priv, _, err := pgp.SelectSigningKey(payload.Keys, req.SignerKey, "", req.SignerPassphrase, time.Now().UTC())
		if err != nil {
			return opts, err
		}
		opts.Signer = ent
		opts.SignerSubkey = priv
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
