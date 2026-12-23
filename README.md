# mygo-gpg

**Zero-external-binary, cross-platform OpenPGP Vault, Text/File/Directory Crypto Workbench, and RPM & DEB/APT Package Signer**, built with **Go 1.27** (`CGO_ENABLED=0`) and **MyGo Native GPU UI**.

- **Zero external CLI dependencies**: No `gpg`, `gpg-agent`, `rpmsign`, `dpkg-scanpackages`, or `apt-ftparchive` required at runtime.
- **Native GPU Desktop App + Dual-Mode CLI**: 1Password-style native vibrancy sidebar on macOS/Windows (clean fallback on Linux), bilingual `zh-CN` / `en-US` hot-switch, `⌘K`/`Ctrl+K` Command Palette, drag-and-drop file/folder/package workflows, concealed 30-second auto-clearing clipboard, and system tray + OS sleep/screen-lock auto-locking.
- **Post-Quantum OpenPGP v6 (RFC 9580 / RFC 9980)**:
  - `pqc-hybrid` — OpenPGP v6 (`ML-DSA-65 + Ed25519` signing, `ML-KEM-768 + X25519` encryption, NIST Level 3, SHA-256), `SEIPDv2 AES-256-OCB`, Argon2id + AEAD private key protection, and RFC 9580 §6.1 CRC-free v6 ASCII armor.
  - `pqc-high` — OpenPGP v6 (`ML-DSA-87 + Ed448` signing, `ML-KEM-1024 + X448` encryption, NIST Level 5, SHA-512), `SEIPDv2 AES-256-OCB`, Argon2id + AEAD private key protection, and CRC-free v6 armor.
  - Classical OpenPGP v4 presets (`ed25519`, `rsa3072`, `rsa4096`) are retained for universal `rpm 4.x`, `apt`, and `gpgv` interoperability.
  - **Anti-downgrade encryption guard**: mixing post-quantum (`ML-KEM`) and classical or non-`SEIPDv2` recipients in a single ciphertext is rejected fail-closed.
  - **RPM/APT v6 ecosystem safety guard**: v6/PQC keys are rejected by default for RPM, `repomd.xml`, and APT repository signing so existing `rpm`/`apt`/`gpgv` verifiers are never accidentally broken; pass `--allow-v6-experimental` explicitly on CLI signing commands (`rpm sign`, `rpm sign-repomd`, `apt build-repo`, and their `ci` counterparts) to opt in. For RPM v6 packages with a strong `PAYLOADDIGEST`, signing writes `RPMSIGTAG_OPENPGP` (tag 278).
- **Strict Cryptographic Architecture & AI-Era Local Security**:
  - Multi-Vault immutable generation storage (`CURRENT` atomic pointer + Argon2id + XChaCha20-Poly1305 with canonical `policy-v4` AAD binding Vault policy, slots, `HighWaterRequired`, `PrevHighWaterSHA256`, and `IndexDigest`).
  - Persistent TOTP anti-replay tracking in `totp_replay.json` (`0600`, storing only SHA-256 digests under `vault.lock`), mandatory TOTP 2FA, 80-bit Argon2id one-time recovery codes, and Offline Root Recovery Key.
  - Strict restricted-secret-file validation: rejects symlinks, reparse points, and directories, enforcing `0600` on Unix and owner + allowlisted SID/ACE DACL checks on live Windows handles (`GetSecurityInfo`).
  - *Anti-rollback threat-model boundary*: `policy-v4` AEAD-authenticated high-water state, `commit_seq`, `IndexDigest`, and `highwater.json` checks detect corruption, torn writes, deleted high-water files, and partial file rollbacks on the local filesystem. An attacker with full offline write access able to restore an older intact whole-directory snapshot (replacing `CURRENT`, generations, and `highwater.json` together) remains outside the local-filesystem anti-rollback boundary.
  - **High-Security Per-Operation Mode**: `rootKey` is **never cached in RAM**; every sensitive signing, decryption, or policy change prompts a genuine hardware authenticator (`TrustTierHardware`), snapshots regular input files once into a `0600` file inside the vault-private `0700` `.tmp-intent` directory (rejecting symlinks/reparse points/non-regular files) to bind the full 64-char SHA-256 digest and eliminate hash-vs-sign TOCTOU, generates sanitized intent summaries, and records honest display capability in the audit log (`os_biometric_dialog` on macOS Touch ID where `DisplaysPromptReason=true`, `app_ui_only` for the desktop UI, `cli_stderr` for the CLI, or `none` when no observer channel is attached).
  - **Non-Interactive Fail-Fast Mode**: Global `--non-interactive` flag and `MYGO_GPG_NON_INTERACTIVE=1` env var (`--non-interactive=false` overrides the env var) fail immediately on interactive prompts, confirmations, hardware unlock, and FIDO2 PIN requests so CI pipelines and AI agents never hang.
  - Native hardware unlock drivers (`CGO_ENABLED=0`):
    - **macOS Touch ID** — Apple Secure Enclave P-256 ECIES + `LocalAuthentication` (`purego`, zero reuse duration, `TrustTierHardware`, displays prompt reason).
    - **Windows Hello (WebAuthn PRF)** & **Windows FIDO2** — `webauthn.dll` `hmac-secret` (`TrustTierHardware`), plus DPAPI convenience fallback (`TrustTierOSConvenience`).
    - **Linux FIDO2 / Passkey** — Pure Go CTAP2 `hmac-secret` over `/dev/hidraw*` (`TrustTierHardware`), plus Secret Service D-Bus (`TrustTierOSConvenience`).
  - **Pure Go RPM v4 & RPM v6 Signing** (RPM v4 RSA `SIG_RSA+SIG_PGP`, Ed25519 `SIG_DSA+SIG_GPG`; RPM v6 `RPMSIGTAG_OPENPGP` tag 278, SHA3-256/SHA-512/SHA-256; plus `repomd.xml.asc`) and **Pure Go DEB/APT Repository Signing** (Standard `dists/` & Flat layouts, `InRelease` + `Release.gpg` + `repo.asc`/`repo.gpg`), cross-verified against real Debian `rpm`, `rpmsign`, `dpkg-deb`, `gpgv`, and `apt-get`.
  - **Least-Privilege GitHub Secrets / CI Export (`--subkeys-only`)**: Export signing subkey(s) with an offline GNU Dummy Primary Key stub (`S2K mode 101`, compatible with both `mygo-gpg-cli ci` and GnuPG `sec#` / `ssb` workflows across OpenPGP v4 and v6/PQC), auto-generated 32-character high-entropy passphrase, **raw ASCII Armor (`armor`, default — no Base64) or single-line Base64 (`base64`)** selectable on both the Desktop UI (with instant Step-2 toggle and `.asc` 0600 export without re-prompting Touch ID) and CLI (`--encoding armor|base64`), SHA-pinned Node 24 GitHub Actions YAML templates, `gh secret set` safe stdin upload scripts, and direct zero-temp-file `MYGO_GPG_CI_KEY` / `MYGO_GPG_CI_KEY_B64` consumption in headless CI mode.
  - **Single-File `.mygogpg` (`Envelope v2`) Backup/Restore & Flexible Any-1-of-4 Recovery**:
    - **Local Vault Any-1-of-4 Recovery**: Recover or reset credentials using any enrolled `TrustTierHardware` Passkey (Touch ID / Windows Hello PRF / FIDO2 — passwordless Master Password reset with automatic `KeyEpoch++` rotation or TOTP-only reset preserving existing credentials), `Master Password + One-Time Recovery Code` (instant TOTP reset; gated by live hardware when `HighSecurityPerOp` is active), `Master Password + TOTP`, or the 256-bit `Offline Recovery Key`. Governed by an AEAD-authenticated (`policy-v5`) **"Allow Hardware Passkey Emergency Recovery"** toggle (enabled by default; hardware convenience tiers like DPAPI/Secret Service are strictly excluded).
    - **Simplified Backup Export & 4-Mode Restore**: Export `.mygogpg` backups (`Envelope v2`) by authenticating with any one method (Hardware Passkey, `Master Password + TOTP/Recovery Code`, or `Offline Recovery Key`) — automatically embedding password, offline-recovery, and `TrustTierHardware` Passkey recovery slots (same-machine Touch ID/Windows Hello, cross-machine FIDO2; 100% backward-compatible with `v1` backups). Includes read-only `backup inspect` metadata preview & safe whitelist migration from legacy `gpgtools` `.gpgvault` (dropping untrusted `*.conf` files).

---

## Quick Start

### Build from Source (`CGO_ENABLED=0`, Go 1.27+)

```bash
# Desktop GUI
CGO_ENABLED=0 go build -tags mygo_noinspector -o mygo-gpg ./cmd/mygo-gpg

# Dual-mode CLI (Interactive Vault + Stateless CI Signer)
CGO_ENABLED=0 go build -o mygo-gpg-cli ./cmd/mygo-gpg-cli
```

### Run Tests

```bash
go test -race -count=1 ./...
```

---

## Verify Release Artifacts (SHA-256 + SLSA Provenance)

Every GitHub Release publishes `SHA256SUMS.txt` and SLSA Build Provenance attestations generated via `actions/attest-build-provenance`. All GitHub Actions workflows in this repository (`ci.yml`, `release.yml`, `deep-qa.yml`) run on native Node 24 actions pinned to immutable 40-character commit SHAs.

```bash
# 1. Verify SHA-256 checksums for downloaded release assets
sha256sum -c SHA256SUMS.txt --ignore-missing

# 2. Verify SLSA Build Provenance attestation (requires GitHub CLI)
gh attestation verify mygo-gpg-<tag>-linux-amd64.tar.gz -R web-casa/mygo-gpg
gh attestation verify mygo-gpg-<tag>-darwin-universal.dmg -R web-casa/mygo-gpg
gh attestation verify mygo-gpg-<tag>-windows-amd64.zip -R web-casa/mygo-gpg
```

---

## macOS Signing & Touch ID (Secure Enclave) Setup

Apple's Secure Enclave (`kSecAttrTokenIDSecureEnclave`) and Data Protection Keychain (`kSecUseDataProtectionKeychain`) require the macOS binary to be signed with an **Apple Development** or **Developer ID Application** certificate and the `keychain-access-groups` entitlement.

### 1. Local Signing on Your Mac

```bash
# Single-arch (fast local dev/test)
./scripts/sign-macos-local.sh

# Universal binary (Apple Silicon + Intel) with explicit certificate
ARCH=universal \
  CODESIGN_IDENTITY="Developer ID Application: Your Org (TEAMID1234)" \
  APPLE_TEAM_ID="TEAMID1234" \
  ./scripts/sign-macos-local.sh

open dist/mygo-gpg.app
```

### 2. GitHub Actions Automated Signing & Notarization (`web-casa`)

Configure the following repository **Actions Secrets** in `web-casa/mygo-gpg` so `.github/workflows/release.yml` signs & notarizes macOS Universal `.dmg` builds automatically on every `v*` tag:

| Secret Name | Required For | Description |
| :--- | :--- | :--- |
| `MACOS_CERTIFICATE_P12_BASE64` (preferred) or `APPLE_CERTIFICATE_P12` | Signing | Base64-encoded `.p12` export of your `Developer ID Application` certificate (`base64 -i cert.p12 \| pbcopy`) |
| `MACOS_CERTIFICATE_PASSWORD` (preferred) or `APPLE_CERTIFICATE_PASSWORD` | Signing | Password used to protect the `.p12` file |
| `APPLE_SIGNING_IDENTITY` | Optional | Exact identity string, e.g. `Developer ID Application: Web Casa (XXXXXXXXXX)`; auto-detected from the `.p12` when omitted |
| `APPLE_TEAM_ID` | Entitlements & Notarization | 10-character Apple Developer Team ID |
| `MACOS_PROVISION_PROFILE_BASE64` (preferred) or `APPLE_PROVISION_PROFILE` | Touch ID Secure Enclave (recommended) | Base64-encoded Mac Developer ID `.provisionprofile` authorizing `keychain-access-groups` for `com.web-casa.mygo-gpg` |
| `APPLE_ID` | Notarization (optional) | Apple ID email for `xcrun notarytool` |
| `APPLE_APP_SPECIFIC_PASSWORD` | Notarization (optional) | App-specific password generated at appleid.apple.com |

If these secrets are not yet configured, `release.yml` automatically falls back to ad-hoc signing so preview builds still publish cleanly.

---

## CLI Overview

```bash
# Manage multiple Vault profiles (create, rename, switch default, delete with password / hardware / corrupt cleanup)
mygo-gpg-cli profile list
mygo-gpg-cli profile create "Work Release" --default
mygo-gpg-cli profile rename "Work Release" "Prod Signing"
mygo-gpg-cli profile delete "Prod Signing" --yes --hardware
mygo-gpg-cli profile delete "Broken Vault" --yes --force-corrupt

# Initialize vault & manage keys (v4 and v6/PQC)
mygo-gpg-cli vault init --username admin
mygo-gpg-cli key generate --name "Release" --email "release@example.com" --preset ed25519
mygo-gpg-cli key generate --name "PQC Archive" --email "pqc@example.com" --preset pqc-hybrid
mygo-gpg-cli key list
mygo-gpg-cli key rotate-subkey <fpr> --role sign
# Auto-infers --preset for both v4 and v6/PQC keys (or pass --preset explicitly)

# File & directory crypto
mygo-gpg-cli pgp encrypt -r <fpr> -o secret.txt.gpg secret.txt
mygo-gpg-cli pgp decrypt --require-valid-sig -o secret.txt secret.txt.gpg
mygo-gpg-cli pgp decrypt-dir --require-valid-sig -o ./out archive.tar.gz.gpg

# Pure Go RPM & DEB/APT signing
mygo-gpg-cli rpm sign pkg.rpm
mygo-gpg-cli rpm sign --allow-v6-experimental pkg.rpm
mygo-gpg-cli rpm verify pkg.rpm
mygo-gpg-cli apt build-repo --layout standard --suite stable --component main --deb ./debs ./apt-repo
mygo-gpg-cli apt verify-repo --suite stable ./apt-repo

# Encrypted Vault backup, inspect, restore & flexible recovery (Any-1-of-4)
mygo-gpg-cli vault recover --mode hardware --totp-only
mygo-gpg-cli vault recover --mode hardware --reset-totp
mygo-gpg-cli vault recover --mode password
mygo-gpg-cli vault settings --allow-hardware-recovery=true
mygo-gpg-cli backup export --auth hardware vault.mygogpg
mygo-gpg-cli backup export --auth password vault.mygogpg
mygo-gpg-cli backup inspect vault.mygogpg
mygo-gpg-cli backup restore --mode hardware --force vault.mygogpg

# Export least-privilege signing subkey only (strips offline primary secret key via GNU dummy S2K)
mygo-gpg-cli key export-priv <fpr> --subkeys-only -o ci-subkey.asc
mygo-gpg-cli key export-priv <fpr> --subkeys-only --base64 -o ci-subkey.b64

# Generate GitHub Actions Secrets bundle (0600 .env + SHA-pinned workflow YAML + gh secret set script)
# Default: raw multi-line ASCII Armor (no Base64, MYGO_GPG_CI_KEY / GPG_PRIVATE_KEY)
mygo-gpg-cli key export-github <fpr> --template rpm-sign -o mygo-gpg-ci.env
mygo-gpg-cli key export-github <fpr> --template file-sign --format yaml -o workflow.yml --secrets-out mygo-gpg-ci.env
# Optional: single-line Base64 encoding (MYGO_GPG_CI_KEY_B64 / GPG_PRIVATE_KEY_B64; also inferred by legacy --delivery env-b64)
mygo-gpg-cli key export-github <fpr> --template rpm-sign --encoding base64 -o mygo-gpg-ci.env

# Stateless CI mode (no vault / TOTP prompts; key precedence: --key-file > MYGO_GPG_CI_KEY_FILE > MYGO_GPG_CI_KEY > MYGO_GPG_CI_KEY_B64)
mygo-gpg-cli ci sign --key-file key.asc --passphrase-file pass.txt --armor -o file.asc file.bin
MYGO_GPG_CI_KEY="$(cat ci-subkey.asc)" MYGO_GPG_CI_PASSPHRASE=... mygo-gpg-cli --non-interactive ci rpm-sign -o pkg-signed.rpm pkg.rpm
MYGO_GPG_CI_KEY_B64=... MYGO_GPG_CI_PASSPHRASE=... mygo-gpg-cli --non-interactive ci apt-build --suite stable --component main ./apt-repo
# Non-interactive JSON decrypt; supplying --pubkey fails closed unless --allow-unverified-sig is set
mygo-gpg-cli --non-interactive --json ci decrypt --key-file key.asc --pubkey signer.asc -o out.bin payload.gpg
```

Commands that unlock a private key with an optional independent passphrase accept `--key-passphrase-file <0600-path>` or `--key-passphrase` (interactive prompt; raw secret CLI flags are forbidden). When neither flag is supplied on a TTY (and `--non-interactive` / `MYGO_GPG_NON_INTERACTIVE=1` is not active) and a locked key is encountered, the CLI prompts once interactively.
