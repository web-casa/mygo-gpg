# mygo-gpg

**Zero-external-binary, cross-platform OpenPGP Vault, Text/File/Directory Crypto Workbench, and RPM & DEB/APT Package Signer**, built with **Go 1.27** (`CGO_ENABLED=0`) and **MyGo Native GPU UI**.

- **Zero external CLI dependencies**: No `gpg`, `gpg-agent`, `rpmsign`, `dpkg-scanpackages`, or `apt-ftparchive` required at runtime.
- **Native GPU Desktop App + Dual-Mode CLI**: 1Password-style native vibrancy sidebar on macOS/Windows (clean fallback on Linux), bilingual `zh-CN` / `en-US` hot-switch, `⌘K`/`Ctrl+K` Command Palette, drag-and-drop file/folder/package workflows, concealed 30-second auto-clearing clipboard, and system tray + OS sleep/screen-lock auto-locking.
- **Strict Cryptographic Architecture**:
  - Multi-Vault immutable generation storage (`CURRENT` atomic pointer + Argon2id + AES-256-GCM with canonical AAD binding Vault policy & slots).
  - Mandatory TOTP 2FA + 80-bit Argon2id one-time recovery codes + Offline Root Recovery Key.
  - **High-Security Per-Operation Mode**: `rootKey` is **never cached in RAM**; every sensitive signing/decryption/policy change prompts a genuine hardware authenticator (`TrustTierHardware`).
  - Native hardware unlock drivers (`CGO_ENABLED=0`):
    - **macOS Touch ID** — Apple Secure Enclave P-256 ECIES + `LocalAuthentication` (`purego`, zero reuse duration, `TrustTierHardware`).
    - **Windows Hello (WebAuthn PRF)** & **Windows FIDO2** — `webauthn.dll` `hmac-secret` (`TrustTierHardware`), plus DPAPI convenience fallback (`TrustTierOSConvenience`).
    - **Linux FIDO2 / Passkey** — Pure Go CTAP2 `hmac-secret` over `/dev/hidraw*` (`TrustTierHardware`), plus Secret Service D-Bus (`TrustTierOSConvenience`).
  - **Pure Go RPM v4 Signing** (RSA `SIG_RSA+SIG_PGP`, Ed25519 `SIG_DSA+SIG_GPG`, `repomd.xml.asc`) and **Pure Go DEB/APT Repository Signing** (Standard `dists/` & Flat layouts, `InRelease` + `Release.gpg` + `repo.asc`/`repo.gpg`), cross-verified against real Debian `rpm`, `rpmsign`, `dpkg-deb`, `gpgv`, and `apt-get`.
  - **Single-File `.mygogpg` Backup/Restore** (3 modes) & **Safe Whitelist Migration from legacy `gpgtools` `.gpgvault`** (dropping untrusted `*.conf` files).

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
| `APPLE_CERTIFICATE_P12` | Signing | Base64-encoded `.p12` export of your `Developer ID Application` certificate (`base64 -i cert.p12 \| pbcopy`) |
| `APPLE_CERTIFICATE_PASSWORD` | Signing | Password used to protect the `.p12` file |
| `APPLE_SIGNING_IDENTITY` | Signing | Exact identity string, e.g. `Developer ID Application: Web Casa (XXXXXXXXXX)` |
| `APPLE_TEAM_ID` | Entitlements & Notarization | 10-character Apple Developer Team ID |
| `APPLE_PROVISION_PROFILE` | Touch ID Secure Enclave (recommended) | Base64-encoded Mac Developer ID `.provisionprofile` authorizing `keychain-access-groups` for `com.web-casa.mygo-gpg` |
| `APPLE_ID` | Notarization (optional) | Apple ID email for `xcrun notarytool` |
| `APPLE_APP_SPECIFIC_PASSWORD` | Notarization (optional) | App-specific password generated at appleid.apple.com |

If these secrets are not yet configured, `release.yml` automatically falls back to ad-hoc signing so preview builds still publish cleanly.

---

## CLI Overview

```bash
# Initialize vault & manage keys
mygo-gpg-cli init --user admin --generate-key --name "Release" --email "release@example.com"
mygo-gpg-cli key list
mygo-gpg-cli key rotate-subkey --role sign

# Text, file & directory crypto
mygo-gpg-cli encrypt --recipient <fpr> -i secret.txt -o secret.txt.gpg
mygo-gpg-cli decrypt --require-valid-sig -i archive.tar.gz.gpg -o ./out

# Pure Go RPM & DEB/APT signing
mygo-gpg-cli rpm sign pkg.rpm
mygo-gpg-cli rpm verify pkg.rpm
mygo-gpg-cli apt build-repo --layout standard --suite stable --component main --out ./apt-repo ./debs/*.deb
mygo-gpg-cli apt verify-repo --suite stable ./apt-repo

# Stateless CI mode (no vault / TOTP prompts; reads key & passphrase from files/env)
mygo-gpg-cli ci sign --key-file key.asc --passphrase-file pass.txt -o file.asc file.bin
```
