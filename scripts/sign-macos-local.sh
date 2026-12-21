#!/usr/bin/env bash
set -euo pipefail

# Build and codesign mygo-gpg.app and mygo-gpg-cli locally on macOS.
# Usage:
#   ./scripts/sign-macos-local.sh
#   ARCH=universal \
#     CODESIGN_IDENTITY="Developer ID Application: Web Casa (XXXXXXXXXX)" \
#     APPLE_TEAM_ID="XXXXXXXXXX" \
#     PROVISION_PROFILE_PATH="$HOME/Downloads/mygo_gpg_mac.provisionprofile" \
#     ./scripts/sign-macos-local.sh

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${DIST_DIR:-$ROOT_DIR/dist}"
APP_BUNDLE="$DIST_DIR/mygo-gpg.app"
ARCH="${ARCH:-host}" # host | universal
VERSION="${VERSION:-$(git -C "$ROOT_DIR" describe --tags --always --dirty 2>/dev/null || echo dev)}"
COMMIT="${COMMIT:-$(git -C "$ROOT_DIR" rev-parse --short HEAD 2>/dev/null || echo unknown)}"
BUILD_DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
LDFLAGS="-s -w -X github.com/web-casa/mygo-gpg/internal/buildinfo.Version=${VERSION} -X github.com/web-casa/mygo-gpg/internal/buildinfo.Commit=${COMMIT} -X github.com/web-casa/mygo-gpg/internal/buildinfo.BuildDate=${BUILD_DATE}"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "ERROR: scripts/sign-macos-local.sh must be run on macOS." >&2
  exit 1
fi

CLEAN_VERSION="${VERSION#v}"
if [[ ! "$CLEAN_VERSION" =~ ^[0-9A-Za-z._+-]+$ ]]; then
  echo "ERROR: Invalid VERSION string '${VERSION}'." >&2
  exit 1
fi

mkdir -p "$DIST_DIR"
rm -rf "$APP_BUNDLE"
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources"

echo "==> Building mygo-gpg (ARCH=${ARCH}, VERSION=${VERSION}, CGO_ENABLED=0)..."
if [[ "$ARCH" == "universal" ]]; then
  CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -tags mygo_noinspector -ldflags "$LDFLAGS" -o "$DIST_DIR/mygo-gpg-arm64" "$ROOT_DIR/cmd/mygo-gpg"
  CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -tags mygo_noinspector -ldflags "$LDFLAGS" -o "$DIST_DIR/mygo-gpg-amd64" "$ROOT_DIR/cmd/mygo-gpg"
  lipo -create -output "$APP_BUNDLE/Contents/MacOS/mygo-gpg" "$DIST_DIR/mygo-gpg-arm64" "$DIST_DIR/mygo-gpg-amd64"
  rm -f "$DIST_DIR/mygo-gpg-arm64" "$DIST_DIR/mygo-gpg-amd64"

  CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags "$LDFLAGS" -o "$DIST_DIR/mygo-gpg-cli-arm64" "$ROOT_DIR/cmd/mygo-gpg-cli"
  CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags "$LDFLAGS" -o "$DIST_DIR/mygo-gpg-cli-amd64" "$ROOT_DIR/cmd/mygo-gpg-cli"
  lipo -create -output "$DIST_DIR/mygo-gpg-cli" "$DIST_DIR/mygo-gpg-cli-arm64" "$DIST_DIR/mygo-gpg-cli-amd64"
  rm -f "$DIST_DIR/mygo-gpg-cli-arm64" "$DIST_DIR/mygo-gpg-cli-amd64"
else
  HOST_GOARCH="$(go env GOARCH)"
  CGO_ENABLED=0 GOOS=darwin GOARCH="$HOST_GOARCH" go build -trimpath -tags mygo_noinspector -ldflags "$LDFLAGS" -o "$APP_BUNDLE/Contents/MacOS/mygo-gpg" "$ROOT_DIR/cmd/mygo-gpg"
  CGO_ENABLED=0 GOOS=darwin GOARCH="$HOST_GOARCH" go build -trimpath -ldflags "$LDFLAGS" -o "$DIST_DIR/mygo-gpg-cli" "$ROOT_DIR/cmd/mygo-gpg-cli"
fi

sed "s/__VERSION__/${CLEAN_VERSION}/g" "$ROOT_DIR/packaging/macos/Info.plist" > "$APP_BUNDLE/Contents/Info.plist"
cp "$ROOT_DIR/packaging/macos/AppIcon.icns" "$APP_BUNDLE/Contents/Resources/AppIcon.icns"

# Auto-detect Developer ID Application or Apple Development identity if not explicitly set.
if [[ -z "${CODESIGN_IDENTITY:-}" ]]; then
  CODESIGN_IDENTITY="$(security find-identity -v -p codesigning | awk -F'"' '/Developer ID Application|Apple Development/{print $2; exit}')"
fi

# Locate optional macOS provisioning profile authorizing restricted keychain-access-groups entitlement.
PROFILE_SRC="${PROVISION_PROFILE_PATH:-}"
if [[ -z "$PROFILE_SRC" && -f "$ROOT_DIR/packaging/macos/embedded.provisionprofile" ]]; then
  PROFILE_SRC="$ROOT_DIR/packaging/macos/embedded.provisionprofile"
fi

ENTITLEMENTS_TMP="$(mktemp "${TMPDIR:-/tmp}/mygo-gpg-entitlements.XXXXXX.plist")"
trap 'rm -f "$ENTITLEMENTS_TMP"' EXIT

if [[ -n "${CODESIGN_IDENTITY:-}" ]]; then
  if [[ -z "${APPLE_TEAM_ID:-}" ]]; then
    # Extract 10-character Team ID from trailing "(TEAMID)" using ERE (compatible with BSD & GNU sed).
    APPLE_TEAM_ID="$(printf '%s\n' "$CODESIGN_IDENTITY" | sed -nE 's/.*\(([A-Z0-9]{10})\)$/\1/p')"
  fi

  if [[ -n "${APPLE_TEAM_ID:-}" && ! "${APPLE_TEAM_ID}" =~ ^[A-Z0-9]{10}$ ]]; then
    echo "ERROR: APPLE_TEAM_ID must be a 10-character uppercase alphanumeric Apple Team ID." >&2
    exit 1
  fi

  if [[ -n "${APPLE_TEAM_ID:-}" && -n "$PROFILE_SRC" && -f "$PROFILE_SRC" ]]; then
    echo "==> Embedding provisioning profile and signing with Secure Enclave Touch ID entitlements (${CODESIGN_IDENTITY}, Team ID: ${APPLE_TEAM_ID})"
    cp "$PROFILE_SRC" "$APP_BUNDLE/Contents/embedded.provisionprofile"
    sed "s/__TEAM_ID__/${APPLE_TEAM_ID}/g" "$ROOT_DIR/packaging/macos/entitlements.plist" > "$ENTITLEMENTS_TMP"
    codesign --force --deep --options runtime --timestamp \
      --entitlements "$ENTITLEMENTS_TMP" \
      --sign "$CODESIGN_IDENTITY" \
      "$APP_BUNDLE"
  else
    echo "==> Signing app with Hardened Runtime (${CODESIGN_IDENTITY}) without restricted keychain-access-groups entitlement."
    echo "    NOTE: macOS AMFI requires an embedded Mac provisioning profile (PROVISION_PROFILE_PATH) to authorize"
    echo "          keychain-access-groups for Secure Enclave Touch ID. Supply PROVISION_PROFILE_PATH to enable Touch ID."
    cp "$ROOT_DIR/packaging/macos/entitlements-adhoc.plist" "$ENTITLEMENTS_TMP"
    codesign --force --deep --options runtime --timestamp \
      --entitlements "$ENTITLEMENTS_TMP" \
      --sign "$CODESIGN_IDENTITY" \
      "$APP_BUNDLE"
  fi

  # Standalone CLI Mach-O binaries cannot embed a provisioning profile; sign cleanly with Hardened Runtime only.
  codesign --force --options runtime --timestamp \
    --sign "$CODESIGN_IDENTITY" \
    "$DIST_DIR/mygo-gpg-cli"
else
  echo "WARN: No Apple Development / Developer ID signing identity found in keychain." >&2
  echo "      Falling back to ad-hoc signature (GUI runs normally; Touch ID Secure Enclave requires Apple cert + provisioning profile)." >&2
  cp "$ROOT_DIR/packaging/macos/entitlements-adhoc.plist" "$ENTITLEMENTS_TMP"
  codesign --force --deep --sign - --entitlements "$ENTITLEMENTS_TMP" "$APP_BUNDLE"
  codesign --force --sign - "$DIST_DIR/mygo-gpg-cli"
fi

echo "==> Verifying codesign integrity..."
codesign --verify --deep --strict --verbose=2 "$APP_BUNDLE"
codesign --verify --strict --verbose=2 "$DIST_DIR/mygo-gpg-cli"
codesign -d --entitlements - "$APP_BUNDLE" 2>/dev/null || true

echo ""
echo "Done! Built:"
echo "  App: $APP_BUNDLE"
echo "  CLI: $DIST_DIR/mygo-gpg-cli"
echo "Run:"
echo "  open \"$APP_BUNDLE\""
