#!/usr/bin/env bash
set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "build-app.sh: macOS only" >&2
    exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

echo "Building pentimento-agent-vault (release)..."
cargo build --release -p pentimento-agent-vault

echo "Building PvaultMenuBar (release)..."
swift build -c release --package-path macos
BIN_DIR="$(swift build -c release --package-path macos --show-bin-path)"

TARGET_DIR="${CARGO_TARGET_DIR:-target}"
APP_DIR="macos/build/PvaultMenuBar.app"
rm -rf "$APP_DIR"
mkdir -p "$APP_DIR/Contents/MacOS"

install -m 755 "$BIN_DIR/PvaultMenuBar" "$APP_DIR/Contents/MacOS/PvaultMenuBar"
install -m 755 "${TARGET_DIR}/release/pentimento-agent-vault" "$APP_DIR/Contents/MacOS/pvault"
install -m 644 "macos/Resources/Info.plist" "$APP_DIR/Contents/Info.plist"

if [[ -n "${SIGN_IDENTITY:-}" ]]; then
    ID="$SIGN_IDENTITY"
elif security find-identity -v -p codesigning 2>/dev/null | grep -F '"pvault-mac-dev"' >/dev/null; then
    ID="pvault-mac-dev"
else
    ID="-"
fi

# Developer ID signatures need Apple's secure timestamp, which notarization
# requires. Self-signed and ad-hoc builds skip it (they work offline and the
# timestamp server would not help them).
TIMESTAMP="--timestamp=none"
if [[ "$ID" != "-" ]] \
    && security find-identity -v -p codesigning 2>/dev/null | grep -F -- "$ID" | grep -F '"Developer ID Application: ' >/dev/null; then
    TIMESTAMP="--timestamp"
fi

echo "Signing ${APP_DIR} with identity: ${ID} (${TIMESTAMP})"
codesign --force --options runtime "$TIMESTAMP" --sign "$ID" "$APP_DIR/Contents/MacOS/pvault"
codesign --force --options runtime "$TIMESTAMP" --sign "$ID" "$APP_DIR"
codesign --verify --deep --strict "$APP_DIR"

echo "Built and verified ${APP_DIR}"
