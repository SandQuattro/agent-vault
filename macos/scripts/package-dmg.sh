#!/usr/bin/env bash
set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "package-dmg.sh: macOS only" >&2
    exit 1
fi

SKIP_BUILD=0
for arg in "$@"; do
    case "$arg" in
        --skip-build) SKIP_BUILD=1 ;;
        -h|--help)
            echo "Usage: bash macos/scripts/package-dmg.sh [--skip-build]"
            exit 0
            ;;
        *)
            echo "package-dmg.sh: unknown argument: $arg" >&2
            exit 2
            ;;
    esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

if [[ "$SKIP_BUILD" -eq 0 ]]; then
    bash macos/scripts/build-app.sh
fi

BUILD_APP="$REPO_ROOT/macos/build/PvaultMenuBar.app"
LSREGISTER="/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"

if [[ ! -d "$BUILD_APP" ]]; then
    echo "package-dmg.sh: missing build artifact at $BUILD_APP" >&2
    exit 1
fi

VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$BUILD_APP/Contents/Info.plist" 2>/dev/null || echo "0.1.0")"
DMG_PATH="$REPO_ROOT/macos/build/PvaultMenuBar-${VERSION}-macos.dmg"

TMPDMG="$(mktemp -d)"
trap 'rm -rf "$TMPDMG"' EXIT

ditto "$BUILD_APP" "$TMPDMG/PvaultMenuBar.app"
ln -s /Applications "$TMPDMG/Applications"

hdiutil create \
    -volname "PvaultMenuBar ${VERSION}" \
    -srcfolder "$TMPDMG" \
    -ov \
    -format UDZO \
    "$DMG_PATH"

test -s "$DMG_PATH"

if [[ -x "$LSREGISTER" ]]; then
    "$LSREGISTER" -u "$BUILD_APP" 2>/dev/null || true
fi
rm -rf "$BUILD_APP"

echo "Packaged $DMG_PATH"
