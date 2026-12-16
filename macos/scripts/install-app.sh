#!/usr/bin/env bash
set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "install-app.sh: macOS only" >&2
    exit 1
fi

SKIP_BUILD=0
for arg in "$@"; do
    case "$arg" in
        --skip-build) SKIP_BUILD=1 ;;
        -h|--help)
            echo "Usage: bash macos/scripts/install-app.sh [--skip-build]"
            echo "Env:   INSTALL_DIR=/Applications (default)"
            exit 0
            ;;
        *)
            echo "install-app.sh: unknown argument: $arg" >&2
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
INSTALL_DIR="${INSTALL_DIR:-/Applications}"
TARGET_APP="${INSTALL_DIR}/PvaultMenuBar.app"
STAGE_APP="${INSTALL_DIR}/.PvaultMenuBar-staging.app"
BACKUP_APP="${INSTALL_DIR}/.PvaultMenuBar-backup.app"
LSREGISTER="/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"
BUNDLE_ID="com.pentimento.pvault-mac"

if [[ ! -d "$BUILD_APP" ]]; then
    echo "install-app.sh: missing build artifact at $BUILD_APP" >&2
    exit 1
fi

# Verify bundled helper before touching the installed copy.
"$BUILD_APP/Contents/MacOS/pvault" --version >/dev/null
codesign --verify --deep --strict "$BUILD_APP"

mkdir -p "$INSTALL_DIR"
rm -rf "$STAGE_APP" "$BACKUP_APP"
ditto "$BUILD_APP" "$STAGE_APP"
"$STAGE_APP/Contents/MacOS/pvault" --version >/dev/null

# Ask any running instance to quit cleanly before swapping bundles.
osascript -e "tell application id \"$BUNDLE_ID\" to quit" >/dev/null 2>&1 || true
for _ in 1 2 3 4 5 6 7 8 9 10; do
    if ! pgrep -x PvaultMenuBar >/dev/null 2>&1; then
        break
    fi
    sleep 0.2
done

if [[ -d "$TARGET_APP" ]]; then
    mv "$TARGET_APP" "$BACKUP_APP"
fi

if ! mv "$STAGE_APP" "$TARGET_APP"; then
    if [[ -d "$BACKUP_APP" ]]; then
        mv "$BACKUP_APP" "$TARGET_APP" || true
    fi
    rm -rf "$STAGE_APP"
    echo "install-app.sh: failed to move staged app into $TARGET_APP (rolled back)" >&2
    exit 1
fi

rm -rf "$BACKUP_APP"

# Unregister and remove the build/ duplicate so LaunchServices, Spotlight, and
# Notification Center only ever bind to the installed bundle.
if [[ -x "$LSREGISTER" ]]; then
    "$LSREGISTER" -u "$BUILD_APP" 2>/dev/null || true
fi
rm -rf "$BUILD_APP"
if [[ -x "$LSREGISTER" ]]; then
    "$LSREGISTER" -f "$TARGET_APP" 2>/dev/null || true
fi

VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$TARGET_APP/Contents/Info.plist" 2>/dev/null || echo "unknown")"
echo "Installed $TARGET_APP (v$VERSION)"
