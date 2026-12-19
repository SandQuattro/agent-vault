#!/usr/bin/env bash
# Build a release of PvaultMenuBar.app signed with a Developer ID certificate,
# notarize and staple the app, then package, sign, notarize and staple the DMG.
set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "release-mac.sh: macOS only" >&2
    exit 1
fi

SKIP_NOTARIZE=0
for arg in "$@"; do
    case "$arg" in
        --skip-notarize) SKIP_NOTARIZE=1 ;;
        -h|--help)
            echo "Usage: bash macos/scripts/release-mac.sh [--skip-notarize]"
            echo "Env:   SIGN_IDENTITY   Developer ID Application identity (name or SHA-1);"
            echo "                       default: the only one in the keychain"
            echo "       NOTARY_PROFILE  notarytool keychain profile (default: pvault-notary),"
            echo "                       created once with: xcrun notarytool store-credentials"
            echo "       NOTARY_TIMEOUT  how long to wait for each notarization (default: 2h)"
            exit 0
            ;;
        *)
            echo "release-mac.sh: unknown argument: $arg" >&2
            exit 2
            ;;
    esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

NOTARY_PROFILE="${NOTARY_PROFILE:-pvault-notary}"
NOTARY_TIMEOUT="${NOTARY_TIMEOUT:-2h}"
BUILD_APP="$REPO_ROOT/macos/build/PvaultMenuBar.app"

die() {
    echo "release-mac.sh: $*" >&2
    exit 1
}

# --- Signing identity -------------------------------------------------------

IDENTITIES="$(security find-identity -v -p codesigning 2>/dev/null || true)"
if [[ -z "${SIGN_IDENTITY:-}" ]]; then
    DEV_IDS="$(printf '%s\n' "$IDENTITIES" \
        | sed -n 's/.*"\(Developer ID Application: [^"]*\)".*/\1/p' | sort -u)"
    COUNT="$(printf '%s\n' "$DEV_IDS" | sed '/^$/d' | wc -l | tr -d ' ')"
    if [[ "$COUNT" != "1" ]]; then
        printf '%s\n' "$IDENTITIES" >&2
        die "found ${COUNT} Developer ID Application identities; set SIGN_IDENTITY to one of them"
    fi
    SIGN_IDENTITY="$DEV_IDS"
fi
if ! printf '%s\n' "$IDENTITIES" | grep -F -- "$SIGN_IDENTITY" \
        | grep -F '"Developer ID Application: ' >/dev/null; then
    die "SIGN_IDENTITY '${SIGN_IDENTITY}' is not a valid Developer ID Application identity in the keychain"
fi
export SIGN_IDENTITY
echo "Signing identity: ${SIGN_IDENTITY}"

# --- Notarization credentials (fail before the long build) ------------------

if [[ "$SKIP_NOTARIZE" -eq 0 ]]; then
    xcrun --find notarytool >/dev/null || die "notarytool not found (install Xcode 13+)"
    xcrun --find stapler >/dev/null || die "stapler not found (install Xcode)"
    if ! xcrun notarytool history --keychain-profile "$NOTARY_PROFILE" >/dev/null; then
        die "notarytool profile '${NOTARY_PROFILE}' is missing or invalid. Create it once with:
  xcrun notarytool store-credentials ${NOTARY_PROFILE} --apple-id <Apple ID> --team-id <Team ID>
(it prompts for an app-specific password), or pass --skip-notarize."
    fi
fi

if [[ -n "$(git status --porcelain --untracked-files=no 2>/dev/null)" ]]; then
    echo "release-mac.sh: warning: building from a working tree with uncommitted changes" >&2
fi
echo "Source commit: $(git rev-parse --short HEAD 2>/dev/null || echo unknown)"

WORK="$(mktemp -d)"
MOUNT=""
cleanup() {
    if [[ -n "$MOUNT" ]]; then
        hdiutil detach "$MOUNT" -quiet >/dev/null 2>&1 || true
    fi
    rm -rf "$WORK"
}
trap cleanup EXIT

# Read one string field from notarytool's single-object JSON output on stdin.
json_field() {
    tr -d '\n' | sed -n "s/.*\"$1\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p"
}

notarize() {
    local file="$1" out id status rc=0
    echo "Submitting $(basename "$file") for notarization (profile: ${NOTARY_PROFILE}, timeout: ${NOTARY_TIMEOUT}); this usually takes a few minutes..."
    # notarytool prints some results (e.g. a timeout) as JSON on stderr.
    out="$(xcrun notarytool submit "$file" --keychain-profile "$NOTARY_PROFILE" \
        --wait --timeout "$NOTARY_TIMEOUT" --output-format json 2>&1)" || rc=$?
    id="$(printf '%s' "$out" | json_field id)"
    status="$(printf '%s' "$out" | json_field status)"
    echo "Notarization ${id:-<no id>}: ${status:-<no status>}"
    if [[ "$status" != "Accepted" ]]; then
        printf '%s\n' "$out" >&2
        if [[ -n "$id" && -n "$status" ]]; then
            xcrun notarytool log "$id" --keychain-profile "$NOTARY_PROFILE" >&2 || true
        elif [[ -n "$id" ]]; then
            echo "Apple is still processing ${id}. Wait for it, then re-run this script:" >&2
            echo "  xcrun notarytool wait ${id} --keychain-profile ${NOTARY_PROFILE}" >&2
        fi
        die "notarization of $(basename "$file") failed (notarytool exit ${rc})"
    fi
}

# Fail unless the code at $1 has a Developer ID signature with a secure
# timestamp and the hardened runtime, as notarization requires.
check_signature() {
    local path="$1" info
    info="$(codesign -dvv "$path" 2>&1)" || die "cannot read signature of ${path}"
    grep -q '^Authority=Developer ID Application: ' <<<"$info" \
        || die "${path} is not signed with a Developer ID Application certificate"
    grep -q '^Timestamp=' <<<"$info" \
        || die "${path} has no secure timestamp"
    grep -q 'flags=.*runtime' <<<"$info" \
        || die "${path} is not signed with the hardened runtime"
}

# --- Build and sign the app ---------------------------------------------------

bash macos/scripts/build-app.sh
check_signature "$BUILD_APP/Contents/MacOS/pvault"
check_signature "$BUILD_APP"
codesign -dvv "$BUILD_APP" 2>&1 | grep -E '^(Identifier|Authority|TeamIdentifier|Timestamp)=' | sort -u

# --- Notarize and staple the app ---------------------------------------------

if [[ "$SKIP_NOTARIZE" -eq 0 ]]; then
    # Rebuilding unchanged sources gives the same code hash, so a ticket from an
    # earlier (possibly slow) submission still applies. Staple it if Apple has
    # one instead of queueing a duplicate submission.
    if xcrun stapler staple "$BUILD_APP" >/dev/null 2>&1; then
        echo "Apple already notarized this build; stapled the existing ticket."
    else
        ditto -c -k --keepParent "$BUILD_APP" "$WORK/PvaultMenuBar.zip"
        notarize "$WORK/PvaultMenuBar.zip"
        xcrun stapler staple "$BUILD_APP"
    fi
    xcrun stapler validate "$BUILD_APP"
fi

# --- Package, sign, notarize and staple the DMG -----------------------------

VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$BUILD_APP/Contents/Info.plist")"
DMG="$REPO_ROOT/macos/build/PvaultMenuBar-${VERSION}-macos.dmg"

bash macos/scripts/package-dmg.sh --skip-build
test -s "$DMG" || die "missing DMG at ${DMG}"

codesign --force --timestamp --sign "$SIGN_IDENTITY" "$DMG"
codesign --verify --strict "$DMG"

if [[ "$SKIP_NOTARIZE" -eq 0 ]]; then
    notarize "$DMG"
    xcrun stapler staple "$DMG"
    xcrun stapler validate "$DMG"

    # Gatekeeper must accept both the disk image and the app inside it.
    spctl --assess --type open --context context:primary-signature -vv "$DMG" 2>&1 \
        | tee "$WORK/spctl-dmg.txt" || true
    grep -q 'source=Notarized Developer ID' "$WORK/spctl-dmg.txt" \
        || die "Gatekeeper does not accept ${DMG} as notarized"

    mkdir "$WORK/mnt"
    hdiutil attach -nobrowse -readonly -noautoopen -mountpoint "$WORK/mnt" "$DMG" >/dev/null
    MOUNT="$WORK/mnt"
    spctl --assess --type execute -vv "$MOUNT/PvaultMenuBar.app" 2>&1 | tee "$WORK/spctl-app.txt" || true
    grep -q 'source=Notarized Developer ID' "$WORK/spctl-app.txt" \
        || die "Gatekeeper does not accept the app inside ${DMG} as notarized"
    xcrun stapler validate "$MOUNT/PvaultMenuBar.app"
fi

(cd "$(dirname "$DMG")" && shasum -a 256 "$(basename "$DMG")" > "$(basename "$DMG").sha256")

echo
if [[ "$SKIP_NOTARIZE" -eq 1 ]]; then
    echo "release-mac.sh: warning: NOT notarized; Gatekeeper blocks this DMG on other Macs" >&2
    echo "Signed (not notarized): ${DMG}"
else
    echo "Signed, notarized and stapled: ${DMG}"
fi
cat "${DMG}.sha256"
