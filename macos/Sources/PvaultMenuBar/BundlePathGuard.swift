import Foundation

/// Classifies whether an `.app` bundle path is ephemeral (Gatekeeper App Translocation,
/// mounted DMG volume, temp directory, or repo build directory), where enabling
/// Launch at Login would break after reboot or cleanup.
enum BundlePathGuard {
    static func ephemeralReason(
        forPath rawPath: String,
        tempDirectories: [String] = defaultTempDirectories()
    ) -> String? {
        let trimmed = rawPath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return "Application path could not be resolved. Move PvaultMenuBar.app to /Applications first."
        }

        let clean = normalizePath(trimmed)

        if clean.contains("/AppTranslocation/") {
            return "Running from a Gatekeeper App Translocation path. Move PvaultMenuBar.app to /Applications before enabling Launch at Login."
        }

        if clean == "/Volumes" || clean.hasPrefix("/Volumes/") {
            return "Running from a mounted disk image or external volume. Move PvaultMenuBar.app to /Applications before enabling Launch at Login."
        }

        for prefix in ["/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/"] {
            if clean.hasPrefix(prefix) {
                return "Running from a temporary directory. Move PvaultMenuBar.app to /Applications before enabling Launch at Login."
            }
        }

        for tmpDir in tempDirectories {
            let normalizedTmp = normalizePath(tmpDir)
            guard !normalizedTmp.isEmpty, normalizedTmp != "/" else { continue }
            let prefix = normalizedTmp.hasSuffix("/") ? normalizedTmp : normalizedTmp + "/"
            if clean.hasPrefix(prefix) {
                return "Running from a temporary directory. Move PvaultMenuBar.app to /Applications before enabling Launch at Login."
            }
        }

        if clean.contains("/.build/") || clean.contains("/macos/build/") {
            return "Running from a build directory. Install PvaultMenuBar.app into /Applications (bash macos/scripts/install-app.sh) before enabling Launch at Login."
        }

        return nil
    }

    static func isEphemeral(
        path: String,
        tempDirectories: [String] = defaultTempDirectories()
    ) -> Bool {
        ephemeralReason(forPath: path, tempDirectories: tempDirectories) != nil
    }

    static func defaultTempDirectories() -> [String] {
        let raw = NSTemporaryDirectory()
        let resolved = URL(fileURLWithPath: raw).resolvingSymlinksInPath().path
        if resolved == raw {
            return [raw]
        }
        return [raw, resolved]
    }

    private static func normalizePath(_ path: String) -> String {
        URL(fileURLWithPath: path).standardizedFileURL.path
    }
}
