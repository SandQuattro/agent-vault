import Foundation
import XCTest
@testable import PvaultMenuBar

@MainActor
final class LifecycleAndClipboardTests: XCTestCase {
    func testBundlePathGuardAllowsInstalledLocations() {
        for path in [
            "/Applications/PvaultMenuBar.app",
            "/Users/alice/Applications/PvaultMenuBar.app",
            "/opt/pvault/PvaultMenuBar.app",
        ] {
            XCTAssertNil(
                BundlePathGuard.ephemeralReason(forPath: path, tempDirectories: ["/var/folders/aa/bb/T"]),
                "expected \(path) to be allowed"
            )
            XCTAssertFalse(
                BundlePathGuard.isEphemeral(path: path, tempDirectories: ["/var/folders/aa/bb/T"]),
                "expected \(path) not to be ephemeral"
            )
        }
    }

    func testBundlePathGuardFlagsEphemeralLocations() {
        let cases: [(String, String)] = [
            ("/private/var/folders/xx/yy/T/AppTranslocation/ABCD/d/PvaultMenuBar.app", "App Translocation"),
            ("/Volumes/PvaultMenuBar 0.1.0/PvaultMenuBar.app", "mounted disk image"),
            ("/tmp/PvaultMenuBar.app", "temporary directory"),
            ("/private/tmp/PvaultMenuBar.app", "temporary directory"),
            ("/var/tmp/PvaultMenuBar.app", "temporary directory"),
            ("/var/folders/aa/bb/T/PvaultMenuBar.app", "temporary directory"),
            ("/Users/alice/src/agent-vault/macos/build/PvaultMenuBar.app", "build directory"),
            ("/Users/alice/src/agent-vault/macos/.build/release/PvaultMenuBar.app", "build directory"),
            ("", "could not be resolved"),
        ]
        for (path, expectedFragment) in cases {
            let reason = BundlePathGuard.ephemeralReason(
                forPath: path,
                tempDirectories: ["/var/folders/aa/bb/T"]
            )
            XCTAssertNotNil(reason, "expected \(path) to be flagged")
            XCTAssertTrue(
                reason?.contains(expectedFragment) == true,
                "reason '\(reason ?? "")' should mention '\(expectedFragment)' for \(path)"
            )
        }
    }

    func testLaunchAtLoginRefusedFromEphemeralAppBundle() throws {
        let defaults = try XCTUnwrap(UserDefaults(suiteName: "LifecycleTests-\(UUID().uuidString)"))
        let settings = AppSettings(
            defaults: defaults,
            bundlePath: "/Volumes/PvaultMenuBar/PvaultMenuBar.app"
        )

        XCTAssertNotNil(settings.ephemeralBundleWarning)
        XCTAssertFalse(settings.launchAtLogin)

        settings.launchAtLogin = true

        XCTAssertFalse(settings.launchAtLogin, "enabling Launch at Login from DMG must be reverted")
        XCTAssertNotNil(settings.launchAtLoginError)
        XCTAssertTrue(settings.launchAtLoginError?.contains("/Applications") == true)
    }

    func testCopyToPasteboardOnlyShowsSuccessWhenWriteSucceeds() throws {
        let defaults = try XCTUnwrap(UserDefaults(suiteName: "ClipboardOkTests-\(UUID().uuidString)"))
        var written: [String] = []
        let okModel = AppModel(
            settings: AppSettings(defaults: defaults),
            keychain: KeychainStore(),
            engine: EngineController(),
            notifications: NotificationManager(),
            passwordCache: PasswordCache(),
            pasteboardWriter: { text in
                written.append(text)
                return true
            }
        )

        XCTAssertTrue(okModel.copyToPasteboard("secret:gh", label: "Copied secret:gh"))
        XCTAssertEqual(written, ["secret:gh"])
        XCTAssertEqual(okModel.copiedBanner, "Copied secret:gh")
        XCTAssertFalse(okModel.copiedBannerIsError)

        let failDefaults = try XCTUnwrap(UserDefaults(suiteName: "ClipboardFailTests-\(UUID().uuidString)"))
        let failModel = AppModel(
            settings: AppSettings(defaults: failDefaults),
            keychain: KeychainStore(),
            engine: EngineController(),
            notifications: NotificationManager(),
            passwordCache: PasswordCache(),
            pasteboardWriter: { _ in false }
        )

        XCTAssertFalse(failModel.copyToPasteboard("secret:gh", label: "Copied secret:gh"))
        XCTAssertEqual(failModel.copiedBanner, "Could not copy to clipboard")
        XCTAssertTrue(failModel.copiedBannerIsError)
    }
}
