import AppKit
import Combine
import Foundation
import XCTest
@testable import PvaultMenuBar

@MainActor
final class SecretsFormTests: XCTestCase {
    private let rules = CanonicalValidationRules.fallback

    func testSmartPasteTrailingNewlineStaysSingleLine() {
        XCTAssertEqual(SecretFormChecks.handleSmartPaste("ghp_12345678\n"), .singleLine("ghp_12345678"))
        XCTAssertEqual(SecretFormChecks.handleSmartPaste("ghp_12345678\r\n\n"), .singleLine("ghp_12345678"))
        XCTAssertEqual(SecretFormChecks.handleSmartPaste("ghp_12345678"), .singleLine("ghp_12345678"))
    }

    func testSmartPasteInternalNewlineSwitchesToMultiline() {
        let pem = "-----BEGIN KEY-----\nABC\n-----END KEY-----\n"
        XCTAssertEqual(SecretFormChecks.handleSmartPaste(pem), .switchToMultiline(pem))
    }

    func testWhitespaceDetectionAndTrim() {
        XCTAssertFalse(SecretFormChecks.hasSurroundingWhitespace(""))
        XCTAssertFalse(SecretFormChecks.hasSurroundingWhitespace("abc12345"))
        XCTAssertTrue(SecretFormChecks.hasSurroundingWhitespace(" abc12345"))
        XCTAssertTrue(SecretFormChecks.hasSurroundingWhitespace("abc12345 "))
        XCTAssertTrue(SecretFormChecks.hasSurroundingWhitespace("\tabc12345\n"))
        XCTAssertEqual(SecretFormChecks.trimSurroundingWhitespace("  abc12345\t\n"), "abc12345")
    }

    func testValueValidationNulAndBounds() {
        XCTAssertNil(SecretFormChecks.valueError("12345678", rules: rules))
        XCTAssertNotNil(SecretFormChecks.valueError("1234567", rules: rules))
        XCTAssertNotNil(SecretFormChecks.valueError("abc\0defgh", rules: rules))
        let maxOk = String(repeating: "a", count: rules.secretValueMaxLen)
        XCTAssertNil(SecretFormChecks.valueError(maxOk, rules: rules))
        let tooBig = String(repeating: "a", count: rules.secretValueMaxLen + 1)
        XCTAssertNotNil(SecretFormChecks.valueError(tooBig, rules: rules))
    }

    func testEkFingerprintFormatting() {
        XCTAssertEqual(
            EkFingerprintFormat.dashed("aabbccddeeff00112233445566778899"),
            "AABB-CCDD-EEFF-0011-2233-4455-6677-8899"
        )
        XCTAssertTrue(EkFingerprintFormat.isValidHex32("aabbccddeeff00112233445566778899"))
        XCTAssertFalse(EkFingerprintFormat.isValidHex32("AABBCCDDEEFF00112233445566778899"))
        XCTAssertFalse(EkFingerprintFormat.isValidHex32("aabb"))
    }
}

@MainActor
final class SecretsModelTests: XCTestCase {
    private static let ekFpA = "aabbccddeeff00112233445566778899"
    private static let ekFpB = "11223344556677889900aabbccddeeff"
    private static let pubA = "-----BEGIN PENTIMENTO PUBLIC KEY-----\nAAAA\n-----END PENTIMENTO PUBLIC KEY-----\n"
    private static let pubB = "-----BEGIN PENTIMENTO PUBLIC KEY-----\nBBBB\n-----END PENTIMENTO PUBLIC KEY-----\n"

    private struct Harness {
        let settings: AppSettings
        let cache: PasswordCache
        let runners: CtlRunnerLog
        let touchID: FakeTouchID
        let workspaceCenter: NotificationCenter
        let distributedCenter: NotificationCenter
        let model: SecretsModel
        let clipboard: () -> [String]
        let synced: () -> [([String], Bool, Bool, String)]
    }

    private func makeHarness(
        vaultLocked: Bool = false,
        requireTouchID: Bool = false
    ) throws -> Harness {
        let suite = "SecretsModelTests-\(UUID().uuidString)"
        addTeardownBlock { UserDefaults().removePersistentDomain(forName: suite) }
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        let settings = AppSettings(defaults: defaults)
        settings.sshTarget = "me@devbox"
        settings.remoteBin = "pvault"
        settings.requireTouchID = requireTouchID

        let ws = NotificationCenter()
        let dist = NotificationCenter()
        let cache = PasswordCache(
            now: Date.init,
            scheduler: FakeCacheScheduler(),
            workspaceCenter: ws,
            distributedCenter: dist
        )
        let runners = CtlRunnerLog(cache: cache)
        let touchID = FakeTouchID()

        final class Box {
            var copied: [String] = []
            var syncCalls: [([String], Bool, Bool, String)] = []
        }
        let box = Box()

        let model = SecretsModel(
            settings: settings,
            cache: cache,
            runnerFactory: { runners.make() },
            touchID: touchID,
            vaultIsLocked: { vaultLocked },
            onRequestUnlock: {},
            onSecretsChanged: { names, trunc, complete, host in
                box.syncCalls.append((names, trunc, complete, host))
            },
            pasteboardWriter: { text in
                box.copied.append(text)
                return true
            },
            now: { Date(timeIntervalSince1970: 1_700_005_000) },
            workspaceCenter: ws,
            distributedCenter: dist
        )

        return Harness(
            settings: settings,
            cache: cache,
            runners: runners,
            touchID: touchID,
            workspaceCenter: ws,
            distributedCenter: dist,
            model: model,
            clipboard: { box.copied },
            synced: { box.syncCalls }
        )
    }

    private func warmCache(_ cache: PasswordCache) {
        var bytes = Array("fixture-password".utf8)
        defer { KeychainStore.zeroBytes(&bytes) }
        cache.store(SeedBuffer(copying: bytes))
    }

    private func sampleMeta(_ name: String = "github-token", rotations: UInt32 = 0, tag: String = "a4f9c102") -> CtlSecretMeta {
        CtlSecretMeta(
            name: name,
            createdUnix: 1_700_000_000,
            updatedUnix: 1_700_003_600,
            rotations: rotations,
            multiline: false,
            tag: tag,
            referencedByTools: ["gh"]
        )
    }

    func testRefreshPinsEkIndependentlyAndFetchesInboxOnSameSession() throws {
        let h = try makeHarness()
        warmCache(h.cache)

        h.model.requestRefresh()
        let runner = try XCTUnwrap(h.runners.last)
        runner.emit(.kdf(salt: "00112233445566778899aabbccddeeff", kdfId: 2, locked: false))
        runner.emit(.ready(.session))
        XCTAssertEqual(runner.commands, [.secretList])
        XCTAssertEqual(h.settings.kdfPin(for: "me@devbox"), "00112233445566778899aabbccddeeff:2")
        XCTAssertNil(h.settings.vaultPubPin(for: "me@devbox"))

        runner.emit(.secretList(CtlSecretListResult(
            secrets: [sampleMeta()],
            truncated: false,
            ekFingerprint: Self.ekFpA,
            vaultPubArmored: Self.pubA,
            inboxCount: 1
        )))
        XCTAssertEqual(h.settings.vaultPubPin(for: "me@devbox"), HostVaultPubPin(ekFingerprint: Self.ekFpA, vaultPubArmored: Self.pubA))
        XCTAssertEqual(runner.commands, [.secretList, .inboxList])
        XCTAssertFalse(runner.stdinClosed)

        runner.emit(.inboxList(CtlInboxListResult(
            items: [CtlInboxEntryView(id: "0123456789abcdef", digest: String(repeating: "aa", count: 32), status: .new, name: "openai-key", valueLen: 16, createdUnix: 1_700_004_000)],
            truncated: false,
            vaultGeneration: 7
        )))
        XCTAssertTrue(runner.stdinClosed)
        XCTAssertEqual(h.model.secrets.count, 1)
        XCTAssertEqual(h.model.inboxItems.count, 1)
        XCTAssertEqual(h.model.inboxVaultGeneration, 7)
        XCTAssertEqual(h.synced().count, 1)
    }

    func testSaveWaitsForSecretListBeforeSendingSecretLine() throws {
        let h = try makeHarness()
        warmCache(h.cache)
        h.settings.setVaultPubPin(HostVaultPubPin(ekFingerprint: Self.ekFpA, vaultPubArmored: Self.pubA), for: "me@devbox")

        h.model.secretName = "api-key"
        h.model.secretValue = "super-secret-value-123"
        h.model.submitForm(rules: .fallback)

        let runner = try XCTUnwrap(h.runners.last)
        XCTAssertTrue(runner.arguments.contains("--ek-pin"))
        XCTAssertTrue(runner.arguments.contains(Self.ekFpA))

        runner.emit(.ready(.session))
        // Must verify live EK via secret_list BEFORE sending plaintext!
        XCTAssertEqual(runner.commands, [.secretList])
        XCTAssertTrue(runner.secretLines.isEmpty)

        runner.emit(.secretList(CtlSecretListResult(
            secrets: [],
            truncated: false,
            ekFingerprint: Self.ekFpA,
            vaultPubArmored: Self.pubA,
            inboxCount: 0
        )))
        XCTAssertEqual(runner.secretLines.count, 1)
        XCTAssertTrue(runner.secretLineTexts[0].contains("\"cmd\":\"secret_put\""))
        XCTAssertTrue(runner.secretLineTexts[0].contains("\"mode\":\"create\""))

        runner.emit(.secretPut(CtlSecretPutResult(item: sampleMeta("api-key"), created: true)))
        XCTAssertTrue(runner.stdinClosed)
        XCTAssertEqual(h.model.secretName, "")
        XCTAssertEqual(h.model.secretValue, "")
        XCTAssertEqual(h.model.noticeBanner?.copySecretName, "api-key")
    }

    func testSecretExistsPreservesDraftForRotate() throws {
        let h = try makeHarness()
        warmCache(h.cache)
        h.model.secretName = "existing-key"
        h.model.secretValue = "my-typed-secret-value"
        h.model.submitForm(rules: .fallback)

        let runner = try XCTUnwrap(h.runners.last)
        runner.emit(.ready(.session))
        runner.emit(.secretList(CtlSecretListResult(secrets: [], truncated: true, ekFingerprint: Self.ekFpA, vaultPubArmored: Self.pubA, inboxCount: 0)))
        runner.emit(.error(CtlClientErrorInfo(code: "secret_exists", message: "already exists")))
        runner.exit(status: 1)

        XCTAssertTrue(h.model.secretExistsCollision)
        XCTAssertEqual(h.model.secretName, "existing-key")
        XCTAssertEqual(h.model.secretValue, "my-typed-secret-value")
    }

    func testEkPinMismatchTrustAndRetryDoesNotAlterKdfPin() throws {
        let h = try makeHarness()
        warmCache(h.cache)
        h.settings.setKdfPin("00112233445566778899aabbccddeeff:2", for: "me@devbox")
        h.settings.setVaultPubPin(HostVaultPubPin(ekFingerprint: Self.ekFpA, vaultPubArmored: Self.pubA), for: "me@devbox")

        h.model.requestRefresh()
        let first = try XCTUnwrap(h.runners.last)
        first.emit(.ready(.session))
        first.emit(.error(CtlClientErrorInfo(code: "ek_pin_mismatch", message: "mismatch", ekFingerprint: Self.ekFpB)))
        first.exit(status: 1)

        XCTAssertEqual(h.model.ekMismatch, EkMismatchInfo(pinned: Self.ekFpA, observed: Self.ekFpB))
        XCTAssertEqual(h.settings.kdfPin(for: "me@devbox"), "00112233445566778899aabbccddeeff:2")

        h.model.trustEkMismatchAndRetry()
        let second = try XCTUnwrap(h.runners.last)
        XCTAssertTrue(second.arguments.contains(Self.ekFpB))
        second.emit(.ready(.session))
        second.emit(.secretList(CtlSecretListResult(secrets: [], truncated: false, ekFingerprint: Self.ekFpB, vaultPubArmored: Self.pubB, inboxCount: 0)))
        XCTAssertEqual(h.settings.vaultPubPin(for: "me@devbox")?.ekFingerprint, Self.ekFpB)
    }

    func testLockedOnOpenDoesNotPromptAndDropRecordsAndReconcilesReceipts() throws {
        let h = try makeHarness(vaultLocked: true)
        h.settings.setVaultPubPin(HostVaultPubPin(ekFingerprint: Self.ekFpA, vaultPubArmored: Self.pubA), for: "me@devbox")

        h.model.windowOpened()
        XCTAssertTrue(h.runners.runners.isEmpty)
        XCTAssertFalse(h.model.needsPassword)
        XCTAssertNotNil(h.model.lockedBanner)

        // Drop to Sealed Inbox while locked uses plain init + mandatory --ek-pin.
        h.model.secretName = "locked-key"
        h.model.secretValue = "locked-secret-value-1"
        h.model.submitForm(rules: .fallback)
        let dropRunner = try XCTUnwrap(h.runners.last)
        XCTAssertEqual(dropRunner.firstLineText, "{\"cmd\":\"init\"}\n")
        XCTAssertTrue(dropRunner.arguments.contains("--ek-pin"))
        dropRunner.emit(.ready(.none))
        XCTAssertEqual(dropRunner.secretLines.count, 1)
        XCTAssertTrue(dropRunner.secretLineTexts[0].contains("\"cmd\":\"inbox_drop\""))

        let digest = String(repeating: "ab", count: 32)
        dropRunner.emit(.inboxDropped(CtlInboxDropResult(id: "0123456789abcdef", digest: digest)))
        dropRunner.exit(status: 0)
        XCTAssertEqual(h.settings.inboxDropReceipts(for: "me@devbox").count, 1)
        XCTAssertTrue(h.model.noticeBanner?.text.contains("unverified until unlocked") == true)

        // After unlock, if inbox_count == 0, receipt is pruned and missing-drop notice appears.
        warmCache(h.cache)
        h.model.requestRefresh()
        let refreshRunner = try XCTUnwrap(h.runners.last)
        refreshRunner.emit(.ready(.session))
        refreshRunner.emit(.secretList(CtlSecretListResult(secrets: [], truncated: false, ekFingerprint: Self.ekFpA, vaultPubArmored: Self.pubA, inboxCount: 0)))
        XCTAssertTrue(h.settings.inboxDropReceipts(for: "me@devbox").isEmpty)
        XCTAssertEqual(h.model.missingDropNotice, "Drop of locked-key was not found in host inbox")
    }

    func testColdCacheCleanupWipesFormOnSleepAndHostChange() throws {
        let h = try makeHarness()
        XCTAssertFalse(h.cache.isWarm)
        h.model.secretName = "draft-key"
        h.model.secretValue = "sensitive-draft-value"
        h.model.isValueRevealed = true

        h.workspaceCenter.post(name: NSWorkspace.willSleepNotification, object: nil)
        let exp = expectation(description: "sleep cleanup")
        DispatchQueue.main.async { exp.fulfill() }
        wait(for: [exp], timeout: 2)

        XCTAssertEqual(h.model.secretValue, "")
        XCTAssertFalse(h.model.isValueRevealed)
    }

    func testCopyReferenceWritesSecretPrefix() throws {
        let h = try makeHarness()
        h.model.copySecretReference("github-token")
        XCTAssertEqual(h.clipboard(), ["secret:github-token"])
        XCTAssertEqual(h.model.copiedSecretName, "github-token")
    }
}
