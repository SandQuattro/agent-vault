import AppKit
import Combine
import Foundation
import XCTest
@testable import PvaultMenuBar

@MainActor
final class SecureWindowWipeTests: XCTestCase {
    private struct Harness {
        let model: AppModel
        let cache: PasswordCache
        let scheduler: FakeCacheScheduler
        let subscription: AnyCancellable
        let reasons: () -> [PasswordCache.WipeReason]
    }

    private func makeHarness() throws -> Harness {
        let name = "SecureWindowWipeTests-\(UUID().uuidString)"
        addTeardownBlock {
            UserDefaults().removePersistentDomain(forName: name)
        }
        let defaults = try XCTUnwrap(UserDefaults(suiteName: name))
        let clock = TestClock()
        let scheduler = FakeCacheScheduler()
        let cache = PasswordCache(
            now: { clock.now },
            scheduler: scheduler,
            workspaceCenter: NotificationCenter(),
            distributedCenter: NotificationCenter()
        )
        let model = AppModel(
            settings: AppSettings(defaults: defaults),
            keychain: KeychainStore(),
            engine: EngineController(),
            notifications: NotificationManager(),
            passwordCache: cache
        )
        final class Recorder {
            var reasons: [PasswordCache.WipeReason] = []
        }
        let recorder = Recorder()
        let subscription = cache.wipes.sink { recorder.reasons.append($0) }
        return Harness(
            model: model,
            cache: cache,
            scheduler: scheduler,
            subscription: subscription,
            reasons: { recorder.reasons }
        )
    }

    private func storePassword(_ cache: PasswordCache, _ text: String = "fixture-password") {
        var bytes = Array(text.utf8)
        defer { KeychainStore.zeroBytes(&bytes) }
        cache.store(SeedBuffer(copying: bytes))
    }

    func testClosingRulesWhileAuditOpenKeepsCache() throws {
        let h = try makeHarness()
        h.model.secureWindowDidOpen(.rules)
        h.model.secureWindowDidOpen(.audit)
        XCTAssertEqual(h.model.openSecureWindows, [.rules, .audit])
        storePassword(h.cache)

        h.model.secureWindowDidClose(.rules)
        XCTAssertEqual(h.model.openSecureWindows, [.audit])
        XCTAssertTrue(h.cache.isWarm)
        XCTAssertEqual(h.reasons(), [])
    }

    func testClosingLastSecureWindowWipes() throws {
        let h = try makeHarness()
        h.model.secureWindowDidOpen(.rules)
        h.model.secureWindowDidOpen(.audit)
        storePassword(h.cache)

        h.model.secureWindowDidClose(.rules)
        XCTAssertTrue(h.cache.isWarm)

        h.model.secureWindowDidClose(.audit)
        XCTAssertTrue(h.model.openSecureWindows.isEmpty)
        XCTAssertFalse(h.cache.isWarm)
        XCTAssertEqual(h.reasons(), [.windowClosed])

        // Order does not matter: Audit first, then Rules.
        h.model.secureWindowDidOpen(.audit)
        h.model.secureWindowDidOpen(.rules)
        storePassword(h.cache)
        h.model.secureWindowDidClose(.audit)
        XCTAssertTrue(h.cache.isWarm)
        h.model.secureWindowDidClose(.rules)
        XCTAssertFalse(h.cache.isWarm)
        XCTAssertEqual(h.reasons(), [.windowClosed, .windowClosed])
    }

    func testPopoverOnlyUseKeepsCacheUntilTTL() throws {
        let h = try makeHarness()
        XCTAssertTrue(h.model.openSecureWindows.isEmpty)
        storePassword(h.cache)
        XCTAssertTrue(h.cache.isWarm)
        XCTAssertEqual(h.reasons(), [])

        h.scheduler.fireLatest()
        XCTAssertFalse(h.cache.isWarm)
        XCTAssertEqual(h.reasons(), [.ttlExpired])
    }

    func testLockWipesBeforeHelperStarts() throws {
        let h = try makeHarness()
        storePassword(h.cache)
        XCTAssertTrue(h.cache.isWarm)

        let runners = CtlRunnerLog(cache: h.cache)
        let confirmer = FakeConfirmer()
        let vault = VaultControlModel(
            settings: h.model.settings,
            cache: h.cache,
            runnerFactory: { runners.make() },
            touchID: FakeTouchID(),
            confirmer: confirmer,
            engineStatus: { nil },
            canControl: { true },
            pendingCount: { 0 },
            now: Date.init
        )
        // The settings' host is left unchanged: the cache is bound to it (`.hostChanged`).

        vault.requestLock()
        XCTAssertEqual(confirmer.confirmations.count, 1)
        guard let runner = runners.last else {
            return XCTFail("no lock helper spawned")
        }
        XCTAssertEqual(runner.cacheWarmAtStart, false)
        XCTAssertEqual(h.reasons(), [.vaultLocked])
        XCTAssertEqual(runner.firstLineText, "{\"cmd\":\"init\"}\n")
        XCTAssertEqual(vault.phase, .locking)
    }

    func testDiscardTextMentionsWipeOnlyWhenLastWindow() throws {
        // `mentionsWipe == true` keeps today's strings unchanged.
        XCTAssertEqual(
            PolicyEditorWindowController.discardInformativeText(count: 1, mentionsWipe: true),
            "The draft rules of 1 tool will be lost and the cached password wiped."
        )
        XCTAssertEqual(
            PolicyEditorWindowController.discardInformativeText(count: 3, mentionsWipe: true),
            "The draft rules of 3 tools will be lost and the cached password wiped."
        )
        XCTAssertEqual(
            PolicyEditorWindowController.discardInformativeText(count: 1, mentionsWipe: false),
            "The draft rules of 1 tool will be lost."
        )
        XCTAssertEqual(
            PolicyEditorWindowController.discardInformativeText(count: 3, mentionsWipe: false),
            "The draft rules of 3 tools will be lost."
        )
        for count in [1, 3] {
            XCTAssertFalse(
                PolicyEditorWindowController.discardInformativeText(count: count, mentionsWipe: false)
                    .contains("password")
            )
        }

        // `AppModel.isRulesOnlySecureWindow`, which the Rules controller's
        // `isOnlySecureWindow` reads: Rules is the last secure window unless Audit or Secrets is open.
        let h = try makeHarness()
        h.model.secureWindowDidOpen(.rules)
        XCTAssertTrue(h.model.isRulesOnlySecureWindow)
        h.model.secureWindowDidOpen(.audit)
        XCTAssertFalse(h.model.isRulesOnlySecureWindow)
        h.model.secureWindowDidClose(.audit)
        XCTAssertTrue(h.model.isRulesOnlySecureWindow)
        h.model.secureWindowDidOpen(.secrets)
        XCTAssertFalse(h.model.isRulesOnlySecureWindow)
        h.model.secureWindowDidClose(.secrets)
        XCTAssertTrue(h.model.isRulesOnlySecureWindow)
    }

    func testWindowControllersCloseThroughSecureWindowRule() throws {
        // The controllers `AppModel` builds for Rules and Audit: each close locks its own
        // model, and the cache is wiped only when the last one closes.
        let h = try makeHarness()
        storePassword(h.cache)
        let rules = h.model.makePolicyEditorWindowController()
        let audit = h.model.makeAuditWindowController()
        h.model.secureWindowDidOpen(.rules)
        h.model.secureWindowDidOpen(.audit)

        rules.windowWillClose(Notification(name: NSWindow.willCloseNotification))
        XCTAssertEqual(h.model.openSecureWindows, [.audit])
        XCTAssertTrue(h.cache.isWarm)
        XCTAssertTrue(h.reasons().isEmpty)

        audit.windowWillClose(Notification(name: NSWindow.willCloseNotification))
        XCTAssertTrue(h.model.openSecureWindows.isEmpty)
        XCTAssertFalse(h.cache.isWarm)
        XCTAssertEqual(h.reasons(), [.windowClosed])
        XCTAssertTrue(h.model.auditViewer.rows.isEmpty)
        XCTAssertEqual(h.model.auditViewer.phase, .idle)
    }

    func testRamNoteHasNoStaleClaims() {
        let note = PasswordPrompt.ramNote
        XCTAssertFalse(note.contains("It never crosses SSH"))
        XCTAssertFalse(note.contains("closing this window"))
        XCTAssertTrue(note.contains("closing the last Rules, Audit or Secrets window"))
        XCTAssertTrue(note.contains("10 minutes"))
    }

    func testSystemTouchIDCarriesMessage() {
        XCTAssertEqual(
            TouchIDGate.controlUnavailableMessage,
            "Touch ID unavailable — disable the setting to control the vault"
        )
        let control = SystemTouchID(unavailableMessage: TouchIDGate.controlUnavailableMessage)
        XCTAssertEqual(control.unavailableMessage, TouchIDGate.controlUnavailableMessage)
        let rules = SystemTouchID(unavailableMessage: TouchIDGate.rulesUnavailableMessage)
        XCTAssertEqual(rules.unavailableMessage, "Touch ID unavailable — disable the setting to edit rules")
        XCTAssertNotEqual(control.unavailableMessage, rules.unavailableMessage)
        // The approve message is unchanged.
        XCTAssertEqual(TouchIDGate.unavailableMessage, "Touch ID unavailable — disable the setting to approve")
    }
}
