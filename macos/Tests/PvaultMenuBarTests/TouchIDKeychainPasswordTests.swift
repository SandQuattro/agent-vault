import AppKit
import Combine
import Foundation
import Security
import XCTest
@testable import PvaultMenuBar

/// In-memory fake for `VaultPasswordStoring` so tests never touch the real Login Keychain.
final class InMemoryVaultPasswordStore: VaultPasswordStoring, @unchecked Sendable {
    private let lock = NSLock()
    private var passwords: [String: [UInt8]] = [:]
    private(set) var loadCalls: [String] = []
    private(set) var saveCalls: [String] = []
    private(set) var deleteCalls: [String] = []
    private(set) var deleteAllCalls = 0
    var forcedLoadResult: VaultPasswordLoadResult?

    func seed(_ text: String, for host: String) {
        lock.lock()
        defer { lock.unlock() }
        passwords[host] = Array(text.utf8)
    }

    func storedPassword(for host: String) -> String? {
        lock.lock()
        defer { lock.unlock() }
        return passwords[host].map { String(decoding: $0, as: UTF8.self) }
    }

    func hasPassword(for host: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return passwords[host] != nil
    }

    func loadPassword(for host: String, userInteractionAllowed: Bool) async -> VaultPasswordLoadResult {
        lock.lock()
        defer { lock.unlock() }
        loadCalls.append(host)
        if let forcedLoadResult {
            return forcedLoadResult
        }
        guard let bytes = passwords[host] else {
            return .notFound
        }
        return .password(SeedBuffer(copying: bytes))
    }

    @discardableResult
    func savePassword(_ buffer: SeedBuffer, for host: String) -> OSStatus {
        lock.lock()
        defer { lock.unlock() }
        saveCalls.append(host)
        passwords[host] = buffer.withUnsafeBytes { Array($0) }
        return errSecSuccess
    }

    @discardableResult
    func deletePassword(for host: String) -> OSStatus {
        lock.lock()
        defer { lock.unlock() }
        deleteCalls.append(host)
        passwords.removeValue(forKey: host)
        return errSecSuccess
    }

    @discardableResult
    func deleteAllPasswords() -> OSStatus {
        lock.lock()
        defer { lock.unlock() }
        deleteAllCalls += 1
        passwords.removeAll()
        return errSecSuccess
    }
}

@MainActor
final class TouchIDKeychainPasswordTests: XCTestCase {
    private func makeSettings(
        host: String = VaultHarness.host,
        requireTouchID: Bool = true,
        rememberPasswordWithTouchID: Bool = true
    ) -> AppSettings {
        let name = "TouchIDKeychainPasswordTests-\(UUID())"
        addTeardownBlock {
            UserDefaults().removePersistentDomain(forName: name)
        }
        let settings = AppSettings(defaults: UserDefaults(suiteName: name)!)
        settings.sshTarget = host
        settings.remoteBin = "pvault"
        settings.requireTouchID = requireTouchID
        settings.rememberPasswordWithTouchID = rememberPasswordWithTouchID
        return settings
    }

    private func makeBuffer(_ text: String = VaultHarness.password) -> SeedBuffer {
        var bytes = Array(text.utf8)
        defer { KeychainStore.zeroBytes(&bytes) }
        return SeedBuffer(copying: bytes)
    }

    private func settle() async {
        for _ in 0..<40 {
            await Task.yield()
        }
    }

    func testSettingDefaultsToEnabledWhenTouchIDIsEnabled() {
        let name = "TouchIDKeychainDefaults-\(UUID())"
        addTeardownBlock {
            UserDefaults().removePersistentDomain(forName: name)
        }
        let settings = AppSettings(defaults: UserDefaults(suiteName: name)!)
        XCTAssertTrue(settings.rememberPasswordWithTouchID)
        // Inactive while requireTouchID is off.
        XCTAssertFalse(settings.requireTouchID)
        XCTAssertFalse(settings.isTouchIDPasswordStorageEnabled)

        settings.requireTouchID = true
        XCTAssertTrue(settings.isTouchIDPasswordStorageEnabled)

        settings.rememberPasswordWithTouchID = false
        XCTAssertFalse(settings.isTouchIDPasswordStorageEnabled)
    }

    func testRamWipesKeepKeychainWhileForgetAuthFailedAndDisablingDeleteIt() {
        let settings = makeSettings(requireTouchID: true, rememberPasswordWithTouchID: true)
        let store = InMemoryVaultPasswordStore()
        let clock = TestClock()
        let scheduler = FakeCacheScheduler()
        let workspace = NotificationCenter()
        let distributed = NotificationCenter()
        let cache = PasswordCache(
            now: { clock.now },
            scheduler: scheduler,
            workspaceCenter: workspace,
            distributedCenter: distributed,
            vaultPasswordStore: store
        )
        cache.bind(settings: settings)

        cache.store(makeBuffer("secret-a"))
        cache.persistWarmPasswordIfEnabled(for: VaultHarness.host)
        XCTAssertTrue(cache.hasSavedKeychainPassword)
        XCTAssertEqual(store.storedPassword(for: VaultHarness.host), "secret-a")
        XCTAssertEqual(store.saveCalls, [VaultHarness.host])

        // Re-persisting the same warm password is a no-op.
        cache.persistWarmPasswordIfEnabled(for: VaultHarness.host)
        XCTAssertEqual(store.saveCalls, [VaultHarness.host])

        // RAM-only wipe triggers keep the Keychain entry intact.
        for reason: PasswordCache.WipeReason in [
            .ttlExpired, .sleep, .screenLocked, .vaultLocked, .windowClosed, .appTerminating,
        ] {
            cache.store(makeBuffer("secret-a"))
            cache.wipe(reason)
            XCTAssertFalse(cache.isWarm)
            XCTAssertTrue(cache.hasSavedKeychainPassword, "Keychain entry should survive \(reason)")
            XCTAssertEqual(store.storedPassword(for: VaultHarness.host), "secret-a")
        }

        // Forget deletes the Keychain entry even when the RAM cache is already cold.
        XCTAssertFalse(cache.isWarm)
        cache.wipe(.forgetPassword)
        XCTAssertFalse(cache.hasSavedKeychainPassword)
        XCTAssertNil(store.storedPassword(for: VaultHarness.host))

        // Re-save and verify authFailed deletes it too.
        cache.store(makeBuffer("secret-b"))
        cache.persistWarmPasswordIfEnabled(for: VaultHarness.host)
        XCTAssertTrue(cache.hasSavedKeychainPassword)
        cache.wipe(.authFailed)
        XCTAssertFalse(cache.hasSavedKeychainPassword)
        XCTAssertNil(store.storedPassword(for: VaultHarness.host))

        // Disabling Touch ID deletes saved passwords for all hosts.
        store.seed("secret-a", for: VaultHarness.host)
        store.seed("secret-other", for: VaultHarness.otherHost)
        cache.bind(settings: settings)
        XCTAssertTrue(cache.hasSavedKeychainPassword)

        settings.requireTouchID = false
        XCTAssertFalse(cache.hasSavedKeychainPassword)
        XCTAssertNil(store.storedPassword(for: VaultHarness.host))
        XCTAssertNil(store.storedPassword(for: VaultHarness.otherHost))
        XCTAssertGreaterThanOrEqual(store.deleteAllCalls, 1)
    }

    func testHostSwitchPreservesPerHostEntriesAndUpdatesAvailability() {
        let settings = makeSettings(host: VaultHarness.host, requireTouchID: true, rememberPasswordWithTouchID: true)
        let store = InMemoryVaultPasswordStore()
        store.seed("pw-a", for: VaultHarness.host)
        let cache = PasswordCache(
            now: Date.init,
            scheduler: FakeCacheScheduler(),
            workspaceCenter: NotificationCenter(),
            distributedCenter: NotificationCenter(),
            vaultPasswordStore: store
        )
        cache.bind(settings: settings)
        XCTAssertTrue(cache.hasSavedKeychainPassword)

        settings.sshTarget = VaultHarness.otherHost
        XCTAssertFalse(cache.hasSavedKeychainPassword)
        XCTAssertEqual(store.storedPassword(for: VaultHarness.host), "pw-a")

        settings.sshTarget = VaultHarness.host
        XCTAssertTrue(cache.hasSavedKeychainPassword)
    }

    func testVaultUnlockPersistsPasswordThenUnlocksWithTouchIDAfterLock() async {
        let settings = makeSettings(requireTouchID: true, rememberPasswordWithTouchID: true)
        let store = InMemoryVaultPasswordStore()
        let clock = TestClock()
        let cache = PasswordCache(
            now: { clock.now },
            scheduler: FakeCacheScheduler(),
            workspaceCenter: NotificationCenter(),
            distributedCenter: NotificationCenter(),
            vaultPasswordStore: store
        )
        cache.bind(settings: settings)

        let touchID = FakeTouchID()
        let confirmer = FakeConfirmer()
        let runners = CtlRunnerLog(cache: cache)
        var engineStatus: EngineVaultStatus? = EngineVaultStatus(live: true, locked: true, ttlSecs: nil)
        let model = VaultControlModel(
            settings: settings,
            cache: cache,
            runnerFactory: { runners.make() },
            touchID: touchID,
            confirmer: confirmer,
            engineStatus: { engineStatus },
            canControl: { true },
            pendingCount: { 0 },
            now: { clock.now }
        )
        model.hostChangeRefreshDelayNanos = 0

        // First unlock: cold cache and empty Keychain -> asks for password.
        model.requestUnlock(ttlSecs: 3600)
        XCTAssertEqual(model.phase, .awaitingPassword(.unlock(ttlSecs: 3600)))
        model.submitPassword(makeBuffer())
        await settle()

        guard let firstRunner = runners.last else {
            return XCTFail("expected unlock helper")
        }
        // Not saved yet until daemon verifies it.
        XCTAssertNil(store.storedPassword(for: VaultHarness.host))
        firstRunner.emit(.unlocked(ttlSecs: 3600, status: VaultHarness.status(locked: false, ttl: 3600)))
        firstRunner.exit(status: 0)

        XCTAssertEqual(store.storedPassword(for: VaultHarness.host), VaultHarness.password)
        XCTAssertTrue(cache.hasSavedKeychainPassword)

        // User locks the vault (wipes RAM cache, keeps Keychain copy).
        model.requestLock()
        runners.last?.emit(.locked(VaultHarness.status(locked: true)))
        runners.last?.exit(status: 0)
        XCTAssertFalse(cache.isWarm)
        XCTAssertTrue(cache.hasSavedKeychainPassword)
        XCTAssertEqual(model.cacheLine(now: clock.now), "Touch ID password saved")

        // Next unlock: no password panel, no extra confirm alert; Touch ID -> Keychain -> Unlock!
        let confirmsBefore = confirmer.confirmations.count
        let touchIDsBefore = touchID.reasons.count
        model.requestUnlock(ttlSecs: 7200)
        XCTAssertEqual(model.phase, .authorizing(.unlock(ttlSecs: 7200)))
        XCTAssertNil(model.panel)
        await settle()

        XCTAssertEqual(confirmer.confirmations.count, confirmsBefore)
        XCTAssertEqual(touchID.reasons.count, touchIDsBefore + 1)
        XCTAssertEqual(store.loadCalls, [VaultHarness.host])
        XCTAssertEqual(runners.last?.firstLine, VaultHarness.unlockLine(ttl: 7200))
        // No redundant Keychain rewrite after loading from Keychain.
        let savesBefore = store.saveCalls.count
        runners.last?.emit(.unlocked(ttlSecs: 7200, status: VaultHarness.status(locked: false, ttl: 7200)))
        runners.last?.exit(status: 0)
        XCTAssertEqual(store.saveCalls.count, savesBefore)

        // Relay-tamper warning still asks for explicit confirmation even with Touch ID saved.
        cache.wipe(.sleep)
        engineStatus = EngineVaultStatus(live: true, locked: false, ttlSecs: 3000)
        confirmer.answer = false
        let runnersBeforeTamper = runners.runners.count
        model.requestUnlock(ttlSecs: 3600)
        await settle()
        XCTAssertEqual(confirmer.confirmations.count, confirmsBefore + 1)
        XCTAssertEqual(confirmer.confirmations.last?.messageText, VaultControlModel.relayTamperWarning)
        XCTAssertEqual(runners.runners.count, runnersBeforeTamper)
    }

    func testTouchIDCancelNeverReadsKeychain() async {
        let settings = makeSettings(requireTouchID: true, rememberPasswordWithTouchID: true)
        let store = InMemoryVaultPasswordStore()
        store.seed(VaultHarness.password, for: VaultHarness.host)
        let cache = PasswordCache(
            now: Date.init,
            scheduler: FakeCacheScheduler(),
            workspaceCenter: NotificationCenter(),
            distributedCenter: NotificationCenter(),
            vaultPasswordStore: store
        )
        cache.bind(settings: settings)

        let touchID = FakeTouchID()
        touchID.result = .failure(.cancelled)
        let runners = CtlRunnerLog(cache: cache)
        let model = VaultControlModel(
            settings: settings,
            cache: cache,
            runnerFactory: { runners.make() },
            touchID: touchID,
            confirmer: FakeConfirmer(),
            engineStatus: { nil },
            canControl: { true },
            pendingCount: { 0 },
            now: Date.init
        )

        model.requestUnlock(ttlSecs: 3600)
        await settle()
        XCTAssertEqual(touchID.reasons.count, 1)
        XCTAssertTrue(store.loadCalls.isEmpty)
        XCTAssertTrue(runners.runners.isEmpty)
        XCTAssertFalse(cache.isWarm)
        XCTAssertTrue(cache.hasSavedKeychainPassword)
        XCTAssertEqual(model.errorMessage, "Touch ID cancelled")
    }

    func testAuthFailedDeletesSavedKeychainPasswordAndPromptsAgain() async {
        let settings = makeSettings(requireTouchID: true, rememberPasswordWithTouchID: true)
        let store = InMemoryVaultPasswordStore()
        store.seed("stale-password", for: VaultHarness.host)
        let cache = PasswordCache(
            now: Date.init,
            scheduler: FakeCacheScheduler(),
            workspaceCenter: NotificationCenter(),
            distributedCenter: NotificationCenter(),
            vaultPasswordStore: store
        )
        cache.bind(settings: settings)

        let touchID = FakeTouchID()
        let runners = CtlRunnerLog(cache: cache)
        let model = VaultControlModel(
            settings: settings,
            cache: cache,
            runnerFactory: { runners.make() },
            touchID: touchID,
            confirmer: FakeConfirmer(),
            engineStatus: { nil },
            canControl: { true },
            pendingCount: { 0 },
            now: Date.init
        )

        model.requestExtend(ttlSecs: 3600)
        await settle()
        guard let runner = runners.last else {
            return XCTFail("expected extend helper")
        }
        runner.emit(.error(CtlClientErrorInfo(code: "auth_failed", message: "bad password")))
        runner.exit(status: 1)

        XCTAssertFalse(cache.isWarm)
        XCTAssertFalse(cache.hasSavedKeychainPassword)
        XCTAssertNil(store.storedPassword(for: VaultHarness.host))
        XCTAssertEqual(model.phase, .awaitingPassword(.extend(ttlSecs: 3600)))
        XCTAssertNotNil(model.panel)
    }

    func testPolicyEditorAndAuditViewerLoadFromKeychainAfterTouchID() async {
        let settings = makeSettings(requireTouchID: true, rememberPasswordWithTouchID: true)
        let store = InMemoryVaultPasswordStore()
        store.seed(VaultHarness.password, for: VaultHarness.host)
        let clock = TestClock()
        let cache = PasswordCache(
            now: { clock.now },
            scheduler: FakeCacheScheduler(),
            workspaceCenter: NotificationCenter(),
            distributedCenter: NotificationCenter(),
            vaultPasswordStore: store
        )
        cache.bind(settings: settings)

        // PolicyEditorModel with cold RAM + saved Keychain password.
        let policyTouchID = FakeTouchID()
        let policyRunners = RunnerLog()
        let editor = PolicyEditorModel(
            settings: settings,
            cache: cache,
            runnerFactory: { policyRunners.make() },
            checker: FakePolicyChecker(),
            touchID: policyTouchID,
            pendingCount: { 0 },
            now: { clock.now }
        )

        editor.requestLoad()
        XCTAssertFalse(editor.needsPassword)
        await settle()
        XCTAssertEqual(policyTouchID.reasons.count, 1)
        XCTAssertEqual(store.loadCalls, [VaultHarness.host])
        XCTAssertEqual(policyRunners.runners.count, 1)

        // Wipe RAM cache, then verify AuditViewerModel also loads via Touch ID + Keychain.
        cache.wipe(.sleep)
        XCTAssertFalse(cache.isWarm)
        XCTAssertTrue(cache.hasSavedKeychainPassword)

        let auditTouchID = FakeTouchID()
        let ctlRunners = CtlRunnerLog(cache: cache)
        let audit = AuditViewerModel(
            settings: settings,
            cache: cache,
            runnerFactory: { ctlRunners.make() },
            touchID: auditTouchID,
            onRequestUnlock: {},
            now: { clock.now }
        )

        audit.windowOpened()
        XCTAssertFalse(audit.needsPassword)
        await settle()
        XCTAssertEqual(auditTouchID.reasons.count, 1)
        XCTAssertEqual(store.loadCalls, [VaultHarness.host, VaultHarness.host])
        XCTAssertEqual(ctlRunners.last?.firstLine, VaultHarness.sessionInitLine())
    }
}
