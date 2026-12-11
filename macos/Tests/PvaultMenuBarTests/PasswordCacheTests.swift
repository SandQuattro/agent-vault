import AppKit
import Combine
import Foundation
import XCTest
@testable import PvaultMenuBar

// MARK: - Shared test doubles (also used by DraftMergeTests)

/// Injected clock.
final class TestClock {
    var now: Date

    init(_ now: Date = Date(timeIntervalSince1970: 1_800_000_000)) {
        self.now = now
    }

    func advance(_ seconds: TimeInterval) {
        now = now.addingTimeInterval(seconds)
    }
}

final class FakeCacheTimer: PasswordCacheTimer {
    private(set) var cancelled = false

    func cancel() {
        cancelled = true
    }
}

/// Records every scheduled expiry and fires it on demand.
final class FakeCacheScheduler: PasswordCacheScheduler {
    struct Entry {
        let at: Date
        let fire: @MainActor () -> Void
        let timer: FakeCacheTimer
    }

    private(set) var entries: [Entry] = []

    var lastAt: Date? {
        entries.last?.at
    }

    func schedule(at: Date, _ fire: @escaping @MainActor () -> Void) -> PasswordCacheTimer {
        let timer = FakeCacheTimer()
        entries.append(Entry(at: at, fire: fire, timer: timer))
        return timer
    }

    /// Fires the most recent timer unless it was cancelled.
    @MainActor
    func fireLatest() {
        guard let entry = entries.last, !entry.timer.cancelled else { return }
        entry.fire()
    }
}

// MARK: - PasswordCacheTests

final class PasswordCacheTests: XCTestCase {
    private var suiteNames: [String] = []

    override func tearDown() {
        for name in suiteNames {
            UserDefaults().removePersistentDomain(forName: name)
        }
        suiteNames = []
        super.tearDown()
    }

    @MainActor
    private func makeSettings() -> AppSettings {
        let name = "PasswordCacheTests-\(UUID())"
        suiteNames.append(name)
        return AppSettings(defaults: UserDefaults(suiteName: name)!)
    }

    @MainActor
    private final class Harness {
        let clock: TestClock
        let scheduler: FakeCacheScheduler
        let workspaceCenter: NotificationCenter
        let distributedCenter: NotificationCenter
        let cache: PasswordCache
        var reasons: [PasswordCache.WipeReason] = []
        private var subscription: AnyCancellable?

        init() {
            let clock = TestClock()
            let scheduler = FakeCacheScheduler()
            let workspaceCenter = NotificationCenter()
            let distributedCenter = NotificationCenter()
            self.clock = clock
            self.scheduler = scheduler
            self.workspaceCenter = workspaceCenter
            self.distributedCenter = distributedCenter
            self.cache = PasswordCache(
                now: { clock.now },
                scheduler: scheduler,
                workspaceCenter: workspaceCenter,
                distributedCenter: distributedCenter
            )
            subscription = cache.wipes.sink { [unowned self] reason in
                self.reasons.append(reason)
            }
        }

        func storePassword(_ text: String = "pw") -> SeedBuffer {
            var bytes = Array(text.utf8)
            defer { KeychainStore.zeroBytes(&bytes) }
            let buffer = SeedBuffer(copying: bytes)
            cache.store(buffer)
            return buffer
        }

        func readPassword() -> String? {
            cache.withPassword { String(decoding: $0, as: UTF8.self) }
        }
    }

    @MainActor
    func testAbsoluteExpiryAt600sWithoutExtension() async {
        let h = Harness()
        let t0 = h.clock.now
        _ = h.storePassword()

        XCTAssertTrue(h.cache.isWarm)
        XCTAssertEqual(PasswordCache.ttl, 600)
        XCTAssertEqual(h.cache.expiresAt, t0.addingTimeInterval(600))
        XCTAssertEqual(h.scheduler.lastAt, t0.addingTimeInterval(600))

        h.clock.advance(599)
        XCTAssertEqual(h.readPassword(), "pw")
        // Use does not extend the TTL.
        XCTAssertEqual(h.cache.expiresAt, t0.addingTimeInterval(600))
        XCTAssertEqual(h.scheduler.entries.count, 1)

        // The timer wipes while idle.
        h.scheduler.fireLatest()
        XCTAssertFalse(h.cache.isWarm)
        XCTAssertNil(h.cache.expiresAt)
        XCTAssertEqual(h.reasons, [.ttlExpired])
        XCTAssertNil(h.readPassword())
    }

    @MainActor
    func testUseAtExpiryReturnsNilAndWipes() async {
        let h = Harness()
        _ = h.storePassword()
        h.clock.advance(600)
        XCTAssertNil(h.readPassword())
        XCTAssertFalse(h.cache.isWarm)
        XCTAssertEqual(h.reasons, [.ttlExpired])
    }

    @MainActor
    func testStoreReplacesPreviousBufferAndRestartsTTL() async {
        let h = Harness()
        let first = h.storePassword("first")
        h.clock.advance(100)
        let t1 = h.clock.now
        _ = h.storePassword("second")

        first.withUnsafeBytes { XCTAssertTrue($0.allSatisfy { $0 == 0 }) }
        XCTAssertEqual(h.readPassword(), "second")
        XCTAssertEqual(h.cache.expiresAt, t1.addingTimeInterval(600))
        XCTAssertEqual(h.scheduler.entries.count, 2)
        XCTAssertTrue(h.scheduler.entries[0].timer.cancelled)
        XCTAssertEqual(h.reasons, [])

        // A stale timer from the first store never wipes the new password.
        h.scheduler.entries[0].fire()
        XCTAssertTrue(h.cache.isWarm)
    }

    @MainActor
    func testWipeOnWillSleep() async {
        let h = Harness()
        _ = h.storePassword()
        h.workspaceCenter.post(name: NSWorkspace.willSleepNotification, object: nil)
        XCTAssertFalse(h.cache.isWarm)
        XCTAssertEqual(h.reasons, [.sleep])
    }

    @MainActor
    func testWipeOnScreenLocked() async {
        let h = Harness()
        _ = h.storePassword()
        h.distributedCenter.post(name: Notification.Name("com.apple.screenIsLocked"), object: nil)
        XCTAssertFalse(h.cache.isWarm)
        XCTAssertEqual(h.reasons, [.screenLocked])
    }

    @MainActor
    func testWipeOnForgetPassword() async {
        let h = Harness()
        _ = h.storePassword()
        h.cache.wipe(.forgetPassword)
        XCTAssertFalse(h.cache.isWarm)
        XCTAssertEqual(h.reasons, [.forgetPassword])
        XCTAssertTrue(h.scheduler.entries[0].timer.cancelled)
    }

    @MainActor
    func testVaultLockedReason() async {
        let h = Harness()
        let buffer = h.storePassword()
        h.cache.wipe(.vaultLocked)
        XCTAssertFalse(h.cache.isWarm)
        XCTAssertNil(h.cache.expiresAt)
        XCTAssertEqual(h.reasons, [.vaultLocked])
        XCTAssertTrue(h.scheduler.entries[0].timer.cancelled)
        buffer.withUnsafeBytes { XCTAssertTrue($0.allSatisfy { $0 == 0 }) }
    }

    @MainActor
    func testSeveralSubscribersEachGetOneEventPerTransition() async {
        let h = Harness()
        var first: [PasswordCache.WipeReason] = []
        var second: [PasswordCache.WipeReason] = []
        var stateSeenBySubscriber: [Bool] = []
        let a = h.cache.wipes.sink { [cache = h.cache] reason in
            // Sent after the buffer is zeroed and `isWarm` is false.
            stateSeenBySubscriber.append(cache.isWarm)
            first.append(reason)
        }
        let b = h.cache.wipes.sink { reason in
            second.append(reason)
        }
        defer {
            a.cancel()
            b.cancel()
        }

        _ = h.storePassword()
        h.workspaceCenter.post(name: NSWorkspace.willSleepNotification, object: nil)
        XCTAssertEqual(first, [.sleep])
        XCTAssertEqual(second, [.sleep])
        XCTAssertEqual(stateSeenBySubscriber, [false])

        // A second wipe while cold sends nothing.
        h.cache.wipe(.sleep)
        h.cache.wipe(.forgetPassword)
        XCTAssertEqual(first, [.sleep])
        XCTAssertEqual(second, [.sleep])
        XCTAssertEqual(h.reasons, [.sleep])
    }

    @MainActor
    func testColdCacheWipeSendsNothing() async {
        let h = Harness()
        var received: [PasswordCache.WipeReason] = []
        let sub = h.cache.wipes.sink { received.append($0) }
        defer { sub.cancel() }

        for reason: PasswordCache.WipeReason in [
            .ttlExpired, .sleep, .screenLocked, .vaultLocked, .forgetPassword,
            .authFailed, .touchIDDisabled, .hostChanged, .windowClosed, .appTerminating,
        ] {
            h.cache.wipe(reason)
        }
        XCTAssertFalse(h.cache.isWarm)
        XCTAssertEqual(received, [])
        XCTAssertEqual(h.reasons, [])
    }

    @MainActor
    func testWipeOnAuthFailed() async {
        let h = Harness()
        _ = h.storePassword()
        h.cache.wipe(.authFailed)
        XCTAssertEqual(h.reasons, [.authFailed])
    }

    @MainActor
    func testWipeIsIdempotent() async {
        let h = Harness()
        h.cache.wipe(.forgetPassword)
        XCTAssertEqual(h.reasons, [])
        _ = h.storePassword()
        h.cache.wipe(.forgetPassword)
        h.cache.wipe(.sleep)
        XCTAssertEqual(h.reasons, [.forgetPassword])
    }

    @MainActor
    func testWipeOnTouchIDDisabled() async {
        let h = Harness()
        let settings = makeSettings()
        settings.requireTouchID = false
        h.cache.bind(settings: settings)
        _ = h.storePassword()

        // false → true does not wipe.
        settings.requireTouchID = true
        XCTAssertTrue(h.cache.isWarm)

        settings.requireTouchID = false
        XCTAssertFalse(h.cache.isWarm)
        XCTAssertEqual(h.reasons, [.touchIDDisabled])
    }

    @MainActor
    func testWipeOnSSHTargetChange() async {
        let h = Harness()
        let settings = makeSettings()
        settings.sshTarget = "alice@host-a"
        h.cache.bind(settings: settings)
        _ = h.storePassword()

        settings.sshTarget = "alice@host-a"
        XCTAssertTrue(h.cache.isWarm)

        settings.sshTarget = "alice@host-b"
        XCTAssertFalse(h.cache.isWarm)
        XCTAssertEqual(h.reasons, [.hostChanged])

        _ = h.storePassword()
        settings.remoteBin = "/opt/pvault"
        XCTAssertFalse(h.cache.isWarm)
        XCTAssertEqual(h.reasons, [.hostChanged, .hostChanged])
    }

    @MainActor
    func testWipeOnTerminate() async {
        let h = Harness()
        _ = h.storePassword()
        h.cache.wipe(.appTerminating)
        XCTAssertFalse(h.cache.isWarm)
        XCTAssertEqual(h.reasons, [.appTerminating])
    }

    @MainActor
    func testBufferReadsAllZeroAfterWipe() async {
        let h = Harness()
        let buffer = h.storePassword("correct horse battery staple")
        buffer.withUnsafeBytes { XCTAssertFalse($0.allSatisfy { $0 == 0 }) }
        h.cache.wipe(.windowClosed)
        XCTAssertEqual(buffer.count, "correct horse battery staple".utf8.count)
        buffer.withUnsafeBytes { XCTAssertTrue($0.allSatisfy { $0 == 0 }) }
        XCTAssertEqual(h.reasons, [.windowClosed])
    }
}
