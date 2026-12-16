import Combine
import Foundation
import XCTest
@testable import PvaultMenuBar

// MARK: - Test doubles

/// Records what the model hands `ctl-client` and lets the test inject events and the exit.
@MainActor
final class FakeCtlRunner: CtlClientRunning {
    private(set) var arguments: [String] = []
    /// A copy of the first line, taken before the caller zeroes its buffer.
    private(set) var firstLine: [UInt8] = []
    /// `cache.isWarm` when `start` ran (`nil` without a cache).
    private(set) var cacheWarmAtStart: Bool?
    private(set) var commands: [CtlClientCommand] = []
    /// Raw copies of lines passed through `sendSecretLine`, captured before the buffer is swapped.
    private(set) var secretLines: [[UInt8]] = []
    private(set) var stdinClosed = false
    private(set) var terminated = false
    var startError: Error?

    private let cache: PasswordCache?
    private var onEvent: (@MainActor (CtlClientEvent) -> Void)?
    private var onExit: (@MainActor (Int32, String?) -> Void)?

    init(cache: PasswordCache?) {
        self.cache = cache
    }

    func start(
        arguments: [String],
        firstLine: inout [UInt8],
        onEvent: @escaping @MainActor (CtlClientEvent) -> Void,
        onExit: @escaping @MainActor (Int32, String?) -> Void
    ) throws {
        if let startError {
            throw startError
        }
        self.arguments = arguments
        // A fresh buffer, never shared with the caller's.
        self.firstLine = firstLine.map { $0 }
        cacheWarmAtStart = cache?.isWarm
        self.onEvent = onEvent
        self.onExit = onExit
    }

    func send(_ command: CtlClientCommand) {
        commands.append(command)
    }

    func sendSecretLine(_ bytes: inout [UInt8]) {
        secretLines.append(bytes.map { $0 })
        KeychainStore.zeroBytes(&bytes)
        bytes = []
    }

    var secretLineTexts: [String] {
        secretLines.map { String(decoding: $0, as: UTF8.self) }
    }

    func closeStdin() {
        stdinClosed = true
    }

    func terminate() {
        terminated = true
    }

    var firstLineText: String {
        String(decoding: firstLine, as: UTF8.self)
    }

    func emit(_ event: CtlClientEvent) {
        onEvent?(event)
    }

    func exit(status: Int32 = 0, stderr: String? = nil) {
        onExit?(status, stderr)
    }
}

@MainActor
final class CtlRunnerLog {
    private(set) var runners: [FakeCtlRunner] = []
    private let cache: PasswordCache?

    init(cache: PasswordCache?) {
        self.cache = cache
    }

    var last: FakeCtlRunner? {
        runners.last
    }

    func make() -> CtlClientRunning {
        let runner = FakeCtlRunner(cache: cache)
        runners.append(runner)
        return runner
    }
}

/// Records confirmations and returns a scripted answer.
@MainActor
final class FakeConfirmer: VaultConfirming {
    var answer = true
    private(set) var confirmations: [VaultConfirmation] = []

    func confirm(_ c: VaultConfirmation) -> Bool {
        confirmations.append(c)
        return answer
    }
}

/// Values the model's closures read; tests change them between steps.
@MainActor
final class VaultHarnessState {
    var engine: EngineVaultStatus?
    var canControl = true
    var pending = 0
    var popoverOpens = 0
}

@MainActor
final class VaultHarness {
    nonisolated static let host = "alice@vault-host"
    nonisolated static let otherHost = "bob@other-host"
    nonisolated static let saltA = "00112233445566778899aabbccddeeff"
    nonisolated static let saltB = "0123456789abcdeffedcba9876543210"
    nonisolated static let password = "fixture-password"

    let suiteName: String
    let settings: AppSettings
    let clock: TestClock
    let cache: PasswordCache
    let touchID: FakeTouchID
    let confirmer: FakeConfirmer
    let runners: CtlRunnerLog
    let state: VaultHarnessState
    let model: VaultControlModel
    private(set) var wipeReasons: [PasswordCache.WipeReason] = []
    private var subscription: AnyCancellable?

    init(requireTouchID: Bool = false) {
        let suiteName = "VaultControlTests-\(UUID())"
        let settings = AppSettings(defaults: UserDefaults(suiteName: suiteName)!)
        settings.sshTarget = VaultHarness.host
        settings.remoteBin = "pvault"
        settings.requireTouchID = requireTouchID
        let clock = TestClock()
        let cache = PasswordCache(
            now: { clock.now },
            scheduler: FakeCacheScheduler(),
            workspaceCenter: NotificationCenter(),
            distributedCenter: NotificationCenter()
        )
        let touchID = FakeTouchID()
        let confirmer = FakeConfirmer()
        let runners = CtlRunnerLog(cache: cache)
        let state = VaultHarnessState()
        let model = VaultControlModel(
            settings: settings,
            cache: cache,
            runnerFactory: { runners.make() },
            touchID: touchID,
            confirmer: confirmer,
            engineStatus: { state.engine },
            canControl: { state.canControl },
            pendingCount: { state.pending },
            now: { clock.now }
        )
        model.onOpenPopover = {
            state.popoverOpens += 1
        }
        // `testHostChangeRefreshIsDebounced` sets its own delay.
        model.hostChangeRefreshDelayNanos = 0
        self.suiteName = suiteName
        self.settings = settings
        self.clock = clock
        self.cache = cache
        self.touchID = touchID
        self.confirmer = confirmer
        self.runners = runners
        self.state = state
        self.model = model
        self.subscription = cache.wipes.sink { [unowned self] reason in
            self.wipeReasons.append(reason)
        }
    }

    func buffer(_ text: String = VaultHarness.password) -> SeedBuffer {
        var bytes = Array(text.utf8)
        defer { KeychainStore.zeroBytes(&bytes) }
        return SeedBuffer(copying: bytes)
    }

    func warmCache() {
        cache.store(buffer())
    }

    /// Lets Touch ID gate tasks and the host-change refresh run.
    func settle() async {
        for _ in 0..<40 {
            await Task.yield()
        }
    }

    static func status(
        locked: Bool,
        ttl: UInt64? = nil,
        pending: UInt32 = 0,
        cap: UInt64? = nil
    ) -> CtlStatus {
        CtlStatus(
            locked: locked,
            ttlRemainingSecs: ttl,
            mlock: "locked",
            pendingApprovals: pending,
            kdfId: 2,
            weakPassword: false,
            signerFingerprint: "1A2B-F809",
            generation: 42,
            daemonPid: 4242,
            sessionTtlCapSecs: cap
        )
    }

    static func unlockLine(ttl: UInt64) -> [UInt8] {
        let pw = Array(password.utf8)
        return pw.withUnsafeBufferPointer { CtlUnlockLine.build(password: $0, ttlSecs: ttl) }
    }

    static func sessionInitLine() -> [UInt8] {
        let pw = Array(password.utf8)
        return pw.withUnsafeBufferPointer { CtlInitLine.build(password: $0) }
    }

    static func baseArguments(host: String = VaultHarness.host) -> [String] {
        ["ctl-client", "--ssh", host, "--remote-bin", "pvault"]
    }
}

// MARK: - VaultControlTests

@MainActor
final class VaultControlTests: XCTestCase {
    private func makeHarness(requireTouchID: Bool = false) -> VaultHarness {
        let h = VaultHarness(requireTouchID: requireTouchID)
        let name = h.suiteName
        addTeardownBlock {
            UserDefaults().removePersistentDomain(forName: name)
        }
        return h
    }

    private func passwordRequest(_ h: VaultHarness) -> VaultPasswordRequest? {
        if case .password(let request) = h.model.panel {
            return request
        }
        return nil
    }

    func testTouchIDUnavailableRefusesBeforePasswordPanel() async {
        let h = makeHarness(requireTouchID: true)
        h.touchID.available = false

        h.model.requestUnlock(ttlSecs: 3600)
        XCTAssertEqual(h.model.errorMessage, TouchIDGate.controlUnavailableMessage)
        XCTAssertNil(h.model.panel)
        XCTAssertEqual(h.model.phase, .idle)

        h.model.requestExtend(ttlSecs: 3600)
        XCTAssertEqual(h.model.errorMessage, TouchIDGate.controlUnavailableMessage)
        XCTAssertNil(h.model.panel)

        // Warm: still refused before the ROOT confirmation.
        h.warmCache()
        h.model.requestUnlock(ttlSecs: 3600)
        await h.settle()
        XCTAssertEqual(h.model.errorMessage, TouchIDGate.controlUnavailableMessage)
        XCTAssertTrue(h.confirmer.confirmations.isEmpty)
        XCTAssertTrue(h.runners.runners.isEmpty)
        XCTAssertTrue(h.touchID.reasons.isEmpty)
        XCTAssertTrue(h.cache.isWarm)
    }

    func testWarmCacheUnlockRequiresRootConfirmation() async {
        let h = makeHarness()
        h.warmCache()

        h.confirmer.answer = false
        h.model.requestUnlock(ttlSecs: 3600)
        XCTAssertEqual(h.confirmer.confirmations.count, 1)
        let refused = h.confirmer.confirmations[0]
        XCTAssertEqual(refused.messageText, "Unlock vault on alice@vault-host using the cached password?")
        XCTAssertTrue(refused.informativeText.hasPrefix(
            "This sends a derived key (ROOT) through the host relay, like `pvault unlock` over SSH."
        ))
        XCTAssertEqual(refused.confirmTitle, "Unlock")
        XCTAssertTrue(h.runners.runners.isEmpty)
        XCTAssertTrue(h.cache.isWarm)
        XCTAssertNil(h.model.panel)
        XCTAssertEqual(h.model.phase, .idle)

        h.confirmer.answer = true
        h.model.requestUnlock(ttlSecs: 3600)
        XCTAssertEqual(h.confirmer.confirmations.count, 2)
        guard let runner = h.runners.last else {
            return XCTFail("no helper spawned")
        }
        XCTAssertEqual(runner.firstLine, VaultHarness.unlockLine(ttl: 3600))
        XCTAssertEqual(runner.arguments, VaultHarness.baseArguments())
        XCTAssertEqual(h.model.phase, .unlocking)
        XCTAssertNil(h.model.panel)

        runner.emit(.kdf(salt: VaultHarness.saltA, kdfId: 2, locked: true))
        runner.emit(.unlocked(ttlSecs: 3600, status: VaultHarness.status(locked: false, ttl: 3600)))
        XCTAssertEqual(h.model.snapshot?.status.locked, false)
        XCTAssertEqual(h.model.snapshot?.authenticated, false)
        XCTAssertTrue(runner.stdinClosed)
        XCTAssertEqual(h.state.popoverOpens, 1)
        runner.exit(status: 0)
        XCTAssertEqual(h.model.phase, .idle)
        XCTAssertEqual(h.state.popoverOpens, 1)
        XCTAssertNil(h.model.errorMessage)
        XCTAssertTrue(h.cache.isWarm)
    }

    func testApproverReadyMismatchWarnsInAlertAndPrompt() {
        let h = makeHarness()
        h.state.engine = EngineVaultStatus(live: true, locked: false, ttlSecs: 600)

        // Warm: the alert leads with the relay warning.
        h.warmCache()
        h.confirmer.answer = false
        h.model.requestUnlock(ttlSecs: 28800)
        let alert = h.confirmer.confirmations.last
        XCTAssertEqual(alert?.messageText, VaultControlModel.relayTamperWarning)
        XCTAssertEqual(alert?.informativeText.hasPrefix("Unlock vault on alice@vault-host using the cached password?"), true)
        XCTAssertEqual(alert?.confirmTitle, "Unlock")
        XCTAssertTrue(h.runners.runners.isEmpty)

        // Cold: the password panel carries the warning.
        h.cache.wipe(.forgetPassword)
        h.model.requestUnlock(ttlSecs: 28800)
        XCTAssertEqual(passwordRequest(h)?.warning, VaultControlModel.relayTamperWarning)
        XCTAssertEqual(passwordRequest(h)?.operation, .unlock(ttlSecs: 28800))
        h.model.cancelPanel()

        // No mismatch: no warning.
        h.state.engine = EngineVaultStatus(live: true, locked: true, ttlSecs: nil)
        h.model.requestUnlock(ttlSecs: 28800)
        XCTAssertNotNil(passwordRequest(h))
        XCTAssertNil(passwordRequest(h)?.warning)
        h.model.cancelPanel()

        h.state.engine = nil
        h.warmCache()
        h.model.requestUnlock(ttlSecs: 28800)
        XCTAssertEqual(
            h.confirmer.confirmations.last?.messageText,
            "Unlock vault on alice@vault-host using the cached password?"
        )

        // +TTL never carries the warning.
        h.state.engine = EngineVaultStatus(live: true, locked: false, ttlSecs: 600)
        h.cache.wipe(.forgetPassword)
        h.model.requestExtend(ttlSecs: 3600)
        XCTAssertNil(passwordRequest(h)?.warning)
    }

    func testUnpinnedHostNotesInUnlockPromptAndAlert() {
        let h = makeHarness()

        // Unpinned, cold.
        h.model.requestUnlock(ttlSecs: 3600)
        let request = passwordRequest(h)
        XCTAssertEqual(request?.title, "Unlock vault")
        XCTAssertEqual(
            request?.purposeNote,
            "Unlock sends a derived key (ROOT) through the host relay, like `pvault unlock` over SSH. A compromised host account can capture ROOT (exposing vault secrets and signing/audit keys until rotated and the vault is re-created). Host KDF is not yet pinned."
        )
        XCTAssertEqual(request?.touchIDNote, "Touch ID is required before the vault is unlocked.")
        XCTAssertNil(request?.warning)
        h.model.cancelPanel()

        // Unpinned, warm.
        h.warmCache()
        h.confirmer.answer = false
        h.model.requestUnlock(ttlSecs: 3600)
        XCTAssertEqual(
            h.confirmer.confirmations.last?.informativeText,
            "This sends a derived key (ROOT) through the host relay, like `pvault unlock` over SSH. Host KDF not yet pinned."
        )

        // Pinned: no notes, and the pin is passed.
        h.settings.setKdfPin(VaultHarness.saltA + ":2", for: VaultHarness.host)
        h.model.requestUnlock(ttlSecs: 3600)
        XCTAssertEqual(
            h.confirmer.confirmations.last?.informativeText,
            "This sends a derived key (ROOT) through the host relay, like `pvault unlock` over SSH."
        )
        h.cache.wipe(.forgetPassword)
        h.model.requestUnlock(ttlSecs: 3600)
        XCTAssertEqual(passwordRequest(h)?.purposeNote, VaultControlModel.unlockPurposeNote)
        h.model.submitPassword(h.buffer())
        XCTAssertEqual(
            h.runners.last?.arguments,
            VaultHarness.baseArguments() + ["--kdf-pin", VaultHarness.saltA + ":2"]
        )

        // The +TTL prompt.
        h.runners.last?.exit(status: 1)
        h.cache.wipe(.forgetPassword)
        h.model.requestExtend(ttlSecs: 900)
        XCTAssertEqual(passwordRequest(h)?.title, "Vault password")
        XCTAssertEqual(passwordRequest(h)?.purposeNote, "It never crosses SSH; only a proof derived from it does.")
        XCTAssertEqual(passwordRequest(h)?.touchIDNote, "Touch ID is required before this action runs.")
    }

    func testCancelKeepsCache() async {
        // Panel cancel (cold): nothing starts.
        let h = makeHarness(requireTouchID: true)
        h.model.requestExtend(ttlSecs: 3600)
        XCTAssertEqual(h.model.phase, .awaitingPassword(.extend(ttlSecs: 3600)))
        h.model.cancelPanel()
        XCTAssertNil(h.model.panel)
        XCTAssertEqual(h.model.phase, .idle)
        XCTAssertTrue(h.runners.runners.isEmpty)

        // KDF panel cancel (warm): the cache stays warm.
        h.warmCache()
        h.model.requestExtend(ttlSecs: 3600)
        await h.settle()
        guard let runner = h.runners.last else {
            return XCTFail("no helper spawned")
        }
        runner.emit(.error(CtlClientErrorInfo(
            code: "kdf_pin_mismatch",
            message: "kdf mismatch",
            salt: VaultHarness.saltB,
            kdfId: 2
        )))
        runner.exit(status: 1)
        XCTAssertNotNil(h.model.panel)
        h.model.cancelPanel()
        XCTAssertNil(h.model.panel)
        XCTAssertTrue(h.cache.isWarm)
        XCTAssertEqual(h.runners.runners.count, 1)
        // Cancelling does not trust the observed values: a later run passes no pin.
        h.model.requestExtend(ttlSecs: 3600)
        await h.settle()
        XCTAssertEqual(h.runners.last?.arguments, VaultHarness.baseArguments())
        h.runners.last?.exit(status: 1)

        // Confirmation refusal.
        let before = h.runners.runners.count
        h.confirmer.answer = false
        h.model.requestUnlock(ttlSecs: 3600)
        await h.settle()
        XCTAssertEqual(h.runners.runners.count, before)
        XCTAssertTrue(h.cache.isWarm)

        // Touch ID cancel.
        h.touchID.result = .failure(.cancelled)
        h.model.requestExtend(ttlSecs: 3600)
        XCTAssertEqual(h.model.phase, .authorizing(.extend(ttlSecs: 3600)))
        await h.settle()
        XCTAssertEqual(h.runners.runners.count, before)
        XCTAssertTrue(h.cache.isWarm)
        XCTAssertEqual(h.model.errorMessage, "Touch ID cancelled")
        XCTAssertEqual(h.model.phase, .idle)
        XCTAssertTrue(h.wipeReasons.isEmpty)
    }

    private func assertWrongPasswordWipes(code: String) async {
        let h = makeHarness()
        h.warmCache()
        h.model.requestUnlock(ttlSecs: 900)
        guard let runner = h.runners.last else {
            return XCTFail("no helper spawned")
        }
        runner.emit(.kdf(salt: VaultHarness.saltA, kdfId: 2, locked: true))
        runner.emit(.error(CtlClientErrorInfo(code: code, message: "wrong password")))
        XCTAssertFalse(h.cache.isWarm)
        XCTAssertEqual(h.wipeReasons, [.authFailed])
        XCTAssertEqual(h.model.errorMessage, "Wrong vault password")
        XCTAssertEqual(passwordRequest(h)?.operation, .unlock(ttlSecs: 900))
        XCTAssertEqual(h.model.phase, .awaitingPassword(.unlock(ttlSecs: 900)))
        XCTAssertNil(h.settings.kdfPin(for: VaultHarness.host))
        // The late exit of the dead helper changes nothing.
        runner.exit(status: 1)
        XCTAssertEqual(h.model.phase, .awaitingPassword(.unlock(ttlSecs: 900)))

        // Retrying with the panel runs the same operation.
        h.model.submitPassword(h.buffer())
        XCTAssertEqual(h.runners.runners.count, 2)
        XCTAssertEqual(h.runners.last?.firstLine, VaultHarness.unlockLine(ttl: 900))
    }

    func testAuthFailedWipesCache() async {
        await assertWrongPasswordWipes(code: "auth_failed")
    }

    func testWrongPasswordOrTamperedWipesCache() async {
        await assertWrongPasswordWipes(code: "wrong_password_or_tampered")
    }

    func testRateLimitedKeepsCache() {
        let h = makeHarness()
        h.warmCache()
        h.model.requestExtend(ttlSecs: 3600)
        guard let runner = h.runners.last else {
            return XCTFail("no helper spawned")
        }
        runner.emit(.error(CtlClientErrorInfo(code: "rate_limited", message: "slow down", retryAfterSecs: 30)))
        runner.exit(status: 1)
        XCTAssertEqual(h.model.errorMessage, "Too many failed attempts; retry in 30s")
        XCTAssertTrue(h.cache.isWarm)
        XCTAssertNil(h.model.panel)
        XCTAssertEqual(h.model.phase, .idle)
        XCTAssertTrue(h.wipeReasons.isEmpty)
    }

    func testKdfPinMismatchTrustAndRetryPassesObservedPin() {
        let h = makeHarness()
        let pinned = VaultHarness.saltA + ":2"
        let observed = VaultHarness.saltB + ":2"
        h.settings.setKdfPin(pinned, for: VaultHarness.host)
        h.warmCache()

        h.model.requestExtend(ttlSecs: 3600)
        guard let first = h.runners.last else {
            return XCTFail("no helper spawned")
        }
        XCTAssertEqual(first.arguments, VaultHarness.baseArguments() + ["--kdf-pin", pinned])
        first.emit(.error(CtlClientErrorInfo(
            code: "kdf_pin_mismatch",
            message: "kdf parameters differ",
            salt: VaultHarness.saltB,
            kdfId: 2
        )))
        XCTAssertEqual(
            h.model.panel,
            .kdfMismatch(
                KdfMismatchInfo(pinned: pinned, observedSalt: VaultHarness.saltB, observedKdfId: 2),
                .extend(ttlSecs: 3600)
            )
        )
        first.exit(status: 1)
        XCTAssertTrue(h.cache.isWarm)

        h.model.trustAndRetry()
        XCTAssertNil(h.model.panel)
        XCTAssertEqual(h.runners.runners.count, 2)
        guard let retry = h.runners.last else {
            return XCTFail("no retry")
        }
        XCTAssertEqual(retry.arguments, VaultHarness.baseArguments() + ["--kdf-pin", observed])
        XCTAssertEqual(retry.firstLine, VaultHarness.sessionInitLine())

        retry.emit(.kdf(salt: VaultHarness.saltB, kdfId: 2, locked: false))
        retry.emit(.ready(.session))
        XCTAssertEqual(h.settings.kdfPin(for: VaultHarness.host), observed)
        XCTAssertEqual(retry.commands, [.extendTtl(3600)])

        // The override is used once.
        retry.emit(.ttlExtended(ttlSecs: 3600, status: VaultHarness.status(locked: false, ttl: 3600)))
        retry.exit(status: 0)
        h.model.requestExtend(ttlSecs: 3600)
        XCTAssertEqual(h.runners.last?.arguments, VaultHarness.baseArguments() + ["--kdf-pin", observed])
    }

    func testPinSavedOnlyAfterSessionOrAlreadyUnlocked() async {
        let h = makeHarness()
        let pinA = VaultHarness.saltA + ":2"
        let pinB = VaultHarness.saltB + ":2"

        // `unlocked` never saves a pin.
        h.warmCache()
        h.model.requestUnlock(ttlSecs: 28800)
        guard let unlock = h.runners.last else {
            return XCTFail("no helper spawned")
        }
        unlock.emit(.kdf(salt: VaultHarness.saltA, kdfId: 2, locked: true))
        unlock.emit(.unlocked(ttlSecs: 28800, status: VaultHarness.status(locked: false, ttl: 28800)))
        unlock.exit(status: 0)
        XCTAssertNil(h.settings.kdfPin(for: VaultHarness.host))

        // The next +TTL `ready{session}` saves it.
        h.model.requestExtend(ttlSecs: 3600)
        guard let extend = h.runners.last, extend !== unlock else {
            return XCTFail("no helper spawned")
        }
        XCTAssertEqual(extend.arguments, VaultHarness.baseArguments())
        extend.emit(.kdf(salt: VaultHarness.saltA, kdfId: 2, locked: false))
        XCTAssertNil(h.settings.kdfPin(for: VaultHarness.host))
        extend.emit(.ready(.session))
        XCTAssertEqual(h.settings.kdfPin(for: VaultHarness.host), pinA)
        extend.emit(.ttlExtended(ttlSecs: 3600, status: VaultHarness.status(locked: false, ttl: 3600)))
        extend.exit(status: 0)

        // A fresh host: `already_unlocked` saves it.
        h.settings.sshTarget = VaultHarness.otherHost
        await h.settle()
        if let refresh = h.runners.last, refresh !== extend {
            refresh.emit(.ready(.none))
            refresh.emit(.status(VaultHarness.status(locked: true), authenticated: false))
            refresh.exit(status: 0)
        }
        XCTAssertEqual(h.model.phase, .idle)
        h.warmCache()
        h.model.requestUnlock(ttlSecs: 3600)
        guard let already = h.runners.last else {
            return XCTFail("no helper spawned")
        }
        XCTAssertEqual(already.arguments, VaultHarness.baseArguments(host: VaultHarness.otherHost))
        already.emit(.kdf(salt: VaultHarness.saltB, kdfId: 2, locked: false))
        already.emit(.alreadyUnlocked(VaultHarness.status(locked: false, ttl: 100)))
        XCTAssertEqual(h.settings.kdfPin(for: VaultHarness.otherHost), pinB)
        XCTAssertEqual(h.settings.kdfPin(for: VaultHarness.host), pinA)
        XCTAssertEqual(h.model.snapshot?.authenticated, true)
        XCTAssertEqual(
            h.model.notice,
            "The vault is already unlocked on bob@other-host; use +TTL to change how long it stays unlocked."
        )
        XCTAssertTrue(already.stdinClosed)
        already.exit(status: 0)

        // An existing pin is not overwritten without Trust & Retry.
        h.model.requestExtend(ttlSecs: 900)
        guard let again = h.runners.last, again !== already else {
            return XCTFail("no helper spawned")
        }
        XCTAssertEqual(again.arguments, VaultHarness.baseArguments(host: VaultHarness.otherHost) + ["--kdf-pin", pinB])
        again.emit(.kdf(salt: VaultHarness.saltA, kdfId: 1, locked: false))
        again.emit(.ready(.session))
        XCTAssertEqual(h.settings.kdfPin(for: VaultHarness.otherHost), pinB)
    }

    func testUnlockTrustAndRetryDoesNotPersistPin() {
        let h = makeHarness()
        let pinned = VaultHarness.saltA + ":2"
        let observed = VaultHarness.saltB + ":2"
        h.settings.setKdfPin(pinned, for: VaultHarness.host)
        h.warmCache()

        h.model.requestUnlock(ttlSecs: 3600)
        guard let first = h.runners.last else {
            return XCTFail("no helper spawned")
        }
        first.emit(.error(CtlClientErrorInfo(
            code: "kdf_pin_mismatch",
            message: "kdf parameters differ",
            salt: VaultHarness.saltB,
            kdfId: 2
        )))
        first.exit(status: 1)
        guard case .kdfMismatch(_, let op) = h.model.panel else {
            return XCTFail("no KDF panel")
        }
        XCTAssertEqual(op, .unlock(ttlSecs: 3600))

        h.model.trustAndRetry()
        guard let retry = h.runners.last, retry !== first else {
            return XCTFail("no retry")
        }
        XCTAssertEqual(retry.arguments, VaultHarness.baseArguments() + ["--kdf-pin", observed])
        XCTAssertEqual(retry.firstLine, VaultHarness.unlockLine(ttl: 3600))
        retry.emit(.kdf(salt: VaultHarness.saltB, kdfId: 2, locked: true))
        retry.emit(.unlocked(ttlSecs: 3600, status: VaultHarness.status(locked: false, ttl: 3600)))
        retry.exit(status: 0)
        XCTAssertEqual(h.settings.kdfPin(for: VaultHarness.host), pinned)

        // The next run uses the stored pin again (so the next session op re-prompts once).
        h.model.requestExtend(ttlSecs: 3600)
        XCTAssertEqual(h.runners.last?.arguments, VaultHarness.baseArguments() + ["--kdf-pin", pinned])
    }

    func testLockConfirmedRunsInitAndLock() {
        let h = makeHarness()

        // Refused: nothing happens.
        h.warmCache()
        h.confirmer.answer = false
        h.model.requestLock()
        XCTAssertTrue(h.runners.runners.isEmpty)
        XCTAssertTrue(h.cache.isWarm)

        // N = max(snapshot pending, visible pending).
        h.model.refresh()
        h.runners.last?.emit(.ready(.none))
        h.runners.last?.emit(.status(VaultHarness.status(locked: false, pending: 5), authenticated: false))
        h.runners.last?.exit(status: 0)
        h.state.pending = 2

        h.confirmer.answer = true
        h.model.requestLock()
        let confirmation = h.confirmer.confirmations.last
        XCTAssertEqual(confirmation?.messageText, "Lock the vault on alice@vault-host?")
        XCTAssertEqual(
            confirmation?.informativeText,
            "Agents lose access at once. 5 pending approvals are cancelled. The cached password on this Mac is wiped."
        )
        XCTAssertEqual(confirmation?.confirmTitle, "Lock")
        XCTAssertFalse(h.cache.isWarm)
        XCTAssertEqual(h.wipeReasons, [.vaultLocked])

        guard let runner = h.runners.last else {
            return XCTFail("no helper spawned")
        }
        XCTAssertEqual(runner.firstLineText, "{\"cmd\":\"init\"}\n")
        XCTAssertEqual(runner.arguments, VaultHarness.baseArguments())
        XCTAssertEqual(h.model.phase, .locking)
        XCTAssertTrue(h.touchID.reasons.isEmpty)
        runner.emit(.ready(.none))
        XCTAssertEqual(runner.commands, [.lock])
        runner.emit(.locked(VaultHarness.status(locked: true)))
        XCTAssertEqual(h.model.snapshot?.status.locked, true)
        XCTAssertEqual(h.model.snapshot?.authenticated, false)
        XCTAssertTrue(runner.stdinClosed)
        XCTAssertEqual(h.state.popoverOpens, 1)
        runner.exit(status: 0)
        XCTAssertEqual(h.model.phase, .idle)
        XCTAssertEqual(h.state.popoverOpens, 1)
        XCTAssertNil(h.model.errorMessage)

        // Visible pending wins when larger.
        h.state.pending = 9
        h.model.requestLock()
        XCTAssertEqual(
            h.confirmer.confirmations.last?.informativeText,
            "Agents lose access at once. 9 pending approvals are cancelled. The cached password on this Mac is wiped."
        )

        // `locked{status: null}` refreshes after the exit.
        guard let second = h.runners.last, second !== runner else {
            return XCTFail("no helper spawned")
        }
        second.emit(.ready(.none))
        second.emit(.locked(nil))
        second.exit(status: 0)
        XCTAssertEqual(h.runners.last?.firstLineText, "{\"cmd\":\"init\"}\n")
        XCTAssertEqual(h.model.phase, .fetching)
    }

    func testLockFailureMessage() {
        let h = makeHarness()
        h.model.requestLock()
        guard let runner = h.runners.last else {
            return XCTFail("no helper spawned")
        }
        runner.emit(.error(CtlClientErrorInfo(code: "daemon_unreachable", message: "connection refused")))
        XCTAssertEqual(
            h.model.errorMessage,
            "Lock failed: pvaultd is not running on alice@vault-host; start it there (connection refused). The vault may still be unlocked."
        )
        XCTAssertEqual(h.state.popoverOpens, 1)
        runner.exit(status: 1)
        XCTAssertEqual(h.state.popoverOpens, 1)
        XCTAssertEqual(h.model.phase, .idle)

        // An exit without `locked`.
        h.model.requestLock()
        guard let second = h.runners.last, second !== runner else {
            return XCTFail("no helper spawned")
        }
        second.emit(.ready(.none))
        second.exit(status: 255, stderr: "ssh: connect to host timed out")
        XCTAssertEqual(
            h.model.errorMessage,
            "Lock failed: ssh: connect to host timed out. The vault may still be unlocked."
        )
        XCTAssertEqual(h.state.popoverOpens, 2)
        XCTAssertEqual(h.model.phase, .idle)
    }

    func testServerMacMismatchRefreshesStatus() {
        let h = makeHarness()
        h.warmCache()
        h.model.requestUnlock(ttlSecs: 3600)
        guard let runner = h.runners.last else {
            return XCTFail("no helper spawned")
        }
        runner.emit(.error(CtlClientErrorInfo(code: "admin_socket_untrusted", message: "server mac mismatch")))
        XCTAssertEqual(h.model.errorMessage, "The host did not prove the vault key; the vault may be unlocked")
        XCTAssertTrue(h.cache.isWarm)
        XCTAssertEqual(h.state.popoverOpens, 1)
        runner.exit(status: 1)

        XCTAssertEqual(h.runners.runners.count, 2)
        guard let refresh = h.runners.last, refresh !== runner else {
            return XCTFail("no refresh")
        }
        XCTAssertEqual(refresh.firstLineText, "{\"cmd\":\"init\"}\n")
        XCTAssertEqual(h.model.phase, .fetching)
        refresh.emit(.ready(.none))
        XCTAssertEqual(refresh.commands, [.status])
        refresh.emit(.status(VaultHarness.status(locked: false, ttl: 3500), authenticated: false))
        refresh.exit(status: 0)
        XCTAssertEqual(h.model.snapshot?.status.locked, false)
        XCTAssertEqual(h.model.phase, .idle)
        // The error stays visible.
        XCTAssertEqual(h.model.errorMessage, "The host did not prove the vault key; the vault may be unlocked")
    }

    func testColdCacheHostChangeClearsVaultStatus() async {
        let h = makeHarness()
        h.model.refresh()
        guard let first = h.runners.last else {
            return XCTFail("no helper spawned")
        }
        first.emit(.ready(.none))
        first.emit(.status(VaultHarness.status(locked: true), authenticated: false))
        first.exit(status: 0)
        XCTAssertNotNil(h.model.snapshot)

        // An open password panel closes too.
        h.model.requestExtend(ttlSecs: 3600)
        XCTAssertNotNil(h.model.panel)
        XCTAssertFalse(h.cache.isWarm)

        h.settings.sshTarget = VaultHarness.otherHost
        XCTAssertNil(h.model.snapshot)
        XCTAssertNil(h.model.panel)
        XCTAssertNil(h.model.notice)
        XCTAssertEqual(h.model.statusLine, "Status unknown")
        XCTAssertTrue(h.wipeReasons.isEmpty)

        await h.settle()
        guard let refresh = h.runners.last, refresh !== first else {
            return XCTFail("no refresh after the host change")
        }
        XCTAssertEqual(refresh.arguments, VaultHarness.baseArguments(host: VaultHarness.otherHost))
        XCTAssertEqual(refresh.firstLineText, "{\"cmd\":\"init\"}\n")
        XCTAssertEqual(h.model.phase, .fetching)

        // A remote binary change also clears and stops the running helper.
        h.settings.remoteBin = "/opt/pvault/bin/pvault"
        XCTAssertTrue(refresh.terminated)
        XCTAssertEqual(h.model.phase, .idle)
        await h.settle()
        XCTAssertEqual(h.runners.last?.arguments.last, "/opt/pvault/bin/pvault")
    }

    func testExtendTouchIDReasonAndHappyPath() async {
        let h = makeHarness(requireTouchID: true)
        h.warmCache()

        h.model.requestExtend(ttlSecs: 3600)
        XCTAssertEqual(h.model.phase, .authorizing(.extend(ttlSecs: 3600)))
        XCTAssertTrue(h.runners.runners.isEmpty)
        await h.settle()
        XCTAssertEqual(h.touchID.reasons, ["Keep vault on alice@vault-host unlocked for 1 hour"])
        guard let runner = h.runners.last else {
            return XCTFail("no helper spawned")
        }
        XCTAssertEqual(runner.firstLine, VaultHarness.sessionInitLine())
        XCTAssertEqual(h.model.phase, .extending)
        runner.emit(.kdf(salt: VaultHarness.saltA, kdfId: 2, locked: false))
        runner.emit(.ready(.session))
        XCTAssertEqual(runner.commands, [.extendTtl(3600)])
        runner.emit(.ttlExtended(ttlSecs: 3600, status: VaultHarness.status(locked: false, ttl: 3600, cap: 86400)))
        XCTAssertEqual(h.model.snapshot?.authenticated, true)
        XCTAssertTrue(runner.stdinClosed)
        runner.exit(status: 0)
        XCTAssertEqual(h.model.phase, .idle)
        XCTAssertEqual(h.model.statusLine, "\u{25CF} Unlocked \u{00B7} TTL 1h \u{00B7} cap 24h \u{00B7} 0 pending")
        XCTAssertEqual(h.model.detailLines.last?.hasSuffix(" (authenticated)"), true)

        // The Unlock reason (warm, confirmed).
        h.model.requestUnlock(ttlSecs: 28800)
        await h.settle()
        XCTAssertEqual(h.touchID.reasons.last, "Unlock vault on alice@vault-host for 8 hours")
        XCTAssertEqual(h.runners.last?.firstLine, VaultHarness.unlockLine(ttl: 28800))
    }

    func testWipeDuringLockKeepsLockHelper() {
        let h = makeHarness()
        h.model.requestLock()
        guard let lock = h.runners.last else {
            return XCTFail("no helper spawned")
        }
        XCTAssertEqual(h.model.phase, .locking)

        // A sleep wipe while the lock helper runs.
        h.warmCache()
        h.cache.wipe(.sleep)
        XCTAssertFalse(lock.terminated)
        XCTAssertEqual(h.model.phase, .locking)
        lock.emit(.ready(.none))
        XCTAssertEqual(lock.commands, [.lock])
        lock.emit(.locked(VaultHarness.status(locked: true)))
        lock.exit(status: 0)
        XCTAssertEqual(h.model.snapshot?.status.locked, true)
        XCTAssertNil(h.model.errorMessage)

        // Any other helper is terminated by a wipe.
        h.warmCache()
        h.model.requestExtend(ttlSecs: 3600)
        guard let extend = h.runners.last, extend !== lock else {
            return XCTFail("no helper spawned")
        }
        h.cache.wipe(.screenLocked)
        XCTAssertTrue(extend.terminated)
        XCTAssertEqual(h.model.phase, .idle)
        // Its late callbacks are ignored.
        extend.emit(.ttlExtended(ttlSecs: 3600, status: VaultHarness.status(locked: false, ttl: 3600)))
        XCTAssertEqual(h.model.snapshot?.status.locked, true)
    }

    func testErrorMessageMapping() {
        let host = "alice@vault-host"
        func msg(_ code: String, _ message: String = "detail", retry: UInt64? = nil) -> String {
            VaultControlModel.message(
                for: CtlClientErrorInfo(code: code, message: message, retryAfterSecs: retry),
                hostLabel: host
            )
        }
        XCTAssertEqual(msg("auth_failed"), "Wrong vault password")
        XCTAssertEqual(msg("wrong_password_or_tampered"), "Wrong vault password")
        XCTAssertEqual(msg("rate_limited", retry: 12), "Too many failed attempts; retry in 12s")
        XCTAssertEqual(msg("vault_locked"), "Vault is locked on alice@vault-host")
        XCTAssertEqual(
            msg("admin_socket_untrusted"),
            "The host did not prove the vault key; the vault may be unlocked"
        )
        XCTAssertEqual(
            msg("daemon_stale_binary"),
            "Restart pvaultd on alice@vault-host: it is running an older build"
        )
        XCTAssertEqual(
            msg("daemon_unreachable", "error: unrecognized subcommand 'ctl-stdio'"),
            "Upgrade pvault on alice@vault-host"
        )
        XCTAssertEqual(
            msg("daemon_unreachable", "connection refused"),
            "pvaultd is not running on alice@vault-host; start it there (connection refused)"
        )
        XCTAssertEqual(
            msg("protocol_violation", "bad mac"),
            "Connection closed: relay tampering or protocol error (bad mac)"
        )
        XCTAssertEqual(
            msg("audit_unavailable"),
            "Audit log unavailable on alice@vault-host; run `pvault doctor` there"
        )
        XCTAssertEqual(msg("session_expired", "control session expired"), "Control session expired; try again")
        XCTAssertEqual(msg("invalid_request", "bad\u{202E}input"), "invalid_request: bad\\u{202e}input")
    }

    func testStatusLineAndCacheLine() {
        let h = makeHarness()
        XCTAssertEqual(h.model.statusLine, "Status unknown")
        XCTAssertTrue(h.model.detailLines.isEmpty)
        XCTAssertNil(h.model.cacheLine(now: h.clock.now))

        h.model.refresh()
        h.runners.last?.emit(.ready(.none))
        h.runners.last?.emit(.status(VaultHarness.status(locked: true, pending: 3), authenticated: false))
        h.runners.last?.exit(status: 0)
        XCTAssertEqual(h.model.statusLine, "\u{25CF} Locked \u{00B7} 3 pending")
        XCTAssertEqual(h.model.detailLines, [
            "mlock locked",
            "KDF paranoid (2)",
            "weak password no",
            "signer 1A2B-F809",
            "generation 42",
            "pvaultd pid 4242",
            h.model.detailLines.last ?? "",
        ])
        XCTAssertEqual(h.model.detailLines.last?.hasPrefix("as of "), true)
        XCTAssertEqual(h.model.detailLines.last?.hasSuffix(" (unauthenticated)"), true)

        // The live approver stream overrides the snapshot while ready.
        h.state.engine = EngineVaultStatus(live: true, locked: false, ttlSecs: 27720)
        h.state.pending = 1
        XCTAssertEqual(h.model.displayedLocked, false)
        XCTAssertEqual(h.model.displayedTTL, 27720)
        XCTAssertEqual(h.model.statusLine, "\u{25CF} Unlocked \u{00B7} TTL 7h 42m \u{00B7} 1 pending")
        h.state.engine = EngineVaultStatus(live: false, locked: false, ttlSecs: nil)
        XCTAssertEqual(h.model.displayedLocked, true)

        // Cache line: minutes rounded up.
        h.warmCache()
        XCTAssertEqual(h.model.cacheLine(now: h.clock.now), "Password cached \u{00B7} 10 min left")
        h.clock.advance(61)
        XCTAssertEqual(h.model.cacheLine(now: h.clock.now), "Password cached \u{00B7} 9 min left")
        h.model.forgetPassword()
        XCTAssertNil(h.model.cacheLine(now: h.clock.now))
        XCTAssertEqual(h.wipeReasons, [.forgetPassword])
    }

    func testPopoverOpenedRefreshesAtMostEveryTenSeconds() {
        let h = makeHarness()
        h.model.popoverOpened()
        XCTAssertEqual(h.runners.runners.count, 1)
        h.runners.last?.emit(.ready(.none))
        h.runners.last?.emit(.status(VaultHarness.status(locked: true), authenticated: false))
        h.runners.last?.exit(status: 0)

        h.clock.advance(5)
        h.model.popoverOpened()
        XCTAssertEqual(h.runners.runners.count, 1)

        h.clock.advance(6)
        h.model.popoverOpened()
        XCTAssertEqual(h.runners.runners.count, 2)

        // Without a valid host nothing runs.
        h.runners.last?.exit(status: 0)
        h.state.canControl = false
        h.clock.advance(60)
        h.model.popoverOpened()
        h.model.requestLock()
        h.model.requestUnlock(ttlSecs: 900)
        XCTAssertEqual(h.runners.runners.count, 2)
        XCTAssertTrue(h.confirmer.confirmations.isEmpty)
        XCTAssertNil(h.model.panel)
    }

    // MARK: - AuditViewerModel

    func testHostChangeRefreshIsDebounced() async throws {
        let h = makeHarness()
        h.model.hostChangeRefreshDelayNanos = 50_000_000
        // Typing a new target changes it once per keystroke.
        h.settings.sshTarget = "bob@o"
        h.settings.sshTarget = "bob@oth"
        h.settings.sshTarget = VaultHarness.otherHost
        await h.settle()
        XCTAssertTrue(h.runners.runners.isEmpty)

        try await Task.sleep(nanoseconds: 300_000_000)
        await h.settle()
        XCTAssertEqual(h.runners.runners.count, 1)
        XCTAssertEqual(h.runners.last?.arguments, VaultHarness.baseArguments(host: VaultHarness.otherHost))
        XCTAssertEqual(h.model.phase, .fetching)
    }

    func testEngineLockedIsLiveOverStaleSnapshot() {
        XCTAssertEqual(
            EngineVaultStatus.from(state: .locked, status: (locked: true, ttl: nil)),
            EngineVaultStatus(live: true, locked: true, ttlSecs: nil)
        )
        XCTAssertEqual(
            EngineVaultStatus.from(state: .connecting, status: (locked: false, ttl: 600)),
            EngineVaultStatus(live: false, locked: false, ttlSecs: 600)
        )
        XCTAssertFalse(EngineVaultStatus.from(state: .disconnected(reason: "gone", retryInSecs: 5), status: nil).live)
        XCTAssertFalse(EngineVaultStatus.from(state: .authFailed(reason: "bad key", retryInSecs: 5), status: nil).live)
        XCTAssertFalse(EngineVaultStatus.from(state: nil, status: nil).live)

        let h = makeHarness()
        h.model.refresh()
        guard let runner = h.runners.last else {
            return XCTFail("no helper spawned")
        }
        runner.emit(.ready(.none))
        runner.emit(.status(VaultHarness.status(locked: false, ttl: 5), authenticated: false))
        runner.exit(status: 0)
        XCTAssertEqual(h.model.displayedLocked, false)

        // The host's TTL ran out: the approver stream reports `.locked`.
        h.state.engine = EngineVaultStatus.from(state: .locked, status: (locked: true, ttl: nil))
        XCTAssertEqual(h.model.displayedLocked, true)
        XCTAssertNil(h.model.displayedTTL)
    }

    func testVaultLockedDuringExtendRefreshesStatus() {
        let h = makeHarness()
        h.warmCache()
        h.model.requestExtend(ttlSecs: 3600)
        guard let runner = h.runners.last else {
            return XCTFail("no helper spawned")
        }
        runner.emit(.error(CtlClientErrorInfo(code: "vault_locked", message: "vault is locked")))
        runner.exit(status: 1)
        XCTAssertEqual(h.model.errorMessage, "Vault is locked on " + VaultHarness.host)
        XCTAssertTrue(h.cache.isWarm)
        XCTAssertEqual(h.state.popoverOpens, 1)
        // A plain status refresh follows, so the strip can offer Unlock….
        guard let refresh = h.runners.last, refresh !== runner else {
            return XCTFail("no refresh after vault_locked")
        }
        XCTAssertEqual(refresh.firstLineText, "{\"cmd\":\"init\"}\n")
        XCTAssertEqual(h.model.phase, .fetching)
        refresh.emit(.ready(.none))
        refresh.emit(.status(VaultHarness.status(locked: true), authenticated: false))
        refresh.exit(status: 0)
        XCTAssertEqual(h.model.displayedLocked, true)
        XCTAssertEqual(h.model.errorMessage, "Vault is locked on " + VaultHarness.host)
    }

    func testRefreshButtonClearsErrorAndNotice() {
        let h = makeHarness()
        h.model.requestLock()
        guard let lock = h.runners.last else {
            return XCTFail("no helper spawned")
        }
        lock.emit(.error(CtlClientErrorInfo(code: "daemon_unreachable", message: "pvaultd is not running")))
        lock.exit(status: 1)
        let failure = h.model.errorMessage
        XCTAssertNotNil(failure)

        // An automatic refresh keeps the message.
        h.model.refresh()
        h.runners.last?.emit(.ready(.none))
        h.runners.last?.emit(.status(VaultHarness.status(locked: true), authenticated: false))
        h.runners.last?.exit(status: 0)
        XCTAssertEqual(h.model.errorMessage, failure)

        // The ⟳ button clears it.
        let before = h.runners.runners.count
        h.model.userRefresh()
        XCTAssertNil(h.model.errorMessage)
        XCTAssertNil(h.model.notice)
        XCTAssertEqual(h.runners.runners.count, before + 1)
        XCTAssertEqual(h.model.phase, .fetching)
    }

    func testKdfMismatchDoesNotReopenPopoverOverPanel() {
        let h = makeHarness()
        h.warmCache()
        h.model.requestExtend(ttlSecs: 3600)
        guard let first = h.runners.last else {
            return XCTFail("no helper spawned")
        }
        first.emit(.error(CtlClientErrorInfo(
            code: "kdf_pin_mismatch",
            message: "kdf parameters differ",
            salt: VaultHarness.saltB,
            kdfId: 2
        )))
        first.exit(status: 1)
        guard case .kdfMismatch = h.model.panel else {
            return XCTFail("no KDF panel")
        }
        XCTAssertEqual(h.state.popoverOpens, 0)

        // The retried operation reopens it once it finishes.
        h.model.trustAndRetry()
        guard let retry = h.runners.last, retry !== first else {
            return XCTFail("no retry")
        }
        retry.emit(.ready(.session))
        retry.emit(.ttlExtended(ttlSecs: 3600, status: VaultHarness.status(locked: false, ttl: 3600)))
        retry.exit(status: 0)
        XCTAssertEqual(h.state.popoverOpens, 1)
    }

    func testTrustAndRetryTouchIDCancelDropsOverride() async {
        let h = makeHarness(requireTouchID: true)
        h.warmCache()
        h.model.requestExtend(ttlSecs: 3600)
        await h.settle()
        guard let first = h.runners.last else {
            return XCTFail("no helper spawned")
        }
        first.emit(.error(CtlClientErrorInfo(
            code: "kdf_pin_mismatch",
            message: "kdf parameters differ",
            salt: VaultHarness.saltB,
            kdfId: 2
        )))
        first.exit(status: 1)

        // Trust & Retry sets the override; cancelling Touch ID drops it.
        h.touchID.result = .failure(.cancelled)
        h.model.trustAndRetry()
        XCTAssertEqual(h.model.phase, .authorizing(.extend(ttlSecs: 3600)))
        await h.settle()
        XCTAssertEqual(h.runners.runners.count, 1)
        XCTAssertEqual(h.model.phase, .idle)

        h.touchID.result = .success(())
        h.model.requestExtend(ttlSecs: 3600)
        await h.settle()
        XCTAssertEqual(h.runners.runners.count, 2)
        XCTAssertEqual(h.runners.last?.arguments, VaultHarness.baseArguments())
    }

    func testUnlockTrustAndRetryAlreadyUnlockedSavesPin() {
        let h = makeHarness()
        let pinned = VaultHarness.saltA + ":2"
        let observed = VaultHarness.saltB + ":2"
        h.settings.setKdfPin(pinned, for: VaultHarness.host)
        h.warmCache()

        h.model.requestUnlock(ttlSecs: 3600)
        guard let first = h.runners.last else {
            return XCTFail("no helper spawned")
        }
        first.emit(.error(CtlClientErrorInfo(
            code: "kdf_pin_mismatch",
            message: "kdf parameters differ",
            salt: VaultHarness.saltB,
            kdfId: 2
        )))
        first.exit(status: 1)
        h.model.trustAndRetry()
        guard let retry = h.runners.last, retry !== first else {
            return XCTFail("no retry")
        }
        XCTAssertEqual(retry.arguments, VaultHarness.baseArguments() + ["--kdf-pin", observed])
        // Already unlocked: the reply is MAC'd under the accepted parameters (no ROOT sent).
        retry.emit(.kdf(salt: VaultHarness.saltB, kdfId: 2, locked: false))
        retry.emit(.alreadyUnlocked(VaultHarness.status(locked: false, ttl: 27612)))
        retry.exit(status: 0)
        XCTAssertEqual(h.settings.kdfPin(for: VaultHarness.host), observed)
    }

    private func makeAuditHarness(requireTouchID: Bool = false) -> AuditHarness {
        let a = AuditHarness(requireTouchID: requireTouchID)
        let name = a.vault.suiteName
        addTeardownBlock {
            UserDefaults().removePersistentDomain(forName: name)
        }
        return a
    }

    func testAuditWarmOpenLoadsAfterTouchID() async {
        let a = makeAuditHarness(requireTouchID: true)
        a.vault.warmCache()

        a.model.windowOpened()
        XCTAssertEqual(a.model.phase, .authorizing(.load))
        XCTAssertFalse(a.model.needsPassword)
        XCTAssertTrue(a.model.isBusy)
        XCTAssertTrue(a.vault.runners.runners.isEmpty)
        await a.vault.settle()
        XCTAssertEqual(a.vault.touchID.reasons, ["Read audit log on alice@vault-host"])
        guard let runner = a.vault.runners.last else {
            return XCTFail("no helper spawned")
        }
        XCTAssertEqual(runner.arguments, VaultHarness.baseArguments())
        XCTAssertEqual(runner.firstLine, VaultHarness.sessionInitLine())
        XCTAssertEqual(runner.cacheWarmAtStart, true)
        XCTAssertEqual(a.model.phase, .loading)

        runner.emit(.kdf(salt: VaultHarness.saltA, kdfId: 2, locked: false))
        XCTAssertTrue(runner.commands.isEmpty)
        runner.emit(.ready(.session))
        XCTAssertEqual(runner.commands, [.auditTail(500)])
        runner.emit(.auditTail(AuditHarness.tail))
        XCTAssertEqual(a.model.tail, AuditHarness.tail)
        XCTAssertEqual(a.model.rows.count, 3)
        XCTAssertEqual(a.model.rows.first?.record?.tool, "gh")
        XCTAssertEqual(a.model.rows.dropFirst().first?.record?.outcome, "denied")
        XCTAssertNil(a.model.rows.last?.record)
        XCTAssertTrue(runner.stdinClosed)
        runner.exit(status: 0)
        XCTAssertEqual(a.model.phase, .idle)
        XCTAssertNil(a.model.errorMessage)
        XCTAssertNil(a.model.lockedBanner)
        XCTAssertNil(a.model.verify)

        // Facets and filters.
        XCTAssertEqual(a.model.facets.events, ["ctl_auth", "exec_start"])
        XCTAssertEqual(a.model.facets.tools, ["gh"])
        a.model.filter.tool = "gh"
        XCTAssertEqual(a.model.visibleRows.map(\.id), [0])
        a.model.filter = AuditFilter(search: "SEQ\":3")
        XCTAssertEqual(a.model.visibleRows.map(\.id), [2])

        // Reopening an open window does nothing.
        a.model.windowOpened()
        await a.vault.settle()
        XCTAssertEqual(a.vault.runners.runners.count, 1)
        XCTAssertEqual(a.vault.touchID.reasons.count, 1)

        // The Lines picker applies to the next Refresh.
        a.model.lineCount = 1000
        a.model.refresh()
        await a.vault.settle()
        guard let second = a.vault.runners.last, second !== runner else {
            return XCTFail("no refresh helper")
        }
        second.emit(.ready(.session))
        XCTAssertEqual(second.commands, [.auditTail(1000)])
    }

    func testAuditColdOpenAsksForPassword() {
        let a = makeAuditHarness()

        a.model.windowOpened()
        XCTAssertTrue(a.model.needsPassword)
        XCTAssertEqual(a.model.phase, .awaitingPassword(.load))
        XCTAssertTrue(a.vault.runners.runners.isEmpty)

        // An empty password is refused.
        a.model.submitPassword(a.vault.buffer(""))
        XCTAssertEqual(a.model.errorMessage, "Enter the vault password")
        XCTAssertTrue(a.model.needsPassword)
        XCTAssertFalse(a.vault.cache.isWarm)

        // Cancel closes the sheet and starts nothing.
        a.model.cancelPassword()
        XCTAssertFalse(a.model.needsPassword)
        XCTAssertEqual(a.model.phase, .idle)
        XCTAssertTrue(a.vault.runners.runners.isEmpty)

        // Refresh asks again; the typed password is cached and the load runs.
        a.model.refresh()
        XCTAssertEqual(a.model.phase, .awaitingPassword(.load))
        XCTAssertTrue(a.model.needsPassword)
        a.model.submitPassword(a.vault.buffer())
        XCTAssertFalse(a.model.needsPassword)
        XCTAssertTrue(a.vault.cache.isWarm)
        XCTAssertNil(a.model.errorMessage)
        guard let runner = a.vault.runners.last else {
            return XCTFail("no helper spawned")
        }
        XCTAssertEqual(runner.firstLine, VaultHarness.sessionInitLine())
        XCTAssertEqual(a.model.phase, .loading)
        runner.emit(.ready(.session))
        XCTAssertEqual(runner.commands, [.auditTail(500)])
    }

    func testAuditVerifyChain() async {
        let a = makeAuditHarness(requireTouchID: true)
        a.vault.warmCache()

        a.model.verifyChain()
        XCTAssertEqual(a.model.phase, .authorizing(.verify))
        await a.vault.settle()
        XCTAssertEqual(a.vault.touchID.reasons, ["Verify audit chain on alice@vault-host"])
        guard let runner = a.vault.runners.last else {
            return XCTFail("no helper spawned")
        }
        XCTAssertEqual(runner.firstLine, VaultHarness.sessionInitLine())
        XCTAssertEqual(a.model.phase, .verifying)

        // Busy: Refresh and Verify Chain are ignored.
        a.model.refresh()
        a.model.verifyChain()
        await a.vault.settle()
        XCTAssertEqual(a.vault.runners.runners.count, 1)

        runner.emit(.ready(.session))
        XCTAssertEqual(runner.commands, [.auditVerify])
        XCTAssertNil(a.model.verifiedAt)
        a.vault.clock.advance(30)
        runner.emit(.auditVerify(AuditHarness.verified))
        XCTAssertEqual(a.model.verify, AuditHarness.verified)
        XCTAssertEqual(a.model.verifiedAt, a.vault.clock.now)
        XCTAssertTrue(runner.stdinClosed)
        runner.exit(status: 0)
        XCTAssertEqual(a.model.phase, .idle)
        XCTAssertNil(a.model.errorMessage)
        XCTAssertTrue(a.model.rows.isEmpty)

        // A failed Touch ID starts nothing and keeps the password.
        a.vault.touchID.result = .failure(.cancelled)
        a.model.verifyChain()
        await a.vault.settle()
        XCTAssertEqual(a.vault.runners.runners.count, 1)
        XCTAssertEqual(a.model.phase, .idle)
        XCTAssertEqual(a.model.errorMessage, "Touch ID cancelled")
        XCTAssertTrue(a.vault.cache.isWarm)

        // Touch ID required but unavailable: refused before any prompt.
        a.vault.touchID.available = false
        a.vault.cache.wipe(.forgetPassword)
        a.model.windowOpened()
        XCTAssertEqual(a.model.errorMessage, TouchIDGate.controlUnavailableMessage)
        XCTAssertFalse(a.model.needsPassword)
        XCTAssertEqual(a.model.phase, .idle)
    }

    func testAuditVaultLockedBannerAndUnlockCallsVaultControl() {
        let a = makeAuditHarness()
        a.vault.warmCache()
        a.model.windowOpened()
        guard let runner = a.vault.runners.last else {
            return XCTFail("no helper spawned")
        }
        runner.emit(.kdf(salt: VaultHarness.saltA, kdfId: 2, locked: true))
        runner.emit(.error(CtlClientErrorInfo(code: "vault_locked", message: "vault is locked")))
        XCTAssertEqual(a.model.lockedBanner, "Vault is locked on alice@vault-host")
        XCTAssertNil(a.model.errorMessage)
        runner.exit(status: 1)
        XCTAssertEqual(a.model.phase, .idle)
        XCTAssertNil(a.model.errorMessage)
        XCTAssertTrue(a.vault.cache.isWarm)
        XCTAssertTrue(a.vault.wipeReasons.isEmpty)

        // Unlock… hands over to the popover vault control (warm: ROOT confirmation).
        a.model.requestUnlock()
        XCTAssertEqual(a.unlocks.count, 1)
        XCTAssertEqual(
            a.vault.confirmer.confirmations.last?.messageText,
            "Unlock vault on alice@vault-host using the cached password?"
        )
        guard let unlock = a.vault.runners.last, unlock !== runner else {
            return XCTFail("vault control did not start an unlock")
        }
        XCTAssertEqual(unlock.firstLine, VaultHarness.unlockLine(ttl: VaultControlModel.defaultUnlockTTL))
        XCTAssertEqual(a.vault.model.phase, .unlocking)

        // The next Refresh clears the banner.
        a.model.refresh()
        XCTAssertNil(a.model.lockedBanner)
        XCTAssertEqual(a.model.phase, .loading)
    }

    func testAuditUnavailableMessage() {
        let a = makeAuditHarness()
        a.vault.warmCache()
        a.model.windowOpened()
        guard let runner = a.vault.runners.last else {
            return XCTFail("no helper spawned")
        }
        runner.emit(.ready(.session))
        runner.emit(.error(CtlClientErrorInfo(code: "audit_unavailable", message: "audit log unhealthy")))
        XCTAssertEqual(a.model.errorMessage, "Audit log unavailable on alice@vault-host; run `pvault doctor` there")
        XCTAssertNil(a.model.lockedBanner)
        runner.exit(status: 1)
        XCTAssertEqual(a.model.phase, .idle)
        XCTAssertTrue(a.vault.cache.isWarm)

        // Other codes use the vault-control table.
        a.model.refresh()
        a.vault.runners.last?.emit(.error(CtlClientErrorInfo(code: "daemon_stale_binary", message: "stale")))
        XCTAssertEqual(a.model.errorMessage, "Restart pvaultd on alice@vault-host: it is running an older build")
        a.vault.runners.last?.exit(status: 1)

        // An exit without a final event.
        a.model.refresh()
        XCTAssertNil(a.model.errorMessage)
        a.vault.runners.last?.exit(status: 1, stderr: "boom\u{202E}")
        XCTAssertEqual(a.model.errorMessage, "pvault ctl-client ended unexpectedly: boom\\u{202e}")
        XCTAssertEqual(a.model.phase, .idle)
    }

    func testAuditWipeKeepsEntriesWindowCloseClears() {
        let a = makeAuditHarness()
        guard a.openAndLoad() != nil else {
            return XCTFail("no helper spawned")
        }
        a.model.verifyChain()
        a.vault.runners.last?.emit(.ready(.session))
        a.vault.runners.last?.emit(.auditVerify(AuditHarness.verified))
        a.vault.runners.last?.exit(status: 0)
        XCTAssertEqual(a.model.rows.count, 3)
        XCTAssertNotNil(a.model.verify)

        // A wipe (popover Lock) stops the running helper and keeps the entries.
        a.model.refresh()
        guard let running = a.vault.runners.last else {
            return XCTFail("no helper spawned")
        }
        XCTAssertEqual(a.model.phase, .loading)
        a.vault.cache.wipe(.vaultLocked)
        XCTAssertTrue(running.terminated)
        XCTAssertEqual(a.model.rows.count, 3)
        XCTAssertEqual(a.model.tail, AuditHarness.tail)
        XCTAssertEqual(a.model.verify, AuditHarness.verified)
        XCTAssertNotNil(a.model.verifiedAt)
        // No prompt covers the entries; the next Refresh asks for the password.
        XCTAssertFalse(a.model.needsPassword)
        XCTAssertEqual(a.model.phase, .idle)
        // Late events of the stopped helper are ignored.
        running.emit(.ready(.session))
        XCTAssertTrue(running.commands.isEmpty)
        a.model.refresh()
        XCTAssertTrue(a.model.needsPassword)
        XCTAssertEqual(a.model.phase, .awaitingPassword(.load))
        XCTAssertEqual(a.model.rows.count, 3)

        // Closing the window clears everything.
        a.model.windowClosed()
        XCTAssertTrue(a.model.rows.isEmpty)
        XCTAssertTrue(a.model.visibleRows.isEmpty)
        XCTAssertNil(a.model.tail)
        XCTAssertNil(a.model.verify)
        XCTAssertNil(a.model.verifiedAt)
        XCTAssertNil(a.model.errorMessage)
        XCTAssertNil(a.model.lockedBanner)
        XCTAssertNil(a.model.kdfMismatch)
        XCTAssertFalse(a.model.needsPassword)
        XCTAssertEqual(a.model.phase, .idle)

        // A wipe while the window is closed does not ask for the password.
        a.vault.warmCache()
        a.vault.cache.wipe(.sleep)
        XCTAssertFalse(a.model.needsPassword)
        XCTAssertEqual(a.model.phase, .idle)

        // Reopening asks again (cold).
        a.model.windowOpened()
        XCTAssertTrue(a.model.needsPassword)
        XCTAssertEqual(a.model.phase, .awaitingPassword(.load))
    }

    func testAuditNewTailClearsVerification() {
        let a = makeAuditHarness()
        guard a.openAndLoad() != nil else {
            return XCTFail("no helper spawned")
        }
        a.model.verifyChain()
        a.vault.runners.last?.emit(.ready(.session))
        a.vault.runners.last?.emit(.auditVerify(AuditHarness.verified))
        a.vault.runners.last?.exit(status: 0)
        XCTAssertNotNil(a.model.verify)

        a.model.refresh()
        guard let reload = a.vault.runners.last else {
            return XCTFail("no helper spawned")
        }
        reload.emit(.ready(.session))
        reload.emit(.auditTail(AuditHarness.tail))
        reload.exit(status: 0)
        XCTAssertEqual(a.model.rows.count, 3)
        XCTAssertNil(a.model.verify)
        XCTAssertNil(a.model.verifiedAt)
    }

    func testAuditHostChangeResetsFilter() {
        let a = makeAuditHarness()
        guard a.openAndLoad() != nil else {
            return XCTFail("no helper spawned")
        }
        a.model.filter.tool = "gh"
        a.model.filter.search = "pr"
        XCTAssertEqual(a.model.visibleRows.count, 1)
        a.vault.state.canControl = false
        a.vault.settings.sshTarget = VaultHarness.otherHost
        XCTAssertEqual(a.model.filter, AuditFilter())
        XCTAssertTrue(a.model.rows.isEmpty)
    }

    func testAuditInvalidSettingsRefused() {
        let a = makeAuditHarness()
        guard a.openAndLoad() != nil else {
            return XCTFail("no helper spawned")
        }
        let before = a.vault.runners.runners.count
        a.vault.state.canControl = false
        a.vault.settings.sshTarget = ""
        a.model.refresh()
        XCTAssertEqual(a.model.errorMessage, "Set a valid SSH target and remote pvault path in Settings")
        XCTAssertFalse(a.model.needsPassword)
        XCTAssertEqual(a.model.phase, .idle)
        a.model.verifyChain()
        XCTAssertEqual(a.vault.runners.runners.count, before)
    }

    func testColdCacheHostChangeClearsAuditEntries() {
        let a = makeAuditHarness()
        guard a.openAndLoad() != nil else {
            return XCTFail("no helper spawned")
        }
        a.vault.cache.wipe(.forgetPassword)
        a.model.cancelPassword()
        XCTAssertFalse(a.vault.cache.isWarm)
        XCTAssertEqual(a.model.rows.count, 3)

        a.vault.settings.sshTarget = VaultHarness.otherHost
        XCTAssertTrue(a.model.rows.isEmpty)
        XCTAssertNil(a.model.tail)
        XCTAssertNil(a.model.verify)
        XCTAssertFalse(a.model.needsPassword)
        XCTAssertEqual(a.model.phase, .idle)
        XCTAssertEqual(a.vault.wipeReasons, [.forgetPassword])

        // A remote binary change also clears and stops the running helper.
        a.vault.warmCache()
        a.model.refresh()
        guard let running = a.vault.runners.last else {
            return XCTFail("no helper spawned")
        }
        XCTAssertEqual(running.arguments, VaultHarness.baseArguments(host: VaultHarness.otherHost))
        running.emit(.ready(.session))
        running.emit(.auditTail(AuditHarness.tail))
        running.exit(status: 0)
        XCTAssertEqual(a.model.rows.count, 3)
        a.model.refresh()
        guard let second = a.vault.runners.last, second !== running else {
            return XCTFail("no helper spawned")
        }
        a.vault.settings.remoteBin = "/opt/pvault/bin/pvault"
        XCTAssertTrue(second.terminated)
        XCTAssertTrue(a.model.rows.isEmpty)
        XCTAssertEqual(a.model.phase, .idle)
    }

    func testAuditKdfMismatchTrustAndRetry() {
        let a = makeAuditHarness()
        let pinned = VaultHarness.saltA + ":2"
        let observed = VaultHarness.saltB + ":2"
        a.vault.settings.setKdfPin(pinned, for: VaultHarness.host)
        a.vault.warmCache()

        a.model.windowOpened()
        guard let first = a.vault.runners.last else {
            return XCTFail("no helper spawned")
        }
        XCTAssertEqual(first.arguments, VaultHarness.baseArguments() + ["--kdf-pin", pinned])
        first.emit(.error(CtlClientErrorInfo(
            code: "kdf_pin_mismatch",
            message: "kdf parameters differ",
            salt: VaultHarness.saltB,
            kdfId: 2
        )))
        XCTAssertEqual(
            a.model.kdfMismatch,
            KdfMismatchInfo(pinned: pinned, observedSalt: VaultHarness.saltB, observedKdfId: 2)
        )
        XCTAssertFalse(a.model.needsPassword)
        first.exit(status: 1)
        XCTAssertEqual(a.model.phase, .idle)
        XCTAssertNil(a.model.errorMessage)

        // Cancel keeps the stored pin.
        a.model.cancelKdfMismatch()
        XCTAssertNil(a.model.kdfMismatch)
        XCTAssertEqual(a.vault.settings.kdfPin(for: VaultHarness.host), pinned)

        // Verify Chain hits the mismatch again; Trust & Retry re-runs it with the observed pin.
        a.model.verifyChain()
        guard let second = a.vault.runners.last, second !== first else {
            return XCTFail("no helper spawned")
        }
        XCTAssertEqual(second.arguments, VaultHarness.baseArguments() + ["--kdf-pin", pinned])
        second.emit(.error(CtlClientErrorInfo(
            code: "kdf_pin_mismatch",
            message: "kdf parameters differ",
            salt: VaultHarness.saltB,
            kdfId: 2
        )))
        second.exit(status: 1)
        a.model.trustAndRetry()
        XCTAssertNil(a.model.kdfMismatch)
        guard let retry = a.vault.runners.last, retry !== second else {
            return XCTFail("no retry helper")
        }
        XCTAssertEqual(retry.arguments, VaultHarness.baseArguments() + ["--kdf-pin", observed])
        XCTAssertEqual(a.model.phase, .verifying)
        retry.emit(.kdf(salt: VaultHarness.saltB, kdfId: 2, locked: false))
        XCTAssertEqual(a.vault.settings.kdfPin(for: VaultHarness.host), pinned)
        retry.emit(.ready(.session))
        XCTAssertEqual(a.vault.settings.kdfPin(for: VaultHarness.host), observed)
        XCTAssertEqual(retry.commands, [.auditVerify])

        // The trusted pin is used once; later runs read the saved one.
        retry.emit(.auditVerify(AuditHarness.verified))
        retry.exit(status: 0)
        a.model.refresh()
        XCTAssertEqual(a.vault.runners.last?.arguments, VaultHarness.baseArguments() + ["--kdf-pin", observed])
    }

    func testAuditPinSavedAfterReadySession() {
        let a = makeAuditHarness()
        let pinA = VaultHarness.saltA + ":2"
        a.vault.warmCache()

        // An error before `ready` saves nothing.
        a.model.windowOpened()
        guard let failed = a.vault.runners.last else {
            return XCTFail("no helper spawned")
        }
        XCTAssertEqual(failed.arguments, VaultHarness.baseArguments())
        failed.emit(.kdf(salt: VaultHarness.saltA, kdfId: 2, locked: false))
        failed.emit(.error(CtlClientErrorInfo(code: "rate_limited", message: "slow down", retryAfterSecs: 30)))
        failed.exit(status: 1)
        XCTAssertNil(a.vault.settings.kdfPin(for: VaultHarness.host))
        XCTAssertEqual(a.model.errorMessage, "Too many failed attempts; retry in 30s")
        XCTAssertTrue(a.vault.cache.isWarm)

        a.model.refresh()
        guard let runner = a.vault.runners.last, runner !== failed else {
            return XCTFail("no helper spawned")
        }
        runner.emit(.kdf(salt: VaultHarness.saltA, kdfId: 2, locked: false))
        XCTAssertNil(a.vault.settings.kdfPin(for: VaultHarness.host))
        runner.emit(.ready(.session))
        XCTAssertEqual(a.vault.settings.kdfPin(for: VaultHarness.host), pinA)
        runner.emit(.auditTail(AuditHarness.tail))
        runner.exit(status: 0)

        // An existing pin is not overwritten without Trust & Retry.
        a.model.refresh()
        guard let next = a.vault.runners.last, next !== runner else {
            return XCTFail("no helper spawned")
        }
        XCTAssertEqual(next.arguments, VaultHarness.baseArguments() + ["--kdf-pin", pinA])
        next.emit(.kdf(salt: VaultHarness.saltB, kdfId: 1, locked: false))
        next.emit(.ready(.session))
        XCTAssertEqual(a.vault.settings.kdfPin(for: VaultHarness.host), pinA)
    }

    func testAuditWrongPasswordWipes() {
        let a = makeAuditHarness()
        guard a.openAndLoad() != nil else {
            return XCTFail("no helper spawned")
        }

        a.model.refresh()
        guard let runner = a.vault.runners.last else {
            return XCTFail("no helper spawned")
        }
        runner.emit(.error(CtlClientErrorInfo(code: "auth_failed", message: "authentication failed")))
        XCTAssertTrue(runner.terminated)
        XCTAssertFalse(a.vault.cache.isWarm)
        XCTAssertEqual(a.vault.wipeReasons, [.authFailed])
        XCTAssertTrue(a.model.needsPassword)
        XCTAssertEqual(a.model.phase, .awaitingPassword(.load))
        XCTAssertEqual(a.model.errorMessage, "Wrong vault password")
        // The loaded entries stay visible.
        XCTAssertEqual(a.model.rows.count, 3)
        runner.exit(status: 1)
        XCTAssertEqual(a.model.phase, .awaitingPassword(.load))

        // Verify Chain with a wrong password asks again for the same action.
        a.model.cancelPassword()
        a.model.verifyChain()
        XCTAssertEqual(a.model.phase, .awaitingPassword(.verify))
        a.model.submitPassword(a.vault.buffer("wrong"))
        guard let verify = a.vault.runners.last, verify !== runner else {
            return XCTFail("no helper spawned")
        }
        verify.emit(.error(CtlClientErrorInfo(code: "wrong_password_or_tampered", message: "bad password")))
        XCTAssertFalse(a.vault.cache.isWarm)
        XCTAssertEqual(a.vault.wipeReasons, [.authFailed, .authFailed])
        XCTAssertEqual(a.model.phase, .awaitingPassword(.verify))
        XCTAssertTrue(a.model.needsPassword)
        XCTAssertEqual(a.model.errorMessage, "Wrong vault password")
    }
}

// MARK: - AuditViewerModel test doubles

/// Counts the Audit window's Unlock… hand-overs.
@MainActor
final class AuditUnlockLog {
    var count = 0
}

/// An `AuditViewerModel` sharing a `VaultHarness`'s settings, cache, runners and Touch ID;
/// its Unlock… calls the harness's `VaultControlModel`.
@MainActor
final class AuditHarness {
    let vault: VaultHarness
    let unlocks: AuditUnlockLog
    let model: AuditViewerModel

    init(requireTouchID: Bool = false) {
        let vault = VaultHarness(requireTouchID: requireTouchID)
        let unlocks = AuditUnlockLog()
        let clock = vault.clock
        self.vault = vault
        self.unlocks = unlocks
        self.model = AuditViewerModel(
            settings: vault.settings,
            cache: vault.cache,
            runnerFactory: { vault.runners.make() },
            touchID: vault.touchID,
            onRequestUnlock: {
                unlocks.count += 1
                vault.model.requestUnlock(ttlSecs: VaultControlModel.defaultUnlockTTL)
            },
            now: { clock.now }
        )
    }

    nonisolated static let tail = AuditTailResult(
        lines: [
            #"{"seq":1,"ts":"2026-12-11T09:14:02Z","event":"exec_start","tool":"gh","argv":["pr","list"],"decision":"allowed"}"#,
            #"{"seq":2,"ts":"2026-12-11T09:14:05Z","event":"ctl_auth","decision":"denied","code":"auth_failed"}"#,
            #"{"seq":3,"event":"#,
        ],
        cut: [],
        requested: 500,
        truncated: false
    )

    nonisolated static let verified = VerifyResult(
        ok: true,
        files: 2,
        entries: 12345,
        checkpoints: 41,
        info: ["checkpoint 41 verified"],
        warnings: [],
        error: nil,
        infoTruncated: false,
        warningsTruncated: false
    )

    /// Opens the window with a warm cache and loads `tail` (no Touch ID).
    func openAndLoad() -> FakeCtlRunner? {
        vault.warmCache()
        model.windowOpened()
        guard let runner = vault.runners.last else { return nil }
        runner.emit(.kdf(salt: VaultHarness.saltA, kdfId: 2, locked: false))
        runner.emit(.ready(.session))
        runner.emit(.auditTail(Self.tail))
        runner.exit(status: 0)
        return runner
    }
}
