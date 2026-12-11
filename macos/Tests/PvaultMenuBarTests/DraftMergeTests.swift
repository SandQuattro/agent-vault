import Combine
import Foundation
import XCTest
@testable import PvaultMenuBar

// MARK: - Test doubles

/// Records what the model sends and lets the test inject helper events.
@MainActor
final class FakePolicyRunner: PolicyClientRunning {
    private(set) var arguments: [String] = []
    private(set) var initLine: [UInt8] = []
    private(set) var commands: [PolicyClientCommand] = []
    private(set) var stdinClosed = false
    private(set) var terminated = false
    private(set) var isRunning = false
    private var onEvent: (@MainActor (PolicyClientEvent) -> Void)?
    private var onExit: (@MainActor (Int32, String?) -> Void)?

    func start(
        arguments: [String],
        initLine: inout [UInt8],
        onEvent: @escaping @MainActor (PolicyClientEvent) -> Void,
        onExit: @escaping @MainActor (Int32, String?) -> Void
    ) throws {
        self.arguments = arguments
        self.initLine = initLine
        self.onEvent = onEvent
        self.onExit = onExit
        isRunning = true
    }

    func send(_ command: PolicyClientCommand) {
        commands.append(command)
    }

    func closeStdin() {
        stdinClosed = true
    }

    func terminate() {
        terminated = true
        isRunning = false
    }

    func emit(_ event: PolicyClientEvent) {
        onEvent?(event)
    }

    func exit(status: Int32, stderr: String? = nil) {
        isRunning = false
        onExit?(status, stderr)
    }
}

@MainActor
final class FakeTouchID: TouchIDAuthorizing {
    var available = true
    var result: Result<Void, TouchIDError> = .success(())
    private(set) var reasons: [String] = []

    func canEvaluateBiometrics() -> Bool {
        available
    }

    func authorize(reason: String) async -> Result<Void, TouchIDError> {
        reasons.append(reason)
        return result
    }
}

struct FakePolicyChecker: PolicyChecking {
    func check(_ input: PolicyCheckInput) async -> Result<PolicyCheckResult, PolicyCheckError> {
        .failure(PolicyCheckError(message: "not used in tests"))
    }
}

@MainActor
final class RunnerLog {
    private(set) var runners: [FakePolicyRunner] = []

    var last: FakePolicyRunner? {
        runners.last
    }

    func make() -> PolicyClientRunning {
        let runner = FakePolicyRunner()
        runners.append(runner)
        return runner
    }
}

@MainActor
final class EditorHarness {
    nonisolated static let host = "alice@vault-host"
    nonisolated static let saltA = "00112233445566778899aabbccddeeff"
    nonisolated static let saltB = "0123456789abcdeffedcba9876543210"

    let suiteName: String
    let settings: AppSettings
    let clock: TestClock
    let cache: PasswordCache
    let touchID: FakeTouchID
    let runners: RunnerLog
    let model: PolicyEditorModel

    init(requireTouchID: Bool) {
        let suiteName = "DraftMergeTests-\(UUID())"
        let settings = AppSettings(defaults: UserDefaults(suiteName: suiteName)!)
        settings.sshTarget = EditorHarness.host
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
        let runners = RunnerLog()
        let model = PolicyEditorModel(
            settings: settings,
            cache: cache,
            runnerFactory: { runners.make() },
            checker: FakePolicyChecker(),
            touchID: touchID,
            pendingCount: { 3 },
            now: { clock.now }
        )
        self.suiteName = suiteName
        self.settings = settings
        self.clock = clock
        self.cache = cache
        self.touchID = touchID
        self.runners = runners
        self.model = model
    }

    func cleanUp() {
        UserDefaults().removePersistentDomain(forName: suiteName)
    }

    func password(_ text: String) -> SeedBuffer {
        var bytes = Array(text.utf8)
        defer { KeychainStore.zeroBytes(&bytes) }
        return SeedBuffer(copying: bytes)
    }

    /// Lets Touch ID gate tasks run.
    func settle() async {
        for _ in 0..<20 {
            await Task.yield()
        }
    }

    /// Password → load session → `kdf`, `ready`, `loaded`.
    func unlockAndLoad(_ policy: LoadedPolicy) async {
        model.submitPassword(password("fixture-password"))
        await settle()
        guard let runner = runners.last else {
            XCTFail("no helper spawned")
            return
        }
        runner.emit(.kdf(salt: Self.saltA, kdfId: 1))
        runner.emit(.ready)
        runner.emit(.loaded(policy))
    }

    /// Reload from `editing` with a warm cache.
    func reload(_ policy: LoadedPolicy) async {
        model.reload()
        await settle()
        guard let runner = runners.last else {
            XCTFail("no helper spawned")
            return
        }
        runner.emit(.kdf(salt: Self.saltA, kdfId: 1))
        runner.emit(.ready)
        runner.emit(.loaded(policy))
    }
}

// MARK: - Fixtures

enum PolicyFixtures {
    static func args(denyOptions: [String] = []) -> ArgRulesModel {
        ArgRulesModel(
            allowPrefixes: [],
            approvePrefixes: [],
            denyPrefixes: [],
            denyOptions: denyOptions,
            denyTokens: [],
            approveTokens: [],
            approveTokensCi: [],
            soleOptions: nil,
            leadingOptions: [],
            pathExemptPrefixes: [],
            maxExtraPositionals: nil,
            denyShellMeta: true
        )
    }

    static func rules(denyOptions: [String] = [], stdin: Bool = true) -> ToolRules {
        ToolRules(
            approveAll: false,
            allowGitWorkspace: false,
            workspaces: [],
            home: .isolated,
            stdin: stdin,
            passEnv: [],
            env: [:],
            args: args(denyOptions: denyOptions)
        )
    }

    static let effective = EffectiveRulesModel(
        allowPrefixes: [],
        soleOptions: [],
        leadingOptions: [],
        denyPrefixes: [],
        denyOptions: [],
        denyTokens: [],
        approvePrefixes: [],
        approveTokens: [],
        approveTokensCi: [],
        pathExemptPrefixes: [],
        maxExtraPositionals: nil,
        denyShellMeta: true,
        approveAll: false,
        stdinAllowed: true
    )

    static func tool(_ name: String, _ rules: ToolRules) -> PolicyToolView {
        PolicyToolView(
            name: name,
            fixed: FixedFieldsModel(
                mode: "brokered_exec",
                exec: "/usr/bin/\(name)",
                sha256: String(repeating: "a", count: 64),
                interpreter: nil,
                interpreterSha256: nil,
                preset: nil
            ),
            rules: rules,
            presetRules: nil,
            effective: effective
        )
    }

    static func policy(_ tools: [String: ToolRules], version: UInt64 = 7, digest: String = "d7") -> LoadedPolicy {
        LoadedPolicy(
            basePairDigest: digest,
            version: version,
            storedCounter: version,
            signer: "1A2B",
            tools: tools.keys.sorted().map { tool($0, tools[$0]!) },
            secrets: ["gh-token"],
            secretsTruncated: false
        )
    }

    static let preview = PreviewInfo(
        digest: "p8",
        version: 8,
        baseline: "available",
        diff: ["~ tools.gh.args.deny_options = [\"--web\"] (was [])"],
        warnings: []
    )
}

// MARK: - DraftMergeTests

final class DraftMergeTests: XCTestCase {
    private typealias F = PolicyFixtures

    // MARK: Static merge rule

    func testDraftSurvivesWhenBaseUnchanged() {
        let base = ["gh": F.rules(), "aws": F.rules()]
        let draft = F.rules(denyOptions: ["--web"])
        let result = PolicyEditorModel.mergeDrafts(
            drafts: ["gh": draft],
            oldBase: base,
            newBase: ["gh": F.rules(), "aws": F.rules(denyOptions: ["--debug"])]
        )
        XCTAssertEqual(result.kept, ["gh": draft])
        XCTAssertEqual(result.dropped, [])
    }

    @MainActor
    func testDraftDroppedWithNoticeWhenBaseChanged() async {
        let h = EditorHarness(requireTouchID: false)
        defer { h.cleanUp() }
        await h.unlockAndLoad(F.policy(["gh": F.rules(), "aws": F.rules()]))
        XCTAssertEqual(h.model.state, .editing)

        h.model.updateDraft(tool: "gh", rules: F.rules(denyOptions: ["--web"]))
        h.model.updateDraft(tool: "aws", rules: F.rules(denyOptions: ["--profile"]))
        XCTAssertEqual(h.model.dirtyTools, ["gh", "aws"])

        // gh changed on the host; aws did not.
        await h.reload(F.policy(["gh": F.rules(stdin: false), "aws": F.rules()], version: 8, digest: "d8"))

        XCTAssertEqual(h.model.state, .editing)
        XCTAssertEqual(Set(h.model.drafts.keys), ["aws"])
        XCTAssertEqual(h.model.dirtyTools, ["aws"])
        XCTAssertEqual(h.model.notices, ["Draft for gh was dropped because its rules changed on the host"])
        XCTAssertEqual(h.model.loaded?.basePairDigest, "d8")

        let result = PolicyEditorModel.mergeDrafts(
            drafts: ["gh": F.rules(denyOptions: ["--web"])],
            oldBase: ["gh": F.rules()],
            newBase: ["gh": F.rules(stdin: false)]
        )
        XCTAssertEqual(result.kept, [:])
        XCTAssertEqual(result.dropped, ["gh"])
    }

    func testDraftDroppedWhenToolRemoved() {
        let result = PolicyEditorModel.mergeDrafts(
            drafts: ["psql": F.rules(denyOptions: ["-c"]), "gh": F.rules(denyOptions: ["--web"])],
            oldBase: ["psql": F.rules(), "gh": F.rules()],
            newBase: ["gh": F.rules()]
        )
        XCTAssertEqual(result.kept, ["gh": F.rules(denyOptions: ["--web"])])
        XCTAssertEqual(result.dropped, ["psql"])
    }

    @MainActor
    func testDraftEqualToNewBaseIsNotDirtyAfterCommit() async {
        let h = EditorHarness(requireTouchID: false)
        defer { h.cleanUp() }
        await h.unlockAndLoad(F.policy(["gh": F.rules()]))
        let edited = F.rules(denyOptions: ["--web"])
        h.model.updateDraft(tool: "gh", rules: edited)
        XCTAssertTrue(h.model.canReview)

        h.model.reviewAndSign()
        let save = h.runners.last
        XCTAssertEqual(h.runners.runners.count, 2)
        XCTAssertEqual(h.model.state, .previewing)
        save?.emit(.kdf(salt: EditorHarness.saltA, kdfId: 1))
        save?.emit(.ready)
        save?.emit(.preview(F.preview))
        XCTAssertEqual(h.model.state, .reviewing)
        XCTAssertEqual(h.model.preview, F.preview)

        h.model.sign()
        XCTAssertEqual(h.model.state, .committing)
        XCTAssertEqual(save?.commands.last, .commit(digest: "p8"))

        save?.emit(.committed(version: 8, pairDigest: "d8"))
        XCTAssertEqual(h.model.state, .committing)
        save?.emit(.loaded(F.policy(["gh": edited], version: 8, digest: "d8")))

        XCTAssertEqual(h.model.state, .editing)
        XCTAssertTrue(h.model.drafts.isEmpty)
        XCTAssertTrue(h.model.dirtyTools.isEmpty)
        XCTAssertFalse(h.model.canReview)
        XCTAssertFalse(h.model.notices.contains { $0.hasPrefix("Draft for") })
        XCTAssertNil(h.model.preview)
        XCTAssertEqual(save?.stdinClosed, true)

        let result = PolicyEditorModel.mergeDrafts(
            drafts: ["gh": edited],
            oldBase: ["gh": F.rules()],
            newBase: ["gh": edited]
        )
        XCTAssertEqual(result.kept, [:])
        XCTAssertEqual(result.dropped, [])
    }

    // MARK: KDF pin

    @MainActor
    func testKdfPinStoredAfterReadyAndForget() async {
        let h = EditorHarness(requireTouchID: false)
        defer { h.cleanUp() }
        XCTAssertNil(h.model.settings.kdfPin(for: EditorHarness.host))

        h.model.submitPassword(h.password("fixture-password"))
        let load = h.runners.last
        XCTAssertEqual(
            load?.arguments,
            ["policy-client", "--ssh", EditorHarness.host, "--remote-bin", "pvault"]
        )
        load?.emit(.kdf(salt: EditorHarness.saltA, kdfId: 1))
        // Not stored before mutual authentication.
        XCTAssertNil(h.settings.kdfPin(for: EditorHarness.host))
        load?.emit(.ready)
        XCTAssertEqual(h.settings.kdfPin(for: EditorHarness.host), "\(EditorHarness.saltA):1")
        XCTAssertEqual(h.settings.policyKdfPins, [EditorHarness.host: "\(EditorHarness.saltA):1"])
        load?.emit(.loaded(F.policy(["gh": F.rules()])))

        // The next session pins.
        h.model.reload()
        XCTAssertEqual(
            h.runners.last?.arguments,
            ["policy-client", "--ssh", EditorHarness.host, "--remote-bin", "pvault",
             "--kdf-pin", "\(EditorHarness.saltA):1"]
        )
        // A stored pin is not overwritten by a later session.
        h.runners.last?.emit(.kdf(salt: EditorHarness.saltB, kdfId: 1))
        h.runners.last?.emit(.ready)
        XCTAssertEqual(h.settings.kdfPin(for: EditorHarness.host), "\(EditorHarness.saltA):1")
        h.runners.last?.emit(.loaded(F.policy(["gh": F.rules()])))

        h.settings.forgetKdfPins()
        XCTAssertNil(h.settings.kdfPin(for: EditorHarness.host))
        h.model.reload()
        XCTAssertFalse(h.runners.last?.arguments.contains("--kdf-pin") ?? true)
    }

    @MainActor
    func testKdfMismatchFlagsDowngrade() async {
        let h = EditorHarness(requireTouchID: false)
        defer { h.cleanUp() }
        let pinned = "\(EditorHarness.saltA):2"
        h.settings.setKdfPin(pinned, for: EditorHarness.host)

        h.model.submitPassword(h.password("fixture-password"))
        let first = h.runners.last
        XCTAssertEqual(first.map { Array($0.arguments.suffix(2)) }, ["--kdf-pin", pinned])
        first?.emit(.error(PolicyClientErrorInfo(
            code: "kdf_pin_mismatch",
            message: "host KDF parameters differ from the pinned values",
            salt: EditorHarness.saltB,
            kdfId: 1
        )))

        let info = h.model.kdfMismatch
        XCTAssertEqual(info, KdfMismatchInfo(pinned: pinned, observedSalt: EditorHarness.saltB, observedKdfId: 1))
        XCTAssertEqual(info?.pinnedKdfId, 2)
        XCTAssertEqual(info?.isDowngrade, true)
        XCTAssertFalse(KdfMismatchInfo(pinned: "\(EditorHarness.saltA):1", observedSalt: EditorHarness.saltB, observedKdfId: 2).isDowngrade)
        XCTAssertFalse(KdfMismatchInfo(pinned: "\(EditorHarness.saltA):1", observedSalt: EditorHarness.saltB, observedKdfId: 1).isDowngrade)
        XCTAssertFalse(KdfMismatchInfo(pinned: "garbage", observedSalt: EditorHarness.saltB, observedKdfId: 1).isDowngrade)
        // The password stays cached; the window is still locked.
        XCTAssertTrue(h.cache.isWarm)
        XCTAssertEqual(h.model.state, .locked)

        // Trust & Retry: pins to the exact accepted KDF values, then saves the pin after ready.
        h.model.trustAndRetry()
        XCTAssertNil(h.model.kdfMismatch)
        let retry = h.runners.last
        XCTAssertEqual(h.runners.runners.count, 2)
        XCTAssertEqual(retry.map { Array($0.arguments.suffix(2)) }, ["--kdf-pin", "\(EditorHarness.saltB):1"])
        retry?.emit(.kdf(salt: EditorHarness.saltB, kdfId: 1))
        retry?.emit(.ready)
        XCTAssertEqual(h.settings.kdfPin(for: EditorHarness.host), "\(EditorHarness.saltB):1")
    }

    @MainActor
    func testTrustAndRetryRejectsSwappedKdfAndCancelClearsOverride() async {
        let h = EditorHarness(requireTouchID: false)
        defer { h.cleanUp() }
        let pinned = "\(EditorHarness.saltA):2"
        h.settings.setKdfPin(pinned, for: EditorHarness.host)

        h.model.submitPassword(h.password("fixture-password"))
        h.runners.last?.emit(.error(PolicyClientErrorInfo(
            code: "kdf_pin_mismatch",
            message: "host KDF parameters differ from the pinned values",
            salt: EditorHarness.saltB,
            kdfId: 2
        )))

        // If the cache went cold before Trust & Retry and the user cancels the password
        // prompt, the next load must still use the original stored pin.
        h.cache.wipe(.ttlExpired)
        h.model.trustAndRetry()
        XCTAssertTrue(h.model.needsPassword)
        h.model.cancelPasswordPrompt()
        XCTAssertFalse(h.model.needsPassword)

        h.model.submitPassword(h.password("fixture-password"))
        let afterCancel = h.runners.last
        XCTAssertEqual(afterCancel.map { Array($0.arguments.suffix(2)) }, ["--kdf-pin", pinned])
        XCTAssertEqual(h.settings.kdfPin(for: EditorHarness.host), pinned)

        // If the host swaps KDF params again on a Trust & Retry, the helper rejects it
        // because the retry is pinned to the accepted values, and the stored pin stays intact.
        afterCancel?.emit(.error(PolicyClientErrorInfo(
            code: "kdf_pin_mismatch",
            message: "host KDF parameters differ from the pinned values",
            salt: EditorHarness.saltB,
            kdfId: 2
        )))
        h.model.trustAndRetry()
        let retry = h.runners.last
        XCTAssertEqual(retry.map { Array($0.arguments.suffix(2)) }, ["--kdf-pin", "\(EditorHarness.saltB):2"])
        let saltC = String(repeating: "c", count: 32)
        retry?.emit(.error(PolicyClientErrorInfo(
            code: "kdf_pin_mismatch",
            message: "host KDF parameters differ from the pinned values",
            salt: saltC,
            kdfId: 1
        )))
        XCTAssertEqual(h.settings.kdfPin(for: EditorHarness.host), pinned)
        XCTAssertEqual(h.model.kdfMismatch?.observedSalt, saltC)
        XCTAssertEqual(h.model.kdfMismatch?.observedKdfId, 1)
    }

    // MARK: Errors and wipes

    @MainActor
    func testAuthFailedWipesCacheAndRequiresPassword() async {
        let h = EditorHarness(requireTouchID: false)
        defer { h.cleanUp() }
        h.model.submitPassword(h.password("wrong"))
        XCTAssertEqual(h.model.state, .loading)
        let runner = h.runners.last
        XCTAssertEqual(
            runner?.initLine,
            Array("{\"cmd\":\"init\",\"password_hex\":\"77726f6e67\"}\n".utf8)
        )
        XCTAssertEqual(runner?.commands, [.load])

        runner?.emit(.kdf(salt: EditorHarness.saltA, kdfId: 1))
        runner?.emit(.error(PolicyClientErrorInfo(code: "auth_failed", message: "authentication failed")))

        XCTAssertFalse(h.cache.isWarm)
        XCTAssertTrue(h.model.needsPassword)
        XCTAssertEqual(h.model.state, .locked)
        XCTAssertEqual(runner?.terminated, true)
        XCTAssertNotNil(h.model.errorMessage)
        // No pin is stored without a successful `ready`.
        XCTAssertNil(h.settings.kdfPin(for: EditorHarness.host))
    }

    @MainActor
    func testErrorCodeMessages() async {
        let h = EditorHarness(requireTouchID: false)
        defer { h.cleanUp() }

        func fail(_ info: PolicyClientErrorInfo) -> String? {
            h.model.requestLoad()
            h.runners.last?.emit(.error(info))
            return h.model.errorMessage
        }

        h.model.submitPassword(h.password("fixture-password"))
        h.runners.last?.emit(.error(PolicyClientErrorInfo(code: "vault_locked", message: "vault is locked")))
        XCTAssertEqual(h.model.errorMessage, "Vault is locked on \(EditorHarness.host); run `pvault unlock` there")
        XCTAssertTrue(h.cache.isWarm)
        XCTAssertEqual(h.model.state, .locked)

        XCTAssertEqual(
            fail(PolicyClientErrorInfo(code: "rate_limited", message: "too many", retryAfterSecs: 30)),
            "Too many failed attempts; retry in 30 s"
        )
        XCTAssertTrue(h.cache.isWarm)
        XCTAssertEqual(
            fail(PolicyClientErrorInfo(code: "daemon_stale_binary", message: "stale")),
            "The pvault daemon on \(EditorHarness.host) runs an outdated binary; restart the daemon on the host"
        )
        XCTAssertEqual(
            fail(PolicyClientErrorInfo(code: "daemon_unreachable", message: "ssh: error: unrecognized subcommand 'policy-stdio'")),
            "pvault on \(EditorHarness.host) does not support rule editing; upgrade pvault on the host"
        )
        XCTAssertTrue(fail(PolicyClientErrorInfo(code: "protocol_violation", message: "bad mac"))?
            .contains("relay tampering or protocol error") ?? false)
        XCTAssertEqual(
            fail(PolicyClientErrorInfo(code: "policy_invalid", message: "bad \u{202E}value\\")),
            "bad \\u{202e}value\\\\"
        )
    }

    @MainActor
    func testPolicyConflictReloadsAutomatically() async {
        let h = EditorHarness(requireTouchID: false)
        defer { h.cleanUp() }
        await h.unlockAndLoad(F.policy(["gh": F.rules()]))
        h.model.updateDraft(tool: "gh", rules: F.rules(denyOptions: ["--web"]))
        h.model.reviewAndSign()
        let save = h.runners.last
        save?.emit(.ready)
        save?.emit(.error(PolicyClientErrorInfo(
            code: "policy_conflict",
            message: "the global policy changed since it was loaded; reload"
        )))

        XCTAssertEqual(h.runners.runners.count, 3)
        XCTAssertEqual(h.runners.last?.commands, [.load])
        XCTAssertEqual(h.model.state, .loading)
        XCTAssertNil(h.model.preview)
        XCTAssertEqual(h.model.drafts.count, 1)
    }

    @MainActor
    func testWipeKeepsDraftsExceptHostChange() async {
        let h = EditorHarness(requireTouchID: false)
        defer { h.cleanUp() }
        await h.unlockAndLoad(F.policy(["gh": F.rules()]))
        let draft = F.rules(denyOptions: ["--web"])
        h.model.updateDraft(tool: "gh", rules: draft)

        // Review open, then the TTL / sleep wipe: helper terminated, review closed, drafts kept.
        h.model.reviewAndSign()
        let save = h.runners.last
        save?.emit(.ready)
        save?.emit(.preview(F.preview))
        XCTAssertEqual(h.model.state, .reviewing)

        h.cache.wipe(.sleep)
        XCTAssertEqual(h.model.state, .locked)
        XCTAssertNil(h.model.preview)
        XCTAssertEqual(save?.terminated, true)
        XCTAssertEqual(h.model.drafts, ["gh": draft])
        XCTAssertNotNil(h.model.loaded)
        XCTAssertTrue(h.model.hasDrafts)

        var wipeReasons: [PasswordCache.WipeReason] = []
        let wipeSub = h.cache.wipes.sink { wipeReasons.append($0) }
        defer { wipeSub.cancel() }

        // Forget Password while already cold still locks and keeps drafts (nothing on `wipes`).
        h.model.forgetPassword()
        XCTAssertEqual(h.model.state, .locked)
        XCTAssertEqual(h.model.drafts, ["gh": draft])
        XCTAssertEqual(wipeReasons, [])

        // Re-authenticate: the merge keeps the draft (base unchanged).
        await h.unlockAndLoad(F.policy(["gh": F.rules()]))
        XCTAssertEqual(h.model.state, .editing)
        XCTAssertEqual(h.model.drafts, ["gh": draft])

        // Host change: cache wiped, loaded model and drafts cleared.
        h.settings.sshTarget = "bob@other-host"
        XCTAssertFalse(h.cache.isWarm)
        XCTAssertEqual(h.model.state, .locked)
        XCTAssertNil(h.model.loaded)
        XCTAssertTrue(h.model.drafts.isEmpty)
        XCTAssertFalse(h.model.hasDrafts)

        // Also when the cache is already cold.
        await h.unlockAndLoad(F.policy(["gh": F.rules()]))
        h.model.updateDraft(tool: "gh", rules: draft)
        wipeReasons = []
        h.model.forgetPassword()
        XCTAssertFalse(h.cache.isWarm)
        XCTAssertEqual(wipeReasons, [.forgetPassword])
        XCTAssertEqual(h.model.state, .locked)
        XCTAssertEqual(h.model.drafts, ["gh": draft])
        h.settings.remoteBin = "/opt/pvault"
        XCTAssertNil(h.model.loaded)
        XCTAssertTrue(h.model.drafts.isEmpty)
    }

    @MainActor
    func testSignDisabledAfter300s() async {
        let h = EditorHarness(requireTouchID: false)
        defer { h.cleanUp() }
        await h.unlockAndLoad(F.policy(["gh": F.rules()]))
        h.model.updateDraft(tool: "gh", rules: F.rules(denyOptions: ["--web"]))
        h.model.reviewAndSign()
        let save = h.runners.last
        save?.emit(.ready)
        let readyAt = h.clock.now
        XCTAssertEqual(h.model.readyAt, readyAt)
        save?.emit(.preview(F.preview))
        XCTAssertEqual(h.model.state, .reviewing)
        XCTAssertFalse(h.model.signDisabled)

        h.clock.advance(299)
        XCTAssertFalse(h.model.signDisabled)
        h.clock.advance(1)
        XCTAssertTrue(h.model.signDisabled)
        h.model.sign()
        XCTAssertEqual(h.model.state, .reviewing)
        XCTAssertFalse(save?.commands.contains(.commit(digest: "p8")) ?? true)

        // The helper's own session_expired keeps the sheet open with Sign disabled.
        save?.emit(.error(PolicyClientErrorInfo(code: "session_expired", message: "policy-edit session expired")))
        XCTAssertEqual(h.model.state, .reviewing)
        XCTAssertTrue(h.model.sessionExpired)
        XCTAssertTrue(h.model.signDisabled)

        // Re-run preview starts a new session.
        h.model.rerunPreview()
        XCTAssertEqual(h.runners.runners.count, 3)
        XCTAssertEqual(h.model.state, .previewing)
        XCTAssertFalse(h.model.sessionExpired)
    }

    // MARK: Touch ID

    @MainActor
    func testTouchIDUnavailableRefusesBeforePrompt() async {
        let h = EditorHarness(requireTouchID: true)
        defer { h.cleanUp() }
        h.touchID.available = false

        h.model.requestLoad()
        XCTAssertFalse(h.model.needsPassword)
        XCTAssertEqual(h.model.errorMessage, TouchIDGate.rulesUnavailableMessage)
        XCTAssertEqual(h.model.errorMessage, "Touch ID unavailable — disable the setting to edit rules")
        XCTAssertFalse(h.cache.isWarm)
        XCTAssertTrue(h.runners.runners.isEmpty)

        // A password submitted anyway is not cached.
        let buffer = h.password("fixture-password")
        h.model.submitPassword(buffer)
        XCTAssertFalse(h.cache.isWarm)
        buffer.withUnsafeBytes { XCTAssertTrue($0.allSatisfy { $0 == 0 }) }
        XCTAssertTrue(h.runners.runners.isEmpty)

        // Available: the prompt is shown.
        h.touchID.available = true
        h.model.requestLoad()
        XCTAssertTrue(h.model.needsPassword)
    }

    @MainActor
    func testTouchIDCancelKeepsPassword() async {
        let h = EditorHarness(requireTouchID: true)
        defer { h.cleanUp() }
        h.touchID.result = .failure(.cancelled)

        h.model.submitPassword(h.password("fixture-password"))
        await h.settle()

        XCTAssertEqual(h.touchID.reasons, ["Read vault policy on \(EditorHarness.host)"])
        XCTAssertTrue(h.runners.runners.isEmpty)
        XCTAssertTrue(h.cache.isWarm)
        XCTAssertEqual(h.model.state, .locked)
        XCTAssertEqual(h.model.errorMessage, "Touch ID cancelled")

        // Approved: the load starts with the cached password, no new prompt.
        h.touchID.result = .success(())
        h.model.requestLoad()
        XCTAssertFalse(h.model.needsPassword)
        await h.settle()
        XCTAssertEqual(h.runners.runners.count, 1)
        XCTAssertEqual(h.model.state, .loading)
        h.runners.last?.emit(.ready)
        h.runners.last?.emit(.loaded(F.policy(["gh": F.rules()])))
        XCTAssertEqual(h.model.state, .editing)

        // Preview and Sign each require Touch ID with their own reason.
        h.model.updateDraft(tool: "gh", rules: F.rules(denyOptions: ["--web"]))
        h.model.reviewAndSign()
        await h.settle()
        XCTAssertEqual(h.touchID.reasons.last, "Preview policy changes on \(EditorHarness.host)")
        let save = h.runners.last
        save?.emit(.ready)
        save?.emit(.preview(F.preview))

        h.touchID.result = .failure(.cancelled)
        h.model.sign()
        await h.settle()
        XCTAssertEqual(h.touchID.reasons.last, "Sign policy v8 on \(EditorHarness.host)")
        XCTAssertEqual(h.model.state, .reviewing)
        XCTAssertEqual(save?.commands.count, 1)
        XCTAssertTrue(h.cache.isWarm)

        h.touchID.result = .success(())
        h.model.sign()
        await h.settle()
        XCTAssertEqual(h.model.state, .committing)
        XCTAssertEqual(save?.commands.last, .commit(digest: "p8"))
    }

    @MainActor
    func testPreviewSendsOnlyDirtyToolsSorted() async {
        let h = EditorHarness(requireTouchID: false)
        defer { h.cleanUp() }
        await h.unlockAndLoad(F.policy(["wrangler": F.rules(), "aws": F.rules(), "gh": F.rules(), "psql": F.rules()]))
        XCTAssertEqual(h.model.selectedTool, "aws")
        XCTAssertEqual(h.runners.last?.stdinClosed, true)

        let ghDraft = F.rules(denyOptions: ["--web"])
        let awsDraft = F.rules(stdin: false)
        h.model.updateDraft(tool: "wrangler", rules: F.rules(denyOptions: ["deploy"]))
        h.model.updateDraft(tool: "gh", rules: ghDraft)
        h.model.updateDraft(tool: "aws", rules: awsDraft)
        // Setting a draft back to its base removes it.
        h.model.updateDraft(tool: "wrangler", rules: F.rules())
        // Unknown tools are ignored.
        h.model.updateDraft(tool: "nope", rules: ghDraft)
        XCTAssertEqual(h.model.dirtyTools, ["aws", "gh"])

        h.model.reviewAndSign()
        XCTAssertEqual(h.model.state, .previewing)
        XCTAssertEqual(
            h.runners.last?.commands,
            [.preview(basePairDigest: "d7", edits: [
                ToolEditModel(tool: "aws", rules: awsDraft),
                ToolEditModel(tool: "gh", rules: ghDraft),
            ])]
        )

        // Cancel closes stdin and returns to editing with drafts intact.
        h.model.cancelReview()
        XCTAssertEqual(h.model.state, .editing)
        XCTAssertEqual(h.runners.last?.stdinClosed, true)
        XCTAssertEqual(h.model.dirtyTools, ["aws", "gh"])

        // Revert one tool, then discard all.
        h.model.revert(tool: "aws")
        XCTAssertEqual(h.model.dirtyTools, ["gh"])
        h.model.discardDrafts()
        XCTAssertFalse(h.model.hasDrafts)
        XCTAssertFalse(h.model.canReview)
    }

    @MainActor
    func testShutdownWipesAndDropsDrafts() async {
        let h = EditorHarness(requireTouchID: false)
        defer { h.cleanUp() }
        await h.unlockAndLoad(F.policy(["gh": F.rules()]))
        h.model.updateDraft(tool: "gh", rules: F.rules(denyOptions: ["--web"]))
        h.model.reload()
        let running = h.runners.last

        h.model.shutdown()
        XCTAssertFalse(h.cache.isWarm)
        XCTAssertEqual(h.model.state, .locked)
        XCTAssertFalse(h.model.hasDrafts)
        XCTAssertEqual(running?.terminated, true)

        // Late events from the terminated helper are ignored.
        running?.emit(.loaded(F.policy(["gh": F.rules(stdin: false)], version: 9, digest: "d9")))
        XCTAssertEqual(h.model.loaded?.basePairDigest, "d7")
        XCTAssertEqual(h.model.state, .locked)
    }
}
