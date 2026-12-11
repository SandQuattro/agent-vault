import Foundation
import XCTest
@testable import PvaultMenuBar

// MARK: - Test doubles

/// Returns a fixed `policy-check` result and records every input.
final class RecordingPolicyChecker: PolicyChecking, @unchecked Sendable {
    private let lock = NSLock()
    private var _inputs: [PolicyCheckInput] = []
    private let result: Result<PolicyCheckResult, PolicyCheckError>

    init(result: Result<PolicyCheckResult, PolicyCheckError>) {
        self.result = result
    }

    var inputs: [PolicyCheckInput] {
        lock.lock()
        defer { lock.unlock() }
        return _inputs
    }

    func check(_ input: PolicyCheckInput) async -> Result<PolicyCheckResult, PolicyCheckError> {
        lock.lock()
        _inputs.append(input)
        lock.unlock()
        return result
    }
}

@MainActor
final class PromoteHarness {
    let suiteName: String
    let settings: AppSettings
    let cache: PasswordCache
    let runners: RunnerLog
    let checker: RecordingPolicyChecker
    let model: PolicyEditorModel

    init(checkResult: Result<PolicyCheckResult, PolicyCheckError>) {
        let suiteName = "PromoteTests-\(UUID())"
        let settings = AppSettings(defaults: UserDefaults(suiteName: suiteName)!)
        settings.sshTarget = EditorHarness.host
        settings.remoteBin = "pvault"
        settings.requireTouchID = false
        let clock = TestClock()
        let cache = PasswordCache(
            now: { clock.now },
            scheduler: FakeCacheScheduler(),
            workspaceCenter: NotificationCenter(),
            distributedCenter: NotificationCenter()
        )
        let runners = RunnerLog()
        let checker = RecordingPolicyChecker(result: checkResult)
        let model = PolicyEditorModel(
            settings: settings,
            cache: cache,
            runnerFactory: { runners.make() },
            checker: checker,
            touchID: FakeTouchID(),
            pendingCount: { 2 },
            now: { clock.now }
        )
        self.suiteName = suiteName
        self.settings = settings
        self.cache = cache
        self.runners = runners
        self.checker = checker
        self.model = model
    }

    func cleanUp() {
        UserDefaults().removePersistentDomain(forName: suiteName)
    }

    func settle() async {
        for _ in 0..<40 {
            await Task.yield()
        }
    }

    func unlockAndLoad(_ policy: LoadedPolicy) async {
        var bytes = Array("fixture-password".utf8)
        let buffer = SeedBuffer(copying: bytes)
        KeychainStore.zeroBytes(&bytes)
        model.submitPassword(buffer)
        await settle()
        guard let runner = runners.last else {
            XCTFail("no helper spawned")
            return
        }
        runner.emit(.kdf(salt: EditorHarness.saltA, kdfId: 1))
        runner.emit(.ready)
        runner.emit(.loaded(policy))
    }
}

// MARK: - Fixtures

private enum PF {
    static let truncatedToken = "merge\u{2026}(+12 bytes)"

    static func request(
        tool: String = "gh",
        argv: [String] = ["pr", "merge", "12", "--squash"],
        matchedRule: String = "approve_prefix: pr merge",
        approvalId: String = "A1B2",
        isDaemonTruncated: Bool = false
    ) -> PromoteRequest {
        PromoteRequest(
            tool: tool,
            argv: argv,
            matchedRule: matchedRule,
            approvalId: approvalId,
            isDaemonTruncated: isDaemonTruncated
        )
    }

    static func rules(
        allow: [[String]] = [],
        approve: [[String]] = [],
        deny: [[String]] = [],
        approveTokens: [String] = [],
        approveTokensCi: [String] = []
    ) -> ToolRules {
        var r = PolicyFixtures.rules()
        r.args.allowPrefixes = allow
        r.args.approvePrefixes = approve
        r.args.denyPrefixes = deny
        r.args.approveTokens = approveTokens
        r.args.approveTokensCi = approveTokensCi
        return r
    }

    static func preset(allow: [[String]], approve: [[String]] = []) -> PresetRulesModel {
        PresetRulesModel(
            allowPrefixes: allow,
            leadingOptions: [],
            maxExtraPositionals: nil,
            denyPrefixes: [],
            denyOptions: [],
            denyTokens: [],
            approvePrefixes: approve,
            approveTokensCi: [],
            pathExemptPrefixes: [],
            staticEnv: [:],
            requiredStaticEnv: [],
            immutableEnv: [:],
            envAllowlist: [],
            forceStdinFalse: false,
            getoptLong: true
        )
    }

    static func effective(leadingOptions: [String] = []) -> EffectiveRulesModel {
        EffectiveRulesModel(
            allowPrefixes: [],
            soleOptions: [],
            leadingOptions: leadingOptions,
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
    }

    static func tool(
        _ name: String = "gh",
        rules: ToolRules = PF.rules(),
        preset: PresetRulesModel? = nil,
        leadingOptions: [String] = []
    ) -> PolicyToolView {
        let base = PolicyFixtures.tool(name, rules)
        return PolicyToolView(
            name: base.name,
            fixed: base.fixed,
            rules: rules,
            presetRules: preset,
            effective: effective(leadingOptions: leadingOptions)
        )
    }

    static func policy(_ tools: [PolicyToolView], version: UInt64 = 7) -> LoadedPolicy {
        LoadedPolicy(
            basePairDigest: "d\(version)",
            version: version,
            storedCounter: version,
            signer: "1A2B",
            tools: tools,
            secrets: [],
            secretsTruncated: false
        )
    }

    static func checkResult(verdict: String?, rule: String? = nil, code: String? = nil, message: String? = nil) -> PolicyCheckResult {
        PolicyCheckResult(effective: effective(), verdict: verdict, rule: rule, code: code, message: message)
    }

    static func approvalView(argv: [String], matchedRule: String = "approve_prefix: pr merge") -> ApprovalView {
        ApprovalView(
            id: "Q9Z8",
            tool: "gh",
            exec: "/usr/bin/gh",
            argv: argv,
            envSecrets: [],
            cwd: "/home/a/repo",
            workspace: "/home/a/repo",
            socket: "/run/pvault/approver.sock",
            peer: PeerView(pid: 42, uid: 501, exe: "/usr/bin/claude"),
            matchedRule: matchedRule,
            configDigests: [],
            createdUnix: 1_800_000_000,
            deadlineUnix: 1_800_000_120
        )
    }
}

// MARK: - PromoteTests

final class PromoteTests: XCTestCase {
    // MARK: Leading path and stepper

    func testLeadingPathStopsAtFirstDashToken() {
        XCTAssertEqual(PromotePlanner.leadingPath(["pr", "merge", "12", "--squash"]), ["pr", "merge", "12"])
        XCTAssertEqual(PromotePlanner.leadingPath(["pr", "--repo", "x", "merge"]), ["pr"])
        XCTAssertEqual(PromotePlanner.leadingPath(["-R", "x", "pr"]), [])
        XCTAssertEqual(PromotePlanner.leadingPath(["-"]), [])
        XCTAssertEqual(PromotePlanner.leadingPath(["--", "pr"]), [])
        XCTAssertEqual(PromotePlanner.leadingPath([]), [])
        // An empty token does not start with `-` and stays in the path (as in Rust).
        XCTAssertEqual(PromotePlanner.leadingPath(["", "x", "-y"]), ["", "x"])
    }

    func testStepperRangeAndDefault() {
        XCTAssertNil(PromotePlanner.stepperRange([]))
        XCTAssertEqual(PromotePlanner.defaultLength([]), 0)

        let one = ["pr"]
        XCTAssertEqual(PromotePlanner.stepperRange(one), 1...1)
        XCTAssertEqual(PromotePlanner.defaultLength(one), 1)

        let five = ["a", "b", "c", "d", "e"]
        XCTAssertEqual(PromotePlanner.stepperRange(five), 1...5)
        XCTAssertEqual(PromotePlanner.defaultLength(five), 2)

        let twelve = (0..<12).map { "t\($0)" }
        XCTAssertEqual(PromotePlanner.stepperRange(twelve), 1...8)
        XCTAssertEqual(PromotePlanner.defaultLength(twelve), 2)
        XCTAssertEqual(PromotePlanner.maxPrefixLength, 8)
    }

    // MARK: Block reasons

    func testBlockReasonsEachCase() {
        let tool = PF.tool()
        func reason(_ request: PromoteRequest, tool: PolicyToolView? = tool, prefix: [String]) -> String? {
            PromotePlanner.blockReason(request: request, tool: tool, prefix: prefix)
        }

        XCTAssertNil(reason(PF.request(), prefix: ["pr", "merge"]))

        XCTAssertEqual(
            reason(PF.request(argv: ["pr", "", "x"]), prefix: ["pr", ""]),
            "A selected token is empty"
        )
        XCTAssertEqual(
            reason(PF.request(argv: ["pr", "me*ge"]), prefix: ["pr", "me*ge"]),
            "A selected token contains '*', which would act as a glob"
        )
        XCTAssertEqual(
            reason(PF.request(argv: ["pr", "a\\x1b"]), prefix: ["pr", "a\\x1b"]),
            "A selected token contains '\\' (possible display escape)"
        )
        XCTAssertEqual(
            reason(PF.request(argv: ["pr", "[REDACTED:token]"]), prefix: ["pr", "[REDACTED:token]"]),
            "A selected token is redacted"
        )
        XCTAssertEqual(
            reason(PF.request(argv: ["pr", PF.truncatedToken]), prefix: ["pr", PF.truncatedToken]),
            "A selected token is truncated"
        )
        XCTAssertEqual(
            reason(PF.request(), tool: PF.tool(leadingOptions: ["-R"]), prefix: ["pr", "merge"]),
            "This tool uses leading options; edit its rules manually"
        )
        XCTAssertEqual(
            reason(PF.request(tool: "kubectl"), tool: nil, prefix: ["pr", "merge"]),
            "Tool kubectl is not in the loaded policy"
        )
        XCTAssertEqual(
            reason(PF.request(isDaemonTruncated: true), prefix: ["pr", "merge"]),
            "Approval details were truncated by the daemon"
        )
        XCTAssertEqual(
            reason(PF.request(argv: ["--version"]), prefix: []),
            "No leading subcommand tokens to promote"
        )
        // Tokens outside the selected prefix do not block.
        XCTAssertNil(reason(PF.request(argv: ["pr", "merge", "*"]), prefix: ["pr", "merge"]))
    }

    func testBlockReasonOrderAndDisplayEscaping() {
        // Missing tool wins over everything else.
        XCTAssertEqual(
            PromotePlanner.block(request: PF.request(argv: [], isDaemonTruncated: true), tool: nil, prefix: []),
            .toolMissing("gh")
        )
        // Leading options win over an empty path.
        XCTAssertEqual(
            PromotePlanner.block(request: PF.request(argv: ["-R"]), tool: PF.tool(leadingOptions: ["-R"]), prefix: []),
            .leadingOptions
        )
        // Daemon truncation wins over the per-token truncation check.
        let view = PF.approvalView(argv: ["pr", PF.truncatedToken])
        let request = PromoteRequest(view: view)
        XCTAssertTrue(request.isDaemonTruncated)
        XCTAssertEqual(
            PromotePlanner.block(request: request, tool: PF.tool(), prefix: ["pr", PF.truncatedToken]),
            .daemonTruncated
        )
        // Empty wins over glob; glob over backslash.
        XCTAssertEqual(
            PromotePlanner.block(request: PF.request(argv: ["*", ""]), tool: PF.tool(), prefix: ["*", ""]),
            .emptyToken
        )
        XCTAssertEqual(
            PromotePlanner.block(request: PF.request(argv: ["\\", "*"]), tool: PF.tool(), prefix: ["\\", "*"]),
            .globToken
        )
        // Only the dynamic tool name is escaped for display; the fixed `\` reason is not doubled.
        XCTAssertEqual(PromoteBlock.toolMissing("a\u{202E}b").displayMessage, "Tool a\\u{202e}b is not in the loaded policy")
        XCTAssertEqual(PromoteBlock.backslashToken.displayMessage, "A selected token contains '\\' (possible display escape)")
    }

    func testDraftEffectiveLeadingOptionsBlocksPromote() {
        let baseTool = PF.tool(leadingOptions: [])
        let request = PF.request(argv: ["pr", "merge"])
        XCTAssertNil(PromotePlanner.block(request: request, tool: baseTool, prefix: ["pr", "merge"]))

        let draftEffective = PF.tool(leadingOptions: ["-R"]).effective
        XCTAssertEqual(
            PromotePlanner.block(
                request: request,
                tool: baseTool,
                prefix: ["pr", "merge"],
                effective: draftEffective
            ),
            .leadingOptions
        )
    }

    func testPromoteRequestFromView() {
        let request = PromoteRequest(view: PF.approvalView(argv: ["pr", "merge", "12"]))
        XCTAssertEqual(request.tool, "gh")
        XCTAssertEqual(request.argv, ["pr", "merge", "12"])
        XCTAssertEqual(request.matchedRule, "approve_prefix: pr merge")
        XCTAssertEqual(request.approvalId, "Q9Z8")
        XCTAssertFalse(request.isDaemonTruncated)
    }

    func testPromoteTargetLabelsAndFields() {
        XCTAssertEqual(PromoteTarget.allCases, [.allow, .requireApproval, .deny])
        XCTAssertEqual(PromoteTarget.allCases.map(\.label), ["Allow", "Require approval", "Deny"])
        XCTAssertEqual(PromoteTarget.allCases.map(\.fieldName), ["allow_prefixes", "approve_prefixes", "deny_prefixes"])
    }

    // MARK: Staging

    func testAllowMaterializesPresetDefaults() {
        let preset = PF.preset(allow: [["pr", "view"], ["issue", "list"]])
        let tool = PF.tool(preset: preset)
        let staged = PromotePlanner.stage(prefix: ["pr", "merge"], target: .allow, draft: tool.rules, tool: tool)
        XCTAssertEqual(staged.rules.args.allowPrefixes, [["pr", "view"], ["issue", "list"], ["pr", "merge"]])
        XCTAssertEqual(staged.notice, "Copied 2 preset allow prefixes so they are not replaced")
        // Only allow_prefixes changes.
        var expected = tool.rules
        expected.args.allowPrefixes = staged.rules.args.allowPrefixes
        XCTAssertEqual(staged.rules, expected)

        // A non-empty explicit list already replaces the preset: no copy.
        let explicit = PF.rules(allow: [["repo", "view"]])
        let tool2 = PF.tool(rules: explicit, preset: preset)
        let staged2 = PromotePlanner.stage(prefix: ["pr", "merge"], target: .allow, draft: explicit, tool: tool2)
        XCTAssertEqual(staged2.rules.args.allowPrefixes, [["repo", "view"], ["pr", "merge"]])
        XCTAssertNil(staged2.notice)

        // No preset: plain append.
        let tool3 = PF.tool()
        let staged3 = PromotePlanner.stage(prefix: ["pr"], target: .allow, draft: tool3.rules, tool: tool3)
        XCTAssertEqual(staged3.rules.args.allowPrefixes, [["pr"]])
        XCTAssertNil(staged3.notice)

        // Approve and deny append to the explicit list (presets are unioned, not replaced).
        let tool4 = PF.tool(preset: PF.preset(allow: [["pr", "view"]], approve: [["pr", "close"]]))
        let approve = PromotePlanner.stage(prefix: ["pr", "merge"], target: .requireApproval, draft: tool4.rules, tool: tool4)
        XCTAssertEqual(approve.rules.args.approvePrefixes, [["pr", "merge"]])
        XCTAssertEqual(approve.rules.args.allowPrefixes, [])
        XCTAssertNil(approve.notice)
        let deny = PromotePlanner.stage(prefix: ["pr", "merge"], target: .deny, draft: tool4.rules, tool: tool4)
        XCTAssertEqual(deny.rules.args.denyPrefixes, [["pr", "merge"]])
        XCTAssertEqual(deny.rules.args.allowPrefixes, [])
    }

    func testStageIsNoOpWhenAlreadyPresent() {
        let draft = PF.rules(allow: [["pr", "view"]], approve: [["pr", "merge"]], deny: [["repo", "delete"]])
        let tool = PF.tool(rules: draft)
        for (target, prefix) in [
            (PromoteTarget.allow, ["pr", "view"]),
            (PromoteTarget.requireApproval, ["pr", "merge"]),
            (PromoteTarget.deny, ["repo", "delete"]),
        ] {
            let staged = PromotePlanner.stage(prefix: prefix, target: target, draft: draft, tool: tool)
            XCTAssertEqual(staged.rules, draft, "\(target)")
            XCTAssertEqual(staged.notice, "Prefix already present", "\(target)")
        }

        // Already in the preset allow list (explicit list empty): nothing to copy or add.
        let presetTool = PF.tool(preset: PF.preset(allow: [["pr", "view"]]))
        let staged = PromotePlanner.stage(prefix: ["pr", "view"], target: .allow, draft: presetTool.rules, tool: presetTool)
        XCTAssertEqual(staged.rules, presetTool.rules)
        XCTAssertEqual(staged.notice, "Prefix already present")
    }

    // MARK: Own approve rule

    func testOwnApproveRuleRemovableOnlyForSingleOwnEntry() {
        let draft = PF.rules(approve: [["pr", "close"], ["pr", "merge"]], approveTokens: ["--force"])
        let match = PromotePlanner.ownApproveRuleMatch(matchedRule: "approve_prefix: pr merge", draft: draft)
        XCTAssertEqual(match, .removable(kind: .prefix, index: 1))
        let removed = PromotePlanner.removeApproveRule(match, from: draft)
        XCTAssertEqual(removed.args.approvePrefixes, [["pr", "close"]])
        XCTAssertEqual(removed.args.approveTokens, ["--force"])

        let token = PromotePlanner.ownApproveRuleMatch(matchedRule: "approve_token: --force", draft: draft)
        XCTAssertEqual(token, .removable(kind: .token, index: 0))
        XCTAssertEqual(PromotePlanner.removeApproveRule(token, from: draft).args.approveTokens, [])

        // Non-removable matches leave the draft unchanged.
        for m in [ApproveRuleMatch.ambiguous, .notOwn, .approveAll, .none] {
            XCTAssertEqual(PromotePlanner.removeApproveRule(m, from: draft), draft)
        }
        // A stale index is ignored.
        XCTAssertEqual(PromotePlanner.removeApproveRule(.removable(kind: .prefix, index: 9), from: draft), draft)
        // Not an approve rule.
        XCTAssertEqual(PromotePlanner.ownApproveRuleMatch(matchedRule: "allow_prefix: pr view", draft: draft), .none)
        XCTAssertEqual(PromotePlanner.ownApproveRuleMatch(matchedRule: "", draft: draft), .none)
    }

    func testPresetOnlyApproveRuleIsNotOwn() {
        // `pr merge` is only in the preset / a manifest, not in the tool's own list.
        let draft = PF.rules(approve: [["pr", "close"]])
        XCTAssertEqual(
            PromotePlanner.ownApproveRuleMatch(matchedRule: "approve_prefix: pr merge", draft: draft),
            .notOwn
        )
        XCTAssertEqual(
            PromotePlanner.ownApproveRuleMatch(matchedRule: "approve_token_ci: *drop*", draft: draft),
            .notOwn
        )
        XCTAssertEqual(
            PromotePlanner.ownApproveRuleMatch(matchedRule: "approve_token: main", draft: draft),
            .notOwn
        )
    }

    func testAmbiguousWhenTwoMatchesOrSpaceOrBackslash() {
        // Two entries join to the same text: ["pr", "merge"] and ["pr merge"].
        let twoMatches = PF.rules(approve: [["pr", "merge"], ["pr merge"]])
        XCTAssertEqual(
            PromotePlanner.ownApproveRuleMatch(matchedRule: "approve_prefix: pr merge", draft: twoMatches),
            .ambiguous
        )
        // A duplicate entry.
        let duplicate = PF.rules(approve: [["pr", "merge"], ["pr", "merge"]])
        XCTAssertEqual(
            PromotePlanner.ownApproveRuleMatch(matchedRule: "approve_prefix: pr merge", draft: duplicate),
            .ambiguous
        )
        // A single entry whose token has a space.
        let space = PF.rules(approve: [["pr merge"]])
        XCTAssertEqual(
            PromotePlanner.ownApproveRuleMatch(matchedRule: "approve_prefix: pr merge", draft: space),
            .ambiguous
        )
        // A single entry whose token has a backslash.
        let backslash = PF.rules(approve: [["pr", "a\\b"]])
        XCTAssertEqual(
            PromotePlanner.ownApproveRuleMatch(matchedRule: "approve_prefix: pr a\\b", draft: backslash),
            .ambiguous
        )
        let tokenSpace = PF.rules(approveTokens: ["a b"])
        XCTAssertEqual(
            PromotePlanner.ownApproveRuleMatch(matchedRule: "approve_token: a b", draft: tokenSpace),
            .ambiguous
        )
    }

    func testApproveTokenCiOwnMatch() {
        let draft = PF.rules(approveTokens: ["*drop*"], approveTokensCi: ["*prod*", "*drop*"])
        let match = PromotePlanner.ownApproveRuleMatch(matchedRule: "approve_token_ci: *drop*", draft: draft)
        XCTAssertEqual(match, .removable(kind: .tokenCi, index: 1))
        let removed = PromotePlanner.removeApproveRule(match, from: draft)
        XCTAssertEqual(removed.args.approveTokensCi, ["*prod*"])
        XCTAssertEqual(removed.args.approveTokens, ["*drop*"])

        // `approve_token:` must not be confused with `approve_token_ci:`.
        let plain = PromotePlanner.ownApproveRuleMatch(matchedRule: "approve_token: *drop*", draft: draft)
        XCTAssertEqual(plain, .removable(kind: .token, index: 0))
    }

    func testApproveAllPointsToSettings() {
        var draft = PF.rules(approve: [["pr", "merge"]])
        draft.approveAll = true
        XCTAssertEqual(
            PromotePlanner.ownApproveRuleMatch(matchedRule: "approve_all: true", draft: draft),
            .approveAll
        )
        XCTAssertEqual(PromotePlanner.removeApproveRule(.approveAll, from: draft), draft)
    }

    // MARK: Verdict line

    func testVerdictLines() {
        XCTAssertEqual(
            PromotePlanner.verdictLine(.success(PF.checkResult(verdict: "allow"))),
            "With staged changes this request would be: allowed (advisory)"
        )
        XCTAssertEqual(
            PromotePlanner.verdictLine(.success(PF.checkResult(verdict: "approve", rule: "approve_prefix: pr merge"))),
            "With staged changes this request would be: need approval (approve_prefix: pr merge) (advisory)"
        )
        XCTAssertEqual(
            PromotePlanner.verdictLine(.success(PF.checkResult(verdict: "deny", code: "denied_prefix", message: "deny_prefix: pr\u{1b}"))),
            "With staged changes this request would be: denied (deny_prefix: pr\\x1b) (advisory)"
        )
        XCTAssertEqual(
            PromotePlanner.verdictLine(.failure(PolicyCheckError(message: "bad\\input"))),
            "The advisory check failed: bad\\\\input"
        )
    }

    // MARK: Model integration

    @MainActor
    func testStagePromoteUpdatesDraftRecordsApprovalAndRunsAdvisoryCheck() async {
        let deny = PF.checkResult(verdict: "deny", code: "denied_prefix", message: "deny_prefix: pr merge")
        let h = PromoteHarness(checkResult: .success(deny))
        defer { h.cleanUp() }
        let gh = PF.tool(rules: PF.rules(approve: [["pr", "merge"]]))
        let other = PF.tool("aws")

        // Promote opened while locked: selection is set before the load and kept after it.
        let request = PF.request(approvalId: "A1\u{202E}B2")
        h.model.beginPromote(request)
        XCTAssertEqual(h.model.selectedTool, "gh")
        await h.unlockAndLoad(PF.policy([other, gh]))
        XCTAssertEqual(h.model.state, .editing)
        XCTAssertEqual(h.model.selectedTool, "gh")
        XCTAssertEqual(h.model.pendingPromote, request)

        h.model.stagePromote(length: 2, target: .deny, removeApproveRule: true)
        XCTAssertEqual(h.model.drafts["gh"]?.args.denyPrefixes, [["pr", "merge"]])
        XCTAssertEqual(h.model.drafts["gh"]?.args.approvePrefixes, [])
        XCTAssertEqual(h.model.promotedApprovalIdsInChanges, ["A1\u{202E}B2"])
        // Nothing was sent to the daemon: only the load session exists, with only `load`.
        XCTAssertEqual(h.runners.runners.count, 1)
        XCTAssertEqual(h.runners.last?.commands, [.load])

        await h.settle()
        XCTAssertEqual(h.checker.inputs.last(where: { $0.argv != nil })?.argv, request.argv)
        XCTAssertEqual(h.checker.inputs.last(where: { $0.argv != nil })?.rules, h.model.drafts["gh"])
        XCTAssertEqual(
            h.model.promoteVerdict,
            "With staged changes this request would be: denied (deny_prefix: pr merge) (advisory)"
        )

        // Reverting the tool drops the approval from the review notice.
        h.model.revert(tool: "gh")
        XCTAssertEqual(h.model.promotedApprovalIdsInChanges, [])
        XCTAssertTrue(h.model.stagedPromotes.isEmpty)

        // Closing the promote resets the verdict.
        h.model.dismissPromote()
        XCTAssertNil(h.model.pendingPromote)
        XCTAssertNil(h.model.promoteVerdict)
    }

    @MainActor
    func testStagePromoteRefusesBlockedOrOutOfRange() async {
        let h = PromoteHarness(checkResult: .success(PF.checkResult(verdict: "allow")))
        defer { h.cleanUp() }
        await h.unlockAndLoad(PF.policy([PF.tool()]))

        h.model.beginPromote(PF.request(argv: ["pr", "me*ge"]))
        h.model.stagePromote(length: 2, target: .allow, removeApproveRule: false)
        XCTAssertTrue(h.model.drafts.isEmpty)

        h.model.beginPromote(PF.request(argv: ["pr", "merge"]))
        h.model.stagePromote(length: 3, target: .allow, removeApproveRule: false)
        h.model.stagePromote(length: 0, target: .allow, removeApproveRule: false)
        XCTAssertTrue(h.model.drafts.isEmpty)

        h.model.beginPromote(PF.request(tool: "kubectl", argv: ["get", "pods"]))
        h.model.stagePromote(length: 1, target: .allow, removeApproveRule: false)
        XCTAssertTrue(h.model.drafts.isEmpty)
        // A tool that is not loaded is not selected.
        XCTAssertEqual(h.model.selectedTool, "gh")

        // Staging an already-present prefix leaves no draft and no staged approval.
        let present = PF.tool(rules: PF.rules(allow: [["pr", "view"]]))
        let h2 = PromoteHarness(checkResult: .success(PF.checkResult(verdict: "allow")))
        defer { h2.cleanUp() }
        await h2.unlockAndLoad(PF.policy([present]))
        h2.model.beginPromote(PF.request(argv: ["pr", "view"]))
        h2.model.stagePromote(length: 2, target: .allow, removeApproveRule: false)
        XCTAssertTrue(h2.model.drafts.isEmpty)
        XCTAssertEqual(h2.model.promoteNotice, "Prefix already present")
        XCTAssertEqual(h2.model.promotedApprovalIdsInChanges, [])
    }

    @MainActor
    func testStagedPromotesClearedOnDiscardHostChangeAndCommit() async {
        let h = PromoteHarness(checkResult: .success(PF.checkResult(verdict: "allow")))
        defer { h.cleanUp() }
        let gh = PF.tool()
        await h.unlockAndLoad(PF.policy([gh]))

        h.model.beginPromote(PF.request(approvalId: "X1"))
        h.model.stagePromote(length: 2, target: .allow, removeApproveRule: false)
        XCTAssertEqual(h.model.promotedApprovalIdsInChanges, ["X1"])
        h.model.discardDrafts()
        XCTAssertEqual(h.model.promotedApprovalIdsInChanges, [])

        // Commit: the review notice lists the id until `committed`.
        h.model.stagePromote(length: 2, target: .allow, removeApproveRule: false)
        XCTAssertEqual(h.model.promotedApprovalIdsInChanges, ["X1"])
        let staged = h.model.drafts["gh"]!
        h.model.reviewAndSign()
        let save = h.runners.last
        save?.emit(.kdf(salt: EditorHarness.saltA, kdfId: 1))
        save?.emit(.ready)
        save?.emit(.preview(PreviewInfo(digest: "p8", version: 8, baseline: "v7", diff: ["+x"], warnings: [])))
        XCTAssertEqual(h.model.state, .reviewing)
        XCTAssertEqual(h.model.promotedApprovalIdsInChanges, ["X1"])
        h.model.sign()
        save?.emit(.committed(version: 8, pairDigest: "d8"))
        XCTAssertTrue(h.model.stagedPromotes.isEmpty)
        save?.emit(.loaded(PF.policy([PF.tool(rules: staged)], version: 8)))
        XCTAssertEqual(h.model.state, .editing)
        XCTAssertTrue(h.model.drafts.isEmpty)

        // Host change clears the pending promote and staged ids.
        h.model.stagePromote(length: 1, target: .deny, removeApproveRule: false)
        XCTAssertEqual(h.model.promotedApprovalIdsInChanges, ["X1"])
        h.settings.sshTarget = "bob@other-host"
        XCTAssertNil(h.model.pendingPromote)
        XCTAssertTrue(h.model.stagedPromotes.isEmpty)
        XCTAssertNil(h.model.loaded)
    }
}
