import AppKit
import Combine
import Foundation
import SwiftUI

/// Rules window session state (spec "Session state machine"):
///
/// - `locked` → (password + Touch ID) → `loading` → `loaded` → `editing`;
/// - `editing` → Review & Sign → `previewing` → `preview` → `reviewing`;
/// - `reviewing` → (Touch ID + Sign) → `committing` → `committed` + `loaded` → `editing`;
/// - cancel or sheet closed → `editing`;
/// - any wipe → `locked`.
enum PolicyEditorState: Equatable, Sendable {
    case locked
    case loading
    case editing
    case previewing
    case reviewing
    case committing
}

/// The host's KDF parameters differ from the pinned `"<salt_hex>:<kdf_id>"`.
struct KdfMismatchInfo: Equatable, Sendable {
    let pinned: String
    let observedSalt: String
    let observedKdfId: UInt8

    /// The KDF id of the stored pin, if it parses.
    var pinnedKdfId: UInt8? {
        guard let colon = pinned.lastIndex(of: ":") else { return nil }
        return UInt8(pinned[pinned.index(after: colon)...])
    }

    /// Paranoid (2) → vault (1): a weaker KDF than the one pinned.
    var isDowngrade: Bool {
        pinnedKdfId == 2 && observedKdfId == 1
    }

    var observedPin: String {
        "\(observedSalt):\(observedKdfId)"
    }
}

/// State, drafts and helper sessions behind the Rules window.
///
/// Display strings it produces (`errorMessage`, `notices`, effective-panel errors) are
/// already passed through `DisplayEscaping.visible` for every dynamic piece; views show
/// them with `Text(verbatim:)` as is.
@MainActor
final class PolicyEditorModel: ObservableObject {
    /// `SESSION_MAX_SECS` of the helper: Sign is disabled this long after `ready`.
    static let sessionMaxSecs: TimeInterval = 300
    /// `MAX_TOOL_EDITS` of the helper.
    static let maxToolEdits = 64
    /// Effective-panel debounce.
    static let effectiveDebounceNanos: UInt64 = 300_000_000

    @Published private(set) var state: PolicyEditorState = .locked
    @Published private(set) var loaded: LoadedPolicy?
    @Published var selectedTool: String?
    @Published private(set) var drafts: [String: ToolRules] = [:]
    @Published var notices: [String] = []
    @Published var errorMessage: String?
    @Published var kdfMismatch: KdfMismatchInfo?
    @Published private(set) var preview: PreviewInfo?
    @Published private(set) var readyAt: Date?
    @Published private(set) var effectiveByTool: [String: EffectiveRulesModel] = [:]
    /// `policy-check` failures per drafted tool (escaped, for the Effective panel).
    @Published private(set) var effectiveErrorByTool: [String: String] = [:]
    @Published var needsPassword: Bool = false
    /// The helper reported `session_expired` (Sign stays disabled until a new preview).
    @Published private(set) var sessionExpired: Bool = false
    /// The approval being promoted ("Edit Rule…"); the promote sheet shows while set.
    @Published var pendingPromote: PromoteRequest? {
        didSet {
            guard oldValue != pendingPromote else { return }
            promoteCheckTask?.cancel()
            promoteCheckTask = nil
            promoteVerdict = nil
            promoteNotice = nil
        }
    }
    /// The advisory `policy-check` verdict after staging (already escaped).
    @Published private(set) var promoteVerdict: String?
    /// The staging notice ("Prefix already present", preset copy), not escaped-sensitive.
    @Published private(set) var promoteNotice: String?
    /// Approvals whose promote is part of the current drafts, in staging order.
    @Published private(set) var stagedPromotes: [StagedPromote] = []

    /// One staged promote: the approval it came from and the tool whose draft it changed.
    struct StagedPromote: Equatable, Sendable {
        let approvalId: String
        let tool: String
    }

    let settings: AppSettings
    let cache: PasswordCache

    private let runnerFactory: @MainActor () -> PolicyClientRunning
    private let checker: PolicyChecking
    private let touchID: TouchIDAuthorizing
    private let pendingCount: @MainActor () -> Int
    private let now: () -> Date

    private enum SessionKind: Equatable {
        case load
        case save
    }

    private enum GatedOperation {
        case load
        case preview
        case commit
    }

    private var runner: PolicyClientRunning?
    private var sessionID: UInt64 = 0
    private var sessionKind: SessionKind?
    /// True until the session's final event (`loaded` of a load, an `error`) or a cancel.
    private var sessionActive = false
    private var sessionHost = ""
    private var stateBeforeSession: PolicyEditorState = .locked
    private var sawReady = false
    private var observedPin: String?
    /// Exact `"<salt_hex>:<kdf_id>"` the user accepted in the KDF mismatch sheet;
    /// passed as `--kdf-pin` on the retry so a changed host/relay cannot swap it.
    private var trustedPinOverride: String?
    private var trustingThisSession = false
    private var lastOperation: SessionKind = .load
    private var gateTask: Task<Void, Never>?
    private var gateGeneration: UInt64 = 0
    private var effectiveTasks: [String: Task<Void, Never>] = [:]
    private var promoteCheckTask: Task<Void, Never>?
    private var cancellables: Set<AnyCancellable> = []

    init(
        settings: AppSettings,
        cache: PasswordCache,
        runnerFactory: @escaping @MainActor () -> PolicyClientRunning,
        checker: PolicyChecking,
        touchID: TouchIDAuthorizing,
        pendingCount: @escaping @MainActor () -> Int,
        now: @escaping () -> Date
    ) {
        self.settings = settings
        self.cache = cache
        self.runnerFactory = runnerFactory
        self.checker = checker
        self.touchID = touchID
        self.pendingCount = pendingCount
        self.now = now

        cache.wipes
            .sink { [weak self] reason in
                self?.handleWipe(reason)
            }
            .store(in: &cancellables)

        // A host change clears the loaded model and drafts even when the cache is already
        // cold (the cache's own binding only reports warm → cold transitions).
        Publishers.Merge(
            settings.$sshTarget.removeDuplicates().dropFirst().map { _ in () },
            settings.$remoteBin.removeDuplicates().dropFirst().map { _ in () }
        )
        .sink { [weak self] in
            self?.handleHostChanged()
        }
        .store(in: &cancellables)
    }

    // MARK: - Derived state

    /// Tools whose draft differs from the loaded base rules.
    var dirtyTools: Set<String> {
        let base = Self.rulesByTool(loaded)
        var dirty = Set<String>()
        for (tool, rules) in drafts where base[tool] != rules {
            dirty.insert(tool)
        }
        return dirty
    }

    var hasDrafts: Bool {
        !drafts.isEmpty
    }

    var canReview: Bool {
        !dirtyTools.isEmpty && state == .editing && gateTask == nil
    }

    /// Sign is disabled without a live reviewed session or 300 s after `ready`.
    var signDisabled: Bool {
        guard state == .reviewing,
              preview != nil,
              runner != nil,
              sessionActive,
              !sessionExpired,
              let readyAt
        else {
            return true
        }
        return now().timeIntervalSince(readyAt) >= Self.sessionMaxSecs
    }

    /// Pending approvals visible in the menu bar (for the review-sheet notice).
    var pendingApprovalCount: Int {
        pendingCount()
    }

    /// Raw ids of promoted approvals that the current changes include (for the review
    /// sheet's cancellation notice; the view escapes them).
    var promotedApprovalIdsInChanges: [String] {
        let dirty = dirtyTools
        var seen = Set<String>()
        var out: [String] = []
        for staged in stagedPromotes where dirty.contains(staged.tool) {
            if seen.insert(staged.approvalId).inserted {
                out.append(staged.approvalId)
            }
        }
        return out
    }

    /// The SSH target, escaped for display.
    var hostLabel: String {
        DisplayEscaping.visible(settings.sshTarget)
    }

    func baseRules(for tool: String) -> ToolRules? {
        loaded?.tools.first(where: { $0.name == tool })?.rules
    }

    /// The draft if any, otherwise the base rules.
    func currentRules(for tool: String) -> ToolRules? {
        drafts[tool] ?? baseRules(for: tool)
    }

    // MARK: - Actions

    /// Unlock / Reload. Refuses before the password prompt when Touch ID is required but
    /// unavailable, so the password never enters RAM for an operation that would fail.
    func requestLoad() {
        guard state == .locked || state == .editing, gateTask == nil, !sessionActive else { return }
        errorMessage = nil
        guard touchIDUsable() else { return }
        if cache.hasAvailablePassword {
            runGated(.load)
        } else {
            needsPassword = true
        }
    }

    /// Dismisses the password prompt and clears any pending KDF trust override.
    func cancelPasswordPrompt() {
        needsPassword = false
        trustedPinOverride = nil
    }

    /// Takes ownership of the typed password, caches it and starts a load.
    func submitPassword(_ buffer: SeedBuffer) {
        needsPassword = false
        guard state == .locked || state == .editing, gateTask == nil, !sessionActive else {
            buffer.wipe()
            return
        }
        guard buffer.count > 0 else {
            buffer.wipe()
            errorMessage = "Enter the vault password"
            needsPassword = true
            return
        }
        guard touchIDUsable() else {
            buffer.wipe()
            return
        }
        errorMessage = nil
        cache.store(buffer)
        runGated(.load)
    }

    func reload() {
        requestLoad()
    }

    func updateDraft(tool: String, rules: ToolRules) {
        guard state == .editing, let base = baseRules(for: tool) else { return }
        if rules == base {
            drafts.removeValue(forKey: tool)
            forgetStagedPromotes(tool: tool)
        } else {
            drafts[tool] = rules
        }
        scheduleEffectiveRefresh(tool: tool)
    }

    func revert(tool: String) {
        guard state == .editing || state == .locked else { return }
        drafts.removeValue(forKey: tool)
        forgetStagedPromotes(tool: tool)
        scheduleEffectiveRefresh(tool: tool)
    }

    /// Rules "Forget Password": wipes the shared cached password (every consumer reacts)
    /// and locks this window. It never locks the vault.
    func forgetPassword() {
        cache.wipe(.forgetPassword)
        // Also covers an already-cold cache (nothing on `wipes` then).
        handleWipe(.forgetPassword)
    }

    func reviewAndSign() {
        guard canReview else { return }
        errorMessage = nil
        sessionExpired = false
        let count = dirtyTools.count
        guard count <= Self.maxToolEdits else {
            errorMessage = "At most \(Self.maxToolEdits) tools can be changed in one signature (\(count) changed)"
            return
        }
        guard touchIDUsable() else { return }
        runGated(.preview)
    }

    func sign() {
        guard state == .reviewing, preview != nil, gateTask == nil, !signDisabled else { return }
        errorMessage = nil
        runGated(.commit)
    }

    /// Closes the review: stdin is closed so the helper exits and the daemon drops the
    /// pending preview.
    func cancelReview() {
        guard state == .previewing || state == .reviewing else { return }
        cancelGate()
        if sessionActive {
            sessionActive = false
            runner?.closeStdin()
        }
        preview = nil
        sessionExpired = false
        state = .editing
    }

    func rerunPreview() {
        guard state == .previewing || state == .reviewing else { return }
        cancelReview()
        reviewAndSign()
    }

    /// Accepts the host's observed KDF parameters: re-runs pinned to those exact
    /// values (`--kdf-pin <observed>`) and saves the pin after `ready`.
    func trustAndRetry() {
        guard let mismatch = kdfMismatch else { return }
        kdfMismatch = nil
        trustedPinOverride = mismatch.observedPin
        if lastOperation == .save && canReview {
            reviewAndSign()
        } else {
            requestLoad()
        }
    }

    func discardDrafts() {
        cancelEffectiveTasks()
        drafts = [:]
        stagedPromotes = []
        effectiveErrorByTool = [:]
        effectiveByTool = Self.effectiveMap(loaded)
    }

    // MARK: - Promote

    /// "Edit Rule…": remembers the approval and selects its tool when it is loaded (or
    /// when nothing is loaded yet; `applyLoaded` keeps an existing selection).
    func beginPromote(_ request: PromoteRequest) {
        pendingPromote = request
        if loaded == nil || loaded?.tools.contains(where: { $0.name == request.tool }) == true {
            selectedTool = request.tool
        }
    }

    func dismissPromote() {
        pendingPromote = nil
    }

    /// The loaded tool the pending promote refers to.
    var promoteToolView: PolicyToolView? {
        guard let request = pendingPromote else { return nil }
        return loaded?.tools.first(where: { $0.name == request.tool })
    }

    /// Effective rules for the pending promote's tool, preferring the draft's latest
    /// `policy-check` result over the loaded base.
    var promoteEffectiveRules: EffectiveRulesModel? {
        guard let tool = promoteToolView else { return nil }
        return effectiveByTool[tool.name] ?? tool.effective
    }

    /// Stages the promote into the tool's draft only; nothing is signed or sent to the
    /// daemon, and the pending approval is neither approved nor denied. Then runs the
    /// advisory `policy-check` with the request's argv.
    func stagePromote(length: Int, target: PromoteTarget, removeApproveRule: Bool) {
        guard state == .editing, let request = pendingPromote else { return }
        let loadedTool = promoteToolView
        let path = PromotePlanner.leadingPath(request.argv)
        guard let range = PromotePlanner.stepperRange(path), range.contains(length) else { return }
        let prefix = Array(path.prefix(length))
        guard PromotePlanner.block(
                request: request,
                tool: loadedTool,
                prefix: prefix,
                effective: promoteEffectiveRules
              ) == nil,
              let toolView = loadedTool,
              let current = currentRules(for: toolView.name)
        else {
            return
        }

        let staged = PromotePlanner.stage(prefix: prefix, target: target, draft: current, tool: toolView)
        var rules = staged.rules
        if removeApproveRule {
            let match = PromotePlanner.ownApproveRuleMatch(matchedRule: request.matchedRule, draft: rules)
            rules = PromotePlanner.removeApproveRule(match, from: rules)
        }

        selectedTool = toolView.name
        updateDraft(tool: toolView.name, rules: rules)
        if drafts[toolView.name] != nil {
            let entry = StagedPromote(approvalId: request.approvalId, tool: toolView.name)
            if !stagedPromotes.contains(entry) {
                stagedPromotes.append(entry)
            }
        }
        promoteNotice = staged.notice

        promoteCheckTask?.cancel()
        promoteVerdict = nil
        let input = PolicyCheckInput(
            tool: toolView.name,
            fixed: toolView.fixed,
            rules: currentRules(for: toolView.name) ?? rules,
            argv: request.argv
        )
        let checker = self.checker
        promoteCheckTask = Task { @MainActor [weak self] in
            let result = await checker.check(input)
            guard !Task.isCancelled, let self, self.pendingPromote == request else { return }
            self.promoteCheckTask = nil
            self.promoteVerdict = PromotePlanner.verdictLine(result)
        }
    }

    private func forgetStagedPromotes(tool: String) {
        stagedPromotes.removeAll { $0.tool == tool }
    }

    /// Debounced `policy-check` (no `argv`) for the Effective panel of `tool`.
    func scheduleEffectiveRefresh(tool: String) {
        effectiveTasks[tool]?.cancel()
        effectiveTasks[tool] = nil
        guard let view = loaded?.tools.first(where: { $0.name == tool }) else { return }
        guard let rules = drafts[tool] else {
            effectiveByTool[tool] = view.effective
            effectiveErrorByTool[tool] = nil
            return
        }
        let input = PolicyCheckInput(tool: tool, fixed: view.fixed, rules: rules, argv: nil)
        let checker = self.checker
        let debounce = Self.effectiveDebounceNanos
        effectiveTasks[tool] = Task { @MainActor [weak self] in
            do {
                try await Task.sleep(nanoseconds: debounce)
            } catch {
                return
            }
            let result = await checker.check(input)
            guard !Task.isCancelled, let self, self.drafts[tool] == rules else { return }
            self.effectiveTasks[tool] = nil
            switch result {
            case .success(let output):
                self.effectiveByTool[tool] = output.effective
                self.effectiveErrorByTool[tool] = nil
            case .failure(let error):
                self.effectiveErrorByTool[tool] = DisplayEscaping.visible(error.message)
            }
        }
    }

    /// App quit: wipe the password, stop the helper, drop drafts without asking.
    func shutdown() {
        cache.wipe(.appTerminating)
        handleWipe(.appTerminating)
        discardDrafts()
    }

    // MARK: - Wipe handling

    /// `cache.wipes`: terminate the helper, close any review, lock. Drafts are kept except
    /// on a host change, which also clears the loaded model. `.vaultLocked` is handled like
    /// `.forgetPassword`.
    func handleWipe(_ reason: PasswordCache.WipeReason) {
        cancelGate()
        stopRunner()
        preview = nil
        readyAt = nil
        sessionExpired = false
        trustedPinOverride = nil
        state = .locked
        if reason == .windowClosed || reason == .hostChanged || reason == .appTerminating {
            pendingPromote = nil
        }
        if reason == .hostChanged {
            cancelEffectiveTasks()
            loaded = nil
            drafts = [:]
            stagedPromotes = []
            effectiveByTool = [:]
            effectiveErrorByTool = [:]
            selectedTool = nil
            kdfMismatch = nil
            notices = []
            errorMessage = nil
            needsPassword = false
        }
    }

    private func handleHostChanged() {
        cache.wipe(.hostChanged)
        handleWipe(.hostChanged)
    }

    // MARK: - Draft merge

    /// After a reload, a draft survives only when its tool's base rules are unchanged
    /// (`oldBase[t] == newBase[t]`) and it still differs from the new base. A draft equal to
    /// the new base is dropped silently (for example after its own commit); any other
    /// draft is reported in `dropped` (sorted).
    nonisolated static func mergeDrafts(
        drafts: [String: ToolRules],
        oldBase: [String: ToolRules],
        newBase: [String: ToolRules]
    ) -> (kept: [String: ToolRules], dropped: [String]) {
        var kept: [String: ToolRules] = [:]
        var dropped: [String] = []
        for (tool, draft) in drafts {
            guard let fresh = newBase[tool] else {
                dropped.append(tool)
                continue
            }
            if draft == fresh {
                continue
            }
            if let old = oldBase[tool], old == fresh {
                kept[tool] = draft
            } else {
                dropped.append(tool)
            }
        }
        return (kept: kept, dropped: dropped.sorted())
    }

    nonisolated static func droppedDraftNotice(tool: String) -> String {
        "Draft for \(DisplayEscaping.visible(tool)) was dropped because its rules changed on the host"
    }

    nonisolated static func rulesByTool(_ policy: LoadedPolicy?) -> [String: ToolRules] {
        var out: [String: ToolRules] = [:]
        for tool in policy?.tools ?? [] {
            out[tool.name] = tool.rules
        }
        return out
    }

    nonisolated static func effectiveMap(_ policy: LoadedPolicy?) -> [String: EffectiveRulesModel] {
        var out: [String: EffectiveRulesModel] = [:]
        for tool in policy?.tools ?? [] {
            out[tool.name] = tool.effective
        }
        return out
    }

    /// "upgrade pvault on the host": an old host binary without `policy-stdio`, or an old
    /// daemon rejecting the unknown policy-edit message before `ready`.
    nonisolated static func indicatesHostUpgrade(code: String, message: String, beforeReady: Bool) -> Bool {
        if message.contains("unrecognized subcommand") {
            return true
        }
        guard beforeReady else { return false }
        guard code == "invalid_request" || code == "protocol_error" || code == "daemon_unreachable" else {
            return false
        }
        let lower = message.lowercased()
        if lower.contains("kdf") {
            return false
        }
        return lower.contains("unknown") || lower.contains("unsupported") || lower.contains("unrecognized")
    }

    /// `<32 lowercase hex>` as accepted by `parse_kdf_pin`.
    nonisolated static func isValidSaltHex(_ salt: String) -> Bool {
        let bytes = Array(salt.utf8)
        guard bytes.count == 32 else { return false }
        return bytes.allSatisfy { b in
            (b >= UInt8(ascii: "0") && b <= UInt8(ascii: "9")) || (b >= UInt8(ascii: "a") && b <= UInt8(ascii: "f"))
        }
    }

    // MARK: - Touch ID gating

    /// With Touch ID required but unavailable, refuses with the rules message.
    private func touchIDUsable() -> Bool {
        guard settings.requireTouchID else { return true }
        guard touchID.canEvaluateBiometrics() else {
            needsPassword = false
            errorMessage = TouchIDGate.rulesUnavailableMessage
            return false
        }
        return true
    }

    private func gateReason(_ op: GatedOperation) -> String {
        let host = DisplayEscaping.visible(settings.sshTarget)
        switch op {
        case .load:
            return "Read vault policy on \(host)"
        case .preview:
            return "Preview policy changes on \(host)"
        case .commit:
            return "Sign policy v\(preview?.version ?? 0) on \(host)"
        }
    }

    /// Runs `op` after Touch ID when required. Loads from Login Keychain only after Touch ID
    /// succeeds. Cancel/failure: nothing starts and the password stays cached.
    private func runGated(_ op: GatedOperation) {
        guard settings.requireTouchID else {
            perform(op)
            return
        }
        let reason = gateReason(op)
        cancelGate()
        let gen = gateGeneration
        gateTask = Task { @MainActor [weak self] in
            guard let self else { return }
            let result = await self.touchID.authorize(reason: reason)
            guard !Task.isCancelled, gen == self.gateGeneration else { return }
            switch result {
            case .success:
                if op != .commit && !self.cache.isWarm && self.cache.hasSavedKeychainPassword {
                    let loaded = await self.cache.loadFromKeychain(for: self.settings.sshTarget)
                    guard !Task.isCancelled, gen == self.gateGeneration else { return }
                    self.gateTask = nil
                    switch loaded {
                    case .loaded:
                        self.perform(op)
                    case .notFound:
                        self.trustedPinOverride = nil
                        if self.touchIDUsable() {
                            self.needsPassword = true
                        }
                    case .cancelled:
                        self.trustedPinOverride = nil
                        self.errorMessage = "Keychain access cancelled"
                    case .keychainLocked:
                        self.trustedPinOverride = nil
                        self.errorMessage = "macOS Keychain is locked; enter the vault password"
                        if self.touchIDUsable() {
                            self.needsPassword = true
                        }
                    case .error(let status):
                        self.trustedPinOverride = nil
                        self.errorMessage = "Keychain error \(status); enter the vault password"
                        if self.touchIDUsable() {
                            self.needsPassword = true
                        }
                    }
                } else {
                    self.gateTask = nil
                    self.perform(op)
                }
            case .failure(let error):
                self.gateTask = nil
                self.trustedPinOverride = nil
                self.errorMessage = error.userMessage
            }
        }
    }

    private func cancelGate() {
        gateTask?.cancel()
        gateTask = nil
        gateGeneration &+= 1
    }

    private func perform(_ op: GatedOperation) {
        switch op {
        case .load:
            guard state == .locked || state == .editing, !sessionActive else { return }
            startSession(.load, command: .load)
        case .preview:
            guard state == .editing, !sessionActive, let loaded else { return }
            let tools = dirtyTools.sorted()
            guard !tools.isEmpty else { return }
            let edits = tools.compactMap { tool in
                drafts[tool].map { ToolEditModel(tool: tool, rules: $0) }
            }
            startSession(.save, command: .preview(basePairDigest: loaded.basePairDigest, edits: edits))
        case .commit:
            guard state == .reviewing, let preview, let runner else { return }
            guard !signDisabled else {
                sessionExpired = true
                errorMessage = "The signing session expired; re-run the preview"
                return
            }
            state = .committing
            runner.send(.commit(digest: preview.digest))
        }
    }

    // MARK: - Helper sessions

    private func startSession(_ kind: SessionKind, command: PolicyClientCommand) {
        stopRunner()

        var initLine: [UInt8] = []
        defer { KeychainStore.zeroBytes(&initLine) }
        let havePassword = cache.withPassword { password -> Bool in
            initLine = PolicyInitLine.build(password: password)
            return true
        } ?? false
        guard havePassword else {
            // Cold or just expired (an expiry wipe already locked the window).
            if touchIDUsable() {
                needsPassword = true
            }
            return
        }

        let host = settings.sshTarget
        let overridePin = trustedPinOverride
        trustedPinOverride = nil
        let trusting = overridePin != nil
        let pin = overridePin ?? settings.kdfPin(for: host)
        let arguments = PolicyClientArgs.arguments(
            sshTarget: host,
            remoteBin: settings.remoteBin,
            kdfPin: pin
        )

        let newRunner = runnerFactory()
        sessionID &+= 1
        let sid = sessionID
        runner = newRunner
        sessionKind = kind
        sessionActive = true
        sessionHost = host
        stateBeforeSession = state
        sawReady = false
        observedPin = nil
        trustingThisSession = trusting
        readyAt = nil
        sessionExpired = false
        lastOperation = kind

        do {
            try newRunner.start(
                arguments: arguments,
                initLine: &initLine,
                onEvent: { [weak self] event in
                    self?.handleEvent(event, session: sid)
                },
                onExit: { [weak self] status, stderrLine in
                    self?.handleExit(status: status, lastStderrLine: stderrLine, session: sid)
                }
            )
        } catch {
            runner = nil
            sessionKind = nil
            sessionActive = false
            sessionID &+= 1
            errorMessage = "Cannot start pvault policy-client: \(DisplayEscaping.visible(error.localizedDescription))"
            return
        }

        state = (kind == .load) ? .loading : .previewing
        if kind == .save {
            preview = nil
        }
        newRunner.send(command)
    }

    /// Terminates the current helper (if any) and ignores its remaining callbacks.
    private func stopRunner() {
        sessionID &+= 1
        sessionActive = false
        sessionKind = nil
        runner?.terminate()
        runner = nil
    }

    /// The session's last expected event arrived: close stdin so the helper exits 0.
    private func finishSession() {
        sessionActive = false
        runner?.closeStdin()
    }

    private func handleEvent(_ event: PolicyClientEvent, session: UInt64) {
        guard session == sessionID, sessionActive else { return }
        switch event {
        case .kdf(let salt, let kdfId):
            observedPin = Self.isValidSaltHex(salt) ? "\(salt):\(kdfId)" : nil

        case .ready:
            sawReady = true
            readyAt = now()
            if let pin = observedPin,
               trustingThisSession || settings.kdfPin(for: sessionHost) == nil
            {
                settings.setKdfPin(pin, for: sessionHost)
            }
            trustingThisSession = false
            cache.persistWarmPasswordIfEnabled(for: sessionHost)

        case .loaded(let policy):
            applyLoaded(policy)
            finishSession()
            preview = nil
            state = .editing

        case .preview(let info):
            guard sessionKind == .save, state == .previewing else { return }
            preview = info
            state = .reviewing

        case .committed(let version, _):
            // The helper re-reads automatically; the next `loaded` returns to `editing`.
            // The signed changes included any staged promotes.
            stagedPromotes = []
            notices.append("Signed policy v\(version) on \(DisplayEscaping.visible(sessionHost))")

        case .error(let info):
            handleError(info)
        }
    }

    private func handleError(_ info: PolicyClientErrorInfo) {
        // Every `error` event is the helper's last; it exits 1 after it.
        sessionActive = false
        let beforeReady = !sawReady
        let host = DisplayEscaping.visible(sessionHost)
        let message = DisplayEscaping.visible(info.message)

        if Self.indicatesHostUpgrade(code: info.code, message: info.message, beforeReady: beforeReady) {
            errorMessage = "pvault on \(host) does not support rule editing; upgrade pvault on the host"
            settleAfterSessionError(beforeReady: true)
            return
        }

        switch info.code {
        case "auth_failed":
            cache.wipe(.authFailed)
            handleWipe(.authFailed)
            errorMessage = "Wrong vault password for \(host)"
            if touchIDUsable() {
                needsPassword = true
            }

        case "kdf_pin_mismatch":
            kdfMismatch = KdfMismatchInfo(
                pinned: settings.kdfPin(for: sessionHost) ?? "",
                observedSalt: info.salt ?? "",
                observedKdfId: info.kdfId ?? 0
            )
            settleAfterSessionError(beforeReady: true)

        case "vault_locked":
            errorMessage = "Vault is locked on \(host); run `pvault unlock` there"
            settleAfterSessionError(beforeReady: true)

        case "rate_limited":
            let wait = info.retryAfterSecs.map { String($0) } ?? "a few"
            errorMessage = "Too many failed attempts; retry in \(wait) s"
            settleAfterSessionError(beforeReady: true)

        case "policy_conflict":
            stopRunner()
            preview = nil
            sessionExpired = false
            state = (loaded == nil) ? .locked : .editing
            notices.append("The policy changed on \(host); reloading")
            requestLoad()

        case "protocol_violation":
            errorMessage = "Connection closed: relay tampering or protocol error (\(message))"
            settleAfterSessionError(beforeReady: beforeReady)

        case "session_expired":
            sessionExpired = true
            errorMessage = "The signing session expired; re-run the preview"
            settleAfterSessionError(beforeReady: false)

        case "daemon_stale_binary":
            errorMessage = "The pvault daemon on \(host) runs an outdated binary; restart the daemon on the host"
            settleAfterSessionError(beforeReady: beforeReady)

        default:
            errorMessage = message
            settleAfterSessionError(beforeReady: beforeReady)
        }
    }

    /// Unexpected helper exit without an `error` event.
    private func handleExit(status: Int32, lastStderrLine: String?, session: UInt64) {
        guard session == sessionID else { return }
        let wasActive = sessionActive
        runner = nil
        sessionActive = false
        sessionKind = nil
        guard wasActive else { return }

        let beforeReady = !sawReady
        if let line = lastStderrLine,
           Self.indicatesHostUpgrade(code: "daemon_unreachable", message: line, beforeReady: beforeReady)
        {
            errorMessage = "pvault on \(DisplayEscaping.visible(sessionHost)) does not support rule editing; upgrade pvault on the host"
        } else {
            let detail = lastStderrLine.map { DisplayEscaping.visible($0) } ?? "exit status \(status)"
            errorMessage = "pvault policy-client ended unexpectedly: \(detail)"
        }
        settleAfterSessionError(beforeReady: beforeReady)
    }

    /// Where a failed session leaves the window. Before `ready` nothing reached the vault:
    /// return to where the session started. After `ready` in a save session the review
    /// sheet stays open with the error (Sign disabled; "Re-run preview" starts over).
    private func settleAfterSessionError(beforeReady: Bool) {
        switch state {
        case .loading:
            state = (stateBeforeSession == .editing && loaded != nil) ? .editing : .locked
        case .previewing:
            if beforeReady {
                preview = nil
                state = .editing
            } else {
                state = .reviewing
            }
        case .committing:
            state = .reviewing
        case .reviewing, .editing, .locked:
            break
        }
    }

    private func applyLoaded(_ policy: LoadedPolicy) {
        let merged = Self.mergeDrafts(
            drafts: drafts,
            oldBase: Self.rulesByTool(loaded),
            newBase: Self.rulesByTool(policy)
        )
        for tool in merged.dropped {
            notices.append(Self.droppedDraftNotice(tool: tool))
        }
        cancelEffectiveTasks()
        loaded = policy
        drafts = merged.kept
        stagedPromotes.removeAll { merged.kept[$0.tool] == nil }
        effectiveErrorByTool = [:]
        effectiveByTool = Self.effectiveMap(policy)
        for tool in merged.kept.keys.sorted() {
            scheduleEffectiveRefresh(tool: tool)
        }
        let names = policy.tools.map(\.name)
        if let promoteTool = pendingPromote?.tool, names.contains(promoteTool) {
            selectedTool = promoteTool
            return
        }
        if let selected = selectedTool, names.contains(selected) {
            return
        }
        selectedTool = names.sorted().first
    }

    /// Updates the cached secret-name list (used by env-var pickers) in place when the
    /// Rules window already has a policy loaded for `target`, without touching unsaved tool
    /// drafts or triggering Touch ID.
    func syncSecrets(
        _ secrets: [String],
        truncated: Bool,
        isCompleteSnapshot: Bool = true,
        forHost target: String
    ) {
        guard !target.isEmpty, let current = loaded, sessionHost == target else { return }
        let mergedTruncated = isCompleteSnapshot ? truncated : (current.secretsTruncated || truncated)
        loaded = current.replacingSecrets(secrets, truncated: mergedTruncated)
    }

    private func cancelEffectiveTasks() {
        for task in effectiveTasks.values {
            task.cancel()
        }
        effectiveTasks = [:]
    }
}

// MARK: - Window

/// Owns the Rules window (`NSApp` is an accessory app without a SwiftUI `App`).
@MainActor
final class PolicyEditorWindowController: NSWindowController, NSWindowDelegate {
    private let model: PolicyEditorModel
    /// Whether this is the only open secure window (no Audit window), so closing it wipes
    /// the cached password (`AppModel.secureWindowDidClose`).
    private let isOnlySecureWindow: @MainActor () -> Bool
    /// Reports the close to `AppModel.secureWindowDidClose(.rules)`.
    private let onClose: @MainActor () -> Void

    init(
        model: PolicyEditorModel,
        isOnlySecureWindow: @escaping @MainActor () -> Bool,
        onClose: @escaping @MainActor () -> Void
    ) {
        self.model = model
        self.isOnlySecureWindow = isOnlySecureWindow
        self.onClose = onClose

        let hosting = NSHostingController(rootView: PolicyEditorView(model: model))
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 1100, height: 760),
            styleMask: [.titled, .closable, .resizable, .miniaturizable],
            backing: .buffered,
            defer: false
        )
        window.title = "pvault Rules"
        window.contentViewController = hosting
        window.setContentSize(NSSize(width: 1100, height: 760))
        window.minSize = NSSize(width: 900, height: 600)
        window.isReleasedWhenClosed = false
        window.center()

        super.init(window: window)
        window.delegate = self
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    func show() {
        NSApp.activate(ignoringOtherApps: true)
        window?.makeKeyAndOrderFront(nil)
    }

    // MARK: NSWindowDelegate

    /// The "Discard unsaved changes?" informative text. The password wipe is mentioned only
    /// when closing this window wipes it (no Audit window stays open).
    nonisolated static func discardInformativeText(count: Int, mentionsWipe: Bool) -> String {
        if mentionsWipe {
            return count == 1
                ? "The draft rules of 1 tool will be lost and the cached password wiped."
                : "The draft rules of \(count) tools will be lost and the cached password wiped."
        }
        return count == 1
            ? "The draft rules of 1 tool will be lost."
            : "The draft rules of \(count) tools will be lost."
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        guard model.hasDrafts else { return true }
        let count = model.drafts.count
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "Discard unsaved changes?"
        alert.informativeText = Self.discardInformativeText(count: count, mentionsWipe: isOnlySecureWindow())
        alert.addButton(withTitle: "Discard")
        alert.addButton(withTitle: "Cancel")
        guard alert.runModal() == .alertFirstButtonReturn else { return false }
        model.discardDrafts()
        return true
    }

    func windowWillClose(_ notification: Notification) {
        // Stop this window's helper or pending Touch ID prompt and lock its model, then let
        // `AppModel` decide whether the shared cache is wiped (only when no secure window
        // stays open).
        model.needsPassword = false
        model.handleWipe(.windowClosed)
        onClose()
    }
}

// MARK: - Promote planner

/// Why "Stage" is disabled in the promote sheet.
enum PromoteBlock: Equatable, Sendable {
    case toolMissing(String)
    case leadingOptions
    case emptyLeadingPath
    case daemonTruncated
    case emptyToken
    case globToken
    case backslashToken
    case redactedToken
    case truncatedToken

    /// The exact (raw) reason; the tool name is not escaped.
    var message: String {
        switch self {
        case .toolMissing(let tool):
            return "Tool \(tool) is not in the loaded policy"
        case .leadingOptions:
            return "This tool uses leading options; edit its rules manually"
        case .emptyLeadingPath:
            return "No leading subcommand tokens to promote"
        case .daemonTruncated:
            return "Approval details were truncated by the daemon"
        case .emptyToken:
            return "A selected token is empty"
        case .globToken:
            return "A selected token contains '*', which would act as a glob"
        case .backslashToken:
            return "A selected token contains '\\' (possible display escape)"
        case .redactedToken:
            return "A selected token is redacted"
        case .truncatedToken:
            return "A selected token is truncated"
        }
    }

    /// `message` safe for `Text(verbatim:)`: only the dynamic tool name is escaped (the
    /// fixed strings must not be passed through `visible`, which would double their `\`).
    var displayMessage: String {
        switch self {
        case .toolMissing(let tool):
            return "Tool \(DisplayEscaping.visible(tool)) is not in the loaded policy"
        default:
            return message
        }
    }
}

/// How the approval's `matched_rule` relates to the tool's own (editable) approve lists.
enum ApproveRuleKind: Equatable, Sendable {
    case prefix
    case token
    case tokenCi
}

enum ApproveRuleMatch: Equatable, Sendable {
    /// Exactly one own entry matches and it is safe to remove.
    case removable(kind: ApproveRuleKind, index: Int)
    /// Several own entries match, or the entry contains a space or `\`: remove manually.
    case ambiguous
    /// No own entry matches: the rule comes from the preset or a project manifest.
    case notOwn
    /// `approve_all: true`: the tool's `approve_all` setting.
    case approveAll
    /// `matched_rule` is not an approve rule this helper understands.
    case none
}

/// Pure logic behind the promote sheet (no I/O, no signing).
enum PromotePlanner {
    static let maxPrefixLength = 8

    /// The tokens before the first one starting with `-` (`eval::leading_path`).
    static func leadingPath(_ argv: [String]) -> [String] {
        Array(argv.prefix(while: { !$0.hasPrefix("-") }))
    }

    /// `nil` when `path` is empty (stepper hidden, Stage disabled).
    static func stepperRange(_ path: [String]) -> ClosedRange<Int>? {
        guard !path.isEmpty else { return nil }
        return 1...min(maxPrefixLength, path.count)
    }

    static func defaultLength(_ path: [String]) -> Int {
        min(2, path.count)
    }

    /// The first reason (in contract order) that staging `prefix` must be refused.
    ///
    /// Pass `effective` when the tool has a draft whose `policy-check` effective rules
    /// may differ from `tool.effective` (the base loaded from the daemon).
    static func block(
        request: PromoteRequest,
        tool: PolicyToolView?,
        prefix: [String],
        effective: EffectiveRulesModel? = nil
    ) -> PromoteBlock? {
        guard let tool else {
            return .toolMissing(request.tool)
        }
        let eff = effective ?? tool.effective
        if !eff.leadingOptions.isEmpty {
            return .leadingOptions
        }
        if prefix.isEmpty || leadingPath(request.argv).isEmpty {
            return .emptyLeadingPath
        }
        if request.isDaemonTruncated {
            return .daemonTruncated
        }
        if prefix.contains(where: { $0.isEmpty }) {
            return .emptyToken
        }
        if prefix.contains(where: { $0.contains("*") }) {
            return .globToken
        }
        if prefix.contains(where: { $0.contains("\\") }) {
            return .backslashToken
        }
        if prefix.contains(where: { $0.contains("[REDACTED:") }) {
            return .redactedToken
        }
        if prefix.contains(where: ApprovalView.hasTruncationSuffix) {
            return .truncatedToken
        }
        return nil
    }

    static func blockReason(
        request: PromoteRequest,
        tool: PolicyToolView?,
        prefix: [String],
        effective: EffectiveRulesModel? = nil
    ) -> String? {
        block(request: request, tool: tool, prefix: prefix, effective: effective)?.message
    }

    static let alreadyPresentNotice = "Prefix already present"

    static func copiedPresetNotice(_ count: Int) -> String {
        "Copied \(count) preset allow prefixes so they are not replaced"
    }

    /// Appends `prefix` to the `target` list of `draft`.
    ///
    /// Allow with an empty explicit `allow_prefixes` and a non-empty preset list copies the
    /// preset entries first: a non-empty explicit list replaces the preset's.
    static func stage(
        prefix: [String],
        target: PromoteTarget,
        draft: ToolRules,
        tool: PolicyToolView
    ) -> (rules: ToolRules, notice: String?) {
        var rules = draft
        switch target {
        case .allow:
            let presetAllow = tool.presetRules?.allowPrefixes ?? []
            if rules.args.allowPrefixes.isEmpty && !presetAllow.isEmpty {
                if presetAllow.contains(prefix) {
                    return (draft, alreadyPresentNotice)
                }
                rules.args.allowPrefixes = presetAllow + [prefix]
                return (rules, copiedPresetNotice(presetAllow.count))
            }
            if rules.args.allowPrefixes.contains(prefix) {
                return (draft, alreadyPresentNotice)
            }
            rules.args.allowPrefixes.append(prefix)
        case .requireApproval:
            if rules.args.approvePrefixes.contains(prefix) {
                return (draft, alreadyPresentNotice)
            }
            rules.args.approvePrefixes.append(prefix)
        case .deny:
            if rules.args.denyPrefixes.contains(prefix) {
                return (draft, alreadyPresentNotice)
            }
            rules.args.denyPrefixes.append(prefix)
        }
        return (rules, nil)
    }

    private static let approvePrefixTag = "approve_prefix: "
    private static let approveTokenTag = "approve_token: "
    private static let approveTokenCiTag = "approve_token_ci: "
    private static let approveAllRule = "approve_all: true"

    /// Matches `matched_rule` (as `eval::approval_rule` formats it) against the tool's own
    /// approve lists in `draft`.
    static func ownApproveRuleMatch(matchedRule: String, draft: ToolRules) -> ApproveRuleMatch {
        if matchedRule == approveAllRule {
            return .approveAll
        }
        let kind: ApproveRuleKind
        let suffix: String
        if matchedRule.hasPrefix(approvePrefixTag) {
            kind = .prefix
            suffix = String(matchedRule.dropFirst(approvePrefixTag.count))
        } else if matchedRule.hasPrefix(approveTokenCiTag) {
            kind = .tokenCi
            suffix = String(matchedRule.dropFirst(approveTokenCiTag.count))
        } else if matchedRule.hasPrefix(approveTokenTag) {
            kind = .token
            suffix = String(matchedRule.dropFirst(approveTokenTag.count))
        } else {
            return .none
        }

        let entries: [[String]]
        switch kind {
        case .prefix:
            entries = draft.args.approvePrefixes
        case .token:
            entries = draft.args.approveTokens.map { [$0] }
        case .tokenCi:
            entries = draft.args.approveTokensCi.map { [$0] }
        }
        let matches = entries.indices.filter { entries[$0].joined(separator: " ") == suffix }
        guard let index = matches.first else {
            return .notOwn
        }
        guard matches.count == 1 else {
            return .ambiguous
        }
        let unsafe = entries[index].contains { $0.contains(" ") || $0.contains("\\") }
        return unsafe ? .ambiguous : .removable(kind: kind, index: index)
    }

    /// Removes the entry of a `.removable` match; any other match leaves `draft` unchanged.
    static func removeApproveRule(_ m: ApproveRuleMatch, from draft: ToolRules) -> ToolRules {
        guard case .removable(let kind, let index) = m else { return draft }
        var rules = draft
        switch kind {
        case .prefix:
            guard rules.args.approvePrefixes.indices.contains(index) else { return draft }
            rules.args.approvePrefixes.remove(at: index)
        case .token:
            guard rules.args.approveTokens.indices.contains(index) else { return draft }
            rules.args.approveTokens.remove(at: index)
        case .tokenCi:
            guard rules.args.approveTokensCi.indices.contains(index) else { return draft }
            rules.args.approveTokensCi.remove(at: index)
        }
        return rules
    }

    /// The advisory `policy-check` verdict line (dynamic parts escaped).
    static func verdictLine(_ result: Result<PolicyCheckResult, PolicyCheckError>) -> String {
        let lead = "With staged changes this request would be: "
        let advisory = " (advisory)"
        switch result {
        case .success(let output):
            switch output.verdict {
            case "allow":
                return lead + "allowed" + advisory
            case "approve":
                let rule = DisplayEscaping.visible(output.rule ?? "unknown rule")
                return lead + "need approval (" + rule + ")" + advisory
            case "deny":
                let message = DisplayEscaping.visible(output.message ?? output.code ?? "no reason given")
                return lead + "denied (" + message + ")" + advisory
            default:
                return "The advisory check returned no verdict"
            }
        case .failure(let error):
            return "The advisory check failed: " + DisplayEscaping.visible(error.message)
        }
    }
}
