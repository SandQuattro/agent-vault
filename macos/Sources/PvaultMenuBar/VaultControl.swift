import AppKit
import Combine
import Foundation
import SwiftUI

// MARK: - Types

/// A password-bearing vault operation started from the popover Vault strip.
enum VaultOperation: Equatable, Sendable {
    case unlock(ttlSecs: UInt64)
    case extend(ttlSecs: UInt64)
}

/// Popover Vault strip state (spec "Popover Vault strip" state machine):
///
/// - `idle` → ⟳ / open → `fetching` → `status` → `idle`;
/// - `idle` → Unlock → [biometrics usable?] → [warm ? confirm ROOT : `awaitingPassword`]
///   → [`authorizing` (Touch ID)] → `unlocking` → `idle`;
/// - `idle` → +TTL → [biometrics usable?] → [`awaitingPassword` if cold]
///   → [`authorizing`] → `extending` → `idle`;
/// - any → Lock (confirmed) → wipe cache, stop the local helper → `locking` → `idle`.
enum VaultControlPhase: Equatable, Sendable {
    case idle
    case fetching
    case awaitingPassword(VaultOperation)
    case authorizing(VaultOperation)
    case unlocking
    case extending
    case locking
}

/// The last vault status reported by `ctl-client`.
struct VaultStatusSnapshot: Equatable, Sendable {
    let status: CtlStatus
    /// `true` only when the status came from a MAC'd session op (or `already_unlocked`).
    let authenticated: Bool
    let fetchedAt: Date
}

/// What the password panel shows. Every field is already escaped.
struct VaultPasswordRequest: Equatable, Sendable {
    let operation: VaultOperation
    let title: String
    let purposeNote: String
    let touchIDNote: String
    let warning: String?
}

/// The `NSPanel` content owned by `VaultPasswordPanelController`.
enum VaultPanel: Equatable {
    case password(VaultPasswordRequest)
    case kdfMismatch(KdfMismatchInfo, VaultOperation)
}

/// The live approver stream's view of the vault (`EngineController.state` / `.status`).
struct EngineVaultStatus: Equatable, Sendable {
    /// The stream is connected and reporting the vault (`.ready` or `.locked`), so
    /// `locked` / `ttlSecs` are current; otherwise the last ctl snapshot is shown.
    let live: Bool
    let locked: Bool
    let ttlSecs: UInt64?

    /// Maps the engine's state and last status; `nil` status reads as locked.
    static func from(state: EngineState?, status: (locked: Bool, ttl: UInt64?)?) -> EngineVaultStatus {
        let live: Bool
        switch state {
        case .ready, .locked:
            live = true
        case .connecting, .disconnected, .authFailed, nil:
            live = false
        }
        return EngineVaultStatus(live: live, locked: status?.locked ?? true, ttlSecs: status?.ttl)
    }
}

/// A modal confirmation (`NSAlert`). Every field is already escaped.
struct VaultConfirmation: Equatable, Sendable {
    let messageText: String
    let informativeText: String
    let confirmTitle: String
}

/// Asks the user to confirm a vault action (faked in tests).
@MainActor
protocol VaultConfirming {
    func confirm(_ c: VaultConfirmation) -> Bool
}

/// A modal warning `NSAlert` with `confirmTitle` / "Cancel".
@MainActor
struct AlertVaultConfirmer: VaultConfirming {
    init() {}

    func confirm(_ c: VaultConfirmation) -> Bool {
        TouchIDGate.beginModalPresentation()
        defer { TouchIDGate.endModalPresentation() }
        // Required in an LSUIElement=true menu bar app so the alert surfaces.
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = c.messageText
        alert.informativeText = c.informativeText
        alert.addButton(withTitle: c.confirmTitle)
        alert.addButton(withTitle: "Cancel")
        return alert.runModal() == .alertFirstButtonReturn
    }
}

// MARK: - Model

/// State and `ctl-client` runs behind the popover Vault strip: status, Unlock, +TTL, Lock
/// and Forget.
///
/// Display strings it produces (`errorMessage`, `notice`, `statusLine`, `detailLines`,
/// panel and confirmation texts) are already passed through `DisplayEscaping.visible` for
/// every dynamic piece; views show them with `Text(verbatim:)` as is.
@MainActor
final class VaultControlModel: ObservableObject {
    /// Like `pvault unlock` (8 hours).
    static let defaultUnlockTTL: UInt64 = 28800
    static let ttlChoices: [UInt64] = [900, 3600, 28800]
    /// Opening the popover refreshes the status at most this often.
    static let refreshInterval: TimeInterval = 10

    static let relayTamperWarning = "Warning: the live approver stream reports the vault as unlocked, but the host relay says it is locked. The relay may be forging \"locked\" to capture ROOT."

    static let unlockPurposeNote = "Unlock sends a derived key (ROOT) through the host relay, like `pvault unlock` over SSH. A compromised host account can capture ROOT (exposing vault secrets and signing/audit keys until rotated and the vault is re-created)."
    static let unlockTouchIDNote = "Touch ID is required before the vault is unlocked."
    static let sessionPurposeNote = "It never crosses SSH; only a proof derived from it does."
    static let sessionTouchIDNote = "Touch ID is required before this action runs."

    @Published private(set) var phase: VaultControlPhase = .idle
    @Published private(set) var snapshot: VaultStatusSnapshot?
    @Published private(set) var panel: VaultPanel?
    /// Already escaped.
    @Published private(set) var errorMessage: String?
    /// Already escaped.
    @Published private(set) var notice: String?

    /// Reopens the `.transient` popover after an alert, Touch ID or a panel closed it.
    var onOpenPopover: (() -> Void)?

    let settings: AppSettings
    let cache: PasswordCache

    private let runnerFactory: @MainActor () -> CtlClientRunning
    private let touchID: TouchIDAuthorizing
    private let confirmer: VaultConfirming
    private let engineStatus: @MainActor () -> EngineVaultStatus?
    private let canControl: @MainActor () -> Bool
    private let pendingCount: @MainActor () -> Int
    private let now: () -> Date

    private enum RunKind: Equatable {
        case status
        case lock
        case unlock(UInt64)
        case extend(UInt64)

        var operation: VaultOperation? {
            switch self {
            case .unlock(let ttl):
                return .unlock(ttlSecs: ttl)
            case .extend(let ttl):
                return .extend(ttlSecs: ttl)
            case .status, .lock:
                return nil
            }
        }

        /// Sent after `ready{none}` (plain mode).
        var plainCommand: CtlClientCommand? {
            switch self {
            case .status:
                return .status
            case .lock:
                return .lock
            case .unlock, .extend:
                return nil
            }
        }

        /// Sent after `ready{session}` (MAC'd session). Unlock's first line is the command.
        var sessionCommand: CtlClientCommand? {
            if case .extend(let ttl) = self {
                return .extendTtl(ttl)
            }
            return nil
        }
    }

    /// One `ctl-client` process.
    private struct Run {
        let kind: RunKind
        let host: String
        /// The run used the KDF pin accepted in the mismatch sheet (Trust & Retry).
        let trusting: Bool
        var observedPin: String?
        var sawReady = false
        /// The final event (or an `error`) arrived.
        var finished = false
        var refreshAfterExit = false
        var reopenedPopover = false
    }

    private var runner: CtlClientRunning?
    private var runID: UInt64 = 0
    private var currentRun: Run?
    /// Exact `"<salt_hex>:<kdf_id>"` the user accepted in the KDF mismatch sheet; passed
    /// as `--kdf-pin` on the retry so a changed host/relay cannot swap it.
    private var trustedPinOverride: String?
    private var gateTask: Task<Void, Never>?
    private var gateGeneration: UInt64 = 0
    private var lastRefreshAt: Date?
    private var hostRefreshTask: Task<Void, Never>?

    /// Quiet time after the last SSH target / remote binary change before the status
    /// refresh, so typing in Settings does not start one SSH connection per keystroke (the
    /// approver engine debounces the same change by 400 ms). Tests set `0`.
    var hostChangeRefreshDelayNanos: UInt64 = 400_000_000
    private var cancellables: Set<AnyCancellable> = []

    private static let timeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "HH:mm:ss"
        return f
    }()

    init(
        settings: AppSettings,
        cache: PasswordCache,
        runnerFactory: @escaping @MainActor () -> CtlClientRunning,
        touchID: TouchIDAuthorizing,
        confirmer: VaultConfirming,
        engineStatus: @escaping @MainActor () -> EngineVaultStatus?,
        canControl: @escaping @MainActor () -> Bool,
        pendingCount: @escaping @MainActor () -> Int,
        now: @escaping () -> Date
    ) {
        self.settings = settings
        self.cache = cache
        self.runnerFactory = runnerFactory
        self.touchID = touchID
        self.confirmer = confirmer
        self.engineStatus = engineStatus
        self.canControl = canControl
        self.pendingCount = pendingCount
        self.now = now

        cache.wipes
            .sink { [weak self] reason in
                self?.handleWipe(reason)
            }
            .store(in: &cancellables)

        // A host change clears the vault status even when the cache is already cold (the
        // cache's own binding only reports warm → cold transitions).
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

    /// The SSH target, escaped for display.
    var hostLabel: String {
        DisplayEscaping.visible(settings.sshTarget)
    }

    /// The approver engine's live value while it is `.ready` or `.locked`, otherwise the
    /// last snapshot.
    var displayedLocked: Bool? {
        if let live = engineStatus(), live.live {
            return live.locked
        }
        return snapshot?.status.locked
    }

    /// The approver engine's live TTL while it is `.ready` or `.locked`, otherwise the last
    /// snapshot's.
    var displayedTTL: UInt64? {
        if let live = engineStatus(), live.live {
            return live.ttlSecs
        }
        return snapshot?.status.ttlRemainingSecs
    }

    private var displayedPendingCount: Int {
        if let live = engineStatus(), live.live {
            return pendingCount()
        }
        if let snapshot {
            return Int(snapshot.status.pendingApprovals)
        }
        return pendingCount()
    }

    /// `"● Unlocked · TTL 7h 42m · cap 24h · 1 pending"`, `"● Locked · 0 pending"` or
    /// `"Status unknown"`.
    var statusLine: String {
        guard let locked = displayedLocked else {
            return "Status unknown"
        }
        let pending = String(displayedPendingCount) + " pending"
        if locked {
            return "\u{25CF} Locked \u{00B7} " + pending
        }
        var parts = ["\u{25CF} Unlocked"]
        if let ttl = displayedTTL {
            parts.append("TTL " + TTLFormat.short(ttl))
        }
        if let cap = snapshot?.status.sessionTtlCapSecs {
            parts.append("cap " + TTLFormat.short(cap))
        }
        parts.append(pending)
        return parts.joined(separator: " \u{00B7} ")
    }

    /// The Details disclosure (empty without a snapshot).
    var detailLines: [String] {
        guard let snapshot else { return [] }
        let s = snapshot.status
        var lines: [String] = []
        lines.append("mlock " + DisplayEscaping.visible(s.mlock))
        if let kdf = s.kdfId {
            lines.append("KDF " + Self.kdfName(kdf))
        }
        if let weak = s.weakPassword {
            lines.append("weak password " + (weak ? "yes" : "no"))
        }
        if let signer = s.signerFingerprint {
            lines.append("signer " + DisplayEscaping.visible(signer))
        }
        if let generation = s.generation {
            lines.append("generation " + String(generation))
        }
        lines.append("pvaultd pid " + String(s.daemonPid))
        let source = snapshot.authenticated ? " (authenticated)" : " (unauthenticated)"
        lines.append("as of " + Self.timeFormatter.string(from: snapshot.fetchedAt) + source)
        return lines
    }

    /// `"Password cached · N min left"` (rounded up) while warm, `"Touch ID password saved"`
    /// when saved in Login Keychain for Touch ID, else `nil`.
    func cacheLine(now: Date) -> String? {
        if cache.isWarm, let expiresAt = cache.expiresAt {
            let remaining = expiresAt.timeIntervalSince(now)
            if remaining > 0 {
                let minutes = Int((remaining / 60).rounded(.up))
                return "Password cached \u{00B7} " + String(minutes) + " min left"
            }
        }
        if cache.hasSavedKeychainPassword {
            return "Touch ID password saved"
        }
        return nil
    }

    nonisolated static func kdfName(_ id: UInt8) -> String {
        switch id {
        case 1:
            return "vault (1)"
        case 2:
            return "paranoid (2)"
        default:
            return "id " + String(id)
        }
    }

    // MARK: - Error mapping

    /// The user-facing (escaped) message for a `ctl-client` `error` event. `hostLabel` must
    /// already be escaped.
    nonisolated static func message(for info: CtlClientErrorInfo, hostLabel: String) -> String {
        message(for: info, hostLabel: hostLabel, beforeReady: true)
    }

    nonisolated static func message(
        for info: CtlClientErrorInfo,
        hostLabel: String,
        beforeReady: Bool
    ) -> String {
        let detail = DisplayEscaping.visible(info.message)
        switch info.code {
        case "auth_failed", "wrong_password_or_tampered":
            return "Wrong vault password"
        case "rate_limited":
            if let wait = info.retryAfterSecs {
                return "Too many failed attempts; retry in " + String(wait) + "s"
            }
            return "Too many failed attempts; retry later"
        case "kdf_pin_mismatch":
            return "The vault KDF parameters on " + hostLabel + " differ from the pinned ones"
        case "vault_locked":
            return "Vault is locked on " + hostLabel
        case "admin_socket_untrusted":
            return "The host did not prove the vault key; the vault may be unlocked"
        case "daemon_stale_binary":
            return "Restart pvaultd on " + hostLabel + ": it is running an older build"
        case "daemon_unreachable":
            if PolicyEditorModel.indicatesHostUpgrade(
                code: info.code,
                message: info.message,
                beforeReady: beforeReady
            ) {
                return "Upgrade pvault on " + hostLabel
            }
            return "pvaultd is not running on " + hostLabel + "; start it there (" + detail + ")"
        case "protocol_violation":
            return "Connection closed: relay tampering or protocol error (" + detail + ")"
        case "audit_unavailable":
            return "Audit log unavailable on " + hostLabel + "; run `pvault doctor` there"
        case "session_expired":
            return "Control session expired; try again"
        default:
            return DisplayEscaping.visible(info.code) + ": " + detail
        }
    }

    /// `"Lock failed: <reason>. The vault may still be unlocked."` (`reason` already escaped).
    nonisolated static func lockFailedMessage(_ reason: String) -> String {
        "Lock failed: " + reason + ". The vault may still be unlocked."
    }

    // MARK: - Actions

    /// Refreshes when the last fetch is older than `refreshInterval` or missing.
    func popoverOpened() {
        let last = [lastRefreshAt, snapshot?.fetchedAt].compactMap { $0 }.max()
        if let last, now().timeIntervalSince(last) < Self.refreshInterval {
            return
        }
        refresh()
    }

    /// The ⟳ button: clears the last error and notice (they otherwise stay until the next
    /// operation), then refreshes.
    func userRefresh() {
        guard canControl(), phase == .idle else { return }
        errorMessage = nil
        notice = nil
        refresh()
    }

    /// Plain `init{}` + `status` (unauthenticated).
    func refresh() {
        guard canControl(), phase == .idle else { return }
        lastRefreshAt = now()
        var line = CtlInitLine.plain()
        startRun(.status, firstLine: &line)
    }

    func requestUnlock(ttlSecs: UInt64) {
        guard canControl(), canStartOperation else { return }
        errorMessage = nil
        notice = nil
        trustedPinOverride = nil
        guard touchIDUsable() else { return }
        let op = VaultOperation.unlock(ttlSecs: ttlSecs)
        if cache.isWarm {
            // The password panel and its ROOT note are skipped: ask explicitly unless
            // unlocking via Touch ID password storage with no relay-tamper warning.
            if !cache.hasSavedKeychainPassword || approverReportsUnlocked {
                guard confirmer.confirm(warmUnlockConfirmation()) else { return }
            }
            runGated(op)
        } else if cache.hasSavedKeychainPassword {
            if approverReportsUnlocked {
                guard confirmer.confirm(warmUnlockConfirmation()) else { return }
            }
            runGated(op)
        } else {
            showPasswordPanel(op)
        }
    }

    func requestExtend(ttlSecs: UInt64) {
        guard canControl(), canStartOperation else { return }
        errorMessage = nil
        notice = nil
        trustedPinOverride = nil
        guard touchIDUsable() else { return }
        let op = VaultOperation.extend(ttlSecs: ttlSecs)
        if cache.hasAvailablePassword {
            runGated(op)
        } else {
            showPasswordPanel(op)
        }
    }

    /// Needs only a confirmation (no secret, no Touch ID). Wipes the cache first, then
    /// stops any local helper and runs plain `init{}` + `lock`.
    func requestLock() {
        guard canControl() else { return }
        let count = max(Int(snapshot?.status.pendingApprovals ?? 0), pendingCount())
        let confirmation = VaultConfirmation(
            messageText: "Lock the vault on " + hostLabel + "?",
            informativeText: "Agents lose access at once. " + String(count)
                + " pending approvals are cancelled. The cached password on this Mac is wiped.",
            confirmTitle: "Lock"
        )
        guard confirmer.confirm(confirmation) else { return }
        errorMessage = nil
        notice = nil
        cache.wipe(.vaultLocked)
        cancelGate()
        stopRunner()
        panel = nil
        trustedPinOverride = nil
        var line = CtlInitLine.plain()
        startRun(.lock, firstLine: &line)
    }

    /// Popover **Forget**: wipes the shared cached password (every consumer reacts).
    func forgetPassword() {
        cache.wipe(.forgetPassword)
    }

    /// Takes ownership of the typed password, caches it and continues the operation.
    func submitPassword(_ buffer: SeedBuffer) {
        guard case .awaitingPassword(let op) = phase else {
            buffer.wipe()
            return
        }
        guard buffer.count > 0 else {
            buffer.wipe()
            errorMessage = "Enter the vault password"
            return
        }
        guard touchIDUsable() else {
            buffer.wipe()
            return
        }
        errorMessage = nil
        cache.store(buffer)
        panel = nil
        runGated(op)
    }

    /// Closes the password or KDF panel. Clears any KDF trust override; never wipes the cache.
    func cancelPanel() {
        let wasAwaiting: Bool
        if case .awaitingPassword = phase {
            wasAwaiting = true
        } else {
            wasAwaiting = false
        }
        panel = nil
        trustedPinOverride = nil
        if wasAwaiting {
            phase = .idle
        }
    }

    /// Accepts the host's observed KDF parameters and re-runs the same operation with
    /// `--kdf-pin <observed>`. The pin is saved only after `ready{session}` or
    /// `already_unlocked` (never after `unlocked`).
    func trustAndRetry() {
        guard case .kdfMismatch(let info, let op) = panel else { return }
        panel = nil
        stopRunner()
        phase = .idle
        errorMessage = nil
        trustedPinOverride = info.observedPin
        guard touchIDUsable() else {
            trustedPinOverride = nil
            return
        }
        if cache.hasAvailablePassword {
            runGated(op)
        } else {
            showPasswordPanel(op)
        }
    }

    /// App quit: stop every helper and close the panel (the cache wipe is the caller's).
    func shutdown() {
        hostRefreshTask?.cancel()
        hostRefreshTask = nil
        cancelGate()
        stopRunner()
        panel = nil
        trustedPinOverride = nil
        phase = .idle
    }

    /// `cache.wipes`: terminate the running helper unless it is a Lock (which carries no
    /// secret), close the panel and keep the snapshot.
    func handleWipe(_ reason: PasswordCache.WipeReason) {
        if phase == .locking {
            panel = nil
            return
        }
        cancelGate()
        stopRunner()
        panel = nil
        trustedPinOverride = nil
        phase = .idle
    }

    private func handleHostChanged() {
        cancelGate()
        stopRunner()
        snapshot = nil
        panel = nil
        notice = nil
        errorMessage = nil
        trustedPinOverride = nil
        lastRefreshAt = nil
        phase = .idle
        // `@Published` emits in `willSet`, and Settings changes the target per keystroke:
        // refresh once the new value is stored and has stopped changing.
        hostRefreshTask?.cancel()
        let delay = hostChangeRefreshDelayNanos
        hostRefreshTask = Task { @MainActor [weak self] in
            if delay > 0 {
                try? await Task.sleep(nanoseconds: delay)
            }
            guard !Task.isCancelled, let self else { return }
            self.hostRefreshTask = nil
            self.refresh()
        }
    }

    // MARK: - Operation flow

    private var canStartOperation: Bool {
        switch phase {
        case .idle, .fetching, .awaitingPassword:
            return true
        case .authorizing, .unlocking, .extending, .locking:
            return false
        }
    }

    private var hostIsPinned: Bool {
        settings.kdfPin(for: settings.sshTarget) != nil
    }

    /// The live approver stream says unlocked (so a relay `locked` may be forged).
    private var approverReportsUnlocked: Bool {
        guard let live = engineStatus() else { return false }
        return live.live && !live.locked
    }

    private func warmUnlockConfirmation() -> VaultConfirmation {
        let question = "Unlock vault on " + hostLabel + " using the cached password?"
        var detail = "This sends a derived key (ROOT) through the host relay, like `pvault unlock` over SSH."
        if !hostIsPinned {
            detail += " Host KDF not yet pinned."
        }
        if approverReportsUnlocked {
            return VaultConfirmation(
                messageText: Self.relayTamperWarning,
                informativeText: question + " " + detail,
                confirmTitle: "Unlock"
            )
        }
        return VaultConfirmation(messageText: question, informativeText: detail, confirmTitle: "Unlock")
    }

    private func passwordRequest(_ op: VaultOperation) -> VaultPasswordRequest {
        switch op {
        case .unlock:
            var purpose = Self.unlockPurposeNote
            if !hostIsPinned {
                purpose += " Host KDF is not yet pinned."
            }
            return VaultPasswordRequest(
                operation: op,
                title: "Unlock vault",
                purposeNote: purpose,
                touchIDNote: Self.unlockTouchIDNote,
                warning: approverReportsUnlocked ? Self.relayTamperWarning : nil
            )
        case .extend:
            return VaultPasswordRequest(
                operation: op,
                title: "Vault password",
                purposeNote: Self.sessionPurposeNote,
                touchIDNote: Self.sessionTouchIDNote,
                warning: nil
            )
        }
    }

    private func showPasswordPanel(_ op: VaultOperation) {
        phase = .awaitingPassword(op)
        panel = .password(passwordRequest(op))
    }

    /// With Touch ID required but unavailable, refuses with the control message before
    /// any password panel.
    private func touchIDUsable() -> Bool {
        guard settings.requireTouchID else { return true }
        guard touchID.canEvaluateBiometrics() else {
            if case .awaitingPassword = phase {
                phase = .idle
            }
            panel = nil
            errorMessage = TouchIDGate.controlUnavailableMessage
            return false
        }
        return true
    }

    private func touchIDReason(_ op: VaultOperation) -> String {
        switch op {
        case .unlock(let ttl):
            return "Unlock vault on " + hostLabel + " for " + TTLFormat.duration(ttl)
        case .extend(let ttl):
            return "Keep vault on " + hostLabel + " unlocked for " + TTLFormat.duration(ttl)
        }
    }

    /// Runs `op` after Touch ID when required. Loads from Login Keychain only after Touch ID
    /// succeeds. Cancel/failure: nothing starts and the password stays cached.
    private func runGated(_ op: VaultOperation) {
        guard settings.requireTouchID else {
            perform(op)
            return
        }
        let reason = touchIDReason(op)
        cancelGate()
        phase = .authorizing(op)
        let gen = gateGeneration
        gateTask = Task { @MainActor [weak self] in
            guard let self else { return }
            let result = await self.touchID.authorize(reason: reason)
            guard !Task.isCancelled, gen == self.gateGeneration else { return }
            switch result {
            case .success:
                if !self.cache.isWarm && self.cache.hasSavedKeychainPassword {
                    let loaded = await self.cache.loadFromKeychain(for: self.settings.sshTarget)
                    guard !Task.isCancelled, gen == self.gateGeneration else { return }
                    self.gateTask = nil
                    switch loaded {
                    case .loaded:
                        self.perform(op)
                    case .notFound:
                        self.phase = .idle
                        self.trustedPinOverride = nil
                        if self.touchIDUsable() {
                            self.showPasswordPanel(op)
                        }
                    case .cancelled:
                        self.phase = .idle
                        self.trustedPinOverride = nil
                        self.errorMessage = "Keychain access cancelled"
                        self.onOpenPopover?()
                    case .keychainLocked:
                        self.phase = .idle
                        self.trustedPinOverride = nil
                        self.errorMessage = "macOS Keychain is locked; enter the vault password"
                        if self.touchIDUsable() {
                            self.showPasswordPanel(op)
                        }
                    case .error(let status):
                        self.phase = .idle
                        self.trustedPinOverride = nil
                        self.errorMessage = "Keychain error \(status); enter the vault password"
                        if self.touchIDUsable() {
                            self.showPasswordPanel(op)
                        }
                    }
                } else {
                    self.gateTask = nil
                    self.perform(op)
                }
            case .failure(let error):
                self.gateTask = nil
                self.phase = .idle
                self.trustedPinOverride = nil
                self.errorMessage = error.userMessage
                self.onOpenPopover?()
            }
        }
    }

    private func cancelGate() {
        gateTask?.cancel()
        gateTask = nil
        gateGeneration &+= 1
    }

    private func perform(_ op: VaultOperation) {
        var line: [UInt8] = []
        defer { KeychainStore.zeroBytes(&line) }
        let havePassword = cache.withPassword { password -> Bool in
            switch op {
            case .unlock(let ttl):
                line = CtlUnlockLine.build(password: password, ttlSecs: ttl)
            case .extend:
                line = CtlInitLine.build(password: password)
            }
            return true
        } ?? false
        guard havePassword else {
            // Cold or just expired.
            phase = .idle
            if touchIDUsable() {
                showPasswordPanel(op)
            }
            return
        }
        switch op {
        case .unlock(let ttl):
            startRun(.unlock(ttl), firstLine: &line)
        case .extend(let ttl):
            startRun(.extend(ttl), firstLine: &line)
        }
    }

    // MARK: - Helper runs

    /// Starts one helper (terminating any previous one). `firstLine` is zeroed right after
    /// `start`.
    private func startRun(_ kind: RunKind, firstLine: inout [UInt8]) {
        defer { KeychainStore.zeroBytes(&firstLine) }
        stopRunner()

        let host = settings.sshTarget
        let overridePin = trustedPinOverride
        trustedPinOverride = nil
        let arguments = CtlClientArgs.arguments(
            sshTarget: host,
            remoteBin: settings.remoteBin,
            kdfPin: overridePin ?? settings.kdfPin(for: host)
        )

        let newRunner = runnerFactory()
        runID &+= 1
        let rid = runID
        runner = newRunner
        currentRun = Run(
            kind: kind,
            host: host,
            trusting: overridePin != nil
        )
        switch kind {
        case .status:
            phase = .fetching
        case .lock:
            phase = .locking
        case .unlock:
            phase = .unlocking
        case .extend:
            phase = .extending
        }

        do {
            try newRunner.start(
                arguments: arguments,
                firstLine: &firstLine,
                onEvent: { [weak self] event in
                    self?.handleEvent(event, run: rid)
                },
                onExit: { [weak self] status, stderrLine in
                    self?.handleExit(status: status, lastStderrLine: stderrLine, run: rid)
                }
            )
        } catch {
            runner = nil
            currentRun = nil
            runID &+= 1
            phase = .idle
            let reason = "cannot start pvault ctl-client: " + DisplayEscaping.visible(error.localizedDescription)
            switch kind {
            case .lock:
                errorMessage = Self.lockFailedMessage(reason)
                onOpenPopover?()
            case .unlock, .extend:
                errorMessage = reason
                onOpenPopover?()
            case .status:
                errorMessage = reason
            }
        }
    }

    /// Terminates the current helper (if any) and ignores its remaining callbacks.
    private func stopRunner() {
        runID &+= 1
        currentRun = nil
        runner?.terminate()
        runner = nil
    }

    /// The run's last expected event arrived: close stdin so the helper exits 0.
    private func finishRun() {
        currentRun?.finished = true
        runner?.closeStdin()
    }

    private func reopenPopoverOnce() {
        guard let run = currentRun, !run.reopenedPopover else { return }
        currentRun?.reopenedPopover = true
        onOpenPopover?()
    }

    private func setSnapshot(_ status: CtlStatus, authenticated: Bool) {
        snapshot = VaultStatusSnapshot(status: status, authenticated: authenticated, fetchedAt: now())
    }

    /// Pin rule: save the observed `"<salt>:<kdfId>"` only after `ready{session}` or
    /// `already_unlocked`, and only when no pin is stored or the run used Trust & Retry.
    private func applyPinRule() {
        guard let run = currentRun, let pin = run.observedPin else { return }
        if run.trusting || settings.kdfPin(for: run.host) == nil {
            settings.setKdfPin(pin, for: run.host)
        }
    }

    private func handleEvent(_ event: CtlClientEvent, run rid: UInt64) {
        guard rid == runID, let run = currentRun, !run.finished else { return }
        switch event {
        case .kdf(let salt, let kdfId, _):
            currentRun?.observedPin = PolicyEditorModel.isValidSaltHex(salt) ? salt + ":" + String(kdfId) : nil

        case .ready(let auth):
            currentRun?.sawReady = true
            switch auth {
            case .none:
                if let command = run.kind.plainCommand {
                    runner?.send(command)
                }
            case .session:
                applyPinRule()
                cache.persistWarmPasswordIfEnabled(for: run.host)
                if let command = run.kind.sessionCommand {
                    runner?.send(command)
                }
            }

        case .status(let status, let authenticated):
            guard run.kind == .status else { return }
            setSnapshot(status, authenticated: authenticated)
            finishRun()

        case .locked(let status):
            guard run.kind == .lock else { return }
            if let status {
                setSnapshot(status, authenticated: false)
            } else {
                currentRun?.refreshAfterExit = true
            }
            finishRun()
            reopenPopoverOnce()

        case .unlocked(_, let status):
            guard case .unlock = run.kind else { return }
            // Never save a pin here: a relay that saw ROOT can forge `unlocked`.
            cache.persistWarmPasswordIfEnabled(for: run.host)
            if let status {
                setSnapshot(status, authenticated: false)
            } else {
                currentRun?.refreshAfterExit = true
            }
            finishRun()
            reopenPopoverOnce()

        case .alreadyUnlocked(let status):
            guard case .unlock = run.kind else { return }
            applyPinRule()
            cache.persistWarmPasswordIfEnabled(for: run.host)
            setSnapshot(status, authenticated: true)
            notice = "The vault is already unlocked on " + DisplayEscaping.visible(run.host)
                + "; use +TTL to change how long it stays unlocked."
            finishRun()
            reopenPopoverOnce()

        case .ttlExtended(_, let status):
            guard case .extend = run.kind else { return }
            setSnapshot(status, authenticated: true)
            finishRun()
            reopenPopoverOnce()

        case .auditTail, .auditVerify,
             .secretList, .secretPut, .secretRm,
             .inboxDropped, .inboxList, .inboxAccepted, .inboxRejected:
            // Never requested by the Vault strip.
            break

        case .error(let info):
            handleError(info)
        }
    }

    private func handleError(_ info: CtlClientErrorInfo) {
        // Every `error` event is the helper's last; it exits 1 after it.
        guard let run = currentRun else { return }
        currentRun?.finished = true
        let host = DisplayEscaping.visible(run.host)
        let message = Self.message(for: info, hostLabel: host, beforeReady: !run.sawReady)

        guard let op = run.kind.operation else {
            if run.kind == .lock {
                errorMessage = Self.lockFailedMessage(message)
                reopenPopoverOnce()
            } else {
                errorMessage = message
            }
            return
        }

        switch info.code {
        case "auth_failed", "wrong_password_or_tampered":
            stopRunner()
            phase = .idle
            cache.wipe(.authFailed)
            errorMessage = message
            if touchIDUsable() {
                showPasswordPanel(op)
            }
            return

        case "kdf_pin_mismatch":
            // Shown even when the cache is warm; Trust & Retry re-runs `op`. The panel has
            // focus, so the helper's exit must not reopen the popover over it.
            currentRun?.reopenedPopover = true
            panel = .kdfMismatch(
                KdfMismatchInfo(
                    pinned: settings.kdfPin(for: run.host) ?? "",
                    observedSalt: info.salt ?? "",
                    observedKdfId: info.kdfId ?? 0
                ),
                op
            )
            return

        case "admin_socket_untrusted":
            errorMessage = message
            currentRun?.refreshAfterExit = true

        case "vault_locked":
            // The host locked since the last status: refresh so the strip offers Unlock….
            errorMessage = message
            currentRun?.refreshAfterExit = true

        default:
            errorMessage = message
        }
        reopenPopoverOnce()
    }

    /// Helper exit. Without a final event, reports the failure.
    private func handleExit(status: Int32, lastStderrLine: String?, run rid: UInt64) {
        guard rid == runID, let run = currentRun else { return }
        runner = nil
        currentRun = nil
        switch phase {
        case .fetching, .unlocking, .extending, .locking:
            phase = .idle
        case .idle, .awaitingPassword, .authorizing:
            break
        }

        if !run.finished {
            let detail = lastStderrLine.map { DisplayEscaping.visible($0) } ?? ("exit status " + String(status))
            switch run.kind {
            case .lock:
                errorMessage = Self.lockFailedMessage(detail)
            case .status, .unlock, .extend:
                if let line = lastStderrLine,
                   PolicyEditorModel.indicatesHostUpgrade(
                       code: "daemon_unreachable",
                       message: line,
                       beforeReady: !run.sawReady
                   )
                {
                    errorMessage = "Upgrade pvault on " + DisplayEscaping.visible(run.host)
                } else {
                    errorMessage = "pvault ctl-client ended unexpectedly: " + detail
                }
            }
        }

        if run.kind != .status, !run.reopenedPopover {
            onOpenPopover?()
        }
        if run.refreshAfterExit {
            refresh()
        }
    }
}

// MARK: - Password / KDF panel

/// The password prompt for the vault panel; follows the model's live `errorMessage`.
private struct VaultPasswordPanelContent: View {
    @ObservedObject var model: VaultControlModel
    let request: VaultPasswordRequest

    var body: some View {
        PasswordPrompt(
            hostLabel: model.hostLabel,
            title: request.title,
            purposeNote: request.purposeNote,
            touchIDNote: request.touchIDNote,
            warning: request.warning,
            errorMessage: model.errorMessage,
            touchIDRequired: model.settings.requireTouchID,
            rememberInKeychain: model.settings.isTouchIDPasswordStorageEnabled,
            onSubmit: { buffer in
                model.submitPassword(buffer)
            },
            onCancel: {
                model.cancelPanel()
            }
        )
    }
}

/// Shows `VaultControlModel.panel` in a dedicated `NSPanel`: the popover is `.transient`
/// and closes when Touch ID, an alert or a click takes focus.
@MainActor
final class VaultPasswordPanelController: NSObject, NSWindowDelegate {
    private let model: VaultControlModel
    private var window: NSPanel?
    private var isClosing = false
    private var cancellable: AnyCancellable?

    init(model: VaultControlModel) {
        self.model = model
        super.init()
        // `@Published` emits in `willSet`: use the emitted value, not `model.panel`.
        cancellable = model.$panel
            .removeDuplicates()
            .sink { [weak self] value in
                self?.apply(value)
            }
    }

    private func apply(_ value: VaultPanel?) {
        guard let value else {
            close()
            return
        }
        let title: String
        let width: CGFloat
        let hosting: NSViewController
        switch value {
        case .password(let request):
            title = request.title
            width = 460
            hosting = NSHostingController(rootView: VaultPasswordPanelContent(model: model, request: request))
        case .kdfMismatch(let info, _):
            title = "Vault KDF parameters changed"
            width = 520
            let model = self.model
            hosting = NSHostingController(rootView: KdfPinSheet(
                info: info,
                hostLabel: model.hostLabel,
                onCancel: {
                    model.cancelPanel()
                },
                onTrust: {
                    model.trustAndRetry()
                }
            ))
        }

        let panel = window ?? makePanel()
        window = panel
        panel.title = title
        panel.contentViewController = hosting
        let fitting = hosting.view.fittingSize
        panel.setContentSize(NSSize(width: width, height: max(fitting.height, 120)))
        panel.center()
        NSApp.activate(ignoringOtherApps: true)
        panel.makeKeyAndOrderFront(nil)
    }

    private func makePanel() -> NSPanel {
        let panel = NSPanel(
            contentRect: NSRect(x: 0, y: 0, width: 460, height: 300),
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        panel.isReleasedWhenClosed = false
        // An accessory app deactivates during Touch ID; keep the panel visible.
        panel.hidesOnDeactivate = false
        panel.delegate = self
        return panel
    }

    /// Programmatic close (`panel` became `nil`): not a user cancel.
    private func close() {
        guard !isClosing, let panel = window, panel.isVisible else { return }
        isClosing = true
        panel.close()
        isClosing = false
        // Tear down the prompt so its secure field is cleared.
        panel.contentViewController = nil
    }

    // MARK: NSWindowDelegate

    func windowWillClose(_ notification: Notification) {
        guard !isClosing else { return }
        isClosing = true
        model.cancelPanel()
        isClosing = false
        Task { @MainActor [weak self] in
            guard let self, let panel = self.window, !panel.isVisible else { return }
            panel.contentViewController = nil
        }
    }
}
