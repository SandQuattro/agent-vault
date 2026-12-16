import AppKit
import Combine
import Foundation
import SwiftUI

// MARK: - Model

/// State and `ctl-client` runs behind the Audit window: one helper per action
/// (`init{password_hex}` → `ready{session}` → `audit_tail{n}` or `audit_verify` → close
/// stdin).
///
/// Display strings it produces (`errorMessage`, `lockedBanner`) are already passed through
/// `DisplayEscaping.visible` for every dynamic piece; views show them with
/// `Text(verbatim:)` as is. Raw audit lines are escaped by the view.
@MainActor
final class AuditViewerModel: ObservableObject {
    enum Action: Equatable, Sendable {
        case load
        case verify
    }

    enum Phase: Equatable, Sendable {
        case idle
        case awaitingPassword(Action)
        case authorizing(Action)
        case loading
        case verifying
    }

    /// The Lines picker. The maximum stays within the daemon's `CTL_MAX_AUDIT_TAIL` (2000).
    static let lineChoices: [Int] = [100, 250, 500, 1000, 2000]

    static let passwordTitle = "Vault password"
    static let purposeNote = "It never crosses SSH; only a proof derived from it does."
    static let touchIDNote = "Touch ID is required before this action runs."

    @Published private(set) var phase: Phase = .idle
    @Published private(set) var tail: AuditTailResult?
    @Published private(set) var rows: [AuditRow] = [] {
        didSet { facets = AuditFacets.from(rows) }
    }
    /// The picker values, rebuilt when `rows` changes (not on every filter keystroke).
    @Published private(set) var facets = AuditFacets(events: [], tools: [], outcomes: [])
    @Published private(set) var verify: VerifyResult?
    @Published private(set) var verifiedAt: Date?
    /// Already escaped.
    @Published private(set) var errorMessage: String?
    /// `"Vault is locked on <host>"` (already escaped); the view offers Unlock….
    @Published private(set) var lockedBanner: String?
    @Published private(set) var kdfMismatch: KdfMismatchInfo?
    @Published var filter = AuditFilter()
    @Published var lineCount = 500

    let settings: AppSettings
    let cache: PasswordCache

    private let runnerFactory: @MainActor () -> CtlClientRunning
    private let touchID: TouchIDAuthorizing
    private let onRequestUnlock: @MainActor () -> Void
    private let now: () -> Date

    /// One `ctl-client` process.
    private struct Run {
        let action: Action
        let host: String
        /// The run used the KDF pin accepted in the mismatch sheet (Trust & Retry).
        let trusting: Bool
        /// `audit_tail{n}` for `.load`.
        let lineCount: Int
        var observedPin: String?
        var sawReady = false
        /// The final event (or an `error`) arrived.
        var finished = false
    }

    private var runner: CtlClientRunning?
    private var runID: UInt64 = 0
    private var currentRun: Run?
    /// Exact `"<salt_hex>:<kdf_id>"` the user accepted in the KDF mismatch sheet; passed
    /// as `--kdf-pin` on the retry so a changed host/relay cannot swap it.
    private var trustedPinOverride: String?
    /// The action the KDF mismatch sheet retries.
    private var mismatchAction: Action?
    private var gateTask: Task<Void, Never>?
    private var gateGeneration: UInt64 = 0
    private var windowIsOpen = false
    private var cancellables: Set<AnyCancellable> = []

    init(
        settings: AppSettings,
        cache: PasswordCache,
        runnerFactory: @escaping @MainActor () -> CtlClientRunning,
        touchID: TouchIDAuthorizing,
        onRequestUnlock: @escaping @MainActor () -> Void,
        now: @escaping () -> Date
    ) {
        self.settings = settings
        self.cache = cache
        self.runnerFactory = runnerFactory
        self.touchID = touchID
        self.onRequestUnlock = onRequestUnlock
        self.now = now

        cache.wipes
            .sink { [weak self] reason in
                self?.handleWipe(reason)
            }
            .store(in: &cancellables)

        // A host change clears loaded entries even when the cache is already cold (the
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

    /// The filtered rows, oldest first.
    var visibleRows: [AuditRow] {
        filter.apply(rows)
    }

    /// The password sheet is shown while the model waits for the password.
    var needsPassword: Bool {
        if case .awaitingPassword = phase {
            return true
        }
        return false
    }

    /// The SSH target, escaped for display.
    var hostLabel: String {
        DisplayEscaping.visible(settings.sshTarget)
    }

    /// A helper or Touch ID prompt is running.
    var isBusy: Bool {
        switch phase {
        case .authorizing, .loading, .verifying:
            return true
        case .idle, .awaitingPassword:
            return false
        }
    }

    // MARK: - Actions

    /// The window was shown: a warm cache loads at once (after Touch ID when required), a
    /// cold one asks for the password. Reopening a window that is already open does nothing.
    func windowOpened() {
        guard !windowIsOpen else { return }
        windowIsOpen = true
        begin(.load)
    }

    /// Reads the newest `lineCount` lines.
    func refresh() {
        begin(.load)
    }

    /// Verifies the whole audit chain on the host.
    func verifyChain() {
        begin(.verify)
    }

    /// Takes ownership of the typed password, caches it and continues the action.
    func submitPassword(_ buffer: SeedBuffer) {
        guard case .awaitingPassword(let action) = phase else {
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
        runGated(action)
    }

    /// Closes the password sheet. Clears any KDF trust override; never wipes the cache.
    func cancelPassword() {
        guard needsPassword else { return }
        trustedPinOverride = nil
        phase = .idle
    }

    /// Accepts the host's observed KDF parameters and re-runs the same action with
    /// `--kdf-pin <observed>`. The pin is saved only after `ready{session}`.
    func trustAndRetry() {
        guard let info = kdfMismatch, let action = mismatchAction else { return }
        kdfMismatch = nil
        mismatchAction = nil
        cancelGate()
        stopRunner()
        phase = .idle
        errorMessage = nil
        lockedBanner = nil
        trustedPinOverride = info.observedPin
        guard touchIDUsable() else {
            trustedPinOverride = nil
            return
        }
        if cache.hasAvailablePassword {
            runGated(action)
        } else {
            askPassword(action)
        }
    }

    /// Closes the KDF mismatch sheet without trusting the new parameters.
    func cancelKdfMismatch() {
        kdfMismatch = nil
        mismatchAction = nil
        trustedPinOverride = nil
    }

    /// The locked banner's **Unlock…**: hands over to the popover vault control.
    func requestUnlock() {
        onRequestUnlock()
    }

    /// `AuditWindowController.windowWillClose`: stop the helper and clear the loaded
    /// entries and verification (the cache wipe is `AppModel`'s).
    func windowClosed() {
        windowIsOpen = false
        clearAll()
    }

    /// App quit: stop every helper and close the sheets (the cache wipe is the caller's).
    func shutdown() {
        cancelGate()
        stopRunner()
        kdfMismatch = nil
        mismatchAction = nil
        trustedPinOverride = nil
        phase = .idle
    }

    /// `cache.wipes`: stop the helper and lock the model, keeping the loaded entries and
    /// verification visible. The next Refresh or Verify Chain asks for the password (a
    /// wrong password asks at once, from `handleError`). A host change clears everything
    /// instead.
    func handleWipe(_ reason: PasswordCache.WipeReason) {
        if reason == .hostChanged {
            // The entries belong to the old host (`handleHostChanged` also runs).
            clearForHostChange()
            return
        }
        cancelGate()
        stopRunner()
        kdfMismatch = nil
        mismatchAction = nil
        trustedPinOverride = nil
        phase = .idle
    }

    /// `sshTarget` / `remoteBin` changed: stop the helper and clear everything, as
    /// `windowClosed()` does (the window stays open), and reset the filter, whose tool and
    /// event choices belong to the old host.
    func handleHostChanged() {
        clearForHostChange()
    }

    // MARK: - Flow

    private func clearForHostChange() {
        clearAll()
        filter = AuditFilter()
    }

    private func clearAll() {
        cancelGate()
        stopRunner()
        tail = nil
        rows = []
        verify = nil
        verifiedAt = nil
        errorMessage = nil
        lockedBanner = nil
        kdfMismatch = nil
        mismatchAction = nil
        trustedPinOverride = nil
        phase = .idle
    }

    private func begin(_ action: Action) {
        switch phase {
        case .idle, .awaitingPassword:
            break
        case .authorizing, .loading, .verifying:
            return
        }
        errorMessage = nil
        lockedBanner = nil
        trustedPinOverride = nil
        guard Validation.isValidSSHTarget(settings.sshTarget),
              Validation.isValidRemoteBin(settings.remoteBin)
        else {
            if case .awaitingPassword = phase {
                phase = .idle
            }
            errorMessage = "Set a valid SSH target and remote pvault path in Settings"
            return
        }
        guard touchIDUsable() else { return }
        if cache.hasAvailablePassword {
            runGated(action)
        } else {
            askPassword(action)
        }
    }

    private func askPassword(_ action: Action) {
        phase = .awaitingPassword(action)
    }

    /// With Touch ID required but unavailable, refuses with the control message before
    /// any password prompt.
    private func touchIDUsable() -> Bool {
        guard settings.requireTouchID else { return true }
        guard touchID.canEvaluateBiometrics() else {
            if case .awaitingPassword = phase {
                phase = .idle
            }
            errorMessage = TouchIDGate.controlUnavailableMessage
            return false
        }
        return true
    }

    private func touchIDReason(_ action: Action) -> String {
        switch action {
        case .load:
            return "Read audit log on " + hostLabel
        case .verify:
            return "Verify audit chain on " + hostLabel
        }
    }

    /// Runs `action` after Touch ID when required. Loads from Login Keychain only after Touch ID
    /// succeeds. Cancel/failure: nothing starts and the password stays cached.
    private func runGated(_ action: Action) {
        guard settings.requireTouchID else {
            perform(action)
            return
        }
        let reason = touchIDReason(action)
        cancelGate()
        phase = .authorizing(action)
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
                        self.perform(action)
                    case .notFound:
                        self.phase = .idle
                        self.trustedPinOverride = nil
                        if self.touchIDUsable() {
                            self.askPassword(action)
                        }
                    case .cancelled:
                        self.phase = .idle
                        self.trustedPinOverride = nil
                        self.errorMessage = "Keychain access cancelled"
                    case .keychainLocked:
                        self.phase = .idle
                        self.trustedPinOverride = nil
                        self.errorMessage = "macOS Keychain is locked; enter the vault password"
                        if self.touchIDUsable() {
                            self.askPassword(action)
                        }
                    case .error(let status):
                        self.phase = .idle
                        self.trustedPinOverride = nil
                        self.errorMessage = "Keychain error \(status); enter the vault password"
                        if self.touchIDUsable() {
                            self.askPassword(action)
                        }
                    }
                } else {
                    self.gateTask = nil
                    self.perform(action)
                }
            case .failure(let error):
                self.gateTask = nil
                self.phase = .idle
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

    private func perform(_ action: Action) {
        var line: [UInt8] = []
        defer { KeychainStore.zeroBytes(&line) }
        let havePassword = cache.withPassword { password -> Bool in
            line = CtlInitLine.build(password: password)
            return true
        } ?? false
        guard havePassword else {
            // Cold or just expired.
            phase = .idle
            if touchIDUsable() {
                askPassword(action)
            }
            return
        }
        startRun(action, firstLine: &line)
    }

    // MARK: - Helper runs

    /// Starts one helper (terminating any previous one). `firstLine` is zeroed right after
    /// `start`.
    private func startRun(_ action: Action, firstLine: inout [UInt8]) {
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
        currentRun = Run(action: action, host: host, trusting: overridePin != nil, lineCount: lineCount)
        switch action {
        case .load:
            phase = .loading
        case .verify:
            phase = .verifying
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
            errorMessage = "cannot start pvault ctl-client: " + DisplayEscaping.visible(error.localizedDescription)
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

    /// Pin rule (as `VaultControlModel`): save the observed `"<salt>:<kdfId>"` only after
    /// `ready{session}`, and only when no pin is stored or the run used Trust & Retry.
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
            guard auth == .session else { return }
            applyPinRule()
            cache.persistWarmPasswordIfEnabled(for: run.host)
            switch run.action {
            case .load:
                runner?.send(.auditTail(run.lineCount))
            case .verify:
                runner?.send(.auditVerify)
            }

        case .auditTail(let result):
            guard run.action == .load else { return }
            tail = result
            rows = AuditRow.rows(from: result)
            // The new lines are unverified until Verify Chain runs again.
            verify = nil
            verifiedAt = nil
            finishRun()

        case .auditVerify(let result):
            guard run.action == .verify else { return }
            verify = result
            verifiedAt = now()
            finishRun()

        case .error(let info):
            handleError(info)

        case .status, .locked, .unlocked, .alreadyUnlocked, .ttlExtended,
             .secretList, .secretPut, .secretRm,
             .inboxDropped, .inboxList, .inboxAccepted, .inboxRejected:
            // Never requested by the Audit window.
            break
        }
    }

    private func handleError(_ info: CtlClientErrorInfo) {
        // Every `error` event is the helper's last; it exits 1 after it.
        guard let run = currentRun else { return }
        currentRun?.finished = true
        let host = DisplayEscaping.visible(run.host)

        switch info.code {
        case "vault_locked":
            lockedBanner = "Vault is locked on " + host

        case "auth_failed", "wrong_password_or_tampered":
            stopRunner()
            phase = .idle
            cache.wipe(.authFailed)
            errorMessage = VaultControlModel.message(for: info, hostLabel: host)
            if touchIDUsable() {
                askPassword(run.action)
            }

        case "kdf_pin_mismatch":
            // Shown even when the cache is warm; Trust & Retry re-runs the action.
            mismatchAction = run.action
            kdfMismatch = KdfMismatchInfo(
                pinned: settings.kdfPin(for: run.host) ?? "",
                observedSalt: info.salt ?? "",
                observedKdfId: info.kdfId ?? 0
            )

        default:
            errorMessage = VaultControlModel.message(for: info, hostLabel: host)
        }
    }

    /// Helper exit. Without a final event, reports the failure.
    private func handleExit(status: Int32, lastStderrLine: String?, run rid: UInt64) {
        guard rid == runID, let run = currentRun else { return }
        runner = nil
        currentRun = nil
        switch phase {
        case .loading, .verifying:
            phase = .idle
        case .idle, .awaitingPassword, .authorizing:
            break
        }

        guard !run.finished else { return }
        if let line = lastStderrLine,
           PolicyEditorModel.indicatesHostUpgrade(
               code: "daemon_unreachable",
               message: line,
               beforeReady: !run.sawReady
           )
        {
            errorMessage = "Upgrade pvault on " + DisplayEscaping.visible(run.host)
        } else {
            let detail = lastStderrLine.map { DisplayEscaping.visible($0) } ?? ("exit status " + String(status))
            errorMessage = "pvault ctl-client ended unexpectedly: " + detail
        }
    }
}

// MARK: - Window

/// Owns the Audit window (`NSApp` is an accessory app without a SwiftUI `App`).
@MainActor
final class AuditWindowController: NSWindowController, NSWindowDelegate {
    private let model: AuditViewerModel
    /// Reports the close to `AppModel.secureWindowDidClose(.audit)`.
    private let onClose: @MainActor () -> Void
    private var titleSubscription: AnyCancellable?

    nonisolated static func title(host: String) -> String {
        "pvault Audit \u{2014} " + DisplayEscaping.visible(host)
    }

    init(model: AuditViewerModel, cache: PasswordCache, onClose: @escaping @MainActor () -> Void) {
        self.model = model
        self.onClose = onClose

        let hosting = NSHostingController(rootView: AuditWindowView(model: model, cache: cache))
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 1000, height: 680),
            styleMask: [.titled, .closable, .resizable, .miniaturizable],
            backing: .buffered,
            defer: false
        )
        window.title = AuditWindowController.title(host: model.settings.sshTarget)
        window.contentViewController = hosting
        window.setContentSize(NSSize(width: 1000, height: 680))
        window.minSize = NSSize(width: 760, height: 480)
        window.isReleasedWhenClosed = false
        window.center()

        super.init(window: window)
        window.delegate = self

        // `@Published` emits in `willSet`: use the emitted value, not `settings.sshTarget`.
        titleSubscription = model.settings.$sshTarget
            .removeDuplicates()
            .sink { [weak window] target in
                window?.title = AuditWindowController.title(host: target)
            }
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

    func windowWillClose(_ notification: Notification) {
        // Stop this window's helper or pending Touch ID prompt and clear its entries, then
        // let `AppModel` decide whether the shared cache is wiped (only when no secure
        // window stays open).
        model.windowClosed()
        onClose()
    }
}
