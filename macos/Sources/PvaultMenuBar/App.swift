import AppKit
import Combine
import Darwin
import Foundation
import SwiftUI

enum KeyState: Equatable {
    case loading
    case ready(ppk: String, fingerprint: String)
    case keychainLocked
    case keyError(OSStatus)
    case helperError(String)
}

/// A window that may read the cached vault password. The cache is wiped with
/// `.windowClosed` only when the last open one closes.
enum SecureWindowKind: Hashable, Sendable {
    case rules
    case audit
    case secrets
}

enum PopoverTab: Hashable {
    case approvals
    case onboarding
    case settings
}

@MainActor
final class AppModel: ObservableObject {
    let settings: AppSettings
    let keychain: KeychainStore
    let engine: EngineController
    let notifications: NotificationManager
    /// Shared vault password cache (RAM + optional Touch ID-gated Login Keychain copy)
    /// used by Rules, popover Unlock / +TTL and Audit.
    let passwordCache: PasswordCache

    /// Rules window state; created on first use.
    private var hasInstantiatedPolicyEditor = false
    lazy var policyEditor: PolicyEditorModel = {
        hasInstantiatedPolicyEditor = true
        return PolicyEditorModel(
            settings: settings,
            cache: passwordCache,
            runnerFactory: { PolicyClientRunner() },
            checker: PolicyCheckRunner(),
            touchID: SystemTouchID(unavailableMessage: TouchIDGate.rulesUnavailableMessage),
            pendingCount: { [weak self] in self?.engine.pending.count ?? 0 },
            now: Date.init
        )
    }()

    /// Popover Vault strip state (status, Unlock, +TTL, Lock); created on first use.
    lazy var vaultControl: VaultControlModel = makeVaultControl()

    /// Audit window state; created on first use.
    lazy var auditViewer: AuditViewerModel = AuditViewerModel(
        settings: settings,
        cache: passwordCache,
        runnerFactory: { CtlClientRunner() },
        touchID: SystemTouchID(unavailableMessage: TouchIDGate.controlUnavailableMessage),
        onRequestUnlock: { [weak self] in
            self?.vaultControl.requestUnlock(ttlSecs: VaultControlModel.defaultUnlockTTL)
        },
        now: Date.init
    )

    /// Write-only Secrets window state; created on first use.
    private var hasInstantiatedSecretsManager = false
    lazy var secretsManager: SecretsModel = {
        hasInstantiatedSecretsManager = true
        return SecretsModel(
            settings: settings,
            cache: passwordCache,
            runnerFactory: { CtlClientRunner() },
            touchID: SystemTouchID(unavailableMessage: TouchIDGate.controlUnavailableMessage),
            vaultIsLocked: { [weak self] in
                self?.vaultControl.displayedLocked == true
            },
            onRequestUnlock: { [weak self] in
                self?.vaultControl.requestUnlock(ttlSecs: VaultControlModel.defaultUnlockTTL)
            },
            onSecretsChanged: { [weak self] names, truncated, isComplete, host in
                guard let self, self.hasInstantiatedPolicyEditor else { return }
                self.policyEditor.syncSecrets(
                    names,
                    truncated: truncated,
                    isCompleteSnapshot: isComplete,
                    forHost: host
                )
            },
            pasteboardWriter: pasteboardWriter,
            now: Date.init
        )
    }()

    @Published var keyState: KeyState = .loading
    @Published var activeTab: PopoverTab = .approvals
    @Published var focusedApprovalId: String?
    @Published var touchIDErrorByApprovalId: [String: String] = [:]
    @Published var copiedBanner: String?
    @Published var copiedBannerIsError: Bool = false
    @Published var notificationStatus: String = "Checking\u{2026}"
    /// Open Rules / Audit windows, tracked explicitly (never derived from
    /// `window.isVisible`, which is `false` for a miniaturized window).
    @Published private(set) var openSecureWindows: Set<SecureWindowKind> = []

    var onOpenPopover: (() -> Void)?
    var onStatusAppearanceChanged: (() -> Void)?

    private var cancellables: Set<AnyCancellable> = []
    private let pasteboardWriter: @MainActor (String) -> Bool
    private var keyLoadTask: Task<Void, Never>?
    private var copiedClearTask: Task<Void, Never>?
    private var policyEditorWindowController: PolicyEditorWindowController?
    private var vaultPanelController: VaultPasswordPanelController?
    private var auditWindowController: AuditWindowController?
    private var secretsWindowController: SecretsWindowController?

    convenience init() {
        self.init(
            settings: AppSettings(),
            keychain: KeychainStore(),
            engine: EngineController(),
            notifications: NotificationManager(),
            passwordCache: PasswordCache(vaultPasswordStore: KeychainVaultPasswordStore())
        )
    }

    init(
        settings: AppSettings,
        keychain: KeychainStore,
        engine: EngineController,
        notifications: NotificationManager,
        passwordCache: PasswordCache,
        pasteboardWriter: @escaping @MainActor (String) -> Bool = AppModel.defaultPasteboardWriter
    ) {
        self.settings = settings
        self.keychain = keychain
        self.engine = engine
        self.notifications = notifications
        self.passwordCache = passwordCache
        self.pasteboardWriter = pasteboardWriter

        passwordCache.bind(settings: settings)
        wireCallbacks()
        wireObservers()
    }

    private static func defaultPasteboardWriter(_ text: String) -> Bool {
        let pb = NSPasteboard.general
        pb.clearContents()
        return pb.setString(text, forType: .string)
    }

    // MARK: - Secure windows

    func secureWindowDidOpen(_ kind: SecureWindowKind) {
        openSecureWindows.insert(kind)
    }

    /// Removes `kind`; wipes the cached password only when no secure window stays open.
    func secureWindowDidClose(_ kind: SecureWindowKind) {
        openSecureWindows.remove(kind)
        if openSecureWindows.isEmpty {
            passwordCache.wipe(.windowClosed)
        }
    }

    // MARK: - Vault control

    private func makeVaultControl() -> VaultControlModel {
        let model = VaultControlModel(
            settings: settings,
            cache: passwordCache,
            runnerFactory: { CtlClientRunner() },
            touchID: SystemTouchID(unavailableMessage: TouchIDGate.controlUnavailableMessage),
            confirmer: AlertVaultConfirmer(),
            engineStatus: { [weak self] in
                guard let self else { return nil }
                return EngineVaultStatus.from(state: self.engine.state, status: self.engine.status)
            },
            canControl: { [weak self] in
                self?.canOpenPolicyEditor ?? false
            },
            pendingCount: { [weak self] in
                self?.engine.pending.count ?? 0
            },
            now: Date.init
        )
        model.onOpenPopover = { [weak self] in
            self?.onOpenPopover?()
        }
        vaultPanelController = VaultPasswordPanelController(model: model)
        return model
    }

    /// The popover was shown: refresh the vault status (at most every 10 s).
    func popoverDidOpen() {
        vaultControl.popoverOpened()
    }

    // MARK: - Rules window

    /// The Rules window needs a usable SSH target and remote binary, not an approver key.
    var canOpenPolicyEditor: Bool {
        Validation.isValidSSHTarget(settings.sshTarget) && Validation.isValidRemoteBin(settings.remoteBin)
    }

    /// Shows the Rules window. With `promote` ("Edit Rule…" on an approval card), the
    /// window selects the approval's tool and shows the promote sheet once the policy is
    /// loaded. Nothing is signed and the approval is not resolved by this.
    func openPolicyEditor(promote: PromoteRequest?) {
        guard canOpenPolicyEditor else { return }
        let controller: PolicyEditorWindowController
        if let existing = policyEditorWindowController {
            controller = existing
        } else {
            controller = makePolicyEditorWindowController()
            policyEditorWindowController = controller
        }
        secureWindowDidOpen(.rules)
        controller.show()
        if let promote {
            policyEditor.beginPromote(promote)
        }
        // Opening a locked window asks for the password right away (or refuses when
        // Touch ID is required but unavailable).
        if policyEditor.state == .locked, !policyEditor.needsPassword, policyEditor.kdfMismatch == nil {
            policyEditor.requestLoad()
        }
    }

    /// The Rules controller, wired to the secure-window rule (internal for tests).
    func makePolicyEditorWindowController() -> PolicyEditorWindowController {
        PolicyEditorWindowController(
            model: policyEditor,
            isOnlySecureWindow: { [weak self] in
                self?.isRulesOnlySecureWindow ?? true
            },
            onClose: { [weak self] in
                self?.secureWindowDidClose(.rules)
            }
        )
    }

    /// Closing Rules wipes the cache (and its discard alert says so) unless another secure
    /// window (Audit or Secrets) is open.
    var isRulesOnlySecureWindow: Bool {
        openSecureWindows.subtracting([.rules]).isEmpty
    }

    // MARK: - Audit window

    /// Shows the Audit window. A warm cache loads at once (after Touch ID when required);
    /// a cold one asks for the password in a sheet.
    func openAudit() {
        guard canOpenPolicyEditor else { return }
        let controller: AuditWindowController
        if let existing = auditWindowController {
            controller = existing
        } else {
            controller = makeAuditWindowController()
            auditWindowController = controller
        }
        secureWindowDidOpen(.audit)
        controller.show()
        auditViewer.windowOpened()
    }

    /// The Audit controller, wired to the secure-window rule (internal for tests).
    func makeAuditWindowController() -> AuditWindowController {
        AuditWindowController(
            model: auditViewer,
            cache: passwordCache,
            onClose: { [weak self] in
                self?.secureWindowDidClose(.audit)
            }
        )
    }

    // MARK: - Secrets window

    /// Shows the write-only Secrets Manager window.
    func openSecrets() {
        guard canOpenPolicyEditor else { return }
        let controller: SecretsWindowController
        if let existing = secretsWindowController {
            controller = existing
        } else {
            controller = makeSecretsWindowController()
            secretsWindowController = controller
        }
        secureWindowDidOpen(.secrets)
        controller.show()
        secretsManager.windowOpened()
    }

    /// The Secrets controller, wired to the secure-window rule (internal for tests).
    func makeSecretsWindowController() -> SecretsWindowController {
        SecretsWindowController(
            model: secretsManager,
            cache: passwordCache,
            onClose: { [weak self] in
                self?.secureWindowDidClose(.secrets)
            }
        )
    }

    /// Shutdown helper called from `applicationWillTerminate` without forcing lazy creation.
    func shutdownSecretsIfLoaded() {
        if hasInstantiatedSecretsManager {
            secretsManager.shutdown()
        }
    }

    private func wireCallbacks() {
        engine.onRequested = { [weak self] view in
            guard let self else { return }
            let notifyOnly = self.engine.approver?.notifyOnly ?? false
            self.notifications.post(view: view, notifyOnly: notifyOnly)
        }
        engine.onResolved = { [weak self] id in
            guard let self else { return }
            self.notifications.remove(ids: [id])
            self.touchIDErrorByApprovalId.removeValue(forKey: id)
            if self.focusedApprovalId == id {
                self.focusedApprovalId = nil
            }
        }
        engine.onSnapshot = { [weak self] ids in
            guard let self else { return }
            self.notifications.reconcile(snapshotIds: ids)
            self.touchIDErrorByApprovalId = self.touchIDErrorByApprovalId.filter { ids.contains($0.key) }
        }
        engine.onRestartRequested = { [weak self] in
            self?.loadKeyAndStartEngine(userInteractionAllowed: false, openOnboardingIfNew: false)
        }

        notifications.livePendingIds = { [weak self] in
            guard let self else { return Set() }
            return Set(self.engine.pending.keys)
        }
        notifications.onDiagnostic = { [weak self] msg in
            Task { @MainActor [weak self] in
                self?.engine.appendDiagnostic(msg)
            }
        }
        notifications.onStatusChanged = { [weak self] status in
            Task { @MainActor [weak self] in
                self?.notificationStatus = status
            }
        }
        notifications.onReview = { [weak self] id in
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.focusedApprovalId = id
                self.activeTab = .approvals
                NSApp.activate(ignoringOtherApps: true)
                self.onOpenPopover?()
            }
        }
        notifications.onDeny = { [weak self] id in
            Task { @MainActor [weak self] in
                guard let self else { return }
                if !self.engine.isReady {
                    // Re-surface popover with error if the engine wasn't ready when banner Deny fired.
                    self.deny(id: id)
                    self.activeTab = .approvals
                    self.onOpenPopover?()
                } else {
                    self.deny(id: id)
                }
            }
        }
    }

    private func wireObservers() {
        settings.engineConfigChanged
            .debounce(for: .milliseconds(400), scheduler: RunLoop.main)
            .sink { [weak self] in
                guard let self else { return }
                self.engine.resetBackoff()
                if self.settings.isEngineConfigValid {
                    self.loadKeyAndStartEngine(userInteractionAllowed: false, openOnboardingIfNew: false)
                } else {
                    self.engine.stop()
                    self.engine.clearPending()
                }
                self.onStatusAppearanceChanged?()
            }
            .store(in: &cancellables)

        // @Published emits in willSet, and the status icon reads the model, so it
        // must run after the new value is stored.
        engine.$state
            .receive(on: DispatchQueue.main)
            .sink { [weak self] _ in self?.onStatusAppearanceChanged?() }
            .store(in: &cancellables)

        engine.$pending
            .receive(on: DispatchQueue.main)
            .sink { [weak self] _ in self?.onStatusAppearanceChanged?() }
            .store(in: &cancellables)

        $keyState
            .receive(on: DispatchQueue.main)
            .sink { [weak self] _ in self?.onStatusAppearanceChanged?() }
            .store(in: &cancellables)
    }

    func startup() {
        ValidationRulesStore.shared.refreshFromBundledHelper()
        notifications.requestPermission()
        notifications.refreshStatus()
        loadKeyAndStartEngine(userInteractionAllowed: false, openOnboardingIfNew: true)
    }

    func requestNotificationPermission() {
        NSApp.activate(ignoringOtherApps: true)
        notifications.requestPermission()
    }

    func sendTestNotification() {
        notifications.postTestNotification()
    }

    func openSystemNotificationSettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.Notifications-Settings.extension") {
            NSWorkspace.shared.open(url)
        }
    }

    func retryKeyLoad() {
        engine.resetBackoff()
        loadKeyAndStartEngine(userInteractionAllowed: true, openOnboardingIfNew: true)
    }

    func handleScreenUnlockedOrWake() {
        if keyState == .keychainLocked {
            loadKeyAndStartEngine(userInteractionAllowed: false, openOnboardingIfNew: true)
        }
    }

    func loadKeyAndStartEngine(userInteractionAllowed: Bool, openOnboardingIfNew: Bool) {
        keyLoadTask?.cancel()
        keyLoadTask = Task { @MainActor [weak self] in
            guard let self else { return }
            let outcome = await self.keychain.loadOrCreateOutcome(
                userInteractionAllowed: userInteractionAllowed
            )
            guard !Task.isCancelled else { return }

            switch outcome.value {
            case .seed(let seedBuffer):
                defer { seedBuffer.wipe() }
                let derived = await Self.derivePublicKey(from: seedBuffer)
                guard !Task.isCancelled else { return }
                switch derived {
                case .success(let (ppk, fingerprint)):
                    self.keyState = .ready(ppk: ppk, fingerprint: fingerprint)
                    if outcome.created && openOnboardingIfNew {
                        self.activeTab = .onboarding
                        self.onOpenPopover?()
                    }
                    if self.settings.isEngineConfigValid {
                        self.engine.start(seedBuffer: seedBuffer, settings: self.settings)
                    } else {
                        self.engine.stop()
                    }
                case .failure(let err):
                    self.engine.stop()
                    self.keyState = .helperError(err.message)
                }

            case .keychainLocked:
                self.engine.stop()
                self.keyState = .keychainLocked

            case .keyError(let status):
                self.engine.stop()
                self.keyState = .keyError(status)
            }
        }
    }

    func resetKey() {
        engine.stop()
        engine.clearPending()
        engine.resetBackoff()
        keyLoadTask?.cancel()
        keyLoadTask = Task { @MainActor [weak self] in
            guard let self else { return }
            let status = await self.keychain.reset()
            guard status == errSecSuccess || status == errSecItemNotFound else {
                self.keyState = .keyError(status)
                return
            }
            self.loadKeyAndStartEngine(userInteractionAllowed: true, openOnboardingIfNew: true)
        }
    }

    func approve(view: ApprovalView) {
        guard engine.isReady else { return }
        guard !view.isDaemonTruncated else { return }
        guard !(engine.approver?.notifyOnly ?? false) else { return }
        guard !engine.inFlightIds.contains(view.id) else { return }
        touchIDErrorByApprovalId.removeValue(forKey: view.id)

        if settings.requireTouchID {
            engine.markInFlight(view.id)
            Task { @MainActor [weak self] in
                guard let self else { return }
                let outcome = await TouchIDGate.authorize(tool: view.tool, id: view.id)
                switch outcome {
                case .success:
                    self.engine.send(.approve(id: view.id))
                case .failure(let err):
                    self.engine.clearInFlight(view.id)
                    self.touchIDErrorByApprovalId[view.id] = err.userMessage
                }
            }
        } else {
            engine.send(.approve(id: view.id))
        }
    }

    func deny(id: String) {
        guard !(engine.approver?.notifyOnly ?? false) else { return }
        touchIDErrorByApprovalId.removeValue(forKey: id)
        engine.send(.deny(id: id))
    }

    @discardableResult
    func copyToPasteboard(_ text: String, label: String) -> Bool {
        let ok = pasteboardWriter(text)
        copiedBannerIsError = !ok
        copiedBanner = ok ? label : "Could not copy to clipboard"
        copiedClearTask?.cancel()
        copiedClearTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 2_000_000_000)
            guard !Task.isCancelled else { return }
            self?.copiedBanner = nil
            self?.copiedBannerIsError = false
        }
        return ok
    }

    var currentPublicKeyPPK: String? {
        if case .ready(let ppk, _) = keyState {
            return ppk
        }
        return nil
    }

    var currentFingerprint: String? {
        if case .ready(_, let fp) = keyState {
            return fp
        }
        return nil
    }

    // MARK: - pubkey-from-seed helper

    private struct HelperError: Error {
        let message: String
    }

    private static func derivePublicKey(from seedBuffer: SeedBuffer) async -> Result<(String, String), HelperError> {
        let exeURL = EngineController.pvaultExecutableURL
        // The helper blocks on pipes and DispatchGroup.wait(), so run it on a GCD queue
        // instead of a Swift concurrency cooperative thread.
        return await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                continuation.resume(returning: runPubkeyHelper(exeURL: exeURL, seedBuffer: seedBuffer))
            }
        }
    }

    private nonisolated static func runPubkeyHelper(
        exeURL: URL,
        seedBuffer: SeedBuffer
    ) -> Result<(String, String), HelperError> {
        guard FileManager.default.isExecutableFile(atPath: exeURL.path) else {
            return .failure(HelperError(message: "Missing pvault binary at \(exeURL.path)"))
        }

        let proc = Process()
        proc.executableURL = exeURL
        proc.arguments = ["approver", "pubkey-from-seed"]

        let stdinPipe = Pipe()
        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()
        proc.standardInput = stdinPipe
        proc.standardOutput = stdoutPipe
        proc.standardError = stderrPipe

        do {
            try proc.run()
        } catch {
            return .failure(HelperError(message: "Failed to run pvault: \(error.localizedDescription)"))
        }

        try? stdinPipe.fileHandleForReading.close()
        try? stdoutPipe.fileHandleForWriting.close()
        try? stderrPipe.fileHandleForWriting.close()

        let writeHandle = stdinPipe.fileHandleForWriting
        _ = fcntl(writeHandle.fileDescriptor, F_SETNOSIGPIPE, 1)

        var hexLine = seedBuffer.withUnsafeBytes { EngineController.hexEncode($0) }
        hexLine.append(0x0A)
        defer { KeychainStore.zeroBytes(&hexLine) }

        do {
            try writeHandle.write(contentsOf: hexLine)
            try writeHandle.close()
        } catch {
            proc.terminate()
            return .failure(HelperError(message: "Failed to pass seed to pvault: \(error.localizedDescription)"))
        }

        // Read stdout and stderr concurrently to prevent pipe buffer deadlocks.
        final class DataBox: @unchecked Sendable {
            var data = Data()
        }
        let errBox = DataBox()
        let group = DispatchGroup()
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            errBox.data = stderrPipe.fileHandleForReading.readDataToEndOfFile()
            try? stderrPipe.fileHandleForReading.close()
            group.leave()
        }

        let outData = stdoutPipe.fileHandleForReading.readDataToEndOfFile()
        try? stdoutPipe.fileHandleForReading.close()
        group.wait()
        proc.waitUntilExit()

        let outStr = String(decoding: outData, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        let errStr = String(decoding: errBox.data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)

        guard proc.terminationStatus == 0 else {
            let detail = errStr.isEmpty ? "exit \(proc.terminationStatus)" : errStr
            return .failure(HelperError(message: "pubkey-from-seed failed: \(detail)"))
        }

        var fingerprint = ""
        for line in errStr.split(separator: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("fingerprint:") {
                fingerprint = trimmed
                    .dropFirst("fingerprint:".count)
                    .trimmingCharacters(in: .whitespaces)
                break
            }
        }

        guard !outStr.isEmpty else {
            return .failure(HelperError(message: "pubkey-from-seed produced empty output"))
        }
        return .success((outStr, fingerprint))
    }
}

@main
@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    private static let reopenNotificationName = NSNotification.Name("com.pentimento.pvault-mac.reopen")

    private var statusItem: NSStatusItem?
    private let popover = NSPopover()
    private var model: AppModel?
    private var screenUnlockObserver: NSObjectProtocol?
    private var wakeObserver: NSObjectProtocol?
    private var reopenObserver: NSObjectProtocol?
    private var modalDepth = 0
    private var modalRestoreGeneration: UInt64 = 0
    private var restorePopoverAfterModal = false
    private weak var restoreWindowAfterModal: NSWindow?

    nonisolated static func main() {
        // Ignore SIGPIPE so writes to an exited helper's stdin pipe surface as errors
        // instead of terminating the menu bar app.
        signal(SIGPIPE, SIG_IGN)
        MainActor.assumeIsolated {
            let app = NSApplication.shared
            let delegate = AppDelegate()
            app.delegate = delegate
            withExtendedLifetime(delegate) {
                app.run()
            }
        }
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        if let bundleId = Bundle.main.bundleIdentifier {
            let currentPid = ProcessInfo.processInfo.processIdentifier
            let existing = NSRunningApplication.runningApplications(withBundleIdentifier: bundleId)
                .filter { $0.processIdentifier != currentPid && !$0.isTerminated }
            if !existing.isEmpty {
                DistributedNotificationCenter.default().postNotificationName(
                    Self.reopenNotificationName,
                    object: nil,
                    userInfo: nil,
                    deliverImmediately: true
                )
                existing.first?.activate(options: [.activateIgnoringOtherApps])
                NSApp.terminate(nil)
                return
            }
        }

        NSApp.setActivationPolicy(.accessory)
        installMainMenu()

        let model = AppModel()
        self.model = model

        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let button = item.button {
            button.action = #selector(togglePopover(_:))
            button.target = self
        }
        statusItem = item

        popover.behavior = .transient
        popover.contentSize = NSSize(width: 460, height: 620)
        popover.contentViewController = NSHostingController(rootView: PopoverView(model: model))

        model.onOpenPopover = { [weak self] in
            self?.showPopover()
        }
        model.onStatusAppearanceChanged = { [weak self] in
            self?.updateStatusIcon()
        }
        TouchIDGate.onModalBegin = { [weak self] in
            self?.beginModalPresentation()
        }
        TouchIDGate.onModalEnd = { [weak self] in
            self?.endModalPresentation()
        }

        screenUnlockObserver = DistributedNotificationCenter.default().addObserver(
            forName: NSNotification.Name("com.apple.screenIsUnlocked"),
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.model?.handleScreenUnlockedOrWake()
            }
        }

        wakeObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didWakeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.model?.handleScreenUnlockedOrWake()
            }
        }

        reopenObserver = DistributedNotificationCenter.default().addObserver(
            forName: Self.reopenNotificationName,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.showPopover()
            }
        }

        updateStatusIcon()
        model.startup()
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showPopover()
        return true
    }

    func applicationWillTerminate(_ notification: Notification) {
        // Wipe the rules password, stop its helper and drop drafts without asking.
        model?.policyEditor.shutdown()
        // Stop any vault-control helper and close its panel.
        model?.vaultControl.shutdown()
        // Stop any audit helper and close its sheets.
        model?.auditViewer.shutdown()
        // Stop any secrets helper and clear in-memory form buffers.
        model?.shutdownSecretsIfLoaded()
        model?.engine.stop()
        TouchIDGate.onModalBegin = nil
        TouchIDGate.onModalEnd = nil
        if let screenUnlockObserver {
            DistributedNotificationCenter.default().removeObserver(screenUnlockObserver)
        }
        if let wakeObserver {
            NSWorkspace.shared.notificationCenter.removeObserver(wakeObserver)
        }
        if let reopenObserver {
            DistributedNotificationCenter.default().removeObserver(reopenObserver)
        }
    }

    /// A minimal main menu: the accessory app has no visible menu bar, but its key
    /// equivalents give the Rules window ⌘Q, ⌘W and the standard Edit shortcuts
    /// (paste into the password field and every text field). Edit items target the
    /// first responder (`nil` target).
    private func installMainMenu() {
        let mainMenu = NSMenu()

        let appMenuItem = NSMenuItem()
        let appMenu = NSMenu(title: "PvaultMenuBar")
        _ = appMenu.addItem(
            withTitle: "Quit PvaultMenuBar",
            action: #selector(NSApplication.terminate(_:)),
            keyEquivalent: "q"
        )
        appMenuItem.submenu = appMenu
        mainMenu.addItem(appMenuItem)

        let fileMenuItem = NSMenuItem()
        let fileMenu = NSMenu(title: "File")
        _ = fileMenu.addItem(
            withTitle: "Close",
            action: #selector(NSWindow.performClose(_:)),
            keyEquivalent: "w"
        )
        fileMenuItem.submenu = fileMenu
        mainMenu.addItem(fileMenuItem)

        let editMenuItem = NSMenuItem()
        let editMenu = NSMenu(title: "Edit")
        _ = editMenu.addItem(withTitle: "Undo", action: Selector(("undo:")), keyEquivalent: "z")
        let redo = editMenu.addItem(withTitle: "Redo", action: Selector(("redo:")), keyEquivalent: "z")
        redo.keyEquivalentModifierMask = [.command, .shift]
        editMenu.addItem(NSMenuItem.separator())
        _ = editMenu.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        _ = editMenu.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        _ = editMenu.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        _ = editMenu.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editMenuItem.submenu = editMenu
        mainMenu.addItem(editMenuItem)

        NSApp.mainMenu = mainMenu
    }

    @objc private func togglePopover(_ sender: Any?) {
        modalRestoreGeneration &+= 1
        if popover.isShown {
            popover.performClose(sender)
        } else {
            showPopover()
        }
    }

    private func showPopover(refresh: Bool = true) {
        guard let button = statusItem?.button else { return }
        model?.notifications.refreshStatus()
        if !popover.isShown {
            popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
        }
        NSApp.activate(ignoringOtherApps: true)
        if refresh {
            model?.popoverDidOpen()
        }
    }

    private func activeStandaloneWindow(excluding popoverWindow: NSWindow?) -> NSWindow? {
        if let keyWin = NSApp.keyWindow, keyWin !== popoverWindow, keyWin.isVisible {
            return keyWin
        }
        if let mainWin = NSApp.mainWindow, mainWin !== popoverWindow, mainWin.isVisible {
            return mainWin
        }
        return nil
    }

    private func beginModalPresentation() {
        modalDepth += 1
        modalRestoreGeneration &+= 1
        guard modalDepth == 1 else { return }

        let popoverWindow = popover.contentViewController?.view.window
        if let standalone = activeStandaloneWindow(excluding: popoverWindow) {
            restoreWindowAfterModal = standalone
            restorePopoverAfterModal = false
        } else {
            restoreWindowAfterModal = nil
            restorePopoverAfterModal = popover.isShown
        }

        if restorePopoverAfterModal {
            popover.behavior = .applicationDefined
        }
    }

    private func endModalPresentation() {
        guard modalDepth > 0 else { return }
        modalDepth -= 1
        guard modalDepth == 0 else { return }

        let shouldRestorePopover = restorePopoverAfterModal
        let windowToRestore = restoreWindowAfterModal
        restorePopoverAfterModal = false
        restoreWindowAfterModal = nil

        let gen = modalRestoreGeneration
        restoreFocus(popover: shouldRestorePopover, window: windowToRestore)

        // LocalAuthentication / CoreServicesUIAgent can hand focus back to the previous
        // regular app ~50-100 ms after `evaluatePolicy` returns. Re-assert focus and only
        // then restore `.transient` so the popover does not immediately dismiss.
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) { [weak self] in
            guard let self, self.modalDepth == 0 else { return }
            if self.modalRestoreGeneration == gen {
                self.restoreFocus(popover: shouldRestorePopover, window: windowToRestore)
            }
            self.popover.behavior = .transient
        }
    }

    private func restoreFocus(popover shouldRestorePopover: Bool, window windowToRestore: NSWindow?) {
        if shouldRestorePopover {
            if !popover.isShown {
                showPopover(refresh: false)
            } else {
                NSApp.activate(ignoringOtherApps: true)
                popover.contentViewController?.view.window?.makeKeyAndOrderFront(nil)
            }
        } else if let win = windowToRestore, win.isVisible {
            NSApp.activate(ignoringOtherApps: true)
            win.sheetParent?.makeKeyAndOrderFront(nil)
            win.makeKeyAndOrderFront(nil)
        }
    }

    private func updateStatusIcon() {
        guard let button = statusItem?.button, let model else { return }

        let symbolName: String
        let tint: NSColor
        let title: String
        let accessibility: String

        let isReady: Bool
        if case .ready = model.keyState,
           model.settings.isEngineConfigValid,
           case .ready = model.engine.state
        {
            isReady = true
        } else {
            isReady = false
        }

        if isReady {
            let pendingCount = model.engine.pending.count
            if pendingCount > 0 {
                symbolName = "exclamationmark.shield.fill"
                tint = .systemOrange
                title = " \(pendingCount)"
                accessibility = "pvault \(pendingCount) pending approvals"
            } else {
                symbolName = "checkmark.shield"
                tint = .systemGreen
                title = ""
                accessibility = "pvault ready"
            }
        } else {
            symbolName = "lock.shield"
            tint = .systemGray
            title = ""
            accessibility = "pvault not ready"
        }

        let config = NSImage.SymbolConfiguration(paletteColors: [tint])
        let img = NSImage(systemSymbolName: symbolName, accessibilityDescription: accessibility)?
            .withSymbolConfiguration(config)
        img?.isTemplate = false
        button.image = img
        button.imagePosition = title.isEmpty ? .imageOnly : .imageLeading
        button.title = title
    }
}
