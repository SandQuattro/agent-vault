import AppKit
import Combine
import Foundation
import SwiftUI

/// The host's vault public key (`vault.pub`) fingerprint differs from the pinned value.
struct EkMismatchInfo: Equatable, Sendable {
    let pinned: String
    let observed: String
}

/// Phase of the write-only Secrets window.
enum SecretsPhase: Equatable, Sendable {
    case idle
    case authorizing
    case awaitingPassword
    case loading
    case saving
    case deleting
    case dropping
    case updatingInbox

    var isBusy: Bool {
        switch self {
        case .idle, .awaitingPassword:
            return false
        case .authorizing, .loading, .saving, .deleting, .dropping, .updatingInbox:
            return true
        }
    }
}

/// Post-action feedback banner (optionally carrying a 1-click `Copy secret:<name>` action).
struct SecretsBanner: Equatable, Sendable {
    let text: String
    let copySecretName: String?
    let isWarning: Bool
}

/// Result of intercepting a paste in the single-line secret field before AppKit strips newlines.
enum SmartPasteResult: Equatable, Sendable {
    case singleLine(String)
    case switchToMultiline(String)
}

/// Pure form-validation and paste-normalization helpers for the Secrets window.
enum SecretFormChecks {
    /// Strips trailing `\r` / `\n` if the pasted payload has no internal newlines; otherwise
    /// preserves the full text and signals a switch to multiline mode.
    static func handleSmartPaste(_ raw: String) -> SmartPasteResult {
        var scalars = raw.unicodeScalars
        while let last = scalars.last, last == "\n" || last == "\r" {
            scalars.removeLast()
        }
        if scalars.contains("\n") || scalars.contains("\r") {
            return .switchToMultiline(raw)
        }
        return .singleLine(String(scalars))
    }

    /// True when the value has leading or trailing whitespace (space, tab, or newline).
    static func hasSurroundingWhitespace(_ value: String) -> Bool {
        guard let first = value.first, let last = value.last else { return false }
        return first.isWhitespace || last.isWhitespace
    }

    static func trimSurroundingWhitespace(_ value: String) -> String {
        value.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    static func nameError(_ name: String, rules: CanonicalValidationRules) -> String? {
        guard !name.isEmpty else { return nil }
        return PolicyFormChecks.isValidSecretName(name, rules: rules) ? nil : PolicyFormChecks.secretNameRule
    }

    /// Validates byte length and NUL absence (matching `vault/src/vault/store.rs:205`).
    static func valueError(_ value: String, rules: CanonicalValidationRules) -> String? {
        guard !value.isEmpty else { return nil }
        let bytes = value.utf8
        if bytes.contains(0) {
            return "Secret value must not contain NUL bytes"
        }
        if bytes.count < rules.secretValueMinLen {
            return "Secret value must be at least \(rules.secretValueMinLen) bytes"
        }
        if bytes.count > rules.secretValueMaxLen {
            return "Secret value exceeds \(rules.secretValueMaxLen) bytes"
        }
        return nil
    }
}

/// State and `ctl-client` orchestration for the macOS Write-Only Secrets Manager window.
///
/// Security invariants:
/// - Never fetches or displays stored secret values (write-only protocol & UI).
/// - Saves `HostVaultPubPin` ONLY from an authenticated `secret_list` reply, independently of
///   KDF pins.
/// - Unlocked Save / Rotate runs `init → secret_list` and waits for `secret_list` to verify
///   the live EK before calling `sendSecretLine` with `secret_put`.
/// - Locked Sealed Inbox drops run plain `init` with mandatory `--ek-pin` and require Touch ID
///   when `settings.requireTouchID` is enabled.
/// - Clears form secret state on close, host change, lock, sleep, screen lock, shutdown, and
///   cache wipes — even when `PasswordCache` is cold.
@MainActor
final class SecretsModel: ObservableObject {
    static let deleteDisarmNanos: UInt64 = 3_500_000_000

    @Published private(set) var phase: SecretsPhase = .idle
    @Published private(set) var secrets: [CtlSecretMeta] = []
    @Published private(set) var secretsTruncated: Bool = false
    @Published private(set) var hasLoadedList: Bool = false
    @Published private(set) var inboxItems: [CtlInboxEntryView] = []
    @Published private(set) var inboxTruncated: Bool = false
    @Published private(set) var inboxVaultGeneration: UInt64?
    @Published var lockedBanner: String?
    @Published var errorMessage: String?
    @Published var noticeBanner: SecretsBanner?
    @Published var missingDropNotice: String?
    @Published var secretExistsCollision: Bool = false
    @Published var needsPassword: Bool = false
    @Published var passwordWarning: String?
    @Published var kdfMismatch: KdfMismatchInfo?
    @Published var ekMismatch: EkMismatchInfo?

    // Form state (owned by model so cold-cache lifecycle cleanup always wipes it).
    @Published var secretName: String = "" {
        didSet {
            if oldValue != secretName {
                secretExistsCollision = false
                if !secrets.contains(where: { $0.name == secretName }) {
                    explicitRotateMode = false
                }
            }
        }
    }
    @Published var secretValue: String = ""
    @Published var isMultiline: Bool = false
    @Published var isValueRevealed: Bool = false
    @Published var explicitRotateMode: Bool = false
    @Published var filterText: String = ""
    @Published private(set) var armedDeleteName: String?
    @Published var pendingInboxConfirmation: CtlInboxEntryView?
    @Published private(set) var copiedSecretName: String?

    let settings: AppSettings
    let cache: PasswordCache

    private let runnerFactory: @MainActor () -> CtlClientRunning
    private let touchID: TouchIDAuthorizing
    private let vaultIsLocked: @MainActor () -> Bool
    private let onRequestUnlock: @MainActor () -> Void
    private let onSecretsChanged: @MainActor ([String], Bool, Bool, String) -> Void
    private let pasteboardWriter: @MainActor (String) -> Bool
    private let now: () -> Date

    private enum PendingAction {
        case refresh
        case put(name: String, mode: CtlSecretPutMode)
        case remove(name: String)
        case inboxAccept(entry: CtlInboxAcceptEntry, overwrite: Bool, expectedGen: UInt64)
        case inboxReject(id: String)
        case inboxDrop(name: String, pin: HostVaultPubPin)

        var phase: SecretsPhase {
            switch self {
            case .refresh: return .loading
            case .put: return .saving
            case .remove: return .deleting
            case .inboxDrop: return .dropping
            case .inboxAccept, .inboxReject: return .updatingInbox
            }
        }

        var requiresPassword: Bool {
            switch self {
            case .inboxDrop: return false
            default: return true
            }
        }

        var touchIDReason: String {
            switch self {
            case .refresh:
                return "Load vault secrets"
            case .put(let name, let mode):
                let verb = mode == .create ? "Save" : "Rotate"
                return "\(verb) secret \(DisplayEscaping.visible(name))"
            case .remove(let name):
                return "Delete secret \(DisplayEscaping.visible(name))"
            case .inboxAccept:
                return "Accept pending Sealed Inbox secret"
            case .inboxReject:
                return "Reject pending Sealed Inbox secret"
            case .inboxDrop(let name, _):
                return "Drop secret \(DisplayEscaping.visible(name)) to Sealed Inbox"
            }
        }

        var passesEkPin: Bool {
            switch self {
            case .refresh, .put, .inboxAccept, .inboxDrop:
                return true
            case .remove, .inboxReject:
                return false
            }
        }
    }

    private struct ActiveRun {
        let host: String
        let action: PendingAction
        let trustingKdf: Bool
        let trustingEk: Bool
        let pinEpoch: UInt64
        var sawReady: Bool = false
        var mutatingSent: Bool = false
        var waitingForInboxAfterList: Bool = false
        var waitingForRefreshAfterInbox: Bool = false
        var refreshAfterExitPreservingError: Bool = false
        var observedKdfPin: String?
        var finished: Bool = false
    }

    private var runner: CtlClientRunning?
    private var runID: UInt64 = 0
    private var currentRun: ActiveRun?
    private var pendingAction: PendingAction?
    /// Ephemeral zeroizing buffer holding the secret value during Touch ID / password / handshake.
    private var pendingSecretBuffer: SeedBuffer?
    private var trustedKdfPinOverride: String?
    private var trustedEkPinOverride: String?
    private var pinEpoch: UInt64 = 0
    private var gateTask: Task<Void, Never>?
    private var gateGeneration: UInt64 = 0
    private var deleteDisarmTask: Task<Void, Never>?
    private var copiedClearTask: Task<Void, Never>?
    private var cancellables: Set<AnyCancellable> = []
    private let workspaceCenter: NotificationCenter
    private let distributedCenter: NotificationCenter
    private var workspaceObservers: [NSObjectProtocol] = []
    private var distributedObservers: [NSObjectProtocol] = []

    init(
        settings: AppSettings,
        cache: PasswordCache,
        runnerFactory: @escaping @MainActor () -> CtlClientRunning,
        touchID: TouchIDAuthorizing,
        vaultIsLocked: @escaping @MainActor () -> Bool = { false },
        onRequestUnlock: @escaping @MainActor () -> Void = {},
        onSecretsChanged: @escaping @MainActor ([String], Bool, Bool, String) -> Void = { _, _, _, _ in },
        pasteboardWriter: @escaping @MainActor (String) -> Bool = SecretsModel.defaultPasteboardWriter,
        now: @escaping () -> Date = Date.init,
        workspaceCenter: NotificationCenter = NSWorkspace.shared.notificationCenter,
        distributedCenter: NotificationCenter = DistributedNotificationCenter.default()
    ) {
        self.settings = settings
        self.cache = cache
        self.runnerFactory = runnerFactory
        self.touchID = touchID
        self.vaultIsLocked = vaultIsLocked
        self.onRequestUnlock = onRequestUnlock
        self.onSecretsChanged = onSecretsChanged
        self.pasteboardWriter = pasteboardWriter
        self.now = now
        self.workspaceCenter = workspaceCenter
        self.distributedCenter = distributedCenter

        cache.wipes
            .sink { [weak self] reason in
                self?.handleCacheWipe(reason)
            }
            .store(in: &cancellables)

        settings.engineConfigChanged
            .sink { [weak self] in
                self?.handleHostChanged()
            }
            .store(in: &cancellables)

        settings.pinsForgotten
            .sink { [weak self] in
                guard let self else { return }
                self.pinEpoch &+= 1
                self.trustedKdfPinOverride = nil
                self.trustedEkPinOverride = nil
            }
            .store(in: &cancellables)

        let sleepObs = workspaceCenter.addObserver(
            forName: NSWorkspace.willSleepNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.handleColdSecurityBoundary()
            }
        }
        workspaceObservers.append(sleepObs)

        let lockObs = distributedCenter.addObserver(
            forName: NSNotification.Name("com.apple.screenIsLocked"),
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.handleColdSecurityBoundary()
            }
        }
        distributedObservers.append(lockObs)
    }

    deinit {
        // NotificationCenter removal is thread-safe.
        for obs in workspaceObservers {
            workspaceCenter.removeObserver(obs)
        }
        for obs in distributedObservers {
            distributedCenter.removeObserver(obs)
        }
    }

    private static func defaultPasteboardWriter(_ text: String) -> Bool {
        let pb = NSPasteboard.general
        pb.clearContents()
        return pb.setString(text, forType: .string)
    }

    // MARK: - Computed state

    var hostLabel: String {
        DisplayEscaping.visible(settings.sshTarget)
    }

    var matchingExistingSecret: CtlSecretMeta? {
        secrets.first(where: { $0.name == secretName })
    }

    var effectivePutMode: CtlSecretPutMode {
        (explicitRotateMode || matchingExistingSecret != nil) ? .rotate : .create
    }

    var isVaultKnownLocked: Bool {
        lockedBanner != nil || (!hasLoadedList && vaultIsLocked())
    }

    var currentHostVaultPubPin: HostVaultPubPin? {
        settings.vaultPubPin(for: settings.sshTarget)
    }

    var canDropToSealedInbox: Bool {
        currentHostVaultPubPin != nil
    }

    var filteredSecrets: [CtlSecretMeta] {
        let q = filterText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !q.isEmpty else { return secrets }
        return secrets.filter { $0.name.localizedCaseInsensitiveContains(q) }
    }

    func isFromThisMac(_ item: CtlInboxEntryView) -> Bool {
        settings.inboxDropReceipts(for: settings.sshTarget)
            .contains { $0.id == item.id && $0.digest == item.digest }
    }

    func canSubmitForm(rules: CanonicalValidationRules) -> Bool {
        guard !phase.isBusy else { return false }
        guard !secretName.isEmpty, !secretValue.isEmpty else { return false }
        guard SecretFormChecks.nameError(secretName, rules: rules) == nil else { return false }
        guard SecretFormChecks.valueError(secretValue, rules: rules) == nil else { return false }
        if isVaultKnownLocked {
            return canDropToSealedInbox
        }
        return true
    }

    // MARK: - Window & lifecycle

    /// Called when the Secrets window opens. If the vault is already known locked, shows
    /// the locked-vault UI directly without prompting for Touch ID or a password.
    func windowOpened() {
        errorMessage = nil
        if vaultIsLocked() {
            lockedBanner = "Vault is locked on \(hostLabel)"
            return
        }
        if !hasLoadedList && phase == .idle && !needsPassword && kdfMismatch == nil && ekMismatch == nil {
            requestRefresh()
        }
    }

    func windowClosed() {
        clearSensitiveState(clearLoadedData: true)
    }

    func shutdown() {
        clearSensitiveState(clearLoadedData: true)
    }

    func handleHostChanged() {
        clearSensitiveState(clearLoadedData: true)
        lockedBanner = nil
        noticeBanner = nil
        missingDropNotice = nil
        filterText = ""
    }

    private func handleCacheWipe(_ reason: PasswordCache.WipeReason) {
        switch reason {
        case .windowClosed, .sleep, .screenLocked, .vaultLocked, .hostChanged, .touchIDDisabled, .forgetPassword, .appTerminating:
            clearSensitiveState(clearLoadedData: reason == .hostChanged || reason == .windowClosed || reason == .appTerminating)
            if reason == .vaultLocked {
                lockedBanner = "Vault is locked on \(hostLabel)"
            }
        case .ttlExpired:
            clearFormSecretsOnly()
        case .authFailed:
            // Preserve the typed secret and pending buffer while prompting for the
            // corrected vault password.
            break
        }
    }

    /// Cold-cache security boundary (sleep / screen lock): wipes form value and cancels
    /// in-flight helpers even if `PasswordCache` was already cold.
    private func handleColdSecurityBoundary() {
        clearSensitiveState(clearLoadedData: false)
    }

    private func clearFormSecretsOnly() {
        secretValue = ""
        isValueRevealed = false
        pendingSecretBuffer = nil
        secretExistsCollision = false
        disarmDelete()
        pendingInboxConfirmation = nil
    }

    private func clearSensitiveState(clearLoadedData: Bool) {
        cancelGate()
        stopRunner()
        phase = .idle
        pendingAction = nil
        needsPassword = false
        passwordWarning = nil
        kdfMismatch = nil
        ekMismatch = nil
        trustedKdfPinOverride = nil
        trustedEkPinOverride = nil
        clearFormSecretsOnly()
        if clearLoadedData {
            secrets = []
            secretsTruncated = false
            hasLoadedList = false
            inboxItems = []
            inboxTruncated = false
            inboxVaultGeneration = nil
            secretName = ""
            isMultiline = false
            explicitRotateMode = false
        }
    }

    // MARK: - Form actions

    func applySmartPaste(_ raw: String) {
        switch SecretFormChecks.handleSmartPaste(raw) {
        case .singleLine(let cleaned):
            secretValue = cleaned
        case .switchToMultiline(let full):
            isMultiline = true
            secretValue = full
        }
    }

    func trimValueWhitespace() {
        secretValue = SecretFormChecks.trimSurroundingWhitespace(secretValue)
    }

    func applySuggestedName(_ suggested: String) {
        secretName = suggested
    }

    func beginRotate(name: String) {
        secretName = name
        secretValue = ""
        isValueRevealed = false
        explicitRotateMode = true
        secretExistsCollision = false
        errorMessage = nil
    }

    func switchToRotateAndRetry(rules: CanonicalValidationRules) {
        explicitRotateMode = true
        secretExistsCollision = false
        errorMessage = nil
        submitForm(rules: rules)
    }

    func copySecretReference(_ name: String) {
        let ref = "secret:" + name
        if pasteboardWriter(ref) {
            copiedSecretName = name
            copiedClearTask?.cancel()
            copiedClearTask = Task { @MainActor [weak self] in
                try? await Task.sleep(nanoseconds: 2_000_000_000)
                guard !Task.isCancelled else { return }
                if self?.copiedSecretName == name {
                    self?.copiedSecretName = nil
                }
            }
        } else {
            errorMessage = "Could not copy reference to clipboard"
        }
    }

    func armDelete(name: String) {
        deleteDisarmTask?.cancel()
        armedDeleteName = name
        deleteDisarmTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: Self.deleteDisarmNanos)
            guard !Task.isCancelled else { return }
            if self?.armedDeleteName == name {
                self?.armedDeleteName = nil
            }
        }
    }

    func disarmDelete() {
        deleteDisarmTask?.cancel()
        deleteDisarmTask = nil
        armedDeleteName = nil
    }

    func requestUnlockFromLockedState() {
        onRequestUnlock()
    }

    // MARK: - User operations

    func requestRefresh() {
        guard !phase.isBusy else { return }
        errorMessage = nil
        lockedBanner = nil
        secretExistsCollision = false
        startAction(.refresh)
    }

    func submitForm(rules: CanonicalValidationRules) {
        guard canSubmitForm(rules: rules) else { return }
        errorMessage = nil
        noticeBanner = nil
        secretExistsCollision = false

        var utf8Bytes = Array(secretValue.utf8)
        let buffer = SeedBuffer(copying: utf8Bytes)
        KeychainStore.zeroBytes(&utf8Bytes)
        pendingSecretBuffer = buffer

        if isVaultKnownLocked {
            guard let pin = currentHostVaultPubPin else {
                pendingSecretBuffer = nil
                errorMessage = "Unlock the vault once on \(hostLabel) to pin its public key before dropping secrets while locked."
                return
            }
            startAction(.inboxDrop(name: secretName, pin: pin))
        } else {
            startAction(.put(name: secretName, mode: effectivePutMode))
        }
    }

    func confirmDelete(name: String) {
        disarmDelete()
        guard !phase.isBusy else { return }
        errorMessage = nil
        noticeBanner = nil
        startAction(.remove(name: name))
    }

    func requestAcceptInboxItem(_ item: CtlInboxEntryView) {
        guard !phase.isBusy else { return }
        guard item.status == .new || item.status == .overwrites else { return }
        // Require explicit confirmation for any OVERWRITES row or any External/unverified NEW row.
        if item.status == .overwrites || !isFromThisMac(item) {
            pendingInboxConfirmation = item
            return
        }
        performAcceptInboxItem(item)
    }

    func confirmPendingInboxAccept() {
        guard let item = pendingInboxConfirmation else { return }
        pendingInboxConfirmation = nil
        performAcceptInboxItem(item)
    }

    func cancelPendingInboxAccept() {
        pendingInboxConfirmation = nil
    }

    private func performAcceptInboxItem(_ item: CtlInboxEntryView) {
        guard let gen = inboxVaultGeneration else {
            errorMessage = "Refresh the inbox before accepting."
            return
        }
        let expectedDest: CtlInboxDestExpectation
        let overwrite: Bool
        switch item.status {
        case .new:
            expectedDest = .absent
            overwrite = false
        case .overwrites:
            guard let u = item.existingUpdatedUnix,
                  let r = item.existingRotations,
                  let tag = item.existingTag
            else {
                errorMessage = "Missing overwrite revision — refresh before accepting."
                return
            }
            expectedDest = .present(updatedUnix: u, rotations: r, tag: tag)
            overwrite = true
        case .corrupt, .ekMismatch:
            return
        }
        let entry = CtlInboxAcceptEntry(id: item.id, digest: item.digest, expectedDest: expectedDest)
        errorMessage = nil
        noticeBanner = nil
        startAction(.inboxAccept(entry: entry, overwrite: overwrite, expectedGen: gen))
    }

    func rejectInboxItem(_ item: CtlInboxEntryView) {
        guard !phase.isBusy else { return }
        errorMessage = nil
        noticeBanner = nil
        startAction(.inboxReject(id: item.id))
    }

    // MARK: - Password & Pin Mismatch sheets

    func submitPassword(_ buffer: SeedBuffer) {
        cache.store(buffer)
        needsPassword = false
        passwordWarning = nil
        guard let action = pendingAction else {
            phase = .idle
            return
        }
        runWithCachedPassword(action)
    }

    func cancelPasswordPrompt() {
        needsPassword = false
        passwordWarning = nil
        pendingAction = nil
        pendingSecretBuffer = nil
        phase = .idle
    }

    func trustKdfMismatchAndRetry() {
        guard let mismatch = kdfMismatch, let action = pendingAction else { return }
        kdfMismatch = nil
        trustedKdfPinOverride = mismatch.observedPin
        startAction(action)
    }

    func cancelKdfMismatch() {
        kdfMismatch = nil
        trustedKdfPinOverride = nil
        pendingAction = nil
        pendingSecretBuffer = nil
        phase = .idle
    }

    func trustEkMismatchAndRetry() {
        guard let mismatch = ekMismatch, let action = pendingAction else { return }
        ekMismatch = nil
        trustedEkPinOverride = mismatch.observed
        startAction(action)
    }

    func cancelEkMismatch() {
        ekMismatch = nil
        trustedEkPinOverride = nil
        pendingAction = nil
        pendingSecretBuffer = nil
        phase = .idle
    }

    // MARK: - Auth gate & runner execution

    private func startAction(_ action: PendingAction) {
        pendingAction = action
        if settings.requireTouchID {
            cancelGate()
            gateGeneration &+= 1
            let gen = gateGeneration
            phase = .authorizing
            let reason = action.touchIDReason
            gateTask = Task { @MainActor [weak self] in
                guard let self else { return }
                let result = await self.touchID.authorize(reason: reason)
                guard !Task.isCancelled, gen == self.gateGeneration else { return }
                switch result {
                case .success:
                    if !action.requiresPassword {
                        self.gateTask = nil
                        self.launchPlainDrop(action)
                    } else if self.cache.isWarm {
                        self.gateTask = nil
                        self.runWithCachedPassword(action)
                    } else if self.cache.hasSavedKeychainPassword {
                        let loaded = await self.cache.loadFromKeychain(for: self.settings.sshTarget)
                        guard !Task.isCancelled, gen == self.gateGeneration else { return }
                        self.gateTask = nil
                        switch loaded {
                        case .loaded:
                            self.runWithCachedPassword(action)
                        case .notFound:
                            self.phase = .awaitingPassword
                            self.needsPassword = true
                        case .cancelled:
                            self.pendingAction = nil
                            self.pendingSecretBuffer = nil
                            self.trustedKdfPinOverride = nil
                            self.trustedEkPinOverride = nil
                            self.phase = .idle
                            self.errorMessage = "Keychain access cancelled"
                        case .keychainLocked:
                            self.errorMessage = "macOS Keychain is locked; enter the vault password"
                            self.phase = .awaitingPassword
                            self.needsPassword = true
                        case .error(let status):
                            self.errorMessage = "Keychain error \(status); enter the vault password"
                            self.phase = .awaitingPassword
                            self.needsPassword = true
                        }
                    } else {
                        self.gateTask = nil
                        self.phase = .awaitingPassword
                        self.needsPassword = true
                    }
                case .failure(let error):
                    self.gateTask = nil
                    self.pendingAction = nil
                    self.pendingSecretBuffer = nil
                    self.trustedKdfPinOverride = nil
                    self.trustedEkPinOverride = nil
                    self.phase = .idle
                    switch error {
                    case .cancelled:
                        break
                    case .unavailable, .failed:
                        self.errorMessage = DisplayEscaping.visible(error.userMessage)
                    }
                }
            }
        } else {
            afterTouchID(action)
        }
    }

    private func afterTouchID(_ action: PendingAction) {
        if !action.requiresPassword {
            launchPlainDrop(action)
            return
        }
        if cache.isWarm {
            runWithCachedPassword(action)
        } else {
            phase = .awaitingPassword
            needsPassword = true
        }
    }

    private func runWithCachedPassword(_ action: PendingAction) {
        guard var firstLine = cache.withPassword({ CtlInitLine.build(password: $0) }) else {
            phase = .awaitingPassword
            needsPassword = true
            return
        }
        defer { KeychainStore.zeroBytes(&firstLine) }

        let host = settings.sshTarget
        let trustingKdf = trustedKdfPinOverride != nil
        let trustingEk = trustedEkPinOverride != nil
        let kdfPin = trustedKdfPinOverride ?? settings.kdfPin(for: host)
        let ekPin: String? = action.passesEkPin
            ? (trustedEkPinOverride ?? settings.vaultPubPin(for: host)?.ekFingerprint)
            : nil
        trustedKdfPinOverride = nil
        trustedEkPinOverride = nil

        let args = CtlClientArgs.arguments(
            sshTarget: host,
            remoteBin: settings.remoteBin,
            kdfPin: kdfPin,
            ekPin: ekPin
        )
        launchRunner(
            host: host,
            action: action,
            args: args,
            firstLine: &firstLine,
            trustingKdf: trustingKdf,
            trustingEk: trustingEk
        )
    }

    private func launchPlainDrop(_ action: PendingAction) {
        guard case .inboxDrop(_, let pin) = action else { return }
        var firstLine = CtlInitLine.plain()
        defer { KeychainStore.zeroBytes(&firstLine) }
        let host = settings.sshTarget
        let args = CtlClientArgs.arguments(
            sshTarget: host,
            remoteBin: settings.remoteBin,
            kdfPin: nil,
            ekPin: pin.ekFingerprint
        )
        launchRunner(
            host: host,
            action: action,
            args: args,
            firstLine: &firstLine,
            trustingKdf: false,
            trustingEk: false
        )
    }

    private func launchRunner(
        host: String,
        action: PendingAction,
        args: [String],
        firstLine: inout [UInt8],
        trustingKdf: Bool,
        trustingEk: Bool
    ) {
        stopRunner()
        runID &+= 1
        let rid = runID
        let newRunner = runnerFactory()
        runner = newRunner
        currentRun = ActiveRun(
            host: host,
            action: action,
            trustingKdf: trustingKdf,
            trustingEk: trustingEk,
            pinEpoch: pinEpoch
        )
        phase = action.phase

        do {
            try newRunner.start(
                arguments: args,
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
            pendingAction = nil
            pendingSecretBuffer = nil
            phase = .idle
            errorMessage = DisplayEscaping.visible(error.localizedDescription)
        }
    }

    private func cancelGate() {
        gateGeneration &+= 1
        gateTask?.cancel()
        gateTask = nil
    }

    private func stopRunner() {
        runID &+= 1
        currentRun = nil
        runner?.terminate()
        runner = nil
    }

    private func finishRun() {
        currentRun?.finished = true
        pendingAction = nil
        pendingSecretBuffer = nil
        runner?.closeStdin()
    }

    // MARK: - Event handling

    private func applyKdfPinRule() {
        guard let run = currentRun, run.pinEpoch == pinEpoch, let pin = run.observedKdfPin else { return }
        if run.trustingKdf || settings.kdfPin(for: run.host) == nil {
            settings.setKdfPin(pin, for: run.host)
        }
    }

    private func applyEkPinRule(from list: CtlSecretListResult, run: ActiveRun) {
        guard run.pinEpoch == pinEpoch else { return }
        guard EkFingerprintFormat.isValidHex32(list.ekFingerprint), !list.vaultPubArmored.isEmpty else { return }
        if run.trustingEk || settings.vaultPubPin(for: run.host) == nil {
            settings.setVaultPubPin(
                HostVaultPubPin(ekFingerprint: list.ekFingerprint, vaultPubArmored: list.vaultPubArmored),
                for: run.host
            )
        }
    }

    private func notifyPolicyEditor(forHost host: String, isComplete: Bool) {
        onSecretsChanged(secrets.map(\.name), secretsTruncated, isComplete, host)
    }

    private func reconcileDropReceipts(forHost host: String, inboxCount: Int) {
        let receipts = settings.inboxDropReceipts(for: host)
        guard !receipts.isEmpty else { return }
        if inboxCount == 0 {
            let names = receipts.map { DisplayEscaping.visible($0.name) }
            settings.setInboxDrops([], for: host)
            missingDropNotice = Self.missingDropMessage(names: names)
        }
    }

    private func reconcileDropReceipts(forHost host: String, items: [CtlInboxEntryView], truncated: Bool) {
        guard !truncated else { return }
        let receipts = settings.inboxDropReceipts(for: host)
        guard !receipts.isEmpty else { return }
        var kept: [LocalInboxDropReceipt] = []
        var missingNames: [String] = []
        for receipt in receipts {
            let present = items.contains { $0.id == receipt.id && $0.digest == receipt.digest }
            if present {
                kept.append(receipt)
            } else {
                missingNames.append(DisplayEscaping.visible(receipt.name))
            }
        }
        if !missingNames.isEmpty {
            settings.setInboxDrops(kept, for: host)
            missingDropNotice = Self.missingDropMessage(names: missingNames)
        }
    }

    private static func missingDropMessage(names: [String]) -> String {
        if names.count == 1, let only = names.first {
            return "Drop of \(only) was not found in host inbox"
        }
        return "Drops of \(names.joined(separator: ", ")) were not found in host inbox"
    }

    private func handleEvent(_ event: CtlClientEvent, run rid: UInt64) {
        guard rid == runID, let run = currentRun, !run.finished else { return }
        switch event {
        case .kdf(let salt, let kdfId, _):
            currentRun?.observedKdfPin = PolicyEditorModel.isValidSaltHex(salt) ? salt + ":" + String(kdfId) : nil

        case .ready(let auth):
            currentRun?.sawReady = true
            switch auth {
            case .none:
                guard case .inboxDrop(let name, let pin) = run.action else { return }
                guard let buffer = pendingSecretBuffer else {
                    finishRun()
                    return
                }
                var line = buffer.withUnsafeBytes { ptr in
                    CtlInboxDropLine.build(
                        name: name,
                        value: ptr,
                        vaultPubArmored: pin.vaultPubArmored
                    )
                }
                buffer.wipe()
                pendingSecretBuffer = nil
                currentRun?.mutatingSent = true
                runner?.sendSecretLine(&line)

            case .session:
                applyKdfPinRule()
                cache.persistWarmPasswordIfEnabled(for: run.host)
                lockedBanner = nil
                switch run.action {
                case .refresh:
                    runner?.send(.secretList)
                case .put:
                    // Always verify live EK via secret_list BEFORE sending plaintext secret_put.
                    runner?.send(.secretList)
                case .remove(let name):
                    currentRun?.mutatingSent = true
                    runner?.send(.secretRm(name))
                case .inboxAccept(let entry, let overwrite, let gen):
                    currentRun?.mutatingSent = true
                    runner?.send(.inboxAccept(entries: [entry], overwrite: overwrite, expectedVaultGeneration: gen))
                case .inboxReject(let id):
                    currentRun?.mutatingSent = true
                    runner?.send(.inboxReject(id))
                case .inboxDrop:
                    break
                }
            }

        case .secretList(let result):
            applyEkPinRule(from: result, run: run)
            secrets = result.secrets
            secretsTruncated = result.truncated
            hasLoadedList = true
            lockedBanner = nil
            notifyPolicyEditor(forHost: run.host, isComplete: true)

            switch run.action {
            case .refresh:
                if result.inboxCount > 0 {
                    currentRun?.waitingForInboxAfterList = true
                    runner?.send(.inboxList)
                } else {
                    inboxItems = []
                    inboxTruncated = false
                    inboxVaultGeneration = nil
                    reconcileDropReceipts(forHost: run.host, inboxCount: 0)
                    finishRun()
                }

            case .put(let name, let mode):
                // Live EK is now verified in this session; send secret_put via zeroing writer.
                guard let buffer = pendingSecretBuffer else {
                    finishRun()
                    return
                }
                var line = buffer.withUnsafeBytes { ptr in
                    CtlSecretPutLine.build(name: name, value: ptr, mode: mode, vaultPubArmored: nil)
                }
                buffer.wipe()
                pendingSecretBuffer = nil
                currentRun?.mutatingSent = true
                runner?.sendSecretLine(&line)

            case .inboxAccept:
                // Refreshing both secrets and inbox on the same session after accept.
                runner?.send(.inboxList)

            case .remove, .inboxReject, .inboxDrop:
                finishRun()
            }

        case .secretPut(let result):
            var updated = secrets.filter { $0.name != result.item.name }
            updated.append(result.item)
            updated.sort { $0.name < $1.name }
            secrets = updated
            hasLoadedList = true
            notifyPolicyEditor(forHost: run.host, isComplete: false)
            secretName = ""
            secretValue = ""
            isMultiline = false
            isValueRevealed = false
            explicitRotateMode = false
            secretExistsCollision = false
            let verb = result.created ? "Saved" : "Rotated"
            noticeBanner = SecretsBanner(
                text: "\(verb) \(DisplayEscaping.visible(result.item.name)) \u{00B7} tag \(DisplayEscaping.visible(result.item.tag))",
                copySecretName: result.item.name,
                isWarning: false
            )
            finishRun()

        case .secretRm(let removedName):
            secrets.removeAll { $0.name == removedName }
            notifyPolicyEditor(forHost: run.host, isComplete: false)
            noticeBanner = SecretsBanner(
                text: "Deleted \(DisplayEscaping.visible(removedName))",
                copySecretName: nil,
                isWarning: false
            )
            finishRun()

        case .inboxDropped(let result):
            guard case .inboxDrop(let name, _) = run.action else {
                finishRun()
                return
            }
            let receipt = LocalInboxDropReceipt(
                id: result.id,
                digest: result.digest,
                name: name,
                createdUnix: UInt64(max(0, now().timeIntervalSince1970))
            )
            settings.recordInboxDrop(receipt, for: run.host)
            secretName = ""
            secretValue = ""
            isMultiline = false
            isValueRevealed = false
            explicitRotateMode = false
            noticeBanner = SecretsBanner(
                text: "Sent \(DisplayEscaping.visible(name)) to Sealed Inbox (unverified until unlocked)",
                copySecretName: name,
                isWarning: false
            )
            finishRun()

        case .inboxList(let result):
            inboxItems = result.items
            inboxTruncated = result.truncated
            inboxVaultGeneration = result.vaultGeneration
            reconcileDropReceipts(forHost: run.host, items: result.items, truncated: result.truncated)
            finishRun()

        case .inboxAccepted(let result):
            for id in result.imported {
                settings.removeInboxDrop(id: id, for: run.host)
            }
            if !result.imported.isEmpty {
                currentRun?.waitingForRefreshAfterInbox = true
                noticeBanner = SecretsBanner(
                    text: "Imported \(result.imported.count) secret\(result.imported.count == 1 ? "" : "s") from Sealed Inbox",
                    copySecretName: nil,
                    isWarning: false
                )
                runner?.send(.secretList)
            } else {
                runner?.send(.inboxList)
            }

        case .inboxRejected(let id):
            settings.removeInboxDrop(id: id, for: run.host)
            noticeBanner = SecretsBanner(
                text: "Rejected inbox entry \(DisplayEscaping.visible(id))",
                copySecretName: nil,
                isWarning: false
            )
            runner?.send(.inboxList)

        case .error(let info):
            handleError(info)

        case .status, .locked, .unlocked, .alreadyUnlocked, .ttlExtended, .auditTail, .auditVerify:
            break
        }
    }

    private func handleError(_ info: CtlClientErrorInfo) {
        guard let run = currentRun else { return }
        currentRun?.finished = true
        let host = DisplayEscaping.visible(run.host)

        switch info.code {
        case "vault_locked":
            lockedBanner = "Vault is locked on \(host)"
            errorMessage = nil
            pendingAction = nil
            pendingSecretBuffer = nil

        case "auth_failed", "wrong_password_or_tampered":
            cache.wipe(.authFailed)
            passwordWarning = VaultControlModel.message(for: info, hostLabel: host, beforeReady: !run.sawReady)
            phase = .awaitingPassword
            needsPassword = true
            return

        case "kdf_pin_mismatch":
            kdfMismatch = KdfMismatchInfo(
                pinned: settings.kdfPin(for: run.host) ?? "",
                observedSalt: info.salt ?? "",
                observedKdfId: info.kdfId ?? 0
            )
            return

        case "ek_pin_mismatch":
            ekMismatch = EkMismatchInfo(
                pinned: settings.vaultPubPin(for: run.host)?.ekFingerprint ?? "",
                observed: info.ekFingerprint ?? ""
            )
            return

        case "secret_exists":
            // Keep the form draft intact so the user never loses a typed/pasted secret!
            secretExistsCollision = true
            errorMessage = "Secret already exists — click Switch to Rotate to overwrite it."
            pendingAction = nil
            pendingSecretBuffer = nil

        case "secret_missing":
            errorMessage = "Secret no longer exists on \(host)."
            pendingAction = nil
            pendingSecretBuffer = nil

        case "inbox_digest_mismatch":
            errorMessage = "Inbox entry or target secret changed — refresh before accepting."
            currentRun?.refreshAfterExitPreservingError = true
            pendingAction = nil
            pendingSecretBuffer = nil

        case "inbox_full":
            errorMessage = "Host inbox is full (64 items) — unlock and accept or reject pending items."
            pendingAction = nil
            pendingSecretBuffer = nil

        case "daemon_stale_binary":
            errorMessage = "Upgrade pvault and restart pvaultd on \(host) to use Secrets."
            pendingAction = nil
            pendingSecretBuffer = nil

        case "invalid_request" where info.message.contains("unknown or malformed control op"):
            errorMessage = "Upgrade pvault and restart pvaultd on \(host) to use Secrets."
            pendingAction = nil
            pendingSecretBuffer = nil

        default:
            if run.mutatingSent {
                errorMessage = "Result uncertain (\(DisplayEscaping.visible(info.message))) — refresh to verify."
            } else {
                errorMessage = VaultControlModel.message(for: info, hostLabel: host, beforeReady: !run.sawReady)
            }
            pendingAction = nil
            pendingSecretBuffer = nil
        }
    }

    private func handleExit(status: Int32, lastStderrLine: String?, run rid: UInt64) {
        guard rid == runID, let run = currentRun else { return }
        runner = nil
        currentRun = nil
        if phase != .awaitingPassword {
            phase = .idle
        }
        if run.refreshAfterExitPreservingError {
            startAction(.refresh)
            return
        }
        guard !run.finished else { return }
        pendingAction = nil
        pendingSecretBuffer = nil

        if run.mutatingSent {
            // Never auto-retry a mutating command after an uncertain transport exit!
            errorMessage = "Result uncertain (connection lost) — refresh to verify."
        } else if let line = lastStderrLine,
                  PolicyEditorModel.indicatesHostUpgrade(
                      code: "daemon_unreachable",
                      message: line,
                      beforeReady: !run.sawReady
                  )
        {
            errorMessage = "Upgrade pvault and restart pvaultd on \(DisplayEscaping.visible(run.host)) to use Secrets."
        } else {
            let detail = lastStderrLine.map { DisplayEscaping.visible($0) } ?? "exit status \(status)"
            errorMessage = "pvault ctl-client ended unexpectedly: \(detail)"
        }
    }
}

// MARK: - Window

/// Owns the write-only Secrets Manager window (`NSApp` is an accessory app without a SwiftUI `App`).
@MainActor
final class SecretsWindowController: NSWindowController, NSWindowDelegate {
    private let model: SecretsModel
    private let onClose: @MainActor () -> Void
    private var titleSubscription: AnyCancellable?

    nonisolated static func title(host: String) -> String {
        "pvault Secrets \u{2014} " + DisplayEscaping.visible(host)
    }

    init(model: SecretsModel, cache: PasswordCache, onClose: @escaping @MainActor () -> Void) {
        self.model = model
        self.onClose = onClose

        let hosting = NSHostingController(rootView: SecretsWindowView(model: model, cache: cache))
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 720, height: 680),
            styleMask: [.titled, .closable, .resizable, .miniaturizable],
            backing: .buffered,
            defer: false
        )
        window.title = SecretsWindowController.title(host: model.settings.sshTarget)
        window.contentViewController = hosting
        window.setContentSize(NSSize(width: 720, height: 680))
        window.minSize = NSSize(width: 580, height: 500)
        window.isReleasedWhenClosed = false
        window.center()

        super.init(window: window)
        window.delegate = self

        titleSubscription = model.settings.$sshTarget
            .removeDuplicates()
            .sink { [weak window] target in
                window?.title = SecretsWindowController.title(host: target)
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

    func windowWillClose(_ notification: Notification) {
        model.windowClosed()
        onClose()
    }
}
