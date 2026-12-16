import AppKit
import Combine
import Foundation
import Security

/// A cancellable one-shot timer handed out by a `PasswordCacheScheduler`.
protocol PasswordCacheTimer {
    func cancel()
}

/// Schedules the cache's absolute-expiry timer (injectable for tests).
protocol PasswordCacheScheduler {
    func schedule(at: Date, _ fire: @escaping @MainActor () -> Void) -> PasswordCacheTimer
}

/// Main-queue `DispatchWorkItem` timer. Uses wall-clock time so time spent asleep counts.
struct DispatchPasswordCacheScheduler: PasswordCacheScheduler {
    func schedule(at date: Date, _ fire: @escaping @MainActor () -> Void) -> PasswordCacheTimer {
        let item = DispatchWorkItem {
            MainActor.assumeIsolated {
                fire()
            }
        }
        let delay = max(0, date.timeIntervalSinceNow)
        DispatchQueue.main.asyncAfter(wallDeadline: .now() + delay, execute: item)
        return DispatchPasswordCacheTimer(item: item)
    }
}

final class DispatchPasswordCacheTimer: PasswordCacheTimer {
    private let item: DispatchWorkItem

    init(item: DispatchWorkItem) {
        self.item = item
    }

    func cancel() {
        item.cancel()
    }
}

/// Owns one notification observer token and removes it in `deinit`.
private final class PasswordCacheObserver {
    private let center: NotificationCenter
    private let token: NSObjectProtocol

    init(
        center: NotificationCenter,
        name: Notification.Name,
        using block: @escaping @Sendable (Notification) -> Void
    ) {
        self.center = center
        self.token = center.addObserver(forName: name, object: nil, queue: nil, using: block)
    }

    deinit {
        center.removeObserver(token)
    }
}

/// Shared cache for the UTF-8 vault password used by every vault-password consumer:
/// Rules (`PolicyEditorModel`), popover Unlock and +TTL (`VaultControlModel`) and Audit
/// (`AuditViewerModel`). Each subscribes to `wipes`.
///
/// In RAM, the bytes live in a single-owner `SeedBuffer` (zeroed with `memset_s`) with a
/// 600 s absolute TTL from `store`; using the password never extends it.
///
/// When both `requireTouchID` and `rememberPasswordWithTouchID` are enabled, a password
/// that has been verified by the host daemon is also stored per host in the local Login
/// Keychain (`VaultPasswordStoring`, never iCloud) and loaded back only after Touch ID
/// succeeds. RAM-only wipes (`ttlExpired`, `sleep`, `screenLocked`, `vaultLocked`,
/// `windowClosed`, `appTerminating`) leave the Keychain entry intact so future UI actions
/// only need Touch ID; `forgetPassword`, `authFailed`, disabling Touch ID, or disabling
/// `rememberPasswordWithTouchID` delete it from Keychain.
@MainActor
final class PasswordCache: ObservableObject {
    static let ttl: TimeInterval = 600

    enum KeychainLoadOutcome: Equatable, Sendable {
        case loaded
        case notFound
        case cancelled
        case keychainLocked
        case error(OSStatus)
    }

    enum WipeReason: Equatable, Sendable {
        case ttlExpired
        case sleep
        case screenLocked
        case vaultLocked
        case forgetPassword
        case authFailed
        case touchIDDisabled
        case hostChanged
        case windowClosed
        case appTerminating
    }

    @Published private(set) var isWarm: Bool = false
    /// `true` when Touch ID password storage is enabled and the current SSH host has a
    /// saved vault password in the local Login Keychain.
    @Published private(set) var hasSavedKeychainPassword: Bool = false
    private(set) var expiresAt: Date?
    /// Emits exactly one reason per warm → cold transition, synchronously on the main
    /// actor, after the buffer is zeroed and `isWarm` is `false`. A cold cache emits nothing.
    let wipes = PassthroughSubject<WipeReason, Never>()

    private let now: () -> Date
    private let scheduler: PasswordCacheScheduler
    private let vaultPasswordStore: VaultPasswordStoring
    private var buffer: SeedBuffer?
    private var timer: PasswordCacheTimer?
    private var timerGeneration: UInt64 = 0
    private var observers: [PasswordCacheObserver] = []
    private var bindings: Set<AnyCancellable> = []
    private var lastRequireTouchID = false
    private var lastRememberWithTouchID = false
    private var currentHost = ""
    private var persistedToKeychainForHost: String?

    convenience init(vaultPasswordStore: VaultPasswordStoring = NullVaultPasswordStore()) {
        self.init(
            now: Date.init,
            scheduler: DispatchPasswordCacheScheduler(),
            workspaceCenter: NSWorkspace.shared.notificationCenter,
            distributedCenter: DistributedNotificationCenter.default(),
            vaultPasswordStore: vaultPasswordStore
        )
    }

    init(
        now: @escaping () -> Date,
        scheduler: PasswordCacheScheduler,
        workspaceCenter: NotificationCenter,
        distributedCenter: NotificationCenter,
        vaultPasswordStore: VaultPasswordStoring = NullVaultPasswordStore()
    ) {
        self.now = now
        self.scheduler = scheduler
        self.vaultPasswordStore = vaultPasswordStore
        observe(workspaceCenter, name: NSWorkspace.willSleepNotification, reason: .sleep)
        observe(distributedCenter, name: Notification.Name("com.apple.screenIsLocked"), reason: .screenLocked)
    }

    /// Whether the cache has a password in RAM or a Touch ID-gated copy in Keychain.
    var hasAvailablePassword: Bool {
        isWarm || hasSavedKeychainPassword
    }

    /// Takes ownership of `buffer`. Any previous buffer is zeroed; the absolute TTL restarts.
    func store(_ buffer: SeedBuffer) {
        if let old = self.buffer, old !== buffer {
            old.wipe()
        }
        timer?.cancel()
        timer = nil

        self.buffer = buffer
        persistedToKeychainForHost = nil
        let expiry = now().addingTimeInterval(Self.ttl)
        expiresAt = expiry
        timerGeneration &+= 1
        let gen = timerGeneration
        timer = scheduler.schedule(at: expiry) { [weak self] in
            self?.timerFired(generation: gen)
        }
        isWarm = true
    }

    /// Runs `body` over the password bytes. Returns `nil` when cold or expired
    /// (an expired cache is wiped with `.ttlExpired`). Does not extend the TTL.
    func withPassword<R>(_ body: (UnsafeBufferPointer<UInt8>) throws -> R) rethrows -> R? {
        guard let buffer, let expiresAt else { return nil }
        if now() >= expiresAt {
            wipe(.ttlExpired)
            return nil
        }
        return try buffer.withUnsafeBytes(body)
    }

    /// Saves the currently cached RAM password to the local Login Keychain for `host` when
    /// Touch ID password storage is enabled and this password has not already been saved for
    /// `host`. Call only after the host daemon has authenticated the password.
    func persistWarmPasswordIfEnabled(for host: String) {
        guard lastRequireTouchID && lastRememberWithTouchID, !host.isEmpty else { return }
        if persistedToKeychainForHost == host && hasSavedKeychainPassword {
            return
        }
        guard let buffer, let expiresAt else { return }
        if now() >= expiresAt {
            wipe(.ttlExpired)
            return
        }
        let status = vaultPasswordStore.savePassword(buffer, for: host)
        if status == errSecSuccess {
            persistedToKeychainForHost = host
            if host == currentHost {
                hasSavedKeychainPassword = true
            }
        }
    }

    /// Loads the saved password for `host` from the local Login Keychain into the RAM cache.
    /// Callers MUST authenticate with Touch ID immediately before calling this method.
    func loadFromKeychain(for host: String) async -> KeychainLoadOutcome {
        guard lastRequireTouchID && lastRememberWithTouchID, !host.isEmpty else {
            hasSavedKeychainPassword = false
            return .notFound
        }
        TouchIDGate.beginModalPresentation()
        defer { TouchIDGate.endModalPresentation() }
        let result = await vaultPasswordStore.loadPassword(for: host, userInteractionAllowed: true)
        switch result {
        case .password(let loaded):
            guard lastRequireTouchID && lastRememberWithTouchID, host == currentHost else {
                loaded.wipe()
                return .notFound
            }
            store(loaded)
            persistedToKeychainForHost = host
            hasSavedKeychainPassword = true
            return .loaded
        case .notFound:
            if host == currentHost {
                hasSavedKeychainPassword = false
            }
            return .notFound
        case .cancelled:
            return .cancelled
        case .keychainLocked:
            return .keychainLocked
        case .error(let status):
            return .error(status)
        }
    }

    /// Zeroes and drops the buffer and cancels the timer. `wipes` emits once per
    /// warm → cold transition; wiping a cold cache emits nothing.
    ///
    /// Explicit forget, authentication failure and disabling Touch ID also delete the
    /// saved Keychain copy even when the RAM cache is already cold.
    func wipe(_ reason: WipeReason) {
        switch reason {
        case .forgetPassword, .authFailed:
            clearKeychainPassword(for: currentHost)
        case .touchIDDisabled:
            clearAllKeychainPasswords()
        case .ttlExpired, .sleep, .screenLocked, .vaultLocked, .hostChanged, .windowClosed, .appTerminating:
            break
        }

        timer?.cancel()
        timer = nil
        timerGeneration &+= 1
        expiresAt = nil
        persistedToKeychainForHost = nil
        guard let buffer else { return }
        buffer.wipe()
        self.buffer = nil
        isWarm = false
        wipes.send(reason)
    }

    /// Wipes when Touch ID is turned off (`true` → `false`) or the SSH host changes, and
    /// keeps Keychain password availability in sync with settings.
    func bind(settings: AppSettings) {
        bindings.removeAll()
        lastRequireTouchID = settings.requireTouchID
        lastRememberWithTouchID = settings.rememberPasswordWithTouchID
        currentHost = settings.sshTarget
        refreshKeychainAvailability(
            for: currentHost,
            enabled: lastRequireTouchID && lastRememberWithTouchID
        )

        settings.$requireTouchID
            .dropFirst()
            .sink { [weak self] enabled in
                guard let self else { return }
                let wasEnabled = self.lastRequireTouchID
                self.lastRequireTouchID = enabled
                if wasEnabled && !enabled {
                    self.wipe(.touchIDDisabled)
                } else {
                    self.refreshKeychainAvailability(
                        for: self.currentHost,
                        enabled: enabled && self.lastRememberWithTouchID
                    )
                }
            }
            .store(in: &bindings)

        settings.$rememberPasswordWithTouchID
            .dropFirst()
            .sink { [weak self] enabled in
                guard let self else { return }
                let wasEnabled = self.lastRememberWithTouchID
                self.lastRememberWithTouchID = enabled
                if wasEnabled && !enabled {
                    self.clearAllKeychainPasswords()
                } else {
                    self.refreshKeychainAvailability(
                        for: self.currentHost,
                        enabled: self.lastRequireTouchID && enabled
                    )
                }
            }
            .store(in: &bindings)

        settings.$sshTarget
            .removeDuplicates()
            .dropFirst()
            .sink { [weak self] newTarget in
                guard let self else { return }
                self.currentHost = newTarget
                self.wipe(.hostChanged)
                self.refreshKeychainAvailability(
                    for: newTarget,
                    enabled: self.lastRequireTouchID && self.lastRememberWithTouchID
                )
            }
            .store(in: &bindings)

        settings.$remoteBin
            .removeDuplicates()
            .dropFirst()
            .sink { [weak self] _ in
                self?.wipe(.hostChanged)
            }
            .store(in: &bindings)
    }

    private func refreshKeychainAvailability(for host: String, enabled: Bool) {
        guard enabled, !host.isEmpty else {
            hasSavedKeychainPassword = false
            return
        }
        hasSavedKeychainPassword = vaultPasswordStore.hasPassword(for: host)
    }

    private func clearKeychainPassword(for host: String) {
        persistedToKeychainForHost = nil
        if !host.isEmpty {
            _ = vaultPasswordStore.deletePassword(for: host)
        }
        hasSavedKeychainPassword = false
    }

    private func clearAllKeychainPasswords() {
        persistedToKeychainForHost = nil
        _ = vaultPasswordStore.deleteAllPasswords()
        hasSavedKeychainPassword = false
    }

    private func timerFired(generation gen: UInt64) {
        guard gen == timerGeneration else { return }
        wipe(.ttlExpired)
    }

    private func observe(_ center: NotificationCenter, name: Notification.Name, reason: WipeReason) {
        let observer = PasswordCacheObserver(center: center, name: name) { [weak self] _ in
            // Wipe synchronously when delivered on the main thread (sleep/lock happen next).
            if Thread.isMainThread {
                MainActor.assumeIsolated {
                    self?.wipe(reason)
                }
            } else {
                DispatchQueue.main.async { [weak self] in
                    MainActor.assumeIsolated {
                        self?.wipe(reason)
                    }
                }
            }
        }
        observers.append(observer)
    }
}
