import AppKit
import Combine
import Foundation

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

/// RAM-only cache for the UTF-8 vault password, shared by every vault-password consumer:
/// Rules (`PolicyEditorModel`), popover Unlock and +TTL (`VaultControlModel`) and Audit
/// (`AuditViewerModel`). Each subscribes to `wipes`.
///
/// The bytes live in a single-owner `SeedBuffer` (zeroed with `memset_s`). The TTL is
/// 600 s absolute from `store`; using the password never extends it. The cache never
/// touches persistent settings, the Keychain, the pasteboard, logs, files, process
/// arguments or the environment.
///
/// Wipe triggers (one list for every consumer):
///
/// | Trigger                                                    | Reason             |
/// |------------------------------------------------------------|--------------------|
/// | 600 s absolute TTL                                         | `.ttlExpired`      |
/// | `NSWorkspace.willSleepNotification`                        | `.sleep`           |
/// | `"com.apple.screenIsLocked"`                               | `.screenLocked`    |
/// | Popover **Lock** (confirmed)                               | `.vaultLocked`     |
/// | Popover **Forget** or Rules **Forget Password**            | `.forgetPassword`  |
/// | Helper `error` `auth_failed` / `wrong_password_or_tampered`| `.authFailed`      |
/// | `requireTouchID` `true → false`                            | `.touchIDDisabled` |
/// | `sshTarget` or `remoteBin` change                          | `.hostChanged`     |
/// | The **last** open Rules/Audit window closes                | `.windowClosed`    |
/// | `applicationWillTerminate`                                 | `.appTerminating`  |
@MainActor
final class PasswordCache: ObservableObject {
    static let ttl: TimeInterval = 600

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
    private(set) var expiresAt: Date?
    /// Emits exactly one reason per warm → cold transition, synchronously on the main
    /// actor, after the buffer is zeroed and `isWarm` is `false`. A cold cache emits nothing.
    let wipes = PassthroughSubject<WipeReason, Never>()

    private let now: () -> Date
    private let scheduler: PasswordCacheScheduler
    private var buffer: SeedBuffer?
    private var timer: PasswordCacheTimer?
    private var timerGeneration: UInt64 = 0
    private var observers: [PasswordCacheObserver] = []
    private var bindings: Set<AnyCancellable> = []
    private var lastRequireTouchID = false

    convenience init() {
        self.init(
            now: Date.init,
            scheduler: DispatchPasswordCacheScheduler(),
            workspaceCenter: NSWorkspace.shared.notificationCenter,
            distributedCenter: DistributedNotificationCenter.default()
        )
    }

    init(
        now: @escaping () -> Date,
        scheduler: PasswordCacheScheduler,
        workspaceCenter: NotificationCenter,
        distributedCenter: NotificationCenter
    ) {
        self.now = now
        self.scheduler = scheduler
        observe(workspaceCenter, name: NSWorkspace.willSleepNotification, reason: .sleep)
        observe(distributedCenter, name: Notification.Name("com.apple.screenIsLocked"), reason: .screenLocked)
    }

    /// Takes ownership of `buffer`. Any previous buffer is zeroed; the absolute TTL restarts.
    func store(_ buffer: SeedBuffer) {
        if let old = self.buffer, old !== buffer {
            old.wipe()
        }
        timer?.cancel()
        timer = nil

        self.buffer = buffer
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

    /// Zeroes and drops the buffer and cancels the timer. `wipes` emits once per
    /// warm → cold transition; wiping a cold cache emits nothing.
    func wipe(_ reason: WipeReason) {
        timer?.cancel()
        timer = nil
        timerGeneration &+= 1
        expiresAt = nil
        guard let buffer else { return }
        buffer.wipe()
        self.buffer = nil
        isWarm = false
        wipes.send(reason)
    }

    /// Wipes when Touch ID is turned off (`true` → `false`) or the SSH host changes.
    func bind(settings: AppSettings) {
        bindings.removeAll()
        lastRequireTouchID = settings.requireTouchID

        settings.$requireTouchID
            .dropFirst()
            .sink { [weak self] enabled in
                guard let self else { return }
                let wasEnabled = self.lastRequireTouchID
                self.lastRequireTouchID = enabled
                if wasEnabled && !enabled {
                    self.wipe(.touchIDDisabled)
                }
            }
            .store(in: &bindings)

        Publishers.Merge(
            settings.$sshTarget.removeDuplicates().dropFirst().map { _ in () },
            settings.$remoteBin.removeDuplicates().dropFirst().map { _ in () }
        )
        .sink { [weak self] in
            self?.wipe(.hostChanged)
        }
        .store(in: &bindings)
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
