import Combine
import Foundation
import ServiceManagement

struct EngineSettingsSnapshot: Equatable, Sendable {
    let sshTarget: String
    let remoteBin: String
    let approverName: String
}

/// Trust-on-first-use vault public key pin (`vault.pub` ML-KEM-1024 EK) per host,
/// saved only from an authenticated `secret_list` reply and completely independent
/// of `policyKdfPins`.
struct HostVaultPubPin: Codable, Equatable, Sendable {
    let ekFingerprint: String
    let vaultPubArmored: String
}

/// Receipt of a Sealed Inbox drop submitted by this Mac (carries no secret value).
/// Used for origin tagging ("From this Mac") and missing-drop reconciliation after unlock.
struct LocalInboxDropReceipt: Codable, Equatable, Sendable {
    let id: String
    let digest: String
    let name: String
    let createdUnix: UInt64
}

/// Application settings stored in `UserDefaults.standard`.
/// Never uses `UserDefaults(suiteName: "com.pentimento.pvault-mac")` per Apple guidelines.
@MainActor
final class AppSettings: ObservableObject {
    private enum Keys {
        static let sshTarget = "sshTarget"
        static let remoteBin = "remoteBin"
        static let approverName = "approverName"
        static let requireTouchID = "requireTouchID"
        static let rememberPasswordWithTouchID = "rememberPasswordWithTouchID"
        static let launchAtLogin = "launchAtLogin"
        static let policyKdfPins = "policyKdfPins"
        static let hostVaultPubPins = "hostVaultPubPins"
        static let localInboxDrops = "localInboxDrops"
    }

    static let maxLocalInboxDropsPerHost = 64

    private let defaults: UserDefaults
    private let bundlePath: String
    private var isSyncingLaunchAtLogin = false

    let engineConfigChanged = PassthroughSubject<Void, Never>()
    let pinsForgotten = PassthroughSubject<Void, Never>()

    @Published var sshTarget: String {
        didSet {
            defaults.set(sshTarget, forKey: Keys.sshTarget)
            if oldValue != sshTarget {
                engineConfigChanged.send()
            }
        }
    }

    @Published var remoteBin: String {
        didSet {
            defaults.set(remoteBin, forKey: Keys.remoteBin)
            if oldValue != remoteBin {
                engineConfigChanged.send()
            }
        }
    }

    @Published var approverName: String {
        didSet {
            defaults.set(approverName, forKey: Keys.approverName)
            if oldValue != approverName {
                engineConfigChanged.send()
            }
        }
    }

    @Published var requireTouchID: Bool {
        didSet {
            defaults.set(requireTouchID, forKey: Keys.requireTouchID)
        }
    }

    /// Saves the vault master password per host in the local Login Keychain after a verified
    /// unlock so future Mac app UI actions only need Touch ID. Only active while
    /// `requireTouchID` is also enabled.
    @Published var rememberPasswordWithTouchID: Bool {
        didSet {
            defaults.set(rememberPasswordWithTouchID, forKey: Keys.rememberPasswordWithTouchID)
        }
    }

    /// Whether the Mac app may store and unlock the vault master password via Login Keychain
    /// + Touch ID.
    var isTouchIDPasswordStorageEnabled: Bool {
        requireTouchID && rememberPasswordWithTouchID
    }

    /// Trust-on-first-use KDF pins `[sshTarget: "<salt_hex>:<kdf_id>"]`, one per host,
    /// shared by Rules, vault control, Audit, and Secrets. The key `policyKdfPins` is
    /// unchanged so existing pins keep working.
    @Published var policyKdfPins: [String: String] {
        didSet {
            defaults.set(policyKdfPins, forKey: Keys.policyKdfPins)
        }
    }

    /// Trust-on-first-use vault public key (`vault.pub`) pins per host, independent of
    /// `policyKdfPins`.
    @Published var hostVaultPubPins: [String: HostVaultPubPin] {
        didSet {
            if let data = try? JSONEncoder().encode(hostVaultPubPins) {
                defaults.set(data, forKey: Keys.hostVaultPubPins)
            }
        }
    }

    /// Host-scoped receipts of Sealed Inbox drops sent from this Mac (no secret values),
    /// capped at `maxLocalInboxDropsPerHost` (64) per host.
    @Published var localInboxDrops: [String: [LocalInboxDropReceipt]] {
        didSet {
            if let data = try? JSONEncoder().encode(localInboxDrops) {
                defaults.set(data, forKey: Keys.localInboxDrops)
            }
        }
    }

    @Published var launchAtLogin: Bool {
        didSet {
            defaults.set(launchAtLogin, forKey: Keys.launchAtLogin)
            guard !isSyncingLaunchAtLogin, oldValue != launchAtLogin else { return }
            applyLaunchAtLogin(launchAtLogin)
        }
    }

    @Published private(set) var launchAtLoginError: String?

    /// Non-nil when running as an `.app` bundle from an ephemeral location (DMG,
    /// App Translocation, temp dir, or build dir) where Launch at Login would break.
    var ephemeralBundleWarning: String? {
        guard URL(fileURLWithPath: bundlePath).pathExtension == "app" else { return nil }
        return BundlePathGuard.ephemeralReason(forPath: bundlePath)
    }

    init(
        defaults: UserDefaults = .standard,
        bundlePath: String = Bundle.main.bundlePath
    ) {
        self.defaults = defaults
        self.bundlePath = bundlePath
        self.sshTarget = defaults.string(forKey: Keys.sshTarget) ?? ""
        self.remoteBin = defaults.string(forKey: Keys.remoteBin) ?? "pvault"
        self.approverName = defaults.string(forKey: Keys.approverName) ?? "macbook"
        self.requireTouchID = defaults.bool(forKey: Keys.requireTouchID)
        self.rememberPasswordWithTouchID = defaults.object(forKey: Keys.rememberPasswordWithTouchID) == nil
            ? true
            : defaults.bool(forKey: Keys.rememberPasswordWithTouchID)
        self.policyKdfPins = (defaults.dictionary(forKey: Keys.policyKdfPins) as? [String: String]) ?? [:]
        if let rawPubPins = defaults.data(forKey: Keys.hostVaultPubPins),
           let decoded = try? JSONDecoder().decode([String: HostVaultPubPin].self, from: rawPubPins)
        {
            self.hostVaultPubPins = decoded
        } else {
            self.hostVaultPubPins = [:]
        }
        if let rawDrops = defaults.data(forKey: Keys.localInboxDrops),
           let decoded = try? JSONDecoder().decode([String: [LocalInboxDropReceipt]].self, from: rawDrops)
        {
            self.localInboxDrops = decoded
        } else {
            self.localInboxDrops = [:]
        }
        let storedLaunch = defaults.bool(forKey: Keys.launchAtLogin)
        self.launchAtLogin = storedLaunch
        if URL(fileURLWithPath: bundlePath).pathExtension == "app",
           bundlePath == Bundle.main.bundlePath
        {
            let actual = (SMAppService.mainApp.status == .enabled)
            if actual != storedLaunch {
                isSyncingLaunchAtLogin = true
                self.launchAtLogin = actual
                defaults.set(actual, forKey: Keys.launchAtLogin)
                isSyncingLaunchAtLogin = false
            }
        }
    }

    var isEngineConfigValid: Bool {
        Validation.isValidSSHTarget(sshTarget)
            && Validation.isValidRemoteBin(remoteBin)
            && Validation.isValidApproverName(approverName)
    }

    var engineSnapshot: EngineSettingsSnapshot {
        EngineSettingsSnapshot(
            sshTarget: sshTarget,
            remoteBin: remoteBin,
            approverName: approverName
        )
    }

    func kdfPin(for target: String) -> String? {
        policyKdfPins[target]
    }

    func setKdfPin(_ pin: String, for target: String) {
        policyKdfPins[target] = pin
    }

    func vaultPubPin(for target: String) -> HostVaultPubPin? {
        hostVaultPubPins[target]
    }

    func setVaultPubPin(_ pin: HostVaultPubPin, for target: String) {
        hostVaultPubPins[target] = pin
    }

    func inboxDropReceipts(for target: String) -> [LocalInboxDropReceipt] {
        localInboxDrops[target] ?? []
    }

    func recordInboxDrop(_ receipt: LocalInboxDropReceipt, for target: String) {
        var list = localInboxDrops[target] ?? []
        list.removeAll { $0.id == receipt.id && $0.digest == receipt.digest }
        list.append(receipt)
        if list.count > Self.maxLocalInboxDropsPerHost {
            list.removeFirst(list.count - Self.maxLocalInboxDropsPerHost)
        }
        localInboxDrops[target] = list
    }

    func removeInboxDrop(id: String, for target: String) {
        guard var list = localInboxDrops[target] else { return }
        list.removeAll { $0.id == id }
        if list.isEmpty {
            localInboxDrops.removeValue(forKey: target)
        } else {
            localInboxDrops[target] = list
        }
    }

    func setInboxDrops(_ receipts: [LocalInboxDropReceipt], for target: String) {
        if receipts.isEmpty {
            localInboxDrops.removeValue(forKey: target)
        } else {
            localInboxDrops[target] = Array(receipts.suffix(Self.maxLocalInboxDropsPerHost))
        }
    }

    /// True when any KDF pin, vault EK pin, or local inbox drop receipt is stored.
    var hasAnyHostPinsOrReceipts: Bool {
        !policyKdfPins.isEmpty || !hostVaultPubPins.isEmpty || !localInboxDrops.isEmpty
    }

    /// Count of unique hosts pinned across KDF and vault EK pins.
    var pinnedHostCount: Int {
        Set(policyKdfPins.keys).union(hostVaultPubPins.keys).count
    }

    func forgetKdfPins() {
        forgetAllHostPins()
    }

    func forgetAllHostPins() {
        policyKdfPins = [:]
        hostVaultPubPins = [:]
        localInboxDrops = [:]
        pinsForgotten.send()
    }

    private func applyLaunchAtLogin(_ enabled: Bool) {
        launchAtLoginError = nil
        if enabled, let warning = ephemeralBundleWarning {
            launchAtLoginError = warning
            isSyncingLaunchAtLogin = true
            launchAtLogin = false
            defaults.set(false, forKey: Keys.launchAtLogin)
            isSyncingLaunchAtLogin = false
            return
        }
        do {
            if enabled {
                try SMAppService.mainApp.register()
            } else {
                try SMAppService.mainApp.unregister()
            }
        } catch {
            launchAtLoginError = error.localizedDescription
            isSyncingLaunchAtLogin = true
            launchAtLogin = (SMAppService.mainApp.status == .enabled)
            isSyncingLaunchAtLogin = false
        }
    }
}
