import Combine
import Foundation
import ServiceManagement

struct EngineSettingsSnapshot: Equatable, Sendable {
    let sshTarget: String
    let remoteBin: String
    let approverName: String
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
    }

    private let defaults: UserDefaults
    private let bundlePath: String
    private var isSyncingLaunchAtLogin = false

    let engineConfigChanged = PassthroughSubject<Void, Never>()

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
    /// shared by Rules, vault control and Audit. The key `policyKdfPins` is unchanged so
    /// existing pins keep working.
    @Published var policyKdfPins: [String: String] {
        didSet {
            defaults.set(policyKdfPins, forKey: Keys.policyKdfPins)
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

    func forgetKdfPins() {
        policyKdfPins = [:]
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
