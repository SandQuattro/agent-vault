import AppKit
import Foundation
import LocalAuthentication

enum TouchIDError: Error, Equatable, Sendable {
    case unavailable(String)
    case cancelled
    case failed(String)

    var userMessage: String {
        switch self {
        case .unavailable(let msg):
            return msg
        case .cancelled:
            return "Touch ID cancelled"
        case .failed(let msg):
            return "Touch ID failed: \(msg)"
        }
    }
}

/// Optional biometric gate before sending an `approve` command, reading, previewing or
/// signing vault policy. Never falls back to the account password; Deny never requires
/// Touch ID.
enum TouchIDGate {
    static let unavailableMessage = "Touch ID unavailable — disable the setting to approve"
    static let rulesUnavailableMessage = "Touch ID unavailable — disable the setting to edit rules"
    static let controlUnavailableMessage = "Touch ID unavailable — disable the setting to control the vault"

    /// Installed by `AppDelegate` so system modals (Touch ID, Keychain ACL, alerts) keep the
    /// menu bar popover from dismissing and restore app/window focus when the modal closes.
    @MainActor static var onModalBegin: (() -> Void)?
    @MainActor static var onModalEnd: (() -> Void)?

    @MainActor
    static func beginModalPresentation() {
        onModalBegin?()
    }

    @MainActor
    static func endModalPresentation() {
        onModalEnd?()
    }

    /// Whether biometric authentication can be evaluated right now.
    static func canEvaluateBiometrics() -> Bool {
        let context = LAContext()
        var evalError: NSError?
        return context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &evalError)
    }

    @MainActor
    static func authorize(tool: String, id: String) async -> Result<Void, TouchIDError> {
        await authorize(reason: "Approve \(tool) \(id)", unavailableMessage: unavailableMessage)
    }

    @MainActor
    static func authorize(reason: String, unavailableMessage: String) async -> Result<Void, TouchIDError> {
        let context = LAContext()
        context.localizedFallbackTitle = ""

        var evalError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &evalError) else {
            return .failure(.unavailable(unavailableMessage))
        }

        beginModalPresentation()
        defer { endModalPresentation() }

        // Required in an LSUIElement=true menu bar app so the biometric sheet surfaces.
        NSApp.activate(ignoringOtherApps: true)

        do {
            let ok = try await context.evaluatePolicy(
                .deviceOwnerAuthenticationWithBiometrics,
                localizedReason: reason
            )
            if ok {
                return .success(())
            }
            return .failure(.failed("authentication did not succeed"))
        } catch let laError as LAError {
            switch laError.code {
            case .userCancel, .appCancel, .systemCancel:
                return .failure(.cancelled)
            case .biometryNotAvailable, .biometryNotEnrolled, .biometryLockout:
                return .failure(.unavailable(unavailableMessage))
            default:
                return .failure(.failed(laError.localizedDescription))
            }
        } catch {
            return .failure(.failed(error.localizedDescription))
        }
    }
}

/// Touch ID for the Rules window, vault control and Audit (injectable for tests).
protocol TouchIDAuthorizing {
    @MainActor func canEvaluateBiometrics() -> Bool
    @MainActor func authorize(reason: String) async -> Result<Void, TouchIDError>
}

/// The system `LocalAuthentication` gate with a feature-specific unavailable message
/// (`TouchIDGate.rulesUnavailableMessage` or `TouchIDGate.controlUnavailableMessage`).
struct SystemTouchID: TouchIDAuthorizing {
    let unavailableMessage: String

    init(unavailableMessage: String) {
        self.unavailableMessage = unavailableMessage
    }

    @MainActor
    func canEvaluateBiometrics() -> Bool {
        TouchIDGate.canEvaluateBiometrics()
    }

    @MainActor
    func authorize(reason: String) async -> Result<Void, TouchIDError> {
        await TouchIDGate.authorize(reason: reason, unavailableMessage: unavailableMessage)
    }
}
