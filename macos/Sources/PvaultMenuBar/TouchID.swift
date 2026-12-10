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

/// Optional biometric gate before sending an `approve` command.
/// Never falls back to the account password; Deny never requires Touch ID.
enum TouchIDGate {
    static let unavailableMessage = "Touch ID unavailable — disable the setting to approve"

    @MainActor
    static func authorize(tool: String, id: String) async -> Result<Void, TouchIDError> {
        // Required in an LSUIElement=true menu bar app so the biometric sheet surfaces.
        NSApp.activate(ignoringOtherApps: true)

        let context = LAContext()
        context.localizedFallbackTitle = ""

        var evalError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &evalError) else {
            return .failure(.unavailable(unavailableMessage))
        }

        let reason = "Approve \(tool) \(id)"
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
