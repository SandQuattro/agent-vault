import AppKit
import Foundation
import UserNotifications

/// Manages macOS `UNUserNotificationCenter` banners for pending approvals.
///
/// Category `PVAULT_APPROVAL` deliberately exposes only `REVIEW` ("Inspect & Approve",
/// foreground) and `DENY` ("Deny", destructive) — never a blind one-tap Approve action.
final class NotificationManager: NSObject, UNUserNotificationCenterDelegate {
    static let categoryIdentifier = "PVAULT_APPROVAL"
    static let reviewActionIdentifier = "REVIEW"
    static let denyActionIdentifier = "DENY"

    var onReview: ((String) -> Void)?
    var onDeny: ((String) -> Void)?
    var onDiagnostic: ((String) -> Void)?
    var onStatusChanged: ((String) -> Void)?
    /// Optional closure returning the current live pending approval IDs on the main actor.
    /// Prevents `reconcile(snapshotIds:)` from removing a newly arrived `requested` banner
    /// while `getDeliveredNotifications` / `getPendingNotificationRequests` are in flight.
    var livePendingIds: (@MainActor () -> Set<String>)?

    private var center: UNUserNotificationCenter?

    override init() {
        super.init()
        configureIfBundled()
    }

    private func configureIfBundled() {
        guard Bundle.main.bundleURL.pathExtension == "app" else { return }
        let c = UNUserNotificationCenter.current()
        c.delegate = self

        let review = UNNotificationAction(
            identifier: Self.reviewActionIdentifier,
            title: "Inspect & Approve",
            options: [.foreground]
        )
        let deny = UNNotificationAction(
            identifier: Self.denyActionIdentifier,
            title: "Deny",
            options: [.destructive]
        )
        let category = UNNotificationCategory(
            identifier: Self.categoryIdentifier,
            actions: [review, deny],
            intentIdentifiers: [],
            options: []
        )
        c.setNotificationCategories([category])
        center = c
    }

    func requestPermission() {
        guard let center else {
            emitStatus("Unavailable (not running from .app bundle)")
            return
        }
        center.requestAuthorization(options: [.alert, .sound]) { [weak self] granted, error in
            if let error {
                self?.emitDiagnostic("notification auth error: \(error.localizedDescription)")
            } else if !granted {
                self?.emitDiagnostic("notification permission not granted")
            }
            self?.refreshStatus()
        }
    }

    func refreshStatus() {
        guard let center else {
            emitStatus("Unavailable (not running from .app bundle)")
            return
        }
        center.getNotificationSettings { [weak self] settings in
            let summary: String
            switch settings.authorizationStatus {
            case .notDetermined:
                summary = "Not requested"
            case .denied:
                summary = "Denied — enable in System Settings"
            case .authorized:
                switch settings.alertStyle {
                case .alert:
                    summary = "Allowed (Alerts)"
                case .banner:
                    summary = "Allowed (Banners)"
                case .none:
                    summary = "Allowed, but style is None — enable Banners/Alerts in System Settings"
                @unknown default:
                    summary = "Allowed"
                }
            case .provisional:
                summary = "Provisional"
            @unknown default:
                summary = "Unknown"
            }
            self?.emitStatus(summary)
        }
    }

    func postTestNotification() {
        guard let center else {
            emitDiagnostic("cannot post test notification: not running from .app bundle")
            return
        }
        let content = UNMutableNotificationContent()
        content.title = "pvault \u{00B7} test"
        content.subtitle = "Notifications enabled"
        content.body = "Approval toasts will appear here."
        content.sound = .default
        let request = UNNotificationRequest(
            identifier: "pvault-test-\(UUID().uuidString)",
            content: content,
            trigger: nil
        )
        center.add(request) { [weak self] error in
            if let error {
                self?.emitDiagnostic("test notification failed: \(error.localizedDescription)")
            }
            self?.refreshStatus()
        }
    }

    func post(view: ApprovalView, notifyOnly: Bool) {
        guard let center else { return }
        let content = UNMutableNotificationContent()
        content.title = NotificationFormatter.title(for: view)
        content.subtitle = NotificationFormatter.subtitle(for: view)
        content.body = NotificationFormatter.body(for: view)
        content.sound = .default
        if !notifyOnly {
            content.categoryIdentifier = Self.categoryIdentifier
        }
        let request = UNNotificationRequest(
            identifier: view.id,
            content: content,
            trigger: nil
        )
        center.add(request) { [weak self] error in
            if let error {
                self?.emitDiagnostic("notification post failed (\(view.id)): \(error.localizedDescription)")
            }
        }
    }

    private func emitDiagnostic(_ message: String) {
        DispatchQueue.main.async { [weak self] in
            self?.onDiagnostic?(message)
        }
    }

    private func emitStatus(_ status: String) {
        DispatchQueue.main.async { [weak self] in
            self?.onStatusChanged?(status)
        }
    }

    func remove(ids: [String]) {
        guard !ids.isEmpty, let center else { return }
        center.removeDeliveredNotifications(withIdentifiers: ids)
        center.removePendingNotificationRequests(withIdentifiers: ids)
    }

    func reconcile(snapshotIds: Set<String>) {
        guard let center else { return }
        center.getDeliveredNotifications { [weak self] delivered in
            let deliveredIds = delivered.map { $0.request.identifier }
            DispatchQueue.main.async {
                MainActor.assumeIsolated {
                    let active = self?.livePendingIds?() ?? snapshotIds
                    let stale = deliveredIds.filter { !active.contains($0) }
                    if !stale.isEmpty {
                        center.removeDeliveredNotifications(withIdentifiers: stale)
                    }
                }
            }
        }
        center.getPendingNotificationRequests { [weak self] pending in
            let pendingIds = pending.map { $0.identifier }
            DispatchQueue.main.async {
                MainActor.assumeIsolated {
                    let active = self?.livePendingIds?() ?? snapshotIds
                    let stale = pendingIds.filter { !active.contains($0) }
                    if !stale.isEmpty {
                        center.removePendingNotificationRequests(withIdentifiers: stale)
                    }
                }
            }
        }
    }

    // MARK: - UNUserNotificationCenterDelegate

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .list, .sound])
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        let approvalId = response.notification.request.identifier
        switch response.actionIdentifier {
        case Self.denyActionIdentifier:
            DispatchQueue.main.async { [weak self] in
                self?.onDeny?(approvalId)
            }
        case Self.reviewActionIdentifier, UNNotificationDefaultActionIdentifier:
            DispatchQueue.main.async { [weak self] in
                self?.onReview?(approvalId)
            }
        default:
            break
        }
        completionHandler()
    }
}
