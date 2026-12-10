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
        center?.requestAuthorization(options: [.alert, .sound]) { _, _ in }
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
        center.add(request, withCompletionHandler: nil)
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
        completionHandler([.banner, .sound])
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
