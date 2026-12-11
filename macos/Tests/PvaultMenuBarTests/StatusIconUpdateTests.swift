import Foundation
import XCTest
@testable import PvaultMenuBar

@MainActor
final class StatusIconUpdateTests: XCTestCase {
    private func fixtureEvents() throws -> [EngineEvent] {
        let url = try XCTUnwrap(Bundle.module.url(
            forResource: "approver-client",
            withExtension: "ndjson",
            subdirectory: "Fixtures"
        ))
        return try String(contentsOf: url, encoding: .utf8)
            .split(separator: "\n", omittingEmptySubsequences: true)
            .filter { $0.hasPrefix("{\"event\":") }
            .map { try JSONDecoder().decode(EngineEvent.self, from: Data($0.utf8)) }
    }

    private func drainMainQueue() {
        let drained = expectation(description: "main queue drained")
        DispatchQueue.main.async { drained.fulfill() }
        wait(for: [drained], timeout: 1)
    }

    /// The status icon reads the model when it is notified, so the model must already hold the new value.
    func testStatusCallbackSeesCurrentPendingCount() throws {
        let events = try fixtureEvents()
        let requested = try XCTUnwrap(events.first {
            if case .requested = $0 { return true }
            return false
        })
        guard case .requested(let view) = requested else { return XCTFail("no requested event") }
        let resolved = try XCTUnwrap(events.first {
            if case .resolved(let id, _, _) = $0 { return id == view.id }
            return false
        })

        let defaults = try XCTUnwrap(UserDefaults(suiteName: "StatusIconUpdateTests-\(UUID().uuidString)"))
        let model = AppModel(
            settings: AppSettings(defaults: defaults),
            keychain: KeychainStore(),
            engine: EngineController(),
            notifications: NotificationManager(),
            passwordCache: PasswordCache()
        )
        var seenCounts: [Int] = []
        model.onStatusAppearanceChanged = { [weak model] in
            if let model { seenCounts.append(model.engine.pending.count) }
        }

        model.engine.handleEvent(requested)
        drainMainQueue()
        XCTAssertEqual(seenCounts.last, 1, "after requested: \(seenCounts)")

        model.engine.handleEvent(resolved)
        drainMainQueue()
        XCTAssertEqual(seenCounts.last, 0, "after resolved: \(seenCounts)")
    }
}
