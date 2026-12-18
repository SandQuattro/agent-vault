import Foundation
import XCTest
@testable import PvaultMenuBar

/// Stands in for the main-queue timer: the test decides when the quiet period ends.
@MainActor
private final class ManualScheduler {
    private(set) var delays: [TimeInterval] = []
    private var pending: [(id: Int, work: @MainActor () -> Void)] = []
    private var nextId = 0

    var pendingCount: Int { pending.count }

    func schedule(
        _ delay: TimeInterval,
        _ work: @escaping @MainActor () -> Void
    ) -> NetworkChangeDebouncer.Cancel {
        let id = nextId
        nextId += 1
        delays.append(delay)
        pending.append((id: id, work: work))
        return { [weak self] in
            self?.pending.removeAll { $0.id == id }
        }
    }

    /// Ends the quiet period of everything still scheduled.
    func fire() {
        let due = pending
        pending.removeAll()
        for item in due {
            item.work()
        }
    }
}

@MainActor
final class NetworkChangeTests: XCTestCase {
    private func addr(
        _ interface: String,
        _ address: String,
        family: InterfaceAddress.Family = .ipv4,
        up: Bool = true,
        loopback: Bool = false
    ) -> InterfaceAddress {
        InterfaceAddress(
            interface: interface,
            family: family,
            address: address,
            isUp: up,
            isLoopback: loopback
        )
    }

    private var wifi: NetworkSignature {
        NetworkSignature(addresses: [addr("en0", "192.168.1.34")])
    }

    private var wifiAndVPN: NetworkSignature {
        NetworkSignature(addresses: [addr("en0", "192.168.1.34"), addr("utun4", "100.106.228.126")])
    }

    private var otherWifi: NetworkSignature {
        NetworkSignature(addresses: [addr("en0", "10.0.0.7")])
    }

    private var noNetwork: NetworkSignature {
        NetworkSignature(addresses: [])
    }

    private func makeDebouncer(
        _ scheduler: ManualScheduler,
        onChange: @escaping @MainActor (String) -> Void
    ) -> NetworkChangeDebouncer {
        NetworkChangeDebouncer(
            quietPeriod: 1.0,
            schedule: { delay, work in scheduler.schedule(delay, work) },
            onChange: onChange
        )
    }

    // MARK: - Signature

    func testSignatureIgnoresLoopback() {
        let sig = NetworkSignature(addresses: [
            addr("lo0", "127.0.0.1", loopback: true),
            addr("lo0", "::1", family: .ipv6, loopback: true),
        ])
        XCTAssertTrue(sig.isEmpty)
    }

    func testSignatureIgnoresInterfacesThatAreDown() {
        let sig = NetworkSignature(addresses: [addr("en5", "10.0.0.2", up: false)])
        XCTAssertTrue(sig.isEmpty)
    }

    func testSignatureIgnoresLinkLocalIPv6() {
        let sig = NetworkSignature(addresses: [
            addr("en0", "fe80::1c2a:3bff:fe4d:5e6f%en0", family: .ipv6),
            addr("awdl0", "FE80::AA:BB%awdl0", family: .ipv6),
            addr("utun0", "febf::1%utun0", family: .ipv6),
        ])
        XCTAssertTrue(sig.isEmpty)
    }

    func testSignatureUnchangedWhenGlobalIPv6AddressRotates() {
        let before = NetworkSignature(addresses: [
            addr("en0", "192.168.1.34"),
            addr("en0", "2001:db8::1111", family: .ipv6),
        ])
        let after = NetworkSignature(addresses: [
            addr("en0", "192.168.1.34"),
            addr("en0", "2001:db8::2222", family: .ipv6),
        ])
        XCTAssertEqual(before, after)
    }

    func testSignatureChangesWhenInterfaceGainsGlobalIPv6() {
        let withV6 = NetworkSignature(addresses: [
            addr("en0", "192.168.1.34"),
            addr("en0", "2001:db8::1111", family: .ipv6),
        ])
        XCTAssertNotEqual(wifi, withV6)
    }

    func testSignatureChangesWhenIPv4AddressChanges() {
        let renumbered = NetworkSignature(addresses: [addr("en0", "192.168.1.35")])
        XCTAssertNotEqual(wifi, renumbered)
    }

    func testSignatureChangesWhenVPNInterfaceAppears() {
        XCTAssertNotEqual(wifi, wifiAndVPN)
    }

    func testSignatureDoesNotDependOnAddressOrder() {
        let reversed = NetworkSignature(addresses: [
            addr("utun4", "100.106.228.126"),
            addr("en0", "192.168.1.34"),
        ])
        XCTAssertEqual(wifiAndVPN, reversed)
    }

    func testCurrentSignatureLeavesOutLoopback() {
        let sig = NetworkSignature.current()
        XCTAssertFalse(sig.ipv4.contains { $0.hasPrefix("lo0 ") })
        XCTAssertFalse(sig.ipv6Interfaces.contains("lo0"))
    }

    func testDescribeChangesListsRemovedThenAdded() {
        let after = NetworkSignature(addresses: [
            addr("en0", "10.0.0.7"),
            addr("en0", "2001:db8::1111", family: .ipv6),
        ])

        XCTAssertEqual(
            after.describeChanges(from: wifiAndVPN),
            "-en0 192.168.1.34, -utun4 100.106.228.126, +en0 10.0.0.7, +en0 ipv6"
        )
    }

    func testDescribeChangesIsEmptyForEqualSignatures() {
        XCTAssertEqual(wifi.describeChanges(from: wifi), "")
    }

    // MARK: - Debouncer

    func testFirstSignatureIsBaselineAndFiresNothing() {
        let scheduler = ManualScheduler()
        var fired = 0
        let debouncer = makeDebouncer(scheduler) { _ in fired += 1 }

        debouncer.observe(wifi)
        scheduler.fire()

        XCTAssertEqual(scheduler.delays, [])
        XCTAssertEqual(fired, 0)
    }

    func testEqualSignatureFiresNothing() {
        let scheduler = ManualScheduler()
        var fired = 0
        let debouncer = makeDebouncer(scheduler) { _ in fired += 1 }

        debouncer.observe(wifi)
        debouncer.observe(wifi)
        scheduler.fire()

        XCTAssertEqual(scheduler.delays, [])
        XCTAssertEqual(fired, 0)
    }

    func testChangeFiresOnceAfterQuietPeriod() {
        let scheduler = ManualScheduler()
        var fired = 0
        let debouncer = makeDebouncer(scheduler) { _ in fired += 1 }

        debouncer.observe(wifiAndVPN)
        debouncer.observe(wifi)

        XCTAssertEqual(fired, 0, "must wait for the quiet period")
        XCTAssertEqual(scheduler.delays, [1.0])

        scheduler.fire()
        XCTAssertEqual(fired, 1)

        scheduler.fire()
        XCTAssertEqual(fired, 1)
    }

    func testBurstOfChangesFiresOnce() {
        let scheduler = ManualScheduler()
        var fired = 0
        let debouncer = makeDebouncer(scheduler) { _ in fired += 1 }

        debouncer.observe(wifiAndVPN)
        debouncer.observe(wifi)
        debouncer.observe(otherWifi)
        debouncer.observe(wifiAndVPN)

        XCTAssertEqual(scheduler.pendingCount, 1, "each change restarts the quiet period")

        scheduler.fire()
        XCTAssertEqual(fired, 1)
    }

    func testFlapBackToBaselineStillFires() {
        let scheduler = ManualScheduler()
        var fired = 0
        let debouncer = makeDebouncer(scheduler) { _ in fired += 1 }

        debouncer.observe(wifi)
        debouncer.observe(otherWifi)
        debouncer.observe(wifi)
        scheduler.fire()

        XCTAssertEqual(fired, 1, "the link dropped in between, so the connection may be dead")
    }

    func testNoNetworkFiresNothing() {
        let scheduler = ManualScheduler()
        var fired = 0
        let debouncer = makeDebouncer(scheduler) { _ in fired += 1 }

        debouncer.observe(wifi)
        debouncer.observe(noNetwork)
        scheduler.fire()

        XCTAssertEqual(fired, 0)
    }

    func testReturnFromNoNetworkFires() {
        let scheduler = ManualScheduler()
        var fired = 0
        let debouncer = makeDebouncer(scheduler) { _ in fired += 1 }

        debouncer.observe(wifi)
        debouncer.observe(noNetwork)
        scheduler.fire()
        debouncer.observe(wifi)
        scheduler.fire()

        XCTAssertEqual(fired, 1)
    }

    func testChangeReportsWhatChanged() {
        let scheduler = ManualScheduler()
        var reports: [String] = []
        let debouncer = makeDebouncer(scheduler) { reports.append($0) }

        debouncer.observe(wifiAndVPN)
        debouncer.observe(wifi)
        scheduler.fire()

        XCTAssertEqual(reports, ["-utun4 100.106.228.126"])
    }

    func testBurstReportsNetChangeSinceLastReport() {
        let scheduler = ManualScheduler()
        var reports: [String] = []
        let debouncer = makeDebouncer(scheduler) { reports.append($0) }

        debouncer.observe(wifiAndVPN)
        debouncer.observe(wifi)
        debouncer.observe(otherWifi)
        scheduler.fire()
        debouncer.observe(wifi)
        scheduler.fire()

        XCTAssertEqual(reports, [
            "-en0 192.168.1.34, -utun4 100.106.228.126, +en0 10.0.0.7",
            "-en0 10.0.0.7, +en0 192.168.1.34",
        ])
    }

    func testFlapBackReportsThatNothingChangedOverall() {
        let scheduler = ManualScheduler()
        var reports: [String] = []
        let debouncer = makeDebouncer(scheduler) { reports.append($0) }

        debouncer.observe(wifi)
        debouncer.observe(otherWifi)
        debouncer.observe(wifi)
        scheduler.fire()

        XCTAssertEqual(reports, ["addresses changed and changed back"])
    }

    func testDefaultSchedulerFiresOnMainQueueAfterQuietPeriod() {
        let done = expectation(description: "change reported")
        let debouncer = NetworkChangeDebouncer(
            quietPeriod: 0.05,
            onChange: { _ in
                XCTAssertTrue(Thread.isMainThread)
                done.fulfill()
            }
        )

        debouncer.observe(wifi)
        debouncer.observe(otherWifi)

        // The pending work holds the debouncer weakly, so keep it alive for the wait.
        withExtendedLifetime(debouncer) {
            wait(for: [done], timeout: 2)
        }
    }

    // MARK: - Engine wiring

    func testNetworkChangeWithoutRunningHelperDoesNothing() {
        let engine = EngineController()

        engine.networkDidChange("-utun4 100.106.228.126")

        XCTAssertTrue(engine.stderrTail.isEmpty)
    }
}
