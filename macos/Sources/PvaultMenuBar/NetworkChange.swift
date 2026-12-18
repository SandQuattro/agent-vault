import Darwin
import Foundation

/// One address of one interface, as `getifaddrs` reports it.
struct InterfaceAddress: Equatable {
    enum Family: Equatable {
        case ipv4
        case ipv6
    }

    let interface: String
    let family: Family
    /// Numeric form; IPv6 may carry a `%scope` suffix.
    let address: String
    /// `IFF_UP` and `IFF_RUNNING`.
    let isUp: Bool
    let isLoopback: Bool
}

/// The part of the Mac's addresses that decides whether the route to the host
/// may have changed. Two equal signatures mean "nothing to reconnect for".
struct NetworkSignature: Equatable {
    /// `"<interface> <address>"` for every usable IPv4 address.
    let ipv4: Set<String>
    /// Interfaces that hold a global IPv6 address. The addresses stay out, so
    /// privacy-address rotation is not a change.
    let ipv6Interfaces: Set<String>

    /// No usable address at all: nothing to connect over.
    var isEmpty: Bool {
        ipv4.isEmpty && ipv6Interfaces.isEmpty
    }

    init(addresses: [InterfaceAddress]) {
        var v4 = Set<String>()
        var v6 = Set<String>()
        for entry in addresses where entry.isUp && !entry.isLoopback {
            switch entry.family {
            case .ipv4:
                v4.insert("\(entry.interface) \(entry.address)")
            case .ipv6:
                if !Self.isLinkLocalIPv6(entry.address) {
                    v6.insert(entry.interface)
                }
            }
        }
        ipv4 = v4
        ipv6Interfaces = v6
    }

    /// What differs from `old`, removed entries first, for the diagnostic log:
    /// `-utun4 100.106.228.126, +en0 10.0.0.7, +en0 ipv6`. Empty when equal.
    func describeChanges(from old: NetworkSignature) -> String {
        var parts: [String] = []
        parts += old.ipv4.subtracting(ipv4).sorted().map { "-\($0)" }
        parts += old.ipv6Interfaces.subtracting(ipv6Interfaces).sorted().map { "-\($0) ipv6" }
        parts += ipv4.subtracting(old.ipv4).sorted().map { "+\($0)" }
        parts += ipv6Interfaces.subtracting(old.ipv6Interfaces).sorted().map { "+\($0) ipv6" }
        return parts.joined(separator: ", ")
    }

    /// `fe80::/10`.
    private static func isLinkLocalIPv6(_ address: String) -> Bool {
        let lower = address.lowercased()
        return ["fe8", "fe9", "fea", "feb"].contains { lower.hasPrefix($0) }
    }

    /// The signature of this Mac right now. A failed `getifaddrs` reads as no network.
    static func current() -> NetworkSignature {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0 else {
            return NetworkSignature(addresses: [])
        }
        defer { freeifaddrs(head) }

        var entries: [InterfaceAddress] = []
        var cursor = head
        while let entry = cursor {
            cursor = entry.pointee.ifa_next
            guard let sa = entry.pointee.ifa_addr else { continue }

            let family: InterfaceAddress.Family
            switch Int32(sa.pointee.sa_family) {
            case AF_INET:
                family = .ipv4
            case AF_INET6:
                family = .ipv6
            default:
                continue
            }
            guard let address = numericHost(sa) else { continue }

            let flags = Int32(bitPattern: entry.pointee.ifa_flags)
            entries.append(
                InterfaceAddress(
                    interface: String(cString: entry.pointee.ifa_name),
                    family: family,
                    address: address,
                    isUp: flags & IFF_UP != 0 && flags & IFF_RUNNING != 0,
                    isLoopback: flags & IFF_LOOPBACK != 0
                )
            )
        }
        return NetworkSignature(addresses: entries)
    }

    private static func numericHost(_ sa: UnsafeMutablePointer<sockaddr>) -> String? {
        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        return host.withUnsafeMutableBufferPointer { buffer -> String? in
            guard let base = buffer.baseAddress else { return nil }
            let rc = getnameinfo(
                sa,
                socklen_t(sa.pointee.sa_len),
                base,
                socklen_t(buffer.count),
                nil,
                0,
                NI_NUMERICHOST
            )
            return rc == 0 ? String(cString: base) : nil
        }
    }
}

/// Turns a stream of signatures into one "the network changed" call per settled change.
///
/// The first signature is the baseline. A different one starts (or restarts) a
/// quiet period; when it ends, `onChange` runs once, unless there is no network
/// left to connect over. `onChange` gets what changed since the last report.
@MainActor
final class NetworkChangeDebouncer {
    /// Reported when the addresses moved and came back within one quiet period.
    static let flapDescription = "addresses changed and changed back"

    typealias Cancel = @MainActor () -> Void
    /// Runs `work` on the main actor after `delay` seconds; the result cancels it.
    typealias Scheduler = @MainActor (
        _ delay: TimeInterval,
        _ work: @escaping @MainActor @Sendable () -> Void
    ) -> Cancel

    private let quietPeriod: TimeInterval
    private let schedule: Scheduler
    private let onChange: @MainActor (String) -> Void
    /// The latest signature seen.
    private var last: NetworkSignature?
    /// The signature as of the baseline or the last report.
    private var reported: NetworkSignature?
    private var cancelPending: Cancel?

    init(
        quietPeriod: TimeInterval = 1.0,
        schedule: Scheduler? = nil,
        onChange: @escaping @MainActor (String) -> Void
    ) {
        self.quietPeriod = quietPeriod
        self.schedule = schedule ?? Self.mainQueueScheduler
        self.onChange = onChange
    }

    func observe(_ signature: NetworkSignature) {
        guard let previous = last else {
            last = signature
            reported = signature
            return
        }
        guard signature != previous else { return }
        last = signature

        cancelPending?()
        cancelPending = schedule(quietPeriod) { [weak self] in
            guard let self else { return }
            self.cancelPending = nil
            guard let latest = self.last, !latest.isEmpty else { return }
            let changes = latest.describeChanges(from: self.reported ?? latest)
            self.reported = latest
            self.onChange(changes.isEmpty ? NetworkChangeDebouncer.flapDescription : changes)
        }
    }

    private static let mainQueueScheduler: Scheduler = { delay, work in
        let item = DispatchWorkItem {
            MainActor.assumeIsolated {
                work()
            }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + delay, execute: item)
        return { item.cancel() }
    }
}

/// Calls `onEvent` whenever the kernel reports a routing or interface change.
///
/// A routing socket reports every address change on every interface, including a
/// split-tunnel VPN going away. The messages are drained, not parsed: the caller
/// compares `NetworkSignature`s to learn whether anything relevant changed.
final class RouteChangeWatcher {
    private let source: DispatchSourceRead

    /// `nil` when the routing socket cannot be opened.
    init?(onEvent: @escaping @Sendable () -> Void) {
        let fd = socket(AF_ROUTE, SOCK_RAW, 0)
        guard fd >= 0 else { return nil }
        let flags = fcntl(fd, F_GETFL)
        guard flags != -1, fcntl(fd, F_SETFL, flags | O_NONBLOCK) != -1 else {
            close(fd)
            return nil
        }

        let queue = DispatchQueue(label: "com.pentimento.pvault-mac.route-watch", qos: .utility)
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        source.setEventHandler {
            let capacity = 4096
            var buffer = [UInt8](repeating: 0, count: capacity)
            while read(fd, &buffer, capacity) > 0 {}
            onEvent()
        }
        source.setCancelHandler {
            close(fd)
        }
        source.resume()
        self.source = source
    }

    deinit {
        source.cancel()
    }
}

/// Reports a settled change of this Mac's addresses (Wi-Fi switch, VPN up or down).
@MainActor
final class NetworkChangeMonitor {
    private let debouncer: NetworkChangeDebouncer
    private var watcher: RouteChangeWatcher?

    /// `onChange` gets what changed, as `NetworkSignature.describeChanges` writes it.
    init(onChange: @escaping @MainActor (String) -> Void) {
        debouncer = NetworkChangeDebouncer(onChange: onChange)
    }

    func start() {
        guard watcher == nil else { return }
        debouncer.observe(NetworkSignature.current())
        watcher = RouteChangeWatcher { [weak self] in
            DispatchQueue.main.async {
                MainActor.assumeIsolated {
                    self?.routeDidChange()
                }
            }
        }
    }

    private func routeDidChange() {
        debouncer.observe(NetworkSignature.current())
    }
}
