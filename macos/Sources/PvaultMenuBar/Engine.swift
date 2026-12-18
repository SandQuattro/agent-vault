import AppKit
import Darwin
import Foundation

/// Owns a `NotificationCenter` observer token and unregisters it safely in `deinit`
/// without touching main-actor state.
private final class NotificationObserverBox {
    private let center: NotificationCenter
    private let token: NSObjectProtocol

    init(
        center: NotificationCenter,
        name: Notification.Name,
        queue: OperationQueue? = .main,
        using block: @escaping @Sendable (Notification) -> Void
    ) {
        self.center = center
        self.token = center.addObserver(forName: name, object: nil, queue: queue, using: block)
    }

    deinit {
        center.removeObserver(token)
    }
}

/// Drives the bundled `Contents/MacOS/pvault approver-client` child process over NDJSON.
@MainActor
final class EngineController: ObservableObject {
    private static let restartBackoffSecs: [UInt64] = [1, 2, 5, 30]
    private static let maxHistory = 10
    private static let maxStderrLines = 50
    nonisolated private static let hexDigits: [UInt8] = Array("0123456789abcdef".utf8)

    @Published private(set) var state: EngineState?
    @Published private(set) var pending: [String: ApprovalView] = [:]
    @Published private(set) var history: [ResolvedRecord] = []
    @Published private(set) var status: (locked: Bool, ttl: UInt64?)?
    @Published private(set) var stderrTail: [String] = []
    @Published private(set) var approver: ApproverInfo?
    @Published private(set) var lastActionError: String?
    @Published private(set) var inFlightIds: Set<String> = []

    var onRequested: ((ApprovalView) -> Void)?
    var onResolved: ((String) -> Void)?
    var onSnapshot: ((Set<String>) -> Void)?
    var onResult: ((String, String, Bool, String?, String?) -> Void)?
    var onRestartRequested: (() -> Void)?

    private var process: Process?
    private var stdinHandle: FileHandle?
    private var generation: UInt64 = 0
    private var backoffIndex = 0
    private var restartTask: Task<Void, Never>?
    private var notifiedIds: Set<String> = []
    private var wakeObserverBox: NotificationObserverBox?
    private var networkMonitor: NetworkChangeMonitor?

    private let ioQueue = DispatchQueue(
        label: "com.pentimento.pvault-mac.engine-io",
        qos: .userInitiated,
        attributes: .concurrent
    )

    init() {
        wakeObserverBox = NotificationObserverBox(
            center: NSWorkspace.shared.notificationCenter,
            name: NSWorkspace.didWakeNotification,
            queue: .main
        ) { [weak self] _ in
            DispatchQueue.main.async {
                MainActor.assumeIsolated {
                    self?.reconnect()
                }
            }
        }

        let monitor = NetworkChangeMonitor { [weak self] changes in
            self?.networkDidChange(changes)
        }
        monitor.start()
        networkMonitor = monitor
    }

    var isProcessRunning: Bool {
        process?.isRunning == true
    }

    var isReady: Bool {
        if case .ready = state {
            return true
        }
        return false
    }

    static var pvaultExecutableURL: URL {
        Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/pvault")
    }

    var sortedPending: [ApprovalView] {
        pending.values.sorted { lhs, rhs in
            if lhs.deadlineUnix != rhs.deadlineUnix {
                return lhs.deadlineUnix < rhs.deadlineUnix
            }
            return lhs.id < rhs.id
        }
    }

    func start(seed: [UInt8], settings: AppSettings) {
        let buf = SeedBuffer(copying: seed)
        defer { buf.wipe() }
        start(seedBuffer: buf, settings: settings)
    }

    func start(seedBuffer: SeedBuffer, settings: AppSettings) {
        stop()

        guard settings.isEngineConfigValid else {
            state = nil
            approver = nil
            status = nil
            return
        }

        let exeURL = Self.pvaultExecutableURL
        guard FileManager.default.isExecutableFile(atPath: exeURL.path) else {
            appendStderr("pvault binary missing or not executable at \(exeURL.path)")
            state = .disconnected(reason: "missing pvault helper binary", retryInSecs: 30)
            scheduleRestart()
            return
        }

        let proc = Process()
        proc.executableURL = exeURL
        proc.arguments = [
            "approver-client",
            "--ssh", settings.sshTarget,
            "--remote-bin", settings.remoteBin,
            "--name", settings.approverName,
            "--init-seed-stdin",
        ]

        let stdinPipe = Pipe()
        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()
        proc.standardInput = stdinPipe
        proc.standardOutput = stdoutPipe
        proc.standardError = stderrPipe

        generation &+= 1
        let gen = generation

        proc.terminationHandler = { [weak self] terminated in
            let code = terminated.terminationStatus
            let reason = terminated.terminationReason
            DispatchQueue.main.async {
                MainActor.assumeIsolated {
                    self?.handleProcessExit(generation: gen, status: code, reason: reason)
                }
            }
        }

        do {
            try proc.run()
        } catch {
            appendStderr("failed to launch pvault approver-client: \(error.localizedDescription)")
            state = .disconnected(reason: error.localizedDescription, retryInSecs: nextBackoffSecs())
            scheduleRestart()
            return
        }

        process = proc
        let writeHandle = stdinPipe.fileHandleForWriting
        _ = fcntl(writeHandle.fileDescriptor, F_SETNOSIGPIPE, 1)
        stdinHandle = writeHandle
        state = .connecting
        lastActionError = nil

        // Close parent-side child endpoints so EOF propagates cleanly.
        try? stdinPipe.fileHandleForReading.close()
        try? stdoutPipe.fileHandleForWriting.close()
        try? stderrPipe.fileHandleForWriting.close()

        // Hex-encode the 32-byte seed into a single-owner byte buffer, write the init NDJSON line,
        // and immediately zero both buffers.
        var hexBuf = seedBuffer.withUnsafeBytes { Self.hexEncode($0) }
        var lineBuf = [UInt8]()
        lineBuf.reserveCapacity(32 + hexBuf.count)
        lineBuf.append(contentsOf: "{\"cmd\":\"init\",\"seed_hex\":\"".utf8)
        lineBuf.append(contentsOf: hexBuf)
        lineBuf.append(contentsOf: "\"}\n".utf8)
        defer {
            KeychainStore.zeroBytes(&hexBuf)
            KeychainStore.zeroBytes(&lineBuf)
        }

        do {
            try writeHandle.write(contentsOf: lineBuf)
        } catch {
            appendStderr("failed to write init line to approver-client: \(error.localizedDescription)")
        }

        startReadingLines(from: stdoutPipe.fileHandleForReading, generation: gen, isStderr: false)
        startReadingLines(from: stderrPipe.fileHandleForReading, generation: gen, isStderr: true)
    }

    func stop() {
        generation &+= 1
        restartTask?.cancel()
        restartTask = nil

        if let handle = stdinHandle {
            try? handle.close()
        }
        stdinHandle = nil

        if let proc = process {
            proc.terminationHandler = nil
            if proc.isRunning {
                proc.terminate()
            }
        }
        process = nil
        inFlightIds.removeAll()
    }

    func markInFlight(_ id: String) {
        inFlightIds.insert(id)
    }

    func clearInFlight(_ id: String) {
        inFlightIds.remove(id)
    }

    func send(_ cmd: EngineCmd) {
        guard let handle = stdinHandle else {
            switch cmd {
            case .approve(let id):
                inFlightIds.remove(id)
                lastActionError = "approve \(id): engine is not connected"
            case .deny(let id):
                inFlightIds.remove(id)
                lastActionError = "deny \(id): engine is not connected"
            case .initSeed, .reconnect:
                break
            }
            return
        }
        switch cmd {
        case .approve(let id), .deny(let id):
            inFlightIds.insert(id)
        case .initSeed, .reconnect:
            break
        }
        do {
            var data = try JSONEncoder().encode(cmd)
            data.append(0x0A)
            try handle.write(contentsOf: data)
        } catch {
            switch cmd {
            case .approve(let id), .deny(let id):
                inFlightIds.remove(id)
            case .initSeed, .reconnect:
                break
            }
            let msg = "failed to write command to approver-client: \(error.localizedDescription)"
            appendStderr(msg)
            lastActionError = msg
        }
    }

    func reconnect() {
        guard process?.isRunning == true else { return }
        send(.reconnect)
    }

    /// This Mac's addresses changed (Wi-Fi switch, VPN up or down), so the route to
    /// the host may be different now. Ask the helper for a fresh ssh connection
    /// instead of waiting for ssh keepalives to notice a dead link. `changes` says
    /// which addresses came or went; it goes to the diagnostic log with the time,
    /// so a reconnect can be traced to its cause.
    func networkDidChange(_ changes: String) {
        guard process?.isRunning == true else { return }
        let time = Self.clockFormatter.string(from: Date())
        appendStderr("\(time) network changed (\(changes)); reconnecting")
        reconnect()
    }

    private static let clockFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "HH:mm:ss"
        return formatter
    }()

    func clearPending() {
        pending.removeAll()
        notifiedIds.removeAll()
        inFlightIds.removeAll()
        onSnapshot?(Set())
    }

    func resetBackoff() {
        backoffIndex = 0
    }

    // MARK: - Private I/O & Event Dispatch

    private func startReadingLines(from handle: FileHandle, generation gen: UInt64, isStderr: Bool) {
        ioQueue.async { [weak self] in
            var buffer = Data()
            while true {
                let chunk = handle.availableData
                if chunk.isEmpty {
                    break
                }
                buffer.append(chunk)
                while let nl = buffer.firstIndex(of: 0x0A) {
                    var lineData = buffer[buffer.startIndex..<nl]
                    if lineData.last == 0x0D {
                        lineData = lineData.dropLast()
                    }
                    let copy = Data(lineData)
                    buffer.removeSubrange(buffer.startIndex...nl)
                    // Use FIFO DispatchQueue.main.async so stdout events never reorder.
                    DispatchQueue.main.async {
                        MainActor.assumeIsolated {
                            if isStderr {
                                self?.handleStderrLine(generation: gen, data: copy)
                            } else {
                                self?.handleStdoutLine(generation: gen, data: copy)
                            }
                        }
                    }
                }
            }
            if !buffer.isEmpty {
                let copy = buffer
                DispatchQueue.main.async {
                    MainActor.assumeIsolated {
                        if isStderr {
                            self?.handleStderrLine(generation: gen, data: copy)
                        } else {
                            self?.handleStdoutLine(generation: gen, data: copy)
                        }
                    }
                }
            }
            try? handle.close()
        }
    }

    private func handleStderrLine(generation gen: UInt64, data: Data) {
        guard gen == generation else { return }
        let line = String(decoding: data, as: UTF8.self)
        appendStderr(line)
    }

    private func handleStdoutLine(generation gen: UInt64, data: Data) {
        guard gen == generation, !data.isEmpty else { return }
        do {
            let event = try JSONDecoder().decode(EngineEvent.self, from: data)
            handleEvent(event)
        } catch {
            let preview = String(decoding: data.prefix(200), as: UTF8.self)
            appendStderr("ndjson decode error: \(error.localizedDescription) (\(preview))")
        }
    }

    func handleEvent(_ event: EngineEvent) {
        switch event {
        case .state(let newState):
            state = newState
            switch newState {
            case .ready(let info, let ttl):
                approver = info
                status = (locked: false, ttl: ttl)
                backoffIndex = 0
                lastActionError = nil
            case .locked:
                status = (locked: true, ttl: nil)
                pending.removeAll()
                notifiedIds.removeAll()
                inFlightIds.removeAll()
                onSnapshot?(Set())
            case .connecting, .disconnected, .authFailed:
                break
            }

        case .status(let locked, let ttl, _):
            status = (locked: locked, ttl: ttl)

        case .snapshot(let items):
            var nextPending: [String: ApprovalView] = [:]
            nextPending.reserveCapacity(items.count)
            for item in items {
                nextPending[item.id] = item
            }
            pending = nextPending
            let snapshotIds = Set(nextPending.keys)
            inFlightIds = inFlightIds.intersection(snapshotIds)
            notifiedIds = notifiedIds.intersection(snapshotIds)
            onSnapshot?(snapshotIds)

            // Post notifications for snapshot items not yet notified.
            for item in items {
                if notifiedIds.insert(item.id).inserted {
                    onRequested?(item)
                }
            }

        case .requested(let view):
            pending[view.id] = view
            if notifiedIds.insert(view.id).inserted {
                onRequested?(view)
            }

        case .resolved(let id, let outcome, let resolvedBy):
            let removed = pending.removeValue(forKey: id)
            notifiedIds.remove(id)
            inFlightIds.remove(id)
            let record = ResolvedRecord(
                approvalId: id,
                tool: removed?.tool,
                outcome: outcome,
                resolvedBy: resolvedBy,
                resolvedAt: Date()
            )
            history.insert(record, at: 0)
            if history.count > Self.maxHistory {
                history.removeLast(history.count - Self.maxHistory)
            }
            onResolved?(id)

        case .result(let cmd, let id, let ok, let code, let message):
            inFlightIds.remove(id)
            if ok {
                lastActionError = nil
            } else {
                let detail = message ?? code ?? "failed"
                lastActionError = "\(cmd) \(id): \(detail)"
            }
            onResult?(cmd, id, ok, code, message)

        case .error(let message):
            appendStderr("engine error: \(message)")
            lastActionError = message
        }
    }

    private func handleProcessExit(generation gen: UInt64, status: Int32, reason: Process.TerminationReason) {
        guard gen == generation else { return }
        if let handle = stdinHandle {
            try? handle.close()
        }
        stdinHandle = nil
        process = nil
        inFlightIds.removeAll()

        let delay = nextBackoffSecs()
        let desc = reason == .uncaughtSignal ? "signal \(status)" : "exit \(status)"
        appendStderr("approver-client exited (\(desc)); restarting in \(delay)s")
        state = .disconnected(reason: "helper exited (\(desc))", retryInSecs: delay)
        scheduleRestart(delaySecs: delay)
    }

    private func nextBackoffSecs() -> UInt64 {
        let idx = min(backoffIndex, Self.restartBackoffSecs.count - 1)
        let delay = Self.restartBackoffSecs[idx]
        if backoffIndex < Self.restartBackoffSecs.count - 1 {
            backoffIndex += 1
        }
        return delay
    }

    private func scheduleRestart(delaySecs: UInt64? = nil) {
        let delay = delaySecs ?? nextBackoffSecs()
        restartTask?.cancel()
        let gen = generation
        restartTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: delay * 1_000_000_000)
            guard let self, !Task.isCancelled, self.generation == gen else { return }
            self.onRestartRequested?()
        }
    }

    func appendDiagnostic(_ line: String) {
        appendStderr(line)
    }

    private func appendStderr(_ line: String) {
        stderrTail.append(line)
        if stderrTail.count > Self.maxStderrLines {
            stderrTail.removeFirst(stderrTail.count - Self.maxStderrLines)
        }
    }

    nonisolated static func hexEncode(_ bytes: [UInt8]) -> [UInt8] {
        bytes.withUnsafeBufferPointer { hexEncode($0) }
    }

    nonisolated static func hexEncode(_ bytes: UnsafeBufferPointer<UInt8>) -> [UInt8] {
        var out = [UInt8]()
        out.reserveCapacity(bytes.count * 2)
        for b in bytes {
            out.append(Self.hexDigits[Int(b >> 4)])
            out.append(Self.hexDigits[Int(b & 0x0F)])
        }
        return out
    }
}
