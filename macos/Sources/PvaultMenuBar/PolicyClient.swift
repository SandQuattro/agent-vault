import Darwin
import Foundation

// MARK: - Protocols (faked in DraftMergeTests)

/// One `pvault policy-client` child process.
@MainActor
protocol PolicyClientRunning: AnyObject {
    /// Spawns the helper and writes `initLine` (the caller zeroes it afterwards).
    /// Events arrive FIFO on the main actor; `onExit` is called once, with the
    /// last stderr line, after stdout and stderr are drained.
    func start(
        arguments: [String],
        initLine: inout [UInt8],
        onEvent: @escaping @MainActor (PolicyClientEvent) -> Void,
        onExit: @escaping @MainActor (Int32, String?) -> Void
    ) throws
    func send(_ command: PolicyClientCommand)
    func closeStdin()
    func terminate()
    var isRunning: Bool { get }
}

/// The advisory `pvault policy-check` evaluator.
protocol PolicyChecking: Sendable {
    func check(_ input: PolicyCheckInput) async -> Result<PolicyCheckResult, PolicyCheckError>
}

struct PolicyCheckError: Error, Equatable, Sendable {
    let message: String
}

enum PolicyClientRunnerError: Error, LocalizedError, Equatable {
    case missingExecutable(String)

    var errorDescription: String? {
        switch self {
        case .missingExecutable(let path):
            return "pvault binary missing or not executable at \(path)"
        }
    }
}

/// Writes all of `bytes` to `fd`, retrying on `EINTR`. Returns `false` on any other error
/// (for example `EPIPE` once the child has exited; `F_SETNOSIGPIPE` is set on the fd).
private func policyPipeWriteAll(fd: Int32, bytes: UnsafeRawBufferPointer) -> Bool {
    guard var cursor = bytes.baseAddress else { return true }
    var remaining = bytes.count
    while remaining > 0 {
        let written = Darwin.write(fd, cursor, remaining)
        if written < 0 {
            if errno == EINTR {
                continue
            }
            return false
        }
        if written == 0 {
            return false
        }
        cursor = cursor.advanced(by: written)
        remaining -= written
    }
    return true
}

// MARK: - policy-client runner

/// Drives `Contents/MacOS/pvault policy-client` over NDJSON (one process per session).
@MainActor
final class PolicyClientRunner: PolicyClientRunning {
    /// A stdout line larger than this is a protocol error (`loaded` stays far below it).
    nonisolated private static let maxLineBytes = 16 * 1_048_576
    /// How long `onExit` waits for stdout/stderr EOF after the process exited.
    nonisolated private static let exitDrainGraceSecs: Double = 2

    private let executableURL: URL
    private var process: Process?
    private var stdinHandle: FileHandle?
    private var generation: UInt64 = 0
    private var onEvent: (@MainActor (PolicyClientEvent) -> Void)?
    private var onExit: (@MainActor (Int32, String?) -> Void)?
    private var lastStderrLine: String?
    private var stdoutClosed = false
    private var stderrClosed = false
    private var exitStatus: Int32?

    private let ioQueue = DispatchQueue(
        label: "com.pentimento.pvault-mac.policy-client-io",
        qos: .userInitiated,
        attributes: .concurrent
    )
    /// Serializes stdin writes and the stdin close (large `preview` commands stay off main).
    private let writeQueue = DispatchQueue(
        label: "com.pentimento.pvault-mac.policy-client-write",
        qos: .userInitiated
    )

    convenience init() {
        self.init(executableURL: Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/pvault"))
    }

    init(executableURL: URL) {
        self.executableURL = executableURL
    }

    var isRunning: Bool {
        process?.isRunning == true
    }

    func start(
        arguments: [String],
        initLine: inout [UInt8],
        onEvent: @escaping @MainActor (PolicyClientEvent) -> Void,
        onExit: @escaping @MainActor (Int32, String?) -> Void
    ) throws {
        terminate()

        guard FileManager.default.isExecutableFile(atPath: executableURL.path) else {
            throw PolicyClientRunnerError.missingExecutable(executableURL.path)
        }

        let proc = Process()
        proc.executableURL = executableURL
        proc.arguments = arguments

        let stdinPipe = Pipe()
        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()
        proc.standardInput = stdinPipe
        proc.standardOutput = stdoutPipe
        proc.standardError = stderrPipe

        generation &+= 1
        let gen = generation

        proc.terminationHandler = { [weak self] terminated in
            let status = terminated.terminationStatus
            DispatchQueue.main.async { [weak self] in
                MainActor.assumeIsolated {
                    self?.handleTermination(generation: gen, status: status)
                }
            }
        }

        try proc.run()

        process = proc
        self.onEvent = onEvent
        self.onExit = onExit
        lastStderrLine = nil
        stdoutClosed = false
        stderrClosed = false
        exitStatus = nil

        let writeHandle = stdinPipe.fileHandleForWriting
        _ = fcntl(writeHandle.fileDescriptor, F_SETNOSIGPIPE, 1)
        stdinHandle = writeHandle

        // Close parent-side child endpoints so EOF propagates cleanly.
        try? stdinPipe.fileHandleForReading.close()
        try? stdoutPipe.fileHandleForWriting.close()
        try? stderrPipe.fileHandleForWriting.close()

        startReadingLines(from: stdoutPipe.fileHandleForReading, generation: gen, isStderr: false)
        startReadingLines(from: stderrPipe.fileHandleForReading, generation: gen, isStderr: true)

        // The init line is written straight from the caller's buffer (no String/Data copy),
        // then zeroed here as well as by the caller.
        let fd = writeHandle.fileDescriptor
        _ = initLine.withUnsafeBytes { policyPipeWriteAll(fd: fd, bytes: $0) }
        KeychainStore.zeroBytes(&initLine)
        // A failed write means the child already exited; its exit status and stderr
        // reach `onExit`.
    }

    func send(_ command: PolicyClientCommand) {
        guard let handle = stdinHandle else { return }
        let fd = handle.fileDescriptor
        writeQueue.async {
            // The handle is closed only on this serial queue, after every queued write.
            withExtendedLifetime(handle) {
                guard var data = try? JSONEncoder().encode(command) else { return }
                data.append(0x0A)
                _ = data.withUnsafeBytes { policyPipeWriteAll(fd: fd, bytes: $0) }
            }
        }
    }

    func closeStdin() {
        guard let handle = stdinHandle else { return }
        stdinHandle = nil
        writeQueue.async {
            try? handle.close()
        }
    }

    func terminate() {
        generation &+= 1
        onEvent = nil
        onExit = nil
        closeStdin()
        if let proc = process {
            proc.terminationHandler = nil
            if proc.isRunning {
                proc.terminate()
            }
        }
        process = nil
    }

    // MARK: - Private I/O

    private func startReadingLines(from handle: FileHandle, generation gen: UInt64, isStderr: Bool) {
        let maxLine = Self.maxLineBytes
        ioQueue.async { [weak self] in
            var buffer = Data()
            var overflow = false

            func deliver(_ line: Data) {
                if line.isEmpty {
                    return
                }
                if isStderr {
                    let text = String(decoding: line, as: UTF8.self)
                    DispatchQueue.main.async { [weak self] in
                        MainActor.assumeIsolated {
                            self?.handleStderrLine(generation: gen, line: text)
                        }
                    }
                } else {
                    let event = PolicyClientRunner.decodeEvent(line)
                    // FIFO main-queue delivery so events never reorder.
                    DispatchQueue.main.async { [weak self] in
                        MainActor.assumeIsolated {
                            self?.handleEvent(generation: gen, event: event)
                        }
                    }
                }
            }

            readLoop: while true {
                let chunk = handle.availableData
                if chunk.isEmpty {
                    break
                }
                var searchFrom = buffer.endIndex
                buffer.append(chunk)
                var lineStart = buffer.startIndex
                while let nl = buffer[searchFrom..<buffer.endIndex].firstIndex(of: 0x0A) {
                    var lineEnd = nl
                    if lineEnd > lineStart && buffer[lineEnd - 1] == 0x0D {
                        lineEnd -= 1
                    }
                    deliver(Data(buffer[lineStart..<lineEnd]))
                    lineStart = nl + 1
                    searchFrom = lineStart
                }
                if lineStart > buffer.startIndex {
                    buffer = Data(buffer[lineStart..<buffer.endIndex])
                }
                if buffer.count > maxLine {
                    overflow = true
                    buffer = Data()
                    break readLoop
                }
            }

            if overflow {
                if !isStderr {
                    let event = PolicyClientEvent.error(PolicyClientErrorInfo(
                        code: "protocol_error",
                        message: "policy-client output line exceeds \(maxLine) bytes"
                    ))
                    DispatchQueue.main.async { [weak self] in
                        MainActor.assumeIsolated {
                            self?.handleEvent(generation: gen, event: event)
                        }
                    }
                }
            } else if !buffer.isEmpty {
                deliver(buffer)
            }
            try? handle.close()

            DispatchQueue.main.async { [weak self] in
                MainActor.assumeIsolated {
                    self?.handleStreamClosed(generation: gen, isStderr: isStderr)
                }
            }
        }
    }

    nonisolated static func decodeEvent(_ line: Data) -> PolicyClientEvent {
        do {
            return try JSONDecoder().decode(PolicyClientEvent.self, from: line)
        } catch {
            return .error(PolicyClientErrorInfo(
                code: "protocol_error",
                message: "undecodable policy-client output"
            ))
        }
    }

    private func handleEvent(generation gen: UInt64, event: PolicyClientEvent) {
        guard gen == generation, let onEvent else { return }
        onEvent(event)
    }

    private func handleStderrLine(generation gen: UInt64, line: String) {
        guard gen == generation else { return }
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        lastStderrLine = String(trimmed.prefix(1000))
    }

    private func handleStreamClosed(generation gen: UInt64, isStderr: Bool) {
        guard gen == generation else { return }
        if isStderr {
            stderrClosed = true
        } else {
            stdoutClosed = true
        }
        finishIfDone(generation: gen, force: false)
    }

    private func handleTermination(generation gen: UInt64, status: Int32) {
        guard gen == generation else { return }
        exitStatus = status
        closeStdin()
        finishIfDone(generation: gen, force: false)
        guard onExit != nil else { return }
        // A grandchild holding the pipes open must not delay `onExit` forever.
        DispatchQueue.main.asyncAfter(deadline: .now() + Self.exitDrainGraceSecs) { [weak self] in
            MainActor.assumeIsolated {
                self?.finishIfDone(generation: gen, force: true)
            }
        }
    }

    private func finishIfDone(generation gen: UInt64, force: Bool) {
        guard gen == generation, let status = exitStatus else { return }
        guard force || (stdoutClosed && stderrClosed) else { return }
        let callback = onExit
        let stderrLine = lastStderrLine
        generation &+= 1
        onEvent = nil
        onExit = nil
        process = nil
        callback?(status, stderrLine)
    }
}

// MARK: - policy-check runner

/// Runs `pvault policy-check` once per input on a GCD queue (never on the cooperative pool).
struct PolicyCheckRunner: PolicyChecking {
    private static let timeoutSecs: Double = 15

    let executableURL: URL

    init() {
        self.init(executableURL: Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/pvault"))
    }

    init(executableURL: URL) {
        self.executableURL = executableURL
    }

    func check(_ input: PolicyCheckInput) async -> Result<PolicyCheckResult, PolicyCheckError> {
        let payload: Data
        do {
            payload = try JSONEncoder().encode(input)
        } catch {
            return .failure(PolicyCheckError(message: "cannot encode policy-check input"))
        }
        let exeURL = executableURL
        // The helper blocks on pipes and DispatchGroup.wait(), so run it on a GCD queue
        // instead of a Swift concurrency cooperative thread.
        return await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                continuation.resume(returning: Self.run(exeURL: exeURL, payload: payload))
            }
        }
    }

    private static func run(exeURL: URL, payload: Data) -> Result<PolicyCheckResult, PolicyCheckError> {
        guard FileManager.default.isExecutableFile(atPath: exeURL.path) else {
            return .failure(PolicyCheckError(message: "pvault binary missing or not executable at \(exeURL.path)"))
        }

        let proc = Process()
        proc.executableURL = exeURL
        proc.arguments = ["policy-check"]

        let stdinPipe = Pipe()
        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()
        proc.standardInput = stdinPipe
        proc.standardOutput = stdoutPipe
        proc.standardError = stderrPipe

        do {
            try proc.run()
        } catch {
            return .failure(PolicyCheckError(message: "failed to run pvault policy-check: \(error.localizedDescription)"))
        }

        try? stdinPipe.fileHandleForReading.close()
        try? stdoutPipe.fileHandleForWriting.close()
        try? stderrPipe.fileHandleForWriting.close()

        let writeHandle = stdinPipe.fileHandleForWriting
        _ = fcntl(writeHandle.fileDescriptor, F_SETNOSIGPIPE, 1)

        // Read stdout and stderr concurrently to prevent pipe buffer deadlocks.
        final class OutputBox: @unchecked Sendable {
            var data = Data()
        }
        let outBox = OutputBox()
        let errBox = OutputBox()
        let group = DispatchGroup()
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            outBox.data = stdoutPipe.fileHandleForReading.readDataToEndOfFile()
            try? stdoutPipe.fileHandleForReading.close()
            group.leave()
        }
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            errBox.data = stderrPipe.fileHandleForReading.readDataToEndOfFile()
            try? stderrPipe.fileHandleForReading.close()
            group.leave()
        }

        let watchdog = DispatchWorkItem {
            if proc.isRunning {
                proc.terminate()
            }
        }
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + timeoutSecs, execute: watchdog)

        var line = payload
        line.append(0x0A)
        let fd = writeHandle.fileDescriptor
        _ = line.withUnsafeBytes { policyPipeWriteAll(fd: fd, bytes: $0) }
        try? writeHandle.close()

        group.wait()
        proc.waitUntilExit()
        watchdog.cancel()

        let errText = String(decoding: errBox.data, as: UTF8.self)
        let lastErrLine = errText
            .split(whereSeparator: { $0.isNewline })
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .last(where: { !$0.isEmpty })

        guard proc.terminationStatus == 0 else {
            return .failure(PolicyCheckError(message: lastErrLine ?? "policy-check exited with status \(proc.terminationStatus)"))
        }
        do {
            return .success(try JSONDecoder().decode(PolicyCheckResult.self, from: outBox.data))
        } catch {
            return .failure(PolicyCheckError(message: "invalid policy-check output"))
        }
    }
}

// MARK: - Arguments and the init line

enum PolicyClientArgs {
    /// `policy-client --ssh <t> --remote-bin <b> [--kdf-pin <p>]`. Never carries the password.
    static func arguments(sshTarget: String, remoteBin: String, kdfPin: String?) -> [String] {
        var args = ["policy-client", "--ssh", sshTarget, "--remote-bin", remoteBin]
        if let kdfPin, !kdfPin.isEmpty {
            args.append(contentsOf: ["--kdf-pin", kdfPin])
        }
        return args
    }
}

enum PolicyInitLine {
    private static let prefix: [UInt8] = Array("{\"cmd\":\"init\",\"password_hex\":\"".utf8)
    private static let suffix: [UInt8] = Array("\"}\n".utf8)

    /// `{"cmd":"init","password_hex":"<lowercase hex>"}\n` in a single byte buffer sized
    /// exactly up front (no reallocation copies). The intermediate hex buffer is zeroed;
    /// no `String` or `Data` ever holds the password or its hex. The caller zeroes the result.
    static func build(password: UnsafeBufferPointer<UInt8>) -> [UInt8] {
        var hex = EngineController.hexEncode(password)
        defer { KeychainStore.zeroBytes(&hex) }
        var out = [UInt8]()
        out.reserveCapacity(prefix.count + hex.count + suffix.count)
        out.append(contentsOf: prefix)
        out.append(contentsOf: hex)
        out.append(contentsOf: suffix)
        return out
    }
}
