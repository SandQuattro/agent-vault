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

typealias PolicyClientRunnerError = HelperProcessError

// MARK: - policy-client runner

/// Drives `Contents/MacOS/pvault policy-client` over NDJSON (one process per session).
@MainActor
final class PolicyClientRunner: PolicyClientRunning {
    /// A stdout line larger than this is a protocol error (`loaded` stays far below it).
    nonisolated private static let maxLineBytes = 16 * 1_048_576

    private let process: NDJSONHelperProcess<PolicyClientEvent>

    convenience init() {
        self.init(executableURL: Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/pvault"))
    }

    init(executableURL: URL) {
        self.process = NDJSONHelperProcess(
            executableURL: executableURL,
            maxLineBytes: Self.maxLineBytes,
            queueLabel: "com.pentimento.pvault-mac.policy-client",
            decode: { PolicyClientRunner.decodeEvent($0) },
            overflow: { maxLine in
                .error(PolicyClientErrorInfo(
                    code: "protocol_error",
                    message: "policy-client output line exceeds \(maxLine) bytes"
                ))
            }
        )
    }

    var isRunning: Bool {
        process.isRunning
    }

    func start(
        arguments: [String],
        initLine: inout [UInt8],
        onEvent: @escaping @MainActor (PolicyClientEvent) -> Void,
        onExit: @escaping @MainActor (Int32, String?) -> Void
    ) throws {
        try process.start(arguments: arguments, firstLine: &initLine, onEvent: onEvent, onExit: onExit)
    }

    func send(_ command: PolicyClientCommand) {
        // Encoded on the serial write queue, off the main actor (large `preview` commands).
        process.writeLine(producing: { () -> Data? in
            guard var data = try? JSONEncoder().encode(command) else { return nil }
            data.append(0x0A)
            return data
        })
    }

    func closeStdin() {
        process.closeStdin()
    }

    func terminate() {
        process.terminate()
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
        _ = line.withUnsafeBytes { helperPipeWriteAll(fd: fd, bytes: $0) }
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
