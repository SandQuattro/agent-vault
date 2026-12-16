import Darwin
import Foundation

// MARK: - Errors and pipe writes

enum HelperProcessError: Error, LocalizedError, Equatable {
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
func helperPipeWriteAll(fd: Int32, bytes: UnsafeRawBufferPointer) -> Bool {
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

// MARK: - NDJSON helper process

/// One `Contents/MacOS/pvault <helper>` child process speaking NDJSON (one per session).
///
/// - The first line (it may carry password hex) is written straight from the caller's
///   buffer and zeroed here as well as by the caller.
/// - Later lines are written on a serial write queue, so stdin writes and the stdin close
///   never reorder and large lines stay off the main actor.
/// - stdout lines are split on LF (a trailing CR is dropped), decoded on the io queue and
///   delivered FIFO on the main actor. A line longer than `maxLineBytes` stops reading and
///   delivers `overflow(maxLineBytes)` as one event.
/// - The last non-empty stderr line is kept. `onExit` is called once, after the process
///   exited and both streams closed, or after a 2 s drain grace.
@MainActor
final class NDJSONHelperProcess<Event: Sendable> {
    /// How long `onExit` waits for stdout/stderr EOF after the process exited.
    nonisolated private static var exitDrainGraceSecs: Double { 2 }

    private let executableURL: URL
    private let maxLineBytes: Int
    private let decode: @Sendable (Data) -> Event
    private let overflow: @Sendable (Int) -> Event

    private var process: Process?
    private var stdinHandle: FileHandle?
    private var generation: UInt64 = 0
    private var onEvent: (@MainActor (Event) -> Void)?
    private var onExit: (@MainActor (Int32, String?) -> Void)?
    private var lastStderrLine: String?
    private var stdoutClosed = false
    private var stderrClosed = false
    private var exitStatus: Int32?

    private let ioQueue: DispatchQueue
    /// Serializes stdin writes and the stdin close.
    private let writeQueue: DispatchQueue

    init(
        executableURL: URL,
        maxLineBytes: Int,
        queueLabel: String,
        decode: @escaping @Sendable (Data) -> Event,
        overflow: @escaping @Sendable (Int) -> Event
    ) {
        self.executableURL = executableURL
        self.maxLineBytes = maxLineBytes
        self.decode = decode
        self.overflow = overflow
        self.ioQueue = DispatchQueue(
            label: queueLabel + "-io",
            qos: .userInitiated,
            attributes: .concurrent
        )
        self.writeQueue = DispatchQueue(
            label: queueLabel + "-write",
            qos: .userInitiated
        )
    }

    var isRunning: Bool {
        process?.isRunning == true
    }

    func start(
        arguments: [String],
        firstLine: inout [UInt8],
        onEvent: @escaping @MainActor (Event) -> Void,
        onExit: @escaping @MainActor (Int32, String?) -> Void
    ) throws {
        terminate()

        guard FileManager.default.isExecutableFile(atPath: executableURL.path) else {
            throw HelperProcessError.missingExecutable(executableURL.path)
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

        // The first line is written straight from the caller's buffer (no String/Data copy),
        // then zeroed here as well as by the caller.
        let fd = writeHandle.fileDescriptor
        _ = firstLine.withUnsafeBytes { helperPipeWriteAll(fd: fd, bytes: $0) }
        KeychainStore.zeroBytes(&firstLine)
        // A failed write means the child already exited; its exit status and stderr
        // reach `onExit`.
    }

    /// Writes one complete line (the caller includes the trailing `\n`) on the serial
    /// write queue.
    func writeLine(_ bytes: [UInt8]) {
        writeLine(producing: { bytes })
    }

    /// Produces one complete line on the serial write queue (off the main actor, so a large
    /// JSON encode never blocks the UI) and writes it. A `nil` result writes nothing.
    func writeLine<Bytes: ContiguousBytes & Sendable>(producing produce: @escaping @Sendable () -> Bytes?) {
        guard let handle = stdinHandle else { return }
        let fd = handle.fileDescriptor
        writeQueue.async {
            // The handle is closed only on this serial queue, after every queued write.
            withExtendedLifetime(handle) {
                guard let bytes = produce() else { return }
                _ = bytes.withUnsafeBytes { helperPipeWriteAll(fd: fd, bytes: $0) }
            }
        }
    }

    /// Moves ownership of a secret-bearing NDJSON line (caller includes `\n`) into a zeroing
    /// box via `swap` (avoiding Swift COW copies), writes it on the serial write queue, and
    /// unconditionally zeroes the buffer in `defer` even if stdin is already closed or writing
    /// fails. On return, `bytes` is empty.
    func writeSecretLine(_ bytes: inout [UInt8]) {
        let box = ZeroingByteBox(moving: &bytes)
        guard let handle = stdinHandle else {
            KeychainStore.zeroBytes(&box.bytes)
            return
        }
        let fd = handle.fileDescriptor
        writeQueue.async {
            defer { KeychainStore.zeroBytes(&box.bytes) }
            withExtendedLifetime(handle) {
                _ = box.bytes.withUnsafeBytes { helperPipeWriteAll(fd: fd, bytes: $0) }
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
        let maxLine = maxLineBytes
        let decode = self.decode
        let overflowEvent = self.overflow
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
                    let event = decode(line)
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
                    let event = overflowEvent(maxLine)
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

    private func handleEvent(generation gen: UInt64, event: Event) {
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

/// Transfers ownership of a secret byte buffer across queues without copy-on-write duplication
/// so the buffer can be zeroed in place after writing to a pipe.
private final class ZeroingByteBox: @unchecked Sendable {
    var bytes: [UInt8]

    init(moving source: inout [UInt8]) {
        var moved: [UInt8] = []
        swap(&moved, &source)
        self.bytes = moved
    }
}
