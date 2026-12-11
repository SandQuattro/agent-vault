import Foundation

// MARK: - Protocol (faked in tests)

/// One `pvault ctl-client` child process.
@MainActor
protocol CtlClientRunning: AnyObject {
    /// Spawns the helper and writes `firstLine` (the caller zeroes it afterwards).
    /// Events arrive FIFO on the main actor; `onExit` is called once, with the
    /// last stderr line, after stdout and stderr are drained.
    func start(
        arguments: [String],
        firstLine: inout [UInt8],
        onEvent: @escaping @MainActor (CtlClientEvent) -> Void,
        onExit: @escaping @MainActor (Int32, String?) -> Void
    ) throws
    func send(_ command: CtlClientCommand)
    func closeStdin()
    func terminate()
    var isRunning: Bool { get }
}

// MARK: - ctl-client runner

/// Drives `Contents/MacOS/pvault ctl-client` over NDJSON (one process per operation).
@MainActor
final class CtlClientRunner: CtlClientRunning {
    /// A stdout line larger than this is a protocol error (an `audit_tail` reply stays
    /// below it).
    nonisolated static let maxLineBytes = 4 * 1_048_576

    private let process: NDJSONHelperProcess<CtlClientEvent>

    convenience init() {
        self.init(executableURL: Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/pvault"))
    }

    init(executableURL: URL) {
        self.process = NDJSONHelperProcess(
            executableURL: executableURL,
            maxLineBytes: Self.maxLineBytes,
            queueLabel: "com.pentimento.pvault-mac.ctl-client",
            decode: { CtlClientRunner.decodeEvent($0) },
            overflow: { maxLine in
                .error(CtlClientErrorInfo(
                    code: "protocol_error",
                    message: "ctl-client output line exceeds \(maxLine) bytes"
                ))
            }
        )
    }

    var isRunning: Bool {
        process.isRunning
    }

    func start(
        arguments: [String],
        firstLine: inout [UInt8],
        onEvent: @escaping @MainActor (CtlClientEvent) -> Void,
        onExit: @escaping @MainActor (Int32, String?) -> Void
    ) throws {
        try process.start(arguments: arguments, firstLine: &firstLine, onEvent: onEvent, onExit: onExit)
    }

    func send(_ command: CtlClientCommand) {
        process.writeLine(command.line)
    }

    func closeStdin() {
        process.closeStdin()
    }

    func terminate() {
        process.terminate()
    }

    nonisolated static func decodeEvent(_ line: Data) -> CtlClientEvent {
        do {
            return try JSONDecoder().decode(CtlClientEvent.self, from: line)
        } catch {
            return .error(CtlClientErrorInfo(
                code: "protocol_error",
                message: "undecodable ctl-client output"
            ))
        }
    }
}

// MARK: - Arguments and password-bearing first lines

enum CtlClientArgs {
    /// `ctl-client --ssh <t> --remote-bin <b> [--kdf-pin <p>]`. Never carries the password.
    static func arguments(sshTarget: String, remoteBin: String, kdfPin: String?) -> [String] {
        var args = ["ctl-client", "--ssh", sshTarget, "--remote-bin", remoteBin]
        if let kdfPin, !kdfPin.isEmpty {
            args.append(contentsOf: ["--kdf-pin", kdfPin])
        }
        return args
    }
}

/// Builds `<prefix><lowercase hex of password><suffix>` in one byte buffer sized exactly up
/// front (no reallocation copies). The intermediate hex buffer is zeroed before returning;
/// no `String` or `Data` ever holds the password or its hex. The caller zeroes the result.
private func ctlSecretLine(
    prefix: [UInt8],
    password: UnsafeBufferPointer<UInt8>,
    suffix: [UInt8],
    intermediateSpy: (([UInt8]) -> Void)?
) -> [UInt8] {
    var hex = EngineController.hexEncode(password)
    var out = [UInt8]()
    out.reserveCapacity(prefix.count + hex.count + suffix.count)
    out.append(contentsOf: prefix)
    out.append(contentsOf: hex)
    out.append(contentsOf: suffix)
    KeychainStore.zeroBytes(&hex)
    // Tests observe the (already zeroed) intermediate; the closure shares its storage.
    intermediateSpy?(hex)
    return out
}

enum CtlInitLine {
    private static let passwordPrefix: [UInt8] = Array("{\"cmd\":\"init\",\"password_hex\":\"".utf8)
    private static let passwordSuffix: [UInt8] = Array("\"}\n".utf8)

    /// `{"cmd":"init"}\n`: plain mode (status, lock), no password.
    static func plain() -> [UInt8] {
        Array("{\"cmd\":\"init\"}\n".utf8)
    }

    /// `{"cmd":"init","password_hex":"<lowercase hex>"}\n` (MAC'd session: +TTL, audit).
    static func build(password: UnsafeBufferPointer<UInt8>) -> [UInt8] {
        build(password: password, intermediateSpy: nil)
    }

    /// `build(password:)` that hands the zeroed hex intermediate to `intermediateSpy`.
    static func build(password: UnsafeBufferPointer<UInt8>, intermediateSpy: (([UInt8]) -> Void)?) -> [UInt8] {
        ctlSecretLine(
            prefix: passwordPrefix,
            password: password,
            suffix: passwordSuffix,
            intermediateSpy: intermediateSpy
        )
    }
}

enum CtlUnlockLine {
    private static let prefix: [UInt8] = Array("{\"cmd\":\"unlock\",\"password_hex\":\"".utf8)

    /// `{"cmd":"unlock","password_hex":"<lowercase hex>","ttl_secs":<n>}\n`.
    static func build(password: UnsafeBufferPointer<UInt8>, ttlSecs: UInt64) -> [UInt8] {
        build(password: password, ttlSecs: ttlSecs, intermediateSpy: nil)
    }

    /// `build(password:ttlSecs:)` that hands the zeroed hex intermediate to `intermediateSpy`.
    static func build(
        password: UnsafeBufferPointer<UInt8>,
        ttlSecs: UInt64,
        intermediateSpy: (([UInt8]) -> Void)?
    ) -> [UInt8] {
        // The TTL is not secret.
        let suffix = Array(("\",\"ttl_secs\":" + String(ttlSecs) + "}\n").utf8)
        return ctlSecretLine(prefix: prefix, password: password, suffix: suffix, intermediateSpy: intermediateSpy)
    }
}
