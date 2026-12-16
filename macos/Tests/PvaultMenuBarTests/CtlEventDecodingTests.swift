import Foundation
import XCTest
@testable import PvaultMenuBar

@MainActor
final class CtlEventDecodingTests: XCTestCase {
    // MARK: - Fixture

    private func fixtureData() throws -> Data {
        let url = try XCTUnwrap(Bundle.module.url(
            forResource: "ctl-client",
            withExtension: "ndjson",
            subdirectory: "Fixtures"
        ), "Missing Fixtures/ctl-client.ndjson in Bundle.module")
        return try Data(contentsOf: url)
    }

    /// Every fixture line as raw bytes, each including its trailing `\n`.
    private func fixtureLineBytes() throws -> [[UInt8]] {
        let bytes = [UInt8](try fixtureData())
        var lines: [[UInt8]] = []
        var start = 0
        for (index, byte) in bytes.enumerated() where byte == 0x0A {
            lines.append(Array(bytes[start...index]))
            start = index + 1
        }
        XCTAssertEqual(start, bytes.count, "fixture must end with a newline")
        return lines
    }

    private func eventLines() throws -> [Data] {
        try fixtureLineBytes()
            .filter { $0.starts(with: Array("{\"event\":".utf8)) }
            .map { Data($0.dropLast()) }
    }

    private static let fingerprint = "1A2B-3C4D-5E6F-7081-92A3-B4C5-D6E7-F809"

    private static let unlockedStatus = CtlStatus(
        locked: false,
        ttlRemainingSecs: 27612,
        mlock: "locked",
        pendingApprovals: 1,
        kdfId: 2,
        weakPassword: false,
        signerFingerprint: fingerprint,
        generation: 42,
        daemonPid: 4242,
        sessionTtlCapSecs: 86400
    )

    private static let lockedStatus = CtlStatus(
        locked: true,
        ttlRemainingSecs: nil,
        mlock: "locked",
        pendingApprovals: 0,
        kdfId: nil,
        weakPassword: nil,
        signerFingerprint: nil,
        generation: nil,
        daemonPid: 4242,
        sessionTtlCapSecs: nil
    )

    private static let auditLines = [
        "{\"seq\":1201,\"ts\":\"2026-12-11T09:14:02Z\",\"event\":\"exec_start\",\"tool\":\"gh\",\"argv\":[\"pr\",\"list\"],\"decision\":\"allowed\",\"x_future\":1}",
        "{\"seq\":1202,\"ts\":\"2026-12-11T09:14:05Z\",\"event\":\"ctl_auth\",\"decision\":\"denied\",\"code\":\"auth_failed\"}",
        "{\"seq\":1203,\"event\":",
        "{\"seq\":1204,\"ts\":\"2026-12-11T09:15:40Z\",\"event\":\"exec_start\",\"tool\":\"gh\",\"argv\":[\"issue\",\"view\",\"7\"],\"decision\":\"allowed\"}",
    ]

    private static let fixturePubArmored =
        "-----BEGIN PENTIMENTO PUBLIC KEY-----\nAAAA\n-----END PENTIMENTO PUBLIC KEY-----\n"

    private static let fixtureSecretMeta = CtlSecretMeta(
        name: "github-token",
        createdUnix: 1_700_000_000,
        updatedUnix: 1_700_003_600,
        rotations: 1,
        multiline: false,
        tag: "a4f9c102",
        referencedByTools: ["gh"]
    )

    private static let fixtureInboxEntry = CtlInboxEntryView(
        id: "0123456789abcdef",
        digest: String(repeating: "00", count: 32),
        status: .overwrites,
        name: "github-token",
        valueLen: 24,
        createdUnix: 1_700_003_500,
        existingUpdatedUnix: 1_700_003_600,
        existingRotations: 1,
        existingTag: "a4f9c102",
        olderThanExisting: true
    )

    private static let expectedEvents: [CtlClientEvent] = [
        .kdf(salt: "00112233445566778899aabbccddeeff", kdfId: 2, locked: false),
        .ready(.none),
        .ready(.session),
        .status(unlockedStatus, authenticated: true),
        .locked(lockedStatus),
        .locked(nil),
        .unlocked(ttlSecs: 28800, status: unlockedStatus),
        .alreadyUnlocked(unlockedStatus),
        .ttlExtended(ttlSecs: 3600, status: unlockedStatus),
        .auditTail(AuditTailResult(lines: auditLines, cut: [3], requested: 500, truncated: true)),
        .auditVerify(VerifyResult(
            ok: true,
            files: 2,
            entries: 12345,
            checkpoints: 41,
            info: ["checkpoint 41 verified"],
            warnings: [],
            error: nil,
            infoTruncated: false,
            warningsTruncated: false
        )),
        .secretList(CtlSecretListResult(
            secrets: [fixtureSecretMeta],
            truncated: false,
            ekFingerprint: "aabbccddeeff00112233445566778899",
            vaultPubArmored: fixturePubArmored,
            inboxCount: 1
        )),
        .secretPut(CtlSecretPutResult(item: fixtureSecretMeta, created: true)),
        .secretRm(name: "github-token"),
        .inboxDropped(CtlInboxDropResult(
            id: "0123456789abcdef",
            digest: String(repeating: "00", count: 32)
        )),
        .inboxList(CtlInboxListResult(
            items: [fixtureInboxEntry],
            truncated: false,
            vaultGeneration: 42
        )),
        .inboxAccepted(CtlInboxAcceptResult(imported: ["0123456789abcdef"], skipped: [])),
        .inboxRejected(id: "0123456789abcdef"),
        .error(CtlClientErrorInfo(
            code: "kdf_pin_mismatch",
            message: "host KDF parameters differ from the pinned values",
            salt: "0123456789abcdeffedcba9876543210",
            kdfId: 1
        )),
        .error(CtlClientErrorInfo(
            code: "ek_pin_mismatch",
            message: "host vault public key differs from the pinned fingerprint",
            ekFingerprint: "aabbccddeeff00112233445566778899"
        )),
        .error(CtlClientErrorInfo(
            code: "rate_limited",
            message: "too many failed authentication attempts; retry in 30s",
            retryAfterSecs: 30
        )),
        .error(CtlClientErrorInfo(code: "wrong_password_or_tampered", message: "wrong password or tampered vault")),
        .error(CtlClientErrorInfo(code: "session_expired", message: "control session expired")),
    ]

    // MARK: - Events

    func testDecodesEveryFixtureEvent() throws {
        let lines = try eventLines()
        XCTAssertEqual(lines.count, 23)
        let decoder = JSONDecoder()
        let decoded = try lines.map { try decoder.decode(CtlClientEvent.self, from: $0) }
        XCTAssertEqual(decoded.count, Self.expectedEvents.count)
        for (index, (got, want)) in zip(decoded, Self.expectedEvents).enumerated() {
            XCTAssertEqual(got, want, "event line \(index + 1)")
        }
        // The runner's decoder agrees with the plain decoder.
        XCTAssertEqual(lines.map(CtlClientRunner.decodeEvent), Self.expectedEvents)
    }

    func testLockedNullStatusDecodes() throws {
        let decoder = JSONDecoder()
        XCTAssertEqual(
            try decoder.decode(CtlClientEvent.self, from: Data(#"{"event":"locked","status":null}"#.utf8)),
            .locked(nil)
        )
        // A missing key decodes like `null`.
        XCTAssertEqual(
            try decoder.decode(CtlClientEvent.self, from: Data(#"{"event":"locked"}"#.utf8)),
            .locked(nil)
        )
        XCTAssertEqual(
            try decoder.decode(CtlClientEvent.self, from: Data(#"{"event":"unlocked","ttl_secs":900,"status":null}"#.utf8)),
            .unlocked(ttlSecs: 900, status: nil)
        )
        // The fixture's locked status omits `session_ttl_cap_secs` and nulls the rest.
        let status = try XCTUnwrap(try eventLines().compactMap { line -> CtlStatus? in
            if case .locked(let status?) = try decoder.decode(CtlClientEvent.self, from: line) {
                return status
            }
            return nil
        }.first)
        XCTAssertEqual(status, Self.lockedStatus)
    }

    func testErrorOptionalFieldsDecode() throws {
        let errors = try eventLines().compactMap { line -> CtlClientErrorInfo? in
            if case .error(let info) = try JSONDecoder().decode(CtlClientEvent.self, from: line) {
                return info
            }
            return nil
        }
        XCTAssertEqual(errors.map(\.code), ["kdf_pin_mismatch", "ek_pin_mismatch", "rate_limited", "wrong_password_or_tampered", "session_expired"])

        let pin = errors[0]
        XCTAssertEqual(pin.salt, "0123456789abcdeffedcba9876543210")
        XCTAssertEqual(pin.kdfId, 1)
        XCTAssertNil(pin.retryAfterSecs)
        XCTAssertNil(pin.ekFingerprint)

        let ekPin = errors[1]
        XCTAssertEqual(ekPin.ekFingerprint, "aabbccddeeff00112233445566778899")
        XCTAssertNil(ekPin.salt)
        XCTAssertNil(ekPin.kdfId)

        let rate = errors[2]
        XCTAssertEqual(rate.retryAfterSecs, 30)
        XCTAssertNil(rate.salt)
        XCTAssertNil(rate.kdfId)

        for plain in errors[3...] {
            XCTAssertNil(plain.retryAfterSecs)
            XCTAssertNil(plain.salt)
            XCTAssertNil(plain.kdfId)
            XCTAssertNil(plain.ekFingerprint)
        }
        XCTAssertEqual(errors[4].message, "control session expired")
    }

    func testUnknownEventIsProtocolError() {
        XCTAssertThrowsError(
            try JSONDecoder().decode(CtlClientEvent.self, from: Data("{\"event\":\"nope\"}".utf8))
        )
        let event = CtlClientRunner.decodeEvent(Data("{\"event\":\"nope\"}".utf8))
        guard case .error(let info) = event else {
            return XCTFail("expected an error event, got \(event)")
        }
        XCTAssertEqual(info.code, "protocol_error")
        XCTAssertEqual(event, .error(CtlClientErrorInfo(code: "protocol_error", message: "undecodable ctl-client output")))
        XCTAssertEqual(
            CtlClientRunner.decodeEvent(Data("not json".utf8)),
            .error(CtlClientErrorInfo(code: "protocol_error", message: "undecodable ctl-client output"))
        )
    }

    // MARK: - Command lines

    func testInitAndUnlockLinesMatchFixture() throws {
        let lines = try fixtureLineBytes()
        XCTAssertGreaterThanOrEqual(lines.count, 8)

        XCTAssertEqual(CtlInitLine.plain(), lines[0])

        var password = Array("fixture-password".utf8)
        defer { KeychainStore.zeroBytes(&password) }
        let hexCount = password.count * 2

        var initSpy: [UInt8]?
        var initLine = password.withUnsafeBufferPointer { pw in
            CtlInitLine.build(password: pw, intermediateSpy: { initSpy = $0 })
        }
        XCTAssertEqual(initLine, lines[1])
        XCTAssertEqual(initLine.last, 0x0A)
        let initIntermediate = try XCTUnwrap(initSpy)
        XCTAssertEqual(initIntermediate.count, hexCount)
        XCTAssertTrue(initIntermediate.allSatisfy { $0 == 0 }, "init hex intermediate must be zeroed")

        var unlockSpy: [UInt8]?
        var unlockLine = password.withUnsafeBufferPointer { pw in
            CtlUnlockLine.build(password: pw, ttlSecs: 28800, intermediateSpy: { unlockSpy = $0 })
        }
        XCTAssertEqual(unlockLine, lines[2])
        XCTAssertEqual(unlockLine.last, 0x0A)
        let unlockIntermediate = try XCTUnwrap(unlockSpy)
        XCTAssertEqual(unlockIntermediate.count, hexCount)
        XCTAssertTrue(unlockIntermediate.allSatisfy { $0 == 0 }, "unlock hex intermediate must be zeroed")

        // The public builders produce the same bytes, and the caller can zero them in place.
        var publicInit = password.withUnsafeBufferPointer { CtlInitLine.build(password: $0) }
        var publicUnlock = password.withUnsafeBufferPointer { CtlUnlockLine.build(password: $0, ttlSecs: 28800) }
        XCTAssertEqual(publicInit, lines[1])
        XCTAssertEqual(publicUnlock, lines[2])
        KeychainStore.zeroBytes(&initLine)
        KeychainStore.zeroBytes(&unlockLine)
        KeychainStore.zeroBytes(&publicInit)
        KeychainStore.zeroBytes(&publicUnlock)
        XCTAssertEqual(initLine.count, lines[1].count)
        XCTAssertTrue(initLine.allSatisfy { $0 == 0 })
        XCTAssertTrue(unlockLine.allSatisfy { $0 == 0 })
        XCTAssertTrue(publicInit.allSatisfy { $0 == 0 })
        XCTAssertTrue(publicUnlock.allSatisfy { $0 == 0 })

        // Lowercase hex.
        let raw: [UInt8] = [0x00, 0xAB, 0xFF, 0x7F]
        let rawUnlock = raw.withUnsafeBufferPointer { CtlUnlockLine.build(password: $0, ttlSecs: 900) }
        XCTAssertEqual(
            String(decoding: rawUnlock, as: UTF8.self),
            "{\"cmd\":\"unlock\",\"password_hex\":\"00abff7f\",\"ttl_secs\":900}\n"
        )
    }

    func testCommandLinesMatchFixture() throws {
        let lines = try fixtureLineBytes()
        XCTAssertGreaterThanOrEqual(lines.count, 15)
        let commands: [CtlClientCommand] = [.status, .lock, .extendTtl(3600), .auditTail(500), .auditVerify, .secretList]
        for (offset, command) in commands.enumerated() {
            XCTAssertEqual(command.line, lines[3 + offset], "command \(command)")
        }
        XCTAssertEqual(CtlClientCommand.inboxList.line, lines[12])

        // Secret-bearing lines built via zeroing builders match fixture byte-for-byte.
        var secretBytes = Array("ghp_fixture_secret_value".utf8)
        defer { KeychainStore.zeroBytes(&secretBytes) }

        var putSpy: [UInt8]?
        var putLine = secretBytes.withUnsafeBufferPointer { ptr in
            CtlSecretPutLine.build(
                name: "github-token",
                value: ptr,
                mode: .create,
                vaultPubArmored: Self.fixturePubArmored,
                intermediateSpy: { putSpy = $0 }
            )
        }
        XCTAssertEqual(putLine, lines[9])
        XCTAssertTrue(try XCTUnwrap(putSpy).allSatisfy { $0 == 0 }, "secret_put hex intermediate must be zeroed")
        KeychainStore.zeroBytes(&putLine)

        var dropSpy: [UInt8]?
        var dropLine = secretBytes.withUnsafeBufferPointer { ptr in
            CtlInboxDropLine.build(
                name: "github-token",
                value: ptr,
                vaultPubArmored: Self.fixturePubArmored,
                intermediateSpy: { dropSpy = $0 }
            )
        }
        XCTAssertEqual(dropLine, lines[11])
        XCTAssertTrue(try XCTUnwrap(dropSpy).allSatisfy { $0 == 0 }, "inbox_drop hex intermediate must be zeroed")
        KeychainStore.zeroBytes(&dropLine)

        // JSON-encoded non-secret commands match fixture structurally.
        func jsonDict(_ bytes: [UInt8]) throws -> NSDictionary {
            let trimmed = bytes.last == 0x0A ? Array(bytes.dropLast()) : bytes
            return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(trimmed)) as? NSDictionary)
        }
        XCTAssertEqual(try jsonDict(CtlClientCommand.secretRm("github-token").line), try jsonDict(lines[10]))
        let acceptCmd = CtlClientCommand.inboxAccept(
            entries: [
                CtlInboxAcceptEntry(
                    id: "0123456789abcdef",
                    digest: String(repeating: "00", count: 32),
                    expectedDest: .present(updatedUnix: 1_700_003_600, rotations: 1, tag: "a4f9c102")
                )
            ],
            overwrite: true,
            expectedVaultGeneration: 42
        )
        XCTAssertEqual(try jsonDict(acceptCmd.line), try jsonDict(lines[13]))
        XCTAssertEqual(try jsonDict(CtlClientCommand.inboxReject("0123456789abcdef").line), try jsonDict(lines[14]))
    }

    func testArgumentsNeverCarryPassword() {
        let password = "fixture-password"
        let hex = "666978747572652d70617373776f7264"

        let without = CtlClientArgs.arguments(sshTarget: "user@host", remoteBin: "pvault", kdfPin: nil)
        XCTAssertEqual(without, ["ctl-client", "--ssh", "user@host", "--remote-bin", "pvault"])

        let empty = CtlClientArgs.arguments(sshTarget: "user@host", remoteBin: "pvault", kdfPin: "")
        XCTAssertEqual(empty, without)

        let pin = "00112233445566778899aabbccddeeff:2"
        let ekPin = "aabbccddeeff00112233445566778899"
        let with = CtlClientArgs.arguments(sshTarget: "user@host", remoteBin: "/opt/pvault", kdfPin: pin)
        XCTAssertEqual(with, ["ctl-client", "--ssh", "user@host", "--remote-bin", "/opt/pvault", "--kdf-pin", pin])
        let withBoth = CtlClientArgs.arguments(sshTarget: "user@host", remoteBin: "/opt/pvault", kdfPin: pin, ekPin: ekPin)
        XCTAssertEqual(withBoth, ["ctl-client", "--ssh", "user@host", "--remote-bin", "/opt/pvault", "--kdf-pin", pin, "--ek-pin", ekPin])

        for arg in without + with + withBoth {
            XCTAssertFalse(arg.contains(password))
            XCTAssertFalse(arg.contains(hex))
        }
    }

    func testTTLFormat() {
        XCTAssertEqual(TTLFormat.short(27612), "7h 40m")
        XCTAssertEqual(TTLFormat.short(125), "2m 5s")
        XCTAssertEqual(TTLFormat.short(59), "59s")
        XCTAssertEqual(TTLFormat.short(86400), "24h")
        XCTAssertEqual(TTLFormat.short(3660), "1h 1m")
        XCTAssertEqual(TTLFormat.short(300), "5m")
        XCTAssertEqual(TTLFormat.short(0), "0s")
        XCTAssertEqual(TTLFormat.duration(900), "15 min")
        XCTAssertEqual(TTLFormat.duration(3600), "1 hour")
        XCTAssertEqual(TTLFormat.duration(28800), "8 hours")
        XCTAssertEqual(TTLFormat.duration(125), "2m 5s")
    }

    // MARK: - NDJSONHelperProcess

    private func makeShellProcess(maxLineBytes: Int) -> NDJSONHelperProcess<String> {
        NDJSONHelperProcess<String>(
            executableURL: URL(fileURLWithPath: "/bin/sh"),
            maxLineBytes: maxLineBytes,
            queueLabel: "com.pentimento.pvault-mac.tests.helper",
            decode: { String(decoding: $0, as: UTF8.self) },
            overflow: { "overflow(\($0))" }
        )
    }

    func testHelperProcessDeliversLinesInOrderAndExit() throws {
        let helper = makeShellProcess(maxLineBytes: 1024)
        var events: [String] = []
        var exits: [(Int32, String?)] = []
        let exited = expectation(description: "onExit")

        var firstLine = Array("x\n".utf8)
        try helper.start(
            arguments: ["-c", "read l; printf 'a\\nb\\r\\nc'; echo err >&2; exit 3"],
            firstLine: &firstLine,
            onEvent: { events.append($0) },
            onExit: { status, stderr in
                exits.append((status, stderr))
                exited.fulfill()
            }
        )
        XCTAssertTrue(firstLine.allSatisfy { $0 == 0 }, "the first line is zeroed after the write")

        wait(for: [exited], timeout: 10)
        XCTAssertEqual(events, ["a", "b", "c"])
        XCTAssertEqual(exits.count, 1)
        XCTAssertEqual(exits.first?.0, 3)
        XCTAssertEqual(exits.first?.1, "err")
        XCTAssertFalse(helper.isRunning)
    }

    func testHelperProcessOverflowEvent() throws {
        let helper = makeShellProcess(maxLineBytes: 8)
        var events: [String] = []
        let exited = expectation(description: "onExit")

        // 32 bytes with no newline: the pending line grows past the limit.
        var firstLine = Array("x\n".utf8)
        try helper.start(
            arguments: ["-c", "read l; printf '%s' 0123456789abcdef0123456789abcdef"],
            firstLine: &firstLine,
            onEvent: { events.append($0) },
            onExit: { _, _ in exited.fulfill() }
        )

        wait(for: [exited], timeout: 10)
        XCTAssertEqual(events, ["overflow(8)"])
    }

    func testHelperProcessMissingExecutableThrows() {
        let path = "/nonexistent/pvault-\(UUID().uuidString)"
        let helper = NDJSONHelperProcess<String>(
            executableURL: URL(fileURLWithPath: path),
            maxLineBytes: 1024,
            queueLabel: "com.pentimento.pvault-mac.tests.missing",
            decode: { String(decoding: $0, as: UTF8.self) },
            overflow: { "overflow(\($0))" }
        )
        var firstLine = Array("x\n".utf8)
        XCTAssertThrowsError(try helper.start(
            arguments: [],
            firstLine: &firstLine,
            onEvent: { _ in },
            onExit: { _, _ in }
        )) { error in
            XCTAssertEqual(error as? HelperProcessError, .missingExecutable(path))
            XCTAssertEqual(
                (error as? LocalizedError)?.errorDescription,
                "pvault binary missing or not executable at \(path)"
            )
        }
        XCTAssertFalse(helper.isRunning)
    }
}
