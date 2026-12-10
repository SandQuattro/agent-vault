import Foundation
import XCTest
@testable import PvaultMenuBar

final class EventDecodingTests: XCTestCase {
    private func loadFixtureLines() throws -> [String] {
        guard let url = Bundle.module.url(
            forResource: "approver-client",
            withExtension: "ndjson",
            subdirectory: "Fixtures"
        ) else {
            XCTFail("Missing Fixtures/approver-client.ndjson in Bundle.module")
            return []
        }
        let text = try String(contentsOf: url, encoding: .utf8)
        return text
            .split(separator: "\n", omittingEmptySubsequences: true)
            .map(String.init)
    }

    private func isEventLine(_ line: String) -> Bool {
        line.hasPrefix("{\"event\":")
    }

    func testDecodesEveryEventLine() throws {
        let lines = try loadFixtureLines()
        let eventLines = lines.filter(isEventLine)
        XCTAssertEqual(eventLines.count, 13)

        let decoder = JSONDecoder()
        for line in eventLines {
            let data = Data(line.utf8)
            XCTAssertNoThrow(
                try decoder.decode(EngineEvent.self, from: data),
                "Failed to decode event line: \(line)"
            )
        }
    }

    func testDecodesEveryCmdLine() throws {
        let lines = try loadFixtureLines()
        let cmdLines = lines.filter { !isEventLine($0) }
        XCTAssertEqual(cmdLines.count, 4)

        let decoder = JSONDecoder()
        let encoder = JSONEncoder()
        for line in cmdLines {
            let data = Data(line.utf8)
            let cmd = try decoder.decode(EngineCmd.self, from: data)
            let reencoded = try encoder.encode(cmd)
            let roundTripped = try decoder.decode(EngineCmd.self, from: reencoded)
            XCTAssertEqual(roundTripped, cmd, "Round-trip mismatch for cmd line: \(line)")
        }
    }

    func testFixtureCoversAllVariants() throws {
        let lines = try loadFixtureLines()
        let decoder = JSONDecoder()

        var eventTags = Set<String>()
        var stateTags = Set<String>()
        var cmdTags = Set<String>()

        for line in lines {
            let data = Data(line.utf8)
            if isEventLine(line) {
                let ev = try decoder.decode(EngineEvent.self, from: data)
                switch ev {
                case .state(let st):
                    eventTags.insert("state")
                    switch st {
                    case .connecting:
                        stateTags.insert("connecting")
                    case .locked:
                        stateTags.insert("locked")
                    case .ready(let info, let ttl):
                        stateTags.insert("ready")
                        XCTAssertEqual(info.name, "macbook")
                        XCTAssertEqual(ttl, 840)
                    case .disconnected(let reason, let retry):
                        stateTags.insert("disconnected")
                        XCTAssertEqual(reason, "daemon_unreachable")
                        XCTAssertEqual(retry, 2)
                    case .authFailed(let reason, let retry):
                        stateTags.insert("auth_failed")
                        XCTAssertEqual(reason, "approver authentication failed")
                        XCTAssertEqual(retry, 30)
                    }
                case .status(let locked, let ttl, let pending):
                    eventTags.insert("status")
                    XCTAssertFalse(locked)
                    XCTAssertEqual(ttl, 810)
                    XCTAssertEqual(pending, 1)
                case .snapshot(let items):
                    eventTags.insert("snapshot")
                    XCTAssertEqual(items.count, 1)
                    XCTAssertEqual(items[0].id, "K7Q2M9XD")
                case .requested(let view):
                    eventTags.insert("requested")
                    XCTAssertEqual(view.id, "K7Q2M9XD")
                    XCTAssertFalse(view.isDaemonTruncated)
                case .resolved(_, let outcome, let resolvedBy):
                    eventTags.insert("resolved")
                    if outcome == .timeout {
                        XCTAssertNil(resolvedBy)
                    } else {
                        XCTAssertEqual(resolvedBy, "approver:telegram")
                    }
                case .result:
                    eventTags.insert("result")
                case .error(let msg):
                    eventTags.insert("error")
                    XCTAssertEqual(msg, "first command must be init")
                }
            } else {
                let cmd = try decoder.decode(EngineCmd.self, from: data)
                switch cmd {
                case .initSeed:
                    cmdTags.insert("init")
                    XCTAssertFalse(cmd.debugDescription.contains("00000000"))
                case .approve:
                    cmdTags.insert("approve")
                case .deny:
                    cmdTags.insert("deny")
                case .reconnect:
                    cmdTags.insert("reconnect")
                }
            }
        }

        XCTAssertEqual(
            eventTags,
            ["state", "status", "snapshot", "requested", "resolved", "result", "error"]
        )
        XCTAssertEqual(
            stateTags,
            ["connecting", "locked", "ready", "disconnected", "auth_failed"]
        )
        XCTAssertEqual(cmdTags, ["init", "approve", "deny", "reconnect"])
    }

    func testDaemonTruncationDetection() {
        let base = sampleView()
        XCTAssertFalse(base.isDaemonTruncated)

        let suffix = "aaa\u{2026}(+12 bytes)"
        let truncatedVariants: [(String, ApprovalView)] = [
            ("tool", sampleView(tool: suffix)),
            ("exec", sampleView(exec: suffix)),
            ("argv", sampleView(argv: ["pr", suffix])),
            ("env.var", sampleView(envSecrets: [EnvSecretRef(variable: suffix, secret: "s")])),
            ("env.secret", sampleView(envSecrets: [EnvSecretRef(variable: "V", secret: suffix)])),
            ("cwd", sampleView(cwd: suffix)),
            ("workspace", sampleView(workspace: suffix)),
            ("socket", sampleView(socket: suffix)),
            ("peer.exe", sampleView(peerExe: suffix)),
            ("matched_rule", sampleView(matchedRule: suffix)),
            (
                "config.path",
                sampleView(configDigests: [
                    ConfigDigestView(path: suffix, digest: nil, changedSinceLastApproval: false)
                ])
            ),
            ("bare_suffix", sampleView(tool: "\u{2026}(+1 bytes)")),
        ]
        for (label, view) in truncatedVariants {
            XCTAssertTrue(view.isDaemonTruncated, "Expected truncation for \(label)")
        }

        let nonTruncatedStrings = [
            "\u{2026}(+x bytes)",
            "(+3 bytes)",
            "\u{2026}(+ bytes)",
            "\u{2026}(+3 bytes) ",
            "\u{2026}(+3 bytes).",
            "\u{2026}(+3 byte)",
            "\u{2026}(+-3 bytes)",
            "\u{2026}(3 bytes)",
            "...(+3 bytes)",
            "\u{2026}(+\u{FF13} bytes)",
            "\u{2026}(+3 bytes)x",
            "bytes)",
            "",
            "normal",
            "h\u{00E9}llo \u{4E16}\u{754C}",
        ]
        for s in nonTruncatedStrings {
            let v = sampleView(tool: s, argv: [s], peerExe: s)
            XCTAssertFalse(v.isDaemonTruncated, "False positive for \(s)")
        }

        // `id` and `config_digests[].digest` are not display fields.
        let nonDisplay = sampleView(
            id: "\u{2026}(+3 bytes)",
            configDigests: [
                ConfigDigestView(
                    path: ".git/config",
                    digest: "\u{2026}(+3 bytes)",
                    changedSinceLastApproval: false
                )
            ]
        )
        XCTAssertFalse(nonDisplay.isDaemonTruncated)
    }

    func testValidators() {
        for ok in [
            "a",
            "0",
            "ops",
            "ops-laptop",
            "a_b",
            "9-_",
            String(repeating: "a", count: 64),
            "z" + String(repeating: "-", count: 63),
        ] {
            XCTAssertTrue(Validation.isValidApproverName(ok), "Expected valid name: \(ok)")
        }
        for bad in [
            "",
            "-a",
            "_a",
            "A",
            "opsLaptop",
            "a.b",
            "a b",
            "a/b",
            "a\0",
            "\u{00E9}",
            "a\n",
            String(repeating: "a", count: 65),
        ] {
            XCTAssertFalse(Validation.isValidApproverName(bad), "Expected invalid name: \(bad)")
        }

        for ok in [
            "pvault",
            "/usr/local/bin/pvault",
            "~/.pvault/bin/pvault",
            "pvault-1.2+dev_x",
        ] {
            XCTAssertTrue(Validation.isValidRemoteBin(ok), "Expected valid remoteBin: \(ok)")
        }
        for bad in [
            "",
            "pvault approver",
            "pvault;id",
            "$(id)",
            "`id`",
            "a|b",
            "a&b",
            "a\nb",
            "'pvault'",
            "pvault*",
            "\u{00E9}",
        ] {
            XCTAssertFalse(Validation.isValidRemoteBin(bad), "Expected invalid remoteBin: \(bad)")
        }

        for ok in [
            "box",
            "me@box",
            "me@10.0.0.1",
            "me@[::1]",
            "host.example:22",
        ] {
            XCTAssertTrue(Validation.isValidSSHTarget(ok), "Expected valid sshTarget: \(ok)")
        }
        for bad in [
            "",
            "-oProxyCommand=x",
            "-",
            "me@box x",
            "me@\tbox",
            "me@box\n",
            "box\u{7f}",
            "box\u{85}",
            "box\u{a0}x",
        ] {
            XCTAssertFalse(Validation.isValidSSHTarget(bad), "Expected invalid sshTarget: \(bad)")
        }
    }

    func testNotificationFormatterStripsFlagsAndCapsLength() {
        let view = sampleView(
            tool: "gh",
            argv: ["pr", "merge", "--token=secret", "42"],
            cwd: "/home/me/src/shop"
        )
        XCTAssertEqual(NotificationFormatter.title(for: view), "pvault \u{00B7} gh")
        XCTAssertEqual(NotificationFormatter.subtitle(for: view), "gh pr merge")
        XCTAssertEqual(
            NotificationFormatter.body(for: view, nowUnix: 1_797_000_100),
            "ID K7Q2M9XD \u{00B7} shop \u{00B7} 80s left"
        )

        let flagFirst = sampleView(tool: "psql", argv: ["-c", "SELECT 1"])
        XCTAssertEqual(NotificationFormatter.subtitle(for: flagFirst), "psql")

        let longArg = sampleView(
            tool: "gh",
            argv: [String(repeating: "a", count: 80)]
        )
        let sub = NotificationFormatter.subtitle(for: longArg)
        XCTAssertEqual(sub.count, 60)
        XCTAssertTrue(sub.hasSuffix("\u{2026}"))
    }

    private func sampleView(
        id: String = "K7Q2M9XD",
        tool: String = "gh",
        exec: String = "/usr/bin/gh",
        argv: [String] = ["pr", "merge", "42"],
        envSecrets: [EnvSecretRef] = [EnvSecretRef(variable: "GH_TOKEN", secret: "gh.token")],
        cwd: String = "/home/me/src/shop",
        workspace: String = "/home/me/src/shop",
        socket: String = "host",
        peerExe: String? = "/usr/bin/node",
        matchedRule: String = "approve_prefixes: pr merge",
        configDigests: [ConfigDigestView] = [
            ConfigDigestView(
                path: "/home/me/src/shop/.git/config",
                digest: String(repeating: "ab", count: 32),
                changedSinceLastApproval: false
            )
        ]
    ) -> ApprovalView {
        ApprovalView(
            id: id,
            tool: tool,
            exec: exec,
            argv: argv,
            envSecrets: envSecrets,
            cwd: cwd,
            workspace: workspace,
            socket: socket,
            peer: PeerView(pid: 31337, uid: 1000, exe: peerExe),
            matchedRule: matchedRule,
            configDigests: configDigests,
            createdUnix: 1_797_000_000,
            deadlineUnix: 1_797_000_180
        )
    }
}
