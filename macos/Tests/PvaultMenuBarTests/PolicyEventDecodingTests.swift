import Foundation
import XCTest
@testable import PvaultMenuBar

final class PolicyEventDecodingTests: XCTestCase {
    private func fixtureData() throws -> Data {
        guard let url = Bundle.module.url(
            forResource: "policy-client",
            withExtension: "ndjson",
            subdirectory: "Fixtures"
        ) else {
            XCTFail("Missing Fixtures/policy-client.ndjson in Bundle.module")
            return Data()
        }
        return try Data(contentsOf: url)
    }

    private func loadFixtureLines() throws -> [String] {
        let text = String(decoding: try fixtureData(), as: UTF8.self)
        return text
            .split(separator: "\n", omittingEmptySubsequences: true)
            .map(String.init)
    }

    private func isEventLine(_ line: String) -> Bool {
        line.hasPrefix("{\"event\":")
    }

    private func jsonObject(_ data: Data) throws -> NSDictionary {
        let object = try JSONSerialization.jsonObject(with: data)
        guard let dict = object as? NSDictionary else {
            XCTFail("Not a JSON object: \(String(decoding: data, as: UTF8.self))")
            return NSDictionary()
        }
        return dict
    }

    private func fixtureLine(withPrefix prefix: String) throws -> String {
        guard let line = try loadFixtureLines().first(where: { $0.hasPrefix(prefix) }) else {
            XCTFail("No fixture line starting with \(prefix)")
            return ""
        }
        return line
    }

    private static let effectiveJSON = """
    {"allow_prefixes":[["pr"]],"sole_options":["--help"],"leading_options":[],"deny_prefixes":[["auth"]],\
    "deny_options":["--web"],"deny_tokens":[],"approve_prefixes":[["pr","merge"]],"approve_tokens":[],\
    "approve_tokens_ci":[],"path_exempt_prefixes":[],"max_extra_positionals":null,"deny_shell_meta":true,\
    "approve_all":false,"stdin_allowed":true}
    """

    // MARK: - T2.1

    func testDecodesEveryEventLine() throws {
        let lines = try loadFixtureLines()
        let eventLines = lines.filter(isEventLine)
        XCTAssertEqual(eventLines.count, 9)

        let decoder = JSONDecoder()
        for line in eventLines {
            XCTAssertNoThrow(
                try decoder.decode(PolicyClientEvent.self, from: Data(line.utf8)),
                "Failed to decode event line: \(line)"
            )
        }
    }

    func testFixtureCoversAllEventKinds() throws {
        let decoder = JSONDecoder()
        var kinds = Set<String>()
        var errorCodes = Set<String>()

        for line in try loadFixtureLines() where isEventLine(line) {
            let event = try decoder.decode(PolicyClientEvent.self, from: Data(line.utf8))
            switch event {
            case .kdf(let salt, let kdfId):
                kinds.insert("kdf")
                XCTAssertEqual(salt, "00112233445566778899aabbccddeeff")
                XCTAssertEqual(kdfId, 1)
            case .ready:
                kinds.insert("ready")
            case .loaded(let policy):
                kinds.insert("loaded")
                XCTAssertEqual(policy.basePairDigest, "3b0c7a1e5f2d4986b1a0c9e8d7f6a5b4c3d2e1f00112233445566778899aabbc")
                XCTAssertEqual(policy.version, 7)
                XCTAssertEqual(policy.storedCounter, 7)
                XCTAssertEqual(policy.signer, "1A2B-3C4D-5E6F-7081-92A3-B4C5-D6E7-F809")
                XCTAssertEqual(policy.secrets, ["gh-token"])
                XCTAssertFalse(policy.secretsTruncated)
                XCTAssertEqual(policy.tools.count, 1)
                let gh = try XCTUnwrap(policy.tools.first)
                XCTAssertEqual(gh.id, "gh")
                XCTAssertEqual(gh.fixed.mode, "brokered_exec")
                XCTAssertEqual(gh.fixed.exec, "/usr/bin/gh")
                XCTAssertNil(gh.fixed.interpreter)
                XCTAssertNil(gh.fixed.interpreterSha256)
                XCTAssertEqual(gh.fixed.preset, "gh")
                XCTAssertEqual(gh.rules.home, .isolated)
                XCTAssertTrue(gh.rules.stdin)
                XCTAssertEqual(gh.rules.env, ["GH_TOKEN": "secret:gh-token"])
                XCTAssertEqual(gh.rules.args.denyOptions, ["--web"])
                XCTAssertNil(gh.rules.args.soleOptions)
                XCTAssertNil(gh.rules.args.maxExtraPositionals)
                XCTAssertTrue(gh.rules.args.denyShellMeta)
                let preset = try XCTUnwrap(gh.presetRules)
                XCTAssertEqual(preset.staticEnv["GH_PROMPT_DISABLED"], "1")
                XCTAssertFalse(preset.forceStdinFalse)
                XCTAssertNil(preset.maxExtraPositionals)
                XCTAssertEqual(gh.effective.soleOptions, ["--help", "--version"])
                XCTAssertEqual(gh.effective.denyOptions, ["--web", "--hostname", "--debug"])
                XCTAssertTrue(gh.effective.stdinAllowed)
            case .preview(let info):
                kinds.insert("preview")
                XCTAssertEqual(info.version, 8)
                XCTAssertEqual(info.baseline, "available")
                XCTAssertEqual(info.diff.count, 1)
                XCTAssertEqual(info.warnings, [])
            case .committed(let version, let pairDigest):
                kinds.insert("committed")
                XCTAssertEqual(version, 8)
                XCTAssertEqual(pairDigest, "5d4c3b2a19f8e7d6c5b4a39281706f5e4d3c2b1a0f9e8d7c6b5a493827160504")
            case .error(let info):
                kinds.insert("error")
                errorCodes.insert(info.code)
                switch info.code {
                case "kdf_pin_mismatch":
                    XCTAssertEqual(info.salt, "0123456789abcdeffedcba9876543210")
                    XCTAssertEqual(info.kdfId, 2)
                    XCTAssertNil(info.retryAfterSecs)
                case "rate_limited":
                    XCTAssertEqual(info.retryAfterSecs, 30)
                    XCTAssertNil(info.salt)
                    XCTAssertNil(info.kdfId)
                case "session_expired":
                    XCTAssertEqual(info.message, "policy-edit session expired")
                case "policy_conflict":
                    XCTAssertEqual(info.message, "the global policy changed since it was loaded; reload")
                default:
                    XCTFail("Unexpected error code \(info.code)")
                }
            }
        }

        XCTAssertEqual(kinds, ["kdf", "ready", "loaded", "preview", "committed", "error"])
        XCTAssertEqual(errorCodes, ["kdf_pin_mismatch", "rate_limited", "session_expired", "policy_conflict"])
    }

    func testUnknownEventFailsToDecode() {
        XCTAssertThrowsError(
            try JSONDecoder().decode(PolicyClientEvent.self, from: Data(#"{"event":"bogus"}"#.utf8))
        )
        XCTAssertEqual(
            PolicyClientRunner.decodeEvent(Data("not json".utf8)),
            .error(PolicyClientErrorInfo(code: "protocol_error", message: "undecodable policy-client output"))
        )
    }

    func testPreviewCommandEncodesLikeFixture() throws {
        struct PreviewLine: Decodable {
            let basePairDigest: String
            let edits: [ToolEditModel]

            enum CodingKeys: String, CodingKey {
                case basePairDigest = "base_pair_digest"
                case edits
            }
        }

        let line = try fixtureLine(withPrefix: "{\"cmd\":\"preview\"")
        let expected = try jsonObject(Data(line.utf8))
        let parsed = try JSONDecoder().decode(PreviewLine.self, from: Data(line.utf8))
        XCTAssertEqual(parsed.edits.count, 1)
        XCTAssertEqual(parsed.edits.first?.rules.args.denyOptions, ["--web", "-w"])

        let command = PolicyClientCommand.preview(basePairDigest: parsed.basePairDigest, edits: parsed.edits)
        let encoded = try JSONEncoder().encode(command)
        XCTAssertEqual(try jsonObject(encoded), expected)
    }

    func testArgRulesEncodesExplicitNulls() throws {
        var args = ArgRulesModel(
            allowPrefixes: [["pr"]],
            approvePrefixes: [],
            denyPrefixes: [],
            denyOptions: ["--web"],
            denyTokens: [],
            approveTokens: [],
            approveTokensCi: [],
            soleOptions: nil,
            leadingOptions: [],
            pathExemptPrefixes: [],
            maxExtraPositionals: nil,
            denyShellMeta: true
        )
        let withNulls = try jsonObject(JSONEncoder().encode(args))
        XCTAssertEqual(withNulls.count, 12)
        XCTAssertTrue(withNulls["sole_options"] is NSNull)
        XCTAssertTrue(withNulls["max_extra_positionals"] is NSNull)

        args.soleOptions = ["--help"]
        args.maxExtraPositionals = 3
        let withValues = try jsonObject(JSONEncoder().encode(args))
        XCTAssertEqual(withValues["sole_options"] as? [String], ["--help"])
        XCTAssertEqual((withValues["max_extra_positionals"] as? NSNumber)?.intValue, 3)

        let roundTripped = try JSONDecoder().decode(ArgRulesModel.self, from: JSONEncoder().encode(args))
        XCTAssertEqual(roundTripped, args)

        // A missing key decodes as unset, like Rust's `#[serde(default)]`.
        let missing = #"{"allow_prefixes":[],"approve_prefixes":[],"deny_prefixes":[],"deny_options":[],"deny_tokens":[],"approve_tokens":[],"approve_tokens_ci":[],"leading_options":[],"path_exempt_prefixes":[],"deny_shell_meta":false}"#
        let decoded = try JSONDecoder().decode(ArgRulesModel.self, from: Data(missing.utf8))
        XCTAssertNil(decoded.soleOptions)
        XCTAssertNil(decoded.maxExtraPositionals)
    }

    func testLoadAndCommitCommandsEncode() throws {
        let load = try JSONEncoder().encode(PolicyClientCommand.load)
        XCTAssertEqual(String(decoding: load, as: UTF8.self), "{\"cmd\":\"load\"}")
        XCTAssertEqual(try jsonObject(load), try jsonObject(Data(try fixtureLine(withPrefix: "{\"cmd\":\"load\"").utf8)))

        let commitLine = try fixtureLine(withPrefix: "{\"cmd\":\"commit\"")
        let digest = "9c8b7a6f5e4d3c2b1a09f8e7d6c5b4a3928170615f4e3d2c1b0a99887766554e"
        let commit = try JSONEncoder().encode(PolicyClientCommand.commit(digest: digest))
        XCTAssertEqual(try jsonObject(commit), try jsonObject(Data(commitLine.utf8)))
    }

    func testPolicyCheckInputOmitsNilArgv() throws {
        let fixed = FixedFieldsModel(
            mode: "brokered_exec",
            exec: "/usr/bin/gh",
            sha256: String(repeating: "a", count: 64),
            interpreter: nil,
            interpreterSha256: nil,
            preset: "gh"
        )
        let rules = ToolRules(
            approveAll: false,
            allowGitWorkspace: false,
            workspaces: [],
            home: .inherit,
            stdin: false,
            passEnv: [],
            env: [:],
            args: ArgRulesModel(
                allowPrefixes: [],
                approvePrefixes: [],
                denyPrefixes: [],
                denyOptions: [],
                denyTokens: [],
                approveTokens: [],
                approveTokensCi: [],
                soleOptions: nil,
                leadingOptions: [],
                pathExemptPrefixes: [],
                maxExtraPositionals: nil,
                denyShellMeta: true
            )
        )
        let without = try jsonObject(JSONEncoder().encode(
            PolicyCheckInput(tool: "gh", fixed: fixed, rules: rules, argv: nil)
        ))
        XCTAssertNil(without["argv"])
        XCTAssertEqual((without["rules"] as? NSDictionary)?["home"] as? String, "inherit")

        let with = try jsonObject(JSONEncoder().encode(
            PolicyCheckInput(tool: "gh", fixed: fixed, rules: rules, argv: ["pr", "list"])
        ))
        XCTAssertEqual(with["argv"] as? [String], ["pr", "list"])
    }

    func testPolicyCheckResultDecodes() throws {
        let decoder = JSONDecoder()
        let effective = Self.effectiveJSON

        let allow = try decoder.decode(
            PolicyCheckResult.self,
            from: Data("{\"effective\":\(effective),\"verdict\":\"allow\"}".utf8)
        )
        XCTAssertEqual(allow.verdict, "allow")
        XCTAssertNil(allow.rule)
        XCTAssertEqual(allow.effective.soleOptions, ["--help"])

        let approve = try decoder.decode(
            PolicyCheckResult.self,
            from: Data("{\"effective\":\(effective),\"verdict\":\"approve\",\"rule\":\"approve_prefixes: pr merge\"}".utf8)
        )
        XCTAssertEqual(approve.verdict, "approve")
        XCTAssertEqual(approve.rule, "approve_prefixes: pr merge")

        let deny = try decoder.decode(
            PolicyCheckResult.self,
            from: Data("{\"effective\":\(effective),\"verdict\":\"deny\",\"code\":\"option_denied\",\"message\":\"option --web is denied\"}".utf8)
        )
        XCTAssertEqual(deny.verdict, "deny")
        XCTAssertEqual(deny.code, "option_denied")
        XCTAssertEqual(deny.message, "option --web is denied")

        let effectiveOnly = try decoder.decode(
            PolicyCheckResult.self,
            from: Data("{\"effective\":\(effective)}".utf8)
        )
        XCTAssertNil(effectiveOnly.verdict)
        XCTAssertNil(effectiveOnly.code)
        XCTAssertNil(effectiveOnly.message)
        XCTAssertNil(effectiveOnly.effective.maxExtraPositionals)
        XCTAssertTrue(effectiveOnly.effective.denyShellMeta)
    }

    // MARK: - T2.3

    func testInitLineMatchesFixtureBytes() throws {
        let data = try fixtureData()
        let bytes = [UInt8](data)
        let newline = try XCTUnwrap(bytes.firstIndex(of: 0x0A))
        let expected = Array(bytes[...newline])

        var password = Array("fixture-password".utf8)
        defer { KeychainStore.zeroBytes(&password) }
        var line = password.withUnsafeBufferPointer { PolicyInitLine.build(password: $0) }
        defer { KeychainStore.zeroBytes(&line) }

        XCTAssertEqual(line, expected)
        XCTAssertEqual(line.last, 0x0A)
    }

    func testInitLineHexIsLowercase() {
        let raw: [UInt8] = [0x00, 0xAB, 0xFF, 0x7F]
        let line = raw.withUnsafeBufferPointer { PolicyInitLine.build(password: $0) }
        XCTAssertEqual(
            String(decoding: line, as: UTF8.self),
            "{\"cmd\":\"init\",\"password_hex\":\"00abff7f\"}\n"
        )
    }

    func testPolicyClientArguments() {
        let password = "fixture-password"
        let without = PolicyClientArgs.arguments(sshTarget: "user@host", remoteBin: "pvault", kdfPin: nil)
        XCTAssertEqual(without, ["policy-client", "--ssh", "user@host", "--remote-bin", "pvault"])

        let pin = "00112233445566778899aabbccddeeff:1"
        let with = PolicyClientArgs.arguments(sshTarget: "user@host", remoteBin: "/opt/pvault", kdfPin: pin)
        XCTAssertEqual(
            with,
            ["policy-client", "--ssh", "user@host", "--remote-bin", "/opt/pvault", "--kdf-pin", pin]
        )

        let hex = "666978747572652d70617373776f7264"
        for arg in without + with {
            XCTAssertFalse(arg.contains(password))
            XCTAssertFalse(arg.contains(hex))
        }
    }
}
