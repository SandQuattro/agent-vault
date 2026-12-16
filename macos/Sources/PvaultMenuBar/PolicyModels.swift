import Foundation

// MARK: - Policy-edit JSON model (mirrors `vault/src/policy_edit/model.rs`)

/// Child `HOME` handling (`HomeMode`, lowercase on the wire).
enum HomeMode: String, Codable, Equatable, Hashable, Sendable {
    case isolated
    case inherit
}

/// The fixed (never edited) part of a tool definition (`FixedJson`).
struct FixedFieldsModel: Codable, Equatable, Hashable, Sendable {
    let mode: String
    let exec: String
    let sha256: String
    let interpreter: String?
    let interpreterSha256: String?
    let preset: String?

    enum CodingKeys: String, CodingKey {
        case mode
        case exec
        case sha256
        case interpreter
        case interpreterSha256 = "interpreter_sha256"
        case preset
    }
}

/// The editable `[tools.<name>.args]` keys (`ArgRulesJson`).
struct ArgRulesModel: Codable, Equatable, Hashable, Sendable {
    var allowPrefixes: [[String]]
    var approvePrefixes: [[String]]
    var denyPrefixes: [[String]]
    var denyOptions: [String]
    var denyTokens: [String]
    var approveTokens: [String]
    var approveTokensCi: [String]
    /// `nil` means "unset" and is written as an explicit JSON `null`.
    var soleOptions: [String]?
    var leadingOptions: [String]
    var pathExemptPrefixes: [[String]]
    /// `nil` means "unset" and is written as an explicit JSON `null`.
    var maxExtraPositionals: UInt32?
    var denyShellMeta: Bool

    enum CodingKeys: String, CodingKey {
        case allowPrefixes = "allow_prefixes"
        case approvePrefixes = "approve_prefixes"
        case denyPrefixes = "deny_prefixes"
        case denyOptions = "deny_options"
        case denyTokens = "deny_tokens"
        case approveTokens = "approve_tokens"
        case approveTokensCi = "approve_tokens_ci"
        case soleOptions = "sole_options"
        case leadingOptions = "leading_options"
        case pathExemptPrefixes = "path_exempt_prefixes"
        case maxExtraPositionals = "max_extra_positionals"
        case denyShellMeta = "deny_shell_meta"
    }

    /// Synthesized `Encodable` would use `encodeIfPresent` and omit the optional keys;
    /// the wire contract writes them as explicit `null`.
    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(allowPrefixes, forKey: .allowPrefixes)
        try c.encode(approvePrefixes, forKey: .approvePrefixes)
        try c.encode(denyPrefixes, forKey: .denyPrefixes)
        try c.encode(denyOptions, forKey: .denyOptions)
        try c.encode(denyTokens, forKey: .denyTokens)
        try c.encode(approveTokens, forKey: .approveTokens)
        try c.encode(approveTokensCi, forKey: .approveTokensCi)
        if let soleOptions {
            try c.encode(soleOptions, forKey: .soleOptions)
        } else {
            try c.encodeNil(forKey: .soleOptions)
        }
        try c.encode(leadingOptions, forKey: .leadingOptions)
        try c.encode(pathExemptPrefixes, forKey: .pathExemptPrefixes)
        if let maxExtraPositionals {
            try c.encode(maxExtraPositionals, forKey: .maxExtraPositionals)
        } else {
            try c.encodeNil(forKey: .maxExtraPositionals)
        }
        try c.encode(denyShellMeta, forKey: .denyShellMeta)
    }
}

/// The editable part of one tool (`ToolRules`). Env values use the TOML spelling
/// `secret:<name>` / `literal:<value>`.
struct ToolRules: Codable, Equatable, Hashable, Sendable {
    var approveAll: Bool
    var allowGitWorkspace: Bool
    var workspaces: [String]
    var home: HomeMode
    var stdin: Bool
    var passEnv: [String]
    var env: [String: String]
    var args: ArgRulesModel

    enum CodingKeys: String, CodingKey {
        case approveAll = "approve_all"
        case allowGitWorkspace = "allow_git_workspace"
        case workspaces
        case home
        case stdin
        case passEnv = "pass_env"
        case env
        case args
    }
}

/// A compiled-in preset, shown read-only next to the editable rules (`PresetRulesJson`).
struct PresetRulesModel: Codable, Equatable, Hashable, Sendable {
    let allowPrefixes: [[String]]
    let leadingOptions: [String]
    let maxExtraPositionals: UInt32?
    let denyPrefixes: [[String]]
    let denyOptions: [String]
    let denyTokens: [String]
    let approvePrefixes: [[String]]
    let approveTokensCi: [String]
    let pathExemptPrefixes: [[String]]
    let staticEnv: [String: String]
    let requiredStaticEnv: [String]
    let immutableEnv: [String: String]
    let envAllowlist: [String]
    let forceStdinFalse: Bool
    let getoptLong: Bool

    enum CodingKeys: String, CodingKey {
        case allowPrefixes = "allow_prefixes"
        case leadingOptions = "leading_options"
        case maxExtraPositionals = "max_extra_positionals"
        case denyPrefixes = "deny_prefixes"
        case denyOptions = "deny_options"
        case denyTokens = "deny_tokens"
        case approvePrefixes = "approve_prefixes"
        case approveTokensCi = "approve_tokens_ci"
        case pathExemptPrefixes = "path_exempt_prefixes"
        case staticEnv = "static_env"
        case requiredStaticEnv = "required_static_env"
        case immutableEnv = "immutable_env"
        case envAllowlist = "env_allowlist"
        case forceStdinFalse = "force_stdin_false"
        case getoptLong = "getopt_long"
    }
}

/// The merged rules the daemon enforces in Mode H (`EffectiveJson`).
struct EffectiveRulesModel: Codable, Equatable, Hashable, Sendable {
    let allowPrefixes: [[String]]
    let soleOptions: [String]
    let leadingOptions: [String]
    let denyPrefixes: [[String]]
    let denyOptions: [String]
    let denyTokens: [String]
    let approvePrefixes: [[String]]
    let approveTokens: [String]
    let approveTokensCi: [String]
    let pathExemptPrefixes: [[String]]
    let maxExtraPositionals: UInt32?
    let denyShellMeta: Bool
    let approveAll: Bool
    let stdinAllowed: Bool

    enum CodingKeys: String, CodingKey {
        case allowPrefixes = "allow_prefixes"
        case soleOptions = "sole_options"
        case leadingOptions = "leading_options"
        case denyPrefixes = "deny_prefixes"
        case denyOptions = "deny_options"
        case denyTokens = "deny_tokens"
        case approvePrefixes = "approve_prefixes"
        case approveTokens = "approve_tokens"
        case approveTokensCi = "approve_tokens_ci"
        case pathExemptPrefixes = "path_exempt_prefixes"
        case maxExtraPositionals = "max_extra_positionals"
        case denyShellMeta = "deny_shell_meta"
        case approveAll = "approve_all"
        case stdinAllowed = "stdin_allowed"
    }
}

/// One tool as shown in the Rules window (`ToolView`).
struct PolicyToolView: Codable, Equatable, Hashable, Identifiable, Sendable {
    let name: String
    let fixed: FixedFieldsModel
    let rules: ToolRules
    let presetRules: PresetRulesModel?
    let effective: EffectiveRulesModel

    var id: String { name }

    enum CodingKeys: String, CodingKey {
        case name
        case fixed
        case rules
        case presetRules = "preset_rules"
        case effective
    }
}

// MARK: - policy-client NDJSON events (mirrors `vault/src/policy_edit/ndjson.rs`)

/// Payload of the `loaded` event.
struct LoadedPolicy: Codable, Equatable, Sendable {
    let basePairDigest: String
    let version: UInt64
    let storedCounter: UInt64
    let signer: String
    let tools: [PolicyToolView]
    let secrets: [String]
    let secretsTruncated: Bool

    enum CodingKeys: String, CodingKey {
        case basePairDigest = "base_pair_digest"
        case version
        case storedCounter = "stored_counter"
        case signer
        case tools
        case secrets
        case secretsTruncated = "secrets_truncated"
    }

    func replacingSecrets(_ newSecrets: [String], truncated: Bool) -> LoadedPolicy {
        LoadedPolicy(
            basePairDigest: basePairDigest,
            version: version,
            storedCounter: storedCounter,
            signer: signer,
            tools: tools,
            secrets: newSecrets,
            secretsTruncated: truncated
        )
    }
}

/// Payload of the `preview` event.
struct PreviewInfo: Codable, Equatable, Sendable {
    let digest: String
    let version: UInt64
    let baseline: String
    let diff: [String]
    let warnings: [String]
}

/// Payload of the `error` event. `code` is an `ErrorCode` wire string, `session_expired`,
/// or `ek_pin_mismatch`.
struct PolicyClientErrorInfo: Codable, Equatable, Sendable {
    let code: String
    let message: String
    let retryAfterSecs: UInt64?
    let salt: String?
    let kdfId: UInt8?
    let ekFingerprint: String?

    enum CodingKeys: String, CodingKey {
        case code
        case message
        case retryAfterSecs = "retry_after_secs"
        case salt
        case kdfId = "kdf_id"
        case ekFingerprint = "ek_fingerprint"
    }

    init(
        code: String,
        message: String,
        retryAfterSecs: UInt64? = nil,
        salt: String? = nil,
        kdfId: UInt8? = nil,
        ekFingerprint: String? = nil
    ) {
        self.code = code
        self.message = message
        self.retryAfterSecs = retryAfterSecs
        self.salt = salt
        self.kdfId = kdfId
        self.ekFingerprint = ekFingerprint
    }
}

/// One stdout line of `pvault policy-client`, tagged by `"event"`.
enum PolicyClientEvent: Decodable, Equatable, Sendable {
    case kdf(salt: String, kdfId: UInt8)
    case ready
    case loaded(LoadedPolicy)
    case preview(PreviewInfo)
    case committed(version: UInt64, pairDigest: String)
    case error(PolicyClientErrorInfo)

    private enum CodingKeys: String, CodingKey {
        case event
        case salt
        case kdfId = "kdf_id"
        case version
        case pairDigest = "pair_digest"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let event = try c.decode(String.self, forKey: .event)
        switch event {
        case "kdf":
            let salt = try c.decode(String.self, forKey: .salt)
            let kdfId = try c.decode(UInt8.self, forKey: .kdfId)
            self = .kdf(salt: salt, kdfId: kdfId)
        case "ready":
            self = .ready
        case "loaded":
            self = .loaded(try LoadedPolicy(from: decoder))
        case "preview":
            self = .preview(try PreviewInfo(from: decoder))
        case "committed":
            let version = try c.decode(UInt64.self, forKey: .version)
            let pairDigest = try c.decode(String.self, forKey: .pairDigest)
            self = .committed(version: version, pairDigest: pairDigest)
        case "error":
            self = .error(try PolicyClientErrorInfo(from: decoder))
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .event,
                in: c,
                debugDescription: "Unknown policy-client event: \(event)"
            )
        }
    }
}

// MARK: - policy-client NDJSON commands

/// One staged tool edit (`ToolEdit`).
struct ToolEditModel: Codable, Equatable, Sendable {
    let tool: String
    let rules: ToolRules
}

/// One stdin line of `pvault policy-client`, tagged by `"cmd"`.
///
/// `init` is deliberately not a case: its line carries the password hex and is
/// built only in a zeroed byte buffer (`PolicyInitLine.build`).
enum PolicyClientCommand: Encodable, Equatable, Sendable {
    case load
    case preview(basePairDigest: String, edits: [ToolEditModel])
    case commit(digest: String)

    private enum CodingKeys: String, CodingKey {
        case cmd
        case basePairDigest = "base_pair_digest"
        case edits
        case digest
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .load:
            try c.encode("load", forKey: .cmd)
        case .preview(let basePairDigest, let edits):
            try c.encode("preview", forKey: .cmd)
            try c.encode(basePairDigest, forKey: .basePairDigest)
            try c.encode(edits, forKey: .edits)
        case .commit(let digest):
            try c.encode("commit", forKey: .cmd)
            try c.encode(digest, forKey: .digest)
        }
    }
}

// MARK: - policy-check (mirrors `CheckInput` / `CheckOutput` in `vault/src/commands/policy_edit.rs`)

/// `pvault policy-check` input. `argv` is omitted when `nil` (Rust `#[serde(default)]`).
struct PolicyCheckInput: Encodable, Equatable, Sendable {
    let tool: String
    let fixed: FixedFieldsModel
    let rules: ToolRules
    let argv: [String]?
}

/// `pvault policy-check` output. `verdict` is `allow` | `approve` | `deny` when `argv` was given.
struct PolicyCheckResult: Decodable, Equatable, Sendable {
    let effective: EffectiveRulesModel
    let verdict: String?
    let rule: String?
    let code: String?
    let message: String?
}

// MARK: - Promote from Approval Card

/// What "Edit Rule…" on an approval card hands to the Rules window. Raw (unescaped)
/// strings: views escape them, `PromotePlanner` inspects them.
struct PromoteRequest: Equatable, Sendable {
    let tool: String
    let argv: [String]
    let matchedRule: String
    let approvalId: String
    let isDaemonTruncated: Bool

    init(tool: String, argv: [String], matchedRule: String, approvalId: String, isDaemonTruncated: Bool) {
        self.tool = tool
        self.argv = argv
        self.matchedRule = matchedRule
        self.approvalId = approvalId
        self.isDaemonTruncated = isDaemonTruncated
    }

    init(view: ApprovalView) {
        self.init(
            tool: view.tool,
            argv: view.argv,
            matchedRule: view.matchedRule,
            approvalId: view.id,
            isDaemonTruncated: view.isDaemonTruncated
        )
    }
}

/// The list a promoted prefix is appended to.
enum PromoteTarget: String, CaseIterable, Sendable {
    case allow
    case requireApproval
    case deny

    var label: String {
        switch self {
        case .allow:
            return "Allow"
        case .requireApproval:
            return "Require approval"
        case .deny:
            return "Deny"
        }
    }

    /// The `[tools.<name>.args]` key the prefix lands in.
    var fieldName: String {
        switch self {
        case .allow:
            return "allow_prefixes"
        case .requireApproval:
            return "approve_prefixes"
        case .deny:
            return "deny_prefixes"
        }
    }
}
