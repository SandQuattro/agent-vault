import Foundation

// MARK: - ApprovalView wire mirrors

struct EnvSecretRef: Codable, Equatable, Hashable, Sendable {
    let variable: String
    let secret: String

    enum CodingKeys: String, CodingKey {
        case variable = "var"
        case secret
    }
}

struct PeerView: Codable, Equatable, Hashable, Sendable {
    let pid: Int32?
    let uid: UInt32
    let exe: String?
}

struct ConfigDigestView: Codable, Equatable, Hashable, Sendable {
    let path: String
    let digest: String?
    let changedSinceLastApproval: Bool

    enum CodingKeys: String, CodingKey {
        case path
        case digest
        case changedSinceLastApproval = "changed_since_last_approval"
    }
}

struct ApprovalView: Codable, Equatable, Hashable, Identifiable, Sendable {
    let id: String
    let tool: String
    let exec: String
    let argv: [String]
    let envSecrets: [EnvSecretRef]
    let cwd: String
    let workspace: String
    let socket: String
    let peer: PeerView
    let matchedRule: String
    let configDigests: [ConfigDigestView]
    let createdUnix: UInt64
    let deadlineUnix: UInt64

    enum CodingKeys: String, CodingKey {
        case id
        case tool
        case exec
        case argv
        case envSecrets = "env_secrets"
        case cwd
        case workspace
        case socket
        case peer
        case matchedRule = "matched_rule"
        case configDigests = "config_digests"
        case createdUnix = "created_unix"
        case deadlineUnix = "deadline_unix"
    }

    /// Mirrors `vault/src/approver/wire.rs::is_view_truncated`.
    /// Checks every display field (never `id` or `config_digests[].digest`) for
    /// the daemon's `…(+<ascii-digits> bytes)` truncation suffix.
    var isDaemonTruncated: Bool {
        if Self.hasTruncationSuffix(tool)
            || Self.hasTruncationSuffix(exec)
            || Self.hasTruncationSuffix(cwd)
            || Self.hasTruncationSuffix(workspace)
            || Self.hasTruncationSuffix(socket)
            || Self.hasTruncationSuffix(matchedRule)
        {
            return true
        }
        if argv.contains(where: Self.hasTruncationSuffix) {
            return true
        }
        if envSecrets.contains(where: {
            Self.hasTruncationSuffix($0.variable) || Self.hasTruncationSuffix($0.secret)
        }) {
            return true
        }
        if let exe = peer.exe, Self.hasTruncationSuffix(exe) {
            return true
        }
        if configDigests.contains(where: { Self.hasTruncationSuffix($0.path) }) {
            return true
        }
        return false
    }

    /// The command as one line, `tool argv…`, one POSIX shell word per token
    /// (mirrors `telegram/src/render.rs::command_line`).
    var commandLine: String {
        ([tool] + argv.map(Self.shellWord)).joined(separator: " ")
    }

    /// `token` unchanged when it has only `A-Z a-z 0-9 _ @ % + = : , . / -`,
    /// otherwise single-quoted with `'` written as `'\''`. A quoted word with
    /// any non-ASCII scalar is wrapped in U+2066 … U+2069 (left-to-right
    /// isolate). Works on Unicode scalars: `Character` comparison would treat
    /// `'` + a combining mark as a different character and KELVIN SIGN as `K`.
    static func shellWord(_ token: String) -> String {
        let scalars = token.unicodeScalars
        let safe = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_@%+=:,./-".unicodeScalars)
        if !scalars.isEmpty && scalars.allSatisfy(safe.contains) {
            return token
        }
        let quoted = "'" + token.replacingOccurrences(of: "'", with: #"'\''"#, options: .literal) + "'"
        return scalars.allSatisfy(\.isASCII) ? quoted : "\u{2066}" + quoted + "\u{2069}"
    }

    /// Returns true if `s` ends with `…(+<1+ ASCII digits> bytes)`.
    static func hasTruncationSuffix(_ s: String) -> Bool {
        let tail = " bytes)"
        let marker = "\u{2026}(+"
        guard s.hasSuffix(tail) else { return false }
        let withoutTail = s.dropLast(tail.count)
        let scalars = withoutTail.unicodeScalars
        var idx = scalars.endIndex
        var digitCount = 0
        while idx > scalars.startIndex {
            let prev = scalars.index(before: idx)
            let v = scalars[prev].value
            if v >= 0x30 && v <= 0x39 {
                idx = prev
                digitCount += 1
            } else {
                break
            }
        }
        guard digitCount > 0 else { return false }
        return String(scalars[..<idx]).hasSuffix(marker)
    }
}

// MARK: - Approver info & engine state

struct ApproverInfo: Codable, Equatable, Hashable, Sendable {
    let name: String
    let fingerprint: String
    let notifyOnly: Bool
    let tools: [String]

    enum CodingKeys: String, CodingKey {
        case name
        case fingerprint
        case notifyOnly = "notify_only"
        case tools
    }
}

enum EngineState: Equatable, Sendable {
    case connecting
    case locked
    case ready(ApproverInfo, ttlRemainingSecs: UInt64?)
    case disconnected(reason: String, retryInSecs: UInt64)
    case authFailed(reason: String, retryInSecs: UInt64)
}

enum ApprovalOutcome: String, Codable, Equatable, Hashable, Sendable {
    case approved
    case denied
    case timeout
    case cancelled
}

// MARK: - EngineEvent (NDJSON stdout)

enum EngineEvent: Decodable, Equatable, Sendable {
    case state(EngineState)
    case status(locked: Bool, ttlRemainingSecs: UInt64?, pendingApprovals: UInt32)
    case snapshot([ApprovalView])
    case requested(ApprovalView)
    case resolved(id: String, outcome: ApprovalOutcome, resolvedBy: String?)
    case result(cmd: String, id: String, ok: Bool, code: String?, message: String?)
    case error(message: String)

    private enum CodingKeys: String, CodingKey {
        case event
        case state
        case approver
        case ttlRemainingSecs = "ttl_remaining_secs"
        case reason
        case retryInSecs = "retry_in_secs"
        case locked
        case pendingApprovals = "pending_approvals"
        case items
        case approval
        case id
        case outcome
        case resolvedBy = "resolved_by"
        case cmd
        case ok
        case code
        case message
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let event = try c.decode(String.self, forKey: .event)
        switch event {
        case "state":
            let st = try c.decode(String.self, forKey: .state)
            switch st {
            case "connecting":
                self = .state(.connecting)
            case "locked":
                self = .state(.locked)
            case "ready":
                let approver = try c.decode(ApproverInfo.self, forKey: .approver)
                let ttl = try c.decodeIfPresent(UInt64.self, forKey: .ttlRemainingSecs)
                self = .state(.ready(approver, ttlRemainingSecs: ttl))
            case "disconnected":
                let reason = try c.decode(String.self, forKey: .reason)
                let retry = try c.decode(UInt64.self, forKey: .retryInSecs)
                self = .state(.disconnected(reason: reason, retryInSecs: retry))
            case "auth_failed":
                let reason = try c.decode(String.self, forKey: .reason)
                let retry = try c.decode(UInt64.self, forKey: .retryInSecs)
                self = .state(.authFailed(reason: reason, retryInSecs: retry))
            default:
                throw DecodingError.dataCorruptedError(
                    forKey: .state,
                    in: c,
                    debugDescription: "Unknown engine state: \(st)"
                )
            }
        case "status":
            let locked = try c.decode(Bool.self, forKey: .locked)
            let ttl = try c.decodeIfPresent(UInt64.self, forKey: .ttlRemainingSecs)
            let pending = try c.decode(UInt32.self, forKey: .pendingApprovals)
            self = .status(locked: locked, ttlRemainingSecs: ttl, pendingApprovals: pending)
        case "snapshot":
            let items = try c.decode([ApprovalView].self, forKey: .items)
            self = .snapshot(items)
        case "requested":
            let approval = try c.decode(ApprovalView.self, forKey: .approval)
            self = .requested(approval)
        case "resolved":
            let id = try c.decode(String.self, forKey: .id)
            let outcome = try c.decode(ApprovalOutcome.self, forKey: .outcome)
            let resolvedBy = try c.decodeIfPresent(String.self, forKey: .resolvedBy)
            self = .resolved(id: id, outcome: outcome, resolvedBy: resolvedBy)
        case "result":
            let cmd = try c.decode(String.self, forKey: .cmd)
            let id = try c.decode(String.self, forKey: .id)
            let ok = try c.decode(Bool.self, forKey: .ok)
            let code = try c.decodeIfPresent(String.self, forKey: .code)
            let message = try c.decodeIfPresent(String.self, forKey: .message)
            self = .result(cmd: cmd, id: id, ok: ok, code: code, message: message)
        case "error":
            let message = try c.decode(String.self, forKey: .message)
            self = .error(message: message)
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .event,
                in: c,
                debugDescription: "Unknown engine event: \(event)"
            )
        }
    }
}

// MARK: - EngineCmd (NDJSON stdin)

enum EngineCmd: Codable, Equatable, Sendable, CustomDebugStringConvertible {
    case initSeed(seedHex: String)
    case approve(id: String)
    case deny(id: String)
    case reconnect

    private enum CodingKeys: String, CodingKey {
        case cmd
        case seedHex = "seed_hex"
        case id
    }

    var debugDescription: String {
        switch self {
        case .initSeed:
            return "EngineCmd.initSeed(<redacted>)"
        case .approve(let id):
            return "EngineCmd.approve(id: \(id))"
        case .deny(let id):
            return "EngineCmd.deny(id: \(id))"
        case .reconnect:
            return "EngineCmd.reconnect"
        }
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let cmd = try c.decode(String.self, forKey: .cmd)
        switch cmd {
        case "init":
            let seedHex = try c.decode(String.self, forKey: .seedHex)
            self = .initSeed(seedHex: seedHex)
        case "approve":
            let id = try c.decode(String.self, forKey: .id)
            self = .approve(id: id)
        case "deny":
            let id = try c.decode(String.self, forKey: .id)
            self = .deny(id: id)
        case "reconnect":
            self = .reconnect
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .cmd,
                in: c,
                debugDescription: "Unknown engine cmd: \(cmd)"
            )
        }
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .initSeed(let seedHex):
            try c.encode("init", forKey: .cmd)
            try c.encode(seedHex, forKey: .seedHex)
        case .approve(let id):
            try c.encode("approve", forKey: .cmd)
            try c.encode(id, forKey: .id)
        case .deny(let id):
            try c.encode("deny", forKey: .cmd)
            try c.encode(id, forKey: .id)
        case .reconnect:
            try c.encode("reconnect", forKey: .cmd)
        }
    }
}

// MARK: - History & Validation

struct ResolvedRecord: Identifiable, Equatable, Sendable {
    let id: UUID
    let approvalId: String
    let tool: String?
    let outcome: ApprovalOutcome
    let resolvedBy: String?
    let resolvedAt: Date

    init(
        id: UUID = UUID(),
        approvalId: String,
        tool: String?,
        outcome: ApprovalOutcome,
        resolvedBy: String?,
        resolvedAt: Date
    ) {
        self.id = id
        self.approvalId = approvalId
        self.tool = tool
        self.outcome = outcome
        self.resolvedBy = resolvedBy
        self.resolvedAt = resolvedAt
    }
}

enum Validation {
    /// `^[a-z0-9][a-z0-9_-]{0,63}$` (mirrors `wire::is_valid_approver_name`).
    static func isValidApproverName(_ name: String) -> Bool {
        let bytes = Array(name.utf8)
        guard !bytes.isEmpty, bytes.count <= 64 else { return false }
        let first = bytes[0]
        guard isLowerAlnum(first) else { return false }
        for b in bytes.dropFirst() {
            if !(isLowerAlnum(b) || b == UInt8(ascii: "_") || b == UInt8(ascii: "-")) {
                return false
            }
        }
        return true
    }

    /// `^[A-Za-z0-9_./~+-]+$` (mirrors `engine::validate_remote_bin`).
    static func isValidRemoteBin(_ bin: String) -> Bool {
        let bytes = Array(bin.utf8)
        guard !bytes.isEmpty else { return false }
        for b in bytes {
            let ok = isLowerAlnum(b)
                || (b >= UInt8(ascii: "A") && b <= UInt8(ascii: "Z"))
                || b == UInt8(ascii: "_")
                || b == UInt8(ascii: ".")
                || b == UInt8(ascii: "/")
                || b == UInt8(ascii: "~")
                || b == UInt8(ascii: "+")
                || b == UInt8(ascii: "-")
            if !ok {
                return false
            }
        }
        return true
    }

    /// Non-empty, no leading '-', no whitespace or control characters
    /// (mirrors `engine::validate_ssh_target`).
    static func isValidSSHTarget(_ target: String) -> Bool {
        guard !target.isEmpty, !target.hasPrefix("-") else { return false }
        for scalar in target.unicodeScalars {
            if scalar.properties.isWhitespace || scalar.properties.generalCategory == .control {
                return false
            }
        }
        return true
    }

    private static func isLowerAlnum(_ b: UInt8) -> Bool {
        (b >= UInt8(ascii: "a") && b <= UInt8(ascii: "z"))
            || (b >= UInt8(ascii: "0") && b <= UInt8(ascii: "9"))
    }
}

// MARK: - Banner formatting helpers (pure, testable)

enum NotificationFormatter {
    static let subcommandMaxChars = 60

    static func title(for view: ApprovalView) -> String {
        "pvault \u{00B7} \(view.tool)"
    }

    /// `<tool>` plus leading argv tokens before the first `-`-prefixed token,
    /// capped at 60 characters (mirrors `vault/src/daemon/notify.rs::notification_text`).
    static func subtitle(for view: ApprovalView) -> String {
        var leading: [String] = []
        for token in view.argv {
            if token.hasPrefix("-") {
                break
            }
            leading.append(token)
        }
        let raw = ([view.tool] + leading).joined(separator: " ")
        return truncateChars(raw, max: subcommandMaxChars)
    }

    static func body(for view: ApprovalView, nowUnix: UInt64 = UInt64(max(0, Date().timeIntervalSince1970))) -> String {
        let base = cwdBasename(view.cwd)
        let remaining = view.deadlineUnix > nowUnix ? view.deadlineUnix - nowUnix : 0
        return "ID \(view.id) \u{00B7} \(base) \u{00B7} \(remaining)s left"
    }

    static func cwdBasename(_ cwd: String) -> String {
        let trimmed = cwd.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        if trimmed.isEmpty {
            return cwd.isEmpty ? "/" : cwd
        }
        let last = URL(fileURLWithPath: cwd).lastPathComponent
        return last.isEmpty ? cwd : last
    }

    static func truncateChars(_ s: String, max: Int) -> String {
        guard max > 0 else { return "" }
        if s.count <= max {
            return s
        }
        return String(s.prefix(max - 1)) + "\u{2026}"
    }
}
