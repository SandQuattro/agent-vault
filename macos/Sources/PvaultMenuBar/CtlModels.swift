import Foundation

// MARK: - ctl-client NDJSON models

/// The daemon's `StatusInfo` as carried by `ctl-client` events (snake_case keys).
///
/// Every optional decodes from both a missing key and `null`.
struct CtlStatus: Codable, Equatable, Sendable {
    let locked: Bool
    let ttlRemainingSecs: UInt64?
    let mlock: String
    let pendingApprovals: UInt32
    let kdfId: UInt8?
    let weakPassword: Bool?
    let signerFingerprint: String?
    let generation: UInt64?
    let daemonPid: UInt32
    let sessionTtlCapSecs: UInt64?

    enum CodingKeys: String, CodingKey {
        case locked
        case ttlRemainingSecs = "ttl_remaining_secs"
        case mlock
        case pendingApprovals = "pending_approvals"
        case kdfId = "kdf_id"
        case weakPassword = "weak_password"
        case signerFingerprint = "signer_fingerprint"
        case generation
        case daemonPid = "daemon_pid"
        case sessionTtlCapSecs = "session_ttl_cap_secs"
    }
}

extension CtlStatus {
    // In an extension so the memberwise initializer stays available.
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        locked = try c.decode(Bool.self, forKey: .locked)
        ttlRemainingSecs = try c.decodeIfPresent(UInt64.self, forKey: .ttlRemainingSecs)
        mlock = try c.decode(String.self, forKey: .mlock)
        pendingApprovals = try c.decode(UInt32.self, forKey: .pendingApprovals)
        kdfId = try c.decodeIfPresent(UInt8.self, forKey: .kdfId)
        weakPassword = try c.decodeIfPresent(Bool.self, forKey: .weakPassword)
        signerFingerprint = try c.decodeIfPresent(String.self, forKey: .signerFingerprint)
        generation = try c.decodeIfPresent(UInt64.self, forKey: .generation)
        daemonPid = try c.decode(UInt32.self, forKey: .daemonPid)
        sessionTtlCapSecs = try c.decodeIfPresent(UInt64.self, forKey: .sessionTtlCapSecs)
    }
}

/// `ready.auth`: `none` (plain mode, no MAC'd session) or `session` (authenticated session).
enum CtlReadyAuth: String, Codable, Sendable {
    case none
    case session
}

/// The `audit_tail` event: raw JSON lines, newest last. `cut` lists indexes of lines the
/// daemon cut at the per-line limit.
struct AuditTailResult: Equatable, Sendable {
    let lines: [String]
    let cut: [Int]
    let requested: Int
    let truncated: Bool
}

/// The `audit_verify` event (the daemon's chain verification report).
struct VerifyResult: Equatable, Sendable {
    let ok: Bool
    let files: Int
    let entries: UInt64
    let checkpoints: UInt64
    let info: [String]
    let warnings: [String]
    let error: String?
    let infoTruncated: Bool
    let warningsTruncated: Bool
}

/// Payload of the `error` event. `code` is an `ErrorCode` wire string, `session_expired`
/// or a client-side code such as `protocol_error`.
struct CtlClientErrorInfo: Decodable, Equatable, Sendable {
    let code: String
    let message: String
    let retryAfterSecs: UInt64?
    let salt: String?
    let kdfId: UInt8?

    enum CodingKeys: String, CodingKey {
        case code
        case message
        case retryAfterSecs = "retry_after_secs"
        case salt
        case kdfId = "kdf_id"
    }

    init(
        code: String,
        message: String,
        retryAfterSecs: UInt64? = nil,
        salt: String? = nil,
        kdfId: UInt8? = nil
    ) {
        self.code = code
        self.message = message
        self.retryAfterSecs = retryAfterSecs
        self.salt = salt
        self.kdfId = kdfId
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        code = try c.decode(String.self, forKey: .code)
        message = try c.decode(String.self, forKey: .message)
        retryAfterSecs = try c.decodeIfPresent(UInt64.self, forKey: .retryAfterSecs)
        salt = try c.decodeIfPresent(String.self, forKey: .salt)
        kdfId = try c.decodeIfPresent(UInt8.self, forKey: .kdfId)
    }
}

/// One stdout line of `pvault ctl-client`, tagged by `"event"`. An unknown tag throws.
enum CtlClientEvent: Decodable, Equatable, Sendable {
    case kdf(salt: String, kdfId: UInt8, locked: Bool)
    case ready(CtlReadyAuth)
    case status(CtlStatus, authenticated: Bool)
    case locked(CtlStatus?)
    case unlocked(ttlSecs: UInt64, status: CtlStatus?)
    case alreadyUnlocked(CtlStatus)
    case ttlExtended(ttlSecs: UInt64, status: CtlStatus)
    case auditTail(AuditTailResult)
    case auditVerify(VerifyResult)
    case error(CtlClientErrorInfo)

    private enum CodingKeys: String, CodingKey {
        case event
        case salt
        case kdfId = "kdf_id"
        case locked
        case auth
        case status
        case authenticated
        case ttlSecs = "ttl_secs"
        case lines
        case cut
        case requested
        case truncated
        case ok
        case files
        case entries
        case checkpoints
        case info
        case warnings
        case error
        case infoTruncated = "info_truncated"
        case warningsTruncated = "warnings_truncated"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let event = try c.decode(String.self, forKey: .event)
        switch event {
        case "kdf":
            self = .kdf(
                salt: try c.decode(String.self, forKey: .salt),
                kdfId: try c.decode(UInt8.self, forKey: .kdfId),
                locked: try c.decode(Bool.self, forKey: .locked)
            )
        case "ready":
            self = .ready(try c.decode(CtlReadyAuth.self, forKey: .auth))
        case "status":
            self = .status(
                try c.decode(CtlStatus.self, forKey: .status),
                authenticated: try c.decode(Bool.self, forKey: .authenticated)
            )
        case "locked":
            self = .locked(try c.decodeIfPresent(CtlStatus.self, forKey: .status))
        case "unlocked":
            self = .unlocked(
                ttlSecs: try c.decode(UInt64.self, forKey: .ttlSecs),
                status: try c.decodeIfPresent(CtlStatus.self, forKey: .status)
            )
        case "already_unlocked":
            self = .alreadyUnlocked(try c.decode(CtlStatus.self, forKey: .status))
        case "ttl_extended":
            self = .ttlExtended(
                ttlSecs: try c.decode(UInt64.self, forKey: .ttlSecs),
                status: try c.decode(CtlStatus.self, forKey: .status)
            )
        case "audit_tail":
            self = .auditTail(AuditTailResult(
                lines: try c.decode([String].self, forKey: .lines),
                cut: try c.decode([Int].self, forKey: .cut),
                requested: try c.decode(Int.self, forKey: .requested),
                truncated: try c.decode(Bool.self, forKey: .truncated)
            ))
        case "audit_verify":
            self = .auditVerify(VerifyResult(
                ok: try c.decode(Bool.self, forKey: .ok),
                files: try c.decode(Int.self, forKey: .files),
                entries: try c.decode(UInt64.self, forKey: .entries),
                checkpoints: try c.decode(UInt64.self, forKey: .checkpoints),
                info: try c.decode([String].self, forKey: .info),
                warnings: try c.decode([String].self, forKey: .warnings),
                error: try c.decodeIfPresent(String.self, forKey: .error),
                infoTruncated: try c.decode(Bool.self, forKey: .infoTruncated),
                warningsTruncated: try c.decode(Bool.self, forKey: .warningsTruncated)
            ))
        case "error":
            self = .error(try CtlClientErrorInfo(from: decoder))
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .event,
                in: c,
                debugDescription: "Unknown ctl-client event: \(event)"
            )
        }
    }
}

// MARK: - ctl-client NDJSON commands

/// A non-secret stdin line of `pvault ctl-client`.
///
/// `init` and `unlock` are deliberately not cases: their lines can carry the password hex
/// and are built only in zeroed byte buffers (`CtlInitLine`, `CtlUnlockLine`).
enum CtlClientCommand: Equatable, Sendable {
    case status
    case lock
    case extendTtl(UInt64)
    case auditTail(Int)
    case auditVerify

    /// The exact NDJSON line, including the trailing `\n`.
    var line: [UInt8] {
        let text: String
        switch self {
        case .status:
            text = "{\"cmd\":\"status\"}\n"
        case .lock:
            text = "{\"cmd\":\"lock\"}\n"
        case .extendTtl(let secs):
            text = "{\"cmd\":\"extend_ttl\",\"ttl_secs\":" + String(secs) + "}\n"
        case .auditTail(let n):
            text = "{\"cmd\":\"audit_tail\",\"n\":" + String(n) + "}\n"
        case .auditVerify:
            text = "{\"cmd\":\"audit_verify\"}\n"
        }
        return Array(text.utf8)
    }
}

// MARK: - TTL formatting

enum TTLFormat {
    /// `"Xh Ym"`, `"Xm Ys"` or `"Xs"`.
    static func short(_ secs: UInt64) -> String {
        if secs >= 3600 {
            let h = secs / 3600
            let m = (secs % 3600) / 60
            return "\(h)h \(m)m"
        }
        if secs >= 60 {
            let m = secs / 60
            let s = secs % 60
            return "\(m)m \(s)s"
        }
        return "\(secs)s"
    }

    /// The unlock / +TTL choices in words; anything else falls back to `short`.
    static func duration(_ secs: UInt64) -> String {
        switch secs {
        case 900:
            return "15 min"
        case 3600:
            return "1 hour"
        case 28800:
            return "8 hours"
        default:
            return short(secs)
        }
    }
}

// MARK: - Audit viewer

/// One raw audit line decoded for the Audit window. Every field is optional and unknown
/// keys are ignored, so newer daemons can add fields without breaking parsing.
struct AuditRecord: Decodable, Equatable, Sendable {
    let seq: UInt64?
    let ts: String?
    let event: String?
    let tool: String?
    let argv: [String]?
    let cwd: String?
    let workspace: String?
    let socket: String?
    let decision: String?
    let code: String?
    let exit: Int32?
    let approver: String?
    let generation: UInt64?

    /// `decision`, else `code`, else `"—"`.
    var outcome: String {
        decision ?? code ?? "\u{2014}"
    }
}

/// One `audit_tail` line. `record == nil` marks an unparsed row (cut by the daemon or
/// not a decodable JSON object); only `raw` is shown for it.
struct AuditRow: Identifiable, Equatable, Sendable {
    /// Index into `AuditTailResult.lines`.
    let id: Int
    let raw: String
    let record: AuditRecord?

    static func rows(from tail: AuditTailResult) -> [AuditRow] {
        let cut = Set(tail.cut)
        let decoder = JSONDecoder()
        var rows: [AuditRow] = []
        rows.reserveCapacity(tail.lines.count)
        for (index, line) in tail.lines.enumerated() {
            let record: AuditRecord?
            if cut.contains(index) {
                record = nil
            } else {
                record = try? decoder.decode(AuditRecord.self, from: Data(line.utf8))
            }
            rows.append(AuditRow(id: index, raw: line, record: record))
        }
        return rows
    }
}

/// The Audit window's search box and Event / Tool / Outcome pickers (`nil` = All).
struct AuditFilter: Equatable, Sendable {
    var search = ""
    var event: String?
    var tool: String?
    var outcome: String?

    /// `search` is a case-insensitive substring of the raw line (empty matches all).
    /// Each set picker must equal the record's field; unparsed rows match only while
    /// every picker is All.
    func matches(_ row: AuditRow) -> Bool {
        if !search.isEmpty, row.raw.range(of: search, options: .caseInsensitive) == nil {
            return false
        }
        guard let record = row.record else {
            return event == nil && tool == nil && outcome == nil
        }
        if let event, record.event != event {
            return false
        }
        if let tool, record.tool != tool {
            return false
        }
        if let outcome, record.outcome != outcome {
            return false
        }
        return true
    }

    func apply(_ rows: [AuditRow]) -> [AuditRow] {
        rows.filter { matches($0) }
    }
}

/// The picker values: sorted distinct values of the parsed rows.
struct AuditFacets: Equatable, Sendable {
    let events: [String]
    let tools: [String]
    let outcomes: [String]

    static func from(_ rows: [AuditRow]) -> AuditFacets {
        var events = Set<String>()
        var tools = Set<String>()
        var outcomes = Set<String>()
        for row in rows {
            guard let record = row.record else { continue }
            if let event = record.event {
                events.insert(event)
            }
            if let tool = record.tool {
                tools.insert(tool)
            }
            outcomes.insert(record.outcome)
        }
        return AuditFacets(events: events.sorted(), tools: tools.sorted(), outcomes: outcomes.sorted())
    }
}

extension AuditTailResult {
    /// Claims the reply size limit only when the daemon reports `truncated`, so a short
    /// log (`lines.count < requested`) shows a neutral count.
    var countBanner: String {
        if truncated {
            return "Showing the newest " + String(lines.count) + " of " + String(requested)
                + " lines (reply size limit)"
        }
        return String(lines.count) + " lines"
    }
}

/// Verify Chain banner texts. `verify` escapes the daemon's error and warning text.
enum AuditBanner {
    static let notVerified = "Not verified \u{2014} click Verify Chain to attest log integrity"
    static let verifyCaveat = "Verification covers the whole chain at verification time, not only the listed lines, and assumes the host relay has not previously captured ROOT."

    private static let timeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "HH:mm"
        return f
    }()

    /// `"Chain OK · N entries · N files · N checkpoints · verified HH:mm"` or
    /// `"Chain FAILED: <error> · <first warning>"`, plus `" (list cut)"` when the daemon
    /// cut `info` or `warnings`.
    static func verify(_ r: VerifyResult, at: Date) -> (ok: Bool, text: String) {
        var text: String
        if r.ok {
            text = "Chain OK \u{00B7} " + String(r.entries) + " entries \u{00B7} " + String(r.files)
                + " files \u{00B7} " + String(r.checkpoints) + " checkpoints \u{00B7} verified "
                + timeFormatter.string(from: at)
        } else {
            text = "Chain FAILED: " + DisplayEscaping.visible(r.error ?? "unknown error")
            if let warning = r.warnings.first {
                text += " \u{00B7} " + DisplayEscaping.visible(warning)
            }
        }
        if r.infoTruncated || r.warningsTruncated {
            text += " (list cut)"
        }
        return (r.ok, text)
    }
}
