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

// MARK: - Secrets Manager & Sealed Inbox models

enum CtlSecretPutMode: String, Codable, Equatable, Sendable {
    case create
    case rotate
}

struct CtlSecretMeta: Codable, Equatable, Identifiable, Sendable {
    let name: String
    let createdUnix: UInt64
    let updatedUnix: UInt64
    let rotations: UInt32
    let multiline: Bool
    let tag: String
    let referencedByTools: [String]

    var id: String { name }

    enum CodingKeys: String, CodingKey {
        case name
        case createdUnix = "created_unix"
        case updatedUnix = "updated_unix"
        case rotations
        case multiline
        case tag
        case referencedByTools = "referenced_by_tools"
    }
}

enum CtlInboxStatus: String, Codable, Equatable, Sendable {
    case new
    case overwrites
    case corrupt
    case ekMismatch = "ek_mismatch"
}

struct CtlInboxEntryView: Codable, Equatable, Identifiable, Sendable {
    let id: String
    let digest: String
    let status: CtlInboxStatus
    let name: String?
    let valueLen: UInt32?
    let createdUnix: UInt64?
    let existingUpdatedUnix: UInt64?
    let existingRotations: UInt32?
    let existingTag: String?
    let olderThanExisting: Bool

    enum CodingKeys: String, CodingKey {
        case id
        case digest
        case status
        case name
        case valueLen = "value_len"
        case createdUnix = "created_unix"
        case existingUpdatedUnix = "existing_updated_unix"
        case existingRotations = "existing_rotations"
        case existingTag = "existing_tag"
        case olderThanExisting = "older_than_existing"
    }

    init(
        id: String,
        digest: String,
        status: CtlInboxStatus,
        name: String? = nil,
        valueLen: UInt32? = nil,
        createdUnix: UInt64? = nil,
        existingUpdatedUnix: UInt64? = nil,
        existingRotations: UInt32? = nil,
        existingTag: String? = nil,
        olderThanExisting: Bool = false
    ) {
        self.id = id
        self.digest = digest
        self.status = status
        self.name = name
        self.valueLen = valueLen
        self.createdUnix = createdUnix
        self.existingUpdatedUnix = existingUpdatedUnix
        self.existingRotations = existingRotations
        self.existingTag = existingTag
        self.olderThanExisting = olderThanExisting
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        digest = try c.decode(String.self, forKey: .digest)
        status = try c.decode(CtlInboxStatus.self, forKey: .status)
        name = try c.decodeIfPresent(String.self, forKey: .name)
        valueLen = try c.decodeIfPresent(UInt32.self, forKey: .valueLen)
        createdUnix = try c.decodeIfPresent(UInt64.self, forKey: .createdUnix)
        existingUpdatedUnix = try c.decodeIfPresent(UInt64.self, forKey: .existingUpdatedUnix)
        existingRotations = try c.decodeIfPresent(UInt32.self, forKey: .existingRotations)
        existingTag = try c.decodeIfPresent(String.self, forKey: .existingTag)
        olderThanExisting = try c.decode(Bool.self, forKey: .olderThanExisting)
    }
}

enum CtlInboxDestExpectation: Equatable, Sendable, Encodable {
    case absent
    case present(updatedUnix: UInt64, rotations: UInt32, tag: String)

    private enum CodingKeys: String, CodingKey {
        case state
        case updatedUnix = "updated_unix"
        case rotations
        case tag
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .absent:
            try c.encode("absent", forKey: .state)
        case .present(let updatedUnix, let rotations, let tag):
            try c.encode("present", forKey: .state)
            try c.encode(updatedUnix, forKey: .updatedUnix)
            try c.encode(rotations, forKey: .rotations)
            try c.encode(tag, forKey: .tag)
        }
    }
}

struct CtlInboxAcceptEntry: Equatable, Sendable, Encodable {
    let id: String
    let digest: String
    let expectedDest: CtlInboxDestExpectation

    enum CodingKeys: String, CodingKey {
        case id
        case digest
        case expectedDest = "expected_dest"
    }
}

struct CtlSecretListResult: Equatable, Sendable {
    let secrets: [CtlSecretMeta]
    let truncated: Bool
    let ekFingerprint: String
    let vaultPubArmored: String
    let inboxCount: Int
}

struct CtlSecretPutResult: Equatable, Sendable {
    let item: CtlSecretMeta
    let created: Bool
}

struct CtlInboxDropResult: Equatable, Sendable {
    let id: String
    let digest: String
}

struct CtlInboxListResult: Equatable, Sendable {
    let items: [CtlInboxEntryView]
    let truncated: Bool
    let vaultGeneration: UInt64
}

struct CtlInboxAcceptResult: Equatable, Sendable {
    let imported: [String]
    let skipped: [String]
}

enum EkFingerprintFormat {
    /// Formats a 32-hex EK fingerprint into `XXXX-XXXX-…` uppercase groups for display.
    static func dashed(_ hex32: String) -> String {
        let upper = hex32.uppercased()
        guard upper.count == 32 else { return DisplayEscaping.visible(hex32) }
        var groups: [Substring] = []
        groups.reserveCapacity(8)
        var idx = upper.startIndex
        for _ in 0..<8 {
            let next = upper.index(idx, offsetBy: 4)
            groups.append(upper[idx..<next])
            idx = next
        }
        return groups.joined(separator: "-")
    }

    static func isValidHex32(_ s: String) -> Bool {
        s.utf8.count == 32 && s.utf8.allSatisfy { b in
            (b >= UInt8(ascii: "0") && b <= UInt8(ascii: "9"))
                || (b >= UInt8(ascii: "a") && b <= UInt8(ascii: "f"))
        }
    }
}

/// Payload of the `error` event. `code` is an `ErrorCode` wire string, `session_expired`
/// or a client-side code such as `protocol_error`. Same fields and keys as `policy-client`.
typealias CtlClientErrorInfo = PolicyClientErrorInfo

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
    case secretList(CtlSecretListResult)
    case secretPut(CtlSecretPutResult)
    case secretRm(name: String)
    case inboxDropped(CtlInboxDropResult)
    case inboxList(CtlInboxListResult)
    case inboxAccepted(CtlInboxAcceptResult)
    case inboxRejected(id: String)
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
        case secrets
        case ekFingerprint = "ek_fingerprint"
        case vaultPubArmored = "vault_pub_armored"
        case inboxCount = "inbox_count"
        case item
        case created
        case name
        case id
        case digest
        case items
        case vaultGeneration = "vault_generation"
        case imported
        case skipped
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
        case "secret_list":
            self = .secretList(CtlSecretListResult(
                secrets: try c.decode([CtlSecretMeta].self, forKey: .secrets),
                truncated: try c.decode(Bool.self, forKey: .truncated),
                ekFingerprint: try c.decode(String.self, forKey: .ekFingerprint),
                vaultPubArmored: try c.decode(String.self, forKey: .vaultPubArmored),
                inboxCount: try c.decode(Int.self, forKey: .inboxCount)
            ))
        case "secret_put":
            self = .secretPut(CtlSecretPutResult(
                item: try c.decode(CtlSecretMeta.self, forKey: .item),
                created: try c.decode(Bool.self, forKey: .created)
            ))
        case "secret_rm":
            self = .secretRm(name: try c.decode(String.self, forKey: .name))
        case "inbox_dropped":
            self = .inboxDropped(CtlInboxDropResult(
                id: try c.decode(String.self, forKey: .id),
                digest: try c.decode(String.self, forKey: .digest)
            ))
        case "inbox_list":
            self = .inboxList(CtlInboxListResult(
                items: try c.decode([CtlInboxEntryView].self, forKey: .items),
                truncated: try c.decode(Bool.self, forKey: .truncated),
                vaultGeneration: try c.decode(UInt64.self, forKey: .vaultGeneration)
            ))
        case "inbox_accepted":
            self = .inboxAccepted(CtlInboxAcceptResult(
                imported: try c.decode([String].self, forKey: .imported),
                skipped: try c.decode([String].self, forKey: .skipped)
            ))
        case "inbox_rejected":
            self = .inboxRejected(id: try c.decode(String.self, forKey: .id))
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
/// `init`, `unlock`, `secret_put`, and `inbox_drop` are deliberately not cases: their lines
/// can carry password or secret hex and are built only in zeroed byte buffers
/// (`CtlInitLine`, `CtlUnlockLine`, `CtlSecretPutLine`, `CtlInboxDropLine`).
enum CtlClientCommand: Equatable, Sendable {
    case status
    case lock
    case extendTtl(UInt64)
    case auditTail(Int)
    case auditVerify
    case secretList
    case secretRm(String)
    case inboxList
    case inboxAccept(entries: [CtlInboxAcceptEntry], overwrite: Bool, expectedVaultGeneration: UInt64)
    case inboxReject(String)

    private struct SecretRmPayload: Encodable {
        let cmd = "secret_rm"
        let name: String
    }

    private struct InboxAcceptPayload: Encodable {
        let cmd = "inbox_accept"
        let entries: [CtlInboxAcceptEntry]
        let overwrite: Bool
        let expectedVaultGeneration: UInt64

        enum CodingKeys: String, CodingKey {
            case cmd
            case entries
            case overwrite
            case expectedVaultGeneration = "expected_vault_generation"
        }
    }

    private struct InboxRejectPayload: Encodable {
        let cmd = "inbox_reject"
        let id: String
    }

    /// The exact NDJSON line, including the trailing `\n`.
    var line: [UInt8] {
        switch self {
        case .status:
            return Array("{\"cmd\":\"status\"}\n".utf8)
        case .lock:
            return Array("{\"cmd\":\"lock\"}\n".utf8)
        case .extendTtl(let secs):
            return Array(("{\"cmd\":\"extend_ttl\",\"ttl_secs\":" + String(secs) + "}\n").utf8)
        case .auditTail(let n):
            return Array(("{\"cmd\":\"audit_tail\",\"n\":" + String(n) + "}\n").utf8)
        case .auditVerify:
            return Array("{\"cmd\":\"audit_verify\"}\n".utf8)
        case .secretList:
            return Array("{\"cmd\":\"secret_list\"}\n".utf8)
        case .secretRm(let name):
            return Self.encodeLine(SecretRmPayload(name: name))
        case .inboxList:
            return Array("{\"cmd\":\"inbox_list\"}\n".utf8)
        case .inboxAccept(let entries, let overwrite, let gen):
            return Self.encodeLine(InboxAcceptPayload(entries: entries, overwrite: overwrite, expectedVaultGeneration: gen))
        case .inboxReject(let id):
            return Self.encodeLine(InboxRejectPayload(id: id))
        }
    }

    private static func encodeLine<T: Encodable>(_ payload: T) -> [UInt8] {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.withoutEscapingSlashes]
        guard let data = try? encoder.encode(payload) else {
            return Array("{}\n".utf8)
        }
        var out = [UInt8]()
        out.reserveCapacity(data.count + 1)
        out.append(contentsOf: data)
        out.append(0x0A)
        return out
    }
}

// MARK: - TTL formatting

enum TTLFormat {
    /// `"Xh Ym"`, `"Xm Ys"` or `"Xs"`; a trailing zero unit is dropped (`"24h"`, `"5m"`).
    static func short(_ secs: UInt64) -> String {
        if secs >= 3600 {
            let h = secs / 3600
            let m = (secs % 3600) / 60
            return m == 0 ? "\(h)h" : "\(h)h \(m)m"
        }
        if secs >= 60 {
            let m = secs / 60
            let s = secs % 60
            return s == 0 ? "\(m)m" : "\(m)m \(s)s"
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
            text = "Chain OK \u{00B7} " + count(r.entries, "entry", "entries") + " \u{00B7} "
                + count(r.files, "file", "files") + " \u{00B7} "
                + count(r.checkpoints, "checkpoint", "checkpoints") + " \u{00B7} verified "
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

    private static func count<N: BinaryInteger>(_ n: N, _ one: String, _ many: String) -> String {
        String(n) + " " + (n == 1 ? one : many)
    }
}
