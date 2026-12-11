import Foundation
import XCTest
@testable import PvaultMenuBar

final class AuditRecordTests: XCTestCase {
    private struct FixtureError: Error {
        let message: String
    }

    // MARK: - Helpers

    private func fixtureAuditTail() throws -> AuditTailResult {
        let url = try XCTUnwrap(Bundle.module.url(
            forResource: "ctl-client",
            withExtension: "ndjson",
            subdirectory: "Fixtures"
        ), "Missing Fixtures/ctl-client.ndjson in Bundle.module")
        let text = String(decoding: try Data(contentsOf: url), as: UTF8.self)
        let line = try XCTUnwrap(
            text.split(separator: "\n").first { $0.hasPrefix("{\"event\":\"audit_tail\"") },
            "the fixture has no audit_tail event"
        )
        guard case .auditTail(let tail) = CtlClientRunner.decodeEvent(Data(line.utf8)) else {
            throw FixtureError(message: "the audit_tail line does not decode as .auditTail")
        }
        return tail
    }

    private func record(_ json: String) throws -> AuditRecord {
        try JSONDecoder().decode(AuditRecord.self, from: Data(json.utf8))
    }

    private func row(_ id: Int, _ json: String) -> AuditRow {
        AuditRow(id: id, raw: json, record: try? record(json))
    }

    private func verifyResult(
        ok: Bool,
        files: Int = 2,
        entries: UInt64 = 12345,
        checkpoints: UInt64 = 41,
        warnings: [String] = [],
        error: String? = nil,
        infoTruncated: Bool = false,
        warningsTruncated: Bool = false
    ) -> VerifyResult {
        VerifyResult(
            ok: ok,
            files: files,
            entries: entries,
            checkpoints: checkpoints,
            info: [],
            warnings: warnings,
            error: error,
            infoTruncated: infoTruncated,
            warningsTruncated: warningsTruncated
        )
    }

    // MARK: - Tests

    func testParsesFixtureAuditLines() throws {
        let tail = try fixtureAuditTail()
        let rows = AuditRow.rows(from: tail)
        XCTAssertEqual(rows.count, 4)
        XCTAssertEqual(rows.map(\.id), [0, 1, 2, 3])
        XCTAssertEqual(rows.map(\.raw), tail.lines)

        // Row 0: parsed; the unknown key `x_future` is ignored.
        let first = try XCTUnwrap(rows[0].record)
        XCTAssertEqual(first.seq, 1201)
        XCTAssertEqual(first.ts, "2026-12-11T09:14:02Z")
        XCTAssertEqual(first.event, "exec_start")
        XCTAssertEqual(first.tool, "gh")
        XCTAssertEqual(first.argv, ["pr", "list"])
        XCTAssertEqual(first.outcome, "allowed")

        // Row 1: decision wins over code.
        let second = try XCTUnwrap(rows[1].record)
        XCTAssertEqual(second.event, "ctl_auth")
        XCTAssertNil(second.tool)
        XCTAssertEqual(second.code, "auth_failed")
        XCTAssertEqual(second.outcome, "denied")

        // Row 2: malformed JSON.
        XCTAssertNil(rows[2].record)
        // Row 3: valid JSON, but the daemon cut it.
        XCTAssertEqual(tail.cut, [3])
        XCTAssertNoThrow(try record(tail.lines[3]))
        XCTAssertNil(rows[3].record)
    }

    func testOutcomeDerivation() throws {
        XCTAssertEqual(try record(#"{"decision":"approved","code":"x"}"#).outcome, "approved")
        XCTAssertEqual(try record(#"{"code":"auth_failed"}"#).outcome, "auth_failed")
        XCTAssertEqual(try record(#"{"event":"unlock"}"#).outcome, "\u{2014}")
        XCTAssertEqual(try record("{}").outcome, "\u{2014}")

        // All fields, with their wire types.
        let full = try record(#"""
        {"seq":7,"ts":"t","event":"exec_exit","tool":"gh","argv":["a"],"cwd":"/w","workspace":"ws",
         "socket":"admin:ctl","decision":"allowed","code":"c","exit":-1,"approver":"mac",
         "generation":3,"prev":"abc","mac":"def"}
        """#)
        XCTAssertEqual(full.exit, -1)
        XCTAssertEqual(full.generation, 3)
        XCTAssertEqual(full.socket, "admin:ctl")
        XCTAssertEqual(full.approver, "mac")
        XCTAssertEqual(full.cwd, "/w")
        XCTAssertEqual(full.workspace, "ws")

        // Not a JSON object → unparsed.
        let tail = AuditTailResult(lines: ["[1,2]", "\"text\"", "null", "{\"seq\":\"x\"}"], cut: [], requested: 4, truncated: false)
        XCTAssertTrue(AuditRow.rows(from: tail).allSatisfy { $0.record == nil })
    }

    func testFiltersAndSearch() {
        let rows = [
            row(0, #"{"seq":1,"event":"exec_start","tool":"gh","decision":"allowed"}"#),
            row(1, #"{"seq":2,"event":"exec_start","tool":"git","decision":"denied"}"#),
            row(2, #"{"seq":3,"event":"approval","tool":"gh","decision":"approved"}"#),
            row(3, #"{"seq":4,"event":"ctl_auth","code":"auth_failed"}"#),
            row(4, #"{"seq":5,"event":"GH_broken"#),
        ]
        XCTAssertNil(rows[4].record)

        var filter = AuditFilter()
        XCTAssertEqual(filter.apply(rows).map(\.id), [0, 1, 2, 3, 4])

        filter.event = "exec_start"
        XCTAssertEqual(filter.apply(rows).map(\.id), [0, 1])
        filter.tool = "gh"
        XCTAssertEqual(filter.apply(rows).map(\.id), [0])
        filter = AuditFilter(outcome: "auth_failed")
        XCTAssertEqual(filter.apply(rows).map(\.id), [3])
        filter = AuditFilter(tool: "gh")
        XCTAssertEqual(filter.apply(rows).map(\.id), [0, 2])

        // Unparsed rows are hidden by any picker but found by search.
        filter = AuditFilter(search: "broken")
        XCTAssertEqual(filter.apply(rows).map(\.id), [4])
        filter.outcome = "\u{2014}"
        XCTAssertEqual(filter.apply(rows).map(\.id), [])

        // Case-insensitive, over the raw line.
        filter = AuditFilter(search: "gh")
        XCTAssertEqual(filter.apply(rows).map(\.id), [0, 2, 4])
        filter = AuditFilter(search: "APPROVAL")
        XCTAssertEqual(filter.apply(rows).map(\.id), [2])
        filter = AuditFilter(search: "\"seq\":4")
        XCTAssertEqual(filter.apply(rows).map(\.id), [3])
        XCTAssertTrue(AuditFilter(search: "nothing-matches").apply(rows).isEmpty)
    }

    func testFacetsSortedDistinct() {
        let rows = [
            row(0, #"{"event":"exec_start","tool":"git","decision":"denied"}"#),
            row(1, #"{"event":"approval","tool":"gh","decision":"approved"}"#),
            row(2, #"{"event":"exec_start","tool":"gh","decision":"allowed"}"#),
            row(3, #"{"event":"unlock"}"#),
            AuditRow(id: 4, raw: #"{"event":"zzz","tool":"zzz","decision":"zzz"}"#, record: nil),
        ]
        let facets = AuditFacets.from(rows)
        XCTAssertEqual(facets.events, ["approval", "exec_start", "unlock"])
        XCTAssertEqual(facets.tools, ["gh", "git"])
        XCTAssertEqual(facets.outcomes, ["allowed", "approved", "denied", "\u{2014}"])
        XCTAssertEqual(AuditFacets.from([]), AuditFacets(events: [], tools: [], outcomes: []))
    }

    func testCountBannerOnlyClaimsLimitWhenTruncated() {
        let lines = ["{}", "{}", "{}"]
        XCTAssertEqual(
            AuditTailResult(lines: lines, cut: [], requested: 500, truncated: false).countBanner,
            "3 lines"
        )
        XCTAssertEqual(
            AuditTailResult(lines: lines, cut: [], requested: 500, truncated: true).countBanner,
            "Showing the newest 3 of 500 lines (reply size limit)"
        )
        XCTAssertEqual(AuditTailResult(lines: [], cut: [], requested: 100, truncated: false).countBanner, "0 lines")
    }

    func testVerifyBanners() throws {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone.current
        let at = try XCTUnwrap(calendar.date(from: DateComponents(year: 2026, month: 12, day: 11, hour: 14, minute: 5)))

        let ok = AuditBanner.verify(verifyResult(ok: true), at: at)
        XCTAssertTrue(ok.ok)
        XCTAssertEqual(ok.text, "Chain OK \u{00B7} 12345 entries \u{00B7} 2 files \u{00B7} 41 checkpoints \u{00B7} verified 14:05")

        let single = AuditBanner.verify(verifyResult(ok: true, files: 1, entries: 1, checkpoints: 1), at: at)
        XCTAssertEqual(single.text, "Chain OK \u{00B7} 1 entry \u{00B7} 1 file \u{00B7} 1 checkpoint \u{00B7} verified 14:05")

        let failed = AuditBanner.verify(
            verifyResult(ok: false, warnings: ["entry 17: bad mac", "entry 18: bad prev"], error: "chain broken at seq 17"),
            at: at
        )
        XCTAssertFalse(failed.ok)
        XCTAssertEqual(failed.text, "Chain FAILED: chain broken at seq 17 \u{00B7} entry 17: bad mac")

        let unknown = AuditBanner.verify(verifyResult(ok: false), at: at)
        XCTAssertEqual(unknown.text, "Chain FAILED: unknown error")

        // Daemon text is escaped.
        let hostile = AuditBanner.verify(verifyResult(ok: false, warnings: ["w\u{202E}x"], error: "e\u{1}"), at: at)
        XCTAssertEqual(hostile.text, "Chain FAILED: e\\x01 \u{00B7} w\\u{202e}x")

        let cutOK = AuditBanner.verify(verifyResult(ok: true, infoTruncated: true), at: at)
        XCTAssertTrue(cutOK.text.hasSuffix("verified 14:05 (list cut)"))
        let cutFailed = AuditBanner.verify(
            verifyResult(ok: false, warnings: ["w"], error: "e", warningsTruncated: true),
            at: at
        )
        XCTAssertEqual(cutFailed.text, "Chain FAILED: e \u{00B7} w (list cut)")

        XCTAssertEqual(AuditBanner.notVerified, "Not verified \u{2014} click Verify Chain to attest log integrity")
        XCTAssertEqual(
            AuditBanner.verifyCaveat,
            "Verification covers the whole chain at verification time, not only the listed lines, and assumes the host relay has not previously captured ROOT."
        )
    }
}
