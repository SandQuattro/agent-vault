import Foundation
import XCTest
@testable import PvaultMenuBar

final class DisplayEscapingTests: XCTestCase {
    private func string(_ value: UInt32) -> String {
        guard let scalar = Unicode.Scalar(value) else {
            XCTFail("Invalid scalar \(value)")
            return ""
        }
        var s = String()
        s.unicodeScalars.append(scalar)
        return s
    }

    private func unicodeEscape(_ value: UInt32) -> String {
        let digits = String(value, radix: 16, uppercase: false)
        let padded = String(repeating: "0", count: max(0, 4 - digits.count)) + digits
        return "\\u{" + padded + "}"
    }

    func testBackslash() {
        XCTAssertEqual(DisplayEscaping.visible("a\\b"), "a\\\\b")
        XCTAssertEqual(DisplayEscaping.visible("\\"), "\\\\")
        XCTAssertEqual(DisplayEscaping.visible("\\x1b"), "\\\\x1b")
    }

    func testC0AndDel() {
        XCTAssertEqual(DisplayEscaping.visible("\u{0}"), "\\x00")
        XCTAssertEqual(DisplayEscaping.visible("a\nb"), "a\\x0ab")
        XCTAssertEqual(DisplayEscaping.visible("\r\n"), "\\x0d\\x0a")
        XCTAssertEqual(DisplayEscaping.visible("\t"), "\\x09")
        XCTAssertEqual(DisplayEscaping.visible("\u{1b}[31m"), "\\x1b[31m")
        XCTAssertEqual(DisplayEscaping.visible("\u{1f}"), "\\x1f")
        XCTAssertEqual(DisplayEscaping.visible("\u{7f}"), "\\x7f")
        for value in UInt32(0)...0x1F {
            XCTAssertEqual(
                DisplayEscaping.visible(string(value)),
                "\\x" + (value < 0x10 ? "0" : "") + String(value, radix: 16)
            )
        }
    }

    func testC1Range() {
        for value in UInt32(0x80)...0x9F {
            XCTAssertEqual(DisplayEscaping.visible(string(value)), unicodeEscape(value))
        }
        XCTAssertEqual(DisplayEscaping.visible("\u{85}"), "\\u{0085}")
        XCTAssertEqual(DisplayEscaping.visible("\u{9b}"), "\\u{009b}")
        // Just outside the C1 range.
        XCTAssertEqual(DisplayEscaping.visible("\u{a0}"), "\u{a0}")
    }

    func testEachFormatAndBidiScalar() {
        var scalars: [UInt32] = [0x00AD, 0x061C, 0x180E, 0xFEFF]
        scalars += Array(UInt32(0x200B)...0x200F)
        scalars += Array(UInt32(0x2028)...0x2029)
        scalars += Array(UInt32(0x202A)...0x202E)
        scalars += Array(UInt32(0x2060)...0x2069)
        for value in scalars {
            XCTAssertEqual(DisplayEscaping.visible(string(value)), unicodeEscape(value), "U+\(String(value, radix: 16))")
            XCTAssertEqual(DisplayEscaping.visibleDiff(string(value)), unicodeEscape(value))
        }
        XCTAssertEqual(DisplayEscaping.visible("\u{00AD}"), "\\u{00ad}")
        XCTAssertEqual(DisplayEscaping.visible("\u{180E}"), "\\u{180e}")
        XCTAssertEqual(DisplayEscaping.visible("\u{2061}"), "\\u{2061}")
        XCTAssertEqual(DisplayEscaping.visible("evil\u{202E}txt.exe"), "evil\\u{202e}txt.exe")
        // Neighbours stay unchanged.
        for value: UInt32 in [0x200A, 0x2010, 0x2027, 0x202F, 0x205F, 0x206A, 0xFEFE, 0xFF00] {
            XCTAssertEqual(DisplayEscaping.visible(string(value)), string(value))
        }
    }

    func testPrintablePassThrough() {
        let ascii = "gh pr merge --squash ~/work/repo \"quoted\" 'single' $HOME"
        XCTAssertEqual(DisplayEscaping.visible(ascii), ascii)
        XCTAssertEqual(DisplayEscaping.visible("日本語のテキスト"), "日本語のテキスト")
        XCTAssertEqual(DisplayEscaping.visible("🙂👍🏽🚀"), "🙂👍🏽🚀")
        XCTAssertEqual(DisplayEscaping.visible("é"), "é")
        XCTAssertEqual(DisplayEscaping.visible(""), "")
    }

    func testNoTruncation() {
        let long = String(repeating: "a", count: 1000)
        let escaped = DisplayEscaping.visible(long)
        XCTAssertGreaterThanOrEqual(escaped.unicodeScalars.count, 1000)
        XCTAssertEqual(escaped, long)

        let bidi = String(repeating: "\u{202E}", count: 1000)
        XCTAssertEqual(DisplayEscaping.visible(bidi), String(repeating: "\\u{202e}", count: 1000))
        XCTAssertFalse(DisplayEscaping.visible(bidi).contains("\u{2026}"))
    }

    func testVisibleDiffKeepsBackslashButEscapesBidi() {
        XCTAssertEqual(DisplayEscaping.visibleDiff("\\u{1b} \u{202E}"), "\\u{1b} \\u{202e}")
        XCTAssertEqual(DisplayEscaping.visibleDiff("a\\\\b"), "a\\\\b")
        XCTAssertEqual(DisplayEscaping.visibleDiff("\u{1b}"), "\\x1b")
        XCTAssertEqual(DisplayEscaping.visible("\\u{1b} \u{202E}"), "\\\\u{1b} \\u{202e}")
    }

    func testBidiAuditLineIsEscaped() {
        let line = "{\"seq\":9,\"tool\":\"gh\u{202E}txt.exe\",\"cwd\":\"/w\u{1}\"}"
        let shown = DisplayEscaping.visible(line)
        XCTAssertEqual(shown, "{\"seq\":9,\"tool\":\"gh\\u{202e}txt.exe\",\"cwd\":\"/w\\x01\"}")
        XCTAssertFalse(shown.unicodeScalars.contains { $0.value == 0x202E || $0.value == 0x01 })
    }
}
