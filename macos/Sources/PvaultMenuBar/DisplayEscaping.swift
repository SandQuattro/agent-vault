import Foundation

/// Makes untrusted strings (policy fields, daemon messages, host names) safe to show.
///
/// A strict superset of `vault/src/tty.rs::escape_display` without its 256-scalar
/// truncation, so operators can inspect full policy fields:
/// - `\` → `\\` (`visible` only);
/// - C0 controls and DEL → `\xNN` (2 lowercase hex digits);
/// - C1 controls, soft hyphen, bidi/format and invisible scalars → `\u{xxxx}`
///   (lowercase hex, at least 4 digits, like Rust's `{:04x}`);
/// - everything else unchanged.
enum DisplayEscaping {
    /// Escapes every dynamic string before it reaches `Text(verbatim:)`.
    static func visible(_ s: String) -> String {
        escape(s, escapeBackslash: true)
    }

    /// For daemon diff lines, which `sign::esc` already escaped: `\` stays as is so
    /// `\u{1b}` is not doubled, while raw control/bidi/format scalars are still escaped.
    static func visibleDiff(_ s: String) -> String {
        escape(s, escapeBackslash: false)
    }

    /// Scalars rendered as `\u{xxxx}`.
    static func needsUnicodeEscape(_ value: UInt32) -> Bool {
        switch value {
        case 0x0080...0x009F,
             0x00AD,
             0x061C,
             0x180E,
             0x200B...0x200F,
             0x2028...0x2029,
             0x202A...0x202E,
             0x2060...0x2069,
             0xFEFF:
            return true
        default:
            return false
        }
    }

    private static func escape(_ s: String, escapeBackslash: Bool) -> String {
        var out = String()
        out.reserveCapacity(s.utf8.count)
        for scalar in s.unicodeScalars {
            let value = scalar.value
            if value == 0x5C {
                out.append(escapeBackslash ? "\\\\" : "\\")
            } else if value <= 0x1F || value == 0x7F {
                out.append("\\x")
                out.append(hex(value, minDigits: 2))
            } else if needsUnicodeEscape(value) {
                out.append("\\u{")
                out.append(hex(value, minDigits: 4))
                out.append("}")
            } else {
                out.unicodeScalars.append(scalar)
            }
        }
        return out
    }

    private static func hex(_ value: UInt32, minDigits: Int) -> String {
        let digits = String(value, radix: 16, uppercase: false)
        guard digits.count < minDigits else { return digits }
        return String(repeating: "0", count: minDigits - digits.count) + digits
    }
}
