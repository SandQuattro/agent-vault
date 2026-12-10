//! Line-wise TOML scanning and rendering helpers shared by `pvault tool`,
//! `pvault approver` and the policy editor.
//!
//! Policy text is edited line-wise (never re-serialized) so comments,
//! formatting and unrelated tables survive untouched. This module never
//! depends on `crate::commands`.

use crate::policy::schema::GlobalPolicy;
use crate::{ErrorCode, PvError, PvResult};

fn invalid(msg: impl Into<String>) -> PvError {
    PvError::new(ErrorCode::PolicyInvalid, msg)
}

// ---------------------------------------------------------------------------
// Line-wise TOML scanning.
// ---------------------------------------------------------------------------

/// Multi-line string state carried across lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MultiLine {
    None,
    Basic,
    Literal,
}

/// One physical line (including its `\n`).
pub(crate) struct Line<'a> {
    pub(crate) text: &'a str,
    /// Starts outside any multi-line string / array / inline table.
    pub(crate) top: bool,
    /// Table header key path, for header lines.
    pub(crate) header: Option<Vec<String>>,
}

pub(crate) const TRIPLE_DQ: &[u8] = b"\"\"\"";
pub(crate) const TRIPLE_SQ: &[u8] = b"'''";

/// Index just past a single-line basic string starting at `b[start] == '"'`.
pub(crate) fn skip_basic(b: &[u8], start: usize) -> usize {
    let mut i = start + 1;
    while i < b.len() && b[i] != b'"' {
        if b[i] == b'\\' {
            i += 1;
        }
        i += 1;
    }
    (i + 1).min(b.len())
}

/// Index just past a single-line literal string starting at `b[start] == '\''`.
pub(crate) fn skip_literal(b: &[u8], start: usize) -> usize {
    let mut i = start + 1;
    while i < b.len() && b[i] != b'\'' {
        i += 1;
    }
    (i + 1).min(b.len())
}

/// Advances the string / bracket state over one non-header line.
pub(crate) fn advance(ml: &mut MultiLine, depth: &mut i64, line: &str) {
    let b = line.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match *ml {
            MultiLine::Basic => {
                if b[i] == b'\\' {
                    i += 2;
                } else if b[i..].starts_with(TRIPLE_DQ) {
                    *ml = MultiLine::None;
                    i += 3;
                } else {
                    i += 1;
                }
            }
            MultiLine::Literal => {
                if b[i..].starts_with(TRIPLE_SQ) {
                    *ml = MultiLine::None;
                    i += 3;
                } else {
                    i += 1;
                }
            }
            MultiLine::None => match b[i] {
                b'#' => return,
                b'"' if b[i..].starts_with(TRIPLE_DQ) => {
                    *ml = MultiLine::Basic;
                    i += 3;
                }
                b'"' => i = skip_basic(b, i),
                b'\'' if b[i..].starts_with(TRIPLE_SQ) => {
                    *ml = MultiLine::Literal;
                    i += 3;
                }
                b'\'' => i = skip_literal(b, i),
                b'[' | b'{' => {
                    *depth += 1;
                    i += 1;
                }
                b']' | b'}' => {
                    *depth -= 1;
                    i += 1;
                }
                _ => i += 1,
            },
        }
    }
}

pub(crate) fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && (b[i] == b' ' || b[i] == b'\t') {
        i += 1;
    }
    i
}

/// Parses a dotted key at the start of `s` (leading blanks allowed).
/// Returns the key segments and the byte index just past the last segment.
pub(crate) fn parse_dotted_key(s: &str) -> Option<(Vec<String>, usize)> {
    let b = s.as_bytes();
    let mut i = 0;
    let mut keys = Vec::new();
    loop {
        i = skip_ws(b, i);
        let start = i;
        match b.get(i)? {
            b'"' => {
                i = skip_basic(b, i);
                let raw = s.get(start..i)?;
                if raw.len() < 2 || !raw.ends_with('"') {
                    return None;
                }
                // Let the TOML parser unescape the quoted key.
                let t: toml::Table = toml::from_str(&format!("k = {raw}")).ok()?;
                keys.push(t.get("k")?.as_str()?.to_owned());
            }
            b'\'' => {
                i = skip_literal(b, i);
                let raw = s.get(start..i)?;
                if raw.len() < 2 || !raw.ends_with('\'') {
                    return None;
                }
                keys.push(raw[1..raw.len() - 1].to_owned());
            }
            _ => {
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'-')
                {
                    i += 1;
                }
                if i == start {
                    return None;
                }
                keys.push(s[start..i].to_owned());
            }
        }
        let after_key = i;
        i = skip_ws(b, i);
        if b.get(i) == Some(&b'.') {
            i += 1;
        } else {
            return Some((keys, after_key));
        }
    }
}

/// Parses a `[a.b]` / `[[a.b]]` header line (already left-trimmed).
pub(crate) fn parse_header(trimmed: &str) -> Option<Vec<String>> {
    let (open, close) = if trimmed.starts_with("[[") {
        (2, "]]")
    } else {
        (1, "]")
    };
    let rest = &trimmed[open..];
    let (keys, end) = parse_dotted_key(rest)?;
    let after = rest[end..].trim_start_matches([' ', '\t']);
    let tail = after.strip_prefix(close)?.trim();
    (tail.is_empty() || tail.starts_with('#')).then_some(keys)
}

pub(crate) fn scan_lines(text: &str) -> PvResult<Vec<Line<'_>>> {
    let mut ml = MultiLine::None;
    let mut depth: i64 = 0;
    let mut lines = Vec::new();
    for line in text.split_inclusive('\n') {
        let top = ml == MultiLine::None && depth == 0;
        let trimmed = line.trim_start();
        if top && trimmed.starts_with('[') {
            let header = parse_header(trimmed)
                .ok_or_else(|| invalid("policy.toml has an unparseable table header"))?;
            lines.push(Line {
                text: line,
                top,
                header: Some(header),
            });
            continue;
        }
        advance(&mut ml, &mut depth, line);
        lines.push(Line {
            text: line,
            top,
            header: None,
        });
    }
    Ok(lines)
}

pub(crate) fn is_blank_or_comment(line: &Line<'_>) -> bool {
    let t = line.text.trim();
    line.top && (t.is_empty() || t.starts_with('#'))
}

pub(crate) fn parse_table(text: &str) -> PvResult<toml::Table> {
    toml::from_str(text).map_err(|e| invalid(format!("policy.toml: {e}")))
}

pub(crate) fn parse_policy(text: &str) -> PvResult<GlobalPolicy> {
    toml::from_str(text).map_err(|e| invalid(format!("policy.toml: {e}")))
}

// ---------------------------------------------------------------------------
// TOML rendering.
// ---------------------------------------------------------------------------

/// A TOML basic string (every control character and DEL escaped).
pub(crate) fn toml_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if c < '\u{20}' || c == '\u{7f}' => {
                out.push_str(&format!("\\u{:04X}", u32::from(c)));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A bare key when possible (`[A-Za-z0-9_-]+`), otherwise a quoted key.
pub(crate) fn toml_key(k: &str) -> String {
    if !k.is_empty()
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        k.to_owned()
    } else {
        toml_str(k)
    }
}

pub(crate) fn toml_list(items: &[String]) -> String {
    let inner: Vec<String> = items.iter().map(|s| toml_str(s)).collect();
    format!("[{}]", inner.join(", "))
}

pub(crate) fn toml_nested(items: &[Vec<String>]) -> String {
    let inner: Vec<String> = items.iter().map(|v| toml_list(v)).collect();
    format!("[{}]", inner.join(", "))
}

/// Replaces the single-line string value of `key` in `line`, keeping the
/// key spelling, spacing and trailing comment. `None` if `line` does not
/// assign `key`.
pub(crate) fn replace_string_value(line: &str, key: &str, value: &str) -> Option<PvResult<String>> {
    let (keys, end) = parse_dotted_key(line)?;
    if keys.len() != 1 || keys[0] != key {
        return None;
    }
    let b = line.as_bytes();
    let mut i = skip_ws(b, end);
    if b.get(i) != Some(&b'=') {
        return None;
    }
    i = skip_ws(b, i + 1);
    let stop = match b.get(i) {
        Some(b'"') if !b[i..].starts_with(TRIPLE_DQ) => skip_basic(b, i),
        Some(b'\'') if !b[i..].starts_with(TRIPLE_SQ) => skip_literal(b, i),
        _ => return Some(Err(invalid(format!("{key} must be a single-line string")))),
    };
    Some(Ok(format!(
        "{}{}{}",
        &line[..i],
        toml_str(value),
        &line[stop..]
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_lines_tracks_headers_and_multiline_state() {
        let text = "schema = 1\n[tools.gh]\nlist = [\n  \"[tools.x]\",\n]\nnote = \"\"\"\n[fake]\n\"\"\"\n  [tools.gh.args] # c\nx = 1";
        let lines = scan_lines(text).unwrap();
        let got: Vec<(&str, bool, Option<Vec<String>>)> = lines
            .iter()
            .map(|l| (l.text, l.top, l.header.clone()))
            .collect();
        let h = |v: &[&str]| Some(v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>());
        assert_eq!(
            got,
            vec![
                ("schema = 1\n", true, None),
                ("[tools.gh]\n", true, h(&["tools", "gh"])),
                ("list = [\n", true, None),
                ("  \"[tools.x]\",\n", false, None),
                ("]\n", false, None),
                ("note = \"\"\"\n", true, None),
                ("[fake]\n", false, None),
                ("\"\"\"\n", false, None),
                ("  [tools.gh.args] # c\n", true, h(&["tools", "gh", "args"])),
                ("x = 1", true, None),
            ]
        );
        assert!(is_blank_or_comment(&scan_lines("  # c\n").unwrap()[0]));
        assert!(!is_blank_or_comment(&lines[0]));
        assert!(!is_blank_or_comment(&lines[6]));
    }

    #[test]
    fn parse_dotted_key_handles_quoted_segments() {
        let s = "\"my.tool\".x = 1";
        let (keys, end) = parse_dotted_key(s).unwrap();
        assert_eq!(keys, vec!["my.tool".to_owned(), "x".to_owned()]);
        assert_eq!(&s[end..], " = 1");
        let (keys, end) = parse_dotted_key("  a . 'b c' .d=2").unwrap();
        assert_eq!(keys, vec!["a", "b c", "d"]);
        assert_eq!(end, 14);
        assert!(parse_dotted_key("= 1").is_none());
        assert!(parse_dotted_key("\"open = 1").is_none());
    }

    #[test]
    fn toml_key_quotes_non_bare_names() {
        assert_eq!(toml_key("gh"), "gh");
        assert_eq!(toml_key("gh-x_1"), "gh-x_1");
        assert_eq!(toml_key("my.tool"), "\"my.tool\"");
        assert_eq!(toml_key(""), "\"\"");
        assert_eq!(toml_str("a\"b\\\n\u{7f}"), "\"a\\\"b\\\\\\n\\u007F\"");
    }

    #[test]
    fn toml_list_and_nested_render() {
        assert_eq!(
            toml_nested(&[vec!["pr".into(), "merge".into()]]),
            "[[\"pr\", \"merge\"]]"
        );
        assert_eq!(toml_nested(&[]), "[]");
        assert_eq!(toml_list(&["a".into(), "b\"".into()]), "[\"a\", \"b\\\"\"]");
        assert_eq!(toml_list(&[]), "[]");
    }

    #[test]
    fn replace_string_value_keeps_comment() {
        assert_eq!(
            replace_string_value("exec = \"/a\" # c\n", "exec", "/b")
                .unwrap()
                .unwrap(),
            "exec = \"/b\" # c\n"
        );
        assert_eq!(
            replace_string_value("  exec='/a'", "exec", "/b")
                .unwrap()
                .unwrap(),
            "  exec=\"/b\""
        );
        assert!(replace_string_value("other = \"/a\"", "exec", "/b").is_none());
        assert!(replace_string_value("exec = 1", "exec", "/b")
            .unwrap()
            .is_err());
    }
}
