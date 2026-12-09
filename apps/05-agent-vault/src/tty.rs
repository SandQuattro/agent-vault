//! TTY prompts, password strength policy, bounded stdin readers and display escaping.
//!
//! Never include secret material in any error message, log line, or `Debug` output.

use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, IsTerminal, Read, Write};
use std::sync::OnceLock;

use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::{ErrorCode, PvError, PvResult};

/// Minimum NFC Unicode scalar length for a non-weak password.
pub const MIN_PASSWORD_SCALARS: usize = 12;
/// Minimum `zxcvbn` score (`0..=4`) for a non-weak password.
pub const MIN_ZXCVBN_SCORE: u8 = 3;
/// Upper bound on bytes read by [`read_password_lines`].
pub const MAX_PASSWORD_INPUT: usize = 64 * 1024;
/// Upper bound on bytes read by [`read_secret_value`] (before newline stripping).
pub const MAX_SECRET_VALUE_INPUT: usize = 65_537;
/// Upper bound on bytes read by a visible TTY line prompt.
const MAX_TTY_LINE: usize = 4096;
/// Number of input scalars rendered by [`escape_display`] before truncation.
const ESCAPE_DISPLAY_MAX_CHARS: usize = 256;

/// Result of [`validate_password_strength`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordStrength {
    pub scalar_len: usize,
    pub zxcvbn_score: u8,
    pub weak: bool,
}

/// Enforces the password strength policy (parity with `01-vault`).
///
/// Empty passwords are always rejected with [`ErrorCode::WeakPassword`]. The password is
/// NFC-normalized before counting scalars and scoring with `zxcvbn`;
/// `weak = scalar_len < MIN_PASSWORD_SCALARS || zxcvbn_score < MIN_ZXCVBN_SCORE`.
/// A weak password is rejected unless `allow_weak`.
pub fn validate_password_strength(password: &str, allow_weak: bool) -> PvResult<PasswordStrength> {
    let nfc_byte_len: usize = password.nfc().map(char::len_utf8).sum();
    let mut nfc = Zeroizing::new(String::with_capacity(nfc_byte_len));
    nfc.extend(password.nfc());
    let scalar_len = nfc.chars().count();
    if scalar_len == 0 {
        return Err(PvError::new(
            ErrorCode::WeakPassword,
            "vault password cannot be empty",
        ));
    }
    let zxcvbn_score = u8::from(zxcvbn::zxcvbn(&nfc, &[]).score());
    let weak = scalar_len < MIN_PASSWORD_SCALARS || zxcvbn_score < MIN_ZXCVBN_SCORE;
    if weak && !allow_weak {
        return Err(PvError::new(
            ErrorCode::WeakPassword,
            format!(
                "vault password does not meet strength policy: got {scalar_len} NFC characters \
                 and strength score {zxcvbn_score}/4 (require at least {MIN_PASSWORD_SCALARS} \
                 NFC characters and score >= {MIN_ZXCVBN_SCORE}/4; pass --weak-password to \
                 override)"
            ),
        ));
    }
    Ok(PasswordStrength {
        scalar_len,
        zxcvbn_score,
        weak,
    })
}

fn tty_unavailable(e: std::io::Error) -> PvError {
    PvError::new(ErrorCode::NotATty, format!("cannot use /dev/tty: {e}"))
}

/// Hidden password prompt read directly from `/dev/tty` (independent of stdin).
pub fn prompt_hidden(prompt: &str) -> PvResult<Zeroizing<String>> {
    rpassword::prompt_password(prompt)
        .map(Zeroizing::new)
        .map_err(tty_unavailable)
}

/// Prompts for a new password twice, checks they match, then validates strength.
pub fn prompt_new_password(allow_weak: bool) -> PvResult<(Zeroizing<String>, PasswordStrength)> {
    let pw = prompt_hidden("New password: ")?;
    let confirm = prompt_hidden("Confirm password: ")?;
    if pw.as_bytes() != confirm.as_bytes() {
        return Err(PvError::new(ErrorCode::Usage, "passwords do not match"));
    }
    let strength = validate_password_strength(&pw, allow_weak)?;
    Ok((pw, strength))
}

fn open_tty() -> PvResult<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(tty_unavailable)
}

fn strip_line_ending(s: &mut String) {
    if s.ends_with('\n') {
        s.pop();
        if s.ends_with('\r') {
            s.pop();
        }
    }
}

/// Writes `prompt` to `/dev/tty` and reads one bounded line back from it.
fn tty_read_line(prompt: &str) -> PvResult<String> {
    let mut tty = open_tty()?;
    tty.write_all(prompt.as_bytes())?;
    tty.flush()?;
    let mut buf = Vec::new();
    BufReader::new((&tty).take(MAX_TTY_LINE as u64)).read_until(b'\n', &mut buf)?;
    let mut line = String::from_utf8(buf)
        .map_err(|_| PvError::new(ErrorCode::Usage, "terminal input is not valid UTF-8"))?;
    strip_line_ending(&mut line);
    Ok(line)
}

/// Visible single-line prompt on `/dev/tty`; strips one trailing `\n` / `\r\n`.
pub fn prompt_line_tty(prompt: &str) -> PvResult<String> {
    tty_read_line(prompt)
}

/// Asks `"<prompt> [y/N] "` on `/dev/tty`; only a trimmed `y` / `Y` answer is `true`.
pub fn confirm_tty(prompt: &str) -> PvResult<bool> {
    let answer = tty_read_line(&format!("{prompt} [y/N] "))?;
    Ok(matches!(answer.trim(), "y" | "Y"))
}

/// Single-use guard so only one consumer (password, secret value, ...) reads stdin.
///
/// The first claimant's purpose is recorded atomically so a conflicting second claim can
/// name it.
#[derive(Debug, Default)]
pub struct StdinClaims {
    first: OnceLock<&'static str>,
}

impl StdinClaims {
    pub const fn new() -> Self {
        Self {
            first: OnceLock::new(),
        }
    }

    /// Claims stdin for `purpose`; a second claim fails with [`ErrorCode::Usage`] naming the
    /// first claimant: `"stdin already consumed by <purpose>"`.
    pub fn claim(&self, purpose: &'static str) -> PvResult<()> {
        match self.first.set(purpose) {
            Ok(()) => Ok(()),
            Err(_) => {
                let first = self.first.get().copied().unwrap_or("another input");
                Err(PvError::new(
                    ErrorCode::Usage,
                    format!("stdin already consumed by {first}"),
                ))
            }
        }
    }
}

/// Process-wide stdin claim registry.
pub static STDIN_CLAIMS: StdinClaims = StdinClaims::new();

/// Reads exactly `expected` newline-terminated lines (last terminator optional) from `reader`.
///
/// Each line has one trailing `\n` / `\r\n` stripped. Fewer or more lines, input over
/// [`MAX_PASSWORD_INPUT`] bytes, or invalid UTF-8 yield [`ErrorCode::Usage`].
pub fn read_password_lines<R: BufRead>(
    reader: R,
    expected: usize,
) -> PvResult<Vec<Zeroizing<String>>> {
    let mut buf = Zeroizing::new(Vec::new());
    reader
        .take(MAX_PASSWORD_INPUT as u64 + 1)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_PASSWORD_INPUT {
        return Err(PvError::new(
            ErrorCode::Usage,
            format!("password input exceeds {MAX_PASSWORD_INPUT} bytes"),
        ));
    }
    let text = std::str::from_utf8(&buf)
        .map_err(|_| PvError::new(ErrorCode::Usage, "password input is not valid UTF-8"))?;
    let body = text.strip_suffix('\n').unwrap_or(text);
    let mut out = Vec::with_capacity(expected.min(16));
    if !text.is_empty() {
        for line in body.split('\n') {
            if out.len() == expected {
                return Err(PvError::new(
                    ErrorCode::Usage,
                    format!("expected {expected} password line(s) on stdin, got extra data"),
                ));
            }
            let line = line.strip_suffix('\r').unwrap_or(line);
            out.push(Zeroizing::new(line.to_owned()));
        }
    }
    if out.len() != expected {
        return Err(PvError::new(
            ErrorCode::Usage,
            format!(
                "expected {expected} password line(s) on stdin, got {}",
                out.len()
            ),
        ));
    }
    Ok(out)
}

/// Reads a secret value (at most [`MAX_SECRET_VALUE_INPUT`] bytes) and strips at most one
/// trailing `\n` / `\r\n`.
pub fn read_secret_value<R: Read>(reader: R) -> PvResult<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(Vec::new());
    reader
        .take(MAX_SECRET_VALUE_INPUT as u64 + 1)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_SECRET_VALUE_INPUT {
        return Err(PvError::new(
            ErrorCode::InvalidSecretValue,
            format!("secret value exceeds {MAX_SECRET_VALUE_INPUT} bytes"),
        ));
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
    }
    Ok(buf)
}

/// Whether stdout is a terminal.
pub fn stdout_is_tty() -> bool {
    std::io::stdout().is_terminal()
}

fn needs_unicode_escape(c: char) -> bool {
    matches!(
        c,
        '\u{0080}'..='\u{009f}'
            | '\u{061c}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{2060}'
            | '\u{feff}'
            | '\u{2028}'
            | '\u{2029}'
    )
}

/// Escapes an untrusted string for terminal display.
///
/// `\` becomes `\\`; ASCII controls and DEL become `\xNN`; C1 controls, bidi overrides and
/// invisible/line-separator characters become `\u{xxxx}`. Only the first 256 scalars are
/// rendered; any remainder is summarized as `…(+N bytes)` with its exact byte count.
pub fn escape_display(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(ESCAPE_DISPLAY_MAX_CHARS * 4) + 16);
    for (n, (idx, c)) in s.char_indices().enumerate() {
        if n == ESCAPE_DISPLAY_MAX_CHARS {
            let remaining = s.len().saturating_sub(idx);
            let _ = write!(out, "…(+{remaining} bytes)");
            break;
        }
        match c {
            '\\' => out.push_str("\\\\"),
            '\u{00}'..='\u{1f}' | '\u{7f}' => {
                let _ = write!(out, "\\x{:02x}", u32::from(c));
            }
            c if needs_unicode_escape(c) => {
                let _ = write!(out, "\\u{{{:04x}}}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn strength_rejects_short_and_low_score() {
        let e = validate_password_strength("short1!", false).unwrap_err();
        assert_eq!(e.code, ErrorCode::WeakPassword);
        // Long but trivially guessable.
        let e = validate_password_strength("aaaaaaaaaaaaaaaaaaaa", false).unwrap_err();
        assert_eq!(e.code, ErrorCode::WeakPassword);
        let ok = validate_password_strength("correct horse battery staple zebra", false).unwrap();
        assert!(!ok.weak);
        assert!(ok.zxcvbn_score >= MIN_ZXCVBN_SCORE);
        assert!(ok.scalar_len >= MIN_PASSWORD_SCALARS);
    }

    #[test]
    fn strength_allows_weak_with_flag_but_never_empty() {
        let s = validate_password_strength("abc", true).unwrap();
        assert!(s.weak);
        assert_eq!(s.scalar_len, 3);
        let e = validate_password_strength("", true).unwrap_err();
        assert_eq!(e.code, ErrorCode::WeakPassword);
        let e = validate_password_strength("", false).unwrap_err();
        assert_eq!(e.code, ErrorCode::WeakPassword);
    }

    #[test]
    fn strength_counts_nfc_scalars() {
        let eleven = "e\u{0301}".repeat(11);
        assert_eq!(eleven.chars().count(), 22);
        let s = validate_password_strength(&eleven, true).unwrap();
        assert_eq!(s.scalar_len, 11);
        assert!(s.weak);
        let twelve = "e\u{0301}".repeat(12);
        let s = validate_password_strength(&twelve, true).unwrap();
        assert_eq!(s.scalar_len, 12);
        // Precomposed and decomposed forms count identically.
        let pre = validate_password_strength(&"\u{00e9}".repeat(12), true).unwrap();
        assert_eq!(pre.scalar_len, 12);
        assert_eq!(pre.zxcvbn_score, s.zxcvbn_score);
    }

    fn lines(input: &str, expected: usize) -> PvResult<Vec<String>> {
        read_password_lines(Cursor::new(input.as_bytes().to_vec()), expected)
            .map(|v| v.iter().map(|z| z.as_str().to_owned()).collect())
    }

    #[test]
    fn password_lines_exact_count() {
        assert_eq!(lines("one\n", 1).unwrap(), vec!["one"]);
        assert_eq!(lines("one", 1).unwrap(), vec!["one"]);
        assert_eq!(lines("one\ntwo\n", 2).unwrap(), vec!["one", "two"]);
        assert_eq!(lines("one\ntwo", 2).unwrap(), vec!["one", "two"]);
        assert_eq!(lines("one\n", 2).unwrap_err().code, ErrorCode::Usage);
        assert_eq!(lines("", 1).unwrap_err().code, ErrorCode::Usage);
        assert_eq!(lines("a\nb\nc\n", 2).unwrap_err().code, ErrorCode::Usage);
        assert_eq!(lines("a\nb\n\n", 2).unwrap_err().code, ErrorCode::Usage);
        assert_eq!(lines("a\nb\nextra", 2).unwrap_err().code, ErrorCode::Usage);
        // Bounded total input.
        let big = "x".repeat(MAX_PASSWORD_INPUT + 1);
        assert_eq!(lines(&big, 1).unwrap_err().code, ErrorCode::Usage);
        // Invalid UTF-8 is a usage error, not a panic.
        let e = read_password_lines(Cursor::new(vec![0xff, b'\n']), 1).unwrap_err();
        assert_eq!(e.code, ErrorCode::Usage);
    }

    #[test]
    fn password_lines_strip_crlf() {
        assert_eq!(lines("one\r\ntwo\r\n", 2).unwrap(), vec!["one", "two"]);
        assert_eq!(lines("one\r\ntwo", 2).unwrap(), vec!["one", "two"]);
        // Other whitespace is preserved.
        assert_eq!(lines(" sp ace \t\n", 1).unwrap(), vec![" sp ace \t"]);
    }

    fn secret(input: &[u8]) -> PvResult<Vec<u8>> {
        read_secret_value(Cursor::new(input.to_vec())).map(|z| z.to_vec())
    }

    #[test]
    fn secret_value_strips_single_newline() {
        assert_eq!(secret(b"tok\n").unwrap(), b"tok");
        assert_eq!(secret(b"tok\r\n").unwrap(), b"tok");
        assert_eq!(secret(b"tok").unwrap(), b"tok");
        assert_eq!(secret(b"tok\n\n").unwrap(), b"tok\n");
        assert_eq!(secret(b"a\nb\n").unwrap(), b"a\nb");
        assert_eq!(secret(b"tok\r").unwrap(), b"tok\r");
        assert_eq!(secret(b"").unwrap(), b"");
        let mut max = vec![b'x'; 65_536];
        max.push(b'\n');
        assert_eq!(secret(&max).unwrap().len(), 65_536);
        let over = vec![b'x'; 65_538];
        assert_eq!(
            secret(&over).unwrap_err().code,
            ErrorCode::InvalidSecretValue
        );
    }

    #[test]
    fn stdin_claim_is_single_use() {
        let claims = StdinClaims::new();
        claims.claim("password").unwrap();
        let e = claims.claim("secret value").unwrap_err();
        assert_eq!(e.code, ErrorCode::Usage);
        assert_eq!(e.message, "stdin already consumed by password");
    }

    #[test]
    fn escape_display_controls_and_bidi() {
        assert_eq!(escape_display("\x1b[2J"), "\\x1b[2J");
        assert_eq!(escape_display("\u{202e}"), "\\u{202e}");
        assert_eq!(escape_display("\\"), "\\\\");
        assert_eq!(escape_display("a\nb\x7f\0"), "a\\x0ab\\x7f\\x00");
        assert_eq!(
            escape_display("\u{0085}\u{061c}\u{200b}\u{feff}"),
            "\\u{0085}\\u{061c}\\u{200b}\\u{feff}"
        );
        assert_eq!(
            escape_display("\u{2066}\u{2028}\u{2029}\u{2060}\u{200e}"),
            "\\u{2066}\\u{2028}\\u{2029}\\u{2060}\\u{200e}"
        );
        assert_eq!(escape_display("héllo 世界"), "héllo 世界");
    }

    #[test]
    fn escape_display_truncates_with_byte_count() {
        let s = "a".repeat(260);
        assert_eq!(
            escape_display(&s),
            format!("{}…(+4 bytes)", "a".repeat(256))
        );
        let exact = "a".repeat(256);
        assert_eq!(escape_display(&exact), exact);
        // 256 ASCII then 3 two-byte + 1 three-byte chars = 9 remaining bytes.
        let mb = format!("{}ééé世", "a".repeat(256));
        assert_eq!(
            escape_display(&mb),
            format!("{}…(+9 bytes)", "a".repeat(256))
        );
        // Truncation counts scalars, not bytes.
        let all_mb = "é".repeat(257);
        assert_eq!(
            escape_display(&all_mb),
            format!("{}…(+2 bytes)", "é".repeat(256))
        );
    }
}
