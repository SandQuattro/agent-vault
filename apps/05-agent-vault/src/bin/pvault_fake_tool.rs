//! `pvault-fake-tool`: test-only stand-in for a brokered tool.
//!
//! Built only with the `insecure-test-kdf` feature and used by the
//! integration tests to observe what the broker hands a child (argv, cwd,
//! env, stdin) and to exercise exit codes, signals and prompts. `argv[1]`
//! selects the behavior:
//!
//! - `print-env NAME [--enc E]` / `print-env-stderr NAME [--enc E]`: the
//!   value of env var `NAME`, encoded with `E` (default `raw`), plus `\n`, on
//!   stdout / stderr. Encodings mirror the scrubber's derived patterns
//!   (`src/scrub.rs`): `raw`, `json` (quoted `serde_json` string), `percent`
//!   / `percent-lower` (`%XX` / `%xx` for every byte outside
//!   `A-Z a-z 0-9 - . _ ~`), `form` (as `percent` but space → `+`), `b64`,
//!   `b64-nopad`, `b64url`, `b64url-nopad`, `hex`, `hex-upper`, and
//!   `b64-embed1` / `b64-embed2` (padded standard base64 of 1 / 2 zero bytes
//!   followed by the value, i.e. the value embedded at a non-zero 3-byte
//!   alignment).
//! - `env-digest NAME`: `sha256:<64 lowercase hex>\n` of the raw value bytes.
//! - `cat-stdin`: copy stdin to stdout until EOF.
//! - `prompt TEXT`: write `TEXT` (no newline) and flush, read one line from
//!   stdin, print `got:<len>\n` where `<len>` is the byte length of the line
//!   without its trailing `\n` / `\r\n`.
//! - `exit CODE`: exit with `CODE`.
//! - `kill-self TERM|INT|KILL`: send that signal to this process.
//! - `sleep MS`: sleep `MS` milliseconds, exit 0.
//! - `pid-sleep MS`: print `pid:<pid>\n`, flush, sleep `MS` milliseconds.
//! - anything else (including no arguments): one JSON line
//!   `{"argv":[…],"cwd":"…","env":{…},"home_exists":bool,"tmpdir_exists":bool}`.
//!
//! Usage errors (missing/invalid operands, unset variable, unknown `--enc`)
//! print a message to stderr and exit 2.
#![deny(unsafe_code)]

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io::{self, BufRead, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process;
use std::time::Duration;

use base64::prelude::{
    Engine as _, BASE64_STANDARD, BASE64_STANDARD_NO_PAD, BASE64_URL_SAFE, BASE64_URL_SAFE_NO_PAD,
};
use sha2::{Digest, Sha256};

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// `value` in encoding `enc`, or `None` for an unknown encoding.
fn encode(enc: &str, v: &[u8]) -> Option<Vec<u8>> {
    Some(match enc {
        "raw" => v.to_vec(),
        "json" => serde_json::to_string(&String::from_utf8_lossy(v))
            .unwrap_or_default()
            .into_bytes(),
        "percent" => percent(v, HEX_UPPER, false),
        "percent-lower" => percent(v, HEX_LOWER, false),
        "form" => percent(v, HEX_UPPER, true),
        "b64" => BASE64_STANDARD.encode(v).into_bytes(),
        "b64-nopad" => BASE64_STANDARD_NO_PAD.encode(v).into_bytes(),
        "b64url" => BASE64_URL_SAFE.encode(v).into_bytes(),
        "b64url-nopad" => BASE64_URL_SAFE_NO_PAD.encode(v).into_bytes(),
        "hex" => hex(v, HEX_LOWER),
        "hex-upper" => hex(v, HEX_UPPER),
        "b64-embed1" => BASE64_STANDARD
            .encode([&[0u8][..], v].concat())
            .into_bytes(),
        "b64-embed2" => BASE64_STANDARD
            .encode([&[0u8, 0][..], v].concat())
            .into_bytes(),
        _ => return None,
    })
}

fn percent(v: &[u8], digits: &[u8; 16], form: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len() * 3);
    for &b in v {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b);
        } else if form && b == b' ' {
            out.push(b'+');
        } else {
            out.extend_from_slice(&[
                b'%',
                digits[usize::from(b >> 4)],
                digits[usize::from(b & 0x0f)],
            ]);
        }
    }
    out
}

fn hex(v: &[u8], digits: &[u8; 16]) -> Vec<u8> {
    v.iter()
        .flat_map(|&b| [digits[usize::from(b >> 4)], digits[usize::from(b & 0x0f)]])
        .collect()
}

fn is_dir_var(name: &str) -> bool {
    std::env::var_os(name).is_some_and(|p| Path::new(&p).is_dir())
}

/// The default JSON dump line (with trailing `\n`) for `args` (`args[0]` is
/// the program name and is omitted).
fn dump_line(args: &[OsString]) -> String {
    let argv: Vec<String> = args
        .iter()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let cwd = std::env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let env: BTreeMap<String, String> = std::env::vars_os()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.to_string_lossy().into_owned(),
            )
        })
        .collect();
    let v = serde_json::json!({
        "argv": argv,
        "cwd": cwd,
        "env": env,
        "home_exists": is_dir_var("HOME"),
        "tmpdir_exists": is_dir_var("TMPDIR"),
    });
    format!("{v}\n")
}

fn usage(msg: &str) -> ! {
    eprintln!("pvault-fake-tool: {msg}");
    process::exit(2);
}

fn write_or_exit(w: &mut dyn Write, data: &[u8]) {
    if w.write_all(data).and_then(|()| w.flush()).is_err() {
        process::exit(1);
    }
}

fn arg<'a>(args: &'a [OsString], i: usize, what: &str) -> &'a OsStr {
    args.get(i)
        .map(OsString::as_os_str)
        .unwrap_or_else(|| usage(&format!("missing {what}")))
}

fn parse_arg<T: std::str::FromStr>(args: &[OsString], i: usize, what: &str) -> T {
    arg(args, i, what)
        .to_str()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| usage(&format!("invalid {what}")))
}

fn env_bytes(name: &OsStr) -> Vec<u8> {
    std::env::var_os(name)
        .map(|v| v.as_bytes().to_vec())
        .unwrap_or_else(|| usage(&format!("{} is unset", name.to_string_lossy())))
}

fn print_env(args: &[OsString], out: &mut dyn Write) {
    let value = env_bytes(arg(args, 2, "NAME"));
    let enc = match args.get(3).map(OsString::as_os_str) {
        None => "raw",
        Some(flag) if flag == "--enc" && args.len() == 5 => {
            args[4].to_str().unwrap_or_else(|| usage("invalid --enc"))
        }
        Some(_) => usage("expected [--enc ENC]"),
    };
    let mut line = encode(enc, &value).unwrap_or_else(|| usage(&format!("unknown --enc {enc}")));
    line.push(b'\n');
    write_or_exit(out, &line);
}

fn kill_self(args: &[OsString]) -> ! {
    use rustix::process::Signal;
    let sig = match arg(args, 2, "SIGNAL").to_str() {
        Some("TERM") => Signal::TERM,
        Some("INT") => Signal::INT,
        Some("KILL") => Signal::KILL,
        _ => usage("SIGNAL must be TERM, INT or KILL"),
    };
    if rustix::process::kill_process(rustix::process::getpid(), sig).is_err() {
        process::exit(1);
    }
    // Delivery may be asynchronous; wait for the default action to end us.
    loop {
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn prompt(args: &[OsString]) {
    let text = arg(args, 2, "TEXT");
    let mut stdout = io::stdout().lock();
    write_or_exit(&mut stdout, text.as_bytes());
    let mut line = Vec::new();
    if io::stdin().lock().read_until(b'\n', &mut line).is_err() {
        process::exit(1);
    }
    if line.last() == Some(&b'\n') {
        line.pop();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
    }
    write_or_exit(&mut stdout, format!("got:{}\n", line.len()).as_bytes());
}

fn main() {
    let args: Vec<OsString> = std::env::args_os().collect();
    let cmd = args.get(1).and_then(|a| a.to_str()).unwrap_or("");
    match cmd {
        "print-env" => print_env(&args, &mut io::stdout().lock()),
        "print-env-stderr" => print_env(&args, &mut io::stderr().lock()),
        "env-digest" => {
            let digest = Sha256::digest(env_bytes(arg(&args, 2, "NAME")));
            let mut line = b"sha256:".to_vec();
            line.extend_from_slice(&hex(&digest, HEX_LOWER));
            line.push(b'\n');
            write_or_exit(&mut io::stdout().lock(), &line);
        }
        "cat-stdin" => {
            let mut stdout = io::stdout().lock();
            if io::copy(&mut io::stdin().lock(), &mut stdout)
                .and_then(|_| stdout.flush())
                .is_err()
            {
                process::exit(1);
            }
        }
        "prompt" => prompt(&args),
        "exit" => process::exit(parse_arg(&args, 2, "CODE")),
        "kill-self" => kill_self(&args),
        "sleep" => std::thread::sleep(Duration::from_millis(parse_arg(&args, 2, "MS"))),
        "pid-sleep" => {
            let ms: u64 = parse_arg(&args, 2, "MS");
            write_or_exit(
                &mut io::stdout().lock(),
                format!("pid:{}\n", process::id()).as_bytes(),
            );
            std::thread::sleep(Duration::from_millis(ms));
        }
        _ => write_or_exit(&mut io::stdout().lock(), dump_line(&args).as_bytes()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOK: &str = "p@s \"w/o\"\r\n\t\u{1}\\??>~\u{e9}!x";

    #[test]
    fn encoders_match_reference() {
        let v = TOK.as_bytes();
        let cases: &[(&str, &[u8])] = &[
            ("raw", v),
            (
                "json",
                "\"p@s \\\"w/o\\\"\\r\\n\\t\\u0001\\\\??>~\u{e9}!x\"".as_bytes(),
            ),
            (
                "percent",
                b"p%40s%20%22w%2Fo%22%0D%0A%09%01%5C%3F%3F%3E~%C3%A9%21x",
            ),
            (
                "percent-lower",
                b"p%40s%20%22w%2fo%22%0d%0a%09%01%5c%3f%3f%3e~%c3%a9%21x",
            ),
            (
                "form",
                b"p%40s+%22w%2Fo%22%0D%0A%09%01%5C%3F%3F%3E~%C3%A9%21x",
            ),
            ("b64", b"cEBzICJ3L28iDQoJAVw/Pz5+w6kheA=="),
            ("b64-nopad", b"cEBzICJ3L28iDQoJAVw/Pz5+w6kheA"),
            ("b64url", b"cEBzICJ3L28iDQoJAVw_Pz5-w6kheA=="),
            ("b64url-nopad", b"cEBzICJ3L28iDQoJAVw_Pz5-w6kheA"),
            ("hex", b"7040732022772f6f220d0a09015c3f3f3e7ec3a92178"),
            ("hex-upper", b"7040732022772F6F220D0A09015C3F3F3E7EC3A92178"),
            ("b64-embed1", b"AHBAcyAidy9vIg0KCQFcPz8+fsOpIXg="),
            ("b64-embed2", b"AABwQHMgIncvbyINCgkBXD8/Pn7DqSF4"),
        ];
        for (enc, want) in cases {
            assert_eq!(
                encode(enc, v).as_deref(),
                Some(*want),
                "--enc {enc}: {}",
                String::from_utf8_lossy(&encode(enc, v).unwrap_or_default())
            );
        }
        assert_eq!(encode("nope", v), None);

        // JSON output is exactly what serde_json produces for the value.
        assert_eq!(
            encode("json", v).unwrap(),
            serde_json::to_string(TOK).unwrap().into_bytes()
        );

        // Cross-check against the scrubber: every derived-from-value output
        // must contain one of the scrubber's derived patterns.
        let pats = pentimento_agent_vault::scrub::derive_patterns(v);
        for (enc, _) in cases {
            let out = encode(enc, v).unwrap();
            assert!(
                pats.iter()
                    .any(|p| out.windows(p.len()).any(|w| w == &p[..])),
                "--enc {enc} not covered by scrub::derive_patterns"
            );
        }
    }

    #[test]
    fn default_dump_is_valid_json() {
        let args: Vec<OsString> = ["pvault-fake-tool", "whoami", "--x", "caf\u{e9} \"q\""]
            .iter()
            .map(OsString::from)
            .collect();
        let line = dump_line(&args);
        assert!(line.ends_with('\n'));
        assert_eq!(line.matches('\n').count(), 1, "exactly one line");
        let v: serde_json::Value = serde_json::from_str(line.trim_end()).unwrap();
        let obj = v.as_object().unwrap();
        let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["argv", "cwd", "env", "home_exists", "tmpdir_exists"]);
        assert_eq!(
            v["argv"],
            serde_json::json!(["whoami", "--x", "caf\u{e9} \"q\""])
        );
        assert_eq!(
            v["cwd"].as_str().unwrap(),
            std::env::current_dir().unwrap().to_string_lossy()
        );
        let env = v["env"].as_object().unwrap();
        for (k, val) in std::env::vars_os() {
            assert_eq!(
                env[&*k.to_string_lossy()].as_str().unwrap(),
                val.to_string_lossy(),
                "{k:?}"
            );
        }
        assert_eq!(env.len(), std::env::vars_os().count());
        let home = std::env::var_os("HOME").is_some_and(|p| std::path::Path::new(&p).is_dir());
        assert_eq!(v["home_exists"], home);
        assert!(v["tmpdir_exists"].is_boolean());

        // Zero arguments also dumps.
        let line = dump_line(&args[..1]);
        let v: serde_json::Value = serde_json::from_str(line.trim_end()).unwrap();
        assert_eq!(v["argv"], serde_json::json!([]));
    }
}
