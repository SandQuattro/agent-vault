//! `pvault policy-stdio` (the host relay of a policy-edit session),
//! `pvault policy-client` (the Mac helper's NDJSON front-end) and
//! `pvault policy-check` (the offline, advisory rule evaluator).

use std::io::{BufRead, Read, Write};
use std::os::unix::net::UnixStream;
use std::process::ExitCode;

use serde::{Deserialize, Serialize};

use crate::approver::engine::{validate_remote_bin, validate_ssh_target};
use crate::cli::PolicyClientArgs;
use crate::commands::approver::{die, relay_stdio, CONTROL_ONLY};
use crate::ipc::frame::MAX_FRAME_LEN;
use crate::paths::PvPaths;
use crate::policy::eval::{check_args, effective_rules, ModeKind};
use crate::policy_edit::client::{run_coordinator, ClientTiming, Transport};
use crate::policy_edit::model::{
    effective_json, to_tool_rule, EffectiveJson, FixedJson, ToolRules,
};
use crate::shim::{self, PeerTrust, STALE_BINARY_MESSAGE};
use crate::{ErrorCode, PvError, PvResult};

/// Default `--remote-bin`.
pub(crate) const DEFAULT_REMOTE_BIN: &str = "pvault";

/// `pvault policy-stdio`: requires the daemon behind `admin.sock` to be
/// the trusted, current binary, then relays whole control frames between
/// stdin/stdout and the socket. Bodies are never parsed or logged.
pub fn run_stdio(paths: &PvPaths) -> ! {
    let sock = paths.admin_sock();
    let stream = UnixStream::connect(&sock).unwrap_or_else(|e| {
        die(
            ErrorCode::DaemonUnreachable,
            &format!("cannot connect to {}: {e}", sock.display()),
        )
    });
    let exe = std::env::current_exe().unwrap_or_else(|e| {
        die(
            ErrorCode::IoError,
            &format!("cannot locate own executable: {e}"),
        )
    });
    match shim::verify_admin_peer(&stream, paths, &exe) {
        Ok(PeerTrust::Trusted) => relay_stdio(stream, CONTROL_ONLY),
        Ok(PeerTrust::StaleBinary) => die(ErrorCode::DaemonStaleBinary, STALE_BINARY_MESSAGE),
        Err(e) => die(ErrorCode::AdminSocketUntrusted, &e.message),
    }
}

/// `pvault policy-client`: exit `0` on stdin EOF, `1` after any `error`
/// event, `2` on a usage error.
pub fn run_client(args: &PolicyClientArgs, paths: Option<&PvPaths>) -> ExitCode {
    let transport = match (&args.ssh, paths) {
        (Some(target), _) => {
            let remote_bin = args
                .remote_bin
                .clone()
                .unwrap_or_else(|| DEFAULT_REMOTE_BIN.to_owned());
            if let Err(e) =
                validate_ssh_target(target).and_then(|()| validate_remote_bin(&remote_bin))
            {
                eprintln!("pvault: {}: {}", e.code.as_str(), e.message);
                return ExitCode::from(2);
            }
            Transport::Ssh {
                target: target.clone(),
                remote_bin,
            }
        }
        (None, Some(paths)) => Transport::Local {
            paths: paths.clone(),
        },
        (None, None) => {
            eprintln!("pvault: usage: policy-client needs --ssh or a local vault");
            return ExitCode::from(2);
        }
    };
    // `StdinLock` is `!Send`, so the reader thread takes a `BufReader` over
    // `Stdin` (note: std's internal `Stdin` buffer is itself unzeroized).
    let input = std::io::BufReader::new(std::io::stdin());
    let mut out = std::io::stdout();
    ExitCode::from(run_coordinator(
        transport,
        args.kdf_pin,
        ClientTiming::from_env(),
        input,
        &mut out,
    ))
}

/// `pvault policy-check` input: one tool and an optional argv.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckInput {
    tool: String,
    fixed: FixedJson,
    rules: ToolRules,
    #[serde(default)]
    argv: Option<Vec<String>>,
}

/// `pvault policy-check` output (one line).
#[derive(Serialize)]
struct CheckOutput {
    effective: EffectiveJson,
    #[serde(skip_serializing_if = "Option::is_none")]
    verdict: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
}

fn invalid_input() -> PvError {
    PvError::new(ErrorCode::InvalidRequest, "invalid policy-check input")
}

/// Evaluates one `policy-check` input line (Mode H, no project manifests):
/// the effective rules and, with `argv`, an `allow` / `approve` / `deny`
/// verdict. Advisory only.
pub(crate) fn check_line(line: &str) -> PvResult<String> {
    let input: CheckInput =
        serde_json::from_str(line.trim_end_matches(['\n', '\r'])).map_err(|_| invalid_input())?;
    let rule = to_tool_rule(&input.fixed, &input.rules)?;
    let mut out = CheckOutput {
        effective: effective_json(&input.tool, &rule)?,
        verdict: None,
        rule: None,
        code: None,
        message: None,
    };
    if let Some(argv) = &input.argv {
        let verdict = effective_rules(&input.tool, &rule, ModeKind::HostH, &[])
            .and_then(|rules| check_args(&rules, argv));
        match verdict {
            Ok(v) => match v.approval {
                Some(r) => {
                    out.verdict = Some("approve".to_owned());
                    out.rule = Some(r);
                }
                None => out.verdict = Some("allow".to_owned()),
            },
            Err(d) => {
                out.verdict = Some("deny".to_owned());
                out.code = Some(d.code.as_str().to_owned());
                out.message = Some(d.message);
            }
        }
    }
    serde_json::to_string(&out).map_err(|e| {
        PvError::new(
            ErrorCode::ProtocolError,
            format!("cannot encode policy-check output: {e}"),
        )
    })
}

/// Reads one line of at most [`MAX_FRAME_LEN`] bytes (without its `\n`).
fn read_check_line(r: &mut impl BufRead) -> PvResult<String> {
    let mut buf = Vec::with_capacity(4096);
    r.take(MAX_FRAME_LEN as u64 + 1)
        .read_until(b'\n', &mut buf)?;
    if buf.last() == Some(&b'\n') {
        buf.pop();
    }
    if buf.len() > MAX_FRAME_LEN {
        return Err(PvError::new(
            ErrorCode::InvalidRequest,
            format!("policy-check input exceeds {MAX_FRAME_LEN} bytes"),
        ));
    }
    String::from_utf8(buf).map_err(|_| invalid_input())
}

/// `pvault policy-check`: one JSON line on stdin → one JSON line on stdout.
/// Needs no `HOME`, vault, daemon or network.
pub fn run_check() -> PvResult<()> {
    let line = read_check_line(&mut std::io::stdin().lock())?;
    let mut text = check_line(&line)?;
    text.push('\n');
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes())?;
    out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::presets::PresetName;
    use crate::policy::schema::ExecMode;
    use crate::policy::toml_lines::parse_policy;
    use crate::policy_edit::model::tool_rules_from;

    const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn gh_input(argv: Option<&[&str]>) -> serde_json::Value {
        let policy = parse_policy(&format!(
            "schema = 1\nversion = 1\n[tools.gh]\nexec = \"/usr/bin/gh\"\nsha256 = \"{SHA}\"\n\
             preset = \"gh\"\n[tools.gh.args]\ndeny_options = [\"--web\"]\n"
        ))
        .unwrap();
        let rules = tool_rules_from(&policy.tools["gh"]);
        let fixed = FixedJson {
            mode: ExecMode::BrokeredExec,
            exec: "/usr/bin/gh".into(),
            sha256: SHA.to_owned(),
            interpreter: None,
            interpreter_sha256: None,
            preset: Some(PresetName::Gh),
        };
        let mut v = serde_json::json!({ "tool": "gh", "fixed": fixed, "rules": rules });
        if let Some(argv) = argv {
            v["argv"] = serde_json::json!(argv);
        }
        v
    }

    fn check(v: &serde_json::Value) -> serde_json::Value {
        serde_json::from_str(&check_line(&v.to_string()).unwrap()).unwrap()
    }

    #[test]
    fn check_allow_verdict() {
        let out = check(&gh_input(Some(&["pr", "list"])));
        assert_eq!(out["verdict"], "allow");
        let obj = out.as_object().unwrap();
        assert!(
            !obj.contains_key("rule") && !obj.contains_key("code"),
            "{out}"
        );
        assert!(!obj.contains_key("message"), "{out}");
        let deny = out["effective"]["deny_options"].as_array().unwrap();
        assert!(deny.contains(&serde_json::json!("--web")), "{out}");
        assert!(deny.contains(&serde_json::json!("--hostname")), "{out}");
    }

    #[test]
    fn check_approve_verdict_has_rule_text() {
        let line = check_line(&gh_input(Some(&["pr", "checkout", "12"])).to_string()).unwrap();
        let out: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(out["verdict"], "approve");
        assert_eq!(out["rule"], "approve_prefix: pr checkout");
        assert!(
            line.ends_with(r#","verdict":"approve","rule":"approve_prefix: pr checkout"}"#),
            "{line}"
        );
        assert!(line.starts_with(r#"{"effective":{"#), "{line}");
    }

    #[test]
    fn check_deny_verdict_has_code_and_message() {
        let out = check(&gh_input(Some(&["pr", "view", "--web"])));
        assert_eq!(out["verdict"], "deny");
        assert_eq!(out["code"], "arg_denied");
        assert!(!out["message"].as_str().unwrap().is_empty(), "{out}");
        assert!(out.get("rule").is_none(), "{out}");

        let out = check(&gh_input(Some(&["auth", "token"])));
        assert_eq!(out["verdict"], "deny");
        assert!(out["code"].is_string());
    }

    #[test]
    fn check_without_argv_returns_only_effective() {
        let out = check(&gh_input(None));
        let keys: Vec<&String> = out.as_object().unwrap().keys().collect();
        assert_eq!(keys, ["effective"]);
        assert!(out["effective"]["allow_prefixes"].is_array());
    }

    #[test]
    fn check_rejects_unknown_fields() {
        let mut v = gh_input(None);
        v["extra"] = serde_json::json!(1);
        let err = check_line(&v.to_string()).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidRequest);
        assert_eq!(err.message, "invalid policy-check input");

        let mut v = gh_input(None);
        v["rules"]["args"]["extra"] = serde_json::json!(1);
        assert_eq!(
            check_line(&v.to_string()).unwrap_err().code,
            ErrorCode::InvalidRequest
        );
        for bad in ["", "not json", "{}", r#"{"tool":"gh"}"#] {
            assert_eq!(
                check_line(bad).unwrap_err().message,
                "invalid policy-check input",
                "{bad}"
            );
        }
    }

    #[test]
    fn check_line_reader_caps_input() {
        let ok = format!("{}\nrest", "a".repeat(10));
        assert_eq!(
            read_check_line(&mut std::io::Cursor::new(ok)).unwrap(),
            "a".repeat(10)
        );
        let big = "a".repeat(MAX_FRAME_LEN + 1);
        assert_eq!(
            read_check_line(&mut std::io::Cursor::new(big))
                .unwrap_err()
                .code,
            ErrorCode::InvalidRequest
        );
        let exact = "a".repeat(MAX_FRAME_LEN);
        assert_eq!(
            read_check_line(&mut std::io::Cursor::new(format!("{exact}\n")))
                .unwrap()
                .len(),
            MAX_FRAME_LEN
        );
    }
}
