//! `pvault audit verify | tail [-n N]`.

use std::io::Write as _;

use crate::cli::{self, AuditCmd};
use crate::ipc::proto::{ClientMsg, DaemonMsg};
use crate::paths::PvPaths;
use crate::shim::{self, AdminClient};
use crate::{tty, ErrorCode, PvError, PvResult};

/// Verifies the daemon, prompts for the vault password on `/dev/tty`, then
/// returns a freshly connected, authenticated client.
fn authed_client(paths: &PvPaths) -> PvResult<AdminClient> {
    // Peer check (and stale-binary refusal) before the password prompt.
    drop(shim::connect_trusted(paths)?);
    let password = tty::prompt_hidden("Password: ")?;
    // Fresh connection: a slow prompt must not hit the daemon's idle timeout.
    let mut client = shim::connect_trusted(paths)?;
    client.authenticate(&password)?;
    Ok(client)
}

fn unexpected() -> PvError {
    PvError::new(ErrorCode::ProtocolError, "unexpected daemon reply")
}

fn print(text: &str) -> PvResult<()> {
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes())?;
    out.flush()?;
    Ok(())
}

/// The stdout text of `audit verify`: `info:` / `warning:` lines, then the
/// summary (`ok: ...`) when the chain verified.
pub fn format_verify(
    ok: bool,
    files: usize,
    entries: u64,
    checkpoints: u64,
    info: &[String],
    warnings: &[String],
) -> String {
    let mut out = String::new();
    for line in info {
        out.push_str(&format!("info: {}\n", tty::escape_display(line)));
    }
    for line in warnings {
        out.push_str(&format!("warning: {}\n", tty::escape_display(line)));
    }
    if ok {
        out.push_str(&format!(
            "ok: files={files} entries={entries} checkpoints={checkpoints}\n"
        ));
    }
    out
}

/// `pvault audit ...` entry point. Both subcommands authenticate with the
/// vault password from `/dev/tty`.
pub fn run(paths: &PvPaths, cmd: &cli::AuditCmd) -> PvResult<()> {
    match cmd {
        AuditCmd::Verify => {
            let mut client = authed_client(paths)?;
            let DaemonMsg::AuditVerifyReply {
                ok,
                files,
                entries,
                checkpoints,
                info,
                warnings,
                error,
            } = client.call(&ClientMsg::AuditVerify, None)?
            else {
                return Err(unexpected());
            };
            print(&format_verify(
                ok,
                files,
                entries,
                checkpoints,
                &info,
                &warnings,
            ))?;
            if ok {
                Ok(())
            } else {
                Err(PvError::new(
                    ErrorCode::AuditUnavailable,
                    format!(
                        "audit verification failed: {}",
                        tty::escape_display(error.as_deref().unwrap_or("unknown error"))
                    ),
                ))
            }
        }
        AuditCmd::Tail { n } => {
            let mut client = authed_client(paths)?;
            let DaemonMsg::AuditTailReply { lines } =
                client.call(&ClientMsg::AuditTail { n: *n }, None)?
            else {
                return Err(unexpected());
            };
            // Lines are already escaped for terminal display by the daemon.
            print(&lines.iter().map(|l| format!("{l}\n")).collect::<String>())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_output_format() {
        let text = format_verify(
            true,
            2,
            70,
            1,
            &["generation baseline reset".into()],
            &["3 trailing entries".into()],
        );
        assert_eq!(
            text,
            "info: generation baseline reset\nwarning: 3 trailing entries\n\
             ok: files=2 entries=70 checkpoints=1\n"
        );
        assert_eq!(format_verify(false, 1, 3, 0, &[], &[]), "");
    }

    #[test]
    fn without_daemon_is_unreachable() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = PvPaths::new(tmp.path().join("pv"), tmp.path().to_path_buf());
        let err = run(&paths, &AuditCmd::Tail { n: 5 }).unwrap_err();
        assert_eq!(err.code, ErrorCode::DaemonUnreachable);
    }
}
