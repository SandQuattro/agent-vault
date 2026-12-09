//! `pvault pending | approve ID | deny ID`.

use std::io::Write as _;

use crate::commands::watch::format_approval;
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

/// `pvault pending`: lists the pending approvals.
pub fn run_pending(paths: &PvPaths) -> PvResult<()> {
    let mut client = authed_client(paths)?;
    let DaemonMsg::ApprovalsReply { items } = client.call(&ClientMsg::ApprovalsList, None)? else {
        return Err(unexpected());
    };
    if items.is_empty() {
        return print("no pending approvals\n");
    }
    let text = items
        .iter()
        .map(format_approval)
        .collect::<Vec<_>>()
        .join("\n");
    print(&text)
}

/// `approve{id}` / `deny{id}`; prints `"<verb> <id>"` on success.
fn resolve(paths: &PvPaths, id: &str, approve: bool) -> PvResult<()> {
    let mut client = authed_client(paths)?;
    let id_owned = id.to_owned();
    let (msg, verb) = if approve {
        (ClientMsg::Approve { id: id_owned }, "approved")
    } else {
        (ClientMsg::Deny { id: id_owned }, "denied")
    };
    match client.call(&msg, None)? {
        DaemonMsg::Ok => print(&format!("{verb} {}\n", tty::escape_display(id))),
        _ => Err(unexpected()),
    }
}

/// `pvault approve ID`.
pub fn run_approve(paths: &PvPaths, id: &str) -> PvResult<()> {
    resolve(paths, id, true)
}

/// `pvault deny ID`.
pub fn run_deny(paths: &PvPaths, id: &str) -> PvResult<()> {
    resolve(paths, id, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_daemon_is_unreachable() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = PvPaths::new(tmp.path().join("pv"), tmp.path().to_path_buf());
        assert_eq!(
            run_pending(&paths).unwrap_err().code,
            ErrorCode::DaemonUnreachable
        );
        assert_eq!(
            run_approve(&paths, "ABCD1234").unwrap_err().code,
            ErrorCode::DaemonUnreachable
        );
        assert_eq!(
            run_deny(&paths, "ABCD1234").unwrap_err().code,
            ErrorCode::DaemonUnreachable
        );
    }
}
