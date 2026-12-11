//! `pvault unlock [--ttl] [--password-stdin]`, `pvault lock`, `pvault status`.

use std::io::Write as _;

use zeroize::Zeroizing;

use crate::cli::UnlockArgs;
use crate::ipc::proto::{ClientMsg, DaemonMsg, StatusInfo};
use crate::paths::PvPaths;
use crate::shim::{self, AdminClient, PeerTrust, UnlockOutcome, STALE_BINARY_MESSAGE};
use crate::vault::format::KdfId;
use crate::vault::store::MlockState;
use crate::{tty, ErrorCode, PvError, PvResult};

/// Parses `<n>s`, `<n>m` or `<n>h` (`n >= 1`) into seconds.
pub fn parse_ttl(s: &str) -> Result<u64, String> {
    const USAGE: &str = "expected a duration like 30s, 15m or 8h";
    let (digits, unit) = match s.as_bytes().last() {
        Some(b's') => (&s[..s.len() - 1], 1u64),
        Some(b'm') => (&s[..s.len() - 1], 60),
        Some(b'h') => (&s[..s.len() - 1], 3600),
        _ => return Err(USAGE.to_owned()),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(USAGE.to_owned());
    }
    let n: u64 = digits
        .parse()
        .map_err(|_| "duration too large".to_owned())?;
    if n == 0 {
        return Err("duration must be at least 1".to_owned());
    }
    n.checked_mul(unit)
        .ok_or_else(|| "duration too large".to_owned())
}

/// Connects to `admin.sock`, auto-starting the daemon only when no socket is
/// reachable. A planted listener is rejected by the peer check, never
/// replaced by an auto-started daemon.
fn connect_or_start(paths: &PvPaths) -> PvResult<AdminClient> {
    match AdminClient::connect(paths) {
        Err(e) if e.code == ErrorCode::DaemonUnreachable => {
            shim::ensure_daemon_running(paths)?;
            AdminClient::connect(paths)
        }
        other => other,
    }
}

/// Reads one password from stdin (`--password-stdin`) or `/dev/tty`.
pub(crate) fn read_password(from_stdin: bool) -> PvResult<Zeroizing<String>> {
    if from_stdin {
        tty::STDIN_CLAIMS.claim("password")?;
        let stdin = std::io::stdin();
        let mut lines = tty::read_password_lines(stdin.lock(), 1)?;
        lines
            .pop()
            .ok_or_else(|| PvError::new(ErrorCode::Usage, "expected 1 password line on stdin"))
    } else {
        tty::prompt_hidden("Password: ")
    }
}

/// `pvault unlock`: verifies the daemon (auto-starting it if absent) before
/// reading any password, then unlocks or extends the session TTL.
pub fn run_unlock(paths: &PvPaths, args: &UnlockArgs) -> PvResult<()> {
    // Peer check (and stale-binary refusal) before any password is read.
    connect_or_start(paths)?.require_trusted()?;
    let password = read_password(args.password_stdin)?;
    // Fresh connection: a slow prompt must not hit the daemon's idle timeout.
    let mut client = shim::connect_trusted(paths)?;
    let outcome = client.unlock(&password, args.ttl)?;
    drop(password);
    let mut out = std::io::stdout().lock();
    match outcome {
        UnlockOutcome::Unlocked {
            generation,
            last_write_unix,
        } => writeln!(
            out,
            "unlocked generation={generation} last_write_unix={last_write_unix}"
        )?,
        UnlockOutcome::Extended { ttl_secs } => writeln!(out, "ttl extended to {ttl_secs}s")?,
    }
    out.flush()?;
    Ok(())
}

fn warn_if_stale(client: &AdminClient) {
    if client.trust() == PeerTrust::StaleBinary {
        eprintln!("pvault: warning: {STALE_BINARY_MESSAGE}");
    }
}

/// `pvault lock` (works against a stale-binary daemon).
pub fn run_lock(paths: &PvPaths) -> PvResult<()> {
    let mut client = AdminClient::connect(paths)?;
    warn_if_stale(&client);
    match client.call(&ClientMsg::Lock, None)? {
        DaemonMsg::Ok => {}
        _ => {
            return Err(PvError::new(
                ErrorCode::ProtocolError,
                "unexpected daemon reply",
            ))
        }
    }
    let mut out = std::io::stdout().lock();
    writeln!(out, "locked")?;
    out.flush()?;
    Ok(())
}

/// Renders a `status_reply` as the stable `key: value` lines.
pub fn format_status(st: &StatusInfo) -> String {
    fn opt<T: ToString>(v: Option<T>) -> String {
        v.map_or_else(|| "none".to_owned(), |v| v.to_string())
    }
    let kdf = st.kdf_id.map_or_else(
        || "none".to_owned(),
        |b| KdfId::from_byte(b).map_or_else(|_| format!("0x{b:02x}"), |k| k.name().to_owned()),
    );
    let mlock = match st.mlock {
        MlockState::Locked => "locked",
        MlockState::Unavailable => "unavailable",
    };
    let ttl_cap = st
        .session_ttl_cap_secs
        .map_or_else(String::new, |n| format!("ttl_cap: {n}s\n"));
    format!(
        "state: {}\nttl_remaining: {}\nmlock: {mlock}\npending: {}\nkdf: {kdf}\n\
         weak_password: {}\nsigner: {}\ngeneration: {}\n{ttl_cap}",
        if st.locked { "locked" } else { "unlocked" },
        st.ttl_remaining_secs
            .map_or_else(|| "none".to_owned(), |s| format!("{s}s")),
        st.pending_approvals,
        opt(st.weak_password),
        opt(st.signer_fingerprint.as_deref()),
        opt(st.generation),
    )
}

/// `pvault status` (works against a stale-binary daemon; never auto-starts).
pub fn run_status(paths: &PvPaths) -> PvResult<()> {
    let mut client = AdminClient::connect(paths)?;
    warn_if_stale(&client);
    let st = match client.call(&ClientMsg::Status, None)? {
        DaemonMsg::StatusReply(st) => st,
        _ => {
            return Err(PvError::new(
                ErrorCode::ProtocolError,
                "unexpected daemon reply",
            ))
        }
    };
    let mut out = std::io::stdout().lock();
    out.write_all(format_status(&st).as_bytes())?;
    out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ttl_units_and_rejects() {
        assert_eq!(parse_ttl("30s"), Ok(30));
        assert_eq!(parse_ttl("5m"), Ok(300));
        assert_eq!(parse_ttl("8h"), Ok(28_800));
        assert_eq!(parse_ttl("1s"), Ok(1));
        for bad in [
            "0s",
            "5d",
            "h",
            "",
            "s",
            "10",
            "-5m",
            "+5m",
            " 5m",
            "5 m",
            "5M",
            "1.5h",
            "５m",
            "99999999999999999999s",
            "18446744073709551615h",
        ] {
            assert!(parse_ttl(bad).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn status_lines_locked_and_unlocked() {
        let mut st = StatusInfo {
            locked: true,
            ttl_remaining_secs: None,
            mlock: MlockState::Unavailable,
            pending_approvals: 0,
            kdf_id: None,
            weak_password: None,
            signer_fingerprint: None,
            generation: None,
            daemon_pid: 42,
            session_ttl_cap_secs: None,
        };
        assert_eq!(
            format_status(&st),
            "state: locked\nttl_remaining: none\nmlock: unavailable\npending: 0\nkdf: none\n\
             weak_password: none\nsigner: none\ngeneration: none\n"
        );
        st.locked = false;
        st.ttl_remaining_secs = Some(120);
        st.mlock = MlockState::Locked;
        st.pending_approvals = 2;
        st.kdf_id = Some(KdfId::Vault.as_byte());
        st.weak_password = Some(false);
        st.signer_fingerprint = Some("ab:cd".into());
        st.generation = Some(7);
        assert_eq!(
            format_status(&st),
            "state: unlocked\nttl_remaining: 120s\nmlock: locked\npending: 2\nkdf: vault\n\
             weak_password: false\nsigner: ab:cd\ngeneration: 7\n"
        );
        st.kdf_id = Some(0x77);
        assert!(format_status(&st).contains("kdf: 0x77\n"));
        st.kdf_id = Some(KdfId::Vault.as_byte());
        st.session_ttl_cap_secs = Some(86400);
        assert_eq!(
            format_status(&st),
            "state: unlocked\nttl_remaining: 120s\nmlock: locked\npending: 2\nkdf: vault\n\
             weak_password: false\nsigner: ab:cd\ngeneration: 7\nttl_cap: 86400s\n"
        );
        assert!(format_status(&st).ends_with("\nttl_cap: 86400s\n"));
    }
}
