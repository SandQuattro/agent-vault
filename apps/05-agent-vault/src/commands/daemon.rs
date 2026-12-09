//! `pvault daemon [--stop]`: run the daemon in the foreground, or stop it.

use std::io::{self, Write as _};

use crate::cli::DaemonArgs;
use crate::ipc::proto::{ClientMsg, DaemonMsg};
use crate::paths::PvPaths;
use crate::shim::{AdminClient, PeerTrust, STALE_BINARY_MESSAGE};
use crate::{daemon, ErrorCode, PvError, PvResult};

fn say(line: &str) -> PvResult<()> {
    let mut out = io::stdout().lock();
    writeln!(out, "{line}")?;
    out.flush()?;
    Ok(())
}

/// Stops the running daemon through a peer-verified admin connection. A
/// stale-binary daemon may be stopped; no daemon → `daemon not running`.
fn stop(paths: &PvPaths) -> PvResult<()> {
    let mut client = match AdminClient::connect(paths) {
        Ok(c) => c,
        Err(e) if e.code == ErrorCode::DaemonUnreachable => return say("daemon not running"),
        Err(e) => return Err(e),
    };
    if client.trust() == PeerTrust::StaleBinary {
        eprintln!("pvault: warning: {STALE_BINARY_MESSAGE}");
    }
    match client.call(&ClientMsg::Stop, None)? {
        DaemonMsg::Ok => say("daemon stopped"),
        _ => Err(PvError::new(
            ErrorCode::ProtocolError,
            "unexpected daemon reply",
        )),
    }
}

/// `pvault daemon` entry point.
pub fn run(paths: &PvPaths, args: &DaemonArgs) -> PvResult<()> {
    if args.stop {
        stop(paths)
    } else {
        daemon::run_daemon(paths.clone())
    }
}
