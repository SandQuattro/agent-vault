//! `pvault ctl-stdio [--control-only]` (the host relay of a vault-control
//! session) and `pvault ctl-client` (the Mac helper's NDJSON front-end).

use std::os::unix::net::UnixStream;
use std::process::ExitCode;

use crate::approver::engine::{validate_remote_bin, validate_ssh_target};
use crate::cli::CtlClientArgs;
use crate::commands::approver::{die, relay_stdio, CONTROL_ONLY};
use crate::commands::policy_edit::DEFAULT_REMOTE_BIN;
use crate::ctl::client::run_ctl_coordinator;
use crate::ipc::frame::FrameType;
use crate::paths::PvPaths;
use crate::policy_edit::client::{ClientTiming, Transport};
use crate::shim::{self, PeerTrust, STALE_BINARY_MESSAGE};
use crate::ErrorCode;

/// stdin → socket allow-list of the default (strict) `ctl-stdio`.
const CTL_INBOUND: &[FrameType] = &[FrameType::Control, FrameType::RootKey];

/// Printed by `ctl-stdio --control-only` (and the local `ctl-client`
/// transport) when the daemon runs a different `pvault` binary.
pub(crate) const CONTROL_ONLY_STALE_WARNING: &str =
    "pvault: warning: the running daemon is a different pvault binary; relaying control frames only";

/// `pvault ctl-stdio`: by default requires the daemon behind `admin.sock`
/// to be the trusted, current binary and relays `Control` + `RootKey`
/// frames; with `--control-only` it relays `Control` frames only and
/// tolerates a stale daemon binary (with a warning). Bodies are never
/// parsed or logged.
pub fn run_stdio(paths: &PvPaths, control_only: bool) -> ! {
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
        Ok(PeerTrust::Trusted) => relay_stdio(
            stream,
            if control_only {
                CONTROL_ONLY
            } else {
                CTL_INBOUND
            },
        ),
        Ok(PeerTrust::StaleBinary) if control_only => {
            eprintln!("{CONTROL_ONLY_STALE_WARNING}");
            relay_stdio(stream, CONTROL_ONLY)
        }
        Ok(PeerTrust::StaleBinary) => die(ErrorCode::DaemonStaleBinary, STALE_BINARY_MESSAGE),
        Err(e) => die(ErrorCode::AdminSocketUntrusted, &e.message),
    }
}

/// `pvault ctl-client`: exit `0` on stdin EOF, `1` after any `error`
/// event, `2` on a usage error.
pub fn run_client(args: &CtlClientArgs, paths: Option<&PvPaths>) -> ExitCode {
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
            eprintln!("pvault: usage: ctl-client needs --ssh or a local vault");
            return ExitCode::from(2);
        }
    };
    // `StdinLock` is `!Send`, so the reader thread takes a `BufReader` over
    // `Stdin` (note: std's internal `Stdin` buffer is itself unzeroized).
    let input = std::io::BufReader::new(std::io::stdin());
    let mut out = std::io::stdout();
    ExitCode::from(run_ctl_coordinator(
        transport,
        args.kdf_pin,
        ClientTiming::from_env(),
        input,
        &mut out,
    ))
}
