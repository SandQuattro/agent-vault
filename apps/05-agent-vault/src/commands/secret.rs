//! `pvault secret set|rotate NAME [--stdin] | get NAME | list | rm NAME`.

use std::io::Write as _;

use zeroize::Zeroizing;

use crate::cli::SecretCmd;
use crate::ipc::frame::FrameType;
use crate::ipc::proto::{ClientMsg, DaemonMsg, SecretMeta};
use crate::paths::PvPaths;
use crate::shim::{self, AdminClient};
use crate::vault::store::{validate_secret_name, validate_secret_value};
use crate::{tty, ErrorCode, PvError, PvResult};

/// Reads a secret value from stdin (`--stdin`) or twice, hidden, from
/// `/dev/tty`, and validates it.
fn read_value(from_stdin: bool) -> PvResult<Zeroizing<Vec<u8>>> {
    let value = if from_stdin {
        tty::STDIN_CLAIMS.claim("secret value")?;
        tty::read_secret_value(std::io::stdin().lock())?
    } else {
        let first = tty::prompt_hidden("Secret value: ")?;
        let confirm = tty::prompt_hidden("Confirm secret value: ")?;
        if first.as_bytes() != confirm.as_bytes() {
            return Err(PvError::new(ErrorCode::Usage, "values do not match"));
        }
        Zeroizing::new(first.as_bytes().to_vec())
    };
    validate_secret_value(&value)?;
    Ok(value)
}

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

fn expect_ok(reply: DaemonMsg) -> PvResult<()> {
    match reply {
        DaemonMsg::Ok => Ok(()),
        _ => Err(PvError::new(
            ErrorCode::ProtocolError,
            "unexpected daemon reply",
        )),
    }
}

fn print(text: &str) -> PvResult<()> {
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes())?;
    out.flush()?;
    Ok(())
}

/// One `secret list` line.
pub fn format_list_line(m: &SecretMeta) -> String {
    format!(
        "{}\tcreated_unix={}\tupdated_unix={}\trotations={}\n",
        m.name, m.created_unix, m.updated_unix, m.rotations
    )
}

/// Writes a secret value to a terminal stdout, ending the line if needed.
fn write_value(value: &[u8]) -> PvResult<()> {
    let mut out = std::io::stdout().lock();
    out.write_all(value)?;
    if value.last() != Some(&b'\n') {
        out.write_all(b"\n")?;
    }
    out.flush()?;
    Ok(())
}

/// `pvault secret ...` entry point. Names and values are validated locally
/// before connecting; the password always comes from `/dev/tty`.
pub fn run(paths: &PvPaths, cmd: &SecretCmd) -> PvResult<()> {
    match cmd {
        SecretCmd::Set { name, stdin } | SecretCmd::Rotate { name, stdin } => {
            validate_secret_name(name)?;
            let value = read_value(*stdin)?;
            let mut client = authed_client(paths)?;
            let (msg, verb) = match cmd {
                SecretCmd::Set { .. } => (ClientMsg::SecretSet { name: name.clone() }, "set"),
                _ => (ClientMsg::SecretRotate { name: name.clone() }, "rotated"),
            };
            expect_ok(client.call(&msg, Some((FrameType::SecretIn, &value[..])))?)?;
            drop(value);
            print(&format!("secret {name} {verb}\n"))
        }
        SecretCmd::Get { name } => {
            if !tty::stdout_is_tty() {
                return Err(PvError::new(
                    ErrorCode::NotATty,
                    "refusing to write a secret to non-terminal stdout",
                ));
            }
            validate_secret_name(name)?;
            let mut client = authed_client(paths)?;
            match client.call(&ClientMsg::SecretGet { name: name.clone() }, None)? {
                DaemonMsg::SecretValue { name: n } if n == *name => {}
                _ => {
                    return Err(PvError::new(
                        ErrorCode::ProtocolError,
                        "unexpected daemon reply",
                    ))
                }
            }
            let frame = client.read_frame()?;
            if frame.ty != FrameType::SecretOut {
                return Err(PvError::new(
                    ErrorCode::ProtocolError,
                    "expected a secret value frame",
                ));
            }
            write_value(&frame.body)
        }
        SecretCmd::List => {
            let mut client = authed_client(paths)?;
            let secrets = match client.call(&ClientMsg::SecretList, None)? {
                DaemonMsg::SecretListReply { secrets } => secrets,
                _ => {
                    return Err(PvError::new(
                        ErrorCode::ProtocolError,
                        "unexpected daemon reply",
                    ))
                }
            };
            print(&secrets.iter().map(format_list_line).collect::<String>())
        }
        SecretCmd::Rm { name } => {
            validate_secret_name(name)?;
            let mut client = authed_client(paths)?;
            expect_ok(client.call(&ClientMsg::SecretRm { name: name.clone() }, None)?)?;
            print(&format!("secret {name} removed\n"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_line_format() {
        let m = SecretMeta {
            name: "gh.token".into(),
            created_unix: 10,
            updated_unix: 20,
            rotations: 3,
        };
        assert_eq!(
            format_list_line(&m),
            "gh.token\tcreated_unix=10\tupdated_unix=20\trotations=3\n"
        );
    }

    #[test]
    fn invalid_name_rejected_before_connecting() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = PvPaths::new(tmp.path().join("pv"), tmp.path().to_path_buf());
        let err = run(
            &paths,
            &SecretCmd::Rm {
                name: "Bad Name".into(),
            },
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidSecretName);
        let err = run(
            &paths,
            &SecretCmd::Rm {
                name: "ok-name".into(),
            },
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::DaemonUnreachable);
    }
}
