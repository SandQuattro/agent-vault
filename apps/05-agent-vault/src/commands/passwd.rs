//! `pvault passwd [--kdf] [--weak-password] [--new-password-stdin | --password-stdin]`.

use std::io::Write as _;

use zeroize::Zeroizing;

use crate::cli::PasswdArgs;
use crate::ipc::frame::FrameType;
use crate::ipc::proto::{ClientMsg, DaemonMsg};
use crate::paths::PvPaths;
use crate::shim;
use crate::vault::format::{derive_root, KdfId};
use crate::{hex_lower, random_array, tty, ErrorCode, PvError, PvResult};

/// `(current, new)` passwords from the sources selected by `args`.
fn read_passwords(args: &PasswdArgs) -> PvResult<(Zeroizing<String>, Zeroizing<String>)> {
    if args.password_stdin {
        tty::STDIN_CLAIMS.claim("password")?;
        let stdin = std::io::stdin();
        let mut lines = tty::read_password_lines(stdin.lock(), 2)?.into_iter();
        match (lines.next(), lines.next()) {
            (Some(current), Some(new)) => Ok((current, new)),
            _ => Err(PvError::new(
                ErrorCode::Usage,
                "expected 2 password lines on stdin",
            )),
        }
    } else if args.new_password_stdin {
        let current = tty::prompt_hidden("Current password: ")?;
        tty::STDIN_CLAIMS.claim("new password")?;
        let stdin = std::io::stdin();
        let new = tty::read_password_lines(stdin.lock(), 1)?
            .pop()
            .ok_or_else(|| PvError::new(ErrorCode::Usage, "expected 1 password line on stdin"))?;
        Ok((current, new))
    } else {
        let current = tty::prompt_hidden("Current password: ")?;
        let (new, _) = tty::prompt_new_password(args.weak_password)?;
        Ok((current, new))
    }
}

/// `pvault passwd`: authenticates with the current password, derives the new
/// `ROOT` locally (fresh salt; current KDF unless `--kdf`) and asks the
/// daemon to rewrap the vault.
pub fn run(paths: &PvPaths, args: &PasswdArgs) -> PvResult<()> {
    // Peer check before any password is read.
    drop(shim::connect_trusted(paths)?);
    let (current, new) = read_passwords(args)?;
    let strength = tty::validate_password_strength(&new, args.weak_password)?;

    let mut client = shim::connect_trusted(paths)?;
    client.authenticate(&current)?;
    drop(current);
    let new_kdf = match args.kdf {
        Some(k) => k,
        None => match client.call(&ClientMsg::Status, None)? {
            DaemonMsg::StatusReply(st) => KdfId::from_byte(st.kdf_id.ok_or_else(|| {
                PvError::new(ErrorCode::VaultLocked, "vault is locked; run pvault unlock")
            })?)?,
            _ => {
                return Err(PvError::new(
                    ErrorCode::ProtocolError,
                    "unexpected daemon reply",
                ))
            }
        },
    };
    let new_salt: [u8; 16] = random_array()?;
    let new_root = derive_root(&new, &new_salt, new_kdf)?;
    drop(new);
    let msg = ClientMsg::PasswdRewrap {
        new_salt: hex_lower(&new_salt),
        new_kdf_id: new_kdf.as_byte(),
        weak_password: strength.weak,
    };
    let reply = client.call(
        &msg,
        Some((FrameType::RootKey, new_root.as_bytes().as_slice())),
    );
    drop(new_root);
    match reply? {
        DaemonMsg::Ok => {}
        _ => {
            return Err(PvError::new(
                ErrorCode::ProtocolError,
                "unexpected daemon reply",
            ))
        }
    }
    let mut out = std::io::stdout().lock();
    writeln!(out, "password changed (kdf: {})", new_kdf.name())?;
    out.flush()?;
    Ok(())
}
