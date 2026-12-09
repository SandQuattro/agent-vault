//! `pvault inbox seal|list|accept|reject`.
//!
//! `seal` needs neither the password nor the daemon: it encrypts a secret to
//! a `vault.pub` (write-only delivery). Every other subcommand authenticates
//! with the vault password from `/dev/tty`; `accept` shows each candidate on
//! `/dev/tty`, asks once for the batch, and sends `(id, digest)` pairs so the
//! daemon imports exactly the bytes that were reviewed.

use std::fs::OpenOptions;
use std::io::Write as _;

use pentimento_core::crypto::keyfile::{decode_public_key_armored, MAX_ARMORED_KEY_BYTES};
use pentimento_core::crypto::pqc::ek_fingerprint;
use pentimento_core::format_fingerprint;
use zeroize::Zeroizing;

use crate::cli::{InboxCmd, InboxSealArgs};
use crate::ipc::proto::{ClientMsg, DaemonMsg, InboxAcceptEntry, InboxEntryView, InboxStatusView};
use crate::paths::{ensure_dir_0700, PvPaths};
use crate::shim::{self, AdminClient};
use crate::vault::inbox::{
    check_local_pubkey, count_inbox_entries, new_inbox_filename, seal_inbox_item, InboxItem,
    INBOX_SEAL_LIMIT,
};
use crate::vault::store::{validate_secret_name, validate_secret_value};
use crate::{fs_io, now_unix, tty, ErrorCode, PvError, PvResult};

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

/// Writes `text` to the controlling terminal (where the confirmation is
/// asked), independent of stdout redirection.
fn print_tty(text: &str) -> PvResult<()> {
    let mut tty = OpenOptions::new()
        .write(true)
        .open("/dev/tty")
        .map_err(|e| PvError::new(ErrorCode::NotATty, format!("cannot use /dev/tty: {e}")))?;
    tty.write_all(text.as_bytes())?;
    tty.flush()?;
    Ok(())
}

fn status_word(s: InboxStatusView) -> &'static str {
    match s {
        InboxStatusView::New => "NEW",
        InboxStatusView::Overwrites => "OVERWRITES",
        InboxStatusView::Corrupt => "CORRUPT",
        InboxStatusView::EkMismatch => "EK_MISMATCH",
    }
}

fn opt<T: ToString>(v: Option<T>) -> String {
    v.map_or_else(|| "-".to_owned(), |v| v.to_string())
}

fn digest_prefix(digest: &str) -> String {
    tty::escape_display(digest.get(..16).unwrap_or(digest))
}

/// One `inbox list` line:
/// `<id> <digest[0..16]> <name> <value_len> <created_unix> <STATUS>`.
pub fn format_list_line(e: &InboxEntryView) -> String {
    format!(
        "{} {} {} {} {} {}\n",
        tty::escape_display(&e.id),
        digest_prefix(&e.digest),
        opt(e.name.as_deref().map(tty::escape_display)),
        opt(e.value_len),
        opt(e.created_unix),
        status_word(e.status)
    )
}

/// One `inbox accept` candidate line, as reviewed on `/dev/tty`.
fn format_candidate(e: &InboxEntryView) -> String {
    let what = if e.status == InboxStatusView::Overwrites {
        "OVERWRITES existing"
    } else {
        "NEW"
    };
    format!(
        "  {} {} {} {} {} {what}\n",
        tty::escape_display(&e.id),
        digest_prefix(&e.digest),
        opt(e.name.as_deref().map(tty::escape_display)),
        opt(e.value_len),
        opt(e.created_unix),
    )
}

fn list(client: &mut AdminClient) -> PvResult<Vec<InboxEntryView>> {
    match client.call(&ClientMsg::InboxList, None)? {
        DaemonMsg::InboxListReply { items } => Ok(items),
        _ => Err(unexpected()),
    }
}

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

/// `inbox seal`: no password, no daemon.
fn seal(paths: &PvPaths, args: &InboxSealArgs) -> PvResult<()> {
    validate_secret_name(&args.name)?;
    check_local_pubkey(&args.pubkey, paths)?;
    let armored = fs_io::read_regular_bounded(&args.pubkey, MAX_ARMORED_KEY_BYTES)?;
    let armored = std::str::from_utf8(&armored)
        .map_err(|_| PvError::new(ErrorCode::InboxEntryInvalid, "public key is not UTF-8"))?;
    let ek = decode_public_key_armored(armored).map_err(|e| {
        PvError::new(
            ErrorCode::InboxEntryInvalid,
            format!("invalid public key: {e}"),
        )
    })?;
    eprintln!(
        "vault.pub fingerprint: {}",
        format_fingerprint(&ek_fingerprint(&ek))
    );
    let target = match &args.out {
        Some(out) => out.clone(),
        None => {
            let dir = paths.inbox_dir();
            ensure_dir_0700(&dir)?;
            // Refuse before asking for the secret.
            if count_inbox_entries(&dir)? >= INBOX_SEAL_LIMIT {
                return Err(PvError::new(
                    ErrorCode::InboxFull,
                    format!(
                        "inbox already holds {INBOX_SEAL_LIMIT} or more entries; \
                         accept or reject some first"
                    ),
                ));
            }
            dir.join(new_inbox_filename()?)
        }
    };
    let value = read_value(args.stdin)?;
    let item = InboxItem {
        name: args.name.clone(),
        value,
        created_unix: now_unix(),
    };
    let bytes = seal_inbox_item(&ek, &item)?;
    drop(item);
    fs_io::write_atomic(&target, &bytes, 0o600, false)?;
    let shown = tty::escape_display(&target.to_string_lossy());
    match (&args.out, target.file_stem().and_then(|s| s.to_str())) {
        (None, Some(id)) => print(&format!("sealed inbox entry {id}: {shown}\n")),
        _ => print(&format!("sealed {shown}\n")),
    }
}

/// Chooses which listed entries `accept` sends.
fn select<'a>(
    items: &'a [InboxEntryView],
    id: Option<&str>,
    overwrite: bool,
) -> PvResult<Vec<&'a InboxEntryView>> {
    let Some(id) = id else {
        return Ok(items
            .iter()
            .filter(|e| match e.status {
                InboxStatusView::New => true,
                InboxStatusView::Overwrites => overwrite,
                InboxStatusView::Corrupt | InboxStatusView::EkMismatch => false,
            })
            .collect());
    };
    let e = items.iter().find(|e| e.id == id).ok_or_else(|| {
        PvError::new(
            ErrorCode::InboxEntryInvalid,
            format!("no inbox entry {}", tty::escape_display(id)),
        )
    })?;
    match e.status {
        InboxStatusView::New => Ok(vec![e]),
        InboxStatusView::Overwrites if overwrite => Ok(vec![e]),
        InboxStatusView::Overwrites => Err(PvError::new(
            ErrorCode::SecretExists,
            format!(
                "inbox entry {} would overwrite existing secret {}; pass --overwrite",
                tty::escape_display(id),
                opt(e.name.as_deref().map(tty::escape_display))
            ),
        )),
        InboxStatusView::Corrupt | InboxStatusView::EkMismatch => Err(PvError::new(
            ErrorCode::InboxEntryInvalid,
            format!(
                "inbox entry {} is {}; it can only be rejected",
                tty::escape_display(id),
                status_word(e.status)
            ),
        )),
    }
}

fn accept(paths: &PvPaths, id: Option<&str>, overwrite: bool) -> PvResult<()> {
    let mut client = authed_client(paths)?;
    let items = list(&mut client)?;
    let chosen = select(&items, id, overwrite)?;
    if chosen.is_empty() {
        return print("no inbox entries to accept\n");
    }
    let mut review = String::from("Inbox entries to accept:\n");
    for e in &chosen {
        review.push_str(&format_candidate(e));
    }
    print_tty(&review)?;
    if !tty::confirm_tty("Accept?")? {
        return print("nothing accepted\n");
    }
    let entries = chosen
        .iter()
        .map(|e| InboxAcceptEntry {
            id: e.id.clone(),
            digest: e.digest.clone(),
        })
        .collect();
    let (imported, skipped) =
        match client.call(&ClientMsg::InboxAccept { entries, overwrite }, None)? {
            DaemonMsg::InboxAcceptReply { imported, skipped } => (imported, skipped),
            _ => return Err(unexpected()),
        };
    let name_of = |id: &str| {
        opt(chosen
            .iter()
            .find(|e| e.id == id)
            .and_then(|e| e.name.as_deref())
            .map(tty::escape_display))
    };
    let mut out = String::new();
    for id in &imported {
        out.push_str(&format!(
            "imported {} {}\n",
            tty::escape_display(id),
            name_of(id)
        ));
    }
    for id in &skipped {
        out.push_str(&format!(
            "skipped {} {} (secret exists; use --overwrite)\n",
            tty::escape_display(id),
            name_of(id)
        ));
    }
    print(&out)
}

/// `pvault inbox ...` entry point.
pub fn run(paths: &PvPaths, cmd: &InboxCmd) -> PvResult<()> {
    match cmd {
        InboxCmd::Seal(args) => seal(paths, args),
        InboxCmd::List => {
            let mut client = authed_client(paths)?;
            let items = list(&mut client)?;
            print(&items.iter().map(format_list_line).collect::<String>())
        }
        InboxCmd::Accept { id, all, overwrite } => {
            debug_assert!(*all != id.is_some());
            accept(paths, id.as_deref(), *overwrite)
        }
        InboxCmd::Reject { id } => {
            let mut client = authed_client(paths)?;
            match client.call(&ClientMsg::InboxReject { id: id.clone() }, None)? {
                DaemonMsg::Ok => print(&format!("rejected {}\n", tty::escape_display(id))),
                _ => Err(unexpected()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(id: &str, status: InboxStatusView) -> InboxEntryView {
        InboxEntryView {
            id: id.into(),
            digest: "ab".repeat(32),
            status,
            name: Some("n\u{1b}x".into()),
            value_len: Some(9),
            created_unix: Some(7),
        }
    }

    #[test]
    fn list_line_escapes_and_dashes() {
        let e = view("0123456789abcdef", InboxStatusView::New);
        assert_eq!(
            format_list_line(&e),
            "0123456789abcdef abababababababab n\\x1bx 9 7 NEW\n"
        );
        let c = InboxEntryView {
            name: None,
            value_len: None,
            created_unix: None,
            ..view("0123456789abcdee", InboxStatusView::EkMismatch)
        };
        assert_eq!(
            format_list_line(&c),
            "0123456789abcdee abababababababab - - - EK_MISMATCH\n"
        );
    }

    #[test]
    fn selection_rules() {
        let items = [
            view("a", InboxStatusView::New),
            view("b", InboxStatusView::Overwrites),
            view("c", InboxStatusView::Corrupt),
            view("d", InboxStatusView::EkMismatch),
        ];
        let ids = |v: Vec<&InboxEntryView>| v.iter().map(|e| e.id.clone()).collect::<Vec<_>>();
        assert_eq!(ids(select(&items, None, false).unwrap()), ["a"]);
        assert_eq!(ids(select(&items, None, true).unwrap()), ["a", "b"]);
        assert_eq!(
            select(&items, Some("b"), false).unwrap_err().code,
            ErrorCode::SecretExists
        );
        assert_eq!(ids(select(&items, Some("b"), true).unwrap()), ["b"]);
        for id in ["c", "d", "zz"] {
            assert_eq!(
                select(&items, Some(id), true).unwrap_err().code,
                ErrorCode::InboxEntryInvalid
            );
        }
    }
}
