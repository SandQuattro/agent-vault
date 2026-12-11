//! `pvault approver keygen | pubkey-from-seed | add | list | rm`, the
//! `pvault approver-stdio` SSH relay and the `pvault approver-client` NDJSON
//! front-end of the approver engine.
//!
//! Key files follow the rules of [`crate::approver::key`]: `.ppk` (`0644`),
//! `.psk` / `.seed` (`0600`), never overwritten. `add` / `rm` edit
//! `policy.toml` line-wise (like `pvault tool`) and re-sign it.

use std::ffi::OsString;
use std::io::{BufRead, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc;

use pentimento_core::{
    encode_signing_public_key_armored, SigningAlgorithm, SigningSecretKey,
    MAX_ARMORED_DSA_KEY_BYTES,
};
use zeroize::Zeroizing;

use crate::approver::engine::{
    spawn_engine, validate_remote_bin, validate_ssh_target, EngineCmd, EngineConfig, EngineEvent,
    Transport,
};
use crate::approver::key::{
    fingerprint_of, generate_approver_key, parse_seed_hex, read_new_key_password, write_psk_file,
    write_public_key_file, write_seed_file,
};
use crate::approver::key::{load_approver_key, KeyLoadOptions};
use crate::approver::ndjson::{
    event_line, parse_command, NdjsonCmd, FIRST_COMMAND_MUST_BE_INIT, INIT_ALREADY_RECEIVED,
    INVALID_COMMAND,
};
use crate::approver::wire::is_valid_approver_name;
use crate::cli::{
    ApproverAddArgs, ApproverClientArgs, ApproverCmd, ApproverKeygenArgs, ApproverRmArgs,
};
use crate::commands::tool::{
    authed_client, is_blank_or_comment, load_base, parse_policy, parse_table, scan_lines,
    sign_and_report, toml_str, verified_base,
};
use crate::daemon::validation_context;
use crate::ipc::frame::{read_frame_blocking, write_frame, FrameType};
use crate::paths::PvPaths;
use crate::policy::schema::{
    approver_public_key, is_valid_tool_name, parse_global_policy, ApproverEntry,
};
use crate::shim::{self, PeerTrust};
use crate::{fs_io, tty, ErrorCode, PvError, PvResult};

/// Upper bound on the `pubkey-from-seed` input line (64 hex + `\n`, plus one
/// byte so an overlong line is detected).
const MAX_SEED_LINE: u64 = 66;

fn print(text: &str) -> PvResult<()> {
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes())?;
    out.flush()?;
    Ok(())
}

/// `<prefix><suffix>` without touching any existing extension.
fn append_suffix(prefix: &Path, suffix: &str) -> PathBuf {
    let mut s = OsString::from(prefix.as_os_str());
    s.push(suffix);
    PathBuf::from(s)
}

/// `pvault approver keygen --out <PREFIX>`: writes `<PREFIX>.ppk`, then
/// `<PREFIX>.psk` (default) or `<PREFIX>.seed` (`--no-password`), after
/// checking that neither exists.
pub fn run_keygen(args: &ApproverKeygenArgs) -> PvResult<()> {
    let ppk = append_suffix(&args.out, ".ppk");
    let secret = append_suffix(&args.out, if args.no_password { ".seed" } else { ".psk" });
    for p in [&ppk, &secret] {
        if p.symlink_metadata().is_ok() {
            return Err(PvError::new(
                ErrorCode::IoError,
                format!("{} already exists", p.display()),
            ));
        }
    }
    let password = if args.no_password {
        None
    } else {
        Some(read_new_key_password(
            args.password_stdin,
            args.weak_password,
        )?)
    };
    let sk = generate_approver_key()?;
    let vk = sk.public_key();
    write_public_key_file(&ppk, &vk)?;
    match &password {
        Some(pw) => write_psk_file(&secret, &sk, pw, args.kdf.profile())?,
        None => write_seed_file(&secret, &sk)?,
    }
    drop(password);
    drop(sk);
    if args.no_password {
        eprintln!(
            "pvault: warning: {} is an unencrypted key; anyone who can read it can approve",
            secret.display()
        );
    }
    print(&format!("fingerprint: {}\n", fingerprint_of(&vk)))
}

/// `pvault approver pubkey-from-seed`: one stdin line of 64 lowercase hex
/// characters → the armored `.ppk` on stdout, `fingerprint: <FP>` on stderr.
pub fn run_pubkey_from_seed() -> PvResult<()> {
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_SEED_LINE as usize));
    std::io::stdin()
        .lock()
        .take(MAX_SEED_LINE)
        .read_until(b'\n', &mut line)?;
    let text = std::str::from_utf8(&line).map_err(|_| {
        PvError::new(
            ErrorCode::InvalidRequest,
            "expected 64 lowercase hex characters",
        )
    })?;
    let seed = parse_seed_hex(text)?;
    let sk = SigningSecretKey::from_seed(SigningAlgorithm::MlDsa87, *seed);
    drop(seed);
    let vk = sk.public_key();
    drop(sk);
    print(&encode_signing_public_key_armored(&vk))?;
    eprintln!("fingerprint: {}", fingerprint_of(&vk));
    Ok(())
}

fn invalid_request(msg: impl Into<String>) -> PvError {
    PvError::new(ErrorCode::InvalidRequest, msg)
}

fn policy_invalid(msg: impl Into<String>) -> PvError {
    PvError::new(ErrorCode::PolicyInvalid, msg)
}

fn check_name(name: &str) -> PvResult<()> {
    if is_valid_approver_name(name) {
        Ok(())
    } else {
        Err(invalid_request(format!(
            "approver name '{}' must match ^[a-z0-9][a-z0-9_-]{{0,63}}$",
            tty::escape_display(name)
        )))
    }
}

/// One `[[approvers]]` table (ending in a newline). `notify_only` and
/// `tools` are emitted only when they differ from their defaults.
pub(crate) fn approver_table_text(
    name: &str,
    pubkey_armored: &str,
    notify_only: bool,
    tools: &[String],
) -> String {
    let mut out = format!(
        "[[approvers]]\nname = {}\npubkey = \"\"\"\n{}",
        toml_str(name),
        pubkey_armored
    );
    if !pubkey_armored.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("\"\"\"\n");
    if notify_only {
        out.push_str("notify_only = true\n");
    }
    if !tools.is_empty() {
        let items: Vec<String> = tools.iter().map(|t| toml_str(t)).collect();
        out.push_str(&format!("tools = [{}]\n", items.join(", ")));
    }
    out
}

/// Number of `approvers` array entries named `name`.
fn count_named(table: &toml::Table, name: &str) -> usize {
    table
        .get("approvers")
        .and_then(toml::Value::as_array)
        .map_or(0, |arr| {
            arr.iter()
                .filter(|v| {
                    v.as_table()
                        .and_then(|t| t.get("name"))
                        .and_then(toml::Value::as_str)
                        == Some(name)
                })
                .count()
        })
}

/// Removes the single `[[approvers]]` table named `name`. A comment block
/// directly above the following table header stays with that table.
///
/// Zero matches is `invalid_request`; duplicates, or an entry that is not a
/// `[[approvers]]` table (e.g. an inline array), are `policy_invalid`.
pub fn remove_approver_table(policy_text: &str, name: &str) -> PvResult<String> {
    match count_named(&parse_table(policy_text)?, name) {
        0 => {
            return Err(invalid_request(format!(
                "approver '{}' not found",
                tty::escape_display(name)
            )))
        }
        1 => {}
        _ => {
            return Err(policy_invalid(format!(
                "approver '{}' is defined more than once",
                tty::escape_display(name)
            )))
        }
    }
    let lines = scan_lines(policy_text)?;
    let mut keep = vec![true; lines.len()];
    let mut removed = false;
    let mut i = 0;
    while i < lines.len() {
        let is_approver_header = lines[i].text.trim_start().starts_with("[[")
            && lines[i]
                .header
                .as_deref()
                .is_some_and(|h| h.len() == 1 && h[0] == "approvers");
        if !is_approver_header {
            i += 1;
            continue;
        }
        let mut end = i + 1;
        while end < lines.len() && lines[end].header.is_none() {
            end += 1;
        }
        let body: String = lines[i + 1..end].iter().map(|l| l.text).collect();
        let matches = parse_table(&body)?
            .get("name")
            .and_then(toml::Value::as_str)
            == Some(name);
        if !matches {
            i = end;
            continue;
        }
        // Keep a trailing comment block that introduces the next table.
        let mut cut = end;
        if end < lines.len() {
            let mut j = end;
            while j > i + 1 && is_blank_or_comment(&lines[j - 1]) {
                j -= 1;
            }
            cut = (j..end)
                .find(|&k| lines[k].text.trim().starts_with('#'))
                .unwrap_or(end);
        }
        for k in keep.iter_mut().take(cut).skip(i) {
            *k = false;
        }
        removed = true;
        break;
    }
    let mut out: String = lines
        .iter()
        .zip(&keep)
        .filter(|(_, k)| **k)
        .map(|(l, _)| l.text)
        .collect();
    if removed && out.ends_with("\n\n") {
        let trimmed = out.trim_end().len();
        out.truncate(trimmed);
        out.push('\n');
    }
    if count_named(&parse_table(&out)?, name) != 0 {
        return Err(policy_invalid(format!(
            "approver '{}' is not defined as an [[approvers]] table; edit policy.toml by hand",
            tty::escape_display(name)
        )));
    }
    Ok(out)
}

/// Reads `--pubkey` (a path or `-` for stdin) and returns its canonical
/// armored ML-DSA-87 public key and fingerprint.
fn read_approver_pubkey(name: &str, source: &str) -> PvResult<(String, String)> {
    let bytes = if source == "-" {
        tty::STDIN_CLAIMS.claim("public key")?;
        let mut buf = Zeroizing::new(Vec::new());
        std::io::stdin()
            .lock()
            .take(MAX_ARMORED_DSA_KEY_BYTES as u64 + 1)
            .read_to_end(&mut buf)?;
        if buf.len() > MAX_ARMORED_DSA_KEY_BYTES {
            return Err(invalid_request(format!(
                "public key on stdin exceeds {MAX_ARMORED_DSA_KEY_BYTES} bytes"
            )));
        }
        buf
    } else {
        fs_io::read_regular_bounded(Path::new(source), MAX_ARMORED_DSA_KEY_BYTES)?
    };
    let text =
        std::str::from_utf8(&bytes).map_err(|_| invalid_request("--pubkey is not UTF-8 text"))?;
    let vk = approver_public_key(&ApproverEntry {
        name: name.to_owned(),
        pubkey: text.to_owned(),
        notify_only: false,
        tools: Vec::new(),
    })?;
    Ok((encode_signing_public_key_armored(&vk), fingerprint_of(&vk)))
}

/// `pvault approver add <NAME> --pubkey <PATH|->`: validates every input
/// before the admin password prompt, then appends one `[[approvers]]` table
/// and signs the policy.
pub fn run_add(paths: &PvPaths, args: &ApproverAddArgs) -> PvResult<()> {
    check_name(&args.name)?;
    for t in &args.tools {
        if !is_valid_tool_name(t) {
            return Err(invalid_request(format!(
                "--tools: invalid tool name '{}'",
                tty::escape_display(t)
            )));
        }
    }
    let (armored, fp) = read_approver_pubkey(&args.name, &args.pubkey)?;

    let mut client = authed_client(paths)?;
    let base = load_base(&mut client, paths, args.rebase_unsigned)?;
    if parse_policy(&base)?
        .approvers
        .iter()
        .any(|a| a.name == args.name)
    {
        return Err(invalid_request(format!("approver '{}' exists", args.name)));
    }
    let text = format!(
        "{}\n\n{}",
        base.trim_end(),
        approver_table_text(&args.name, &armored, args.notify_only, &args.tools)
    );
    parse_global_policy(text.as_bytes(), &validation_context(paths))?;
    sign_and_report(
        &mut client,
        paths,
        &text,
        &format!("added approver {} (fingerprint {fp})", args.name),
    )
}

/// `pvault approver list`: `name<TAB>fingerprint<TAB>notify_only<TAB>tools`
/// per approver of the verified policy (`*` = every tool).
pub fn run_list(paths: &PvPaths) -> PvResult<()> {
    let mut client = authed_client(paths)?;
    let text = verified_base(&mut client, paths)?
        .map_err(|reason| PvError::new(ErrorCode::PolicySignatureInvalid, reason))?;
    let policy = parse_policy(&text)?;
    let mut out = String::new();
    for entry in &policy.approvers {
        let fp = fingerprint_of(&approver_public_key(entry)?);
        let tools = if entry.tools.is_empty() {
            "*".to_owned()
        } else {
            entry.tools.join(",")
        };
        out.push_str(&format!(
            "{}\t{fp}\t{}\t{}\n",
            tty::escape_display(&entry.name),
            entry.notify_only,
            tty::escape_display(&tools)
        ));
    }
    print(&out)
}

/// `pvault approver rm <NAME>`: removes the `[[approvers]]` table, then signs.
pub fn run_rm(paths: &PvPaths, args: &ApproverRmArgs) -> PvResult<()> {
    check_name(&args.name)?;
    let mut client = authed_client(paths)?;
    let base = load_base(&mut client, paths, args.rebase_unsigned)?;
    let text = remove_approver_table(&base, &args.name)?;
    sign_and_report(
        &mut client,
        paths,
        &text,
        &format!("removed approver {}", args.name),
    )
}

/// Prints `pvault: <code>: <message>` and exits 1.
pub(crate) fn die(code: ErrorCode, message: &str) -> ! {
    eprintln!("pvault: {}: {message}", code.as_str());
    std::process::exit(1)
}

/// The allow-list of a relay direction that carries `Control` frames only.
pub(crate) const CONTROL_ONLY: &[FrameType] = &[FrameType::Control];

/// Copies whole frames whose type is in `allowed` from `r` to `w` (each
/// written with its own type) until clean EOF (`0`) or an error (`1`,
/// reported on stderr); any other frame type is a `protocol_violation`.
/// Frame bodies are never parsed or logged.
fn relay_frames<R: Read, W: Write>(r: &mut R, w: &mut W, from: &str, allowed: &[FrameType]) -> i32 {
    let fail = |e: PvError| {
        eprintln!("pvault: {}: {}", e.code.as_str(), e.message);
        1
    };
    loop {
        match read_frame_blocking(r) {
            Ok(None) => return 0,
            Ok(Some(frame)) if !allowed.contains(&frame.ty) => {
                return fail(PvError::new(
                    ErrorCode::ProtocolViolation,
                    format!(
                        "frame {:?} from {from} is not allowed on this relay",
                        frame.ty
                    ),
                ));
            }
            Ok(Some(frame)) => {
                // `write_frame` writes the whole frame, then flushes.
                if let Err(e) = write_frame(w, frame.ty, &frame.body) {
                    return fail(e);
                }
            }
            Err(e) => return fail(e),
        }
    }
}

/// `pvault approver-stdio`: verifies the daemon behind `approver.sock`, then
/// relays control frames stdin → socket and socket → stdout. Exits as soon
/// as either direction ends (`0` on clean EOF, `1` on an error) without
/// waiting for the other, whose blocking read may never return.
pub fn run_stdio(paths: &PvPaths) -> ! {
    let sock = paths.approver_sock();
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
    match shim::verify_daemon_peer(&stream, paths, Some(&exe)) {
        Ok(PeerTrust::Trusted) => {}
        Ok(PeerTrust::StaleBinary) => eprintln!(
            "pvault: warning: the running daemon is a different pvault binary; relaying anyway"
        ),
        Err(e) => die(ErrorCode::AdminSocketUntrusted, &e.message),
    }
    relay_stdio(stream, CONTROL_ONLY)
}

/// Relays whole frames stdin → `stream` (types in `inbound`) and `stream`
/// → stdout (`Control` only), shared by `approver-stdio`, `policy-stdio`
/// and `ctl-stdio` after their own peer checks. Exits as soon as either
/// direction ends (`0` on clean EOF, `1` on an error) without waiting for
/// the other, whose blocking read may never return. Bodies are never
/// parsed or logged.
pub(crate) fn relay_stdio(stream: UnixStream, inbound: &'static [FrameType]) -> ! {
    let (mut to_sock, mut from_sock) = match (stream.try_clone(), stream.try_clone()) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) => die(ErrorCode::IoError, &format!("cannot clone socket: {e}")),
    };
    let (tx, rx) = mpsc::channel::<i32>();
    let tx_out = tx.clone();
    let spawn = |name: &str, f: Box<dyn FnOnce() + Send>| {
        std::thread::Builder::new()
            .name(name.to_owned())
            .spawn(f)
            .unwrap_or_else(|e| die(ErrorCode::IoError, &format!("cannot spawn thread: {e}")))
    };
    spawn(
        "pvault-stdio-in",
        Box::new(move || {
            let stdin = std::io::stdin();
            let code = relay_frames(&mut stdin.lock(), &mut to_sock, "stdin", inbound);
            let _ = tx.send(code);
        }),
    );
    spawn(
        "pvault-stdio-out",
        Box::new(move || {
            // `Stdout` (not a held lock) so the main thread can still flush.
            let code = relay_frames(
                &mut from_sock,
                &mut std::io::stdout(),
                "daemon",
                CONTROL_ONLY,
            );
            let _ = tx_out.send(code);
        }),
    );
    let code = rx.recv().unwrap_or(1);
    let _ = std::io::stdout().flush();
    let _ = stream.shutdown(Shutdown::Both);
    std::process::exit(code)
}

/// Upper bound on one NDJSON command line.
const MAX_CMD_LINE: usize = 64 * 1024;
/// Default `--remote-bin`.
const DEFAULT_REMOTE_BIN: &str = "pvault";

/// One stdin line of `approver-client`.
enum CmdLine {
    /// The line without its `\n` (zeroized on drop: it may hold the seed).
    Text(Zeroizing<Vec<u8>>),
    /// Longer than [`MAX_CMD_LINE`]; consumed up to its newline.
    TooLong,
}

/// Reads one line; `Ok(None)` at EOF.
fn read_cmd_line(r: &mut impl BufRead) -> std::io::Result<Option<CmdLine>> {
    let mut buf = Zeroizing::new(Vec::with_capacity(256));
    let n = r
        .by_ref()
        .take(MAX_CMD_LINE as u64 + 1)
        .read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
        return Ok(Some(CmdLine::Text(buf)));
    }
    if buf.len() <= MAX_CMD_LINE {
        // Final line without a newline.
        return Ok(Some(CmdLine::Text(buf)));
    }
    loop {
        let avail = r.fill_buf()?;
        if avail.is_empty() {
            break;
        }
        if let Some(i) = avail.iter().position(|&b| b == b'\n') {
            r.consume(i + 1);
            break;
        }
        let len = avail.len();
        r.consume(len);
    }
    Ok(Some(CmdLine::TooLong))
}

/// Parses a stdin line into a command (`Err` = the `error` event to print).
#[allow(clippy::result_large_err)]
fn parse_cmd_line(line: &CmdLine) -> Result<NdjsonCmd, EngineEvent> {
    match line {
        CmdLine::Text(bytes) => std::str::from_utf8(bytes)
            .map_err(|_| EngineEvent::Error {
                message: INVALID_COMMAND.to_owned(),
            })
            .and_then(parse_command),
        CmdLine::TooLong => Err(EngineEvent::Error {
            message: INVALID_COMMAND.to_owned(),
        }),
    }
}

/// Prints one NDJSON event line and flushes; `false` if stdout is gone.
fn print_event(ev: &EngineEvent) -> bool {
    let line = event_line(ev);
    let mut out = std::io::stdout().lock();
    out.write_all(line.as_bytes())
        .and_then(|()| out.flush())
        .is_ok()
}

fn error_event(message: &str) -> EngineEvent {
    EngineEvent::Error {
        message: message.to_owned(),
    }
}

/// The key from the first stdin line (`--init-seed-stdin`). Failures print
/// an `error` event and return exit code 1.
fn key_from_init_line() -> Result<SigningSecretKey, ExitCode> {
    let first = read_cmd_line(&mut std::io::stdin().lock());
    let fail = |message: &str| {
        print_event(&error_event(message));
        Err(ExitCode::from(1))
    };
    let line = match first {
        Ok(Some(line)) => line,
        Ok(None) => return fail(FIRST_COMMAND_MUST_BE_INIT),
        Err(e) => {
            eprintln!("pvault: io_error: cannot read stdin: {e}");
            return Err(ExitCode::from(1));
        }
    };
    match parse_cmd_line(&line) {
        Ok(NdjsonCmd::Init { seed_hex }) => match parse_seed_hex(&seed_hex) {
            Ok(seed) => Ok(SigningSecretKey::from_seed(
                SigningAlgorithm::MlDsa87,
                *seed,
            )),
            Err(e) => fail(&e.message),
        },
        _ => fail(FIRST_COMMAND_MUST_BE_INIT),
    }
}

/// Forwards stdin commands to the engine until EOF, then shuts it down.
fn stdin_loop(handle: &crate::approver::engine::EngineHandle) {
    let mut stdin = std::io::stdin().lock();
    loop {
        let line = match read_cmd_line(&mut stdin) {
            Ok(Some(line)) => line,
            Ok(None) | Err(_) => break,
        };
        let cmd = match parse_cmd_line(&line) {
            Ok(NdjsonCmd::Approve { id }) => EngineCmd::Approve(id),
            Ok(NdjsonCmd::Deny { id }) => EngineCmd::Deny(id),
            Ok(NdjsonCmd::Reconnect) => EngineCmd::Reconnect,
            Ok(NdjsonCmd::Init { .. }) => {
                print_event(&error_event(INIT_ALREADY_RECEIVED));
                continue;
            }
            Err(ev) => {
                print_event(&ev);
                continue;
            }
        };
        if handle.send(cmd).is_err() {
            return;
        }
    }
    let _ = handle.send(EngineCmd::Shutdown);
}

/// `pvault approver-client`: runs the approver engine with NDJSON events on
/// stdout and commands on stdin. `paths` is `None` with `--ssh` (dispatched
/// before path resolution).
///
/// Exit codes: `0` on stdin EOF, `1` on a fatal error (bad key, bad `init`),
/// `2` on a usage error (invalid name, SSH target or remote binary).
pub fn run_client(args: &ApproverClientArgs, paths: Option<&PvPaths>) -> ExitCode {
    let usage = |message: &str| {
        eprintln!("pvault: usage: {message}");
        ExitCode::from(2)
    };
    let fatal = |e: &PvError| {
        eprintln!("pvault: {}: {}", e.code.as_str(), e.message);
        ExitCode::from(1)
    };
    if !is_valid_approver_name(&args.name) {
        return usage(&format!(
            "approver name '{}' must match ^[a-z0-9][a-z0-9_-]{{0,63}}$",
            tty::escape_display(&args.name)
        ));
    }
    let transport = match (&args.ssh, paths) {
        (Some(target), _) => {
            let remote_bin = args
                .remote_bin
                .clone()
                .unwrap_or_else(|| DEFAULT_REMOTE_BIN.to_owned());
            if let Err(e) =
                validate_ssh_target(target).and_then(|()| validate_remote_bin(&remote_bin))
            {
                return usage(&e.message);
            }
            Transport::Ssh {
                target: target.clone(),
                remote_bin,
            }
        }
        (None, Some(paths)) => match std::env::current_exe() {
            Ok(exe) => Transport::Local {
                paths: paths.clone(),
                expected_daemon_exe: Some(exe),
            },
            Err(e) => {
                return fatal(&PvError::new(
                    ErrorCode::IoError,
                    format!("cannot locate own executable: {e}"),
                ))
            }
        },
        (None, None) => return usage("approver-client without --ssh needs PVAULT_HOME"),
    };
    let key = match &args.key {
        Some(path) => {
            let opts = KeyLoadOptions::from_env(args.key_password_file.clone(), true);
            match load_approver_key(path, &opts) {
                Ok(key) => key,
                Err(e) => return fatal(&e),
            }
        }
        None => match key_from_init_line() {
            Ok(key) => key,
            Err(code) => return code,
        },
    };
    let cfg = EngineConfig {
        name: args.name.clone(),
        transport,
    };
    let (handle, events) = match spawn_engine(cfg, key) {
        Ok(engine) => engine,
        Err(e) if e.code == ErrorCode::Usage => return usage(&e.message),
        Err(e) => return fatal(&e),
    };
    let stdin_handle = handle.clone();
    if let Err(e) = std::thread::Builder::new()
        .name("pvault-client-stdin".into())
        .spawn(move || stdin_loop(&stdin_handle))
    {
        let _ = handle.send(EngineCmd::Shutdown);
        return fatal(&PvError::new(
            ErrorCode::IoError,
            format!("cannot spawn thread: {e}"),
        ));
    }
    // Ends once the engine stops (after stdin EOF sends `Shutdown`).
    for ev in events {
        if !print_event(&ev) {
            let _ = handle.send(EngineCmd::Shutdown);
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

/// `pvault approver ...` entry point (after path resolution).
pub fn run(paths: &PvPaths, cmd: &ApproverCmd) -> PvResult<()> {
    match cmd {
        ApproverCmd::Keygen(args) => run_keygen(args),
        ApproverCmd::Add(args) => run_add(paths, args),
        ApproverCmd::List => run_list(paths),
        ApproverCmd::Rm(args) => run_rm(paths, args),
        // Dispatched before path resolution.
        ApproverCmd::PubkeyFromSeed => Err(PvError::new(
            ErrorCode::Usage,
            "pubkey-from-seed not dispatched",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::schema::{parse_global_policy, ApproverEntry, ValidationContext};

    fn ctx() -> ValidationContext {
        ValidationContext {
            user_home: PathBuf::from("/nonexistent-home/u"),
            pvault_home: PathBuf::from("/nonexistent-home/u/.pvault"),
        }
    }

    const BASE: &str = "schema = 1\nversion = 3 # keep\n\n[settings]\nnotify = \"off\"\n";
    const KEY_A: &str = "-----BEGIN PENTIMENTO SIGNING PUBLIC KEY-----\nQUFB\n-----END PENTIMENTO SIGNING PUBLIC KEY-----\n";

    fn table(name_literal: &str, extra: &str) -> String {
        format!("[[approvers]]\nname = {name_literal}\npubkey = \"\"\"\n{KEY_A}\"\"\"\n{extra}")
    }

    #[test]
    fn remove_approver_table_removes_only_target() {
        let text = format!(
            "{BASE}\n{}\n{}\n{}",
            table("\"mac\"", "notify_only = true\n"),
            table("\"phone\"", "tools = [\"gh\"]\n"),
            table("\"tg\"", "")
        );
        let out = remove_approver_table(&text, "phone").unwrap();
        assert_eq!(
            out,
            format!(
                "{BASE}\n{}\n{}",
                table("\"mac\"", "notify_only = true\n"),
                table("\"tg\"", "")
            )
        );
        // The last table goes without leaving a trailing blank line.
        let out = remove_approver_table(&out, "tg").unwrap();
        assert_eq!(
            out,
            format!("{BASE}\n{}", table("\"mac\"", "notify_only = true\n"))
        );
        let out = remove_approver_table(&out, "mac").unwrap();
        assert_eq!(out, BASE);
    }

    #[test]
    fn remove_approver_table_single_quoted_and_multiline_pubkey() {
        // A decoy whose literal multiline pubkey holds `name = "mac"` and an
        // `[[approvers]]` line must survive untouched.
        let decoy =
            "[[approvers]]\nname = \"decoy\"\npubkey = '''\n[[approvers]]\nname = \"mac\"\n'''\n";
        let text = format!("{BASE}\n{decoy}\n{}", table("'mac'", ""));
        let out = remove_approver_table(&text, "mac").unwrap();
        assert_eq!(out, format!("{BASE}\n{decoy}"));
        let t = parse_table(&out).unwrap();
        let arr = t["approvers"].as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["name"].as_str(), Some("decoy"));
        // The decoy itself is removable by its real name.
        assert_eq!(remove_approver_table(&out, "decoy").unwrap(), BASE);
    }

    #[test]
    fn remove_approver_table_keeps_comments_and_other_tables() {
        let text = format!(
            "# header comment\n{BASE}\n# mac is my laptop\n{}\n# --- phone follows ---\n{}\n\
             [[agent_sockets]] # trailing\nname = \"box\"\n",
            table("\"mac\"", ""),
            table("\"phone\"", "")
        );
        let out = remove_approver_table(&text, "mac").unwrap();
        // The comment introducing the next table stays; the comment above the
        // removed header stays too (it precedes the block).
        assert_eq!(
            out,
            format!(
                "# header comment\n{BASE}\n# mac is my laptop\n# --- phone follows ---\n{}\n\
                 [[agent_sockets]] # trailing\nname = \"box\"\n",
                table("\"phone\"", "")
            )
        );
        let out = remove_approver_table(&out, "phone").unwrap();
        assert!(out.contains("[[agent_sockets]] # trailing\nname = \"box\"\n"));
        assert!(out.contains("# header comment\n"));
        assert!(!out.contains("[[approvers]]"));
    }

    #[test]
    fn remove_approver_table_not_found_is_invalid_request() {
        let text = format!("{BASE}\n{}", table("\"mac\"", ""));
        let err = remove_approver_table(&text, "phone").unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidRequest);
        assert_eq!(err.message, "approver 'phone' not found");
        assert_eq!(
            remove_approver_table(BASE, "mac").unwrap_err().code,
            ErrorCode::InvalidRequest
        );
    }

    #[test]
    fn remove_approver_table_duplicate_is_policy_invalid() {
        let text = format!("{BASE}\n{}\n{}", table("\"mac\"", ""), table("'mac'", ""));
        assert_eq!(
            remove_approver_table(&text, "mac").unwrap_err().code,
            ErrorCode::PolicyInvalid
        );
    }

    #[test]
    fn remove_approver_table_inline_table_is_policy_invalid() {
        let text = "schema = 1\nversion = 3\napprovers = [{ name = \"mac\", pubkey = \"x\" }]\n\n[settings]\nnotify = \"off\"\n";
        assert_eq!(
            remove_approver_table(text, "mac").unwrap_err().code,
            ErrorCode::PolicyInvalid
        );
        // Unparseable input is policy_invalid as well.
        assert_eq!(
            remove_approver_table("[[approvers]\n", "mac")
                .unwrap_err()
                .code,
            ErrorCode::PolicyInvalid
        );
    }

    #[test]
    fn approver_table_text_parses() {
        let sk = SigningSecretKey::from_seed(SigningAlgorithm::MlDsa87, [0x11; 32]);
        let armored = encode_signing_public_key_armored(&sk.public_key());
        let tool = "[tools.gh]\nexec = \"/opt/tools/bin/gh\"\nsha256 = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n\n[tools.gh.args]\nallow_prefixes = [[\"pr\", \"list\"]]\n";
        let plain = approver_table_text("mac", &armored, false, &[]);
        assert!(!plain.contains("notify_only"), "{plain}");
        assert!(!plain.contains("tools"), "{plain}");
        let sk2 = SigningSecretKey::from_seed(SigningAlgorithm::MlDsa87, [0x22; 32]);
        let armored2 = encode_signing_public_key_armored(&sk2.public_key());
        let scoped = approver_table_text("phone", &armored2, true, &["gh".to_owned()]);
        assert!(
            scoped.ends_with("notify_only = true\ntools = [\"gh\"]\n"),
            "{scoped}"
        );
        let text = format!("{BASE}\n{tool}\n{plain}\n{scoped}");
        let policy = parse_global_policy(text.as_bytes(), &ctx())
            .unwrap_or_else(|e| panic!("{e:?}\n{text}"));
        assert_eq!(
            policy.approvers,
            vec![
                ApproverEntry {
                    name: "mac".into(),
                    pubkey: armored.clone(),
                    notify_only: false,
                    tools: vec![],
                },
                ApproverEntry {
                    name: "phone".into(),
                    pubkey: armored2,
                    notify_only: true,
                    tools: vec!["gh".into()],
                },
            ]
        );
        // The rendered table removes cleanly again.
        let out = remove_approver_table(&text, "phone").unwrap();
        assert_eq!(out, format!("{BASE}\n{tool}\n{plain}"));
    }

    fn frames(items: &[(FrameType, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (ty, body) in items {
            write_frame(&mut out, *ty, body).unwrap();
        }
        out
    }

    #[test]
    fn relay_frames_control_only_rejects_root_key() {
        let input = frames(&[(FrameType::RootKey, &[7u8; 32])]);
        let mut out = Vec::new();
        let code = relay_frames(
            &mut std::io::Cursor::new(input),
            &mut out,
            "stdin",
            CONTROL_ONLY,
        );
        assert_eq!(code, 1);
        assert!(out.is_empty());
    }

    #[test]
    fn relay_frames_ctl_list_forwards_root_key_with_type() {
        let items: [(FrameType, &[u8]); 2] = [
            (FrameType::Control, br#"{"type":"ctl_auth_init"}"#),
            (FrameType::RootKey, &[9u8; 32]),
        ];
        let input = frames(&items);
        let mut out = Vec::new();
        let code = relay_frames(
            &mut std::io::Cursor::new(input.clone()),
            &mut out,
            "stdin",
            &[FrameType::Control, FrameType::RootKey],
        );
        assert_eq!(code, 0);
        assert_eq!(out, input);
        let mut r = std::io::Cursor::new(out);
        for (ty, body) in items {
            let f = read_frame_blocking(&mut r).unwrap().unwrap();
            assert_eq!(f.ty, ty);
            assert_eq!(f.body.as_slice(), body);
        }
        assert!(read_frame_blocking(&mut r).unwrap().is_none());
    }

    #[test]
    fn relay_frames_ctl_list_rejects_secret_policy_stdin() {
        for ty in [
            FrameType::SecretIn,
            FrameType::PolicyBytes,
            FrameType::Stdin,
        ] {
            let input = frames(&[(ty, b"never forwarded")]);
            let mut out = Vec::new();
            let code = relay_frames(
                &mut std::io::Cursor::new(input),
                &mut out,
                "stdin",
                &[FrameType::Control, FrameType::RootKey],
            );
            assert_eq!(code, 1, "{ty:?}");
            assert!(out.is_empty(), "{ty:?}");
        }
    }
}
