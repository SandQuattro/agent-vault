//! `pvault watch`: a full-duplex approval console.
//!
//! One authenticated admin connection carries `subscribe`: the daemon streams
//! approval / exec events on it and accepts inline `approve{id}` /
//! `deny{id}`. A reader thread forwards daemon frames (with no idle timeout:
//! a watcher may sit silent indefinitely) and a `/dev/tty` thread reads one
//! answer per prompt; the main thread owns all state and every write to the
//! socket. Pending approvals are prompted one at a time.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::io::Write as _;
use std::os::unix::net::UnixStream;
use std::sync::mpsc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::ipc::frame::{parse_control, write_control, FrameReader, FrameType, IdlePolicy};
use crate::ipc::proto::{
    client_id, ApprovalOutcome, ApprovalView, ClientMsg, DaemonMsg, Role, PROTO_VERSION,
};
use crate::paths::PvPaths;
use crate::shim::{self, PeerTrust, STALE_BINARY_MESSAGE};
use crate::vault::format::{client_mac, derive_keys, derive_root, macs_equal, server_mac, KdfId};
use crate::{hex_decode, hex_lower, random_array, tty, ErrorCode, PvError, PvResult};

/// The per-approval prompt shown on `/dev/tty`.
const PROMPT: &str = "[a]pprove / [d]eny / [s]kip: ";

/// Terminal-safe rendering of one (daemon-escaped) field.
///
/// The daemon already runs every view string through
/// [`tty::escape_display`]; escaping again would double each `\`. A string
/// in which `escape_display` would only change backslashes is therefore
/// shown as is; anything else (a raw control, bidi or invisible character
/// that slipped through) is escaped in full — defence in depth.
fn safe(s: &str) -> String {
    let mut buf = [0u8; 4];
    let clean = s.chars().all(|c| {
        let one: &str = c.encode_utf8(&mut buf);
        c == '\\' || tty::escape_display(one) == one
    });
    if clean {
        s.to_owned()
    } else {
        tty::escape_display(s)
    }
}

/// Multi-line, terminal-safe description of a pending approval. Every string
/// field goes through [`tty::escape_display`] unless it is already escaped
/// (see [`safe`]). Secret *names* only, never values.
pub fn format_approval(view: &ApprovalView) -> String {
    let e = safe;
    let mut out = String::new();
    let _ = writeln!(out, "approval {}", e(&view.id));
    let _ = writeln!(out, "  tool: {}", e(&view.tool));
    let _ = writeln!(out, "  exec: {}", e(&view.exec));
    for (i, arg) in view.argv.iter().enumerate() {
        let _ = writeln!(out, "  argv[{i}]: {}", e(arg));
    }
    for r in &view.env_secrets {
        let _ = writeln!(out, "  env: {}=secret:{}", e(&r.var), e(&r.secret));
    }
    let _ = writeln!(out, "  cwd: {}", e(&view.cwd));
    let _ = writeln!(out, "  workspace: {}", e(&view.workspace));
    let _ = writeln!(out, "  socket: {}", e(&view.socket));
    let mut peer = format!("uid={}", view.peer.uid);
    if let Some(pid) = view.peer.pid {
        let _ = write!(peer, " pid={pid}");
    }
    if let Some(exe) = &view.peer.exe {
        let _ = write!(peer, " exe={}", e(exe));
    }
    let _ = writeln!(out, "  peer: {peer}");
    let _ = writeln!(out, "  matched_rule: {}", e(&view.matched_rule));
    for d in &view.config_digests {
        let digest = match &d.digest {
            Some(hex) => e(&hex.chars().take(16).collect::<String>()),
            None => "absent".to_owned(),
        };
        let changed = if d.changed_since_last_approval {
            " CHANGED"
        } else {
            ""
        };
        let _ = writeln!(out, "  config: {} {digest}{changed}", e(&d.path));
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let _ = writeln!(
        out,
        "  deadline: {} (in {}s)",
        view.deadline_unix,
        view.deadline_unix.saturating_sub(now)
    );
    out
}

fn outcome_str(o: ApprovalOutcome) -> &'static str {
    match o {
        ApprovalOutcome::Approved => "approved",
        ApprovalOutcome::Denied => "denied",
        ApprovalOutcome::Timeout => "timeout",
        ApprovalOutcome::Cancelled => "cancelled",
    }
}

/// The `approval <id>: <outcome>` line, with ` (by <resolved_by>)` when the
/// daemon attributed the decision. Every dynamic part is escaped.
pub(crate) fn resolved_line(
    id: &str,
    outcome: ApprovalOutcome,
    resolved_by: Option<&str>,
) -> String {
    match resolved_by {
        Some(by) => format!(
            "approval {}: {} (by {})\n",
            safe(id),
            safe(outcome_str(outcome)),
            safe(by)
        ),
        None => format!("approval {}: {}\n", safe(id), safe(outcome_str(outcome))),
    }
}

fn print(text: &str) -> PvResult<()> {
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes())?;
    out.flush()?;
    Ok(())
}

fn untrusted(message: &str) -> PvError {
    PvError::new(ErrorCode::AdminSocketUntrusted, message)
}

fn unexpected(msg: &DaemonMsg) -> PvError {
    match msg {
        DaemonMsg::Error { code, message } => PvError::new(*code, message.clone()),
        DaemonMsg::RateLimited { retry_after_secs } => PvError::new(
            ErrorCode::RateLimited,
            format!("too many failed authentication attempts; retry in {retry_after_secs}s"),
        ),
        _ => PvError::new(ErrorCode::ProtocolError, "unexpected daemon reply"),
    }
}

/// The watch connection's halves: the writer (main thread) and the reader.
struct WatchConn {
    stream: UnixStream,
    reader: FrameReader,
}

impl WatchConn {
    /// Sends `msg` and reads one control reply (handshake phase only).
    fn call(&mut self, msg: &ClientMsg) -> PvResult<DaemonMsg> {
        write_control(&mut self.stream, msg)?;
        let frame = self
            .reader
            .read_frame(IdlePolicy::Deadline)?
            .ok_or_else(|| {
                PvError::new(ErrorCode::DaemonUnreachable, "daemon closed the connection")
            })?;
        parse_control::<DaemonMsg>(&frame)
    }
}

/// Connects to `admin.sock`, verifies the peer before writing anything,
/// then `hello`, mutual challenge-response authentication and `subscribe`.
/// Returns the connection and the initial snapshot.
///
/// [`shim::AdminClient`] reads with a first-byte deadline and cannot be split
/// into reader / writer halves, so the watch stream is opened here with the
/// same public building blocks.
fn connect_subscribed(paths: &PvPaths, password: &str) -> PvResult<(WatchConn, Vec<ApprovalView>)> {
    let sock = paths.admin_sock();
    let stream = UnixStream::connect(&sock).map_err(|e| {
        PvError::new(
            ErrorCode::DaemonUnreachable,
            format!("cannot connect to {}: {e}", sock.display()),
        )
    })?;
    let exe = std::env::current_exe()?;
    if shim::verify_admin_peer(&stream, paths, &exe)? != PeerTrust::Trusted {
        return Err(PvError::new(
            ErrorCode::DaemonStaleBinary,
            STALE_BINARY_MESSAGE,
        ));
    }
    let reader = FrameReader::new(stream.try_clone()?);
    let mut c = WatchConn { stream, reader };

    match c.call(&ClientMsg::Hello {
        proto: PROTO_VERSION,
        role: Role::Admin,
        client: client_id(),
    })? {
        DaemonMsg::HelloOk {
            proto: PROTO_VERSION,
        } => {}
        other => return Err(unexpected(&other)),
    }

    let (nonce_s, salt, kdf_id) = match c.call(&ClientMsg::AuthInit)? {
        DaemonMsg::AuthChallenge { locked: true, .. } => {
            return Err(PvError::new(
                ErrorCode::VaultLocked,
                "vault is locked; run pvault unlock",
            ))
        }
        DaemonMsg::AuthChallenge {
            nonce_s,
            salt,
            kdf_id,
            locked: false,
        } => (
            hex_decode::<32>(&nonce_s)?,
            hex_decode::<16>(&salt)?,
            kdf_id,
        ),
        other => return Err(unexpected(&other)),
    };
    let root = derive_root(password, &salt, KdfId::from_byte(kdf_id)?)?;
    let keys = derive_keys(&root);
    drop(root);
    let nonce_c: [u8; 32] = random_array()?;
    let mac = client_mac(&keys.k_auth, &nonce_s, &nonce_c);
    let expected = server_mac(&keys.k_auth, &nonce_s, &nonce_c);
    drop(keys);
    match c.call(&ClientMsg::AuthResponse {
        nonce_c: hex_lower(&nonce_c),
        client_mac: hex_lower(&mac),
    })? {
        DaemonMsg::AuthOk { server_mac, .. } => {
            let got =
                hex_decode::<32>(&server_mac).map_err(|_| untrusted("malformed server_mac"))?;
            if !macs_equal(&got, &expected) {
                return Err(untrusted("daemon failed mutual authentication"));
            }
        }
        other => return Err(unexpected(&other)),
    }

    match c.call(&ClientMsg::Subscribe)? {
        DaemonMsg::ApprovalsReply { items } => Ok((c, items)),
        other => Err(unexpected(&other)),
    }
}

/// What the main loop waits on.
enum Event {
    Daemon(Box<DaemonMsg>),
    DaemonClosed,
    DaemonFailed(PvError),
    Input(PvResult<String>),
}

/// Forwards daemon frames until EOF or an error.
fn read_daemon(mut reader: FrameReader, tx: &mpsc::Sender<Event>) {
    loop {
        let ev = match reader.read_frame(IdlePolicy::NoIdleTimeout) {
            Ok(None) => Event::DaemonClosed,
            Ok(Some(frame)) if frame.ty != FrameType::Control => Event::DaemonFailed(PvError::new(
                ErrorCode::ProtocolError,
                "unexpected frame on watch stream",
            )),
            Ok(Some(frame)) => match parse_control::<DaemonMsg>(&frame) {
                Ok(msg) => Event::Daemon(Box::new(msg)),
                Err(e) => Event::DaemonFailed(e),
            },
            Err(e) => Event::DaemonFailed(e),
        };
        let last = !matches!(ev, Event::Daemon(_));
        if tx.send(ev).is_err() || last {
            return;
        }
    }
}

/// The approval currently prompted for.
struct Prompted {
    id: String,
    /// Cleared when the daemon reports it resolved (timeout, another client…).
    pending: bool,
}

/// The interactive state machine.
struct Watch {
    stream: UnixStream,
    queue: VecDeque<ApprovalView>,
    current: Option<Prompted>,
    /// `(id, approve)` of the requests awaiting `ok` / `error`, in order.
    inflight: VecDeque<(String, bool)>,
    ask: mpsc::Sender<()>,
}

impl Watch {
    /// Prompts for the next queued approval if none is being prompted.
    fn prompt_next(&mut self) -> PvResult<()> {
        if self.current.is_some() {
            return Ok(());
        }
        let Some(view) = self.queue.pop_front() else {
            return Ok(());
        };
        print(&format!("\n{}", format_approval(&view)))?;
        self.current = Some(Prompted {
            id: view.id,
            pending: true,
        });
        self.ask
            .send(())
            .map_err(|_| PvError::new(ErrorCode::IoError, "terminal reader stopped"))
    }

    /// Handles one daemon message; `Ok(false)` ends the session.
    fn on_daemon(&mut self, msg: DaemonMsg) -> PvResult<bool> {
        let e = safe;
        match msg {
            DaemonMsg::ApprovalRequested { approval } => {
                if self.current.is_some() {
                    print(&format!("(approval {} queued)\n", e(&approval.id)))?;
                }
                self.queue.push_back(approval);
            }
            DaemonMsg::ApprovalResolved {
                id,
                outcome,
                resolved_by,
                ..
            } => {
                self.queue.retain(|v| v.id != id);
                if let Some(cur) = self.current.as_mut().filter(|c| c.id == id) {
                    cur.pending = false;
                }
                print(&resolved_line(&id, outcome, resolved_by.as_deref()))?;
            }
            DaemonMsg::ExecStarted { exec_id, tool } => {
                print(&format!("exec {} started: {}\n", e(&exec_id), e(&tool)))?;
            }
            DaemonMsg::ExecFinished {
                exec_id,
                code,
                signal,
                ..
            } => {
                let how = match (code, signal) {
                    (Some(c), _) => format!("code={c}"),
                    (None, Some(s)) => format!("signal={s}"),
                    (None, None) => "unknown status".to_owned(),
                };
                print(&format!("exec {} finished: {how}\n", e(&exec_id)))?;
            }
            DaemonMsg::VaultLocked => {
                print("vault locked — exiting\n")?;
                return Ok(false);
            }
            DaemonMsg::Ok => {
                if let Some((id, approve)) = self.inflight.pop_front() {
                    let verb = if approve { "approved" } else { "denied" };
                    print(&format!("{verb} {}\n", e(&id)))?;
                }
            }
            DaemonMsg::Error { code, message } => {
                let id = self.inflight.pop_front().map(|(id, _)| id);
                print(&format!(
                    "error{}: {}: {}\n",
                    id.map(|i| format!(" ({})", e(&i))).unwrap_or_default(),
                    code.as_str(),
                    e(&message)
                ))?;
            }
            other => return Err(unexpected(&other)),
        }
        Ok(true)
    }

    /// Handles one answer to the current prompt.
    fn on_input(&mut self, line: &str) -> PvResult<()> {
        let Some(cur) = self.current.take() else {
            return Ok(());
        };
        let e = safe;
        let approve = match line.trim() {
            "a" | "approve" => true,
            "d" | "deny" => false,
            "" | "s" | "skip" => return print(&format!("skipped {}\n", e(&cur.id))),
            _ => {
                print("please answer a, d or s\n")?;
                self.current = Some(cur);
                return self
                    .ask
                    .send(())
                    .map_err(|_| PvError::new(ErrorCode::IoError, "terminal reader stopped"));
            }
        };
        if !cur.pending {
            return print(&format!("approval {} is no longer pending\n", e(&cur.id)));
        }
        let msg = if approve {
            ClientMsg::Approve { id: cur.id.clone() }
        } else {
            ClientMsg::Deny { id: cur.id.clone() }
        };
        write_control(&mut self.stream, &msg)?;
        self.inflight.push_back((cur.id, approve));
        Ok(())
    }
}

/// `pvault watch` entry point: authenticates once with the vault password
/// from `/dev/tty`, then prompts for each pending approval as it arrives.
/// Exits `0` when the vault locks or the daemon closes the stream.
pub fn run(paths: &PvPaths) -> PvResult<()> {
    // Peer check (and stale-binary refusal) before the password prompt.
    drop(shim::connect_trusted(paths)?);
    let password = tty::prompt_hidden("Password: ")?;
    // Fresh connection: a slow prompt must not hit the daemon's idle timeout.
    let (conn, items) = connect_subscribed(paths, &password)?;
    drop(password);
    let WatchConn { stream, reader } = conn;

    if items.is_empty() {
        print("no pending approvals; waiting for requests\n")?;
    }
    let (tx, rx) = mpsc::channel::<Event>();
    let daemon_tx = tx.clone();
    std::thread::Builder::new()
        .name("pvault-watch-daemon".into())
        .spawn(move || read_daemon(reader, &daemon_tx))?;
    // Reads one `/dev/tty` line per request. It may still be blocked in a
    // read when the session ends; process exit reclaims it.
    let (ask, ask_rx) = mpsc::channel::<()>();
    std::thread::Builder::new()
        .name("pvault-watch-tty".into())
        .spawn(move || {
            while ask_rx.recv().is_ok() {
                if tx.send(Event::Input(tty::prompt_line_tty(PROMPT))).is_err() {
                    return;
                }
            }
        })?;

    let mut w = Watch {
        stream,
        queue: items.into(),
        current: None,
        inflight: VecDeque::new(),
        ask,
    };
    loop {
        w.prompt_next()?;
        let Ok(ev) = rx.recv() else {
            return Ok(());
        };
        match ev {
            Event::Daemon(msg) => {
                if !w.on_daemon(*msg)? {
                    return Ok(());
                }
            }
            Event::DaemonClosed => {
                print("daemon closed the connection — exiting\n")?;
                return Ok(());
            }
            Event::DaemonFailed(e) => return Err(e),
            Event::Input(line) => w.on_input(&line?)?,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::proto::{ConfigDigestView, EnvSecretRef, PeerView};

    fn view() -> ApprovalView {
        ApprovalView {
            id: "ABCD1234".into(),
            tool: "fake\x1b]0;t\x07".into(),
            exec: "/opt/tools/fake".into(),
            argv: vec!["dump".into(), "\x1b[2J".into(), "a b".into()],
            env_secrets: vec![EnvSecretRef {
                var: "FAKE_TOKEN".into(),
                secret: "tok".into(),
            }],
            cwd: "/home/u/src/proj".into(),
            workspace: "/home/u/src/proj\u{202e}".into(),
            socket: "host".into(),
            peer: PeerView {
                pid: Some(4242),
                uid: 1000,
                exe: Some("/usr/bin/\x1b[31mshim".into()),
            },
            matched_rule: "approve_all".into(),
            config_digests: vec![
                ConfigDigestView {
                    path: "/home/u/src/proj/wrangler.toml".into(),
                    digest: Some("0123456789abcdef0123456789abcdef".into()),
                    changed_since_last_approval: true,
                },
                ConfigDigestView {
                    path: "/home/u/src/proj/.env".into(),
                    digest: None,
                    changed_since_last_approval: false,
                },
            ],
            created_unix: 1_700_000_000,
            deadline_unix: 1_700_000_005,
        }
    }

    #[test]
    fn format_approval_escapes_and_marks_changed() {
        let text = format_approval(&view());
        assert!(!text.contains('\x1b'), "{text:?}");
        assert!(!text.contains('\x07'), "{text:?}");
        assert!(!text.contains('\u{202e}'), "{text:?}");
        assert!(text.contains("ABCD1234"), "{text}");
        assert!(text.contains("fake\\x1b]0;t\\x07"), "{text}");
        assert!(text.contains("/opt/tools/fake"), "{text}");
        assert!(text.contains("argv[0]: dump"), "{text}");
        assert!(text.contains("argv[1]: \\x1b[2J"), "{text}");
        assert!(text.contains("argv[2]: a b"), "{text}");
        assert!(text.contains("FAKE_TOKEN=secret:tok"), "{text}");
        assert!(text.contains("/home/u/src/proj\\u{202e}"), "{text}");
        assert!(text.contains("socket:"), "{text}");
        assert!(
            text.contains("uid=1000 pid=4242 exe=/usr/bin/\\x1b[31mshim"),
            "{text}"
        );
        assert!(text.contains("approve_all"), "{text}");
        assert!(
            text.contains("/home/u/src/proj/wrangler.toml 0123456789abcdef CHANGED\n"),
            "{text}"
        );
        assert!(!text.contains("0123456789abcdef0"), "{text}");
        assert!(text.contains("/home/u/src/proj/.env absent\n"), "{text}");
        assert!(text.contains("1700000005"), "{text}");

        // Already-escaped (daemon) text is not escaped twice.
        let mut v = view();
        v.argv = vec!["\\x1b[2J".into(), "C:\\dir".into()];
        let text = format_approval(&v);
        assert!(text.contains("argv[0]: \\x1b[2J\n"), "{text}");
        assert!(text.contains("argv[1]: C:\\dir\n"), "{text}");
        assert!(!text.contains("\\\\"), "{text}");

        // Optional peer fields are omitted, not printed as `None`.
        let mut v = view();
        v.peer.pid = None;
        v.peer.exe = None;
        let text = format_approval(&v);
        assert!(text.contains("uid=1000\n"), "{text}");
        assert!(!text.contains("None"), "{text}");
    }

    #[test]
    fn resolved_line_appends_by_when_present() {
        assert_eq!(
            resolved_line("K7Q2M9XD", ApprovalOutcome::Timeout, None),
            "approval K7Q2M9XD: timeout\n"
        );
        assert_eq!(
            resolved_line("K7Q2M9XD", ApprovalOutcome::Approved, Some("admin")),
            "approval K7Q2M9XD: approved (by admin)\n"
        );
        assert_eq!(
            resolved_line(
                "K7Q2M9XD",
                ApprovalOutcome::Denied,
                Some("approver:macbook")
            ),
            "approval K7Q2M9XD: denied (by approver:macbook)\n"
        );
        // Dynamic parts are escaped.
        let line = resolved_line(
            "ID\x1b[2J",
            ApprovalOutcome::Approved,
            Some("approver:\x1b]0;x\x07\u{202e}"),
        );
        assert!(!line.contains('\x1b'), "{line:?}");
        assert!(!line.contains('\x07'), "{line:?}");
        assert!(!line.contains('\u{202e}'), "{line:?}");
        assert!(line.starts_with("approval ID\\x1b[2J: approved (by approver:"));
        assert!(line.ends_with(")\n"), "{line:?}");
    }

    #[test]
    fn without_daemon_is_unreachable() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = PvPaths::new(tmp.path().join("pv"), tmp.path().to_path_buf());
        let err = run(&paths).unwrap_err();
        assert_eq!(err.code, crate::ErrorCode::DaemonUnreachable);
    }
}
