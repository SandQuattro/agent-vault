//! Reusable approver client engine shared by `pvault approver-client` and
//! `pvault-tg`.
//!
//! One engine thread owns the connection to `approver.sock` (directly or
//! through `ssh … pvault approver-stdio`) and runs the spec state machine:
//!
//! ```text
//! CONNECTING ─hello_ok─► PROBE(status) ─locked─► LOCKED(status every 5 s)
//!                           │ unlocked              │ unlocked / EOF → BACKOFF(transient)
//!                           ▼                       ▼
//!                      AUTHENTICATING ──auth_ok──► READY(subscribed, heartbeat 30 s)
//! ```
//!
//! Failures go to `BACKOFF(transient | auth_failed | rate_limited)`; a vault
//! lock while `READY` reconnects immediately. Callers talk to it with
//! [`EngineCmd`] and receive [`EngineEvent`]s.

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::Shutdown;
use std::ops::RangeInclusive;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pentimento_core::SigningSecretKey;

pub use crate::approver::ndjson::EngineEvent;
use crate::approver::ndjson::{ApproverInfo, EngineState, ResultCmd};
use crate::approver::wire::{
    approval_view_digest, auth_message, decision_message, encode_signature_b64,
    is_valid_approver_name, is_view_truncated, APPROVAL_DECISION_CTX, APPROVER_AUTH_CTX, NONCE_LEN,
};
use crate::ipc::frame::{parse_control, read_frame_blocking, write_control};
use crate::ipc::proto::{client_id, ApprovalView, ClientMsg, DaemonMsg, Role, PROTO_VERSION};
use crate::paths::PvPaths;
use crate::shim::{self, PeerTrust};
use crate::{hex_decode, hex_lower, random_array, ErrorCode, PvError, PvResult};

/// Transient backoff (EOF, I/O error, `daemon_unreachable`, …): 1 s, 2 s, 5 s, then 5 s.
pub const TRANSIENT_BACKOFF_SECS: [u64; 3] = [1, 2, 5];
/// `auth_failed` backoff: 30 s, 60 s, 300 s, then 300 s; reset after a successful auth.
pub const AUTH_FAILED_BACKOFF_SECS: [u64; 3] = [30, 60, 300];
/// `rate_limited`: wait `retry_after_secs`, clamped to this range.
pub const RATE_LIMITED_CLAMP: RangeInclusive<u64> = 1..=900;
/// `status` poll interval while the vault is locked.
pub const LOCKED_POLL_SECS: u64 = 5;
/// Heartbeat `status` interval while `ready`.
pub const HEARTBEAT_INTERVAL_SECS: u64 = 30;
/// A heartbeat without a reply for this long drops the transport.
pub const HEARTBEAT_TIMEOUT_SECS: u64 = 10;
/// Reply deadline during `connecting`, `probe` and authentication.
pub const HANDSHAKE_TIMEOUT_SECS: u64 = 30;
/// Uniform ± jitter applied to every backoff.
pub const JITTER_FRACTION: f64 = 0.2;

/// `message` of a `not_ready` refusal.
pub(crate) const NOT_READY_MESSAGE: &str = "not connected to the daemon";
const LOST_MESSAGE: &str = "connection lost before reply";
const LOCKED_MESSAGE: &str = "vault locked before reply";
const NOTIFY_ONLY_MESSAGE: &str = "approver is notify-only";
const TRUNCATED_MESSAGE: &str = "approval details truncated";
const HEARTBEAT_TIMEOUT_REASON: &str = "heartbeat timeout";
const HANDSHAKE_TIMEOUT_REASON: &str = "handshake timeout";
const PROTOCOL_ERROR_REASON: &str = "protocol_error";
const RATE_LIMITED_REASON: &str = "rate_limited";

/// How the engine reaches `approver.sock`.
#[derive(Debug, Clone)]
pub enum Transport {
    /// The local `approver.sock`, verified with `shim::verify_daemon_peer`.
    Local {
        paths: PvPaths,
        expected_daemon_exe: Option<PathBuf>,
    },
    /// `ssh <target> <remote_bin> approver-stdio`.
    Ssh { target: String, remote_bin: String },
}

/// Engine configuration: the approver name and the transport.
#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub name: String,
    pub transport: Transport,
}

/// Commands accepted by a running engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineCmd {
    Approve(String),
    Deny(String),
    /// Drop the transport and reconnect now (resets transient backoff only).
    Reconnect,
    Shutdown,
}

/// Sends [`EngineCmd`]s to the engine thread. The engine stops on
/// [`EngineCmd::Shutdown`] or once every handle is dropped.
#[derive(Debug, Clone)]
pub struct EngineHandle {
    tx: Sender<EngineCmd>,
}

impl EngineHandle {
    /// Queues `cmd`; fails once the engine has stopped.
    pub fn send(&self, cmd: EngineCmd) -> PvResult<()> {
        self.tx
            .send(cmd)
            .map_err(|_| PvError::new(ErrorCode::IoError, "approver engine has stopped"))
    }
}

/// One framed connection to the daemon (test seam).
pub(crate) trait EngineConn: Send {
    fn send(&mut self, msg: &ClientMsg) -> PvResult<()>;
    /// `Ok(None)` on timeout; `Err` on EOF or an I/O / framing failure.
    fn recv(&mut self, timeout: Duration) -> PvResult<Option<DaemonMsg>>;
    fn close(&mut self);
    /// Last sanitized stderr line of the transport (SSH only).
    fn last_stderr_line(&self) -> Option<String>;
}

/// Opens [`EngineConn`]s (test seam).
pub(crate) trait Connector: Send {
    fn connect(&mut self) -> PvResult<Box<dyn EngineConn>>;
}

/// Length of one engine "second": every wait is a multiple of it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct EngineTiming {
    pub second: Duration,
}

impl EngineTiming {
    pub(crate) fn production() -> Self {
        Self {
            second: Duration::from_secs(1),
        }
    }

    fn secs(&self, n: u64) -> Duration {
        self.second
            .saturating_mul(u32::try_from(n).unwrap_or(u32::MAX))
    }

    /// Command / message polling granularity.
    fn tick(&self) -> Duration {
        (self.second / 20).max(Duration::from_micros(200))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BackoffKind {
    Transient,
    AuthFailed,
    RateLimited,
}

/// Nominal backoff in seconds for the `attempt`-th (0-based) consecutive failure.
pub(crate) fn backoff_base_secs(
    kind: BackoffKind,
    attempt: u32,
    retry_after_secs: Option<u64>,
) -> u64 {
    let step = |table: &[u64; 3]| {
        usize::try_from(attempt)
            .ok()
            .and_then(|a| table.get(a))
            .copied()
            .unwrap_or(table[2])
    };
    match kind {
        BackoffKind::Transient => step(&TRANSIENT_BACKOFF_SECS),
        BackoffKind::AuthFailed => step(&AUTH_FAILED_BACKOFF_SECS),
        BackoffKind::RateLimited => retry_after_secs
            .unwrap_or(*RATE_LIMITED_CLAMP.start())
            .clamp(*RATE_LIMITED_CLAMP.start(), *RATE_LIMITED_CLAMP.end()),
    }
}

/// `base × (1 − 0.2 + 0.4·unit)` for `unit ∈ [0, 1)` (clamped into that range).
pub(crate) fn jittered(base: Duration, unit: f64) -> Duration {
    // Below 1.0 by enough that `0.4 * unit` never rounds up to 0.4.
    const MAX_UNIT: f64 = 1.0 - 1e-9;
    let unit = if unit.is_finite() {
        unit.clamp(0.0, MAX_UNIT)
    } else {
        0.5
    };
    base.mul_f64(1.0 - JITTER_FRACTION + 2.0 * JITTER_FRACTION * unit)
}

/// A uniform value in `[0, 1)` from the OS RNG (`0.5` if it fails).
pub(crate) fn random_unit() -> f64 {
    match random_array::<8>() {
        // 53 random mantissa bits.
        Ok(b) => (u64::from_le_bytes(b) >> 11) as f64 / (1u64 << 53) as f64,
        Err(_) => 0.5,
    }
}

/// Spawns the engine thread over `connector`.
pub(crate) fn spawn_engine_with(
    connector: Box<dyn Connector>,
    name: String,
    key: SigningSecretKey,
    timing: EngineTiming,
) -> PvResult<(EngineHandle, Receiver<EngineEvent>)> {
    let (cmd_tx, cmd_rx) = mpsc::channel();
    let (ev_tx, ev_rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("pvault-approver-engine".into())
        .spawn(move || run_engine(connector, name, key, cmd_rx, ev_tx, timing))
        .map_err(|e| PvError::new(ErrorCode::IoError, format!("cannot spawn engine: {e}")))?;
    Ok((EngineHandle { tx: cmd_tx }, ev_rx))
}

/// Runs the engine on the current thread until shutdown.
pub(crate) fn run_engine(
    connector: Box<dyn Connector>,
    name: String,
    key: SigningSecretKey,
    cmds: Receiver<EngineCmd>,
    events: Sender<EngineEvent>,
    timing: EngineTiming,
) {
    Engine {
        connector,
        name,
        key,
        cmds,
        events,
        timing,
        stopped: false,
        transient_attempt: 0,
        auth_attempt: 0,
        ttl: None,
        session: None,
        pending: HashMap::new(),
        outstanding: VecDeque::new(),
    }
    .run();
}

/// What to do after a connection attempt ends.
enum Next {
    Shutdown,
    /// Reconnect at once (vault lock while ready, `Reconnect`).
    Immediate,
    Backoff {
        kind: BackoffKind,
        retry_after_secs: Option<u64>,
        reason: String,
    },
}

fn transient(reason: impl Into<String>) -> Next {
    Next::Backoff {
        kind: BackoffKind::Transient,
        retry_after_secs: None,
        reason: reason.into(),
    }
}

/// Result of waiting for a daemon message (short-lived, never stored).
#[allow(clippy::large_enum_variant)]
enum Wait {
    Msg(DaemonMsg),
    Timeout,
    Lost(PvError),
    Exit(Next),
}

enum Auth {
    Ok(ApproverInfo),
    Locked,
    Exit(Next),
}

/// A request whose reply is still due, in send order.
enum Outstanding {
    Resolve { cmd: ResultCmd, id: String },
    Status,
}

struct Session {
    info: ApproverInfo,
    nonce_s: [u8; NONCE_LEN],
    nonce_c: [u8; NONCE_LEN],
}

struct Engine {
    connector: Box<dyn Connector>,
    name: String,
    key: SigningSecretKey,
    cmds: Receiver<EngineCmd>,
    events: Sender<EngineEvent>,
    timing: EngineTiming,
    /// The event receiver is gone.
    stopped: bool,
    transient_attempt: u32,
    auth_attempt: u32,
    /// `ttl_remaining_secs` of the last pre-auth `status_reply`.
    ttl: Option<u64>,
    session: Option<Session>,
    pending: HashMap<String, ApprovalView>,
    outstanding: VecDeque<Outstanding>,
}

/// `disconnected.reason` for a lost transport: the SSH stdout-garbage
/// message, else the transport's last stderr line (SSH) when there is one,
/// else the error code.
fn lost_reason(conn: &dyn EngineConn, e: &PvError) -> String {
    if e.message == SSH_STDOUT_GARBAGE {
        return e.message.clone();
    }
    conn.last_stderr_line()
        .unwrap_or_else(|| e.code.as_str().to_owned())
}

// ---------------------------------------------------------------------------
// Transports.
// ---------------------------------------------------------------------------

/// `disconnected.reason` when the first frame read from `ssh` is malformed.
pub const SSH_STDOUT_GARBAGE: &str = "unexpected bytes on ssh stdout (check remote shell rc files)";
/// Upper bound (bytes) of the kept `ssh` stderr line.
pub(crate) const MAX_STDERR_LINE: usize = 512;
/// How long a finished `ssh` stdout waits for its stderr drainer.
const STDERR_SETTLE: Duration = Duration::from_secs(1);

/// Starts the engine for `cfg` with production timing.
///
/// An invalid approver name, SSH target or remote binary is
/// [`ErrorCode::Usage`].
pub fn spawn_engine(
    cfg: EngineConfig,
    key: SigningSecretKey,
) -> PvResult<(EngineHandle, Receiver<EngineEvent>)> {
    if !is_valid_approver_name(&cfg.name) {
        return Err(PvError::new(
            ErrorCode::Usage,
            "approver name must match ^[a-z0-9][a-z0-9_-]{0,63}$",
        ));
    }
    let connector: Box<dyn Connector> = match cfg.transport {
        Transport::Local {
            paths,
            expected_daemon_exe,
        } => Box::new(LocalConnector::new(paths, expected_daemon_exe)),
        Transport::Ssh { target, remote_bin } => {
            validate_ssh_target(&target)?;
            validate_remote_bin(&remote_bin)?;
            Box::new(SshConnector { target, remote_bin })
        }
    };
    spawn_engine_with(connector, cfg.name, key, EngineTiming::production())
}

/// `ssh` arguments for `ssh … -- <target> <remote_bin> <subcommand>`
/// (`approver-stdio` or `policy-stdio`).
pub(crate) fn ssh_args(target: &str, remote_bin: &str, subcommand: &str) -> Vec<String> {
    ssh_args_extra(target, remote_bin, &[subcommand])
}

/// `ssh` arguments for `ssh … -- <target> <remote_bin> <remote_args…>`
/// (for example `ctl-stdio --control-only`).
pub(crate) fn ssh_args_extra(target: &str, remote_bin: &str, remote_args: &[&str]) -> Vec<String> {
    [
        "-T",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=15",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=2",
        "--",
        target,
        remote_bin,
    ]
    .into_iter()
    .chain(remote_args.iter().copied())
    .map(str::to_owned)
    .collect()
}

fn usage(msg: impl Into<String>) -> PvError {
    PvError::new(ErrorCode::Usage, msg)
}

/// SSH target: non-empty, no leading `-`, no whitespace or control characters.
pub(crate) fn validate_ssh_target(s: &str) -> PvResult<()> {
    if s.is_empty() {
        return Err(usage("--ssh target must not be empty"));
    }
    if s.starts_with('-') {
        return Err(usage("--ssh target must not start with '-'"));
    }
    if s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(usage(
            "--ssh target must not contain whitespace or control characters",
        ));
    }
    Ok(())
}

/// Remote binary: `^[A-Za-z0-9_./~+-]+$` (the remote shell interprets it).
pub(crate) fn validate_remote_bin(s: &str) -> PvResult<()> {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_./~+-".contains(&b))
    {
        Ok(())
    } else {
        Err(usage("--remote-bin must match ^[A-Za-z0-9_./~+-]+$"))
    }
}

/// One stderr line for display: lossy UTF-8, control characters removed,
/// trimmed, at most [`MAX_STDERR_LINE`] bytes; `None` when empty.
pub(crate) fn sanitize_stderr_line(raw: &[u8]) -> Option<String> {
    let text: String = String::from_utf8_lossy(raw)
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let text = text.trim();
    let mut end = text.len().min(MAX_STDERR_LINE);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let text = text[..end].trim_end();
    (!text.is_empty()).then(|| text.to_owned())
}

/// Reads `r` to EOF, keeping the last non-empty sanitized line in `last`.
/// Memory stays bounded however long a line is.
pub(crate) fn drain_stderr<R: Read>(r: R, last: &Mutex<Option<String>>) {
    drain_stderr_sticky(r, last, |_| false);
}

/// [`drain_stderr`], except that once the stored line satisfies `sticky`,
/// later lines no longer overwrite it (a relay diagnostic beats trailing
/// clap or SSH lines).
pub(crate) fn drain_stderr_sticky<R: Read>(
    mut r: R,
    last: &Mutex<Option<String>>,
    sticky: fn(&str) -> bool,
) {
    // Raw bytes kept per line: enough for MAX_STDERR_LINE visible bytes
    // after control characters are stripped, still bounded.
    const RAW_CAP: usize = 4 * MAX_STDERR_LINE;
    let mut line = Vec::with_capacity(RAW_CAP);
    let mut buf = [0u8; 4096];
    let finish = |line: &mut Vec<u8>| {
        if let Some(text) = sanitize_stderr_line(line) {
            if let Ok(mut g) = last.lock() {
                if !g.as_deref().is_some_and(sticky) {
                    *g = Some(text);
                }
            }
        }
        line.clear();
    };
    loop {
        let n = match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        for &b in &buf[..n] {
            if b == b'\n' {
                finish(&mut line);
            } else if line.len() < RAW_CAP {
                line.push(b);
            }
        }
    }
    finish(&mut line);
}

/// Daemon messages read by a transport's reader thread.
type Inbound = Receiver<PvResult<DaemonMsg>>;

/// Reads frames from `r` into `tx` until EOF or an error (both final);
/// `before_final` runs just before the final error is sent.
fn read_frames<R: Read>(
    mut r: R,
    tx: &Sender<PvResult<DaemonMsg>>,
    ssh: bool,
    before_final: impl FnOnce(),
) {
    let mut first = true;
    loop {
        let item = match read_frame_blocking(&mut r) {
            Ok(Some(frame)) => parse_control::<DaemonMsg>(&frame),
            Ok(None) => Err(PvError::new(
                ErrorCode::DaemonUnreachable,
                "connection closed",
            )),
            Err(e) if ssh && first && e.code == ErrorCode::ProtocolViolation => Err(PvError::new(
                ErrorCode::ProtocolViolation,
                SSH_STDOUT_GARBAGE,
            )),
            Err(e) => Err(e),
        };
        first = false;
        if item.is_err() {
            before_final();
            let _ = tx.send(item);
            return;
        }
        if tx.send(item).is_err() {
            return;
        }
    }
}

enum Closer {
    Socket(UnixStream),
    Child(Child),
}

/// A connection whose inbound frames arrive from a reader thread.
struct ChannelConn {
    writer: Box<dyn Write + Send>,
    inbound: Inbound,
    /// Sticky terminal error.
    failed: Option<PvError>,
    closer: Option<Closer>,
    stderr: Option<Arc<Mutex<Option<String>>>>,
}

impl EngineConn for ChannelConn {
    fn send(&mut self, msg: &ClientMsg) -> PvResult<()> {
        write_control(&mut self.writer, msg)
    }

    fn recv(&mut self, timeout: Duration) -> PvResult<Option<DaemonMsg>> {
        if let Some(e) = &self.failed {
            return Err(e.clone());
        }
        match self.inbound.recv_timeout(timeout) {
            Ok(Ok(msg)) => Ok(Some(msg)),
            Ok(Err(e)) => {
                self.failed = Some(e.clone());
                Err(e)
            }
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => {
                let e = PvError::new(ErrorCode::DaemonUnreachable, "connection closed");
                self.failed = Some(e.clone());
                Err(e)
            }
        }
    }

    fn close(&mut self) {
        match self.closer.take() {
            Some(Closer::Socket(s)) => {
                let _ = s.shutdown(Shutdown::Both);
            }
            Some(Closer::Child(mut child)) => {
                let _ = child.kill();
                let _ = child.wait();
            }
            None => {}
        }
    }

    fn last_stderr_line(&self) -> Option<String> {
        self.stderr
            .as_ref()
            .and_then(|s| s.lock().ok().and_then(|g| g.clone()))
    }
}

impl Drop for ChannelConn {
    fn drop(&mut self) {
        self.close();
    }
}

fn spawn_named(name: &str, f: impl FnOnce() + Send + 'static) -> PvResult<()> {
    std::thread::Builder::new()
        .name(name.to_owned())
        .spawn(f)
        .map(drop)
        .map_err(|e| PvError::new(ErrorCode::IoError, format!("cannot spawn thread: {e}")))
}

/// `approver.sock` on this host.
pub(crate) struct LocalConnector {
    paths: PvPaths,
    expected_exe: Option<PathBuf>,
    warned_stale: bool,
}

impl LocalConnector {
    pub(crate) fn new(paths: PvPaths, expected_exe: Option<PathBuf>) -> Self {
        Self {
            paths,
            expected_exe,
            warned_stale: false,
        }
    }
}

impl Connector for LocalConnector {
    fn connect(&mut self) -> PvResult<Box<dyn EngineConn>> {
        let sock = self.paths.approver_sock();
        let stream = UnixStream::connect(&sock).map_err(|e| {
            PvError::new(
                ErrorCode::DaemonUnreachable,
                format!("cannot connect to {}: {e}", sock.display()),
            )
        })?;
        match shim::verify_daemon_peer(&stream, &self.paths, self.expected_exe.as_deref())? {
            PeerTrust::Trusted => {}
            PeerTrust::StaleBinary => {
                if !self.warned_stale {
                    self.warned_stale = true;
                    eprintln!(
                        "pvault: warning: the running daemon is a different pvault binary; \
                         connecting anyway"
                    );
                }
            }
        }
        let reader = stream.try_clone()?;
        let writer = stream.try_clone()?;
        let (tx, inbound) = mpsc::channel();
        spawn_named("pvault-approver-read", move || {
            read_frames(reader, &tx, false, || {})
        })?;
        Ok(Box::new(ChannelConn {
            writer: Box::new(writer),
            inbound,
            failed: None,
            closer: Some(Closer::Socket(stream)),
            stderr: None,
        }))
    }
}

/// `ssh <target> <remote_bin> approver-stdio`.
struct SshConnector {
    target: String,
    remote_bin: String,
}

pub(crate) fn ssh_program() -> &'static str {
    if Path::new("/usr/bin/ssh").exists() {
        "/usr/bin/ssh"
    } else {
        "ssh"
    }
}

impl Connector for SshConnector {
    fn connect(&mut self) -> PvResult<Box<dyn EngineConn>> {
        let mut child = Command::new(ssh_program())
            .args(ssh_args(&self.target, &self.remote_bin, "approver-stdio"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                PvError::new(ErrorCode::DaemonUnreachable, format!("cannot run ssh: {e}"))
            })?;
        let (Some(stdin), Some(stdout), Some(stderr)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(PvError::new(ErrorCode::IoError, "ssh pipes unavailable"));
        };
        let last = Arc::new(Mutex::new(None));
        let (settled_tx, settled_rx) = mpsc::channel::<()>();
        let drain_last = Arc::clone(&last);
        let (tx, inbound) = mpsc::channel();
        let spawned = spawn_named("pvault-ssh-stderr", move || {
            drain_stderr(stderr, &drain_last);
            drop(settled_tx);
        })
        .and_then(|()| {
            spawn_named("pvault-ssh-read", move || {
                // Let the drainer record ssh's last words first, so they
                // become the `disconnected` reason.
                read_frames(stdout, &tx, true, || {
                    let _ = settled_rx.recv_timeout(STDERR_SETTLE);
                })
            })
        });
        if let Err(e) = spawned {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
        Ok(Box::new(ChannelConn {
            writer: Box::new(stdin),
            inbound,
            failed: None,
            closer: Some(Closer::Child(child)),
            stderr: Some(last),
        }))
    }
}

impl Engine {
    fn run(mut self) {
        loop {
            if !self.emit(EngineEvent::State(EngineState::Connecting)) {
                return;
            }
            match self.cycle() {
                Next::Shutdown => return,
                Next::Immediate => {}
                Next::Backoff {
                    kind,
                    retry_after_secs,
                    reason,
                } => {
                    let attempt = match kind {
                        BackoffKind::Transient => {
                            let a = self.transient_attempt;
                            self.transient_attempt = a.saturating_add(1);
                            a
                        }
                        BackoffKind::AuthFailed => {
                            let a = self.auth_attempt;
                            self.auth_attempt = a.saturating_add(1);
                            a
                        }
                        BackoffKind::RateLimited => 0,
                    };
                    let base = backoff_base_secs(kind, attempt, retry_after_secs);
                    // `retry_in_secs` reports the nominal wait; the actual
                    // sleep carries ±20 % jitter.
                    let state = match kind {
                        BackoffKind::AuthFailed => EngineState::AuthFailed {
                            reason,
                            retry_in_secs: base,
                        },
                        BackoffKind::RateLimited => EngineState::Disconnected {
                            reason: RATE_LIMITED_REASON.to_owned(),
                            retry_in_secs: base,
                        },
                        BackoffKind::Transient => EngineState::Disconnected {
                            reason,
                            retry_in_secs: base,
                        },
                    };
                    if !self.emit(EngineEvent::State(state)) {
                        return;
                    }
                    let wait = jittered(self.timing.secs(base), random_unit());
                    if !self.sleep(wait) {
                        return;
                    }
                }
            }
        }
    }

    fn emit(&mut self, ev: EngineEvent) -> bool {
        if self.events.send(ev).is_err() {
            self.stopped = true;
        }
        !self.stopped
    }

    fn refuse(&mut self, cmd: ResultCmd, id: String, code: &str, message: &str) {
        self.emit(EngineEvent::Result {
            cmd,
            id,
            ok: false,
            code: Some(code.to_owned()),
            message: Some(message.to_owned()),
        });
    }

    /// Answers every in-flight resolve with a synthetic failure.
    fn flush(&mut self, code: ErrorCode, message: &str) {
        while let Some(o) = self.outstanding.pop_front() {
            if let Outstanding::Resolve { cmd, id } = o {
                self.refuse(cmd, id, code.as_str(), message);
            }
        }
    }

    /// Backoff wait that still answers commands. `false` means shut down.
    fn sleep(&mut self, wait: Duration) -> bool {
        let end = Instant::now() + wait;
        loop {
            let now = Instant::now();
            if now >= end {
                return true;
            }
            match self.cmds.recv_timeout(end - now) {
                Ok(EngineCmd::Shutdown) | Err(RecvTimeoutError::Disconnected) => return false,
                Ok(EngineCmd::Reconnect) => {
                    self.transient_attempt = 0;
                    return true;
                }
                Ok(EngineCmd::Approve(id)) => {
                    self.refuse(ResultCmd::Approve, id, "not_ready", NOT_READY_MESSAGE)
                }
                Ok(EngineCmd::Deny(id)) => {
                    self.refuse(ResultCmd::Deny, id, "not_ready", NOT_READY_MESSAGE)
                }
                Err(RecvTimeoutError::Timeout) => return true,
            }
            if self.stopped {
                return false;
            }
        }
    }

    /// One connection: connect, drive the state machine, close, flush.
    fn cycle(&mut self) -> Next {
        let mut conn = match self.connector.connect() {
            Ok(c) => c,
            Err(e) => return transient(e.code.as_str()),
        };
        let next = self.drive(conn.as_mut());
        conn.close();
        self.flush(ErrorCode::DaemonUnreachable, LOST_MESSAGE);
        self.session = None;
        next
    }

    /// Waits until `deadline` for a daemon message, answering commands.
    /// Approve / Deny are executed only when `ready`.
    fn wait(&mut self, conn: &mut dyn EngineConn, deadline: Instant, ready: bool) -> Wait {
        loop {
            loop {
                match self.cmds.try_recv() {
                    Ok(cmd) => {
                        if let Some(next) = self.on_cmd(conn, cmd, ready) {
                            return Wait::Exit(next);
                        }
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => return Wait::Exit(Next::Shutdown),
                }
            }
            if self.stopped {
                return Wait::Exit(Next::Shutdown);
            }
            let now = Instant::now();
            let remaining = deadline.saturating_duration_since(now);
            match conn.recv(remaining.min(self.timing.tick())) {
                Ok(Some(msg)) => return Wait::Msg(msg),
                Ok(None) if remaining.is_zero() => return Wait::Timeout,
                Ok(None) => {}
                Err(e) => return Wait::Lost(e),
            }
        }
    }

    fn handshake_deadline(&self) -> Instant {
        Instant::now() + self.timing.secs(HANDSHAKE_TIMEOUT_SECS)
    }

    /// Sends `msg` and waits for the reply within the handshake timeout.
    fn request(&mut self, conn: &mut dyn EngineConn, msg: &ClientMsg) -> Wait {
        if let Err(e) = conn.send(msg) {
            return Wait::Lost(e);
        }
        let deadline = self.handshake_deadline();
        self.wait(conn, deadline, false)
    }

    /// Maps an unexpected wait outcome to the next step.
    fn unexpected(conn: &dyn EngineConn, w: Wait) -> Next {
        match w {
            Wait::Exit(next) => next,
            Wait::Lost(e) => transient(lost_reason(conn, &e)),
            Wait::Timeout => transient(HANDSHAKE_TIMEOUT_REASON),
            Wait::Msg(DaemonMsg::RateLimited { retry_after_secs }) => Next::Backoff {
                kind: BackoffKind::RateLimited,
                retry_after_secs: Some(retry_after_secs),
                reason: RATE_LIMITED_REASON.to_owned(),
            },
            Wait::Msg(DaemonMsg::Error { code, .. }) => transient(code.as_str()),
            Wait::Msg(_) => transient(PROTOCOL_ERROR_REASON),
        }
    }

    fn on_cmd(&mut self, conn: &mut dyn EngineConn, cmd: EngineCmd, ready: bool) -> Option<Next> {
        let (approve, id) = match cmd {
            EngineCmd::Shutdown => return Some(Next::Shutdown),
            EngineCmd::Reconnect => {
                self.transient_attempt = 0;
                return Some(Next::Immediate);
            }
            EngineCmd::Approve(id) => (true, id),
            EngineCmd::Deny(id) => (false, id),
        };
        let cmd = if approve {
            ResultCmd::Approve
        } else {
            ResultCmd::Deny
        };
        let Some(session) = self.session.as_ref().filter(|_| ready) else {
            self.refuse(cmd, id, "not_ready", NOT_READY_MESSAGE);
            return None;
        };
        let Some(view) = self.pending.get(&id) else {
            let message = format!("no pending approval {id}");
            self.refuse(cmd, id, ErrorCode::ApprovalNotFound.as_str(), &message);
            return None;
        };
        if session.info.notify_only {
            self.refuse(
                cmd,
                id,
                ErrorCode::InvalidRequest.as_str(),
                NOTIFY_ONLY_MESSAGE,
            );
            return None;
        }
        if approve && is_view_truncated(view) {
            self.refuse(
                cmd,
                id,
                ErrorCode::InvalidRequest.as_str(),
                TRUNCATED_MESSAGE,
            );
            return None;
        }
        let digest = approval_view_digest(view);
        let msg = decision_message(&id, approve, &session.nonce_s, &session.nonce_c, &digest);
        let signature = match self.key.sign(
            &msg,
            APPROVAL_DECISION_CTX.as_bytes(),
            &mut getrandom::SysRng,
        ) {
            Ok(sig) => encode_signature_b64(&sig),
            Err(e) => {
                self.refuse(cmd, id, ErrorCode::CryptoError.as_str(), &e.to_string());
                return None;
            }
        };
        let req = ClientMsg::ApproverResolve {
            id: id.clone(),
            approve,
            view_digest: hex_lower(&digest),
            signature,
        };
        self.outstanding.push_back(Outstanding::Resolve { cmd, id });
        match conn.send(&req) {
            Ok(()) => None,
            Err(e) => Some(transient(lost_reason(conn, &e))),
        }
    }

    /// CONNECTING → PROBE → (LOCKED ⇄) AUTHENTICATING → READY.
    fn drive(&mut self, conn: &mut dyn EngineConn) -> Next {
        let hello = ClientMsg::Hello {
            proto: PROTO_VERSION,
            role: Role::Approver,
            client: client_id(),
        };
        match self.request(conn, &hello) {
            Wait::Msg(DaemonMsg::HelloOk { .. }) => {}
            other => return Self::unexpected(conn, other),
        }
        let mut locked = match self.request(conn, &ClientMsg::Status) {
            Wait::Msg(DaemonMsg::StatusReply(st)) => {
                self.ttl = st.ttl_remaining_secs;
                st.locked
            }
            other => return Self::unexpected(conn, other),
        };
        let info = loop {
            if locked {
                if let Err(next) = self.locked_phase(conn) {
                    return next;
                }
            }
            match self.authenticate(conn) {
                Auth::Ok(info) => break info,
                Auth::Locked => locked = true,
                Auth::Exit(next) => return next,
            }
        };
        let items = match self.request(conn, &ClientMsg::Subscribe) {
            Wait::Msg(DaemonMsg::ApprovalsReply { items }) => items,
            Wait::Msg(DaemonMsg::Error {
                code: ErrorCode::VaultLocked,
                ..
            }) => return Next::Immediate,
            other => return Self::unexpected(conn, other),
        };
        self.pending = items.iter().map(|v| (v.id.clone(), v.clone())).collect();
        self.transient_attempt = 0;
        if !self.emit(EngineEvent::State(EngineState::Ready {
            approver: info,
            ttl_remaining_secs: self.ttl,
        })) || !self.emit(EngineEvent::Snapshot { items })
        {
            return Next::Shutdown;
        }
        self.ready_loop(conn)
    }

    /// LOCKED: `status` every 5 s on the same connection until unlocked.
    fn locked_phase(&mut self, conn: &mut dyn EngineConn) -> Result<(), Next> {
        if !self.emit(EngineEvent::State(EngineState::Locked)) {
            return Err(Next::Shutdown);
        }
        self.transient_attempt = 0;
        loop {
            let deadline = Instant::now() + self.timing.secs(LOCKED_POLL_SECS);
            match self.wait(conn, deadline, false) {
                Wait::Timeout => {}
                other => return Err(Self::unexpected(conn, other)),
            }
            match self.request(conn, &ClientMsg::Status) {
                Wait::Msg(DaemonMsg::StatusReply(st)) => {
                    self.ttl = st.ttl_remaining_secs;
                    if !st.locked {
                        return Ok(());
                    }
                }
                other => return Err(Self::unexpected(conn, other)),
            }
        }
    }

    fn authenticate(&mut self, conn: &mut dyn EngineConn) -> Auth {
        let init = ClientMsg::ApproverAuthInit {
            name: self.name.clone(),
        };
        let nonce_s = match self.request(conn, &init) {
            Wait::Msg(DaemonMsg::ApproverChallenge { nonce_s }) => {
                match hex_decode::<NONCE_LEN>(&nonce_s) {
                    Ok(n) => n,
                    Err(_) => return Auth::Exit(transient(PROTOCOL_ERROR_REASON)),
                }
            }
            Wait::Msg(DaemonMsg::Error {
                code: ErrorCode::VaultLocked,
                ..
            }) => return Auth::Locked,
            Wait::Msg(DaemonMsg::Error {
                code: ErrorCode::AuthFailed,
                message,
            }) => return Auth::Exit(auth_failed(message)),
            other => return Auth::Exit(Self::unexpected(conn, other)),
        };
        let nonce_c = match random_array::<NONCE_LEN>() {
            Ok(n) => n,
            Err(e) => return Auth::Exit(transient(e.code.as_str())),
        };
        let msg = auth_message(&self.name, &nonce_s, &nonce_c);
        let signature =
            match self
                .key
                .sign(&msg, APPROVER_AUTH_CTX.as_bytes(), &mut getrandom::SysRng)
            {
                Ok(sig) => encode_signature_b64(&sig),
                Err(_) => return Auth::Exit(transient(ErrorCode::CryptoError.as_str())),
            };
        let resp = ClientMsg::ApproverAuthResponse {
            nonce_c: hex_lower(&nonce_c),
            signature,
        };
        match self.request(conn, &resp) {
            Wait::Msg(DaemonMsg::ApproverAuthOk {
                name,
                fingerprint,
                notify_only,
                tools,
            }) => {
                self.auth_attempt = 0;
                let info = ApproverInfo {
                    name,
                    fingerprint,
                    notify_only,
                    tools,
                };
                self.session = Some(Session {
                    info: info.clone(),
                    nonce_s,
                    nonce_c,
                });
                Auth::Ok(info)
            }
            // The daemon closes after this one: reconnect into LOCKED.
            Wait::Msg(DaemonMsg::Error {
                code: ErrorCode::VaultLocked,
                ..
            }) => Auth::Exit(Next::Immediate),
            Wait::Msg(DaemonMsg::Error {
                code: ErrorCode::AuthFailed,
                message,
            }) => Auth::Exit(auth_failed(message)),
            other => Auth::Exit(Self::unexpected(conn, other)),
        }
    }

    /// The vault locked while ready: flush and reconnect at once.
    fn locked_now(&mut self) -> Next {
        self.flush(ErrorCode::VaultLocked, LOCKED_MESSAGE);
        Next::Immediate
    }

    /// READY: forward stream events, match replies FIFO, heartbeat.
    fn ready_loop(&mut self, conn: &mut dyn EngineConn) -> Next {
        let mut next_heartbeat = Instant::now() + self.timing.secs(HEARTBEAT_INTERVAL_SECS);
        let mut heartbeat_deadline: Option<Instant> = None;
        loop {
            let deadline = heartbeat_deadline.unwrap_or(next_heartbeat);
            let msg = match self.wait(conn, deadline, true) {
                Wait::Msg(msg) => msg,
                Wait::Timeout if heartbeat_deadline.is_some() => {
                    return transient(HEARTBEAT_TIMEOUT_REASON)
                }
                Wait::Timeout => {
                    if let Err(e) = conn.send(&ClientMsg::Status) {
                        return transient(lost_reason(conn, &e));
                    }
                    self.outstanding.push_back(Outstanding::Status);
                    let now = Instant::now();
                    heartbeat_deadline = Some(now + self.timing.secs(HEARTBEAT_TIMEOUT_SECS));
                    next_heartbeat = now + self.timing.secs(HEARTBEAT_INTERVAL_SECS);
                    continue;
                }
                other => return Self::unexpected(conn, other),
            };
            match msg {
                DaemonMsg::ApprovalRequested { approval } => {
                    self.pending.insert(approval.id.clone(), approval.clone());
                    self.emit(EngineEvent::Requested { approval });
                }
                DaemonMsg::ApprovalResolved {
                    id,
                    outcome,
                    resolved_by,
                    ..
                } => {
                    self.pending.remove(&id);
                    self.emit(EngineEvent::Resolved {
                        id,
                        outcome,
                        resolved_by,
                    });
                }
                DaemonMsg::ExecStarted { .. } | DaemonMsg::ExecFinished { .. } => {}
                DaemonMsg::VaultLocked
                | DaemonMsg::Error {
                    code: ErrorCode::VaultLocked,
                    ..
                } => return self.locked_now(),
                DaemonMsg::Ok => match self.outstanding.pop_front() {
                    Some(Outstanding::Resolve { cmd, id }) => {
                        self.emit(EngineEvent::Result {
                            cmd,
                            id,
                            ok: true,
                            code: None,
                            message: None,
                        });
                    }
                    _ => return transient(PROTOCOL_ERROR_REASON),
                },
                DaemonMsg::Error { code, message } => match self.outstanding.pop_front() {
                    Some(Outstanding::Resolve { cmd, id }) => {
                        self.refuse(cmd, id, code.as_str(), &message);
                    }
                    _ => return transient(code.as_str()),
                },
                DaemonMsg::StatusReply(st) => {
                    match self.outstanding.pop_front() {
                        Some(Outstanding::Status) => heartbeat_deadline = None,
                        _ => return transient(PROTOCOL_ERROR_REASON),
                    }
                    if st.locked {
                        return self.locked_now();
                    }
                    self.emit(EngineEvent::Status {
                        locked: st.locked,
                        ttl_remaining_secs: st.ttl_remaining_secs,
                        pending_approvals: st.pending_approvals,
                    });
                }
                other => return Self::unexpected(conn, Wait::Msg(other)),
            }
        }
    }
}

fn auth_failed(reason: String) -> Next {
    Next::Backoff {
        kind: BackoffKind::AuthFailed,
        retry_after_secs: None,
        reason,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::Instant;

    use pentimento_core::{SigningAlgorithm, SigningPublicKey};

    use super::*;
    use crate::approver::ndjson::{ApproverInfo, EngineState, ResultCmd};
    use crate::approver::wire::{
        approval_view_digest, auth_message, decision_message, APPROVAL_DECISION_CTX,
        APPROVER_AUTH_CTX,
    };
    use crate::ipc::proto::{ApprovalOutcome, ApprovalView, PeerView, StatusInfo};
    use crate::vault::store::MlockState;
    use crate::{hex_decode, ErrorCode, PvError};

    const NONCE_S: [u8; 32] = [7u8; 32];
    const WAIT: Duration = Duration::from_secs(10);

    fn key() -> SigningSecretKey {
        SigningSecretKey::from_seed(SigningAlgorithm::MlDsa87, [0x42; 32])
    }

    fn info(notify_only: bool) -> ApproverInfo {
        ApproverInfo {
            name: "mac".into(),
            fingerprint: "1A2B-3C4D-5E6F-7081-92A3-B4C5-D6E7-F809".into(),
            notify_only,
            tools: vec![],
        }
    }

    fn view(id: &str) -> ApprovalView {
        ApprovalView {
            id: id.into(),
            tool: "gh".into(),
            exec: "/usr/bin/gh".into(),
            argv: vec!["pr".into(), "merge".into()],
            env_secrets: vec![],
            cwd: "/w".into(),
            workspace: "/w".into(),
            socket: "host".into(),
            peer: PeerView {
                pid: Some(1),
                uid: 1000,
                exe: None,
            },
            matched_rule: "approve_all".into(),
            config_digests: vec![],
            created_unix: 1,
            deadline_unix: 181,
        }
    }

    fn status_info(locked: bool, ttl: Option<u64>, pending: u32) -> StatusInfo {
        StatusInfo {
            locked,
            ttl_remaining_secs: ttl,
            mlock: MlockState::Locked,
            pending_approvals: pending,
            kdf_id: None,
            weak_password: None,
            signer_fingerprint: None,
            generation: None,
            daemon_pid: 1,
            session_ttl_cap_secs: None,
        }
    }

    /// Scripted in-memory daemon behind every fake connection.
    struct FakeState {
        locked: bool,
        ttl: Option<u64>,
        info: ApproverInfo,
        snapshot: Vec<ApprovalView>,
        /// Upcoming `connect` calls that fail.
        connect_failures: usize,
        /// Upcoming `approver_auth_init`s answered with `error{vault_locked}`.
        auth_init_locked: usize,
        /// One-shot reply to the next `approver_auth_response`.
        auth_response_reply: Option<DaemonMsg>,
        /// Replies to `approver_resolve`, in order (default `ok`).
        resolve_replies: VecDeque<DaemonMsg>,
        /// Answer post-auth `status` (heartbeats).
        answer_heartbeat: bool,
        /// Hold every post-auth reply until this many resolve replies and at
        /// least one status reply are held, then release them in order.
        hold_until_resolves: Option<usize>,
        held: Vec<DaemonMsg>,
        held_resolves: usize,
        held_status: bool,
        /// Current connection: index (1-based), authed, inbound queue.
        conn: usize,
        authed: bool,
        queue: VecDeque<Option<DaemonMsg>>,
        closes: usize,
        sent: Vec<(usize, ClientMsg)>,
    }

    struct Fake {
        st: Mutex<FakeState>,
        cv: Condvar,
    }

    impl Fake {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                st: Mutex::new(FakeState {
                    locked: false,
                    ttl: Some(840),
                    info: info(false),
                    snapshot: vec![],
                    connect_failures: 0,
                    auth_init_locked: 0,
                    auth_response_reply: None,
                    resolve_replies: VecDeque::new(),
                    answer_heartbeat: true,
                    hold_until_resolves: None,
                    held: vec![],
                    held_resolves: 0,
                    held_status: false,
                    conn: 0,
                    authed: false,
                    queue: VecDeque::new(),
                    closes: 0,
                    sent: vec![],
                }),
                cv: Condvar::new(),
            })
        }

        fn with<R>(&self, f: impl FnOnce(&mut FakeState) -> R) -> R {
            let r = f(&mut self.st.lock().unwrap());
            self.cv.notify_all();
            r
        }

        /// Pushes a daemon message (`None` = EOF) to the current connection.
        fn inject(&self, msg: Option<DaemonMsg>) {
            self.with(|st| st.queue.push_back(msg));
        }

        fn sent(&self) -> Vec<(usize, ClientMsg)> {
            self.with(|st| st.sent.clone())
        }

        fn wait_sent(&self, pred: impl Fn(&ClientMsg) -> bool) -> ClientMsg {
            let end = Instant::now() + WAIT;
            loop {
                if let Some((_, m)) = self.sent().into_iter().find(|(_, m)| pred(m)) {
                    return m;
                }
                assert!(
                    Instant::now() < end,
                    "message never sent: {:?}",
                    self.sent()
                );
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }

    impl FakeState {
        fn reply_post_auth(&mut self, msg: DaemonMsg, is_resolve: bool) {
            let Some(n) = self.hold_until_resolves else {
                self.queue.push_back(Some(msg));
                return;
            };
            if is_resolve {
                self.held_resolves += 1;
            } else {
                self.held_status = true;
            }
            self.held.push(msg);
            if self.held_resolves >= n && self.held_status {
                self.hold_until_resolves = None;
                let held = std::mem::take(&mut self.held);
                self.queue.extend(held.into_iter().map(Some));
            }
        }
    }

    struct FakeConnector(Arc<Fake>);

    impl Connector for FakeConnector {
        fn connect(&mut self) -> PvResult<Box<dyn EngineConn>> {
            self.0.with(|st| {
                if st.connect_failures > 0 {
                    st.connect_failures -= 1;
                    return Err(PvError::new(ErrorCode::DaemonUnreachable, "no daemon"));
                }
                st.conn += 1;
                st.authed = false;
                st.queue.clear();
                Ok(Box::new(FakeConn {
                    fake: Arc::clone(&self.0),
                    idx: st.conn,
                }) as Box<dyn EngineConn>)
            })
        }
    }

    struct FakeConn {
        fake: Arc<Fake>,
        idx: usize,
    }

    impl EngineConn for FakeConn {
        fn send(&mut self, msg: &ClientMsg) -> PvResult<()> {
            let idx = self.idx;
            self.fake.with(|st| {
                if st.conn != idx {
                    return Err(PvError::new(ErrorCode::IoError, "stale connection"));
                }
                st.sent.push((idx, msg.clone()));
                match msg {
                    ClientMsg::Hello { .. } => {
                        st.queue.push_back(Some(DaemonMsg::HelloOk { proto: 1 }))
                    }
                    ClientMsg::Status => {
                        let reply = DaemonMsg::StatusReply(status_info(
                            st.locked,
                            st.ttl,
                            st.snapshot.len() as u32,
                        ));
                        if !st.authed {
                            st.queue.push_back(Some(reply));
                        } else if st.answer_heartbeat {
                            st.reply_post_auth(reply, false);
                        }
                    }
                    ClientMsg::ApproverAuthInit { .. } => {
                        let reply = if st.auth_init_locked > 0 {
                            st.auth_init_locked -= 1;
                            DaemonMsg::Error {
                                code: ErrorCode::VaultLocked,
                                message: "vault is locked".into(),
                            }
                        } else if st.locked {
                            DaemonMsg::Error {
                                code: ErrorCode::VaultLocked,
                                message: "vault is locked".into(),
                            }
                        } else {
                            DaemonMsg::ApproverChallenge {
                                nonce_s: hex_lower(&NONCE_S),
                            }
                        };
                        st.queue.push_back(Some(reply));
                    }
                    ClientMsg::ApproverAuthResponse { .. } => {
                        let reply = st.auth_response_reply.take().unwrap_or_else(|| {
                            DaemonMsg::ApproverAuthOk {
                                name: st.info.name.clone(),
                                fingerprint: st.info.fingerprint.clone(),
                                notify_only: st.info.notify_only,
                                tools: st.info.tools.clone(),
                            }
                        });
                        st.authed = matches!(reply, DaemonMsg::ApproverAuthOk { .. });
                        st.queue.push_back(Some(reply));
                    }
                    ClientMsg::Subscribe => st.queue.push_back(Some(DaemonMsg::ApprovalsReply {
                        items: st.snapshot.clone(),
                    })),
                    ClientMsg::ApproverResolve { .. } => {
                        let reply = st.resolve_replies.pop_front().unwrap_or(DaemonMsg::Ok);
                        st.reply_post_auth(reply, true);
                    }
                    other => panic!("engine sent unexpected {other:?}"),
                }
                Ok(())
            })
        }

        fn recv(&mut self, timeout: Duration) -> PvResult<Option<DaemonMsg>> {
            let idx = self.idx;
            let guard = self.fake.st.lock().unwrap();
            let (mut st, _) = self
                .fake
                .cv
                .wait_timeout_while(guard, timeout, |st| st.conn == idx && st.queue.is_empty())
                .unwrap();
            if st.conn != idx {
                return Err(PvError::new(
                    ErrorCode::DaemonUnreachable,
                    "stale connection",
                ));
            }
            match st.queue.pop_front() {
                Some(Some(msg)) => Ok(Some(msg)),
                Some(None) => {
                    // EOF is sticky.
                    st.queue.push_front(None);
                    Err(PvError::new(
                        ErrorCode::DaemonUnreachable,
                        "connection closed",
                    ))
                }
                None => Ok(None),
            }
        }

        fn close(&mut self) {
            self.fake.with(|st| st.closes += 1);
        }

        fn last_stderr_line(&self) -> Option<String> {
            None
        }
    }

    fn timing_ms(ms: u64) -> EngineTiming {
        EngineTiming {
            second: Duration::from_millis(ms),
        }
    }

    fn start_with(fake: &Arc<Fake>, timing: EngineTiming) -> (EngineHandle, Receiver<EngineEvent>) {
        spawn_engine_with(
            Box::new(FakeConnector(Arc::clone(fake))),
            "mac".into(),
            key(),
            timing,
        )
        .unwrap()
    }

    fn start(fake: &Arc<Fake>) -> (EngineHandle, Receiver<EngineEvent>) {
        start_with(fake, timing_ms(1))
    }

    #[track_caller]
    fn next(rx: &Receiver<EngineEvent>) -> EngineEvent {
        rx.recv_timeout(WAIT).expect("no engine event")
    }

    /// The next event that is not a heartbeat `status`.
    #[track_caller]
    fn next_non_status(rx: &Receiver<EngineEvent>) -> EngineEvent {
        loop {
            match next(rx) {
                EngineEvent::Status { .. } => {}
                ev => return ev,
            }
        }
    }

    #[track_caller]
    fn wait_for(rx: &Receiver<EngineEvent>, pred: impl Fn(&EngineEvent) -> bool) -> EngineEvent {
        loop {
            let ev = next(rx);
            if pred(&ev) {
                return ev;
            }
        }
    }

    fn is_ready(ev: &EngineEvent) -> bool {
        matches!(ev, EngineEvent::State(EngineState::Ready { .. }))
    }

    /// Waits for `ready` and the snapshot that follows it.
    #[track_caller]
    fn until_snapshot(rx: &Receiver<EngineEvent>) -> Vec<ApprovalView> {
        wait_for(rx, is_ready);
        match next_non_status(rx) {
            EngineEvent::Snapshot { items } => items,
            other => panic!("expected snapshot, got {other:?}"),
        }
    }

    fn result(cmd: ResultCmd, id: &str, code: Option<&str>, message: Option<&str>) -> EngineEvent {
        EngineEvent::Result {
            cmd,
            id: id.into(),
            ok: code.is_none(),
            code: code.map(str::to_owned),
            message: message.map(str::to_owned),
        }
    }

    fn resolves(fake: &Fake) -> Vec<ClientMsg> {
        fake.sent()
            .into_iter()
            .map(|(_, m)| m)
            .filter(|m| matches!(m, ClientMsg::ApproverResolve { .. }))
            .collect()
    }

    /// The `nonce_c` the engine sent in its last auth response.
    fn last_nonce_c(fake: &Fake) -> [u8; 32] {
        fake.sent()
            .into_iter()
            .rev()
            .find_map(|(_, m)| match m {
                ClientMsg::ApproverAuthResponse { nonce_c, .. } => {
                    Some(hex_decode::<32>(&nonce_c).unwrap())
                }
                _ => None,
            })
            .expect("no auth response")
    }

    fn verify_resolve(fake: &Fake, msg: &ClientMsg, v: &ApprovalView, vk: &SigningPublicKey) {
        let ClientMsg::ApproverResolve {
            id,
            approve,
            view_digest,
            signature,
        } = msg
        else {
            panic!("not a resolve: {msg:?}")
        };
        let digest = approval_view_digest(v);
        assert_eq!(view_digest, &hex_lower(&digest));
        let sig = crate::approver::wire::decode_signature_b64(signature).unwrap();
        let m = decision_message(id, *approve, &NONCE_S, &last_nonce_c(fake), &digest);
        vk.verify(&m, APPROVAL_DECISION_CTX.as_bytes(), &sig)
            .unwrap();
    }

    // ---- Pure helpers. ----

    #[test]
    fn transient_backoff_sequence() {
        let seq: Vec<u64> = (0..6)
            .map(|a| backoff_base_secs(BackoffKind::Transient, a, None))
            .collect();
        assert_eq!(seq, [1, 2, 5, 5, 5, 5]);
        assert_eq!(TRANSIENT_BACKOFF_SECS, [1, 2, 5]);
        assert_eq!(backoff_base_secs(BackoffKind::Transient, u32::MAX, None), 5);
    }

    #[test]
    fn auth_failed_backoff_sequence() {
        let seq: Vec<u64> = (0..5)
            .map(|a| backoff_base_secs(BackoffKind::AuthFailed, a, None))
            .collect();
        assert_eq!(seq, [30, 60, 300, 300, 300]);
        assert_eq!(AUTH_FAILED_BACKOFF_SECS, [30, 60, 300]);
    }

    #[test]
    fn rate_limited_wait_clamped() {
        let rl = |r| backoff_base_secs(BackoffKind::RateLimited, 3, r);
        assert_eq!(rl(Some(0)), 1);
        assert_eq!(rl(Some(1)), 1);
        assert_eq!(rl(Some(30)), 30);
        assert_eq!(rl(Some(900)), 900);
        assert_eq!(rl(Some(901)), 900);
        assert_eq!(rl(Some(u64::MAX)), 900);
        assert_eq!(rl(None), 1);
        assert_eq!(RATE_LIMITED_CLAMP, 1..=900);
        assert_eq!(
            (
                LOCKED_POLL_SECS,
                HEARTBEAT_INTERVAL_SECS,
                HEARTBEAT_TIMEOUT_SECS,
                HANDSHAKE_TIMEOUT_SECS
            ),
            (5, 30, 10, 30)
        );
        assert!((JITTER_FRACTION - 0.2).abs() < f64::EPSILON);
    }

    #[test]
    fn jitter_within_twenty_percent() {
        let base = Duration::from_secs(10);
        assert_eq!(jittered(base, 0.0), Duration::from_secs(8));
        assert_eq!(jittered(base, 0.5), Duration::from_secs(10));
        assert!(jittered(base, 0.999_999) < Duration::from_secs(12));
        assert!(jittered(base, 0.999_999) > Duration::from_millis(11_999));
        // Out-of-range units are clamped into [0, 1).
        assert_eq!(jittered(base, -1.0), Duration::from_secs(8));
        assert!(jittered(base, 7.0) < Duration::from_secs(12));
        for _ in 0..200 {
            let d = jittered(base, random_unit());
            assert!(
                d >= Duration::from_secs(8) && d < Duration::from_secs(12),
                "{d:?}"
            );
        }
        assert_eq!(EngineTiming::production().second, Duration::from_secs(1));
    }

    // ---- State machine against the fake daemon. ----

    #[test]
    fn ready_emits_state_then_snapshot() {
        let fake = Fake::new();
        fake.with(|st| st.snapshot = vec![view("K7Q2M9XD")]);
        let (_h, rx) = start(&fake);
        assert_eq!(next(&rx), EngineEvent::State(EngineState::Connecting));
        assert_eq!(
            next(&rx),
            EngineEvent::State(EngineState::Ready {
                approver: info(false),
                ttl_remaining_secs: Some(840),
            })
        );
        assert_eq!(
            next_non_status(&rx),
            EngineEvent::Snapshot {
                items: vec![view("K7Q2M9XD")]
            }
        );
        let sent: Vec<ClientMsg> = fake.sent().into_iter().map(|(_, m)| m).collect();
        assert!(matches!(
            &sent[0],
            ClientMsg::Hello {
                proto: 1,
                role: crate::ipc::proto::Role::Approver,
                ..
            }
        ));
        assert_eq!(sent[1], ClientMsg::Status);
        assert_eq!(sent[2], ClientMsg::ApproverAuthInit { name: "mac".into() });
        let ClientMsg::ApproverAuthResponse { nonce_c, signature } = &sent[3] else {
            panic!("expected auth response, got {:?}", sent[3]);
        };
        let nonce_c = hex_decode::<32>(nonce_c).unwrap();
        let sig = crate::approver::wire::decode_signature_b64(signature).unwrap();
        key()
            .public_key()
            .verify(
                &auth_message("mac", &NONCE_S, &nonce_c),
                APPROVER_AUTH_CTX.as_bytes(),
                &sig,
            )
            .unwrap();
        assert_eq!(sent[4], ClientMsg::Subscribe);
    }

    #[test]
    fn refuses_when_not_ready() {
        let fake = Fake::new();
        fake.with(|st| st.locked = true);
        let (h, rx) = start(&fake);
        wait_for(&rx, |e| *e == EngineEvent::State(EngineState::Locked));
        h.send(EngineCmd::Approve("K7Q2M9XD".into())).unwrap();
        h.send(EngineCmd::Deny("K7Q2M9XD".into())).unwrap();
        let msg = Some(NOT_READY_MESSAGE);
        assert_eq!(
            next(&rx),
            result(ResultCmd::Approve, "K7Q2M9XD", Some("not_ready"), msg)
        );
        assert_eq!(
            next(&rx),
            result(ResultCmd::Deny, "K7Q2M9XD", Some("not_ready"), msg)
        );
        // Also while waiting in backoff.
        fake.with(|st| st.connect_failures = usize::MAX);
        fake.inject(None);
        wait_for(&rx, |e| {
            matches!(e, EngineEvent::State(EngineState::Disconnected { .. }))
        });
        h.send(EngineCmd::Approve("K7Q2M9XD".into())).unwrap();
        assert_eq!(
            wait_for(&rx, |e| matches!(e, EngineEvent::Result { .. })),
            result(ResultCmd::Approve, "K7Q2M9XD", Some("not_ready"), msg)
        );
        assert!(resolves(&fake).is_empty());
        h.send(EngineCmd::Shutdown).unwrap();
    }

    #[test]
    fn refuses_unknown_id() {
        let fake = Fake::new();
        fake.with(|st| st.snapshot = vec![view("K7Q2M9XD")]);
        let (h, rx) = start(&fake);
        until_snapshot(&rx);
        h.send(EngineCmd::Approve("ZZZZZZZZ".into())).unwrap();
        h.send(EngineCmd::Deny("ZZZZZZZZ".into())).unwrap();
        assert_eq!(
            next_non_status(&rx),
            result(
                ResultCmd::Approve,
                "ZZZZZZZZ",
                Some("approval_not_found"),
                Some("no pending approval ZZZZZZZZ")
            )
        );
        assert_eq!(
            next_non_status(&rx),
            result(
                ResultCmd::Deny,
                "ZZZZZZZZ",
                Some("approval_not_found"),
                Some("no pending approval ZZZZZZZZ")
            )
        );
        assert!(resolves(&fake).is_empty());
    }

    #[test]
    fn refuses_notify_only() {
        let fake = Fake::new();
        fake.with(|st| {
            st.info = info(true);
            st.snapshot = vec![view("K7Q2M9XD")];
        });
        let (h, rx) = start(&fake);
        until_snapshot(&rx);
        h.send(EngineCmd::Approve("K7Q2M9XD".into())).unwrap();
        h.send(EngineCmd::Deny("K7Q2M9XD".into())).unwrap();
        let msg = Some("approver is notify-only");
        assert_eq!(
            next_non_status(&rx),
            result(ResultCmd::Approve, "K7Q2M9XD", Some("invalid_request"), msg)
        );
        assert_eq!(
            next_non_status(&rx),
            result(ResultCmd::Deny, "K7Q2M9XD", Some("invalid_request"), msg)
        );
        assert!(resolves(&fake).is_empty());
    }

    #[test]
    fn refuses_approve_on_truncated_view_but_allows_deny() {
        let fake = Fake::new();
        let mut v = view("K7Q2M9XD");
        v.argv.push("aaaa…(+12 bytes)".into());
        fake.with(|st| st.snapshot = vec![v.clone()]);
        let (h, rx) = start(&fake);
        until_snapshot(&rx);
        h.send(EngineCmd::Approve("K7Q2M9XD".into())).unwrap();
        assert_eq!(
            next_non_status(&rx),
            result(
                ResultCmd::Approve,
                "K7Q2M9XD",
                Some("invalid_request"),
                Some("approval details truncated")
            )
        );
        assert!(resolves(&fake).is_empty());
        h.send(EngineCmd::Deny("K7Q2M9XD".into())).unwrap();
        assert_eq!(
            next_non_status(&rx),
            result(ResultCmd::Deny, "K7Q2M9XD", None, None)
        );
        let sent = resolves(&fake);
        assert_eq!(sent.len(), 1);
        assert!(matches!(
            &sent[0],
            ClientMsg::ApproverResolve { approve: false, .. }
        ));
        verify_resolve(&fake, &sent[0], &v, &key().public_key());
    }

    #[test]
    fn fifo_reply_matching() {
        let fake = Fake::new();
        let (a, b) = (view("AAAAAAAA"), view("BBBBBBBB"));
        fake.with(|st| {
            st.snapshot = vec![a.clone(), b.clone()];
            st.hold_until_resolves = Some(2);
            st.resolve_replies = VecDeque::from([
                DaemonMsg::Ok,
                DaemonMsg::Error {
                    code: ErrorCode::ApprovalNotFound,
                    message: "no pending approval BBBBBBBB".into(),
                },
            ]);
        });
        let (h, rx) = start_with(&fake, timing_ms(20));
        assert_eq!(until_snapshot(&rx), vec![a.clone(), b.clone()]);
        h.send(EngineCmd::Approve("AAAAAAAA".into())).unwrap();
        h.send(EngineCmd::Deny("BBBBBBBB".into())).unwrap();
        // Replies are released together after the heartbeat `status`.
        assert_eq!(
            next(&rx),
            result(ResultCmd::Approve, "AAAAAAAA", None, None)
        );
        assert_eq!(
            next(&rx),
            result(
                ResultCmd::Deny,
                "BBBBBBBB",
                Some("approval_not_found"),
                Some("no pending approval BBBBBBBB")
            )
        );
        assert_eq!(
            next(&rx),
            EngineEvent::Status {
                locked: false,
                ttl_remaining_secs: Some(840),
                pending_approvals: 2,
            }
        );
        let sent = resolves(&fake);
        assert_eq!(sent.len(), 2);
        let vk = key().public_key();
        verify_resolve(&fake, &sent[0], &a, &vk);
        verify_resolve(&fake, &sent[1], &b, &vk);
        assert!(matches!(
            &sent[0],
            ClientMsg::ApproverResolve { approve: true, .. }
        ));
        assert!(matches!(
            &sent[1],
            ClientMsg::ApproverResolve { approve: false, .. }
        ));
    }

    #[test]
    fn snapshot_replaces_pending_map() {
        let fake = Fake::new();
        let ids = ["AAAAAAAA", "BBBBBBBB", "CCCCCCCC", "DDDDDDDD"];
        fake.with(|st| st.snapshot = vec![view(ids[0]), view(ids[1])]);
        let (h, rx) = start(&fake);
        until_snapshot(&rx);
        // Reconnect with a different snapshot: A disappears, C appears.
        fake.with(|st| st.snapshot = vec![view(ids[1]), view(ids[2])]);
        fake.inject(None);
        assert_eq!(until_snapshot(&rx), vec![view(ids[1]), view(ids[2])]);
        let nf = |id: &str| {
            result(
                ResultCmd::Approve,
                id,
                Some("approval_not_found"),
                Some(&format!("no pending approval {id}")),
            )
        };
        h.send(EngineCmd::Approve(ids[0].into())).unwrap();
        assert_eq!(next_non_status(&rx), nf(ids[0]));
        // `requested` inserts, `resolved` removes.
        fake.inject(Some(DaemonMsg::ApprovalRequested {
            approval: view(ids[3]),
        }));
        assert_eq!(
            next_non_status(&rx),
            EngineEvent::Requested {
                approval: view(ids[3])
            }
        );
        fake.inject(Some(DaemonMsg::ApprovalResolved {
            id: ids[2].into(),
            outcome: ApprovalOutcome::Approved,
            tool: Some("gh".into()),
            resolved_by: Some("admin".into()),
        }));
        assert_eq!(
            next_non_status(&rx),
            EngineEvent::Resolved {
                id: ids[2].into(),
                outcome: ApprovalOutcome::Approved,
                resolved_by: Some("admin".into()),
            }
        );
        // `exec_*` messages are not forwarded.
        fake.inject(Some(DaemonMsg::ExecStarted {
            exec_id: "e-1".into(),
            tool: "gh".into(),
        }));
        h.send(EngineCmd::Approve(ids[2].into())).unwrap();
        assert_eq!(next_non_status(&rx), nf(ids[2]));
        h.send(EngineCmd::Approve(ids[3].into())).unwrap();
        assert_eq!(
            next_non_status(&rx),
            result(ResultCmd::Approve, ids[3], None, None)
        );
        h.send(EngineCmd::Approve(ids[1].into())).unwrap();
        assert_eq!(
            next_non_status(&rx),
            result(ResultCmd::Approve, ids[1], None, None)
        );
    }

    #[test]
    fn locked_eof_goes_to_transient_backoff() {
        let fake = Fake::new();
        fake.with(|st| st.locked = true);
        let (_h, rx) = start(&fake);
        assert_eq!(next(&rx), EngineEvent::State(EngineState::Connecting));
        assert_eq!(next(&rx), EngineEvent::State(EngineState::Locked));
        fake.inject(None);
        assert_eq!(
            next(&rx),
            EngineEvent::State(EngineState::Disconnected {
                reason: "daemon_unreachable".into(),
                retry_in_secs: 1,
            })
        );
        assert_eq!(next(&rx), EngineEvent::State(EngineState::Connecting));
        assert_eq!(next(&rx), EngineEvent::State(EngineState::Locked));
        assert!(fake.with(|st| st.conn) >= 2);
        assert!(fake.with(|st| st.closes) >= 1);
    }

    #[test]
    fn transient_backoff_grows_and_reconnect_resets() {
        let fake = Fake::new();
        fake.with(|st| st.connect_failures = 3);
        let (_h, rx) = start(&fake);
        let mut waits = vec![];
        while waits.len() < 3 {
            if let EngineEvent::State(EngineState::Disconnected {
                reason,
                retry_in_secs,
            }) = next(&rx)
            {
                assert_eq!(reason, "daemon_unreachable");
                waits.push(retry_in_secs);
            }
        }
        assert_eq!(waits, [1, 2, 5]);
        until_snapshot(&rx);
    }

    #[test]
    fn inflight_flushed_on_disconnect() {
        let fake = Fake::new();
        fake.with(|st| {
            st.snapshot = vec![view("AAAAAAAA"), view("BBBBBBBB")];
            st.hold_until_resolves = Some(usize::MAX);
            st.answer_heartbeat = false;
        });
        let (h, rx) = start_with(&fake, timing_ms(20));
        until_snapshot(&rx);
        h.send(EngineCmd::Approve("AAAAAAAA".into())).unwrap();
        fake.wait_sent(|m| matches!(m, ClientMsg::ApproverResolve { .. }));
        fake.inject(None);
        let lost = Some("connection lost before reply");
        assert_eq!(
            next(&rx),
            result(
                ResultCmd::Approve,
                "AAAAAAAA",
                Some("daemon_unreachable"),
                lost
            )
        );
        assert!(matches!(
            next(&rx),
            EngineEvent::State(EngineState::Disconnected { .. })
        ));
        // `Reconnect` flushes too.
        until_snapshot(&rx);
        h.send(EngineCmd::Deny("BBBBBBBB".into())).unwrap();
        let end = Instant::now() + WAIT;
        while resolves(&fake).len() < 2 {
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(1));
        }
        h.send(EngineCmd::Reconnect).unwrap();
        assert_eq!(
            next(&rx),
            result(
                ResultCmd::Deny,
                "BBBBBBBB",
                Some("daemon_unreachable"),
                lost
            )
        );
        assert_eq!(next(&rx), EngineEvent::State(EngineState::Connecting));
    }

    #[test]
    fn inflight_flushed_on_vault_locked() {
        let fake = Fake::new();
        fake.with(|st| {
            st.snapshot = vec![view("AAAAAAAA")];
            st.hold_until_resolves = Some(usize::MAX);
        });
        let (h, rx) = start_with(&fake, timing_ms(20));
        until_snapshot(&rx);
        h.send(EngineCmd::Approve("AAAAAAAA".into())).unwrap();
        fake.wait_sent(|m| matches!(m, ClientMsg::ApproverResolve { .. }));
        fake.with(|st| {
            st.locked = true;
            st.queue.push_back(Some(DaemonMsg::VaultLocked));
        });
        assert_eq!(
            next(&rx),
            result(
                ResultCmd::Approve,
                "AAAAAAAA",
                Some("vault_locked"),
                Some("vault locked before reply")
            )
        );
        // Immediate (0 s) reconnect into LOCKED.
        assert_eq!(next(&rx), EngineEvent::State(EngineState::Connecting));
        assert_eq!(next(&rx), EngineEvent::State(EngineState::Locked));
    }

    #[test]
    fn status_reply_locked_in_ready_reconnects() {
        let fake = Fake::new();
        let (_h, rx) = start(&fake);
        until_snapshot(&rx);
        fake.with(|st| st.locked = true);
        wait_for(&rx, |e| *e == EngineEvent::State(EngineState::Connecting));
        assert_eq!(next(&rx), EngineEvent::State(EngineState::Locked));
    }

    #[test]
    fn vault_locked_on_auth_init_enters_locked_and_polls() {
        let fake = Fake::new();
        fake.with(|st| st.auth_init_locked = 1);
        let (_h, rx) = start(&fake);
        assert_eq!(next(&rx), EngineEvent::State(EngineState::Connecting));
        assert_eq!(next(&rx), EngineEvent::State(EngineState::Locked));
        assert!(is_ready(&next(&rx)));
        let sent = fake.sent();
        // Everything happened on the first connection.
        assert!(sent.iter().all(|(c, _)| *c == 1), "{sent:?}");
        let kinds: Vec<&ClientMsg> = sent.iter().map(|(_, m)| m).take(7).collect();
        assert_eq!(kinds[1], &ClientMsg::Status);
        assert!(matches!(kinds[2], ClientMsg::ApproverAuthInit { .. }));
        assert_eq!(kinds[3], &ClientMsg::Status, "{kinds:?}");
        assert!(matches!(kinds[4], ClientMsg::ApproverAuthInit { .. }));
        assert!(matches!(kinds[5], ClientMsg::ApproverAuthResponse { .. }));
        assert_eq!(kinds[6], &ClientMsg::Subscribe);
    }

    #[test]
    fn heartbeat_timeout_drops_transport() {
        let fake = Fake::new();
        fake.with(|st| st.answer_heartbeat = false);
        let (_h, rx) = start(&fake);
        until_snapshot(&rx);
        assert_eq!(
            next(&rx),
            EngineEvent::State(EngineState::Disconnected {
                reason: "heartbeat timeout".into(),
                retry_in_secs: 1,
            })
        );
        assert!(fake.with(|st| st.closes) >= 1);
        assert_eq!(next(&rx), EngineEvent::State(EngineState::Connecting));
        wait_for(&rx, is_ready);
        assert!(fake.with(|st| st.conn) >= 2);
    }

    #[test]
    fn heartbeat_emits_status() {
        let fake = Fake::new();
        fake.with(|st| st.ttl = Some(600));
        let (_h, rx) = start(&fake);
        until_snapshot(&rx);
        assert_eq!(
            next(&rx),
            EngineEvent::Status {
                locked: false,
                ttl_remaining_secs: Some(600),
                pending_approvals: 0,
            }
        );
    }

    #[test]
    fn auth_failed_and_rate_limited_backoff_states() {
        let fake = Fake::new();
        fake.with(|st| {
            st.auth_response_reply = Some(DaemonMsg::Error {
                code: ErrorCode::AuthFailed,
                message: "approver authentication failed".into(),
            })
        });
        let (_h, rx) = start(&fake);
        assert_eq!(
            wait_for(&rx, |e| matches!(
                e,
                EngineEvent::State(EngineState::AuthFailed { .. })
            )),
            EngineEvent::State(EngineState::AuthFailed {
                reason: "approver authentication failed".into(),
                retry_in_secs: 30,
            })
        );
        wait_for(&rx, is_ready);

        let fake = Fake::new();
        fake.with(|st| {
            st.auth_response_reply = Some(DaemonMsg::RateLimited {
                retry_after_secs: 7,
            })
        });
        let (_h, rx) = start(&fake);
        let ev = wait_for(&rx, |e| {
            matches!(e, EngineEvent::State(EngineState::Disconnected { .. }))
        });
        let EngineEvent::State(EngineState::Disconnected {
            reason,
            retry_in_secs,
        }) = ev
        else {
            unreachable!()
        };
        assert_eq!(reason, "rate_limited");
        assert!((6..=8).contains(&retry_in_secs), "{retry_in_secs}");
        wait_for(&rx, is_ready);
    }

    // ---- Transports (T1.25). ----

    #[test]
    fn ssh_args_exact() {
        let prefix = [
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=15",
            "-o",
            "ServerAliveInterval=15",
            "-o",
            "ServerAliveCountMax=2",
            "--",
            "me@box",
            "pvault",
        ];
        for sub in ["approver-stdio", "policy-stdio"] {
            let args = ssh_args("me@box", "pvault", sub);
            assert_eq!(args.len(), 13);
            assert_eq!(args[..12], prefix);
            assert_eq!(args[12], sub);
        }
        assert_eq!(
            ssh_args("box", "~/.pvault/bin/pvault", "approver-stdio")[10..],
            ["box", "~/.pvault/bin/pvault", "approver-stdio"]
        );
        assert_eq!(
            ssh_args("box", "~/.pvault/bin/pvault", "policy-stdio")[10..],
            ["box", "~/.pvault/bin/pvault", "policy-stdio"]
        );
        let args = ssh_args_extra("me@box", "pvault", &["ctl-stdio"]);
        assert_eq!(args.len(), 13);
        assert_eq!(args[..12], prefix);
        assert_eq!(args[12..], ["ctl-stdio"]);
        let args = ssh_args_extra("me@box", "pvault", &["ctl-stdio", "--control-only"]);
        assert_eq!(args.len(), 14);
        assert_eq!(args[..12], prefix);
        assert_eq!(args[12..], ["ctl-stdio", "--control-only"]);
    }

    #[test]
    fn drain_stderr_sticky_prefers_marked_line() {
        let stale = "pvault: daemon_stale_binary: x\nerror: trailing\n";
        let sticky: fn(&str) -> bool = |l| l.contains("pvault: daemon_stale_binary:");
        let last = Mutex::new(None);
        drain_stderr_sticky(stale.as_bytes(), &last, sticky);
        assert_eq!(
            last.lock().unwrap().as_deref(),
            Some("pvault: daemon_stale_binary: x")
        );
        let last = Mutex::new(None);
        drain_stderr_sticky("a\nb\n".as_bytes(), &last, sticky);
        assert_eq!(last.lock().unwrap().as_deref(), Some("b"));
        let last = Mutex::new(None);
        drain_stderr(stale.as_bytes(), &last);
        assert_eq!(last.lock().unwrap().as_deref(), Some("error: trailing"));
    }

    #[test]
    fn ssh_target_validation() {
        for ok in [
            "box",
            "me@box",
            "me@10.0.0.1",
            "me@[::1]",
            "host.example:22",
        ] {
            validate_ssh_target(ok).unwrap_or_else(|e| panic!("{ok}: {e:?}"));
        }
        for bad in [
            "",
            "-oProxyCommand=x",
            "-",
            "me@box x",
            "me@\tbox",
            "me@box\n",
            "box\u{7f}",
            "box\u{85}",
            "box\u{a0}x",
        ] {
            let err = validate_ssh_target(bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::Usage, "{bad:?}");
        }
    }

    #[test]
    fn remote_bin_validation() {
        for ok in [
            "pvault",
            "/usr/local/bin/pvault",
            "~/.pvault/bin/pvault",
            "pvault-1.2+dev_x",
        ] {
            validate_remote_bin(ok).unwrap_or_else(|e| panic!("{ok}: {e:?}"));
        }
        for bad in [
            "",
            "pvault approver",
            "pvault;id",
            "$(id)",
            "`id`",
            "a|b",
            "a&b",
            "a\nb",
            "'pvault'",
            "pvault*",
            "é",
        ] {
            let err = validate_remote_bin(bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::Usage, "{bad:?}");
        }
    }

    #[test]
    fn ssh_stderr_line_sanitized_and_bounded() {
        assert_eq!(sanitize_stderr_line(b""), None);
        assert_eq!(sanitize_stderr_line(b" \t\r"), None);
        assert_eq!(
            sanitize_stderr_line(b"Permission denied (publickey).\r"),
            Some("Permission denied (publickey).".into())
        );
        assert_eq!(
            sanitize_stderr_line(b"\x1b[31mred\x1b[0m\x07 \xc2\x85x"),
            Some("[31mred[0m x".into())
        );
        let long = sanitize_stderr_line(&[b'a'; 4096]).unwrap();
        assert_eq!(long.len(), MAX_STDERR_LINE);
        // Multi-byte characters are never split.
        let wide = sanitize_stderr_line("é".repeat(400).as_bytes()).unwrap();
        assert!(wide.len() <= MAX_STDERR_LINE && wide.chars().all(|c| c == 'é'));
        // Invalid UTF-8 becomes U+FFFD.
        assert_eq!(sanitize_stderr_line(b"a\xffb"), Some("a\u{fffd}b".into()));

        // The drainer keeps the last non-empty line, bounded, from any stream.
        let last = Arc::new(Mutex::new(None));
        let mut input = b"first\nwarning: x\x1b\n\n".to_vec();
        input.extend(std::iter::repeat_n(b'z', 100_000));
        input.extend(b"\n   \n");
        drain_stderr(std::io::Cursor::new(input), &last);
        let got = last.lock().unwrap().clone().unwrap();
        assert_eq!(got, "z".repeat(MAX_STDERR_LINE));
        let last = Arc::new(Mutex::new(None));
        drain_stderr(
            std::io::Cursor::new(b"a\nssh: connect to host box: refused".to_vec()),
            &last,
        );
        assert_eq!(
            last.lock().unwrap().as_deref(),
            Some("ssh: connect to host box: refused")
        );
    }

    #[test]
    fn lost_reason_prefers_ssh_stdout_message_then_stderr() {
        struct Stderr(Option<String>);
        impl EngineConn for Stderr {
            fn send(&mut self, _: &ClientMsg) -> PvResult<()> {
                Ok(())
            }
            fn recv(&mut self, _: Duration) -> PvResult<Option<DaemonMsg>> {
                Ok(None)
            }
            fn close(&mut self) {}
            fn last_stderr_line(&self) -> Option<String> {
                self.0.clone()
            }
        }
        let garbage = PvError::new(ErrorCode::ProtocolViolation, SSH_STDOUT_GARBAGE);
        let eof = PvError::new(ErrorCode::DaemonUnreachable, "connection closed");
        let with = Stderr(Some("Permission denied".into()));
        assert_eq!(lost_reason(&with, &garbage), SSH_STDOUT_GARBAGE);
        assert_eq!(lost_reason(&with, &eof), "Permission denied");
        assert_eq!(lost_reason(&Stderr(None), &eof), "daemon_unreachable");
        assert_eq!(
            SSH_STDOUT_GARBAGE,
            "unexpected bytes on ssh stdout (check remote shell rc files)"
        );
    }

    #[test]
    fn spawn_engine_rejects_bad_ssh_config() {
        let cfg = |target: &str, bin: &str| EngineConfig {
            name: "mac".into(),
            transport: Transport::Ssh {
                target: target.into(),
                remote_bin: bin.into(),
            },
        };
        let err = spawn_engine(cfg("-oProxyCommand=x", "pvault"), key()).unwrap_err();
        assert_eq!(err.code, ErrorCode::Usage);
        let err = spawn_engine(cfg("box", "pvault;id"), key()).unwrap_err();
        assert_eq!(err.code, ErrorCode::Usage);
        let mut bad_name = cfg("box", "pvault");
        bad_name.name = "Bad Name".into();
        assert_eq!(
            spawn_engine(bad_name, key()).unwrap_err().code,
            ErrorCode::Usage
        );
    }

    #[test]
    fn local_transport_without_daemon_reports_unreachable() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = PvPaths::new(tmp.path().join("pv"), tmp.path().to_path_buf());
        let mut c = LocalConnector::new(paths, None);
        let err = c.connect().err().unwrap();
        assert_eq!(err.code, ErrorCode::DaemonUnreachable);
    }

    #[test]
    fn shutdown_and_dropped_handle_stop_engine() {
        let fake = Fake::new();
        let (h, rx) = start(&fake);
        until_snapshot(&rx);
        h.send(EngineCmd::Shutdown).unwrap();
        // The event channel closes once the engine thread exits.
        let end = Instant::now() + WAIT;
        while rx.recv_timeout(WAIT).is_ok() {
            assert!(Instant::now() < end);
        }
        assert!(h.send(EngineCmd::Reconnect).is_err());

        let fake = Fake::new();
        let (h, rx) = start(&fake);
        until_snapshot(&rx);
        drop(h);
        let end = Instant::now() + WAIT;
        while rx.recv_timeout(WAIT).is_ok() {
            assert!(Instant::now() < end);
        }
    }
}
