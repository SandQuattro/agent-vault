//! Session client of `pvault policy-client`: the transport (local
//! `admin.sock` or `ssh … policy-stdio`), `hello`, the KDF check, the
//! `PNAVPEDT` mutual authentication, MAC'd and sequenced operations, and the
//! single coordinator loop that serves NDJSON commands.
//!
//! The password, `ROOT`, `K_auth` and [`DerivedKeys`] exist only inside
//! [`authenticate`] and are zeroized before it returns; afterwards only
//! `K_sess` is kept.

use std::io::{BufRead, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use zeroize::{Zeroize, Zeroizing};

use crate::approver::engine::{
    drain_stderr_sticky, ssh_args_extra, ssh_program, validate_remote_bin, validate_ssh_target,
};
use crate::ipc::frame::{
    parse_control, read_frame_blocking, write_control, write_frame, FrameType,
};
use crate::ipc::proto::{client_id, ClientMsg, DaemonMsg, Role, PROTO_VERSION};
use crate::paths::PvPaths;
use crate::policy::edit::{apply_tool_edits, ToolEdit, MAX_TOOL_EDITS};
use crate::policy::schema::{validate_tool_lexical, MAX_GLOBAL_POLICY_LEN};
use crate::policy::sign::rewrite_top_level_version;
use crate::policy::toml_lines::parse_policy;
use crate::policy_edit::model::tool_views;
use crate::policy_edit::ndjson::{
    event_line, parse_command, PolicyClientCmd, PolicyClientEvent, FIRST_COMMAND_MUST_BE_INIT,
    INIT_ALREADY_RECEIVED, INVALID_COMMAND, MAX_COMMAND_LINE, SESSION_EXPIRED,
};
use crate::policy_edit::wire::{
    self, pe_client_mac, pe_server_mac, session_key, KdfPin, PeReply, PeRequest,
};
use crate::shim::{self, PeerTrust, STALE_BINARY_MESSAGE};
use crate::vault::format::{derive_keys, derive_root, macs_equal, KdfId};
use crate::{hex_decode, hex_lower, random_array, ErrorCode, PvError, PvResult};

/// Idle interval after which the coordinator sends `ping`.
pub const KEEPALIVE_SECS: u64 = 10;
/// Session lifetime after `ready`.
pub const SESSION_MAX_SECS: u64 = 300;
/// Deadline for every daemon round-trip.
pub const REPLY_DEADLINE_SECS: u64 = 30;
/// Test-only override of the keepalive interval (milliseconds).
pub const TEST_KEEPALIVE_ENV: &str = "PVAULT_TEST_PE_KEEPALIVE_MS";
/// Test-only override of the session lifetime (milliseconds).
pub const TEST_SESSION_MAX_ENV: &str = "PVAULT_TEST_PE_SESSION_MAX_MS";

/// How long [`Conn`]'s drop waits for `ssh` to exit before killing it.
const SSH_EXIT_GRACE: Duration = Duration::from_secs(3);
/// How long the reader waits for `ssh`'s last stderr line before reporting EOF.
const STDERR_SETTLE: Duration = Duration::from_secs(1);

/// Session timing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientTiming {
    pub keepalive: Duration,
    pub session_max: Duration,
    pub reply_deadline: Duration,
}

impl ClientTiming {
    /// The release intervals.
    pub fn production() -> Self {
        Self {
            keepalive: Duration::from_secs(KEEPALIVE_SECS),
            session_max: Duration::from_secs(SESSION_MAX_SECS),
            reply_deadline: Duration::from_secs(REPLY_DEADLINE_SECS),
        }
    }

    /// [`Self::production`], with the `PVAULT_TEST_PE_*_MS` overrides in
    /// test builds only.
    pub fn from_env() -> Self {
        #[allow(unused_mut)]
        let mut t = Self::production();
        #[cfg(any(test, feature = "insecure-test-kdf"))]
        {
            if let Some(d) = env_ms(TEST_KEEPALIVE_ENV) {
                t.keepalive = d;
            }
            if let Some(d) = env_ms(TEST_SESSION_MAX_ENV) {
                t.session_max = d;
            }
        }
        t
    }
}

#[cfg(any(test, feature = "insecure-test-kdf"))]
fn env_ms(name: &str) -> Option<Duration> {
    std::env::var(name)
        .ok()?
        .parse::<u64>()
        .ok()
        .filter(|&ms| ms > 0)
        .map(Duration::from_millis)
}

/// How `policy-client` reaches `admin.sock`.
#[derive(Debug, Clone)]
pub enum Transport {
    /// This host's `admin.sock`; the peer must be the trusted daemon.
    Local { paths: PvPaths },
    /// `ssh <target> <remote_bin> policy-stdio`.
    Ssh { target: String, remote_bin: String },
}

/// Failures of the session client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientError {
    Pv(PvError),
    RateLimited {
        retry_after_secs: u64,
    },
    /// The observed (not the pinned) KDF parameters.
    KdfPinMismatch {
        salt: [u8; 16],
        kdf_id: u8,
    },
    /// The observed (not the pinned) vault ML-KEM-1024 encapsulation key
    /// fingerprint.
    EkPinMismatch {
        ek_fingerprint: [u8; 16],
    },
    SessionExpired,
    /// A plain (un-MAC'd) `error` frame after `ready`.
    Unauthenticated {
        code: ErrorCode,
        message: String,
    },
}

impl From<PvError> for ClientError {
    fn from(e: PvError) -> Self {
        ClientError::Pv(e)
    }
}

impl ClientError {
    /// The NDJSON `error` event for this failure.
    pub fn to_event(&self) -> PolicyClientEvent {
        match self {
            ClientError::Pv(e) => PolicyClientEvent::error(e.code.as_str(), &e.message),
            ClientError::RateLimited { retry_after_secs } => PolicyClientEvent::Error {
                code: ErrorCode::RateLimited.as_str().to_owned(),
                message: format!(
                    "too many failed authentication attempts; retry in {retry_after_secs}s"
                ),
                retry_after_secs: Some(*retry_after_secs),
                salt: None,
                kdf_id: None,
            },
            ClientError::KdfPinMismatch { salt, kdf_id } => PolicyClientEvent::Error {
                code: ErrorCode::KdfPinMismatch.as_str().to_owned(),
                message: "host KDF parameters differ from the pinned values".to_owned(),
                retry_after_secs: None,
                salt: Some(hex_lower(salt)),
                kdf_id: Some(*kdf_id),
            },
            ClientError::EkPinMismatch { .. } => PolicyClientEvent::error(
                crate::ctl::ndjson::EK_PIN_MISMATCH,
                "host vault public key differs from the pinned fingerprint",
            ),
            ClientError::SessionExpired => {
                PolicyClientEvent::error(SESSION_EXPIRED, "policy-edit session expired")
            }
            ClientError::Unauthenticated { code, message } => PolicyClientEvent::error(
                code.as_str(),
                &format!("connection error (unauthenticated): {message}"),
            ),
        }
    }
}

fn pv(code: ErrorCode, message: impl Into<String>) -> ClientError {
    ClientError::Pv(PvError::new(code, message))
}

fn protocol_error(message: &str) -> ClientError {
    pv(ErrorCode::ProtocolError, message)
}

/// A framed connection to the daemon whose inbound frames arrive from a
/// reader thread, so every reply has a deadline.
pub struct Conn {
    writer: Option<Box<dyn Write + Send>>,
    inbound: Receiver<PvResult<DaemonMsg>>,
    reply_deadline: Duration,
    socket: Option<UnixStream>,
    child: Option<Child>,
    stderr: Option<Arc<StderrDiag>>,
}

/// The relay's (`ssh`'s) stderr diagnostics: the last (or sticky) line and
/// whether the drainer has reached EOF.
struct StderrDiag {
    last: Mutex<Option<String>>,
    done: Mutex<bool>,
    cv: Condvar,
}

impl StderrDiag {
    fn new() -> Self {
        Self {
            last: Mutex::new(None),
            done: Mutex::new(false),
            cv: Condvar::new(),
        }
    }

    /// Marks the drainer finished and wakes every [`Self::settle`].
    fn finish(&self) {
        if let Ok(mut done) = self.done.lock() {
            *done = true;
        }
        self.cv.notify_all();
    }

    /// Waits up to `max` for the drainer to record the relay's last words.
    fn settle(&self, max: Duration) {
        if let Ok(done) = self.done.lock() {
            let _ = self.cv.wait_timeout_while(done, max, |d| !*d);
        }
    }

    fn line(&self) -> Option<String> {
        self.last.lock().ok().and_then(|g| g.clone())
    }
}

/// Relay diagnostics that later stderr lines must not overwrite.
fn is_diag_line(line: &str) -> bool {
    line.contains("pvault: daemon_stale_binary:") || line.contains("unrecognized subcommand")
}

impl std::fmt::Debug for Conn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Conn")
            .field("ssh", &self.child.is_some())
            .finish_non_exhaustive()
    }
}

/// Reads frames from `r` into `tx` until EOF or an error (both final);
/// `before_final` runs just before the final error is sent.
fn read_frames<R: Read>(mut r: R, tx: &Sender<PvResult<DaemonMsg>>, before_final: impl FnOnce()) {
    loop {
        let item = match read_frame_blocking(&mut r) {
            Ok(Some(frame)) => parse_control::<DaemonMsg>(&frame),
            Ok(None) => Err(PvError::new(
                ErrorCode::DaemonUnreachable,
                "connection closed",
            )),
            Err(e) => Err(e),
        };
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

fn spawn_named(name: &str, f: impl FnOnce() + Send + 'static) -> PvResult<()> {
    std::thread::Builder::new()
        .name(name.to_owned())
        .spawn(f)
        .map(drop)
        .map_err(|e| PvError::new(ErrorCode::IoError, format!("cannot spawn thread: {e}")))
}

impl Conn {
    /// A connection over an already-verified `stream` (and tests).
    pub(crate) fn from_stream(stream: UnixStream, timing: ClientTiming) -> PvResult<Conn> {
        let reader = stream.try_clone()?;
        let writer = stream.try_clone()?;
        let (tx, inbound) = mpsc::channel();
        spawn_named("pvault-pe-read", move || read_frames(reader, &tx, || {}))?;
        Ok(Conn {
            writer: Some(Box::new(writer)),
            inbound,
            reply_deadline: timing.reply_deadline,
            socket: Some(stream),
            child: None,
            stderr: None,
        })
    }

    /// `ssh … <target> <remote_bin> <remote_args…>` with the relay's stderr
    /// drained into sticky diagnostics.
    pub(crate) fn ssh(
        target: &str,
        remote_bin: &str,
        remote_args: &[&str],
        timing: ClientTiming,
    ) -> PvResult<Conn> {
        validate_ssh_target(target)?;
        validate_remote_bin(remote_bin)?;
        let mut child = Command::new(ssh_program())
            .args(ssh_args_extra(target, remote_bin, remote_args))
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
        let diag = Arc::new(StderrDiag::new());
        let drain_diag = Arc::clone(&diag);
        let read_diag = Arc::clone(&diag);
        let (tx, inbound) = mpsc::channel();
        let spawned = spawn_named("pvault-pe-ssh-stderr", move || {
            drain_stderr_sticky(stderr, &drain_diag.last, is_diag_line);
            drain_diag.finish();
        })
        .and_then(|()| {
            spawn_named("pvault-pe-ssh-read", move || {
                // Let the drainer record ssh's last words first.
                read_frames(stdout, &tx, || read_diag.settle(STDERR_SETTLE))
            })
        });
        if let Err(e) = spawned {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
        Ok(Conn {
            writer: Some(Box::new(stdin)),
            inbound,
            reply_deadline: timing.reply_deadline,
            socket: None,
            child: Some(child),
            stderr: Some(diag),
        })
    }

    /// A transport failure, described by `ssh`'s last (or sticky) stderr
    /// line if any; the relay's `daemon_stale_binary` keeps its code.
    fn transport_error(&self, e: PvError) -> PvError {
        if !matches!(e.code, ErrorCode::DaemonUnreachable | ErrorCode::IoError) {
            return e;
        }
        match self.stderr.as_ref().and_then(|s| s.line()) {
            Some(line) if line.starts_with("pvault: daemon_stale_binary:") => {
                PvError::new(ErrorCode::DaemonStaleBinary, format!("ssh: {line}"))
            }
            Some(line) => PvError::new(ErrorCode::DaemonUnreachable, format!("ssh: {line}")),
            None if e.code == ErrorCode::IoError => PvError::new(
                ErrorCode::DaemonUnreachable,
                format!("connection lost: {}", e.message),
            ),
            None => e,
        }
    }

    /// A write failure: lets the relay's stderr settle first, so a fast
    /// `BrokenPipe` still reports the relay's diagnostic.
    fn write_error(&self, e: PvError) -> PvError {
        if matches!(e.code, ErrorCode::DaemonUnreachable | ErrorCode::IoError) {
            if let Some(d) = &self.stderr {
                d.settle(STDERR_SETTLE);
            }
        }
        self.transport_error(e)
    }

    /// Writes one control message.
    pub(crate) fn send(&mut self, msg: &ClientMsg) -> PvResult<()> {
        let Some(w) = self.writer.as_mut() else {
            return Err(PvError::new(
                ErrorCode::DaemonUnreachable,
                "connection closed",
            ));
        };
        write_control(w, msg).map_err(|e| self.write_error(e))
    }

    /// Writes one `RootKey` frame (only after `ctl_unlock`).
    pub(crate) fn send_root(&mut self, root: &[u8; 32]) -> PvResult<()> {
        let Some(w) = self.writer.as_mut() else {
            return Err(PvError::new(
                ErrorCode::DaemonUnreachable,
                "connection closed",
            ));
        };
        write_frame(w, FrameType::RootKey, root).map_err(|e| self.write_error(e))
    }

    /// The next daemon message within the connection's reply deadline.
    pub(crate) fn recv(&mut self) -> PvResult<DaemonMsg> {
        self.recv_within(self.reply_deadline)
    }

    /// The next daemon message within `deadline`.
    pub(crate) fn recv_within(&mut self, deadline: Duration) -> PvResult<DaemonMsg> {
        match self.inbound.recv_timeout(deadline) {
            Ok(Ok(msg)) => Ok(msg),
            Ok(Err(e)) => Err(self.transport_error(e)),
            Err(RecvTimeoutError::Timeout) => Err(PvError::new(
                ErrorCode::DaemonUnreachable,
                format!("no reply from daemon within {}s", deadline.as_secs()),
            )),
            Err(RecvTimeoutError::Disconnected) => Err(self.transport_error(PvError::new(
                ErrorCode::DaemonUnreachable,
                "connection closed",
            ))),
        }
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        // Closing the writer ends the relay's stdin (ssh) or our half.
        drop(self.writer.take());
        if let Some(s) = self.socket.take() {
            let _ = s.shutdown(Shutdown::Both);
        }
        if let Some(mut child) = self.child.take() {
            let end = Instant::now() + SSH_EXIT_GRACE;
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => return,
                    Ok(None) if Instant::now() < end => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    _ => break,
                }
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// `hello{proto, role: admin}` → `hello_ok`.
pub(crate) fn hello(conn: &mut Conn) -> PvResult<()> {
    conn.send(&ClientMsg::Hello {
        proto: PROTO_VERSION,
        role: Role::Admin,
        client: client_id(),
    })?;
    match conn.recv()? {
        DaemonMsg::HelloOk { proto } if proto == PROTO_VERSION => Ok(()),
        DaemonMsg::Error { code, message } => Err(PvError::new(code, message)),
        _ => Err(PvError::new(
            ErrorCode::ProtocolError,
            "unexpected reply to hello",
        )),
    }
}

/// Connects (verifying the local daemon peer) and says `hello`.
pub fn open(transport: &Transport, timing: ClientTiming) -> PvResult<Conn> {
    let mut conn = match transport {
        Transport::Local { paths } => {
            let sock = paths.admin_sock();
            let stream = UnixStream::connect(&sock).map_err(|e| {
                PvError::new(
                    ErrorCode::DaemonUnreachable,
                    format!("cannot connect to {}: {e}", sock.display()),
                )
            })?;
            let exe = std::env::current_exe().map_err(|e| {
                PvError::new(
                    ErrorCode::IoError,
                    format!("cannot locate own executable: {e}"),
                )
            })?;
            match shim::verify_admin_peer(&stream, paths, &exe)? {
                PeerTrust::Trusted => {}
                PeerTrust::StaleBinary => {
                    return Err(PvError::new(
                        ErrorCode::DaemonStaleBinary,
                        STALE_BINARY_MESSAGE,
                    ))
                }
            }
            Conn::from_stream(stream, timing)?
        }
        Transport::Ssh { target, remote_bin } => {
            Conn::ssh(target, remote_bin, &["policy-stdio"], timing)?
        }
    };
    hello(&mut conn)?;
    Ok(conn)
}

/// A policy-edit challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    pub nonce_s: [u8; 32],
    pub salt: [u8; 16],
    pub kdf_id: u8,
}

/// `policy_edit_auth_init` → the challenge.
pub fn auth_init(conn: &mut Conn) -> Result<Challenge, ClientError> {
    conn.send(&ClientMsg::PolicyEditAuthInit)?;
    match conn.recv()? {
        DaemonMsg::PolicyEditChallenge {
            nonce_s,
            salt,
            kdf_id,
        } => {
            let bad = |_| protocol_error("malformed policy-edit challenge");
            Ok(Challenge {
                nonce_s: hex_decode::<32>(&nonce_s).map_err(bad)?,
                salt: hex_decode::<16>(&salt).map_err(bad)?,
                kdf_id,
            })
        }
        DaemonMsg::RateLimited { retry_after_secs } => {
            Err(ClientError::RateLimited { retry_after_secs })
        }
        DaemonMsg::Error { code, message } => Err(pv(code, message)),
        _ => Err(protocol_error("unexpected reply to policy_edit_auth_init")),
    }
}

/// Checks the challenge's KDF parameters before any derivation: the id
/// must be supported by this build and, with a pin, match it exactly.
pub fn check_kdf(ch: &Challenge, pin: Option<&KdfPin>) -> Result<KdfId, ClientError> {
    check_kdf_params(&ch.salt, ch.kdf_id, pin)
}

/// [`check_kdf`] on raw challenge values (shared with `ctl-client`).
pub(crate) fn check_kdf_params(
    salt: &[u8; 16],
    kdf_id: u8,
    pin: Option<&KdfPin>,
) -> Result<KdfId, ClientError> {
    let kdf = KdfId::from_byte(kdf_id)?;
    if let Some(pin) = pin {
        if pin.salt != *salt || pin.kdf_id != kdf_id {
            return Err(ClientError::KdfPinMismatch {
                salt: *salt,
                kdf_id,
            });
        }
    }
    Ok(kdf)
}

/// Mutual authentication. The password, `ROOT` and [`DerivedKeys`] are
/// zeroized before this returns; the session keeps only `K_sess`.
///
/// [`DerivedKeys`]: crate::vault::format::DerivedKeys
pub fn authenticate(
    mut conn: Conn,
    ch: &Challenge,
    kdf: KdfId,
    password: Zeroizing<Vec<u8>>,
) -> Result<Session, ClientError> {
    let keys = {
        let pw = std::str::from_utf8(&password)
            .map_err(|_| pv(ErrorCode::InvalidRequest, "password is not UTF-8"))?;
        let root = derive_root(pw, &ch.salt, kdf)?;
        derive_keys(&root)
    };
    drop(password);
    let nonce_c: [u8; 32] = random_array()?;
    let client_mac = pe_client_mac(&keys.k_auth, &ch.nonce_s, &nonce_c);
    conn.send(&ClientMsg::PolicyEditAuthResponse {
        nonce_c: hex_lower(&nonce_c),
        client_mac: hex_lower(&client_mac),
    })?;
    let untrusted = || {
        pv(
            ErrorCode::AdminSocketUntrusted,
            "daemon failed policy-edit authentication",
        )
    };
    match conn.recv()? {
        DaemonMsg::PolicyEditAuthOk { server_mac } => {
            let got = hex_decode::<32>(&server_mac).map_err(|_| untrusted())?;
            if !macs_equal(&got, &pe_server_mac(&keys.k_auth, &ch.nonce_s, &nonce_c)) {
                return Err(untrusted());
            }
        }
        DaemonMsg::RateLimited { retry_after_secs } => {
            return Err(ClientError::RateLimited { retry_after_secs })
        }
        DaemonMsg::Error { code, message } => return Err(pv(code, message)),
        _ => {
            return Err(protocol_error(
                "unexpected reply to policy_edit_auth_response",
            ))
        }
    }
    let k_sess = session_key(&keys.k_auth, &ch.nonce_s, &nonce_c);
    drop(keys);
    Ok(Session {
        timing: ClientTiming {
            reply_deadline: conn.reply_deadline,
            ..ClientTiming::production()
        },
        conn,
        k_sess,
        next_seq: 1,
        ready_at: Instant::now(),
        previewed: None,
    })
}

/// The result of op `read`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loaded {
    pub policy_bytes: Vec<u8>,
    pub pair_digest: String,
    pub version: u64,
    pub stored_counter: u64,
    pub signer: String,
    pub secrets: Vec<String>,
    pub secrets_truncated: bool,
}

/// The `loaded` event for `l`, built with the path-free `parse_policy`
/// (never `parse_global_policy`, which would touch this host's filesystem).
pub fn loaded_event(l: &Loaded) -> Result<PolicyClientEvent, ClientError> {
    let text = std::str::from_utf8(&l.policy_bytes)
        .map_err(|_| pv(ErrorCode::PolicyInvalid, "policy.toml is not UTF-8"))?;
    let tools = tool_views(&parse_policy(text)?)?;
    Ok(PolicyClientEvent::Loaded {
        base_pair_digest: l.pair_digest.clone(),
        version: l.version,
        stored_counter: l.stored_counter,
        signer: l.signer.clone(),
        tools,
        secrets: l.secrets.clone(),
        secrets_truncated: l.secrets_truncated,
    })
}

/// An authenticated policy-edit session.
pub struct Session {
    conn: Conn,
    k_sess: Zeroizing<[u8; 32]>,
    next_seq: u64,
    ready_at: Instant,
    timing: ClientTiming,
    /// blake3 of the last previewed candidate.
    previewed: Option<[u8; 32]>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("next_seq", &self.next_seq)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// Sets the keepalive / lifetime (the reply deadline stays the
    /// connection's).
    pub fn set_timing(&mut self, timing: ClientTiming) {
        self.timing = ClientTiming {
            reply_deadline: self.conn.reply_deadline,
            ..timing
        };
    }

    /// One MAC'd round-trip with the next `seq`.
    fn call(&mut self, req: &PeRequest) -> Result<PeReply, ClientError> {
        let msg = wire::seal_request(&self.k_sess, self.next_seq, req)?;
        self.conn.send(&msg)?;
        let reply = match self.conn.recv()? {
            DaemonMsg::PolicyEditReply { seq, body_b64, mac } => {
                wire::open_reply(&self.k_sess, self.next_seq, seq, &body_b64, &mac)?
            }
            DaemonMsg::Error { code, message } => {
                return Err(ClientError::Unauthenticated { code, message })
            }
            DaemonMsg::RateLimited { retry_after_secs } => {
                return Err(ClientError::RateLimited { retry_after_secs })
            }
            _ => {
                return Err(protocol_error(
                    "unexpected daemon message in a policy-edit session",
                ))
            }
        };
        self.next_seq += 1;
        match reply {
            PeReply::Error { code, message } => Err(pv(code, message)),
            other => Ok(other),
        }
    }

    /// Op `read`.
    pub fn read(&mut self) -> Result<Loaded, ClientError> {
        match self.call(&PeRequest::Read {})? {
            PeReply::Read {
                policy_b64,
                pair_digest,
                version,
                stored_counter,
                signer,
                secrets,
                secrets_truncated,
            } => Ok(Loaded {
                policy_bytes: BASE64_STANDARD
                    .decode(policy_b64)
                    .map_err(|_| protocol_error("policy-edit read is not valid Base64"))?,
                pair_digest,
                version,
                stored_counter,
                signer,
                secrets,
                secrets_truncated,
            }),
            _ => Err(protocol_error("unexpected reply to policy-edit read")),
        }
    }

    /// Builds the candidate from a fresh `read` and previews it.
    pub fn preview(
        &mut self,
        base_pair_digest: &str,
        edits: &[ToolEdit],
    ) -> Result<PolicyClientEvent, ClientError> {
        if edits.is_empty() || edits.len() > MAX_TOOL_EDITS {
            return Err(pv(
                ErrorCode::InvalidRequest,
                "preview needs 1 to 64 tool edits",
            ));
        }
        let base = self.read()?;
        if base.pair_digest != base_pair_digest {
            return Err(pv(
                ErrorCode::PolicyConflict,
                "the global policy changed since it was loaded; reload",
            ));
        }
        let next = base
            .stored_counter
            .checked_add(1)
            .ok_or_else(|| pv(ErrorCode::PolicyInvalid, "policy version overflow"))?;
        let base_text = std::str::from_utf8(&base.policy_bytes)
            .map_err(|_| pv(ErrorCode::PolicyInvalid, "policy.toml is not UTF-8"))?;
        let edited = apply_tool_edits(base_text, edits)?;
        let policy = parse_policy(&edited)?;
        for e in edits {
            let rule = policy.tools.get(&e.tool).ok_or_else(|| {
                pv(
                    ErrorCode::ToolNotConfigured,
                    format!(
                        "tool '{}' is not configured",
                        crate::tty::escape_display(&e.tool)
                    ),
                )
            })?;
            validate_tool_lexical(&e.tool, rule)?;
        }
        let candidate = rewrite_top_level_version(edited.as_bytes(), next)?;
        if candidate.len() > MAX_GLOBAL_POLICY_LEN {
            return Err(pv(
                ErrorCode::PolicyInvalid,
                format!("candidate policy exceeds {MAX_GLOBAL_POLICY_LEN} bytes"),
            ));
        }
        let want = *blake3::hash(&candidate).as_bytes();
        match self.call(&PeRequest::Preview {
            base_pair_digest: base_pair_digest.to_owned(),
            candidate_b64: BASE64_STANDARD.encode(&candidate),
        })? {
            PeReply::Preview {
                digest,
                version,
                baseline,
                diff,
                warnings,
            } => {
                if digest != hex_lower(&want) || version != next {
                    return Err(protocol_error(
                        "daemon preview does not match the candidate",
                    ));
                }
                self.previewed = Some(want);
                Ok(PolicyClientEvent::Preview {
                    digest,
                    version,
                    baseline,
                    diff,
                    warnings,
                })
            }
            _ => Err(protocol_error("unexpected reply to policy-edit preview")),
        }
    }

    /// Op `commit` of the previewed candidate only.
    pub fn commit(&mut self, digest: &str) -> Result<PolicyClientEvent, ClientError> {
        if self.previewed.map(|d| hex_lower(&d)).as_deref() != Some(digest) {
            return Err(pv(
                ErrorCode::InvalidRequest,
                "commit digest does not match the previewed candidate",
            ));
        }
        match self.call(&PeRequest::Commit {
            digest: digest.to_owned(),
        })? {
            PeReply::Commit {
                version,
                pair_digest,
            } => {
                self.previewed = None;
                Ok(PolicyClientEvent::Committed {
                    version,
                    pair_digest,
                })
            }
            _ => Err(protocol_error("unexpected reply to policy-edit commit")),
        }
    }

    /// Op `ping` (keepalive).
    pub fn ping(&mut self) -> Result<(), ClientError> {
        match self.call(&PeRequest::Ping {})? {
            PeReply::Pong {} => Ok(()),
            _ => Err(protocol_error("unexpected reply to policy-edit ping")),
        }
    }

    /// Whether the session lifetime has passed at `now`.
    pub fn expired(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.ready_at) >= self.timing.session_max
    }

    /// Time until expiry at `now`.
    fn time_left(&self, now: Instant) -> Duration {
        self.timing
            .session_max
            .saturating_sub(now.saturating_duration_since(self.ready_at))
    }
}

// ---------------------------------------------------------------------------
// Coordinator.
// ---------------------------------------------------------------------------

/// One stdin item for the coordinator.
type CmdItem = Result<PolicyClientCmd, PolicyClientEvent>;

fn invalid_command() -> PolicyClientEvent {
    PolicyClientEvent::error(ErrorCode::InvalidRequest.as_str(), INVALID_COMMAND)
}

/// Reads one line of at most `max_len` bytes (without its `\n`) into the
/// caller's preallocated zeroized buffer (capacity `>= max_len + 1`, so
/// `read_until` never reallocates and leaves unzeroized slices behind).
///
/// `None` at EOF or on a read error; `Some(true)` with the line in `buf`;
/// `Some(false)` when the line is too long (`buf` is zeroized and the rest
/// of the line is never read).
pub(crate) fn read_bounded_line(
    r: &mut impl BufRead,
    buf: &mut Zeroizing<Vec<u8>>,
    max_len: usize,
) -> Option<bool> {
    buf.zeroize();
    let n = r
        .by_ref()
        .take(max_len as u64 + 1)
        .read_until(b'\n', buf)
        .ok()?;
    if n == 0 {
        return None;
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
    } else if buf.len() > max_len {
        buf.zeroize();
        return Some(false);
    }
    Some(true)
}

/// Reads one line of at most [`MAX_COMMAND_LINE`] bytes (see
/// [`read_bounded_line`]) and parses it; `None` at EOF or on a read error.
fn read_command(r: &mut impl BufRead, buf: &mut Zeroizing<Vec<u8>>) -> Option<CmdItem> {
    if !read_bounded_line(r, buf, MAX_COMMAND_LINE)? {
        // Every error is fatal: the rest of the line is never read.
        return Some(Err(invalid_command()));
    }
    let item = std::str::from_utf8(buf)
        .map_err(|_| invalid_command())
        .and_then(parse_command);
    buf.zeroize();
    Some(item)
}

/// Hex of the password into a zeroized buffer.
pub(crate) fn decode_password_hex(s: &str) -> Option<Zeroizing<Vec<u8>>> {
    fn nibble(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    }
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(b.len() / 2));
    for [hi, lo] in b.as_chunks::<2>().0 {
        out.push(nibble(*hi)? << 4 | nibble(*lo)?);
    }
    Some(out)
}

/// Writes `line` verbatim (the caller includes the `\n`) and flushes.
pub(crate) fn write_ndjson_line(out: &mut impl Write, line: &str) -> bool {
    out.write_all(line.as_bytes())
        .and_then(|()| out.flush())
        .is_ok()
}

/// Writes `ev` as one NDJSON line and flushes.
fn emit(out: &mut impl Write, ev: &PolicyClientEvent) -> bool {
    write_ndjson_line(out, &event_line(ev))
}

/// Emits the fatal `error` event; the exit code is `1`.
fn fail(out: &mut impl Write, ev: &PolicyClientEvent) -> u8 {
    emit(out, ev);
    1
}

/// The `policy-client` loop: `init` → `kdf` → `ready`, then commands until
/// stdin EOF (`0`) or the first `error` event (`1`). One loop owns the
/// transport and `seq`; idle periods send `ping`.
pub fn run_coordinator(
    transport: Transport,
    pin: Option<KdfPin>,
    timing: ClientTiming,
    input: impl BufRead + Send + 'static,
    out: &mut impl Write,
) -> u8 {
    coordinate(|| open(&transport, timing), pin, timing, input, out)
}

fn coordinate(
    connect: impl FnOnce() -> PvResult<Conn>,
    pin: Option<KdfPin>,
    timing: ClientTiming,
    mut input: impl BufRead + Send + 'static,
    out: &mut impl Write,
) -> u8 {
    let (tx, rx) = mpsc::channel::<CmdItem>();
    let reader = std::thread::Builder::new()
        .name("pvault-pe-stdin".to_owned())
        .spawn(move || {
            let mut buf = Zeroizing::new(Vec::with_capacity(MAX_COMMAND_LINE + 1));
            while let Some(item) = read_command(&mut input, &mut buf) {
                let fatal = item.is_err();
                if tx.send(item).is_err() || fatal {
                    return;
                }
            }
        });
    if let Err(e) = reader {
        return fail(
            out,
            &PolicyClientEvent::error(
                ErrorCode::IoError.as_str(),
                &format!("cannot spawn thread: {e}"),
            ),
        );
    }

    let password_hex = match rx.recv() {
        Err(_) => return 0,
        Ok(Ok(PolicyClientCmd::Init { password_hex })) => password_hex,
        Ok(Ok(_)) => {
            return fail(
                out,
                &PolicyClientEvent::error(
                    ErrorCode::InvalidRequest.as_str(),
                    FIRST_COMMAND_MUST_BE_INIT,
                ),
            )
        }
        Ok(Err(ev)) => return fail(out, &ev),
    };
    let Some(password) = decode_password_hex(&password_hex) else {
        return fail(
            out,
            &PolicyClientEvent::error(
                ErrorCode::InvalidRequest.as_str(),
                "password_hex is not valid hex",
            ),
        );
    };
    drop(password_hex);

    let mut session = match handshake(connect, pin, password, out) {
        Ok(s) => s,
        Err(e) => return fail(out, &e.to_event()),
    };
    session.set_timing(timing);
    if !emit(out, &PolicyClientEvent::Ready {}) {
        return 1;
    }

    loop {
        let now = Instant::now();
        if session.expired(now) {
            return fail(out, &ClientError::SessionExpired.to_event());
        }
        let wait = timing.keepalive.min(session.time_left(now));
        let result = match rx.recv_timeout(wait) {
            Ok(Ok(PolicyClientCmd::Load {})) => session
                .read()
                .and_then(|l| loaded_event(&l))
                .map(|ev| vec![ev]),
            Ok(Ok(PolicyClientCmd::Preview {
                base_pair_digest,
                edits,
            })) => session
                .preview(&base_pair_digest, &edits)
                .map(|ev| vec![ev]),
            Ok(Ok(PolicyClientCmd::Commit { digest })) => match session.commit(&digest) {
                Ok(committed) => {
                    // Emit `committed` before the refresh so a failing
                    // `read` cannot hide the commit.
                    if !emit(out, &committed) {
                        return 1;
                    }
                    session
                        .read()
                        .and_then(|l| loaded_event(&l))
                        .map(|ev| vec![ev])
                }
                Err(e) => Err(e),
            },
            Ok(Ok(PolicyClientCmd::Init { .. })) => {
                return fail(
                    out,
                    &PolicyClientEvent::error(
                        ErrorCode::InvalidRequest.as_str(),
                        INIT_ALREADY_RECEIVED,
                    ),
                )
            }
            Ok(Err(ev)) => return fail(out, &ev),
            Err(RecvTimeoutError::Timeout) => {
                if session.expired(Instant::now()) {
                    continue;
                }
                session.ping().map(|()| Vec::new())
            }
            Err(RecvTimeoutError::Disconnected) => return 0,
        };
        match result {
            Ok(events) => {
                for ev in &events {
                    if !emit(out, ev) {
                        return 1;
                    }
                }
            }
            Err(e) => return fail(out, &e.to_event()),
        }
    }
}

/// Connect, challenge, `kdf` event, KDF check, authenticate.
fn handshake(
    connect: impl FnOnce() -> PvResult<Conn>,
    pin: Option<KdfPin>,
    password: Zeroizing<Vec<u8>>,
    out: &mut impl Write,
) -> Result<Session, ClientError> {
    let mut conn = connect()?;
    let ch = auth_init(&mut conn)?;
    emit(
        out,
        &PolicyClientEvent::Kdf {
            salt: hex_lower(&ch.salt),
            kdf_id: ch.kdf_id,
        },
    );
    let kdf = check_kdf(&ch, pin.as_ref())?;
    authenticate(conn, &ch, kdf, password)
}

#[cfg(test)]
mod tests {
    use std::thread::JoinHandle;

    use super::*;
    use crate::policy_edit::model::tool_rules_from;
    use crate::policy_edit::ndjson::tests::FIXTURE;
    use crate::policy_edit::wire::{open_request, seal_reply};

    const SALT: [u8; 16] = [0x5a; 16];
    const FAST: u8 = 0xFE;
    const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const BASE_DIGEST: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    fn base_policy() -> String {
        format!(
            "schema = 1\nversion = 1\n\n[tools.gh]\nexec = \"/usr/bin/gh\"\nsha256 = \"{SHA}\"\n\
             preset = \"gh\"\n\n[tools.gh.args]\ndeny_options = [\"--web\"]\n"
        )
    }

    fn timing() -> ClientTiming {
        ClientTiming {
            keepalive: Duration::from_secs(10),
            session_max: Duration::from_secs(300),
            reply_deadline: Duration::from_secs(10),
        }
    }

    /// The scripted daemon end of a `UnixStream::pair()`.
    struct Mock {
        s: UnixStream,
        k_auth: Zeroizing<[u8; 32]>,
        k_sess: Option<Zeroizing<[u8; 32]>>,
        seq: u64,
    }

    impl Mock {
        fn new(s: UnixStream) -> Self {
            let rk = derive_root("pw", &SALT, KdfId::FastTest).unwrap();
            Self {
                s,
                k_auth: derive_keys(&rk).k_auth,
                k_sess: None,
                seq: 1,
            }
        }

        /// The next client message, `None` at EOF.
        fn try_recv(&mut self) -> Option<ClientMsg> {
            read_frame_blocking(&mut self.s)
                .unwrap()
                .map(|f| parse_control(&f).unwrap())
        }

        fn recv(&mut self) -> ClientMsg {
            self.try_recv().expect("client closed")
        }

        fn send(&mut self, m: &DaemonMsg) {
            write_control(&mut self.s, m).unwrap();
        }

        fn hello(&mut self) {
            assert!(matches!(self.recv(), ClientMsg::Hello { .. }));
            self.send(&DaemonMsg::HelloOk {
                proto: PROTO_VERSION,
            });
        }

        /// `hello` and a challenge; returns `nonce_s`.
        fn challenge(&mut self, kdf_id: u8) -> [u8; 32] {
            self.hello();
            assert!(matches!(self.recv(), ClientMsg::PolicyEditAuthInit));
            let nonce_s = [0x77u8; 32];
            self.send(&DaemonMsg::PolicyEditChallenge {
                nonce_s: hex_lower(&nonce_s),
                salt: hex_lower(&SALT),
                kdf_id,
            });
            nonce_s
        }

        /// Verifies the client MAC; answers with `server_mac` (tampered
        /// when `tamper`).
        fn accept(&mut self, nonce_s: [u8; 32], tamper: bool) {
            let ClientMsg::PolicyEditAuthResponse {
                nonce_c,
                client_mac,
            } = self.recv()
            else {
                panic!("expected policy_edit_auth_response");
            };
            let nonce_c = hex_decode::<32>(&nonce_c).unwrap();
            assert_eq!(
                hex_decode::<32>(&client_mac).unwrap(),
                pe_client_mac(&self.k_auth, &nonce_s, &nonce_c)
            );
            let mut mac = pe_server_mac(&self.k_auth, &nonce_s, &nonce_c);
            if tamper {
                mac[0] ^= 1;
            }
            self.k_sess = Some(session_key(&self.k_auth, &nonce_s, &nonce_c));
            self.send(&DaemonMsg::PolicyEditAuthOk {
                server_mac: hex_lower(&mac),
            });
        }

        fn handshake(&mut self) {
            let nonce_s = self.challenge(FAST);
            self.accept(nonce_s, false);
        }

        fn k(&self) -> [u8; 32] {
            **self.k_sess.as_ref().unwrap()
        }

        /// The next MAC-verified request.
        fn req(&mut self) -> PeRequest {
            let ClientMsg::PolicyEdit { seq, body_b64, mac } = self.recv() else {
                panic!("expected policy_edit");
            };
            let body = open_request(&self.k(), self.seq, seq, &body_b64, &mac).unwrap();
            serde_json::from_slice(&body).unwrap()
        }

        fn reply(&mut self, r: &PeReply) {
            let msg = seal_reply(&self.k(), self.seq, r).unwrap();
            self.seq += 1;
            self.send(&msg);
        }

        fn read_reply(&mut self, policy: &str, pair: &str, stored: u64) {
            assert!(matches!(self.req(), PeRequest::Read {}));
            self.reply(&PeReply::Read {
                policy_b64: BASE64_STANDARD.encode(policy),
                pair_digest: pair.to_owned(),
                version: stored,
                stored_counter: stored,
                signer: "1A2B".into(),
                secrets: vec![],
                secrets_truncated: false,
            });
        }

        /// Asserts the client sends nothing more.
        fn expect_eof(&mut self) {
            assert!(self.try_recv().is_none(), "client sent another message");
        }
    }

    /// A client connection and the mock daemon running `script`.
    fn with_mock(script: impl FnOnce(&mut Mock) + Send + 'static) -> (Conn, JoinHandle<()>) {
        let (a, b) = UnixStream::pair().unwrap();
        let h = std::thread::spawn(move || script(&mut Mock::new(b)));
        (Conn::from_stream(a, timing()).unwrap(), h)
    }

    fn password() -> Zeroizing<Vec<u8>> {
        Zeroizing::new(b"pw".to_vec())
    }

    /// An authenticated session against `script` (run after the handshake).
    fn session(script: impl FnOnce(&mut Mock) + Send + 'static) -> (Session, JoinHandle<()>) {
        let (mut conn, h) = with_mock(move |m| {
            m.handshake();
            script(m);
        });
        hello(&mut conn).unwrap();
        let ch = auth_init(&mut conn).unwrap();
        let kdf = check_kdf(&ch, None).unwrap();
        (authenticate(conn, &ch, kdf, password()).unwrap(), h)
    }

    fn gh_edit(deny: &[&str]) -> ToolEdit {
        let policy = parse_policy(&base_policy()).unwrap();
        let mut rules = tool_rules_from(&policy.tools["gh"]);
        rules.args.deny_options = deny.iter().map(|s| (*s).to_owned()).collect();
        ToolEdit {
            tool: "gh".into(),
            rules,
        }
    }

    fn code_of<T: std::fmt::Debug>(r: Result<T, ClientError>) -> ErrorCode {
        match r.unwrap_err() {
            ClientError::Pv(e) => e.code,
            other => panic!("expected Pv, got {other:?}"),
        }
    }

    /// Mock: read → preview answered by `answer(candidate)`.
    fn preview_script(
        answer: impl FnOnce(&[u8]) -> PeReply + Send + 'static,
    ) -> impl FnOnce(&mut Mock) + Send + 'static {
        move |m| {
            m.read_reply(&base_policy(), BASE_DIGEST, 1);
            let PeRequest::Preview {
                base_pair_digest,
                candidate_b64,
            } = m.req()
            else {
                panic!("expected preview");
            };
            assert_eq!(base_pair_digest, BASE_DIGEST);
            let candidate = BASE64_STANDARD.decode(candidate_b64).unwrap();
            let r = answer(&candidate);
            m.reply(&r);
        }
    }

    fn preview_reply(digest: String, version: u64) -> PeReply {
        PeReply::Preview {
            digest,
            version,
            baseline: "available".into(),
            diff: vec![],
            warnings: vec![],
        }
    }

    #[test]
    fn mock_daemon_happy_preview_and_commit() {
        let (mut s, h) = session(|m| {
            preview_script(|c| {
                let text = std::str::from_utf8(c).unwrap();
                assert!(text.contains("version = 2\n"), "{text}");
                assert!(
                    text.contains("deny_options = [\"--web\", \"-w\"]"),
                    "{text}"
                );
                preview_reply(hex_lower(blake3::hash(c).as_bytes()), 2)
            })(m);
            let PeRequest::Commit { digest } = m.req() else {
                panic!("expected commit");
            };
            m.reply(&PeReply::Commit {
                version: 2,
                pair_digest: digest,
            });
            assert!(matches!(m.req(), PeRequest::Ping {}));
            m.reply(&PeReply::Pong {});
        });
        let PolicyClientEvent::Preview {
            digest, version, ..
        } = s
            .preview(BASE_DIGEST, &[gh_edit(&["--web", "-w"])])
            .unwrap()
        else {
            panic!("expected preview");
        };
        assert_eq!(version, 2);
        assert!(matches!(
            s.commit(&digest).unwrap(),
            PolicyClientEvent::Committed { version: 2, .. }
        ));
        // `previewed` is cleared by a commit.
        assert_eq!(code_of(s.commit(&digest)), ErrorCode::InvalidRequest);
        s.ping().unwrap();
        drop(s);
        h.join().unwrap();
    }

    #[test]
    fn mock_daemon_digest_mismatch_is_protocol_error() {
        let (mut s, h) = session(preview_script(|_| preview_reply("00".repeat(32), 2)));
        let err = s.preview(BASE_DIGEST, &[gh_edit(&["-w"])]).unwrap_err();
        assert_eq!(
            err,
            pv(
                ErrorCode::ProtocolError,
                "daemon preview does not match the candidate"
            )
        );
        assert_eq!(
            code_of(s.commit(&"00".repeat(32))),
            ErrorCode::InvalidRequest
        );
        drop(s);
        h.join().unwrap();
    }

    #[test]
    fn mock_daemon_version_mismatch_is_protocol_error() {
        let (mut s, h) = session(preview_script(|c| {
            preview_reply(hex_lower(blake3::hash(c).as_bytes()), 3)
        }));
        assert_eq!(
            code_of(s.preview(BASE_DIGEST, &[gh_edit(&["-w"])])),
            ErrorCode::ProtocolError
        );
        drop(s);
        h.join().unwrap();
    }

    #[test]
    fn kdf_pin_mismatch_before_derivation() {
        let (mut conn, h) = with_mock(|m| {
            m.challenge(FAST);
            // No `policy_edit_auth_response` ever arrives.
            m.expect_eof();
        });
        hello(&mut conn).unwrap();
        let ch = auth_init(&mut conn).unwrap();
        assert_eq!(ch.salt, SALT);
        for pin in [
            KdfPin {
                salt: [0; 16],
                kdf_id: FAST,
            },
            KdfPin {
                salt: SALT,
                kdf_id: 0x01,
            },
        ] {
            assert_eq!(
                check_kdf(&ch, Some(&pin)).unwrap_err(),
                ClientError::KdfPinMismatch {
                    salt: SALT,
                    kdf_id: FAST
                }
            );
        }
        let ok = KdfPin {
            salt: SALT,
            kdf_id: FAST,
        };
        assert_eq!(check_kdf(&ch, Some(&ok)).unwrap(), KdfId::FastTest);
        drop(conn);
        h.join().unwrap();
    }

    #[test]
    fn unknown_kdf_id_invalid_request() {
        let (mut conn, h) = with_mock(|m| {
            m.challenge(0x07);
            m.expect_eof();
        });
        hello(&mut conn).unwrap();
        let ch = auth_init(&mut conn).unwrap();
        let err = check_kdf(&ch, None).unwrap_err();
        assert_eq!(
            err,
            pv(ErrorCode::InvalidRequest, "unsupported kdf id 0x07")
        );
        // Checked before the pin.
        let pin = KdfPin {
            salt: [0; 16],
            kdf_id: 1,
        };
        assert_eq!(check_kdf(&ch, Some(&pin)).unwrap_err(), err);
        drop(conn);
        h.join().unwrap();
    }

    #[test]
    fn server_mac_mismatch_admin_socket_untrusted() {
        let (mut conn, h) = with_mock(|m| {
            let nonce_s = m.challenge(FAST);
            m.accept(nonce_s, true);
            m.expect_eof();
        });
        hello(&mut conn).unwrap();
        let ch = auth_init(&mut conn).unwrap();
        let kdf = check_kdf(&ch, None).unwrap();
        let err = authenticate(conn, &ch, kdf, password()).unwrap_err();
        assert_eq!(
            err,
            pv(
                ErrorCode::AdminSocketUntrusted,
                "daemon failed policy-edit authentication"
            )
        );
        h.join().unwrap();
    }

    #[test]
    fn non_utf8_password_invalid_request() {
        let (mut conn, h) = with_mock(|m| {
            m.challenge(FAST);
            m.expect_eof();
        });
        hello(&mut conn).unwrap();
        let ch = auth_init(&mut conn).unwrap();
        let kdf = check_kdf(&ch, None).unwrap();
        let err = authenticate(conn, &ch, kdf, Zeroizing::new(vec![0xff, 0xfe])).unwrap_err();
        assert_eq!(err, pv(ErrorCode::InvalidRequest, "password is not UTF-8"));
        h.join().unwrap();
    }

    #[test]
    fn reply_seq_or_mac_tamper_protocol_violation() {
        // A reply with the wrong seq.
        let (mut s, h) = session(|m| {
            assert!(matches!(m.req(), PeRequest::Ping {}));
            let msg = seal_reply(&m.k(), m.seq + 1, &PeReply::Pong {}).unwrap();
            m.send(&msg);
        });
        assert_eq!(code_of(s.ping()), ErrorCode::ProtocolViolation);
        drop(s);
        h.join().unwrap();

        // A reply with a flipped MAC byte.
        let (mut s, h) = session(|m| {
            assert!(matches!(m.req(), PeRequest::Ping {}));
            let DaemonMsg::PolicyEditReply { seq, body_b64, mac } =
                seal_reply(&m.k(), m.seq, &PeReply::Pong {}).unwrap()
            else {
                panic!("not a reply");
            };
            let mut bad = hex_decode::<32>(&mac).unwrap();
            bad[5] ^= 0x40;
            m.send(&DaemonMsg::PolicyEditReply {
                seq,
                body_b64,
                mac: hex_lower(&bad),
            });
        });
        assert_eq!(code_of(s.ping()), ErrorCode::ProtocolViolation);
        drop(s);
        h.join().unwrap();

        // A plain error frame after `ready` is unauthenticated.
        let (mut s, h) = session(|m| {
            assert!(matches!(m.req(), PeRequest::Ping {}));
            m.send(&DaemonMsg::Error {
                code: ErrorCode::ProtocolViolation,
                message: "policy-edit mac mismatch".into(),
            });
        });
        let err = s.ping().unwrap_err();
        assert_eq!(
            err.to_event(),
            PolicyClientEvent::error(
                "protocol_violation",
                "connection error (unauthenticated): policy-edit mac mismatch"
            )
        );
        drop(s);
        h.join().unwrap();
    }

    #[test]
    fn macd_error_reply_keeps_daemon_code() {
        let (mut s, h) = session(|m| {
            assert!(matches!(m.req(), PeRequest::Read {}));
            m.reply(&PeReply::Error {
                code: ErrorCode::VaultLocked,
                message: "vault was locked since this session started".into(),
            });
        });
        assert_eq!(
            s.read().unwrap_err(),
            pv(
                ErrorCode::VaultLocked,
                "vault was locked since this session started"
            )
        );
        drop(s);
        h.join().unwrap();
    }

    #[test]
    fn preview_requires_1_to_64_edits() {
        let (mut s, h) = session(|m| m.expect_eof());
        let err = s.preview(BASE_DIGEST, &[]).unwrap_err();
        assert_eq!(
            err,
            pv(
                ErrorCode::InvalidRequest,
                "preview needs 1 to 64 tool edits"
            )
        );
        let many: Vec<ToolEdit> = (0..65)
            .map(|i| ToolEdit {
                tool: format!("t{i}"),
                ..gh_edit(&[])
            })
            .collect();
        assert_eq!(s.preview(BASE_DIGEST, &many).unwrap_err(), err);
        drop(s);
        h.join().unwrap();
    }

    #[test]
    fn preview_conflict_when_pair_digest_changed() {
        let (mut s, h) = session(|m| {
            m.read_reply(&base_policy(), &"22".repeat(32), 1);
            m.expect_eof();
        });
        assert_eq!(
            s.preview(BASE_DIGEST, &[gh_edit(&["-w"])]).unwrap_err(),
            pv(
                ErrorCode::PolicyConflict,
                "the global policy changed since it was loaded; reload"
            )
        );
        drop(s);
        h.join().unwrap();
    }

    #[test]
    fn commit_requires_previewed_digest() {
        let (mut s, h) = session(|m| {
            preview_script(|c| preview_reply(hex_lower(blake3::hash(c).as_bytes()), 2))(m);
            m.expect_eof();
        });
        let err = s.commit(&"ab".repeat(32)).unwrap_err();
        assert_eq!(
            err,
            pv(
                ErrorCode::InvalidRequest,
                "commit digest does not match the previewed candidate"
            )
        );
        let PolicyClientEvent::Preview { digest, .. } =
            s.preview(BASE_DIGEST, &[gh_edit(&["-w"])]).unwrap()
        else {
            panic!("expected preview");
        };
        let mut other = hex_decode::<32>(&digest).unwrap();
        other[0] ^= 1;
        assert_eq!(s.commit(&hex_lower(&other)).unwrap_err(), err);
        drop(s);
        h.join().unwrap();
    }

    #[test]
    fn version_overflow_policy_invalid() {
        let (mut s, h) = session(|m| {
            m.read_reply(&base_policy(), BASE_DIGEST, u64::MAX);
            m.expect_eof();
        });
        assert_eq!(
            s.preview(BASE_DIGEST, &[gh_edit(&["-w"])]).unwrap_err(),
            pv(ErrorCode::PolicyInvalid, "policy version overflow")
        );
        drop(s);
        h.join().unwrap();
    }

    #[test]
    fn loaded_event_uses_path_free_views() {
        let l = Loaded {
            policy_bytes: base_policy().into_bytes(),
            pair_digest: BASE_DIGEST.into(),
            version: 1,
            stored_counter: 1,
            signer: "S".into(),
            secrets: vec!["gh-token".into()],
            secrets_truncated: false,
        };
        let PolicyClientEvent::Loaded { tools, .. } = loaded_event(&l).unwrap() else {
            panic!("expected loaded");
        };
        // `/usr/bin/gh` need not exist (nor match the pinned sha256).
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].name, "gh");
        let bad = Loaded {
            policy_bytes: vec![0xff],
            ..l
        };
        assert_eq!(code_of(loaded_event(&bad)), ErrorCode::PolicyInvalid);
    }

    #[test]
    fn client_error_events_match_fixture_shapes() {
        let lines: Vec<&str> = FIXTURE.lines().collect();
        let salt = crate::policy_edit::ndjson::tests::FIXTURE_PIN_SALT;
        let cases = [
            (ClientError::KdfPinMismatch { salt, kdf_id: 2 }, lines[9]),
            (
                ClientError::RateLimited {
                    retry_after_secs: 30,
                },
                lines[10],
            ),
            (ClientError::SessionExpired, lines[11]),
            (
                pv(
                    ErrorCode::PolicyConflict,
                    "the global policy changed since it was loaded; reload",
                ),
                lines[12],
            ),
        ];
        for (err, line) in cases {
            assert_eq!(event_line(&err.to_event()), format!("{line}\n"));
        }
    }

    #[test]
    fn timing_defaults_and_test_overrides() {
        let p = ClientTiming::production();
        assert_eq!(p.keepalive, Duration::from_secs(10));
        assert_eq!(p.session_max, Duration::from_secs(300));
        assert_eq!(p.reply_deadline, Duration::from_secs(30));
        assert_eq!(TEST_KEEPALIVE_ENV, "PVAULT_TEST_PE_KEEPALIVE_MS");
        assert_eq!(TEST_SESSION_MAX_ENV, "PVAULT_TEST_PE_SESSION_MAX_MS");
    }

    #[test]
    fn reply_deadline_is_daemon_unreachable() {
        let (a, b) = UnixStream::pair().unwrap();
        let t = ClientTiming {
            reply_deadline: Duration::from_millis(50),
            ..timing()
        };
        let mut conn = Conn::from_stream(a, t).unwrap();
        let err = hello(&mut conn).unwrap_err();
        assert_eq!(err.code, ErrorCode::DaemonUnreachable);
        assert!(
            err.message.starts_with("no reply from daemon within"),
            "{err}"
        );
        drop(b);
    }

    #[test]
    fn read_bounded_line_limits() {
        let max = 8;
        let mut buf = Zeroizing::new(Vec::with_capacity(max + 1));
        let mut r = std::io::Cursor::new(b"12345678\n123456789\nrest".to_vec());
        assert_eq!(read_bounded_line(&mut r, &mut buf, max), Some(true));
        assert_eq!(buf.as_slice(), b"12345678");
        assert_eq!(read_bounded_line(&mut r, &mut buf, max), Some(false));
        assert!(buf.is_empty());
        let mut r = std::io::Cursor::new(b"last".to_vec());
        assert_eq!(read_bounded_line(&mut r, &mut buf, max), Some(true));
        assert_eq!(buf.as_slice(), b"last");
        assert_eq!(read_bounded_line(&mut r, &mut buf, max), None);
        let mut r = std::io::Cursor::new(Vec::new());
        assert_eq!(read_bounded_line(&mut r, &mut buf, max), None);
    }

    #[test]
    fn write_ndjson_line_verbatim_and_flushed() {
        struct Sink {
            data: Vec<u8>,
            flushed: usize,
        }
        impl Write for Sink {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.data.extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                self.flushed = self.data.len();
                Ok(())
            }
        }
        let mut sink = Sink {
            data: Vec::new(),
            flushed: 0,
        };
        assert!(write_ndjson_line(&mut sink, "{\"event\":\"ready\"}\n"));
        assert_eq!(sink.data, b"{\"event\":\"ready\"}\n");
        assert_eq!(sink.flushed, sink.data.len());
    }

    #[test]
    fn check_kdf_params_matches_check_kdf() {
        let ch = Challenge {
            nonce_s: [0; 32],
            salt: SALT,
            kdf_id: FAST,
        };
        assert_eq!(
            check_kdf_params(&SALT, 0x07, None).unwrap_err(),
            pv(ErrorCode::InvalidRequest, "unsupported kdf id 0x07")
        );
        let pin = KdfPin {
            salt: [0; 16],
            kdf_id: FAST,
        };
        let want = ClientError::KdfPinMismatch {
            salt: SALT,
            kdf_id: FAST,
        };
        assert_eq!(check_kdf_params(&SALT, FAST, Some(&pin)).unwrap_err(), want);
        assert_eq!(check_kdf(&ch, Some(&pin)).unwrap_err(), want);
        let ok = KdfPin {
            salt: SALT,
            kdf_id: FAST,
        };
        assert_eq!(
            check_kdf_params(&SALT, FAST, Some(&ok)).unwrap(),
            KdfId::FastTest
        );
        assert_eq!(check_kdf(&ch, None).unwrap(), KdfId::FastTest);
    }

    #[test]
    fn recv_within_overrides_reply_deadline() {
        let (a, b) = UnixStream::pair().unwrap();
        let mut conn = Conn::from_stream(a, timing()).unwrap();
        let start = Instant::now();
        let err = conn.recv_within(Duration::from_millis(50)).unwrap_err();
        assert!(start.elapsed() < Duration::from_secs(1));
        assert_eq!(err.code, ErrorCode::DaemonUnreachable);
        assert_eq!(err.message, "no reply from daemon within 0s");
        drop(b);
    }

    #[test]
    fn transport_error_maps_stale_binary_line() {
        let conn_with = |line: &str| {
            let (a, b) = UnixStream::pair().unwrap();
            let mut conn = Conn::from_stream(a, timing()).unwrap();
            let diag = StderrDiag::new();
            *diag.last.lock().unwrap() = Some(line.to_owned());
            diag.finish();
            conn.stderr = Some(Arc::new(diag));
            (conn, b)
        };
        let lost = || PvError::new(ErrorCode::DaemonUnreachable, "connection closed");
        let stale = "pvault: daemon_stale_binary: daemon is running an older build; run pvault daemon --stop";
        let (conn, _b) = conn_with(stale);
        let err = conn.transport_error(lost());
        assert_eq!(err.code, ErrorCode::DaemonStaleBinary);
        assert_eq!(err.message, format!("ssh: {stale}"));
        let (conn, _b) = conn_with("ssh: connect to host");
        let err = conn.transport_error(lost());
        assert_eq!(err.code, ErrorCode::DaemonUnreachable);
        assert_eq!(err.message, "ssh: ssh: connect to host");
        assert!(is_diag_line(stale));
        assert!(is_diag_line("error: unrecognized subcommand 'ctl-stdio'"));
        assert!(!is_diag_line("ssh: connect to host"));
    }

    #[test]
    fn password_hex_decoding() {
        assert_eq!(decode_password_hex("666978").unwrap().as_slice(), b"fix");
        assert_eq!(decode_password_hex("").unwrap().as_slice(), b"");
        assert!(decode_password_hex("6").is_none());
        assert!(decode_password_hex("zz").is_none());
    }

    /// Runs the coordinator against `script` with stdin `lines`.
    fn coordinate_lines(
        lines: &str,
        script: impl FnOnce(&mut Mock) + Send + 'static,
    ) -> (u8, Vec<serde_json::Value>) {
        let (a, b) = UnixStream::pair().unwrap();
        let h = std::thread::spawn(move || script(&mut Mock::new(b)));
        let mut out = Vec::new();
        let code = coordinate(
            move || {
                let mut c = Conn::from_stream(a, timing())?;
                hello(&mut c)?;
                Ok(c)
            },
            None,
            timing(),
            std::io::Cursor::new(lines.as_bytes().to_vec()),
            &mut out,
        );
        h.join().unwrap();
        let events = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        (code, events)
    }

    fn init_line() -> String {
        format!(
            "{{\"cmd\":\"init\",\"password_hex\":\"{}\"}}\n",
            hex_lower(b"pw")
        )
    }

    #[test]
    fn coordinator_first_command_must_be_init() {
        let (code, events) = coordinate_lines("{\"cmd\":\"load\"}\n", |m| m.expect_eof());
        assert_eq!(code, 1);
        assert_eq!(
            events,
            [
                serde_json::json!({"event":"error","code":"invalid_request","message":"first command must be init"})
            ]
        );
        let (code, events) = coordinate_lines("", |m| m.expect_eof());
        assert_eq!((code, events.len()), (0, 0));
    }

    #[test]
    fn coordinator_load_then_eof_and_second_init() {
        let lines = format!("{}{{\"cmd\":\"load\"}}\n", init_line());
        let (code, events) = coordinate_lines(&lines, |m| {
            m.handshake();
            m.read_reply(&base_policy(), BASE_DIGEST, 1);
            m.expect_eof();
        });
        assert_eq!(code, 0);
        let kinds: Vec<&str> = events
            .iter()
            .map(|e| e["event"].as_str().unwrap())
            .collect();
        assert_eq!(kinds, ["kdf", "ready", "loaded"]);
        assert_eq!(events[0]["salt"], hex_lower(&SALT));

        let lines = format!("{}{}", init_line(), init_line());
        let (code, events) = coordinate_lines(&lines, |m| {
            m.handshake();
            m.expect_eof();
        });
        assert_eq!(code, 1);
        assert_eq!(events.last().unwrap()["message"], INIT_ALREADY_RECEIVED);
    }

    #[test]
    fn coordinator_invalid_line_is_fatal() {
        let lines = format!("{}not json\n", init_line());
        let (code, events) = coordinate_lines(&lines, |m| {
            m.handshake();
            m.expect_eof();
        });
        assert_eq!(code, 1);
        assert_eq!(events.last().unwrap()["message"], INVALID_COMMAND);
        assert_eq!(events.last().unwrap()["code"], "invalid_request");
    }
}
