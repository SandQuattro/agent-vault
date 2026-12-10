//! Client side of the daemon sockets.
//!
//! Admin half: the client-side admin peer check ([`verify_admin_peer`]),
//! clean-environment daemon auto-start ([`ensure_daemon_running`]) and the
//! authenticated admin RPC client ([`AdminClient`]). No password is read and
//! no byte is written to `admin.sock` before the peer has been verified.
//!
//! Agent half: the tool shim ([`run_shim`]) that sends one `exec` request to
//! the agent socket and relays the child's stdin / stdout / stderr and exit
//! status. A shim never falls back to running a binary from `PATH`.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{self, Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::daemon::{PidfileMeta, DAEMON_ENV_ALLOWLIST};
use crate::ipc::frame::{
    parse_control, write_control, write_frame, Frame, FrameReader, FrameType, IdlePolicy,
    MAX_STDIN_CHUNK,
};
use crate::ipc::proto::{
    client_id, ClientMsg, DaemonMsg, ExecMode, ExecRequest, Role, PROTO_VERSION,
};
use crate::paths::PvPaths;
use crate::policy::presets::{is_forbidden_env_name, COMMON_TOKEN_ENV};
use crate::vault::format::{
    client_mac, derive_keys, derive_root, macs_equal, parse_header, read_vault_file, server_mac,
    KdfId,
};
use crate::{hex_decode, hex_lower, random_array, sys, ErrorCode, PvError, PvResult};

/// Message of every [`ErrorCode::DaemonStaleBinary`] error.
pub const STALE_BINARY_MESSAGE: &str = "daemon is running an older build; run pvault daemon --stop";
/// Upper bound on the pidfile JSON read by the peer check.
const MAX_PIDFILE_LEN: usize = 4096;
/// How long [`ensure_daemon_running`] waits for a usable `admin.sock`.
const DAEMON_START_TIMEOUT: Duration = Duration::from_secs(10);
/// Poll interval while waiting for the daemon.
const DAEMON_START_POLL: Duration = Duration::from_millis(25);
/// Daemon-side unlock / extend TTL cap (mirrors the admin handler's clamp).
const MAX_TTL_SECS: u64 = 86_400;

/// Outcome of a successful [`verify_admin_peer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerTrust {
    /// The peer is the pidfile-locking daemon running this very binary.
    Trusted,
    /// The peer is the genuine daemon, but it runs a different binary
    /// (e.g. an older build after an upgrade). Only `status`, `lock` and
    /// `stop` may be used.
    StaleBinary,
}

fn untrusted(message: impl Into<String>) -> PvError {
    PvError::new(ErrorCode::AdminSocketUntrusted, message)
}

fn unreachable(message: impl Into<String>) -> PvError {
    PvError::new(ErrorCode::DaemonUnreachable, message)
}

/// Opens `run/pvaultd.pid` with `O_RDONLY | O_NOFOLLOW`; `Ok(None)` if absent.
fn open_pidfile(paths: &PvPaths) -> PvResult<Option<std::fs::File>> {
    let path = paths.pidfile();
    match sys::open_read_nofollow_nonblock(&path) {
        Ok(f) => Ok(Some(f)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(PvError::new(
            ErrorCode::IoError,
            format!("cannot open pidfile {}: {e}", path.display()),
        )),
    }
}

/// PID of the process holding the daemon pidfile lock (`fcntl(F_GETLK)`),
/// or `None` if the pidfile is missing or unlocked.
pub fn daemon_lock_holder(paths: &PvPaths) -> PvResult<Option<i32>> {
    let Some(file) = open_pidfile(paths)? else {
        return Ok(None);
    };
    sys::pidfile_lock_holder(&file).map_err(|e| {
        PvError::new(
            ErrorCode::IoError,
            format!("cannot query pidfile lock: {e}"),
        )
    })
}

/// Lock holder and parsed metadata of the pidfile; every failure is
/// `admin_socket_untrusted`.
fn read_pidfile(paths: &PvPaths) -> PvResult<(Option<i32>, PidfileMeta)> {
    let file = open_pidfile(paths)
        .map_err(|e| untrusted(e.message))?
        .ok_or_else(|| untrusted("no daemon pidfile"))?;
    let md = file
        .metadata()
        .map_err(|e| untrusted(format!("cannot stat pidfile: {e}")))?;
    if !md.is_file() {
        return Err(untrusted("pidfile is not a regular file"));
    }
    let holder = sys::pidfile_lock_holder(&file)
        .map_err(|e| untrusted(format!("cannot query pidfile lock: {e}")))?;
    let mut raw = Vec::new();
    (&file)
        .take(MAX_PIDFILE_LEN as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|e| untrusted(format!("cannot read pidfile: {e}")))?;
    if raw.len() > MAX_PIDFILE_LEN {
        return Err(untrusted("pidfile too large"));
    }
    let meta: PidfileMeta =
        serde_json::from_slice(&raw).map_err(|_| untrusted("pidfile metadata is malformed"))?;
    Ok((holder, meta))
}

/// Client-side admin peer check (spec steps 1–5): [`verify_daemon_peer`]
/// with the exe check against `own_exe`.
pub fn verify_admin_peer(
    stream: &UnixStream,
    paths: &PvPaths,
    own_exe: &Path,
) -> PvResult<PeerTrust> {
    verify_daemon_peer(stream, paths, Some(own_exe))
}

/// Client-side check that `stream`'s peer is the running daemon.
///
/// 1. The peer UID must equal ours and the peer PID must be known.
/// 2. `run/pvaultd.pid` is opened `O_RDONLY | O_NOFOLLOW`, its `F_GETLK`
///    holder queried and its [`PidfileMeta`] parsed.
/// 3. The lock must be held, by the peer PID, which must equal `meta.pid`.
/// 4. The peer's immutable OS start time must equal the recorded one.
/// 5. Only with `expected_exe`: `(exe_dev, exe_ino)` of
///    `canonical(expected_exe)` equal to the recorded pair →
///    [`PeerTrust::Trusted`], else [`PeerTrust::StaleBinary`]. Without it,
///    passing steps 1–4 is [`PeerTrust::Trusted`].
///
/// Steps 1–4 fail with [`ErrorCode::AdminSocketUntrusted`].
pub fn verify_daemon_peer(
    stream: &UnixStream,
    paths: &PvPaths,
    expected_exe: Option<&Path>,
) -> PvResult<PeerTrust> {
    let cred = sys::peer_cred(stream)
        .map_err(|e| untrusted(format!("cannot read peer credentials: {e}")))?;
    if cred.uid != sys::current_uid() {
        return Err(untrusted("admin socket peer runs as another user"));
    }
    let peer_pid = cred
        .pid
        .ok_or_else(|| untrusted("admin socket peer PID unavailable"))?;

    let (holder, meta) = read_pidfile(paths)?;
    match holder {
        None => return Err(untrusted("daemon pidfile is not locked")),
        Some(pid) if pid != peer_pid => {
            return Err(untrusted(
                "admin socket peer is not the pidfile lock holder",
            ))
        }
        Some(_) => {}
    }
    if i32::try_from(meta.pid).ok() != Some(peer_pid) {
        return Err(untrusted("admin socket peer does not match the pidfile"));
    }

    let start = sys::process_start_time(peer_pid)
        .map_err(|e| untrusted(format!("cannot read peer start time: {e}")))?;
    let start_ok = match start {
        sys::ProcStartTime::LinuxTicks(t) => meta.linux_starttime_ticks == Some(t),
        sys::ProcStartTime::MacOs { tvsec, tvusec } => {
            meta.macos_start_tvsec == Some(tvsec) && meta.macos_start_tvusec == Some(tvusec)
        }
    };
    if !start_ok {
        return Err(untrusted(
            "admin socket peer start time does not match the pidfile",
        ));
    }

    let Some(own_exe) = expected_exe else {
        return Ok(PeerTrust::Trusted);
    };
    let (dev, ino) = sys::exe_dev_ino(own_exe).map_err(|e| {
        PvError::new(
            ErrorCode::IoError,
            format!("cannot stat own executable: {e}"),
        )
    })?;
    if (meta.exe_dev, meta.exe_ino) == (dev, ino) {
        Ok(PeerTrust::Trusted)
    } else {
        Ok(PeerTrust::StaleBinary)
    }
}

/// Whether `admin.sock` is connectable and passes [`verify_admin_peer`].
fn admin_ready(paths: &PvPaths, exe: &Path) -> bool {
    UnixStream::connect(paths.admin_sock())
        .ok()
        .is_some_and(|s| verify_admin_peer(&s, paths, exe).is_ok())
}

/// Starts the daemon if nobody holds the pidfile lock, then waits up to
/// 10 s for `admin.sock` to accept connections and pass the peer check.
///
/// The daemon is `current_exe() daemon` with a cleared environment (only
/// [`DAEMON_ENV_ALLOWLIST`] variables are copied), its own process group,
/// and stdio on `/dev/null`.
pub fn ensure_daemon_running(paths: &PvPaths) -> PvResult<()> {
    let exe = std::env::current_exe()?;
    let mut child = if daemon_lock_holder(paths)?.is_none() {
        let mut cmd = Command::new(&exe);
        cmd.arg("daemon").env_clear();
        for var in DAEMON_ENV_ALLOWLIST {
            if let Some(v) = std::env::var_os(var) {
                cmd.env(var, v);
            }
        }
        cmd.process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        Some(
            cmd.spawn()
                .map_err(|e| unreachable(format!("cannot start daemon: {e}")))?,
        )
    } else {
        None
    };
    let deadline = Instant::now() + DAEMON_START_TIMEOUT;
    loop {
        if admin_ready(paths, &exe) {
            return Ok(());
        }
        if let Some(c) = child.as_mut() {
            if let Ok(Some(status)) = c.try_wait() {
                child = None;
                // Lost a start race to another daemon: keep waiting for it.
                if daemon_lock_holder(paths)?.is_none() {
                    return Err(unreachable(format!(
                        "daemon exited during startup ({status})"
                    )));
                }
            }
        }
        if Instant::now() >= deadline {
            return Err(unreachable("daemon did not start within 10 s"));
        }
        std::thread::sleep(DAEMON_START_POLL);
    }
}

/// Result of [`AdminClient::unlock`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlockOutcome {
    /// The vault was locked and is now unlocked.
    Unlocked {
        generation: u64,
        last_write_unix: u64,
    },
    /// The vault was already unlocked; the session TTL was extended.
    Extended { ttl_secs: u64 },
}

/// Parsed `auth_challenge`.
struct Challenge {
    nonce_s: [u8; 32],
    salt: [u8; 16],
    kdf_id: u8,
    locked: bool,
}

/// A verified, `hello`-ed admin connection.
pub struct AdminClient {
    stream: UnixStream,
    reader: FrameReader,
    trust: PeerTrust,
    vault_pv: PathBuf,
}

impl std::fmt::Debug for AdminClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminClient")
            .field("trust", &self.trust)
            .finish_non_exhaustive()
    }
}

impl AdminClient {
    /// Connects to `admin.sock` (failure → `daemon_unreachable`), verifies the
    /// peer ([`verify_admin_peer`]) before writing anything, then performs
    /// the admin `hello`.
    pub fn connect(paths: &PvPaths) -> PvResult<Self> {
        let sock = paths.admin_sock();
        let stream = UnixStream::connect(&sock)
            .map_err(|e| unreachable(format!("cannot connect to {}: {e}", sock.display())))?;
        let exe = std::env::current_exe()?;
        let trust = verify_admin_peer(&stream, paths, &exe)?;
        let reader = FrameReader::new(stream.try_clone()?);
        let mut client = Self {
            stream,
            reader,
            trust,
            vault_pv: paths.vault_pv(),
        };
        let hello = ClientMsg::Hello {
            proto: PROTO_VERSION,
            role: Role::Admin,
            client: client_id(),
        };
        match client.call(&hello, None)? {
            DaemonMsg::HelloOk {
                proto: PROTO_VERSION,
            } => Ok(client),
            other => Err(unexpected(&other)),
        }
    }

    /// The peer trust established by [`Self::connect`].
    pub fn trust(&self) -> PeerTrust {
        self.trust
    }

    /// Fails with `daemon_stale_binary` unless the peer is
    /// [`PeerTrust::Trusted`].
    pub fn require_trusted(&self) -> PvResult<()> {
        match self.trust {
            PeerTrust::Trusted => Ok(()),
            PeerTrust::StaleBinary => Err(PvError::new(
                ErrorCode::DaemonStaleBinary,
                STALE_BINARY_MESSAGE,
            )),
        }
    }

    /// Sends `msg` (plus an optional binary frame) and reads one control
    /// reply. `error{..}` and `rate_limited{..}` replies become `Err`.
    pub fn call(
        &mut self,
        msg: &ClientMsg,
        payload: Option<(FrameType, &[u8])>,
    ) -> PvResult<DaemonMsg> {
        write_control(&mut self.stream, msg)?;
        if let Some((ty, body)) = payload {
            write_frame(&mut self.stream, ty, body)?;
        }
        let frame = self.read_frame()?;
        match parse_control::<DaemonMsg>(&frame)? {
            DaemonMsg::Error { code, message } => Err(PvError::new(code, message)),
            DaemonMsg::RateLimited { retry_after_secs } => Err(PvError::new(
                ErrorCode::RateLimited,
                format!("too many failed authentication attempts; retry in {retry_after_secs}s"),
            )),
            reply => Ok(reply),
        }
    }

    /// Reads the next frame; EOF → `daemon_unreachable`.
    pub fn read_frame(&mut self) -> PvResult<Frame> {
        self.reader
            .read_frame(IdlePolicy::Deadline)?
            .ok_or_else(|| unreachable("daemon closed the connection"))
    }

    fn auth_init(&mut self) -> PvResult<Challenge> {
        match self.call(&ClientMsg::AuthInit, None)? {
            DaemonMsg::AuthChallenge {
                nonce_s,
                salt,
                kdf_id,
                locked,
            } => Ok(Challenge {
                nonce_s: hex_decode::<32>(&nonce_s)?,
                salt: hex_decode::<16>(&salt)?,
                kdf_id,
                locked,
            }),
            other => Err(unexpected(&other)),
        }
    }

    /// Sends `msg` (+ payload), expects `auth_ok` and verifies its
    /// `server_mac` in constant time. Returns `(generation, last_write_unix)`.
    fn finish_auth(
        &mut self,
        msg: &ClientMsg,
        payload: Option<(FrameType, &[u8])>,
        expected_server_mac: &[u8; 32],
    ) -> PvResult<(Option<u64>, Option<u64>)> {
        match self.call(msg, payload)? {
            DaemonMsg::AuthOk {
                server_mac,
                generation,
                last_write_unix,
            } => {
                let got =
                    hex_decode::<32>(&server_mac).map_err(|_| untrusted("malformed server_mac"))?;
                if !macs_equal(&got, expected_server_mac) {
                    return Err(untrusted("daemon failed mutual authentication"));
                }
                Ok((generation, last_write_unix))
            }
            other => Err(unexpected(&other)),
        }
    }

    /// `auth_response` mutual authentication against an unlocked vault.
    fn respond(&mut self, ch: &Challenge, password: &str) -> PvResult<()> {
        let root = derive_root(password, &ch.salt, KdfId::from_byte(ch.kdf_id)?)?;
        let keys = derive_keys(&root);
        drop(root);
        let nonce_c: [u8; 32] = random_array()?;
        let mac = client_mac(&keys.k_auth, &ch.nonce_s, &nonce_c);
        let s_mac = server_mac(&keys.k_auth, &ch.nonce_s, &nonce_c);
        drop(keys);
        let msg = ClientMsg::AuthResponse {
            nonce_c: hex_lower(&nonce_c),
            client_mac: hex_lower(&mac),
        };
        self.finish_auth(&msg, None, &s_mac).map(|_| ())
    }

    /// Mutual challenge-response authentication of this connection.
    ///
    /// A stale-binary peer → `daemon_stale_binary`; a locked vault →
    /// `vault_locked`.
    pub fn authenticate(&mut self, password: &str) -> PvResult<()> {
        self.require_trusted()?;
        let ch = self.auth_init()?;
        if ch.locked {
            return Err(PvError::new(
                ErrorCode::VaultLocked,
                "vault is locked; run pvault unlock",
            ));
        }
        self.respond(&ch, password)
    }

    /// Unlocks a locked vault (`auth_unlock` + `RootKey` frame, after
    /// confirming the challenge's `(salt, kdf_id)` against the local
    /// `vault.pv`), or authenticates and extends the TTL of an unlocked one.
    pub fn unlock(&mut self, password: &str, ttl_secs: u64) -> PvResult<UnlockOutcome> {
        self.require_trusted()?;
        let ch = self.auth_init()?;
        if !ch.locked {
            self.respond(&ch, password)?;
            match self.call(&ClientMsg::ExtendTtl { ttl_secs }, None)? {
                DaemonMsg::Ok => {
                    return Ok(UnlockOutcome::Extended {
                        ttl_secs: ttl_secs.clamp(1, MAX_TTL_SECS),
                    })
                }
                other => return Err(unexpected(&other)),
            }
        }
        // Never derive ROOT under parameters the local vault does not use.
        let header = parse_header(&read_vault_file(&self.vault_pv)?)?;
        if header.salt != ch.salt || header.kdf_id.as_byte() != ch.kdf_id {
            return Err(untrusted(
                "daemon challenge does not match the local vault.pv header",
            ));
        }
        let root = derive_root(password, &ch.salt, header.kdf_id)?;
        let keys = derive_keys(&root);
        let nonce_c: [u8; 32] = random_array()?;
        let mac = client_mac(&keys.k_auth, &ch.nonce_s, &nonce_c);
        let s_mac = server_mac(&keys.k_auth, &ch.nonce_s, &nonce_c);
        drop(keys);
        let msg = ClientMsg::AuthUnlock {
            nonce_c: hex_lower(&nonce_c),
            client_mac: hex_lower(&mac),
            ttl_secs,
        };
        let result = self.finish_auth(&msg, Some((FrameType::RootKey, root.as_bytes())), &s_mac);
        drop(root);
        match result? {
            (Some(generation), Some(last_write_unix)) => Ok(UnlockOutcome::Unlocked {
                generation,
                last_write_unix,
            }),
            _ => Err(PvError::new(
                ErrorCode::ProtocolError,
                "auth_ok without generation after unlock",
            )),
        }
    }
}

fn unexpected(msg: &DaemonMsg) -> PvError {
    match msg {
        DaemonMsg::Error { code, message } => PvError::new(*code, message.clone()),
        _ => PvError::new(ErrorCode::ProtocolError, "unexpected daemon reply"),
    }
}

/// Connects and requires a [`PeerTrust::Trusted`] peer.
pub fn connect_trusted(paths: &PvPaths) -> PvResult<AdminClient> {
    let client = AdminClient::connect(paths)?;
    client.require_trusted()?;
    Ok(client)
}

// ---- agent client (tool shim) ----

/// Environment variable overriding the agent socket path.
pub const AGENT_SOCKET_ENV: &str = "PVAULT_AGENT_SOCKET";
/// Shim exit status for infrastructure failures.
const EXIT_INFRA: u8 = 125;
/// Shim exit status for a policy denial.
const EXIT_DENIED: u8 = 126;
/// Shim exit status when its own stdout is a broken pipe (128 + SIGPIPE).
const EXIT_BROKEN_PIPE: u8 = 141;
/// Most client env entries forwarded in an `exec` request.
const MAX_CLIENT_ENV: usize = 256;
/// Longest client env value forwarded.
const MAX_CLIENT_ENV_VALUE: usize = 4096;

/// The agent socket: `$PVAULT_AGENT_SOCKET` when set and non-empty, else
/// `agent.sock` under the resolved `$PVAULT_HOME`.
pub fn agent_socket_path() -> PvResult<PathBuf> {
    match std::env::var_os(AGENT_SOCKET_ENV) {
        Some(p) if !p.is_empty() => Ok(PathBuf::from(p)),
        _ => Ok(PvPaths::resolve()?.agent_sock()),
    }
}

/// Shim exit status for a child's `exited`: its exit code (low 8 bits),
/// `128 + signal` for a signal death (saturating), else `1`.
pub fn exit_code_for_exited(code: Option<i32>, signal: Option<i32>) -> u8 {
    match (code, signal) {
        (Some(c), _) => u8::try_from(c & 0xff).unwrap_or(1),
        (None, Some(sig)) => 128u8.saturating_add(u8::try_from(sig).unwrap_or(u8::MAX)),
        (None, None) => 1,
    }
}

/// The shim's environment as sent in `exec.env`: UTF-8 only, never a
/// forbidden or common token name, values at most 4096 bytes without NUL,
/// at most 256 entries. The daemon filters it again (C11).
fn client_env() -> BTreeMap<String, String> {
    std::env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
        .filter(|(k, v)| {
            !k.is_empty()
                && !k.contains('\0')
                && !is_forbidden_env_name(k)
                && !COMMON_TOKEN_ENV.iter().any(|c| c.eq_ignore_ascii_case(k))
                && v.len() <= MAX_CLIENT_ENV_VALUE
                && !v.contains('\0')
        })
        .take(MAX_CLIENT_ENV)
        .collect()
}

/// Prints `pvault: <code>: <message>` and returns `exit`.
fn shim_fail(code: &str, message: &str, exit: u8) -> u8 {
    eprintln!("pvault: {code}: {message}");
    exit
}

/// Runs `tool` with `args` through the daemon's agent socket and returns
/// the child's exit status (see [`exit_code_for_exited`]): `125` if the
/// daemon is unreachable or the protocol fails, `126` / `127` / `125` for a
/// denial ([`crate::ipc::proto::DenyCode::shim_exit_code`]), `141` if our
/// stdout is a broken pipe. `SIGINT` / `SIGTERM` keep their default action:
/// the daemon sees the socket close and terminates the child's group.
pub fn run_shim(tool: &str, args: Vec<OsString>) -> ExitCode {
    ExitCode::from(shim_main(tool, args))
}

fn shim_main(tool: &str, args: Vec<OsString>) -> u8 {
    let mut argv = Vec::with_capacity(args.len());
    for arg in args {
        match arg.into_string() {
            Ok(a) => argv.push(a),
            Err(_) => return shim_fail("arg_denied", "non-UTF-8 argument", EXIT_DENIED),
        }
    }
    let cwd = match std::env::current_dir() {
        Ok(p) => p.to_string_lossy().into_owned(),
        Err(e) => {
            return shim_fail(
                ErrorCode::IoError.as_str(),
                &format!("cannot determine the working directory: {e}"),
                EXIT_INFRA,
            )
        }
    };
    let unreachable_code = ErrorCode::DaemonUnreachable.as_str();
    let path = match agent_socket_path() {
        Ok(p) => p,
        Err(e) => return shim_fail(unreachable_code, &e.message, EXIT_INFRA),
    };
    let stream = match UnixStream::connect(&path) {
        Ok(s) => s,
        Err(e) => {
            return shim_fail(
                unreachable_code,
                &format!("cannot connect to {}: {e}", path.display()),
                EXIT_INFRA,
            )
        }
    };
    let req = ExecRequest {
        mode: ExecMode::BrokeredExec,
        tool: tool.to_owned(),
        argv,
        cwd,
        env: client_env(),
        stdin: true,
    };
    match agent_session(stream, req) {
        Ok(code) => code,
        Err(e) => shim_fail(ErrorCode::ProtocolError.as_str(), &e.message, EXIT_INFRA),
    }
}

fn protocol_error(message: &str) -> PvError {
    PvError::new(ErrorCode::ProtocolError, message)
}

type SharedWriter = Arc<Mutex<UnixStream>>;

/// `hello`, `exec`, then relays frames until `denied` or `exited`.
fn agent_session(stream: UnixStream, req: ExecRequest) -> PvResult<u8> {
    let mut reader = FrameReader::new(stream.try_clone()?);
    let writer: SharedWriter = Arc::new(Mutex::new(stream));
    let send = |msg: &ClientMsg| -> PvResult<()> {
        let mut w = writer.lock().unwrap_or_else(PoisonError::into_inner);
        write_control(&mut *w, msg)
    };
    send(&ClientMsg::Hello {
        proto: PROTO_VERSION,
        role: Role::Agent,
        client: client_id(),
    })?;
    let hello = reader
        .read_frame(IdlePolicy::Deadline)?
        .ok_or_else(|| protocol_error("daemon closed the connection during the handshake"))?;
    match parse_control::<DaemonMsg>(&hello)? {
        DaemonMsg::HelloOk {
            proto: PROTO_VERSION,
        } => {}
        _ => return Err(protocol_error("unexpected handshake reply")),
    }
    send(&ClientMsg::Exec(req))?;

    let mut stdout = io::stdout().lock();
    let mut stdin_started = false;
    loop {
        // An approval wait or a silent child may take arbitrarily long.
        let frame = reader
            .read_frame(IdlePolicy::NoIdleTimeout)?
            .ok_or_else(|| protocol_error("daemon closed the connection"))?;
        match frame.ty {
            FrameType::Stdout => {
                if let Err(e) = stdout.write_all(&frame.body).and_then(|()| stdout.flush()) {
                    if e.kind() == io::ErrorKind::BrokenPipe {
                        // Best effort: if the stdin pump holds the writer,
                        // exiting closes the socket, which also cancels.
                        if let Ok(mut w) = writer.try_lock() {
                            let _ = write_control(&mut *w, &ClientMsg::Cancel);
                        }
                        return Ok(EXIT_BROKEN_PIPE);
                    }
                    return Err(e.into());
                }
            }
            FrameType::Stderr => {
                let mut stderr = io::stderr().lock();
                let _ = stderr.write_all(&frame.body).and_then(|()| stderr.flush());
            }
            FrameType::Control => match parse_control::<DaemonMsg>(&frame)? {
                DaemonMsg::PendingApproval {
                    approval_id,
                    timeout_secs,
                } => {
                    eprintln!("pvault: waiting for human approval {approval_id} ({timeout_secs}s)");
                }
                DaemonMsg::Denied { code, message } => {
                    eprintln!("pvault: {}: {message}", code.as_str());
                    return Ok(code.shim_exit_code());
                }
                DaemonMsg::Started if !stdin_started => {
                    stdin_started = true;
                    spawn_stdin_pump(Arc::clone(&writer));
                }
                DaemonMsg::Exited { code, signal, .. } => {
                    let _ = stdout.flush();
                    let _ = io::stderr().flush();
                    return Ok(exit_code_for_exited(code, signal));
                }
                _ => return Err(protocol_error("unexpected daemon message")),
            },
            _ => return Err(protocol_error("unexpected frame type")),
        }
    }
}

/// Forwards our stdin as `stdin` frames (at most [`MAX_STDIN_CHUNK`] bytes
/// each), then `stdin_eof`. Started only after `started`; stops silently
/// once the socket is gone.
fn spawn_stdin_pump(writer: SharedWriter) {
    let _ = std::thread::Builder::new()
        .name("pvault-shim-stdin".into())
        .spawn(move || {
            let mut stdin = io::stdin().lock();
            let mut buf = vec![0u8; MAX_STDIN_CHUNK];
            let send = |ty: FrameType, body: &[u8]| {
                let mut w = writer.lock().unwrap_or_else(PoisonError::into_inner);
                write_frame(&mut *w, ty, body).is_ok()
            };
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) => {
                        send(FrameType::StdinEof, &[]);
                        return;
                    }
                    Ok(n) => {
                        if !send(FrameType::Stdin, buf.get(..n).unwrap_or_default()) {
                            return;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => {
                        send(FrameType::StdinEof, &[]);
                        return;
                    }
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn exit_code_mapping() {
        assert_eq!(exit_code_for_exited(Some(0), None), 0);
        assert_eq!(exit_code_for_exited(Some(3), None), 3);
        assert_eq!(exit_code_for_exited(Some(255), None), 255);
        assert_eq!(exit_code_for_exited(Some(256), None), 0);
        assert_eq!(exit_code_for_exited(Some(-1), None), 255);
        assert_eq!(exit_code_for_exited(None, Some(15)), 143);
        assert_eq!(exit_code_for_exited(None, Some(2)), 130);
        assert_eq!(exit_code_for_exited(None, Some(9)), 137);
        assert_eq!(exit_code_for_exited(None, Some(200)), 255);
        assert_eq!(exit_code_for_exited(None, Some(-3)), 255);
        assert_eq!(exit_code_for_exited(None, None), 1);
    }

    fn temp_paths() -> (tempfile::TempDir, PvPaths) {
        let tmp = tempfile::Builder::new()
            .prefix("pvshim")
            .tempdir_in("/tmp")
            .unwrap();
        let paths = PvPaths::new(tmp.path().join("pv"), tmp.path().to_path_buf());
        std::fs::create_dir_all(paths.run_dir()).unwrap();
        (tmp, paths)
    }

    #[test]
    fn verify_admin_peer_rejects_foreign_listener() {
        let (_tmp, paths) = temp_paths();
        let _listener = UnixListener::bind(paths.admin_sock()).unwrap();
        let stream = UnixStream::connect(paths.admin_sock()).unwrap();
        let exe = std::env::current_exe().unwrap();

        // No pidfile at all.
        let err = verify_admin_peer(&stream, &paths, &exe).unwrap_err();
        assert_eq!(err.code, ErrorCode::AdminSocketUntrusted, "{err}");
        assert_eq!(daemon_lock_holder(&paths).unwrap(), None);

        // A pidfile naming our own PID, but nobody holds its lock.
        let meta = PidfileMeta {
            pid: std::process::id(),
            linux_starttime_ticks: None,
            macos_start_tvsec: None,
            macos_start_tvusec: None,
            exe_dev: 0,
            exe_ino: 0,
        };
        std::fs::write(paths.pidfile(), serde_json::to_vec(&meta).unwrap()).unwrap();
        let err = verify_admin_peer(&stream, &paths, &exe).unwrap_err();
        assert_eq!(err.code, ErrorCode::AdminSocketUntrusted, "{err}");
        assert_eq!(daemon_lock_holder(&paths).unwrap(), None);

        // A symlinked pidfile is refused (O_NOFOLLOW).
        std::fs::remove_file(paths.pidfile()).unwrap();
        std::os::unix::fs::symlink("/etc/hostname", paths.pidfile()).unwrap();
        let err = verify_admin_peer(&stream, &paths, &exe).unwrap_err();
        assert_eq!(err.code, ErrorCode::AdminSocketUntrusted, "{err}");
    }

    #[test]
    fn verify_daemon_peer_rejects_foreign_listener() {
        let (_tmp, paths) = temp_paths();
        let _listener = UnixListener::bind(paths.approver_sock()).unwrap();
        let stream = UnixStream::connect(paths.approver_sock()).unwrap();

        // No pidfile at all.
        let err = verify_daemon_peer(&stream, &paths, None).unwrap_err();
        assert_eq!(err.code, ErrorCode::AdminSocketUntrusted, "{err}");
        assert_eq!(daemon_lock_holder(&paths).unwrap(), None);

        // A pidfile naming our own PID, but nobody holds its lock. Without
        // `expected_exe` the zeroed exe pair is never reached either.
        let meta = PidfileMeta {
            pid: std::process::id(),
            linux_starttime_ticks: None,
            macos_start_tvsec: None,
            macos_start_tvusec: None,
            exe_dev: 0,
            exe_ino: 0,
        };
        std::fs::write(paths.pidfile(), serde_json::to_vec(&meta).unwrap()).unwrap();
        let err = verify_daemon_peer(&stream, &paths, None).unwrap_err();
        assert_eq!(err.code, ErrorCode::AdminSocketUntrusted, "{err}");
        let exe = std::env::current_exe().unwrap();
        let err = verify_daemon_peer(&stream, &paths, Some(&exe)).unwrap_err();
        assert_eq!(err.code, ErrorCode::AdminSocketUntrusted, "{err}");
        assert_eq!(daemon_lock_holder(&paths).unwrap(), None);

        // A symlinked pidfile is refused (O_NOFOLLOW).
        std::fs::remove_file(paths.pidfile()).unwrap();
        std::os::unix::fs::symlink("/etc/hostname", paths.pidfile()).unwrap();
        let err = verify_daemon_peer(&stream, &paths, None).unwrap_err();
        assert_eq!(err.code, ErrorCode::AdminSocketUntrusted, "{err}");
    }

    #[test]
    fn admin_client_connect_without_daemon_is_unreachable() {
        let (_tmp, paths) = temp_paths();
        let err = AdminClient::connect(&paths).unwrap_err();
        assert_eq!(err.code, ErrorCode::DaemonUnreachable);
    }
}
