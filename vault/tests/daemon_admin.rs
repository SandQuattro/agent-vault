//! Daemon lifecycle, accept-loop caps and minimal admin/agent handlers (T2.4).

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::time::{Duration, Instant};

use pentimento_agent_vault::daemon::PidfileMeta;
use pentimento_agent_vault::ipc::frame::{
    parse_control, write_control, write_frame, FrameReader, FrameType, IdlePolicy,
};
use pentimento_agent_vault::ipc::proto::{
    ClientMsg, DaemonMsg, DenyCode, ExecMode, ExecRequest, Role,
};
use pentimento_agent_vault::paths::PvPaths;
use pentimento_agent_vault::sys;

const BIN: &str = env!("CARGO_BIN_EXE_pentimento-agent-vault");
const PASSWORD: &str = "daemon test password";

struct TestRoot {
    _dir: tempfile::TempDir,
    user_home: PathBuf,
    pv_home: PathBuf,
}

impl TestRoot {
    fn new() -> Self {
        let dir = tempfile::Builder::new()
            .prefix("pv")
            .tempdir_in("/tmp")
            .unwrap();
        let user_home = dir.path().join("h");
        std::fs::create_dir(&user_home).unwrap();
        let pv_home = dir.path().join("p");
        Self {
            _dir: dir,
            user_home,
            pv_home,
        }
    }

    fn paths(&self) -> PvPaths {
        PvPaths::new(self.pv_home.clone(), self.user_home.clone())
    }
}

/// The CLI with a scrubbed environment (cargo injects `LD_LIBRARY_PATH`).
fn pvault(root: &TestRoot) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.env_clear()
        .env("HOME", &root.user_home)
        .env("PVAULT_HOME", &root.pv_home)
        .env("PATH", "/usr/bin:/bin");
    cmd
}

fn init_fast(root: &TestRoot) {
    let mut child = pvault(root)
        .args([
            "init",
            "--kdf",
            "fast-test",
            "--weak-password",
            "--password-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{PASSWORD}\n").as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn wait_with_timeout(child: &mut Child, timeout: Duration) -> Option<ExitStatus> {
    let end = Instant::now() + timeout;
    loop {
        if let Some(st) = child.try_wait().unwrap() {
            return Some(st);
        }
        if Instant::now() >= end {
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Owns a running daemon: `stop` on drop, `SIGKILL` fallback.
struct DaemonGuard {
    child: Option<Child>,
    admin_sock: PathBuf,
}

impl DaemonGuard {
    fn pid(&self) -> u32 {
        self.child.as_ref().unwrap().id()
    }

    fn sigkill(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn wait_exit(&mut self, timeout: Duration) -> Option<ExitStatus> {
        let st = wait_with_timeout(self.child.as_mut().unwrap(), timeout);
        if st.is_some() {
            self.child = None;
        }
        st
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        if let Ok(mut c) = AdminClient::try_connect(&self.admin_sock) {
            let _ = c.send(&ClientMsg::Stop);
            let _ = c.recv();
        }
        if wait_with_timeout(&mut child, Duration::from_secs(5)).is_none() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn spawn_daemon(root: &TestRoot) -> Child {
    pvault(root)
        .arg("daemon")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

fn start_daemon(root: &TestRoot) -> DaemonGuard {
    let mut child = spawn_daemon(root);
    let admin_sock = root.paths().admin_sock();
    let end = Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(mut c) = AdminClient::try_connect(&admin_sock) {
            if c.status().is_ok() {
                break;
            }
        }
        if let Some(st) = child.try_wait().unwrap() {
            let mut err = String::new();
            let _ = child.stderr.take().unwrap().read_to_string(&mut err);
            panic!("daemon exited early ({st}): {err}");
        }
        if Instant::now() >= end {
            let _ = child.kill();
            let _ = child.wait();
            panic!("daemon did not come up");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    DaemonGuard {
        child: Some(child),
        admin_sock,
    }
}

struct Conn {
    stream: UnixStream,
    reader: FrameReader,
}

impl Conn {
    fn connect(path: &Path) -> std::io::Result<Self> {
        let stream = UnixStream::connect(path)?;
        let reader = FrameReader::with_timeout(stream.try_clone()?, Duration::from_secs(10));
        Ok(Self { stream, reader })
    }

    fn send(&mut self, msg: &ClientMsg) -> Result<(), String> {
        write_control(&mut self.stream, msg).map_err(|e| e.to_string())
    }

    fn recv(&mut self) -> Result<DaemonMsg, String> {
        match self.reader.read_frame(IdlePolicy::Deadline) {
            Ok(Some(f)) => parse_control(&f).map_err(|e| e.to_string()),
            Ok(None) => Err("eof".into()),
            Err(e) => Err(e.to_string()),
        }
    }

    fn hello(&mut self, role: Role) -> Result<(), String> {
        self.send(&ClientMsg::Hello {
            proto: 1,
            role,
            client: "daemon-admin-test".into(),
        })?;
        match self.recv()? {
            DaemonMsg::HelloOk { proto: 1 } => Ok(()),
            other => Err(format!("unexpected {other:?}")),
        }
    }
}

type AdminClient = Conn;

impl AdminClient {
    fn try_connect(path: &Path) -> Result<Self, String> {
        let mut c = Conn::connect(path).map_err(|e| e.to_string())?;
        c.hello(Role::Admin)?;
        Ok(c)
    }

    fn status(&mut self) -> Result<pentimento_agent_vault::ipc::proto::StatusInfo, String> {
        self.send(&ClientMsg::Status)?;
        match self.recv()? {
            DaemonMsg::StatusReply(s) => Ok(s),
            other => Err(format!("unexpected {other:?}")),
        }
    }
}

fn output_with_timeout(mut child: Child, timeout: Duration) -> Output {
    if wait_with_timeout(&mut child, timeout).is_none() {
        let _ = child.kill();
    }
    child.wait_with_output().unwrap()
}

#[test]
fn pidfile_lock_held_after_metadata_write() {
    let root = TestRoot::new();
    init_fast(&root);
    let d = start_daemon(&root);
    let pidfile = OpenOptions::new()
        .read(true)
        .write(true)
        .open(root.paths().pidfile())
        .unwrap();
    let holder = sys::pidfile_lock_holder(&pidfile).unwrap();
    assert_eq!(holder, Some(i32::try_from(d.pid()).unwrap()));
    let raw = std::fs::read(root.paths().pidfile()).unwrap();
    let meta: PidfileMeta = serde_json::from_slice(&raw).unwrap();
    assert_eq!(meta.pid, d.pid());
    let (dev, ino) = sys::exe_dev_ino(Path::new(BIN)).unwrap();
    assert_eq!((meta.exe_dev, meta.exe_ino), (dev, ino));
    #[cfg(target_os = "linux")]
    assert!(meta.linux_starttime_ticks.is_some());
}

#[test]
fn second_daemon_refuses_while_first_holds_lock() {
    let root = TestRoot::new();
    init_fast(&root);
    let d = start_daemon(&root);
    let out = output_with_timeout(spawn_daemon(&root), Duration::from_secs(10));
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("daemon_running"), "stderr: {err}");
    // The first daemon's sockets survived the refused start.
    let mut c = AdminClient::try_connect(&root.paths().admin_sock()).unwrap();
    assert_eq!(c.status().unwrap().daemon_pid, d.pid());
    assert!(root.paths().agent_sock().exists());
}

#[test]
fn direct_daemon_start_refuses_ld_preload() {
    let root = TestRoot::new();
    init_fast(&root);
    let child = Command::new(BIN)
        .arg0("pvaultd")
        .env_clear()
        .env("HOME", &root.user_home)
        .env("PVAULT_HOME", &root.pv_home)
        .env("PATH", "/usr/bin:/bin")
        .env("LD_PRELOAD", "")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let out = output_with_timeout(child, Duration::from_secs(10));
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("LD_PRELOAD"), "stderr: {err}");
    assert!(!root.paths().admin_sock().exists());
    assert!(!root.paths().agent_sock().exists());
}

#[test]
fn stale_sockets_recovered_after_sigkill() {
    let root = TestRoot::new();
    init_fast(&root);
    let mut d = start_daemon(&root);
    d.sigkill();
    assert!(root.paths().admin_sock().exists(), "stale socket expected");
    assert!(root.paths().agent_sock().exists(), "stale socket expected");
    let d2 = start_daemon(&root);
    let mut c = AdminClient::try_connect(&root.paths().admin_sock()).unwrap();
    assert_eq!(c.status().unwrap().daemon_pid, d2.pid());
    let mut a = Conn::connect(&root.paths().agent_sock()).unwrap();
    a.hello(Role::Agent).unwrap();
}

#[test]
fn agent_flood_hits_cap_without_starving_admin() {
    let root = TestRoot::new();
    init_fast(&root);
    let _d = start_daemon(&root);
    let agent = root.paths().agent_sock();
    let conns: Vec<UnixStream> = (0..70)
        .map(|_| UnixStream::connect(&agent).unwrap())
        .collect();
    // Let the accept loop process the whole backlog.
    std::thread::sleep(Duration::from_millis(500));
    let mut closed = 0;
    for mut s in &conns {
        // macOS rejects setsockopt with EINVAL once the daemon closed the socket.
        if let Err(e) = s.set_read_timeout(Some(Duration::from_millis(100))) {
            assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{e}");
            closed += 1;
            continue;
        }
        let mut b = [0u8; 1];
        match s.read(&mut b) {
            Ok(0) => closed += 1,
            Ok(_) => panic!("unexpected data on idle agent connection"),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(_) => closed += 1,
        }
    }
    assert!(closed >= 6, "only {closed} of 70 connections were dropped");
    assert!(closed < 70, "every connection was dropped");
    let mut c = AdminClient::try_connect(&root.paths().admin_sock()).unwrap();
    assert!(c.status().unwrap().locked);
    drop(conns);
}

#[test]
fn admin_frames_on_agent_socket_close_connection() {
    let root = TestRoot::new();
    init_fast(&root);
    let _d = start_daemon(&root);
    let mut a = Conn::connect(&root.paths().agent_sock()).unwrap();
    a.hello(Role::Agent).unwrap();
    write_frame(&mut a.stream, FrameType::RootKey, &[0u8; 32]).unwrap();
    match a.reader.read_frame(IdlePolicy::Deadline) {
        Ok(None) => {}
        Ok(Some(f)) => panic!("expected close, got frame {f:?}"),
        Err(e) => assert!(!e.message.contains("timeout"), "connection not closed: {e}"),
    }
}

#[test]
fn status_lock_stop_without_password() {
    let root = TestRoot::new();
    init_fast(&root);
    let mut d = start_daemon(&root);
    let mut c = AdminClient::try_connect(&root.paths().admin_sock()).unwrap();
    let st = c.status().unwrap();
    assert!(st.locked);
    assert_eq!(st.daemon_pid, d.pid());
    assert_eq!(st.ttl_remaining_secs, None);
    assert_eq!(st.generation, None);
    c.send(&ClientMsg::Lock).unwrap();
    assert_eq!(c.recv().unwrap(), DaemonMsg::Ok);
    assert!(c.status().unwrap().locked);

    // Unauthenticated privileged op → auth_failed, then close.
    let mut c2 = AdminClient::try_connect(&root.paths().admin_sock()).unwrap();
    c2.send(&ClientMsg::SecretList).unwrap();
    match c2.recv().unwrap() {
        DaemonMsg::Error { code, .. } => {
            assert_eq!(code, pentimento_agent_vault::ErrorCode::AuthFailed)
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(c2.recv().is_err());

    c.send(&ClientMsg::Stop).unwrap();
    assert_eq!(c.recv().unwrap(), DaemonMsg::Ok);
    let st = d
        .wait_exit(Duration::from_secs(10))
        .expect("daemon did not exit after stop");
    assert!(st.success(), "daemon exit status {st}");
    assert!(!root.paths().admin_sock().exists());
    assert!(!root.paths().agent_sock().exists());

    // `pvault daemon --stop` with nothing running.
    let out = pvault(&root).args(["daemon", "--stop"]).output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("daemon not running"));
}

#[test]
fn daemon_stop_command_stops_running_daemon() {
    let root = TestRoot::new();
    init_fast(&root);
    let mut d = start_daemon(&root);
    let out = pvault(&root).args(["daemon", "--stop"]).output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let st = d
        .wait_exit(Duration::from_secs(10))
        .expect("daemon did not exit after --stop");
    assert!(st.success());
}

#[test]
fn agent_exec_while_locked_is_vault_locked() {
    let root = TestRoot::new();
    init_fast(&root);
    let _d = start_daemon(&root);
    let mut a = Conn::connect(&root.paths().agent_sock()).unwrap();
    a.hello(Role::Agent).unwrap();
    a.send(&ClientMsg::Exec(ExecRequest {
        mode: ExecMode::BrokeredExec,
        tool: "gh".into(),
        argv: vec!["gh".into(), "api".into()],
        cwd: "/tmp".into(),
        env: BTreeMap::new(),
        stdin: false,
    }))
    .unwrap();
    match a.recv().unwrap() {
        DaemonMsg::Denied { code, .. } => assert_eq!(code, DenyCode::VaultLocked),
        other => panic!("unexpected {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// T2.5: admin authentication, unlock, TTL, passwd rewrap, secret ops.
// ---------------------------------------------------------------------------

use pentimento_agent_vault::ipc::proto::SecretMeta;
use pentimento_agent_vault::vault::format::{
    client_mac, derive_keys, derive_root, server_mac, KdfId, RootKey,
};
use pentimento_agent_vault::{hex_decode, hex_lower, ErrorCode};

const PASSWORD_B: &str = "another daemon password";

struct Challenge {
    nonce_s: [u8; 32],
    salt: [u8; 16],
    kdf_id: u8,
    locked: bool,
}

fn admin(root: &TestRoot) -> Conn {
    AdminClient::try_connect(&root.paths().admin_sock()).unwrap()
}

fn auth_init(c: &mut Conn) -> Result<Challenge, Box<DaemonMsg>> {
    c.send(&ClientMsg::AuthInit).unwrap();
    match c.recv().unwrap() {
        DaemonMsg::AuthChallenge {
            nonce_s,
            salt,
            kdf_id,
            locked,
        } => Ok(Challenge {
            nonce_s: hex_decode::<32>(&nonce_s).unwrap(),
            salt: hex_decode::<16>(&salt).unwrap(),
            kdf_id,
            locked,
        }),
        other => Err(Box::new(other)),
    }
}

fn root_for(pw: &str, ch: &Challenge) -> RootKey {
    derive_root(pw, &ch.salt, KdfId::from_byte(ch.kdf_id).unwrap()).unwrap()
}

fn expect_error(msg: DaemonMsg, want: ErrorCode) {
    match msg {
        DaemonMsg::Error { code, .. } => assert_eq!(code, want),
        other => panic!("expected error {want}, got {other:?}"),
    }
}

fn expect_closed(c: &mut Conn) {
    assert!(c.recv().is_err(), "connection should be closed");
}

/// Sends `auth_unlock` + root frame for `pw`; returns the reply and the
/// client's expected `server_mac`.
fn send_unlock(c: &mut Conn, pw: &str, ttl_secs: u64) -> (DaemonMsg, [u8; 32]) {
    let ch = auth_init(c).unwrap_or_else(|m| panic!("auth_init: {m:?}"));
    assert!(ch.locked);
    let root = root_for(pw, &ch);
    let keys = derive_keys(&root);
    let nonce_c = [0x42u8; 32];
    let mac = client_mac(&keys.k_auth, &ch.nonce_s, &nonce_c);
    c.send(&ClientMsg::AuthUnlock {
        nonce_c: hex_lower(&nonce_c),
        client_mac: hex_lower(&mac),
        ttl_secs,
    })
    .unwrap();
    write_frame(&mut c.stream, FrameType::RootKey, root.as_bytes()).unwrap();
    (
        c.recv().unwrap(),
        server_mac(&keys.k_auth, &ch.nonce_s, &nonce_c),
    )
}

fn unlock(root: &TestRoot, pw: &str, ttl_secs: u64) -> Conn {
    let mut c = admin(root);
    let (reply, s_mac) = send_unlock(&mut c, pw, ttl_secs);
    match reply {
        DaemonMsg::AuthOk { server_mac, .. } => {
            assert_eq!(hex_decode::<32>(&server_mac).unwrap(), s_mac)
        }
        other => panic!("unlock failed: {other:?}"),
    }
    c
}

/// `auth_init` + `auth_response` with `pw` (vault already unlocked). Returns
/// the reply and the expected `server_mac`.
fn send_response(c: &mut Conn, ch: &Challenge, pw: &str) -> (DaemonMsg, [u8; 32]) {
    let root = root_for(pw, ch);
    let keys = derive_keys(&root);
    let nonce_c = [0x17u8; 32];
    let mac = client_mac(&keys.k_auth, &ch.nonce_s, &nonce_c);
    c.send(&ClientMsg::AuthResponse {
        nonce_c: hex_lower(&nonce_c),
        client_mac: hex_lower(&mac),
    })
    .unwrap();
    (
        c.recv().unwrap(),
        server_mac(&keys.k_auth, &ch.nonce_s, &nonce_c),
    )
}

fn authed(root: &TestRoot, pw: &str) -> Conn {
    let mut c = admin(root);
    let ch = auth_init(&mut c).unwrap_or_else(|m| panic!("auth_init: {m:?}"));
    assert!(!ch.locked);
    let (reply, s_mac) = send_response(&mut c, &ch, pw);
    match reply {
        DaemonMsg::AuthOk { server_mac, .. } => {
            assert_eq!(hex_decode::<32>(&server_mac).unwrap(), s_mac)
        }
        other => panic!("auth_response failed: {other:?}"),
    }
    c
}

fn secret_set(c: &mut Conn, name: &str, value: &[u8]) -> DaemonMsg {
    c.send(&ClientMsg::SecretSet { name: name.into() }).unwrap();
    write_frame(&mut c.stream, FrameType::SecretIn, value).unwrap();
    c.recv().unwrap()
}

fn secret_rotate(c: &mut Conn, name: &str, value: &[u8]) -> DaemonMsg {
    c.send(&ClientMsg::SecretRotate { name: name.into() })
        .unwrap();
    write_frame(&mut c.stream, FrameType::SecretIn, value).unwrap();
    c.recv().unwrap()
}

fn secret_get(c: &mut Conn, name: &str) -> Vec<u8> {
    c.send(&ClientMsg::SecretGet { name: name.into() }).unwrap();
    match c.recv().unwrap() {
        DaemonMsg::SecretValue { name: n } => assert_eq!(n, name),
        other => panic!("unexpected {other:?}"),
    }
    let f = c.reader.read_frame(IdlePolicy::Deadline).unwrap().unwrap();
    assert_eq!(f.ty, FrameType::SecretOut);
    f.body.to_vec()
}

fn secret_list(c: &mut Conn) -> Vec<SecretMeta> {
    c.send(&ClientMsg::SecretList).unwrap();
    match c.recv().unwrap() {
        DaemonMsg::SecretListReply { secrets } => secrets,
        other => panic!("unexpected {other:?}"),
    }
}

fn fail_unlock_n(root: &TestRoot, n: usize) {
    for _ in 0..n {
        let mut c = admin(root);
        let (reply, _) = send_unlock(&mut c, "wrong password!!", 60);
        expect_error(reply, ErrorCode::WrongPasswordOrTampered);
        expect_closed(&mut c);
    }
}

#[test]
fn mutual_auth_unlock_then_response_round_trip() {
    let root = TestRoot::new();
    init_fast(&root);
    let _d = start_daemon(&root);
    let mut c = admin(&root);
    let (reply, s_mac) = send_unlock(&mut c, PASSWORD, 600);
    match reply {
        DaemonMsg::AuthOk {
            server_mac,
            generation,
            last_write_unix,
        } => {
            assert_eq!(hex_decode::<32>(&server_mac).unwrap(), s_mac);
            assert_eq!(generation, Some(1));
            assert!(last_write_unix.unwrap() > 0);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(secret_list(&mut c).is_empty());
    let st = c.status().unwrap();
    assert!(!st.locked);
    assert_eq!(st.kdf_id, Some(KdfId::FastTest.as_byte()));
    let weak_before = st.weak_password.expect("weak_password when unlocked");
    assert!(!weak_before, "init only flags genuinely weak passwords");
    assert_eq!(st.generation, Some(1));
    assert!(st.signer_fingerprint.is_some());
    let ttl = st.ttl_remaining_secs.unwrap();
    assert!((590..=600).contains(&ttl), "ttl {ttl}");

    // Second connection: challenge from latched RAM state, mutual auth.
    let mut c2 = admin(&root);
    let ch = auth_init(&mut c2).unwrap();
    assert!(!ch.locked);
    let (reply, s_mac) = send_response(&mut c2, &ch, PASSWORD);
    match reply {
        DaemonMsg::AuthOk {
            server_mac,
            generation,
            ..
        } => {
            assert_eq!(hex_decode::<32>(&server_mac).unwrap(), s_mac);
            assert_eq!(generation, Some(1));
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(secret_list(&mut c2).is_empty());

    // auth_response with no pending challenge → invalid_request.
    let mut c3 = admin(&root);
    c3.send(&ClientMsg::AuthResponse {
        nonce_c: hex_lower(&[0u8; 32]),
        client_mac: hex_lower(&[0u8; 32]),
    })
    .unwrap();
    expect_error(c3.recv().unwrap(), ErrorCode::InvalidRequest);
    expect_closed(&mut c3);

    // Second unlock while unlocked → invalid_request.
    let mut c4 = admin(&root);
    let ch = auth_init(&mut c4).unwrap();
    let keys = derive_keys(&root_for(PASSWORD, &ch));
    let nonce_c = [1u8; 32];
    c4.send(&ClientMsg::AuthUnlock {
        nonce_c: hex_lower(&nonce_c),
        client_mac: hex_lower(&client_mac(&keys.k_auth, &ch.nonce_s, &nonce_c)),
        ttl_secs: 60,
    })
    .unwrap();
    write_frame(&mut c4.stream, FrameType::RootKey, &[0u8; 32]).unwrap();
    expect_error(c4.recv().unwrap(), ErrorCode::InvalidRequest);

    // auth_response while locked → vault_locked.
    c.send(&ClientMsg::Lock).unwrap();
    assert_eq!(c.recv().unwrap(), DaemonMsg::Ok);
    let mut c5 = admin(&root);
    let ch = auth_init(&mut c5).unwrap();
    assert!(ch.locked);
    let (reply, _) = send_response(&mut c5, &ch, PASSWORD);
    expect_error(reply, ErrorCode::VaultLocked);
}

#[test]
fn wrong_password_unlock_counts_and_backoff_after_five() {
    let root = TestRoot::new();
    init_fast(&root);
    let _d = start_daemon(&root);
    fail_unlock_n(&root, 5);
    let mut c = admin(&root);
    match auth_init(&mut c).map_err(|m| *m) {
        Err(DaemonMsg::RateLimited { retry_after_secs }) => {
            assert!((1..=30).contains(&retry_after_secs), "{retry_after_secs}")
        }
        other => panic!("expected rate_limited, got {:?}", other.err()),
    }
    expect_closed(&mut c);
    assert!(admin(&root).status().unwrap().locked);
}

#[test]
fn parallel_preopened_auth_burst_rechecked() {
    let root = TestRoot::new();
    init_fast(&root);
    let _d = start_daemon(&root);
    let _u = unlock(&root, PASSWORD, 600);
    let mut conns: Vec<(Conn, Challenge)> = (0..8)
        .map(|_| {
            let mut c = admin(&root);
            let ch = auth_init(&mut c).unwrap();
            (c, ch)
        })
        .collect();
    for (c, ch) in conns.iter_mut().take(5) {
        let (reply, _) = send_response(c, ch, "wrong password!!");
        expect_error(reply, ErrorCode::AuthFailed);
        expect_closed(c);
    }
    for (c, ch) in conns.iter_mut().skip(5) {
        let (reply, _) = send_response(c, ch, PASSWORD);
        match reply {
            DaemonMsg::RateLimited { retry_after_secs } => {
                assert!((1..=30).contains(&retry_after_secs))
            }
            other => panic!("expected rate_limited, got {other:?}"),
        }
        expect_closed(c);
    }
    let mut c = admin(&root);
    assert!(matches!(
        auth_init(&mut c).map_err(|m| *m),
        Err(DaemonMsg::RateLimited { .. })
    ));
}

#[test]
fn status_lock_stop_work_during_backoff() {
    let root = TestRoot::new();
    init_fast(&root);
    let mut d = start_daemon(&root);
    fail_unlock_n(&root, 5);
    let mut c = admin(&root);
    assert!(c.status().unwrap().locked);
    c.send(&ClientMsg::Lock).unwrap();
    assert_eq!(c.recv().unwrap(), DaemonMsg::Ok);
    c.send(&ClientMsg::Stop).unwrap();
    assert_eq!(c.recv().unwrap(), DaemonMsg::Ok);
    let st = d
        .wait_exit(Duration::from_secs(10))
        .expect("daemon did not exit after stop");
    assert!(st.success());
}

#[test]
fn unlocked_disk_swap_cannot_hijack_admin_auth() {
    let root = TestRoot::new();
    init_fast(&root);
    let other = TestRoot::new();
    // `init_fast` always uses PASSWORD; create the attacker vault by hand.
    {
        let mut child = pvault(&other)
            .args([
                "init",
                "--kdf",
                "fast-test",
                "--weak-password",
                "--password-stdin",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(format!("{PASSWORD_B}\n").as_bytes())
            .unwrap();
        assert!(child.wait().unwrap().success());
    }
    let _d = start_daemon(&root);
    let _u = unlock(&root, PASSWORD, 600);

    let vault = root.paths().vault_pv();
    let tmp = vault.with_extension("swap");
    std::fs::copy(other.paths().vault_pv(), &tmp).unwrap();
    std::fs::rename(&tmp, &vault).unwrap();

    // Password B (matching the swapped-in file) is rejected: auth uses RAM keys.
    let mut cb = admin(&root);
    let ch = auth_init(&mut cb).unwrap();
    assert!(!ch.locked);
    let (reply, _) = send_response(&mut cb, &ch, PASSWORD_B);
    expect_error(reply, ErrorCode::AuthFailed);
    expect_closed(&mut cb);

    // Password A still authenticates.
    let mut ca = authed(&root, PASSWORD);
    let reply = secret_set(&mut ca, "token", b"value-12345678");
    expect_error(reply, ErrorCode::VaultChangedOnDisk);
    expect_closed(&mut ca);
    assert!(admin(&root).status().unwrap().locked);
}

#[test]
fn secret_crud_over_admin_protocol() {
    let root = TestRoot::new();
    init_fast(&root);
    let _d = start_daemon(&root);
    let mut c = unlock(&root, PASSWORD, 600);
    assert_eq!(
        secret_set(&mut c, "gh.token", b"ghp_value_1234"),
        DaemonMsg::Ok
    );
    assert_eq!(secret_set(&mut c, "aws", b"aws-secret-xyz"), DaemonMsg::Ok);
    let list = secret_list(&mut c);
    let names: Vec<&str> = list.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, ["aws", "gh.token"]);
    assert_eq!(list[1].rotations, 0);
    assert_eq!(secret_get(&mut c, "gh.token"), b"ghp_value_1234");
    assert_eq!(c.status().unwrap().generation, Some(3));

    assert_eq!(
        secret_rotate(&mut c, "gh.token", b"ghp_value_5678"),
        DaemonMsg::Ok
    );
    assert_eq!(secret_get(&mut c, "gh.token"), b"ghp_value_5678");
    let list = secret_list(&mut c);
    assert_eq!(list[1].rotations, 1);

    c.send(&ClientMsg::SecretRm { name: "aws".into() }).unwrap();
    assert_eq!(c.recv().unwrap(), DaemonMsg::Ok);
    assert_eq!(secret_list(&mut c).len(), 1);

    // Every failure closes the connection.
    let reply = secret_set(&mut c, "gh.token", b"another-value");
    expect_error(reply, ErrorCode::SecretExists);
    expect_closed(&mut c);

    let mut c = authed(&root, PASSWORD);
    let reply = secret_rotate(&mut c, "nope", b"another-value");
    expect_error(reply, ErrorCode::SecretMissing);
    expect_closed(&mut c);

    let mut c = authed(&root, PASSWORD);
    let reply = secret_set(&mut c, "nul", b"bad\0value-123");
    expect_error(reply, ErrorCode::InvalidSecretValue);
    expect_closed(&mut c);

    let mut c = authed(&root, PASSWORD);
    c.send(&ClientMsg::SecretGet { name: "aws".into() })
        .unwrap();
    expect_error(c.recv().unwrap(), ErrorCode::SecretMissing);

    // Persisted: survives lock + re-unlock.
    let mut c = admin(&root);
    c.send(&ClientMsg::Lock).unwrap();
    assert_eq!(c.recv().unwrap(), DaemonMsg::Ok);
    let mut c = unlock(&root, PASSWORD, 600);
    assert_eq!(secret_get(&mut c, "gh.token"), b"ghp_value_5678");
}

#[test]
fn passwd_rewrap_latches_new_keys() {
    let root = TestRoot::new();
    init_fast(&root);
    let mut d = start_daemon(&root);
    let mut c = unlock(&root, PASSWORD, 600);
    assert_eq!(secret_set(&mut c, "keep", b"keep-me-123"), DaemonMsg::Ok);

    let new_salt = [0x5cu8; 16];
    let new_root = derive_root(PASSWORD_B, &new_salt, KdfId::FastTest).unwrap();
    c.send(&ClientMsg::PasswdRewrap {
        new_salt: hex_lower(&new_salt),
        new_kdf_id: KdfId::FastTest.as_byte(),
        weak_password: true,
    })
    .unwrap();
    write_frame(&mut c.stream, FrameType::RootKey, new_root.as_bytes()).unwrap();
    assert_eq!(c.recv().unwrap(), DaemonMsg::Ok);
    let st = c.status().unwrap();
    assert_eq!(st.weak_password, Some(true));
    assert_eq!(st.generation, Some(3));

    // New challenge carries the new salt; old password fails, new succeeds.
    let mut c1 = admin(&root);
    let ch = auth_init(&mut c1).unwrap();
    assert_eq!(ch.salt, new_salt);
    let (reply, _) = send_response(&mut c1, &ch, PASSWORD);
    expect_error(reply, ErrorCode::AuthFailed);
    let mut c2 = authed(&root, PASSWORD_B);
    assert_eq!(secret_get(&mut c2, "keep"), b"keep-me-123");
    assert_eq!(
        secret_set(&mut c2, "after", b"after-rewrap-1"),
        DaemonMsg::Ok
    );
    drop(c2);

    // Restart: the file on disk is sealed under the new password.
    c.send(&ClientMsg::Stop).unwrap();
    assert_eq!(c.recv().unwrap(), DaemonMsg::Ok);
    assert!(d.wait_exit(Duration::from_secs(10)).is_some());
    let _d2 = start_daemon(&root);
    let mut c = admin(&root);
    let (reply, _) = send_unlock(&mut c, PASSWORD, 60);
    expect_error(reply, ErrorCode::WrongPasswordOrTampered);
    let mut c = unlock(&root, PASSWORD_B, 60);
    assert_eq!(secret_get(&mut c, "keep"), b"keep-me-123");
    assert_eq!(secret_get(&mut c, "after"), b"after-rewrap-1");
}

#[test]
fn extend_ttl_extends_session() {
    let root = TestRoot::new();
    init_fast(&root);
    let _d = start_daemon(&root);
    let mut c = unlock(&root, PASSWORD, 2);
    c.send(&ClientMsg::ExtendTtl { ttl_secs: 3600 }).unwrap();
    assert_eq!(c.recv().unwrap(), DaemonMsg::Ok);
    let ttl = c.status().unwrap().ttl_remaining_secs.unwrap();
    assert!(ttl > 3000, "ttl {ttl}");
    std::thread::sleep(Duration::from_millis(2500));
    let st = c.status().unwrap();
    assert!(!st.locked);

    // Unauthenticated extend_ttl → auth_failed.
    let mut u = admin(&root);
    u.send(&ClientMsg::ExtendTtl { ttl_secs: 10 }).unwrap();
    expect_error(u.recv().unwrap(), ErrorCode::AuthFailed);
}

#[test]
fn ttl_expiry_locks_vault() {
    let root = TestRoot::new();
    init_fast(&root);
    let _d = start_daemon(&root);
    let mut c = unlock(&root, PASSWORD, 1);
    assert!(!c.status().unwrap().locked);
    std::thread::sleep(Duration::from_millis(1500));
    let st = c.status().unwrap();
    assert!(st.locked);
    assert_eq!(st.generation, None);
    c.send(&ClientMsg::SecretList).unwrap();
    expect_error(c.recv().unwrap(), ErrorCode::VaultLocked);
}

#[test]
fn ttl_expiry_denies_exec() {
    let root = TestRoot::new();
    init_fast(&root);
    let _d = start_daemon(&root);
    let c = unlock(&root, PASSWORD, 1);
    drop(c);
    std::thread::sleep(Duration::from_millis(1500));
    let mut a = Conn::connect(&root.paths().agent_sock()).unwrap();
    a.hello(Role::Agent).unwrap();
    a.send(&ClientMsg::Exec(ExecRequest {
        mode: ExecMode::BrokeredExec,
        tool: "gh".into(),
        argv: vec!["pr".into(), "list".into()],
        cwd: "/tmp".into(),
        env: BTreeMap::new(),
        stdin: false,
    }))
    .unwrap();
    match a.recv().unwrap() {
        DaemonMsg::Denied { code, message } => {
            assert_eq!(code, DenyCode::VaultLocked, "{message}");
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(a.recv().is_err(), "connection closes after the denial");
}

// ---------------------------------------------------------------------------
// T2.6: CLI admin client (peer verification, auto-start, unlock/lock/status,
// passwd, secret commands).
// ---------------------------------------------------------------------------

use std::os::unix::net::UnixListener;

/// The CLI binary at `exe` with the same scrubbed environment as [`pvault`].
fn pvault_at(root: &TestRoot, exe: &Path) -> Command {
    let mut cmd = Command::new(exe);
    cmd.env_clear()
        .env("HOME", &root.user_home)
        .env("PVAULT_HOME", &root.pv_home)
        .env("PATH", "/usr/bin:/bin");
    cmd
}

/// Runs `cmd` with `stdin` (or `/dev/null`) and a 60 s timeout.
fn run_with_stdin(mut cmd: Command, stdin: Option<&str>) -> Output {
    cmd.stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    if let Some(input) = stdin {
        let mut w = child.stdin.take().unwrap();
        // The CLI may exit before reading stdin; a broken pipe is fine.
        let _ = w.write_all(input.as_bytes());
    }
    output_with_timeout(child, Duration::from_secs(60))
}

fn cli(root: &TestRoot, args: &[&str], stdin: Option<&str>) -> Output {
    let mut cmd = pvault(root);
    cmd.args(args);
    run_with_stdin(cmd, stdin)
}

fn stdout_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[track_caller]
fn assert_ok(out: &Output) {
    assert!(
        out.status.success(),
        "exit {}: stdout={} stderr={}",
        out.status,
        stdout_of(out),
        stderr_of(out)
    );
}

#[track_caller]
fn assert_fails_with(out: &Output, code: &str) {
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_of(out));
    assert!(
        stderr_of(out).contains(&format!("pvault: {code}:")),
        "expected {code}, stderr: {}",
        stderr_of(out)
    );
}

/// The value of `key: value` in `pvault status` output.
fn status_field(out: &str, key: &str) -> String {
    out.lines()
        .find_map(|l| l.strip_prefix(&format!("{key}: ")))
        .unwrap_or_else(|| panic!("no {key} in status output: {out}"))
        .to_owned()
}

/// A listener planted at `path` that counts every byte it receives on its
/// first connection.
struct FakeListener {
    handle: Option<std::thread::JoinHandle<Option<usize>>>,
}

impl FakeListener {
    fn bind(path: &Path) -> Self {
        let listener = UnixListener::bind(path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let handle = std::thread::spawn(move || {
            let end = Instant::now() + Duration::from_secs(30);
            let (mut s, _) = loop {
                match listener.accept() {
                    Ok(c) => break c,
                    Err(_) if Instant::now() < end => std::thread::sleep(Duration::from_millis(10)),
                    Err(_) => return None,
                }
            };
            s.set_nonblocking(false).unwrap();
            // macOS rejects setsockopt with EINVAL once the peer closed the
            // socket; `read_to_end` then returns the buffered bytes at once.
            if let Err(e) = s.set_read_timeout(Some(Duration::from_secs(20))) {
                assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{e}");
            }
            let mut buf = Vec::new();
            let _ = s.read_to_end(&mut buf);
            Some(buf.len())
        });
        Self {
            handle: Some(handle),
        }
    }

    /// Bytes received on the accepted connection (`None` = never connected).
    fn bytes_received(mut self) -> Option<usize> {
        self.handle.take().unwrap().join().unwrap()
    }
}

fn ensure_run_dir(root: &TestRoot) {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(root.paths().run_dir())
        .unwrap();
}

#[test]
fn fake_admin_socket_rejected_before_prompt() {
    let root = TestRoot::new();
    init_fast(&root);
    ensure_run_dir(&root);
    let fake = FakeListener::bind(&root.paths().admin_sock());
    let out = cli(
        &root,
        &["unlock", "--password-stdin"],
        Some(&format!("{PASSWORD}\n")),
    );
    assert_fails_with(&out, "admin_socket_untrusted");
    assert_eq!(fake.bytes_received(), Some(0), "client sent bytes");
    // No daemon was auto-started behind the planted socket.
    assert_eq!(
        pentimento_agent_vault::shim::daemon_lock_holder(&root.paths()).unwrap(),
        None
    );
}

#[test]
fn real_daemon_trusted_despite_non_dumpable() {
    let root = TestRoot::new();
    init_fast(&root);
    let _d = start_daemon(&root);
    let out = cli(&root, &["status"], None);
    assert_ok(&out);
    let s = stdout_of(&out);
    assert_eq!(status_field(&s, "state"), "locked");
    assert_eq!(status_field(&s, "ttl_remaining"), "none");
    assert_eq!(status_field(&s, "generation"), "none");
    for key in ["mlock", "pending", "kdf", "weak_password", "signer"] {
        status_field(&s, key);
    }
    assert!(!stderr_of(&out).contains("older build"));
}

#[test]
fn fake_admin_socket_with_live_daemon_rejected() {
    let root = TestRoot::new();
    init_fast(&root);
    let mut d = start_daemon(&root);
    let sock = root.paths().admin_sock();
    std::fs::remove_file(&sock).unwrap();
    let fake = FakeListener::bind(&sock);
    let out = cli(
        &root,
        &["unlock", "--password-stdin"],
        Some(&format!("{PASSWORD}\n")),
    );
    assert_fails_with(&out, "admin_socket_untrusted");
    assert_eq!(fake.bytes_received(), Some(0), "client sent bytes");
    // The real daemon still holds the pidfile lock.
    assert_eq!(
        pentimento_agent_vault::shim::daemon_lock_holder(&root.paths()).unwrap(),
        Some(i32::try_from(d.pid()).unwrap())
    );
    d.sigkill();
}

/// Copies the binary into `dir` under its own basename (dispatch is by
/// `argv[0]`); exec of the copy is retried on `ETXTBSY` by [`spawn_retry`].
fn copy_binary(dir: &Path) -> PathBuf {
    std::fs::create_dir(dir).unwrap();
    let dst = dir.join("pentimento-agent-vault");
    std::fs::copy(BIN, &dst).unwrap();
    dst
}

/// Spawns `cmd`, retrying while another thread's fork still holds the
/// freshly written binary open for writing (`ETXTBSY`).
fn spawn_retry(cmd: &mut Command) -> Child {
    let mut tries = 0;
    loop {
        match cmd.spawn() {
            Ok(c) => return c,
            Err(e) if e.raw_os_error() == Some(26) && tries < 50 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => panic!("spawn failed: {e}"),
        }
    }
}

fn run_retry(mut cmd: Command, stdin: Option<&str>) -> Output {
    cmd.stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let mut child = spawn_retry(&mut cmd);
    if let Some(input) = stdin {
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    }
    output_with_timeout(child, Duration::from_secs(60))
}

#[test]
fn stale_binary_detected_status_lock_stop_still_work() {
    let root = TestRoot::new();
    init_fast(&root);
    let bins = tempfile::Builder::new()
        .prefix("pvbin")
        .tempdir_in("/tmp")
        .unwrap();
    let bin_a = copy_binary(&bins.path().join("a"));
    let bin_b = copy_binary(&bins.path().join("b"));

    let mut cmd = pvault_at(&root, &bin_a);
    cmd.arg("daemon")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let child = spawn_retry(&mut cmd);
    let admin_sock = root.paths().admin_sock();
    let mut d = DaemonGuard {
        child: Some(child),
        admin_sock: admin_sock.clone(),
    };
    let end = Instant::now() + Duration::from_secs(15);
    while AdminClient::try_connect(&admin_sock)
        .and_then(|mut c| c.status())
        .is_err()
    {
        assert!(Instant::now() < end, "daemon A did not come up");
        std::thread::sleep(Duration::from_millis(25));
    }

    // Authenticated commands are refused before any password is read.
    let mut unlock = pvault_at(&root, &bin_b);
    unlock.args(["unlock", "--password-stdin"]);
    let out = run_retry(unlock, Some(&format!("{PASSWORD}\n")));
    assert_fails_with(&out, "daemon_stale_binary");
    assert!(
        stderr_of(&out).contains("daemon is running an older build; run pvault daemon --stop"),
        "stderr: {}",
        stderr_of(&out)
    );

    let mut status = pvault_at(&root, &bin_b);
    status.arg("status");
    let out = run_retry(status, None);
    assert_ok(&out);
    assert_eq!(status_field(&stdout_of(&out), "state"), "locked");
    assert!(stderr_of(&out).contains("older build"));

    let mut lock = pvault_at(&root, &bin_b);
    lock.arg("lock");
    assert_ok(&run_retry(lock, None));

    let mut stop = pvault_at(&root, &bin_b);
    stop.args(["daemon", "--stop"]);
    let out = run_retry(stop, None);
    assert_ok(&out);
    assert!(stdout_of(&out).contains("daemon stopped"));
    let st = d
        .wait_exit(Duration::from_secs(10))
        .expect("daemon A did not exit after --stop");
    assert!(st.success());
}

/// Stops a daemon the CLI auto-started (not a child of the test).
struct DetachedDaemon<'a>(&'a TestRoot);

impl Drop for DetachedDaemon<'_> {
    fn drop(&mut self) {
        let _ = cli(self.0, &["daemon", "--stop"], None);
    }
}

#[test]
fn cli_unlock_auto_starts_daemon_with_clean_env() {
    let root = TestRoot::new();
    init_fast(&root);
    let _guard = DetachedDaemon(&root);
    assert!(!root.paths().admin_sock().exists());
    let mut cmd = pvault(&root);
    cmd.env("LD_LIBRARY_PATH", "/nonexistent")
        .args(["unlock", "--password-stdin"]);
    let out = run_with_stdin(cmd, Some(&format!("{PASSWORD}\n")));
    assert_ok(&out);
    let line = stdout_of(&out);
    assert!(
        line.starts_with("unlocked generation=1 last_write_unix="),
        "stdout: {line}"
    );
    let holder = pentimento_agent_vault::shim::daemon_lock_holder(&root.paths()).unwrap();
    assert!(holder.is_some(), "no pidfile lock holder");
    let out = cli(&root, &["status"], None);
    assert_ok(&out);
    let s = stdout_of(&out);
    assert_eq!(status_field(&s, "state"), "unlocked");
    assert_eq!(status_field(&s, "kdf"), "fast-test");
    assert_eq!(status_field(&s, "generation"), "1");
}

#[test]
fn cli_unlock_twice_extends_ttl() {
    let root = TestRoot::new();
    init_fast(&root);
    let _d = start_daemon(&root);
    let pw = format!("{PASSWORD}\n");
    let out = cli(
        &root,
        &["unlock", "--ttl", "30s", "--password-stdin"],
        Some(&pw),
    );
    assert_ok(&out);
    assert!(stdout_of(&out).starts_with("unlocked generation=1 "));
    let ttl = status_field(&stdout_of(&cli(&root, &["status"], None)), "ttl_remaining");
    let secs: u64 = ttl.strip_suffix('s').unwrap().parse().unwrap();
    assert!((20..=30).contains(&secs), "ttl {ttl}");

    let out = cli(
        &root,
        &["unlock", "--ttl", "2h", "--password-stdin"],
        Some(&pw),
    );
    assert_ok(&out);
    assert_eq!(stdout_of(&out).trim_end(), "ttl extended to 7200s");
    let ttl = status_field(&stdout_of(&cli(&root, &["status"], None)), "ttl_remaining");
    let secs: u64 = ttl.strip_suffix('s').unwrap().parse().unwrap();
    assert!((7100..=7200).contains(&secs), "ttl {ttl}");

    // Wrong password on the extend path is rejected.
    let out = cli(
        &root,
        &["unlock", "--password-stdin"],
        Some("wrong password!!\n"),
    );
    assert_fails_with(&out, "auth_failed");

    // `lock` then status reports locked.
    assert_ok(&cli(&root, &["lock"], None));
    let s = stdout_of(&cli(&root, &["status"], None));
    assert_eq!(status_field(&s, "state"), "locked");
}

#[test]
fn cli_passwd_with_password_stdin() {
    let root = TestRoot::new();
    init_fast(&root);
    let _d = start_daemon(&root);
    assert_ok(&cli(
        &root,
        &["unlock", "--password-stdin"],
        Some(&format!("{PASSWORD}\n")),
    ));

    // One line only → usage error, nothing changed.
    let out = cli(
        &root,
        &["passwd", "--weak-password", "--password-stdin"],
        Some(&format!("{PASSWORD}\n")),
    );
    assert_fails_with(&out, "usage");

    let out = cli(
        &root,
        &["passwd", "--weak-password", "--password-stdin"],
        Some(&format!("{PASSWORD}\n{PASSWORD_B}\n")),
    );
    assert_ok(&out);
    let s = stdout_of(&cli(&root, &["status"], None));
    assert_eq!(status_field(&s, "kdf"), "fast-test", "kdf kept");
    assert_eq!(status_field(&s, "generation"), "2");

    // Old password no longer authenticates; the new one does.
    let mut c = admin(&root);
    let ch = auth_init(&mut c).unwrap();
    let (reply, _) = send_response(&mut c, &ch, PASSWORD);
    expect_error(reply, ErrorCode::AuthFailed);
    drop(authed(&root, PASSWORD_B));

    // After lock, unlock with the new password via the CLI.
    assert_ok(&cli(&root, &["lock"], None));
    let out = cli(
        &root,
        &["unlock", "--password-stdin"],
        Some(&format!("{PASSWORD}\n")),
    );
    assert_fails_with(&out, "wrong_password_or_tampered");
    assert_ok(&cli(
        &root,
        &["unlock", "--password-stdin"],
        Some(&format!("{PASSWORD_B}\n")),
    ));

    // A weak new password without --weak-password is refused.
    let out = cli(
        &root,
        &["passwd", "--password-stdin"],
        Some(&format!("{PASSWORD_B}\nshort\n")),
    );
    assert_fails_with(&out, "weak_password");
}

/// A pseudo-terminal pair; the slave becomes the child's controlling TTY.
struct Pty {
    master: std::fs::File,
    slave: std::fs::File,
}

impl Pty {
    fn open() -> Self {
        use rustix::pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags};
        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        // Keep the master out of the child (portable: no `O_CLOEXEC` on macOS).
        rustix::io::fcntl_setfd(&master, rustix::io::FdFlags::CLOEXEC).unwrap();
        grantpt(&master).unwrap();
        unlockpt(&master).unwrap();
        let name = ptsname(&master, Vec::new()).unwrap();
        let slave = OpenOptions::new()
            .read(true)
            .write(true)
            .open(name.to_str().unwrap())
            .unwrap();
        Self {
            master: std::fs::File::from(master),
            slave,
        }
    }

    /// Makes the slave the controlling terminal of `cmd`'s child.
    fn attach(&self, cmd: &mut Command) {
        use std::os::fd::{AsRawFd, BorrowedFd};
        let fd = self.slave.as_raw_fd();
        // SAFETY: the closure runs in the forked child before exec and only
        // calls async-signal-safe syscalls (`setsid`, `ioctl`). `fd` is the
        // slave descriptor, which stays open in the parent until after
        // `spawn` returns and is therefore valid in the child.
        unsafe {
            cmd.pre_exec(move || {
                rustix::process::setsid()?;
                let slave = BorrowedFd::borrow_raw(fd);
                rustix::process::ioctl_tiocsctty(slave)?;
                Ok(())
            });
        }
    }
}

#[test]
fn cli_secret_set_stdin_prompts_password_on_tty() {
    let root = TestRoot::new();
    init_fast(&root);
    let _d = start_daemon(&root);
    assert_ok(&cli(
        &root,
        &["unlock", "--password-stdin"],
        Some(&format!("{PASSWORD}\n")),
    ));

    let pty = Pty::open();
    let mut cmd = pvault(&root);
    cmd.args(["secret", "set", "gh.token", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    pty.attach(&mut cmd);
    let mut child = cmd.spawn().unwrap();
    // The parent keeps the slave open until the child exits: otherwise the
    // master reads EIO in the window before the child opens `/dev/tty`.
    let Pty { master, slave } = pty;
    {
        let mut w = child.stdin.take().unwrap();
        w.write_all(b"ghp_from_stdin_123\n").unwrap();
    }

    // Collect everything the child writes to the terminal.
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let mut reader = master.try_clone().unwrap();
    let seen_r = std::sync::Arc::clone(&seen);
    std::thread::spawn(move || {
        let mut buf = [0u8; 256];
        while let Ok(n) = reader.read(&mut buf) {
            if n == 0 {
                break;
            }
            seen_r.lock().unwrap().extend_from_slice(&buf[..n]);
        }
    });
    let end = Instant::now() + Duration::from_secs(20);
    while !String::from_utf8_lossy(&seen.lock().unwrap()).contains("Password: ") {
        if Instant::now() >= end || child.try_wait().unwrap().is_some() {
            let out = output_with_timeout(child, Duration::from_secs(5));
            panic!(
                "no password prompt on the tty: tty={:?} exit={} stderr={}",
                String::from_utf8_lossy(&seen.lock().unwrap()),
                out.status,
                stderr_of(&out)
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut w = master;
    w.write_all(format!("{PASSWORD}\n").as_bytes()).unwrap();

    let out = output_with_timeout(child, Duration::from_secs(60));
    drop(slave);
    assert_ok(&out);
    let tty_text = String::from_utf8_lossy(&seen.lock().unwrap()).into_owned();
    assert!(
        !tty_text.contains(PASSWORD),
        "password echoed on the tty: {tty_text}"
    );

    let mut c = authed(&root, PASSWORD);
    assert_eq!(secret_get(&mut c, "gh.token"), b"ghp_from_stdin_123");
}

#[test]
fn cli_secret_get_refuses_non_tty_stdout() {
    let root = TestRoot::new();
    init_fast(&root);
    let out = cli(&root, &["secret", "get", "gh.token"], None);
    assert_fails_with(&out, "not_a_tty");
    // Refused before connecting: nothing was auto-started.
    assert!(!root.paths().admin_sock().exists());

    // Invalid names are rejected locally for the other subcommands too.
    let out = cli(
        &root,
        &["secret", "set", "Bad Name", "--stdin"],
        Some("x\n"),
    );
    assert_fails_with(&out, "invalid_secret_name");
    let out = cli(
        &root,
        &["secret", "set", "short", "--stdin"],
        Some("tiny\n"),
    );
    assert_fails_with(&out, "invalid_secret_value");
}

// ---------------------------------------------------------------------------
// T3.3: audit wiring, `audit_verify` / `audit_tail`.
// ---------------------------------------------------------------------------

struct VerifyReply {
    ok: bool,
    entries: u64,
    checkpoints: u64,
    error: Option<String>,
}

fn audit_verify(c: &mut Conn) -> VerifyReply {
    c.send(&ClientMsg::AuditVerify).unwrap();
    match c.recv().unwrap() {
        DaemonMsg::AuditVerifyReply {
            ok,
            entries,
            checkpoints,
            error,
            ..
        } => VerifyReply {
            ok,
            entries,
            checkpoints,
            error,
        },
        other => panic!("unexpected {other:?}"),
    }
}

/// Every complete line of `audit.log`, parsed.
fn audit_log_lines(root: &TestRoot) -> Vec<serde_json::Value> {
    let text = std::fs::read_to_string(root.paths().audit_log()).unwrap();
    text.lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn events(lines: &[serde_json::Value]) -> Vec<String> {
    lines
        .iter()
        .map(|l| l["event"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn audit_chain_records_unlock_secret_lock_checkpoint_and_verifies() {
    let root = TestRoot::new();
    init_fast(&root);
    let _d = start_daemon(&root);
    let mut c = unlock(&root, PASSWORD, 600);
    assert_eq!(secret_set(&mut c, "gh.token", b"value-one"), DaemonMsg::Ok);
    assert_eq!(secret_get(&mut c, "gh.token"), b"value-one");
    c.send(&ClientMsg::Lock).unwrap();
    assert_eq!(c.recv().unwrap(), DaemonMsg::Ok);

    let mut c = unlock(&root, PASSWORD, 600);
    let r = audit_verify(&mut c);
    assert!(r.ok, "verify failed: {:?}", r.error);
    assert!(r.checkpoints >= 1);
    assert!(r.entries >= 8, "entries = {}", r.entries);

    let lines = audit_log_lines(&root);
    let ev = events(&lines);
    let pos = |name: &str| ev.iter().position(|e| e == name).unwrap();
    assert!(pos("unlock") < pos("secret_set"));
    assert!(pos("secret_set") < pos("secret_get"));
    assert!(pos("secret_get") < pos("lock"));
    assert_eq!(ev[pos("lock") + 1], "checkpoint");
    assert_eq!(ev.iter().filter(|e| *e == "unlock").count(), 2);
    let set = &lines[pos("secret_set")];
    assert_eq!(set["argv"], serde_json::json!(["gh.token"]));
    assert!(set["mac"].is_string());
    assert!(lines[pos("unlock")]["generation"].is_u64());
    let auth = &lines[pos("admin_auth")];
    assert_eq!(auth["decision"], "allowed");
    // The secret value never reaches the log.
    let raw = std::fs::read_to_string(root.paths().audit_log()).unwrap();
    assert!(!raw.contains("value-one"));

    // audit_tail returns the newest lines, oldest first.
    c.send(&ClientMsg::AuditTail { n: 2 }).unwrap();
    match c.recv().unwrap() {
        DaemonMsg::AuditTailReply { lines: tail } => {
            assert_eq!(tail.len(), 2);
            assert!(tail[1].contains("\"event\":\"unlock\""), "{tail:?}");
        }
        other => panic!("unexpected {other:?}"),
    }
    c.send(&ClientMsg::AuditTail { n: 10_001 }).unwrap();
    expect_error(c.recv().unwrap(), ErrorCode::InvalidRequest);
}

#[test]
fn failed_auth_audited_as_denied() {
    let root = TestRoot::new();
    init_fast(&root);
    let _d = start_daemon(&root);
    fail_unlock_n(&root, 1);
    let mut c = unlock(&root, PASSWORD, 600);
    let mut c2 = admin(&root);
    let ch = auth_init(&mut c2).unwrap();
    let (reply, _) = send_response(&mut c2, &ch, PASSWORD_B);
    expect_error(reply, ErrorCode::AuthFailed);

    let lines = audit_log_lines(&root);
    let denied: Vec<_> = lines
        .iter()
        .filter(|l| l["event"] == "admin_auth" && l["decision"] == "denied")
        .collect();
    assert_eq!(denied.len(), 2, "{lines:?}");
    assert_eq!(denied[0]["code"], "wrong_password_or_tampered");
    assert!(denied[0]["mac"].is_null());
    assert_eq!(denied[1]["code"], "auth_failed");
    assert!(denied[1]["mac"].is_string());
    let r = audit_verify(&mut c);
    assert!(r.ok, "verify failed: {:?}", r.error);
}

fn send_root_frame_on_agent_socket(root: &TestRoot) {
    let mut a = Conn::connect(&root.paths().agent_sock()).unwrap();
    a.hello(Role::Agent).unwrap();
    write_frame(&mut a.stream, FrameType::RootKey, &[0u8; 32]).unwrap();
    match a.reader.read_frame(IdlePolicy::Deadline) {
        Ok(None) => {}
        Ok(Some(f)) => panic!("expected close, got frame {f:?}"),
        Err(e) => assert!(!e.message.contains("timeout"), "connection not closed: {e}"),
    }
}

#[test]
fn admin_frame_on_agent_socket_audited_protocol_violation() {
    let root = TestRoot::new();
    init_fast(&root);
    let _d = start_daemon(&root);
    let mut c = unlock(&root, PASSWORD, 600);
    send_root_frame_on_agent_socket(&root);
    c.send(&ClientMsg::Lock).unwrap();
    assert_eq!(c.recv().unwrap(), DaemonMsg::Ok);
    send_root_frame_on_agent_socket(&root);

    let lines = audit_log_lines(&root);
    let pv: Vec<_> = lines
        .iter()
        .filter(|l| l["event"] == "protocol_violation")
        .collect();
    assert_eq!(pv.len(), 2, "{lines:?}");
    assert!(pv[0]["mac"].is_string(), "unlocked entry must be MACed");
    assert!(pv[1]["mac"].is_null(), "locked entry must be mac: null");
    for p in &pv {
        assert_eq!(p["socket"], "host");
        assert_eq!(p["peer"]["uid"], sys::current_uid());
    }

    let mut c = unlock(&root, PASSWORD, 600);
    let r = audit_verify(&mut c);
    assert!(r.ok, "verify failed: {:?}", r.error);
}

#[test]
fn audit_dir_unwritable_blocks_admin_ops_but_not_lock() {
    let root = TestRoot::new();
    init_fast(&root);
    std::fs::create_dir(root.paths().audit_log()).unwrap();
    let mut d = start_daemon(&root);

    let mut c = admin(&root);
    match auth_init(&mut c) {
        Err(m) => expect_error(*m, ErrorCode::AuditUnavailable),
        Ok(_) => panic!("auth_init must fail while audit is unavailable"),
    }
    expect_closed(&mut c);

    let mut c = admin(&root);
    c.send(&ClientMsg::AuditTail { n: 5 }).unwrap();
    expect_error(c.recv().unwrap(), ErrorCode::AuditUnavailable);
    expect_closed(&mut c);

    let mut c = admin(&root);
    assert!(c.status().unwrap().locked);
    c.send(&ClientMsg::Lock).unwrap();
    assert_eq!(c.recv().unwrap(), DaemonMsg::Ok);
    c.send(&ClientMsg::Stop).unwrap();
    assert_eq!(c.recv().unwrap(), DaemonMsg::Ok);
    let st = d
        .wait_exit(Duration::from_secs(10))
        .expect("daemon did not exit after stop");
    assert!(st.success(), "daemon exit status {st}");
}

#[test]
fn checkpoint_every_64_entries() {
    let root = TestRoot::new();
    init_fast(&root);
    let _d = start_daemon(&root);
    // admin_auth + unlock + secret_set = 3 entries.
    let mut c = unlock(&root, PASSWORD, 600);
    assert_eq!(secret_set(&mut c, "k", b"value-kk"), DaemonMsg::Ok);
    for _ in 0..64 {
        assert_eq!(secret_get(&mut c, "k"), b"value-kk");
    }
    let lines = audit_log_lines(&root);
    let ckpts: Vec<_> = lines
        .iter()
        .filter(|l| l["event"] == "checkpoint")
        .collect();
    assert_eq!(ckpts.len(), 1, "{:?}", events(&lines));
    assert_eq!(ckpts[0]["seq"], 65);
    assert!(ckpts[0]["sig"].is_string());
    assert_eq!(ckpts[0]["head"], ckpts[0]["prev"]);
    let r = audit_verify(&mut c);
    assert!(r.ok, "verify failed: {:?}", r.error);
    assert_eq!(r.checkpoints, 1);
    assert_eq!(r.entries, 68);
}

#[test]
fn daemon_stop_audited_with_checkpoint_when_unlocked() {
    let root = TestRoot::new();
    init_fast(&root);
    let mut d = start_daemon(&root);
    let mut c = unlock(&root, PASSWORD, 600);
    c.send(&ClientMsg::Stop).unwrap();
    assert_eq!(c.recv().unwrap(), DaemonMsg::Ok);
    d.wait_exit(Duration::from_secs(10)).expect("no exit");
    let ev = events(&audit_log_lines(&root));
    assert_eq!(
        ev,
        ["admin_auth", "unlock", "daemon_stop", "checkpoint"],
        "{ev:?}"
    );

    // Stopping while locked writes a single `mac: null` daemon_stop.
    let mut d = start_daemon(&root);
    let mut c = admin(&root);
    c.send(&ClientMsg::Stop).unwrap();
    assert_eq!(c.recv().unwrap(), DaemonMsg::Ok);
    d.wait_exit(Duration::from_secs(10)).expect("no exit");
    let lines = audit_log_lines(&root);
    assert_eq!(lines.len(), 5);
    assert_eq!(lines[4]["event"], "daemon_stop");
    assert!(lines[4]["mac"].is_null());
}

// ---------------------------------------------------------------------------
// Watch stream vs. auth backoff (T5.4).
// ---------------------------------------------------------------------------

use pentimento_agent_vault::ipc::proto::{ApprovalOutcome, ApprovalView};
use pentimento_agent_vault::policy::sign::{read_top_level_version, sign_policy, PolicyScope};

const FAKE: &str = env!("CARGO_BIN_EXE_pvault-fake-tool");

/// Signs `text` as the global policy with the vault's key (offline).
fn sign_global_offline(root: &TestRoot, text: &str) {
    use pentimento_agent_vault::vault::format::{open_vault, parse_header, read_vault_file};
    use pentimento_agent_vault::vault::store::VaultBody;
    use pentimento_core::{SigningAlgorithm, SigningSecretKey};
    let file = read_vault_file(&root.paths().vault_pv()).unwrap();
    let header = parse_header(&file).unwrap();
    let rk = derive_root(PASSWORD, &header.salt, header.kdf_id).unwrap();
    let body = VaultBody::decode(&open_vault(&file, rk).unwrap().body_plain).unwrap();
    let sk = SigningSecretKey::from_seed(SigningAlgorithm::MlDsa87, *body.signer_seed);
    let version = read_top_level_version(text.as_bytes()).unwrap();
    let scope = PolicyScope::Global;
    let sig = sign_policy(
        &sk,
        &scope,
        text.as_bytes(),
        version,
        &mut getrandom::SysRng,
    )
    .unwrap();
    let (policy_path, sig_path) = scope.files(&root.paths());
    pentimento_agent_vault::fs_io::write_atomic(&policy_path, text.as_bytes(), 0o600, true)
        .unwrap();
    pentimento_agent_vault::fs_io::write_atomic(&sig_path, sig.as_bytes(), 0o600, true).unwrap();
}

/// A global policy where every exec of the fake tool needs approval.
fn approval_policy(exec: &Path, project: &Path) -> String {
    let sha =
        hex_lower(&pentimento_agent_vault::fs_io::sha256_file_nofollow(exec, 1 << 30).unwrap());
    format!(
        "schema = 1\nversion = 2\n\n[settings]\nexec_timeout_secs = 60\n\
         approval_timeout_secs = 30\nnotify = \"off\"\n\n\
         [tools.fake]\nexec = \"{}\"\nsha256 = \"{sha}\"\napprove_all = true\n\n\
         [tools.fake.env]\nFAKE_TOKEN = \"secret:tok\"\n\n\
         [tools.fake.args]\nallow_prefixes = [[\"exit\"]]\n\n\
         [[agent_sockets]]\nname = \"box\"\nworkspace = \"{}\"\n\
         container_root = \"/workspace\"\ntools = [\"fake\"]\n",
        exec.display(),
        project.display()
    )
}

#[test]
fn active_watch_survives_backoff() {
    use std::os::unix::fs::PermissionsExt;
    let root = TestRoot::new();
    init_fast(&root);
    let home = std::fs::canonicalize(&root.user_home).unwrap();
    let project = home.join("src").join("proj");
    std::fs::create_dir_all(&project).unwrap();
    let tools = root.pv_home.parent().unwrap().join("tools");
    std::fs::create_dir_all(&tools).unwrap();
    let exec = std::fs::canonicalize(&tools).unwrap().join("fake");
    std::fs::copy(FAKE, &exec).unwrap();
    std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();
    sign_global_offline(&root, &approval_policy(&exec, &project));
    let _d = start_daemon(&root);
    let mut c = unlock(&root, PASSWORD, 600);
    assert_eq!(secret_set(&mut c, "tok", b"tok-value-1234"), DaemonMsg::Ok);

    // An authenticated watch stream, opened before the backoff starts.
    let mut sub = authed(&root, PASSWORD);
    sub.send(&ClientMsg::Subscribe).unwrap();
    match sub.recv().unwrap() {
        DaemonMsg::ApprovalsReply { items } => assert!(items.is_empty(), "{items:?}"),
        other => panic!("unexpected {other:?}"),
    }

    // Five failed admin auths on other connections start the backoff.
    for _ in 0..5 {
        let mut bad = admin(&root);
        let ch = auth_init(&mut bad).unwrap_or_else(|m| panic!("auth_init: {m:?}"));
        let (reply, _) = send_response(&mut bad, &ch, "wrong password!!");
        expect_error(reply, ErrorCode::AuthFailed);
        expect_closed(&mut bad);
    }
    let mut sixth = admin(&root);
    assert!(matches!(
        auth_init(&mut sixth).map_err(|m| *m),
        Err(DaemonMsg::RateLimited { .. })
    ));

    // The watch stream still delivers events and resolves approvals inline.
    let shim = pvault(&root)
        .current_dir(&project)
        .args(["shim", "fake", "--", "exit", "4"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let approval: ApprovalView = match sub.recv().unwrap() {
        DaemonMsg::ApprovalRequested { approval } => approval,
        other => panic!("unexpected {other:?}"),
    };
    assert_eq!(approval.tool, "fake");
    sub.send(&ClientMsg::Approve {
        id: approval.id.clone(),
    })
    .unwrap();
    let (mut ok, mut resolved, mut finished) = (false, false, false);
    while !(ok && resolved && finished) {
        match sub.recv().unwrap() {
            DaemonMsg::Ok => ok = true,
            DaemonMsg::ApprovalResolved {
                id,
                outcome,
                tool,
                resolved_by,
            } => {
                assert_eq!(id, approval.id);
                assert_eq!(outcome, ApprovalOutcome::Approved);
                assert_eq!(tool.as_deref(), Some("fake"));
                assert_eq!(resolved_by.as_deref(), Some("admin"));
                resolved = true;
            }
            DaemonMsg::ExecStarted { tool, .. } => assert_eq!(tool, "fake"),
            DaemonMsg::ExecFinished { code, tool, .. } => {
                assert_eq!(code, Some(4));
                assert_eq!(tool.as_deref(), Some("fake"));
                finished = true;
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    let out = output_with_timeout(shim, Duration::from_secs(60));
    assert_eq!(out.status.code(), Some(4), "{}", stderr_of(&out));

    // The backoff is still in force for new authentications.
    let mut late = admin(&root);
    assert!(matches!(
        auth_init(&mut late).map_err(|m| *m),
        Err(DaemonMsg::RateLimited { .. })
    ));
}

#[test]
fn approver_messages_on_admin_socket_are_protocol_violations() {
    let root = TestRoot::new();
    init_fast(&root);
    let _d = start_daemon(&root);
    let mut unlocked = unlock(&root, PASSWORD, 600);
    let msgs = [
        ClientMsg::ApproverAuthInit {
            name: "macbook".into(),
        },
        ClientMsg::ApproverAuthResponse {
            nonce_c: "00".repeat(32),
            signature: "AA==".into(),
        },
        ClientMsg::ApproverResolve {
            id: "K7Q2M9XD".into(),
            approve: true,
            view_digest: "00".repeat(32),
            signature: "AA==".into(),
        },
    ];
    // Unauthenticated and authenticated admin connections alike.
    for msg in &msgs {
        let mut c = admin(&root);
        c.send(msg).unwrap();
        expect_error(c.recv().unwrap(), ErrorCode::ProtocolViolation);
        expect_closed(&mut c);
    }
    unlocked.send(&msgs[2]).unwrap();
    expect_error(unlocked.recv().unwrap(), ErrorCode::ProtocolViolation);
    expect_closed(&mut unlocked);

    // `hello{role: approver}` is not an admin hello.
    let mut c = Conn::connect(&root.paths().admin_sock()).unwrap();
    assert!(c.hello(Role::Approver).is_err());

    let lines = audit_log_lines(&root);
    let pv = lines
        .iter()
        .filter(|l| l["event"] == "protocol_violation" && l["socket"] == "admin")
        .count();
    assert_eq!(pv, 5, "{lines:?}");
}
