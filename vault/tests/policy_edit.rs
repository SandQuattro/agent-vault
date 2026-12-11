//! Mac policy editor end to end: the CLI `policy_sign` concurrency guard,
//! the scoped policy-edit session on `admin.sock` (authentication, scope
//! guard, framing integrity, `read`, `preview` and `commit`), the
//! `policy-stdio` relay, `policy-check` and the `policy-client` helper.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use pentimento_agent_vault::approver::wire::{
    auth_message, encode_signature_b64, APPROVER_AUTH_CTX,
};
use pentimento_agent_vault::fs_io;
use pentimento_agent_vault::ipc::frame::{
    parse_control, read_frame_blocking, write_control, write_frame, FrameReader, FrameType,
    IdlePolicy,
};
use pentimento_agent_vault::ipc::proto::{
    ApprovalView, ClientMsg, DaemonMsg, ExecMode, ExecRequest, Role,
};
use pentimento_agent_vault::paths::PvPaths;
use pentimento_agent_vault::policy::sign::{
    pair_digest, read_top_level_version, sign_policy, PolicyScope,
};
use pentimento_agent_vault::policy_edit::wire::{
    open_reply, pe_client_mac, pe_server_mac, request_mac, seal_request, session_key, PeReply,
    PeRequest,
};
use pentimento_agent_vault::vault::format::{
    client_mac, derive_keys, derive_root, open_vault, parse_header, read_vault_file, KdfId, RootKey,
};
use pentimento_agent_vault::vault::store::VaultBody;
use pentimento_agent_vault::{hex_decode, hex_lower, ErrorCode};
use pentimento_core::{
    encode_signing_public_key_armored, format_fingerprint, SigningAlgorithm, SigningSecretKey,
};
use zeroize::Zeroizing;

mod ctl;

const BIN: &str = env!("CARGO_BIN_EXE_pentimento-agent-vault");
const FAKE: &str = env!("CARGO_BIN_EXE_pvault-fake-tool");
const PASSWORD: &str = "policy edit password";
const SOCK: &str = "box";
const TOK: &str = "zq9-policy-edit-token-31337";

// ---------------------------------------------------------------------------
// Harness (copied from `approver.rs` / `daemon_admin.rs`: integration test
// files in this crate share no module).
// ---------------------------------------------------------------------------

struct TestRoot {
    dir: tempfile::TempDir,
    user_home: PathBuf,
    pv_home: PathBuf,
}

impl TestRoot {
    fn new() -> Self {
        // Short paths keep `run/sockets/<name>/agent.sock` under 104 bytes.
        let dir = tempfile::Builder::new()
            .prefix("pv-pe")
            .tempdir_in("/tmp")
            .unwrap();
        let user_home = dir.path().join("h");
        std::fs::create_dir(&user_home).unwrap();
        let user_home = std::fs::canonicalize(&user_home).unwrap();
        let pv_home = dir.path().join("p");
        Self {
            dir,
            user_home,
            pv_home,
        }
    }

    fn paths(&self) -> PvPaths {
        PvPaths::new(self.pv_home.clone(), self.user_home.clone())
    }

    /// A directory next to (not inside) the user's home and `$PVAULT_HOME`.
    fn side_dir(&self, name: &str) -> PathBuf {
        let d = self.dir.path().join(name);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::canonicalize(&d).unwrap()
    }

    /// The canonical project `<home>/src/proj` (also the `box` workspace).
    fn project(&self) -> PathBuf {
        let dir = self.user_home.join("src").join("proj");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::canonicalize(&dir).unwrap()
    }

    fn named_sock(&self) -> PathBuf {
        self.paths().named_agent_sock(SOCK).unwrap()
    }

    fn approver_sock(&self) -> PathBuf {
        self.paths().approver_sock()
    }
}

fn pvault(root: &TestRoot) -> Command {
    pvault_at(root, Path::new(BIN))
}

/// `pvault` from another executable path (stale-binary and relay tests).
fn pvault_at(root: &TestRoot, exe: &Path) -> Command {
    let mut cmd = Command::new(exe);
    cmd.env_clear()
        .env("HOME", &root.user_home)
        .env("PVAULT_HOME", &root.pv_home)
        .env("PATH", "/usr/bin:/bin");
    cmd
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

fn wait_until(timeout: Duration, mut f: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + timeout;
    loop {
        if f() {
            return true;
        }
        if Instant::now() >= end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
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

/// Owns a running daemon: `stop` on drop, `SIGKILL` fallback.
struct DaemonGuard {
    child: Option<Child>,
    admin_sock: PathBuf,
}

impl DaemonGuard {
    fn stop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        if let Ok(mut c) = Conn::hello(&self.admin_sock, Role::Admin) {
            let _ = c.send(&ClientMsg::Stop);
            let _ = c.recv();
        }
        if wait_with_timeout(&mut child, Duration::from_secs(10)).is_none() {
            let _ = child.kill();
            let _ = child.wait();
            panic!("daemon did not stop");
        }
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        if std::thread::panicking() {
            if let Some(mut c) = self.child.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        } else {
            self.stop();
        }
    }
}

fn start_daemon(root: &TestRoot) -> DaemonGuard {
    start_daemon_with_env(root, &[])
}

/// [`start_daemon`] with extra environment variables for the daemon.
fn start_daemon_with_env(root: &TestRoot, env: &[(&str, &str)]) -> DaemonGuard {
    let mut cmd = pvault(root);
    cmd.arg("daemon")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    for (k, v) in env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    let admin_sock = root.paths().admin_sock();
    let end = Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(mut c) = Conn::hello(&admin_sock, Role::Admin) {
            if c.send(&ClientMsg::Status).is_ok() && c.recv().is_ok() {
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

/// A client connection to any daemon socket.
struct Conn {
    stream: UnixStream,
    reader: FrameReader,
}

fn hello_msg(role: Role) -> ClientMsg {
    ClientMsg::Hello {
        proto: 1,
        role,
        client: "policy-edit-test".into(),
    }
}

impl Conn {
    fn connect(path: &Path) -> std::io::Result<Self> {
        let stream = UnixStream::connect(path)?;
        let reader = FrameReader::with_timeout(stream.try_clone()?, Duration::from_secs(30));
        Ok(Self { stream, reader })
    }

    fn hello(path: &Path, role: Role) -> Result<Self, String> {
        let mut c = Conn::connect(path).map_err(|e| e.to_string())?;
        c.send(&hello_msg(role))?;
        match c.recv()? {
            DaemonMsg::HelloOk { proto: 1 } => Ok(c),
            other => Err(format!("unexpected {other:?}")),
        }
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

    /// Asserts the daemon closed the connection (EOF, or a reset).
    #[track_caller]
    fn expect_closed(&mut self) {
        match self.recv() {
            Err(_) => {}
            Ok(other) => panic!("expected the connection to close, got {other:?}"),
        }
    }
}

/// The auth challenge of an admin connection: `(nonce_s, root key)`.
fn challenge(c: &mut Conn) -> ([u8; 32], RootKey) {
    c.send(&ClientMsg::AuthInit).unwrap();
    let (nonce_s, salt, kdf_id) = match c.recv().unwrap() {
        DaemonMsg::AuthChallenge {
            nonce_s,
            salt,
            kdf_id,
            ..
        } => (
            hex_decode::<32>(&nonce_s).unwrap(),
            hex_decode::<16>(&salt).unwrap(),
            kdf_id,
        ),
        other => panic!("unexpected {other:?}"),
    };
    let root_key = derive_root(PASSWORD, &salt, KdfId::from_byte(kdf_id).unwrap()).unwrap();
    (nonce_s, root_key)
}

/// Unlocks the vault; returns the authenticated admin connection.
fn unlock(root: &TestRoot) -> Conn {
    let mut c = Conn::hello(&root.paths().admin_sock(), Role::Admin).unwrap();
    let (nonce_s, root_key) = challenge(&mut c);
    let keys = derive_keys(&root_key);
    let nonce_c = [0x42u8; 32];
    let mac = client_mac(&keys.k_auth, &nonce_s, &nonce_c);
    c.send(&ClientMsg::AuthUnlock {
        nonce_c: hex_lower(&nonce_c),
        client_mac: hex_lower(&mac),
        ttl_secs: 3600,
    })
    .unwrap();
    write_frame(&mut c.stream, FrameType::RootKey, root_key.as_bytes()).unwrap();
    match c.recv().unwrap() {
        DaemonMsg::AuthOk { .. } => c,
        other => panic!("unlock failed: {other:?}"),
    }
}

/// A new authenticated admin connection to the unlocked daemon.
fn auth(root: &TestRoot) -> Conn {
    let mut c = Conn::hello(&root.paths().admin_sock(), Role::Admin).unwrap();
    let (nonce_s, root_key) = challenge(&mut c);
    let keys = derive_keys(&root_key);
    let nonce_c = [0x17u8; 32];
    let mac = client_mac(&keys.k_auth, &nonce_s, &nonce_c);
    c.send(&ClientMsg::AuthResponse {
        nonce_c: hex_lower(&nonce_c),
        client_mac: hex_lower(&mac),
    })
    .unwrap();
    match c.recv().unwrap() {
        DaemonMsg::AuthOk { .. } => c,
        other => panic!("auth failed: {other:?}"),
    }
}

fn secret_set(c: &mut Conn, name: &str, value: &[u8]) {
    c.send(&ClientMsg::SecretSet { name: name.into() }).unwrap();
    write_frame(&mut c.stream, FrameType::SecretIn, value).unwrap();
    match c.recv().unwrap() {
        DaemonMsg::Ok => {}
        other => panic!("secret_set failed: {other:?}"),
    }
}

fn lock(root: &TestRoot) {
    let mut c = Conn::hello(&root.paths().admin_sock(), Role::Admin).unwrap();
    c.send(&ClientMsg::Lock).unwrap();
    assert!(matches!(c.recv().unwrap(), DaemonMsg::Ok));
}

fn signing_key(root: &TestRoot) -> SigningSecretKey {
    let file = read_vault_file(&root.paths().vault_pv()).unwrap();
    let header = parse_header(&file).unwrap();
    let rk = derive_root(PASSWORD, &header.salt, header.kdf_id).unwrap();
    let opened = open_vault(&file, rk).unwrap();
    let body = VaultBody::decode(&opened.body_plain).unwrap();
    SigningSecretKey::from_seed(SigningAlgorithm::MlDsa87, *body.signer_seed)
}

/// Signs `text` for `scope` with the vault's key (offline) and writes the pair.
fn sign_offline(root: &TestRoot, scope: PolicyScope, text: &str) {
    let sk = signing_key(root);
    let version = read_top_level_version(text.as_bytes()).unwrap();
    let sig = sign_policy(
        &sk,
        &scope,
        text.as_bytes(),
        version,
        &mut getrandom::SysRng,
    )
    .unwrap();
    let (policy_path, sig_path) = scope.files(&root.paths());
    fs_io::write_atomic(&policy_path, text.as_bytes(), 0o600, true).unwrap();
    fs_io::write_atomic(&sig_path, sig.as_bytes(), 0o600, true).unwrap();
}

/// `policy_sign` + `PolicyBytes` over `c`; returns the preview digest.
fn policy_sign(c: &mut Conn, scope: &PolicyScope, text: &str) -> String {
    c.send(&ClientMsg::PolicySign {
        scope: scope.as_scope_string(),
    })
    .unwrap();
    write_frame(&mut c.stream, FrameType::PolicyBytes, text.as_bytes()).unwrap();
    match c.recv().unwrap() {
        DaemonMsg::PolicySignPreview { digest, .. } => digest,
        other => panic!("unexpected {other:?}"),
    }
}

/// `policy_sign_confirm{digest}` over `c`; returns the signature text.
fn policy_confirm(c: &mut Conn, digest: &str) -> String {
    c.send(&ClientMsg::PolicySignConfirm {
        digest: digest.to_owned(),
    })
    .unwrap();
    match c.recv().unwrap() {
        DaemonMsg::PolicySignature { sig_text, .. } => sig_text,
        other => panic!("unexpected {other:?}"),
    }
}

/// `policy_sign` + `policy_sign_confirm` + write + `policy_commit` of `text`
/// for `scope` over the authenticated admin connection `c` (the CLI's
/// `sign_flow` sequence).
fn commit_policy(root: &TestRoot, c: &mut Conn, scope: &PolicyScope, text: &str) {
    let digest = policy_sign(c, scope, text);
    let sig_text = policy_confirm(c, &digest);
    let (policy_path, sig_path) = scope.files(&root.paths());
    fs_io::write_atomic(&policy_path, text.as_bytes(), 0o600, true).unwrap();
    fs_io::write_atomic(&sig_path, sig_text.as_bytes(), 0o600, true).unwrap();
    c.send(&ClientMsg::PolicyCommit { digest }).unwrap();
    match c.recv().unwrap() {
        DaemonMsg::Ok => {}
        other => panic!("policy_commit failed: {other:?}"),
    }
}

fn sha256_hex(p: &Path) -> String {
    hex_lower(&fs_io::sha256_file_nofollow(p, 1 << 30).unwrap())
}

/// A canonical copy of the fake tool at `<root>/tools/<name>`.
fn tool_copy(root: &TestRoot, name: &str) -> PathBuf {
    let dst = root.side_dir("tools").join(name);
    std::fs::copy(FAKE, &dst).unwrap();
    std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::canonicalize(&dst).unwrap()
}

/// Copies the `pvault` binary into the new directory `dir`.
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

/// A minimal valid global policy at `version`; `timeout` tells candidates apart.
fn global_text(version: u64, timeout: u64) -> String {
    format!("schema = 1\nversion = {version}\n\n[settings]\napproval_timeout_secs = {timeout}\n")
}

/// The global counter as seen by `policy_counter` over `c`.
fn global_counter(c: &mut Conn) -> Option<u64> {
    c.send(&ClientMsg::PolicyCounter {
        scope: "global".into(),
    })
    .unwrap();
    match c.recv().unwrap() {
        DaemonMsg::PolicyCounterReply { stored_counter, .. } => stored_counter,
        other => panic!("unexpected {other:?}"),
    }
}

/// Expects an `error{code}` reply on `c` and returns its message.
#[track_caller]
fn expect_error(c: &mut Conn, want: ErrorCode) -> String {
    match c.recv() {
        Ok(DaemonMsg::Error { code, message }) => {
            assert_eq!(code, want, "{message}");
            message
        }
        other => panic!("expected error {want}, got {other:?}"),
    }
}

/// Audit lines returned by `audit_tail` (what `pvault audit tail` prints).
fn audit_tail(root: &TestRoot) -> Vec<serde_json::Value> {
    let mut c = auth(root);
    c.send(&ClientMsg::AuditTail { n: 1000 }).unwrap();
    match c.recv().unwrap() {
        DaemonMsg::AuditTailReply { lines } => lines
            .iter()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect(),
        other => panic!("unexpected {other:?}"),
    }
}

/// A fresh vault with the daemon running and unlocked (global counter `1`).
fn running() -> (TestRoot, DaemonGuard) {
    let root = TestRoot::new();
    init_fast(&root);
    let daemon = start_daemon(&root);
    drop(unlock(&root));
    (root, daemon)
}

// ---------------------------------------------------------------------------
// CLI `policy_sign` concurrency guard.
// ---------------------------------------------------------------------------

#[test]
fn cli_guard_confirm_after_concurrent_commit_is_policy_conflict() {
    let (root, _d) = running();
    let paths = root.paths();
    let mut a = auth(&root);
    let mut b = auth(&root);

    let digest_a = policy_sign(&mut a, &PolicyScope::Global, &global_text(2, 30));
    let text_b = global_text(2, 45);
    commit_policy(&root, &mut b, &PolicyScope::Global, &text_b);
    let sig_b = std::fs::read(paths.policy_sig()).unwrap();

    a.send(&ClientMsg::PolicySignConfirm { digest: digest_a })
        .unwrap();
    let message = expect_error(&mut a, ErrorCode::PolicyConflict);
    assert_eq!(
        message,
        "the policy changed since this candidate was previewed; re-run the command"
    );
    // No `policy_signature` frame follows: the connection is closed.
    a.expect_closed();

    assert_eq!(
        std::fs::read_to_string(paths.policy_toml()).unwrap(),
        text_b
    );
    assert_eq!(std::fs::read(paths.policy_sig()).unwrap(), sig_b);
    assert_eq!(global_counter(&mut b), Some(2));
}

#[test]
fn cli_guard_commit_after_concurrent_commit_is_policy_conflict() {
    let (root, _d) = running();
    let paths = root.paths();
    let mut a = auth(&root);
    let mut b = auth(&root);

    let digest_a = policy_sign(&mut a, &PolicyScope::Global, &global_text(2, 30));
    let _sig_a = policy_confirm(&mut a, &digest_a);
    let text_b = global_text(2, 45);
    commit_policy(&root, &mut b, &PolicyScope::Global, &text_b);
    let sig_b = std::fs::read(paths.policy_sig()).unwrap();

    a.send(&ClientMsg::PolicyCommit { digest: digest_a })
        .unwrap();
    let message = expect_error(&mut a, ErrorCode::PolicyConflict);
    assert!(message.contains("pvault policy verify"), "{message}");
    a.expect_closed();

    // The on-disk pair is B's, and B's commit stands.
    assert_eq!(
        std::fs::read_to_string(paths.policy_toml()).unwrap(),
        text_b
    );
    assert_eq!(std::fs::read(paths.policy_sig()).unwrap(), sig_b);
    assert_eq!(global_counter(&mut b), Some(2));
}

#[test]
fn cli_guard_uncontended_sign_still_succeeds() {
    let (root, _d) = running();
    let paths = root.paths();
    let mut c = auth(&root);
    assert_eq!(global_counter(&mut c), Some(1));

    let text = global_text(2, 30);
    commit_policy(&root, &mut c, &PolicyScope::Global, &text);
    assert_eq!(global_counter(&mut c), Some(2));
    assert_eq!(std::fs::read_to_string(paths.policy_toml()).unwrap(), text);

    // A second sign on the same connection sees the new baseline.
    let text = global_text(3, 60);
    commit_policy(&root, &mut c, &PolicyScope::Global, &text);
    assert_eq!(global_counter(&mut c), Some(3));

    c.send(&ClientMsg::PolicyVerify {
        scope: "global".into(),
    })
    .unwrap();
    match c.recv().unwrap() {
        DaemonMsg::PolicyVerifyReply { ok, version, .. } => {
            assert!(ok);
            assert_eq!(version, Some(3));
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn cli_guard_policy_sign_audit_has_no_socket() {
    let (root, _d) = running();
    let mut c = auth(&root);
    commit_policy(&root, &mut c, &PolicyScope::Global, &global_text(2, 30));

    let lines = audit_tail(&root);
    let signs: Vec<_> = lines
        .iter()
        .filter(|l| l["event"] == "policy_sign")
        .collect();
    assert_eq!(signs.len(), 1, "{lines:?}");
    let sign = signs[0].as_object().unwrap();
    assert_eq!(sign["workspace"], "global");
    assert!(!sign.contains_key("socket"), "{sign:?}");
}

// ---------------------------------------------------------------------------
// Policy-edit session client.
// ---------------------------------------------------------------------------

/// An authenticated policy-edit session (`seq` is the next request's).
struct PeSession {
    conn: Conn,
    k_sess: Zeroizing<[u8; 32]>,
    seq: u64,
}

fn rand_nonce() -> [u8; 32] {
    let mut n = [0u8; 32];
    getrandom::fill(&mut n).unwrap();
    n
}

/// `policy_edit_auth_init` on `c`: `(nonce_s, salt, kdf_id)` or the reply.
#[allow(clippy::result_large_err)] // Test helpers return the raw reply.
fn pe_challenge(c: &mut Conn) -> Result<([u8; 32], [u8; 16], u8), DaemonMsg> {
    c.send(&ClientMsg::PolicyEditAuthInit).unwrap();
    match c.recv().unwrap() {
        DaemonMsg::PolicyEditChallenge {
            nonce_s,
            salt,
            kdf_id,
        } => Ok((
            hex_decode::<32>(&nonce_s).unwrap(),
            hex_decode::<16>(&salt).unwrap(),
            kdf_id,
        )),
        other => Err(other),
    }
}

/// `K_auth` for `password` under the challenge's `salt` / `kdf_id`.
fn k_auth_for(password: &str, salt: &[u8; 16], kdf_id: u8) -> Zeroizing<[u8; 32]> {
    let rk = derive_root(password, salt, KdfId::from_byte(kdf_id).unwrap()).unwrap();
    derive_keys(&rk).k_auth
}

/// Answers a policy-edit challenge on `c` with `password`.
#[allow(clippy::result_large_err)] // Test helpers return the raw reply.
fn pe_respond(
    mut c: Conn,
    password: &str,
    (nonce_s, salt, kdf_id): ([u8; 32], [u8; 16], u8),
) -> Result<PeSession, (Conn, DaemonMsg)> {
    let k_auth = k_auth_for(password, &salt, kdf_id);
    let nonce_c = rand_nonce();
    c.send(&ClientMsg::PolicyEditAuthResponse {
        nonce_c: hex_lower(&nonce_c),
        client_mac: hex_lower(&pe_client_mac(&k_auth, &nonce_s, &nonce_c)),
    })
    .unwrap();
    match c.recv().unwrap() {
        DaemonMsg::PolicyEditAuthOk { server_mac } => {
            assert_eq!(
                server_mac,
                hex_lower(&pe_server_mac(&k_auth, &nonce_s, &nonce_c))
            );
            Ok(PeSession {
                conn: c,
                k_sess: session_key(&k_auth, &nonce_s, &nonce_c),
                seq: 1,
            })
        }
        other => Err((c, other)),
    }
}

/// Opens a policy-edit session with `password`; on failure returns the
/// daemon's reply (the connection is dropped).
#[allow(clippy::result_large_err)] // Test helpers return the raw reply.
fn pe_auth(root: &TestRoot, password: &str) -> Result<PeSession, DaemonMsg> {
    let mut c = Conn::hello(&root.paths().admin_sock(), Role::Admin).unwrap();
    let ch = pe_challenge(&mut c)?;
    pe_respond(c, password, ch).map_err(|(_, m)| m)
}

/// [`pe_auth`] with the right password.
#[track_caller]
fn pe_session(root: &TestRoot) -> PeSession {
    match pe_auth(root, PASSWORD) {
        Ok(s) => s,
        Err(other) => panic!("policy-edit auth failed: {other:?}"),
    }
}

impl PeSession {
    fn send_raw(&mut self, msg: &ClientMsg) {
        self.conn.send(msg).unwrap();
    }

    /// Sends `body` as request `seq` with a valid MAC.
    fn send_body(&mut self, seq: u64, body: &[u8]) {
        let msg = ClientMsg::PolicyEdit {
            seq,
            body_b64: B64.encode(body),
            mac: hex_lower(&request_mac(&self.k_sess, seq, body)),
        };
        self.send_raw(&msg);
    }

    /// The next frame: its raw body and the parsed message.
    fn recv_raw(&mut self) -> (Vec<u8>, DaemonMsg) {
        let frame = self
            .conn
            .reader
            .read_frame(IdlePolicy::Deadline)
            .unwrap()
            .expect("eof");
        let msg = parse_control(&frame).unwrap();
        (frame.body.to_vec(), msg)
    }

    /// Verifies a `policy_edit_reply` for the current `seq` and advances it.
    #[track_caller]
    fn open(&mut self, msg: DaemonMsg) -> PeReply {
        match msg {
            DaemonMsg::PolicyEditReply { seq, body_b64, mac } => {
                let reply = open_reply(&self.k_sess, self.seq, seq, &body_b64, &mac).unwrap();
                self.seq += 1;
                reply
            }
            other => panic!("expected policy_edit_reply, got {other:?}"),
        }
    }

    #[track_caller]
    fn call(&mut self, req: &PeRequest) -> PeReply {
        let msg = seal_request(&self.k_sess, self.seq, req).unwrap();
        self.send_raw(&msg);
        let (_, reply) = self.recv_raw();
        self.open(reply)
    }

    /// `read`: `(policy bytes, pair_digest hex)`.
    #[track_caller]
    fn read(&mut self) -> (Vec<u8>, String) {
        match self.call(&PeRequest::Read {}) {
            PeReply::Read {
                policy_b64,
                pair_digest,
                ..
            } => (B64.decode(policy_b64).unwrap(), pair_digest),
            other => panic!("expected read, got {other:?}"),
        }
    }

    fn preview(&mut self, base: &str, candidate: &[u8]) -> PeReply {
        self.call(&PeRequest::Preview {
            base_pair_digest: base.to_owned(),
            candidate_b64: B64.encode(candidate),
        })
    }

    /// A successful `preview`; returns the candidate digest.
    #[track_caller]
    fn preview_ok(&mut self, base: &str, candidate: &[u8]) -> String {
        match self.preview(base, candidate) {
            PeReply::Preview { digest, .. } => digest,
            other => panic!("expected preview, got {other:?}"),
        }
    }

    fn commit(&mut self, digest: &str) -> PeReply {
        self.call(&PeRequest::Commit {
            digest: digest.to_owned(),
        })
    }
}

/// Expects a MAC'd `{"op":"error"}` with `want`; returns its message.
#[track_caller]
fn expect_pe_error(reply: PeReply, want: ErrorCode) -> String {
    match reply {
        PeReply::Error { code, message } => {
            assert_eq!(code, want, "{message}");
            message
        }
        other => panic!("expected policy-edit error {want}, got {other:?}"),
    }
}

/// Every audit line, read from the log file (works while locked or
/// rate-limited).
fn audit_lines(root: &TestRoot) -> Vec<serde_json::Value> {
    std::fs::read_to_string(root.paths().audit_log())
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn events(root: &TestRoot, name: &str) -> Vec<serde_json::Value> {
    audit_lines(root)
        .into_iter()
        .filter(|l| l["event"] == name)
        .collect()
}

/// A wrong-password policy-edit attempt that must fail with `auth_failed`.
#[track_caller]
fn failed_pe_auth(root: &TestRoot) {
    match pe_auth(root, "not the password") {
        Err(DaemonMsg::Error { code, message }) => {
            assert_eq!(code, ErrorCode::AuthFailed, "{message}")
        }
        Err(other) => panic!("expected auth_failed, got {other:?}"),
        Ok(_) => panic!("wrong password authenticated"),
    }
}

/// Whether the daemon reports the vault locked.
fn is_locked(root: &TestRoot) -> bool {
    let mut c = Conn::hello(&root.paths().admin_sock(), Role::Admin).unwrap();
    c.send(&ClientMsg::Status).unwrap();
    match c.recv().unwrap() {
        DaemonMsg::StatusReply(st) => st.locked,
        other => panic!("unexpected {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Policy-edit authentication.
// ---------------------------------------------------------------------------

#[test]
fn pe_auth_success_audits_policy_edit_auth_allowed() {
    let (root, _d) = running();
    let before = events(&root, "admin_auth").len();
    let mut s = pe_session(&root);
    assert!(matches!(s.call(&PeRequest::Ping {}), PeReply::Pong {}));
    let entries = events(&root, "policy_edit_auth");
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0]["decision"], "allowed");
    assert!(entries[0].get("code").is_none(), "{:?}", entries[0]);
    assert!(!entries[0]["mac"].is_null());
    // Policy-edit authentication is not an admin authentication.
    assert_eq!(events(&root, "admin_auth").len(), before);
}

#[test]
fn pe_auth_wrong_password_auth_failed_audited_denied() {
    let (root, _d) = running();
    let mut c = Conn::hello(&root.paths().admin_sock(), Role::Admin).unwrap();
    let ch = pe_challenge(&mut c).unwrap();
    let (mut c, reply) = match pe_respond(c, "not the password", ch) {
        Err(e) => e,
        Ok(_) => panic!("wrong password authenticated"),
    };
    match reply {
        DaemonMsg::Error { code, .. } => assert_eq!(code, ErrorCode::AuthFailed),
        other => panic!("unexpected {other:?}"),
    }
    c.expect_closed();
    let entries = events(&root, "policy_edit_auth");
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0]["decision"], "denied");
    assert_eq!(entries[0]["code"], "auth_failed");
}

#[test]
fn pe_auth_repeated_failures_rate_limited() {
    let (root, _d) = running();
    for _ in 0..5 {
        failed_pe_auth(&root);
    }
    // The shared admin bucket now blocks both kinds of authentication.
    match pe_auth(&root, PASSWORD) {
        Err(DaemonMsg::RateLimited { retry_after_secs }) => assert!(retry_after_secs >= 1),
        Err(other) => panic!("expected rate_limited, got {other:?}"),
        Ok(_) => panic!("rate limit ignored"),
    }
    let mut c = Conn::hello(&root.paths().admin_sock(), Role::Admin).unwrap();
    c.send(&ClientMsg::AuthInit).unwrap();
    assert!(matches!(c.recv().unwrap(), DaemonMsg::RateLimited { .. }));
    assert_eq!(events(&root, "policy_edit_auth").len(), 5);
}

#[test]
fn pe_auth_parallel_burst_serializes() {
    let (root, _d) = running();
    let mut pending = Vec::new();
    for _ in 0..8 {
        let mut c = Conn::hello(&root.paths().admin_sock(), Role::Admin).unwrap();
        let ch = pe_challenge(&mut c).unwrap();
        pending.push((c, ch));
    }
    let replies: Vec<DaemonMsg> = std::thread::scope(|s| {
        let handles: Vec<_> = pending
            .into_iter()
            .map(|(c, ch)| {
                s.spawn(move || match pe_respond(c, "not the password", ch) {
                    Err((_, m)) => m,
                    Ok(_) => panic!("wrong password authenticated"),
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let failed = replies
        .iter()
        .filter(|m| {
            matches!(
                m,
                DaemonMsg::Error {
                    code: ErrorCode::AuthFailed,
                    ..
                }
            )
        })
        .count();
    let limited = replies
        .iter()
        .filter(|m| matches!(m, DaemonMsg::RateLimited { .. }))
        .count();
    assert_eq!(failed + limited, 8, "{replies:?}");
    assert!(failed <= 5, "{replies:?}");
    assert!(limited >= 3, "{replies:?}");
}

#[test]
fn pe_auth_locked_vault_is_vault_locked() {
    let (root, _d) = running();
    lock(&root);
    match pe_auth(&root, PASSWORD) {
        Err(DaemonMsg::Error { code, message }) => {
            assert_eq!(code, ErrorCode::VaultLocked, "{message}")
        }
        Err(other) => panic!("expected vault_locked, got {other:?}"),
        Ok(_) => panic!("authenticated while locked"),
    }
    assert!(events(&root, "policy_edit_auth").is_empty());
}

#[test]
fn pe_auth_rate_limited_while_locked_audits_admin_auth() {
    let (root, _d) = running();
    for _ in 0..5 {
        failed_pe_auth(&root);
    }
    lock(&root);
    let before = events(&root, "admin_auth").len();
    match pe_auth(&root, PASSWORD) {
        Err(DaemonMsg::RateLimited { .. }) => {}
        Err(other) => panic!("expected rate_limited, got {other:?}"),
        Ok(_) => panic!("rate limit ignored"),
    }
    let entries = events(&root, "admin_auth");
    assert_eq!(entries.len(), before + 1, "{entries:?}");
    let last = entries.last().unwrap();
    assert_eq!(last["decision"], "denied");
    assert_eq!(last["code"], "rate_limited");
}

#[test]
fn pe_auth_on_authenticated_connection_invalid_request() {
    let (root, _d) = running();
    let mut c = auth(&root);
    c.send(&ClientMsg::PolicyEditAuthInit).unwrap();
    expect_error(&mut c, ErrorCode::InvalidRequest);
    c.expect_closed();

    let mut c = auth(&root);
    c.send(&ClientMsg::PolicyEditAuthResponse {
        nonce_c: hex_lower(&[1u8; 32]),
        client_mac: hex_lower(&[2u8; 32]),
    })
    .unwrap();
    expect_error(&mut c, ErrorCode::InvalidRequest);
    c.expect_closed();
}

#[test]
fn pe_auth_in_active_session_protocol_violation() {
    let (root, _d) = running();
    let mut s = pe_session(&root);
    s.send_raw(&ClientMsg::PolicyEditAuthInit);
    expect_error(&mut s.conn, ErrorCode::ProtocolViolation);
    s.conn.expect_closed();
}

#[test]
fn pe_auth_challenges_not_interchangeable() {
    let (root, _d) = running();
    // A policy-edit challenge cannot be answered with `auth_response`.
    let mut c = Conn::hello(&root.paths().admin_sock(), Role::Admin).unwrap();
    let (nonce_s, salt, kdf_id) = pe_challenge(&mut c).unwrap();
    let k_auth = k_auth_for(PASSWORD, &salt, kdf_id);
    let nonce_c = rand_nonce();
    c.send(&ClientMsg::AuthResponse {
        nonce_c: hex_lower(&nonce_c),
        client_mac: hex_lower(&client_mac(&k_auth, &nonce_s, &nonce_c)),
    })
    .unwrap();
    let message = expect_error(&mut c, ErrorCode::InvalidRequest);
    assert!(message.contains("no pending auth challenge"), "{message}");
    c.expect_closed();

    // An admin challenge cannot be answered with `policy_edit_auth_response`.
    let mut c = Conn::hello(&root.paths().admin_sock(), Role::Admin).unwrap();
    let (nonce_s, root_key) = challenge(&mut c);
    let k_auth = derive_keys(&root_key).k_auth;
    c.send(&ClientMsg::PolicyEditAuthResponse {
        nonce_c: hex_lower(&nonce_c),
        client_mac: hex_lower(&pe_client_mac(&k_auth, &nonce_s, &nonce_c)),
    })
    .unwrap();
    let message = expect_error(&mut c, ErrorCode::InvalidRequest);
    assert!(
        message.contains("no pending policy-edit challenge"),
        "{message}"
    );
    c.expect_closed();
}

#[test]
fn pe_auth_epoch_change_between_challenge_and_response_vault_locked() {
    let (root, _d) = running();
    let mut c = Conn::hello(&root.paths().admin_sock(), Role::Admin).unwrap();
    let ch = pe_challenge(&mut c).unwrap();
    lock(&root);
    drop(unlock(&root));
    match pe_respond(c, PASSWORD, ch) {
        Err((mut c, DaemonMsg::Error { code, message })) => {
            assert_eq!(code, ErrorCode::VaultLocked, "{message}");
            c.expect_closed();
        }
        Err((_, other)) => panic!("expected vault_locked, got {other:?}"),
        Ok(_) => panic!("stale challenge authenticated"),
    }
    assert!(events(&root, "policy_edit_auth").is_empty());
}

#[test]
fn pe_auth_client_mac_spliced_into_auth_response_fails() {
    let (root, _d) = running();
    let mut c = Conn::hello(&root.paths().admin_sock(), Role::Admin).unwrap();
    let (nonce_s, root_key) = challenge(&mut c);
    let k_auth = derive_keys(&root_key).k_auth;
    let nonce_c = rand_nonce();
    c.send(&ClientMsg::AuthResponse {
        nonce_c: hex_lower(&nonce_c),
        client_mac: hex_lower(&pe_client_mac(&k_auth, &nonce_s, &nonce_c)),
    })
    .unwrap();
    expect_error(&mut c, ErrorCode::AuthFailed);
    c.expect_closed();
}

// ---------------------------------------------------------------------------
// Session scope.
// ---------------------------------------------------------------------------

#[test]
fn pe_scope_full_admin_messages_auth_failed() {
    let (root, _d) = running();
    let forbidden = [
        ClientMsg::SecretGet { name: "tok".into() },
        ClientMsg::SecretList,
        ClientMsg::PolicySign {
            scope: "global".into(),
        },
        ClientMsg::Approve {
            id: "0000000000000000".into(),
        },
        ClientMsg::PasswdRewrap {
            new_salt: hex_lower(&[0u8; 16]),
            new_kdf_id: 254,
            weak_password: true,
        },
    ];
    for msg in forbidden {
        let mut s = pe_session(&root);
        s.send_raw(&msg);
        let message = expect_error(&mut s.conn, ErrorCode::AuthFailed);
        assert!(
            message.contains("policy-edit session"),
            "{msg:?}: {message}"
        );
        s.conn.expect_closed();
    }
}

#[test]
fn pe_scope_lifecycle_and_auth_messages_protocol_violation() {
    let (root, _d) = running();
    let before = events(&root, "protocol_violation").len();
    let forbidden = [
        ClientMsg::Status,
        ClientMsg::Lock,
        ClientMsg::Stop,
        ClientMsg::AuthInit,
        ClientMsg::AuthResponse {
            nonce_c: hex_lower(&[1u8; 32]),
            client_mac: hex_lower(&[2u8; 32]),
        },
        ClientMsg::AuthUnlock {
            nonce_c: hex_lower(&[1u8; 32]),
            client_mac: hex_lower(&[2u8; 32]),
            ttl_secs: 60,
        },
        ClientMsg::PolicyEditAuthInit,
        ClientMsg::PolicyEditAuthResponse {
            nonce_c: hex_lower(&[1u8; 32]),
            client_mac: hex_lower(&[2u8; 32]),
        },
    ];
    let n = forbidden.len();
    for msg in forbidden {
        let mut s = pe_session(&root);
        s.send_raw(&msg);
        expect_error(&mut s.conn, ErrorCode::ProtocolViolation);
        s.conn.expect_closed();
    }
    let violations = events(&root, "protocol_violation");
    assert_eq!(violations.len(), before + n, "{violations:?}");
    assert!(violations.iter().all(|v| v["socket"] == "admin"));
    // Neither `lock` nor `stop` took effect.
    assert!(!is_locked(&root));
}

#[test]
fn pe_scope_unknown_or_malformed_op_macd_invalid_request() {
    let (root, _d) = running();
    let bodies: [&[u8]; 5] = [
        br#"{"op":"delete"}"#,
        br#"{"op":"commit","digest":"00","extra":1}"#,
        br#"{"op":"commit"}"#,
        br#"{"digest":"00"}"#,
        b"not json",
    ];
    for body in bodies {
        let mut s = pe_session(&root);
        assert!(matches!(s.call(&PeRequest::Ping {}), PeReply::Pong {}));
        let seq = s.seq;
        s.send_body(seq, body);
        let (_, msg) = s.recv_raw();
        let message = expect_pe_error(s.open(msg), ErrorCode::InvalidRequest);
        assert_eq!(message, "unknown or malformed policy-edit op");
        s.conn.expect_closed();
    }
}

#[test]
fn pe_scope_policy_edit_without_session_invalid_request() {
    let (root, _d) = running();
    let msg = ClientMsg::PolicyEdit {
        seq: 1,
        body_b64: B64.encode(br#"{"op":"ping"}"#),
        mac: hex_lower(&[0u8; 32]),
    };
    let mut c = Conn::hello(&root.paths().admin_sock(), Role::Admin).unwrap();
    c.send(&msg).unwrap();
    let message = expect_error(&mut c, ErrorCode::InvalidRequest);
    assert_eq!(message, "no policy-edit session");
    c.expect_closed();

    let mut c = auth(&root);
    c.send(&msg).unwrap();
    let message = expect_error(&mut c, ErrorCode::InvalidRequest);
    assert_eq!(message, "no policy-edit session");
    c.expect_closed();
}

// ---------------------------------------------------------------------------
// Framing integrity.
// ---------------------------------------------------------------------------

/// Sends `msg` on a fresh session (after one `ping`) and expects a plain
/// audited `protocol_violation` and a closed connection.
#[track_caller]
fn expect_integrity_violation(root: &TestRoot, s: &mut PeSession, msg: &ClientMsg) {
    let before = events(root, "protocol_violation").len();
    s.send_raw(msg);
    expect_error(&mut s.conn, ErrorCode::ProtocolViolation);
    s.conn.expect_closed();
    assert_eq!(events(root, "protocol_violation").len(), before + 1);
}

#[test]
fn pe_integrity_bad_mac() {
    let (root, _d) = running();
    let mut s = pe_session(&root);
    let msg = match seal_request(&s.k_sess, 1, &PeRequest::Ping {}).unwrap() {
        ClientMsg::PolicyEdit { seq, body_b64, mac } => {
            let mut raw = hex_decode::<32>(&mac).unwrap();
            raw[0] ^= 1;
            ClientMsg::PolicyEdit {
                seq,
                body_b64,
                mac: hex_lower(&raw),
            }
        }
        other => panic!("unexpected {other:?}"),
    };
    expect_integrity_violation(&root, &mut s, &msg);
}

#[test]
fn pe_integrity_bad_base64() {
    let (root, _d) = running();
    let mut s = pe_session(&root);
    let msg = ClientMsg::PolicyEdit {
        seq: 1,
        body_b64: "!!not base64!!".into(),
        mac: hex_lower(&request_mac(&s.k_sess, 1, b"!!not base64!!")),
    };
    expect_integrity_violation(&root, &mut s, &msg);
}

#[test]
fn pe_integrity_seq_replay() {
    let (root, _d) = running();
    let mut s = pe_session(&root);
    let first = seal_request(&s.k_sess, 1, &PeRequest::Ping {}).unwrap();
    s.send_raw(&first);
    let (_, reply) = s.recv_raw();
    assert!(matches!(s.open(reply), PeReply::Pong {}));
    expect_integrity_violation(&root, &mut s, &first);
}

#[test]
fn pe_integrity_seq_skip() {
    let (root, _d) = running();
    let mut s = pe_session(&root);
    let skipped = seal_request(&s.k_sess, 2, &PeRequest::Ping {}).unwrap();
    expect_integrity_violation(&root, &mut s, &skipped);
}

// ---------------------------------------------------------------------------
// `read` / `ping` / epoch.
// ---------------------------------------------------------------------------

#[test]
fn pe_read_returns_exact_bytes_digest_counter_and_names() {
    let (root, _d) = running();
    let paths = root.paths();
    let values: [(&str, &[u8]); 3] = [
        ("zeta", b"VALUE-ZETA-8c1f2e"),
        ("alpha", b"VALUE-ALPHA-77b0d4"),
        ("mid", b"VALUE-MID-03aa91"),
    ];
    let mut c = auth(&root);
    for (name, value) in values {
        secret_set(&mut c, name, value);
    }
    // A newer signed pair on disk is verified (and self-healed) by `read`.
    let text = global_text(2, 45);
    sign_offline(&root, PolicyScope::Global, &text);

    let mut s = pe_session(&root);
    let req = seal_request(&s.k_sess, s.seq, &PeRequest::Read {}).unwrap();
    s.send_raw(&req);
    let (raw, msg) = s.recv_raw();
    let body = match &msg {
        DaemonMsg::PolicyEditReply { body_b64, .. } => B64.decode(body_b64).unwrap(),
        other => panic!("unexpected {other:?}"),
    };
    for (_, value) in values {
        for hay in [&raw, &body] {
            assert!(!hay.windows(value.len()).any(|w| w == value));
        }
    }
    match s.open(msg) {
        PeReply::Read {
            policy_b64,
            pair_digest: digest,
            version,
            stored_counter,
            signer,
            secrets,
            secrets_truncated,
        } => {
            let file = std::fs::read(paths.policy_toml()).unwrap();
            let sig = std::fs::read(paths.policy_sig()).unwrap();
            assert_eq!(B64.decode(policy_b64).unwrap(), file);
            assert_eq!(file, text.as_bytes());
            assert_eq!(digest, hex_lower(&pair_digest(&file, &sig)));
            assert_eq!(version, 2);
            assert_eq!(stored_counter, 2);
            assert_eq!(
                signer,
                format_fingerprint(&signing_key(&root).public_key().fingerprint())
            );
            assert_eq!(secrets, ["alpha", "mid", "zeta"]);
            assert!(!secrets_truncated);
        }
        other => panic!("expected read, got {other:?}"),
    }
    assert_eq!(global_counter(&mut c), Some(2));
}

#[test]
fn pe_read_unsigned_hand_edit_is_policy_signature_invalid() {
    let (root, _d) = running();
    let paths = root.paths();
    let mut text = std::fs::read_to_string(paths.policy_toml()).unwrap();
    text.push_str("\n# hand edit\n");
    std::fs::write(paths.policy_toml(), text).unwrap();
    let mut s = pe_session(&root);
    expect_pe_error(
        s.call(&PeRequest::Read {}),
        ErrorCode::PolicySignatureInvalid,
    );
    s.conn.expect_closed();
}

#[test]
fn pe_read_ping_pong() {
    let (root, _d) = running();
    let mut s = pe_session(&root);
    for want_seq in 1..=3 {
        assert_eq!(s.seq, want_seq);
        assert!(matches!(s.call(&PeRequest::Ping {}), PeReply::Pong {}));
    }
    let (bytes, _) = s.read();
    assert!(!bytes.is_empty());
    assert!(matches!(s.call(&PeRequest::Ping {}), PeReply::Pong {}));
}

#[test]
fn pe_epoch_lock_unlock_between_ops_vault_locked() {
    let (root, _d) = running();
    let mut s = pe_session(&root);
    assert!(matches!(s.call(&PeRequest::Ping {}), PeReply::Pong {}));
    lock(&root);
    drop(unlock(&root));
    let message = expect_pe_error(s.call(&PeRequest::Ping {}), ErrorCode::VaultLocked);
    assert_eq!(message, "vault was locked since this session started");
    s.conn.expect_closed();
}

// ---------------------------------------------------------------------------
// `preview` / `commit`.
// ---------------------------------------------------------------------------

/// One `[[approvers]]` entry of a test policy.
struct ApproverSpec {
    name: &'static str,
    key: SigningSecretKey,
}

/// A deterministic ML-DSA-87 approver key.
fn approver_key(seed_byte: u8) -> SigningSecretKey {
    SigningSecretKey::from_seed(SigningAlgorithm::MlDsa87, [seed_byte; 32])
}

fn mac_approver() -> ApproverSpec {
    ApproverSpec {
        name: "mac",
        key: approver_key(0xA1),
    }
}

/// Every exec of `fake` needs approval (`approve_all`); `FAKE_TOKEN` is the
/// vault secret `tok`; the `box` socket pins the project.
fn policy_text_with(
    exec: &Path,
    project: &Path,
    version: u64,
    approvers: &[ApproverSpec],
) -> String {
    let mut text = format!(
        "schema = 1\nversion = {version}\n\n[settings]\nexec_timeout_secs = 60\n\
         max_pending_approvals = 3\nmax_pending_per_socket = 2\nnotify = \"off\"\n\n\
         [tools.fake]\nexec = \"{}\"\nsha256 = \"{}\"\napprove_all = true\n\n\
         [tools.fake.env]\nFAKE_TOKEN = \"secret:tok\"\n\n\
         [tools.fake.args]\nallow_prefixes = [[\"dump\"], [\"exit\"]]\n\n\
         [[agent_sockets]]\nname = \"{SOCK}\"\nworkspace = \"{}\"\n\
         container_root = \"/workspace\"\ntools = [\"fake\"]\n",
        exec.display(),
        sha256_hex(exec),
        project.display()
    );
    for a in approvers {
        text.push_str(&format!(
            "\n[[approvers]]\nname = \"{}\"\npubkey = \"\"\"\n{}\"\"\"\n\
             notify_only = false\ntools = [\"fake\"]\n",
            a.name,
            encode_signing_public_key_armored(&a.key.public_key()),
        ));
    }
    text
}

/// Authenticates an `approver.sock` connection as `spec`.
fn approver_session(root: &TestRoot, spec: &ApproverSpec) -> Conn {
    let mut c = Conn::hello(&root.approver_sock(), Role::Approver).unwrap();
    c.send(&ClientMsg::ApproverAuthInit {
        name: spec.name.into(),
    })
    .unwrap();
    let nonce_s = match c.recv().unwrap() {
        DaemonMsg::ApproverChallenge { nonce_s } => hex_decode::<32>(&nonce_s).unwrap(),
        other => panic!("expected approver_challenge, got {other:?}"),
    };
    let nonce_c = rand_nonce();
    let sig = spec
        .key
        .sign(
            &auth_message(spec.name, &nonce_s, &nonce_c),
            APPROVER_AUTH_CTX.as_bytes(),
            &mut getrandom::SysRng,
        )
        .unwrap();
    c.send(&ClientMsg::ApproverAuthResponse {
        nonce_c: hex_lower(&nonce_c),
        signature: encode_signature_b64(&sig),
    })
    .unwrap();
    match c.recv().unwrap() {
        DaemonMsg::ApproverAuthOk { .. } => c,
        other => panic!("expected approver_auth_ok, got {other:?}"),
    }
}

fn approvals_list(c: &mut Conn) -> Vec<ApprovalView> {
    c.send(&ClientMsg::ApprovalsList).unwrap();
    match c.recv().unwrap() {
        DaemonMsg::ApprovalsReply { items } => items,
        other => panic!("unexpected {other:?}"),
    }
}

/// Polls `approvals_list` until `n` approvals are pending.
#[track_caller]
fn wait_pending(c: &mut Conn, n: usize) -> Vec<ApprovalView> {
    let mut items = Vec::new();
    let ok = wait_until(Duration::from_secs(30), || {
        items = approvals_list(c);
        items.len() == n
    });
    assert!(ok, "expected {n} pending, got {items:?}");
    items
}

/// A raw agent `exec` of `fake` on the `box` socket.
fn raw_exec(root: &TestRoot) -> Conn {
    let mut a = Conn::hello(&root.named_sock(), Role::Agent).unwrap();
    a.send(&ClientMsg::Exec(ExecRequest {
        mode: ExecMode::BrokeredExec,
        tool: "fake".into(),
        argv: vec!["dump".into()],
        cwd: "/workspace".into(),
        env: BTreeMap::new(),
        stdin: true,
    }))
    .unwrap();
    a
}

/// A tool `x` whose `deny_tokens` hold `tokens`.
fn deny_tokens_text(exec: &Path, version: u64, tokens: &[&str]) -> String {
    let list: Vec<String> = tokens.iter().map(|t| format!("\"{t}\"")).collect();
    format!(
        "schema = 1\nversion = {version}\n\n[tools.x]\nexec = \"{}\"\nsha256 = \"{}\"\n\n\
         [tools.x.args]\nallow_prefixes = [[\"a\"]]\ndeny_tokens = [{}]\n",
        exec.display(),
        sha256_hex(exec),
        list.join(", ")
    )
}

#[test]
fn pe_commit_happy_path() {
    let root = TestRoot::new();
    init_fast(&root);
    let paths = root.paths();
    let project = root.project();
    let exec = tool_copy(&root, "fake");
    sign_offline(
        &root,
        PolicyScope::Global,
        &policy_text_with(&exec, &project, 2, &[mac_approver()]),
    );
    let _d = start_daemon(&root);
    let mut admin = unlock(&root);
    secret_set(&mut admin, "tok", TOK.as_bytes());

    // A pending approval and an authenticated approver stream.
    let mut agent = raw_exec(&root);
    match agent.recv().unwrap() {
        DaemonMsg::PendingApproval { .. } => {}
        other => panic!("expected pending_approval, got {other:?}"),
    }
    wait_pending(&mut admin, 1);
    let mut approver = approver_session(&root, &mac_approver());
    approver.send(&ClientMsg::Subscribe).unwrap();
    match approver.recv().unwrap() {
        DaemonMsg::ApprovalsReply { items } => assert_eq!(items.len(), 1),
        other => panic!("unexpected {other:?}"),
    }

    let mut s = pe_session(&root);
    let (bytes, base) = s.read();
    assert_eq!(
        bytes,
        policy_text_with(&exec, &project, 2, &[mac_approver()]).as_bytes()
    );
    let candidate = policy_text_with(&exec, &project, 3, &[mac_approver()]);
    let digest = s.preview_ok(&base, candidate.as_bytes());
    let (version, new_pair) = match s.commit(&digest) {
        PeReply::Commit {
            version,
            pair_digest,
        } => (version, pair_digest),
        other => panic!("expected commit, got {other:?}"),
    };
    assert_eq!(version, 3);

    // Both files written 0600; the reply names the on-disk pair.
    let file = std::fs::read(paths.policy_toml()).unwrap();
    let sig = std::fs::read(paths.policy_sig()).unwrap();
    assert_eq!(file, candidate.as_bytes());
    assert_eq!(new_pair, hex_lower(&pair_digest(&file, &sig)));
    for p in [paths.policy_toml(), paths.policy_sig()] {
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{}", p.display());
    }
    assert_eq!(global_counter(&mut admin), Some(3));

    // The approver stream sees the cancellation, then ends.
    match approver.recv().unwrap() {
        DaemonMsg::ApprovalResolved { outcome, .. } => assert_eq!(
            serde_json::to_value(outcome).unwrap(),
            serde_json::json!("cancelled")
        ),
        other => panic!("unexpected {other:?}"),
    }
    approver.expect_closed();
    assert!(approvals_list(&mut admin).is_empty());

    // Audited as an ordinary `policy_sign` from the policy-edit session.
    let signs = events(&root, "policy_sign");
    assert_eq!(signs.len(), 1, "{signs:?}");
    assert_eq!(signs[0]["workspace"], "global");
    assert_eq!(signs[0]["socket"], "policy_edit");

    // The session stays usable and sees the new base.
    let (bytes, base2) = s.read();
    assert_eq!(bytes, candidate.as_bytes());
    assert_eq!(base2, new_pair);
}

#[test]
fn pe_preview_base_mismatch_policy_conflict() {
    let (root, _d) = running();
    let mut s = pe_session(&root);
    let (_, base) = s.read();
    let mut c = auth(&root);
    commit_policy(&root, &mut c, &PolicyScope::Global, &global_text(2, 45));
    let message = expect_pe_error(
        s.preview(&base, global_text(3, 60).as_bytes()),
        ErrorCode::PolicyConflict,
    );
    assert_eq!(
        message,
        "the global policy changed since it was loaded; reload"
    );
    s.conn.expect_closed();
}

#[test]
fn pe_commit_cli_sign_between_preview_and_commit_policy_conflict() {
    let (root, _d) = running();
    let paths = root.paths();
    let mut s = pe_session(&root);
    let (_, base) = s.read();
    let digest = s.preview_ok(&base, global_text(2, 30).as_bytes());

    let mut c = auth(&root);
    let cli_text = global_text(2, 45);
    commit_policy(&root, &mut c, &PolicyScope::Global, &cli_text);
    let cli_sig = std::fs::read(paths.policy_sig()).unwrap();

    expect_pe_error(s.commit(&digest), ErrorCode::PolicyConflict);
    s.conn.expect_closed();
    assert_eq!(
        std::fs::read_to_string(paths.policy_toml()).unwrap(),
        cli_text
    );
    assert_eq!(std::fs::read(paths.policy_sig()).unwrap(), cli_sig);
    assert_eq!(global_counter(&mut c), Some(2));
    assert_eq!(events(&root, "policy_sign").len(), 1);
}

#[test]
fn pe_commit_then_cli_confirm_policy_conflict() {
    let (root, _d) = running();
    let paths = root.paths();
    let mut c = auth(&root);
    let cli_digest = policy_sign(&mut c, &PolicyScope::Global, &global_text(2, 45));

    let mut s = pe_session(&root);
    let (_, base) = s.read();
    let mac_text = global_text(2, 30);
    let digest = s.preview_ok(&base, mac_text.as_bytes());
    assert!(matches!(
        s.commit(&digest),
        PeReply::Commit { version: 2, .. }
    ));
    let mac_sig = std::fs::read(paths.policy_sig()).unwrap();

    c.send(&ClientMsg::PolicySignConfirm { digest: cli_digest })
        .unwrap();
    expect_error(&mut c, ErrorCode::PolicyConflict);
    c.expect_closed();
    assert_eq!(
        std::fs::read_to_string(paths.policy_toml()).unwrap(),
        mac_text
    );
    assert_eq!(std::fs::read(paths.policy_sig()).unwrap(), mac_sig);
}

#[test]
fn pe_preview_oversized_reply_is_macd_policy_invalid() {
    let (root, _d) = running();
    let exec = tool_copy(&root, "x");
    let tabs = "\t".repeat(200_000);
    let base_text = deny_tokens_text(&exec, 2, &[&tabs]);
    assert!(base_text.len() < 262_144);
    sign_offline(&root, PolicyScope::Global, &base_text);

    let mut s = pe_session(&root);
    let (bytes, base) = s.read();
    assert_eq!(bytes, base_text.as_bytes());
    let candidate = deny_tokens_text(&exec, 3, &[&tabs, "y"]);
    let message = expect_pe_error(
        s.preview(&base, candidate.as_bytes()),
        ErrorCode::PolicyInvalid,
    );
    assert_eq!(
        message,
        "preview exceeds IPC frame limit; edit policy.toml by hand"
    );
    s.conn.expect_closed();
    // Nothing was committed.
    let mut c = auth(&root);
    assert_eq!(global_counter(&mut c), Some(2));
}

#[test]
fn pe_commit_unknown_digest_invalid_request() {
    let (root, _d) = running();
    let mut s = pe_session(&root);
    let (_, base) = s.read();
    let digest = s.preview_ok(&base, global_text(2, 30).as_bytes());
    let mut other = hex_decode::<32>(&digest).unwrap();
    other[31] ^= 1;
    let message = expect_pe_error(s.commit(&hex_lower(&other)), ErrorCode::InvalidRequest);
    assert_eq!(message, "no pending preview with this digest");
    s.conn.expect_closed();
    let mut c = auth(&root);
    assert_eq!(global_counter(&mut c), Some(1));
}

#[test]
fn pe_preview_drops_previous_pending() {
    let (root, _d) = running();
    let mut s = pe_session(&root);
    let (_, base) = s.read();
    let first = s.preview_ok(&base, global_text(2, 30).as_bytes());
    let second = s.preview_ok(&base, global_text(2, 45).as_bytes());
    assert_ne!(first, second);
    expect_pe_error(s.commit(&first), ErrorCode::InvalidRequest);
    s.conn.expect_closed();
    let mut c = auth(&root);
    assert_eq!(global_counter(&mut c), Some(1));
}

// ---------------------------------------------------------------------------
// `pvault policy-stdio` and `pvault policy-check` (T1.8).
// ---------------------------------------------------------------------------

fn spawn_policy_stdio(root: &TestRoot, exe: &Path) -> Child {
    spawn_retry(
        pvault_at(root, exe)
            .arg("policy-stdio")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    )
}

fn child_stderr(child: &mut Child) -> String {
    let mut err = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut err)
        .unwrap();
    err
}

fn recv_over(r: &mut impl Read) -> DaemonMsg {
    let frame = read_frame_blocking(r).unwrap().expect("eof");
    parse_control(&frame).unwrap()
}

#[test]
fn policy_stdio_relays_pe_session() {
    let (root, _d) = running();
    let mut child = spawn_policy_stdio(&root, Path::new(BIN));
    let mut w = child.stdin.take().unwrap();
    let mut r = child.stdout.take().unwrap();

    write_control(&mut w, &hello_msg(Role::Admin)).unwrap();
    assert!(matches!(recv_over(&mut r), DaemonMsg::HelloOk { proto: 1 }));
    write_control(&mut w, &ClientMsg::PolicyEditAuthInit).unwrap();
    let (nonce_s, salt, kdf_id) = match recv_over(&mut r) {
        DaemonMsg::PolicyEditChallenge {
            nonce_s,
            salt,
            kdf_id,
        } => (
            hex_decode::<32>(&nonce_s).unwrap(),
            hex_decode::<16>(&salt).unwrap(),
            kdf_id,
        ),
        other => panic!("unexpected {other:?}"),
    };
    let k_auth = k_auth_for(PASSWORD, &salt, kdf_id);
    let nonce_c = rand_nonce();
    write_control(
        &mut w,
        &ClientMsg::PolicyEditAuthResponse {
            nonce_c: hex_lower(&nonce_c),
            client_mac: hex_lower(&pe_client_mac(&k_auth, &nonce_s, &nonce_c)),
        },
    )
    .unwrap();
    match recv_over(&mut r) {
        DaemonMsg::PolicyEditAuthOk { server_mac } => assert_eq!(
            server_mac,
            hex_lower(&pe_server_mac(&k_auth, &nonce_s, &nonce_c))
        ),
        other => panic!("unexpected {other:?}"),
    }
    let k_sess = session_key(&k_auth, &nonce_s, &nonce_c);
    write_control(
        &mut w,
        &seal_request(&k_sess, 1, &PeRequest::Ping {}).unwrap(),
    )
    .unwrap();
    match recv_over(&mut r) {
        DaemonMsg::PolicyEditReply { seq, body_b64, mac } => assert_eq!(
            open_reply(&k_sess, 1, seq, &body_b64, &mac).unwrap(),
            PeReply::Pong {}
        ),
        other => panic!("unexpected {other:?}"),
    }
    // Closing stdin ends the relay cleanly.
    drop(w);
    let status = wait_with_timeout(&mut child, Duration::from_secs(5)).expect("relay hung");
    let err = child_stderr(&mut child);
    assert_eq!(status.code(), Some(0), "{err}");
    assert_eq!(events(&root, "policy_edit_auth").len(), 1);
}

#[test]
fn policy_stdio_rejects_non_control_frame() {
    let (root, _d) = running();
    let mut child = spawn_policy_stdio(&root, Path::new(BIN));
    let mut w = child.stdin.take().unwrap();
    write_frame(&mut w, FrameType::RootKey, b"not forwarded").unwrap();
    let status = wait_with_timeout(&mut child, Duration::from_secs(5)).expect("relay hung");
    let err = child_stderr(&mut child);
    assert_eq!(status.code(), Some(1), "{err}");
    assert!(err.contains("pvault: protocol_violation: "), "{err}");
    assert!(!err.contains("not forwarded"), "{err}");
    let mut out = Vec::new();
    child.stdout.take().unwrap().read_to_end(&mut out).unwrap();
    assert!(out.is_empty());
    drop(w);
}

#[test]
fn policy_stdio_stale_binary_exits_daemon_stale_binary() {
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
    let _d = DaemonGuard {
        child: Some(child),
        admin_sock: admin_sock.clone(),
    };
    assert!(
        wait_until(Duration::from_secs(15), || Conn::hello(
            &admin_sock,
            Role::Admin
        )
        .is_ok()),
        "daemon A did not come up"
    );

    let mut relay = spawn_policy_stdio(&root, &bin_b);
    let status = wait_with_timeout(&mut relay, Duration::from_secs(10)).expect("relay hung");
    let err = child_stderr(&mut relay);
    assert_eq!(status.code(), Some(1), "{err}");
    assert_eq!(
        err,
        "pvault: daemon_stale_binary: daemon is running an older build; run pvault daemon --stop\n"
    );
}

#[test]
fn policy_stdio_without_daemon_is_unreachable() {
    let root = TestRoot::new();
    init_fast(&root);
    let mut child = spawn_policy_stdio(&root, Path::new(BIN));
    let status = wait_with_timeout(&mut child, Duration::from_secs(5)).expect("relay hung");
    let err = child_stderr(&mut child);
    assert_eq!(status.code(), Some(1), "{err}");
    assert!(err.starts_with("pvault: daemon_unreachable: "), "{err}");
}

/// A `policy-check` input for a `gh`-preset tool.
fn gh_check_input(argv: &[&str]) -> serde_json::Value {
    serde_json::json!({
        "tool": "gh",
        "fixed": {
            "mode": "brokered_exec",
            "exec": "/usr/bin/gh",
            "sha256": "a".repeat(64),
            "preset": "gh"
        },
        "rules": {
            "approve_all": false,
            "allow_git_workspace": false,
            "workspaces": [],
            "home": "isolated",
            "stdin": true,
            "pass_env": [],
            "env": {"GH_TOKEN": "secret:gh-token"},
            "args": {
                "allow_prefixes": [],
                "approve_prefixes": [],
                "deny_prefixes": [],
                "deny_options": ["--web"],
                "deny_tokens": [],
                "approve_tokens": [],
                "approve_tokens_ci": [],
                "sole_options": null,
                "leading_options": [],
                "path_exempt_prefixes": [],
                "max_extra_positionals": null,
                "deny_shell_meta": true
            }
        },
        "argv": argv
    })
}

#[test]
fn policy_check_runs_without_home() {
    let mut child = Command::new(BIN)
        .env_clear()
        .arg("policy-check")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = gh_check_input(&["pr", "checkout", "12"]).to_string();
    line.push('\n');
    child
        .stdin
        .take()
        .unwrap()
        .write_all(line.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.ends_with('\n') && stdout.lines().count() == 1,
        "{stdout}"
    );
    let v: serde_json::Value = serde_json::from_str(stdout.trim_end()).unwrap();
    assert_eq!(v["verdict"], "approve");
    assert_eq!(v["rule"], "approve_prefix: pr checkout");
    assert!(v["effective"]["deny_options"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!("--web")));

    // Bad input: exit 1 with the error on stderr.
    let mut child = Command::new(BIN)
        .env_clear()
        .arg("policy-check")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"{}\n").unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "pvault: invalid_request: invalid policy-check input\n"
    );
}

// ---------------------------------------------------------------------------
// Golden NDJSON fixture (T1.9).
// ---------------------------------------------------------------------------

#[test]
fn swift_fixture_matches_policy_client_ndjson() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let rust_fixture = manifest_dir.join("tests/fixtures/policy-client.ndjson");
    let swift_fixture =
        manifest_dir.join("../macos/Tests/PvaultMenuBarTests/Fixtures/policy-client.ndjson");
    let rust_bytes = std::fs::read(&rust_fixture)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", rust_fixture.display()));
    let swift_bytes = std::fs::read(&swift_fixture)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", swift_fixture.display()));
    assert!(!rust_bytes.is_empty());
    assert!(
        swift_bytes == rust_bytes,
        "{} differs from {}",
        swift_fixture.display(),
        rust_fixture.display()
    );
}

// ---------------------------------------------------------------------------
// `pvault policy-client` with the local transport (T1.10).
// ---------------------------------------------------------------------------

/// A running `pvault policy-client`: its stdin and a channel of the NDJSON
/// events it prints.
struct PolicyClientProc {
    child: Child,
    stdin: Option<std::process::ChildStdin>,
    events: std::sync::mpsc::Receiver<serde_json::Value>,
}

impl PolicyClientProc {
    fn spawn(root: &TestRoot, args: &[&str], env: &[(&str, &str)]) -> Self {
        let mut cmd = pvault(root);
        cmd.arg("policy-client")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().unwrap();
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().unwrap();
        let (tx, events) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            use std::io::BufRead;
            for line in std::io::BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                let v: serde_json::Value = serde_json::from_str(&line)
                    .unwrap_or_else(|e| panic!("stdout line is not JSON ({e}): {line}"));
                assert_eq!(
                    serde_json::to_string(&v).unwrap().len(),
                    line.len(),
                    "{line}"
                );
                if tx.send(v).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            stdin,
            events,
        }
    }

    fn write_line(&mut self, line: &str) {
        let w = self.stdin.as_mut().unwrap();
        w.write_all(line.as_bytes()).unwrap();
        w.write_all(b"\n").unwrap();
        w.flush().unwrap();
    }

    fn init(&mut self, password: &str) {
        self.write_line(&format!(
            "{{\"cmd\":\"init\",\"password_hex\":\"{}\"}}",
            hex_lower(password.as_bytes())
        ));
    }

    /// The next event, which must be of kind `kind`.
    #[track_caller]
    fn expect(&self, kind: &str) -> serde_json::Value {
        let v = self
            .events
            .recv_timeout(Duration::from_secs(30))
            .unwrap_or_else(|e| panic!("no {kind} event: {e}"));
        assert_eq!(v["event"], kind, "{v}");
        v
    }

    /// The next event must be `error{code}`.
    #[track_caller]
    fn expect_error(&self, code: &str) -> serde_json::Value {
        let v = self.expect("error");
        assert_eq!(v["code"], code, "{v}");
        v
    }

    /// Waits for exit (stdin stays open unless `close`); returns the exit
    /// code and stderr. No further events may follow.
    fn finish(mut self, close: bool) -> (Option<i32>, String) {
        if close {
            drop(self.stdin.take());
        }
        let status = wait_with_timeout(&mut self.child, Duration::from_secs(15))
            .expect("policy-client did not exit");
        let err = child_stderr(&mut self.child);
        // The stdout reader drains to EOF; nothing is left.
        let rest: Vec<_> = self.events.iter().collect();
        assert!(rest.is_empty(), "unexpected events {rest:?}");
        (status.code(), err)
    }
}

/// A `gh` tool (preset `gh`, a copy of the fake tool) with
/// `deny_options = ["--web"]`, signed at version 2.
fn gh_policy_text(exec: &Path, version: u64) -> String {
    format!(
        "schema = 1\nversion = {version}\n\n# Mac-edited tool.\n[tools.gh]\nexec = \"{}\"\n\
         sha256 = \"{}\"\npreset = \"gh\"\n\n[tools.gh.env]\nGH_TOKEN = \"secret:tok\"\n\n\
         [tools.gh.args]\ndeny_options = [\"--web\"]  # keep\n",
        exec.display(),
        sha256_hex(exec)
    )
}

fn gh_running(env: &[(&str, &str)]) -> (TestRoot, DaemonGuard, String) {
    let root = TestRoot::new();
    init_fast(&root);
    let exec = tool_copy(&root, "gh");
    let text = gh_policy_text(&exec, 2);
    sign_offline(&root, PolicyScope::Global, &text);
    let d = start_daemon_with_env(&root, env);
    drop(unlock(&root));
    (root, d, text)
}

/// The `preview` command changing `gh`'s `deny_options` to `deny`.
fn preview_cmd(loaded: &serde_json::Value, deny: &[&str]) -> String {
    let tools = loaded["tools"].as_array().unwrap();
    let gh = tools.iter().find(|t| t["name"] == "gh").unwrap();
    let mut rules = gh["rules"].clone();
    rules["args"]["deny_options"] = serde_json::json!(deny);
    serde_json::json!({
        "cmd": "preview",
        "base_pair_digest": loaded["base_pair_digest"],
        "edits": [{"tool": "gh", "rules": rules}]
    })
    .to_string()
}

/// `kdf` then `ready`; returns the `kdf` event.
#[track_caller]
fn expect_ready(c: &PolicyClientProc) -> serde_json::Value {
    let kdf = c.expect("kdf");
    c.expect("ready");
    kdf
}

#[test]
fn client_golden_flow_load_preview_commit() {
    let (root, _d, before) = gh_running(&[]);
    let paths = root.paths();
    let mut c = PolicyClientProc::spawn(&root, &[], &[]);
    c.init(PASSWORD);
    let kdf = expect_ready(&c);
    assert_eq!(kdf["kdf_id"], 254);
    assert_eq!(kdf["salt"].as_str().unwrap().len(), 32);

    c.write_line(r#"{"cmd":"load"}"#);
    let loaded = c.expect("loaded");
    assert_eq!(loaded["version"], 2);
    assert_eq!(loaded["stored_counter"], 2);
    assert_eq!(loaded["secrets"], serde_json::json!([]));
    assert_eq!(loaded["tools"][0]["name"], "gh");
    assert_eq!(
        loaded["tools"][0]["rules"]["args"]["deny_options"],
        serde_json::json!(["--web"])
    );

    c.write_line(&preview_cmd(&loaded, &["--web", "-w"]));
    let preview = c.expect("preview");
    assert_eq!(preview["version"], 3);
    let digest = preview["digest"].as_str().unwrap().to_owned();
    let diff = preview["diff"].to_string();
    assert!(diff.contains("deny_options"), "{diff}");

    c.write_line(&format!("{{\"cmd\":\"commit\",\"digest\":\"{digest}\"}}"));
    let committed = c.expect("committed");
    assert_eq!(committed["version"], 3);
    let reloaded = c.expect("loaded");
    assert_eq!(reloaded["version"], 3);
    assert_eq!(reloaded["base_pair_digest"], committed["pair_digest"]);
    assert_eq!(
        reloaded["tools"][0]["rules"]["args"]["deny_options"],
        serde_json::json!(["--web", "-w"])
    );
    let (code, err) = c.finish(true);
    assert_eq!(code, Some(0), "{err}");

    // `pvault policy verify` succeeds on the new pair.
    let mut admin = auth(&root);
    admin
        .send(&ClientMsg::PolicyVerify {
            scope: "global".into(),
        })
        .unwrap();
    match admin.recv().unwrap() {
        DaemonMsg::PolicyVerifyReply { ok, version, .. } => {
            assert!(ok);
            assert_eq!(version, Some(3));
        }
        other => panic!("unexpected {other:?}"),
    }
    // Only the `deny_options` line and the top-level `version` line changed.
    let after = std::fs::read_to_string(paths.policy_toml()).unwrap();
    let (b, a): (Vec<&str>, Vec<&str>) = (before.lines().collect(), after.lines().collect());
    assert_eq!(b.len(), a.len(), "{after}");
    let changed: Vec<(&str, &str)> = b
        .iter()
        .zip(&a)
        .filter(|(x, y)| x != y)
        .map(|(x, y)| (*x, *y))
        .collect();
    assert_eq!(
        changed,
        [
            ("version = 2", "version = 3"),
            (
                "deny_options = [\"--web\"]  # keep",
                "deny_options = [\"--web\", \"-w\"]  # keep"
            ),
        ],
        "{after}"
    );
    let signs = events(&root, "policy_sign");
    assert_eq!(signs.len(), 1, "{signs:?}");
    assert_eq!(signs[0]["socket"], "policy_edit");
}

#[test]
fn client_kdf_pin_mismatch_exits_1_before_auth_response() {
    let (root, _d) = running();
    let pin = format!("{}:254", "0".repeat(32));
    let mut c = PolicyClientProc::spawn(&root, &["--kdf-pin", &pin], &[]);
    c.init(PASSWORD);
    let kdf = c.expect("kdf");
    let err = c.expect_error("kdf_pin_mismatch");
    assert_eq!(err["salt"], kdf["salt"]);
    assert_ne!(err["salt"], "0".repeat(32));
    assert_eq!(err["kdf_id"], 254);
    let (code, stderr) = c.finish(false);
    assert_eq!(code, Some(1), "{stderr}");
    // No authentication was attempted.
    let tail = audit_tail(&root);
    assert!(
        !tail.iter().any(|l| l["event"] == "policy_edit_auth"),
        "{tail:?}"
    );
}

#[test]
fn client_wrong_password_auth_failed_exit_1() {
    let (root, _d) = running();
    let mut c = PolicyClientProc::spawn(&root, &[], &[]);
    c.init("not the password");
    c.expect("kdf");
    let err = c.expect_error("auth_failed");
    assert_eq!(err["message"], "authentication failed");
    let (code, stderr) = c.finish(false);
    assert_eq!(code, Some(1), "{stderr}");
    let entries = events(&root, "policy_edit_auth");
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0]["decision"], "denied");
}

#[test]
fn client_session_expired() {
    let (root, _d) = running();
    let mut c = PolicyClientProc::spawn(&root, &[], &[("PVAULT_TEST_PE_SESSION_MAX_MS", "200")]);
    c.init(PASSWORD);
    expect_ready(&c);
    std::thread::sleep(Duration::from_millis(500));
    let err = c.expect_error("session_expired");
    assert_eq!(err["message"], "policy-edit session expired");
    let (code, stderr) = c.finish(false);
    assert_eq!(code, Some(1), "{stderr}");
}

#[test]
fn client_keepalive_survives_idle() {
    let (root, _d, _) = gh_running(&[("PVAULT_TEST_FRAME_TIMEOUT_MS", "500")]);
    let mut c = PolicyClientProc::spawn(&root, &[], &[("PVAULT_TEST_PE_KEEPALIVE_MS", "150")]);
    c.init(PASSWORD);
    expect_ready(&c);
    std::thread::sleep(Duration::from_secs(2));
    c.write_line(r#"{"cmd":"load"}"#);
    let loaded = c.expect("loaded");
    assert_eq!(loaded["version"], 2);
    let (code, stderr) = c.finish(true);
    assert_eq!(code, Some(0), "{stderr}");
}

#[test]
fn client_preview_after_host_change_policy_conflict() {
    let (root, _d, _) = gh_running(&[]);
    let mut c = PolicyClientProc::spawn(&root, &[], &[]);
    c.init(PASSWORD);
    expect_ready(&c);
    c.write_line(r#"{"cmd":"load"}"#);
    let loaded = c.expect("loaded");

    // A host-side sign of another change (the CLI `policy sign` flow).
    let exec = root.side_dir("tools").join("gh");
    let host_text = gh_policy_text(&exec, 3).replace("# Mac-edited tool.", "# host edit");
    let mut admin = auth(&root);
    commit_policy(&root, &mut admin, &PolicyScope::Global, &host_text);

    c.write_line(&preview_cmd(&loaded, &["--web", "-w"]));
    let err = c.expect_error("policy_conflict");
    assert_eq!(
        err["message"],
        "the global policy changed since it was loaded; reload"
    );
    let (code, stderr) = c.finish(false);
    assert_eq!(code, Some(1), "{stderr}");
    assert_eq!(
        std::fs::read_to_string(root.paths().policy_toml()).unwrap(),
        host_text
    );
}

#[test]
fn client_first_command_must_be_init() {
    let root = TestRoot::new();
    init_fast(&root);
    let mut c = PolicyClientProc::spawn(&root, &[], &[]);
    c.write_line(r#"{"cmd":"load"}"#);
    let err = c.expect_error("invalid_request");
    assert_eq!(err["message"], "first command must be init");
    let (code, stderr) = c.finish(false);
    assert_eq!(code, Some(1), "{stderr}");
}

#[test]
fn client_stdin_eof_exits_0() {
    let (root, _d) = running();
    // EOF before any command.
    let c = PolicyClientProc::spawn(&root, &[], &[]);
    let (code, stderr) = c.finish(true);
    assert_eq!(code, Some(0), "{stderr}");
    // EOF after `ready`.
    let mut c = PolicyClientProc::spawn(&root, &[], &[]);
    c.init(PASSWORD);
    expect_ready(&c);
    let (code, stderr) = c.finish(true);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stderr.is_empty(), "{stderr}");
}
