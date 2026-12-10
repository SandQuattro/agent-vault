//! Mac policy editor end to end: the CLI `policy_sign` concurrency guard
//! and (from T1.6) the scoped policy-edit session on `admin.sock`.

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use pentimento_agent_vault::fs_io;
use pentimento_agent_vault::ipc::frame::{
    parse_control, write_control, write_frame, FrameReader, FrameType, IdlePolicy,
};
use pentimento_agent_vault::ipc::proto::{ClientMsg, DaemonMsg, Role};
use pentimento_agent_vault::paths::PvPaths;
use pentimento_agent_vault::policy::sign::{read_top_level_version, sign_policy, PolicyScope};
use pentimento_agent_vault::vault::format::{
    client_mac, derive_keys, derive_root, open_vault, parse_header, read_vault_file, KdfId, RootKey,
};
use pentimento_agent_vault::vault::store::VaultBody;
use pentimento_agent_vault::{hex_decode, hex_lower, ErrorCode};
use pentimento_core::{SigningAlgorithm, SigningSecretKey};

const BIN: &str = env!("CARGO_BIN_EXE_pentimento-agent-vault");
const FAKE: &str = env!("CARGO_BIN_EXE_pvault-fake-tool");
const PASSWORD: &str = "policy edit password";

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

#[allow(dead_code)] // Used by later policy-edit tests.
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

#[allow(dead_code)] // Used by later policy-edit tests.
fn secret_set(c: &mut Conn, name: &str, value: &[u8]) {
    c.send(&ClientMsg::SecretSet { name: name.into() }).unwrap();
    write_frame(&mut c.stream, FrameType::SecretIn, value).unwrap();
    match c.recv().unwrap() {
        DaemonMsg::Ok => {}
        other => panic!("secret_set failed: {other:?}"),
    }
}

#[allow(dead_code)] // Used by later policy-edit tests.
fn lock(root: &TestRoot) {
    let mut c = Conn::hello(&root.paths().admin_sock(), Role::Admin).unwrap();
    c.send(&ClientMsg::Lock).unwrap();
    assert!(matches!(c.recv().unwrap(), DaemonMsg::Ok));
}

#[allow(dead_code)] // Used by later policy-edit tests.
fn signing_key(root: &TestRoot) -> SigningSecretKey {
    let file = read_vault_file(&root.paths().vault_pv()).unwrap();
    let header = parse_header(&file).unwrap();
    let rk = derive_root(PASSWORD, &header.salt, header.kdf_id).unwrap();
    let opened = open_vault(&file, rk).unwrap();
    let body = VaultBody::decode(&opened.body_plain).unwrap();
    SigningSecretKey::from_seed(SigningAlgorithm::MlDsa87, *body.signer_seed)
}

/// Signs `text` for `scope` with the vault's key (offline) and writes the pair.
#[allow(dead_code)] // Used by later policy-edit tests.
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

#[allow(dead_code)] // Used by later policy-edit tests.
fn sha256_hex(p: &Path) -> String {
    hex_lower(&fs_io::sha256_file_nofollow(p, 1 << 30).unwrap())
}

/// A canonical copy of the fake tool at `<root>/tools/<name>`.
#[allow(dead_code)] // Used by later policy-edit tests.
fn tool_copy(root: &TestRoot, name: &str) -> PathBuf {
    let dst = root.side_dir("tools").join(name);
    std::fs::copy(FAKE, &dst).unwrap();
    std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::canonicalize(&dst).unwrap()
}

/// Copies the `pvault` binary into the new directory `dir`.
#[allow(dead_code)] // Used by later policy-edit tests.
fn copy_binary(dir: &Path) -> PathBuf {
    std::fs::create_dir(dir).unwrap();
    let dst = dir.join("pentimento-agent-vault");
    std::fs::copy(BIN, &dst).unwrap();
    dst
}

/// Spawns `cmd`, retrying while another thread's fork still holds the
/// freshly written binary open for writing (`ETXTBSY`).
#[allow(dead_code)] // Used by later policy-edit tests.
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
