//! Remote approvers end to end: `approver.sock` plumbing, the hello /
//! pre-auth state machine, and the admin socket's refusal of the approver
//! role.

use std::collections::BTreeMap;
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
use pentimento_agent_vault::ipc::proto::{
    ApprovalView, ClientMsg, DaemonMsg, ExecMode, ExecRequest, Role,
};
use pentimento_agent_vault::paths::PvPaths;
use pentimento_agent_vault::policy::sign::{read_top_level_version, sign_policy, PolicyScope};
use pentimento_agent_vault::vault::format::{
    client_mac, derive_keys, derive_root, open_vault, parse_header, read_vault_file, KdfId,
};
use pentimento_agent_vault::vault::store::VaultBody;
use pentimento_agent_vault::{hex_decode, hex_lower, ErrorCode};
use pentimento_core::{encode_signing_public_key_armored, SigningAlgorithm, SigningSecretKey};

const BIN: &str = env!("CARGO_BIN_EXE_pentimento-agent-vault");
const FAKE: &str = env!("CARGO_BIN_EXE_pvault-fake-tool");
const PASSWORD: &str = "approver role password";
const SOCK: &str = "box";
const TOK: &str = "zq9-approver-token-31337";

// ---------------------------------------------------------------------------
// Harness.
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
            .prefix("pv-ar")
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

    /// The canonical project `<home>/src/proj` (also the `box` workspace).
    fn project(&self) -> PathBuf {
        let dir = self.user_home.join("src").join("proj");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::canonicalize(&dir).unwrap()
    }

    /// A directory next to (not inside) the user's home and `$PVAULT_HOME`.
    fn side_dir(&self, name: &str) -> PathBuf {
        let d = self.dir.path().join(name);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::canonicalize(&d).unwrap()
    }

    fn named_sock(&self) -> PathBuf {
        self.paths().named_agent_sock(SOCK).unwrap()
    }

    fn approver_sock(&self) -> PathBuf {
        self.paths().approver_sock()
    }
}

fn pvault(root: &TestRoot) -> Command {
    let mut cmd = Command::new(BIN);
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
    let mut child = pvault(root)
        .arg("daemon")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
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

/// A client connection to any daemon socket (admin, agent or approver).
struct Conn {
    stream: UnixStream,
    reader: FrameReader,
}

fn hello_msg(role: Role) -> ClientMsg {
    ClientMsg::Hello {
        proto: 1,
        role,
        client: "approver-test".into(),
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

/// An `approver.sock` connection past `hello`.
fn approver_conn(root: &TestRoot) -> Conn {
    Conn::hello(&root.approver_sock(), Role::Approver).unwrap()
}

/// The auth challenge of an admin connection: `(nonce_s, root key)`.
fn challenge(c: &mut Conn) -> ([u8; 32], pentimento_agent_vault::vault::format::RootKey) {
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
#[allow(dead_code)]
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

#[allow(dead_code)]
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

/// `policy_sign` + `policy_sign_confirm` + write + `policy_commit` of `text`
/// for `scope` over the authenticated admin connection `c`.
#[allow(dead_code)]
fn commit_policy(root: &TestRoot, c: &mut Conn, scope: &PolicyScope, text: &str) {
    c.send(&ClientMsg::PolicySign {
        scope: scope.as_scope_string(),
    })
    .unwrap();
    write_frame(&mut c.stream, FrameType::PolicyBytes, text.as_bytes()).unwrap();
    let digest = match c.recv().unwrap() {
        DaemonMsg::PolicySignPreview { digest, .. } => digest,
        other => panic!("unexpected {other:?}"),
    };
    c.send(&ClientMsg::PolicySignConfirm {
        digest: digest.clone(),
    })
    .unwrap();
    let sig_text = match c.recv().unwrap() {
        DaemonMsg::PolicySignature { sig_text, .. } => sig_text,
        other => panic!("unexpected {other:?}"),
    };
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

/// One `[[approvers]]` entry of a test policy.
struct ApproverSpec {
    name: &'static str,
    key: SigningSecretKey,
    notify_only: bool,
    tools: Vec<&'static str>,
}

/// A deterministic ML-DSA-87 approver key.
fn approver_key(seed_byte: u8) -> SigningSecretKey {
    SigningSecretKey::from_seed(SigningAlgorithm::MlDsa87, [seed_byte; 32])
}

/// Every exec of `fake` needs approval (`approve_all`); `FAKE_TOKEN` is the
/// vault secret `tok`. The `box` socket pins the project. `timeout = None`
/// leaves `approval_timeout_secs` at its default.
fn policy_text_with(
    exec: &Path,
    project: &Path,
    version: u64,
    approvers: &[ApproverSpec],
    timeout: Option<u64>,
) -> String {
    let timeout = timeout
        .map(|t| format!("approval_timeout_secs = {t}\n"))
        .unwrap_or_default();
    let mut text = format!(
        "schema = 1\nversion = {version}\n\n[settings]\nexec_timeout_secs = 60\n\
         {timeout}max_pending_approvals = 3\nmax_pending_per_socket = 2\nnotify = \"off\"\n\n\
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
        let tools: Vec<String> = a.tools.iter().map(|t| format!("\"{t}\"")).collect();
        text.push_str(&format!(
            "\n[[approvers]]\nname = \"{}\"\npubkey = \"\"\"\n{}\"\"\"\n\
             notify_only = {}\ntools = [{}]\n",
            a.name,
            encode_signing_public_key_armored(&a.key.public_key()),
            a.notify_only,
            tools.join(", ")
        ));
    }
    text
}

/// A ready vault: `fake` configured, secret `tok`, daemon running, unlocked.
/// Fields drop in order: the daemon stops before its directory is removed.
struct Setup {
    admin: Conn,
    _daemon: DaemonGuard,
    root: TestRoot,
}

fn setup_with(approvers: &[ApproverSpec], timeout: Option<u64>) -> Setup {
    let root = TestRoot::new();
    init_fast(&root);
    let project = root.project();
    let exec = tool_copy(&root, "fake");
    sign_offline(
        &root,
        PolicyScope::Global,
        &policy_text_with(&exec, &project, 2, approvers, timeout),
    );
    let daemon = start_daemon(&root);
    let mut admin = unlock(&root);
    secret_set(&mut admin, "tok", TOK.as_bytes());
    Setup {
        admin,
        _daemon: daemon,
        root,
    }
}

/// The default approver set of these tests.
fn mac_approver() -> ApproverSpec {
    ApproverSpec {
        name: "mac",
        key: approver_key(0xA1),
        notify_only: false,
        tools: vec!["fake"],
    }
}

/// `pvault shim fake -- <args>` in `cwd` (Mode H).
#[allow(dead_code)]
fn spawn_shim(root: &TestRoot, cwd: &Path, args: &[&str]) -> Child {
    pvault(root)
        .current_dir(cwd)
        .arg("shim")
        .arg("fake")
        .arg("--")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

fn list(c: &mut Conn) -> Vec<ApprovalView> {
    c.send(&ClientMsg::ApprovalsList).unwrap();
    match c.recv().unwrap() {
        DaemonMsg::ApprovalsReply { items } => items,
        other => panic!("unexpected {other:?}"),
    }
}

/// Polls `approvals_list` until `n` approvals are pending.
#[track_caller]
fn wait_pending(c: &mut Conn, n: usize) -> Vec<ApprovalView> {
    let end = Instant::now() + Duration::from_secs(30);
    loop {
        let items = list(c);
        if items.len() == n {
            return items;
        }
        assert!(Instant::now() < end, "expected {n} pending, got {items:?}");
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Subscribes on a new authenticated admin connection; returns it and the
/// initial snapshot.
#[allow(dead_code)]
fn subscribe(root: &TestRoot) -> (Conn, Vec<ApprovalView>) {
    let mut c = auth(root);
    c.send(&ClientMsg::Subscribe).unwrap();
    match c.recv().unwrap() {
        DaemonMsg::ApprovalsReply { items } => (c, items),
        other => panic!("unexpected {other:?}"),
    }
}

fn audit_lines(root: &TestRoot) -> Vec<serde_json::Value> {
    std::fs::read_to_string(root.paths().audit_log())
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// A raw agent `exec` of `fake` on `sock`.
fn raw_exec(sock: &Path, argv: &[&str], cwd: &str) -> Conn {
    let mut a = Conn::hello(sock, Role::Agent).unwrap();
    a.send(&ClientMsg::Exec(ExecRequest {
        mode: ExecMode::BrokeredExec,
        tool: "fake".into(),
        argv: argv.iter().map(|s| (*s).to_owned()).collect(),
        cwd: cwd.to_owned(),
        env: BTreeMap::new(),
        stdin: true,
    }))
    .unwrap();
    a
}

/// `(approval_id, timeout_secs)` of the `pending_approval` reply.
#[track_caller]
fn expect_pending(a: &mut Conn) -> (String, u64) {
    match a.recv().unwrap() {
        DaemonMsg::PendingApproval {
            approval_id,
            timeout_secs,
        } => (approval_id, timeout_secs),
        other => panic!("expected pending_approval, got {other:?}"),
    }
}

#[track_caller]
fn expect_error(msg: Result<DaemonMsg, String>, want: ErrorCode) {
    match msg {
        Ok(DaemonMsg::Error { code, message }) => assert_eq!(code, want, "{message}"),
        other => panic!("expected error {want:?}, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------

#[test]
fn admin_sock_rejects_approver_hello() {
    let root = TestRoot::new();
    init_fast(&root);
    let _daemon = start_daemon(&root);
    let mut c = Conn::connect(&root.paths().admin_sock()).unwrap();
    c.send(&hello_msg(Role::Approver)).unwrap();
    expect_error(c.recv(), ErrorCode::ProtocolViolation);
    c.expect_closed();
}

#[test]
fn approval_timeout_default_is_180() {
    let mut s = setup_with(&[mac_approver()], None);
    let mut a = raw_exec(&s.root.named_sock(), &["dump"], "/workspace");
    let (_, timeout_secs) = expect_pending(&mut a);
    assert_eq!(timeout_secs, 180);
    let items = wait_pending(&mut s.admin, 1);
    assert_eq!(items[0].deadline_unix - items[0].created_unix, 180);
}

/// The `protocol_violation` audit entries written for `approver.sock`.
fn approver_violations(root: &TestRoot) -> Vec<serde_json::Value> {
    audit_lines(root)
        .into_iter()
        .filter(|l| l["event"] == "protocol_violation" && l["socket"] == "approver")
        .collect()
}

/// Waits until `n` approver `protocol_violation` entries exist; returns them.
#[track_caller]
fn wait_violations(root: &TestRoot, n: usize) -> Vec<serde_json::Value> {
    let mut found = Vec::new();
    assert!(
        wait_until(Duration::from_secs(10), || {
            found = approver_violations(root);
            found.len() >= n
        }),
        "expected {n} approver protocol_violation entries: {:?}",
        audit_lines(root)
    );
    found
}

fn admin_status(root: &TestRoot) -> pentimento_agent_vault::ipc::proto::StatusInfo {
    let mut c = Conn::hello(&root.paths().admin_sock(), Role::Admin).unwrap();
    c.send(&ClientMsg::Status).unwrap();
    match c.recv().unwrap() {
        DaemonMsg::StatusReply(s) => s,
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn approver_sock_rejects_admin_hello() {
    let s = setup_with(&[mac_approver()], None);
    for role in [Role::Admin, Role::Agent] {
        let mut c = Conn::connect(&s.root.approver_sock()).unwrap();
        c.send(&hello_msg(role)).unwrap();
        expect_error(c.recv(), ErrorCode::ProtocolViolation);
        c.expect_closed();
    }
    // A first message other than `hello` is rejected too.
    let mut c = Conn::connect(&s.root.approver_sock()).unwrap();
    c.send(&ClientMsg::Status).unwrap();
    expect_error(c.recv(), ErrorCode::ProtocolViolation);
    c.expect_closed();
    // Wrong protocol version.
    let mut c = Conn::connect(&s.root.approver_sock()).unwrap();
    c.send(&ClientMsg::Hello {
        proto: 2,
        role: Role::Approver,
        client: "approver-test".into(),
    })
    .unwrap();
    expect_error(c.recv(), ErrorCode::ProtocolViolation);
    c.expect_closed();
    wait_violations(&s.root, 4);
}

#[test]
fn pre_auth_status_reports_zero_pending() {
    let mut s = setup_with(&[mac_approver()], None);
    let mut a = raw_exec(&s.root.named_sock(), &["dump"], "/workspace");
    expect_pending(&mut a);
    wait_pending(&mut s.admin, 1);
    assert_eq!(admin_status(&s.root).pending_approvals, 1);

    let mut c = approver_conn(&s.root);
    for _ in 0..2 {
        c.send(&ClientMsg::Status).unwrap();
        match c.recv().unwrap() {
            DaemonMsg::StatusReply(st) => {
                assert!(!st.locked);
                assert_eq!(st.pending_approvals, 0);
                assert_eq!(st.daemon_pid, admin_status(&s.root).daemon_pid);
                assert!(st.signer_fingerprint.is_some());
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}

#[test]
fn pre_auth_list_subscribe_resolve_get_auth_failed() {
    let s = setup_with(&[mac_approver()], None);
    let requests = [
        ClientMsg::ApprovalsList,
        ClientMsg::Subscribe,
        ClientMsg::ApproverResolve {
            id: "K7Q2M9XD".into(),
            approve: true,
            view_digest: "00".repeat(32),
            signature: "AAAA".into(),
        },
    ];
    for (i, req) in requests.iter().enumerate() {
        let mut c = approver_conn(&s.root);
        c.send(req).unwrap();
        expect_error(c.recv(), ErrorCode::AuthFailed);
        c.expect_closed();
        let entries = wait_violations(&s.root, i + 1);
        assert_eq!(entries[i]["code"], "auth_failed", "{entries:?}");
    }
    // No approver_auth / approver_resolve entry exists before a session.
    assert!(!audit_lines(&s.root)
        .iter()
        .any(|l| l["event"] == "approver_auth" || l["event"] == "approver_resolve"));
}

#[test]
fn forbidden_client_msgs_are_protocol_violation() {
    let s = setup_with(&[mac_approver()], None);
    let forbidden = [
        ClientMsg::SecretGet { name: "tok".into() },
        ClientMsg::SecretList,
        ClientMsg::PolicySign {
            scope: "global".into(),
        },
        ClientMsg::Lock,
        ClientMsg::Stop,
        ClientMsg::Approve {
            id: "K7Q2M9XD".into(),
        },
        ClientMsg::InboxList,
        ClientMsg::AuditTail { n: 10 },
    ];
    for (i, msg) in forbidden.iter().enumerate() {
        let mut c = approver_conn(&s.root);
        c.send(msg).unwrap();
        expect_error(c.recv(), ErrorCode::ProtocolViolation);
        c.expect_closed();
        let entries = wait_violations(&s.root, i + 1);
        assert_eq!(entries.len(), i + 1, "{msg:?}: {entries:?}");
    }
    // Neither `lock` nor `stop` took effect.
    let st = admin_status(&s.root);
    assert!(!st.locked);
}

#[test]
fn secret_in_frame_is_protocol_violation() {
    let s = setup_with(&[mac_approver()], None);
    let mut c = approver_conn(&s.root);
    write_frame(&mut c.stream, FrameType::SecretIn, TOK.as_bytes()).unwrap();
    expect_error(c.recv(), ErrorCode::ProtocolViolation);
    c.expect_closed();
    let entries = wait_violations(&s.root, 1);
    assert_eq!(entries[0]["code"], "protocol_violation");
    // The frame body never reaches the audit log.
    let text = std::fs::read_to_string(s.root.paths().audit_log()).unwrap();
    assert!(!text.contains(TOK));
}

#[test]
fn verify_daemon_peer_without_exe_trusts_running_daemon() {
    let s = setup_with(&[mac_approver()], None);
    let path = s.root.approver_sock();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let stream = UnixStream::connect(&path).unwrap();
    let trust =
        pentimento_agent_vault::shim::verify_daemon_peer(&stream, &s.root.paths(), None).unwrap();
    assert_eq!(trust, pentimento_agent_vault::shim::PeerTrust::Trusted);
}
