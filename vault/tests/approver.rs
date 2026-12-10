//! Remote approvers end to end: `approver.sock` plumbing, the hello /
//! pre-auth state machine, authentication, session re-validation, scoped
//! list / subscribe / status, `approver_resolve`, and the admin socket's
//! refusal of the approver role.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use pentimento_agent_vault::approver::wire::{
    approval_view_digest, auth_message, decision_message, encode_signature_b64,
    APPROVAL_DECISION_CTX, APPROVER_AUTH_CTX,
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
use pentimento_agent_vault::policy::sign::{read_top_level_version, sign_policy, PolicyScope};
use pentimento_agent_vault::vault::format::{
    client_mac, derive_keys, derive_root, open_vault, parse_header, read_vault_file, KdfId,
};
use pentimento_agent_vault::vault::store::VaultBody;
use pentimento_agent_vault::{hex_decode, hex_lower, ErrorCode};
use pentimento_core::{
    decode_signing_public_key_armored, decode_signing_seed_armored,
    encode_signing_public_key_armored, format_fingerprint, SigningAlgorithm, SigningSecretKey,
};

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

/// `policy_sign` + `policy_sign_confirm` + write + `policy_commit` of `text`
/// for `scope` over the authenticated admin connection `c`.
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

/// Every exec of `fake` (and of `other`, a second copy next to it) needs
/// approval (`approve_all`); `FAKE_TOKEN` is the vault secret `tok`. The `box` socket pins the project. `timeout = None`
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
    let other = exec.with_file_name("other");
    let mut text = format!(
        "schema = 1\nversion = {version}\n\n[settings]\nexec_timeout_secs = 60\n\
         {timeout}max_pending_approvals = 3\nmax_pending_per_socket = 2\nnotify = \"off\"\n\n\
         [tools.fake]\nexec = \"{}\"\nsha256 = \"{}\"\napprove_all = true\n\n\
         [tools.fake.env]\nFAKE_TOKEN = \"secret:tok\"\n\n\
         [tools.fake.args]\nallow_prefixes = [[\"dump\"], [\"exit\"]]\n\n\
         [tools.other]\nexec = \"{}\"\nsha256 = \"{}\"\napprove_all = true\n\n\
         [tools.other.args]\nallow_prefixes = [[\"dump\"], [\"exit\"]]\n\n\
         [[agent_sockets]]\nname = \"{SOCK}\"\nworkspace = \"{}\"\n\
         container_root = \"/workspace\"\ntools = [\"fake\", \"other\"]\n",
        exec.display(),
        sha256_hex(exec),
        other.display(),
        sha256_hex(&other),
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
    exec: PathBuf,
    project: PathBuf,
}

fn setup_with(approvers: &[ApproverSpec], timeout: Option<u64>) -> Setup {
    let root = TestRoot::new();
    init_fast(&root);
    let project = root.project();
    let exec = tool_copy(&root, "fake");
    tool_copy(&root, "other");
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
        exec,
        project,
    }
}

impl Setup {
    /// Commits a new global policy `version` with `approvers` over the
    /// admin connection.
    fn resign(&mut self, version: u64, approvers: &[ApproverSpec]) {
        let text = policy_text_with(&self.exec, &self.project, version, approvers, None);
        commit_policy(&self.root, &mut self.admin, &PolicyScope::Global, &text);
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
    raw_exec_tool(sock, "fake", argv, cwd)
}

/// A raw agent `exec` of `tool` on `sock`.
fn raw_exec_tool(sock: &Path, tool: &str, argv: &[&str], cwd: &str) -> Conn {
    let mut a = Conn::hello(sock, Role::Agent).unwrap();
    a.send(&ClientMsg::Exec(ExecRequest {
        mode: ExecMode::BrokeredExec,
        tool: tool.into(),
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

// ---------------------------------------------------------------------------
// Authentication (T1.16).
// ---------------------------------------------------------------------------

/// The session nonces of an authenticated approver connection.
struct AuthNonces {
    nonce_s: [u8; 32],
    nonce_c: [u8; 32],
}

/// The second approver of multi-approver tests.
fn phone_approver() -> ApproverSpec {
    ApproverSpec {
        name: "phone",
        key: approver_key(0xB2),
        notify_only: false,
        tools: vec![],
    }
}

/// `"<name>/<fingerprint>"` of an approver key.
fn approver_label(name: &str, key: &SigningSecretKey) -> String {
    format!(
        "{name}/{}",
        format_fingerprint(&key.public_key().fingerprint())
    )
}

/// `approver_auth_init{name}`; returns the challenge nonce.
#[track_caller]
fn auth_init(c: &mut Conn, name: &str) -> [u8; 32] {
    c.send(&ClientMsg::ApproverAuthInit { name: name.into() })
        .unwrap();
    match c.recv().unwrap() {
        DaemonMsg::ApproverChallenge { nonce_s } => hex_decode::<32>(&nonce_s).unwrap(),
        other => panic!("expected approver_challenge, got {other:?}"),
    }
}

/// Answers the challenge `nonce_s` as `name` with `key`; returns the reply.
fn auth_respond(
    c: &mut Conn,
    name: &str,
    key: &SigningSecretKey,
    nonce_s: &[u8; 32],
    nonce_c: &[u8; 32],
) -> Result<DaemonMsg, String> {
    let sig = key
        .sign(
            &auth_message(name, nonce_s, nonce_c),
            APPROVER_AUTH_CTX.as_bytes(),
            &mut getrandom::SysRng,
        )
        .unwrap();
    c.send(&ClientMsg::ApproverAuthResponse {
        nonce_c: hex_lower(nonce_c),
        signature: encode_signature_b64(&sig),
    })
    .unwrap();
    c.recv()
}

/// Authenticates `c` as `name` with `key`; panics unless `approver_auth_ok`.
#[track_caller]
fn authenticate(c: &mut Conn, name: &str, key: &SigningSecretKey) -> AuthNonces {
    let nonce_s = auth_init(c, name);
    let nonce_c: [u8; 32] = rand_nonce();
    match auth_respond(c, name, key, &nonce_s, &nonce_c).unwrap() {
        DaemonMsg::ApproverAuthOk { name: got, .. } => assert_eq!(got, name),
        other => panic!("expected approver_auth_ok, got {other:?}"),
    }
    AuthNonces { nonce_s, nonce_c }
}

fn rand_nonce() -> [u8; 32] {
    let mut n = [0u8; 32];
    getrandom::fill(&mut n).unwrap();
    n
}

/// A fresh approver connection authenticated as `spec`.
fn approver_session(root: &TestRoot, spec: &ApproverSpec) -> (Conn, AuthNonces) {
    let mut c = approver_conn(root);
    let n = authenticate(&mut c, spec.name, &spec.key);
    (c, n)
}

/// The `approver_auth` audit entries.
fn approver_auth_entries(root: &TestRoot) -> Vec<serde_json::Value> {
    audit_lines(root)
        .into_iter()
        .filter(|l| l["event"] == "approver_auth")
        .collect()
}

/// One failed authentication attempt as `name` with `key` (a wrong key or
/// an unknown name): challenge, then `auth_failed` and close.
#[track_caller]
fn failed_auth(root: &TestRoot, name: &str, key: &SigningSecretKey) {
    let mut c = approver_conn(root);
    let nonce_s = auth_init(&mut c, name);
    expect_error(
        auth_respond(&mut c, name, key, &nonce_s, &rand_nonce()),
        ErrorCode::AuthFailed,
    );
    c.expect_closed();
}

#[test]
fn auth_while_locked_returns_vault_locked_and_stays_open() {
    let s = setup_with(&[mac_approver()], None);
    lock(&s.root);
    let mut c = approver_conn(&s.root);
    c.send(&ClientMsg::ApproverAuthInit { name: "mac".into() })
        .unwrap();
    expect_error(c.recv(), ErrorCode::VaultLocked);
    c.send(&ClientMsg::Status).unwrap();
    match c.recv().unwrap() {
        DaemonMsg::StatusReply(st) => assert!(st.locked),
        other => panic!("unexpected {other:?}"),
    }
    // Still in `[HELLO]`: once unlocked, the same connection authenticates.
    let _admin = unlock(&s.root);
    let spec = mac_approver();
    authenticate(&mut c, spec.name, &spec.key);
}

#[test]
fn auth_succeeds_immediately_after_unlock() {
    let s = setup_with(&[mac_approver()], None);
    // Block the shared unknown-name bucket.
    for _ in 0..5 {
        failed_auth(&s.root, "ghost", &approver_key(0xC3));
    }
    let mut c = approver_conn(&s.root);
    c.send(&ClientMsg::ApproverAuthInit {
        name: "ghost".into(),
    })
    .unwrap();
    assert!(matches!(c.recv().unwrap(), DaemonMsg::RateLimited { .. }));
    c.expect_closed();

    // Unlock with the policy missing: no global policy is accepted.
    lock(&s.root);
    let (policy_path, _) = PolicyScope::Global.files(&s.root.paths());
    let bytes = std::fs::read(&policy_path).unwrap();
    std::fs::remove_file(&policy_path).unwrap();
    let _admin = unlock(&s.root);
    assert!(audit_lines(&s.root)
        .iter()
        .any(|l| l["event"] == "policy_reject"));
    // Restore it (the same committed pair): the next auth verifies it and
    // uses the `mac` bucket.
    fs_io::write_atomic(&policy_path, &bytes, 0o600, true).unwrap();

    let spec = mac_approver();
    let mut c = approver_conn(&s.root);
    let nonce_s = auth_init(&mut c, "mac");
    match auth_respond(&mut c, "mac", &spec.key, &nonce_s, &rand_nonce()).unwrap() {
        DaemonMsg::ApproverAuthOk {
            name,
            fingerprint,
            notify_only,
            tools,
        } => {
            assert_eq!(name, "mac");
            assert_eq!(
                fingerprint,
                format_fingerprint(&spec.key.public_key().fingerprint())
            );
            assert!(!notify_only);
            assert_eq!(tools, vec!["fake".to_owned()]);
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn unknown_name_and_wrong_key_get_challenge_then_auth_failed() {
    let s = setup_with(&[mac_approver()], None);
    failed_auth(&s.root, "ghost", &mac_approver().key);
    failed_auth(&s.root, "mac", &approver_key(0xC3));
    // A garbage signature and bad nonce hex fail the same way.
    let mut c = approver_conn(&s.root);
    auth_init(&mut c, "mac");
    c.send(&ClientMsg::ApproverAuthResponse {
        nonce_c: "zz".into(),
        signature: "AAAA".into(),
    })
    .unwrap();
    expect_error(c.recv(), ErrorCode::AuthFailed);
    c.expect_closed();

    let denied: Vec<_> = approver_auth_entries(&s.root)
        .into_iter()
        .filter(|l| l["decision"] == "denied")
        .collect();
    assert_eq!(denied.len(), 3, "{denied:?}");
    assert_eq!(denied[0]["approver"], "ghost");
    assert_eq!(denied[1]["approver"], "mac");
    for d in &denied {
        assert_eq!(d["code"], "auth_failed");
        assert_eq!(d["socket"], "approver");
    }
    // `auth_response` without a challenge is `invalid_request`.
    let mut c = approver_conn(&s.root);
    c.send(&ClientMsg::ApproverAuthResponse {
        nonce_c: "00".repeat(32),
        signature: "AAAA".into(),
    })
    .unwrap();
    expect_error(c.recv(), ErrorCode::InvalidRequest);
    c.expect_closed();
}

#[test]
fn challenged_conn_rejects_other_msgs() {
    let s = setup_with(&[mac_approver()], None);
    for msg in [
        ClientMsg::Status,
        ClientMsg::ApprovalsList,
        ClientMsg::ApproverAuthInit { name: "mac".into() },
    ] {
        let mut c = approver_conn(&s.root);
        auth_init(&mut c, "mac");
        c.send(&msg).unwrap();
        expect_error(c.recv(), ErrorCode::ProtocolViolation);
        c.expect_closed();
    }
}

#[test]
fn five_failures_rate_limit_name_but_not_admin() {
    let s = setup_with(&[mac_approver(), phone_approver()], None);
    let wrong = approver_key(0xC3);
    for _ in 0..5 {
        failed_auth(&s.root, "mac", &wrong);
    }
    let mut c = approver_conn(&s.root);
    c.send(&ClientMsg::ApproverAuthInit { name: "mac".into() })
        .unwrap();
    match c.recv().unwrap() {
        DaemonMsg::RateLimited { retry_after_secs } => {
            assert!((1..=30).contains(&retry_after_secs))
        }
        other => panic!("expected rate_limited, got {other:?}"),
    }
    c.expect_closed();
    // The right key is blocked too while the window lasts.
    let mut c = approver_conn(&s.root);
    c.send(&ClientMsg::ApproverAuthInit { name: "mac".into() })
        .unwrap();
    assert!(matches!(c.recv().unwrap(), DaemonMsg::RateLimited { .. }));
    // The admin socket and other approver names are unaffected.
    let _admin = auth(&s.root);
    approver_session(&s.root, &phone_approver());
    // The block is audited once per window.
    let limited: Vec<_> = approver_auth_entries(&s.root)
        .into_iter()
        .filter(|l| l["code"] == "rate_limited")
        .collect();
    assert_eq!(limited.len(), 1, "{limited:?}");
    assert_eq!(limited[0]["approver"], "mac");
}

#[test]
fn invalid_name_is_invalid_request_and_audited_as_invalid() {
    let s = setup_with(&[mac_approver()], None);
    let mut c = approver_conn(&s.root);
    c.send(&ClientMsg::ApproverAuthInit {
        name: "Bad Name!".into(),
    })
    .unwrap();
    expect_error(c.recv(), ErrorCode::InvalidRequest);
    c.expect_closed();
    let v = wait_violations(&s.root, 1);
    assert_eq!(v[0]["approver"], "<invalid>");
    assert_eq!(v[0]["code"], "invalid_request");
    let text = std::fs::read_to_string(s.root.paths().audit_log()).unwrap();
    assert!(!text.contains("Bad Name!"));
    assert!(approver_auth_entries(&s.root).is_empty());
}

#[test]
fn second_auth_init_after_auth_is_invalid_request() {
    let s = setup_with(&[mac_approver()], None);
    let (mut c, _) = approver_session(&s.root, &mac_approver());
    c.send(&ClientMsg::ApproverAuthInit { name: "mac".into() })
        .unwrap();
    match c.recv() {
        Ok(DaemonMsg::Error { code, message }) => {
            assert_eq!(code, ErrorCode::InvalidRequest);
            assert!(message.contains("already authenticated"), "{message}");
        }
        other => panic!("unexpected {other:?}"),
    }
    c.expect_closed();
}

#[test]
fn forbidden_client_msgs_after_auth_are_protocol_violation() {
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
        ClientMsg::Deny {
            id: "K7Q2M9XD".into(),
        },
        ClientMsg::InboxList,
        ClientMsg::AuditTail { n: 10 },
        ClientMsg::AuthInit,
        ClientMsg::ApproverAuthResponse {
            nonce_c: "00".repeat(32),
            signature: "AAAA".into(),
        },
    ];
    for (i, msg) in forbidden.iter().enumerate() {
        let (mut c, _) = approver_session(&s.root, &mac_approver());
        c.send(msg).unwrap();
        expect_error(c.recv(), ErrorCode::ProtocolViolation);
        c.expect_closed();
        let entries = wait_violations(&s.root, i + 1);
        assert_eq!(entries.len(), i + 1, "{msg:?}: {entries:?}");
    }
    assert!(!admin_status(&s.root).locked);
}

#[test]
fn auth_audit_lines_are_maced() {
    let s = setup_with(&[mac_approver()], None);
    let spec = mac_approver();
    approver_session(&s.root, &spec);
    let entries = approver_auth_entries(&s.root);
    assert_eq!(entries.len(), 1, "{entries:?}");
    let e = &entries[0];
    assert_eq!(e["decision"], "allowed");
    assert_eq!(e["socket"], "approver");
    assert_eq!(e["approver"], approver_label("mac", &spec.key));
    assert!(e["mac"].is_string(), "{e}");
    assert!(e["peer"]["uid"].is_number(), "{e}");
}

// ---------------------------------------------------------------------------
// Session re-validation, status, list and subscribe (T1.17).
// ---------------------------------------------------------------------------

/// `subscribe` on an authenticated approver connection; returns the
/// initial snapshot.
#[track_caller]
fn approver_subscribe(c: &mut Conn) -> Vec<ApprovalView> {
    c.send(&ClientMsg::Subscribe).unwrap();
    match c.recv().unwrap() {
        DaemonMsg::ApprovalsReply { items } => items,
        other => panic!("unexpected {other:?}"),
    }
}

#[track_caller]
fn approver_status(c: &mut Conn) -> pentimento_agent_vault::ipc::proto::StatusInfo {
    c.send(&ClientMsg::Status).unwrap();
    match c.recv().unwrap() {
        DaemonMsg::StatusReply(st) => st,
        other => panic!("unexpected {other:?}"),
    }
}

/// Starts a pending approval of `tool`; returns the agent connection and
/// the approval id once the admin list shows `n` pending.
#[track_caller]
fn pend(s: &mut Setup, tool: &str, n: usize) -> (Conn, String) {
    let mut a = raw_exec_tool(&s.root.named_sock(), tool, &["dump"], "/workspace");
    let (id, _) = expect_pending(&mut a);
    wait_pending(&mut s.admin, n);
    (a, id)
}

fn notify_approver() -> ApproverSpec {
    ApproverSpec {
        name: "watcher",
        key: approver_key(0xD4),
        notify_only: true,
        tools: vec![],
    }
}

#[test]
fn list_and_subscribe_scoped_to_tools() {
    let mut s = setup_with(&[mac_approver()], None);
    let (_o, other_id) = pend(&mut s, "other", 1);
    let (_f, fake_id) = pend(&mut s, "fake", 2);
    let (mut c, _) = approver_session(&s.root, &mac_approver());
    let items = list(&mut c);
    assert_eq!(items.len(), 1, "{items:?}");
    assert_eq!(items[0].id, fake_id);
    assert_eq!(items[0].tool, "fake");

    let (mut sub, _) = approver_session(&s.root, &mac_approver());
    let snap = approver_subscribe(&mut sub);
    assert_eq!(
        snap.iter().map(|v| v.id.as_str()).collect::<Vec<_>>(),
        vec![fake_id.as_str()]
    );
    // A new `other` approval, then a `fake` one: only the latter streams.
    let mut admin = auth(&s.root);
    resolve_admin(&mut admin, &other_id);
    let (_o2, _) = pend(&mut s, "other", 2);
    resolve_admin(&mut admin, &fake_id);
    match sub.recv().unwrap() {
        DaemonMsg::ApprovalResolved {
            id,
            tool,
            resolved_by,
            ..
        } => {
            assert_eq!(id, fake_id);
            assert_eq!(tool.as_deref(), Some("fake"));
            assert_eq!(resolved_by.as_deref(), Some("admin"));
        }
        other => panic!("unexpected {other:?}"),
    }
    let (_f2, fake2) = pend(&mut s, "fake", 2);
    loop {
        match sub.recv().unwrap() {
            DaemonMsg::ApprovalRequested { approval } => {
                assert_eq!(approval.id, fake2);
                break;
            }
            DaemonMsg::ExecStarted { tool, .. } => assert_eq!(tool, "fake"),
            DaemonMsg::ExecFinished { tool, .. } => assert_eq!(tool.as_deref(), Some("fake")),
            other => panic!("unexpected {other:?}"),
        }
    }
}

/// Denies `id` over an authenticated admin connection.
#[track_caller]
fn resolve_admin(c: &mut Conn, id: &str) {
    c.send(&ClientMsg::Deny { id: id.into() }).unwrap();
    match c.recv().unwrap() {
        DaemonMsg::Ok => {}
        other => panic!("deny failed: {other:?}"),
    }
}

#[test]
fn notify_only_can_list_and_subscribe() {
    let mut s = setup_with(&[mac_approver(), notify_approver()], None);
    let (_a, id) = pend(&mut s, "fake", 1);
    let mut c = approver_conn(&s.root);
    let nonce_s = auth_init(&mut c, "watcher");
    match auth_respond(
        &mut c,
        "watcher",
        &notify_approver().key,
        &nonce_s,
        &rand_nonce(),
    )
    .unwrap()
    {
        DaemonMsg::ApproverAuthOk {
            notify_only, tools, ..
        } => {
            assert!(notify_only);
            assert!(tools.is_empty());
        }
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(list(&mut c).len(), 1);
    let snap = approver_subscribe(&mut c);
    assert_eq!(snap[0].id, id);
    let (_b, id2) = pend(&mut s, "other", 2);
    match c.recv().unwrap() {
        DaemonMsg::ApprovalRequested { approval } => assert_eq!(approval.id, id2),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn post_auth_status_counts_scoped_pending() {
    let mut s = setup_with(&[mac_approver(), phone_approver()], None);
    let (_a, _) = pend(&mut s, "fake", 1);
    let (_b, _) = pend(&mut s, "other", 2);
    let (mut mac, _) = approver_session(&s.root, &mac_approver());
    let (mut phone, _) = approver_session(&s.root, &phone_approver());
    let st = approver_status(&mut mac);
    assert!(!st.locked);
    assert_eq!(st.pending_approvals, 1);
    assert_eq!(approver_status(&mut phone).pending_approvals, 2);
    // `status` inline while streaming too.
    approver_subscribe(&mut mac);
    assert_eq!(approver_status(&mut mac).pending_approvals, 1);
}

#[test]
fn locked_status_after_auth_replies_then_closes() {
    let s = setup_with(&[mac_approver()], None);
    let (mut c, _) = approver_session(&s.root, &mac_approver());
    lock(&s.root);
    let st = approver_status(&mut c);
    assert!(st.locked);
    assert_eq!(st.pending_approvals, 0);
    c.expect_closed();
}

#[test]
fn lock_ends_stream_with_vault_locked_then_eof() {
    let mut s = setup_with(&[mac_approver()], None);
    let (_a, id) = pend(&mut s, "fake", 1);
    let (mut c, _) = approver_session(&s.root, &mac_approver());
    assert_eq!(approver_subscribe(&mut c).len(), 1);
    lock(&s.root);
    match c.recv().unwrap() {
        DaemonMsg::ApprovalResolved {
            id: got, outcome, ..
        } => {
            assert_eq!(got, id);
            assert_eq!(
                serde_json::to_value(outcome).unwrap(),
                serde_json::json!("cancelled")
            );
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(matches!(c.recv().unwrap(), DaemonMsg::VaultLocked));
    c.expect_closed();
}

#[test]
fn idle_sessions_rejected_after_lock_unlock() {
    let s = setup_with(&[mac_approver()], None);
    let spec = mac_approver();
    let (mut authed, _) = approver_session(&s.root, &spec);
    let mut challenged = approver_conn(&s.root);
    let nonce_s = auth_init(&mut challenged, "mac");
    lock(&s.root);
    let _admin = unlock(&s.root);
    // Same policy digest, new unlock epoch.
    authed.send(&ClientMsg::ApprovalsList).unwrap();
    authed.expect_closed();
    let mut authed2 = {
        let (mut c, _) = approver_session(&s.root, &spec);
        lock(&s.root);
        let _admin = unlock(&s.root);
        c.send(&ClientMsg::Status).unwrap();
        c
    };
    authed2.expect_closed();
    expect_error(
        auth_respond(&mut challenged, "mac", &spec.key, &nonce_s, &rand_nonce()),
        ErrorCode::VaultLocked,
    );
    challenged.expect_closed();
    // A fresh connection authenticates.
    approver_session(&s.root, &spec);
}

#[test]
fn policy_resign_cancels_before_eof_and_admin_watch_survives() {
    let mut s = setup_with(&[mac_approver()], None);
    let (_a, id) = pend(&mut s, "fake", 1);
    let (mut c, _) = approver_session(&s.root, &mac_approver());
    assert_eq!(approver_subscribe(&mut c).len(), 1);
    let (mut watch, snap) = subscribe(&s.root);
    assert_eq!(snap.len(), 1);
    s.resign(3, &[mac_approver()]);
    match c.recv().unwrap() {
        DaemonMsg::ApprovalResolved {
            id: got, outcome, ..
        } => {
            assert_eq!(got, id);
            assert_eq!(
                serde_json::to_value(outcome).unwrap(),
                serde_json::json!("cancelled")
            );
        }
        other => panic!("unexpected {other:?}"),
    }
    c.expect_closed();
    // The admin watch saw the cancellation and keeps streaming.
    assert!(matches!(
        watch.recv().unwrap(),
        DaemonMsg::ApprovalResolved { .. }
    ));
    let (_b, id2) = pend(&mut s, "fake", 1);
    match watch.recv().unwrap() {
        DaemonMsg::ApprovalRequested { approval } => assert_eq!(approval.id, id2),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn resign_keeping_approver_allows_reauth_removing_fails() {
    let mut s = setup_with(&[mac_approver(), phone_approver()], None);
    let (mut idle, _) = approver_session(&s.root, &mac_approver());
    s.resign(3, &[mac_approver(), phone_approver()]);
    // The idle session is revoked lazily: EOF without a reply.
    idle.send(&ClientMsg::ApprovalsList).unwrap();
    idle.expect_closed();
    let (mut kept, _) = approver_session(&s.root, &mac_approver());
    assert!(list(&mut kept).is_empty());
    // Removing `mac` revokes it for good.
    s.resign(4, &[phone_approver()]);
    kept.send(&ClientMsg::Status).unwrap();
    kept.expect_closed();
    failed_auth(&s.root, "mac", &mac_approver().key);
    approver_session(&s.root, &phone_approver());
}

// ---------------------------------------------------------------------------
// `approver_resolve` (T1.18).
// ---------------------------------------------------------------------------

/// A signed `approver_resolve` of `view` for the session `n`.
fn resolve_req(
    n: &AuthNonces,
    key: &SigningSecretKey,
    view: &ApprovalView,
    approve: bool,
) -> ClientMsg {
    let digest = approval_view_digest(view);
    let sig = key
        .sign(
            &decision_message(&view.id, approve, &n.nonce_s, &n.nonce_c, &digest),
            APPROVAL_DECISION_CTX.as_bytes(),
            &mut getrandom::SysRng,
        )
        .unwrap();
    ClientMsg::ApproverResolve {
        id: view.id.clone(),
        approve,
        view_digest: hex_lower(&digest),
        signature: encode_signature_b64(&sig),
    }
}

/// Runs an approved raw exec to completion; returns its exit code.
fn finish_exec(mut a: Conn) -> Option<i32> {
    loop {
        let frame = a
            .reader
            .read_frame(IdlePolicy::Deadline)
            .unwrap()
            .expect("eof before exited");
        if frame.ty != FrameType::Control {
            continue;
        }
        match parse_control::<DaemonMsg>(&frame).unwrap() {
            DaemonMsg::Started => {
                write_frame(&mut a.stream, FrameType::StdinEof, &[]).unwrap();
            }
            DaemonMsg::Exited { code, .. } => return code,
            other => panic!("unexpected {other:?}"),
        }
    }
}

/// The `approver_resolve` audit entries.
fn resolve_entries(root: &TestRoot) -> Vec<serde_json::Value> {
    audit_lines(root)
        .into_iter()
        .filter(|l| l["event"] == "approver_resolve")
        .collect()
}

/// Asserts the next `approver_auth_init` as `name` is rate limited.
#[track_caller]
fn expect_auth_rate_limited(root: &TestRoot, name: &str) {
    let mut c = approver_conn(root);
    c.send(&ClientMsg::ApproverAuthInit { name: name.into() })
        .unwrap();
    match c.recv().unwrap() {
        DaemonMsg::RateLimited { .. } => {}
        other => panic!("expected rate_limited, got {other:?}"),
    }
}

#[track_caller]
fn expect_error_msg(msg: Result<DaemonMsg, String>, want: ErrorCode, needle: &str) {
    match msg {
        Ok(DaemonMsg::Error { code, message }) => {
            assert_eq!(code, want, "{message}");
            assert!(message.contains(needle), "{message}");
        }
        other => panic!("expected error {want:?}, got {other:?}"),
    }
}

#[test]
fn approver_resolve_approves_and_attributes() {
    let mut s = setup_with(&[mac_approver()], None);
    let (a, id) = pend(&mut s, "fake", 1);
    let (mut watch, _) = subscribe(&s.root);
    let spec = mac_approver();
    let (mut c, n) = approver_session(&s.root, &spec);
    let view = list(&mut c).remove(0);
    assert_eq!(view.id, id);
    c.send(&resolve_req(&n, &spec.key, &view, true)).unwrap();
    assert!(matches!(c.recv().unwrap(), DaemonMsg::Ok));
    assert_eq!(finish_exec(a), Some(0));
    match watch.recv().unwrap() {
        DaemonMsg::ApprovalResolved {
            id: got,
            outcome,
            resolved_by,
            ..
        } => {
            assert_eq!(got, id);
            assert_eq!(
                serde_json::to_value(outcome).unwrap(),
                serde_json::json!("approved")
            );
            assert_eq!(resolved_by.as_deref(), Some("approver:mac"));
        }
        other => panic!("unexpected {other:?}"),
    }
    let mut entry = None;
    assert!(wait_until(Duration::from_secs(10), || {
        entry = audit_lines(&s.root)
            .into_iter()
            .find(|l| l["event"] == "approval" && l["decision"] == "approved");
        entry.is_some()
    }));
    assert_eq!(entry.unwrap()["approver"], approver_label("mac", &spec.key));
    // The connection stays usable.
    assert!(list(&mut c).is_empty());
    assert!(resolve_entries(&s.root).is_empty());
}

#[test]
fn wrong_view_digest_is_invalid_request_and_stays_pending() {
    let mut s = setup_with(&[mac_approver()], None);
    let (_a, _) = pend(&mut s, "fake", 1);
    let spec = mac_approver();
    for i in 0..5 {
        let (mut c, n) = approver_session(&s.root, &spec);
        let mut view = list(&mut c).remove(0);
        view.argv.push("--tampered".into());
        c.send(&resolve_req(&n, &spec.key, &view, true)).unwrap();
        expect_error_msg(
            c.recv(),
            ErrorCode::InvalidRequest,
            "approval details do not match",
        );
        c.expect_closed();
        let entries = resolve_entries(&s.root);
        assert_eq!(entries.len(), i + 1, "{entries:?}");
        let e = &entries[i];
        assert_eq!(e["decision"], "denied");
        assert_eq!(e["code"], "invalid_request");
        assert_eq!(e["tool"], "fake");
        assert_eq!(e["socket"], "approver");
        assert_eq!(e["approver"], approver_label("mac", &spec.key));
        assert!(e["mac"].is_string());
    }
    // Five failures block the bucket (a successful auth never resets it).
    expect_auth_rate_limited(&s.root, "mac");
    assert_eq!(admin_status(&s.root).pending_approvals, 1);
}

#[test]
fn malformed_or_foreign_session_signature_is_auth_failed() {
    let mut s = setup_with(&[mac_approver()], None);
    let (_a, _) = pend(&mut s, "fake", 1);
    let spec = mac_approver();
    let (mut other, other_nonces) = approver_session(&s.root, &spec);
    let view = list(&mut other).remove(0);
    /// Field `0` (id), `1` (view digest) or `2` (signature) replaced.
    fn with_field(msg: ClientMsg, field: usize, value: String) -> ClientMsg {
        let ClientMsg::ApproverResolve {
            mut id,
            approve,
            mut view_digest,
            mut signature,
        } = msg
        else {
            unreachable!()
        };
        *[&mut id, &mut view_digest, &mut signature][field] = value;
        ClientMsg::ApproverResolve {
            id,
            approve,
            view_digest,
            signature,
        }
    }
    // `None`: signed with another session's nonces.
    let cases: [Option<(usize, String)>; 5] = [
        Some((2, "!".repeat(6172))), // bad Base64 signature
        Some((1, "zz".into())),      // bad digest hex
        Some((0, "bad".into())),     // malformed approval id
        None,
        None,
    ];
    for (i, case) in cases.into_iter().enumerate() {
        let (mut c, n) = approver_session(&s.root, &spec);
        let msg = match case {
            Some((field, value)) => {
                with_field(resolve_req(&n, &spec.key, &view, true), field, value)
            }
            None => resolve_req(&other_nonces, &spec.key, &view, true),
        };
        c.send(&msg).unwrap();
        expect_error(c.recv(), ErrorCode::AuthFailed);
        c.expect_closed();
        let entries = resolve_entries(&s.root);
        assert_eq!(entries.len(), i + 1, "{entries:?}");
        assert_eq!(entries[i]["code"], "auth_failed");
        assert_eq!(entries[i]["approver"], approver_label("mac", &spec.key));
    }
    expect_auth_rate_limited(&s.root, "mac");
    assert_eq!(admin_status(&s.root).pending_approvals, 1);
}

#[test]
fn notify_only_resolve_is_refused_and_closes() {
    let mut s = setup_with(&[mac_approver(), notify_approver()], None);
    let (_a, _) = pend(&mut s, "fake", 1);
    let spec = notify_approver();
    let (mut c, n) = approver_session(&s.root, &spec);
    let view = list(&mut c).remove(0);
    c.send(&resolve_req(&n, &spec.key, &view, true)).unwrap();
    expect_error_msg(c.recv(), ErrorCode::InvalidRequest, "notify-only");
    c.expect_closed();
    let entries = resolve_entries(&s.root);
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0]["code"], "invalid_request");
    assert_eq!(entries[0]["approver"], approver_label("watcher", &spec.key));
    assert_eq!(admin_status(&s.root).pending_approvals, 1);
}

#[test]
fn out_of_scope_id_is_approval_not_found() {
    let mut s = setup_with(&[mac_approver()], None);
    let (_a, other_id) = pend(&mut s, "other", 1);
    let view = wait_pending(&mut s.admin, 1).remove(0);
    assert_eq!(view.id, other_id);
    let spec = mac_approver();
    let (mut c, n) = approver_session(&s.root, &spec);
    c.send(&resolve_req(&n, &spec.key, &view, true)).unwrap();
    expect_error_msg(
        c.recv(),
        ErrorCode::ApprovalNotFound,
        &format!("no pending approval {other_id}"),
    );
    // An unknown id looks the same; the connection stays open.
    let mut unknown = view.clone();
    unknown.id = "ZZZZZZZZ".into();
    c.send(&resolve_req(&n, &spec.key, &unknown, false))
        .unwrap();
    expect_error(c.recv(), ErrorCode::ApprovalNotFound);
    assert!(list(&mut c).is_empty());
    assert!(resolve_entries(&s.root).is_empty());
    assert_eq!(admin_status(&s.root).pending_approvals, 1);
}

#[test]
fn resolve_inline_while_streaming_keeps_fifo() {
    let mut s = setup_with(&[mac_approver()], None);
    let spec = mac_approver();
    let (mut c, n) = approver_session(&s.root, &spec);
    assert!(approver_subscribe(&mut c).is_empty());
    for round in 0..3 {
        let (_a, id) = pend(&mut s, "fake", 1);
        let view = match c.recv().unwrap() {
            DaemonMsg::ApprovalRequested { approval } => approval,
            other => panic!("unexpected {other:?}"),
        };
        assert_eq!(view.id, id);
        c.send(&resolve_req(&n, &spec.key, &view, false)).unwrap();
        assert!(matches!(c.recv().unwrap(), DaemonMsg::Ok), "round {round}");
        match c.recv().unwrap() {
            DaemonMsg::ApprovalResolved {
                id: got,
                resolved_by,
                ..
            } => {
                assert_eq!(got, id);
                assert_eq!(resolved_by.as_deref(), Some("approver:mac"));
            }
            other => panic!("unexpected {other:?}"),
        }
        // `status` inline still answers in order.
        assert_eq!(approver_status(&mut c).pending_approvals, 0);
    }
}

// ---------------------------------------------------------------------------
// `pvault approver keygen` / `pubkey-from-seed` (T1.20).
// ---------------------------------------------------------------------------

fn file_mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

#[test]
fn keygen_no_password_writes_modes_and_refuses_overwrite() {
    let root = TestRoot::new();
    let dir = root.side_dir("keys");
    let prefix = dir.join("mac");
    let keygen = |prefix: &Path| {
        pvault(&root)
            .args(["approver", "keygen", "--no-password", "--out"])
            .arg(prefix)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let out = keygen(&prefix);
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "keygen failed: {stderr}");
    let ppk = dir.join("mac.ppk");
    let seed = dir.join("mac.seed");
    assert_eq!(file_mode(&ppk), 0o644);
    assert_eq!(file_mode(&seed), 0o600);
    assert!(!dir.join("mac.psk").exists());
    assert!(
        stderr.contains(&format!(
            "pvault: warning: {} is an unencrypted key; anyone who can read it can approve",
            seed.display()
        )),
        "{stderr}"
    );
    let sk = decode_signing_seed_armored(&std::fs::read_to_string(&seed).unwrap()).unwrap();
    let vk = decode_signing_public_key_armored(&std::fs::read_to_string(&ppk).unwrap()).unwrap();
    assert_eq!(vk, sk.public_key());
    let stdout = String::from_utf8(out.stdout).unwrap();
    let fp = format_fingerprint(&vk.fingerprint());
    assert!(
        stdout.lines().any(|l| l == format!("fingerprint: {fp}")),
        "{stdout}"
    );

    // A second run fails and leaves both files untouched.
    let before = (std::fs::read(&ppk).unwrap(), std::fs::read(&seed).unwrap());
    let out = keygen(&prefix);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("already exists"));
    assert_eq!(
        (std::fs::read(&ppk).unwrap(), std::fs::read(&seed).unwrap()),
        before
    );

    // An existing secret file alone blocks the `.ppk` too.
    std::fs::write(dir.join("solo.seed"), b"x").unwrap();
    let out = keygen(&dir.join("solo"));
    assert_eq!(out.status.code(), Some(1));
    assert!(!dir.join("solo.ppk").exists());
    assert_eq!(std::fs::read(dir.join("solo.seed")).unwrap(), b"x");

    // `--no-password` conflicts with the password flags (usage, exit 2).
    for extra in ["--password-stdin", "--weak-password"] {
        let out = pvault(&root)
            .args(["approver", "keygen", "--no-password", extra, "--out"])
            .arg(dir.join("c"))
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{extra}");
    }
    assert!(!dir.join("c.ppk").exists());
}

#[test]
fn keygen_psk_with_password_stdin_loads() {
    use pentimento_agent_vault::approver::key::{load_approver_key, KeyLoadOptions};
    let root = TestRoot::new();
    let dir = root.side_dir("keys");
    let mut child = pvault(&root)
        .args([
            "approver",
            "keygen",
            "--kdf",
            "fast-test",
            "--weak-password",
            "--password-stdin",
            "--out",
        ])
        .arg(dir.join("tg"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"key pw\n").unwrap();
    let out = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(!stderr.contains("unencrypted"), "{stderr}");
    let psk = dir.join("tg.psk");
    assert_eq!(file_mode(&psk), 0o600);
    assert_eq!(file_mode(&dir.join("tg.ppk")), 0o644);
    assert!(!dir.join("tg.seed").exists());
    let opts = KeyLoadOptions {
        password_file: None,
        env_password: Some(zeroize::Zeroizing::new("key pw".to_owned())),
        allow_tty_prompt: false,
    };
    let sk = load_approver_key(&psk, &opts).unwrap();
    let vk =
        decode_signing_public_key_armored(&std::fs::read_to_string(dir.join("tg.ppk")).unwrap())
            .unwrap();
    assert_eq!(sk.public_key(), vk);
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains(&format!(
        "fingerprint: {}",
        format_fingerprint(&vk.fingerprint())
    )));
}

/// `pvault approver pubkey-from-seed` with only `PATH` in the environment.
fn pubkey_from_seed(input: &[u8]) -> std::process::Output {
    let mut child = Command::new(BIN)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .args(["approver", "pubkey-from-seed"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn pubkey_from_seed_prints_ppk_and_fingerprint() {
    let seed = [0x5Cu8; 32];
    let out = pubkey_from_seed(format!("{}\n", hex_lower(&seed)).as_bytes());
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "{stderr}");
    let want = SigningSecretKey::from_seed(SigningAlgorithm::MlDsa87, seed).public_key();
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(decode_signing_public_key_armored(&stdout).unwrap(), want);
    assert_eq!(stdout, encode_signing_public_key_armored(&want));
    assert_eq!(
        stderr.trim_end(),
        format!("fingerprint: {}", format_fingerprint(&want.fingerprint()))
    );

    // Without the trailing newline too.
    let out = pubkey_from_seed(hex_lower(&seed).as_bytes());
    assert!(out.status.success());

    for bad in [
        hex_lower(&seed).to_uppercase() + "\n",
        hex_lower(&seed)[..63].to_owned() + "\n",
        hex_lower(&seed) + " \n",
        String::new(),
    ] {
        let out = pubkey_from_seed(bad.as_bytes());
        assert_eq!(out.status.code(), Some(1), "{bad:?}");
        assert!(out.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("pvault: invalid_request: expected 64 lowercase hex characters"),
            "{stderr}"
        );
    }
}

// ---------------------------------------------------------------------------
// `pvault approver-stdio` relay (T1.22).
// ---------------------------------------------------------------------------

/// Reads one control message from any blocking reader.
#[track_caller]
fn recv_over<R: Read>(r: &mut R) -> DaemonMsg {
    let frame = read_frame_blocking(r)
        .unwrap()
        .expect("eof before a control frame");
    parse_control(&frame).unwrap()
}

/// hello → auth → subscribe over arbitrary pipes; returns the session
/// nonces and the initial snapshot.
#[track_caller]
fn approver_session_over<R: Read, W: Write>(
    r: &mut R,
    w: &mut W,
    name: &str,
    key: &SigningSecretKey,
) -> (AuthNonces, Vec<ApprovalView>) {
    write_control(w, &hello_msg(Role::Approver)).unwrap();
    match recv_over(r) {
        DaemonMsg::HelloOk { proto: 1 } => {}
        other => panic!("expected hello_ok, got {other:?}"),
    }
    write_control(w, &ClientMsg::ApproverAuthInit { name: name.into() }).unwrap();
    let nonce_s = match recv_over(r) {
        DaemonMsg::ApproverChallenge { nonce_s } => hex_decode::<32>(&nonce_s).unwrap(),
        other => panic!("expected approver_challenge, got {other:?}"),
    };
    let nonce_c = rand_nonce();
    let sig = key
        .sign(
            &auth_message(name, &nonce_s, &nonce_c),
            APPROVER_AUTH_CTX.as_bytes(),
            &mut getrandom::SysRng,
        )
        .unwrap();
    write_control(
        w,
        &ClientMsg::ApproverAuthResponse {
            nonce_c: hex_lower(&nonce_c),
            signature: encode_signature_b64(&sig),
        },
    )
    .unwrap();
    match recv_over(r) {
        DaemonMsg::ApproverAuthOk { name: got, .. } => assert_eq!(got, name),
        other => panic!("expected approver_auth_ok, got {other:?}"),
    }
    write_control(w, &ClientMsg::Subscribe).unwrap();
    let items = match recv_over(r) {
        DaemonMsg::ApprovalsReply { items } => items,
        other => panic!("expected approvals_reply, got {other:?}"),
    };
    (AuthNonces { nonce_s, nonce_c }, items)
}

fn spawn_stdio(root: &TestRoot) -> Child {
    pvault(root)
        .arg("approver-stdio")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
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

#[test]
fn approver_stdio_relays_full_session() {
    let mut s = setup_with(&[mac_approver()], None);
    let (a, id) = pend(&mut s, "fake", 1);
    let mut child = spawn_stdio(&s.root);
    let mut w = child.stdin.take().unwrap();
    let mut r = child.stdout.take().unwrap();
    let spec = mac_approver();
    let (n, snapshot) = approver_session_over(&mut r, &mut w, spec.name, &spec.key);
    assert_eq!(snapshot.len(), 1);
    let view = snapshot.into_iter().next().unwrap();
    assert_eq!(view.id, id);
    write_control(&mut w, &resolve_req(&n, &spec.key, &view, true)).unwrap();
    assert!(matches!(recv_over(&mut r), DaemonMsg::Ok));
    match recv_over(&mut r) {
        DaemonMsg::ApprovalResolved {
            id: got,
            resolved_by,
            ..
        } => {
            assert_eq!(got, id);
            assert_eq!(resolved_by.as_deref(), Some("approver:mac"));
        }
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(finish_exec(a), Some(0));
    // Closing stdin ends the relay cleanly.
    drop(w);
    let status = wait_with_timeout(&mut child, Duration::from_secs(5)).expect("relay hung");
    let err = child_stderr(&mut child);
    assert_eq!(status.code(), Some(0), "{err}");
}

#[test]
fn approver_stdio_exits_when_daemon_closes() {
    let s = setup_with(&[mac_approver()], None);
    let mut child = spawn_stdio(&s.root);
    let mut w = child.stdin.take().unwrap();
    let mut r = child.stdout.take().unwrap();
    let spec = mac_approver();
    let (_, snapshot) = approver_session_over(&mut r, &mut w, spec.name, &spec.key);
    assert!(snapshot.is_empty());
    // Locking ends the stream; stdin stays open throughout.
    lock(&s.root);
    assert!(matches!(recv_over(&mut r), DaemonMsg::VaultLocked));
    let status = wait_with_timeout(&mut child, Duration::from_secs(5))
        .expect("relay did not exit after the daemon closed approver.sock");
    let err = child_stderr(&mut child);
    assert_eq!(status.code(), Some(0), "{err}");
    assert!(read_frame_blocking(&mut r).unwrap().is_none());
    drop(w);
}

#[test]
fn approver_stdio_rejects_non_control_frame() {
    let s = setup_with(&[mac_approver()], None);
    let mut child = spawn_stdio(&s.root);
    let mut w = child.stdin.take().unwrap();
    write_frame(&mut w, FrameType::SecretIn, b"not forwarded").unwrap();
    let status = wait_with_timeout(&mut child, Duration::from_secs(5)).expect("relay hung");
    let err = child_stderr(&mut child);
    assert_eq!(status.code(), Some(1), "{err}");
    assert!(err.contains("pvault: protocol_violation: "), "{err}");
    assert!(!err.contains("not forwarded"), "{err}");
    let mut out = Vec::new();
    child.stdout.take().unwrap().read_to_end(&mut out).unwrap();
    assert!(out.is_empty());
    // The daemon never saw the frame.
    std::thread::sleep(Duration::from_millis(200));
    assert!(approver_violations(&s.root).is_empty());
    drop(w);
}

#[test]
fn approver_stdio_without_daemon_is_unreachable() {
    let root = TestRoot::new();
    init_fast(&root);
    let mut child = spawn_stdio(&root);
    let status = wait_with_timeout(&mut child, Duration::from_secs(5)).expect("relay hung");
    let err = child_stderr(&mut child);
    assert_eq!(status.code(), Some(1), "{err}");
    assert!(err.starts_with("pvault: daemon_unreachable: "), "{err}");
}

// ---------------------------------------------------------------------------
// `pvault approver-client` (T1.25).
// ---------------------------------------------------------------------------

/// A running `pvault approver-client`: its stdin and a channel of the NDJSON
/// events it prints.
struct ClientProc {
    child: Child,
    stdin: Option<std::process::ChildStdin>,
    events: std::sync::mpsc::Receiver<serde_json::Value>,
}

impl ClientProc {
    fn spawn(root: &TestRoot, args: &[&std::ffi::OsStr]) -> Self {
        let mut child = pvault(root)
            .arg("approver-client")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().unwrap();
        let (tx, events) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            use std::io::BufRead;
            for line in std::io::BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                let v: serde_json::Value = serde_json::from_str(&line)
                    .unwrap_or_else(|e| panic!("stdout line is not JSON ({e}): {line}"));
                // Compact, one object per line.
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

    /// Next event matching `pred` (others are skipped).
    #[track_caller]
    fn wait_event(&self, pred: impl Fn(&serde_json::Value) -> bool) -> serde_json::Value {
        let end = Instant::now() + Duration::from_secs(30);
        loop {
            let left = end.saturating_duration_since(Instant::now());
            match self.events.recv_timeout(left) {
                Ok(v) if pred(&v) => return v,
                Ok(_) => {}
                Err(e) => panic!("no matching approver-client event: {e}"),
            }
        }
    }

    /// Closes stdin; returns the exit status and stderr.
    fn finish(mut self) -> (ExitStatus, String) {
        drop(self.stdin.take());
        let status = wait_with_timeout(&mut self.child, Duration::from_secs(10))
            .expect("approver-client did not exit after stdin EOF");
        let err = child_stderr(&mut self.child);
        (status, err)
    }
}

fn is_state(v: &serde_json::Value, state: &str) -> bool {
    v["event"] == "state" && v["state"] == state
}

fn client_approver() -> ApproverSpec {
    ApproverSpec {
        name: "t",
        key: approver_key(0xB7),
        notify_only: false,
        tools: vec!["fake"],
    }
}

#[test]
fn approver_client_local_emits_ndjson_lifecycle() {
    let s = setup_with(&[client_approver()], None);
    let spec = client_approver();
    let seed = s.root.side_dir("keys").join("t.seed");
    std::fs::write(
        &seed,
        pentimento_core::encode_signing_seed_armored(&spec.key)
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    std::fs::set_permissions(&seed, std::fs::Permissions::from_mode(0o600)).unwrap();

    let mut client = ClientProc::spawn(
        &s.root,
        &[
            "--name".as_ref(),
            "t".as_ref(),
            "--key".as_ref(),
            seed.as_os_str(),
        ],
    );
    let ready = client.wait_event(|v| is_state(v, "ready"));
    assert_eq!(ready["approver"]["name"], "t");
    assert_eq!(ready["approver"]["notify_only"], false);
    assert_eq!(ready["approver"]["tools"], serde_json::json!(["fake"]));
    assert_eq!(
        ready["approver"]["fingerprint"],
        format_fingerprint(&spec.key.public_key().fingerprint())
    );
    assert!(ready["ttl_remaining_secs"].is_u64(), "{ready}");
    let snapshot = client.wait_event(|v| v["event"] != "status");
    assert_eq!(
        snapshot,
        serde_json::json!({"event": "snapshot", "items": []})
    );

    // An approval-gated exec (what a shim sends) shows up as `requested`.
    let mut a = raw_exec(&s.root.named_sock(), &["dump"], "/workspace");
    let (id, _) = expect_pending(&mut a);
    let requested = client.wait_event(|v| v["event"] == "requested");
    assert_eq!(requested["approval"]["id"], id.as_str());
    assert_eq!(requested["approval"]["tool"], "fake");

    client.write_line(&format!("{{\"cmd\":\"approve\",\"id\":\"{id}\"}}"));
    let mut result = None;
    let mut resolved = None;
    while result.is_none() || resolved.is_none() {
        let v = client.wait_event(|v| v["event"] == "result" || v["event"] == "resolved");
        if v["event"] == "result" {
            result = Some(v);
        } else {
            resolved = Some(v);
        }
    }
    assert_eq!(
        result.unwrap(),
        serde_json::json!({"event": "result", "cmd": "approve", "id": id, "ok": true})
    );
    assert_eq!(
        resolved.unwrap(),
        serde_json::json!({
            "event": "resolved", "id": id, "outcome": "approved", "resolved_by": "approver:t"
        })
    );
    assert_eq!(finish_exec(a), Some(0));

    // Unknown ids and garbage lines are answered, not fatal.
    client.write_line(r#"{"cmd":"deny","id":"ZZZZZZZZ"}"#);
    let v = client.wait_event(|v| v["event"] == "result");
    assert_eq!(v["code"], "approval_not_found");
    client.write_line("not json");
    let v = client.wait_event(|v| v["event"] == "error");
    assert_eq!(v["message"], "invalid command");

    let (status, err) = client.finish();
    assert_eq!(status.code(), Some(0), "{err}");
}

#[test]
fn approver_client_init_seed_stdin() {
    let s = setup_with(&[client_approver()], None);
    let spec = client_approver();

    // The first line must be `init`.
    let mut client = ClientProc::spawn(
        &s.root,
        &[
            "--name".as_ref(),
            "t".as_ref(),
            "--init-seed-stdin".as_ref(),
        ],
    );
    client.write_line(r#"{"cmd":"approve","id":"K7Q2M9XD"}"#);
    let v = client.wait_event(|_| true);
    assert_eq!(
        v,
        serde_json::json!({"event": "error", "message": "first command must be init"})
    );
    let (status, err) = client.finish();
    assert_eq!(status.code(), Some(1), "{err}");

    // A malformed seed is fatal too.
    let mut client = ClientProc::spawn(
        &s.root,
        &[
            "--name".as_ref(),
            "t".as_ref(),
            "--init-seed-stdin".as_ref(),
        ],
    );
    client.write_line(r#"{"cmd":"init","seed_hex":"ABCD"}"#);
    let v = client.wait_event(|_| true);
    assert_eq!(v["event"], "error");
    let (status, _) = client.finish();
    assert_eq!(status.code(), Some(1));

    // A valid seed reaches `ready`; a second `init` is reported and ignored.
    let seed = spec.key.seed_bytes();
    let mut client = ClientProc::spawn(
        &s.root,
        &[
            "--name".as_ref(),
            "t".as_ref(),
            "--init-seed-stdin".as_ref(),
        ],
    );
    client.write_line(&format!(
        "{{\"cmd\":\"init\",\"seed_hex\":\"{}\"}}",
        hex_lower(&seed[..])
    ));
    client.wait_event(|v| is_state(v, "ready"));
    client.write_line(&format!(
        "{{\"cmd\":\"init\",\"seed_hex\":\"{}\"}}",
        hex_lower(&seed[..])
    ));
    let v = client.wait_event(|v| v["event"] == "error");
    assert_eq!(v["message"], "init already received");
    client.write_line(r#"{"cmd":"reconnect"}"#);
    client.wait_event(|v| is_state(v, "ready"));
    let (status, err) = client.finish();
    assert_eq!(status.code(), Some(0), "{err}");
}

#[test]
fn approver_client_usage_errors_exit_2() {
    let root = TestRoot::new();
    for args in [
        &["--name", "Bad Name", "--init-seed-stdin"][..],
        &["--name", "t", "--ssh=-oProxyCommand=x", "--init-seed-stdin"],
        &[
            "--name",
            "t",
            "--ssh",
            "box",
            "--remote-bin",
            "pvault;id",
            "--init-seed-stdin",
        ],
        // clap-level conflicts.
        &["--name", "t"],
        &["--name", "t", "--key", "k", "--init-seed-stdin"],
        &["--name", "t", "--remote-bin", "pvault", "--init-seed-stdin"],
        &[
            "--name",
            "t",
            "--key-password-file",
            "p",
            "--init-seed-stdin",
        ],
    ] {
        let out = pvault(&root)
            .arg("approver-client")
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty(), "{args:?}");
    }
}

#[test]
fn approver_client_ssh_dispatches_without_home() {
    // `--ssh` needs no `HOME` / vault: a bad name is still a usage error
    // (not a path-resolution failure).
    let out = Command::new(BIN)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .args([
            "approver-client",
            "--name",
            "Bad",
            "--ssh",
            "box",
            "--init-seed-stdin",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Without `--ssh`, path resolution runs first.
    let out = Command::new(BIN)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .args(["approver-client", "--name", "t", "--init-seed-stdin"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn swift_fixture_matches_golden_ndjson() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let rust_fixture = manifest_dir.join("tests/fixtures/approver-client.ndjson");
    let swift_fixture =
        manifest_dir.join("../macos/Tests/PvaultMenuBarTests/Fixtures/approver-client.ndjson");
    let rust_bytes = std::fs::read(&rust_fixture)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", rust_fixture.display()));
    let swift_bytes = std::fs::read(&swift_fixture)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", swift_fixture.display()));
    assert_eq!(
        swift_bytes, rust_bytes,
        "Swift NDJSON fixture drifted from vault golden fixture"
    );
}
