//! Approval queue wiring end to end (T5.3): approval-gated execs wait for
//! `approve` / `deny` over the admin socket, time out, are cancelled by a
//! client disconnect, `lock` or a policy re-sign, are re-verified on fresh
//! filesystem state after approval, respect the queue caps, and stream to
//! `subscribe` watchers. The operator CLI (T5.4): `pvault pending |
//! approve | deny | watch` on a pseudo-terminal.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pentimento_agent_vault::fs_io;
use pentimento_agent_vault::ipc::frame::{
    parse_control, write_control, write_frame, FrameReader, FrameType, IdlePolicy,
};
use pentimento_agent_vault::ipc::proto::{
    ApprovalOutcome, ApprovalView, ClientMsg, DaemonMsg, DenyCode, ExecMode, ExecRequest, Role,
};
use pentimento_agent_vault::paths::PvPaths;
use pentimento_agent_vault::policy::sign::{read_top_level_version, sign_policy, PolicyScope};
use pentimento_agent_vault::vault::format::{
    client_mac, derive_keys, derive_root, open_vault, parse_header, read_vault_file, KdfId,
};
use pentimento_agent_vault::vault::store::VaultBody;
use pentimento_agent_vault::{hex_decode, hex_lower, ErrorCode};
use pentimento_core::{SigningAlgorithm, SigningSecretKey};

const BIN: &str = env!("CARGO_BIN_EXE_pentimento-agent-vault");
const FAKE: &str = env!("CARGO_BIN_EXE_pvault-fake-tool");
const PASSWORD: &str = "approval queue password";
const SOCK: &str = "box";
const TOK: &str = "zq9-approval-token-31337";
/// `settings.approval_timeout_secs` of every test policy.
const APPROVAL_TIMEOUT_SECS: u64 = 5;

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
            .prefix("pv-ap")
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

fn output_with_timeout(mut child: Child, timeout: Duration) -> Output {
    if wait_with_timeout(&mut child, timeout).is_none() {
        let _ = child.kill();
        let out = child.wait_with_output().unwrap();
        panic!(
            "timed out; stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    child.wait_with_output().unwrap()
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

struct Conn {
    stream: UnixStream,
    reader: FrameReader,
}

impl Conn {
    fn connect(path: &Path) -> std::io::Result<Self> {
        let stream = UnixStream::connect(path)?;
        let reader = FrameReader::with_timeout(stream.try_clone()?, Duration::from_secs(30));
        Ok(Self { stream, reader })
    }

    fn hello(path: &Path, role: Role) -> Result<Self, String> {
        let mut c = Conn::connect(path).map_err(|e| e.to_string())?;
        c.send(&ClientMsg::Hello {
            proto: 1,
            role,
            client: "approval-test".into(),
        })?;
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

fn manifest_text(dir: &Path, version: u64) -> String {
    format!(
        "schema = 1\nversion = {version}\nworkspace = \"{}\"\n",
        dir.display()
    )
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

/// Atomically replaces `path` with `bytes` (a new inode, like a reinstall).
fn swap_file(path: &Path, bytes: &[u8]) {
    let tmp = path.with_extension("swap");
    std::fs::write(&tmp, bytes).unwrap();
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::rename(&tmp, path).unwrap();
}

/// Atomically re-points the symlink `link` at `target`.
fn repoint_symlink(link: &Path, target: &Path) {
    let tmp = link.with_extension("relink");
    std::os::unix::fs::symlink(target, &tmp).unwrap();
    std::fs::rename(&tmp, link).unwrap();
}

/// Every exec of `fake` needs approval (`approve_all`); `FAKE_TOKEN` is the
/// vault secret `tok`. The `box` socket pins the project.
fn policy_text(exec: &Path, project: &Path, version: u64) -> String {
    format!(
        "schema = 1\nversion = {version}\n\n[settings]\nexec_timeout_secs = 60\n\
         approval_timeout_secs = {APPROVAL_TIMEOUT_SECS}\nmax_pending_approvals = 3\n\
         max_pending_per_socket = 2\nnotify = \"off\"\n\n\
         [tools.fake]\nexec = \"{}\"\nsha256 = \"{}\"\napprove_all = true\n\n\
         [tools.fake.env]\nFAKE_TOKEN = \"secret:tok\"\n\n\
         [tools.fake.args]\nallow_prefixes = [[\"dump\"], [\"exit\"]]\n\n\
         [[agent_sockets]]\nname = \"{SOCK}\"\nworkspace = \"{}\"\n\
         container_root = \"/workspace\"\ntools = [\"fake\"]\n",
        exec.display(),
        sha256_hex(exec),
        project.display()
    )
}

/// A ready vault: `fake` configured, secret `tok`, daemon running, unlocked.
/// Fields drop in order: the daemon stops before its directory is removed.
struct Setup {
    admin: Conn,
    _daemon: DaemonGuard,
    exec: PathBuf,
    project: PathBuf,
    root: TestRoot,
}

fn setup() -> Setup {
    let root = TestRoot::new();
    init_fast(&root);
    let project = root.project();
    let exec = tool_copy(&root, "fake");
    sign_offline(&root, PolicyScope::Global, &policy_text(&exec, &project, 2));
    let daemon = start_daemon(&root);
    let mut admin = unlock(&root);
    secret_set(&mut admin, "tok", TOK.as_bytes());
    Setup {
        admin,
        _daemon: daemon,
        exec,
        project,
        root,
    }
}

/// `pvault shim fake -- <args>` in `cwd` (Mode H).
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

fn shim_output(child: Child) -> Output {
    output_with_timeout(child, Duration::from_secs(60))
}

fn stdout_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[track_caller]
fn assert_exit(out: &Output, code: i32) {
    assert_eq!(
        out.status.code(),
        Some(code),
        "status {:?}; stdout={} stderr={}",
        out.status,
        stdout_of(out),
        stderr_of(out)
    );
}

/// Exit `code` with `needle` in the shim's stderr.
#[track_caller]
fn assert_shim_denied(out: &Output, code: i32, needle: &str) {
    assert_exit(out, code);
    assert!(stderr_of(out).contains(needle), "{}", stderr_of(out));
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

fn resolve(c: &mut Conn, id: &str, approve: bool) -> DaemonMsg {
    let id = id.to_owned();
    c.send(&if approve {
        ClientMsg::Approve { id }
    } else {
        ClientMsg::Deny { id }
    })
    .unwrap();
    c.recv().unwrap()
}

#[track_caller]
fn approve(c: &mut Conn, id: &str) {
    match resolve(c, id, true) {
        DaemonMsg::Ok => {}
        other => panic!("approve failed: {other:?}"),
    }
}

fn pending_count(root: &TestRoot) -> u32 {
    let mut c = Conn::hello(&root.paths().admin_sock(), Role::Admin).unwrap();
    c.send(&ClientMsg::Status).unwrap();
    match c.recv().unwrap() {
        DaemonMsg::StatusReply(s) => s.pending_approvals,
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

/// The `approval` audit entries with `decision`.
fn approval_entries(root: &TestRoot, decision: &str) -> Vec<serde_json::Value> {
    audit_lines(root)
        .into_iter()
        .filter(|l| l["event"] == "approval" && l["decision"] == decision)
        .collect()
}

#[track_caller]
fn wait_approval_entry(root: &TestRoot, decision: &str) -> serde_json::Value {
    let mut found = None;
    assert!(
        wait_until(Duration::from_secs(10), || {
            found = approval_entries(root, decision).pop();
            found.is_some()
        }),
        "no approval entry with decision {decision}: {:?}",
        audit_lines(root)
    );
    found.unwrap()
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

/// The test process's canonical cwd (the peer cwd of a Mode H raw exec).
fn test_cwd() -> PathBuf {
    std::fs::canonicalize(std::env::current_dir().unwrap()).unwrap()
}

#[track_caller]
fn expect_pending(a: &mut Conn) -> String {
    match a.recv().unwrap() {
        DaemonMsg::PendingApproval {
            approval_id,
            timeout_secs,
        } => {
            assert_eq!(timeout_secs, APPROVAL_TIMEOUT_SECS);
            approval_id
        }
        other => panic!("expected pending_approval, got {other:?}"),
    }
}

/// Outcome of one raw exec (an exit is only ever printed on failure).
#[derive(Debug)]
enum Outcome {
    Denied(DenyCode, String),
    #[allow(dead_code)]
    Exited {
        code: Option<i32>,
        stdout: String,
    },
}

fn finish(mut a: Conn) -> Outcome {
    let mut stdout = Vec::new();
    loop {
        let frame = match a.reader.read_frame(IdlePolicy::Deadline) {
            Ok(Some(f)) => f,
            Ok(None) => panic!("eof before exited/denied"),
            Err(e) => panic!("read failed: {e}"),
        };
        match frame.ty {
            FrameType::Stdout => stdout.extend_from_slice(&frame.body),
            FrameType::Stderr => {}
            FrameType::Control => match parse_control::<DaemonMsg>(&frame).unwrap() {
                DaemonMsg::Started => {
                    write_frame(&mut a.stream, FrameType::StdinEof, &[]).unwrap();
                }
                DaemonMsg::Denied { code, message } => return Outcome::Denied(code, message),
                DaemonMsg::Exited { code, .. } => {
                    return Outcome::Exited {
                        code,
                        stdout: String::from_utf8_lossy(&stdout).into_owned(),
                    }
                }
                other => panic!("unexpected {other:?}"),
            },
            other => panic!("unexpected frame {other:?}"),
        }
    }
}

#[track_caller]
fn assert_denied(o: Outcome, want: DenyCode) -> String {
    match o {
        Outcome::Denied(code, msg) => {
            assert_eq!(code, want, "{msg}");
            msg
        }
        other => panic!("expected {want:?}, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------

#[test]
fn approve_via_admin_rpc_runs_child() {
    let mut s = setup();
    let shim = spawn_shim(&s.root, &s.project, &["dump", "x"]);
    let items = wait_pending(&mut s.admin, 1);
    let v = &items[0];
    assert_eq!(v.tool, "fake");
    assert_eq!(v.exec, s.exec.display().to_string());
    assert_eq!(v.argv, vec!["dump".to_owned(), "x".to_owned()]);
    assert_eq!(v.socket, "host");
    assert_eq!(v.cwd, s.project.display().to_string());
    assert_eq!(v.workspace, s.project.display().to_string());
    assert_eq!(v.env_secrets.len(), 1);
    assert_eq!(v.env_secrets[0].var, "FAKE_TOKEN");
    assert_eq!(v.env_secrets[0].secret, "tok");
    assert!(!v.matched_rule.is_empty());
    assert_eq!(v.deadline_unix - v.created_unix, APPROVAL_TIMEOUT_SECS);
    assert_eq!(pending_count(&s.root), 1);

    approve(&mut s.admin, &v.id);
    let out = shim_output(shim);
    assert_exit(&out, 0);
    let dump: serde_json::Value = serde_json::from_str(stdout_of(&out).trim_end()).unwrap();
    assert_eq!(dump["argv"], serde_json::json!(["dump", "x"]));
    assert_eq!(dump["env"]["FAKE_TOKEN"], "[REDACTED:tok]");
    assert_eq!(pending_count(&s.root), 0);

    // `approval`, `exec_start` and `exec_exit` share one exec id.
    let approval = wait_approval_entry(&s.root, "approved");
    let exec_id = approval["exec_id"].as_str().unwrap().to_owned();
    assert_eq!(approval["tool"], "fake");
    assert_eq!(approval["socket"], "host");
    assert_eq!(approval["approver"], "admin");
    assert!(wait_until(Duration::from_secs(10), || audit_lines(&s.root)
        .iter()
        .any(
            |l| l["event"] == "exec_exit" && l["exec_id"] == exec_id.as_str()
        )));
    let lines = audit_lines(&s.root);
    assert!(
        lines.iter().any(|l| l["event"] == "exec_start"
            && l["decision"] == "allowed"
            && l["exec_id"] == exec_id.as_str()),
        "{lines:?}"
    );

    // A resolved id is no longer pending.
    let mut c = auth(&s.root);
    match resolve(&mut c, &v.id, true) {
        DaemonMsg::Error { code, .. } => assert_eq!(code, ErrorCode::ApprovalNotFound),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn deny_via_admin_rpc_is_126() {
    let mut s = setup();
    let shim = spawn_shim(&s.root, &s.project, &["dump"]);
    let id = wait_pending(&mut s.admin, 1)[0].id.clone();
    match resolve(&mut s.admin, &id, false) {
        DaemonMsg::Ok => {}
        other => panic!("deny failed: {other:?}"),
    }
    let out = shim_output(shim);
    assert_shim_denied(&out, 126, "approval_denied");
    assert!(
        stderr_of(&out).contains("denied by user"),
        "{}",
        stderr_of(&out)
    );
    let entry = wait_approval_entry(&s.root, "denied");
    assert_eq!(entry["tool"], "fake");
    assert!(entry["exec_id"].is_string());
    assert!(!audit_lines(&s.root)
        .iter()
        .any(|l| l["event"] == "exec_start" && l["decision"] == "allowed"));
    assert_eq!(pending_count(&s.root), 0);
}

#[test]
fn timeout_5s_denies_approval_timeout() {
    let mut s = setup();
    let started = Instant::now();
    let shim = spawn_shim(&s.root, &s.project, &["dump"]);
    wait_pending(&mut s.admin, 1);
    let out = shim_output(shim);
    let elapsed = started.elapsed();
    assert_shim_denied(&out, 126, "approval_timeout");
    assert!(
        elapsed >= Duration::from_millis(4_500) && elapsed < Duration::from_secs(20),
        "{elapsed:?}"
    );
    wait_approval_entry(&s.root, "timeout");
    assert!(list(&mut s.admin).is_empty());
}

#[test]
fn shim_kill_cancels_pending() {
    let s = setup();
    let (mut sub, snapshot) = subscribe(&s.root);
    assert!(snapshot.is_empty());
    let mut shim = spawn_shim(&s.root, &s.project, &["dump"]);
    let id = match sub.recv().unwrap() {
        DaemonMsg::ApprovalRequested { approval } => approval.id,
        other => panic!("unexpected {other:?}"),
    };
    shim.kill().unwrap();
    let _ = shim.wait();
    match sub.recv().unwrap() {
        DaemonMsg::ApprovalResolved {
            id: got,
            outcome,
            tool,
            resolved_by,
        } => {
            assert_eq!(got, id);
            assert_eq!(outcome, ApprovalOutcome::Cancelled);
            assert_eq!(tool.as_deref(), Some("fake"));
            assert_eq!(resolved_by, None);
        }
        other => panic!("unexpected {other:?}"),
    }
    wait_approval_entry(&s.root, "cancelled");
    assert_eq!(pending_count(&s.root), 0);
}

#[test]
fn lock_cancels_pending_with_vault_locked() {
    let s = setup();
    let (mut sub, _) = subscribe(&s.root);
    let shim = spawn_shim(&s.root, &s.project, &["dump"]);
    let id = match sub.recv().unwrap() {
        DaemonMsg::ApprovalRequested { approval } => approval.id,
        other => panic!("unexpected {other:?}"),
    };
    lock(&s.root);
    let out = shim_output(shim);
    assert_shim_denied(&out, 125, "vault_locked");
    match sub.recv().unwrap() {
        DaemonMsg::ApprovalResolved {
            id: got,
            outcome,
            tool,
            resolved_by,
        } => {
            assert_eq!(got, id);
            assert_eq!(outcome, ApprovalOutcome::Cancelled);
            assert_eq!(tool.as_deref(), Some("fake"));
            assert_eq!(resolved_by, None);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(matches!(sub.recv().unwrap(), DaemonMsg::VaultLocked));
    // The watch stream ends with the session.
    assert!(sub.recv().is_err());
    assert_eq!(pending_count(&s.root), 0);
}

#[test]
fn policy_resign_cancels_pending() {
    let mut s = setup();
    // The project carries a signed manifest, so its approvals depend on
    // `project:<proj>` as well as `global`.
    sign_offline(
        &s.root,
        PolicyScope::Project(s.project.clone()),
        &manifest_text(&s.project, 1),
    );
    let shim = spawn_shim(&s.root, &s.project, &["dump"]);
    wait_pending(&mut s.admin, 1);

    // Re-signing an unrelated project leaves it pending.
    let other = s.root.side_dir("other");
    commit_policy(
        &s.root,
        &mut s.admin,
        &PolicyScope::Project(other.clone()),
        &manifest_text(&other, 1),
    );
    assert_eq!(list(&mut s.admin).len(), 1);

    // Re-signing its own project cancels it.
    commit_policy(
        &s.root,
        &mut s.admin,
        &PolicyScope::Project(s.project.clone()),
        &manifest_text(&s.project, 2),
    );
    let out = shim_output(shim);
    assert_shim_denied(&out, 126, "approval_denied");
    assert!(
        stderr_of(&out).contains("cancelled: policy re-signed"),
        "{}",
        stderr_of(&out)
    );
    wait_approval_entry(&s.root, "cancelled");

    // A global re-sign cancels every pending approval.
    let shim = spawn_shim(&s.root, &s.project, &["dump"]);
    let raw = raw_exec(&s.root.named_sock(), &["dump"], "/workspace");
    wait_pending(&mut s.admin, 2);
    commit_policy(
        &s.root,
        &mut s.admin,
        &PolicyScope::Global,
        &policy_text(&s.exec, &s.project, 3),
    );
    let out = shim_output(shim);
    assert_shim_denied(&out, 126, "cancelled: policy re-signed");
    let mut raw = raw;
    expect_pending(&mut raw);
    let msg = assert_denied(finish(raw), DenyCode::ApprovalDenied);
    assert_eq!(msg, "cancelled: policy re-signed");
    assert!(list(&mut s.admin).is_empty());
}

#[test]
fn config_change_during_wait_is_workspace_config_changed() {
    let mut s = setup();
    let wrangler = s.project.join("wrangler.toml");
    std::fs::write(&wrangler, "name = \"shop\"\n").unwrap();

    // `wrangler.toml` modified while waiting.
    let shim = spawn_shim(&s.root, &s.project, &["dump"]);
    let id = wait_pending(&mut s.admin, 1)[0].id.clone();
    std::fs::write(&wrangler, "name = \"shop\"\naccount_id = \"evil\"\n").unwrap();
    approve(&mut s.admin, &id);
    let out = shim_output(shim);
    assert_shim_denied(&out, 126, "workspace_config_changed");

    // `.env` created while waiting.
    let shim = spawn_shim(&s.root, &s.project, &["dump"]);
    let id = wait_pending(&mut s.admin, 1)[0].id.clone();
    std::fs::write(s.project.join(".env"), "CLOUDFLARE_API_TOKEN=x\n").unwrap();
    approve(&mut s.admin, &id);
    let out = shim_output(shim);
    assert_shim_denied(&out, 126, "workspace_config_changed");

    let lines = audit_lines(&s.root);
    assert_eq!(
        lines
            .iter()
            .filter(|l| l["event"] == "exec_start"
                && l["decision"] == "denied"
                && l["code"] == "workspace_config_changed")
            .count(),
        2,
        "{lines:?}"
    );

    // Unchanged config while waiting: runs.
    let shim = spawn_shim(&s.root, &s.project, &["exit", "0"]);
    let id = wait_pending(&mut s.admin, 1)[0].id.clone();
    approve(&mut s.admin, &id);
    assert_exit(&shim_output(shim), 0);
}

#[test]
fn post_approval_reverify_catches_binary_swap() {
    let mut s = setup();
    let shim = spawn_shim(&s.root, &s.project, &["exit", "0"]);
    let id = wait_pending(&mut s.admin, 1)[0].id.clone();
    let mut bytes = std::fs::read(&s.exec).unwrap();
    bytes.extend_from_slice(b"swapped");
    swap_file(&s.exec, &bytes);
    approve(&mut s.admin, &id);
    let out = shim_output(shim);
    assert_shim_denied(&out, 126, "binary_hash_mismatch");
    let lines = audit_lines(&s.root);
    assert!(
        lines.iter().any(|l| l["event"] == "exec_start"
            && l["decision"] == "denied"
            && l["code"] == "binary_hash_mismatch"),
        "{lines:?}"
    );
}

#[test]
fn post_approval_reverify_catches_cwd_symlink_change() {
    let mut s = setup();
    let elsewhere = s.root.side_dir("elsewhere");

    // Mode H: the request cwd is a symlink to the client's real cwd; it is
    // re-pointed while waiting, so it no longer matches the peer's cwd.
    let link = s.root.dir.path().join("cwdlink");
    std::os::unix::fs::symlink(test_cwd(), &link).unwrap();
    let mut a = raw_exec(
        &s.root.paths().agent_sock(),
        &["dump"],
        link.to_str().unwrap(),
    );
    let id = expect_pending(&mut a);
    repoint_symlink(&link, &elsewhere);
    approve(&mut s.admin, &id);
    assert_denied(finish(a), DenyCode::CwdMismatch);

    // Mode C: a symlinked cwd inside the workspace is re-pointed outside it.
    let sub = s.project.join("sub");
    std::fs::create_dir(&sub).unwrap();
    std::os::unix::fs::symlink(&sub, s.project.join("link")).unwrap();
    let mut a = raw_exec(&s.root.named_sock(), &["dump"], "/workspace/link");
    let id = expect_pending(&mut a);
    repoint_symlink(&s.project.join("link"), &elsewhere);
    approve(&mut s.admin, &id);
    assert_denied(finish(a), DenyCode::CwdMismatch);
    assert!(!audit_lines(&s.root)
        .iter()
        .any(|l| l["event"] == "exec_start" && l["decision"] == "allowed"));
}

#[test]
fn queue_full_global_and_per_socket() {
    let mut s = setup();
    let host = s.root.paths().agent_sock();
    let cwd = test_cwd();
    let cwd = cwd.to_str().unwrap();

    // Per-socket cap (2) on the host socket.
    let mut h1 = raw_exec(&host, &["dump"], cwd);
    expect_pending(&mut h1);
    let mut h2 = raw_exec(&host, &["dump"], cwd);
    expect_pending(&mut h2);
    let msg = assert_denied(
        finish(raw_exec(&host, &["dump"], cwd)),
        DenyCode::ApprovalQueueFull,
    );
    assert!(msg.contains("socket"), "{msg}");

    // Another socket still fits under the global cap (3)...
    let mut n1 = raw_exec(&s.root.named_sock(), &["dump"], "/workspace");
    expect_pending(&mut n1);
    // ...which is then full for everyone.
    assert_denied(
        finish(raw_exec(&s.root.named_sock(), &["dump"], "/workspace")),
        DenyCode::ApprovalQueueFull,
    );
    assert_eq!(pending_count(&s.root), 3);
    let lines = audit_lines(&s.root);
    assert_eq!(
        lines
            .iter()
            .filter(|l| l["event"] == "exec_start" && l["code"] == "approval_queue_full")
            .count(),
        2,
        "{lines:?}"
    );

    for item in list(&mut s.admin) {
        match resolve(&mut s.admin, &item.id, false) {
            DaemonMsg::Ok => {}
            other => panic!("deny failed: {other:?}"),
        }
    }
    for a in [h1, h2, n1] {
        assert_denied(finish(a), DenyCode::ApprovalDenied);
    }
    assert_eq!(pending_count(&s.root), 0);
}

#[test]
fn subscribe_snapshot_contains_config_digests() {
    let s = setup();
    let content = b"name = \"shop\"\n";
    std::fs::write(s.project.join("wrangler.toml"), content).unwrap();
    let shim = spawn_shim(&s.root, &s.project, &["exit", "7"]);
    let mut admin = auth(&s.root);
    wait_pending(&mut admin, 1);

    let (mut sub, snapshot) = subscribe(&s.root);
    assert_eq!(snapshot.len(), 1);
    let v = &snapshot[0];
    let digests: BTreeMap<String, Option<String>> = v
        .config_digests
        .iter()
        .map(|d| (d.path.clone(), d.digest.clone()))
        .collect();
    let path = |name: &str| s.project.join(name).display().to_string();
    assert_eq!(v.config_digests.len(), 6, "{:?}", v.config_digests);
    assert_eq!(
        digests[&path("wrangler.toml")],
        Some(hex_lower(blake3::hash(content).as_bytes()))
    );
    for absent in [
        "wrangler.json",
        "wrangler.jsonc",
        ".git/config",
        ".env",
        ".dev.vars",
    ] {
        assert_eq!(digests[&path(absent)], None, "{absent}");
    }
    assert!(v
        .config_digests
        .iter()
        .all(|d| !d.changed_since_last_approval));

    // Unknown ids are reported inline; the watch stream stays open.
    sub.send(&ClientMsg::Approve {
        id: "ZZZZZZZZ".into(),
    })
    .unwrap();
    match sub.recv().unwrap() {
        DaemonMsg::Error { code, .. } => assert_eq!(code, ErrorCode::ApprovalNotFound),
        other => panic!("unexpected {other:?}"),
    }

    // Approve inline on the watch connection and follow the exec.
    sub.send(&ClientMsg::Approve { id: v.id.clone() }).unwrap();
    let (mut ok, mut resolved, mut started, mut finished) = (false, false, None, false);
    while !(ok && resolved && finished) {
        match sub.recv().unwrap() {
            DaemonMsg::Ok => ok = true,
            DaemonMsg::ApprovalResolved {
                id,
                outcome,
                tool,
                resolved_by,
            } => {
                assert_eq!(id, v.id);
                assert_eq!(outcome, ApprovalOutcome::Approved);
                assert_eq!(tool.as_deref(), Some("fake"));
                assert_eq!(resolved_by.as_deref(), Some("admin"));
                resolved = true;
            }
            DaemonMsg::ExecStarted { exec_id, tool } => {
                assert_eq!(tool, "fake");
                started = Some(exec_id);
            }
            DaemonMsg::ExecFinished {
                exec_id,
                code,
                signal,
                tool,
            } => {
                assert_eq!(Some(&exec_id), started.as_ref());
                assert_eq!(tool.as_deref(), Some("fake"));
                assert_eq!(code, Some(7));
                assert_eq!(signal, None);
                finished = true;
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_exit(&shim_output(shim), 7);

    // A config file changed since the last approval is flagged.
    std::fs::write(s.project.join("wrangler.toml"), b"name = \"other\"\n").unwrap();
    let shim = spawn_shim(&s.root, &s.project, &["exit", "0"]);
    let v = match sub.recv().unwrap() {
        DaemonMsg::ApprovalRequested { approval } => approval,
        other => panic!("unexpected {other:?}"),
    };
    for d in &v.config_digests {
        assert_eq!(
            d.changed_since_last_approval,
            d.path == path("wrangler.toml"),
            "{d:?}"
        );
    }
    sub.send(&ClientMsg::Deny { id: v.id.clone() }).unwrap();
    let mut ok = false;
    let mut resolved = false;
    while !(ok && resolved) {
        match sub.recv().unwrap() {
            DaemonMsg::Ok => ok = true,
            DaemonMsg::ApprovalResolved { outcome, .. } => {
                assert_eq!(outcome, ApprovalOutcome::Denied);
                resolved = true;
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_shim_denied(&shim_output(shim), 126, "approval_denied");
}

// ---------------------------------------------------------------------------
// Operator CLI on a pseudo-terminal (T5.4).
// ---------------------------------------------------------------------------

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
        let slave = std::fs::OpenOptions::new()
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

/// An interactive `pvault` run on a PTY: everything the child writes to the
/// terminal is collected; `expect` waits for text past the last match.
struct PtySession {
    child: Option<Child>,
    master: std::fs::File,
    slave: Option<std::fs::File>,
    seen: Arc<Mutex<Vec<u8>>>,
    from: usize,
}

impl PtySession {
    /// `pvault <args>`; with `stdout_on_tty` stdout is the PTY too (as for an
    /// operator at a terminal), else it is piped.
    fn spawn(root: &TestRoot, args: &[&str], stdout_on_tty: bool) -> Self {
        let pty = Pty::open();
        let mut cmd = pvault(root);
        cmd.args(args).stdin(Stdio::null()).stderr(Stdio::piped());
        if stdout_on_tty {
            cmd.stdout(Stdio::from(pty.slave.try_clone().unwrap()));
        } else {
            cmd.stdout(Stdio::piped());
        }
        pty.attach(&mut cmd);
        let child = cmd.spawn().unwrap();
        // The parent keeps the slave open until the child exits: otherwise the
        // master reads EIO in the window before the child opens `/dev/tty`.
        let Pty { master, slave } = pty;
        let seen = Arc::new(Mutex::new(Vec::<u8>::new()));
        let mut reader = master.try_clone().unwrap();
        let seen_r = Arc::clone(&seen);
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            while let Ok(n) = reader.read(&mut buf) {
                if n == 0 {
                    break;
                }
                seen_r.lock().unwrap().extend_from_slice(&buf[..n]);
            }
        });
        Self {
            child: Some(child),
            master,
            slave: Some(slave),
            seen,
            from: 0,
        }
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.seen.lock().unwrap()).into_owned()
    }

    /// Waits (30 s) for `needle` after the previous match; returns the
    /// terminal text from the previous match up to and including it.
    #[track_caller]
    fn expect(&mut self, needle: &str) -> String {
        let end = Instant::now() + Duration::from_secs(30);
        loop {
            let text = self.text();
            if let Some(i) = text.get(self.from..).and_then(|t| t.find(needle)) {
                let chunk = text[self.from..self.from + i + needle.len()].to_owned();
                self.from += i + needle.len();
                return chunk;
            }
            let exited = self.child.as_mut().unwrap().try_wait().unwrap().is_some();
            if Instant::now() >= end || exited {
                let out = output_with_timeout(self.child.take().unwrap(), Duration::from_secs(5));
                panic!(
                    "no {needle:?} on the tty: tty={:?} exit={} stdout={} stderr={}",
                    text.get(self.from..).unwrap_or(&text),
                    out.status,
                    stdout_of(&out),
                    stderr_of(&out)
                );
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Waits (30 s) for `needle` anywhere in the transcript, without moving
    /// the `expect` cursor (for lines whose order relative to others is not
    /// fixed, e.g. an `ok` reply vs. a stream event).
    #[track_caller]
    fn wait_for(&mut self, needle: &str) {
        let end = Instant::now() + Duration::from_secs(30);
        while !self.text().contains(needle) {
            let exited = self.child.as_mut().unwrap().try_wait().unwrap().is_some();
            if Instant::now() >= end || exited {
                panic!("no {needle:?} on the tty: tty={:?}", self.text());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn send_line(&mut self, line: &str) {
        self.master
            .write_all(format!("{line}\n").as_bytes())
            .unwrap();
    }

    /// Waits for the child to exit; returns its output and the full transcript.
    fn finish(mut self) -> (Output, String) {
        let out = output_with_timeout(self.child.take().unwrap(), Duration::from_secs(60));
        drop(self.slave.take());
        // Let the reader thread drain what is still buffered in the master.
        std::thread::sleep(Duration::from_millis(50));
        (out, self.text())
    }
}

impl Drop for PtySession {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

const PROMPT: &str = "[a]pprove / [d]eny / [s]kip: ";

/// `pvault watch` on a PTY, authenticated, with its snapshot printed.
fn start_watch(root: &TestRoot) -> PtySession {
    let mut w = PtySession::spawn(root, &["watch"], true);
    w.expect("Password: ");
    w.send_line(PASSWORD);
    w
}

/// A one-shot `pvault <args>` on a PTY answering the password prompt.
fn run_cli_pty(root: &TestRoot, args: &[&str]) -> (Output, String) {
    let mut s = PtySession::spawn(root, args, false);
    s.expect("Password: ");
    s.send_line(PASSWORD);
    s.finish()
}

#[track_caller]
fn assert_cli_ok(out: &Output) {
    assert!(
        out.status.success(),
        "status {:?}; stdout={} stderr={}",
        out.status,
        stdout_of(out),
        stderr_of(out)
    );
}

#[test]
fn watch_receives_snapshot_and_approves_full_duplex() {
    let mut s = setup();
    // Already pending when `watch` starts: delivered in the snapshot.
    let shim = spawn_shim(&s.root, &s.project, &["dump", "snap"]);
    let id = wait_pending(&mut s.admin, 1)[0].id.clone();
    let mut w = start_watch(&s.root);
    let shown = w.expect(PROMPT);
    assert!(shown.contains(&format!("approval {id}")), "{shown}");
    assert!(shown.contains("argv[1]: snap"), "{shown}");
    assert!(shown.contains("FAKE_TOKEN=secret:tok"), "{shown}");
    assert!(!shown.contains(TOK), "{shown}");
    w.send_line("a");
    w.expect(&format!("approved {id}"));
    w.wait_for(&format!("approval {id}: approved"));
    w.wait_for("finished: code=0");
    let out = shim_output(shim);
    assert_exit(&out, 0);
    assert!(stdout_of(&out).contains("snap"));

    // Requested while `watch` idles on the daemon stream: a live event.
    let shim = spawn_shim(&s.root, &s.project, &["exit", "3"]);
    let id2 = wait_pending(&mut s.admin, 1)[0].id.clone();
    assert_ne!(id, id2);
    let shown = w.expect(PROMPT);
    assert!(shown.contains(&format!("approval {id2}")), "{shown}");
    assert!(shown.contains("argv[0]: exit"), "{shown}");
    w.send_line("approve");
    w.expect(&format!("approved {id2}"));
    w.wait_for("finished: code=3");
    assert_exit(&shim_output(shim), 3);
    wait_approval_entry(&s.root, "approved");

    lock(&s.root);
    w.expect("vault locked — exiting");
    let (out, tty) = w.finish();
    assert_cli_ok(&out);
    assert!(!tty.contains(PASSWORD), "password echoed: {tty}");
    assert!(!tty.contains(TOK), "secret shown: {tty}");
}

#[test]
fn watch_denies() {
    let s = setup();
    let mut w = start_watch(&s.root);
    // Snapshot is empty: nothing is prompted until an approval arrives.
    std::thread::sleep(Duration::from_millis(300));
    assert!(!w.text().contains(PROMPT), "{}", w.text());

    let shim = spawn_shim(&s.root, &s.project, &["dump"]);
    let shown = w.expect(PROMPT);
    let id = shown
        .lines()
        .find_map(|l| l.trim().strip_prefix("approval "))
        .expect("approval id")
        .trim()
        .to_owned();
    w.send_line("d");
    w.expect(&format!("denied {id}"));
    w.wait_for(&format!("approval {id}: denied"));
    assert_shim_denied(&shim_output(shim), 126, "approval_denied");
    wait_approval_entry(&s.root, "denied");

    // Skipping leaves it pending; the lock then cancels it.
    let shim = spawn_shim(&s.root, &s.project, &["dump"]);
    w.expect(PROMPT);
    w.send_line("s");
    w.expect("skipped");
    assert_eq!(pending_count(&s.root), 1);
    lock(&s.root);
    w.expect("vault locked — exiting");
    let (out, _) = w.finish();
    assert_cli_ok(&out);
    assert_shim_denied(&shim_output(shim), 125, "vault_locked");
}

#[test]
fn watch_displays_escaped_ansi() {
    let mut s = setup();
    let shim = spawn_shim(&s.root, &s.project, &["dump", "\x1b[2J"]);
    let id = wait_pending(&mut s.admin, 1)[0].id.clone();
    let mut w = start_watch(&s.root);
    let shown = w.expect(PROMPT);
    assert!(shown.contains(&format!("approval {id}")), "{shown}");
    assert!(shown.contains("argv[1]: \\x1b[2J"), "{shown:?}");
    w.send_line("d");
    w.expect(&format!("denied {id}"));
    assert_shim_denied(&shim_output(shim), 126, "approval_denied");
    lock(&s.root);
    w.expect("vault locked — exiting");
    let (out, tty) = w.finish();
    assert_cli_ok(&out);
    assert!(tty.contains("\\x1b[2J"), "{tty:?}");
    assert!(
        !tty.contains("\x1b[2J"),
        "raw escape reached the tty: {tty:?}"
    );
}

#[test]
fn cli_approve_and_deny_one_shot() {
    let mut s = setup();
    let (out, _) = run_cli_pty(&s.root, &["pending"]);
    assert_cli_ok(&out);
    assert_eq!(stdout_of(&out), "no pending approvals\n");

    // pending + approve.
    let shim = spawn_shim(&s.root, &s.project, &["exit", "5"]);
    let id = wait_pending(&mut s.admin, 1)[0].id.clone();
    let (out, tty) = run_cli_pty(&s.root, &["pending"]);
    assert_cli_ok(&out);
    let listed = stdout_of(&out);
    assert!(listed.contains(&format!("approval {id}")), "{listed}");
    assert!(listed.contains("argv[0]: exit"), "{listed}");
    assert!(listed.contains("FAKE_TOKEN=secret:tok"), "{listed}");
    assert!(!tty.contains(PASSWORD));
    let (out, _) = run_cli_pty(&s.root, &["approve", &id]);
    assert_cli_ok(&out);
    assert_eq!(stdout_of(&out), format!("approved {id}\n"));
    assert_exit(&shim_output(shim), 5);

    // deny.
    let shim = spawn_shim(&s.root, &s.project, &["dump"]);
    let id = wait_pending(&mut s.admin, 1)[0].id.clone();
    let (out, _) = run_cli_pty(&s.root, &["deny", &id]);
    assert_cli_ok(&out);
    assert_eq!(stdout_of(&out), format!("denied {id}\n"));
    assert_shim_denied(&shim_output(shim), 126, "approval_denied");

    // A resolved / unknown id fails cleanly.
    let (out, _) = run_cli_pty(&s.root, &["approve", &id]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
    assert!(
        stderr_of(&out).contains("approval_not_found"),
        "{}",
        stderr_of(&out)
    );
    assert!(stdout_of(&out).is_empty());
}
