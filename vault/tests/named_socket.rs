//! Named agent sockets and Mode C containment (T4.8): a workspace-pinned
//! `run/sockets/<name>/agent.sock` is bound only from a verified global
//! policy (unlock / `policy_commit`), survives `lock`, is unbound when it
//! leaves the policy, and every exec on it is evaluated in Mode C.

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
    ClientMsg, DaemonMsg, DenyCode, ExecMode, ExecRequest, Role,
};
use pentimento_agent_vault::paths::PvPaths;
use pentimento_agent_vault::policy::sign::{read_top_level_version, sign_policy, PolicyScope};
use pentimento_agent_vault::vault::format::{
    client_mac, derive_keys, derive_root, open_vault, parse_header, read_vault_file, KdfId,
};
use pentimento_agent_vault::vault::store::VaultBody;
use pentimento_agent_vault::{hex_decode, hex_lower};
use pentimento_core::{SigningAlgorithm, SigningSecretKey};

const BIN: &str = env!("CARGO_BIN_EXE_pentimento-agent-vault");
const FAKE: &str = env!("CARGO_BIN_EXE_pvault-fake-tool");
const PASSWORD: &str = "named socket password";
const SOCK: &str = "box";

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
            .prefix("pv-ns")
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

    /// The canonical pinned workspace `<home>/src/proj`.
    fn project(&self) -> PathBuf {
        let dir = self.user_home.join("src").join("proj");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::canonicalize(&dir).unwrap()
    }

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
            client: "named-socket-test".into(),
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

/// Unlocks the vault; returns the authenticated admin connection.
fn unlock(root: &TestRoot) -> Conn {
    let mut c = Conn::hello(&root.paths().admin_sock(), Role::Admin).unwrap();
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

/// `policy_sign` + `policy_sign_confirm` + write + `policy_commit` of a new
/// global policy over the authenticated admin connection `c`.
fn commit_global(root: &TestRoot, c: &mut Conn, text: &str) {
    c.send(&ClientMsg::PolicySign {
        scope: "global".into(),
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
    let paths = root.paths();
    fs_io::write_atomic(&paths.policy_toml(), text.as_bytes(), 0o600, true).unwrap();
    fs_io::write_atomic(&paths.policy_sig(), sig_text.as_bytes(), 0o600, true).unwrap();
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

fn tool_section(name: &str, exec: &Path, extra: &str) -> String {
    format!(
        "[tools.{name}]\nexec = \"{}\"\nsha256 = \"{}\"\n{extra}\n",
        exec.display(),
        sha256_hex(exec)
    )
}

/// Every tool the tests use plus (optionally) the `box` named socket.
fn policy_text(root: &TestRoot, version: u64, with_socket: bool) -> String {
    let fake = tool_copy(root, "fake");
    let other = tool_copy(root, "other");
    let gh = tool_copy(root, "gh");
    let aws = tool_copy(root, "aws");
    let project = root.project();
    let mut text =
        format!("schema = 1\nversion = {version}\n\n[settings]\nexec_timeout_secs = 60\nnotify = \"off\"\n\n");
    text.push_str(&tool_section(
        "fake",
        &fake,
        "\n[tools.fake.args]\nallow_prefixes = [[\"dump\"], [\"api\"]]\n\
         path_exempt_prefixes = [[\"api\"]]\n",
    ));
    text.push_str(&tool_section(
        "other",
        &other,
        "\n[tools.other.args]\nallow_prefixes = [[\"dump\"]]\n",
    ));
    text.push_str(&tool_section(
        "gh",
        &gh,
        "preset = \"gh\"\n\n[tools.gh.env]\nGH_REPO = \"owner/shop\"\n",
    ));
    text.push_str(&tool_section("aws", &aws, "preset = \"aws\"\n"));
    if with_socket {
        text.push_str(&format!(
            "[[agent_sockets]]\nname = \"{SOCK}\"\nworkspace = \"{}\"\n\
             container_root = \"/workspace\"\ntools = [\"fake\", \"gh\", \"aws\"]\n",
            project.display()
        ));
    }
    text
}

/// A ready vault with the `box` socket configured, daemon running, unlocked.
/// Fields drop in order: the daemon stops before its directory is removed.
struct Setup {
    admin: Conn,
    daemon: DaemonGuard,
    project: PathBuf,
    root: TestRoot,
}

fn setup() -> Setup {
    let root = TestRoot::new();
    init_fast(&root);
    let project = root.project();
    sign_offline(&root, PolicyScope::Global, &policy_text(&root, 2, true));
    let daemon = start_daemon(&root);
    let admin = unlock(&root);
    Setup {
        admin,
        daemon,
        project,
        root,
    }
}

/// Outcome of one raw named-socket exec.
#[derive(Debug)]
enum Outcome {
    Denied(DenyCode, String),
    Exited {
        code: Option<i32>,
        stdout: String,
        stderr: String,
    },
}

/// A raw agent `exec` on the named socket at `sock`.
fn raw_exec_at(sock: &Path, tool: &str, argv: &[&str], cwd: &str) -> Outcome {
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
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    loop {
        let frame = match a.reader.read_frame(IdlePolicy::Deadline) {
            Ok(Some(f)) => f,
            Ok(None) => panic!("eof before exited/denied"),
            Err(e) => panic!("read failed: {e}"),
        };
        match frame.ty {
            FrameType::Stdout => stdout.extend_from_slice(&frame.body),
            FrameType::Stderr => stderr.extend_from_slice(&frame.body),
            FrameType::Control => match parse_control::<DaemonMsg>(&frame).unwrap() {
                DaemonMsg::Started => {
                    write_frame(&mut a.stream, FrameType::StdinEof, &[]).unwrap();
                }
                DaemonMsg::Denied { code, message } => return Outcome::Denied(code, message),
                DaemonMsg::Exited { code, .. } => {
                    return Outcome::Exited {
                        code,
                        stdout: String::from_utf8_lossy(&stdout).into_owned(),
                        stderr: String::from_utf8_lossy(&stderr).into_owned(),
                    }
                }
                other => panic!("unexpected {other:?}"),
            },
            other => panic!("unexpected frame {other:?}"),
        }
    }
}

fn raw_exec(root: &TestRoot, tool: &str, argv: &[&str], cwd: &str) -> Outcome {
    raw_exec_at(&root.named_sock(), tool, argv, cwd)
}

/// The fake tool's JSON dump of an allowed exec.
#[track_caller]
fn dump(o: Outcome) -> serde_json::Value {
    match o {
        Outcome::Exited {
            code: Some(0),
            stdout,
            stderr,
        } => serde_json::from_str(stdout.trim_end())
            .unwrap_or_else(|e| panic!("bad dump ({e}): {stdout}; stderr={stderr}")),
        other => panic!("expected a successful exec, got {other:?}"),
    }
}

fn env_of(d: &serde_json::Value) -> BTreeMap<String, String> {
    d["env"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_owned()))
        .collect()
}

#[track_caller]
fn assert_denied(o: Outcome, want: DenyCode) {
    match o {
        Outcome::Denied(code, msg) => assert_eq!(code, want, "{msg}"),
        other => panic!("expected {want:?}, got {other:?}"),
    }
}

fn sock_exists(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok()
}

// ---------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------

#[test]
fn unlock_binds_named_socket_and_survives_lock_and_restart() {
    let root = TestRoot::new();
    init_fast(&root);
    let project = root.project();
    sign_offline(&root, PolicyScope::Global, &policy_text(&root, 2, true));
    let sock = root.named_sock();
    assert!(sock.as_os_str().len() < 104, "{sock:?}");

    // Startup never binds from the unverified on-disk policy.
    let mut daemon = start_daemon(&root);
    assert!(!sock_exists(&sock), "bound before unlock");
    assert!(UnixStream::connect(&sock).is_err());

    // Bound once the unlock verified the policy.
    let admin = unlock(&root);
    drop(admin);
    assert!(sock_exists(&sock));
    let meta = std::fs::symlink_metadata(&sock).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let dir_meta = std::fs::symlink_metadata(sock.parent().unwrap()).unwrap();
    assert_eq!(dir_meta.permissions().mode() & 0o777, 0o700);
    let d = dump(raw_exec(&root, "fake", &["dump"], "/workspace"));
    assert_eq!(d["cwd"].as_str().unwrap(), project.to_str().unwrap());

    // Stays bound while locked; exec is `vault_locked`.
    lock(&root);
    assert!(sock_exists(&sock));
    assert_denied(
        raw_exec(&root, "fake", &["dump"], "/workspace"),
        DenyCode::VaultLocked,
    );
    // A second unlock keeps the same listener.
    drop(unlock(&root));
    dump(raw_exec(&root, "fake", &["dump"], "/workspace"));

    // A clean stop unlinks the named socket.
    daemon.stop();
    assert!(!sock_exists(&sock), "named socket left behind after stop");

    // After a restart: unbound until unlock, then the same path works.
    let _daemon = start_daemon(&root);
    assert!(!sock_exists(&sock));
    let mut admin = unlock(&root);
    let d = dump(raw_exec(&root, "fake", &["dump"], "/workspace"));
    assert_eq!(d["cwd"].as_str().unwrap(), project.to_str().unwrap());

    // Committing a policy without the socket unbinds it.
    commit_global(&root, &mut admin, &policy_text(&root, 3, false));
    assert!(!sock_exists(&sock), "named socket still bound");
    assert!(UnixStream::connect(&sock).is_err());
    // Committing it back binds it again.
    commit_global(&root, &mut admin, &policy_text(&root, 4, true));
    dump(raw_exec(&root, "fake", &["dump"], "/workspace"));
}

#[test]
fn container_cwd_maps_to_workspace() {
    let s = setup();
    let sub = s.project.join("sub");
    std::fs::create_dir_all(sub.join("deeper")).unwrap();
    let d = dump(raw_exec(&s.root, "fake", &["dump"], "/workspace/sub"));
    assert_eq!(d["cwd"].as_str().unwrap(), sub.to_str().unwrap());
    let d = dump(raw_exec(
        &s.root,
        "fake",
        &["dump"],
        "/workspace/sub/deeper",
    ));
    assert_eq!(
        d["cwd"].as_str().unwrap(),
        sub.join("deeper").to_str().unwrap()
    );
    let d = dump(raw_exec(&s.root, "fake", &["dump"], "/workspace/"));
    assert_eq!(d["cwd"].as_str().unwrap(), s.project.to_str().unwrap());
    // Relative paths inside the workspace are fine.
    std::fs::write(sub.join("m.sql"), b"x").unwrap();
    let d = dump(raw_exec(
        &s.root,
        "fake",
        &["dump", "m.sql", "new/file"],
        "/workspace/sub",
    ));
    assert_eq!(d["argv"], serde_json::json!(["dump", "m.sql", "new/file"]));
    // Host paths are not container paths.
    assert_denied(
        raw_exec(&s.root, "fake", &["dump"], s.project.to_str().unwrap()),
        DenyCode::CwdMismatch,
    );
    assert_denied(
        raw_exec(&s.root, "fake", &["dump"], "/workspace/missing"),
        DenyCode::CwdMismatch,
    );
    assert_denied(
        raw_exec(&s.root, "fake", &["dump"], "workspace/sub"),
        DenyCode::CwdMismatch,
    );
}

#[test]
fn denies_workspace_evil_prefix() {
    let s = setup();
    // A sibling directory whose name extends the workspace name.
    let evil = s.project.with_file_name("proj-evil");
    std::fs::create_dir_all(&evil).unwrap();
    for cwd in ["/workspace-evil", "/workspace-evil/sub", "/workspacex", "/"] {
        assert_denied(
            raw_exec(&s.root, "fake", &["dump"], cwd),
            DenyCode::CwdMismatch,
        );
    }
}

#[test]
fn denies_parentdir_in_cwd_and_args() {
    let s = setup();
    std::fs::create_dir_all(s.project.join("sub")).unwrap();
    for cwd in [
        "/workspace/..",
        "/workspace/../etc",
        "/workspace/sub/..",
        "/workspace/sub/../sub",
    ] {
        assert_denied(
            raw_exec(&s.root, "fake", &["dump"], cwd),
            DenyCode::CwdMismatch,
        );
    }
    for argv in [
        &["dump", ".."][..],
        &["dump", "../proj-evil/x"],
        &["dump", "sub/../x"],
        &["dump", "--file=a/../../x"],
        &["dump", "-Dmissing/../../x"],
        &["dump", "file://../x"],
    ] {
        assert_denied(
            raw_exec(&s.root, "fake", argv, "/workspace/sub"),
            DenyCode::PathTokenDenied,
        );
    }
}

#[test]
fn denies_dangling_symlink_escape() {
    let s = setup();
    let gone = s.root.user_home.join(".ssh-gone");
    std::os::unix::fs::symlink(&gone, s.project.join("escape")).unwrap();
    std::os::unix::fs::symlink("../../../nowhere", s.project.join("rel_escape")).unwrap();
    std::os::unix::fs::symlink("sub/later", s.project.join("inside_dangling")).unwrap();
    for argv in [
        &["dump", "escape"][..],
        &["dump", "escape/authorized_keys"],
        &["dump", "--out=escape/x"],
        &["dump", "rel_escape/x"],
    ] {
        assert_denied(
            raw_exec(&s.root, "fake", argv, "/workspace"),
            DenyCode::PathTokenDenied,
        );
    }
    assert_denied(
        raw_exec(&s.root, "fake", &["dump"], "/workspace/escape"),
        DenyCode::CwdMismatch,
    );
    // A dangling link that stays inside the workspace is allowed.
    dump(raw_exec(
        &s.root,
        "fake",
        &["dump", "inside_dangling/y"],
        "/workspace",
    ));
    assert!(!gone.exists());
}

#[test]
fn denies_bare_symlink_to_home_ssh() {
    let s = setup();
    let ssh = s.root.user_home.join(".ssh");
    std::fs::create_dir_all(&ssh).unwrap();
    std::fs::write(ssh.join("id_rsa"), b"key").unwrap();
    std::os::unix::fs::symlink(&ssh, s.project.join("ssh_link")).unwrap();
    std::fs::create_dir_all(s.project.join("sub")).unwrap();
    std::os::unix::fs::symlink("sub", s.project.join("inner")).unwrap();
    for argv in [
        &["dump", "ssh_link"][..],
        &["dump", "ssh_link/id_rsa"],
        &["dump", "--key=ssh_link"],
        &["dump", "@ssh_link"],
    ] {
        assert_denied(
            raw_exec(&s.root, "fake", argv, "/workspace"),
            DenyCode::PathTokenDenied,
        );
    }
    assert_denied(
        raw_exec(&s.root, "fake", &["dump"], "/workspace/ssh_link"),
        DenyCode::CwdMismatch,
    );
    // In-workspace symlinks stay allowed, as args and as cwd.
    dump(raw_exec(
        &s.root,
        "fake",
        &["dump", "inner/f"],
        "/workspace",
    ));
    let d = dump(raw_exec(&s.root, "fake", &["dump"], "/workspace/inner"));
    assert_eq!(
        d["cwd"].as_str().unwrap(),
        s.project.join("sub").to_str().unwrap()
    );
}

#[test]
fn denies_tilde() {
    let s = setup();
    for argv in [
        &["dump", "~"][..],
        &["dump", "~/"],
        &["dump", "~/.ssh/id_rsa"],
        &["dump", "--key=@~/.ssh/id_rsa"],
        &["dump", "~root/x"],
    ] {
        assert_denied(
            raw_exec(&s.root, "fake", argv, "/workspace"),
            DenyCode::PathTokenDenied,
        );
    }
    // A `~` that is not a prefix is an ordinary character.
    dump(raw_exec(&s.root, "fake", &["dump", "a~b"], "/workspace"));
}

#[test]
fn denies_file_localhost_proc() {
    let s = setup();
    for argv in [
        &["dump", "FILE://localhost/proc/self/environ"][..],
        &["dump", "file://localhost/proc/self/environ"],
        &["dump", "fileb://localhost/sys/kernel/x"],
        &["dump", "file:///dev/stdin"],
        &["dump", "--in=file://localhost/etc/passwd"],
        &["dump", "body=@/proc/self/environ"],
    ] {
        assert_denied(
            raw_exec(&s.root, "fake", argv, "/workspace"),
            DenyCode::PathTokenDenied,
        );
    }
    // A workspace-relative file: URI is fine.
    std::fs::write(s.project.join("m.sql"), b"x").unwrap();
    dump(raw_exec(
        &s.root,
        "fake",
        &["dump", "file://m.sql"],
        "/workspace",
    ));
}

#[test]
fn denies_container_absolute_path() {
    let s = setup();
    std::fs::create_dir_all(s.project.join("sub")).unwrap();
    let host = s.project.join("sub");
    for argv in [
        vec!["dump".to_owned(), "/etc/passwd".to_owned()],
        vec!["dump".to_owned(), "/workspace/sub".to_owned()],
        vec!["dump".to_owned(), "--file=/workspace/sub".to_owned()],
        vec!["dump".to_owned(), "file:/etc/passwd".to_owned()],
        vec!["dump".to_owned(), host.to_str().unwrap().to_owned()],
    ] {
        let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
        assert_denied(
            raw_exec(&s.root, "fake", &argv, "/workspace"),
            DenyCode::PathTokenDenied,
        );
    }
    // The same target as a workspace-relative path is fine.
    dump(raw_exec(&s.root, "fake", &["dump", "sub"], "/workspace"));
}

#[test]
fn api_endpoint_exempt_but_input_denied() {
    let s = setup();
    // An API endpoint after an exempt prefix is not a host path.
    let d = dump(raw_exec(
        &s.root,
        "fake",
        &["api", "/repos/owner/shop/issues"],
        "/workspace",
    ));
    assert_eq!(
        d["argv"],
        serde_json::json!(["api", "/repos/owner/shop/issues"])
    );
    dump(raw_exec(
        &s.root,
        "fake",
        &["api", "--", "/user"],
        "/workspace",
    ));
    for argv in [
        // Option values are never exempt.
        &["api", "/repos/o/r", "--input", "/etc/passwd"][..],
        &["api", "/repos/o/r", "-F", "body=@/etc/passwd"],
        &["api", "--input=/etc/passwd", "/repos/o/r"],
        &["api", "/repos/o/r", "-F", "body=@../x"],
        // Forbidden roots are checked even for exempt tokens.
        &["api", "/proc/self/environ"],
        &["api", "/repos/../etc"],
        // No exempt prefix: leading `/` is a container-absolute path.
        &["dump", "/repos/o/r"],
    ] {
        assert_denied(
            raw_exec(&s.root, "fake", argv, "/workspace"),
            DenyCode::PathTokenDenied,
        );
    }
}

#[test]
fn host_registered_ancestor_manifest_applies() {
    let s = setup();
    let src = std::fs::canonicalize(s.root.user_home.join("src")).unwrap();
    let manifest = format!(
        "schema = 1\nversion = 1\nworkspace = \"{}\"\n\n[tools.fake.env]\nANCESTOR_NOTE = \"from-src\"\n",
        src.display()
    );
    sign_offline(&s.root, PolicyScope::Project(src.clone()), &manifest);

    // Unregistered host directories above the workspace are not consulted.
    let env = env_of(&dump(raw_exec(&s.root, "fake", &["dump"], "/workspace")));
    assert!(!env.contains_key("ANCESTOR_NOTE"), "{env:?}");

    // Register it from the host: a Mode H exec in `src` commits its counter.
    let out = {
        let mut cmd = pvault(&s.root);
        cmd.current_dir(&src)
            .args(["shim", "fake", "--", "dump"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        assert!(wait_with_timeout(&mut child, Duration::from_secs(60)).is_some());
        child.wait_with_output().unwrap()
    };
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let host_dump: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim_end()).unwrap();
    assert_eq!(env_of(&host_dump)["ANCESTOR_NOTE"], "from-src");

    // Now the registered host-side ancestor applies in Mode C too.
    let env = env_of(&dump(raw_exec(&s.root, "fake", &["dump"], "/workspace")));
    assert_eq!(env["ANCESTOR_NOTE"], "from-src");

    // Removing the registered manifest fails closed rather than stripping it.
    std::fs::remove_file(src.join(".pvault.toml")).unwrap();
    std::fs::remove_file(src.join(".pvault.toml.sig")).unwrap();
    assert_denied(
        raw_exec(&s.root, "fake", &["dump"], "/workspace"),
        DenyCode::ManifestMissing,
    );
}

#[test]
fn tool_outside_socket_tools_denied() {
    let s = setup();
    // Configured globally (and fine on the host socket) but not on `box`.
    assert_denied(
        raw_exec(&s.root, "other", &["dump"], "/workspace"),
        DenyCode::ToolNotConfigured,
    );
    // Checked before the cwd.
    assert_denied(
        raw_exec(&s.root, "other", &["dump"], "/elsewhere"),
        DenyCode::ToolNotConfigured,
    );
    assert_denied(
        raw_exec(&s.root, "nope", &["dump"], "/workspace"),
        DenyCode::ToolNotConfigured,
    );
    dump(raw_exec(&s.root, "fake", &["dump"], "/workspace"));
}

#[test]
fn gh_mode_c_git_dir_nonexistent() {
    let s = setup();
    let d = dump(raw_exec(&s.root, "gh", &["status"], "/workspace"));
    assert_eq!(d["argv"], serde_json::json!(["status"]));
    let env = env_of(&d);
    assert_eq!(env["GIT_DIR"], "/nonexistent");
    assert_eq!(env["GIT_CEILING_DIRECTORIES"], "/");
    assert_eq!(env["GH_REPO"], "owner/shop");
}

#[test]
fn aws_mode_c_recursive_denied() {
    let s = setup();
    std::fs::create_dir_all(s.project.join("dist")).unwrap();
    for argv in [
        &["s3", "cp", "--recursive", "dist", "s3://bucket/x"][..],
        &["s3", "cp", "dist", "s3://bucket/x", "--recursive"],
        &["s3", "cp", "--follow-symlinks", "dist", "s3://bucket/x"],
    ] {
        assert_denied(
            raw_exec(&s.root, "aws", argv, "/workspace"),
            DenyCode::ArgDenied,
        );
    }
    let d = dump(raw_exec(&s.root, "aws", &["s3", "ls"], "/workspace"));
    assert_eq!(d["argv"], serde_json::json!(["s3", "ls"]));
}

#[test]
fn wrangler_mode_c_deploy_denied() {
    let mut s = setup();
    let mut text = policy_text(&s.root, 3, true).replace(
        "tools = [\"fake\", \"gh\", \"aws\"]",
        "tools = [\"fake\", \"gh\", \"aws\", \"wrangler\"]",
    );
    assert!(text.contains("tools = [\"fake\", \"gh\", \"aws\", \"wrangler\"]"));
    text.push('\n');
    text.push_str(&tool_section(
        "wrangler",
        &tool_copy(&s.root, "wrangler"),
        "preset = \"wrangler\"\n",
    ));
    commit_global(&s.root, &mut s.admin, &text);
    match raw_exec(&s.root, "wrangler", &["deploy"], "/workspace") {
        Outcome::Denied(code, msg) => {
            assert_eq!(code, DenyCode::ArgDenied);
            assert!(msg.contains("deny_prefixes: deploy"), "{msg}");
        }
        other => panic!("expected arg_denied, got {other:?}"),
    }
    let d = dump(raw_exec(
        &s.root,
        "wrangler",
        &["deployments", "list"],
        "/workspace",
    ));
    assert_eq!(d["argv"], serde_json::json!(["deployments", "list"]));
}

#[test]
fn aws_mode_c_cloudformation_package_denied() {
    let s = setup();
    match raw_exec(
        &s.root,
        "aws",
        &[
            "cloudformation",
            "package",
            "--template-file",
            "t.yaml",
            "--s3-bucket",
            "b",
        ],
        "/workspace",
    ) {
        Outcome::Denied(code, msg) => {
            assert_eq!(code, DenyCode::ArgDenied);
            assert!(
                msg.contains("deny_prefixes: cloudformation package"),
                "{msg}"
            );
        }
        other => panic!("expected arg_denied, got {other:?}"),
    }
    let d = dump(raw_exec(
        &s.root,
        "aws",
        &["cloudformation", "describe-stacks"],
        "/workspace",
    ));
    assert_eq!(
        d["argv"],
        serde_json::json!(["cloudformation", "describe-stacks"])
    );
}

#[test]
fn gh_run_download_requires_approval_in_mode_c() {
    let mut s = setup();
    // `gh run download` waits for operator approval, then runs.
    let mut a = Conn::hello(&s.root.named_sock(), Role::Agent).unwrap();
    a.send(&ClientMsg::Exec(ExecRequest {
        mode: ExecMode::BrokeredExec,
        tool: "gh".into(),
        argv: vec!["run".into(), "download".into(), "1".into()],
        cwd: "/workspace".into(),
        env: BTreeMap::new(),
        stdin: false,
    }))
    .unwrap();
    let id = match a.recv().unwrap() {
        DaemonMsg::PendingApproval { approval_id, .. } => approval_id,
        other => panic!("expected pending_approval, got {other:?}"),
    };
    s.admin.send(&ClientMsg::ApprovalsList).unwrap();
    match s.admin.recv().unwrap() {
        DaemonMsg::ApprovalsReply { items } => {
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].id, id);
            assert_eq!(items[0].socket, SOCK);
            assert_eq!(items[0].cwd, s.project.display().to_string());
        }
        other => panic!("unexpected {other:?}"),
    }
    s.admin.send(&ClientMsg::Approve { id }).unwrap();
    assert!(matches!(s.admin.recv().unwrap(), DaemonMsg::Ok));
    let mut stdout = Vec::new();
    let code = loop {
        let frame = a.reader.read_frame(IdlePolicy::Deadline).unwrap().unwrap();
        match frame.ty {
            FrameType::Stdout => stdout.extend_from_slice(&frame.body),
            FrameType::Stderr => {}
            FrameType::Control => match parse_control::<DaemonMsg>(&frame).unwrap() {
                DaemonMsg::Started => {}
                DaemonMsg::Exited { code, .. } => break code,
                other => panic!("unexpected {other:?}"),
            },
            other => panic!("unexpected frame {other:?}"),
        }
    };
    assert_eq!(code, Some(0), "{}", String::from_utf8_lossy(&stdout));
    let d: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&stdout).trim_end()).unwrap();
    assert_eq!(d["argv"], serde_json::json!(["run", "download", "1"]));
    // Other `run` subcommands need no approval.
    dump(raw_exec(&s.root, "gh", &["run", "list"], "/workspace"));
    // Keep the guard and admin connection alive until here.
    drop(s.admin);
    drop(s.daemon);
}

#[test]
fn home_inherit_tool_refused_on_named_socket() {
    let mut s = setup();
    let text = policy_text(&s.root, 3, true).replace(
        "preset = \"aws\"\n",
        "preset = \"aws\"\nhome = \"inherit\"\n",
    );
    assert!(text.contains("home = \"inherit\""));
    commit_global(&s.root, &mut s.admin, &text);
    match raw_exec(&s.root, "aws", &["s3", "ls"], "/workspace") {
        Outcome::Denied(code, msg) => {
            assert_eq!(code, DenyCode::ModeUnsupported);
            assert!(
                msg.contains(
                    "tool 'aws' has home = \"inherit\", which is not allowed on an agent socket"
                ),
                "{msg}"
            );
        }
        other => panic!("expected mode_unsupported, got {other:?}"),
    }
    let out = {
        let mut cmd = pvault(&s.root);
        cmd.current_dir(&s.project)
            .args(["shim", "aws", "--", "s3", "ls"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        assert!(wait_with_timeout(&mut child, Duration::from_secs(60)).is_some());
        child.wait_with_output().unwrap()
    };
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
