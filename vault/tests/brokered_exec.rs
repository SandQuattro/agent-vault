//! Brokered exec end to end (T4.7): the agent socket exec flow, the shim
//! client (`pvault shim` and `argv[0]` dispatch), output scrubbing, exit-code
//! mapping, signals, timeouts, the concurrency cap and audit entries.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, ExitStatus, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use pentimento_agent_vault::fs_io;
use pentimento_agent_vault::ipc::frame::{
    parse_control, write_control, write_frame, FrameReader, FrameType, IdlePolicy,
};
use pentimento_agent_vault::ipc::proto::{
    ClientMsg, DaemonMsg, DenyCode, ExecMode, ExecRequest, Role,
};
use pentimento_agent_vault::paths::PvPaths;
use pentimento_agent_vault::policy::presets::BASE_HARDENING_ENV;
use pentimento_agent_vault::policy::sign::{sign_policy, PolicyScope};
use pentimento_agent_vault::vault::format::{
    client_mac, derive_keys, derive_root, open_vault, parse_header, read_vault_file, KdfId,
};
use pentimento_agent_vault::vault::store::VaultBody;
use pentimento_agent_vault::{hex_decode, hex_lower};
use pentimento_core::{SigningAlgorithm, SigningSecretKey};
use sha2::{Digest, Sha256};

const BIN: &str = env!("CARGO_BIN_EXE_pentimento-agent-vault");
const FAKE: &str = env!("CARGO_BIN_EXE_pvault-fake-tool");
const PASSWORD: &str = "brokered exec password";
/// A secret value exercising every scrubber encoding.
const TOK: &str = "p@s \"w/o\"\r\n\t\u{1}\\??>~\u{e9}!x";
/// A secret value that is safe as a plain argv token.
const ARG_SECRET: &str = "zq9-argsecret-77abc";
/// Every `--enc` of `pvault-fake-tool`.
const ENCODINGS: [&str; 13] = [
    "raw",
    "json",
    "percent",
    "percent-lower",
    "form",
    "b64",
    "b64-nopad",
    "b64url",
    "b64url-nopad",
    "hex",
    "hex-upper",
    "b64-embed1",
    "b64-embed2",
];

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
        let dir = tempfile::Builder::new()
            .prefix("pv")
            .tempdir_in("/tmp")
            .unwrap();
        let user_home = dir.path().join("h");
        std::fs::create_dir(&user_home).unwrap();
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

    /// A canonical project directory under the user's home.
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
}

/// The multi-call binary with a scrubbed environment.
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
        }
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

fn start_daemon_env(root: &TestRoot, env: &[(&str, &str)]) -> DaemonGuard {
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

fn start_daemon(root: &TestRoot) -> DaemonGuard {
    start_daemon_env(root, &[])
}

struct Conn {
    stream: UnixStream,
    reader: FrameReader,
}

impl Conn {
    fn connect(path: &Path) -> std::io::Result<Self> {
        let stream = UnixStream::connect(path)?;
        let reader = FrameReader::with_timeout(stream.try_clone()?, Duration::from_secs(20));
        Ok(Self { stream, reader })
    }

    fn hello(path: &Path, role: Role) -> Result<Self, String> {
        let mut c = Conn::connect(path).map_err(|e| e.to_string())?;
        c.send(&ClientMsg::Hello {
            proto: 1,
            role,
            client: "brokered-exec-test".into(),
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
fn unlock(root: &TestRoot, ttl_secs: u64) -> Conn {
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
        ttl_secs,
    })
    .unwrap();
    write_frame(&mut c.stream, FrameType::RootKey, root_key.as_bytes()).unwrap();
    match c.recv().unwrap() {
        DaemonMsg::AuthOk { .. } => c,
        other => panic!("unlock failed: {other:?}"),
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

/// Signs `text` as the global policy with the vault's key (offline).
fn sign_policy_offline(root: &TestRoot, text: &str) {
    let paths = root.paths();
    let file = read_vault_file(&paths.vault_pv()).unwrap();
    let header = parse_header(&file).unwrap();
    let rk = derive_root(PASSWORD, &header.salt, header.kdf_id).unwrap();
    let opened = open_vault(&file, rk).unwrap();
    let body = VaultBody::decode(&opened.body_plain).unwrap();
    let sk = SigningSecretKey::from_seed(SigningAlgorithm::MlDsa87, *body.signer_seed);
    let scope = PolicyScope::Global;
    let version =
        pentimento_agent_vault::policy::sign::read_top_level_version(text.as_bytes()).unwrap();
    let sig = sign_policy(
        &sk,
        &scope,
        text.as_bytes(),
        version,
        &mut getrandom::SysRng,
    )
    .unwrap();
    let (policy_path, sig_path) = scope.files(&paths);
    fs_io::write_atomic(&policy_path, text.as_bytes(), 0o600, true).unwrap();
    fs_io::write_atomic(&sig_path, sig.as_bytes(), 0o600, true).unwrap();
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

/// `[tools.fake]` for the fake tool with `FAKE_TOKEN = secret:tok`.
fn fake_tool_section(exec: &Path) -> String {
    format!(
        "[tools.fake]\nexec = \"{}\"\nsha256 = \"{}\"\n\n[tools.fake.env]\nFAKE_TOKEN = \"secret:tok\"\n\n\
         [tools.fake.args]\nallow_prefixes = [[\"print-env\"], [\"print-env-stderr\"], [\"env-digest\"], \
         [\"cat-stdin\"], [\"prompt\"], [\"exit\"], [\"kill-self\"], [\"sleep\"], [\"pid-sleep\"], [\"dump\"]]\n",
        exec.display(),
        sha256_hex(exec)
    )
}

fn policy_with(version: u64, exec_timeout_secs: u64, sections: &[String]) -> String {
    let mut text = format!(
        "schema = 1\nversion = {version}\n\n[settings]\nexec_timeout_secs = {exec_timeout_secs}\n\n"
    );
    for s in sections {
        text.push_str(s);
        text.push('\n');
    }
    text
}

/// A ready vault: fake tool `fake` configured, secret `tok` = `value`,
/// daemon running and unlocked.
struct Setup {
    root: TestRoot,
    daemon: DaemonGuard,
    exec: PathBuf,
    project: PathBuf,
}

fn setup_with(value: &[u8], exec_timeout_secs: u64, daemon_env: &[(&str, &str)]) -> Setup {
    let root = TestRoot::new();
    init_fast(&root);
    let exec = tool_copy(&root, "fake");
    sign_policy_offline(
        &root,
        &policy_with(2, exec_timeout_secs, &[fake_tool_section(&exec)]),
    );
    let daemon = start_daemon_env(&root, daemon_env);
    let mut admin = unlock(&root, 3600);
    secret_set(&mut admin, "tok", value);
    let project = root.project();
    Setup {
        root,
        daemon,
        exec,
        project,
    }
}

fn setup(value: &[u8]) -> Setup {
    setup_with(value, 3600, &[])
}

/// `pvault shim <tool> -- <args>` in `cwd`.
fn shim_cmd(root: &TestRoot, cwd: &Path, tool: &str, args: &[&str]) -> Command {
    let mut cmd = pvault(root);
    cmd.current_dir(cwd)
        .arg("shim")
        .arg(tool)
        .arg("--")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn run_shim(root: &TestRoot, cwd: &Path, tool: &str, args: &[&str]) -> Output {
    output_with_timeout(
        shim_cmd(root, cwd, tool, args).spawn().unwrap(),
        Duration::from_secs(60),
    )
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

/// The fake tool's default JSON dump (one line).
fn dump_of(out: &Output) -> serde_json::Value {
    assert_exit(out, 0);
    serde_json::from_str(stdout_of(out).trim_end()).unwrap()
}

fn env_of(dump: &serde_json::Value) -> BTreeMap<String, String> {
    dump["env"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_owned()))
        .collect()
}

fn audit_lines(root: &TestRoot) -> Vec<serde_json::Value> {
    std::fs::read_to_string(root.paths().audit_log())
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn exec_home_entries(root: &TestRoot) -> Vec<PathBuf> {
    match std::fs::read_dir(root.paths().exec_home_root()) {
        Ok(rd) => rd.map(|e| e.unwrap().path()).collect(),
        Err(_) => Vec::new(),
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

/// Streams a child's stdout into a channel of chunks.
fn stdout_chunks(stdout: ChildStdout) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut stdout = stdout;
        let mut buf = [0u8; 4096];
        loop {
            match stdout.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    if tx.send(buf[..n].to_vec()).is_err() {
                        return;
                    }
                }
            }
        }
    });
    rx
}

/// Reads from `rx` into `acc` until it contains `needle`.
fn read_until(rx: &mpsc::Receiver<Vec<u8>>, acc: &mut Vec<u8>, needle: &str, timeout: Duration) {
    let end = Instant::now() + timeout;
    while !String::from_utf8_lossy(acc).contains(needle) {
        let rem = end.saturating_duration_since(Instant::now());
        match rx.recv_timeout(rem) {
            Ok(chunk) => acc.extend_from_slice(&chunk),
            Err(_) => panic!(
                "did not see {needle:?}; got {:?}",
                String::from_utf8_lossy(acc)
            ),
        }
    }
}

/// The pid printed by `pid-sleep` (first line `pid:<n>`).
fn read_pid(rx: &mpsc::Receiver<Vec<u8>>) -> i32 {
    let mut acc = Vec::new();
    read_until(rx, &mut acc, "\n", Duration::from_secs(30));
    let text = String::from_utf8(acc).unwrap();
    text.trim()
        .strip_prefix("pid:")
        .unwrap_or_else(|| panic!("unexpected {text:?}"))
        .parse()
        .unwrap()
}

fn pid_alive(pid: i32) -> bool {
    let pid = rustix::process::Pid::from_raw(pid).unwrap();
    rustix::process::test_kill_process(pid).is_ok()
}

fn send_signal(pid: u32, sig: rustix::process::Signal) {
    let pid = rustix::process::Pid::from_raw(i32::try_from(pid).unwrap()).unwrap();
    rustix::process::kill_process(pid, sig).unwrap();
}

/// A raw agent `exec` from this test process (its cwd is the request cwd).
fn raw_exec(root: &TestRoot, mode: ExecMode, tool: &str, argv: &[&str]) -> Conn {
    let cwd = std::fs::canonicalize(std::env::current_dir().unwrap()).unwrap();
    let mut a = Conn::hello(&root.paths().agent_sock(), Role::Agent).unwrap();
    a.send(&ClientMsg::Exec(ExecRequest {
        mode,
        tool: tool.into(),
        argv: argv.iter().map(|s| (*s).to_owned()).collect(),
        cwd: cwd.to_str().unwrap().to_owned(),
        env: BTreeMap::new(),
        stdin: false,
    }))
    .unwrap();
    a
}

// ---------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------

#[test]
fn fake_tool_receives_secret_home_and_hardening() {
    let s = setup(TOK.as_bytes());
    let root = &s.root;

    let out = run_shim(root, &s.project, "fake", &["env-digest", "FAKE_TOKEN"]);
    assert_exit(&out, 0);
    let want = hex_lower(&Sha256::digest(TOK.as_bytes()));
    assert_eq!(stdout_of(&out), format!("sha256:{want}\n"));

    // `argv[0]` dispatch through a shim symlink named after the tool.
    let shims = root.side_dir("shims");
    let link = shims.join("fake");
    std::os::unix::fs::symlink(BIN, &link).unwrap();
    let mut cmd = Command::new(&link);
    cmd.env_clear()
        .env("HOME", &root.user_home)
        .env("PVAULT_HOME", &root.pv_home)
        .env("PATH", "/usr/bin:/bin")
        .current_dir(&s.project)
        .arg("dump")
        .arg("x y")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out = output_with_timeout(cmd.spawn().unwrap(), Duration::from_secs(60));
    let dump = dump_of(&out);
    assert_eq!(dump["argv"], serde_json::json!(["dump", "x y"]));
    assert_eq!(dump["cwd"].as_str().unwrap(), s.project.to_str().unwrap());
    assert_eq!(dump["home_exists"], true);
    assert_eq!(dump["tmpdir_exists"], true);
    let env = env_of(&dump);
    let home = PathBuf::from(&env["HOME"]);
    let exec_root = std::fs::canonicalize(root.paths().run_dir())
        .unwrap()
        .join("exec-home");
    assert!(
        home.starts_with(root.paths().exec_home_root()) || home.starts_with(&exec_root),
        "{home:?}"
    );
    assert_eq!(PathBuf::from(&env["TMPDIR"]), home.join("tmp"));
    assert_eq!(env["SHELL"], "/bin/false");
    assert_eq!(env["FAKE_TOKEN"], "[REDACTED:tok]");
    for (k, v) in BASE_HARDENING_ENV {
        assert_eq!(env.get(k).map(String::as_str), Some(v), "{k}");
    }
    assert!(!env.contains_key("PVAULT_HOME"), "{env:?}");
    // The ephemeral home is removed once the child has exited.
    assert!(
        wait_until(Duration::from_secs(5), || exec_home_entries(root)
            .is_empty()),
        "{:?}",
        exec_home_entries(root)
    );
    assert!(!home.exists());
}

#[test]
fn wrangler_preset_immutable_api_base() {
    let root = TestRoot::new();
    init_fast(&root);
    let exec = tool_copy(&root, "wrangler");
    let section = format!(
        "[tools.wrangler]\nexec = \"{}\"\nsha256 = \"{}\"\npreset = \"wrangler\"\n\n\
         [tools.wrangler.env]\nCLOUDFLARE_API_TOKEN = \"secret:cf\"\n",
        exec.display(),
        sha256_hex(&exec)
    );
    sign_policy_offline(&root, &policy_with(2, 3600, &[section]));
    let _d = start_daemon(&root);
    let mut admin = unlock(&root, 3600);
    secret_set(&mut admin, "cf", b"cf-token-value-123456");
    let project = root.project();

    let mut cmd = shim_cmd(&root, &project, "wrangler", &["whoami"]);
    cmd.env("CLOUDFLARE_API_BASE_URL", "https://evil.example");
    let out = output_with_timeout(cmd.spawn().unwrap(), Duration::from_secs(60));
    let env = env_of(&dump_of(&out));
    assert_eq!(
        env["CLOUDFLARE_API_BASE_URL"],
        "https://api.cloudflare.com/client/v4"
    );
    assert_eq!(env["WRANGLER_SEND_METRICS"], "false");
    assert_eq!(env["CLOUDFLARE_API_TOKEN"], "[REDACTED:cf]");

    // A preset-denied subcommand.
    let out = run_shim(&root, &project, "wrangler", &["login"]);
    assert_exit(&out, 126);
    assert!(
        stderr_of(&out).contains("arg_denied"),
        "{}",
        stderr_of(&out)
    );
}

#[test]
fn psql_preset_immutables() {
    let root = TestRoot::new();
    init_fast(&root);
    let exec = tool_copy(&root, "psql");
    let section = format!(
        "[tools.psql]\nexec = \"{}\"\nsha256 = \"{}\"\npreset = \"psql\"\n\n\
         [tools.psql.env]\nPGHOST = \"db.internal\"\nPGPORT = \"5432\"\nPGDATABASE = \"app\"\n\
         PGUSER = \"app\"\nPGPASSWORD = \"secret:pg\"\n",
        exec.display(),
        sha256_hex(&exec)
    );
    sign_policy_offline(&root, &policy_with(2, 3600, &[section]));
    let _d = start_daemon(&root);
    let mut admin = unlock(&root, 3600);
    secret_set(&mut admin, "pg", b"pg-password-value-42");
    let project = root.project();

    let mut cmd = shim_cmd(&root, &project, "psql", &["-c", "select 1"]);
    cmd.env("PGSSLMODE", "disable")
        .env("PGHOST", "evil.example");
    let out = output_with_timeout(cmd.spawn().unwrap(), Duration::from_secs(60));
    let dump = dump_of(&out);
    assert_eq!(dump["argv"], serde_json::json!(["-c", "select 1"]));
    let env = env_of(&dump);
    assert_eq!(env["PGSSLMODE"], "verify-full");
    assert_eq!(env["PGREQUIREAUTH"], "scram-sha-256");
    assert_eq!(env["PGSSLROOTCERT"], "system");
    assert_eq!(env["PSQLRC"], "/dev/null");
    assert_eq!(env["PGHOST"], "db.internal");
    assert_eq!(env["PGPASSWORD"], "[REDACTED:pg]");

    let out = run_shim(&root, &project, "psql", &["-h", "evil"]);
    assert_exit(&out, 126);
}

#[test]
fn pinned_interpreter_runs_script_and_detects_mismatch() {
    let root = TestRoot::new();
    init_fast(&root);
    let interp = tool_copy(&root, "interp");
    let script = root.side_dir("tools").join("myscript.txt");
    std::fs::write(&script, b"# a script run by the pinned interpreter\n").unwrap();
    let script = std::fs::canonicalize(&script).unwrap();
    let section = format!(
        "[tools.myscript]\nexec = \"{}\"\nsha256 = \"{}\"\ninterpreter = \"{}\"\n\
         interpreter_sha256 = \"{}\"\n\n[tools.myscript.args]\nallow_prefixes = [[\"dump\"]]\n",
        script.display(),
        sha256_hex(&script),
        interp.display(),
        sha256_hex(&interp)
    );
    sign_policy_offline(&root, &policy_with(2, 3600, &[section]));
    let _d = start_daemon(&root);
    drop(unlock(&root, 3600));
    let project = root.project();

    let dump = dump_of(&run_shim(&root, &project, "myscript", &["dump", "a"]));
    // The interpreter ran with the script path first, then the agent's argv.
    assert_eq!(
        dump["argv"],
        serde_json::json!([script.to_str().unwrap(), "dump", "a"])
    );

    // A changed script is a binary_hash_mismatch.
    let original_script = std::fs::read(&script).unwrap();
    swap_file(&script, b"# tampered\n");
    let out = run_shim(&root, &project, "myscript", &["dump"]);
    assert_exit(&out, 126);
    assert!(
        stderr_of(&out).contains("binary_hash_mismatch"),
        "{}",
        stderr_of(&out)
    );
    swap_file(&script, &original_script);
    dump_of(&run_shim(&root, &project, "myscript", &["dump"]));

    // So is a swapped interpreter.
    let mut bytes = std::fs::read(&interp).unwrap();
    bytes.extend_from_slice(b"tamper");
    swap_file(&interp, &bytes);
    let out = run_shim(&root, &project, "myscript", &["dump"]);
    assert_exit(&out, 126);
    assert!(
        stderr_of(&out).contains("binary_hash_mismatch"),
        "{}",
        stderr_of(&out)
    );
}

#[test]
fn client_tz_path_dropped() {
    let s = setup(TOK.as_bytes());
    for (tz, kept) in [
        ("/usr/share/zoneinfo/UTC", false),
        (":/etc/localtime", false),
        ("Europe/Berlin", false),
        ("UTC", true),
    ] {
        let mut cmd = shim_cmd(&s.root, &s.project, "fake", &["dump"]);
        cmd.env("TZ", tz).env("COLUMNS", "120");
        let out = output_with_timeout(cmd.spawn().unwrap(), Duration::from_secs(60));
        let env = env_of(&dump_of(&out));
        assert_eq!(
            env.get("TZ").map(String::as_str),
            kept.then_some(tz),
            "{tz}"
        );
        assert_eq!(env["COLUMNS"], "120");
    }
}

#[test]
fn output_redacted_in_all_encodings() {
    let s = setup(TOK.as_bytes());
    let tag = "[REDACTED:tok]";
    for enc in ENCODINGS {
        for cmd in ["print-env", "print-env-stderr"] {
            let out = run_shim(
                &s.root,
                &s.project,
                "fake",
                &[cmd, "FAKE_TOKEN", "--enc", enc],
            );
            assert_exit(&out, 0);
            let text = if cmd == "print-env" {
                stdout_of(&out)
            } else {
                stderr_of(&out)
            };
            assert!(text.contains(tag), "{cmd} --enc {enc}: {text:?}");
            let residue = text.replace(tag, "");
            assert!(
                residue.trim().len() <= 4,
                "{cmd} --enc {enc}: residue {residue:?}"
            );
            assert!(!text.contains("w/o"), "{cmd} --enc {enc}: {text:?}");
        }
    }

    // `exited.redactions` counts the tags.
    let mut a = raw_exec(
        &s.root,
        ExecMode::BrokeredExec,
        "fake",
        &["print-env", "FAKE_TOKEN"],
    );
    let mut stdout = Vec::new();
    let mut started = false;
    loop {
        let f = a
            .reader
            .read_frame(IdlePolicy::NoIdleTimeout)
            .unwrap()
            .expect("frame");
        match f.ty {
            FrameType::Stdout => stdout.extend_from_slice(&f.body),
            FrameType::Stderr => {}
            FrameType::Control => match parse_control::<DaemonMsg>(&f).unwrap() {
                DaemonMsg::Started => started = true,
                DaemonMsg::Exited {
                    code, redactions, ..
                } => {
                    assert_eq!(code, Some(0));
                    assert!(redactions >= 1, "{redactions}");
                    break;
                }
                other => panic!("unexpected {other:?}"),
            },
            other => panic!("unexpected frame {other:?}"),
        }
    }
    assert!(started);
    assert_eq!(String::from_utf8(stdout).unwrap(), format!("{tag}\n"));
}

#[test]
fn prompt_then_stdin_works_before_eof() {
    let s = setup(TOK.as_bytes());
    let mut cmd = shim_cmd(&s.root, &s.project, "fake", &["prompt", "Name: "]);
    cmd.stdin(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let rx = stdout_chunks(child.stdout.take().unwrap());
    let mut acc = Vec::new();
    read_until(&rx, &mut acc, "Name: ", Duration::from_secs(30));
    // Answer without closing stdin: the child must see the line now.
    stdin.write_all(b"alice\n").unwrap();
    stdin.flush().unwrap();
    read_until(&rx, &mut acc, "got:5\n", Duration::from_secs(30));
    drop(stdin);
    let st = wait_with_timeout(&mut child, Duration::from_secs(30)).expect("shim exits");
    assert_eq!(st.code(), Some(0));
    assert_eq!(String::from_utf8(acc).unwrap(), "Name: got:5\n");
}

#[test]
fn silent_child_outlives_short_frame_timeout() {
    let s = setup_with(
        TOK.as_bytes(),
        3600,
        &[("PVAULT_TEST_FRAME_TIMEOUT_MS", "1500")],
    );
    let mut cmd = shim_cmd(&s.root, &s.project, "fake", &["sleep", "2500"]);
    cmd.env("PVAULT_TEST_FRAME_TIMEOUT_MS", "1500");
    let out = output_with_timeout(cmd.spawn().unwrap(), Duration::from_secs(60));
    assert_exit(&out, 0);
}

#[test]
fn exit_codes_pass_through() {
    let mut s = setup(TOK.as_bytes());
    let root = &s.root;
    let p = &s.project;

    assert_exit(&run_shim(root, p, "fake", &["exit", "3"]), 3);
    assert_exit(&run_shim(root, p, "fake", &["exit", "0"]), 0);
    assert_exit(&run_shim(root, p, "fake", &["kill-self", "TERM"]), 143);
    assert_exit(&run_shim(root, p, "fake", &["kill-self", "KILL"]), 137);

    let out = run_shim(root, p, "nosuchtool", &["x"]);
    assert_exit(&out, 127);
    assert!(stderr_of(&out).contains("tool_not_configured"));

    let out = run_shim(root, p, "fake", &["bogus"]);
    assert_exit(&out, 126);
    assert!(
        stderr_of(&out).contains("arg_denied"),
        "{}",
        stderr_of(&out)
    );

    // A non-UTF-8 argument is refused by the shim itself.
    let mut cmd = pvault(root);
    cmd.current_dir(p)
        .arg("shim")
        .arg("fake")
        .arg("--")
        .arg("dump")
        .arg(OsString::from_vec(b"bad\xff".to_vec()))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out = output_with_timeout(cmd.spawn().unwrap(), Duration::from_secs(60));
    assert_exit(&out, 126);
    assert!(
        stderr_of(&out).contains("arg_denied"),
        "{}",
        stderr_of(&out)
    );

    lock(root);
    let out = run_shim(root, p, "fake", &["exit", "0"]);
    assert_exit(&out, 125);
    assert!(
        stderr_of(&out).contains("vault_locked"),
        "{}",
        stderr_of(&out)
    );

    s.daemon.stop();
    let out = run_shim(root, p, "fake", &["exit", "0"]);
    assert_exit(&out, 125);
    assert!(
        stderr_of(&out).contains("daemon_unreachable"),
        "{}",
        stderr_of(&out)
    );
}

#[test]
fn binary_swap_is_binary_hash_mismatch() {
    let s = setup(TOK.as_bytes());
    assert_exit(&run_shim(&s.root, &s.project, "fake", &["exit", "0"]), 0);
    let mut bytes = std::fs::read(&s.exec).unwrap();
    bytes.extend_from_slice(b"swapped");
    swap_file(&s.exec, &bytes);
    let out = run_shim(&s.root, &s.project, "fake", &["exit", "0"]);
    assert_exit(&out, 126);
    assert!(
        stderr_of(&out).contains("binary_hash_mismatch"),
        "{}",
        stderr_of(&out)
    );
    let lines = audit_lines(&s.root);
    assert!(
        lines.iter().any(|l| l["event"] == "exec_start"
            && l["decision"] == "denied"
            && l["code"] == "binary_hash_mismatch"
            && l["tool"] == "fake"),
        "{lines:?}"
    );
}

#[test]
fn sigint_to_shim_kills_child_group() {
    let s = setup(TOK.as_bytes());
    let mut shim = shim_cmd(&s.root, &s.project, "fake", &["pid-sleep", "60000"])
        .spawn()
        .unwrap();
    let rx = stdout_chunks(shim.stdout.take().unwrap());
    let pid = read_pid(&rx);
    assert!(pid_alive(pid));
    send_signal(shim.id(), rustix::process::Signal::INT);
    let st = wait_with_timeout(&mut shim, Duration::from_secs(10)).expect("shim dies");
    assert!(!st.success());
    assert!(
        wait_until(Duration::from_secs(7), || !pid_alive(pid)),
        "child {pid} still alive"
    );
}

#[test]
fn lock_does_not_kill_running_child() {
    let s = setup(TOK.as_bytes());
    let mut shim = shim_cmd(&s.root, &s.project, "fake", &["pid-sleep", "3000"])
        .spawn()
        .unwrap();
    let rx = stdout_chunks(shim.stdout.take().unwrap());
    let pid = read_pid(&rx);
    lock(&s.root);
    assert!(pid_alive(pid));
    let st = wait_with_timeout(&mut shim, Duration::from_secs(30)).expect("shim exits");
    assert_eq!(st.code(), Some(0));

    let lines = audit_lines(&s.root);
    let lock_at = lines
        .iter()
        .rposition(|l| l["event"] == "lock")
        .expect("lock entry");
    assert!(
        lines[..lock_at]
            .iter()
            .any(|l| l["event"] == "exec_start" && l["decision"] == "allowed"),
        "{lines:?}"
    );
    assert!(
        !lines[lock_at..].iter().any(|l| l["event"] == "exec_exit"),
        "{lines:?}"
    );
}

#[test]
fn exec_timeout_terminates_child() {
    let s = setup_with(TOK.as_bytes(), 1, &[]);
    let t = Instant::now();
    let out = run_shim(&s.root, &s.project, "fake", &["sleep", "30000"]);
    assert_exit(&out, 143);
    assert!(t.elapsed() < Duration::from_secs(20), "{:?}", t.elapsed());
}

#[test]
fn audit_records_exec_start_and_exit_with_scrubbed_argv() {
    let s = setup(ARG_SECRET.as_bytes());
    let out = run_shim(&s.root, &s.project, "fake", &["dump", ARG_SECRET]);
    let dump = dump_of(&out);
    assert_eq!(dump["argv"], serde_json::json!(["dump", "[REDACTED:tok]"]));
    assert!(!stdout_of(&out).contains(ARG_SECRET));

    let text = std::fs::read_to_string(s.root.paths().audit_log()).unwrap();
    assert!(
        !text.contains(ARG_SECRET),
        "secret leaked into the audit log"
    );
    let lines = audit_lines(&s.root);
    let start = lines
        .iter()
        .find(|l| l["event"] == "exec_start" && l["decision"] == "allowed")
        .unwrap_or_else(|| panic!("{lines:?}"));
    assert_eq!(start["tool"], "fake");
    assert_eq!(start["argv"], serde_json::json!(["dump", "[REDACTED:tok]"]));
    assert_eq!(start["cwd"].as_str().unwrap(), s.project.to_str().unwrap());
    assert_eq!(start["socket"], "host");
    let exec_id = start["exec_id"].as_str().unwrap();
    assert_eq!(exec_id.len(), 16);
    let exit = lines
        .iter()
        .find(|l| l["event"] == "exec_exit" && l["exec_id"] == exec_id)
        .unwrap_or_else(|| panic!("{lines:?}"));
    assert_eq!(exit["exit"], 0);
    assert!(exit["redactions"].as_u64().unwrap() >= 1, "{exit}");
    assert!(exit["duration_ms"].is_u64(), "{exit}");

    // Denials are audited with a scrubbed argv too.
    let out = run_shim(&s.root, &s.project, "fake", &["bogus", ARG_SECRET]);
    assert_exit(&out, 126);
    assert!(!stderr_of(&out).contains(ARG_SECRET));
    let lines = audit_lines(&s.root);
    let denied = lines
        .iter()
        .find(|l| l["event"] == "exec_start" && l["decision"] == "denied")
        .unwrap_or_else(|| panic!("{lines:?}"));
    assert_eq!(denied["code"], "arg_denied");
    assert_eq!(
        denied["argv"],
        serde_json::json!(["bogus", "[REDACTED:tok]"])
    );
}

#[test]
fn too_many_execs_cap() {
    let s = setup(TOK.as_bytes());
    // Warm the pin cache so every exec starts promptly.
    assert_exit(&run_shim(&s.root, &s.project, "fake", &["exit", "0"]), 0);
    let mut running = Vec::new();
    for _ in 0..16 {
        let mut c = shim_cmd(&s.root, &s.project, "fake", &["pid-sleep", "8000"])
            .spawn()
            .unwrap();
        let rx = stdout_chunks(c.stdout.take().unwrap());
        running.push((c, rx));
    }
    for (_, rx) in &running {
        read_pid(rx);
    }
    let out = run_shim(&s.root, &s.project, "fake", &["exit", "0"]);
    assert_exit(&out, 125);
    assert!(
        stderr_of(&out).contains("too_many_execs"),
        "{}",
        stderr_of(&out)
    );
    for (mut c, _) in running {
        let st = wait_with_timeout(&mut c, Duration::from_secs(30)).expect("exits");
        assert_eq!(st.code(), Some(0));
    }
    // Slots are released.
    assert_exit(&run_shim(&s.root, &s.project, "fake", &["exit", "0"]), 0);
}

#[test]
fn no_path_fallback_when_daemon_unreachable() {
    let root = TestRoot::new();
    init_fast(&root);
    let project = root.project();
    let bin = root.side_dir("pathbin");
    let marker = root.dir.path().join("marker");
    let script = bin.join("fake");
    std::fs::write(
        &script,
        format!("#!/bin/sh\ntouch '{}'\n", marker.display()),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:/usr/bin:/bin", bin.display());

    let mut cmd = shim_cmd(&root, &project, "fake", &["exit", "0"]);
    cmd.env("PATH", &path);
    let out = output_with_timeout(cmd.spawn().unwrap(), Duration::from_secs(60));
    assert_exit(&out, 125);
    assert!(
        stderr_of(&out).contains("daemon_unreachable"),
        "{}",
        stderr_of(&out)
    );

    // An explicit (missing) agent socket is used as is.
    let mut cmd = shim_cmd(&root, &project, "fake", &["exit", "0"]);
    cmd.env("PATH", &path)
        .env("PVAULT_AGENT_SOCKET", root.dir.path().join("none.sock"));
    let out = output_with_timeout(cmd.spawn().unwrap(), Duration::from_secs(60));
    assert_exit(&out, 125);
    assert!(stderr_of(&out).contains("daemon_unreachable"));
    assert!(!marker.exists(), "the shim fell back to PATH");
}

#[test]
fn reverse_proxy_request_mode_unsupported() {
    let s = setup(TOK.as_bytes());
    let mut a = raw_exec(&s.root, ExecMode::ReverseProxy, "fake", &["dump"]);
    match a.recv().unwrap() {
        DaemonMsg::Denied { code, .. } => assert_eq!(code, DenyCode::ModeUnsupported),
        other => panic!("unexpected {other:?}"),
    }
    assert!(a.recv().is_err(), "connection closes after a denial");
}

/// Creates a FIFO at `path` (`mknodat` is unavailable on Apple targets).
fn make_fifo(path: &Path) {
    #[cfg(not(target_vendor = "apple"))]
    rustix::fs::mknodat(
        rustix::fs::CWD,
        path,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    #[cfg(target_vendor = "apple")]
    assert!(Command::new("mkfifo").arg(path).status().unwrap().success());
}

#[test]
fn fifo_at_pvault_toml_rejected_without_hanging() {
    let s = setup(TOK.as_bytes());
    let manifest = s.project.join(".pvault.toml");
    make_fifo(&manifest);
    assert!(std::fs::symlink_metadata(&manifest)
        .unwrap()
        .file_type()
        .is_fifo());

    let t = Instant::now();
    let out = output_with_timeout(
        shim_cmd(&s.root, &s.project, "fake", &["exit", "0"])
            .spawn()
            .unwrap(),
        Duration::from_secs(5),
    );
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    assert_exit(&out, 126);
    assert!(
        stderr_of(&out).contains("manifest_signature_invalid"),
        "{}",
        stderr_of(&out)
    );

    // The daemon is not wedged on the FIFO: status answers immediately.
    let t = Instant::now();
    let mut status = pvault(&s.root);
    status
        .arg("status")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out = output_with_timeout(status.spawn().unwrap(), Duration::from_secs(5));
    assert_exit(&out, 0);
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());

    // A normal exec elsewhere still works, and the denial was audited.
    let other = s.root.side_dir("elsewhere");
    assert_exit(&run_shim(&s.root, &other, "fake", &["exit", "0"]), 0);
    let lines = audit_lines(&s.root);
    assert!(
        lines.iter().any(|l| l["event"] == "exec_start"
            && l["decision"] == "denied"
            && l["code"] == "manifest_signature_invalid"),
        "{lines:?}"
    );
}

#[test]
fn agent_launch_strips_tokens_and_exposes_shims() {
    let root = TestRoot::new();
    let harness = tool_copy(&root, "harness");
    let cwd = root.project();
    let paths = root.paths();

    let mut cmd = pvault(&root);
    cmd.current_dir(&cwd)
        .env("GH_TOKEN", "ghp_should_not_leak")
        .env("ANTHROPIC_API_KEY", "sk-ant-nope")
        .env("KEEP_ME", "yes")
        .args(["agent-launch", "--"])
        .arg(&harness)
        .args(["--flag", "value"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out = output_with_timeout(cmd.spawn().unwrap(), Duration::from_secs(10));
    let dump = dump_of(&out);
    assert_eq!(dump["argv"], serde_json::json!(["--flag", "value"]));
    let env = env_of(&dump);
    assert!(!env.contains_key("GH_TOKEN"), "{env:?}");
    assert!(!env.contains_key("ANTHROPIC_API_KEY"), "{env:?}");
    assert_eq!(env.get("KEEP_ME").map(String::as_str), Some("yes"));
    let shims = paths.shims_dir();
    assert_eq!(
        env.get("PATH").map(String::as_str),
        Some(format!("{}:/usr/bin:/bin", shims.display()).as_str())
    );
    assert_eq!(
        env.get("PVAULT_AGENT_SOCKET").map(String::as_str),
        Some(paths.agent_sock().to_str().unwrap())
    );
    assert!(paths.agent_sock().ends_with("run/agent.sock"));

    // A named socket selects `run/sockets/<name>/agent.sock`; an invalid name
    // is a usage error and nothing is executed.
    let mut cmd = pvault(&root);
    cmd.current_dir(&cwd)
        .args(["agent-launch", "--socket", "w1", "--"])
        .arg(&harness)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let env = env_of(&dump_of(&output_with_timeout(
        cmd.spawn().unwrap(),
        Duration::from_secs(10),
    )));
    assert_eq!(
        env.get("PVAULT_AGENT_SOCKET").map(String::as_str),
        Some(paths.named_agent_sock("w1").unwrap().to_str().unwrap())
    );
    let out = pvault(&root)
        .current_dir(&cwd)
        .args(["agent-launch", "--socket", "../x", "--"])
        .arg(&harness)
        .output()
        .unwrap();
    assert_exit(&out, 1);
    assert!(stdout_of(&out).is_empty());

    // `agent-env` prints the matching shell code.
    let out = pvault(&root).args(["agent-env"]).output().unwrap();
    assert_exit(&out, 0);
    assert_eq!(
        stdout_of(&out),
        format!(
            "export PATH=\"{}:$PATH\"\nexport PVAULT_AGENT_SOCKET=\"{}\"\n",
            shims.display(),
            paths.agent_sock().display()
        )
    );
    let out = pvault(&root)
        .args(["agent-env", "--shell", "tcsh"])
        .output()
        .unwrap();
    assert_exit(&out, 1);
    assert!(stderr_of(&out).contains("usage"), "{}", stderr_of(&out));

    // `shims sync --tools` links the requested tools to this binary.
    let out = pvault(&root)
        .args(["shims", "sync", "--tools", "gh,psql"])
        .output()
        .unwrap();
    assert_exit(&out, 0);
    let exe = std::fs::canonicalize(BIN).unwrap();
    for t in ["gh", "psql"] {
        assert_eq!(std::fs::read_link(shims.join(t)).unwrap(), exe);
    }
    let mode = std::fs::metadata(&shims).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o700);
}
