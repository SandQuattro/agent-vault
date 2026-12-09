//! Signed policy: `init` policy, daemon policy RPCs, crash-safe signing flow,
//! rollback / committed-digest enforcement, registered projects and the
//! `pvault policy` CLI (T3.8).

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
use pentimento_agent_vault::ipc::proto::{ClientMsg, DaemonMsg, Role};
use pentimento_agent_vault::paths::PvPaths;
use pentimento_agent_vault::policy::sign::{
    pair_digest, rewrite_top_level_version, sign_policy, PolicyScope,
};
use pentimento_agent_vault::vault::format::{
    client_mac, derive_keys, derive_root, open_vault, parse_header, read_vault_file, server_mac,
    KdfId, RootKey,
};
use pentimento_agent_vault::vault::store::VaultBody;
use pentimento_agent_vault::{hex_decode, hex_lower, ErrorCode};
use pentimento_core::{SigningAlgorithm, SigningSecretKey};

const BIN: &str = env!("CARGO_BIN_EXE_pentimento-agent-vault");
const PASSWORD: &str = "policy test password";
const INIT_POLICY: &str = "schema = 1\nversion = 1\n\n[settings]\n";

// ---------------------------------------------------------------------------
// Harness (private copy of the T2.4 / T2.6 helpers).
// ---------------------------------------------------------------------------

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

    /// A fresh canonical project directory under the user's home.
    fn project(&self, name: &str) -> PathBuf {
        let dir = self.user_home.join("src").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::canonicalize(&dir).unwrap()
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
    }
    child.wait_with_output().unwrap()
}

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

fn init_fast(root: &TestRoot) {
    let out = cli(
        root,
        &[
            "init",
            "--kdf",
            "fast-test",
            "--weak-password",
            "--password-stdin",
        ],
        Some(&format!("{PASSWORD}\n")),
    );
    assert_ok(&out);
}

/// Owns a running daemon: `stop` on drop, `SIGKILL` fallback.
struct DaemonGuard {
    child: Option<Child>,
    admin_sock: PathBuf,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        if let Ok(mut c) = Conn::admin(&self.admin_sock) {
            let _ = c.send(&ClientMsg::Stop);
            let _ = c.recv();
        }
        if wait_with_timeout(&mut child, Duration::from_secs(5)).is_none() {
            let _ = child.kill();
            let _ = child.wait();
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
        if let Ok(mut c) = Conn::admin(&admin_sock) {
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
    fn admin(path: &Path) -> Result<Self, String> {
        let stream = UnixStream::connect(path).map_err(|e| e.to_string())?;
        let reader = FrameReader::with_timeout(
            stream.try_clone().map_err(|e| e.to_string())?,
            Duration::from_secs(10),
        );
        let mut c = Self { stream, reader };
        c.send(&ClientMsg::Hello {
            proto: 1,
            role: Role::Admin,
            client: "policy-signing-test".into(),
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

    fn call(&mut self, msg: &ClientMsg) -> DaemonMsg {
        self.send(msg).unwrap();
        self.recv().unwrap()
    }
}

struct Challenge {
    nonce_s: [u8; 32],
    salt: [u8; 16],
    kdf_id: u8,
    locked: bool,
}

fn auth_init(c: &mut Conn) -> Challenge {
    match c.call(&ClientMsg::AuthInit) {
        DaemonMsg::AuthChallenge {
            nonce_s,
            salt,
            kdf_id,
            locked,
        } => Challenge {
            nonce_s: hex_decode::<32>(&nonce_s).unwrap(),
            salt: hex_decode::<16>(&salt).unwrap(),
            kdf_id,
            locked,
        },
        other => panic!("auth_init: {other:?}"),
    }
}

fn root_for(pw: &str, ch: &Challenge) -> RootKey {
    derive_root(pw, &ch.salt, KdfId::from_byte(ch.kdf_id).unwrap()).unwrap()
}

/// Unlocks the vault on a fresh admin connection (authenticated afterwards).
fn unlock(root: &TestRoot, ttl_secs: u64) -> Conn {
    let mut c = Conn::admin(&root.paths().admin_sock()).unwrap();
    let ch = auth_init(&mut c);
    assert!(ch.locked);
    let rk = root_for(PASSWORD, &ch);
    let keys = derive_keys(&rk);
    let nonce_c = [0x42u8; 32];
    c.send(&ClientMsg::AuthUnlock {
        nonce_c: hex_lower(&nonce_c),
        client_mac: hex_lower(&client_mac(&keys.k_auth, &ch.nonce_s, &nonce_c)),
        ttl_secs,
    })
    .unwrap();
    write_frame(&mut c.stream, FrameType::RootKey, rk.as_bytes()).unwrap();
    match c.recv().unwrap() {
        DaemonMsg::AuthOk { server_mac: m, .. } => assert_eq!(
            hex_decode::<32>(&m).unwrap(),
            server_mac(&keys.k_auth, &ch.nonce_s, &nonce_c)
        ),
        other => panic!("unlock failed: {other:?}"),
    }
    c
}

/// `auth_response` on a fresh connection to an unlocked vault.
fn authed(root: &TestRoot) -> Conn {
    let mut c = Conn::admin(&root.paths().admin_sock()).unwrap();
    let ch = auth_init(&mut c);
    assert!(!ch.locked);
    let keys = derive_keys(&root_for(PASSWORD, &ch));
    let nonce_c = [0x17u8; 32];
    match c.call(&ClientMsg::AuthResponse {
        nonce_c: hex_lower(&nonce_c),
        client_mac: hex_lower(&client_mac(&keys.k_auth, &ch.nonce_s, &nonce_c)),
    }) {
        DaemonMsg::AuthOk { .. } => c,
        other => panic!("auth_response failed: {other:?}"),
    }
}

fn status(root: &TestRoot) -> pentimento_agent_vault::ipc::proto::StatusInfo {
    let mut c = Conn::admin(&root.paths().admin_sock()).unwrap();
    match c.call(&ClientMsg::Status) {
        DaemonMsg::StatusReply(s) => s,
        other => panic!("unexpected {other:?}"),
    }
}

/// A `policy_verify_reply`, flattened.
#[derive(Debug)]
struct Verify {
    ok: bool,
    code: Option<ErrorCode>,
    message: Option<String>,
    version: Option<u64>,
    signer: Option<String>,
    pair_digest: Option<String>,
    summary: Vec<String>,
    registered_projects: Vec<String>,
}

fn verify(root: &TestRoot, scope: &str) -> Verify {
    let mut c = authed(root);
    match c.call(&ClientMsg::PolicyVerify {
        scope: scope.into(),
    }) {
        DaemonMsg::PolicyVerifyReply {
            scope: s,
            ok,
            code,
            message,
            version,
            signer,
            pair_digest,
            summary,
            registered_projects,
        } => {
            assert_eq!(s, scope);
            Verify {
                ok,
                code,
                message,
                version,
                signer,
                pair_digest,
                summary,
                registered_projects,
            }
        }
        other => panic!("unexpected {other:?}"),
    }
}

/// `(stored_counter, baseline_available)`.
fn counter(c: &mut Conn, scope: &str) -> (Option<u64>, bool) {
    match c.call(&ClientMsg::PolicyCounter {
        scope: scope.into(),
    }) {
        DaemonMsg::PolicyCounterReply {
            scope: s,
            stored_counter,
            baseline_available,
        } => {
            assert_eq!(s, scope);
            (stored_counter, baseline_available)
        }
        other => panic!("unexpected {other:?}"),
    }
}

/// Signs `text` for `scope` offline with the vault's key (decrypted with the
/// password) and writes the pair next to where the daemon expects it.
fn sign_offline(root: &TestRoot, password: &str, scope: &PolicyScope, text: &str) {
    let paths = root.paths();
    let file = read_vault_file(&paths.vault_pv()).unwrap();
    let header = parse_header(&file).unwrap();
    let rk = derive_root(password, &header.salt, header.kdf_id).unwrap();
    let opened = open_vault(&file, rk).unwrap();
    let body = VaultBody::decode(&opened.body_plain).unwrap();
    let sk = SigningSecretKey::from_seed(SigningAlgorithm::MlDsa87, *body.signer_seed);
    let version =
        pentimento_agent_vault::policy::sign::read_top_level_version(text.as_bytes()).unwrap();
    let sig = sign_policy(&sk, scope, text.as_bytes(), version, &mut getrandom::SysRng).unwrap();
    let (policy_path, sig_path) = scope.files(&paths);
    fs_io::write_atomic(&policy_path, text.as_bytes(), 0o600, true).unwrap();
    fs_io::write_atomic(&sig_path, sig.as_bytes(), 0o600, true).unwrap();
}

fn read(p: &Path) -> Vec<u8> {
    std::fs::read(p).unwrap()
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o7777
}

fn audit_lines(root: &TestRoot) -> Vec<serde_json::Value> {
    std::fs::read_to_string(root.paths().audit_log())
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn manifest_text(dir: &Path, version: u64) -> String {
    format!(
        "schema = 1\nversion = {version}\nworkspace = \"{}\"\n",
        dir.display()
    )
}

// ---------------------------------------------------------------------------
// PTY runner.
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

/// Runs `pvault <args>` on a PTY, answering each `(prompt, answer)` in order
/// once `prompt` appears on the terminal. Returns the output and the full
/// terminal transcript.
fn run_pty(root: &TestRoot, args: &[&str], script: &[(&str, &str)]) -> (Output, String) {
    let pty = Pty::open();
    let mut cmd = pvault(root);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    pty.attach(&mut cmd);
    let mut child = cmd.spawn().unwrap();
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
    let mut w = master;
    let mut from = 0usize;
    for (prompt, answer) in script {
        let end = Instant::now() + Duration::from_secs(30);
        loop {
            let text = String::from_utf8_lossy(&seen.lock().unwrap()).into_owned();
            if let Some(i) = text.get(from..).and_then(|t| t.find(prompt)) {
                from += i + prompt.len();
                break;
            }
            if Instant::now() >= end || child.try_wait().unwrap().is_some() {
                let out = output_with_timeout(child, Duration::from_secs(5));
                panic!(
                    "no {prompt:?} prompt: tty={text:?} exit={} stdout={} stderr={}",
                    out.status,
                    stdout_of(&out),
                    stderr_of(&out)
                );
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        w.write_all(format!("{answer}\n").as_bytes()).unwrap();
    }
    let out = output_with_timeout(child, Duration::from_secs(60));
    drop(slave);
    let text = String::from_utf8_lossy(&seen.lock().unwrap()).into_owned();
    (out, text)
}

// ---------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------

#[test]
fn init_policy_verifies() {
    let root = TestRoot::new();
    init_fast(&root);
    let paths = root.paths();
    assert_eq!(read(&paths.policy_toml()), INIT_POLICY.as_bytes());
    assert_eq!(mode(&paths.policy_toml()), 0o600);
    assert_eq!(mode(&paths.policy_sig()), 0o600);

    let _d = start_daemon(&root);
    let mut c = unlock(&root, 600);
    assert_eq!(counter(&mut c, "global"), (Some(1), true));
    let v = verify(&root, "global");
    assert!(v.ok, "{v:?}");
    assert_eq!(v.version, Some(1));
    assert_eq!(v.code, None);
    assert_eq!(v.signer, status(&root).signer_fingerprint);
    let digest = pair_digest(&read(&paths.policy_toml()), &read(&paths.policy_sig()));
    assert_eq!(v.pair_digest, Some(hex_lower(&digest)));
    assert!(v.registered_projects.is_empty());
    assert!(!v.summary.is_empty());
}

#[test]
fn unsigned_or_tampered_policy_is_invalid() {
    let root = TestRoot::new();
    init_fast(&root);
    let paths = root.paths();
    let _d = start_daemon(&root);
    drop(unlock(&root, 600));

    // One edited byte.
    let original = read(&paths.policy_toml());
    let mut edited = original.clone();
    let last = edited.len() - 2;
    edited[last] = b'X';
    std::fs::write(paths.policy_toml(), &edited).unwrap();
    let v = verify(&root, "global");
    assert!(!v.ok);
    assert_eq!(v.code, Some(ErrorCode::PolicySignatureInvalid), "{v:?}");
    assert!(v.version.is_none() && v.pair_digest.is_none());

    // Restored → valid again.
    std::fs::write(paths.policy_toml(), &original).unwrap();
    assert!(verify(&root, "global").ok);

    // Deleted `.sig`.
    std::fs::remove_file(paths.policy_sig()).unwrap();
    let v = verify(&root, "global");
    assert!(!v.ok);
    assert_eq!(v.code, Some(ErrorCode::PolicySignatureInvalid), "{v:?}");

    // Neither file present.
    std::fs::remove_file(paths.policy_toml()).unwrap();
    let v = verify(&root, "global");
    assert_eq!(v.code, Some(ErrorCode::PolicySignatureInvalid), "{v:?}");
}

#[test]
fn cli_policy_sign_declined_leaves_disk_untouched() {
    let root = TestRoot::new();
    init_fast(&root);
    let paths = root.paths();
    let _d = start_daemon(&root);
    drop(unlock(&root, 600));

    let edited = "schema = 1\nversion = 1\n\n[settings]\napproval_timeout_secs = 30\n";
    std::fs::write(paths.policy_toml(), edited).unwrap();
    let sig_before = read(&paths.policy_sig());

    let (out, tty) = run_pty(
        &root,
        &["policy", "sign"],
        &[("Password: ", PASSWORD), ("Sign?", "N")],
    );
    assert_ok(&out);
    assert!(
        stdout_of(&out).contains("approval_timeout_secs"),
        "stdout: {} tty: {tty}",
        stdout_of(&out)
    );
    assert_eq!(read(&paths.policy_toml()), edited.as_bytes());
    assert_eq!(read(&paths.policy_sig()), sig_before);
    let mut c = authed(&root);
    assert_eq!(counter(&mut c, "global").0, Some(1));
    assert!(!audit_lines(&root)
        .iter()
        .any(|l| l["event"] == "policy_sign"));
}

#[test]
fn cli_policy_sign_accept_writes_and_commits() {
    let root = TestRoot::new();
    init_fast(&root);
    let paths = root.paths();
    let _d = start_daemon(&root);
    drop(unlock(&root, 600));

    let edited = "schema = 1\nversion = 1   # keep me\n\n[settings]\napproval_timeout_secs = 30\n";
    std::fs::write(paths.policy_toml(), edited).unwrap();

    let (out, tty) = run_pty(
        &root,
        &["policy", "sign"],
        &[("Password: ", PASSWORD), ("Sign?", "y")],
    );
    assert_ok(&out);
    assert!(tty.contains("Sign? [y/N]"), "{tty}");
    let text = String::from_utf8(read(&paths.policy_toml())).unwrap();
    assert_eq!(
        text,
        "schema = 1\nversion = 2   # keep me\n\n[settings]\napproval_timeout_secs = 30\n"
    );
    assert_eq!(mode(&paths.policy_toml()), 0o600);
    assert_eq!(mode(&paths.policy_sig()), 0o600);
    let sig = String::from_utf8(read(&paths.policy_sig())).unwrap();
    assert!(sig.contains("scope: global\nversion: 2\n"), "{sig}");

    let v = verify(&root, "global");
    assert!(v.ok, "{v:?}");
    assert_eq!(v.version, Some(2));
    let mut c = authed(&root);
    assert_eq!(counter(&mut c, "global"), (Some(2), true));
    let lines = audit_lines(&root);
    let sign = lines
        .iter()
        .find(|l| l["event"] == "policy_sign")
        .expect("policy_sign audited");
    assert_eq!(sign["workspace"], "global");

    // CLI verify / show.
    let (out, _) = run_pty(&root, &["policy", "verify"], &[("Password: ", PASSWORD)]);
    assert_ok(&out);
    assert!(
        stdout_of(&out).starts_with("ok version=2 signer="),
        "{}",
        stdout_of(&out)
    );
    let (out, _) = run_pty(&root, &["policy", "show"], &[("Password: ", PASSWORD)]);
    assert_ok(&out);
    assert!(
        stdout_of(&out).contains("approval_timeout_secs"),
        "{}",
        stdout_of(&out)
    );
}

/// Raw `policy_sign` + `policy_sign_confirm`; returns `(candidate, digest, sig_text)`.
fn raw_sign_confirm(c: &mut Conn, text: &str) -> (Vec<u8>, String, String) {
    let (stored, _) = counter(c, "global");
    let candidate = rewrite_top_level_version(text.as_bytes(), stored.unwrap() + 1).unwrap();
    c.send(&ClientMsg::PolicySign {
        scope: "global".into(),
    })
    .unwrap();
    write_frame(&mut c.stream, FrameType::PolicyBytes, &candidate).unwrap();
    let digest = match c.recv().unwrap() {
        DaemonMsg::PolicySignPreview {
            scope,
            digest,
            version,
            baseline,
            ..
        } => {
            assert_eq!(scope, "global");
            assert_eq!(version, stored.unwrap() + 1);
            assert_eq!(baseline, "available");
            assert_eq!(digest, hex_lower(blake3::hash(&candidate).as_bytes()));
            digest
        }
        other => panic!("unexpected {other:?}"),
    };
    let sig_text = match c.call(&ClientMsg::PolicySignConfirm {
        digest: digest.clone(),
    }) {
        DaemonMsg::PolicySignature {
            digest: d,
            sig_text,
        } => {
            assert_eq!(d, digest);
            sig_text
        }
        other => panic!("unexpected {other:?}"),
    };
    (candidate, digest, sig_text)
}

#[test]
fn crash_before_commit_keeps_live_policy_valid() {
    let root = TestRoot::new();
    init_fast(&root);
    let paths = root.paths();
    let _d = start_daemon(&root);
    drop(unlock(&root, 600));
    let text = "schema = 1\nversion = 1\n\n[settings]\nexec_timeout_secs = 10\n";

    // Signed but never written: the old pair stays valid, counter untouched.
    let mut c = authed(&root);
    let _ = raw_sign_confirm(&mut c, text);
    drop(c);
    let v = verify(&root, "global");
    assert!(v.ok, "{v:?}");
    assert_eq!(v.version, Some(1));
    assert_eq!(read(&paths.policy_toml()), INIT_POLICY.as_bytes());

    // Signed and written, but the CLI "crashed" before policy_commit.
    let mut c = authed(&root);
    let (candidate, _digest, sig_text) = raw_sign_confirm(&mut c, text);
    fs_io::write_atomic(&paths.policy_toml(), &candidate, 0o600, true).unwrap();
    fs_io::write_atomic(&paths.policy_sig(), sig_text.as_bytes(), 0o600, true).unwrap();
    drop(c);
    let v = verify(&root, "global");
    assert!(v.ok, "{v:?}");
    assert_eq!(v.version, Some(2));
    // The first verify self-healed the counter.
    let mut c = authed(&root);
    assert_eq!(counter(&mut c, "global"), (Some(2), true));

    // A commit on the same connection after writing still works normally.
    let (candidate, digest, sig_text) = raw_sign_confirm(&mut c, text);
    fs_io::write_atomic(&paths.policy_toml(), &candidate, 0o600, true).unwrap();
    fs_io::write_atomic(&paths.policy_sig(), sig_text.as_bytes(), 0o600, true).unwrap();
    assert_eq!(c.call(&ClientMsg::PolicyCommit { digest }), DaemonMsg::Ok);
    assert_eq!(counter(&mut c, "global"), (Some(3), true));
}

#[test]
fn commit_with_wrong_digest_or_unwritten_files_rejected() {
    let root = TestRoot::new();
    init_fast(&root);
    let _d = start_daemon(&root);
    drop(unlock(&root, 600));
    let text = "schema = 1\nversion = 1\n\n[settings]\nexec_timeout_secs = 10\n";

    let mut c = authed(&root);
    let (_candidate, digest, _sig) = raw_sign_confirm(&mut c, text);
    // Files were never written: the on-disk policy is not the candidate.
    match c.call(&ClientMsg::PolicyCommit { digest }) {
        DaemonMsg::Error { code, .. } => assert_eq!(code, ErrorCode::PolicySignatureInvalid),
        other => panic!("unexpected {other:?}"),
    }

    let mut c = authed(&root);
    match c.call(&ClientMsg::PolicySignConfirm {
        digest: hex_lower(&[7u8; 32]),
    }) {
        DaemonMsg::Error { code, .. } => assert_eq!(code, ErrorCode::InvalidRequest),
        other => panic!("unexpected {other:?}"),
    }
    let mut c = authed(&root);
    assert_eq!(counter(&mut c, "global").0, Some(1));
}

#[test]
fn same_version_uncommitted_variant_rejected() {
    let root = TestRoot::new();
    init_fast(&root);
    let _d = start_daemon(&root);
    drop(unlock(&root, 600));

    let a = "schema = 1\nversion = 2\n\n[settings]\nexec_timeout_secs = 10\n";
    sign_offline(&root, PASSWORD, &PolicyScope::Global, a);
    let v = verify(&root, "global");
    assert!(v.ok, "{v:?}");
    assert_eq!(v.version, Some(2));

    // A different, validly signed variant with the same version.
    let b = "schema = 1\nversion = 2\n\n[settings]\nexec_timeout_secs = 0\n";
    sign_offline(&root, PASSWORD, &PolicyScope::Global, b);
    let v = verify(&root, "global");
    assert!(!v.ok);
    assert_eq!(v.code, Some(ErrorCode::PolicyRollback), "{v:?}");
}

#[test]
fn older_signed_policy_is_rollback() {
    let root = TestRoot::new();
    init_fast(&root);
    let paths = root.paths();
    let old_policy = read(&paths.policy_toml());
    let old_sig = read(&paths.policy_sig());
    let _d = start_daemon(&root);
    drop(unlock(&root, 600));

    sign_offline(
        &root,
        PASSWORD,
        &PolicyScope::Global,
        "schema = 1\nversion = 2\n\n[settings]\n",
    );
    assert!(verify(&root, "global").ok);

    std::fs::write(paths.policy_toml(), &old_policy).unwrap();
    std::fs::write(paths.policy_sig(), &old_sig).unwrap();
    let v = verify(&root, "global");
    assert!(!v.ok);
    assert_eq!(v.code, Some(ErrorCode::PolicyRollback), "{v:?}");
}

#[test]
fn deleted_registered_manifest_is_manifest_missing() {
    let root = TestRoot::new();
    init_fast(&root);
    let _d = start_daemon(&root);
    drop(unlock(&root, 600));
    let dir = root.project("shop");
    let scope = PolicyScope::Project(dir.clone());
    let scope_str = scope.as_scope_string();

    // Unregistered and absent.
    let v = verify(&root, &scope_str);
    assert!(!v.ok);
    assert_eq!(v.code, Some(ErrorCode::ManifestMissing), "{v:?}");

    sign_offline(&root, PASSWORD, &scope, &manifest_text(&dir, 1));
    let v = verify(&root, &scope_str);
    assert!(v.ok, "{v:?}");
    assert_eq!(v.version, Some(1));
    let g = verify(&root, "global");
    assert_eq!(g.registered_projects, vec![dir.display().to_string()]);

    std::fs::remove_file(dir.join(".pvault.toml")).unwrap();
    std::fs::remove_file(dir.join(".pvault.toml.sig")).unwrap();
    let v = verify(&root, &scope_str);
    assert!(!v.ok);
    assert_eq!(v.code, Some(ErrorCode::ManifestMissing), "{v:?}");
    assert!(v.message.unwrap().contains("unpin"));
}

#[test]
fn cli_policy_sign_project_registers_and_excludes_from_git() {
    let root = TestRoot::new();
    init_fast(&root);
    let _d = start_daemon(&root);
    drop(unlock(&root, 600));
    let repo = root.project("repo");
    std::fs::create_dir(repo.join(".git")).unwrap();
    let dir = repo.join("svc");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join(".pvault.toml"), manifest_text(&dir, 1)).unwrap();

    let (out, _) = run_pty(
        &root,
        &["policy", "sign", "--project", dir.to_str().unwrap()],
        &[("Password: ", PASSWORD), ("Sign?", "y")],
    );
    assert_ok(&out);
    let scope_str = format!("project:{}", dir.display());
    let v = verify(&root, &scope_str);
    assert!(v.ok, "{v:?}");
    assert_eq!(v.version, Some(1));
    let exclude = std::fs::read_to_string(repo.join(".git/info/exclude")).unwrap();
    assert_eq!(
        exclude
            .lines()
            .filter(|l| *l == ".pvault.toml" || *l == ".pvault.toml.sig")
            .count(),
        2,
        "{exclude}"
    );
}

#[test]
fn policy_unpin_allows_deletion() {
    let root = TestRoot::new();
    init_fast(&root);
    let _d = start_daemon(&root);
    drop(unlock(&root, 600));
    let dir = root.project("gone");
    let scope = PolicyScope::Project(dir.clone());
    let scope_str = scope.as_scope_string();
    sign_offline(&root, PASSWORD, &scope, &manifest_text(&dir, 1));
    assert!(verify(&root, &scope_str).ok);
    std::fs::remove_file(dir.join(".pvault.toml")).unwrap();
    std::fs::remove_file(dir.join(".pvault.toml.sig")).unwrap();
    std::fs::remove_dir(&dir).unwrap();

    // Declined: nothing changes.
    let (out, _) = run_pty(
        &root,
        &["policy", "unpin", "--project", dir.to_str().unwrap()],
        &[("Unpin project", "n")],
    );
    assert_ok(&out);
    assert_eq!(
        verify(&root, "global").registered_projects,
        vec![dir.display().to_string()]
    );

    let (out, tty) = run_pty(
        &root,
        &["policy", "unpin", "--project", dir.to_str().unwrap()],
        &[("Unpin project", "y"), ("Password: ", PASSWORD)],
    );
    assert_ok(&out);
    assert!(tty.contains(&dir.display().to_string()), "{tty}");
    assert!(verify(&root, "global").registered_projects.is_empty());
    let mut c = authed(&root);
    assert_eq!(counter(&mut c, &scope_str), (None, false));
    let unpin = audit_lines(&root)
        .into_iter()
        .find(|l| l["event"] == "policy_unpin")
        .expect("policy_unpin audited");
    assert_eq!(unpin["workspace"], scope_str.as_str());

    // Unpinning an unregistered project is an error.
    match c.call(&ClientMsg::PolicyUnpin {
        project: dir.display().to_string(),
    }) {
        DaemonMsg::Error { code, .. } => assert_eq!(code, ErrorCode::InvalidRequest),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn eager_verify_on_unlock_logs_policy_reject() {
    let root = TestRoot::new();
    init_fast(&root);
    let paths = root.paths();
    std::fs::write(paths.policy_toml(), "schema = 1\nversion = 1\n# tampered\n").unwrap();
    let _d = start_daemon(&root);
    let mut c = unlock(&root, 600);
    assert!(!status(&root).locked);
    // Admin ops still work.
    assert_eq!(counter(&mut c, "global"), (Some(1), false));
    let lines = audit_lines(&root);
    let reject = lines
        .iter()
        .find(|l| l["event"] == "policy_reject")
        .expect("policy_reject audited");
    assert_eq!(reject["workspace"], "global");
    assert_eq!(reject["code"], "policy_signature_invalid");
    let pos = |e: &str| lines.iter().position(|l| l["event"] == e).unwrap();
    assert!(pos("unlock") < pos("policy_reject"));
}

#[test]
fn session_ttl_cap_from_verified_policy() {
    let root = TestRoot::new();
    init_fast(&root);
    sign_offline(
        &root,
        PASSWORD,
        &PolicyScope::Global,
        "schema = 1\nversion = 2\n\n[settings]\nsession_ttl_max_secs = 120\n",
    );
    let _d = start_daemon(&root);
    let mut c = unlock(&root, 3600);
    let ttl = status(&root).ttl_remaining_secs.unwrap();
    assert!(ttl <= 120, "ttl {ttl}");
    assert_eq!(
        c.call(&ClientMsg::ExtendTtl { ttl_secs: 3600 }),
        DaemonMsg::Ok
    );
    let ttl = status(&root).ttl_remaining_secs.unwrap();
    assert!(ttl <= 120, "ttl {ttl}");
    // Unlock advanced the global counter (signed offline, never committed).
    assert_eq!(counter(&mut c, "global"), (Some(2), true));
}

#[test]
fn policy_rpcs_require_authentication() {
    let root = TestRoot::new();
    init_fast(&root);
    let _d = start_daemon(&root);
    drop(unlock(&root, 600));
    let mut c = Conn::admin(&root.paths().admin_sock()).unwrap();
    match c.call(&ClientMsg::PolicyCounter {
        scope: "global".into(),
    }) {
        DaemonMsg::Error { code, .. } => assert_eq!(code, ErrorCode::AuthFailed),
        other => panic!("unexpected {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// `pvault tool add | rm | list | rehash` (T3.9).
// ---------------------------------------------------------------------------

/// A canonical copy of `true` named `name` in a fresh directory next to (not
/// inside) the user's home and `$PVAULT_HOME`.
fn tool_binary(root: &TestRoot, dir: &str, name: &str) -> PathBuf {
    let src = ["/bin/true", "/usr/bin/true"]
        .iter()
        .find_map(|p| std::fs::canonicalize(p).ok())
        .expect("a `true` binary");
    let d = root.user_home.parent().unwrap().join(dir);
    std::fs::create_dir_all(&d).unwrap();
    let dst = d.join(name);
    std::fs::copy(&src, &dst).unwrap();
    std::fs::canonicalize(&dst).unwrap()
}

fn sha256_hex(p: &Path) -> String {
    hex_lower(&fs_io::sha256_file_nofollow(p, 1 << 30).unwrap())
}

fn policy_text(root: &TestRoot) -> String {
    String::from_utf8(read(&root.paths().policy_toml())).unwrap()
}

#[test]
fn cli_tool_add_list_rehash_rm_flow() {
    let root = TestRoot::new();
    init_fast(&root);
    let paths = root.paths();
    let _d = start_daemon(&root);
    drop(unlock(&root, 600));
    let exec = tool_binary(&root, "tools", "mytool");
    let exec_s = exec.to_str().unwrap();

    // add
    let (out, tty) = run_pty(
        &root,
        &[
            "tool",
            "add",
            "mytool",
            "--exec",
            exec_s,
            "--allow",
            "pr list",
            "--allow",
            "status",
            "--deny-opt",
            "--hostname",
            "--env",
            "NOTE=literal:a=b",
            "--no-stdin",
        ],
        &[("Password: ", PASSWORD), ("Sign?", "y")],
    );
    assert_ok(&out);
    assert!(tty.contains("Sign? [y/N]"), "{tty}");
    assert!(stdout_of(&out).contains("mytool"), "{}", stdout_of(&out));
    let text = policy_text(&root);
    assert!(
        text.starts_with("schema = 1\nversion = 2\n\n[settings]\n"),
        "{text}"
    );
    assert!(text.contains("[tools.mytool]\n"), "{text}");
    assert!(
        text.contains(&format!("sha256 = \"{}\"", sha256_hex(&exec))),
        "{text}"
    );
    assert!(
        text.contains("allow_prefixes = [[\"pr\", \"list\"], [\"status\"]]"),
        "{text}"
    );
    assert!(text.contains("NOTE = \"literal:a=b\""), "{text}");
    assert!(text.contains("stdin = false"), "{text}");
    let v = verify(&root, "global");
    assert!(v.ok, "{v:?}");
    assert_eq!(v.version, Some(2));
    assert_eq!(mode(&paths.policy_toml()), 0o600);

    // list
    let (out, _) = run_pty(&root, &["tool", "list"], &[("Password: ", PASSWORD)]);
    assert_ok(&out);
    let old_sha = sha256_hex(&exec);
    assert_eq!(
        stdout_of(&out),
        format!("mytool\t{exec_s}\t-\t{}\n", &old_sha[..12])
    );

    // duplicate add → tool_exists, disk untouched
    let before = read(&paths.policy_toml());
    let (out, _) = run_pty(
        &root,
        &["tool", "add", "mytool", "--exec", exec_s, "--allow", "x"],
        &[("Password: ", PASSWORD)],
    );
    assert!(!out.status.success());
    assert!(
        stderr_of(&out).contains("tool_exists"),
        "{}",
        stderr_of(&out)
    );
    assert_eq!(read(&paths.policy_toml()), before);

    // rehash after the binary changed
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(&exec)
        .unwrap();
    f.write_all(b"changed").unwrap();
    drop(f);
    let new_sha = sha256_hex(&exec);
    assert_ne!(new_sha, old_sha);
    let (out, _) = run_pty(
        &root,
        &["tool", "rehash", "mytool"],
        &[("Password: ", PASSWORD), ("Sign?", "y")],
    );
    assert_ok(&out);
    let text = policy_text(&root);
    assert!(text.contains(&format!("sha256 = \"{new_sha}\"")), "{text}");
    assert!(!text.contains(&old_sha), "{text}");
    let v = verify(&root, "global");
    assert!(v.ok && v.version == Some(3), "{v:?}");
    let (out, _) = run_pty(&root, &["tool", "list"], &[("Password: ", PASSWORD)]);
    assert_ok(&out);
    assert!(stdout_of(&out).ends_with(&format!("\t{}\n", &new_sha[..12])));

    // rm
    let (out, _) = run_pty(
        &root,
        &["tool", "rm", "mytool"],
        &[("Password: ", PASSWORD), ("Sign?", "y")],
    );
    assert_ok(&out);
    let text = policy_text(&root);
    assert!(!text.contains("tools."), "{text}");
    assert!(
        text.starts_with("schema = 1\nversion = 4\n\n[settings]\n"),
        "{text}"
    );
    let v = verify(&root, "global");
    assert!(v.ok && v.version == Some(4), "{v:?}");
    let (out, _) = run_pty(&root, &["tool", "list"], &[("Password: ", PASSWORD)]);
    assert_ok(&out);
    assert_eq!(stdout_of(&out), "");

    // rm again → tool_not_configured
    let (out, _) = run_pty(
        &root,
        &["tool", "rm", "mytool"],
        &[("Password: ", PASSWORD)],
    );
    assert!(!out.status.success());
    assert!(
        stderr_of(&out).contains("tool_not_configured"),
        "{}",
        stderr_of(&out)
    );
    assert_eq!(
        audit_lines(&root)
            .iter()
            .filter(|l| l["event"] == "policy_sign")
            .count(),
        3
    );
}

#[test]
fn tool_add_refuses_tampered_policy_without_rebase() {
    let root = TestRoot::new();
    init_fast(&root);
    let paths = root.paths();
    let _d = start_daemon(&root);
    drop(unlock(&root, 600));
    let exec = tool_binary(&root, "tools", "mytool");
    let exec_s = exec.to_str().unwrap();

    let tampered = format!("{INIT_POLICY}# tampered\n");
    std::fs::write(paths.policy_toml(), &tampered).unwrap();
    let sig_before = read(&paths.policy_sig());

    let args = ["tool", "add", "mytool", "--exec", exec_s, "--allow", "x"];
    let (out, _) = run_pty(&root, &args, &[("Password: ", PASSWORD)]);
    assert!(!out.status.success());
    assert!(
        stderr_of(&out).contains("policy_signature_invalid"),
        "{}",
        stderr_of(&out)
    );
    assert!(stderr_of(&out).contains("--rebase-unsigned"));
    assert_eq!(policy_text(&root), tampered);
    assert_eq!(read(&paths.policy_sig()), sig_before);

    // rm / rehash refuse the same way.
    for args in [&["tool", "rm", "x"][..], &["tool", "rehash", "x"]] {
        let (out, _) = run_pty(&root, args, &[("Password: ", PASSWORD)]);
        assert!(
            stderr_of(&out).contains("policy_signature_invalid"),
            "{args:?}: {}",
            stderr_of(&out)
        );
    }

    let mut rebase = args.to_vec();
    rebase.push("--rebase-unsigned");
    let (out, _) = run_pty(&root, &rebase, &[("Password: ", PASSWORD), ("Sign?", "y")]);
    assert_ok(&out);
    let stdout = stdout_of(&out);
    assert!(stdout.contains("Policy summary:"), "{stdout}");
    assert!(stdout.contains("tools.mytool"), "{stdout}");
    assert!(stdout.contains("settings."), "{stdout}");
    let text = policy_text(&root);
    assert!(text.contains("# tampered\n"), "{text}");
    assert!(text.contains("[tools.mytool]\n"), "{text}");
    let v = verify(&root, "global");
    assert!(v.ok && v.version == Some(2), "{v:?}");
}

#[test]
fn tool_add_refuses_forbidden_basename() {
    let root = TestRoot::new();
    init_fast(&root);
    let paths = root.paths();
    let before = read(&paths.policy_toml());
    let bash = tool_binary(&root, "tools", "bash");
    let ok = tool_binary(&root, "tools", "fine");
    let link = bash.parent().unwrap().join("innocent");
    std::os::unix::fs::symlink(&bash, &link).unwrap();

    for args in [
        vec!["tool", "add", "mytool", "--exec", bash.to_str().unwrap()],
        vec!["tool", "add", "mytool", "--exec", link.to_str().unwrap()],
        vec!["tool", "add", "bash", "--exec", ok.to_str().unwrap()],
        vec!["tool", "add", "python3.12", "--exec", ok.to_str().unwrap()],
    ] {
        let mut a = args.clone();
        a.extend(["--allow", "x"]);
        let out = cli(&root, &a, None);
        assert!(!out.status.success(), "{a:?}");
        assert!(
            stderr_of(&out).contains("forbidden_executable"),
            "{a:?}: {}",
            stderr_of(&out)
        );
    }
    // Exec inside $PVAULT_HOME or a --workspace glob is refused before any prompt.
    let inside = paths.home().join("t");
    std::fs::copy(&ok, &inside).unwrap();
    let out = cli(
        &root,
        &[
            "tool",
            "add",
            "t",
            "--exec",
            inside.to_str().unwrap(),
            "--allow",
            "x",
        ],
        None,
    );
    assert!(
        stderr_of(&out).contains("policy_invalid"),
        "{}",
        stderr_of(&out)
    );
    let ws = format!("{}/**", ok.parent().unwrap().display());
    let out = cli(
        &root,
        &[
            "tool",
            "add",
            "t",
            "--exec",
            ok.to_str().unwrap(),
            "--allow",
            "x",
            "--workspace",
            &ws,
        ],
        None,
    );
    assert!(
        stderr_of(&out).contains("policy_invalid"),
        "{}",
        stderr_of(&out)
    );
    assert_eq!(read(&paths.policy_toml()), before);
}

// ---------------------------------------------------------------------------
// Policy enforcement on exec, end to end through `pvault shim` (T4.9).
// ---------------------------------------------------------------------------

const FAKE: &str = env!("CARGO_BIN_EXE_pvault-fake-tool");

/// A canonical copy of `pvault-fake-tool` next to (not inside) the user's
/// home and `$PVAULT_HOME`.
fn fake_tool(root: &TestRoot) -> PathBuf {
    let d = root.user_home.parent().unwrap().join("tools");
    std::fs::create_dir_all(&d).unwrap();
    let dst = d.join("fake");
    std::fs::copy(FAKE, &dst).unwrap();
    std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::canonicalize(&dst).unwrap()
}

/// The fake tool path [`exec_setup`] installed.
fn fake_tool_path(root: &TestRoot) -> PathBuf {
    std::fs::canonicalize(root.user_home.parent().unwrap().join("tools/fake")).unwrap()
}

/// A global policy at `version` with the fake tool configured (no secrets).
fn exec_policy(version: u64, exec: &Path) -> String {
    format!(
        "schema = 1\nversion = {version}\n\n[settings]\n\n[tools.fake]\nexec = \"{}\"\n\
         sha256 = \"{}\"\n\n[tools.fake.args]\nallow_prefixes = [[\"dump\"], [\"exit\"]]\n",
        exec.display(),
        sha256_hex(exec)
    )
}

/// A project manifest that binds `FAKE_PROJ = <tag>` and denies the token
/// `forbidden-<tag>` for the fake tool.
fn enforcing_manifest(dir: &Path, version: u64, tag: &str) -> String {
    format!(
        "{}\n[tools.fake.env]\nFAKE_PROJ = \"literal:{tag}\"\n\n\
         [tools.fake.args]\ndeny_tokens = [\"forbidden-{tag}\"]\n",
        manifest_text(dir, version)
    )
}

/// `init` + a signed global policy v2 with the fake tool, daemon running
/// and unlocked (the unlock's eager verify advances the counter to 2).
fn exec_setup() -> (TestRoot, DaemonGuard) {
    let root = TestRoot::new();
    init_fast(&root);
    let exec = fake_tool(&root);
    sign_offline(
        &root,
        PASSWORD,
        &PolicyScope::Global,
        &exec_policy(2, &exec),
    );
    let d = start_daemon(&root);
    drop(unlock(&root, 3600));
    (root, d)
}

/// `pvault shim fake -- <args>` in `cwd`.
fn shim(root: &TestRoot, cwd: &Path, args: &[&str]) -> Output {
    let mut cmd = pvault(root);
    cmd.current_dir(cwd).args(["shim", "fake", "--"]).args(args);
    run_with_stdin(cmd, None)
}

#[track_caller]
fn assert_denied(out: &Output, code: &str) {
    assert_eq!(
        out.status.code(),
        Some(126),
        "status {:?}; stdout={} stderr={}",
        out.status,
        stdout_of(out),
        stderr_of(out)
    );
    assert!(
        stderr_of(out).contains(code),
        "want {code}: {}",
        stderr_of(out)
    );
}

/// The fake tool's JSON dump of a successful exec.
fn dump(out: &Output) -> serde_json::Value {
    assert_ok(out);
    serde_json::from_str(stdout_of(out).trim_end()).unwrap()
}

/// The child's `FAKE_PROJ`, if any manifest bound it.
fn fake_proj(out: &Output) -> Option<String> {
    dump(out)["env"]
        .get("FAKE_PROJ")
        .map(|v| v.as_str().unwrap().to_owned())
}

/// The stored counter version for `scope`, read offline from `vault.pv`.
fn disk_counter(root: &TestRoot, scope: &str) -> Option<u64> {
    let file = read_vault_file(&root.paths().vault_pv()).unwrap();
    let header = parse_header(&file).unwrap();
    let rk = derive_root(PASSWORD, &header.salt, header.kdf_id).unwrap();
    let opened = open_vault(&file, rk).unwrap();
    let body = VaultBody::decode(&opened.body_plain).unwrap();
    body.counter(scope).map(|c| c.version)
}

#[test]
fn unsigned_policy_denies_all_exec() {
    let (root, _d) = exec_setup();
    let paths = root.paths();
    let project = root.project("p");
    assert_ok(&shim(&root, &project, &["exit", "0"]));

    // One appended comment byte: no longer the signed bytes.
    let original = read(&paths.policy_toml());
    let mut tampered = original.clone();
    tampered.extend_from_slice(b"#\n");
    std::fs::write(paths.policy_toml(), &tampered).unwrap();
    assert_denied(
        &shim(&root, &project, &["exit", "0"]),
        "policy_signature_invalid",
    );
    assert_denied(
        &shim(&root, &project, &["dump"]),
        "policy_signature_invalid",
    );

    // An unsigned policy (no `.sig`) is denied the same way.
    std::fs::write(paths.policy_toml(), &original).unwrap();
    assert_ok(&shim(&root, &project, &["exit", "0"]));
    std::fs::remove_file(paths.policy_sig()).unwrap();
    assert_denied(
        &shim(&root, &project, &["exit", "0"]),
        "policy_signature_invalid",
    );
    let lines = audit_lines(&root);
    assert!(
        lines.iter().any(|l| l["event"] == "exec_start"
            && l["decision"] == "denied"
            && l["code"] == "policy_signature_invalid"),
        "{lines:?}"
    );
}

#[test]
fn older_signed_policy_denies_exec_with_rollback() {
    let (root, _d) = exec_setup();
    let paths = root.paths();
    let exec = fake_tool_path(&root);
    let project = root.project("p");
    assert_ok(&shim(&root, &project, &["exit", "0"]));
    let v2_policy = read(&paths.policy_toml());
    let v2_sig = read(&paths.policy_sig());

    sign_offline(
        &root,
        PASSWORD,
        &PolicyScope::Global,
        &exec_policy(3, &exec),
    );
    assert_ok(&shim(&root, &project, &["exit", "0"]));
    assert_eq!(disk_counter(&root, "global"), Some(3));

    // The older pair is still validly signed, but behind the counter.
    std::fs::write(paths.policy_toml(), &v2_policy).unwrap();
    std::fs::write(paths.policy_sig(), &v2_sig).unwrap();
    assert_denied(&shim(&root, &project, &["exit", "0"]), "policy_rollback");
    assert_eq!(disk_counter(&root, "global"), Some(3));
}

#[test]
fn deleted_registered_manifest_denies_exec_manifest_missing() {
    let (root, _d) = exec_setup();
    let dir = root.project("shop");
    let scope = PolicyScope::Project(dir.clone());
    sign_offline(
        &root,
        PASSWORD,
        &scope,
        &enforcing_manifest(&dir, 1, "shop"),
    );
    assert!(verify(&root, &scope.as_scope_string()).ok);
    assert_eq!(
        verify(&root, "global").registered_projects,
        vec![dir.display().to_string()]
    );
    assert_eq!(
        fake_proj(&shim(&root, &dir, &["dump"])).as_deref(),
        Some("shop")
    );

    std::fs::remove_file(dir.join(".pvault.toml")).unwrap();
    std::fs::remove_file(dir.join(".pvault.toml.sig")).unwrap();
    assert_denied(&shim(&root, &dir, &["exit", "0"]), "manifest_missing");
    // A subdirectory of the registered project is covered too.
    let sub = dir.join("sub");
    std::fs::create_dir(&sub).unwrap();
    assert_denied(&shim(&root, &sub, &["exit", "0"]), "manifest_missing");
}

#[test]
fn parent_dir_exec_targeting_registered_project_loads_manifest() {
    let (root, _d) = exec_setup();
    let child = root.project("child");
    std::fs::write(child.join("file"), b"x").unwrap();
    let parent = child.parent().unwrap().to_path_buf();
    let scope = PolicyScope::Project(child.clone());
    sign_offline(
        &root,
        PASSWORD,
        &scope,
        &enforcing_manifest(&child, 1, "child"),
    );
    assert!(verify(&root, &scope.as_scope_string()).ok);

    // Without an argument into the child, its manifest does not apply.
    assert_eq!(fake_proj(&shim(&root, &parent, &["dump"])), None);
    assert_ok(&shim(&root, &parent, &["dump", "forbidden-child"]));

    // An argument path into the child pulls its manifest in: env bound...
    let out = shim(&root, &parent, &["dump", "child/file"]);
    assert_eq!(fake_proj(&out).as_deref(), Some("child"));
    // ...and its deny rules enforced (also via an absolute path).
    let abs = child.join("file");
    for target in ["child/file", abs.to_str().unwrap()] {
        assert_denied(
            &shim(&root, &parent, &["dump", target, "forbidden-child"]),
            "arg_denied",
        );
    }

    // Deleting the targeted child's manifest fails closed from the parent.
    std::fs::remove_file(child.join(".pvault.toml")).unwrap();
    std::fs::remove_file(child.join(".pvault.toml.sig")).unwrap();
    assert_denied(
        &shim(&root, &parent, &["dump", "child/file"]),
        "manifest_missing",
    );
    assert_ok(&shim(&root, &parent, &["dump"]));
}

#[test]
fn sibling_exec_via_dotdot_loads_manifest() {
    let (root, _d) = exec_setup();
    let proj_a = root.project("proj_a");
    let proj_b = root.project("proj_b");
    std::fs::write(proj_b.join("file"), b"x").unwrap();
    let scope = PolicyScope::Project(proj_b.clone());
    sign_offline(
        &root,
        PASSWORD,
        &scope,
        &enforcing_manifest(&proj_b, 1, "b"),
    );
    assert!(verify(&root, &scope.as_scope_string()).ok);

    assert_eq!(fake_proj(&shim(&root, &proj_a, &["dump"])), None);
    let out = shim(&root, &proj_a, &["dump", "../proj_b/file"]);
    assert_eq!(fake_proj(&out).as_deref(), Some("b"));
    assert_denied(
        &shim(&root, &proj_a, &["dump", "../proj_b/file", "forbidden-b"]),
        "arg_denied",
    );
    // `--opt=../proj_b/file` candidates are discovered too.
    assert_denied(
        &shim(
            &root,
            &proj_a,
            &["dump", "--in=../proj_b/file", "forbidden-b"],
        ),
        "arg_denied",
    );

    // A tampered proj_b manifest denies execs that target it from proj_a.
    let mut text = read(&proj_b.join(".pvault.toml"));
    text.extend_from_slice(b"#\n");
    std::fs::write(proj_b.join(".pvault.toml"), &text).unwrap();
    assert_denied(
        &shim(&root, &proj_a, &["dump", "../proj_b/file"]),
        "manifest_signature_invalid",
    );
    assert_ok(&shim(&root, &proj_a, &["dump"]));
}

#[test]
fn unregistered_valid_manifest_auto_registers_on_first_exec() {
    let (root, _d) = exec_setup();
    let dir = root.project("fresh");
    let scope = PolicyScope::Project(dir.clone());
    let scope_str = scope.as_scope_string();
    sign_offline(
        &root,
        PASSWORD,
        &scope,
        &enforcing_manifest(&dir, 1, "fresh"),
    );
    assert_eq!(disk_counter(&root, &scope_str), None);
    assert!(verify(&root, "global").registered_projects.is_empty());

    // First exec: the manifest is loaded, enforced and its counter persisted.
    let out = shim(&root, &dir, &["dump"]);
    assert_eq!(fake_proj(&out).as_deref(), Some("fresh"));
    assert_eq!(disk_counter(&root, &scope_str), Some(1));
    assert_eq!(
        verify(&root, "global").registered_projects,
        vec![dir.display().to_string()]
    );
    assert_denied(
        &shim(&root, &dir, &["dump", "forbidden-fresh"]),
        "arg_denied",
    );

    // Now registered: removing the manifest fails closed.
    std::fs::remove_file(dir.join(".pvault.toml")).unwrap();
    std::fs::remove_file(dir.join(".pvault.toml.sig")).unwrap();
    assert_denied(&shim(&root, &dir, &["exit", "0"]), "manifest_missing");
}

#[test]
fn crash_before_commit_self_heals_on_exec() {
    let (root, _d) = exec_setup();
    let paths = root.paths();
    let exec = fake_tool_path(&root);
    let project = root.project("p");
    let mut c = authed(&root);
    assert_eq!(counter(&mut c, "global"), (Some(2), true));
    drop(c);
    assert_eq!(disk_counter(&root, "global"), Some(2));
    let v2_policy = read(&paths.policy_toml());
    let v2_sig = read(&paths.policy_sig());

    // v3 signed and written, but `policy_commit` never ran (the CLI crashed).
    sign_offline(
        &root,
        PASSWORD,
        &PolicyScope::Global,
        &exec_policy(3, &exec),
    );
    assert_eq!(disk_counter(&root, "global"), Some(2));
    assert_ok(&shim(&root, &project, &["exit", "0"]));
    // The exec self-healed the counter in `vault.pv`.
    assert_eq!(disk_counter(&root, "global"), Some(3));
    let mut c = authed(&root);
    assert_eq!(counter(&mut c, "global"), (Some(3), true));
    drop(c);

    // So going back to v2 is now a rollback.
    std::fs::write(paths.policy_toml(), &v2_policy).unwrap();
    std::fs::write(paths.policy_sig(), &v2_sig).unwrap();
    assert_denied(&shim(&root, &project, &["exit", "0"]), "policy_rollback");
}
