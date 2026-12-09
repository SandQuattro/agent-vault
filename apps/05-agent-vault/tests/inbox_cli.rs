//! Sealed inbox end to end: `pvault inbox seal|list|accept|reject`, the
//! daemon's digest-bound `inbox_accept`, and scrubber refresh on import
//! (T6.4).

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
    ClientMsg, DaemonMsg, InboxAcceptEntry, InboxEntryView, Role,
};
use pentimento_agent_vault::paths::PvPaths;
use pentimento_agent_vault::policy::sign::{sign_policy, PolicyScope};
use pentimento_agent_vault::vault::format::{
    client_mac, derive_keys, derive_root, open_vault, parse_header, read_vault_file, server_mac,
    KdfId, RootKey,
};
use pentimento_agent_vault::vault::store::VaultBody;
use pentimento_agent_vault::{hex_decode, hex_lower, ErrorCode};
use pentimento_core::crypto::keyfile::{decode_public_key_armored, encode_public_key_armored};
use pentimento_core::crypto::pqc::{ek_fingerprint, ml_kem_1024_keygen};
use pentimento_core::{format_fingerprint, SigningAlgorithm, SigningSecretKey};

const BIN: &str = env!("CARGO_BIN_EXE_pentimento-agent-vault");
const FAKE: &str = env!("CARGO_BIN_EXE_pvault-fake-tool");
const PASSWORD: &str = "inbox test password";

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
            client: "inbox-cli-test".into(),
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

fn secret_set(c: &mut Conn, name: &str, value: &[u8]) {
    c.send(&ClientMsg::SecretSet { name: name.into() }).unwrap();
    write_frame(&mut c.stream, FrameType::SecretIn, value).unwrap();
    match c.recv().unwrap() {
        DaemonMsg::Ok => {}
        other => panic!("secret_set failed: {other:?}"),
    }
}

/// Opens `vault.pv` offline with the vault password.
fn open_body(root: &TestRoot) -> VaultBody {
    let file = read_vault_file(&root.paths().vault_pv()).unwrap();
    let header = parse_header(&file).unwrap();
    let rk = derive_root(PASSWORD, &header.salt, header.kdf_id).unwrap();
    let opened = open_vault(&file, rk).unwrap();
    VaultBody::decode(&opened.body_plain).unwrap()
}

/// The stored value of `name`, read offline from `vault.pv`.
fn stored_value(root: &TestRoot, name: &str) -> Option<Vec<u8>> {
    open_body(root).secret(name).map(|s| s.value.to_vec())
}

#[track_caller]
fn assert_fails_with(out: &Output, code: &str) {
    assert_eq!(
        out.status.code(),
        Some(1),
        "status {:?}; stdout={} stderr={}",
        out.status,
        stdout_of(out),
        stderr_of(out)
    );
    assert!(
        stderr_of(out).contains(&format!("pvault: {code}:")),
        "want {code}: {}",
        stderr_of(out)
    );
}

/// Sorted inbox ids (file stems) currently on disk.
fn inbox_ids(root: &TestRoot) -> Vec<String> {
    let mut ids: Vec<String> = match std::fs::read_dir(root.paths().inbox_dir()) {
        Ok(rd) => rd
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter_map(|n| n.strip_suffix(".pvin").map(str::to_owned))
            .collect(),
        Err(_) => Vec::new(),
    };
    ids.sort();
    ids
}

fn inbox_file(root: &TestRoot, id: &str) -> PathBuf {
    root.paths().inbox_dir().join(format!("{id}.pvin"))
}

fn vault_pub(root: &TestRoot) -> String {
    root.paths().vault_pub().to_str().unwrap().to_owned()
}

/// `pvault inbox seal --pubkey vault.pub --name NAME --stdin` into the
/// default inbox; returns the new id.
fn seal(root: &TestRoot, name: &str, value: &str) -> String {
    let before = inbox_ids(root);
    let out = cli(
        root,
        &[
            "inbox",
            "seal",
            "--pubkey",
            &vault_pub(root),
            "--name",
            name,
            "--stdin",
        ],
        Some(&format!("{value}\n")),
    );
    assert_ok(&out);
    let after = inbox_ids(root);
    let new: Vec<_> = after.iter().filter(|i| !before.contains(i)).collect();
    assert_eq!(new.len(), 1, "{after:?}");
    let id = new[0].clone();
    assert!(stdout_of(&out).contains(&id), "{}", stdout_of(&out));
    id
}

fn raw_list(c: &mut Conn) -> Vec<InboxEntryView> {
    match c.call(&ClientMsg::InboxList) {
        DaemonMsg::InboxListReply { items } => items,
        other => panic!("inbox_list: {other:?}"),
    }
}

fn entry<'a>(items: &'a [InboxEntryView], id: &str) -> &'a InboxEntryView {
    items.iter().find(|e| e.id == id).unwrap()
}

/// A fresh vault, daemon running and unlocked (connection returned).
fn unlocked_setup() -> (TestRoot, DaemonGuard, Conn) {
    let root = TestRoot::new();
    init_fast(&root);
    let d = start_daemon(&root);
    let c = unlock(&root, 3600);
    (root, d, c)
}

const PW: (&str, &str) = ("Password: ", PASSWORD);
const YES: (&str, &str) = ("Accept? [y/N] ", "y");
const NO: (&str, &str) = ("Accept? [y/N] ", "n");

// ---------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------

#[test]
fn seal_while_locked_then_list() {
    let root = TestRoot::new();
    init_fast(&root);
    // No daemon at all: sealing needs only vault.pub.
    let id1 = seal(&root, "gh.token", "first-secret-value");
    let d = start_daemon(&root);
    // Daemon running but locked: still no password needed.
    let out = cli(
        &root,
        &[
            "inbox",
            "seal",
            "--pubkey",
            &vault_pub(&root),
            "--name",
            "dup",
            "--stdin",
        ],
        Some("second-secret-value\n"),
    );
    assert_ok(&out);
    let armored = std::fs::read_to_string(root.paths().vault_pub()).unwrap();
    let ek = decode_public_key_armored(&armored).unwrap();
    let fp = format_fingerprint(&ek_fingerprint(&ek));
    assert!(
        stderr_of(&out).contains(&format!("vault.pub fingerprint: {fp}")),
        "{}",
        stderr_of(&out)
    );
    let ids = inbox_ids(&root);
    assert_eq!(ids.len(), 2);
    let id2 = ids.iter().find(|i| **i != id1).unwrap().clone();
    for id in &ids {
        assert_eq!(id.len(), 16);
        assert_eq!(mode(&inbox_file(&root, id)), 0o600);
    }

    let mut c = unlock(&root, 3600);
    secret_set(&mut c, "dup", b"existing-value-1");
    let (out, _tty) = run_pty(&root, &["inbox", "list"], &[PW]);
    assert_ok(&out);
    let text = stdout_of(&out);
    let line1 = text.lines().find(|l| l.starts_with(&id1)).unwrap();
    let f: Vec<&str> = line1.split_whitespace().collect();
    assert_eq!(f.len(), 6, "{line1}");
    assert_eq!(f[1].len(), 16);
    assert_eq!(f[2], "gh.token");
    assert_eq!(f[3], "18");
    assert_eq!(f[5], "NEW");
    let line2 = text.lines().find(|l| l.starts_with(&id2)).unwrap();
    assert!(
        line2.contains(" dup ") && line2.ends_with("OVERWRITES"),
        "{line2}"
    );
    // Digest prefix matches the daemon's view.
    let items = raw_list(&mut c);
    assert!(entry(&items, &id1).digest.starts_with(f[1]));
    // Nothing was imported by listing.
    assert_eq!(inbox_ids(&root).len(), 2);
    drop(d);
}

#[test]
fn seal_checks_local_pubkey_against_vault() {
    let root = TestRoot::new();
    init_fast(&root);
    let (other_ek, _dk) = ml_kem_1024_keygen(&mut getrandom::SysRng).unwrap();
    let other_armored = encode_public_key_armored(&other_ek);
    // A foreign key elsewhere is not cross-checked (explicit `--out`).
    let foreign = root.user_home.join("other.pub");
    std::fs::write(&foreign, &other_armored).unwrap();
    let out_path = root.user_home.join("drop.pvin");
    let out = cli(
        &root,
        &[
            "inbox",
            "seal",
            "--pubkey",
            foreign.to_str().unwrap(),
            "--name",
            "x",
            "--stdin",
            "--out",
            out_path.to_str().unwrap(),
        ],
        Some("some-secret-value\n"),
    );
    assert_ok(&out);
    assert!(out_path.is_file());
    assert!(stderr_of(&out).contains(&format_fingerprint(&ek_fingerprint(&other_ek))));
    // `--out` never overwrites.
    let before = std::fs::read(&out_path).unwrap();
    let out = cli(
        &root,
        &[
            "inbox",
            "seal",
            "--pubkey",
            foreign.to_str().unwrap(),
            "--name",
            "x",
            "--stdin",
            "--out",
            out_path.to_str().unwrap(),
        ],
        Some("some-secret-value\n"),
    );
    assert!(!out.status.success());
    assert_eq!(std::fs::read(&out_path).unwrap(), before);

    // A swapped `$PVAULT_HOME/vault.pub` no longer matches `vault.pv`.
    std::fs::write(root.paths().vault_pub(), &other_armored).unwrap();
    let out = cli(
        &root,
        &[
            "inbox",
            "seal",
            "--pubkey",
            &vault_pub(&root),
            "--name",
            "x",
            "--stdin",
        ],
        Some("some-secret-value\n"),
    );
    assert_fails_with(&out, "inbox_entry_invalid");
    assert!(inbox_ids(&root).is_empty());
    // Invalid name rejected locally.
    let foreign_s = foreign.to_str().unwrap().to_owned();
    let out = cli(
        &root,
        &[
            "inbox", "seal", "--pubkey", &foreign_s, "--name", "Bad Name", "--stdin",
        ],
        Some("some-secret-value\n"),
    );
    assert_fails_with(&out, "invalid_secret_name");
    // Too-short value rejected.
    let out = cli(
        &root,
        &[
            "inbox", "seal", "--pubkey", &foreign_s, "--name", "ok", "--stdin",
        ],
        Some("short\n"),
    );
    assert_fails_with(&out, "invalid_secret_value");
}

#[test]
fn seal_refuses_when_inbox_has_64() {
    let root = TestRoot::new();
    init_fast(&root);
    let dir = root.paths().inbox_dir();
    std::fs::create_dir_all(&dir).unwrap();
    for i in 0..64u64 {
        std::fs::write(dir.join(format!("{i:016x}.pvin")), b"junk").unwrap();
    }
    let out = cli(
        &root,
        &[
            "inbox",
            "seal",
            "--pubkey",
            &vault_pub(&root),
            "--name",
            "x",
            "--stdin",
        ],
        Some("some-secret-value\n"),
    );
    assert_fails_with(&out, "inbox_full");
    assert_eq!(inbox_ids(&root).len(), 64);
    // An explicit `--out` elsewhere is not limited.
    let out_path = root.user_home.join("drop.pvin");
    let out = cli(
        &root,
        &[
            "inbox",
            "seal",
            "--pubkey",
            &vault_pub(&root),
            "--name",
            "x",
            "--stdin",
            "--out",
            out_path.to_str().unwrap(),
        ],
        Some("some-secret-value\n"),
    );
    assert_ok(&out);
    assert!(out_path.is_file());
}

#[test]
fn accept_via_pty_imports_and_unlinks() {
    let (root, _d, _c) = unlocked_setup();
    let id = seal(&root, "gh.token", "imported-secret-value");
    // Declining changes nothing.
    let (out, tty) = run_pty(&root, &["inbox", "accept", &id], &[PW, NO]);
    assert_ok(&out);
    assert!(
        tty.contains(&id) && tty.contains("gh.token") && tty.contains("NEW"),
        "{tty}"
    );
    assert!(inbox_file(&root, &id).is_file());
    assert_eq!(stored_value(&root, "gh.token"), None);

    let (out, tty) = run_pty(&root, &["inbox", "accept", &id], &[PW, YES]);
    assert_ok(&out);
    assert!(tty.contains(&id), "{tty}");
    assert!(stdout_of(&out).contains("imported"), "{}", stdout_of(&out));
    assert!(!inbox_file(&root, &id).exists());
    assert_eq!(
        stored_value(&root, "gh.token").as_deref(),
        Some(&b"imported-secret-value"[..])
    );
    let lines = audit_lines(&root);
    let ev = lines
        .iter()
        .find(|l| l["event"] == "inbox_accept")
        .expect("inbox_accept audited");
    assert_eq!(ev["argv"], serde_json::json!([id, "gh.token"]));
    // Unknown id afterwards.
    let (out, _) = run_pty(&root, &["inbox", "accept", &id], &[PW]);
    assert_fails_with(&out, "inbox_entry_invalid");
}

#[test]
fn accept_refuses_silent_overwrite_then_overwrite_succeeds() {
    let (root, _d, mut c) = unlocked_setup();
    secret_set(&mut c, "dup", b"original-value");
    let id = seal(&root, "dup", "replacement-value");
    let (out, _) = run_pty(&root, &["inbox", "accept", &id], &[PW]);
    assert_fails_with(&out, "secret_exists");
    assert!(inbox_file(&root, &id).is_file());
    assert_eq!(
        stored_value(&root, "dup").as_deref(),
        Some(&b"original-value"[..])
    );
    // The daemon itself never overwrites without the flag.
    let mut c = authed(&root);
    let digest = entry(&raw_list(&mut c), &id).digest.clone();
    match c.call(&ClientMsg::InboxAccept {
        entries: vec![InboxAcceptEntry {
            id: id.clone(),
            digest,
        }],
        overwrite: false,
    }) {
        DaemonMsg::InboxAcceptReply { imported, skipped } => {
            assert!(imported.is_empty());
            assert_eq!(skipped, vec![id.clone()]);
        }
        other => panic!("{other:?}"),
    }
    assert!(inbox_file(&root, &id).is_file());

    let (out, tty) = run_pty(&root, &["inbox", "accept", &id, "--overwrite"], &[PW, YES]);
    assert_ok(&out);
    assert!(tty.contains("OVERWRITES existing"), "{tty}");
    assert!(!inbox_file(&root, &id).exists());
    assert_eq!(
        stored_value(&root, "dup").as_deref(),
        Some(&b"replacement-value"[..])
    );
    assert_eq!(open_body(&root).secret("dup").unwrap().rotations, 1);
}

#[test]
fn accept_all_skips_collisions_without_overwrite() {
    let (root, _d, mut c) = unlocked_setup();
    secret_set(&mut c, "dup", b"original-value");
    let dup = seal(&root, "dup", "replacement-value");
    let fresh = seal(&root, "fresh", "fresh-secret-value");
    let fresh2 = seal(&root, "fresh2", "fresh-secret-value-2");
    // A corrupt entry is listed but never accepted.
    let junk = "00000000000000aa";
    std::fs::write(inbox_file(&root, junk), b"junk").unwrap();

    let (out, tty) = run_pty(&root, &["inbox", "accept", "--all"], &[PW, YES]);
    assert_ok(&out);
    assert!(tty.contains(&fresh) && tty.contains(&fresh2), "{tty}");
    assert!(!tty.contains(&dup), "{tty}");
    assert!(!inbox_file(&root, &fresh).exists());
    assert!(!inbox_file(&root, &fresh2).exists());
    assert!(inbox_file(&root, &dup).is_file());
    assert!(inbox_file(&root, junk).is_file());
    assert_eq!(
        stored_value(&root, "fresh").as_deref(),
        Some(&b"fresh-secret-value"[..])
    );
    assert_eq!(
        stored_value(&root, "dup").as_deref(),
        Some(&b"original-value"[..])
    );
    // Only the collision remains acceptable; without --overwrite: nothing to do.
    let (out, _) = run_pty(&root, &["inbox", "accept", "--all"], &[PW]);
    assert_ok(&out);
    assert!(
        stdout_of(&out).contains("no inbox entries to accept"),
        "{}",
        stdout_of(&out)
    );
    let (out, _) = run_pty(
        &root,
        &["inbox", "accept", "--all", "--overwrite"],
        &[PW, YES],
    );
    assert_ok(&out);
    assert!(!inbox_file(&root, &dup).exists());
    assert_eq!(
        stored_value(&root, "dup").as_deref(),
        Some(&b"replacement-value"[..])
    );
    assert!(inbox_file(&root, junk).is_file());
}

#[test]
fn accept_digest_bound_rejects_swapped_file() {
    let (root, _d, _c) = unlocked_setup();
    let id = seal(&root, "victim", "original-sealed-value");
    let mut c = authed(&root);
    let stale = entry(&raw_list(&mut c), &id).digest.clone();
    // Swap in a different valid entry under the same id.
    let other = seal(&root, "attacker", "attacker-sealed-value");
    std::fs::rename(inbox_file(&root, &other), inbox_file(&root, &id)).unwrap();
    let swapped = std::fs::read(inbox_file(&root, &id)).unwrap();
    match c.call(&ClientMsg::InboxAccept {
        entries: vec![InboxAcceptEntry {
            id: id.clone(),
            digest: stale,
        }],
        overwrite: false,
    }) {
        DaemonMsg::Error { code, .. } => assert_eq!(code, ErrorCode::InboxDigestMismatch),
        other => panic!("{other:?}"),
    }
    assert_eq!(std::fs::read(inbox_file(&root, &id)).unwrap(), swapped);
    assert_eq!(stored_value(&root, "victim"), None);
    assert_eq!(stored_value(&root, "attacker"), None);
    // A malformed digest is an invalid request.
    let mut c = authed(&root);
    match c.call(&ClientMsg::InboxAccept {
        entries: vec![InboxAcceptEntry {
            id: id.clone(),
            digest: "zz".into(),
        }],
        overwrite: false,
    }) {
        DaemonMsg::Error { code, .. } => assert_eq!(code, ErrorCode::InvalidRequest),
        other => panic!("{other:?}"),
    }
    // Inbox RPCs require authentication.
    let mut c = Conn::admin(&root.paths().admin_sock()).unwrap();
    match c.call(&ClientMsg::InboxList) {
        DaemonMsg::Error { code, .. } => assert_eq!(code, ErrorCode::AuthFailed),
        other => panic!("{other:?}"),
    }
}

#[test]
fn reject_unlinks_and_audits() {
    let (root, _d, _c) = unlocked_setup();
    let id = seal(&root, "spam", "unwanted-secret-value");
    let (out, _) = run_pty(&root, &["inbox", "reject", &id], &[PW]);
    assert_ok(&out);
    assert!(
        stdout_of(&out).contains(&format!("rejected {id}")),
        "{}",
        stdout_of(&out)
    );
    assert!(!inbox_file(&root, &id).exists());
    assert_eq!(stored_value(&root, "spam"), None);
    let lines = audit_lines(&root);
    let ev = lines
        .iter()
        .find(|l| l["event"] == "inbox_reject")
        .expect("inbox_reject audited");
    assert_eq!(ev["argv"], serde_json::json!([id]));
    // Corrupt entries can be rejected too; bad ids cannot.
    let junk = "00000000000000bb";
    std::fs::write(inbox_file(&root, junk), b"junk").unwrap();
    let (out, _) = run_pty(&root, &["inbox", "reject", junk], &[PW]);
    assert_ok(&out);
    assert!(!inbox_file(&root, junk).exists());
    let (out, _) = run_pty(&root, &["inbox", "reject", "../vault"], &[PW]);
    assert_fails_with(&out, "inbox_entry_invalid");
    assert!(root.paths().vault_pv().is_file());
}

fn sha256_hex(p: &Path) -> String {
    hex_lower(&fs_io::sha256_file_nofollow(p, 1 << 30).unwrap())
}

#[test]
fn accepted_secret_is_redacted_in_exec_output() {
    let root = TestRoot::new();
    init_fast(&root);
    let tools = root.user_home.parent().unwrap().join("tools");
    std::fs::create_dir_all(&tools).unwrap();
    let exec = tools.join("fake");
    std::fs::copy(FAKE, &exec).unwrap();
    std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();
    let exec = std::fs::canonicalize(&exec).unwrap();
    let policy = format!(
        "schema = 1\nversion = 2\n\n[settings]\n\n[tools.fake]\nexec = \"{}\"\n\
         sha256 = \"{}\"\n\n[tools.fake.env]\nFAKE_TOKEN = \"secret:tok\"\n\n\
         [tools.fake.args]\nallow_prefixes = [[\"print-env\"]]\n",
        exec.display(),
        sha256_hex(&exec)
    );
    sign_offline(&root, PASSWORD, &PolicyScope::Global, &policy);
    let _d = start_daemon(&root);
    drop(unlock(&root, 3600));
    let project = root.project("p");
    let shim = |root: &TestRoot| {
        let mut cmd = pvault(root);
        cmd.current_dir(&project)
            .args(["shim", "fake", "--", "print-env", "FAKE_TOKEN"]);
        run_with_stdin(cmd, None)
    };
    // Not there yet.
    let out = shim(&root);
    assert_eq!(out.status.code(), Some(126), "{}", stderr_of(&out));
    assert!(
        stderr_of(&out).contains("secret_missing"),
        "{}",
        stderr_of(&out)
    );

    let value = "inbox-delivered-token-123";
    let id = seal(&root, "tok", value);
    let (out, _) = run_pty(&root, &["inbox", "accept", &id], &[PW, YES]);
    assert_ok(&out);
    // Same daemon session, no re-unlock: the new secret is scrubbed.
    let out = shim(&root);
    assert_ok(&out);
    assert_eq!(stdout_of(&out), "[REDACTED:tok]\n");
    assert!(!String::from_utf8_lossy(&out.stdout).contains(value));
}
