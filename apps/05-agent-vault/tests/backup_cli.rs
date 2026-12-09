//! Stego backup & restore CLI (T6.2): `pvault backup --stego` (single
//! password, Shamir, ML-KEM recipient), `pvault backup-keygen` and
//! `pvault restore --stego`, including the daemon-stopped guard, `PNAB`
//! traversal rejection, overwrite refusal, capacity preflight and the
//! `vault_restore` audit generation reset.

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::time::{Duration, Instant};

use pentimento_agent_vault::ipc::frame::{
    parse_control, write_control, write_frame, FrameReader, FrameType, IdlePolicy,
};
use pentimento_agent_vault::ipc::proto::{ClientMsg, DaemonMsg, Role};
use pentimento_agent_vault::paths::PvPaths;
use pentimento_agent_vault::vault::backup::{
    decode_cover_png, AUTO_PARANOID_HINT, BUNDLE_FILENAME, BUNDLE_MAGIC, BUNDLE_VERSION,
};
use pentimento_agent_vault::vault::format::{
    client_mac, derive_keys, derive_root, open_vault, parse_header, read_vault_file, KdfId, RootKey,
};
use pentimento_agent_vault::vault::store::VaultBody;
use pentimento_agent_vault::{hex_decode, hex_lower};
use pentimento_core::container::format::seal_single;
use pentimento_core::container::payload::{FilePayload, Payload};
use pentimento_core::crypto::symmetric::KdfProfile;

const BIN: &str = env!("CARGO_BIN_EXE_pentimento-agent-vault");
const PASSWORD: &str = "backup cli vault password";
const BACKUP_PW: &str = "Quartz-lantern harbor 7 violet drums!";
const KEY_PW: &str = "Obsidian-meadow kettle 42 saffron gulls";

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
            .prefix("pv-bk")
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

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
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

fn cli(root: &TestRoot, args: &[&dyn AsRef<std::ffi::OsStr>], stdin: Option<&str>) -> Output {
    let mut cmd = pvault(root);
    for a in args {
        cmd.arg(a);
    }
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
    // Paranoid Argon2id in release tests can take a while.
    if wait_with_timeout(&mut child, Duration::from_secs(600)).is_none() {
        let _ = child.kill();
    }
    child.wait_with_output().unwrap()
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
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout={} stderr={}",
        stdout_of(out),
        stderr_of(out)
    );
    assert!(
        stderr_of(out).contains(&format!("pvault: {code}:")),
        "expected {code}, stderr={}",
        stderr_of(out)
    );
}

fn init_fast(root: &TestRoot) {
    let out = cli(
        root,
        &[
            &"init",
            &"--kdf",
            &"fast-test",
            &"--weak-password",
            &"--password-stdin",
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
    fn hello(path: &Path, role: Role) -> Result<Self, String> {
        let stream = UnixStream::connect(path).map_err(|e| e.to_string())?;
        let reader = FrameReader::with_timeout(
            stream.try_clone().map_err(|e| e.to_string())?,
            Duration::from_secs(30),
        );
        let mut c = Self { stream, reader };
        c.send(&ClientMsg::Hello {
            proto: 1,
            role,
            client: "backup-cli-test".into(),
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

/// A noisy RGB PNG (a natural-looking cover) of `side × side` pixels.
fn noise_png(side: u32, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let len = (side as usize) * (side as usize) * 3;
    let mut pixels = Vec::with_capacity(len);
    for _ in 0..len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        pixels.push((state >> 24) as u8);
    }
    let mut out = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut out, side, side);
        enc.set_color(png::ColorType::Rgb);
        enc.set_depth(png::BitDepth::Eight);
        let mut w = enc.write_header().unwrap();
        w.write_image_data(&pixels).unwrap();
        w.finish().unwrap();
    }
    out
}

fn write_cover(root: &TestRoot, name: &str, side: u32, seed: u64) -> PathBuf {
    let p = root.path(name);
    std::fs::write(&p, noise_png(side, seed)).unwrap();
    p
}

/// Output PNG paths printed one per line by `pvault backup`.
fn png_outputs(out: &Output, out_dir: &Path) -> Vec<PathBuf> {
    let pngs: Vec<PathBuf> = stdout_of(out)
        .lines()
        .map(str::trim)
        .filter(|l| l.ends_with(".png"))
        .map(PathBuf::from)
        .collect();
    for p in &pngs {
        assert!(p.starts_with(out_dir), "{} outside out dir", p.display());
        let name = p.file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with("pv-"), "non-neutral name {name}");
        let meta = std::fs::metadata(p).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600, "{name}");
    }
    pngs
}

fn backup_single(root: &TestRoot, kdf: &str) -> PathBuf {
    let cover = write_cover(root, "cover.png", 320, 1);
    let out_dir = root.path("out");
    let out = cli(
        root,
        &[
            &"backup",
            &"--stego",
            &"--cover",
            &cover,
            &"--out-dir",
            &out_dir,
            &"--kdf",
            &kdf,
            &"--password-stdin",
        ],
        Some(&format!("{BACKUP_PW}\n")),
    );
    assert_ok(&out);
    let pngs = png_outputs(&out, &out_dir);
    assert_eq!(pngs.len(), 1, "{}", stdout_of(&out));
    pngs.into_iter().next().unwrap()
}

fn home_files(root: &TestRoot) -> Vec<(String, Vec<u8>)> {
    let p = root.paths();
    [
        ("vault.pv", p.vault_pv()),
        ("vault.pub", p.vault_pub()),
        ("signer.ppk", p.signer_ppk()),
        ("policy.toml", p.policy_toml()),
        ("policy.toml.sig", p.policy_sig()),
    ]
    .into_iter()
    .map(|(n, path)| (n.to_owned(), std::fs::read(path).unwrap()))
    .collect()
}

// ---------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------

#[test]
fn backup_restore_single_password_fasttest_roundtrip() {
    let root = TestRoot::new();
    init_fast(&root);
    let before = home_files(&root);
    let png = backup_single(&root, "fast-test");

    // Bump the vault after the backup.
    {
        let _d = start_daemon(&root);
        let mut c = unlock(&root);
        secret_set(&mut c, "extra.token", b"written-after-backup");
    }
    assert!(open_body(&root).secret("extra.token").is_some());

    let out = cli(
        &root,
        &[
            &"restore",
            &"--stego",
            &png,
            &"--kdf",
            &"fast-test",
            &"--password-stdin",
            &"--force",
        ],
        Some(&format!("{BACKUP_PW}\n")),
    );
    assert_ok(&out);
    assert!(stdout_of(&out).contains("vault.pv"), "{}", stdout_of(&out));
    assert_eq!(home_files(&root), before);
    assert!(open_body(&root).secret("extra.token").is_none());
    let mode = |p: PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(root.paths().vault_pv()), 0o600);
    assert_eq!(mode(root.paths().vault_pub()), 0o644);
}

#[test]
fn backup_restore_shamir_2_of_3() {
    let root = TestRoot::new();
    init_fast(&root);
    let before = home_files(&root);
    let covers: Vec<PathBuf> = (0..3)
        .map(|i| write_cover(&root, &format!("c{i}.png"), 320, 10 + i))
        .collect();
    let out_dir = root.path("shares");
    let out = cli(
        &root,
        &[
            &"backup",
            &"--stego",
            &"--cover",
            &covers[0],
            &"--cover",
            &covers[1],
            &"--cover",
            &covers[2],
            &"--threshold",
            &"2",
            &"--out-dir",
            &out_dir,
            &"--kdf",
            &"fast-test",
            &"--password-stdin",
        ],
        Some(&format!("{BACKUP_PW}\n")),
    );
    assert_ok(&out);
    let pngs = png_outputs(&out, &out_dir);
    assert_eq!(pngs.len(), 3);

    // Restore into a fresh home from shares 1 and 3.
    let fresh = TestRoot::new();
    let out = cli(
        &fresh,
        &[
            &"restore",
            &"--stego",
            &pngs[0],
            &pngs[2],
            &"--kdf",
            &"fast-test",
            &"--password-stdin",
        ],
        Some(&format!("{BACKUP_PW}\n")),
    );
    assert_ok(&out);
    assert_eq!(home_files(&fresh), before);

    // A single share is not enough.
    let lone = TestRoot::new();
    let out = cli(
        &lone,
        &[
            &"restore",
            &"--stego",
            &pngs[1],
            &"--kdf",
            &"fast-test",
            &"--password-stdin",
        ],
        Some(&format!("{BACKUP_PW}\n")),
    );
    assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
    assert!(!lone.paths().vault_pv().exists());
}

#[test]
fn backup_restore_kem_recipient() {
    let root = TestRoot::new();
    init_fast(&root);
    let before = home_files(&root);
    let prefix = root.path("rk");
    let out = cli(
        &root,
        &[
            &"backup-keygen",
            &"--out",
            &prefix,
            &"--kdf",
            &"fast-test",
            &"--password-stdin",
        ],
        Some(&format!("{KEY_PW}\n")),
    );
    assert_ok(&out);
    let pub_path = root.path("rk.pub");
    let pdk_path = root.path("rk.pdk");
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&pub_path), 0o644);
    assert_eq!(mode(&pdk_path), 0o600);
    assert!(stdout_of(&out).contains("rk.pub"));
    assert!(stdout_of(&out).contains("rk.pdk"));

    // Keygen refuses to clobber.
    let again = cli(
        &root,
        &[
            &"backup-keygen",
            &"--out",
            &prefix,
            &"--kdf",
            &"fast-test",
            &"--password-stdin",
        ],
        Some(&format!("{KEY_PW}\n")),
    );
    assert_eq!(again.status.code(), Some(1));

    let cover = write_cover(&root, "cover.png", 320, 3);
    let out_dir = root.path("out");
    // No password needed for a recipient backup (stdin closed).
    let out = cli(
        &root,
        &[
            &"backup",
            &"--stego",
            &"--cover",
            &cover,
            &"--recipient",
            &pub_path,
            &"--out-dir",
            &out_dir,
        ],
        None,
    );
    assert_ok(&out);
    let pngs = png_outputs(&out, &out_dir);
    assert_eq!(pngs.len(), 1);

    let fresh = TestRoot::new();
    let wrong = cli(
        &fresh,
        &[
            &"restore",
            &"--stego",
            &pngs[0],
            &"--key",
            &pdk_path,
            &"--password-stdin",
        ],
        Some("not the key password\n"),
    );
    assert_eq!(wrong.status.code(), Some(1));
    assert!(!fresh.paths().vault_pv().exists());

    let out = cli(
        &fresh,
        &[
            &"restore",
            &"--stego",
            &pngs[0],
            &"--key",
            &pdk_path,
            &"--password-stdin",
        ],
        Some(&format!("{KEY_PW}\n")),
    );
    assert_ok(&out);
    assert_eq!(home_files(&fresh), before);
}

#[test]
fn restore_refuses_running_daemon_even_locked() {
    let root = TestRoot::new();
    init_fast(&root);
    let png = backup_single(&root, "fast-test");
    let _d = start_daemon(&root);
    let out = cli(
        &root,
        &[
            &"restore",
            &"--stego",
            &png,
            &"--kdf",
            &"fast-test",
            &"--password-stdin",
            &"--force",
        ],
        Some(&format!("{BACKUP_PW}\n")),
    );
    assert_fails_with(&out, "daemon_running");
    assert!(stderr_of(&out).contains("daemon is running; run pvault daemon --stop first"));
}

#[test]
fn restore_rejects_traversal_pnab() {
    let root = TestRoot::new();
    let mut bundle = Vec::new();
    bundle.extend_from_slice(&BUNDLE_MAGIC);
    bundle.push(BUNDLE_VERSION);
    bundle.push(5);
    let names = [
        "../../.bashrc",
        "vault.pub",
        "signer.ppk",
        "policy.toml",
        "policy.toml.sig",
    ];
    for name in names {
        let data = b"echo pwned\n";
        bundle.push(u8::try_from(name.len()).unwrap());
        bundle.extend_from_slice(name.as_bytes());
        bundle.extend_from_slice(&u32::try_from(data.len()).unwrap().to_be_bytes());
        bundle.extend_from_slice(data);
    }
    let payload = Payload::File(FilePayload {
        filename: BUNDLE_FILENAME.to_owned(),
        data: bundle,
    });
    let cover = decode_cover_png(&noise_png(320, 4)).unwrap();
    let (png, _) = seal_single(
        &cover,
        &payload,
        BACKUP_PW,
        KdfProfile::FastTest,
        false,
        &mut getrandom::SysRng,
    )
    .unwrap();
    let img = root.path("evil.png");
    std::fs::write(&img, png).unwrap();

    let out = cli(
        &root,
        &[
            &"restore",
            &"--stego",
            &img,
            &"--kdf",
            &"fast-test",
            &"--password-stdin",
        ],
        Some(&format!("{BACKUP_PW}\n")),
    );
    assert_fails_with(&out, "bundle_invalid");
    assert!(!root.user_home.join(".bashrc").exists());
    assert!(!root.dir.path().join(".bashrc").exists());
    assert!(!root.paths().vault_pv().exists());
}

#[test]
fn restore_refuses_overwrite_without_force() {
    let root = TestRoot::new();
    init_fast(&root);
    let png = backup_single(&root, "fast-test");
    let vault_before = std::fs::read(root.paths().vault_pv()).unwrap();
    let out = cli(
        &root,
        &[
            &"restore",
            &"--stego",
            &png,
            &"--kdf",
            &"fast-test",
            &"--password-stdin",
        ],
        Some(&format!("{BACKUP_PW}\n")),
    );
    assert_fails_with(&out, "io_error");
    assert!(
        stderr_of(&out).contains("already exists"),
        "{}",
        stderr_of(&out)
    );
    assert_eq!(
        std::fs::read(root.paths().vault_pv()).unwrap(),
        vault_before
    );
}

#[test]
fn stop_restore_restart_unlock_audit_verify_passes() {
    let root = TestRoot::new();
    init_fast(&root);
    let png = backup_single(&root, "fast-test");

    let mut d = start_daemon(&root);
    {
        let mut c = unlock(&root);
        secret_set(&mut c, "bump.one", b"bump-value-one");
        secret_set(&mut c, "bump.two", b"bump-value-two");
    }
    d.stop();

    let out = cli(
        &root,
        &[
            &"restore",
            &"--stego",
            &png,
            &"--kdf",
            &"fast-test",
            &"--password-stdin",
            &"--force",
        ],
        Some(&format!("{BACKUP_PW}\n")),
    );
    assert_ok(&out);
    let log = std::fs::read_to_string(root.paths().audit_log()).unwrap();
    assert!(log.contains("\"vault_restore\""), "{log}");

    let _d = start_daemon(&root);
    let mut c = unlock(&root);
    c.send(&ClientMsg::AuditVerify).unwrap();
    match c.recv().unwrap() {
        DaemonMsg::AuditVerifyReply {
            ok, info, error, ..
        } => {
            assert!(ok, "audit verify failed: {error:?} info={info:?}");
            assert!(
                info.iter()
                    .any(|l| l.starts_with("generation baseline reset after vault_restore at seq")),
                "{info:?}"
            );
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn kem_restore_rejects_multiple_images() {
    let root = TestRoot::new();
    let a = write_cover(&root, "a.png", 64, 1);
    let b = write_cover(&root, "b.png", 64, 2);
    let key = root.path("k.pdk");
    std::fs::write(&key, "not a key").unwrap();
    let out = cli(
        &root,
        &[
            &"restore",
            &"--stego",
            &a,
            &b,
            &"--key",
            &key,
            &"--password-stdin",
        ],
        Some(&format!("{KEY_PW}\n")),
    );
    assert_fails_with(&out, "usage");
    assert!(
        stderr_of(&out).contains("exactly one"),
        "{}",
        stderr_of(&out)
    );
}

#[test]
fn capacity_preflight_cli_error() {
    let root = TestRoot::new();
    init_fast(&root);
    let cover = write_cover(&root, "tiny.png", 48, 9);
    let out_dir = root.path("out");
    // stdin is closed: the capacity error must come before any password read.
    let out = cli(
        &root,
        &[
            &"backup",
            &"--stego",
            &"--cover",
            &cover,
            &"--out-dir",
            &out_dir,
            &"--kdf",
            &"fast-test",
            &"--password-stdin",
        ],
        None,
    );
    assert_fails_with(&out, "insufficient_capacity");
    assert!(stderr_of(&out).contains("use a cover of at least"));
    assert!(!out_dir.exists() || std::fs::read_dir(&out_dir).unwrap().next().is_none());
}

#[test]
#[cfg_attr(debug_assertions, ignore)]
fn backup_restore_vault_and_paranoid_release() {
    for kdf in ["vault", "paranoid"] {
        let root = TestRoot::new();
        init_fast(&root);
        let before = home_files(&root);
        let png = backup_single(&root, kdf);
        let fresh = TestRoot::new();
        let out = cli(
            &fresh,
            &[
                &"restore",
                &"--stego",
                &png,
                &"--kdf",
                &kdf,
                &"--password-stdin",
            ],
            Some(&format!("{BACKUP_PW}\n")),
        );
        assert_ok(&out);
        assert_eq!(home_files(&fresh), before, "{kdf}");

        if kdf == "paranoid" {
            let other = TestRoot::new();
            let out = cli(
                &other,
                &[
                    &"restore",
                    &"--stego",
                    &png,
                    &"--kdf",
                    &"auto",
                    &"--password-stdin",
                ],
                Some("definitely the wrong password\n"),
            );
            assert_fails_with(&out, "wrong_password_or_tampered");
            assert!(
                stderr_of(&out).contains(AUTO_PARANOID_HINT),
                "{}",
                stderr_of(&out)
            );
        }
    }
}
