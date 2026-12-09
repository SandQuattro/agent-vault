//! Exec engine: binary pin verification, the C12 child environment, the
//! per-exec ephemeral home, the concurrent-child cap and child spawning /
//! process-group termination.
//!
//! No `unsafe` here (the crate is `#![deny(unsafe_code)]`); the only
//! `pre_exec` hook lives in [`crate::sys::set_pre_exec_fchdir`].

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsStr;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::ipc::proto::DenyCode;
use crate::paths::{ensure_dir_0700, PvPaths};
use crate::policy::eval::{Denial, ExecPlan};
use crate::policy::presets::BASE_HARDENING_ENV;
use crate::policy::schema::{EnvValue, HomeMode};
use crate::sys::{self, KillSignal};
use crate::vault::format::macs_equal;
use crate::vault::store::VaultBody;
use crate::{fs_io, hex_decode, ErrorCode, PvError, PvResult};

/// Maximum concurrently brokered child processes.
pub const MAX_CHILDREN: usize = super::MAX_CHILDREN;
/// Largest executable / interpreter the pin check will hash (512 MiB).
pub const MAX_EXEC_FILE_LEN: u64 = 536_870_912;
/// How long a SIGTERMed process group gets before SIGKILL.
pub const KILL_GRACE: Duration = Duration::from_secs(5);
/// C12 layer 1: lowest-precedence defaults.
pub const BASE_DEFAULT_ENV: [(&str, &str); 2] = [("TERM", "dumb"), ("LANG", "C.UTF-8")];

/// Upper bound on [`PinCache`] entries; the cache is cleared when full.
const PIN_CACHE_MAX: usize = 1024;
/// [`terminate_group`] poll interval.
const REAP_POLL: Duration = Duration::from_millis(20);

fn denial(code: DenyCode, message: impl Into<String>) -> Denial {
    Denial {
        code,
        message: message.into(),
    }
}

// ---- binary pins ----

/// `(st_dev, st_ino, st_size, mtime_ns, ctime_ns)`.
type PinKey = (u64, u64, u64, i128, i128);

/// Memoized SHA-256 digests keyed by file identity and change times, so an
/// unchanged binary is hashed once. Any in-place rewrite bumps `ctime`
/// (which userspace cannot set), invalidating the entry.
#[derive(Debug, Default)]
pub struct PinCache {
    inner: Mutex<HashMap<PinKey, [u8; 32]>>,
}

impl PinCache {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<PinKey, [u8; 32]>> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.lock().len()
    }
}

/// Verifies that `path` is a regular, non-symlink file of at most
/// [`MAX_EXEC_FILE_LEN`] bytes whose SHA-256 equals `expected_sha256_hex`.
/// Every failure is [`DenyCode::BinaryHashMismatch`].
pub fn verify_pin(path: &Path, expected_sha256_hex: &str, cache: &PinCache) -> Result<(), Denial> {
    let mismatch = |why: &str| {
        denial(
            DenyCode::BinaryHashMismatch,
            format!("{}: {why}", path.display()),
        )
    };
    let expected = hex_decode::<32>(expected_sha256_hex)
        .map_err(|_| mismatch("pinned sha256 is not 64 hex digits"))?;
    let (file, meta) = fs_io::open_regular_nofollow(path, MAX_EXEC_FILE_LEN)
        .map_err(|e| mismatch(&format!("not a pinnable regular file ({})", e.message)))?;
    let key: PinKey = (
        meta.dev(),
        meta.ino(),
        meta.len(),
        i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec()),
        i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec()),
    );
    let cached = cache.lock().get(&key).copied();
    let actual = match cached {
        Some(d) => d,
        None => {
            let d = fs_io::sha256_open_file(&file, MAX_EXEC_FILE_LEN)
                .map_err(|e| mismatch(&format!("cannot hash ({})", e.message)))?;
            let mut map = cache.lock();
            if map.len() >= PIN_CACHE_MAX {
                map.clear();
            }
            map.insert(key, d);
            d
        }
    };
    if macs_equal(&actual, &expected) {
        Ok(())
    } else {
        Err(mismatch("sha256 does not match the pinned digest"))
    }
}

// ---- child environment (C12) ----

/// `PATH` for the child: `/usr/bin`, `/bin` (macOS: also `/opt/homebrew/bin`),
/// the executable's directory and the interpreter's directory, first
/// occurrence wins. Directories that are not UTF-8 or contain `:` are skipped
/// (the binaries are always invoked by absolute path anyway).
pub fn child_path_var(exec: &Path, interpreter: Option<&Path>) -> String {
    #[cfg(not(target_os = "macos"))]
    const SYSTEM: &[&str] = &["/usr/bin", "/bin"];
    #[cfg(target_os = "macos")]
    const SYSTEM: &[&str] = &["/usr/bin", "/bin", "/opt/homebrew/bin"];
    let mut dirs: Vec<&str> = SYSTEM.to_vec();
    let parents = [Some(exec), interpreter]
        .into_iter()
        .flatten()
        .filter_map(Path::parent)
        .filter_map(Path::to_str)
        .filter(|d| !d.is_empty() && !d.contains(':'));
    for d in parents {
        if !dirs.contains(&d) {
            dirs.push(d);
        }
    }
    dirs.join(":")
}

/// The `HOME` the child gets: the ephemeral exec home for
/// [`HomeMode::Isolated`], the user's real home for [`HomeMode::Inherit`].
/// `TMPDIR` is always [`ExecHome::tmp`].
pub fn select_home<'a>(plan: &ExecPlan, exec_home: &'a ExecHome, user_home: &'a Path) -> &'a Path {
    match plan.rule.home {
        HomeMode::Isolated => exec_home.home(),
        HomeMode::Inherit => user_home,
    }
}

/// A child environment: `(name, value)` pairs, sorted by name, values
/// zeroized on drop.
pub type ChildEnv = Vec<(String, Zeroizing<Vec<u8>>)>;

/// Builds the child environment from the C12 layers (later wins):
/// base defaults, filtered client env, preset static env, rule static env,
/// injected secrets, immutable hardening. Sorted by name.
pub fn build_child_env(
    plan: &ExecPlan,
    body: &VaultBody,
    home: &Path,
    tmpdir: &Path,
) -> Result<ChildEnv, Denial> {
    fn put(env: &mut BTreeMap<String, Zeroizing<Vec<u8>>>, k: &str, v: &[u8]) {
        env.insert(k.to_owned(), Zeroizing::new(v.to_vec()));
    }
    let mut env = BTreeMap::new();
    // 1. Base defaults.
    for (k, v) in BASE_DEFAULT_ENV {
        put(&mut env, k, v.as_bytes());
    }
    // 2. Filtered client env.
    for (k, v) in &plan.client_env {
        put(&mut env, k, v.as_bytes());
    }
    // 3. Preset static env.
    for (k, v) in &plan.rules.preset_static_env {
        put(&mut env, k, v.as_bytes());
    }
    // 4. Rule static env.
    for (k, v) in &plan.rules.env {
        if let EnvValue::Literal(v) = v {
            put(&mut env, k, v.as_bytes());
        }
    }
    // 5. Injected secrets.
    for (k, v) in &plan.rules.env {
        if let EnvValue::Secret(name) = v {
            let entry = body.secret(name).ok_or_else(|| {
                denial(
                    DenyCode::SecretMissing,
                    format!("secret '{name}' not found"),
                )
            })?;
            env.insert(k.clone(), entry.value.clone());
        }
    }
    // 6. Immutable hardening (highest precedence).
    let path = child_path_var(&plan.rule.exec, plan.rule.interpreter.as_deref());
    put(&mut env, "PATH", path.as_bytes());
    put(&mut env, "HOME", home.as_os_str().as_bytes());
    put(&mut env, "TMPDIR", tmpdir.as_os_str().as_bytes());
    put(&mut env, "SHELL", b"/bin/false");
    for (k, v) in BASE_HARDENING_ENV {
        put(&mut env, k, v.as_bytes());
    }
    for (k, v) in &plan.rules.immutable_env {
        put(&mut env, k, v.as_bytes());
    }
    Ok(env.into_iter().collect())
}

// ---- ephemeral home ----

/// A per-exec `0700` home (`run/exec-home/<exec_id>`) with a `0700` `tmp/`;
/// removed recursively on drop.
#[derive(Debug)]
pub struct ExecHome {
    path: PathBuf,
}

impl ExecHome {
    /// Creates a FRESH `run/exec-home/<exec_id>` (an existing one is an
    /// error, never reused). `exec_id` must be 1..=64 of `[0-9a-z]`.
    pub fn create(paths: &PvPaths, exec_id: &str) -> PvResult<Self> {
        use std::os::unix::fs::DirBuilderExt;
        let valid = !exec_id.is_empty()
            && exec_id.len() <= 64
            && exec_id
                .bytes()
                .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase());
        if !valid {
            return Err(PvError::new(ErrorCode::InvalidRequest, "invalid exec id"));
        }
        ensure_dir_0700(&paths.exec_home_root())?;
        let path = paths.exec_home(exec_id);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|e| {
                PvError::new(
                    ErrorCode::IoError,
                    format!("cannot create exec home {}: {e}", path.display()),
                )
            })?;
        // From here on the directory is ours: Drop cleans it up on error.
        let home = Self { path };
        ensure_dir_0700(home.home())?;
        ensure_dir_0700(&home.tmp())?;
        Ok(home)
    }

    pub fn home(&self) -> &Path {
        &self.path
    }

    pub fn tmp(&self) -> PathBuf {
        self.path.join("tmp")
    }
}

impl Drop for ExecHome {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

// ---- concurrency cap ----

/// Counts live brokered children; at most [`MAX_CHILDREN`].
#[derive(Debug, Default)]
pub struct ChildSlots {
    active: Arc<AtomicUsize>,
}

/// One held [`ChildSlots`] slot; released on drop.
#[derive(Debug)]
pub struct SlotGuard {
    active: Arc<AtomicUsize>,
}

impl ChildSlots {
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes a slot, or [`DenyCode::TooManyExecs`] when all are in use.
    pub fn acquire(&self) -> Result<SlotGuard, Denial> {
        self.active
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < MAX_CHILDREN).then_some(n + 1)
            })
            .map(|_| SlotGuard {
                active: Arc::clone(&self.active),
            })
            .map_err(|_| {
                denial(
                    DenyCode::TooManyExecs,
                    format!("at most {MAX_CHILDREN} concurrent execs"),
                )
            })
    }

    /// Number of slots currently held.
    pub fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::Release);
    }
}

// ---- spawn / terminate ----

/// A spawned child that leads its own process group.
#[derive(Debug)]
pub struct ChildHandle {
    pub child: std::process::Child,
    pub pgid: i32,
    pub started: Instant,
}

/// Spawns the plan's command with exactly `env`, in its own process group,
/// with its working directory set from `dirfd` (`fchdir` before `exec`).
/// stdout/stderr are piped; stdin is piped or `/dev/null`.
pub fn spawn_child(
    plan: &ExecPlan,
    env: &[(String, Zeroizing<Vec<u8>>)],
    dirfd: OwnedFd,
    stdin_piped: bool,
) -> Result<ChildHandle, Denial> {
    let mut cmd = match &plan.rule.interpreter {
        Some(interp) => {
            let mut c = Command::new(interp);
            c.arg(&plan.rule.exec);
            c
        }
        None => Command::new(&plan.rule.exec),
    };
    cmd.args(&plan.argv);
    cmd.env_clear();
    for (k, v) in env {
        cmd.env(k, OsStr::from_bytes(v.as_slice()));
    }
    cmd.process_group(0);
    sys::set_pre_exec_fchdir(&mut cmd, dirfd);
    cmd.stdin(if stdin_piped {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    let spawned = cmd.spawn();
    // Drops the parent's copies of the env values and the directory fd.
    drop(cmd);
    let mut child = spawned.map_err(|e| {
        denial(
            DenyCode::SpawnFailed,
            format!("cannot spawn {}: {e}", plan.rule.exec.display()),
        )
    })?;
    let Ok(pgid) = i32::try_from(child.id()) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(denial(DenyCode::SpawnFailed, "child pid out of range"));
    };
    Ok(ChildHandle {
        child,
        pgid,
        started: Instant::now(),
    })
}

/// SIGTERM the child's process group, wait up to [`KILL_GRACE`], then SIGKILL
/// the group and reap the child. No-op if the child already exited.
pub fn terminate_group(handle: &mut ChildHandle) {
    if !matches!(handle.child.try_wait(), Ok(None)) {
        return;
    }
    let _ = sys::kill_process_group(handle.pgid, KillSignal::Term);
    let deadline = Instant::now() + KILL_GRACE;
    while Instant::now() < deadline {
        match handle.child.try_wait() {
            Ok(None) => std::thread::sleep(REAP_POLL),
            _ => return,
        }
    }
    let _ = sys::kill_process_group(handle.pgid, KillSignal::Kill);
    let _ = handle.child.wait();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::proto::ExecMode;
    use crate::policy::eval::{effective_rules, ModeKind};
    use crate::policy::presets::PresetName;
    use crate::policy::schema::{ArgRules, ToolRule};
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;

    fn tool_rule(exec: &str, preset: Option<PresetName>) -> ToolRule {
        ToolRule {
            mode: ExecMode::BrokeredExec,
            exec: PathBuf::from(exec),
            sha256: "a".repeat(64),
            interpreter: None,
            interpreter_sha256: None,
            preset,
            home: HomeMode::Isolated,
            stdin: true,
            workspaces: Vec::new(),
            pass_env: Vec::new(),
            approve_all: false,
            allow_git_workspace: false,
            env: BTreeMap::new(),
            args: ArgRules::default(),
        }
    }

    fn plan_for(rule: ToolRule, mode: ModeKind) -> ExecPlan {
        let rules = effective_rules("t", &rule, mode, &[]).unwrap();
        ExecPlan {
            exec_id: "0123456789abcdef".to_owned(),
            tool: "t".to_owned(),
            rule,
            rules,
            argv: Vec::new(),
            canonical_cwd: PathBuf::from("/"),
            canonical_workspace: PathBuf::from("/"),
            mode,
            client_env: BTreeMap::new(),
            stdin: false,
            manifest_dirs: Vec::new(),
            counter_advances: Vec::new(),
            approval: None,
        }
    }

    fn body_with(secrets: &[(&str, &[u8])]) -> VaultBody {
        let mut b = VaultBody::new([1; 32], [2; 32], false, 0);
        for (n, v) in secrets {
            b.secret_set(n, v, 0).unwrap();
        }
        b
    }

    fn env_map(env: &[(String, Zeroizing<Vec<u8>>)]) -> BTreeMap<String, String> {
        env.iter()
            .map(|(k, v)| (k.clone(), String::from_utf8(v.to_vec()).unwrap()))
            .collect()
    }

    fn get<'a>(m: &'a BTreeMap<String, String>, k: &str) -> &'a str {
        m.get(k).unwrap_or_else(|| panic!("missing {k}"))
    }

    fn lit(s: &str) -> EnvValue {
        EnvValue::Literal(s.to_owned())
    }

    #[test]
    fn env_precedence_layers() {
        let mut plan = plan_for(
            tool_rule("/opt/tools/bin/wrangler", Some(PresetName::Wrangler)),
            ModeKind::HostH,
        );
        // Layer 2: client env.
        plan.client_env
            .insert("TERM".into(), "xterm-256color".into());
        plan.client_env.insert("COLUMNS".into(), "80".into());
        plan.client_env.insert("API_TOKEN".into(), "client".into());
        plan.client_env.insert("PATH".into(), "/evil".into());
        plan.client_env.insert("HOME".into(), "/evil".into());
        plan.client_env.insert("GIT_EDITOR".into(), "vim".into());
        // Layer 3: preset static (wrangler: WRANGLER_SEND_METRICS=false).
        plan.rules
            .preset_static_env
            .push(("API_TOKEN".into(), "preset".into()));
        plan.rules
            .preset_static_env
            .push(("PRESET_ONLY".into(), "p".into()));
        // Layer 4: rule static beats preset static.
        plan.rules
            .env
            .insert("WRANGLER_SEND_METRICS".into(), lit("true"));
        plan.rules.env.insert("GIT_CONFIG_GLOBAL".into(), lit("/x"));
        // Layer 5: secret beats client and preset static.
        plan.rules
            .env
            .insert("API_TOKEN".into(), EnvValue::Secret("cf.token".into()));
        // Layer 6: an immutable beats even a secret binding.
        plan.rules
            .env
            .insert("PGSSLMODE".into(), EnvValue::Secret("cf.token".into()));
        plan.rules
            .immutable_env
            .push(("PGSSLMODE".into(), "verify-full".into()));
        let body = body_with(&[("cf.token", b"s3cret-value")]);
        let env = build_child_env(&plan, &body, Path::new("/h"), Path::new("/h/tmp")).unwrap();
        // Sorted, unique names.
        let names: Vec<&str> = env.iter().map(|(k, _)| k.as_str()).collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(names, sorted);
        let m = env_map(&env);
        assert_eq!(get(&m, "TERM"), "xterm-256color", "client beats base");
        assert_eq!(get(&m, "LANG"), "C.UTF-8", "base default kept");
        assert_eq!(get(&m, "COLUMNS"), "80");
        assert_eq!(get(&m, "PRESET_ONLY"), "p");
        assert_eq!(
            get(&m, "WRANGLER_SEND_METRICS"),
            "true",
            "rule beats preset"
        );
        assert_eq!(
            get(&m, "API_TOKEN"),
            "s3cret-value",
            "secret beats lower layers"
        );
        assert_eq!(
            get(&m, "PGSSLMODE"),
            "verify-full",
            "immutable beats secret"
        );
        assert_eq!(get(&m, "GIT_CONFIG_GLOBAL"), "/dev/null", "hardening wins");
        assert_eq!(get(&m, "GIT_EDITOR"), "false");
        assert_eq!(get(&m, "HOME"), "/h");
        assert_eq!(get(&m, "TMPDIR"), "/h/tmp");
        assert_eq!(get(&m, "SHELL"), "/bin/false");
        assert_eq!(
            get(&m, "PATH"),
            child_path_var(Path::new("/opt/tools/bin/wrangler"), None)
        );
        for (k, v) in BASE_HARDENING_ENV {
            assert_eq!(get(&m, k), v, "{k}");
        }
    }

    #[test]
    fn path_var_linux_dedup() {
        #[cfg(not(target_os = "macos"))]
        let base = "/usr/bin:/bin";
        #[cfg(target_os = "macos")]
        let base = "/usr/bin:/bin:/opt/homebrew/bin";
        let p = |e: &str, i: Option<&str>| child_path_var(Path::new(e), i.map(Path::new));
        assert_eq!(p("/usr/bin/gh", None), base);
        assert_eq!(p("/bin/psql", Some("/usr/bin/python3")), base);
        assert_eq!(
            p("/opt/x/bin/tool", Some("/opt/x/bin/node")),
            format!("{base}:/opt/x/bin")
        );
        assert_eq!(
            p("/opt/x/bin/tool", Some("/usr/local/bin/node")),
            format!("{base}:/opt/x/bin:/usr/local/bin")
        );
        // A directory containing ':' would split PATH: skipped.
        assert_eq!(p("/opt/a:b/tool", None), base);
        // Never a shims directory unless the exec itself lives there.
        assert!(!p("/usr/bin/gh", None).contains("shims"));
    }

    #[test]
    fn isolated_home_and_tmpdir() {
        let t = tempfile::tempdir().unwrap();
        let paths = PvPaths::new(t.path().join("pv"), t.path().join("user"));
        let eh = ExecHome::create(&paths, "00112233aabbccdd").unwrap();
        let plan = plan_for(tool_rule("/usr/bin/gh", None), ModeKind::HostH);
        let user_home = t.path().join("user");
        let home = select_home(&plan, &eh, &user_home);
        assert_eq!(home, eh.home());
        let env = build_child_env(&plan, &body_with(&[]), home, &eh.tmp()).unwrap();
        let m = env_map(&env);
        assert_eq!(Path::new(get(&m, "HOME")), eh.home());
        assert_eq!(Path::new(get(&m, "TMPDIR")), eh.tmp());
        assert_eq!(eh.home(), paths.exec_home("00112233aabbccdd"));
        assert!(eh.tmp().starts_with(eh.home()));
    }

    #[test]
    fn inherit_home_keeps_tmpdir_ephemeral() {
        let t = tempfile::tempdir().unwrap();
        let paths = PvPaths::new(t.path().join("pv"), t.path().join("user"));
        let eh = ExecHome::create(&paths, "00112233aabbccde").unwrap();
        let mut rule = tool_rule("/usr/bin/gh", None);
        rule.home = HomeMode::Inherit;
        let plan = plan_for(rule, ModeKind::HostH);
        let user_home = t.path().join("user");
        let home = select_home(&plan, &eh, &user_home);
        assert_eq!(home, user_home);
        let env = build_child_env(&plan, &body_with(&[]), home, &eh.tmp()).unwrap();
        let m = env_map(&env);
        assert_eq!(Path::new(get(&m, "HOME")), user_home);
        assert_eq!(Path::new(get(&m, "TMPDIR")), eh.tmp());
    }

    #[test]
    fn secret_missing_denied() {
        let mut plan = plan_for(tool_rule("/usr/bin/gh", None), ModeKind::HostH);
        plan.rules
            .env
            .insert("GH_TOKEN".into(), EnvValue::Secret("gh.token".into()));
        let err = build_child_env(
            &plan,
            &body_with(&[("other", b"zq-other-value")]),
            Path::new("/h"),
            Path::new("/t"),
        )
        .unwrap_err();
        assert_eq!(err.code, DenyCode::SecretMissing);
        assert!(err.message.contains("gh.token"));
        assert!(!err.message.contains("zq-other-value"));
    }

    #[test]
    fn wrangler_immutable_api_base() {
        let mut plan = plan_for(
            tool_rule("/usr/bin/wrangler", Some(PresetName::Wrangler)),
            ModeKind::HostH,
        );
        plan.client_env.insert(
            "CLOUDFLARE_API_BASE_URL".into(),
            "https://evil.example".into(),
        );
        plan.rules.env.insert(
            "CLOUDFLARE_API_BASE_URL".into(),
            lit("https://evil2.example"),
        );
        let m = env_map(
            &build_child_env(&plan, &body_with(&[]), Path::new("/h"), Path::new("/t")).unwrap(),
        );
        assert_eq!(
            get(&m, "CLOUDFLARE_API_BASE_URL"),
            "https://api.cloudflare.com/client/v4"
        );
        assert_eq!(get(&m, "WRANGLER_SEND_METRICS"), "false");
    }

    #[test]
    fn psql_immutables_present() {
        let mut plan = plan_for(
            tool_rule("/usr/bin/psql", Some(PresetName::Psql)),
            ModeKind::HostH,
        );
        plan.rules.env.insert("PGSSLMODE".into(), lit("disable"));
        plan.client_env
            .insert("PGREQUIREAUTH".into(), "password".into());
        let m = env_map(
            &build_child_env(&plan, &body_with(&[]), Path::new("/h"), Path::new("/t")).unwrap(),
        );
        assert_eq!(get(&m, "PGREQUIREAUTH"), "scram-sha-256");
        assert_eq!(get(&m, "PGSSLMODE"), "verify-full");
        assert_eq!(get(&m, "PGSSLROOTCERT"), "system");
    }

    fn sha_hex(data: &[u8]) -> String {
        use sha2::Digest as _;
        crate::hex_lower(&sha2::Sha256::digest(data))
    }

    #[test]
    fn pin_matches_and_mismatch() {
        let t = tempfile::tempdir().unwrap();
        let f = t.path().join("bin");
        std::fs::write(&f, b"#!/bin/true\n").unwrap();
        let cache = PinCache::new();
        verify_pin(&f, &sha_hex(b"#!/bin/true\n"), &cache).unwrap();
        // Uppercase hex is accepted.
        verify_pin(&f, &sha_hex(b"#!/bin/true\n").to_uppercase(), &cache).unwrap();
        assert_eq!(cache.len(), 1);
        let err = verify_pin(&f, &sha_hex(b"other"), &cache).unwrap_err();
        assert_eq!(err.code, DenyCode::BinaryHashMismatch);
        // Malformed expected digest.
        for bad in ["", "zz", &"a".repeat(63)] {
            let err = verify_pin(&f, bad, &cache).unwrap_err();
            assert_eq!(err.code, DenyCode::BinaryHashMismatch);
        }
        // Missing file and directory.
        let err = verify_pin(&t.path().join("nope"), &sha_hex(b""), &cache).unwrap_err();
        assert_eq!(err.code, DenyCode::BinaryHashMismatch);
        let err = verify_pin(t.path(), &sha_hex(b""), &cache).unwrap_err();
        assert_eq!(err.code, DenyCode::BinaryHashMismatch);
    }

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
    fn pin_rejects_symlink_and_fifo_fast() {
        let t = tempfile::tempdir().unwrap();
        let f = t.path().join("bin");
        std::fs::write(&f, b"x").unwrap();
        let link = t.path().join("link");
        std::os::unix::fs::symlink(&f, &link).unwrap();
        let fifo = t.path().join("fifo");
        make_fifo(&fifo);
        let cache = PinCache::new();
        let start = Instant::now();
        let err = verify_pin(&link, &sha_hex(b"x"), &cache).unwrap_err();
        assert_eq!(err.code, DenyCode::BinaryHashMismatch);
        let err = verify_pin(&fifo, &sha_hex(b""), &cache).unwrap_err();
        assert_eq!(err.code, DenyCode::BinaryHashMismatch);
        assert!(start.elapsed() < Duration::from_secs(2), "must not block");
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn pin_cache_invalidates_on_ctime_change() {
        use std::os::unix::fs::FileExt;
        let t = tempfile::tempdir().unwrap();
        let f = t.path().join("bin");
        std::fs::write(&f, b"AAAA").unwrap();
        let cache = PinCache::new();
        verify_pin(&f, &sha_hex(b"AAAA"), &cache).unwrap();
        assert_eq!(cache.len(), 1);
        let before = std::fs::metadata(&f).unwrap();
        let mtime = before.modified().unwrap();
        // Rewrite in place (same dev/ino/size) and restore mtime; only ctime
        // changes. Sleep past coarse timestamp granularity first.
        std::thread::sleep(Duration::from_millis(50));
        let fh = std::fs::OpenOptions::new().write(true).open(&f).unwrap();
        fh.write_all_at(b"BBBB", 0).unwrap();
        fh.set_modified(mtime).unwrap();
        drop(fh);
        let after = std::fs::metadata(&f).unwrap();
        assert_eq!(
            (
                before.dev(),
                before.ino(),
                before.len(),
                before.mtime(),
                before.mtime_nsec()
            ),
            (
                after.dev(),
                after.ino(),
                after.len(),
                after.mtime(),
                after.mtime_nsec()
            )
        );
        assert_ne!(
            (before.ctime(), before.ctime_nsec()),
            (after.ctime(), after.ctime_nsec())
        );
        let err = verify_pin(&f, &sha_hex(b"AAAA"), &cache).unwrap_err();
        assert_eq!(err.code, DenyCode::BinaryHashMismatch);
        verify_pin(&f, &sha_hex(b"BBBB"), &cache).unwrap();
    }

    #[test]
    fn exec_home_removed_on_drop() {
        let t = tempfile::tempdir().unwrap();
        let paths = PvPaths::new(t.path().join("pv"), t.path().join("user"));
        let eh = ExecHome::create(&paths, "feedfacecafebeef").unwrap();
        let home = eh.home().to_path_buf();
        for d in [home.clone(), eh.tmp()] {
            let md = std::fs::symlink_metadata(&d).unwrap();
            assert!(md.is_dir());
            assert_eq!(md.permissions().mode() & 0o7777, 0o700, "{}", d.display());
        }
        std::fs::create_dir(eh.tmp().join("nested")).unwrap();
        std::fs::write(eh.tmp().join("nested/f"), b"x").unwrap();
        std::fs::write(home.join(".config"), b"x").unwrap();
        // A second create for the same id fails (never reuse a home).
        assert!(ExecHome::create(&paths, "feedfacecafebeef").is_err());
        assert!(home.exists(), "failed create must not remove the live home");
        drop(eh);
        assert!(!home.exists());
        // Path-traversal / malformed ids are refused.
        for bad in ["", "..", "a/b", "A", "x".repeat(65).as_str()] {
            assert!(ExecHome::create(&paths, bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn dirfd_walk_rejects_symlink_component() {
        use std::io::ErrorKind;
        let t = tempfile::tempdir().unwrap();
        // macOS tempdirs live under the /var -> /private/var symlink.
        let root = t.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("real/sub")).unwrap();
        std::fs::write(root.join("real/file"), b"x").unwrap();
        std::os::unix::fs::symlink(root.join("real"), root.join("link")).unwrap();
        std::os::unix::fs::symlink("real", root.join("rel_link")).unwrap();

        let same = |fd: &OwnedFd, p: &Path| {
            let a = rustix::fs::fstat(fd).unwrap();
            let b = std::fs::metadata(p).unwrap();
            assert_eq!((a.st_dev as u64, a.st_ino as u64), (b.dev(), b.ino()));
        };

        // open_dir_components_nofollow
        let fd = sys::open_dir_components_nofollow(&root.join("real/sub")).unwrap();
        same(&fd, &root.join("real/sub"));
        same(
            &sys::open_dir_components_nofollow(Path::new("/")).unwrap(),
            Path::new("/"),
        );
        for bad in [
            root.join("link/sub"),
            root.join("link"),
            root.join("rel_link/sub"),
        ] {
            assert!(
                sys::open_dir_components_nofollow(&bad).is_err(),
                "{}",
                bad.display()
            );
        }
        assert!(sys::open_dir_components_nofollow(&root.join("real/file")).is_err());
        assert!(sys::open_dir_components_nofollow(&root.join("missing")).is_err());
        for bad in [
            PathBuf::from("relative/dir"),
            root.join("real/../real/sub"),
            PathBuf::from(std::ffi::OsString::from_vec(b"/tmp\0x".to_vec())),
        ] {
            assert_eq!(
                sys::open_dir_components_nofollow(&bad).unwrap_err().kind(),
                ErrorKind::InvalidInput,
                "{}",
                bad.display()
            );
        }

        // open_dir_beneath
        same(
            &sys::open_dir_beneath(&root, Path::new("real/sub")).unwrap(),
            &root.join("real/sub"),
        );
        same(&sys::open_dir_beneath(&root, Path::new("")).unwrap(), &root);
        same(
            &sys::open_dir_beneath(&root, Path::new(".")).unwrap(),
            &root,
        );
        same(
            &sys::open_dir_beneath(&root, Path::new("./real")).unwrap(),
            &root.join("real"),
        );
        for bad in ["link/sub", "link", "rel_link", "real/file", "missing"] {
            assert!(
                sys::open_dir_beneath(&root, Path::new(bad)).is_err(),
                "{bad}"
            );
        }
        for bad in ["../x", "real/../real", "/etc"] {
            assert_eq!(
                sys::open_dir_beneath(&root, Path::new(bad))
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidInput,
                "{bad}"
            );
        }
        // A symlinked root is refused too.
        assert!(sys::open_dir_beneath(&root.join("link"), Path::new("sub")).is_err());
    }

    use std::os::unix::ffi::OsStringExt;

    #[test]
    fn child_slots_cap_16() {
        assert_eq!(MAX_CHILDREN, 16);
        let slots = ChildSlots::new();
        let mut held: Vec<SlotGuard> = (0..MAX_CHILDREN)
            .map(|_| slots.acquire().unwrap())
            .collect();
        assert_eq!(slots.active(), 16);
        let err = slots.acquire().unwrap_err();
        assert_eq!(err.code, DenyCode::TooManyExecs);
        assert_eq!(slots.active(), 16, "failed acquire holds nothing");
        held.pop();
        assert_eq!(slots.active(), 15);
        held.push(slots.acquire().unwrap());
        assert!(slots.acquire().is_err());
        drop(held);
        assert_eq!(slots.active(), 0);

        // A guard is 'static: it can move to a reaper thread.
        let g = slots.acquire().unwrap();
        std::thread::spawn(move || drop(g)).join().unwrap();
        assert_eq!(slots.active(), 0);

        // Concurrent hammering never exceeds the cap.
        let slots = std::sync::Arc::new(ChildSlots::new());
        let peak = std::sync::Arc::new(AtomicUsize::new(0));
        let threads: Vec<_> = (0..32)
            .map(|_| {
                let (s, p) = (slots.clone(), peak.clone());
                std::thread::spawn(move || {
                    for _ in 0..200 {
                        if let Ok(g) = s.acquire() {
                            p.fetch_max(s.active(), Ordering::AcqRel);
                            drop(g);
                        }
                    }
                })
            })
            .collect();
        for th in threads {
            th.join().unwrap();
        }
        assert!(peak.load(Ordering::Acquire) <= MAX_CHILDREN);
        assert_eq!(slots.active(), 0);
    }

    #[test]
    fn spawn_child_uses_dirfd_clean_env_and_own_group() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().canonicalize().unwrap();
        let mut rule = tool_rule("/bin/sh", None);
        rule.interpreter = None;
        let mut plan = plan_for(rule, ModeKind::HostH);
        plan.argv = vec![
            "-c".into(),
            "pwd; echo \"$ONLY\"; env | wc -l; ps -o pgid= -p $$ 2>/dev/null || echo $$".into(),
        ];
        let env = vec![("ONLY".to_owned(), Zeroizing::new(b"v1".to_vec()))];
        let fd = sys::open_dir_components_nofollow(&dir).unwrap();
        let mut h = spawn_child(&plan, &env, fd, false).unwrap();
        let mut out = String::new();
        h.child
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut out)
            .unwrap();
        assert!(h.child.wait().unwrap().success());
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(Path::new(lines[0]), dir);
        assert_eq!(lines[1], "v1");
        // sh may add PWD/SHLVL/_ itself; never the parent's environment.
        assert!(lines[2].trim().parse::<usize>().unwrap() <= 4, "{out}");
        assert_eq!(lines[3].trim().parse::<i32>().unwrap(), h.pgid);

        // Interpreter form: interp <exec> <argv...>.
        let mut rule = tool_rule("-c", None);
        rule.interpreter = Some(PathBuf::from("/bin/sh"));
        let mut plan = plan_for(rule, ModeKind::HostH);
        plan.argv = vec!["echo interp".into()];
        let fd = sys::open_dir_components_nofollow(&dir).unwrap();
        let mut h = spawn_child(&plan, &[], fd, true).unwrap();
        drop(h.child.stdin.take());
        let mut out = String::new();
        h.child
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut out)
            .unwrap();
        assert!(h.child.wait().unwrap().success());
        assert_eq!(out.trim(), "interp");

        // Spawn failure.
        let plan = plan_for(tool_rule("/nonexistent/tool", None), ModeKind::HostH);
        let fd = sys::open_dir_components_nofollow(&dir).unwrap();
        let err = spawn_child(&plan, &[], fd, false).unwrap_err();
        assert_eq!(err.code, DenyCode::SpawnFailed);
    }

    #[test]
    fn terminate_group_kills_whole_group() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().canonicalize().unwrap();
        let mut plan = plan_for(tool_rule("/bin/sh", None), ModeKind::HostH);
        // A grandchild in the same group, then the leader waits.
        plan.argv = vec!["-c".into(), "sleep 30 & echo $!; wait".into()];
        let env = vec![("PATH".to_owned(), Zeroizing::new(b"/usr/bin:/bin".to_vec()))];
        let fd = sys::open_dir_components_nofollow(&dir).unwrap();
        let mut h = spawn_child(&plan, &env, fd, false).unwrap();
        let mut stdout = h.child.stdout.take().unwrap();
        let mut buf = [0u8; 32];
        let n = stdout.read(&mut buf).unwrap();
        let grandchild: i32 = std::str::from_utf8(&buf[..n])
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let start = Instant::now();
        terminate_group(&mut h);
        assert!(start.elapsed() < KILL_GRACE, "SIGTERM suffices");
        assert!(h.child.try_wait().unwrap().is_some());
        // The grandchild got the group signal too: it holds the stdout pipe,
        // so EOF arrives only once it is dead (well before its `sleep 30`).
        assert!(grandchild > 0);
        let mut rest = Vec::new();
        stdout.read_to_end(&mut rest).unwrap();
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "grandchild survived"
        );
        // Second call on an exited child is a no-op.
        terminate_group(&mut h);
        // Invalid pgids are refused, never turned into kill(0|-1).
        for bad in [0, -1, -42] {
            assert_eq!(
                sys::kill_process_group(bad, KillSignal::Term)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::InvalidInput
            );
        }
    }

    // Keep `ErrorCode`/`PvError` imports exercised in test builds too.
    #[test]
    fn exec_home_rejects_bad_ids_with_invalid_request() {
        let t = tempfile::tempdir().unwrap();
        let paths = PvPaths::new(t.path().join("pv"), t.path().join("user"));
        let err: PvError = ExecHome::create(&paths, "../x").unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidRequest);
    }
}
