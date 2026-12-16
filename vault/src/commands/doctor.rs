//! `pvault doctor`: audits the local setup (spec "`pvault doctor` checks").
//!
//! [`run`] gathers a [`DoctorContext`] (daemon status and peer trust, the
//! signed policy and registered project manifests when the vault is unlocked
//! and a human is at `/dev/tty`, otherwise a best-effort unverified parse of
//! `policy.toml`), then [`collect_checks`] evaluates every check purely from
//! that context and the files under `$PVAULT_HOME`. The Mode H honest
//! statement is always printed first; any [`CheckLevel::Fail`] exits `1`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use pentimento_core::{decode_signing_public_key_armored, format_fingerprint};
use rustix::fs::Access;

use crate::audit::{list_audit_files, AuditEvent};
use crate::commands::shell_hook::{all_possible_profiles, inspect_profile_hook, HookState};
use crate::commands::tool::check_libpq_version;
use crate::daemon::exec::child_path_var;
use crate::ipc::proto::{ClientMsg, DaemonMsg, StatusInfo};
use crate::paths::PvPaths;
use crate::policy::presets::PresetName;
use crate::policy::schema::{GlobalPolicy, HomeMode, MAX_GLOBAL_POLICY_LEN};
use crate::policy::sign::PolicyScope;
use crate::shim::{self, AdminClient, PeerTrust, STALE_BINARY_MESSAGE};
use crate::vault::format::{MAGIC, OFF_KDF_ID};
use crate::vault::store::{LockedBuf, MlockState};
use crate::{fs_io, sys, tty, ErrorCode, PvError, PvResult};

/// Severity of one doctor check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckLevel {
    Ok,
    Warn,
    Fail,
}

impl CheckLevel {
    /// The lowercase word printed at the start of a report line.
    pub fn as_str(self) -> &'static str {
        match self {
            CheckLevel::Ok => "ok",
            CheckLevel::Warn => "warn",
            CheckLevel::Fail => "fail",
        }
    }
}

/// One check result: `<level> <name>: <detail>` (detail is single-line).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub level: CheckLevel,
    pub name: &'static str,
    pub detail: String,
}

/// The Mode H honest statement; printed first by doctor.
pub const MODE_H_STATEMENT: &str = "Mode H prevents accidental secret exposure (A0: no secrets in `.env`, agent env, or transcripts) and catches casual/non-adversarial leaks. It does **not** enforce a security boundary against a prompt-injected agent with shell access running under your own UID (A1/A2). Mode C (container/sandbox mounting only a workspace-pinned agent socket directory) is stronger: the agent cannot reach `admin.sock`, `approver.sock`, `vault.pv` or the global policy (`policy.toml`, `policy.toml.sig`). It is not an OS-level sandbox: brokered tools still run on the host.";

/// Outcome of one `policy_verify`: `Err((code, message))` on failure.
pub type ScopeResult = Result<(), (ErrorCode, String)>;
/// A verified scope (`"global"` or a project directory) and its outcome.
pub type ScopeVerification = (String, ScopeResult);

/// Everything the checks need that does not come from `$PVAULT_HOME` files.
pub struct DoctorContext {
    pub paths: PvPaths,
    /// Daemon `status` reply, when a daemon answered.
    pub status: Option<StatusInfo>,
    /// Admin-socket peer trust, when a daemon answered.
    pub peer_trust: Option<PeerTrust>,
    /// Admin-socket connection failure other than "no daemon running".
    pub daemon_error: Option<(ErrorCode, String)>,
    /// Daemon-verified (when [`Self::policy_verified`]) or best-effort
    /// unverified on-disk global policy.
    pub policy: Option<GlobalPolicy>,
    /// Whether the daemon verified the global policy and project manifests.
    pub policy_verified: bool,
    /// Registered project directories reported by `policy_verify{global}`.
    pub registered_projects: Vec<String>,
    /// `policy_verify` outcome per scope (`"global"` or a project directory).
    pub project_verify_results: Vec<ScopeVerification>,
    /// The caller's `PATH`.
    pub env_path: Option<String>,
}

fn check(level: CheckLevel, name: &'static str, detail: impl Into<String>) -> Check {
    Check {
        level,
        name,
        detail: detail.into(),
    }
}

/// Escaped single-line rendering of a path.
fn show(path: &Path) -> String {
    tty::escape_display(&path.to_string_lossy())
}

/// Escaped single-line rendering of a string.
fn esc(s: &str) -> String {
    tty::escape_display(s)
}

fn join(items: impl IntoIterator<Item = String>) -> String {
    items.into_iter().collect::<Vec<_>>().join("; ")
}

/// Evaluates every doctor check, in report order.
pub fn collect_checks(ctx: &DoctorContext) -> Vec<Check> {
    let policy = ctx.policy.as_ref();
    vec![
        check_mode_h(),
        check_file_modes(&ctx.paths),
        check_daemon_binary(ctx),
        check_shims_on_path(ctx),
        with_policy("exec_writable", policy, check_exec_writable),
        with_policy("env_shebang_without_interpreter", policy, check_env_shebang),
        with_policy("child_path_writable", policy, check_child_path_writable),
        with_policy("home_inherit", policy, check_home_inherit),
        with_policy("mode_c_home_inherit", policy, check_mode_c_home_inherit),
        with_policy("non_preset_tool", policy, check_non_preset),
        with_policy("libpq_version", policy, check_libpq),
        check_ptrace_scope(),
        check_mlock(ctx.status.as_ref()),
        check_vault_kdf(ctx),
        check_weak_password(ctx.status.as_ref()),
        check_signer_fingerprint(ctx),
        check_project_manifests(ctx),
        check_audit_generation(&ctx.paths),
        check_approvers(ctx),
        check_shell_hook(ctx),
    ]
}

/// The full report: the honest statement, a blank line, one line per check.
pub fn render_report(checks: &[Check]) -> String {
    let mut out = String::from(MODE_H_STATEMENT);
    out.push_str("\n\n");
    for c in checks {
        out.push_str(&format!("{} {}: {}\n", c.level.as_str(), c.name, c.detail));
    }
    out
}

/// Whether any check failed (doctor then exits `1`).
pub fn has_failure(checks: &[Check]) -> bool {
    checks.iter().any(|c| c.level == CheckLevel::Fail)
}

/// `pvault doctor`: prints the honest statement and every check; exit `1` if
/// any check failed, else `0`.
pub fn run(paths: &PvPaths) -> PvResult<ExitCode> {
    let ctx = gather(paths);
    let checks = collect_checks(&ctx);
    let mut out = io::stdout().lock();
    out.write_all(render_report(&checks).as_bytes())?;
    out.flush()?;
    Ok(if has_failure(&checks) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

// ---- context gathering (I/O with the daemon and /dev/tty) ----

fn gather(paths: &PvPaths) -> DoctorContext {
    let mut ctx = DoctorContext {
        paths: paths.clone(),
        status: None,
        peer_trust: None,
        daemon_error: None,
        policy: None,
        policy_verified: false,
        registered_projects: Vec::new(),
        project_verify_results: Vec::new(),
        env_path: std::env::var("PATH").ok(),
    };
    match AdminClient::connect(paths) {
        Ok(mut client) => {
            ctx.peer_trust = Some(client.trust());
            match client.call(&ClientMsg::Status, None) {
                Ok(DaemonMsg::StatusReply(st)) => ctx.status = Some(st),
                Ok(_) => {
                    ctx.daemon_error = Some((
                        ErrorCode::ProtocolError,
                        "unexpected status reply".to_owned(),
                    ))
                }
                Err(e) => ctx.daemon_error = Some((e.code, e.message)),
            }
        }
        Err(e) if e.code == ErrorCode::DaemonUnreachable => {}
        Err(e) => ctx.daemon_error = Some((e.code, e.message)),
    }
    let unlocked = ctx.status.as_ref().is_some_and(|s| !s.locked);
    if ctx.peer_trust == Some(PeerTrust::Trusted) && unlocked && tty_available() {
        match verify_scopes(paths) {
            Ok((results, registered)) => {
                ctx.policy_verified = true;
                ctx.project_verify_results = results;
                ctx.registered_projects = registered;
            }
            Err(e) => eprintln!(
                "pvault: doctor: manifest verification skipped: {}: {}",
                e.code.as_str(),
                esc(&e.message)
            ),
        }
    }
    // Verified or not, the tool checks read the on-disk policy (best effort).
    ctx.policy = load_policy_unverified(paths);
    ctx
}

fn tty_available() -> bool {
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .is_ok()
}

/// Authenticates via `/dev/tty`, then `policy_verify`s the global policy and
/// every registered project.
fn verify_scopes(paths: &PvPaths) -> PvResult<(Vec<ScopeVerification>, Vec<String>)> {
    // Peer check (and stale-binary refusal) before the password prompt.
    drop(shim::connect_trusted(paths)?);
    let password = tty::prompt_hidden("Password (verify policy and manifests): ")?;
    // Fresh connection: a slow prompt must not hit the daemon's idle timeout.
    let mut client = shim::connect_trusted(paths)?;
    client.authenticate(&password)?;
    drop(password);
    let (global, registered) = verify_one(&mut client, &PolicyScope::Global)?;
    let mut results = vec![("global".to_owned(), global)];
    for dir in &registered {
        let scope = PolicyScope::Project(PathBuf::from(dir));
        let (r, _) = verify_one(&mut client, &scope)?;
        results.push((dir.clone(), r));
    }
    Ok((results, registered))
}

fn verify_one(
    client: &mut AdminClient,
    scope: &PolicyScope,
) -> PvResult<(ScopeResult, Vec<String>)> {
    let msg = ClientMsg::PolicyVerify {
        scope: scope.as_scope_string(),
    };
    match client.call(&msg, None) {
        Ok(DaemonMsg::PolicyVerifyReply {
            ok,
            code,
            message,
            registered_projects,
            ..
        }) => {
            let result = if ok {
                Ok(())
            } else {
                Err((
                    code.unwrap_or(scope.invalid_code()),
                    message.unwrap_or_else(|| "verification failed".to_owned()),
                ))
            };
            Ok((result, registered_projects))
        }
        Ok(_) => Err(PvError::new(
            ErrorCode::ProtocolError,
            "unexpected daemon reply",
        )),
        Err(e)
            if matches!(
                e.code,
                ErrorCode::DaemonUnreachable | ErrorCode::ProtocolError
            ) =>
        {
            Err(e)
        }
        Err(e) => Ok((Err((e.code, e.message)), Vec::new())),
    }
}

/// Unverified best-effort parse of `policy.toml` (diagnostics only).
fn load_policy_unverified(paths: &PvPaths) -> Option<GlobalPolicy> {
    let bytes = fs_io::read_regular_bounded_opt(&paths.policy_toml(), MAX_GLOBAL_POLICY_LEN)
        .ok()
        .flatten()?;
    let text = std::str::from_utf8(&bytes).ok()?;
    toml::from_str(text).ok()
}

// ---- individual checks ----

fn check_mode_h() -> Check {
    #[allow(unused_mut)]
    let mut detail = String::from(
        "Mode H (same-UID shims) is not a security boundary against a prompt-injected \
         agent running as your user; Mode C isolates the daemon's control sockets and \
         files, though brokered tools still run on the host",
    );
    #[cfg(target_os = "macos")]
    detail.push_str(
        "; macOS PT_DENY_ATTACH is advisory only and does not stop a same-UID \
         process from reading daemon memory via other means",
    );
    check(CheckLevel::Warn, "mode_h_boundary", detail)
}

/// Records a problem with `path` (expected a `0700` dir or a `0600` file):
/// symlinks, wrong type, foreign owner or any group/other bit. Returns
/// `false` if `path` does not exist.
fn inspect_mode(path: &Path, want_dir: bool, uid: u32, bad: &mut Vec<String>) -> bool {
    let md = match fs::symlink_metadata(path) {
        Ok(md) => md,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return false,
        Err(e) => {
            bad.push(format!("{}: cannot stat ({e})", show(path)));
            return true;
        }
    };
    if md.file_type().is_symlink() {
        bad.push(format!("{} is a symlink", show(path)));
        return true;
    }
    if want_dir && !md.is_dir() {
        bad.push(format!("{} is not a directory", show(path)));
        return true;
    }
    if md.uid() != uid {
        bad.push(format!(
            "{} is owned by uid {} (expected {uid})",
            show(path),
            md.uid()
        ));
    }
    let mode = md.mode() & 0o7777;
    if mode & 0o077 != 0 {
        bad.push(format!(
            "{} has mode {mode:04o} (expected {})",
            show(path),
            if want_dir { "0700" } else { "0600" }
        ));
    }
    true
}

fn check_file_modes(paths: &PvPaths) -> Check {
    const NAME: &str = "file_modes";
    let home = paths.home();
    match fs::symlink_metadata(&home) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return check(
                CheckLevel::Warn,
                NAME,
                format!("{} does not exist (run pvault init)", show(&home)),
            )
        }
        _ => {}
    }
    let uid = rustix::process::geteuid().as_raw();
    let mut dirs = vec![
        home,
        paths.run_dir(),
        paths.sockets_dir(),
        paths.exec_home_root(),
        paths.inbox_dir(),
        paths.shims_dir(),
        paths.bin_dir(),
    ];
    let mut files = vec![
        paths.vault_pv(),
        paths.policy_toml(),
        paths.policy_sig(),
        paths.audit_log(),
        paths.admin_sock(),
        paths.agent_sock(),
        paths.approver_sock(),
        paths.pidfile(),
    ];
    // Named Mode C socket directories and their sockets.
    if let Ok(entries) = fs::read_dir(paths.sockets_dir()) {
        let mut named: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        named.sort();
        for dir in named {
            files.push(dir.join("agent.sock"));
            dirs.push(dir);
        }
    }
    let mut bad = Vec::new();
    let mut missing = Vec::new();
    for dir in &dirs {
        if !inspect_mode(dir, true, uid, &mut bad) {
            missing.push(show(dir));
        }
    }
    for file in &files {
        // Absent files are normal (no daemon running, no audit log yet).
        inspect_mode(file, false, uid, &mut bad);
    }
    if !bad.is_empty() {
        check(CheckLevel::Fail, NAME, join(bad))
    } else if !missing.is_empty() {
        check(
            CheckLevel::Warn,
            NAME,
            format!("missing directories: {}", missing.join(", ")),
        )
    } else {
        check(
            CheckLevel::Ok,
            NAME,
            "PVAULT_HOME directories are 0700 and sensitive files 0600",
        )
    }
}

fn check_daemon_binary(ctx: &DoctorContext) -> Check {
    const NAME: &str = "daemon_binary";
    match (ctx.peer_trust, &ctx.daemon_error) {
        (Some(PeerTrust::StaleBinary), _) => check(
            CheckLevel::Warn,
            NAME,
            format!("daemon_stale_binary: {STALE_BINARY_MESSAGE}"),
        ),
        (Some(PeerTrust::Trusted), None) => check(
            CheckLevel::Ok,
            NAME,
            "running daemon matches the installed binary",
        ),
        (Some(PeerTrust::Trusted), Some((code, msg))) => check(
            CheckLevel::Warn,
            NAME,
            format!("daemon status failed: {}: {}", code.as_str(), esc(msg)),
        ),
        (None, Some((code, msg))) => {
            let level = match code {
                ErrorCode::AdminSocketUntrusted | ErrorCode::PeerUidRejected => CheckLevel::Fail,
                _ => CheckLevel::Warn,
            };
            check(
                level,
                NAME,
                format!("admin socket check failed: {}: {}", code.as_str(), esc(msg)),
            )
        }
        (None, None) => check(CheckLevel::Ok, NAME, "daemon not running"),
    }
}

fn check_shims_on_path(ctx: &DoctorContext) -> Check {
    const NAME: &str = "shims_on_path";
    let shims = ctx.paths.shims_dir();
    let on_path = ctx
        .env_path
        .as_deref()
        .is_some_and(|p| p.split(':').any(|d| Path::new(d) == shims));
    if on_path {
        check(CheckLevel::Ok, NAME, format!("{} is on PATH", show(&shims)))
    } else {
        check(
            CheckLevel::Warn,
            NAME,
            format!(
                "{} is not on PATH (eval \"$(pvault agent-env)\" or use pvault agent-launch)",
                show(&shims)
            ),
        )
    }
}

fn check_shell_hook(ctx: &DoctorContext) -> Check {
    const NAME: &str = "shell_hook";
    let bin = ctx.paths.bin_dir();
    let on_path = ctx
        .env_path
        .as_deref()
        .is_some_and(|p| p.split(':').any(|d| Path::new(d) == bin));

    let mut installed = Vec::new();
    let mut malformed = Vec::new();
    for profile in all_possible_profiles(&ctx.paths.user_home()) {
        match inspect_profile_hook(&profile) {
            HookState::Installed => installed.push(show(&profile)),
            HookState::Absent => {}
            HookState::Malformed(why) => {
                malformed.push(format!("{} ({})", show(&profile), esc(&why)))
            }
        }
    }

    if !malformed.is_empty() {
        return check(
            CheckLevel::Warn,
            NAME,
            format!("malformed shell hook: {}", join(malformed)),
        );
    }
    if !installed.is_empty() {
        return check(
            CheckLevel::Ok,
            NAME,
            format!("installed in {}", installed.join(", ")),
        );
    }
    if on_path {
        return check(CheckLevel::Ok, NAME, format!("{} is on PATH", show(&bin)));
    }
    check(
        CheckLevel::Warn,
        NAME,
        format!(
            "{} is not on PATH and no shell hook is installed (run `pvault shell-hook install`)",
            show(&bin)
        ),
    )
}

fn with_policy(
    name: &'static str,
    policy: Option<&GlobalPolicy>,
    f: fn(&'static str, &GlobalPolicy) -> Check,
) -> Check {
    match policy {
        Some(p) => f(name, p),
        None => check(CheckLevel::Warn, name, "skipped: no readable policy.toml"),
    }
}

/// `[[approvers]]` able to approve every tool (`notify_only = false`, empty
/// `tools`) are a Mode H risk: an agent that reads such a key file can
/// approve its own requests.
fn check_approvers(ctx: &DoctorContext) -> Check {
    with_policy("approvers", ctx.policy.as_ref(), |name, policy| {
        let unscoped: Vec<String> = policy
            .approvers
            .iter()
            .filter(|a| !a.notify_only && a.tools.is_empty())
            .map(|a| esc(&a.name))
            .collect();
        if unscoped.is_empty() {
            check(
                CheckLevel::Ok,
                name,
                format!(
                    "{} approver(s); none can approve every tool",
                    policy.approvers.len()
                ),
            )
        } else {
            check(
                CheckLevel::Warn,
                name,
                format!(
                    "approver(s) that can approve every tool: {}; in Mode H prefer \
                     notify_only = true or a tools list (see README: Remote approvals)",
                    unscoped.join(", ")
                ),
            )
        }
    })
}

/// `exec` and the optional `interpreter` of every tool.
fn tool_binaries(policy: &GlobalPolicy) -> impl Iterator<Item = (&str, &Path)> {
    policy.tools.iter().flat_map(|(name, t)| {
        std::iter::once(t.exec.as_path())
            .chain(t.interpreter.as_deref())
            .map(move |p| (name.as_str(), p))
    })
}

fn writable(path: &Path) -> bool {
    rustix::fs::access(path, Access::WRITE_OK).is_ok()
}

fn check_exec_writable(name: &'static str, policy: &GlobalPolicy) -> Check {
    let mut flagged = BTreeSet::new();
    for (tool, bin) in tool_binaries(policy) {
        if fs::symlink_metadata(bin).is_err() {
            flagged.insert(format!("{}: {} is missing", esc(tool), show(bin)));
            continue;
        }
        // The file itself, then every ancestor directory up to `/`.
        for p in bin.ancestors().filter(|p| !p.as_os_str().is_empty()) {
            if writable(p) {
                flagged.insert(format!("{}: {} is user-writable", esc(tool), show(p)));
            }
        }
    }
    if flagged.is_empty() {
        check(
            CheckLevel::Ok,
            name,
            "no tool binary or ancestor directory is user-writable",
        )
    } else {
        check(CheckLevel::Warn, name, join(flagged))
    }
}

/// Whether the file starts with a `#!/usr/bin/env` shebang.
fn has_env_shebang(path: &Path) -> bool {
    let Ok(file) = sys::open_read_nofollow_nonblock(path) else {
        return false;
    };
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return false;
    }
    let mut head = Vec::with_capacity(128);
    if file.take(128).read_to_end(&mut head).is_err() {
        return false;
    }
    head.strip_prefix(b"#!").is_some_and(|rest| {
        let rest = rest
            .iter()
            .position(|b| !matches!(b, b' ' | b'\t'))
            .map_or(&[][..], |i| &rest[i..]);
        rest.starts_with(b"/usr/bin/env")
    })
}

fn check_env_shebang(name: &'static str, policy: &GlobalPolicy) -> Check {
    let flagged: Vec<String> = policy
        .tools
        .iter()
        .filter(|(_, t)| t.interpreter.is_none() && has_env_shebang(&t.exec))
        .map(|(tool, _)| esc(tool))
        .collect();
    if flagged.is_empty() {
        check(
            CheckLevel::Ok,
            name,
            "no #!/usr/bin/env script without a pinned interpreter",
        )
    } else {
        check(
            CheckLevel::Warn,
            name,
            format!(
                "#!/usr/bin/env scripts without a pinned --interpreter: {}",
                flagged.join(", ")
            ),
        )
    }
}

fn check_child_path_writable(name: &'static str, policy: &GlobalPolicy) -> Check {
    let mut flagged: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (tool, t) in &policy.tools {
        let path_var = child_path_var(&t.exec, t.interpreter.as_deref());
        for dir in path_var.split(':').filter(|d| !d.is_empty()) {
            if writable(Path::new(dir)) {
                flagged.entry(esc(dir)).or_default().insert(esc(tool));
            }
        }
    }
    if flagged.is_empty() {
        check(
            CheckLevel::Ok,
            name,
            "no child PATH directory is user-writable",
        )
    } else {
        check(
            CheckLevel::Warn,
            name,
            join(flagged.into_iter().map(|(dir, tools)| {
                format!(
                    "{dir} is user-writable (child PATH of {})",
                    tools.into_iter().collect::<Vec<_>>().join(", ")
                )
            })),
        )
    }
}

fn list_tools(
    name: &'static str,
    policy: &GlobalPolicy,
    pred: fn(&crate::policy::schema::ToolRule) -> bool,
    warn_prefix: &str,
    ok_detail: &str,
) -> Check {
    let flagged: Vec<String> = policy
        .tools
        .iter()
        .filter(|(_, t)| pred(t))
        .map(|(tool, _)| esc(tool))
        .collect();
    if flagged.is_empty() {
        check(CheckLevel::Ok, name, ok_detail)
    } else {
        check(
            CheckLevel::Warn,
            name,
            format!("{warn_prefix}: {}", flagged.join(", ")),
        )
    }
}

fn check_home_inherit(name: &'static str, policy: &GlobalPolicy) -> Check {
    list_tools(
        name,
        policy,
        |t| t.home == HomeMode::Inherit,
        "tools that inherit the real HOME (home = \"inherit\")",
        "every tool runs with an isolated HOME",
    )
}

fn check_mode_c_home_inherit(name: &'static str, policy: &GlobalPolicy) -> Check {
    if policy.agent_sockets.is_empty() {
        return check(CheckLevel::Ok, name, "no agent sockets configured");
    }
    let mut seen: BTreeSet<(&str, &str)> = BTreeSet::new();
    let mut flagged = Vec::new();
    for sock in &policy.agent_sockets {
        for tool in &sock.tools {
            if policy
                .tools
                .get(tool)
                .is_some_and(|t| t.home == HomeMode::Inherit)
                && seen.insert((sock.name.as_str(), tool.as_str()))
            {
                flagged.push(format!("{}/{}", esc(&sock.name), esc(tool)));
            }
        }
    }
    if flagged.is_empty() {
        check(
            CheckLevel::Ok,
            name,
            "no tool on an agent socket inherits the real HOME",
        )
    } else {
        check(
            CheckLevel::Warn,
            name,
            format!(
                "refused on agent sockets (home = \"inherit\"): {}",
                flagged.join(", ")
            ),
        )
    }
}

fn check_non_preset(name: &'static str, policy: &GlobalPolicy) -> Check {
    list_tools(
        name,
        policy,
        |t| t.preset.is_none(),
        "tools without a compiled-in preset (custom argument rules)",
        "every tool uses a compiled-in preset",
    )
}

fn check_libpq(name: &'static str, policy: &GlobalPolicy) -> Check {
    let mut ok = Vec::new();
    let mut bad = Vec::new();
    for (tool, t) in &policy.tools {
        if t.preset != Some(PresetName::Psql) {
            continue;
        }
        match check_libpq_version(&t.exec, 16) {
            Ok(major) => ok.push(format!("{}: libpq {major}", esc(tool))),
            Err(e) => bad.push(format!("{}: {}", esc(tool), esc(&e.message))),
        }
    }
    if !bad.is_empty() {
        check(CheckLevel::Warn, name, join(bad))
    } else if ok.is_empty() {
        check(CheckLevel::Ok, name, "no psql-preset tool configured")
    } else {
        check(CheckLevel::Ok, name, join(ok))
    }
}

#[cfg(target_os = "linux")]
fn check_ptrace_scope() -> Check {
    const NAME: &str = "ptrace_scope";
    match fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope") {
        Ok(s) => match s.trim().parse::<u32>() {
            Ok(0) => check(
                CheckLevel::Warn,
                NAME,
                "ptrace_scope=0 allows same-UID ptrace of the daemon",
            ),
            Ok(n) => check(CheckLevel::Ok, NAME, format!("ptrace_scope={n}")),
            Err(_) => check(
                CheckLevel::Warn,
                NAME,
                format!("unparsable ptrace_scope value {:?}", esc(s.trim())),
            ),
        },
        Err(e) => check(
            CheckLevel::Warn,
            NAME,
            format!("cannot read /proc/sys/kernel/yama/ptrace_scope ({e}); Yama may be disabled"),
        ),
    }
}

#[cfg(not(target_os = "linux"))]
fn check_ptrace_scope() -> Check {
    check(CheckLevel::Ok, "ptrace_scope", "not applicable on this OS")
}

fn check_mlock(status: Option<&StatusInfo>) -> Check {
    const NAME: &str = "mlock";
    let (state, whose) = match status {
        Some(s) if !s.locked => (Ok(s.mlock), "daemon key memory"),
        _ => (
            LockedBuf::new(64).map(|b| b.mlock_state()),
            "test allocation",
        ),
    };
    match state {
        Ok(MlockState::Locked) => check(CheckLevel::Ok, NAME, format!("{whose} is mlocked")),
        Ok(MlockState::Unavailable) => check(
            CheckLevel::Warn,
            NAME,
            format!("{whose} could not be mlocked (secrets may be swapped; raise RLIMIT_MEMLOCK)"),
        ),
        Err(e) => check(
            CheckLevel::Warn,
            NAME,
            format!("cannot test mlock: {}", esc(&e.message)),
        ),
    }
}

/// The `kdf_id` byte from the `vault.pv` header (only magic + id are read).
fn disk_kdf_id(paths: &PvPaths) -> Result<u8, String> {
    let path = paths.vault_pv();
    let file = sys::open_read_nofollow_nonblock(&path).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            "vault.pv not found (run pvault init)".to_owned()
        } else {
            format!("cannot open {}: {e}", show(&path))
        }
    })?;
    let mut head = Vec::with_capacity(OFF_KDF_ID + 1);
    file.take((OFF_KDF_ID + 1) as u64)
        .read_to_end(&mut head)
        .map_err(|e| format!("cannot read {}: {e}", show(&path)))?;
    if head.len() <= OFF_KDF_ID || head[..MAGIC.len()] != MAGIC {
        return Err("vault.pv does not have a PNAV header".to_owned());
    }
    Ok(head[OFF_KDF_ID])
}

fn check_vault_kdf(ctx: &DoctorContext) -> Check {
    const NAME: &str = "vault_kdf";
    let id = match disk_kdf_id(&ctx.paths) {
        Ok(id) => id,
        Err(msg) => match ctx.status.as_ref().and_then(|s| s.kdf_id) {
            Some(id) => id,
            None => return check(CheckLevel::Warn, NAME, msg),
        },
    };
    match id {
        0x01 => check(CheckLevel::Ok, NAME, "vault KDF profile (0x01)"),
        0x02 => check(CheckLevel::Ok, NAME, "paranoid KDF profile (0x02)"),
        0xFE => check(
            CheckLevel::Warn,
            NAME,
            "vault uses insecure fast-test KDF (0xFE)",
        ),
        other => check(
            CheckLevel::Warn,
            NAME,
            format!("unknown KDF id 0x{other:02X}"),
        ),
    }
}

fn check_weak_password(status: Option<&StatusInfo>) -> Check {
    const NAME: &str = "weak_password";
    match status.and_then(|s| s.weak_password) {
        Some(true) => check(
            CheckLevel::Warn,
            NAME,
            "vault password is flagged weak (--weak-password); run pvault passwd",
        ),
        Some(false) => check(
            CheckLevel::Ok,
            NAME,
            "vault password met the strength policy",
        ),
        None => check(
            CheckLevel::Warn,
            NAME,
            "skipped: vault locked or daemon not running",
        ),
    }
}

/// Fingerprint of the on-disk `signer.ppk`.
fn disk_signer_fingerprint(paths: &PvPaths) -> Result<String, String> {
    let path = paths.signer_ppk();
    let bytes = fs_io::read_regular_bounded_opt(&path, 64 * 1024)
        .map_err(|e| format!("cannot read signer.ppk: {}", esc(&e.message)))?
        .ok_or_else(|| "signer.ppk not found".to_owned())?;
    let text = std::str::from_utf8(&bytes).map_err(|_| "signer.ppk is not UTF-8".to_owned())?;
    let vk = decode_signing_public_key_armored(text)
        .map_err(|e| format!("signer.ppk is invalid: {}", esc(&e.to_string())))?;
    Ok(format_fingerprint(&vk.fingerprint()))
}

fn check_signer_fingerprint(ctx: &DoctorContext) -> Check {
    const NAME: &str = "signer_fingerprint";
    let disk = disk_signer_fingerprint(&ctx.paths);
    let vault = ctx
        .status
        .as_ref()
        .filter(|s| !s.locked)
        .and_then(|s| s.signer_fingerprint.as_deref());
    match (disk, vault) {
        (Ok(d), Some(v)) if d.eq_ignore_ascii_case(v) => check(
            CheckLevel::Ok,
            NAME,
            format!("signer.ppk matches the vault signer {d}"),
        ),
        (Ok(d), Some(v)) => check(
            CheckLevel::Fail,
            NAME,
            format!(
                "signer.ppk fingerprint {d} does not match the vault signer {}",
                esc(v)
            ),
        ),
        (Ok(d), None) => check(
            CheckLevel::Warn,
            NAME,
            format!("signer.ppk {d}; not compared (vault locked or daemon not running)"),
        ),
        (Err(msg), Some(v)) => check(
            CheckLevel::Warn,
            NAME,
            format!("{msg}; vault signer is {}", esc(v)),
        ),
        (Err(msg), None) => check(CheckLevel::Warn, NAME, msg),
    }
}

fn check_project_manifests(ctx: &DoctorContext) -> Check {
    const NAME: &str = "project_manifests";
    if !ctx.policy_verified {
        return check(
            CheckLevel::Warn,
            NAME,
            "skipped (needs a running unlocked daemon and an interactive /dev/tty)",
        );
    }
    let mut missing = Vec::new();
    let mut invalid = Vec::new();
    for (scope, result) in &ctx.project_verify_results {
        if let Err((code, msg)) = result {
            let line = format!("{}: {}: {}", esc(scope), code.as_str(), esc(msg));
            if *code == ErrorCode::ManifestMissing {
                missing.push(line);
            } else {
                invalid.push(line);
            }
        }
    }
    if !missing.is_empty() {
        check(
            CheckLevel::Fail,
            NAME,
            join(missing.into_iter().chain(invalid)),
        )
    } else if !invalid.is_empty() {
        check(CheckLevel::Warn, NAME, join(invalid))
    } else {
        check(
            CheckLevel::Ok,
            NAME,
            format!(
                "global policy and {} registered project manifest(s) verified",
                ctx.registered_projects.len()
            ),
        )
    }
}

/// Fields of an audit line read by the offline generation scan.
#[derive(serde::Deserialize)]
struct GenerationView {
    seq: Option<u64>,
    event: String,
    generation: Option<u64>,
}

fn check_audit_generation(paths: &PvPaths) -> Check {
    const NAME: &str = "audit_generation";
    let files = match list_audit_files(&paths.home()) {
        Ok(files) => files,
        Err(e) => return check(CheckLevel::Warn, NAME, esc(&e.message)),
    };
    if files.is_empty() {
        return check(CheckLevel::Ok, NAME, "no audit log yet");
    }
    let mut last: Option<u64> = None;
    let mut decreases = Vec::new();
    let mut unparsable = 0usize;
    let mut lines = 0usize;
    for path in &files {
        let mut bytes = Vec::new();
        let read =
            sys::open_read_nofollow_nonblock(path).and_then(|mut f| f.read_to_end(&mut bytes));
        if let Err(e) = read {
            return check(
                CheckLevel::Warn,
                NAME,
                format!("cannot read {}: {e}", show(path)),
            );
        }
        // Only complete lines; a torn trailing line is ignored.
        let complete = match bytes.iter().rposition(|&b| b == b'\n') {
            Some(i) => &bytes[..i],
            None => continue,
        };
        for line in complete.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
            lines += 1;
            let Ok(rec) = serde_json::from_slice::<GenerationView>(line) else {
                unparsable += 1;
                continue;
            };
            if rec.event == AuditEvent::VaultRestore.as_str() {
                last = None;
            } else if rec.event == AuditEvent::Unlock.as_str()
                || rec.event == AuditEvent::VaultPasswd.as_str()
            {
                if let Some(g) = rec.generation {
                    if let Some(prev) = last.filter(|&p| g < p) {
                        decreases.push(format!(
                            "seq {}: {prev} -> {g} on {}",
                            rec.seq.map_or_else(|| "?".to_owned(), |s| s.to_string()),
                            esc(&rec.event)
                        ));
                    }
                    last = Some(g);
                }
            }
        }
    }
    if !decreases.is_empty() {
        check(
            CheckLevel::Fail,
            NAME,
            format!("unexplained generation decrease: {}", join(decreases)),
        )
    } else if unparsable > 0 {
        check(
            CheckLevel::Warn,
            NAME,
            format!("{unparsable} unparsable audit line(s); run pvault audit verify"),
        )
    } else {
        check(
            CheckLevel::Ok,
            NAME,
            format!(
                "no generation decrease in {lines} line(s) across {} file(s) \
                 (offline scan; run pvault audit verify for MACs)",
                files.len()
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{AuditEvent, AuditFields, AuditLog, MacKey};
    use crate::ipc::proto::StatusInfo;
    use crate::policy::presets::PresetName;
    use crate::policy::schema::{
        AgentSocket, ApproverEntry, ArgRules, ExecMode, HomeMode, ToolRule,
    };
    use crate::vault::store::MlockState;
    use pentimento_core::{
        encode_signing_public_key_armored, format_fingerprint, SigningAlgorithm, SigningSecretKey,
    };
    use std::collections::BTreeMap;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    const AUDIT_KEY: [u8; 32] = [9u8; 32];

    fn ctx_at(home: &Path) -> DoctorContext {
        DoctorContext {
            paths: PvPaths::new(home.to_path_buf(), home.parent().unwrap().to_path_buf()),
            status: None,
            peer_trust: None,
            daemon_error: None,
            policy: None,
            policy_verified: false,
            registered_projects: Vec::new(),
            project_verify_results: Vec::new(),
            env_path: None,
        }
    }

    fn status() -> StatusInfo {
        StatusInfo {
            locked: false,
            ttl_remaining_secs: Some(60),
            mlock: MlockState::Locked,
            pending_approvals: 0,
            kdf_id: Some(0x01),
            weak_password: Some(false),
            signer_fingerprint: None,
            generation: Some(1),
            daemon_pid: 1,
            session_ttl_cap_secs: None,
        }
    }

    fn tool(exec: &Path, preset: Option<PresetName>, home: HomeMode) -> ToolRule {
        ToolRule {
            mode: ExecMode::BrokeredExec,
            exec: exec.to_path_buf(),
            sha256: "a".repeat(64),
            interpreter: None,
            interpreter_sha256: None,
            preset,
            home,
            stdin: true,
            workspaces: Vec::new(),
            pass_env: Vec::new(),
            approve_all: false,
            allow_git_workspace: false,
            env: BTreeMap::new(),
            args: ArgRules::default(),
        }
    }

    fn policy(tools: Vec<(&str, ToolRule)>) -> GlobalPolicy {
        GlobalPolicy {
            schema: 1,
            version: 1,
            settings: Default::default(),
            tools: tools.into_iter().map(|(n, t)| (n.to_owned(), t)).collect(),
            agent_sockets: Vec::new(),
            approvers: Vec::new(),
        }
    }

    fn find<'a>(checks: &'a [Check], name: &str) -> &'a Check {
        checks
            .iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("check {name} not emitted: {checks:?}"))
    }

    fn chmod(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn write_mode(path: &Path, data: &[u8], mode: u32) {
        fs::write(path, data).unwrap();
        chmod(path, mode);
    }

    fn is_root() -> bool {
        rustix::process::geteuid().is_root()
    }

    #[test]
    fn modes_flagged() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("pv");

        // Not initialized yet: a warning, never a failure.
        let c = find(&collect_checks(&ctx_at(&home)), "file_modes").clone();
        assert_eq!(c.level, CheckLevel::Warn, "{c:?}");

        let ctx = ctx_at(&home);
        ctx.paths.ensure_layout().unwrap();
        write_mode(&ctx.paths.vault_pv(), b"x", 0o600);
        write_mode(&ctx.paths.policy_toml(), b"x", 0o600);
        let c = find(&collect_checks(&ctx), "file_modes").clone();
        assert_eq!(c.level, CheckLevel::Ok, "{c:?}");

        chmod(&ctx.paths.run_dir(), 0o755);
        let c = find(&collect_checks(&ctx), "file_modes").clone();
        assert_eq!(c.level, CheckLevel::Fail, "{c:?}");
        assert!(c.detail.contains("run"), "{c:?}");
        chmod(&ctx.paths.run_dir(), 0o700);

        chmod(&ctx.paths.policy_toml(), 0o644);
        let c = find(&collect_checks(&ctx), "file_modes").clone();
        assert_eq!(c.level, CheckLevel::Fail, "{c:?}");
        assert!(c.detail.contains("policy.toml"), "{c:?}");
        chmod(&ctx.paths.policy_toml(), 0o600);

        chmod(&home, 0o701);
        let c = find(&collect_checks(&ctx), "file_modes").clone();
        assert_eq!(c.level, CheckLevel::Fail, "{c:?}");
        chmod(&home, 0o700);

        // A symlinked sensitive file is flagged too.
        fs::remove_file(ctx.paths.vault_pv()).unwrap();
        std::os::unix::fs::symlink(ctx.paths.policy_toml(), ctx.paths.vault_pv()).unwrap();
        let c = find(&collect_checks(&ctx), "file_modes").clone();
        assert_eq!(c.level, CheckLevel::Fail, "{c:?}");
        assert!(c.detail.contains("vault.pv"), "{c:?}");
    }

    #[test]
    fn ancestor_writable_flagged() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("pv");
        let bin_dir = tmp.path().join("tools").join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let exec = bin_dir.join("mytool");
        write_mode(&exec, b"#!/bin/sh\n", 0o555);

        let mut ctx = ctx_at(&home);
        ctx.policy = Some(policy(vec![(
            "mytool",
            tool(&exec, Some(PresetName::Gh), HomeMode::Isolated),
        )]));
        let c = find(&collect_checks(&ctx), "exec_writable").clone();
        // The file is read-only, but its (temp) ancestors are user-writable.
        assert_ne!(c.level, CheckLevel::Ok, "{c:?}");
        assert!(c.detail.contains("mytool"), "{c:?}");
        assert!(
            c.detail.contains(&*tmp.path().to_string_lossy()),
            "ancestor dir not named: {c:?}"
        );

        let c = find(&collect_checks(&ctx), "child_path_writable").clone();
        assert_eq!(c.level, CheckLevel::Warn, "{c:?}");
        assert!(c.detail.contains(&*bin_dir.to_string_lossy()), "{c:?}");

        if !is_root() {
            ctx.policy = Some(policy(vec![(
                "sh",
                tool(
                    Path::new("/bin/sh"),
                    Some(PresetName::Gh),
                    HomeMode::Isolated,
                ),
            )]));
            let c = find(&collect_checks(&ctx), "exec_writable").clone();
            assert_eq!(c.level, CheckLevel::Ok, "{c:?}");
        }
    }

    #[test]
    fn env_shebang_flagged() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("pv");
        let env_script = tmp.path().join("envtool");
        write_mode(&env_script, b"#!/usr/bin/env python3\nprint(1)\n", 0o755);
        let sh_script = tmp.path().join("shtool");
        write_mode(&sh_script, b"#!/bin/sh\necho 1\n", 0o755);

        let mut ctx = ctx_at(&home);
        ctx.policy = Some(policy(vec![
            ("envtool", tool(&env_script, None, HomeMode::Isolated)),
            ("shtool", tool(&sh_script, None, HomeMode::Isolated)),
        ]));
        let c = find(&collect_checks(&ctx), "env_shebang_without_interpreter").clone();
        assert_eq!(c.level, CheckLevel::Warn, "{c:?}");
        assert!(c.detail.contains("envtool"), "{c:?}");
        assert!(!c.detail.contains("shtool"), "{c:?}");

        // A pinned interpreter clears the warning.
        let mut pinned = tool(&env_script, None, HomeMode::Isolated);
        pinned.interpreter = Some(PathBuf::from("/usr/bin/python3"));
        ctx.policy = Some(policy(vec![("envtool", pinned)]));
        let c = find(&collect_checks(&ctx), "env_shebang_without_interpreter").clone();
        assert_eq!(c.level, CheckLevel::Ok, "{c:?}");
    }

    #[test]
    fn fasttest_kdf_warned() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("pv");
        let ctx = ctx_at(&home);
        ctx.paths.ensure_layout().unwrap();

        // Missing vault: warn.
        let c = find(&collect_checks(&ctx), "vault_kdf").clone();
        assert_eq!(c.level, CheckLevel::Warn, "{c:?}");

        let mut header = b"PNAV".to_vec();
        header.extend_from_slice(&[0x01, 0xFE, 0, 0]);
        header.extend_from_slice(&[0u8; 64]);
        write_mode(&ctx.paths.vault_pv(), &header, 0o600);
        let c = find(&collect_checks(&ctx), "vault_kdf").clone();
        assert_eq!(c.level, CheckLevel::Warn, "{c:?}");
        assert!(
            c.detail.contains("0xFE") || c.detail.contains("0xfe"),
            "{c:?}"
        );

        header[5] = 0x01;
        write_mode(&ctx.paths.vault_pv(), &header, 0o600);
        let c = find(&collect_checks(&ctx), "vault_kdf").clone();
        assert_eq!(c.level, CheckLevel::Ok, "{c:?}");

        header[5] = 0x02;
        write_mode(&ctx.paths.vault_pv(), &header, 0o600);
        let c = find(&collect_checks(&ctx), "vault_kdf").clone();
        assert_eq!(c.level, CheckLevel::Ok, "{c:?}");
    }

    #[test]
    fn weak_password_warned() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = ctx_at(&tmp.path().join("pv"));

        let mut st = status();
        st.weak_password = Some(true);
        ctx.status = Some(st.clone());
        let c = find(&collect_checks(&ctx), "weak_password").clone();
        assert_eq!(c.level, CheckLevel::Warn, "{c:?}");

        st.weak_password = Some(false);
        ctx.status = Some(st.clone());
        let c = find(&collect_checks(&ctx), "weak_password").clone();
        assert_eq!(c.level, CheckLevel::Ok, "{c:?}");

        // Locked / no daemon: skipped with a warning.
        st.locked = true;
        st.weak_password = None;
        ctx.status = Some(st);
        let c = find(&collect_checks(&ctx), "weak_password").clone();
        assert_eq!(c.level, CheckLevel::Warn, "{c:?}");
        ctx.status = None;
        let c = find(&collect_checks(&ctx), "weak_password").clone();
        assert_eq!(c.level, CheckLevel::Warn, "{c:?}");
    }

    #[test]
    fn signer_mismatch_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = ctx_at(&tmp.path().join("pv"));
        ctx.paths.ensure_layout().unwrap();
        let vk = SigningSecretKey::from_seed(SigningAlgorithm::MlDsa87, [7u8; 32]).public_key();
        let fp = format_fingerprint(&vk.fingerprint());
        write_mode(
            &ctx.paths.signer_ppk(),
            encode_signing_public_key_armored(&vk).as_bytes(),
            0o644,
        );

        let mut st = status();
        st.signer_fingerprint = Some(fp.clone());
        ctx.status = Some(st.clone());
        let c = find(&collect_checks(&ctx), "signer_fingerprint").clone();
        assert_eq!(c.level, CheckLevel::Ok, "{c:?}");

        let other = SigningSecretKey::from_seed(SigningAlgorithm::MlDsa87, [8u8; 32]).public_key();
        st.signer_fingerprint = Some(format_fingerprint(&other.fingerprint()));
        ctx.status = Some(st.clone());
        let checks = collect_checks(&ctx);
        let c = find(&checks, "signer_fingerprint").clone();
        assert_eq!(c.level, CheckLevel::Fail, "{c:?}");
        assert!(has_failure(&checks));

        // Locked: the on-disk fingerprint is shown, but nothing can be compared.
        st.locked = true;
        st.signer_fingerprint = None;
        ctx.status = Some(st);
        let c = find(&collect_checks(&ctx), "signer_fingerprint").clone();
        assert_ne!(c.level, CheckLevel::Fail, "{c:?}");
        assert!(c.detail.contains(&fp), "{c:?}");
    }

    fn gen(g: u64) -> AuditFields {
        AuditFields {
            generation: Some(g),
            ..Default::default()
        }
    }

    fn keyed(log: &mut AuditLog, ev: AuditEvent, f: &AuditFields) {
        log.append(ev, f, MacKey::Keyed(&AUDIT_KEY)).unwrap();
    }

    #[test]
    fn audit_generation_decrease_detected_offline() {
        // No audit files at all: clean.
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("pv");
        fs::create_dir(&home).unwrap();
        let c = find(&collect_checks(&ctx_at(&home)), "audit_generation").clone();
        assert_eq!(c.level, CheckLevel::Ok, "{c:?}");

        let mut log = AuditLog::open(&home).unwrap();
        keyed(&mut log, AuditEvent::Unlock, &gen(5));
        keyed(&mut log, AuditEvent::VaultPasswd, &gen(6));
        // Generations of other events are ignored.
        keyed(&mut log, AuditEvent::ExecStart, &gen(1));
        let c = find(&collect_checks(&ctx_at(&home)), "audit_generation").clone();
        assert_eq!(c.level, CheckLevel::Ok, "{c:?}");

        keyed(&mut log, AuditEvent::Unlock, &gen(4));
        let c = find(&collect_checks(&ctx_at(&home)), "audit_generation").clone();
        assert_eq!(c.level, CheckLevel::Fail, "{c:?}");
        assert!(c.detail.contains("6") && c.detail.contains("4"), "{c:?}");

        // A vault_restore resets the baseline.
        let tmp2 = tempfile::tempdir().unwrap();
        let home2 = tmp2.path().join("pv");
        fs::create_dir(&home2).unwrap();
        let mut log = AuditLog::open(&home2).unwrap();
        keyed(&mut log, AuditEvent::Unlock, &gen(5));
        log.append(
            AuditEvent::VaultRestore,
            &AuditFields::default(),
            MacKey::Null,
        )
        .unwrap();
        keyed(&mut log, AuditEvent::Unlock, &gen(2));
        let c = find(&collect_checks(&ctx_at(&home2)), "audit_generation").clone();
        assert_eq!(c.level, CheckLevel::Ok, "{c:?}");
        keyed(&mut log, AuditEvent::Unlock, &gen(1));
        let c = find(&collect_checks(&ctx_at(&home2)), "audit_generation").clone();
        assert_eq!(c.level, CheckLevel::Fail, "{c:?}");
    }

    #[test]
    fn statement_printed_first() {
        assert!(MODE_H_STATEMENT.starts_with("Mode H prevents accidental secret exposure"));
        assert!(MODE_H_STATEMENT.contains("It does **not** enforce a security boundary"));
        assert!(MODE_H_STATEMENT.ends_with("brokered tools still run on the host."));

        let tmp = tempfile::tempdir().unwrap();
        let checks = collect_checks(&ctx_at(&tmp.path().join("pv")));
        let mode_h_detail = &find(&checks, "mode_h_boundary").detail;
        assert!(
            !mode_h_detail.contains(concat!("use Mode C ", "for that")),
            "{mode_h_detail}"
        );
        assert!(
            mode_h_detail.contains("brokered tools still run on the host"),
            "{mode_h_detail}"
        );
        let report = render_report(&checks);
        let rest = report
            .strip_prefix(MODE_H_STATEMENT)
            .expect("statement must come first");
        let rest = rest
            .strip_prefix("\n\n")
            .expect("blank line after statement");
        let lines: Vec<&str> = rest.lines().collect();
        assert_eq!(lines.len(), checks.len());
        assert!(lines[0].starts_with("warn mode_h_boundary: "), "{lines:?}");
        for (line, c) in lines.iter().zip(&checks) {
            let lvl = match c.level {
                CheckLevel::Ok => "ok",
                CheckLevel::Warn => "warn",
                CheckLevel::Fail => "fail",
            };
            assert_eq!(*line, format!("{lvl} {}: {}", c.name, c.detail));
        }
    }

    #[test]
    fn home_inherit_and_non_preset_warned() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = ctx_at(&tmp.path().join("pv"));
        ctx.policy = Some(policy(vec![
            (
                "gh",
                tool(
                    Path::new("/usr/bin/gh"),
                    Some(PresetName::Gh),
                    HomeMode::Isolated,
                ),
            ),
            (
                "custom",
                tool(Path::new("/usr/bin/custom"), None, HomeMode::Isolated),
            ),
            (
                "inh",
                tool(
                    Path::new("/usr/bin/inh"),
                    Some(PresetName::Aws),
                    HomeMode::Inherit,
                ),
            ),
        ]));
        let checks = collect_checks(&ctx);
        let c = find(&checks, "home_inherit");
        assert_eq!(c.level, CheckLevel::Warn, "{c:?}");
        assert!(
            c.detail.contains("inh") && !c.detail.contains("gh"),
            "{c:?}"
        );
        let c = find(&checks, "non_preset_tool");
        assert_eq!(c.level, CheckLevel::Warn, "{c:?}");
        assert!(
            c.detail.contains("custom") && !c.detail.contains("gh"),
            "{c:?}"
        );

        ctx.policy = Some(policy(vec![(
            "gh",
            tool(
                Path::new("/usr/bin/gh"),
                Some(PresetName::Gh),
                HomeMode::Isolated,
            ),
        )]));
        let checks = collect_checks(&ctx);
        assert_eq!(find(&checks, "home_inherit").level, CheckLevel::Ok);
        assert_eq!(find(&checks, "non_preset_tool").level, CheckLevel::Ok);
    }

    #[test]
    fn mode_c_home_inherit_warned() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = ctx_at(&tmp.path().join("pv"));
        let mut p = policy(vec![
            (
                "gh",
                tool(
                    Path::new("/usr/bin/gh"),
                    Some(PresetName::Gh),
                    HomeMode::Isolated,
                ),
            ),
            (
                "inh1",
                tool(
                    Path::new("/usr/bin/inh1"),
                    Some(PresetName::Aws),
                    HomeMode::Inherit,
                ),
            ),
            (
                "inh2",
                tool(
                    Path::new("/usr/bin/inh2"),
                    Some(PresetName::Aws),
                    HomeMode::Inherit,
                ),
            ),
            (
                "other",
                tool(Path::new("/usr/bin/other"), None, HomeMode::Inherit),
            ),
        ]);
        p.agent_sockets = vec![AgentSocket {
            name: "box".into(),
            workspace: PathBuf::from("/w/box"),
            container_root: PathBuf::from("/workspace"),
            tools: vec![
                "gh".into(),
                "inh1".into(),
                "inh2".into(),
                "inh1".into(),
                "ghost".into(),
            ],
        }];
        ctx.policy = Some(p.clone());
        let checks = collect_checks(&ctx);
        let c = find(&checks, "mode_c_home_inherit");
        assert_eq!(c.level, CheckLevel::Warn, "{c:?}");
        assert_eq!(
            c.detail,
            "refused on agent sockets (home = \"inherit\"): box/inh1, box/inh2"
        );

        p.agent_sockets[0].tools = vec!["gh".into()];
        ctx.policy = Some(p.clone());
        let checks = collect_checks(&ctx);
        let c = find(&checks, "mode_c_home_inherit");
        assert_eq!(c.level, CheckLevel::Ok, "{c:?}");
        assert_eq!(
            c.detail,
            "no tool on an agent socket inherits the real HOME"
        );

        p.agent_sockets.clear();
        ctx.policy = Some(p);
        let checks = collect_checks(&ctx);
        let c = find(&checks, "mode_c_home_inherit");
        assert_eq!(c.level, CheckLevel::Ok, "{c:?}");
        assert_eq!(c.detail, "no agent sockets configured");
    }

    #[test]
    fn all_checks_emitted_in_order_and_project_manifests_mapped() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = ctx_at(&tmp.path().join("pv"));
        let names: Vec<&str> = collect_checks(&ctx).iter().map(|c| c.name).collect();
        assert_eq!(
            names,
            [
                "mode_h_boundary",
                "file_modes",
                "daemon_binary",
                "shims_on_path",
                "exec_writable",
                "env_shebang_without_interpreter",
                "child_path_writable",
                "home_inherit",
                "mode_c_home_inherit",
                "non_preset_tool",
                "libpq_version",
                "ptrace_scope",
                "mlock",
                "vault_kdf",
                "weak_password",
                "signer_fingerprint",
                "project_manifests",
                "audit_generation",
                "approvers",
                "shell_hook",
            ]
        );
        let c = find(&collect_checks(&ctx), "project_manifests").clone();
        assert_eq!(c.level, CheckLevel::Warn);
        assert!(c.detail.starts_with("skipped"), "{c:?}");

        ctx.policy_verified = true;
        ctx.project_verify_results = vec![("/w/a".to_owned(), Ok(()))];
        assert_eq!(
            find(&collect_checks(&ctx), "project_manifests").level,
            CheckLevel::Ok
        );
        ctx.project_verify_results.push((
            "/w/b".to_owned(),
            Err((ErrorCode::ManifestSignatureInvalid, "bad".to_owned())),
        ));
        assert_eq!(
            find(&collect_checks(&ctx), "project_manifests").level,
            CheckLevel::Warn
        );
        ctx.project_verify_results.push((
            "/w/c".to_owned(),
            Err((ErrorCode::ManifestMissing, "gone".to_owned())),
        ));
        let c = find(&collect_checks(&ctx), "project_manifests").clone();
        assert_eq!(c.level, CheckLevel::Fail, "{c:?}");
        assert!(c.detail.contains("/w/c"), "{c:?}");

        // Shims dir on PATH.
        let shims = ctx.paths.shims_dir().to_string_lossy().into_owned();
        ctx.env_path = Some(format!("/usr/bin:{shims}"));
        assert_eq!(
            find(&collect_checks(&ctx), "shims_on_path").level,
            CheckLevel::Ok
        );
        ctx.env_path = Some("/usr/bin".to_owned());
        assert_eq!(
            find(&collect_checks(&ctx), "shims_on_path").level,
            CheckLevel::Warn
        );

        // Stale daemon binary.
        ctx.peer_trust = Some(PeerTrust::StaleBinary);
        assert_eq!(
            find(&collect_checks(&ctx), "daemon_binary").level,
            CheckLevel::Warn
        );
        ctx.peer_trust = Some(PeerTrust::Trusted);
        assert_eq!(
            find(&collect_checks(&ctx), "daemon_binary").level,
            CheckLevel::Ok
        );
    }

    fn approver(name: &str, notify_only: bool, tools: &[&str]) -> ApproverEntry {
        ApproverEntry {
            name: name.into(),
            pubkey: String::new(),
            notify_only,
            tools: tools.iter().map(|t| (*t).to_owned()).collect(),
        }
    }

    #[test]
    fn approvers_check_skipped_without_policy() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = ctx_at(&tmp.path().join("pv"));
        let c = find(&collect_checks(&ctx), "approvers").clone();
        assert_eq!(c.level, CheckLevel::Warn, "{c:?}");
        assert_eq!(c.detail, "skipped: no readable policy.toml");
    }

    #[test]
    fn approvers_check_ok_for_scoped_or_notify_only() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = ctx_at(&tmp.path().join("pv"));
        ctx.policy = Some(policy(vec![]));
        let c = find(&collect_checks(&ctx), "approvers").clone();
        assert_eq!(c.level, CheckLevel::Ok, "{c:?}");
        assert_eq!(c.detail, "0 approver(s); none can approve every tool");

        let mut p = policy(vec![]);
        p.approvers = vec![
            approver("tg", true, &[]),
            approver("mac", false, &["gh"]),
            approver("phone", true, &["gh", "glab"]),
        ];
        ctx.policy = Some(p);
        let c = find(&collect_checks(&ctx), "approvers").clone();
        assert_eq!(c.level, CheckLevel::Ok, "{c:?}");
        assert_eq!(c.detail, "3 approver(s); none can approve every tool");
    }

    #[test]
    fn approvers_check_warns_for_unscoped_approvers() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = ctx_at(&tmp.path().join("pv"));
        let mut p = policy(vec![]);
        p.approvers = vec![
            approver("mac", false, &[]),
            approver("tg", true, &[]),
            approver("phone", false, &["gh"]),
            approver("laptop", false, &[]),
        ];
        ctx.policy = Some(p);
        let c = find(&collect_checks(&ctx), "approvers").clone();
        assert_eq!(c.level, CheckLevel::Warn, "{c:?}");
        assert!(c.detail.contains("mac, laptop"), "{c:?}");
        assert!(
            !c.detail.contains("tg") && !c.detail.contains("phone"),
            "{c:?}"
        );
        assert!(
            c.detail.contains(
                "in Mode H prefer notify_only = true or a tools list (see README: Remote approvals)"
            ),
            "{c:?}"
        );
        assert!(!c.detail.contains('\n'));
    }

    #[test]
    fn file_modes_includes_approver_sock() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = ctx_at(&tmp.path().join("pv"));
        ctx.paths.ensure_layout().unwrap();
        let sock = ctx.paths.approver_sock();
        write_mode(&sock, b"", 0o600);
        let c = find(&collect_checks(&ctx), "file_modes").clone();
        assert_eq!(c.level, CheckLevel::Ok, "{c:?}");
        chmod(&sock, 0o666);
        let c = find(&collect_checks(&ctx), "file_modes").clone();
        assert_eq!(c.level, CheckLevel::Fail, "{c:?}");
        assert!(c.detail.contains("approver.sock"), "{c:?}");
    }
}
