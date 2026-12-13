//! Global policy (`~/.pvault/policy.toml`) and project manifest
//! (`<workspace>/.pvault.toml`) schema, parsing and validation.
//!
//! Every TOML input struct is `#[serde(deny_unknown_fields)]`, so a manifest
//! that tries to set a global-only key (`exec`, `sha256`, `preset`, `home`,
//! `pass_env`, `workspaces`, `path_exempt_prefixes`, …) is rejected outright.
//!
//! Error mapping (C11): `mode = "reverse_proxy"` → `reserved_for_v2`; a
//! forbidden tool name or `exec` basename → `forbidden_executable`; a
//! forbidden env name → `forbidden_env`; anything else → `policy_invalid`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::policy::eval::{path_inside_glob, token_glob_match};
use crate::policy::presets::{is_forbidden_env_name, is_forbidden_executable, preset, PresetName};
use crate::{ErrorCode, PvError, PvResult};

pub use crate::ipc::proto::ExecMode;

/// Maximum size of `policy.toml` in bytes.
pub const MAX_GLOBAL_POLICY_LEN: usize = 262_144;
/// Maximum size of a project `.pvault.toml` in bytes.
pub const MAX_MANIFEST_LEN: usize = 65_536;
/// Maximum size of a `.sig` file in bytes.
pub const MAX_SIG_FILE_LEN: usize = 16_384;
/// The only supported `schema` value.
pub const POLICY_SCHEMA: u32 = 1;
/// First line of a policy signature file.
pub const SIG_HEADER: &str = "pvault-signature-v1";
/// Default `sole_options` when omitted from global `[tools.X.args]`.
pub const DEFAULT_SOLE_OPTIONS: &[&str] = &["--help", "--version"];

/// Bounds for [`Settings`] fields.
pub const APPROVAL_TIMEOUT_RANGE: std::ops::RangeInclusive<u64> = 5..=1800;
pub const MAX_PENDING_APPROVALS_RANGE: std::ops::RangeInclusive<u32> = 1..=1024;
pub const SESSION_TTL_MAX_RANGE: std::ops::RangeInclusive<u64> = 60..=604_800;
pub const EXEC_TIMEOUT_RANGE: std::ops::RangeInclusive<u64> = 0..=604_800;
/// Maximum number of global `[[approvers]]` entries.
pub const MAX_APPROVERS: usize = 32;
/// Maximum env name length accepted in policy files.
const MAX_ENV_NAME_LEN: usize = 128;

/// Desktop notification backend for approval requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NotifyMode {
    #[default]
    Auto,
    Off,
    NotifySend,
    Osascript,
}

/// Child `HOME` handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HomeMode {
    /// Fresh ephemeral per-exec home (default).
    #[default]
    Isolated,
    /// The user's real home (flagged by `doctor`).
    Inherit,
}

/// Global `[settings]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub approval_timeout_secs: u64,
    pub max_pending_approvals: u32,
    pub max_pending_per_socket: u32,
    pub session_ttl_max_secs: u64,
    /// Per-child timeout; `0` disables it.
    pub exec_timeout_secs: u64,
    pub notify: NotifyMode,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            approval_timeout_secs: 180,
            max_pending_approvals: 32,
            max_pending_per_socket: 8,
            session_ttl_max_secs: 86_400,
            exec_timeout_secs: 3_600,
            notify: NotifyMode::Auto,
        }
    }
}

/// A `[tools.X.env]` value: `"secret:<name>"` injects a vault secret;
/// `"literal:<v>"` or any other bare string is a static literal (so
/// `"literal:secret:x"` is the literal `secret:x`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub enum EnvValue {
    Secret(String),
    Literal(String),
}

impl TryFrom<String> for EnvValue {
    type Error = PvError;

    fn try_from(s: String) -> PvResult<Self> {
        if s.contains('\0') {
            return Err(invalid("env value contains a NUL byte"));
        }
        if let Some(name) = s.strip_prefix("secret:") {
            crate::vault::store::validate_secret_name(name)
                .map_err(|e| invalid(format!("env secret reference: {}", e.message)))?;
            Ok(EnvValue::Secret(name.to_owned()))
        } else if let Some(v) = s.strip_prefix("literal:") {
            Ok(EnvValue::Literal(v.to_owned()))
        } else {
            Ok(EnvValue::Literal(s))
        }
    }
}

fn default_true() -> bool {
    true
}

/// Global `[tools.X.args]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ArgRules {
    pub allow_prefixes: Vec<Vec<String>>,
    pub sole_options: Option<Vec<String>>,
    pub leading_options: Vec<String>,
    pub deny_prefixes: Vec<Vec<String>>,
    pub deny_options: Vec<String>,
    pub deny_tokens: Vec<String>,
    pub approve_prefixes: Vec<Vec<String>>,
    pub approve_tokens: Vec<String>,
    pub approve_tokens_ci: Vec<String>,
    pub path_exempt_prefixes: Vec<Vec<String>>,
    pub max_extra_positionals: Option<u32>,
    /// Default `true`: rejects argv tokens with command substitution (`` ` ``,
    /// `$(`), parameter expansion (`${`) or line breaks (see
    /// `crate::policy::eval::SHELL_META`); not a general shell-metacharacter
    /// filter.
    #[serde(default = "default_true")]
    pub deny_shell_meta: bool,
}

impl Default for ArgRules {
    fn default() -> Self {
        Self {
            allow_prefixes: Vec::new(),
            sole_options: None,
            leading_options: Vec::new(),
            deny_prefixes: Vec::new(),
            deny_options: Vec::new(),
            deny_tokens: Vec::new(),
            approve_prefixes: Vec::new(),
            approve_tokens: Vec::new(),
            approve_tokens_ci: Vec::new(),
            path_exempt_prefixes: Vec::new(),
            max_extra_positionals: None,
            deny_shell_meta: true,
        }
    }
}

fn default_mode() -> ExecMode {
    ExecMode::BrokeredExec
}

/// Global `[tools.X]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolRule {
    #[serde(default = "default_mode")]
    pub mode: ExecMode,
    pub exec: PathBuf,
    pub sha256: String,
    #[serde(default)]
    pub interpreter: Option<PathBuf>,
    #[serde(default)]
    pub interpreter_sha256: Option<String>,
    #[serde(default)]
    pub preset: Option<PresetName>,
    #[serde(default)]
    pub home: HomeMode,
    #[serde(default = "default_true")]
    pub stdin: bool,
    #[serde(default)]
    pub workspaces: Vec<String>,
    #[serde(default)]
    pub pass_env: Vec<String>,
    #[serde(default)]
    pub approve_all: bool,
    #[serde(default)]
    pub allow_git_workspace: bool,
    #[serde(default)]
    pub env: BTreeMap<String, EnvValue>,
    #[serde(default)]
    pub args: ArgRules,
}

/// Global `[[agent_sockets]]` (workspace-pinned Mode C sockets).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentSocket {
    pub name: String,
    pub workspace: PathBuf,
    pub container_root: PathBuf,
    pub tools: Vec<String>,
}

/// Global `[[approvers]]` (remote approval clients).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproverEntry {
    pub name: String,
    /// Armored `PNVK` ML-DSA-87 public key (`.ppk` text).
    pub pubkey: String,
    #[serde(default)]
    pub notify_only: bool,
    /// Empty = every configured tool.
    #[serde(default)]
    pub tools: Vec<String>,
}

/// Parsed and validated `policy.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlobalPolicy {
    pub schema: u32,
    pub version: u64,
    #[serde(default)]
    pub settings: Settings,
    #[serde(default)]
    pub tools: BTreeMap<String, ToolRule>,
    #[serde(default)]
    pub agent_sockets: Vec<AgentSocket>,
    #[serde(default)]
    pub approvers: Vec<ApproverEntry>,
}

/// Manifest `[tools.X.args]`: only narrowing / additive keys.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ManifestArgRules {
    pub allow_prefixes: Vec<Vec<String>>,
    pub sole_options: Option<Vec<String>>,
    pub leading_options: Option<Vec<String>>,
    pub deny_prefixes: Vec<Vec<String>>,
    pub deny_options: Vec<String>,
    pub deny_tokens: Vec<String>,
    pub approve_prefixes: Vec<Vec<String>>,
    pub approve_tokens: Vec<String>,
    pub approve_tokens_ci: Vec<String>,
    pub max_extra_positionals: Option<u32>,
}

/// Manifest `[tools.X]` for a tool that already exists globally.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ManifestToolRule {
    pub env: BTreeMap<String, EnvValue>,
    pub approve_all: bool,
    pub args: ManifestArgRules,
}

/// Parsed and validated `<workspace>/.pvault.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectManifest {
    pub schema: u32,
    pub version: u64,
    pub workspace: PathBuf,
    #[serde(default)]
    pub tools: BTreeMap<String, ManifestToolRule>,
}

/// Host paths global-policy validation checks against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationContext {
    pub user_home: PathBuf,
    pub pvault_home: PathBuf,
}

fn invalid(msg: impl Into<String>) -> PvError {
    PvError::new(ErrorCode::PolicyInvalid, msg)
}

fn parse_toml<T: serde::de::DeserializeOwned>(bytes: &[u8], max: usize, what: &str) -> PvResult<T> {
    if bytes.len() > max {
        return Err(invalid(format!("{what} exceeds {max} bytes")));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| invalid(format!("{what} is not UTF-8")))?;
    toml::from_str(text).map_err(|e| invalid(format!("{what}: {e}")))
}

fn check_header(schema: u32, version: u64, what: &str) -> PvResult<()> {
    if schema != POLICY_SCHEMA {
        return Err(invalid(format!("{what}: unsupported schema {schema}")));
    }
    if version < 1 {
        return Err(invalid(format!("{what}: version must be >= 1")));
    }
    Ok(())
}

/// Effective `sole_options` for a global tool rule: explicit list when set,
/// otherwise [`DEFAULT_SOLE_OPTIONS`] (`["--help", "--version"]`).
pub fn effective_sole_options(rule: &ToolRule) -> Vec<String> {
    match &rule.args.sole_options {
        Some(opts) => opts.clone(),
        None => DEFAULT_SOLE_OPTIONS
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
    }
}

/// Parses and fully validates a global policy (spec "Global policy
/// validation rules").
///
/// `exec` / `interpreter` paths are checked lexically (absolute, no `.` /
/// `..` components) and, when they currently exist, also by their canonical
/// path; the pinned hash is verified at exec time.
pub fn parse_global_policy(bytes: &[u8], ctx: &ValidationContext) -> PvResult<GlobalPolicy> {
    let policy: GlobalPolicy = parse_toml(bytes, MAX_GLOBAL_POLICY_LEN, "policy.toml")?;
    check_header(policy.schema, policy.version, "policy.toml")?;
    validate_settings(&policy.settings)?;
    for (name, rule) in &policy.tools {
        validate_tool(name, rule)?;
    }
    validate_sockets(&policy, ctx)?;
    validate_approvers(&policy)?;
    validate_exec_locations(&policy, ctx)?;
    Ok(policy)
}

fn validate_settings(s: &Settings) -> PvResult<()> {
    if !APPROVAL_TIMEOUT_RANGE.contains(&s.approval_timeout_secs) {
        return Err(invalid(
            "settings.approval_timeout_secs must be within 5..=1800",
        ));
    }
    if !MAX_PENDING_APPROVALS_RANGE.contains(&s.max_pending_approvals) {
        return Err(invalid(
            "settings.max_pending_approvals must be within 1..=1024",
        ));
    }
    if s.max_pending_per_socket < 1 || s.max_pending_per_socket > s.max_pending_approvals {
        return Err(invalid(
            "settings.max_pending_per_socket must be within 1..=max_pending_approvals",
        ));
    }
    if !SESSION_TTL_MAX_RANGE.contains(&s.session_ttl_max_secs) {
        return Err(invalid(
            "settings.session_ttl_max_secs must be within 60..=604800",
        ));
    }
    if !EXEC_TIMEOUT_RANGE.contains(&s.exec_timeout_secs) {
        return Err(invalid(
            "settings.exec_timeout_secs must be within 0..=604800",
        ));
    }
    Ok(())
}

fn is_lower_hex_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Absolute, NUL-free, not `/`, and without `.` / `..` components.
fn is_clean_abs_path(p: &Path) -> bool {
    let raw = p.as_os_str().as_encoded_bytes();
    p.is_absolute()
        && raw.len() > 1
        && !raw.contains(&0)
        && raw
            .split(|&b| b == b'/')
            .all(|seg| seg != b"." && seg != b"..")
}

fn basename(p: &Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn forbidden_exec_err(what: &str, name: &str) -> PvError {
    PvError::new(
        ErrorCode::ForbiddenExecutable,
        format!("{what} '{name}' is a hard-refused executable"),
    )
}

/// Env name grammar `^[A-Za-z_][A-Za-z0-9_]{0,127}$`.
fn is_valid_env_name(name: &str) -> bool {
    let b = name.as_bytes();
    match b.split_first() {
        Some((first, rest)) => {
            b.len() <= MAX_ENV_NAME_LEN
                && (first.is_ascii_alphabetic() || *first == b'_')
                && rest.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
        }
        None => false,
    }
}

/// Validates an env name bound in `[tools.X.env]` or a manifest: forbidden
/// names are allowed only when listed in the tool's preset env allowlist.
fn check_bound_env_name(tool: &str, name: &str, preset_name: Option<PresetName>) -> PvResult<()> {
    if !is_valid_env_name(name) {
        return Err(invalid(format!(
            "tools.{tool}.env: invalid env name '{name}'"
        )));
    }
    let allowlisted = preset_name.is_some_and(|p| preset(p).env_allowlist.contains(&name));
    if is_forbidden_env_name(name) && !allowlisted {
        return Err(PvError::new(
            ErrorCode::ForbiddenEnv,
            format!("tools.{tool}.env: env name '{name}' is forbidden"),
        ));
    }
    Ok(())
}

fn check_tokens(tool: &str, field: &str, tokens: &[String]) -> PvResult<()> {
    if tokens.iter().any(|t| t.is_empty() || t.contains('\0')) {
        return Err(invalid(format!(
            "tools.{tool}.args.{field}: tokens must be non-empty and NUL-free"
        )));
    }
    Ok(())
}

fn check_prefixes(tool: &str, field: &str, prefixes: &[Vec<String>]) -> PvResult<()> {
    if prefixes.iter().any(Vec::is_empty) {
        return Err(invalid(format!("tools.{tool}.args.{field}: empty prefix")));
    }
    prefixes
        .iter()
        .try_for_each(|p| check_tokens(tool, field, p))
}

fn validate_tool(name: &str, rule: &ToolRule) -> PvResult<()> {
    validate_tool_lexical(name, rule)?;
    if let Ok(canon) = std::fs::canonicalize(&rule.exec) {
        let cbase = basename(&canon);
        if is_forbidden_executable(&cbase) {
            return Err(forbidden_exec_err("exec canonical basename", &cbase));
        }
    }
    Ok(())
}

/// Every check [`validate_tool`] makes except the filesystem-dependent
/// canonical `exec` basename check, so a rule can be validated on a host
/// where its `exec` does not exist (or resolves differently).
pub(crate) fn validate_tool_lexical(name: &str, rule: &ToolRule) -> PvResult<()> {
    if !is_valid_tool_name(name) {
        return Err(invalid(format!(
            "tool name '{name}' must match ^[a-z0-9][a-z0-9._-]{{0,63}}$"
        )));
    }
    if rule.mode == ExecMode::ReverseProxy {
        return Err(PvError::new(
            ErrorCode::ReservedForV2,
            format!("tools.{name}: mode reverse_proxy is reserved for v2"),
        ));
    }
    if is_forbidden_executable(name) {
        return Err(forbidden_exec_err("tool name", name));
    }
    if !is_clean_abs_path(&rule.exec) {
        return Err(invalid(format!(
            "tools.{name}.exec must be an absolute path without '.' or '..'"
        )));
    }
    let base = basename(&rule.exec);
    if is_forbidden_executable(&base) {
        return Err(forbidden_exec_err("exec basename", &base));
    }
    if !is_lower_hex_sha256(&rule.sha256) {
        return Err(invalid(format!(
            "tools.{name}.sha256 must be 64 lowercase hex characters"
        )));
    }
    match (&rule.interpreter, &rule.interpreter_sha256) {
        (None, None) => {}
        (Some(interp), Some(sha)) => {
            if !is_clean_abs_path(interp) {
                return Err(invalid(format!(
                    "tools.{name}.interpreter must be an absolute path without '.' or '..'"
                )));
            }
            if !is_lower_hex_sha256(sha) {
                return Err(invalid(format!(
                    "tools.{name}.interpreter_sha256 must be 64 lowercase hex characters"
                )));
            }
        }
        _ => {
            return Err(invalid(format!(
                "tools.{name}: interpreter and interpreter_sha256 must be set together"
            )));
        }
    }
    for w in &rule.workspaces {
        if !w.starts_with('/') || w.contains('\0') || w.split('/').any(|s| s == "." || s == "..") {
            return Err(invalid(format!(
                "tools.{name}.workspaces: '{w}' must be an absolute glob without '.' or '..'"
            )));
        }
    }
    for env in &rule.pass_env {
        if !is_valid_env_name(env) {
            return Err(invalid(format!(
                "tools.{name}.pass_env: invalid env name '{env}'"
            )));
        }
        // Preset allowlists never apply to pass_env.
        if is_forbidden_env_name(env) {
            return Err(PvError::new(
                ErrorCode::ForbiddenEnv,
                format!("tools.{name}.pass_env: env name '{env}' is forbidden"),
            ));
        }
    }
    for key in rule.env.keys() {
        check_bound_env_name(name, key, rule.preset)?;
    }
    let a = &rule.args;
    check_prefixes(name, "allow_prefixes", &a.allow_prefixes)?;
    check_prefixes(name, "deny_prefixes", &a.deny_prefixes)?;
    check_prefixes(name, "approve_prefixes", &a.approve_prefixes)?;
    check_prefixes(name, "path_exempt_prefixes", &a.path_exempt_prefixes)?;
    check_tokens(
        name,
        "sole_options",
        a.sole_options.as_deref().unwrap_or_default(),
    )?;
    check_tokens(name, "leading_options", &a.leading_options)?;
    check_tokens(name, "deny_options", &a.deny_options)?;
    check_tokens(name, "deny_tokens", &a.deny_tokens)?;
    check_tokens(name, "approve_tokens", &a.approve_tokens)?;
    check_tokens(name, "approve_tokens_ci", &a.approve_tokens_ci)?;
    if effective_allow_prefixes(rule).is_empty() {
        return Err(invalid(format!(
            "tools.{name}.args.allow_prefixes must be non-empty (or inherited from a preset)"
        )));
    }
    Ok(())
}

/// `[p]` plus its canonical form when that resolves and differs.
fn with_canonical(p: &Path) -> Vec<PathBuf> {
    let mut v = vec![p.to_path_buf()];
    if let Ok(c) = std::fs::canonicalize(p) {
        if c != p {
            v.push(c);
        }
    }
    v
}

fn validate_sockets(policy: &GlobalPolicy, ctx: &ValidationContext) -> PvResult<()> {
    let homes = with_canonical(&ctx.user_home);
    let pvhs = with_canonical(&ctx.pvault_home);
    let mut names = BTreeSet::new();
    for sock in &policy.agent_sockets {
        let n = &sock.name;
        if !crate::paths::is_valid_socket_name(n) {
            return Err(invalid(format!(
                "agent_sockets: name '{n}' must match ^[a-z0-9][a-z0-9_-]{{0,31}}$"
            )));
        }
        if !names.insert(n.as_str()) {
            return Err(invalid(format!("agent_sockets: duplicate name '{n}'")));
        }
        let ws = &sock.workspace;
        if !ws.is_absolute() || ws.as_os_str().as_encoded_bytes().contains(&0) {
            return Err(invalid(format!(
                "agent_sockets.{n}.workspace must be absolute"
            )));
        }
        match std::fs::canonicalize(ws) {
            Ok(c) if c == *ws => {}
            _ => {
                return Err(invalid(format!(
                    "agent_sockets.{n}.workspace must exist and be canonical"
                )));
            }
        }
        if ws.parent().is_none() {
            return Err(invalid(format!(
                "agent_sockets.{n}.workspace must not be /"
            )));
        }
        if homes.iter().any(|h| h.starts_with(ws)) {
            return Err(invalid(format!(
                "agent_sockets.{n}.workspace must not be $HOME or an ancestor of it"
            )));
        }
        if pvhs.iter().any(|p| p.starts_with(ws) || ws.starts_with(p)) {
            return Err(invalid(format!(
                "agent_sockets.{n}.workspace must not be inside or an ancestor of $PVAULT_HOME"
            )));
        }
        if !is_clean_abs_path(&sock.container_root) {
            return Err(invalid(format!(
                "agent_sockets.{n}.container_root must be absolute without '.' or '..'"
            )));
        }
        if sock.tools.is_empty() {
            return Err(invalid(format!(
                "agent_sockets.{n}.tools must be non-empty"
            )));
        }
        if let Some(t) = sock.tools.iter().find(|t| !policy.tools.contains_key(*t)) {
            return Err(invalid(format!(
                "agent_sockets.{n}.tools: unknown tool '{t}'"
            )));
        }
    }
    Ok(())
}

/// Decodes an approver's pinned `pubkey` and requires ML-DSA-87.
///
/// Errors are `policy_invalid` with the `approvers.<name>.pubkey…` messages
/// used by policy validation.
pub fn approver_public_key(entry: &ApproverEntry) -> PvResult<pentimento_core::SigningPublicKey> {
    let n = &entry.name;
    let vk = pentimento_core::decode_signing_public_key_armored(&entry.pubkey)
        .map_err(|e| invalid(format!("approvers.{n}.pubkey: {e}")))?;
    if vk.algorithm() != pentimento_core::SigningAlgorithm::MlDsa87 {
        return Err(invalid(format!("approvers.{n}.pubkey must be ML-DSA-87")));
    }
    Ok(vk)
}

fn validate_approvers(policy: &GlobalPolicy) -> PvResult<()> {
    if policy.approvers.len() > MAX_APPROVERS {
        return Err(invalid(format!(
            "approvers: at most {MAX_APPROVERS} entries"
        )));
    }
    let mut names = BTreeSet::new();
    let mut fingerprints: BTreeMap<[u8; pentimento_core::FINGERPRINT_LEN], &str> = BTreeMap::new();
    for entry in &policy.approvers {
        let n = &entry.name;
        if !crate::approver::wire::is_valid_approver_name(n) {
            return Err(invalid(format!(
                "approvers: name '{n}' must match ^[a-z0-9][a-z0-9_-]{{0,63}}$"
            )));
        }
        if !names.insert(n.as_str()) {
            return Err(invalid(format!("approvers: duplicate name '{n}'")));
        }
        let vk = approver_public_key(entry)?;
        if let Some(m) = fingerprints.insert(vk.fingerprint(), n.as_str()) {
            return Err(invalid(format!(
                "approvers.{n}.pubkey duplicates approvers.{m}"
            )));
        }
        let mut tools = BTreeSet::new();
        for t in &entry.tools {
            if !policy.tools.contains_key(t) {
                return Err(invalid(format!("approvers.{n}.tools: unknown tool '{t}'")));
            }
            if !tools.insert(t.as_str()) {
                return Err(invalid(format!(
                    "approvers.{n}.tools: duplicate tool '{t}'"
                )));
            }
        }
    }
    Ok(())
}

/// Every `exec` / `interpreter` (lexical and, if resolvable, canonical path)
/// must lie outside `$PVAULT_HOME`, every tool's `workspaces` glob, and every
/// agent socket workspace.
fn validate_exec_locations(policy: &GlobalPolicy, ctx: &ValidationContext) -> PvResult<()> {
    let pvhs = with_canonical(&ctx.pvault_home);
    let globs: Vec<&str> = policy
        .tools
        .values()
        .flat_map(|r| r.workspaces.iter().map(String::as_str))
        .collect();
    for (name, rule) in &policy.tools {
        let targets = std::iter::once(("exec", &rule.exec))
            .chain(rule.interpreter.iter().map(|i| ("interpreter", i)));
        for (what, path) in targets {
            for p in with_canonical(path) {
                let bad = pvhs.iter().any(|h| p.starts_with(h))
                    || globs.iter().any(|g| path_inside_glob(g, &p))
                    || policy
                        .agent_sockets
                        .iter()
                        .any(|s| p.starts_with(&s.workspace));
                if bad {
                    return Err(invalid(format!(
                        "tools.{name}.{what} must be outside $PVAULT_HOME, workspaces and agent socket workspaces"
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Parses and validates a project manifest found in `manifest_dir` against
/// the active verified global policy (spec "What a manifest may / may not
/// do"). `manifest_dir` must be the canonical directory holding the file.
pub fn parse_project_manifest(
    bytes: &[u8],
    manifest_dir: &Path,
    global: &GlobalPolicy,
) -> PvResult<ProjectManifest> {
    let m: ProjectManifest = parse_toml(bytes, MAX_MANIFEST_LEN, ".pvault.toml")?;
    check_header(m.schema, m.version, ".pvault.toml")?;
    if !m.workspace.is_absolute() || m.workspace != manifest_dir {
        return Err(invalid(
            ".pvault.toml: workspace must equal the canonical directory containing it",
        ));
    }
    for (name, mt) in &m.tools {
        let Some(g) = global.tools.get(name) else {
            return Err(invalid(format!(
                ".pvault.toml: tool '{name}' is not defined in the global policy"
            )));
        };
        for key in mt.env.keys() {
            check_bound_env_name(name, key, g.preset)?;
        }
        validate_manifest_args(name, &mt.args, g)?;
    }
    Ok(m)
}

/// `G` covers `P` iff `len(P) >= len(G)` and every `G[i]` equals `P[i]` or is
/// a `*` glob matching it.
fn prefix_covers(g: &[String], p: &[String]) -> bool {
    p.len() >= g.len()
        && g.iter()
            .zip(p)
            .all(|(gt, pt)| gt == pt || (gt.contains('*') && token_glob_match(gt, pt, false)))
}

fn validate_manifest_args(name: &str, a: &ManifestArgRules, g: &ToolRule) -> PvResult<()> {
    check_prefixes(name, "allow_prefixes", &a.allow_prefixes)?;
    check_prefixes(name, "deny_prefixes", &a.deny_prefixes)?;
    check_prefixes(name, "approve_prefixes", &a.approve_prefixes)?;
    check_tokens(
        name,
        "sole_options",
        a.sole_options.as_deref().unwrap_or_default(),
    )?;
    check_tokens(
        name,
        "leading_options",
        a.leading_options.as_deref().unwrap_or_default(),
    )?;
    check_tokens(name, "deny_options", &a.deny_options)?;
    check_tokens(name, "deny_tokens", &a.deny_tokens)?;
    check_tokens(name, "approve_tokens", &a.approve_tokens)?;
    check_tokens(name, "approve_tokens_ci", &a.approve_tokens_ci)?;

    let loosens = |what: &str| {
        invalid(format!(
            "tools.{name}.args.{what}: manifest may not loosen the global rule"
        ))
    };
    let global_allow = effective_allow_prefixes(g);
    if a.allow_prefixes
        .iter()
        .any(|p| !global_allow.iter().any(|gp| prefix_covers(gp, p)))
    {
        return Err(loosens("allow_prefixes"));
    }
    if let Some(sole) = &a.sole_options {
        let global_sole = effective_sole_options(g);
        if sole.iter().any(|o| !global_sole.contains(o)) {
            return Err(loosens("sole_options"));
        }
    }
    if let Some(leading) = &a.leading_options {
        let preset_leading = g
            .preset
            .map(|p| preset(p).leading_options)
            .unwrap_or_default();
        let ok = |o: &String| {
            if g.args.leading_options.is_empty() {
                preset_leading.contains(&o.as_str())
            } else {
                g.args.leading_options.contains(o)
            }
        };
        if !leading.iter().all(ok) {
            return Err(loosens("leading_options"));
        }
    }
    let global_max = g
        .args
        .max_extra_positionals
        .or_else(|| g.preset.and_then(|p| preset(p).max_extra_positionals));
    if let (Some(gm), Some(mm)) = (global_max, a.max_extra_positionals) {
        if mm > gm {
            return Err(loosens("max_extra_positionals"));
        }
    }
    Ok(())
}

/// Tool name grammar `^[a-z0-9][a-z0-9._-]{0,63}$`.
pub fn is_valid_tool_name(name: &str) -> bool {
    let b = name.as_bytes();
    match b.split_first() {
        Some((first, rest)) => {
            b.len() <= 64
                && (first.is_ascii_lowercase() || first.is_ascii_digit())
                && rest.iter().all(|c| {
                    c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
                })
        }
        None => false,
    }
}

/// The rule's explicit `allow_prefixes`, or its preset's default when the
/// explicit list is empty.
pub fn effective_allow_prefixes(rule: &ToolRule) -> Vec<Vec<String>> {
    if !rule.args.allow_prefixes.is_empty() {
        return rule.args.allow_prefixes.clone();
    }
    rule.preset
        .map(|p| {
            preset(p)
                .allow_prefixes
                .iter()
                .map(|e| e.iter().map(|s| (*s).to_owned()).collect())
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    struct Fx {
        _tmp: tempfile::TempDir,
        root: PathBuf,
        home: PathBuf,
        pvh: PathBuf,
        ws: PathBuf,
        ctx: ValidationContext,
    }

    fn fx() -> Fx {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let home = root.join("home");
        let pvh = home.join(".pvault");
        let ws = home.join("src").join("shop");
        fs::create_dir_all(&pvh).unwrap();
        fs::create_dir_all(&ws).unwrap();
        let ctx = ValidationContext {
            user_home: home.clone(),
            pvault_home: pvh.clone(),
        };
        Fx {
            _tmp: tmp,
            root,
            home,
            pvh,
            ws,
            ctx,
        }
    }

    fn tool(name: &str, exec: &str, extra: &str) -> String {
        format!(
            "[tools.{name}]\nexec = \"{exec}\"\nsha256 = \"{SHA}\"\n{extra}\n\
             [tools.{name}.args]\nallow_prefixes = [[\"x\"]]\n"
        )
    }

    fn policy(body: &str) -> String {
        format!("schema = 1\nversion = 1\n{body}")
    }

    fn parse(f: &Fx, body: &str) -> PvResult<GlobalPolicy> {
        parse_global_policy(policy(body).as_bytes(), &f.ctx)
    }

    fn code(r: PvResult<impl std::fmt::Debug>) -> ErrorCode {
        r.unwrap_err().code
    }

    fn socket(name: &str, ws: &Path, tools: &str) -> String {
        format!(
            "[[agent_sockets]]\nname = \"{name}\"\nworkspace = \"{}\"\n\
             container_root = \"/workspace\"\ntools = {tools}\n",
            ws.display()
        )
    }

    #[test]
    fn accepts_minimal_and_spec_example() {
        let f = fx();
        let p = parse(&f, &tool("gh", "/usr/bin/gh", "preset = \"gh\"")).unwrap();
        assert_eq!(p.schema, 1);
        assert_eq!(p.version, 1);
        assert_eq!(p.settings, Settings::default());
        let gh = &p.tools["gh"];
        assert_eq!(gh.mode, ExecMode::BrokeredExec);
        assert_eq!(gh.home, HomeMode::Isolated);
        assert!(gh.stdin);
        assert!(gh.args.deny_shell_meta);
        assert!(!gh.approve_all);
        assert!(!gh.allow_git_workspace);

        let full = format!(
            "[settings]\napproval_timeout_secs = 60\nnotify = \"osascript\"\n\
             [tools.gh]\nmode = \"brokered_exec\"\nexec = \"/usr/bin/gh\"\nsha256 = \"{SHA}\"\n\
             preset = \"gh\"\nhome = \"inherit\"\nstdin = false\n\
             workspaces = [\"{home}/src/**\"]\npass_env = [\"NO_PROXY_HINT\"]\n\
             approve_all = true\nallow_git_workspace = true\n\
             [tools.gh.env]\nGH_TOKEN = \"secret:github-token\"\nGH_REPO = \"literal:owner/shop\"\n\
             GH_PROMPT_DISABLED = \"1\"\nNOTE = \"literal:secret:not-a-ref\"\n\
             [tools.gh.args]\nallow_prefixes = [[\"pr\"], [\"repo\", \"view\"]]\n\
             sole_options = [\"--help\"]\nleading_options = []\ndeny_prefixes = [[\"auth\"]]\n\
             deny_options = [\"--hostname\"]\ndeny_tokens = []\napprove_prefixes = [[\"pr\", \"merge\"]]\n\
             approve_tokens = [\"--force\"]\napprove_tokens_ci = []\npath_exempt_prefixes = [[\"api\"]]\n\
             max_extra_positionals = 3\ndeny_shell_meta = false\n{}",
            socket("shop", &f.ws, "[\"gh\"]"),
            home = f.home.display()
        );
        let p = parse(&f, &full).unwrap();
        assert_eq!(p.settings.notify, NotifyMode::Osascript);
        let gh = &p.tools["gh"];
        assert_eq!(gh.home, HomeMode::Inherit);
        assert!(!gh.stdin);
        assert!(!gh.args.deny_shell_meta);
        assert_eq!(gh.args.max_extra_positionals, Some(3));
        assert_eq!(
            gh.env["GH_TOKEN"],
            EnvValue::Secret("github-token".to_owned())
        );
        assert_eq!(
            gh.env["NOTE"],
            EnvValue::Literal("secret:not-a-ref".to_owned())
        );
        assert_eq!(p.agent_sockets.len(), 1);
        assert_eq!(p.agent_sockets[0].workspace, f.ws);
    }

    #[test]
    fn rejects_bad_top_level() {
        let f = fx();
        let t = tool("gh", "/usr/bin/gh", "");
        let bad = |s: &str| parse_global_policy(s.as_bytes(), &f.ctx);
        assert_eq!(
            code(bad(&format!("schema = 2\nversion = 1\n{t}"))),
            ErrorCode::PolicyInvalid
        );
        assert_eq!(
            code(bad(&format!("schema = 1\nversion = 0\n{t}"))),
            ErrorCode::PolicyInvalid
        );
        assert_eq!(
            code(bad(&format!("version = 1\n{t}"))),
            ErrorCode::PolicyInvalid
        );
        assert_eq!(
            code(bad(&format!("schema = 1\nversion = 1\nbogus = 1\n{t}"))),
            ErrorCode::PolicyInvalid
        );
        assert_eq!(code(bad("not toml [[[")), ErrorCode::PolicyInvalid);
        assert_eq!(
            code(parse_global_policy(
                b"schema = 1\nversion = 1\n\xff",
                &f.ctx
            )),
            ErrorCode::PolicyInvalid
        );
        let mut big = policy(&t);
        big.push('#');
        big.push_str(&"x".repeat(MAX_GLOBAL_POLICY_LEN));
        assert_eq!(code(bad(&big)), ErrorCode::PolicyInvalid);
        // Unknown tool key.
        assert_eq!(
            code(parse(&f, &tool("gh", "/usr/bin/gh", "bogus = 1"))),
            ErrorCode::PolicyInvalid
        );
        // Bad tool name.
        assert_eq!(
            code(parse(&f, &tool("\"Gh\"", "/usr/bin/gh", ""))),
            ErrorCode::PolicyInvalid
        );
        // Unknown preset.
        assert_eq!(
            code(parse(&f, &tool("gh", "/usr/bin/gh", "preset = \"nope\""))),
            ErrorCode::PolicyInvalid
        );
    }

    #[test]
    fn tool_name_grammar() {
        for ok in ["gh", "a", "0", "wrangler", "my.tool_x-1", &"a".repeat(64)] {
            assert!(is_valid_tool_name(ok), "{ok}");
        }
        for bad in [
            "",
            "Gh",
            ".x",
            "-x",
            "_x",
            "a b",
            "a/b",
            "é",
            &"a".repeat(65),
        ] {
            assert!(!is_valid_tool_name(bad), "{bad}");
        }
    }

    #[test]
    fn rejects_reverse_proxy_reserved_for_v2() {
        let f = fx();
        let r = parse(&f, &tool("gh", "/usr/bin/gh", "mode = \"reverse_proxy\""));
        assert_eq!(code(r), ErrorCode::ReservedForV2);
        assert_eq!(
            code(parse(&f, &tool("gh", "/usr/bin/gh", "mode = \"bogus\""))),
            ErrorCode::PolicyInvalid
        );
    }

    #[test]
    fn rejects_forbidden_executables() {
        let f = fx();
        // Tool name.
        assert_eq!(
            code(parse(&f, &tool("git", "/usr/local/bin/mygit", ""))),
            ErrorCode::ForbiddenExecutable
        );
        assert_eq!(
            code(parse(&f, &tool("python3", "/usr/local/bin/x", ""))),
            ErrorCode::ForbiddenExecutable
        );
        // Exec basename.
        assert_eq!(
            code(parse(&f, &tool("mytool", "/usr/bin/busybox", ""))),
            ErrorCode::ForbiddenExecutable
        );
        assert_eq!(
            code(parse(&f, &tool("mytool", "/usr/bin/perl5.38", ""))),
            ErrorCode::ForbiddenExecutable
        );
        // Canonical target basename (symlink to a forbidden binary).
        let bin = f.root.join("bin");
        fs::create_dir_all(&bin).unwrap();
        fs::write(bin.join("busybox"), b"x").unwrap();
        std::os::unix::fs::symlink(bin.join("busybox"), bin.join("mytool")).unwrap();
        let exec = bin.join("mytool");
        assert_eq!(
            code(parse(&f, &tool("mytool", &exec.display().to_string(), ""))),
            ErrorCode::ForbiddenExecutable
        );
    }

    #[test]
    fn validate_tool_lexical_skips_canonical_exec_check() {
        let f = fx();
        let dir = f.root.join("lexbin");
        fs::create_dir_all(&dir).unwrap();
        let exec = dir.join("mytool");
        std::os::unix::fs::symlink("/bin/sh", &exec).unwrap();
        let rule = ToolRule {
            mode: ExecMode::BrokeredExec,
            exec: exec.clone(),
            sha256: SHA.to_owned(),
            interpreter: None,
            interpreter_sha256: None,
            preset: None,
            home: HomeMode::Isolated,
            stdin: true,
            workspaces: Vec::new(),
            pass_env: Vec::new(),
            approve_all: false,
            allow_git_workspace: false,
            env: BTreeMap::new(),
            args: ArgRules {
                allow_prefixes: vec![vec!["x".to_owned()]],
                ..ArgRules::default()
            },
        };
        validate_tool_lexical("mytool", &rule).unwrap();
        let err = parse(&f, &tool("mytool", &exec.display().to_string(), "")).unwrap_err();
        assert_eq!(err.code, ErrorCode::ForbiddenExecutable);
        assert!(
            err.message.contains("exec canonical basename"),
            "{}",
            err.message
        );
    }

    #[test]
    fn rejects_empty_allow_prefixes_without_preset() {
        let f = fx();
        let no_args = format!("[tools.t]\nexec = \"/usr/bin/t\"\nsha256 = \"{SHA}\"\n");
        assert_eq!(code(parse(&f, &no_args)), ErrorCode::PolicyInvalid);
        let empty = format!("{no_args}[tools.t.args]\nallow_prefixes = []\n");
        assert_eq!(code(parse(&f, &empty)), ErrorCode::PolicyInvalid);
        let empty_prefix = format!("{no_args}[tools.t.args]\nallow_prefixes = [[]]\n");
        assert_eq!(code(parse(&f, &empty_prefix)), ErrorCode::PolicyInvalid);
        let empty_token = format!("{no_args}[tools.t.args]\nallow_prefixes = [[\"\"]]\n");
        assert_eq!(code(parse(&f, &empty_token)), ErrorCode::PolicyInvalid);
        let nul_token = format!("{no_args}[tools.t.args]\nallow_prefixes = [[\"a\\u0000\"]]\n");
        assert_eq!(code(parse(&f, &nul_token)), ErrorCode::PolicyInvalid);
        let bad_deny =
            format!("{no_args}[tools.t.args]\nallow_prefixes = [[\"a\"]]\ndeny_prefixes = [[]]\n");
        assert_eq!(code(parse(&f, &bad_deny)), ErrorCode::PolicyInvalid);
        let bad_tok =
            format!("{no_args}[tools.t.args]\nallow_prefixes = [[\"a\"]]\ndeny_tokens = [\"\"]\n");
        assert_eq!(code(parse(&f, &bad_tok)), ErrorCode::PolicyInvalid);
        // With a preset, the default allow list applies.
        let with_preset =
            format!("[tools.t]\nexec = \"/usr/bin/t\"\nsha256 = \"{SHA}\"\npreset = \"stripe\"\n");
        parse(&f, &with_preset).unwrap();
    }

    #[test]
    fn inherits_preset_allow_prefixes() {
        let f = fx();
        let body =
            format!("[tools.gh]\nexec = \"/usr/bin/gh\"\nsha256 = \"{SHA}\"\npreset = \"gh\"\n");
        let p = parse(&f, &body).unwrap();
        let expected: Vec<Vec<String>> = preset(PresetName::Gh)
            .allow_prefixes
            .iter()
            .map(|e| e.iter().map(|s| (*s).to_owned()).collect())
            .collect();
        assert!(!expected.is_empty());
        assert_eq!(effective_allow_prefixes(&p.tools["gh"]), expected);
        // Explicit list wins.
        let p = parse(&f, &tool("gh", "/usr/bin/gh", "preset = \"gh\"")).unwrap();
        assert_eq!(
            effective_allow_prefixes(&p.tools["gh"]),
            vec![vec!["x".to_owned()]]
        );
    }

    #[test]
    fn rejects_bad_socket_workspaces() {
        let f = fx();
        let t = tool("gh", "/usr/bin/gh", "");
        let with_ws = |ctx: &ValidationContext, ws: &Path| {
            parse_global_policy(
                policy(&format!("{t}{}", socket("shop", ws, "[\"gh\"]"))).as_bytes(),
                ctx,
            )
        };
        with_ws(&f.ctx, &f.ws).unwrap();
        let inside_pvh = f.pvh.join("sub");
        fs::create_dir_all(&inside_pvh).unwrap();
        for ws in [
            PathBuf::from("/"),
            f.home.clone(),
            f.root.clone(),
            f.pvh.clone(),
            inside_pvh,
            f.root.join("missing"),
            PathBuf::from("relative/dir"),
            f.ws.join("..").join("shop"),
        ] {
            assert_eq!(
                code(with_ws(&f.ctx, &ws)),
                ErrorCode::PolicyInvalid,
                "{ws:?}"
            );
        }
        // Ancestor of $PVAULT_HOME that is not an ancestor of $HOME.
        let pv_parent = f.root.join("pv");
        fs::create_dir_all(pv_parent.join(".pvault")).unwrap();
        let ctx2 = ValidationContext {
            user_home: f.home.clone(),
            pvault_home: pv_parent.join(".pvault"),
        };
        assert_eq!(code(with_ws(&ctx2, &pv_parent)), ErrorCode::PolicyInvalid);
        // Non-canonical (symlinked) workspace.
        let link = f.root.join("link");
        std::os::unix::fs::symlink(&f.ws, &link).unwrap();
        assert_eq!(code(with_ws(&f.ctx, &link)), ErrorCode::PolicyInvalid);
        // container_root must be absolute without `..`.
        for cr in ["workspace", "/a/../b", ""] {
            let s = format!(
                "{t}[[agent_sockets]]\nname = \"shop\"\nworkspace = \"{}\"\n\
                 container_root = \"{cr}\"\ntools = [\"gh\"]\n",
                f.ws.display()
            );
            assert_eq!(code(parse(&f, &s)), ErrorCode::PolicyInvalid, "{cr}");
        }
    }

    #[test]
    fn rejects_invalid_socket_name() {
        let f = fx();
        let t = tool("gh", "/usr/bin/gh", "");
        for name in ["Shop", "-x", "_x", "has space", "", "a.b", &"a".repeat(33)] {
            let s = format!("{t}{}", socket(name, &f.ws, "[\"gh\"]"));
            assert_eq!(code(parse(&f, &s)), ErrorCode::PolicyInvalid, "{name}");
        }
        let ok = format!("{t}{}", socket(&"a".repeat(32), &f.ws, "[\"gh\"]"));
        parse(&f, &ok).unwrap();
        // Duplicate names.
        let ws2 = f.home.join("src").join("other");
        fs::create_dir_all(&ws2).unwrap();
        let dup = format!(
            "{t}{}{}",
            socket("shop", &f.ws, "[\"gh\"]"),
            socket("shop", &ws2, "[\"gh\"]")
        );
        assert_eq!(code(parse(&f, &dup)), ErrorCode::PolicyInvalid);
        // Unknown and empty tool lists.
        let unknown = format!("{t}{}", socket("shop", &f.ws, "[\"nope\"]"));
        assert_eq!(code(parse(&f, &unknown)), ErrorCode::PolicyInvalid);
        let empty = format!("{t}{}", socket("shop", &f.ws, "[]"));
        assert_eq!(code(parse(&f, &empty)), ErrorCode::PolicyInvalid);
        // Unknown socket key.
        let extra = format!("{t}{}bogus = 1\n", socket("shop", &f.ws, "[\"gh\"]"));
        assert_eq!(code(parse(&f, &extra)), ErrorCode::PolicyInvalid);
    }

    #[test]
    fn rejects_exec_inside_workspace_or_pvault_home() {
        let f = fx();
        let pv_exec = f.pvh.join("bin").join("gh");
        assert_eq!(
            code(parse(&f, &tool("gh", &pv_exec.display().to_string(), ""))),
            ErrorCode::PolicyInvalid
        );
        // Inside the tool's own workspaces glob.
        let ws_glob = format!("workspaces = [\"{}/src/**\"]", f.home.display());
        let nm = f.ws.join("node_modules/.bin/wrangler");
        assert_eq!(
            code(parse(
                &f,
                &tool("wrangler", &nm.display().to_string(), &ws_glob)
            )),
            ErrorCode::PolicyInvalid
        );
        // Inside another tool's workspaces glob.
        let two = format!(
            "{}{}",
            tool("gh", "/usr/bin/gh", &ws_glob),
            tool("wrangler", &nm.display().to_string(), "")
        );
        assert_eq!(code(parse(&f, &two)), ErrorCode::PolicyInvalid);
        // Inside an agent socket workspace.
        let sock = format!(
            "{}{}",
            tool("wrangler", &nm.display().to_string(), ""),
            socket("shop", &f.ws, "[\"wrangler\"]")
        );
        assert_eq!(code(parse(&f, &sock)), ErrorCode::PolicyInvalid);
        // Outside all of them is fine.
        parse(&f, &tool("gh", "/usr/bin/gh", &ws_glob)).unwrap();
        // Lexical exec checks and sha256 format.
        for exec in ["gh", "/usr/bin/../bin/gh", "/usr/./bin/gh", "/", ""] {
            assert_eq!(
                code(parse(&f, &tool("gh", exec, ""))),
                ErrorCode::PolicyInvalid,
                "{exec}"
            );
        }
        for sha in ["", "abc", &"A".repeat(64), &"g".repeat(64), &"a".repeat(65)] {
            let s = format!(
                "[tools.gh]\nexec = \"/usr/bin/gh\"\nsha256 = \"{sha}\"\n\
                 [tools.gh.args]\nallow_prefixes = [[\"x\"]]\n"
            );
            assert_eq!(code(parse(&f, &s)), ErrorCode::PolicyInvalid, "{sha}");
        }
        // Workspace globs must be absolute.
        assert_eq!(
            code(parse(
                &f,
                &tool("gh", "/usr/bin/gh", "workspaces = [\"src/**\"]")
            )),
            ErrorCode::PolicyInvalid
        );
    }

    #[test]
    fn interpreter_rules() {
        let f = fx();
        let w = |extra: &str| parse(&f, &tool("wrangler", "/opt/wrangler/wrangler.js", extra));
        // Requires both halves.
        assert_eq!(
            code(w("interpreter = \"/opt/node/bin/node\"")),
            ErrorCode::PolicyInvalid
        );
        assert_eq!(
            code(w(&format!("interpreter_sha256 = \"{SHA}\""))),
            ErrorCode::PolicyInvalid
        );
        // `node` is allowed as an interpreter...
        let p = w(&format!(
            "interpreter = \"/opt/node/bin/node\"\ninterpreter_sha256 = \"{SHA}\""
        ))
        .unwrap();
        assert_eq!(
            p.tools["wrangler"].interpreter.as_deref(),
            Some(Path::new("/opt/node/bin/node"))
        );
        // ...but never as the exec.
        assert_eq!(
            code(parse(&f, &tool("wrangler", "/opt/node/bin/node", ""))),
            ErrorCode::ForbiddenExecutable
        );
        // Bad interpreter sha / path.
        assert_eq!(
            code(w(
                "interpreter = \"/opt/node/bin/node\"\ninterpreter_sha256 = \"xyz\""
            )),
            ErrorCode::PolicyInvalid
        );
        assert_eq!(
            code(w(&format!(
                "interpreter = \"node\"\ninterpreter_sha256 = \"{SHA}\""
            ))),
            ErrorCode::PolicyInvalid
        );
        // Inside workspaces / $PVAULT_HOME rejected.
        let inside_ws = f.ws.join("node_modules/.bin/node");
        assert_eq!(
            code(w(&format!(
                "interpreter = \"{}\"\ninterpreter_sha256 = \"{SHA}\"\nworkspaces = [\"{}/**\"]",
                inside_ws.display(),
                f.ws.display()
            ))),
            ErrorCode::PolicyInvalid
        );
        let sock = format!(
            "{}{}",
            tool(
                "wrangler",
                "/opt/wrangler/wrangler.js",
                &format!(
                    "interpreter = \"{}\"\ninterpreter_sha256 = \"{SHA}\"",
                    inside_ws.display()
                )
            ),
            socket("shop", &f.ws, "[\"wrangler\"]")
        );
        assert_eq!(code(parse(&f, &sock)), ErrorCode::PolicyInvalid);
        assert_eq!(
            code(w(&format!(
                "interpreter = \"{}/node\"\ninterpreter_sha256 = \"{SHA}\"",
                f.pvh.display()
            ))),
            ErrorCode::PolicyInvalid
        );
    }

    fn preset_tool(name: &str, preset: &str, extra: &str) -> String {
        format!(
            "[tools.{name}]\nexec = \"/usr/bin/{name}\"\nsha256 = \"{SHA}\"\n\
             preset = \"{preset}\"\n{extra}\n"
        )
    }

    #[test]
    fn env_allowlist_accepts_preset_names() {
        let f = fx();
        let body = [
            preset_tool(
                "gh",
                "gh",
                "[tools.gh.env]\nGH_TOKEN = \"secret:github-token\"\nGH_REPO = \"literal:o/r\"",
            ),
            preset_tool(
                "stripe",
                "stripe",
                "[tools.stripe.env]\nSTRIPE_API_KEY = \"secret:stripe\"",
            ),
            preset_tool(
                "psql",
                "psql",
                "[tools.psql.env]\nPGPASSWORD = \"secret:pg\"\nPGHOST = \"literal:db\"",
            ),
            preset_tool(
                "wrangler",
                "wrangler",
                "[tools.wrangler.env]\nCLOUDFLARE_API_TOKEN = \"secret:cf\"",
            ),
        ]
        .concat();
        let p = parse(&f, &body).unwrap();
        assert_eq!(
            p.tools["gh"].env["GH_TOKEN"],
            EnvValue::Secret("github-token".into())
        );
        assert_eq!(
            p.tools["gh"].env["GH_REPO"],
            EnvValue::Literal("o/r".into())
        );
        assert_eq!(
            p.tools["stripe"].env["STRIPE_API_KEY"],
            EnvValue::Secret("stripe".into())
        );
        assert_eq!(
            p.tools["psql"].env["PGPASSWORD"],
            EnvValue::Secret("pg".into())
        );
        assert_eq!(
            p.tools["wrangler"].env["CLOUDFLARE_API_TOKEN"],
            EnvValue::Secret("cf".into())
        );
        // A manifest may bind an allowlisted name too.
        let m = format!(
            "schema = 1\nversion = 1\nworkspace = \"{}\"\n\
             [tools.wrangler]\nenv = {{ CLOUDFLARE_API_TOKEN = \"secret:cf-shop\", CLOUDFLARE_ACCOUNT_ID = \"literal:0123\" }}\n",
            f.ws.display()
        );
        let pm = parse_project_manifest(m.as_bytes(), &f.ws, &p).unwrap();
        assert_eq!(
            pm.tools["wrangler"].env["CLOUDFLARE_API_TOKEN"],
            EnvValue::Secret("cf-shop".into())
        );
    }

    #[test]
    fn env_allowlist_rejects_in_env_pass_env_and_manifest() {
        let f = fx();
        let names = [
            "GH_HOST",
            "GH_CONFIG_DIR",
            "PGSSLMODE",
            "PGPASSFILE",
            "CLOUDFLARE_API_BASE_URL",
            "AWS_PROFILE",
            "LD_PRELOAD",
            "HTTPS_PROXY",
            "NODE_TLS_REJECT_UNAUTHORIZED",
            "GIT_SSH_COMMAND",
        ];
        let presets = ["gh", "psql", "wrangler", "aws", "stripe"];
        let base: String = presets.iter().map(|p| preset_tool(p, p, "")).collect();
        let global = parse(&f, &base).unwrap();
        for name in names {
            for p in presets {
                let env = preset_tool(p, p, &format!("[tools.{p}.env]\n{name} = \"literal:x\""));
                let others: String = presets
                    .iter()
                    .filter(|o| **o != p)
                    .map(|o| preset_tool(o, o, ""))
                    .collect();
                assert_eq!(
                    code(parse(&f, &format!("{others}{env}"))),
                    ErrorCode::ForbiddenEnv,
                    "env {name} on {p}"
                );
                let pass = preset_tool(p, p, &format!("pass_env = [\"{name}\"]"));
                assert_eq!(
                    code(parse(&f, &format!("{others}{pass}"))),
                    ErrorCode::ForbiddenEnv,
                    "pass_env {name} on {p}"
                );
                let m = format!(
                    "schema = 1\nversion = 1\nworkspace = \"{}\"\n[tools.{p}.env]\n{name} = \"literal:x\"\n",
                    f.ws.display()
                );
                assert_eq!(
                    code(parse_project_manifest(m.as_bytes(), &f.ws, &global)),
                    ErrorCode::ForbiddenEnv,
                    "manifest {name} on {p}"
                );
            }
        }
        // Allowlisted names are never allowed in pass_env.
        assert_eq!(
            code(parse(
                &f,
                &preset_tool("gh", "gh", "pass_env = [\"GH_TOKEN\"]")
            )),
            ErrorCode::ForbiddenEnv
        );
        // Allowlists are per preset, and absent without a preset.
        assert_eq!(
            code(parse(
                &f,
                &preset_tool(
                    "wrangler",
                    "wrangler",
                    "[tools.wrangler.env]\nGH_TOKEN = \"secret:t\""
                )
            )),
            ErrorCode::ForbiddenEnv
        );
        assert_eq!(
            code(parse(
                &f,
                &tool(
                    "mytool",
                    "/usr/bin/mytool",
                    "[tools.mytool.env]\nGH_TOKEN = \"secret:t\""
                )
            )),
            ErrorCode::ForbiddenEnv
        );
        // Case-insensitive collision.
        assert_eq!(
            code(parse(
                &f,
                &tool("mytool", "/usr/bin/mytool", "pass_env = [\"ld_preload\"]")
            )),
            ErrorCode::ForbiddenEnv
        );
        // Malformed names are policy_invalid.
        for bad in ["\"1X\"", "\"A=B\"", "\"\"", "\"A B\""] {
            assert_eq!(
                code(parse(
                    &f,
                    &tool("mytool", "/usr/bin/mytool", &format!("pass_env = [{bad}]"))
                )),
                ErrorCode::PolicyInvalid,
                "{bad}"
            );
            assert_eq!(
                code(parse(
                    &f,
                    &tool(
                        "mytool",
                        "/usr/bin/mytool",
                        &format!("[tools.mytool.env]\n{bad} = \"x\"")
                    )
                )),
                ErrorCode::PolicyInvalid,
                "{bad}"
            );
        }
    }

    fn manifest(f: &Fx, body: &str) -> String {
        format!(
            "schema = 1\nversion = 1\nworkspace = \"{}\"\n{body}",
            f.ws.display()
        )
    }

    #[test]
    fn manifest_rejects_defining_tools_or_forbidden_keys() {
        let f = fx();
        let global = parse(&f, &preset_tool("gh", "gh", "")).unwrap();
        let pm = |b: &str| parse_project_manifest(manifest(&f, b).as_bytes(), &f.ws, &global);
        let ok = pm("[tools.gh]\napprove_all = true\n[tools.gh.args]\ndeny_prefixes = [[\"pr\", \"close\"]]\n\
                     deny_options = [\"--web\"]\ndeny_tokens = [\"x*\"]\napprove_prefixes = [[\"issue\"]]\n\
                     approve_tokens = [\"--yes\"]\napprove_tokens_ci = [\"*delete*\"]\n")
        .unwrap();
        assert!(ok.tools["gh"].approve_all);
        assert_eq!(ok.version, 1);
        pm("").unwrap();
        assert_eq!(
            code(pm("[tools.newtool]\napprove_all = true\n")),
            ErrorCode::PolicyInvalid
        );
        for key in [
            "exec = \"/usr/bin/gh\"",
            &format!("sha256 = \"{SHA}\""),
            "interpreter = \"/opt/node/bin/node\"",
            &format!("interpreter_sha256 = \"{SHA}\""),
            "preset = \"gh\"",
            "home = \"inherit\"",
            "stdin = true",
            "pass_env = []",
            "workspaces = []",
            "mode = \"brokered_exec\"",
            "allow_git_workspace = true",
        ] {
            assert_eq!(
                code(pm(&format!("[tools.gh]\n{key}\n"))),
                ErrorCode::PolicyInvalid,
                "{key}"
            );
        }
        for key in [
            "path_exempt_prefixes = [[\"api\"]]",
            "deny_shell_meta = false",
            "bogus = 1",
        ] {
            assert_eq!(
                code(pm(&format!("[tools.gh.args]\n{key}\n"))),
                ErrorCode::PolicyInvalid,
                "{key}"
            );
        }
        assert_eq!(
            code(pm("[settings]\nnotify = \"off\"\n")),
            ErrorCode::PolicyInvalid
        );
        let sock = format!(
            "[[agent_sockets]]\nname = \"x\"\nworkspace = \"{}\"\ncontainer_root = \"/w\"\ntools = [\"gh\"]\n",
            f.ws.display()
        );
        assert_eq!(code(pm(&sock)), ErrorCode::PolicyInvalid);
        // Malformed token lists.
        assert_eq!(
            code(pm("[tools.gh.args]\ndeny_prefixes = [[]]\n")),
            ErrorCode::PolicyInvalid
        );
        // Bad env values.
        assert_eq!(
            code(pm("[tools.gh.env]\nGH_TOKEN = \"secret:Bad Name\"\n")),
            ErrorCode::PolicyInvalid
        );
    }

    #[test]
    fn manifest_rejects_loosening() {
        let f = fx();
        let g = format!(
            "{}[tools.gh.args]\nallow_prefixes = [[\"pr\"], [\"repo\", \"view\"], [\"api\"], [\"ec2\", \"describe-*\"]]\n\
             sole_options = [\"--help\"]\nmax_extra_positionals = 2\n{}",
            "[tools.gh]\nexec = \"/usr/bin/gh\"\nsha256 = \"".to_owned() + SHA + "\"\n",
            preset_tool("psql", "psql", ""),
        );
        let global = parse(&f, &g).unwrap();
        let pm = |b: &str| parse_project_manifest(manifest(&f, b).as_bytes(), &f.ws, &global);
        let args = |s: &str| pm(&format!("[tools.gh.args]\n{s}\n"));
        // Narrowing is fine.
        args("allow_prefixes = [[\"pr\", \"list\"], [\"repo\", \"view\", \"x\"], [\"api\"]]")
            .unwrap();
        args("allow_prefixes = [[\"ec2\", \"describe-instances\"]]").unwrap();
        args("allow_prefixes = []").unwrap();
        args("sole_options = [\"--help\"]").unwrap();
        args("sole_options = []").unwrap();
        args("max_extra_positionals = 2").unwrap();
        args("max_extra_positionals = 0").unwrap();
        // Broader allow.
        for bad in [
            "[[\"issue\"]]",
            "[[\"repo\"]]",
            "[[\"ec2\", \"terminate\"]]",
            "[[\"pr\"], [\"auth\"]]",
            "[[\"*\"]]",
        ] {
            assert_eq!(
                code(args(&format!("allow_prefixes = {bad}"))),
                ErrorCode::PolicyInvalid,
                "{bad}"
            );
        }
        // Superset sole_options.
        assert_eq!(
            code(args("sole_options = [\"--help\", \"--version\"]")),
            ErrorCode::PolicyInvalid
        );
        // Larger max_extra_positionals.
        assert_eq!(
            code(args("max_extra_positionals = 3")),
            ErrorCode::PolicyInvalid
        );
        // Global without sole_options inherits DEFAULT_SOLE_OPTIONS (["--help", "--version"]):
        // narrowing to ["--help"] is allowed, loosening to ["-V"] is rejected.
        let psql = |s: &str| pm(&format!("[tools.psql.args]\n{s}\n"));
        psql("sole_options = [\"--help\"]").unwrap();
        assert_eq!(
            code(psql("sole_options = [\"--help\", \"-V\"]")),
            ErrorCode::PolicyInvalid
        );
        // Preset-derived leading_options / max_extra_positionals / allow_prefixes.
        psql("leading_options = [\"-c\"]").unwrap();
        assert_eq!(
            code(psql("leading_options = [\"-f\"]")),
            ErrorCode::PolicyInvalid
        );
        psql("max_extra_positionals = 0").unwrap();
        assert_eq!(
            code(psql("max_extra_positionals = 1")),
            ErrorCode::PolicyInvalid
        );
        psql("allow_prefixes = [[\"-c\"]]").unwrap();
        assert_eq!(
            code(psql("allow_prefixes = [[\"-f\"]]")),
            ErrorCode::PolicyInvalid
        );
        // Explicit global leading_options.
        assert_eq!(
            code(args("leading_options = [\"-x\"]")),
            ErrorCode::PolicyInvalid
        );
    }

    #[test]
    fn manifest_workspace_must_equal_dir() {
        let f = fx();
        let global = parse(&f, &preset_tool("gh", "gh", "")).unwrap();
        let ok = manifest(&f, "");
        let pm = parse_project_manifest(ok.as_bytes(), &f.ws, &global).unwrap();
        assert_eq!(pm.workspace, f.ws);
        let other = f.home.join("src");
        assert_eq!(
            code(parse_project_manifest(ok.as_bytes(), &other, &global)),
            ErrorCode::PolicyInvalid
        );
        let rel = "schema = 1\nversion = 1\nworkspace = \"src/shop\"\n";
        assert_eq!(
            code(parse_project_manifest(
                rel.as_bytes(),
                Path::new("src/shop"),
                &global
            )),
            ErrorCode::PolicyInvalid
        );
        let bad_schema = format!(
            "schema = 2\nversion = 1\nworkspace = \"{}\"\n",
            f.ws.display()
        );
        assert_eq!(
            code(parse_project_manifest(
                bad_schema.as_bytes(),
                &f.ws,
                &global
            )),
            ErrorCode::PolicyInvalid
        );
        let bad_version = format!(
            "schema = 1\nversion = 0\nworkspace = \"{}\"\n",
            f.ws.display()
        );
        assert_eq!(
            code(parse_project_manifest(
                bad_version.as_bytes(),
                &f.ws,
                &global
            )),
            ErrorCode::PolicyInvalid
        );
        let mut big = ok.clone();
        big.push('#');
        big.push_str(&"x".repeat(MAX_MANIFEST_LEN));
        assert_eq!(
            code(parse_project_manifest(big.as_bytes(), &f.ws, &global)),
            ErrorCode::PolicyInvalid
        );
    }

    #[test]
    fn env_value_parsing() {
        let ev = |s: &str| EnvValue::try_from(s.to_owned());
        assert_eq!(
            ev("secret:github-token").unwrap(),
            EnvValue::Secret("github-token".into())
        );
        assert_eq!(
            ev("literal:secret:not-a-ref").unwrap(),
            EnvValue::Literal("secret:not-a-ref".into())
        );
        assert_eq!(
            ev("literal:owner/shop").unwrap(),
            EnvValue::Literal("owner/shop".into())
        );
        assert_eq!(ev("literal:").unwrap(), EnvValue::Literal(String::new()));
        assert_eq!(ev("1").unwrap(), EnvValue::Literal("1".into()));
        assert_eq!(ev("").unwrap(), EnvValue::Literal(String::new()));
        assert_eq!(
            ev("Secret:x").unwrap(),
            EnvValue::Literal("Secret:x".into())
        );
        for bad in ["secret:", "secret:Bad", "secret:a b", "a\0b", "literal:a\0"] {
            assert_eq!(
                ev(bad).unwrap_err().code,
                ErrorCode::PolicyInvalid,
                "{bad:?}"
            );
        }
        // Through the TOML parser.
        let f = fx();
        let p = parse(
            &f,
            &tool(
                "mytool",
                "/usr/bin/mytool",
                "[tools.mytool.env]\nNOTE = \"literal:secret:not-a-ref\"\nTOKEN_X = \"secret:tok\"\nPLAIN = \"v\"",
            ),
        )
        .unwrap();
        let env = &p.tools["mytool"].env;
        assert_eq!(env["NOTE"], EnvValue::Literal("secret:not-a-ref".into()));
        assert_eq!(env["TOKEN_X"], EnvValue::Secret("tok".into()));
        assert_eq!(env["PLAIN"], EnvValue::Literal("v".into()));
        assert_eq!(
            code(parse(
                &f,
                &tool(
                    "mytool",
                    "/usr/bin/mytool",
                    "[tools.mytool.env]\nX = \"secret:BAD\""
                )
            )),
            ErrorCode::PolicyInvalid
        );
        assert_eq!(
            code(parse(
                &f,
                &tool("mytool", "/usr/bin/mytool", "[tools.mytool.env]\nX = 1")
            )),
            ErrorCode::PolicyInvalid
        );
    }

    #[test]
    fn settings_ranges() {
        let f = fx();
        let t = tool("gh", "/usr/bin/gh", "");
        let s = |settings: &str| parse(&f, &format!("[settings]\n{settings}\n{t}"));
        assert_eq!(parse(&f, &t).unwrap().settings, Settings::default());
        assert_eq!(s("").unwrap().settings, Settings::default());
        let d = Settings::default();
        assert_eq!(
            (
                d.approval_timeout_secs,
                d.max_pending_approvals,
                d.max_pending_per_socket
            ),
            (180, 32, 8)
        );
        assert_eq!(
            (d.session_ttl_max_secs, d.exec_timeout_secs),
            (86_400, 3_600)
        );
        assert_eq!(d.notify, NotifyMode::Auto);
        for ok in [
            "approval_timeout_secs = 5",
            "approval_timeout_secs = 60",
            "approval_timeout_secs = 1800",
            "exec_timeout_secs = 0",
            "max_pending_approvals = 1\nmax_pending_per_socket = 1",
            "max_pending_approvals = 1024",
            "session_ttl_max_secs = 60",
            "session_ttl_max_secs = 604800",
            "notify = \"notify-send\"",
            "notify = \"off\"",
            "notify = \"auto\"",
        ] {
            s(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        assert_eq!(
            s("approval_timeout_secs = 60")
                .unwrap()
                .settings
                .approval_timeout_secs,
            60
        );
        for bad in ["approval_timeout_secs = 4", "approval_timeout_secs = 1801"] {
            let e = s(bad).unwrap_err();
            assert_eq!(e.code, ErrorCode::PolicyInvalid, "{bad}");
            assert_eq!(
                e.message, "settings.approval_timeout_secs must be within 5..=1800",
                "{bad}"
            );
        }
        assert_eq!(
            s("notify = \"osascript\"").unwrap().settings.notify,
            NotifyMode::Osascript
        );
        for bad in [
            "approval_timeout_secs = 4",
            "approval_timeout_secs = 1801",
            "approval_timeout_secs = -1",
            "max_pending_approvals = 0",
            "max_pending_approvals = 1025",
            "max_pending_per_socket = 0",
            "max_pending_per_socket = 33",
            "session_ttl_max_secs = 0",
            "session_ttl_max_secs = 604801",
            "exec_timeout_secs = 604801",
            "notify = \"bogus\"",
            "notify = \"notify_send\"",
            "bogus = 1",
        ] {
            assert_eq!(code(s(bad)), ErrorCode::PolicyInvalid, "{bad}");
        }
    }

    fn pk(alg: pentimento_core::SigningAlgorithm, i: u8) -> String {
        let sk = pentimento_core::SigningSecretKey::from_seed(alg, [i; 32]);
        pentimento_core::encode_signing_public_key_armored(&sk.public_key())
    }

    fn pk87(i: u8) -> String {
        pk(pentimento_core::SigningAlgorithm::MlDsa87, i)
    }

    fn approver(name: &str, pubkey: &str, extra: &str) -> String {
        format!("[[approvers]]\nname = \"{name}\"\npubkey = \"\"\"\n{pubkey}\"\"\"\n{extra}\n")
    }

    fn two_tools() -> String {
        format!(
            "{}{}",
            tool("gh", "/usr/bin/gh", ""),
            tool("glab", "/usr/bin/glab", "")
        )
    }

    fn approvers_err(f: &Fx, approvers: &str) -> PvError {
        parse(f, &format!("{}{approvers}", two_tools())).unwrap_err()
    }

    fn assert_approvers_err(f: &Fx, approvers: &str, msg: &str) {
        let e = approvers_err(f, approvers);
        assert_eq!(e.code, ErrorCode::PolicyInvalid, "{}", e.message);
        assert_eq!(e.message, msg);
    }

    #[test]
    fn approvers_absent_parses_unchanged() {
        let f = fx();
        let p = parse(&f, &two_tools()).unwrap();
        assert!(p.approvers.is_empty());
        assert_eq!(p.tools.len(), 2);
        assert_eq!(p.settings, Settings::default());
    }

    #[test]
    fn approvers_valid_entries_parse() {
        let f = fx();
        let body = format!(
            "{}{}{}",
            two_tools(),
            approver("macbook", &pk87(1), ""),
            approver(
                "telegram",
                &pk87(2),
                "notify_only = true\ntools = [\"gh\", \"glab\"]"
            )
        );
        let p = parse(&f, &body).unwrap();
        assert_eq!(p.schema, 1);
        assert_eq!(
            p.approvers,
            vec![
                ApproverEntry {
                    name: "macbook".to_owned(),
                    pubkey: pk87(1),
                    notify_only: false,
                    tools: Vec::new(),
                },
                ApproverEntry {
                    name: "telegram".to_owned(),
                    pubkey: pk87(2),
                    notify_only: true,
                    tools: vec!["gh".to_owned(), "glab".to_owned()],
                },
            ]
        );
        let expected = pentimento_core::SigningSecretKey::from_seed(
            pentimento_core::SigningAlgorithm::MlDsa87,
            [1; 32],
        )
        .public_key();
        assert_eq!(approver_public_key(&p.approvers[0]).unwrap(), expected);
    }

    #[test]
    fn approvers_32_pass_33_fail() {
        let f = fx();
        let entries: Vec<String> = (0..33u8)
            .map(|i| approver(&format!("a{i}"), &pk87(i), ""))
            .collect();
        let ok = format!("{}{}", two_tools(), entries[..32].concat());
        assert_eq!(parse(&f, &ok).unwrap().approvers.len(), MAX_APPROVERS);
        assert_approvers_err(&f, &entries.concat(), "approvers: at most 32 entries");
    }

    #[test]
    fn approvers_reject_bad_name() {
        let f = fx();
        let long = "a".repeat(65);
        for n in [
            "",
            "Mac",
            "-mac",
            "_mac",
            "mac.book",
            "mac book",
            long.as_str(),
        ] {
            assert_approvers_err(
                &f,
                &approver(n, &pk87(1), ""),
                &format!("approvers: name '{n}' must match ^[a-z0-9][a-z0-9_-]{{0,63}}$"),
            );
        }
        let max = "a".repeat(64);
        let body = format!("{}{}", two_tools(), approver(&max, &pk87(1), ""));
        parse(&f, &body).unwrap();
    }

    #[test]
    fn approvers_reject_duplicate_name() {
        let f = fx();
        assert_approvers_err(
            &f,
            &format!(
                "{}{}",
                approver("mac", &pk87(1), ""),
                approver("mac", &pk87(2), "")
            ),
            "approvers: duplicate name 'mac'",
        );
    }

    #[test]
    fn approvers_reject_bad_pubkey() {
        let f = fx();
        let e = approvers_err(&f, &approver("mac", "not a key\n", ""));
        assert_eq!(e.code, ErrorCode::PolicyInvalid);
        assert!(
            e.message.starts_with("approvers.mac.pubkey: ") && e.message.len() > 22,
            "{}",
            e.message
        );
    }

    #[test]
    fn approvers_reject_non_ml_dsa_87() {
        let f = fx();
        assert_approvers_err(
            &f,
            &approver(
                "mac",
                &pk(pentimento_core::SigningAlgorithm::MlDsa65, 1),
                "",
            ),
            "approvers.mac.pubkey must be ML-DSA-87",
        );
    }

    #[test]
    fn approvers_reject_duplicate_fingerprint() {
        let f = fx();
        assert_approvers_err(
            &f,
            &format!(
                "{}{}{}",
                approver("a", &pk87(1), ""),
                approver("b", &pk87(2), ""),
                approver("c", &pk87(1), "")
            ),
            "approvers.c.pubkey duplicates approvers.a",
        );
    }

    #[test]
    fn approvers_reject_unknown_tool() {
        let f = fx();
        assert_approvers_err(
            &f,
            &approver("mac", &pk87(1), "tools = [\"gh\", \"nope\"]"),
            "approvers.mac.tools: unknown tool 'nope'",
        );
    }

    #[test]
    fn approvers_reject_duplicate_tool() {
        let f = fx();
        assert_approvers_err(
            &f,
            &approver("mac", &pk87(1), "tools = [\"gh\", \"glab\", \"gh\"]"),
            "approvers.mac.tools: duplicate tool 'gh'",
        );
    }

    #[test]
    fn approvers_reject_unknown_field() {
        let f = fx();
        let e = approvers_err(&f, &approver("mac", &pk87(1), "fingerprint = \"x\""));
        assert_eq!(e.code, ErrorCode::PolicyInvalid);
        assert!(e.message.contains("fingerprint"), "{}", e.message);
    }
}
