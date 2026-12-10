//! Signed policy files: the `.sig` codec, ML-DSA sign/verify, anti-rollback
//! counters with committed-digest enforcement, the in-memory top-level
//! `version` rewrite, the verified-policy cache and semantic diffs.
//!
//! Signature file (spec "Signature file `<policy>.sig`"): exactly six
//! `\n`-terminated lines — header, `alg`, `signer`, `scope`, `version`, `sig`.
//! The signed message is `POLICY_MSG_PREFIX || u16_be(len(scope)) || scope ||
//! file_bytes` under ML-DSA context [`POLICY_DSA_CTX`].

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use base64::prelude::{Engine as _, BASE64_STANDARD};
use pentimento_core::{format_fingerprint, SigningPublicKey, SigningSecretKey};
use zeroize::Zeroizing;

use crate::fs_io;
use crate::paths::PvPaths;
use crate::policy::presets::PresetName;
use crate::policy::schema::{
    approver_public_key, GlobalPolicy, HomeMode, ProjectManifest, MAX_GLOBAL_POLICY_LEN,
    MAX_MANIFEST_LEN, MAX_SIG_FILE_LEN, SIG_HEADER,
};
use crate::vault::format::macs_equal;
use crate::vault::store::PolicyCounter;
use crate::{ErrorCode, PvError, PvResult};

/// Domain prefix of every signed policy message.
pub const POLICY_MSG_PREFIX: &[u8] = b"PNAVPOL\x01";
/// FIPS 204 ML-DSA context string for policy signatures.
pub const POLICY_DSA_CTX: &[u8] = b"pentimento.app.agent-vault.policy.v1";

/// File name of a project manifest inside its workspace directory.
const MANIFEST_FILE: &str = ".pvault.toml";
/// File name of a project manifest signature.
const MANIFEST_SIG_FILE: &str = ".pvault.toml.sig";

/// Which signed policy a file pair belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PolicyScope {
    /// `<PVAULT_HOME>/policy.toml`.
    Global,
    /// `<canonical dir>/.pvault.toml`.
    Project(PathBuf),
}

impl PolicyScope {
    /// `global` or `project:<canonical dir>` (the signed scope string and the
    /// rollback-counter key).
    pub fn as_scope_string(&self) -> String {
        match self {
            PolicyScope::Global => "global".to_owned(),
            PolicyScope::Project(dir) => format!("project:{}", dir.to_string_lossy()),
        }
    }

    /// Parses a scope string. A project directory must be absolute, non-root
    /// and normalized (no `.`/`..` components, no trailing `/`, no `//`).
    pub fn parse(s: &str) -> PvResult<Self> {
        if s == "global" {
            return Ok(PolicyScope::Global);
        }
        let bad = || PvError::new(ErrorCode::InvalidRequest, "invalid policy scope");
        let dir = s.strip_prefix("project:").ok_or_else(bad)?;
        if dir.is_empty() || dir.contains('\0') || dir.chars().any(char::is_control) {
            return Err(bad());
        }
        let path = PathBuf::from(dir);
        let normalized = path
            .components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)));
        let rebuilt: PathBuf = path.components().collect();
        if !path.is_absolute()
            || !normalized
            || rebuilt.as_os_str() != path.as_os_str()
            || path.parent().is_none()
        {
            return Err(bad());
        }
        Ok(PolicyScope::Project(path))
    }

    /// `(policy file, signature file)` for this scope.
    pub fn files(&self, paths: &PvPaths) -> (PathBuf, PathBuf) {
        match self {
            PolicyScope::Global => (paths.policy_toml(), paths.policy_sig()),
            PolicyScope::Project(dir) => (dir.join(MANIFEST_FILE), dir.join(MANIFEST_SIG_FILE)),
        }
    }

    /// Maximum policy file size for this scope.
    pub fn max_len(&self) -> usize {
        match self {
            PolicyScope::Global => MAX_GLOBAL_POLICY_LEN,
            PolicyScope::Project(_) => MAX_MANIFEST_LEN,
        }
    }

    /// Error code for an invalid or unreadable signed pair in this scope.
    pub fn invalid_code(&self) -> ErrorCode {
        match self {
            PolicyScope::Global => ErrorCode::PolicySignatureInvalid,
            PolicyScope::Project(_) => ErrorCode::ManifestSignatureInvalid,
        }
    }
}

/// Decoded `.sig` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureFile {
    pub alg: String,
    pub signer: String,
    pub scope: String,
    pub version: u64,
    pub sig: Vec<u8>,
}

/// Encodes the canonical six-line signature file.
pub fn encode_signature_file(sf: &SignatureFile) -> String {
    format!(
        "{SIG_HEADER}\nalg: {}\nsigner: {}\nscope: {}\nversion: {}\nsig: {}\n",
        sf.alg,
        sf.signer,
        sf.scope,
        sf.version,
        BASE64_STANDARD.encode(&sf.sig)
    )
}

fn sig_invalid(msg: impl Into<String>) -> PvError {
    PvError::new(ErrorCode::PolicySignatureInvalid, msg)
}

/// Parses a canonical base-10 `u64 >= 1` (ASCII digits only, no leading zero).
fn parse_canonical_version(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || s.starts_with('0') {
        return None;
    }
    s.parse::<u64>().ok().filter(|v| *v >= 1)
}

/// Strictly decodes a signature file: exactly six `\n`-terminated lines in
/// order, no `\r` or other control characters, canonical version, strict
/// padded standard base64. Errors carry [`ErrorCode::PolicySignatureInvalid`]
/// (callers that know the scope remap it via [`PolicyScope::invalid_code`]).
pub fn decode_signature_file(bytes: &[u8]) -> PvResult<SignatureFile> {
    if bytes.len() > MAX_SIG_FILE_LEN {
        return Err(sig_invalid("signature file too large"));
    }
    let text =
        std::str::from_utf8(bytes).map_err(|_| sig_invalid("signature file is not UTF-8"))?;
    let body = text
        .strip_suffix('\n')
        .ok_or_else(|| sig_invalid("signature file must end with a newline"))?;
    let lines: Vec<&str> = body.split('\n').collect();
    if lines.len() != 6 {
        return Err(sig_invalid("signature file must have exactly six lines"));
    }
    if lines.iter().any(|l| l.chars().any(char::is_control)) {
        return Err(sig_invalid("signature file contains control characters"));
    }
    if lines[0] != SIG_HEADER {
        return Err(sig_invalid("bad signature header"));
    }
    let field = |line: &str, key: &str| -> PvResult<String> {
        line.strip_prefix(key)
            .and_then(|l| l.strip_prefix(": "))
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| sig_invalid(format!("bad or missing '{key}' line")))
    };
    let alg = field(lines[1], "alg")?;
    let signer = field(lines[2], "signer")?;
    let scope = field(lines[3], "scope")?;
    let version = parse_canonical_version(&field(lines[4], "version")?)
        .ok_or_else(|| sig_invalid("bad signature version"))?;
    let sig = BASE64_STANDARD
        .decode(field(lines[5], "sig")?)
        .map_err(|_| sig_invalid("bad signature base64"))?;
    Ok(SignatureFile {
        alg,
        signer,
        scope,
        version,
        sig,
    })
}

/// `POLICY_MSG_PREFIX || u16_be(len(scope)) || scope || file_bytes`.
///
/// Scopes longer than `u16::MAX` bytes are rejected by [`sign_policy`] and
/// [`verify_policy_pair`] before this is called; here the length saturates.
pub fn signing_message(scope: &str, file_bytes: &[u8]) -> Vec<u8> {
    let len = u16::try_from(scope.len()).unwrap_or(u16::MAX);
    let mut msg = Vec::with_capacity(POLICY_MSG_PREFIX.len() + 2 + scope.len() + file_bytes.len());
    msg.extend_from_slice(POLICY_MSG_PREFIX);
    msg.extend_from_slice(&len.to_be_bytes());
    msg.extend_from_slice(scope.as_bytes());
    msg.extend_from_slice(file_bytes);
    msg
}

/// Signs `file_bytes` for `scope`, returning the encoded `.sig` contents.
///
/// `version` must be `>= 1` and equal the file's top-level `version`.
pub fn sign_policy(
    sk: &SigningSecretKey,
    scope: &PolicyScope,
    file_bytes: &[u8],
    version: u64,
    rng: &mut (impl rand_core::TryCryptoRng + ?Sized),
) -> PvResult<String> {
    let scope_str = scope.as_scope_string();
    if u16::try_from(scope_str.len()).is_err() {
        return Err(PvError::new(ErrorCode::InvalidRequest, "scope is too long"));
    }
    if version < 1 || read_top_level_version(file_bytes)? != version {
        return Err(PvError::new(
            ErrorCode::PolicyInvalid,
            "signature version does not match the file's top-level version",
        ));
    }
    let sig = sk.sign(
        &signing_message(&scope_str, file_bytes),
        POLICY_DSA_CTX,
        rng,
    )?;
    Ok(encode_signature_file(&SignatureFile {
        alg: sk.algorithm().name().to_owned(),
        signer: format_fingerprint(&sk.public_key().fingerprint()),
        scope: scope_str,
        version,
        sig,
    }))
}

/// Verifies a policy/signature pair against the in-vault key and returns the
/// signed version. Every failure maps to [`PolicyScope::invalid_code`].
pub fn verify_policy_pair(
    vk: &SigningPublicKey,
    scope: &PolicyScope,
    file_bytes: &[u8],
    sig_bytes: &[u8],
) -> PvResult<u64> {
    let fail = |msg: &str| PvError::new(scope.invalid_code(), msg);
    let sf = decode_signature_file(sig_bytes).map_err(|e| fail(&e.message))?;
    if sf.alg != vk.algorithm().name() {
        return Err(fail("signature algorithm mismatch"));
    }
    if sf.signer != format_fingerprint(&vk.fingerprint()) {
        return Err(fail("signer fingerprint mismatch"));
    }
    let scope_str = scope.as_scope_string();
    if sf.scope != scope_str {
        return Err(fail("signature scope mismatch"));
    }
    if u16::try_from(scope_str.len()).is_err() {
        return Err(fail("scope is too long"));
    }
    vk.verify(
        &signing_message(&scope_str, file_bytes),
        POLICY_DSA_CTX,
        &sf.sig,
    )
    .map_err(|_| fail("signature verification failed"))?;
    match read_top_level_version(file_bytes) {
        Ok(v) if v == sf.version => Ok(v),
        _ => Err(fail("signature version does not match the policy version")),
    }
}

/// `blake3(file_bytes || sig_bytes)` (spec "Rollback & committed digest check").
pub fn pair_digest(file_bytes: &[u8], sig_bytes: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(file_bytes);
    h.update(sig_bytes);
    *h.finalize().as_bytes()
}

/// Outcome of the anti-rollback check for a verified pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RollbackVerdict {
    /// Same version and digest as the committed pair; nothing to store.
    Committed,
    /// Newer version; the caller must persist `(version, digest)`.
    Advance { version: u64, digest: [u8; 32] },
}

/// Applies the rollback rules; `stored = None` behaves like version 0.
pub fn check_rollback(
    stored: Option<&PolicyCounter>,
    version: u64,
    digest: &[u8; 32],
) -> PvResult<RollbackVerdict> {
    let rollback = |msg: &str| PvError::new(ErrorCode::PolicyRollback, msg);
    let stored_version = stored.map_or(0, |c| c.version);
    if version < stored_version || version == 0 {
        return Err(rollback(
            "policy version is older than the committed version",
        ));
    }
    if version == stored_version {
        // `stored` is Some here because version >= 1.
        return match stored {
            Some(c) if macs_equal(digest, &c.committed_digest) => Ok(RollbackVerdict::Committed),
            _ => Err(rollback(
                "policy differs from the committed pair at the same version",
            )),
        };
    }
    Ok(RollbackVerdict::Advance {
        version,
        digest: *digest,
    })
}

fn policy_invalid(msg: impl Into<String>) -> PvError {
    PvError::new(ErrorCode::PolicyInvalid, msg)
}

/// Locates the single top-level `version = N` line; returns the byte range of
/// its digits within `text` and the parsed value.
fn locate_top_level_version(text: &str) -> PvResult<(std::ops::Range<usize>, u64)> {
    let mut found: Option<(std::ops::Range<usize>, u64)> = None;
    let mut offset = 0usize;
    for raw in text.split_inclusive('\n') {
        let start = offset;
        offset += raw.len();
        let line = raw.strip_suffix('\n').unwrap_or(raw);
        let line = line.strip_suffix('\r').unwrap_or(line);
        let trimmed = line.trim_start_matches([' ', '\t']);
        if trimmed.starts_with('[') {
            break;
        }
        let Some(rest) = trimmed.strip_prefix("version") else {
            continue;
        };
        let after_key = rest.trim_start_matches([' ', '\t']);
        if !after_key.starts_with('=') {
            // A different bare key such as `versions` or `version_x`.
            if rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
                continue;
            }
            return Err(policy_invalid("malformed top-level version line"));
        }
        let value = after_key[1..].trim_start_matches([' ', '\t']);
        let digits_len = value.bytes().take_while(u8::is_ascii_digit).count();
        let (digits, tail) = value.split_at(digits_len);
        let tail = tail.trim_start_matches([' ', '\t']);
        if !(tail.is_empty() || tail.starts_with('#')) {
            return Err(policy_invalid("top-level version must be a plain integer"));
        }
        let v = parse_canonical_version(digits)
            .ok_or_else(|| policy_invalid("top-level version must be an integer >= 1"))?;
        if found.is_some() {
            return Err(policy_invalid("duplicate top-level version line"));
        }
        let digits_start = start + (line.len() - value.len());
        found = Some((digits_start..digits_start + digits_len, v));
    }
    found.ok_or_else(|| policy_invalid("missing top-level version line"))
}

/// Reads the single top-level `version` (before the first `[` table header).
pub fn read_top_level_version(bytes: &[u8]) -> PvResult<u64> {
    let text = std::str::from_utf8(bytes).map_err(|_| policy_invalid("policy is not UTF-8"))?;
    locate_top_level_version(text).map(|(_, v)| v)
}

/// Replaces only the integer of the single top-level `version` line,
/// preserving whitespace, trailing comments and line endings.
pub fn rewrite_top_level_version(bytes: &[u8], new_version: u64) -> PvResult<Vec<u8>> {
    if new_version < 1 {
        return Err(policy_invalid("version must be >= 1"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| policy_invalid("policy is not UTF-8"))?;
    let (range, _) = locate_top_level_version(text)?;
    let mut out = Vec::with_capacity(bytes.len() + 20);
    out.extend_from_slice(&bytes[..range.start]);
    out.extend_from_slice(new_version.to_string().as_bytes());
    out.extend_from_slice(&bytes[range.end..]);
    Ok(out)
}

/// `(policy bytes, signature bytes)` as read from disk.
pub type PolicyPairBytes = (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>);

/// Reads a policy file and its signature without following symlinks or
/// blocking on FIFOs. Both missing → `Ok(None)`; a missing counterpart or any
/// read failure is an invalid pair (`manifest_signature_invalid` when the
/// policy file is named `.pvault.toml`, `policy_signature_invalid` otherwise).
pub fn read_policy_pair(
    policy: &Path,
    sig: &Path,
    max_len: usize,
) -> PvResult<Option<PolicyPairBytes>> {
    let code = if policy.file_name().is_some_and(|n| n == MANIFEST_FILE) {
        ErrorCode::ManifestSignatureInvalid
    } else {
        ErrorCode::PolicySignatureInvalid
    };
    let remap = |e: PvError| PvError::new(code, e.message);
    let p = fs_io::read_regular_bounded_opt(policy, max_len).map_err(remap)?;
    let s = fs_io::read_regular_bounded_opt(sig, MAX_SIG_FILE_LEN).map_err(remap)?;
    match (p, s) {
        (None, None) => Ok(None),
        (Some(p), Some(s)) => Ok(Some((p, s))),
        (Some(_), None) => Err(PvError::new(
            code,
            format!("{} has no signature file", policy.display()),
        )),
        (None, Some(_)) => Err(PvError::new(
            code,
            format!("{} exists without its policy file", sig.display()),
        )),
    }
}

/// A verified, parsed policy held in the [`PolicyCache`].
#[derive(Debug, Clone)]
pub enum ParsedPolicy {
    Global(GlobalPolicy),
    Manifest(ProjectManifest),
}

/// Verified policies keyed by [`pair_digest`] (no reliance on `mtime`).
#[derive(Debug, Default)]
pub struct PolicyCache {
    entries: HashMap<[u8; 32], Arc<ParsedPolicy>>,
}

impl PolicyCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, digest: &[u8; 32]) -> Option<Arc<ParsedPolicy>> {
        self.entries.get(digest).cloned()
    }

    pub fn insert(&mut self, digest: [u8; 32], p: ParsedPolicy) -> Arc<ParsedPolicy> {
        let arc = Arc::new(p);
        self.entries.insert(digest, Arc::clone(&arc));
        arc
    }
}

/// Semantic diff lines (`"+ "`, `"- "`, `"~ "`) plus warnings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyDiff {
    pub lines: Vec<String>,
    pub warnings: Vec<String>,
}

/// One flattened semantic item: either a plain `key = value` or an env binding.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Item {
    env: bool,
    value: String,
}

type Items = BTreeMap<String, Item>;

/// Escapes control characters so policy text cannot inject terminal sequences.
fn esc(s: &str) -> String {
    s.chars()
        .flat_map(|c| {
            if c.is_control() {
                c.escape_default().collect::<Vec<_>>()
            } else {
                vec![c]
            }
        })
        .collect()
}

fn list<T: AsRef<str>>(v: &[T]) -> String {
    let mut out = String::from("[");
    for (i, s) in v.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "\"{}\"", esc(s.as_ref()));
    }
    out.push(']');
    out
}

fn list2(v: &[Vec<String>]) -> String {
    let inner: Vec<String> = v.iter().map(|p| list(p)).collect();
    format!("[{}]", inner.join(", "))
}

fn opt<T: ToString>(v: Option<T>) -> String {
    v.map_or_else(|| "unset".to_owned(), |x| x.to_string())
}

fn env_value(v: &crate::policy::schema::EnvValue) -> String {
    match v {
        crate::policy::schema::EnvValue::Secret(n) => format!("secret:{}", esc(n)),
        crate::policy::schema::EnvValue::Literal(l) => format!("literal:{}", esc(l)),
    }
}

fn put(items: &mut Items, key: impl Into<String>, value: impl Into<String>) {
    items.insert(
        key.into(),
        Item {
            env: false,
            value: value.into(),
        },
    );
}

fn put_env(items: &mut Items, tool: &str, env: &BTreeMap<String, crate::policy::schema::EnvValue>) {
    for (name, v) in env {
        items.insert(
            format!("{}.{}", esc(tool), esc(name)),
            Item {
                env: true,
                value: env_value(v),
            },
        );
    }
}

fn preset_str(p: Option<PresetName>) -> String {
    opt(p.map(|p| p.as_str()))
}

fn global_items(p: &GlobalPolicy) -> Items {
    let mut it = Items::new();
    put(&mut it, "schema", p.schema.to_string());
    put(&mut it, "version", p.version.to_string());
    let s = &p.settings;
    put(
        &mut it,
        "settings.approval_timeout_secs",
        s.approval_timeout_secs.to_string(),
    );
    put(
        &mut it,
        "settings.max_pending_approvals",
        s.max_pending_approvals.to_string(),
    );
    put(
        &mut it,
        "settings.max_pending_per_socket",
        s.max_pending_per_socket.to_string(),
    );
    put(
        &mut it,
        "settings.session_ttl_max_secs",
        s.session_ttl_max_secs.to_string(),
    );
    put(
        &mut it,
        "settings.exec_timeout_secs",
        s.exec_timeout_secs.to_string(),
    );
    put(
        &mut it,
        "settings.notify",
        format!("{:?}", s.notify).to_lowercase(),
    );
    for (name, t) in &p.tools {
        let k = |f: &str| format!("tools.{}.{f}", esc(name));
        put(&mut it, k("mode"), format!("{:?}", t.mode));
        put(&mut it, k("exec"), esc(&t.exec.to_string_lossy()));
        put(&mut it, k("sha256"), esc(&t.sha256));
        put(
            &mut it,
            k("interpreter"),
            opt(t.interpreter.as_ref().map(|i| esc(&i.to_string_lossy()))),
        );
        put(
            &mut it,
            k("interpreter_sha256"),
            opt(t.interpreter_sha256.as_deref().map(esc)),
        );
        put(&mut it, k("preset"), preset_str(t.preset));
        put(
            &mut it,
            k("home"),
            match t.home {
                HomeMode::Isolated => "isolated",
                HomeMode::Inherit => "inherit",
            },
        );
        put(&mut it, k("stdin"), t.stdin.to_string());
        put(&mut it, k("workspaces"), list(&t.workspaces));
        put(&mut it, k("pass_env"), list(&t.pass_env));
        put(&mut it, k("approve_all"), t.approve_all.to_string());
        put(
            &mut it,
            k("allow_git_workspace"),
            t.allow_git_workspace.to_string(),
        );
        let a = &t.args;
        put(&mut it, k("args.allow_prefixes"), list2(&a.allow_prefixes));
        put(
            &mut it,
            k("args.sole_options"),
            opt(a.sole_options.as_deref().map(list)),
        );
        put(&mut it, k("args.leading_options"), list(&a.leading_options));
        put(&mut it, k("args.deny_prefixes"), list2(&a.deny_prefixes));
        put(&mut it, k("args.deny_options"), list(&a.deny_options));
        put(&mut it, k("args.deny_tokens"), list(&a.deny_tokens));
        put(
            &mut it,
            k("args.approve_prefixes"),
            list2(&a.approve_prefixes),
        );
        put(&mut it, k("args.approve_tokens"), list(&a.approve_tokens));
        put(
            &mut it,
            k("args.approve_tokens_ci"),
            list(&a.approve_tokens_ci),
        );
        put(
            &mut it,
            k("args.path_exempt_prefixes"),
            list2(&a.path_exempt_prefixes),
        );
        put(
            &mut it,
            k("args.max_extra_positionals"),
            opt(a.max_extra_positionals),
        );
        put(
            &mut it,
            k("args.deny_shell_meta"),
            a.deny_shell_meta.to_string(),
        );
        put_env(&mut it, name, &t.env);
    }
    for (i, s) in p.agent_sockets.iter().enumerate() {
        put(
            &mut it,
            format!("agent_sockets.{}", esc(&s.name)),
            format!(
                "workspace={} container_root={} tools={} (#{i})",
                esc(&s.workspace.to_string_lossy()),
                esc(&s.container_root.to_string_lossy()),
                list(&s.tools)
            ),
        );
    }
    for a in &p.approvers {
        let k = |f: &str| format!("approvers.{}.{f}", esc(&a.name));
        // Validated policies always decode; never panic on a preview.
        let fingerprint = approver_public_key(a).map_or_else(
            |_| "invalid".to_owned(),
            |vk| format_fingerprint(&vk.fingerprint()),
        );
        put(&mut it, k("fingerprint"), fingerprint);
        put(&mut it, k("notify_only"), a.notify_only.to_string());
        put(&mut it, k("tools"), list(&a.tools));
    }
    it
}

fn manifest_items(m: &ProjectManifest) -> Items {
    let mut it = Items::new();
    put(&mut it, "schema", m.schema.to_string());
    put(&mut it, "version", m.version.to_string());
    put(&mut it, "workspace", esc(&m.workspace.to_string_lossy()));
    for (name, t) in &m.tools {
        let k = |f: &str| format!("tools.{}.{f}", esc(name));
        put(&mut it, k("approve_all"), t.approve_all.to_string());
        let a = &t.args;
        put(&mut it, k("args.allow_prefixes"), list2(&a.allow_prefixes));
        put(
            &mut it,
            k("args.sole_options"),
            opt(a.sole_options.as_deref().map(list)),
        );
        put(
            &mut it,
            k("args.leading_options"),
            opt(a.leading_options.as_deref().map(list)),
        );
        put(&mut it, k("args.deny_prefixes"), list2(&a.deny_prefixes));
        put(&mut it, k("args.deny_options"), list(&a.deny_options));
        put(&mut it, k("args.deny_tokens"), list(&a.deny_tokens));
        put(
            &mut it,
            k("args.approve_prefixes"),
            list2(&a.approve_prefixes),
        );
        put(&mut it, k("args.approve_tokens"), list(&a.approve_tokens));
        put(
            &mut it,
            k("args.approve_tokens_ci"),
            list(&a.approve_tokens_ci),
        );
        put(
            &mut it,
            k("args.max_extra_positionals"),
            opt(a.max_extra_positionals),
        );
        put_env(&mut it, name, &t.env);
    }
    it
}

fn render(key: &str, item: &Item) -> String {
    if item.env {
        format!("! env {key} = {}", item.value)
    } else {
        format!("{key} = {}", item.value)
    }
}

fn summary(items: &Items) -> Vec<String> {
    items.iter().map(|(k, v)| render(k, v)).collect()
}

fn diff_items(old: Option<&Items>, new: &Items) -> Vec<String> {
    let empty = Items::new();
    let old = old.unwrap_or(&empty);
    let mut lines = Vec::new();
    for (k, v) in new {
        match old.get(k) {
            None => lines.push(format!("+ {}", render(k, v))),
            Some(o) if o != v => {
                lines.push(format!("~ {} (was {})", render(k, v), o.value));
            }
            Some(_) => {}
        }
    }
    for (k, v) in old {
        if !new.contains_key(k) {
            lines.push(format!("- {}", render(k, v)));
        }
    }
    lines
}

fn global_warnings(p: &GlobalPolicy) -> Vec<String> {
    let mut w = Vec::new();
    for (name, t) in &p.tools {
        if t.preset.is_none() {
            w.push(format!("non-preset tool {}", esc(name)));
        }
        if t.home == HomeMode::Inherit {
            w.push(format!("home = inherit for {}", esc(name)));
        }
    }
    for a in &p.approvers {
        if !a.notify_only && a.tools.is_empty() {
            w.push(format!("approver {} can approve every tool", esc(&a.name)));
        }
    }
    w
}

/// Full semantic summary of a global policy (env bindings as `! env tool.VAR = …`).
pub fn semantic_summary_global(p: &GlobalPolicy) -> Vec<String> {
    summary(&global_items(p))
}

/// Full semantic summary of a project manifest.
pub fn semantic_summary_manifest(m: &ProjectManifest) -> Vec<String> {
    summary(&manifest_items(m))
}

/// Semantic diff against the last accepted global policy (`None` = baseline
/// unavailable: every item is reported as added).
pub fn semantic_diff_global(old: Option<&GlobalPolicy>, new: &GlobalPolicy) -> PolicyDiff {
    let old_items = old.map(global_items);
    PolicyDiff {
        lines: diff_items(old_items.as_ref(), &global_items(new)),
        warnings: global_warnings(new),
    }
}

/// Semantic diff against the last accepted project manifest.
pub fn semantic_diff_manifest(old: Option<&ProjectManifest>, new: &ProjectManifest) -> PolicyDiff {
    let old_items = old.map(manifest_items);
    PolicyDiff {
        lines: diff_items(old_items.as_ref(), &manifest_items(new)),
        warnings: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::schema::{
        ArgRules, EnvValue, ExecMode, ManifestArgRules, ManifestToolRule, Settings, ToolRule,
    };
    use pentimento_core::SigningAlgorithm;
    use std::collections::BTreeMap;

    const GLOBAL_BYTES: &[u8] = b"# global policy\nschema = 1\nversion = 3 # bump on sign\n\n[tools.gh]\nversion = 9\nexec = \"/usr/bin/gh\"\n";

    fn key(seed: u8) -> SigningSecretKey {
        SigningSecretKey::from_seed(SigningAlgorithm::MlDsa87, [seed; 32])
    }

    fn project() -> PolicyScope {
        PolicyScope::Project(PathBuf::from("/home/me/src/shop"))
    }

    fn sign(sk: &SigningSecretKey, scope: &PolicyScope, bytes: &[u8], version: u64) -> String {
        sign_policy(sk, scope, bytes, version, &mut getrandom::SysRng).unwrap()
    }

    fn replace_line(sig: &str, prefix: &str, new_line: &str) -> String {
        sig.lines()
            .map(|l| {
                if l.starts_with(prefix) {
                    new_line.to_owned()
                } else {
                    l.to_owned()
                }
            })
            .map(|l| l + "\n")
            .collect()
    }

    fn assert_invalid(scope: &PolicyScope, r: PvResult<u64>) {
        assert_eq!(r.unwrap_err().code, scope.invalid_code());
    }

    #[test]
    fn sign_verify_round_trip_global_and_project() {
        let sk = key(1);
        let vk = sk.public_key();
        for scope in [PolicyScope::Global, project()] {
            let sig = sign(&sk, &scope, GLOBAL_BYTES, 3);
            let lines: Vec<&str> = sig.split_inclusive('\n').collect();
            assert_eq!(lines.len(), 6);
            assert_eq!(lines[0], "pvault-signature-v1\n");
            assert_eq!(lines[1], "alg: ML-DSA-87\n");
            assert_eq!(
                lines[2],
                format!("signer: {}\n", format_fingerprint(&vk.fingerprint()))
            );
            assert_eq!(lines[3], format!("scope: {}\n", scope.as_scope_string()));
            assert_eq!(lines[4], "version: 3\n");
            assert!(lines[5].starts_with("sig: "));
            assert_eq!(
                verify_policy_pair(&vk, &scope, GLOBAL_BYTES, sig.as_bytes()).unwrap(),
                3
            );
            assert_eq!(PolicyScope::parse(&scope.as_scope_string()).unwrap(), scope);
        }
        assert_eq!(PolicyScope::Global.as_scope_string(), "global");
        assert_eq!(project().as_scope_string(), "project:/home/me/src/shop");
        assert_eq!(
            PolicyScope::Global.invalid_code(),
            ErrorCode::PolicySignatureInvalid
        );
        assert_eq!(
            project().invalid_code(),
            ErrorCode::ManifestSignatureInvalid
        );
        assert_eq!(PolicyScope::Global.max_len(), MAX_GLOBAL_POLICY_LEN);
        assert_eq!(project().max_len(), MAX_MANIFEST_LEN);
        for bad in [
            "",
            "Global",
            "project:",
            "project:rel/dir",
            "project:/a/../b",
        ] {
            assert!(PolicyScope::parse(bad).is_err(), "{bad}");
        }
        let paths = PvPaths::new(PathBuf::from("/pv"), PathBuf::from("/home/me"));
        assert_eq!(
            PolicyScope::Global.files(&paths),
            (
                PathBuf::from("/pv/policy.toml"),
                PathBuf::from("/pv/policy.toml.sig")
            )
        );
        assert_eq!(
            project().files(&paths),
            (
                PathBuf::from("/home/me/src/shop/.pvault.toml"),
                PathBuf::from("/home/me/src/shop/.pvault.toml.sig")
            )
        );
        // Signing refuses a version that does not match the file.
        assert!(sign_policy(
            &sk,
            &PolicyScope::Global,
            GLOBAL_BYTES,
            4,
            &mut getrandom::SysRng
        )
        .is_err());
    }

    #[test]
    fn verify_fails_altered_byte() {
        let sk = key(2);
        let sig = sign(&sk, &PolicyScope::Global, GLOBAL_BYTES, 3);
        let mut altered = GLOBAL_BYTES.to_vec();
        altered[2] ^= 0x01;
        assert_invalid(
            &PolicyScope::Global,
            verify_policy_pair(
                &sk.public_key(),
                &PolicyScope::Global,
                &altered,
                sig.as_bytes(),
            ),
        );
        let mut sf = decode_signature_file(sig.as_bytes()).unwrap();
        sf.sig[10] ^= 0x80;
        let tampered = encode_signature_file(&sf);
        assert_invalid(
            &PolicyScope::Global,
            verify_policy_pair(
                &sk.public_key(),
                &PolicyScope::Global,
                GLOBAL_BYTES,
                tampered.as_bytes(),
            ),
        );
    }

    #[test]
    fn verify_fails_wrong_scope() {
        let sk = key(3);
        let vk = sk.public_key();
        let sig = sign(&sk, &project(), GLOBAL_BYTES, 3);
        assert_invalid(
            &PolicyScope::Global,
            verify_policy_pair(&vk, &PolicyScope::Global, GLOBAL_BYTES, sig.as_bytes()),
        );
        let other = PolicyScope::Project(PathBuf::from("/home/me/src/other"));
        assert_invalid(
            &other,
            verify_policy_pair(&vk, &other, GLOBAL_BYTES, sig.as_bytes()),
        );
        // Rewriting the scope line alone does not help: the scope is signed.
        let relabeled = replace_line(&sig, "scope: ", "scope: project:/home/me/src/other");
        assert_invalid(
            &other,
            verify_policy_pair(&vk, &other, GLOBAL_BYTES, relabeled.as_bytes()),
        );
    }

    #[test]
    fn verify_fails_wrong_alg_ml_dsa_65() {
        let sk87 = key(4);
        let sig = sign(&sk87, &PolicyScope::Global, GLOBAL_BYTES, 3);
        let relabeled = replace_line(&sig, "alg: ", "alg: ML-DSA-65");
        assert_invalid(
            &PolicyScope::Global,
            verify_policy_pair(
                &sk87.public_key(),
                &PolicyScope::Global,
                GLOBAL_BYTES,
                relabeled.as_bytes(),
            ),
        );
        // A genuine ML-DSA-65 signature is rejected by the ML-DSA-87 vault key.
        let sk65 = SigningSecretKey::from_seed(SigningAlgorithm::MlDsa65, [4; 32]);
        let sig65 = sign(&sk65, &PolicyScope::Global, GLOBAL_BYTES, 3);
        assert!(sig65.contains("alg: ML-DSA-65\n"));
        assert_invalid(
            &PolicyScope::Global,
            verify_policy_pair(
                &sk87.public_key(),
                &PolicyScope::Global,
                GLOBAL_BYTES,
                sig65.as_bytes(),
            ),
        );
    }

    #[test]
    fn verify_fails_wrong_signer_case_or_value() {
        let sk = key(5);
        let vk = sk.public_key();
        let sig = sign(&sk, &PolicyScope::Global, GLOBAL_BYTES, 3);
        let fp = format_fingerprint(&vk.fingerprint());
        assert!(fp.chars().any(|c| c.is_ascii_uppercase()));
        let lower = replace_line(&sig, "signer: ", &format!("signer: {}", fp.to_lowercase()));
        assert_invalid(
            &PolicyScope::Global,
            verify_policy_pair(&vk, &PolicyScope::Global, GLOBAL_BYTES, lower.as_bytes()),
        );
        let other_fp = format_fingerprint(&key(6).public_key().fingerprint());
        let other = replace_line(&sig, "signer: ", &format!("signer: {other_fp}"));
        assert_invalid(
            &PolicyScope::Global,
            verify_policy_pair(&vk, &PolicyScope::Global, GLOBAL_BYTES, other.as_bytes()),
        );
        // Signed by a different key entirely.
        let foreign = sign(&key(6), &PolicyScope::Global, GLOBAL_BYTES, 3);
        assert_invalid(
            &PolicyScope::Global,
            verify_policy_pair(&vk, &PolicyScope::Global, GLOBAL_BYTES, foreign.as_bytes()),
        );
    }

    #[test]
    fn verify_fails_version_mismatch() {
        let sk = key(7);
        let vk = sk.public_key();
        let sig = sign(&sk, &project(), GLOBAL_BYTES, 3);
        let bumped = replace_line(&sig, "version: ", "version: 4");
        assert_invalid(
            &project(),
            verify_policy_pair(&vk, &project(), GLOBAL_BYTES, bumped.as_bytes()),
        );
        // File signed with a version line that disagrees with the .sig header:
        // build the pair by hand so the ML-DSA signature itself is valid.
        let msg = signing_message(&project().as_scope_string(), GLOBAL_BYTES);
        let raw = sk
            .sign(&msg, POLICY_DSA_CTX, &mut getrandom::SysRng)
            .unwrap();
        let sf = SignatureFile {
            alg: "ML-DSA-87".to_owned(),
            signer: format_fingerprint(&vk.fingerprint()),
            scope: project().as_scope_string(),
            version: 5,
            sig: raw,
        };
        assert_invalid(
            &project(),
            verify_policy_pair(
                &vk,
                &project(),
                GLOBAL_BYTES,
                encode_signature_file(&sf).as_bytes(),
            ),
        );
    }

    #[test]
    fn verify_fails_wrong_context() {
        let sk = key(8);
        let vk = sk.public_key();
        let scope = PolicyScope::Global;
        let msg = signing_message(&scope.as_scope_string(), GLOBAL_BYTES);
        assert!(msg.starts_with(POLICY_MSG_PREFIX));
        assert_eq!(&msg[8..10], &6u16.to_be_bytes());
        assert_eq!(&msg[10..16], b"global");
        assert_eq!(&msg[16..], GLOBAL_BYTES);
        let make = |ctx: &[u8], msg: &[u8]| {
            let raw = sk.sign(msg, ctx, &mut getrandom::SysRng).unwrap();
            encode_signature_file(&SignatureFile {
                alg: "ML-DSA-87".to_owned(),
                signer: format_fingerprint(&vk.fingerprint()),
                scope: scope.as_scope_string(),
                version: 3,
                sig: raw,
            })
        };
        // Control: correct context passes.
        assert_eq!(
            verify_policy_pair(
                &vk,
                &scope,
                GLOBAL_BYTES,
                make(POLICY_DSA_CTX, &msg).as_bytes()
            )
            .unwrap(),
            3
        );
        let wrong = make(b"pentimento.app.agent-vault.audit.v1", &msg);
        assert_invalid(
            &scope,
            verify_policy_pair(&vk, &scope, GLOBAL_BYTES, wrong.as_bytes()),
        );
        // Unprefixed message also fails.
        let bare = make(POLICY_DSA_CTX, GLOBAL_BYTES);
        assert_invalid(
            &scope,
            verify_policy_pair(&vk, &scope, GLOBAL_BYTES, bare.as_bytes()),
        );
    }

    #[test]
    fn rewrite_version_preserves_trailing_comment() {
        assert_eq!(read_top_level_version(GLOBAL_BYTES).unwrap(), 3);
        let out = rewrite_top_level_version(GLOBAL_BYTES, 42).unwrap();
        assert_eq!(
            out,
            b"# global policy\nschema = 1\nversion = 42 # bump on sign\n\n[tools.gh]\nversion = 9\nexec = \"/usr/bin/gh\"\n"
        );
        assert_eq!(read_top_level_version(&out).unwrap(), 42);
        let spaced = b"  version=7\t# keep me\nschema = 1\n";
        assert_eq!(
            rewrite_top_level_version(spaced, 8).unwrap(),
            b"  version=8\t# keep me\nschema = 1\n"
        );
        let crlf = b"schema = 1\r\nversion   =   10\r\n";
        assert_eq!(read_top_level_version(crlf).unwrap(), 10);
        assert_eq!(
            rewrite_top_level_version(crlf, 11).unwrap(),
            b"schema = 1\r\nversion   =   11\r\n"
        );
        let no_nl = b"version = 1";
        assert_eq!(rewrite_top_level_version(no_nl, 2).unwrap(), b"version = 2");
    }

    #[test]
    fn rewrite_version_rejects_missing_or_duplicate() {
        let code = |r: PvResult<Vec<u8>>| r.unwrap_err().code;
        for bad in [
            &b"schema = 1\n"[..],
            b"schema = 1\nversion = 1\nversion = 2\n",
            b"# version = 1\nschema = 1\n",
            b"version = \"3\"\n",
            b"version = -1\n",
            b"version = 01\n",
            b"version = 1_000\n",
            b"version = 0\n",
            b"version = 1 trailing\n",
            b"version = 99999999999999999999999\n",
            b"\xff\xfe version = 1\n",
        ] {
            assert_eq!(
                code(rewrite_top_level_version(bad, 5)),
                ErrorCode::PolicyInvalid
            );
            assert_eq!(
                read_top_level_version(bad).unwrap_err().code,
                ErrorCode::PolicyInvalid
            );
        }
        assert_eq!(
            code(rewrite_top_level_version(b"version = 1\n", 0)),
            ErrorCode::PolicyInvalid
        );
        // Similar-looking keys are not the version key.
        assert_eq!(
            read_top_level_version(b"versions = 4\nversion = 2\nversion_x = 1\n").unwrap(),
            2
        );
    }

    #[test]
    fn rewrite_ignores_version_keys_inside_tables() {
        let src =
            b"schema = 1\nversion = 1\n[settings]\nversion = 5\n[[agent_sockets]]\nversion = 6\n";
        let out = rewrite_top_level_version(src, 2).unwrap();
        assert_eq!(
            out,
            b"schema = 1\nversion = 2\n[settings]\nversion = 5\n[[agent_sockets]]\nversion = 6\n"
        );
        // A version key only inside a table does not count.
        let only_table = b"schema = 1\n  [tools.gh]\nversion = 5\n";
        assert_eq!(
            read_top_level_version(only_table).unwrap_err().code,
            ErrorCode::PolicyInvalid
        );
    }

    fn counter(version: u64, digest: [u8; 32]) -> PolicyCounter {
        PolicyCounter {
            scope: "global".to_owned(),
            version,
            committed_digest: digest,
        }
    }

    #[test]
    fn rollback_lower_version_rejected() {
        let d = pair_digest(b"f", b"s");
        let stored = counter(5, d);
        assert_eq!(
            check_rollback(Some(&stored), 4, &d).unwrap_err().code,
            ErrorCode::PolicyRollback
        );
        assert_eq!(
            check_rollback(None, 0, &d).unwrap_err().code,
            ErrorCode::PolicyRollback
        );
    }

    #[test]
    fn rollback_same_version_requires_committed_digest() {
        let d = pair_digest(b"file", b"sig");
        assert_eq!(*blake3::hash(b"filesig").as_bytes(), d);
        let stored = counter(5, d);
        assert_eq!(
            check_rollback(Some(&stored), 5, &d).unwrap(),
            RollbackVerdict::Committed
        );
        let variant = pair_digest(b"file2", b"sig");
        assert_eq!(
            check_rollback(Some(&stored), 5, &variant).unwrap_err().code,
            ErrorCode::PolicyRollback
        );
    }

    #[test]
    fn rollback_higher_version_advances() {
        let d = pair_digest(b"a", b"b");
        let n = pair_digest(b"c", b"d");
        assert_eq!(
            check_rollback(Some(&counter(5, d)), 6, &n).unwrap(),
            RollbackVerdict::Advance {
                version: 6,
                digest: n
            }
        );
        assert_eq!(
            check_rollback(None, 1, &n).unwrap(),
            RollbackVerdict::Advance {
                version: 1,
                digest: n
            }
        );
    }

    #[test]
    fn crash_before_commit_self_heals() {
        let sk = key(9);
        let vk = sk.public_key();
        let scope = PolicyScope::Global;
        // Committed baseline N=3.
        let old_sig = sign(&sk, &scope, GLOBAL_BYTES, 3);
        let d_old = pair_digest(GLOBAL_BYTES, old_sig.as_bytes());
        let stored = counter(3, d_old);
        // CLI signs N+1 and writes to disk, then crashes before policy_commit.
        let new_bytes = rewrite_top_level_version(GLOBAL_BYTES, 4).unwrap();
        let new_sig = sign(&sk, &scope, &new_bytes, 4);
        let dir = tempfile::tempdir().unwrap();
        let (pf, sf) = (
            dir.path().join("policy.toml"),
            dir.path().join("policy.toml.sig"),
        );
        std::fs::write(&pf, &new_bytes).unwrap();
        std::fs::write(&sf, new_sig.as_bytes()).unwrap();
        let (fb, sb) = read_policy_pair(&pf, &sf, MAX_GLOBAL_POLICY_LEN)
            .unwrap()
            .unwrap();
        let v = verify_policy_pair(&vk, &scope, &fb, &sb).unwrap();
        let d_new = pair_digest(&fb, &sb);
        // First verified exec self-heals by advancing.
        assert_eq!(
            check_rollback(Some(&stored), v, &d_new).unwrap(),
            RollbackVerdict::Advance {
                version: 4,
                digest: d_new
            }
        );
        // Had the disk write failed instead, the old live pair is still accepted.
        let v_old = verify_policy_pair(&vk, &scope, GLOBAL_BYTES, old_sig.as_bytes()).unwrap();
        assert_eq!(
            check_rollback(Some(&stored), v_old, &d_old).unwrap(),
            RollbackVerdict::Committed
        );
        // Pair reading: both missing → None; one missing → error.
        let missing = dir.path().join("nope.toml");
        let missing_sig = dir.path().join("nope.toml.sig");
        assert!(read_policy_pair(&missing, &missing_sig, 10)
            .unwrap()
            .is_none());
        assert_eq!(
            read_policy_pair(&pf, &missing_sig, MAX_GLOBAL_POLICY_LEN)
                .unwrap_err()
                .code,
            ErrorCode::PolicySignatureInvalid
        );
        assert_eq!(
            read_policy_pair(&missing, &sf, MAX_GLOBAL_POLICY_LEN)
                .unwrap_err()
                .code,
            ErrorCode::PolicySignatureInvalid
        );
        let mf = dir.path().join(".pvault.toml");
        std::fs::write(&mf, b"x").unwrap();
        assert_eq!(
            read_policy_pair(&mf, &dir.path().join(".pvault.toml.sig"), MAX_MANIFEST_LEN)
                .unwrap_err()
                .code,
            ErrorCode::ManifestSignatureInvalid
        );
        // Oversize policy is rejected.
        assert!(read_policy_pair(&pf, &sf, 4).is_err());
        // Symlinked sig is rejected.
        let link = dir.path().join("link.sig");
        std::os::unix::fs::symlink(&sf, &link).unwrap();
        assert!(read_policy_pair(&pf, &link, MAX_GLOBAL_POLICY_LEN).is_err());
        // Cache keyed by pair digest.
        let mut cache = PolicyCache::default();
        assert!(cache.get(&d_new).is_none());
        let m = ProjectManifest {
            schema: 1,
            version: 4,
            workspace: PathBuf::from("/w"),
            tools: BTreeMap::new(),
        };
        let a = cache.insert(d_new, ParsedPolicy::Manifest(m));
        assert!(Arc::ptr_eq(&a, &cache.get(&d_new).unwrap()));
    }

    fn tool(preset: Option<PresetName>, home: HomeMode) -> ToolRule {
        ToolRule {
            mode: ExecMode::BrokeredExec,
            exec: PathBuf::from("/usr/bin/tool"),
            sha256: "ab".repeat(32),
            interpreter: None,
            interpreter_sha256: None,
            preset,
            home,
            stdin: true,
            workspaces: vec!["~/src".to_owned()],
            pass_env: Vec::new(),
            approve_all: false,
            allow_git_workspace: false,
            env: BTreeMap::new(),
            args: ArgRules::default(),
        }
    }

    fn global(tools: Vec<(&str, ToolRule)>) -> GlobalPolicy {
        GlobalPolicy {
            schema: 1,
            version: 1,
            settings: Settings::default(),
            tools: tools.into_iter().map(|(n, t)| (n.to_owned(), t)).collect(),
            agent_sockets: Vec::new(),
            approvers: Vec::new(),
        }
    }

    #[test]
    fn semantic_diff_highlights_added_changed_and_env() {
        let mut gh = tool(Some(PresetName::Gh), HomeMode::Isolated);
        gh.env
            .insert("GH_TOKEN".to_owned(), EnvValue::Secret("github".to_owned()));
        let old = global(vec![
            ("gh", gh.clone()),
            ("gone", tool(Some(PresetName::Aws), HomeMode::Isolated)),
        ]);

        let mut gh2 = gh.clone();
        gh2.env.insert(
            "GH_TOKEN".to_owned(),
            EnvValue::Secret("github-bot".to_owned()),
        );
        gh2.env.insert(
            "GH_HOST".to_owned(),
            EnvValue::Literal("github.com".to_owned()),
        );
        gh2.args.deny_tokens = vec!["--force".to_owned()];
        let mut new = global(vec![("gh", gh2), ("mytool", tool(None, HomeMode::Inherit))]);
        new.version = 2;

        let diff = semantic_diff_global(Some(&old), &new);
        let has = |p: &str| diff.lines.iter().any(|l| l.starts_with(p));
        assert!(
            has("+ ! env gh.GH_HOST = literal:github.com"),
            "{:#?}",
            diff.lines
        );
        assert!(
            diff.lines
                .iter()
                .any(|l| l.starts_with("~ ! env gh.GH_TOKEN = secret:github-bot")),
            "{:#?}",
            diff.lines
        );
        assert!(has("~ tools.gh.args.deny_tokens"), "{:#?}", diff.lines);
        assert!(has("+ tools.mytool.exec"), "{:#?}", diff.lines);
        assert!(has("- tools.gone.exec"), "{:#?}", diff.lines);
        assert!(has("~ version"), "{:#?}", diff.lines);
        assert!(!diff.lines.iter().any(|l| l.contains("tools.gh.exec")));
        assert!(diff.warnings.contains(&"non-preset tool mytool".to_owned()));
        assert!(diff
            .warnings
            .contains(&"home = inherit for mytool".to_owned()));
        assert!(!diff.warnings.iter().any(|w| w.contains(" gh")));

        // No baseline: everything is an addition, env still highlighted.
        let full = semantic_diff_global(None, &new);
        assert!(full.lines.iter().all(|l| l.starts_with("+ ")));
        assert!(full
            .lines
            .contains(&"+ ! env gh.GH_TOKEN = secret:github-bot".to_owned()));
        let summary = semantic_summary_global(&new);
        assert!(summary.contains(&"! env gh.GH_TOKEN = secret:github-bot".to_owned()));
        assert_eq!(
            semantic_diff_global(Some(&new), &new).lines,
            Vec::<String>::new()
        );

        // Manifest diff.
        let mut mt = ManifestToolRule::default();
        mt.env.insert(
            "GH_REPO".to_owned(),
            EnvValue::Literal("me/shop".to_owned()),
        );
        let m_old = ProjectManifest {
            schema: 1,
            version: 1,
            workspace: PathBuf::from("/home/me/src/shop"),
            tools: BTreeMap::new(),
        };
        let mut m_new = m_old.clone();
        m_new.version = 2;
        m_new.tools.insert(
            "gh".to_owned(),
            ManifestToolRule {
                args: ManifestArgRules {
                    deny_options: vec!["--web".to_owned()],
                    ..ManifestArgRules::default()
                },
                ..mt
            },
        );
        let md = semantic_diff_manifest(Some(&m_old), &m_new);
        assert!(
            md.lines
                .contains(&"+ ! env gh.GH_REPO = literal:me/shop".to_owned()),
            "{:#?}",
            md.lines
        );
        assert!(md
            .lines
            .iter()
            .any(|l| l.starts_with("+ tools.gh.args.deny_options")));
        assert!(semantic_summary_manifest(&m_new)
            .contains(&"! env gh.GH_REPO = literal:me/shop".to_owned()));
        // Control characters in values are escaped, never emitted raw.
        let mut evil = m_new.clone();
        evil.tools
            .get_mut("gh")
            .unwrap()
            .env
            .insert("X".to_owned(), EnvValue::Literal("a\x1b[2Jb".to_owned()));
        assert!(semantic_summary_manifest(&evil)
            .iter()
            .all(|l| !l.contains('\x1b')));
    }

    #[test]
    fn signature_file_strict_parse() {
        let sk = key(10);
        let good = sign(&sk, &PolicyScope::Global, GLOBAL_BYTES, 3);
        let sf = decode_signature_file(good.as_bytes()).unwrap();
        assert_eq!(encode_signature_file(&sf), good);
        assert_eq!(sf.alg, "ML-DSA-87");
        assert_eq!(sf.scope, "global");
        assert_eq!(sf.version, 3);
        let bad_cases: Vec<String> = vec![
            format!("{good}extra: 1\n"),
            format!("{good}\n"),
            good.trim_end_matches('\n').to_owned(),
            good.lines().take(5).map(|l| format!("{l}\n")).collect(),
            good.replace('\n', "\r\n"),
            replace_line(&good, "sig: ", "sig: !!!not-base64!!!"),
            replace_line(&good, "sig: ", "sig: QUJD"),
            replace_line(&good, "sig: ", "sig: QUI"),
            replace_line(&good, "sig: ", "sig: QU I="),
            replace_line(&good, "sig: ", "sig: "),
            replace_line(&good, "version: ", "version: 03"),
            replace_line(&good, "version: ", "version: 0"),
            replace_line(&good, "version: ", "version: +3"),
            replace_line(&good, "version: ", "version:3"),
            replace_line(&good, "pvault-signature", "pvault-signature-v2"),
            replace_line(&good, "alg: ", "algorithm: ML-DSA-87"),
            replace_line(&good, "scope: ", "scope: glo\tbal"),
            good.replacen("alg: ML-DSA-87\nsigner", "signer", 1)
                .replacen("version: 3\n", "version: 3\nalg: ML-DSA-87\n", 1),
        ];
        // "QUJD" is valid base64 ("ABC"), so it must parse; all others fail.
        for (i, case) in bad_cases.iter().enumerate() {
            let r = decode_signature_file(case.as_bytes());
            if i == 6 {
                assert_eq!(r.unwrap().sig, b"ABC");
            } else {
                assert!(r.is_err(), "case {i} should fail: {case:?}");
            }
        }
        // Non-UTF-8.
        let mut raw = good.clone().into_bytes();
        raw[3] = 0xff;
        assert!(decode_signature_file(&raw).is_err());
    }

    fn approver_entry(
        name: &str,
        seed: u8,
        notify_only: bool,
        tools: &[&str],
    ) -> crate::policy::schema::ApproverEntry {
        crate::policy::schema::ApproverEntry {
            name: name.to_owned(),
            pubkey: pentimento_core::encode_signing_public_key_armored(&key(seed).public_key()),
            notify_only,
            tools: tools.iter().map(|t| (*t).to_owned()).collect(),
        }
    }

    fn fp(seed: u8) -> String {
        format_fingerprint(&key(seed).public_key().fingerprint())
    }

    #[test]
    fn approver_items_present() {
        let mut p = global(vec![
            ("gh", tool(Some(PresetName::Gh), HomeMode::Isolated)),
            ("glab", tool(Some(PresetName::Gh), HomeMode::Isolated)),
        ]);
        p.approvers = vec![
            approver_entry("macbook", 1, false, &[]),
            approver_entry("telegram", 2, true, &["gh", "glab"]),
        ];
        let summary = semantic_summary_global(&p);
        for line in [
            format!("approvers.macbook.fingerprint = {}", fp(1)),
            "approvers.macbook.notify_only = false".to_owned(),
            "approvers.macbook.tools = []".to_owned(),
            format!("approvers.telegram.fingerprint = {}", fp(2)),
            "approvers.telegram.notify_only = true".to_owned(),
            "approvers.telegram.tools = [\"gh\", \"glab\"]".to_owned(),
        ] {
            assert!(summary.contains(&line), "missing {line}: {summary:#?}");
        }
        assert_eq!(
            summary
                .iter()
                .filter(|l| l.starts_with("approvers."))
                .count(),
            6
        );
    }

    #[test]
    fn approver_items_diff_add_change_remove() {
        let gh = || ("gh", tool(Some(PresetName::Gh), HomeMode::Isolated));
        let mut old = global(vec![gh()]);
        old.approvers = vec![
            approver_entry("keep", 1, true, &[]),
            approver_entry("gone", 2, false, &["gh"]),
        ];
        let mut new = global(vec![gh()]);
        new.approvers = vec![
            approver_entry("keep", 3, false, &["gh"]),
            approver_entry("added", 4, true, &[]),
        ];
        let diff = semantic_diff_global(Some(&old), &new);
        let preview = crate::commands::policy::format_preview(
            &semantic_summary_global(&new),
            &diff.lines,
            &diff.warnings,
        );
        for line in [
            format!("  + approvers.added.fingerprint = {}\n", fp(4)),
            "  + approvers.added.notify_only = true\n".to_owned(),
            "  + approvers.added.tools = []\n".to_owned(),
            format!(
                "  ~ approvers.keep.fingerprint = {} (was {})\n",
                fp(3),
                fp(1)
            ),
            "  ~ approvers.keep.notify_only = false (was true)\n".to_owned(),
            "  ~ approvers.keep.tools = [\"gh\"] (was [])\n".to_owned(),
            format!("  - approvers.gone.fingerprint = {}\n", fp(2)),
            "  - approvers.gone.notify_only = false\n".to_owned(),
            "  - approvers.gone.tools = [\"gh\"]\n".to_owned(),
        ] {
            assert!(preview.contains(&line), "missing {line:?} in:\n{preview}");
        }
        assert_eq!(
            semantic_diff_global(Some(&new), &new).lines,
            Vec::<String>::new()
        );
    }

    #[test]
    fn approver_warning_only_for_unscoped_approvers() {
        let mut p = global(vec![("gh", tool(Some(PresetName::Gh), HomeMode::Isolated))]);
        p.approvers = vec![
            approver_entry("open", 1, false, &[]),
            approver_entry("scoped", 2, false, &["gh"]),
            approver_entry("watcher", 3, true, &[]),
            approver_entry("watcher-scoped", 4, true, &["gh"]),
        ];
        let warnings = semantic_diff_global(None, &p).warnings;
        let approver_warnings: Vec<&String> = warnings
            .iter()
            .filter(|w| w.starts_with("approver "))
            .collect();
        assert_eq!(
            approver_warnings,
            vec![&"approver open can approve every tool".to_owned()]
        );
    }
}
