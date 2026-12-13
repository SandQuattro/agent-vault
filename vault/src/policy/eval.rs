//! Policy evaluation helpers.
//!
//! This module provides:
//!
//! - the glob matchers shared by policy validation and exec evaluation:
//!   [`glob_match_path`] (segment-wise path globs: `*` within one segment,
//!   `**` as a whole segment = zero or more segments), [`token_glob_match`]
//!   (argv token globs, `*` = any run of characters) and [`path_inside_glob`]
//!   ("is this path, or any ancestor of it, matched");
//! - project-manifest discovery ([`discover_manifest_dirs`]), signed manifest
//!   loading with anti-rollback ([`load_manifest`]) and the deterministic
//!   outer → inner merge of global rule, preset and manifests
//!   ([`effective_rules`]) — spec "Registered projects & multi-manifest
//!   discovery/merge (anti-stripping)".
//!
//! All matchers are iterative two-pointer matchers with a single backtrack
//! point, so crafted patterns with many `*` cannot trigger exponential
//! backtracking (worst case is `O(pattern * text)`).

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use pentimento_core::SigningPublicKey;

use crate::ipc::proto::{DenyCode, ExecMode, ExecRequest};
use crate::policy::presets::{is_forbidden_env_name, mode_c_rules, preset, CLIENT_ENV_BASE};
use crate::policy::schema::{
    effective_allow_prefixes, effective_sole_options, parse_project_manifest, EnvValue,
    GlobalPolicy, HomeMode, ManifestToolRule, ProjectManifest, ToolRule, MAX_MANIFEST_LEN,
};
use crate::policy::sign::{
    check_rollback, pair_digest, read_policy_pair, verify_policy_pair, PolicyScope, RollbackVerdict,
};
use crate::vault::store::{PolicyCounter, SCOPE_PROJECT_PREFIX};
use crate::{hex_lower, random_array, PvResult};

/// File name of a project manifest.
const MANIFEST_FILE: &str = ".pvault.toml";
/// File name of a project manifest signature.
const MANIFEST_SIG_FILE: &str = ".pvault.toml.sig";

/// Which broker mode an exec request arrived through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeKind {
    /// Mode H: host agent on `agent.sock`.
    HostH,
    /// Mode C: container agent on a workspace-pinned named socket.
    ContainerC,
}

/// A fail-closed policy denial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denial {
    pub code: DenyCode,
    pub message: String,
}

impl Denial {
    fn new(code: DenyCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// Inputs to [`discover_manifest_dirs`]. All paths are canonical host paths.
pub struct DiscoveryInput<'a> {
    pub mode: ModeKind,
    pub canonical_cwd: &'a Path,
    /// The socket's pinned workspace (Mode C only).
    pub canonical_workspace: Option<&'a Path>,
    pub user_home: &'a Path,
    /// Registered projects (`project:<dir>` counters in `vault.pv`).
    pub registered: &'a [PathBuf],
    /// Resolved argument path candidates.
    pub arg_paths: &'a [PathBuf],
    /// Whether `<dir>/.pvault.toml` exists (any file type).
    pub has_manifest: &'a dyn Fn(&Path) -> bool,
}

/// Result of loading one manifest directory.
#[derive(Debug, Clone)]
pub enum ManifestLoad {
    /// No manifest and the directory is not a registered project.
    Missing,
    /// Verified, rollback-checked and validated manifest.
    Present {
        manifest: ProjectManifest,
        version: u64,
        pair_digest: [u8; 32],
    },
}

/// The merged rule set an exec request is evaluated against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveRules {
    /// argv must match at least one prefix in EVERY set (intersection).
    pub allow_sets: Vec<Vec<Vec<String>>>,
    pub sole_options: Vec<String>,
    pub leading_options: Vec<String>,
    pub deny_prefixes: Vec<Vec<String>>,
    pub deny_options: Vec<String>,
    pub deny_tokens: Vec<String>,
    pub approve_prefixes: Vec<Vec<String>>,
    pub approve_tokens: Vec<String>,
    pub approve_tokens_ci: Vec<String>,
    pub path_exempt_prefixes: Vec<Vec<String>>,
    pub max_extra_positionals: Option<u32>,
    /// Rejects argv containing any [`SHELL_META`] substring.
    pub deny_shell_meta: bool,
    pub approve_all: bool,
    /// Global `[tools.X.env]` overridden by applicable manifests.
    pub env: BTreeMap<String, EnvValue>,
    pub preset_static_env: Vec<(String, String)>,
    pub immutable_env: Vec<(String, String)>,
    pub required_static_env: Vec<String>,
    pub getopt_long: bool,
    pub stdin_allowed: bool,
}

/// Component-wise "`ancestor` is `path` or one of its ancestors".
pub fn is_ancestor_or_self(ancestor: &Path, path: &Path) -> bool {
    path.starts_with(ancestor)
}

/// One segment of a path glob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seg<'a> {
    /// `**`: zero or more whole path segments.
    AnySegments,
    /// A single segment, possibly containing `*` wildcards.
    One(&'a [u8]),
}

/// Matches `path` against a slash-separated glob `pattern`, segment by
/// segment: a `**` segment matches zero or more whole segments, `*` inside a
/// segment matches any run of bytes within that segment (so a bare `*`
/// matches exactly one segment), and every other byte matches literally.
///
/// An absolute pattern only matches an absolute path and a relative pattern
/// only a relative one. Empty pattern segments (`//`, trailing `/`) are
/// ignored. Paths containing `.` or `..` components never match (callers pass
/// canonical paths; refusing non-normal components keeps `/a/**` from
/// matching `/a/../etc`).
pub fn glob_match_path(pattern: &str, path: &Path) -> bool {
    if pattern.starts_with('/') != path.has_root() {
        return false;
    }
    let pat: Vec<Seg<'_>> = pattern
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s == "**" {
                Seg::AnySegments
            } else {
                Seg::One(s.as_bytes())
            }
        })
        .collect();
    let mut segs: Vec<&[u8]> = Vec::new();
    for c in path.components() {
        match c {
            Component::RootDir => {}
            Component::Normal(s) => segs.push(s.as_encoded_bytes()),
            Component::Prefix(_) | Component::CurDir | Component::ParentDir => return false,
        }
    }
    // `Path::components` silently drops interior `.`; refuse them explicitly.
    if path
        .as_os_str()
        .as_encoded_bytes()
        .split(|&b| b == b'/')
        .any(|s| s == b".")
    {
        return false;
    }
    wildcard_match(
        &pat,
        &segs,
        |p| matches!(p, Seg::AnySegments),
        |p, s| match p {
            Seg::AnySegments => false,
            Seg::One(p) => bytes_glob_match(p, s),
        },
    )
}

/// Matches a single argv `token` against a `*` glob `pattern` (`*` matches
/// any run of characters, including none; no other metacharacters).
///
/// With `case_insensitive`, both sides are Unicode-lowercased before
/// matching.
pub fn token_glob_match(pattern: &str, token: &str, case_insensitive: bool) -> bool {
    if case_insensitive {
        bytes_glob_match(
            pattern.to_lowercase().as_bytes(),
            token.to_lowercase().as_bytes(),
        )
    } else {
        bytes_glob_match(pattern.as_bytes(), token.as_bytes())
    }
}

/// True when `path` itself or any of its ancestors matches `pattern` under
/// [`glob_match_path`] (i.e. `path` lies inside, or at, a matched directory).
pub fn path_inside_glob(pattern: &str, path: &Path) -> bool {
    path.ancestors()
        .filter(|a| !a.as_os_str().is_empty())
        .any(|a| glob_match_path(pattern, a))
}

/// Byte-wise `*` glob: `*` matches any run of bytes (including none).
fn bytes_glob_match(pattern: &[u8], text: &[u8]) -> bool {
    wildcard_match(pattern, text, |&c| c == b'*', |p, t| p == t)
}

/// Generic iterative wildcard matcher: elements of `pattern` for which
/// `is_star` holds match any run (including none) of `text` elements; every
/// other pattern element matches exactly one text element via `eq`.
///
/// Uses the classic greedy algorithm with a single backtrack point (the most
/// recent star), which is correct because every non-star element consumes
/// exactly one text element; runtime is `O(pattern.len() * text.len())`.
fn wildcard_match<P, T>(
    pattern: &[P],
    text: &[T],
    is_star: impl Fn(&P) -> bool,
    eq: impl Fn(&P, &T) -> bool,
) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    // (pattern index just after the last star, text index it resumes from).
    let mut star: Option<(usize, usize)> = None;
    while let Some(t) = text.get(ti) {
        match pattern.get(pi) {
            Some(p) if is_star(p) => {
                pi += 1;
                star = Some((pi, ti));
            }
            Some(p) if eq(p, t) => {
                pi += 1;
                ti += 1;
            }
            _ => match star {
                Some((sp, st)) => {
                    pi = sp;
                    ti = st + 1;
                    star = Some((sp, st + 1));
                }
                None => return false,
            },
        }
    }
    pattern
        .get(pi..)
        .is_some_and(|rest| rest.iter().all(is_star))
}

/// Upper bound of an upward walk from `start`: `home` when `start` lies
/// inside it, otherwise `/` (`None`).
fn walk_ceiling<'a>(start: &Path, home: &'a Path) -> Option<&'a Path> {
    is_ancestor_or_self(home, start).then_some(home)
}

/// True when `d` is at or below the walk ceiling.
fn within_ceiling(d: &Path, ceiling: Option<&Path>) -> bool {
    ceiling.is_none_or(|c| is_ancestor_or_self(c, d))
}

/// Sorts outer → inner (component count, then lexical) and deduplicates.
fn sort_outer_to_inner(dirs: &mut Vec<PathBuf>) {
    dirs.sort_by(|a, b| {
        a.components()
            .count()
            .cmp(&b.components().count())
            .then_with(|| a.cmp(b))
    });
    dirs.dedup();
}

/// Collects the manifest directories that apply to an exec request (spec
/// "Registered projects & multi-manifest discovery/merge"), outer → inner
/// (depth ascending, then lexical) and deduplicated.
///
/// - Mode H: every directory from `canonical_cwd` up to `$HOME` (or `/` when
///   outside `$HOME`) that has a manifest or is registered, plus every
///   registered project containing an argument path.
/// - Mode C: (a) registered host-side projects strictly above the workspace
///   (up to `$HOME`, or `/` when the workspace is outside `$HOME`), (b) every
///   directory in `[canonical_cwd ..= canonical_workspace]` that has a
///   manifest or is registered, (c) registered projects inside the workspace
///   containing an argument path. Without a workspace, the cwd stands in.
pub fn discover_manifest_dirs(input: &DiscoveryInput<'_>) -> Vec<PathBuf> {
    let is_registered = |d: &Path| input.registered.iter().any(|r| r == d);
    let applies = |d: &Path| is_registered(d) || (input.has_manifest)(d);
    let targets = |r: &Path| input.arg_paths.iter().any(|a| is_ancestor_or_self(r, a));
    let mut out: Vec<PathBuf> = Vec::new();
    match input.mode {
        ModeKind::HostH => {
            let ceiling = walk_ceiling(input.canonical_cwd, input.user_home);
            out.extend(
                input
                    .canonical_cwd
                    .ancestors()
                    .filter(|d| !d.as_os_str().is_empty())
                    .take_while(|d| within_ceiling(d, ceiling))
                    .filter(|d| applies(d))
                    .map(Path::to_path_buf),
            );
            out.extend(input.registered.iter().filter(|r| targets(r)).cloned());
        }
        ModeKind::ContainerC => {
            let ws = input.canonical_workspace.unwrap_or(input.canonical_cwd);
            let ceiling = walk_ceiling(ws, input.user_home);
            // (a) registered host-side ancestors strictly above the workspace.
            out.extend(
                input
                    .registered
                    .iter()
                    .filter(|r| {
                        r.as_path() != ws
                            && is_ancestor_or_self(r, ws)
                            && within_ceiling(r, ceiling)
                    })
                    .cloned(),
            );
            // (b) [cwd ..= workspace].
            out.extend(
                input
                    .canonical_cwd
                    .ancestors()
                    .filter(|d| !d.as_os_str().is_empty())
                    .take_while(|d| is_ancestor_or_self(ws, d))
                    .filter(|d| applies(d))
                    .map(Path::to_path_buf),
            );
            // (c) registered descendants targeted by an argument path.
            out.extend(
                input
                    .registered
                    .iter()
                    .filter(|r| is_ancestor_or_self(ws, r) && targets(r))
                    .cloned(),
            );
        }
    }
    sort_outer_to_inner(&mut out);
    out
}

/// Loads, verifies, rollback-checks and validates `<dir>/.pvault.toml`.
///
/// A missing pair is [`ManifestLoad::Missing`] unless `registered`, in which
/// case it is `manifest_missing`. Any unreadable / half-present pair (FIFO,
/// symlink, oversize, missing counterpart) or invalid signature or content is
/// `manifest_signature_invalid`; an older or swapped same-version pair is
/// `policy_rollback`. On success the [`RollbackVerdict`] tells the caller
/// whether to persist an advanced counter.
pub fn load_manifest(
    dir: &Path,
    global: &GlobalPolicy,
    vk: &SigningPublicKey,
    counter: Option<&PolicyCounter>,
    registered: bool,
) -> Result<(ManifestLoad, Option<RollbackVerdict>), Denial> {
    let scope = PolicyScope::Project(dir.to_path_buf());
    let invalid = |msg: String| Denial::new(DenyCode::ManifestSignatureInvalid, msg);
    let pair = read_policy_pair(
        &dir.join(MANIFEST_FILE),
        &dir.join(MANIFEST_SIG_FILE),
        MAX_MANIFEST_LEN,
    )
    .map_err(|e| invalid(e.message))?;
    let Some((file_bytes, sig_bytes)) = pair else {
        if registered {
            return Err(Denial::new(
                DenyCode::ManifestMissing,
                format!(
                    "registered project {} has no {MANIFEST_FILE} (use `pvault policy unpin --project` to remove it)",
                    dir.display()
                ),
            ));
        }
        return Ok((ManifestLoad::Missing, None));
    };
    let version =
        verify_policy_pair(vk, &scope, &file_bytes, &sig_bytes).map_err(|e| invalid(e.message))?;
    let digest = pair_digest(&file_bytes, &sig_bytes);
    let verdict = check_rollback(counter, version, &digest)
        .map_err(|e| Denial::new(DenyCode::PolicyRollback, e.message))?;
    let manifest = parse_project_manifest(&file_bytes, dir, global).map_err(|e| {
        invalid(format!(
            "{}: {}",
            dir.join(MANIFEST_FILE).display(),
            e.message
        ))
    })?;
    Ok((
        ManifestLoad::Present {
            manifest,
            version,
            pair_digest: digest,
        },
        Some(verdict),
    ))
}

/// Appends the items of `extra` not already in `into` (order-preserving union).
fn union_into<T: PartialEq + Clone>(into: &mut Vec<T>, extra: &[T]) {
    for x in extra {
        if !into.contains(x) {
            into.push(x.clone());
        }
    }
}

fn owned_strs(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

fn owned_prefixes(v: &[&[&str]]) -> Vec<Vec<String>> {
    v.iter().map(|p| owned_strs(p)).collect()
}

fn owned_pairs(v: &[(&str, &str)]) -> Vec<(String, String)> {
    v.iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn min_opt(a: Option<u32>, b: Option<u32>) -> Option<u32> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, None) => x,
        (None, y) => y,
    }
}

/// Merges the global rule for `tool`, its preset (plus Mode C extras) and
/// the applicable manifests (spec "Deterministic merge (outer → inner)"):
/// `deny_*` / `approve_*` are unioned, `allow_prefixes` / `sole_options` /
/// `leading_options` intersected, `approve_all` ORed, `max_extra_positionals`
/// takes the minimum.
///
/// Manifest `env` overrides the global `env`. Between manifests, a binding
/// in a descendant directory overrides one in its ancestor; two bindings of
/// the same key in directories where neither contains the other (siblings)
/// must agree, otherwise `ambiguous_project_manifest`. The env result is
/// independent of the order of `manifests`.
pub fn effective_rules(
    tool: &str,
    rule: &ToolRule,
    mode: ModeKind,
    manifests: &[(PathBuf, &ManifestToolRule)],
) -> Result<EffectiveRules, Denial> {
    let p = rule.preset.map(preset);
    let a = &rule.args;
    let mut r = EffectiveRules {
        allow_sets: vec![effective_allow_prefixes(rule)],
        sole_options: effective_sole_options(rule),
        leading_options: if a.leading_options.is_empty() {
            p.map(|p| owned_strs(p.leading_options)).unwrap_or_default()
        } else {
            a.leading_options.clone()
        },
        deny_prefixes: a.deny_prefixes.clone(),
        deny_options: a.deny_options.clone(),
        deny_tokens: a.deny_tokens.clone(),
        approve_prefixes: a.approve_prefixes.clone(),
        approve_tokens: a.approve_tokens.clone(),
        approve_tokens_ci: a.approve_tokens_ci.clone(),
        path_exempt_prefixes: a.path_exempt_prefixes.clone(),
        max_extra_positionals: min_opt(
            a.max_extra_positionals,
            p.and_then(|p| p.max_extra_positionals),
        ),
        deny_shell_meta: a.deny_shell_meta,
        approve_all: rule.approve_all,
        env: rule.env.clone(),
        preset_static_env: p.map(|p| owned_pairs(p.static_env)).unwrap_or_default(),
        immutable_env: p.map(|p| owned_pairs(p.immutable_env)).unwrap_or_default(),
        required_static_env: p
            .map(|p| owned_strs(p.required_static_env))
            .unwrap_or_default(),
        getopt_long: p.is_some_and(|p| p.getopt_long),
        stdin_allowed: rule.stdin && !p.is_some_and(|p| p.force_stdin_false),
    };
    if let Some(p) = p {
        union_into(&mut r.deny_prefixes, &owned_prefixes(p.deny_prefixes));
        union_into(&mut r.deny_options, &owned_strs(p.deny_options));
        union_into(&mut r.deny_tokens, &owned_strs(p.deny_tokens));
        union_into(&mut r.approve_prefixes, &owned_prefixes(p.approve_prefixes));
        union_into(&mut r.approve_tokens_ci, &owned_strs(p.approve_tokens_ci));
        union_into(
            &mut r.path_exempt_prefixes,
            &owned_prefixes(p.path_exempt_prefixes),
        );
    }
    if let (ModeKind::ContainerC, Some(name)) = (mode, rule.preset) {
        let c = mode_c_rules(name, rule.allow_git_workspace);
        union_into(&mut r.deny_options, &owned_strs(&c.extra_deny_options));
        let deny: Vec<Vec<String>> = c
            .extra_deny_prefixes
            .iter()
            .map(|p| owned_strs(p))
            .collect();
        union_into(&mut r.deny_prefixes, &deny);
        let extra: Vec<Vec<String>> = c
            .extra_approve_prefixes
            .iter()
            .map(|p| owned_strs(p))
            .collect();
        union_into(&mut r.approve_prefixes, &extra);
        union_into(&mut r.immutable_env, &owned_pairs(&c.immutable_env));
        union_into(
            &mut r.required_static_env,
            &owned_strs(&c.required_static_env),
        );
    }

    // Every manifest binding per env key, with the directory that made it.
    let mut bindings: BTreeMap<&str, Vec<(&Path, &EnvValue)>> = BTreeMap::new();
    for (dir, m) in manifests {
        let ma = &m.args;
        union_into(&mut r.deny_prefixes, &ma.deny_prefixes);
        union_into(&mut r.deny_options, &ma.deny_options);
        union_into(&mut r.deny_tokens, &ma.deny_tokens);
        union_into(&mut r.approve_prefixes, &ma.approve_prefixes);
        union_into(&mut r.approve_tokens, &ma.approve_tokens);
        union_into(&mut r.approve_tokens_ci, &ma.approve_tokens_ci);
        if !ma.allow_prefixes.is_empty() {
            r.allow_sets.push(ma.allow_prefixes.clone());
        }
        if let Some(sole) = &ma.sole_options {
            r.sole_options.retain(|o| sole.contains(o));
        }
        if let Some(lead) = &ma.leading_options {
            r.leading_options.retain(|o| lead.contains(o));
        }
        r.approve_all |= m.approve_all;
        r.max_extra_positionals = min_opt(r.max_extra_positionals, ma.max_extra_positionals);
        for (k, v) in &m.env {
            bindings
                .entry(k.as_str())
                .or_default()
                .push((dir.as_path(), v));
        }
    }
    for (key, all) in bindings {
        // Leaves: bindings not overridden by a binding in a strict descendant.
        let leaves: Vec<(&Path, &EnvValue)> = all
            .iter()
            .filter(|(d, _)| !all.iter().any(|(o, _)| o != d && is_ancestor_or_self(d, o)))
            .copied()
            .collect();
        let Some(&(first_dir, first)) = leaves.first() else {
            continue;
        };
        if let Some(&(other_dir, _)) = leaves.iter().find(|(_, v)| *v != first) {
            return Err(Denial::new(
                DenyCode::AmbiguousProjectManifest,
                format!(
                    "tools.{tool}.env.{key}: conflicting bindings in sibling manifests {} and {}",
                    first_dir.display(),
                    other_dir.display()
                ),
            ));
        }
        r.env.insert(key.to_owned(), first.clone());
    }
    Ok(r)
}

// ---- argument rules (spec step 7 "Arguments") ----

/// Maximum number of argv tokens [`check_args`] accepts.
pub const MAX_ARGV_TOKENS: usize = 1024;
/// Maximum total bytes across all argv tokens [`check_args`] accepts.
pub const MAX_ARGV_BYTES: usize = 262_144;
/// Substrings rejected with `shell_meta_denied` when `deny_shell_meta` is set:
/// command substitution (`` ` ``, `$(`), parameter expansion (`${`) and line
/// breaks. It is not a shell-injection filter: tools run without a shell, and
/// `;`, `|`, `&`, `>`, quotes pass through.
pub const SHELL_META: [&str; 5] = ["`", "$(", "${", "\n", "\r"];

/// Outcome of a successful [`check_args`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArgVerdict {
    /// `Some("<rule kind>: <rule text>")` when an approval rule matched.
    pub approval: Option<String>,
    /// Length of the longest matched allow prefix (1 for a sole option).
    pub matched_prefix_len: usize,
}

/// The tokens before the first token starting with `-`.
pub fn leading_path(argv: &[String]) -> Vec<&str> {
    argv.iter()
        .map(String::as_str)
        .take_while(|t| !t.starts_with('-'))
        .collect()
}

/// Fail-closed positional sequence: every token not starting with `-`, plus
/// every token after the first `--` (which itself is excluded). A token
/// following a flag is never skipped as that flag's value, so boolean-flag
/// smuggling (`gh pr --web merge`) cannot hide a subcommand.
pub fn non_flag_seq(argv: &[String]) -> Vec<&str> {
    let mut out = Vec::new();
    let mut after_dd = false;
    for t in argv {
        if after_dd {
            out.push(t.as_str());
        } else if t == "--" {
            after_dd = true;
        } else if !t.starts_with('-') {
            out.push(t.as_str());
        }
    }
    out
}

/// True when `tokens` starts with `prefix`, each prefix element being a
/// case-sensitive [`token_glob_match`] glob.
pub fn prefix_matches(prefix: &[String], tokens: &[&str]) -> bool {
    tokens.len() >= prefix.len()
        && prefix
            .iter()
            .zip(tokens)
            .all(|(p, t)| token_glob_match(p, t, false))
}

/// Anchored ordered subsequence: `prefix[0]` matches `seq[0]` and the rest
/// of `prefix` appears, in order, as a (not necessarily contiguous)
/// subsequence of `seq[1..]`. Empty `prefix` or `seq` never matches.
pub fn anchored_subseq_matches(prefix: &[String], seq: &[&str]) -> bool {
    let (Some((first, rest)), Some((head, tail))) = (prefix.split_first(), seq.split_first())
    else {
        return false;
    };
    if !token_glob_match(first, head, false) {
        return false;
    }
    // Greedy earliest match is optimal for an ordered subsequence.
    let mut it = tail.iter();
    rest.iter()
        .all(|p| it.any(|t| token_glob_match(p, t, false)))
}

/// Whether flag `token` hits the `deny_options` entry `deny`.
///
/// - Long `--opt`: the token's option name (text before `=`) equals it, or
///   is a prefix abbreviation of it at least 2 characters long (1 with
///   `getopt_long`) — unless that name is exactly one of the `allowed`
///   options.
/// - Short `-x`: the token is single-dash and `x` is its first character
///   (`-x`, `-xVAL`, `-x=VAL`, `-x/path`) or appears anywhere in its leading
///   ASCII-alphanumeric cluster (bundled `-Xhevil`).
/// - Single-dash multi-character `-opt`: the token starts with it.
///
/// Matching is case-sensitive. Non-flag tokens (`-`, `--`, or not starting
/// with `-`) never match.
pub fn deny_option_matches(deny: &str, token: &str, getopt_long: bool, allowed: &[String]) -> bool {
    if !token.starts_with('-') || token == "-" || token == "--" {
        return false;
    }
    if let Some(deny_name) = deny.strip_prefix("--") {
        let Some(body) = token.strip_prefix("--") else {
            return false;
        };
        if deny_name.is_empty() {
            return false;
        }
        let name = body.split_once('=').map_or(body, |(n, _)| n);
        if name == deny_name {
            return true;
        }
        if allowed.iter().any(|a| a.strip_prefix("--") == Some(name)) {
            return false;
        }
        let min_len = if getopt_long { 1 } else { 2 };
        name.len() >= min_len && deny_name.starts_with(name)
    } else if let Some(deny_short) = deny.strip_prefix('-') {
        let Some(body) = token.strip_prefix('-') else {
            return false;
        };
        if body.starts_with('-') {
            return false;
        }
        let mut chars = deny_short.chars();
        match (chars.next(), chars.next()) {
            (None, _) => false,
            (Some(c), None) => {
                body.starts_with(c)
                    || body
                        .chars()
                        .take_while(char::is_ascii_alphanumeric)
                        .any(|x| x == c)
            }
            (Some(_), Some(_)) => token.starts_with(deny),
        }
    } else {
        false
    }
}

/// Longest matched prefix when `tokens` matches at least one (non-empty)
/// prefix of EVERY allow set; `None` when any set (or the list of sets) has
/// no match.
fn match_allow_sets(sets: &[Vec<Vec<String>>], tokens: &[&str]) -> Option<usize> {
    if sets.is_empty() {
        return None;
    }
    let mut best = 0;
    for set in sets {
        let len = set
            .iter()
            .filter(|p| !p.is_empty() && prefix_matches(p, tokens))
            .map(Vec::len)
            .max()?;
        best = best.max(len);
    }
    Some(best)
}

fn arg_denied(message: impl Into<String>) -> Denial {
    Denial::new(DenyCode::ArgDenied, message)
}

/// Evaluates spec step 7 "Arguments" (minus path containment) and step 8's
/// argument-based approval triggers. First failure wins, in this order:
/// token count / total bytes / NUL; empty argv; `sole_options` or
/// `allow_prefixes` (incl. option-led `leading_options` and their
/// `max_extra_positionals`); `deny_prefixes`; `deny_options`; `deny_tokens`;
/// `deny_shell_meta` (command substitution, `${` parameter expansion and line
/// breaks, `shell_meta_denied`); `max_extra_positionals`.
///
/// `deny_options` inspects every flag token, including tokens after `--`:
/// a value-taking option may consume the `--` itself (pflag, GNU getopt
/// required arguments), after which the tool parses later tokens as options
/// again, so stopping at `--` would be fail-open.
///
/// Denial messages name the rule that matched, never the argument text.
pub fn check_args(rules: &EffectiveRules, argv: &[String]) -> Result<ArgVerdict, Denial> {
    if argv.len() > MAX_ARGV_TOKENS {
        return Err(arg_denied(format!(
            "too many argument tokens (max {MAX_ARGV_TOKENS})"
        )));
    }
    if argv.iter().map(String::len).sum::<usize>() > MAX_ARGV_BYTES {
        return Err(arg_denied(format!(
            "arguments exceed {MAX_ARGV_BYTES} bytes"
        )));
    }
    if let Some(i) = argv.iter().position(|t| t.contains('\0')) {
        return Err(arg_denied(format!("argument {i} contains NUL")));
    }
    let Some(first) = argv.first() else {
        return Err(arg_denied("empty argv"));
    };

    let lp = leading_path(argv);
    let nfs = non_flag_seq(argv);
    let option_led = !rules.leading_options.is_empty();
    let matched_prefix_len = if argv.len() == 1 && rules.sole_options.contains(first) {
        1
    } else if !option_led {
        if first.starts_with('-') {
            return Err(arg_denied(
                "first argument must be a subcommand, not an option",
            ));
        }
        match_allow_sets(&rules.allow_sets, &lp)
            .ok_or_else(|| arg_denied("arguments do not match allow_prefixes"))?
    } else {
        // Option-led tool: `--opt=value` or `-o value` / `--opt value`.
        let (head, value, tail) = match first.strip_prefix("--").and_then(|_| first.split_once('='))
        {
            Some((head, value)) => (head, value, &argv[1..]),
            None => match argv.get(1) {
                Some(value) => (first.as_str(), value.as_str(), &argv[2..]),
                None => {
                    return Err(arg_denied(format!(
                        "leading option {first} requires a value"
                    )))
                }
            },
        };
        if !rules.leading_options.iter().any(|o| o == head) {
            return Err(arg_denied("first argument must be one of leading_options"));
        }
        let len = match_allow_sets(&rules.allow_sets, &[head, value])
            .ok_or_else(|| arg_denied("arguments do not match allow_prefixes"))?;
        if let Some(max) = rules.max_extra_positionals {
            if non_flag_seq(tail).len() > max as usize {
                return Err(arg_denied(format!(
                    "too many positional arguments (max_extra_positionals = {max})"
                )));
            }
        }
        len
    };

    if let Some(dp) = rules
        .deny_prefixes
        .iter()
        .find(|dp| prefix_matches(dp, &lp) || anchored_subseq_matches(dp, &nfs))
    {
        return Err(arg_denied(format!("deny_prefixes: {}", dp.join(" "))));
    }

    let allowed: Vec<String> = rules
        .sole_options
        .iter()
        .chain(&rules.leading_options)
        .cloned()
        .collect();
    for tok in argv {
        if let Some(d) = rules
            .deny_options
            .iter()
            .find(|d| deny_option_matches(d, tok, rules.getopt_long, &allowed))
        {
            return Err(arg_denied(format!("deny_options: {d}")));
        }
    }

    for tok in argv {
        if let Some(pat) = rules
            .deny_tokens
            .iter()
            .find(|pat| token_glob_match(pat, tok, false))
        {
            return Err(arg_denied(format!("deny_tokens: {pat}")));
        }
    }

    if rules.deny_shell_meta {
        if let Some(meta) = SHELL_META
            .iter()
            .find(|m| argv.iter().any(|t| t.contains(**m)))
        {
            return Err(Denial::new(
                DenyCode::ShellMetaDenied,
                format!("shell metacharacter {meta:?} in arguments"),
            ));
        }
    }

    if !option_led {
        if let Some(max) = rules.max_extra_positionals {
            if nfs.len().saturating_sub(matched_prefix_len) > max as usize {
                return Err(arg_denied(format!(
                    "too many positional arguments (max_extra_positionals = {max})"
                )));
            }
        }
    }

    let any_token = |pat: &str, ci: bool| argv.iter().any(|t| token_glob_match(pat, t, ci));
    let approval = if rules.approve_all {
        Some("approve_all: true".to_owned())
    } else if let Some(ap) = rules
        .approve_prefixes
        .iter()
        .find(|ap| prefix_matches(ap, &lp) || anchored_subseq_matches(ap, &nfs))
    {
        Some(format!("approve_prefix: {}", ap.join(" ")))
    } else if let Some(pat) = rules.approve_tokens.iter().find(|p| any_token(p, false)) {
        Some(format!("approve_token: {pat}"))
    } else {
        rules
            .approve_tokens_ci
            .iter()
            .find(|p| any_token(p, true))
            .map(|pat| format!("approve_token_ci: {pat}"))
    };

    Ok(ArgVerdict {
        approval,
        matched_prefix_len,
    })
}

// ---- path containment (spec step 7 "Path, `..`, and symlink containment") ----

/// Substrings that deny an argv token outright (`path_token_denied`), in
/// addition to `$PVAULT_HOME` (raw and canonical).
pub const PATH_SUBSTRING_DENY: [&str; 4] = ["/proc/", "/sys/", "/dev/fd", "/dev/stdin"];
/// Maximum number of symlinks followed while resolving one path candidate.
pub const MAX_SYMLINK_HOPS: usize = 16;
/// Upper bound on the total bytes of distinct path candidates derived from
/// one argv token. Exceeding it is `path_token_denied` (fail closed).
const MAX_CANDIDATE_BYTES: usize = 256 * MAX_ARGV_BYTES;
/// Destinations no path candidate may enter, besides `$PVAULT_HOME`.
const FORBIDDEN_ROOTS: [&str; 3] = ["/proc", "/sys", "/dev"];

/// Where and how path candidates are resolved.
pub struct PathContext<'a> {
    pub mode: ModeKind,
    /// Canonical host cwd (`canonical_host_cwd`); relative candidates
    /// resolve against it.
    pub canonical_cwd: &'a Path,
    /// The socket's pinned workspace (Mode C containment; ignored in Mode H).
    pub canonical_workspace: Option<&'a Path>,
    /// `$HOME` (Mode H `~` expansion).
    pub user_home: &'a Path,
    pub pvault_home: &'a Path,
}

fn path_denied(message: impl Into<String>) -> Denial {
    Denial::new(DenyCode::PathTokenDenied, message)
}

/// `s` without the ASCII-case-insensitive `prefix`.
fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let n = prefix.len();
    // `prefix` is ASCII, so a case-insensitive match ends on a char boundary.
    (s.len() >= n && s.as_bytes()[..n].eq_ignore_ascii_case(prefix.as_bytes())).then(|| &s[n..])
}

/// One unwrap step of a candidate: leading `@`; case-insensitive
/// `file://localhost` / `fileb://localhost` (keeping the following `/`);
/// `file://` / `fileb://`; `file:` / `fileb:` followed by `/` (keeping the
/// `/`). As a fail-closed superset of the spec, `file:` / `fileb:` followed
/// by anything else (`file:../x`, `file:~/x`) is stripped too, and for
/// `file://localhost…` the plain `file://` strip is also produced.
fn unwrap_steps(c: &str) -> [Option<&str>; 2] {
    if let Some(rest) = c.strip_prefix('@') {
        return [Some(rest), None];
    }
    for scheme in ["file:", "fileb:"] {
        if let Some(rest) = strip_prefix_ci(c, scheme) {
            return match rest.strip_prefix("//") {
                Some(authority) => [strip_prefix_ci(authority, "localhost"), Some(authority)],
                None => [Some(rest), None],
            };
        }
    }
    [None, None]
}

/// All distinct non-empty path candidates of `token`, in discovery order
/// (the full token first), and whether [`MAX_CANDIDATE_BYTES`] cut the set
/// short. Every candidate is a substring of `token`.
///
/// The set is closed under: the substring after every `=`; the glued
/// short-flag tail (`-<ascii alnum><rest>` → `<rest>`); comma-separated
/// parts; and the unwrap steps of [`unwrap_steps`] (iterated to a fixed
/// point).
fn collect_candidates(token: &str) -> (Vec<&str>, bool) {
    let mut out: Vec<&str> = Vec::new();
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut bytes = 0usize;
    if !token.is_empty() {
        seen.insert(token);
        bytes += token.len();
        out.push(token);
    }
    let mut overflow = bytes > MAX_CANDIDATE_BYTES;
    let mut i = 0;
    while i < out.len() && !overflow {
        let c = out[i];
        i += 1;
        let mut children: Vec<&str> = Vec::new();
        children.extend(c.match_indices('=').map(|(j, _)| &c[j + 1..]));
        let b = c.as_bytes();
        if b.len() > 2 && b[0] == b'-' && b[1].is_ascii_alphanumeric() {
            // Byte 1 is ASCII, so index 2 is a char boundary.
            children.push(&c[2..]);
        }
        if c.contains(',') {
            children.extend(c.split(','));
        }
        children.extend(unwrap_steps(c).into_iter().flatten());
        for child in children {
            if child.is_empty() || !seen.insert(child) {
                continue;
            }
            bytes += child.len();
            if bytes > MAX_CANDIDATE_BYTES {
                overflow = true;
                break;
            }
            out.push(child);
        }
    }
    (out, overflow)
}

/// Path candidates of one argv token (spec step 7): the full token, the
/// substring after every `=`, the glued short-flag tail, comma-separated
/// parts, and every iteratively unwrapped form (`@`, `file://localhost`,
/// `fileb://localhost`, `file://`, `fileb://`, `file:`, `fileb:`;
/// case-insensitive schemes). Deduplicated, empty strings dropped, in
/// deterministic discovery order with the full token first.
///
/// For pathological tokens the list is truncated at an internal byte budget;
/// [`check_path_tokens`] denies such tokens instead.
pub fn path_candidates(token: &str) -> Vec<String> {
    collect_candidates(token)
        .0
        .into_iter()
        .map(str::to_owned)
        .collect()
}

/// Component-wise, ASCII-case-insensitive "`path` is `root` or below it"
/// (case-insensitive so `/DEV/fd` or `~/.PVAULT` on a case-insensitive
/// file system cannot slip past; on Linux it can only over-deny).
fn under_ci(root: &Path, path: &Path) -> bool {
    let mut pc = path.components();
    root.components().all(|rc| {
        pc.next().is_some_and(|c| {
            c.as_os_str()
                .as_encoded_bytes()
                .eq_ignore_ascii_case(rc.as_os_str().as_encoded_bytes())
        })
    })
}

/// `/proc`, `/sys`, `/dev`, raw `$PVAULT_HOME` and (when it resolves)
/// canonical `$PVAULT_HOME`.
fn forbidden_roots(ctx: &PathContext<'_>) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = FORBIDDEN_ROOTS.iter().map(PathBuf::from).collect();
    roots.push(ctx.pvault_home.to_path_buf());
    if let Ok(c) = std::fs::canonicalize(ctx.pvault_home) {
        if !roots.contains(&c) {
            roots.push(c);
        }
    }
    roots
}

fn enters_forbidden(roots: &[PathBuf], path: &Path) -> bool {
    roots.iter().any(|r| under_ci(r, path))
}

/// Immediate substring deny: `PATH_SUBSTRING_DENY` or `$PVAULT_HOME` (raw or
/// canonical), ASCII-case-insensitively. Every path candidate is a
/// substring of its token, so checking the token covers all candidates.
fn substring_denied(roots: &[PathBuf], token: &str) -> Option<&'static str> {
    let lower = token.to_ascii_lowercase();
    if PATH_SUBSTRING_DENY.iter().any(|s| lower.contains(s)) {
        return Some("argument references /proc, /sys or /dev");
    }
    // roots[FORBIDDEN_ROOTS.len()..] are the raw and canonical $PVAULT_HOME.
    let pv_hit = roots[FORBIDDEN_ROOTS.len()..].iter().any(|pv| {
        pv.to_str()
            .is_some_and(|s| lower.contains(&s.to_ascii_lowercase()))
    });
    pv_hit.then_some("argument references $PVAULT_HOME")
}

/// What the walker knows about the current prefix.
#[derive(Clone, Copy, PartialEq, Eq)]
enum WalkKind {
    Dir,
    NonDir,
    Missing,
}

enum WalkStep {
    Root,
    Up,
    Name(std::ffi::OsString),
}

fn push_components_front(
    queue: &mut std::collections::VecDeque<WalkStep>,
    path: &Path,
) -> Result<(), Denial> {
    let mut steps = Vec::new();
    for c in path.components() {
        match c {
            Component::Prefix(_) => return Err(path_denied("unsupported path prefix")),
            Component::RootDir => steps.push(WalkStep::Root),
            Component::CurDir => {}
            Component::ParentDir => steps.push(WalkStep::Up),
            Component::Normal(n) => steps.push(WalkStep::Name(n.to_owned())),
        }
    }
    for s in steps.into_iter().rev() {
        queue.push_front(s);
    }
    Ok(())
}

/// Resolves absolute `path` component by component from `/`: existing
/// prefixes are inspected with `symlink_metadata`, symlinks are followed via
/// `read_link` (relative targets against the link's directory, at most
/// [`MAX_SYMLINK_HOPS`] hops, dangling targets included), `..` over an
/// existing directory goes to its real parent, and once a component is
/// missing (or not a directory) the rest is appended lexically — where any
/// `..` is denied. Entering a forbidden root at any point is denied.
fn walk_resolve(path: &Path, roots: &[PathBuf]) -> Result<PathBuf, Denial> {
    if !path.is_absolute() {
        return Err(path_denied("path does not resolve to an absolute path"));
    }
    let mut queue = std::collections::VecDeque::new();
    push_components_front(&mut queue, path)?;
    let mut cur = PathBuf::from("/");
    let mut kind = WalkKind::Dir;
    let mut hops = 0usize;
    while let Some(step) = queue.pop_front() {
        match step {
            WalkStep::Root => {
                cur = PathBuf::from("/");
                kind = WalkKind::Dir;
            }
            WalkStep::Up => {
                if kind != WalkKind::Dir {
                    return Err(path_denied(
                        "`..` after a non-existent or non-directory path component",
                    ));
                }
                cur.pop();
            }
            WalkStep::Name(name) => {
                cur.push(&name);
                if kind != WalkKind::Dir {
                    kind = WalkKind::Missing;
                } else {
                    match std::fs::symlink_metadata(&cur) {
                        Ok(md) if md.file_type().is_symlink() => {
                            hops += 1;
                            if hops > MAX_SYMLINK_HOPS {
                                return Err(path_denied(format!(
                                    "more than {MAX_SYMLINK_HOPS} symlinks (loop?)"
                                )));
                            }
                            let target = std::fs::read_link(&cur)
                                .map_err(|_| path_denied("cannot read symlink"))?;
                            if target.as_os_str().is_empty() {
                                return Err(path_denied("empty symlink target"));
                            }
                            cur.pop();
                            push_components_front(&mut queue, &target)?;
                        }
                        Ok(md) => {
                            kind = if md.is_dir() {
                                WalkKind::Dir
                            } else {
                                WalkKind::NonDir
                            };
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                            ) =>
                        {
                            kind = WalkKind::Missing;
                        }
                        Err(_) => return Err(path_denied("cannot inspect path")),
                    }
                }
            }
        }
        if enters_forbidden(roots, &cur) {
            return Err(path_denied("path enters /proc, /sys, /dev or $PVAULT_HOME"));
        }
    }
    Ok(cur)
}

fn resolve_with(
    ctx: &PathContext<'_>,
    roots: &[PathBuf],
    candidate: &str,
) -> Result<PathBuf, Denial> {
    let mode_c = ctx.mode == ModeKind::ContainerC;
    if candidate.contains('\0') {
        return Err(path_denied("path contains NUL"));
    }
    let path = if let Some(rest) = candidate.strip_prefix('~') {
        if mode_c {
            return Err(path_denied("`~` paths are not allowed in container mode"));
        }
        let rest = if rest.is_empty() {
            rest
        } else if let Some(r) = rest.strip_prefix('/') {
            r.trim_start_matches('/')
        } else {
            return Err(path_denied("`~user` paths are not allowed"));
        };
        if !ctx.user_home.is_absolute() {
            return Err(path_denied("$HOME is not absolute"));
        }
        ctx.user_home.join(rest)
    } else {
        if mode_c && candidate.starts_with('/') {
            return Err(path_denied(
                "container-absolute path; use a workspace-relative path",
            ));
        }
        if mode_c
            && Path::new(candidate)
                .components()
                .any(|c| c == Component::ParentDir)
        {
            return Err(path_denied("`..` is not allowed in container mode"));
        }
        ctx.canonical_cwd.join(candidate)
    };
    let resolved = walk_resolve(&path, roots)?;
    if mode_c {
        let inside = ctx
            .canonical_workspace
            .is_some_and(|ws| is_ancestor_or_self(ws, &resolved));
        if !inside {
            return Err(path_denied("path resolves outside the workspace"));
        }
    }
    Ok(resolved)
}

/// Resolves one (already unwrapped) path candidate per spec step 7:
///
/// - `~` / `~/…`: denied in Mode C; expanded against `user_home` in Mode H.
///   `~user…` is denied in both modes.
/// - Mode C: any `/`-prefixed candidate and any `..` component is denied.
/// - Relative candidates resolve against `canonical_cwd`; symlinks are
///   followed (at most [`MAX_SYMLINK_HOPS`], dangling targets included),
///   `..` in the non-existent tail is denied.
/// - Entering `/proc`, `/sys`, `/dev` or `$PVAULT_HOME` (raw or canonical)
///   is denied; in Mode C the result must lie inside `canonical_workspace`.
///
/// Every failure is `path_token_denied`; messages never echo the candidate.
pub fn resolve_candidate(ctx: &PathContext<'_>, candidate: &str) -> Result<PathBuf, Denial> {
    resolve_with(ctx, &forbidden_roots(ctx), candidate)
}

/// Step 3a: resolved host paths of every argv path candidate, for manifest
/// discovery. Candidates that fail to resolve are skipped; the result is
/// deduplicated in first-seen order.
pub fn preextract_arg_paths(ctx: &PathContext<'_>, argv: &[String]) -> Vec<PathBuf> {
    let roots = forbidden_roots(ctx);
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for tok in argv {
        for cand in collect_candidates(tok).0 {
            if let Ok(p) = resolve_with(ctx, &roots, cand) {
                if seen.insert(p.clone()) {
                    out.push(p);
                }
            }
        }
    }
    out
}

/// Whether `argv[k]` is exempt from the Mode C leading-`/` denial (spec
/// conditions (a)–(d)): (a) a `path_exempt_prefixes` entry matched,
/// (b) `argv[k]` does not start with `-`, (c) `k > 0` and `argv[k-1]` does
/// not start with `-` unless it is exactly `--`, and (d) `argv[k]` contains
/// none of `=`, `@`, `file:`, `fileb:` (case-insensitive) or `..`.
pub fn is_path_exempt(argv: &[String], k: usize, exempt_prefix_matched: bool) -> bool {
    let Some(tok) = argv.get(k) else {
        return false;
    };
    if !exempt_prefix_matched || k == 0 || tok.starts_with('-') {
        return false;
    }
    let prev = &argv[k - 1];
    if prev.starts_with('-') && prev != "--" {
        return false;
    }
    let lower = tok.to_ascii_lowercase();
    !["=", "@", "file:", "fileb:", ".."]
        .iter()
        .any(|s| lower.contains(s))
}

/// Spec step 7 "Path, `..`, and symlink containment" over every argv token:
/// the immediate substring deny (all tokens, exempt ones included), then
/// [`resolve_candidate`] for every candidate — except that in Mode C the
/// `/`-prefixed candidates of a [`is_path_exempt`] token (API endpoints
/// such as `gh api /user`) are only checked lexically against `/proc`,
/// `/sys`, `/dev` and `$PVAULT_HOME`. First failure is `path_token_denied`.
pub fn check_path_tokens(
    ctx: &PathContext<'_>,
    rules: &EffectiveRules,
    argv: &[String],
) -> Result<(), Denial> {
    let roots = forbidden_roots(ctx);
    let lp = leading_path(argv);
    let exempt_prefix_matched = rules
        .path_exempt_prefixes
        .iter()
        .any(|p| !p.is_empty() && prefix_matches(p, &lp));
    let at = |k: usize, d: Denial| path_denied(format!("argument {k}: {}", d.message));
    for (k, tok) in argv.iter().enumerate() {
        if let Some(why) = substring_denied(&roots, tok) {
            return Err(path_denied(format!("argument {k}: {why}")));
        }
        let (cands, overflow) = collect_candidates(tok);
        if overflow {
            return Err(path_denied(format!(
                "argument {k}: too many path candidates"
            )));
        }
        let exempt =
            ctx.mode == ModeKind::ContainerC && is_path_exempt(argv, k, exempt_prefix_matched);
        for cand in cands {
            if exempt && cand.starts_with('/') {
                if enters_forbidden(&roots, Path::new(cand)) {
                    return Err(path_denied(format!(
                        "argument {k}: path enters /proc, /sys, /dev or $PVAULT_HOME"
                    )));
                }
                continue;
            }
            resolve_with(ctx, &roots, cand).map_err(|d| at(k, d))?;
        }
    }
    Ok(())
}

// ---- evaluation pipeline (spec steps 2–8, T4.4) ----

/// Which socket an exec request arrived on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SocketScope {
    /// Mode H `agent.sock`.
    Host,
    /// Mode C workspace-pinned named socket.
    Named {
        name: String,
        workspace: PathBuf,
        container_root: PathBuf,
        tools: Vec<String>,
    },
}

/// Everything [`evaluate`] needs besides the request.
pub struct EvalEnv<'a> {
    pub scope: &'a SocketScope,
    pub peer_cwd: Option<&'a Path>,
    pub user_home: &'a Path,
    pub pvault_home: &'a Path,
    pub global: &'a GlobalPolicy,
    pub vk: &'a SigningPublicKey,
    pub counters: &'a [PolicyCounter],
}

/// A fully evaluated, allowed (possibly approval-gated) exec request.
#[derive(Debug, Clone)]
pub struct ExecPlan {
    pub exec_id: String,
    pub tool: String,
    pub rule: ToolRule,
    pub rules: EffectiveRules,
    pub argv: Vec<String>,
    pub canonical_cwd: PathBuf,
    pub canonical_workspace: PathBuf,
    pub mode: ModeKind,
    pub client_env: BTreeMap<String, String>,
    pub stdin: bool,
    pub manifest_dirs: Vec<PathBuf>,
    pub counter_advances: Vec<(String, u64, [u8; 32])>,
    pub approval: Option<String>,
}

/// A fresh exec id: 16 lowercase hex characters from the OS CSPRNG.
pub fn new_exec_id() -> PvResult<String> {
    Ok(hex_lower(&random_array::<8>()?))
}

fn cwd_mismatch(message: impl Into<String>) -> Denial {
    Denial::new(DenyCode::CwdMismatch, message)
}

/// Mode C: maps a container-absolute `cwd` under `container_root` onto the
/// host workspace (spec step 3, Mode C). The client path must be absolute,
/// NUL-free and contain no `..`; it is stripped component-wise (so
/// `/workspace-evil` never strips `/workspace`), joined onto
/// `canonical_workspace`, canonicalized, and must be a directory still inside
/// `canonical_workspace` (symlinks cannot escape). Any failure is
/// `cwd_mismatch`.
pub fn map_container_cwd(
    cwd: &str,
    container_root: &Path,
    canonical_workspace: &Path,
) -> Result<PathBuf, Denial> {
    if cwd.contains('\0') {
        return Err(cwd_mismatch("cwd contains NUL"));
    }
    let path = Path::new(cwd);
    if !path.is_absolute() {
        return Err(cwd_mismatch("container cwd must be absolute"));
    }
    if path.components().any(|c| c == Component::ParentDir) {
        return Err(cwd_mismatch("container cwd must not contain `..`"));
    }
    let rel = path.strip_prefix(container_root).map_err(|_| {
        cwd_mismatch(format!(
            "cwd {cwd} is outside the container workspace {}",
            container_root.display()
        ))
    })?;
    let candidate = canonical_workspace.join(rel);
    let canonical = std::fs::canonicalize(&candidate)
        .map_err(|e| cwd_mismatch(format!("cwd {cwd} does not resolve on the host: {e}")))?;
    if !is_ancestor_or_self(canonical_workspace, &canonical) {
        return Err(cwd_mismatch(format!(
            "cwd {cwd} resolves outside the workspace"
        )));
    }
    if !canonical.is_dir() {
        return Err(cwd_mismatch(format!("cwd {cwd} is not a directory")));
    }
    Ok(canonical)
}

/// Spec step 3: the canonical host cwd, plus the canonical pinned workspace
/// in Mode C (`None` in Mode H).
///
/// Mode H requires an absolute, existing directory whose canonical path
/// equals the canonicalized OS peer cwd; an unknown peer cwd (`None`) fails
/// closed. Mode C delegates to [`map_container_cwd`] after checking the
/// pinned workspace is itself canonical. Failures are `cwd_mismatch`.
pub fn resolve_cwd(
    req_cwd: &str,
    scope: &SocketScope,
    peer_cwd: Option<&Path>,
) -> Result<(PathBuf, Option<PathBuf>), Denial> {
    match scope {
        SocketScope::Host => {
            if req_cwd.is_empty() || req_cwd.contains('\0') {
                return Err(cwd_mismatch("cwd must be a non-empty path without NUL"));
            }
            let path = Path::new(req_cwd);
            if !path.is_absolute() {
                return Err(cwd_mismatch("cwd must be absolute"));
            }
            let canonical = std::fs::canonicalize(path)
                .map_err(|e| cwd_mismatch(format!("cwd {req_cwd} does not resolve: {e}")))?;
            if !canonical.is_dir() {
                return Err(cwd_mismatch(format!("cwd {req_cwd} is not a directory")));
            }
            let Some(peer) = peer_cwd else {
                return Err(cwd_mismatch("peer cwd is unavailable"));
            };
            let peer = std::fs::canonicalize(peer)
                .map_err(|e| cwd_mismatch(format!("peer cwd does not resolve: {e}")))?;
            if peer != canonical {
                return Err(cwd_mismatch(format!(
                    "cwd {req_cwd} does not match the client's working directory"
                )));
            }
            Ok((canonical, None))
        }
        SocketScope::Named {
            workspace,
            container_root,
            ..
        } => {
            match std::fs::canonicalize(workspace) {
                Ok(ws) if ws == *workspace => {}
                _ => {
                    return Err(cwd_mismatch(format!(
                        "socket workspace {} is missing or not canonical",
                        workspace.display()
                    )))
                }
            }
            let host = map_container_cwd(req_cwd, container_root, workspace)?;
            Ok((host, Some(workspace.clone())))
        }
    }
}

/// Mode H approval workspace root (C12): the outermost applicable manifest /
/// registered-project directory (`manifest_dirs` is sorted outer → inner);
/// else the nearest ancestor-or-self of `canonical_cwd` containing `.git`
/// (any file type, so worktree `.git` files count), walking no higher than
/// strictly below `$HOME` when the cwd is inside it (up to `/` otherwise);
/// else `canonical_cwd`.
pub fn mode_h_workspace_root(
    canonical_cwd: &Path,
    manifest_dirs: &[PathBuf],
    user_home: &Path,
) -> PathBuf {
    if let Some(outer) = manifest_dirs.first() {
        return outer.clone();
    }
    let inside_home = is_ancestor_or_self(user_home, canonical_cwd);
    canonical_cwd
        .ancestors()
        .filter(|d| !d.as_os_str().is_empty())
        .take_while(|d| !inside_home || (*d != user_home && is_ancestor_or_self(user_home, d)))
        .find(|d| d.join(".git").symlink_metadata().is_ok())
        .unwrap_or(canonical_cwd)
        .to_path_buf()
}

/// Maximum byte length of a forwarded `pass_env` value.
const MAX_PASS_ENV_VALUE_LEN: usize = 4096;

/// `^[A-Za-z0-9_.:+@-]{1,64}$` (values of [`CLIENT_ENV_BASE`] names).
fn is_valid_base_env_value(v: &str) -> bool {
    (1..=64).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:+@-".contains(&b))
}

/// Filters client-supplied env (C11): [`CLIENT_ENV_BASE`] names are kept
/// only when their value matches `^[A-Za-z0-9_.:+@-]{1,64}$`; other names
/// only when listed in the tool's `pass_env`, not forbidden
/// ([`is_forbidden_env_name`]), at most 4096 bytes and NUL-free. Everything
/// else is dropped silently.
pub fn filter_client_env(
    env: &BTreeMap<String, String>,
    pass_env: &[String],
) -> BTreeMap<String, String> {
    env.iter()
        .filter(|(k, v)| {
            if CLIENT_ENV_BASE.contains(&k.as_str()) {
                return is_valid_base_env_value(v);
            }
            pass_env.iter().any(|p| p == *k)
                && !is_forbidden_env_name(k)
                && !k.contains('\0')
                && v.len() <= MAX_PASS_ENV_VALUE_LEN
                && !v.contains('\0')
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// Whether `<dir>/.pvault.toml` or its signature exists as any file type
/// (a dangling symlink or FIFO counts, so loading fails closed).
fn manifest_present(dir: &Path) -> bool {
    dir.join(MANIFEST_FILE).symlink_metadata().is_ok()
        || dir.join(MANIFEST_SIG_FILE).symlink_metadata().is_ok()
}

/// Spec evaluation steps 2–8 (step 1 "vault unlocked" and the global policy
/// signature check are the caller's). First failure denies.
pub fn evaluate(req: &ExecRequest, env: &EvalEnv<'_>) -> Result<ExecPlan, Denial> {
    if req.mode == ExecMode::ReverseProxy {
        return Err(Denial::new(
            DenyCode::ModeUnsupported,
            "reverse_proxy is reserved for v2",
        ));
    }
    let not_configured = |msg: String| Denial::new(DenyCode::ToolNotConfigured, msg);

    // Step 2: named-socket tool scope.
    if let SocketScope::Named { name, tools, .. } = env.scope {
        if !tools.iter().any(|t| t == &req.tool) {
            return Err(not_configured(format!(
                "tool '{}' is not configured for agent socket '{name}'",
                req.tool
            )));
        }
    }

    // Step 3: cwd resolution.
    let (canonical_cwd, canonical_ws) = resolve_cwd(&req.cwd, env.scope, env.peer_cwd)?;
    let mode = match env.scope {
        SocketScope::Host => ModeKind::HostH,
        SocketScope::Named { .. } => ModeKind::ContainerC,
    };
    let path_ctx = PathContext {
        mode,
        canonical_cwd: &canonical_cwd,
        canonical_workspace: canonical_ws.as_deref(),
        user_home: env.user_home,
        pvault_home: env.pvault_home,
    };

    // Step 3a: pre-extract argument paths.
    let arg_paths = preextract_arg_paths(&path_ctx, &req.argv);

    // Step 4: manifest discovery, verification, rollback.
    let registered: Vec<PathBuf> = env
        .counters
        .iter()
        .filter_map(|c| c.scope.strip_prefix(SCOPE_PROJECT_PREFIX))
        .map(PathBuf::from)
        .collect();
    let dirs = discover_manifest_dirs(&DiscoveryInput {
        mode,
        canonical_cwd: &canonical_cwd,
        canonical_workspace: canonical_ws.as_deref(),
        user_home: env.user_home,
        registered: &registered,
        arg_paths: &arg_paths,
        has_manifest: &manifest_present,
    });
    let mut manifests: Vec<(PathBuf, ProjectManifest)> = Vec::new();
    let mut counter_advances = Vec::new();
    for dir in dirs {
        let scope = PolicyScope::Project(dir.clone()).as_scope_string();
        let counter = env.counters.iter().find(|c| c.scope == scope);
        let (load, verdict) = load_manifest(&dir, env.global, env.vk, counter, counter.is_some())?;
        if let ManifestLoad::Present { manifest, .. } = load {
            if let Some(RollbackVerdict::Advance { version, digest }) = verdict {
                counter_advances.push((scope, version, digest));
            }
            manifests.push((dir, manifest));
        }
    }
    let manifest_dirs: Vec<PathBuf> = manifests.iter().map(|(d, _)| d.clone()).collect();

    // Step 5: tool, mode, Mode C home, workspaces.
    let rule = env
        .global
        .tools
        .get(&req.tool)
        .ok_or_else(|| not_configured(format!("tool '{}' is not configured", req.tool)))?;
    if rule.mode != ExecMode::BrokeredExec {
        return Err(Denial::new(
            DenyCode::ModeUnsupported,
            format!("tool '{}' is not a brokered_exec tool", req.tool),
        ));
    }
    if mode == ModeKind::ContainerC && rule.home == HomeMode::Inherit {
        return Err(Denial::new(
            DenyCode::ModeUnsupported,
            format!(
                "tool '{}' has home = \"inherit\", which is not allowed on an agent socket",
                req.tool
            ),
        ));
    }
    if !rule.workspaces.is_empty()
        && !rule
            .workspaces
            .iter()
            .any(|g| glob_match_path(g, &canonical_cwd))
    {
        return Err(Denial::new(
            DenyCode::WorkspaceNotAllowed,
            format!(
                "tool '{}' is not allowed in {}",
                req.tool,
                canonical_cwd.display()
            ),
        ));
    }

    // Step 6: effective rules and required static env.
    let tool_manifests: Vec<(PathBuf, &ManifestToolRule)> = manifests
        .iter()
        .filter_map(|(d, m)| m.tools.get(&req.tool).map(|t| (d.clone(), t)))
        .collect();
    let rules = effective_rules(&req.tool, rule, mode, &tool_manifests)?;
    for var in &rules.required_static_env {
        match rules.env.get(var) {
            Some(EnvValue::Literal(v)) if !v.is_empty() => {}
            _ => {
                return Err(not_configured(format!(
                    "tool '{}' requires a non-empty static (literal) env {var}",
                    req.tool
                )))
            }
        }
    }

    // Step 7: arguments and path containment.
    let verdict = check_args(&rules, &req.argv)?;
    check_path_tokens(&path_ctx, &rules, &req.argv)?;

    // Step 8: assemble the plan.
    let exec_id = new_exec_id().map_err(|e| Denial::new(DenyCode::SpawnFailed, e.message))?;
    let canonical_workspace = canonical_ws
        .unwrap_or_else(|| mode_h_workspace_root(&canonical_cwd, &manifest_dirs, env.user_home));
    Ok(ExecPlan {
        exec_id,
        tool: req.tool.clone(),
        rule: rule.clone(),
        client_env: filter_client_env(&req.env, &rule.pass_env),
        stdin: req.stdin && rules.stdin_allowed,
        rules,
        argv: req.argv.clone(),
        canonical_cwd,
        canonical_workspace,
        mode,
        manifest_dirs,
        counter_advances,
        approval: verdict.approval,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn m(pattern: &str, path: &str) -> bool {
        glob_match_path(pattern, Path::new(path))
    }

    #[test]
    fn glob_match_path_segments() {
        // `**` matches zero or more segments.
        assert!(m("/home/me/src/**", "/home/me/src"));
        assert!(m("/home/me/src/**", "/home/me/src/a"));
        assert!(m("/home/me/src/**", "/home/me/src/a/b/c"));
        assert!(!m("/home/me/src/**", "/home/me/srcx"));
        assert!(!m("/home/me/src/**", "/home/me"));
        assert!(!m("/home/me/src/**", "/home/you/src/a"));
        // `**` in the middle.
        assert!(m("/a/**/z", "/a/z"));
        assert!(m("/a/**/z", "/a/b/c/z"));
        assert!(!m("/a/**/z", "/a/b/c/y"));
        assert!(m("/**", "/"));
        assert!(m("/**", "/anything/at/all"));
        // `*` matches exactly one segment.
        assert!(m("/home/*/src", "/home/me/src"));
        assert!(!m("/home/*/src", "/home/src"));
        assert!(!m("/home/*/src", "/home/a/b/src"));
        assert!(m("/home/me/*", "/home/me/x"));
        assert!(!m("/home/me/*", "/home/me"));
        assert!(!m("/home/me/*", "/home/me/x/y"));
        // `*` inside a segment.
        assert!(m("/srv/app-*", "/srv/app-1"));
        assert!(m("/srv/app-*", "/srv/app-"));
        assert!(!m("/srv/app-*", "/srv/app"));
        assert!(!m("/srv/app-*", "/srv/app-1/x"));
        // Literal.
        assert!(m("/home/me/src", "/home/me/src"));
        assert!(m("/home/me/src/", "/home/me/src"));
        assert!(!m("/home/me/src", "/home/me/src/a"));
        assert!(!m("/home/me/src", "/home/me/Src"));
        // Absolute vs relative.
        assert!(!m("/a/**", "a/b"));
        assert!(!m("a/**", "/a/b"));
        assert!(m("a/*", "a/b"));
        // Non-normal components never match.
        assert!(!m("/a/**", "/a/../etc"));
        assert!(!m("/a/**", "/a/./b"));
        // Many `**` / `*` stays fast and correct.
        let many = "/**".repeat(40) + "/x";
        assert!(!m(&many, &"/a".repeat(60)));
        assert!(m(&many, &("/a".repeat(60) + "/x")));
    }

    #[test]
    fn path_inside_glob_checks_ancestors() {
        let p = |pat: &str, path: &str| path_inside_glob(pat, Path::new(path));
        assert!(p("/home/me/src", "/home/me/src"));
        assert!(p("/home/me/src", "/home/me/src/a/b"));
        assert!(!p("/home/me/src", "/home/me"));
        assert!(p(
            "/home/me/src/**",
            "/home/me/src/x/node_modules/.bin/wrangler"
        ));
        assert!(p("/home/*/src", "/home/bob/src/x"));
        assert!(!p("/home/*/src", "/home/bob/other/x"));
        assert!(!p("/home/me/src/**", "/usr/bin/gh"));
    }

    #[test]
    fn token_glob_match_cases() {
        let t = token_glob_match;
        // Exact.
        assert!(t("--force", "--force", false));
        assert!(!t("--force", "--forc", false));
        assert!(!t("--force", "--forcex", false));
        assert!(t("", "", false));
        assert!(!t("", "x", false));
        // Star.
        assert!(t("*", "", false));
        assert!(t("*", "anything", false));
        assert!(t("*drop*", "DROP TABLE x", true));
        assert!(!t("*drop*", "DROP TABLE x", false));
        assert!(t("*drop*", "please drop it", false));
        assert!(t("delete*", "delete-bucket", false));
        assert!(!t("delete*", "undelete", false));
        assert!(t("put-*-policy", "put-bucket-policy", false));
        assert!(!t("put-*-policy", "put-bucket-policyx", false));
        assert!(t("*://*", "postgres://h/db", false));
        assert!(!t("*://*", "postgres:/h", false));
        assert!(t("ec2 describe-*", "ec2 describe-instances", false));
        assert!(t("a*b*c", "abc", false));
        assert!(t("a*b*c", "aXXbYYc", false));
        assert!(!t("a*b*c", "aXXbYY", false));
        assert!(t("*a", "aaaa", false));
        // Literal backslash token (psql preset `*\*`).
        assert!(t("*\\*", "select 1 \\gexec", false));
        assert!(!t("*\\*", "select 1", false));
        // Case-insensitive.
        assert!(t("*TrUnCaTe*", "truncate t", true));
        assert!(t("RM", "rm", true));
        assert!(!t("RM", "rm", false));
        // Unicode does not panic.
        assert!(t("é*", "éé", false));
        assert!(t("*É", "xé", true));
        // Pathological pattern stays linear-ish (would hang if exponential).
        let pat = "*a".repeat(50) + "b";
        let tok = "a".repeat(5000);
        assert!(!t(&pat, &tok, false));
    }

    // ---- manifest discovery / load / merge (T3.7) ----

    use crate::policy::presets::PresetName;
    use crate::policy::schema::{ArgRules, ExecMode, HomeMode, ManifestArgRules, Settings};
    use crate::policy::sign::sign_policy;
    use pentimento_core::{SigningAlgorithm, SigningSecretKey};
    use std::collections::BTreeSet;
    use std::time::{Duration, Instant};

    fn pb(s: &str) -> PathBuf {
        PathBuf::from(s)
    }

    fn pbs(v: &[&str]) -> Vec<PathBuf> {
        v.iter().map(|s| pb(s)).collect()
    }

    fn discover(
        mode: ModeKind,
        cwd: &str,
        ws: Option<&str>,
        registered: &[&str],
        args: &[&str],
        manifests: &[&str],
    ) -> Vec<PathBuf> {
        let registered = pbs(registered);
        let args = pbs(args);
        let with: BTreeSet<PathBuf> = pbs(manifests).into_iter().collect();
        let has = move |d: &Path| with.contains(d);
        let ws = ws.map(pb);
        discover_manifest_dirs(&DiscoveryInput {
            mode,
            canonical_cwd: Path::new(cwd),
            canonical_workspace: ws.as_deref(),
            user_home: Path::new("/home/me"),
            registered: &registered,
            arg_paths: &args,
            has_manifest: &has,
        })
    }

    #[test]
    fn discovery_mode_h_cwd_chain_to_home() {
        // Manifests and registered dirs on the chain cwd → $HOME (inclusive);
        // nothing above $HOME, no unrelated siblings, sorted outer → inner.
        let got = discover(
            ModeKind::HostH,
            "/home/me/src/shop/web",
            None,
            &["/home/me/src", "/home/me/other"],
            &[],
            &[
                "/home/me/src/shop/web",
                "/home/me",
                "/home",
                "/",
                "/home/me/src/shop/api",
            ],
        );
        assert_eq!(
            got,
            pbs(&["/home/me", "/home/me/src", "/home/me/src/shop/web"])
        );
        // Outside $HOME: walk to `/`.
        let got = discover(
            ModeKind::HostH,
            "/srv/app/x",
            None,
            &["/srv"],
            &[],
            &["/", "/srv/app/x"],
        );
        assert_eq!(got, pbs(&["/", "/srv", "/srv/app/x"]));
        // Registered dir without a manifest is still collected (so the
        // loader fails closed with manifest_missing).
        let got = discover(
            ModeKind::HostH,
            "/home/me/src/shop",
            None,
            &["/home/me/src/shop"],
            &[],
            &[],
        );
        assert_eq!(got, pbs(&["/home/me/src/shop"]));
    }

    #[test]
    fn discovery_mode_h_sibling_target_via_arg_path() {
        let got = discover(
            ModeKind::HostH,
            "/home/me/src/shop",
            None,
            &[
                "/home/me/src/other",
                "/home/me/src/other/deep",
                "/home/me/src/unrelated",
                "/home/me/src/shop/sub",
            ],
            &["/home/me/src/other/deep/file.txt", "/home/me/src/shop/sub"],
            &["/home/me/src/shop", "/home/me/src/unmapped"],
        );
        assert_eq!(
            got,
            pbs(&[
                "/home/me/src/other",
                "/home/me/src/shop",
                "/home/me/src/other/deep",
                "/home/me/src/shop/sub",
            ])
        );
        // Unregistered sibling manifests are not pulled in by arg paths.
        let got = discover(
            ModeKind::HostH,
            "/home/me/a",
            None,
            &[],
            &["/home/me/b/f"],
            &["/home/me/b"],
        );
        assert!(got.is_empty());
    }

    #[test]
    fn discovery_mode_c_host_registered_ancestors_only() {
        // (a) registered host ancestors strictly above the workspace, but
        // never unregistered host dirs above it (container could not write
        // them, but they are not part of the anti-stripping set either).
        let got = discover(
            ModeKind::ContainerC,
            "/home/me/src/shop",
            Some("/home/me/src/shop"),
            &["/home/me/src", "/home/me/elsewhere"],
            &[],
            &["/home/me", "/home", "/home/me/src"],
        );
        assert_eq!(got, pbs(&["/home/me/src"]));
        // Registered dirs above $HOME are not collected when the workspace is
        // inside $HOME.
        let got = discover(
            ModeKind::ContainerC,
            "/home/me/w",
            Some("/home/me/w"),
            &["/home", "/home/me"],
            &[],
            &[],
        );
        assert_eq!(got, pbs(&["/home/me"]));
        // Workspace outside $HOME: registered ancestors up to `/`.
        let got = discover(
            ModeKind::ContainerC,
            "/srv/w",
            Some("/srv/w"),
            &["/srv", "/"],
            &[],
            &["/srv"],
        );
        assert_eq!(got, pbs(&["/", "/srv"]));
    }

    #[test]
    fn discovery_mode_c_cwd_to_workspace_range() {
        let got = discover(
            ModeKind::ContainerC,
            "/home/me/ws/a/b",
            Some("/home/me/ws"),
            &["/home/me/ws/a"],
            &[],
            &[
                "/home/me/ws",
                "/home/me/ws/a/b",
                "/home/me/ws/a/c",
                "/home/me",
            ],
        );
        assert_eq!(
            got,
            pbs(&["/home/me/ws", "/home/me/ws/a", "/home/me/ws/a/b"])
        );
        // cwd == workspace.
        let got = discover(
            ModeKind::ContainerC,
            "/home/me/ws",
            Some("/home/me/ws"),
            &[],
            &[],
            &["/home/me/ws"],
        );
        assert_eq!(got, pbs(&["/home/me/ws"]));
    }

    #[test]
    fn discovery_mode_c_registered_descendant_via_arg() {
        let got = discover(
            ModeKind::ContainerC,
            "/home/me/ws",
            Some("/home/me/ws"),
            &["/home/me/ws/pkg/x", "/home/me/ws/pkg/y", "/home/me/sibling"],
            &["/home/me/ws/pkg/x/src/main.rs", "/home/me/sibling/f"],
            &[],
        );
        assert_eq!(got, pbs(&["/home/me/ws/pkg/x"]));
    }

    // ---- load_manifest ----

    fn signing_key() -> SigningSecretKey {
        SigningSecretKey::from_seed(SigningAlgorithm::MlDsa87, [7; 32])
    }

    fn tool_rule(preset_name: Option<PresetName>) -> ToolRule {
        ToolRule {
            mode: ExecMode::BrokeredExec,
            exec: pb("/usr/bin/gh"),
            sha256: "a".repeat(64),
            interpreter: None,
            interpreter_sha256: None,
            preset: preset_name,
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

    fn global() -> GlobalPolicy {
        let mut tools = BTreeMap::new();
        tools.insert("gh".to_owned(), tool_rule(Some(PresetName::Gh)));
        GlobalPolicy {
            schema: 1,
            version: 1,
            settings: Settings::default(),
            tools,
            agent_sockets: Vec::new(),
            approvers: Vec::new(),
        }
    }

    struct Proj {
        _tmp: tempfile::TempDir,
        dir: PathBuf,
    }

    fn proj() -> Proj {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().canonicalize().unwrap();
        Proj { _tmp: tmp, dir }
    }

    fn manifest_bytes(dir: &Path, version: u64) -> Vec<u8> {
        format!(
            "schema = 1\nversion = {version}\nworkspace = \"{}\"\n\n[tools.gh.env]\nGH_REPO = \"o/r\"\n",
            dir.display()
        )
        .into_bytes()
    }

    /// Writes a signed manifest; returns `(file_bytes, sig_bytes)`.
    fn write_signed(dir: &Path, version: u64) -> (Vec<u8>, Vec<u8>) {
        let bytes = manifest_bytes(dir, version);
        let scope = PolicyScope::Project(dir.to_path_buf());
        let sig = sign_policy(
            &signing_key(),
            &scope,
            &bytes,
            version,
            &mut getrandom::SysRng,
        )
        .unwrap();
        std::fs::write(dir.join(MANIFEST_FILE), &bytes).unwrap();
        std::fs::write(dir.join(MANIFEST_SIG_FILE), sig.as_bytes()).unwrap();
        (bytes, sig.into_bytes())
    }

    fn counter(dir: &Path, version: u64, digest: [u8; 32]) -> PolicyCounter {
        PolicyCounter {
            scope: PolicyScope::Project(dir.to_path_buf()).as_scope_string(),
            version,
            committed_digest: digest,
        }
    }

    #[test]
    fn load_missing_registered_is_manifest_missing() {
        let p = proj();
        let vk = signing_key().public_key();
        let c = counter(&p.dir, 2, [0; 32]);
        let e = load_manifest(&p.dir, &global(), &vk, Some(&c), true).unwrap_err();
        assert_eq!(e.code, DenyCode::ManifestMissing);
        // Signature present but manifest stripped: invalid pair, not missing.
        let (_, sig) = write_signed(&p.dir, 3);
        std::fs::remove_file(p.dir.join(MANIFEST_FILE)).unwrap();
        let e = load_manifest(&p.dir, &global(), &vk, Some(&c), true).unwrap_err();
        assert_eq!(e.code, DenyCode::ManifestSignatureInvalid);
        drop(sig);
    }

    #[test]
    fn load_missing_unregistered_is_skipped() {
        let p = proj();
        let vk = signing_key().public_key();
        let (load, verdict) = load_manifest(&p.dir, &global(), &vk, None, false).unwrap();
        assert!(matches!(load, ManifestLoad::Missing));
        assert!(verdict.is_none());
        // A present, valid, never-seen manifest loads and asks to advance.
        let (bytes, sig) = write_signed(&p.dir, 1);
        let (load, verdict) = load_manifest(&p.dir, &global(), &vk, None, false).unwrap();
        let digest = pair_digest(&bytes, &sig);
        match load {
            ManifestLoad::Present {
                manifest,
                version,
                pair_digest: d,
            } => {
                assert_eq!(version, 1);
                assert_eq!(d, digest);
                assert_eq!(manifest.workspace, p.dir);
                assert!(manifest.tools.contains_key("gh"));
            }
            ManifestLoad::Missing => panic!("expected present"),
        }
        assert_eq!(
            verdict,
            Some(RollbackVerdict::Advance { version: 1, digest })
        );
        // Wrong signing key → signature invalid.
        let other = SigningSecretKey::from_seed(SigningAlgorithm::MlDsa87, [8; 32]).public_key();
        let e = load_manifest(&p.dir, &global(), &other, None, false).unwrap_err();
        assert_eq!(e.code, DenyCode::ManifestSignatureInvalid);
        // Signed but invalid against the global policy (unknown tool).
        let bad = format!(
            "schema = 1\nversion = 2\nworkspace = \"{}\"\n\n[tools.nope]\napprove_all = true\n",
            p.dir.display()
        );
        let sig = sign_policy(
            &signing_key(),
            &PolicyScope::Project(p.dir.clone()),
            bad.as_bytes(),
            2,
            &mut getrandom::SysRng,
        )
        .unwrap();
        std::fs::write(p.dir.join(MANIFEST_FILE), &bad).unwrap();
        std::fs::write(p.dir.join(MANIFEST_SIG_FILE), &sig).unwrap();
        let e = load_manifest(&p.dir, &global(), &vk, None, false).unwrap_err();
        assert_eq!(e.code, DenyCode::ManifestSignatureInvalid);
        assert!(e.message.contains("nope"), "{}", e.message);
    }

    #[test]
    fn load_lower_version_is_policy_rollback() {
        let p = proj();
        let vk = signing_key().public_key();
        let (bytes, sig) = write_signed(&p.dir, 3);
        let digest = pair_digest(&bytes, &sig);
        // Stored counter is newer → rollback.
        let c = counter(&p.dir, 5, [1; 32]);
        let e = load_manifest(&p.dir, &global(), &vk, Some(&c), true).unwrap_err();
        assert_eq!(e.code, DenyCode::PolicyRollback);
        // Same version, different committed digest → rollback.
        let c = counter(&p.dir, 3, [1; 32]);
        let e = load_manifest(&p.dir, &global(), &vk, Some(&c), true).unwrap_err();
        assert_eq!(e.code, DenyCode::PolicyRollback);
        // Same version and digest → committed.
        let c = counter(&p.dir, 3, digest);
        let (_, verdict) = load_manifest(&p.dir, &global(), &vk, Some(&c), true).unwrap();
        assert_eq!(verdict, Some(RollbackVerdict::Committed));
        // Older counter → advance.
        let c = counter(&p.dir, 2, [1; 32]);
        let (_, verdict) = load_manifest(&p.dir, &global(), &vk, Some(&c), true).unwrap();
        assert_eq!(
            verdict,
            Some(RollbackVerdict::Advance { version: 3, digest })
        );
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
        assert!(std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .unwrap()
            .success());
    }

    #[test]
    fn load_fifo_manifest_fails_fast() {
        let vk = signing_key().public_key();
        for fifo_name in [MANIFEST_FILE, MANIFEST_SIG_FILE] {
            let p = proj();
            write_signed(&p.dir, 1);
            std::fs::remove_file(p.dir.join(fifo_name)).unwrap();
            make_fifo(&p.dir.join(fifo_name));
            for registered in [false, true] {
                let start = Instant::now();
                let e = load_manifest(&p.dir, &global(), &vk, None, registered).unwrap_err();
                assert!(start.elapsed() < Duration::from_secs(2));
                assert_eq!(e.code, DenyCode::ManifestSignatureInvalid);
            }
        }
        // Symlinked manifest is refused too.
        let p = proj();
        write_signed(&p.dir, 1);
        std::fs::rename(p.dir.join(MANIFEST_FILE), p.dir.join("real.toml")).unwrap();
        std::os::unix::fs::symlink(p.dir.join("real.toml"), p.dir.join(MANIFEST_FILE)).unwrap();
        let e = load_manifest(&p.dir, &global(), &vk, None, false).unwrap_err();
        assert_eq!(e.code, DenyCode::ManifestSignatureInvalid);
    }

    #[test]
    fn unpinned_project_no_longer_required() {
        // While registered, stripping the manifest fails closed...
        let p = proj();
        let vk = signing_key().public_key();
        let c = counter(&p.dir, 4, [0; 32]);
        let e = load_manifest(&p.dir, &global(), &vk, Some(&c), true).unwrap_err();
        assert_eq!(e.code, DenyCode::ManifestMissing);
        // ...and discovery collects it even without a manifest.
        let reg = [p.dir.to_string_lossy().into_owned()];
        let cwd = p.dir.to_string_lossy().into_owned();
        let got = discover(ModeKind::HostH, &cwd, None, &[&reg[0]], &[], &[]);
        assert_eq!(got, vec![p.dir.clone()]);
        // After `policy unpin` the counter is gone: no longer discovered,
        // and loading it directly is simply "missing".
        let got = discover(ModeKind::HostH, &cwd, None, &[], &[], &[]);
        assert!(got.is_empty());
        let (load, verdict) = load_manifest(&p.dir, &global(), &vk, None, false).unwrap();
        assert!(matches!(load, ManifestLoad::Missing));
        assert!(verdict.is_none());
    }

    // ---- effective_rules ----

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    fn lit(v: &str) -> EnvValue {
        EnvValue::Literal(v.to_owned())
    }

    fn mrule(f: impl FnOnce(&mut ManifestToolRule)) -> ManifestToolRule {
        let mut m = ManifestToolRule::default();
        f(&mut m);
        m
    }

    #[test]
    fn merge_nested_intersects_allows_unions_denies() {
        let mut rule = tool_rule(None);
        rule.args = ArgRules {
            allow_prefixes: vec![s(&["pr"]), s(&["issue"]), s(&["run"])],
            sole_options: Some(s(&["--help", "--version", "-h"])),
            leading_options: s(&["-C", "--x", "--y"]),
            deny_prefixes: vec![s(&["auth"])],
            deny_options: s(&["--debug"]),
            deny_tokens: s(&["*secret*"]),
            approve_prefixes: vec![s(&["pr", "merge"])],
            ..ArgRules::default()
        };
        let outer = mrule(|m| {
            m.args = ManifestArgRules {
                allow_prefixes: vec![s(&["pr"]), s(&["issue"])],
                sole_options: Some(s(&["--help", "-h"])),
                leading_options: Some(s(&["-C", "--x"])),
                deny_prefixes: vec![s(&["pr", "close"]), s(&["auth"])],
                deny_options: s(&["--web"]),
                approve_tokens: s(&["main"]),
                ..ManifestArgRules::default()
            };
        });
        let inner = mrule(|m| {
            m.args = ManifestArgRules {
                allow_prefixes: vec![s(&["pr", "view"])],
                sole_options: Some(s(&["--help"])),
                leading_options: Some(s(&["--x"])),
                deny_tokens: s(&["*prod*"]),
                approve_prefixes: vec![s(&["pr", "view"])],
                approve_tokens_ci: s(&["*force*"]),
                ..ManifestArgRules::default()
            };
        });
        let r = effective_rules(
            "gh",
            &rule,
            ModeKind::HostH,
            &[(pb("/p"), &outer), (pb("/p/q"), &inner)],
        )
        .unwrap();
        assert_eq!(
            r.allow_sets,
            vec![
                vec![s(&["pr"]), s(&["issue"]), s(&["run"])],
                vec![s(&["pr"]), s(&["issue"])],
                vec![s(&["pr", "view"])],
            ]
        );
        assert_eq!(r.sole_options, s(&["--help"]));
        assert_eq!(r.leading_options, s(&["--x"]));
        assert_eq!(r.deny_prefixes, vec![s(&["auth"]), s(&["pr", "close"])]);
        assert_eq!(r.deny_options, s(&["--debug", "--web"]));
        assert_eq!(r.deny_tokens, s(&["*secret*", "*prod*"]));
        assert_eq!(
            r.approve_prefixes,
            vec![s(&["pr", "merge"]), s(&["pr", "view"])]
        );
        assert_eq!(r.approve_tokens, s(&["main"]));
        assert_eq!(r.approve_tokens_ci, s(&["*force*"]));
        assert!(r.deny_shell_meta);
        assert!(!r.getopt_long);
        assert!(r.stdin_allowed);

        // Preset baseline: gh defaults union'd; Mode C adds its extras.
        let rule = tool_rule(Some(PresetName::Gh));
        let h = effective_rules("gh", &rule, ModeKind::HostH, &[]).unwrap();
        let gp = preset(PresetName::Gh);
        assert_eq!(h.allow_sets.len(), 1);
        assert_eq!(h.allow_sets[0].len(), gp.allow_prefixes.len());
        assert_eq!(h.sole_options, s(&["--help", "--version"]));
        assert!(h.deny_options.contains(&"--hostname".to_owned()));
        assert_eq!(h.path_exempt_prefixes, vec![s(&["api"])]);
        assert!(h
            .preset_static_env
            .contains(&("GH_PROMPT_DISABLED".to_owned(), "1".to_owned())));
        assert!(!h.required_static_env.contains(&"GH_REPO".to_owned()));
        let c = effective_rules("gh", &rule, ModeKind::ContainerC, &[]).unwrap();
        assert!(c.approve_prefixes.contains(&s(&["run", "download"])));
        assert!(!h.approve_prefixes.contains(&s(&["run", "download"])));
        assert!(c.required_static_env.contains(&"GH_REPO".to_owned()));
        assert!(c
            .immutable_env
            .contains(&("GIT_DIR".to_owned(), "/nonexistent".to_owned())));
        // Wrangler Mode C deny prefixes cannot be lifted by a manifest.
        let wr = tool_rule(Some(PresetName::Wrangler));
        let wh = effective_rules("wrangler", &wr, ModeKind::HostH, &[]).unwrap();
        let wc = effective_rules("wrangler", &wr, ModeKind::ContainerC, &[]).unwrap();
        assert!(wc.deny_prefixes.contains(&s(&["deploy"])));
        assert!(!wh.deny_prefixes.contains(&s(&["deploy"])));
        assert_eq!(
            wh.deny_prefixes,
            vec![s(&["login"]), s(&["logout"]), s(&["config"])]
        );
        assert_eq!(
            wc.deny_prefixes,
            vec![
                s(&["login"]),
                s(&["logout"]),
                s(&["config"]),
                s(&["deploy"]),
                s(&["publish"]),
                s(&["dev"]),
                s(&["versions", "upload"]),
                s(&["pages", "dev"]),
            ]
        );
        let m_wr = mrule(|m| {
            m.args.allow_prefixes = vec![s(&["deploy"])];
            m.args.approve_prefixes = vec![s(&["deploy"])];
        });
        let wc_m =
            effective_rules("wrangler", &wr, ModeKind::ContainerC, &[(pb("/w"), &m_wr)]).unwrap();
        assert!(wc_m.deny_prefixes.contains(&s(&["deploy"])));
        assert_eq!(
            check_args(&wc_m, &argv(&["deploy"])).unwrap_err().code,
            DenyCode::ArgDenied
        );
        // psql: forced stdin=false, preset leading options, getopt_long.
        let psql = effective_rules(
            "psql",
            &tool_rule(Some(PresetName::Psql)),
            ModeKind::HostH,
            &[],
        )
        .unwrap();
        let pp = preset(PresetName::Psql);
        assert!(!psql.stdin_allowed);
        assert_eq!(psql.getopt_long, pp.getopt_long);
        assert_eq!(
            psql.leading_options,
            pp.leading_options
                .iter()
                .map(|x| (*x).to_owned())
                .collect::<Vec<_>>()
        );
        assert_eq!(psql.max_extra_positionals, Some(0));
    }

    #[test]
    fn merge_or_approve_all_min_max_extra() {
        let mut rule = tool_rule(None);
        rule.args.max_extra_positionals = Some(5);
        let a = mrule(|m| m.args.max_extra_positionals = Some(3));
        let b = mrule(|m| {
            m.approve_all = true;
            m.args.max_extra_positionals = Some(4);
        });
        let c = mrule(|_| {});
        let r = effective_rules(
            "t",
            &rule,
            ModeKind::HostH,
            &[(pb("/a"), &a), (pb("/a/b"), &b), (pb("/a/b/c"), &c)],
        )
        .unwrap();
        assert!(r.approve_all);
        assert_eq!(r.max_extra_positionals, Some(3));
        // None globally → manifest value; approve_all stays false without one.
        let rule = tool_rule(None);
        let r = effective_rules("t", &rule, ModeKind::HostH, &[(pb("/a/b/c"), &c)]).unwrap();
        assert!(!r.approve_all);
        assert_eq!(r.max_extra_positionals, None);
        let r = effective_rules("t", &rule, ModeKind::HostH, &[(pb("/a"), &b)]).unwrap();
        assert_eq!(r.max_extra_positionals, Some(4));
        // Global approve_all survives.
        let mut rule = tool_rule(None);
        rule.approve_all = true;
        let r = effective_rules("t", &rule, ModeKind::HostH, &[(pb("/a"), &c)]).unwrap();
        assert!(r.approve_all);
        // Preset min with global: psql preset 0 beats global 2.
        let mut rule = tool_rule(Some(PresetName::Psql));
        rule.args.max_extra_positionals = Some(2);
        let r = effective_rules("psql", &rule, ModeKind::HostH, &[]).unwrap();
        assert_eq!(r.max_extra_positionals, Some(0));
    }

    #[test]
    fn merge_env_inner_overrides_outer() {
        let mut rule = tool_rule(None);
        rule.env.insert("A".into(), lit("global"));
        rule.env.insert("G".into(), lit("g"));
        let outer = mrule(|m| {
            m.env.insert("A".into(), lit("outer"));
            m.env.insert("B".into(), lit("outer"));
        });
        let inner = mrule(|m| {
            m.env.insert("B".into(), lit("inner"));
            m.env.insert("C".into(), EnvValue::Secret("tok".into()));
        });
        let expect: BTreeMap<String, EnvValue> = [
            ("A", lit("outer")),
            ("B", lit("inner")),
            ("C", EnvValue::Secret("tok".into())),
            ("G", lit("g")),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect();
        // Sorted input.
        let r = effective_rules(
            "t",
            &rule,
            ModeKind::HostH,
            &[(pb("/p"), &outer), (pb("/p/q"), &inner)],
        )
        .unwrap();
        assert_eq!(r.env, expect);
        // Out-of-order input gives the same result (outer never overrides inner).
        let r = effective_rules(
            "t",
            &rule,
            ModeKind::HostH,
            &[(pb("/p/q"), &inner), (pb("/p"), &outer)],
        )
        .unwrap();
        assert_eq!(r.env, expect);
    }

    #[test]
    fn merge_sibling_env_conflict_ambiguous() {
        let rule = tool_rule(None);
        let x1 = mrule(|m| {
            m.env.insert("X".into(), lit("1"));
        });
        let x2 = mrule(|m| {
            m.env.insert("X".into(), lit("2"));
        });
        let other = mrule(|m| {
            m.env.insert("Y".into(), lit("y"));
        });
        let run =
            |ms: &[(PathBuf, &ManifestToolRule)]| effective_rules("t", &rule, ModeKind::HostH, ms);
        // Conflicting siblings → ambiguous.
        let e = run(&[(pb("/w/a"), &x1), (pb("/w/b"), &x2)]).unwrap_err();
        assert_eq!(e.code, DenyCode::AmbiguousProjectManifest);
        assert!(e.message.contains('X'), "{}", e.message);
        // Identical sibling bindings are fine.
        let r = run(&[(pb("/w/a"), &x1), (pb("/w/b"), &x1)]).unwrap();
        assert_eq!(r.env.get("X"), Some(&lit("1")));
        // Siblings binding different keys are fine.
        let r = run(&[(pb("/w/a"), &x1), (pb("/w/b"), &other)]).unwrap();
        assert_eq!(r.env.len(), 2);
        // Order-independent: A=1, A/sub=2, B=1 conflicts in every order.
        let set: [(PathBuf, &ManifestToolRule); 3] =
            [(pb("/w/a"), &x1), (pb("/w/a/sub"), &x2), (pb("/w/b"), &x1)];
        for perm in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let ms: Vec<(PathBuf, &ManifestToolRule)> =
                perm.iter().map(|&i| set[i].clone()).collect();
            let e = run(&ms).unwrap_err();
            assert_eq!(e.code, DenyCode::AmbiguousProjectManifest, "{perm:?}");
        }
        // A=1, A/sub=2, B=2: leaves agree → no conflict, in every order.
        let set: [(PathBuf, &ManifestToolRule); 3] =
            [(pb("/w/a"), &x1), (pb("/w/a/sub"), &x2), (pb("/w/b"), &x2)];
        for perm in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let ms: Vec<(PathBuf, &ManifestToolRule)> =
                perm.iter().map(|&i| set[i].clone()).collect();
            let r = run(&ms).unwrap();
            assert_eq!(r.env.get("X"), Some(&lit("2")), "{perm:?}");
        }
        // Common ancestor with siblings: ancestor value is overridden by both.
        let r = run(&[(pb("/w"), &x2), (pb("/w/a"), &x1), (pb("/w/b"), &x1)]).unwrap();
        assert_eq!(r.env.get("X"), Some(&lit("1")));
    }

    // ---- argument rules (T4.1) ----

    fn argv(v: &[&str]) -> Vec<String> {
        s(v)
    }

    fn preset_rules(p: PresetName, mode: ModeKind) -> EffectiveRules {
        effective_rules(p.as_str(), &tool_rule(Some(p)), mode, &[]).unwrap()
    }

    /// Preset rules with the global `allow_prefixes` replaced.
    fn preset_rules_allowing(p: PresetName, allow: &[&[&str]]) -> EffectiveRules {
        let mut rule = tool_rule(Some(p));
        rule.args.allow_prefixes = allow.iter().map(|x| s(x)).collect();
        effective_rules(p.as_str(), &rule, ModeKind::HostH, &[]).unwrap()
    }

    #[test]
    fn leading_path_and_non_flag_seq() {
        let a = argv(&["pr", "list", "--label", "auth", "x"]);
        assert_eq!(leading_path(&a), vec!["pr", "list"]);
        assert_eq!(non_flag_seq(&a), vec!["pr", "list", "auth", "x"]);
        // `--` ends options: everything after it is positional.
        let a = argv(&["run", "-x", "--", "-y", "--z", "w", "--"]);
        assert_eq!(leading_path(&a), vec!["run"]);
        assert_eq!(non_flag_seq(&a), vec!["run", "-y", "--z", "w", "--"]);
        // A bare `-` starts with '-' and ends the leading path.
        let a = argv(&["a", "-", "b"]);
        assert_eq!(leading_path(&a), vec!["a"]);
        assert_eq!(non_flag_seq(&a), vec!["a", "b"]);
        assert!(leading_path(&argv(&["--help"])).is_empty());
        assert!(non_flag_seq(&argv(&[])).is_empty());
    }

    #[test]
    fn prefix_and_anchored_subseq_matchers() {
        let p = |v: &[&str]| s(v);
        assert!(prefix_matches(&p(&["pr"]), &["pr", "list"]));
        assert!(prefix_matches(&p(&["pr", "list"]), &["pr", "list"]));
        assert!(!prefix_matches(&p(&["pr", "list"]), &["pr"]));
        assert!(!prefix_matches(&p(&["pr"]), &["Pr"]));
        assert!(prefix_matches(
            &p(&["ec2", "describe-*"]),
            &["ec2", "describe-vpcs"]
        ));
        assert!(!prefix_matches(
            &p(&["ec2", "describe-*"]),
            &["ec2", "run-instances"]
        ));
        assert!(!prefix_matches(&p(&["pr", "merge"]), &["pr", "x", "merge"]));

        let seq = ["sts", "get-session-token"];
        assert!(anchored_subseq_matches(
            &p(&["sts", "get-session-token"]),
            &seq
        ));
        assert!(anchored_subseq_matches(
            &p(&["pr", "merge"]),
            &["pr", "x", "y", "merge", "42"]
        ));
        // Anchored at seq[0]: a later "auth" does not match ["auth"].
        assert!(!anchored_subseq_matches(
            &p(&["auth"]),
            &["issue", "list", "auth"]
        ));
        assert!(!anchored_subseq_matches(
            &p(&["config"]),
            &["kv", "key", "get", "config"]
        ));
        // Order matters.
        assert!(!anchored_subseq_matches(
            &p(&["pr", "merge"]),
            &["merge", "pr"]
        ));
        assert!(!anchored_subseq_matches(
            &p(&["a", "b", "c"]),
            &["a", "c", "b"]
        ));
        assert!(anchored_subseq_matches(
            &p(&["a", "*", "c"]),
            &["a", "b", "c"]
        ));
        // Empty prefix or empty sequence never matches.
        assert!(!anchored_subseq_matches(&[], &["a"]));
        assert!(!anchored_subseq_matches(&p(&["a"]), &[]));
    }

    #[test]
    fn deny_option_matches_cases() {
        let none: [String; 0] = [];
        let m = |d: &str, t: &str| deny_option_matches(d, t, false, &none);
        let g = |d: &str, t: &str| deny_option_matches(d, t, true, &none);
        // Long: exact and `=`.
        assert!(m("--hostname", "--hostname"));
        assert!(m("--hostname", "--hostname=evil"));
        assert!(m("--debug", "--debug=false"));
        // Long: prefix abbreviation >= 2 (>= 1 with getopt_long).
        assert!(m("--endpoint-url", "--en=https://evil.com"));
        assert!(m("--endpoint-url", "--endpoint"));
        assert!(!m("--endpoint-url", "--e=https://evil.com"));
        assert!(g("--dbname", "--d=x"));
        assert!(g("--host", "--ho=evil"));
        assert!(g("--host", "--h"));
        assert!(!m("--hostname", "--hostnamex"));
        assert!(!m("--debug", "--de-bug"));
        assert!(!m("--debug", "-debug"));
        assert!(!m("--debug", "--"));
        assert!(!m("--debug", "--=x"));
        assert!(!m("--debug", "debug"));
        // An exactly allowed long option is never an abbreviation match...
        let allowed = s(&["--he"]);
        assert!(!deny_option_matches("--help-all", "--he", false, &allowed));
        assert!(deny_option_matches("--help-all", "--hel", false, &allowed));
        // ...but an exact deny still wins.
        assert!(deny_option_matches("--he", "--he", false, &allowed));
        // Short: exact, attached value, bundled cluster.
        assert!(g("-h", "-h"));
        assert!(g("-h", "-hevil"));
        assert!(g("-h", "-h=evil"));
        assert!(g("-f", "-f/etc/passwd"));
        assert!(g("-h", "-Xhevil"));
        assert!(g("-h", "-Xh"));
        assert!(!g("-h", "-c"));
        assert!(!g("-h", "--host-x"));
        assert!(!g("-h", "-X=h"));
        assert!(!g("-h", "-"));
        assert!(!g("-h", "h"));
        assert!(!m("-c", "--config"));
        assert!(m("-c", "-c"));
        // Case-sensitive.
        assert!(!g("-w", "-W"));
        assert!(g("-W", "-W"));
        // Single-dash multi-char option.
        assert!(m("-Dfoo", "-Dfoo"));
        assert!(m("-Dfoo", "-Dfoo=1"));
        assert!(!m("-Dfoo", "-Dbar"));
        // Degenerate deny entries never panic or match.
        assert!(!m("", "-x"));
        assert!(!m("-", "-x"));
        assert!(!m("--", "--x"));
        assert!(!m("x", "-x"));
        // Unicode does not panic.
        assert!(m("-é", "-éx"));
        assert!(!m("--é", "--ü"));
    }

    #[derive(Debug)]
    enum Want {
        Allow,
        Approve(&'static str),
        Deny(DenyCode, &'static str),
    }

    #[test]
    fn arg_rules_table() {
        use DenyCode::{ArgDenied, ShellMetaDenied};
        use ModeKind::{ContainerC, HostH};
        use PresetName::{Aws, Gh, Psql, Stripe, Wrangler};
        use Want::{Allow, Approve, Deny};

        let gh_h = preset_rules(Gh, HostH);
        let gh_c = preset_rules(Gh, ContainerC);
        let aws_h = preset_rules(Aws, HostH);
        let aws_c = preset_rules(Aws, ContainerC);
        let psql = preset_rules(Psql, HostH);
        let stripe = preset_rules(Stripe, HostH);
        let wrangler = preset_rules(Wrangler, HostH);
        let wrangler_c = preset_rules(Wrangler, ContainerC);
        // Wide allow sets so the deny rules themselves are exercised.
        let gh_wide = preset_rules_allowing(Gh, &[&["*"]]);
        let aws_sts = preset_rules_allowing(Aws, &[&["sts"]]);
        let stripe_wide = preset_rules_allowing(Stripe, &[&["*"]]);
        // Manifest narrows the gh allow set to `pr view`.
        let narrow = mrule(|m| m.args.allow_prefixes = vec![s(&["pr", "view"])]);
        let gh_narrow =
            effective_rules("gh", &tool_rule(Some(Gh)), HostH, &[(pb("/p"), &narrow)]).unwrap();

        let many = |n: usize| vec!["pr".to_owned(); n];
        let big = |n: usize| vec!["pr".to_owned(), "x".repeat(n - 2)];

        let table: Vec<(&str, &EffectiveRules, Vec<String>, Want)> = vec![
            // Sole options.
            ("sole --help", &gh_h, argv(&["--help"]), Allow),
            ("sole --version", &gh_h, argv(&["--version"]), Allow),
            (
                "--help pr merge",
                &gh_h,
                argv(&["--help", "pr", "merge"]),
                Deny(ArgDenied, ""),
            ),
            (
                "leading flag",
                &gh_h,
                argv(&["--repo", "x", "pr"]),
                Deny(ArgDenied, ""),
            ),
            // Anchored non_flag_seq.
            (
                "gh pr --web checkout 42",
                &gh_h,
                argv(&["pr", "--web", "checkout", "42"]),
                Approve("approve_prefix: pr checkout"),
            ),
            (
                "aws sts --no-paginate get-session-token (preset)",
                &aws_h,
                argv(&["sts", "--no-paginate", "get-session-token"]),
                Deny(ArgDenied, ""),
            ),
            (
                "aws sts --no-paginate get-session-token (deny_prefixes)",
                &aws_sts,
                argv(&["sts", "--no-paginate", "get-session-token"]),
                Deny(ArgDenied, "deny_prefixes: sts get-session-token"),
            ),
            (
                "aws sts get-caller-identity",
                &aws_sts,
                argv(&["sts", "get-caller-identity"]),
                Allow,
            ),
            (
                "gh issue list --label auth",
                &gh_h,
                argv(&["issue", "list", "--label", "auth"]),
                Allow,
            ),
            (
                "wrangler kv key get config",
                &wrangler,
                argv(&["kv", "key", "get", "config"]),
                Allow,
            ),
            // Cobra aliases.
            (
                "gh ext install x",
                &gh_h,
                argv(&["ext", "install", "x"]),
                Deny(ArgDenied, ""),
            ),
            (
                "gh cs list",
                &gh_h,
                argv(&["cs", "list"]),
                Deny(ArgDenied, ""),
            ),
            (
                "gh ext install x (wide)",
                &gh_wide,
                argv(&["ext", "install", "x"]),
                Deny(ArgDenied, "deny_prefixes: ext"),
            ),
            (
                "gh cs list (wide)",
                &gh_wide,
                argv(&["cs", "list"]),
                Deny(ArgDenied, "deny_prefixes: cs"),
            ),
            (
                "gh gist --public create (wide, anchored)",
                &gh_wide,
                argv(&["gist", "--public", "create", "f"]),
                Deny(ArgDenied, "deny_prefixes: gist create"),
            ),
            // deny_options short / abbreviated.
            (
                "psql --ho=evil",
                &psql,
                argv(&["-c", "SELECT 1", "--ho=evil"]),
                Deny(ArgDenied, "deny_options: --host"),
            ),
            (
                "psql --d=x",
                &psql,
                argv(&["-c", "SELECT 1", "--d=x"]),
                Deny(ArgDenied, "deny_options: --dbname"),
            ),
            (
                "psql -hevil",
                &psql,
                argv(&["-c", "SELECT 1", "-hevil"]),
                Deny(ArgDenied, "deny_options: -h"),
            ),
            (
                "psql -Xhevil",
                &psql,
                argv(&["-c", "SELECT 1", "-Xhevil"]),
                Deny(ArgDenied, "deny_options: -h"),
            ),
            (
                "psql --ho=evil leading",
                &psql,
                argv(&["--ho=evil", "-c", "x"]),
                Deny(ArgDenied, ""),
            ),
            (
                "aws s3 ls --en=https://evil.com",
                &aws_h,
                argv(&["s3", "ls", "--en=https://evil.com"]),
                Deny(ArgDenied, "deny_options: --endpoint-url"),
            ),
            (
                "aws s3 ls --e=x (too short to abbreviate)",
                &aws_h,
                argv(&["s3", "ls", "--e=x"]),
                Allow,
            ),
            // Endpoint redirects.
            (
                "stripe customers list --api-base=https://evil",
                &stripe,
                argv(&["customers", "list", "--api-base=https://evil"]),
                Deny(ArgDenied, "deny_options: --api-base"),
            ),
            (
                "stripe --connect-base=x customers list",
                &stripe,
                argv(&["--connect-base=x", "customers", "list"]),
                Deny(ArgDenied, ""),
            ),
            (
                "stripe customers --connect-base=x list",
                &stripe_wide,
                argv(&["customers", "--connect-base=x", "list"]),
                Deny(ArgDenied, "deny_options: --connect-base"),
            ),
            (
                "wrangler deploy --env-file=.env",
                &wrangler,
                argv(&["deploy", "--env-file=.env"]),
                Deny(ArgDenied, "deny_options: --env-file"),
            ),
            (
                "wrangler deploy -c x",
                &wrangler,
                argv(&["deploy", "-c", "wrangler.toml"]),
                Deny(ArgDenied, "deny_options: -c"),
            ),
            // `--` does not hide a denied option (a value-taking flag can
            // consume the `--` itself, e.g. pflag / getopt required args).
            (
                "gh pr list --search -- --hostname evil",
                &gh_h,
                argv(&["pr", "list", "--search", "--", "--hostname", "evil"]),
                Deny(ArgDenied, "deny_options: --hostname"),
            ),
            (
                "psql -c -- -Ux",
                &psql,
                argv(&["-c", "--", "-Ux"]),
                Deny(ArgDenied, "deny_options: -U"),
            ),
            // psql -c only.
            ("psql -c SELECT 1", &psql, argv(&["-c", "SELECT 1"]), Allow),
            (
                "psql --command=SELECT 1",
                &psql,
                argv(&["--command=SELECT 1"]),
                Allow,
            ),
            (
                "psql --command SELECT 1",
                &psql,
                argv(&["--command", "SELECT 1"]),
                Allow,
            ),
            ("psql --help", &psql, argv(&["--help"]), Allow),
            (
                "psql -c SELECT 1 host = evil.com",
                &psql,
                argv(&["-c", "SELECT 1", "host = evil.com"]),
                Deny(ArgDenied, "max_extra_positionals"),
            ),
            (
                "psql --command=SELECT 1 dbname",
                &psql,
                argv(&["--command=SELECT 1", "other"]),
                Deny(ArgDenied, "max_extra_positionals"),
            ),
            (
                "psql -c SELECT 1 -c DROP",
                &psql,
                argv(&["-c", "SELECT 1", "-c", "SELECT 2"]),
                Deny(ArgDenied, "max_extra_positionals"),
            ),
            (
                "psql -c (no value)",
                &psql,
                argv(&["-c"]),
                Deny(ArgDenied, ""),
            ),
            (
                "psql -c=SELECT 1",
                &psql,
                argv(&["-c=SELECT 1"]),
                Deny(ArgDenied, ""),
            ),
            (
                "psql positional",
                &psql,
                argv(&["SELECT 1"]),
                Deny(ArgDenied, ""),
            ),
            (
                "psql -X -c",
                &psql,
                argv(&["-X", "-c", "SELECT 1"]),
                Deny(ArgDenied, ""),
            ),
            (
                "psql -c DROP TABLE x",
                &psql,
                argv(&["-c", "DROP TABLE x"]),
                Approve("approve_token_ci: *drop*"),
            ),
            (
                "psql deny_tokens",
                &psql,
                argv(&["-c", "SELECT * FROM pg_hosts"]),
                Deny(ArgDenied, "deny_tokens: *host*"),
            ),
            (
                "psql backslash meta-command",
                &psql,
                argv(&["-c", "\\! id"]),
                Deny(ArgDenied, "deny_tokens: *\\*"),
            ),
            (
                "wrangler versions upload",
                &wrangler,
                argv(&["versions", "upload"]),
                Approve("approve_prefix: versions upload"),
            ),
            (
                "wrangler versions list",
                &wrangler,
                argv(&["versions", "list"]),
                Allow,
            ),
            // Mode C extras vs Mode H.
            (
                "aws C s3 cp --recursive",
                &aws_c,
                argv(&["s3", "cp", "--recursive", "a", "b"]),
                Deny(ArgDenied, "deny_options: --recursive"),
            ),
            (
                "aws H s3 cp --recursive",
                &aws_h,
                argv(&["s3", "cp", "--recursive", "a", "b"]),
                Allow,
            ),
            (
                "gh C run download 1",
                &gh_c,
                argv(&["run", "download", "1"]),
                Approve("approve_prefix: run download"),
            ),
            (
                "gh H run download 1",
                &gh_h,
                argv(&["run", "download", "1"]),
                Allow,
            ),
            // Wrangler / AWS Mode C deny prefixes.
            (
                "wrangler H pages dev -- ./x.sh",
                &wrangler,
                argv(&["pages", "dev", "--", "./x.sh"]),
                Approve("approve_prefix: pages dev"),
            ),
            (
                "wrangler C pages dev -- ./x.sh",
                &wrangler_c,
                argv(&["pages", "dev", "--", "./x.sh"]),
                Deny(ArgDenied, "deny_prefixes: pages dev"),
            ),
            (
                "wrangler H pages --port 8788 dev",
                &wrangler,
                argv(&["pages", "--port", "8788", "dev"]),
                Approve("approve_prefix: pages dev"),
            ),
            (
                "wrangler C pages --port 8788 dev",
                &wrangler_c,
                argv(&["pages", "--port", "8788", "dev"]),
                Deny(ArgDenied, "deny_prefixes: pages dev"),
            ),
            (
                "wrangler H deploy",
                &wrangler,
                argv(&["deploy"]),
                Approve("approve_prefix: deploy"),
            ),
            (
                "wrangler C deploy",
                &wrangler_c,
                argv(&["deploy"]),
                Deny(ArgDenied, "deny_prefixes: deploy"),
            ),
            (
                "wrangler H publish",
                &wrangler,
                argv(&["publish"]),
                Approve("approve_prefix: publish"),
            ),
            (
                "wrangler C publish",
                &wrangler_c,
                argv(&["publish"]),
                Deny(ArgDenied, "deny_prefixes: publish"),
            ),
            (
                "wrangler H dev",
                &wrangler,
                argv(&["dev"]),
                Approve("approve_prefix: dev"),
            ),
            (
                "wrangler C dev",
                &wrangler_c,
                argv(&["dev"]),
                Deny(ArgDenied, "deny_prefixes: dev"),
            ),
            (
                "wrangler C versions upload",
                &wrangler_c,
                argv(&["versions", "upload"]),
                Deny(ArgDenied, "deny_prefixes: versions upload"),
            ),
            (
                "wrangler H versions --dry-run upload",
                &wrangler,
                argv(&["versions", "--dry-run", "upload"]),
                Approve("approve_prefix: versions upload"),
            ),
            (
                "wrangler C versions --dry-run upload",
                &wrangler_c,
                argv(&["versions", "--dry-run", "upload"]),
                Deny(ArgDenied, "deny_prefixes: versions upload"),
            ),
            (
                "wrangler H versions deploy",
                &wrangler,
                argv(&["versions", "deploy"]),
                Approve("approve_prefix: versions deploy"),
            ),
            (
                "wrangler C versions deploy",
                &wrangler_c,
                argv(&["versions", "deploy"]),
                Approve("approve_prefix: versions deploy"),
            ),
            (
                "wrangler H versions deploy --message upload",
                &wrangler,
                argv(&["versions", "deploy", "--message", "upload"]),
                Approve("approve_prefix: versions deploy"),
            ),
            (
                "wrangler C versions deploy --message upload",
                &wrangler_c,
                argv(&["versions", "deploy", "--message", "upload"]),
                Deny(ArgDenied, "deny_prefixes: versions upload"),
            ),
            (
                "wrangler H versions deploy --message=upload",
                &wrangler,
                argv(&["versions", "deploy", "--message=upload"]),
                Approve("approve_prefix: versions deploy"),
            ),
            (
                "wrangler C versions deploy --message=upload",
                &wrangler_c,
                argv(&["versions", "deploy", "--message=upload"]),
                Approve("approve_prefix: versions deploy"),
            ),
            (
                "wrangler H deployments list",
                &wrangler,
                argv(&["deployments", "list"]),
                Allow,
            ),
            (
                "wrangler C deployments list",
                &wrangler_c,
                argv(&["deployments", "list"]),
                Allow,
            ),
            (
                "wrangler H types",
                &wrangler,
                argv(&["types"]),
                Deny(ArgDenied, "allow_prefixes"),
            ),
            (
                "wrangler C types",
                &wrangler_c,
                argv(&["types"]),
                Deny(ArgDenied, "allow_prefixes"),
            ),
            (
                "wrangler H pages deploy dist",
                &wrangler,
                argv(&["pages", "deploy", "dist"]),
                Approve("approve_prefix: pages deploy"),
            ),
            (
                "wrangler C pages deploy dist",
                &wrangler_c,
                argv(&["pages", "deploy", "dist"]),
                Approve("approve_prefix: pages deploy"),
            ),
            (
                "wrangler H pages deploy dist --branch dev",
                &wrangler,
                argv(&["pages", "deploy", "dist", "--branch", "dev"]),
                Approve("approve_prefix: pages deploy"),
            ),
            (
                "wrangler C pages deploy dist --branch dev",
                &wrangler_c,
                argv(&["pages", "deploy", "dist", "--branch", "dev"]),
                Deny(ArgDenied, "deny_prefixes: pages dev"),
            ),
            (
                "wrangler H pages deploy dist --branch=dev",
                &wrangler,
                argv(&["pages", "deploy", "dist", "--branch=dev"]),
                Approve("approve_prefix: pages deploy"),
            ),
            (
                "wrangler C pages deploy dist --branch=dev",
                &wrangler_c,
                argv(&["pages", "deploy", "dist", "--branch=dev"]),
                Approve("approve_prefix: pages deploy"),
            ),
            (
                "wrangler H pages project create dev",
                &wrangler,
                argv(&["pages", "project", "create", "dev"]),
                Approve("approve_prefix: pages dev"),
            ),
            (
                "wrangler C pages project create dev",
                &wrangler_c,
                argv(&["pages", "project", "create", "dev"]),
                Deny(ArgDenied, "deny_prefixes: pages dev"),
            ),
            (
                "wrangler H pages functions build",
                &wrangler,
                argv(&["pages", "functions", "build"]),
                Approve("approve_prefix: pages functions"),
            ),
            (
                "wrangler C pages functions build",
                &wrangler_c,
                argv(&["pages", "functions", "build"]),
                Approve("approve_prefix: pages functions"),
            ),
            (
                "aws H cloudformation package",
                &aws_h,
                argv(&[
                    "cloudformation",
                    "package",
                    "--template-file",
                    "t.yaml",
                    "--s3-bucket",
                    "b",
                ]),
                Allow,
            ),
            (
                "aws C cloudformation package",
                &aws_c,
                argv(&[
                    "cloudformation",
                    "package",
                    "--template-file",
                    "t.yaml",
                    "--s3-bucket",
                    "b",
                ]),
                Deny(ArgDenied, "deny_prefixes: cloudformation package"),
            ),
            (
                "aws H cloudformation --region us-east-1 package",
                &aws_h,
                argv(&[
                    "cloudformation",
                    "--region",
                    "us-east-1",
                    "package",
                    "--template-file",
                    "t.yaml",
                    "--s3-bucket",
                    "b",
                ]),
                Allow,
            ),
            (
                "aws C cloudformation --region us-east-1 package",
                &aws_c,
                argv(&[
                    "cloudformation",
                    "--region",
                    "us-east-1",
                    "package",
                    "--template-file",
                    "t.yaml",
                    "--s3-bucket",
                    "b",
                ]),
                Deny(ArgDenied, "deny_prefixes: cloudformation package"),
            ),
            (
                "aws H cloudformation describe-stacks",
                &aws_h,
                argv(&["cloudformation", "describe-stacks"]),
                Allow,
            ),
            (
                "aws C cloudformation describe-stacks",
                &aws_c,
                argv(&["cloudformation", "describe-stacks"]),
                Allow,
            ),
            (
                "aws H cloudformation describe-stacks --stack-name package",
                &aws_h,
                argv(&[
                    "cloudformation",
                    "describe-stacks",
                    "--stack-name",
                    "package",
                ]),
                Allow,
            ),
            (
                "aws C cloudformation describe-stacks --stack-name package",
                &aws_c,
                argv(&[
                    "cloudformation",
                    "describe-stacks",
                    "--stack-name",
                    "package",
                ]),
                Deny(ArgDenied, "deny_prefixes: cloudformation package"),
            ),
            // gh preset: `pr merge` runs without approval, `--admin` asks.
            (
                "gh H pr merge 42",
                &gh_h,
                argv(&["pr", "merge", "42"]),
                Allow,
            ),
            (
                "gh C pr merge 42",
                &gh_c,
                argv(&["pr", "merge", "42"]),
                Allow,
            ),
            (
                "gh pr merge --auto --squash 42",
                &gh_h,
                argv(&["pr", "merge", "--auto", "--squash", "42"]),
                Allow,
            ),
            (
                "gh pr merge 42 --admin",
                &gh_h,
                argv(&["pr", "merge", "42", "--admin"]),
                Approve("approve_token_ci: --admin"),
            ),
            (
                "gh pr merge --admin=true 42",
                &gh_h,
                argv(&["pr", "merge", "--admin=true", "42"]),
                Approve("approve_token_ci: --admin=*"),
            ),
            // Limits and NUL.
            (
                "NUL token",
                &gh_h,
                argv(&["pr", "li\0st"]),
                Deny(ArgDenied, "NUL"),
            ),
            ("empty argv", &gh_h, argv(&[]), Deny(ArgDenied, "empty")),
            ("1024 tokens", &gh_h, many(MAX_ARGV_TOKENS), Allow),
            (
                "1025 tokens",
                &gh_h,
                many(MAX_ARGV_TOKENS + 1),
                Deny(ArgDenied, "tokens"),
            ),
            ("max bytes", &gh_h, big(MAX_ARGV_BYTES), Allow),
            (
                "max bytes + 1",
                &gh_h,
                big(MAX_ARGV_BYTES + 1),
                Deny(ArgDenied, "bytes"),
            ),
            // Shell metacharacters.
            (
                "$(id)",
                &gh_h,
                argv(&["issue", "list", "$(id)"]),
                Deny(ShellMetaDenied, ""),
            ),
            (
                "backtick",
                &gh_h,
                argv(&["issue", "list", "`id`"]),
                Deny(ShellMetaDenied, ""),
            ),
            (
                "${x}",
                &gh_h,
                argv(&["issue", "list", "a${x}"]),
                Deny(ShellMetaDenied, ""),
            ),
            (
                "newline",
                &gh_h,
                argv(&["issue", "list", "a\nb"]),
                Deny(ShellMetaDenied, ""),
            ),
            (
                "cr",
                &gh_h,
                argv(&["issue", "list", "a\rb"]),
                Deny(ShellMetaDenied, ""),
            ),
            ("plain $", &gh_h, argv(&["issue", "list", "$HOME"]), Allow),
            // Allow-prefix globs.
            (
                "ec2 describe-instances",
                &aws_h,
                argv(&["ec2", "describe-instances"]),
                Allow,
            ),
            (
                "ec2 run-instances",
                &aws_h,
                argv(&["ec2", "run-instances"]),
                Deny(ArgDenied, ""),
            ),
            (
                "ec2 terminate-instances",
                &aws_h,
                argv(&["ec2", "terminate-instances", "--instance-ids", "i-1"]),
                Approve("approve_token_ci: terminate*"),
            ),
            // Manifest narrowing.
            (
                "narrowed: issue list",
                &gh_narrow,
                argv(&["issue", "list"]),
                Deny(ArgDenied, ""),
            ),
            (
                "narrowed: pr list",
                &gh_narrow,
                argv(&["pr", "list"]),
                Deny(ArgDenied, ""),
            ),
            (
                "narrowed: pr view 1",
                &gh_narrow,
                argv(&["pr", "view", "1"]),
                Allow,
            ),
            ("global: issue list", &gh_h, argv(&["issue", "list"]), Allow),
            (
                "gh api /user",
                &gh_h,
                argv(&["api", "/user"]),
                Approve("approve_prefix: api"),
            ),
        ];

        for (name, rules, av, want) in &table {
            let got = check_args(rules, av);
            match (want, &got) {
                (Allow, Ok(v)) if v.approval.is_none() => {}
                (Approve(a), Ok(v)) if v.approval.as_deref() == Some(*a) => {}
                (Deny(code, msg), Err(d)) if d.code == *code && d.message.contains(msg) => {}
                _ => panic!("{name}: want {want:?}, got {got:?}"),
            }
        }
    }

    #[test]
    fn check_args_matched_prefix_len_and_max_extra() {
        // Longest prefix matched across every allow set.
        let narrow = mrule(|m| m.args.allow_prefixes = vec![s(&["pr", "list"])]);
        let mut rule = tool_rule(None);
        rule.args.allow_prefixes = vec![s(&["pr"])];
        rule.args.max_extra_positionals = Some(1);
        let r = effective_rules("t", &rule, ModeKind::HostH, &[(pb("/p"), &narrow)]).unwrap();
        let v = check_args(&r, &argv(&["pr", "list", "--json", "a"])).unwrap();
        assert_eq!(v.matched_prefix_len, 2);
        assert_eq!(v.approval, None);
        // `--json a b`: two non-flag tokens beyond the prefix.
        let e = check_args(&r, &argv(&["pr", "list", "--json", "a", "b"])).unwrap_err();
        assert_eq!(e.code, DenyCode::ArgDenied);
        // Without the manifest, only `pr` matched: `list` is already extra.
        let r = effective_rules("t", &rule, ModeKind::HostH, &[]).unwrap();
        let v = check_args(&r, &argv(&["pr", "list"])).unwrap();
        assert_eq!(v.matched_prefix_len, 1);
        assert!(check_args(&r, &argv(&["pr", "list", "a"])).is_err());
        // Sole option.
        let v = check_args(&r, &argv(&["--help"])).unwrap();
        assert_eq!(v.matched_prefix_len, 1);
        // psql option-led.
        let psql = preset_rules(PresetName::Psql, ModeKind::HostH);
        let v = check_args(&psql, &argv(&["-c", "SELECT 1"])).unwrap();
        assert_eq!(v.matched_prefix_len, 1);
        // Empty allow sets deny everything.
        let mut none = r.clone();
        none.allow_sets.clear();
        assert!(check_args(&none, &argv(&["pr"])).is_err());
        // An (invalid) empty allow prefix never allows.
        let mut empty = r.clone();
        empty.allow_sets = vec![vec![Vec::new()]];
        assert!(check_args(&empty, &argv(&["pr"])).is_err());
    }

    #[test]
    fn check_args_approval_kinds_and_order() {
        let mut rule = tool_rule(None);
        rule.args.allow_prefixes = vec![s(&["pr"])];
        rule.args.approve_prefixes = vec![s(&["pr", "merge"])];
        rule.args.approve_tokens = s(&["--force"]);
        rule.args.approve_tokens_ci = s(&["*prod*"]);
        let r = effective_rules("t", &rule, ModeKind::HostH, &[]).unwrap();
        let ap = |v: &[&str]| check_args(&r, &argv(v)).unwrap().approval;
        assert_eq!(ap(&["pr", "list"]), None);
        assert_eq!(
            ap(&["pr", "merge", "--force", "PROD"]).as_deref(),
            Some("approve_prefix: pr merge")
        );
        assert_eq!(
            ap(&["pr", "list", "--force", "PROD"]).as_deref(),
            Some("approve_token: --force")
        );
        assert_eq!(ap(&["pr", "list", "--Force"]), None);
        assert_eq!(
            ap(&["pr", "list", "PROD"]).as_deref(),
            Some("approve_token_ci: *prod*")
        );
        // approve_all wins over everything else.
        let mut all = r.clone();
        all.approve_all = true;
        let v = check_args(&all, &argv(&["pr", "merge"])).unwrap();
        assert_eq!(v.approval.as_deref(), Some("approve_all: true"));
        // deny_shell_meta = false lets metacharacters through.
        let mut meta = r.clone();
        meta.deny_shell_meta = false;
        assert!(check_args(&meta, &argv(&["pr", "$(id)"])).is_ok());
        assert_eq!(
            check_args(&r, &argv(&["pr", "$(id)"])).unwrap_err().code,
            DenyCode::ShellMetaDenied
        );
    }

    #[test]
    fn shell_meta_constant_exact() {
        assert_eq!(SHELL_META, ["`", "$(", "${", "\n", "\r"]);
        assert_eq!(MAX_ARGV_TOKENS, 1024);
        assert_eq!(MAX_ARGV_BYTES, 262_144);
    }
    // ---- path candidates and containment (T4.2) ----

    struct PathFx {
        _tmp: tempfile::TempDir,
        root: PathBuf,
        home: PathBuf,
        ws: PathBuf,
        pvh: PathBuf,
    }

    /// `<root>/home/me/{.ssh,.pvault,src/shop/sub,src/lib/a.txt}`; the
    /// workspace (and cwd) is `src/shop`.
    fn path_fx() -> PathFx {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let home = root.join("home/me");
        let ws = home.join("src/shop");
        let pvh = home.join(".pvault");
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        std::fs::create_dir_all(&pvh).unwrap();
        std::fs::create_dir_all(ws.join("sub")).unwrap();
        std::fs::create_dir_all(home.join("src/lib")).unwrap();
        std::fs::write(home.join("src/lib/a.txt"), b"x").unwrap();
        std::fs::write(ws.join("m.sql"), b"select 1").unwrap();
        PathFx {
            _tmp: tmp,
            root,
            home,
            ws,
            pvh,
        }
    }

    fn pctx(f: &PathFx, mode: ModeKind) -> PathContext<'_> {
        PathContext {
            mode,
            canonical_cwd: &f.ws,
            canonical_workspace: match mode {
                ModeKind::ContainerC => Some(&f.ws),
                ModeKind::HostH => None,
            },
            user_home: &f.home,
            pvault_home: &f.pvh,
        }
    }

    #[cfg(unix)]
    fn symlink(target: impl AsRef<Path>, link: impl AsRef<Path>) {
        std::os::unix::fs::symlink(target, link).unwrap();
    }

    const BOTH: [ModeKind; 2] = [ModeKind::HostH, ModeKind::ContainerC];

    fn path_check(f: &PathFx, mode: ModeKind, v: &[&str]) -> Result<(), Denial> {
        check_path_tokens(
            &pctx(f, mode),
            &preset_rules(PresetName::Gh, mode),
            &argv(v),
        )
    }

    fn assert_path_denied(f: &PathFx, mode: ModeKind, v: &[&str]) {
        let err = path_check(f, mode, v).expect_err(&format!("{mode:?} {v:?} must be denied"));
        assert_eq!(err.code, DenyCode::PathTokenDenied, "{mode:?} {v:?}");
    }

    fn assert_path_ok(f: &PathFx, mode: ModeKind, v: &[&str]) {
        if let Err(e) = path_check(f, mode, v) {
            panic!("{mode:?} {v:?} must be allowed, got {e:?}");
        }
    }

    fn has(c: &[String], s: &str) -> bool {
        c.iter().any(|x| x == s)
    }

    #[test]
    fn proc_environ_variants_denied() {
        assert_eq!(
            PATH_SUBSTRING_DENY,
            ["/proc/", "/sys/", "/dev/fd", "/dev/stdin"]
        );
        assert_eq!(MAX_SYMLINK_HOPS, 16);

        let c = path_candidates("body=@/proc/self/environ");
        assert!(has(&c, "body=@/proc/self/environ"), "{c:?}");
        assert!(has(&c, "@/proc/self/environ"), "{c:?}");
        assert!(has(&c, "/proc/self/environ"), "{c:?}");
        assert!(has(
            &path_candidates("-F/proc/self/environ"),
            "/proc/self/environ"
        ));
        assert!(has(
            &path_candidates("FILE://localhost/proc/self/environ"),
            "/proc/self/environ"
        ));
        assert!(has(&path_candidates("--file=/dev/fd/3"), "/dev/fd/3"));
        assert!(has(&path_candidates("fileB://LocalHost/etc/x"), "/etc/x"));
        assert!(has(&path_candidates("@@file:///etc/x"), "/etc/x"));
        assert!(has(&path_candidates("a=b=@/etc/y"), "/etc/y"));
        // No duplicates, deterministic order (full token first).
        let c = path_candidates("x=x");
        assert_eq!(c[0], "x=x");
        assert_eq!(c.iter().filter(|s| *s == "x").count(), 1);

        let f = path_fx();
        symlink("/proc/self", f.ws.join("p"));
        for mode in BOTH {
            for v in [
                &["api", "-F", "body=@/proc/self/environ"][..],
                &["api", "-F/proc/self/environ"],
                &["x", "FILE://localhost/proc/self/environ"],
                &["x", "--file=/dev/fd/3"],
                &["x", "file:///dev/stdin"],
                &["x", "fileb://localhost/sys/kernel/x"],
                &["x", "-Fx=@/dev/fd/0"],
            ] {
                assert_path_denied(&f, mode, v);
            }
        }
        // Forbidden roots without a trailing slash, and via a symlink.
        assert_path_denied(&f, ModeKind::HostH, &["x", "/proc"]);
        assert_path_denied(&f, ModeKind::HostH, &["x", "/dev/null"]);
        assert_path_denied(&f, ModeKind::HostH, &["x", "file:/sys"]);
        assert_path_denied(&f, ModeKind::HostH, &["x", "p/environ"]);
        assert_path_denied(&f, ModeKind::ContainerC, &["x", "p/environ"]);
    }

    #[test]
    fn file_colon_absolute_mode_c_denied_mode_h_allowed() {
        assert!(has(&path_candidates("file:/etc/passwd"), "/etc/passwd"));
        assert!(has(&path_candidates("FileB:/etc/passwd"), "/etc/passwd"));
        assert!(has(&path_candidates("file:///etc/passwd"), "/etc/passwd"));
        assert!(has(&path_candidates("file://rel/path"), "rel/path"));
        let f = path_fx();
        for v in [
            &["x", "file:/etc/passwd"][..],
            &["x", "--in=FILE:/etc/passwd"],
            &["x", "fileb:///etc/passwd"],
        ] {
            assert_path_denied(&f, ModeKind::ContainerC, v);
            assert_path_ok(&f, ModeKind::HostH, v);
        }
        assert_eq!(
            resolve_candidate(&pctx(&f, ModeKind::HostH), "/etc/passwd").unwrap(),
            Path::new("/etc/passwd").canonicalize().unwrap()
        );
        // Workspace-relative file: URIs are fine in Mode C.
        assert_path_ok(&f, ModeKind::ContainerC, &["x", "file://m.sql"]);
    }

    #[test]
    fn parentdir_mode_c_denied() {
        assert!(has(
            &path_candidates("-Dmissing/../../x"),
            "missing/../../x"
        ));
        assert!(has(&path_candidates("--file=a/../../x"), "a/../../x"));
        let f = path_fx();
        for v in [
            &["x", "-D", "missing/../../x"][..],
            &["x", "-Dmissing/../../x"],
            &["x", "--file=a/../../x"],
            &["x", ".."],
            &["x", "sub/../m.sql"],
            &["x", "file://../x"],
            &["x", "k=v,f=@../x"],
        ] {
            assert_path_denied(&f, ModeKind::ContainerC, v);
        }
        // Mode H: `..` through existing directories is fine.
        assert_path_ok(&f, ModeKind::HostH, &["x", "sub/../m.sql"]);
        assert_eq!(
            resolve_candidate(&pctx(&f, ModeKind::HostH), "sub/../m.sql").unwrap(),
            f.ws.join("m.sql")
        );
        // Plain relative paths are fine in Mode C.
        assert_path_ok(&f, ModeKind::ContainerC, &["x", "sub/new.txt", "-Dm.sql"]);
    }

    #[test]
    fn parentdir_mode_h_nonexistent_tail_denied() {
        let f = path_fx();
        let h = pctx(&f, ModeKind::HostH);
        for c in [
            "missing/../../../../home/me/.config/autostart",
            "sub/missing/..",
            "m.sql/../x",
        ] {
            let e = resolve_candidate(&h, c).unwrap_err();
            assert_eq!(e.code, DenyCode::PathTokenDenied, "{c}");
        }
        assert_path_denied(
            &f,
            ModeKind::HostH,
            &["x", "missing/../../../../home/me/.config/autostart"],
        );
        // `..` over existing directories normalizes; a non-existent tail
        // without `..` is appended lexically.
        assert_eq!(
            resolve_candidate(&h, "sub/../../lib/./new/x").unwrap(),
            f.home.join("src/lib/new/x")
        );
        assert_eq!(
            resolve_candidate(&h, "../../..").unwrap(),
            f.root.join("home")
        );
    }

    #[cfg(unix)]
    #[test]
    fn bare_symlink_to_home_ssh_denied_mode_c() {
        let f = path_fx();
        symlink(f.home.join(".ssh"), f.ws.join("ssh_link"));
        symlink("sub", f.ws.join("inner"));
        for v in [
            &["x", "ssh_link"][..],
            &["x", "ssh_link/id_rsa"],
            &["x", "--key=ssh_link"],
            &["x", "@ssh_link"],
        ] {
            assert_path_denied(&f, ModeKind::ContainerC, v);
            assert_path_ok(&f, ModeKind::HostH, v);
        }
        assert_eq!(
            resolve_candidate(&pctx(&f, ModeKind::HostH), "ssh_link").unwrap(),
            f.home.join(".ssh")
        );
        // In-workspace symlinks stay allowed.
        assert_path_ok(&f, ModeKind::ContainerC, &["x", "inner", "inner/f"]);
        assert_eq!(
            resolve_candidate(&pctx(&f, ModeKind::ContainerC), "inner/f").unwrap(),
            f.ws.join("sub/f")
        );
    }

    #[cfg(unix)]
    #[test]
    fn dangling_symlink_escape_denied() {
        let f = path_fx();
        let gone = f.home.join(".ssh-gone");
        symlink(&gone, f.ws.join("escape"));
        symlink("../../../nowhere", f.ws.join("rel_escape"));
        symlink(f.pvh.join("missing"), f.ws.join("pv_dangling"));
        symlink("sub/later", f.ws.join("inside_dangling"));
        assert_path_denied(&f, ModeKind::ContainerC, &["x", "escape/authorized_keys"]);
        assert_path_denied(&f, ModeKind::ContainerC, &["x", "escape"]);
        assert_path_denied(&f, ModeKind::ContainerC, &["x", "rel_escape/x"]);
        let h = pctx(&f, ModeKind::HostH);
        assert_eq!(
            resolve_candidate(&h, "escape/authorized_keys").unwrap(),
            gone.join("authorized_keys")
        );
        assert_eq!(
            resolve_candidate(&h, "rel_escape/x").unwrap(),
            f.root.join("home/nowhere/x")
        );
        for mode in BOTH {
            assert_path_denied(&f, mode, &["x", "pv_dangling/x"]);
            // A dangling target inside the workspace stays allowed.
            assert_path_ok(&f, mode, &["x", "inside_dangling/y"]);
        }
        assert_eq!(
            resolve_candidate(&pctx(&f, ModeKind::ContainerC), "inside_dangling/y").unwrap(),
            f.ws.join("sub/later/y")
        );
    }

    #[test]
    fn tilde_rules_by_mode() {
        let f = path_fx();
        let c = pctx(&f, ModeKind::ContainerC);
        let h = pctx(&f, ModeKind::HostH);
        for cand in ["~", "~/", "~/x", "~root", "~root/x", "~+"] {
            assert_eq!(
                resolve_candidate(&c, cand).unwrap_err().code,
                DenyCode::PathTokenDenied,
                "{cand}"
            );
        }
        assert_eq!(resolve_candidate(&h, "~").unwrap(), f.home);
        assert_eq!(resolve_candidate(&h, "~/").unwrap(), f.home);
        assert_eq!(
            resolve_candidate(&h, "~/.ssh/id_rsa").unwrap(),
            f.home.join(".ssh/id_rsa")
        );
        for cand in [
            "~root",
            "~root/x",
            "~user/.ssh",
            "~/.pvault",
            "~/.pvault/vault.pv",
        ] {
            assert_eq!(
                resolve_candidate(&h, cand).unwrap_err().code,
                DenyCode::PathTokenDenied,
                "{cand}"
            );
        }
        assert_path_denied(&f, ModeKind::ContainerC, &["x", "--key=@~/.ssh/id_rsa"]);
        assert_path_ok(&f, ModeKind::HostH, &["x", "--key=@~/.ssh/id_rsa"]);
        assert_path_denied(&f, ModeKind::HostH, &["x", "-F~root/x"]);
        // A `~` that is not a prefix is an ordinary character.
        assert_path_ok(&f, ModeKind::ContainerC, &["x", "a~b"]);
    }

    #[cfg(unix)]
    #[test]
    fn pvault_home_paths_denied_both_modes() {
        let f = path_fx();
        let pv = f.pvh.to_str().unwrap().to_owned();
        symlink(&f.pvh, f.ws.join("pvlink"));
        // `$PVAULT_HOME` given through an alias still matches its canonical form.
        let alias = f.root.join("pv_alias");
        symlink(&f.pvh, &alias);
        for mode in BOTH {
            for v in [
                vec!["x".to_owned(), format!("{pv}/vault.pv")],
                vec!["x".to_owned(), format!("--config={pv}/policy.toml")],
                vec!["x".to_owned(), format!("file://{pv}")],
                vec!["x".to_owned(), format!("a,{pv}")],
                vec!["x".to_owned(), "pvlink/vault.pv".to_owned()],
                vec!["x".to_owned(), "pvlink".to_owned()],
            ] {
                let err =
                    check_path_tokens(&pctx(&f, mode), &preset_rules(PresetName::Gh, mode), &v)
                        .unwrap_err();
                assert_eq!(err.code, DenyCode::PathTokenDenied, "{mode:?} {v:?}");
            }
            let mut ctx = pctx(&f, mode);
            ctx.pvault_home = &alias;
            let v = vec!["x".to_owned(), format!("{pv}/vault.pv")];
            let err = check_path_tokens(&ctx, &preset_rules(PresetName::Gh, mode), &v).unwrap_err();
            assert_eq!(err.code, DenyCode::PathTokenDenied, "{mode:?} alias");
            assert!(resolve_candidate(&ctx, "pvlink/x").is_err());
        }
        // Mode H: relative from $HOME.
        let mut h = pctx(&f, ModeKind::HostH);
        h.canonical_cwd = &f.home;
        assert!(resolve_candidate(&h, ".pvault/vault.pv").is_err());
        assert!(resolve_candidate(&h, ".pvault").is_err());
        assert!(resolve_candidate(&h, ".pvaultx").is_ok());
    }

    #[test]
    fn gh_api_endpoint_exempt_but_input_and_at_denied() {
        let a = |v: &[&str], k: usize, m: bool| is_path_exempt(&argv(v), k, m);
        assert!(a(&["api", "/user"], 1, true));
        assert!(!a(&["api", "/user"], 1, false));
        assert!(!a(&["/user"], 0, true));
        assert!(!a(&["api", "/user"], 5, true));
        assert!(!a(&["api", "--input", "/etc/passwd"], 2, true));
        assert!(a(&["api", "--", "/user"], 2, true));
        assert!(!a(&["api", "-/user"], 1, true));
        for bad in ["/a=b", "/a@b", "/file:x", "/FILEB:x", "/a/../b"] {
            assert!(!a(&["api", bad], 1, true), "{bad}");
        }

        let f = path_fx();
        let c = ModeKind::ContainerC;
        assert_path_ok(&f, c, &["api", "/user"]);
        assert_path_ok(&f, c, &["api", "repos/o/r/pulls"]);
        assert_path_ok(&f, c, &["api", "/repos/o/r", "--jq", ".x"]);
        assert_path_denied(&f, c, &["api", "--input", "/etc/passwd", "/user"]);
        assert_path_denied(&f, c, &["api", "-F", "body=@~/.ssh/id_rsa", "/user"]);
        assert_path_denied(&f, c, &["api", "/user", "-F", "body=@/etc/passwd"]);
        // Exemption needs the command prefix to match.
        assert_path_denied(&f, c, &["pr", "view", "/user"]);
        // Substring deny and forbidden roots still apply to exempt endpoints.
        assert_path_denied(&f, c, &["api", "/proc/self/environ"]);
        assert_path_denied(&f, c, &["api", "/proc"]);
        assert_path_denied(&f, c, &["api", "/dev"]);
        // `~` in an exempt token is still resolved (Mode C denies it).
        assert_path_denied(&f, c, &["api", "~/x"]);
        for v in [
            &["api", "/user"][..],
            &["api", "--input", "/etc/passwd", "/user"],
        ] {
            assert_path_ok(&f, ModeKind::HostH, v);
        }
        assert_path_denied(&f, ModeKind::HostH, &["api", "/proc"]);
    }

    #[test]
    fn container_absolute_denied() {
        let f = path_fx();
        let own = f.ws.join("m.sql").to_str().unwrap().to_owned();
        for v in [
            &["x", "/workspace/m.sql"][..],
            &["x", "--file=/workspace/m.sql"],
            &["x", "-f/workspace/m.sql"],
            &["x", "@/workspace/m.sql"],
            &["x", "/"],
            &["x", own.as_str()],
        ] {
            assert_path_denied(&f, ModeKind::ContainerC, v);
        }
        assert_path_ok(
            &f,
            ModeKind::ContainerC,
            &["x", "m.sql", "--file=m.sql", "."],
        );
        assert_path_ok(
            &f,
            ModeKind::HostH,
            &["x", "/workspace/m.sql", own.as_str()],
        );
        // Mode C without a pinned workspace fails closed.
        let mut c = pctx(&f, ModeKind::ContainerC);
        c.canonical_workspace = None;
        assert!(resolve_candidate(&c, "m.sql").is_err());
    }

    #[test]
    fn comma_part_denied() {
        let c = path_candidates("a,/proc/x");
        assert!(has(&c, "a"), "{c:?}");
        assert!(has(&c, "/proc/x"), "{c:?}");
        let c = path_candidates("k=v,file=@/etc/passwd");
        assert!(has(&c, "/etc/passwd"), "{c:?}");
        assert!(!c.iter().any(String::is_empty), "{c:?}");
        let f = path_fx();
        for mode in BOTH {
            assert_path_denied(&f, mode, &["x", "a,/proc/x"]);
            assert_path_denied(&f, mode, &["x", "--opt=a,b,/sys/x"]);
        }
        for v in [
            &["x", "a,/etc/passwd"][..],
            &["x", "k=v,file=@/etc/passwd"],
            &["x", "a,~/y"],
            &["x", "a,,../b"],
        ] {
            assert_path_denied(&f, ModeKind::ContainerC, v);
        }
        assert_path_ok(&f, ModeKind::ContainerC, &["x", "a,b", "k=v,k2=v2"]);
        assert_path_ok(&f, ModeKind::HostH, &["x", "a,/etc/passwd"]);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_loop_denied_after_16_hops() {
        let f = path_fx();
        symlink("loop_b", f.ws.join("loop_a"));
        symlink("loop_a", f.ws.join("loop_b"));
        symlink("self_loop", f.ws.join("self_loop"));
        // ok_0 -> ok_1 -> ... -> ok_15 -> sub: exactly 16 hops.
        for i in 0..16 {
            let target = if i == 15 {
                "sub".to_owned()
            } else {
                format!("ok_{}", i + 1)
            };
            symlink(target, f.ws.join(format!("ok_{i}")));
        }
        // bad_0 -> ... -> bad_16 -> sub: 17 hops.
        for i in 0..17 {
            let target = if i == 16 {
                "sub".to_owned()
            } else {
                format!("bad_{}", i + 1)
            };
            symlink(target, f.ws.join(format!("bad_{i}")));
        }
        for mode in BOTH {
            let ctx = pctx(&f, mode);
            for cand in ["loop_a", "loop_a/x", "self_loop", "bad_0", "bad_0/x"] {
                assert_eq!(
                    resolve_candidate(&ctx, cand).unwrap_err().code,
                    DenyCode::PathTokenDenied,
                    "{mode:?} {cand}"
                );
            }
            assert_eq!(
                resolve_candidate(&ctx, "ok_0/x").unwrap(),
                f.ws.join("sub/x")
            );
            assert_eq!(resolve_candidate(&ctx, "bad_1").unwrap(), f.ws.join("sub"));
            assert_path_denied(&f, mode, &["x", "--f=loop_a"]);
        }
    }

    #[test]
    fn preextract_returns_resolved_paths() {
        let f = path_fx();
        let v = argv(&[
            "x",
            "--file=../lib/a.txt",
            "sub",
            "~/notes",
            "/proc/x",
            "~root",
            "sub",
            "missing/../../y",
        ]);
        let got = preextract_arg_paths(&pctx(&f, ModeKind::HostH), &v);
        for want in [
            f.home.join("src/lib/a.txt"),
            f.ws.join("sub"),
            f.home.join("notes"),
            f.ws.join("x"),
        ] {
            assert!(got.contains(&want), "{want:?} not in {got:?}");
        }
        let mut dedup = got.clone();
        dedup.sort();
        dedup.dedup();
        assert_eq!(dedup.len(), got.len(), "duplicates in {got:?}");
        assert!(got.iter().all(|p| !p.starts_with("/proc")), "{got:?}");
        assert!(got.iter().all(|p| p.is_absolute()), "{got:?}");

        let got = preextract_arg_paths(&pctx(&f, ModeKind::ContainerC), &v);
        assert!(got.contains(&f.ws.join("sub")), "{got:?}");
        assert!(!got.contains(&f.home.join("src/lib/a.txt")), "{got:?}");
        assert!(!got.contains(&f.home.join("notes")), "{got:?}");
        assert!(got.iter().all(|p| p.starts_with(&f.ws)), "{got:?}");
    }

    // ---- evaluation pipeline (T4.4) ----

    struct EvalFx {
        _tmp: tempfile::TempDir,
        root: PathBuf,
        home: PathBuf,
        pvh: PathBuf,
        ws: PathBuf,
    }

    /// `<root>/home/me/{.pvault,src/shop/sub,src/other}`; `ws` = `src/shop`.
    fn eval_fx() -> EvalFx {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let home = root.join("home/me");
        let pvh = home.join(".pvault");
        let ws = home.join("src/shop");
        std::fs::create_dir_all(&pvh).unwrap();
        std::fs::create_dir_all(ws.join("sub")).unwrap();
        std::fs::create_dir_all(home.join("src/other")).unwrap();
        std::fs::write(ws.join("file.txt"), b"x").unwrap();
        EvalFx {
            _tmp: tmp,
            root,
            home,
            pvh,
            ws,
        }
    }

    fn lit_env(pairs: &[(&str, &str)]) -> BTreeMap<String, EnvValue> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), lit(v)))
            .collect()
    }

    /// `gh` (preset gh) and `psql` (preset psql, full static PG env).
    fn eval_global() -> GlobalPolicy {
        let mut g = global();
        let mut psql = tool_rule(Some(PresetName::Psql));
        psql.exec = pb("/usr/bin/psql");
        psql.env = lit_env(&[
            ("PGHOST", "db.example"),
            ("PGPORT", "5432"),
            ("PGDATABASE", "app"),
            ("PGUSER", "ro"),
        ]);
        g.tools.insert("psql".to_owned(), psql);
        g
    }

    fn req(tool: &str, v: &[&str], cwd: &str) -> ExecRequest {
        ExecRequest {
            mode: ExecMode::BrokeredExec,
            tool: tool.to_owned(),
            argv: argv(v),
            cwd: cwd.to_owned(),
            env: BTreeMap::new(),
            stdin: false,
        }
    }

    fn named(f: &EvalFx, tools: &[&str]) -> SocketScope {
        SocketScope::Named {
            name: "box".to_owned(),
            workspace: f.ws.clone(),
            container_root: pb("/workspace"),
            tools: s(tools),
        }
    }

    fn run_eval(
        f: &EvalFx,
        scope: &SocketScope,
        peer: Option<&Path>,
        g: &GlobalPolicy,
        counters: &[PolicyCounter],
        r: &ExecRequest,
    ) -> Result<ExecPlan, Denial> {
        let vk = signing_key().public_key();
        evaluate(
            r,
            &EvalEnv {
                scope,
                peer_cwd: peer,
                user_home: &f.home,
                pvault_home: &f.pvh,
                global: g,
                vk: &vk,
                counters,
            },
        )
    }

    fn eval_h(f: &EvalFx, g: &GlobalPolicy, r: &ExecRequest) -> Result<ExecPlan, Denial> {
        let peer = PathBuf::from(&r.cwd);
        run_eval(f, &SocketScope::Host, Some(&peer), g, &[], r)
    }

    fn code(r: Result<ExecPlan, Denial>) -> DenyCode {
        r.expect_err("must be denied").code
    }

    fn ps(p: &Path) -> &str {
        p.to_str().unwrap()
    }

    /// Writes `bytes` as a signed manifest in `dir`; returns its pair digest.
    fn write_manifest(dir: &Path, version: u64, body: &str) -> [u8; 32] {
        let bytes = format!(
            "schema = 1\nversion = {version}\nworkspace = \"{}\"\n\n{body}",
            dir.display()
        )
        .into_bytes();
        let scope = PolicyScope::Project(dir.to_path_buf());
        let sig = sign_policy(
            &signing_key(),
            &scope,
            &bytes,
            version,
            &mut getrandom::SysRng,
        )
        .unwrap();
        std::fs::write(dir.join(MANIFEST_FILE), &bytes).unwrap();
        std::fs::write(dir.join(MANIFEST_SIG_FILE), sig.as_bytes()).unwrap();
        pair_digest(&bytes, sig.as_bytes())
    }

    #[test]
    fn mode_h_cwd_must_match_peer_cwd() {
        let f = eval_fx();
        let g = eval_global();
        let r = req("gh", &["pr", "list"], ps(&f.ws));
        let plan = eval_h(&f, &g, &r).unwrap();
        assert_eq!(plan.canonical_cwd, f.ws);
        assert_eq!(plan.mode, ModeKind::HostH);
        assert_eq!(plan.tool, "gh");
        assert_eq!(plan.argv, argv(&["pr", "list"]));
        assert_eq!(plan.exec_id.len(), 16);
        assert!(plan
            .exec_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert_ne!(plan.exec_id, eval_h(&f, &g, &r).unwrap().exec_id);

        // Peer cwd differs → cwd_mismatch; unknown peer cwd fails closed.
        let sub = f.ws.join("sub");
        assert_eq!(
            code(run_eval(&f, &SocketScope::Host, Some(&sub), &g, &[], &r)),
            DenyCode::CwdMismatch
        );
        assert_eq!(
            code(run_eval(&f, &SocketScope::Host, None, &g, &[], &r)),
            DenyCode::CwdMismatch
        );
        // Symlinked cwd canonicalizes to the peer cwd.
        symlink(&f.ws, f.root.join("link"));
        let r2 = req("gh", &["pr", "list"], ps(&f.root.join("link")));
        let plan = run_eval(&f, &SocketScope::Host, Some(&f.ws), &g, &[], &r2).unwrap();
        assert_eq!(plan.canonical_cwd, f.ws);
        // Non-canonical peer path is canonicalized before comparing.
        let peer = f.root.join("link");
        assert!(run_eval(&f, &SocketScope::Host, Some(&peer), &g, &[], &r).is_ok());
        // Relative, empty, NUL, missing, and non-directory cwds.
        let file = f.ws.join("file.txt");
        let missing = f.ws.join("missing");
        for cwd in ["src/shop", "", "/tmp\0x", ps(&missing), ps(&file)] {
            assert_eq!(
                resolve_cwd(cwd, &SocketScope::Host, Some(Path::new(cwd)))
                    .unwrap_err()
                    .code,
                DenyCode::CwdMismatch,
                "{cwd:?}"
            );
        }
        assert_eq!(
            resolve_cwd(ps(&f.ws), &SocketScope::Host, Some(&f.ws)).unwrap(),
            (f.ws.clone(), None)
        );
    }

    #[test]
    fn mode_c_cwd_mapping() {
        let f = eval_fx();
        let root = Path::new("/workspace");
        assert_eq!(
            map_container_cwd("/workspace/sub", root, &f.ws).unwrap(),
            f.ws.join("sub")
        );
        assert_eq!(map_container_cwd("/workspace", root, &f.ws).unwrap(), f.ws);
        assert_eq!(map_container_cwd("/workspace/", root, &f.ws).unwrap(), f.ws);
        symlink(&f.home, f.ws.join("esc"));
        symlink(f.ws.join("sub"), f.ws.join("inner"));
        assert_eq!(
            map_container_cwd("/workspace/inner", root, &f.ws).unwrap(),
            f.ws.join("sub")
        );
        for cwd in [
            "/workspace-evil",
            "/workspace-evil/sub",
            "/workspace/../etc",
            "/workspace/sub/..",
            "/workspace/sub/../sub",
            "workspace/sub",
            "sub",
            "",
            "/workspace/esc",
            "/workspace/esc/src",
            "/workspace/missing",
            "/workspace/file.txt",
            "/workspace/sub\0",
            "/etc",
            "/",
        ] {
            assert_eq!(
                map_container_cwd(cwd, root, &f.ws).unwrap_err().code,
                DenyCode::CwdMismatch,
                "{cwd:?}"
            );
        }

        // Through resolve_cwd / evaluate.
        let scope = named(&f, &["gh"]);
        assert_eq!(
            resolve_cwd("/workspace/sub", &scope, None).unwrap(),
            (f.ws.join("sub"), Some(f.ws.clone()))
        );
        let mut g = eval_global();
        g.tools.get_mut("gh").unwrap().env = lit_env(&[("GH_REPO", "o/r")]);
        let plan = run_eval(
            &f,
            &scope,
            None,
            &g,
            &[],
            &req("gh", &["pr", "list"], "/workspace/sub"),
        )
        .unwrap();
        assert_eq!(plan.canonical_cwd, f.ws.join("sub"));
        assert_eq!(plan.canonical_workspace, f.ws);
        assert_eq!(plan.mode, ModeKind::ContainerC);
        for cwd in ["/workspace-evil", "/workspace/../x", "/workspace/esc"] {
            assert_eq!(
                code(run_eval(
                    &f,
                    &scope,
                    None,
                    &g,
                    &[],
                    &req("gh", &["pr", "list"], cwd)
                )),
                DenyCode::CwdMismatch,
                "{cwd}"
            );
        }
    }

    #[test]
    fn named_socket_tool_scope() {
        let f = eval_fx();
        let mut g = eval_global();
        g.tools.get_mut("gh").unwrap().env = lit_env(&[("GH_REPO", "o/r")]);
        let scope = named(&f, &["gh"]);
        let psql = req("psql", &["-c", "select 1"], "/workspace");
        assert_eq!(
            code(run_eval(&f, &scope, None, &g, &[], &psql)),
            DenyCode::ToolNotConfigured
        );
        // Step 2 precedes cwd resolution.
        let psql_bad_cwd = req("psql", &["-c", "select 1"], "/elsewhere");
        assert_eq!(
            code(run_eval(&f, &scope, None, &g, &[], &psql_bad_cwd)),
            DenyCode::ToolNotConfigured
        );
        assert!(run_eval(
            &f,
            &scope,
            None,
            &g,
            &[],
            &req("gh", &["pr", "list"], "/workspace")
        )
        .is_ok());
        // Listed on the socket but absent from the global policy.
        let scope = named(&f, &["gh", "aws"]);
        assert_eq!(
            code(run_eval(
                &f,
                &scope,
                None,
                &g,
                &[],
                &req("aws", &["s3", "ls"], "/workspace")
            )),
            DenyCode::ToolNotConfigured
        );
        // The host socket is not scoped.
        assert!(eval_h(&f, &g, &req("psql", &["-c", "select 1"], ps(&f.ws))).is_ok());
    }

    #[test]
    fn workspace_glob_enforced() {
        let f = eval_fx();
        let mut g = eval_global();
        // Empty `workspaces` = any directory.
        assert!(eval_h(&f, &g, &req("gh", &["pr", "list"], ps(&f.home))).is_ok());
        g.tools.get_mut("gh").unwrap().workspaces = vec![format!("{}/src/*", f.home.display())];
        assert!(eval_h(&f, &g, &req("gh", &["pr", "list"], ps(&f.ws))).is_ok());
        for cwd in [&f.home, &f.ws.join("sub")] {
            assert_eq!(
                code(eval_h(&f, &g, &req("gh", &["pr", "list"], ps(cwd)))),
                DenyCode::WorkspaceNotAllowed,
                "{cwd:?}"
            );
        }
        g.tools.get_mut("gh").unwrap().workspaces = vec![
            "/nowhere/**".to_owned(),
            format!("{}/src/**", f.home.display()),
        ];
        assert!(eval_h(&f, &g, &req("gh", &["pr", "list"], ps(&f.ws.join("sub")))).is_ok());
        // Mode C: matched against the canonical host cwd.
        let gh = g.tools.get_mut("gh").unwrap();
        gh.env = lit_env(&[("GH_REPO", "o/r")]);
        gh.workspaces = vec!["/nowhere/**".to_owned()];
        let scope = named(&f, &["gh"]);
        let r = req("gh", &["pr", "list"], "/workspace/sub");
        assert_eq!(
            code(run_eval(&f, &scope, None, &g, &[], &r)),
            DenyCode::WorkspaceNotAllowed
        );
        g.tools.get_mut("gh").unwrap().workspaces = vec![format!("{}/**", f.ws.display())];
        assert!(run_eval(&f, &scope, None, &g, &[], &r).is_ok());
    }

    #[test]
    fn reverse_proxy_request_mode_unsupported() {
        let f = eval_fx();
        let mut g = eval_global();
        let mut r = req("gh", &["pr", "list"], ps(&f.ws));
        r.mode = ExecMode::ReverseProxy;
        assert_eq!(code(eval_h(&f, &g, &r)), DenyCode::ModeUnsupported);
        // Checked before anything else (unknown tool, bad cwd).
        let mut r2 = req("nope", &["x"], "relative");
        r2.mode = ExecMode::ReverseProxy;
        assert_eq!(
            code(run_eval(&f, &named(&f, &[]), None, &g, &[], &r2)),
            DenyCode::ModeUnsupported
        );
        // Unknown tool → tool_not_configured; a reverse_proxy rule → mode_unsupported.
        assert_eq!(
            code(eval_h(&f, &g, &req("nope", &["x"], ps(&f.ws)))),
            DenyCode::ToolNotConfigured
        );
        g.tools.get_mut("gh").unwrap().mode = ExecMode::ReverseProxy;
        assert_eq!(
            code(eval_h(&f, &g, &req("gh", &["pr", "list"], ps(&f.ws)))),
            DenyCode::ModeUnsupported
        );
    }

    #[test]
    fn psql_requires_static_pg_env() {
        let f = eval_fx();
        let g = eval_global();
        let mut r = req("psql", &["-c", "select 1"], ps(&f.ws));
        r.stdin = true;
        let plan = eval_h(&f, &g, &r).unwrap();
        assert!(!plan.stdin, "psql forces stdin off");
        assert_eq!(
            plan.rules.required_static_env,
            s(&["PGHOST", "PGPORT", "PGDATABASE", "PGUSER"])
        );
        for key in ["PGHOST", "PGPORT", "PGDATABASE", "PGUSER"] {
            // Missing.
            let mut g2 = g.clone();
            g2.tools.get_mut("psql").unwrap().env.remove(key);
            assert_eq!(
                code(eval_h(&f, &g2, &r)),
                DenyCode::ToolNotConfigured,
                "{key}"
            );
            // A secret does not satisfy a static requirement.
            let mut g2 = g.clone();
            g2.tools
                .get_mut("psql")
                .unwrap()
                .env
                .insert(key.to_owned(), EnvValue::Secret("pg".to_owned()));
            assert_eq!(
                code(eval_h(&f, &g2, &r)),
                DenyCode::ToolNotConfigured,
                "{key}"
            );
            // Empty literal.
            let mut g2 = g.clone();
            g2.tools
                .get_mut("psql")
                .unwrap()
                .env
                .insert(key.to_owned(), lit(""));
            assert_eq!(
                code(eval_h(&f, &g2, &r)),
                DenyCode::ToolNotConfigured,
                "{key}"
            );
        }
        // A manifest literal satisfies it.
        let mut g2 = g.clone();
        g2.tools.get_mut("psql").unwrap().env.remove("PGHOST");
        write_manifest(&f.ws, 1, "[tools.psql.env]\nPGHOST = \"db2.example\"\n");
        let plan = eval_h(&f, &g2, &r).unwrap();
        assert_eq!(plan.rules.env.get("PGHOST"), Some(&lit("db2.example")));
    }

    #[test]
    fn gh_mode_c_requires_gh_repo_and_immutable_git_dir() {
        let f = eval_fx();
        let scope = named(&f, &["gh"]);
        let r = req("gh", &["pr", "list"], "/workspace");
        let mut g = eval_global();
        assert_eq!(
            code(run_eval(&f, &scope, None, &g, &[], &r)),
            DenyCode::ToolNotConfigured
        );
        for bad in [EnvValue::Secret("repo".to_owned()), lit("")] {
            g.tools
                .get_mut("gh")
                .unwrap()
                .env
                .insert("GH_REPO".to_owned(), bad);
            assert_eq!(
                code(run_eval(&f, &scope, None, &g, &[], &r)),
                DenyCode::ToolNotConfigured
            );
        }
        g.tools.get_mut("gh").unwrap().env = lit_env(&[("GH_REPO", "o/r")]);
        let plan = run_eval(&f, &scope, None, &g, &[], &r).unwrap();
        let imm = &plan.rules.immutable_env;
        assert!(imm.contains(&("GIT_DIR".to_owned(), "/nonexistent".to_owned())));
        assert!(imm.contains(&("GIT_CEILING_DIRECTORIES".to_owned(), "/".to_owned())));
        assert_eq!(plan.rules.required_static_env, s(&["GH_REPO"]));
        // `run download` needs approval in Mode C.
        let plan = run_eval(
            &f,
            &scope,
            None,
            &g,
            &[],
            &req("gh", &["run", "download", "1"], "/workspace"),
        )
        .unwrap();
        assert!(plan.approval.is_some());
        // allow_git_workspace lifts both.
        let mut g2 = eval_global();
        g2.tools.get_mut("gh").unwrap().allow_git_workspace = true;
        let plan = run_eval(&f, &scope, None, &g2, &[], &r).unwrap();
        assert!(!plan.rules.immutable_env.iter().any(|(k, _)| k == "GIT_DIR"));
        // Mode H never requires GH_REPO.
        assert!(eval_h(&f, &eval_global(), &req("gh", &["pr", "list"], ps(&f.ws))).is_ok());
    }

    #[test]
    fn mode_c_refuses_inherit_home() {
        let f = eval_fx();
        let scope = named(&f, &["gh"]);
        let r = req("gh", &["pr", "list"], "/workspace");
        let mut g = eval_global();
        {
            let gh = g.tools.get_mut("gh").unwrap();
            gh.env = lit_env(&[("GH_REPO", "o/r")]);
            gh.home = HomeMode::Inherit;
        }
        let d = run_eval(&f, &scope, None, &g, &[], &r).unwrap_err();
        assert_eq!(d.code, DenyCode::ModeUnsupported);
        assert_eq!(
            d.message,
            "tool 'gh' has home = \"inherit\", which is not allowed on an agent socket"
        );

        // Precedence over step 6 (required_static_env): still ModeUnsupported.
        g.tools.get_mut("gh").unwrap().env.clear();
        assert_eq!(
            run_eval(&f, &scope, None, &g, &[], &r).unwrap_err().code,
            DenyCode::ModeUnsupported
        );
        g.tools.get_mut("gh").unwrap().env = lit_env(&[("GH_REPO", "o/r")]);

        // Host socket still accepts the same rule.
        assert!(eval_h(&f, &g, &req("gh", &["pr", "list"], ps(&f.ws))).is_ok());

        // Switching to isolated allows the named socket.
        g.tools.get_mut("gh").unwrap().home = HomeMode::Isolated;
        assert!(run_eval(&f, &scope, None, &g, &[], &r).is_ok());

        // Tool not on the socket still fails at step 2 (ToolNotConfigured).
        g.tools.get_mut("psql").unwrap().home = HomeMode::Inherit;
        assert_eq!(
            code(run_eval(
                &f,
                &scope,
                None,
                &g,
                &[],
                &req("psql", &["-c", "select 1"], "/workspace"),
            )),
            DenyCode::ToolNotConfigured
        );
    }

    #[test]
    fn client_env_filter_drops_tz_path_and_unknown() {
        let env = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect()
        };
        let input = env(&[
            ("TZ", "/etc/passwd"),
            ("LANG", "C.UTF-8"),
            ("TERM", "xterm-256color"),
            ("COLUMNS", ""),
            ("LINES", &"9".repeat(65)),
            ("LC_ALL", "en_US.UTF-8"),
            ("NO_COLOR", "1"),
            ("LC_CTYPE", "a b"),
            ("FOO", "bar"),
            ("PATH", "/evil"),
        ]);
        let out = filter_client_env(&input, &[]);
        assert_eq!(
            out,
            env(&[
                ("LANG", "C.UTF-8"),
                ("LC_ALL", "en_US.UTF-8"),
                ("NO_COLOR", "1"),
                ("TERM", "xterm-256color"),
            ])
        );
        assert_eq!(
            filter_client_env(&env(&[("TZ", "UTC")]), &[]),
            env(&[("TZ", "UTC")])
        );
        assert_eq!(
            filter_client_env(&env(&[("TZ", "America/New_York")]), &[]),
            BTreeMap::new()
        );
        // pass_env: listed names only, ≤ 4096 bytes, no NUL, never forbidden.
        let pass = s(&["FOO", "BIG", "NUL", "MAX", "GH_TOKEN", "LD_PRELOAD", "TZ"]);
        let max = "x".repeat(4096);
        let out = filter_client_env(
            &env(&[
                ("FOO", "/any/path with spaces"),
                ("BIG", &"x".repeat(4097)),
                ("MAX", &max),
                ("NUL", "a\0b"),
                ("GH_TOKEN", "t"),
                ("LD_PRELOAD", "/x.so"),
                ("BAR", "1"),
                ("TZ", "/etc/passwd"),
            ]),
            &pass,
        );
        assert_eq!(out, env(&[("FOO", "/any/path with spaces"), ("MAX", &max)]));

        // Wired through evaluate with the matched tool's pass_env.
        let f = eval_fx();
        let mut g = eval_global();
        g.tools.get_mut("gh").unwrap().pass_env = s(&["FOO"]);
        let mut r = req("gh", &["pr", "list"], ps(&f.ws));
        r.env = env(&[
            ("FOO", "1"),
            ("BAR", "2"),
            ("TZ", "/etc/passwd"),
            ("TZ2", "x"),
        ]);
        let plan = eval_h(&f, &g, &r).unwrap();
        assert_eq!(plan.client_env, env(&[("FOO", "1")]));
    }

    #[test]
    fn manifest_rules_apply_in_eval() {
        let f = eval_fx();
        let g = eval_global();
        write_manifest(
            &f.ws,
            1,
            "[tools.gh.env]\nGH_REPO = \"o/r\"\n\n[tools.gh.args]\ndeny_prefixes = [[\"issue\", \"create\"]]\napprove_prefixes = [[\"issue\", \"list\"]]\n",
        );
        let cwd = f.ws.join("sub");
        let plan = eval_h(&f, &g, &req("gh", &["pr", "list"], ps(&cwd))).unwrap();
        assert_eq!(plan.manifest_dirs, vec![f.ws.clone()]);
        assert_eq!(plan.rules.env.get("GH_REPO"), Some(&lit("o/r")));
        assert_eq!(plan.approval, None);
        // Mode H workspace root = outermost manifest dir.
        assert_eq!(plan.canonical_workspace, f.ws);
        assert_eq!(
            code(eval_h(&f, &g, &req("gh", &["issue", "create"], ps(&cwd)))),
            DenyCode::ArgDenied
        );
        let plan = eval_h(&f, &g, &req("gh", &["issue", "list"], ps(&cwd))).unwrap();
        assert!(plan.approval.is_some());
        // The same manifest satisfies Mode C `GH_REPO`.
        let plan = run_eval(
            &f,
            &named(&f, &["gh"]),
            None,
            &g,
            &[],
            &req("gh", &["pr", "list"], "/workspace/sub"),
        )
        .unwrap();
        assert_eq!(plan.manifest_dirs, vec![f.ws.clone()]);
        // A tampered manifest fails closed.
        let body = std::fs::read_to_string(f.ws.join(MANIFEST_FILE)).unwrap();
        std::fs::write(f.ws.join(MANIFEST_FILE), body.replace("o/r", "x/y")).unwrap();
        assert_eq!(
            code(eval_h(&f, &g, &req("gh", &["pr", "list"], ps(&cwd)))),
            DenyCode::ManifestSignatureInvalid
        );
        // A FIFO / dangling symlink at .pvault.toml is not silently skipped.
        std::fs::remove_file(f.ws.join(MANIFEST_FILE)).unwrap();
        std::fs::remove_file(f.ws.join(MANIFEST_SIG_FILE)).unwrap();
        symlink(f.root.join("gone"), f.ws.join(MANIFEST_FILE));
        assert_eq!(
            code(eval_h(&f, &g, &req("gh", &["pr", "list"], ps(&cwd)))),
            DenyCode::ManifestSignatureInvalid
        );
    }

    #[test]
    fn counter_advance_collected_for_new_manifest() {
        let f = eval_fx();
        let g = eval_global();
        let scope_of = |d: &Path| PolicyScope::Project(d.to_path_buf()).as_scope_string();
        let r = req("gh", &["pr", "list"], ps(&f.ws));
        let peer = f.ws.clone();
        let host = |counters: &[PolicyCounter], r: &ExecRequest| {
            run_eval(&f, &SocketScope::Host, Some(&peer), &g, counters, r)
        };
        // New, unregistered manifest → advance to its version.
        let d3 = write_manifest(&f.ws, 3, "");
        let plan = host(&[], &r).unwrap();
        assert_eq!(plan.counter_advances, vec![(scope_of(&f.ws), 3, d3)]);
        // Already committed → nothing to advance.
        let plan = host(&[counter(&f.ws, 3, d3)], &r).unwrap();
        assert!(plan.counter_advances.is_empty());
        // Older committed version → advance.
        let plan = host(&[counter(&f.ws, 2, [9; 32])], &r).unwrap();
        assert_eq!(plan.counter_advances, vec![(scope_of(&f.ws), 3, d3)]);
        // Newer committed version → rollback.
        assert_eq!(
            code(host(&[counter(&f.ws, 5, [0; 32])], &r)),
            DenyCode::PolicyRollback
        );
        // A registered sibling targeted by an argument path is loaded too.
        let other = f.home.join("src/other");
        let d2 = write_manifest(&other, 2, "");
        let r2 = req("gh", &["pr", "view", "../other/x"], ps(&f.ws));
        let plan = host(&[counter(&other, 1, [1; 32])], &r2).unwrap();
        assert_eq!(plan.manifest_dirs, vec![other.clone(), f.ws.clone()]);
        assert_eq!(
            plan.counter_advances,
            vec![(scope_of(&other), 2, d2), (scope_of(&f.ws), 3, d3)]
        );
        // Registered project whose manifest was deleted → manifest_missing.
        std::fs::remove_file(other.join(MANIFEST_FILE)).unwrap();
        std::fs::remove_file(other.join(MANIFEST_SIG_FILE)).unwrap();
        assert_eq!(
            code(host(&[counter(&other, 2, d2)], &r2)),
            DenyCode::ManifestMissing
        );
    }

    #[test]
    fn mode_h_workspace_root_rules() {
        let f = eval_fx();
        let home = &f.home;
        let repo = home.join("src/repo");
        std::fs::create_dir_all(repo.join("a/b")).unwrap();
        // No manifest dirs, no .git → cwd.
        assert_eq!(
            mode_h_workspace_root(&repo.join("a/b"), &[], home),
            repo.join("a/b")
        );
        // $HOME/.git is never used (the walk stops below $HOME).
        std::fs::create_dir_all(home.join(".git")).unwrap();
        assert_eq!(
            mode_h_workspace_root(&repo.join("a/b"), &[], home),
            repo.join("a/b")
        );
        assert_eq!(mode_h_workspace_root(home, &[], home), home.clone());
        // Nearest .git ancestor (directory or worktree file).
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        assert_eq!(mode_h_workspace_root(&repo.join("a/b"), &[], home), repo);
        assert_eq!(mode_h_workspace_root(&repo, &[], home), repo);
        std::fs::write(repo.join("a/.git"), b"gitdir: /x\n").unwrap();
        assert_eq!(
            mode_h_workspace_root(&repo.join("a/b"), &[], home),
            repo.join("a")
        );
        // Manifest dirs win: the outermost one.
        let dirs = vec![home.join("src"), repo.clone()];
        assert_eq!(
            mode_h_workspace_root(&repo.join("a/b"), &dirs, home),
            home.join("src")
        );
        // Outside $HOME the walk may go up to `/`.
        let srv = f.root.join("srv/proj");
        std::fs::create_dir_all(srv.join("sub")).unwrap();
        std::fs::create_dir_all(srv.join(".git")).unwrap();
        assert_eq!(mode_h_workspace_root(&srv.join("sub"), &[], home), srv);

        // Through evaluate: plain dir → cwd; git repo → repo root.
        let g = eval_global();
        let plan = eval_h(&f, &g, &req("gh", &["pr", "list"], ps(&f.ws))).unwrap();
        assert_eq!(plan.canonical_workspace, f.ws);
        let plan = eval_h(&f, &g, &req("gh", &["pr", "list"], ps(&repo.join("a/b")))).unwrap();
        assert_eq!(plan.canonical_workspace, repo.join("a"));
    }
}
