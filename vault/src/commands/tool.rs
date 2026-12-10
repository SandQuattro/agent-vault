//! `pvault tool add | rm | list | rehash`.
//!
//! Every mutating subcommand starts from the on-disk `policy.toml` only when
//! it is exactly the pair the daemon verified (`policy_verify{global}` ok and
//! matching `pair_digest`), or when `--rebase-unsigned` is passed; the edited
//! text then goes through the crash-safe [`sign_flow`].
//!
//! Policy text is edited line-wise (never re-serialized) so comments,
//! formatting and unrelated tables survive untouched.

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::cli::{self, ToolAddArgs, ToolCmd};
use crate::commands::policy::{format_preview, sign_flow};
use crate::ipc::proto::{ClientMsg, DaemonMsg};
use crate::paths::PvPaths;
use crate::policy::eval::{is_ancestor_or_self, path_inside_glob};
use crate::policy::presets::{is_forbidden_executable, PresetName};
use crate::policy::schema::{
    is_valid_tool_name, EnvValue, GlobalPolicy, HomeMode, MAX_GLOBAL_POLICY_LEN,
};
use crate::policy::sign::{pair_digest, read_policy_pair, PolicyScope};
use crate::shim::{self, AdminClient};
use crate::{fs_io, hex_lower, tty, ErrorCode, PvError, PvResult};

/// Upper bound for a pinned `exec` / `interpreter` file (512 MiB).
pub const MAX_EXEC_FILE_LEN: u64 = 536_870_912;
/// How long `<psql> --version` may run.
const VERSION_PROBE_TIMEOUT: Duration = Duration::from_secs(10);
/// Upper bound on captured `--version` output.
const VERSION_PROBE_MAX_OUTPUT: u64 = 65_536;

/// A tool definition built from `pvault tool add` flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolSpec {
    pub name: String,
    pub exec: PathBuf,
    pub interpreter: Option<PathBuf>,
    pub preset: Option<PresetName>,
    pub home: HomeMode,
    pub stdin: bool,
    pub pass_env: Vec<String>,
    pub env: Vec<(String, EnvValue)>,
    pub allow: Vec<Vec<String>>,
    pub sole_opts: Vec<String>,
    pub leading_opts: Vec<String>,
    pub deny: Vec<Vec<String>>,
    pub deny_opts: Vec<String>,
    pub deny_tokens: Vec<String>,
    pub approve_on: Vec<Vec<String>>,
    pub approve_on_tokens: Vec<String>,
    pub approve_on_tokens_ci: Vec<String>,
    pub approve_all: bool,
    pub workspaces: Vec<String>,
}

fn usage(msg: impl Into<String>) -> PvError {
    PvError::new(ErrorCode::Usage, msg)
}

fn invalid(msg: impl Into<String>) -> PvError {
    PvError::new(ErrorCode::PolicyInvalid, msg)
}

fn not_configured(name: &str) -> PvError {
    PvError::new(
        ErrorCode::ToolNotConfigured,
        format!("tool '{}' is not configured", tty::escape_display(name)),
    )
}

fn unexpected() -> PvError {
    PvError::new(ErrorCode::ProtocolError, "unexpected daemon reply")
}

fn print(text: &str) -> PvResult<()> {
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes())?;
    out.flush()?;
    Ok(())
}

/// Splits a `--allow` / `--deny` / `--approve-on` value on ASCII whitespace.
pub fn split_prefix(value: &str) -> PvResult<Vec<String>> {
    let tokens: Vec<String> = value.split_ascii_whitespace().map(str::to_owned).collect();
    if tokens.is_empty() {
        return Err(usage("command prefixes must contain at least one token"));
    }
    Ok(tokens)
}

/// Env name grammar `^[A-Za-z_][A-Za-z0-9_]{0,127}$`.
fn is_env_name(name: &str) -> bool {
    let b = name.as_bytes();
    match b.split_first() {
        Some((first, rest)) => {
            b.len() <= 128
                && (first.is_ascii_alphabetic() || *first == b'_')
                && rest.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
        }
        None => false,
    }
}

/// Parses `VAR=secret:S` or `VAR=literal:V` (split on the first `=`).
pub fn parse_env_flag(value: &str) -> PvResult<(String, EnvValue)> {
    let (var, val) = value
        .split_once('=')
        .ok_or_else(|| usage("--env expects VAR=secret:S or VAR=literal:V"))?;
    if !is_env_name(var) {
        return Err(usage(format!(
            "--env: invalid env name '{}'",
            tty::escape_display(var)
        )));
    }
    if val.contains('\0') {
        return Err(usage("--env: value contains a NUL byte"));
    }
    let parsed = if let Some(secret) = val.strip_prefix("secret:") {
        crate::vault::store::validate_secret_name(secret)?;
        EnvValue::Secret(secret.to_owned())
    } else if let Some(lit) = val.strip_prefix("literal:") {
        EnvValue::Literal(lit.to_owned())
    } else {
        return Err(usage("--env value must start with 'secret:' or 'literal:'"));
    };
    Ok((var.to_owned(), parsed))
}

fn split_all(values: &[String]) -> PvResult<Vec<Vec<String>>> {
    values.iter().map(|v| split_prefix(v)).collect()
}

impl ToolSpec {
    /// Builds a spec from `tool add` flags (`exec` / `interpreter` as given).
    pub fn from_args(args: &ToolAddArgs) -> PvResult<Self> {
        let stdin = if args.no_stdin {
            false
        } else if args.preset == Some(PresetName::Psql) {
            if args.stdin {
                return Err(usage("the psql preset forces stdin = false"));
            }
            false
        } else {
            true
        };
        let mut env: Vec<(String, EnvValue)> = Vec::new();
        for raw in &args.env {
            let (k, v) = parse_env_flag(raw)?;
            if env.iter().any(|(e, _)| *e == k) {
                return Err(usage(format!("--env: duplicate env name '{k}'")));
            }
            env.push((k, v));
        }
        Ok(Self {
            name: args.name.clone(),
            exec: args.exec.clone(),
            interpreter: args.interpreter.clone(),
            preset: args.preset,
            home: args.home,
            stdin,
            pass_env: args.pass_env.clone(),
            env,
            allow: split_all(&args.allow)?,
            sole_opts: args.sole_opt.clone(),
            leading_opts: args.leading_opt.clone(),
            deny: split_all(&args.deny)?,
            deny_opts: args.deny_opt.clone(),
            deny_tokens: args.deny_token.clone(),
            approve_on: split_all(&args.approve_on)?,
            approve_on_tokens: args.approve_on_token.clone(),
            approve_on_tokens_ci: args.approve_on_token_ci.clone(),
            approve_all: args.approve_all,
            workspaces: args.workspace.clone(),
        })
    }
}

// ---------------------------------------------------------------------------
// TOML rendering.
// ---------------------------------------------------------------------------

/// A TOML basic string (every control character and DEL escaped).
pub(crate) fn toml_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if c < '\u{20}' || c == '\u{7f}' => {
                out.push_str(&format!("\\u{:04X}", u32::from(c)));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A bare key when possible (`[A-Za-z0-9_-]+`), otherwise a quoted key.
fn toml_key(k: &str) -> String {
    if !k.is_empty()
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        k.to_owned()
    } else {
        toml_str(k)
    }
}

fn toml_list(items: &[String]) -> String {
    let inner: Vec<String> = items.iter().map(|s| toml_str(s)).collect();
    format!("[{}]", inner.join(", "))
}

fn toml_nested(items: &[Vec<String>]) -> String {
    let inner: Vec<String> = items.iter().map(|v| toml_list(v)).collect();
    format!("[{}]", inner.join(", "))
}

/// Renders `[tools.<name>]`, `[tools.<name>.env]` (when non-empty) and
/// `[tools.<name>.args]` (when any rule is set) as TOML text ending in a
/// newline.
pub fn render_tool_tables(
    spec: &ToolSpec,
    sha256: &str,
    interpreter_sha256: Option<&str>,
) -> String {
    let key = toml_key(&spec.name);
    let mut out = format!("[tools.{key}]\n");
    let mut kv = |k: &str, v: String| out.push_str(&format!("{k} = {v}\n"));
    kv("exec", toml_str(&spec.exec.to_string_lossy()));
    kv("sha256", toml_str(sha256));
    if let Some(interp) = &spec.interpreter {
        kv("interpreter", toml_str(&interp.to_string_lossy()));
        kv(
            "interpreter_sha256",
            toml_str(interpreter_sha256.unwrap_or_default()),
        );
    }
    if let Some(p) = spec.preset {
        kv("preset", toml_str(p.as_str()));
    }
    kv(
        "home",
        toml_str(match spec.home {
            HomeMode::Isolated => "isolated",
            HomeMode::Inherit => "inherit",
        }),
    );
    kv("stdin", spec.stdin.to_string());
    if !spec.workspaces.is_empty() {
        kv("workspaces", toml_list(&spec.workspaces));
    }
    if !spec.pass_env.is_empty() {
        kv("pass_env", toml_list(&spec.pass_env));
    }
    if spec.approve_all {
        kv("approve_all", "true".to_owned());
    }

    if !spec.env.is_empty() {
        out.push_str(&format!("\n[tools.{key}.env]\n"));
        for (k, v) in &spec.env {
            let value = match v {
                EnvValue::Secret(s) => format!("secret:{s}"),
                EnvValue::Literal(l) => format!("literal:{l}"),
            };
            out.push_str(&format!("{} = {}\n", toml_key(k), toml_str(&value)));
        }
    }

    let mut args = String::new();
    let nested = [
        ("allow_prefixes", &spec.allow),
        ("deny_prefixes", &spec.deny),
        ("approve_prefixes", &spec.approve_on),
    ];
    let flat = [
        ("sole_options", &spec.sole_opts),
        ("leading_options", &spec.leading_opts),
        ("deny_options", &spec.deny_opts),
        ("deny_tokens", &spec.deny_tokens),
        ("approve_tokens", &spec.approve_on_tokens),
        ("approve_tokens_ci", &spec.approve_on_tokens_ci),
    ];
    for (k, v) in nested {
        if !v.is_empty() {
            args.push_str(&format!("{k} = {}\n", toml_nested(v)));
        }
    }
    for (k, v) in flat {
        if !v.is_empty() {
            args.push_str(&format!("{k} = {}\n", toml_list(v)));
        }
    }
    if !args.is_empty() {
        out.push_str(&format!("\n[tools.{key}.args]\n{args}"));
    }
    out
}

// ---------------------------------------------------------------------------
// Line-wise TOML scanning.
// ---------------------------------------------------------------------------

/// Multi-line string state carried across lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MultiLine {
    None,
    Basic,
    Literal,
}

/// One physical line (including its `\n`).
pub(crate) struct Line<'a> {
    pub(crate) text: &'a str,
    /// Starts outside any multi-line string / array / inline table.
    pub(crate) top: bool,
    /// Table header key path, for header lines.
    pub(crate) header: Option<Vec<String>>,
}

const TRIPLE_DQ: &[u8] = b"\"\"\"";
const TRIPLE_SQ: &[u8] = b"'''";

/// Index just past a single-line basic string starting at `b[start] == '"'`.
fn skip_basic(b: &[u8], start: usize) -> usize {
    let mut i = start + 1;
    while i < b.len() && b[i] != b'"' {
        if b[i] == b'\\' {
            i += 1;
        }
        i += 1;
    }
    (i + 1).min(b.len())
}

/// Index just past a single-line literal string starting at `b[start] == '\''`.
fn skip_literal(b: &[u8], start: usize) -> usize {
    let mut i = start + 1;
    while i < b.len() && b[i] != b'\'' {
        i += 1;
    }
    (i + 1).min(b.len())
}

/// Advances the string / bracket state over one non-header line.
fn advance(ml: &mut MultiLine, depth: &mut i64, line: &str) {
    let b = line.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match *ml {
            MultiLine::Basic => {
                if b[i] == b'\\' {
                    i += 2;
                } else if b[i..].starts_with(TRIPLE_DQ) {
                    *ml = MultiLine::None;
                    i += 3;
                } else {
                    i += 1;
                }
            }
            MultiLine::Literal => {
                if b[i..].starts_with(TRIPLE_SQ) {
                    *ml = MultiLine::None;
                    i += 3;
                } else {
                    i += 1;
                }
            }
            MultiLine::None => match b[i] {
                b'#' => return,
                b'"' if b[i..].starts_with(TRIPLE_DQ) => {
                    *ml = MultiLine::Basic;
                    i += 3;
                }
                b'"' => i = skip_basic(b, i),
                b'\'' if b[i..].starts_with(TRIPLE_SQ) => {
                    *ml = MultiLine::Literal;
                    i += 3;
                }
                b'\'' => i = skip_literal(b, i),
                b'[' | b'{' => {
                    *depth += 1;
                    i += 1;
                }
                b']' | b'}' => {
                    *depth -= 1;
                    i += 1;
                }
                _ => i += 1,
            },
        }
    }
}

fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && (b[i] == b' ' || b[i] == b'\t') {
        i += 1;
    }
    i
}

/// Parses a dotted key at the start of `s` (leading blanks allowed).
/// Returns the key segments and the byte index just past the last segment.
fn parse_dotted_key(s: &str) -> Option<(Vec<String>, usize)> {
    let b = s.as_bytes();
    let mut i = 0;
    let mut keys = Vec::new();
    loop {
        i = skip_ws(b, i);
        let start = i;
        match b.get(i)? {
            b'"' => {
                i = skip_basic(b, i);
                let raw = s.get(start..i)?;
                if raw.len() < 2 || !raw.ends_with('"') {
                    return None;
                }
                // Let the TOML parser unescape the quoted key.
                let t: toml::Table = toml::from_str(&format!("k = {raw}")).ok()?;
                keys.push(t.get("k")?.as_str()?.to_owned());
            }
            b'\'' => {
                i = skip_literal(b, i);
                let raw = s.get(start..i)?;
                if raw.len() < 2 || !raw.ends_with('\'') {
                    return None;
                }
                keys.push(raw[1..raw.len() - 1].to_owned());
            }
            _ => {
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'-')
                {
                    i += 1;
                }
                if i == start {
                    return None;
                }
                keys.push(s[start..i].to_owned());
            }
        }
        let after_key = i;
        i = skip_ws(b, i);
        if b.get(i) == Some(&b'.') {
            i += 1;
        } else {
            return Some((keys, after_key));
        }
    }
}

/// Parses a `[a.b]` / `[[a.b]]` header line (already left-trimmed).
fn parse_header(trimmed: &str) -> Option<Vec<String>> {
    let (open, close) = if trimmed.starts_with("[[") {
        (2, "]]")
    } else {
        (1, "]")
    };
    let rest = &trimmed[open..];
    let (keys, end) = parse_dotted_key(rest)?;
    let after = rest[end..].trim_start_matches([' ', '\t']);
    let tail = after.strip_prefix(close)?.trim();
    (tail.is_empty() || tail.starts_with('#')).then_some(keys)
}

pub(crate) fn scan_lines(text: &str) -> PvResult<Vec<Line<'_>>> {
    let mut ml = MultiLine::None;
    let mut depth: i64 = 0;
    let mut lines = Vec::new();
    for line in text.split_inclusive('\n') {
        let top = ml == MultiLine::None && depth == 0;
        let trimmed = line.trim_start();
        if top && trimmed.starts_with('[') {
            let header = parse_header(trimmed)
                .ok_or_else(|| invalid("policy.toml has an unparseable table header"))?;
            lines.push(Line {
                text: line,
                top,
                header: Some(header),
            });
            continue;
        }
        advance(&mut ml, &mut depth, line);
        lines.push(Line {
            text: line,
            top,
            header: None,
        });
    }
    Ok(lines)
}

fn is_tool_table(path: &[String], name: &str) -> bool {
    path.len() >= 2 && path[0] == "tools" && path[1] == name
}

pub(crate) fn parse_table(text: &str) -> PvResult<toml::Table> {
    toml::from_str(text).map_err(|e| invalid(format!("policy.toml: {e}")))
}

fn tool_value<'a>(t: &'a toml::Table, name: &str) -> Option<&'a toml::Value> {
    t.get("tools")?.as_table()?.get(name)
}

fn is_lower_hex_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn is_blank_or_comment(line: &Line<'_>) -> bool {
    let t = line.text.trim();
    line.top && (t.is_empty() || t.starts_with('#'))
}

/// Removes `[tools.<name>]` and its `[tools.<name>.*]` sub-tables. A comment
/// block directly above the following table header stays with that table.
pub fn remove_tool_tables(policy_text: &str, name: &str) -> PvResult<String> {
    if tool_value(&parse_table(policy_text)?, name).is_none() {
        return Err(not_configured(name));
    }
    let lines = scan_lines(policy_text)?;
    let mut keep = vec![true; lines.len()];
    let mut i = 0;
    let mut removed_any = false;
    while i < lines.len() {
        let target = lines[i]
            .header
            .as_deref()
            .is_some_and(|h| is_tool_table(h, name));
        if !target {
            i += 1;
            continue;
        }
        let mut end = i + 1;
        while end < lines.len() && lines[end].header.is_none() {
            end += 1;
        }
        // Keep a trailing comment block that introduces the next table.
        let mut cut = end;
        if end < lines.len() {
            let mut j = end;
            while j > i + 1 && is_blank_or_comment(&lines[j - 1]) {
                j -= 1;
            }
            cut = (j..end)
                .find(|&k| lines[k].text.trim().starts_with('#'))
                .unwrap_or(end);
        }
        for k in keep.iter_mut().take(cut).skip(i) {
            *k = false;
        }
        removed_any = true;
        i = end;
    }
    let mut out: String = lines
        .iter()
        .zip(&keep)
        .filter(|(_, k)| **k)
        .map(|(l, _)| l.text)
        .collect();
    if removed_any && out.ends_with("\n\n") {
        let trimmed = out.trim_end().len();
        out.truncate(trimmed);
        out.push('\n');
    }
    if tool_value(&parse_table(&out)?, name).is_some() {
        return Err(invalid(format!(
            "tool '{}' is not defined as [tools.<name>] tables; edit policy.toml by hand",
            tty::escape_display(name)
        )));
    }
    Ok(out)
}

/// Replaces the single-line string value of `key` in `line`, keeping the
/// key spelling, spacing and trailing comment. `None` if `line` does not
/// assign `key`.
fn replace_string_value(line: &str, key: &str, value: &str) -> Option<PvResult<String>> {
    let (keys, end) = parse_dotted_key(line)?;
    if keys.len() != 1 || keys[0] != key {
        return None;
    }
    let b = line.as_bytes();
    let mut i = skip_ws(b, end);
    if b.get(i) != Some(&b'=') {
        return None;
    }
    i = skip_ws(b, i + 1);
    let stop = match b.get(i) {
        Some(b'"') if !b[i..].starts_with(TRIPLE_DQ) => skip_basic(b, i),
        Some(b'\'') if !b[i..].starts_with(TRIPLE_SQ) => skip_literal(b, i),
        _ => return Some(Err(invalid(format!("{key} must be a single-line string")))),
    };
    Some(Ok(format!(
        "{}{}{}",
        &line[..i],
        toml_str(value),
        &line[stop..]
    )))
}

/// Rewrites `sha256` (and `interpreter_sha256` when given) inside
/// `[tools.<name>]`, leaving every other byte unchanged.
pub fn replace_tool_hashes(
    policy_text: &str,
    name: &str,
    sha256: &str,
    interpreter_sha256: Option<&str>,
) -> PvResult<String> {
    if !is_lower_hex_sha256(sha256) || !interpreter_sha256.is_none_or(is_lower_hex_sha256) {
        return Err(invalid("hashes must be 64 lowercase hex characters"));
    }
    if tool_value(&parse_table(policy_text)?, name).is_none() {
        return Err(not_configured(name));
    }
    let lines = scan_lines(policy_text)?;
    let mut targets: Vec<(&str, &str)> = vec![("sha256", sha256)];
    if let Some(i) = interpreter_sha256 {
        targets.push(("interpreter_sha256", i));
    }
    let mut counts = vec![0usize; targets.len()];
    let mut in_target = false;
    let mut out = String::with_capacity(policy_text.len());
    for line in &lines {
        if let Some(h) = &line.header {
            in_target = h.len() == 2 && is_tool_table(h, name);
            out.push_str(line.text);
            continue;
        }
        let mut replaced = None;
        if in_target && line.top {
            for (n, (key, value)) in targets.iter().enumerate() {
                if let Some(r) = replace_string_value(line.text, key, value) {
                    replaced = Some(r?);
                    counts[n] += 1;
                    break;
                }
            }
        }
        out.push_str(replaced.as_deref().unwrap_or(line.text));
    }
    if let Some((n, _)) = counts.iter().enumerate().find(|(_, c)| **c != 1) {
        return Err(invalid(format!(
            "[tools.{}] must contain exactly one `{}` line",
            tty::escape_display(name),
            targets[n].0
        )));
    }
    let check = parse_table(&out)?;
    let tool = tool_value(&check, name).and_then(toml::Value::as_table);
    let ok = targets
        .iter()
        .all(|(k, v)| tool.and_then(|t| t.get(*k)).and_then(toml::Value::as_str) == Some(*v));
    if !ok {
        return Err(invalid("could not rewrite the pinned hashes"));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// libpq probe.
// ---------------------------------------------------------------------------

/// The `<major>` of `(PostgreSQL) <major>[.minor…]` in `--version` output.
pub fn parse_postgres_major(text: &str) -> Option<u32> {
    let (_, rest) = text.split_once("(PostgreSQL)")?;
    let digits: String = rest
        .trim_start()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}

/// Runs `<psql_exec> --version` with a cleared environment and requires the
/// `(PostgreSQL) <major>` it prints to be at least `min_major`.
pub fn check_libpq_version(psql_exec: &Path, min_major: u32) -> PvResult<u32> {
    let io = |e: std::io::Error| {
        PvError::new(
            ErrorCode::IoError,
            format!("cannot run {} --version: {e}", psql_exec.display()),
        )
    };
    let mut child = Command::new(psql_exec)
        .arg("--version")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(io)?;
    let deadline = Instant::now() + VERSION_PROBE_TIMEOUT;
    loop {
        if child.try_wait().map_err(io)?.is_some() {
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(PvError::new(
                ErrorCode::IoError,
                format!("{} --version timed out", psql_exec.display()),
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut text = Vec::new();
    if let Some(out) = child.stdout.take() {
        out.take(VERSION_PROBE_MAX_OUTPUT)
            .read_to_end(&mut text)
            .map_err(io)?;
    }
    let major = parse_postgres_major(&String::from_utf8_lossy(&text)).ok_or_else(|| {
        invalid(format!(
            "cannot determine the libpq version from {} --version",
            psql_exec.display()
        ))
    })?;
    if major < min_major {
        return Err(invalid(format!(
            "the psql preset requires libpq >= {min_major} (found {major})"
        )));
    }
    Ok(major)
}

// ---------------------------------------------------------------------------
// Commands.
// ---------------------------------------------------------------------------

/// Verifies the daemon, prompts for the vault password on `/dev/tty`, then
/// returns a freshly connected, authenticated client.
pub(crate) fn authed_client(paths: &PvPaths) -> PvResult<AdminClient> {
    // Peer check (and stale-binary refusal) before the password prompt.
    drop(shim::connect_trusted(paths)?);
    let password = tty::prompt_hidden("Password: ")?;
    // Fresh connection: a slow prompt must not hit the daemon's idle timeout.
    let mut client = shim::connect_trusted(paths)?;
    client.authenticate(&password)?;
    Ok(client)
}

fn utf8_text(bytes: &[u8]) -> PvResult<String> {
    String::from_utf8(bytes.to_vec()).map_err(|_| invalid("policy.toml is not UTF-8"))
}

/// `Ok(text)` when the on-disk `policy.toml` is exactly the pair the daemon
/// verified; `Err(reason)` otherwise.
pub(crate) fn verified_base(
    client: &mut AdminClient,
    paths: &PvPaths,
) -> PvResult<Result<String, String>> {
    let DaemonMsg::PolicyVerifyReply {
        ok,
        code,
        message,
        pair_digest: digest,
        ..
    } = client.call(
        &ClientMsg::PolicyVerify {
            scope: PolicyScope::Global.as_scope_string(),
        },
        None,
    )?
    else {
        return Err(unexpected());
    };
    if !ok {
        let code = code.unwrap_or(ErrorCode::PolicySignatureInvalid);
        return Ok(Err(format!(
            "{}: {}",
            code.as_str(),
            tty::escape_display(message.as_deref().unwrap_or_default())
        )));
    }
    let pair = read_policy_pair(
        &paths.policy_toml(),
        &paths.policy_sig(),
        MAX_GLOBAL_POLICY_LEN,
    );
    match (digest, pair) {
        (Some(d), Ok(Some((file, sig)))) if d == hex_lower(&pair_digest(&file, &sig)) => {
            Ok(Ok(utf8_text(&file)?))
        }
        _ => Ok(Err(
            "the on-disk policy changed after it was verified".to_owned()
        )),
    }
}

/// Base text for `add` / `rm` / `rehash`.
pub(crate) fn load_base(
    client: &mut AdminClient,
    paths: &PvPaths,
    rebase_unsigned: bool,
) -> PvResult<String> {
    match verified_base(client, paths)? {
        Ok(text) => Ok(text),
        Err(reason) if !rebase_unsigned => Err(PvError::new(
            ErrorCode::PolicySignatureInvalid,
            format!(
                "policy.toml is not the verified signed policy ({reason}); review it and pass --rebase-unsigned to sign it as the new base"
            ),
        )),
        Err(reason) => {
            eprintln!("pvault: warning: rebasing on unsigned policy.toml ({reason})");
            utf8_text(&fs_io::read_regular_bounded(
                &paths.policy_toml(),
                MAX_GLOBAL_POLICY_LEN,
            )?)
        }
    }
}

pub(crate) fn parse_policy(text: &str) -> PvResult<GlobalPolicy> {
    toml::from_str(text).map_err(|e| invalid(format!("policy.toml: {e}")))
}

pub(crate) fn sign_and_report(
    client: &mut AdminClient,
    paths: &PvPaths,
    text: &str,
    done: &str,
) -> PvResult<()> {
    let signed = sign_flow(
        client,
        &PolicyScope::Global,
        text.as_bytes(),
        paths,
        &mut |summary, diff, warnings| {
            print(&format_preview(summary, diff, warnings))?;
            tty::confirm_tty("Sign?")
        },
    )?;
    if signed {
        print(&format!("{done}\n"))
    } else {
        print("not signed; nothing was written\n")
    }
}

/// `exec` / `interpreter` must lie outside `$PVAULT_HOME`, every workspace
/// glob and every agent socket workspace.
fn check_location<'a>(
    what: &str,
    path: &Path,
    paths: &PvPaths,
    globs: impl IntoIterator<Item = &'a str>,
    socket_workspaces: &[PathBuf],
) -> PvResult<()> {
    let home = paths.home();
    let mut homes = vec![home.clone()];
    if let Ok(c) = std::fs::canonicalize(&home) {
        homes.push(c);
    }
    let bad = homes.iter().any(|h| is_ancestor_or_self(h, path))
        || globs.into_iter().any(|g| path_inside_glob(g, path))
        || socket_workspaces
            .iter()
            .any(|w| is_ancestor_or_self(w, path));
    if bad {
        return Err(invalid(format!(
            "{what} {} must be outside $PVAULT_HOME, workspaces and agent socket workspaces",
            tty::escape_display(&path.to_string_lossy())
        )));
    }
    Ok(())
}

fn canonical_utf8(what: &str, path: &Path) -> PvResult<PathBuf> {
    let c = std::fs::canonicalize(path).map_err(|e| {
        PvError::new(
            ErrorCode::IoError,
            format!("cannot resolve {what} {}: {e}", path.display()),
        )
    })?;
    if c.to_str().is_none() {
        return Err(usage(format!("{what} {} is not valid UTF-8", c.display())));
    }
    Ok(c)
}

fn sha_hex(path: &Path) -> PvResult<String> {
    Ok(hex_lower(&fs_io::sha256_file_nofollow(
        path,
        MAX_EXEC_FILE_LEN,
    )?))
}

fn basename(p: &Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn add(paths: &PvPaths, args: &ToolAddArgs) -> PvResult<()> {
    let mut spec = ToolSpec::from_args(args)?;
    let name = spec.name.clone();
    if !is_valid_tool_name(&name) {
        return Err(invalid(format!(
            "tool name '{}' must match ^[a-z0-9][a-z0-9._-]{{0,63}}$",
            tty::escape_display(&name)
        )));
    }
    if is_forbidden_executable(&name) {
        return Err(PvError::new(
            ErrorCode::ForbiddenExecutable,
            format!("tool name '{name}' is a hard-refused executable"),
        ));
    }
    let exec = canonical_utf8("exec", &spec.exec)?;
    let exec_base = basename(&exec);
    if is_forbidden_executable(&exec_base) {
        return Err(PvError::new(
            ErrorCode::ForbiddenExecutable,
            format!(
                "exec {} resolves to the hard-refused executable '{}'",
                tty::escape_display(&spec.exec.to_string_lossy()),
                tty::escape_display(&exec_base)
            ),
        ));
    }
    let interpreter = spec
        .interpreter
        .as_deref()
        .map(|i| canonical_utf8("interpreter", i))
        .transpose()?;
    let pinned: Vec<(&str, &Path)> = std::iter::once(("exec", exec.as_path()))
        .chain(interpreter.as_deref().map(|i| ("interpreter", i)))
        .collect();
    for (what, p) in &pinned {
        check_location(
            what,
            p,
            paths,
            spec.workspaces.iter().map(String::as_str),
            &[],
        )?;
    }
    // Hash and probe before the password prompt so the authenticated
    // connection is not left idle.
    let sha = sha_hex(&exec)?;
    let interp_sha = interpreter.as_deref().map(sha_hex).transpose()?;
    if spec.preset == Some(PresetName::Psql) {
        check_libpq_version(&exec, 16)?;
    }
    spec.exec = exec.clone();
    spec.interpreter = interpreter.clone();

    let mut client = authed_client(paths)?;
    let base = load_base(&mut client, paths, args.rebase_unsigned)?;
    let policy = parse_policy(&base)?;
    if policy.tools.contains_key(&name) {
        return Err(PvError::new(
            ErrorCode::ToolExists,
            format!("tool '{name}' already exists; remove it with `pvault tool rm` first"),
        ));
    }
    let sockets: Vec<PathBuf> = policy
        .agent_sockets
        .iter()
        .map(|s| s.workspace.clone())
        .collect();
    for (what, p) in &pinned {
        check_location(
            what,
            p,
            paths,
            policy
                .tools
                .values()
                .flat_map(|t| t.workspaces.iter().map(String::as_str)),
            &sockets,
        )?;
    }
    let text = format!(
        "{}\n\n{}",
        base.trim_end(),
        render_tool_tables(&spec, &sha, interp_sha.as_deref())
    );
    sign_and_report(
        &mut client,
        paths,
        &text,
        &format!("added tool {name} (sha256 {})", &sha[..12]),
    )
}

fn rm(paths: &PvPaths, name: &str, rebase_unsigned: bool) -> PvResult<()> {
    let mut client = authed_client(paths)?;
    let base = load_base(&mut client, paths, rebase_unsigned)?;
    let text = remove_tool_tables(&base, name)?;
    sign_and_report(
        &mut client,
        paths,
        &text,
        &format!("removed tool {}", tty::escape_display(name)),
    )
}

fn rehash(paths: &PvPaths, name: &str, rebase_unsigned: bool) -> PvResult<()> {
    let mut client = authed_client(paths)?;
    let base = load_base(&mut client, paths, rebase_unsigned)?;
    let policy = parse_policy(&base)?;
    let rule = policy.tools.get(name).ok_or_else(|| not_configured(name))?;
    let sha = sha_hex(&rule.exec)?;
    let interp_sha = rule.interpreter.as_deref().map(sha_hex).transpose()?;
    let text = replace_tool_hashes(&base, name, &sha, interp_sha.as_deref())?;
    sign_and_report(
        &mut client,
        paths,
        &text,
        &format!(
            "rehashed tool {} (sha256 {})",
            tty::escape_display(name),
            &sha[..12]
        ),
    )
}

fn list(paths: &PvPaths) -> PvResult<()> {
    let mut client = authed_client(paths)?;
    let text = verified_base(&mut client, paths)?
        .map_err(|reason| PvError::new(ErrorCode::PolicySignatureInvalid, reason))?;
    let policy = parse_policy(&text)?;
    let mut out = String::new();
    for (name, rule) in &policy.tools {
        let sha: String = rule.sha256.chars().take(12).collect();
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\n",
            tty::escape_display(name),
            tty::escape_display(&rule.exec.to_string_lossy()),
            rule.preset.map_or("-", |p| p.as_str()),
            tty::escape_display(&sha)
        ));
    }
    print(&out)
}

/// `pvault tool ...` entry point. Every subcommand authenticates with the
/// vault password from `/dev/tty`.
pub fn run(paths: &PvPaths, cmd: &cli::ToolCmd) -> PvResult<()> {
    match cmd {
        ToolCmd::Add(args) => add(paths, args),
        ToolCmd::Rm {
            name,
            rebase_unsigned,
        } => rm(paths, name, *rebase_unsigned),
        ToolCmd::List => list(paths),
        ToolCmd::Rehash {
            name,
            rebase_unsigned,
        } => rehash(paths, name, *rebase_unsigned),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::schema::{parse_global_policy, GlobalPolicy, ValidationContext};
    use crate::ErrorCode;

    const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const SHA_C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    fn ctx() -> ValidationContext {
        ValidationContext {
            user_home: PathBuf::from("/nonexistent-home/u"),
            pvault_home: PathBuf::from("/nonexistent-home/u/.pvault"),
        }
    }

    fn spec(name: &str) -> ToolSpec {
        ToolSpec {
            name: name.into(),
            exec: PathBuf::from("/opt/tools/bin/my tool\"x"),
            interpreter: None,
            preset: None,
            home: HomeMode::Isolated,
            stdin: true,
            pass_env: Vec::new(),
            env: Vec::new(),
            allow: vec![vec!["pr".into(), "list".into()]],
            sole_opts: Vec::new(),
            leading_opts: Vec::new(),
            deny: Vec::new(),
            deny_opts: Vec::new(),
            deny_tokens: Vec::new(),
            approve_on: Vec::new(),
            approve_on_tokens: Vec::new(),
            approve_on_tokens_ci: Vec::new(),
            approve_all: false,
            workspaces: Vec::new(),
        }
    }

    fn parse(text: &str) -> GlobalPolicy {
        parse_global_policy(text.as_bytes(), &ctx()).unwrap_or_else(|e| panic!("{e:?}\n{text}"))
    }

    const BASE: &str = "schema = 1\nversion = 3 # keep\n\n[settings]\nnotify = \"off\"\n";

    #[test]
    fn render_then_parse_round_trip() {
        let mut s = spec("my.tool");
        s.interpreter = Some(PathBuf::from("/opt/node/bin/node"));
        s.preset = Some(PresetName::Gh);
        s.home = HomeMode::Inherit;
        s.stdin = false;
        s.pass_env = vec!["LANG".into()];
        s.env = vec![
            ("GH_TOKEN".into(), EnvValue::Secret("gh-token".into())),
            (
                "NOTE".into(),
                EnvValue::Literal("secret:not\"a\\ref\n\t\u{7f}".into()),
            ),
        ];
        s.allow = vec![vec!["pr".into(), "list".into()], vec!["status".into()]];
        s.sole_opts = vec!["--help".into()];
        s.deny = vec![vec!["auth".into()]];
        s.deny_opts = vec!["--hostname".into()];
        s.deny_tokens = vec!["*evil*".into()];
        s.approve_on = vec![vec!["pr".into(), "merge".into()]];
        s.approve_on_tokens = vec!["--force".into()];
        s.approve_on_tokens_ci = vec!["*drop*".into()];
        s.approve_all = true;
        s.workspaces = vec!["/srv/ws/**".into()];
        let text = format!("{BASE}\n{}", render_tool_tables(&s, SHA_A, Some(SHA_B)));
        assert!(text.contains("[tools.\"my.tool\"]\n"), "{text}");
        let p = parse(&text);
        let r = &p.tools["my.tool"];
        assert_eq!(r.exec, s.exec);
        assert_eq!(r.sha256, SHA_A);
        assert_eq!(r.interpreter, s.interpreter);
        assert_eq!(r.interpreter_sha256.as_deref(), Some(SHA_B));
        assert_eq!(r.preset, Some(PresetName::Gh));
        assert_eq!(r.home, HomeMode::Inherit);
        assert!(!r.stdin && r.approve_all);
        assert_eq!(r.pass_env, s.pass_env);
        assert_eq!(r.workspaces, s.workspaces);
        assert_eq!(r.env.len(), 2);
        assert_eq!(r.env["GH_TOKEN"], EnvValue::Secret("gh-token".into()));
        assert_eq!(
            r.env["NOTE"],
            EnvValue::Literal("secret:not\"a\\ref\n\t\u{7f}".into())
        );
        assert_eq!(r.args.allow_prefixes, s.allow);
        assert_eq!(r.args.sole_options, Some(s.sole_opts.clone()));
        assert!(r.args.leading_options.is_empty());
        assert_eq!(r.args.deny_prefixes, s.deny);
        assert_eq!(r.args.deny_options, s.deny_opts);
        assert_eq!(r.args.deny_tokens, s.deny_tokens);
        assert_eq!(r.args.approve_prefixes, s.approve_on);
        assert_eq!(r.args.approve_tokens, s.approve_on_tokens);
        assert_eq!(r.args.approve_tokens_ci, s.approve_on_tokens_ci);
        assert!(r.args.deny_shell_meta);
        assert_eq!(p.settings.notify, crate::policy::schema::NotifyMode::Off);

        // Minimal spec: bare table name, defaults, sole_options left implicit.
        let text = format!(
            "{BASE}\n{}",
            render_tool_tables(&spec("gh-x_1"), SHA_C, None)
        );
        assert!(text.contains("[tools.gh-x_1]\n"), "{text}");
        assert!(!text.contains(".env]"), "{text}");
        let p = parse(&text);
        let r = &p.tools["gh-x_1"];
        assert_eq!(r.sha256, SHA_C);
        assert!(r.interpreter.is_none() && r.interpreter_sha256.is_none());
        assert!(r.stdin && r.preset.is_none() && r.env.is_empty());
        assert_eq!(r.args.sole_options, None);
    }

    fn two_tools() -> String {
        let mut a = spec("alpha");
        a.env = vec![("NOTE".into(), EnvValue::Literal("[tools.beta]".into()))];
        a.allow = vec![vec!["x".into()]];
        let b = spec("my.beta");
        format!(
            "{BASE}\n# alpha tool\n{}\n# beta tool\n{}\n[[agent_sockets]] # trailing\nname = \"s\"\n",
            render_tool_tables(&a, SHA_A, None),
            render_tool_tables(&b, SHA_B, None)
        )
    }

    #[test]
    fn remove_tool_tables_only_target() {
        let text = two_tools();
        let out = remove_tool_tables(&text, "alpha").unwrap();
        assert!(!out.contains("[tools.alpha"), "{out}");
        assert!(!out.contains("NOTE = "), "{out}");
        assert!(out.starts_with(BASE), "{out}");
        assert!(out.contains("# alpha tool\n"), "{out}");
        assert!(out.contains("# beta tool\n[tools.\"my.beta\"]\n"), "{out}");
        assert!(out.contains("[tools.\"my.beta\".args]\n"), "{out}");
        assert!(
            out.contains("[[agent_sockets]] # trailing\nname = \"s\"\n"),
            "{out}"
        );
        let value: toml::Table = toml::from_str(&out).unwrap();
        let tools = value["tools"].as_table().unwrap();
        assert_eq!(tools.keys().collect::<Vec<_>>(), vec!["my.beta"]);

        // Quoted name; also removes the sub-tables.
        let out2 = remove_tool_tables(&out, "my.beta").unwrap();
        assert!(!out2.contains("tools."), "{out2}");
        assert!(out2.starts_with(BASE));
        assert!(out2.contains("[[agent_sockets]]"));

        // Missing tool.
        assert_eq!(
            remove_tool_tables(&text, "gamma").unwrap_err().code,
            ErrorCode::ToolNotConfigured
        );
        // Header-looking lines inside multi-line strings / arrays are not tables.
        let tricky = format!(
            "{BASE}\n[tools.alpha]\nexec = \"/x\"\nnote = \"\"\"\n[tools.beta]\n\"\"\"\nlist = [\n  [\"a\"]\n]\n\n[tools.beta]\nexec = \"/y\"\n"
        );
        let out3 = remove_tool_tables(&tricky, "alpha").unwrap();
        assert_eq!(out3, format!("{BASE}\n[tools.beta]\nexec = \"/y\"\n"));
        // Dotted-key definitions cannot be removed line-wise.
        let dotted = format!("{BASE}\n[tools]\nalpha.exec = \"/x\"\n");
        assert_eq!(
            remove_tool_tables(&dotted, "alpha").unwrap_err().code,
            ErrorCode::PolicyInvalid
        );
    }

    #[test]
    fn replace_hashes_in_target_table() {
        let text = two_tools();
        let out = replace_tool_hashes(&text, "my.beta", SHA_C, None).unwrap();
        let t: toml::Table = toml::from_str(&out).unwrap();
        assert_eq!(t["tools"]["my.beta"]["sha256"].as_str(), Some(SHA_C));
        assert_eq!(t["tools"]["alpha"]["sha256"].as_str(), Some(SHA_A));
        assert_eq!(out.replace(SHA_C, SHA_B), text);

        // Trailing comments and odd spacing survive; interpreter hash too.
        let manual = format!(
            "{BASE}\n[tools.t]\nexec = \"/x\"\n  sha256   =  '{SHA_A}'   # pinned\ninterpreter = \"/i\"\n\"interpreter_sha256\" = \"{SHA_A}\"\n[tools.t.args]\nallow_prefixes = [[\"a\"]]\nsha256 = 1\n"
        );
        let out = replace_tool_hashes(&manual, "t", SHA_B, Some(SHA_C)).unwrap();
        assert!(
            out.contains(&format!("  sha256   =  \"{SHA_B}\"   # pinned\n")),
            "{out}"
        );
        assert!(
            out.contains(&format!("\"interpreter_sha256\" = \"{SHA_C}\"\n")),
            "{out}"
        );
        assert!(out.contains("[tools.t.args]\nallow_prefixes = [[\"a\"]]\nsha256 = 1\n"));

        // Missing tool / missing interpreter hash / bad hash.
        assert_eq!(
            replace_tool_hashes(&text, "nope", SHA_C, None)
                .unwrap_err()
                .code,
            ErrorCode::ToolNotConfigured
        );
        assert_eq!(
            replace_tool_hashes(&text, "alpha", SHA_C, Some(SHA_A))
                .unwrap_err()
                .code,
            ErrorCode::PolicyInvalid
        );
        assert!(replace_tool_hashes(&text, "alpha", "XYZ", None).is_err());
    }

    #[test]
    fn allow_flag_splits_tokens() {
        assert_eq!(split_prefix("pr list").unwrap(), vec!["pr", "list"]);
        assert_eq!(
            split_prefix("  repo\tview \n x ").unwrap(),
            vec!["repo", "view", "x"]
        );
        assert_eq!(split_prefix("-c").unwrap(), vec!["-c"]);
        assert_eq!(split_prefix("").unwrap_err().code, ErrorCode::Usage);
        assert_eq!(split_prefix(" \t ").unwrap_err().code, ErrorCode::Usage);

        let args = <cli::Cli as clap::Parser>::try_parse_from([
            "pvault",
            "tool",
            "add",
            "gh",
            "--exec",
            "/usr/bin/gh",
            "--allow",
            "pr list",
            "--allow",
            "status",
            "--deny",
            "auth  login",
            "--approve-on",
            "pr merge",
            "--no-stdin",
        ])
        .unwrap();
        let cli::Command::Tool {
            cmd: ToolCmd::Add(a),
        } = args.command
        else {
            panic!("expected tool add")
        };
        let s = ToolSpec::from_args(&a).unwrap();
        assert_eq!(
            s.allow,
            vec![
                vec!["pr".to_owned(), "list".to_owned()],
                vec!["status".to_owned()]
            ]
        );
        assert_eq!(s.deny, vec![vec!["auth".to_owned(), "login".to_owned()]]);
        assert_eq!(
            s.approve_on,
            vec![vec!["pr".to_owned(), "merge".to_owned()]]
        );
        assert!(!s.stdin);
        assert_eq!(s.home, HomeMode::Isolated);
    }

    #[test]
    fn env_flag_parsing() {
        assert_eq!(
            parse_env_flag("GH_TOKEN=secret:gh-token").unwrap(),
            ("GH_TOKEN".into(), EnvValue::Secret("gh-token".into()))
        );
        assert_eq!(
            parse_env_flag("NOTE=literal:a=b=c").unwrap(),
            ("NOTE".into(), EnvValue::Literal("a=b=c".into()))
        );
        assert_eq!(
            parse_env_flag("EMPTY=literal:").unwrap(),
            ("EMPTY".into(), EnvValue::Literal(String::new()))
        );
        assert_eq!(
            parse_env_flag("X=literal:secret:y").unwrap(),
            ("X".into(), EnvValue::Literal("secret:y".into()))
        );
        for bad in [
            "NOEQ",
            "=secret:x",
            "X=bare",
            "X=secret:",
            "X=secret:Bad Name",
            "1X=literal:v",
        ] {
            assert!(parse_env_flag(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_env_flag("X=bare").unwrap_err().code, ErrorCode::Usage);
    }

    #[test]
    fn libpq_version_parsing() {
        assert_eq!(parse_postgres_major("psql (PostgreSQL) 16.2\n"), Some(16));
        assert_eq!(
            parse_postgres_major("psql (PostgreSQL) 17beta1 (Debian)\n"),
            Some(17)
        );
        assert_eq!(parse_postgres_major("psql 16\n"), None);
        assert_eq!(parse_postgres_major("(PostgreSQL) x"), None);
        let e = check_libpq_version(Path::new("/nonexistent/psql"), 16).unwrap_err();
        assert_eq!(e.code, ErrorCode::IoError);
    }
}
