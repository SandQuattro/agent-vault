//! Line-wise editor for the v1 rule keys of existing tools in `policy.toml`.
//!
//! [`apply_tool_edits`] rewrites only the spans of keys whose value changes,
//! so comments, spelling and every other byte survive. It never writes
//! `mode`, `exec`, `sha256`, `interpreter`, `interpreter_sha256` or
//! `preset`, and it checks its own output before returning it.

use serde::{Deserialize, Serialize};

use crate::policy::schema::{EnvValue, GlobalPolicy, HomeMode, ToolRule};
use crate::policy::toml_lines::{
    is_blank_or_comment, parse_dotted_key, parse_policy, scan_lines, skip_basic, skip_literal,
    skip_ws, toml_key, toml_list, toml_nested, toml_str, Line, TRIPLE_DQ, TRIPLE_SQ,
};
use crate::policy_edit::model::{apply_rules, env_spelling, tool_rules_from, ToolRules};
use crate::{tty, ErrorCode, PvError, PvResult};

/// Maximum number of tool edits in one call.
pub const MAX_TOOL_EDITS: usize = 64;
/// A rendered `key = value` line longer than this becomes a multi-line array.
pub const MAX_RENDERED_LINE: usize = 120;

/// The desired editable state of one existing tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolEdit {
    pub tool: String,
    pub rules: ToolRules,
}

#[cfg(test)]
thread_local! {
    /// Test hook: makes the renderer emit wrong values.
    static CORRUPT_RENDER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn corrupt_render() -> bool {
    #[cfg(test)]
    {
        CORRUPT_RENDER.with(std::cell::Cell::get)
    }
    #[cfg(not(test))]
    {
        false
    }
}

fn invalid(msg: impl Into<String>) -> PvError {
    PvError::new(ErrorCode::PolicyInvalid, msg)
}

fn shape_error(name: &str) -> PvError {
    invalid(format!(
        "tool '{}' is not defined as [tools.<name>] tables; edit policy.toml by hand",
        tty::escape_display(name)
    ))
}

fn check_failed(detail: impl std::fmt::Display) -> PvError {
    invalid(format!("internal edit check failed: {detail}"))
}

/// Which of a tool's three tables a key lives in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Table {
    Tool,
    Env,
    Args,
}

impl Table {
    fn suffix(self) -> &'static str {
        match self {
            Table::Tool => "",
            Table::Env => ".env",
            Table::Args => ".args",
        }
    }
}

/// A key value, typed enough to compare and render.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Val {
    Bool(bool),
    Int(Option<u32>),
    Home(HomeMode),
    List(Vec<String>),
    OptList(Option<Vec<String>>),
    Nested(Vec<Vec<String>>),
    Env(Option<String>),
}

impl Val {
    /// The value that equals "key not written".
    fn is_absent(&self, default_bool: bool) -> bool {
        match self {
            Val::Bool(b) => *b == default_bool,
            Val::Int(n) => n.is_none(),
            Val::Home(h) => *h == HomeMode::Isolated,
            Val::List(v) => v.is_empty(),
            Val::OptList(v) => v.is_none(),
            Val::Nested(v) => v.is_empty(),
            Val::Env(v) => v.is_none(),
        }
    }
}

/// A rendered value: its inline form and, for arrays, its elements.
struct Rendered {
    inline: String,
    elems: Option<Vec<String>>,
}

fn render(val: &Val) -> Rendered {
    let corrupt = corrupt_render();
    let list = |items: &[String]| {
        let mut items = items.to_vec();
        if corrupt {
            items.push("corrupt".to_owned());
        }
        Rendered {
            inline: toml_list(&items),
            elems: Some(items.iter().map(|s| toml_str(s)).collect()),
        }
    };
    match val {
        Val::Bool(b) => Rendered {
            inline: (*b != corrupt).to_string(),
            elems: None,
        },
        Val::Int(n) => Rendered {
            inline: n
                .unwrap_or_default()
                .wrapping_add(u32::from(corrupt))
                .to_string(),
            elems: None,
        },
        Val::Home(h) => {
            let inherit = (*h == HomeMode::Inherit) != corrupt;
            Rendered {
                inline: toml_str(if inherit { "inherit" } else { "isolated" }),
                elems: None,
            }
        }
        Val::List(v) => list(v),
        Val::OptList(v) => list(v.as_deref().unwrap_or_default()),
        Val::Nested(v) => {
            let mut v = v.clone();
            if corrupt {
                v.push(vec!["corrupt".to_owned()]);
            }
            Rendered {
                inline: toml_nested(&v),
                elems: Some(v.iter().map(|p| toml_list(p)).collect()),
            }
        }
        Val::Env(v) => {
            let mut s = v.clone().unwrap_or_default();
            if corrupt {
                s.push('x');
            }
            Rendered {
                inline: toml_str(&s),
                elems: None,
            }
        }
    }
}

/// One key to reconcile.
struct KeyEdit {
    table: Table,
    /// Unescaped key as parsed.
    key: String,
    /// Bool value meaning "absent" (`true` for `stdin` / `deny_shell_meta`).
    default_bool: bool,
    base: Val,
    desired: Val,
}

fn key_edits(base: &ToolRules, desired: &ToolRules) -> Vec<KeyEdit> {
    let mut out = Vec::new();
    let mut push = |table, key: &str, default_bool, base: Val, desired: Val| {
        out.push(KeyEdit {
            table,
            key: key.to_owned(),
            default_bool,
            base,
            desired,
        });
    };
    use Table::{Args, Tool};
    push(
        Tool,
        "home",
        false,
        Val::Home(base.home),
        Val::Home(desired.home),
    );
    push(
        Tool,
        "stdin",
        true,
        Val::Bool(base.stdin),
        Val::Bool(desired.stdin),
    );
    push(
        Tool,
        "workspaces",
        false,
        Val::List(base.workspaces.clone()),
        Val::List(desired.workspaces.clone()),
    );
    push(
        Tool,
        "pass_env",
        false,
        Val::List(base.pass_env.clone()),
        Val::List(desired.pass_env.clone()),
    );
    push(
        Tool,
        "approve_all",
        false,
        Val::Bool(base.approve_all),
        Val::Bool(desired.approve_all),
    );
    push(
        Tool,
        "allow_git_workspace",
        false,
        Val::Bool(base.allow_git_workspace),
        Val::Bool(desired.allow_git_workspace),
    );
    let mut env_keys: Vec<&String> = base.env.keys().chain(desired.env.keys()).collect();
    env_keys.sort();
    env_keys.dedup();
    for k in env_keys {
        push(
            Table::Env,
            k,
            false,
            Val::Env(base.env.get(k).cloned()),
            Val::Env(desired.env.get(k).cloned()),
        );
    }
    let (b, d) = (&base.args, &desired.args);
    let nested = |v: &Vec<Vec<String>>| Val::Nested(v.clone());
    let list = |v: &Vec<String>| Val::List(v.clone());
    push(
        Args,
        "allow_prefixes",
        false,
        nested(&b.allow_prefixes),
        nested(&d.allow_prefixes),
    );
    push(
        Args,
        "approve_prefixes",
        false,
        nested(&b.approve_prefixes),
        nested(&d.approve_prefixes),
    );
    push(
        Args,
        "deny_prefixes",
        false,
        nested(&b.deny_prefixes),
        nested(&d.deny_prefixes),
    );
    push(
        Args,
        "deny_options",
        false,
        list(&b.deny_options),
        list(&d.deny_options),
    );
    push(
        Args,
        "deny_tokens",
        false,
        list(&b.deny_tokens),
        list(&d.deny_tokens),
    );
    push(
        Args,
        "approve_tokens",
        false,
        list(&b.approve_tokens),
        list(&d.approve_tokens),
    );
    push(
        Args,
        "approve_tokens_ci",
        false,
        list(&b.approve_tokens_ci),
        list(&d.approve_tokens_ci),
    );
    push(
        Args,
        "sole_options",
        false,
        Val::OptList(b.sole_options.clone()),
        Val::OptList(d.sole_options.clone()),
    );
    push(
        Args,
        "leading_options",
        false,
        list(&b.leading_options),
        list(&d.leading_options),
    );
    push(
        Args,
        "path_exempt_prefixes",
        false,
        nested(&b.path_exempt_prefixes),
        nested(&d.path_exempt_prefixes),
    );
    push(
        Args,
        "max_extra_positionals",
        false,
        Val::Int(b.max_extra_positionals),
        Val::Int(d.max_extra_positionals),
    );
    push(
        Args,
        "deny_shell_meta",
        true,
        Val::Bool(b.deny_shell_meta),
        Val::Bool(d.deny_shell_meta),
    );
    out
}

/// A table region: the header line and the exclusive end (next header).
#[derive(Debug, Clone, Copy)]
struct Region {
    header: usize,
    end: usize,
}

#[derive(Debug, Default)]
struct ToolRegions {
    tool: Option<Region>,
    env: Option<Region>,
    args: Option<Region>,
}

impl ToolRegions {
    fn get(&self, t: Table) -> Option<Region> {
        match t {
            Table::Tool => self.tool,
            Table::Env => self.env,
            Table::Args => self.args,
        }
    }
}

/// Locates the tool's regions, enforcing the editable shape.
fn tool_regions(lines: &[Line<'_>], name: &str) -> PvResult<ToolRegions> {
    let mut regions = ToolRegions::default();
    let mut counts = [0usize; 3];
    let mut current: Option<(Table, usize)> = None;
    let close = |regions: &mut ToolRegions, current: Option<(Table, usize)>, end: usize| {
        if let Some((t, header)) = current {
            let r = Some(Region { header, end });
            match t {
                Table::Tool => regions.tool = r,
                Table::Env => regions.env = r,
                Table::Args => regions.args = r,
            }
        }
    };
    for (i, line) in lines.iter().enumerate() {
        if let Some(h) = &line.header {
            close(&mut regions, current.take(), i);
            if h.len() >= 2 && h[0] == "tools" && h[1] == name {
                let t = match (h.len(), h.get(2).map(String::as_str)) {
                    (2, _) => Table::Tool,
                    (3, Some("env")) => Table::Env,
                    (3, Some("args")) => Table::Args,
                    _ => return Err(shape_error(name)),
                };
                counts[t as usize] += 1;
                current = Some((t, i));
            }
            continue;
        }
        let Some((table, _)) = current else { continue };
        if !line.top || is_blank_or_comment(line) {
            continue;
        }
        let Some((keys, _)) = parse_dotted_key(line.text) else {
            return Err(shape_error(name));
        };
        if keys.len() > 1 || (table == Table::Tool && (keys[0] == "args" || keys[0] == "env")) {
            return Err(shape_error(name));
        }
    }
    close(&mut regions, current, lines.len());
    if counts[Table::Tool as usize] != 1
        || counts[Table::Env as usize] > 1
        || counts[Table::Args as usize] > 1
    {
        return Err(shape_error(name));
    }
    Ok(regions)
}

/// Replaces lines `start..end` with `text` (`start == end` inserts).
struct Op {
    start: usize,
    end: usize,
    text: String,
}

/// The `[start, end)` line span of `key`'s assignment in `region`.
fn key_span(lines: &[Line<'_>], region: Region, key: &str) -> Option<(usize, usize)> {
    let start = (region.header + 1..region.end).find(|&i| {
        let l = &lines[i];
        l.top
            && !is_blank_or_comment(l)
            && parse_dotted_key(l.text).is_some_and(|(k, _)| k.len() == 1 && k[0] == key)
    })?;
    let end = (start + 1..region.end)
        .find(|&i| lines[i].top)
        .unwrap_or(region.end);
    Some((start, end))
}

/// Insertion point: just after the last non-blank, non-comment line.
fn insert_point(lines: &[Line<'_>], region: Region) -> usize {
    (region.header + 1..region.end)
        .rev()
        .find(|&i| !is_blank_or_comment(&lines[i]))
        .map_or(region.header + 1, |i| i + 1)
}

fn terminator(text: &str) -> &str {
    if text.ends_with("\r\n") {
        "\r\n"
    } else if text.ends_with('\n') {
        "\n"
    } else {
        ""
    }
}

/// Byte index of a `#` comment at or after `from`, outside strings.
fn comment_start(b: &[u8], from: usize) -> Option<usize> {
    let mut i = from;
    while i < b.len() {
        match b[i] {
            b'#' => return Some(i),
            b'"' if b[i..].starts_with(TRIPLE_DQ) => {
                let mut j = i + 3;
                loop {
                    if j >= b.len() {
                        return None;
                    }
                    if b[j] == b'\\' {
                        j += 2;
                    } else if b[j..].starts_with(TRIPLE_DQ) {
                        break;
                    } else {
                        j += 1;
                    }
                }
                i = j + 3;
            }
            b'\'' if b[i..].starts_with(TRIPLE_SQ) => {
                let rel = b[i + 3..].windows(3).position(|w| w == TRIPLE_SQ)?;
                i = i + 3 + rel + 3;
            }
            b'"' => i = skip_basic(b, i),
            b'\'' => i = skip_literal(b, i),
            _ => i += 1,
        }
    }
    None
}

/// `key = value` lines (no indentation) for an inserted key.
fn render_new(key: &str, val: &Val) -> String {
    let r = render(val);
    let prefix = format!("{} = ", toml_key(key));
    render_with(&prefix, "", &r, "", "\n")
}

/// Renders `prefix` + value, wrapping long arrays. `comment` (with its `#`)
/// goes after the value, or on the opening line when wrapped.
fn render_with(prefix: &str, indent: &str, r: &Rendered, comment: &str, term: &str) -> String {
    match &r.elems {
        Some(elems) if prefix.len() + r.inline.len() > MAX_RENDERED_LINE => {
            let mut out = format!("{prefix}[");
            if !comment.is_empty() {
                out.push_str("  ");
                out.push_str(comment.trim_start());
            }
            out.push('\n');
            for e in elems {
                out.push_str(&format!("{indent}    {e},\n"));
            }
            out.push_str(&format!("{indent}]{term}"));
            out
        }
        _ => format!("{prefix}{}{comment}{term}", r.inline),
    }
}

/// Replacement text for the span `lines[start..end]` assigning `val`.
fn render_replacement(lines: &[Line<'_>], start: usize, end: usize, val: &Val) -> PvResult<String> {
    let first = lines[start].text;
    let b = first.as_bytes();
    let (_, key_end) =
        parse_dotted_key(first).ok_or_else(|| check_failed("unparseable key line"))?;
    let eq = skip_ws(b, key_end);
    if b.get(eq) != Some(&b'=') {
        return Err(check_failed("key line without '='"));
    }
    let value_start = skip_ws(b, eq + 1);
    let prefix = &first[..value_start];
    let indent_len = b.iter().take_while(|c| **c == b' ' || **c == b'\t').count();
    let indent = &first[..indent_len];
    let last = lines[end - 1].text;
    let term = terminator(last);
    let comment = if end - start == 1 {
        comment_start(b, value_start).map(|c| {
            let body = first[..first.len() - term.len()]
                .get(c..)
                .unwrap_or_default();
            let ws = first[..c].len() - first[..c].trim_end_matches([' ', '\t']).len();
            format!("{}{}", &first[c - ws..c], body)
        })
    } else {
        None
    };
    Ok(render_with(
        prefix,
        indent,
        &render(val),
        comment.as_deref().unwrap_or_default(),
        term,
    ))
}

fn table_label(name: &str, t: Table) -> String {
    format!("[tools.{}{}]", tty::escape_display(name), t.suffix())
}

fn key_path(t: Table, key: &str) -> String {
    let key = tty::escape_display(key);
    match t {
        Table::Tool => key,
        Table::Env => format!("env.{key}"),
        Table::Args => format!("args.{key}"),
    }
}

/// Applies one tool's key edits to `text`.
fn edit_tool(text: &str, name: &str, base: &ToolRules, desired: &ToolRules) -> PvResult<String> {
    let lines = scan_lines(text)?;
    let regions = tool_regions(&lines, name)?;
    let mut ops: Vec<Op> = Vec::new();
    let mut new_tables: Vec<(Table, String)> = Vec::new();
    for ke in key_edits(base, desired) {
        if ke.base == ke.desired {
            continue;
        }
        let region = regions.get(ke.table);
        let span = region.and_then(|r| key_span(&lines, r, &ke.key));
        let desired_absent = ke.desired.is_absent(ke.default_bool);
        match span {
            Some((start, end)) => ops.push(Op {
                start,
                end,
                text: if desired_absent {
                    String::new()
                } else {
                    render_replacement(&lines, start, end, &ke.desired)?
                },
            }),
            None if !ke.base.is_absent(ke.default_bool) => {
                return Err(invalid(format!(
                    "tools.{}.{} is not defined in its {} table; edit policy.toml by hand",
                    tty::escape_display(name),
                    key_path(ke.table, &ke.key),
                    table_label(name, ke.table)
                )));
            }
            None if desired_absent => {}
            None => {
                let line = render_new(&ke.key, &ke.desired);
                match region {
                    Some(r) => {
                        let at = insert_point(&lines, r);
                        ops.push(Op {
                            start: at,
                            end: at,
                            text: line,
                        });
                    }
                    None => match new_tables.iter_mut().find(|(t, _)| *t == ke.table) {
                        Some((_, body)) => body.push_str(&line),
                        None => new_tables.push((ke.table, line)),
                    },
                }
            }
        }
    }
    if !new_tables.is_empty() {
        let last = [regions.tool, regions.env, regions.args]
            .into_iter()
            .flatten()
            .max_by_key(|r| r.header)
            .ok_or_else(|| shape_error(name))?;
        let at = insert_point(&lines, last);
        // Env before args, as `pvault tool add` renders them.
        new_tables.sort_by_key(|(t, _)| *t != Table::Env);
        for (t, body) in new_tables {
            ops.push(Op {
                start: at,
                end: at,
                text: format!("\n[tools.{}{}]\n{body}", toml_key(name), t.suffix()),
            });
        }
    }
    // Stable: inserts at one position keep their creation order.
    ops.sort_by_key(|op| op.start);
    let mut out = String::with_capacity(text.len() + 256);
    let mut i = 0;
    for op in ops {
        while i < op.start {
            out.push_str(lines[i].text);
            i += 1;
        }
        if op.start == op.end && !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&op.text);
        i = i.max(op.end);
    }
    for line in &lines[i..] {
        out.push_str(line.text);
    }
    Ok(out)
}

fn fixed_equal(a: &ToolRule, b: &ToolRule) -> bool {
    a.mode == b.mode
        && a.exec == b.exec
        && a.sha256 == b.sha256
        && a.interpreter == b.interpreter
        && a.interpreter_sha256 == b.interpreter_sha256
        && a.preset == b.preset
}

fn check_output(base: &GlobalPolicy, out: &str, edits: &[ToolEdit]) -> PvResult<()> {
    let parsed = parse_policy(out).map_err(|e| check_failed(e.message))?;
    let mut reset = parsed.clone();
    for e in edits {
        let name = tty::escape_display(&e.tool);
        let (Some(b), Some(o)) = (base.tools.get(&e.tool), parsed.tools.get(&e.tool)) else {
            return Err(check_failed(format!("tool '{name}' is missing")));
        };
        if tool_rules_from(o) != e.rules {
            return Err(check_failed(format!(
                "tool '{name}' does not have the requested rules"
            )));
        }
        if !fixed_equal(b, o) {
            return Err(check_failed(format!("tool '{name}' fixed fields changed")));
        }
        let restored = apply_rules(o, &tool_rules_from(b)).map_err(|e| check_failed(e.message))?;
        reset.tools.insert(e.tool.clone(), restored);
    }
    if reset != *base {
        return Err(check_failed("keys outside the edited rules changed"));
    }
    Ok(())
}

/// Rewrites the editable keys of each edited tool in `base` to its desired
/// `rules`, changing only the affected key spans. See the module docs.
pub fn apply_tool_edits(base: &str, edits: &[ToolEdit]) -> PvResult<String> {
    if edits.len() > MAX_TOOL_EDITS {
        return Err(PvError::new(
            ErrorCode::InvalidRequest,
            format!("at most {MAX_TOOL_EDITS} tool edits"),
        ));
    }
    for (i, e) in edits.iter().enumerate() {
        if edits[..i].iter().any(|p| p.tool == e.tool) {
            return Err(PvError::new(
                ErrorCode::InvalidRequest,
                format!("duplicate edit for tool '{}'", tty::escape_display(&e.tool)),
            ));
        }
    }
    let policy = parse_policy(base)?;
    for e in edits {
        if !policy.tools.contains_key(&e.tool) {
            return Err(PvError::new(
                ErrorCode::ToolNotConfigured,
                format!("tool '{}' is not configured", tty::escape_display(&e.tool)),
            ));
        }
    }
    let lines = scan_lines(base)?;
    for e in edits {
        tool_regions(&lines, &e.tool)?;
    }
    for e in edits {
        for (k, v) in &e.rules.env {
            let canonical = EnvValue::try_from(v.clone())
                .ok()
                .map(|parsed| env_spelling(&parsed));
            if canonical.as_deref() != Some(v.as_str()) {
                return Err(invalid(format!(
                    "tools.{}.env.{}: value must be secret:<name> or literal:<value>",
                    tty::escape_display(&e.tool),
                    tty::escape_display(k)
                )));
            }
        }
    }
    let mut out = base.to_owned();
    for e in edits {
        let base_rules = tool_rules_from(&policy.tools[&e.tool]);
        out = edit_tool(&out, &e.tool, &base_rules, &e.rules)?;
    }
    check_output(&policy, &out, edits)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn fixture() -> String {
        format!(
            "# Policy header comment
schema = 1
version = 7 # bump

[settings]
notify = \"off\" # quiet

# gh tool
[tools.gh]
exec = \"/usr/bin/gh\" # pinned
sha256 = \"{SHA_A}\"
preset = \"gh\"
  home   =   \"inherit\"   # odd spacing
workspaces = [\"/srv/a/**\"]
pass_env = [\"LANG\"] # locale

[tools.gh.env]
GH_TOKEN = \"secret:gh-token\" # token
NOTE = \"plain\"

[tools.gh.args]
deny_options = [\"#flag\"] # keep
approve_prefixes = [
  [\"pr\", \"merge\"], # merges
  [\"release\", \"create\"],
]
sole_options = [\"--help\"]
max_extra_positionals = 2

# my.tool tool
[tools.\"my.tool\"]
exec = \"/opt/my/tool\"
sha256 = \"{SHA_B}\"
approve_all = true

[[agent_sockets]]
name = \"s\"
workspace = \"/srv/ws\"
container_root = \"/workspace\"
tools = [\"gh\"]

[[approvers]] # remote
name = \"phone\"
pubkey = \"x\"
tools = [\"gh\"]
"
        )
    }

    fn rules(text: &str, tool: &str) -> ToolRules {
        tool_rules_from(&parse_policy(text).unwrap().tools[tool])
    }

    fn edit(tool: &str, rules: ToolRules) -> ToolEdit {
        ToolEdit {
            tool: tool.to_owned(),
            rules,
        }
    }

    fn apply1(base: &str, tool: &str, f: impl FnOnce(&mut ToolRules)) -> PvResult<String> {
        let mut r = rules(base, tool);
        f(&mut r);
        apply_tool_edits(base, &[edit(tool, r)])
    }

    fn ok1(base: &str, tool: &str, f: impl FnOnce(&mut ToolRules)) -> String {
        apply1(base, tool, f).unwrap_or_else(|e| panic!("{e:?}"))
    }

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    fn err_of(r: PvResult<String>) -> PvError {
        r.expect_err("expected an error")
    }

    #[test]
    fn edit_one_key_changes_only_its_span() {
        let base = fixture();
        let out = ok1(&base, "gh", |r| r.workspaces = s(&["/srv/b/**"]));
        let old = "workspaces = [\"/srv/a/**\"]\n";
        let new = "workspaces = [\"/srv/b/**\"]\n";
        let at = base.find(old).unwrap();
        assert_eq!(&out[..at], &base[..at]);
        assert_eq!(&out[at..at + new.len()], new);
        assert_eq!(&out[at + new.len()..], &base[at + old.len()..]);
    }

    #[test]
    fn single_line_replace_keeps_quote_aware_trailing_comment() {
        let base = fixture();
        let out = ok1(&base, "gh", |r| r.args.deny_options = s(&["--web"]));
        assert_eq!(
            out,
            base.replace(
                "deny_options = [\"#flag\"] # keep\n",
                "deny_options = [\"--web\"] # keep\n"
            )
        );
        // Odd spacing and the comment survive a string replacement.
        let out = ok1(&base, "gh", |r| {
            r.home = HomeMode::Isolated;
            r.stdin = false;
        });
        assert!(!out.contains("home"), "{out}");
        let out2 = ok1(&out, "gh", |r| r.home = HomeMode::Inherit);
        assert!(
            out2.contains("stdin = false\nhome = \"inherit\"\n"),
            "{out2}"
        );
        let base3 = base.replace("  home   =   \"inherit\"", "  home   =   'isolated'");
        let out3 = ok1(&base3, "gh", |r| r.home = HomeMode::Inherit);
        assert_eq!(out3, base);
    }

    #[test]
    fn wrapped_replace_moves_comment_to_opening_line() {
        let base = fixture().replace(
            "deny_options = [\"#flag\"] # keep\n",
            "  deny_options = [\"#flag\"] # keep\n",
        );
        let long: Vec<String> = (0..6).map(|i| format!("--option-number-{i:02}")).collect();
        let out = ok1(&base, "gh", |r| r.args.deny_options = long.clone());
        let mut expected = "  deny_options = [  # keep\n".to_owned();
        for o in &long {
            expected.push_str(&format!("      \"{o}\",\n"));
        }
        expected.push_str("  ]\n");
        assert_eq!(
            out,
            base.replace("  deny_options = [\"#flag\"] # keep\n", &expected)
        );
        assert_eq!(rules(&out, "gh").args.deny_options, long);
    }

    #[test]
    fn insert_at_eof_without_trailing_newline() {
        let base =
            format!("schema = 1\nversion = 1\n[tools.t]\nexec = \"/x\"\nsha256 = \"{SHA_A}\"");
        let out = ok1(&base, "t", |r| r.stdin = false);
        assert_eq!(out, format!("{base}\nstdin = false\n"));
        let out = ok1(&base, "t", |r| r.args.deny_tokens = s(&["x"]));
        assert_eq!(
            out,
            format!("{base}\n\n[tools.t.args]\ndeny_tokens = [\"x\"]\n")
        );
        // Replacing the last line keeps the missing newline.
        let base2 = format!("{base}\nstdin = false");
        let out = ok1(&base2, "t", |r| r.home = HomeMode::Inherit);
        assert_eq!(out, format!("{base2}\nhome = \"inherit\"\n"));
        let base3 = format!("{base}\npass_env = [\"A\"]");
        let out = ok1(&base3, "t", |r| r.pass_env = s(&["B"]));
        assert_eq!(out, format!("{base}\npass_env = [\"B\"]"));
    }

    #[test]
    fn multiline_array_replaced() {
        let base = fixture();
        let out = ok1(&base, "gh", |r| {
            r.args.approve_prefixes = vec![s(&["pr", "merge"])];
        });
        assert_eq!(
            out,
            base.replace(
                "approve_prefixes = [\n  [\"pr\", \"merge\"], # merges\n  [\"release\", \"create\"],\n]\n",
                "approve_prefixes = [[\"pr\", \"merge\"]]\n"
            )
        );
        assert!(!out.contains("# merges"));
    }

    #[test]
    fn long_render_goes_multiline() {
        let base = fixture();
        let ws: Vec<String> = (0..5)
            .map(|i| format!("/srv/workspaces/project-{i}/**"))
            .collect();
        let out = ok1(&base, "my.tool", |r| r.workspaces = ws.clone());
        let mut block = "approve_all = true\nworkspaces = [\n".to_owned();
        for w in &ws {
            block.push_str(&format!("    \"{w}\",\n"));
        }
        block.push_str("]\n\n[[agent_sockets]]");
        assert!(out.contains(&block), "{out}");
        assert_eq!(rules(&out, "my.tool").workspaces, ws);
        // Exactly 120 bytes stays inline.
        let item = "x".repeat(120 - "workspaces = [\"\"]".len());
        let out = ok1(&base, "my.tool", |r| r.workspaces = vec![item.clone()]);
        let line = format!("workspaces = [\"{item}\"]\n");
        assert_eq!(line.len(), 121);
        assert!(out.contains(&line), "{out}");
    }

    #[test]
    fn insert_into_existing_args_table() {
        let base = fixture();
        let out = ok1(&base, "gh", |r| r.args.deny_tokens = s(&["*evil*"]));
        assert_eq!(
            out,
            base.replace(
                "max_extra_positionals = 2\n\n# my.tool tool\n",
                "max_extra_positionals = 2\ndeny_tokens = [\"*evil*\"]\n\n# my.tool tool\n"
            )
        );
    }

    #[test]
    fn create_missing_args_and_env_tables_with_quoted_tool_key() {
        let base = fixture();
        let out = ok1(&base, "my.tool", |r| {
            r.env.insert("X".into(), "literal:1".into());
            r.args.allow_prefixes = vec![s(&["run"])];
            r.args.deny_shell_meta = false;
        });
        assert_eq!(
            out,
            base.replace(
                "approve_all = true\n\n[[agent_sockets]]",
                "approve_all = true\n\n[tools.\"my.tool\".env]\nX = \"literal:1\"\n\n\
                 [tools.\"my.tool\".args]\nallow_prefixes = [[\"run\"]]\ndeny_shell_meta = false\n\n\
                 [[agent_sockets]]"
            )
        );
    }

    #[test]
    fn env_add_change_remove() {
        let base = fixture();
        let out = ok1(&base, "gh", |r| {
            r.env.insert("GH_TOKEN".into(), "secret:other".into());
            r.env.remove("NOTE");
            r.env.insert("WEIRD KEY".into(), "literal:v\"q".into());
        });
        assert_eq!(
            out,
            base.replace(
                "GH_TOKEN = \"secret:gh-token\" # token\nNOTE = \"plain\"\n",
                "GH_TOKEN = \"secret:other\" # token\n\"WEIRD KEY\" = \"literal:v\\\"q\"\n"
            )
        );
        let r = rules(&out, "gh");
        assert_eq!(r.env.len(), 2);
        assert_eq!(r.env["WEIRD KEY"], "literal:v\"q");
        // Emptied env table keeps its header.
        let out = ok1(&base, "gh", |r| r.env.clear());
        assert!(out.contains("[tools.gh.env]\n\n[tools.gh.args]"), "{out}");
        // Non-canonical spelling from the client is refused up front.
        let e = err_of(apply1(&base, "gh", |r| {
            r.env.insert("Y".into(), "bare".into());
        }));
        assert_eq!(e.code, ErrorCode::PolicyInvalid);
        assert!(e.message.contains("env.Y"), "{}", e.message);
    }

    #[test]
    fn bare_literal_untouched_when_unchanged() {
        let base = fixture();
        assert_eq!(rules(&base, "gh").env["NOTE"], "literal:plain");
        let out = ok1(&base, "gh", |r| r.approve_all = true);
        assert!(out.contains("NOTE = \"plain\"\n"), "{out}");
        assert!(out.contains("pass_env = [\"LANG\"] # locale\napprove_all = true\n"));
    }

    #[test]
    fn absent_value_deletes_key() {
        let base = fixture();
        let out = ok1(&base, "gh", |r| {
            r.home = HomeMode::Isolated;
            r.pass_env.clear();
            r.args.deny_options.clear();
        });
        assert_eq!(
            out,
            base.replace("  home   =   \"inherit\"   # odd spacing\n", "")
                .replace("pass_env = [\"LANG\"] # locale\n", "")
                .replace("deny_options = [\"#flag\"] # keep\n", "")
        );
        let out = ok1(&base, "my.tool", |r| r.approve_all = false);
        assert_eq!(out, base.replace("approve_all = true\n", ""));
        // `stdin = true` / `deny_shell_meta = true` are the absent values.
        let b2 = base.replace(
            "max_extra_positionals = 2\n",
            "max_extra_positionals = 2\ndeny_shell_meta = false\n",
        );
        let out = ok1(&b2, "gh", |r| r.args.deny_shell_meta = true);
        assert_eq!(out, base);
    }

    #[test]
    fn sole_options_null_vs_empty() {
        let base = fixture();
        let out = ok1(&base, "gh", |r| r.args.sole_options = None);
        assert_eq!(out, base.replace("sole_options = [\"--help\"]\n", ""));
        let out = ok1(&base, "gh", |r| r.args.sole_options = Some(Vec::new()));
        assert_eq!(
            out,
            base.replace("sole_options = [\"--help\"]\n", "sole_options = []\n")
        );
        assert_eq!(rules(&out, "gh").args.sole_options, Some(Vec::new()));
        let out = ok1(&base, "my.tool", |r| r.args.sole_options = Some(Vec::new()));
        assert!(
            out.contains("[tools.\"my.tool\".args]\nsole_options = []\n"),
            "{out}"
        );
    }

    #[test]
    fn max_extra_positionals_set_and_unset() {
        let base = fixture();
        let out = ok1(&base, "gh", |r| r.args.max_extra_positionals = Some(5));
        assert_eq!(
            out,
            base.replace("max_extra_positionals = 2\n", "max_extra_positionals = 5\n")
        );
        let out = ok1(&base, "gh", |r| r.args.max_extra_positionals = None);
        assert_eq!(out, base.replace("max_extra_positionals = 2\n", ""));
        let out = ok1(&base, "my.tool", |r| r.args.max_extra_positionals = Some(0));
        assert!(
            out.contains("[tools.\"my.tool\".args]\nmax_extra_positionals = 0\n"),
            "{out}"
        );
    }

    fn assert_shape_refused(base: &str, tool: &str) {
        let e = err_of(apply1(base, tool, |r| r.approve_all = !r.approve_all));
        assert_eq!(e.code, ErrorCode::PolicyInvalid, "{}", e.message);
        assert_eq!(
            e.message,
            format!(
                "tool '{tool}' is not defined as [tools.<name>] tables; edit policy.toml by hand"
            )
        );
    }

    #[test]
    fn dotted_key_definition_refused_even_for_other_key() {
        let head =
            format!("schema = 1\nversion = 1\n[tools.t]\nexec = \"/x\"\nsha256 = \"{SHA_A}\"\n");
        assert_shape_refused(&format!("{head}args.deny_tokens = [\"x\"]\n"), "t");
        assert_shape_refused(&format!("{head}env.X = \"literal:1\"\n"), "t");
        assert_shape_refused(&format!("{head}\"args\" . deny_tokens = [\"x\"]\n"), "t");
        // Whole tool defined with dotted keys under [tools].
        assert_shape_refused(
            &format!("schema = 1\nversion = 1\n[tools]\nt.exec = \"/x\"\nt.sha256 = \"{SHA_A}\"\n"),
            "t",
        );
        // Other tools' shapes do not matter.
        let base = format!(
            "{head}[tools.u]\nexec = \"/y\"\nsha256 = \"{SHA_A}\"\nargs.deny_tokens = [\"x\"]\n"
        );
        ok1(&base, "t", |r| r.approve_all = true);
        assert_shape_refused(&base, "u");
    }

    #[test]
    fn inline_table_definition_refused() {
        let head =
            format!("schema = 1\nversion = 1\n[tools.t]\nexec = \"/x\"\nsha256 = \"{SHA_A}\"\n");
        assert_shape_refused(&format!("{head}args = {{ deny_tokens = [\"x\"] }}\n"), "t");
        assert_shape_refused(&format!("{head}args = {{}}\n"), "t");
        assert_shape_refused(&format!("{head}env = {{}}\n"), "t");
    }

    #[test]
    fn unknown_tool_is_tool_not_configured() {
        let base = fixture();
        let r = rules(&base, "gh");
        let e = err_of(apply_tool_edits(
            &base,
            &[edit("gh", r.clone()), edit("nope", r)],
        ));
        assert_eq!(e.code, ErrorCode::ToolNotConfigured);
        assert_eq!(e.message, "tool 'nope' is not configured");
    }

    #[test]
    fn too_many_or_duplicate_edits_refused() {
        let base = fixture();
        let r = rules(&base, "gh");
        let many: Vec<ToolEdit> = (0..=MAX_TOOL_EDITS)
            .map(|i| edit(&format!("t{i}"), r.clone()))
            .collect();
        let e = err_of(apply_tool_edits(&base, &many));
        assert_eq!(e.code, ErrorCode::InvalidRequest);
        assert_eq!(e.message, "at most 64 tool edits");
        let e = err_of(apply_tool_edits(
            &base,
            &[
                edit("nope", r.clone()),
                edit("gh", r.clone()),
                edit("nope", r.clone()),
            ],
        ));
        assert_eq!(e.code, ErrorCode::InvalidRequest);
        assert_eq!(e.message, "duplicate edit for tool 'nope'");
        // 64 distinct edits pass the count check (and then fail on existence).
        let e = err_of(apply_tool_edits(&base, &many[..MAX_TOOL_EDITS]));
        assert_eq!(e.code, ErrorCode::ToolNotConfigured);
    }

    #[test]
    fn key_outside_its_table_refused() {
        // An args key placed under [tools.gh] is not a ToolRule field.
        let base = fixture().replace(
            "pass_env = [\"LANG\"] # locale\n",
            "pass_env = [\"LANG\"] # locale\ndeny_tokens = [\"x\"]\n",
        );
        let e = err_of(apply_tool_edits(
            &base,
            &[edit("gh", rules(&fixture(), "gh"))],
        ));
        assert_eq!(e.code, ErrorCode::PolicyInvalid);
        // A non-absent base value whose key is not in its table is refused
        // rather than duplicated.
        let text = fixture().replace("pass_env = [\"LANG\"] # locale\n", "");
        let base_rules = rules(&fixture(), "gh");
        let mut desired = base_rules.clone();
        desired.pass_env = s(&["OTHER"]);
        let e = err_of(edit_tool(&text, "gh", &base_rules, &desired));
        assert_eq!(e.code, ErrorCode::PolicyInvalid);
        assert_eq!(
            e.message,
            "tools.gh.pass_env is not defined in its [tools.gh] table; edit policy.toml by hand"
        );
        let text = fixture().replace("max_extra_positionals = 2\n", "");
        let mut desired = base_rules.clone();
        desired.args.max_extra_positionals = None;
        let e = err_of(edit_tool(&text, "gh", &base_rules, &desired));
        assert_eq!(
            e.message,
            "tools.gh.args.max_extra_positionals is not defined in its [tools.gh.args] table; edit policy.toml by hand"
        );
    }

    #[test]
    fn empty_edits_is_identity() {
        let base = fixture();
        assert_eq!(apply_tool_edits(&base, &[]).unwrap(), base);
        let odd = format!(
            "schema = 1\r\nversion = 1 # x\n[tools.t]\nexec = \"/x\"\nsha256 = \"{SHA_A}\""
        );
        assert_eq!(apply_tool_edits(&odd, &[]).unwrap(), odd);
    }

    #[test]
    fn fixed_fields_byte_identical() {
        let base = fixture();
        let mut all = rules(&base, "gh");
        all.approve_all = true;
        all.allow_git_workspace = true;
        all.workspaces = s(&["/w/**"]);
        all.home = HomeMode::Isolated;
        all.stdin = false;
        all.pass_env = s(&["TZ"]);
        all.env.clear();
        all.env
            .insert("GH_HOST".into(), "literal:example.com".into());
        all.args.allow_prefixes = vec![s(&["pr"])];
        all.args.approve_prefixes = vec![s(&["issue", "close"])];
        all.args.deny_prefixes = vec![s(&["auth"])];
        all.args.deny_options = s(&["--web"]);
        all.args.deny_tokens = s(&["*x*"]);
        all.args.approve_tokens = s(&["--yes"]);
        all.args.approve_tokens_ci = s(&["*drop*"]);
        all.args.sole_options = Some(s(&["--version"]));
        all.args.leading_options = s(&["-R"]);
        all.args.path_exempt_prefixes = vec![s(&["api"])];
        all.args.max_extra_positionals = Some(9);
        all.args.deny_shell_meta = false;
        let out = apply_tool_edits(&base, &[edit("gh", all.clone())]).unwrap();
        for line in [
            "exec = \"/usr/bin/gh\" # pinned\n".to_owned(),
            format!("sha256 = \"{SHA_A}\"\n"),
            "preset = \"gh\"\n".to_owned(),
            "# gh tool\n[tools.gh]\nexec".to_owned(),
        ] {
            assert!(out.contains(&line), "{line}\n{out}");
        }
        let (b, o) = (parse_policy(&base).unwrap(), parse_policy(&out).unwrap());
        assert!(fixed_equal(&b.tools["gh"], &o.tools["gh"]));
        assert_eq!(tool_rules_from(&o.tools["gh"]), all);
        // Everything after the gh tables is untouched.
        let tail = &base[base.find("\n# my.tool tool").unwrap()..];
        assert!(out.ends_with(tail), "{out}");
        assert!(out.starts_with(&base[..base.find("  home").unwrap()]));
    }

    #[test]
    fn postcondition_failure_detected() {
        let base = fixture();
        CORRUPT_RENDER.with(|c| c.set(true));
        let r = apply1(&base, "gh", |r| r.args.deny_options = s(&["--web"]));
        let r2 = apply1(&base, "my.tool", |r| r.stdin = false);
        CORRUPT_RENDER.with(|c| c.set(false));
        for e in [err_of(r), err_of(r2)] {
            assert_eq!(e.code, ErrorCode::PolicyInvalid);
            assert!(
                e.message.starts_with("internal edit check failed: "),
                "{}",
                e.message
            );
        }
        ok1(&base, "gh", |r| r.args.deny_options = s(&["--web"]));
    }

    #[test]
    fn tool_rule_to_tool_rules_to_edit_round_trip() {
        let base = fixture();
        let policy = parse_policy(&base).unwrap();
        let edits: Vec<ToolEdit> = policy
            .tools
            .iter()
            .map(|(n, r)| edit(n, tool_rules_from(r)))
            .collect();
        assert_eq!(edits.len(), 2);
        assert_eq!(apply_tool_edits(&base, &edits).unwrap(), base);
        // Edit both tools at once, then edit back.
        let mut gh = rules(&base, "gh");
        gh.args.deny_tokens = s(&["a"]);
        let mut my = rules(&base, "my.tool");
        my.args.allow_prefixes = vec![s(&["run"])];
        my.env.insert("K".into(), "secret:k".into());
        let out = apply_tool_edits(&base, &[edit("gh", gh), edit("my.tool", my)]).unwrap();
        let back = apply_tool_edits(
            &out,
            &[
                edit("gh", rules(&base, "gh")),
                edit("my.tool", rules(&base, "my.tool")),
            ],
        )
        .unwrap();
        assert_eq!(parse_policy(&back).unwrap(), parse_policy(&base).unwrap());
        assert!(
            back.contains("[tools.\"my.tool\".env]\n\n[tools.\"my.tool\".args]\n"),
            "{back}"
        );
    }
}
