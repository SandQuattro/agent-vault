//! Approval card rendering.
//!
//! A card leads with the full command (`tool` plus POSIX-quoted `argv`),
//! `cwd` and any changed config; every other [`ApprovalView`] field bound by
//! the view digest is one tap away in a collapsed `<blockquote expandable>`,
//! so the operator never signs details they cannot open. Each dynamic value
//! sits in its own `<code>` element so Telegram never auto-links it. Cards are built
//! as structured lines, from which both the HTML (`parse_mode = "HTML"`)
//! and the plain text Telegram will report back are derived, so the two
//! always agree.
//!
//! The plain text must stay within [`PLAIN_TEXT_BUDGET_UTF16`] UTF-16 code
//! units. Oversized cards are shortened on plain field text, before HTML
//! escaping, in a fixed order (argv tokens and count, `cwd`, `workspace`,
//! `exec`, `peer.exe`, `matched_rule`, `env_secrets`, `config_digests`), and
//! a final hard cap drops or slices trailing lines. A shortened card, or one
//! the daemon already truncated, is marked `truncated`: it offers Deny only
//! and says how to approve locally.

use std::ops::Range;

use pentimento_agent_vault::approver::wire::{is_valid_approval_id, is_view_truncated};
use pentimento_agent_vault::ipc::proto::{ApprovalOutcome, ApprovalView};

use crate::telegram::{InlineKeyboardButton, InlineKeyboardMarkup};

/// Upper bound on a card's plain text, in UTF-16 code units (Telegram's
/// limit is 4096; the rest is headroom).
pub const PLAIN_TEXT_BUDGET_UTF16: usize = 4000;

/// The start of the truncation notice; the full line is
/// `<prefix><ID> if trusted, otherwise Deny`.
pub const TRUNCATED_NOTICE_PREFIX: &str = "✂️ truncated — approve locally with pvault approve ";

const TRUNCATED_NOTICE_SUFFIX: &str = " if trusted, otherwise Deny";

/// The status line for a card that vanished from a reconnect snapshot.
pub const NO_LONGER_PENDING: &str = "⚪ no longer pending";

/// Successive per-token caps (UTF-16 units) tried on `argv`.
const ARGV_CAPS: [usize; 4] = [192, 128, 64, 32];
/// Cap for `cwd`, `workspace`, `exec`, `peer.exe`, `matched_rule` and
/// config paths once they need shortening.
const FIELD_CAP: usize = 64;
/// Cap for each `env_secrets` variable and secret name.
const SECRET_CAP: usize = 32;
/// Number of hex digits of a config digest shown.
const DIGEST_PREFIX_CHARS: usize = 16;

const ELLIPSIS: char = '…';
const EMPTY: &str = "(empty)";

/// A rendered card: the HTML to send, the plain text Telegram will report
/// for it, and whether any field is incomplete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedCard {
    pub html: String,
    pub plain_text: String,
    pub truncated: bool,
}

/// Escapes `&`, `<`, `>` and `"` for Telegram HTML.
#[must_use]
pub fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c => out.push(c),
        }
    }
    out
}

fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// The longest char-boundary prefix of `s` within `max_units` UTF-16 units.
fn prefix_within(s: &str, max_units: usize) -> &str {
    let mut used = 0;
    for (i, c) in s.char_indices() {
        used += c.len_utf16();
        if used > max_units {
            return &s[..i];
        }
    }
    s
}

/// `s` itself if it fits in `max_units`, else a prefix plus `…` that does.
fn shorten(s: &str, max_units: usize) -> String {
    if utf16_len(s) <= max_units {
        return s.to_owned();
    }
    let mut out = prefix_within(s, max_units.saturating_sub(1)).to_owned();
    out.push(ELLIPSIS);
    out
}

/// One piece of a card line.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Seg {
    /// A field label, rendered bold.
    Label(String),
    /// A dynamic value, rendered as `<code>`; empty renders as an italic
    /// `(empty)`.
    Code(String),
    /// Fixed italic text.
    Italic(String),
    /// Fixed plain text.
    Text(String),
}

impl Seg {
    fn plain(&self) -> &str {
        match self {
            Seg::Code(s) if s.is_empty() => EMPTY,
            Seg::Label(s) | Seg::Code(s) | Seg::Italic(s) | Seg::Text(s) => s,
        }
    }

    fn push_html(&self, out: &mut String) {
        let (open, close, body) = match self {
            Seg::Code(s) if s.is_empty() => ("<i>", "</i>", EMPTY),
            Seg::Code(s) => ("<code>", "</code>", s.as_str()),
            Seg::Label(s) => ("<b>", "</b>", s.as_str()),
            Seg::Italic(s) => ("<i>", "</i>", s.as_str()),
            Seg::Text(s) => ("", "", s.as_str()),
        };
        out.push_str(open);
        out.push_str(&escape_html(body));
        out.push_str(close);
    }
}

/// One card line.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Line(Vec<Seg>);

impl Line {
    fn plain_len(&self) -> usize {
        self.0.iter().map(|s| utf16_len(s.plain())).sum()
    }
}

fn join_plain(lines: &[Line]) -> String {
    let mut out = String::new();
    for (i, line) in lines.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        for seg in &line.0 {
            out.push_str(seg.plain());
        }
    }
    out
}

/// The HTML of `lines`; the lines in `quoted` render inside one
/// `<blockquote expandable>`.
fn join_html(lines: &[Line], quoted: Range<usize>) -> String {
    let mut out = String::new();
    for (i, line) in lines.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        if i == quoted.start && !quoted.is_empty() {
            out.push_str("<blockquote expandable>");
        }
        for seg in &line.0 {
            seg.push_html(&mut out);
        }
        if i + 1 == quoted.end && !quoted.is_empty() {
            out.push_str("</blockquote>");
        }
    }
    out
}

/// `token` as one POSIX shell word: unchanged when it has only
/// `A-Z a-z 0-9 _ @ % + = : , . / -`, otherwise single-quoted. A quoted word
/// with any non-ASCII character is wrapped in U+2066 … U+2069 (left-to-right
/// isolate) so right-to-left text cannot reorder the tokens around it; the
/// daemon escapes those characters in fields, so a token cannot close it.
fn shell_word(token: &str) -> String {
    let safe = |c: char| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c);
    if !token.is_empty() && token.chars().all(safe) {
        return token.to_owned();
    }
    let quoted = format!("'{}'", token.replace('\'', r"'\''"));
    if token.is_ascii() {
        quoted
    } else {
        format!("\u{2066}{quoted}\u{2069}")
    }
}

/// The command line `tool argv…`, one shell word per token.
fn command_line(tool: &str, argv: &[String]) -> String {
    std::iter::once(tool.to_owned())
        .chain(argv.iter().map(|a| shell_word(a)))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Plain length of `lines` joined with `\n`.
fn lines_len(lines: &[Line]) -> usize {
    lines.iter().map(Line::plain_len).sum::<usize>() + lines.len().saturating_sub(1)
}

/// Shortens `line` to at most `avail` plain units: whole segments while
/// they fit, then a sliced `Code` / `Text` segment ending in `…`. Returns
/// false if nothing is left.
fn slice_line(line: &mut Line, avail: usize) -> bool {
    let mut used = 0;
    let mut kept = Vec::new();
    for seg in line.0.drain(..) {
        let len = utf16_len(seg.plain());
        if used + len <= avail {
            used += len;
            kept.push(seg);
            continue;
        }
        let rem = avail - used;
        if rem >= 1 {
            match seg {
                Seg::Code(s) => kept.push(Seg::Code(shorten(&s, rem))),
                Seg::Text(s) => kept.push(Seg::Text(shorten(&s, rem))),
                Seg::Label(_) | Seg::Italic(_) => {}
            }
        }
        break;
    }
    line.0 = kept;
    !line.0.is_empty()
}

/// Final guard: drops trailing lines and slices the last kept one so the
/// joined plain text is at most `budget` units. Returns true if anything
/// was cut.
fn hard_cap(lines: &mut Vec<Line>, budget: usize) -> bool {
    let mut used = 0;
    for i in 0..lines.len() {
        let sep = usize::from(i > 0);
        let len = lines[i].plain_len();
        if used + sep + len <= budget {
            used += sep + len;
            continue;
        }
        let keep = budget > used + sep && slice_line(&mut lines[i], budget - used - sep);
        lines.truncate(if keep { i + 1 } else { i });
        return true;
    }
    false
}

/// The card's plain field values, shortened in place as needed.
#[derive(Debug, Clone)]
struct Fields {
    id: String,
    tool: String,
    exec: String,
    rule: String,
    argv: Vec<String>,
    argv_more: usize,
    cwd: String,
    workspace: String,
    socket: String,
    /// `uid=… pid=…` (the part of `peer` that is never shortened).
    peer_ids: String,
    peer_exe: Option<String>,
    secrets: Vec<(String, String)>,
    secrets_more: usize,
    /// `(path, digest prefix or "absent", changed)`.
    configs: Vec<(String, String, bool)>,
    configs_changed_more: usize,
    configs_more: usize,
    deadline_unix: u64,
}

impl Fields {
    fn new(view: &ApprovalView) -> Self {
        let mut peer_ids = format!("uid={}", view.peer.uid);
        if let Some(pid) = view.peer.pid {
            peer_ids.push_str(&format!(" pid={pid}"));
        }
        Self {
            id: view.id.clone(),
            tool: view.tool.clone(),
            exec: view.exec.clone(),
            rule: view.matched_rule.clone(),
            argv: view.argv.clone(),
            argv_more: 0,
            cwd: view.cwd.clone(),
            workspace: view.workspace.clone(),
            socket: view.socket.clone(),
            peer_ids,
            peer_exe: view.peer.exe.clone(),
            secrets: view
                .env_secrets
                .iter()
                .map(|e| (e.var.clone(), e.secret.clone()))
                .collect(),
            secrets_more: 0,
            configs: view
                .config_digests
                .iter()
                .map(|d| {
                    let digest = match &d.digest {
                        Some(hex) => hex.chars().take(DIGEST_PREFIX_CHARS).collect(),
                        None => "absent".to_owned(),
                    };
                    (d.path.clone(), digest, d.changed_since_last_approval)
                })
                .collect(),
            configs_changed_more: 0,
            configs_more: 0,
            deadline_unix: view.deadline_unix,
        }
    }

    /// The body lines, the index of the first body line inside the
    /// collapsed details, and the tail lines (expiry footer, plus the notice
    /// when `truncated`).
    fn lines(&self, truncated: bool, now_unix: u64) -> (Vec<Line>, usize, Vec<Line>) {
        let label = |s: &str| Seg::Label(s.to_owned());
        let text = |s: &str| Seg::Text(s.to_owned());
        let code = |s: &str| Seg::Code(s.to_owned());
        let more = |name: &str, n: usize| {
            Line(vec![
                label(name),
                text(" "),
                Seg::Italic(format!("(+{n} more)")),
            ])
        };
        let config = |path: &str, digest: &str| {
            vec![
                label("config"),
                text(" "),
                code(path),
                text(" "),
                code(digest),
            ]
        };

        let mut command = vec![text("🔐 "), Seg::Code(command_line(&self.tool, &self.argv))];
        if self.argv_more > 0 {
            command.push(text(" "));
            command.push(Seg::Italic(format!("(+{} more)", self.argv_more)));
        }
        let mut body = vec![
            Line(command),
            Line(vec![label("cwd"), text(" "), code(&self.cwd)]),
        ];
        for (path, digest, _) in self.configs.iter().filter(|c| c.2) {
            let mut line = vec![text("⚠️ CHANGED ")];
            line.extend(config(path, digest));
            body.push(Line(line));
        }
        if self.configs_changed_more > 0 {
            body.push(Line(vec![
                text("⚠️ CHANGED "),
                label("config"),
                text(" "),
                Seg::Italic(format!("(+{} more)", self.configs_changed_more)),
            ]));
        }

        let quote_start = body.len();
        body.push(Line(vec![label("approval"), text(" "), code(&self.id)]));
        body.push(Line(vec![label("rule"), text(" "), code(&self.rule)]));
        body.push(Line(vec![
            label("tool"),
            text(" "),
            code(&self.tool),
            text(" · "),
            label("exec"),
            text(" "),
            code(&self.exec),
        ]));
        body.push(Line(vec![
            label("workspace"),
            text(" "),
            code(&self.workspace),
        ]));
        let mut peer = self.peer_ids.clone();
        if let Some(exe) = &self.peer_exe {
            peer.push_str(" exe=");
            peer.push_str(exe);
        }
        body.push(Line(vec![
            label("socket"),
            text(" "),
            code(&self.socket),
            text(" · "),
            label("peer"),
            text(" "),
            Seg::Code(peer),
        ]));
        for (var, secret) in &self.secrets {
            body.push(Line(vec![
                label("secrets"),
                text(" "),
                Seg::Code(format!("{var} ← {secret}")),
            ]));
        }
        if self.secrets_more > 0 {
            body.push(more("secrets", self.secrets_more));
        }
        for (path, digest, _) in self.configs.iter().filter(|c| !c.2) {
            body.push(Line(config(path, digest)));
        }
        if self.configs_more > 0 {
            body.push(more("config", self.configs_more));
        }

        let secs_of_day = self.deadline_unix % 86_400;
        let mut tail = vec![Line(vec![Seg::Text(format!(
            "⏱ expires {:02}:{:02}:{:02} UTC ({} s)",
            secs_of_day / 3600,
            secs_of_day % 3600 / 60,
            secs_of_day % 60,
            self.deadline_unix.saturating_sub(now_unix)
        ))])];
        if truncated {
            tail.push(Line(vec![
                text(TRUNCATED_NOTICE_PREFIX),
                code(&self.id),
                text(TRUNCATED_NOTICE_SUFFIX),
            ]));
        }
        (body, quote_start, tail)
    }

    fn plain_len(&self, truncated: bool) -> usize {
        let (body, _, tail) = self.lines(truncated, self.deadline_unix);
        // The countdown's width depends on `now`; reserve its widest form.
        lines_len(&body) + 1 + lines_len(&tail) + u64::MAX.to_string().len()
    }

    fn fits(&self, truncated: bool) -> bool {
        self.plain_len(truncated) <= PLAIN_TEXT_BUDGET_UTF16
    }
}

/// Keeps the longest prefix of the list chosen by `list` that fits,
/// counting the rest in its `(+N more)` line.
fn reduce_count<T: Clone>(f: &mut Fields, list: fn(&mut Fields) -> (&mut Vec<T>, &mut usize)) {
    let full = std::mem::take(list(f).0);
    let set = |f: &mut Fields, k: usize| {
        let (items, more) = list(f);
        *items = full[..k].to_vec();
        *more = full.len() - k;
    };
    let (mut lo, mut hi) = (0, full.len());
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        set(f, mid);
        if f.fits(true) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    set(f, lo);
}

/// Keeps as many configs as fit, prioritizing changed configs so they stay
/// visible above the collapsed details instead of disappearing into `(+N more)`.
fn reduce_configs(f: &mut Fields) {
    let mut full = std::mem::take(&mut f.configs);
    // Stable sort keeps changed configs first while preserving relative order.
    full.sort_by_key(|c| !c.2);
    let set = |f: &mut Fields, k: usize| {
        f.configs = full[..k].to_vec();
        f.configs_changed_more = full[k..].iter().filter(|c| c.2).count();
        f.configs_more = full[k..].iter().filter(|c| !c.2).count();
    };
    let (mut lo, mut hi) = (0, full.len());
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        set(f, mid);
        if f.fits(true) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    set(f, lo);
}

/// Applies the shortening steps in order until the card fits.
fn shrink(f: &mut Fields) {
    for cap in ARGV_CAPS {
        for arg in &mut f.argv {
            *arg = shorten(arg, cap);
        }
        if f.fits(true) {
            return;
        }
    }
    reduce_count(f, |f| (&mut f.argv, &mut f.argv_more));
    let single: [fn(&mut Fields); 5] = [
        |f| f.cwd = shorten(&f.cwd, FIELD_CAP),
        |f| f.workspace = shorten(&f.workspace, FIELD_CAP),
        |f| f.exec = shorten(&f.exec, FIELD_CAP),
        |f| f.peer_exe = f.peer_exe.as_deref().map(|e| shorten(e, FIELD_CAP)),
        |f| f.rule = shorten(&f.rule, FIELD_CAP),
    ];
    for step in single {
        if f.fits(true) {
            return;
        }
        step(f);
    }
    if f.fits(true) {
        return;
    }
    for (var, secret) in &mut f.secrets {
        *var = shorten(var, SECRET_CAP);
        *secret = shorten(secret, SECRET_CAP);
    }
    if f.fits(true) {
        return;
    }
    reduce_count(f, |f| (&mut f.secrets, &mut f.secrets_more));
    if f.fits(true) {
        return;
    }
    for (path, _, _) in &mut f.configs {
        *path = shorten(path, FIELD_CAP);
    }
    if f.fits(true) {
        return;
    }
    reduce_configs(f);
}

/// The card lines for `fields`, hard-capped, with the range of lines inside
/// the collapsed details; the flag is true if the hard cap cut anything.
fn assemble(fields: &Fields, truncated: bool, now_unix: u64) -> (Vec<Line>, Range<usize>, bool) {
    let (mut body, quote_start, tail) = fields.lines(truncated, now_unix);
    let body_budget = PLAIN_TEXT_BUDGET_UTF16.saturating_sub(lines_len(&tail) + 1);
    let cut = hard_cap(&mut body, body_budget);
    let quoted = quote_start.min(body.len())..body.len();
    body.extend(tail);
    (body, quoted, cut)
}

/// Renders the card for `view`, with the countdown relative to `now_unix`.
#[must_use]
pub fn render_card(view: &ApprovalView, now_unix: u64) -> RenderedCard {
    let mut fields = Fields::new(view);
    let mut truncated = is_view_truncated(view);
    if !fields.fits(truncated) {
        truncated = true;
        shrink(&mut fields);
    }
    let (mut lines, mut quoted, cut) = assemble(&fields, truncated, now_unix);
    if cut && !truncated {
        // Unreachable in practice (shrinking runs whenever the card does not
        // fit), but a cut card always carries the notice.
        truncated = true;
        (lines, quoted, _) = assemble(&fields, true, now_unix);
    }
    RenderedCard {
        html: join_html(&lines, quoted),
        plain_text: join_plain(&lines),
        truncated,
    }
}

/// The inline keyboard: none unless `approve_mode`, Deny only for a
/// truncated card, else Approve and Deny.
#[must_use]
pub fn keyboard(id: &str, approve_mode: bool, truncated: bool) -> Option<InlineKeyboardMarkup> {
    if !approve_mode {
        return None;
    }
    let button = |text: &str, data: String| InlineKeyboardButton {
        text: text.to_owned(),
        callback_data: Some(data),
        extra: Default::default(),
    };
    let deny = button("❌ Deny", format!("d:{id}"));
    let row = if truncated {
        vec![deny]
    } else {
        vec![button("✅ Approve", format!("a:{id}")), deny]
    };
    Some(InlineKeyboardMarkup {
        inline_keyboard: vec![row],
    })
}

/// `a:<ID>` → `(true, ID)`, `d:<ID>` → `(false, ID)`, for a valid approval
/// id only.
#[must_use]
pub fn parse_callback_data(data: &str) -> Option<(bool, String)> {
    let (approve, id) = match data.strip_prefix("a:") {
        Some(id) => (true, id),
        None => (false, data.strip_prefix("d:")?),
    };
    is_valid_approval_id(id).then(|| (approve, id.to_owned()))
}

/// The line appended to a closed card.
#[must_use]
pub fn final_status_line(outcome: ApprovalOutcome, resolved_by: Option<&str>) -> String {
    let who = match resolved_by {
        Some("admin") => "admin (pvault)",
        Some(by) => by.strip_prefix("approver:").unwrap_or(by),
        None => "unknown",
    };
    match outcome {
        ApprovalOutcome::Approved => format!("✅ Approved by {who}"),
        ApprovalOutcome::Denied => format!("❌ Denied by {who}"),
        ApprovalOutcome::Timeout => "⏱ Timed out".to_owned(),
        ApprovalOutcome::Cancelled => "🚫 Cancelled".to_owned(),
    }
}

/// The HTML of a closed card: the card plus its status line.
#[must_use]
pub fn render_closed(view: &ApprovalView, status_line: &str, now_unix: u64) -> String {
    format!(
        "{}\n{}",
        render_card(view, now_unix).html,
        escape_html(status_line)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use pentimento_agent_vault::ipc::proto::{
        ApprovalOutcome, ApprovalView, ConfigDigestView, EnvSecretRef, PeerView,
    };

    /// 14:08:01 UTC on some day.
    const DEADLINE: u64 = 86_400 * 20_000 + 14 * 3600 + 8 * 60 + 1;

    fn spec_view() -> ApprovalView {
        ApprovalView {
            id: "K7Q2M9XD".into(),
            tool: "gh".into(),
            exec: "/usr/bin/gh".into(),
            argv: vec!["pr".into(), "merge".into(), "42".into(), "--squash".into()],
            env_secrets: vec![EnvSecretRef {
                var: "GH_TOKEN".into(),
                secret: "gh.token".into(),
            }],
            cwd: "/home/me/src/shop".into(),
            workspace: "/home/me/src/shop".into(),
            socket: "host".into(),
            peer: PeerView {
                pid: Some(31337),
                uid: 1000,
                exe: Some("/usr/bin/node".into()),
            },
            matched_rule: "approve_prefixes: pr merge".into(),
            config_digests: vec![
                ConfigDigestView {
                    path: "/home/me/src/shop/.git/config".into(),
                    digest: Some(
                        "c0ff0123456789abcdef0123456789abcdef0123456789abcdef0123456789ab".into(),
                    ),
                    changed_since_last_approval: true,
                },
                ConfigDigestView {
                    path: "/home/me/src/shop/.env".into(),
                    digest: None,
                    changed_since_last_approval: false,
                },
            ],
            created_unix: DEADLINE - 180,
            deadline_unix: DEADLINE,
        }
    }

    /// Strips tags and decodes the four escapes, as Telegram does.
    fn html_to_plain(html: &str) -> String {
        let mut out = String::new();
        let mut in_tag = false;
        for c in html.chars() {
            match c {
                '<' => in_tag = true,
                '>' => in_tag = false,
                c if !in_tag => out.push(c),
                _ => {}
            }
        }
        out.replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&amp;", "&")
    }

    /// Every tag is one of `b`, `i`, `code`, or one outer
    /// `<blockquote expandable>`; tags are properly nested and closed, and no
    /// raw `<`, `>` or `"` appears outside a tag.
    fn assert_well_formed(html: &str) {
        assert!(
            html.matches("<blockquote expandable>").count() <= 1,
            "{html}"
        );
        let mut stack: Vec<String> = Vec::new();
        let mut rest = html;
        while let Some(start) = rest.find('<') {
            assert!(
                !rest[..start].contains('>') && !rest[..start].contains('"'),
                "{html}"
            );
            let end = rest[start..].find('>').expect("unclosed tag") + start;
            let tag = &rest[start + 1..end];
            if let Some(name) = tag.strip_prefix('/') {
                assert_eq!(stack.pop().as_deref(), Some(name), "{html}");
            } else if tag == "blockquote expandable" {
                assert!(stack.is_empty(), "nested blockquote");
                stack.push("blockquote".to_owned());
            } else {
                assert!(["b", "i", "code"].contains(&tag), "unexpected tag {tag}");
                assert!(stack.iter().all(|t| t == "blockquote"), "nested tag {tag}");
                stack.push(tag.to_owned());
            }
            rest = &rest[end + 1..];
        }
        assert!(!rest.contains('>') && !rest.contains('"'), "{html}");
        assert!(stack.is_empty(), "{html}");
        assert_eq!(
            html.matches("<code>").count(),
            html.matches("</code>").count()
        );
    }

    fn check_consistent(card: &RenderedCard) {
        assert_well_formed(&card.html);
        assert_eq!(html_to_plain(&card.html), card.plain_text);
        assert!(card.plain_text.encode_utf16().count() <= PLAIN_TEXT_BUDGET_UTF16);
    }

    #[test]
    fn escapes_html_specials() {
        assert_eq!(escape_html(r#"a<b>&"c'"#), "a&lt;b&gt;&amp;&quot;c'");
        assert_eq!(escape_html("&amp;"), "&amp;amp;");
        assert_eq!(escape_html("plain ✓"), "plain ✓");
        let mut v = spec_view();
        v.argv = vec!["<script>&\"x\"".into()];
        v.cwd = "/tmp/<b>".into();
        let card = render_card(&v, DEADLINE - 10);
        assert!(
            card.html
                .contains("<code>gh '&lt;script&gt;&amp;&quot;x&quot;'</code>"),
            "{}",
            card.html
        );
        assert!(card.html.contains("<code>/tmp/&lt;b&gt;</code>"));
        assert!(card.plain_text.starts_with("🔐 gh '<script>&\"x\"'\n"));
        check_consistent(&card);
    }

    #[test]
    fn command_line_quotes_tokens() {
        let cases: [(&[&str], &str); 11] = [
            (&[], "gh"),
            (&["api", "/user"], "gh api /user"),
            (
                &["pr", "merge", "42", "--admin=true"],
                "gh pr merge 42 --admin=true",
            ),
            (
                &["issue", "create", "--title", "fix bug"],
                "gh issue create --title 'fix bug'",
            ),
            (&["it's"], r"gh 'it'\''s'"),
            (&[""], "gh ''"),
            (&["é"], "gh \u{2066}'é'\u{2069}"),
            (&["a;rm -rf /", "$HOME"], "gh 'a;rm -rf /' '$HOME'"),
            // A quote followed by a combining mark is still escaped.
            (&["a'\u{301}b"], "gh \u{2066}'a'\\''\u{301}b'\u{2069}"),
            // KELVIN SIGN is not the ASCII letter K.
            (&["\u{212A}"], "gh \u{2066}'\u{212A}'\u{2069}"),
            // Right-to-left words keep their order.
            (&["א", "ב"], "gh \u{2066}'א'\u{2069} \u{2066}'ב'\u{2069}"),
        ];
        for (argv, want) in cases {
            let argv: Vec<String> = argv.iter().map(|s| (*s).to_owned()).collect();
            assert_eq!(command_line("gh", &argv), want, "{argv:?}");
        }
    }

    #[test]
    fn renders_compact_card() {
        let card = render_card(&spec_view(), DEADLINE - 180);
        let expected = "\
🔐 <code>gh pr merge 42 --squash</code>
<b>cwd</b> <code>/home/me/src/shop</code>
⚠️ CHANGED <b>config</b> <code>/home/me/src/shop/.git/config</code> <code>c0ff0123456789ab</code>
<blockquote expandable><b>approval</b> <code>K7Q2M9XD</code>
<b>rule</b> <code>approve_prefixes: pr merge</code>
<b>tool</b> <code>gh</code> · <b>exec</b> <code>/usr/bin/gh</code>
<b>workspace</b> <code>/home/me/src/shop</code>
<b>socket</b> <code>host</code> · <b>peer</b> <code>uid=1000 pid=31337 exe=/usr/bin/node</code>
<b>secrets</b> <code>GH_TOKEN ← gh.token</code>
<b>config</b> <code>/home/me/src/shop/.env</code> <code>absent</code></blockquote>
⏱ expires 14:08:01 UTC (180 s)";
        assert_eq!(card.html, expected);
        assert!(!card.truncated);
        assert!(card
            .plain_text
            .starts_with("🔐 gh pr merge 42 --squash\ncwd /home/me/src/shop\n"));
        assert!(card
            .plain_text
            .ends_with("\n⏱ expires 14:08:01 UTC (180 s)"));
        check_consistent(&card);

        // Absent peer fields are omitted like format_approval does; the
        // countdown saturates at zero.
        let mut v = spec_view();
        v.peer = PeerView {
            pid: None,
            uid: 0,
            exe: None,
        };
        let card = render_card(&v, DEADLINE + 50);
        assert!(
            card.html.contains("<b>peer</b> <code>uid=0</code>\n"),
            "{}",
            card.html
        );
        assert!(card.html.ends_with("(0 s)"));
    }

    #[test]
    fn empty_argv_token_renders_quoted_empty() {
        let mut v = spec_view();
        v.argv = vec!["".into(), "x".into()];
        let card = render_card(&v, DEADLINE);
        assert!(
            card.html.starts_with("🔐 <code>gh '' x</code>\n"),
            "{}",
            card.html
        );
        assert!(card.plain_text.starts_with("🔐 gh '' x\n"));
        assert!(!card.html.contains("<code></code>"));
        check_consistent(&card);
    }

    #[test]
    fn dotted_secret_inside_code() {
        let mut v = spec_view();
        v.env_secrets = vec![
            EnvSecretRef {
                var: "API_KEY".into(),
                secret: "api.dev".into(),
            },
            EnvSecretRef {
                var: "B".into(),
                secret: "@user#tag".into(),
            },
        ];
        let card = render_card(&v, DEADLINE);
        assert!(
            card.html
                .contains("<b>secrets</b> <code>API_KEY ← api.dev</code>\n"),
            "{}",
            card.html
        );
        assert!(card
            .html
            .contains("<b>secrets</b> <code>B ← @user#tag</code>\n"));
        check_consistent(&card);
    }

    #[test]
    fn config_digests_absent_and_changed() {
        let mut v = spec_view();
        v.config_digests = vec![
            ConfigDigestView {
                path: "/a".into(),
                digest: None,
                changed_since_last_approval: true,
            },
            ConfigDigestView {
                path: "/b".into(),
                digest: Some("0123".into()),
                changed_since_last_approval: false,
            },
        ];
        let card = render_card(&v, DEADLINE);
        assert!(
            card.html.contains(
                "<b>cwd</b> <code>/home/me/src/shop</code>\n\
                 ⚠️ CHANGED <b>config</b> <code>/a</code> <code>absent</code>\n\
                 <blockquote expandable>"
            ),
            "{}",
            card.html
        );
        assert!(card
            .html
            .contains("<b>config</b> <code>/b</code> <code>0123</code></blockquote>\n"));
        check_consistent(&card);
    }

    #[test]
    fn daemon_truncated_view_sets_truncated_and_notice() {
        let mut v = spec_view();
        v.argv[2] = "aaaa…(+1234 bytes)".into();
        let card = render_card(&v, DEADLINE);
        assert!(card.truncated);
        let notice = format!("{TRUNCATED_NOTICE_PREFIX}K7Q2M9XD if trusted, otherwise Deny");
        assert_eq!(
            notice,
            "✂️ truncated — approve locally with pvault approve K7Q2M9XD if trusted, otherwise Deny"
        );
        assert!(
            card.plain_text.ends_with(&format!("\n{notice}")),
            "{}",
            card.plain_text
        );
        assert!(card
            .html
            .contains("approve locally with pvault approve <code>K7Q2M9XD</code> if trusted"));
        // Nothing else was shortened.
        assert!(card
            .plain_text
            .starts_with("🔐 gh pr merge \u{2066}'aaaa…(+1234 bytes)'\u{2069} --squash\n"));
        check_consistent(&card);
        assert!(!render_card(&spec_view(), DEADLINE)
            .plain_text
            .contains("truncated"));
    }

    #[test]
    fn utf16_budget_hard_cap_with_emoji_and_max_fields() {
        // 256 scalars, half of them astral (2 UTF-16 units each).
        let big = |seed: &str| -> String {
            let mut s = String::from(seed);
            while s.chars().count() < 256 {
                s.push(if s.chars().count() % 2 == 0 {
                    '😀'
                } else {
                    '中'
                });
            }
            s.chars().take(256).collect()
        };
        let mut v = spec_view();
        v.id = big("I");
        v.tool = big("<t>");
        v.exec = big("&e");
        v.argv = (0..200).map(|i| big(&format!("a{i}\""))).collect();
        v.env_secrets = (0..300)
            .map(|i| EnvSecretRef {
                var: big(&format!("V{i}")),
                secret: big("s."),
            })
            .collect();
        v.cwd = big("c");
        v.workspace = big("w");
        v.socket = big("s");
        v.peer = PeerView {
            pid: Some(i32::MAX),
            uid: u32::MAX,
            exe: Some(big("x")),
        };
        v.matched_rule = big("r");
        v.config_digests = (0..100)
            .map(|i| ConfigDigestView {
                path: big(&format!("/p{i}")),
                digest: Some(big("d")),
                changed_since_last_approval: i % 2 == 0,
            })
            .collect();
        let card = render_card(&v, 0);
        assert!(card.truncated);
        check_consistent(&card);
        let first = card.plain_text.lines().next().unwrap();
        assert!(first.ends_with(" more)"), "{first}");
        assert!(card.plain_text.contains(TRUNCATED_NOTICE_PREFIX));
        assert!(card.plain_text.contains("⏱ expires "));

        // Moderately oversized: only a few argv tokens need shortening, and
        // every later field survives intact.
        let mut v = spec_view();
        v.argv = (0..12).map(|i| big(&format!("a{i}"))).collect();
        let card = render_card(&v, DEADLINE);
        assert!(card.truncated);
        check_consistent(&card);
        assert!(card.plain_text.contains("cwd /home/me/src/shop\n"));
        assert!(card.plain_text.contains("secrets GH_TOKEN ← gh.token\n"));

        // Many short env_secrets alone overflow; they are counted, not lost silently.
        let mut v = spec_view();
        v.env_secrets = (0..1000)
            .map(|i| EnvSecretRef {
                var: format!("VAR_{i}"),
                secret: format!("sec.{i}"),
            })
            .collect();
        let card = render_card(&v, DEADLINE);
        assert!(card.truncated);
        check_consistent(&card);
        assert!(card.plain_text.contains(" more)"), "{}", card.plain_text);
    }

    #[test]
    fn truncated_card_keeps_changed_configs_visible() {
        // Many unchanged configs before a changed one: shortening drops
        // unchanged configs first so the changed warning stays above the quote.
        let mut v = spec_view();
        v.config_digests = (0..120)
            .map(|i| ConfigDigestView {
                path: format!("/home/me/src/shop/config-{i:03}.toml"),
                digest: Some("1111222233334444".into()),
                changed_since_last_approval: false,
            })
            .collect();
        v.config_digests.push(ConfigDigestView {
            path: "/home/me/src/shop/.git/config".into(),
            digest: Some("deadbeefcafebabe".into()),
            changed_since_last_approval: true,
        });
        let card = render_card(&v, DEADLINE);
        assert!(card.truncated);
        check_consistent(&card);
        let (above_quote, _) = card
            .html
            .split_once("<blockquote expandable>")
            .expect("expected collapsed details");
        assert!(
            above_quote.contains("⚠️ CHANGED <b>config</b> <code>/home/me/src/shop/.git/config</code> <code>deadbeefcafebabe</code>"),
            "{above_quote}"
        );

        // Even when changed configs alone overflow, the dropped changed count
        // stays visible as a `⚠️ CHANGED` summary above the quote.
        let mut v = spec_view();
        v.config_digests = (0..120)
            .map(|i| ConfigDigestView {
                path: format!("/home/me/src/shop/changed-{i:03}.toml"),
                digest: Some("aaaa1111bbbb2222".into()),
                changed_since_last_approval: true,
            })
            .collect();
        let card = render_card(&v, DEADLINE);
        assert!(card.truncated);
        check_consistent(&card);
        let (above_quote, _) = card
            .html
            .split_once("<blockquote expandable>")
            .expect("expected collapsed details");
        assert!(
            above_quote.contains("⚠️ CHANGED <b>config</b> <i>(+")
                && above_quote.contains(" more)</i>"),
            "{above_quote}"
        );
    }

    #[test]
    fn hard_cap_slices_trailing_line_on_char_boundary() {
        let mut lines = vec![
            Line(vec![Seg::Text("head".into())]),
            Line(vec![
                Seg::Label("argv[0]".into()),
                Seg::Text(" ".into()),
                Seg::Code("😀😀😀😀<&>".into()),
            ]),
            Line(vec![Seg::Text("dropped".into())]),
        ];
        // "head\nargv[0] " is 13 units; 6 more fit: two emoji + "…" is 5.
        hard_cap(&mut lines, 19);
        let plain = join_plain(&lines);
        assert_eq!(plain, "head\nargv[0] 😀😀…");
        assert!(plain.encode_utf16().count() <= 19);
        let html = join_html(&lines, 0..0);
        assert_eq!(html, "head\n<b>argv[0]</b> <code>😀😀…</code>");
    }

    #[test]
    fn hard_cap_inside_details_closes_blockquote() {
        let mut lines = vec![
            Line(vec![Seg::Code("gh api /user".into())]),
            Line(vec![Seg::Label("rule".into()), Seg::Text(" r".into())]),
            Line(vec![
                Seg::Label("exec".into()),
                Seg::Code(" /usr/bin/gh".into()),
            ]),
            Line(vec![Seg::Text("dropped".into())]),
        ];
        // "gh api /user\nrule r\n" is 20 units; 5 more slice the exec line.
        assert!(hard_cap(&mut lines, 25));
        assert_eq!(lines.len(), 3);
        let html = join_html(&lines, 1..lines.len());
        assert_eq!(
            html,
            "<code>gh api /user</code>\n<blockquote expandable><b>rule</b> r\n<b>exec</b><code>…</code></blockquote>"
        );
        assert_well_formed(&html);
        assert_eq!(html_to_plain(&html), join_plain(&lines));
    }

    #[test]
    fn keyboard_variants() {
        assert_eq!(keyboard("K7Q2M9XD", false, false), None);
        assert_eq!(keyboard("K7Q2M9XD", false, true), None);
        let kb = keyboard("K7Q2M9XD", true, true).unwrap();
        assert_eq!(kb.inline_keyboard.len(), 1);
        assert_eq!(kb.inline_keyboard[0].len(), 1);
        assert_eq!(kb.inline_keyboard[0][0].text, "❌ Deny");
        assert_eq!(
            kb.inline_keyboard[0][0].callback_data.as_deref(),
            Some("d:K7Q2M9XD")
        );
        let kb = keyboard("K7Q2M9XD", true, false).unwrap();
        let row = &kb.inline_keyboard[0];
        assert_eq!(row.len(), 2);
        assert_eq!(row[0].text, "✅ Approve");
        assert_eq!(row[0].callback_data.as_deref(), Some("a:K7Q2M9XD"));
        assert_eq!(row[1].text, "❌ Deny");
        assert_eq!(row[1].callback_data.as_deref(), Some("d:K7Q2M9XD"));
        assert!(row.iter().all(|b| b.extra.is_empty()));
    }

    #[test]
    fn parse_callback_data_strict() {
        assert_eq!(
            parse_callback_data("a:K7Q2M9XD"),
            Some((true, "K7Q2M9XD".to_owned()))
        );
        assert_eq!(
            parse_callback_data("d:K7Q2M9XD"),
            Some((false, "K7Q2M9XD".to_owned()))
        );
        for bad in [
            "",
            "a:",
            "d:",
            "x:K7Q2M9XD",
            "A:K7Q2M9XD",
            "a:k7q2m9xd",
            "a:K7Q2M9X",
            "a:K7Q2M9XDD",
            "a: K7Q2M9XD",
            "a:K7Q2M9XD\n",
            "aK7Q2M9XD",
            "a:K7Q2M9XU",
            "a:d:K7Q2M9",
        ] {
            assert_eq!(parse_callback_data(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn final_status_lines() {
        use ApprovalOutcome::*;
        assert_eq!(
            final_status_line(Approved, Some("approver:telegram")),
            "✅ Approved by telegram"
        );
        assert_eq!(
            final_status_line(Denied, Some("approver:mac")),
            "❌ Denied by mac"
        );
        assert_eq!(
            final_status_line(Approved, Some("admin")),
            "✅ Approved by admin (pvault)"
        );
        assert_eq!(
            final_status_line(Denied, Some("admin")),
            "❌ Denied by admin (pvault)"
        );
        assert_eq!(final_status_line(Timeout, None), "⏱ Timed out");
        assert_eq!(final_status_line(Cancelled, None), "🚫 Cancelled");
        assert_eq!(NO_LONGER_PENDING, "⚪ no longer pending");

        let closed = render_closed(&spec_view(), "❌ Denied by <x>", DEADLINE);
        let card = render_card(&spec_view(), DEADLINE);
        assert_eq!(closed, format!("{}\n❌ Denied by &lt;x&gt;", card.html));
    }
}
