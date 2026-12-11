# Compact approval card (Telegram and macOS)

Status: draft for approval.

## Intent

The operator decides from the command the agent runs. Today the Telegram card
and the macOS popover card list every `ApprovalView` field with equal weight:
one line per argv token, `socket`/`peer`, every `absent` config path, and so
on. The command is hard to find. The operator wants to see the full command at
once and decide.

## Goals

- The first thing on the card is the full command on one line, for example
  `gh api /user`.
- `cwd` and any `⚠️ CHANGED` config stay visible without a tap or click.
- All other bound fields stay on the card, collapsed: one tap (Telegram) or
  click (macOS) shows them.

## Non-goals and anti-goals

- No change to `ApprovalView`, the view digest, the wire protocol, the daemon,
  or `pvault watch` output.
- No change to Approve gating: truncated cards still offer Deny only.
- Do not drop any bound field from the card. Hiding a field completely was
  considered and rejected (see Approaches).

## Approaches

1. **Command first, details collapsed (chosen).** The operator sees the
   command; the other fields are one tap away. The "never signs details they
   cannot see" invariant becomes "never signs details they cannot open on the
   same card".
2. Command only, other fields removed. Simplest card, but the signature would
   cover fields the operator can never see. Rejected by the operator.

## Design

### Command line (both clients)

`<tool> <argv…>` joined with single spaces. A token is printed as is when it
contains only `A-Z a-z 0-9 _ @ % + = : , . / -`; otherwise it is wrapped in
POSIX single quotes (`'` becomes `'\''`). An empty token prints as `''`. A
quoted word with any non-ASCII character is wrapped in U+2066 … U+2069
(left-to-right isolate) so right-to-left text cannot reorder tokens; the
daemon escapes these characters inside fields (`vault/src/tty.rs`). The check
runs on Unicode scalars, not grapheme clusters. This keeps token boundaries
unambiguous, which the per-token lines did before.
Fields are already `escape_display`-escaped by the daemon.

### Telegram card (`telegram/src/render.rs`)

```
🔐 <code>gh api /user</code>
cwd <code>/wrk/dev/SandQuattro</code>
⚠️ CHANGED config <code>path</code> <code>digest16</code>      (only changed entries)
<blockquote expandable>approval <code>ID</code>
rule <code>approve_prefix: api</code>
tool <code>gh</code> · exec <code>/home/sand/.local/bin/gh</code>
workspace <code>…</code>
socket <code>host</code> · peer <code>uid=… pid=…</code>
secrets <code>GH_TOKEN ← github-token</code>
config <code>path</code> <code>digest16|absent</code>             (unchanged entries)</blockquote>
⏱ expires 05:43:56 UTC (76 s)
✂️ truncated — …                                               (only when truncated)
```

- `plain_text` is the same lines joined with `\n`, without blockquote markers.
- The bridge accepts the `expandable_blockquote` entity type in addition to
  `bold`, `code`, `italic` (`ALLOWED_ENTITY_TYPES`). Source for the entity and
  the `<blockquote expandable>` tag:
  https://core.telegram.org/bots/api#formatting-options
- Truncation keeps its order and caps; shortened argv tokens are shortened
  before they are joined; `(+N more)` follows the command in italics.
- `render_closed` keeps the same layout plus the status line.

### macOS card (`macos/Sources/PvaultMenuBar/Views/ApprovalCard.swift`)

- Header row unchanged (tool, ID, countdown).
- Below it: the command line (monospaced, selectable, wraps), the `cwd` row,
  and rows for changed configs.
- `DisclosureGroup("Details")`, collapsed by default: exec, rule, workspace,
  socket, peer, env secrets, unchanged configs.
- Truncation note, Touch ID error, buttons and "Edit Rule…" unchanged.

### Docs

Update the card layout, entity allowlist and acceptance text in
`plans/2026-12-10-remote-approvals/spec.md` (lines near 775, 797, 996, 1139).

## Verification

- Rust unit tests: command-line quoting (plain, space, quote, empty, unicode),
  card HTML and plain text for the spec view, changed config promoted,
  truncated card, entity allowlist.
- Swift unit tests: command-line quoting.
- Live: rebuild `pvault-tg` and the Mac app; a real `gh api /user` request
  shows the compact card in Telegram (details collapsed, Approve and Deny
  work, no "card was modified" warning) and on the Mac.

## Left to the builder

Internal structure of the line model for the blockquote region and the exact
SwiftUI styling.
