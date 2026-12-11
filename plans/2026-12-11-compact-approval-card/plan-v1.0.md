# Compact Approval Card Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Show the full command first on the Telegram and macOS approval cards and collapse the other bound fields.

**Architecture:** Both clients render the command as `<tool> <argv…>` with POSIX quoting. Telegram wraps the detail lines in `<blockquote expandable>`. The bridge accepts the `expandable_blockquote` entity. macOS puts the detail rows in a collapsed `DisclosureGroup`. The daemon, the wire and the view digest do not change.

**Tech Stack:** Rust (`telegram` crate, `pvault-tg`), SwiftUI (`macos/`).

**Spec:** `plans/2026-12-11-compact-approval-card/spec.md`

## Global Constraints

- No change to `ApprovalView`, the view digest, the wire protocol, the daemon, or `pvault watch`.
- Every bound field stays on the card. Approve stays disabled or hidden on truncated cards.
- Safe token characters: `A-Z a-z 0-9 _ @ % + = : , . / -`. Any other token is wrapped in `'…'` with `'` written as `'\''`. An empty token is written `''`.
- `plain_text` is the card lines joined with `\n`, without blockquote markers, and at most `PLAIN_TEXT_BUDGET_UTF16` (4000) UTF-16 units.

## Review Focus

- A token with a space, quote, `$` or `;` must not look like several tokens or like shell syntax. Owner: Task 1 and Task 2 quoting tests.
- A daemon-truncated token (`…(+N bytes)`) and argv dropped by the budget (`(+N more)`) must stay visible next to the command. Owner: Task 1 truncation tests.
- A changed config must be visible without expanding. Owner: Task 1 `renders_compact_card` and Task 2 view code.
- A hard cap that cuts inside the details must still produce balanced HTML. Owner: Task 1 `hard_cap_inside_details_closes_blockquote`.
- Telegram must echo the same text for a card with a blockquote, or the card refuses taps. Unit tests cannot prove this. Owner: Task 3 live check.

---

### Task 1: Telegram compact card

**Files:**
- Modify: `telegram/src/render.rs` (line model, `Fields::lines`, `join_html`, module docs, tests)
- Modify: `telegram/src/bridge.rs:52-53` (`ALLOWED_ENTITY_TYPES`)
- Modify: `telegram/tests/bridge.rs:39-90` (`parse_tg_html`), `:607` (allowlist assertion), plus any test that asserts the old `argv[i]` lines

**Interfaces:**
- Produces: `fn command_line(tool: &str, argv: &[String]) -> String` and `fn shell_word(token: &str) -> String` in `render.rs`.
- Produces: `pub const ALLOWED_ENTITY_TYPES: [&str; 4] = ["bold", "code", "italic", "expandable_blockquote"]`.

- [ ] **Step 1: Write the failing tests in `render.rs`**

`command_line_quotes_tokens` (tool `gh`):

| argv | expected |
|---|---|
| `[]` | `gh` |
| `["api", "/user"]` | `gh api /user` |
| `["pr", "merge", "42", "--admin=true"]` | `gh pr merge 42 --admin=true` |
| `["issue", "create", "--title", "fix bug"]` | `gh issue create --title 'fix bug'` |
| `["it's"]` | `gh 'it'\''s'` |
| `[""]` | `gh ''` |
| `["é"]` | `gh 'é'` |
| `["a;rm -rf /", "$HOME"]` | `gh 'a;rm -rf /' '$HOME'` |

`renders_compact_card` replaces `renders_every_view_field`: `render_card(&spec_view(), DEADLINE - 180).html` must equal

```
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
⏱ expires 14:08:01 UTC (180 s)
```

The test also asserts `!card.truncated`, that `plain_text` starts with `"🔐 gh pr merge 42 --squash\ncwd /home/me/src/shop\n"`, and `check_consistent(&card)`. Keep the peer-omission and countdown-saturation part of the old test.

`hard_cap_inside_details_closes_blockquote`: build lines where the cap falls inside the quoted run. The joined HTML ends with `</blockquote>`, and `html_to_plain(html) == plain`.

Update the existing tests to the new layout:
- `empty_argv_token_renders_italic_empty` becomes: argv `[""]` gives `gh ''` in the command.
- The daemon-truncated test expects `'aaaa…(+1234 bytes)'` inside the command line.
- The budget test expects ` (+N more)` after the command when argv is reduced.

Update the test helpers `assert_well_formed` and `html_to_plain`:
- they accept `<blockquote expandable>` … `</blockquote>` as the only tag that may contain other tags;
- `b`, `i` and `code` still must not nest.

- [ ] **Step 2: Run and see the failures**

Run: `cargo test -p pvault-tg --lib render`
Expected: FAIL. `command_line` is not defined, and the layout assertions fail.

- [ ] **Step 3: Implement in `render.rs`**

- `shell_word` and `command_line` follow the quoting rule in Global Constraints.
- `Line` gets a `quoted: bool` flag.
- `join_html` writes `<blockquote expandable>` before the first line of a quoted run and `</blockquote>` after its last line, or at the end of the output if the run is still open.
- `join_plain` ignores the flag.
- `Fields::lines` builds the body in this order:
  - the command line: `Text("🔐 ")`, `Code(command_line(tool, argv))`, plus `Italic(" (+N more)")` when `argv_more > 0`;
  - `cwd`;
  - one line for each changed config;
  - the quoted lines: `approval`, `rule`, `tool · exec`, `workspace`, `socket · peer`, the secrets lines and `(+N more)`, the unchanged config lines and `config (+N more)`.

  The tail does not change.
- `shrink` keeps its order. Argv tokens are shortened before they are joined.
- Update the module doc comment: "every field … one tap away in the collapsed details".

- [ ] **Step 4: Update the bridge allowlist and its test parser**

- Set `ALLOWED_ENTITY_TYPES` to the 4-entry array from Interfaces.
- In `telegram/tests/bridge.rs`:
  - `parse_tg_html` takes the tag name from the first word of the opening tag;
  - it maps `blockquote` with the `expandable` attribute to `expandable_blockquote`;
  - the assertion at line 607 expects the 4-entry array;
  - the `spoiler` and `text_link` rejection cases stay.

- [ ] **Step 5: Run the crate checks**

Run: `cargo test -p pvault-tg && cargo clippy -p pvault-tg --all-targets -- -D warnings && cargo fmt --all -- --check`
Expected: all pass.

- [ ] **Step 6: Commit**

```bash
git add telegram/src/render.rs telegram/src/bridge.rs telegram/tests/bridge.rs
git commit -m "feat(telegram): show the full command first and collapse card details"
```

### Task 2: macOS compact card

**Files:**
- Modify: `macos/Sources/PvaultMenuBar/Models.swift` (extension on `ApprovalView`)
- Modify: `macos/Sources/PvaultMenuBar/Views/ApprovalCard.swift:32-88`
- Create: `macos/Tests/PvaultMenuBarTests/CommandLineTests.swift`

**Interfaces:**
- Produces: `extension ApprovalView { var commandLine: String }` and `static func shellWord(_ token: String) -> String`, with the same rule as Task 1.

- [ ] **Step 1: Write the failing test `CommandLineTests.testCommandLineQuotesTokens`**

Use the same table as Task 1 Step 1. Build each `ApprovalView` from a small local helper in the test file with tool `gh`.

- [ ] **Step 2: Run it**

Run: `swift test --package-path macos --filter CommandLineTests`
Expected: FAIL, because `commandLine` is not defined.

- [ ] **Step 3: Implement `shellWord` and `commandLine` in `Models.swift`**

- [ ] **Step 4: Change `ApprovalCard` body layout**

- Below the header and divider:
  - `Text(verbatim: view.commandLine)` in `.callout.monospaced()`, selectable and wrapping;
  - `fieldRow(label: "cwd", …)`;
  - `configDigestRow` for each config where `changedSinceLastApproval` is true.
- Then `DisclosureGroup("Details")`, collapsed by default (`@State private var showDetails = false`), with these rows: `exec`, `rule`, `workspace`, `socket`, `peer`, the `env` rows, and `configDigestRow` for the unchanged configs.
- Remove the per-token argv rows.
- The truncation note, the Touch ID error, the buttons and "Edit Rule…" do not change.

- [ ] **Step 5: Run the Swift checks**

Run: `swift test --package-path macos && swift build --package-path macos -c release`
Expected: all tests pass. The build has no new warnings in the changed files.

- [ ] **Step 6: Commit**

```bash
git add macos/Sources/PvaultMenuBar/Models.swift macos/Sources/PvaultMenuBar/Views/ApprovalCard.swift macos/Tests/PvaultMenuBarTests/CommandLineTests.swift
git commit -m "feat(macos): show the full command first and collapse approval details"
```

### Task 3: Spec text, full gate, live check

**Files:**
- Modify: `plans/2026-12-10-remote-approvals/spec.md`:
  - line 775: the entity allowlist;
  - lines 797-815: the card layout block, replaced by the Task 1 layout;
  - line 996: the macOS popover wording;
  - line 1139: the acceptance text.

- [ ] **Step 1: Update the spec lines.** The invariant now reads "every bound field is on the card; details are collapsed".
- [ ] **Step 2: Full gate.** Run the repository checks (fmt, both clippy runs, all workspace tests, `CC=/bin/false` build, `swift test`) and expect all to pass.
- [ ] **Step 3: Live check.** Do this before merge and only with the operator's approval.
  - On the server: switch `/wrk/dev/agent-vault` to this branch, run `~/.cargo/bin/cargo install --path telegram --locked --force` (the service runs `~/.cargo/bin/pvault-tg`), then restart `pvault-tg.service`.
  - On the Mac: rebuild the app.
  - Trigger `gh api /user`.
  - Expected in Telegram:
    - a compact card with the details collapsed;
    - no "Telegram reported a different" warning in `journalctl --user -u pvault-tg`;
    - Deny works.
  - Expected on the Mac: the same layout.
- [ ] **Step 4: Commit the docs, open the PR, merge after green checks, and switch the server checkout back to `main`.**
