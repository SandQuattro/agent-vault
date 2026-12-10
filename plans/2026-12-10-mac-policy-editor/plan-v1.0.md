# macOS Policy Editor Implementation Plan v1.0

**Date:** 2026-12-10
**Status:** in-progress
**Spec:** ./spec.md
**Goal:** Let an operator edit the v1 rule keys of existing tools in the signed global `policy.toml` from `PvaultMenuBar.app`, through a scoped, MAC-protected policy-edit session on `admin.sock` that keeps the master password, `ROOT` and `K_auth` on the Mac and signs exactly the bytes the Mac built from a daemon-authenticated base.
**Architecture:** P1 adds a policy-edit session to `pvaultd`'s existing `admin.sock` (`Role::Admin`, new `policy_edit_*` messages, `PNAVPEDT-*` BLAKE3 MACs under a per-session `K_sess`, strict `seq`), a frame relay `pvault policy-stdio`, a Mac-side helper `pvault policy-client` (Argon2id → `K_auth` → `K_sess`, line-wise `apply_tool_edits`, version rewrite, digest check) and an offline evaluator `pvault policy-check`; the daemon, not the client, writes `policy.toml` / `.sig` under one `state` lock with a base-freshness check. P2 adds the SwiftUI Rules window (`PolicyEditorModel`, `PasswordCache`, Touch ID gating, KDF pin, review sheet) that drives `Contents/MacOS/pvault policy-client` over NDJSON. P3 adds "Edit Rule…" on approval cards with a promote helper and an advisory `policy-check` verdict.
**Tech Stack:** Rust 1.88 pure-Rust workspace (`pentimento-agent-vault`: `blake3` keyed hashing, `base64`, `zeroize`, `serde`/`serde_json`, `toml`, `clap` 4, `rustix`; no new dependencies, no C, no network); Swift 5.9 SwiftPM executable for macOS 13+ (AppKit `NSWindow` / `NSSecureTextField` / `NSApp.mainMenu`, SwiftUI `NavigationSplitView`, `LocalAuthentication`, Combine), assembled by the existing `macos/scripts/build-app.sh`.

> For agentic workers: implement task-by-task. Checkbox syntax for tracking.

---

## Conventions for every task

- **Commits:** the orchestrator commits after each task or gate. Implementers never run `git commit`, `git push` or branch commands.
- **Commands** run from the repo root `/wrk/dev/agent-vault` and are spelled out in full.
- **Shorthand variables** used only inside steps: `VT="cargo test -p pentimento-agent-vault --features insecure-test-kdf"`. Every step that uses `$VT` expands to exactly that command.
- **Unit-test filters** use the module path (`<module>::tests::<name>`, `--lib`). **Integration filters** use `--test policy_edit <name-prefix>`.
- **Red signal:** "expect FAIL (compile)" means `error[E0425]`/`E0412`/`E0432`/`E0599`/`E0063` from the new test (unresolved item, missing field). "Expect FAIL (assert)" means a test-assertion panic. Swift: "expect FAIL (compile)" means `error: cannot find '…' in scope` from `swift test`.
- **No placeholders:** each task leaves the tree compiling, `cargo clippy … -D warnings` clean and every earlier test green. A task adds a CLI variant, module, field or enum arm only when that task implements it. The single, explicit exception is the fail-closed `_ =>` op arm in T1.6, which T1.7 replaces.
- **Exhaustive-match fallout:** a task that adds an enum variant or struct field updates every construction and match site the compiler reports in the files listed under **Files**. If the compiler reports a site in a file outside the File map, stop and escalate (the spec forbids touching it).
- **`file:line` references** come from the spec and may drift by a few lines. Locate code by symbol name.
- **Hosts:** P1 runs entirely on Linux. P2/P3 Swift code is written on any host, but `swift build` / `swift test` / `build-app.sh` run only on macOS 13+ with Xcode 15 / Swift 5.9+. Each P2/P3 task lists its **Linux checks** and its **macOS checks** separately; the orchestrator runs the macOS checks on a Mac before the phase gate.
- **Swift isolation:** no `@MainActor`-isolated expressions in default arguments (see commit `d3370cf`). Use a `convenience init()` that passes every dependency, as `AppModel` does.

---

## File Map

Matches spec `## File-level changes` one to one. No other file is created or modified.

### Modify

| Path | Phase | Tasks |
|---|---|---|
| `vault/src/ipc/proto.rs` | P1 | T1.4 |
| `vault/src/lib.rs` | P1 | T1.1 (`policy::toml_lines`), T1.2 (`policy_edit::model`), T1.3 (`policy::edit`), T1.4 (`ErrorCode`, `policy_edit::wire`), T1.8 (`commands::policy_edit`, `PolicyStdio`/`PolicyCheck` dispatch), T1.9 (`policy_edit::{ndjson, client}`), T1.10 (`PolicyClient` dispatch) |
| `vault/src/cli.rs` | P1 | T1.8 (`PolicyStdio`, `PolicyCheck`), T1.10 (`PolicyClient(PolicyClientArgs)`) |
| `vault/src/audit.rs` | P1 | T1.4 |
| `vault/src/policy/schema.rs` | P1 | T1.1 (`validate_tool_lexical`) |
| `vault/src/commands/tool.rs` | P1 | T1.1 |
| `vault/src/commands/approver.rs` | P1 | T1.8 (`relay_stdio`, `die` → `pub(crate)`) |
| `vault/src/approver/engine.rs` | P1 | T1.8 (`ssh_args(…, subcommand)`, `ssh_program` → `pub(crate)`) |
| `vault/src/daemon/admin.rs` | P1 | T1.5 (visibility, CLI concurrency guard, `source_socket`), T1.6 (`AdminConn` fields, dispatch guard and placement) |
| `vault/src/daemon/mod.rs` | P1 | T1.5 (`verify_global_policy_pv_with_bytes`), T1.6 (`pub mod policy_edit;`) |
| `vault/Cargo.toml` | P1 | T1.5 (`[[test]] name = "policy_edit"`) |
| `macos/Sources/PvaultMenuBar/App.swift` | P2, P3 | T2.5 (main menu, `AppModel.policyEditor`, `openPolicyEditor`, wipe wiring, terminate), T3.2 (`openPolicyEditor(promote:)`, `onEditRule` plumbing) |
| `macos/Sources/PvaultMenuBar/TouchID.swift` | P2 | T2.3 |
| `macos/Sources/PvaultMenuBar/Settings.swift` | P2 | T2.3 |
| `macos/Sources/PvaultMenuBar/Views/SettingsView.swift` | P2 | T2.5 |
| `macos/Sources/PvaultMenuBar/Views/PopoverView.swift` | P2, P3 | T2.5 ("Rules…"), T3.2 (`onEditRule`) |
| `macos/Sources/PvaultMenuBar/Views/ApprovalCard.swift` | P3 | T3.2 |
| `README.md` | P2 | T2.6 |

### Create

| Path | Phase | Tasks |
|---|---|---|
| `vault/src/policy/toml_lines.rs` | P1 | T1.1 |
| `vault/src/policy_edit/model.rs` | P1 | T1.2 |
| `vault/src/policy/edit.rs` | P1 | T1.3 |
| `vault/src/policy_edit/wire.rs` | P1 | T1.4 |
| `vault/tests/policy_edit.rs` | P1 | T1.5 (harness + CLI guard), T1.6, T1.7, T1.8, T1.9 (fixture identity), T1.10 |
| `vault/src/daemon/policy_edit.rs` | P1 | T1.6 (auth, framing, `ping`, `read`), T1.7 (`preview`, `commit`, write-and-restore) |
| `vault/src/commands/policy_edit.rs` | P1 | T1.8 (`run_stdio`, `run_check`), T1.10 (`run_client`) |
| `vault/src/policy_edit/ndjson.rs` | P1 | T1.9 |
| `vault/src/policy_edit/client.rs` | P1 | T1.9 (transport, auth, ops), T1.10 (coordinator) |
| `vault/tests/fixtures/policy-client.ndjson` | P1 | T1.9 |
| `macos/Tests/PvaultMenuBarTests/Fixtures/policy-client.ndjson` | P1 | T1.9 (byte copy; enforced by a P1 test) |
| `macos/Sources/PvaultMenuBar/PolicyModels.swift` | P2, P3 | T2.1, T3.1 (`PromoteRequest`, `PromoteTarget`) |
| `macos/Tests/PvaultMenuBarTests/PolicyEventDecodingTests.swift` | P2 | T2.1, T2.3 |
| `macos/Sources/PvaultMenuBar/DisplayEscaping.swift` | P2 | T2.2 |
| `macos/Sources/PvaultMenuBar/PasswordCache.swift` | P2 | T2.2 |
| `macos/Tests/PvaultMenuBarTests/DisplayEscapingTests.swift` | P2 | T2.2 |
| `macos/Tests/PvaultMenuBarTests/PasswordCacheTests.swift` | P2 | T2.2 |
| `macos/Sources/PvaultMenuBar/PolicyClient.swift` | P2 | T2.3 |
| `macos/Sources/PvaultMenuBar/PolicyEditor.swift` | P2, P3 | T2.4 (model), T2.5 (window controller), T3.1 (`PromotePlanner`), T3.2 (promote state) |
| `macos/Tests/PvaultMenuBarTests/DraftMergeTests.swift` | P2 | T2.4 |
| `macos/Sources/PvaultMenuBar/Views/PolicyEditorView.swift` | P2 | T2.5 |
| `macos/Sources/PvaultMenuBar/Views/ToolRulesForm.swift` | P2 | T2.5 |
| `macos/Sources/PvaultMenuBar/Views/PolicyReviewSheet.swift` | P2, P3 | T2.5, T3.2 (approval-id notice) |
| `macos/Sources/PvaultMenuBar/Views/PasswordPrompt.swift` | P2 | T2.5 |
| `macos/Tests/PvaultMenuBarTests/PromoteTests.swift` | P3 | T3.1 |
| `macos/Sources/PvaultMenuBar/Views/PromoteSheet.swift` | P3 | T3.2 |

(The six `macos/Tests/PvaultMenuBarTests/*` entries above are the spec's `macos/Tests/PvaultMenuBarTests/*` row: the five test classes named in spec §Tests plus the fixture copy.)

### Out of Scope (must NOT be edited)

- **Invariant I2 / E7:** `vault/src/daemon/approver.rs`, `vault/src/approver/{wire,key,ndjson}.rs`, `vault/tests/fixtures/approver-client.ndjson`, `macos/Tests/PvaultMenuBarTests/Fixtures/approver-client.ndjson`. Its catch-all `_ =>` arm already rejects the new `ClientMsg` variants on `approver.sock` as `protocol_violation`.
- **Reused unchanged:** `vault/src/shim.rs` (`verify_admin_peer`, `PeerTrust`, `STALE_BINARY_MESSAGE`), `vault/src/ipc/frame.rs` (`MAX_FRAME_LEN`, `write_control`, `read_frame_blocking`, `PVAULT_TEST_FRAME_TIMEOUT_MS`), `vault/src/policy/sign.rs` (`read_policy_pair`, `pair_digest`, `rewrite_top_level_version`, `sign_policy`, `semantic_diff_global`, `esc`), `vault/src/policy/eval.rs` (`effective_rules`, `check_args`, `leading_path`), `vault/src/policy/presets.rs`, `vault/src/vault/**` (`derive_root`, `derive_keys`, `KdfId`, `macs_equal`, `validate_secret_name`, `VaultBody`), `vault/src/fs_io.rs` (`write_atomic`), `vault/src/tty.rs`.
- `vault/src/commands/policy.rs`: `sign_flow` is unchanged; it surfaces the daemon's new `policy_conflict` as an ordinary error.
- All other `vault/tests/*.rs` files (`approver.rs`, `daemon_admin.rs`, … are copied from, never edited).
- `core/**`, `telegram/**`, root `Cargo.toml`, `Cargo.lock` (no new dependencies).
- `macos/Package.swift` (the test target already copies the whole `Fixtures` directory), `macos/Resources/Info.plist`, `macos/scripts/build-app.sh`, `macos/scripts/create-dev-cert.sh` (the helper is the already-bundled `Contents/MacOS/pvault`).
- `macos/Sources/PvaultMenuBar/{Engine,KeychainStore,Models,Notifications}.swift`, `Views/OnboardingView.swift`, `macos/Tests/PvaultMenuBarTests/EventDecodingTests.swift` (`SeedBuffer`, `KeychainStore.zeroBytes`, `Validation`, `ApprovalView.isDaemonTruncated` / `hasTruncationSuffix` and `EngineController.pending` are used as they are).
- Generated and never committed: `target/`, `macos/.build/`, `macos/build/`.

---

## Baseline

### T0.G — Baseline sanity check [gate]

**Files:** none (read-only).

- [ ] `git rev-parse --short HEAD` → `6471e2e` and `git status --porcelain` shows only `?? plans/2026-12-10-mac-policy-editor/`.
- [ ] `cargo fmt --all -- --check` → exit 0.
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` → exit 0.
- [ ] `CC=/bin/false cargo build -p pentimento-agent-vault` → exit 0 (zero-C proof).
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib` → `test result: ok. N_lib passed; 0 failed`. **Record `N_lib`**: T1.1 compares against it.
- [ ] Also record (not blocking unless red): `cargo test -p pentimento-agent-vault --features insecure-test-kdf` → every target `test result: ok`; `cargo tree -p pentimento-agent-vault -e normal | grep -E ' (ureq|rustls|ring|aws-lc[a-z-]*) v' ; test $? -eq 1` → exit 0.
- [ ] **Stop if anything is red:** fix the baseline first, or escalate.

---

## Phase P1 — Policy-edit session, relay and helper (`vault/`)

### T1.1 — Move line-wise TOML helpers to `policy::toml_lines`; split `validate_tool_lexical` [heavy]

**Files:**
- Create: `vault/src/policy/toml_lines.rs`
- Modify: `vault/src/commands/tool.rs`, `vault/src/policy/schema.rs`, `vault/src/lib.rs` (`pub mod toml_lines;` inside `pub mod policy { … }`)
- Test: `vault/src/policy/toml_lines.rs` (`mod tests`), `vault/src/policy/schema.rs` (`mod tests`)

**Interfaces / Contracts:**
- Moved **without behaviour change** from `commands/tool.rs` into `policy/toml_lines.rs`, all `pub(crate)`: `enum MultiLine`, `struct Line<'a> { text, top, header }`, `const TRIPLE_DQ`, `const TRIPLE_SQ`, `fn skip_basic`, `fn skip_literal`, `fn advance`, `fn skip_ws`, `fn parse_dotted_key(s: &str) -> Option<(Vec<String>, usize)>`, `fn parse_header`, `fn scan_lines(text: &str) -> PvResult<Vec<Line<'_>>>`, `fn is_blank_or_comment(&Line) -> bool`, `fn parse_table(text: &str) -> PvResult<toml::Table>`, `fn parse_policy(text: &str) -> PvResult<GlobalPolicy>` (path-free `toml::from_str`, never `parse_global_policy`), `fn toml_str`, `fn toml_key`, `fn toml_list`, `fn toml_nested`, `fn replace_string_value(line, key, value) -> Option<PvResult<String>>`.
- `toml_lines.rs` has its own private `fn invalid(msg: impl Into<String>) -> PvError` (`ErrorCode::PolicyInvalid`), identical to `commands::tool::invalid`, which stays for `tool.rs`'s remaining callers.
- `commands/tool.rs` keeps `render_tool_tables`, `remove_tool_tables`, `replace_tool_hashes`, `split_prefix`, `is_tool_table`, `tool_value`, `verified_base`, `load_base`, `sign_and_report`, `authed_client` and adds `pub(crate) use crate::policy::toml_lines::{is_blank_or_comment, parse_policy, parse_table, scan_lines, toml_str};` (the exact names `commands/approver.rs` imports from `crate::commands::tool`, so its `use` block stays byte-identical), plus a private `use` of the other moved items it still calls.
- `policy::toml_lines` never imports from `crate::commands`.
- `schema.rs`: `pub(crate) fn validate_tool_lexical(name: &str, rule: &ToolRule) -> PvResult<()>` = every check `validate_tool` makes **except** the `std::fs::canonicalize(&rule.exec)` canonical-basename check. `validate_tool` becomes `validate_tool_lexical(name, rule)?` followed by that canonical check. Error texts and codes are unchanged. Error *precedence* changes only for a rule that fails both a lexical check and the canonical check.

**Steps:**
- [ ] Create `vault/src/policy/toml_lines.rs` containing only a `#[cfg(test)] mod tests` that pins current behaviour through `super::…`:
  - `scan_lines_tracks_headers_and_multiline_state`: a fixture with `[tools.gh]`, a multi-line array and a `"""…[fake]…"""` string. Only real headers have `header: Some(..)`, and lines inside the array or string have `top == false`.
  - `parse_dotted_key_handles_quoted_segments`: `"my.tool".x = 1` → `(["my.tool", "x"], end)`.
  - `toml_key_quotes_non_bare_names`: `toml_key("gh") == "gh"`, `toml_key("my.tool") == "\"my.tool\""`.
  - `toml_list_and_nested_render`: `toml_nested(&[vec!["pr".into(), "merge".into()]]) == "[[\"pr\", \"merge\"]]"`.
  - `replace_string_value_keeps_comment`: `exec = "/a" # c` with value `/b` → `exec = "/b" # c`.
- [ ] Add `pub mod toml_lines;` to `lib.rs`. `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib policy::toml_lines::tests` → expect FAIL (compile).
- [ ] Move the helpers and add the re-exports.
- [ ] Same command → PASS (5 tests).
- [ ] In `schema.rs` `mod tests`, add `validate_tool_lexical_skips_canonical_exec_check`: in a tempdir, symlink `<dir>/mytool → /bin/sh` and build a `ToolRule` with `exec = <dir>/mytool` and an explicit `allow_prefixes`. `validate_tool_lexical` → `Ok`; `parse_global_policy` of a policy with that tool → `Err` whose message names `exec canonical basename`. `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib policy::schema::tests::validate_tool_lexical` → expect FAIL (compile).
- [ ] Split `validate_tool`. Same command → PASS.
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib` → `N_lib + 6 passed; 0 failed`. `commands::tool::tests` and `commands::approver::tests` are unchanged and green.
- [ ] `git diff main -- vault/src/commands/approver.rs` → empty. `cargo clippy -p pentimento-agent-vault --all-targets --features insecure-test-kdf -- -D warnings` → exit 0.

### T1.2 — Shared JSON model (`vault/src/policy_edit/model.rs`) [heavy]

**Files:**
- Create: `vault/src/policy_edit/model.rs`
- Modify: `vault/src/lib.rs` (`pub mod policy_edit { pub mod model; }`; T1.4/T1.9 add the other submodules)
- Test: `vault/src/policy_edit/model.rs` (`mod tests`)

**Interfaces / Contracts:**
- All types derive `Debug, Clone, PartialEq, Eq, Serialize, Deserialize` with `#[serde(deny_unknown_fields)]`. Field order below **is** the serialization order (golden fixture in T1.9).
- `pub struct ToolView { pub name: String, pub fixed: FixedJson, pub rules: ToolRules, pub preset_rules: Option<PresetRulesJson>, pub effective: EffectiveJson }`. `preset_rules` serializes as `null` without a preset.
- `pub struct FixedJson { pub mode: ExecMode, pub exec: PathBuf, pub sha256: String, #[serde(default)] pub interpreter: Option<PathBuf>, #[serde(default)] pub interpreter_sha256: Option<String>, #[serde(default)] pub preset: Option<PresetName> }`. Options serialize as `null`.
- `pub struct ToolRules { pub approve_all: bool, pub allow_git_workspace: bool, pub workspaces: Vec<String>, pub home: HomeMode, pub stdin: bool, pub pass_env: Vec<String>, pub env: BTreeMap<String, String>, pub args: ArgRulesJson }`. `env` values use the TOML spelling `secret:<name>` / `literal:<value>`; a bare literal in the file appears as `literal:<value>`.
- `pub struct ArgRulesJson { pub allow_prefixes: Vec<Vec<String>>, pub approve_prefixes: Vec<Vec<String>>, pub deny_prefixes: Vec<Vec<String>>, pub deny_options: Vec<String>, pub deny_tokens: Vec<String>, pub approve_tokens: Vec<String>, pub approve_tokens_ci: Vec<String>, #[serde(default)] pub sole_options: Option<Vec<String>>, pub leading_options: Vec<String>, pub path_exempt_prefixes: Vec<Vec<String>>, #[serde(default)] pub max_extra_positionals: Option<u32>, pub deny_shell_meta: bool }`. `sole_options: None` ("unset, defaults `--help`/`--version`") ≠ `Some(vec![])`.
- `pub struct PresetRulesJson { allow_prefixes, leading_options, max_extra_positionals: Option<u32>, deny_prefixes, deny_options, deny_tokens, approve_prefixes, approve_tokens_ci, path_exempt_prefixes, static_env: BTreeMap<String, String>, required_static_env: Vec<String>, immutable_env: BTreeMap<String, String>, env_allowlist: Vec<String>, force_stdin_false: bool, getopt_long: bool }` (all `pub`, list types as in `ArgRulesJson`).
- `pub struct EffectiveJson { allow_prefixes, sole_options: Vec<String>, leading_options, deny_prefixes, deny_options, deny_tokens, approve_prefixes, approve_tokens, approve_tokens_ci, path_exempt_prefixes, max_extra_positionals: Option<u32>, deny_shell_meta: bool, approve_all: bool, stdin_allowed: bool }`.
- Functions:
  - `pub fn tool_rules_from(rule: &ToolRule) -> ToolRules`
  - `pub fn env_spelling(v: &EnvValue) -> String` (`Secret(n)` → `secret:n`, `Literal(v)` → `literal:v`)
  - `pub fn apply_rules(rule: &ToolRule, rules: &ToolRules) -> PvResult<ToolRule>`: copies `rule` and replaces the editable fields. Env strings parse through `EnvValue::try_from(String)` (errors → `policy_invalid`). `mode`, `exec`, `sha256`, `interpreter*` and `preset` are untouched.
  - `pub fn to_tool_rule(fixed: &FixedJson, rules: &ToolRules) -> PvResult<ToolRule>` (used by `policy-check`)
  - `pub fn preset_rules_json(p: &Preset) -> PresetRulesJson`
  - `pub fn effective_json(name: &str, rule: &ToolRule) -> PvResult<EffectiveJson>`: an explicit projection of `effective_rules(name, rule, ModeKind::HostH, &[])`. `allow_prefixes = allow_sets[0]`, `sole_options = effective_sole_options(rule)` (via `EffectiveRules::sole_options`), `stdin_allowed = rule.stdin && !preset.force_stdin_false`, other fields copied. A `Denial` (impossible without manifests) → `policy_invalid`.
  - `pub fn tool_view(name: &str, rule: &ToolRule) -> PvResult<ToolView>`
  - `pub fn tool_views(policy: &GlobalPolicy) -> PvResult<Vec<ToolView>>` (sorted by name, `BTreeMap` order)

**Steps:**
- [ ] Write tests: `tool_rules_round_trip_through_apply_rules` (ToolRule → ToolRules → `apply_rules` equals the original), `env_spelling_secret_literal_and_bare` (a bare `"x"` in TOML → `literal:x`), `effective_json_projects_host_h` (gh preset: `allow_prefixes == allow_sets[0]`, default `sole_options == ["--help","--version"]`; psql preset with `stdin = true` → `stdin_allowed == false`), `preset_rules_json_includes_required_static_env_and_getopt_long` (psql → `getopt_long == true`), `tool_view_json_shape` (keys `name, fixed, rules, preset_rules, effective`; `"sole_options":null`; `"preset_rules":null` for a preset-less tool), `tool_rules_rejects_unknown_fields`, `missing_optional_args_default_to_null` (an `args` object without `sole_options` / `max_extra_positionals` parses as `None`), `to_tool_rule_round_trip`.
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib policy_edit::model::tests` → expect FAIL (compile).
- [ ] Implement `model.rs` and register the module.
- [ ] Same command → PASS (8 tests). `cargo clippy -p pentimento-agent-vault --all-targets --features insecure-test-kdf -- -D warnings` → exit 0.

### T1.3 — Line-wise editor `apply_tool_edits` (`vault/src/policy/edit.rs`) [heavy]

**Files:**
- Create: `vault/src/policy/edit.rs`
- Modify: `vault/src/lib.rs` (`pub mod edit;` inside `pub mod policy`)
- Test: `vault/src/policy/edit.rs` (`mod tests`)

**Interfaces / Contracts:**
- `#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] #[serde(deny_unknown_fields)] pub struct ToolEdit { pub tool: String, pub rules: ToolRules }`
- `pub const MAX_TOOL_EDITS: usize = 64;` `pub const MAX_RENDERED_LINE: usize = 120;`
- `pub fn apply_tool_edits(base: &str, edits: &[ToolEdit]) -> PvResult<String>`. It uses only `policy::toml_lines` and `policy_edit::model`, never `commands::`.
- **Preconditions** (first failure wins):
  - more than 64 edits → `invalid_request` `at most 64 tool edits`.
  - duplicate `tool` → `invalid_request` `duplicate edit for tool '<n>'`.
  - tool missing from `parse_policy(base)` → `tool_not_configured` `tool '<n>' is not configured`.
  - shape violation → `policy_invalid` `tool '<n>' is not defined as [tools.<name>] tables; edit policy.toml by hand` (same text as `remove_tool_tables`, with `tty::escape_display(n)`). A shape violation is any of: not exactly one `[tools.<n>]` header; more than one `[tools.<n>.args]` or `[tools.<n>.env]`; any other `tools.<n>.*` header; a top-level dotted assignment (`keys.len() > 1`) inside any of the three regions; a key whose first segment is `args` or `env` inside `[tools.<n>]`. It applies even when the offending key is not being edited.
- **Per key** (6 tool keys, 12 args keys, each env variable), desired vs parsed base:
  - Equal → bytes untouched (even non-canonical spelling and comments).
  - Desired is the absent value → delete the key span. Absent values: `[]` for lists, `false` for `approve_all` / `allow_git_workspace`, `true` for `stdin` / `deny_shell_meta`, `"isolated"` for `home`, `null` for `sole_options` / `max_extra_positionals`, and a missing env variable.
  - Otherwise → replace the span if the key exists in its table, else insert it.
  - Not found in its table but the base value is not absent → `policy_invalid` `tools.<n>.<path> is not defined in its [tools.<n>…] table; edit policy.toml by hand`.
- **Key span:** the top-level line in the target table region whose `parse_dotted_key` is exactly `[key]`, through the line before the next `top == true` line (covers multi-line arrays).
- **Replacement:** keeps the original indentation and key spelling. A single-line old value keeps its trailing ` # comment`, found by quote-aware scanning (`["#flag"] # keep` keeps only `# keep`) together with the bytes before it. A render longer than 120 bytes becomes a multi-line array (one element per line, 4-space indent, trailing comma, closing `]` at the key's indent), and the comment moves to the opening line as `key = [  # keep`. Comments inside a replaced multi-line value are dropped.
- **Rendering:** `toml_str` / `toml_list` / `toml_nested`, integers in decimal, `true`/`false`, `home = "isolated"|"inherit"`, env values always `"secret:<n>"` / `"literal:<v>"`, env keys via `toml_key`.
- **Insertion:** after the last non-blank, non-comment line of the target region. If that line lacks `\n` (EOF), insert `\n` first. A blank/comment block directly above the next header stays with that header. Placement: `[tools.<n>]` gets `home`, `stdin`, `workspaces`, `pass_env`, `approve_all`, `allow_git_workspace`; `.env` gets variables; `.args` gets the 12 args keys. A missing table is created after the tool's last existing region as `\n[tools.<toml_key(n)>.args]` / `.env` (so `my.tool` → `[tools."my.tool".args]`). An emptied table keeps its header.
- **Never written:** `mode`, `exec`, `sha256`, `interpreter`, `interpreter_sha256`, `preset`, and every byte outside edited spans.
- **Postconditions** (any failure → `policy_invalid` `internal edit check failed: <detail>`):
  1. `parse_policy(out)` succeeds.
  2. For each edited tool, `tool_rules_from(out_rule) == desired`, and the six fixed fields equal the base.
  3. `out` with each edited tool reset through `apply_rules(out_rule, &tool_rules_from(base_rule))` equals the base `GlobalPolicy` (`PartialEq`). This covers `[settings]`, other tools, `[[agent_sockets]]` and `[[approvers]]`.
  4. `apply_tool_edits(base, &[]) == Ok(base.to_owned())`.
- Test hook: `#[cfg(test)] thread_local! { static CORRUPT_RENDER: Cell<bool> }`. When set, the renderer emits a wrong value so postcondition 2 fails.

**Steps:**
- [ ] Write tests on a shared fixture (comments everywhere, tools `gh` and `my.tool`, `[settings]`, one `[[agent_sockets]]`, one `[[approvers]]`):
  - `edit_one_key_changes_only_its_span` (byte comparison of everything outside the span)
  - `single_line_replace_keeps_quote_aware_trailing_comment` (`["#flag"] # keep`)
  - `wrapped_replace_moves_comment_to_opening_line`
  - `insert_at_eof_without_trailing_newline`
  - `multiline_array_replaced`
  - `long_render_goes_multiline`
  - `insert_into_existing_args_table`
  - `create_missing_args_and_env_tables_with_quoted_tool_key`
  - `env_add_change_remove`
  - `bare_literal_untouched_when_unchanged`
  - `absent_value_deletes_key`
  - `sole_options_null_vs_empty`
  - `max_extra_positionals_set_and_unset`
  - `dotted_key_definition_refused_even_for_other_key`
  - `inline_table_definition_refused` (`args = {}`, `env = {}`)
  - `unknown_tool_is_tool_not_configured`
  - `too_many_or_duplicate_edits_refused`
  - `key_outside_its_table_refused` (an args key placed under `[tools.gh]`)
  - `empty_edits_is_identity`
  - `fixed_fields_byte_identical`
  - `postcondition_failure_detected` (`CORRUPT_RENDER`)
  - `tool_rule_to_tool_rules_to_edit_round_trip` (editing every tool to its own `tool_rules_from` is the identity)
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib policy::edit::tests` → expect FAIL (compile).
- [ ] Implement `edit.rs` and register the module.
- [ ] Same command → PASS (22 tests). `cargo clippy -p pentimento-agent-vault --all-targets --features insecure-test-kdf -- -D warnings` → exit 0.

### T1.4 — Wire contracts: `PNAVPEDT-*` MACs, messages, error codes, audit event [heavy]

**Files:**
- Create: `vault/src/policy_edit/wire.rs`
- Modify: `vault/src/ipc/proto.rs`, `vault/src/lib.rs` (`ErrorCode`, `pub mod wire;`), `vault/src/audit.rs`
- Test: `vault/src/policy_edit/wire.rs`, `vault/src/ipc/proto.rs`, `vault/src/lib.rs`, `vault/src/audit.rs` (`mod tests` each)

**Interfaces / Contracts:**
- `proto.rs` (`#[serde(tag = "type", rename_all = "snake_case")]`, `PROTO_VERSION` stays `1`):
  - `ClientMsg::PolicyEditAuthInit` → `policy_edit_auth_init`
  - `ClientMsg::PolicyEditAuthResponse { nonce_c: String, client_mac: String }` → `policy_edit_auth_response` (64 hex each)
  - `ClientMsg::PolicyEdit { seq: u64, body_b64: String, mac: String }` → `policy_edit`
  - `DaemonMsg::PolicyEditChallenge { nonce_s: String, salt: String, kdf_id: u8 }` → `policy_edit_challenge` (64 / 32 hex)
  - `DaemonMsg::PolicyEditAuthOk { server_mac: String }` → `policy_edit_auth_ok`
  - `DaemonMsg::PolicyEditReply { seq: u64, body_b64: String, mac: String }` → `policy_edit_reply`
- `lib.rs` `error_codes!`, appended after `ApprovalNotFound`: `PolicyConflict => "policy_conflict"`, `KdfPinMismatch => "kdf_pin_mismatch"`. `ErrorCode::ALL.len()` `56 → 58`. Neither maps in `deny_code()` (`None`). `proto.rs` non-deny count `34 → 36`.
- `audit.rs`: `PolicyEditAuth => "policy_edit_auth"`; `AuditEvent::ALL.len()` `25 → 26`; `null_mac_allowed` **unchanged** (`policy_edit_auth` is not in it).
- `policy_edit/wire.rs` constants:
  - `pub const PE_CLIENT_PREFIX: &[u8] = b"PNAVPEDT-C\x01";`
  - `pub const PE_SERVER_PREFIX: &[u8] = b"PNAVPEDT-S\x01";`
  - `pub const PE_SESSION_PREFIX: &[u8] = b"PNAVPEDT-K\x01";`
  - `pub const PE_REQUEST_PREFIX: &[u8] = b"PNAVPEDT-Q\x01";`
  - `pub const PE_REPLY_PREFIX: &[u8] = b"PNAVPEDT-R\x01";`
  - `pub const MAX_SECRET_NAMES: usize = 4096;`
- MAC functions (all `blake3::keyed_hash` / `Hasher::new_keyed`):
  - `pub fn pe_client_mac(k_auth: &[u8; 32], nonce_s: &[u8; 32], nonce_c: &[u8; 32]) -> [u8; 32]` = `keyed(K_auth, PE_CLIENT_PREFIX ‖ nonce_s ‖ nonce_c)`
  - `pub fn pe_server_mac(…) -> [u8; 32]` = `keyed(K_auth, PE_SERVER_PREFIX ‖ nonce_s ‖ nonce_c)`
  - `pub fn session_key(…) -> Zeroizing<[u8; 32]>` = `keyed(K_auth, PE_SESSION_PREFIX ‖ nonce_s ‖ nonce_c)`
  - `pub fn request_mac(k_sess: &[u8; 32], seq: u64, body: &[u8]) -> [u8; 32]` = `keyed(K_sess, PE_REQUEST_PREFIX ‖ u64_be(seq) ‖ body)`
  - `pub fn reply_mac(k_sess: &[u8; 32], seq: u64, body: &[u8]) -> [u8; 32]` = `keyed(K_sess, PE_REPLY_PREFIX ‖ u64_be(seq) ‖ body)`
- Body codec (standard padded Base64, `base64::engine::general_purpose::STANDARD`):
  - `pub fn seal_request(k_sess, seq: u64, req: &PeRequest) -> PvResult<ClientMsg>`
  - `pub fn open_request(k_sess, expected_seq: u64, seq: u64, body_b64: &str, mac_hex: &str) -> PvResult<Zeroizing<Vec<u8>>>`: checks `seq == expected_seq`, decodes Base64 (decoded length > `MAX_FRAME_LEN` → reject), requires UTF-8 and verifies the MAC with `macs_equal` **before** returning bytes. Any failure → `protocol_violation`. It does not parse JSON, so the daemon can tell an unknown op (`invalid_request`) from tampering.
  - `pub fn seal_reply(k_sess, seq: u64, reply: &PeReply) -> PvResult<DaemonMsg>`
  - `pub fn open_reply(k_sess, expected_seq, seq, body_b64, mac_hex) -> PvResult<PeReply>`: seq/Base64/UTF-8/MAC failures → `protocol_violation`; JSON failure after a valid MAC → `protocol_error`.
- Op bodies:
  - `#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)] pub enum PeRequest { Read, Preview { base_pair_digest: String, candidate_b64: String }, Commit { digest: String }, Ping }`
  - `#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)] pub enum PeReply { Read { policy_b64: String, pair_digest: String, version: u64, stored_counter: u64, signer: String, secrets: Vec<String>, secrets_truncated: bool }, Preview { digest: String, version: u64, baseline: String, diff: Vec<String>, warnings: Vec<String> }, Commit { version: u64, pair_digest: String }, Pong, Error { code: ErrorCode, message: String } }`
- KDF pin:
  - `#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub struct KdfPin { pub salt: [u8; 16], pub kdf_id: u8 }`, with `Display` = `<32 lowercase hex>:<decimal kdf_id>`.
  - `pub fn parse_kdf_pin(s: &str) -> PvResult<KdfPin>`: exactly 32 lowercase hex characters, `:`, then a decimal `u8` accepted by `KdfId::from_byte` (release: `1`, `2`; test builds also `254`). Any failure → `usage`.

**Steps:**
- [ ] Write the tests:
  - `wire.rs`:
    - `mac_known_answer_vectors`: `K_auth = [0x11; 32]`, `nonce_s = [0x22; 32]`, `nonce_c = [0x33; 32]`, `seq = 7`, `body = br#"{"op":"ping"}"#`. Each of the five functions equals `blake3::keyed_hash` over the hand-concatenated input, and its hex is pinned as a literal from the first green run.
    - `prefixes_distinct_and_terminated`: all five end in `0x01`, are pairwise distinct and differ from `vault::format::{AUTH_C_PREFIX, AUTH_S_PREFIX}`.
    - `pe_mac_never_equals_admin_mac`: `pe_client_mac` ≠ `format::client_mac` and `pe_server_mac` ≠ `format::server_mac` for the same inputs.
    - `request_and_reply_macs_bind_seq_and_direction`
    - `seal_open_round_trip_and_rejections`: wrong seq, flipped MAC byte, bad Base64, non-UTF-8 → `protocol_violation`.
    - `kdf_pin_parsing`: accepts `"00…00:1"`; rejects uppercase hex, 31/33 hex chars, missing `:`, id `x`, id `3`, id `256`.
    - `op_json_shapes_match_spec`: every request and reply example in spec §Session operations round-trips byte for byte.
  - `proto.rs`: `policy_edit_messages_round_trip`. Update `error_code_deny_code_mapping` to `36`.
  - `lib.rs`: update `error_code_wire_strings_round_trip` to `58`.
  - `audit.rs`: update `approver_events_have_wire_names` to `26`. Add `policy_edit_auth_event_wire_name_and_mac_policy` (`as_str() == "policy_edit_auth"`, `!null_mac_allowed()`).
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib policy_edit::wire::tests` → expect FAIL (compile).
- [ ] Implement the four files.
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib -- policy_edit::wire::tests ipc::proto::tests tests::error_code_wire_strings_round_trip audit::tests` → PASS.
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf` → PASS (no exhaustive-match fallout; `daemon/approver.rs` keeps its `_ =>` arm). `git diff --quiet main -- vault/src/daemon/approver.rs` → exit 0.

### T1.5 — Daemon prerequisites: visibility, CLI concurrency guard, audit source, single-read verify [heavy]

**Files:**
- Modify: `vault/src/daemon/admin.rs`, `vault/src/daemon/mod.rs`, `vault/Cargo.toml`
- Create: `vault/tests/policy_edit.rs` (harness + first tests)
- Test: `vault/tests/policy_edit.rs`

**Interfaces / Contracts:**
- `admin.rs` items become `pub(crate)`:
  - `struct AdminConn` and its fields `shared`, `authenticated` (T1.6 adds `pending_pe_challenge` / `policy_edit` as `pub(crate)`)
  - `enum Flow`
  - `struct PendingPolicySign` and its fields `candidate_digest`, `candidate_bytes`, `version`
  - free fns `prepare_policy_sign`, `commit_policy`, `auth_fields`, `policy_fields`, `deny_error_code`, `denial_err`
  - methods `AdminConn::{rate_check, record_failure, record_success, rate_limited}`
- `PendingPolicySign` gains `base_accepted_digest: Option<[u8; 32]>` and `base_counter: u64`. `prepare_policy_sign` fills them from `st.accepted.get(&scope_str).copied()` and the `stored` value it already computes (`VaultBody::decode(st.body.as_slice())?.counter(&scope_str).map_or(0, |c| c.version)`; `st.body` is a `LockedBuf`, never a `VaultBody`).
- `pub(crate) fn check_pending_base(st: &UnlockedState, pending: &PendingPolicySign) -> PvResult<()>`: `policy_conflict` unless `st.accepted.get(scope)` (as `Option`) and the decoded stored counter both equal the recorded values. `None → Some` counts as a change (fail closed). It runs inside `with_unlocked`:
  - at the start of `policy_sign_confirm`, before `sign_policy`, with message `the policy changed since this candidate was previewed; re-run the command`;
  - at the start of `policy_commit`, before `commit_policy`, with message `the policy changed before this commit was recorded; run pvault policy verify (and sign again if it fails)`.
- `commit_policy(shared, st, pending: &PendingPolicySign, source_socket: Option<&str>)` and `policy_fields(scope: &str, code: Option<&str>, source_socket: Option<&str>)`: the audit entry's `AuditFields::socket = source_socket.map(str::to_owned)`. Every existing caller passes `None`.
- `daemon/mod.rs`:
  - `pub(crate) fn verify_global_policy_pv_with_bytes(shared: &DaemonShared, st: &mut UnlockedState) -> PvResult<Result<(Arc<GlobalPolicy>, Vec<u8>, [u8; 32]), Denial>>` holds the body of today's `verify_global_policy_pv` and also returns a copy of the policy bytes from the single `read_policy_pair` and the pair digest.
  - `verify_global_policy_pv` becomes a thin wrapper mapping `(gp, _, _) → gp`. Behaviour is unchanged: counter self-heal, `accept_global` and the outer-`Err` fail-closed path.
- `vault/Cargo.toml`: `[[test]] name = "policy_edit"`, `path = "tests/policy_edit.rs"`, `required-features = ["insecure-test-kdf"]`.
- Test harness (`vault/tests/policy_edit.rs`). Integration files in this crate share no module, so copy the minimal subset of helpers:
  - from `vault/tests/approver.rs`: `TestRoot`, `pvault`, `wait_with_timeout`, `wait_until`, `init_fast`, `DaemonGuard`, `start_daemon`, `Conn` (`connect`, `hello`, `send`, `recv`, `expect_closed`), `hello_msg`, `unlock`, `auth`, `secret_set`, `lock`, `signing_key`, `sign_offline`, `commit_policy`, `sha256_hex`, `tool_copy`;
  - from `vault/tests/daemon_admin.rs`: `copy_binary`, `pvault_at`, `spawn_retry` (needed from T1.8).
  - Add `fn start_daemon_with_env(root: &TestRoot, env: &[(&str, &str)]) -> DaemonGuard`.

**Steps:**
- [ ] Add the `[[test]]` entry and the harness, then the tests (prefix `cli_guard_`):
  - `cli_guard_confirm_after_concurrent_commit_is_policy_conflict`: admin connections A and B. A `policy_sign` v+1. B runs a full sign/confirm/write/commit of v+1. A `policy_sign_confirm` → `error{policy_conflict}` and no `policy_signature` frame.
  - `cli_guard_commit_after_concurrent_commit_is_policy_conflict`: A sign + confirm, B full commit, A `policy_commit` → `policy_conflict`; on-disk files are B's.
  - `cli_guard_uncontended_sign_still_succeeds`: a plain `pvault policy sign` flow commits.
  - `cli_guard_policy_sign_audit_has_no_socket`: the `pvault audit tail` `policy_sign` line has no `socket` key.
- [ ] `$VT --test policy_edit cli_guard_` → expect FAIL (assert) for the two `…_is_policy_conflict` tests (today the second confirm/commit succeeds); the other two already pass and guard against regressions.
- [ ] Implement the visibility changes, guard, `source_socket` and `verify_global_policy_pv_with_bytes`.
- [ ] `$VT --test policy_edit cli_guard_` → PASS (4 tests).
- [ ] `$VT` → PASS for every target (`policy_signing`, `daemon_admin`, `approval`, `approver` unchanged). `cargo clippy -p pentimento-agent-vault --all-targets --features insecure-test-kdf -- -D warnings` → exit 0.

### T1.6 — Daemon policy-edit auth, scope guard, session framing, `ping` and `read` [heavy]

**Files:**
- Create: `vault/src/daemon/policy_edit.rs`
- Modify: `vault/src/daemon/admin.rs`, `vault/src/daemon/mod.rs` (`pub mod policy_edit;`), `vault/tests/policy_edit.rs`
- Test: `vault/tests/policy_edit.rs`

**Interfaces / Contracts:**
- Session types (in `daemon/policy_edit.rs`):
  - `pub(crate) struct PolicyEditSession { k_sess: Zeroizing<[u8; 32]>, next_seq: u64 /* 1 after auth */, unlock_epoch: u64, pending: Option<PolicyEditPending> }`
  - `pub(crate) struct PolicyEditPending { sign: PendingPolicySign, base_pair_digest: [u8; 32] }`
- `AdminConn` gains `pub(crate) pending_pe_challenge: Option<([u8; 32], u64)>` (nonce, `unlock_epoch`; separate from `pending_challenge`) and `pub(crate) policy_edit: Option<PolicyEditSession>`, both `None` in `handle_admin_conn`.
- `AdminConn::dispatch` order:
  1. `msg if is_approver_msg(&msg)` (unchanged).
  2. **New:** `msg if self.policy_edit.is_some() => self.pe_session_dispatch(w, msg)`:
     - `ClientMsg::PolicyEdit { .. }` → `audit_unavailable` unless `shared.audit_ok()`, else `pe_op`.
     - `Status | Lock | Stop | AuthInit | AuthResponse | AuthUnlock | PolicyEditAuthInit | PolicyEditAuthResponse` → `Err(protocol_violation "request not allowed in a policy-edit session")` (audited by `handle_admin_conn`, closed).
     - anything else → `Err(auth_failed "not allowed in a policy-edit session")` (closed).
  3. `Status`, `Lock`, `Stop`, the `audit_ok()` gate, `AuthInit`, `AuthResponse`, `AuthUnlock` (unchanged).
  4. **New, before `msg if !self.authenticated`:** `PolicyEditAuthInit` → `policy_edit_auth_init`, `PolicyEditAuthResponse` → `policy_edit_auth_response`, `PolicyEdit { .. }` → `Err(invalid_request "no policy-edit session")` (pre-auth and on a full admin connection).
- A policy-edit session never sets `self.authenticated = true`.
- `policy_edit_auth_init(w)`:
  1. `self.authenticated` → `invalid_request "already authenticated"`.
  2. `rate_check()` → `self.rate_limited(w, retry)` (audits `admin_auth`, works locked, no `state` lock held).
  3. `nonce_s = random_array()`. `with_unlocked(shared, |st| Ok((st.salt, st.kdf_id.as_byte(), st.unlock_epoch)))?`, so a locked or TTL-overdue vault → `vault_locked`.
  4. `pending_pe_challenge = Some((nonce_s, epoch))`. Reply `PolicyEditChallenge { nonce_s: hex, salt: hex, kdf_id }`.
- `policy_edit_auth_response(w, nonce_c, client_mac)`:
  1. `authenticated` → `invalid_request`.
  2. Take `pending_pe_challenge` (missing → `invalid_request "no pending policy-edit challenge"`); `hex_decode::<32>` both values.
  3. Pre-lock `rate_check()` → `rate_limited`.
  4. Inside `with_unlocked`:
     - re-check `rate_check()`; on limit, `audit_unlocked(shared, st, AuditEvent::AdminAuth, &auth_fields(Some(ErrorCode::RateLimited)))?` and return `PeAuthOutcome::RateLimited(retry)`;
     - `st.unlock_epoch != ch_epoch` → `vault_locked`;
     - `!macs_equal(&mac, &pe_client_mac(&key32(&st.k_auth)?, …))` → `record_failure()`, `let _ = audit_unlocked(…PolicyEditAuth, &auth_fields(Some(AuthFailed)))`, `Err(auth_failed "authentication failed")`;
     - else `audit_unlocked(…PolicyEditAuth, &auth_fields(None))?`, then return `PeAuthOutcome::Authenticated { server_mac, k_sess, unlock_epoch }`.
  5. After `state` is released: `RateLimited` → write `DaemonMsg::RateLimited` and `Flow::Close`. `Authenticated` → `record_success()`, set `policy_edit = Some(PolicyEditSession { next_seq: 1, pending: None, … })`, reply `PolicyEditAuthOk { server_mac: hex }`.
- `pe_op(w, seq, body_b64, mac)`:
  1. `wire::open_request(&k_sess, next_seq, …)?`. `protocol_violation` propagates as a plain error (audited `protocol_violation`, closed).
  2. `next_seq += 1`.
  3. `serde_json::from_slice::<PeRequest>` failure → MAC'd `PeReply::Error { invalid_request, "unknown or malformed policy-edit op" }`, then `Flow::Close`.
  4. Each op runs in `with_unlocked` and first checks `st.unlock_epoch == session.unlock_epoch` (else MAC'd `vault_locked "vault was locked since this session started"`, close).
- `fn pe_fail(&mut self, w, seq, e: PvError) -> PvResult<Flow>`: writes the MAC'd `PeReply::Error { code: e.code, message: e.message }` and returns `Flow::Close`. Every post-auth op failure goes through it, including an outer `PvError` that `with_unlocked` returns after its fail-closed lock.
- Ops in T1.6:
  - `Ping` → `Pong`.
  - `Read` → `verify_global_policy_pv_with_bytes`:
    - `Ok(Ok((gp, bytes, digest)))` → `PeReply::Read { policy_b64, pair_digest: hex(digest), version: gp.version, stored_counter, signer, secrets, secrets_truncated }`. `stored_counter = VaultBody::decode(..)?.counter(SCOPE_GLOBAL).map_or(0, |c| c.version)`. `signer = format_fingerprint(&st.signing_key.public_key().fingerprint())`. `secrets` = sorted `SecretMeta` names only, truncated to `MAX_SECRET_NAMES`, with `secrets_truncated` set when cut.
    - `Ok(Err(denial))` → `pe_fail(denial_err(denial))`.
    - outer `Err(e)` → `pe_fail(e)`.
  - `_ =>` (Preview, Commit) → `pe_fail(invalid_request "unsupported policy-edit op")`. **Transitional; T1.7 replaces this arm and the match becomes exhaustive.**
- Test client (in `vault/tests/policy_edit.rs`):
  - `struct PeSession { conn: Conn, k_sess: Zeroizing<[u8; 32]>, seq: u64 }`
  - `fn pe_auth(root: &TestRoot, password: &str) -> Result<PeSession, DaemonMsg>`: `derive_root(password, &salt, KdfId::from_byte(kdf_id)?)` → `derive_keys(..).k_auth`, using `pentimento_agent_vault::policy_edit::wire`.
  - `fn call(&mut self, req: &PeRequest) -> PeReply`; `fn send_raw(&mut self, msg: &ClientMsg)`.

**Steps:**
- [ ] Write the integration tests:
  - prefix `pe_auth_`:
    - `pe_auth_success_audits_policy_edit_auth_allowed`
    - `pe_auth_wrong_password_auth_failed_audited_denied`
    - `pe_auth_repeated_failures_rate_limited` (after `AUTH_FAILURE_THRESHOLD` = 5)
    - `pe_auth_parallel_burst_serializes` (8 pre-opened challenges, 8 parallel wrong responses → at most 5 `auth_failed`, the rest `rate_limited`)
    - `pe_auth_locked_vault_is_vault_locked`
    - `pe_auth_rate_limited_while_locked_audits_admin_auth`
    - `pe_auth_on_authenticated_connection_invalid_request`
    - `pe_auth_in_active_session_protocol_violation`
    - `pe_auth_challenges_not_interchangeable` (a `policy_edit_challenge` is not consumable by `auth_response`, and vice versa → `invalid_request`)
    - `pe_auth_epoch_change_between_challenge_and_response_vault_locked`
    - `pe_auth_client_mac_spliced_into_auth_response_fails` (`PNAVPEDT-C` MAC as `auth_response` → `auth_failed`)
  - prefix `pe_scope_`:
    - `pe_scope_full_admin_messages_auth_failed` (`secret_get`, `secret_list`, `policy_sign`, `approve`, `passwd_rewrap`, each on a fresh session, connection closed)
    - `pe_scope_lifecycle_and_auth_messages_protocol_violation` (`status`, `lock`, `stop`, `auth_init`, `auth_response`, `auth_unlock`, `policy_edit_auth_init`, `policy_edit_auth_response`; closed; `protocol_violation` audited)
    - `pe_scope_unknown_or_malformed_op_macd_invalid_request`
    - `pe_scope_policy_edit_without_session_invalid_request` (pre-auth and on a fully authenticated admin connection)
  - prefix `pe_integrity_`: `pe_integrity_bad_mac`, `pe_integrity_bad_base64`, `pe_integrity_seq_replay`, `pe_integrity_seq_skip`. Each → plain `protocol_violation`, connection closed, audit has `protocol_violation`.
  - prefix `pe_read_`:
    - `pe_read_returns_exact_bytes_digest_counter_and_names` (bytes equal `policy.toml`, `pair_digest == pair_digest(file, sig)`, names sorted; the raw reply frame contains none of the stored secret value bytes)
    - `pe_read_unsigned_hand_edit_is_policy_signature_invalid`
    - `pe_read_ping_pong`
  - prefix `pe_epoch_`: `pe_epoch_lock_unlock_between_ops_vault_locked`.
- [ ] `$VT --test policy_edit pe_` → expect FAIL (assert): the T1.4 variants and `wire` helpers compile, but today's dispatch answers `policy_edit_auth_init` with an error instead of `policy_edit_challenge`.
- [ ] Implement `daemon/policy_edit.rs` and the `admin.rs` changes.
- [ ] `$VT --test policy_edit pe_` → PASS (23 tests). `$VT --test daemon_admin` → PASS. `cargo clippy -p pentimento-agent-vault --all-targets --features insecure-test-kdf -- -D warnings` → exit 0.

### T1.7 — Daemon `preview` / `commit`: base check, frame-size check, sign-write-commit under one lock [heavy]

**Files:**
- Modify: `vault/src/daemon/policy_edit.rs`, `vault/tests/policy_edit.rs`
- Test: `vault/src/daemon/policy_edit.rs` (`mod tests`), `vault/tests/policy_edit.rs`

**Interfaces / Contracts:**
- `fn base_check(shared: &DaemonShared, st: &UnlockedState, base: &[u8; 32]) -> PvResult<Zeroizing<Vec<u8>>>`:
  - `Some(*base) == st.accepted.get(SCOPE_GLOBAL).copied()`;
  - then `read_policy_pair(&paths.policy_toml(), &paths.policy_sig(), MAX_GLOBAL_POLICY_LEN)` must be `Ok(Some((file, sig)))` with `pair_digest(&file, &sig) == *base`;
  - returns `file` (the bytes a failed `.sig` write restores);
  - any other outcome → `policy_conflict "the global policy changed since it was loaded; reload"`.
- `pub(crate) fn reply_fits(msg: &DaemonMsg, max_frame_len: usize) -> PvResult<bool>` = `serde_json::to_vec(msg)?.len() + 1 <= max_frame_len` (the `+1` is the frame type byte).
- `Preview { base_pair_digest, candidate_b64 }`:
  1. `session.pending = None`.
  2. Hex-decode the base (else `invalid_request`). Base64-decode the candidate (else `invalid_request "candidate_b64 is not valid Base64"`). More than `MAX_GLOBAL_POLICY_LEN` decoded bytes → `policy_invalid "policy exceeds 262144 bytes"`.
  3. In `with_unlocked`: epoch check → `base_check` → `prepare_policy_sign(shared, st, PolicyScope::Global, bytes)`.
  4. Build `PeReply::Preview { digest, version, baseline, diff, warnings }` from the returned `DaemonMsg::PolicySignPreview` (`summary` is dropped) and seal it.
  5. `!reply_fits(.., MAX_FRAME_LEN)` → `pe_fail(policy_invalid "preview exceeds IPC frame limit; edit policy.toml by hand")`.
  6. Else store `pending = Some(PolicyEditPending { sign, base_pair_digest })` and write the reply.
- `Commit { digest }`:
  1. Hex-decode, then constant-time match against `pending.sign.candidate_digest` (`macs_equal`). No match → `invalid_request "no pending preview with this digest"`.
  2. In **one** `with_unlocked`: epoch check → `base_check` (keeps `previous`) → `sign_policy(&st.signing_key, &PolicyScope::Global, &candidate, version, &mut getrandom::SysRng)` → `write_policy_pair(...)` → `commit_policy(shared, st, &pending.sign, Some("policy_edit"))` → `new_pair = pair_digest(&candidate, sig_text.as_bytes())`.
  3. After the lock is released: `reconcile_named_sockets(shared, &policy)` (best effort, as `policy_commit` does). `session.pending = None`. Reply `PeReply::Commit { version, pair_digest: hex(new_pair) }`.
- `pub(crate) fn write_policy_pair(policy: &Path, sig: &Path, candidate: &[u8], sig_text: &[u8], previous: &[u8]) -> PvResult<()>`:
  - `fs_io::write_atomic(policy, candidate, 0o600, true)?`;
  - then `write_atomic(sig, sig_text, 0o600, true)`. On failure, `write_atomic(policy, previous, 0o600, true)` and `io_error "cannot write policy.toml.sig: <e>; previous policy.toml restored"`. If the restore also fails: `io_error "cannot write policy.toml.sig: <e>; restoring policy.toml also failed: <e2>; run pvault policy verify on the host"`.
  - Test hook: `#[cfg(test)] thread_local! { static WRITE_FAULTS: Cell<(bool /*fail sig*/, bool /*fail restore*/)> }`.
- A `commit_policy` failure after both writes is reported through `pe_fail` without restoring: the files are a valid newer signed pair that the next verify self-heals.
- Lock order: `state` → (`rate_limiter` | `approver_rate_limiter`) → `audit`, and `state` → `approvals` (`commit_policy` cancels approvals and revokes approver streams). `reconcile_named_sockets` runs only after `state` is released.

**Steps:**
- [ ] Unit tests in `daemon::policy_edit::tests`: `write_pair_restores_policy_on_sig_failure`, `write_pair_restore_failure_mentions_policy_verify`, `reply_fits_counts_type_byte`.
- [ ] Integration tests (prefixes `pe_preview_` / `pe_commit_`):
  - `pe_commit_happy_path`: both files `0600`; counter advanced; `policy_sign` audit line has `"socket":"policy_edit"`; a pending approval (approval-gated fake-tool exec, as in `vault/tests/approver.rs`) is cancelled; an authenticated approver `subscribe` stream on `approver.sock` ends. Copy `approver_key`, the `[[approvers]]` policy text helper and the approver auth/subscribe helpers from `vault/tests/approver.rs`.
  - `pe_preview_base_mismatch_policy_conflict`
  - `pe_commit_cli_sign_between_preview_and_commit_policy_conflict` (files untouched)
  - `pe_commit_then_cli_confirm_policy_conflict`: a CLI `policy_sign` is open, a Mac commit lands, then the CLI `policy_sign_confirm` → `policy_conflict` and no signature.
  - `pe_preview_oversized_reply_is_macd_policy_invalid`: the base has `[tools.x.args] deny_tokens = ["<200 000 raw TAB bytes>"]` and the candidate appends `"y"`. The diff carries both lists, each TAB becomes `\t` (via `esc`), then `\\t` in JSON, then Base64, which exceeds 1 MiB. The reply is a MAC'd `policy_invalid`, never `protocol_violation`.
  - `pe_commit_unknown_digest_invalid_request`
  - `pe_preview_drops_previous_pending`
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib daemon::policy_edit::tests` and `$VT --test policy_edit pe_preview_ pe_commit_` → expect FAIL (compile/assert).
- [ ] Implement and replace the transitional `_ =>` arm with `Preview` / `Commit` (exhaustive match, no wildcard).
- [ ] Both commands → PASS. `$VT --test policy_edit` → PASS (all earlier tests). `cargo clippy -p pentimento-agent-vault --all-targets --features insecure-test-kdf -- -D warnings` → exit 0.

### T1.8 — `pvault policy-stdio` relay and `pvault policy-check` evaluator [heavy]

**Files:**
- Create: `vault/src/commands/policy_edit.rs`
- Modify: `vault/src/commands/approver.rs`, `vault/src/approver/engine.rs`, `vault/src/cli.rs`, `vault/src/lib.rs` (`pub mod policy_edit;` inside `pub mod commands`; dispatch), `vault/tests/policy_edit.rs`
- Test: `vault/src/commands/policy_edit.rs`, `vault/src/approver/engine.rs`, `vault/src/cli.rs` (`mod tests` each), `vault/tests/policy_edit.rs`

**Interfaces / Contracts:**
- `commands/approver.rs`:
  - Extract `pub(crate) fn relay_stdio(stream: UnixStream) -> !`: everything after the peer check in today's `run_stdio` (two `relay_frames` threads, first exit code wins, flush stdout, `shutdown(Both)`, `process::exit`).
  - `run_stdio(paths)` keeps its own policy: `verify_daemon_peer`, warn on `StaleBinary`, then `relay_stdio(stream)`.
  - `fn die(code: ErrorCode, message: &str) -> !` becomes `pub(crate)`.
- `approver/engine.rs`:
  - `pub(crate) fn ssh_args(target: &str, remote_bin: &str, subcommand: &str) -> Vec<String>` keeps `-T`, `BatchMode=yes`, `ConnectTimeout=15`, `ServerAliveInterval=15`, `ServerAliveCountMax=2`, `--`, then `target remote_bin subcommand`. `SshConnector` passes `"approver-stdio"`.
  - `ssh_program()` becomes `pub(crate)`.
- `commands/policy_edit.rs`:
  - `pub fn run_stdio(paths: &PvPaths) -> !`:
    - `UnixStream::connect(paths.admin_sock())` failure → `die(DaemonUnreachable, …)`;
    - `shim::verify_admin_peer(&stream, paths, &current_exe)`: `Trusted` → `approver::relay_stdio(stream)`; `StaleBinary` → `die(DaemonStaleBinary, STALE_BINARY_MESSAGE)`; `Err(e)` → `die(AdminSocketUntrusted, &e.message)`;
    - never parses or logs bodies; only whole `Control` frames are relayed (`relay_frames` already rejects others with `protocol_violation`, exit 1).
  - `pub fn run_check() -> PvResult<()>` reads one stdin line (≤ `MAX_FRAME_LEN` bytes), calls `check_line`, and prints the result plus `\n`. It needs no `HOME`, vault, daemon or network.
  - `pub(crate) fn check_line(line: &str) -> PvResult<String>`. Input `#[serde(deny_unknown_fields)] struct CheckInput { tool: String, fixed: FixedJson, rules: ToolRules, #[serde(default)] argv: Option<Vec<String>> }`. JSON failure → `invalid_request "invalid policy-check input"`.
  - It builds the rule with `model::to_tool_rule`, then `effective_rules(tool, &rule, ModeKind::HostH, &[])` and `effective_json`, and with `argv` also `check_args`:
    - `Ok(v)` with `v.approval == Some(r)` → `verdict: "approve"`, `rule: r`;
    - `Ok(v)` with `v.approval == None` → `verdict: "allow"`;
    - `Err(d)` → `verdict: "deny"`, `code: d.code.as_str()`, `message: d.message`.
  - Output `struct CheckOutput { effective: EffectiveJson, verdict: Option<String>, rule: Option<String>, code: Option<String>, message: Option<String> }`, each `Option` with `skip_serializing_if = "Option::is_none"`. Example: `{"effective":{…},"verdict":"approve","rule":"approve_prefix: pr merge"}`.
- `cli.rs`:
  - `Command::PolicyStdio` (`policy-stdio`), doc: "Relay whole control frames between stdin/stdout and admin.sock for a scoped policy-edit session (the remote end of policy-client --ssh)."
  - `Command::PolicyCheck` (`policy-check`), doc: "Evaluate one tool's effective rules and an optional argv offline (JSON on stdin; advisory)."
- `lib.rs` dispatch: `PolicyCheck` is handled before `PvPaths::resolve()`, like `approver pubkey-from-seed` (`Ok` → exit 0; `Err` → `pvault: <code>: <message>` on stderr, exit 1). `cli::Command::PolicyStdio => commands::policy_edit::run_stdio(&paths)` goes inside the resolved-paths match. `cli::Command::PolicyCheck => Err(usage "policy-check not dispatched")` keeps that match exhaustive.

**Steps:**
- [ ] Write the tests:
  - `approver::engine::tests::ssh_args_exact` covers `"approver-stdio"` and `"policy-stdio"` (same 12-element prefix).
  - `cli::tests::cli_parses_policy_stdio_and_check` (extra positional arguments rejected).
  - `commands::policy_edit::tests`: `check_allow_verdict`, `check_approve_verdict_has_rule_text` (gh preset, `["pr","merge","12"]` → `approve_prefix: pr merge`), `check_deny_verdict_has_code_and_message`, `check_without_argv_returns_only_effective` (JSON has exactly the key `effective`), `check_rejects_unknown_fields`.
  - integration:
    - `policy_stdio_relays_pe_session` (spawn `pvault policy-stdio`; drive hello, `pe` auth and `ping` through its stdin/stdout frames)
    - `policy_stdio_rejects_non_control_frame` (exit 1, stderr contains `protocol_violation`)
    - `policy_stdio_stale_binary_exits_daemon_stale_binary` (daemon from copy `a`, relay from copy `b`, as `stale_binary_detected_status_lock_stop_still_work` does)
    - `policy_stdio_without_daemon_is_unreachable`
    - `policy_check_runs_without_home` (`env_clear()`, verdict line on stdout, exit 0)
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib -- commands::policy_edit::tests cli::tests approver::engine::tests::ssh_args_exact` → expect FAIL (compile).
- [ ] Implement.
- [ ] Same command → PASS. `$VT --test policy_edit policy_stdio_ policy_check_` → PASS (5 tests). `$VT --test approver approver_stdio_` → PASS (relay refactor). `cargo clippy -p pentimento-agent-vault --all-targets --features insecure-test-kdf -- -D warnings` → exit 0.

### T1.9 — NDJSON protocol, golden fixture and `policy-client` protocol core [heavy]

**Files:**
- Create: `vault/src/policy_edit/ndjson.rs`, `vault/src/policy_edit/client.rs`, `vault/tests/fixtures/policy-client.ndjson`, `macos/Tests/PvaultMenuBarTests/Fixtures/policy-client.ndjson`
- Modify: `vault/src/lib.rs` (`pub mod ndjson; pub mod client;` inside `pub mod policy_edit`), `vault/tests/policy_edit.rs`
- Test: `vault/src/policy_edit/ndjson.rs`, `vault/src/policy_edit/client.rs` (`mod tests`), `vault/tests/policy_edit.rs`

**Interfaces / Contracts:**
- `ndjson.rs`:
  - `pub const MAX_COMMAND_LINE: usize = 1_048_576;`
  - `pub const FIRST_COMMAND_MUST_BE_INIT: &str = "first command must be init";` `pub const INIT_ALREADY_RECEIVED: &str = "init already received";` `pub const INVALID_COMMAND: &str = "invalid command";`
  - `pub const SESSION_EXPIRED: &str = "session_expired";` (the only helper-local code that is not an `ErrorCode`)
  - `#[serde(tag = "cmd", rename_all = "snake_case", deny_unknown_fields)] pub enum PolicyClientCmd { Init { password_hex: Zeroizing<String> /* (de)serialize_with zeroizing helpers, as approver::ndjson */ }, Load, Preview { base_pair_digest: String, edits: Vec<ToolEdit> }, Commit { digest: String } }`. A manual `Debug` redacts `password_hex`.
  - `#[serde(tag = "event", rename_all = "snake_case")] pub enum PolicyClientEvent`:
    - `Kdf { salt: String, kdf_id: u8 }`
    - `Ready`
    - `Loaded { base_pair_digest: String, version: u64, stored_counter: u64, signer: String, tools: Vec<ToolView>, secrets: Vec<String>, secrets_truncated: bool }`
    - `Preview { digest: String, version: u64, baseline: String, diff: Vec<String>, warnings: Vec<String> }`
    - `Committed { version: u64, pair_digest: String }`
    - `Error { code: String, message: String, retry_after_secs: Option<u64>, salt: Option<String>, kdf_id: Option<u8> }`: the three `Option`s use `#[serde(default, skip_serializing_if = "Option::is_none")]`.
  - `pub fn event_line(ev: &PolicyClientEvent) -> String` (compact JSON plus `\n`).
  - `pub fn parse_command(line: &str) -> Result<PolicyClientCmd, PolicyClientEvent>`: any failure → `Error { code: "invalid_request", message: INVALID_COMMAND }`. The error never echoes the line. `#[allow(clippy::result_large_err)]` as in `approver::ndjson`.
- Golden fixture `vault/tests/fixtures/policy-client.ndjson`, one example of every command and event, each produced by `event_line` / `serde_json::to_string`. Lines in this order:
  1. `{"cmd":"init","password_hex":"666978747572652d70617373776f7264"}` (hex of `fixture-password`)
  2. `{"cmd":"load"}`
  3. `preview`: one `gh` edit whose `rules` is `tool_rules_from` of the fixture tool with `deny_options = ["--web","-w"]`
  4. `commit`
  5. `kdf`
  6. `ready`
  7. `loaded`: one `ToolView` from `model::tool_view("gh", …)` with preset `gh`
  8. `preview`
  9. `committed`
  10. `error` `kdf_pin_mismatch` (with `salt`, `kdf_id`)
  11. `error` `rate_limited` (with `retry_after_secs`)
  12. `error` `session_expired`
  13. `error` `policy_conflict`
- The Swift copy `macos/Tests/PvaultMenuBarTests/Fixtures/policy-client.ndjson` is a byte copy, created in this task because the identity test is a P1 test.
- `client.rs` (protocol core; T1.10 adds the coordinator):
  - Constants: `pub const KEEPALIVE_SECS: u64 = 10;` `pub const SESSION_MAX_SECS: u64 = 300;` `pub const REPLY_DEADLINE_SECS: u64 = 30;` `pub const TEST_KEEPALIVE_ENV: &str = "PVAULT_TEST_PE_KEEPALIVE_MS";` `pub const TEST_SESSION_MAX_ENV: &str = "PVAULT_TEST_PE_SESSION_MAX_MS";`
  - `pub struct ClientTiming { pub keepalive: Duration, pub session_max: Duration, pub reply_deadline: Duration }` with `production()` and `from_env()`. The env overrides are read only under `#[cfg(any(test, feature = "insecure-test-kdf"))]`.
  - `pub enum Transport { Local { paths: PvPaths }, Ssh { target: String, remote_bin: String } }`:
    - `Local` connects `admin.sock` and requires `verify_admin_peer` = `Trusted` (`StaleBinary` → `daemon_stale_binary`).
    - `Ssh` runs `Command::new(engine::ssh_program()).args(engine::ssh_args(target, remote_bin, "policy-stdio"))` after `validate_ssh_target` / `validate_remote_bin`. Its stderr goes to `drain_stderr`; the last `sanitize_stderr_line` becomes the message of a transport failure (`daemon_unreachable "ssh: <line>"`).
  - `pub struct Conn`: a writer, a reader thread forwarding frames over `mpsc` so `recv_timeout(reply_deadline)` enforces the 30 s deadline (timeout → `daemon_unreachable "no reply from daemon within 30s"`), and an optional ssh `Child`. `Drop` closes the writer, then waits for or kills the child. `impl Conn { pub(crate) fn from_stream(stream: UnixStream, timing: ClientTiming) -> PvResult<Conn> }` is for tests.
  - `pub fn open(transport: &Transport, timing: ClientTiming) -> PvResult<Conn>`: connect, then `hello{proto: PROTO_VERSION, role: admin}` → `hello_ok`.
  - `pub struct Challenge { pub nonce_s: [u8; 32], pub salt: [u8; 16], pub kdf_id: u8 }`; `pub fn auth_init(conn: &mut Conn) -> Result<Challenge, ClientError>`.
  - `pub fn check_kdf(ch: &Challenge, pin: Option<&KdfPin>) -> Result<KdfId, ClientError>`, before any derivation:
    - `KdfId::from_byte` failure → `Pv(invalid_request "unsupported kdf id 0x..")`;
    - pin mismatch → `KdfPinMismatch { salt, kdf_id }` carrying the observed values.
  - `pub fn authenticate(conn: Conn, ch: &Challenge, kdf: KdfId, password: Zeroizing<Vec<u8>>) -> Result<Session, ClientError>`:
    - non-UTF-8 password → `invalid_request "password is not UTF-8"`;
    - `derive_root(&str, &ch.salt, kdf)` → `derive_keys` → `pe_client_mac`; send `policy_edit_auth_response`; verify `server_mac` with `macs_equal` (mismatch → `admin_socket_untrusted "daemon failed policy-edit authentication"`);
    - derive `session_key`, then drop password, `RootKey` and `DerivedKeys` (all `Zeroizing`) before returning.
  - `pub struct Session { conn, k_sess: Zeroizing<[u8; 32]>, next_seq: u64, ready_at: Instant, timing, previewed: Option<[u8; 32]> }`:
    - `pub fn read(&mut self) -> Result<Loaded, ClientError>`. `Loaded { policy_bytes: Vec<u8>, pair_digest: String, version: u64, stored_counter: u64, signer: String, secrets: Vec<String>, secrets_truncated: bool }`.
    - `pub fn loaded_event(l: &Loaded) -> Result<PolicyClientEvent, ClientError>`: UTF-8 → `toml_lines::parse_policy` → `model::tool_views`; never `parse_global_policy`.
    - `pub fn preview(&mut self, base_pair_digest: &str, edits: &[ToolEdit]) -> Result<PolicyClientEvent, ClientError>`, steps in order:
      1. `edits.len()` not in `1..=64` → `invalid_request "preview needs 1 to 64 tool edits"`.
      2. op `read`; a different `pair_digest` → `policy_conflict "the global policy changed since it was loaded; reload"`.
      3. `next = stored_counter.checked_add(1)`, else `policy_invalid "policy version overflow"`.
      4. `apply_tool_edits`.
      5. `validate_tool_lexical` for each edited tool (via `parse_policy` of the candidate).
      6. `rewrite_top_level_version(…, next)`.
      7. More than `MAX_GLOBAL_POLICY_LEN` bytes → `policy_invalid "candidate policy exceeds 262144 bytes"`.
      8. op `preview`; require `reply.digest == hex(blake3(candidate))` and `reply.version == next`, else `protocol_error "daemon preview does not match the candidate"`.
      9. Set `previewed`.
    - `pub fn commit(&mut self, digest: &str) -> Result<PolicyClientEvent, ClientError>`: a digest other than `previewed` → `invalid_request "commit digest does not match the previewed candidate"`. op `commit` → `Committed`; clears `previewed`.
    - `pub fn ping(&mut self) -> Result<(), ClientError>`; `pub fn expired(&self, now: Instant) -> bool` (`now - ready_at >= session_max`).
    - Every call seals with `wire::seal_request(next_seq)`, opens with `wire::open_reply(next_seq)`, then `next_seq += 1`. `PeReply::Error { code, message }` → `Pv(PvError::new(code, message))`.
    - A plain `DaemonMsg::Error` after `ready` → `Unauthenticated { code, message }`.
    - `DaemonMsg::RateLimited { retry_after_secs }` → `RateLimited`.
  - `pub enum ClientError { Pv(PvError), RateLimited { retry_after_secs: u64 }, KdfPinMismatch { salt: [u8; 16], kdf_id: u8 }, SessionExpired, Unauthenticated { code: ErrorCode, message: String } }` with `pub fn to_event(&self) -> PolicyClientEvent`:
    - `Pv(e)` → `{code: e.code.as_str(), message: e.message}`
    - `RateLimited` → `{code:"rate_limited", message:"too many failed authentication attempts; retry in <n>s", retry_after_secs:n}`
    - `KdfPinMismatch` → `{code:"kdf_pin_mismatch", message:"host KDF parameters differ from the pinned values", salt:<hex>, kdf_id}`
    - `SessionExpired` → `{code:"session_expired", message:"policy-edit session expired"}`
    - `Unauthenticated` → `{code, message:"connection error (unauthenticated): <message>"}`

**Steps:**
- [ ] Write the tests:
  - `ndjson.rs`: `golden_lines_round_trip_byte_for_byte` (`include_str!("../../tests/fixtures/policy-client.ndjson")`), `fixture_covers_every_variant` (4 commands, 6 event kinds, and the error codes `kdf_pin_mismatch`, `rate_limited`, `session_expired`, `policy_conflict`), `init_line_never_echoed_in_errors`, `debug_redacts_password`.
  - `client.rs`: a mock daemon thread on `UnixStream::pair()` holding `K_auth` from `derive_root("pw", salt, KdfId::FastTest)`:
    - `mock_daemon_digest_mismatch_is_protocol_error`
    - `mock_daemon_version_mismatch_is_protocol_error`
    - `kdf_pin_mismatch_before_derivation` (no `policy_edit_auth_response` frame is sent)
    - `unknown_kdf_id_invalid_request`
    - `server_mac_mismatch_admin_socket_untrusted`
    - `reply_seq_or_mac_tamper_protocol_violation`
    - `preview_requires_1_to_64_edits`
    - `preview_conflict_when_pair_digest_changed`
    - `commit_requires_previewed_digest`
    - `version_overflow_policy_invalid`
    - `client_error_events_match_fixture_shapes`
  - integration: `swift_fixture_matches_policy_client_ndjson` (reads `tests/fixtures/policy-client.ndjson` and `../macos/Tests/PvaultMenuBarTests/Fixtures/policy-client.ndjson` via `env!("CARGO_MANIFEST_DIR")`; byte equality).
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib -- policy_edit::ndjson::tests policy_edit::client::tests` → expect FAIL (compile).
- [ ] Implement `ndjson.rs` and `client.rs`. Generate the fixture from the serializers, write it, then `mkdir -p macos/Tests/PvaultMenuBarTests/Fixtures && cp vault/tests/fixtures/policy-client.ndjson macos/Tests/PvaultMenuBarTests/Fixtures/policy-client.ndjson`.
- [ ] Same command → PASS. `$VT --test policy_edit swift_fixture_matches_policy_client_ndjson` → PASS. `cmp vault/tests/fixtures/policy-client.ndjson macos/Tests/PvaultMenuBarTests/Fixtures/policy-client.ndjson` → exit 0.
- [ ] `cargo clippy -p pentimento-agent-vault --all-targets --features insecure-test-kdf -- -D warnings` → exit 0.

### T1.10 — `pvault policy-client` CLI, coordinator loop and end-to-end tests [heavy]

**Files:**
- Modify: `vault/src/cli.rs`, `vault/src/lib.rs`, `vault/src/commands/policy_edit.rs`, `vault/src/policy_edit/client.rs`, `vault/tests/policy_edit.rs`
- Test: `vault/src/cli.rs` (`mod tests`), `vault/tests/policy_edit.rs`

**Interfaces / Contracts:**
- `cli.rs`:
  - `Command::PolicyClient(PolicyClientArgs)` (`policy-client`), doc: "Edit policy rules over a MAC-protected policy-edit session: NDJSON commands on stdin, events on stdout (used by the macOS Rules window)."
  - `#[derive(Debug, clap::Args)] pub struct PolicyClientArgs { #[arg(long, value_name = "TARGET")] pub ssh: Option<String>, #[arg(long, requires = "ssh", value_name = "PATH")] pub remote_bin: Option<String>, #[arg(long, value_name = "SALT_HEX:KDF_ID", value_parser = parse_kdf_pin_arg)] pub kdf_pin: Option<KdfPin> }`
  - `pub fn parse_kdf_pin_arg(s: &str) -> Result<KdfPin, String>` wraps `wire::parse_kdf_pin`. A bad pin is a clap error, so exit 2.
- `lib.rs`: before `PvPaths::resolve()`, `if let cli::Command::PolicyClient(a) = &cli.command`:
  - `a.ssh.is_some()` → `return commands::policy_edit::run_client(a, None)`;
  - else resolve paths and `run_client(a, Some(&paths))`, or print the error and exit 1.
  - This mirrors `ApproverClient`. The resolved-paths match gets `cli::Command::PolicyClient(_) => Err(usage "policy-client not dispatched")`.
- `commands::policy_edit::run_client(args: &PolicyClientArgs, paths: Option<&PvPaths>) -> ExitCode`:
  - Builds `Transport::Ssh { target, remote_bin: args.remote_bin.unwrap_or("pvault") }` or `Transport::Local`.
  - Exit `0` on stdin EOF, `1` after any `error` event (flushed, then the transport closes), `2` on usage (clap).
- `client.rs` coordinator, `pub fn run_coordinator(transport: Transport, pin: Option<KdfPin>, timing: ClientTiming, input: impl BufRead + Send + 'static, out: &mut impl Write) -> u8`:
  - A stdin reader thread reads lines (≤ `MAX_COMMAND_LINE`, buffer `Zeroizing<Vec<u8>>`), runs `parse_command`, and sends `Result<PolicyClientCmd, PolicyClientEvent>` over `mpsc::channel`. EOF drops the sender.
  - The first item must be `Init` (else `FIRST_COMMAND_MUST_BE_INIT`, exit 1). Hex-decode it into `Zeroizing<Vec<u8>>` (bad hex → `invalid_request`).
  - Then `open` → `auth_init` → emit `kdf` → `check_kdf` → `authenticate` → emit `ready`.
  - A single loop owns the transport and `seq`; no other thread writes to it. Each turn:
    1. If `session.expired(now)` → emit `SessionExpired`, exit 1.
    2. `rx.recv_timeout(min(keepalive, time left))`:
       - `Load` → `read` + `loaded_event`;
       - `Preview` → `preview`;
       - `Commit` → `commit`, emit `committed`, then `read` + `loaded` automatically;
       - a second `Init` → `INIT_ALREADY_RECEIVED`;
       - a parse error → emit it, exit 1;
       - timeout → `ping`;
       - disconnected → exit 0.
  - Every emitted `error` is fatal.

**Steps:**
- [ ] Write the tests:
  - `cli::tests::cli_parses_policy_client`: no flags; `--ssh me@box --remote-bin /opt/pvault --kdf-pin <32hex>:2`; `--remote-bin` without `--ssh` → error; bad pin → error.
  - integration (prefix `client_`, driving the `pvault policy-client` binary with the local transport):
    - `client_golden_flow_load_preview_commit`: events `kdf`, `ready`, `loaded`, `preview`, `committed`, `loaded`, in that order. Afterwards `pvault policy verify` succeeds and `policy.toml` differs from the pre-edit copy only in the `deny_options` line and the top-level `version` line.
    - `client_kdf_pin_mismatch_exits_1_before_auth_response`: `kdf_pin_mismatch` event with the observed `salt`/`kdf_id`; `pvault audit tail` has no `policy_edit_auth` entry.
    - `client_wrong_password_auth_failed_exit_1`
    - `client_session_expired`: `PVAULT_TEST_PE_SESSION_MAX_MS=200`, then an idle 500 ms → `error{session_expired}`, exit 1.
    - `client_keepalive_survives_idle`: the daemon runs with `PVAULT_TEST_FRAME_TIMEOUT_MS=500` and the client with `PVAULT_TEST_PE_KEEPALIVE_MS=150`; after 2 s idle, `load` still yields `loaded`.
    - `client_preview_after_host_change_policy_conflict`: `load`, then a CLI `pvault policy sign` of another change, then `preview` with the old base → `policy_conflict`, exit 1.
    - `client_first_command_must_be_init`
    - `client_stdin_eof_exits_0`
- [ ] `$VT --test policy_edit client_` and `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib cli::tests::cli_parses_policy_client` → expect FAIL (compile).
- [ ] Implement.
- [ ] Both commands → PASS (8 + 1 tests).
- [ ] `cargo clippy -p pentimento-agent-vault --all-targets --features insecure-test-kdf -- -D warnings` → exit 0.

### T1.G — Phase P1 gate [gate]

**Files:** none (orchestrator).

- [ ] `cargo fmt --all -- --check` → exit 0.
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings` → exit 0.
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` → exit 0.
- [ ] `cargo test` (root default members `core`, `vault`) → PASS.
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf` → PASS for every target, including `--test policy_edit` (≈ 50 tests) and every earlier suite.
- [ ] `CC=/bin/false cargo build -p pentimento-agent-vault` → exit 0.
- [ ] `cargo tree -p pentimento-agent-vault -e normal | grep -E ' (ureq|rustls|ring|aws-lc[a-z-]*) v' ; test $? -eq 1` → exit 0.
- [ ] `git diff --quiet main -- Cargo.toml Cargo.lock vault/src/daemon/approver.rs vault/src/approver/ndjson.rs vault/src/approver/wire.rs vault/src/approver/key.rs vault/src/ipc/frame.rs vault/src/shim.rs` → exit 0.
- [ ] `grep -n 'default-members' -A3 Cargo.toml` still lists exactly `"core"` and `"vault"`.
- [ ] Manual smoke (spec §Manual tests P1) on Linux:
  1. `pvault unlock`.
  2. `pvault policy-client`. Type `{"cmd":"init","password_hex":"<hex of the master password>"}` and `{"cmd":"load"}`, then a `preview` with one `deny_options` change and the `commit` with the returned digest.
  3. `pvault policy verify` → OK. `pvault audit tail` shows `policy_edit_auth` `allowed` and `policy_sign` with `"socket":"policy_edit"`.
  4. Repeat through `pvault policy-client --ssh localhost` (`BatchMode` key auth to localhost).
- [ ] Spot-check the invariants against the tests:
  - E1: password locality (T1.9 `authenticate` zeroization; only MACs on the wire).
  - E2: scope (T1.6 `pe_scope_`).
  - E3: integrity (T1.6 `pe_integrity_`, T1.9 tamper test).
  - E4: signed = seen (T1.9 digest/version mismatch).
  - E5: freshness (T1.7 conflicts, T1.5 CLI guard).
  - E6: no secret values (T1.6 `pe_read_returns_exact_bytes_digest_counter_and_names`).
  - E7/I1/I2: dependency tree, `CC=/bin/false`, and `approver.rs` untouched.

---

## Phase P2 — Rules window (`macos/`) and README

> **Host note:** every Swift step in P2/P3 compiles and runs only on macOS 13+ with Xcode 15 / Swift 5.9+.
> - **On Linux:** the Rust gates, the fixture byte-identity test, the `Text("…\(` grep, `bash -n` of the unchanged scripts, a `plistlib` parse of the unchanged `Info.plist`, and the "unchanged files" `git diff` checks.
> - **On macOS:** `swift build --package-path macos`, `swift test --package-path macos` and `bash macos/scripts/build-app.sh`.
>
> Swift never derives keys, never computes digests and never signs. It drives `Contents/MacOS/pvault policy-client` / `policy-check` over NDJSON / JSON.

### T2.1 — Swift Codable models and NDJSON decoding tests [heavy]

**Files:**
- Create: `macos/Sources/PvaultMenuBar/PolicyModels.swift`, `macos/Tests/PvaultMenuBarTests/PolicyEventDecodingTests.swift`
- Test: `macos/Tests/PvaultMenuBarTests/PolicyEventDecodingTests.swift`

**Interfaces / Contracts:**
- Every type is `Codable, Equatable, Sendable` with explicit snake_case `CodingKeys`, as in `Models.swift`. Field names and optionality mirror the Rust structs of T1.2 / T1.9 exactly.
- `enum HomeMode: String, Codable { case isolated, inherit }`
- `struct FixedFieldsModel { mode: String; exec: String; sha256: String; interpreter: String?; interpreterSha256: String?; preset: String? }`
- `struct ArgRulesModel { allowPrefixes, approvePrefixes, denyPrefixes: [[String]]; denyOptions, denyTokens, approveTokens, approveTokensCi: [String]; soleOptions: [String]?; leadingOptions: [String]; pathExemptPrefixes: [[String]]; maxExtraPositionals: UInt32?; denyShellMeta: Bool }`. A **custom `encode(to:)` writes explicit `null`** for `soleOptions` / `maxExtraPositionals` (synthesized `encodeIfPresent` would omit the key).
- `struct ToolRules { approveAll, allowGitWorkspace: Bool; workspaces: [String]; home: HomeMode; stdin: Bool; passEnv: [String]; env: [String: String]; args: ArgRulesModel }`
- `struct PresetRulesModel` mirrors `PresetRulesJson`. `staticEnv` / `immutableEnv` are `[String: String]`.
- `struct EffectiveRulesModel` mirrors `EffectiveJson`.
- `struct PolicyToolView: Identifiable { name: String; fixed: FixedFieldsModel; rules: ToolRules; presetRules: PresetRulesModel?; effective: EffectiveRulesModel; var id: String { name } }`
- `struct LoadedPolicy { basePairDigest: String; version: UInt64; storedCounter: UInt64; signer: String; tools: [PolicyToolView]; secrets: [String]; secretsTruncated: Bool }`
- `struct PreviewInfo { digest: String; version: UInt64; baseline: String; diff: [String]; warnings: [String] }`
- `struct PolicyClientErrorInfo { code: String; message: String; retryAfterSecs: UInt64?; salt: String?; kdfId: UInt8? }`
- `enum PolicyClientEvent: Decodable, Equatable { case kdf(salt: String, kdfId: UInt8), ready, loaded(LoadedPolicy), preview(PreviewInfo), committed(version: UInt64, pairDigest: String), error(PolicyClientErrorInfo) }`, keyed on `"event"`.
- `struct ToolEditModel: Encodable, Equatable { tool: String; rules: ToolRules }`
- `enum PolicyClientCommand: Encodable { case load, preview(basePairDigest: String, edits: [ToolEditModel]), commit(digest: String) }`, keyed on `"cmd"` with wire values `load` | `preview` | `commit`. `init` is **never** a `PolicyClientCommand`; T2.3 builds it in a zeroed byte buffer.
- `struct PolicyCheckInput: Encodable { tool: String; fixed: FixedFieldsModel; rules: ToolRules; argv: [String]? }`. `argv` is omitted when `nil`, which matches Rust's `#[serde(default)]`.
- `struct PolicyCheckResult: Decodable, Equatable { effective: EffectiveRulesModel; verdict: String?; rule: String?; code: String?; message: String? }`

**Steps:**
- [ ] Write `PolicyEventDecodingTests`:
  - `testDecodesEveryEventLine`: every `"event"` line of `Bundle.module.url(forResource: "Fixtures/policy-client", withExtension: "ndjson")` decodes.
  - `testFixtureCoversAllEventKinds`: kdf, ready, loaded, preview, committed, and errors `kdf_pin_mismatch` (with salt/kdfId), `rate_limited` (with retryAfterSecs), `session_expired`, `policy_conflict`.
  - `testPreviewCommandEncodesLikeFixture`: decode the fixture's `preview` line with `JSONSerialization`, rebuild it from `PolicyClientCommand.preview` decoded models, and compare as `NSDictionary`. This is not byte equality, because Swift key order differs.
  - `testArgRulesEncodesExplicitNulls`
  - `testLoadAndCommitCommandsEncode`
  - `testPolicyCheckResultDecodes` (`allow`; `approve` with `rule`; `deny` with `code`/`message`; effective-only)
- [ ] **macOS:** `swift test --package-path macos --filter PvaultMenuBarTests.PolicyEventDecodingTests` → expect FAIL (compile).
- [ ] Implement `PolicyModels.swift`.
- [ ] **macOS:** same command → PASS. `swift test --package-path macos` → PASS (existing `EventDecodingTests` unchanged).
- [ ] **Linux:** `$VT --test policy_edit swift_fixture_matches_policy_client_ndjson` → PASS (the fixture is not edited in P2).

### T2.2 — `DisplayEscaping` and `PasswordCache` [heavy]

**Files:**
- Create: `macos/Sources/PvaultMenuBar/DisplayEscaping.swift`, `macos/Sources/PvaultMenuBar/PasswordCache.swift`, `macos/Tests/PvaultMenuBarTests/DisplayEscapingTests.swift`, `macos/Tests/PvaultMenuBarTests/PasswordCacheTests.swift`
- Test: `DisplayEscapingTests.swift`, `PasswordCacheTests.swift`

**Interfaces / Contracts:**
- `enum DisplayEscaping`:
  - `static func visible(_ s: String) -> String` maps each Unicode scalar:
    - `\` → `\\`;
    - `U+0000–U+001F` and `U+007F` → `\x` plus 2 lowercase hex digits;
    - `U+0080–U+009F`, `U+00AD`, `U+061C`, `U+180E`, `U+200B–U+200F`, `U+2028–U+2029`, `U+202A–U+202E`, `U+2060–U+2069`, `U+FEFF` → `\u{` plus lowercase hex padded to at least 4 digits plus `}` (Rust's `{:04x}` form);
    - everything else unchanged;
    - **no truncation.**
    This is a strict superset of `vault/src/tty.rs::escape_display`.
  - `static func visibleDiff(_ s: String) -> String`: same table, but `\` is left unchanged (daemon diff lines are already escaped by `sign::esc`, so `\u{1b}` is not doubled).
- `@MainActor final class PasswordCache: ObservableObject`:
  - `static let ttl: TimeInterval = 600` (absolute from `store`; use never extends it).
  - `enum WipeReason: Equatable { case ttlExpired, sleep, screenLocked, lockButton, authFailed, touchIDDisabled, hostChanged, windowClosed, appTerminating }`
  - `protocol PasswordCacheScheduler { func schedule(at: Date, _ fire: @escaping @MainActor () -> Void) -> PasswordCacheTimer }`, `protocol PasswordCacheTimer { func cancel() }`, and the default `DispatchPasswordCacheScheduler` (main queue `asyncAfter` with a cancellable `DispatchWorkItem`).
  - Designated `init(now: @escaping () -> Date, scheduler: PasswordCacheScheduler, workspaceCenter: NotificationCenter, distributedCenter: NotificationCenter)` subscribes to `NSWorkspace.willSleepNotification` on `workspaceCenter` and `Notification.Name("com.apple.screenIsLocked")` on `distributedCenter`. `convenience init()` passes `Date.init`, `DispatchPasswordCacheScheduler()`, `NSWorkspace.shared.notificationCenter` and `DistributedNotificationCenter.default()` (no default arguments).
  - `@Published private(set) var isWarm: Bool`; `private(set) var expiresAt: Date?`; `var onWipe: ((WipeReason) -> Void)?`
  - `func store(_ buffer: SeedBuffer)` takes ownership, wipes any previous buffer, sets `expiresAt = now() + ttl` and schedules the timer.
  - `func withPassword<R>(_ body: (UnsafeBufferPointer<UInt8>) throws -> R) rethrows -> R?` returns `nil` when cold or when `now() >= expiresAt` (and wipes `.ttlExpired` in that case).
  - `func wipe(_ reason: WipeReason)` calls `SeedBuffer.wipe()` (`memset_s`), drops the buffer, cancels the timer and calls `onWipe(reason)` once per warm → cold transition.
  - `func bind(settings: AppSettings)` (Combine):
    - `$requireTouchID` true → false → `wipe(.touchIDDisabled)`;
    - `$sshTarget` / `$remoteBin` change (`dropFirst().removeDuplicates()`) → `wipe(.hostChanged)`.
  - Never touches `UserDefaults`, the Keychain, `NSPasteboard`, logs, files, process arguments or the environment.

**Steps:**
- [ ] Write `DisplayEscapingTests`: `testBackslash`, `testC0AndDel`, `testC1Range`, `testEachFormatAndBidiScalar` (every listed scalar, including `U+00AD`, `U+180E`, `U+2061`), `testPrintablePassThrough` (ASCII, CJK, emoji), `testNoTruncation` (1000 scalars in, ≥ 1000 out), `testVisibleDiffKeepsBackslashButEscapesBidi` (`"\\u{1b} \u{202E}"` → `"\\u{1b} \\u{202e}"`).
- [ ] Write `PasswordCacheTests`:
  - a fake clock, a fake scheduler that records `at:` and fires on demand, and two fresh `NotificationCenter()` instances;
  - `testAbsoluteExpiryAt600sWithoutExtension` (use at t = 599 s does not move `expiresAt`; firing the timer wipes with `.ttlExpired` while idle);
  - `testWipeOnWillSleep`, `testWipeOnScreenLocked`, `testWipeOnLockButton`, `testWipeOnAuthFailed`;
  - `testWipeOnTouchIDDisabled` and `testWipeOnSSHTargetChange`, both with `AppSettings(defaults: UserDefaults(suiteName: "PasswordCacheTests-\(UUID())")!)`;
  - `testWipeOnTerminate`;
  - `testBufferReadsAllZeroAfterWipe` (keep a reference to the stored `SeedBuffer`; after `wipe`, `withUnsafeBytes` is all zero).
- [ ] **macOS:** `swift test --package-path macos --filter 'PvaultMenuBarTests.(DisplayEscapingTests|PasswordCacheTests)'` → expect FAIL (compile).
- [ ] Implement both files.
- [ ] **macOS:** same command → PASS.
- [ ] **Linux:** `grep -nE 'UserDefaults|SecItem|NSPasteboard|print\(|NSLog|FileManager' macos/Sources/PvaultMenuBar/PasswordCache.swift` → no matches.

### T2.3 — `PolicyClientRunner`, Touch ID reason API, KDF pin settings [heavy]

**Files:**
- Create: `macos/Sources/PvaultMenuBar/PolicyClient.swift`
- Modify: `macos/Sources/PvaultMenuBar/TouchID.swift`, `macos/Sources/PvaultMenuBar/Settings.swift`, `macos/Tests/PvaultMenuBarTests/PolicyEventDecodingTests.swift`
- Test: `PolicyEventDecodingTests.swift`

**Interfaces / Contracts:**
- `PolicyClient.swift`:
  - `@MainActor protocol PolicyClientRunning: AnyObject { func start(arguments: [String], initLine: inout [UInt8], onEvent: @escaping @MainActor (PolicyClientEvent) -> Void, onExit: @escaping @MainActor (Int32, String?) -> Void) throws; func send(_ command: PolicyClientCommand); func closeStdin(); func terminate(); var isRunning: Bool { get } }`
  - `protocol PolicyChecking: Sendable { func check(_ input: PolicyCheckInput) async -> Result<PolicyCheckResult, PolicyCheckError> }`; `struct PolicyCheckError: Error, Equatable { let message: String }`
  - `@MainActor final class PolicyClientRunner: PolicyClientRunning`:
    - `init(executableURL: URL)`; `convenience init()` uses `Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/pvault")`.
    - Pipes are set up as in `EngineController.start`, including `fcntl(F_SETNOSIGPIPE, 1)` on the stdin write handle and closing the parent's child-side pipe ends.
    - `start` writes `initLine` and the caller zeroes it with `KeychainStore.zeroBytes`.
    - stdout lines are decoded as `PolicyClientEvent` FIFO through `DispatchQueue.main.async` (`MainActor.assumeIsolated`); undecodable lines become `.error(code: "protocol_error")`.
    - The last stderr line is kept for `onExit`.
    - `send` JSON-encodes and writes on a private serial `DispatchQueue` (large `preview` commands stay off the main actor).
    - `terminate()` closes stdin and calls `Process.terminate()`; a generation counter drops late callbacks.
  - `struct PolicyCheckRunner: PolicyChecking` runs `pvault policy-check` with `DispatchQueue.global(qos: .userInitiated)` inside `withCheckedContinuation`, never on the cooperative pool (same pattern as `AppModel.runPubkeyHelper`). Exit 0 decodes `PolicyCheckResult`; anything else → `PolicyCheckError(message: <last stderr line>)`.
  - `enum PolicyClientArgs { static func arguments(sshTarget: String, remoteBin: String, kdfPin: String?) -> [String] }` → `["policy-client", "--ssh", t, "--remote-bin", b]` plus `["--kdf-pin", p]` when a pin is set.
  - `enum PolicyInitLine { static func build(password: UnsafeBufferPointer<UInt8>) -> [UInt8] }` → `{"cmd":"init","password_hex":"<lowercase hex>"}\n`. It reuses the existing `nonisolated static func EngineController.hexEncode(_: UnsafeBufferPointer<UInt8>) -> [UInt8]` (lowercase `0-9a-f`; `Engine.swift` is not modified), copies those bytes into the output buffer, then zeroes the intermediate hex array with `KeychainStore.zeroBytes`. No `String` or `Data` ever holds the password or its hex.
- `TouchID.swift`:
  - keep `static let unavailableMessage` (approve) and `authorize(tool:id:)`, which now wraps `authorize(reason: "Approve \(tool) \(id)", unavailableMessage: unavailableMessage)`;
  - add `static let rulesUnavailableMessage = "Touch ID unavailable — disable the setting to edit rules"`;
  - add `static func canEvaluateBiometrics() -> Bool` (`LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, …)`);
  - add `@MainActor static func authorize(reason: String, unavailableMessage: String) async -> Result<Void, TouchIDError>` (biometrics only, `localizedFallbackTitle = ""`, `NSApp.activate(ignoringOtherApps: true)`);
  - add `protocol TouchIDAuthorizing { @MainActor func canEvaluateBiometrics() -> Bool; @MainActor func authorize(reason: String) async -> Result<Void, TouchIDError> }` and `struct SystemTouchID: TouchIDAuthorizing`, which uses `rulesUnavailableMessage`.
- `Settings.swift`:
  - `@Published var policyKdfPins: [String: String]` (UserDefaults key `policyKdfPins`, `[sshTarget: "<salt_hex>:<kdf_id>"]`, saved in `didSet`);
  - `func kdfPin(for target: String) -> String?`, `func setKdfPin(_ pin: String, for target: String)`, `func forgetKdfPins()`.

**Steps:**
- [ ] Add to `PolicyEventDecodingTests`:
  - `testInitLineMatchesFixtureBytes`: `PolicyInitLine.build` over the UTF-8 of `fixture-password` equals the fixture's first line plus `\n`, byte for byte.
  - `testPolicyClientArguments` (with and without a pin; no password anywhere in the arguments).
- [ ] **macOS:** `swift test --package-path macos --filter PvaultMenuBarTests.PolicyEventDecodingTests` → expect FAIL (compile).
- [ ] Implement.
- [ ] **macOS:** `swift test --package-path macos` → PASS. `swift build --package-path macos` → no warnings in the new files.
- [ ] **Linux:** `grep -n 'policyKdfPins' macos/Sources/PvaultMenuBar/Settings.swift` → present. `grep -n 'authorize(tool: String, id: String)' macos/Sources/PvaultMenuBar/TouchID.swift` → present.

### T2.4 — `PolicyEditorModel`: state machine, drafts, reload merge, KDF pin, Touch ID gating [heavy]

**Files:**
- Create: `macos/Sources/PvaultMenuBar/PolicyEditor.swift` (model part), `macos/Tests/PvaultMenuBarTests/DraftMergeTests.swift`
- Test: `DraftMergeTests.swift`

**Interfaces / Contracts:**
- `enum PolicyEditorState: Equatable { case locked, loading, editing, previewing, reviewing, committing }`. Transitions follow the spec diagram:
  - `locked` → (password + Touch ID) → `loading` → `loaded` → `editing`;
  - `editing` → Review & Sign → `previewing` → `preview` → `reviewing`;
  - `reviewing` → (Touch ID + Sign) → `committing` → `committed` + `loaded` → `editing`;
  - cancel or sheet closed → `editing`;
  - any wipe → `locked`.
- `struct KdfMismatchInfo: Equatable { let pinned: String; let observedSalt: String; let observedKdfId: UInt8; var isDowngrade: Bool /* pinned id 2 → observed 1 */ }`
- `@MainActor final class PolicyEditorModel: ObservableObject`:
  - Designated `init(settings: AppSettings, cache: PasswordCache, runnerFactory: @escaping @MainActor () -> PolicyClientRunning, checker: PolicyChecking, touchID: TouchIDAuthorizing, pendingCount: @escaping @MainActor () -> Int, now: @escaping () -> Date)`. `AppModel` builds it with `PolicyClientRunner.init`, `PolicyCheckRunner()`, `SystemTouchID()`, `{ engine.pending.count }`, `Date.init`.
  - Published state: `state`, `loaded: LoadedPolicy?`, `selectedTool: String?`, `drafts: [String: ToolRules]`, `notices: [String]`, `errorMessage: String?`, `kdfMismatch: KdfMismatchInfo?`, `preview: PreviewInfo?`, `readyAt: Date?`, `effectiveByTool: [String: EffectiveRulesModel]`, `needsPassword: Bool`.
  - Computed: `var dirtyTools: Set<String>` (draft ≠ base `rules`), `var hasDrafts: Bool`, `var canReview: Bool` (`!dirtyTools.isEmpty && state == .editing`), `var signDisabled: Bool` (`now() - readyAt >= 300` → `session_expired`).
  - Actions:
    - `requestLoad()`: with `requireTouchID && !touchID.canEvaluateBiometrics()` → `errorMessage = TouchIDGate.rulesUnavailableMessage`, and the prompt is not shown.
    - `submitPassword(_ buffer: SeedBuffer)` → `cache.store`, Touch ID `"Read vault policy on <host>"`, then spawn: `init`, `load`, close stdin after `loaded`.
    - `reload()`, `updateDraft(tool:rules:)`, `revert(tool:)`, `lock()` (→ `cache.wipe(.lockButton)`).
    - `reviewAndSign()`: Touch ID `"Preview policy changes on <host>"`, then spawn `init` and `preview{basePairDigest, edits: dirtyTools sorted}`.
    - `sign()`: Touch ID `"Sign policy v<N> on <host>"`, then `commit{digest}`.
    - `cancelReview()` closes stdin. `rerunPreview()`. `trustAndRetry()`. `discardDrafts()`. `scheduleEffectiveRefresh(tool:)` (300 ms debounce, then `checker.check` without `argv`). `shutdown()`.
  - Touch ID cancelled → the operation does not start and the password stays cached.
  - Spawn arguments: `PolicyClientArgs.arguments(sshTarget:remoteBin:kdfPin: settings.kdfPin(for: sshTarget))`. The init line comes from `cache.withPassword { PolicyInitLine.build(password: $0) }` and is zeroed after `start`. One helper process at a time.
  - Event handling:
    - `kdf` → remember the observed pin.
    - `ready` → `readyAt = now()`; store the pin when none is stored, or after `trustAndRetry`.
    - `loaded` → merge drafts.
    - `preview` → `state = .reviewing`.
    - `committed` → keep waiting for the next `loaded`.
    - `error`, by code:
      - `auth_failed` → `cache.wipe(.authFailed)`, `needsPassword = true`;
      - `kdf_pin_mismatch` → `kdfMismatch` (password kept);
      - `vault_locked` → "Vault is locked on <host>; run `pvault unlock` there";
      - `rate_limited` → "Too many failed attempts; retry in <n> s";
      - `policy_conflict` → automatic `reload()`;
      - `protocol_violation` → "relay tampering or protocol error";
      - `session_expired` → Sign disabled;
      - `daemon_stale_binary` → "restart the daemon on the host";
      - `message` containing `unrecognized subcommand` or an unknown-message error before `ready` → "upgrade pvault on the host";
      - anything else → the message shown verbatim through `DisplayEscaping.visible`.
  - `cache.onWipe` → `handleWipe(_:)`: terminate the helper, close any review, `state = .locked`. Drafts are kept, except `.hostChanged` clears `loaded` and `drafts` (window discard goes through `discardDrafts()`).
  - `static func mergeDrafts(drafts: [String: ToolRules], oldBase: [String: ToolRules], newBase: [String: ToolRules]) -> (kept: [String: ToolRules], dropped: [String])`: a draft survives only when `oldBase[t] == newBase[t]` and is not equal to the new base. Each dropped tool adds the notice "Draft for <tool> was dropped because its rules changed on the host".

**Steps:**
- [ ] Write `DraftMergeTests` (fake `PolicyClientRunning` that records commands and lets the test inject events; fake `TouchIDAuthorizing`; injected clock):
  - `testDraftSurvivesWhenBaseUnchanged`
  - `testDraftDroppedWithNoticeWhenBaseChanged`
  - `testDraftDroppedWhenToolRemoved`
  - `testDraftEqualToNewBaseIsNotDirtyAfterCommit`
  - `testKdfPinStoredAfterReadyAndForget`
  - `testKdfMismatchFlagsDowngrade`
  - `testAuthFailedWipesCacheAndRequiresPassword`
  - `testWipeKeepsDraftsExceptHostChange`
  - `testSignDisabledAfter300s`
  - `testTouchIDUnavailableRefusesBeforePrompt`
  - `testTouchIDCancelKeepsPassword`
  - `testPreviewSendsOnlyDirtyToolsSorted`
- [ ] **macOS:** `swift test --package-path macos --filter PvaultMenuBarTests.DraftMergeTests` → expect FAIL (compile).
- [ ] Implement the model part of `PolicyEditor.swift`.
- [ ] **macOS:** same command → PASS. `swift test --package-path macos` → PASS.

### T2.5 — Rules window, views, main menu and app wiring [heavy]

**Files:**
- Create: `macos/Sources/PvaultMenuBar/Views/PolicyEditorView.swift`, `macos/Sources/PvaultMenuBar/Views/ToolRulesForm.swift`, `macos/Sources/PvaultMenuBar/Views/PolicyReviewSheet.swift`, `macos/Sources/PvaultMenuBar/Views/PasswordPrompt.swift`
- Modify: `macos/Sources/PvaultMenuBar/PolicyEditor.swift` (window controller), `macos/Sources/PvaultMenuBar/App.swift`, `macos/Sources/PvaultMenuBar/Views/PopoverView.swift`, `macos/Sources/PvaultMenuBar/Views/SettingsView.swift`

**Interfaces / Contracts:**
- `final class PolicyEditorWindowController: NSWindowController, NSWindowDelegate`:
  - `init(model: PolicyEditorModel, cache: PasswordCache)`;
  - the `NSWindow` is titled, closable, resizable and miniaturizable, with `minSize` 900×600, `isReleasedWhenClosed = false`, and `NSHostingController(rootView: PolicyEditorView(model:))`;
  - `func show()` calls `NSApp.activate(ignoringOtherApps: true)` and `makeKeyAndOrderFront`;
  - `windowShouldClose` with `model.hasDrafts` (in `editing` or `locked`) shows an `NSAlert` "Discard unsaved changes?" (Discard / Cancel). Discard → `model.discardDrafts()`;
  - `windowWillClose` → `cache.wipe(.windowClosed)`.
- `PolicyEditorView`:
  - a `NavigationSplitView` with a sorted tool sidebar and a dot on `dirtyTools`;
  - the detail header shows `exec`, the `sha256` prefix (12 hex), `interpreter` and `preset` read-only;
  - four sections: **Arguments** (12 args keys), **Settings** (`approve_all`, `allow_git_workspace`, `home`, `stdin`, `workspaces`, `pass_env`, `env`), **Preset (read-only)**, **Effective (read-only)**;
  - footer: host and loaded `version`, Revert, Lock, Reload, "Review & Sign…" (enabled by `canReview`);
  - banners for `notices`, `errorMessage` and the KDF pin sheet (`kdfMismatch`: Cancel / Trust & Retry, with a stronger warning when `isDowngrade`);
  - `.sheet` for `PasswordPrompt` (`needsPassword`) and `PolicyReviewSheet` (`state == .reviewing`).
- `ToolRulesForm`:
  - `TokenListEditor`, `PrefixListEditor` (ordered token rows; pasting splits on ASCII whitespace like `split_prefix`), `EnvTableEditor`, `PresetPanel`, `EffectivePanel`;
  - "inheriting N preset entries" for `allow_prefixes` / `leading_options` when the explicit list is empty and the preset list has `N > 0` entries. Adding the first entry copies the preset entries into the draft with a notice;
  - preset `deny_*` / `approve_*` / `path_exempt_prefixes` / `max_extra_positionals` rows are shown read-only and labelled "from preset <p>";
  - the `stdin` toggle is disabled and annotated when `presetRules?.forceStdinFalse == true`;
  - env rows:
    - kind `secret` uses a picker over `loaded.secrets` plus "Other…". An unknown name shows "exec will fail with `secret_missing` until the secret exists", and `secretsTruncated` adds "list is partial";
    - kind `literal` warns "stored in plain text in policy.toml";
  - form checks (early feedback only): tokens non-empty and NUL-free; prefixes non-empty; env names `^[A-Za-z_][A-Za-z0-9_]{0,127}$`; secret names follow `validate_secret_name`; workspaces absolute without `.` / `..`; `max_extra_positionals` within `0...UInt32.max`.
- `PolicyReviewSheet`:
  - daemon `diff` lines through `DisplayEscaping.visibleDiff`, warnings, the new `version`;
  - the notice "Signing cancels all pending approvals (N visible here); agents must retry." with `N = pendingCount()`;
  - Sign is disabled when `signDisabled`. "Re-run preview" starts a new session.
- `PasswordPrompt`:
  - `struct SecurePasswordField: NSViewRepresentable` wraps `NSSecureTextField` (secure event input). On submit it copies `Array(stringValue.utf8)` once into `SeedBuffer(copying:)`, zeroes the temporary array and sets `stringValue = ""`;
  - the prompt sheet names the host and documents that AppKit may keep transient `NSString` copies.
- Rendering rule: every dynamic string uses `Text(verbatim: DisplayEscaping.visible(x))`; only static labels use `Text("…")`.
- `App.swift`:
  - `AppDelegate.applicationDidFinishLaunching` calls `installMainMenu()`, which builds `NSApp.mainMenu` with:
    - Application: Quit ⌘Q;
    - File: Close ⌘W → `performClose:`;
    - Edit: Undo ⌘Z, Redo ⇧⌘Z, Cut ⌘X, Copy ⌘C, Paste ⌘V, Select All ⌘A, all targeting the first responder (`nil` target).
  - `AppModel` designated `init` gains `passwordCache: PasswordCache` (the `convenience init()` passes `PasswordCache()`) and calls `passwordCache.bind(settings:)`.
  - `AppModel` gains `lazy var policyEditor: PolicyEditorModel`, a private `policyEditorWindowController`, `var canOpenPolicyEditor: Bool` (`Validation.isValidSSHTarget(settings.sshTarget) && Validation.isValidRemoteBin(settings.remoteBin)`; no approver key needed) and `func openPolicyEditor()`.
  - `applicationWillTerminate` calls `model?.policyEditor.shutdown()` (`cache.wipe(.appTerminating)`, terminate the helper, drop drafts without asking) before `engine.stop()`.
- `PopoverView`: a "Rules…" borderless button next to Quit, `disabled(!model.canOpenPolicyEditor)`.
- `SettingsView`: toggle label `"Require Touch ID (approve, read and sign rules)"`; a "Forget host KDF pins" button → `settings.forgetKdfPins()`.

**Steps:**
- [ ] **macOS:** `swift build --package-path macos` → expect FAIL (compile) after adding the `PopoverView` button and before the views exist.
- [ ] Implement the views, the window controller and the wiring.
- [ ] **macOS:** `swift build --package-path macos` → PASS. `swift test --package-path macos` → PASS (all five new test classes plus `EventDecodingTests`).
- [ ] **Linux:** `grep -rnE 'Text\("[^"]*\\\(' macos/Sources/PvaultMenuBar/Views` → no matches (no interpolated, Markdown-parsed `Text`).
- [ ] **Linux:** `grep -n 'Require Touch ID (approve, read and sign rules)' macos/Sources/PvaultMenuBar/Views/SettingsView.swift` → one match. `grep -n 'installMainMenu' macos/Sources/PvaultMenuBar/App.swift` → present.

### T2.6 — README: "Editing tool rules from the Mac" [light]

**Files:**
- Modify: `README.md`

**Interfaces / Contracts:**
- A new `### Editing tool rules from the Mac` section after `### macOS menu bar app (PvaultMenuBar.app)` and before `## Development & Verification`. It covers:
  - What is editable: the 12 `args` keys plus `approve_all`, `allow_git_workspace`, `home`, `stdin`, `workspaces`, `pass_env` and `env` of existing tools. Not editable: `exec`, `sha256`, `interpreter*`, `preset`, `mode`, `[settings]`, `[[agent_sockets]]`, `[[approvers]]`, manifests, add/remove/rehash.
  - Host prerequisites: upgrade `pvault` and restart `pvaultd` so `pvault policy-stdio` exists. The Mac runs `ssh -T … <host> pvault policy-stdio`, a frame relay that never parses bodies.
  - Password handling: typed once per editor session; RAM only; 10-minute absolute TTL; wiped on sleep, screen lock, Lock, wrong password, Touch ID disable, host change, window close and quit. Touch ID gates read, preview and Sign when enabled.
  - KDF pin: trust on first use per SSH target, a sheet after `pvault passwd`, and "Forget host KDF pins".
  - Signing cancels every pending approval, so agents must retry. `policy_conflict` after a concurrent host change triggers a reload; drafts of untouched tools are kept.
  - Threat-model note: a Mode H relay can see policy text and **secret names** (never values) and can drop traffic, but cannot escalate or alter what is signed.
  - The `pvault policy-check` advisory evaluator.

**Steps:**
- [ ] Edit the README.
- [ ] `grep -n "Editing tool rules from the Mac\|policy-stdio\|policy-check\|KDF pin\|secret names" README.md` → all present.

### T2.G — Phase P2 gate [gate]

**Files:** none (orchestrator; a macOS host is required for the Swift items).

- [ ] Every T1.G automated command passes again (Linux or macOS).
- [ ] **Linux:**
  - `$VT --test policy_edit swift_fixture_matches_policy_client_ndjson` → PASS.
  - `grep -rnE 'Text\("[^"]*\\\(' macos/Sources/PvaultMenuBar/Views` → no matches.
  - `bash -n macos/scripts/build-app.sh && bash -n macos/scripts/create-dev-cert.sh` → exit 0.
  - `python3 -c 'import plistlib; plistlib.load(open("macos/Resources/Info.plist","rb"))'` → exit 0.
  - `git diff --quiet main -- macos/Package.swift macos/Resources/Info.plist macos/scripts macos/Sources/PvaultMenuBar/Engine.swift macos/Sources/PvaultMenuBar/KeychainStore.swift macos/Sources/PvaultMenuBar/Models.swift macos/Sources/PvaultMenuBar/Notifications.swift macos/Sources/PvaultMenuBar/Views/OnboardingView.swift macos/Tests/PvaultMenuBarTests/EventDecodingTests.swift` → exit 0.
- [ ] **macOS:**
  - `swift test --package-path macos` → PASS.
  - `bash macos/scripts/build-app.sh` → exit 0 with a successful `codesign --verify --deep --strict`.
  - `plutil -lint macos/Resources/Info.plist` → OK.
- [ ] Manual Mac smoke (spec §Manual tests P2):
  1. Rules… → paste the master password with ⌘V → paste a whitespace-separated prefix row with ⌘V → edit `deny_options`, `workspaces` and an env secret → Review & Sign. On the host, `diff` of `policy.toml` shows only those lines plus `version`.
  2. With Touch ID on: load, preview start and the final Sign each prompt once. Disabling Touch ID wipes the password. Sleep and lock with the window open → the password is asked again.
  3. A wrong password wipes the cache and re-prompts.
  4. `pvault passwd` on the host → KDF pin sheet.
  5. An edit on the host meanwhile → `policy_conflict` → reload keeps drafts of unaffected tools.
- [ ] `git status --porcelain macos/build macos/.build` → nothing staged.

---

## Phase P3 — Promote from Approval Card (`macos/`)

> **Host note:** as in P2. Linux runs the Rust gates, the fixture identity test and the `Text("…\(` grep. `swift test` and `build-app.sh` run on macOS 13+.

### T3.1 — Promote model and planner [heavy]

**Files:**
- Modify: `macos/Sources/PvaultMenuBar/PolicyModels.swift`, `macos/Sources/PvaultMenuBar/PolicyEditor.swift`
- Create: `macos/Tests/PvaultMenuBarTests/PromoteTests.swift`
- Test: `PromoteTests.swift`

**Interfaces / Contracts:**
- `PolicyModels.swift`:
  - `struct PromoteRequest: Equatable, Sendable { let tool: String; let argv: [String]; let matchedRule: String; let approvalId: String; let isDaemonTruncated: Bool; init(view: ApprovalView) }`
  - `enum PromoteTarget: String, CaseIterable { case allow, requireApproval, deny }`, labelled "Allow" / "Require approval" / "Deny" and mapped to `allow_prefixes` / `approve_prefixes` / `deny_prefixes`.
- `PolicyEditor.swift`, `enum PromotePlanner`:
  - `static let maxPrefixLength = 8`
  - `static func leadingPath(_ argv: [String]) -> [String]`: tokens before the first one starting with `-` (as `eval::leading_path`).
  - `static func stepperRange(_ path: [String]) -> ClosedRange<Int>?`: `nil` when `path` is empty (stepper hidden, Stage disabled), else `1...min(8, count)`. `static func defaultLength(_ path: [String]) -> Int` = `min(2, count)`.
  - `static func blockReason(request: PromoteRequest, tool: PolicyToolView?, prefix: [String]) -> String?`, first match wins, with these exact strings:
    - `"Tool <t> is not in the loaded policy"`
    - `"This tool uses leading options; edit its rules manually"` (`tool.effective.leadingOptions` non-empty)
    - `"No leading subcommand tokens to promote"`
    - `"Approval details were truncated by the daemon"` (`isDaemonTruncated`)
    - `"A selected token is empty"`
    - `"A selected token contains '*', which would act as a glob"`
    - `"A selected token contains '\\' (possible display escape)"`
    - `"A selected token is redacted"` (`[REDACTED:`)
    - `"A selected token is truncated"` (`ApprovalView.hasTruncationSuffix`)
  - `static func stage(prefix: [String], target: PromoteTarget, draft: ToolRules, tool: PolicyToolView) -> (rules: ToolRules, notice: String?)`:
    - appends the prefix to the target list;
    - if it is already present, rules are unchanged with the notice "Prefix already present";
    - for `.allow` with an empty explicit `allowPrefixes` and a non-empty `presetRules.allowPrefixes`, the preset entries are copied first, with the notice "Copied N preset allow prefixes so they are not replaced".
  - `enum ApproveRuleMatch: Equatable { case removable(kind: ApproveRuleKind, index: Int), ambiguous, notOwn, approveAll, none }`, with `enum ApproveRuleKind { case prefix, token, tokenCi }`.
  - `static func ownApproveRuleMatch(matchedRule: String, draft: ToolRules) -> ApproveRuleMatch` parses `approve_prefix: <tokens>`, `approve_token: <pat>`, `approve_token_ci: <pat>` and `approve_all: true`, then compares against the tool's own list (`entry.joined(separator: " ") == suffix` for prefixes):
    - exactly one match whose tokens contain neither a space nor `\` → `.removable`;
    - several matches, or tokens with a space or `\` → `.ambiguous` (checkbox disabled, remove manually);
    - zero own matches → `.notOwn` ("comes from the preset or a project manifest and cannot be removed here");
    - `approve_all: true` → `.approveAll` (points to the Settings toggle).
  - `static func removeApproveRule(_ m: ApproveRuleMatch, from draft: ToolRules) -> ToolRules`

**Steps:**
- [ ] Write `PromoteTests`:
  - `testLeadingPathStopsAtFirstDashToken`
  - `testStepperRangeAndDefault` (0 → `nil`; 1 → `1...1`/1; 5 → `1...5`/2; 12 → `1...8`/2)
  - `testBlockReasonsEachCase` (empty `""`, `*`, `\`, `[REDACTED:`, the truncation suffix, an option-led tool, a missing tool, daemon-truncated, an empty leading path)
  - `testAllowMaterializesPresetDefaults`
  - `testStageIsNoOpWhenAlreadyPresent`
  - `testOwnApproveRuleRemovableOnlyForSingleOwnEntry`
  - `testPresetOnlyApproveRuleIsNotOwn`
  - `testAmbiguousWhenTwoMatchesOrSpaceOrBackslash`
  - `testApproveTokenCiOwnMatch`
  - `testApproveAllPointsToSettings`
- [ ] **macOS:** `swift test --package-path macos --filter PvaultMenuBarTests.PromoteTests` → expect FAIL (compile).
- [ ] Implement.
- [ ] **macOS:** same command → PASS. `swift test --package-path macos` → PASS.

### T3.2 — "Edit Rule…" button, promote sheet and advisory verdict [heavy]

**Files:**
- Create: `macos/Sources/PvaultMenuBar/Views/PromoteSheet.swift`
- Modify: `macos/Sources/PvaultMenuBar/Views/ApprovalCard.swift`, `macos/Sources/PvaultMenuBar/Views/PopoverView.swift`, `macos/Sources/PvaultMenuBar/App.swift`, `macos/Sources/PvaultMenuBar/PolicyEditor.swift`, `macos/Sources/PvaultMenuBar/Views/PolicyReviewSheet.swift`

**Interfaces / Contracts:**
- `ApprovalCard` gains `let canEditRules: Bool` and `let onEditRule: () -> Void`, plus an "Edit Rule…" `.borderless` button. The button is shown for notify-only sessions too and is disabled when `!canEditRules`. Approve/Deny behaviour is unchanged.
- `PopoverView` passes `canEditRules: model.canOpenPolicyEditor` and `onEditRule: { model.openPolicyEditor(promote: PromoteRequest(view: view)) }`. "Rules…" calls `model.openPolicyEditor(promote: nil)`.
- `AppModel.openPolicyEditor()` becomes `func openPolicyEditor(promote: PromoteRequest?)` (no default argument). It shows the window, sets `policyEditor.pendingPromote`, selects `promote.tool` and starts a load when the model is not loaded.
- `PolicyEditorModel` additions:
  - `@Published var pendingPromote: PromoteRequest?`, `@Published private(set) var promoteVerdict: String?`
  - `func stagePromote(length: Int, target: PromoteTarget, removeApproveRule: Bool)`, which uses `PromotePlanner.stage` / `removeApproveRule` on the tool's draft and then runs `checker.check(PolicyCheckInput(tool:fixed:rules:argv: request.argv))`.
  - `promoteVerdict` is one of `"With staged changes this request would be: allowed"`, `"… need approval (<rule>)"` or `"… denied (<message>)"`, each followed by `" (advisory)"`, with dynamic parts shown via `DisplayEscaping.visible`.
  - Nothing is signed or sent to the daemon until the normal Review & Sign flow. The pending approval is never approved or denied by this flow.
- `PromoteSheet`:
  - the argv tokens (numbered, `Text(verbatim: DisplayEscaping.visible(t))`), `matched_rule`, and the prefix-length `Stepper` (hidden when `stepperRange == nil`);
  - a target `Picker`;
  - the block reason, with "Stage" disabled while a reason exists;
  - the "Also remove this approve rule" checkbox (enabled only for `.removable`), or the `.notOwn` / `.approveAll` / `.ambiguous` explanation;
  - the advisory verdict.
- `PolicyReviewSheet`: when the current changes include a staged promote, the cancellation notice adds "This includes approval <ID>." (`approvalId` through `DisplayEscaping.visible`).

**Steps:**
- [ ] **macOS:** `swift build --package-path macos` → expect FAIL (compile) after changing the `ApprovalCard` initializer and before `PopoverView` is updated.
- [ ] Implement.
- [ ] **macOS:** `swift build --package-path macos` → PASS. `swift test --package-path macos` → PASS.
- [ ] **Linux:** `grep -rnE 'Text\("[^"]*\\\(' macos/Sources/PvaultMenuBar/Views` → no matches. `grep -n 'onEditRule' macos/Sources/PvaultMenuBar/Views/ApprovalCard.swift macos/Sources/PvaultMenuBar/Views/PopoverView.swift` → both present.

### T3.G — Phase P3 gate [gate]

**Files:** none (orchestrator; a macOS host is required for the Swift items).

- [ ] Every T2.G automated check passes again (Linux and macOS lists).
- [ ] **macOS:** `swift test --package-path macos` → PASS, including `PromoteTests`. `bash macos/scripts/build-app.sh` → exit 0.
- [ ] Manual Mac smoke (spec §Manual tests P3):
  1. Trigger an approval for `gh pr merge 12` and click "Edit Rule…".
  2. Stage Deny `pr merge`. The advisory verdict reads "denied".
  3. Review & Sign. The notice names the approval id.
  4. The approval is cancelled, and the next `gh pr merge` is denied.
- [ ] `git status --porcelain macos/build macos/.build` → nothing staged.

---

## Type & Contract Consistency Check

- **MAC prefixes**, defined once in `policy_edit::wire` (T1.4): `PNAVPEDT-C\x01`, `PNAVPEDT-S\x01`, `PNAVPEDT-K\x01`, `PNAVPEDT-Q\x01`, `PNAVPEDT-R\x01`.
  - Used by the daemon (T1.6/T1.7), the client (T1.9) and the integration test client (T1.6+).
  - They differ from `PNAVAUTH-C\x01` / `PNAVAUTH-S\x01` (`vault::format`), checked by `prefixes_distinct_and_terminated` and `pe_auth_client_mac_spliced_into_auth_response_fails`.
  - Swift never sees them.
- **MAC inputs:** `client_mac` / `server_mac` / `K_sess` = `keyed(K_auth, prefix ‖ nonce_s ‖ nonce_c)`; request/reply `mac` = `keyed(K_sess, prefix ‖ u64_be(seq) ‖ body_bytes)`.
  - `body_bytes` are the decoded `body_b64` bytes, verified before JSON parsing (`open_request` / `open_reply`).
  - `seq` starts at 1, increases by exactly 1, and each reply echoes it.
- **Wire variants** (T1.4; tag `type`, snake_case):
  - `ClientMsg`: `policy_edit_auth_init`, `policy_edit_auth_response{nonce_c, client_mac}`, `policy_edit{seq, body_b64, mac}`.
  - `DaemonMsg`: `policy_edit_challenge{nonce_s, salt, kdf_id}`, `policy_edit_auth_ok{server_mac}`, `policy_edit_reply{seq, body_b64, mac}`.
  - Consumers:
    - daemon dispatch (T1.6/T1.7);
    - `policy-stdio` relays frames without parsing them (T1.8);
    - client (T1.9);
    - `approver.sock` keeps rejecting them through its existing `_ =>` arm (unchanged file).
- **Op bodies** (tag `op`, T1.4):
  - `PeRequest::{Read, Preview{base_pair_digest, candidate_b64}, Commit{digest}, Ping}` ↔ `PeReply::{Read{policy_b64, pair_digest, version, stored_counter, signer, secrets, secrets_truncated}, Preview{digest, version, baseline, diff, warnings}, Commit{version, pair_digest}, Pong, Error{code, message}}`.
  - Produced and consumed by T1.6/T1.7 (daemon) and T1.9 (client) only.
- **Error codes:**
  - New `ErrorCode`s (T1.4): `policy_conflict` (T1.5 CLI guard, T1.7 base check, T1.9 client pre-check; handled in T2.4 by automatic reload) and `kdf_pin_mismatch` (T1.9 `check_kdf`; T2.4 pin sheet). `ErrorCode::ALL` = 58; non-deny = 36.
  - `session_expired` is helper-only, defined as `ndjson::SESSION_EXPIRED` (T1.9), emitted by T1.10 and handled by T2.4 (Sign disabled). It is never an `ErrorCode`.
  - Existing codes used:
    - `vault_locked`, `auth_failed`, `invalid_request`, `protocol_violation`, `audit_unavailable`: daemon side;
    - `rate_limited`: as `DaemonMsg::RateLimited`, then the event `error{code:"rate_limited", retry_after_secs}`;
    - `protocol_error`: client digest/version mismatch, or bad JSON after a valid MAC;
    - `policy_invalid`, `policy_signature_invalid`, `policy_rollback`, `tool_not_configured`, `forbidden_env`: daemon/editor validation;
    - `io_error`: `.sig` write and restore;
    - `admin_socket_untrusted`, `daemon_stale_binary`, `daemon_unreachable`: transport;
    - `usage`: bad `--kdf-pin`.
- **Audit:**
  - `policy_edit_auth` (T1.4; `AuditEvent::ALL` = 26; not in `null_mac_allowed`) is written with `auth_fields` (`allowed`, or `denied` + `auth_failed`) by T1.6.
  - Rate-limited attempts reuse `admin_auth` with code `rate_limited` (`rate_limited()` pre-lock, `audit_unlocked` under `state`).
  - A Mac commit writes `policy_sign` with `socket: "policy_edit"` through `commit_policy(…, Some("policy_edit"))` / `policy_fields(…, Some(..))` (T1.5/T1.7). CLI commits pass `None` and omit `socket`.
  - Framing violations are audited by the existing `audit_protocol_violation(shared, "admin", …)`.
- **Daemon state:**
  - `AdminConn { pending_pe_challenge: Option<([u8;32], u64)>, policy_edit: Option<PolicyEditSession> }` (T1.6).
  - `PolicyEditSession { k_sess, next_seq, unlock_epoch, pending: Option<PolicyEditPending { sign: PendingPolicySign, base_pair_digest }> }` (T1.6/T1.7).
  - `PendingPolicySign { …, base_accepted_digest: Option<[u8;32]>, base_counter: u64 }` (T1.5), checked by `check_pending_base` in `policy_sign_confirm` / `policy_commit`.
  - `unlock_epoch` comes from `UnlockedState::unlock_epoch`; the stored counter always comes from `VaultBody::decode(st.body.as_slice())?.counter(..)`.
- **JSON model** (T1.2):
  - Rust `ToolView`, `FixedJson`, `ToolRules`, `ArgRulesJson`, `PresetRulesJson`, `EffectiveJson` ↔ Swift `PolicyToolView`, `FixedFieldsModel`, `ToolRules`, `ArgRulesModel`, `PresetRulesModel`, `EffectiveRulesModel` (T2.1). The field names are identical snake_case keys.
  - `sole_options` / `max_extra_positionals`: `null` means unset; Rust accepts a missing key as `null`, and Swift writes explicit `null`.
  - `home`: `"isolated"` | `"inherit"` (`HomeMode`, both sides). Env values are spelled `secret:<n>` / `literal:<v>` on both sides.
  - `ToolEdit { tool, rules }` (T1.3) ↔ `ToolEditModel` (T2.1).
  - `CheckInput { tool, fixed, rules, argv? }` / `CheckOutput { effective, verdict?, rule?, code?, message? }` (T1.8) ↔ `PolicyCheckInput` / `PolicyCheckResult` (T2.1). `verdict` ∈ `allow` | `approve` | `deny`.
- **NDJSON** (T1.9):
  - Commands `init{password_hex}`, `load`, `preview{base_pair_digest, edits}`, `commit{digest}`.
  - Events `kdf{salt, kdf_id}`, `ready`, `loaded{base_pair_digest, version, stored_counter, signer, tools, secrets, secrets_truncated}`, `preview{digest, version, baseline, diff, warnings}`, `committed{version, pair_digest}`, `error{code, message, retry_after_secs?, salt?, kdf_id?}`.
  - The golden file `vault/tests/fixtures/policy-client.ndjson` is byte-identical to `macos/Tests/PvaultMenuBarTests/Fixtures/policy-client.ndjson`, enforced by the P1 test `swift_fixture_matches_policy_client_ndjson`.
  - The fixture's init line equals `PolicyInitLine.build("fixture-password")` (T2.3). The `loaded.base_pair_digest` of the event equals `PeReply::Read.pair_digest`.
- **KDF pin:**
  - `KdfPin` / `parse_kdf_pin` (T1.4) use the format `<32 lowercase hex>:<decimal id>`, shared by `--kdf-pin` (T1.10), `AppSettings.policyKdfPins` values (T2.3, key `policyKdfPins`, keyed by `sshTarget`) and the `kdf` event pieces (T2.4 joins `salt + ":" + kdf_id`).
  - Release builds accept ids 1 and 2 only (`KdfId::from_byte`).
- **CLI surface:**
  - `pvault policy-stdio` (T1.8): admin peer must be `Trusted`; `StaleBinary` → `daemon_stale_binary`.
  - `pvault policy-client [--ssh TARGET [--remote-bin PATH]] [--kdf-pin SALT_HEX:KDF_ID]` (T1.10): exit 0/1/2.
  - `pvault policy-check` (T1.8): needs no `HOME`; dispatched before `PvPaths::resolve()`.
  - `ssh_args(target, remote_bin, subcommand)` (T1.8) serves both `approver-stdio` and `policy-stdio`, and Swift spawns `["policy-client", "--ssh", t, "--remote-bin", b, ("--kdf-pin", p)?]` (T2.3).
- **Limits and constants:**
  - Wire and policy: `MAX_FRAME_LEN = 1_048_576` (frame + reply-fit check), `MAX_GLOBAL_POLICY_LEN = 262_144` (daemon and client), `MAX_SECRET_NAMES = 4096`.
  - Editor: `MAX_TOOL_EDITS = 64`, `MAX_RENDERED_LINE = 120`.
  - Client timing: `KEEPALIVE_SECS = 10`, `SESSION_MAX_SECS = 300` (Swift disables Sign at 300 s), `REPLY_DEADLINE_SECS = 30` (matches `DEFAULT_IO_TIMEOUT`), `MAX_COMMAND_LINE = 1 MiB`, `AUTH_FAILURE_THRESHOLD = 5`.
  - Swift: `PasswordCache.ttl = 600` s, Effective-panel debounce 300 ms, window minimum 900×600, promote prefix length `1...min(8, n)` with default `min(2, n)`.
  - Test overrides: `PVAULT_TEST_PE_KEEPALIVE_MS`, `PVAULT_TEST_PE_SESSION_MAX_MS` (only under `cfg(any(test, feature = "insecure-test-kdf"))`), and the existing `PVAULT_TEST_FRAME_TIMEOUT_MS`.
- **Swift ↔ Swift:**
  - `PasswordCache.WipeReason` (T2.2) is consumed by `PolicyEditorModel.handleWipe` (T2.4).
  - `PolicyClientRunning` / `PolicyChecking` (T2.3) have fakes in `DraftMergeTests` (T2.4).
  - `TouchIDAuthorizing` / `SystemTouchID` (T2.3) use `TouchIDGate.rulesUnavailableMessage`.
  - `PromoteRequest` / `PromoteTarget` / `PromotePlanner` (T3.1) are used by `PromoteSheet` and `AppModel.openPolicyEditor(promote:)` (T3.2).
  - `ApprovalView.hasTruncationSuffix` and `isDaemonTruncated` (existing `Models.swift`) back the promote truncation checks.
- **Strings shown verbatim across tasks:**
  - `"Touch ID unavailable — disable the setting to edit rules"` (T2.3/T2.4).
  - `"Signing cancels all pending approvals (N visible here); agents must retry."` (T2.5) + `"This includes approval <ID>."` (T3.2).
  - `"Discard unsaved changes?"` (T2.5).
  - `"Require Touch ID (approve, read and sign rules)"` (T2.5).
  - `"preview exceeds IPC frame limit; edit policy.toml by hand"` (T1.7).
  - `"the global policy changed since it was loaded; reload"` (T1.7/T1.9).
  - `"connection error (unauthenticated): …"` (T1.9).
- **Spec gaps found while planning, and how v1.0 resolves them:**
  1. The spec writes `st.body.counter(scope)`. `UnlockedState::body` is a `LockedBuf`, so every counter read uses `VaultBody::decode(st.body.as_slice())?.counter(..)`, as `prepare_policy_sign` already does (T1.5–T1.7).
  2. The spec says the moved TOML helpers keep "their existing tests". `commands::tool::tests` has none that exercise only moved helpers (they test `render_tool_tables`, `remove_tool_tables`, …, and stay put). T1.1 adds five characterization tests in `toml_lines` and requires the lib test count to be `N_lib + 6`.
  3. The `fixed` object in the spec JSON has no named type. The plan names it `FixedJson` (Rust) / `FixedFieldsModel` (Swift). The spec's Swift list also lacks a command type; the plan adds `PolicyClientCommand` (without `init`, which is always built in a zeroed byte buffer), `ToolEditModel` and `PolicyCheckInput` inside the listed `PolicyModels.swift`.
  4. Swift `JSONEncoder` key order differs from serde field order, so "ToolRules encodes to the fixture's command lines" is checked as JSON-object equality. Only the init line, which is built by hand, is compared byte for byte.
  5. Synthesized Swift `Encodable` omits `nil`. `ArgRulesModel` therefore writes explicit `null`, and Rust's `ArgRulesJson` / `FixedJson` also accept missing optional keys.
  6. The byte-identity test for `policy-client.ndjson` is a P1 integration test (spec §Tests), so the Swift fixture copy is created in P1 (T1.9), not P2.
  7. The spec lists five Swift test classes. Settings pin persistence and editor state-machine tests go into `DraftMergeTests` (the `PolicyEditorModel` test class) instead of a sixth file.
  8. The spec lists `PromoteRequest` in `PolicyModels.swift` without a phase. It lands in P3 (T3.1), and P2's "Rules…" path uses `openPolicyEditor()` until T3.2 changes it to `openPolicyEditor(promote:)`.
  9. `commands::approver::die` is made `pub(crate)` and reused by `policy-stdio` (T1.8), so no duplicate helper is needed.
  10. `check_pending_base` treats `accepted` changing from `None` to `Some` as a conflict (fail closed). `auth_unlock` already verifies the global policy, so a valid policy is accepted before any CLI `policy_sign`.
  11. Spec §Tests lists "a digest mismatch returned by a mock daemon holding `K_auth`" under integration tests. The plan implements it as a `policy_edit::client` unit test over `UnixStream::pair()` (T1.9), because a mock daemon cannot sit behind the real `admin.sock` peer check.
  12. The oversized-preview integration test (T1.7) needs a diff above 1 MiB from a ≤ 256 KiB policy. Raw TAB tokens grow about 8× (`esc` → JSON escape → Base64, on both the old and new side), which makes the case reachable without a test-only frame limit.
  13. T1.6 splits daemon session work from T1.7. Its only transitional code is a fail-closed `_ =>` op arm that answers `invalid_request` and is removed in T1.7.
  14. Splitting `validate_tool_lexical` out of `validate_tool` moves the canonical-exec check after the lexical checks. Only the error reported for a rule with several defects can change; codes and messages are unchanged.
