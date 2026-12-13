# Audit Policy Fixes Implementation Plan v1.0

**Date:** 2026-12-12 (synced with hill-climbed spec on 2026-12-13)
**Status:** approved
**Spec:** ./spec.md
**Goal:** Close the policy-level audit findings V-12, V-03, V-01 (part 1) and V-05, and make the README, the HTML explainer, doctor's opening statement / `mode_h_boundary` check and the `deny_shell_meta` doc comments say only what the code enforces.
**Architecture:** P1 adds `wrangler pages dev` to the Wrangler approval list and a new `ModeCRules::extra_deny_prefixes` field that `effective_rules` unions into `deny_prefixes` on Mode C sockets (Wrangler `deploy` / `publish` / `dev` / `versions upload` / `pages dev`, AWS `cloudformation package`). P2 makes `evaluate` step 5 refuse a `home = "inherit"` tool on a Mode C socket with `mode_unsupported`, and adds the doctor check `mode_c_home_inherit`. P3 routes `sign_flow` through a new `write_signed_pair`, which reuses the daemon's `write_policy_pair` (restore on `.sig` failure); P4 and P5 are text only.
**Tech Stack:** Rust 1.88 workspace, crate `pentimento-agent-vault` (`serde`, `toml`, `blake3`, `rustix`; dev: `tempfile`). No new dependency, no C, no `unsafe` outside `vault/src/sys.rs`. Docs: Markdown and the static HTML explainer. No Swift change.

> For agentic workers: implement task-by-task. Checkbox syntax for tracking.

---

## Conventions

- **Orchestrator:**
  - It runs the tasks one at a time, in plan order. It pastes the full text of one task into a fresh implementer.
  - It commits after checking each task's diff. Implementers never run `git commit`, `git push` or any branch command.
  - It runs every `[gate]` task itself. Nothing after a gate starts until the gate passes.
- **Commands** run from the repo root `/wrk/dev/agent-vault`, exactly as written.
- **Line numbers** were read from the code on 2026-12-12 and may drift by a few lines. Find code by the symbol names given.
- **Red signals:**
  - "FAIL (compile)" means an `error[E…]` from `rustc` caused by the new test code (unknown field, unknown function).
  - "FAIL (assert)" means a test panics on an assertion or an `unwrap`/`unwrap_err`.
- **Regression tasks:** T1.3, T2.3 and T3.1 have no red step. Each one says why.

---

## File Map

Matches the spec's `## File-level changes` table one to one. No other file is created or modified.

### Modify

| Path | Phase | Tasks |
|---|---|---|
| `vault/src/policy/presets.rs` | P1 | T1.1 (`pages dev` approval, `ModeCRules::extra_deny_prefixes`, `mode_c_rules`, two tests) |
| `vault/src/policy/eval.rs` | P1, P2, P4 | T1.2 (union in `effective_rules`, `arg_rules_table`, `merge_nested_intersects_allows_unions_denies`), T2.1 (step 5 home check, `mode_c_refuses_inherit_home`), T4.1 (doc comments) |
| `vault/src/policy/schema.rs` | P4 | T4.1 (doc comment on `ArgRules::deny_shell_meta`) |
| `vault/src/commands/doctor.rs` | P2, P4 | T2.2 (`check_mode_c_home_inherit`, order test, `mode_c_home_inherit_warned`), T4.2 (`MODE_H_STATEMENT`, `check_mode_h`, `statement_printed_first`) |
| `vault/src/commands/policy.rs` | P3 | T3.2 (`write_signed_pair`, `sign_flow` + doc comment, three tests) |
| `vault/src/daemon/policy_edit.rs` | P3 | T3.1 (`write_policy_pair` doc comment and messages) |
| `vault/tests/named_socket.rs` | P1, P2 | T1.3 (`wrangler_mode_c_deploy_denied`, `aws_mode_c_cloudformation_package_denied`), T2.3 (`home_inherit_tool_refused_on_named_socket`) |
| `README.md` | P4 | T4.3 (lines 10, 25, 27, 46, 89, 236, 297) |
| `docs/pvault-how-it-works.html` | P4 | T4.4 (lines 861, 866) |
| `docs/security-audit-2026-12-11.md` | P5 | T5.1 (new section 7). **Untracked at baseline** (`?? docs/security-audit-2026-12-11.md`); the orchestrator decides whether to add it to git. |

### Create

None. (This plan file is the only new file.)

### Out of scope (must NOT be edited)

- `Cargo.toml`, `Cargo.lock`, `vault/Cargo.toml`, `core/Cargo.toml`, `telegram/Cargo.toml` (no new dependency, spec Goal 8).
- `vault/src/ipc/**` (`DenyCode`, wire protocol), `vault/src/daemon/{agent,approval,exec,admin}.rs`, `vault/src/policy/sign.rs`, `vault/src/fs_io.rs`, `vault/src/sys.rs`.
- `vault/src/commands/{tool,approver}.rs` (they keep calling `sign_flow` unchanged).
- `vault/src/policy_edit/**`, `vault/tests/fixtures/**`, every `vault/tests/*.rs` other than `named_socket.rs` (`policy_signing.rs` must pass unchanged).
- `macos/**`, `telegram/**`, `core/**`, all other files under `docs/`.
- README lines 103 and 164 (`--tools gh,glab` examples) and the `glab` walkthrough in the HTML explainer (`:687-1117`) stay.

---

## Baseline

### T0.1 — Baseline sanity check [gate]

**Files:** none (orchestrator, read-only).

- [ ] `git status --porcelain` shows no tracked changes; the only untracked paths are `docs/security-audit-2026-12-11.md` and (unless already committed) `plans/2026-12-12-audit-policy-fixes/`. (At plan time HEAD was `e866fdf`.) **Record `BASE=$(git rev-parse HEAD)`.**
- [ ] `cargo fmt --all -- --check` → exit 0.
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings` → exit 0.
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` → exit 0.
- [ ] `cargo test` (root default members `core`, `vault`) → every `test result: ok.`
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf` → every target `test result: ok.`, including `--test named_socket` and `--test policy_signing`.
- [ ] `CC=/bin/false cargo build -p pentimento-agent-vault` → exit 0.
- [ ] **Red baseline → STOP and report** the failing command and its output. Do not fix unrelated failures.

---

## Phase P1 — Wrangler and AWS preset rules

### T1.1 — Wrangler `pages dev` approval and `ModeCRules::extra_deny_prefixes` [heavy]

**Files:**
- Modify: `vault/src/policy/presets.rs`
- Test: `vault/src/policy/presets.rs` (`mod tests`: `preset_tables_match_spec`, `mode_c_rules_gh_and_aws`)

**Context (read before editing):**
- `static WRANGLER: Preset` (around lines 134-182). Its `approve_prefixes` (around lines 156-166) is: `deploy`, `publish`, `delete`, `secret`, `versions deploy`, `versions upload`, `pages deploy`, `pages functions`, `dev`.
- `pub struct ModeCRules` (around lines 350-357) has `extra_deny_options`, `extra_approve_prefixes`, `immutable_env`, `required_static_env`. It derives `Debug, Clone, Default, PartialEq, Eq`.
- `pub fn mode_c_rules(name: PresetName, allow_git_workspace: bool) -> ModeCRules` (around lines 359-385). Today `Wrangler | Psql | Stripe` return `ModeCRules::default()`, and `Aws` sets only `extra_deny_options: vec!["--recursive", "--follow-symlinks"]`.
- Test helpers in `mod tests`: `toks(&[&[&str]]) -> Vec<Vec<String>>` and `v(&[&str]) -> Vec<Vec<String>>` (splits each word on spaces).

**Interfaces / Contracts:**
- In `WRANGLER.approve_prefixes`, insert `&["pages", "dev"],` right after `&["pages", "functions"],`. The full list becomes, in order: `deploy`, `publish`, `delete`, `secret`, `versions deploy`, `versions upload`, `pages deploy`, `pages functions`, `pages dev`, `dev`. Change nothing else in `WRANGLER` (`allow_prefixes` keeps `pages`).
- `ModeCRules` gains one field, second in declaration order:
  ```rust
  pub extra_deny_prefixes: Vec<Vec<&'static str>>,
  ```
  Final field order: `extra_deny_options`, `extra_deny_prefixes`, `extra_approve_prefixes`, `immutable_env`, `required_static_env`. Give it a one-line doc comment: ``/// Command prefixes denied on a Mode C socket (unioned into `deny_prefixes`).``
- `mode_c_rules` after the change:

  | Preset | `extra_deny_prefixes` | Other fields |
  |---|---|---|
  | `Gh` (either flag) | empty | unchanged |
  | `Wrangler` (either flag) | `vec![vec!["deploy"], vec!["publish"], vec!["dev"], vec!["versions", "upload"], vec!["pages", "dev"]]` | default |
  | `Aws` (either flag) | `vec![vec!["cloudformation", "package"]]` | `extra_deny_options: vec!["--recursive", "--follow-symlinks"]` (unchanged) |
  | `Psql`, `Stripe` | empty | `ModeCRules::default()` |

  The last match arm becomes `PresetName::Psql | PresetName::Stripe => ModeCRules::default()`. `allow_git_workspace` still affects only `gh`.

**Steps:**
- [ ] Update the tests first:
  - `preset_tables_match_spec`: the `toks(wr.approve_prefixes)` expectation becomes
    `v(&["deploy", "publish", "delete", "secret", "versions deploy", "versions upload", "pages deploy", "pages functions", "pages dev", "dev"])`.
  - `mode_c_rules_gh_and_aws`:
    - `gh` (flag `false`): add `assert!(gh.extra_deny_prefixes.is_empty());`.
    - `ghw` (flag `true`): add `assert!(ghw.extra_deny_prefixes.is_empty());`.
    - Inside `for flag in [false, true]`:
      - AWS: add `assert_eq!(aws.extra_deny_prefixes, vec![vec!["cloudformation", "package"]]);`. Keep the existing AWS assertions.
      - Wrangler: `assert_eq!(mode_c_rules(PresetName::Wrangler, flag), ModeCRules { extra_deny_prefixes: vec![vec!["deploy"], vec!["publish"], vec!["dev"], vec!["versions", "upload"], vec!["pages", "dev"]], ..ModeCRules::default() });` (the five prefixes in this order, and no other Mode C field).
      - The default loop `for other in [PresetName::Wrangler, PresetName::Psql, PresetName::Stripe]` becomes `for other in [PresetName::Psql, PresetName::Stripe]`.
- [ ] Run `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib policy::presets::tests` → expect **FAIL (compile)**: ``error[E0609]: no field `extra_deny_prefixes` on type `ModeCRules` `` (or `E0560` for the struct literal).
- [ ] Implement the contracts above.
- [ ] Run `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib policy::presets::tests` → `test result: ok.`, 0 failed. `preset_tables_match_spec` and `mode_c_rules_gh_and_aws` pass.
- [ ] Run `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib policy::eval::tests` → `test result: ok.`, 0 failed (no existing eval row depends on `pages dev`).
- [ ] Run `cargo fmt --all` then `cargo fmt --all -- --check` → exit 0.
- [ ] Run `cargo clippy -p pentimento-agent-vault --all-targets --all-features -- -D warnings` → exit 0.

**Constraints:** edit only the file listed above. No new dependency. No `unsafe`. Clippy runs with `-D warnings`. `CC=/bin/false cargo build -p pentimento-agent-vault` must keep passing. Do not commit.

### T1.2 — Union Mode C deny prefixes in `effective_rules`; argument-table and merge tests [heavy]

**Files:**
- Modify: `vault/src/policy/eval.rs`
- Test: `vault/src/policy/eval.rs` (`mod tests`: `arg_rules_table`, `merge_nested_intersects_allows_unions_denies`)

**Context (read before editing):**
- `vault/src/policy/presets.rs` already has `ModeCRules::extra_deny_prefixes: Vec<Vec<&'static str>>`. On a Mode C socket, `mode_c_rules(Wrangler, _)` returns `deploy`, `publish`, `dev`, `versions upload`, `pages dev` there, and `mode_c_rules(Aws, _)` returns `cloudformation package`. The Wrangler preset's `approve_prefixes` already contains `pages dev` (right after `pages functions`, before `dev`). Do not edit `presets.rs`.
- `pub fn effective_rules(tool, rule, mode, manifests)` (around lines 449-565). Its Mode C block (around lines 498-512) starts with `if let (ModeKind::ContainerC, Some(name)) = (mode, rule.preset) {`, calls `let c = mode_c_rules(name, rule.allow_git_workspace);`, then unions `extra_deny_options` into `r.deny_options` and `extra_approve_prefixes` into `r.approve_prefixes`. Private helpers `union_into` and `owned_strs` exist in the same file.
- `check_args` (around lines 732-871) checks `deny_prefixes` before any approval rule, with `prefix_matches` on the leading path and `anchored_subseq_matches` on the positional sequence. A deny message is `format!("deny_prefixes: {}", dp.join(" "))`; an approval is `format!("approve_prefix: {}", ap.join(" "))`.
- Test helpers in `mod tests`: `s(&[&str]) -> Vec<String>`, `argv(&[&str]) -> Vec<String>`, `tool_rule(Option<PresetName>) -> ToolRule`, `preset_rules(PresetName, ModeKind) -> EffectiveRules`. `arg_rules_table` (around lines 2637-3088) builds `let table: Vec<(&str, &EffectiveRules, Vec<String>, Want)>`; `Want` is `Allow`, `Approve(&'static str)` or `Deny(DenyCode, &'static str)`, and a `Deny` row passes when the code matches and the message **contains** the string. Inside the test, `use ModeKind::{ContainerC, HostH}; use PresetName::{Aws, Gh, Psql, Stripe, Wrangler};` are in scope, and `aws_h`, `aws_c` and `wrangler` (Mode H) already exist.

**Interfaces / Contracts:**
- In the Mode C block of `effective_rules`, next to the `extra_deny_options` union, add:
  ```rust
  let deny: Vec<Vec<String>> = c.extra_deny_prefixes.iter().map(|p| owned_strs(p)).collect();
  union_into(&mut r.deny_prefixes, &deny);
  ```
  Nothing else changes. Deny prefixes are a union and manifests only add to them, so neither a manifest nor a global `[tools.X.args]` can remove a Mode C deny.
- Resulting `deny_prefixes` for a Wrangler tool with empty global args: Mode H `login`, `logout`, `config`; Mode C `login`, `logout`, `config`, `deploy`, `publish`, `dev`, `versions upload`, `pages dev`.

**Steps:**
- [ ] In `arg_rules_table`, right after `let wrangler = preset_rules(Wrangler, HostH);`, add `let wrangler_c = preset_rules(Wrangler, ContainerC);`.
- [ ] Add these rows to `table`, right after the existing `"gh H run download 1"` row (end of the `// Mode C extras vs Mode H.` block), under a comment `// Wrangler / AWS Mode C deny prefixes.` Keep the existing `"wrangler versions upload"` Mode H row unchanged.

  | Row name | Rules | argv | Want |
  |---|---|---|---|
  | `wrangler H pages dev -- ./x.sh` | `&wrangler` | `["pages", "dev", "--", "./x.sh"]` | `Approve("approve_prefix: pages dev")` |
  | `wrangler C pages dev -- ./x.sh` | `&wrangler_c` | `["pages", "dev", "--", "./x.sh"]` | `Deny(ArgDenied, "deny_prefixes: pages dev")` |
  | `wrangler H pages --port 8788 dev` | `&wrangler` | `["pages", "--port", "8788", "dev"]` | `Approve("approve_prefix: pages dev")` |
  | `wrangler C pages --port 8788 dev` | `&wrangler_c` | `["pages", "--port", "8788", "dev"]` | `Deny(ArgDenied, "deny_prefixes: pages dev")` |
  | `wrangler H deploy` | `&wrangler` | `["deploy"]` | `Approve("approve_prefix: deploy")` |
  | `wrangler C deploy` | `&wrangler_c` | `["deploy"]` | `Deny(ArgDenied, "deny_prefixes: deploy")` |
  | `wrangler H publish` | `&wrangler` | `["publish"]` | `Approve("approve_prefix: publish")` |
  | `wrangler C publish` | `&wrangler_c` | `["publish"]` | `Deny(ArgDenied, "deny_prefixes: publish")` |
  | `wrangler H dev` | `&wrangler` | `["dev"]` | `Approve("approve_prefix: dev")` |
  | `wrangler C dev` | `&wrangler_c` | `["dev"]` | `Deny(ArgDenied, "deny_prefixes: dev")` |
  | `wrangler C versions upload` | `&wrangler_c` | `["versions", "upload"]` | `Deny(ArgDenied, "deny_prefixes: versions upload")` |
  | `wrangler H versions --dry-run upload` | `&wrangler` | `["versions", "--dry-run", "upload"]` | `Approve("approve_prefix: versions upload")` |
  | `wrangler C versions --dry-run upload` | `&wrangler_c` | `["versions", "--dry-run", "upload"]` | `Deny(ArgDenied, "deny_prefixes: versions upload")` |
  | `wrangler H versions deploy` | `&wrangler` | `["versions", "deploy"]` | `Approve("approve_prefix: versions deploy")` |
  | `wrangler C versions deploy` | `&wrangler_c` | `["versions", "deploy"]` | `Approve("approve_prefix: versions deploy")` |
  | `wrangler H versions deploy --message upload` | `&wrangler` | `["versions", "deploy", "--message", "upload"]` | `Approve("approve_prefix: versions deploy")` |
  | `wrangler C versions deploy --message upload` | `&wrangler_c` | `["versions", "deploy", "--message", "upload"]` | `Deny(ArgDenied, "deny_prefixes: versions upload")` |
  | `wrangler H versions deploy --message=upload` | `&wrangler` | `["versions", "deploy", "--message=upload"]` | `Approve("approve_prefix: versions deploy")` |
  | `wrangler C versions deploy --message=upload` | `&wrangler_c` | `["versions", "deploy", "--message=upload"]` | `Approve("approve_prefix: versions deploy")` |
  | `wrangler H deployments list` | `&wrangler` | `["deployments", "list"]` | `Allow` |
  | `wrangler C deployments list` | `&wrangler_c` | `["deployments", "list"]` | `Allow` |
  | `wrangler H types` | `&wrangler` | `["types"]` | `Deny(ArgDenied, "allow_prefixes")` |
  | `wrangler C types` | `&wrangler_c` | `["types"]` | `Deny(ArgDenied, "allow_prefixes")` |
  | `wrangler H pages deploy dist` | `&wrangler` | `["pages", "deploy", "dist"]` | `Approve("approve_prefix: pages deploy")` |
  | `wrangler C pages deploy dist` | `&wrangler_c` | `["pages", "deploy", "dist"]` | `Approve("approve_prefix: pages deploy")` |
  | `wrangler H pages deploy dist --branch dev` | `&wrangler` | `["pages", "deploy", "dist", "--branch", "dev"]` | `Approve("approve_prefix: pages deploy")` |
  | `wrangler C pages deploy dist --branch dev` | `&wrangler_c` | `["pages", "deploy", "dist", "--branch", "dev"]` | `Deny(ArgDenied, "deny_prefixes: pages dev")` |
  | `wrangler H pages deploy dist --branch=dev` | `&wrangler` | `["pages", "deploy", "dist", "--branch=dev"]` | `Approve("approve_prefix: pages deploy")` |
  | `wrangler C pages deploy dist --branch=dev` | `&wrangler_c` | `["pages", "deploy", "dist", "--branch=dev"]` | `Approve("approve_prefix: pages deploy")` |
  | `wrangler H pages project create dev` | `&wrangler` | `["pages", "project", "create", "dev"]` | `Approve("approve_prefix: pages dev")` |
  | `wrangler C pages project create dev` | `&wrangler_c` | `["pages", "project", "create", "dev"]` | `Deny(ArgDenied, "deny_prefixes: pages dev")` |
  | `wrangler H pages functions build` | `&wrangler` | `["pages", "functions", "build"]` | `Approve("approve_prefix: pages functions")` |
  | `wrangler C pages functions build` | `&wrangler_c` | `["pages", "functions", "build"]` | `Approve("approve_prefix: pages functions")` |
  | `aws H cloudformation package` | `&aws_h` | `["cloudformation", "package", "--template-file", "t.yaml", "--s3-bucket", "b"]` | `Allow` |
  | `aws C cloudformation package` | `&aws_c` | `["cloudformation", "package", "--template-file", "t.yaml", "--s3-bucket", "b"]` | `Deny(ArgDenied, "deny_prefixes: cloudformation package")` |
  | `aws H cloudformation --region us-east-1 package` | `&aws_h` | `["cloudformation", "--region", "us-east-1", "package", "--template-file", "t.yaml", "--s3-bucket", "b"]` | `Allow` |
  | `aws C cloudformation --region us-east-1 package` | `&aws_c` | `["cloudformation", "--region", "us-east-1", "package", "--template-file", "t.yaml", "--s3-bucket", "b"]` | `Deny(ArgDenied, "deny_prefixes: cloudformation package")` |
  | `aws H cloudformation describe-stacks` | `&aws_h` | `["cloudformation", "describe-stacks"]` | `Allow` |
  | `aws C cloudformation describe-stacks` | `&aws_c` | `["cloudformation", "describe-stacks"]` | `Allow` |
  | `aws H cloudformation describe-stacks --stack-name package` | `&aws_h` | `["cloudformation", "describe-stacks", "--stack-name", "package"]` | `Allow` |
  | `aws C cloudformation describe-stacks --stack-name package` | `&aws_c` | `["cloudformation", "describe-stacks", "--stack-name", "package"]` | `Deny(ArgDenied, "deny_prefixes: cloudformation package")` |

  Write each argv with the existing `argv(&[...])` helper.
- [ ] In `merge_nested_intersects_allows_unions_denies`, after the existing gh Mode H / Mode C preset assertions, add:
  - `let wr = tool_rule(Some(PresetName::Wrangler));`, `let wh = effective_rules("wrangler", &wr, ModeKind::HostH, &[]).unwrap();`, `let wc = effective_rules("wrangler", &wr, ModeKind::ContainerC, &[]).unwrap();`.
  - `assert!(wc.deny_prefixes.contains(&s(&["deploy"])));` and `assert!(!wh.deny_prefixes.contains(&s(&["deploy"])));`.
  - `assert_eq!(wh.deny_prefixes, vec![s(&["login"]), s(&["logout"]), s(&["config"])]);`
  - `assert_eq!(wc.deny_prefixes, vec![s(&["login"]), s(&["logout"]), s(&["config"]), s(&["deploy"]), s(&["publish"]), s(&["dev"]), s(&["versions", "upload"]), s(&["pages", "dev"])]);`
  - Manifest-cannot-lift assertion: construct a `ManifestToolRule` with `args.allow_prefixes = vec![s(&["deploy"])]` and `args.approve_prefixes = vec![s(&["deploy"])]`; call `let wc_m = effective_rules("wrangler", &wr, ModeKind::ContainerC, &[(PathBuf::from("/w"), &m_wr)]).unwrap();`; assert `wc_m.deny_prefixes.contains(&s(&["deploy"]))` and `check_args(&wc_m, &argv(&["deploy"])).unwrap_err().code == DenyCode::ArgDenied`.
- [ ] Run `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib policy::eval::tests::arg_rules_table` → expect **FAIL (assert)**: a panic like `wrangler C pages dev -- ./x.sh: want Deny(ArgDenied, "deny_prefixes: pages dev"), got Ok(…)`.
- [ ] Run `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib policy::eval::tests::merge_nested_intersects_allows_unions_denies` → expect **FAIL (assert)** on the new Mode C assertions.
- [ ] Implement the contract (the two-line union).
- [ ] Run the two commands above again → each `test result: ok. 1 passed; 0 failed`.
- [ ] Run `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib policy::` → `test result: ok.`, 0 failed.
- [ ] Run `cargo fmt --all` then `cargo fmt --all -- --check` → exit 0.
- [ ] Run `cargo clippy -p pentimento-agent-vault --all-targets --all-features -- -D warnings` → exit 0.

**Constraints:** edit only the file listed above. No new dependency. No `unsafe`. No new `DenyCode`: Mode C denials use the existing `arg_denied`. Clippy runs with `-D warnings`. `CC=/bin/false cargo build -p pentimento-agent-vault` must keep passing. Do not commit.

### T1.3 — Integration tests `wrangler_mode_c_deploy_denied` and `aws_mode_c_cloudformation_package_denied` [heavy]

**Files:**
- Modify (test only): `vault/tests/named_socket.rs`

**Context (read before editing):**
- This integration target needs the feature: run it as `cargo test -p pentimento-agent-vault --features insecure-test-kdf --test named_socket <filter>`.
- Harness in the same file: `setup() -> Setup` (fields `admin`, `daemon`, `project`, `root`; it starts a daemon with the `box` named socket whose tools are `fake`, `gh`, `aws`; `aws` has `preset = "aws"`, policy version 2). `policy_text(root, version, with_socket) -> String`, `tool_copy(root, name)`, `tool_section(name, exec, extra)`, `commit_global(root, &mut admin, text)`, `raw_exec(&s.root, tool, &argv, "/workspace") -> Outcome`. `enum Outcome { Denied(DenyCode, String), Exited { code, stdout, stderr } }`. `dump(Outcome) -> serde_json::Value` asserts a successful exec of the fake tool and parses its JSON dump (field `argv`).
- Existing neighbour: `aws_mode_c_recursive_denied` (around lines 912-928).
- On a Mode C socket the Wrangler and AWS presets already deny `wrangler deploy` and `aws cloudformation package` with `arg_denied` (implemented before this task in `vault/src/policy/`). These tests pin both end to end. **They are expected to PASS on their first run.** If either fails, stop and report the output; do not edit any file under `vault/src`.

**Interfaces / Contracts:**
- New `#[test] fn wrangler_mode_c_deploy_denied()`, placed right after `aws_mode_c_recursive_denied`:
  - `let mut s = setup();`
  - Build a version 3 policy from `policy_text(&s.root, 3, true)`: replace `tools = ["fake", "gh", "aws"]` with `tools = ["fake", "gh", "aws", "wrangler"]` (assert replacement occurred) and append `tool_section("wrangler", &tool_copy(&s.root, "wrangler"), "preset = \"wrangler\"\n")`.
  - `commit_global(&s.root, &mut s.admin, &text);`
  - `raw_exec(&s.root, "wrangler", &["deploy"], "/workspace")` must be `Outcome::Denied(code, msg)` with `code == DenyCode::ArgDenied` and `msg.contains("deny_prefixes: deploy")`. Any other outcome panics with `expected arg_denied, got {other:?}`.
  - `let d = dump(raw_exec(&s.root, "wrangler", &["deployments", "list"], "/workspace"));` and `assert_eq!(d["argv"], serde_json::json!(["deployments", "list"]));`.
- New `#[test] fn aws_mode_c_cloudformation_package_denied()`, placed right after `wrangler_mode_c_deploy_denied`:
  - `let s = setup();`
  - `raw_exec(&s.root, "aws", &["cloudformation", "package", "--template-file", "t.yaml", "--s3-bucket", "b"], "/workspace")` must be `Outcome::Denied(code, msg)` with `code == DenyCode::ArgDenied` and `msg.contains("deny_prefixes: cloudformation package")`. Any other outcome panics with `expected arg_denied, got {other:?}`.
  - `let d = dump(raw_exec(&s.root, "aws", &["cloudformation", "describe-stacks"], "/workspace"));` and `assert_eq!(d["argv"], serde_json::json!(["cloudformation", "describe-stacks"]));`.

**Steps:**
- [ ] Write both tests.
- [ ] Run `cargo test -p pentimento-agent-vault --features insecure-test-kdf --test named_socket mode_c_` → `test result: ok.`, 0 failed (`aws_mode_c_recursive_denied`, `wrangler_mode_c_deploy_denied`, `aws_mode_c_cloudformation_package_denied` all pass).
- [ ] Run `cargo fmt --all` then `cargo fmt --all -- --check` → exit 0.
- [ ] Run `cargo clippy -p pentimento-agent-vault --all-targets --all-features -- -D warnings` → exit 0.

**Constraints:** edit only `vault/tests/named_socket.rs`. No new helper functions (an unused helper is a `dead_code` error under `-D warnings`). No new dependency. Do not commit.

### T1.4 — Phase P1 gate [gate]

**Files:** none (orchestrator).

- [ ] `cargo fmt --all -- --check` → exit 0.
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings` → exit 0.
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` → exit 0.
- [ ] `cargo test` → every `test result: ok.`
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf` → every target `test result: ok.`
- [ ] `CC=/bin/false cargo build -p pentimento-agent-vault` → exit 0.
- [ ] `git diff --quiet $BASE -- Cargo.toml Cargo.lock vault/Cargo.toml core/Cargo.toml telegram/Cargo.toml` → exit 0 (no new dependency).
- [ ] `git diff $BASE -- vault/src | grep -nE '^\+.*\bunsafe\b'` → no output.
- [ ] `git diff --quiet $BASE -- vault/src/ipc macos telegram core` → exit 0 (no wire, deny-code or client change).
- [ ] `git diff --name-only $BASE` → only `vault/src/policy/presets.rs`, `vault/src/policy/eval.rs`, `vault/tests/named_socket.rs` (plus `plans/…` if committed).
- [ ] The named tests pass in the output above: `preset_tables_match_spec`, `mode_c_rules_gh_and_aws`, `arg_rules_table`, `merge_nested_intersects_allows_unions_denies`, `wrangler_mode_c_deploy_denied`, `aws_mode_c_cloudformation_package_denied`.

---

## Phase P2 — Mode C refuses `home = "inherit"`

### T2.1 — `evaluate` step 5 refuses `home = "inherit"` on a Mode C socket [heavy]

**Files:**
- Modify: `vault/src/policy/eval.rs`
- Test: `vault/src/policy/eval.rs` (`mod tests`: new `mode_c_refuses_inherit_home`)

**Context (read before editing):**
- Imports at the top of `eval.rs` (around lines 27-30): `use crate::policy::schema::{effective_allow_prefixes, effective_sole_options, parse_project_manifest, EnvValue, GlobalPolicy, ManifestToolRule, ProjectManifest, ToolRule, MAX_MANIFEST_LEN};`. `HomeMode` (`Isolated` default, `Inherit`) lives in `crate::policy::schema` and is not imported yet in the non-test code. The test module already imports it.
- `pub fn evaluate(req: &ExecRequest, env: &EvalEnv<'_>) -> Result<ExecPlan, Denial>` (around lines 1529-1665). `mode: ModeKind` is computed in step 3 (`SocketScope::Host` → `HostH`, `SocketScope::Named { .. }` → `ContainerC`). Step 5 (comment `// Step 5: tool, mode, workspaces.`, around lines 1596-1622) looks up `rule`, then returns `ModeUnsupported` when `rule.mode != ExecMode::BrokeredExec`, then checks the `workspaces` globs (`WorkspaceNotAllowed`).
- `vault/src/daemon/approval.rs` `reverify_after_approval` calls `evaluate` again after the human decides, so the new check also runs after approval. Do not edit that file.
- Test helpers in `mod tests` (around lines 3689-3814): `eval_fx() -> EvalFx` (fields `ws`, `home`, …), `eval_global() -> GlobalPolicy` (tools `gh` with preset gh, `psql` with preset psql and full static PG env; both `home = Isolated`), `req(tool, &argv, cwd) -> ExecRequest`, `named(&f, &["gh"]) -> SocketScope` (socket `box`, `container_root` `/workspace`), `run_eval(&f, &scope, None, &g, &[], &r)`, `eval_h(&f, &g, &r)` (host socket, peer cwd = `r.cwd`), `code(Result) -> DenyCode`, `lit_env(&[(k, v)])`, `ps(&Path) -> &str`. Neighbour test: `gh_mode_c_requires_gh_repo_and_immutable_git_dir` (around lines 4102-4147); a `gh` tool on a named socket needs `env` `GH_REPO` as a non-empty literal.

**Interfaces / Contracts:**
- Add `HomeMode` to the `crate::policy::schema` import list.
- In step 5, right after the `brokered_exec` check and before the `workspaces` check:
  ```rust
  if mode == ModeKind::ContainerC && rule.home == HomeMode::Inherit {
      return Err(Denial::new(DenyCode::ModeUnsupported, format!("tool '{}' has home = \"inherit\", which is not allowed on an agent socket", req.tool)));
  }
  ```
  The message is exactly `tool '<tool>' has home = "inherit", which is not allowed on an agent socket`. Update the step comment to `// Step 5: tool, mode, Mode C home, workspaces.`
- Order is unchanged otherwise: a tool not on the named socket still gets `ToolNotConfigured` (step 2) first. Mode H never runs this check.

**Steps:**
- [ ] Add `#[test] fn mode_c_refuses_inherit_home()` right after `gh_mode_c_requires_gh_repo_and_immutable_git_dir`:
  - `let f = eval_fx(); let scope = named(&f, &["gh"]); let r = req("gh", &["pr", "list"], "/workspace"); let mut g = eval_global();`
  - Set the `gh` tool's `env = lit_env(&[("GH_REPO", "o/r")])` and `home = HomeMode::Inherit`.
  - `let d = run_eval(&f, &scope, None, &g, &[], &r).unwrap_err();` → `d.code == DenyCode::ModeUnsupported` and `d.message == "tool 'gh' has home = \"inherit\", which is not allowed on an agent socket"`.
  - Precedence over step 6 (`required_static_env`): clear `gh.env` (no `GH_REPO`) while keeping `home = HomeMode::Inherit` → `run_eval(&f, &scope, None, &g, &[], &r).unwrap_err().code == DenyCode::ModeUnsupported` (not `ToolNotConfigured`); then restore `gh.env = lit_env(&[("GH_REPO", "o/r")])`.
  - Host socket, same rule: `assert!(eval_h(&f, &g, &req("gh", &["pr", "list"], ps(&f.ws))).is_ok());`.
  - Set `gh.home = HomeMode::Isolated` → `run_eval(&f, &scope, None, &g, &[], &r)` is `Ok`.
  - Set the `psql` tool's `home = HomeMode::Inherit` → `code(run_eval(&f, &scope, None, &g, &[], &req("psql", &["-c", "select 1"], "/workspace"))) == DenyCode::ToolNotConfigured` (not on the socket, so step 2 wins).
- [ ] Run `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib policy::eval::tests::mode_c_refuses_inherit_home` → expect **FAIL (assert)**: ``called `Result::unwrap_err()` on an `Ok` value``.
- [ ] Implement the contracts.
- [ ] Run the same command → `test result: ok. 1 passed; 0 failed`.
- [ ] Run `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib policy::eval::tests` → `test result: ok.`, 0 failed.
- [ ] Run `cargo fmt --all` then `cargo fmt --all -- --check` → exit 0.
- [ ] Run `cargo clippy -p pentimento-agent-vault --all-targets --all-features -- -D warnings` → exit 0.

**Constraints:** edit only the file listed above. No new `DenyCode` (reuse `ModeUnsupported`). No policy-validation change: a validation error would make the whole signed policy unloadable. No new dependency, no `unsafe`, clippy `-D warnings`, `CC=/bin/false cargo build -p pentimento-agent-vault` must keep passing. Do not commit.

### T2.2 — Doctor check `mode_c_home_inherit` [heavy]

**Files:**
- Modify: `vault/src/commands/doctor.rs`
- Test: `vault/src/commands/doctor.rs` (`mod tests`: `all_checks_emitted_in_order_and_project_manifests_mapped`, new `mode_c_home_inherit_warned`)

**Context (read before editing):**
- `pub fn collect_checks(ctx: &DoctorContext) -> Vec<Check>` (around lines 113-135). It has `with_policy("home_inherit", policy, check_home_inherit),` (around line 123), then `with_policy("non_preset_tool", …)`.
- `fn with_policy(name: &'static str, policy: Option<&GlobalPolicy>, f: fn(&'static str, &GlobalPolicy) -> Check) -> Check` (around lines 474-483). Without a policy it returns Warn `skipped: no readable policy.toml`.
- Helpers: `fn check(level: CheckLevel, name: &'static str, detail: impl Into<String>) -> Check` and `fn esc(s: &str) -> String` (escapes one name for a single-line report).
- `check_home_inherit` (around lines 657-665) lists every tool with `home = Inherit`, items joined with `", "`. It stays unchanged.
- `GlobalPolicy` has `tools: BTreeMap<String, ToolRule>` and `agent_sockets: Vec<AgentSocket>`. `AgentSocket` (in `crate::policy::schema`) has `name: String`, `workspace: PathBuf`, `container_root: PathBuf`, `tools: Vec<String>`. `ToolRule::home: HomeMode`.
- Test helpers: `ctx_at(&Path) -> DoctorContext`, `tool(exec: &Path, preset: Option<PresetName>, home: HomeMode) -> ToolRule`, `policy(Vec<(&str, ToolRule)>) -> GlobalPolicy` (empty `agent_sockets`), `find(&checks, name) -> &Check` (panics `check <name> not emitted` if missing). The test module imports `use crate::policy::schema::{ApproverEntry, ArgRules, ExecMode, HomeMode, ToolRule};` (around line 999) and `use std::path::{Path, PathBuf};`.

**Interfaces / Contracts:**
- `fn check_mode_c_home_inherit(name: &'static str, policy: &GlobalPolicy) -> Check`:
  - Track a `seen: BTreeSet<(&str, &str)>` (deduplicating `(sock.name, tool)` because `load_policy_unverified` skips schema validation and `validate_sockets` at `schema.rs:566-626` does not forbid duplicate entries in `sock.tools`).
  - For each socket in `policy.agent_sockets` (policy order), for each tool name in `sock.tools` (socket order) that exists in `policy.tools` with `home == HomeMode::Inherit`, if `seen.insert((sock.name.as_str(), tool.as_str()))`, flag `format!("{}/{}", esc(&sock.name), esc(tool))`.
  - Results:

    | Situation | Level | Detail (exact) |
    |---|---|---|
    | `policy.agent_sockets` is empty | `Ok` | `no agent sockets configured` |
    | nothing flagged | `Ok` | `no tool on an agent socket inherits the real HOME` |
    | any flag | `Warn` | `refused on agent sockets (home = "inherit"): ` followed by the flagged items joined with `", "` (example: `refused on agent sockets (home = "inherit"): box/gh, box/aws`) |
- In `collect_checks`, add `with_policy("mode_c_home_inherit", policy, check_mode_c_home_inherit),` right after the `home_inherit` line. Doctor now emits 19 checks. The level is Warn at most, so the exit code is unchanged.

**Steps:**
- [ ] Update the tests first:
  - Add `AgentSocket` to the test module's `crate::policy::schema` import.
  - In `all_checks_emitted_in_order_and_project_manifests_mapped`, insert `"mode_c_home_inherit"` right after `"home_inherit"` in the expected names array (19 names).
  - Add `#[test] fn mode_c_home_inherit_warned()` after `home_inherit_and_non_preset_warned`:
    - Policy tools: `gh` = `tool(Path::new("/usr/bin/gh"), Some(PresetName::Gh), HomeMode::Isolated)`, `inh1` = `tool(Path::new("/usr/bin/inh1"), Some(PresetName::Aws), HomeMode::Inherit)`, `inh2` = `tool(Path::new("/usr/bin/inh2"), Some(PresetName::Aws), HomeMode::Inherit)`, `other` = `tool(Path::new("/usr/bin/other"), None, HomeMode::Inherit)`.
    - `agent_sockets = vec![AgentSocket { name: "box".into(), workspace: PathBuf::from("/w/box"), container_root: PathBuf::from("/workspace"), tools: vec!["gh".into(), "inh1".into(), "inh2".into(), "inh1".into(), "ghost".into()] }]` (`other` is on no socket; `inh1` is duplicated; `ghost` is unknown).
    - `find(&collect_checks(&ctx), "mode_c_home_inherit")` → level `Warn`, detail exactly `refused on agent sockets (home = "inherit"): box/inh1, box/inh2` (verifies `", "` separator, deduplication, ignoring unknown tool names, and excluding non-socket/isolated tools).
    - Same policy with the socket's `tools = vec!["gh".into()]` → level `Ok`, detail `no tool on an agent socket inherits the real HOME`.
    - Same policy with `agent_sockets` empty → level `Ok`, detail `no agent sockets configured`.
  - `home_inherit_and_non_preset_warned` stays unchanged.
- [ ] Run `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib commands::doctor::tests` → expect **FAIL (assert)**: `mode_c_home_inherit_warned` panics `check mode_c_home_inherit not emitted`, and the order test fails its `assert_eq!`.
- [ ] Implement the contracts.
- [ ] Run the same command → `test result: ok.`, 0 failed.
- [ ] Run `cargo fmt --all` then `cargo fmt --all -- --check` → exit 0.
- [ ] Run `cargo clippy -p pentimento-agent-vault --all-targets --all-features -- -D warnings` → exit 0.

**Constraints:** edit only the file listed above. Do not change `check_home_inherit` or `MODE_H_STATEMENT` in this task. No new dependency, no `unsafe`, clippy `-D warnings`, `CC=/bin/false cargo build -p pentimento-agent-vault` must keep passing. Do not commit.

### T2.3 — Integration test `home_inherit_tool_refused_on_named_socket` [heavy]

**Files:**
- Modify (test only): `vault/tests/named_socket.rs`

**Context (read before editing):**
- Run this target as `cargo test -p pentimento-agent-vault --features insecure-test-kdf --test named_socket <filter>`.
- Harness in the same file: `setup() -> Setup` (fields `admin: Conn`, `daemon`, `project`, `root: TestRoot`; the on-disk global policy is `policy_text(&root, 2, true)`, signed offline; the vault is unlocked). `policy_text(root: &TestRoot, version: u64, with_socket: bool) -> String` builds tools `fake`, `other`, `gh`, `aws` and, with `with_socket`, the `box` socket with tools `fake`, `gh`, `aws`. The `aws` section is `[tools.aws]` / `exec` / `sha256` / `preset = "aws"` followed by a blank line. `commit_global(root: &TestRoot, c: &mut Conn, text: &str)` signs and commits a new global policy over the admin connection (its `version` must be the next one, here `3`). `raw_exec(&s.root, tool, &argv, "/workspace") -> Outcome`; `Outcome::Denied(DenyCode, String)`.
- On a Mode C socket the daemon already refuses a tool with `home = "inherit"`: `mode_unsupported` with the message `tool '<tool>' has home = "inherit", which is not allowed on an agent socket` (implemented before this task in `vault/src/policy/eval.rs`). **This test is expected to PASS on its first run.** If it fails, stop and report the output; do not edit any file under `vault/src`.

**Interfaces / Contracts:**
- New `#[test] fn home_inherit_tool_refused_on_named_socket()` at the end of the file (after `gh_run_download_requires_approval_in_mode_c`):
  - `let mut s = setup();`
  - `let text = policy_text(&s.root, 3, true).replace("preset = \"aws\"\n", "preset = \"aws\"\nhome = \"inherit\"\n");` then `assert!(text.contains("home = \"inherit\""));`.
  - `commit_global(&s.root, &mut s.admin, &text);`
  - `raw_exec(&s.root, "aws", &["s3", "ls"], "/workspace")` must be `Outcome::Denied(code, msg)` with `code == DenyCode::ModeUnsupported` and `msg.contains("tool 'aws' has home = \"inherit\", which is not allowed on an agent socket")`. Any other outcome panics with `expected mode_unsupported, got {other:?}`.
  - Same tool on the host socket succeeds: invoke `pvault(&s.root)` with `.current_dir(&s.project).args(["shim", "aws", "--", "s3", "ls"])` (following `named_socket.rs:848-863` to avoid `CwdMismatch` from `raw_exec_at`) and assert `out.status.success()`.

**Steps:**
- [ ] Write the test.
- [ ] Run `cargo test -p pentimento-agent-vault --features insecure-test-kdf --test named_socket home_inherit_tool_refused_on_named_socket` → `test result: ok. 1 passed; 0 failed`.
- [ ] Run `cargo test -p pentimento-agent-vault --features insecure-test-kdf --test named_socket` → `test result: ok.`, 0 failed.
- [ ] Run `cargo fmt --all` then `cargo fmt --all -- --check` → exit 0.
- [ ] Run `cargo clippy -p pentimento-agent-vault --all-targets --all-features -- -D warnings` → exit 0.

**Constraints:** edit only `vault/tests/named_socket.rs`. No new helper functions. No new dependency. Do not commit.

### T2.4 — Phase P2 gate [gate]

**Files:** none (orchestrator).

- [ ] `cargo fmt --all -- --check` → exit 0.
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings` → exit 0.
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` → exit 0.
- [ ] `cargo test` → every `test result: ok.`
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf` → every target `test result: ok.`
- [ ] `CC=/bin/false cargo build -p pentimento-agent-vault` → exit 0.
- [ ] `git diff --quiet $BASE -- Cargo.toml Cargo.lock vault/Cargo.toml core/Cargo.toml telegram/Cargo.toml` → exit 0.
- [ ] `git diff $BASE -- vault/src | grep -nE '^\+.*\bunsafe\b'` → no output.
- [ ] `git diff --quiet $BASE -- vault/src/ipc macos telegram core` → exit 0.
- [ ] `git diff --name-only $BASE` → only P1 files plus `vault/src/commands/doctor.rs` (plus `plans/…` if committed).
- [ ] The named tests pass: `mode_c_refuses_inherit_home`, `mode_c_home_inherit_warned`, `all_checks_emitted_in_order_and_project_manifests_mapped`, `home_inherit_and_non_preset_warned`, `home_inherit_tool_refused_on_named_socket`.

---

## Phase P3 — Crash-safer `pvault policy sign`

### T3.1 — `write_policy_pair` messages take file names from the paths [heavy]

**Files:**
- Modify: `vault/src/daemon/policy_edit.rs`
- Test: existing `write_pair_restores_policy_on_sig_failure` and `write_pair_restore_failure_mentions_policy_verify` in the same file (unchanged)

**Context (read before editing):**
- `pub(crate) fn write_policy_pair(policy: &Path, sig: &Path, candidate: &[u8], sig_text: &[u8], previous: &[u8]) -> PvResult<()>` (around lines 156-187). It writes `policy`, then `sig`. If the `sig` write fails it writes `previous` back to `policy`. Its two error messages hard-code `policy.toml` and `policy.toml.sig`:
  - `cannot write policy.toml.sig: <e>; previous policy.toml restored`
  - `cannot write policy.toml.sig: <e>; restoring policy.toml also failed: <e2>; run pvault policy verify on the host`
- It is about to be reused for project manifests (`.pvault.toml` / `.pvault.toml.sig`), so the names must come from the paths.
- The `#[cfg(test)]` fault hook (`WRITE_FAULTS`, `injected_fault`, `write_file`) stays as is.

**Interfaces / Contracts:**
- Signature unchanged. Behaviour unchanged except the messages.
- Compute `sig_name` from `sig` and `policy_name` from `policy` with `p.file_name().unwrap_or(p.as_os_str()).to_string_lossy()`. The messages become:
  - `format!("cannot write {sig_name}: {}; previous {policy_name} restored", e.message)`
  - `format!("cannot write {sig_name}: {}; restoring {policy_name} also failed: {}; run pvault policy verify on the host", e.message, e2.message)`
- For `policy.toml` / `policy.toml.sig` both strings are byte-identical to today's.
- Doc comment of `write_policy_pair` becomes:
  ```text
  /// Writes the policy file, then its `.sig`. If the signature cannot be
  /// written, the `previous` policy bytes are written back (for the daemon
  /// editor that is the old valid pair; for `sign_flow` it is the pre-signing
  /// file). Error messages name both files by their file names (`policy.toml`
  /// or `.pvault.toml`, and the `.sig` next to it).
  ```

**Steps:**
- [ ] This is a refactor for the global scope, so there is no red step: the two existing tests pin the global messages byte for byte and must pass **unchanged**. Do not edit them.
- [ ] Implement the contracts.
- [ ] Run `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib daemon::policy_edit::tests::write_pair` → `test result: ok. 2 passed; 0 failed`.
- [ ] Run `cargo test -p pentimento-agent-vault --features insecure-test-kdf --test policy_edit` → `test result: ok.`, 0 failed.
- [ ] Run `cargo fmt --all` then `cargo fmt --all -- --check` → exit 0.
- [ ] Run `cargo clippy -p pentimento-agent-vault --all-targets --all-features -- -D warnings` → exit 0.

**Constraints:** edit only the file listed above. Keep `write_policy_pair` in `daemon/policy_edit.rs` with `pub(crate)` visibility. No new dependency, no `unsafe`, clippy `-D warnings`, `CC=/bin/false cargo build -p pentimento-agent-vault` must keep passing. Do not commit.

### T3.2 — `write_signed_pair` in `sign_flow` [heavy]

**Files:**
- Modify: `vault/src/commands/policy.rs`
- Test: `vault/src/commands/policy.rs` (`mod tests`: three new tests)

**Context (read before editing):**
- `pub fn sign_flow(client, scope: &PolicyScope, candidate: &[u8], paths: &PvPaths, confirm) -> PvResult<bool>` (around lines 89-164). After the daemon returns `sig_text`, it does (around lines 156-158):
  ```rust
  let (policy_path, sig_path) = scope.files(paths);
  fs_io::write_atomic(&policy_path, &rewritten, 0o600, true)?;
  fs_io::write_atomic(&sig_path, sig_text.as_bytes(), 0o600, true)?;
  ```
  then sends `ClientMsg::PolicyCommit`. A failed `.sig` write today leaves a new policy next to an old signature.
- `scope.max_len()` (`PolicyScope`, `vault/src/policy/sign.rs`) is `MAX_GLOBAL_POLICY_LEN` for `Global` and `MAX_MANIFEST_LEN` for `Project`. Both constants are `pub` in `crate::policy::schema`.
- `fs_io::read_regular_bounded_opt(path: &Path, max_len: usize) -> PvResult<Option<Zeroizing<Vec<u8>>>>`: `Ok(None)` when the file does not exist; an error for a symlink, FIFO, non-regular file or a file above `max_len`.
- `crate::daemon::policy_edit::write_policy_pair(policy: &Path, sig: &Path, candidate: &[u8], sig_text: &[u8], previous: &[u8]) -> PvResult<()>` (`pub(crate)`): writes `policy`, then `sig`; if the `sig` write fails it writes `previous` back and returns `io_error` `cannot write <sig file name>: <e>; previous <policy file name> restored` (or, if the restore also fails, `cannot write <sig file name>: <e>; restoring <policy file name> also failed: <e2>; run pvault policy verify on the host`). File names come from the paths, for example `.pvault.toml.sig` and `.pvault.toml`.
- The file already imports `std::path::{Path, PathBuf}` and `crate::{fs_io, hex_lower, tty, ErrorCode, PvError, PvResult}`. The test module has `use super::*; use std::fs;`.
- Callers that must keep working unchanged: `pvault policy sign [--project DIR]` (`run`, around line 270) and `vault/src/commands/tool.rs` `sign_and_report` (used by `pvault tool …` and `pvault approver …`).

**Interfaces / Contracts:**
- New private helper in `commands/policy.rs`, directly above `sign_flow`:
  ```rust
  /// Reads the on-disk policy bytes, then writes the signed pair with
  /// `write_policy_pair` (restores them if the `.sig` write fails).
  fn write_signed_pair(policy: &Path, sig: &Path, max_len: usize, rewritten: &[u8], sig_text: &[u8]) -> PvResult<()>
  ```
  1. `let previous = fs_io::read_regular_bounded_opt(policy, max_len)?;` read right before the first write. A read error is returned as is; nothing is written.
  2. `None` → `Err(PvError::new(ErrorCode::IoError, format!("{name} disappeared during signing; nothing was written")))`, where `name` is `policy.file_name().unwrap_or(policy.as_os_str()).to_string_lossy()`. Nothing is written.
  3. Otherwise return `crate::daemon::policy_edit::write_policy_pair(policy, sig, rewritten, sig_text, &previous)`.
- `sign_flow` replaces lines 157-158 (keeping line 156's `scope.files` lookup) with:
  ```rust
  write_signed_pair(&policy_path, &sig_path, scope.max_len(), &rewritten, sig_text.as_bytes())?;
  ```
  On error, `?` returns before `PolicyCommit`, so the daemon counter does not move.
- `sign_flow` doc comment: replace "On `true` the rewritten policy and then its `.sig` are written atomically (`0600`) before `policy_commit`." with "On `true` the rewritten policy and then its `.sig` are written atomically (`0600`) by `write_signed_pair`, which puts the previous policy bytes back if the `.sig` write fails, before `policy_commit`."

**Steps:**
- [ ] Add three tests to `mod tests` (import `crate::policy::schema::{MAX_GLOBAL_POLICY_LEN, MAX_MANIFEST_LEN}` in the test module):
  - `write_signed_pair_restores_on_sig_failure`:
    - In a `tempfile::tempdir()`: `.pvault.toml` holds `b"old manifest"`; `.pvault.toml.sig` is a **non-empty directory** (`fs::create_dir`, then write a file `keep` inside it), so the `.sig` rename fails for real.
    - `write_signed_pair(&policy, &sig, MAX_MANIFEST_LEN, b"new manifest", b"new sig")` → `Err` with `code == ErrorCode::IoError`, message starting with `cannot write .pvault.toml.sig: ` and ending with `previous .pvault.toml restored`.
    - Afterwards `fs::read(&policy) == b"old manifest"` and `sig.is_dir()`.
  - `write_signed_pair_missing_policy_writes_nothing`:
    - In an empty temp dir, `policy = dir/policy.toml`, `sig = dir/policy.toml.sig`, neither exists.
    - `write_signed_pair(&policy, &sig, MAX_GLOBAL_POLICY_LEN, b"new policy", b"new sig")` → `Err` with `code == ErrorCode::IoError` and message exactly `policy.toml disappeared during signing; nothing was written` (so it contains `disappeared during signing`).
    - Afterwards `!policy.exists()` and `!sig.exists()`.
  - `write_signed_pair_writes_both`:
    - `policy.toml` holds `b"old policy"`, `policy.toml.sig` holds `b"old sig"`.
    - `write_signed_pair(&policy, &sig, MAX_GLOBAL_POLICY_LEN, b"new policy", b"new sig")` → `Ok(())`.
    - Afterwards the files hold `b"new policy"` and `b"new sig"`.
- [ ] Run `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib commands::policy::tests::write_signed_pair` → expect **FAIL (compile)**: ``error[E0425]: cannot find function `write_signed_pair` ``.
- [ ] Implement the contracts.
- [ ] Run the same command → `test result: ok. 3 passed; 0 failed`.
- [ ] Run `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib daemon::policy_edit::tests::write_pair` → `test result: ok. 2 passed; 0 failed` (unchanged).
- [ ] Run `cargo test -p pentimento-agent-vault --features insecure-test-kdf --test policy_signing cli_` → `test result: ok.`, 0 failed. This includes `cli_policy_sign_accept_writes_and_commits`, `cli_policy_sign_declined_leaves_disk_untouched`, `cli_policy_sign_project_registers_and_excludes_from_git` and `cli_tool_add_list_rehash_rm_flow`.
- [ ] Run `cargo fmt --all` then `cargo fmt --all -- --check` → exit 0.
- [ ] Run `cargo clippy -p pentimento-agent-vault --all-targets --all-features -- -D warnings` → exit 0.

**Constraints:** edit only the file listed above. Do not make the pair write atomic (no `RENAME_EXCHANGE`, no new file format): a crash between the two writes still leaves a mismatched pair, which the daemon rejects. No new dependency, no `unsafe`, clippy `-D warnings`, `CC=/bin/false cargo build -p pentimento-agent-vault` must keep passing. Do not commit.

### T3.3 — Phase P3 gate [gate]

**Files:** none (orchestrator).

- [ ] `cargo fmt --all -- --check` → exit 0.
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings` → exit 0.
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` → exit 0.
- [ ] `cargo test` → every `test result: ok.`
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf` → every target `test result: ok.`
- [ ] `CC=/bin/false cargo build -p pentimento-agent-vault` → exit 0.
- [ ] `git diff --quiet $BASE -- Cargo.toml Cargo.lock vault/Cargo.toml core/Cargo.toml telegram/Cargo.toml` → exit 0.
- [ ] `git diff $BASE -- vault/src | grep -nE '^\+.*\bunsafe\b'` → no output.
- [ ] `git diff --quiet $BASE -- vault/src/ipc macos telegram core vault/tests/policy_signing.rs` → exit 0.
- [ ] `git diff --name-only $BASE` → only P1/P2 files plus `vault/src/daemon/policy_edit.rs` and `vault/src/commands/policy.rs` (plus `plans/…` if committed).
- [ ] The named tests pass: `write_pair_restores_policy_on_sig_failure`, `write_pair_restore_failure_mentions_policy_verify`, `write_signed_pair_restores_on_sig_failure`, `write_signed_pair_missing_policy_writes_nothing`, `write_signed_pair_writes_both`, `cli_policy_sign_accept_writes_and_commits`, `cli_policy_sign_declined_leaves_disk_untouched`.

---

## Phase P4 — Honest docs

### T4.1 — `deny_shell_meta` doc comments (eval.rs, schema.rs) [heavy]

**Files:**
- Modify: `vault/src/policy/eval.rs` (doc comments only)
- Modify: `vault/src/policy/schema.rs` (doc comment only)

**Context (read before editing):**
- `eval.rs`:
  - ``pub const SHELL_META: [&str; 5] = ["`", "$(", "${", "\n", "\r"];`` (around line 574) has the one-line doc ``/// Substrings rejected with `shell_meta_denied` when `deny_shell_meta` is set.``
  - `pub struct EffectiveRules` has `pub deny_shell_meta: bool,` (around line 110) with no doc comment.
  - The doc comment of `pub fn check_args` (around lines 719-731) lists the check order and contains `` `deny_shell_meta` (`shell_meta_denied`); `max_extra_positionals`. ``
- `schema.rs`: `pub struct ArgRules` has `#[serde(default = "default_true")]` then `pub deny_shell_meta: bool,` (around lines 142-143), with no doc comment.
- `SHELL_META` blocks only command substitution, parameter expansion and line breaks. Tools run without a shell.

**Interfaces / Contracts (text only; no code, constant or message changes):**
- Replace the `SHELL_META` doc with:
  ```text
  /// Substrings rejected with `shell_meta_denied` when `deny_shell_meta` is set:
  /// command substitution (`` ` ``, `$(`), parameter expansion (`${`) and line
  /// breaks. It is not a shell-injection filter: tools run without a shell, and
  /// `;`, `|`, `&`, `>`, quotes pass through.
  ```
- Above `EffectiveRules::deny_shell_meta` add: ``/// Rejects argv containing any [`SHELL_META`] substring.``
- In the `check_args` doc, replace `` `deny_shell_meta` (`shell_meta_denied`) `` with `` `deny_shell_meta` (command substitution, `${` parameter expansion and line breaks, `shell_meta_denied`) ``. Re-wrap that doc paragraph so lines stay under 100 columns; change no other words.
- Above `#[serde(default = "default_true")]` of `ArgRules::deny_shell_meta` in `schema.rs` add:
  ```text
  /// Default `true`: rejects argv tokens with command substitution (`` ` ``,
  /// `$(`), parameter expansion (`${`) or line breaks (see
  /// `crate::policy::eval::SHELL_META`); not a general shell-metacharacter
  /// filter.
  ```
  Use plain backticks here (no intra-doc link brackets).

**Steps:**
- [ ] Doc-only task: there is no red step. `shell_meta_constant_exact` pins that `SHELL_META` itself is unchanged.
- [ ] Edit the four doc comments.
- [ ] Run `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib policy::eval::tests::shell_meta_constant_exact` → `test result: ok. 1 passed; 0 failed`.
- [ ] Run `git diff -U0 -- vault/src/policy/eval.rs vault/src/policy/schema.rs | grep -E '^[+-]' | grep -vE '^(\+\+\+|---)' | grep -vE '^[+-][[:space:]]*///'` → no output (only `///` lines changed).
- [ ] Run `cargo fmt --all -- --check` → exit 0.
- [ ] Run `cargo clippy -p pentimento-agent-vault --all-targets --all-features -- -D warnings` → exit 0.

**Constraints:** edit only the two files listed above, and only `///` lines. Do not change `SHELL_META`, the denial message or any test. Do not commit.

### T4.2 — Doctor `MODE_H_STATEMENT` and `check_mode_h` (`mode_h_boundary`) [heavy]

**Files:**
- Modify: `vault/src/commands/doctor.rs`
- Test: `vault/src/commands/doctor.rs` (`mod tests`: `statement_printed_first`)

**Context (read before editing):**
- `pub const MODE_H_STATEMENT: &str` (around line 61) is printed first by `pvault doctor`. Its doc comment (around line 60) reads `/// The spec's Mode H "Honest statement", verbatim; printed first by doctor.`
- Its current text is three sentences. The last one is: `Use Mode C (container/sandbox mounting only a workspace-pinned agent socket directory) for a real prompt-injection boundary.`
- `fn check_mode_h() -> Check` (around lines 298-310, check `mode_h_boundary`, emitted right beneath `MODE_H_STATEMENT`) currently sets `detail` to `"Mode H (same-UID shims) is not a security boundary against a prompt-injected agent running as your user; use Mode C for that"`, with a macOS `PT_DENY_ATTACH` suffix (`:304-308`) that stays unchanged.
- Test `statement_printed_first` (around lines 1349-1374) asserts `starts_with("Mode H prevents accidental secret exposure")`, `contains("It does **not** enforce a security boundary")`, `ends_with("for a real prompt-injection boundary.")`, and `lines[0].starts_with("warn mode_h_boundary: ")`.

**Interfaces / Contracts:**
- Keep the first two sentences of `MODE_H_STATEMENT` byte for byte. Replace only the last sentence. The full new constant value is:
  ```text
  Mode H prevents accidental secret exposure (A0: no secrets in `.env`, agent env, or transcripts) and catches casual/non-adversarial leaks. It does **not** enforce a security boundary against a prompt-injected agent with shell access running under your own UID (A1/A2). Mode C (container/sandbox mounting only a workspace-pinned agent socket directory) is stronger: the agent cannot reach `admin.sock`, `approver.sock`, `vault.pv` or the global policy (`policy.toml`, `policy.toml.sig`). It is not an OS-level sandbox: brokered tools still run on the host.
  ```
- New doc comment above the constant: `/// The Mode H honest statement; printed first by doctor.` (no "verbatim").
- In `check_mode_h`, replace `"Mode H (same-UID shims) is not a security boundary against a prompt-injected agent running as your user; use Mode C for that"` with:
  ```text
  "Mode H (same-UID shims) is not a security boundary against a prompt-injected agent running as your user; Mode C isolates the daemon's control sockets and files, though brokered tools still run on the host"
  ```
  Keep the macOS `PT_DENY_ATTACH` suffix (`:304-308`) unchanged.

**Steps:**
- [ ] In `statement_printed_first`, update the `ends_with` assertion to `assert!(MODE_H_STATEMENT.ends_with("brokered tools still run on the host."));` and assert on `find(&checks, "mode_h_boundary").detail` that `!detail.contains("use Mode C for that")` and `detail.contains("brokered tools still run on the host")`. The other assertions stay unchanged.
- [ ] Run `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib commands::doctor::tests::statement_printed_first` → expect **FAIL (assert)** on the `ends_with` line.
- [ ] Implement the contracts.
- [ ] Run the same command → `test result: ok. 1 passed; 0 failed`.
- [ ] Run `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib commands::doctor::tests` → `test result: ok.`, 0 failed.
- [ ] Run `grep -nE 'real prompt-injection boundary|use Mode C for that' vault/src/commands/doctor.rs` → no output.
- [ ] Run `cargo fmt --all -- --check` → exit 0.
- [ ] Run `cargo clippy -p pentimento-agent-vault --all-targets --all-features -- -D warnings` → exit 0.

**Constraints:** edit only the file listed above. Do not change any check other than `check_mode_h`. No new dependency, no `unsafe`. Do not commit.

### T4.3 — README: presets, isolated HOME default, audit tail, check count, Mode C bullet & mentions [heavy]

**Files:**
- Modify: `README.md` (lines 10, 25, 27, 46, 89, 236 and 297 only)

**Context (read before editing):** each line below is quoted exactly as it is today. Find it by its text. Lines 103 and 164 (`--tools gh,glab` examples) stay unchanged.

**Interfaces / Contracts (exact replacements):**
- Line 10, old:
  ```markdown
  Supports gh, wrangler, aws, psql, stripe, glab, and explicitly pinned custom executables.
  ```
  new:
  ```markdown
  Built-in presets for gh, wrangler, aws, psql and stripe. Any other CLI (for example glab) runs as an explicitly pinned custom executable with its own argument rules.
  ```
- Line 25, old:
  ```markdown
  4. For allowed commands, `pvaultd` spawns the pinned binary in an isolated ephemeral `HOME`, injects the secret only into that child process's `env`, and runs stdout/stderr through an exact **streaming scrubber** (redacting raw, base64, hex, JSON-escaped, and percent-encoded matches).
  ```
  new:
  ```markdown
  4. For allowed commands, `pvaultd` spawns the pinned binary in an isolated ephemeral `HOME` by default (Mode H tools may set `home = "inherit"`), injects the secret only into that child process's `env`, and runs stdout/stderr through an exact **streaming scrubber** (redacting raw, base64, hex, JSON-escaped, and percent-encoded matches).
  ```
- Line 27, old:
  ```markdown
  6. Every allow, deny, approval, and admin action is recorded in a tamper-evident **BLAKE3 MAC-chained audit log** with periodic **ML-DSA-87 checkpoints**.
  ```
  new (one line; one space before the appended sentence):
  ```markdown
  6. Every allow, deny, approval, and admin action is recorded in a tamper-evident **BLAKE3 MAC-chained audit log** with periodic **ML-DSA-87 checkpoints**. Without a witness off the host, deleting or truncating the tail of the log while the daemon is stopped is not detected.
  ```
- Line 46, old: `# 4. Run 18 security & hygiene checks` → new: `# 4. Run 19 security & hygiene checks`
- Line 89, old:
  ```markdown
  - **Mode C (container / sandbox):** configure `[[agent_sockets]]` in `~/.pvault/policy.toml` and mount **only** `~/.pvault/run/sockets/<name>:/run/pvault` into the container. The agent cannot reach `admin.sock`, `vault.pv`, host `/proc`, or files outside the mapped workspace.
  ```
  new (one line):
  ```markdown
  - **Mode C (container / sandbox):** configure `[[agent_sockets]]` in `~/.pvault/policy.toml` and mount **only** `~/.pvault/run/sockets/<name>:/run/pvault` into the container. The agent process cannot reach `admin.sock`, `approver.sock`, `vault.pv`, the global policy (`policy.toml`, `policy.toml.sig`), or host `/proc`. Brokered tools still run **on the host** under your UID. What Mode C enforces is argv and path-token checks (file arguments must resolve inside the workspace), a cleaned child env and an isolated `HOME`. It is **not** an OS-level sandbox: a tool can still read a host file or directory named inside another file or config (such as `pages_build_output_dir` in `wrangler.toml`, or `.git/config`), a symlink inside a directory argument, or a file argument swapped for a symlink after the check. On an agent socket pvault also refuses tools with `home = "inherit"`, `wrangler deploy` / `publish` / `dev` / `versions upload` / `pages dev`, and `aws cloudformation package`. Run those on the host — first reviewing the build command in whichever Wrangler config is loaded (`wrangler.json`, `wrangler.jsonc`, `wrangler.toml`, or `.wrangler/deploy/config.json`) because the container agent can edit them and approving `deploy`/`dev`/`versions upload` runs that command with your token, and checking local artifact paths in the CloudFormation template before running `aws cloudformation package` (which is not approval-gated on the host).
  ```
- Line 236, old:
  ```markdown
  **Which mode.** In Mode H (agents run as your UID on this host) an agent can read the bridge's key and approve itself. Use `mode = "notify-only"` there and register the approver with `--notify-only` (`notify_only = true`); the daemon enforces it whatever the bridge does. In Mode C (agents in containers without access to the host files), use `mode = "approve"` and limit it with `--tools`, e.g. `pvault approver add telegram --pubkey … --tools gh`.
  ```
  new:
  ```markdown
  **Which mode.** In Mode H (agents run as your UID on this host) an agent can read the bridge's key and approve itself. Use `mode = "notify-only"` there and register the approver with `--notify-only` (`notify_only = true`); the daemon enforces it whatever the bridge does. In Mode C (agents in containers that cannot reach the daemon or bridge key files), use `mode = "approve"` and limit it with `--tools`, e.g. `pvault approver add telegram --pubkey … --tools gh`.
  ```
- Line 297, old:
  ```markdown
  - Keeping the approver key on your Mac raises the bar against prompt-injected agents on the Linux host, but **Mode H is still not a hard boundary** against full same-UID compromise on the daemon host (see `pvault doctor` and Mode C above).
  ```
  new:
  ```markdown
  - Keeping the approver key on your Mac raises the bar against prompt-injected agents on the Linux host, but **Mode H is still not a hard boundary** against full same-UID compromise on the daemon host (see `pvault doctor`; Mode C is stronger but not an OS-level sandbox, see above).
  ```

**Steps:**
- [ ] Docs-only task: there is no red step.
- [ ] Make the seven replacements.
- [ ] `grep -n 'Supports gh, wrangler' README.md` → no output.
- [ ] `grep -n 'glab' README.md` → exactly 3 lines: 10, 103, 164.
- [ ] `grep -n 'Run 19 security & hygiene checks' README.md` → 1 match (line 46). `grep -n 'Run 18 security' README.md` → no output.
- [ ] `grep -n 'is not detected' README.md` → 1 match (line 27).
- [ ] `grep -nE 'files outside the mapped workspace|without access to the host files' README.md` → no output. `grep -n 'OS-level sandbox' README.md` → 2 matches (lines 89, 297).
- [ ] `git diff --stat -- README.md` → `1 file changed, 7 insertions(+), 7 deletions(-)`.

**Constraints:** edit only `README.md`, only these seven lines. Do not commit.

### T4.4 — HTML explainer lines 861 and 866 [heavy]

**Files:**
- Modify: `docs/pvault-how-it-works.html` (lines 861 and 866 only)

**Context (read before editing):** the page is in Russian. Each line below is quoted exactly as it is today (10 leading spaces). Find it by its text. The `glab` walkthrough elsewhere in the page stays unchanged.

**Interfaces / Contracts (exact replacements; keep the 10-space indent):**
- Line 861, old:
  ```html
            <p>Демон проверяет подпись <code>policy.toml</code> ключом из расшифрованного сейфа. Агент не может подменить правила, откатить версию или стереть лог.</p>
  ```
  new:
  ```html
            <p>Демон проверяет подпись <code>policy.toml</code> ключом из расшифрованного сейфа. Агент не может подменить правила, откатить версию или незаметно изменить лог. Обрезку хвоста лога при остановленном демоне без внешнего свидетеля не видно.</p>
  ```
- Line 866, old:
  ```html
            <p>Ключи не уходят в swap и зануляются при <code>lock</code>. В Mode C контейнер видит только один <code>agent.sock</code> — жёсткая граница против prompt-injection.</p>
  ```
  new:
  ```html
            <p>Ключи не уходят в swap и зануляются при <code>lock</code>. В Mode C контейнер видит только один <code>agent.sock</code>. Инструменты при этом запускаются на хосте: Mode C проверяет аргументы и пути и изолирует env и HOME, но это не песочница ОС.</p>
  ```

**Steps:**
- [ ] Docs-only task: there is no red step.
- [ ] Make the two replacements.
- [ ] `grep -n 'жёсткая граница' docs/pvault-how-it-works.html` → no output.
- [ ] `grep -n 'стереть лог' docs/pvault-how-it-works.html` → no output.
- [ ] `grep -n 'без внешнего свидетеля не видно' docs/pvault-how-it-works.html` → 1 match (line 861).
- [ ] `grep -n 'это не песочница ОС' docs/pvault-how-it-works.html` → 1 match (line 866).
- [ ] `git diff --stat -- docs/pvault-how-it-works.html` → `1 file changed, 2 insertions(+), 2 deletions(-)`.

**Constraints:** edit only this file, only these two lines. Do not commit.

### T4.5 — Phase P4 gate [gate]

**Files:** none (orchestrator).

- [ ] `cargo fmt --all -- --check` → exit 0.
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings` → exit 0.
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` → exit 0.
- [ ] `cargo test` → every `test result: ok.`
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf` → every target `test result: ok.`
- [ ] `CC=/bin/false cargo build -p pentimento-agent-vault` → exit 0.
- [ ] `git diff --quiet $BASE -- Cargo.toml Cargo.lock vault/Cargo.toml core/Cargo.toml telegram/Cargo.toml` → exit 0.
- [ ] `git diff $BASE -- vault/src | grep -nE '^\+.*\bunsafe\b'` → no output.
- [ ] `git diff --quiet $BASE -- vault/src/ipc macos telegram core` → exit 0.
- [ ] `git diff --name-only $BASE` → only File Map paths except `docs/security-audit-2026-12-11.md` (plus `plans/…` if committed).
- [ ] `shell_meta_constant_exact` and `statement_printed_first` pass in the output above.

---

## Phase P5 — Audit report status note

### T5.1 — Audit report section 7 "Статус исправлений" [heavy]

**Files:**
- Modify: `docs/security-audit-2026-12-11.md`

**Context (read before editing):**
- The report is in Russian. It ends (around lines 429-450) with section `## 6. Приоритетный план`. That section's last text line is `Не требуют действий: V-02, V-07, V-08, V-09, V-10.` (around line 446). Then come a blank line, a `---` line, a blank line and the closing italic line that starts `*Отчёт подготовлен по запросу владельца проекта.` (last line of the file).
- Sections in this file are separated by a `---` line with blank lines around it.
- The file is untracked in git. Edit it in place anyway.

**Interfaces / Contracts:**
- Insert the block below right after the line `Не требуют действий: V-02, V-07, V-08, V-09, V-10.` and its blank line, so that it sits between section 6 and the existing final `---` + closing italic line. Insert exactly:
  ```markdown
  ---

  ## 7. Статус исправлений (2026-12-12)

  | Находка | Статус |
  |---|---|
  | V-12 | закрыта: `pages dev` требует одобрения в Mode H, в Mode C запрещён |
  | V-03 | закрыта для Mode C (запрет `deploy`/`publish`/`dev`/`versions upload`/`pages dev`); в Mode H одобрение `deploy` по-прежнему запускает `[build] command` |
  | V-01 | частично: запрещены `home = "inherit"` и `aws cloudformation package` в Mode C, README исправлен; гонка на симлинках (сценарии A, B) и загрузка каталогов (`wrangler pages deploy` / `pages_build_output_dir`) открыты до песочницы |
  | V-02 | без действий: политика и так не принимает `exec`/`interpreter` внутри workspace (отчёт исправлен в редакции 2) |
  | V-05 | частично: восстановление прежнего `policy.toml` при сбое записи `.sig`; запись пары не атомарна |
  | V-06 | закрыта в Rust-документации; текст отказа (`eval.rs:833`) и подсказка в macOS-редакторе (`ToolRulesForm.swift:1140`) без изменений |
  | V-11 | частично: дрейф README (`glab`, Mode C) исправлен; предложение про ротацию всех ключей после `passwd` — без действий |
  | V-04 | только документация; свидетель вне хоста — отдельная работа |
  | V-07, V-08, V-09, V-10 | без действий |

  ```
  (The block ends with one blank line; the existing `---` line follows it.)
- Change nothing else in the file. The closing italic line stays the last line.

**Steps:**
- [ ] Docs-only task: there is no red step.
- [ ] Insert the block.
- [ ] `grep -n '^## 7. Статус исправлений (2026-12-12)$' docs/security-audit-2026-12-11.md` → 1 match, after the line number of `^## 6. Приоритетный план`.
- [ ] `sed -n '/^## 7\. /,$p' docs/security-audit-2026-12-11.md | grep -c '^| V-'` → `9` (the summary table in section 1 already has 12 other `| V-` rows; do not touch it).
- [ ] `tail -n 3 docs/security-audit-2026-12-11.md` → `---`, an empty line, then the line starting `*Отчёт подготовлен по запросу владельца проекта.`
- [ ] `wc -l docs/security-audit-2026-12-11.md` → `466` (450 before the edit + the 16 inserted lines).

**Constraints:** edit only this file. Do not change the findings sections. Do not commit.

### T5.2 — Phase P5 gate and final checks [gate]

**Files:** none (orchestrator).

- [ ] `cargo fmt --all -- --check` → exit 0.
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings` → exit 0.
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` → exit 0.
- [ ] `cargo test` → every `test result: ok.`
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf` → every target `test result: ok.`
- [ ] `CC=/bin/false cargo build -p pentimento-agent-vault` → exit 0.
- [ ] `git diff --quiet $BASE -- Cargo.toml Cargo.lock vault/Cargo.toml core/Cargo.toml telegram/Cargo.toml` → exit 0.
- [ ] `git diff $BASE -- vault/src | grep -nE '^\+.*\bunsafe\b'` → no output.
- [ ] `git diff --quiet $BASE -- vault/src/ipc macos telegram core` → exit 0 (no wire, deny-code, Mac or Telegram change).
- [ ] `git diff --name-only $BASE` plus `git status --porcelain` → only File Map paths (plus `plans/…`).
- [ ] No Swift change, so no `swift test` gate.
- [ ] Manual (spec §Manual; operator, on a host with the real tools; record "skipped" if not available):
  1. Mode H: `wrangler pages dev -- true` through the shim shows an approval card with `approve_prefix: pages dev`.
  2. Mode C: from a container, `wrangler deploy` is denied with `deny_prefixes: deploy`.
  3. `pvault doctor` on a policy with an inherit-home tool on a socket prints `warn mode_c_home_inherit: …`.

---

## Type-consistency check

Every new or changed name, value and string, with the tasks that define (D) and use (U) it.

**Rust items**

| Name / signature | D | U |
|---|---|---|
| `ModeCRules::extra_deny_prefixes: Vec<Vec<&'static str>>` (2nd field) | T1.1 | T1.2 (`effective_rules` union) |
| `mode_c_rules(PresetName::Wrangler, _)` → `extra_deny_prefixes` = `deploy`, `publish`, `dev`, `versions upload`, `pages dev` (this order) | T1.1 | T1.2 (table, merge test), T4.3 (README), T5.1 (report) |
| `mode_c_rules(PresetName::Aws, _)` → `extra_deny_prefixes` = `cloudformation package` | T1.1 | T1.2, T1.3, T4.3, T5.1 |
| `WRANGLER.approve_prefixes` gains `["pages", "dev"]` after `["pages", "functions"]` | T1.1 | T1.2 (Mode H rows) |
| `effective_rules` Mode C union of `extra_deny_prefixes` into `deny_prefixes` | T1.2 | T1.3 (end to end) |
| `evaluate` step 5: `mode == ModeKind::ContainerC && rule.home == HomeMode::Inherit` → `DenyCode::ModeUnsupported` | T2.1 | T2.3 |
| `fn check_mode_c_home_inherit(name: &'static str, policy: &GlobalPolicy) -> Check` | T2.2 | T2.2 (`collect_checks`) |
| `write_policy_pair(policy, sig, candidate, sig_text, previous)` (signature unchanged; file-name messages) | T3.1 | T3.2 |
| `fn write_signed_pair(policy: &Path, sig: &Path, max_len: usize, rewritten: &[u8], sig_text: &[u8]) -> PvResult<()>` (private, `commands/policy.rs`) | T3.2 | T3.2 (`sign_flow`) |
| `MODE_H_STATEMENT` (new last two sentences) & `check_mode_h` (`mode_h_boundary`) | T4.2 | T4.2 (`statement_printed_first`) |

**Check name and doctor details**

| Value | D | U |
|---|---|---|
| `"mode_c_home_inherit"` (right after `"home_inherit"`; 19 checks) | T2.2 | T2.2 (order test), T4.3 (README "Run 19"), T5.2 (manual) |
| `no agent sockets configured` | T2.2 | T2.2 |
| `no tool on an agent socket inherits the real HOME` | T2.2 | T2.2 |
| `refused on agent sockets (home = "inherit"): <sock>/<tool>[, …]` | T2.2 | T2.2 |

**Message strings**

| String | D | U |
|---|---|---|
| `deny_prefixes: <prefix>` (existing format; e.g. `deny_prefixes: pages dev`, `deny_prefixes: cloudformation package`) | existing | T1.2, T1.3, T5.2 |
| `approve_prefix: pages dev` (existing format) | existing | T1.2, T5.2 |
| `tool '<tool>' has home = "inherit", which is not allowed on an agent socket` | T2.1 | T2.1, T2.3 |
| `cannot write <sig name>: <e>; previous <policy name> restored` | T3.1 | T3.2 |
| `cannot write <sig name>: <e>; restoring <policy name> also failed: <e2>; run pvault policy verify on the host` | T3.1 | T3.1 (existing test) |
| `<file name> disappeared during signing; nothing was written` | T3.2 | T3.2 |
| `… is stronger: the agent cannot reach \`admin.sock\`, \`approver.sock\`, \`vault.pv\` or the global policy (\`policy.toml\`, \`policy.toml.sig\`). It is not an OS-level sandbox: brokered tools still run on the host.` | T4.2 | T4.2 |
| `Mode H (same-UID shims) is not a security boundary against a prompt-injected agent running as your user; Mode C isolates the daemon's control sockets and files, though brokered tools still run on the host` | T4.2 | T4.2 |

**Test names**

| Test | File | Task |
|---|---|---|
| `preset_tables_match_spec` (updated) | `presets.rs` | T1.1 |
| `mode_c_rules_gh_and_aws` (updated) | `presets.rs` | T1.1 |
| `arg_rules_table` (rows added, `wrangler_c`) | `eval.rs` | T1.2 |
| `merge_nested_intersects_allows_unions_denies` (asserts added) | `eval.rs` | T1.2 |
| `wrangler_mode_c_deploy_denied` (new) | `tests/named_socket.rs` | T1.3 |
| `aws_mode_c_cloudformation_package_denied` (new) | `tests/named_socket.rs` | T1.3 |
| `mode_c_refuses_inherit_home` (new) | `eval.rs` | T2.1 |
| `all_checks_emitted_in_order_and_project_manifests_mapped` (updated) | `doctor.rs` | T2.2 |
| `mode_c_home_inherit_warned` (new) | `doctor.rs` | T2.2 |
| `home_inherit_and_non_preset_warned` (unchanged) | `doctor.rs` | T2.2, T2.4 |
| `home_inherit_tool_refused_on_named_socket` (new) | `tests/named_socket.rs` | T2.3 |
| `write_pair_restores_policy_on_sig_failure`, `write_pair_restore_failure_mentions_policy_verify` (unchanged) | `daemon/policy_edit.rs` | T3.1, T3.2 |
| `write_signed_pair_restores_on_sig_failure`, `write_signed_pair_missing_policy_writes_nothing`, `write_signed_pair_writes_both` (new) | `commands/policy.rs` | T3.2 |
| `cli_policy_sign_accept_writes_and_commits`, `cli_policy_sign_declined_leaves_disk_untouched` (unchanged) | `tests/policy_signing.rs` | T3.2, T3.3 |
| `shell_meta_constant_exact` (unchanged) | `eval.rs` | T4.1 |
| `statement_printed_first` (updated `ends_with`) | `doctor.rs` | T4.2 |

---

## Spec coverage

**Goals**

| Spec goal | Tasks |
|---|---|
| 1. `wrangler pages dev` requires approval in Mode H and is denied on a Mode C socket (`deny_prefixes` runs before approval) | T1.1 (approval prefix + Mode C deny), T1.2 (Mode H & Mode C rows) |
| 2. Mode C Wrangler denies `deploy`, `publish`, `dev`, `versions upload`, `pages dev`; manifests and global rules cannot lift it | T1.1, T1.2 (union, table, merge + manifest test), T1.3 (`wrangler_mode_c_deploy_denied`) |
| 3. Mode C AWS denies `cloudformation package` | T1.1, T1.2, T1.3 |
| 4. Mode C refuses `home = "inherit"` | T2.1, T2.3 |
| 5. `pvault doctor` names every tool refused for Goal 4 | T2.2 |
| 6. `sign_flow` restores the previous policy bytes when the `.sig` write fails | T3.1, T3.2 |
| 7. README, HTML explainer, doctor statement and doc comments state what the code enforces | T4.1, T4.2, T4.3, T4.4 |
| 8. No new dependency, `unsafe`, deny code, wire or client change; `CC=/bin/false` build green | T0.1, T1.4, T2.4, T3.3, T4.5, T5.2 (scope checks), constraints in every Rust task |

**File-level changes**

| Spec row | Tasks |
|---|---|
| `vault/src/policy/presets.rs` | T1.1 |
| `vault/src/policy/eval.rs` | T1.2 (union, tests), T2.1 (home check, test), T4.1 (doc comments) |
| `vault/src/policy/schema.rs` | T4.1 |
| `vault/src/commands/doctor.rs` | T2.2 (check, order test, new test), T4.2 (statement, its test) |
| `vault/src/commands/policy.rs` | T3.2 |
| `vault/src/daemon/policy_edit.rs` | T3.1 |
| `vault/tests/named_socket.rs` | T1.3, T2.3 |
| `README.md` | T4.3 |
| `docs/pvault-how-it-works.html` | T4.4 |
| `docs/security-audit-2026-12-11.md` | T5.1 |

Spec §Manual tests → T5.2. Spec §Tests gate list → T0.1 and every phase gate.

---

## Notes from planning (code vs spec, judgement calls)

1. **Report column headers.** The spec's table header is English ("Finding | Status line"). The plan uses Russian headers `Находка | Статус` and no intro sentence, so the Russian section adds no text beyond the spec's rows.
2. **HTML markup.** The spec writes `` `agent.sock` `` in Markdown. The replacement keeps the page's `<code>agent.sock</code>`.
3. **Regression-only tasks.** T1.3 and T2.3 add integration tests for behaviour that T1.2 and T2.1 implement, so they pass on their first run. Putting them before the implementation would leave the suite red. T3.1 is a refactor pinned by two existing tests that must stay unchanged.
4. **Slightly stronger test assertions than the spec text.** T1.2 also pins the full Mode H and Mode C Wrangler `deny_prefixes` lists. T1.3 and T2.3 also check the denial message, not only the code.
5. **`arg_rules_table`.** The Mode H `versions upload` row already exists (`"wrangler versions upload"`), so T1.2 adds only the Mode C row for it.
6. **`disappeared` message.** The spec writes `"<file name> disappeared …"`. The plan takes the name from `Path::file_name`, like the `write_policy_pair` messages, so it is `policy.toml` or `.pvault.toml`.
