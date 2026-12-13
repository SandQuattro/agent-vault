# Audit Policy Fixes (Mode C preset rules, Mode C HOME check, policy pair write, honest docs)

**Date:** 2026-12-12
**Scope:** /wrk/dev/agent-vault
**Status:** approved

## TL;DR

**P1 — Wrangler and AWS preset rules (`vault/src/policy/`)**
- **What:** `wrangler pages dev` needs approval in Mode H and is denied on a Mode C socket (where deny rules run before approval). On a Mode C socket the presets deny `wrangler deploy`, `publish`, `dev`, `versions upload`, `pages dev` and `aws cloudformation package`.
- **Why:** `wrangler pages dev -- ./x.sh` runs an agent script with `CLOUDFLARE_API_TOKEN` and no approval (V-12). `deploy`/`dev`/`versions upload` run the workspace `[build] command` through `sh` on the host (V-03). `cloudformation package` uploads host files named inside a workspace template (V-01 scenario C).
- **You decide/do:** **breaking for container agents:** they lose those six commands, with no opt-out flag. Run them on the host (Mode H) instead — **first reviewing the build command in whichever Wrangler config is loaded (`wrangler.json`, `wrangler.jsonc`, `wrangler.toml`, or `.wrangler/deploy/config.json`)** (the container agent can edit them, and approving `deploy`/`dev`/`versions upload` runs that command with your token) **and local artifact paths in the CloudFormation template** before running `aws cloudformation package` (which is not approval-gated in Mode H either). In Mode H you now approve `wrangler pages dev`.
- **Does NOT:** add a policy key, change any Mode H rule outside `pages … dev …` positional sequences, or add Mode C denies beyond the six prefixes above (`pages deploy dist`, `pages functions build`, and `versions deploy` stay approval-gated). Note the fail-closed `non_flag_seq` edge case: a positional or separate flag value literally equal to `dev` after `pages` (`pages deploy dist --branch dev`), `upload` after `versions` (`versions deploy --message upload`), or `package` after `cloudformation` (`describe-stacks --stack-name package`) also hits the Mode C deny; use `./dev` or `--flag=value` (`--branch=dev`, `--message=upload`, `--stack-name=package`).

**P2 — Mode C refuses `home = "inherit"` (`vault/src/policy/eval.rs`, `vault/src/commands/doctor.rs`)**
- **What:** a Mode C socket refuses a tool with `home = "inherit"`, with the existing `mode_unsupported` code. A new doctor check `mode_c_home_inherit` lists such tools per socket.
- **Why:** an inherited `HOME` hands the tool `~/.ssh`, `~/.aws` and friends, with no path argument for the checks to see (V-01).
- **You decide/do:** **breaking:** tools with `home = "inherit"` stop working on Mode C sockets; set `home = "isolated"` or take the tool off the socket. Run `pvault doctor` after upgrading.
- **Does NOT:** add a deny code, change the wire protocol, the approval card, the Mac app or Telegram. It adds no check for a binary inside the workspace: policy load already refuses that, so audit V-02 needs no code.

**P3 — Crash-safer `pvault policy sign` (`vault/src/commands/policy.rs`)**
- **What:** `sign_flow` writes the policy/signature pair through `write_policy_pair`, which puts the previous policy bytes back if the `.sig` write fails.
- **Why:** today a failed `.sig` write leaves a new policy next to an old signature (V-05).
- **You decide/do:** nothing.
- **Does NOT:** make the pair write atomic. A crash between the two writes still leaves a mismatched pair, which the daemon rejects (fail closed).

**P4 — Honest docs (`README.md`, `docs/pvault-how-it-works.html`, doc comments)**
- **What:** README says what Mode C enforces today, lists the new refusals, notes that `home = "isolated"` is the default (Mode H tools may set `home = "inherit"`), fixes the Telegram Mode C host-files claim, drops `glab` from the preset claim, and notes that a truncated audit tail is not detected without an off-host witness. `deny_shell_meta` is documented as a substitution (`` ` ``, `$(`, `${`) and line-break check. Doctor's opening statement and `mode_h_boundary` check stop calling Mode C "a real prompt-injection boundary".
- **Why:** README and doctor promise an OS-level boundary that the code does not provide (V-01, V-04, V-06, V-11).
- **You decide/do:** nothing.
- **Does NOT:** change `SHELL_META` or any behaviour. The `glab` examples stay: glab works as a custom tool.

**P5 — Audit report status note (`docs/security-audit-2026-12-11.md`)**
- **What:** a short Russian "fix status" section lists what this feature closed and what stays open.
- **Why:** the report should not read as if every finding is still open.
- **You decide/do:** nothing.
- **Does NOT:** close V-01 scenarios A and B. The symlink check-to-use race stays open until a separate sandbox feature.

## Problem(s)

1. **`wrangler pages dev` runs an agent command with the token and no approval.** The Wrangler preset allows the whole `pages` prefix and asks approval only for `pages deploy` and `pages functions` (`vault/src/policy/presets.rs:142`, `:156-166`). The approval rule `["dev"]` is anchored at the first positional token (`vault/src/policy/eval.rs:625-637`), so it never matches `pages dev`. Wrangler spawns the proxy command after `--` with the full env (audit V-12).

2. **Mode C Wrangler runs workspace code on the host.** `deploy`, `dev`, `versions upload` run `[build] command` from `wrangler.toml` through `sh`, with `CLOUDFLARE_API_TOKEN` in env (audit V-03). The agent owns `wrangler.toml` in Mode C. Approval shows argv, not the build command. Mode C adds nothing for Wrangler: `mode_c_rules` returns the default (`presets.rs:383`).

3. **Mode C `aws cloudformation package` reads host files without approval.** The AWS preset allows all of `cloudformation` with no approval prefix (`presets.rs:196`, `:208`). `package` uploads local artifacts named inside the template. Path checks only see argv (`vault/src/policy/eval.rs:1269-1306`), so a template path such as `/home/u/.ssh` is never checked (audit V-01 scenario C).

4. **Mode C accepts `home = "inherit"`.** `select_home` gives such a tool the user's real `HOME` (`vault/src/daemon/exec.rs:149-157`). `evaluate` step 5 checks only `mode` and `workspaces` (`eval.rs:1596-1622`). Only `pvault doctor` warns, and for every socket alike (`vault/src/commands/doctor.rs:657-665`).

5. **`sign_flow` writes the pair with two plain atomic writes.** `vault/src/commands/policy.rs:156-158` writes `policy.toml`, then `.sig`. If the second write fails, a new policy sits next to an old signature. The daemon's editor path already restores the previous bytes in that case (`vault/src/daemon/policy_edit.rs:156-187`).

6. **Docs overclaim.** `README.md:89` says the agent cannot reach "files outside the mapped workspace", and `README.md:236` describes Mode C as "agents in containers without access to the host files", but tools run on the host and only argv is checked. `README.md:25` says every tool runs in an isolated ephemeral `HOME`, without noting `home = "inherit"` in Mode H. `README.md:10` lists `glab`, which has no preset (`presets.rs:15-21`). `README.md:27` calls the audit log tamper-evident without saying tail truncation is invisible. `docs/pvault-how-it-works.html:866` calls Mode C a "hard boundary"; `:861` says the agent cannot erase the log. Doctor's opening statement tells the operator to use Mode C "for a real prompt-injection boundary" (`vault/src/commands/doctor.rs:61`), and `check_mode_h` (`doctor.rs:298-310`) repeats "use Mode C for that" two lines below it. `SHELL_META` (`eval.rs:573-574`) is described as "shell metacharacters" in the denial message (`eval.rs:833`) and Mac Rules help (`macos/Sources/PvaultMenuBar/Views/ToolRulesForm.swift:1140`), while Rust docs omit that it only blocks command substitution (`` ` ``, `$(`), parameter expansion (`${`) and line breaks (audit V-06).

## Goals

1. `wrangler pages dev` requires approval in Mode H and is denied on a Mode C socket (`deny_prefixes` runs before approval) (Problem 1).
2. On a Mode C socket the Wrangler preset denies `deploy`, `publish`, `dev`, `versions upload`, `pages dev`; manifests and global rules cannot lift it (Problem 2).
3. On a Mode C socket the AWS preset denies `cloudformation package` (Problem 3).
4. A Mode C socket refuses a tool with `home = "inherit"` (Problem 4).
5. `pvault doctor` names every tool a Mode C socket will refuse for Goal 4 (Problem 4).
6. `sign_flow` restores the previous policy bytes when the `.sig` write fails (Problem 5).
7. README, the HTML explainer, doctor's opening statement / `mode_h_boundary` check and doc comments state what the code enforces (Problem 6).
8. No new dependency, no new `unsafe`, no new deny code, no wire or client change; `CC=/bin/false cargo build -p pentimento-agent-vault` stays green (all problems).

## Non-goals

1. No child sandbox (Landlock, mount namespace, seccomp). The symlink check-to-use race of audit V-01 scenarios A and B stays open until a separate feature. Mode C is still not an OS-level boundary after this change.
2. No off-host audit witness. V-04 is documentation only here.
3. No new policy keys, no signed opt-in flag for Mode C deploys, no change to `allow_git_workspace`.
4. No change to `SHELL_META`, the notifier, `restore` or `agent-launch` (V-06 list, V-07, V-08, V-09, V-10).
5. No investigation of the `.git/config` hypothesis (audit section 3.1).
6. Mode H behaviour is unchanged, except that any Wrangler `pages … dev …` positional sequence (including `wrangler pages dev`) now needs approval. (Audit §6 item 1 suggested denying `pages dev` in every mode; Mode H keeps approval because Mode H is not a hard boundary and the approval card displays the `-- <cmd>` argv.)
7. No exec-time check that `exec`/`interpreter` lies outside the socket workspace (audit V-02). Policy validation already refuses such a tool at load and at signing, by lexical and resolved path (`vault/src/policy/schema.rs:681-711`), and `pvault tool add` does the same (`vault/src/commands/tool.rs:584-610`). Only someone who can write outside the workspace can change that later, and that is not the container agent.

## Mode C preset rules

### Data shape

`ModeCRules` (`presets.rs:351-357`) gains one field:

```rust
pub struct ModeCRules {
    pub extra_deny_options: Vec<&'static str>,
    pub extra_deny_prefixes: Vec<Vec<&'static str>>,   // new
    pub extra_approve_prefixes: Vec<Vec<&'static str>>,
    pub immutable_env: Vec<(&'static str, &'static str)>,
    pub required_static_env: Vec<&'static str>,
}
```

### Rule tables after the change

Wrangler preset, all modes (`static WRANGLER`, `presets.rs:134-182`). Only `approve_prefixes` changes; `["pages", "dev"]` is inserted right after `["pages", "functions"]`:

| approve_prefixes (in order) |
|---|
| `deploy`, `publish`, `delete`, `secret`, `versions deploy`, `versions upload`, `pages deploy`, `pages functions`, **`pages dev`** (new), `dev` |

`mode_c_rules(name, allow_git_workspace)` (`presets.rs:360-385`):

| Preset | extra_deny_prefixes (new) | Other Mode C fields |
|---|---|---|
| `gh` (either flag) | none | unchanged |
| `wrangler` | `deploy`, `publish`, `dev`, `versions upload`, `pages dev` | none (was `ModeCRules::default()`) |
| `aws` | `cloudformation package` | `extra_deny_options` unchanged (`--recursive`, `--follow-symlinks`) |
| `psql`, `stripe` | none | `ModeCRules::default()` |

`allow_git_workspace` has no effect on Wrangler or AWS. Other Wrangler subcommands that can run `[build] command` or re-bundle workspace code (notably `types`, verified to call `getEntry()` in audit §3.1) are not in `WRANGLER.allow_prefixes` (`presets.rs:136-150`), so they are already denied in every mode.

### Merge

`effective_rules` (`eval.rs:498-512`) adds two lines in the Mode C block, next to the `extra_deny_options` union:

```rust
let deny: Vec<Vec<String>> = c.extra_deny_prefixes.iter().map(|p| owned_strs(p)).collect();
union_into(&mut r.deny_prefixes, &deny);
```

Deny prefixes are a union, and manifests only add (`eval.rs:516-518`). So neither a manifest nor a global `[tools.X.args]` can remove a Mode C deny. An operator who drops `preset = "wrangler"` from the tool loses every preset rule; that is an operator choice, not an agent bypass.

### Matching

`check_args` checks `deny_prefixes` before any approval rule, with both `prefix_matches` on the leading path and `anchored_subseq_matches` on the fail-closed positional sequence `non_flag_seq` (`eval.rs:597-637`, `:792-798`). Results per mode:

| argv | Mode H | Mode C |
|---|---|---|
| `pages dev -- ./x.sh` | approve `pages dev` | deny `deny_prefixes: pages dev` |
| `pages --port 8788 dev` | approve `pages dev` | deny `deny_prefixes: pages dev` |
| `deploy` | approve `deploy` | deny `deny_prefixes: deploy` |
| `publish` | approve `publish` | deny `deny_prefixes: publish` |
| `dev` | approve `dev` | deny `deny_prefixes: dev` |
| `versions upload` | approve `versions upload` | deny `deny_prefixes: versions upload` |
| `versions --dry-run upload` | approve `versions upload` | deny `deny_prefixes: versions upload` |
| `versions deploy` | approve `versions deploy` | approve `versions deploy` (unchanged) |
| `versions deploy --message upload` | approve `versions deploy` | deny `deny_prefixes: versions upload` (fail-closed `non_flag_seq`*) |
| `versions deploy --message=upload` | approve `versions deploy` | approve `versions deploy` (`--message=upload` dropped by `non_flag_seq`) |
| `deployments list` | allow | allow (token match is exact, `eval.rs:193-215`) |
| `types` | deny (not in `allow_prefixes`) | deny (not in `allow_prefixes`) |
| `pages deploy dist` | approve `pages deploy` | approve `pages deploy` (unchanged) |
| `pages deploy dist --branch dev` | approve `pages deploy` | deny `deny_prefixes: pages dev` (fail-closed `non_flag_seq`*) |
| `pages deploy dist --branch=dev` | approve `pages deploy` | approve `pages deploy` (`--branch=dev` dropped by `non_flag_seq`) |
| `pages project create dev` | approve `pages dev`* | deny `deny_prefixes: pages dev`* |
| `pages functions build` | approve `pages functions` | approve `pages functions` (unchanged) |
| aws `cloudformation package --template-file t.yaml --s3-bucket b` | allow | deny `deny_prefixes: cloudformation package` |
| aws `cloudformation --region us-east-1 package --template-file t.yaml --s3-bucket b` | allow | deny `deny_prefixes: cloudformation package` |
| aws `cloudformation describe-stacks` | allow | allow |
| aws `cloudformation describe-stacks --stack-name package` | allow | deny `deny_prefixes: cloudformation package`* |

\* **Accepted fail-closed trade-off:** `non_flag_seq` retains every non-`-` token (including separate flag values) so boolean-flag smuggling cannot hide a subcommand. Consequently, a positional or separate flag value literally equal to `dev` after `pages` (such as `pages deploy dist --branch dev` or `pages project create dev`), `upload` after `versions` (`versions deploy --message upload`), or `package` after `cloudformation` (`describe-stacks --stack-name package`) also matches `anchored_subseq_matches`. Passing `--flag=value` (`--branch=dev`, `--message=upload`, `--stack-name=package`) avoids this because `-…` tokens are omitted from `non_flag_seq`.

Denials use `arg_denied` (`DenyCode::ArgDenied`), as every preset deny does today.

## Mode C HOME check

### Placement in `evaluate`

Step 5, right after the `brokered_exec` check (`eval.rs:1602-1607`) and before the `workspaces` glob check:

```
step 2  named-socket tool scope        -> tool_not_configured
step 3  cwd resolution                 -> cwd_mismatch
step 4  manifests                      -> manifest_* / policy_rollback
step 5  tool lookup                    -> tool_not_configured
        mode != brokered_exec          -> mode_unsupported
  NEW   Mode C && rule.home == Inherit -> mode_unsupported
        workspaces glob                -> workspace_not_allowed
step 6  effective rules, static env
step 7  check_args, check_path_tokens
```

The condition is `mode == ModeKind::ContainerC && rule.home == HomeMode::Inherit`. The denial message is a fixed string plus the tool name:

```
tool '<tool>' has home = "inherit", which is not allowed on an agent socket
```

`reverify_after_approval` calls `evaluate` again via `evaluate_unlocked` after the human decides (`vault/src/daemon/approval.rs:748-751`, `vault/src/daemon/agent.rs:502`), so the check also runs after approval. Because step 5 runs before step 6 (`required_static_env`), a Mode C tool with `home = "inherit"` and missing static env (e.g. `gh` without `GH_REPO`) gets `mode_unsupported`, not `tool_not_configured`. Mode H skips the check: the same tool keeps working on the host socket.

Why at evaluation and not at policy validation: a validation error would make the whole signed policy unloadable after an upgrade and stop every tool. A per-request denial breaks only the affected tool on the affected socket.

### `pvault doctor`

One new check, `mode_c_home_inherit`, built with `with_policy` like the other policy checks (`doctor.rs:120-125`, `:474-483`). It goes right after `home_inherit` in `collect_checks`.

```
seen = set()
for sock in policy.agent_sockets:             # policy order
    for tool in sock.tools:                   # socket order
        if policy.tools.get(tool)?.home == Inherit:
            if seen.insert((sock.name, tool)):
                flag "<esc(sock.name)>/<esc(tool)>"
```

| Situation | Level | Detail |
|---|---|---|
| no readable policy | Warn | `skipped: no readable policy.toml` (existing wrapper) |
| no `[[agent_sockets]]` | Ok | `no agent sockets configured` |
| nothing flagged | Ok | `no tool on an agent socket inherits the real HOME` |
| any flag | Warn | `refused on agent sockets (home = "inherit"): box/gh, box/aws` |

Names are escaped with `esc` (`doctor.rs:104-106`), deduplicated per `(socket, tool)` pair (because `load_policy_unverified` does not run schema validation and `validate_sockets` at `schema.rs:566-626` does not forbid duplicate entries in `sock.tools`), and joined with `", "` (matching `list_tools` at `doctor.rs:652`, not the `"; "` `join` helper at `:108-110`). The level is Warn, like `home_inherit`; doctor does not exit `1` for it. The existing `home_inherit` check stays as is.

README step 4 (`README.md:46`) says doctor runs 18 checks; it becomes 19.

## Policy pair write

### Today

```
pvault policy sign      commands/policy.rs:270-279  reads candidate from policy_path (:275)
tool/approver commands  commands/tool.rs:538-582    global text from load_base (:538-559) via sign_and_report (:561-582)
          \                       /
           sign_flow (policy.rs:89-164)
             counter -> rewrite version -> preview -> confirm -> PolicySignConfirm -> sig_text
             write_atomic(policy, &rewritten)  (:157)
             write_atomic(sig, sig_text)       (:158)   <- failure leaves new policy + old sig
             PolicyCommit
```

### After

`sign_flow` replaces lines 157-158 (keeping line 156's `scope.files` lookup) with one call to a new private helper in `commands/policy.rs`, passing `&rewritten` (the version-bumped bytes confirmed by `PolicySignConfirm`, **not** the raw `candidate` parameter of `sign_flow`), and updates `sign_flow`'s doc comment (`policy.rs:85-88`) to say the pair is written through `write_policy_pair` (restoring previous bytes if `.sig` fails):

```rust
/// Reads the on-disk policy bytes, then writes the signed pair with
/// `write_policy_pair` (restores them if the `.sig` write fails).
fn write_signed_pair(policy: &Path, sig: &Path, max_len: usize,
                     rewritten: &[u8], sig_text: &[u8]) -> PvResult<()>
```

Call site in `sign_flow`: `write_signed_pair(&policy_path, &sig_path, scope.max_len(), &rewritten, sig_text.as_bytes())?;`.

1. `previous = fs_io::read_regular_bounded_opt(policy, max_len)?` (`vault/src/fs_io.rs:149-159`), read right before the first write. `max_len` is `scope.max_len()` (`vault/src/policy/sign.rs:93-99`).
2. `previous` is `None` (file gone) → return `IoError` `"<file name> disappeared during signing; nothing was written"`. Nothing is written and `PolicyCommit` is not sent, so the counter does not move.
3. A read error (symlink, FIFO, too large) → return it. Nothing is written.
4. Otherwise call `crate::daemon::policy_edit::write_policy_pair(policy, sig, rewritten, sig_text, &previous)` (`policy_edit.rs:159-187`).

Where `previous` comes from, per caller:

| Caller | Policy file before signing | `previous` | Pair after a failed `.sig` write |
|---|---|---|---|
| `pvault policy sign` (global) | edited text the user asks to sign (`policy.rs:275`) | those bytes | edited text + old `.sig` (same as before signing) |
| `pvault policy sign --project DIR`, first signing | `.pvault.toml` exists (it was just read, `policy.rs:275`); no `.sig` yet | those bytes | unsigned manifest, no `.sig` (same as before) |
| `pvault policy sign --project DIR`, later signing | edited manifest + old `.sig` | those bytes | edited manifest + old `.sig` |
| `tool …` / `approver …` (`tool.rs:561-582`, `approver.rs:343`, `:382`) | verified signed policy, or the unsigned base with `--rebase-unsigned` (`tool.rs:538-559`) | those bytes | the file as it was before signing |

So "restore previous" always means "put back what was on disk when signing began". A missing file only happens if something deletes it during the flow; that case fails closed (step 2).

### `write_policy_pair` messages and doc comment

`write_policy_pair` now serves project manifests too, so:
- Update its doc comment (`policy_edit.rs:156-158`) to say it restores the `previous` on-disk bytes (for the daemon editor that is the old valid pair; for `sign_flow` it is the pre-signing file).
- Its messages take the file names from the paths (`Path::file_name`) instead of hard-coding `policy.toml`:

```
cannot write <sig name>: <e>; previous <policy name> restored
cannot write <sig name>: <e>; restoring <policy name> also failed: <e2>; run pvault policy verify on the host
```

For the global scope these are byte-identical to today, so the existing tests `write_pair_restores_policy_on_sig_failure` and `write_pair_restore_failure_mentions_policy_verify` (`policy_edit.rs:572-616`) pass unchanged. (For a project manifest double failure, the trailing hint still says `run pvault policy verify on the host` rather than passing `--project <dir>` — a deliberate trade-off to keep `write_policy_pair` scope-agnostic and existing global messages exact.) The function stays in `daemon/policy_edit.rs`; `commands` already imports from `daemon` (`doctor.rs:22`).

## Documentation

### `deny_shell_meta` (V-06, text only)

| Place | New text (meaning) |
|---|---|
| `eval.rs:573` (`SHELL_META` doc) | Substrings rejected with `shell_meta_denied` when `deny_shell_meta` is set: command substitution (`` ` ``, `$(`), parameter expansion (`${`) and line breaks. It is not a shell-injection filter: tools run without a shell, and `;`, `|`, `&`, `>`, quotes pass through. |
| `eval.rs:110` (`EffectiveRules::deny_shell_meta`) | One-line doc: rejects argv containing any [`SHELL_META`] substring. |
| `eval.rs:719-731` (`check_args` doc) | Name the step "`deny_shell_meta` (command substitution, `${` parameter expansion and line breaks, `shell_meta_denied`)". |
| `schema.rs:142-143` (`ArgRules::deny_shell_meta`) | Doc comment: default `true`; rejects argv tokens with command substitution (`` ` ``, `$(`), parameter expansion (`${`) or line breaks (see `SHELL_META`); not a general shell-metacharacter filter. |

`SHELL_META`, the denial message and `shell_meta_constant_exact` (`eval.rs:3164-3169`) do not change. README only lists the key name (`README.md:303`), so it needs no change for V-06. The Mac Rules editor help string (`macos/Sources/PvaultMenuBar/Views/ToolRulesForm.swift:1140`) keeps its old wording until a separate Swift change (Out of scope).

### README

| Line | Change |
|---|---|
| `README.md:10` | "Built-in presets for gh, wrangler, aws, psql and stripe. Any other CLI (for example glab) runs as an explicitly pinned custom executable with its own argument rules." |
| `README.md:25` | Change "in an isolated ephemeral `HOME`" to "in an isolated ephemeral `HOME` by default (Mode H tools may set `home = "inherit"`)". |
| `README.md:27` | Append: "Without a witness off the host, deleting or truncating the tail of the log while the daemon is stopped is not detected." |
| `README.md:46` | "Run 19 security & hygiene checks". |
| `README.md:89` | Replace the Mode C bullet (text below). |
| `README.md:236` | Change "In Mode C (agents in containers without access to the host files)" to "In Mode C (agents in containers that cannot reach the daemon or bridge key files)". |
| `README.md:297` | Change "(see `pvault doctor` and Mode C above)" to "(see `pvault doctor`; Mode C is stronger but not an OS-level sandbox, see above)". |

New Mode C bullet:

> - **Mode C (container / sandbox):** configure `[[agent_sockets]]` in `~/.pvault/policy.toml` and mount **only** `~/.pvault/run/sockets/<name>:/run/pvault` into the container. The agent process cannot reach `admin.sock`, `approver.sock`, `vault.pv`, the global policy (`policy.toml`, `policy.toml.sig`), or host `/proc`. Brokered tools still run **on the host** under your UID. What Mode C enforces is argv and path-token checks (file arguments must resolve inside the workspace), a cleaned child env and an isolated `HOME`. It is **not** an OS-level sandbox: a tool can still read a host file or directory named inside another file or config (such as `pages_build_output_dir` in `wrangler.toml`, or `.git/config`), a symlink inside a directory argument, or a file argument swapped for a symlink after the check. On an agent socket pvault also refuses tools with `home = "inherit"`, `wrangler deploy` / `publish` / `dev` / `versions upload` / `pages dev`, and `aws cloudformation package`. Run those on the host — first reviewing the build command in whichever Wrangler config is loaded (`wrangler.json`, `wrangler.jsonc`, `wrangler.toml`, or `.wrangler/deploy/config.json`) because the container agent can edit them and approving `deploy`/`dev`/`versions upload` runs that command with your token, and checking local artifact paths in the CloudFormation template before running `aws cloudformation package` (which is not approval-gated on the host).

### `docs/pvault-how-it-works.html`

| Line | Change (Russian, like the page) |
|---|---|
| `:861` | "…откатить версию или незаметно изменить лог. Обрезку хвоста лога при остановленном демоне без внешнего свидетеля не видно." |
| `:866` | "…В Mode C контейнер видит только один `agent.sock`. Инструменты при этом запускаются на хосте: Mode C проверяет аргументы и пути и изолирует env и HOME, но это не песочница ОС." |

The page's `glab` walkthrough (`:687-1117`) shows glab as a pinned custom tool and stays.

### Doctor's opening statement and `mode_h_boundary` check

`MODE_H_STATEMENT` (`doctor.rs:61`) keeps its first two sentences. The last sentence changes:

| | Text |
|---|---|
| Old | Use Mode C (container/sandbox mounting only a workspace-pinned agent socket directory) for a real prompt-injection boundary. |
| New | Mode C (container/sandbox mounting only a workspace-pinned agent socket directory) is stronger: the agent cannot reach `admin.sock`, `approver.sock`, `vault.pv` or the global policy (`policy.toml`, `policy.toml.sig`). It is not an OS-level sandbox: brokered tools still run on the host. |

The doc comment above the constant no longer says "verbatim". `statement_printed_first` (`doctor.rs:1349-1374`) asserts the new ending.

`check_mode_h` (`doctor.rs:298-310`, check `mode_h_boundary`, printed immediately below `MODE_H_STATEMENT`) also updates its wording so it does not contradict the opening statement:

| | Text |
|---|---|
| Old | Mode H (same-UID shims) is not a security boundary against a prompt-injected agent running as your user; use Mode C for that |
| New | Mode H (same-UID shims) is not a security boundary against a prompt-injected agent running as your user; Mode C isolates the daemon's control sockets and files, though brokered tools still run on the host |

The macOS `PT_DENY_ATTACH` suffix (`doctor.rs:304-308`) stays unchanged.

### Audit report

P5 adds a section `## 7. Статус исправлений (2026-12-12)` before the final `---` and closing line of `docs/security-audit-2026-12-11.md` (`:448-450`, i.e. after `:446`):

| Finding | Status line |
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

## File-level changes

| File | Change |
|---|---|
| `vault/src/policy/presets.rs` | Insert `["pages", "dev"]` into `WRANGLER.approve_prefixes` right after `["pages", "functions"]`. Add `ModeCRules::extra_deny_prefixes`; fill it for Wrangler and AWS in `mode_c_rules`. Update `preset_tables_match_spec` and `mode_c_rules_gh_and_aws`. |
| `vault/src/policy/eval.rs` | Add `HomeMode` to the non-test `policy::schema` import (`:27-30`). Union `extra_deny_prefixes` into `deny_prefixes` in `effective_rules`. Deny `home = "inherit"` on a Mode C socket in `evaluate` step 5. Doc comments for `SHELL_META`, `EffectiveRules::deny_shell_meta`, `check_args`. New and updated tests. |
| `vault/src/policy/schema.rs` | Doc comment on `ArgRules::deny_shell_meta`. No logic change. |
| `vault/src/commands/doctor.rs` | New `check_mode_c_home_inherit` (`mode_c_home_inherit`) after `home_inherit`. New last sentence of `MODE_H_STATEMENT` and updated `check_mode_h` detail. Update the check-order test and the statement test; add `mode_c_home_inherit_warned`. |
| `vault/src/commands/policy.rs` | `sign_flow` calls new `write_signed_pair` (passing `&rewritten`), which reads `previous` and calls `write_policy_pair`, and updates `sign_flow`'s doc comment (`:85-88`). Unit tests. |
| `vault/src/daemon/policy_edit.rs` | Update `write_policy_pair` doc comment (`:156-158`) and make its error messages use the paths' file names. Behaviour otherwise unchanged. |
| `vault/tests/named_socket.rs` | Three integration tests: `wrangler_mode_c_deploy_denied`, `aws_mode_c_cloudformation_package_denied`, and `home_inherit_tool_refused_on_named_socket`. |
| `README.md` | Lines 10, 25, 27, 46, 89, 236, 297 as above. |
| `docs/pvault-how-it-works.html` | Lines 861 and 866 as above. |
| `docs/security-audit-2026-12-11.md` | New section 7 "Статус исправлений" (P5). |

## Tests

Gates, as in earlier plans (`plans/done/2026-12-11-mac-daemon-control/plan-v1.0.md:1013-1018`, `plans/done/2026-12-10-mac-policy-editor/plan-v1.0.md:669-675`):

- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test` (root default members `core`, `vault`)
- `cargo test -p pentimento-agent-vault --features insecure-test-kdf`
- `CC=/bin/false cargo build -p pentimento-agent-vault`

No Swift change, so no `swift test` gate.

### Unit — `vault/src/policy/presets.rs`

- `preset_tables_match_spec` (`:868-1123`): Wrangler `approve_prefixes` expectation gains `"pages dev"` after `"pages functions"`.
- `mode_c_rules_gh_and_aws` (`:1125-1177`): assert `extra_deny_prefixes` is empty for `gh` (both flags); AWS equals `[["cloudformation","package"]]` for both flags; Wrangler equals the five prefixes, in table order, for both flags, and has no other Mode C field. The `for other in [Wrangler, Psql, Stripe]` default loop becomes `[Psql, Stripe]`.

### Unit — `vault/src/policy/eval.rs`

- `arg_rules_table` (`:2637-3088`): add `wrangler_c = preset_rules(Wrangler, ContainerC)` and use the existing `aws_c`. Add every row of the Matching table above for both modes, including `pages dev -- ./x.sh`, `pages --port 8788 dev`, `versions upload`, `versions --dry-run upload`, `versions deploy --message upload`, `versions deploy --message=upload`, `deployments list`, `types`, `pages deploy dist`, `pages deploy dist --branch dev`, `pages deploy dist --branch=dev`, `pages project create dev`, and all `cloudformation` rows (including flag-interleaved `cloudformation --region us-east-1 package` and `describe-stacks --stack-name package`).
- `merge_nested_intersects_allows_unions_denies` (`:2238-2341`): Wrangler in Mode C has `deploy` in `deny_prefixes`, and a manifest setting `allow_prefixes = [["deploy"]]` and `approve_prefixes = [["deploy"]]` cannot lift it; Mode H does not have `deploy` in `deny_prefixes`.
- New `mode_c_refuses_inherit_home` (next to `gh_mode_c_requires_gh_repo_and_immutable_git_dir`, `:4102-4147`): on `named(&f, &["gh"])` with `GH_REPO` set, a `gh` rule with `home = Inherit` → `ModeUnsupported`, and the message names the tool; with `GH_REPO` omitted, the same `home = Inherit` rule still returns `ModeUnsupported` (step 5 precedes step 6); the same rule on the host socket evaluates `Ok`; with `home = Isolated` (and `GH_REPO` set) the named socket evaluates `Ok`. A tool not on the socket still gives `ToolNotConfigured` first.
- `shell_meta_constant_exact` (`:3164-3169`): unchanged and must still pass.

### Unit — `vault/src/commands/doctor.rs`

- `all_checks_emitted_in_order_and_project_manifests_mapped` (`:1430-1507`): insert `"mode_c_home_inherit"` after `"home_inherit"`.
- New `mode_c_home_inherit_warned`:
  - policy with socket `box` listing `gh` (isolated), `inh1` (inherit), `inh2` (inherit), a duplicate `inh1`, and an unknown tool `ghost`, plus a tool `other` (inherit) on no socket → Warn with exact detail `refused on agent sockets (home = "inherit"): box/inh1, box/inh2` (verifies `", "` separator, deduplication, ignoring unknown tool names, and excluding non-socket tools);
  - policy with socket `box` listing only `gh` (isolated) → Ok `no tool on an agent socket inherits the real HOME`;
  - policy without sockets → Ok `no agent sockets configured`.
  - `home_inherit_and_non_preset_warned` (`:1377-1427`) is unchanged.
- `statement_printed_first` (`:1349-1374`): the `ends_with` assertion expects `brokered tools still run on the host.`; assert `mode_h_boundary` detail does not contain `use Mode C for that` and contains `brokered tools still run on the host`; the other assertions are unchanged.

### Unit — `vault/src/commands/policy.rs` and `vault/src/daemon/policy_edit.rs`

- New `write_signed_pair_restores_on_sig_failure`: `.pvault.toml.sig` is a non-empty directory, so the rename fails for real. Expect an error starting `cannot write .pvault.toml.sig: ` and ending `previous .pvault.toml restored`; `.pvault.toml` holds the old bytes.
- New `write_signed_pair_missing_policy_writes_nothing`: no policy file → `IoError` containing `disappeared during signing`; neither file exists afterwards.
- New `write_signed_pair_writes_both`: happy path; both files hold the new bytes.
- `write_pair_restores_policy_on_sig_failure`, `write_pair_restore_failure_mentions_policy_verify` (`policy_edit.rs:572-616`): unchanged, must pass.

### Integration — `vault/tests/named_socket.rs`

- New `wrangler_mode_c_deploy_denied`: build a version 3 policy from `policy_text(&s.root, 3, true)` by appending `tool_section("wrangler", &tool_copy(&s.root, "wrangler"), "preset = \"wrangler\"\n")` and adding `"wrangler"` to the `box` socket's `tools` list, then `commit_global`; `wrangler deploy` on the named socket → `ArgDenied`, `wrangler deployments list` runs.
- New `aws_mode_c_cloudformation_package_denied` (next to `aws_mode_c_recursive_denied`, `:912-928`): `cloudformation package --template-file t.yaml --s3-bucket b` → `ArgDenied`; `cloudformation describe-stacks` runs.
- New `home_inherit_tool_refused_on_named_socket`: `commit_global` (`:311`) a version 3 policy (inserting `home = "inherit"` on `aws` in `policy_text(&s.root, 3, true)`); `aws s3 ls` on the named socket → `ModeUnsupported`, and running `pvault(&s.root).current_dir(&s.project).args(["shim", "aws", "--", "s3", "ls"])` on the host socket (following `:848-863`, avoiding `CwdMismatch` from `raw_exec_at`) succeeds.
- Existing `vault/tests/policy_signing.rs` tests `cli_policy_sign_accept_writes_and_commits` and `cli_policy_sign_declined_leaves_disk_untouched` (`:601-688`) must still pass.

### Manual

- Mode H: `wrangler pages dev -- true` through the shim shows an approval card with `approve_prefix: pages dev`.
- Mode C: from a container, `wrangler deploy` is denied with `deny_prefixes: deploy`.
- `pvault doctor` on a policy with an inherit-home tool on a socket prints `warn mode_c_home_inherit: …`.

## Failure modes & decisions

| Failure | Behaviour |
|---|---|
| Container agent runs `wrangler deploy`/`publish`/`dev`/`versions upload`/`pages dev` | `arg_denied` `deny_prefixes: <prefix>`; no opt-out |
| Container agent hides the subcommand behind a flag (`pages --port 1 dev`) | Still denied: deny prefixes also match the anchored positional sequence |
| Container agent runs `aws cloudformation package` | `arg_denied` `deny_prefixes: cloudformation package` |
| Separate flag value or positional literally equals `dev` after `pages` (`pages deploy dist --branch dev`), `upload` after `versions` (`versions deploy --message upload`), or `package` after `cloudformation` (`describe-stacks --stack-name package`) | Accepted fail-closed false positive from `non_flag_seq` (Mode C: `arg_denied`; Mode H `pages … dev`: approval). Use `--flag=value` (`--branch=dev`, `--message=upload`, `--stack-name=package`) to avoid |
| Manifest or global args try to re-allow a Mode C deny | Impossible: deny prefixes are unioned |
| Host agent runs `wrangler pages dev -- cmd` | Approval card `approve_prefix: pages dev` |
| Tool with `home = "inherit"` on a Mode C socket | `mode_unsupported` `tool '<t>' has home = "inherit", which is not allowed on an agent socket`; checked at every evaluation and again after approval; same tool works on the host socket |
| Doctor finds a refused tool | Warn, exit code unchanged |
| `.sig` write fails in `sign_flow` | Previous policy bytes restored; error names both files; no `PolicyCommit`, counter unchanged |
| Restore also fails | Error says so and points to `pvault policy verify`; daemon rejects the mismatched pair (fail closed) |
| Policy file vanished between reading the candidate and writing | Error `… disappeared during signing; nothing was written`; nothing written |
| Crash between the two writes | Mismatched pair on disk; daemon rejects it until re-signed (unchanged, fail closed) |
| Symlink swapped after the path check (V-01 A/B) | Not addressed; documented in README as a Mode C limit |

## Out of scope

- Child sandbox (Landlock, mount namespace, seccomp) and fd-passing of file arguments (audit V-01 recommendations 2, 4).
- Approval-card warnings for file-reading commands and showing `build.command` in the card (V-01 rec. 6, V-03 rec. 3).
- Review of other whole-prefix allows (`pages`, `d1`, `kv`, `r2`, `logs`, other `cloudformation` subcommands) beyond the ones named here, including `wrangler pages deploy` directory / `pages_build_output_dir` uploads in Mode C (`wrangler pages deploy` stays approval-gated here, documented in README and tracked in audit V-01 until the Mode C sandbox; deprecated or alternative `pages` subcommands such as `pages publish` or `pages deployment create` remain part of the unreviewed `pages` whole-prefix allow) (V-12 rec. 3).
- Mode C deny or approval for upload commands that read one file (`wrangler r2 object put --file`, `aws s3 cp`, `gh issue create --body-file`) (V-01 rec. 7).
- Running `wrangler deploy` safely in Mode H: approval still runs `[build] command` with the token.
- Off-host audit witness and signed rotation boundaries (V-04).
- Atomic pair storage (`RENAME_EXCHANGE` or a single file) (V-05).
- Everything in audit V-02: `execveat` by fd, and an exec-time location re-check (see Non-goal 7).
- Sign-preview warnings: they already flag `home = inherit` (`sign.rs:743-752`); no new socket-aware warning.
- The `--tools gh,glab` examples (`README.md:103`, `:164`): glab is a valid custom tool.
- `SHELL_META` contents, notifier, `restore`, `agent-launch`, `.git/config` hypothesis.
- Any change to the Mac app (including the `deny_shell_meta` help string at `macos/Sources/PvaultMenuBar/Views/ToolRulesForm.swift:1140`), Telegram bridge, wire protocol, `ApprovalView` or deny codes.

## Rollout

- **P1** — `presets.rs` (`pages dev` approval, `extra_deny_prefixes` for Wrangler and AWS) and `effective_rules` union, with preset and `arg_rules_table` tests and the `wrangler_mode_c_deploy_denied` / `aws_mode_c_cloudformation_package_denied` integration tests; ends with all gates green.
- **P2** — `home = "inherit"` denial in `evaluate` step 5, doctor `mode_c_home_inherit`, eval/doctor unit tests and the `home_inherit_tool_refused_on_named_socket` integration test; ends with all gates green.
- **P3** — `write_signed_pair` (passing `&rewritten`) in `sign_flow`, updated doc comment and file-name messages in `write_policy_pair`, unit tests; ends with all gates green.
- **P4** — doc comments (`eval.rs`, `schema.rs`), `MODE_H_STATEMENT` + `check_mode_h` and their tests, `README.md` lines 10/25/27/46/89/236/297, `docs/pvault-how-it-works.html` lines 861/866; ends with all gates green.
- **P5** — section 7 "Статус исправлений" in `docs/security-audit-2026-12-11.md` (before `---` at `:448-450`); ends with all gates green.

## As-built notes

- **Scope & deviations:** P1–P5 landed on `fix/audit-policy-fixes` matching the spec and plan File Map one to one, with no deviations in production code, messages, or docs. In `doctor.rs`'s `statement_printed_first` test, the negative check uses `concat!("use Mode C ", "for that")` so the source-wide grep check in T4.2 stays empty while asserting the exact string at runtime.
- **Review outcome:** independent review of the full branch diff against `main` and `spec.md` returned no findings.
- **Verification scope:** all automated Rust gates passed (`cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test`, `cargo test -p pentimento-agent-vault --features insecure-test-kdf`, `CC=/bin/false cargo build -p pentimento-agent-vault`, plus scope checks for dependencies, `unsafe`, and untouched `ipc`/client crates). The three manual host smoke tests (real `wrangler` in Mode H / Mode C container and live `pvault doctor`) were skipped pending operator environment verification.
- **Follow-ups (separate features):** verify the `.git/config` hypothesis under `allow_git_workspace` (audit §3.1), add a Mode C child sandbox (Landlock / mount namespace for V-01 scenarios A/B and directory uploads), and add an off-host audit witness (V-04).
