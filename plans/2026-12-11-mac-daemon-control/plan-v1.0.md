# macOS Daemon Control Implementation Plan v1.0

**Date:** 2026-12-11
**Status:** in-progress
**Spec:** ./spec.md
**Goal:** Let an operator see vault status, lock, unlock, extend the TTL and read or verify the audit log from `PvaultMenuBar.app`. A scoped, MAC-protected control session on `admin.sock` never sets `AdminConn::authenticated` and sends `ROOT` only on an explicit Unlock.
**Architecture:** P1 adds a control session to `pvaultd`'s existing `admin.sock` (`ctl_*` messages, `PNAVCTRL-*` BLAKE3 MACs under a per-session `K_sess`, strict `seq`, bounded `audit_tail` / `audit_verify` replies), a separate `ctl_unlock` path that shares one unlock core with `auth_unlock`, the relays `pvault ctl-stdio [--control-only]` and the Mac helper `pvault ctl-client` (NDJSON). P2 adds the popover Vault strip (`VaultControlModel`), a shared `PasswordCache` with a `wipes` subject, the secure-window wipe rule, Touch ID and KDF-pin wiring and new prompt texts. P3 adds the native Audit window (`AuditViewerModel`, filters, Verify Chain banner).
**Tech Stack:** Rust 1.88 pure-Rust workspace (`pentimento-agent-vault`: `blake3` keyed hashing, `base64`, `zeroize`, `serde`/`serde_json`, `clap` 4, `rustix`; no new dependencies, no C, no network). Swift 5.9 SwiftPM executable for macOS 13+ (AppKit `NSPanel` / `NSAlert` / `NSWindow`, SwiftUI, `LocalAuthentication`, Combine), assembled by the unchanged `macos/scripts/build-app.sh`.

> For agentic workers: implement task-by-task. Checkbox syntax for tracking.

---

## Conventions for every task

- **Commits:** the orchestrator commits after each task or gate. Implementers never run `git commit`, `git push` or branch commands.
- **Commands** run from the repo root `/wrk/dev/agent-vault` and are spelled out in full.
- **Shorthand variables** used only inside steps:
  - `VT="cargo test -p pentimento-agent-vault --features insecure-test-kdf"`. Every step that uses `$VT` expands to exactly that command.
  - `BASE` is the commit recorded in T0.G (`git rev-parse HEAD` at baseline). Gates compare protected files against it.
- **Test filters:**
  - Unit tests use the module path (`$VT --lib <module>::tests::<name>`).
  - Integration tests in the new `vault/tests/ctl.rs` are a child module of the `policy_edit` target, so they run as `$VT --test policy_edit <name-prefix>`. Their full names are `ctl::<name>`, and a prefix such as `ctl_auth_` matches them.
- **Red signal:**
  - "Expect FAIL (compile)" means `error[E0425]`/`E0412`/`E0432`/`E0433`/`E0599`/`E0063`/`E0004` caused by the new test or the new match arm (unresolved item, missing field, non-exhaustive match).
  - "Expect FAIL (assert)" means a test-assertion panic.
  - Swift: "expect FAIL (compile)" means `error: cannot find '…' in scope` or `has no member '…'` from `swift test`.
- **No placeholders:**
  - Each task leaves the tree compiling, `cargo clippy … -D warnings` clean and every earlier test green.
  - A task adds a CLI variant, module, field, helper or enum arm only when that task uses it. Test helpers in `vault/tests/ctl.rs` follow the same rule, because unused helpers are `dead_code` errors under `-D warnings`.
  - The single explicit exception is the fail-closed op arm for `audit_tail` / `audit_verify` in T1.4, which T1.6 replaces.
- **Exhaustive-match fallout:** a task that adds an enum variant or struct field updates every construction and match site the compiler reports in the files listed under **Files**. If the compiler reports a site in a file outside the File Map (especially a protected file), stop and escalate.
- **`file:line` references** come from the spec and may drift by a few lines. Locate code by symbol name.
- **Hosts:**
  - P1 runs entirely on Linux.
  - P2/P3 Swift code can be written on any host, but `swift build`, `swift test` and `build-app.sh` run only on macOS 13+ with Xcode 15 / Swift 5.9+.
  - Each P2/P3 task lists its **Linux checks** and **macOS checks** separately. The orchestrator runs the macOS checks on a Mac before the phase gate.
- **Swift rules** (spec §Rendering rule):
  - No `@MainActor`-isolated expressions in default arguments: use explicit initializers, as `AppModel` does.
  - No `nonisolated(unsafe)` and no `@Observable`.
  - Use the single-argument `onChange(of:)`. No `ContentUnavailableView`, `.inspector`, `TableColumnForEach` or `.searchable`; use a plain `TextField` for search.
  - No `Text("…\(...)")` anywhere in `macos/Sources/PvaultMenuBar/Views/`. Every dynamic string goes through `DisplayEscaping.visible(_:)` and `Text(verbatim:)`.
- **Secrets:**
  - Test passwords are fixed test strings (`PASSWORD` in the harness, `"fixture-password"` in fixtures, `"pw"` in unit fixtures).
  - No real credential is used, printed or stored. Manual smoke tests type the operator's own password into `pvault` prompts only.

---

## File Map

Matches spec `## File-level changes` one to one. No other file is created or modified.

### Modify

| Path | Phase | Tasks |
|---|---|---|
| `vault/src/ipc/proto.rs` | P1 | T1.1 (`StatusInfo::session_ttl_cap_secs`), T1.2 (`ClientMsg`/`DaemonMsg` `ctl_*` variants) |
| `vault/src/lib.rs` | P1 | T1.2 (`pub mod ctl { pub mod wire; }`), T1.7 (`commands::ctl`, `CtlStdio` dispatch), T1.8 (`ctl::ndjson`), T1.10 (`ctl::client`), T1.11 (`CtlClient` dispatch) |
| `vault/src/cli.rs` | P1 | T1.7 (`CtlStdio(CtlStdioArgs)`), T1.11 (`CtlClient(CtlClientArgs)`) |
| `vault/src/audit.rs` | P1 | T1.2 (`CtlAuth`), T1.3 (`tail_raw`, shared walker, `truncate_at_char_boundary`) |
| `vault/src/policy_edit/wire.rs` | P1 | T1.2 (`keyed`, `open_body` → `pub(crate)`, `label`) |
| `vault/src/policy_edit/client.rs` | P1 | T1.9 (reuse surface, sticky stderr), T1.10 (`Conn::send_root`) |
| `vault/src/commands/approver.rs` | P1 | T1.7 (`relay_frames` / `relay_stdio` allow-lists, `CONTROL_ONLY`) |
| `vault/src/commands/policy_edit.rs` | P1 | T1.7 (`relay_stdio(stream, CONTROL_ONLY)`), T1.11 (`DEFAULT_REMOTE_BIN` → `pub(crate)`) |
| `vault/src/daemon/admin.rs` | P1 | T1.1 (`Status` → `admin_status_info()`), T1.4 (`AdminConn` fields, dispatch arms, `#[cfg(test)] AdminConn::for_test`), T1.5 (`unlock_with_root`, `UnlockFlavor`, `UnlockDone`, `CTL_AUDIT_SOCKET`, `clamp_ttl` / `root_frame` → `pub(crate)`) |
| `vault/src/daemon/policy_edit.rs` | P1 | T1.4 (`pe_session_dispatch` rejects `Ctl*`; `check_epoch` → `pub(crate)`) |
| `vault/src/daemon/mod.rs` | P1 | T1.1 (`status_info_unlocked`, `admin_status_info_unlocked`, `admin_status_info`, `#[cfg(test)] test_support`), T1.4 (`pub mod ctl;`) |
| `vault/src/commands/unlock.rs` | P1 | T1.1 (`format_status` `ttl_cap:` line) |
| `vault/src/commands/doctor.rs` | P1 | T1.1 (test `StatusInfo` literal) |
| `vault/src/approver/engine.rs` | P1 | T1.1 (test `StatusInfo` literal), T1.9 (`ssh_args_extra`, `drain_stderr_sticky`) |
| `vault/tests/policy_edit.rs` | P1 | T1.1 (`mod ctl;`) |
| `macos/Sources/PvaultMenuBar/PolicyClient.swift` | P2 | T2.1 |
| `macos/Sources/PvaultMenuBar/PasswordCache.swift` | P2 | T2.3 |
| `macos/Sources/PvaultMenuBar/PolicyEditor.swift` | P2 | T2.3 (`wipes`, `forgetPassword()`), T2.4 (window controller, discard text) |
| `macos/Sources/PvaultMenuBar/Views/PolicyEditorView.swift` | P2 | T2.3 ("Forget Password"), T2.4 (`PasswordPrompt` arguments) |
| `macos/Sources/PvaultMenuBar/Views/PasswordPrompt.swift` | P2 | T2.4 |
| `macos/Sources/PvaultMenuBar/TouchID.swift` | P2 | T2.4 |
| `macos/Sources/PvaultMenuBar/Settings.swift` | P2 | T2.4 (doc comment only) |
| `macos/Sources/PvaultMenuBar/Views/SettingsView.swift` | P2 | T2.4 |
| `macos/Sources/PvaultMenuBar/App.swift` | P2, P3 | T2.4 (`SecureWindowKind`, `openSecureWindows`, `SystemTouchID(unavailableMessage:)`), T2.6 (`vaultControl`, panel, popover 620, terminate), T3.3 (`auditViewer`, `openAudit()`) |
| `macos/Sources/PvaultMenuBar/Views/PopoverView.swift` | P2, P3 | T2.6 (Vault strip, height 620, `TTLFormat`), T3.3 ("Audit…") |
| `macos/Tests/PvaultMenuBarTests/PasswordCacheTests.swift` | P2 | T2.3 |
| `macos/Tests/PvaultMenuBarTests/DraftMergeTests.swift` | P2 | T2.3 |
| `macos/Tests/PvaultMenuBarTests/DisplayEscapingTests.swift` | P3 | T3.1 |
| `README.md` | P2 | T2.7 |

### Create

| Path | Phase | Tasks |
|---|---|---|
| `vault/src/ctl/wire.rs` | P1 | T1.2 |
| `vault/src/daemon/ctl.rs` | P1 | T1.4 (session), T1.5 (`ctl_unlock`), T1.6 (audit ops, seal helpers) |
| `vault/src/commands/ctl.rs` | P1 | T1.7 (`run_stdio`), T1.11 (`run_client`) |
| `vault/src/ctl/ndjson.rs` | P1 | T1.8 |
| `vault/src/ctl/client.rs` | P1 | T1.10 (protocol core), T1.11 (coordinator) |
| `vault/tests/ctl.rs` | P1 | T1.1 (scaffold + plain status), T1.4, T1.5, T1.6, T1.7, T1.8 (fixture identity), T1.11 |
| `vault/tests/fixtures/ctl-client.ndjson` | P1 | T1.8 |
| `macos/Tests/PvaultMenuBarTests/Fixtures/ctl-client.ndjson` | P1 | T1.8 (byte copy; enforced by a P1 test) |
| `macos/Sources/PvaultMenuBar/HelperProcess.swift` | P2 | T2.1 |
| `macos/Sources/PvaultMenuBar/CtlModels.swift` | P2, P3 | T2.2 (`CtlStatus`, events, commands, `VerifyResult`, `TTLFormat`), T3.1 (`AuditRecord`, `AuditRow`, filters, banners) |
| `macos/Sources/PvaultMenuBar/CtlClient.swift` | P2 | T2.2 |
| `macos/Tests/PvaultMenuBarTests/CtlEventDecodingTests.swift` | P2 | T2.2 |
| `macos/Tests/PvaultMenuBarTests/SecureWindowWipeTests.swift` | P2 | T2.4, T2.5 (`testLockWipesBeforeHelperStarts`) |
| `macos/Sources/PvaultMenuBar/VaultControl.swift` | P2 | T2.5 |
| `macos/Tests/PvaultMenuBarTests/VaultControlTests.swift` | P2, P3 | T2.5, T3.2 (`AuditViewerModel` cases) |
| `macos/Sources/PvaultMenuBar/Views/VaultControlSection.swift` | P2 | T2.6 |
| `macos/Tests/PvaultMenuBarTests/AuditRecordTests.swift` | P3 | T3.1 |
| `macos/Sources/PvaultMenuBar/AuditViewer.swift` | P3 | T3.2 (`AuditViewerModel`), T3.3 (`AuditWindowController`) |
| `macos/Sources/PvaultMenuBar/Views/AuditWindowView.swift` | P3 | T3.3 |

(The `macos/Tests/PvaultMenuBarTests/*` entries above make up the spec's single `macos/Tests/PvaultMenuBarTests/*` row: the test classes named in spec §Tests, plus the three updated suites and the fixture copy.)

### Out of Scope (must NOT be edited)

- **Protected by spec Goal 7 / Out of scope 6:**
  - `Cargo.toml`, `Cargo.lock`, `vault/Cargo.toml`, `core/Cargo.toml`. No dependency is added, and the new tests join the existing `policy_edit` target via `mod ctl;`.
  - `vault/src/daemon/approver.rs`. Its replies keep using `status_info_locked`, whose output is byte-identical.
  - `vault/src/approver/{wire,key,ndjson}.rs`.
- **Reused unchanged:**
  - `vault/src/ipc/frame.rs` (`MAX_FRAME_LEN`, `write_frame`, `write_control`, `read_frame_blocking`, `parse_control`, admin frame-type enforcement).
  - `vault/src/shim.rs` (`verify_admin_peer`, `PeerTrust`, `STALE_BINARY_MESSAGE`).
  - `vault/src/policy_edit/ndjson.rs` (`INVALID_COMMAND` and `SESSION_EXPIRED` are imported, never edited).
  - `vault/src/policy_edit/model.rs`.
  - `vault/src/vault/**` (`derive_root`, `derive_keys`, `KdfId`, `macs_equal`, `RootKey`, `seal_full`, `open_vault`, `parse_header`, `VaultBody`).
  - `vault/src/tty.rs`.
- **Other files:**
  - All other `vault/tests/*.rs` files, including `daemon_admin.rs` and `approver.rs`. They are copied from, never edited.
  - `vault/tests/fixtures/policy-client.ndjson`, `vault/tests/fixtures/approver-client.ndjson` and their macOS copies.
  - `core/**` and `telegram/**`.
- **macOS, unchanged:**
  - `macos/Package.swift`. The test target already copies the whole `Fixtures` directory.
  - `macos/Resources/Info.plist`.
  - `macos/scripts/*`. The helper is the already-bundled `Contents/MacOS/pvault`.
  - `macos/Sources/PvaultMenuBar/{Engine,KeychainStore,Models,Notifications}.swift`, used as they are: `EngineController.hexEncode`, `EngineController.state` / `status` / `pending`, `KeychainStore.zeroBytes`, `SeedBuffer`, `Validation`.
  - `macos/Sources/PvaultMenuBar/Views/OnboardingView.swift`.
  - `macos/Tests/PvaultMenuBarTests/EventDecodingTests.swift`.
  - `macos/Sources/PvaultMenuBar/DisplayEscaping.swift`, used as is.
- **Generated and never committed:** `target/`, `macos/.build/`, `macos/build/`.

---

## Baseline

### T0.G — Baseline sanity check [gate]

**Files:** none (read-only).

- [ ] `git rev-parse --short HEAD` → `b8f1dcb`, and `git status --porcelain` shows only `?? plans/2026-12-11-mac-daemon-control/`. **Record `BASE=$(git rev-parse HEAD)`.**
- [ ] `cargo fmt --all -- --check` → exit 0.
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` → exit 0.
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings` → exit 0.
- [ ] `CC=/bin/false cargo build -p pentimento-agent-vault` → exit 0 (zero-C proof).
- [ ] `$VT --lib` → `test result: ok. N_lib passed; 0 failed`. **Record `N_lib`.** T1.G checks that the lib count grew.
- [ ] `$VT` → every target `test result: ok`, including `--test policy_edit`, `--test daemon_admin` and `--test approver`.
- [ ] `cargo tree -p pentimento-agent-vault -e normal | grep -E ' (ureq|rustls|ring|aws-lc[a-z-]*) v' ; test $? -eq 1` → exit 0.
- [ ] `grep -n 'default-members' -A3 Cargo.toml` lists exactly `"core"` and `"vault"`.
- [ ] **Stop if anything is red:** fix the baseline first, or escalate.

---

## Phase P1 — Control session, relay and helper (`vault/`)

### T1.1 — `StatusInfo::session_ttl_cap_secs`, admin status helpers, `pvault status` line, `tests/ctl.rs` scaffold [heavy]

**Files:**
- Modify:
  - `vault/src/ipc/proto.rs`
  - `vault/src/daemon/mod.rs`
  - `vault/src/daemon/admin.rs` (`Status` handler only)
  - `vault/src/commands/unlock.rs`
  - `vault/src/commands/doctor.rs` (test literal)
  - `vault/src/approver/engine.rs` (test literal)
  - `vault/tests/policy_edit.rs` (`mod ctl;`)
- Create: `vault/tests/ctl.rs`
- Test:
  - `vault/src/ipc/proto.rs` (`mod tests`)
  - `vault/src/daemon/mod.rs` (`mod tests`)
  - `vault/src/commands/unlock.rs` (`mod tests`)
  - `vault/tests/ctl.rs`

**Interfaces / Contracts:**
- `StatusInfo` gains a last field, after `daemon_pid`:
  `#[serde(default, skip_serializing_if = "Option::is_none")] pub session_ttl_cap_secs: Option<u64>`.
  - `None` serializes without the key, so `approver.sock` replies stay byte-identical.
  - JSON without the key deserializes to `None`.
- `DaemonShared` (in `vault/src/daemon/mod.rs`):
  - `pub(crate) fn status_info_unlocked(&self, st: &UnlockedState, pending_approvals: u32) -> StatusInfo`:
    - It is the unchanged body of today's `Unlocked` arm, with `session_ttl_cap_secs: None`.
    - `status_info_locked` calls it for `VaultState::Unlocked(s)`, and its `Locked` arm sets `session_ttl_cap_secs: None`.
    - `status_info` and `status_info_locked` keep their `pub` signatures.
  - `pub(crate) fn admin_status_info_unlocked(&self, st: &UnlockedState) -> StatusInfo`:
    - It computes `pending = u32::try_from(self.approvals.pending_count()).unwrap_or(u32::MAX)` internally (lock order `state` → `approvals`).
    - It calls `status_info_unlocked(st, pending)` and sets `session_ttl_cap_secs = Some(session_ttl_cap(st))`.
  - `pub(crate) fn admin_status_info(&self) -> StatusInfo`:
    - It locks `self.state` once.
    - `Unlocked(st)` gives `admin_status_info_unlocked(st)`.
    - `Locked` gives `status_info_locked(&state, pending)`, with `pending` computed as in `status_info`.
- The admin `ClientMsg::Status` handler writes `DaemonMsg::StatusReply(self.shared.admin_status_info())`.
- `#[cfg(test)] pub(crate) mod test_support` in `daemon/mod.rs`:
  - `pub(crate) const TEST_PASSWORD: &str = "pw";`
  - `pub(crate) const TEST_SALT: [u8; 16] = [7; 16];`
  - `pub(crate) fn unlocked_shared(deadline: Instant) -> (tempfile::TempDir, Arc<DaemonShared>)`:
    - It creates `pv/` (mode `0o700`) inside a `TempDir` and builds `PvPaths::new(dir/pv, dir)`.
    - It writes `paths.vault_pv()` from `seal_full(&derive_root(TEST_PASSWORD, &TEST_SALT, KdfId::FastTest)?, KdfId::FastTest, &TEST_SALT, ek, dk, 1, &VaultBody::new([3; 32], [5; 32], false, 0).encode(), &mut getrandom::SysRng)`, where `ek, dk` come from `ml_kem_1024_keygen(&mut getrandom::SysRng)` as in `format.rs` tests.
    - It reopens that file with `open_vault`.
    - It stores `VaultState::Unlocked(Box::new(UnlockedState { … }))`, built field by field exactly as `auth_unlock` builds it, with `deadline` as given, `unlock_epoch: 1`, empty `policy_cache` / `accepted` and `Scrubber::empty()`.
    - It panics on any error (test-only).
- `commands::unlock::format_status(st)` appends `ttl_cap: <n>s\n` after the existing lines when `st.session_ttl_cap_secs` is `Some(n)`, and nothing when `None`. `run_unlock` output is unchanged.
- `vault/tests/policy_edit.rs` adds `mod ctl;` right after its `use` block. `vault/tests/ctl.rs` starts with `use super::*;` and holds only the two tests below in this task.

**Steps:**
- [ ] Write the failing tests:
  - `proto.rs`: `status_info_ttl_cap_optional_round_trip`.
    - `None` → JSON has no `session_ttl_cap_secs` key and ends with `"daemon_pid":4242}`.
    - `Some(86400)` → ends with `"daemon_pid":4242,"session_ttl_cap_secs":86400}`.
    - Both round-trip.
    - The existing `spec_json_examples_round_trip` stays green unchanged.
  - `mod.rs`:
    - `status_info_locked_has_no_ttl_cap` uses the existing `shared()`.
    - `admin_status_info_fills_ttl_cap_only_while_unlocked`:
      - With `unlocked_shared(Instant::now() + 3600 s)`, `admin_status_info().session_ttl_cap_secs == Some(DEFAULT_SESSION_TTL_CAP)`, while `status_info().session_ttl_cap_secs == None`.
      - After `lock_now(&shared, LockReason::Command)`, both give `None`.
    - `status_info_unlocked_matches_locked_arm`: `status_info_locked(&state, 3)` equals `status_info_unlocked(st, 3)` for the unlocked fixture.
  - `unlock.rs`: extend `status_lines_locked_and_unlocked`:
    - `None` → no `ttl_cap` line (output identical to today).
    - `Some(86400)` → last line `ttl_cap: 86400s`.
  - `tests/ctl.rs`:
    - `ctl_plain_admin_status_has_ttl_cap_while_unlocked`: `running()`, then `Conn::hello(admin_sock, Admin)`, then `Status` → `session_ttl_cap_secs.is_some()`. After `lock(&root)`, `Status` → `None`.
    - `ctl_plain_approver_status_bytes_unchanged`: `running()`, then `Conn::hello(&root.approver_sock(), Role::Approver)`. Send `Status` and read the raw frame with `c.reader.read_frame(IdlePolicy::Deadline)` (child-module access to the private fields).
      - The body has no `session_ttl_cap_secs` substring.
      - It parses to `DaemonMsg::StatusReply` with `locked == false`.
      - The JSON text ends with `"daemon_pid":<pid>}`.
- [ ] `$VT --lib status_info` and `$VT --lib unlock::tests::status_lines_locked_and_unlocked` → expect FAIL (compile).
- [ ] Implement the contracts. Add `session_ttl_cap_secs: None` to the test literals in `doctor.rs` and `engine.rs`.
- [ ] `$VT --lib ipc::proto::tests` → PASS. `$VT --lib daemon::tests` → PASS. `$VT --lib commands::unlock::tests` → PASS.
- [ ] `$VT --test policy_edit ctl_plain_` → 2 passed.
- [ ] `$VT --test approver` and `$VT --test daemon_admin` → PASS (approver bytes and the admin CLI are unchanged).
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings` → exit 0.

### T1.2 — Wire contracts: `ctl::wire`, `ctl_*` proto messages, `open_body` label, `CtlAuth` audit event [heavy]

**Files:**
- Create: `vault/src/ctl/wire.rs`
- Modify:
  - `vault/src/lib.rs` (`pub mod ctl { //! … pub mod wire; }`)
  - `vault/src/ipc/proto.rs`
  - `vault/src/policy_edit/wire.rs`
  - `vault/src/audit.rs`
- Test:
  - `vault/src/ctl/wire.rs` (`mod tests`)
  - `vault/src/ipc/proto.rs`
  - `vault/src/policy_edit/wire.rs`
  - `vault/src/audit.rs`

**Interfaces / Contracts:**
- `proto.rs`. New variants are appended after the `PolicyEdit*` variants. Tag `type`, snake_case.
  - `ClientMsg::CtlAuthInit` → `{"type":"ctl_auth_init"}`.
  - `ClientMsg::CtlAuthResponse { nonce_c: String, client_mac: String }` → tag `ctl_auth_response`.
  - `ClientMsg::CtlUnlock { nonce_c: String, client_mac: String, ttl_secs: u64 }` → tag `ctl_unlock`.
  - `ClientMsg::Ctl { seq: u64, body_b64: String, mac: String }` → tag `ctl`.
  - `DaemonMsg::CtlChallenge { nonce_s: String, salt: String, kdf_id: u8, locked: bool }` → tag `ctl_challenge`.
  - `DaemonMsg::CtlAuthOk { server_mac: String }` → tag `ctl_auth_ok`.
  - `DaemonMsg::CtlUnlockOk { server_mac: String, ttl_secs: u64 }` → tag `ctl_unlock_ok`.
  - `DaemonMsg::CtlReply { seq: u64, body_b64: String, mac: String }` → tag `ctl_reply`.
  - `PROTO_VERSION` stays `1`. No new `ErrorCode`: `ErrorCode::ALL.len() == 58`, non-deny `== 36`.
  - Until T1.4, the existing dispatch fallbacks reject every new variant: `auth_failed` when unauthenticated, `invalid_request` otherwise, `approver.sock`'s `_ =>` → `protocol_violation`.
- `policy_edit/wire.rs`:
  - `pub(crate) fn keyed(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32]` (visibility only).
  - `pub(crate) fn open_body(label: &str, k_sess: &[u8; 32], mac_fn: fn(&[u8; 32], u64, &[u8]) -> [u8; 32], expected_seq: u64, seq: u64, body_b64: &str, mac_hex: &str) -> PvResult<Zeroizing<Vec<u8>>>`. Its messages become `format!("unexpected {label} seq")`, `"malformed {label} mac"`, `"{label} body is not valid Base64"`, `"{label} body too large"`, `"{label} body is not UTF-8"` and `"{label} mac mismatch"`.
  - `open_request` / `open_reply` pass `"policy-edit"`, so their messages stay byte-identical.
- `ctl/wire.rs`. Every prefix is 11 bytes and ends in `\x01`.
  - `pub const CTL_CLIENT_PREFIX: &[u8] = b"PNAVCTRL-C\x01"`.
  - `CTL_SERVER_PREFIX` `b"PNAVCTRL-S\x01"`, `CTL_SESSION_PREFIX` `b"PNAVCTRL-K\x01"`, `CTL_REQUEST_PREFIX` `b"PNAVCTRL-Q\x01"`, `CTL_REPLY_PREFIX` `b"PNAVCTRL-R\x01"`, `CTL_UNLOCK_CLIENT_PREFIX` `b"PNAVCTRL-U\x01"`, `CTL_UNLOCK_SERVER_PREFIX` `b"PNAVCTRL-V\x01"`.
  - `pub fn ctl_client_mac(k_auth: &[u8; 32], nonce_s: &[u8; 32], nonce_c: &[u8; 32]) -> [u8; 32]` = `keyed(k_auth, &[CTL_CLIENT_PREFIX, nonce_s, nonce_c])`. `ctl_server_mac` follows the same pattern with `CTL_SERVER_PREFIX`.
  - `pub fn ctl_session_key(k_auth, nonce_s, nonce_c) -> Zeroizing<[u8; 32]>` uses `CTL_SESSION_PREFIX` and has the same return type as `policy_edit::wire::session_key`.
  - `pub fn ctl_request_mac(k_sess: &[u8; 32], seq: u64, body: &[u8]) -> [u8; 32]` = `keyed(k_sess, &[CTL_REQUEST_PREFIX, &seq.to_be_bytes(), body])`. `ctl_reply_mac` follows the same pattern with `CTL_REPLY_PREFIX`.
  - `pub fn ctl_unlock_client_mac(k_auth, nonce_s, nonce_c, ttl_secs: u64) -> [u8; 32]` = `keyed(k_auth, &[CTL_UNLOCK_CLIENT_PREFIX, nonce_s, nonce_c, &ttl_secs.to_be_bytes()])`.
  - `pub fn ctl_unlock_server_mac(k_auth, nonce_s, nonce_c, clamped_ttl_secs: u64) -> [u8; 32]` uses `CTL_UNLOCK_SERVER_PREFIX` the same way.
  - `#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)] pub enum CtlRequest { Ping {}, Status {}, ExtendTtl { ttl_secs: u64 }, AuditTail { n: usize }, AuditVerify {} }`.
  - `#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)] pub enum CtlReply`:
    - `Pong {}`
    - `Status { status: StatusInfo }`
    - `ExtendTtl { ttl_secs: u64, status: StatusInfo }`
    - `AuditTail { lines: Vec<String>, cut: Vec<usize>, requested: usize, truncated: bool }`
    - `AuditVerify { ok: bool, files: usize, entries: u64, checkpoints: u64, info: Vec<String>, warnings: Vec<String>, error: Option<String>, info_truncated: bool, warnings_truncated: bool }`
    - `Error { code: ErrorCode, message: String }`
  - `pub fn seal_ctl_request(k_sess, seq, req: &CtlRequest) -> PvResult<ClientMsg>` returns `ClientMsg::Ctl`, with `body_b64` = standard Base64 of the JSON.
  - `pub fn open_ctl_request(k_sess, expected_seq, seq, body_b64, mac_hex) -> PvResult<Zeroizing<Vec<u8>>>` = `open_body("control", …, ctl_request_mac, …)`.
  - `pub fn seal_ctl_reply(k_sess, seq, reply: &CtlReply) -> PvResult<DaemonMsg>` returns `DaemonMsg::CtlReply`.
  - `pub fn open_ctl_reply(k_sess, expected_seq, seq, body_b64, mac_hex) -> PvResult<CtlReply>`. A JSON failure after a valid MAC → `protocol_error` `"malformed control reply: <serde error>"`.
  - A private `to_json` fails with `ProtocolError` `"cannot encode control body: …"`.
  - Budget constants (`pub const`):
    - `CTL_MAX_AUDIT_TAIL: usize = 2000`
    - `CTL_AUDIT_LINE_MAX: usize = 65_536`
    - `CTL_AUDIT_LINES_BUDGET: usize = 655_360`
    - `CTL_VERIFY_LIST_MAX: usize = 64`
    - `CTL_VERIFY_ITEM_MAX: usize = 512`
    - `CTL_VERIFY_ERROR_MAX: usize = 4096`
- `audit.rs`:
  - `CtlAuth => "ctl_auth"` goes after `PolicyEditAuth` in `audit_events!`. `AuditEvent::ALL.len()` goes 26 → 27.
  - `CtlAuth` is **not** added to `null_mac_allowed`.

**Steps:**
- [ ] Write the failing tests:
  - `ctl::wire::tests`:
    - `ctl_mac_known_answer_vectors`: each of the 7 MACs equals `blake3::keyed_hash(key, &cat(&[prefix, …]))` for fixed inputs (`k_auth = [1;32]`, `nonce_s = [2;32]`, `nonce_c = [3;32]`, `seq = 7`, `body = b"{}"`, `ttl = 3600`).
    - `ctl_prefixes_distinct_and_terminated`: 7 prefixes, each 11 bytes ending in `\x01`, pairwise distinct and distinct from `vault::format::AUTH_C_PREFIX`, `AUTH_S_PREFIX` and the five `PE_*_PREFIX`.
    - `unlock_macs_bind_ttl`: `ctl_unlock_client_mac(.., 3600) != ctl_unlock_client_mac(.., 3601)`. U ≠ V for equal inputs. U ≠ `ctl_client_mac`.
    - `ctl_seal_open_round_trip_and_rejections`:
      - Round trip for every request and reply.
      - Wrong seq → `protocol_violation` `"unexpected control seq"`.
      - Bad hex MAC → `"malformed control mac"`.
      - Bad Base64 → `"control body is not valid Base64"`.
      - Non-UTF-8 → `"control body is not UTF-8"`.
      - A flipped MAC byte → `"control mac mismatch"`.
      - A request MAC fed to `open_ctl_reply` → mismatch.
    - `ctl_request_deny_unknown_fields`: `{"op":"status","x":1}` and `{"op":"nope"}` fail to parse.
    - `ctl_op_json_shapes_match_spec`: exact serialized strings for the five requests and for each reply in spec §Control ops. The `status` example uses `signer_fingerprint:"1A2B-…-F809"` → literal `"1A2B-3C4D-5E6F-7081-92A3-B4C5-D6E7-F809"`.
    - `budget_constants_match_spec`.
  - `policy_edit::wire::tests::open_body_label_in_messages`: `open_body("control", …)` with a wrong seq → `"unexpected control seq"`. The existing `seal_open_round_trip_and_rejections` stays green unchanged.
  - `ipc::proto::tests::ctl_messages_round_trip`: the 8 messages serialize to exactly:
    - `{"type":"ctl_auth_init"}`
    - `{"type":"ctl_auth_response","nonce_c":"<64 hex>","client_mac":"<64 hex>"}`
    - `{"type":"ctl_unlock","nonce_c":…,"client_mac":…,"ttl_secs":28800}`
    - `{"type":"ctl","seq":1,"body_b64":"e30=","mac":…}`
    - `{"type":"ctl_challenge","nonce_s":…,"salt":"<32 hex>","kdf_id":2,"locked":true}`
    - `{"type":"ctl_auth_ok","server_mac":…}`
    - `{"type":"ctl_unlock_ok","server_mac":…,"ttl_secs":3600}`
    - `{"type":"ctl_reply","seq":1,"body_b64":"e30=","mac":…}`

    All 8 parse back equal. `error_code_deny_code_mapping` keeps asserting 36.
  - `audit::tests::ctl_auth_event_wire_name_and_mac_policy`: `AuditEvent::CtlAuth.as_str() == "ctl_auth"`, and `!null_mac_allowed(AuditEvent::CtlAuth)`. Update `approver_events_have_wire_names` to assert 27.
- [ ] `$VT --lib ctl::wire` → expect FAIL (compile).
- [ ] Implement the contracts.
- [ ] `$VT --lib ctl::wire::tests` → 7 passed.
- [ ] `$VT --lib policy_edit::wire::tests`, `$VT --lib ipc::proto::tests` and `$VT --lib audit::tests` → PASS. `$VT --lib error_code_wire_strings_round_trip` (58) and `$VT --lib error_code_deny_code_mapping` (36) → PASS unchanged.
- [ ] `$VT --test policy_edit` and `$VT --test approver` → PASS (new variants are unreachable; policy-edit messages are unchanged).
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings` → exit 0.

### T1.3 — `audit::tail_raw` with a shared walker [heavy]

**Files:**
- Modify: `vault/src/audit.rs`
- Test: `vault/src/audit.rs` (`mod tests`)

**Interfaces / Contracts:**
- `#[derive(Debug, Clone, PartialEq, Eq)] pub struct RawTail { pub lines: Vec<String>, pub cut: Vec<usize>, pub truncated: bool }`.
- `pub fn tail_raw(pvault_home: &Path, n: usize, line_max: usize, budget: usize) -> PvResult<RawTail>`:
  - `n == 0` → empty `RawTail`, `truncated: false`.
  - It walks files newest first. Each complete line (a torn trailing line is skipped, as in `tail_lines`) is decoded with `String::from_utf8_lossy` and **not** escaped.
  - A line above `line_max` bytes is cut with `truncate_at_char_boundary` and marked as cut.
  - Its cost is `serde_json::to_string(&line)?.len() + 1`. If adding it would exceed `budget`, the walk stops with `truncated = true`.
  - Otherwise it collects up to `n` lines.
  - It reverses the collected `(line, was_cut)` pairs to oldest first, then builds `lines` and the ascending `cut` indices from the reversed vector.
  - A log that simply runs out yields `truncated = false`.
- `pub(crate) fn truncate_at_char_boundary(s: &mut String, max_bytes: usize) -> bool`: truncates to the largest char boundary `<= max_bytes`. Returns `true` if anything was removed.
- A private walker `fn walk_tail_newest_first(pvault_home: &Path, visit: impl FnMut(&[u8]) -> bool) -> PvResult<()>` (return `false` to stop) is shared. `tail_lines(pvault_home, n)` keeps its signature and output: it maps `escape_line(&String::from_utf8_lossy(line))` through the walker, then reverses.

**Steps:**
- [ ] Write the failing tests:
  - `tail_raw_returns_unescaped_lines_oldest_first`: lines containing `\\` and `"` come back byte-identical, oldest first, across a rotated file plus `audit.log`.
  - `tail_raw_cuts_long_lines_on_char_boundary_with_ascending_cut`:
    - Lines 0 and 2 (of 3) exceed `line_max = 10` and contain a multi-byte char straddling byte 10.
    - Result: `cut == [0, 2]`, each cut line is `<= 10` bytes and valid UTF-8.
  - `tail_raw_budget_stops_before_overflow_and_sets_truncated`: 50 lines of 100 bytes with `budget = 1000` → `lines.len() == 9` (9 × 103 = 927, a tenth would exceed), the newest lines, `truncated == true`.
  - `tail_raw_max_control_line_fits_budget`: one line of 65 536 `\x01` bytes with `CTL_AUDIT_LINE_MAX` / `CTL_AUDIT_LINES_BUDGET` → one line, not cut, `truncated == false`.
  - `tail_raw_skips_torn_trailing_line` and `tail_raw_zero_n_is_empty`.
  - `tail_raw_short_log_is_not_truncated`: 3 lines with `n = 500` → 3 lines, `truncated == false`.
  - `truncate_at_char_boundary_cases`: ASCII, a 3-byte char at the edge, `max >= len` → `false`.
  - The existing `tail_lines_escapes` stays green unchanged.
- [ ] `$VT --lib audit::tests::tail_raw` → expect FAIL (compile).
- [ ] Implement the contracts.
- [ ] `$VT --lib audit::tests` → PASS, including `tail_lines_escapes`.
- [ ] `$VT --test policy_edit audit` and `$VT --test daemon_admin` → PASS (`pvault audit tail` is unchanged).

### T1.4 — Daemon control session: challenge, auth, scope guard, framing, `ping` / `status` / `extend_ttl` [heavy]

**Files:**
- Create: `vault/src/daemon/ctl.rs`
- Modify:
  - `vault/src/daemon/mod.rs` (`pub mod ctl;` next to `pub mod policy_edit;`)
  - `vault/src/daemon/admin.rs` (fields, constructor, dispatch arms, `#[cfg(test)] AdminConn::for_test`)
  - `vault/src/daemon/policy_edit.rs` (`pe_session_dispatch`, `check_epoch` → `pub(crate)`)
  - `vault/tests/ctl.rs`
- Test: `vault/src/daemon/ctl.rs` (`mod tests`), `vault/tests/ctl.rs`

**Interfaces / Contracts:**
- `daemon/ctl.rs` types:
  - `pub(crate) struct CtlChallengeState { pub(crate) nonce_s: [u8; 32], pub(crate) unlock_epoch: Option<u64> }`. `None` means it was issued while locked (unlock path only).
  - `pub(crate) struct CtlSession { k_sess: Zeroizing<[u8; 32]>, next_seq: u64, unlock_epoch: u64 }`. `next_seq` is `1` after auth.
  - A private `enum CtlAuthOutcome { Opened(CtlSession), RateLimited(u64) }`. It mirrors `PeAuthOutcome`.
- `AdminConn` gains `pub(crate) pending_ctl_challenge: Option<CtlChallengeState>` and `pub(crate) ctl: Option<CtlSession>`. Both are `None` in `handle_admin_conn` and in `#[cfg(test)] pub(crate) fn for_test(shared: &'a Arc<DaemonShared>, stream: &UnixStream) -> PvResult<AdminConn<'a>>`, which builds the reader exactly as `handle_admin_conn` does.
- `impl AdminConn<'_>` in `daemon/ctl.rs`:
  - `pub(crate) fn ctl_session_dispatch(&mut self, w: &mut UnixStream, msg: ClientMsg) -> PvResult<Flow>`:
    - `ClientMsg::Ctl { seq, body_b64, mac }`: `!audit_ok()` → `audit_unavailable`. Otherwise `ctl_op`.
    - `Status | Lock | Stop | AuthInit | AuthResponse { .. } | AuthUnlock { .. } | PolicyEditAuthInit | PolicyEditAuthResponse { .. } | PolicyEdit { .. } | CtlAuthInit | CtlAuthResponse { .. } | CtlUnlock { .. }` → `protocol_violation` `"request not allowed in a control session"`.
    - `_` → `auth_failed` `"not allowed in a control session"`.
  - `pub(crate) fn ctl_auth_init(&mut self, w) -> PvResult<Flow>`:
    1. `self.authenticated` → `invalid_request` `"already authenticated"`.
    2. `rate_check()` failure → `self.rate_limited(w, retry)` (no `state` held).
    3. `nonce_s = random_array()?`.
    4. Lock `state`. If it is `Unlocked(st)` with `st.deadline <= Instant::now()`: `let old = lock_state(self.shared, &mut guard, LockReason::TtlExpired); drop(guard); drop(old);` and treat the vault as locked.
    5. If still unlocked: `(st.salt, st.kdf_id.as_byte(), Some(st.unlock_epoch), locked: false)`.
    6. Otherwise drop `state`, then `parse_header(&read_vault_file(&paths.vault_pv())?)?` gives `(hdr.salt, hdr.kdf_id.as_byte(), None, locked: true)`.
    7. Store `pending_ctl_challenge` and reply `CtlChallenge`.
  - `pub(crate) fn ctl_auth_response(&mut self, w, nonce_c: &str, client_mac: &str) -> PvResult<Flow>`:
    1. `authenticated` → `invalid_request`.
    2. Take the challenge. Missing → `invalid_request` `"no pending control challenge"`.
    3. `unlock_epoch == None` → `vault_locked` `"vault is locked"`.
    4. Decode the hex. Bad → `invalid_request`.
    5. Pre-lock `rate_check()` → `rate_limited()`.
    6. Inside `with_unlocked`:
       - Re-check `rate_check()`. When limited, `audit_unlocked(AdminAuth, auth_fields(Some(RateLimited)))` and return `CtlAuthOutcome::RateLimited(retry)`. The `RateLimited` frame is written after release, then `Flow::Close`.
       - `check_epoch(st, epoch)` (spec C7).
       - Verify `ctl_client_mac(&key32(&st.k_auth)?, &nonce_s, &nonce_c)` with `macs_equal`. On failure: `record_failure()`, best-effort `audit_unlocked(CtlAuth, &auth_fields(Some(ErrorCode::AuthFailed)))`, return `auth_failed` `"control authentication failed"` (closes).
       - On success: `audit_unlocked(CtlAuth, &auth_fields(None))?` first, then `record_success()`, and build `CtlSession { k_sess: ctl_session_key(..), next_seq: 1, unlock_epoch: epoch }` with `server_mac = ctl_server_mac(..)`.
    7. After release, store `self.ctl = Some(session)` and reply `CtlAuthOk { server_mac }`.
  - Private methods:
    - `fn ctl_session(&mut self) -> PvResult<&mut CtlSession>` (`invalid_request` `"no control session"`).
    - `fn ctl_fail(&mut self, w, seq, e: PvError) -> PvResult<Flow>`: MAC'd `CtlReply::Error { code, message }`, then `Flow::Close`.
    - `fn ctl_op(&mut self, w, seq, body_b64, mac) -> PvResult<Flow>`:
      - `open_ctl_request(&k_sess, next_seq, seq, ..)?` handles framing failures as plain `protocol_violation`, which is audited and closes, as `pe_op` does.
      - Then `next_seq += 1`.
      - `serde_json::from_slice::<CtlRequest>` failure → `ctl_fail(invalid_request "unknown or malformed control op")`.
      - Dispatch the op: `Ok(reply)` → write it, `Flow::Continue`. `Err(e)` → `ctl_fail`.
    - `fn ctl_ping(&mut self, seq) -> PvResult<DaemonMsg>`: `with_unlocked(|st| check_epoch(st, epoch))`, then `Pong {}`.
    - `fn ctl_status(&mut self, seq)`: `with_unlocked(|st| { check_epoch(st, epoch)?; Ok(shared.admin_status_info_unlocked(st)) })`, then `CtlReply::Status`.
    - `fn ctl_extend_ttl(&mut self, seq, ttl_secs)`:
      - `ttl_secs == 0` → `invalid_request` `"ttl_secs must be at least 1"`.
      - `with_unlocked`: `check_epoch`, `let ttl = clamp_ttl(st, ttl_secs); st.deadline = now + ttl`, then build the status inside the same lock.
      - After release, `shared.notify_ttl()` and reply `CtlReply::ExtendTtl { ttl_secs: ttl, status }`.
    - **Transitional (removed in T1.6):** `CtlRequest::AuditTail { .. } | CtlRequest::AuditVerify {}` → `Err(invalid_request "control op not available")`. It is MAC'd and closes (fail closed).
- `admin.rs` dispatch:
  - Right after `msg if self.policy_edit.is_some() => …`, add `msg if self.ctl.is_some() => self.ctl_session_dispatch(w, msg)`.
  - After the `PolicyEdit { .. }` arm and before `msg if !self.authenticated`:
    - `ClientMsg::CtlAuthInit => self.ctl_auth_init(w)`.
    - `ClientMsg::CtlAuthResponse { nonce_c, client_mac } => self.ctl_auth_response(w, &nonce_c, &client_mac)`.
    - `ClientMsg::Ctl { .. } => Err(invalid_request "no control session")`.
  - `CtlUnlock` keeps reaching the existing fallbacks until T1.5.
- `policy_edit.rs`:
  - `pub(crate) fn check_epoch(st: &UnlockedState, epoch: u64) -> PvResult<()>` (visibility only; message `"vault was locked since this session started"` unchanged).
  - `pe_session_dispatch`'s `protocol_violation` arm adds `ClientMsg::CtlAuthInit | ClientMsg::CtlAuthResponse { .. } | ClientMsg::CtlUnlock { .. } | ClientMsg::Ctl { .. }`.
- Lock order: `state` → `rate_limiter` → `audit`, and `state` → `approvals`. `rate_limited()` is only called with no `state` held.
- `vault/tests/ctl.rs` gains the helpers this task's tests use:
  - `struct CtlCh { nonce_s: [u8; 32], salt: [u8; 16], kdf_id: u8, locked: bool }`.
  - `fn ctl_challenge(c: &mut Conn) -> Result<CtlCh, DaemonMsg>`.
  - `fn ctl_respond(c: &mut Conn, ch: &CtlCh, password: &str, nonce_c: [u8; 32]) -> DaemonMsg`.
  - `struct CtlSess { conn: Conn, k_sess: Zeroizing<[u8; 32]>, next_seq: u64 }` with:
    - `fn send_body(&mut self, seq: u64, body: &[u8])`
    - `fn recv_raw(&mut self) -> DaemonMsg`
    - `fn open(&mut self, msg: DaemonMsg) -> CtlReply`
    - `fn call(&mut self, req: &CtlRequest) -> CtlReply`
  - `fn ctl_auth(root: &TestRoot, password: &str) -> Result<CtlSess, DaemonMsg>`.
  - `fn ctl_session(root: &TestRoot) -> CtlSess`.
  - `fn expect_ctl_error(reply: CtlReply, want: ErrorCode) -> String`.

**Steps:**
- [ ] Write the failing unit tests in `daemon::ctl::tests`:
  - `ctl_auth_init_locks_expired_vault_and_reports_locked`:
    - Setup: `unlocked_shared(Instant::now().checked_sub(Duration::from_secs(1)).unwrap())`, `UnixStream::pair()`, `AdminConn::for_test`, `ctl_auth_init`.
    - The peer reads `CtlChallenge { locked: true, salt: hex(TEST_SALT), kdf_id: 0xFE, .. }`.
    - `pending_ctl_challenge.unwrap().unlock_epoch == None` and `shared.status_info().locked`.
  - `ctl_auth_init_unlocked_binds_epoch`: a future deadline → `locked: false`, `unlock_epoch == Some(1)`, the vault is still unlocked.
- [ ] Write the failing integration tests in `vault/tests/ctl.rs`:
  - Auth:
    - `ctl_auth_success_audits_ctl_auth_allowed`: the last `ctl_auth` entry has `decision == "allowed"`.
    - `ctl_auth_wrong_password_auth_failed_audited_denied`: `auth_failed`, the connection closes, `ctl_auth` has `decision "denied"` and `code "auth_failed"`.
    - `ctl_auth_repeated_failures_rate_limited`: `AUTH_FAILURE_THRESHOLD` failures, then the next `ctl_auth_init` → `RateLimited`.
    - `ctl_auth_parallel_burst_serializes`: 8 pre-opened connections each take a challenge, then 8 wrong responses in parallel → at most 5 `auth_failed`, the rest `RateLimited`.
    - `ctl_auth_locked_vault_challenge_locked_then_vault_locked`: after `lock(&root)`, `ctl_auth_init` → `locked: true` with the header salt, and `ctl_auth_response` → `vault_locked`.
    - `ctl_auth_on_authenticated_connection_invalid_request`: on `auth(&root)`, both `ctl_auth_init` and `ctl_auth_response` → `invalid_request`.
    - `ctl_auth_epoch_change_between_challenge_and_response_vault_locked`.
    - `ctl_auth_audit_unhealthy_is_audit_unavailable`: copy the setup of `daemon_admin.rs::audit_dir_unwritable_blocks_admin_ops_but_not_lock` into the test (an `audit.log` directory before the daemon starts). `ctl_auth_init` → `audit_unavailable`, while plain `Status` → `StatusReply`.
  - Scope:
    - `ctl_scope_full_admin_messages_auth_failed`: inside a session, `SecretGet`, `SecretList`, `PolicySign`, `Approve`, `PasswdRewrap`, `ExtendTtl` (plain) and `AuditTail` (plain) → `auth_failed`, one fresh session each.
    - `ctl_scope_lifecycle_and_auth_messages_protocol_violation`: inside a session, `Status`, `Lock`, `Stop`, `AuthInit`, `AuthResponse`, `AuthUnlock`, `PolicyEditAuthInit`, `PolicyEditAuthResponse`, `CtlAuthInit`, `CtlAuthResponse` and `CtlUnlock` → `protocol_violation` (audited), and the vault stays unlocked.
    - `ctl_scope_policy_edit_session_rejects_ctl_messages`: in a `pe_session`, `CtlAuthInit`, `CtlAuthResponse`, `CtlUnlock` and `Ctl` → `protocol_violation`.
    - `ctl_scope_ctl_without_session_invalid_request`.
    - `ctl_scope_unknown_or_malformed_op_macd_invalid_request`: `{"op":"nope"}` and `{"op":"status","x":1}` → a MAC'd `Error { invalid_request }`, then the connection closes.
  - Splice:
    - `ctl_splice_ctl_client_mac_as_auth_response_fails`: a `PNAVCTRL-C` MAC as `auth_response` → `auth_failed`, and as `policy_edit_auth_response` → `auth_failed`.
    - `ctl_splice_admin_and_pe_macs_as_ctl_auth_response_fail`: `PNAVAUTH-C` and `PNAVPEDT-C` as `ctl_auth_response` → `auth_failed`.
  - Integrity: `ctl_integrity_bad_mac`, `ctl_integrity_bad_base64`, `ctl_integrity_seq_replay`, `ctl_integrity_seq_skip`. Each → plain `protocol_violation`, a `protocol_violation` audit entry, and the connection closed.
  - Ops:
    - `ctl_ops_ping_pong`.
    - `ctl_ops_status_includes_ttl_cap`: `CtlReply::Status`, `session_ttl_cap_secs.is_some()`, `locked == false`.
    - `ctl_ops_extend_ttl_clamps_and_wakes_timer`:
      - `ttl_secs = 10_000_000` → reply `ttl_secs == status.session_ttl_cap_secs.unwrap()`.
      - Then `ttl_secs = 1` → reply `1`, and `wait_until(5 s, || is_locked(&root))`.
    - `ctl_ops_extend_ttl_zero_macd_invalid_request`.
    - `ctl_epoch_lock_unlock_between_ops_vault_locked`: a session, then `lock(&root)` and `unlock(&root)`, then op `ping` → MAC'd `vault_locked` with message `"vault was locked since this session started"`.
- [ ] `$VT --lib daemon::ctl` → expect FAIL (compile). `$VT --test policy_edit ctl_auth_` → expect FAIL (compile).
- [ ] Implement the contracts.
- [ ] `$VT --lib daemon::ctl::tests` → 2 passed.
- [ ] `$VT --test policy_edit ctl_auth_`, `ctl_scope_`, `ctl_splice_`, `ctl_integrity_`, `ctl_ops_` and `ctl_epoch_` → PASS.
- [ ] `$VT --test policy_edit pe_` → PASS (policy-edit unchanged). `$VT --test daemon_admin` → PASS.
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings` → exit 0.

### T1.5 — Shared unlock core `unlock_with_root` and `ctl_unlock` [heavy]

**Files:**
- Modify: `vault/src/daemon/admin.rs`, `vault/src/daemon/ctl.rs`, `vault/tests/ctl.rs`
- Test: `vault/tests/ctl.rs`

**Interfaces / Contracts:**
- `admin.rs`:
  - `pub(crate) const CTL_AUDIT_SOCKET: &str = "admin:ctl";`
  - `pub(crate) struct UnlockDone { pub server_mac: [u8; 32], pub ttl_secs: u64, pub generation: u64, pub last_write_unix: u64 }`
  - `#[derive(Clone, Copy, PartialEq, Eq)] pub(crate) enum UnlockFlavor { Admin, Ctl }`
  - `pub(crate) fn clamp_ttl(st: &UnlockedState, ttl_secs: u64) -> u64` and `pub(crate) fn root_frame(&mut self) -> PvResult<RootKey>` (visibility only).
  - `#[allow(clippy::too_many_arguments)] pub(crate) fn unlock_with_root(&mut self, w: &mut UnixStream, root: RootKey, nonce_s: [u8; 32], nonce_c: [u8; 32], mac: [u8; 32], ttl_secs: u64, flavor: UnlockFlavor) -> PvResult<Option<UnlockDone>>`:
    - Its body is today's `auth_unlock` from the `state` lock through `reconcile_named_sockets`, unchanged in order:
      1. Rate re-check under `state`. Limited → `audit_in_state(AdminAuth, rate_limited)`, release, write `RateLimited`, return `Ok(None)`.
      2. `"vault already unlocked"` → `invalid_request`.
      3. `open_vault` with its best-effort failure audit (`wrong_password_or_tampered` / `auth_failed`).
      4. Client MAC check → `record_failure`, best-effort audit, `wrong_password_or_tampered`.
      5. Build `UnlockedState` and latch the scrubber.
      6. Audit `admin_auth` allowed, then `unlock` with `generation`.
      7. Verify the global policy (`policy_reject` on failure).
      8. `let ttl = clamp_ttl(st, ttl_secs)` and set the deadline.
      9. **Then** compute `server_mac` from `key32(&st.k_auth)?`.
      10. Lock again if any audit fails.
      11. `notify_ttl`, release `state`, `reconcile_named_sockets` for a verified policy.
      12. Return `Ok(Some(UnlockDone { server_mac, ttl_secs: ttl, generation, last_write_unix }))`.
    - Flavor differences:
      - Client MAC: `Admin` → `client_mac(&opened.k_auth, &nonce_s, &nonce_c)`; `Ctl` → `ctl_unlock_client_mac(&opened.k_auth, &nonce_s, &nonce_c, ttl_secs)`.
      - Server MAC: `Admin` → `server_mac(k_auth, nonce_s, nonce_c)`; `Ctl` → `ctl_unlock_server_mac(k_auth, nonce_s, nonce_c, ttl)`.
      - Every `admin_auth` and `unlock` audit entry gets `socket: Some(CTL_AUDIT_SOCKET.to_owned())` for `Ctl` (`None` for `Admin`), through a private `fn unlock_fields(flavor: UnlockFlavor, base: AuditFields) -> AuditFields`.
    - It never touches `self.authenticated` and never calls `record_success`.
  - `auth_unlock`:
    1. `root_frame()?`, then `take_challenge(..)?`.
    2. `let Some(done) = self.unlock_with_root(.., UnlockFlavor::Admin)? else { return Ok(Flow::Close) };`
    3. `record_success()`, `authenticated = true`.
    4. Write `AuthOk { server_mac: hex_lower(&done.server_mac), generation: Some(done.generation), last_write_unix: Some(done.last_write_unix) }`.

    The reply bytes are unchanged.
- `daemon/ctl.rs`: `pub(crate) fn ctl_unlock(&mut self, w, nonce_c: &str, client_mac: &str, ttl_secs: u64) -> PvResult<Flow>`:
  1. `self.authenticated` → `invalid_request` `"already authenticated"`, **before** reading any frame.
  2. `let root = self.root_frame()?`.
  3. Take `pending_ctl_challenge`. Missing → `invalid_request` `"no pending control challenge"`.
  4. `unlock_epoch == Some(_)` → `invalid_request` `"challenge was issued while unlocked"`.
  5. Decode `nonce_c` and `client_mac` (bad hex → `invalid_request`).
  6. `let Some(done) = self.unlock_with_root(w, root, nonce_s, nonce_c, mac, ttl_secs, UnlockFlavor::Ctl)? else { return Ok(Flow::Close) }`.
  7. `record_success()` and reply `CtlUnlockOk { server_mac: hex_lower(&done.server_mac), ttl_secs: done.ttl_secs }`.
  8. Return `Flow::Continue`. The connection stays unauthenticated, with no session.
- `admin.rs` dispatch adds `ClientMsg::CtlUnlock { nonce_c, client_mac, ttl_secs } => self.ctl_unlock(w, &nonce_c, &client_mac, ttl_secs)` next to the `CtlAuth*` arms.
- `vault/tests/ctl.rs` helpers:
  - `fn ctl_locked() -> (TestRoot, DaemonGuard)`: `init_fast` and `start_daemon`, no unlock.
  - `fn ctl_unlock_raw(c: &mut Conn, ch: &CtlCh, root_key: &RootKey, ttl_secs: u64, mac_ttl: u64) -> DaemonMsg`: sends `CtlUnlock` with a `PNAVCTRL-U` MAC over `mac_ttl`, then a `RootKey` frame.

**Steps:**
- [ ] Write the failing integration tests:
  - `ctl_unlock_unlocks_audits_and_binds_sockets`:
    - Setup: `ctl_locked()`, challenge `locked: true`, `ctl_unlock_raw(.., 10_000_000, 10_000_000)`.
    - `CtlUnlockOk.ttl_secs` equals the plain admin `Status`'s `session_ttl_cap_secs`.
    - `server_mac == ctl_unlock_server_mac(k_auth, .., ttl_secs)`.
    - The last `admin_auth` and `unlock` entries carry `"socket":"admin:ctl"`.
    - `wait_until(10 s, || root.named_sock().exists())`.
  - `ctl_unlock_connection_stays_unauthenticated`: on that connection, `SecretList`, `ExtendTtl` and `AuditTail` → `auth_failed`, after reconnecting each time because errors close. Before any of those, `Ctl` → `invalid_request` and plain `Status` → `StatusReply`.
  - `ctl_unlock_with_unlocked_challenge_invalid_request`: the challenge is taken while unlocked.
  - `ctl_unlock_on_unlocked_vault_invalid_request`: take a locked challenge on connection A, `unlock(&root)` on B, then `ctl_unlock` on A → `invalid_request` `"vault already unlocked"`.
  - `ctl_unlock_wrong_root_wrong_password_or_tampered_null_mac_audit`: a `ROOT` derived from a wrong password → `wrong_password_or_tampered`, and the last `admin_auth` entry has `"decision":"denied"`, `"socket":"admin:ctl"` and an all-zero/absent MAC, as the CLI null-MAC entry has.
  - `ctl_unlock_parallel_burst_serializes`: 8 pre-opened locked challenges, 8 wrong `ROOT`s in parallel → at most 5 `wrong_password_or_tampered`, the rest `RateLimited`.
  - `ctl_unlock_on_authenticated_connection_invalid_request_without_root_frame`: on `auth(&root)`, send `CtlUnlock` with **no** `RootKey` frame → `invalid_request` arrives within the harness timeout.
  - `ctl_splice_unlock_mac_as_ctl_auth_response_fails`: a `PNAVCTRL-U` MAC as `ctl_auth_response` → `auth_failed`.
  - `ctl_splice_unlock_mac_with_tampered_ttl_wrong_password_or_tampered`: `ctl_unlock_raw(.., ttl_secs = 3600, mac_ttl = 7200)` → `wrong_password_or_tampered`.
- [ ] `$VT --test policy_edit ctl_unlock_` → expect FAIL (compile).
- [ ] Implement the contracts.
- [ ] `$VT --test policy_edit ctl_unlock_` and `ctl_splice_` → PASS.
- [ ] Regression of the shared core: `$VT --test daemon_admin`, `$VT --test policy_edit` (all) and `$VT --test approver` → PASS.
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings` → exit 0.

### T1.6 — Daemon `audit_tail` / `audit_verify` ops with byte budgets and final size checks [heavy]

**Files:**
- Modify: `vault/src/daemon/ctl.rs`, `vault/tests/ctl.rs`
- Test: `vault/src/daemon/ctl.rs` (`mod tests`), `vault/tests/ctl.rs`

**Interfaces / Contracts:**
- `pub(crate) fn seal_audit_tail(k_sess: &[u8; 32], seq: u64, tail: RawTail, requested: usize, max_frame_len: usize) -> PvResult<DaemonMsg>`:
  - It builds `CtlReply::AuditTail { lines, cut, requested, truncated }`, seals it, and checks `reply_fits(&sealed, max_frame_len)?`.
  - On failure it drops `k = (lines.len() / 10).max(1)` oldest lines (`lines.drain(..k)`), sets `cut = cut.into_iter().filter_map(|i| i.checked_sub(k)).collect()` and `truncated = true`, then re-seals.
  - If `lines` is already empty and the reply still does not fit, it returns `protocol_error` `"control reply exceeds the frame limit"`, so the loop always terminates.
- `pub(crate) fn cap_verify_list(items: Vec<String>) -> (Vec<String>, bool)`: keeps at most `CTL_VERIFY_LIST_MAX` entries, each cut to `CTL_VERIFY_ITEM_MAX` bytes with `audit::truncate_at_char_boundary`. The flag is `true` if an entry was dropped or cut.
- `pub(crate) fn seal_audit_verify(k_sess: &[u8; 32], seq: u64, report: VerifyReport, max_frame_len: usize) -> PvResult<DaemonMsg>`:
  - It caps both lists and cuts `error` to `CTL_VERIFY_ERROR_MAX` on a char boundary, then seals.
  - If the reply does not fit, it empties both lists, sets both flags and re-seals.
  - If it still does not fit → `protocol_error` `"control reply exceeds the frame limit"`.
- Ops (replacing the T1.4 transitional arm):
  - `fn ctl_audit_tail(&mut self, seq, n) -> PvResult<DaemonMsg>`:
    1. `n` outside `1..=CTL_MAX_AUDIT_TAIL` → `invalid_request` `"n must be in 1..=2000"`.
    2. `with_unlocked(|st| check_epoch(st, epoch))?`.
    3. After release, under `shared.audit` alone: `tail_raw(&shared.paths.home(), n, CTL_AUDIT_LINE_MAX, CTL_AUDIT_LINES_BUDGET)?`.
    4. `seal_audit_tail(.., n, MAX_FRAME_LEN)`.
  - `fn ctl_audit_verify(&mut self, seq) -> PvResult<DaemonMsg>`: `with_unlocked(|st| { check_epoch(st, epoch)?; let key = key32(&st.audit_mac_key)?; let _audit = lock_ignore_poison(&shared.audit); Ok(verify_audit(&shared.paths.home(), &key, &st.signing_key.public_key())) })?`, exactly as the admin `AuditVerify` handler, then `seal_audit_verify(.., MAX_FRAME_LEN)`.
- No `state` is held while `audit` is taken for `audit_tail`. `audit_verify` holds `state` → `audit` for the scan, as `pvault audit verify` does.

**Steps:**
- [ ] Write the failing unit tests in `daemon::ctl::tests`:
  - `audit_tail_2000_lines_at_budget_fits`: 2000 ASCII lines of 324 bytes (2000 × 327 = 654 000 ≤ budget), `cut` empty → the opened reply has 2000 lines, `truncated == false`, and `reply_fits(.., MAX_FRAME_LEN)` holds.
  - `audit_tail_single_max_control_line_fits`: one line of 65 536 `\u{1}`, `cut == [0]` → unchanged and fits.
  - `audit_tail_fallback_drops_oldest_and_remaps_cut`:
    - Input: 100 lines of 20 000 `\u{1}` each (≈ 12 MB serialized), `cut = [0, 50, 99]`.
    - Result: fewer lines, `truncated == true`, the last line equals the input's last line, every remaining `cut` index `< lines.len()`, and `lines.len() - 1` is in `cut`.
  - `audit_tail_tiny_limit_terminates`: `max_frame_len = 64` → `Err(protocol_error)`.
  - `verify_lists_capped_and_flagged`:
    - 100 `info` entries, one of 1000 bytes → 64 entries, each `<= 512`, `info_truncated`.
    - 3 short `warnings` → unchanged, flag `false`.
    - An `error` of 5000 bytes → 4096 bytes.
  - `audit_verify_fallback_empties_lists`: a `max_frame_len` that fits the empty-list reply but not 64 × 512-byte entries → both lists empty and both flags `true`.
- [ ] Write the failing integration tests:
  - `ctl_ops_audit_tail_returns_raw_json_lines`: `n = 50` → every line parses as JSON with an `event` key, oldest first (`seq` ascending), `truncated == false`, `requested == 50`.
  - `ctl_ops_audit_tail_oversized_lines_cut_and_truncated_within_frame`:
    - Append 15 raw lines of 100 000 `x` bytes plus `\n` to `<pvault_home>/audit.log` from the test.
    - `n = 2000` → `truncated == true`, `cut` non-empty and ascending, every cut line `<= CTL_AUDIT_LINE_MAX`.
    - The raw reply frame body (read with `conn.reader.read_frame`) is `< MAX_FRAME_LEN`.
  - `ctl_ops_audit_tail_n_out_of_range_macd_invalid_request`: `n = 0` and `n = 2001`, one session each.
  - `ctl_ops_audit_verify_matches_admin_audit_verify`:
    - Open `ctl_session(&root)` **and** `auth(&root)` first.
    - The ctl `AuditVerify` and the admin `AuditVerify` → `AuditVerifyReply` agree on `ok`, `files`, `entries`, `checkpoints` and `error`.
    - The ctl lists are prefixes of the admin lists.
  - `ctl_ops_audit_verify_detects_tampered_line`: flip one character inside an existing audit line on disk → `ok == false`, `error.is_some()`.
- [ ] `$VT --lib daemon::ctl::tests::audit_` → expect FAIL (compile).
- [ ] Implement the contracts. Remove the transitional arm.
- [ ] `$VT --lib daemon::ctl::tests` → 8 passed. `$VT --test policy_edit ctl_ops_` → PASS.
- [ ] `grep -n 'control op not available' vault/src/daemon/ctl.rs` → no matches.
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings` → exit 0.

### T1.7 — Relay allow-lists and `pvault ctl-stdio [--control-only]` [heavy]

**Files:**
- Create: `vault/src/commands/ctl.rs`
- Modify:
  - `vault/src/commands/approver.rs`
  - `vault/src/commands/policy_edit.rs`
  - `vault/src/cli.rs`
  - `vault/src/lib.rs`
  - `vault/tests/ctl.rs`
- Test:
  - `vault/src/commands/approver.rs` (`#[cfg(test)] mod tests`, created if absent)
  - `vault/src/cli.rs` (`mod tests`)
  - `vault/tests/ctl.rs`

**Interfaces / Contracts:**
- `commands/approver.rs`:
  - `pub(crate) const CONTROL_ONLY: &[FrameType] = &[FrameType::Control];`
  - `fn relay_frames<R: Read, W: Write>(r: &mut R, w: &mut W, from: &str, allowed: &[FrameType]) -> i32`:
    - It forwards a frame only if `allowed.contains(&frame.ty)`, written with **its own type** (`write_frame(w, frame.ty, &frame.body)`).
    - Any other type → `protocol_violation` `"frame {:?} from {from} is not allowed on this relay"` on stderr, exit code `1`.
    - Bodies are never parsed or logged.
  - `pub(crate) fn relay_stdio(stream: UnixStream, inbound: &'static [FrameType]) -> !`: stdin → socket uses `inbound`; socket → stdout uses `CONTROL_ONLY`.
  - `run_stdio` passes `CONTROL_ONLY`, so `approver-stdio` behaviour is unchanged.
- `commands/policy_edit.rs`: `relay_stdio(stream, CONTROL_ONLY)` (unchanged behaviour).
- `commands/ctl.rs`:
  - `const CTL_INBOUND: &[FrameType] = &[FrameType::Control, FrameType::RootKey];`
  - `pub(crate) const CONTROL_ONLY_STALE_WARNING: &str = "pvault: warning: the running daemon is a different pvault binary; relaying control frames only";`
  - `pub fn run_stdio(paths: &PvPaths, control_only: bool) -> !`:
    - Connect `admin.sock` (`die(DaemonUnreachable, "cannot connect to …")`), find `current_exe` and run `shim::verify_admin_peer(&stream, paths, &exe)`:
      - `Trusted` → `relay_stdio(stream, if control_only { CONTROL_ONLY } else { CTL_INBOUND })`.
      - `StaleBinary` with `control_only` → `eprintln!("{CONTROL_ONLY_STALE_WARNING}")`, then `relay_stdio(stream, CONTROL_ONLY)`.
      - `StaleBinary` without `control_only` → `die(ErrorCode::DaemonStaleBinary, STALE_BINARY_MESSAGE)`.
      - `Err(e)` → `die(AdminSocketUntrusted, &e.message)`.
- `cli.rs`: `Command::CtlStdio(CtlStdioArgs)` beside `PolicyStdio`, with doc comment "Relay a vault-control session between stdin/stdout and admin.sock (used over SSH by the Mac app)". `pub struct CtlStdioArgs { #[arg(long)] pub control_only: bool }` (flag `--control-only`).
- `lib.rs`: `pub mod ctl;` inside `pub mod commands { … }`. The resolved-paths match gets `cli::Command::CtlStdio(a) => commands::ctl::run_stdio(&paths, a.control_only)`.
- `vault/tests/ctl.rs` helpers:
  - `fn spawn_ctl_stdio(root: &TestRoot, exe: &Path, control_only: bool) -> Child`. It mirrors `spawn_policy_stdio` and adds `--control-only` when asked.
  - `fn stale_daemon(root: &TestRoot) -> (tempfile::TempDir, PathBuf, DaemonGuard)`: the daemon runs from copy A, and the test gets copy B's path. Same steps as `policy_stdio_stale_binary_exits_daemon_stale_binary`.

**Steps:**
- [ ] Write the failing tests:
  - `commands::approver::tests`:
    - `relay_frames_control_only_rejects_root_key`: in-memory `Cursor` input of one `RootKey` frame with `CONTROL_ONLY` → `1`, empty output.
    - `relay_frames_ctl_list_forwards_root_key_with_type`: `Control` and `RootKey` frames with `&[Control, RootKey]` → `0`, and the output frames keep their types and bodies.
    - `relay_frames_ctl_list_rejects_secret_policy_stdin`: `SecretIn`, `PolicyBytes` and `Stdin` each → `1`.
  - `cli::tests::cli_parses_ctl_stdio`: `ctl-stdio` → `control_only == false`. `ctl-stdio --control-only` → `true`. `ctl-stdio x` → error.
  - Integration:
    - `ctl_stdio_rejects_secret_in_and_stdin_frames`: each → exit 1, stderr contains `pvault: protocol_violation: `, empty stdout.
    - `ctl_stdio_relays_root_key_to_trusted_daemon`: `lock(&root)`, then through the relay `hello`, `CtlAuthInit` and `CtlUnlock` + `RootKey` → `CtlUnlockOk`, and the vault is unlocked.
    - `ctl_stdio_stale_binary_exits_daemon_stale_binary`: stderr is exactly `"pvault: daemon_stale_binary: daemon is running an older build; run pvault daemon --stop\n"`.
    - `ctl_stdio_control_only_stale_relays_lock_with_warning`: through `--control-only` against the stale daemon, `hello` and `Lock` → `Ok`, and the vault is locked. Stderr starts with `CONTROL_ONLY_STALE_WARNING`.
    - `ctl_stdio_control_only_rejects_root_key`: a trusted daemon, a `RootKey` frame → exit 1 `protocol_violation`.
- [ ] `$VT --lib commands::approver::tests` → expect FAIL (compile).
- [ ] Implement the contracts.
- [ ] `$VT --lib commands::approver::tests` → 3 passed. `$VT --lib cli::tests::cli_parses_ctl_stdio` → PASS. `$VT --test policy_edit ctl_stdio_` → 5 passed.
- [ ] Relay regression: `$VT --test policy_edit policy_stdio_` → PASS. `$VT --test approver` → PASS.
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings` → exit 0.

### T1.8 — `ctl-client` NDJSON protocol and golden fixture [heavy]

**Files:**
- Create:
  - `vault/src/ctl/ndjson.rs`
  - `vault/tests/fixtures/ctl-client.ndjson`
  - `macos/Tests/PvaultMenuBarTests/Fixtures/ctl-client.ndjson`
- Modify: `vault/src/lib.rs` (`pub mod ndjson;` in `ctl`), `vault/tests/ctl.rs`
- Test: `vault/src/ctl/ndjson.rs` (`mod tests`), `vault/tests/ctl.rs`

**Interfaces / Contracts:**
- Constants:
  - `pub const CTL_MAX_COMMAND_LINE: usize = 65_536;`
  - `pub const FIRST_COMMAND_MUST_BE_INIT_OR_UNLOCK: &str = "first command must be init or unlock";`
  - `pub const COMMAND_NOT_ALLOWED: &str = "command not allowed in this mode";`
  - `pub const CTL_SESSION_EXPIRED_MESSAGE: &str = "control session expired";`
  - It reuses `crate::policy_edit::ndjson::{INVALID_COMMAND, SESSION_EXPIRED}`.
- `#[derive(Deserialize, Serialize)] #[serde(tag = "cmd", rename_all = "snake_case", deny_unknown_fields)] pub enum CtlClientCmd`:
  - `Init { #[serde(default, skip_serializing_if = "Option::is_none", serialize_with = "ser_opt_secret", deserialize_with = "de_opt_secret")] password_hex: Option<Zeroizing<String>> }`
  - `Unlock { #[serde(serialize_with = "ser_secret", deserialize_with = "de_secret")] password_hex: Zeroizing<String>, ttl_secs: u64 }`
  - `Status {}`, `Lock {}`, `ExtendTtl { ttl_secs: u64 }`, `AuditTail { n: usize }`, `AuditVerify {}`
  - The private `ser_secret` / `de_secret` / `ser_opt_secret` / `de_opt_secret` keep the hex in `Zeroizing<String>`, as the private helpers in `policy_edit::ndjson` do.
  - A manual `Debug` prints `password_hex: "<redacted>"`.
- `#[serde(rename_all = "snake_case")] pub enum ReadyAuth { None, Session }`.
- `#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)] #[serde(tag = "event", rename_all = "snake_case")] pub enum CtlClientEvent`:
  - `Kdf { salt: String, kdf_id: u8, locked: bool }`
  - `Ready { auth: ReadyAuth }`
  - `Status { status: StatusInfo, authenticated: bool }`
  - `Locked { status: Option<StatusInfo> }`
  - `Unlocked { ttl_secs: u64, status: Option<StatusInfo> }`
  - `AlreadyUnlocked { status: StatusInfo }`
  - `TtlExtended { ttl_secs: u64, status: StatusInfo }`
  - `AuditTail { lines: Vec<String>, cut: Vec<usize>, requested: usize, truncated: bool }`
  - `AuditVerify { ok: bool, files: usize, entries: u64, checkpoints: u64, info: Vec<String>, warnings: Vec<String>, error: Option<String>, info_truncated: bool, warnings_truncated: bool }`
  - `Error { code: String, message: String, #[serde(default, skip_serializing_if = "Option::is_none")] retry_after_secs: Option<u64>, …same for salt: Option<String>, kdf_id: Option<u8> }`
  - `Locked.status` / `Unlocked.status` serialize `null` when `None` (no `skip_serializing_if`).
- `impl CtlClientEvent { pub fn error(code: &str, message: &str) -> Self }`.
- `pub fn ctl_event_line(ev: &CtlClientEvent) -> String`: one JSON object plus `\n`.
- `pub fn parse_ctl_command(line: &str) -> Result<CtlClientCmd, CtlClientEvent>`:
  - A trailing `\r` is ignored.
  - Any parse failure → `error{invalid_request, INVALID_COMMAND}`. The input text never appears in the error.
- Golden file `vault/tests/fixtures/ctl-client.ndjson`, generated by `golden_lines()` in `mod tests`. It has exactly 23 lines, in this order:
  1. The 8 commands:
     - `{"cmd":"init"}`
     - `{"cmd":"init","password_hex":"666978747572652d70617373776f7264"}`
     - `{"cmd":"unlock","password_hex":"666978747572652d70617373776f7264","ttl_secs":28800}`
     - `{"cmd":"status"}`
     - `{"cmd":"lock"}`
     - `{"cmd":"extend_ttl","ttl_secs":3600}`
     - `{"cmd":"audit_tail","n":500}`
     - `{"cmd":"audit_verify"}`
  2. `kdf` with `salt` `00112233445566778899aabbccddeeff`, `kdf_id: 2`, `locked: false`.
  3. `ready` with `auth: "none"`, then `ready` with `auth: "session"`.
  4. `status` with `FIXTURE_STATUS` and `authenticated: true`. `FIXTURE_STATUS` is the spec example: `locked:false`, `ttl_remaining_secs:27612`, `mlock:"locked"`, `pending_approvals:1`, `kdf_id:2`, `weak_password:false`, `signer_fingerprint:"1A2B-3C4D-5E6F-7081-92A3-B4C5-D6E7-F809"`, `generation:42`, `daemon_pid:4242`, `session_ttl_cap_secs:86400`.
  5. `locked` with `FIXTURE_LOCKED_STATUS`: `locked:true`, `pending_approvals:0`, `daemon_pid:4242`, all options `null`, no cap key.
  6. `locked` with `status: null`.
  7. `unlocked` with `ttl_secs: 28800` and `FIXTURE_STATUS`.
  8. `already_unlocked` with `FIXTURE_STATUS`.
  9. `ttl_extended` with `ttl_secs: 3600` and `FIXTURE_STATUS`.
  10. `audit_tail` with `requested: 500`, `truncated: true`, `cut: [3]` and 4 lines:
      - A valid `exec_start` record with `seq`, `ts`, `tool:"gh"`, `argv`, `decision:"allowed"` and an unknown key `"x_future":1`.
      - A valid `ctl_auth` record with `decision:"denied"` and `code:"auth_failed"`.
      - The malformed text `{"seq":1203,"event":`.
      - A complete, valid `exec_start` record, listed in `cut`.
  11. `audit_verify` with `ok:true`, `files:2`, `entries:12345`, `checkpoints:41`, `info:["checkpoint 41 verified"]`, `warnings:[]`, `error:null`, both flags `false`.
  12. 4 errors:
      - `kdf_pin_mismatch`: message `"host KDF parameters differ from the pinned values"`, salt `0123456789abcdeffedcba9876543210`, `kdf_id: 1`.
      - `rate_limited`: message `"too many failed authentication attempts; retry in 30s"`, `retry_after_secs: 30`.
      - `wrong_password_or_tampered`: message `"wrong password or tampered vault"`.
      - `session_expired`: message `"control session expired"`.
- The macOS copy is byte-identical. `#[test] #[ignore = "rewrites the golden fixture and its macOS copy"] fn regenerate_fixture()` writes both.

**Steps:**
- [ ] Write the failing tests in `ctl::ndjson::tests`:
  - `fixture_is_generated_from_serializers`: `FIXTURE == golden_lines().concat()`, with `FIXTURE = include_str!("../../tests/fixtures/ctl-client.ndjson")`.
  - `golden_lines_round_trip_byte_for_byte`: every line parses as a command or event and re-serializes byte for byte. The file ends with `\n`.
  - `fixture_covers_every_variant`: every `CtlClientCmd` and `CtlClientEvent` tag appears, including both `ReadyAuth` values and both `locked` status forms.
  - `unknown_or_malformed_commands_are_invalid_command`: `{"cmd":"nope"}`, `{"cmd":"status","x":1}`, `not json`, `{"cmd":"unlock","password_hex":"00"}` (missing `ttl_secs`).
  - `password_hex_never_echoed_in_errors`: a malformed `init` / `unlock` carrying `"deadbeefcafe"` → the error JSON does not contain `deadbeefcafe`.
  - `debug_redacts_password`.
  - `regenerate_fixture` (ignored).
- [ ] Write the failing integration test `swift_fixture_matches_ctl_client_ndjson` in `tests/ctl.rs`. It mirrors `swift_fixture_matches_policy_client_ndjson` for `ctl-client.ndjson`.
- [ ] `$VT --lib ctl::ndjson` → expect FAIL (compile).
- [ ] Implement the types. Run `$VT --lib ctl::ndjson::tests::regenerate_fixture -- --ignored` once to write both fixture files, then inspect them: 23 lines, no trailing blank line.
- [ ] `$VT --lib ctl::ndjson::tests` → 6 passed (1 ignored). `$VT --test policy_edit swift_fixture_matches_ctl_client_ndjson` → PASS.
- [ ] `cmp vault/tests/fixtures/ctl-client.ndjson macos/Tests/PvaultMenuBarTests/Fixtures/ctl-client.ndjson` → exit 0.

### T1.9 — `policy_edit::client` reuse surface, sticky stderr and `ssh_args_extra` [heavy]

**Files:**
- Modify: `vault/src/policy_edit/client.rs`, `vault/src/approver/engine.rs`
- Test: `vault/src/policy_edit/client.rs` (`mod tests`), `vault/src/approver/engine.rs` (`mod tests`)

**Interfaces / Contracts:**
- `engine.rs`:
  - `pub(crate) fn ssh_args_extra(target: &str, remote_bin: &str, remote_args: &[&str]) -> Vec<String>`: the 12-element prefix (`-T -o BatchMode=yes -o ConnectTimeout=15 -o ServerAliveInterval=15 -o ServerAliveCountMax=2 -- <target> <remote_bin>`) followed by `remote_args`.
  - `ssh_args(target, remote_bin, subcommand)` becomes `ssh_args_extra(target, remote_bin, &[subcommand])`, with byte-identical output.
  - `pub(crate) fn drain_stderr_sticky<R: Read>(r: R, last: &Mutex<Option<String>>, sticky: fn(&str) -> bool)`. It has today's `drain_stderr` loop, except that once a stored line satisfies `sticky`, later lines no longer overwrite it.
  - `drain_stderr(r, last)` = `drain_stderr_sticky(r, last, |_| false)` (approver engine behaviour unchanged).
- `policy_edit/client.rs` (all new items `pub(crate)`):
  - `Conn::ssh(target: &str, remote_bin: &str, remote_args: &[&str], timing: ClientTiming) -> PvResult<Conn>`: `ssh_args_extra`, stderr drained with `drain_stderr_sticky(.., is_diag_line)`. `open` passes `&["policy-stdio"]`.
  - Private `fn is_diag_line(line: &str) -> bool`: `line.contains("pvault: daemon_stale_binary:") || line.contains("unrecognized subcommand")`.
  - Stderr settling:
    - `Conn.stderr` becomes `Option<Arc<StderrDiag>>`, where the private `struct StderrDiag { last: Mutex<Option<String>>, done: Mutex<bool>, cv: Condvar }` has a `fn settle(&self, max: Duration)`.
    - The drainer sets `done` when it ends.
    - The reader thread's `before_final` calls `settle(STDERR_SETTLE)`, as today.
    - **`send` also calls `settle(STDERR_SETTLE)` before mapping a write error**, so a fast `BrokenPipe` reports the relay's stderr.
  - `Conn::transport_error`: with a stored line, a line that `starts_with("pvault: daemon_stale_binary:")` → `PvError(DaemonStaleBinary, "ssh: <line>")`. Any other line → `PvError(DaemonUnreachable, "ssh: <line>")`, as today.
  - `pub(crate) fn send(&mut self, msg: &ClientMsg) -> PvResult<()>` and `pub(crate) fn recv(&mut self) -> PvResult<DaemonMsg>`, where `recv` = `recv_within(self.reply_deadline)`.
  - `pub(crate) fn recv_within(&mut self, deadline: Duration) -> PvResult<DaemonMsg>`: today's `recv` body with `deadline`. The timeout message is `"no reply from daemon within {deadline.as_secs()}s"`.
  - `pub(crate) fn read_bounded_line(r: &mut impl BufRead, buf: &mut Zeroizing<Vec<u8>>, max_len: usize) -> Option<bool>`:
    - It zeroizes `buf` and reads with `take(max_len + 1)`.
    - `None` at EOF or on a read error.
    - `Some(true)`: `buf` holds one line without `\n`, `<= max_len`.
    - `Some(false)`: the line is too long. `buf` is zeroized and the rest is never read.
    - The caller's buffer has capacity `>= max_len + 1`.
  - `read_command` = `read_bounded_line(r, buf, MAX_COMMAND_LINE)` then `parse_command`, keeping today's results.
  - `pub(crate) fn write_ndjson_line(out: &mut impl Write, line: &str) -> bool`: writes `line` verbatim (the caller includes `\n`), then flushes. `emit` uses it.
  - `pub(crate) fn check_kdf_params(salt: &[u8; 16], kdf_id: u8, pin: Option<&KdfPin>) -> Result<KdfId, ClientError>`. `check_kdf(ch, pin)` = `check_kdf_params(&ch.salt, ch.kdf_id, pin)`.
  - `pub(crate) fn decode_password_hex` (visibility only).
- `policy-client` behaviour, event bytes and exit codes are unchanged.

**Steps:**
- [ ] Write the failing tests:
  - `engine::tests::ssh_args_exact`: extend it with `ssh_args_extra(t, b, &["ctl-stdio"])` → prefix + `["ctl-stdio"]`, and `&["ctl-stdio", "--control-only"]` → prefix + both. The existing assertions are unchanged.
  - `engine::tests::drain_stderr_sticky_prefers_marked_line`:
    - `"pvault: daemon_stale_binary: x\nerror: trailing\n"` with a sticky predicate → the stale line.
    - `"a\nb\n"` → `"b"`.
    - Plain `drain_stderr` on the first input → `"error: trailing"`.
  - `policy_edit::client::tests`:
    - `read_bounded_line_limits`: a line of exactly `max` bytes → `Some(true)`. `max + 1` → `Some(false)`. EOF → `None`. A final line without `\n` → `Some(true)`.
    - `write_ndjson_line_verbatim_and_flushed`.
    - `check_kdf_params_matches_check_kdf`: unknown id → `invalid_request`; pin mismatch → `KdfPinMismatch` with the observed values; match → `Ok`.
    - `recv_within_overrides_reply_deadline`: a mock that never replies, `recv_within(50 ms)` → `DaemonUnreachable` within 1 s.
    - `transport_error_maps_stale_binary_line`: a `Conn` from `from_stream` with a `StderrDiag` holding `"pvault: daemon_stale_binary: daemon is running an older build; run pvault daemon --stop"`. `transport_error(DaemonUnreachable)` → code `DaemonStaleBinary`. Holding `"ssh: connect to host"` → `DaemonUnreachable`.
- [ ] `$VT --lib policy_edit::client::tests::read_bounded_line_limits` → expect FAIL (compile).
- [ ] Implement the contracts.
- [ ] `$VT --lib policy_edit::client::tests` → PASS (existing + 5 new). `$VT --lib approver::engine::tests` → PASS.
- [ ] `$VT --test policy_edit client_` and `$VT --test approver` → PASS (unchanged clients).
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings` → exit 0.

### T1.10 — `ctl::client` protocol core (handshakes, KDF check, `send_root`, MAC'd ops) [heavy]

**Files:**
- Create: `vault/src/ctl/client.rs`
- Modify: `vault/src/lib.rs` (`pub mod client;` in `ctl`), `vault/src/policy_edit/client.rs` (`Conn::send_root`)
- Test: `vault/src/ctl/client.rs` (`mod tests`)

**Interfaces / Contracts:**
- `policy_edit/client.rs`: `pub(crate) fn send_root(&mut self, root: &[u8; 32]) -> PvResult<()>`. It writes `FrameType::RootKey` with `write_frame` and maps errors through `transport_error`, settling stderr first as `send` does.
- `ctl/client.rs` constants:
  - `pub const CTL_LOCK_REPLY_SECS: u64 = 60;`
  - `pub const CTL_VERIFY_REPLY_SECS: u64 = 300;`
  - `pub const CTL_STALE_DAEMON_MESSAGE: &str = "daemon does not support vault control; upgrade and restart pvaultd on the host";`
- `#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum RelayMode { Strict, ControlOnly }`.
- `pub fn open_ctl(transport: &Transport, mode: RelayMode, timing: ClientTiming) -> PvResult<Conn>`:
  - `Transport::Local`: connect `admin.sock` and run `verify_admin_peer` (errors as in `policy_edit::client::open`).
    - `Trusted` → continue.
    - `StaleBinary` with `Strict` → `DaemonStaleBinary` / `STALE_BINARY_MESSAGE`.
    - `StaleBinary` with `ControlOnly` → `eprintln!("{CONTROL_ONLY_STALE_WARNING}")` and continue.
  - `Transport::Ssh`: `Conn::ssh(target, remote_bin, &["ctl-stdio"])` for `Strict`, or `&["ctl-stdio", "--control-only"]` for `ControlOnly`.
  - Then `hello(&mut conn)?`.
- `#[derive(Debug, Clone, PartialEq, Eq)] pub struct CtlChallenge { pub nonce_s: [u8; 32], pub salt: [u8; 16], pub kdf_id: u8, pub locked: bool }`.
- `pub fn ctl_auth_init(conn: &mut Conn) -> Result<CtlChallenge, ClientError>`:
  - Sends `CtlAuthInit`.
  - `CtlChallenge` → decoded (bad hex → `protocol_error "malformed control challenge"`).
  - `RateLimited` → `ClientError::RateLimited`.
  - `Error { code: ProtocolViolation, message }` with `message.contains("unknown variant")` → `Pv(DaemonStaleBinary, CTL_STALE_DAEMON_MESSAGE)`.
  - Other `Error` → `Pv(code, message)`. Anything else → `protocol_error "unexpected reply to ctl_auth_init"`.
- `pub struct CtlSession { conn: Conn, k_sess: Zeroizing<[u8; 32]>, next_seq: u64, ready_at: Instant, timing: ClientTiming }`, with `Debug` redacting `k_sess`. Methods:
  - `pub fn ping(&mut self) -> Result<(), ClientError>`.
  - `pub fn status(&mut self) -> Result<StatusInfo, ClientError>`.
  - `pub fn extend_ttl(&mut self, ttl_secs: u64) -> Result<(u64, StatusInfo), ClientError>`.
  - `pub fn audit_tail(&mut self, n: usize) -> Result<CtlClientEvent, ClientError>` returns `CtlClientEvent::AuditTail` copied from the reply.
  - `pub fn audit_verify(&mut self) -> Result<CtlClientEvent, ClientError>` uses `recv_within(CTL_VERIFY_REPLY_SECS)`.
  - `pub fn expired(&self, now: Instant) -> bool` and `pub fn time_left(&self, now: Instant) -> Duration`.
  - Private `fn call(&mut self, req: &CtlRequest, deadline: Option<Duration>) -> Result<CtlReply, ClientError>`:
    - Seal with `next_seq` and send. Receive with `deadline`, or the connection default.
    - `DaemonMsg::CtlReply` → `open_ctl_reply`.
    - `DaemonMsg::Error` → `ClientError::Unauthenticated { code, message }`.
    - `RateLimited` → `RateLimited`.
    - Anything else → `protocol_error "unexpected daemon message in a control session"`.
    - Then `next_seq += 1`. `CtlReply::Error { code, message }` → `Pv(code, message)`. A reply of the wrong op → `protocol_error "unexpected reply to control <op>"`.
- `pub fn open_session(conn: Conn, ch: &CtlChallenge, pin: Option<&KdfPin>, password: Zeroizing<Vec<u8>>, timing: ClientTiming) -> Result<CtlSession, ClientError>`:
  1. `ch.locked` → `Pv(VaultLocked, "vault is locked")` **before** any KDF check or derivation (spec C3).
  2. `check_kdf_params`.
  3. A non-UTF-8 password → `invalid_request "password is not UTF-8"`.
  4. `derive_root`, then `derive_keys`. The password is dropped right after `derive_root`.
  5. Random `nonce_c`, send `CtlAuthResponse { nonce_c, client_mac: ctl_client_mac(..) }`.
  6. `CtlAuthOk { server_mac }` must equal `ctl_server_mac(..)`, else `Pv(AdminSocketUntrusted, "daemon failed control authentication")`. `RateLimited` / `Error` are mapped.
  7. `k_sess = ctl_session_key(..)`. `ROOT` and `DerivedKeys` are dropped before returning. `next_seq = 1`.
- `pub enum UnlockOutcome { Unlocked { ttl_secs: u64, conn: Conn }, AlreadyUnlocked { session: CtlSession, status: StatusInfo } }`.
- `pub fn unlock_or_session(conn: Conn, ch: &CtlChallenge, pin: Option<&KdfPin>, password: Zeroizing<Vec<u8>>, ttl_secs: u64, timing: ClientTiming) -> Result<UnlockOutcome, ClientError>`:
  - When `ch.locked`:
    1. `check_kdf_params`, `derive_root` (drop the password), `derive_keys`, random `nonce_c`.
    2. Send `CtlUnlock { nonce_c, client_mac: ctl_unlock_client_mac(k_auth, .., ttl_secs), ttl_secs }`, then `send_root(root.as_bytes())`. **Drop `ROOT` right after `send_root`.**
    3. `CtlUnlockOk { server_mac, ttl_secs: t }` must equal `ctl_unlock_server_mac(k_auth, .., t)`, else `Pv(AdminSocketUntrusted, "daemon failed unlock authentication; the vault may be unlocked")`. Drop `K_auth` after the check.
    4. `RateLimited` / `Error` are mapped.
    5. → `Unlocked { ttl_secs: t, conn }`.
  - When not locked: `open_session(..)`, then `session.status()` → `AlreadyUnlocked`. No `RootKey` frame is ever written on this path.
- `pub fn plain_status(conn: &mut Conn) -> Result<StatusInfo, ClientError>` and `pub fn plain_lock(conn: &mut Conn) -> Result<(), ClientError>`. `plain_lock` uses `recv_within(CTL_LOCK_REPLY_SECS)`, expects `DaemonMsg::Ok`, and maps `Error` → `Pv`.
- `pub fn ctl_error_event(e: &ClientError) -> CtlClientEvent`:
  - `Pv(e)` → `error(code, message)`.
  - `RateLimited` → `"too many failed authentication attempts; retry in {n}s"` with `retry_after_secs`.
  - `KdfPinMismatch` → `"host KDF parameters differ from the pinned values"` with the observed `salt` hex and `kdf_id`.
  - `SessionExpired` → `error(SESSION_EXPIRED, CTL_SESSION_EXPIRED_MESSAGE)`.
  - `Unauthenticated` → `"connection error (unauthenticated): {message}"`.

**Steps:**
- [ ] Write the failing unit tests in `ctl::client::tests`. They use a private `Mock` over `UnixStream::pair()` (a copy of the `policy_edit::client::tests` mock pattern with `ctl_*` messages; that test module is private) and `KdfId::FastTest`:
  - `session_auth_happy_path_and_ops`: auth, then `status`, `extend_ttl(3600)`, `audit_tail(500)` and `audit_verify` against scripted MAC'd replies. `seq` = 1..4.
  - `locked_challenge_refused_before_derivation_in_session_mode`: `open_session` on `locked: true` → `vault_locked`. The mock then sees EOF with no `CtlAuthResponse`.
  - `kdf_pin_mismatch_before_derivation`: observed values in the error, no frame sent.
  - `unknown_kdf_id_invalid_request`.
  - `server_mac_mismatch_admin_socket_untrusted`.
  - `unlock_sends_root_after_ctl_unlock_and_verifies_v_mac`: the mock reads a `CtlUnlock` control frame, checks the `PNAVCTRL-U` MAC over `ttl_secs = 28800`, reads one `RootKey` frame equal to `derive_root(..)`, and replies `CtlUnlockOk { ttl_secs: 3600, V over 3600 }` → `Unlocked { ttl_secs: 3600 }`.
  - `unlock_server_mac_over_wrong_ttl_is_admin_socket_untrusted`: V over 28800 while the reply says 3600 → `admin_socket_untrusted`.
  - `unlock_on_unlocked_challenge_uses_session_and_never_sends_root`: the mock asserts the next frame is a `Control` `CtlAuthResponse`, never `RootKey` → `AlreadyUnlocked`.
  - `pre_p1_unknown_variant_is_daemon_stale_binary`: the mock answers `ctl_auth_init` with `Error { protocol_violation, "invalid control message: unknown variant `ctl_auth_init`, expected …" }` → `DaemonStaleBinary` with `CTL_STALE_DAEMON_MESSAGE`.
  - `reply_seq_or_mac_tamper_protocol_violation`.
  - `plain_error_in_session_is_unauthenticated` and `macd_error_reply_keeps_daemon_code`.
  - `ctl_error_event_shapes_match_fixture`: the `kdf_pin_mismatch`, `rate_limited`, `session_expired` and `wrong_password_or_tampered` events equal the corresponding fixture lines byte for byte.
  - `plain_lock_and_status`: `Lock` → `Ok`, then `Status` → `StatusReply`.
- [ ] `$VT --lib ctl::client` → expect FAIL (compile).
- [ ] Implement the contracts.
- [ ] `$VT --lib ctl::client::tests` → 14 passed. `$VT --lib policy_edit::client::tests` → PASS.
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings` → exit 0.

### T1.11 — `pvault ctl-client` CLI, coordinator and end-to-end tests [heavy]

**Files:**
- Modify:
  - `vault/src/ctl/client.rs` (coordinator)
  - `vault/src/commands/ctl.rs` (`run_client`)
  - `vault/src/commands/policy_edit.rs` (`DEFAULT_REMOTE_BIN` → `pub(crate)`)
  - `vault/src/cli.rs`
  - `vault/src/lib.rs`
  - `vault/tests/ctl.rs`
- Test: `vault/src/ctl/client.rs`, `vault/src/cli.rs`, `vault/tests/ctl.rs`

**Interfaces / Contracts:**
- `cli.rs`: `Command::CtlClient(CtlClientArgs)`, doc comment "Control the vault (status, lock, unlock, TTL, audit) over NDJSON on stdin/stdout (used by the macOS app)".
  - `pub struct CtlClientArgs { #[arg(long, value_name = "TARGET")] pub ssh: Option<String>, #[arg(long, requires = "ssh", value_name = "PATH")] pub remote_bin: Option<String>, #[arg(long, value_name = "SALT_HEX:KDF_ID", value_parser = parse_kdf_pin_arg)] pub kdf_pin: Option<KdfPin> }`. Same rules as `PolicyClientArgs`.
- `lib.rs`:
  - Before `PvPaths::resolve()`, next to `PolicyClient`: `if let cli::Command::CtlClient(a) = &cli.command { if a.ssh.is_some() { return commands::ctl::run_client(a, None); } return match PvPaths::resolve() { Ok(paths) => commands::ctl::run_client(a, Some(&paths)), Err(err) => { eprintln!(…); ExitCode::from(1) } }; }`.
  - The resolved match adds `cli::Command::CtlClient(_) => Err(PvError::new(ErrorCode::Usage, "ctl-client not dispatched"))`.
- `commands/ctl.rs`: `pub fn run_client(args: &CtlClientArgs, paths: Option<&PvPaths>) -> ExitCode`. It mirrors `commands::policy_edit::run_client`:
  - Validation failure → exit 2.
  - `Transport::Ssh { target, remote_bin: args.remote_bin or DEFAULT_REMOTE_BIN }` or `Transport::Local`.
  - Stdin goes through `BufReader<Stdin>` into `run_ctl_coordinator(transport, args.kdf_pin.clone(), ClientTiming::from_env(), input, &mut stdout)`, and the result becomes `ExitCode::from(code)`.
- `ctl/client.rs`:
  - `pub fn run_ctl_coordinator(transport: Transport, pin: Option<KdfPin>, timing: ClientTiming, input: impl BufRead + Send + 'static, out: &mut impl Write) -> u8` = `coordinate_ctl(|mode| open_ctl(&transport, mode, timing), pin, timing, input, out)`.
  - Private `fn coordinate_ctl(connect: impl FnMut(RelayMode) -> PvResult<Conn>, pin, timing, input, out) -> u8`.
  - Stdin thread: `read_bounded_line(.., CTL_MAX_COMMAND_LINE)` + `parse_ctl_command` into a channel. Too long or invalid → a fatal `error{invalid_request, INVALID_COMMAND}`.
  - Events are written with `write_ndjson_line(out, &ctl_event_line(ev))`. Every `error` event is fatal: flush, drop the transport, return `1`. Stdin EOF → `0`.
  - Argument checks, before anything is sent:
    - `ttl_secs == 0` → `error{invalid_request, "ttl_secs must be at least 1"}`.
    - `n` outside `1..=CTL_MAX_AUDIT_TAIL` → `error{invalid_request, "n must be in 1..=2000"}`.
  - First line:
    - EOF → `0`.
    - `Init { password_hex: None }` → **plain mode**: `connect(ControlOnly)`, emit `ready{auth:"none"}`.
    - `Init { password_hex: Some(h) }` → **session mode**:
      1. Decode the hex (bad → `invalid_request "password_hex is not valid hex"`).
      2. `connect(Strict)`, `ctl_auth_init`, emit `kdf{salt, kdf_id, locked}`.
      3. `open_session`, emit `ready{auth:"session"}`.
    - `Unlock { password_hex, ttl_secs }` → **unlock**:
      1. Decode the hex, `connect(Strict)`, `ctl_auth_init`, emit `kdf`.
      2. `unlock_or_session`:
         - `Unlocked { ttl_secs: t, conn }` → best-effort `plain_status(&mut conn)`, emit `unlocked{ttl_secs: t, status: ok-or-None}`, continue in plain mode on `conn`.
         - `AlreadyUnlocked { session, status }` → emit `already_unlocked{status}`, continue in session mode.
    - Any other first command → `error{invalid_request, FIRST_COMMAND_MUST_BE_INIT_OR_UNLOCK}`.
  - Plain loop (no keepalive):
    - `status` → `status{status, authenticated:false}`.
    - `lock` → `plain_lock`, then best-effort `plain_status` → `locked{status: ok-or-None}`. A failing follow-up never turns the completed lock into an error.
    - Any other command → `error{invalid_request, COMMAND_NOT_ALLOWED}`.
  - Session loop. It is `policy_edit::client::coordinate`'s loop with ctl ops: `recv_timeout(timing.keepalive.min(session.time_left(now)))`, `ping` when idle, and `session.expired(now)` checked only between commands → `ctl_error_event(&SessionExpired)`.
    - `status` → `status{status, authenticated:true}`.
    - `extend_ttl` → `ttl_extended{ttl_secs, status}`.
    - `audit_tail` → `audit_tail{…}`.
    - `audit_verify` → `audit_verify{…}`.
    - `lock`, `init`, `unlock` → `error{invalid_request, COMMAND_NOT_ALLOWED}`.
  - Test overrides are the existing `PVAULT_TEST_PE_KEEPALIVE_MS` / `PVAULT_TEST_PE_SESSION_MAX_MS` through `ClientTiming::from_env()`, plus `PVAULT_TEST_FRAME_TIMEOUT_MS` on the daemon.
- `vault/tests/ctl.rs`:
  - `struct CtlClientProc { child, stdin, events }`, a copy of `PolicyClientProc` that spawns `ctl-client` (`fn spawn(root, args, env)`, `fn spawn_at(root, exe, args, env)`, `fn send(&mut self, line: &str)`, `fn next(&self) -> serde_json::Value`, `fn finish(self) -> (i32, String)` returning the exit code and stderr).
  - `fn hex(s: &str) -> String`.

**Steps:**
- [ ] Write the failing tests:
  - `cli::tests::cli_parses_ctl_client`: no flags, then all flags. `--remote-bin` without `--ssh` → error. A bad `--kdf-pin` → error.
  - `ctl::client::tests` (coordinator over a mock `connect`):
    - `coordinator_first_command_must_be_init_or_unlock` (`status` first).
    - `coordinator_command_outside_mode_invalid_request` (`extend_ttl` after `ready{none}`; `lock` after `ready{session}`).
    - `coordinator_eof_exits_0`.
    - `coordinator_rejects_out_of_range_ttl_and_n`.
    - `coordinator_lock_then_status_failure_emits_locked_null`: the mock replies `Ok` to `Lock`, then closes → `locked{status:null}`, then EOF → exit `0`.
    - `coordinator_unlock_status_failure_emits_unlocked_null`.
  - Integration (local transport):
    - `ctl_client_plain_status_and_lock`: `init{}` → `ready{none}`. `status` → `authenticated:false`. `lock` → `locked{status.locked:true}`. EOF → exit 0.
    - `ctl_client_session_extend_tail_verify`:
      - `init{password}` → `kdf`, `ready{session}`.
      - `extend_ttl 3600` → `ttl_extended`.
      - `audit_tail 50` → lines parse as JSON.
      - `audit_verify` → `ok:true`.
      - `status` → `authenticated:true` with `session_ttl_cap_secs`.
    - `ctl_client_unlock_locked_vault`: after `lock(&root)`, `unlock{ttl 3600}` → `kdf{locked:true}`, `unlocked{ttl_secs:3600, status.locked:false}`. Then `status` (plain) works. The audit has `unlock` with `socket "admin:ctl"`.
    - `ctl_client_unlock_already_unlocked_sends_no_root`: `unlock` on an unlocked vault → `already_unlocked`. The audit gains a `ctl_auth allowed` entry and **no** new `unlock` entry. `lock` is then refused → `invalid_request`.
    - `ctl_client_init_password_on_locked_vault_is_vault_locked_without_ctl_auth`: exit 1, no new `ctl_auth` entry.
    - `ctl_client_kdf_pin_mismatch_exits_1_before_auth`: a wrong `--kdf-pin` → `error{kdf_pin_mismatch, salt, kdf_id}`, exit 1, no `ctl_auth` entry.
    - `ctl_client_wrong_password_session_auth_failed` and `ctl_client_wrong_password_unlock_wrong_password_or_tampered`.
    - `ctl_client_keepalive_survives_idle`: the daemon runs with `PVAULT_TEST_FRAME_TIMEOUT_MS=500` and the client with `PVAULT_TEST_PE_KEEPALIVE_MS=150`. Idle 2 s, then `status` works.
    - `ctl_client_session_expired`: `PVAULT_TEST_PE_SESSION_MAX_MS=200`, idle 1 s → `error{session_expired, "control session expired"}`, exit 1.
    - `ctl_client_first_command_must_be_init_or_unlock`, `ctl_client_command_outside_mode_invalid_request`, `ctl_client_stdin_eof_exits_0`.
    - `ctl_client_stale_daemon_plain_ok_unlock_refused`: a daemon from copy A, the client from copy B.
      - `init{}` + `status` → works, and stderr contains `CONTROL_ONLY_STALE_WARNING`.
      - `unlock{…}` → `error{daemon_stale_binary}`, exit 1, before any `kdf` event.
- [ ] `$VT --lib ctl::client::tests::coordinator` → expect FAIL (compile).
- [ ] Implement the contracts.
- [ ] `$VT --lib ctl::client::tests`, `$VT --lib cli::tests` and `$VT --test policy_edit ctl_client_` → PASS.
- [ ] `$VT --test policy_edit` (all) → PASS.
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings` → exit 0.

### T1.G — Phase P1 gate [gate]

**Files:** none (orchestrator).

- [ ] `cargo fmt --all -- --check` → exit 0.
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings` → exit 0.
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` → exit 0.
- [ ] `cargo test` (root default members `core`, `vault`) → PASS.
- [ ] `$VT` → PASS for every target. `$VT --lib` reports more than `N_lib` passed tests.
- [ ] `CC=/bin/false cargo build -p pentimento-agent-vault` → exit 0.
- [ ] `cargo tree -p pentimento-agent-vault -e normal | grep -E ' (ureq|rustls|ring|aws-lc[a-z-]*) v' ; test $? -eq 1` → exit 0.
- [ ] `git diff --quiet $BASE -- Cargo.toml Cargo.lock vault/Cargo.toml core/Cargo.toml vault/src/daemon/approver.rs vault/src/approver/wire.rs vault/src/approver/key.rs vault/src/approver/ndjson.rs vault/src/ipc/frame.rs vault/src/shim.rs vault/src/policy_edit/ndjson.rs vault/tests/fixtures/policy-client.ndjson vault/tests/fixtures/approver-client.ndjson vault/tests/daemon_admin.rs vault/tests/approver.rs` → exit 0.
- [ ] `grep -n 'default-members' -A3 Cargo.toml` still lists exactly `"core"` and `"vault"`.
- [ ] `git diff --stat $BASE -- vault/src vault/tests macos README.md` lists only files from the File Map.
- [ ] `grep -rniE 't[o]do|f[i]xme|unimplemented!\(' vault/src/ctl vault/src/daemon/ctl.rs vault/src/commands/ctl.rs vault/tests/ctl.rs` → no matches (no leftover markers or stubs).
- [ ] Manual smoke (spec §Manual tests P1) on Linux:
  1. `pvault unlock`, then `pvault ctl-client`. Type `{"cmd":"init"}` → `ready{none}`, `{"cmd":"status"}` → status, `{"cmd":"lock"}` → `locked`. Then Ctrl-D.
  2. `pvault ctl-client`. Type `{"cmd":"unlock","password_hex":"<hex of the master password>","ttl_secs":3600}` → `kdf`, `unlocked`.
  3. `pvault ctl-client`. Type `init` with `password_hex`, then `extend_ttl` 600, `audit_tail` 20 and `audit_verify` → `ttl_extended`, `audit_tail`, `audit_verify{ok:true}`.
  4. `pvault status` shows `ttl_cap: …s`. `pvault audit tail` shows `ctl_auth allowed`, plus `admin_auth` / `unlock` with `"socket":"admin:ctl"`.
  5. Repeat 1–3 through `pvault ctl-client --ssh localhost` (`BatchMode` key auth to localhost).
- [ ] Spot-check the invariants against the tests:
  - C1 / C2: password and keys stay local (T1.10 `open_session` zeroization; only MACs on the wire).
  - C3: explicit unlock intent (T1.10 `locked_challenge_refused_before_derivation_in_session_mode`, `unlock_on_unlocked_challenge_uses_session_and_never_sends_root`).
  - C4: scope (T1.4 `ctl_scope_`, T1.5 `ctl_unlock_connection_stays_unauthenticated`).
  - C5: frame allow-lists (T1.7 `ctl_stdio_`).
  - C6: bounded replies (T1.6).
  - C7: epoch (T1.4 `ctl_epoch_`).
  - Goal 7: the dependency tree, `CC=/bin/false` and the protected-file diff above.

---

## Phase P2 — Vault controls in the popover, shared password cache (`macos/`) and README

> **Host note:** every Swift step in P2/P3 compiles and runs only on macOS 13+ with Xcode 15 / Swift 5.9+.
> - **On Linux:** the Rust gates, `$VT --test policy_edit swift_fixture_matches_ctl_client_ndjson`, the `Text("…\(` grep, the `nonisolated(unsafe)` grep and the "unchanged files" `git diff` checks.
> - **On macOS:** `swift build --package-path macos`, `swift test --package-path macos` and `bash macos/scripts/build-app.sh`.
>
> Swift never derives keys and never computes MACs. It drives `Contents/MacOS/pvault ctl-client` over NDJSON and builds password-bearing first lines only in zeroed byte buffers.

### T2.1 — `NDJSONHelperProcess` extraction (no behaviour change) [heavy]

**Files:**
- Create: `macos/Sources/PvaultMenuBar/HelperProcess.swift`
- Modify: `macos/Sources/PvaultMenuBar/PolicyClient.swift`
- Test: the existing suite (`DraftMergeTests` and the others) must stay green. New process tests land in T2.2.

**Interfaces / Contracts:**
- `enum HelperProcessError: Error, LocalizedError, Equatable { case missingExecutable(String) }`. `errorDescription` is `"pvault binary missing or not executable at <path>"`, identical to today's `PolicyClientRunnerError`.
- `typealias PolicyClientRunnerError = HelperProcessError` in `PolicyClient.swift`, so existing references compile unchanged.
- `func helperPipeWriteAll(fd: Int32, bytes: UnsafeRawBufferPointer) -> Bool` replaces the private `policyPipeWriteAll` (same body). `PolicyCheckRunner` calls it.
- `@MainActor final class NDJSONHelperProcess<Event: Sendable>`:
  - `init(executableURL: URL, maxLineBytes: Int, queueLabel: String, decode: @escaping @Sendable (Data) -> Event, overflow: @escaping @Sendable (Int) -> Event)`.
  - `var isRunning: Bool`.
  - `func start(arguments: [String], firstLine: inout [UInt8], onEvent: @escaping @MainActor (Event) -> Void, onExit: @escaping @MainActor (Int32, String?) -> Void) throws`.
  - `func writeLine(_ bytes: [UInt8])`: the caller passes a complete line including `\n`. It is written on the serial write queue.
  - `func closeStdin()` and `func terminate()`.
  - The body moves `PolicyClientRunner`'s code verbatim:
    - Spawn, three pipes with `F_SETNOSIGPIPE`, the first line written with `helperPipeWriteAll`.
    - Concurrent io queue `"<queueLabel>-io"` and serial write queue `"<queueLabel>-write"`.
    - Generation counter, CR/LF-tolerant line splitting, stdout lines decoded on the io queue and delivered FIFO with `DispatchQueue.main.async { MainActor.assumeIsolated { … } }`.
    - Overflow → `overflow(maxLineBytes)` delivered as an event.
    - Last stderr line kept. `onExit` called once after both streams close, or after the 2 s drain grace.
- `PolicyClientRunner` keeps its protocol, `maxLineBytes = 16 MiB`, queue label `com.pentimento.pvault-mac.policy-client`, `nonisolated static func decodeEvent(_:)` and the overflow message `"policy-client output line exceeds <n> bytes"`. It holds one `NDJSONHelperProcess<PolicyClientEvent>` and forwards `start` / `send` / `closeStdin` / `terminate` / `isRunning`. `send(_ command:)` still JSON-encodes off the main actor as today.

**Steps:**
- [ ] Move the code. Do not change any string or limit.
- [ ] **Linux checks:** `grep -n 'policyPipeWriteAll' -r macos/Sources` → no matches. `grep -rnE 'Text\("[^"]*\\\(' macos/Sources/PvaultMenuBar/Views` → no matches.
- [ ] **macOS checks:** `swift build --package-path macos` → exit 0. `swift test --package-path macos` → PASS (unchanged count).

### T2.2 — Control models, `CtlClientRunner` and decoding tests [heavy]

**Files:**
- Create:
  - `macos/Sources/PvaultMenuBar/CtlModels.swift`
  - `macos/Sources/PvaultMenuBar/CtlClient.swift`
  - `macos/Tests/PvaultMenuBarTests/CtlEventDecodingTests.swift`
- Test: `CtlEventDecodingTests.swift`

**Interfaces / Contracts:**
- `CtlModels.swift`:
  - `struct CtlStatus: Codable, Equatable, Sendable`:
    - `locked: Bool`, `ttlRemainingSecs: UInt64?`, `mlock: String`, `pendingApprovals: UInt32`, `kdfId: UInt8?`, `weakPassword: Bool?`, `signerFingerprint: String?`, `generation: UInt64?`, `daemonPid: UInt32`, `sessionTtlCapSecs: UInt64?`.
    - Explicit snake_case `CodingKeys`. Optionals use `decodeIfPresent`, so a missing key and `null` both decode.
  - `enum CtlReadyAuth: String, Codable, Sendable { case none, session }`.
  - `struct AuditTailResult: Equatable, Sendable { lines: [String]; cut: [Int]; requested: Int; truncated: Bool }`.
  - `struct VerifyResult: Equatable, Sendable { ok: Bool; files: Int; entries: UInt64; checkpoints: UInt64; info: [String]; warnings: [String]; error: String?; infoTruncated: Bool; warningsTruncated: Bool }`.
  - `struct CtlClientErrorInfo: Equatable, Sendable { code: String; message: String; retryAfterSecs: UInt64?; salt: String?; kdfId: UInt8? }`.
  - `enum CtlClientEvent: Decodable, Equatable, Sendable`, discriminated by `"event"`:
    - `.kdf(salt: String, kdfId: UInt8, locked: Bool)`
    - `.ready(CtlReadyAuth)`
    - `.status(CtlStatus, authenticated: Bool)`
    - `.locked(CtlStatus?)`
    - `.unlocked(ttlSecs: UInt64, status: CtlStatus?)`
    - `.alreadyUnlocked(CtlStatus)`
    - `.ttlExtended(ttlSecs: UInt64, status: CtlStatus)`
    - `.auditTail(AuditTailResult)`
    - `.auditVerify(VerifyResult)`
    - `.error(CtlClientErrorInfo)`
    - An unknown `event` throws `DecodingError`.
  - `enum CtlClientCommand: Equatable, Sendable { case status, lock, extendTtl(UInt64), auditTail(Int), auditVerify }` with `var line: [UInt8]`. It produces exactly `{"cmd":"status"}\n`, `{"cmd":"lock"}\n`, `{"cmd":"extend_ttl","ttl_secs":<n>}\n`, `{"cmd":"audit_tail","n":<n>}\n` and `{"cmd":"audit_verify"}\n`. The fixture command lines are byte-equal.
  - `enum TTLFormat { static func short(_ secs: UInt64) -> String; static func duration(_ secs: UInt64) -> String }`:
    - `short` is today's `PopoverView.formatTTL` moved verbatim: `"Xh Ym"`, `"Xm Ys"`, `"Xs"`.
    - `duration`: 900 → `"15 min"`, 3600 → `"1 hour"`, 28800 → `"8 hours"`, anything else → `short(secs)`.
- `CtlClient.swift`:
  - `@MainActor protocol CtlClientRunning: AnyObject` with:
    - `func start(arguments: [String], firstLine: inout [UInt8], onEvent: @escaping @MainActor (CtlClientEvent) -> Void, onExit: @escaping @MainActor (Int32, String?) -> Void) throws`
    - `func send(_ command: CtlClientCommand)`
    - `func closeStdin()`
    - `func terminate()`
    - `var isRunning: Bool { get }`
  - `final class CtlClientRunner: CtlClientRunning`:
    - `convenience init()` uses `Contents/MacOS/pvault`. `init(executableURL:)`.
    - It wraps `NDJSONHelperProcess<CtlClientEvent>` with `maxLineBytes = 4 * 1_048_576` and queue label `com.pentimento.pvault-mac.ctl-client`.
    - `nonisolated static func decodeEvent(_ line: Data) -> CtlClientEvent`: an undecodable line → `.error(code: "protocol_error", message: "undecodable ctl-client output")`.
    - Overflow → `.error(code: "protocol_error", message: "ctl-client output line exceeds <n> bytes")`.
  - `enum CtlClientArgs { static func arguments(sshTarget: String, remoteBin: String, kdfPin: String?) -> [String] }` → `["ctl-client", "--ssh", t, "--remote-bin", b]` plus `["--kdf-pin", p]` when `p` is non-empty. It never carries the password.
  - `enum CtlInitLine`:
    - `static func plain() -> [UInt8]` → `{"cmd":"init"}\n`.
    - `static func build(password: UnsafeBufferPointer<UInt8>) -> [UInt8]` → `{"cmd":"init","password_hex":"<lowercase hex>"}\n`, built like `PolicyInitLine.build`: sized up front, the hex from `EngineController.hexEncode`, the intermediate zeroed with `KeychainStore.zeroBytes`.
  - `enum CtlUnlockLine { static func build(password: UnsafeBufferPointer<UInt8>, ttlSecs: UInt64) -> [UInt8] }` → `{"cmd":"unlock","password_hex":"<hex>","ttl_secs":<n>}\n`, built the same way.

**Steps:**
- [ ] Write the failing tests in `CtlEventDecodingTests`. The fixture is loaded via `Bundle.module.url(forResource: "ctl-client", withExtension: "ndjson", subdirectory: "Fixtures")`.
  - `testDecodesEveryFixtureEvent`: the 15 event lines decode to the expected cases with exact values.
  - `testLockedNullStatusDecodes`: `.locked(nil)`.
  - `testErrorOptionalFieldsDecode`: `retryAfterSecs`, `salt`, `kdfId`.
  - `testUnknownEventIsProtocolError`: `CtlClientRunner.decodeEvent(Data("{\"event\":\"nope\"}".utf8))` → `.error(code "protocol_error")`.
  - `testInitAndUnlockLinesMatchFixture`: `CtlInitLine.plain()`, `CtlInitLine.build("fixture-password")` and `CtlUnlockLine.build("fixture-password", 28800)` equal fixture lines 1–3 byte for byte (with `\n`). Each intermediate is verified zeroed through a spy copy, as `PolicyEventDecodingTests` does for `PolicyInitLine`.
  - `testCommandLinesMatchFixture`: the five `CtlClientCommand.line` values equal fixture lines 4–8.
  - `testArgumentsNeverCarryPassword`.
  - `testTTLFormat`: `short(27612) == "7h 40m"`, `short(125) == "2m 5s"`, `short(59) == "59s"`. `duration(900/3600/28800)`.
  - `testHelperProcessDeliversLinesInOrderAndExit`: `NDJSONHelperProcess<String>` on `/bin/sh` with `["-c", "read l; printf 'a\\nb\\r\\nc'; echo err >&2; exit 3"]`, first line `"x\n"` → events `["a", "b", "c"]` in order, then `onExit(3, "err")`.
  - `testHelperProcessOverflowEvent`: `maxLineBytes = 8` and a 32-byte line → a single `overflow(8)` event.
  - `testHelperProcessMissingExecutableThrows` → `HelperProcessError.missingExecutable`.
- [ ] **macOS:** `swift test --package-path macos --filter CtlEventDecodingTests` → expect FAIL (compile).
- [ ] Implement the contracts.
- [ ] **macOS:** `swift test --package-path macos --filter CtlEventDecodingTests` → 11 passed. `swift test --package-path macos` → PASS.
- [ ] **Linux:** `$VT --test policy_edit swift_fixture_matches_ctl_client_ndjson` → PASS. The `Text("…\(` grep → no matches.

### T2.3 — `PasswordCache.wipes`, `.vaultLocked`, `.forgetPassword` and Rules "Forget Password" [heavy]

**Files:**
- Modify:
  - `macos/Sources/PvaultMenuBar/PasswordCache.swift`
  - `macos/Sources/PvaultMenuBar/PolicyEditor.swift`
  - `macos/Sources/PvaultMenuBar/Views/PolicyEditorView.swift`
  - `macos/Tests/PvaultMenuBarTests/PasswordCacheTests.swift`
  - `macos/Tests/PvaultMenuBarTests/DraftMergeTests.swift`
- Test: `PasswordCacheTests.swift`, `DraftMergeTests.swift`

**Interfaces / Contracts:**
- `PasswordCache`:
  - `let wipes = PassthroughSubject<WipeReason, Never>()` replaces `var onWipe`.
  - `wipe(_:)` sends exactly one value per warm → cold transition, synchronously, after the buffer is zeroed and `isWarm` is `false`. A cold cache sends nothing.
  - `WipeReason`: `ttlExpired, sleep, screenLocked, vaultLocked, forgetPassword, authFailed, touchIDDisabled, hostChanged, windowClosed, appTerminating`. `.lockButton` is removed.
  - The doc comment lists every consumer (Rules, Unlock, +TTL, Audit) and the spec's wipe-trigger table.
- `PolicyEditorModel`:
  - The init subscribes with `cache.wipes.sink { [weak self] reason in self?.handleWipe(reason) }`, stored in the model's existing `AnyCancellable` set.
  - `func lock()` is renamed `func forgetPassword()`: `cache.wipe(.forgetPassword)`, then `handleWipe(.forgetPassword)`.
  - Every `.lockButton` match site becomes `.forgetPassword`, and `.vaultLocked` is handled like `.forgetPassword`.
- `PolicyEditorView`: the footer `Button("Forget Password") { model.forgetPassword() }`, same `.disabled`, `.help("Wipe the cached vault password")`.
- `PolicyEditorWindowController.windowWillClose` keeps today's `cache.wipe(.windowClosed)` until T2.4 replaces it.

**Steps:**
- [ ] Update the tests first:
  - `PasswordCacheTests`: the harness subscribes to `wipes` (spec: `:101`). `.lockButton` uses become `.forgetPassword` (`:196,198,213,216,218`). Add:
    - `testVaultLockedReason`.
    - `testSeveralSubscribersEachGetOneEventPerTransition`: two sinks each see exactly one `.sleep` for one warm → cold transition, and nothing on a second wipe while cold.
    - `testColdCacheWipeSendsNothing`.
  - `DraftMergeTests`: the `lock()` calls at `:614,634` become `forgetPassword()`, with the expected reason `.forgetPassword`.
- [ ] **macOS:** `swift test --package-path macos --filter PasswordCacheTests` → expect FAIL (compile).
- [ ] Implement the contracts.
- [ ] **Linux:** `grep -rn 'lockButton\|onWipe' macos/Sources macos/Tests` → no matches.
- [ ] **macOS:** `swift test --package-path macos` → PASS.

### T2.4 — Secure-window wipe rule, Touch ID control message, prompt texts and settings copy [heavy]

**Files:**
- Modify:
  - `macos/Sources/PvaultMenuBar/App.swift`
  - `macos/Sources/PvaultMenuBar/PolicyEditor.swift`
  - `macos/Sources/PvaultMenuBar/TouchID.swift`
  - `macos/Sources/PvaultMenuBar/Views/PasswordPrompt.swift`
  - `macos/Sources/PvaultMenuBar/Views/PolicyEditorView.swift`
  - `macos/Sources/PvaultMenuBar/Settings.swift`
  - `macos/Sources/PvaultMenuBar/Views/SettingsView.swift`
- Create: `macos/Tests/PvaultMenuBarTests/SecureWindowWipeTests.swift`
- Test: `SecureWindowWipeTests.swift`

**Interfaces / Contracts:**
- `App.swift`:
  - `enum SecureWindowKind: Hashable, Sendable { case rules, audit }`.
  - `AppModel` gains:
    - `@Published private(set) var openSecureWindows: Set<SecureWindowKind> = []`.
    - `func secureWindowDidOpen(_ kind: SecureWindowKind)` (inserts).
    - `func secureWindowDidClose(_ kind: SecureWindowKind)`: removes the kind, then `passwordCache.wipe(.windowClosed)` only when `openSecureWindows.isEmpty`.
  - `openPolicyEditor(promote:)` calls `secureWindowDidOpen(.rules)` before `controller.show()`. It builds the controller with `PolicyEditorWindowController(model: policyEditor, isOnlySecureWindow: { [weak self] in !(self?.openSecureWindows.contains(.audit) ?? false) }, onClose: { [weak self] in self?.secureWindowDidClose(.rules) })`.
  - `policyEditor` uses `touchID: SystemTouchID(unavailableMessage: TouchIDGate.rulesUnavailableMessage)`.
  - `openSecureWindows` is tracked explicitly and never derived from `window.isVisible`.
- `PolicyEditor.swift`:
  - `PolicyEditorWindowController.init(model: PolicyEditorModel, isOnlySecureWindow: @escaping @MainActor () -> Bool, onClose: @escaping @MainActor () -> Void)`. The `cache:` parameter is removed.
  - `windowShouldClose`'s informative text comes from `static func discardInformativeText(mentionsWipe: Bool) -> String`. It mentions the password wipe only when `mentionsWipe`, which is passed `isOnlySecureWindow()`. The `mentionsWipe == true` text is today's string unchanged; the `false` text drops its password-wipe sentence.
  - `windowWillClose` calls `model.handleWipe(.windowClosed)` (stops the helper, locks the model), then `onClose()`. It no longer wipes the cache directly.
- `TouchID.swift`:
  - `TouchIDGate.controlUnavailableMessage = "Touch ID unavailable — disable the setting to control the vault"`.
  - `struct SystemTouchID: TouchIDAuthorizing { let unavailableMessage: String; init(unavailableMessage: String) }`. `authorize(reason:)` passes `unavailableMessage`.
- `PasswordPrompt`:
  - New stored properties, in this order: `hostLabel`, `title: String`, `purposeNote: String`, `touchIDNote: String`, `warning: String?`, `errorMessage`, `touchIDRequired`, `onSubmit`, `onCancel`.
  - The header uses `Text(verbatim: title)`.
  - `warning`, when non-nil, renders above the notes as `Text(verbatim:)` in `.caption.bold()` and red.
  - `static let ramNote = "The password stays in this Mac's memory only, for at most 10 minutes from entry. It is wiped on sleep, screen lock, Lock, Forget, a wrong password, turning off Touch ID, changing the host, closing the last Rules or Audit window and quitting, and is never written to the Keychain, disk, logs or the pasteboard. AppKit may keep transient copies of the typed text that the app cannot zero."`. It is followed by `Text(verbatim: purposeNote)`, and `Text(verbatim: touchIDNote)` when `touchIDRequired`.
  - Width stays 460.
- `PolicyEditorView` passes `title: "Unlock vault rules"`, `purposeNote: "It never crosses SSH."`, `touchIDNote: "Touch ID is required before the policy is read."`, `warning: nil`.
- `SettingsView`:
  - Toggle `"Require Touch ID (approve, vault control, audit and rules)"`.
  - Caption `"Approve, Unlock, +TTL, reading or verifying the audit log, and reading, previewing and signing rules need Touch ID. Deny, Lock and Status never do. Never falls back to the account password. Turning it off wipes the cached vault password."`.
  - Pin caption `"Rules, vault control and Audit share one KDF pin per host, saved on first use; you are asked before new values are trusted (expected after pvault passwd)."`.
- `Settings.swift`: the `policyKdfPins` doc comment says the pins are shared by Rules, vault control and Audit. The key `policyKdfPins` is unchanged.

**Steps:**
- [ ] Write the failing tests in `SecureWindowWipeTests`. `AppModel` is built as in `StatusIconUpdateTests`, with `PasswordCache(now:scheduler:workspaceCenter:distributedCenter:)` built from the internal `FakeCacheScheduler` from `PasswordCacheTests` and two private `NotificationCenter()` instances.
  - `testClosingRulesWhileAuditOpenKeepsCache`: open `.rules` and `.audit`, store a password, close `.rules` → still warm.
  - `testClosingLastSecureWindowWipes`: then close `.audit` → cold, with one `.windowClosed` on `wipes`.
  - `testPopoverOnlyUseKeepsCacheUntilTTL`: store with no window open → warm. Fire the fake timer → cold with `.ttlExpired`.
  - `testDiscardTextMentionsWipeOnlyWhenLastWindow`.
  - `testRamNoteHasNoStaleClaims`: `PasswordPrompt.ramNote` contains neither `"It never crosses SSH"` nor `"closing this window"`, and contains `"closing the last Rules or Audit window"`.
  - `testSystemTouchIDCarriesMessage`.
- [ ] **macOS:** `swift test --package-path macos --filter SecureWindowWipeTests` → expect FAIL (compile).
- [ ] Implement the contracts.
- [ ] **Linux:** the `Text("…\(` grep → no matches. `grep -n 'SystemTouchID()' -r macos/Sources` → no matches.
- [ ] **macOS:** `swift test --package-path macos` → PASS.

### T2.5 — `VaultControlModel` and `VaultPasswordPanelController` [heavy]

**Files:**
- Create:
  - `macos/Sources/PvaultMenuBar/VaultControl.swift`
  - `macos/Tests/PvaultMenuBarTests/VaultControlTests.swift`
- Modify: `macos/Tests/PvaultMenuBarTests/SecureWindowWipeTests.swift`
- Test: `VaultControlTests.swift`, `SecureWindowWipeTests.swift`

**Interfaces / Contracts:**
- Types in `VaultControl.swift`:
  - `enum VaultOperation: Equatable, Sendable { case unlock(ttlSecs: UInt64), extend(ttlSecs: UInt64) }`.
  - `enum VaultControlPhase: Equatable, Sendable { case idle, fetching, awaitingPassword(VaultOperation), authorizing(VaultOperation), unlocking, extending, locking }`.
  - `struct VaultStatusSnapshot: Equatable, Sendable { let status: CtlStatus; let authenticated: Bool; let fetchedAt: Date }`.
  - `struct VaultPasswordRequest: Equatable, Sendable { let operation: VaultOperation; let title: String; let purposeNote: String; let touchIDNote: String; let warning: String? }`.
  - `enum VaultPanel: Equatable { case password(VaultPasswordRequest), kdfMismatch(KdfMismatchInfo, VaultOperation) }`.
  - `struct EngineVaultStatus: Equatable, Sendable { let ready: Bool; let locked: Bool; let ttlSecs: UInt64? }`.
  - `struct VaultConfirmation: Equatable, Sendable { let messageText: String; let informativeText: String; let confirmTitle: String }`.
  - `@MainActor protocol VaultConfirming { func confirm(_ c: VaultConfirmation) -> Bool }`. `struct AlertVaultConfirmer: VaultConfirming` calls `NSApp.activate(ignoringOtherApps: true)`, then a modal `NSAlert` (warning style, buttons `confirmTitle` / `"Cancel"`).
- `@MainActor final class VaultControlModel: ObservableObject`:
  - `static let defaultUnlockTTL: UInt64 = 28800`, `static let ttlChoices: [UInt64] = [900, 3600, 28800]`, `static let refreshInterval: TimeInterval = 10`.
  - `static let relayTamperWarning = "Warning: the live approver stream reports the vault as unlocked, but the host relay says it is locked. The relay may be forging \"locked\" to capture ROOT."`.
  - `@Published private(set) var phase: VaultControlPhase`, `snapshot: VaultStatusSnapshot?`, `panel: VaultPanel?`, `errorMessage: String?` (escaped), `notice: String?` (escaped).
  - `var onOpenPopover: (() -> Void)?`.
  - `init(settings: AppSettings, cache: PasswordCache, runnerFactory: @escaping @MainActor () -> CtlClientRunning, touchID: TouchIDAuthorizing, confirmer: VaultConfirming, engineStatus: @escaping @MainActor () -> EngineVaultStatus?, canControl: @escaping @MainActor () -> Bool, pendingCount: @escaping @MainActor () -> Int, now: @escaping () -> Date)`. It has no default arguments. It subscribes to `cache.wipes` → `handleWipe`, and to `Publishers.Merge(settings.$sshTarget…, settings.$remoteBin…)` with `removeDuplicates().dropFirst()` → `handleHostChanged()` (stop the helper, clear `snapshot` / `panel` / `notice`, then `refresh()`).
  - Derived values:
    - `var hostLabel: String` = `DisplayEscaping.visible(settings.sshTarget)`.
    - `var displayedLocked: Bool?` and `var displayedTTL: UInt64?`: the engine's values when `engineStatus()?.ready == true`, else the snapshot's.
    - `var statusLine: String`: `"● Unlocked · TTL 7h 42m · cap 24h 0m · 1 pending"` / `"● Locked · 0 pending"` / `"Status unknown"`, using `TTLFormat.short`.
    - `var detailLines: [String]`: mlock, KDF, weak password, signer, generation, pvaultd pid, and `"as of HH:mm:ss (authenticated)"` or `"(unauthenticated)"`.
    - `func cacheLine(now: Date) -> String?`: `"Password cached · N min left"` (rounded up) while warm, else `nil`.
  - Actions:
    - `popoverOpened()`: `refresh()` when the last fetch is older than 10 s or missing.
    - `refresh()`: plain `init{}` + `status` → snapshot `authenticated: false`.
    - `requestUnlock(ttlSecs:)`, `requestExtend(ttlSecs:)`, `requestLock()`, `forgetPassword()` (`cache.wipe(.forgetPassword)`), `submitPassword(_ buffer: SeedBuffer)`, `cancelPanel()`, `trustAndRetry()`, `shutdown()`, `handleWipe(_ reason:)`.
  - Unlock / +TTL flow (spec state machine):
    1. `canControl()` must hold.
    2. If `settings.requireTouchID` and `!touchID.canEvaluateBiometrics()` → `errorMessage = TouchIDGate.controlUnavailableMessage`, and stop before any panel.
    3. **Unlock with a warm cache:** `confirmer.confirm(...)`:
       - Without mismatch: `messageText` is `"Unlock vault on <host> using the cached password?"`, and `informativeText` is ``"This sends a derived key (ROOT) through the host relay, like `pvault unlock` over SSH."`` plus `" Host KDF not yet pinned."` when no pin is stored.
       - When `engineStatus()` is `ready` and unlocked: `messageText = relayTamperWarning`, and the informative text starts with the question above.
       - `confirmTitle` is `"Unlock"`. A refusal does nothing and keeps the cache.
    4. **Unlock with a cold cache:** `panel = .password(request)`, with `title "Unlock vault"`, ``purposeNote "Unlock sends a derived key (ROOT) through the host relay, like `pvault unlock` over SSH. A compromised host account can capture ROOT (exposing vault secrets and signing/audit keys until rotated and the vault is re-created)."`` (plus `" Host KDF is not yet pinned."` when unpinned), `touchIDNote "Touch ID is required before the vault is unlocked."` and `warning = relayTamperWarning` on mismatch.
    5. **+TTL:** cold → `panel = .password` with `title "Vault password"`, `purposeNote "It never crosses SSH; only a proof derived from it does."`, `touchIDNote "Touch ID is required before this action runs."`, `warning nil`. Warm → continue.
    6. `submitPassword` stores the buffer in the cache, clears `panel`, and continues.
    7. When `requireTouchID`: `touchID.authorize(reason:)` with `"Unlock vault on <host> for <TTLFormat.duration>"` or `"Keep vault on <host> unlocked for <duration>"`. Cancel or failure → no helper, cache kept, `errorMessage = error.userMessage`.
    8. Run the helper:
       - Unlock: first line `CtlUnlockLine.build(password:ttlSecs:)`.
       - +TTL: `CtlInitLine.build(password:)`, then `.extendTtl(ttl)` after `ready(session)`.
       - Arguments: `CtlClientArgs.arguments(…, kdfPin: trustedPinOverride ?? settings.kdfPin(for: host))`. The first-line buffer is zeroed right after `start`.
  - Lock flow:
    1. `canControl()` must hold.
    2. `confirmer.confirm(messageText: "Lock the vault on <host>?", informativeText: "Agents lose access at once. N pending approvals are cancelled. The cached password on this Mac is wiped.", confirmTitle: "Lock")`, with `N = max(snapshot?.status.pendingApprovals ?? 0, pendingCount())`. Refusal → nothing.
    3. `cache.wipe(.vaultLocked)`, terminate any running helper, `phase = .locking`.
    4. Run plain `init{}` + `.lock`.
    5. On `locked(status)` → snapshot `authenticated: false`. A nil status triggers a `refresh()` after the helper exits.
    6. Any error, or an exit without `locked` → `errorMessage = "Lock failed: <reason>. The vault may still be unlocked."`.
    7. Always call `onOpenPopover?()` when finished.
  - Events:
    - `kdf` → remember `(salt, kdfId)`.
    - `ready(.none)` → send the queued plain command.
    - `ready(.session)` → apply the pin rule, then send `.extendTtl`.
    - `unlocked(t, status)` → snapshot `authenticated: false` (or `refresh()` when nil), **never** save a pin, `closeStdin()`, `onOpenPopover?()`.
    - `alreadyUnlocked(status)` → apply the pin rule, snapshot `authenticated: true`, `notice = "The vault is already unlocked on <host>; use +TTL to change how long it stays unlocked."`, `closeStdin()`, `onOpenPopover?()`.
    - `ttlExtended(t, status)` → snapshot `authenticated: true`, `closeStdin()`.
    - `status(s, authenticated)` → snapshot, `closeStdin()`.
    - **Pin rule:** save `"<salt>:<kdfId>"` with `settings.setKdfPin(_:for:)` only on `ready(.session)` or `alreadyUnlocked`, and only if no pin is stored for the host or the run used `trustedPinOverride`.
  - Error mapping (`errorMessage`, escaped; `<host>` = `hostLabel`):

    | `code` | Behaviour |
    |---|---|
    | `auth_failed`, `wrong_password_or_tampered` | `cache.wipe(.authFailed)`; `"Wrong vault password"`; reopen the panel for the same operation |
    | `rate_limited` | cache kept; `"Too many failed attempts; retry in <n>s"` |
    | `kdf_pin_mismatch` | `panel = .kdfMismatch(KdfMismatchInfo(pinned: settings.kdfPin(for: host) ?? "", observedSalt: err.salt ?? "", observedKdfId: err.kdfId ?? 0), op)` even when warm; Trust & Retry sets `trustedPinOverride = observedPin` and re-runs; cancel clears it |
    | `vault_locked` | `"Vault is locked on <host>"`; cache kept |
    | `admin_socket_untrusted` | `"The host did not prove the vault key; the vault may be unlocked"`; cache kept; `refresh()` |
    | `daemon_stale_binary` | `"Restart pvaultd on <host>: it is running an older build"` |
    | `daemon_unreachable` | `PolicyEditorModel.indicatesHostUpgrade(code:message:beforeReady:)` true → `"Upgrade pvault on <host>"`; else `"pvaultd is not running on <host>; start it there (<message>)"` |
    | `protocol_violation` | `"Connection closed: relay tampering or protocol error (<message>)"` |
    | `audit_unavailable` | ``"Audit log unavailable on <host>; run `pvault doctor` there"`` |
    | `session_expired` | `"Control session expired; try again"` |
    | other | `"<code>: <message>"` |

  - `handleWipe(reason)`: terminate a running helper **unless `phase == .locking`** (a lock helper carries no secret), clear `panel`, and keep `snapshot`.
  - One local helper at a time: starting any operation terminates the previous helper. Lock always preempts.
- `@MainActor final class VaultPasswordPanelController: NSObject, NSWindowDelegate`:
  - `init(model: VaultControlModel)`. It observes `model.$panel`.
  - `.password(req)` → a titled, closable `NSPanel`, 460 pt wide, hosting `PasswordPrompt(hostLabel:title:purposeNote:touchIDNote:warning:errorMessage:touchIDRequired:onSubmit:onCancel:)`.
  - `.kdfMismatch(info, _)` → 520 pt, hosting `KdfPinSheet(info:hostLabel:onCancel:onTrust:)`.
  - Opening calls `NSApp.activate(ignoringOtherApps: true)` and `makeKeyAndOrderFront`.
  - `nil` → close.
  - `windowWillClose` → `model.cancelPanel()`, which clears `panel`, `kdfMismatch` and `trustedPinOverride` and never wipes the cache.

**Steps:**
- [ ] Write the failing tests in `VaultControlTests`. Fakes:
  - `FakeCtlRunner: CtlClientRunning` records arguments, the first-line bytes (copied before the caller zeroes them), `cache.isWarm` at `start`, the sent commands and the `closeStdin` / `terminate` calls, and can emit events and exit.
  - `FakeConfirmer: VaultConfirming` records confirmations and returns a scripted answer.
  - It reuses `FakeTouchID` from `DraftMergeTests` and `FakeCacheScheduler` from `PasswordCacheTests`.

  Tests:
  - `testTouchIDUnavailableRefusesBeforePasswordPanel`.
  - `testWarmCacheUnlockRequiresRootConfirmation`: refused → no runner. Accepted → the runner gets the `CtlUnlockLine` bytes.
  - `testApproverReadyMismatchWarnsInAlertAndPrompt`: warm → `messageText == relayTamperWarning`. Cold → `request.warning == relayTamperWarning`.
  - `testUnpinnedHostNotesInUnlockPromptAndAlert`.
  - `testCancelKeepsCache`: panel cancel, confirmation refusal and Touch ID cancel each leave the cache warm and start nothing.
  - `testAuthFailedWipesCache` and `testWrongPasswordOrTamperedWipesCache`.
  - `testRateLimitedKeepsCache`.
  - `testKdfPinMismatchTrustAndRetryPassesObservedPin`: with a warm cache, the retry arguments contain `--kdf-pin <observed>`.
  - `testPinSavedOnlyAfterSessionOrAlreadyUnlocked`:
    - `unlocked` → no pin saved.
    - Then a `+TTL` `ready(session)` → saved.
    - A fresh host with `alreadyUnlocked` → saved.
    - An existing pin is not overwritten without an override.
  - `testUnlockTrustAndRetryDoesNotPersistPin`.
  - `testLockConfirmedRunsInitAndLock`: the first line is `{"cmd":"init"}\n`, the sent commands are `[.lock]`, the snapshot is unauthenticated and `onOpenPopover` is called.
  - `testLockFailureMessage`.
  - `testServerMacMismatchRefreshesStatus`.
  - `testColdCacheHostChangeClearsVaultStatus`.
  - `testExtendTouchIDReasonAndHappyPath`: reason `"Keep vault on <host> unlocked for 1 hour"`, then `ttlExtended` gives an authenticated snapshot.
  - `testWipeDuringLockKeepsLockHelper`.
- [ ] Add to `SecureWindowWipeTests`: `testLockWipesBeforeHelperStarts`. The warm cache, then a confirmed Lock → `FakeCtlRunner` recorded `isWarm == false` at `start`, and `wipes` emitted `.vaultLocked`.
- [ ] **macOS:** `swift test --package-path macos --filter VaultControlTests` → expect FAIL (compile).
- [ ] Implement the contracts.
- [ ] **Linux:** the `Text("…\(` grep → no matches. `grep -rn 'nonisolated(unsafe)' macos/Sources macos/Tests` → no matches.
- [ ] **macOS:** `swift test --package-path macos` → PASS.

### T2.6 — Popover Vault strip and app wiring [heavy]

**Files:**
- Create: `macos/Sources/PvaultMenuBar/Views/VaultControlSection.swift`
- Modify: `macos/Sources/PvaultMenuBar/Views/PopoverView.swift`, `macos/Sources/PvaultMenuBar/App.swift`
- Test: existing suites, plus the T2.G manual smoke.

**Interfaces / Contracts:**
- `struct VaultControlSection: View`:
  - Stored properties: `@ObservedObject var model: VaultControlModel`, `@ObservedObject var cache: PasswordCache`, `@ObservedObject var engine: EngineController`, `let canControl: Bool`.
  - Layout per the spec mock-up:
    - Status line `Text(verbatim: model.statusLine)` and a ⟳ button (`model.refresh()`).
    - `Menu("Unlock…")` with items `"15 min"`, `"1 hour"`, `"8 hours"` → `model.requestUnlock(ttlSecs:)`. Enabled when `canControl && model.displayedLocked != false && model.phase == .idle`.
    - `Menu("+TTL")` with items `"Keep unlocked 15 min"`, `"Keep unlocked 1 hour"`, `"Keep unlocked 8 hours"` → `model.requestExtend(ttlSecs:)`. Enabled when `canControl && model.displayedLocked == false && model.phase == .idle`.
    - `Button("Lock")` → `model.requestLock()`, enabled when `canControl`.
    - A `"Details"` disclosure listing `model.detailLines` with `Text(verbatim:)`.
    - The cache line `Text(verbatim: model.cacheLine(now:))` plus `Button("Forget")`, hidden while cold.
    - `errorMessage` in red and `notice` in secondary, both `Text(verbatim:)`.
  - Static labels may use `Text("…")`. No interpolation.
- `PopoverView`:
  - `VaultControlSection(model: model.vaultControl, cache: model.passwordCache, engine: model.engine, canControl: model.canOpenPolicyEditor)` goes between `statusBar` and the tab `Picker`.
  - `.frame(width: 460, height: 620)`.
  - The private `formatTTL` is removed; call sites use `TTLFormat.short`.
- `App.swift`:
  - `AppModel`:
    - `lazy var vaultControl: VaultControlModel = makeVaultControl()`.
    - `private var vaultPanelController: VaultPasswordPanelController?`.
    - `private func makeVaultControl() -> VaultControlModel`: builds the model with:
      - `runnerFactory: { CtlClientRunner() }`
      - `touchID: SystemTouchID(unavailableMessage: TouchIDGate.controlUnavailableMessage)`
      - `confirmer: AlertVaultConfirmer()`
      - `engineStatus:` mapping `engine.state` / `engine.status` → `EngineVaultStatus(ready: state is .ready, locked: status?.locked ?? true, ttlSecs: status?.ttl)`
      - `canControl: { [weak self] in self?.canOpenPolicyEditor ?? false }`
      - `pendingCount: { [weak self] in self?.engine.pending.count ?? 0 }`
      - `now: Date.init`

      It sets `model.onOpenPopover = { [weak self] in self?.onOpenPopover?() }`, creates `vaultPanelController = VaultPasswordPanelController(model:)` and returns the model.
    - `func popoverDidOpen()` → `vaultControl.popoverOpened()`.
  - `AppDelegate`:
    - `popover.contentSize = NSSize(width: 460, height: 620)`.
    - `showPopover()` calls `model.popoverDidOpen()` after showing.
    - `applicationWillTerminate` calls `model.vaultControl.shutdown()` next to `policyEditor.shutdown()`. `PasswordCache`'s `.appTerminating` wipe is unchanged.

**Steps:**
- [ ] Implement the contracts.
- [ ] **Linux:**
  - The `Text("…\(` grep → no matches.
  - `grep -n 'height: 580' -r macos/Sources` → no matches.
  - `grep -n 'formatTTL' -r macos/Sources` → no matches.
- [ ] **macOS:** `swift build --package-path macos` → exit 0. `swift test --package-path macos` → PASS. `bash macos/scripts/build-app.sh` → exit 0.

### T2.7 — README: "Vault control and audit from the Mac" [heavy]

**Files:**
- Modify: `README.md`. A new `### Vault control and audit from the Mac` section goes after `### Editing tool rules from the Mac` and before `## Development & Verification`.

**Interfaces / Contracts:**
- The section covers, in this order:
  1. What **Unlock…**, **+TTL**, **Lock**, **Forget**, **Details** and **Audit…** do.
  2. Lock needs only a confirmation and no secret; it cancels pending approvals and wipes the cached password.
  3. The Mode H Unlock trade-off: `ROOT` crosses the relay, the same trust as `ssh host pvault unlock`, and `pvault passwd` does not rotate `signer_seed`, `audit_mac_key` or existing secrets.
  4. +TTL and Audit never send `ROOT` or `K_auth`.
  5. The Touch ID rule: Unlock, +TTL and audit reads/verify need it; Lock, Status, Forget and Deny never do.
  6. The shared password-cache wipe triggers (the spec table).
  7. The shared KDF pin, saved only after a MAC'd session op, never after Unlock.
  8. Host setup: upgrade `pvault`, restart `pvaultd`, rebuild the app. `pvault ctl-stdio` and `ctl-stdio --control-only` run over SSH. An older daemon still allows Lock and Status.
  9. The audit viewer is read-only, and Verify Chain attests the chain at verification time.
- No secret value, host name or account appears in the text.

**Steps:**
- [ ] Write the section.
- [ ] `grep -n '^### Vault control and audit from the Mac' README.md` → one match, between the two headings above.
- [ ] `grep -n 'ctl-stdio --control-only' README.md` → at least one match.

### T2.G — Phase P2 gate [gate]

**Files:** none (orchestrator; a macOS host is required for the Swift items).

- [ ] Every T1.G automated command passes again (Linux or macOS).
- [ ] **Linux:**
  - `$VT --test policy_edit swift_fixture_matches_ctl_client_ndjson` → PASS.
  - `grep -rnE 'Text\("[^"]*\\\(' macos/Sources/PvaultMenuBar/Views` → no matches.
  - `grep -rn 'nonisolated(unsafe)' macos/Sources macos/Tests` → no matches.
  - `grep -rn 'lockButton\|onWipe\|SystemTouchID()' macos/Sources macos/Tests` → no matches.
  - `git diff --quiet $BASE -- macos/Package.swift macos/Resources/Info.plist macos/scripts macos/Sources/PvaultMenuBar/Engine.swift macos/Sources/PvaultMenuBar/KeychainStore.swift macos/Sources/PvaultMenuBar/Models.swift macos/Sources/PvaultMenuBar/Notifications.swift macos/Sources/PvaultMenuBar/Views/OnboardingView.swift macos/Tests/PvaultMenuBarTests/EventDecodingTests.swift` → exit 0.
- [ ] **macOS:**
  - `swift test --package-path macos` → PASS.
  - `bash macos/scripts/build-app.sh` → exit 0 with a successful `codesign --verify --deep --strict`.
  - `plutil -lint macos/Resources/Info.plist` → OK.
- [ ] Manual Mac smoke (spec §Manual tests P2), after upgrading `pvault` and restarting `pvaultd` on the host:
  1. Open the popover → the status appears (unauthenticated).
  2. Lock → confirm → agents get `vault_locked`, pending approvals cancel, the cache is wiped, and the popover reopens with the locked status.
  3. Unlock… 1 hour → password panel → unlocked.
  4. +TTL 8 hours → the TTL is clamped to the cap, and the KDF pin is saved.
  5. With Touch ID on: Unlock and +TTL prompt; Lock does not.
  6. Run `pvault passwd` on the host → +TTL shows the KDF pin sheet → Trust & Retry pins the new values. On Unlock, Trust & Retry unlocks once without saving the pin, and the next +TTL / Rules op prompts once and saves it.
  7. With the Rules window open and a warm cache, Unlock asks for the cached-password `ROOT` confirmation.
- [ ] `git status --porcelain macos/build macos/.build` → nothing staged.

---

## Phase P3 — Audit window (`macos/`)

> **Host note:** as in P2. Linux runs the Rust gates, the fixture identity test and the greps. `swift test` and `build-app.sh` run on macOS 13+.

### T3.1 — `AuditRecord`, `AuditRow`, filters and banners [heavy]

**Files:**
- Modify:
  - `macos/Sources/PvaultMenuBar/CtlModels.swift`
  - `macos/Tests/PvaultMenuBarTests/DisplayEscapingTests.swift`
- Create: `macos/Tests/PvaultMenuBarTests/AuditRecordTests.swift`
- Test: `AuditRecordTests.swift`, `DisplayEscapingTests.swift`

**Interfaces / Contracts:**
- `struct AuditRecord: Decodable, Equatable, Sendable`:
  - Optional fields: `seq: UInt64?`, `ts: String?`, `event: String?`, `tool: String?`, `argv: [String]?`, `cwd: String?`, `workspace: String?`, `socket: String?`, `decision: String?`, `code: String?`, `exit: Int32?`, `approver: String?`, `generation: UInt64?`. Unknown keys are ignored.
  - `var outcome: String` = `decision ?? code ?? "—"`.
- `struct AuditRow: Identifiable, Equatable, Sendable`:
  - `let id: Int` (index into `lines`), `let raw: String`, `let record: AuditRecord?` (`nil` = unparsed).
  - `static func rows(from tail: AuditTailResult) -> [AuditRow]`: a line whose index is in `cut`, or that fails to decode as a JSON object, gets `record == nil`.
- `struct AuditFilter: Equatable, Sendable`:
  - `var search = ""`, `var event: String?`, `var tool: String?`, `var outcome: String?`.
  - `func matches(_ row: AuditRow) -> Bool`:
    - `search` is a case-insensitive substring of `raw` (empty matches all).
    - Each non-nil picker must equal the record's field (`outcome` against `record.outcome`).
    - Unparsed rows match only while all three pickers are `nil`.
  - `func apply(_ rows: [AuditRow]) -> [AuditRow]`.
- `struct AuditFacets: Equatable, Sendable { let events: [String]; let tools: [String]; let outcomes: [String]; static func from(_ rows: [AuditRow]) -> AuditFacets }`: sorted distinct values from parsed rows.
- `extension AuditTailResult { var countBanner: String }`:
  - `truncated == true` → `"Showing the newest <lines.count> of <requested> lines (reply size limit)"`.
  - Otherwise → `"<lines.count> lines"`.
- `enum AuditBanner`:
  - `static let notVerified = "Not verified — click Verify Chain to attest log integrity"`.
  - `static let verifyCaveat = "Verification covers the whole chain at verification time, not only the listed lines, and assumes the host relay has not previously captured ROOT."`.
  - `static func verify(_ r: VerifyResult, at: Date) -> (ok: Bool, text: String)`:
    - OK → `"Chain OK · <entries> entries · <files> files · <checkpoints> checkpoints · verified HH:mm"`.
    - Failure → `"Chain FAILED: <error ?? "unknown error">"` plus `" · <first warning>"` when present.
    - Either way, `" (list cut)"` is appended when `infoTruncated || warningsTruncated`.
- Every string shown in a view goes through `DisplayEscaping.visible(_:)`.

**Steps:**
- [ ] Write the failing tests in `AuditRecordTests`:
  - `testParsesFixtureAuditLines`: decode the fixture's `audit_tail` event (via `CtlClientRunner.decodeEvent`).
    - Row 0 is parsed, with `tool "gh"` and `outcome "allowed"` (the unknown key `x_future` is ignored).
    - Row 1 has `outcome "denied"`.
    - Row 2 (malformed) is unparsed.
    - Row 3 (in `cut`, valid JSON) is unparsed.
  - `testOutcomeDerivation`: decision, else code, else `"—"`.
  - `testFiltersAndSearch`: event, tool and outcome pickers. Unparsed rows are hidden by pickers but found by search. Search is case-insensitive.
  - `testFacetsSortedDistinct`.
  - `testCountBannerOnlyClaimsLimitWhenTruncated`: `truncated:false` with 3 of 500 → `"3 lines"`. `truncated:true` → the size-limit text.
  - `testVerifyBanners`: OK, FAILED with a warning, and `(list cut)`.
- [ ] `DisplayEscapingTests.testBidiAuditLineIsEscaped`: an audit line containing U+202E and `\u{1}` → `DisplayEscaping.visible` shows them escaped. The existing cases are unchanged.
- [ ] **macOS:** `swift test --package-path macos --filter AuditRecordTests` → expect FAIL (compile).
- [ ] Implement the contracts.
- [ ] **macOS:** `swift test --package-path macos` → PASS.

### T3.2 — `AuditViewerModel` [heavy]

**Files:**
- Create: `macos/Sources/PvaultMenuBar/AuditViewer.swift` (model part)
- Modify: `macos/Tests/PvaultMenuBarTests/VaultControlTests.swift`
- Test: `VaultControlTests.swift` (an `AuditViewerModel` section that shares its fakes)

**Interfaces / Contracts:**
- `@MainActor final class AuditViewerModel: ObservableObject`:
  - `enum Action: Equatable, Sendable { case load, verify }` and `enum Phase: Equatable, Sendable { case idle, awaitingPassword(Action), authorizing(Action), loading, verifying }`.
  - `static let lineChoices: [Int] = [100, 250, 500, 1000, 2000]`.
  - Published state:
    - `@Published private(set) var phase: Phase`, `tail: AuditTailResult?`, `rows: [AuditRow]`, `verify: VerifyResult?`, `verifiedAt: Date?`, `errorMessage: String?` (escaped), `lockedBanner: String?` (escaped), `kdfMismatch: KdfMismatchInfo?`, `needsPassword: Bool`.
    - `@Published var filter = AuditFilter()` and `@Published var lineCount = 500`.
  - `var visibleRows: [AuditRow]` (`filter.apply(rows)`), `var facets: AuditFacets`, `var hostLabel: String`.
  - `init(settings: AppSettings, cache: PasswordCache, runnerFactory: @escaping @MainActor () -> CtlClientRunning, touchID: TouchIDAuthorizing, onRequestUnlock: @escaping @MainActor () -> Void, now: @escaping () -> Date)`. It has no default arguments. It subscribes to `cache.wipes` and to the host-change merge (`removeDuplicates().dropFirst()`), as `VaultControlModel` does.
  - Actions:
    - `windowOpened()`: warm cache → `refresh()`; cold → `needsPassword = true`, `phase = .awaitingPassword(.load)`.
    - `refresh()`, `verifyChain()`, `submitPassword(_ buffer: SeedBuffer)`, `cancelPassword()`, `trustAndRetry()`, `cancelKdfMismatch()`.
    - `requestUnlock()` → `onRequestUnlock()`.
    - `windowClosed()`: stop the helper, clear `tail` / `rows` / `verify` / `verifiedAt` / `errorMessage` / `lockedBanner` / `kdfMismatch`, `phase = .idle`.
    - `shutdown()`.
    - `handleWipe(_ reason:)`: stop the helper, `needsPassword` when a window is open, **keep** `rows` / `verify`.
    - `handleHostChanged()`: stop the helper and clear everything, as `windowClosed()` does.
  - Flow:
    1. `requireTouchID` with no biometrics → `errorMessage = TouchIDGate.controlUnavailableMessage`.
    2. Cold → password; warm → continue.
    3. Touch ID reasons: `"Read audit log on <host>"` (load) or `"Verify audit chain on <host>"` (verify).
    4. The helper starts with `CtlClientArgs.arguments(…, kdfPin: override ?? stored)` and first line `CtlInitLine.build(password:)`, zeroed after `start`.
    5. On `ready(.session)`: apply the pin rule (`VaultControlModel`'s: save only here, only when none is stored or on an override), then send `.auditTail(lineCount)` or `.auditVerify`.
    6. On `auditTail(t)`: `tail = t`, `rows = AuditRow.rows(from: t)`, `closeStdin()`.
    7. On `auditVerify(v)`: `verify = v`, `verifiedAt = now()`, `closeStdin()`.
  - Errors (`<host>` = `hostLabel`):
    - `vault_locked` → `lockedBanner = "Vault is locked on <host>"`.
    - `audit_unavailable` → ``errorMessage = "Audit log unavailable on <host>; run `pvault doctor` there"``.
    - `auth_failed` / `wrong_password_or_tampered` → `cache.wipe(.authFailed)`, `needsPassword`.
    - `kdf_pin_mismatch` → `kdfMismatch`.
    - Others are mapped as in `VaultControlModel`'s table, through a shared `nonisolated static func VaultControlModel.message(for: CtlClientErrorInfo, hostLabel: String) -> String` that this task extracts from T2.5's mapping, with no change in output.

**Steps:**
- [ ] Write the failing tests (in `VaultControlTests`):
  - `testAuditWarmOpenLoadsAfterTouchID`: reason `"Read audit log on <host>"`, sent `[.auditTail(500)]`, rows parsed, `closeStdin` called.
  - `testAuditColdOpenAsksForPassword`.
  - `testAuditVerifyChain`: reason, `.auditVerify`, `verifiedAt` set.
  - `testAuditVaultLockedBannerAndUnlockButtonCallsVaultControl`.
  - `testAuditUnavailableMessage`.
  - `testAuditWipeKeepsEntriesWindowCloseClears`.
  - `testColdCacheHostChangeClearsAuditEntries` (spec VaultControlTests list).
  - `testAuditKdfMismatchTrustAndRetry` and `testAuditPinSavedAfterReadySession`.
  - `testAuditWrongPasswordWipes`.
- [ ] **macOS:** `swift test --package-path macos --filter VaultControlTests` → expect FAIL (compile).
- [ ] Implement the contracts.
- [ ] **macOS:** `swift test --package-path macos` → PASS.

### T3.3 — Audit window, `AuditWindowView`, `openAudit()` and the popover "Audit…" button [heavy]

**Files:**
- Create: `macos/Sources/PvaultMenuBar/Views/AuditWindowView.swift`
- Modify:
  - `macos/Sources/PvaultMenuBar/AuditViewer.swift` (`AuditWindowController`)
  - `macos/Sources/PvaultMenuBar/App.swift`
  - `macos/Sources/PvaultMenuBar/Views/PopoverView.swift`
- Test: existing suites, plus the T3.G manual smoke.

**Interfaces / Contracts:**
- `@MainActor final class AuditWindowController: NSWindowController, NSWindowDelegate`:
  - `init(model: AuditViewerModel, cache: PasswordCache, onClose: @escaping @MainActor () -> Void)`.
  - The window is titled `"pvault Audit — <host>"`, closable, resizable and miniaturizable, 1000×680 with a minimum of 760×480, and `isReleasedWhenClosed = false`.
  - `func show()` calls `NSApp.activate(ignoringOtherApps: true)` and `makeKeyAndOrderFront`.
  - `windowWillClose` calls `model.windowClosed()`, then `onClose()`.
- `struct AuditWindowView: View`:
  - Stored properties: `@ObservedObject var model: AuditViewerModel` and `@ObservedObject var cache: PasswordCache`.
  - Toolbar row:
    - A plain search `TextField` bound to `model.filter.search`.
    - `Picker`s Event / Tool / Outcome, with `"All"` plus `model.facets` values (`Text(verbatim:)`).
    - A Lines `Picker` over `AuditViewerModel.lineChoices`.
    - `Button("Refresh")` and `Button("Verify Chain")`, disabled while busy.
  - Banners: the verify banner (`AuditBanner.notVerified` until verified, then green or red `AuditBanner.verify` text plus `verifyCaveat`), `tail.countBanner`, `lockedBanner` with a `Button("Unlock…")` → `model.requestUnlock()`, and `errorMessage`.
  - `List(model.visibleRows)`: one `DisclosureGroup` per row.
    - Label `seq  ts  event  tool  outcome  argv-joined`, or `"unparsed"` plus the raw prefix.
    - Content `Text(verbatim: DisplayEscaping.visible(row.raw))`, monospaced, `.textSelection(.enabled)`.
    - No pasteboard writes.
  - The password `PasswordPrompt` sheet (`title "Vault password"`, `purposeNote "It never crosses SSH; only a proof derived from it does."`, `touchIDNote "Touch ID is required before this action runs."`, `warning nil`) is shown when `model.needsPassword`.
  - The `KdfPinSheet` sheet is shown when `model.kdfMismatch != nil`.
- `App.swift` (`AppModel`):
  - `lazy var auditViewer: AuditViewerModel` with:
    - `runnerFactory: { CtlClientRunner() }`
    - `touchID: SystemTouchID(unavailableMessage: TouchIDGate.controlUnavailableMessage)`
    - `onRequestUnlock: { [weak self] in self?.vaultControl.requestUnlock(ttlSecs: VaultControlModel.defaultUnlockTTL) }`
    - `now: Date.init`
  - `private var auditWindowController: AuditWindowController?`.
  - `func openAudit()`: `guard canOpenPolicyEditor`, create or reuse the controller with `onClose: { [weak self] in self?.secureWindowDidClose(.audit) }`, `secureWindowDidOpen(.audit)`, `show()`, `auditViewer.windowOpened()`.
  - `applicationWillTerminate` also calls `model.auditViewer.shutdown()`.
- `PopoverView` footer: `Button("Audit…") { model.openAudit() }` next to `"Rules…"`, `.disabled(!model.canOpenPolicyEditor)`.

**Steps:**
- [ ] Implement the contracts.
- [ ] **Linux:** the `Text("…\(` and `nonisolated(unsafe)` greps → no matches. `grep -n 'setString\|NSPasteboard' macos/Sources/PvaultMenuBar/AuditViewer.swift macos/Sources/PvaultMenuBar/Views/AuditWindowView.swift` → no matches.
- [ ] **macOS:** `swift build --package-path macos` → exit 0. `swift test --package-path macos` → PASS. `bash macos/scripts/build-app.sh` → exit 0.

### T3.G — Phase P3 gate [gate]

**Files:** none (orchestrator; macOS required for the Swift items).

- [ ] Every T1.G and T2.G automated command passes again.
- [ ] Manual Mac smoke (spec §Manual tests P3):
  1. Audit… → entries load. Filter by `exec_start` and one tool. Expand a row (the raw JSON is selectable).
  2. Verify Chain → green.
  3. Edit one line of `audit.log` on the host → Verify Chain → red, with the error and the first warning.
  4. Open Rules too, close Audit → Rules stays unlocked. Close Rules → the next action asks for the password.
  5. Lock from the popover with Audit open → the entries stay visible, and the next Refresh asks for the password, then shows `"Vault is locked on <host>"` with Unlock….
- [ ] `git status --porcelain macos/build macos/.build` → nothing staged.

---

## Type & Contract Consistency Check

- **MAC prefixes** are defined once in `ctl::wire` (T1.2):
  - Session handshake: `PNAVCTRL-C\x01` (`ctl_client_mac`), `PNAVCTRL-S\x01` (`ctl_server_mac`), `PNAVCTRL-K\x01` (`ctl_session_key`).
  - Session ops: `PNAVCTRL-Q\x01` (`ctl_request_mac`), `PNAVCTRL-R\x01` (`ctl_reply_mac`).
  - Unlock: `PNAVCTRL-U\x01` (`ctl_unlock_client_mac`, binds `u64_be(ttl_secs)`), `PNAVCTRL-V\x01` (`ctl_unlock_server_mac`, binds `u64_be(clamped_ttl_secs)`).
  - Users:
    - Daemon: `ctl_auth_response` (T1.4), `unlock_with_root(Ctl)` (T1.5), `ctl_op` and the seal helpers (T1.4/T1.6).
    - Client: `open_session` / `unlock_or_session` / `CtlSession::call` (T1.10).
    - Integration helpers `ctl_respond` / `CtlSess` / `ctl_unlock_raw` (T1.4/T1.5).
  - Distinctness from `PNAVAUTH-C/S\x01` and every `PNAVPEDT-*` is checked by `ctl_prefixes_distinct_and_terminated` and the `ctl_splice_` tests.
  - Swift never sees these prefixes.
- **MAC inputs:**
  - Handshake: `client_mac` / `server_mac` / `K_sess` = `keyed(K_auth, prefix ‖ nonce_s ‖ nonce_c)`.
  - Unlock: `keyed(K_auth, prefix ‖ nonce_s ‖ nonce_c ‖ u64_be(ttl))`.
  - Ops: `keyed(K_sess, prefix ‖ u64_be(seq) ‖ body_bytes)`. `body_bytes` are the decoded `body_b64` bytes, verified by `open_body("control", …)` before JSON parsing. `seq` starts at 1, increases by exactly 1, and each reply echoes it.
  - `server_mac` for both flavors is computed after `clamp_ttl` (T1.5).
- **Wire variants** (T1.2; tag `type`, snake_case):
  - `ClientMsg`: `ctl_auth_init`, `ctl_auth_response{nonce_c, client_mac}`, `ctl_unlock{nonce_c, client_mac, ttl_secs}` (+ one `RootKey` frame), `ctl{seq, body_b64, mac}`.
  - `DaemonMsg`: `ctl_challenge{nonce_s, salt, kdf_id, locked}`, `ctl_auth_ok{server_mac}`, `ctl_unlock_ok{server_mac, ttl_secs}`, `ctl_reply{seq, body_b64, mac}`.
  - Consumers:
    - Admin dispatch (T1.4/T1.5).
    - `ctl_session_dispatch` and `pe_session_dispatch` guards (T1.4).
    - `ctl-stdio` relays them unparsed (T1.7).
    - `ctl::client` (T1.10).
    - The untouched `approver.sock` rejects them through its `_ =>` arm.
  - `PROTO_VERSION` stays 1.
- **Op bodies** (tag `op`, `deny_unknown_fields`, T1.2):
  - Requests: `CtlRequest::{Ping{}, Status{}, ExtendTtl{ttl_secs}, AuditTail{n}, AuditVerify{}}`.
  - Replies: `CtlReply::{Pong{}, Status{status}, ExtendTtl{ttl_secs, status}, AuditTail{lines, cut, requested, truncated}, AuditVerify{ok, files, entries, checkpoints, info, warnings, error, info_truncated, warnings_truncated}, Error{code, message}}`.
  - Produced and consumed only by `daemon::ctl` (T1.4/T1.6) and `ctl::client` (T1.10).
  - The NDJSON events `audit_tail` / `audit_verify` (T1.8) copy these field names one to one, and so do Swift `AuditTailResult` / `VerifyResult` (T2.2).
- **Budgets** (`ctl::wire`, T1.2):
  - Used by `tail_raw` (T1.3), `seal_audit_tail` (T1.6) and the coordinator's `n` check (T1.11): `CTL_MAX_AUDIT_TAIL = 2000`, `CTL_AUDIT_LINE_MAX = 65_536`, `CTL_AUDIT_LINES_BUDGET = 655_360` (sum of `to_string(line).len() + 1`).
  - Used by `cap_verify_list` / `seal_audit_verify` (T1.6): `CTL_VERIFY_LIST_MAX = 64`, `CTL_VERIFY_ITEM_MAX = 512`, `CTL_VERIFY_ERROR_MAX = 4096`.
  - The final `reply_fits(&sealed, MAX_FRAME_LEN)` comes from `daemon::policy_edit` and is reused.
  - Swift `AuditViewerModel.lineChoices` max 2000 ≤ `CTL_MAX_AUDIT_TAIL`.
- **Audit:**
  - `AuditEvent::CtlAuth` → `"ctl_auth"` (T1.2): `ALL.len() == 27`, not in `null_mac_allowed`, written only by `ctl_auth_response` (T1.4) with `auth_fields(None)` or `auth_fields(Some(AuthFailed))`.
  - The unlock path writes `admin_auth` / `unlock` with `socket: Some(CTL_AUDIT_SOCKET)` = `"admin:ctl"` (T1.5).
  - Rate-limited attempts reuse `admin_auth` with code `rate_limited`.
  - No TTL-extension entry (spec Non-goal 4).
- **`StatusInfo::session_ttl_cap_secs: Option<u64>`** (T1.1):
  - Set only by `admin_status_info_unlocked` (plain admin `Status`, control ops `status` / `extend_ttl`).
  - `None` from `status_info_locked` / `status_info_unlocked`, which `approver.rs` uses (byte-identical, `ctl_plain_approver_status_bytes_unchanged`).
  - Read by `format_status` (`ttl_cap: <n>s`), the NDJSON `status` objects (T1.8) and Swift `CtlStatus.sessionTtlCapSecs` (T2.2) → `VaultControlModel.statusLine` "cap …".
- **`pub(crate)` helper signatures:**
  - `DaemonShared`:
    - `status_info_unlocked(&self, &UnlockedState, u32) -> StatusInfo`
    - `admin_status_info_unlocked(&self, &UnlockedState) -> StatusInfo`
    - `admin_status_info(&self) -> StatusInfo`
  - `daemon::test_support::unlocked_shared(Instant) -> (TempDir, Arc<DaemonShared>)` (cfg(test)).
  - `admin.rs`:
    - `clamp_ttl(&UnlockedState, u64) -> u64`
    - `AdminConn::root_frame(&mut self) -> PvResult<RootKey>`
    - `AdminConn::unlock_with_root(&mut self, &mut UnixStream, RootKey, [u8;32], [u8;32], [u8;32], u64, UnlockFlavor) -> PvResult<Option<UnlockDone>>`
    - `UnlockDone { server_mac, ttl_secs, generation, last_write_unix }`, `UnlockFlavor { Admin, Ctl }`
    - `CTL_AUDIT_SOCKET`
    - `AdminConn::for_test` (cfg(test))
  - `daemon::policy_edit`: `check_epoch(&UnlockedState, u64) -> PvResult<()>`, `reply_fits(&DaemonMsg, usize) -> PvResult<bool>` (existing).
  - `daemon::ctl`:
    - `CtlChallengeState`, `CtlSession`
    - `ctl_session_dispatch`, `ctl_auth_init`, `ctl_auth_response`, `ctl_unlock`
    - `seal_audit_tail(&[u8;32], u64, RawTail, usize, usize) -> PvResult<DaemonMsg>`
    - `cap_verify_list(Vec<String>) -> (Vec<String>, bool)`
    - `seal_audit_verify(&[u8;32], u64, VerifyReport, usize) -> PvResult<DaemonMsg>`
  - `audit.rs`: `tail_raw(&Path, usize, usize, usize) -> PvResult<RawTail>` (pub), `truncate_at_char_boundary(&mut String, usize) -> bool`.
  - `policy_edit::wire`: `keyed(&[u8;32], &[&[u8]]) -> [u8;32]`, `open_body(&str, &[u8;32], fn(..), u64, u64, &str, &str) -> PvResult<Zeroizing<Vec<u8>>>`.
  - `policy_edit::client`:
    - `Conn::ssh(&str, &str, &[&str], ClientTiming)`
    - `Conn::send`, `Conn::recv`, `Conn::recv_within(Duration)`, `Conn::send_root(&[u8;32])`
    - `read_bounded_line(&mut impl BufRead, &mut Zeroizing<Vec<u8>>, usize) -> Option<bool>`
    - `write_ndjson_line(&mut impl Write, &str) -> bool`
    - `check_kdf_params(&[u8;16], u8, Option<&KdfPin>) -> Result<KdfId, ClientError>`
    - `decode_password_hex(&str) -> Option<Zeroizing<Vec<u8>>>`
  - `approver::engine`: `ssh_args_extra(&str, &str, &[&str]) -> Vec<String>` (wrapped by `ssh_args`), `drain_stderr_sticky(R, &Mutex<Option<String>>, fn(&str) -> bool)`.
  - `commands::approver`: `relay_stdio(UnixStream, &'static [FrameType]) -> !`, `CONTROL_ONLY`. `relay_frames` stays private.
  - `commands::ctl`: `CONTROL_ONLY_STALE_WARNING` (also used by `ctl::client::open_ctl`). `commands::policy_edit::DEFAULT_REMOTE_BIN`.
- **CLI surface:**
  - `pvault ctl-stdio [--control-only]` (T1.7):
    - Default: `Trusted` only, `Control` + `RootKey` in.
    - `--control-only`: `Trusted` or `StaleBinary` with a warning, `Control` only.
    - Out: `Control` only.
  - `pvault ctl-client [--ssh TARGET [--remote-bin PATH]] [--kdf-pin SALT_HEX:KDF_ID]` (T1.11): exit 0 / 1 / 2. With `--ssh` it is dispatched before `PvPaths::resolve()`.
  - Swift spawns `["ctl-client", "--ssh", t, "--remote-bin", b, ("--kdf-pin", p)?]` (T2.2).
  - `ssh_args_extra` produces `… <remote_bin> ctl-stdio` (Strict) or `… <remote_bin> ctl-stdio --control-only` (ControlOnly), chosen by `RelayMode` in `open_ctl` (T1.10).
- **Golden fixture parity:**
  - `vault/tests/fixtures/ctl-client.ndjson` is generated by `ctl::ndjson::tests::golden_lines()` (23 lines, T1.8) and is byte-identical to `macos/Tests/PvaultMenuBarTests/Fixtures/ctl-client.ndjson`, enforced by `swift_fixture_matches_ctl_client_ndjson` (T1.8, re-run in T2.G).
  - Lines 1–3 equal `CtlInitLine.plain()`, `CtlInitLine.build("fixture-password")` and `CtlUnlockLine.build("fixture-password", 28800)`. Lines 4–8 equal `CtlClientCommand.line` (T2.2).
  - Its 4 error events equal `ctl_error_event` outputs (T1.10).
  - Its `audit_tail` event drives `AuditRecordTests.testParsesFixtureAuditLines` (T3.1).
- **NDJSON ↔ Swift Codable:**

  | Rust (T1.8) | Swift (T2.2) |
  |---|---|
  | `CtlClientEvent::Kdf{salt, kdf_id, locked}` | `.kdf(salt:kdfId:locked:)` |
  | `Ready{auth: ReadyAuth::{None, Session}}` | `.ready(CtlReadyAuth.none/.session)` |
  | `Status{status, authenticated}` | `.status(CtlStatus, authenticated:)` |
  | `Locked{status: Option}` | `.locked(CtlStatus?)` |
  | `Unlocked{ttl_secs, status: Option}` | `.unlocked(ttlSecs:status:)` |
  | `AlreadyUnlocked{status}` | `.alreadyUnlocked(CtlStatus)` |
  | `TtlExtended{ttl_secs, status}` | `.ttlExtended(ttlSecs:status:)` |
  | `AuditTail{…}` | `.auditTail(AuditTailResult)` |
  | `AuditVerify{…}` | `.auditVerify(VerifyResult)` |
  | `Error{code, message, retry_after_secs?, salt?, kdf_id?}` | `.error(CtlClientErrorInfo)` |
  | `StatusInfo` (10 fields, snake_case) | `CtlStatus` (same keys via `CodingKeys`) |
  | `CtlClientCmd::{Init, Unlock, Status, Lock, ExtendTtl, AuditTail, AuditVerify}` | `CtlInitLine` / `CtlUnlockLine` (password lines, zeroed buffers) and `CtlClientCommand` (non-secret) |

  - Helper-only error code: `"session_expired"` (`policy_edit::ndjson::SESSION_EXPIRED`) with message `CTL_SESSION_EXPIRED_MESSAGE` = `"control session expired"`.
- **Error codes** (no new `ErrorCode`; `ALL` = 58, non-deny = 36):
  - Daemon side: `vault_locked`, `auth_failed`, `invalid_request`, `protocol_violation`, `audit_unavailable`, `wrong_password_or_tampered` (unlock), `rate_limited`.
  - Client side: `admin_socket_untrusted` (server MAC mismatch), `daemon_stale_binary` (relay stderr, local `StaleBinary`, pre-P1 `"unknown variant"`), `daemon_unreachable`, `kdf_pin_mismatch`, `protocol_error`.
  - Swift maps each in the T2.5 table, through `VaultControlModel.message(for:hostLabel:)` (T3.2).
- **`PasswordCache.wipes`** (T2.3):
  - It is a `PassthroughSubject<WipeReason, Never>` that emits once per warm → cold transition.
  - Subscribers: `PolicyEditorModel` (T2.3), `VaultControlModel` (T2.5), `AuditViewerModel` (T3.2).
  - Reasons:
    - `.vaultLocked`: popover Lock (T2.5).
    - `.forgetPassword`: popover Forget (T2.5) and Rules "Forget Password" (T2.3).
    - `.authFailed`: helper `auth_failed` / `wrong_password_or_tampered` (T2.5, T3.2).
    - `.windowClosed`: only from `AppModel.secureWindowDidClose` when `openSecureWindows` becomes empty (T2.4).
    - `.ttlExpired`, `.sleep`, `.screenLocked`, `.touchIDDisabled`, `.hostChanged`, `.appTerminating`: unchanged triggers.
  - `.lockButton` no longer exists.
- **`openSecureWindows: Set<SecureWindowKind>`** (T2.4):
  - `.rules` is inserted by `openPolicyEditor` and removed via `PolicyEditorWindowController(onClose:)` (T2.4).
  - `.audit` is inserted by `openAudit` and removed via `AuditWindowController(onClose:)` (T3.3).
  - The Rules discard text uses `isOnlySecureWindow` = `!openSecureWindows.contains(.audit)`.
- **`SystemTouchID` instances:**
  - Exactly one `SystemTouchID(unavailableMessage: TouchIDGate.rulesUnavailableMessage)` for `PolicyEditorModel` (T2.4, `App.swift:36`).
  - `SystemTouchID(unavailableMessage: TouchIDGate.controlUnavailableMessage)` for `VaultControlModel` (T2.6) and `AuditViewerModel` (T3.3).
  - No `SystemTouchID()` remains (T2.G grep).
  - `TouchIDGate.unavailableMessage` (approve) is unchanged.
- **KDF pin:**
  - Format `<32 lowercase hex>:<decimal id>` (`KdfPin` / `parse_kdf_pin`, unchanged), stored in `AppSettings.policyKdfPins` (key unchanged) keyed by `sshTarget` and shared by Rules, vault control and Audit.
  - Saved only on `ready(session)` or `already_unlocked`, never on `unlocked` (T2.5, T3.2).
  - The check happens before derivation (`check_kdf_params`, T1.9/T1.10). Release builds accept ids 1 and 2.
- **Timing:**
  - `KEEPALIVE_SECS = 10` and `SESSION_MAX_SECS = 300` (reused `ClientTiming`).
  - Default reply 30 s. `CTL_LOCK_REPLY_SECS = 60`. `CTL_VERIFY_REPLY_SECS = 300`.
  - `CTL_MAX_COMMAND_LINE = 65_536`. `AUTH_FAILURE_THRESHOLD = 5`.
  - Swift: `PasswordCache.ttl = 600` s, `VaultControlModel.refreshInterval = 10` s, `CtlClientRunner.maxLineBytes = 4 MiB`.
- **Strings shown verbatim across tasks:**
  - `"Touch ID unavailable — disable the setting to control the vault"` (T2.4/T2.5/T3.2).
  - `"Require Touch ID (approve, vault control, audit and rules)"` (T2.4).
  - `"Lock the vault on <host>?"` / `"Agents lose access at once. N pending approvals are cancelled. The cached password on this Mac is wiped."` (T2.5).
  - `"Lock failed: <reason>. The vault may still be unlocked."` (T2.5).
  - `"Unlock vault on <host> using the cached password?"` (T2.5).
  - `VaultControlModel.relayTamperWarning` (T2.5).
  - `"Showing the newest K of N lines (reply size limit)"` / `"K lines"` / `"Not verified — click Verify Chain to attest log integrity"` (T3.1).
  - `"Vault is locked on <host>"` (T2.5/T3.2).
  - `"vault was locked since this session started"` (T1.4).
  - `"control session expired"` (T1.8/T1.10).
  - `"daemon does not support vault control; upgrade and restart pvaultd on the host"` (T1.10).
- **Spec gaps found while planning, and how v1.0 resolves them:**
  1. The spec asks to unit-test `ctl_auth_init` directly, but `AdminConn` has private fields (`reader`, `pending_challenge`, `pending_sign`) that `daemon/ctl.rs` cannot set. T1.4 adds a `#[cfg(test)] AdminConn::for_test` constructor in `admin.rs`.
  2. The spec's `daemon/mod.rs` unit tests and the `ctl_auth_init` test need a real unlocked `DaemonShared`, and none exists. T1.1 adds `#[cfg(test)] daemon::test_support::unlocked_shared`, which seals a FastTest vault into a `TempDir` and builds `UnlockedState` exactly as `auth_unlock` does.
  3. `check_epoch` in `daemon/policy_edit.rs` is private. T1.4 makes it `pub(crate)` and reuses it, because the spec's `vault_locked` message is identical.
  4. The spec's file table does not name some helper types and constants that this plan adds inside listed files: `RelayMode`, `UnlockOutcome`, `RawTail`, `truncate_at_char_boundary`, `CONTROL_ONLY`, `CONTROL_ONLY_STALE_WARNING`, `CTL_VERIFY_ERROR_MAX`, `ReadyAuth`, `drain_stderr_sticky`, `TTLFormat`, `SecureWindowKind`, `VaultPanel`, `VaultConfirming`, `EngineVaultStatus` and `AuditFilter` / `AuditFacets` / `AuditBanner`.
  5. The golden fixture has one line more than "one example of every event": `locked{status:null}`, so the Swift tests decode the spec's `null` case (spec §Events, the `locked.status` / `unlocked.status` bullet).
  6. The spec's cold-cache Unlock prompt "prepends a bold warning", and `Text(verbatim:)` cannot bold part of a string. `PasswordPrompt` therefore gains a fourth parameter `warning: String?` (T2.4), rendered bold above the notes.
  7. The spec says "move `formatTTL` to a shared helper" without naming a file. `TTLFormat` lives in `CtlModels.swift` (T2.2).
  8. The reference plan tagged its README task `[light]`, but the plan skill requires `[heavy]` for any file edit, so T2.7 is `[heavy]`.
  9. To avoid `dead_code` under `-D warnings`, `ssh_args_extra` lands in T1.9, where `policy-client`'s `Conn::ssh` first uses it, and `Conn::send_root` lands in T1.10 with its first caller.
  10. `policy_edit/ndjson.rs` is not in the spec's file list, so its private zeroizing serde helpers cannot be shared. `ctl/ndjson.rs` defines its own (`ser_secret` / `de_secret` / `ser_opt_secret` / `de_opt_secret`) and imports only the public `INVALID_COMMAND` / `SESSION_EXPIRED`.
  11. The spec puts sticky stderr in `Conn::ssh` / `Conn::transport_error`. The line loop is shared by generalizing `engine::drain_stderr` into `drain_stderr_sticky` (`drain_stderr` delegates with a never-sticky predicate, so the approver engine is unchanged), and `Conn` gains a private `StderrDiag` with a settle condvar so a fast `BrokenPipe` on `send` also waits for stderr.
  12. `PolicyClientProc` in `tests/policy_edit.rs` hardcodes `policy-client`. `CtlClientProc` is a copy in `tests/ctl.rs`, so `tests/policy_edit.rs` changes only by `mod ctl;`.
  13. `SecureWindowWipeTests` (T2.4) exercises the `.audit` kind through `AppModel.secureWindowDidOpen/Close` before the Audit window exists (T3.3). The API is final from T2.4 on.
  14. The spec lists `AuditViewerModel` behaviour but no test class for it. Its cases go into `VaultControlTests` (T3.2), which already holds the spec's "cold-cache host change clears vault status and audit entries" case and the shared fakes.
  15. "Every wipe also terminates any running `ctl-client`" would also kill an in-flight **Lock** on sleep or screen lock. Lock's helper carries no secret, so `VaultControlModel.handleWipe` spares a helper in `.locking` (T2.5, `testWipeDuringLockKeepsLockHelper`). Reviewers may overrule this. The alternative is to terminate it and show "Lock failed …".
  16. The spec gives no exact text for the shared RAM-only note, the new settings pin caption, the Lock-confirmation pending count source, or the error-to-message table. The plan fixes them (T2.4, T2.5: `N = max(snapshot pending, visible pending)`).
  17. The spec's "`audit_ok() == false` → `audit_unavailable`" op test cannot make the audit log unhealthy in the middle of a session from outside the daemon. The integration test covers the pre-session gate (`ctl_auth_audit_unhealthy_is_audit_unavailable`), and the in-session `ctl` gate mirrors `pe_session_dispatch`.
  18. `seal_audit_tail` with a limit below the empty reply's size cannot "always fit". It returns `protocol_error` once `lines` is empty (`audit_tail_tiny_limit_terminates`), which never happens at `MAX_FRAME_LEN`.
  19. The plain ctl-client mode has no keepalive. The spec defines keepalive only for sessions, and Swift closes stdin right after each command.
