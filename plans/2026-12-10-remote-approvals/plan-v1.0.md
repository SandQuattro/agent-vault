# Remote Approvals Implementation Plan v1.0

**Date:** 2026-12-10
**Status:** superseded by v1.1
**Spec:** ./spec.md
**Goal:** Let off-host operators list, watch and cryptographically sign approve/deny decisions for pending `pvaultd` approvals through a least-privilege `approver.sock`, a Telegram bridge (`pvault-tg`) and a macOS menu bar app (`PvaultMenuBar.app`), without adding any network code to the daemon.
**Architecture:** P1 adds an ML-DSA-87–authenticated `Role::Approver` on a third Unix socket (`run/approver.sock`). The role is pinned by `[[approvers]]` in the signed global policy, with every decision bound to session nonces and a BLAKE3 view digest. One reusable Rust client engine (`vault/src/approver/engine.rs`) speaks this protocol over a local socket or `ssh … pvault approver-stdio`. P2 (`telegram/`, crate `pvault-tg`) and P3 (`macos/`, Swift) are thin front-ends over that engine: in-process and via NDJSON respectively.
**Tech Stack:** Rust 1.88 workspace (`pentimento-core` with `pq-dsa` ML-DSA-87, `blake3`, `base64`, `zeroize`, `serde`/`serde_json`, `toml`, `clap` 4, `rustix`); P2 adds `ureq` 3 (`rustls`, default-features off) in the separate `pvault-tg` crate only; P3 is a Swift 5.9 SwiftPM executable (AppKit `NSStatusItem`, SwiftUI, `UserNotifications`, `LocalAuthentication`, Security.framework Keychain, `ServiceManagement`), assembled by shell scripts using `codesign` and `/usr/bin/openssl`.

> For agentic workers: implement task-by-task. Checkbox syntax for tracking.

---

## Conventions for every task

- **Commits:** the orchestrator commits after each task or gate. Implementers never run `git commit`, `git push` or branch commands.
- **Command shorthands:** none. Every command below is spelled out in full and runs from the repo root `/wrk/dev/agent-vault`.
- **Unit-test filters** use the module path (`<module>::tests::<name>`). **Integration filters** use `--test <file-stem> <name>`.
- **Red signal**: a step that says "expect FAIL (compile)" means `error[E0425]`/`E0412`/`E0599`/`E0063` (unresolved item or missing field) from the new test. "Expect FAIL (assert)" means a test-assertion panic.
- **No placeholders:** each task leaves the tree compiling, `cargo clippy … -D warnings` clean, and all previously green tests green. A task adds a CLI variant, module or field only when that same task implements it.
- **Exhaustive-match fallout:** when a task adds an enum variant or struct field, the same task updates every construction and match site the compiler reports. Those sites are listed under **Files** where they are known in advance.
- **Paths quoted as `file:line`** come from the spec and may have drifted by a few lines. Locate them by symbol name.

---

## File Map

Matches spec `## File-level changes` one to one.

### Modify

| Path | Phase | Tasks |
|---|---|---|
| `Cargo.toml` | P2 only | T2.1 (add `"telegram"` to `[workspace].members`; never to `default-members`) |
| `core/src/crypto/armor.rs` | P1 | T1.1 |
| `core/src/crypto/dsa_keyfile.rs` | P1 | T1.2 |
| `core/src/crypto/mod.rs` | P1 | T1.2 |
| `core/src/lib.rs` | P1 | T1.2 |
| `vault/Cargo.toml` | P1 | T1.14 (`[[test]] name = "approver"`) |
| `vault/src/lib.rs` | P1 | T1.3, T1.19, T1.20, T1.21, T1.22, T1.23, T1.24, T1.25 |
| `vault/src/cli.rs` | P1 | T1.20, T1.21, T1.22, T1.25 |
| `vault/src/paths.rs` | P1 | T1.11 |
| `vault/src/shim.rs` | P1 | T1.11 |
| `vault/src/ipc/proto.rs` | P1 | T1.9 |
| `vault/src/ipc/frame.rs` | P1 | T1.10 |
| `vault/src/policy/schema.rs` | P1 | T1.4, T1.5 |
| `vault/src/policy/sign.rs` | P1 | T1.5 (test literal), T1.6 |
| `vault/src/policy/eval.rs` | P1 | T1.5 (test literal) |
| `vault/src/audit.rs` | P1 | T1.7 |
| `vault/src/daemon/mod.rs` | P1 | T1.12, T1.13, T1.15 |
| `vault/src/daemon/approval.rs` | P1 | T1.8 |
| `vault/src/daemon/admin.rs` | P1 | T1.8, T1.9, T1.13 |
| `vault/src/daemon/agent.rs` | P1 | T1.8 |
| `vault/src/commands/tool.rs` | P1 | T1.21 |
| `vault/src/commands/watch.rs` | P1 | T1.9 |
| `vault/src/commands/doctor.rs` | P1 | T1.5 (test literal), T1.26 |
| `vault/tests/approval.rs` | P1 | T1.8 (admin attribution assertion), T1.9 (exhaustive patterns) |
| `vault/tests/daemon_admin.rs` | P1 | T1.9 (exhaustive patterns) |
| `README.md` | P1, P2, P3 | T1.26, T2.9, T3.8 |

### Create

| Path | Phase | Task |
|---|---|---|
| `vault/src/approver/wire.rs` | P1 | T1.3 |
| `vault/src/approver/key.rs` | P1 | T1.19 |
| `vault/src/approver/ndjson.rs` | P1 | T1.23 |
| `vault/src/approver/engine.rs` | P1 | T1.24, T1.25 |
| `vault/src/daemon/approver.rs` | P1 | T1.12, T1.15–T1.18 |
| `vault/src/commands/approver.rs` | P1 | T1.20, T1.21, T1.22, T1.25 |
| `vault/tests/approver.rs` | P1, P3 | T1.14–T1.18, T1.20, T1.22, T1.25, T3.1 |
| `vault/tests/fixtures/approver-client.ndjson` | P1 | T1.23 |
| `telegram/Cargo.toml` | P2 | T2.1 |
| `telegram/src/main.rs` | P2 | T2.1, T2.8 |
| `telegram/src/config.rs` | P2 | T2.1 |
| `telegram/src/telegram.rs` | P2 | T2.2 |
| `telegram/src/render.rs` | P2 | T2.3 |
| `telegram/src/bridge.rs` | P2 | T2.4–T2.7 |
| `telegram/tests/bridge.rs` | P2 | T2.1–T2.7 |
| `docs/systemd/pvault-tg.service` | P2 | T2.9 |
| `macos/Package.swift` | P3 | T3.2 |
| `macos/Sources/PvaultMenuBar/App.swift` | P3 | T3.2 (entry point + status item), T3.6 (popover, flows) |
| `macos/Sources/PvaultMenuBar/Engine.swift` | P3 | T3.4 |
| `macos/Sources/PvaultMenuBar/Models.swift` | P3 | T3.2 |
| `macos/Sources/PvaultMenuBar/KeychainStore.swift` | P3 | T3.3 |
| `macos/Sources/PvaultMenuBar/Notifications.swift` | P3 | T3.5 |
| `macos/Sources/PvaultMenuBar/TouchID.swift` | P3 | T3.5 |
| `macos/Sources/PvaultMenuBar/Settings.swift` | P3 | T3.3 |
| `macos/Sources/PvaultMenuBar/Views/PopoverView.swift` | P3 | T3.6 |
| `macos/Sources/PvaultMenuBar/Views/ApprovalCard.swift` | P3 | T3.6 |
| `macos/Sources/PvaultMenuBar/Views/SettingsView.swift` | P3 | T3.6 |
| `macos/Sources/PvaultMenuBar/Views/OnboardingView.swift` | P3 | T3.6 |
| `macos/Resources/Info.plist` | P3 | T3.2 |
| `macos/Tests/PvaultMenuBarTests/EventDecodingTests.swift` | P3 | T3.2 |
| `macos/Tests/PvaultMenuBarTests/Fixtures/approver-client.ndjson` | P3 | T3.1 |
| `macos/scripts/build-app.sh` | P3 | T3.7 |
| `macos/scripts/create-dev-cert.sh` | P3 | T3.7 |

### Out of Scope (must NOT be edited)

- `core/src/crypto/pqc.rs`: `SigningSecretKey::{generate, from_seed, seed_bytes, public_key, sign}`, `SigningPublicKey::{verify, fingerprint}` and `format_fingerprint` are used unchanged.
- `vault/src/daemon/notify.rs`: the local `notify-send`/`osascript` path is unchanged.
- `vault/src/commands/approve.rs`, `vault/src/commands/unlock.rs`: `pvault approve|deny|pending|unlock` are unchanged (spec Non-goals 2–3).
- `vault/src/commands/backup.rs`: `read_new_password` is reused through `approver::key`, without changes.
- `vault/src/tty.rs` (`escape_display`), `vault/src/fs_io.rs` (`write_atomic`, `read_regular_bounded`), `vault/src/sys.rs`, `vault/src/scrub.rs`, `vault/src/policy/presets.rs`, `vault/src/vault/**`, `vault/src/daemon/exec.rs`: reused unchanged.
- All other `vault/tests/*.rs` except `approval.rs`, `daemon_admin.rs` and the new `approver.rs`.
- **Generated, never hand-edited:** `Cargo.lock` (cargo updates it in P2 when `pvault-tg` adds `ureq`; the orchestrator commits it with T2.1), `target/`, `macos/.build/`, and `macos/build/` (build outputs; must not be committed).
- No `.gitignore`, CI or other docs changes (spec lists none).

---

## Baseline

### T0.0 — Baseline sanity check [gate]

**Files:** none (read-only).

- [ ] `cargo fmt --all -- --check` → exit 0.
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings` → exit 0.
- [ ] `cargo test -p pentimento-core --all-features` → `test result: ok` for every target.
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf` → `test result: ok` for every target.
- [ ] `CC=/bin/false cargo build -p pentimento-agent-vault` → exit 0.
- [ ] `cargo tree -p pentimento-agent-vault -e normal | grep -E ' (ureq|rustls|ring|aws-lc[a-z-]*) v' ; test $? -eq 1` → exit 0 (no match).
- [ ] Record the pass/fail state in the orchestrator log. **Stop if anything is red:** fix the baseline first, or escalate.

---

## Phase P1 — Approver foundation (`core/`, `vault/`)

### T1.1 — Zeroizing armor helpers in `pentimento-core` [heavy]

**Files:**
- Modify: `core/src/crypto/armor.rs`
- Test: `core/src/crypto/armor.rs` (new `#[cfg(test)] mod tests`)

**Interfaces / Contracts:**
- `pub(crate) fn encode_armored_secret(begin: &str, end: &str, raw: &[u8]) -> Zeroizing<String>`: same output bytes as `encode_armored`, but the Base64 body and the result are `Zeroizing`.
- `pub(crate) fn decode_armored_secret(armored: &str, begin: &str, end: &str, max_bytes: usize) -> Result<Zeroizing<Vec<u8>>, String>`: same acceptance rules and error strings as `decode_armored`; every intermediate buffer (collected body, decoded bytes) is `Zeroizing`.
- Mark both `#[cfg(feature = "pq-dsa")]` (or `#[cfg_attr(not(feature = "pq-dsa"), allow(dead_code))]`) so non-`pq-dsa` builds stay warning-free.

**Steps:**
- [ ] Write tests `armor_secret_round_trip_matches_public_codec` (output of `encode_armored_secret` equals `encode_armored` for the same input; decode returns the input) and `armor_secret_rejects_bad_markers_and_oversize`.
- [ ] `cargo test -p pentimento-core --all-features --lib crypto::armor::tests` → expect FAIL (compile).
- [ ] Implement both helpers.
- [ ] `cargo test -p pentimento-core --all-features --lib crypto::armor::tests` → PASS.
- [ ] `cargo clippy -p pentimento-core --all-targets --all-features -- -D warnings` and `cargo clippy -p pentimento-core --all-targets -- -D warnings` → exit 0.

### T1.2 — `PNRS` raw seed codec and re-exports [heavy]

**Files:**
- Modify: `core/src/crypto/dsa_keyfile.rs`, `core/src/crypto/mod.rs`, `core/src/lib.rs`
- Test: `core/src/crypto/dsa_keyfile.rs` (`mod tests`)

**Interfaces / Contracts:**
- Constants (private): `BEGIN_APPROVER_SEED = "-----BEGIN PENTIMENTO APPROVER SEED-----"`, `END_APPROVER_SEED = "-----END PENTIMENTO APPROVER SEED-----"`, `SEED_MAGIC: [u8; 4] = *b"PNRS"`, `SEED_VERSION: u8 = 0x01`, `SEED_FILE_LEN: usize = 37`.
- `pub fn encode_signing_seed_armored(sk: &SigningSecretKey) -> CoreResult<Zeroizing<String>>`: `CoreError::InvalidKeyFile` unless `sk.algorithm() == SigningAlgorithm::MlDsa87`. Raw layout `magic || version || seed[32]`, armored with `encode_armored_secret`.
- `pub fn decode_signing_seed_armored(armored: &str) -> CoreResult<SigningSecretKey>`: size check against `MAX_ARMORED_DSA_KEY_BYTES`, then markers, magic, version and length `37` (all `CoreError::InvalidKeyFile`), then `SigningSecretKey::from_seed(SigningAlgorithm::MlDsa87, seed)`.
- Re-export both next to the existing `*_signing_*_armored` items in `core/src/crypto/mod.rs` and `core/src/lib.rs`.

**Steps:**
- [ ] Write tests (all prefixed `seed_`): `seed_round_trip_preserves_seed_and_public_key`, `seed_armor_markers_and_raw_layout` (starts with the BEGIN marker; decoded raw is 37 bytes and starts with `PNRS\x01`), `seed_rejects_wrong_magic`, `seed_rejects_version_2`, `seed_rejects_len_36_and_38`, `seed_rejects_wrong_markers`, `seed_rejects_oversize_input`, `seed_encode_rejects_ml_dsa_65`.
- [ ] `cargo test -p pentimento-core --all-features --lib seed_` → expect FAIL (compile).
- [ ] Implement the codec and re-exports.
- [ ] `cargo test -p pentimento-core --all-features --lib seed_` → PASS (8 tests).
- [ ] `cargo test -p pentimento-core --all-features` → PASS. `cargo clippy -p pentimento-core --all-targets --all-features -- -D warnings` → exit 0.

### T1.3 — Approver wire format (`vault/src/approver/wire.rs`) [heavy]

**Files:**
- Create: `vault/src/approver/wire.rs`
- Modify: `vault/src/lib.rs` (add `pub mod approver { pub mod wire; }`; T1.19/T1.23/T1.24 add the other submodules)
- Test: `vault/src/approver/wire.rs` (`mod tests`)

**Interfaces / Contracts:**
- `pub const APPROVER_AUTH_CTX: &str = "pentimento.app.agent-vault.approver-auth.v1";`
- `pub const APPROVER_AUTH_PREFIX: &[u8] = b"PNAVA\x01";`
- `pub const APPROVAL_DECISION_CTX: &str = "pentimento.app.agent-vault.approval-decision.v1";`
- `pub const APPROVAL_DECISION_PREFIX: &[u8] = b"PNAVD\x01";`
- `pub const APPROVAL_VIEW_CTX: &str = "pentimento.app.agent-vault.approval-view.v1";`
- `pub const APPROVAL_VIEW_PREFIX: &[u8] = b"PNAVV\x01";`
- `pub const NONCE_LEN: usize = 32;` `pub const ML_DSA_87_SIG_LEN: usize = 4627;` `pub const ML_DSA_87_SIG_B64_LEN: usize = 6172;`
- `pub fn auth_message(name: &str, nonce_s: &[u8; 32], nonce_c: &[u8; 32]) -> Vec<u8>`: `PREFIX || name || 0x00 || nonce_s || nonce_c`.
- `pub fn decision_message(id: &str, approve: bool, nonce_s: &[u8; 32], nonce_c: &[u8; 32], view_digest: &[u8; 32]) -> Vec<u8>`: `PREFIX || id || 0x00 || ("approve"|"deny") || 0x00 || nonce_s || nonce_c || view_digest`.
- `pub fn approval_view_digest(view: &ApprovalView) -> [u8; 32]`: canonical `PNAVV\x01` layout exactly as in the spec (`lp`, `opt_s`, `opt_i32`, `u32_be` counts, `u64_be` times), then `blake3::derive_key(APPROVAL_VIEW_CTX, &canonical)`.
- `pub fn is_view_truncated(view: &ApprovalView) -> bool`: true iff any of `tool`, `exec`, `argv[*]`, `env_secrets[*].var`, `env_secrets[*].secret`, `cwd`, `workspace`, `socket`, `peer.exe`, `matched_rule`, `config_digests[*].path` ends with `…(+<1+ ASCII digits> bytes)` (the `escape_display` suffix, `vault/src/tty.rs`).
- `pub fn is_valid_approver_name(name: &str) -> bool`: `^[a-z0-9][a-z0-9_-]{0,63}$`.
- `pub fn is_valid_approval_id(id: &str) -> bool`: exactly 8 bytes, each in `daemon::approval::CROCKFORD_ALPHABET`.
- `pub fn encode_signature_b64(sig: &[u8]) -> String` and `pub fn decode_signature_b64(s: &str) -> PvResult<Vec<u8>>`: standard Base64 with padding. Decode requires exactly `ML_DSA_87_SIG_LEN` bytes, else `ErrorCode::AuthFailed`.

**Steps:**
- [ ] Write tests: `auth_message_layout_vector` and `decision_message_layout_vector` (expected bytes built by hand from literals), `view_digest_matches_manual_canonical_encoding` (the test builds `canonical` by hand for a view with `pid=None`, `exe=Some`, two argv, one env secret, two config digests (one `digest: None`), then compares with `blake3::derive_key`), `view_digest_pinned_vector` (pins the hex of the same view), `view_digest_changes_on_every_field` (mutates each of the 13 fields and nested members one at a time), `signatures_fail_under_other_context` (sign `auth_message` under `APPROVER_AUTH_CTX`, verify under `APPROVAL_DECISION_CTX` → `Err`), `is_view_truncated_detects_suffix_on_every_field`, `is_view_truncated_ignores_normal_strings` (including `"…(+x bytes)"` and `"(+3 bytes)"` without the ellipsis), `approver_name_grammar`, `approval_id_grammar`, `signature_b64_round_trip_and_length`.
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib approver::wire::tests` → expect FAIL (compile).
- [ ] Implement `wire.rs` and register the module.
- [ ] Same command → PASS (12 tests).
- [ ] `cargo clippy -p pentimento-agent-vault --all-targets --features insecure-test-kdf -- -D warnings` → exit 0.

### T1.4 — Approval timeout default 180 s, range `5..=1800` [heavy]

**Files:**
- Modify: `vault/src/policy/schema.rs`
- Test: `vault/src/policy/schema.rs` (`settings_ranges`)

**Interfaces / Contracts:**
- `pub const APPROVAL_TIMEOUT_RANGE: std::ops::RangeInclusive<u64> = 5..=1800;`
- `Settings::default().approval_timeout_secs == 180`.
- Error text: `settings.approval_timeout_secs must be within 5..=1800` (`ErrorCode::PolicyInvalid`).

**Steps:**
- [ ] Update `settings_ranges`: expect default 180; accept 5, 60 and 1800; reject 4 and 1801 with the new message.
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib policy::schema::tests::settings_ranges` → expect FAIL (assert).
- [ ] Change the default, the range and the message. Run `grep -rn "approval_timeout_secs\|5..=600\|within 5" vault/src vault/tests` and update any other assertion that pins `60` as the default or `600` as the maximum. Leave tests that set the value explicitly as they are.
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib policy::` → PASS.

### T1.5 — `[[approvers]]` schema and validation [heavy]

**Files:**
- Modify: `vault/src/policy/schema.rs`, `vault/src/policy/sign.rs` (test literal only), `vault/src/policy/eval.rs` (test literal only), `vault/src/commands/doctor.rs` (test literal only)
- Test: `vault/src/policy/schema.rs` (`mod tests`)

**Interfaces / Contracts:**
- `pub struct ApproverEntry { pub name: String, pub pubkey: String, #[serde(default)] pub notify_only: bool, #[serde(default)] pub tools: Vec<String> }` with `#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]` and `#[serde(deny_unknown_fields)]`.
- `GlobalPolicy` gains `#[serde(default)] pub approvers: Vec<ApproverEntry>`. `schema` stays `1`.
- `pub const MAX_APPROVERS: usize = 32;`
- `fn validate_approvers(policy: &GlobalPolicy) -> PvResult<()>` runs from `parse_global_policy` right after `validate_sockets`. Every failure is `ErrorCode::PolicyInvalid` with the exact message from the spec table:
  `approvers: at most 32 entries` · `approvers: name '<n>' must match ^[a-z0-9][a-z0-9_-]{0,63}$` (uses `approver::wire::is_valid_approver_name`) · `approvers: duplicate name '<n>'` · `approvers.<n>.pubkey: <core error>` · `approvers.<n>.pubkey must be ML-DSA-87` · `approvers.<n>.pubkey duplicates approvers.<m>` · `approvers.<n>.tools: unknown tool '<t>'` · `approvers.<n>.tools: duplicate tool '<t>'`.
- `pub fn approver_public_key(entry: &ApproverEntry) -> PvResult<SigningPublicKey>`: decodes `pubkey` and checks the algorithm. Shared by validation, `sign.rs`, the daemon and `doctor`.
- Every `GlobalPolicy { … }` struct literal gains `approvers: Vec::new()` (`sign.rs` ≈1306, `eval.rs` ≈2009, `doctor.rs` ≈1023).

**Steps:**
- [ ] Write tests (prefix `approvers_`): `approvers_absent_parses_unchanged`, `approvers_valid_entries_parse`, `approvers_32_pass_33_fail`, `approvers_reject_bad_name`, `approvers_reject_duplicate_name`, `approvers_reject_bad_pubkey`, `approvers_reject_non_ml_dsa_87` (ML-DSA-65 key), `approvers_reject_duplicate_fingerprint`, `approvers_reject_unknown_tool`, `approvers_reject_duplicate_tool`, `approvers_reject_unknown_field`. Keys come from `SigningSecretKey::from_seed(SigningAlgorithm::MlDsa87, [i; 32])` (deterministic).
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib policy::schema::tests::approvers_` → expect FAIL (compile).
- [ ] Implement the schema, validation and literal updates.
- [ ] Same command → PASS (11 tests). Then `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib` → PASS.

### T1.6 — Signed-policy preview items and warning [heavy]

**Files:**
- Modify: `vault/src/policy/sign.rs`
- Test: `vault/src/policy/sign.rs` (`mod tests`)

**Interfaces / Contracts:**
- `global_items` adds three items per approver, after the `agent_sockets` loop: `approvers.<name>.fingerprint` = `format_fingerprint(&vk.fingerprint())`, `approvers.<name>.notify_only` = `true|false`, and `approvers.<name>.tools` = `list(&tools)` (`["gh", "glab"]` or `[]`).
- `global_warnings` adds `approver <name> can approve every tool` for each entry with `notify_only == false && tools.is_empty()`.

**Steps:**
- [ ] Write tests: `approver_items_present`, `approver_items_diff_add_change_remove` (the `format_preview` diff shows `+`, `~` and `-` lines for the approver keys), `approver_warning_only_for_unscoped_approvers`.
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib policy::sign::tests::approver_` → expect FAIL (assert).
- [ ] Implement.
- [ ] Same command → PASS. `cargo test -p pentimento-agent-vault --features insecure-test-kdf --test policy_signing` → PASS.

### T1.7 — Audit events `approver_auth` / `approver_resolve` and the `approver` field [heavy]

**Files:**
- Modify: `vault/src/audit.rs`
- Test: `vault/src/audit.rs` (`mod tests`)

**Interfaces / Contracts:**
- `AuditEvent::ApproverAuth => "approver_auth"` and `AuditEvent::ApproverResolve => "approver_resolve"`. `AuditEvent::ALL: [AuditEvent; 25]`.
- `null_mac_allowed` is **unchanged**: its allow-list stays `["admin_auth", "daemon_stop", "vault_restore", "protocol_violation", "peer_uid_rejected"]`.
- `AuditFields` gains `pub approver: Option<String>`. `Record` serializes it **after `redactions` and before `head`** through `audit_token`. `LineRecord` (`deny_unknown_fields`) gains `approver: Option<String>`.

**Steps:**
- [ ] Write/extend tests: `approver_field_written_in_order_and_verifies` (write an `approval` line with `approver: Some("macbook/1A2B-…")`; assert the key order `… redactions?, approver, head?, mac`; then `verify` → OK), `approver_events_never_accept_null_mac` (a hand-built unMACed `approver_auth` `allowed` line → verify rejects it; same for `approver_resolve`). Update `null_mac_rejected_for_unlocked_only_events` and the field-order assertions in `mac_is_final_field_and_matches_prefix` as needed for the new field and the 25 events.
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib audit::tests` → expect FAIL (compile).
- [ ] Implement.
- [ ] Same command → PASS.

### T1.8 — Approval queue attribution, scoping and approver subscribers [heavy]

**Files:**
- Modify: `vault/src/daemon/approval.rs`, `vault/src/daemon/admin.rs` (resolve callers ≈595-600 and ≈657-660; `stream_events` pattern), `vault/src/daemon/agent.rs` (`wait` → `Decision`; `approval` audit `approver`; `ExecFinished` `tool` ≈1093-1097)
- Test: `vault/src/daemon/approval.rs` (`mod tests`, update patterns ≈664, ≈673-894, ≈1064/1068/1087), `vault/tests/approval.rs` (one new assertion)

**Interfaces / Contracts:**
- `pub enum ResolvedBy { Admin, Approver { name: String, fingerprint: String } }` with `#[derive(Debug, Clone, PartialEq, Eq)]`. `pub fn wire(&self) -> String` returns `"admin"` or `"approver:<name>"`. `pub fn audit(&self) -> String` returns `"admin"` or `"<name>/<fingerprint>"`.
- `pub enum ResolveIfError { NotFound, DigestMismatch { tool: String } }` with `#[derive(Debug, Clone, PartialEq, Eq)]`.
- `pub struct Decision { pub resolution: Resolution, pub by: Option<ResolvedBy> }` with `#[derive(Debug, Clone, PartialEq, Eq)]`.
- `ApprovalEvent::Resolved { id: String, outcome: ApprovalOutcome, tool: String, resolved_by: Option<ResolvedBy> }`, `ApprovalEvent::ExecStarted { exec_id: String, tool: String }` (unchanged), `ApprovalEvent::ExecFinished { exec_id: String, code: Option<i32>, signal: Option<i32>, tool: String }`.
- `Waiter` stores `Option<Decision>`. `pub fn wait(&self, ticket: &ApprovalTicket) -> Decision` (timeout/cancel → `by: None`).
- `pub fn resolve(&self, id: &str, approve: bool, by: ResolvedBy) -> PvResult<()>`.
- `pub fn resolve_if(&self, id: &str, approve: bool, by: ResolvedBy, check: impl FnOnce(&ApprovalView) -> Result<(), ResolveIfError>) -> Result<(), ResolveIfError>`: a missing entry returns `Err(NotFound)` without calling `check`; on `Err` from `check` nothing resolves; on success it behaves like `resolve` (including the `last_approved` baseline). No I/O and no other locks taken under `approvals`.
- `pub fn pending_count_for(&self, tools: &[String]) -> usize`: total count when `tools` is empty.
- `Inner` gains `approver_subscribers: Vec<Sender<ApprovalEvent>>`. `publish` sends to both lists.
- `pub fn subscribe_approver(&self) -> (Vec<ApprovalView>, Receiver<ApprovalEvent>)` and `pub fn revoke_approver_subscribers(&self)`: drops every approver `Sender` (admin list untouched).
- `finish` fills `tool` from `entry.view.tool`.
- `agent.rs`: the `approval` audit entry sets `approver: decision.by.map(|b| b.audit())` when the outcome is approved or denied. `run_exec` publishes `ExecFinished { …, tool: plan.tool.clone() }`.
- `admin.rs`: admin resolves pass `ResolvedBy::Admin`. `stream_events` ignores the new event fields with `..` in this task; T1.9 maps them onto the wire.

**Steps:**
- [ ] Write tests: `resolve_by_reaches_wait_as_decision`, `resolve_if_missing_entry_is_not_found_without_check`, `resolve_if_check_failure_leaves_entry_pending`, `revoke_approver_subscribers_drains_then_disconnects_only_approvers` (cancel → revoke → the approver receiver drains a `Resolved{Cancelled}`, then `Disconnected`; the admin receiver keeps receiving later events), `resolved_event_carries_tool`, `pending_count_for_scopes_by_tool`, `resolved_by_wire_and_audit_strings`. In `vault/tests/approval.rs::approve_via_admin_rpc_runs_child`, add an assertion that the `approval` audit entry has `"approver": "admin"`.
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib daemon::approval::tests` → expect FAIL (compile).
- [ ] Implement the queue changes and caller updates.
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib daemon::` → PASS.
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --test approval` → PASS.

### T1.9 — IPC protocol additions and the watch `by` suffix [heavy]

**Files:**
- Modify: `vault/src/ipc/proto.rs`, `vault/src/daemon/admin.rs` (`stream_events` mapping; reject new `ClientMsg` variants), `vault/src/daemon/agent.rs` (reject new `ClientMsg` variants if matched exhaustively), `vault/src/commands/watch.rs`, `vault/tests/approval.rs` (patterns ≈820, ≈843, ≈1109, ≈1118), `vault/tests/daemon_admin.rs` (pattern ≈1906)
- Test: `vault/src/ipc/proto.rs` (`mod tests`), `vault/src/commands/watch.rs` (`mod tests`)

**Interfaces / Contracts:**
- `Role { Agent, Admin, Approver }`; wire values `"agent" | "admin" | "approver"`.
- `ClientMsg::ApproverAuthInit { name: String }` → `"approver_auth_init"`; `ClientMsg::ApproverAuthResponse { nonce_c: String, signature: String }` → `"approver_auth_response"`; `ClientMsg::ApproverResolve { id: String, approve: bool, view_digest: String, signature: String }` → `"approver_resolve"`.
- `DaemonMsg::ApproverChallenge { nonce_s: String }` → `"approver_challenge"`; `DaemonMsg::ApproverAuthOk { name: String, fingerprint: String, notify_only: bool, tools: Vec<String> }` → `"approver_auth_ok"`.
- `DaemonMsg::ApprovalResolved { id, outcome, #[serde(default, skip_serializing_if = "Option::is_none")] tool: Option<String>, #[serde(default, skip_serializing_if = "Option::is_none")] resolved_by: Option<String> }`.
- `DaemonMsg::ExecFinished { exec_id, code, signal, #[serde(default, skip_serializing_if = "Option::is_none")] tool: Option<String> }`.
- `ErrorCode::ALL` length is unchanged (assertion ≈548-549 untouched).
- `stream_events` maps `tool: Some(tool)` and `resolved_by: resolved_by.map(|b| b.wire())`.
- `admin.sock` and agent sockets treat any of the three new `ClientMsg` variants as `protocol_violation`.
- `watch.rs`: new `pub(crate) fn resolved_line(id: &str, outcome: ApprovalOutcome, resolved_by: Option<&str>) -> String` returns `"approval <id>: <outcome>\n"`, or `"approval <id>: <outcome> (by <resolved_by>)\n"` when present. Every dynamic part goes through the existing `safe` escaping. `on_daemon` uses it.

**Steps:**
- [ ] Write tests: `approver_messages_round_trip` (all 5 new variants; JSON equals the spec wire examples), `approval_resolved_without_tool_or_resolved_by_round_trips`, `approval_resolved_with_tool_and_resolved_by_round_trips`, `exec_finished_tool_optional`, `role_approver_parses`, and in watch `resolved_line_appends_by_when_present`.
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib ipc::proto::tests` → expect FAIL (compile).
- [ ] Implement, then fix every exhaustive pattern the compiler reports (including the listed test files).
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib ipc::proto::tests` → PASS.
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib commands::watch::tests` → PASS.
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --test approval --test daemon_admin` → PASS.

### T1.10 — `SocketKind::Approver` and `read_frame_blocking` [heavy]

**Files:**
- Modify: `vault/src/ipc/frame.rs`
- Test: `vault/src/ipc/frame.rs` (`mod tests`)

**Interfaces / Contracts:**
- `SocketKind { Agent, Admin, Approver }`. `check_frame_allowed(SocketKind::Approver, t)` allows only `FrameType::Control`; anything else is `ErrorCode::ProtocolViolation`.
- `pub fn read_frame_blocking<R: Read>(r: &mut R) -> PvResult<Option<Frame>>`: `Ok(None)` on clean EOF before the first header byte. Rejects `len == 0`, `len > MAX_FRAME_LEN`, an unknown type and a truncated header/body with `ErrorCode::ProtocolViolation`. No deadlines.

**Steps:**
- [ ] Write tests: `approver_socket_allows_only_control`, `read_frame_blocking_reads_control_frame`, `read_frame_blocking_clean_eof_is_none`, `read_frame_blocking_rejects_zero_len`, `read_frame_blocking_rejects_oversize`, `read_frame_blocking_rejects_unknown_type`, `read_frame_blocking_rejects_truncation`.
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib ipc::frame::tests` → expect FAIL (compile).
- [ ] Implement, and fix exhaustive `SocketKind` matches.
- [ ] Same command → PASS.

### T1.11 — `PvPaths::approver_sock` and `shim::verify_daemon_peer` [heavy]

**Files:**
- Modify: `vault/src/paths.rs`, `vault/src/shim.rs`
- Test: `vault/src/paths.rs` (tests module; create `#[cfg(test)] mod tests` if absent), `vault/src/shim.rs` (`mod tests`)

**Interfaces / Contracts:**
- `pub fn approver_sock(&self) -> PathBuf` returns `<PVAULT_HOME>/run/approver.sock` (next to `admin_sock`).
- `pub fn verify_daemon_peer(stream: &UnixStream, paths: &PvPaths, expected_exe: Option<&Path>) -> PvResult<PeerTrust>`: always enforces peer UID, pidfile lock, PID and start time (`ErrorCode::AdminSocketUntrusted`). The exe `(dev, ino)` check runs only when `expected_exe` is `Some` (`StaleBinary` on mismatch). With `None` it returns `PeerTrust::Trusted` once steps 1–4 pass.
- `verify_admin_peer(stream, paths, own_exe)` becomes a thin wrapper over `verify_daemon_peer(stream, paths, Some(own_exe))`, with unchanged behaviour.

**Steps:**
- [ ] Write tests: `approver_sock_is_under_run`, `verify_daemon_peer_rejects_foreign_listener` (mirror `verify_admin_peer_rejects_foreign_listener` with `None`).
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib approver_sock_is_under_run` → expect FAIL (compile).
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib shim::tests` → expect FAIL (compile).
- [ ] Implement.
- [ ] Both commands → PASS. `cargo test -p pentimento-agent-vault --features insecure-test-kdf --test daemon_admin` → PASS (admin peer checks unchanged).

### T1.12 — `ApproverRateLimiter` and `DaemonShared::approver_rate_limiter` [heavy]

**Files:**
- Create: `vault/src/daemon/approver.rs`
- Modify: `vault/src/daemon/mod.rs` (`pub mod approver;`, new `DaemonShared` field initialized in `DaemonShared::new`)
- Test: `vault/src/daemon/approver.rs` (`mod tests`)

**Interfaces / Contracts:**
- `pub const UNKNOWN_BUCKET: &str = "*unknown*";`
- `pub struct ApproverBucket { pub auth: admin::RateLimiter, pub resolve: admin::RateLimiter, pub block_audited_until: Option<Instant> }` (derive `Debug, Default`).
- `pub struct ApproverRateLimiter { buckets: HashMap<String, ApproverBucket> }` (derive `Debug, Default`), with:
  - `pub fn new() -> Self`
  - `pub fn bucket_name<'a>(name: &'a str, policy: Option<&GlobalPolicy>) -> &'a str`: returns `name` if `policy` lists it, else `UNKNOWN_BUCKET`.
  - `pub fn check(&self, bucket: &str, now: Instant) -> Result<(), u64>`: checks **both** trackers and returns the larger `retry_after_secs`.
  - `pub fn record_auth_failure(&mut self, bucket: &str, now: Instant) -> Option<u64>` and `pub fn record_resolve_failure(&mut self, bucket: &str, now: Instant) -> Option<u64>`.
  - `pub fn record_auth_success(&mut self, bucket: &str)`: resets `auth` only. `pub fn record_resolve_success(&mut self, bucket: &str)`: resets `resolve` only.
  - `pub fn take_block_audit(&mut self, bucket: &str, now: Instant) -> bool`: true at most once per block window; uses `block_audited_until`.
  - `pub fn prune_to(&mut self, live: &[ApproverEntry])`: keeps live names plus `UNKNOWN_BUCKET`.
  - `pub fn bucket_count(&self) -> usize`.
- `DaemonShared` gains `pub approver_rate_limiter: Mutex<ApproverRateLimiter>`. It never touches `rate_limiter`.

**Steps:**
- [ ] Write tests: `buckets_are_independent`, `auth_success_does_not_reset_resolve_tracker`, `resolve_success_does_not_reset_auth_tracker`, `check_returns_larger_retry_after`, `unknown_names_share_unknown_bucket`, `prune_retains_unknown_bucket`, `block_audit_once_per_window`, `bucket_count_never_exceeds_33` (32 live names + unknown after pruning).
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib daemon::approver::tests` → expect FAIL (compile).
- [ ] Implement the limiter and wire the field.
- [ ] Same command → PASS.

### T1.13 — Unlock epoch, `status_info_locked`, `with_unlocked` visibility, `accept_global` [heavy]

**Files:**
- Modify: `vault/src/daemon/mod.rs`, `vault/src/daemon/admin.rs`
- Test: `vault/src/daemon/mod.rs` (`mod tests`)

**Interfaces / Contracts:**
- `DaemonShared` gains `pub unlock_epoch: AtomicU64` (starts at `0`). `UnlockedState` gains `pub unlock_epoch: u64`, set at unlock (`admin.rs` ≈1026) to `shared.unlock_epoch.fetch_add(1, SeqCst) + 1`.
- `pub fn status_info_locked(&self, state: &VaultState, pending_approvals: u32) -> StatusInfo`. `status_info()` delegates to it, so the logic lives in one place.
- `admin::with_unlocked` becomes `pub(crate)` with unchanged behaviour.
- `pub(crate) fn accept_global(shared: &DaemonShared, st: &mut UnlockedState, digest: [u8; 32])` (the spec signature). It looks up the parsed global policy for `digest` in `st.policy_cache`; both callers insert it before calling. It then delegates to the unit-testable core `pub(crate) fn accept_global_digest(shared: &DaemonShared, accepted: &mut BTreeMap<String, [u8; 32]>, digest: [u8; 32], live_approvers: &[ApproverEntry])`, which:
  1. Inserts `accepted[SCOPE_GLOBAL] = digest`.
  2. Prunes `approver_rate_limiter` with `prune_to(live_approvers)` (keeping `UNKNOWN_BUCKET`).
  3. Calls `shared.approvals.revoke_approver_subscribers()` when a previous digest existed and differs.
- `accept_global` replaces the two writes in `verify_global_policy_pv` (≈323) and in `commit_policy` for the global scope (≈1480).
- In `commit_policy`, `shared.approvals.cancel_matching_scope(&scope_str)` runs **before** `accept_global`. Non-global scopes keep their plain `st.accepted.insert`.
- The lock-order doc comment (≈427-434) reads: `state` → (`rate_limiter` | `approver_rate_limiter`) → `audit`; `state` → `approvals` (leaf); the two rate limiters are never held together.

**Steps:**
- [ ] Write tests against `accept_global_digest`, using the existing `daemon::tests::shared()` fixture and a local `BTreeMap`: `accept_global_revokes_only_on_digest_change` (first accept → no revoke; same digest → no revoke; new digest → an approver receiver is disconnected and an admin receiver is not) and `accept_global_prunes_removed_approver_buckets`. Also write `status_info_locked_matches_status_info` (locked fixture state).
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib daemon::tests` → expect FAIL (compile).
- [ ] Implement.
- [ ] Same command → PASS. `cargo test -p pentimento-agent-vault --features insecure-test-kdf --test approval policy_resign_cancels_pending` → PASS (ordering preserved).

### T1.14 — Approver integration harness [heavy]

**Files:**
- Modify: `vault/Cargo.toml` (`[[test]] name = "approver"`, `path = "tests/approver.rs"`, `required-features = ["insecure-test-kdf"]`)
- Create: `vault/tests/approver.rs`

**Interfaces / Contracts (test-local helpers, adapted from `vault/tests/approval.rs`):**
- `TestRoot` (`tempdir_in("/tmp")`, prefix `pv-ar`), `pvault(&TestRoot) -> Command`, `init_fast`, `DaemonGuard`, `start_daemon`, admin `Conn`, `unlock`, `auth`, `lock`, `signing_key`, `sign_offline`, `commit_policy`, `spawn_shim`, `raw_exec`, `expect_pending`, `wait_pending`, `subscribe`, `audit_lines`, `wait_until`.
- `struct ApproverSpec { name: &'static str, key: SigningSecretKey, notify_only: bool, tools: Vec<&'static str> }` and `fn approver_key(seed_byte: u8) -> SigningSecretKey` (`from_seed(MlDsa87, [seed_byte; 32])`).
- `fn policy_text_with(exec: &Path, project: &Path, version: u64, approvers: &[ApproverSpec], timeout: Option<u64>) -> String`: emits `[[approvers]]` with `encode_signing_public_key_armored`. `timeout = None` omits `approval_timeout_secs`.
- `fn setup_with(approvers: &[ApproverSpec], timeout: Option<u64>) -> Setup`.

**Steps:**
- [ ] Add the `[[test]]` entry and the harness, plus two characterization tests that must pass on the current tree: `admin_sock_rejects_approver_hello` (a `Hello{role: Approver}` on `admin.sock` gets `protocol_violation`) and `approval_timeout_default_is_180` (a policy without `approval_timeout_secs` produces `pending_approval.timeout_secs == 180`).
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --test approver` → PASS (2 tests).
- [ ] `cargo clippy -p pentimento-agent-vault --all-targets --features insecure-test-kdf -- -D warnings` → exit 0. Add only the helpers these two tests and T1.15 need. Each later task adds its own helpers. If a helper is unused in this task, put `#[allow(dead_code)]` on that item only, and remove it in the first task that uses the helper.

### T1.15 — `approver.sock` plumbing and the hello / pre-auth state machine [heavy]

**Files:**
- Modify: `vault/src/daemon/mod.rs`, `vault/src/daemon/approver.rs`
- Test: `vault/src/daemon/mod.rs` (`mod tests`), `vault/tests/approver.rs`

**Interfaces / Contracts:**
- `pub const MAX_APPROVER_CONNS: usize = 16;` `ConnCounts` gains `approver: usize`.
- `ConnSlot` replaces `agent: Option<SocketLabel>` with `kind: SlotKind`, where `pub(crate) enum SlotKind { Admin, Approver, Agent(SocketLabel) }`. `pub(crate) fn try_approver_slot(self: &Arc<Self>) -> Option<ConnSlot>`.
- `run_daemon` binds `paths.approver_sock()` with `bind_socket` (`0600`) after `agent.sock`, spawns `pvaultd-approver-accept` through the shared `accept_loop` with label `"approver"`, and adds the path to cleanup. `remove_stale_sockets` also unlinks it.
- If `check_socket_path_len(&approver_sock)` fails: one stderr warning `pvaultd: warning: approver.sock path too long; remote approvals disabled`, then the daemon continues without it.
- `pub fn handle_approver_conn(shared: Arc<DaemonShared>, stream: UnixStream)`:
  - Frames are read with `SocketKind::Approver`. A non-Control frame → `protocol_violation`, audited with `socket: "approver"`, then close.
  - **[NEW]:** only `Hello { proto: 1, role: Approver }` → `hello_ok`. Anything else → `protocol_violation` "expected approver hello", then close.
  - **[HELLO]:** `status` → `status_reply` via `status_info_locked(&state, 0)`. `approvals_list` / `subscribe` / `approver_resolve` → `error{auth_failed}`, audit `ProtocolViolation` (`socket: "approver"`, `code: "auth_failed"`), then close. Any other message → `protocol_violation`, audited, close. `approver_auth_init` is handled in T1.16; until then it falls into "any other".
  - Audit unhealthy → every request except `hello` and `status` → `error{audit_unavailable}`.
  - Read deadlines are `IdlePolicy::Deadline` (30 s).

**Steps:**
- [ ] Write the unit test `approver_conn_cap_is_16` (mirror the admin cap test ≈1306) and the integration tests `approver_sock_rejects_admin_hello`, `pre_auth_status_reports_zero_pending`, `pre_auth_list_subscribe_resolve_get_auth_failed`, `forbidden_client_msgs_are_protocol_violation` (`secret_get`, `secret_list`, `policy_sign`, `lock`, `stop`, `approve`, `inbox_list`, `audit_tail`: each one gets `protocol_violation`, plus a `protocol_violation` audit line with `socket: "approver"`), `secret_in_frame_is_protocol_violation`, `verify_daemon_peer_without_exe_trusts_running_daemon` (calls `shim::verify_daemon_peer(&stream, &paths, None)` on `approver.sock` → `PeerTrust::Trusted`).
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --test approver` → expect FAIL (socket missing / connection refused).
- [ ] Implement.
- [ ] Same command → PASS. `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib daemon::tests` → PASS.

### T1.16 — Approver authentication [heavy]

**Files:**
- Modify: `vault/src/daemon/approver.rs`
- Test: `vault/tests/approver.rs`

**Interfaces / Contracts:**
- `struct ApproverSession { name: String, fingerprint: [u8; 16], pubkey: Arc<SigningPublicKey>, nonce_s: [u8; 32], nonce_c: [u8; 32], unlock_epoch: u64, policy_digest: [u8; 32] }`, exactly as in the spec.
- `struct PendingChallenge { name: String, nonce_s: [u8; 32], unlock_epoch: u64 }`.
- `enum ConnState { Hello, Challenged(PendingChallenge), Authed(ApproverSession) }`.
- **`approver_auth_init{name}`** follows spec §Authentication steps 1–5:
  - An invalid name → `invalid_request`, audit `ProtocolViolation` with `approver: "<invalid>"`, close.
  - Everything runs inside `admin::with_unlocked`, and the closure returns an outcome enum so `state` is released before any write.
  - `VaultLocked` → `error{vault_locked}`, connection **stays open**. `VaultChangedOnDisk` → `error{vault_locked}` + close. Other errors → `error{e.code}` + close.
  - The rate pre-check is skipped when `st.accepted` has no `SCOPE_GLOBAL`. After `verify_global_policy_pv`, the check is (re)done against `ApproverRateLimiter::bucket_name(name, Some(&policy))`.
  - The block is audited at most once per window (`take_block_audit`). Blocked → `rate_limited{retry_after_secs}` + close.
  - A policy denial → `error{policy_signature_invalid|policy_rollback}` + close.
  - Draw `nonce_s` (`random_array::<32>()`), store the `PendingChallenge` (with `st.unlock_epoch`), then reply `approver_challenge{nonce_s: hex_lower}`.
- **`approver_auth_response{nonce_c, signature}`** follows spec steps 1–6:
  - No pending challenge → `invalid_request` "no pending auth challenge" + close.
  - An epoch mismatch or a locked vault → `error{vault_locked}` + close.
  - Re-check both trackers with `ApproverRateLimiter::check`. Blocked → audit once per window (`take_block_audit`), `rate_limited{retry_after_secs}` + close.
  - Look up the key under `state`, then verify outside all locks: `pubkey.verify(&auth_message(..), APPROVER_AUTH_CTX.as_bytes(), &sig)`.
  - An unknown name, bad hex (`hex_decode::<32>`), bad Base64 (`decode_signature_b64`) or a bad signature all give the same result: `record_auth_failure`, audit `ApproverAuth` `denied` `code: "auth_failed"` (`approver` = the claimed valid name), reply `error{auth_failed, "approver authentication failed"}`, close.
  - On success, re-check epoch and digest under `with_unlocked` (EOF on mismatch), `audit_unlocked(ApproverAuth, decision "allowed", approver "<name>/<FP>", socket "approver", peer)?` (fail closed with `audit_unavailable`), `record_auth_success`, then reply `approver_auth_ok{name, fingerprint: format_fingerprint, notify_only, tools}`.
- **[CHALLENGED]:** any other message → `protocol_violation` + close.
- **[AUTHED]:** a second `approver_auth_init` → `invalid_request` "already authenticated" + close. Other non-approver messages → `protocol_violation` + close.
- Test-local helper: `fn authenticate(c: &mut ApConn, name: &str, key: &SigningSecretKey) -> AuthNonces { nonce_s: [u8; 32], nonce_c: [u8; 32] }`.

**Steps:**
- [ ] Write the integration tests:
  - `auth_while_locked_returns_vault_locked_and_stays_open`: a subsequent `status` on the same connection still answers.
  - `auth_succeeds_immediately_after_unlock`: `accepted[SCOPE_GLOBAL]` is initially empty; `approver_auth_ok` matches the policy entry; the bucket is not `*unknown*`.
  - `unknown_name_and_wrong_key_get_challenge_then_auth_failed`.
  - `five_failures_rate_limit_name_but_not_admin`: the 6th attempt → `rate_limited`; a concurrent admin `auth_response` is still accepted; a different approver name still authenticates.
  - `invalid_name_is_invalid_request_and_audited_as_invalid`.
  - `second_auth_init_after_auth_is_invalid_request`.
  - `forbidden_client_msgs_after_auth_are_protocol_violation`.
  - `auth_audit_lines_are_maced`: `approver_auth` lines carry a non-null `mac` and `approver: "<name>/<FP>"`.
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --test approver auth` → expect FAIL (assert: `protocol_violation` instead of `approver_challenge`).
- [ ] Implement.
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --test approver` → PASS.

### T1.17 — Session re-validation, post-auth status, list, subscribe and revocation [heavy]

**Files:**
- Modify: `vault/src/daemon/approver.rs`
- Test: `vault/tests/approver.rs`

**Interfaces / Contracts:**
- `fn revalidate(shared: &DaemonShared, st: &UnlockedState, s: &ApproverSession) -> Option<ApproverEntry>`, run under `state` via `admin::with_unlocked`. It returns `None` (revoked → close without reply, EOF) unless `st.unlock_epoch == s.unlock_epoch`, `st.accepted[SCOPE_GLOBAL] == s.policy_digest`, and the live policy still has `s.name` with fingerprint `s.fingerprint`. A locked or expired vault → `error{vault_locked}` + close.
- Post-auth `status`, under `state`: TTL check (`lock_state(.., TtlExpired)` if expired).
  - Locked → `status_reply{locked: true, pending_approvals: 0, …}` then close (never `error{vault_locked}`).
  - Unlocked → revalidate (EOF on revocation), then `status_info_locked(&state, pending_count_for(&entry.tools) as u32)`.
- `approvals_list`: revalidate, then `shared.approvals.snapshot()` **under `state`**, release, filter by `entry.tools` (empty = all), reply `approvals_reply{items}`.
- `subscribe`: revalidate, then `shared.approvals.subscribe_approver()` **under `state`**, release, reply the filtered `approvals_reply`, then run `fn stream_approver_events(…)`:
  - Events are filtered by `tool` (the spec table): `approval_requested`, `approval_resolved{tool, resolved_by: by.map(wire)}`, `exec_started`, `exec_finished{tool}`. `VaultLocked` → `vault_locked`, then the stream ends. Channel `Disconnected` → socket shutdown, no message.
  - The command half uses `IdlePolicy::NoIdleTimeout` and accepts `status` inline (and `approver_resolve`, wired in T1.18). Replies are written under the same writer mutex as events, in request order. Anything else → `protocol_violation`, audited, stream ends.

**Steps:**
- [ ] Write the integration tests:
  - `list_and_subscribe_scoped_to_tools`: approver `tools = ["fake"]`, policy with a second tool; approvals for the other tool never appear in the list, snapshot or stream.
  - `notify_only_can_list_and_subscribe`.
  - `post_auth_status_counts_scoped_pending`.
  - `lock_ends_stream_with_vault_locked_then_eof`.
  - `idle_sessions_rejected_after_lock_unlock`: an `[AUTHED]` connection and a `[CHALLENGED]` connection stay idle across lock → unlock with the same policy digest; the next request gets EOF / `vault_locked`.
  - `policy_resign_cancels_before_eof_and_admin_watch_survives`: the approver receives `approval_resolved{outcome: "cancelled"}` and then EOF; the admin `subscribe` keeps receiving.
  - `resign_keeping_approver_allows_reauth_removing_fails`.
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --test approver` → expect FAIL (assert on the new tests).
- [ ] Implement.
- [ ] Same command → PASS.

### T1.18 — `approver_resolve` [heavy]

**Files:**
- Modify: `vault/src/daemon/approver.rs`
- Test: `vault/tests/approver.rs`

**Interfaces / Contracts (spec §`approver_resolve` steps 1–7):**
1. Under `state`: revalidate, then copy `notify_only`, `tools`, `pubkey`, `name` and `fingerprint`, then release.
2. `notify_only` → `record_resolve_failure`, audit `ApproverResolve` `denied` `code: "invalid_request"`, reply `error{invalid_request, "approver is notify-only"}`, **close**.
3. Validate the fields: `is_valid_approval_id(id)`, `hex_decode::<32>(view_digest)`, `decode_signature_b64(signature)`. Any failure → `record_resolve_failure`, audit `denied` `auth_failed`, reply `error{auth_failed}`, close.
4. With **no locks** held: verify the signature over `decision_message(id, approve, &s.nonce_s, &s.nonce_c, &digest)` with `APPROVAL_DECISION_CTX`. Failure → same handling as step 3.
5. Under `state` again: revalidate, then `shared.approvals.resolve_if(id, approve, ResolvedBy::Approver { name, fingerprint: format_fingerprint(..) }, check)`. `check` returns `NotFound` if `tools` is non-empty and does not contain `view.tool`, and `DigestMismatch { tool }` if `approval_view_digest(view) != digest`. Release `approvals` and `state` before touching the limiter or audit.
   - `NotFound` → `error{approval_not_found, "no pending approval <ID>"}`. The connection stays open, and no failure is counted.
   - `DigestMismatch` → `record_resolve_failure`, audit `denied` `invalid_request` with `tool`, reply `error{invalid_request, "approval details do not match"}`, **close**.
6. Success → `record_resolve_success`, reply `ok`.
7. The agent thread's `approval` audit entry gets `approver: "<name>/<FP>"` (already wired in T1.8).
- The `approver_resolve` audit fields are `socket: "approver"`, `peer` and `approver: "<name>/<FP>"`.

**Steps:**
- [ ] Write the integration tests:
  - `approver_resolve_approves_and_attributes`: the exec runs, the `approval` audit entry has `approver: "<name>/<FP>"`, and the admin watch shows `resolved_by: "approver:<name>"`.
  - `wrong_view_digest_is_invalid_request_and_stays_pending`: the reply is audited with `tool`, the bucket is counted, the connection closes, and `pending_count == 1`.
  - `malformed_or_foreign_session_signature_is_auth_failed`: covers a bad Base64 signature, bad digest hex, and a signature built with the nonces of another session; each case counts a failure and closes.
  - `notify_only_resolve_is_refused_and_closes`.
  - `out_of_scope_id_is_approval_not_found`.
  - `resolve_inline_while_streaming_keeps_fifo`: `approver_resolve` on a `[STREAMING]` connection gets `ok`, then `approval_resolved` arrives in order.
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --test approver` → expect FAIL (assert).
- [ ] Implement.
- [ ] Same command → PASS. Then the full `cargo test -p pentimento-agent-vault --features insecure-test-kdf` → PASS.

### T1.19 — Approver key loading (`vault/src/approver/key.rs`) [heavy]

**Files:**
- Create: `vault/src/approver/key.rs`
- Modify: `vault/src/lib.rs` (`pub mod key;` inside `approver`)
- Test: `vault/src/approver/key.rs` (`mod tests`)

**Interfaces / Contracts:**
- `pub const APPROVER_KEY_PASSWORD_ENV: &str = "PVAULT_APPROVER_KEY_PASSWORD";`
- `pub struct KeyLoadOptions { pub password_file: Option<PathBuf>, pub env_password: Option<Zeroizing<String>>, pub allow_tty_prompt: bool }` and `impl KeyLoadOptions { pub fn from_env(password_file: Option<PathBuf>, allow_tty_prompt: bool) -> Self }`.
- `pub fn load_approver_key(path: &Path, opts: &KeyLoadOptions) -> PvResult<SigningSecretKey>`: picks the codec from the BEGIN marker.
  - `PNRS` seed → `check_private_file`, then `decode_signing_seed_armored`.
  - `PNDK` encrypted key → `check_owned_file`, then the password from `password_file` (`check_private_file`, first line), else `env_password`, else a `/dev/tty` prompt when `allow_tty_prompt` and a terminal exists, else `usage: approver key password required`.
  - Any other marker → `invalid_request: unrecognised approver key file`.
  - A key that is not ML-DSA-87 → `invalid_request: approver key must be ML-DSA-87`.
- `pub fn check_private_file(path: &Path) -> PvResult<()>`: regular file, not a symlink (`lstat`), owner == euid, `mode & 0o077 == 0`. The error names the file.
- `pub fn check_owned_file(path: &Path) -> PvResult<()>`: regular file, not a symlink, owner == euid.
- `pub fn parse_seed_hex(line: &str) -> PvResult<Zeroizing<[u8; 32]>>`: exactly 64 lowercase hex characters plus an optional single trailing `\n`, else `invalid_request: expected 64 lowercase hex characters`.
- `pub fn generate_approver_key() -> PvResult<SigningSecretKey>`: ML-DSA-87 from `getrandom::SysRng`.
- `pub fn fingerprint_of(vk: &SigningPublicKey) -> String` (`format_fingerprint(&vk.fingerprint())`).
- `pub fn write_public_key_file(path: &Path, vk: &SigningPublicKey) -> PvResult<()>` (`0644`), `pub fn write_seed_file(path: &Path, sk: &SigningSecretKey) -> PvResult<()>` (`0600`), `pub fn write_psk_file(path: &Path, sk: &SigningSecretKey, password: &str, kdf: KdfProfile) -> PvResult<()>` (`0600`). All three use `fs_io::write_atomic(.., overwrite = false)`.
- `pub fn read_new_key_password(password_stdin: bool, weak_password: bool) -> PvResult<Zeroizing<String>>`: delegates to `commands::backup::read_new_password`.

**Steps:**
- [ ] Write tests: `seed_0600_loads`, `seed_mode_0640_refused`, `seed_symlink_refused`, `psk_with_password_file_loads` (the test uses the fast test KDF profile from `pentimento-core/test-utils`), `psk_without_any_password_source_is_usage`, `unknown_marker_refused`, `non_ml_dsa_87_key_refused`, `parse_seed_hex_strict` (accepts a trailing `\n`; rejects uppercase, 63/65 characters and a trailing space), `write_files_refuse_overwrite_and_set_modes`.
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib approver::key::tests` → expect FAIL (compile).
- [ ] Implement.
- [ ] Same command → PASS.

### T1.20 — `pvault approver keygen` and `pubkey-from-seed` [heavy]

**Files:**
- Create: `vault/src/commands/approver.rs`
- Modify: `vault/src/cli.rs`, `vault/src/lib.rs` (`commands::approver`; dispatch)
- Test: `vault/tests/approver.rs`

**Interfaces / Contracts:**
- `cli.rs`: `Command::Approver { #[command(subcommand)] cmd: ApproverCmd }`, where `pub enum ApproverCmd { Keygen(ApproverKeygenArgs), PubkeyFromSeed }`. T1.21 adds `Add`, `List` and `Rm`.
- `pub struct ApproverKeygenArgs`:
  - `#[arg(long)] pub out: PathBuf`
  - `#[arg(long, conflicts_with_all = ["password_stdin", "kdf", "weak_password"])] pub no_password: bool`
  - `#[arg(long, default_value = "vault", value_parser = parse_kdf)] pub kdf: KdfId`
  - `#[arg(long)] pub weak_password: bool`
  - `#[arg(long)] pub password_stdin: bool`
- `commands::approver::run_keygen(args: &ApproverKeygenArgs) -> PvResult<()>`:
  - Writes `<PREFIX>.ppk`, then `<PREFIX>.psk` (default) or `<PREFIX>.seed` (`--no-password`). It checks that **no** target exists before writing anything.
  - Prints `fingerprint: <FP>` on stdout.
  - With `--no-password` it also prints `pvault: warning: <PREFIX>.seed is an unencrypted key; anyone who can read it can approve` on stderr.
- `commands::approver::run_pubkey_from_seed() -> PvResult<()>`: reads exactly one stdin line (`Zeroizing`), then `parse_seed_hex`. It prints the armored `.ppk` to stdout and `fingerprint: <FP>` to stderr.
- `lib.rs` dispatches `Approver { cmd: PubkeyFromSeed }` **before** `PvPaths::resolve()`, in the same style as `Shim`/`Doctor`. `Keygen` is dispatched after resolution, in the main match.

**Steps:**
- [ ] Write the integration tests `keygen_no_password_writes_modes_and_refuses_overwrite` (`.ppk` mode `0644`, `.seed` mode `0600`, warning on stderr, second run fails, existing files untouched) and `pubkey_from_seed_prints_ppk_and_fingerprint` (run with `env_clear()` except `PATH`, so it needs no `HOME`; the stdout `.ppk` decodes to `from_seed(..).public_key()`; the stderr fingerprint matches; uppercase hex → exit 1 with `invalid_request`).
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --test approver keygen_no_password` → expect FAIL (clap: unrecognized subcommand).
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --test approver pubkey_from_seed` → expect FAIL (clap: unrecognized subcommand).
- [ ] Implement.
- [ ] Both commands → PASS.

### T1.21 — `pvault approver add | list | rm` and `remove_approver_table` [heavy]

**Files:**
- Modify: `vault/src/commands/tool.rs` (visibility only), `vault/src/commands/approver.rs`, `vault/src/cli.rs`, `vault/src/lib.rs`
- Test: `vault/src/commands/approver.rs` (`mod tests`)

**Interfaces / Contracts:**
- `tool.rs`: `authed_client`, `verified_base`, `load_base`, `parse_policy`, `sign_and_report`, `scan_lines`, `Line` (with fields `text`, `top`, `header`), `is_blank_or_comment`, `parse_table` and `toml_str` become `pub(crate)`. No behaviour change.
- `ApproverCmd` gains:
  - `Add(ApproverAddArgs { name: String, #[arg(long)] pubkey: String /* PATH or "-" */, #[arg(long)] notify_only: bool, #[arg(long, value_delimiter = ',')] tools: Vec<String>, #[arg(long)] rebase_unsigned: bool })`
  - `List`
  - `Rm(ApproverRmArgs { name: String, #[arg(long)] rebase_unsigned: bool })`
- `pub(crate) fn approver_table_text(name: &str, pubkey_armored: &str, notify_only: bool, tools: &[String]) -> String`: one `[[approvers]]` table using `toml_str` and a `"""` multiline `pubkey`. `notify_only` and `tools` lines are emitted only when non-default.
- `pub fn remove_approver_table(policy_text: &str, name: &str) -> PvResult<String>`, implementing the four steps in the spec:
  - Count matches via `parse_table`: `0` → `invalid_request: approver '<NAME>' not found`; more than one → `policy_invalid`.
  - Find `[[approvers]]` headers via `scan_lines`, and parse only each body slice.
  - Remove the single block, preserving the trailing blank and comment lines the way `remove_tool_tables` does.
  - Re-parse the output; `<NAME>` still present (inline array) → `policy_invalid`.
- `run_add(paths, args)`:
  - Validate first: `<NAME>` via `is_valid_approver_name`, each `--tools` entry via `is_valid_tool_name`, and read/decode `--pubkey` (an ML-DSA-87 check via `approver_public_key` semantics).
  - Only then call `authed_client` → `load_base` → error `invalid_request: approver '<NAME>' exists` if the name is taken.
  - Append `approver_table_text`, run `parse_global_policy`, then `sign_and_report`.
- `run_list(paths)`: authenticates, loads the verified policy like `tool list`, and prints `name\tfingerprint\tnotify_only\ttools`, one line per approver.
- `run_rm(paths, args)`: validates the name, authenticates, calls `remove_approver_table`, then `sign_and_report`.

**Steps:**
- [ ] Write tests (prefix `remove_approver_table_`): `remove_approver_table_removes_only_target`, `remove_approver_table_single_quoted_and_multiline_pubkey`, `remove_approver_table_keeps_comments_and_other_tables`, `remove_approver_table_not_found_is_invalid_request`, `remove_approver_table_duplicate_is_policy_invalid`, `remove_approver_table_inline_table_is_policy_invalid`. Also write `approver_table_text_parses` (appended to a minimal valid policy, `parse_global_policy` yields the entry).
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib commands::approver::tests` → expect FAIL (compile).
- [ ] Implement.
- [ ] Same command → PASS. Then `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib commands::tool::tests` → PASS (no behaviour change).

### T1.22 — `pvault approver-stdio` relay [heavy]

**Files:**
- Modify: `vault/src/commands/approver.rs`, `vault/src/cli.rs`, `vault/src/lib.rs`
- Test: `vault/tests/approver.rs`

**Interfaces / Contracts:**
- `Command::ApproverStdio` (clap name `approver-stdio`).
- `commands::approver::run_stdio(paths: &PvPaths) -> !`. It never returns; it ends with `std::process::exit`.
  1. Connect to `paths.approver_sock()`. Failure → `pvault: daemon_unreachable: …` and exit 1.
  2. `shim::verify_daemon_peer(&stream, paths, Some(&current_exe))`. An error → `pvault: admin_socket_untrusted: …` and exit 1. `StaleBinary` → a warning, then continue.
  3. Two threads, `stdin → socket` and `socket → stdout`, each looping `read_frame_blocking` → require `FrameType::Control` → write the whole frame (and flush, for stdout). A violation prints `pvault: protocol_violation: …` and reports `1`. Clean EOF reports `0`.
  4. The first completion on the shared `mpsc` channel → flush stdout → `stream.shutdown(Shutdown::Both)` → `std::process::exit(code)` without joining.
  5. It never parses JSON and never logs frame bodies.
- Test-local helper: `fn approver_session_over<R: Read, W: Write>(r: &mut R, w: &mut W, name, key)`, which runs hello → auth → subscribe over arbitrary pipes using `write_frame` / `read_frame_blocking`.

**Steps:**
- [ ] Write the integration tests:
  - `approver_stdio_relays_full_session`: auth + subscribe + resolve through the child's stdin/stdout; the exec is approved.
  - `approver_stdio_exits_when_daemon_closes`: keep stdin open, stop the daemon or trigger a revocation; the child exits 0 within 5 s.
  - `approver_stdio_rejects_non_control_frame`: a `SecretIn` frame on stdin → exit 1, with `protocol_violation` on stderr.
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --test approver approver_stdio` → expect FAIL (unrecognized subcommand).
- [ ] Implement.
- [ ] Same command → PASS.

### T1.23 — NDJSON protocol types and golden fixture [heavy]

**Files:**
- Create: `vault/src/approver/ndjson.rs`, `vault/tests/fixtures/approver-client.ndjson`
- Modify: `vault/src/lib.rs` (`pub mod ndjson;`)
- Test: `vault/src/approver/ndjson.rs` (`mod tests`, loads the fixture with `include_str!("../../tests/fixtures/approver-client.ndjson")`)

**Interfaces / Contracts:**
- `#[serde(tag = "event", rename_all = "snake_case")] pub enum EngineEvent`:
  - `State(EngineState)`
  - `Status { locked: bool, ttl_remaining_secs: Option<u64>, pending_approvals: u32 }`
  - `Snapshot { items: Vec<ApprovalView> }`
  - `Requested { approval: ApprovalView }`
  - `Resolved { id: String, outcome: ApprovalOutcome, resolved_by: Option<String> }`: `resolved_by` is always serialized, as `null` when `None`.
  - `Result { cmd: ResultCmd, id: String, ok: bool, #[serde(default, skip_serializing_if = "Option::is_none")] code: Option<String>, #[serde(default, skip_serializing_if = "Option::is_none")] message: Option<String> }`
  - `Error { message: String }`
- `#[serde(tag = "state", rename_all = "snake_case")] pub enum EngineState`:
  - `Connecting`
  - `Locked`
  - `Ready { approver: ApproverInfo, ttl_remaining_secs: Option<u64> }`
  - `Disconnected { reason: String, retry_in_secs: u64 }`
  - `AuthFailed { reason: String, retry_in_secs: u64 }`
- `pub struct ApproverInfo { pub name: String, pub fingerprint: String, pub notify_only: bool, pub tools: Vec<String> }`.
- `#[serde(rename_all = "snake_case")] pub enum ResultCmd { Approve, Deny }`.
- `#[serde(tag = "cmd", rename_all = "snake_case", deny_unknown_fields)] pub enum NdjsonCmd`:
  - `Init { #[serde(deserialize_with = …, serialize_with = …)] seed_hex: Zeroizing<String> }`
  - `Approve { id: String }`
  - `Deny { id: String }`
  - `Reconnect`
- `pub fn event_line(ev: &EngineEvent) -> String` returns compact JSON plus `\n`.
- `pub fn parse_command(line: &str) -> Result<NdjsonCmd, EngineEvent>`. On failure it returns `EngineEvent::Error { message: "invalid command" }`.
- Fixed messages: `"first command must be init"`, `"init already received"`, `"invalid command"`.
- Fixture: one compact line per variant, in this order:
  - state `connecting`, `locked`, `ready` (with `ttl_remaining_secs: 840`), `disconnected` (`reason: "daemon_unreachable"`, `retry_in_secs: 2`), `auth_failed` (`retry_in_secs: 30`)
  - `status`, `snapshot` (one full `ApprovalView` matching the spec example), `requested`
  - `resolved` (with `"resolved_by":"approver:telegram"`), `resolved` (`"outcome":"timeout"`, `"resolved_by":null`)
  - `result` ok, `result` error (`approval_not_found`), `error`
  - commands `init` (`seed_hex` = 64 × `0`), `approve`, `deny`, `reconnect`
  - The fingerprint is `1A2B-3C4D-5E6F-7081-92A3-B4C5-D6E7-F809`.

**Steps:**
- [ ] Write the fixture and the tests `golden_lines_round_trip_byte_for_byte` (every `event` line: parse → `event_line` equals the original line; every `cmd` line: `parse_command` → re-serialize equals the original), `fixture_covers_every_variant` (the set of `event`/`state`/`cmd` tags is complete), `unknown_command_is_invalid_command` (`{"cmd":"lock"}`, `not json` and `{"cmd":"approve"}` without an `id`), `init_seed_hex_parses_into_zeroizing`.
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib approver::ndjson::tests` → expect FAIL (compile).
- [ ] Implement.
- [ ] Same command → PASS.

### T1.24 — Engine core: state machine, backoff, refusals, FIFO, flush [heavy]

**Files:**
- Create: `vault/src/approver/engine.rs`
- Modify: `vault/src/lib.rs` (`pub mod engine;`)
- Test: `vault/src/approver/engine.rs` (`mod tests`, with an in-memory fake transport)

**Interfaces / Contracts:**
- Public API (spec, final; T1.25 adds the real transports):
  - `pub enum Transport { Local { paths: PvPaths, expected_daemon_exe: Option<PathBuf> }, Ssh { target: String, remote_bin: String } }`
  - `pub struct EngineConfig { pub name: String, pub transport: Transport }`
  - `pub enum EngineCmd { Approve(String), Deny(String), Reconnect, Shutdown }`
  - `pub struct EngineHandle` with `pub fn send(&self, cmd: EngineCmd) -> PvResult<()>`
  - `pub use crate::approver::ndjson::EngineEvent;`
- Test seams (`pub(crate)`):
  - `trait EngineConn: Send { fn send(&mut self, msg: &ClientMsg) -> PvResult<()>; fn recv(&mut self, timeout: Duration) -> PvResult<Option<DaemonMsg>>; fn close(&mut self); fn last_stderr_line(&self) -> Option<String>; }`. `recv` returns `Ok(None)` on timeout and `Err` on EOF or I/O failure.
  - `trait Connector: Send { fn connect(&mut self) -> PvResult<Box<dyn EngineConn>>; }`
  - `struct EngineTiming { pub second: Duration }`: production `1 s`, tests `1 ms`. Every wait is a multiple of `second`.
  - `fn run_engine(connector: Box<dyn Connector>, name: String, key: SigningSecretKey, cmds: Receiver<EngineCmd>, events: Sender<EngineEvent>, timing: EngineTiming)`
  - `fn spawn_engine_with(connector: Box<dyn Connector>, name: String, key: SigningSecretKey, timing: EngineTiming) -> PvResult<(EngineHandle, Receiver<EngineEvent>)>`
- Constants:
  - `TRANSIENT_BACKOFF_SECS: [u64; 3] = [1, 2, 5]`, then 5.
  - `AUTH_FAILED_BACKOFF_SECS: [u64; 3] = [30, 60, 300]`, then 300.
  - `RATE_LIMITED_CLAMP: RangeInclusive<u64> = 1..=900`.
  - `LOCKED_POLL_SECS = 5`, `HEARTBEAT_INTERVAL_SECS = 30`, `HEARTBEAT_TIMEOUT_SECS = 10`, `HANDSHAKE_TIMEOUT_SECS = 30`, `JITTER_FRACTION = 0.2`.
- Pure helpers:
  - `pub(crate) enum BackoffKind { Transient, AuthFailed, RateLimited }`
  - `fn backoff_base_secs(kind: BackoffKind, attempt: u32, retry_after_secs: Option<u64>) -> u64`
  - `fn jittered(base: Duration, unit: f64) -> Duration`: `unit ∈ [0, 1)` maps to `base × (0.8 + 0.4·unit)`.
- State machine (spec diagram):
  - `CONNECTING` → `hello` → `PROBE` (`status`) → `LOCKED` (poll `status` every 5 s on the same connection) or `AUTHENTICATING` → `READY`. `READY` = `subscribe` sent and `approvals_reply` received; it emits `state: ready`, then `snapshot`.
  - `vault_locked` on `approver_auth_init` (connection open) → `LOCKED`.
  - `vault_locked` / `Error{vault_locked}` / `status_reply{locked: true}` in `READY` → immediate (0 s) reconnect.
  - EOF or an error in `LOCKED` → `BACKOFF(Transient)`.
  - `auth_failed` → `BACKOFF(AuthFailed)` (state `auth_failed`). `rate_limited` → `BACKOFF(RateLimited)` (state `disconnected`, reason `rate_limited`).
  - `Reconnect` drops the transport and resets transient backoff only.
- Pending map: `HashMap<String, ApprovalView>`. `snapshot` replaces it in full, `requested` inserts, `resolved` removes. `exec_*` messages are not forwarded.
- Local refusals for `Approve`/`Deny` emit `EngineEvent::Result { ok: false, code, message }`:
  - not `READY` → `not_ready`
  - id unknown → `approval_not_found`
  - session `notify_only` → `invalid_request`
  - `Approve` on a view where `wire::is_view_truncated` is true → `invalid_request`, `"approval details truncated"`. `Deny` is still allowed.
- Otherwise: compute the digest over the stored view, sign `decision_message` under `APPROVAL_DECISION_CTX`, send `approver_resolve`, and push to an outstanding FIFO `VecDeque<Outstanding { Resolve { cmd: ResultCmd, id: String }, Status }>`. Replies (`ok` / `error` / `status_reply`) pop in order.
- Flush on disconnect or Reconnect: every in-flight resolve → `Result { ok: false, code: "daemon_unreachable", message: "connection lost before reply" }`. Flush on lock: `code: "vault_locked"`, `message: "vault locked before reply"`.
- `EngineState::Ready.ttl_remaining_secs` comes from the most recent `PROBE`/`LOCKED` `status_reply`.
- The heartbeat in `READY` sends `status` every 30 s and emits `EngineEvent::Status` for each reply. No reply within 10 s → drop the transport, then transient backoff.

**Steps:**
- [ ] Write tests:
  - `transient_backoff_sequence`, `auth_failed_backoff_sequence`, `rate_limited_wait_clamped`, `jitter_within_twenty_percent`
  - `ready_emits_state_then_snapshot`
  - `refuses_when_not_ready`, `refuses_unknown_id`, `refuses_notify_only`, `refuses_approve_on_truncated_view_but_allows_deny`
  - `fifo_reply_matching` (two resolves and a heartbeat `status` interleaved)
  - `snapshot_replaces_pending_map`
  - `locked_eof_goes_to_transient_backoff`
  - `inflight_flushed_on_disconnect`, `inflight_flushed_on_vault_locked`
  - `vault_locked_on_auth_init_enters_locked_and_polls`
  - `heartbeat_timeout_drops_transport`
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib approver::engine::tests` → expect FAIL (compile).
- [ ] Implement.
- [ ] Same command → PASS, and stable across 5 runs: `for i in 1 2 3 4 5; do cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib approver::engine::tests || exit 1; done`.

### T1.25 — Engine transports and `pvault approver-client` [heavy]

**Files:**
- Modify: `vault/src/approver/engine.rs`, `vault/src/commands/approver.rs`, `vault/src/cli.rs`, `vault/src/lib.rs`
- Test: `vault/src/approver/engine.rs` (`mod tests`), `vault/tests/approver.rs`

**Interfaces / Contracts:**
- `pub fn spawn_engine(cfg: EngineConfig, key: SigningSecretKey) -> PvResult<(EngineHandle, std::sync::mpsc::Receiver<EngineEvent>)>` uses production `EngineTiming`.
- **Local connector:**
  - Connect to `paths.approver_sock()`, then `shim::verify_daemon_peer(&stream, &paths, expected_daemon_exe.as_deref())`. A `StaleBinary` result emits one stderr warning and continues.
  - A reader thread over `try_clone` runs `read_frame_blocking` → `mpsc`. `close()` calls `shutdown(Both)`.
- **Ssh connector:**
  - Program: `/usr/bin/ssh` if it exists, else `ssh` from `PATH`.
  - Args come from `pub(crate) fn ssh_args(target: &str, remote_bin: &str) -> Vec<String>`: `["-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=2", "--", target, remote_bin, "approver-stdio"]`.
  - Threads: a stdout reader (`read_frame_blocking` → `mpsc`) and a stderr drainer that keeps the last sanitized line (control characters stripped, ≤ 512 bytes). That line becomes the `disconnected.reason`.
  - A `protocol_violation` on the first frame → reason `"unexpected bytes on ssh stdout (check remote shell rc files)"`.
  - `close()` calls `child.kill()` and then `child.wait()`.
  - `recv_timeout` is 30 s in `CONNECTING`/`PROBE`/`AUTHENTICATING` and 10 s for heartbeats.
- `pub(crate) fn validate_ssh_target(s: &str) -> PvResult<()>`: non-empty, no leading `-`, no whitespace or control characters. `pub(crate) fn validate_remote_bin(s: &str) -> PvResult<()>`: `^[A-Za-z0-9_./~+-]+$`. Both fail with `ErrorCode::Usage`.
- `cli.rs`: `Command::ApproverClient(ApproverClientArgs)` (clap name `approver-client`), where `pub struct ApproverClientArgs`:
  - `#[arg(long)] pub name: String`
  - `#[arg(long)] pub ssh: Option<String>`
  - `#[arg(long, requires = "ssh")] pub remote_bin: Option<String>` (default `pvault`)
  - `#[arg(long, conflicts_with = "init_seed_stdin", required_unless_present = "init_seed_stdin")] pub key: Option<PathBuf>`
  - `#[arg(long, requires = "key")] pub key_password_file: Option<PathBuf>`
  - `#[arg(long)] pub init_seed_stdin: bool`
- `commands::approver::run_client(args: &ApproverClientArgs, paths: Option<&PvPaths>) -> ExitCode`:
  - Exit codes: `0` on stdin EOF (after sending `Shutdown`), `1` on a fatal error (bad key, bad `init`), `2` on a usage error (invalid name, target or remote bin).
  - The key comes from `--key` via `load_approver_key(.., KeyLoadOptions::from_env(key_password_file, true))`, or from the first stdin line `{"cmd":"init","seed_hex":…}` (`Zeroizing` → `parse_seed_hex` → `from_seed`). Any other first line → `error` event `"first command must be init"` and exit 1.
  - A later `init` → `error` `"init already received"`, then ignored.
  - Each event is printed with `event_line` and flushed.
- `lib.rs` dispatches `ApproverClient` with `ssh.is_some()` **before** `PvPaths::resolve()` (`paths = None`); otherwise it dispatches after resolution with `Some(&paths)`.

**Steps:**
- [ ] Write the unit tests `ssh_args_exact`, `ssh_target_validation`, `remote_bin_validation`, `ssh_stderr_line_sanitized_and_bounded`, and the integration test `approver_client_local_emits_ndjson_lifecycle`:
  - Run `pvault approver-client --name t --key <dir>/t.seed` (the seed is written by the test with `encode_signing_seed_armored`, mode `0600`).
  - Expect `state: ready` and `snapshot`; trigger a shim and expect `requested`.
  - Write `{"cmd":"approve","id":…}`; expect `result` `ok: true` and `resolved` with `resolved_by: "approver:t"`.
  - Close stdin; expect exit 0.
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib approver::engine::tests` and `cargo test -p pentimento-agent-vault --features insecure-test-kdf --test approver approver_client` → expect FAIL (compile / unrecognized subcommand).
- [ ] Implement.
- [ ] Both commands → PASS.

### T1.26 — `pvault doctor` approvers check, socket mode check, README (P1) [heavy]

**Files:**
- Modify: `vault/src/commands/doctor.rs`, `README.md`
- Test: `vault/src/commands/doctor.rs` (`mod tests`)

**Interfaces / Contracts:**
- `check_file_modes` also checks `paths.approver_sock()`.
- `fn check_approvers(ctx: &DoctorContext) -> Check` with name `"approvers"`, appended **last** in `collect_checks` (after `audit_generation`) and using `with_policy`:
  - `ctx.policy` is `None` → `Warn` `"skipped: no readable policy.toml"`.
  - No approvers, or only `notify_only` / tool-scoped approvers → `Ok` with an informational summary (`"<n> approver(s); none can approve every tool"`).
  - Any approver with `notify_only = false` and empty `tools` → `Warn` listing the names, plus the Mode H advice `"in Mode H prefer notify_only = true or a tools list (see README: Remote approvals)"`.
- `all_checks_emitted_in_order_and_project_manifests_mapped` expects 18 names, ending with `"approvers"`.
- `README.md`:
  - The doctor count changes from 17 to 18 (≈ line 42).
  - New `## Remote approvals` section (P1 part): what `approver.sock` is; `pvault approver keygen|add|list|rm` and `pubkey-from-seed`; `pvault approver-client` / `approver-stdio`; the Mode H vs Mode C advice table (spec §Recommended deployments); the timeout change (default 180 s, range 5..=1800); and the downgrade notes (spec Failure modes rows for downgrades).

**Steps:**
- [ ] Write tests: `approvers_check_skipped_without_policy`, `approvers_check_ok_for_scoped_or_notify_only`, `approvers_check_warns_for_unscoped_approvers`, `file_modes_includes_approver_sock`. Update the ordered-checks test to 18 names.
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf --lib commands::doctor::tests` → expect FAIL (assert).
- [ ] Implement, then edit `README.md`.
- [ ] Same command → PASS. `grep -n "Run 18 security" README.md` → one match.

### T1.G — Phase P1 gate [gate]

**Files:** none (orchestrator).

- [ ] `cargo fmt --all -- --check` → exit 0.
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings` → exit 0.
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` → exit 0.
- [ ] `cargo test` (root default members) → PASS.
- [ ] `cargo test -p pentimento-core --all-features` → PASS.
- [ ] `cargo test -p pentimento-agent-vault --features insecure-test-kdf` → PASS. This includes `--test approver` (≈ 40 tests) and all pre-existing suites.
- [ ] `CC=/bin/false cargo build -p pentimento-agent-vault` → exit 0.
- [ ] `cargo tree -p pentimento-agent-vault -e normal | grep -E ' (ureq|rustls|ring|aws-lc[a-z-]*) v' ; test $? -eq 1` → exit 0.
- [ ] `git diff --stat main -- Cargo.toml` → empty (`"telegram"` is not added in P1).
- [ ] Manual smoke (spec §Manual tests P1), in two terminals on Linux:
  1. `pvault approver keygen --out /tmp/t --no-password`, then `pvault approver add test --pubkey /tmp/t.ppk`, then `pvault unlock`.
  2. `pvault approver-client --name test --key /tmp/t.seed`.
  3. Trigger an approval-gated shim, then type `{"cmd":"approve","id":"<ID>"}`.
  4. `pvault audit tail` shows `approver_auth` `allowed` and `approval` with `approver: "test/<FP>"`.
  5. `pvault watch` shows `(by approver:test)`.
- [ ] Invariant spot-check against the tests: I1 (tree check plus the `CC=/bin/false` build), I2 (T1.15/T1.16 forbidden-message tests), I3 (T1.16 unknown name), I4 (T1.18 foreign-session signature, wrong digest), I5 (T1.17 revocation tests), I6 (T1.17 scope, T1.18 out-of-scope), I7 (T1.16 rate-limit isolation, T1.12), I8 (T1.18 attribution, T1.7), I9 (ApprovalView only; T1.17), I10 (T1.18 notify-only).

---

## Phase P2 — Telegram bridge (`telegram/` → `pvault-tg`)

> **Crate-layout note:** the spec's file list has no `telegram/src/lib.rs`, so `pvault-tg` is a bin-only crate. To keep both targets warning-free and testable:
> - (a) `telegram/src/main.rs` declares a module (`mod config;` etc.) **only once the binary uses it**.
> - (b) `telegram/tests/bridge.rs` starts with `#![allow(dead_code)]` and includes every source module with `#[path = "../src/<m>.rs"] mod <m>;` (`config`, `telegram`, `render`, `bridge`), so cross-module `crate::…` paths resolve. Unit tests inside `src/*.rs` therefore run inside the `bridge` test binary.
> - (c) The mock `MockTelegram` lives in `telegram/tests/bridge.rs`.
>
> P2 needs crates.io access to fetch `ureq` and its dependencies. If you are offline, stop and report.

### T2.1 — Workspace member, crate scaffold, config and `pvault-tg init` [heavy]

**Files:**
- Modify: `Cargo.toml` (`members = ["core", "vault", "telegram"]`; `default-members` unchanged)
- Create: `telegram/Cargo.toml`, `telegram/src/main.rs`, `telegram/src/config.rs`, `telegram/tests/bridge.rs`
- Test: `telegram/src/config.rs` (`mod tests`), `telegram/tests/bridge.rs`

**Interfaces / Contracts:**
- `telegram/Cargo.toml`:
  - `package.name = "pvault-tg"` with the workspace `version`/`edition`/`rust-version`/`license`; `[[bin]] name = "pvault-tg"`, `path = "src/main.rs"`.
  - Dependencies: `pentimento-agent-vault = { path = "../vault" }`, `pentimento-core = { path = "../core", features = ["pq-dsa"] }`, `ureq = { version = "3", default-features = false, features = ["rustls"] }`, `serde = { version = "1.0", features = ["derive"] }`, `serde_json = "1.0"`, `toml = "0.9"`, `clap = { version = "4.6", features = ["derive"] }`, `zeroize = { version = "1.9", features = ["derive"] }`.
  - `[dev-dependencies] tempfile = "3.27"` (already in `Cargo.lock`).
- `config.rs`:
  - `#[serde(deny_unknown_fields)] pub struct Config { pub allowed_user_id: i64, pub approver_name: String, pub key_file: PathBuf, #[serde(default, skip_serializing_if = "Option::is_none")] pub key_password_file: Option<PathBuf>, #[serde(default, skip_serializing_if = "Option::is_none")] pub bot_token_file: Option<PathBuf>, #[serde(default)] pub mode: Mode, #[serde(default)] pub notify_lock_events: bool }`
  - `#[serde(rename_all = "kebab-case")] pub enum Mode { Approve, #[default] NotifyOnly }`
  - `pub const BOT_TOKEN_ENV: &str = "PVAULT_TG_BOT_TOKEN";`
  - `pub fn default_config_path(xdg_config_home: Option<PathBuf>, home: Option<PathBuf>) -> PvResult<PathBuf>`: `$XDG_CONFIG_HOME/pvault-tg/config.toml`, else `~/.config/pvault-tg/config.toml`.
  - `pub fn load_config(path: &Path) -> PvResult<Config>`: `approver::key::check_private_file`, then parse, then `validate`. The error names the file.
  - `pub fn validate(cfg: &Config) -> PvResult<()>`: `allowed_user_id > 0`; `is_valid_approver_name`; `key_file` passes `check_private_file` when it is a `.seed`, else `check_owned_file`; `key_password_file` / `bot_token_file` pass `check_private_file` when present.
  - `pub fn load_bot_token(cfg: &Config, env_token: Option<String>) -> PvResult<Zeroizing<String>>`: the env var wins, else the first trimmed line of `bot_token_file`. Neither → `usage: no bot token source (set PVAULT_TG_BOT_TOKEN or bot_token_file)`.
  - `pub fn write_initial_config(path: &Path, cfg: &Config) -> PvResult<()>`: mode `0600`, no overwrite.
- `main.rs` (clap): `pvault-tg init --user-id <ID> [--name telegram] [--mode approve|notify-only] [--bot-token-file <PATH>] [--encrypted] [--config <PATH>]`. The default `--mode` is `notify-only`.
  - Create the config dir with `0700`. Write `<dir>/<name>.seed` (or `.psk` via `read_new_key_password(false, false)` + `write_psk_file` when `--encrypted`), `<dir>/<name>.ppk` and `config.toml` (`bot_token_file = "<dir>/bot.token"` unless given). Refuse to overwrite.
  - Print `fingerprint: <FP>`, `pvault approver add <name> --pubkey <dir>/<name>.ppk[ --notify-only]` and the BotFather/`chmod 600` instruction.
  - The `check` and `run` subcommands are added in T2.8.

**Steps:**
- [ ] Write the config tests (`config::tests::`): `rejects_group_or_world_readable_config`, `rejects_symlinked_files`, `rejects_unknown_keys`, `rejects_zero_user_id`, `requires_a_token_source`, `env_token_wins_over_file`, `default_mode_is_notify_only`, `default_path_prefers_xdg`. Write the integration test `init_writes_seed_ppk_config_and_refuses_overwrite` in `telegram/tests/bridge.rs` (runs `env!("CARGO_BIN_EXE_pvault-tg") init --user-id 42 --config <tmp>/config.toml`; checks the file modes and that the `.ppk` matches the `.seed`; a second run fails).
- [ ] `cargo test -p pvault-tg` → expect FAIL (compile).
- [ ] Implement.
- [ ] `cargo test -p pvault-tg` → PASS. `cargo clippy -p pvault-tg --all-targets -- -D warnings` → exit 0.
- [ ] `CC=/bin/false cargo build -p pentimento-agent-vault` → still exit 0. `cargo build` (root default members) does not compile `pvault-tg`: `cargo build -v 2>&1 | grep -c 'pvault_tg\|pvault-tg'` → `0`.

### T2.2 — Telegram Bot API client (`telegram/src/telegram.rs`) [heavy]

**Files:**
- Create: `telegram/src/telegram.rs`
- Modify: `telegram/tests/bridge.rs` (add the `#[path]` include and `MockTelegram`)
- Test: `telegram/src/telegram.rs` (`mod tests`)

**Interfaces / Contracts:**
- Types (`Serialize, Deserialize, Debug, Clone, PartialEq, Eq`; unknown fields ignored except where `extra` captures them):
  - `User { id: i64, is_bot: bool (default), username: Option<String> }`
  - `Chat { id: i64, #[serde(rename = "type")] kind: String }`
  - `MessageEntity { #[serde(rename = "type")] kind: String, offset: i64, length: i64, #[serde(flatten)] extra: BTreeMap<String, serde_json::Value> }`
  - `InlineKeyboardButton { text: String, callback_data: Option<String>, #[serde(flatten)] extra: BTreeMap<String, serde_json::Value> }`
  - `InlineKeyboardMarkup { inline_keyboard: Vec<Vec<InlineKeyboardButton>> }`
  - `Message { message_id: i64, chat: Chat, from: Option<User>, text: Option<String>, entities: Option<Vec<MessageEntity>>, reply_markup: Option<InlineKeyboardMarkup> }`
  - `CallbackQuery { id: String, from: User, message: Option<Message>, data: Option<String> }`
  - `Update { update_id: i64, message: Option<Message>, callback_query: Option<CallbackQuery> }`
- `pub enum TgError { RetryAfter(u64), NotModified, Network(String), Api { code: i64, description: String } }`. Every string has passed through `redact_token`.
- `pub trait TelegramApi: Send + Sync`:
  - `fn get_me(&self) -> Result<User, TgError>`
  - `fn get_updates(&self, offset: Option<i64>, timeout_secs: u64) -> Result<Vec<Update>, TgError>`: always sends `allowed_updates = ["message", "callback_query"]`.
  - `fn send_message(&self, chat_id: i64, html: &str, reply_markup: Option<&InlineKeyboardMarkup>) -> Result<Message, TgError>`: `parse_mode = "HTML"`.
  - `fn edit_message_text(&self, chat_id: i64, message_id: i64, html: &str) -> Result<(), TgError>`: no keyboard. A `"message is not modified"` response → `Ok(())`.
  - `fn answer_callback_query(&self, callback_query_id: &str, text: &str) -> Result<(), TgError>`
- `pub struct HttpTelegram` with `pub fn new(token: Zeroizing<String>) -> Self` (ureq + rustls). Constants: `GET_UPDATES_HTTP_TIMEOUT = 45 s`, `API_HTTP_TIMEOUT = 10 s`.
- `pub fn redact_token(s: &str) -> String` replaces every `bot<token>` URL segment with `bot<redacted>`.
- An HTTP 429 → `TgError::RetryAfter(parameters.retry_after)` (raw value; callers clamp it).

**Steps:**
- [ ] Write tests (`telegram::tests::`): `redact_token_removes_token_from_error` (a ureq-style error string that contains the full URL), `update_and_message_deserialize_entities_and_markup`, `retry_after_parsed_from_429_body`, `not_modified_maps_to_ok_variant`, `send_message_body_has_html_parse_mode_and_markup`. Use a pure `fn build_send_message_body(..) -> serde_json::Value` (no network).
- [ ] `cargo test -p pvault-tg --test bridge telegram::tests` → expect FAIL (compile).
- [ ] Implement.
- [ ] Same command → PASS. `cargo clippy -p pvault-tg --all-targets -- -D warnings` → exit 0.

### T2.3 — Card rendering (`telegram/src/render.rs`) [heavy]

**Files:**
- Create: `telegram/src/render.rs`
- Modify: `telegram/tests/bridge.rs` (`#[path]` include)
- Test: `telegram/src/render.rs` (`mod tests`)

**Interfaces / Contracts:**
- `pub struct RenderedCard { pub html: String, pub plain_text: String, pub truncated: bool }`
- `pub const PLAIN_TEXT_BUDGET_UTF16: usize = 4000;`
- `pub const TRUNCATED_NOTICE_PREFIX: &str = "✂️ truncated — approve locally with pvault approve ";`. The full line is `✂️ truncated — approve locally with pvault approve <ID> if trusted, otherwise Deny`.
- `pub fn escape_html(s: &str) -> String`: escapes `&`, `<`, `>` and `"`.
- `pub fn render_card(view: &ApprovalView, now_unix: u64) -> RenderedCard`:
  - Layout is exactly the spec example: header `🔐 pvault approval <code>ID</code>`; `tool`·`exec`; `rule`; one `argv[i]` line per token; `cwd`; `workspace`; `socket`·`peer` (`uid=… pid=… exe=…`, with absent fields shown the way `format_approval` shows them); one `secrets` line per `env_secrets` entry (`VAR ← secret`); one `config` line per digest (path, first 16 hex chars or `absent`, then ` ⚠️ CHANGED` when set); footer `⏱ expires HH:MM:SS UTC (N s)` with `N = deadline_unix.saturating_sub(now_unix)`.
  - Every dynamic value is in `<code>`. An empty argv token → `<i>(empty)</i>` / `(empty)`.
  - `truncated` is true if `wire::is_view_truncated(view)` or any bridge shortening happened. Shortening order on plain text, before escaping: argv tokens/count, `cwd`, `workspace`, `exec`, `peer.exe`, `matched_rule`, `env_secrets`, `config_digests`. A final hard cap drops or slices trailing lines on a char boundary.
  - Invariant: `plain_text.encode_utf16().count() <= 4000`.
  - When truncated, the notice line is appended.
- `pub fn keyboard(id: &str, approve_mode: bool, truncated: bool) -> Option<InlineKeyboardMarkup>`: `None` when `!approve_mode`; `[❌ Deny]` (`d:<ID>`) when truncated; `[✅ Approve] [❌ Deny]` (`a:<ID>`, `d:<ID>`) otherwise.
- `pub fn parse_callback_data(data: &str) -> Option<(bool, String)>`: `a:`/`d:` plus `is_valid_approval_id`.
- `pub fn final_status_line(outcome: ApprovalOutcome, resolved_by: Option<&str>) -> String`: `✅ Approved by <who>`, `❌ Denied by <who>`, `⏱ Timed out`, `🚫 Cancelled`. `<who>` is the name after `approver:`, or `admin (pvault)` for `"admin"`.
- `pub const NO_LONGER_PENDING: &str = "⚪ no longer pending";`
- `pub fn render_closed(view: &ApprovalView, status_line: &str, now_unix: u64) -> String` returns `render_card(..).html + "\n" + escape_html(status_line)`.

**Steps:**
- [ ] Write tests (`render::tests::`): `escapes_html_specials`, `renders_every_view_field`, `empty_argv_token_renders_italic_empty`, `dotted_secret_inside_code` (`api.dev`), `config_digests_absent_and_changed`, `daemon_truncated_view_sets_truncated_and_notice`, `utf16_budget_hard_cap_with_emoji_and_max_fields` (256-scalar emoji/CJK fields on every line, many `env_secrets` → `encode_utf16().count() <= 4000`, the HTML is well-formed (every `<code>` is closed), `truncated == true`), `keyboard_variants`, `parse_callback_data_strict`, `final_status_lines`.
- [ ] `cargo test -p pvault-tg --test bridge render::tests` → expect FAIL (compile).
- [ ] Implement.
- [ ] Same command → PASS.

### T2.4 — Bridge foundations: types, authorization, outbound queue [heavy]

**Files:**
- Create: `telegram/src/bridge.rs`
- Modify: `telegram/tests/bridge.rs`
- Test: `telegram/tests/bridge.rs`

**Interfaces / Contracts:**
- `pub struct SentCard { pub expected_plain_text: String, pub expected_entities: Vec<MessageEntity>, pub expected_reply_markup: Option<InlineKeyboardMarkup> }`
- `pub struct SentMessage { pub approval_id: String, pub message_id: i64, pub card: SentCard }`
- `pub struct CardState { pub view: ApprovalView, pub truncated: bool, pub messages: HashMap<i64, SentCard> }`
- `pub struct PendingCallback { pub callback_query_id: String, pub approve: bool, pub deadline: Instant }`
- `pub enum CoordinatorMsg { Engine(EngineEvent), Update(Update), Sent(SentMessage) }`
- `pub enum OutboundJob { SendCard { approval_id: String, rendered: RenderedCard, reply_markup: Option<InlineKeyboardMarkup> }, SendText { html: String }, EditText { message_id: i64, html: String }, AnswerCallback { callback_query_id: String, text: String } }`
- `pub type Sleeper = Arc<dyn Fn(Duration) + Send + Sync>;`
- Constants: `pub const OUTBOUND_CAP: usize = 128;`, `pub const ALLOWED_ENTITY_TYPES: [&str; 3] = ["bold", "code", "italic"];`, `pub const OUTBOUND_RETRY_SECS: [u64; 4] = [1, 2, 5, 30];`
- `pub struct OutboundQueue` (cloneable, `Arc<(Mutex<..>, Condvar)>`). `AnswerCallback` jobs go to a priority deque; other jobs go to a normal deque capped at `OUTBOUND_CAP`.
  - `pub fn new() -> Self`
  - `pub fn push(&self, job: OutboundJob) -> bool`: `false` when the normal deque is full (the job is dropped with a warning).
  - `pub fn process_next(&self, api: &dyn TelegramApi, chat_id: i64, coord_tx: &Sender<CoordinatorMsg>, sleep: &Sleeper, wait: Duration) -> bool`
  - `pub fn len(&self) -> usize`
- `process_next` for `SendCard`: after `send_message`, verify `message.text == Some(rendered.plain_text)`, `message.reply_markup == reply_markup`, and that every entity kind is in `ALLOWED_ENTITY_TYPES`. On success send `CoordinatorMsg::Sent(SentMessage { approval_id, message_id, card: SentCard { expected_plain_text: rendered.plain_text, expected_entities: message.entities.unwrap_or_default(), expected_reply_markup: reply_markup } })`. On a mismatch, log a warning and send nothing.
- Retry handling: `RetryAfter(s)` → `sleep(s.clamp(1, 60))`, then retry. `Network` errors → retry per `OUTBOUND_RETRY_SECS`, then drop with a warning. Other errors → drop with a warning.
- `pub fn authorize_update(update: &Update, allowed_user_id: i64) -> bool`: `from.id == allowed_user_id`, and the chat `id == allowed_user_id` with `type == "private"`. This applies to both `message` and `callback_query.message`.

**Steps:**
- [ ] Write tests: `unauthorized_user_or_chat_makes_no_api_call` (the coordinator drops it; the mock records zero calls; this uses `authorize_update` until T2.5 wires the coordinator), `outbound_answer_callback_has_priority`, `outbound_cap_128_drops_excess`, `send_card_rejects_unexpected_entity_types`, `overlapping_send_cards_pair_by_message_id`, `retry_after_is_clamped_and_retried`.
- [ ] `cargo test -p pvault-tg --test bridge` → expect FAIL (compile).
- [ ] Implement.
- [ ] Same command → PASS.

### T2.5 — Coordinator card lifecycle [heavy]

**Files:**
- Modify: `telegram/src/bridge.rs`, `telegram/tests/bridge.rs`
- Test: `telegram/tests/bridge.rs`

**Interfaces / Contracts:**
- `pub trait EngineSink: Send { fn send(&self, cmd: EngineCmd) -> PvResult<()>; }`, implemented for `EngineHandle`. Tests use a recording sink.
- `pub struct BridgeSettings { pub allowed_user_id: i64, pub mode: Mode, pub notify_lock_events: bool }`
- `pub struct Coordinator<E: EngineSink>` with fields `cards: HashMap<String, CardState>`, `recently_resolved: VecDeque<(String, String)>` (cap `RECENTLY_RESOLVED_CAP = 128`), `pending_callbacks: HashMap<String, PendingCallback>`, plus engine state, session `ApproverInfo` and TTL.
- `impl Coordinator`:
  - `pub fn new(settings: BridgeSettings, engine: E, outbound: OutboundQueue) -> Self`
  - `pub fn handle(&mut self, msg: CoordinatorMsg, now: Instant, now_unix: u64)`
  - `pub fn tick(&mut self, now: Instant)`
- `fn approve_mode(&self) -> bool` = `settings.mode == Mode::Approve && !session.notify_only`. The first time `Mode::Approve` meets `notify_only == true`, it logs one warning.
- The lifecycle follows the spec diagram:
  - `requested`, or a `snapshot` id not in `cards` → insert a `CardState` and push `SendCard` with `keyboard(id, approve_mode, truncated)`.
  - `Sent` → insert into `card.messages`, or, if the id is in `recently_resolved`, push an `EditText` with the final status.
  - `resolved` → push an `EditText` (`render_closed`) for every message, record it in `recently_resolved`, remove the card.
  - A snapshot that lacks a known id → close it as `NO_LONGER_PENDING`.

**Steps:**
- [ ] Write the tests:
  - `requested_card_renders_every_field_with_both_buttons`
  - `truncated_card_has_deny_only` (both a daemon `…(+N bytes)` case and a bridge-budget case)
  - `notify_only_mode_and_session_have_no_keyboard` (config `notify-only`, and config `approve` with `ApproverInfo.notify_only = true`, which logs one warning)
  - `resolved_edits_every_message_and_removes_keyboard`
  - `late_sent_message_after_resolved_is_edited`
  - `reconnect_snapshot_closes_vanished_and_opens_new`
- [ ] `cargo test -p pvault-tg --test bridge` → expect FAIL (compile).
- [ ] Implement.
- [ ] Same command → PASS.

### T2.6 — Callback handling (tamper checks, race handling, deadline) [heavy]

**Files:**
- Modify: `telegram/src/bridge.rs`, `telegram/tests/bridge.rs`
- Test: `telegram/tests/bridge.rs`

**Interfaces / Contracts:**
- `pub const CALLBACK_ANSWER_DEADLINE: Duration = Duration::from_secs(10);`
- Callback processing, in order:
  1. `authorize_update`, else silent drop.
  2. Not `approve_mode` → silent drop.
  3. `parse_callback_data`, else silent drop.
  4. The card exists and `callback_query.message.message_id ∈ card.messages`, else silent drop.
  5. `a:` on a truncated card → answer `⚠️ truncated — review locally`.
  6. `message.text == Some(sent.expected_plain_text)`, `message.entities.unwrap_or_default() == sent.expected_entities` and `message.reply_markup == sent.expected_reply_markup`. Otherwise (including a missing `text`): warn, answer `⚠️ card was modified — re-sending`, then push a fresh `SendCard`.
  7. Id already in `pending_callbacks` → answer `⏳ already in progress`.
  8. Otherwise send `EngineCmd::Approve(id)` / `Deny(id)` and insert a `PendingCallback { deadline: now + 10 s }`.
- Each callback is answered exactly once:
  - `Result` first → `✅ approved` / `❌ denied` / `⚠️ not pending` (`approval_not_found`) / `⚠️ <code>`.
  - `Resolved` first → `✅ approved` / `❌ denied` / `⏱ timed out` / `🚫 cancelled`, and the trailing `Result` is a no-op.
  - Deadline → `⏳ sent`. A later `Result` with `ok: false` → `SendText` with `⚠️ <id>: <code>`.

**Steps:**
- [ ] Write the tests:
  - `callback_on_untracked_message_is_dropped`
  - `tampered_text_entities_or_markup_refused_and_resent` (three cases: edited text, an injected `spoiler`/`text_link` entity, and a swapped `"❌ Deny"` label on `a:<ID>`)
  - `truncated_card_refuses_approve_callback`
  - `notify_only_ignores_callbacks`
  - `tap_answers_once_result_first`, `tap_answers_once_resolved_first`
  - `duplicate_tap_gets_already_in_progress`
  - `callback_deadline_answers_sent_and_posts_late_error`
  - `pending_resend_pairs_each_message_without_false_tamper`: two cards for the same id with different countdowns; a tap on the older message is accepted.
- [ ] `cargo test -p pvault-tg --test bridge` → expect FAIL (assert).
- [ ] Implement.
- [ ] Same command → PASS.

### T2.7 — Chat commands, lock events, startup drain and poller [heavy]

**Files:**
- Modify: `telegram/src/bridge.rs`, `telegram/tests/bridge.rs`
- Test: `telegram/tests/bridge.rs`

**Interfaces / Contracts:**
- Chat commands (authorized private messages only):
  - `/status` → engine state, TTL, visible pending count, approver name and effective mode.
  - `/pending` → `SendCard` for every open card. Each `message_id → SentCard` is added to `card.messages`.
  - `/start` → short help text.
  - Other text is ignored.
- `notify_lock_events = true`: the engine transitions to `locked` and to `ready` push `🔒 vault locked` / `🔓 vault unlocked`.
- `pub const DRAIN_BACKOFF_SECS: [u64; 4] = [1, 2, 5, 30];`
- `pub fn drain_stale_updates(api: &dyn TelegramApi, sleep: &Sleeper) -> Option<i64>`: retries `get_updates(Some(-1), 0)` until it succeeds. Non-empty → `Some(last_update_id + 1)`. `[]` → `None`.
- `pub fn spawn_poller(api: Arc<dyn TelegramApi>, offset: Option<i64>, coord_tx: Sender<CoordinatorMsg>, sleep: Sleeper) -> JoinHandle<()>`:
  - Loops `get_updates(offset, 30)`, forwarding each update and advancing `offset = update_id + 1`.
  - `RetryAfter` → `clamp(1, 60)`. Network errors → 1, 2, 5, 30 s, then 30 s steady; reset after a success.
- `pub fn run_coordinator<E: EngineSink>(coord: Coordinator<E>, rx: Receiver<CoordinatorMsg>)`: a single `recv_timeout` loop (≤ 1 s) that calls `tick`.

**Steps:**
- [ ] Write the tests: `status_pending_start_commands`, `lock_events_notify_when_enabled`, `lock_events_silent_by_default`, `startup_drain_retries_and_handles_empty` (the mock returns `Network` twice, then `[]` → `None`; a second scenario returns `[u5, u9]` → `Some(10)`; the updates are never forwarded), `poller_advances_offset`.
- [ ] `cargo test -p pvault-tg --test bridge` → expect FAIL (compile).
- [ ] Implement.
- [ ] Same command → PASS.

### T2.8 — `pvault-tg check` and `pvault-tg run` [heavy]

**Files:**
- Modify: `telegram/src/main.rs`
- Test: `telegram/tests/bridge.rs`

**Interfaces / Contracts:**
- `main.rs` now declares `mod bridge; mod render; mod telegram;` (plus `config`).
- `pvault-tg check [--config <PATH>]` checks, in order, printing one line per check (`ok <name>` / `FAIL <name>: <reason>`):
  - `config`: `load_config`
  - `bot_token`: `load_bot_token(&cfg, env::var(BOT_TOKEN_ENV).ok())`
  - `key`: `load_approver_key(&cfg.key_file, &KeyLoadOptions::from_env(cfg.key_password_file.clone(), false))`
  - `telegram`: `HttpTelegram::get_me`
  - `daemon`: connect to `approver.sock` with `verify_daemon_peer(.., None)`. This check is skipped (`ok daemon (locked)`) when `status_reply.locked`; otherwise it authenticates once through the engine (`ready` within 30 s).
  - Exit 0 when every check passes, else 1.
- `pvault-tg run [--config <PATH>]`:
  - Load the config and key (never prompt), then `HttpTelegram::new(token)`, then `drain_stale_updates`.
  - `spawn_engine(EngineConfig { name: cfg.approver_name, transport: Transport::Local { paths: PvPaths::resolve()?, expected_daemon_exe: None } }, key)`.
  - A forwarder thread converts `EngineEvent` → `CoordinatorMsg::Engine`. Start the outbound worker thread (loops `process_next`), then `spawn_poller`, then `run_coordinator` on the main thread.
  - No custom signal handler: the default SIGTERM disposition terminates the process.
  - Logs go to stderr and never contain the token, the key or argv.

**Steps:**
- [ ] Write the integration test `check_fails_cleanly_on_bad_config_modes` (runs the binary with a `0644` config → exit 1 with a `FAIL config` line naming the file; no network). Also write `run_refuses_missing_token_source` (exit 1, a `usage:` message, no prompt, stdin closed).
- [ ] `cargo test -p pvault-tg --test bridge check_fails_cleanly_on_bad_config_modes` → expect FAIL (unrecognized subcommand).
- [ ] `cargo test -p pvault-tg --test bridge run_refuses_missing_token_source` → expect FAIL (unrecognized subcommand).
- [ ] Implement.
- [ ] `cargo test -p pvault-tg` → PASS. `cargo clippy -p pvault-tg -- -D warnings` and `cargo clippy -p pvault-tg --all-targets -- -D warnings` → exit 0.

### T2.9 — systemd unit and README Telegram section [heavy]

**Files:**
- Create: `docs/systemd/pvault-tg.service` (exact content from the spec §systemd unit)
- Modify: `README.md`

**Interfaces / Contracts:**
- The unit is byte-for-byte the spec block: `ExecStart=%h/.cargo/bin/pvault-tg run`, `Restart=always`, `RestartSec=5`, `UMask=0077`, `NoNewPrivileges=yes`, the commented `EnvironmentFile`, and `WantedBy=default.target`.
- The README `## Remote approvals` gains a `### Telegram bridge (pvault-tg)` section covering:
  - Setup with BotFather → `pvault-tg init --user-id <id>` → `pvault approver add … [--notify-only]` → save the token to `bot.token` with `chmod 600` → `pvault-tg check`.
  - `cargo install --path telegram`.
  - `systemctl --user enable --now pvault-tg` and `loginctl enable-linger $USER`.
  - Mode H → `notify-only` + `notify_only = true`. Mode C → `approve` scoped with `tools`.
  - Privacy note: Telegram servers see argv, cwd and secret names (never values); bot chats are not end-to-end encrypted; rotate a leaked token in BotFather; enable 2FA.

**Steps:**
- [ ] Create the unit file. Verify with `diff <(sed -n '/^\[Unit\]/,/^WantedBy=default.target/p' plans/2026-12-10-remote-approvals/spec.md) docs/systemd/pvault-tg.service` → no output.
- [ ] Optional, if available: `systemd-analyze verify --user docs/systemd/pvault-tg.service` (warnings about a missing binary are acceptable).
- [ ] Edit the README. `grep -n "pvault-tg init\|enable-linger\|notify-only" README.md` → matches present.

### T2.G — Phase P2 gate [gate]

**Files:** none (orchestrator).

- [ ] Every T1.G command passes again (fmt, both clippy runs, `cargo test`, `cargo test -p pentimento-core --all-features`, `cargo test -p pentimento-agent-vault --features insecure-test-kdf`, `CC=/bin/false cargo build -p pentimento-agent-vault`, and the `cargo tree` check).
- [ ] `cargo test -p pvault-tg` → PASS.
- [ ] `cargo clippy -p pvault-tg -- -D warnings` → exit 0.
- [ ] `grep -A3 '^default-members' Cargo.toml` → lists only `"core"` and `"vault"`.
- [ ] Live bot smoke (spec §Manual tests P2). Look up the bot token with `sec find telegram` / `sec find pvault-tg` first, and ask the user only if it is absent.
  1. Approve and deny from the phone.
  2. Resolve from `pvault watch`; the card updates.
  3. Lock the vault; the cards turn `🚫 Cancelled`.
  4. Restart the service; old buttons do nothing.
  5. A `notify-only` run shows no buttons.

---

## Phase P3 — macOS menu bar app (`macos/` → `PvaultMenuBar.app`) and README

> **Host note:** T3.2–T3.7 must be compiled and verified on a macOS 13+ host with Xcode 15 / Swift 5.9+. On Linux only T3.1 and the static checks (`bash -n`) can run. The orchestrator must run T3.G on macOS. Swift never computes `view_digest` and never signs; it only drives `Contents/MacOS/pvault approver-client` over NDJSON.

### T3.1 — Shared NDJSON fixture and byte-identity test [heavy]

**Files:**
- Create: `macos/Tests/PvaultMenuBarTests/Fixtures/approver-client.ndjson` (a byte copy of `vault/tests/fixtures/approver-client.ndjson`)
- Modify: `vault/tests/approver.rs`
- Test: `vault/tests/approver.rs`

**Interfaces / Contracts:**
- The test `swift_fixture_matches_golden_ndjson` reads both files via `env!("CARGO_MANIFEST_DIR")` (`../macos/Tests/PvaultMenuBarTests/Fixtures/approver-client.ndjson` and `tests/fixtures/approver-client.ndjson`) and asserts byte equality.

**Steps:**
- [ ] Write the test. `cargo test -p pentimento-agent-vault --features insecure-test-kdf --test approver swift_fixture_matches_golden_ndjson` → expect FAIL (file not found).
- [ ] `mkdir -p macos/Tests/PvaultMenuBarTests/Fixtures && cp vault/tests/fixtures/approver-client.ndjson macos/Tests/PvaultMenuBarTests/Fixtures/approver-client.ndjson`.
- [ ] Same test command → PASS.

### T3.2 — Swift package, Info.plist, entry point, Codable models and decoding tests [heavy]

**Files:**
- Create: `macos/Package.swift`, `macos/Resources/Info.plist`, `macos/Sources/PvaultMenuBar/App.swift`, `macos/Sources/PvaultMenuBar/Models.swift`, `macos/Tests/PvaultMenuBarTests/EventDecodingTests.swift`
- Test: `macos/Tests/PvaultMenuBarTests/EventDecodingTests.swift`

**Interfaces / Contracts:**
- `Package.swift`:
  - `// swift-tools-version:5.9`, `platforms: [.macOS(.v13)]`.
  - `.executableTarget(name: "PvaultMenuBar", path: "Sources/PvaultMenuBar", exclude: [], resources: [])`. `Info.plist` stays outside `Sources` and is copied by `build-app.sh`.
  - `.testTarget(name: "PvaultMenuBarTests", dependencies: ["PvaultMenuBar"], resources: [.copy("Fixtures")])`.
- `App.swift` (first version): `@main final class AppDelegate: NSObject, NSApplicationDelegate`. `applicationDidFinishLaunching` sets `.accessory` activation and creates the `NSStatusItem` with the gray `lock.shield` icon (the "unconfigured" state). T3.6 extends this same class.
- `Info.plist`: `CFBundleIdentifier = com.pentimento.pvault-mac`, `CFBundleName = PvaultMenuBar`, `CFBundleExecutable = PvaultMenuBar`, `CFBundlePackageType = APPL`, `CFBundleShortVersionString = 0.1.0`, `CFBundleVersion = 1`, `LSUIElement = true`, `LSMinimumSystemVersion = 13.0`. No sandbox entitlements.
- `Models.swift` (Codable mirrors of the Rust wire names, decoded with snake_case keys):
  - `struct ApprovalView` (`id`, `tool`, `exec`, `argv`, `envSecrets: [EnvSecretRef]`, `cwd`, `workspace`, `socket`, `peer: PeerView`, `matchedRule`, `configDigests: [ConfigDigestView]`, `createdUnix: UInt64`, `deadlineUnix: UInt64`) with `var isDaemonTruncated: Bool`. It uses the same field set and `…(+<digits> bytes)` suffix as `wire::is_view_truncated`.
  - `struct ApproverInfo { name, fingerprint, notifyOnly, tools }`
  - `enum EngineState { connecting, locked, ready(ApproverInfo, ttlRemainingSecs: UInt64?), disconnected(reason: String, retryInSecs: UInt64), authFailed(reason: String, retryInSecs: UInt64) }`
  - `enum ApprovalOutcome: String { approved, denied, timeout, cancelled }`
  - `enum EngineEvent: Decodable { state(EngineState), status(locked: Bool, ttlRemainingSecs: UInt64?, pendingApprovals: UInt32), snapshot([ApprovalView]), requested(ApprovalView), resolved(id: String, outcome: ApprovalOutcome, resolvedBy: String?), result(cmd: String, id: String, ok: Bool, code: String?, message: String?), error(message: String) }`, keyed on `"event"`/`"state"`.
  - `enum EngineCmd: Codable { initSeed(seedHex: String), approve(id: String), deny(id: String), reconnect }`, keyed on `"cmd"` with wire values `init|approve|deny|reconnect`.
  - Validators: `enum Validation { static func isValidApproverName(_:) -> Bool /* ^[a-z0-9][a-z0-9_-]{0,63}$ */; static func isValidRemoteBin(_:) -> Bool /* ^[A-Za-z0-9_./~+-]+$ */; static func isValidSSHTarget(_:) -> Bool /* non-empty, no leading '-', no whitespace/control */ }`.

**Steps:**
- [ ] Write `EventDecodingTests`:
  - `testDecodesEveryEventLine` (every `"event"` line in `Bundle.module.url(forResource: "Fixtures/approver-client", withExtension: "ndjson")` decodes into `EngineEvent`)
  - `testDecodesEveryCmdLine` (every `"cmd"` line decodes into `EngineCmd`)
  - `testFixtureCoversAllVariants`
  - `testDaemonTruncationDetection`
  - `testValidators`
- [ ] On macOS: `swift test --package-path macos` → expect FAIL (compile: missing types).
- [ ] Implement `Package.swift`, `Info.plist`, the first `App.swift` and `Models.swift`.
- [ ] `swift test --package-path macos` → PASS. `plutil -lint macos/Resources/Info.plist` → OK.

### T3.3 — Settings and Keychain seed store [heavy]

**Files:**
- Create: `macos/Sources/PvaultMenuBar/Settings.swift`, `macos/Sources/PvaultMenuBar/KeychainStore.swift`

**Interfaces / Contracts:**
- `final class AppSettings: ObservableObject` backed by `UserDefaults.standard` (never a suite named after the bundle id):
  - `sshTarget: String = ""`, `remoteBin: String = "pvault"`, `approverName: String = "macbook"`, `requireTouchID: Bool = false`, `launchAtLogin: Bool = false`.
  - `launchAtLogin` toggles `SMAppService.mainApp.register()` / `unregister()`.
  - `var isEngineConfigValid: Bool` uses the `Validation` helpers.
  - `let engineConfigChanged: PassthroughSubject<Void, Never>` fires on changes to `sshTarget`, `remoteBin` or `approverName`.
- `actor KeychainStore`:
  - Constants: `service = "com.pentimento.pvault-mac"`, `account = "approver-seed"`.
  - `enum LoadResult { seed([UInt8]), keychainLocked, keyError(OSStatus) }`
  - `func loadOrCreate(userInteractionAllowed: Bool) -> LoadResult`:
    - Uses `kSecClassGenericPassword` with `kSecAttrSynchronizable = false` and no `kSecUseDataProtectionKeychain`, `kSecAttrAccessible` or `kSecUseAuthenticationContext`.
    - Save the flag with `SecKeychainGetUserInteractionAllowed`, set it with `SecKeychainSetUserInteractionAllowed(userInteractionAllowed)`, and restore it afterwards.
    - `errSecItemNotFound` → `SecRandomCopyBytes(32)` → `SecItemAdd` → `.seed`.
    - `-25308` / `-25315` → `.keychainLocked`.
    - Any other status, or a length ≠ 32 → `.keyError(status)`. It never regenerates and never overwrites.
  - `func reset() -> OSStatus` runs `SecItemDelete`.

**Steps:**
- [ ] On macOS: `swift build --package-path macos` → PASS. `swift test --package-path macos` → still PASS.
- [ ] Manual check (macOS): a first run creates the item (`security find-generic-password -s com.pentimento.pvault-mac -a approver-seed` finds it); a second run returns the same seed.

### T3.4 — Engine process manager [heavy]

**Files:**
- Create: `macos/Sources/PvaultMenuBar/Engine.swift`

**Interfaces / Contracts:**
- `@MainActor final class EngineController: ObservableObject`:
  - Published state: `state: EngineState?`, `pending: [String: ApprovalView]`, `history: [ResolvedRecord]` (last 10, with outcome and `resolvedBy`), `status: (locked: Bool, ttl: UInt64?)?`, `stderrTail: [String]` (last 50 lines), `approver: ApproverInfo?`.
  - `func start(seed: [UInt8], settings: AppSettings)`, `func stop()`, `func send(_ cmd: EngineCmd)`, `func reconnect()`.
  - Executable: `Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/pvault")`. Arguments: `["approver-client", "--ssh", sshTarget, "--remote-bin", remoteBin, "--name", approverName, "--init-seed-stdin"]`.
  - Not started unless `settings.isEngineConfigValid`.
  - The seed is hex-encoded into a `[UInt8]` buffer, the `{"cmd":"init","seed_hex":"…"}` line is written to stdin, and both buffers are overwritten with zeros.
  - Stdout is read line by line into `EngineEvent`. The `snapshot` event replaces `pending` in full; `requested` inserts; `resolved` removes the entry and appends to `history`.
  - Restart after exit with backoff `[1, 2, 5, 30]` s; a `ready` event resets it.
  - `NSWorkspace.didWakeNotification` → `reconnect()`.
  - Delegate hooks: `onRequested(ApprovalView)`, `onResolved(String)`, `onSnapshot(Set<String>)`, `onResult(...)`.

**Steps:**
- [ ] On macOS: `swift build --package-path macos` → PASS. `swift test --package-path macos` → PASS.

### T3.5 — Notifications and Touch ID gate [heavy]

**Files:**
- Create: `macos/Sources/PvaultMenuBar/Notifications.swift`, `macos/Sources/PvaultMenuBar/TouchID.swift`

**Interfaces / Contracts:**
- `final class NotificationManager: NSObject, UNUserNotificationCenterDelegate`:
  - Category `PVAULT_APPROVAL` with actions `REVIEW` ("Inspect & Approve", `.foreground`) and `DENY` ("Deny", `.destructive`). There is no Approve action.
  - `requestPermission()` asks for alert and sound.
  - `post(view:, notifyOnly:)`: identifier = approval id; title `pvault · <tool>`; subtitle = `<tool>` plus the argv tokens before the first `-`-prefixed token, ≤ 60 characters (mirrors `notification_text`); body `ID <id> · <cwd basename> · <N>s left`. No `categoryIdentifier` when `notifyOnly`.
  - `remove(ids:)` removes both delivered and pending notifications. `reconcile(snapshotIds:)` removes everything absent from the snapshot.
  - Callbacks: `onReview(id)` (activates the app and opens the popover on that card), `onDeny(id)`.
- `enum TouchIDGate { static func authorize(tool: String, id: String) async -> Result<Void, TouchIDError> }`:
  - Calls `NSApp.activate(ignoringOtherApps: true)`, then `LAContext().evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: "Approve <tool> <id>")`.
  - If `canEvaluatePolicy` fails → `.unavailable` with the message `Touch ID unavailable — disable the setting to approve`. It never falls back to the password.

**Steps:**
- [ ] On macOS: `swift build --package-path macos` → PASS. `swift test --package-path macos` → PASS.

### T3.6 — Status item flows, popover and views [heavy]

**Files:**
- Create: `macos/Sources/PvaultMenuBar/Views/PopoverView.swift`, `macos/Sources/PvaultMenuBar/Views/ApprovalCard.swift`, `macos/Sources/PvaultMenuBar/Views/SettingsView.swift`, `macos/Sources/PvaultMenuBar/Views/OnboardingView.swift`
- Modify: `macos/Sources/PvaultMenuBar/App.swift`

**Interfaces / Contracts:**
- The `AppDelegate` from T3.2 now owns the `NSStatusItem` and the `NSPopover`, and wires `AppSettings`, `KeychainStore`, `EngineController`, `NotificationManager` and `TouchIDGate`. Status icons:
  - `lock.shield` (gray) for connecting, disconnected, auth_failed, locked, key error and unconfigured.
  - `checkmark.shield` (green) for ready with 0 pending.
  - `exclamationmark.shield.fill` (orange) with the title `N` for ready with N pending.
- Key flow per the spec diagram:
  - `KeychainStore.loadOrCreate(userInteractionAllowed: false)` on background restarts, and `true` on the manual Retry.
  - `.keychainLocked` → pause, then retry on `DistributedNotificationCenter.default()` `"com.apple.screenIsUnlocked"` and on `NSWorkspace.didWakeNotification`.
  - `.keyError` → "Keychain error <status>" with Retry.
  - The `.ppk` and fingerprint come from running `Contents/MacOS/pvault approver pubkey-from-seed` with the seed hex on stdin (the buffer is zeroed afterwards).
- `OnboardingView`:
  - Validates `approverName` before interpolating it.
  - Shows the armored `.ppk`, the fingerprint and a Copy button, plus the `pvault approver add <name> --pubkey - <<'EOF' … EOF` snippet.
  - Shows "Configure SSH settings" when the config is invalid.
- `ApprovalCard`:
  - Every dynamic field is shown via `Text(verbatim:)`: countdown, `tool`, `exec`, `matched_rule`, numbered `argv[i]` rows, `cwd`, `workspace`, `socket`, `peer` (`uid`, `pid`, `exe`), env secret names, and every `config_digests` entry (path, 16 hex characters or `absent`, a prominent `CHANGED`).
  - Approve and Deny buttons are hidden when `notify_only`.
  - `isDaemonTruncated` disables Approve with the note `Details truncated by daemon — approve locally with pvault approve <ID> if trusted, otherwise Deny`.
  - With `requireTouchID`, Approve goes through `TouchIDGate.authorize` first. Deny never needs Touch ID.
- `PopoverView`: a status bar (SSH target, engine state, locked/unlocked + TTL, Reconnect), the pending cards and the history (last 10).
- `SettingsView`: the five settings, "Copy Public Key (.ppk)", "Reset Key…" (confirm "the server registration stops working" → `KeychainStore.reset()` → same path as `errSecItemNotFound`) and Diagnostics (the stderr tail).

**Steps:**
- [ ] On macOS: `swift build --package-path macos` → PASS. `swift test --package-path macos` → PASS. `grep -rnE 'Text\("[^"]*\\\(' macos/Sources/PvaultMenuBar/Views` → no matches, so no interpolated (Markdown-parsed) `Text` is used for dynamic fields.

### T3.7 — `build-app.sh` and `create-dev-cert.sh` [heavy]

**Files:**
- Create: `macos/scripts/build-app.sh`, `macos/scripts/create-dev-cert.sh` (both `chmod 755`, `#!/usr/bin/env bash`, `set -euo pipefail`)

**Interfaces / Contracts:**
- `build-app.sh`:
  - Not on Darwin → `echo "build-app.sh: macOS only" >&2; exit 1`.
  - Run `cargo build --release -p pentimento-agent-vault`, then `swift build -c release --package-path macos`, then `BIN_DIR=$(swift build -c release --package-path macos --show-bin-path)`.
  - Assemble `macos/build/PvaultMenuBar.app/Contents/{MacOS/PvaultMenuBar, MacOS/pvault (copy of target/release/pentimento-agent-vault), Info.plist}`.
  - Signing identity: `$SIGN_IDENTITY`, else `pvault-mac-dev` if `security find-identity -v -p codesigning` lists it, else `-`. Print which one was used.
  - Run `codesign --force --options runtime --timestamp=none --sign "$ID"` on `Contents/MacOS/pvault` and then on the bundle, then `codesign --verify --deep --strict macos/build/PvaultMenuBar.app`.
- `create-dev-cert.sh`:
  - Not on Darwin → exit 1. If the identity `pvault-mac-dev` already exists → refuse with exit 1.
  - Work in `mktemp -d` with a `trap` cleanup. Always use `/usr/bin/openssl`:
    - `req -x509` with a temp config: RSA-2048, 3650 days, `CN=pvault-mac-dev`, `keyUsage=critical,digitalSignature`, `extendedKeyUsage=critical,codeSigning`.
    - `pkcs12 -export` with a random transfer password.
  - `security import … -k ~/Library/Keychains/login.keychain-db -T /usr/bin/codesign`, then `security add-trusted-cert -r trustRoot -p codeSign -k ~/Library/Keychains/login.keychain-db cert.pem`.

**Steps:**
- [ ] On any host: `bash -n macos/scripts/build-app.sh && bash -n macos/scripts/create-dev-cert.sh` → exit 0. On Linux: `bash macos/scripts/build-app.sh; test $? -eq 1` → exit 0.
- [ ] Optional: `shellcheck macos/scripts/*.sh` (if installed) → no errors.
- [ ] On macOS: `bash macos/scripts/build-app.sh` → prints the identity and ends with a successful `codesign --verify`. `test -x macos/build/PvaultMenuBar.app/Contents/MacOS/pvault`.

### T3.8 — README Mac section [heavy]

**Files:**
- Modify: `README.md`

**Interfaces / Contracts:**
- `## Remote approvals` gains a `### macOS menu bar app` section covering:
  - Build with `macos/scripts/build-app.sh`; optionally run `macos/scripts/create-dev-cert.sh` once so rebuilds keep Keychain access.
  - Set `sshTarget`/`remoteBin`/`approverName`, then register the shown `.ppk` with `pvault approver add macbook --pubkey - <<'EOF' … EOF`.
  - Banner behaviour: Deny or Inspect & Approve, with no blind Approve.
  - The optional Touch ID setting.
  - Limitations: no Apple Developer account, no notarization, the key lives only in the login Keychain, Swift `Data` copies cannot be guaranteed wiped, Mode H is not a hard boundary (see `pvault doctor`).
- Confirm the README now covers every item in the spec's README row: doctor count, approver keys, `pvault approver`, Telegram setup, Mac setup, Mode H advice, timeout change and the Telegram privacy note.

**Steps:**
- [ ] Edit. Then `grep -n "build-app.sh\|create-dev-cert.sh\|Touch ID\|Remote approvals" README.md` → all present.

### T3.G — Phase P3 gate [gate]

**Files:** none (orchestrator; macOS host required for the Swift items).

- [ ] Every T2.G automated command passes again (including `cargo test -p pentimento-agent-vault --features insecure-test-kdf --test approver swift_fixture_matches_golden_ndjson`).
- [ ] On macOS: `swift test --package-path macos` → PASS.
- [ ] On macOS: `bash macos/scripts/build-app.sh` → exit 0 with a successful `codesign --verify --deep --strict`.
- [ ] Manual Mac smoke (spec §Manual tests P3):
  1. First launch → onboarding → register the key.
  2. Tap Deny from a banner.
  3. Click the banner or Review → inspect and Approve from the popover; Approve with Touch ID on.
  4. Sleep and lock the Mac for 5 minutes, unlock it → reconnects within 30 s.
  5. Rebuild with `pvault-mac-dev` → no Keychain prompt.
  6. Rebuild ad-hoc → a Keychain error or prompt never regenerates the key.
- [ ] `git status --porcelain macos/build macos/.build` → nothing staged (build outputs are not committed).

---

## Type & Contract Consistency Check

- **Signing constants** (`approver::wire`, T1.3) are used verbatim by the daemon (T1.16, T1.18), the engine (T1.24) and the test harness (T1.14–T1.22): `APPROVER_AUTH_CTX` / `APPROVER_AUTH_PREFIX` (`PNAVA\x01`), `APPROVAL_DECISION_CTX` / `APPROVAL_DECISION_PREFIX` (`PNAVD\x01`), `APPROVAL_VIEW_CTX` / `APPROVAL_VIEW_PREFIX` (`PNAVV\x01`). The policy context `pentimento.app.agent-vault.policy.v1` is never reused.
- **Shared functions:** `auth_message`, `decision_message`, `approval_view_digest`, `is_view_truncated`, `is_valid_approver_name`, `is_valid_approval_id`, `encode_signature_b64` and `decode_signature_b64` are defined once (T1.3). They are called from schema validation (T1.5), the daemon (T1.15–T1.18), the CLI (T1.20/T1.21), the engine (T1.24/T1.25), the Telegram config and render code (T2.1/T2.3) and the bridge (T2.6). Swift mirrors only the truncation rule and the name/remote-bin validators (T3.2); it never computes the digest.
- **Wire names:**
  - `Role::Approver` = `"approver"`.
  - `ClientMsg`: `approver_auth_init{name}`, `approver_auth_response{nonce_c, signature}`, `approver_resolve{id, approve, view_digest, signature}`.
  - `DaemonMsg`: `approver_challenge{nonce_s}`, `approver_auth_ok{name, fingerprint, notify_only, tools}`, `approval_resolved{…, tool?, resolved_by?}`, `exec_finished{…, tool?}`.
  - These are defined in T1.9 and produced or consumed in T1.15–T1.18, T1.22 and T1.24.
  - `resolved_by` strings come only from `ResolvedBy::wire()` (`"admin"` / `"approver:<name>"`). Audit strings come only from `ResolvedBy::audit()` (`"admin"` / `"<name>/<FP>"`), defined in T1.8 and consumed by T1.18, T2.3 (`<who>`) and T3.6 (history).
- **Error codes:** only existing `ErrorCode` values are used: `vault_locked`, `auth_failed`, `rate_limited` (as `DaemonMsg::RateLimited`), `invalid_request`, `approval_not_found`, `protocol_violation`, `policy_invalid`, `policy_signature_invalid`, `policy_rollback`, `audit_unavailable`, `admin_socket_untrusted`, `daemon_unreachable` and `usage`. `ErrorCode::ALL` is unchanged (T1.9). `not_ready` is engine-local, appears only in `EngineEvent::Result.code` (T1.24), and is handled by T2.6 (`⚠️ not_ready`) and T3.4.
- **Fixed message strings:**
  - Daemon: `approver authentication failed`, `approver is notify-only`, `approval details do not match`, `no pending approval <ID>`, `already authenticated`, `no pending auth challenge`, `expected approver hello`.
  - Engine: `approval details truncated`, `connection lost before reply`, `vault locked before reply`.
  - NDJSON: `first command must be init`, `init already received`, `invalid command`.
  - SSH: `unexpected bytes on ssh stdout (check remote shell rc files)`.
- **Audit:** `approver_auth` / `approver_resolve` events with `AuditFields::approver` (T1.7) are written by T1.16 and T1.18. The `approval` entry's `approver` is written by T1.8. `null_mac_allowed` is unchanged. Pre-auth and locked rejections are audited as `protocol_violation` (T1.15/T1.16).
- **Engine and NDJSON types:** `EngineEvent` / `EngineState` / `ApproverInfo` / `ResultCmd` / `NdjsonCmd` are defined in `approver::ndjson` (T1.23). `EngineEvent` is re-exported from `approver::engine` (T1.24) and consumed by `approver-client` (T1.25), `pvault-tg` (T2.4–T2.8) and Swift `EngineEvent` / `EngineCmd` (T3.2).
- **Engine API:** `EngineCmd::{Approve, Deny, Reconnect, Shutdown}`, `Transport::{Local, Ssh}`, `EngineConfig`, `spawn_engine` and `EngineHandle::send` (T1.24/T1.25) are used by `pvault-tg run` with `Transport::Local { expected_daemon_exe: None }` (T2.8).
- **Key handling:** the `approver::key` API (T1.19) is used by `pvault approver keygen` (T1.20), `approver-client --key` (T1.25), `pvault-tg init|check|run` (T2.1/T2.8) and the `pvault-tg` config file checks (`check_private_file`, T2.1). The env var names `PVAULT_APPROVER_KEY_PASSWORD` and `PVAULT_TG_BOT_TOKEN` are used consistently.
- **Seed codec:** `encode_signing_seed_armored` / `decode_signing_seed_armored` (T1.2) are used by `approver::key` (T1.19), the test harness (T1.25) and `pvault-tg init` (T2.1).
- **Paths and fixtures:**
  - `PvPaths::approver_sock()` = `<PVAULT_HOME>/run/approver.sock` (T1.11), used in T1.15, T1.22, T1.25, T1.26 and T2.8.
  - The golden fixture `vault/tests/fixtures/approver-client.ndjson` (T1.23) is byte-identical to `macos/Tests/PvaultMenuBarTests/Fixtures/approver-client.ndjson` (enforced by T3.1).
  - `docs/systemd/pvault-tg.service` matches the spec block (T2.9).
- **Limits and constants:**
  - Policy: `MAX_APPROVERS = 32` (T1.5), `MAX_APPROVER_CONNS = 16` (T1.15), `UNKNOWN_BUCKET = "*unknown*"` (T1.12), `APPROVAL_TIMEOUT_RANGE = 5..=1800` with default 180 (T1.4).
  - Engine backoff: `[1, 2, 5]` → 5, `[30, 60, 300]` → 300, clamp `1..=900`, jitter ±20 %, locked poll 5 s, heartbeat 30 s / 10 s (T1.24).
  - Telegram: budget 4000 UTF-16 code units (T2.3), outbound cap 128, `recently_resolved` 128, callback deadline 10 s, 429 clamp `1..=60` (T2.4–T2.6).
  - Mac: restart backoff `[1, 2, 5, 30]` s (T3.4).
- **Spec gaps found while planning, and how the plan resolves them:**
  1. The spec lists no `telegram/src/lib.rs`, but `telegram/tests/bridge.rs` must test the internals of a bin-only crate. The plan uses `#[path]` module includes in `tests/bridge.rs` and declares modules in `main.rs` only once they are used (P2 note). The orchestrator may approve a `telegram/src/lib.rs` instead.
  2. The spec's File-level table says `RenderedCard { html, plain_text, expected_entities, truncated }`, but §Rendering and §Threads define `RenderedCard { html, plain_text, truncated }` and take `expected_entities` from Telegram's returned `Message`. The plan follows §Rendering/§Threads (T2.3/T2.4).
  3. `pvault-tg`'s dependency list has no RNG crate and `read_new_password` is `pub(crate)`. The plan exposes `approver::key::{generate_approver_key, read_new_key_password, write_*_file}` from `vault` instead of adding dependencies (T1.19).
  4. The spec does not say whether `ttl_remaining_secs` is omitted or `null` when absent in NDJSON. The plan serializes it as `null`, which matches `resolved_by` (T1.23).
  5. README work is split across P1 (doctor count 17 → 18 plus the core section, needed when the check lands), P2 (Telegram) and P3 (Mac), following the spec's §Rollout wording rather than a single P3 README task.
  6. The spec has no `.gitignore` entry for `macos/build/` and `macos/.build/`. The plan keeps them out of commits manually (T3.G) instead of editing an unlisted file.
