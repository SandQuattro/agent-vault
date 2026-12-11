# macOS Policy Editor (Per-Tool Rules in PvaultMenuBar)

**Date:** 2026-12-10
**Scope:** /wrk/dev/agent-vault
**Status:** approved

## TL;DR

**P1 — Policy-edit session, relay and helper (`vault/`)**
- **What:** `admin.sock` gets a scoped, MAC-protected *policy-edit session*. It can read the verified global policy and secret names, preview a candidate, and sign + write + commit it. `pvault policy-stdio` relays it over SSH. `pvault policy-client` (bundled in the Mac app) derives keys locally and edits `policy.toml` line by line. `pvault policy-check` evaluates argv offline.
- **Why:** the password, `ROOT` and `K_auth` stay on the Mac. A tampered host relay cannot escalate to full admin or change what gets signed. Concurrent policy changes from the Mac (or a CLI waiting at its confirm prompt) are detected as `policy_conflict` instead of silently overwritten.
- **You decide/do:** upgrade `pvault` on the host and rebuild the Mac app so both ends speak the new messages. Nothing else.
- **Does NOT:** open a network port, touch `approver.sock` / `Role::Approver`, unlock a vault, return secret values, add/remove/rehash tools, or edit `[settings]`, `[[agent_sockets]]`, `[[approvers]]` or `.pvault.toml` manifests.

**P2 — Rules window (`macos/`)**
- **What:** a "Rules…" button in the popover opens a native window. It has a sidebar of configured tools and a structured editor for each tool's `args` and settings, with read-only preset and effective rules. You review the daemon's diff and warnings before you sign.
- **Why:** you can tune rules from the Mac instead of hand-editing `~/.pvault/policy.toml` and running `pvault policy sign` over SSH.
- **You decide/do:** type the vault master password once per editor session. Keep or disable "Require Touch ID". Host KDF parameters are pinned automatically on first login; confirm only if they change (for example after `pvault passwd`).
- **Does NOT:** store the password on disk or in the Keychain (RAM only, wiped after 10 min, on sleep, screen lock, Lock, wrong password, Touch ID disable, host change, window close or quit), sign anything without the review sheet, or edit `exec` / `sha256` / `interpreter*` / `preset`.

**P3 — Promote from Approval Card (`macos/`)**
- **What:** "Edit Rule…" on an approval card opens the Rules window on that tool. A helper stages a leading-argv prefix of the request into `allow_prefixes`, `approve_prefixes` or `deny_prefixes`. An offline check shows what the request would get under the staged rules.
- **Why:** turning a recurring approval prompt into a rule takes a few clicks instead of an SSH session.
- **You decide/do:** pick the prefix length and the target list, then review and sign as in P2.
- **Does NOT:** auto-commit, approve the pending request, or promote truncated, redacted, escaped or `*`-containing tokens. Signing cancels every pending approval, so the agent must retry.

## Problem(s)

1. **Rule changes need a host shell and hand-edited TOML.** `pvault tool` offers only `add`, `rm`, `list` and `rehash` (`vault/src/commands/tool.rs:1055-1068`). `add` refuses an existing tool (`vault/src/commands/tool.rs:965-971`). Changing one `deny_options` entry therefore means editing `~/.pvault/policy.toml` by hand and running `pvault policy sign` (`vault/src/commands/policy.rs:272-300`) in an SSH session with the master password.

2. **The Mac app has no path from an approval to a rule.** `ApprovalCard` offers only Approve and Deny (`macos/Sources/PvaultMenuBar/Views/ApprovalCard.swift:108-125`). The app holds only an approver key, and `Role::Approver` is limited to approval operations (`vault/src/ipc/proto.rs:19-26`; approver messages are refused on `admin.sock` at `vault/src/daemon/admin.rs:459-465`). Invariant I2 of the remote-approvals spec forbids widening it. The app has no way to read or sign policy.

3. **A remote admin session would hand the relay full admin rights.** `AdminClient::authenticate` derives `K_auth` from the password in the client process. Unlike `unlock` (`vault/src/shim.rs:463-468`), it never checks the challenge's `(salt, kdf_id)` (`vault/src/shim.rs:434-444`). After `auth_response`, every frame on the connection has full admin rights, including `secret_get` (`vault/src/daemon/admin.rs:531-549`). `policy_sign_confirm{digest}` carries no per-message authentication (`vault/src/daemon/admin.rs:1306-1321`). A dumb SSH relay like `approver-stdio` (`vault/src/commands/approver.rs:428-481`) would let a tampered host-side relay read secret values or sign any policy. `sign_flow` also writes the policy files from the client side (`vault/src/commands/policy.rs:156-158`), which a Mac cannot do on the host.

4. **The existing sign flow loses updates and times out under a GUI.** `sign_flow` fetches the counter at sign time and signs whatever text it is given as `stored + 1` (`vault/src/commands/policy.rs:96-110`). It never checks which policy the edit was based on, so signing a minutes-old snapshot silently reverts a concurrent commit. An admin connection closes after 30 s without a frame (`vault/src/ipc/frame.rs:21`), shorter than a user needs to read a diff. Editing is also easy to get wrong: a non-empty `allow_prefixes` replaces the preset defaults instead of extending them (`vault/src/policy/schema.rs:825-838`, merged in `vault/src/policy/eval.rs:449-468`).

## Goals

1. Edit the v1 rule keys of existing tools in the global policy from the Mac. Every edit passes through a daemon-computed preview and a daemon signature (Problems 1, 2).
2. Keep the master password, `ROOT` and `K_auth` on the Mac. A host-side relay may drop or delay traffic, but it can neither escalate to full admin nor inject, alter, reorder or replay requests and replies (Problem 3).
3. Sign exactly the bytes the Mac built from a daemon-authenticated base. Reject any candidate whose base is no longer the accepted, on-disk policy (Problems 3, 4).
4. Leave every untouched byte of `policy.toml` unchanged, including comments, formatting, other tools, `[settings]`, `[[agent_sockets]]`, `[[approvers]]` and each edited tool's `exec`, `sha256`, `interpreter`, `interpreter_sha256`, `preset` and `mode` (Problems 1, 4).
5. Keep the anti-rollback counter, the crash-safe write order and atomic `0600` writes (Problem 4).
6. Hold the password only in a zeroized RAM buffer with a 10-minute TTL, wiped on sleep, screen lock, Lock, `auth_failed`, window close and quit. Gate every read and every save with Touch ID when `requireTouchID` is on (Problem 2).
7. Offer a promote-from-approval shortcut that never commits by itself (Problem 2).
8. Keep `pentimento-core` and `pentimento-agent-vault` offline, HTTP-free, TLS-free and C-free (`CC=/bin/false cargo build -p pentimento-agent-vault`), with `default-members = ["core", "vault"]`, and leave `approver.sock` untouched (all problems).

## Non-goals

1. Remote vault unlock, TTL extension, lock or stop from the editor.
2. A general remote admin channel (secrets, inbox, audit, approvals) over SSH.
3. Adding, removing or rehashing tools, or editing `mode`, `exec`, `sha256`, `interpreter`, `interpreter_sha256` or `preset`.
4. Editing `[settings]`, `[[agent_sockets]]`, `[[approvers]]` or project `.pvault.toml` manifests.
5. A raw TOML text editor in the Mac app.
6. Rebasing on an unsigned on-disk `policy.toml` (the CLI's `--rebase-unsigned`).

## Architecture Overview

```
 Mac                                               Linux host
 ┌──────────────────────────────────────┐          ┌────────────────────────────────────────────────┐
 │ PvaultMenuBar.app (Swift)            │          │                                                │
 │  Rules window ── PasswordCache       │          │                                                │
 │   │ NDJSON      (SeedBuffer, 10 min) │  ssh -T  │  pvault policy-stdio ──frames──► admin.sock ──┐ │
 │   ▼                                  │═════════►│  (verify_admin_peer = Trusted,                │ │
 │ Contents/MacOS/pvault policy-client  │  frames  │   Control frames only, never parsed)          │ │
 │   Argon2id → ROOT → K_auth → K_sess  │          │                                               │ │ pvaultd
 │   line-wise edit, version, blake3    │          │  pvault approver-stdio ────────► approver.sock ┤ │ (unchanged
 │ Contents/MacOS/pvault policy-check   │          │                                               │ │  for approvers)
 │   (offline effective rules / argv)   │          │  agent shims ──────────────────► agent.sock  ──┘ │
 └──────────────────────────────────────┘          └────────────────────────────────────────────────┘
```

- `pvaultd` still binds only Unix sockets. Policy editing reuses `admin.sock` with `Role::Admin`. `approver.sock`, `Role::Approver` and `vault/src/daemon/approver.rs` are not modified, so I2 holds unchanged.
- The relay (`policy-stdio`) is untrusted for integrity. Every message after authentication carries a MAC under a session key that only the Mac helper and the daemon know.
- For a policy-edit session, the daemon (not the client) writes `policy.toml` and `.sig`. The relay never needs file access, and the Mac never needs a host shell.
- The Mac helper is the same multi-call binary (`pentimento-agent-vault`) that `build-app.sh` already bundles as `Contents/MacOS/pvault` (`macos/scripts/build-app.sh:13,25`).

## Wire/CLI Protocol & Security

### Messages (`vault/src/ipc/proto.rs`)

`PROTO_VERSION` stays `1`. All additions are new `ClientMsg` / `DaemonMsg` variants that travel only in `Control` frames.

```rust
// ClientMsg (admin.sock only)
PolicyEditAuthInit,
PolicyEditAuthResponse { nonce_c: String, client_mac: String },   // 64 hex each
PolicyEdit { seq: u64, body_b64: String, mac: String },            // body_b64 = std Base64 of UTF-8 JSON, mac = 64 hex

// DaemonMsg
PolicyEditChallenge { nonce_s: String, salt: String, kdf_id: u8 }, // 64 / 32 hex
PolicyEditAuthOk { server_mac: String },
PolicyEditReply { seq: u64, body_b64: String, mac: String },
```

New `ErrorCode`s (`vault/src/lib.rs`): `PolicyConflict => "policy_conflict"` and `KdfPinMismatch => "kdf_pin_mismatch"`. Neither is a deny code.

### Keys and MACs (`vault/src/policy_edit/wire.rs`)

All MACs are `blake3::keyed_hash`. Every prefix ends in `\x01` and differs from the admin prefixes `PNAVAUTH-C\x01` / `PNAVAUTH-S\x01` (`vault/src/vault/format.rs:43-44`).

| Name | Definition |
|---|---|
| `K_auth` | Existing: `derive_keys(derive_root(password, salt, kdf)).k_auth` (`vault/src/vault/format.rs:169-198`). |
| `client_mac` | `keyed(K_auth, "PNAVPEDT-C\x01" ‖ nonce_s ‖ nonce_c)` |
| `server_mac` | `keyed(K_auth, "PNAVPEDT-S\x01" ‖ nonce_s ‖ nonce_c)` |
| `K_sess` | `keyed(K_auth, "PNAVPEDT-K\x01" ‖ nonce_s ‖ nonce_c)` |
| request `mac` | `keyed(K_sess, "PNAVPEDT-Q\x01" ‖ u64_be(seq) ‖ body_bytes)` |
| reply `mac` | `keyed(K_sess, "PNAVPEDT-R\x01" ‖ u64_be(seq) ‖ body_bytes)` |

- `body_bytes` are the exact decoded UTF-8 JSON bytes of `body_b64` (standard padded Base64, rejecting non-UTF-8 or decoded sizes above `MAX_FRAME_LEN`). Base64 avoids 4× JSON double-escaping of quotes/backslashes inside `preview.diff`. The receiver decodes `body_b64` and verifies the MAC over `body_bytes` **before** parsing them as JSON, so the two sides never need identical serializers.
- `seq` starts at `1` and increases by exactly `1` per request. A reply echoes the request's `seq`. Both sides reject any other value.
- MACs are compared with `macs_equal` (constant time, `vault/src/vault/format.rs:218`).

### Session operations (JSON in `body`)

Requests:

```json
{"op":"read"}
{"op":"preview","base_pair_digest":"<64 hex>","candidate_b64":"<standard Base64 of candidate bytes>"}
{"op":"commit","digest":"<64 hex blake3 of candidate>"}
{"op":"ping"}
```

Replies:

```json
{"op":"read","policy_b64":"…","pair_digest":"<64 hex>","version":7,"stored_counter":7,
 "signer":"1A2B-…-F809","secrets":["gh-token","pg-prod"],"secrets_truncated":false}
{"op":"preview","digest":"<64 hex>","version":8,"baseline":"available",
 "diff":["~ tools.gh.args.deny_options = [\"--web\", \"-w\"] (was [\"--web\"])"],
 "warnings":["home = inherit for mytool"]}
{"op":"commit","version":8,"pair_digest":"<64 hex>"}
{"op":"pong"}
{"op":"error","code":"policy_conflict","message":"the global policy changed since it was loaded; reload"}
```

- `secrets` lists secret **names** only (`SecretMeta::name`), sorted, at most `MAX_SECRET_NAMES = 4096`. `secrets_truncated` is `true` when names were cut.
- Frame budget (`MAX_FRAME_LEN` = 1 MiB, `vault/src/ipc/frame.rs:17`): for `op: "read"`, a 262 144-byte policy (`MAX_GLOBAL_POLICY_LEN`, ~350 KB in Base64) plus 4096 names (≤ 64 B each) stays below 1 MiB even after outer `body_b64` encoding. For `op: "preview"`, `semantic_diff_global` includes both old and new values for changed keys, so a pathological policy near 256 KiB could still overflow 1 MiB; before writing `PolicyEditReply`, the daemon checks the serialized reply frame length against `MAX_FRAME_LEN` and, on overflow, sends a MAC'd `{"op":"error","code":"policy_invalid","message":"preview exceeds IPC frame limit; edit policy.toml by hand"}` instead of failing `write_control` with an unauthenticated `protocol_violation`. No binary frame type is needed, so the `Control`-only relay works.
- Once the session is authenticated, every operation failure is sent as a MAC'd `{"op":"error",…}` reply and the daemon then closes the connection (an admin error always closes, `vault/src/daemon/admin.rs:213-231`). MAC, Base64 or `seq` failures are `protocol_violation`: they are sent as a plain `error`, audited by `audit_protocol_violation`, and the connection is closed.

### Daemon behaviour (`vault/src/daemon/policy_edit.rs`, dispatched from `admin.rs`)

`AdminConn` (`vault/src/daemon/admin.rs:250-256`) gains `pending_pe_challenge: Option<([u8; 32], u64)>` (separate from `pending_challenge`, bound to `unlock_epoch`) and `policy_edit: Option<PolicyEditSession>`:

```rust
struct PolicyEditSession {
    k_sess: Zeroizing<[u8; 32]>,
    next_seq: u64,               // 1 after auth
    unlock_epoch: u64,           // UnlockedState::unlock_epoch at auth
    pending: Option<PolicyEditPending>,
}
struct PolicyEditPending { sign: PendingPolicySign, base_pair_digest: [u8; 32] }
```

Dispatch position (`vault/src/daemon/admin.rs:456-500`):
1. Immediately after `is_approver_msg` (`admin.rs:459`), guard active policy-edit sessions: if `self.policy_edit.is_some()`, dispatch **only** `ClientMsg::PolicyEdit` (still gated by `audit_ok()`). Reject `Status`, `Lock`, `Stop`, `AuthInit`, `AuthResponse`, `AuthUnlock`, `PolicyEditAuthInit`, `PolicyEditAuthResponse` with `protocol_violation` (audited and closed), and reject all other admin messages (`SecretGet`, `SecretList`, `PolicySign`, `Approve`, `PasswdRewrap`, …) with `auth_failed` (closed). A policy-edit session never sets `authenticated = true`, so it cannot reach any full-admin handler or mutate daemon lifecycle (`Status`/`Lock`/`Stop`).
2. `PolicyEditAuthInit`, `PolicyEditAuthResponse`, and `PolicyEdit` (when `self.policy_edit.is_none()`) all sit after the `audit_ok()` gate and **before** `msg if !self.authenticated` (`admin.rs:497`).
   - `PolicyEditAuthInit` and `PolicyEditAuthResponse` return `invalid_request` if `self.authenticated` (an active policy-edit session is already rejected as `protocol_violation` by step 1).
   - `PolicyEdit` when `self.policy_edit.is_none()` returns `invalid_request` ("no policy-edit session"), both before authentication and on a fully authenticated admin connection.

| Message | Daemon behaviour |
|---|---|
| `policy_edit_auth_init` | Reject `invalid_request` if `self.authenticated`. `rate_check` first (shared admin bucket; rate-limited replies reuse the existing `rate_limited()` path, which audits `admin_auth` and works even when locked; `rate_limited()` is only called while no `state` lock is held). Inside `with_unlocked` (so an overdue TTL locks immediately instead of waiting for `ttl_loop`), read `salt`, `kdf_id` and `unlock_epoch` from `UnlockedState` (never from disk while unlocked). Store `pending_pe_challenge = Some((nonce_s, st.unlock_epoch))` and reply with `PolicyEditChallenge`. |
| `policy_edit_auth_response` | Reject `invalid_request` if `self.authenticated`. Take `pending_pe_challenge` (missing → `invalid_request`). Run a pre-lock `rate_check()` → `self.rate_limited(w, retry)` (so rate-limited replies while locked still audit `admin_auth`). Inside `with_unlocked` under `state`: **re-check** `self.rate_check()` before the MAC check (so parallel pre-opened bursts serialize with `record_failure`, matching `auth_response` at `admin.rs:957-996`); on limit, call `audit_unlocked(shared, st, AuditEvent::AdminAuth, &auth_fields(Some(ErrorCode::RateLimited)))?` and return a sentinel that writes `DaemonMsg::RateLimited` + `Flow::Close` *after* releasing `state` (avoiding self-deadlock on `shared.state`). Next verify `st.unlock_epoch == ch_epoch` (else `vault_locked`) and verify the `PNAVPEDT-C` MAC with `st.k_auth`. Failure → `record_failure`, best-effort `let _ = audit_unlocked(…)` (`PolicyEditAuth` `denied`/`auth_failed`, matching `auth_response` at `admin.rs:975-981`), `error{auth_failed}`, close. Success → `audit_unlocked` (`PolicyEditAuth` `allowed`) **first**, then `record_success` only after audit succeeds, derive `K_sess`, store `policy_edit = Some(PolicyEditSession { next_seq: 1, unlock_epoch: st.unlock_epoch, … })`, reply `server_mac`. |
| `policy_edit` | Decode `body_b64`, verify `seq == next_seq` and the request MAC over decoded `body_bytes`, then `next_seq += 1`. Parse the JSON op; any unknown `op` or malformed op JSON returns a MAC'd `{"op":"error","code":"invalid_request","message":"unknown or malformed policy-edit op"}` and closes. Each valid op runs inside `with_unlocked` and first checks `st.unlock_epoch == session.unlock_epoch` (else MAC'd `vault_locked`, close). |
| op `read` | Call a single-read variant `verify_global_policy_pv_with_bytes` (`vault/src/daemon/mod.rs:276`, returning `PvResult<Result<(Arc<GlobalPolicy>, Vec<u8>, [u8; 32]), Denial>>` by copying the policy bytes out of `PolicyPairBytes` and updating `st.accepted["global"]` as `verify_global_policy_pv` does). Handle all three arms explicitly: `Ok(Ok((gp, file_bytes, digest)))` returns the bytes and `digest` directly (freshness is enforced at `preview`/`commit`); `Ok(Err(denial))` returns MAC'd `policy_signature_invalid` / `policy_rollback` with its message; outer `Err(e)` propagates out of `with_unlocked` so fail-closed vault locking (`vault_changed_on_disk` / `vault_full`) finishes first, and the handler then sends that `PvError` as a MAC'd `{"op":"error",…}` reply and closes. Reply with `file_bytes` (Base64), `pair_digest`, parsed `version`, `stored_counter` (`st.body.counter("global").map_or(0, |c| c.version)`, matching `prepare_policy_sign` at `admin.rs:1430`), signer fingerprint and secret names. |
| op `preview` | Drop any `pending`. Decode `candidate_b64`; more than `MAX_GLOBAL_POLICY_LEN` decoded bytes → `policy_invalid`. Under the state lock: **base check** (below) → `prepare_policy_sign(shared, st, PolicyScope::Global, bytes)` (`vault/src/daemon/admin.rs:1395-1483`). Check the serialized `PolicyEditReply` size against `MAX_FRAME_LEN` (overflow → MAC'd `policy_invalid`). Store `pending`. Reply with `digest`, `version`, `baseline`, `diff`, `warnings` (no `summary`). |
| op `commit` | Look up `pending` by `digest` (constant-time, as in `pending_for`, `vault/src/daemon/admin.rs:1291-1302`). In **one** `with_unlocked` critical section: base check → `sign_policy` → `fs_io::write_atomic(policy.toml, candidate, 0o600, true)` → `write_atomic(policy.toml.sig, sig_text, 0o600, true)` → `commit_policy(shared, st, pending, Some("policy_edit"))` (`vault/src/daemon/admin.rs:1489-1543`, which re-reads both files, persists `vault.pv`, and verifies digest, signature and rollback). After the lock is released, call `reconcile_named_sockets`. Reply with `version` and the new `pair_digest`. |
| op `ping` | Reply `pong`. Used as a keepalive so the 30 s frame deadline (`vault/src/ipc/frame.rs:21`) never closes a session waiting for the user. |

- **Base check:** verify `Some(base_pair_digest) == st.accepted.get("global").copied()`, then call `read_policy_pair(&policy_toml, &policy_sig, MAX_GLOBAL_POLICY_LEN)` (`vault/src/policy/sign.rs:388-398`, returning `PvResult<Option<PolicyPairBytes>>` where `PolicyPairBytes = (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>)`): `Ok(Some((file, sig)))` must satisfy `pair_digest(&file, &sig) == base_pair_digest`. `Ok(None)`, `Err(_)`, or any digest mismatch returns MAC'd `policy_conflict` and closes.
- **CLI `sign_flow` concurrency guard:** `PendingPolicySign` also records the scope's `base_accepted_digest: Option<[u8; 32]>` and `base_counter: u64` captured during `prepare_policy_sign`. In `policy_sign_confirm` (and `policy_commit`), the daemon checks that neither `st.accepted[scope]` nor `st.body.counter(scope)` changed since `policy_sign`, returning `policy_conflict` before issuing a signature. This guards the confirm-prompt window (a CLI `pvault policy sign` or `tool add` waiting at its TTY prompt while a Mac commit lands fails with `policy_conflict` before writing files); changes that land before `policy_sign` are surfaced in the CLI's preview diff against the current accepted baseline, and a narrow millisecond confirm→client-write window fails closed at `policy_commit` with recovery guidance (`pvault policy verify` / re-sign).
- **Signature write failure:** if writing `.sig` fails after `policy.toml` was written, the daemon writes the previous `policy.toml` bytes back with `write_atomic` (it read them during the base check) and replies `io_error`. If that restore also fails, the message tells the user to run `pvault policy verify` on the host.
- **Lock hold:** the commit holds `state` across three durable writes (`policy.toml` ≤ 256 KiB, `policy.toml.sig` ≤ 16 KiB, and `persist_body` to `vault.pv` inside `commit_policy`). Agent requests wait for that fsync window. Holding `state` makes check → sign → write → persist → commit atomic with respect to every other daemon-side commit. If the client's 30 s reply deadline expires during an unusually slow fsync after commit succeeded, the subsequent automatic `load` / `policy_verify` observes the committed version cleanly.
- **Side effects of commit** are exactly those of `pvault policy sign`. `cancel_matching_scope("global")` cancels every pending approval, and `accept_global` revokes every approver stream (`vault/src/daemon/admin.rs:1527-1529`; `vault/src/daemon/mod.rs:350-361`). The menu bar engine reconnects on its own.
- **Audit:** a new event `PolicyEditAuth => "policy_edit_auth"` (`AuditEvent::ALL` `25 → 26`) uses `auth_fields`. It is not in `null_mac_allowed`: auth responses only run while unlocked (rate-limit rejections reuse `rate_limited()` / `admin_auth`). A policy-edit commit writes the existing `policy_sign` entry with `socket: Some("policy_edit")` via a `source_socket: Option<&str>` parameter on `commit_policy` and `policy_fields` (CLI/admin callers pass `None`), avoiding overloading `decision` (`allowed`/`denied`/`approved`).

### Host relay: `pvault policy-stdio`

- Connects to `admin.sock` and runs `verify_admin_peer` (`vault/src/shim.rs:124-130`) before relaying anything. Unlike `approver-stdio` (`vault/src/commands/approver.rs:441-447`), it requires `PeerTrust::Trusted`. `StaleBinary` → exit 1 with `daemon_stale_binary`, because an older daemon does not know the messages.
- Then it relays whole `Control` frames in both directions with the existing `relay_frames` (`vault/src/commands/approver.rs:399-423`). It never parses or logs bodies, and it exits when either direction ends.
- Implementation: extract the shared body of `run_stdio` into `pub(crate) fn relay_stdio(stream: UnixStream) -> !`, used by both `approver-stdio` and `policy-stdio`.

### Mac helper: `pvault policy-client`

```
pvault policy-client [--ssh TARGET [--remote-bin PATH]] [--kdf-pin SALT_HEX:KDF_ID]
```

- With `--ssh`, it spawns `ssh` with `ssh_args(target, remote_bin, "policy-stdio")`. `ssh_args` (`vault/src/approver/engine.rs:364-382`) gains a `subcommand` parameter and keeps `BatchMode=yes`, `ConnectTimeout=15`, `ServerAliveInterval=15`, `ServerAliveCountMax=2`. Target and binary are checked by `validate_ssh_target` / `validate_remote_bin`, and `ssh` stderr goes through `drain_stderr` / `sanitize_stderr_line`. Without `--ssh`, it connects to the local `admin.sock` with `verify_admin_peer` (Trusted). Integration tests use this mode.
- `--kdf-pin` takes 32 lowercase hex characters (16-byte salt), `:`, and a decimal `kdf_id`.
- Exit codes: `0` on stdin EOF, `1` after any `error` event, `2` on a usage error. Dispatched in `vault/src/lib.rs` before `PvPaths::resolve()` when `--ssh` is set, like `ApproverClient` (`vault/src/lib.rs:142-154`). Every `error` event emitted by `policy-client` (whether daemon-side or helper-local, including `policy_conflict`, `policy_invalid`, `invalid_request`, `rate_limited`, `kdf_pin_mismatch`, `session_expired`) is fatal: the helper flushes the event, closes the transport and exits `1`.
- Timing & coordinator loop: a single coordinator loop owns the transport and `seq` (no separate keepalive thread writing to the transport concurrently). A stdin reader thread sends parsed commands over an `mpsc::channel`; the coordinator waits on `rx.recv_timeout(keepalive_interval)` and sends `ping` when idle, enforcing a 30 s reply deadline per daemon round-trip. Default intervals: `KEEPALIVE_SECS = 10`, `SESSION_MAX_SECS = 300` (after `ready`, emitting `error{code:"session_expired"}` and exiting `1`). Under `#[cfg(any(test, feature = "insecure-test-kdf"))]`, `PVAULT_TEST_PE_KEEPALIVE_MS` and `PVAULT_TEST_PE_SESSION_MAX_MS` override these intervals for deterministic integration tests.

Commands (stdin, one per line, at most 1 MiB; the line buffer is `Zeroizing`):

```json
{"cmd":"init","password_hex":"<hex of the UTF-8 password bytes>"}
{"cmd":"load"}
{"cmd":"preview","base_pair_digest":"<64 hex>","edits":[{"tool":"gh","rules":{ /* ToolRules, see below */ }}]}
{"cmd":"commit","digest":"<64 hex>"}
```

Events (stdout, one per line; `PolicyClientEvent::Error` uses `code: String` so it carries any `ErrorCode::as_str()` plus the single helper-only code `"session_expired"`, and optional `retry_after_secs`, `salt`, `kdf_id` fields omitted when `None`):

```json
{"event":"kdf","salt":"<32 hex>","kdf_id":1}
{"event":"ready"}
{"event":"loaded","base_pair_digest":"…","version":7,"stored_counter":7,"signer":"1A2B-…","tools":[ /* ToolView */ ],"secrets":["gh-token"],"secrets_truncated":false}
{"event":"preview","digest":"…","version":8,"baseline":"available","diff":["…"],"warnings":["…"]}
{"event":"committed","version":8,"pair_digest":"…"}
{"event":"error","code":"kdf_pin_mismatch","message":"…","salt":"<32 hex>","kdf_id":2}
{"event":"error","code":"rate_limited","message":"…","retry_after_secs":30}
{"event":"error","code":"session_expired","message":"policy-edit session expired"}
{"event":"error","code":"policy_conflict","message":"…"}
```

- `init` must be the first line. The helper hex-decodes it into `Zeroizing<Vec<u8>>`, requires valid UTF-8, connects, sends `hello{role:admin}` and `policy_edit_auth_init`, and emits `kdf`.
- **KDF check, before any derivation:** `KdfId::from_byte` must succeed. Release builds accept only `0x01` vault and `0x02` paranoid (`vault/src/vault/format.rs:91-111`). With `--kdf-pin`, `(salt, kdf_id)` must match exactly, or the helper emits `kdf_pin_mismatch` (with the observed values) and exits 1 without deriving.
- The helper derives `ROOT` → `K_auth`, sends `client_mac`, and verifies `server_mac` in constant time (mismatch → `admin_socket_untrusted`). It derives `K_sess` and then drops the password, `ROOT` and `DerivedKeys` (all `Zeroizing`) before emitting `ready`.
- `load` → op `read` → `loaded`. Every `ToolView` is built locally from the MAC-verified bytes using the path-free `parse_policy` (never `parse_global_policy`, which would run `validate_sockets` / `canonicalize` against the Mac filesystem).
- `preview` → requires `1..=64` edits (empty → `invalid_request`, exit 1); runs op `read` first in the same session. If the fresh `pair_digest` differs from the command's `base_pair_digest`, the helper emits `policy_conflict` and exits 1. Otherwise it computes `next_version = stored_counter.checked_add(1)` (overflow → `policy_invalid`, matching `sign_flow` at `vault/src/commands/policy.rs:106-109`), runs `apply_tool_edits(base, edits)` (see Policy Rendering), `validate_tool_lexical` on each edited tool, and `rewrite_top_level_version(…, next_version)` (`vault/src/policy/sign.rs:374-386`). It enforces `MAX_GLOBAL_POLICY_LEN`, sends op `preview`, and requires `reply.digest == hex(blake3(candidate))` and `reply.version == next_version` (else `protocol_error`, exit 1).
- `commit` → op `commit` with the digest of the previewed candidate only (any other digest → `invalid_request`, exit 1) → `committed`. It then runs op `read` automatically and emits a fresh `loaded`, so the window refreshes without another authentication.
- Errors from the session (`{"op":"error"}`) become `error` events with the daemon's code. `DaemonMsg::RateLimited { retry_after_secs }` becomes `error{code:"rate_limited", message:…, retry_after_secs}`. A plain `error` frame received after `ready` becomes `error{code, message:"connection error (unauthenticated): …"}`.
- The golden file `vault/tests/fixtures/policy-client.ndjson` holds one example of every command and event. A byte-identical copy lives at `macos/Tests/PvaultMenuBarTests/Fixtures/policy-client.ndjson`, checked as for `approver-client.ndjson` (`vault/tests/approver.rs:2382-2384`).

### JSON model shared by the helper and Swift (`vault/src/policy_edit/model.rs`)

```json
{
  "name": "gh",
  "fixed": {"mode":"brokered_exec","exec":"/usr/bin/gh","sha256":"<64 hex>",
            "interpreter":null,"interpreter_sha256":null,"preset":"gh"},
  "rules": {
    "approve_all": false, "allow_git_workspace": false,
    "workspaces": ["/home/u/src/**"], "home": "isolated", "stdin": true,
    "pass_env": [], "env": {"GH_TOKEN": "secret:gh-token"},
    "args": {
      "allow_prefixes": [], "approve_prefixes": [["pr","merge"]], "deny_prefixes": [],
      "deny_options": ["--web"], "deny_tokens": [], "approve_tokens": [], "approve_tokens_ci": [],
      "sole_options": null, "leading_options": [], "path_exempt_prefixes": [],
      "max_extra_positionals": null, "deny_shell_meta": true
    }
  },
  "preset_rules": {
    "allow_prefixes": [["pr"],["issue"]], "leading_options": [], "max_extra_positionals": null,
    "deny_prefixes": [["repo","delete"]], "deny_options": ["--hostname"], "deny_tokens": [],
    "approve_prefixes": [["pr","merge"]], "approve_tokens_ci": [], "path_exempt_prefixes": [],
    "static_env": {"GH_PROMPT_DISABLED":"1"}, "required_static_env": [], "immutable_env": {},
    "env_allowlist": ["GH_TOKEN"], "force_stdin_false": false, "getopt_long": false
  },
  "effective": { "allow_prefixes": [["pr"],["issue"]], "sole_options": ["--help","--version"],
                 "leading_options": [], "deny_prefixes": [["repo","delete"]], "deny_options": ["--web","--hostname"],
                 "deny_tokens": [], "approve_prefixes": [["pr","merge"]], "approve_tokens": [],
                 "approve_tokens_ci": [], "path_exempt_prefixes": [], "max_extra_positionals": null,
                 "deny_shell_meta": true, "approve_all": false, "stdin_allowed": true }
}
```

(Preset values in this example are illustrative; the helper serializes the compiled `Preset`, `vault/src/policy/presets.rs:52-75`.)

- `rules` (the `ToolRules` type) is the editable state. It is the only part of a `ToolView` that Swift sends to `policy-client`. `env` values use the TOML spelling `secret:<name>` / `literal:<value>`. A bare literal in the file is shown as `literal:<value>`.
- `sole_options: null` means "unset (defaults `--help`, `--version`)" and is different from `[]`. `max_extra_positionals: null` means unset.
- `preset_rules` is `null` without a preset. `effective` (`EffectiveJson`) is an explicit projection of `effective_rules(name, rule, ModeKind::HostH, &[])` (`vault/src/policy/eval.rs:449`, Mode H, no project manifests): `allow_prefixes` is the single global `allow_sets[0]` list, `sole_options` is `effective_sole_options(rule)`, `stdin_allowed` reflects `rule.stdin && !preset.force_stdin_false`, and the remaining `args` / `approve_all` fields come directly from `EffectiveRules`.

### Offline evaluator: `pvault policy-check`

- Reads one JSON line `{"tool":"gh","fixed":{…},"rules":{…},"argv":["pr","merge","12"]}`. `argv` is optional.
- Writes one line `{"effective":{…},"verdict":"approve","rule":"approve_prefix: pr merge"}`. `verdict` is `allow`, `approve` or `deny` (`deny` adds `code` and `message`), and is omitted when `argv` is absent.
- It uses `effective_rules` and `check_args` (`vault/src/policy/eval.rs:732`). It needs no `HOME`, vault, daemon or network, and is dispatched before path resolution like `approver pubkey-from-seed` (`vault/src/lib.rs:127-141`). The result is advisory: path containment, cwd/workspace checks, Mode C extras and project manifests are not evaluated.

### Sequence: load

```
Swift                    policy-client (Mac)              ssh + policy-stdio (host)      pvaultd
  | spawn --ssh --kdf-pin    |                                  |                          |
  | init{password_hex} ----->| hello{admin} ───────────────────►|─────────────────────────►|
  |                          |◄─────────────────────────────────|◄──────── hello_ok ───────|
  |                          | policy_edit_auth_init ──────────────────────────────────────►| rate_check
  |                          |◄──────────── policy_edit_challenge{nonce_s, salt, kdf_id} ───|
  |◄── kdf{salt,kdf_id} -----| pin check → Argon2id → ROOT → K_auth                        |
  |                          | policy_edit_auth_response{nonce_c, client_mac} ─────────────►| verify, audit policy_edit_auth
  |                          |◄──────────────────────────── policy_edit_auth_ok{server_mac} |
  |                          | verify server_mac; K_sess; zeroize password/ROOT/K_auth     |
  |◄── ready ----------------|                                                             |
  | load ------------------->| policy_edit{seq 1, read, mac} ──────────────────────────────►| verify_global_policy_pv
  |                          |◄─────────── policy_edit_reply{seq 1, read{policy_b64,…}, mac}|
  |◄── loaded{tools,…} ------|                                                             |
  | close stdin ------------>| exit 0 (connection closes)                                  |
```

### Sequence: save (preview → review → commit)

```
Swift                    policy-client (Mac)                                    pvaultd
  | init (as above) … ready  |                                                     |
  | preview{base, edits} --->| seq 1 read ───────────────────────────────────────►|
  |                          |◄──────────────────────── read{policy_b64, pair_digest}
  |                          | pair_digest == base? apply_tool_edits; version = stored+1
  |                          | seq 2 preview{base, candidate_b64} ───────────────►| base check; prepare_policy_sign
  |                          |◄──────────────── preview{digest, version, diff, warnings}
  |                          | digest == blake3(candidate)? version ok?            |
  |◄── preview{diff,…} ------|                                                     |
  |  (user reads the review sheet; helper sends seq 3.. ping every 10 s) ─────────►| pong
  | commit{digest} --------->| seq n commit{digest} ─────────────────────────────►| [state lock] base check → sign
  |                          |                                                     |  → write policy.toml → write .sig
  |                          |                                                     |  → commit_policy (cancel approvals,
  |                          |                                                     |     revoke approver streams) [unlock]
  |                          |◄─────────────────────────── commit{version, pair_digest}
  |◄── committed ------------| seq n+1 read → loaded                               |
  |◄── loaded ---------------|                                                     |
```

### Security properties

| Property | Mechanism |
|---|---|
| Password, `ROOT`, `K_auth` never leave the Mac | Derived in the Mac helper. Only `nonce_c`, `client_mac` and `K_sess` MACs cross SSH. Zeroized before `ready`. |
| KDF parameters cannot be downgraded silently | Release builds accept only `vault` / `paranoid`. A TOFU pin of `(salt, kdf_id)` per SSH target is checked **before** derivation. The pin is stored only after mutual authentication succeeds under those parameters. |
| The relay cannot escalate to full admin | A policy-edit session never sets `authenticated`. The `PNAVPEDT-*` prefixes make the transcript useless as an `auth_response` / `auth_unlock` MAC, and vice versa. |
| The relay cannot inject, alter, reorder or replay | Every post-auth request and reply carries a `K_sess` MAC over `seq ‖ body`, with strict `seq`. |
| What you see is what is signed | The base comes from a MAC'd `read`. The candidate is built on the Mac. The digest is compared locally. `commit` names that digest under MAC. The daemon's diff and warnings arrive MAC'd. |
| No lost update / TOCTOU | `base_pair_digest` must equal the accepted digest and the on-disk pair at both preview and commit. The commit's check → sign → write → persist → commit runs under one `state` lock. `PendingPolicySign` also guards the CLI confirm-prompt window against concurrent Mac commits (earlier CLI edits surface in the CLI preview diff; the narrow confirm→client-write window fails closed at `policy_commit` with recovery guidance). |
| Anti-rollback | Unchanged `prepare_policy_sign` (`version > stored`) and `check_rollback` in `commit_policy`. |
| No secret values cross the wire | No op returns values. `read` returns names only. |
| Real daemon behind the socket | `policy-stdio` and local mode require `verify_admin_peer` = Trusted (peer UID, pidfile lock holder, start time, exe dev/ino). `server_mac` proves the endpoint holds `K_auth`. |
| Session ends with the vault | Each op checks `unlock_epoch`. A lock → unlock in between ends the session with `vault_locked`. |

## Policy Rendering & Validation

### Line-wise TOML helpers (`vault/src/policy/toml_lines.rs`, moved)

Move, without behaviour change, the pure scanning, parsing and rendering helpers out of `vault/src/commands/tool.rs` (making moved renderers `pub(crate)` and adding a local `invalid` helper): `MultiLine`, `Line`, `TRIPLE_DQ` / `TRIPLE_SQ`, `skip_basic`, `skip_literal`, `advance`, `skip_ws`, `parse_dotted_key`, `parse_header`, `scan_lines`, `is_blank_or_comment`, `parse_table`, `parse_policy`, `toml_str`, `toml_key`, `toml_list`, `toml_nested` and `replace_string_value` (`vault/src/commands/tool.rs:64`, `:187-230`, `:319-527`, `:591-615`, `:828-830`). `commands/tool.rs` re-exports them with `pub(crate) use`, so the imports in `commands/approver.rs` (`:40-43`) stay unchanged and `policy::edit` / `policy_edit::client` do not depend on `commands::`.

### Editor (`vault/src/policy/edit.rs`)

```rust
pub struct ToolEdit { pub tool: String, pub rules: ToolRules }
pub fn apply_tool_edits(base: &str, edits: &[ToolEdit]) -> PvResult<String>;
```

Preconditions:
- `edits` holds `0..=64` entries with distinct `tool` names (`apply_tool_edits(base, [])` returns `Ok(base.to_owned())`; `policy-client`'s `preview` command enforces `1..=64`). Each tool must exist in `parse_policy(base)` (else `tool_not_configured`).
- Each edited tool must have exactly one `[tools.<name>]` header, at most one `[tools.<name>.args]` and at most one `[tools.<name>.env]`, and no other `tools.<name>.*` header. Additionally, inside any of those three table regions, refuse if any top-level assignment has a dotted key (`keys.len() > 1`) or if `[tools.<name>]` defines any key whose first segment is `"args"` or `"env"` (e.g., `args = {}`, `args.deny_options = []`, `env = {}`). Any violation returns `policy_invalid`: `tool '<n>' is not defined as [tools.<name>] tables; edit policy.toml by hand` (same text as `remove_tool_tables`, `vault/src/commands/tool.rs:579-584`).

Per key, compare the desired value with the base's parsed value:

| Desired vs base | Action |
|---|---|
| Equal | Nothing. The key's bytes, spelling and comments stay as they are, even when non-canonical. |
| Different, desired is the "absent" value | Delete the key's span. Absent values: `[]` for lists and prefix lists, `false` for `approve_all` / `allow_git_workspace`, `true` for `stdin` / `deny_shell_meta`, `"isolated"` for `home`, `null` for `sole_options` / `max_extra_positionals`, and a missing env variable. |
| Different, otherwise | Replace the key's span if the key exists in its table. Otherwise insert it. |

- **Key span:** the assignment line `i` whose `parse_dotted_key` yields exactly `[key]` and which starts at top level inside the target table's region, through the line before the next `top == true` line. Multi-line arrays are covered.
- **Not found but non-default in base:** if the key is not found in its table but the parsed base value is not the absent value, refuse with `policy_invalid: tools.<n>.<path> is not defined in its [tools.<n>…] table; edit policy.toml by hand`.
- **Replacement:** keeps the original indentation and key spelling. A single-line assignment extracts any trailing `# comment` using quote-aware scanning (so `["#flag"] # keep` preserves only `# keep`); if the replacement stays single-line, the comment stays at the end of that line, and if the replacement wraps past 120 bytes into a multi-line array, the comment is placed on the opening `key = [  # keep` line. Comments inside a replaced multi-line value are dropped.
- **Rendering:** values use `toml_str` / `toml_list` / `toml_nested`, integers in decimal, booleans as `true` / `false`, env values as `"secret:<n>"` / `"literal:<v>"`, env keys via `toml_key`. A rendered `key = value` line longer than 120 bytes is written as a multi-line array, one element per line, 4-space indent, trailing comma.
- **Insertion point:** after the last line of the target table region that is neither blank nor a comment. If the preceding line lacks a trailing `\n` (EOF without newline), insert `\n` before appending. A blank/comment block directly above the next header stays with that header, as in `remove_tool_tables`. Key placement: `[tools.<n>]` gets `home`, `stdin`, `workspaces`, `pass_env`, `approve_all`, `allow_git_workspace`; `[tools.<n>.env]` gets env variables; `[tools.<n>.args]` gets the 12 args keys. A missing `.env` / `.args` table is created after the tool's last existing table region with header `[tools.<toml_key(n)>.args]` / `[tools.<toml_key(n)>.env]` (supporting dotted tool names like `my.tool`), preceded by one blank line. An emptied table keeps its header.
- **Untouched by construction:** `mode`, `exec`, `sha256`, `interpreter`, `interpreter_sha256` and `preset` are never written. Lines outside the edited keys' spans are copied byte for byte.

Postconditions, any failure → `policy_invalid: internal edit check failed: <detail>`, nothing is sent:
1. `parse_policy(out)` succeeds.
2. For each edited tool, the parsed `ToolRules` projection equals the desired `rules`, and `mode`, `exec`, `sha256`, `interpreter`, `interpreter_sha256` and `preset` equal the base.
3. The parsed `GlobalPolicy` with edited tools' editable fields reset to base equals the base `GlobalPolicy` (`PartialEq`, `vault/src/policy/schema.rs:226-239`). This covers `[settings]`, other tools, `[[agent_sockets]]` and `[[approvers]]`.
4. `apply_tool_edits(base, [])` returns `base` unchanged (unit-tested).

### Validation layers

| Layer | Checks | Authority |
|---|---|---|
| Swift form | Tokens non-empty, no NUL; prefixes non-empty; env names `^[A-Za-z_][A-Za-z0-9_]{0,127}$`; secret names per `validate_secret_name` (`vault/src/vault/store.rs:175`); workspaces absolute without `.` / `..`; `max_extra_positionals` within `0..=u32::MAX`. | Early feedback only. |
| `policy-client` | `apply_tool_edits` pre/postconditions; size ≤ `MAX_GLOBAL_POLICY_LEN`; `validate_tool_lexical` (pure lexical subset of `validate_tool` in `vault/src/policy/schema.rs:445`, with no `std::fs::canonicalize` calls on the Mac). | Refuses before sending. |
| `pvaultd` | Full `parse_global_policy` with the host `ValidationContext` (`vault/src/policy/schema.rs:324-335`): canonical exec basename, forbidden env names, preset env allowlist, `allow_prefixes` non-empty or inherited, exec outside workspaces and `$PVAULT_HOME`, and everything else. Then `version > stored`. | Authoritative. Its error is shown verbatim. |

### Preset semantics surfaced in the editor

Merge rules (`vault/src/policy/eval.rs:438-497`):
- A non-empty `allow_prefixes` **replaces** the preset's list, and so does a non-empty `leading_options`.
- `deny_*`, `approve_prefixes`, `approve_tokens_ci` and `path_exempt_prefixes` are **unioned** with the preset.
- `max_extra_positionals` takes the minimum.
- `force_stdin_false` overrides `stdin`.

How the editor reflects them:
- The `allow_prefixes` and `leading_options` editors show "inheriting N preset entries" while the explicit list is empty **and** the preset list is non-empty (`N > 0`). When the user adds the first entry under a non-empty preset list, the editor first copies the preset entries into the draft and shows a notice.
- Preset `deny_*`, `approve_*`, `path_exempt_prefixes` and `max_extra_positionals` cap entries appear read-only beside the tool's own list, labelled "from preset <p>". They cannot be removed in v1.
- With `force_stdin_false`, the `stdin` toggle is disabled and annotated.
- The "Effective" panel is refreshed from `pvault policy-check` (no `argv`) 300 ms after each draft change.

## macOS Policy Editor Window & Auth/Touch ID Lifecycle

### Window and navigation

- `PolicyEditorWindowController` (new) owns one `NSWindow`: titled, closable, resizable, miniaturizable, minimum 900×600, `isReleasedWhenClosed = false`. It hosts `PolicyEditorView` through `NSHostingController`. Opening calls `NSApp.activate(ignoringOtherApps: true)`, as the accessory app (`macos/Sources/PvaultMenuBar/App.swift:433`) requires.
- **Main menu (`NSApp.mainMenu`):** because `PvaultMenuBar` launches programmatically as `.accessory` (`LSUIElement = true`) without a nib or SwiftUI `App`, `AppDelegate.applicationDidFinishLaunching` installs a minimal `NSApp.mainMenu` containing Application (`Quit`, ⌘Q), Window/File (`Close`, ⌘W → `performClose:`), and Edit (`Undo` ⌘Z, `Redo` ⇧⌘Z, `Cut` ⌘X, `Copy` ⌘C, `Paste` ⌘V, `Select All` ⌘A targeting first responder). `LSUIElement = true` keeps the system menu bar hidden while enabling standard clipboard/close shortcuts in `SecurePasswordField` and every Rules window text field.
- Entry points:
  - "Rules…" button in the `PopoverView` footer, next to Quit (`macos/Sources/PvaultMenuBar/Views/PopoverView.swift:52-67`).
  - "Edit Rule…" on `ApprovalCard` (P3).
  - Both are enabled only when `Validation.isValidSSHTarget` and `isValidRemoteBin` hold. An approver key is not required.
- Layout: a `NavigationSplitView` with a sidebar of tool names (sorted, with a dot on tools that have a dirty draft) and a detail pane with four sections:
  1. **Arguments:** the 12 `args` keys; prefix lists edited as ordered token rows; pasting splits on ASCII whitespace like `split_prefix`, `vault/src/commands/tool.rs:87`.
  2. **Settings:** `approve_all`, `allow_git_workspace`, `home`, `stdin`, `workspaces`, `pass_env`, `env`.
  3. **Preset (read-only).**
  4. **Effective (read-only).**
  The header shows `exec`, the `sha256` prefix, `interpreter` and `preset` read-only.
- Env rows: kind `secret` uses a picker over the loaded secret names plus "Other…" free text. A name that is not in the list gets a warning ("exec will fail with `secret_missing` until the secret exists"). Kind `literal` shows a warning that the value is stored in plain text in `policy.toml`.
- Footer: host and loaded `version`, "Revert" (drafts of the selected tool), "Lock" (wipe password), "Reload", and "Review & Sign…" (enabled when at least one draft differs from its base).
- **Review sheet:** shows the daemon `diff` and `warnings`, the new `version`, and the notice "Signing cancels all pending approvals (N visible here); agents must retry." N is `engine.pending.count`. "Sign" is disabled 300 s after `ready` (`session_expired`); "Re-run preview" starts a new session.
- **Rendering rule:** every dynamic string is shown with `Text(verbatim:)` after `DisplayEscaping.visible(_:)` (new). `DisplayEscaping.visible(_:)` is a strict superset of `vault/src/tty.rs:244-284` without 256-scalar truncation (so operators inspect full policy fields): `\` → `\\`, C0 controls & DEL → `\xNN`, and C1 controls (`U+0080–U+009F`), `U+00AD`, `U+061C`, `U+180E`, `U+200B–U+200F`, `U+2028–U+2029`, `U+202A–U+202E`, `U+2060–U+2069`, `U+FEFF` → `\u{xxxx}`. For daemon-rendered `diff` lines (already escaped by `sign::esc`), `DisplayEscaping.visibleDiff(_:)` escapes only non-`\` control/bidi/format characters so `\u{1b}` is not double-escaped to `\\u{1b}` (explicitly accepting the minor visual ambiguity if a diff token contains literal `\u{…}` text). Static labels may use `Text("…")`.
- **Drafts:** per-tool `ToolRules` held in memory only, never written to disk. Switching tools or focus never discards them.
  - Closing the window with drafts (whether in `editing` or `locked` state) asks "Discard unsaved changes?" (`NSWindowDelegate.windowShouldClose`). Quitting the app discards them without asking.
  - After a reload (manual, after `policy_conflict`, or after `committed`), a draft survives only if that tool's base `rules` is unchanged in the new model. Otherwise the draft is dropped with a visible notice naming the tool.

### Password cache (`PasswordCache.swift`, new)

- Holds the UTF-8 password bytes in a `SeedBuffer` (`macos/Sources/PvaultMenuBar/KeychainStore.swift:6-49`, zeroized with `memset_s`), plus an `expiresAt` and an active cancellable expiration timer (injectable scheduler for unit tests) that fires at `expiresAt` to zero `SeedBuffer` and invoke `onWipe` even while idle. The TTL is 600 s **absolute** from entry; use does not extend it.
- Never written to `UserDefaults`, the Keychain, logs, the pasteboard or a file. Never passed in process arguments or the environment.
- **Entry:** `SecurePasswordField` (an `NSViewRepresentable` around `NSSecureTextField`, which enables secure event input). On submit, the field's `stringValue` is copied once into a `SeedBuffer` and the field is cleared. AppKit may keep transient `NSString` copies the app cannot zero; this limitation is documented.
- **Hand-off:** `{"cmd":"init","password_hex":"…"}` is built in a `[UInt8]` buffer that is zeroed with `KeychainStore.zeroBytes` right after the pipe write, as the seed `init` line is today (`macos/Sources/PvaultMenuBar/Engine.swift:181-197`).
- **Wipe triggers** (each also terminates a running helper process, whose daemon connection then closes and drops any pending preview):
  - active TTL expiry (600 s);
  - `NSWorkspace.willSleepNotification`;
  - `DistributedNotificationCenter` `"com.apple.screenIsLocked"`;
  - the Lock button;
  - a helper `error` with `code == "auth_failed"`;
  - `settings.requireTouchID` transitioning `true` → `false` (prevents disabling Touch ID to use a warm cache on an unattended Mac);
  - `settings.sshTarget` or `settings.remoteBin` changing (also clears the Rules window's loaded host model and drafts so a cached password for Host A is never sent against Host B's challenge);
  - editor window close;
  - `applicationWillTerminate` (`macos/Sources/PvaultMenuBar/App.swift:480-488`).

### Touch ID

- `TouchIDGate` gains `authorize(reason: String)` and `canEvaluateBiometrics() -> Bool`. The existing `authorize(tool:id:)` becomes a wrapper. Biometrics only (`.deviceOwnerAuthenticationWithBiometrics`, `localizedFallbackTitle = ""`), never the account password (`macos/Sources/PvaultMenuBar/TouchID.swift:22-62`).
- With `settings.requireTouchID`:
  - Before showing `PasswordPrompt` (so the password is never entered into RAM for an operation that will immediately refuse), check `TouchIDGate.canEvaluateBiometrics()`; if false, refuse immediately with `"Touch ID unavailable — disable the setting to edit rules"`.
  - Every load (`"Read vault policy on <host>"`), every preview start (`"Preview policy changes on <host>"`), and every final **Sign** click in the Review sheet (`"Sign policy v<N> on <host>"`) requires Touch ID. This holds even right after the password was typed and prevents signing an already-open review sheet on an unattended Mac.
- If Touch ID is unavailable while required, the operation is refused with `"Touch ID unavailable — disable the setting to edit rules"`. If cancelled, the operation is not started and the password stays cached.
- The Settings toggle is relabelled `"Require Touch ID (approve, read and sign rules)"` (`macos/Sources/PvaultMenuBar/Views/SettingsView.swift:47`).

### Session state machine (`PolicyEditorModel`, new)

```
locked ──(password + Touch ID)──► loading ──loaded──► editing ──Review & Sign──► previewing
   ▲                                 │                   ▲                           │
   │ wipe trigger                    │ error             │ cancel / sheet closed      │ preview
   └─────────────────────────────────┴───────────────────┴──── committed+loaded ◄── reviewing ──(Touch ID + Sign)──► committing
```

- **Locked-with-drafts behaviour:** on any wipe trigger (including active 600 s TTL expiry while editing or reviewing), the running helper is terminated, any open review sheet is closed, and the state transitions to `locked`, while `drafts` remain preserved in memory (except on `sshTarget`/`remoteBin` change or window discard). Closing the window from `locked` with non-empty `drafts` still triggers the `"Discard unsaved changes?"` prompt. Re-authenticating from `locked` runs `loading` → `loaded` and applies the reload merge rule (Window and navigation → Drafts).

- One helper process at a time. Load = `init`, `load`, then close stdin. Save = `init`, `preview`, wait for the user, then `commit` or close stdin.
- Helper spawn: `Contents/MacOS/pvault policy-client --ssh <sshTarget> --remote-bin <remoteBin> [--kdf-pin <pin>]`. Pipes are set up as in `EngineController.start` (`macos/Sources/PvaultMenuBar/Engine.swift:107-197`, including `F_SETNOSIGPIPE` at `:166`).
- **KDF pin:** `AppSettings.policyKdfPins: [String: String]` (UserDefaults key `policyKdfPins`, keyed by `sshTarget`, value `"<salt_hex>:<kdf_id>"`).
  - No pin: the `kdf` event's values are stored after `ready`.
  - `kdf_pin_mismatch`: a sheet explains that this is expected after `pvault passwd` on the host and warns more strongly when `kdf_id` goes from 2 (paranoid) to 1 (vault). "Trust & Retry" re-runs without `--kdf-pin` and re-pins after `ready`.
  - Settings gets "Forget host KDF pins".

### Promote from Approval Card (P3)

- `ApprovalCard` gains `onEditRule: () -> Void` and an "Edit Rule…" borderless button, shown also for notify-only sessions. `AppModel.openPolicyEditor(promote: PromoteRequest(tool, argv, matchedRule, approvalId))` opens the window, selects `tool` and loads if needed.
- The promote sheet shows the argv tokens, `matched_rule`, a prefix length stepper and a target picker:
  - When `leadingPath` is non-empty, the stepper runs over `1...min(8, leadingPath.count)` (default `min(2, count)`); when `leadingPath` is empty, the stepper is hidden (avoiding an invalid `1...0` Swift range) and "Stage" is disabled. `leadingPath` is the tokens before the first one starting with `-`, as `leading_path`, `vault/src/policy/eval.rs:586-592`.
  - Targets: **Allow** (`allow_prefixes`), **Require approval** (`approve_prefixes`), **Deny** (`deny_prefixes`).
- **"Stage" is disabled with a reason when:**
  - the tool is not in the loaded policy;
  - the effective `leading_options` is non-empty (option-led tool: edit manually);
  - `leadingPath` is empty;
  - the view is daemon-truncated (`ApprovalView.isDaemonTruncated`);
  - a selected token is empty (`""`, rejected by `validate_tool`, `vault/src/policy/schema.rs:427-434`);
  - a selected token contains `*` (the only glob metacharacter, which cannot be escaped, `vault/src/policy/eval.rs:187-201`);
  - a selected token contains `\` (it may be an `escape_display` artifact, `vault/src/tty.rs:264-284`);
  - a selected token contains `[REDACTED:`;
  - a selected token ends with the truncation suffix.
- **Staging:**
  - It appends the prefix to the tool's draft list (no-op with a notice if already present).
  - For **Allow** with an empty explicit list and a preset, it first copies the preset defaults into the draft.
  - When `matched_rule` is `approve_prefix: <tokens>` (or `approve_token[_ci]: <pat>`), match against entries in the tool's **own** list by comparing each entry's `join(" ")` to the suffix; if **exactly one** own entry matches and none of its tokens contain spaces or escape artifacts (`\`), offer a checkbox "Also remove this approve rule" to stage its removal. If multiple entries match or tokens contain spaces/escapes, disable the checkbox and defer to manual removal.
  - If the entry is not in the tool's own list, the sheet says it comes from the preset or a project manifest and cannot be removed here.
  - `approve_all: true` points to the Settings toggle.
- After staging, `pvault policy-check` runs with the draft and the request's argv. The sheet shows "With staged changes this request would be: allowed / need approval (<rule>) / denied (<message>)", marked advisory.
- Nothing is signed until the user completes the normal Review & Sign flow. The review sheet's cancellation notice explicitly includes this approval's id.

## Threat Model

Modes as in `README.md` ("Threat Model Honesty: Mode H vs Mode C") and the remote-approvals spec. Invariants I1–I10 of that spec stay in force. This feature adds:

1. **E1 — Password locality.** The vault master password and `ROOT` exist only on the Mac (in `PasswordCache` and briefly in `policy-client`); `K_auth` exists only on the Mac and inside `pvaultd`'s unlocked memory. None of these ever cross SSH or reach the host relay.
2. **E2 — Scoped authority.** A policy-edit session can run only `read`, `preview`, `commit` and `ping` on scope `global`. It cannot reach secrets, inbox, audit, approvals, unlock, passwd or project scopes.
3. **E3 — End-to-end integrity.** After authentication, the daemon and the helper accept only MAC'd, in-sequence messages.
4. **E4 — Signed = seen.** The daemon signs only a candidate whose digest the helper computed from bytes it built and whose diff the user reviewed.
5. **E5 — Freshness.** A candidate is signed only on top of the currently accepted, on-disk policy.
6. **E6 — No secret values** cross SSH or reach Swift.
7. **E7 — I1 and I2 unchanged.** No new listener, dependency or C code. `approver.sock` is untouched.

| Adversary | Can | Cannot |
|---|---|---|
| Prompt-injected agent, Mode H (same UID on host) | Replace or ptrace `pvault policy-stdio`; drop, delay or forge unauthenticated error frames (DoS); read relayed bodies: policy text (already readable on disk) and **secret names**; capture `client_mac` for an offline dictionary attack, which costs the same as attacking the readable `vault.pv` (no downgrade: pin + release KDF ids); hand-edit `policy.toml` (the editor refuses to load an unverified file); race a commit (detected as `policy_conflict`); connect to `admin.sock` directly (no password, as today). | Learn the password or `K_auth`; obtain a full admin session; inject, alter, reorder or replay requests or replies; make the daemon sign bytes the Mac did not build; read secret values. Full same-UID compromise (replacing `pvaultd` and its pidfile, ptrace of `pvaultd`) stays out of scope, as in the remote-approvals spec. |
| Agent in a container, Mode C | Nothing new. `admin.sock` and `run/` are not mounted. | Reach the relay or the socket. |
| Network attacker | Nothing beyond SSH's guarantees. | Read or modify the session (SSH, and E3 inside it). |
| Unattended unlocked Mac | Use a warm password cache within the TTL, unless `requireTouchID` is on. | Use it after sleep, screen lock, Lock, window close or 10 minutes. |
| Malware in the Mac user session | Read app or helper memory while the cache is warm; read the KDF pins (not secret). | Nothing the OS would not already allow; this is out of scope, as for the approver seed. |
| Malicious content in `policy.toml` (bidi or control characters, very long lists) | Make strings look odd. | Spoof the UI: `DisplayEscaping` plus `Text(verbatim:)`; the daemon's `esc` in diffs (`vault/src/policy/sign.rs:467-477`). |
| Compromised SSH key (Mac → host) | Get a host shell; out of scope. | — |

## File-level changes

| File | Change |
|---|---|
| `vault/src/ipc/proto.rs` | Add `ClientMsg::{PolicyEditAuthInit, PolicyEditAuthResponse, PolicyEdit}` and `DaemonMsg::{PolicyEditChallenge, PolicyEditAuthOk, PolicyEditReply}`; extend round-trip tests; non-deny `ErrorCode` count assertion `34 → 36` (`proto.rs:590`). |
| `vault/src/lib.rs` | Add `PolicyConflict`, `KdfPinMismatch` (`ErrorCode::ALL` `56 → 58`, `lib.rs:480`); add `pub mod policy_edit { pub mod client; pub mod model; pub mod ndjson; pub mod wire; }`, `policy::edit`, `policy::toml_lines`, `commands::policy_edit`; dispatch `PolicyCheck` and `PolicyClient --ssh` before `PvPaths::resolve()`, `PolicyStdio` and local `PolicyClient` after. |
| `vault/src/cli.rs` | Add `Command::PolicyStdio`, `Command::PolicyClient(PolicyClientArgs { ssh, remote_bin (requires ssh), kdf_pin })`, `Command::PolicyCheck`; parse tests. |
| `vault/src/audit.rs` | Add `PolicyEditAuth => "policy_edit_auth"` (`AuditEvent::ALL` `25 → 26`, test at `audit.rs:1218`); not in `null_mac_allowed`. |
| `vault/src/policy_edit/wire.rs` (new) | `PNAVPEDT-*` prefixes, `pe_client_mac`, `pe_server_mac`, `session_key`, `request_mac`, `reply_mac`, op body types (serde), KDF pin parsing; known-answer tests. |
| `vault/src/policy_edit/model.rs` (new) | `ToolView`, `ToolRules`, `ArgRulesJson`, `PresetRulesJson`, `EffectiveJson`; conversions from `ToolRule`, `Preset`, `EffectiveRules` and back to `ToolRules`. |
| `vault/src/policy_edit/client.rs` (new) | Transport (local `admin.sock` with `verify_admin_peer`, or `ssh … policy-stdio`), hello, KDF check, mutual auth, MAC'd ops with `seq`, single coordinator loop (`mpsc::Receiver::recv_timeout` keepalive, 30 s reply deadline, `SESSION_MAX_SECS`, plus test env overrides under `#[cfg(any(test, feature = "insecure-test-kdf"))]`). |
| `vault/src/policy_edit/ndjson.rs` (new) | Command/event types (`PolicyClientEvent::Error` with `code: String` and optional `retry_after_secs`/`salt`/`kdf_id`) and serialization; golden-file tests against `vault/tests/fixtures/policy-client.ndjson`. |
| `vault/src/policy/toml_lines.rs` (new) | Pure scanning, `parse_policy` and rendering helpers moved from `commands/tool.rs` (no behaviour change), with their existing tests. |
| `vault/src/policy/edit.rs` (new) | `ToolEdit`, `apply_tool_edits` (`0..=64` edits, dotted/inline rejection, key spans, quote-aware comment preservation, `toml_key` sub-tables, EOF newline handling, rendering, postconditions). |
| `vault/src/policy/schema.rs` | Split pure lexical checks into `pub(crate) fn validate_tool_lexical` (called by `validate_tool` and by `policy-client` on macOS without `std::fs::canonicalize`). |
| `vault/src/commands/tool.rs` | Remove moved helpers; `pub(crate) use crate::policy::toml_lines::{…}` so `commands/approver.rs` imports keep compiling. |
| `vault/src/commands/approver.rs` | Extract `pub(crate) fn relay_stdio(stream: UnixStream) -> !` from `run_stdio`; `run_stdio` keeps its peer-check policy. |
| `vault/src/commands/policy_edit.rs` (new) | `run_stdio` (admin peer must be Trusted, then `relay_stdio`), `run_client` (NDJSON loop, zeroized `init`), `run_check`. |
| `vault/src/approver/engine.rs` | Expose `pub(crate) ssh_program` and `ssh_args(target, remote_bin, subcommand)`; update the approver call site and `ssh_args_exact` (`engine.rs:2191`). |
| `vault/src/daemon/policy_edit.rs` (new) | `PolicyEditSession`, `impl AdminConn` auth/op handlers (`read`, `preview`, `commit`, `ping`), base check, reply frame-size check, daemon-side write-and-restore helper (with unit-test fault hook), MAC'd errors. |
| `vault/src/daemon/admin.rs` | Add `pending_pe_challenge` and `policy_edit` to `AdminConn`; guard active policy-edit connections right after `is_approver_msg` (`admin.rs:459`); place `PolicyEditAuthInit`/`PolicyEditAuthResponse`/`PolicyEdit` before `!self.authenticated`; record `base_accepted_digest` / `base_counter` in `PendingPolicySign` and check them in `policy_sign_confirm` / `policy_commit` (`policy_conflict` on concurrent change); make `AdminConn` (and its `shared`/`authenticated`/`pending_pe_challenge`/`policy_edit` fields), `Flow`, `PendingPolicySign` (and its `candidate_digest`/`candidate_bytes`/`version` fields), `prepare_policy_sign`, `commit_policy`, `rate_check`, `record_failure`, `record_success`, `rate_limited`, `auth_fields`, `policy_fields`, `deny_error_code`, `denial_err` `pub(crate)`; add `source_socket: Option<&str>` to `commit_policy` and `policy_fields`. |
| `vault/src/daemon/mod.rs` | Export `pub mod policy_edit;` and add a single-read `verify_global_policy_pv_with_bytes` helper. Lock order follows the existing discipline `state` → (`rate_limiter` \| `approver_rate_limiter`) → `audit` and `state` → `approvals`, with `reconcile_named_sockets` called after `state` is released. |
| `vault/Cargo.toml` | Add `[[test]] name = "policy_edit"`, `path = "tests/policy_edit.rs"`, `required-features = ["insecure-test-kdf"]`. No new dependencies. |
| `vault/tests/policy_edit.rs` (new) | Daemon and helper integration tests (see Tests). |
| `vault/tests/fixtures/policy-client.ndjson` (new) | Golden commands and events (including `rate_limited` and `session_expired`). |
| `macos/Sources/PvaultMenuBar/PolicyModels.swift` (new) | Codable `PolicyToolView`, `ToolRules`, `ArgRulesModel`, `PresetRulesModel`, `EffectiveRulesModel`, `PolicyClientEvent`, `PolicyCheckResult`, `PromoteRequest`. |
| `macos/Sources/PvaultMenuBar/PolicyClient.swift` (new) | `PolicyClientRunner`: spawns `policy-client` / `policy-check` (running `policy-check` on a GCD queue off Swift's cooperative pool and writing large `preview` JSON commands off `@MainActor`), writes the zeroized `init` line, decodes NDJSON FIFO on the main actor, terminates on wipe. |
| `macos/Sources/PvaultMenuBar/PasswordCache.swift` (new) | `SeedBuffer`-backed cache, absolute 600 s TTL with active cancellable expiration timer, wipe triggers, injected clock/scheduler and notification centers for tests. |
| `macos/Sources/PvaultMenuBar/PolicyEditor.swift` (new) | `PolicyEditorModel` (state machine, drafts, reload merge, KDF pin flow, Touch ID gating, promote staging) and `PolicyEditorWindowController`. |
| `macos/Sources/PvaultMenuBar/DisplayEscaping.swift` (new) | `visible(_:)` (strict superset of `vault/src/tty.rs:244-284` without 256-scalar truncation: `\`, C0/DEL, C1, `U+00AD`, `U+061C`, `U+180E`, `U+200B–U+200F`, `U+2028–U+2029`, `U+202A–U+202E`, `U+2060–U+2069`, `U+FEFF`) and `visibleDiff(_:)` (non-`\` escaping for daemon-escaped diff lines). |
| `macos/Sources/PvaultMenuBar/Views/PolicyEditorView.swift` (new) | Sidebar, detail sections, footer. |
| `macos/Sources/PvaultMenuBar/Views/ToolRulesForm.swift` (new) | Editors for token lists, prefix lists, env table, toggles, preset/effective read-only panels. |
| `macos/Sources/PvaultMenuBar/Views/PolicyReviewSheet.swift` (new) | Diff, warnings, version, approval-cancellation notice, Sign / Re-run preview. |
| `macos/Sources/PvaultMenuBar/Views/PasswordPrompt.swift` (new) | `SecurePasswordField` and the prompt sheet. |
| `macos/Sources/PvaultMenuBar/Views/PromoteSheet.swift` (new) | Promote helper UI and advisory verdict. |
| `macos/Sources/PvaultMenuBar/App.swift` | Install minimal `NSApp.mainMenu` (Application/File/Edit shortcuts); `AppModel.policyEditor`, `openPolicyEditor(promote:)`; observe `willSleepNotification`, `"com.apple.screenIsLocked"`, `requireTouchID` `true → false`, and `sshTarget`/`remoteBin` changes; wipe in `applicationWillTerminate`; own the window controller. |
| `macos/Sources/PvaultMenuBar/TouchID.swift` | Add `canEvaluateBiometrics()`, `authorize(reason:)` and a parameterized unavailable message; keep `authorize(tool:id:)`. |
| `macos/Sources/PvaultMenuBar/Settings.swift` | Add `policyKdfPins`. |
| `macos/Sources/PvaultMenuBar/Views/SettingsView.swift` | Relabel the Touch ID toggle; add "Forget host KDF pins". |
| `macos/Sources/PvaultMenuBar/Views/PopoverView.swift` | "Rules…" footer button; pass `onEditRule` to `ApprovalCard` (`PopoverView.swift:161-170`). |
| `macos/Sources/PvaultMenuBar/Views/ApprovalCard.swift` | `onEditRule` closure and "Edit Rule…" button. |
| `macos/Tests/PvaultMenuBarTests/*` | New tests (see Tests) and the `Fixtures/policy-client.ndjson` copy. |
| `README.md` | New "Editing tool rules from the Mac" section: what is editable, password and Touch ID handling, KDF pin, approval cancellation on sign, `policy-stdio` on the host, threat-model notes (secret names visible to a Mode H relay). |

## Tests

### `vault` unit tests
- `policy/toml_lines.rs`: the moved tests stay green. `commands/tool.rs` and `commands/approver.rs` tests are unchanged.
- `policy/edit.rs`:
  - A fixture with comments everywhere, two tools (including a dotted tool name `my.tool`), `[settings]`, `[[agent_sockets]]` and `[[approvers]]`: editing one key changes only that key's span (byte comparison of the rest).
  - A single-line replace keeps its trailing comment using quote-aware scanning (e.g. `["#flag"] # keep`), and places it on the opening line when wrapping past 120 bytes; missing trailing `\n` at EOF is handled cleanly.
  - A multi-line array is replaced; a rendered line over 120 bytes goes multi-line.
  - Insert into an existing `[tools.X.args]`; create a missing `.args` / `.env` table (including `[tools."my.tool".args]`).
  - Env add, change and remove; a bare literal stays untouched when unchanged.
  - Absent value → key deleted. `sole_options` `null` vs `[]`. `max_extra_positionals` set and unset.
  - Dotted-key (`args.deny_options = []`) and inline-table (`args = {}`, `env = {}`) definitions are refused even when editing another key. An unknown tool → `tool_not_configured`.
  - Empty edits are the identity.
  - `exec`, `sha256`, `interpreter*`, `preset` and `mode` are byte-identical.
  - A postcondition failure is detected (inject a corrupt render through a test hook).
- `policy_edit/wire.rs`: known-answer vectors for every MAC and `K_sess`; prefixes differ from `AUTH_C_PREFIX` / `AUTH_S_PREFIX`; pin parsing (bad hex, bad length, bad id).
- `policy_edit/ndjson.rs`: every fixture line (including `rate_limited` and `session_expired`) parses and re-serializes byte for byte; an `init` line is never echoed in errors.
- `policy_edit/model.rs`: `ToolRule` → `ToolRules` → `apply_tool_edits` round trip; `EffectiveJson` matches the projected fields of `effective_rules(…, HostH, &[])` (`allow_sets[0]`, `effective_sole_options`, `stdin_allowed`, etc.); `PresetRulesJson` includes `required_static_env` and `getopt_long`.
- `daemon/policy_edit.rs`: unit test of the daemon write-and-restore helper with an injected `.sig` write failure after `write_atomic(policy.toml)` restores the previous `policy.toml` bytes.
- `commands/policy_edit.rs`: `run_check` verdicts for allow, approve (rule text) and deny (code); omitted `argv` returns only `effective`.
- `approver/engine.rs`: `ssh_args_exact` covers both subcommands.

### `vault` integration — `vault/tests/policy_edit.rs` (feature `insecure-test-kdf`)
- **Auth:**
  - Success audits `policy_edit_auth allowed` before `record_success`. A wrong password → `auth_failed`, audits `denied` and counts in the admin rate limiter; repeated failures → `rate_limited`.
  - Parallel pre-opened burst: open N connections, collect N challenges, fire N wrong `policy_edit_auth_response` in parallel → at most `AUTH_FAILURE_THRESHOLD` return `auth_failed`, the rest return `rate_limited` (serialized under `state` lock).
  - Locked vault → `vault_locked` (and rate-limited attempts while locked still use the `admin_auth` path).
  - `policy_edit_auth_init` / `_response` on a fully `authenticated` connection → `invalid_request`; on an active `policy_edit` session → `protocol_violation`; `pending_pe_challenge` cannot be consumed by `auth_response` and vice versa.
- **Scope:**
  - After policy-edit auth, `secret_get`, `secret_list`, `policy_sign`, `approve` and `passwd_rewrap` → `auth_failed`; `status`, `lock`, `stop`, `auth_init`, `auth_response`, `auth_unlock`, `policy_edit_auth_*` → `protocol_violation` (closed); unknown/malformed `op` inside `policy_edit` → MAC'd `invalid_request` (closed).
  - `policy_edit` without an active policy-edit session (both pre-auth and on a fully authenticated admin connection) → `invalid_request`.
  - A `PNAVPEDT-C` MAC submitted as `auth_response` → `auth_failed` (splice test).
- **Integrity:** a bad request MAC, bad Base64, `seq` replay and `seq` skip → `protocol_violation`, audited, connection closed.
- **Read:**
  - Returns the exact on-disk bytes, `pair_digest`, `stored_counter` and secret names (asserts no value bytes appear in the frame).
  - An unsigned hand edit on disk → `policy_signature_invalid`.
- **Preview/commit:**
  - A happy path writes both files `0600`, advances the counter, audits `policy_sign` with `socket: Some("policy_edit")`, cancels pending approvals and revokes an approver stream.
  - A base mismatch at preview → `policy_conflict`.
  - A CLI `pvault policy sign` committed between preview and commit → `policy_conflict` at commit, files untouched.
  - Conversely, a CLI `policy_sign_confirm` after a concurrent Mac commit → `policy_conflict` before any signature is issued, so the CLI never overwrites the Mac commit.
  - An oversized preview reply exceeding `MAX_FRAME_LEN` returns MAC'd `policy_invalid` (never `protocol_violation`).
  - Lock → unlock between ops → `vault_locked`.
- **Keepalive:** with `PVAULT_TEST_FRAME_TIMEOUT_MS=500` and `PVAULT_TEST_PE_KEEPALIVE_MS=150`, a `policy-client` session idle for 2 s survives through `ping`.
- **`policy-client` (local transport):**
  - Golden NDJSON flow: `load`, `preview`, `commit` → `committed` + `loaded`.
  - `--kdf-pin` mismatch exits 1 before `policy_edit_auth_response` (no `policy_edit_auth` audit entry).
  - A digest mismatch returned by a mock daemon holding `K_auth` → `protocol_error`.
  - `session_expired` with `PVAULT_TEST_PE_SESSION_MAX_MS=200`.
- **`policy-stdio`:** a non-`Control` frame → exit 1 `protocol_violation`; a stale-binary daemon → `daemon_stale_binary`; fixture files byte-identical between `vault/tests/fixtures/` and `macos/Tests/PvaultMenuBarTests/Fixtures/`.

### `macos` — `swift test` (on macOS)
- `PolicyEventDecodingTests`: decode every `policy-client.ndjson` event (including `rate_limited` and `session_expired`); `ToolRules` encodes to the fixture's command lines.
- `PasswordCacheTests`: active expiry at 600 s with an injected clock and timer scheduler (no extension on use); wipe on injected `willSleep`, `screenIsLocked`, Lock, `auth_failed`, `requireTouchID` `true → false`, `sshTarget` change, and termination; the buffer reads all zero after wipe.
- `PromoteTests`: `leadingPath`; refusal for empty `""` token, `*`, `\`, `[REDACTED:`, the truncation suffix and option-led tools; preset materialization for Allow; own-approve-rule removal offer only for own entries.
- `DraftMergeTests`: on reload, drafts survive only for tools with unchanged base `rules`.
- `DisplayEscapingTests`: `\`, C0/DEL, C1, `U+00AD`, `U+061C`, `U+180E`, `U+200B–U+200F`, `U+2028–U+2029`, `U+202A–U+202E`, `U+2060–U+2069`, `U+FEFF` become escaped forms.

### Build and lint gates (every phase)
- `CC=/bin/false cargo build -p pentimento-agent-vault`.
- `cargo tree -p pentimento-agent-vault -e normal` lists no `ureq`, `rustls`, `ring` or `aws-lc`.
- `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `cargo test`, `cargo test -p pentimento-agent-vault --features insecure-test-kdf`.
- P2/P3: `swift test --package-path macos` and `macos/scripts/build-app.sh`.

### Manual tests
- **P1:** on Linux, run `pvault policy-client` locally with NDJSON by hand: load, preview a `deny_options` change, commit, then `pvault policy verify` and `pvault audit tail`. Repeat through `--ssh localhost`.
- **P2:**
  - On a Mac: Rules… → paste the master password via ⌘V from a password manager → paste a whitespace-separated prefix row via ⌘V → edit `deny_options`, `workspaces` and an env secret → Review & Sign → verify on the host that only those lines changed (`diff` of `policy.toml`).
  - With Touch ID on: load, preview start, and final Sign each prompt once; disabling Touch ID wipes the cached password. Sleep the Mac and lock the screen with the window open; on return the password is asked again.
  - A wrong password wipes the cache and re-prompts.
  - Run `pvault passwd` on the host → KDF pin sheet.
  - Edit on the host meanwhile → `policy_conflict` → reload keeps drafts of unaffected tools.
- **P3:** trigger an approval for `gh pr merge 12`, click "Edit Rule…", stage Deny `pr merge`, check the advisory verdict "denied", sign, and confirm that the approval is cancelled and that the next `gh pr merge` is denied.

## Failure modes & decisions

| Failure | Behaviour |
|---|---|
| Vault locked on the host | `error{vault_locked}` before auth; the window shows "Vault is locked on <host>; run `pvault unlock` there". The password stays cached. |
| Wrong password | `auth_failed`; admin rate limiter counts it; audited `policy_edit_auth denied`; cache wiped; password re-prompted. |
| Rate limited | `rate_limited{retry_after_secs}`; message with the wait; password kept. |
| Unknown `kdf_id` from the challenge | `invalid_request` ("unsupported kdf id") from `KdfId::from_byte`; nothing derived; exit 1. |
| KDF pin mismatch | `kdf_pin_mismatch` before derivation; pin sheet (Cancel / Trust & Retry); stronger warning on paranoid → vault. |
| On-disk `policy.toml` unsigned or invalid | `read` fails with `policy_signature_invalid` / `policy_rollback` and the daemon's message; the editor tells the user to sign or revert on the host (no `--rebase-unsigned` in the GUI). |
| Policy changed between load and save, or between preview and commit | `policy_conflict`; nothing written; automatic reload; drafts kept only for tools whose base `rules` is unchanged. |
| Daemon rejects the candidate (`policy_invalid`, `forbidden_env`, exec inside a new workspace, …) | MAC'd error; the review sheet shows the message verbatim; drafts kept; a new session is needed (the connection closed). |
| Tool defined through dotted keys or inline tables, or removed on the host | `policy_invalid` "edit policy.toml by hand" or `tool_not_configured`; drafts kept. |
| Candidate larger than 262 144 bytes | `policy_invalid` from the helper; nothing sent. |
| Review left open for more than 300 s | `session_expired`; Sign disabled; "Re-run preview" starts a new session (Touch ID again when required). |
| `.sig` write fails after `policy.toml` | The daemon restores the previous `policy.toml` and replies `io_error`. If the restore fails too, the message tells the user to run `pvault policy verify` on the host. |
| `commit_policy` fails after both files are written (e.g. `vault.pv` write) | Error shown. The files are a valid newer signed pair, which the next `policy_verify` self-heals as with the CLI flow (`verify_global_policy_pv`). |
| Bad MAC or `seq` (relay tampering) | `protocol_violation`; audited; closed; the window shows "relay tampering or protocol error". |
| Unauthenticated `error` frame after `ready` | Shown as "connection error (unauthenticated): <code>"; no state change beyond ending the session. |
| Older host `pvaultd` / `pvault` without policy-edit support | The daemon rejects the unknown message as a protocol error, or `policy-stdio` is missing; the window shows "upgrade pvault on the host". |
| Stale daemon binary on the host | `policy-stdio` exits `daemon_stale_binary`; message tells the user to restart the daemon. |
| `ssh` fails (BatchMode, host key, timeout) | `error` with the sanitized `ssh` stderr line; password kept. |
| Mac sleeps or locks during a session | Cache wiped; helper terminated; the daemon drops the pending preview on disconnect; drafts kept. |
| Touch ID required but unavailable | Load and save refused with a message; no password fallback. |
| Touch ID cancelled | Operation not started; password kept. |
| Commit while approvals are pending | All pending approvals are cancelled and approver streams revoked, as with `pvault policy sign`. The review sheet warns beforehand; the menu bar engine reconnects. |
| Window closed with drafts | Confirmation dialog; on discard, drafts dropped and password wiped. |
| App quit | Password wiped; helper terminated; drafts discarded without prompt. |
| More than 4096 secrets | `secrets_truncated: true`; the picker says the list is partial; free-text names still allowed. |
| Promote token contains `*`, `\`, `[REDACTED:` or the truncation suffix, or the tool is option-led | "Stage" disabled with the reason; manual editing still possible. |
| Promote to Allow with empty explicit `allow_prefixes` and a preset | Preset defaults copied into the draft first, with a notice. Without this, the new list would replace them. |
| Matched approve rule comes from a preset or a manifest | Explained in the promote sheet; it cannot be removed in v1. |
| `stdin` with a `force_stdin_false` preset (psql) | Toggle disabled and annotated. |

## Out of scope

1. Adding, removing or rehashing tools, and editing `mode`, `exec`, `sha256`, `interpreter`, `interpreter_sha256` or `preset`.
2. Editing `[settings]`, `[[agent_sockets]]`, `[[approvers]]` or project `.pvault.toml` manifests.
3. Remote unlock, TTL extension, lock or stop from the Mac.
4. A raw TOML editor, and rebasing on unsigned on-disk edits.
5. Any change to `approver.sock`, `Role::Approver`, `pvault-tg` or the approver NDJSON protocol.
6. Encrypting relayed bodies: SSH protects them in transit, and a Mode H relay seeing policy text and secret names is accepted (see Threat Model).
7. Storing the master password in the Keychain or the Secure Enclave, and Touch ID as a password substitute.
8. Linux, iOS or Windows editor clients.

## Rollout

- **P1:** land `toml_lines` / `edit`, the policy-edit session in `pvaultd`, `policy-stdio`, `policy-client`, `policy-check`, the new error codes and audit event, and the fixture; done when every Rust test and build/lint gate is green and the P1 manual test passes.
- **P2:** land the Rules window, `PasswordCache`, Touch ID gating, KDF pin flow, review sheet and README section; done when `swift test` and `build-app.sh` succeed on macOS, the P2 manual tests pass and every P1 gate is green.
- **P3:** land "Edit Rule…" on `ApprovalCard`, the promote sheet and advisory `policy-check`; done when the promote tests pass, the P3 manual test passes and every P1/P2 gate is green.

## As-built notes

- **Strict `deny_unknown_fields` on empty ops/commands:** `PeRequest::{Read {}, Ping {}}`, `PeReply::Pong {}`, `PolicyClientCmd::Load {}`, and `PolicyClientEvent::Ready {}` are empty struct variants rather than unit variants so serde rejects trailing unknown keys (e.g. `{"op":"read","extra":1}`, `{"cmd":"load","extra":1}`) while serializing identically on the wire.
- **Trust & Retry pins the exact accepted KDF values:** instead of retrying without `--kdf-pin`, `PolicyEditorModel.trustAndRetry()` passes `--kdf-pin <observed_salt>:<observed_kdf_id>` from the mismatch sheet so a relay/host cannot swap parameters between the prompt and the retry. Cancelling the password prompt, cancelling Touch ID, or any cache wipe clears the pending override.
- **Zeroized command reader buffer:** `policy-client`'s stdin reader thread pre-allocates a single `Zeroizing<Vec<u8>>` with capacity `MAX_COMMAND_LINE + 1` and zeroizes it between lines so `read_until` never reallocates and leaves unzeroized slices on the heap (`std::io::stdin()`'s internal 8 KiB buffer remains a known stdlib copy).
- **TOML surgical editor & CLI details:** `apply_tool_edits` validates `secret:<n>` / `literal:<v>` spelling up front (returning `policy_invalid` naming `tools.<n>.env.<VAR>`); the 120-byte wrap threshold counts key + value excluding trailing comment; `parse_kdf_pin` requires canonical decimal `u8` (rejecting `:01` / `:+1`); `run_client` validates `--ssh` / `--remote-bin` before starting the coordinator (exit 2 on invalid values).
- **macOS editor refinements:** `PolicyEditorModel` subscribes directly to `sshTarget`/`remoteBin` with `removeDuplicates().dropFirst()` so host changes clear drafts even when the password cache is cold; `PromotePlanner.block` evaluates the draft's latest `policy-check` effective `leading_options` (`effectiveByTool[tool] ?? tool.effective`); `PromoteSheet` defaults the target picker to Deny (least permissive) and keeps the sheet open after Stage to display the advisory verdict.
- **Verification scope:** All P1 Rust unit/integration suites, `clippy`, `fmt`, `CC=/bin/false`, dep-tree, and static macOS checks passed on Linux, and non-UI Swift tests (`PolicyEventDecodingTests`, `DisplayEscapingTests`, `PasswordCacheTests`, `DraftMergeTests`, `PromoteTests`) were additionally compiled and run under `swift:5.9-jammy` Docker. Full macOS SDK compilation (`swift test --package-path macos`, `bash macos/scripts/build-app.sh`) and P2/P3 manual smoke tests require a macOS 13+ host.
