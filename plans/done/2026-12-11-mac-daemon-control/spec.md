# macOS Daemon Control (Vault Status, Lock/Unlock, TTL and Audit Viewer in PvaultMenuBar)

**Date:** 2026-12-11
**Scope:** /wrk/dev/agent-vault
**Status:** approved

## TL;DR

**P1 — Control session, relay and helper (`vault/`)**
- **What:** `admin.sock` gets a scoped *control session* (`ctl`). A MAC-protected session serves `status`, `extend_ttl`, `audit_tail` and `audit_verify`. A separate `ctl_unlock` message unlocks a locked vault from a `ROOT` sent in a `RootKey` frame. `pvault ctl-stdio` relays `Control` + `RootKey` to a `Trusted` daemon only; `pvault ctl-stdio --control-only` relays `Control` only (allowing a stale daemon for Lock/Status). `pvault ctl-client` (bundled in the Mac app) is a short-lived NDJSON helper.
- **Why:** the Mac can see and steer the vault without a host shell. Neither path ever sets `AdminConn::authenticated` on its connection, so session ops (`extend_ttl`, `audit_tail`, `audit_verify`) never send `ROOT` or `K_auth` — while Unlock carries the explicit Mode H trade-off below. `audit_tail` returns raw JSON lines under a byte budget, so it never overflows `MAX_FRAME_LEN`.
- **You decide/do:** upgrade `pvault` and restart `pvaultd` on the host, then rebuild the Mac app. Nothing else.
- **Does NOT:** open a network port, touch `approver.sock` / `Role::Approver`, start or stop `pvaultd`, return secret values, change policy, or add a Cargo dependency.

**P2 — Vault controls in the popover + one shared password cache (`macos/`)**
- **What:** a Vault strip under the popover status bar shows status and offers **Unlock…**, **+TTL**, **Lock** and **Details**. Lock needs only a confirmation click. Unlock and +TTL use the shared `PasswordCache` and, when enabled, Touch ID.
- **Why:** a panic lock is one click away. Unlock and TTL changes no longer need `ssh host pvault unlock`.
- **You decide/do:** confirm Lock. Type the vault password when the cache is cold (or confirm sending `ROOT` when the cache is warm). Accept the documented trade-off: **Unlock sends `ROOT` (not the password) through the host relay** — in Mode H, a relay that captures `ROOT` can decrypt `vault.pv` (gaining secrets, `K_auth`, `audit_mac_key` and `signer_seed`, which `pvault passwd` does not rotate; same trust as `ssh host pvault unlock`). +TTL and the audit viewer never send `ROOT` or `K_auth`.
- **Does NOT:** store the password on disk or in the Keychain, poll the host in the background, or ask Touch ID for Lock or Status.

**P3 — Audit window (`macos/`)**
- **What:** an **Audit…** button next to **Rules…** opens a native window. It lists recent audit entries with search, filters (event, tool, outcome), expandable raw JSON, Refresh and a **Verify Chain** banner.
- **Why:** you can review what agents ran and check log integrity from the Mac. For a relay that has not previously captured `ROOT` via Unlock, verify results and lines arrive MAC'd over the session and **Verify Chain** cryptographically attests the hash/MAC/checkpoint chain.
- **You decide/do:** pick how many lines to load (100–2000). Re-enter the password or Touch ID as required.
- **Does NOT:** edit, export, rotate or truncate the audit log, or cryptographically verify listed lines until you click **Verify Chain**.

## Problem(s)

1. **Vault lifecycle still needs a host shell.** The popover shows only `locked` and TTL from the approver stream (`macos/Sources/PvaultMenuBar/Views/PopoverView.swift:304-344`, `macos/Sources/PvaultMenuBar/Engine.swift:37`). Its footer offers only **Rules…** and **Quit** (`PopoverView.swift:52-76`). Unlock, lock and status are CLI commands (`vault/src/lib.rs:201-203`, `vault/src/commands/unlock.rs:66-113`). The policy-editor spec explicitly left remote unlock, TTL and lock out (`plans/done/2026-12-10-mac-policy-editor/spec.md:50`, `:663`).

2. **The existing admin paths are unsafe behind a relay.** `auth_response` and `auth_unlock` both set `authenticated = true` (`vault/src/daemon/admin.rs:1028`, `:1195`). That unlocks every full-admin handler, including `secret_get` (`admin.rs:560-578`). `ExtendTtl`, `AuditVerify` and `AuditTail` sit behind that flag (`admin.rs:526-539`, `:596-635`). A policy-edit session cannot reach them (`vault/src/daemon/policy_edit.rs:192-220`). `relay_frames` forwards only `Control` frames (`vault/src/commands/approver.rs:396-422`), so a `RootKey` frame cannot cross `policy-stdio` today.

3. **`audit_tail` can overflow a frame and is not machine-readable.** `AuditTail` accepts up to 10 000 lines (`admin.rs:65-66`, `:622-635`) and writes them in one `Control` frame. `write_frame` refuses bodies above `MAX_FRAME_LEN - 1` with `protocol_violation` (`vault/src/ipc/frame.rs:17`, `:320-333`), which `handle_admin_conn` then audits as a protocol violation (`admin.rs:238-243`). `tail_lines` also runs every line through `escape_display` (`vault/src/audit.rs:975-1013`), which doubles every `\` (`vault/src/tty.rs:264-284`). The result is no longer JSON a GUI can filter.

4. **The Mac password cache, Touch ID and KDF pins serve only the Rules window.** `PasswordCache` has one `onWipe` closure (`macos/Sources/PvaultMenuBar/PasswordCache.swift:84`), claimed by `PolicyEditorModel` (`macos/Sources/PvaultMenuBar/PolicyEditor.swift:153-155`). Closing the Rules window always wipes it (`PolicyEditor.swift:1013-1019`). The Touch ID toggle text covers only approvals and rules (`macos/Sources/PvaultMenuBar/Views/SettingsView.swift:47-48`, `macos/Sources/PvaultMenuBar/TouchID.swift:26-27`). The password prompt promises the password "never crosses SSH" (`macos/Sources/PvaultMenuBar/Views/PasswordPrompt.swift:155`) without saying what Unlock would send. `StatusInfo` lacks the session TTL cap (`vault/src/ipc/proto.rs:119-131`).

## Goals

1. Show vault status from the Mac, including `session_ttl_cap_secs` (Problems 1, 4).
2. Lock the vault from the Mac with one confirmed click and no secret (Problem 1).
3. Unlock a locked vault from the Mac with an honest, documented Mode H trade-off (`ROOT` crosses the relay during Unlock, equivalent to `ssh host pvault unlock`); never set `AdminConn::authenticated` on the connection (Problems 1, 2).
4. Extend the TTL, read audit lines and verify the chain through a MAC'd scoped session, keeping `ROOT` and `K_auth` on the Mac (Problem 2).
5. Return raw audit lines bounded by count and bytes, always within `MAX_FRAME_LEN` (Problem 3).
6. Share one RAM-only `PasswordCache`, one Touch ID rule and one KDF pin store across Unlock, +TTL, Audit and Rules, with predictable wipe rules (Problem 4).
7. Keep `pentimento-core` and `pentimento-agent-vault` offline, HTTP-free, TLS-free and C-free (`CC=/bin/false cargo build -p pentimento-agent-vault`), `default-members = ["core", "vault"]`, no new Cargo dependencies, and `vault/src/daemon/approver.rs` plus `vault/src/approver/{wire,key,ndjson}.rs` untouched (all problems).

## Non-goals

1. Starting, stopping or restarting `pvaultd` from the Mac.
2. `passwd`, secrets, inbox, approvals or policy operations over the control session.
3. Exporting, rotating or editing the audit log.
4. Auditing TTL extensions. Neither the CLI nor the new path writes an entry for them; the `ctl_auth` entry records the session.
5. Changing `approver.sock`, `Role::Approver`, `pvault-tg` or the approver NDJSON protocol.
6. Background status polling.

## Architecture Overview

```
 Mac                                                   Linux host
 ┌───────────────────────────────────────────┐        ┌───────────────────────────────────────────────┐
 │ PvaultMenuBar.app (Swift)                 │        │                                               │
 │  Popover Vault strip ─┐                   │ ssh -T │  pvault ctl-stdio ──frames──► admin.sock ──┐  │
 │  Audit window ────────┼─ PasswordCache    │═══════►│  (pidfile holder verified; in: Control +   │  │
 │  Rules window ────────┘  (SeedBuffer,     │        │   RootKey, out: Control; never parsed)     │  │
 │    │ NDJSON              600 s, shared)   │        │                                            │  │ pvaultd
 │    ▼                                      │        │  pvault policy-stdio ────────► admin.sock ─┤  │
 │ Contents/MacOS/pvault ctl-client          │        │  (Control only, unchanged)                 │  │
 │   pin check → Argon2id → ROOT → K_auth    │        │                                            │  │
 │   session: K_sess MACs (ROOT stays here)  │        │  pvault approver-stdio ──────► approver.sock┤ │
 │   unlock: ROOT in one RootKey frame       │        │  (unchanged)                               │  │
 │ Contents/MacOS/pvault policy-client       │        │  agent shims ────────────────► agent.sock ─┘  │
 └───────────────────────────────────────────┘        └───────────────────────────────────────────────┘
```

- `pvaultd` still binds only Unix sockets. The control session reuses `admin.sock` and `Role::Admin`.
- The relay is untrusted for integrity. Every session message carries a MAC under `K_sess`. The unlock path is the single, explicit exception: it sends `ROOT`.
- `ctl-client` is the same multi-call binary that `build-app.sh` bundles as `Contents/MacOS/pvault`.

## Threat model & invariants

Modes as in `README.md` ("Threat Model Honesty: Mode H vs Mode C"). Invariants I1–I10 of the remote-approvals spec stay in force; policy-edit invariants E1–E7 stay in force **unless a Mode H relay has previously captured `ROOT` via Unlock** (see below). This feature adds:

1. **C1 — Password locality.** The vault password never leaves the Mac. It lives in `PasswordCache` and briefly in `ctl-client`.
2. **C2 — Key locality for sessions.** `status`, `extend_ttl`, `audit_tail` and `audit_verify` run in a MAC'd session. `ROOT` and `K_auth` never cross SSH for them.
3. **C3 — Explicit unlock intent.** `ctl-client` sends `ROOT` only when its first command is `unlock`. A forged `locked: true` challenge during any other command yields `vault_locked` before any derivation. Only the user's **Unlock…** click produces an `unlock` command.
4. **C4 — Scoped authority.** A control session serves only `ping`, `status`, `extend_ttl`, `audit_tail` and `audit_verify`. `ctl_unlock` opens no session. Neither path sets `AdminConn::authenticated`.
5. **C5 — No secret frames.** `ctl-stdio` forwards only `Control` and `RootKey` frames from the Mac and only `Control` frames back. `SecretIn`, `SecretOut`, `PolicyBytes`, `Stdin`, `StdinEof`, `Stdout` and `Stderr` never cross it.
6. **C6 — Bounded replies.** Every control reply fits in one frame by construction, with a final size check.
7. **C7 — Session ends with the vault.** Each op checks `unlock_epoch`; a lock → unlock in between ends the session with `vault_locked`.

### The Mode H unlock trade-off (honest)

**Unlock** sends `ROOT` through `ctl-stdio` (only when `ctl-stdio` verifies the daemon binary is `Trusted`, matching `pvault unlock`). A same-UID adversary on the host can replace or `ptrace` that relay and learn `ROOT`. Because `vault.pv` is readable by the same UID, `ROOT` decrypts `vault.pv` and yields `K_auth`, **every secret value, `audit_mac_key` and `signer_seed` (the policy signing key)** (`admin.rs:1092-1115`). **`pvault passwd` (`admin.rs:1210-1240`) re-keys `vault.pv` under a new salt/`K_auth` but does NOT rotate `signer_seed`, `audit_mac_key` or existing secrets**: full recovery after a suspected Mode H compromise requires rotating secrets and re-creating the vault (and copies or backups of `vault.pv` made before `passwd` remain openable with that `ROOT`). This is the same trust as typing the password into `ssh host pvault unlock`. The relay learns `ROOT`, not the password itself; recovering the password still requires an offline Argon2id guess per candidate (at `kdf_id = 1` if unpinned on first use, or the pinned KDF once pinned).

**After `ROOT` is captured via Unlock:** because `K_auth = derive_keys(ROOT).k_auth` and `K_sess` derives from `K_auth` plus the plaintext nonces (`nonce_s`, `nonce_c`), a relay that has ever captured `ROOT` can — until `pvault passwd` rotates `K_auth` — compute `K_sess` for both control sessions (`PNAVCTRL-K`) and policy-edit sessions (`PNAVPEDT-K`), emulating or tampering with `ready{session}`, `status{authenticated: true}`, `ttl_extended`, `audit_verify{ok: true}` and policy-edit replies. `pvault passwd` stops only **new** sessions: it swaps `K_auth` in place without changing `unlock_epoch`, and the daemon does not cap a session's lifetime (`SESSION_MAX_SECS` is enforced by the client), so a session the adversary opened before `passwd` keeps working (e.g. repeated `extend_ttl`) until the vault is locked. After a suspected compromise, run `pvault passwd` **and then Lock**. Furthermore, because decrypting `vault.pv` permanently exposes `audit_mac_key` and `signer_seed`, the adversary can forge valid MAC'd audit entries and signed checkpoints on disk so even a genuine **Verify Chain** passes a rewritten log. Closing this gap while unlocking remotely would require an authenticated ephemeral key exchange against a hardware/pinned daemon key, which is out of scope.

Even on a single Unlock, `server_mac` proves only that the peer holds `K_auth` derived from the `ROOT` just sent; `PNAVCTRL-U`/`V` binding `ttl_secs` prevents cross-protocol splicing and accidental mismatch, not forgery by a relay that saw `ROOT` (so `unlocked.ttl_secs` is relay-forgeable). Because of that, **the Mac never saves a TOFU KDF pin from `unlocked`** — pins are saved only after `ready{session}` or `already_unlocked` (where `ROOT` never left the Mac). A user who only ever clicks Unlock stays unpinned until their first MAC'd session op (`+TTL`, Audit or Rules); the Unlock panel notes `"Host KDF not yet pinned"` when unpinned. The post-unlock status refresh only reconciles benign errors or `server_mac` mismatches; it does not defend against a rogue relay.

Unlike unlock, `policy-edit`, `extend_ttl`, `audit_tail` and `audit_verify` never send `ROOT` or `K_auth`. For a relay that has **not** previously captured `ROOT`, a tampered relay can drop or delay them, or (on first unpinned use only) offer `kdf_id = 1` instead of `2` for a single offline-guessable `client_mac`, but cannot read keys, forge replies or escalate.

| Adversary | Can | Cannot |
|---|---|---|
| Prompt-injected agent, Mode H (same UID on host, **before** any Unlock leaks `ROOT`) | Replace `pvault ctl-stdio`; drop, delay or forge unauthenticated frames (`status`, `error`, the unlock reply); **make a Lock look successful while the vault stays unlocked** (dropping plain `lock` and forging `ok` + `status{locked: true}`); **learn `ROOT` if you click Unlock** (see next row); try to coerce Unlock by forging `locked: true` (mitigated by explicit warm-cache `ROOT` confirmation + live approver-stream mismatch warning); append unverified JSON lines to `audit.log` (caught by **Verify Chain**); read relayed audit lines (already readable on disk); on first unpinned use, offer `kdf_id = 1` (or its own salt) for a cheaper offline Argon2id guess on `client_mac` or `ROOT`; lock the vault (it could already connect to `admin.sock`). | Learn the password directly; learn `ROOT` or `K_auth` from +TTL, Audit or Rules; poison a KDF pin via a forged `unlocked`; obtain a full admin session from a control session; inject, alter, reorder or replay MAC'd session requests, replies or `audit_verify` results; pass **Verify Chain** on forged log lines; make the helper send `ROOT` without an explicit Unlock click (plus warm-cache confirmation). |
| Prompt-injected agent, Mode H (**after** an Unlock has leaked `ROOT`) | Decrypt `vault.pv` to steal all secrets, `K_auth`, `audit_mac_key` and `signer_seed`; re-unlock the vault at will by replaying the captured `ROOT` to `ctl_unlock` or `auth_unlock` (so pressing Lock does not evict the adversary until `pvault passwd`); forge MAC'd control and policy-edit session replies (including `(authenticated)` status and `audit_verify ok: true`) until `pvault passwd` rotates `K_auth`, and keep driving any session opened before `passwd` until the next Lock; permanently forge on-disk audit chains and policy signatures until secrets are rotated and the vault is re-created. | Recover the plaintext master password without offline Argon2id guesses. |
| Agent in a container, Mode C | Nothing new. `admin.sock` and `run/` are not mounted. | Reach the relay or the socket. |
| Network attacker | Nothing beyond SSH's guarantees. | Read or modify the traffic. |
| Unattended unlocked Mac | Use a warm cache within 600 s for Unlock (with confirmation), +TTL or Audit, unless `requireTouchID` is on; press Lock. | Use the cache after sleep, screen lock, Lock, `auth_failed`, Touch ID disable, host change, closing the last Rules/Audit window or 600 s. |
| Malware in the Mac user session | Read app or helper memory while the cache is warm. | Nothing the OS would not already allow; out of scope. |
| Malicious content in `audit.log` (bidi or control characters, huge lines) | Make strings look odd; fill the line budget; forge unverified lines until **Verify Chain** runs. | Spoof UI chrome or bypass escaping (`DisplayEscaping.visible` + `Text(verbatim:)`); overflow a frame (C6); pass **Verify Chain** (unless `audit_mac_key`/`signer_seed` were leaked via `ROOT`). |

## Wire protocol & daemon handlers

### Messages (`vault/src/ipc/proto.rs`)

`PROTO_VERSION` stays `1`. All additions are new `ClientMsg` / `DaemonMsg` variants that travel in `Control` frames. Only `ctl_unlock` is followed by one `RootKey` frame.

```rust
// ClientMsg (admin.sock only)
CtlAuthInit,
CtlAuthResponse { nonce_c: String, client_mac: String },        // 64 hex each
CtlUnlock { nonce_c: String, client_mac: String, ttl_secs: u64 }, // then one RootKey frame (32 bytes)
Ctl { seq: u64, body_b64: String, mac: String },                 // body_b64 = std Base64 of UTF-8 JSON

// DaemonMsg
CtlChallenge { nonce_s: String, salt: String, kdf_id: u8, locked: bool },
CtlAuthOk { server_mac: String },
CtlUnlockOk { server_mac: String, ttl_secs: u64 },
CtlReply { seq: u64, body_b64: String, mac: String },
```

Wire tags: `ctl_auth_init`, `ctl_auth_response`, `ctl_unlock`, `ctl`, `ctl_challenge`, `ctl_auth_ok`, `ctl_unlock_ok`, `ctl_reply`.

`StatusInfo` (`proto.rs:119-131`) gains one field:

```rust
#[serde(default, skip_serializing_if = "Option::is_none")]
pub session_ttl_cap_secs: Option<u64>,
```

- `status_info_locked` (`vault/src/daemon/mod.rs:639-675`) always sets `None`. Its `Unlocked` arm (`:653-673`) is extracted into `pub(crate) fn status_info_unlocked(&self, st: &UnlockedState, pending: u32) -> StatusInfo` (`session_ttl_cap_secs: None`), so `approver.sock` replies (`vault/src/daemon/approver.rs:544`, `:630`, `:638`) serialize byte for byte as today and `approver.rs` stays untouched.
- A new `pub(crate) fn admin_status_info_unlocked(&self, st: &UnlockedState) -> StatusInfo` reads and saturates `u32::try_from(self.approvals.pending_count()).unwrap_or(u32::MAX)` internally (obeying `state` → `approvals`), calls `status_info_unlocked(st, pending)`, and sets `session_ttl_cap_secs = Some(session_ttl_cap(st))` (`mod.rs:411-416`). `pub(crate) fn admin_status_info(&self)` acquires `self.state` once and returns `self.admin_status_info_unlocked(st)` when `Unlocked(st)` or `self.status_info_locked(&state, pending)` when `Locked`. The admin `Status` handler (`admin.rs:487-490`) uses `admin_status_info()`, and the control `status` / `extend_ttl` ops call `shared.admin_status_info_unlocked(st)` inside `with_unlocked` (which passes `&mut UnlockedState`), so a concurrent lock can never produce a MAC'd `locked: true` reply.

No new `ErrorCode`. `ErrorCode::ALL.len()` stays `58` (`vault/src/lib.rs:525`) and the non-deny count stays `36` (`proto.rs:620`).

### Keys and MACs (`vault/src/ctl/wire.rs`)

All MACs are `blake3::keyed_hash`. Every prefix is 11 bytes, ends in `\x01` and differs from `PNAVAUTH-C\x01` / `PNAVAUTH-S\x01` and every `PNAVPEDT-*` prefix (`vault/src/policy_edit/wire.rs:23-31`).

| Name | Definition |
|---|---|
| `K_auth` | Existing: `derive_keys(derive_root(password, salt, kdf)).k_auth`. |
| session `client_mac` | `keyed(K_auth, "PNAVCTRL-C\x01" ‖ nonce_s ‖ nonce_c)` |
| session `server_mac` | `keyed(K_auth, "PNAVCTRL-S\x01" ‖ nonce_s ‖ nonce_c)` |
| `K_sess` | `keyed(K_auth, "PNAVCTRL-K\x01" ‖ nonce_s ‖ nonce_c)` |
| request `mac` | `keyed(K_sess, "PNAVCTRL-Q\x01" ‖ u64_be(seq) ‖ body_bytes)` |
| reply `mac` | `keyed(K_sess, "PNAVCTRL-R\x01" ‖ u64_be(seq) ‖ body_bytes)` |
| unlock `client_mac` | `keyed(K_auth, "PNAVCTRL-U\x01" ‖ nonce_s ‖ nonce_c ‖ u64_be(ttl_secs))` |
| unlock `server_mac` | `keyed(K_auth, "PNAVCTRL-V\x01" ‖ nonce_s ‖ nonce_c ‖ u64_be(clamped_ttl_secs))` |

- Framing reuses the policy-edit rules: the receiver decodes `body_b64`, checks size, UTF-8, `seq` and the MAC over the decoded bytes, and only then parses JSON. `seq` starts at `1` and increases by exactly `1`; a reply echoes its request's `seq`.
- `vault/src/policy_edit/wire.rs` exposes its private `keyed` and `open_body` (`:35-41`, `:131-161`) as `pub(crate)`. `open_body` gains a `label: &str` for its error texts; policy-edit callers pass `"policy-edit"`, so their messages stay byte-identical.

### Control ops (JSON in `body`)

Requests:

```json
{"op":"ping"}
{"op":"status"}
{"op":"extend_ttl","ttl_secs":3600}
{"op":"audit_tail","n":500}
{"op":"audit_verify"}
```

Replies:

```json
{"op":"pong"}
{"op":"status","status":{"locked":false,"ttl_remaining_secs":27612,"mlock":"locked","pending_approvals":1,
 "kdf_id":2,"weak_password":false,"signer_fingerprint":"1A2B-…-F809","generation":42,"daemon_pid":4242,
 "session_ttl_cap_secs":86400}}
{"op":"extend_ttl","ttl_secs":3600,"status":{ /* StatusInfo */ }}
{"op":"audit_tail","lines":["{\"seq\":1201,\"ts\":\"2026-12-11T09:14:02Z\",…}"],"cut":[],"requested":500,"truncated":false}
{"op":"audit_verify","ok":true,"files":2,"entries":12345,"checkpoints":41,"info":["…"],"warnings":[],
 "error":null,"info_truncated":false,"warnings_truncated":false}
{"op":"error","code":"vault_locked","message":"vault was locked since this session started"}
```

- `extend_ttl.ttl_secs` must be `>= 1` (else MAC'd `invalid_request`). The reply's `ttl_secs` is the clamped value.
- `audit_tail.n` must be in `1..=CTL_MAX_AUDIT_TAIL` (`2000`), else MAC'd `invalid_request`.
- `lines` are raw audit lines, oldest first, decoded with `String::from_utf8_lossy`. They are **not** passed through `escape_display`; the Mac escapes them for display.
- `cut` lists indices into `lines` of lines cut to `CTL_AUDIT_LINE_MAX` bytes. `truncated` is `true` when older lines were dropped to fit the byte budget.
- Every request and reply type uses `#[serde(deny_unknown_fields)]`; empty variants are empty struct variants (`Ping {}`, `Status {}`, `AuditVerify {}`, `Pong {}`), as in the policy-edit as-built notes.

### `audit_tail` byte budget

`MAX_FRAME_LEN` is 1 048 576 (`frame.rs:17`). A `ctl_reply` envelope is about 110 bytes plus the frame type byte. Base64 adds 4/3. So the decoded body must stay below about 786 000 bytes.

| Constant (`vault/src/ctl/wire.rs`) | Value | Purpose |
|---|---|---|
| `CTL_MAX_AUDIT_TAIL` | `2000` | Maximum `n`. |
| `CTL_AUDIT_LINE_MAX` | `65_536` | Raw bytes kept per line (cut on a char boundary). |
| `CTL_AUDIT_LINES_BUDGET` | `655_360` | Sum of `serde_json::to_string(line).len() + 1` over returned lines. |

- A new `audit::tail_raw(pvault_home, n, line_max, budget) -> PvResult<RawTail { lines, cut, truncated }>` walks files newest first, like `tail_lines`. It cuts any line above `line_max` (marking it as cut), stops before the line that would exceed `budget`, reverses the collected `(line, was_cut)` pairs into oldest-first order, and then builds `lines` and ascending `cut` indices from the reversed vector. `tail_lines` keeps its behaviour by sharing the same walker and mapping `escape_line`.
- Worst case for one line: 65 536 bytes of control characters serialize to 393 216 bytes, still below the budget. The newest line therefore always fits.
- Worst case for the body: 655 360 + `cut` (≤ 2000 × 6) + fixed fields ≈ 668 000 bytes, so ≈ 890 700 bytes of Base64. That is below `MAX_FRAME_LEN`.
- **Final check:** after sealing, the daemon runs `reply_fits(&sealed, MAX_FRAME_LEN)` (`vault/src/daemon/policy_edit.rs:84-94`). If it fails, it drops the oldest `k = (lines.len() / 10).max(1)` lines (`lines.drain(..k)`), remaps `cut` (`cut.into_iter().filter_map(|i| i.checked_sub(k)).collect()`), sets `truncated = true`, and re-seals until it fits. An empty list always fits. `write_control` therefore never fails on size.

`audit_verify` caps `info` and `warnings` at `CTL_VERIFY_LIST_MAX = 64` entries of at most `CTL_VERIFY_ITEM_MAX = 512` bytes each, and `error` at 4096 bytes. It sets `info_truncated` / `warnings_truncated`. The same final `reply_fits` check applies; on failure it empties both lists and sets both flags.

### Daemon state (`vault/src/daemon/ctl.rs`, dispatched from `admin.rs`)

`AdminConn` (`admin.rs:263-275`, constructed at `:229-237`) gains:

```rust
pub(crate) pending_ctl_challenge: Option<CtlChallengeState>,
pub(crate) ctl: Option<CtlSession>,

pub(crate) struct CtlChallengeState {
    nonce_s: [u8; 32],
    unlock_epoch: Option<u64>, // None: issued while locked (unlock path only)
}
pub(crate) struct CtlSession {
    k_sess: Zeroizing<[u8; 32]>,
    next_seq: u64,     // 1 after auth
    unlock_epoch: u64, // UnlockedState::unlock_epoch at auth
}
```

### Dispatch (`admin.rs:475-658`)

1. Right after the policy-edit guard (`admin.rs:486`), add `msg if self.ctl.is_some() => self.ctl_session_dispatch(w, msg)`. It serves only `ClientMsg::Ctl` (still gated by `audit_ok()`). `Status`, `Lock`, `Stop`, `AuthInit`, `AuthResponse`, `AuthUnlock`, `PolicyEdit*`, `CtlAuthInit`, `CtlAuthResponse` and `CtlUnlock` → `protocol_violation` (audited, closed). Everything else → `auth_failed` (closed).
2. `pe_session_dispatch` (`policy_edit.rs:204-214`) adds `CtlAuthInit`, `CtlAuthResponse { .. }`, `CtlUnlock { .. }` and `Ctl { .. }` to its `protocol_violation` arm. A connection never holds both sessions.
3. After the `audit_ok()` gate (`admin.rs:504-507`), next to the policy-edit arms (`admin.rs:518-525`) and before `msg if !self.authenticated` (`admin.rs:526`): `CtlAuthInit`, `CtlAuthResponse`, `CtlUnlock`, and `Ctl` (no session → `invalid_request` "no control session"). On a fully authenticated connection, `CtlAuthInit`, `CtlAuthResponse` and `CtlUnlock` return `invalid_request`.

| Message | Daemon behaviour |
|---|---|
| `ctl_auth_init` | Reject `invalid_request` if `self.authenticated`. `rate_check()` first → `self.rate_limited(w, retry)` (`admin.rs:920-928`; called with no `state` held). Random `nonce_s`. Acquire `state`: if `Unlocked(st)` and `st.deadline <= Instant::now()` (as `with_unlocked` checks at `admin.rs:290-293`), lock immediately via `let old = lock_state(self.shared, &mut guard, LockReason::TtlExpired); drop(guard); drop(old);` (`vault/src/daemon/mod.rs:883`, dropping `old` after releasing `guard` as at `admin.rs:318-320`) so an expired-but-unreaped vault is treated as locked (avoiding a spurious `locked: false` → `vault_locked` race on Unlock). If still unlocked, read `(st.salt, st.kdf_id)` and `unlock_epoch = Some(st.unlock_epoch)`; else drop `state`, read the `vault.pv` header, and set `unlock_epoch = None`. Store `pending_ctl_challenge`. Reply `ctl_challenge{…, locked}`. |
| `ctl_auth_response` | Same shape as `policy_edit_auth_response` (`policy_edit.rs:248-333`). Reject `invalid_request` if `self.authenticated`. Take the challenge (missing → `invalid_request`); `unlock_epoch == None` → `vault_locked`. Pre-lock `rate_check()` → `rate_limited()`. Inside `with_unlocked` (`admin.rs:283-323`): re-check `rate_check()` and, when limited, `audit_unlocked(AdminAuth, rate_limited)` and return a sentinel that writes `RateLimited` after `state` is released. Check `st.unlock_epoch` (else `vault_locked`). Verify `PNAVCTRL-C` with `st.k_auth`. Failure → `record_failure`, best-effort `audit_unlocked(CtlAuth, denied/auth_failed)`, `auth_failed`, close. Success → `audit_unlocked(CtlAuth, allowed)` first, then `record_success`, store `ctl = Some(CtlSession { next_seq: 1, … })`, reply `ctl_auth_ok`. |
| `ctl_unlock` | Reject `invalid_request` if `self.authenticated` **before** reading the `RootKey` frame (consistent with `audit_ok()` and `pe_session_dispatch`; every `Err` closes the connection). Read the `RootKey` frame with `root_frame()` (`admin.rs:425-434`, `pub(crate)`). Take the challenge; `unlock_epoch == Some(_)` → `invalid_request` "challenge was issued while unlocked". Then run `unlock_with_root` (below) with `UnlockFlavor::Ctl`, binding `u64_be(ttl_secs)` in `PNAVCTRL-U` and `u64_be(clamped_ttl_secs)` in `PNAVCTRL-V`, and `socket: Some("admin:ctl")` on its audit entries. Reply `ctl_unlock_ok{server_mac, ttl_secs}`. The connection stays open and **unauthenticated, with no session** (`self.authenticated` stays `false`, so no full-admin handler such as `secret_*`, `passwd_rewrap`, `policy_sign`, `extend_ttl` or `audit_*` is reachable; unauthenticated `status`/`lock`/`stop` and fresh pre-auth handshakes remain reachable as on any new `admin.sock` connection). |
| `ctl` | Decode, check `seq == next_seq` and the request MAC, then `next_seq += 1`. Unknown or malformed op → MAC'd `invalid_request`, close. Every op failure → MAC'd `{"op":"error",…}`, close. Framing failures → plain `protocol_violation`, audited, close. |
| op `ping` | `with_unlocked` → `check_epoch` → `pong`. |
| op `status` | `with_unlocked` → `check_epoch` → build `StatusInfo` inside the lock via `shared.admin_status_info_unlocked(st)` (`state` → `approvals`). Reply `status`. |
| op `extend_ttl` | `with_unlocked` → `check_epoch` → `ttl = clamp_ttl(st, ttl_secs)` (`admin.rs:390-393`, `pub(crate)`) → `st.deadline = now + ttl` → build `StatusInfo` inside the same lock via `shared.admin_status_info_unlocked(st)`. After release: `notify_ttl()` (as `admin.rs:536`). Reply `extend_ttl{ttl_secs: ttl, status}`. |
| op `audit_tail` | Validate `n`. `with_unlocked` → `check_epoch`. After release, under the `audit` lock only (as `admin.rs:629-632`): `tail_raw`. Seal, final size check (remapping `cut` on any drop). |
| op `audit_verify` | `with_unlocked` → `check_epoch` → under `state` then `audit`, `verify_audit` (exactly as `admin.rs:597-607`; note this holds `state` → `audit` for the scan duration, matching `pvault audit verify`). Cap lists, seal, final size check. |

### Shared unlock core (`admin.rs`)

`auth_unlock` (`admin.rs:1033-1198`) is split. Its body from the `state` lock (`:1042`) to `reconcile_named_sockets` (`:1193`) becomes `pub(crate) fn unlock_with_root(&mut self, w, root, nonce_s, nonce_c, mac, ttl_secs, flavor: UnlockFlavor) -> PvResult<Option<UnlockDone>>` (returning `Ok(None)` when `RateLimited` was already written so the caller returns `Ok(Flow::Close)`), with:

```rust
pub(crate) struct UnlockDone {
    pub server_mac: [u8; 32],
    pub ttl_secs: u64,
    pub generation: u64,
    pub last_write_unix: u64,
}
pub(crate) enum UnlockFlavor { Admin, Ctl }
```

| | `Admin` (unchanged) | `Ctl` |
|---|---|---|
| Client MAC check | `client_mac` (`PNAVAUTH-C`) | `ctl_unlock_client_mac` (`PNAVCTRL-U`, binds `ttl_secs`) |
| Server MAC | `server_mac` (`PNAVAUTH-S`) | `ctl_unlock_server_mac` (`PNAVCTRL-V`, binds clamped `ttl_secs`) |
| Audit `admin_auth` / `unlock` fields | as today | same, plus `socket: Some("admin:ctl")` |
| After success | `authenticated = true`, `auth_ok{server_mac, generation, last_write_unix}` | no flag, `ctl_unlock_ok{server_mac, ttl_secs}` |

Everything else is shared and unchanged: the rate re-check under `state` (`admin.rs:1043-1055`), `vault already unlocked` (`:1056-1058`), `open_vault` and its best-effort failure audit (`:1059-1079`, recording `wrong_password_or_tampered`), the MAC check (`:1082-1094`), latching, scrubber, the `admin_auth` + `unlock` audit entries (`:1129-1148`), eager global policy verification with `policy_reject` on failure (`:1151-1166`), TTL clamping (`:1167-1168`), locking again if any audit fails (`:1176-1185`), `notify_ttl`, and `reconcile_named_sockets` only after `state` is released (`:1186-1193`). Because `PNAVCTRL-V` binds the clamped `ttl_secs`, `server_mac` is computed **after** `clamp_ttl` (`:1168`) from `key32(&st.k_auth)?` (replacing the pre-clamp calculation at `:1095`). `record_success()` runs last, as today (`:1194`).

### Audit

- New event `CtlAuth => "ctl_auth"` after `PolicyEditAuth` (`audit.rs:100`). `AuditEvent::ALL` goes `26 → 27` (`audit.rs:1219`). It uses `auth_fields`. It is **not** in `null_mac_allowed` (`audit.rs:105-114`): it is written only while unlocked.
- The unlock path writes the existing `admin_auth` and `unlock` events with `socket: Some("admin:ctl")` (cannot collide with any `[[agent_sockets]] name`, which disallows `:`, `policy/schema.rs:570-575`). `admin_auth` is already null-MAC-allowed, so failed remote unlocks while locked are recorded exactly like failed CLI unlocks.
- Rate-limited attempts reuse `rate_limited()` / `admin_auth`, as today.

### Lock order and gates

- Lock order is unchanged (`mod.rs:480-487`): `state` → (`rate_limiter` | `approver_rate_limiter`) → `audit`, and `state` → `approvals`.
- `rate_limited()` takes `state` through `audit_event` (`mod.rs:753-757`), so it is only called with no `state` held. Under `state`, rate-limited audits use `audit_in_state` / `audit_unlocked`.
- `reconcile_named_sockets` runs only after `state` is released (unlock core), as named-socket accept threads lock `state`.
- `notify_ttl()` runs after `with_unlocked` returns. `admin_status_info_unlocked` runs inside `with_unlocked` (and `admin_status_info` acquires `state` then `approvals`), which the order allows.
- `audit_tail` reads under `audit` alone, never holding `state`. `audit_verify` holds `state` then `audit` for the scan, as `pvault audit verify` does today — while a long verify scan is running on the daemon, a concurrent `lock` or `status` waits for `state` to be released.
- Parallel pre-opened bursts serialize: both `ctl_auth_response` and `ctl_unlock` re-check the rate limiter **under `state`** before verifying, and record failures under `state`. At most `AUTH_FAILURE_THRESHOLD` (`admin.rs:60`) wrong attempts get a real verdict; the rest get `rate_limited`.
- `audit_ok()` gates every new message (dispatch step 3) and every `ctl` op (session guard), as for policy-edit sessions.
- Each control connection counts toward the existing admin connection limit (`MAX_ADMIN_CONNS`).

### Sequences

**Session (+TTL, Audit):**

```
Swift                  ctl-client (Mac)                     ssh + ctl-stdio (host)        pvaultd
  | init{password_hex}  |                                          |                          |
  |-------------------->| hello{admin} ────────────────────────────►|─────────────────────────►|
  |                     | ctl_auth_init ──────────────────────────────────────────────────────►| rate_check
  |                     |◄──────────────────────── ctl_challenge{nonce_s, salt, kdf_id, locked} |
  |◄─ kdf{…, locked} ---| locked? → error vault_locked (no derivation)                         |
  |                     | pin check → Argon2id → ROOT → K_auth                                  |
  |                     | ctl_auth_response{nonce_c, client_mac} ─────────────────────────────►| verify, audit ctl_auth
  |                     |◄──────────────────────────────────────────── ctl_auth_ok{server_mac} |
  |                     | verify server_mac; K_sess; zeroize password/ROOT/K_auth               |
  |◄─ ready{session} ---|                                                                      |
  | audit_tail{n} ----->| ctl{seq 1, audit_tail, mac} ────────────────────────────────────────►| tail_raw (audit lock)
  |◄─ audit_tail{…} ----|◄──────────────────────────────── ctl_reply{seq 1, audit_tail, mac} |
  | close stdin ------->| exit 0                                                               |
```

**Unlock:**

```
Swift                  ctl-client (Mac)                                                  pvaultd
  | unlock{password_hex,|                                                                  |
  |   ttl_secs} ------->| hello; ctl_auth_init ─────────────────────────────────────────────►|
  |                     |◄────────────────────── ctl_challenge{…, locked: true} (header salt) |
  |◄─ kdf{…, locked} ---| pin check → Argon2id → ROOT → K_auth                              |
  |                     | ctl_unlock{nonce_c, client_mac, ttl} + RootKey(ROOT) ────────────►| [state] rate re-check,
  |                     |                                                                   |  open_vault, MAC, latch,
  |                     |                                                                   |  audit admin_auth+unlock
  |                     |                                                                   |  (socket ctl), verify policy
  |                     |◄────────────────────────────── ctl_unlock_ok{server_mac, ttl_secs} | [release] reconcile sockets
  |                     | verify server_mac; zeroize; status ──────────────────────────────►|
  |◄─ unlocked{…} ------|◄──────────────────────────────────────────────────── status_reply |
```

If the challenge says `locked: false`, `unlock` falls back to a MAC'd session (no `ROOT` sent), runs op `status` and emits `already_unlocked` (it deliberately does not silently alter an existing unlock's TTL; the popover tells the user the vault is already unlocked and to use **+TTL** to change duration).

**Lock (no password):** `init{}` → `hello` → plain `lock` → `ok` → best-effort plain `status` → `locked{status}` (if the follow-up `status` fails after `ok` was received, emit `locked{status: null}` rather than turning a completed lock into an error; the same applies to `unlocked{ttl_secs, status: null}` if the post-`ctl_unlock_ok` `status` fails). `lock_now` cancels every pending approval and revokes approver streams (`mod.rs:929-938`).

## `ctl-stdio` & `ctl-client` NDJSON contract

### Relay framing (`vault/src/commands/approver.rs`)

`relay_frames(r, w, from, allowed: &[FrameType])` forwards a frame only if its type is in `allowed`, and writes it with its own type (today it re-writes every frame as `Control`, `approver.rs:413-418`). Any other type → exit 1 with `protocol_violation`. `relay_stdio(stream, inbound: &'static [FrameType])` applies `inbound` to stdin → socket (captured by a `'static` thread, `approver.rs:470-477`) and `&[FrameType::Control]` to socket → stdout.

| Relay | stdin → socket | socket → stdout | Peer check |
|---|---|---|---|
| `approver-stdio` | `Control` | `Control` | `verify_daemon_peer`; stale → warn (unchanged, `approver.rs:442-448`) |
| `policy-stdio` | `Control` | `Control` | `verify_admin_peer` = Trusted; stale → `daemon_stale_binary` (unchanged, `vault/src/commands/policy_edit.rs:44-48`) |
| `ctl-stdio` (default, new) | `Control`, `RootKey` | `Control` | `verify_admin_peer` = `Trusted` only; `StaleBinary` → `die(DaemonStaleBinary, STALE_BINARY_MESSAGE)` immediately (matches `policy-stdio` and `pvault unlock`) |
| `ctl-stdio --control-only` (new) | `Control` only | `Control` | `verify_admin_peer`; `Trusted` relays; `StaleBinary` prints a stderr warning and relays `Control` only (for Lock/Status before a daemon restart) |

- Splitting `ctl-stdio` (used for `unlock` and `init{password_hex}`) from `ctl-stdio --control-only` (used for unauthenticated `init{}` `status`/`lock`) eliminates both the post-P1 stale-daemon `ROOT` leak and stderr races:
  - On any stale daemon (even a future post-P1 stale daemon that knows `ctl_auth_init`), `ctl-stdio` exits `daemon_stale_binary` **before** `ctl-client` derives or sends `ROOT`. `Conn::transport_error` maps any stderr line starting with `pvault: daemon_stale_binary:` to `ErrorCode::DaemonStaleBinary` (instead of `DaemonUnreachable`).
  - Against a pre-P1 daemon where `ctl_auth_init` is unknown, `parse_control` (`frame.rs:362-366`) returns `ProtocolViolation` with `"invalid control message: unknown variant"`; `ctl-client` maps that pre-auth error on `ctl_auth_init` to `ErrorCode::DaemonStaleBinary` ("upgrade and restart pvaultd on the host").
  - Local transport (no `--ssh`, used in integration tests) mirrors the exact same split: unauthenticated `init{}` tolerates `StaleBinary` (with stderr warning), while `unlock` and `init{password_hex}` require `Trusted` (`StaleBinary` → `ErrorCode::DaemonStaleBinary`).
- The daemon still enforces admin frame types (`frame.rs:376-405`) and reads a `RootKey` frame only inside `root_frame()`. A stray `RootKey` frame is `protocol_violation` ("unexpected data frame", `admin.rs:410-412`).

### Helper: `pvault ctl-client`

```
pvault ctl-client [--ssh TARGET [--remote-bin PATH]] [--kdf-pin SALT_HEX:KDF_ID]
```

- Same argument rules, transport, exit codes and dispatch as `policy-client` (`vault/src/cli.rs:129-142`, `vault/src/lib.rs:163-175`): exit `0` on stdin EOF, `1` after any `error` event, `2` on a usage error. With `--ssh`, it runs `ssh … <remote_bin> ctl-stdio` (for `unlock` / `init{password}`) or `ssh … <remote_bin> ctl-stdio --control-only` (for unauthenticated `init{}`) via a new `pub(crate) fn ssh_args_extra(target, remote_bin, remote_args: &[&str])` in `vault/src/approver/engine.rs` (which existing `ssh_args` wraps). Without `--ssh`, it connects to the local `admin.sock` with the matching `verify_admin_peer` policy above.
- It reuses `policy_edit::client::Conn` (`vault/src/policy_edit/client.rs:183-345`):
  - **Made `pub(crate)` (already exist):** `Conn::ssh` (takes `remote_args: &[&str]` instead of hardcoded `"policy-stdio"`), `Conn::send`, `Conn::recv`, and `decode_password_hex` (`ClientTiming` is already `pub`).
  - **Added new (`pub(crate)`):** `Conn::recv_within(&mut self, deadline: Duration)` (per-call deadline override), `Conn::send_root(&mut self, root: &[u8; 32])` (writes `FrameType::RootKey` through `transport_error`), `read_bounded_line(r, buf, max_len)` (generalizing `read_command` so `policy-client` keeps `MAX_COMMAND_LINE = 1_048_576` while `ctl-client` uses `CTL_MAX_COMMAND_LINE = 65_536`), `write_ndjson_line(out, line)`, `check_kdf_params(salt, kdf_id, pin)` (split from `check_kdf`), and sticky stderr diagnostics in `Conn::ssh` / `Conn::transport_error` (preserving any stderr line containing `pvault: daemon_stale_binary:` or `unrecognized subcommand` over trailing clap/SSH lines, settling stderr on fast `BrokenPipe` write errors as well as `recv` EOF, and mapping `pvault: daemon_stale_binary:` to `ErrorCode::DaemonStaleBinary`).
- **Coordinator:** one loop owns the transport and `seq`, as in `policy-client`. In session mode it sends `ping` every `KEEPALIVE_SECS = 10` while idle and checks `session.expired(now)` (`SESSION_MAX_SECS = 300`, same test overrides) **between commands** (never aborting an in-flight `audit_verify` reply). The default reply deadline is 30 s (`client.rs:49`); `lock` uses `CTL_LOCK_REPLY_SECS = 60` (in case a daemon `audit_verify` scan is finishing), and `audit_verify` uses `CTL_VERIFY_REPLY_SECS = 300` via `Conn::recv_within`.
- Every `error` event is fatal: flush, close the transport, exit `1`.

### Commands (stdin, one per line, ≤ 64 KiB, `Zeroizing` buffer)

The first line must be `init` or `unlock`.

```json
{"cmd":"init"}
{"cmd":"init","password_hex":"<hex of UTF-8 password>"}
{"cmd":"unlock","password_hex":"<hex of UTF-8 password>","ttl_secs":28800}
{"cmd":"status"}
{"cmd":"lock"}
{"cmd":"extend_ttl","ttl_secs":3600}
{"cmd":"audit_tail","n":500}
{"cmd":"audit_verify"}
```

| First line | Handshake | Then allowed |
|---|---|---|
| `init` without password | `hello` only; emits `ready{"auth":"none"}` | `status`, `lock` (plain messages) |
| `init` with password | `ctl_auth_init`; `locked: true` → `error{vault_locked}` before derivation; else session auth; emits `ready{"auth":"session"}` | `status`, `extend_ttl`, `audit_tail`, `audit_verify` (MAC'd ops) |
| `unlock` | `ctl_auth_init`; `locked: true` → unlock path, emits `unlocked`; `locked: false` → session auth + op `status`, emits `already_unlocked` | after `unlocked`: `status`, `lock` (plain); after `already_unlocked`: the session commands |

- A command outside its row → `error{invalid_request}`, exit 1. `ttl_secs` must be `>= 1`; `n` must be in `1..=2000`.
- **KDF check before any derivation**, in both password modes: `KdfId::from_byte` must succeed (release builds accept only `vault` and `paranoid`). With `--kdf-pin`, `(salt, kdf_id)` must match exactly, or `kdf_pin_mismatch` with the observed values.
- **Zeroization:** the password is dropped right after `derive_root`. In session mode `ROOT` and `DerivedKeys` are dropped before `ready`. In the unlock path `ROOT` is dropped right after `send_root`, and `K_auth` after `server_mac` is checked. A `server_mac` mismatch → `admin_socket_untrusted` (the vault may already be unlocked; Swift refreshes status).
- `DaemonMsg::RateLimited` → `error{rate_limited, retry_after_secs}`. A plain `error` frame after `ready{session}` → `error{code, "connection error (unauthenticated): …"}`, as in `policy-client`.

### Events (stdout, one per line)

```json
{"event":"kdf","salt":"<32 hex>","kdf_id":2,"locked":false}
{"event":"ready","auth":"none"}
{"event":"ready","auth":"session"}
{"event":"status","status":{ /* StatusInfo */ },"authenticated":true}
{"event":"locked","status":{ /* StatusInfo */ }}
{"event":"unlocked","ttl_secs":28800,"status":{ /* StatusInfo */ }}
{"event":"already_unlocked","status":{ /* StatusInfo */ }}
{"event":"ttl_extended","ttl_secs":3600,"status":{ /* StatusInfo */ }}
{"event":"audit_tail","lines":["…"],"cut":[],"requested":500,"truncated":false}
{"event":"audit_verify","ok":true,"files":2,"entries":12345,"checkpoints":41,"info":[],"warnings":[],"error":null,"info_truncated":false,"warnings_truncated":false}
{"event":"error","code":"kdf_pin_mismatch","message":"…","salt":"<32 hex>","kdf_id":1}
{"event":"error","code":"rate_limited","message":"…","retry_after_secs":30}
{"event":"error","code":"wrong_password_or_tampered","message":"wrong password or tampered vault"}
{"event":"error","code":"session_expired","message":"control session expired"}
```

- `status.authenticated` is `false` for a plain `status` (forgeable by a Mode H relay) and `true` for a MAC'd one.
- `locked.status` and `unlocked.status` are `Option<StatusInfo>` (serialized as `null` if the best-effort follow-up plain `status` fails after `DaemonMsg::Ok` / `CtlUnlockOk` already succeeded, so a completed lock or unlock is never misreported as an error).
- `CtlClientEvent::Error` uses `code: String` (any `ErrorCode::as_str()` plus the helper-only `"session_expired"`) with optional `retry_after_secs`, `salt` and `kdf_id`, omitted when `None`.
- **Golden fixture:** `vault/tests/fixtures/ctl-client.ndjson` holds one example of every command and event above. A byte-identical copy lives at `macos/Tests/PvaultMenuBarTests/Fixtures/ctl-client.ndjson`. The parity check mirrors `vault/tests/policy_edit.rs:1969-1971`.

### Security properties

| Property | Mechanism |
|---|---|
| Password never leaves the Mac | Derived in `ctl-client`; only `ROOT` (unlock only) or MACs cross SSH. |
| `ROOT` / `K_auth` stay on the Mac for sessions | Session auth sends only `nonce_c` and `client_mac`; ops carry `K_sess` MACs. |
| No `ROOT` without Unlock intent | Only a first-line `unlock` can reach `send_root`; a session `init` refuses a locked challenge before deriving. |
| No silent KDF downgrade once pinned | Release KDF ids only; per-host pin checked before derivation; pin stored **only** after `ready{session}` or `already_unlocked` (never after `unlocked`, so a rogue relay cannot poison a TOFU pin). On first unpinned use (for sessions or Unlock), a Mode H relay could still offer `kdf_id = 1` instead of `2` until TOFU pins it via a MAC'd session op (`+TTL`, Audit or Rules). |
| No escalation | No path sets `authenticated`; distinct `PNAVCTRL-*` prefixes make transcripts useless across protocols; session guard blocks everything but `ctl`. |
| Relay cannot alter session traffic (before any `ROOT` leak) | `seq` + MAC on every request and reply (for a relay that has not previously captured `ROOT` via Unlock). |
| No secret values | No op returns values; `ctl-stdio` never forwards `SecretIn`/`SecretOut`. |
| Bounded replies | Count and byte budgets plus a final `reply_fits` check. |
| Brute force | Shared admin rate limiter; re-check and failure recording under `state`. |

## macOS Popover & Audit window UX, shared `PasswordCache` & KDF pin

### Popover Vault strip (P2)

`Views/VaultControlSection.swift` (new) sits between `statusBar` and the tab picker (`PopoverView.swift:17-18`). The popover grows from 460×580 to 460×620 (`PopoverView.swift:78`, `macos/Sources/PvaultMenuBar/App.swift:500`).

```
┌ Vault ──────────────────────────────────────────────────────────┐
│ ● Unlocked · TTL 7h 42m · cap 24h · 1 pending          [⟳]      │
│ [Unlock… ▾]  [+TTL ▾]  [Lock]                     [Details ▸]   │
│ Password cached · 8 min left · Forget                          │
├─────────────────────────────────────────────────────────────────┤
│ Details: mlock locked · KDF paranoid (2) · weak password no     │
│          signer 1A2B-…-F809 · generation 42 · pvaultd pid 4242  │
│          as of 14:02:11 (unauthenticated)                       │
└─────────────────────────────────────────────────────────────────┘
```

- **Status source.** `VaultControlModel` (new, `VaultControl.swift`) runs `ctl-client` with `init{}` + `status` when the popover opens (at most once per 10 s), after every vault action, and on **⟳**. While the approver engine is `.ready`, its live `locked` / TTL (`Engine.swift:37`) override the cached values. Details show "(authenticated)" when the last status came from a MAC'd op.
- **Unlock… ▾** (menu: 15 min, 1 hour, 8 hours; default 8 hours like `pvault unlock`, `vault/src/cli.rs:579`). Enabled when `model.canOpenPolicyEditor` holds and the last status does not say unlocked. **Warm-cache guard:** if `PasswordCache` is already warm when Unlock is clicked (so the password panel with its `ROOT` warning would be skipped), call `NSApp.activate(ignoringOtherApps: true)` and show an explicit confirmation `NSAlert`: "Unlock vault on <host> using the cached password? This sends a derived key (ROOT) through the host relay, like `pvault unlock` over SSH." (If the approver engine simultaneously reports `.ready`/unlocked, prepend a bold warning that the relay may be forging `locked: true`; if the host KDF is not yet pinned, add `"Host KDF not yet pinned."`). Reopen the popover (`onOpenPopover?()`) when Unlock completes or fails.
- **+TTL ▾** (menu: "Keep unlocked 15 min / 1 hour / 8 hours"). It sets the remaining TTL to that value, clamped by the host cap. Enabled when `model.canOpenPolicyEditor` holds and unlocked.
- **Lock** is enabled whenever `model.canOpenPolicyEditor` holds, regardless of whether the last status says locked, unlocked or unknown. Before showing the confirmation `NSAlert` ("Lock the vault on <host>?" / "Agents lose access at once. N pending approvals are cancelled. The cached password on this Mac is wiped."), call `NSApp.activate(ignoringOtherApps: true)`. Because the alert closes the `.transient` popover, call `onOpenPopover?()` when Lock finishes or fails so the user always sees the result. On **Lock**: wipe `PasswordCache` (`.vaultLocked`) first, cancel any local in-flight vault-control helper, then run `init{}` + `lock` (60 s reply deadline). Show the resulting status with `(unauthenticated)` (a Mode H relay can drop plain `lock` and forge `ok`); if the request fails or times out (for example during a long daemon `audit_verify` scan), show in red "Lock failed: <reason>. The vault may still be unlocked."
- **Forget** wipes the cache (`.forgetPassword`). The line is hidden while the cache is cold.
- All controls require `model.canOpenPolicyEditor` (`App.swift:87-89`, valid SSH target and remote binary); no approver key is needed.
- One local vault-control helper at a time; Lock cancels any other local vault-control helper (on the daemon, a running `audit_verify` scan still holds `state` → `audit` until it finishes, so Lock queues behind it rather than preempting the daemon scan).

```
idle ─⟳/open─► fetching ─status─► idle
idle ─Unlock─► [biometrics usable?] ─► [warm? confirm ROOT : password panel] ─► [Touch ID] ─► unlocking ─unlocked/already_unlocked─► idle (refresh)
idle ─+TTL──► [biometrics usable?] ─► [password panel if cold] ─► [Touch ID] ─► extending ─ttl_extended─► idle
any  ─Lock (confirmed)─► wipe cache, stop local helper ─► locking ─locked─► idle (reopen popover)
```

- **Password / KDF panel.** The popover is `.transient` and closes when Touch ID, an alert or a click takes focus. Both `PasswordPrompt` (460 pt wide) and `KdfPinSheet` (520 pt wide, also opened directly on a warm-cache KDF mismatch) therefore open in a dedicated `NSPanel` owned by `VaultControlModel` (`VaultPasswordPanelController`). Opening calls `NSApp.activate(ignoringOtherApps: true)` and `makeKeyAndOrderFront` so `NSSecureTextField` takes first responder. Closing the panel cancels the pending prompt and clears `kdfMismatch` / `trustedPinOverride`; it never wipes the cache. The model outlives the popover and reopens it (`onOpenPopover`) to show the result.

### Audit window (P3)

`AuditWindowController` (new, `AuditViewer.swift`) mirrors `PolicyEditorWindowController` (`PolicyEditor.swift:959-993`): titled, closable, resizable, miniaturizable, 1000×680, minimum 760×480, `isReleasedWhenClosed = false`, `NSApp.activate(ignoringOtherApps: true)`. The **Audit…** button sits next to **Rules…** in the popover footer (`PopoverView.swift:62-68`).

```
┌ pvault Audit — host ──────────────────────────────────────────────────────────┐
│ [🔍 search…] Event [All ▾] Tool [All ▾] Outcome [All ▾] Lines [500 ▾] [Refresh] [Verify Chain] │
│ ✔ Chain OK · 12 345 entries · 2 files · 41 checkpoints · verified 14:05      │
│ ⚠ Showing the newest 431 of 500 lines (reply size limit)                      │
├───────────────────────────────────────────────────────────────────────────────┤
│ ▸ 1201  2026-12-11T09:14:02Z  exec_start  gh   allowed   pr list --limit 5    │
│ ▾ 1202  2026-12-11T09:14:03Z  approval    gh   approved  pr merge 12          │
│     {"seq":1202,"ts":"…","prev":"…","event":"approval",…,"mac":"…"}           │
│ ▸ 1203  2026-12-11T09:20:11Z  ctl_auth    —    allowed                         │
└───────────────────────────────────────────────────────────────────────────────┘
```

- **Load:** one `ctl-client` per action: `init{password_hex}` → `ready{session}` → `audit_tail{n}` → close stdin. **Verify Chain:** `init` → `audit_verify` → close. Opening the window with a warm cache loads at once (after Touch ID when required); a cold cache shows `PasswordPrompt` as a sheet.
- **Parsing:** each line is decoded into `AuditRecord` (optional `seq`, `ts`, `event`, `tool`, `argv`, `cwd`, `workspace`, `socket`, `decision`, `code`, `exit`, `approver`, `generation`; unknown keys ignored). A line that fails to decode, or whose index is in `cut`, is shown as an "unparsed" row with only the raw text.
- **Outcome** is `decision` if present, else `code`, else "—". Event, Tool and Outcome pickers list the distinct values of the loaded lines. Search is a case-insensitive substring match over the raw line.
- **Rows:** `List` with `DisclosureGroup` (macOS 11+). Expanding shows the raw line with `.textSelection(.enabled)` in a monospaced font. No pasteboard writes.
- **Verify & truncation banners:** the truncation warning (`"Showing the newest K of N lines (reply size limit)"`) is driven strictly by `truncated == true` (when `truncated == false`, show a neutral `"K lines"` count so a short log with `lines.count < requested` never falsely claims a size limit). The verify banner defaults to a neutral `"Not verified — click Verify Chain to attest log integrity"` notice until **Verify Chain** runs (`audit_tail` lines are unverified by themselves). After verification: green `"Chain OK …"`, or red `"Chain FAILED: <error>"` with the first `warnings`. It notes that verification covers the chain at verification time (not only the listed lines) and assumes the host relay has not previously captured `ROOT`. `info_truncated` / `warnings_truncated` add `"(list cut)"`.
- **Errors:** `vault_locked` → `"Vault is locked on <host>"` with an **Unlock…** button that calls `VaultControlModel.requestUnlock`. `audit_unavailable` → `"Audit log unavailable on <host>; run \`pvault doctor\` there"`.
- **On a cache wipe / host change / window close:** `AuditViewerModel` and `VaultControlModel` subscribe directly to `Publishers.Merge(settings.$sshTarget, settings.$remoteBin)` (`removeDuplicates().dropFirst()`, matching `PolicyEditor.swift:157-166`) so host changes clear loaded audit entries and vault status even when `PasswordCache` is cold (`wipes` only fires on warm → cold transitions). `AuditWindowController.windowWillClose` directly stops its helper and clears entries/verify state before calling `AppModel.secureWindowDidClose(.audit)`. Other wipes (TTL, sleep, screen lock, Lock, Forget, `auth_failed`) stop the helper and lock the model while keeping loaded entries visible.

### Rendering rule (all new views)

Every dynamic string goes through `DisplayEscaping.visible(_:)` and `Text(verbatim:)`. Static labels may use `Text("…")`. No `Text("…\(...)")` interpolation in `Views/`. Targets macOS 13 / Swift 5.9: `ObservableObject` (no `@Observable`), single-argument `onChange(of:)`, no `ContentUnavailableView`, `.inspector` or `TableColumnForEach`, no `nonisolated(unsafe)`, no `@MainActor` default parameter values. A plain `TextField` replaces `.searchable`.

### Shared `PasswordCache`

- One instance stays on `AppModel` (`App.swift:27-28`). Unlock, +TTL, Audit and Rules all read it. The TTL stays 600 s absolute from entry (`PasswordCache.swift:68`, `:117-133`); use never extends it.
- `onWipe` (`PasswordCache.swift:84`) becomes `let wipes = PassthroughSubject<WipeReason, Never>()`, so several models can react. `PolicyEditorModel` (`PolicyEditor.swift:153-155`), `VaultControlModel` and `AuditViewerModel` subscribe. `PasswordCacheTests.swift:101` is updated.
- `WipeReason` (`PasswordCache.swift:70-80`) adds `.vaultLocked` and renames `.lockButton` to `.forgetPassword`. The Rules footer button "Lock" (`macos/Sources/PvaultMenuBar/Views/PolicyEditorView.swift:304-308`) is renamed **Forget Password**, so "Lock" always means locking the vault.

**Wipe triggers (one list for every consumer):**

| Trigger | Reason |
|---|---|
| 600 s absolute TTL | `.ttlExpired` |
| `NSWorkspace.willSleepNotification` | `.sleep` |
| `"com.apple.screenIsLocked"` | `.screenLocked` |
| Popover **Lock** (confirmed) | `.vaultLocked` |
| Popover **Forget** or Rules **Forget Password** | `.forgetPassword` |
| Any helper `error` with `auth_failed` or `wrong_password_or_tampered` | `.authFailed` |
| `requireTouchID` `true → false` | `.touchIDDisabled` |
| `sshTarget` or `remoteBin` change | `.hostChanged` |
| The **last** open Rules/Audit window closes | `.windowClosed` |
| `applicationWillTerminate` (`App.swift:534-544`) | `.appTerminating` |

- **Window rule.** `AppModel` tracks open Rules and Audit windows in an explicit `openSecureWindows: Set<SecureWindowKind>` (`.rules`, `.audit`) — not `window.isVisible`, which becomes `false` when a window is miniaturized to the Dock. Opening adds the window kind; each controller's `windowWillClose` stops its own helper and locks/clears its own model, then calls `AppModel.secureWindowDidClose(_:)`, which removes the kind and wipes `PasswordCache` only when `openSecureWindows.isEmpty`. Today's unconditional wipe (`PolicyEditor.swift:1013-1019`) is replaced by this call.
- **Popover-only use.** Unlock or +TTL with no Rules/Audit window open fills the cache. It then lives until one of the triggers above. Closing a window later wipes it only when `openSecureWindows` becomes empty.
- The Rules "Discard unsaved changes?" text (`PolicyEditor.swift:1003-1005`) mentions the password wipe only when `.audit` is not in `openSecureWindows`.
- Every wipe also terminates any running `ctl-client` or `policy-client`.

### Touch ID

- When `settings.requireTouchID` is on, each of these needs biometrics (`.deviceOwnerAuthenticationWithBiometrics`, no account-password fallback):

| Operation | Reason string |
|---|---|
| Unlock | `Unlock vault on <host> for <duration>` |
| +TTL | `Keep vault on <host> unlocked for <duration>` |
| Audit Refresh | `Read audit log on <host>` |
| Verify Chain | `Verify audit chain on <host>` |
| Rules load / preview / sign | unchanged (`PolicyEditor.swift:617-627`) |

- Before showing any password prompt, `canEvaluateBiometrics()` is checked (as `touchIDUsable`, `PolicyEditor.swift:606-615`). If false, the operation is refused with `TouchIDGate.controlUnavailableMessage = "Touch ID unavailable — disable the setting to control the vault"`. `SystemTouchID` (`TouchID.swift:85-95`) takes `unavailableMessage: String` as an init argument: `App.swift:36` keeps `SystemTouchID(unavailableMessage: TouchIDGate.rulesUnavailableMessage)` for `PolicyEditorModel`, while `VaultControlModel` and `AuditViewerModel` receive a second `SystemTouchID(unavailableMessage: TouchIDGate.controlUnavailableMessage)`.
- Lock, Status, Forget and Deny never need Touch ID. Cancel keeps the cache and starts nothing.
- Settings toggle (`SettingsView.swift:47-48`) becomes `"Require Touch ID (approve, vault control, audit and rules)"`. Caption: "Approve, Unlock, +TTL, reading or verifying the audit log, and reading, previewing and signing rules need Touch ID. Deny, Lock and Status never do. Never falls back to the account password. Turning it off wipes the cached vault password."

### Password prompt text

`PasswordPrompt` (`PasswordPrompt.swift:118-194`) gains `title: String`, `purposeNote: String` and `touchIDNote: String`, replacing its fixed texts (`:132`, `:155`, `:161`). The shared RAM-only note drops the hardcoded `"It never crosses SSH"` and `"closing this window"` phrases and states the shared triggers accurately (10-minute absolute TTL, sleep, screen lock, Lock, Forget, wrong password, disabling Touch ID, changing host, closing the last Rules/Audit window, or quitting). Callers pass:

| Caller | Title | Purpose note | Touch ID note (shown when `touchIDRequired`) |
|---|---|---|---|
| Rules | "Unlock vault rules" | "It never crosses SSH." | "Touch ID is required before the policy is read." |
| Audit, +TTL | "Vault password" | "It never crosses SSH; only a proof derived from it does." | "Touch ID is required before this action runs." |
| Unlock | "Unlock vault" | "Unlock sends a derived key (ROOT) through the host relay, like `pvault unlock` over SSH. A compromised host account can capture ROOT (exposing vault secrets and signing/audit keys until rotated and the vault is re-created)." (Prepend a bold relay-tampering warning whenever the live approver stream reports `.ready` / unlocked; append `" Host KDF is not yet pinned."` when unpinned.) | "Touch ID is required before the vault is unlocked." |

### KDF pin

- The store stays `AppSettings.policyKdfPins` with UserDefaults key `policyKdfPins` (`macos/Sources/PvaultMenuBar/Settings.swift:21`, `:62-67`, `:113-123`), so existing pins keep working. Its doc comment and `SettingsView.swift:66` caption are updated to say pins are shared by Rules, vault control and Audit.
- `ctl-client` gets `--kdf-pin <pin>` whenever a pin exists for `sshTarget`. The pin is saved **only** after `ready{session}` or `already_unlocked` (never after `unlocked`, even on Trust & Retry, because a rogue relay that observed `ROOT` can forge `ctl_unlock_ok`), and only if none exists or the run was a Trust & Retry.
- `kdf_pin_mismatch` shows the existing `KdfPinSheet` (`PolicyEditorView.swift:433`) with `KdfMismatchInfo` (`PolicyEditor.swift:23-44`): directly in `VaultPasswordPanelController` (520 pt) for Unlock/+TTL (even when the cache is warm), and as a sheet in the Audit window. **Trust & Retry** re-runs with `--kdf-pin <observed_salt>:<observed_kdf_id>`, as the Rules window does (`PolicyEditor.swift:346-357`). On Unlock, an `unlocked` reply never overwrites the stored pin (a relay that saw `ROOT` can forge it), so the next MAC'd session op (`+TTL`, Audit or Rules) will show `KdfPinSheet` once and persist the new pin after `ready{session}` or `already_unlocked`. If the retried Unlock instead finds the vault already unlocked, its `already_unlocked` reply is MAC'd under the accepted parameters (no `ROOT` was sent), so it saves the pin like any session op. The paranoid → vault downgrade warning is kept. Cancelling clears the override.
- "Forget host KDF pins" (`SettingsView.swift:54-56`) clears pins for every feature.

## File-level changes

| File | Change |
|---|---|
| `vault/src/ipc/proto.rs` | Add `ClientMsg::{CtlAuthInit, CtlAuthResponse, CtlUnlock, Ctl}` and `DaemonMsg::{CtlChallenge, CtlAuthOk, CtlUnlockOk, CtlReply}`; add optional `StatusInfo::session_ttl_cap_secs`; round-trip tests; error counts unchanged (`proto.rs:620`). |
| `vault/src/lib.rs` | Add `pub mod ctl { pub mod client; pub mod ndjson; pub mod wire; }` and `commands::ctl`; dispatch `CtlClient --ssh` before `PvPaths::resolve()` next to `PolicyClient` (`lib.rs:163-175`), `CtlStdio` and local `CtlClient` after. `ErrorCode::ALL` stays 58. |
| `vault/src/cli.rs` | Add `Command::CtlStdio(CtlStdioArgs { control_only: bool })` (`--control-only`) and `Command::CtlClient(CtlClientArgs { ssh, remote_bin, kdf_pin })` beside `PolicyStdio` / `PolicyClient` (`cli.rs:117-125`); parse tests. |
| `vault/src/audit.rs` | Add `CtlAuth => "ctl_auth"` (`ALL` 26 → 27, `audit.rs:1219`); add `tail_raw` sharing the walker with `tail_lines` (behaviour of `tail_lines` unchanged). |
| `vault/src/ctl/wire.rs` (new) | `PNAVCTRL-*` prefixes and MAC functions, `CtlRequest` / `CtlReply` serde types, seal/open, budget constants; known-answer tests. |
| `vault/src/ctl/client.rs` (new) | Handshakes (none / session / unlock), KDF check, `send_root`, MAC'd ops, coordinator loop with keepalive, session max and per-op reply deadlines. |
| `vault/src/ctl/ndjson.rs` (new) | `CtlClientCmd` / `CtlClientEvent` types and serialization; golden-file tests. |
| `vault/src/policy_edit/wire.rs` | Make `keyed` and `open_body` `pub(crate)`; `open_body` takes a label (policy-edit messages unchanged). |
| `vault/src/policy_edit/client.rs` | Make `Conn::{ssh, send, recv}` and `decode_password_hex` `pub(crate)` (`Conn::ssh` takes `remote_args: &[&str]`; `ClientTiming` is already `pub`); add `pub(crate)` `Conn::recv_within`, `Conn::send_root`, `read_bounded_line`, `write_ndjson_line`, `check_kdf_params`, and `daemon_stale_binary` stderr mapping in `Conn::transport_error`. |
| `vault/src/commands/approver.rs` | `relay_frames` and `relay_stdio(stream, inbound: &'static [FrameType])` take frame-type allow-lists and keep each frame's type; `run_stdio` passes `&[Control]`. |
| `vault/src/commands/policy_edit.rs` | `run_stdio` passes `&[FrameType::Control]` (behaviour unchanged). |
| `vault/src/commands/ctl.rs` (new) | `run_stdio(paths, control_only)` (default: `Trusted` only, `Control` + `RootKey`; `--control-only`: `Trusted` or `StaleBinary` with warning, `Control` only) and `run_client`. |
| `vault/src/daemon/ctl.rs` (new) | `CtlSession`, `CtlChallengeState`, `pub(crate) ctl_session_dispatch`, `ctl_auth_init` (locks expired deadline immediately), `ctl_auth_response`, `ctl_unlock`, op handlers, list caps and final size checks with `cut` remapping. |
| `vault/src/daemon/admin.rs` | New `AdminConn` fields; dispatch arms; extract `pub(crate) unlock_with_root` returning `PvResult<Option<UnlockDone>>` with `pub(crate) UnlockFlavor` and `pub(crate) UnlockDone` (computing `server_mac` after `clamp_ttl`); make `clamp_ttl` and `root_frame` `pub(crate)`; `Status` uses `admin_status_info()`. |
| `vault/src/daemon/policy_edit.rs` | `pe_session_dispatch` rejects `Ctl*` messages as `protocol_violation`. |
| `vault/src/daemon/mod.rs` | `pub mod ctl;`; extract `pub(crate) status_info_unlocked`; add `pub(crate) admin_status_info_unlocked` and `pub(crate) admin_status_info`; `status_info_locked` sets `session_ttl_cap_secs: None`. |
| `vault/src/commands/unlock.rs` | `format_status` (used by `pvault status`; `run_unlock` output is unchanged) appends `ttl_cap: <n>s` when `session_ttl_cap_secs` is `Some`; update `status_lines_locked_and_unlocked` (`unlock.rs:192-223`) to test both `None` and `Some`. |
| `vault/src/commands/doctor.rs`, `vault/src/approver/engine.rs` | Test `StatusInfo` literals gain `session_ttl_cap_secs: None` (`doctor.rs:1026`, `engine.rs:1247`); add `pub(crate) ssh_args_extra` in `engine.rs` (`ssh_args` wraps it) and cover `ctl-stdio` and `ctl-stdio --control-only` in `ssh_args_exact` (`engine.rs:2192-2216`). |
| `vault/tests/policy_edit.rs` | Add `mod ctl;` so the new tests share the daemon harness and the `insecure-test-kdf` target (no `Cargo.toml` change). |
| `vault/tests/ctl.rs` (new) | Control-session, unlock, relay and helper integration tests. |
| `vault/tests/fixtures/ctl-client.ndjson` (new) | Golden commands and events. |
| `macos/Sources/PvaultMenuBar/HelperProcess.swift` (new) | `NDJSONHelperProcess`: spawn, pipes (`F_SETNOSIGPIPE`), zeroized first-line write, FIFO line delivery on the main actor, terminate — extracted from `PolicyClientRunner` (`PolicyClient.swift:70-353`) without behaviour change. |
| `macos/Sources/PvaultMenuBar/PolicyClient.swift` | `PolicyClientRunner` wraps `NDJSONHelperProcess`. |
| `macos/Sources/PvaultMenuBar/CtlModels.swift` (new) | `CtlStatus`, `CtlClientEvent`, `CtlClientCommand`, `AuditRecord`, `AuditRow`, `VerifyResult`. |
| `macos/Sources/PvaultMenuBar/CtlClient.swift` (new) | `CtlClientRunner`, `CtlClientArgs`, `CtlInitLine` / `CtlUnlockLine` builders (zeroized). |
| `macos/Sources/PvaultMenuBar/VaultControl.swift` (new) | `VaultControlModel` (status, unlock, extend, lock, Touch ID gate, KDF pin flow) and `VaultPasswordPanelController`. |
| `macos/Sources/PvaultMenuBar/AuditViewer.swift` (new) | `AuditViewerModel` (load, verify, filters, wipe handling) and `AuditWindowController`. |
| `macos/Sources/PvaultMenuBar/Views/VaultControlSection.swift` (new) | Popover Vault strip and Details. |
| `macos/Sources/PvaultMenuBar/Views/AuditWindowView.swift` (new) | Toolbar, banners, rows, raw-line disclosure. |
| `macos/Sources/PvaultMenuBar/PasswordCache.swift` | `wipes` subject replaces `onWipe`; `.vaultLocked`; `.lockButton` → `.forgetPassword`; doc comment covers all consumers. |
| `macos/Sources/PvaultMenuBar/PolicyEditor.swift` | Subscribe to `wipes`; `lock()` → `forgetPassword()`; window close goes through `AppModel.secureWindowDidClose`; conditional discard text. |
| `macos/Sources/PvaultMenuBar/Views/PolicyEditorView.swift` | Rename footer "Lock" to "Forget Password", update `model.lock()` → `model.forgetPassword()` at `:305`, and pass `title`/`purposeNote`/`touchIDNote` to `PasswordPrompt` at `:82-92`. |
| `macos/Sources/PvaultMenuBar/Views/PasswordPrompt.swift` | `title`, `purposeNote` and `touchIDNote` parameters; accurate shared wipe text. |
| `macos/Sources/PvaultMenuBar/TouchID.swift` | `controlUnavailableMessage`; `SystemTouchID(unavailableMessage:)`. |
| `macos/Sources/PvaultMenuBar/Settings.swift` | Doc comment only: `policyKdfPins` is shared (key unchanged). |
| `macos/Sources/PvaultMenuBar/Views/SettingsView.swift` | New toggle label, caption and shared KDF-pin caption (`:66`). |
| `macos/Sources/PvaultMenuBar/App.swift` | Own `VaultControlModel`, `AuditViewerModel`, `AuditWindowController`, `openSecureWindows: Set<SecureWindowKind>`; keep `SystemTouchID(unavailableMessage: TouchIDGate.rulesUnavailableMessage)` at `:36` and pass a second `SystemTouchID(unavailableMessage: TouchIDGate.controlUnavailableMessage)` to vault control and audit; `openAudit()`; `secureWindowDidClose(_:)`; popover 620 high; stop control helpers on terminate. |
| `macos/Sources/PvaultMenuBar/Views/PopoverView.swift` | Insert `VaultControlSection`; add "Audit…" button; height 620; move `formatTTL` to a shared helper. |
| `macos/Tests/PvaultMenuBarTests/*` | New and updated tests (including `DraftMergeTests.swift:614,634` `lock()` → `forgetPassword()`, `PasswordCacheTests.swift:101,196,198,213,216,218` `wipes` / `.forgetPassword`) and `Fixtures/ctl-client.ndjson`. |
| `README.md` | New "Vault control and audit from the Mac" section: what each button does, Touch ID, password cache rules, KDF pin, the Unlock trade-off, `ctl-stdio` on the host. |

## Tests

### `vault` unit tests
- `ctl/wire.rs`: known-answer vectors for every `PNAVCTRL-*` MAC (including `u64_be(ttl_secs)` binding on `PNAVCTRL-U`/`PNAVCTRL-V`) and `K_sess`; all seven prefixes are distinct from each other, from `AUTH_C_PREFIX` / `AUTH_S_PREFIX` and from every `PE_*_PREFIX`; `deny_unknown_fields` rejects `{"op":"status","x":1}`.
- `ctl/ndjson.rs`: every fixture line parses and re-serializes byte for byte; a `password_hex` value never appears in an error message.
- `audit.rs`: `tail_raw` returns raw (unescaped) lines oldest first; a line above `CTL_AUDIT_LINE_MAX` is cut and indexed in ascending order in `cut` after reversal; the byte budget stops before overflow and sets `truncated`; a 65 536-byte line of control characters still fits; `tail_lines` output is unchanged for an existing fixture; `AuditEvent::ALL.len() == 27`; `CtlAuth` is not null-MAC-allowed.
- `daemon/ctl.rs`: a sealed `audit_tail` reply of 2000 short lines at `CTL_AUDIT_LINES_BUDGET` passes `reply_fits`, and a single `CTL_AUDIT_LINE_MAX` line of control characters passes `reply_fits`; the drop-oldest fallback terminates and remaps `cut` indices (`checked_sub(k)`, removing dropped indices); verify list caps set the `*_truncated` flags; unit-test `ctl_auth_init` directly against a `DaemonShared` whose `UnlockedState::deadline` is already in the past to prove it locks immediately via `lock_state` and returns `locked: true` with `unlock_epoch: None`.
- `commands/approver.rs`: `relay_frames` with `&[Control]` rejects `RootKey`; with `&[Control, RootKey]` forwards `RootKey` with its type and rejects `SecretIn`, `PolicyBytes`, `Stdin`.
- `ipc/proto.rs`: round trips for all eight new messages; a `status_reply` without `session_ttl_cap_secs` still round-trips (`proto.rs:555-557`); `ErrorCode::ALL.len() - mapped == 36`.
- `daemon/mod.rs`: `status_info_locked` leaves `session_ttl_cap_secs` `None`; `admin_status_info` fills it only while unlocked.
- `lib.rs`: `ErrorCode::ALL.len() == 58`.

### `vault` integration — `vault/tests/ctl.rs` (module of the `policy_edit` target, feature `insecure-test-kdf`)
- **Session auth:** success audits `ctl_auth allowed` before `record_success`; a wrong password → `auth_failed`, `ctl_auth denied`, counted by the admin rate limiter; repeated failures → `rate_limited`.
- **Parallel pre-opened bursts:** N connections each get a challenge, then N wrong `ctl_auth_response` in parallel → at most `AUTH_FAILURE_THRESHOLD` `auth_failed`, the rest `rate_limited`. Same for N wrong `ctl_unlock` on a locked vault (`wrong_password_or_tampered` vs `rate_limited`).
- **Unlock:** a correct `ctl_unlock` unlocks, audits `admin_auth` + `unlock` with `socket: "admin:ctl"`, verifies the global policy, binds named sockets, returns the clamped `ttl_secs`; afterwards `secret_list`, `extend_ttl`, `audit_tail` and `ctl` on that connection fail (`auth_failed` / `invalid_request`) while plain `status` works. `ctl_unlock` with an unlocked-issued challenge → `invalid_request`; on an unlocked vault → `invalid_request` "vault already unlocked"; a wrong `ROOT` → `wrong_password_or_tampered` with a null-MAC `admin_auth denied` entry.
- **Scope:** inside a control session, `secret_get`, `secret_list`, `policy_sign`, `approve`, `passwd_rewrap`, `extend_ttl` (plain), `audit_tail` (plain) → `auth_failed`; `status`, `lock`, `stop`, `auth_*`, `policy_edit*`, `ctl_auth_*`, `ctl_unlock` → `protocol_violation`. Inside a policy-edit session, every `ctl*` message → `protocol_violation`. `ctl` without a session → `invalid_request`. `ctl_auth_*` / `ctl_unlock` on a fully authenticated connection → `invalid_request` (even without a trailing `RootKey` frame).
- **Splice:** a `PNAVCTRL-C` MAC as `auth_response` or `policy_edit_auth_response` → `auth_failed`, and vice versa; a `PNAVCTRL-U` MAC as `ctl_auth_response` → `auth_failed`; a `PNAVCTRL-U` MAC with tampered `ttl_secs` → `wrong_password_or_tampered`.
- **Integrity:** bad MAC, bad Base64, `seq` replay and skip → `protocol_violation`, audited, closed.
- **Ops:** `status` includes `session_ttl_cap_secs`; `extend_ttl` clamps to the policy cap and wakes the TTL timer; `audit_tail` returns raw JSON lines that parse; a log with oversized lines returns `truncated` / `cut` and the frame stays below `MAX_FRAME_LEN`; `audit_verify` matches `pvault audit verify`; lock → unlock between ops → `vault_locked`; `audit_ok() == false` → `audit_unavailable`.
- **Plain admin:** `status` on `admin.sock` includes `session_ttl_cap_secs` while unlocked; `approver.sock` status bytes are unchanged.
- **`ctl-stdio`:** a `SecretIn` or `Stdin` frame from stdin → exit 1 `protocol_violation`; a `RootKey` frame passes for a `Trusted` daemon; default `ctl-stdio` exits `daemon_stale_binary` against a stale daemon binary; `ctl-stdio --control-only` relays `Control` with a warning (`lock` works) and rejects `RootKey` with exit 1 `protocol_violation`.
- **`ctl-client` (local transport):** golden flows for `init{}` + `status` + `lock`, `init{password}` + `extend_ttl` + `audit_tail` + `audit_verify`, `unlock` (locked) and `unlock` (already unlocked → `already_unlocked`, no `RootKey` frame sent); `init{password}` on a locked vault → `vault_locked` with no `ctl_auth` entry and no derivation; `--kdf-pin` mismatch exits 1 before any MAC is sent; keepalive survives 2 s idle with `PVAULT_TEST_FRAME_TIMEOUT_MS=500` and `PVAULT_TEST_PE_KEEPALIVE_MS=150`; `session_expired` with `PVAULT_TEST_PE_SESSION_MAX_MS=200`.
- **Fixtures:** `vault/tests/fixtures/ctl-client.ndjson` and the macOS copy are byte-identical.
- Existing `policy_edit` and `approver` suites stay green unchanged (relay refactor regression).

### `macos` — `swift test` (on macOS)
- `CtlEventDecodingTests`: decode every `ctl-client.ndjson` event; `CtlInitLine` / `CtlUnlockLine` match the fixture's command lines and zero their buffers.
- `AuditRecordTests`: parse fixture lines; unknown keys ignored; malformed and `cut` lines become unparsed rows; outcome derivation (`decision` → `code` → "—"); filters and search.
- `PasswordCacheTests`: existing cases with `wipes`; `.vaultLocked`; `.forgetPassword`; several subscribers each get one event per warm → cold transition.
- `SecureWindowWipeTests`: closing Rules while Audit is open keeps the cache; closing the last one wipes it; popover-only use keeps the cache until its TTL; Lock wipes before the helper starts.
- `VaultControlTests` (fake runner + fake Touch ID): Touch ID unavailable refuses before the password panel; warm-cache Unlock requires explicit `ROOT` confirmation (and both warm-cache alert and cold-cache `purposeNote` flag an approver-ready mismatch); cancel keeps the cache; `auth_failed` and `wrong_password_or_tampered` wipe; `kdf_pin_mismatch` → Trust & Retry passes the observed pin (including when cache is warm); pin saved **only** after `ready{session}` or `already_unlocked` (never after `unlocked`, so the next session op re-prompts once and then persists); cold-cache host change clears vault status and audit entries.
- `DisplayEscapingTests`: unchanged, plus a bidi-laden audit line.

### Build and lint gates (every phase)
- `CC=/bin/false cargo build -p pentimento-agent-vault`.
- `cargo tree -p pentimento-agent-vault -e normal` lists no `ureq`, `rustls`, `ring` or `aws-lc`.
- `git diff --exit-code -- Cargo.toml Cargo.lock vault/Cargo.toml core/Cargo.toml`, and `default-members = ["core", "vault"]` unchanged.
- `git diff --exit-code -- vault/src/daemon/approver.rs vault/src/approver/wire.rs vault/src/approver/key.rs vault/src/approver/ndjson.rs`.
- `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `cargo test`, `cargo test -p pentimento-agent-vault --features insecure-test-kdf`.
- P2/P3: `swift test --package-path macos`, `macos/scripts/build-app.sh`, and `grep -rn 'Text("[^"]*\\(' macos/Sources/PvaultMenuBar/Views` returns nothing.

### Manual tests
- **P1:** on Linux, drive `pvault ctl-client` by hand: `init{}` + `status`, `lock`; `unlock` with `ttl_secs`; `init{password}` + `extend_ttl`, `audit_tail`, `audit_verify`; then `pvault status` and `pvault audit tail`. Repeat through `--ssh localhost`.
- **P2:** on a Mac: open the popover → status appears; Lock → confirm → agents get `vault_locked`, pending approvals cancel, the cache is wiped; Unlock… 1 hour → password panel → unlocked; +TTL 8 hours → TTL clamped to the cap (pins KDF); with Touch ID on, Unlock and +TTL prompt and Lock does not; run `pvault passwd` on the host → +TTL or Audit shows KDF pin sheet → Trust & Retry pins the new values (and on Unlock, Trust & Retry unlocks once without saving the pin, so the next +TTL/Audit/Rules op prompts once and saves it on `ready{session}`).
- **P3:** open Audit… → entries load; filter by `exec_start` and a tool; expand a row; Verify Chain → green; edit one line of `audit.log` on the host → Verify Chain → red; open Rules too, close Audit → Rules still unlocked; close Rules → next action asks for the password.

## Failure modes & decisions

| Failure | Behaviour |
|---|---|
| Vault locked during +TTL or Audit | Helper refuses the locked challenge before deriving: `vault_locked`. Popover offers Unlock…; Audit shows a banner with Unlock…. Cache kept. |
| Vault already unlocked on Unlock | Session auth instead (no `ROOT` sent); `already_unlocked`; the strip suggests +TTL. |
| Wrong password (session) | `auth_failed`; counted; `ctl_auth denied`; cache wiped; prompt again. |
| Wrong password (unlock) | `wrong_password_or_tampered`; counted; null-MAC `admin_auth denied` (`socket: admin:ctl`); cache wiped; prompt again. |
| Rate limited | `rate_limited{retry_after_secs}`; message with the wait; cache kept. |
| KDF pin mismatch | Before derivation; `KdfPinSheet`; Trust & Retry re-runs with `--kdf-pin <observed>` (persisting the new pin after `ready{session}` or `already_unlocked`, never after `unlocked`); stronger warning on paranoid → vault. |
| Unknown `kdf_id` | `invalid_request` from `KdfId::from_byte`; nothing derived. |
| Unlock `server_mac` mismatch | `admin_socket_untrusted`; the vault may be unlocked; status refreshed; cache kept. |
| `pvaultd` not running | `daemon_unreachable`; "pvaultd is not running on <host>; start it there". No remote start. |
| Daemon running an older build | Lock and Status work through `ctl-stdio --control-only` (`Control` only); `unlock` and `init{password}` use strict `ctl-stdio` (`daemon_stale_binary` before any derivation or `ROOT`), and pre-auth `"unknown variant"` on `ctl_auth_init` also maps to `daemon_stale_binary` → "restart pvaultd on <host>". |
| Host `pvault` without `ctl-stdio` | ssh stderr "unrecognized subcommand" → "upgrade pvault on <host>". |
| Audit log unhealthy | `audit_unavailable` for every control message; plain Status and Lock still work; banner points to `pvault doctor`. |
| Audit lines exceed the reply budget | Newest lines that fit; `truncated: true`; banner says how many were shown. |
| One audit line larger than 64 KiB | Cut, listed in `cut`, shown as an unparsed row. |
| `audit_verify` takes long | Agents and concurrent Lock/Status wait on the daemon's `state` → `audit` locks, as with `pvault audit verify`; `audit_verify` reply deadline is 300 s (session expiry checked only between commands), and `lock` uses a 60 s reply deadline. |
| Session idle or long | `ping` every 10 s; `session_expired` after 300 s; Swift uses one process per action, so this rarely shows. |
| Bad MAC or `seq` | `protocol_violation`; audited; "relay tampering or protocol error". |
| Lock request fails (ssh down) | Cache already wiped; red "Lock failed …; the vault may still be unlocked". |
| Mac sleeps or locks mid-operation | Cache wiped; helpers terminated; Audit entries kept, Rules drafts kept. |
| Touch ID required but unavailable | Refused before the password prompt; no password fallback. |
| Touch ID cancelled | Operation not started; cache kept. |
| Host or remote binary changed | Cache wiped; Audit entries cleared; Rules model cleared (unchanged); status refetched. |
| App quit | Cache wiped; all helpers terminated. |

## Out of scope

1. Starting, stopping or restarting `pvaultd` from the Mac.
2. `passwd`, secrets, inbox, approvals or policy operations over the control session.
3. Auditing TTL extensions (unchanged from the CLI).
4. Exporting, rotating, pruning or editing the audit log, and paging beyond 2000 lines.
5. Fixing the oversize `AuditTail` frame on the CLI path (`admin.rs:622-635`); `pvault audit tail` keeps its behaviour.
6. Any change to `approver.sock`, `Role::Approver`, `pvault-tg`, `vault/src/daemon/approver.rs` or `vault/src/approver/{wire,key,ndjson}.rs`.
7. Storing the password in the Keychain or the Secure Enclave, or Touch ID as a password substitute.
8. Background status polling and multi-host management.

## Rollout

- **P1:** land `ctl-stdio`, `ctl-client`, the control session and unlock path in `pvaultd`, `tail_raw`, `StatusInfo::session_ttl_cap_secs`, the `ctl_auth` event and the fixture; done when every Rust test and build/lint gate is green and the P1 manual test passes (requires upgrading `pvault` and restarting `pvaultd` on the host).
- **P2:** land the popover Vault strip, `VaultControlModel`, the shared `PasswordCache` subject and window rule, Touch ID and KDF pin wiring, prompt texts and the README section; done when `swift test` and `build-app.sh` pass on macOS, the P2 manual test passes and every P1 gate is green.
- **P3:** land the Audit window and its tests; done when the P3 manual test passes and every P1/P2 gate is green.

## As-built notes

- **Daemon control session (P1):**
  - The control session's wrong-password text is `"control authentication failed"` (policy-edit keeps `"authentication failed"`). A changed epoch between `ctl_challenge` and `ctl_auth_response` reuses `check_epoch`, so its message is `"vault was locked since this session started"`.
  - `record_success()` for a control auth runs inside the `state` lock right after the allowed audit entry (policy-edit calls it after release; both are valid lock orders). A rate-limited `ctl_unlock` attempt also carries `socket: "admin:ctl"` on its `admin_auth` entry.
  - `ClientMsg::PolicyEdit` is also refused as `protocol_violation` inside a control session. Every control op goes through one `with_session_unlocked` helper, so the epoch check cannot be skipped.
  - `tail_raw` returns `audit_unavailable` if encoding an audit line ever fails (the shared walker takes a closure). `test_support::unlocked_shared` sets `shared.unlock_epoch = 1` to match `UnlockedState::unlock_epoch`.
  - **`pvault passwd` does not end open sessions.** It swaps `K_auth` without changing `unlock_epoch`, and session lifetime is enforced by the client only, so a session opened before `passwd` keeps working until the next Lock (the threat-model section and README say to Lock after `passwd`). Policy-edit and approver sessions behave the same way; bumping the epoch in `passwd_rewrap` was left out because it would change approver behaviour.
- **`ctl-client` (P1):**
  - Argument checks (`ttl_secs >= 1`, `n` in `1..=2000`) run before the mode check, so `extend_ttl 0` in plain mode reports the range error.
  - `ready{none}` is emitted only after the relay connect and `hello` succeed; a connect failure is a fatal `error` without `ready`. With a stale daemon, local `unlock` fails with `daemon_stale_binary` before any `kdf` event.
  - The fixture's locked status uses `mlock: "locked"` (the field is not optional).
- **macOS shared pieces (P2):**
  - `NDJSONHelperProcess` gained `writeLine(producing:)` so `PolicyClientRunner.send` encodes on the serial write queue; `CtlInitLine` / `CtlUnlockLine` have an internal `build(…, intermediateSpy:)` overload for the zeroing test. `CtlClientErrorInfo` is a typealias of `PolicyClientErrorInfo` (same fields and keys).
  - `PolicyEditorWindowController.discardInformativeText(count:mentionsWipe:)` takes the tool count, because today's text already varies with it. `AppModel` builds both window controllers through `makePolicyEditorWindowController()` / `makeAuditWindowController()` and exposes `isRulesOnlySecureWindow`, so tests drive the real `windowWillClose` wiring.
- **Vault strip (P2):**
  - A host change clears the strip at once and refreshes after 400 ms of quiet (`hostChangeRefreshDelayNanos`), so typing in Settings does not start one SSH connection per keystroke.
  - The live approver stream counts as current in `.ready` **and** `.locked` (`EngineVaultStatus.from`); a `vault_locked` reply to +TTL triggers a status refresh, so Unlock… becomes available.
  - Unlock… and +TTL stay enabled during a status refresh (the model stops it); ⟳ (`userRefresh()`) clears the last error and notice.
  - Trust & Retry on Unlock does not ask for the warm-cache `ROOT` confirmation again (the user already confirmed this Unlock). If the retry finds the vault already unlocked, the MAC'd `already_unlocked` saves the accepted pin; an `unlocked` reply never does.
  - Each run accepts only its own final event; a helper exit returns the phase to idle only while that run was still running. A KDF mismatch does not reopen the popover over the KDF panel.
  - Messages the spec table did not define: `rate_limited` without a wait ("Too many failed attempts; retry later"), an exit without a final event ("pvault ctl-client ended unexpectedly: …" or "Upgrade pvault on <host>"), a Lock exit ("Lock failed: <stderr>. The vault may still be unlocked.") and a start failure ("cannot start pvault ctl-client: …").
  - `VaultPasswordPanelController` sets `hidesOnDeactivate = false` so the panel survives Touch ID taking focus, and only a user close calls `cancelPanel()`.
- **Audit window (P3):**
  - A cache wipe (TTL, sleep, screen lock, Lock, Forget) stops the helper and keeps the entries and verify result visible without opening the password sheet; the next Refresh or Verify Chain asks. A wrong password asks at once. A host-change wipe clears everything and resets the filter.
  - A new tail clears the previous Verify Chain result, so a green banner never sits over unverified lines. Refresh and Verify Chain refuse an invalid SSH target or remote binary with a message.
  - Reopening an open window does nothing; changing the Lines picker applies on the next Refresh (no extra Touch ID prompt). The filter is kept when the window closes. Facets are cached when the rows change.
- **Verification scope:** every Rust gate passed on Linux (fmt, both clippy runs, `CC=/bin/false` build, dependency tree, protected-file diff, all `cargo test` suites). The non-UI Swift suite (140 tests: `VaultControlTests`, `CtlEventDecodingTests`, `AuditRecordTests`, `SecureWindowWipeTests` and the existing classes) compiled and passed under `swift:5.9-jammy` with Linux shims for AppKit, Combine, LocalAuthentication and SwiftUI. SwiftUI view bodies, `swift test` against the macOS SDK, `build-app.sh` and the P1–P3 manual smoke tests still need a macOS 13+ host.
- **Left for later:** `VaultControlModel` and `AuditViewerModel` share near-identical run, Touch ID gate and pin-rule code (a shared run driver would remove ~150 lines); `ctl-client`'s local transport, `run_client` and error-event mapping mirror their `policy-client` counterparts; `audit_tail` and `audit_verify` read whole files under the `audit` lock (a backward chunked read and a lock-free scan of opened files would bound the stall); the `policy_edit::client` reader queues frames in an unbounded channel (pre-existing).
