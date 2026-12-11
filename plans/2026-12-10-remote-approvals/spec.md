# Remote Approvals (Approver Role, Telegram Bridge & macOS Menu Bar App)

**Date:** 2026-12-10
**Scope:** /wrk/dev/agent-vault
**Status:** approved

## TL;DR

**P1 — Approver foundation (`core/`, `vault/`)**
- **What:** `pvaultd` gets a third socket, `approver.sock`. A key listed in the signed policy can list, watch and sign approve/deny decisions there, and do nothing else.
- **Why:** today only a local admin with the master password can resolve approvals, and the 60 s default timeout expires before a remote operator notices.
- **You decide/do:** generate an approver key, register it with `pvault approver add <name> --pubkey <file>` (this re-signs the policy), and choose `notify_only` and `tools` per approver.
- **Does NOT:** open a network port, unlock the vault remotely, expose secret values, or change `pvault watch` / `pvault approve`.

**P2 — Telegram bridge (`telegram/` → `pvault-tg`)**
- **What:** a new `pvault-tg` binary posts each pending approval to one private Telegram chat with Approve/Deny buttons, and edits the message when the approval resolves anywhere.
- **Why:** the operator can approve from a phone without SSH or desktop notifications on a headless server.
- **You decide/do:** create a bot with BotFather, run `pvault-tg init --user-id <id>`, register the printed key, and pick `approve` or `notify-only` (pick `notify-only` in Mode H).
- **Does NOT:** run inside `pvaultd`, add HTTP or C code to `vault/`, or make Telegram private: Telegram servers see argv, cwd and secret names.

**P3 — macOS menu bar app (`macos/` → `PvaultMenuBar.app`)**
- **What:** a menu bar app shows pending approvals and notification banners (Deny or open popover to inspect and Approve). It reaches the server through `ssh <host> pvault approver-stdio`.
- **Why:** the approver key lives only in the Mac Login Keychain, raising the bar against a prompt-injected agent on the Linux host (Mode H is still not a hard boundary; see `pvault doctor`).
- **You decide/do:** set the SSH target, register the app's public key on the server once, optionally enable "Require Touch ID on Approve", and optionally run `macos/scripts/create-dev-cert.sh` one time for a stable signing identity (after each rebuild, the Keychain shows one access prompt).
- **Does NOT:** need an Apple Developer account, write the key to disk, approve from a summary banner without showing full details, unlock the vault, or replace `pvault watch`.

## Problem(s)

1. **Approval notifications never leave the daemon host.** `notify::notify` runs `notify-send` or `osascript` on the daemon host (`vault/src/daemon/notify.rs:111`). It returns silently when no notifier binary is found (`vault/src/daemon/notify.rs:116-118`). `run_approval` calls it once per request (`vault/src/daemon/agent.rs:743-747`). On a headless Linux server the operator receives nothing.

2. **Only a local admin holding the master password can resolve approvals.** `Role` has only `Agent` and `Admin` (`vault/src/ipc/proto.rs:19-24`). `admin.sock` accepts only an `Admin` hello (`vault/src/daemon/admin.rs:402-414`), and every approval operation requires master-password authentication (`vault/src/daemon/admin.rs:459-462`). `pvault watch` asks for the password before it subscribes (`vault/src/commands/watch.rs:394`). A remote operator must keep an SSH terminal with the master password open, and no narrower credential exists.

3. **The approval timeout is too short for a remote operator.** `Settings::default()` sets `approval_timeout_secs: 60` (`vault/src/policy/schema.rs:82`). The valid range is `5..=600` (`vault/src/policy/schema.rs:37`, enforced at `vault/src/policy/schema.rs:319-323`). The agent waits exactly this long (`vault/src/daemon/agent.rs:683`). Requests often time out before an operator on another machine sees them.

4. **Decisions carry no attribution, and the event stream cannot be scoped.** `ApprovalEvent::Resolved` holds only `id` and `outcome` (`vault/src/daemon/approval.rs:271-274`), mirrored on the wire by `DaemonMsg::ApprovalResolved` (`vault/src/ipc/proto.rs:378-381`). The `approval` audit entry records no decider (`vault/src/daemon/agent.rs:284-293`; `AuditFields` at `vault/src/audit.rs:135-150`). Every subscriber receives every event (`vault/src/daemon/approval.rs:305-307`), so a client cannot be limited to a subset of tools.

## Goals

1. Deliver every pending approval to off-host clients without opening a network port on `pvaultd` (Problem 1).
2. Add a least-privilege `Role::Approver` authenticated by an ML-DSA-87 key pinned in the signed `policy.toml`; it never uses the master password (Problem 2).
3. Bind every remote decision cryptographically to the approval id, the decision, the session and the exact approval details shown to the operator (Problem 2).
4. Raise the default `approval_timeout_secs` to `180` and widen the valid range to `5..=1800` (Problem 3).
5. Record who decided each approval in the event stream and in the audit chain (Problem 4).
6. Restrict each approver's visibility and decisions to its `tools` list (Problem 4).
7. Revoke approver sessions immediately when the global policy changes or the vault locks (Problems 2, 4).
8. Recover automatically from vault lock/unlock, daemon restarts, SSH drops and laptop sleep (Problems 1, 2).
9. Keep `pentimento-core` and `pentimento-agent-vault` offline, HTTP-free and C-free: `CC=/bin/false cargo build -p pentimento-agent-vault` stays green (all problems).
10. Ship in three independently usable phases: P1, P2, P3 (all problems).

## Non-goals

1. TCP, HTTP or TLS listeners inside `pvaultd`.
2. Remote vault unlock. `pvault unlock` stays a local admin action.
3. Replacing `pvault watch`, `pvault pending`, `pvault approve` or `pvault deny`.
4. Multi-user RBAC or M-of-N approval quorums.
5. Secret access for approvers (`SecretGet`, `SecretSet`, `SecretList`, `PolicySign`, `PasswdRewrap`, `Lock`, `Stop`, inbox and audit operations).

## Architecture Overview

```
 Mac (P3)                                   Linux host
 ┌──────────────────────────────┐           ┌──────────────────────────────────────────────┐
 │ PvaultMenuBar.app (Swift)    │           │                                              │
 │   │ NDJSON (stdin/stdout)    │  ssh -T   │  pvault approver-stdio ─frames─► approver.sock ─┐
 │   ▼                          │══════════►│  (verifies daemon peer,                       │ │
 │ Contents/MacOS/pvault        │  frames   │   Control frames only)                        │ │
 │   approver-client            │           │                                              │ │
 │ Login Keychain: 32-byte seed │           │  pvault-tg (P2) ─engine, in-process─► approver.sock ─┤ pvaultd
 └──────────────────────────────┘           │       ▲ HTTPS (ureq/rustls)                  │ │
          Telegram cloud ◄──────────────────┼───────┘                                      │ │
                                            │  pvault watch / approve ────────► admin.sock  ─┤
                                            │  agent shims ───────────────────► agent.sock  ─┘
                                            └──────────────────────────────────────────────┘
```

- `pvaultd` never talks to the network. `pvault-tg` is a separate process and crate.
- Every approver client authenticates end to end to `pvaultd` with its own ML-DSA-87 key. Relays (`approver-stdio`, `ssh`) cannot forge decisions.
- `approver.sock` lives in `run/`, which Mode C containers never mount. They mount only `run/sockets/<name>/`.

## Approver Policy & Key Management

### `[[approvers]]` schema (`vault/src/policy/schema.rs`)

`GlobalPolicy` (`vault/src/policy/schema.rs:210-221`) gains one field. `schema` stays `1`. A policy without `[[approvers]]` parses exactly as before.

```rust
/// Global `[[approvers]]` (remote approval clients).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproverEntry {
    pub name: String,
    /// Armored `PNVK` ML-DSA-87 public key (`.ppk` text).
    pub pubkey: String,
    #[serde(default)]
    pub notify_only: bool,
    /// Empty = every configured tool.
    #[serde(default)]
    pub tools: Vec<String>,
}

pub struct GlobalPolicy {
    // ... existing fields ...
    #[serde(default)]
    pub approvers: Vec<ApproverEntry>,
}

pub const MAX_APPROVERS: usize = 32;
pub const APPROVAL_TIMEOUT_RANGE: std::ops::RangeInclusive<u64> = 5..=1800;
```

Example `policy.toml`:

```toml
schema = 1
version = 7

[settings]
approval_timeout_secs = 180   # new default when omitted; valid 5..=1800

[[approvers]]
name = "macbook"
pubkey = """
-----BEGIN PENTIMENTO SIGNING PUBLIC KEY-----
UE5WSwEC...
-----END PENTIMENTO SIGNING PUBLIC KEY-----
"""

[[approvers]]
name = "telegram"
pubkey = """
-----BEGIN PENTIMENTO SIGNING PUBLIC KEY-----
UE5WSwEC...
-----END PENTIMENTO SIGNING PUBLIC KEY-----
"""
notify_only = true
tools = ["gh", "glab"]
```

Validation (`validate_approvers`, called from `parse_global_policy` after `validate_sockets`; every failure is `ErrorCode::PolicyInvalid`):

| Rule | Message |
|---|---|
| At most `MAX_APPROVERS` (32) entries. | `approvers: at most 32 entries` |
| `name` matches `^[a-z0-9][a-z0-9_-]{0,63}$`. | `approvers: name '<n>' must match ^[a-z0-9][a-z0-9_-]{0,63}$` |
| `name` is unique. | `approvers: duplicate name '<n>'` |
| `pubkey` decodes with `pentimento_core::decode_signing_public_key_armored` (`core/src/crypto/dsa_keyfile.rs:132`). | `approvers.<n>.pubkey: <core error>` |
| The decoded key's algorithm is `SigningAlgorithm::MlDsa87`. | `approvers.<n>.pubkey must be ML-DSA-87` |
| No two entries share a key fingerprint. | `approvers.<n>.pubkey duplicates approvers.<m>` |
| Each `tools` entry names a key of `[tools]` (same rule as `agent_sockets`, `vault/src/policy/schema.rs:592-596`). | `approvers.<n>.tools: unknown tool '<t>'` |
| `tools` has no duplicates. | `approvers.<n>.tools: duplicate tool '<t>'` |

Size check: an armored ML-DSA-87 key is about 3.6 KB. 32 approvers use about 115 KB, below `MAX_GLOBAL_POLICY_LEN` (262 144 bytes, `vault/src/policy/schema.rs:24`).

### Timeout default and range

- `Settings::default().approval_timeout_secs` changes from `60` to `180` (`vault/src/policy/schema.rs:82`).
- `APPROVAL_TIMEOUT_RANGE` changes from `5..=600` to `5..=1800` (`vault/src/policy/schema.rs:37`).
- The error text becomes `settings.approval_timeout_secs must be within 5..=1800`.
- A policy that sets `approval_timeout_secs = 60` stays valid and keeps 60 s.
- A policy that omits the key gets 180 s after upgrade. This is an intended behaviour change.

### Signed-policy preview (`vault/src/policy/sign.rs`)

`global_items` (`vault/src/policy/sign.rs:533-652`) adds three items per approver, after the `agent_sockets` loop:

```
approvers.<name>.fingerprint = 1A2B-3C4D-5E6F-7081-92A3-B4C5-D6E7-F809
approvers.<name>.notify_only = false
approvers.<name>.tools = ["gh", "glab"]
```

- `fingerprint` is `format_fingerprint(&vk.fingerprint())` (`core/src/crypto/pqc.rs:288`, `:1004`).
- `tools` uses the existing `list` helper (`vault/src/policy/sign.rs:479-489`), which renders quoted strings (`["gh", "glab"]`) or `[]`.
- `global_warnings` (`vault/src/policy/sign.rs:732-740`) adds `approver <name> can approve every tool` for each entry with `notify_only = false` and empty `tools`.

`pvault policy sign`, `pvault tool …` and `pvault approver …` all show these lines through the existing `format_preview` flow.

### Raw seed key file (`core/src/crypto/dsa_keyfile.rs`)

A headless approver (P2 under `systemd --user`) cannot type a password. P1 adds an unencrypted seed codec to `pentimento-core`:

```
raw (37 bytes) = magic("PNRS") || version(0x01) || seed[32]
armor          = -----BEGIN PENTIMENTO APPROVER SEED-----
                 <64-column standard Base64 of raw>
                 -----END PENTIMENTO APPROVER SEED-----
```

- The algorithm is always ML-DSA-87; there is no algorithm byte.
- `pub fn encode_signing_seed_armored(sk: &SigningSecretKey) -> CoreResult<Zeroizing<String>>` fails with `CoreError::InvalidKeyFile` unless `sk.algorithm() == SigningAlgorithm::MlDsa87`.
- `pub fn decode_signing_seed_armored(armored: &str) -> CoreResult<SigningSecretKey>` checks size (`MAX_ARMORED_DSA_KEY_BYTES`), markers, magic, version and length `37`, then calls `SigningSecretKey::from_seed(SigningAlgorithm::MlDsa87, seed)` (`core/src/crypto/pqc.rs:1127`).
- Both use new `pub(crate)` helpers `encode_armored_secret` / `decode_armored_secret` in `core/src/crypto/armor.rs`. They behave like `encode_armored` / `decode_armored` but hold every intermediate buffer in `Zeroizing`.
- Both are re-exported from `core/src/crypto/mod.rs` and `core/src/lib.rs` next to the existing `*_signing_*_armored` functions.

### Key file rules (all approver clients)

| File | Format | Mode on write | Check on read |
|---|---|---|---|
| `<PREFIX>.ppk` | `PNVK` public key (`encode_signing_public_key_armored`, `core/src/crypto/dsa_keyfile.rs:121`) | `0644` | none |
| `<PREFIX>.psk` | `PNDK` encrypted secret key (`encode_signing_secret_key_armored`, `core/src/crypto/dsa_keyfile.rs:183`) | `0600` | regular file, not a symlink, owner = euid |
| `<PREFIX>.seed` | `PNRS` raw seed (above) | `0600` | regular file, not a symlink, owner = euid, `mode & 0o077 == 0` |

- The key loader (`vault/src/approver/key.rs`) picks the codec from the BEGIN marker. Any other marker is `invalid_request: unrecognised approver key file`.
- A `.psk` password comes from, in order: `--key-password-file <PATH>` (same checks as `.seed`), then the `PVAULT_APPROVER_KEY_PASSWORD` environment variable, then a `/dev/tty` prompt when a terminal exists. Otherwise the loader fails with `usage: approver key password required`.
- A decoded key that is not ML-DSA-87 fails with `invalid_request: approver key must be ML-DSA-87`.
- The loaded `SigningSecretKey` zeroizes its seed on drop (`core/src/crypto/pqc.rs:1100-1109`).

### `pvault approver` CLI (`vault/src/commands/approver.rs`)

| Command | Behaviour |
|---|---|
| `pvault approver keygen --out <PREFIX> [--no-password] [--kdf vault\|paranoid] [--weak-password] [--password-stdin]` | Generates an ML-DSA-87 key. Writes `<PREFIX>.ppk` (`0644`). Default: also writes `<PREFIX>.psk` (`0600`), password from `/dev/tty` twice (checked with `read_new_password`, same strength policy as `backup-keygen` at `vault/src/commands/backup.rs:184`, relaxed with `--weak-password`) or one line from stdin with `--password-stdin`. With `--no-password` (which sets `conflicts_with_all = ["password_stdin", "kdf", "weak_password"]`): writes `<PREFIX>.seed` (`0600`) and prints `pvault: warning: <PREFIX>.seed is an unencrypted key; anyone who can read it can approve` on stderr. Refuses to overwrite any existing file. Prints the fingerprint. |
| `pvault approver pubkey-from-seed` | Reads exactly one line from stdin: 64 lowercase hex characters, optional trailing `\n`. Prints the armored `.ppk` text to stdout and `fingerprint: <FP>` to stderr. Holds the line and seed in `Zeroizing` buffers. Any other input fails with `invalid_request: expected 64 lowercase hex characters`. Dispatched in `vault/src/lib.rs` before `PvPaths::resolve()`: needs no `HOME`, no vault and no daemon. |
| `pvault approver add <NAME> --pubkey <PATH\|-> [--notify-only] [--tools <t1,t2>] [--rebase-unsigned]` | First validates `<NAME>`, validates `--tools`, and reads/decodes `<PATH>` or stdin (`-`), rejecting non-ML-DSA-87 keys before prompting for the admin password (matching `pvault tool add` at `vault/src/commands/tool.rs:946-956`). Then authenticates as admin (password on `/dev/tty`), loads the verified policy text with `load_base` (`vault/src/commands/tool.rs:802`), appends one `[[approvers]]` table, parses with `parse_global_policy`, and runs `sign_and_report` (`vault/src/commands/tool.rs:825`). Fails with `invalid_request: approver '<NAME>' exists` if the name is taken. |
| `pvault approver list` | Authenticates, loads the verified policy like `pvault tool list` (`vault/src/commands/tool.rs:1027-1044`), and prints one line per approver: `name<TAB>fingerprint<TAB>notify_only<TAB>tools`. |
| `pvault approver rm <NAME> [--rebase-unsigned]` | Validates `<NAME>`, authenticates, removes the matching `[[approvers]]` table with `remove_approver_table`, then runs `sign_and_report`. Fails with `invalid_request: approver '<NAME>' not found` if absent. |
| `pvault approver-stdio` | SSH relay; see [Reusable Client Engine](#reusable-client-engine-approver-stdio--approver-client). |
| `pvault approver-client …` | NDJSON engine; see [Reusable Client Engine](#reusable-client-engine-approver-stdio--approver-client). |

- `remove_approver_table(policy_text, name)` mirrors `remove_tool_tables` (`vault/src/commands/tool.rs:530-586`):
  1. First parses the full `policy_text` with `parse_table` and counts `approvers` array entries whose `"name"` equals `<NAME>`: `0` fails with `invalid_request: approver '<NAME>' not found`; `> 1` fails closed with `policy_invalid`.
  2. Scans lines with `scan_lines`, matching top-level array-of-tables headers where `line.text.trim_start().starts_with("[[")` and `line.header.as_deref() == Some(&["approvers"])`.
  3. For each matching header at index `i`, parses only the **body slice** `lines[i+1..cut]` (excluding the `[[approvers]]` header line) via `parse_table` so `table.get("name")` directly reads the entry name (supporting single/double quotes and never false-matching inside multiline `pubkey` strings).
  4. Removes the single matching block (preserving trailing blank/comment lines before the next header, as `remove_tool_tables` does), then re-parses the output with `parse_table` and fails closed with `policy_invalid` if `<NAME>` is still present (e.g. inline `approvers = [{ name = "..." }]`).
- `authed_client`, `verified_base`, `load_base`, `parse_policy`, `sign_and_report`, `scan_lines`, `Line` (and its fields `text`, `top`, `header`), `is_blank_or_comment`, `parse_table` and `toml_str` in `vault/src/commands/tool.rs` become `pub(crate)`. Their behaviour does not change.

## Approver IPC Protocol & Daemon Enforcement

### Socket, transport and limits

- New path `PvPaths::approver_sock()` = `<PVAULT_HOME>/run/approver.sock` (next to `admin_sock`, `vault/src/paths.rs:111-113`).
- `run_daemon` (`vault/src/daemon/mod.rs:1184-1213`) binds it with `bind_socket` (`0600`) after `agent.sock`, spawns `pvaultd-approver-accept`, and adds it to the cleanup list. `remove_stale_sockets` (`vault/src/daemon/mod.rs:878-893`) also unlinks it. Because `approver.sock` is 3 bytes longer than `agent.sock` (against `MAX_UNIX_SOCKET_PATH = 104`, `vault/src/paths.rs:210-222`), if `check_socket_path_len` fails for `approver.sock` on an existing install with a very long `PVAULT_HOME`, `run_daemon` logs a warning on stderr and continues without `approver.sock` (approver clients see `daemon_unreachable`), so existing setups never regress on startup.
- The accept loop is the shared `accept_loop` (`vault/src/daemon/mod.rs:956-998`) with label `"approver"`. A foreign UID is dropped and audited as `peer_uid_rejected` with `socket: "approver"`.
- `MAX_APPROVER_CONNS = 16`. `ConnCounts` (`vault/src/daemon/mod.rs:393-398`) gains `approver: usize`. `ConnSlot` (`vault/src/daemon/mod.rs:479-500`) replaces `agent: Option<SocketLabel>` with `kind: SlotKind { Admin, Approver, Agent(SocketLabel) }`. New `DaemonShared::try_approver_slot()`.
- `SocketKind` (`vault/src/ipc/frame.rs:103-106`) gains `Approver`. `check_frame_allowed` (`vault/src/ipc/frame.rs:304-332`) allows only `FrameType::Control` on it. Any other frame type is `protocol_violation`, audited with `socket: "approver"`, then the connection closes.
- Read deadlines match `admin.sock`: `IdlePolicy::Deadline` (30 s, `vault/src/ipc/frame.rs:21`) outside `subscribe`, `IdlePolicy::NoIdleTimeout` for the command half of `subscribe`.

### Role and message types (`vault/src/ipc/proto.rs`)

```rust
pub enum Role { Agent, Admin, Approver }          // wire: "agent" | "admin" | "approver"

// ClientMsg additions
ApproverAuthInit { name: String },
ApproverAuthResponse { nonce_c: String, signature: String },
ApproverResolve { id: String, approve: bool, view_digest: String, signature: String },

// DaemonMsg additions
ApproverChallenge { nonce_s: String },
ApproverAuthOk { name: String, fingerprint: String, notify_only: bool, tools: Vec<String> },

// DaemonMsg changes (backward compatible)
ApprovalResolved {
    id: String,
    outcome: ApprovalOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")] tool: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] resolved_by: Option<String>,
},
ExecFinished {
    exec_id: String,
    code: Option<i32>,
    signal: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")] tool: Option<String>,
},
```

- Wire hex fields are emitted as 64 lowercase hex characters via `hex_lower` (`vault/src/lib.rs:346`) and decoded on IPC via `hex_decode::<32>` (`vault/src/lib.rs:368`, which accepts case-insensitive hex, matching `admin.rs`). Local CLI inputs (`pubkey-from-seed` and NDJSON `init.seed_hex`) strictly require 64 lowercase hex characters.
- `signature` is standard Base64 with padding of a 4627-byte ML-DSA-87 signature (6172 characters).
- `resolved_by` is `"admin"` when an admin socket resolved it, `"approver:<name>"` when an approver resolved it, and absent on timeout or cancel.
- The daemon always sets `tool` on both messages. Old clients ignore the new fields; serde ignores unknown fields here.
- No new `ErrorCode` is added. The `ErrorCode::ALL` count asserted at `vault/src/ipc/proto.rs:548-549` stays unchanged.

### Wire examples

```json
{"type":"hello","proto":1,"role":"approver","client":"pentimento-agent-vault/0.1.0"}
{"type":"hello_ok","proto":1}

{"type":"status"}
{"type":"status_reply","locked":false,"ttl_remaining_secs":840,"mlock":"locked","pending_approvals":1,
 "kdf_id":1,"weak_password":false,"signer_fingerprint":"9F3C-…","generation":12,"daemon_pid":4242}

{"type":"approver_auth_init","name":"macbook"}
{"type":"approver_challenge","nonce_s":"5be1…(64 hex)"}
{"type":"approver_auth_response","nonce_c":"a07d…(64 hex)","signature":"Qk1…(6172 Base64 chars)"}
{"type":"approver_auth_ok","name":"macbook","fingerprint":"1A2B-3C4D-5E6F-7081-92A3-B4C5-D6E7-F809",
 "notify_only":false,"tools":[]}

{"type":"subscribe"}
{"type":"approvals_reply","items":[{"id":"K7Q2M9XD","tool":"gh","exec":"/usr/bin/gh",
 "argv":["pr","merge","42","--squash"],"env_secrets":[{"var":"GH_TOKEN","secret":"gh.token"}],
 "cwd":"/home/me/src/shop","workspace":"/home/me/src/shop","socket":"host",
 "peer":{"pid":31337,"uid":1000,"exe":"/usr/bin/node"},"matched_rule":"approve_prefixes: pr merge",
 "config_digests":[{"path":"/home/me/src/shop/.git/config","digest":"c0ff…","changed_since_last_approval":true}],
 "created_unix":1797000000,"deadline_unix":1797000180}]}
{"type":"approval_requested","approval":{ /* ApprovalView as above */ }}

{"type":"approver_resolve","id":"K7Q2M9XD","approve":true,"view_digest":"7e41…(64 hex)","signature":"…"}
{"type":"ok"}
{"type":"approval_resolved","id":"K7Q2M9XD","outcome":"approved","tool":"gh","resolved_by":"approver:macbook"}
{"type":"exec_started","exec_id":"e-…","tool":"gh"}
{"type":"exec_finished","exec_id":"e-…","code":0,"signal":null,"tool":"gh"}
{"type":"approval_resolved","id":"H2N8B4QW","outcome":"timeout","tool":"gh"}
{"type":"vault_locked"}

{"type":"error","code":"vault_locked","message":"vault is locked"}
{"type":"rate_limited","retry_after_secs":30}
{"type":"error","code":"auth_failed","message":"approver authentication failed"}
{"type":"error","code":"invalid_request","message":"approver is notify-only"}
{"type":"error","code":"approval_not_found","message":"no pending approval K7Q2M9XD"}
```

### Signing contexts and byte layouts (`vault/src/approver/wire.rs`)

All approver crypto uses FIPS 204 ML-DSA-87 with domain contexts (`SigningSecretKey::sign`, `core/src/crypto/pqc.rs:1162`; `SigningPublicKey::verify`, `core/src/crypto/pqc.rs:1049`). The policy context `pentimento.app.agent-vault.policy.v1` (`vault/src/policy/sign.rs:33`) is never reused.

```
nonce_s, nonce_c : 32 random bytes each (OS CSPRNG via random_array::<32>())
name             : approver name, ASCII, matches ^[a-z0-9][a-z0-9_-]{0,63}$ (no NUL)
id               : approval id, exactly 8 Crockford base32 chars (vault/src/daemon/approval.rs:34,37)

AUTH
  ctx = "pentimento.app.agent-vault.approver-auth.v1"
  msg = "PNAVA" 0x01 || name || 0x00 || nonce_s[32] || nonce_c[32]

DECISION
  ctx = "pentimento.app.agent-vault.approval-decision.v1"
  msg = "PNAVD" 0x01 || id || 0x00 || ("approve" | "deny") || 0x00
        || nonce_s[32] || nonce_c[32] || view_digest[32]

VIEW DIGEST (binds the decision to the details the operator saw)
  lp(s)      = u32_be(len(s)) || s                (UTF-8 bytes)
  opt_s(x)   = 0x00                 if None
             | 0x01 || lp(x)        if Some
  opt_i32(x) = 0x00                 if None
             | 0x01 || i32_be(x)    if Some
  canonical  = "PNAVV" 0x01
            || lp(id) || lp(tool) || lp(exec)
            || u32_be(len(argv)) || lp(argv[0]) || … || lp(argv[n-1])
            || u32_be(len(env_secrets)) || (lp(var) || lp(secret)) for each entry
            || lp(cwd) || lp(workspace) || lp(socket)
            || opt_i32(peer.pid) || u32_be(peer.uid) || opt_s(peer.exe)
            || lp(matched_rule)
            || u32_be(len(config_digests))
            || (lp(path) || opt_s(digest) || u8(changed_since_last_approval ? 1 : 0)) for each entry
            || u64_be(created_unix) || u64_be(deadline_unix)
  view_digest = BLAKE3::derive_key("pentimento.app.agent-vault.approval-view.v1", canonical)
```

- The view digest is computed over the `ApprovalView` fields as received, in declaration order (`vault/src/ipc/proto.rs:156-171`). A field added to `ApprovalView` later does not change the digest unless this layout is versioned (`PNAVV\x02`).
- The daemon computes the digest from the stored entry's `view`. The client computes it from the view it displayed. Only Rust code computes it; Swift never does.
- `wire.rs` exports `auth_message`, `decision_message`, `approval_view_digest`, `is_view_truncated`, `is_valid_approver_name`, `is_valid_approval_id`, and the three contexts and three prefixes above as constants (`APPROVER_AUTH_CTX`, `APPROVER_AUTH_PREFIX`, `APPROVAL_DECISION_CTX`, `APPROVAL_DECISION_PREFIX`, `APPROVAL_VIEW_CTX`, `APPROVAL_VIEW_PREFIX`). `is_view_truncated(&ApprovalView) -> bool` returns `true` if any string field in the view (`tool`, `exec`, `argv[*]`, `env_secrets[*].{var,secret}`, `cwd`, `workspace`, `socket`, `peer.exe`, `matched_rule`, `config_digests[*].path`) ends with the daemon truncation suffix `…(+<digits> bytes)` produced by `escape_display` (`vault/src/tty.rs:26`, `:267-270`). The daemon and every client call the same functions.

### Connection state machine (`vault/src/daemon/approver.rs`)

```
            hello{role:approver}           approver_auth_init{name}
 [NEW] ──────────────────────► [HELLO] ───────────────────────────► [CHALLENGED]
   │ any other first msg          │  status → status_reply             │ approver_auth_response
   ▼                              │  approvals_list/subscribe/         │   ok  → [AUTHED]
 protocol_violation + close       │  approver_resolve → auth_failed    │   bad → auth_failed + close
                                  │     + close                        │   other → protocol_violation + close
                                  │  other → protocol_violation+close  ▼
                                                              [AUTHED] ── subscribe ──► [STREAMING]
     [AUTHED]: status | approvals_list | subscribe | approver_resolve
               approver_auth_init → invalid_request "already authenticated" + close
               other → protocol_violation + close
     [STREAMING] inline: approver_resolve | status;  other → protocol_violation + close
     session revoked (policy changed / entry gone) → close without reply (EOF)
```

- Hello: only `Hello { proto: 1, role: Approver }`. Anything else is `protocol_violation` "expected approver hello". `admin.sock` keeps rejecting every non-admin hello (`vault/src/daemon/admin.rs:412-414`).
- Like admin, every request except `hello` and `status` fails with `audit_unavailable` once the audit log is unhealthy (`vault/src/daemon/admin.rs:444-448`).
- `status` on `approver.sock` uses a new helper `DaemonShared::status_info_locked(&self, state: &VaultState, pending_approvals: u32) -> StatusInfo` (so handlers holding `self.state` never re-lock the non-reentrant mutex in `status_info()` at `vault/src/daemon/mod.rs:561-565`) and `ApprovalQueue::pending_count_for(&self, tools: &[String]) -> usize`:
  - Before authentication (`[HELLO]`): `pending_approvals` is always `0`.
  - Once authenticated (`[AUTHED]` or `[STREAMING]`): under `state`, check TTL (calling `lock_state(..., LockReason::TtlExpired)` if expired). If locked, reply `status_reply{locked: true, pending_approvals: 0, ...}` and close (never `error{vault_locked}`, which would collide with FIFO `approver_resolve` error replies in `[STREAMING]`). If unlocked, check `unlock_epoch`, `policy_digest` and the live entry (closing with EOF on revocation); when valid, compute `pending_count_for(&entry.tools)` under `state` → `approvals` and reply `status_reply`.

### Authentication

`DaemonShared` holds an `unlock_epoch: AtomicU64` (starting at `0`), incremented on every successful unlock (`vault/src/daemon/admin.rs:1026`) and stored as `UnlockedState::unlock_epoch: u64`. Every `ApproverSession` and pending challenge binds to this epoch so no connection can survive lock → unlock even when the re-verified policy digest is unchanged.

Pre-auth `approvals_list` / `subscribe` / `approver_resolve` in `[HELLO]` are rejected with `error{auth_failed}`, audited as `AuditEvent::ProtocolViolation` (`socket: "approver"`, already in `null_mac_allowed`, never writing an `approver_resolve` entry before a session exists), and closed.

`approver_auth_init{name}`:
1. Reject a name failing `is_valid_approver_name` with `invalid_request` and close. Audit `AuditEvent::ProtocolViolation` (`socket: "approver"`, `approver: "<invalid>"` — never logging unbounded attacker-controlled strings and never needing `ApproverAuth` in `null_mac_allowed`).
2. Run steps 2–5 inside `admin::with_unlocked(self.shared, |st| ...)` (`vault/src/daemon/admin.rs:247-287`, exposed as `pub(crate)`, which already handles TTL expiry via `lock_state(..., LockReason::TtlExpired)`, `VaultChangedOnDisk` via `lock_state(..., LockReason::DiskChanged)` + `VaultChangedOnDisk` audit, and `VaultFull` audit). The closure returns an outcome enum so `state` is always released **before** any `write_control` call (never blocking the daemon-wide mutex on a stalled peer). Map outer `Err(e)` from `with_unlocked`:
   - `ErrorCode::VaultLocked` → reply `error{vault_locked}` and keep the connection open (`[HELLO]`; clients poll `status`).
   - `ErrorCode::VaultChangedOnDisk` → reply `error{vault_locked}` and close (already locked and audited by `with_unlocked`).
   - Any other error (including `ErrorCode::VaultFull`, already audited by `with_unlocked`) → reply `error{e.code}` and close.
3. Inside `with_unlocked`: if `st.accepted` already has `SCOPE_GLOBAL`, check both the `auth` and `resolve` trackers of the approver's rate-limiter bucket (`name` if present in the accepted global policy, else `UNKNOWN_BUCKET`) *before* touching disk. If blocked: return `RateLimited { retry_after_secs }` (auditing `approver_auth` `denied` code `rate_limited` via `audit_unlocked` at most once per newly-set block window so blocked probes cannot spam fsync/checkpoints under `state`), release `state`, reply `rate_limited{retry_after_secs}`, close. (When `st.accepted[SCOPE_GLOBAL]` is empty—e.g. immediately after unlock—skip this pre-check and verify the policy first in step 4 so a valid approver is not routed into `UNKNOWN_BUCKET`.)
4. Inside `with_unlocked`: call `verify_global_policy_pv` (`vault/src/daemon/mod.rs:269-325`) so a newer committed pair is picked up.
   - Outer `Err(e)` propagates out to `with_unlocked` (handled in step 2 above).
   - Inner `Err(denial)` → return denial, release `state`, reply `error{<deny code as ErrorCode>}` (`policy_signature_invalid` or `policy_rollback`) and close.
   - Inner `Ok(policy)` → if step 3 was skipped or if `verify_global_policy_pv` advanced `SCOPE_GLOBAL`, check both `auth` and `resolve` trackers for `name` (or `UNKNOWN_BUCKET` if absent from `policy`) now; if blocked, audit at most once per block window via `audit_unlocked`, release `state`, reply `rate_limited{retry_after_secs}`, close.
5. Draw `nonce_s`, store `(name, nonce_s, st.unlock_epoch)` as the pending challenge, release `state`, and reply `approver_challenge{nonce_s}`. The challenge itself does not reveal whether `name` exists.

`approver_auth_response{nonce_c, signature}`:
1. Take the pending challenge `(name, nonce_s, challenge_epoch)`, else `invalid_request` "no pending auth challenge" and close.
2. Under `admin::with_unlocked`: require `st.unlock_epoch == challenge_epoch`; otherwise (or if `with_unlocked` returns `VaultLocked` / `VaultChangedOnDisk`) release `state`, reply `error{vault_locked}` and close. Re-check both `auth` and `resolve` rate-limit trackers (same reason as `vault/src/daemon/admin.rs:920-921`); if blocked, audit at most once per block window via `audit_unlocked`, release `state`, reply `rate_limited{retry_after_secs}`, close.
3. Look up `name` in the live accepted global policy (`accepted_policy(st, SCOPE_GLOBAL)`, `vault/src/daemon/mod.rs:352-356`), decode its `SigningPublicKey` (`Arc<SigningPublicKey>`), record `policy_digest = st.accepted[SCOPE_GLOBAL]` and `unlock_epoch = st.unlock_epoch`, then release `state`.
4. Outside `state`: verify `signature` over `auth_message(name, nonce_s, nonce_c)` with context `APPROVER_AUTH_CTX`.
5. Unknown name, bad hex, bad Base64 or bad signature all give the same result: `record_auth_failure` on the bucket, audit `approver_auth` `denied` code `auth_failed`, reply `error{auth_failed, "approver authentication failed"}`, close.
6. On success: re-acquire `state` via `with_unlocked` to confirm the vault is still unlocked with the same `unlock_epoch` and `policy_digest` (closing with `error{vault_locked}` or EOF if revoked mid-verify); call `audit_unlocked(shared, st, AuditEvent::ApproverAuth, ...)?` (failing closed with `audit_unavailable` if audit fails, matching `admin.rs`), call `record_auth_success` on that bucket's `auth` tracker ONLY (never resetting its `resolve` tracker), release `state`, store the session, reply `approver_auth_ok`.

```rust
struct ApproverSession {
    name: String,
    fingerprint: [u8; 16],
    pubkey: Arc<SigningPublicKey>,
    nonce_s: [u8; 32],
    nonce_c: [u8; 32],
    /// UnlockedState::unlock_epoch at authentication time.
    unlock_epoch: u64,
    /// st.accepted[SCOPE_GLOBAL] at authentication time.
    policy_digest: [u8; 32],
}
```

### Session re-validation on every request

Before `approvals_list`, `subscribe` and `approver_resolve` (post-auth `status` uses the carved-out rule above), under `state` (via `admin::with_unlocked`):
1. The vault must be unlocked and within its TTL (`with_unlocked` locks on TTL expiry). Else reply `error{vault_locked}` and close.
2. `st.unlock_epoch` must equal `session.unlock_epoch`.
3. `st.accepted[SCOPE_GLOBAL]` must equal `session.policy_digest`.
4. The live policy must still hold an entry named `session.name` whose key fingerprint equals `session.fingerprint`.
5. If check 2, 3 or 4 fails, the session is revoked: the daemon closes the connection without a reply. Clients see EOF and reconnect.
6. The live entry's `notify_only` and `tools` are read for this request. They equal the values at authentication because the epoch and digest matched.

### Approval list and subscribe

- **No TOCTOU revocation gap:** both `approvals_list` and `subscribe` call into `shared.approvals` **while still holding the `state` lock** from session re-validation (which obeys the documented lock order `state` → `approvals` at `vault/src/daemon/mod.rs:432`):
  - `approvals_list` takes `shared.approvals.snapshot()` under `state`, releases `state`, filters items to `entry.tools`, and replies `approvals_reply{items}`.
  - `subscribe` calls `shared.approvals.subscribe_approver()` under `state` (atomically registering the subscriber before `commit_policy` or `lock_state` can acquire `state` to revoke or publish `VaultLocked`), releases `state`, replies `approvals_reply{items}` (filtered), then streams events through `stream_approver_events`:

| Internal event | Sent when | Wire message |
|---|---|---|
| `Requested(view)` | `view.tool` in scope | `approval_requested` |
| `Resolved{id, outcome, tool, resolved_by}` | `tool` in scope | `approval_resolved` with `tool` and `resolved_by` |
| `ExecStarted{exec_id, tool}` | `tool` in scope | `exec_started` |
| `ExecFinished{exec_id, code, signal, tool}` | `tool` in scope | `exec_finished` with `tool` |
| `VaultLocked` | always | `vault_locked`, then the stream ends |
| channel disconnected (revocation) | always | nothing; the socket is shut down |

- The command half reads with `IdlePolicy::NoIdleTimeout`. It accepts `approver_resolve` and `status` inline. Replies (`ok`, `error`, `status_reply`) are written in request order under the same writer mutex as events, as `watch_commands` does today (`vault/src/daemon/admin.rs:627-672`). Any other message is `protocol_violation`, audited, and ends the stream.

### `approver_resolve`

Signature verification runs with **no daemon locks held**, and `approvals` remains a strict leaf lock (never holding `approvals` while locking `approver_rate_limiter` or `audit`):
1. Under `state`: run session re-validation (above), copy `notify_only`, `tools`, `pubkey`, `name`, `fingerprint`, then release `state`.
2. `notify_only == true` → a legitimate engine refuses locally before sending `approver_resolve`, so treat this as abnormal: `record_resolve_failure` on the approver's bucket, audit `approver_resolve` `denied` code `invalid_request`, reply `error{invalid_request, "approver is notify-only"}`, and **close** (prevents a compromised `notify_only` key from flooding the audit log).
3. Validate `id` (`is_valid_approval_id`), decode `view_digest` (`hex_decode::<32>`), and decode `signature` (standard Base64, 4627 bytes). Any malformed field counts as a verification failure: `record_resolve_failure` on the approver's bucket, audit `approver_resolve` `denied` code `auth_failed`, reply `error{auth_failed}`, close. (Prevents free malformed-resolve spam.)
4. Outside all locks: verify `signature` under `session.pubkey` over `decision_message(id, approve, nonce_s, nonce_c, view_digest)` with context `APPROVAL_DECISION_CTX`. Notice this depends only on the request and session—not on the queue entry—so verifying first eliminates any existence oracle for forged/replayed signatures and never stalls `state` or `approvals`. On failure → `record_resolve_failure` on the approver's bucket, audit `approver_resolve` `denied` code `auth_failed`, reply `error{auth_failed}`, close.
5. Re-acquire `state` and re-run session re-validation (closing if the vault locked or policy changed during step 4). Then call `ApprovalQueue::resolve_if(id, approve, ResolvedBy::Approver{..}, check)` under `state` → `approvals`. `check` is pure in-memory (no I/O, no secondary locks) and returns `Result<(), ResolveIfError>`:
   - Entry missing (returns `Err(ResolveIfError::NotFound)` without invoking `check`), or `entry.view.tool` not in a non-empty `tools` → `Err(ResolveIfError::NotFound)` → reply `error{approval_not_found}`. An out-of-scope id looks identical to an unknown id.
   - `approval_view_digest(&entry.view) != view_digest` → `Err(ResolveIfError::DigestMismatch { tool: entry.view.tool.clone() })`.
   Release `approvals` and `state` before touching `approver_rate_limiter` or `audit`: on `DigestMismatch`, `record_resolve_failure` on the approver's bucket, audit `approver_resolve` `denied` with `code: "invalid_request"` and `tool`, reply `error{invalid_request, "approval details do not match"}`, and **close** (bounds audit-log growth and forces a clean reconnect/re-snapshot if a relay tampered with the view).
6. On success the queue resolves the entry exactly like `resolve` (`vault/src/daemon/approval.rs:524-545`), including the `last_approved` digest baseline; `record_resolve_success` resets that bucket's `resolve` tracker. The daemon replies `ok`.
7. The agent thread writes the `approval` audit entry with `approver: "<name>/<fingerprint>"`.

### Immediate revocation on policy change

- New helper `accept_global(shared, st, digest)` in `vault/src/daemon/mod.rs` replaces the two writes of `st.accepted[SCOPE_GLOBAL]`: in `verify_global_policy_pv` (`vault/src/daemon/mod.rs:323`) and in `commit_policy` when the scope is global (`vault/src/daemon/admin.rs:1480`).
- **Ordering in `commit_policy`:** run `shared.approvals.cancel_matching_scope(&scope_str)` (`vault/src/daemon/admin.rs:1483`) **before** `accept_global` revokes approver subscribers. Queued `Resolved { outcome: Cancelled }` events are then already buffered in each subscriber's `mpsc` channel before the sender drops, so clients receive the cancellations cleanly instead of leaving stale banners/cards.
- Inside `accept_global`:
  1. Prune `approver_rate_limiter` buckets for approver names no longer present in the newly accepted global policy, **retaining `UNKNOWN_BUCKET`** (only here, never when `st.accepted[SCOPE_GLOBAL]` is empty).
  2. When a previous accepted global digest existed and differs from `digest`, call `shared.approvals.revoke_approver_subscribers()`.
- `revoke_approver_subscribers` drops every approver `Sender`. Each approver `stream_approver_events` loop drains any buffered events (such as cancellations), sees `RecvTimeoutError::Disconnected`, and shuts its socket down. Admin `pvault watch` subscribers sit in a separate list and are untouched.
- Non-streaming approver connections are revoked lazily by session re-validation on their next request.
- Vault lock keeps its current behaviour: `lock_state` cancels all approvals and publishes `VaultLocked` (`vault/src/daemon/mod.rs:841-848`), which ends every approver stream, and the next unlock increments `unlock_epoch` so non-streaming/challenged sessions cannot survive lock → unlock.

### Approval queue changes (`vault/src/daemon/approval.rs`)

```rust
/// Who resolved an approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedBy {
    Admin,
    Approver { name: String, fingerprint: String },   // fingerprint = format_fingerprint(..)
}
impl ResolvedBy {
    pub fn wire(&self) -> String;   // "admin" | "approver:<name>"
    pub fn audit(&self) -> String;  // "admin" | "<name>/<fingerprint>"
}

/// Failure returned by [`ApprovalQueue::resolve_if`] and its check closure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveIfError {
    NotFound,
    DigestMismatch { tool: String },
}

/// What `wait` returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision { pub resolution: Resolution, pub by: Option<ResolvedBy> }

pub enum ApprovalEvent {
    Requested(ApprovalView),
    Resolved { id: String, outcome: ApprovalOutcome, tool: String, resolved_by: Option<ResolvedBy> },
    ExecStarted { exec_id: String, tool: String },
    ExecFinished { exec_id: String, code: Option<i32>, signal: Option<i32>, tool: String },
    VaultLocked,
}
```

- `Waiter` stores `Option<Decision>` instead of `Option<Resolution>`.
- `resolve(&self, id, approve, by: ResolvedBy)`. Admin callers (`vault/src/daemon/admin.rs:595-600` and `:657-660`) pass `ResolvedBy::Admin`.
- New `resolve_if(&self, id: &str, approve: bool, by: ResolvedBy, check: impl FnOnce(&ApprovalView) -> Result<(), ResolveIfError>) -> Result<(), ResolveIfError>`. Missing entry returns `Err(ResolveIfError::NotFound)` without calling `check`.
- New `pending_count_for(&self, tools: &[String]) -> usize` (returns total pending count when `tools` is empty, else counts entries whose `view.tool` is in `tools`).
- `wait(&self, ticket) -> Decision`. Timeout and cancel give `by: None`.
- `Inner` gains `approver_subscribers: Vec<Sender<ApprovalEvent>>`. `publish` sends to both lists.
- New `subscribe_approver()` and `revoke_approver_subscribers()`.
- `finish` fills `tool` from `entry.view.tool`. Tool names pass `is_valid_tool_name` (`vault/src/policy/schema.rs:737-749`), so `escape_display` leaves them unchanged.
- `run_exec` publishes `ExecFinished` with `tool: plan.tool.clone()` (`vault/src/daemon/agent.rs:1093-1097`).
- `stream_events` (`vault/src/daemon/admin.rs:298-339`) maps the new fields: `tool: Some(tool)` and `resolved_by: by.map(|b| b.wire())`.

### Dedicated approver rate limiter

```rust
pub struct ApproverBucket {
    pub auth: admin::RateLimiter,
    /// Separate tracker so valid reconnect auth cannot reset resolve-violation counts.
    pub resolve: admin::RateLimiter,
    /// Tracks whether the current block window has already been audited.
    pub block_audited_until: Option<Instant>,
}

pub struct ApproverRateLimiter {
    /// Key: an approver name present in the live policy, or UNKNOWN_BUCKET.
    buckets: HashMap<String, ApproverBucket>,
}
pub const UNKNOWN_BUCKET: &str = "*unknown*";   // '*' cannot occur in an approver name

pub struct DaemonShared {
    // ... existing fields ...
    /// Approver authentication & resolve backoff; never touches `rate_limiter`.
    pub approver_rate_limiter: Mutex<ApproverRateLimiter>,
}
```

- Each tracker is the existing `admin::RateLimiter` (`vault/src/daemon/admin.rs:71-115`): 5 failures allowed, then a block of `30 s · 2^(k-5)`, capped at 900 s.
- `check(name, now)` checks **both** `auth` and `resolve` and returns the larger `retry_after_secs` if either is blocked.
- `record_auth_success(name)` resets **only** `auth` (so a compromised `notify_only` or spamming approver key cannot bypass backoff by reconnecting after each 1-failure close); `record_resolve_success(name)` resets `resolve` only on a valid, accepted `approver_resolve`.
- A name not in the live policy uses `UNKNOWN_BUCKET`. Stale buckets for names removed from the policy are pruned only inside `accept_global` when a valid global policy is accepted (retaining `UNKNOWN_BUCKET`, never pruning when `st.accepted[SCOPE_GLOBAL]` is empty). The map never exceeds 33 entries.
- Approver traffic never reads or writes `rate_limiter` (`vault/src/daemon/mod.rs:439`). A revoked or broken approver therefore cannot block `pvault unlock`, `pvault approve` or `pvault policy sign`, and cannot block a different approver name.
- Lock order becomes `state` → (`rate_limiter` | `approver_rate_limiter`) → `audit`, and `state` → `approvals` (leaf; no secondary locks acquired under `approvals`). The two rate limiters are never held together. The doc comment at `vault/src/daemon/mod.rs:427-434` is updated.

### Audit (`vault/src/audit.rs`)

- New events: `ApproverAuth => "approver_auth"` and `ApproverResolve => "approver_resolve"`. `AuditEvent::ALL` (`vault/src/audit.rs:62`) grows from `[AuditEvent; 23]` to `[AuditEvent; 25]`, and existing unit tests at `vault/src/audit.rs:1129-1180` and `:1209-1218` are updated for the new field and events.
- `null_mac_allowed` (`vault/src/audit.rs:102-112`) is **unchanged**: neither `ApproverAuth` nor `ApproverResolve` allows `mac: null` (preventing anyone who can append to `audit.log` from forging an unMACed `approver_auth` `allowed` line). Locked-vault / pre-auth rejections on `approver.sock` are audited as `ProtocolViolation`, which is already in `null_mac_allowed`.
- `AuditFields` gains `pub approver: Option<String>`. `Record` (`vault/src/audit.rs:161-198`) serializes it after `redactions` and before `head`, through `audit_token`. `LineRecord` (`vault/src/audit.rs:659-680`, `deny_unknown_fields`) gains the same field so `pvault audit verify` accepts it.

| Event | `decision` | `code` | `approver` | Other fields |
|---|---|---|---|---|
| `approver_auth` | `allowed` / `denied` | denial code | `<name>/<fingerprint>` if known, valid claimed `<name>` if unknown | `socket: "approver"`, `peer` |
| `approver_resolve` (denials only) | `denied` | `invalid_request` / `auth_failed` | `<name>/<fingerprint>` | `tool` when known (e.g. digest mismatch), `socket`, `peer` |
| `protocol_violation` (existing) | — | `invalid_request` / `auth_failed` / `protocol_violation` | `"<invalid>"` on bad name, else `None` | `socket: "approver"`, `peer` |
| `approval` (existing) | `approved` / `denied` / `timeout` / `cancelled` | — | `ResolvedBy::audit()` when approved or denied | unchanged |

Example lines (MACs elided):

```json
{"seq":812,"ts":"2026-12-10T14:05:01Z","prev":"…","event":"approver_auth","socket":"approver","peer":{"pid":5120,"uid":1000},"decision":"allowed","approver":"macbook/1A2B-3C4D-5E6F-7081-92A3-B4C5-D6E7-F809","mac":"…"}
{"seq":815,"ts":"2026-12-10T14:05:09Z","prev":"…","event":"approval","exec_id":"e-…","tool":"gh","argv":["pr","merge","42","--squash"],"cwd":"/home/me/src/shop","workspace":"/home/me/src/shop","socket":"host","peer":{"pid":31337,"uid":1000},"decision":"approved","approver":"macbook/1A2B-3C4D-5E6F-7081-92A3-B4C5-D6E7-F809","mac":"…"}
```

### Sequence: authenticate, subscribe, resolve

```
approver client            relay (optional)          pvaultd                        agent shim
     │ hello{approver}  ───────────────────────────► │                                  │
     │ ◄─────────────────────────────── hello_ok     │                                  │
     │ status ─────────────────────────────────────► │ (pre-auth allowed)               │
     │ ◄──────────────────── status_reply{locked:false}                                 │
     │ approver_auth_init{name} ───────────────────► │ rate check, verify policy        │
     │ ◄──────────────────────── approver_challenge{nonce_s}                            │
     │ sign(AUTH) ; approver_auth_response ────────► │ verify vs pinned pubkey, audit   │
     │ ◄─────────────── approver_auth_ok{name,fp,notify_only,tools}                     │
     │ subscribe ──────────────────────────────────► │                                  │
     │ ◄──────────────────────────── approvals_reply{items(filtered)}                   │
     │                                               │ ◄────────── exec (needs approval)│
     │ ◄──────────────────── approval_requested{view}│ ─────── pending_approval ───────►│
     │ show view; digest = H(view)                   │                                  │
     │ sign(DECISION) ; approver_resolve ──────────► │ revalidate session, scope,       │
     │                                               │ digest, signature; resolve       │
     │ ◄───────────────────────────────────── ok     │                                  │
     │ ◄── approval_resolved{approved,by approver:x} │ ─────────── started/exited ─────►│
```

### Sequence: revocation on policy change

```
pvault approver rm telegram ──► admin.sock: policy_sign → confirm → policy_commit(global)
pvaultd: commit_policy → accept_global(new digest) → revoke_approver_subscribers()
         telegram stream: channel disconnected → socket shutdown (EOF)
         macbook stream: also closed → macbook reconnects in 1 s and re-authenticates (still listed)
         telegram reconnects → approver_auth_response → auth_failed (name gone) → 30 s backoff
pvault watch (admin): undisturbed
```

## Reusable Client Engine (approver-stdio & approver-client)

### `pvault approver-stdio` (SSH relay, runs on the daemon host)

1. Connects to `approver.sock`. Failure: `pvault: daemon_unreachable: …` on stderr, exit 1.
2. Runs `shim::verify_daemon_peer(stream, paths, Some(&current_exe))` on the stream before relaying any byte (`vault/src/shim.rs:133-186`). An error exits 1 with `admin_socket_untrusted`. `PeerTrust::StaleBinary` prints a warning and continues, because the daemon still enforces the protocol.
3. Starts two threads that copy whole frames, sending their completion `(ExitCode)` to a shared channel:
   - stdin → socket: `read_frame_blocking(stdin)`. A non-`Control` frame, `len == 0`, `len > MAX_FRAME_LEN` (`vault/src/ipc/frame.rs:17`) or an unknown type prints `pvault: protocol_violation: …` and reports exit code 1.
   - socket → stdout: same validation, then write and flush.
4. As soon as **either** thread finishes, the main thread flushes stdout, calls `stream.shutdown(Shutdown::Both)` and exits immediately via `std::process::exit(code)` (0 on clean EOF, 1 on error) **without** joining the peer thread — because `stdin` is an `sshd` pipe that cannot be shut down to unblock a pending `read` (same pattern as `vault/src/commands/watch.rs:408-409`).
5. It never parses JSON and never logs frame bodies.

`read_frame_blocking<R: Read>(r: &mut R) -> PvResult<Option<Frame>>` is new in `vault/src/ipc/frame.rs`. It applies the same length and type checks as `FrameReader::read_rest` without deadlines. Liveness comes from the engine heartbeat.

### `pvault approver-client` (NDJSON engine)

```
pvault approver-client --name <NAME>
                       [--ssh <TARGET> [--remote-bin <PATH>]]
                       (--key <PATH> [--key-password-file <PATH>] | --init-seed-stdin)
```

- `--key` and `--init-seed-stdin` are mutually exclusive; exactly one is required.
- Without `--ssh`, the engine connects to the local `approver.sock` and runs `shim::verify_daemon_peer(stream, paths, expected_exe)` (a thin helper next to `verify_admin_peer` in `vault/src/shim.rs:133-186` that always enforces UID, pidfile lock, PID and process start time, and only checks exe dev/inode when `expected_exe` is `Some`). `approver-client` passes `Some(&current_exe)` and treats `PeerTrust::StaleBinary` as a one-time warning on stderr (continuing, like `approver-stdio`); `pvault-tg` passes `None` because it is a distinct binary from `pvaultd`.
- With `--ssh`, `approver-client` is dispatched in `vault/src/lib.rs` before `PvPaths::resolve()` (needs no local `HOME`/vault) and spawns: `ssh -T -o BatchMode=yes -o ConnectTimeout=15 -o ServerAliveInterval=15 -o ServerAliveCountMax=2 -- <TARGET> <REMOTE_BIN> approver-stdio`. `ssh` is `/usr/bin/ssh` if present, else `ssh` from `PATH`.
- `<TARGET>` must be non-empty, must not start with `-`, and must contain no whitespace or control characters.
- `<REMOTE_BIN>` (default `pvault`) must match `^[A-Za-z0-9_./~+-]+$`, because the remote shell interprets it.
- Because `ChildStdout` is a pipe (not a `UnixStream`), the engine reads frames on a dedicated reader thread forwarding to an `mpsc` channel, enforcing a 30 s `recv_timeout` during `CONNECTING`, `PROBE`, and `AUTHENTICATING` (and 10 s for streaming heartbeats). A separate daemon-stderr drainer thread continuously reads `ssh` stderr into a bounded ring (keeping the last sanitized line, max 512 bytes, so `ssh` never blocks on a full stderr pipe); that line becomes the `reason` of the next `disconnected` state event. A `protocol_violation` reading the first SSH frame reports `"unexpected bytes on ssh stdout (check remote shell rc files)"`. When dropping or reconnecting an SSH transport, the engine explicitly calls `child.kill()` and `child.wait()` so no zombie `ssh` processes accumulate.
- With `--init-seed-stdin`, the first stdin line must be `{"cmd":"init","seed_hex":"<64 lowercase hex>"}`. The line buffer and hex live in `Zeroizing` buffers. The seed moves into `Zeroizing<[u8; 32]>` and then into `SigningSecretKey::from_seed`. Any other first line emits an `error` event and exits 1. A later `init` emits an `error` event and is ignored.
- Exit codes: `0` on stdin EOF, `1` on a fatal error (bad key, bad init), `2` on a usage error.

### Engine API (`vault/src/approver/engine.rs`) — shared by `approver-client` and `pvault-tg`

```rust
pub enum Transport {
    Local { paths: PvPaths, expected_daemon_exe: Option<PathBuf> },
    Ssh { target: String, remote_bin: String },
}
pub struct EngineConfig { pub name: String, pub transport: Transport }
pub enum EngineCmd { Approve(String), Deny(String), Reconnect, Shutdown }
pub fn spawn_engine(cfg: EngineConfig, key: SigningSecretKey)
    -> PvResult<(EngineHandle, std::sync::mpsc::Receiver<EngineEvent>)>;
impl EngineHandle { pub fn send(&self, cmd: EngineCmd) -> PvResult<()>; }
```

`EngineEvent` serializes to exactly the NDJSON events below (`vault/src/approver/ndjson.rs`). `pvault-tg` consumes `EngineEvent` values directly; `approver-client` prints them one per line.

### Engine timing constants

| Constant | Value |
|---|---|
| Transient backoff (EOF, I/O error, `daemon_unreachable`, `ssh` exit, any other error) | 1 s, 2 s, 5 s, then 5 s |
| `auth_failed` backoff | 30 s, 60 s, 300 s, then 300 s; reset after a successful auth |
| `rate_limited` | wait `retry_after_secs`, clamped to `1..=900` |
| Locked poll | `status` every 5 s on the same pre-auth connection |
| Heartbeat while streaming | `status` every 30 s; no reply within 10 s → drop the transport, transient backoff |
| Jitter | uniform ±20 % on every backoff |

### Engine state machine

```
          spawn / reconnect (or 0 s immediate reconnect after vault_locked socket close)
 ┌──────────────────────────────────────────────────────────────────────────────┐
 ▼                                                                              │
[CONNECTING] ─hello_ok─► [PROBE: status] ─locked─► [LOCKED: status every 5 s] ─unlocked─┐
   │ error                    │ unlocked              │ EOF/error                        │
   ▼                          ▼                       ▼                                  │
[BACKOFF(kind)] ◄──error── [AUTHENTICATING] ◄─────────┴──────────────────────────────────┘
   ▲                          │  │ vault_locked on auth_init (socket open) → [LOCKED]
   │                          │  │ vault_locked on auth_response / disk-changed (daemon closes) ─┘
   │                          │ approver_auth_ok
   │                          ▼
   └──EOF/error/heartbeat── [READY: subscribed, heartbeat 30 s]
                              │ vault_locked / Error{vault_locked} / status_reply{locked:true} ─┘
```

- BACKOFF kinds: `transient`, `auth_failed`, `rate_limited`. `[LOCKED]` transitions to `[BACKOFF(transient)]` on EOF/error (daemon restart, SSH drop, etc.).
- `Reconnect` drops the transport and resets transient backoff (not `auth_failed` backoff).
- The engine keeps `HashMap<id, ApprovalView>`: each `snapshot` **replaces** the map in full (dropping any stale ids not in the snapshot), `requested` inserts/updates, and `resolved` removes.
- `Approve(id)` / `Deny(id)` are refused locally, without contacting the daemon, in four cases:
  - the engine is not in READY → `result` with `code: "not_ready"`;
  - the id is not in the map → `result` with `code: "approval_not_found"`;
  - the session is `notify_only` → `result` with `code: "invalid_request"`;
  - `Approve(id)` when `wire::is_view_truncated(&view)` is true → `result` with `code: "invalid_request"`, `message: "approval details truncated"` (`Deny(id)` remains allowed), enforcing Goal 3 across P1, P2 and P3 uniformly.
- Otherwise the engine computes `approval_view_digest` over its stored view, signs, and sends `approver_resolve`. Requests are serialized. Replies match requests in FIFO order.
- If the transport drops, locks (`vault_locked`), or receives `Reconnect` while `approver_resolve` commands are in flight, the engine immediately flushes every in-flight entry with a synthetic `EngineEvent::Result { ok: false, code: "vault_locked" | "daemon_unreachable", message }` so callers never remain stuck in `[INFLIGHT]`.
- `ttl_remaining_secs: Option<u64>` on `{"event":"state","state":"ready",...}` is populated from the preceding `PROBE`/`LOCKED` `status_reply`. `{"event":"status",...}` is emitted whenever a streaming heartbeat `status_reply` arrives in `READY`.

### NDJSON protocol (stdout events, stdin commands)

Events (one JSON object per line, `\n`-terminated):

```json
{"event":"state","state":"connecting"}
{"event":"state","state":"locked"}
{"event":"state","state":"ready","approver":{"name":"macbook","fingerprint":"1A2B-…-F809","notify_only":false,"tools":[]},"ttl_remaining_secs":840}
{"event":"state","state":"disconnected","reason":"daemon_unreachable","retry_in_secs":2}
{"event":"state","state":"auth_failed","reason":"approver authentication failed","retry_in_secs":30}
{"event":"status","locked":false,"ttl_remaining_secs":810,"pending_approvals":1}
{"event":"snapshot","items":[ /* ApprovalView… */ ]}
{"event":"requested","approval":{ /* ApprovalView */ }}
{"event":"resolved","id":"K7Q2M9XD","outcome":"approved","resolved_by":"approver:telegram"}
{"event":"resolved","id":"H2N8B4QW","outcome":"timeout","resolved_by":null}
{"event":"result","cmd":"approve","id":"K7Q2M9XD","ok":true}
{"event":"result","cmd":"deny","id":"K7Q2M9XD","ok":false,"code":"approval_not_found","message":"no pending approval K7Q2M9XD"}
{"event":"error","message":"first command must be init"}
```

- `state` values: `connecting`, `locked`, `ready`, `disconnected`, `auth_failed`. `disconnected` covers transient and rate-limited waits; its `reason` is `rate_limited` for the latter.
- `outcome` values: `approved`, `denied`, `timeout`, `cancelled`.
- `code` in `result` is an `ErrorCode` wire string or the engine-local `not_ready`.
- `exec_started` and `exec_finished` are not forwarded to NDJSON.

Commands (stdin, one per line):

```json
{"cmd":"init","seed_hex":"<64 lowercase hex>"}
{"cmd":"approve","id":"K7Q2M9XD"}
{"cmd":"deny","id":"K7Q2M9XD"}
{"cmd":"reconnect"}
```

- An unparsable line emits `{"event":"error","message":"invalid command"}` and is ignored.
- The golden file `vault/tests/fixtures/approver-client.ndjson` holds one example of every event and command. Unit tests in `vault/src/approver/ndjson.rs` parse and re-serialize every line byte for byte.

## Telegram Bridge (pvault-tg)

### Crate placement and isolation

- New workspace crate `telegram/`, `package.name = "pvault-tg"`, binary `pvault-tg`.
- Root `Cargo.toml` adds `"telegram"` to `members` only, not to `default-members`. Plain `cargo build` and `cargo test` at the root still build only `core` and `vault`.
- Dependencies: `pentimento-agent-vault` (`path = "../vault"`), `pentimento-core` (`path = "../core"`, features `["pq-dsa"]`), `ureq = { version = "3", default-features = false, features = ["rustls"] }`, `serde`, `serde_json`, `toml`, `clap`, `zeroize`.
- `pvault-tg` may pull C code through rustls. It is outside the `pentimento-agent-vault` dependency graph, so `CC=/bin/false cargo build -p pentimento-agent-vault` is unaffected.
- `pvault-tg` connects to the local `approver.sock` through the engine in-process (`Transport::Local { paths, expected_daemon_exe: None }`). It never spawns `pvault`.

### Configuration

Default path: `$XDG_CONFIG_HOME/pvault-tg/config.toml`, else `~/.config/pvault-tg/config.toml`. Override with `--config <PATH>`.

```toml
allowed_user_id = 123456789             # required, i64 > 0 (private chat id == user id in Telegram)
approver_name = "telegram"              # required, approver name grammar
key_file = "/home/me/.config/pvault-tg/telegram.seed"   # .seed or .psk
# key_password_file = "/home/me/.config/pvault-tg/key.pass"   # only for a .psk
bot_token_file = "/home/me/.config/pvault-tg/bot.token"       # used unless PVAULT_TG_BOT_TOKEN is set
mode = "approve"                        # "approve" | "notify-only"; default "notify-only"
notify_lock_events = false              # default false
```

- The struct uses `#[serde(deny_unknown_fields)]` and `allowed_user_id: i64` (Telegram user IDs exceed `u32::MAX`). Because Telegram private chats always have `chat.id == from.id`, there is no separate `chat_id` field (preventing misconfiguration that silently drops every update).
- `config.toml`, `key_file` (a `.seed`), `key_password_file` and `bot_token_file`: regular file, not a symlink, owner = euid, `mode & 0o077 == 0`. Otherwise startup fails and names the file.
- Bot token: the `PVAULT_TG_BOT_TOKEN` environment variable wins; otherwise `bot_token_file` (first line, trimmed). One source is required. The token lives in `Zeroizing<String>`.
- `.psk` password: `key_password_file`, else `PVAULT_APPROVER_KEY_PASSWORD`, else startup fails. `pvault-tg run` never prompts.

### CLI

| Command | Behaviour |
|---|---|
| `pvault-tg init --user-id <ID> [--name telegram] [--mode approve\|notify-only] [--bot-token-file <PATH>] [--encrypted] [--config <PATH>]` | Creates the config dir (`0700`). Writes `<dir>/<name>.seed` (`0600`) via `encode_signing_seed_armored`; with `--encrypted` it prompts twice on `/dev/tty` and writes `<dir>/<name>.psk` instead. Writes `<dir>/<name>.ppk` (`0644`) and `config.toml` (`0600`, setting `bot_token_file = "<dir>/bot.token"` unless `--bot-token-file` is given). Refuses to overwrite any file. Prints the fingerprint, the command `pvault approver add <name> --pubkey <dir>/<name>.ppk` (plus `--notify-only` when `--mode notify-only`), and instructions to save the BotFather token to `bot_token_file` with `chmod 600`. Default `--mode` is `notify-only`. |
| `pvault-tg check [--config <PATH>]` | Validates the config and file modes, loads the key, calls `getMe`, connects to `approver.sock` (using `verify_daemon_peer` with `expected_exe: None`) and authenticates once if the vault is unlocked. Prints one line per check. Exits 0 when every check passes, else 1. |
| `pvault-tg run [--config <PATH>]` | Runs the bridge until SIGTERM. |

### Threads and data flow

```
 engine thread (spawn_engine, Transport::Local) ──┐
                                                  ├─► single mpsc<CoordinatorMsg> ─► coordinator thread
 Telegram poll thread: getUpdates(timeout=30) ────┘                                    │         │
                                                                            EngineCmd ─┘         └─► outbound queue (cap 128)
                                                                                                       ▼
                                                                                                outbound Telegram worker ──HTTPS──► Bot API
```

- All inputs (`EngineEvent`, `Update`, outbound `SentMessage { approval_id, message_id, card: SentCard }` confirmations) are multiplexed into **one** `mpsc::Receiver<CoordinatorMsg>` so the coordinator uses a single `recv_timeout` loop (for the 10 s callback-answer deadline) with zero blocking I/O on the coordinator thread.
- Outbound Telegram API calls (`sendMessage`, `editMessageText`, `answerCallbackQuery`) execute on a dedicated **outbound worker thread** so HTTP 429 sleeps or network retries never stall `EngineEvent` handling or callback deadlines. Each outbound `SendCard` job carries `(approval_id, RenderedCard, expected_reply_markup)`. After `sendMessage` returns Telegram's canonical `Message`, the worker verifies `message.text == Some(rendered.plain_text)`, `message.reply_markup == expected_reply_markup`, and that every returned entity's `type` is strictly in `{"bold", "code", "italic", "expandable_blockquote"}` (rejecting any unexpected `url`, `text_link`, `spoiler`, etc.), then constructs `SentCard { expected_plain_text: rendered.plain_text, expected_entities: message.entities.unwrap_or_default(), expected_reply_markup }` and sends `SentMessage { approval_id, message_id: message.message_id, card }` to the coordinator. This guarantees exact per-message pairing even when `requested` and `/pending` are in flight concurrently, and eliminates false positives from Telegram's server-side `<code>` whitespace normalization. `answerCallbackQuery` jobs are prioritized ahead of `sendMessage`/`editMessageText` in the outbound worker.
- Startup drains stale updates by retrying `getUpdates(offset=-1, timeout=0)` with backoff (1 s, 2 s, 5 s, 30 s) until it succeeds: if non-empty, the next `offset` is `last_update_id + 1`; if `[]`, normal polling starts with `offset = None`. Taps made while the bridge was down are never applied late.
- `getUpdates` uses `allowed_updates = ["message","callback_query"]`.

### Authorization (every update)

An update is processed only if all hold. Otherwise it is dropped without any reply:
1. `from.id == allowed_user_id`.
2. The chat (`message.chat`, or `callback_query.message.chat`) has `id == allowed_user_id` and `type == "private"`.
3. For a callback (`a:<ID>` / `d:<ID>`):
   - Effective mode must be `approve` (when `mode == "notify-only"` or `session.notify_only == true`, callbacks are ignored).
   - If the callback is `a:<ID>` and `card.truncated == true` (either daemon-truncated or bridge-truncated), refuse the approval (`answerCallbackQuery("⚠️ truncated — review locally")`).
   - `callback_query.message.message_id` must be present in `card.messages` (`HashMap<i64, SentCard>`).
   - All three fields returned by Telegram in `callback_query.message` must match the `SentCard` recorded when that exact message was sent:
     - `message.text == Some(sent.expected_plain_text)`
     - `message.entities.unwrap_or_default() == sent.expected_entities` (blocks `spoiler`/`text_link` spoofing)
     - `message.reply_markup == sent.expected_reply_markup` (blocks `editMessageReplyMarkup` button-label swaps such as putting `"❌ Deny"` on `a:<ID>`)
   - On any mismatch (or an `InaccessibleMessage` lacking `text`), the coordinator refuses the decision, logs a warning, answers the callback with `"⚠️ card was modified — re-sending"`, and enqueues a fresh card.

### Rendering (`telegram/src/render.rs`)

- `parse_mode = "HTML"`. `render_card(view, now_unix)` returns `RenderedCard { html: String, plain_text: String, truncated: bool }`. Every dynamic field (including `env_secrets` and every `config_digests` entry) is wrapped in `<code>` so Telegram never auto-detects `url`/`mention`/`hashtag` entities on names like `api.dev`. HTML characters (`&`, `<`, `>`, `"`) are escaped in `html` and kept unescaped in `plain_text`. An empty `argv` token renders as `''` in the command line; another empty field renders as `<i>(empty)</i>` (with `(empty)` in `plain_text`), never as an empty `<code></code>` tag. Fields are already `escape_display`-escaped by the daemon (`vault/src/daemon/approval.rs:348-388`).
- Card layout leads with the full command and collapses the rest: every `ApprovalView` field bound by `view_digest` stays on the card, so the operator never signs details they cannot open. The first line is `tool` plus `argv` as POSIX shell words (a token with only `A-Z a-z 0-9 _ @ % + = : , . / -` as is, any other token single-quoted with `'` written as `'\''`, an empty token as `''`; a quoted word with any non-ASCII character is wrapped in U+2066 … U+2069 so right-to-left text cannot reorder tokens, and the daemon escapes those characters inside fields), so token boundaries stay unambiguous. `cwd` and every `config_digests` entry with `changed_since_last_approval` follow. All other fields (id, `matched_rule`, `tool`/`exec`, `workspace`, `socket`/`peer`, `env_secrets`, unchanged `config_digests`) sit in one `<blockquote expandable>` (Telegram shows it collapsed; one tap expands it; https://core.telegram.org/bots/api#formatting-options):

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

- `(N s)` is computed as `view.deadline_unix.saturating_sub(now_unix)` at render time. Each sent message (including `/pending` and tamper re-sends) carries its own `SentCard` back in `SentMessage` keyed by `message_id`, so differing countdowns never break verification.
- Only secret names appear, never values; the daemon never sends values.
- **Daemon & bridge truncation (UTF-16 safe):**
  1. First check `wire::is_view_truncated(view)`: if any field already carries the daemon's `…(+N bytes)` suffix (`vault/src/tty.rs:26`, `:267-270`), mark `truncated = true`.
  2. Telegram's 4 096-character limit applies to parsed `plain_text` measured in UTF-16 code units (`str::encode_utf16().count()`). Truncation always runs on **plain field text before HTML escaping and tag wrapping** (never slicing inside an HTML tag or entity):
     - Shorten long `argv` tokens / excess `argv` count, then `cwd`, `workspace`, `exec`, `peer.exe`, `matched_rule`, `env_secrets`, and `config_digests` to fit within 4 000 UTF-16 code units (leaving headroom for the footer).
     - Final hard-cap guard: if `plain_text` still exceeds 4 000 UTF-16 code units after per-field shortening, drop trailing lines / slice the last line at a valid char boundary (before HTML escaping) so `plain_text.encode_utf16().count() <= 4000` is strictly guaranteed for any input, and set `truncated = true`.
  3. Whenever `truncated == true` (whether from daemon truncation or bridge truncation), append `✂️ truncated — approve locally with pvault approve <ID> if trusted, otherwise Deny` and show only `[❌ Deny]`. The operator never approves details they cannot see.
- Inline keyboard, callback data `a:<ID>` and `d:<ID>`:
  - no keyboard (`expected_reply_markup = None`) when `mode = "notify-only"` or the session is `notify_only`;
  - `[❌ Deny]` only when `truncated == true`;
  - `[✅ Approve] [❌ Deny]` otherwise.
- If the config says `approve` but the daemon reports `notify_only = true`, the bridge acts as notify-only and logs one warning.

### Coordinator state

- `cards: HashMap<approval_id, CardState>`, where `CardState { view: ApprovalView, truncated: bool, messages: HashMap<i64, SentCard> }` and `SentCard { expected_plain_text: String, expected_entities: Vec<MessageEntity>, expected_reply_markup: Option<InlineKeyboardMarkup> }`.
- `recently_resolved: VecDeque<(String, String)>` (bounded to last 128 `approval_id → final_status_line`, including `"⚪ no longer pending"` on snapshot pruning): because `sendMessage` runs asynchronously on the outbound worker, if `SentMessage { approval_id, message_id, .. }` arrives *after* `Resolved` or snapshot removal already closed `cards[approval_id]`, the coordinator looks up `recently_resolved` and immediately enqueues `editMessageText` to clear its keyboard and display the final status.
- `pending_callbacks: HashMap<approval_id, PendingCallback>` (tracked **independently** of `cards` so `EngineEvent::Resolved` arriving before `EngineEvent::Result` — normal because `ApprovalQueue::resolve_if` publishes `Resolved` before returning `Ok` — never loses the callback answer!), where `PendingCallback { callback_query_id: String, approve: bool, deadline: Instant }`.
- Card lifecycle:

```
requested/snapshot(new id) ─sendMessage─► [OPEN] ─tap a:/d:─► [INFLIGHT (in pending_callbacks)]
                                            │                    ├─duplicate tap─► answer("⏳ already in progress")
                                            │                    ├─result or resolved (whichever first)─► answer once, remove from pending_callbacks
                                            │                    └─10 s deadline─► answer("⏳ sent"), remove from pending_callbacks
                                            └─resolved(any source)─► editMessageText all card.messages (final status, no keyboard)
                                                                     ─► record in recently_resolved, remove from cards
snapshot after reconnect: id in cards but not in snapshot ─► edit "⚪ no longer pending" ─► record in recently_resolved, [CLOSED]
late SentMessage for id in recently_resolved ─► immediate editMessageText(final status, no keyboard)
```

- A tap sends `EngineCmd::Approve` or `EngineCmd::Deny` and inserts into `pending_callbacks`. The coordinator answers that `callback_query_id` **exactly once**:
  - if `EngineEvent::Result` arrives first: `✅ approved`, `❌ denied`, `⚠️ not pending`, or `⚠️ <code>`;
  - if `EngineEvent::Resolved` arrives first: answers immediately with the final outcome (`✅ approved` / `❌ denied` / `⏱ timed out` / `🚫 cancelled`) and removes from `pending_callbacks` so the trailing `Result` is a no-op;
  - if neither arrives within 10 s: answers `⏳ sent` and removes from `pending_callbacks`; any later `Result` error is posted as a short chat message.
- Final status lines: `✅ Approved by <who>`, `❌ Denied by <who>`, `⏱ Timed out`, `🚫 Cancelled`. `<who>` is the name after `approver:`, or `admin (pvault)` for `"admin"`.
- Commands: `/status` replies with engine state, TTL, visible pending count, approver name and mode. `/pending` re-sends a card for each open approval and inserts the returned `message_id → SentCard` into `card.messages`. `/start` replies with a short help text. Other text is ignored.
- With `notify_lock_events = true`, the transitions to `locked` and to `ready` send `🔒 vault locked` and `🔓 vault unlocked`.

### HTTP client (`telegram/src/telegram.rs`)

- `trait TelegramApi { get_me, get_updates, send_message, edit_message_text, answer_callback_query }`, with `HttpTelegram` (ureq + rustls) and a mock for tests.
- Explicit `ureq` timeouts: `45 s` total timeout for `getUpdates(timeout=30)`, and `10 s` for all other Bot API calls (`getMe`, `sendMessage`, `editMessageText`, `answerCallbackQuery`).
- Every error string passes through `redact_token`. It replaces the `bot<token>` URL segment with `bot<redacted>` before logging.
- HTTP 429 sleeps for `parameters.retry_after.clamp(1, 60)` seconds on the outbound/poll worker (never blocking the coordinator). A network error backs off 1 s, 2 s, 5 s, 30 s. `message is not modified` from `editMessageText` is ignored.
- Logs go to stderr (journald). They never contain the token, the key or approval argv.

### systemd unit (`docs/systemd/pvault-tg.service`)

```ini
[Unit]
Description=pvault Telegram approval bridge
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=%h/.cargo/bin/pvault-tg run
Restart=always
RestartSec=5
UMask=0077
NoNewPrivileges=yes
# Optional, only for an encrypted .psk key; the file holds PVAULT_APPROVER_KEY_PASSWORD=... and is mode 0600.
# EnvironmentFile=%h/.config/pvault-tg/env

[Install]
WantedBy=default.target
```

The README documents `systemctl --user enable --now pvault-tg` and `loginctl enable-linger $USER`.

## macOS Menu Bar App (PvaultMenuBar.app)

### Package layout and build

```
macos/
  Package.swift                     # swift-tools-version 5.9, platforms [.macOS(.v13)], executable target PvaultMenuBar
  Sources/PvaultMenuBar/
    App.swift                       # @main, NSApplicationDelegate, NSStatusItem, popover
    Engine.swift                    # Process lifecycle, NDJSON reader/writer
    Models.swift                    # Codable mirrors of ApprovalView and engine events
    KeychainStore.swift             # seed load / create / reset
    Notifications.swift             # UNUserNotificationCenter categories and delegate
    TouchID.swift                   # LAContext gate
    Settings.swift                  # UserDefaults-backed settings
    Views/PopoverView.swift, ApprovalCard.swift, SettingsView.swift, OnboardingView.swift
  Resources/Info.plist
  Tests/PvaultMenuBarTests/EventDecodingTests.swift
  Tests/PvaultMenuBarTests/Fixtures/approver-client.ndjson   # byte-identical copy of the vault/ golden file
  scripts/build-app.sh
  scripts/create-dev-cert.sh
```

`macos/scripts/build-app.sh` (macOS only; exits 1 elsewhere):
1. `cargo build --release -p pentimento-agent-vault`.
2. `BIN_DIR=$(swift build -c release --package-path macos --show-bin-path)` (arch-agnostic) after `swift build -c release --package-path macos`.
3. Assembles `macos/build/PvaultMenuBar.app/Contents/` with `MacOS/PvaultMenuBar`, `MacOS/pvault` (a copy of `target/release/pentimento-agent-vault`; Apple's bundle layout rules place standalone CLI executables in `Contents/MacOS/`, reserving `Contents/Helpers/` for nested `.app` bundles; the argv0 `pvault` selects CLI mode, `vault/src/lib.rs:88`) and `Info.plist`.
4. Signing identity: `$SIGN_IDENTITY` if set; else `pvault-mac-dev` if `security find-identity -v -p codesigning` lists it; else `-` (ad-hoc). The script prints which one it used.
5. `codesign --force --options runtime --timestamp=none --sign "$ID"` on `Contents/MacOS/pvault`, then on the app bundle, followed by `codesign --verify --deep --strict macos/build/PvaultMenuBar.app`.

`macos/scripts/create-dev-cert.sh` creates a self-signed code-signing identity named `pvault-mac-dev` in the login keychain (always invoking `/usr/bin/openssl`—macOS built-in LibreSSL—so Homebrew OpenSSL 3 on `PATH` never produces AES-256-CBC/PBES2 PKCS#12 rejected by macOS `security import`):
1. `/usr/bin/openssl req -x509` with a temp config: RSA-2048, 10 years, `CN=pvault-mac-dev`, `keyUsage=critical,digitalSignature`, `extendedKeyUsage=critical,codeSigning`.
2. `/usr/bin/openssl pkcs12 -export` with a random transfer password.
3. `security import … -k ~/Library/Keychains/login.keychain-db -T /usr/bin/codesign`.
4. `security add-trusted-cert -r trustRoot -p codeSign -k ~/Library/Keychains/login.keychain-db cert.pem` (macOS asks for the user password).
5. Deletes the temp directory. Refuses to run if the identity already exists.

A stable identity keeps the designated requirement of the code signature the same across rebuilds. The app then keeps its notification permission.

The identity does not stop the Keychain prompt. For code that does not have a signature from an Apple-issued certificate, `securityd` sets the partition ID of the client to `cdhash:<hash>` ([`clientid.cpp`](https://github.com/apple-oss-distributions/Security/blob/3dab46a11f45f2ffdbd70e2127cc5a8ce4a1f222/securityd/src/clientid.cpp#L187-L287)). The cdhash changes with each build. Thus, after each ad-hoc or `pvault-mac-dev` rebuild, the Keychain shows one access prompt. "Always Allow" adds the new cdhash to the partition list of the item. The key stays the same.

`Info.plist`: `CFBundleIdentifier = com.pentimento.pvault-mac`, `CFBundleName = PvaultMenuBar`, `CFBundleExecutable = PvaultMenuBar`, `CFBundlePackageType = APPL`, `CFBundleShortVersionString = 0.1.0`, `CFBundleVersion = 1`, `LSUIElement = true`, `LSMinimumSystemVersion = 13.0`. No App Sandbox: the app spawns `ssh` and reads `~/.ssh`.

### Settings (`UserDefaults.standard`)

(Never `UserDefaults(suiteName: "com.pentimento.pvault-mac")`: Apple prohibits passing the app's own bundle identifier as a suite name.)

| Key | Default | Meaning |
|---|---|---|
| `sshTarget` | `""` | SSH destination, e.g. `devbox` |
| `remoteBin` | `pvault` | remote `pvault` path, e.g. `~/.pvault/bin/pvault` |
| `approverName` | `macbook` | name registered on the server |
| `requireTouchID` | `false` | gate Approve with Touch ID |
| `launchAtLogin` | `false` | `SMAppService.mainApp` register / unregister |

Changing `sshTarget`, `remoteBin` or `approverName` restarts the engine (when `sshTarget` is non-empty and valid).

### Key management and onboarding

```
launch ─► SecItemCopyMatching(service, account)
            ├─ errSecSuccess (32 bytes) ─────────────────────────────► [HAVE SEED]
            ├─ errSecItemNotFound ─► SecRandomCopyBytes(32) ─► SecItemAdd ─► [HAVE SEED] ─► onboarding
            ├─ errSecInteractionNotAllowed (-25308) | errSecInteractionRequired (-25315)
            │                        ─► [LOCKED KEYCHAIN] (auto-retry on "com.apple.screenIsUnlocked")
            └─ any other status (errSecAuthFailed, user cancel, wrong length)
                                     ─► [KEY ERROR] UI: "Keychain error <status>" + Retry
                                        (never regenerates, never overwrites)
[HAVE SEED] ─► pvault approver pubkey-from-seed (seed hex on stdin) ─► show .ppk (stdout) + fingerprint (stderr)
            ─► if sshTarget, remoteBin & approverName are valid: start engine; else show "Configure SSH settings" in popover/onboarding
Settings ▸ "Reset Key…" ─► confirm dialog ("the server registration stops working")
            ─► SecItemDelete ─► same path as errSecItemNotFound
```

- Item: `kSecClassGenericPassword`, `kSecAttrService = "com.pentimento.pvault-mac"`, `kSecAttrAccount = "approver-seed"`, `kSecValueData` = 32 raw bytes, `kSecAttrSynchronizable = false`, in the file-based login keychain (`kSecUseDataProtectionKeychain` is intentionally unset because it requires a team-signed Keychain Access Groups entitlement; per Apple TN3137, Data Protection Keychain attributes like `kSecAttrAccessible` and `kSecUseAuthenticationContext` are omitted so we do not mix keychain paradigms). Protection comes from the login keychain's lock state and its code-signing ACL. The ACL contains the designated requirement of the app. The partition list of the item contains the cdhash of each build for which the user clicked "Always Allow". Thus, each rebuild causes one access prompt.
- On background engine restarts, `KeychainStore` serializes all Keychain reads on a single actor/serial queue, saving/restoring the process-global flag via `SecKeychainGetUserInteractionAllowed` / `SecKeychainSetUserInteractionAllowed(false)` around `SecItemCopyMatching`: if the login keychain is locked (`errSecInteractionNotAllowed` `-25308` or `errSecInteractionRequired` `-25315`), the app pauses cleanly and automatically retries when `DistributedNotificationCenter.default()` delivers `NSNotification.Name("com.apple.screenIsUnlocked")` (in addition to `NSWorkspace.didWakeNotification` on `NSWorkspace.shared.notificationCenter`). Clicking the manual UI **"Retry"** button runs with user interaction allowed (`true`).
- Onboarding validates `approverName` against `^[a-z0-9][a-z0-9_-]{0,63}$` before interpolating it into the displayed command, and shows the armored `.ppk`, fingerprint, a Copy button, and:

```bash
pvault approver add macbook --pubkey - <<'EOF'
-----BEGIN PENTIMENTO SIGNING PUBLIC KEY-----
...
-----END PENTIMENTO SIGNING PUBLIC KEY-----
EOF
```

- The seed never touches disk, argv or the Linux host. The app reads it from the Keychain, hex-encodes it into a `[UInt8]` buffer, writes the `init` line to the engine's stdin pipe, and overwrites the buffers with zeros. Swift `Data` copies cannot be guaranteed wiped; the README states this.

### Engine process

- Executable: `Bundle.main.bundleURL/Contents/MacOS/pvault`.
- Arguments: `approver-client --ssh <sshTarget> --remote-bin <remoteBin> --name <approverName> --init-seed-stdin`.
- Not started while `sshTarget`, `remoteBin` (`^[A-Za-z0-9_./~+-]+$`), or `approverName` (`^[a-z0-9][a-z0-9_-]{0,63}$`) is empty or fails validation (no exit-2 crash/restart loop).
- The stdin pipe stays open for commands. Stdout is read line by line and decoded into `Models.swift` types. Stderr keeps its last 50 lines for the Settings → Diagnostics view.
- If the process exits, the app restarts it after 1 s, 2 s, 5 s, then 30 s. Successful `ready` resets this backoff.
- On `NSWorkspace.didWakeNotification` (via `NSWorkspace.shared.notificationCenter`) the app sends `{"cmd":"reconnect"}`; when paused on a locked keychain it retries Keychain load + engine start when `DistributedNotificationCenter.default()` delivers `NSNotification.Name("com.apple.screenIsUnlocked")`.

### UX

Menu bar icon:

| State | SF Symbol | Tint | Title |
|---|---|---|---|
| `connecting`, `disconnected`, `auth_failed`, `locked`, key error, unconfigured | `lock.shield` | gray | none |
| `ready`, 0 visible pending | `checkmark.shield` | green | none |
| `ready`, N > 0 pending | `exclamationmark.shield.fill` | orange | `N` |

Notifications (`UNUserNotificationCenter`):
- Permission is requested at first launch (alert, sound).
- Category `PVAULT_APPROVAL` has two actions: `REVIEW` ("Inspect & Approve", `.foreground` — activates the app and opens the popover directly on that approval card so the operator sees the command and can expand every other `ApprovalView` field before signing) and `DENY` ("Deny", `.destructive` — one-tap deny directly from the banner). There is **no** blind one-tap Approve action on a summary banner, preserving Goal 3 ("exact approval details shown to the operator").
- When `session.notify_only == true`, notifications are posted with **no `categoryIdentifier`** (so neither `REVIEW` nor `DENY` action buttons appear; clicking the banner still opens the popover in read-only mode).
- One notification per approval; `identifier` = approval id; posted on `requested` and for snapshot items not yet notified.
- Title `pvault · <tool>`. Subtitle `<tool> <leading subcommand>`: argv tokens before the first `-`-prefixed token, max 60 characters, as in `notification_text` (`vault/src/daemon/notify.rs:47-61`). Body `ID <id> · <cwd basename> · <N>s left`. Flags, env and secret names never appear in a banner.
- Clicking the banner or `REVIEW` activates the app and opens the popover on that approval.
- On `resolved`, the app calls `removeDeliveredNotifications(withIdentifiers: [id])` and `removePendingNotificationRequests(withIdentifiers: [id])`. On every `snapshot`, the app reconciles against the new list and removes delivered/pending notifications and UI cards for any ids absent from the snapshot.

Popover:
- Status bar: SSH target, engine state, vault locked/unlocked and TTL, Reconnect button.
- Pending cards render **every `ApprovalView` field bound by `view_digest`**, using **`Text(verbatim:)`** for every dynamic field so SwiftUI never interprets Markdown or renders clickable links. Always visible: live countdown, `tool`, id, the full command (`ApprovalView.commandLine`, the same POSIX shell-word rule as the Telegram card, so token boundaries are unambiguous), `cwd`, every changed `config_digests` entry with a prominent `CHANGED` warning, and Approve / Deny buttons. In a collapsed `DisclosureGroup("Details")`: `exec`, `matched_rule`, `workspace`, `socket`, `peer` (`uid`, `pid`, `exe`), `env` secret names, and every unchanged `config_digests` entry (path, first 16 hex chars or `absent`). Both buttons are hidden when the session is `notify_only`. If any field matches the daemon truncation suffix `…(+<digits> bytes)` (`ApprovalView.isDaemonTruncated`, matching `wire::is_view_truncated`), **Approve** is disabled with the note `"Details truncated by daemon — approve locally with pvault approve <ID> if trusted, otherwise Deny"` (preserving Goal 3).
- History: the last 10 resolved approvals in memory, with outcome and `resolved_by`.
- Settings: the table above plus "Copy Public Key (.ppk)", "Reset Key…" and Diagnostics.

Touch ID (`TouchID.swift`):
- With `requireTouchID` on, clicking Approve on the popover card first calls `NSApp.activate(ignoringOtherApps: true)` (required in an `LSUIElement = true` app so the biometric sheet surfaces) and then `LAContext().evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: "Approve <tool> <id>")`. Only success sends `{"cmd":"approve"}`.
- If `canEvaluatePolicy` fails, Approve is refused with "Touch ID unavailable — disable the setting to approve". It never falls back to the account password.
- Deny never needs Touch ID.

## Threat Model (Mode H vs Mode C)

Modes are defined in `README.md` ("Threat Model Honesty: Mode H vs Mode C") and stated by `pvault doctor` (`vault/src/commands/doctor.rs:297-309`).

### Security invariants

1. **I1 — No network in the daemon.** `pvaultd` binds only Unix sockets under `run/`. `pentimento-core` and `pentimento-agent-vault` gain no HTTP, TLS or C dependency.
2. **I2 — Least privilege.** `Role::Approver` can only `status`, `approvals_list`, `subscribe` and `approver_resolve`. Any other request is a `protocol_violation`. Only `Control` frames are accepted.
3. **I3 — Key pinning.** Only keys in the signed, verified, rollback-checked global policy authenticate. Unsigned edits to `policy.toml` never add an approver.
4. **I4 — Decision binding.** Each decision signature covers the approval id, the decision, both session nonces and the view digest. It cannot be replayed in another session, for another id, or for different details.
5. **I5 — Live authority.** Every approver request re-checks the live accepted policy digest and entry. A global policy change closes every approver stream at once. A vault lock ends every stream.
6. **I6 — Scope.** A non-empty `tools` list limits what the approver sees (list, snapshot, every stream event) and what it can resolve. Out-of-scope ids answer `approval_not_found`.
7. **I7 — Isolation of backoff.** Approver failures never touch the admin `rate_limiter`. Each approver name has its own bucket.
8. **I8 — Attribution.** Every approved or denied decision records `approver` in the MACed audit chain and `resolved_by` on the wire.
9. **I9 — No secret values.** Approver clients receive only `ApprovalView`, which holds scrubbed argv and secret names.
10. **I10 — Notify-only is enforced by the daemon.** `notify_only = true` makes `approver_resolve` fail on the daemon, whatever the client is configured to do.

### Adversaries

| Adversary | Mode H (agent runs as your UID on the host) | Mode C (agent in a container, only `run/sockets/<name>/` mounted) |
|---|---|---|
| Agent connects to `approver.sock` | Possible. Without a registered private key it cannot authenticate. It can spam auth attempts and push its claimed name's bucket into backoff (same-UID DoS, accepted). | Impossible: `approver.sock` is not mounted. |
| Agent reads `pvault-tg`'s `.seed` file | Possible: same UID. It can then self-approve. **Use `mode = "notify-only"` and `notify_only = true` for Telegram in Mode H.** | Impossible: the file is on the host. Telegram `approve` mode is safe. |
| Agent tampers with the remote `pvault` used by `approver-stdio` | Possible. The relay can drop, delay or show fake details, but it cannot forge a signature. A substituted view changes the digest, so the daemon rejects the decision. | Impossible. |
| Agent reads daemon memory (ptrace, `/proc`) | Possible where ptrace is allowed; Mode H is not a hard boundary (an attacker could flip the waiter in memory or replace `pvaultd` + pidfile). Keeping the Mac key off-host raises the bar against prompt-injected agents, not against full same-UID compromise. | Impossible. |
| Stolen Telegram bot token | The attacker can read/steal updates, DoS polling (`409 Conflict` / `setWebhook`), send messages, or call `editMessageText` / `editMessageReplyMarkup` on the bridge's card to swap text, entities, or button labels. The bridge mitigates silent card/button/entity rewrites by verifying `message.text`, `message.entities`, and `message.reply_markup` against the `SentCard` recorded per `message_id` (and refusing `a:<ID>` on truncated cards), while the signing key stays on the host. Treat the bot token as a sensitive credential and rotate it immediately via BotFather if leaked. | Same. |
| Compromised Telegram account | Can tap Approve in `approve` mode. Limit with `tools`. Enable Telegram 2FA. | Same. |
| Telegram servers | See approval details (argv, cwd, secret names; never values). Bot chats are not end-to-end encrypted. Use `tools` to keep sensitive tools off Telegram. | Same. |
| Compromised Mac user session | Can use the Keychain seed and approve. Touch ID gating raises the bar for the app UI only. | Same. |
| SSH key compromise (Mac → Linux) | Gives the attacker a shell as you; out of scope for this feature. | Same. |

### Recommended deployments

| Deployment | Telegram | Mac |
|---|---|---|
| Mode H (default) | `notify-only`; policy `notify_only = true` | approve; optional Touch ID |
| Mode C | `approve`, scoped with `tools` | approve |

## File-level changes

| File | Change |
|---|---|
| `Cargo.toml` | **P2 only:** add `"telegram"` to `[workspace].members` when `telegram/` is created (not in P1, and never in `default-members`). |
| `core/src/crypto/armor.rs` | Add `pub(crate) encode_armored_secret` / `decode_armored_secret`, which keep every intermediate buffer in `Zeroizing`. |
| `core/src/crypto/dsa_keyfile.rs` | Add the `PNRS` raw seed codec: `encode_signing_seed_armored`, `decode_signing_seed_armored`, magic, version and BEGIN/END markers. Unit tests. |
| `core/src/crypto/mod.rs`, `core/src/lib.rs` | Re-export the two seed functions. |
| `vault/Cargo.toml` | Add `[[test]] name = "approver"`, `path = "tests/approver.rs"`, `required-features = ["insecure-test-kdf"]`. No new dependencies. |
| `vault/src/lib.rs` | Add `pub mod approver { pub mod engine; pub mod key; pub mod ndjson; pub mod wire; }` and `commands::approver`. Dispatch `Approver(PubkeyFromSeed)` and `ApproverClient` (with `--ssh`) before `PvPaths::resolve()`, and remaining `Approver` / `ApproverStdio` commands after. |
| `vault/src/cli.rs` | Add `Command::Approver { cmd: ApproverCmd }` (`Keygen` with `--weak-password` & `--no-password` conflicts, `PubkeyFromSeed`, `Add`, `List`, `Rm`), `Command::ApproverStdio` and `Command::ApproverClient(ApproverClientArgs)`. |
| `vault/src/paths.rs` | Add `PvPaths::approver_sock()`. |
| `vault/src/shim.rs` | Add `verify_daemon_peer(stream, paths, expected_exe: Option<&Path>)` sharing peer UID, pidfile lock, PID and start-time checks with `verify_admin_peer`. |
| `vault/src/ipc/proto.rs` | Add `Role::Approver`, the three `ClientMsg` and two `DaemonMsg` variants, and the optional `tool` / `resolved_by` fields. Extend the round-trip tests. |
| `vault/src/ipc/frame.rs` | Add `SocketKind::Approver` (Control only) and `read_frame_blocking`. |
| `vault/src/policy/schema.rs` | Add `ApproverEntry`, `GlobalPolicy::approvers`, `MAX_APPROVERS`, `validate_approvers`. Change the timeout default to 180 and the range to `5..=1800`. |
| `vault/src/policy/sign.rs` | Add approver items to `global_items`, add the approve-every-tool warning to `global_warnings`, and add `approvers: Vec::new()` to the `GlobalPolicy` test literal (`sign.rs:1306-1312`). |
| `vault/src/policy/eval.rs` | Add `approvers: Vec::new()` to the `GlobalPolicy` test literal (`eval.rs:2009-2015`). |
| `vault/src/audit.rs` | Add `ApproverAuth` and `ApproverResolve` events (`AuditEvent::ALL` `23 → 25`), `AuditFields::approver`, the field in `Record` and `LineRecord` (`null_mac_allowed` unchanged so `ApproverAuth` always requires a MAC), and update existing field-order / `null_mac_allowed` unit tests (`audit.rs:1129-1180`, `:1209-1218`). |
| `vault/src/approver/wire.rs` (new) | Signing contexts, prefixes, `auth_message`, `decision_message`, `approval_view_digest`, name and id validators. |
| `vault/src/approver/key.rs` (new) | Key-file loading (`.seed` / `.psk`), file checks, password sources. |
| `vault/src/approver/engine.rs` (new) | Transport (`Local` / `Ssh` with `ConnectTimeout=15`, reader thread timeouts & stderr drainer), connection state machine, backoff, heartbeat, synthetic in-flight flush, signing, `EngineCmd` / `EngineEvent`. |
| `vault/src/approver/ndjson.rs` (new) | NDJSON event and command types and serialization; golden-file tests. |
| `vault/src/daemon/mod.rs` | Export `pub mod approver;`, add `unlock_epoch: AtomicU64` + `UnlockedState::unlock_epoch`, `status_info_locked`, `approver_rate_limiter`, `MAX_APPROVER_CONNS`, `SlotKind`, `try_approver_slot`, `accept_global`. Bind, accept and clean up `approver.sock`. Update the lock-order comment. |
| `vault/src/daemon/approver.rs` (new) | `handle_approver_conn`: hello, auth (using `with_unlocked`), session re-validation (with `unlock_epoch`), `status` via `status_info_locked`, list & subscribe under `state`, `approver_resolve` (verify outside locks), auditing. `ApproverRateLimiter`. |
| `vault/src/daemon/approval.rs` | Add `ResolvedBy`, `Decision`, `ResolveIfError`, `resolve(.., by)`, `resolve_if`, `pending_count_for`, `subscribe_approver`, `revoke_approver_subscribers`; add `tool` / `resolved_by` to events and update unit-test patterns (`approval.rs:664`, `:673-894`, `:1064,1068,1087`). |
| `vault/src/daemon/admin.rs` | Expose `pub(crate) with_unlocked`, initialize `UnlockedState::unlock_epoch` (`admin.rs:1026`), pass `ResolvedBy::Admin`, map new event fields in `stream_events`, and in `commit_policy` call `cancel_matching_scope` **before** `accept_global`. |
| `vault/src/daemon/agent.rs` | Use `Decision` from `wait`; add `approver` to the `approval` audit entry; add `tool` to `ExecFinished`. |
| `vault/src/commands/approver.rs` (new) | `keygen`, `pubkey-from-seed`, `add` (validating inputs before auth), `list`, `rm`, `approver-stdio` (exit on first finished thread), `approver-client`, `remove_approver_table`. |
| `vault/src/commands/tool.rs` | Make `authed_client`, `verified_base`, `load_base`, `parse_policy`, `sign_and_report`, `scan_lines`, `Line` (and fields `text`, `top`, `header`), `is_blank_or_comment`, `parse_table` and `toml_str` `pub(crate)`. No behaviour change. |
| `vault/src/commands/watch.rs` | Print `(by <resolved_by>)` after the outcome when present (`watch.rs:309-315`), and update exhaustive `DaemonMsg::ExecFinished` pattern (`watch.rs:319-325`). |
| `vault/src/commands/doctor.rs` | Add `approver_sock()` to `check_file_modes`; update `GlobalPolicy` literal (`doctor.rs:1023`); append check `"approvers"` (`check_approvers`) at the end of `collect_checks` (after `audit_generation`, using `with_policy` at `doctor.rs:213`, `:472-481` → `Warn` `"skipped: no readable policy.toml"` when `ctx.policy` is `None`, `Ok` with informational summary when 0 approvers or only `notify_only`/tool-scoped approvers, `Warn` listing names + Mode H advice when any approver has `notify_only = false` and empty `tools`); update the ordered checks assertion (`doctor.rs:1395-1417`, 17 → 18 checks). |
| `vault/tests/approval.rs`, `vault/tests/daemon_admin.rs` | Update exhaustive `ApprovalResolved` / `ExecFinished` match patterns (`approval.rs:820,843,1109,1118`; `daemon_admin.rs:1906`). |
| `vault/tests/approver.rs` (new) | Daemon integration tests for the approver role (see Tests). |
| `vault/tests/fixtures/approver-client.ndjson` (new) | Golden NDJSON events and commands. |
| `telegram/Cargo.toml` (new) | `pvault-tg` package and dependencies listed above. |
| `telegram/src/lib.rs` (new) | Library root exposing `pub mod config;`, `pub mod telegram;`, `pub mod render;`, `pub mod bridge;` (added per task) so `telegram/tests/bridge.rs` imports `pvault_tg::*` cleanly. |
| `telegram/src/main.rs` (new) | CLI: `init`, `check`, `run`. |
| `telegram/src/config.rs` (new) | Config schema (`allowed_user_id: i64`), defaults and file checks. |
| `telegram/src/telegram.rs` (new) | `TelegramApi` trait, `HttpTelegram` (explicit timeouts), `redact_token`. |
| `telegram/src/render.rs` (new) | HTML escaping, `ApprovalView` card (full command first, other fields in a collapsed `<blockquote expandable>`), daemon truncation check (`is_view_truncated`), UTF-16 pre-escape truncation + hard cap, `RenderedCard { html, plain_text, truncated }`, status rendering. |
| `telegram/src/bridge.rs` (new) | Multiplexed coordinator + outbound worker: authorization, per-message `SentCard` (`text` + `entities` + `reply_markup`) verification, `truncated` guard, `recently_resolved` late-`SentMessage` handling, `pending_callbacks` race handling, card lifecycle, commands. |
| `telegram/tests/bridge.rs` (new) | Coordinator tests with a mock `TelegramApi` and scripted `EngineEvent`s. |
| `docs/systemd/pvault-tg.service` (new) | `systemd --user` unit above. |
| `macos/` (new) | Swift package (with `resources: [.copy("Fixtures")]`), sources, `Info.plist`, tests and scripts listed above. |
| `README.md` | Update `pvault doctor` count (17 → 18 checks at `README.md:42`); add "Remote approvals" section: approver keys, `pvault approver`, Telegram setup, Mac setup, Mode H advice, timeout change, Telegram privacy note. |

## Tests

### `core` — `core/src/crypto/dsa_keyfile.rs`
- Seed round trip: `decode(encode(sk))` has the same seed and public key.
- Armor starts with `-----BEGIN PENTIMENTO APPROVER SEED-----`; the decoded raw bytes are 37 long and start with `PNRS\x01`.
- Rejects wrong magic, version `0x02`, lengths 36 and 38, wrong markers, oversize input, and an ML-DSA-65 key on encode.

### `vault` unit tests
- `policy/schema.rs`: a policy without approvers parses unchanged. Valid approver entries parse. Each validation rule in the table rejects with `policy_invalid`. 32 entries pass; 33 fail. `settings_ranges` (`vault/src/policy/schema.rs:1703-1758`) expects default 180, accepts 5 and 1800, rejects 4 and 1801, and still accepts 60.
- `policy/sign.rs`: `global_items` holds the three approver keys. The diff shows `+`, `~` and `-` for add, change and remove. The warning appears only for approve-capable approvers with empty `tools`.
- `ipc/proto.rs`: round trips for every new message. `approval_resolved` without `tool` / `resolved_by` still round-trips. `role: "approver"` parses.
- `ipc/frame.rs`: `SocketKind::Approver` allows only `Control`. `read_frame_blocking` rejects `len == 0`, `len > MAX_FRAME_LEN`, unknown types and truncation.
- `approver/wire.rs`: fixed test vectors for `auth_message`, `decision_message` and `approval_view_digest`. Changing any single view field changes the digest. Signatures fail under the other context. `is_view_truncated` detects `…(+N bytes)` on any field and ignores normal strings.
- `approver/key.rs`: `.seed` with mode `0640` is refused; a symlink is refused; `.psk` with a password file loads; an unknown marker is refused.
- `approver/ndjson.rs`: every golden line parses and re-serializes byte for byte. An unknown command is reported as `invalid command`.
- `approver/engine.rs`: backoff sequences and the ±20 % jitter bounds. The four local refusals (`not_ready`, `approval_not_found`, notify-only, and `Approve` on daemon-truncated view while `Deny` stays allowed). FIFO reply matching. `snapshot` replacing the map in full, `[LOCKED]` EOF → transient backoff, and synthetic `result` flush for in-flight resolves on disconnect/`vault_locked`. Run against an in-memory fake transport.
- `daemon/approval.rs`: `resolve` with `ResolvedBy` reaches `wait` as a `Decision`. `resolve_if` aborts without resolving when `check` fails. `revoke_approver_subscribers` disconnects only approver receivers while allowing already-queued cancellations to drain; admin receivers keep receiving. `Resolved` carries `tool`.
- `daemon/approver.rs`: `ApproverRateLimiter` buckets are independent, separate `auth` and `resolve` trackers prevent valid reconnect auth from resetting resolve violations, unknown names share `*unknown*`, stale buckets are pruned only on `accept_global` (retaining `*unknown*`), and the admin `RateLimiter` is untouched.
- `daemon/mod.rs`: approver connection cap of 16. `accept_global` revokes only when the digest changes.
- `audit.rs`: a line with `approver` is written in field order and verifies. Neither `approver_auth` nor `approver_resolve` accepts `mac: null` (verifier rejects unMACed `approver_auth` `allowed`).
- `commands/approver.rs`: `remove_approver_table` removes exactly the matching block (including single-quoted names and multiline `pubkey`), keeps comments and other tables, returns `invalid_request` on zero matches and `policy_invalid` on duplicate or inline-table matches.

### `vault` integration — `vault/tests/approver.rs` (feature `insecure-test-kdf`)
- Hello: `role: approver` on `admin.sock` is rejected; `role: admin` on `approver.sock` is rejected with `protocol_violation`.
- Auth while locked returns `vault_locked`. After unlock (including immediately when `accepted[SCOPE_GLOBAL]` is initially empty), auth succeeds and `approver_auth_ok` matches the policy entry without routing into `*unknown*`.
- Unknown name and wrong key both receive a challenge, then `auth_failed`. After 5 failures for one name, the next attempt gets `rate_limited`. A concurrent admin `auth_response` is still accepted (isolation).
- Every forbidden `ClientMsg` (`secret_get`, `secret_list`, `policy_sign`, `lock`, `stop`, `approve`, `inbox_list`, `audit_tail`) gives `protocol_violation` and an audit entry. A `SecretIn` frame gives `protocol_violation`.
- An approval-gated exec is approved by `approver_resolve`. The `approval` audit entry has `approver: "<name>/<fp>"`. The admin watch stream shows `resolved_by: "approver:<name>"`.
- `approver_resolve` with a wrong `view_digest` gives `invalid_request` (audited with `tool`, counted against the bucket, closes) and the approval stays pending. Malformed `signature`/`view_digest` or a signature made with nonces from another session gives `auth_failed`, counts a failure, and closes the connection.
- `notify_only` approver: list and subscribe work; resolve gives `invalid_request "approver is notify-only"`, counts a failure, and closes.
- `tools = ["fake"]` approver: approvals for another tool never appear in list, snapshot or stream; resolving their id gives `approval_not_found`.
- Policy re-sign while approvals are pending: subscribed approvers receive `approval_resolved{outcome:"cancelled"}` **before** EOF; admin watch keeps running. Re-sign keeping the approver allows re-auth; re-sign removing the approver causes re-auth to fail with `auth_failed`.
- Lock & lock → unlock: a streaming approver receives `vault_locked` then EOF; a non-streaming `[AUTHED]` or `[CHALLENGED]` connection that stayed idle across lock → unlock (with the same policy digest) is rejected on its next request because `unlock_epoch` advanced.
- `pvault approver-stdio` relays a full auth + subscribe + resolve session through its stdin/stdout, exits 0 promptly when the daemon closes `approver.sock` even while stdin stays open, and exits 1 on a non-Control frame from stdin.
- `pvault approver-client --key <seed>` (local transport) emits `state: ready`, `snapshot`, `requested`, `result` and `resolved` NDJSON lines for one approval.
- `pvault approver keygen --no-password` writes `0644` `.ppk` and `0600` `.seed` and refuses to overwrite. `pubkey-from-seed` prints `.ppk` on stdout and `fingerprint: …` on stderr matching the key's fingerprint.
- `approval_timeout_secs` omitted → `pending_approval.timeout_secs == 180`.

### `telegram` — `telegram/tests/bridge.rs` and unit tests
- Updates from another user, a non-private chat, a callback on an untracked message id, or a callback whose `message.text`, `message.entities` (e.g. injected `spoiler`/`text_link`), or `message.reply_markup` (e.g. swapped `"❌ Deny"` label on `a:<ID>`) differs from the tracked `SentCard` are refused (tampered cards trigger re-send + warning; unauthorized updates make no API call).
- `requested` sends one card containing every `ApprovalView` field: the full command first (an empty `argv` token as `''`), `cwd` and changed `config_digests` entries visible, and `exec`, `workspace`, `socket`, `peer`, `matched_rule`, `env_secrets` in `<code>` and unchanged `config_digests` entries (`absent` shown) inside the `<blockquote expandable>`, including a dotted secret name `api.dev` inside `<code>`, with both buttons in approve mode, Deny only when bridge-truncated or daemon-truncated (`…(+N bytes)`), and no keyboard in notify-only mode or when the daemon says `notify_only`. Callbacks are ignored in notify-only mode, and `a:<ID>` is refused on truncated cards.
- `/pending` re-sends a card with an updated `(N s)` countdown into `card.messages` without invalidating the earlier message's `SentCard` or triggering tamper false positives; two overlapping in-flight `sendMessage` jobs for the same `approval_id` each pair accurately to their returned `message_id` via `SentMessage { approval_id, message_id, card }`.
- A tap sends `EngineCmd::Approve` and answers the callback exactly once whether `Result` arrives before `Resolved` or `Resolved` arrives before `Result`; a duplicate tap while in-flight gets `"⏳ already in progress"`. `resolved` from any source edits every tracked message and removes the keyboard; a late `SentMessage` arriving after `Resolved` (via `recently_resolved`) immediately triggers `editMessageText` to clear its keyboard.
- Reconnect snapshot closes vanished cards as `⚪ no longer pending` and opens new ones.
- Startup drains stale updates (retrying transient errors, handling `[]`) and never applies them.
- `redact_token` removes the token from ureq error strings.
- HTML escaping of `<`, `>`, `&`, `"`; UTF-16 pre-escape truncation + hard cap guarantees valid HTML with `plain_text.encode_utf16().count() <= 4000` even with multi-byte emoji, special chars, and maximum-length fields on every line (including many `env_secrets`).
- Config: bad file modes, a symlink, unknown keys, `allowed_user_id = 0` and no token source are each refused.

### `macos` — `swift test` (on macOS)
- `Package.swift` declares `resources: [.copy("Fixtures")]` on `PvaultMenuBarTests`.
- `EventDecodingTests` decodes every `event` line into `EngineEvent` and every `cmd` line into `EngineCmd` from `Fixtures/approver-client.ndjson`.
- A Rust test added in P3 (`vault/tests/approver.rs`) asserts the Swift fixture is byte-identical to `vault/tests/fixtures/approver-client.ndjson`.

### Build and lint gates (every phase)
- `CC=/bin/false cargo build -p pentimento-agent-vault`.
- `cargo tree -p pentimento-agent-vault -e normal` lists no `ureq`, `rustls`, `ring` or `aws-lc`.
- `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test` (root default members), `cargo test -p pentimento-agent-vault --features insecure-test-kdf`.
- P2 adds `cargo test -p pvault-tg` and `cargo clippy -p pvault-tg -- -D warnings`.

### Manual tests
- P1: two terminals on Linux. Unlock, run `pvault approver-client --name test --key test.seed`, trigger an approval-gated shim, approve with `{"cmd":"approve","id":…}`, then check `pvault audit tail`.
- P2: real bot. Approve and deny from the phone. Resolve from `pvault watch` and watch the Telegram card update. Lock the vault and watch the cards turn `🚫 Cancelled`. Restart the service and confirm old buttons do nothing.
- P3: on a Mac, first launch → onboarding → register the key → tap Deny from a banner, click banner / Review to inspect & Approve from the popover, and Approve with Touch ID on. Sleep and lock the Mac for 5 minutes, unlock it, confirm reconnect within 30 s. Rebuild with `pvault-mac-dev`, then confirm one Keychain access prompt (Retry, then "Always Allow") and a reconnect with the same key fingerprint. Rebuild ad-hoc; confirm a Keychain error or prompt never regenerates the key.

## Failure modes & decisions

| Failure | Behaviour |
|---|---|
| Vault locked during `approver_auth_init` | `error{vault_locked}`; connection stays open; engine polls `status` every 5 s and reports `state: locked`. |
| Vault locks or `vault.pv` changes on disk during auth (`VaultChangedOnDisk` / TTL expired) | Daemon locks the vault via `lock_state`, audits `vault_changed_on_disk` if applicable, replies `error{vault_locked}` and closes; non-streaming/challenged sessions cannot survive lock → unlock because `unlock_epoch` increments. |
| Global policy invalid at auth | `error{policy_signature_invalid}` or `error{policy_rollback}`; close; engine uses transient backoff. |
| Unknown approver name | Challenge is still issued; `approver_auth_response` gives `auth_failed`; counted in `*unknown*`. |
| Wrong key or bad signature at auth | `auth_failed`, audit `approver_auth denied`, close; client backoff 30 s → 60 s → 300 s. |
| Repeated auth failures for one name | That name's bucket blocks for 30 s, doubling, capped at 900 s. Admin and other approver names are unaffected. |
| Approver removed or re-keyed while connected | Pending approvals cancel first, then stream closes at once (EOF). The next auth fails with `auth_failed`. |
| Policy re-signed, approver unchanged | Pending cancellations drain before EOF; client reconnects after 1 s, re-authenticates, and replaces its pending map from the new `snapshot`. |
| `approver_resolve` from a `notify_only` approver | `error{invalid_request, "approver is notify-only"}`; failure counted; audited; connection closed. |
| Resolve for an id outside `tools` | `approval_not_found`, identical to an unknown id (no existence oracle). This replaces the draft's `invalid_request`. |
| Resolve with a mismatched `view_digest` | `error{invalid_request, "approval details do not match"}`; failure counted; audited with `tool`; connection closed; the approval stays pending. |
| Malformed `approver_resolve` or invalid signature | `auth_failed`; failure counted; audited; connection closed. |
| Approval resolved elsewhere first | `approval_not_found`; the client shows "not pending"; `resolved` arrives on the stream. |
| Approval times out | `approval_resolved{outcome:"timeout"}` without `resolved_by`; Telegram card `⏱ Timed out`; Mac banner removed. |
| Vault locks while approvals are pending | Daemon cancels them (`cancelled`), then sends `vault_locked` and ends streams; engine flushes in-flight resolves with synthetic `vault_locked` results and reconnects immediately to `CONNECTING` → `PROBE` → `LOCKED`. |
| Daemon restarts | Socket EOF; engine flushes in-flight resolves with synthetic `daemon_unreachable` results and reconnects with transient backoff. |
| SSH drop, laptop sleep, or remote rc output on stdout | `ConnectTimeout=15` bounds initial connect; `ServerAliveInterval=15` + `ServerAliveCountMax=2` kills `ssh` within about 30–45 s; heartbeat detects a dead stream within 40 s; wake sends `reconnect`; stray remote shell rc output triggers `protocol_violation` reported as `"unexpected bytes on ssh stdout (check remote shell rc files)"`. |
| `ssh` cannot authenticate (BatchMode) | `ssh` exits; `disconnected` with the sanitized `ssh` stderr line as `reason`; transient backoff. The user fixes the SSH agent or `known_hosts`. |
| Daemon peer check fails in `approver-stdio` | Exit 1 with `admin_socket_untrusted`; nothing is relayed. |
| Non-Control frame on `approver.sock` or through the relay | `protocol_violation`; audited (daemon side); connection closed. |
| Audit log unhealthy | Every approver request except `hello` and `status` gets `audit_unavailable`. |
| `.seed` file group/world readable | Refused at load with the file named. |
| Engine `init` line missing or malformed | `error` event, exit 1; the Mac app shows Diagnostics and retries with backoff. |
| Mac Keychain locked (`errSecInteractionNotAllowed` `-25308` or `errSecInteractionRequired` `-25315`) on background restart | App serializes `SecKeychainGetUserInteractionAllowed` / `SecKeychainSetUserInteractionAllowed(false)`, pauses cleanly, and auto-retries on `DistributedNotificationCenter` `"com.apple.screenIsUnlocked"`. Manual UI Retry runs with interaction allowed. |
| Mac Keychain returns any other error (not success, `errSecItemNotFound`, `-25308`, or `-25315`) | Key error UI with Retry; the seed is never regenerated or overwritten. |
| Mac `sshTarget`, `remoteBin`, or `approverName` empty or invalid | Engine is not started; UI prompts to fix settings (no restart loop). |
| Touch ID required but unavailable | Approve refused with a message; Deny still works. |
| Approval field truncated by daemon (`…(+N bytes)`) or Telegram card exceeds UTF-16 budget | No client can show a field longer than 256 scalars; engine refuses `Approve` (`invalid_request: approval details truncated`), Telegram hides Approve & refuses `a:<ID>`, Mac disables Approve on the popover card (Deny stays allowed; operator can run `pvault approve <ID>` locally if trusted). |
| Telegram card, entities, or reply markup modified by stolen bot token | `message.text`, `message.entities`, or `message.reply_markup` mismatches `SentCard`; decision refused, callback answered with warning, fresh card re-sent. |
| Telegram API 429 or network error | Handled on outbound/poll worker (`retry_after` clamped `1..=60 s`, or backoff 1/2/5/30 s); coordinator and engine connection stay responsive. |
| Bridge restarts | Stale updates are drained; old buttons are ignored; open approvals are re-sent from the snapshot. |
| Config `mode = "approve"` but policy `notify_only = true` | Bridge acts as notify-only and logs one warning. |
| Downgrade to an older `pvaultd` after adding `[[approvers]]` or a timeout above 600 | The old daemon rejects the policy (`deny_unknown_fields`, old range): fail closed, every exec denied. Remove the entries and re-sign before downgrading. |
| Downgrade to an older `pvault` after `approver` audit lines exist | The old `pvault audit verify` rejects those lines (`deny_unknown_fields`). Verify with the new binary. |
| Policy omits `approval_timeout_secs` | Timeout becomes 180 s after upgrade. |

## Out of scope

1. HTTP, TLS or network listeners in `pvaultd`, `pentimento-core` or `pentimento-agent-vault`.
2. Remote unlock, TTL extension, lock or stop from approver clients.
3. M-of-N quorums, per-approver approval limits, and time-of-day rules.
4. Other chat platforms (Slack, Signal, Matrix) and Telegram group chats.
5. iOS, watchOS, Linux desktop or Windows approver apps.
6. Notarization, Developer ID signing, App Store distribution and the data-protection keychain.
7. Hardware-backed keys (Secure Enclave, YubiKey) for approvers; ML-DSA-87 has no Secure Enclave support.
8. Changing the existing admin protocol, `pvault watch` UX (beyond the `by …` suffix) or the agent protocol.
9. Exposing `exec_started` / `exec_finished` through the NDJSON engine.

## Rollout

- **P1:** land the `core` seed codec, `[[approvers]]`, the timeout change, `approver.sock` with auth, scoping, revocation and audit, the `pvault approver*` commands and the NDJSON engine; done when the `CC=/bin/false` build, dependency-tree check, fmt, clippy and all `core`/`vault` unit and integration tests are green.
- **P2:** land `telegram/` (`pvault-tg init|check|run`), the systemd unit and README section, then run the live bot smoke test; done when `cargo test -p pvault-tg`, `cargo clippy -p pvault-tg -- -D warnings` and every P1 gate are green.
- **P3:** land `macos/` (Swift package, `build-app.sh`, `create-dev-cert.sh`), the shared NDJSON fixture check and README section, then run the Mac manual tests; done when `swift test` and `build-app.sh` succeed on macOS and every P1/P2 gate is green.
