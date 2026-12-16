# macOS Write-Only Secrets Manager (Secrets Window & Sealed Delivery in PvaultMenuBar)

**Date:** 2026-12-16
**Scope:** `/wrk/dev/agent-vault`
**Status:** ready for implementation (rev 4 — post-council R3, avg 9.0/10)

## TL;DR

**P1 — Write-only secrets & inbox ops on the `ctl` session (`vault/`)**
- **What:** Amend `mac-daemon-control` Invariant C4 to extend the MAC-protected `PNAVCTRL` control session (`admin.sock`, `vault/src/ctl/`, `vault/src/daemon/ctl.rs`) with `secret_list`, `secret_put`, `secret_rm`, `inbox_list`, `inbox_accept`, and `inbox_reject`. `secret_put` carries a dedicated direct-write envelope (`PNAI` v2, ML-KEM-1024 + XChaCha20-Poly1305 with a separate key-derivation context that `open_inbox_item` rejects) sealed locally on the Mac to the session's live-verified `ek` and decrypted in `pvaultd` RAM using `st.dk`/`st.ek`.
- **Why:** Operators can add, rotate, and delete secrets from the Mac without an SSH shell, without ever exposing `secret_get`, without opening `SecretIn`/`SecretOut` frames on `ctl-stdio` (Invariant C5 stays intact), and without allowing direct-write blobs to be replayed into the unauthenticated Sealed Inbox.
- **You decide/do:** Upgrade `pvault` and restart `pvaultd` on the host, then rebuild `PvaultMenuBar.app`.
- **Does NOT:** Add `secret_get`, set `AdminConn::authenticated`, weaken `ctl-stdio` frame filtering, touch `approver.sock`/`pvault-tg`, or add any Cargo dependency.

**P2 — Locked-vault Sealed Inbox drop (`vault/`)**
- **What:** Add one unauthenticated `Control`-frame message `ClientMsg::CtlInboxDrop { sealed_b64 }` on `admin.sock` (accepted while locked or unlocked, rejected inside active `pe`/`ctl` sessions). `pvaultd` validates structural bounds (`<= MAX_INBOX_FILE_LEN`), verifies `ek_fp` against `st.ek` (unlocked) or `vault.pv`'s header `ek` (locked — never the unauthenticated `vault.pub` file), serializes admission under an inbox mutex, checks all existing valid `.pvin` entries for duplicate digest before applying `INBOX_SEAL_LIMIT` (64), and writes `inbox/<filename>` (`0600`, `overwrite = false`).
- **Why:** Once the Mac has pinned the host's `vault.pub` during an authenticated session, you can drop a new API key even while the vault is locked, then review and accept it on unlock.
- **You decide/do:** Review origin (`From this Mac` vs `External / unverified`) and freshness before clicking **Accept**; dropped receipts are shown as unverified until confirmed by an authenticated `inbox_list`.
- **Does NOT:** Auto-import dropped secrets or bypass explicit `(id, digest)` + destination-state review at accept time.

**P3 — `ctl-client` NDJSON extensions & `ek` pinning (`vault/`)**
- **What:** Extend `pvault ctl-client` with `--ek-pin <32-lowercase-hex>` and NDJSON ops `secret_list`, `secret_put`, `secret_rm`, `inbox_drop`, `inbox_list`, `inbox_accept`, `inbox_reject`. Raise `CTL_MAX_COMMAND_LINE` to `262_144` bytes with a zeroizing staging reader over raw stdin and bounded `sync_channel(8)`. `ctl-client` always cross-checks `decode_public_key_armored(vault_pub_armored)` against `ek_fingerprint`, requires a verified `session_ek` or `--ek-pin` before sealing `secret_put` (and mandatory `--ek-pin` for `inbox_drop`), checks `blake3(sealed)` on `inbox_drop`, and seals locally on the Mac.
- **Why:** Swift never implements ML-KEM-1024, `PNAI` framing, or vault crypto — the bundled Rust `Contents/MacOS/pvault` handles all cryptography and zeroization.
- **Does NOT:** Persist raw secrets on the Mac or treat unauthenticated drop receipts as cryptographically verified.

**P4 — Write-only `Secrets…` window in `PvaultMenuBar.app` (`macos/`)**
- **What:** A **Secrets…** button in the popover footer (next to **Rules…** and **Audit…**) opens a native SwiftUI/AppKit window (`SecureWindowKind.secrets`) sharing `PasswordCache`, Touch ID, and host pins (`policyKdfPins` + `hostVaultPubPins`). Uses a dedicated ownership-swapping, zeroing `NDJSONHelperProcess.writeSecretLine` / `CtlClientRunning.sendSecretLine` path (keeping secrets out of `CtlClientCommand`), paste-intercepting single-line `NSSecureTextField` + hardened `SecureMultilineField`, 1-click **Trim spaces** and **"Use `<normalized>`"** name pills, timed inline delete confirm with global-policy usage warnings, Pending Inbox review (all 4 statuses + origin/staleness badges + exact destination-state binding), and live secret-name sync into an already-open `Rules…` window.
- **Why:** Eliminates SSH-terminal friction for adding/rotating API keys while preserving `pvault`'s write-only, zero-env security model.
- **Does NOT:** Display, fetch, or copy raw secret values back out of the vault.

---

## Problem(s)

1. **Adding or rotating a secret still requires a host SSH shell.** `PvaultMenuBar.app` already covers approvals, lock/unlock/+TTL, audit viewing, and policy rule editing (`Rules…` picks `secret:<name>` from existing vault secret names), but creating or rotating a secret requires `ssh host pvault secret set/rotate <name>`.
2. **Existing `ctl` sessions are MAC-authenticated but not encrypted.** `PNAVCTRL` (`vault/src/ctl/wire.rs:169-209`) Base64-encodes JSON and authenticates it with `K_sess` MACs; it does not encrypt `body_b64`. Sending a raw secret inside `CtlRequest` would expose plaintext secrets to a Mode H relay watching `ctl-stdio`, and opening `SecretIn` frames on `ctl-stdio` would break Invariant C5 (`plans/done/2026-12-11-mac-daemon-control/spec.md:87`).
3. **Locked-vault secret entry has no Mac UI.** `pvault` already has `PNAI` Sealed Inbox (`vault/src/vault/inbox.rs`) for write-only delivery without unlocking the vault, but only via CLI (`pvault inbox seal`).
4. **Secret rotation confirmation without leaking secret characters.** Operators want visual confirmation that a secret changed without revealing raw trailing characters of the secret (which leaks entropy for short/structured tokens).

---

## Goals

1. List secret metadata (never values), add/rotate secrets, and delete secrets from `PvaultMenuBar.app` over the existing `ctl-stdio` / `admin.sock` path (Problems 1, 2).
2. Keep every secret value **post-quantum encrypted end-to-end (ML-KEM-1024 + XChaCha20-Poly1305)** from the Mac's `ctl-client` to `pvaultd` RAM — never sending plaintext secret bytes over SSH and never opening `SecretIn`/`SecretOut` frames on `ctl-stdio` (Problem 2).
3. Enforce **cryptographic domain separation** between authenticated direct-write (`secret_put`, `PNAI` v2) and unauthenticated Sealed Inbox (`inbox_drop`, `PNAI` v1) so captured `secret_put` ciphertexts can never be replayed into `inbox/` (Problem 2).
4. Pin the host's `vault.pub` (`ek_fingerprint`, 32 lowercase hex) via TOFU **only from a MAC-verified `secret_list` reply** (independent of KDF pins), always cross-check `ek_fingerprint` against the decoded public key, and require a live-verified `session_ek` (from `secret_list` in the same session) or `--ek-pin` before sealing any secret (Problem 2).
5. Support locked-vault **Drop to Sealed Inbox** (`inbox_drop`) with honest unverified-receipt UX, per-Mac origin tracking (pruned on accept/reject/missing), staleness warnings, and exact destination-state binding on accept (Problem 3).
6. Show `rotations`, `updated_unix`, `multiline`, advisory global-policy `referenced_by_tools`, and a keyed 8-hex change tag (`tag`, derived from a subkey of `st.audit_mac_key`) with honest documentation of what metadata remains observable (Problem 4).
7. Keep Swift secret handoff out of `CtlClientCommand` via an ownership-swapping zeroing `writeSecretLine` path, harden AppKit secret inputs (undo, substitutions, spellcheck, services, accessibility, writing tools), and cleanly integrate `SecureWindowKind.secrets` into `App.swift` (`isRulesOnlySecureWindow`, `applicationWillTerminate`), `PasswordPrompt.swift`, and `PasswordCache` (Problem 1).
8. Preserve zero-C, offline, HTTP-free, TLS-free build (`CC=/bin/false cargo build -p pentimento-agent-vault`), zero new Cargo dependencies, and untouched `approver.sock`/`pvault-tg`.
9. Bundled minor bugfix in P1: fix inbox file extension in `vault/src/commands/uninstall.rs:228,403` and `vault/src/cli.rs:173` (`.pnai` → `.pvin`, matching `inbox.rs:78`).

---

## Non-goals

1. **Reading or exporting secret values** (`secret_get` is explicitly forbidden on `ctl`, `ctl-stdio`, `ctl-client`, and the Mac app).
2. **Forward secrecy against future vault-key compromise** or **length-hiding padding** on `PNAI` envelopes (documented honestly in S5 and S4).
3. Creating/editing tools or signing `policy.toml` from the Secrets window.
4. Storing secret values on the Mac disk, `UserDefaults`, or Keychain.
5. Exporting secrets into OS environment variables (`env.sh`, `launchctl`, `.zshenv`).
6. Bulk import from `.env` files in v1.

---

## Architecture Overview

```text
 Mac                                                    Linux host
 ┌─────────────────────────────────────────────┐        ┌────────────────────────────────────────────┐
 │ PvaultMenuBar.app (SwiftUI + AppKit)        │        │                                            │
 │  SecretsWindowView ──┐                      │ ssh -T │  pvault ctl-stdio ──Control──► admin.sock  │
 │  AuditWindowView ────┼─ PasswordCache       │═══════►│  (Control + RootKey only; NO SecretIn/Out) │
 │  PolicyEditorView ───┘  + Touch ID          │        │                                   │        │
 │  Host pins: kdfPin + ekPin + dropReceipts   │        │                                   ▼        │
 │    │ NDJSON (writeSecretLine swap+zero)     │        │  pvaultd:                                  │
 │    ▼                                        │        │   - secret_list (MAC): meta + keyed tag +  │
 │ Contents/MacOS/pvault ctl-client            │        │     global-policy refs + st.ek (RAM)       │
 │   - verify decoded ek == ek_fingerprint     │        │   - secret_put (MAC): open PNAI v2 (st.dk) │
 │   - direct write: secret_list -> PNAI v2    │        │     -> publish vault.pv -> latch+scrub ->  │
 │   - locked drop:  --ek-pin -> PNAI v1       │        │     fsync_dir -> audit (admin:ctl)         │
 │   - zeroized raw-stdin reader + sync_chan   │        │   - ctl_inbox_drop (plain, locked ok):     │
 └─────────────────────────────────────────────┘        │     verify PNAI v1 vs vault.pv hdr.ek ->   │
                                                        │     dedup -> cap(64) -> inbox/<id>.pvin    │
                                                        └────────────────────────────────────────────┘
```

---

## Threat Model & Invariants

### Amendment to `mac-daemon-control` Invariant C4

In `plans/done/2026-12-11-mac-daemon-control/spec.md:86`, Invariant C4 restricted a `ctl` session to `{ping, status, extend_ttl, audit_tail, audit_verify}` (and Non-goal #2 deferred secrets/inbox). **This spec explicitly amends C4**:
- **C4 (amended) — Scoped authority:** A control session serves only `ping`, `status`, `extend_ttl`, `audit_tail`, `audit_verify`, `secret_list`, `secret_put`, `secret_rm`, `inbox_list`, `inbox_accept`, and `inbox_reject`. `ctl_unlock` opens no session. Neither path ever sets `AdminConn::authenticated`. `secret_get`, `passwd_rewrap`, `policy_sign`, and all other full-admin handlers in `admin.rs:604+` remain unreachable from `ctl`. Top-level `ClientMsg::SecretList` stays rejected on `ctl` sessions (`auth_failed`); `CtlRequest` allowlist tests are updated to the amended set.

All other invariants from `mac-daemon-control` (C1–C3, C5–C7) remain unchanged. This feature adds:

1. **S1 — End-to-end secret confidentiality on wire.** Plaintext secret bytes never cross SSH or `ctl-stdio`. `ctl-client` seals every secret locally on the Mac using ML-KEM-1024 + XChaCha20-Poly1305 before transmitting `sealed_b64` inside a `Control` frame. (In UI memory, AppKit `NSSecureTextField`/`NSTextView` and Swift `String` copies cannot be guaranteed zeroed by the OS; the helper handoff buffer and Rust buffers are explicitly zeroized.)
2. **S2 — Strictly write-only.** Neither `CtlRequest` nor `CtlClientCmd` exposes `secret_get`. `ctl-stdio` continues to reject `SecretIn` and `SecretOut` frames (Invariant C5 unchanged).
3. **S3 — Authenticated `ek` pinning & live-verified sealing (TOFU, independent of KDF pins).**
   - `SecretList` always encodes `vault_pub_armored` and `ek_fingerprint` (`hex_lower`, 32 hex chars) from `st.ek` in RAM — never from `paths.vault_pub()` on disk.
   - `ctl-client` **unconditionally** decodes `vault_pub_armored` and verifies `hex_lower(&ek_fingerprint(&decoded_ek)) == ek_fingerprint` (even on first unpinned TOFU use), failing with `protocol_error` on any discrepancy.
   - The Mac pins `HostVaultPubPin { ekFingerprint, vaultPubArmored }` per `sshTarget` **only** from a MAC-verified `secret_list` reply (never from unauthenticated `status`, `unlocked`, or `inbox_drop`).
   - **Direct `secret_put` enforcement:** `ctl-client` refuses `secret_put` with `ErrorCode::InvalidRequest` unless `session_ek` has already been verified from a MAC'd `secret_list` in the current session (or `--ek-pin` is explicitly passed and matches `vault_pub_armored`). In `SecretsModel`, every Save/Rotate session runs `init(pw)` → `secret_list` → `secret_put` on the same already-authenticated session (with `--ek-pin <pinned>` whenever a pin exists), so `secret_put` always seals to the live, MAC-verified `session_ek` checked against any stored pin and never sends ciphertext to a retired key.
   - **Locked `inbox_drop` enforcement:** requires a cached `HostVaultPubPin` and mandatory `--ek-pin` (omitting `--ek-pin` fails with `ErrorCode::InvalidRequest`).
   - On `ek_fingerprint` mismatch, `ctl-client` fails closed with client-only error `ek_pin_mismatch` carrying the observed `ek_fingerprint`. **Trust & Retry** passes `--ek-pin <observed>` so a relay cannot swap a third key between the warning sheet and the retry; the new pin is saved only after the authenticated `secret_list` succeeds.
   - *Host-local bootstrap caveat:* To prevent a hostile Mode H relay from tampering with the very first unpinned TOFU load (or after a remote Unlock), establish the first EK pin before ever sending `ROOT` over SSH, or compare the displayed fingerprint against `vault.pub` on the host out of band.
   - *Mac `UserDefaults` caveat:* `hostVaultPubPins` and `policyKdfPins` live in `UserDefaults.standard` (public data only), which any same-UID macOS process can modify (same trust boundary as `policyKdfPins`; local macOS malware is out of scope).
4. **S4 — Keyed change tag & observable metadata (honest).**
   - `CtlSecretMeta.tag` (8 lowercase hex chars, 32 bits) is computed with a dedicated derived subkey:
     `k_tag = blake3::derive_key("pentimento.app.agent-vault.v1.secret-tag", &audit_mac_key)`
     `tag = hex_lower(&blake3::keyed_hash(&k_tag, b"PNAVSTAG\x01" || u8(name.len()) || name || value).as_bytes()[..4])`
   - `tag` reveals zero plaintext characters and provides no offline brute-force oracle without `audit_mac_key`.
   - **What remains observable to a Mode H relay (honest):** because `PNAVCTRL` MACs without encrypting `body_b64`, a relay sees secret names, `created_unix`, `updated_unix`, `rotations`, `multiline`, `referenced_by_tools`, `tag`, and unpadded ciphertext length. In particular: (a) a deterministic `tag` lets an observer tell if a secret was reverted to a previously seen value (and 32-bit tags can collide across ~65k values); (b) unpadded `PNAI` reveals `value.len()` once `name.len()` is known. `rotations` + `updated_unix` provide value-independent revision tracking; `tag` is an auxiliary change marker.
5. **S5 — Mode H confidentiality ceiling & no forward secrecy (honest).**
   - `PNAI` v1 and v2 encrypt to the vault's static ML-KEM-1024 keypair (`ek`/`dk`), which `pvault passwd` rewraps without rotating (`vault/src/daemon/admin.rs:1350`).
   - Therefore, **this transport has no forward secrecy**: if a Mode H relay captures `ROOT` either **before** or **after** a `secret_put` / `inbox_drop` (for example via a later remote **Unlock** over a compromised relay), it can open `vault.pv`, recover `dk` and `audit_mac_key`, and retroactively decrypt previously recorded envelopes.
   - Operators who unlock only locally on the host (never sending `ROOT` over SSH) get post-quantum confidentiality against a compromised same-UID relay, assuming `pvaultd` and `vault.pv` remain uncompromised. Full recovery after a suspected `ROOT` leak requires rotating secrets and creating a new vault (`pvault init`).
6. **S6 — Domain separation & exact overwrite/state binding.**
   - Direct writes (`secret_put`) use `PNAI` **v2** (`CTL_SEAL_VERSION = 0x02`, `CTX_CTL_SEAL = "pentimento.app.agent-vault.v1.ctl-secret-put"`), whose AAD binds `mode_byte` (`0x01` = create, `0x02` = rotate) in addition to the prefix. `open_inbox_item` (v1 only) **rejects** v2 envelopes, and `open_ctl_sealed_secret` (v2 only) **rejects** v1 envelopes. A captured `secret_put` blob can **never** be replayed into `CtlInboxDrop`.
   - Inside `secret_put`, `mode: "create"` fails with `secret_exists` if present; `mode: "rotate"` fails with `secret_missing` if absent; `mode` in the JSON request must match the mode byte inside the v2 AAD (else `inbox_entry_invalid`).
   - Inside `ctl` `inbox_accept`, the request carries `expected_vault_generation: u64` (returned by `inbox_list` from `st.generation`, validated once during preflight so even same-second delete + re-create with identical value is caught), and each entry carries `(id, digest)` plus `expected_dest: CtlInboxDestExpectation` (`Absent` for reviewed `NEW` rows, or `Present { updated_unix, rotations, tag }` for reviewed `OVERWRITES` rows). Under `state`, `st.generation` and every entry's destination state must match (else preflight fails with `ErrorCode::InboxDigestMismatch`), and no two entries in one `ctl` batch may resolve to the same destination secret name (else `ErrorCode::InvalidRequest`; gated on `ctl_expectations.is_some()` so CLI `pvault inbox accept` behavior stays unchanged).
7. **S7 — Body-mutation durability, scrubber & audit consistency (honest).**
   - Expose `fs_io::write_atomic_no_dirsync(path, data, mode, overwrite)` (temp file + fsync + rename with temp cleanup on failure, without `fsync_dir`). In `persist_body` (`vault/src/daemon/mod.rs:218`), publish via `write_atomic_no_dirsync`, then **immediately** update `st.body`, `st.generation`, `st.last_vault_digest`, `st.last_write_unix`, and call `rebuild_scrubber(st)` *before* running `fs_io::fsync_dir`. That way a post-rename `fsync_dir` failure can never leave `pvaultd` serving stale pre-mutation RAM state or an outdated scrubber while disk holds the new vault; the `fsync_dir` error is still returned to the caller as a durability failure. Existing callers of `persist_body` (`admin.rs:832/949`, `agent.rs:523`, `mod.rs:344`) can drop their now-redundant follow-up `rebuild_scrubber` calls (or keep them as harmless idempotent calls).
   - Secret mutations (`secret_put`, `secret_rm`) run under `with_unlocked` + `check_epoch`: mutate `VaultBody` → `persist_body` (publish → latch+scrub → `fsync_dir`) → `audit_unlocked(shared, st, event, &fields_with_ctl_socket)`.
   - `inbox_accept` pre-verifies all `(id, digest)`, decryptions, destination-name uniqueness, and `ctl` destination expectations before mutating; per accepted item it runs `persist_body` → `audit_unlocked(..., socket: Some("admin:ctl"))` → unlink `.pvin`. Because `persist_body` already updates the scrubber on each published item (and any partial failure preserves the rebuilt scrubber), committed imports are never left unscrubbed.
   - `inbox_reject` does **not** touch `st.body` or `scrubber`; it unlinks `inbox/<id>.pvin` (removing symlinks without following them) and appends `AuditEvent::InboxReject` (`socket: Some("admin:ctl")`).
   - **Uncertain/partial failure honesty:** If `fsync_dir`, `audit_unlocked`, or SSH transport fails after `vault.pv` was published, the new secret is already committed on disk and scrubbed in RAM while the client sees an error. The Mac app **never** auto-retries `secret_put`, `secret_rm`, or `inbox_accept` after an error; it reports an uncertain outcome and prompts the operator to refresh.
8. **S8 — Bounded frames, strict schemas & lock order.**
   - Every `CtlReply` (both success and MAC'd `Error`) passes `reply_fits(&sealed, MAX_FRAME_LEN)`. `SecretList` and `InboxList` budget entries before sealing and shrink-retry if needed.
   - `sealed_b64` is rejected before Base64 decoding if `sealed_b64.len() > MAX_SEALED_B64_LEN` (`95_576`).
   - Every `CtlRequest`, `CtlReply`, `CtlClientCmd`, and nested struct (`CtlSecretMeta`, `CtlInboxEntryView`, `CtlInboxAcceptEntry`, `CtlInboxDestExpectation`) enforces `#[serde(deny_unknown_fields)]`.
   - Lock order remains strictly `state → audit` and `state → approvals`. `inbox_drop_lock` is acquired only outside `state`. `count_inbox_entries` in `SecretList` runs after releasing `state`.

| Adversary | Can | Cannot |
|---|---|---|
| Mode H host relay (**before** any remote Unlock leaks `ROOT`) | Drop/delay ops; observe metadata (`name`, timestamps, `rotations`, `multiline`, `tag`, `referenced_by_tools`, unpadded secret length); **inject new v1 `.pvin` files** sealed to the real `ek` into `inbox/` or replay a previously deleted v1 `.pvin` file (mitigated by `External` origin badge, `older_than_existing` flag, pruning retired receipts, and explicit accept review); **discard a locked `inbox_drop` while returning a forged `{id, digest}`** (since the relay sees `sealed_b64` and can compute `blake3`; detected on next authenticated `inbox_list` when the tracked receipt is missing). | Read any secret value in `secret_put` or `inbox_drop`; replay a captured v2 `secret_put` blob into `inbox/`; substitute `vault.pub` on a pinned host; forge MAC'd `secret_list`, `secret_put`, `secret_rm`, `inbox_list`, `inbox_accept`, or `inbox_reject` replies; flip `create` ↔ `rotate`; brute-force `tag` offline; escalate to `secret_get`. |
| Mode H host relay (**after** remote Unlock leaked `ROOT`) | Open `vault.pv`, steal `dk`, `K_auth`, `audit_mac_key`, and all secrets; **retroactively decrypt** previously recorded `PNAI` v1/v2 envelopes (no forward secrecy); forge MAC'd `ctl` replies until `pvault passwd` + Lock. | Recover the plaintext master password without offline Argon2id guesses. |
| Mode C container agent | Nothing (`admin.sock` and `run/` are not mounted). | Reach `ctl-stdio` or `admin.sock`. |
| Unattended unlocked Mac | Open Secrets window only with Touch ID (if enabled) or warm `PasswordCache`; drop to Sealed Inbox when locked only after Touch ID (when `requireTouchID` is on). | Read or copy any stored secret value (write-only UI & protocol). |

---

## Wire Protocol & Daemon Handlers

### 1. Sealed Direct-Write Format (`PNAI` v2 in `vault/src/vault/inbox.rs`)

Reuses the exact ML-KEM-1024 + XChaCha20-Poly1305 layout of `PNAI` v1 (`inbox.rs:4-15`), with strict version and domain separation:

```text
v1 (Sealed Inbox, unchanged):
  "PNAI" || 0x01 || ek_fp[16] || kem_ct[1568] || nonce[24] || ct_len u32 || ct
  key = blake3::derive_key("pentimento.app.agent-vault.v1.inbox", ss || blake3(prefix))
  AAD = prefix (1617 bytes)

v2 (Direct `secret_put`, new):
  "PNAI" || 0x02 || mode_byte u8 || ek_fp[16] || kem_ct[1568] || nonce[24] || ct_len u32 || ct
  mode_byte: 0x01 = Create, 0x02 = Rotate
  key = blake3::derive_key("pentimento.app.agent-vault.v1.ctl-secret-put", ss || blake3(prefix_v2))
  AAD = prefix_v2 (1618 bytes)
```

- `MAX_CTL_SEAL_LEN = MAX_INBOX_FILE_LEN + 1` (`71_681` bytes); `MAX_SEALED_B64_LEN = 95_576` bytes (`ceil(71681/3)*4`; covers both v1 and v2).
- `open_inbox_item` checks `version == 0x01` (rejects v2); `open_ctl_sealed_secret(file, dk, ek, expected_mode)` checks `version == 0x02` and `mode_byte == expected_mode` (rejects v1 and mode mismatch).
- Expose `pub(crate) fn validate_inbox_v1_bytes(file: &[u8], expected_ek_fp: &[u8; 16]) -> PvResult<()>` in `vault/src/vault/inbox.rs` for `CtlInboxDrop`.

### 2. Unauthenticated Locked-Vault Drop (`ClientMsg` / `DaemonMsg` in `vault/src/ipc/proto.rs`)

`PROTO_VERSION` stays `1`. `ClientMsg` / `DaemonMsg` gain one `Control`-frame pair:

```rust
// ClientMsg (admin.sock only)
CtlInboxDrop { sealed_b64: String },

// DaemonMsg
CtlInboxDropOk { id: String, digest: String },
```

**Dispatch & guards (`admin.rs`, `daemon/policy_edit.rs`, `daemon/ctl.rs`):**
- Add `ClientMsg::CtlInboxDrop { .. }` to the `ProtocolViolation` arm of **both** `pe_session_dispatch` (`policy_edit.rs:211-225`) and `ctl_session_dispatch` (`daemon/ctl.rs:201-215`) so it is audited and closes the connection if sent inside a session.
- In `admin.rs:550-566`, dispatch `ClientMsg::CtlInboxDrop { sealed_b64 }` right after `Status` / `Lock` / `Stop` and **before** `msg if !self.shared.audit_ok()` and `msg if !self.authenticated`.
- Reject with `ErrorCode::InvalidRequest` if `self.authenticated`.

**Handler behaviour (`daemon/ctl.rs::ctl_inbox_drop`):**
1. If `sealed_b64.len() > MAX_SEALED_B64_LEN` → `ErrorCode::InvalidRequest` (`"sealed inbox payload too large"`).
2. Decode standard Base64 into `bytes`; failure or `bytes.len() > MAX_INBOX_FILE_LEN` → `ErrorCode::InboxEntryInvalid`.
3. Resolve authoritative `expected_ek_fp`:
   - Acquire `state`: if `Unlocked(st)` and `st.deadline <= Instant::now()`, lock immediately (as `ctl_auth_init`, `daemon/ctl.rs:248-256`). If still unlocked, compute `ek_fingerprint(&st.ek)`.
   - Else drop `state` and read `ek_fingerprint(&parse_header(&read_vault_file(&shared.paths.vault_pv())?)?.ek)` (authoritative vault header, never `paths.vault_pub()`).
4. Call `validate_inbox_v1_bytes(&bytes, &expected_ek_fp)?` (verifies `PNAI` v1, exact `ct_len`, and `ek_fp == expected_ek_fp`; rejects v2 blobs and wrong-vault blobs with `ErrorCode::InboxEntryInvalid`).
5. Compute `digest = blake3::hash(&bytes)` (`digest_hex = hex_lower(digest.as_bytes())`).
6. Acquire `shared.inbox_drop_lock` (a dedicated `Mutex<()>` on `DaemonShared`, never nested with `state`):
   - `ensure_dir_0700(&shared.paths.inbox_dir())?`.
   - Iterate `fs::read_dir(&inbox_dir)` over all entries matching `is_valid_inbox_filename`:
     - Count valid `.pvin` entries (`valid_count`), and read each via bounded no-follow `read_inbox_file(&inbox_dir, stem)` to compare its `blake3` digest against `digest` (ignoring unreadable/corrupt entries during dedup scan).
     - If an identical `digest` is already pending, return `CtlInboxDropOk { id: existing_stem, digest: digest_hex }` idempotently (checked across **all** valid entries before applying the capacity cap, so a duplicate is never rejected with `InboxFull`).
   - If `valid_count >= INBOX_SEAL_LIMIT` (64) → return `ErrorCode::InboxFull`. (CLI `pvault inbox seal` writes without the daemon mutex, so 64 is a soft cap across concurrent CLI + daemon writers.)
   - Generate `filename = new_inbox_filename()?` (which includes `.pvin`, e.g. `"0123456789abcdef.pvin"`), extract `id = filename.strip_suffix(".pvin")` (16 lowercase hex chars), and publish `inbox_dir.join(&filename)` via `fs_io::write_atomic(&path, &bytes, 0o600, false)?`.
7. Reply `DaemonMsg::CtlInboxDropOk { id, digest: digest_hex }`.

### 3. New `CtlRequest` / `CtlReply` variants (`vault/src/ctl/wire.rs`)

All structs and enum variants enforce `#[serde(deny_unknown_fields)]`. Dedicated `CtlInboxEntryView`, `CtlInboxAcceptEntry`, and `CtlInboxDestExpectation` structs live in `ctl/wire.rs` (keeping `ipc/proto.rs` backward-compatible while guaranteeing strict `deny_unknown_fields` on every nested field):

```rust
// Additions to CtlRequest:
SecretList {},
SecretPut {
    sealed_b64: String,
    mode: SecretPutMode, // "create" | "rotate"
},
SecretRm {
    name: String,
},
InboxList {},
InboxAccept {
    entries: Vec<CtlInboxAcceptEntry>,
    overwrite: bool,
    expected_vault_generation: u64,
},
InboxReject {
    id: String,
},

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretPutMode {
    Create,
    Rotate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CtlSecretMeta {
    pub name: String,
    pub created_unix: u64,
    pub updated_unix: u64,
    pub rotations: u32,
    pub multiline: bool, // true iff value contains b'\n' or b'\r'
    pub tag: String,     // 8 lowercase hex chars (derived subkey of audit_mac_key)
    pub referenced_by_tools: Vec<String>, // sorted tool names from cached global policy (advisory)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CtlInboxEntryView {
    pub id: String,
    pub digest: String,
    pub status: InboxStatusView, // new | overwrites | corrupt | ek_mismatch
    pub name: Option<String>,
    pub value_len: Option<u32>,
    pub created_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub existing_updated_unix: Option<u64>, // set when status == Overwrites
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub existing_rotations: Option<u32>,    // set when status == Overwrites
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub existing_tag: Option<String>,       // set when status == Overwrites (8 hex)
    pub older_than_existing: bool,          // true when status == Overwrites && created_unix < existing_updated_unix
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum CtlInboxDestExpectation {
    Absent {},
    Present {
        updated_unix: u64,
        rotations: u32,
        tag: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CtlInboxAcceptEntry {
    pub id: String,
    pub digest: String,
    pub expected_dest: CtlInboxDestExpectation,
}

// Additions to CtlReply:
SecretList {
    secrets: Vec<CtlSecretMeta>,
    truncated: bool,
    ek_fingerprint: String,    // hex_lower(&ek_fingerprint(&st.ek)), 32 lowercase hex
    vault_pub_armored: String, // encode_public_key_armored(&st.ek)
    inbox_count: usize,
},
SecretPut {
    item: CtlSecretMeta,
    created: bool,
},
SecretRm {
    name: String,
},
InboxList {
    items: Vec<CtlInboxEntryView>,
    truncated: bool,
    vault_generation: u64,
},
InboxAccept {
    imported: Vec<String>,
    skipped: Vec<String>,
},
InboxReject {
    id: String,
},
```

### 4. Daemon Control Op Handlers (`vault/src/daemon/ctl.rs` + shared helpers in `admin.rs`)

Extract shared helpers in `daemon/admin.rs` (`pub(crate)`) taking `(shared, st, source_socket)` so both CLI `admin.rs` (`source_socket = None`, `ctl_expectations = None`) and `daemon/ctl.rs` (`source_socket = Some(CTL_AUDIT_SOCKET)`, `ctl_expectations = Some(...)`) share core persistence/scrubbing/auditing without breaking CLI `pvault inbox accept`:

| Op | Handler behaviour (all inside `ctl_session_dispatch`, checking `seq` & MAC and using the existing `with_session_unlocked` helper at `daemon/ctl.rs:560`) |
|---|---|
| `secret_list` | Under `with_session_unlocked`: decode `VaultBody`, sort secrets by `name`, compute `multiline` (`contains(&b'\n') \|\| contains(&b'\r')`), `tag` (via `k_tag`), `referenced_by_tools` (from `st.accepted.get(SCOPE_GLOBAL)` in `st.policy_cache`, sorted), `ek_fingerprint = hex_lower(&ek_fingerprint(&st.ek))`, `vault_pub_armored = encode_public_key_armored(&st.ek)`. Drop `state` lock. Then count valid `.pvin` files via `count_inbox_entries(&shared.paths.inbox_dir()).unwrap_or(0)`. Cap at `CTL_MAX_SECRETS_LIST` (4096) and run `reply_fits` shrink loop (dropping trailing entries, setting `truncated = true`). |
| `secret_put` | Check `sealed_b64.len() <= MAX_SEALED_B64_LEN` (else MAC'd `invalid_request`). Base64-decode into `Zeroizing<Vec<u8>>` (else MAC'd `inbox_entry_invalid`). Under `with_session_unlocked`: reconstruct `dk` (`latched_dk(st)?`), call `open_ctl_sealed_secret(&bytes, &dk, &st.ek, mode)?`, drop `dk`. Call shared mutation helper (`secret_set` for `Create` → `AuditEvent::SecretSet`; `secret_rotate` for `Rotate` → `AuditEvent::SecretRotate`) with `socket: Some("admin:ctl")`: `persist_body` (publish → latch+scrub → `fsync_dir`) → `audit_unlocked`. Build `CtlSecretMeta`, seal, check `reply_fits`. |
| `secret_rm` | Validate `name` (`validate_secret_name`). Under `with_session_unlocked`: shared mutation helper (`body.secret_rm(&name)` → `persist_body` → `audit_unlocked(SecretRm, socket: Some("admin:ctl"))`). Seal `CtlReply::SecretRm`, check `reply_fits`. |
| `inbox_list` | Under `with_session_unlocked`: call `list_inbox` (updated to return `(Vec<InboxListing>, bool /* truncated */)` when entries exceed `INBOX_LIST_LIMIT = 256`) and capture `vault_generation = st.generation`. For `Overwrites` rows, populate `existing_updated_unix`, `existing_rotations`, `existing_tag` (via `k_tag`), and `older_than_existing`. Drop `state`, seal with `reply_fits` shrink loop (setting `truncated = true` if shrunk). |
| `inbox_accept` | Enforce `entries.len() <= INBOX_LIST_LIMIT`, valid 16-hex IDs, no duplicate IDs, valid 64-hex digests. Under `with_session_unlocked`: check `st.generation == expected_vault_generation` (else `ErrorCode::InboxDigestMismatch`); pre-read and verify every `(id, digest)` + `open_inbox_item`; reject duplicate destination secret names within the `ctl` batch (`ErrorCode::InvalidRequest`, `ctl`-only); verify every entry's `expected_dest` against current `body.secret(&item.name)` (`Absent` requires `None`; `Present { updated_unix, rotations, tag }` requires matching `(existing.updated_unix, existing.rotations, secret_change_tag(...))` — else `ErrorCode::InboxDigestMismatch`). Then per item: skip if exists and `!overwrite`; else `secret_set`/`secret_rotate` → `persist_body` (publish → latch+scrub → `fsync_dir`) → `audit_unlocked(InboxAccept, argv: [id, name], socket: Some("admin:ctl"))` → unlink `.pvin`. Seal `CtlReply::InboxAccept`, check `reply_fits`. |
| `inbox_reject` | Validate 16-hex `id`. Under `with_session_unlocked`: unlink `inbox/<id>.pvin` (refuse missing with `inbox_entry_invalid`; symlinks unlinked, never followed) → `audit_unlocked(InboxReject, argv: [id], socket: Some("admin:ctl"))`. Does not touch `st.body` or `scrubber`. Seal `CtlReply::InboxReject`, check `reply_fits`. |

- **MAC'd error replies:** `ctl_fail` (`daemon/ctl.rs:421`) also enforces `reply_fits` (truncating `message` to 512 bytes if ever oversized) before closing the connection.

### 5. Frame & Line Budgets

| Constant | Location | Value | Purpose |
|---|---|---|---|
| `CTL_MAX_SECRETS_LIST` | `vault/src/ctl/wire.rs` | `4096` | Max items returned by `secret_list`. |
| `MAX_CTL_SEAL_LEN` | `vault/src/vault/inbox.rs` | `71_681` | Max raw bytes of a `PNAI` v2 envelope (`MAX_INBOX_FILE_LEN + 1`). |
| `MAX_SEALED_B64_LEN` | `vault/src/ctl/wire.rs` | `95_576` | Max Base64 length of `sealed_b64` (`ceil(71681/3)*4`). |
| `CTL_MAX_COMMAND_LINE` | `vault/src/ctl/ndjson.rs` | `262_144` | Raised from `65_536` (update test at `ctl/ndjson.rs:534`) so 64 KiB `value_hex` (`131_072` chars) + `vault_pub_armored` (~2.2 KiB) + JSON fits with headroom. |

*Outer frame check:* A 64 KiB secret produces ~67,247 B of `PNAI` v2 → 89,664 B inner Base64 → ~89,730 B JSON body → ~119,640 B outer `body_b64` → ~119,760 B `Control` frame, well under `MAX_FRAME_LEN = 1,048,576` (8.7× headroom).

---

## `ctl-client` NDJSON Extensions (`vault/src/ctl/ndjson.rs`, `client.rs`, `commands/ctl.rs`)

### CLI & Error Codes
- Add optional `--ek-pin <32 lowercase hex>` (`value_parser = parse_ek_pin_arg`) to `CtlClientArgs` (`vault/src/cli.rs:208`) and pass `Option<EkPin>` into `run_ctl_coordinator` (`ctl/client.rs:531`). Update `--control-only` help text (`cli.rs:200-203`) to mention `inbox_drop`.
- Keep `ErrorCode::ALL` unchanged (`58` total, `36` non-deny). Add client-only error constant `pub const EK_PIN_MISMATCH: &str = "ek_pin_mismatch"` in `ctl/ndjson.rs` (same pattern as `SESSION_EXPIRED`).
- Add `#[serde(default, skip_serializing_if = "Option::is_none")] pub ek_fingerprint: Option<String>` to `CtlClientEvent::Error` (`ctl/ndjson.rs:165`) and `ClientError::EkPinMismatch { ek_fingerprint: [u8; 16] }` (updating the exhaustive match in `policy_edit/client.rs:145` as well as `ctl/client.rs:456`).

### Stdin Zeroization & Bounded Queue (`vault/src/commands/ctl.rs`, `vault/src/ctl/client.rs`)
- `ctl/client.rs:552-567` already reads lines via `read_bounded_line` into a pre-sized `Zeroizing<Vec<u8>>` and zeroizes it, while `commands/ctl.rs:91` wraps `std::io::stdin()` in `std::io::BufReader` (and `std::io::Stdin` itself routes through stdlib's internal unzeroized 8 KiB buffer) and `ctl/client.rs:554` uses an unbounded `mpsc::channel`.
- In `commands/ctl.rs:91` (updating the comment at `:89-90`), clone fd 0 safely via `std::fs::File::from(std::io::stdin().as_fd().try_clone_to_owned()?)` (bypassing `std::io::Stdin`'s unzeroized buffer), wrap it in a tiny `ZeroizingBufReader<File>` holding a `Zeroizing<[u8; 8192]>` staging buffer (zeroed on refill/drop, implementing `BufRead`), and switch `ctl/client.rs:554` to `std::sync::mpsc::sync_channel(8)`.

### New `CtlClientCmd` variants (stdin)

```json
{"cmd":"secret_list"}
{"cmd":"secret_put","name":"github-token","value_hex":"<hex>","mode":"create","vault_pub_armored":"-----BEGIN ...-----"}
{"cmd":"secret_rm","name":"github-token"}
{"cmd":"inbox_drop","name":"github-token","value_hex":"<hex>","vault_pub_armored":"-----BEGIN ...-----"}
{"cmd":"inbox_list"}
{"cmd":"inbox_accept","entries":[{"id":"0123456789abcdef","digest":"...","expected_dest":{"state":"present","updated_unix":1700000000,"rotations":1,"tag":"a4f9c102"}}],"overwrite":true,"expected_vault_generation":42}
{"cmd":"inbox_reject","id":"0123456789abcdef"}
```

- `value_hex` uses `Zeroizing<String>` and is redacted in `Debug` (`"<redacted>"`).
- **Mode & pin enforcement:**
  - `inbox_drop` is allowed **only** in `ReadyAuth::None` (`plain_loop`, `RelayMode::ControlOnly`); rejected with `ErrorCode::InvalidRequest` (`COMMAND_NOT_ALLOWED`) in `ReadyAuth::Session`. **Requires `--ek-pin`** (if omitted, `ctl-client` emits `Error { code: "invalid_request", message: "inbox_drop requires --ek-pin" }` before sealing).
  - `secret_list`, `secret_put`, `secret_rm`, `inbox_list`, `inbox_accept`, `inbox_reject` are allowed **only** in `ReadyAuth::Session` (`session_loop`); rejected with `ErrorCode::InvalidRequest` (`COMMAND_NOT_ALLOWED`) in `ReadyAuth::None`.
  - `secret_put` **requires** `session_ek.is_some() || ek_pin.is_some()`; if neither is present, `ctl-client` emits `Error { code: "invalid_request", message: "secret_put requires a verified session EK or --ek-pin" }` without sealing.
- **Client-side crypto & validation in `ctl-client`:**
  - On `secret_list`: decode `vault_pub_armored` → `ek`; compute `computed_fp = ek_fingerprint(&ek)`; require `hex_lower(&computed_fp) == reply.ek_fingerprint` (else `protocol_error`). If `--ek-pin` is set and `computed_fp != pin`, emit `Error { code: "ek_pin_mismatch", ek_fingerprint: Some(hex_lower(&computed_fp)), ... }` and exit 1. Otherwise store `session_ek = Some(ek)` on `CtlSession` and emit `secret_list`.
  - On `secret_put`: verify `session_ek.is_some() || ek_pin.is_some()`; resolve `ek`: if `vault_pub_armored` is omitted or empty, use `session_ek` when present, else fail with `ErrorCode::InvalidRequest` (`"secret_put requires vault_pub_armored or a prior secret_list in this session"`); when `vault_pub_armored` is provided, decode it and require `ek_fingerprint(&ek)` matches `session_ek` if present and `--ek-pin` if set (emitting `ek_pin_mismatch` on pin mismatch); decode `value_hex` into `Zeroizing<Vec<u8>>`; seal via `seal_ctl_secret(&ek, &item, mode)` (`PNAI` v2); drop `item` immediately; send `CtlRequest::SecretPut { sealed_b64, mode }`.
  - On `inbox_drop`: require `--ek-pin`; decode `vault_pub_armored` → `ek`, verify `ek_fingerprint(&ek) == pin` (else `ek_pin_mismatch`); decode `value_hex` into `Zeroizing<Vec<u8>>`; seal via `seal_inbox_item(&ek, &item)` (`PNAI` v1); compute `expected_digest = hex_lower(blake3(&sealed).as_bytes())`; drop `item`; send `ClientMsg::CtlInboxDrop { sealed_b64 }`. On reply:
    - `DaemonMsg::CtlInboxDropOk { id, digest }`: validate `is_valid_inbox_filename(&format!("{id}.pvin"))` and `digest == expected_digest` (catches corruption/daemon bugs; else `protocol_error`), then emit `inbox_dropped`.
    - `DaemonMsg::Error { code: ProtocolViolation, message }` containing `"unknown variant"` → map to `ErrorCode::DaemonStaleBinary` (matching `ctl_auth_init` at `ctl/client.rs:143-148`).

### New `CtlClientEvent` variants (stdout)

```json
{"event":"secret_list","secrets":[...],"truncated":false,"ek_fingerprint":"0123...cdef","vault_pub_armored":"-----BEGIN ...-----","inbox_count":0}
{"event":"secret_put","item":{...},"created":true}
{"event":"secret_rm","name":"github-token"}
{"event":"inbox_dropped","id":"0123456789abcdef","digest":"..."}
{"event":"inbox_list","items":[...],"truncated":false,"vault_generation":42}
{"event":"inbox_accepted","imported":["..."],"skipped":[]}
{"event":"inbox_rejected","id":"0123456789abcdef"}
```

Update both golden fixture copies byte-for-byte: `vault/tests/fixtures/ctl-client.ndjson` and `macos/Tests/PvaultMenuBarTests/Fixtures/ctl-client.ndjson`.

---

## macOS App Design (`macos/Sources/PvaultMenuBar/`)

### 1. Ownership-Swapping Zeroing Secret Writer (`HelperProcess.swift`, `CtlClient.swift`)
- Keep `secret_put` and `inbox_drop` **out of `CtlClientCommand`** (never construct immutable Swift `String`s carrying `value_hex`).
- Add `CtlSecretPutLine` and `CtlInboxDropLine` byte builders that pre-size the output `[UInt8]` (`reserveCapacity`), encode `name`, `mode`, optional `vault_pub_armored`, and `value` directly into the output buffer (or explicitly `KeychainStore.zeroBytes` every intermediate UTF-8 and `EngineController.hexEncode` buffer in `defer`), ending in `\n`.
- Add `func sendSecretLine(_ bytes: inout [UInt8])` to the `CtlClientRunning` protocol (`CtlClient.swift:7-20`, implemented on `CtlClientRunner` and test fakes), and handle the new `CtlClientEvent` cases in `CtlModels.swift:84` and the exhaustive event switches in `VaultControl.swift:920` and `AuditViewer.swift:510`.
- Implement `NDJSONHelperProcess.writeSecretLine(_ bytes: inout [UInt8])` by moving ownership into a `@unchecked Sendable` zeroing box via `var moved: [UInt8] = []; swap(&moved, &bytes)` (avoiding Swift copy-on-write duplication), dispatching the box to `writeQueue`, writing with `helperPipeWriteAll`, and unconditionally calling `KeychainStore.zeroBytes(&box.bytes)` in `defer` (even if `stdinHandle` was already closed or the write fails).

### 2. Window, Cache, Pin & Touch ID Integration (`App.swift`, `Settings.swift`, `SettingsView.swift`, `PasswordPrompt.swift`, `PolicyModels.swift`, `PolicyEditor.swift`)
- **`SecureWindowKind` (`App.swift:17`):** add `case secrets`. Update `isRulesOnlySecureWindow` (`App.swift:214`) to `openSecureWindows.subtracting([.rules]).isEmpty` (and use the same pattern for Audit and Secrets; update `SecureWindowWipeTests.swift:202`).
- **`AppDelegate.applicationWillTerminate` (`App.swift:715`):** call `model?.secretsManager.shutdown()` alongside `policyEditor`, `vaultControl`, and `auditViewer`.
- **Footer (`PopoverView.swift`):** add **Secrets…** button next to **Rules…** and **Audit…** (gated by `model.canOpenPolicyEditor`).
- **Host EK pins & drop receipts (`Settings.swift`, `SettingsView.swift`):**
  - Store `hostVaultPubPins: [String: HostVaultPubPin]` (`ekFingerprint: String`, `vaultPubArmored: String`) and `localInboxDrops: [String: [LocalInboxDropReceipt]]` (`id`, `digest`, `name`, `createdUnix` — no secrets, capped at 64 per host) in `UserDefaults.standard`.
  - Keep `policyKdfPins` and `hostVaultPubPins` completely independent.
  - Rename **Settings → Forget host KDF pins** to **Forget host pins**; disable only when `policyKdfPins.isEmpty && hostVaultPubPins.isEmpty && localInboxDrops.isEmpty`; display count of unique hosts pinned across KDF and EK; clearing pins cancels any pending pin-save token and wipes `localInboxDrops`.
  - Update Touch ID / Keychain captions (`SettingsView.swift:48-56`) and password prompt notes (`PasswordPrompt.swift:121,124`) to include Secrets.
- **`PolicyClientErrorInfo` (`PolicyModels.swift:237`):** add `let ekFingerprint: String?` (`ek_fingerprint`).
- **Touch ID:** When `settings.requireTouchID` is ON, every `secret_list`, `secret_put`, `secret_rm`, `inbox_list`, `inbox_accept`, `inbox_reject`, **and** locked-vault `inbox_drop` requires Touch ID (matching `TouchIDGate.controlUnavailableMessage`).
- **Live sync into `Rules…` (`PolicyEditor.swift`, `PolicyModels.swift`):**
  - Add `LoadedPolicy.replacingSecrets(_ secrets: [String], truncated: Bool) -> LoadedPolicy` and `PolicyEditorModel.syncSecrets(_ secrets: [String], truncated: Bool, forHost target: String)`.
  - Invoked by `AppModel` only when `policyEditor` is already instantiated and loaded for the same `sshTarget`, triggered on `secret_list`, `secret_put`, `secret_rm`, and `inbox_accept` — updates `loaded.secrets` without touching unsaved tool drafts or triggering Touch ID. If `loaded.secretsTruncated` was true and a new secret is added, keep `secretsTruncated = true` until next full Rules reload.

### 3. Per-Operation Process Sequences & Error Handling (`SecretsModel.swift`)
Because `CtlClientEvent::Error` ends the helper and closes the daemon connection:
- **Open / Refresh (when vault unlocked):** single `ctl-client` process sends `init(pw)` (with `--ek-pin` if pinned) → `secret_list`; if `inbox_count > 0`, immediately sends `inbox_list` on the **same** session before closing stdin (one Touch ID, one SSH + Argon2id). Reconcile `localInboxDrops[sshTarget]` by `(id, digest)`:
  - When `secret_list` returns `inbox_count == 0` and `localInboxDrops[sshTarget]` is non-empty, prune all receipts for that host and display `"Drop of <name> was not found in host inbox"`.
  - When `inbox_list` completes with `truncated == false`, prune any receipt whose `(id, digest)` is absent from `inbox_list` and display the missing-drop notice; when `truncated == true`, retain unseen receipts rather than prematurely pruning them.
- **Open when known locked (`vaultControl.displayedLocked == true`):** do **not** auto-prompt Touch ID or password; show the locked-vault state directly (with **Drop to Sealed Inbox** if `hostVaultPubPins[sshTarget]` exists, plus **Unlock…** and **Load Secrets**).
- **Save / Rotate (unlocked):** single `ctl-client` process (passing `--ek-pin <pinned>` if pinned) sends `init(pw)` → `secret_list`, **waits for the `secret_list` event to arrive** (verifying live `session_ek` against `--ek-pin` and refreshing the pin before any plaintext enters the helper!), and only then calls `sendSecretLine` with `secret_put` (sealing to live `session_ek`, updating local list from `secret_put.item`).
- **Delete:** single process sends `init(pw)` → `secret_rm`.
- **Accept / Reject inbox item:** single process sends `init(pw)` (with `--ek-pin` if pinned) → `inbox_accept` / `inbox_reject` → `secret_list` (if `imported` non-empty) + `inbox_list` on the **same** session; on confirmed accept or reject, immediately prune that receipt from `localInboxDrops[sshTarget]`.
- **Locked drop:** single plain process (`init` without password, mandatory `--ek-pin <pinned>`) → `inbox_drop`.
- **Error mapping:**
  - `secret_exists`: keep form draft intact (never wipe the typed value!), show inline banner `"Secret already exists"` with an explicit **Switch to Rotate** button (handles truncated-list collisions cleanly).
  - `secret_missing`: keep draft, show inline notice.
  - `inbox_digest_mismatch`: show `"Inbox entry or target secret changed — refresh before accepting"` and trigger Refresh.
  - `inbox_full`: show `"Host inbox is full (64 items) — unlock and accept or reject pending items"`.
  - `ek_pin_mismatch`: show mismatch sheet displaying pinned vs. observed formatted `ek_fingerprint` (`XXXX-XXXX-…`) with **Cancel** and **Trust & Retry** (sets `trustedEkPinOverride = observed`, retries `secret_list` with `--ek-pin <observed>`, saves pin only on authenticated success).
  - `kdf_pin_mismatch`: existing KDF mismatch sheet (independent of EK pin).
  - `daemon_stale_binary` or `invalid_request` containing `"unknown or malformed control op"`: show `"Upgrade pvault and restart pvaultd on the host to use Secrets"`.
  - Transport / uncertain failure after sending a mutating command: **never auto-retry**; show `"Result uncertain (connection lost) — refresh to verify"` so rotations are never duplicated silently.
- **Cold-cache & lifecycle cleanup:** Clear form secret text, reset reveal toggle, cancel in-flight helpers, and clear `trustedEkPinOverride` on `windowClosed()`, `handleHostChanged()`, `shutdown()`, sleep, screen lock, Lock, and `cache.wipes` — even when `PasswordCache` is cold.

### 4. Write-Only UI & AppKit Input Hardening (`SecretsWindowView.swift`, `SecureSecretFields.swift`)
- All untrusted daemon strings (secret names, tool names, inbox fields, error messages) rendered via `DisplayEscaping.visible(...)` + `Text(verbatim:)`.
- **Top form card ("Add or Rotate Secret"):**
  - **Secret name field (`monospaced`):** live validation against `ValidationRulesStore.shared.rules` (`^[a-z0-9][a-z0-9._-]{0,63}$`) + 1-click **"Use `<normalized>`"** pill (`PolicyFormChecks.suggestSecretName`). When matching an existing secret in the list, shows amber badge **"Rotates existing · N rotations · tag `<tag>`"** and switches primary button **Save Secret** → **Rotate Secret**.
  - **Smart-paste single-line field (`PasteInterceptingSecureField`, `NSViewRepresentable` wrapping `NSSecureTextField`):** intercepts `paste(_:)` on the field editor *before* AppKit strips newlines. If pasted text ends with `\n`/`\r\n` only, strips trailing newlines and stays single-line; if it contains internal `\n`/`\r`, switches cleanly to multiline mode with the full text. Eye toggle reveals while typing (auto-resets to hidden on Save / Cancel).
  - **Hardened multiline field (`SecureMultilineField`, `NSViewRepresentable` wrapping `NSTextView`):**
    - `allowsUndo = false` (no plaintext retained in `NSUndoManager` / `⌘Z`).
    - Disables smart quotes, smart dashes, automatic text replacement, spell checking, grammar checking, and autocorrection.
    - Sets `writingToolsBehavior = .none` on macOS 15+.
    - Overrides `copy(_:)`, `cut(_:)`, `validRequestor(forSendType:returnType:)`, `menu(for:)`, drag-out (`writablePasteboardTypes`), and `accessibilityValue` while masked so neither clipboard, Services, context menu, drag-and-drop, nor Accessibility exposes the value.
    - While masked, renders bullets in the view's displayed storage (keeping raw text out of `NSTextView.textStorage` when hidden) and supports `⌘↵` submit.
  - **Whitespace & byte-length checks:**
    - Leading/trailing whitespace detector shows amber hint + 1-click **Trim spaces** button (never trims silently).
    - Rejects NUL (`\0`) bytes (matching `vault/src/vault/store.rs:205`) and enforces `secretValueMinLen` (8) .. `secretValueMaxLen` (65,536) UTF-8 bytes.
  - **Post-save feedback banner:**
    - Unlocked save/rotate: `"Saved github-token · tag a4f9c102"` + 1-click **Copy `secret:github-token`** chip.
    - Locked drop: `"Sent github-token to Sealed Inbox (unverified until unlocked)"` + 1-click **Copy `secret:github-token`** chip.
- **Pending Sealed Inbox section (unlocked, when `inboxItems` non-empty):**
  - Shows truncation warning if `inboxTruncated == true`.
  - Each row shows `id`, `digest[0..16]`, `name`, `value_len`, `created_unix`, status badge (`NEW`, `OVERWRITES`, `CORRUPT`, `EK_MISMATCH`), origin badge (**From this Mac** if `(id, digest)` matches an active receipt in `localInboxDrops`, else **External / unverified**), and **Older than current** amber badge when `older_than_existing == true`.
  - `CORRUPT` and `EK_MISMATCH`: **Accept** disabled; **Reject** only.
  - `NEW` matching an active receipt: sends `expected_dest: .absent`, `overwrite: false`; explicit confirmation still required for **External / unverified** rows.
  - `OVERWRITES`: always requires confirmation and sends `overwrite: true` + `expected_dest: .present(updatedUnix, rotations, tag)`.
- **Saved Secrets list:**
  - Filter field appears automatically when `secrets.count >= 3`.
  - Clickable monospace name copies `secret:<name>` (verified `NSPasteboard.setString`) with brief `"Copied"` badge.
  - Metadata: `tag <8-hex>` · `multiline` pill · `N rotations` · relative updated time · advisory `"Global policy"` tool pills (`referenced_by_tools`, noting project manifests may also reference the secret).
  - **Rotate** button pre-fills name and focuses empty value input.
  - **Delete** button uses 2-step inline arm ("Confirm Delete", auto-disarms after 3.5s or `Esc`), showing affected global-policy tools when `referenced_by_tools` is non-empty.

---

## Testing & Verification Plan

1. **Rust unit & wire tests (`vault/`):**
   - `vault/inbox.rs`: `PNAI` v2 round-trip, v1-vs-v2 cross-rejection (`open_inbox_item` refuses v2; `open_ctl_sealed_secret` refuses v1 and mode mismatch), `validate_inbox_v1_bytes` checks.
   - `ctl/wire.rs`: round-trip & `deny_unknown_fields` (including nested `CtlSecretMeta`, `CtlInboxEntryView`, `CtlInboxAcceptEntry`, `CtlInboxDestExpectation`), `secret_change_tag` known-answer vector & subkey domain separation from `AUDIT_MAC_PREFIX`, `MAX_SEALED_B64_LEN` boundary, `EkPin` / `parse_ek_pin` strict 32-lowercase-hex parsing.
   - `ctl/ndjson.rs`: golden fixture `vault/tests/fixtures/ctl-client.ndjson` extended with every new command/event; `CTL_MAX_COMMAND_LINE == 262_144` test; `Debug` redacts `value_hex`; `ek_fingerprint` on `Error` event.
   - `daemon/mod.rs` / `daemon/ctl.rs` & integration tests (`vault/tests/`):
     - `persist_body` post-rename `fsync_dir` failure test: verifies latched `st.body` and `st.scrubber` already reflect the published file even when `fsync_dir` returns an error.
     - `secret_put` create/rotate happy paths, `secret_exists` / `secret_missing`, v1 blob rejected on `secret_put`, v2 blob rejected on `ctl_inbox_drop`, scrubber immediately redacts rotated secret, audit entries carry `socket: "admin:ctl"`.
     - `secret_list` returns `st.ek`-derived `vault_pub_armored` & 32-hex `ek_fingerprint`, `tag`, `multiline`, `referenced_by_tools`, `inbox_count`, sorted deterministically, truncates safely under `MAX_FRAME_LEN`.
     - `secret_rm` removes secret, updates scrubber, audits `SecretRm`.
     - `ctl_inbox_drop` works while locked (validating against `vault.pv` header `ek`, not `vault.pub`), returns bare 16-hex `id` (`filename.strip_suffix(".pvin")`), deduplicates identical pending digest even when 64 items are present, enforces `INBOX_SEAL_LIMIT` for new items, rejects inside `pe`/`ctl` sessions (`protocol_violation`), maps unknown variant on stale daemon to `daemon_stale_binary`.
     - `inbox_list` (with `truncated`, `existing_*`, `older_than_existing`), `inbox_accept` (exact `Absent` and `Present { updated_unix, rotations, tag }` checks catching same-second rotations & concurrent creations/deletions, duplicate destination name rejection, CLI `pvault inbox accept --overwrite` still passing with `ctl_expectations = None`, partial-failure scrubber preservation), `inbox_reject` (does not alter body/scrubber).
     - Negative security tests: `secret_get` / `SecretIn` / `SecretOut` rejected; `secret_put` without `session_ek` or `--ek-pin` rejected (`invalid_request`); `inbox_drop` rejected in `Session` mode and without `--ek-pin` (`invalid_request`); `ek_pin_mismatch` emits observed `ek_fingerprint` and refuses to seal; client detects tampered `CtlInboxDropOk.digest` and mismatched `(ek_fingerprint, vault_pub_armored)`.
   - `commands/uninstall.rs`: update `.pvin` test fixture and verify `.pvin` purge.
2. **Swift unit tests (`macos/Tests/PvaultMenuBarTests/`):**
   - Decode updated `Fixtures/ctl-client.ndjson` (byte-identical copy of Rust golden fixture).
   - `SecretsFormTests`: smart paste (trailing `\n` strip vs internal `\n` → multiline), whitespace detector + trim, NUL rejection, min/max byte validation, name normalization, `create` vs `rotate` switching.
   - `SecretsModelTests`: `ek` pin saved ONLY from authenticated `secret_list` (independent of KDF pins), Save/Rotate runs `secret_list` → `secret_put` (even after Forget host pins), `ek_pin_mismatch` Trust & Retry passes `--ek-pin <observed>`, locked-on-open UX without premature Touch ID, locked-vault `inbox_drop` unverified receipt + missing-receipt detection + pruning on accept/reject + origin matching + `older_than_existing` / `ek_mismatch` / `corrupt` handling, `secret_exists` draft preservation, `SecureWindowKind.secrets` + `isRulesOnlySecureWindow` (`SecureWindowWipeTests.swift`) cache wipe rules, cold-cache form cleanup, `PolicyEditorModel.syncSecrets` preserves unsaved drafts, `writeSecretLine` swap+zero, `Copy secret:<name>` clipboard verification.
   - Manual macOS runtime audit on `SecureMultilineField` (Accessibility Inspector, `⌘Z` undo, pasteboard, drag-out, context menu, Services).
3. **Full verification:**
   - `cargo fmt --all -- --check`
   - `cargo clippy --workspace --all-targets --all-features -- -D warnings`
   - `CC=/bin/false cargo build -p pentimento-agent-vault`
   - `cargo test -p pentimento-agent-vault --features insecure-test-kdf`
   - `swift test --package-path macos` (on macOS)

---

## Phased Implementation Order

1. **Phase 1 (Rust crypto, wire & daemon):** Fix `.pvin` in `uninstall.rs`/`cli.rs`, add `PNAI` v2 + `validate_inbox_v1_bytes` in `inbox.rs`, split publish-vs-fsync in `persist_body`, add `CtlInboxDrop` + strict `CtlRequest`/`CtlReply` ops + `secret_change_tag` subkey in `ctl/wire.rs`, extract shared mutation/inbox helpers in `daemon/admin.rs`, wire `daemon/ctl.rs` & session guards + full integration tests.
2. **Phase 2 (Rust `ctl-client`):** Add `--ek-pin` (`EkPin`), `ZeroizingBufReader` over raw stdin + `sync_channel(8)`, `CTL_MAX_COMMAND_LINE = 262_144`, `EK_PIN_MISMATCH` + `Error.ek_fingerprint` (+ `policy_edit/client.rs` arm), local `PNAI` v1/v2 sealing & strict EK/digest verification, golden NDJSON fixtures + integration tests.
3. **Phase 3 (macOS model, pins & zeroing writer):** Add `NDJSONHelperProcess.writeSecretLine` (swap+zero), `CtlClientRunning.sendSecretLine`, `CtlSecretPutLine`/`CtlInboxDropLine`, `HostVaultPubPin` & `LocalInboxDropReceipt` in `Settings.swift`, `SecureWindowKind.secrets` + `isRulesOnlySecureWindow` + `applicationWillTerminate` in `App.swift`, `PolicyEditorModel.syncSecrets`, `SecretsModel.swift` + Swift unit tests.
4. **Phase 4 (macOS UI & docs):** Build `PasteInterceptingSecureField`, hardened `SecureMultilineField`, `SecretsWindowView.swift`, wire **Secrets…** in `PopoverView.swift`, update `SettingsView.swift`, `PasswordPrompt.swift`, and `README.md`.
