//! Control sessions on `admin.sock`: the `PNAVCTRL` mutual authentication
//! (`ctl_auth_init` / `ctl_auth_response`), the `ctl_unlock` path over a
//! locked-issued challenge, the scope guard for an active session and the
//! MAC'd, sequenced `ctl` operations (`ping`, `status`, `extend_ttl`,
//! `audit_tail`, `audit_verify`).
//!
//! Neither a control session nor `ctl_unlock` sets
//! [`AdminConn::authenticated`]. Once a session is open, every operation
//! failure is answered with a MAC'd `{"op":"error",…}` reply and the
//! connection closes; framing failures (seq, Base64, MAC) are plain
//! `protocol_violation` errors.
//!
//! Lock order: `state` → `rate_limiter` → `audit` and `state` →
//! `approvals`. `rate_limited()` is only called with no `state` held,
//! `notify_ttl()` runs after `state` is released, `audit_tail` reads under
//! `audit` alone and `audit_verify` holds `state` → `audit` for the scan.

use std::collections::HashMap;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use pentimento_core::crypto::keyfile::encode_public_key_armored;
use pentimento_core::crypto::pqc::ek_fingerprint;
use zeroize::Zeroizing;

use super::admin::{
    auth_fields, clamp_ttl, latched_dk, status_view, with_unlocked, AdminConn, Flow, UnlockFlavor,
    CTL_AUDIT_SOCKET,
};
use super::policy_edit::{check_epoch, reply_fits};
use super::{
    accepted_policy, audit_unlocked, key32, lock_ignore_poison, lock_state, DaemonShared,
    LockReason, UnlockedState, VaultState,
};
use crate::audit::{
    tail_raw, truncate_at_char_boundary, verify_audit, AuditEvent, RawTail, VerifyReport,
};
use crate::ctl::wire::{
    ctl_client_mac, ctl_server_mac, ctl_session_key, open_ctl_request, seal_ctl_reply,
    secret_change_tag, CtlInboxAcceptEntry, CtlInboxDestExpectation, CtlInboxEntryView, CtlReply,
    CtlRequest, CtlSecretMeta, SecretPutMode, CTL_AUDIT_LINES_BUDGET, CTL_AUDIT_LINE_MAX,
    CTL_MAX_AUDIT_TAIL, CTL_MAX_SECRETS_LIST, CTL_VERIFY_ERROR_MAX, CTL_VERIFY_ITEM_MAX,
    CTL_VERIFY_LIST_MAX, MAX_SEALED_B64_LEN,
};
use crate::ipc::frame::{write_control, MAX_FRAME_LEN};
use crate::ipc::proto::{ClientMsg, DaemonMsg, InboxAcceptEntry};
use crate::paths::ensure_dir_0700;
use crate::policy::schema::EnvValue;
use crate::policy::sign::ParsedPolicy;
use crate::vault::format::{macs_equal, parse_header, read_vault_file};
use crate::vault::inbox::{
    count_inbox_entries, is_valid_inbox_filename, list_inbox_with_truncated, new_inbox_filename,
    open_ctl_sealed_secret, read_inbox_file, validate_inbox_v1_bytes, InboxStatus,
    CTL_SEAL_MODE_CREATE, CTL_SEAL_MODE_ROTATE, INBOX_SEAL_LIMIT, MAX_INBOX_FILE_LEN,
};
use crate::vault::store::{validate_secret_name, SecretEntry, VaultBody, SCOPE_GLOBAL};
use crate::{fs_io, hex_decode, hex_lower, now_unix, random_array, ErrorCode, PvError, PvResult};

/// A pending `ctl_auth_init` challenge.
pub(crate) struct CtlChallengeState {
    pub(crate) nonce_s: [u8; 32],
    /// [`super::UnlockedState::unlock_epoch`] when issued; `None` means it
    /// was issued while locked (usable by `ctl_unlock` only).
    pub(crate) unlock_epoch: Option<u64>,
}

/// An authenticated control session on one admin connection.
pub(crate) struct CtlSession {
    k_sess: Zeroizing<[u8; 32]>,
    /// The `seq` the next request must carry (`1` after authentication).
    next_seq: u64,
    /// [`super::UnlockedState::unlock_epoch`] at authentication.
    unlock_epoch: u64,
}

/// The result of a `ctl_auth_response` under the `state` lock.
enum CtlAuthOutcome {
    /// The session and the `PNAVCTRL-S` server MAC.
    Opened(CtlSession, [u8; 32]),
    RateLimited(u64),
}

fn err(code: ErrorCode, message: &str) -> PvError {
    PvError::new(code, message)
}

fn too_large() -> PvError {
    err(
        ErrorCode::ProtocolError,
        "control reply exceeds the frame limit",
    )
}

fn ensure_reply_fits(sealed: DaemonMsg, max_frame_len: usize) -> PvResult<DaemonMsg> {
    if reply_fits(&sealed, max_frame_len)? {
        Ok(sealed)
    } else {
        Err(too_large())
    }
}

/// Builds a map from secret name to sorted global-policy tool names that
/// reference `secret:<name>` in `[tools.<tool>.env]`.
fn secret_tool_refs(st: &UnlockedState) -> HashMap<String, Vec<String>> {
    let mut refs: HashMap<String, Vec<String>> = HashMap::new();
    let Some(policy) = accepted_policy(st, SCOPE_GLOBAL) else {
        return refs;
    };
    let ParsedPolicy::Global(global) = policy.as_ref() else {
        return refs;
    };
    for (tool_name, rule) in &global.tools {
        for env_val in rule.env.values() {
            if let EnvValue::Secret(secret_name) = env_val {
                let list = refs.entry(secret_name.clone()).or_default();
                if list.last().is_none_or(|last| last != tool_name) {
                    list.push(tool_name.clone());
                }
            }
        }
    }
    refs
}

fn build_secret_meta(
    entry: &SecretEntry,
    audit_key: &[u8; 32],
    refs: &HashMap<String, Vec<String>>,
) -> CtlSecretMeta {
    let bytes = entry.value.as_slice();
    CtlSecretMeta {
        name: entry.name.clone(),
        created_unix: entry.created_unix,
        updated_unix: entry.updated_unix,
        rotations: entry.rotations,
        multiline: bytes.contains(&b'\n') || bytes.contains(&b'\r'),
        tag: secret_change_tag(audit_key, &entry.name, bytes),
        referenced_by_tools: refs.get(&entry.name).cloned().unwrap_or_default(),
    }
}

/// Seals a `secret_list` reply within `max_frame_len`, capping at
/// [`CTL_MAX_SECRETS_LIST`] and dropping trailing entries (with `truncated =
/// true`) if the sealed frame would otherwise exceed the limit.
pub(crate) fn seal_secret_list(
    k_sess: &[u8; 32],
    seq: u64,
    mut secrets: Vec<CtlSecretMeta>,
    ek_fingerprint: String,
    vault_pub_armored: String,
    inbox_count: usize,
    max_frame_len: usize,
) -> PvResult<DaemonMsg> {
    let mut truncated = false;
    if secrets.len() > CTL_MAX_SECRETS_LIST {
        secrets.truncate(CTL_MAX_SECRETS_LIST);
        truncated = true;
    }
    loop {
        let reply = CtlReply::SecretList {
            secrets,
            truncated,
            ek_fingerprint: ek_fingerprint.clone(),
            vault_pub_armored: vault_pub_armored.clone(),
            inbox_count,
        };
        let sealed = seal_ctl_reply(k_sess, seq, &reply)?;
        if reply_fits(&sealed, max_frame_len)? {
            return Ok(sealed);
        }
        let CtlReply::SecretList { secrets: s, .. } = reply else {
            return Err(too_large());
        };
        secrets = s;
        if secrets.is_empty() {
            return Err(too_large());
        }
        let k = (secrets.len() / 10).max(1);
        secrets.truncate(secrets.len().saturating_sub(k));
        truncated = true;
    }
}

/// Seals an `inbox_list` reply within `max_frame_len`, dropping trailing items
/// (with `truncated = true`) if needed.
pub(crate) fn seal_inbox_list(
    k_sess: &[u8; 32],
    seq: u64,
    mut items: Vec<CtlInboxEntryView>,
    mut truncated: bool,
    vault_generation: u64,
    max_frame_len: usize,
) -> PvResult<DaemonMsg> {
    loop {
        let reply = CtlReply::InboxList {
            items,
            truncated,
            vault_generation,
        };
        let sealed = seal_ctl_reply(k_sess, seq, &reply)?;
        if reply_fits(&sealed, max_frame_len)? {
            return Ok(sealed);
        }
        let CtlReply::InboxList { items: it, .. } = reply else {
            return Err(too_large());
        };
        items = it;
        if items.is_empty() {
            return Err(too_large());
        }
        let k = (items.len() / 10).max(1);
        items.truncate(items.len().saturating_sub(k));
        truncated = true;
    }
}

/// Seals an `audit_tail` reply that fits in one frame of `max_frame_len`.
///
/// While the sealed reply does not fit, the oldest `k = max(len / 10, 1)`
/// lines are dropped, `cut` is remapped (dropped indices removed) and
/// `truncated` is set. An empty reply that still does not fit is
/// `protocol_error`, so the loop always terminates.
pub(crate) fn seal_audit_tail(
    k_sess: &[u8; 32],
    seq: u64,
    tail: RawTail,
    requested: usize,
    max_frame_len: usize,
) -> PvResult<DaemonMsg> {
    let RawTail {
        mut lines,
        mut cut,
        mut truncated,
    } = tail;
    loop {
        let reply = CtlReply::AuditTail {
            lines,
            cut,
            requested,
            truncated,
        };
        let sealed = seal_ctl_reply(k_sess, seq, &reply)?;
        if reply_fits(&sealed, max_frame_len)? {
            return Ok(sealed);
        }
        let CtlReply::AuditTail {
            lines: l, cut: c, ..
        } = reply
        else {
            return Err(too_large());
        };
        (lines, cut) = (l, c);
        if lines.is_empty() {
            return Err(too_large());
        }
        let k = (lines.len() / 10).max(1);
        lines.drain(..k);
        cut = cut.into_iter().filter_map(|i| i.checked_sub(k)).collect();
        truncated = true;
    }
}

/// Keeps at most [`CTL_VERIFY_LIST_MAX`] entries, each cut to
/// [`CTL_VERIFY_ITEM_MAX`] bytes on a char boundary. The flag is `true` if
/// an entry was dropped or cut.
pub(crate) fn cap_verify_list(items: Vec<String>) -> (Vec<String>, bool) {
    let mut truncated = items.len() > CTL_VERIFY_LIST_MAX;
    let mut out = Vec::with_capacity(items.len().min(CTL_VERIFY_LIST_MAX));
    for mut item in items.into_iter().take(CTL_VERIFY_LIST_MAX) {
        truncated |= truncate_at_char_boundary(&mut item, CTL_VERIFY_ITEM_MAX);
        out.push(item);
    }
    (out, truncated)
}

/// Seals an `audit_verify` reply with capped lists and `error`. If it does
/// not fit in `max_frame_len`, both lists are emptied (both flags set); if
/// it still does not fit, `protocol_error`.
pub(crate) fn seal_audit_verify(
    k_sess: &[u8; 32],
    seq: u64,
    report: VerifyReport,
    max_frame_len: usize,
) -> PvResult<DaemonMsg> {
    let VerifyReport {
        ok,
        files,
        entries,
        checkpoints,
        info,
        warnings,
        error,
    } = report;
    let error = error.map(|mut e| {
        truncate_at_char_boundary(&mut e, CTL_VERIFY_ERROR_MAX);
        e
    });
    let (info, info_truncated) = cap_verify_list(info);
    let (warnings, warnings_truncated) = cap_verify_list(warnings);
    let reply = |info, warnings, info_truncated, warnings_truncated| CtlReply::AuditVerify {
        ok,
        files,
        entries,
        checkpoints,
        info,
        warnings,
        error: error.clone(),
        info_truncated,
        warnings_truncated,
    };
    let sealed = seal_ctl_reply(
        k_sess,
        seq,
        &reply(info, warnings, info_truncated, warnings_truncated),
    )?;
    if reply_fits(&sealed, max_frame_len)? {
        return Ok(sealed);
    }
    let sealed = seal_ctl_reply(k_sess, seq, &reply(Vec::new(), Vec::new(), true, true))?;
    if reply_fits(&sealed, max_frame_len)? {
        Ok(sealed)
    } else {
        Err(too_large())
    }
}

impl AdminConn<'_> {
    /// Dispatch while a control session is active: only `ctl` is served.
    pub(crate) fn ctl_session_dispatch(
        &mut self,
        w: &mut UnixStream,
        msg: ClientMsg,
    ) -> PvResult<Flow> {
        match msg {
            ClientMsg::Ctl { seq, body_b64, mac } => {
                if !self.shared.audit_ok() {
                    return Err(err(ErrorCode::AuditUnavailable, "audit log unavailable"));
                }
                self.ctl_op(w, seq, &body_b64, &mac)
            }
            ClientMsg::Status
            | ClientMsg::Lock
            | ClientMsg::Stop
            | ClientMsg::AuthInit
            | ClientMsg::AuthResponse { .. }
            | ClientMsg::AuthUnlock { .. }
            | ClientMsg::PolicyEditAuthInit
            | ClientMsg::PolicyEditAuthResponse { .. }
            | ClientMsg::PolicyEdit { .. }
            | ClientMsg::CtlAuthInit
            | ClientMsg::CtlAuthResponse { .. }
            | ClientMsg::CtlUnlock { .. }
            | ClientMsg::CtlInboxDrop { .. } => Err(err(
                ErrorCode::ProtocolViolation,
                "request not allowed in a control session",
            )),
            _ => Err(err(
                ErrorCode::AuthFailed,
                "not allowed in a control session",
            )),
        }
    }

    /// `ctl_auth_init`: a challenge bound to the current unlock, or (while
    /// locked) to the `vault.pv` header for `ctl_unlock`.
    pub(crate) fn ctl_auth_init(&mut self, w: &mut UnixStream) -> PvResult<Flow> {
        if self.authenticated {
            return Err(err(ErrorCode::InvalidRequest, "already authenticated"));
        }
        if let Err(retry_after_secs) = self.rate_check() {
            return self.rate_limited(w, retry_after_secs);
        }
        let nonce_s: [u8; 32] = random_array()?;
        let shared = self.shared;
        let unlocked = {
            let mut guard = lock_ignore_poison(&shared.state);
            let expired = matches!(
                &*guard,
                VaultState::Unlocked(st) if st.deadline <= Instant::now()
            );
            if expired {
                // The TTL timer has not fired yet: lock now, so the client
                // is told `locked` rather than racing into `vault_locked`.
                let old = lock_state(shared, &mut guard, LockReason::TtlExpired);
                drop(guard);
                drop(old);
                None
            } else {
                match &*guard {
                    // Never consult the file while unlocked: a swapped-in
                    // vault must not change which password authenticates.
                    VaultState::Unlocked(st) => {
                        Some((st.salt, st.kdf_id.as_byte(), st.unlock_epoch))
                    }
                    VaultState::Locked => None,
                }
            }
        };
        let (salt, kdf_id, unlock_epoch, locked) = match unlocked {
            Some((salt, kdf_id, epoch)) => (salt, kdf_id, Some(epoch), false),
            None => {
                let bytes = read_vault_file(&shared.paths.vault_pv())?;
                let hdr = parse_header(&bytes)?;
                (hdr.salt, hdr.kdf_id.as_byte(), None, true)
            }
        };
        self.pending_ctl_challenge = Some(CtlChallengeState {
            nonce_s,
            unlock_epoch,
        });
        write_control(
            w,
            &DaemonMsg::CtlChallenge {
                nonce_s: hex_lower(&nonce_s),
                salt: hex_lower(&salt),
                kdf_id,
                locked,
            },
        )?;
        Ok(Flow::Continue)
    }

    /// `ctl_auth_response`: verifies the `PNAVCTRL-C` MAC and opens the
    /// session.
    pub(crate) fn ctl_auth_response(
        &mut self,
        w: &mut UnixStream,
        nonce_c: &str,
        client_mac: &str,
    ) -> PvResult<Flow> {
        if self.authenticated {
            return Err(err(ErrorCode::InvalidRequest, "already authenticated"));
        }
        let ch = self
            .pending_ctl_challenge
            .take()
            .ok_or_else(|| err(ErrorCode::InvalidRequest, "no pending control challenge"))?;
        let Some(ch_epoch) = ch.unlock_epoch else {
            return Err(err(ErrorCode::VaultLocked, "vault is locked"));
        };
        let nonce_s = ch.nonce_s;
        let nonce_c = hex_decode::<32>(nonce_c)?;
        let mac = hex_decode::<32>(client_mac)?;
        if let Err(retry_after_secs) = self.rate_check() {
            return self.rate_limited(w, retry_after_secs);
        }
        let shared = self.shared;
        let this = &*self;
        let outcome = with_unlocked(shared, |st| {
            // Re-check under `state` so parallel pre-opened bursts serialize
            // with `record_failure` (lock order: state -> rate_limiter -> audit).
            if let Err(retry) = this.rate_check() {
                audit_unlocked(
                    shared,
                    st,
                    AuditEvent::AdminAuth,
                    &auth_fields(Some(ErrorCode::RateLimited)),
                )?;
                return Ok(CtlAuthOutcome::RateLimited(retry));
            }
            check_epoch(st, ch_epoch)?;
            let k_auth = key32(&st.k_auth)?;
            if !macs_equal(&mac, &ctl_client_mac(&k_auth, &nonce_s, &nonce_c)) {
                this.record_failure();
                let _ = audit_unlocked(
                    shared,
                    st,
                    AuditEvent::CtlAuth,
                    &auth_fields(Some(ErrorCode::AuthFailed)),
                );
                return Err(err(ErrorCode::AuthFailed, "control authentication failed"));
            }
            // Fail closed: no session without its audit entry.
            audit_unlocked(shared, st, AuditEvent::CtlAuth, &auth_fields(None))?;
            this.record_success();
            let session = CtlSession {
                k_sess: ctl_session_key(&k_auth, &nonce_s, &nonce_c),
                next_seq: 1,
                unlock_epoch: st.unlock_epoch,
            };
            Ok(CtlAuthOutcome::Opened(
                session,
                ctl_server_mac(&k_auth, &nonce_s, &nonce_c),
            ))
        })?;
        match outcome {
            CtlAuthOutcome::RateLimited(retry_after_secs) => {
                write_control(w, &DaemonMsg::RateLimited { retry_after_secs })?;
                Ok(Flow::Close)
            }
            CtlAuthOutcome::Opened(session, server_mac) => {
                self.ctl = Some(session);
                write_control(
                    w,
                    &DaemonMsg::CtlAuthOk {
                        server_mac: hex_lower(&server_mac),
                    },
                )?;
                Ok(Flow::Continue)
            }
        }
    }

    /// `ctl_unlock` + `RootKey`: unlocks over a locked-issued challenge with
    /// the `PNAVCTRL-U` MAC. The connection stays unauthenticated, with no
    /// session.
    pub(crate) fn ctl_unlock(
        &mut self,
        w: &mut UnixStream,
        nonce_c: &str,
        client_mac: &str,
        ttl_secs: u64,
    ) -> PvResult<Flow> {
        // Before reading the `RootKey` frame: an authenticated connection
        // never waits for one.
        if self.authenticated {
            return Err(err(ErrorCode::InvalidRequest, "already authenticated"));
        }
        let root = self.root_frame()?;
        let ch = self
            .pending_ctl_challenge
            .take()
            .ok_or_else(|| err(ErrorCode::InvalidRequest, "no pending control challenge"))?;
        if ch.unlock_epoch.is_some() {
            return Err(err(
                ErrorCode::InvalidRequest,
                "challenge was issued while unlocked",
            ));
        }
        let nonce_c = hex_decode::<32>(nonce_c)?;
        let mac = hex_decode::<32>(client_mac)?;
        let Some(done) = self.unlock_with_root(
            w,
            root,
            ch.nonce_s,
            nonce_c,
            mac,
            ttl_secs,
            UnlockFlavor::Ctl,
        )?
        else {
            return Ok(Flow::Close);
        };
        self.record_success();
        write_control(
            w,
            &DaemonMsg::CtlUnlockOk {
                server_mac: hex_lower(&done.server_mac),
                ttl_secs: done.ttl_secs,
            },
        )?;
        Ok(Flow::Continue)
    }

    /// `ctl_inbox_drop`: unauthenticated write-only drop of a `PNAI` v1 blob
    /// into `inbox/<id>.pvin`, available while the vault is locked or unlocked.
    pub(crate) fn ctl_inbox_drop(
        &mut self,
        w: &mut UnixStream,
        sealed_b64: &str,
    ) -> PvResult<Flow> {
        if self.authenticated {
            return Err(err(ErrorCode::InvalidRequest, "already authenticated"));
        }
        if sealed_b64.len() > MAX_SEALED_B64_LEN {
            return Err(err(
                ErrorCode::InvalidRequest,
                "sealed inbox payload too large",
            ));
        }
        let bytes = STANDARD
            .decode(sealed_b64)
            .map_err(|_| err(ErrorCode::InboxEntryInvalid, "invalid base64 inbox payload"))?;
        if bytes.len() > MAX_INBOX_FILE_LEN {
            return Err(err(
                ErrorCode::InboxEntryInvalid,
                "inbox entry exceeds size limit",
            ));
        }
        let shared = self.shared;
        let expected_ek_fp = {
            let mut guard = lock_ignore_poison(&shared.state);
            let expired = matches!(
                &*guard,
                VaultState::Unlocked(st) if st.deadline <= Instant::now()
            );
            if expired {
                let old = lock_state(shared, &mut guard, LockReason::TtlExpired);
                drop(guard);
                drop(old);
                None
            } else {
                match &*guard {
                    VaultState::Unlocked(st) => Some(ek_fingerprint(&st.ek)),
                    VaultState::Locked => None,
                }
            }
        };
        let expected_ek_fp = match expected_ek_fp {
            Some(fp) => fp,
            None => {
                let vault_bytes = read_vault_file(&shared.paths.vault_pv())?;
                let hdr = parse_header(&vault_bytes)?;
                ek_fingerprint(&hdr.ek)
            }
        };
        validate_inbox_v1_bytes(&bytes, &expected_ek_fp)?;
        let digest = blake3::hash(&bytes);
        let digest_hex = hex_lower(digest.as_bytes());

        // Serialized independently of `state` (never nested with `state`).
        let id = {
            let _guard = lock_ignore_poison(&shared.inbox_drop_lock);
            let inbox_dir = shared.paths.inbox_dir();
            ensure_dir_0700(&inbox_dir)?;
            let mut valid_count = 0usize;
            let mut duplicate_id: Option<String> = None;
            for entry in std::fs::read_dir(&inbox_dir)? {
                let entry = entry?;
                let fname = entry.file_name();
                let Some(name_str) = fname.to_str().filter(|n| is_valid_inbox_filename(n)) else {
                    continue;
                };
                valid_count += 1;
                if let Some(stem) = name_str.strip_suffix(".pvin") {
                    if let Ok((_, existing_digest)) = read_inbox_file(&inbox_dir, stem) {
                        if existing_digest == *digest.as_bytes() {
                            duplicate_id = Some(stem.to_owned());
                            break;
                        }
                    }
                }
            }
            if let Some(existing_id) = duplicate_id {
                existing_id
            } else {
                if valid_count >= INBOX_SEAL_LIMIT {
                    return Err(PvError::new(
                        ErrorCode::InboxFull,
                        format!("sealed inbox is full ({INBOX_SEAL_LIMIT} entries)"),
                    ));
                }
                let filename = new_inbox_filename()?;
                let id = filename
                    .strip_suffix(".pvin")
                    .ok_or_else(|| err(ErrorCode::IoError, "invalid generated inbox filename"))?
                    .to_owned();
                fs_io::write_atomic(&inbox_dir.join(&filename), &bytes, 0o600, false)?;
                id
            }
        };

        write_control(
            w,
            &DaemonMsg::CtlInboxDropOk {
                id,
                digest: digest_hex,
            },
        )?;
        Ok(Flow::Continue)
    }

    fn ctl_session(&mut self) -> PvResult<&mut CtlSession> {
        self.ctl
            .as_mut()
            .ok_or_else(|| err(ErrorCode::InvalidRequest, "no control session"))
    }

    /// Sends `e` as a MAC'd `{"op":"error",…}` reply for `seq` and closes.
    fn ctl_fail(&mut self, w: &mut UnixStream, seq: u64, mut e: PvError) -> PvResult<Flow> {
        let session = self.ctl_session()?;
        let reply = seal_ctl_reply(
            &session.k_sess,
            seq,
            &CtlReply::Error {
                code: e.code,
                message: e.message.clone(),
            },
        )?;
        let reply = if reply_fits(&reply, MAX_FRAME_LEN)? {
            reply
        } else {
            truncate_at_char_boundary(&mut e.message, 512);
            let fallback = seal_ctl_reply(
                &session.k_sess,
                seq,
                &CtlReply::Error {
                    code: e.code,
                    message: e.message,
                },
            )?;
            ensure_reply_fits(fallback, MAX_FRAME_LEN)?
        };
        write_control(w, &reply)?;
        Ok(Flow::Close)
    }

    /// One `ctl` request: authenticate, sequence, parse, run.
    fn ctl_op(
        &mut self,
        w: &mut UnixStream,
        seq: u64,
        body_b64: &str,
        mac: &str,
    ) -> PvResult<Flow> {
        let session = self.ctl_session()?;
        let body = open_ctl_request(&session.k_sess, session.next_seq, seq, body_b64, mac)?;
        session.next_seq += 1;
        let Ok(req) = serde_json::from_slice::<CtlRequest>(&body) else {
            return self.ctl_fail(
                w,
                seq,
                err(ErrorCode::InvalidRequest, "unknown or malformed control op"),
            );
        };
        drop(body);
        let result = match req {
            CtlRequest::Ping {} => self.ctl_ping(seq),
            CtlRequest::Status {} => self.ctl_status(seq),
            CtlRequest::ExtendTtl { ttl_secs } => self.ctl_extend_ttl(seq, ttl_secs),
            CtlRequest::AuditTail { n } => self.ctl_audit_tail(seq, n),
            CtlRequest::AuditVerify {} => self.ctl_audit_verify(seq),
            CtlRequest::SecretList {} => self.ctl_secret_list(seq),
            CtlRequest::SecretPut { sealed_b64, mode } => {
                self.ctl_secret_put(seq, &sealed_b64, mode)
            }
            CtlRequest::SecretRm { name } => self.ctl_secret_rm(seq, &name),
            CtlRequest::InboxList {} => self.ctl_inbox_list(seq),
            CtlRequest::InboxAccept {
                entries,
                overwrite,
                expected_vault_generation,
            } => self.ctl_inbox_accept(seq, &entries, overwrite, expected_vault_generation),
            CtlRequest::InboxReject { id } => self.ctl_inbox_reject(seq, &id),
        };
        match result {
            Ok(reply) => {
                write_control(w, &reply)?;
                Ok(Flow::Continue)
            }
            Err(e) => self.ctl_fail(w, seq, e),
        }
    }

    /// `ping` → `pong` (keepalive; still requires the same unlock).
    fn ctl_ping(&mut self, seq: u64) -> PvResult<DaemonMsg> {
        let shared = self.shared;
        let session = self.ctl_session()?;
        with_session_unlocked(shared, session, |_| Ok(()))?;
        seal_ctl_reply(&session.k_sess, seq, &CtlReply::Pong {})
    }

    /// `status`: the `admin.sock` status, built under `state`.
    fn ctl_status(&mut self, seq: u64) -> PvResult<DaemonMsg> {
        let shared = self.shared;
        let session = self.ctl_session()?;
        let status = with_session_unlocked(shared, session, |st| {
            Ok(shared.admin_status_info_unlocked(st))
        })?;
        seal_ctl_reply(&session.k_sess, seq, &CtlReply::Status { status })
    }

    /// `extend_ttl`: clamps and sets the deadline, then wakes the TTL timer
    /// once `state` is released.
    fn ctl_extend_ttl(&mut self, seq: u64, ttl_secs: u64) -> PvResult<DaemonMsg> {
        let shared = self.shared;
        let session = self.ctl_session()?;
        if ttl_secs == 0 {
            return Err(err(
                ErrorCode::InvalidRequest,
                "ttl_secs must be at least 1",
            ));
        }
        let (ttl, status) = with_session_unlocked(shared, session, |st| {
            let ttl = clamp_ttl(st, ttl_secs);
            st.deadline = Instant::now() + Duration::from_secs(ttl);
            Ok((ttl, shared.admin_status_info_unlocked(st)))
        })?;
        shared.notify_ttl();
        seal_ctl_reply(
            &session.k_sess,
            seq,
            &CtlReply::ExtendTtl {
                ttl_secs: ttl,
                status,
            },
        )
    }

    /// `audit_tail`: raw lines read under `audit` alone (no `state` held),
    /// sealed within the frame limit.
    fn ctl_audit_tail(&mut self, seq: u64, n: usize) -> PvResult<DaemonMsg> {
        let shared = self.shared;
        let session = self.ctl_session()?;
        if !(1..=CTL_MAX_AUDIT_TAIL).contains(&n) {
            return Err(PvError::new(
                ErrorCode::InvalidRequest,
                format!("n must be in 1..={CTL_MAX_AUDIT_TAIL}"),
            ));
        }
        with_session_unlocked(shared, session, |_| Ok(()))?;
        let tail = {
            let _audit = lock_ignore_poison(&shared.audit);
            tail_raw(
                &shared.paths.home(),
                n,
                CTL_AUDIT_LINE_MAX,
                CTL_AUDIT_LINES_BUDGET,
            )?
        };
        seal_audit_tail(&session.k_sess, seq, tail, n, MAX_FRAME_LEN)
    }

    /// `audit_verify`: the chain scan of `pvault audit verify` (`state` →
    /// `audit` for the scan), with capped lists.
    fn ctl_audit_verify(&mut self, seq: u64) -> PvResult<DaemonMsg> {
        let shared = self.shared;
        let session = self.ctl_session()?;
        let report = with_session_unlocked(shared, session, |st| {
            let key = key32(&st.audit_mac_key)?;
            // state -> audit: no append can interleave with the scan.
            let _audit = lock_ignore_poison(&shared.audit);
            Ok(verify_audit(
                &shared.paths.home(),
                &key,
                &st.signing_key.public_key(),
            ))
        })?;
        seal_audit_verify(&session.k_sess, seq, report, MAX_FRAME_LEN)
    }

    /// `secret_list`: metadata-only list of vault secrets plus the vault's
    /// authoritative `ek_fingerprint`, armored `vault.pub`, and pending inbox
    /// count.
    fn ctl_secret_list(&mut self, seq: u64) -> PvResult<DaemonMsg> {
        let shared = self.shared;
        let session = self.ctl_session()?;
        let (secrets, ek_fp, vault_pub_armored) = with_session_unlocked(shared, session, |st| {
            let body = VaultBody::decode(st.body.as_slice())?;
            let audit_key = key32(&st.audit_mac_key)?;
            let refs = secret_tool_refs(st);
            let mut items: Vec<CtlSecretMeta> = body
                .secrets
                .iter()
                .map(|entry| build_secret_meta(entry, &audit_key, &refs))
                .collect();
            items.sort_by(|a, b| a.name.cmp(&b.name));
            let ek_fp = hex_lower(&ek_fingerprint(&st.ek));
            let pub_armored = encode_public_key_armored(&st.ek);
            Ok((items, ek_fp, pub_armored))
        })?;
        let inbox_count = count_inbox_entries(&shared.paths.inbox_dir()).unwrap_or(0);
        seal_secret_list(
            &session.k_sess,
            seq,
            secrets,
            ek_fp,
            vault_pub_armored,
            inbox_count,
            MAX_FRAME_LEN,
        )
    }

    /// `secret_put`: opens a `PNAI` v2 envelope bound to `mode`, creates or
    /// rotates the secret under `state`, persists + rebuilds scrubber + audits.
    fn ctl_secret_put(
        &mut self,
        seq: u64,
        sealed_b64: &str,
        mode: SecretPutMode,
    ) -> PvResult<DaemonMsg> {
        let shared = self.shared;
        let session = self.ctl_session()?;
        if sealed_b64.len() > MAX_SEALED_B64_LEN {
            return Err(err(
                ErrorCode::InvalidRequest,
                "sealed secret payload too large",
            ));
        }
        let bytes = Zeroizing::new(STANDARD.decode(sealed_b64).map_err(|_| {
            err(
                ErrorCode::InboxEntryInvalid,
                "invalid base64 secret payload",
            )
        })?);
        let (mode_byte, event, created) = match mode {
            SecretPutMode::Create => (CTL_SEAL_MODE_CREATE, AuditEvent::SecretSet, true),
            SecretPutMode::Rotate => (CTL_SEAL_MODE_ROTATE, AuditEvent::SecretRotate, false),
        };
        let item_meta = with_session_unlocked(shared, session, |st| {
            let dk = latched_dk(st)?;
            let item = open_ctl_sealed_secret(&bytes, &dk, &st.ek, mode_byte)?;
            drop(dk);
            let audit_key = key32(&st.audit_mac_key)?;
            let refs = secret_tool_refs(st);
            AdminConn::apply_secret_mutation(
                shared,
                st,
                event,
                &item.name,
                Some(CTL_AUDIT_SOCKET),
                |body| {
                    let now = now_unix();
                    match mode {
                        SecretPutMode::Create => body.secret_set(&item.name, &item.value, now)?,
                        SecretPutMode::Rotate => {
                            body.secret_rotate(&item.name, &item.value, now)?
                        }
                    }
                    let entry = body.secret(&item.name).ok_or_else(|| {
                        err(ErrorCode::ProtocolError, "secret missing after mutation")
                    })?;
                    Ok(build_secret_meta(entry, &audit_key, &refs))
                },
            )
        })?;
        let sealed = seal_ctl_reply(
            &session.k_sess,
            seq,
            &CtlReply::SecretPut {
                item: item_meta,
                created,
            },
        )?;
        ensure_reply_fits(sealed, MAX_FRAME_LEN)
    }

    /// `secret_rm`: deletes `name` from the vault under `state`.
    fn ctl_secret_rm(&mut self, seq: u64, name: &str) -> PvResult<DaemonMsg> {
        let shared = self.shared;
        let session = self.ctl_session()?;
        validate_secret_name(name)?;
        with_session_unlocked(shared, session, |st| {
            AdminConn::apply_secret_mutation(
                shared,
                st,
                AuditEvent::SecretRm,
                name,
                Some(CTL_AUDIT_SOCKET),
                |body| body.secret_rm(name),
            )
        })?;
        let sealed = seal_ctl_reply(
            &session.k_sess,
            seq,
            &CtlReply::SecretRm {
                name: name.to_owned(),
            },
        )?;
        ensure_reply_fits(sealed, MAX_FRAME_LEN)
    }

    /// `inbox_list`: lists pending Sealed Inbox items with overwrite revision
    /// metadata and the current `vault_generation`.
    fn ctl_inbox_list(&mut self, seq: u64) -> PvResult<DaemonMsg> {
        let shared = self.shared;
        let session = self.ctl_session()?;
        let (items, truncated, vault_generation) = with_session_unlocked(shared, session, |st| {
            let body = VaultBody::decode(st.body.as_slice())?;
            let dk = latched_dk(st)?;
            let (listing, truncated) =
                list_inbox_with_truncated(&shared.paths.inbox_dir(), &dk, &st.ek, &body)?;
            drop(dk);
            let audit_key = key32(&st.audit_mac_key)?;
            let vault_generation = st.generation;
            let views: Vec<CtlInboxEntryView> = listing
                .into_iter()
                .map(|l| {
                    let existing = (l.status == InboxStatus::Overwrites)
                        .then(|| l.name.as_deref().and_then(|n| body.secret(n)))
                        .flatten();
                    let (
                        existing_updated_unix,
                        existing_rotations,
                        existing_tag,
                        older_than_existing,
                    ) = match existing {
                        Some(ex) => (
                            Some(ex.updated_unix),
                            Some(ex.rotations),
                            Some(secret_change_tag(&audit_key, &ex.name, ex.value.as_slice())),
                            l.created_unix.is_some_and(|c| c < ex.updated_unix),
                        ),
                        None => (None, None, None, false),
                    };
                    CtlInboxEntryView {
                        id: l.id,
                        digest: hex_lower(&l.digest),
                        status: status_view(l.status),
                        name: l.name,
                        value_len: l.value_len,
                        created_unix: l.created_unix,
                        existing_updated_unix,
                        existing_rotations,
                        existing_tag,
                        older_than_existing,
                    }
                })
                .collect();
            Ok((views, truncated, vault_generation))
        })?;
        seal_inbox_list(
            &session.k_sess,
            seq,
            items,
            truncated,
            vault_generation,
            MAX_FRAME_LEN,
        )
    }

    /// `inbox_accept`: verifies `vault_generation`, digests, destination
    /// expectations, and non-duplicate destination names before importing.
    fn ctl_inbox_accept(
        &mut self,
        seq: u64,
        entries: &[CtlInboxAcceptEntry],
        overwrite: bool,
        expected_vault_generation: u64,
    ) -> PvResult<DaemonMsg> {
        let shared = self.shared;
        let session = self.ctl_session()?;
        let ipc_entries: Vec<InboxAcceptEntry> = entries
            .iter()
            .map(|e| InboxAcceptEntry {
                id: e.id.clone(),
                digest: e.digest.clone(),
            })
            .collect();
        let expectations: Vec<CtlInboxDestExpectation> =
            entries.iter().map(|e| e.expected_dest.clone()).collect();
        let (imported, skipped) = with_session_unlocked(shared, session, |st| {
            AdminConn::apply_inbox_accept(
                shared,
                st,
                &ipc_entries,
                overwrite,
                Some(CTL_AUDIT_SOCKET),
                Some((expected_vault_generation, &expectations)),
            )
        })?;
        let sealed = seal_ctl_reply(
            &session.k_sess,
            seq,
            &CtlReply::InboxAccept { imported, skipped },
        )?;
        ensure_reply_fits(sealed, MAX_FRAME_LEN)
    }

    /// `inbox_reject`: unlinks `inbox/<id>.pvin` and audits `inbox_reject`.
    fn ctl_inbox_reject(&mut self, seq: u64, id: &str) -> PvResult<DaemonMsg> {
        let shared = self.shared;
        let session = self.ctl_session()?;
        with_session_unlocked(shared, session, |st| {
            AdminConn::apply_inbox_reject(shared, st, id, Some(CTL_AUDIT_SOCKET))
        })?;
        let sealed = seal_ctl_reply(
            &session.k_sess,
            seq,
            &CtlReply::InboxReject { id: id.to_owned() },
        )?;
        ensure_reply_fits(sealed, MAX_FRAME_LEN)
    }
}

/// Runs `f` under `state` for an op of `session`, after the unlock-epoch check
/// every control op needs (a lock since authentication ends the session).
fn with_session_unlocked<T>(
    shared: &DaemonShared,
    session: &CtlSession,
    f: impl FnOnce(&mut UnlockedState) -> PvResult<T>,
) -> PvResult<T> {
    let epoch = session.unlock_epoch;
    with_unlocked(shared, |st| {
        check_epoch(st, epoch)?;
        f(st)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctl::wire::open_ctl_reply;
    use crate::daemon::test_support::{unlocked_shared, TEST_SALT};
    use crate::ipc::frame::{parse_control, FrameReader, IdlePolicy};
    use crate::vault::format::KdfId;

    const K_SESS: [u8; 32] = [9; 32];
    const SEQ: u64 = 3;

    fn open(msg: &DaemonMsg) -> CtlReply {
        match msg {
            DaemonMsg::CtlReply { seq, body_b64, mac } => {
                open_ctl_reply(&K_SESS, SEQ, *seq, body_b64, mac).unwrap()
            }
            other => panic!("expected ctl_reply, got {other:?}"),
        }
    }

    /// Runs `ctl_auth_init` on a fresh connection to `shared` and returns
    /// the challenge state and the reply the peer reads.
    fn auth_init(
        shared: &std::sync::Arc<super::super::DaemonShared>,
    ) -> (Option<CtlChallengeState>, DaemonMsg) {
        let (mut a, b) = UnixStream::pair().unwrap();
        let mut conn = AdminConn::for_test(shared, &a).unwrap();
        assert!(matches!(
            conn.ctl_auth_init(&mut a).unwrap(),
            Flow::Continue
        ));
        let frame = FrameReader::new(b)
            .read_frame(IdlePolicy::Deadline)
            .unwrap()
            .expect("challenge");
        (
            conn.pending_ctl_challenge.take(),
            parse_control(&frame).unwrap(),
        )
    }

    #[test]
    fn ctl_auth_init_locks_expired_vault_and_reports_locked() {
        let (_dir, shared) =
            unlocked_shared(Instant::now().checked_sub(Duration::from_secs(1)).unwrap());
        let (ch, msg) = auth_init(&shared);
        match msg {
            DaemonMsg::CtlChallenge {
                salt,
                kdf_id,
                locked,
                ..
            } => {
                assert!(locked);
                assert_eq!(salt, hex_lower(&TEST_SALT));
                assert_eq!(kdf_id, KdfId::FastTest.as_byte());
                assert_eq!(kdf_id, 0xFE);
            }
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(ch.unwrap().unlock_epoch, None);
        assert!(shared.status_info().locked);
    }

    #[test]
    fn ctl_auth_init_unlocked_binds_epoch() {
        let (_dir, shared) = unlocked_shared(Instant::now() + Duration::from_secs(3600));
        let (ch, msg) = auth_init(&shared);
        match msg {
            DaemonMsg::CtlChallenge { locked, .. } => assert!(!locked),
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(ch.unwrap().unlock_epoch, Some(1));
        assert!(!shared.status_info().locked);
    }

    fn tail(lines: Vec<String>, cut: Vec<usize>) -> RawTail {
        RawTail {
            lines,
            cut,
            truncated: false,
        }
    }

    #[test]
    fn audit_tail_2000_lines_at_budget_fits() {
        let line = "a".repeat(324);
        let lines = vec![line; 2000];
        let cost: usize = lines
            .iter()
            .map(|l| serde_json::to_string(l).unwrap().len() + 1)
            .sum();
        assert_eq!(cost, 654_000);
        assert!(cost <= CTL_AUDIT_LINES_BUDGET);
        let sealed = seal_audit_tail(
            &K_SESS,
            SEQ,
            tail(lines.clone(), vec![]),
            2000,
            MAX_FRAME_LEN,
        )
        .unwrap();
        assert!(reply_fits(&sealed, MAX_FRAME_LEN).unwrap());
        match open(&sealed) {
            CtlReply::AuditTail {
                lines: got,
                cut,
                requested,
                truncated,
            } => {
                assert_eq!(got, lines);
                assert!(cut.is_empty());
                assert_eq!(requested, 2000);
                assert!(!truncated);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn audit_tail_single_max_control_line_fits() {
        let line = "\u{1}".repeat(CTL_AUDIT_LINE_MAX);
        let sealed = seal_audit_tail(
            &K_SESS,
            SEQ,
            tail(vec![line.clone()], vec![0]),
            1,
            MAX_FRAME_LEN,
        )
        .unwrap();
        assert!(reply_fits(&sealed, MAX_FRAME_LEN).unwrap());
        match open(&sealed) {
            CtlReply::AuditTail {
                lines,
                cut,
                truncated,
                ..
            } => {
                assert_eq!(lines, vec![line]);
                assert_eq!(cut, vec![0]);
                assert!(!truncated);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn audit_tail_fallback_drops_oldest_and_remaps_cut() {
        let lines: Vec<String> = (0..100u8)
            .map(|i| format!("{i:03}{}", "\u{1}".repeat(20_000)))
            .collect();
        let last = lines.last().unwrap().clone();
        let sealed = seal_audit_tail(
            &K_SESS,
            SEQ,
            tail(lines, vec![0, 50, 99]),
            100,
            MAX_FRAME_LEN,
        )
        .unwrap();
        assert!(reply_fits(&sealed, MAX_FRAME_LEN).unwrap());
        match open(&sealed) {
            CtlReply::AuditTail {
                lines,
                cut,
                requested,
                truncated,
            } => {
                assert!(!lines.is_empty() && lines.len() < 100, "{}", lines.len());
                assert!(truncated);
                assert_eq!(requested, 100);
                assert_eq!(lines.last().unwrap(), &last);
                assert!(cut.iter().all(|&i| i < lines.len()), "{cut:?}");
                assert!(cut.contains(&(lines.len() - 1)), "{cut:?}");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn audit_tail_tiny_limit_terminates() {
        let lines = vec!["x".repeat(100); 50];
        let e = seal_audit_tail(&K_SESS, SEQ, tail(lines, vec![3]), 50, 64).unwrap_err();
        assert_eq!(e.code, ErrorCode::ProtocolError);
        assert_eq!(e.message, "control reply exceeds the frame limit");
    }

    fn report(info: Vec<String>, warnings: Vec<String>, error: Option<String>) -> VerifyReport {
        VerifyReport {
            ok: error.is_none(),
            files: 2,
            entries: 99,
            checkpoints: 1,
            info,
            warnings,
            error,
        }
    }

    #[test]
    fn verify_lists_capped_and_flagged() {
        let mut info: Vec<String> = (0..100).map(|i| format!("info {i}")).collect();
        info[0] = "é".repeat(500); // 1000 bytes, cut on a char boundary.
        let warnings = vec!["w1".to_owned(), "w2".to_owned(), "w3".to_owned()];
        let (capped, flag) = cap_verify_list(info.clone());
        assert_eq!(capped.len(), CTL_VERIFY_LIST_MAX);
        assert!(capped.iter().all(|s| s.len() <= CTL_VERIFY_ITEM_MAX));
        assert!(flag);
        let (same, flag) = cap_verify_list(warnings.clone());
        assert_eq!(same, warnings);
        assert!(!flag);

        let sealed = seal_audit_verify(
            &K_SESS,
            SEQ,
            report(info, warnings.clone(), Some("e".repeat(5000))),
            MAX_FRAME_LEN,
        )
        .unwrap();
        match open(&sealed) {
            CtlReply::AuditVerify {
                ok,
                info,
                warnings: w,
                error,
                info_truncated,
                warnings_truncated,
                ..
            } => {
                assert!(!ok);
                assert_eq!(info.len(), 64);
                assert!(info.iter().all(|s| s.len() <= 512));
                assert_eq!(info[0], "é".repeat(256));
                assert_eq!(info[1], "info 1");
                assert!(info_truncated);
                assert_eq!(w, warnings);
                assert!(!warnings_truncated);
                assert_eq!(error.unwrap().len(), CTL_VERIFY_ERROR_MAX);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn audit_verify_fallback_empties_lists() {
        let big: Vec<String> = (0..64).map(|_| "z".repeat(512)).collect();
        let empty = seal_ctl_reply(
            &K_SESS,
            SEQ,
            &CtlReply::AuditVerify {
                ok: true,
                files: 2,
                entries: 99,
                checkpoints: 1,
                info: vec![],
                warnings: vec![],
                error: None,
                info_truncated: true,
                warnings_truncated: true,
            },
        )
        .unwrap();
        let max = serde_json::to_vec(&empty).unwrap().len() + 1;
        let sealed = seal_audit_verify(&K_SESS, SEQ, report(big.clone(), big, None), max).unwrap();
        assert!(reply_fits(&sealed, max).unwrap());
        match open(&sealed) {
            CtlReply::AuditVerify {
                info,
                warnings,
                info_truncated,
                warnings_truncated,
                ..
            } => {
                assert!(info.is_empty() && warnings.is_empty());
                assert!(info_truncated && warnings_truncated);
            }
            other => panic!("unexpected {other:?}"),
        }
        let e = seal_audit_verify(&K_SESS, SEQ, report(vec![], vec![], None), max - 1).unwrap_err();
        assert_eq!(e.code, ErrorCode::ProtocolError);
    }
}
