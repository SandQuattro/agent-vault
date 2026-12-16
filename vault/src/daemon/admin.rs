//! Admin socket handler: handshake, unauthenticated `status` / `lock` /
//! `stop`, mutual authentication (`auth_init` / `auth_response` /
//! `auth_unlock`) with a global failure backoff, and the authenticated
//! TTL, `passwd` rewrap, secret, audit, policy and approval operations
//! (including the full-duplex `subscribe` watch stream).

use std::collections::BTreeMap;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pentimento_core::crypto::pqc::{MlKem1024DecapsulationKey, ML_KEM_1024_DK_LEN};
use pentimento_core::{format_fingerprint, SigningAlgorithm, SigningSecretKey};
use zeroize::Zeroizing;

use super::approval::{ApprovalEvent, ResolvedBy};
use super::ctl::{CtlChallengeState, CtlSession};
use super::policy_edit::PolicyEditSession;
use super::{
    accept_global, accepted_policy, audit_event, audit_in_state, audit_protocol_violation,
    audit_unlocked, key32, lock_ignore_poison, lock_now, lock_state, peer_info, persist_body,
    rebuild_scrubber, reconcile_named_sockets, session_ttl_cap, validation_context,
    verify_global_policy, verify_global_policy_pv, DaemonShared, LockReason, UnlockedState,
    VaultState,
};
use crate::audit::{tail_lines, verify_audit, AuditEvent, AuditFields};
use crate::ctl::wire::{ctl_unlock_client_mac, ctl_unlock_server_mac};
use crate::ipc::frame::{
    check_frame_allowed, parse_control, write_control, write_frame, Frame, FrameReader, FrameType,
    IdlePolicy, SocketKind,
};
use crate::ipc::proto::DenyCode;
use crate::ipc::proto::{
    ClientMsg, DaemonMsg, InboxAcceptEntry, InboxEntryView, InboxStatusView, Role, SecretMeta,
    PROTO_VERSION,
};
use crate::policy::eval::{load_manifest, Denial, ManifestLoad};
use crate::policy::schema::{parse_global_policy, parse_project_manifest, GlobalPolicy};
use crate::policy::sign::{
    check_rollback, pair_digest, read_policy_pair, read_top_level_version, semantic_diff_global,
    semantic_diff_manifest, semantic_summary_global, semantic_summary_manifest, sign_policy,
    verify_policy_pair, ParsedPolicy, PolicyScope, RollbackVerdict,
};
use crate::scrub::Scrubber;
use crate::vault::format::{
    check_disk_unchanged, check_write_size, client_mac, derive_keys, file_digest, macs_equal,
    open_vault, parse_header, read_vault_file, seal_full, server_mac, KdfId, RootKey,
    STABLE_PREFIX_LEN,
};
use crate::vault::inbox::{
    is_valid_inbox_filename, list_inbox, open_inbox_item, read_inbox_file, InboxStatus,
    INBOX_LIST_LIMIT,
};
use crate::vault::store::{LockedBuf, VaultBody, SCOPE_GLOBAL, SCOPE_PROJECT_PREFIX};
use crate::{fs_io, hex_decode, hex_lower, now_unix, random_array, ErrorCode, PvError, PvResult};

/// Consecutive authentication failures before backoff starts.
pub const AUTH_FAILURE_THRESHOLD: u32 = 5;
/// First backoff period, doubled per further failure.
pub const BACKOFF_BASE_SECS: u64 = 30;
/// Backoff cap.
pub const BACKOFF_MAX_SECS: u64 = 900;
/// Maximum `audit_tail` line count.
pub const MAX_AUDIT_TAIL: usize = 10_000;
/// The `socket` of the `admin_auth` / `unlock` entries a `ctl_unlock` writes.
pub(crate) const CTL_AUDIT_SOCKET: &str = "admin:ctl";
/// How often a `subscribe` event writer re-checks for shutdown / a closed
/// command reader.
const SUBSCRIBE_POLL: Duration = Duration::from_millis(100);

/// Global (daemon-wide) admin authentication failure backoff.
#[derive(Debug, Default)]
pub struct RateLimiter {
    consecutive_failures: u32,
    blocked_until: Option<Instant>,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `Ok(())` when allowed, or `Err(retry_after_secs)` (rounded up
    /// and at least 1) while blocked.
    pub fn check(&self, now: Instant) -> Result<(), u64> {
        match self.blocked_until {
            Some(until) if until > now => {
                let rem = until - now;
                let secs = rem.as_secs() + u64::from(rem.subsec_nanos() > 0);
                Err(secs.max(1))
            }
            _ => Ok(()),
        }
    }

    /// Increments consecutive failures; once `>= AUTH_FAILURE_THRESHOLD` sets
    /// a block for `min(30 * 2^(k - 5), 900)` seconds and returns
    /// `Some(block_secs)`, else `None`.
    pub fn record_failure(&mut self, now: Instant) -> Option<u64> {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let k = self.consecutive_failures;
        if k < AUTH_FAILURE_THRESHOLD {
            return None;
        }
        let exp = (k - AUTH_FAILURE_THRESHOLD).min(16);
        let secs = BACKOFF_BASE_SECS
            .saturating_mul(1u64 << exp)
            .min(BACKOFF_MAX_SECS);
        self.blocked_until = now.checked_add(Duration::from_secs(secs));
        Some(secs)
    }

    pub fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.blocked_until = None;
    }

    /// End of the current (or last) block window, if any was set.
    pub fn blocked_until(&self) -> Option<Instant> {
        self.blocked_until
    }
}

fn send_error(stream: &mut UnixStream, code: ErrorCode, message: &str) {
    let _ = write_control(
        stream,
        &DaemonMsg::Error {
            code,
            message: message.into(),
        },
    );
}

fn err(code: ErrorCode, message: &str) -> PvError {
    PvError::new(code, message)
}

/// `admin_auth` fields: `decision` plus, when denied, the failure `code`.
pub(crate) fn auth_fields(denied_code: Option<ErrorCode>) -> AuditFields {
    AuditFields {
        decision: Some(
            if denied_code.is_some() {
                "denied"
            } else {
                "allowed"
            }
            .to_owned(),
        ),
        code: denied_code.map(|c| c.as_str().to_owned()),
        ..AuditFields::default()
    }
}

/// `argv: [name]` for secret events.
fn secret_fields(name: &str) -> AuditFields {
    AuditFields {
        argv: Some(vec![name.to_owned()]),
        ..AuditFields::default()
    }
}

/// `workspace: <scope>` (plus `code`) for policy events; `socket` names the
/// session a change came from (`None` for CLI / admin callers).
pub(crate) fn policy_fields(
    scope: &str,
    code: Option<&str>,
    source_socket: Option<&str>,
) -> AuditFields {
    AuditFields {
        workspace: Some(scope.to_owned()),
        code: code.map(str::to_owned),
        socket: source_socket.map(str::to_owned),
        ..AuditFields::default()
    }
}

/// The [`ErrorCode`] with the same wire string as a deny code.
pub(crate) fn deny_error_code(code: DenyCode) -> ErrorCode {
    ErrorCode::ALL
        .iter()
        .copied()
        .find(|c| c.deny_code() == Some(code))
        .unwrap_or(ErrorCode::PolicyInvalid)
}

pub(crate) fn denial_err(d: Denial) -> PvError {
    PvError::new(deny_error_code(d.code), d.message)
}

/// Rebuilds the ML-KEM decapsulation key from the latched `dk` bytes.
pub(crate) fn latched_dk(st: &UnlockedState) -> PvResult<MlKem1024DecapsulationKey> {
    let mut dk_bytes = Zeroizing::new([0u8; ML_KEM_1024_DK_LEN]);
    if st.dk.len() != dk_bytes.len() {
        return Err(err(ErrorCode::CryptoError, "latched dk has wrong length"));
    }
    dk_bytes.copy_from_slice(st.dk.as_slice());
    Ok(MlKem1024DecapsulationKey::from_bytes(*dk_bytes))
}

pub(crate) fn status_view(s: InboxStatus) -> InboxStatusView {
    match s {
        InboxStatus::New => InboxStatusView::New,
        InboxStatus::Overwrites => InboxStatusView::Overwrites,
        InboxStatus::Corrupt => InboxStatusView::Corrupt,
        InboxStatus::EkMismatch => InboxStatusView::EkMismatch,
    }
}

/// A candidate held between `policy_sign` and `policy_commit` on one admin
/// connection.
pub(crate) struct PendingPolicySign {
    scope: PolicyScope,
    pub(crate) candidate_bytes: Vec<u8>,
    pub(crate) candidate_digest: [u8; 32],
    pub(crate) version: u64,
    parsed: ParsedPolicy,
    /// `accepted[scope]` when the candidate was previewed.
    base_accepted_digest: Option<[u8; 32]>,
    /// The scope's stored counter when the candidate was previewed.
    base_counter: u64,
}

/// Serves one admin connection. Every error closes the connection.
pub fn handle_admin_conn(shared: Arc<DaemonShared>, stream: UnixStream) {
    let mut writer = stream;
    let Ok(read_half) = writer.try_clone() else {
        return;
    };
    let mut conn = AdminConn {
        shared: &shared,
        reader: FrameReader::new(read_half),
        authenticated: false,
        pending_challenge: None,
        pending_sign: None,
        pending_pe_challenge: None,
        policy_edit: None,
        pending_ctl_challenge: None,
        ctl: None,
    };
    if let Err(e) = conn.serve(&mut writer) {
        if e.code == ErrorCode::ProtocolViolation {
            audit_protocol_violation(&shared, "admin", peer_info(&writer));
        }
        send_error(&mut writer, e.code, &e.message);
    }
}

/// `approver_auth_init` / `approver_auth_response` / `approver_resolve`:
/// valid only on `approver.sock`, a protocol violation anywhere else.
fn is_approver_msg(msg: &ClientMsg) -> bool {
    matches!(
        msg,
        ClientMsg::ApproverAuthInit { .. }
            | ClientMsg::ApproverAuthResponse { .. }
            | ClientMsg::ApproverResolve { .. }
    )
}

/// Whether the connection stays open after a request.
pub(crate) enum Flow {
    Continue,
    Close,
}

pub(crate) struct AdminConn<'a> {
    pub(crate) shared: &'a Arc<DaemonShared>,
    reader: FrameReader,
    pub(crate) authenticated: bool,
    pending_challenge: Option<[u8; 32]>,
    pending_sign: Option<PendingPolicySign>,
    /// `policy_edit_auth_init` challenge: `(nonce_s, unlock_epoch)`
    /// (separate from `pending_challenge`).
    pub(crate) pending_pe_challenge: Option<([u8; 32], u64)>,
    /// The active policy-edit session, if this connection opened one. It
    /// never sets `authenticated`.
    pub(crate) policy_edit: Option<PolicyEditSession>,
    /// `ctl_auth_init` challenge (separate from the other two).
    pub(crate) pending_ctl_challenge: Option<CtlChallengeState>,
    /// The active control session, if this connection opened one. It never
    /// sets `authenticated`.
    pub(crate) ctl: Option<CtlSession>,
}

/// The outcome of a successful [`AdminConn::unlock_with_root`].
pub(crate) struct UnlockDone {
    /// `PNAVAUTH-S` (admin) or `PNAVCTRL-V` over the clamped TTL (control).
    pub server_mac: [u8; 32],
    /// The clamped session TTL.
    pub ttl_secs: u64,
    pub generation: u64,
    pub last_write_unix: u64,
}

/// Which handshake an unlock answers: `auth_unlock` or `ctl_unlock`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnlockFlavor {
    Admin,
    Ctl,
}

/// `base` plus `socket: "admin:ctl"` for a control unlock.
fn unlock_fields(flavor: UnlockFlavor, base: AuditFields) -> AuditFields {
    match flavor {
        UnlockFlavor::Admin => base,
        UnlockFlavor::Ctl => AuditFields {
            socket: Some(CTL_AUDIT_SOCKET.to_owned()),
            ..base
        },
    }
}

/// Runs `f` on the unlocked state while holding the state lock.
///
/// A locked (or TTL-expired) vault yields `vault_locked`. If `f` fails with
/// `vault_changed_on_disk`, the event is audited and the vault is locked
/// (zeroizing every key) before the error is returned; `vault_full` is
/// audited too.
pub(crate) fn with_unlocked<T>(
    shared: &DaemonShared,
    f: impl FnOnce(&mut UnlockedState) -> PvResult<T>,
) -> PvResult<T> {
    let mut guard = lock_ignore_poison(&shared.state);
    let (result, lock) = match &mut *guard {
        VaultState::Locked => return Err(err(ErrorCode::VaultLocked, "vault is locked")),
        // The TTL timer has not fired yet; treat the session as expired.
        VaultState::Unlocked(st) if st.deadline <= Instant::now() => (
            Err(err(ErrorCode::VaultLocked, "vault is locked (ttl expired)")),
            Some(LockReason::TtlExpired),
        ),
        VaultState::Unlocked(st) => {
            let r = f(st);
            match &r {
                Err(e) if e.code == ErrorCode::VaultChangedOnDisk => {
                    (r, Some(LockReason::DiskChanged))
                }
                Err(e) if e.code == ErrorCode::VaultFull => {
                    let _ = audit_unlocked(
                        shared,
                        st,
                        AuditEvent::VaultFull,
                        &AuditFields {
                            code: Some(ErrorCode::VaultFull.as_str().to_owned()),
                            ..AuditFields::default()
                        },
                    );
                    (r, None)
                }
                _ => (r, None),
            }
        }
    };
    if let Some(reason) = lock {
        let old = lock_state(shared, &mut guard, reason);
        drop(guard);
        drop(old);
    }
    result
}

/// `vault_locked` unless the vault is unlocked (an expired TTL locks it).
fn require_unlocked(shared: &DaemonShared) -> PvResult<()> {
    with_unlocked(shared, |_| Ok(()))
}

/// The event half of a `subscribe` connection: forwards queue events until
/// `vault_locked` (sent, then the stream ends), a write error, daemon
/// shutdown or the command reader finishing; then shuts the socket down so
/// the reader wakes.
fn stream_events(
    shared: &DaemonShared,
    rx: &Receiver<ApprovalEvent>,
    out: &Mutex<UnixStream>,
    reader_done: &AtomicBool,
) {
    while !shared.is_shutdown() && !reader_done.load(Ordering::SeqCst) {
        let ev = match rx.recv_timeout(SUBSCRIBE_POLL) {
            Ok(ev) => ev,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => break,
        };
        let (msg, last) = match ev {
            ApprovalEvent::Requested(approval) => {
                (DaemonMsg::ApprovalRequested { approval }, false)
            }
            ApprovalEvent::Resolved {
                id,
                outcome,
                tool,
                resolved_by,
            } => (
                DaemonMsg::ApprovalResolved {
                    id,
                    outcome,
                    tool: Some(tool),
                    resolved_by: resolved_by.map(|b| b.wire()),
                },
                false,
            ),
            ApprovalEvent::ExecStarted { exec_id, tool } => {
                (DaemonMsg::ExecStarted { exec_id, tool }, false)
            }
            ApprovalEvent::ExecFinished {
                exec_id,
                code,
                signal,
                tool,
            } => (
                DaemonMsg::ExecFinished {
                    exec_id,
                    code,
                    signal,
                    tool: Some(tool),
                },
                false,
            ),
            ApprovalEvent::VaultLocked => (DaemonMsg::VaultLocked, true),
        };
        if write_control(&mut *lock_ignore_poison(out), &msg).is_err() || last {
            break;
        }
    }
    let _ = lock_ignore_poison(out).shutdown(Shutdown::Both);
}

/// Clamps a requested TTL to `1..=session_ttl_cap(st)`.
pub(crate) fn clamp_ttl(st: &UnlockedState, ttl_secs: u64) -> u64 {
    ttl_secs.clamp(1, session_ttl_cap(st).max(1))
}

impl<'a> AdminConn<'a> {
    /// A fresh unauthenticated connection reading from `stream`, built as
    /// [`handle_admin_conn`] builds it.
    #[cfg(test)]
    pub(crate) fn for_test(
        shared: &'a Arc<DaemonShared>,
        stream: &UnixStream,
    ) -> PvResult<AdminConn<'a>> {
        Ok(AdminConn {
            shared,
            reader: FrameReader::new(stream.try_clone()?),
            authenticated: false,
            pending_challenge: None,
            pending_sign: None,
            pending_pe_challenge: None,
            policy_edit: None,
            pending_ctl_challenge: None,
            ctl: None,
        })
    }
}

impl AdminConn<'_> {
    /// Reads one admin frame; `Ok(None)` on EOF.
    fn next_frame(&mut self) -> PvResult<Option<Frame>> {
        let Some(frame) = self.reader.read_frame(IdlePolicy::Deadline)? else {
            return Ok(None);
        };
        check_frame_allowed(SocketKind::Admin, false, frame.ty)?;
        Ok(Some(frame))
    }

    /// Reads one control message. `Ok(None)` on EOF.
    fn next_msg(&mut self) -> PvResult<Option<ClientMsg>> {
        let Some(frame) = self.next_frame()? else {
            return Ok(None);
        };
        if frame.ty != FrameType::Control {
            return Err(err(ErrorCode::ProtocolViolation, "unexpected data frame"));
        }
        parse_control(&frame).map(Some)
    }

    /// Reads the binary frame that must follow a control message.
    fn data_frame(&mut self, ty: FrameType) -> PvResult<Frame> {
        match self.next_frame()? {
            Some(f) if f.ty == ty => Ok(f),
            Some(_) => Err(err(ErrorCode::ProtocolViolation, "unexpected frame type")),
            None => Err(err(ErrorCode::ProtocolViolation, "missing data frame")),
        }
    }

    /// Reads a `RootKey` frame of exactly 32 bytes.
    pub(crate) fn root_frame(&mut self) -> PvResult<RootKey> {
        let frame = self.data_frame(FrameType::RootKey)?;
        let mut root = Zeroizing::new([0u8; 32]);
        if frame.body.len() != root.len() {
            return Err(err(ErrorCode::InvalidRequest, "root key must be 32 bytes"));
        }
        root.copy_from_slice(&frame.body);
        Ok(RootKey::from_bytes(*root))
    }

    pub(crate) fn rate_check(&self) -> Result<(), u64> {
        lock_ignore_poison(&self.shared.rate_limiter).check(Instant::now())
    }

    pub(crate) fn record_failure(&self) {
        lock_ignore_poison(&self.shared.rate_limiter).record_failure(Instant::now());
    }

    pub(crate) fn record_success(&self) {
        lock_ignore_poison(&self.shared.rate_limiter).record_success();
    }

    fn serve(&mut self, w: &mut UnixStream) -> PvResult<()> {
        match self.next_msg()? {
            None => return Ok(()),
            Some(ClientMsg::Hello {
                proto: PROTO_VERSION,
                role: Role::Admin,
                ..
            }) => write_control(
                w,
                &DaemonMsg::HelloOk {
                    proto: PROTO_VERSION,
                },
            )?,
            Some(_) => {
                return Err(err(ErrorCode::ProtocolViolation, "expected admin hello"));
            }
        }
        loop {
            let Some(msg) = self.next_msg()? else {
                return Ok(());
            };
            if let Flow::Close = self.dispatch(w, msg)? {
                return Ok(());
            }
        }
    }

    fn dispatch(&mut self, w: &mut UnixStream, msg: ClientMsg) -> PvResult<Flow> {
        match msg {
            // Approver messages belong on `approver.sock` only.
            msg if is_approver_msg(&msg) => {
                drop(msg);
                Err(err(
                    ErrorCode::ProtocolViolation,
                    "approver request on the admin socket",
                ))
            }
            // An active policy-edit session reaches only `policy_edit`.
            msg if self.policy_edit.is_some() => self.pe_session_dispatch(w, msg),
            // An active control session reaches only `ctl`.
            msg if self.ctl.is_some() => self.ctl_session_dispatch(w, msg),
            ClientMsg::Status => {
                write_control(w, &DaemonMsg::StatusReply(self.shared.admin_status_info()))?;
                Ok(Flow::Continue)
            }
            ClientMsg::Lock => {
                lock_now(self.shared, LockReason::Command);
                write_control(w, &DaemonMsg::Ok)?;
                Ok(Flow::Continue)
            }
            ClientMsg::Stop => {
                // Reply first; a failed write must not prevent the stop.
                let _ = write_control(w, &DaemonMsg::Ok);
                lock_now(self.shared, LockReason::Stop);
                self.shared.request_shutdown();
                Ok(Flow::Close)
            }
            ClientMsg::CtlInboxDrop { sealed_b64 } => self.ctl_inbox_drop(w, &sealed_b64),
            // Everything below needs a working audit log.
            msg if !self.shared.audit_ok() => {
                drop(msg);
                Err(err(ErrorCode::AuditUnavailable, "audit log unavailable"))
            }
            ClientMsg::AuthInit => self.auth_init(w),
            ClientMsg::AuthResponse {
                nonce_c,
                client_mac,
            } => self.auth_response(w, &nonce_c, &client_mac),
            ClientMsg::AuthUnlock {
                nonce_c,
                client_mac,
                ttl_secs,
            } => self.auth_unlock(w, &nonce_c, &client_mac, ttl_secs),
            ClientMsg::PolicyEditAuthInit => self.policy_edit_auth_init(w),
            ClientMsg::PolicyEditAuthResponse {
                nonce_c,
                client_mac,
            } => self.policy_edit_auth_response(w, &nonce_c, &client_mac),
            ClientMsg::PolicyEdit { .. } => {
                Err(err(ErrorCode::InvalidRequest, "no policy-edit session"))
            }
            ClientMsg::CtlAuthInit => self.ctl_auth_init(w),
            ClientMsg::CtlAuthResponse {
                nonce_c,
                client_mac,
            } => self.ctl_auth_response(w, &nonce_c, &client_mac),
            ClientMsg::CtlUnlock {
                nonce_c,
                client_mac,
                ttl_secs,
            } => self.ctl_unlock(w, &nonce_c, &client_mac, ttl_secs),
            ClientMsg::Ctl { .. } => Err(err(ErrorCode::InvalidRequest, "no control session")),
            msg if !self.authenticated => {
                drop(msg);
                Err(err(ErrorCode::AuthFailed, "authentication required"))
            }
            ClientMsg::ExtendTtl { ttl_secs } => {
                with_unlocked(self.shared, |st| {
                    let ttl = clamp_ttl(st, ttl_secs);
                    st.deadline = Instant::now() + Duration::from_secs(ttl);
                    Ok(())
                })?;
                self.shared.notify_ttl();
                write_control(w, &DaemonMsg::Ok)?;
                Ok(Flow::Continue)
            }
            ClientMsg::PasswdRewrap {
                new_salt,
                new_kdf_id,
                weak_password,
            } => self.passwd_rewrap(w, &new_salt, new_kdf_id, weak_password),
            ClientMsg::SecretSet { name } => {
                let value = self.data_frame(FrameType::SecretIn)?;
                self.mutate_body(w, AuditEvent::SecretSet, &name, |b| {
                    b.secret_set(&name, &value.body, now_unix())
                })
            }
            ClientMsg::SecretRotate { name } => {
                let value = self.data_frame(FrameType::SecretIn)?;
                self.mutate_body(w, AuditEvent::SecretRotate, &name, |b| {
                    b.secret_rotate(&name, &value.body, now_unix())
                })
            }
            ClientMsg::SecretRm { name } => {
                self.mutate_body(w, AuditEvent::SecretRm, &name, |b| b.secret_rm(&name))
            }
            ClientMsg::SecretGet { name } => {
                let shared = self.shared;
                let value = with_unlocked(shared, |st| {
                    let body = VaultBody::decode(st.body.as_slice())?;
                    let entry = body.secret(&name).ok_or_else(|| {
                        PvError::new(
                            ErrorCode::SecretMissing,
                            format!("secret {name:?} does not exist"),
                        )
                    })?;
                    let value = entry.value.clone();
                    // Fail closed: no value without its audit entry.
                    audit_unlocked(shared, st, AuditEvent::SecretGet, &secret_fields(&name))?;
                    Ok(value)
                })?;
                write_control(w, &DaemonMsg::SecretValue { name })?;
                write_frame(w, FrameType::SecretOut, &value)?;
                Ok(Flow::Continue)
            }
            ClientMsg::SecretList => {
                let secrets = with_unlocked(self.shared, |st| {
                    let body = VaultBody::decode(st.body.as_slice())?;
                    Ok(body
                        .secrets
                        .iter()
                        .map(|s| SecretMeta {
                            name: s.name.clone(),
                            created_unix: s.created_unix,
                            updated_unix: s.updated_unix,
                            rotations: s.rotations,
                        })
                        .collect::<Vec<_>>())
                })?;
                write_control(w, &DaemonMsg::SecretListReply { secrets })?;
                Ok(Flow::Continue)
            }
            ClientMsg::AuditVerify => {
                let shared = self.shared;
                let report = with_unlocked(shared, |st| {
                    let key = key32(&st.audit_mac_key)?;
                    // state -> audit: no append can interleave with the scan.
                    let _audit = lock_ignore_poison(&shared.audit);
                    Ok(verify_audit(
                        &shared.paths.home(),
                        &key,
                        &st.signing_key.public_key(),
                    ))
                })?;
                write_control(
                    w,
                    &DaemonMsg::AuditVerifyReply {
                        ok: report.ok,
                        files: report.files,
                        entries: report.entries,
                        checkpoints: report.checkpoints,
                        info: report.info,
                        warnings: report.warnings,
                        error: report.error,
                    },
                )?;
                Ok(Flow::Continue)
            }
            ClientMsg::AuditTail { n } => {
                if n > MAX_AUDIT_TAIL {
                    return Err(err(
                        ErrorCode::InvalidRequest,
                        "audit tail is limited to 10000 lines",
                    ));
                }
                let lines = {
                    let _audit = lock_ignore_poison(&self.shared.audit);
                    tail_lines(&self.shared.paths.home(), n)?
                };
                write_control(w, &DaemonMsg::AuditTailReply { lines })?;
                Ok(Flow::Continue)
            }
            ClientMsg::PolicyCounter { scope } => self.policy_counter(w, &scope),
            ClientMsg::PolicySign { scope } => self.policy_sign(w, &scope),
            ClientMsg::PolicySignConfirm { digest } => self.policy_sign_confirm(w, &digest),
            ClientMsg::PolicyCommit { digest } => self.policy_commit(w, &digest),
            ClientMsg::PolicyVerify { scope } => self.policy_verify(w, &scope),
            ClientMsg::PolicyUnpin { project } => self.policy_unpin(w, &project),
            ClientMsg::ApprovalsList => {
                require_unlocked(self.shared)?;
                let items = self.shared.approvals.snapshot();
                write_control(w, &DaemonMsg::ApprovalsReply { items })?;
                Ok(Flow::Continue)
            }
            ClientMsg::Approve { id } => self.resolve_approval(w, &id, true),
            ClientMsg::Deny { id } => self.resolve_approval(w, &id, false),
            ClientMsg::Subscribe => self.subscribe(w),
            ClientMsg::InboxList => self.inbox_list(w),
            ClientMsg::InboxAccept { entries, overwrite } => {
                self.inbox_accept(w, &entries, overwrite)
            }
            ClientMsg::InboxReject { id } => self.inbox_reject(w, &id),
            _ => Err(err(ErrorCode::InvalidRequest, "unsupported admin request")),
        }
    }

    /// `approve{id}` / `deny{id}`: resolves a pending approval
    /// (`approval_not_found` if it is not pending).
    fn resolve_approval(&mut self, w: &mut UnixStream, id: &str, approve: bool) -> PvResult<Flow> {
        require_unlocked(self.shared)?;
        self.shared
            .approvals
            .resolve(id, approve, ResolvedBy::Admin)?;
        write_control(w, &DaemonMsg::Ok)?;
        Ok(Flow::Continue)
    }

    /// `subscribe`: the pending approvals, then a live event stream until
    /// the vault locks, the daemon stops or the client goes away. The same
    /// connection accepts `approve{id}` / `deny{id}` inline (an unknown id
    /// gets an `error` and the stream continues); any other request ends it.
    fn subscribe(&mut self, w: &mut UnixStream) -> PvResult<Flow> {
        require_unlocked(self.shared)?;
        let (items, rx) = self.shared.approvals.subscribe();
        write_control(w, &DaemonMsg::ApprovalsReply { items })?;
        let out = Mutex::new(w.try_clone()?);
        let reader_done = AtomicBool::new(false);
        let shared: &DaemonShared = self.shared;
        std::thread::scope(|s| -> PvResult<()> {
            let (out, reader_done) = (&out, &reader_done);
            std::thread::Builder::new()
                .name("pvaultd-subscribe".into())
                .spawn_scoped(s, move || stream_events(shared, &rx, out, reader_done))?;
            self.watch_commands(out);
            reader_done.store(true, Ordering::SeqCst);
            Ok(())
        })?;
        Ok(Flow::Close)
    }

    /// The command half of a `subscribe` connection (no idle timeout: a
    /// watcher may sit silent for as long as it likes).
    fn watch_commands(&mut self, out: &Mutex<UnixStream>) {
        let violation = || {
            let peer = peer_info(&lock_ignore_poison(out));
            audit_protocol_violation(self.shared, "admin", peer);
        };
        loop {
            let frame = match self.reader.read_frame(IdlePolicy::NoIdleTimeout) {
                Ok(Some(frame)) => frame,
                Ok(None) => return,
                Err(e) => {
                    if e.code == ErrorCode::ProtocolViolation {
                        violation();
                    }
                    return;
                }
            };
            if frame.ty != FrameType::Control {
                return violation();
            }
            let (id, approve) = match parse_control::<ClientMsg>(&frame) {
                Ok(ClientMsg::Approve { id }) => (id, true),
                Ok(ClientMsg::Deny { id }) => (id, false),
                Ok(msg) if is_approver_msg(&msg) => return violation(),
                Ok(_) => return,
                Err(e) => {
                    if e.code == ErrorCode::ProtocolViolation {
                        violation();
                    }
                    return;
                }
            };
            let result = self.shared.require_audit().and_then(|()| {
                self.shared
                    .approvals
                    .resolve(&id, approve, ResolvedBy::Admin)
            });
            let reply = match result {
                Ok(()) => DaemonMsg::Ok,
                Err(e) => DaemonMsg::Error {
                    code: e.code,
                    message: e.message,
                },
            };
            if write_control(&mut *lock_ignore_poison(out), &reply).is_err() {
                return;
            }
        }
    }

    /// Decodes the latched body, applies `f`, persists it, audits `event`
    /// Applies `f` to `st`'s decoded `VaultBody`, persists (`persist_body`
    /// publishes, latches RAM + scrubber, then `fsync_dir`), and appends the
    /// audit event (tagging `socket` when called from a scoped `ctl` session).
    pub(crate) fn apply_secret_mutation<T>(
        shared: &DaemonShared,
        st: &mut UnlockedState,
        event: AuditEvent,
        name: &str,
        source_socket: Option<&str>,
        f: impl FnOnce(&mut VaultBody) -> PvResult<T>,
    ) -> PvResult<T> {
        let mut body = VaultBody::decode(st.body.as_slice())?;
        let out = f(&mut body)?;
        persist_body(shared, st, &body)?;
        drop(body);
        let mut fields = secret_fields(name);
        fields.socket = source_socket.map(str::to_owned);
        audit_unlocked(shared, st, event, &fields)?;
        Ok(out)
    }

    /// Runs `f` against `st.body`, persists the updated body, rebuilds the
    /// scrubber (inside `persist_body`), writes an audit entry for `name`,
    /// replies `ok`.
    fn mutate_body(
        &mut self,
        w: &mut UnixStream,
        event: AuditEvent,
        name: &str,
        f: impl FnOnce(&mut VaultBody) -> PvResult<()>,
    ) -> PvResult<Flow> {
        let shared = self.shared;
        with_unlocked(shared, |st| {
            Self::apply_secret_mutation(shared, st, event, name, None, f)
        })?;
        write_control(w, &DaemonMsg::Ok)?;
        Ok(Flow::Continue)
    }

    /// `inbox_list`: every inbox file (up to the list limit), classified
    /// against the latched `dk` / `ek` and the current secret names.
    fn inbox_list(&mut self, w: &mut UnixStream) -> PvResult<Flow> {
        let shared = self.shared;
        let items = with_unlocked(shared, |st| {
            let body = VaultBody::decode(st.body.as_slice())?;
            let dk = latched_dk(st)?;
            let listing = list_inbox(&shared.paths.inbox_dir(), &dk, &st.ek, &body)?;
            Ok(listing
                .into_iter()
                .map(|l| InboxEntryView {
                    id: l.id,
                    digest: hex_lower(&l.digest),
                    status: status_view(l.status),
                    name: l.name,
                    value_len: l.value_len,
                    created_unix: l.created_unix,
                })
                .collect::<Vec<_>>())
        })?;
        write_control(w, &DaemonMsg::InboxListReply { items })?;
        Ok(Flow::Continue)
    }

    /// Shared core of `inbox_accept` for both CLI (`source_socket = None`,
    /// `ctl_expectations = None`) and `ctl` (`source_socket = Some("admin:ctl")`,
    /// `ctl_expectations = Some((expected_gen, expectations))`).
    pub(crate) fn apply_inbox_accept(
        shared: &DaemonShared,
        st: &mut UnlockedState,
        entries: &[InboxAcceptEntry],
        overwrite: bool,
        source_socket: Option<&str>,
        ctl_expectations: Option<(u64, &[crate::ctl::wire::CtlInboxDestExpectation])>,
    ) -> PvResult<(Vec<String>, Vec<String>)> {
        if entries.len() > INBOX_LIST_LIMIT {
            return Err(err(ErrorCode::InvalidRequest, "too many inbox entries"));
        }
        let mut wanted = Vec::with_capacity(entries.len());
        for e in entries {
            if !is_valid_inbox_filename(&format!("{}.pvin", e.id)) {
                return Err(err(
                    ErrorCode::InboxEntryInvalid,
                    "inbox id must be 16 lowercase hex digits",
                ));
            }
            if wanted.iter().any(|(id, _): &(&str, _)| *id == e.id) {
                return Err(err(ErrorCode::InvalidRequest, "duplicate inbox id"));
            }
            wanted.push((e.id.as_str(), hex_decode::<32>(&e.digest)?));
        }
        if let Some((expected_gen, expectations)) = ctl_expectations {
            if expectations.len() != entries.len() {
                return Err(err(
                    ErrorCode::InvalidRequest,
                    "expectations length mismatch",
                ));
            }
            if st.generation != expected_gen {
                return Err(PvError::new(
                    ErrorCode::InboxDigestMismatch,
                    "vault changed since inbox was listed",
                ));
            }
        }
        let dir = shared.paths.inbox_dir();
        let dk = latched_dk(st)?;
        let mut items = Vec::with_capacity(wanted.len());
        for (id, expected) in &wanted {
            let (bytes, actual) = read_inbox_file(&dir, id)?;
            if !macs_equal(&actual, expected) {
                return Err(PvError::new(
                    ErrorCode::InboxDigestMismatch,
                    format!("inbox entry {id} changed since it was listed"),
                ));
            }
            items.push((*id, open_inbox_item(&bytes, &dk, &st.ek)?));
        }
        drop(dk);

        let mut body = VaultBody::decode(st.body.as_slice())?;
        if let Some((_, expectations)) = ctl_expectations {
            // Ctl-only: reject duplicate destination names in one batch and
            // verify every destination state against the reviewed expectation.
            let mut seen_names = std::collections::HashSet::with_capacity(items.len());
            let audit_key = super::key32(&st.audit_mac_key)?;
            for ((_, item), expected_dest) in items.iter().zip(expectations.iter()) {
                if !seen_names.insert(item.name.as_str()) {
                    return Err(err(
                        ErrorCode::InvalidRequest,
                        "duplicate destination secret name in inbox_accept batch",
                    ));
                }
                match (body.secret(&item.name), expected_dest) {
                    (None, crate::ctl::wire::CtlInboxDestExpectation::Absent {}) => {}
                    (
                        Some(existing),
                        crate::ctl::wire::CtlInboxDestExpectation::Present {
                            updated_unix,
                            rotations,
                            tag,
                        },
                    ) if existing.updated_unix == *updated_unix
                        && existing.rotations == *rotations
                        && crate::ctl::wire::secret_change_tag(
                            &audit_key,
                            &existing.name,
                            existing.value.as_slice(),
                        ) == *tag => {}
                    _ => {
                        return Err(PvError::new(
                            ErrorCode::InboxDigestMismatch,
                            format!(
                                "destination secret {:?} changed since inbox was listed",
                                item.name
                            ),
                        ));
                    }
                }
            }
        }

        let (mut imported, mut skipped) = (Vec::new(), Vec::new());
        let result = (|| -> PvResult<()> {
            for (id, item) in &items {
                let exists = body.secret(&item.name).is_some();
                if exists && !overwrite {
                    skipped.push((*id).to_owned());
                    continue;
                }
                let mut next = body.clone();
                if exists {
                    next.secret_rotate(&item.name, &item.value, now_unix())?;
                } else {
                    next.secret_set(&item.name, &item.value, now_unix())?;
                }
                persist_body(shared, st, &next)?;
                body = next;
                imported.push((*id).to_owned());
                audit_unlocked(
                    shared,
                    st,
                    AuditEvent::InboxAccept,
                    &AuditFields {
                        argv: Some(vec![(*id).to_owned(), item.name.clone()]),
                        socket: source_socket.map(str::to_owned),
                        ..AuditFields::default()
                    },
                )?;
                match std::fs::remove_file(dir.join(format!("{id}.pvin"))) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
            }
            Ok(())
        })();
        drop(body);
        result.map(|()| (imported, skipped))
    }

    /// `inbox_accept{entries, overwrite}`: every `(id, digest)` pair is
    /// re-read and must match its digest (`inbox_digest_mismatch`) and open
    /// cleanly before anything is imported, so a bad batch changes nothing.
    /// Then, per entry: a name collision without `overwrite` is skipped
    /// (file kept); otherwise `secret_set` / `secret_rotate` → persist →
    /// unlink → audit `inbox_accept` (`argv = [id, name]`). The scrubber is
    /// rebuilt whenever anything was imported. Replies with imported and
    /// skipped ids.
    fn inbox_accept(
        &mut self,
        w: &mut UnixStream,
        entries: &[InboxAcceptEntry],
        overwrite: bool,
    ) -> PvResult<Flow> {
        let shared = self.shared;
        let (imported, skipped) = with_unlocked(shared, |st| {
            Self::apply_inbox_accept(shared, st, entries, overwrite, None, None)
        })?;
        write_control(w, &DaemonMsg::InboxAcceptReply { imported, skipped })?;
        Ok(Flow::Continue)
    }

    /// Shared core of `inbox_reject`: unlinks `inbox/<id>.pvin` (without
    /// touching `st.body` or `st.scrubber`) and audits `inbox_reject`.
    pub(crate) fn apply_inbox_reject(
        shared: &DaemonShared,
        st: &mut UnlockedState,
        id: &str,
        source_socket: Option<&str>,
    ) -> PvResult<()> {
        if !is_valid_inbox_filename(&format!("{id}.pvin")) {
            return Err(err(
                ErrorCode::InboxEntryInvalid,
                "inbox id must be 16 lowercase hex digits",
            ));
        }
        match std::fs::remove_file(shared.paths.inbox_dir().join(format!("{id}.pvin"))) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(PvError::new(
                    ErrorCode::InboxEntryInvalid,
                    format!("no inbox entry {id}"),
                ));
            }
            Err(e) => return Err(e.into()),
        }
        audit_unlocked(
            shared,
            st,
            AuditEvent::InboxReject,
            &AuditFields {
                argv: Some(vec![id.to_owned()]),
                socket: source_socket.map(str::to_owned),
                ..AuditFields::default()
            },
        )
    }

    /// `inbox_reject{id}`: unlinks `inbox/<id>.pvin` (even a corrupt or
    /// foreign entry; a symlink is removed, never followed) and audits
    /// `inbox_reject`.
    fn inbox_reject(&mut self, w: &mut UnixStream, id: &str) -> PvResult<Flow> {
        let shared = self.shared;
        with_unlocked(shared, |st| Self::apply_inbox_reject(shared, st, id, None))?;
        write_control(w, &DaemonMsg::Ok)?;
        Ok(Flow::Continue)
    }

    /// Audits a rate-limited attempt and replies `rate_limited`.
    pub(crate) fn rate_limited(&self, w: &mut UnixStream, retry_after_secs: u64) -> PvResult<Flow> {
        audit_event(
            self.shared,
            AuditEvent::AdminAuth,
            &auth_fields(Some(ErrorCode::RateLimited)),
        )?;
        write_control(w, &DaemonMsg::RateLimited { retry_after_secs })?;
        Ok(Flow::Close)
    }

    fn auth_init(&mut self, w: &mut UnixStream) -> PvResult<Flow> {
        // Backoff is checked before any crypto or disk read.
        if let Err(retry_after_secs) = self.rate_check() {
            return self.rate_limited(w, retry_after_secs);
        }
        let nonce_s: [u8; 32] = random_array()?;
        let (salt, kdf_id, locked) = {
            let guard = lock_ignore_poison(&self.shared.state);
            match &*guard {
                // Never consult the file while unlocked: a swapped-in vault
                // must not change which password authenticates.
                VaultState::Unlocked(st) => (st.salt, st.kdf_id.as_byte(), false),
                VaultState::Locked => {
                    drop(guard);
                    let bytes = read_vault_file(&self.shared.paths.vault_pv())?;
                    let hdr = parse_header(&bytes)?;
                    (hdr.salt, hdr.kdf_id.as_byte(), true)
                }
            }
        };
        self.pending_challenge = Some(nonce_s);
        write_control(
            w,
            &DaemonMsg::AuthChallenge {
                nonce_s: hex_lower(&nonce_s),
                salt: hex_lower(&salt),
                kdf_id,
                locked,
            },
        )?;
        Ok(Flow::Continue)
    }

    /// Takes the pending challenge and decodes the client nonce and MAC.
    fn take_challenge(
        &mut self,
        nonce_c: &str,
        client_mac: &str,
    ) -> PvResult<([u8; 32], [u8; 32], [u8; 32])> {
        let nonce_s = self
            .pending_challenge
            .take()
            .ok_or_else(|| err(ErrorCode::InvalidRequest, "no pending auth challenge"))?;
        let nonce_c = hex_decode::<32>(nonce_c)?;
        let mac = hex_decode::<32>(client_mac)?;
        Ok((nonce_s, nonce_c, mac))
    }

    fn auth_response(
        &mut self,
        w: &mut UnixStream,
        nonce_c: &str,
        client_mac_hex: &str,
    ) -> PvResult<Flow> {
        let (nonce_s, nonce_c, mac) = self.take_challenge(nonce_c, client_mac_hex)?;
        let outcome = {
            let guard = lock_ignore_poison(&self.shared.state);
            // Re-check under `state` so parallel pre-opened bursts serialize
            // with `record_failure` (obeys lock order: state -> rate_limiter -> audit).
            if let Err(retry_after_secs) = self.rate_check() {
                audit_in_state(
                    self.shared,
                    &guard,
                    AuditEvent::AdminAuth,
                    &auth_fields(Some(ErrorCode::RateLimited)),
                )?;
                Err(retry_after_secs)
            } else {
                let VaultState::Unlocked(st) = &*guard else {
                    return Err(err(ErrorCode::VaultLocked, "vault is locked"));
                };
                let k_auth = key32(&st.k_auth)?;
                if !macs_equal(&mac, &client_mac(&k_auth, &nonce_s, &nonce_c)) {
                    self.record_failure();
                    let _ = audit_unlocked(
                        self.shared,
                        st,
                        AuditEvent::AdminAuth,
                        &auth_fields(Some(ErrorCode::AuthFailed)),
                    );
                    return Err(err(ErrorCode::AuthFailed, "authentication failed"));
                }
                audit_unlocked(self.shared, st, AuditEvent::AdminAuth, &auth_fields(None))?;
                Ok(DaemonMsg::AuthOk {
                    server_mac: hex_lower(&server_mac(&k_auth, &nonce_s, &nonce_c)),
                    generation: Some(st.generation),
                    last_write_unix: Some(st.last_write_unix),
                })
            }
        };
        let reply = match outcome {
            Ok(reply) => reply,
            Err(retry_after_secs) => {
                write_control(w, &DaemonMsg::RateLimited { retry_after_secs })?;
                return Ok(Flow::Close);
            }
        };
        self.record_success();
        self.authenticated = true;
        write_control(w, &reply)?;
        Ok(Flow::Continue)
    }

    fn auth_unlock(
        &mut self,
        w: &mut UnixStream,
        nonce_c: &str,
        client_mac_hex: &str,
        ttl_secs: u64,
    ) -> PvResult<Flow> {
        let root = self.root_frame()?;
        let (nonce_s, nonce_c, mac) = self.take_challenge(nonce_c, client_mac_hex)?;
        let Some(done) = self.unlock_with_root(
            w,
            root,
            nonce_s,
            nonce_c,
            mac,
            ttl_secs,
            UnlockFlavor::Admin,
        )?
        else {
            return Ok(Flow::Close);
        };
        self.record_success();
        self.authenticated = true;
        write_control(
            w,
            &DaemonMsg::AuthOk {
                server_mac: hex_lower(&done.server_mac),
                generation: Some(done.generation),
                last_write_unix: Some(done.last_write_unix),
            },
        )?;
        Ok(Flow::Continue)
    }

    /// The unlock core shared by `auth_unlock` and `ctl_unlock`: opens the
    /// vault with `root`, verifies the flavor's client MAC, latches the
    /// unlocked state, audits, verifies the global policy, clamps the TTL
    /// and binds named sockets once `state` is released.
    ///
    /// `Ok(None)` means `rate_limited` was already written (the caller
    /// closes). It never sets `authenticated` and never calls
    /// `record_success`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn unlock_with_root(
        &mut self,
        w: &mut UnixStream,
        root: RootKey,
        nonce_s: [u8; 32],
        nonce_c: [u8; 32],
        mac: [u8; 32],
        ttl_secs: u64,
        flavor: UnlockFlavor,
    ) -> PvResult<Option<UnlockDone>> {
        let fields = |base: AuditFields| unlock_fields(flavor, base);
        let mut guard = lock_ignore_poison(&self.shared.state);
        // Re-check under `state` so parallel pre-opened unlock bursts serialize
        // with `record_failure` (obeys lock order: state -> rate_limiter -> audit).
        if let Err(retry_after_secs) = self.rate_check() {
            audit_in_state(
                self.shared,
                &guard,
                AuditEvent::AdminAuth,
                &fields(auth_fields(Some(ErrorCode::RateLimited))),
            )?;
            drop(guard);
            write_control(w, &DaemonMsg::RateLimited { retry_after_secs })?;
            return Ok(None);
        }
        if matches!(&*guard, VaultState::Unlocked(_)) {
            return Err(err(ErrorCode::InvalidRequest, "vault already unlocked"));
        }
        let bytes = read_vault_file(&self.shared.paths.vault_pv())?;
        // Failure entries are best effort: the client still gets the real
        // authentication error (a failed write clears `audit_healthy`).
        let opened = match open_vault(&bytes, root) {
            Ok(o) => o,
            Err(e) => {
                self.record_failure();
                let code = if e.code == ErrorCode::WrongPasswordOrTampered {
                    e.code
                } else {
                    ErrorCode::AuthFailed
                };
                let _ = audit_in_state(
                    self.shared,
                    &guard,
                    AuditEvent::AdminAuth,
                    &fields(auth_fields(Some(code))),
                );
                return Err(e);
            }
        };
        drop(bytes);
        let body = VaultBody::decode(&opened.body_plain)?;
        let expected = match flavor {
            UnlockFlavor::Admin => client_mac(&opened.k_auth, &nonce_s, &nonce_c),
            UnlockFlavor::Ctl => {
                ctl_unlock_client_mac(&opened.k_auth, &nonce_s, &nonce_c, ttl_secs)
            }
        };
        if !macs_equal(&mac, &expected) {
            self.record_failure();
            let _ = audit_in_state(
                self.shared,
                &guard,
                AuditEvent::AdminAuth,
                &fields(auth_fields(Some(ErrorCode::WrongPasswordOrTampered))),
            );
            return Err(err(
                ErrorCode::WrongPasswordOrTampered,
                "wrong password or tampered vault",
            ));
        }
        let signing_key = SigningSecretKey::from_seed(SigningAlgorithm::MlDsa87, *body.signer_seed);
        let st = UnlockedState {
            salt: opened.header.salt,
            kdf_id: opened.header.kdf_id,
            k_auth: LockedBuf::from_slice(&*opened.k_auth)?,
            k_pwbody: LockedBuf::from_slice(&*opened.k_pwbody)?,
            dk: LockedBuf::from_slice(opened.dk.as_bytes())?,
            body: LockedBuf::from_slice(&opened.body_plain)?,
            ek: opened.header.ek.clone(),
            stable_prefix: opened.stable_prefix.clone(),
            generation: opened.header.generation,
            last_vault_digest: opened.file_digest,
            last_write_unix: body.last_write_unix,
            signing_key,
            audit_mac_key: LockedBuf::from_slice(&*body.audit_mac_key)?,
            // Re-capped below once the policy has been verified.
            deadline: Instant::now() + Duration::from_secs(ttl_secs.clamp(1, 60)),
            policy_cache: Default::default(),
            accepted: BTreeMap::new(),
            scrubber: Arc::new(Scrubber::empty()),
            unlock_epoch: self.shared.unlock_epoch.fetch_add(1, Ordering::SeqCst) + 1,
        };
        drop(body);
        drop(opened);
        let generation = st.generation;
        *guard = VaultState::Unlocked(Box::new(st));
        // The output scrubber covers every stored secret from the start.
        let latched = match &mut *guard {
            VaultState::Unlocked(st) => rebuild_scrubber(st),
            VaultState::Locked => Err(err(ErrorCode::VaultLocked, "vault is locked")),
        };
        // MACed with the freshly latched key. Without its audit entries the
        // vault does not stay unlocked.
        let audited = latched
            .and_then(|()| {
                audit_in_state(
                    self.shared,
                    &guard,
                    AuditEvent::AdminAuth,
                    &fields(auth_fields(None)),
                )
            })
            .and_then(|()| {
                audit_in_state(
                    self.shared,
                    &guard,
                    AuditEvent::Unlock,
                    &fields(AuditFields {
                        generation: Some(generation),
                        ..AuditFields::default()
                    }),
                )
            });
        // Unlock step 7: eagerly verify the global policy. An invalid policy
        // is audited but never fails the unlock, so the admin can repair it.
        let audited = audited.and_then(|()| {
            let VaultState::Unlocked(st) = &mut *guard else {
                return Err(err(ErrorCode::VaultLocked, "vault is locked"));
            };
            let verified = match verify_global_policy(self.shared, st) {
                Ok(policy) => Some(policy),
                Err(d) => {
                    audit_unlocked(
                        self.shared,
                        st,
                        AuditEvent::PolicyReject,
                        &policy_fields(SCOPE_GLOBAL, Some(d.code.as_str()), None),
                    )?;
                    None
                }
            };
            let ttl = clamp_ttl(st, ttl_secs);
            st.deadline = Instant::now() + Duration::from_secs(ttl);
            // After the clamp: `PNAVCTRL-V` binds the clamped TTL.
            let k_auth = key32(&st.k_auth)?;
            let server_mac = match flavor {
                UnlockFlavor::Admin => server_mac(&k_auth, &nonce_s, &nonce_c),
                UnlockFlavor::Ctl => ctl_unlock_server_mac(&k_auth, &nonce_s, &nonce_c, ttl),
            };
            let done = UnlockDone {
                server_mac,
                ttl_secs: ttl,
                generation: st.generation,
                last_write_unix: st.last_write_unix,
            };
            Ok((done, verified))
        });
        let (done, verified) = match audited {
            Ok(done) => done,
            Err(e) => {
                let old = std::mem::replace(&mut *guard, VaultState::Locked);
                self.shared.notify_ttl();
                drop(guard);
                drop(old);
                return Err(e);
            }
        };
        self.shared.notify_ttl();
        drop(guard);
        // Only a verified policy binds named sockets; `state` is released
        // first because their accept threads lock it. A socket that cannot
        // be bound does not fail the unlock.
        if let Some(policy) = verified {
            let _ = reconcile_named_sockets(self.shared, &policy);
        }
        Ok(Some(done))
    }

    fn passwd_rewrap(
        &mut self,
        w: &mut UnixStream,
        new_salt: &str,
        new_kdf_id: u8,
        weak_password: bool,
    ) -> PvResult<Flow> {
        let new_root = self.root_frame()?;
        let new_salt = hex_decode::<16>(new_salt)?;
        let new_kdf = KdfId::from_byte(new_kdf_id)?;
        let shared = self.shared;
        with_unlocked(shared, |st| {
            let path = shared.paths.vault_pv();
            check_disk_unchanged(&path, &st.last_vault_digest)?;
            let mut body = VaultBody::decode(st.body.as_slice())?;
            body.set_weak_password(weak_password);
            let now = now_unix();
            body.last_write_unix = now;
            let plain = body.encode();
            drop(body);
            check_write_size(plain.len())?;

            let dk = latched_dk(st)?;
            let generation = st
                .generation
                .checked_add(1)
                .ok_or_else(|| err(ErrorCode::VaultFull, "generation overflow"))?;
            let sealed = seal_full(
                &new_root,
                new_kdf,
                &new_salt,
                &st.ek,
                &dk,
                generation,
                &plain,
                &mut getrandom::SysRng,
            )?;
            drop(dk);
            let prefix = sealed
                .get(..STABLE_PREFIX_LEN)
                .ok_or_else(|| err(ErrorCode::CryptoError, "sealed vault too short"))?
                .to_vec();
            let keys = derive_keys(&new_root);
            let k_auth = LockedBuf::from_slice(&*keys.k_auth)?;
            let k_pwbody = LockedBuf::from_slice(&*keys.k_pwbody)?;
            drop(keys);
            let body_buf = LockedBuf::from_slice(&plain)?;

            fs_io::write_atomic(&path, &sealed, 0o600, true)?;

            st.salt = new_salt;
            st.kdf_id = new_kdf;
            st.k_auth = k_auth;
            st.k_pwbody = k_pwbody;
            st.stable_prefix = prefix;
            st.generation = generation;
            st.last_vault_digest = file_digest(&sealed);
            st.last_write_unix = now;
            st.body = body_buf;
            audit_unlocked(
                shared,
                st,
                AuditEvent::VaultPasswd,
                &AuditFields {
                    generation: Some(generation),
                    ..AuditFields::default()
                },
            )
        })?;
        drop(new_root);
        write_control(w, &DaemonMsg::Ok)?;
        Ok(Flow::Continue)
    }

    /// `policy_counter{scope}`: the stored rollback counter and whether an
    /// accepted parsed policy for the scope is held in RAM.
    fn policy_counter(&mut self, w: &mut UnixStream, scope: &str) -> PvResult<Flow> {
        let scope_str = PolicyScope::parse(scope)?.as_scope_string();
        let (stored_counter, baseline_available) = with_unlocked(self.shared, |st| {
            let body = VaultBody::decode(st.body.as_slice())?;
            Ok((
                body.counter(&scope_str).map(|c| c.version),
                accepted_policy(st, &scope_str).is_some(),
            ))
        })?;
        write_control(
            w,
            &DaemonMsg::PolicyCounterReply {
                scope: scope_str,
                stored_counter,
                baseline_available,
            },
        )?;
        Ok(Flow::Continue)
    }

    /// `policy_sign{scope}` + `PolicyBytes`: validates the candidate, holds
    /// it on this connection and replies with a semantic preview.
    fn policy_sign(&mut self, w: &mut UnixStream, scope: &str) -> PvResult<Flow> {
        // A new candidate always replaces an older one.
        self.pending_sign = None;
        let frame = self.data_frame(FrameType::PolicyBytes)?;
        let scope = PolicyScope::parse(scope)?;
        if frame.body.len() > scope.max_len() {
            return Err(err(
                ErrorCode::PolicyInvalid,
                &format!("policy exceeds {} bytes", scope.max_len()),
            ));
        }
        let bytes = frame.body.to_vec();
        drop(frame);
        let shared = self.shared;
        let (pending, preview) =
            with_unlocked(shared, |st| prepare_policy_sign(shared, st, scope, bytes))?;
        self.pending_sign = Some(pending);
        write_control(w, &preview)?;
        Ok(Flow::Continue)
    }

    /// The pending candidate whose hex digest is `digest`.
    fn pending_for(&self, digest: &str) -> PvResult<&PendingPolicySign> {
        let want = hex_decode::<32>(digest)?;
        self.pending_sign
            .as_ref()
            .filter(|p| macs_equal(&p.candidate_digest, &want))
            .ok_or_else(|| {
                err(
                    ErrorCode::InvalidRequest,
                    "no pending policy_sign with this digest on this connection",
                )
            })
    }

    /// `policy_sign_confirm{digest}`: signs the held candidate. Counters and
    /// `vault.pv` are untouched until `policy_commit`.
    fn policy_sign_confirm(&mut self, w: &mut UnixStream, digest: &str) -> PvResult<Flow> {
        let shared = self.shared;
        let pending = self.pending_for(digest)?;
        let sig_text = with_unlocked(shared, |st| {
            check_pending_base(st, pending).map_err(|e| {
                conflict_message(
                    e,
                    "the policy changed since this candidate was previewed; re-run the command",
                )
            })?;
            sign_policy(
                &st.signing_key,
                &pending.scope,
                &pending.candidate_bytes,
                pending.version,
                &mut getrandom::SysRng,
            )
        })?;
        let digest = hex_lower(&pending.candidate_digest);
        write_control(w, &DaemonMsg::PolicySignature { digest, sig_text })?;
        Ok(Flow::Continue)
    }

    /// `policy_commit{digest}`: verifies the pair the client wrote, advances
    /// the scope's counter and accepts the policy.
    fn policy_commit(&mut self, w: &mut UnixStream, digest: &str) -> PvResult<Flow> {
        let shared = self.shared;
        let pending = self.pending_for(digest)?;
        let global = with_unlocked(shared, |st| {
            check_pending_base(st, pending).map_err(|e| {
                conflict_message(
                    e,
                    "the policy changed before this commit was recorded; \
                     run pvault policy verify (and sign again if it fails)",
                )
            })?;
            commit_policy(shared, st, pending, None)
        })?;
        self.pending_sign = None;
        // `state` is released: rebind the named sockets for the new global
        // policy. The commit itself already succeeded, so a socket that
        // cannot be bound does not fail it.
        if let Some(policy) = global {
            let _ = reconcile_named_sockets(self.shared, &policy);
        }
        write_control(w, &DaemonMsg::Ok)?;
        Ok(Flow::Continue)
    }

    /// `policy_verify{scope}`: verifies the on-disk pair (self-healing an
    /// uncommitted newer pair) and reports the outcome.
    fn policy_verify(&mut self, w: &mut UnixStream, scope: &str) -> PvResult<Flow> {
        let scope = PolicyScope::parse(scope)?;
        let shared = self.shared;
        let reply = with_unlocked(shared, |st| verify_scope(shared, st, &scope))?;
        write_control(w, &reply)?;
        Ok(Flow::Continue)
    }

    /// `policy_unpin{project}`: forgets a registered project.
    fn policy_unpin(&mut self, w: &mut UnixStream, project: &str) -> PvResult<Flow> {
        let given = PolicyScope::parse(&format!("{SCOPE_PROJECT_PREFIX}{project}"))?;
        // A directory that still exists may be named through a symlink.
        let canonical = std::fs::canonicalize(project)
            .ok()
            .map(PolicyScope::Project)
            .filter(|c| *c != given);
        let shared = self.shared;
        with_unlocked(shared, |st| {
            let mut body = VaultBody::decode(st.body.as_slice())?;
            let scope_str = std::iter::once(&given)
                .chain(canonical.as_ref())
                .map(PolicyScope::as_scope_string)
                .find(|s| body.counter(s).is_some())
                .ok_or_else(|| err(ErrorCode::InvalidRequest, "project is not registered"))?;
            body.remove_counter(&scope_str);
            persist_body(shared, st, &body)?;
            st.accepted.remove(&scope_str);
            audit_unlocked(
                shared,
                st,
                AuditEvent::PolicyUnpin,
                &policy_fields(&scope_str, None, None),
            )
        })?;
        write_control(w, &DaemonMsg::Ok)?;
        Ok(Flow::Continue)
    }
}

/// The active verified global policy, or the denial as an error.
fn require_global(
    shared: &DaemonShared,
    st: &mut UnlockedState,
) -> PvResult<Arc<crate::policy::schema::GlobalPolicy>> {
    verify_global_policy_pv(shared, st)?.map_err(|d| {
        PvError::new(
            deny_error_code(d.code),
            format!("global policy: {}", d.message),
        )
    })
}

/// Validates a `policy_sign` candidate and builds its preview.
pub(crate) fn prepare_policy_sign(
    shared: &DaemonShared,
    st: &mut UnlockedState,
    scope: PolicyScope,
    bytes: Vec<u8>,
) -> PvResult<(PendingPolicySign, DaemonMsg)> {
    let scope_str = scope.as_scope_string();
    let version = read_top_level_version(&bytes)?;
    let parsed = match &scope {
        PolicyScope::Global => ParsedPolicy::Global(parse_global_policy(
            &bytes,
            &validation_context(&shared.paths),
        )?),
        PolicyScope::Project(dir) => {
            if std::fs::canonicalize(dir).ok().as_deref() != Some(dir.as_path()) {
                return Err(err(
                    ErrorCode::InvalidRequest,
                    "project directory must exist and be canonical",
                ));
            }
            let global = require_global(shared, st)?;
            ParsedPolicy::Manifest(parse_project_manifest(&bytes, dir, &global)?)
        }
    };
    let parsed_version = match &parsed {
        ParsedPolicy::Global(gp) => gp.version,
        ParsedPolicy::Manifest(m) => m.version,
    };
    if parsed_version != version {
        return Err(err(
            ErrorCode::PolicyInvalid,
            "top-level version line does not match the parsed version",
        ));
    }
    let body = VaultBody::decode(st.body.as_slice())?;
    let stored = body.counter(&scope_str).map_or(0, |c| c.version);
    drop(body);
    if version <= stored {
        return Err(PvError::new(
            ErrorCode::PolicyRollback,
            format!("candidate version {version} is not newer than the committed version {stored}"),
        ));
    }
    let base_accepted_digest = st.accepted.get(&scope_str).copied();
    let baseline = accepted_policy(st, &scope_str);
    let (summary, diff) = match (&parsed, baseline.as_deref()) {
        (ParsedPolicy::Global(new), old) => {
            let old = match old {
                Some(ParsedPolicy::Global(o)) => Some(o),
                _ => None,
            };
            (semantic_summary_global(new), semantic_diff_global(old, new))
        }
        (ParsedPolicy::Manifest(new), old) => {
            let old = match old {
                Some(ParsedPolicy::Manifest(o)) => Some(o),
                _ => None,
            };
            (
                semantic_summary_manifest(new),
                semantic_diff_manifest(old, new),
            )
        }
    };
    let baseline = if baseline.is_some() {
        "available"
    } else {
        "unavailable"
    };
    let candidate_digest = *blake3::hash(&bytes).as_bytes();
    let preview = DaemonMsg::PolicySignPreview {
        scope: scope_str,
        digest: hex_lower(&candidate_digest),
        version,
        baseline: baseline.to_owned(),
        summary,
        diff: diff.lines,
        warnings: diff.warnings,
    };
    Ok((
        PendingPolicySign {
            scope,
            candidate_bytes: bytes,
            candidate_digest,
            version,
            parsed,
            base_accepted_digest,
            base_counter: stored,
        },
        preview,
    ))
}

/// `policy_conflict` unless the scope's accepted digest and stored counter
/// still equal those recorded when `pending` was previewed (`None → Some`
/// counts as a change). The caller holds `state`.
pub(crate) fn check_pending_base(st: &UnlockedState, pending: &PendingPolicySign) -> PvResult<()> {
    let scope_str = pending.scope.as_scope_string();
    let stored = VaultBody::decode(st.body.as_slice())?
        .counter(&scope_str)
        .map_or(0, |c| c.version);
    if st.accepted.get(&scope_str).copied() != pending.base_accepted_digest
        || stored != pending.base_counter
    {
        return Err(err(
            ErrorCode::PolicyConflict,
            "the policy changed since this candidate was previewed",
        ));
    }
    Ok(())
}

/// Replaces the message of a `policy_conflict` error, keeping other errors.
fn conflict_message(e: PvError, message: &str) -> PvError {
    if e.code == ErrorCode::PolicyConflict {
        err(ErrorCode::PolicyConflict, message)
    } else {
        e
    }
}

/// Verifies the on-disk pair written for `pending`, advances its counter,
/// accepts it and audits `policy_sign`. Returns the new policy for a
/// `global` commit (for [`reconcile_named_sockets`] once `state` is
/// released).
pub(crate) fn commit_policy(
    shared: &DaemonShared,
    st: &mut UnlockedState,
    pending: &PendingPolicySign,
    source_socket: Option<&str>,
) -> PvResult<Option<Arc<GlobalPolicy>>> {
    let scope = &pending.scope;
    let scope_str = scope.as_scope_string();
    let invalid = |msg: &str| PvError::new(scope.invalid_code(), msg);
    let (policy_path, sig_path) = scope.files(&shared.paths);
    let (file_bytes, sig_bytes) = read_policy_pair(&policy_path, &sig_path, scope.max_len())?
        .ok_or_else(|| invalid("the signed policy files were not written"))?;
    if !macs_equal(
        blake3::hash(&file_bytes).as_bytes(),
        &pending.candidate_digest,
    ) {
        return Err(invalid("the on-disk policy is not the confirmed candidate"));
    }
    let vk = st.signing_key.public_key();
    let version = verify_policy_pair(&vk, scope, &file_bytes, &sig_bytes)?;
    let digest = pair_digest(&file_bytes, &sig_bytes);
    let mut body = VaultBody::decode(st.body.as_slice())?;
    match check_rollback(body.counter(&scope_str), version, &digest)? {
        RollbackVerdict::Advance { version, digest } => {
            body.set_counter(&scope_str, version, digest)
        }
        RollbackVerdict::Committed => {
            return Err(PvError::new(
                ErrorCode::PolicyRollback,
                "this policy version is already committed",
            ))
        }
    }
    persist_body(shared, st, &body)?;
    st.policy_cache.insert(digest, pending.parsed.clone());
    // Pending approvals were evaluated against the replaced policy: cancel
    // those depending on this scope (all of them for `global`). For
    // `global` this runs before `accept_global` revokes the approver
    // streams, so they still receive the cancellations.
    shared.approvals.cancel_matching_scope(&scope_str);
    if matches!(scope, PolicyScope::Global) {
        accept_global(shared, st, digest);
    } else {
        st.accepted.insert(scope_str.clone(), digest);
    }
    audit_unlocked(
        shared,
        st,
        AuditEvent::PolicySign,
        &policy_fields(&scope_str, None, source_socket),
    )?;
    Ok(match &pending.parsed {
        ParsedPolicy::Global(gp) => Some(Arc::new(gp.clone())),
        ParsedPolicy::Manifest(_) => None,
    })
}

/// A failed `policy_verify_reply`.
fn verify_failed(
    scope: String,
    code: ErrorCode,
    message: String,
    registered_projects: Vec<String>,
) -> DaemonMsg {
    DaemonMsg::PolicyVerifyReply {
        scope,
        ok: false,
        code: Some(code),
        message: Some(message),
        version: None,
        signer: None,
        pair_digest: None,
        summary: Vec::new(),
        registered_projects,
    }
}

/// Builds the `policy_verify_reply` for `scope`.
fn verify_scope(
    shared: &DaemonShared,
    st: &mut UnlockedState,
    scope: &PolicyScope,
) -> PvResult<DaemonMsg> {
    let scope_str = scope.as_scope_string();
    let signer = format_fingerprint(&st.signing_key.public_key().fingerprint());
    let global = verify_global_policy_pv(shared, st)?;
    match scope {
        PolicyScope::Global => {
            let registered: Vec<String> = VaultBody::decode(st.body.as_slice())?
                .registered_projects()
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            let gp = match global {
                Ok(gp) => gp,
                Err(d) => {
                    return Ok(verify_failed(
                        scope_str,
                        deny_error_code(d.code),
                        d.message,
                        registered,
                    ))
                }
            };
            let digest = st.accepted.get(SCOPE_GLOBAL).copied();
            Ok(DaemonMsg::PolicyVerifyReply {
                scope: scope_str,
                ok: true,
                code: None,
                message: None,
                version: Some(gp.version),
                signer: Some(signer),
                pair_digest: digest.map(|d| hex_lower(&d)),
                summary: semantic_summary_global(&gp),
                registered_projects: registered,
            })
        }
        PolicyScope::Project(dir) => {
            let gp = match global {
                Ok(gp) => gp,
                Err(d) => {
                    return Ok(verify_failed(
                        scope_str,
                        deny_error_code(d.code),
                        format!("global policy: {}", d.message),
                        Vec::new(),
                    ))
                }
            };
            verify_project(shared, st, dir, &gp, scope_str, signer)
        }
    }
}

fn verify_project(
    shared: &DaemonShared,
    st: &mut UnlockedState,
    dir: &Path,
    global: &crate::policy::schema::GlobalPolicy,
    scope_str: String,
    signer: String,
) -> PvResult<DaemonMsg> {
    let mut body = VaultBody::decode(st.body.as_slice())?;
    let counter = body.counter(&scope_str).cloned();
    let vk = st.signing_key.public_key();
    let loaded = load_manifest(dir, global, &vk, counter.as_ref(), counter.is_some());
    let (manifest, version, digest, verdict) = match loaded {
        Ok((
            ManifestLoad::Present {
                manifest,
                version,
                pair_digest,
            },
            verdict,
        )) => (manifest, version, pair_digest, verdict),
        Ok((ManifestLoad::Missing, _)) => {
            return Ok(verify_failed(
                scope_str,
                ErrorCode::ManifestMissing,
                format!(
                    "{} has no .pvault.toml and is not a registered project",
                    dir.display()
                ),
                Vec::new(),
            ))
        }
        Err(d) => {
            let e = denial_err(d);
            return Ok(verify_failed(scope_str, e.code, e.message, Vec::new()));
        }
    };
    if let Some(RollbackVerdict::Advance { version, digest }) = verdict {
        body.set_counter(&scope_str, version, digest);
        persist_body(shared, st, &body)?;
    }
    let summary = semantic_summary_manifest(&manifest);
    st.policy_cache
        .insert(digest, ParsedPolicy::Manifest(manifest));
    st.accepted.insert(scope_str.clone(), digest);
    Ok(DaemonMsg::PolicyVerifyReply {
        scope: scope_str,
        ok: true,
        code: None,
        message: None,
        version: Some(version),
        signer: Some(signer),
        pair_digest: Some(hex_lower(&digest)),
        summary,
        registered_projects: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limiter_threshold_and_doubling() {
        let mut rl = RateLimiter::new();
        let mut now = Instant::now();
        for _ in 1..AUTH_FAILURE_THRESHOLD {
            assert_eq!(rl.record_failure(now), None);
            assert_eq!(rl.check(now), Ok(()));
        }
        let expected = [30, 60, 120, 240, 480, 900, 900, 900];
        for want in expected {
            assert_eq!(rl.record_failure(now), Some(want));
            assert!(rl.check(now).is_err());
            now += Duration::from_secs(want);
            assert_eq!(rl.check(now), Ok(()));
        }
        // Many more failures never overflow and stay capped.
        for _ in 0..100 {
            assert_eq!(rl.record_failure(now), Some(BACKOFF_MAX_SECS));
        }
        rl.record_success();
        assert_eq!(rl.check(now), Ok(()));
        assert_eq!(rl.record_failure(now), None);
    }

    #[test]
    fn rate_limiter_check_reports_retry_after() {
        let mut rl = RateLimiter::new();
        let t0 = Instant::now();
        assert_eq!(rl.check(t0), Ok(()));
        for _ in 0..AUTH_FAILURE_THRESHOLD {
            rl.record_failure(t0);
        }
        assert_eq!(rl.check(t0), Err(30));
        assert_eq!(rl.check(t0 + Duration::from_millis(500)), Err(30));
        assert_eq!(rl.check(t0 + Duration::from_secs(1)), Err(29));
        assert_eq!(rl.check(t0 + Duration::from_millis(29_001)), Err(1));
        assert_eq!(rl.check(t0 + Duration::from_millis(29_999)), Err(1));
        assert_eq!(rl.check(t0 + Duration::from_secs(30)), Ok(()));
        assert_eq!(rl.check(t0 + Duration::from_secs(31)), Ok(()));
    }
}
