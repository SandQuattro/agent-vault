//! `approver.sock`: remote approver connections and their dedicated
//! per-name rate limiter.
//!
//! Connection states: `[NEW]` accepts only `hello{proto: 1, role:
//! approver}`. `[HELLO]` (before authentication) answers `status` with
//! `pending_approvals: 0` and starts ML-DSA-87 challenge-response
//! authentication with `approver_auth_init` (`[CHALLENGED]`, which accepts
//! only `approver_auth_response`); `approvals_list` / `subscribe` /
//! `approver_resolve` get `auth_failed` and every other request is a
//! `protocol_violation`. `[AUTHED]` serves `status`, `approvals_list`,
//! `subscribe` (`[STREAMING]`, with `status` / `approver_resolve` inline)
//! and `approver_resolve`, each scoped to the approver's `tools` and
//! re-validated against the unlock epoch and the accepted global policy; a
//! revoked session is closed without a reply. Every error is audited
//! (`socket: "approver"`) where applicable and closes the connection.

use std::collections::HashMap;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pentimento_core::{
    decode_signing_public_key_armored, format_fingerprint, SigningPublicKey, FINGERPRINT_LEN,
};

use super::approval::{ApprovalEvent, ResolveIfError, ResolvedBy};
use super::{
    accepted_policy, admin, audit_event, audit_unlocked, lock_ignore_poison, lock_state, peer_info,
    verify_global_policy_pv, DaemonShared, LockReason, UnlockedState, VaultState,
};
use crate::approver::wire::{
    approval_view_digest, auth_message, decision_message, decode_signature_b64,
    is_valid_approval_id, is_valid_approver_name, APPROVAL_DECISION_CTX, APPROVER_AUTH_CTX,
};
use crate::audit::{AuditEvent, AuditFields, PeerInfo};
use crate::ipc::frame::{
    check_frame_allowed, parse_control, write_control, FrameReader, IdlePolicy, SocketKind,
};
use crate::ipc::proto::{ApprovalView, ClientMsg, DaemonMsg, DenyCode, Role, PROTO_VERSION};
use crate::policy::eval::Denial;
use crate::policy::schema::{ApproverEntry, GlobalPolicy};
use crate::policy::sign::ParsedPolicy;
use crate::vault::store::SCOPE_GLOBAL;
use crate::{hex_decode, hex_lower, random_array, ErrorCode, PvError, PvResult};

/// The `socket` audit field of every `approver.sock` entry.
const SOCKET: &str = "approver";

/// How often a `subscribe` event writer re-checks for shutdown / a closed
/// command reader.
const SUBSCRIBE_POLL: Duration = Duration::from_millis(100);

/// Rate-limiter bucket shared by every approver name absent from the live
/// policy (`'*'` cannot occur in an approver name).
pub const UNKNOWN_BUCKET: &str = "*unknown*";

/// Backoff state of one approver name.
#[derive(Debug, Default)]
pub struct ApproverBucket {
    /// Authentication failures.
    pub auth: admin::RateLimiter,
    /// Separate tracker so a valid reconnect auth cannot reset
    /// resolve-violation counts.
    pub resolve: admin::RateLimiter,
    /// End of the block window that has already been audited.
    pub block_audited_until: Option<Instant>,
}

impl ApproverBucket {
    /// The later end of the two trackers' block windows still in force.
    fn blocked_until(&self, now: Instant) -> Option<Instant> {
        [self.auth.blocked_until(), self.resolve.blocked_until()]
            .into_iter()
            .flatten()
            .filter(|until| *until > now)
            .max()
    }
}

/// Approver authentication and resolve backoff, keyed by approver name (or
/// [`UNKNOWN_BUCKET`]). Never shares state with the admin rate limiter.
#[derive(Debug, Default)]
pub struct ApproverRateLimiter {
    /// Key: an approver name present in the live policy, or
    /// [`UNKNOWN_BUCKET`].
    buckets: HashMap<String, ApproverBucket>,
}

impl ApproverRateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    /// `name` if `policy` lists it, else [`UNKNOWN_BUCKET`].
    pub fn bucket_name<'a>(name: &'a str, policy: Option<&GlobalPolicy>) -> &'a str {
        match policy {
            Some(p) if p.approvers.iter().any(|a| a.name == name) => name,
            _ => UNKNOWN_BUCKET,
        }
    }

    /// `Ok(())` unless the `auth` or the `resolve` tracker of `bucket` is
    /// blocked; then `Err` with the larger `retry_after_secs`.
    pub fn check(&self, bucket: &str, now: Instant) -> Result<(), u64> {
        let Some(b) = self.buckets.get(bucket) else {
            return Ok(());
        };
        let auth = b.auth.check(now).err().unwrap_or(0);
        let resolve = b.resolve.check(now).err().unwrap_or(0);
        match auth.max(resolve) {
            0 => Ok(()),
            secs => Err(secs),
        }
    }

    fn bucket_mut(&mut self, bucket: &str) -> &mut ApproverBucket {
        self.buckets.entry(bucket.to_owned()).or_default()
    }

    /// Counts an authentication failure; `Some(block_secs)` once blocked.
    pub fn record_auth_failure(&mut self, bucket: &str, now: Instant) -> Option<u64> {
        self.bucket_mut(bucket).auth.record_failure(now)
    }

    /// Counts a rejected `approver_resolve`; `Some(block_secs)` once blocked.
    pub fn record_resolve_failure(&mut self, bucket: &str, now: Instant) -> Option<u64> {
        self.bucket_mut(bucket).resolve.record_failure(now)
    }

    /// Resets the `auth` tracker only.
    pub fn record_auth_success(&mut self, bucket: &str) {
        if let Some(b) = self.buckets.get_mut(bucket) {
            b.auth.record_success();
        }
    }

    /// Resets the `resolve` tracker only.
    pub fn record_resolve_success(&mut self, bucket: &str) {
        if let Some(b) = self.buckets.get_mut(bucket) {
            b.resolve.record_success();
        }
    }

    /// `true` the first time it is called within a block window of
    /// `bucket` (so the block is audited once), else `false`.
    pub fn take_block_audit(&mut self, bucket: &str, now: Instant) -> bool {
        let Some(b) = self.buckets.get_mut(bucket) else {
            return false;
        };
        let Some(until) = b.blocked_until(now) else {
            return false;
        };
        if b.block_audited_until.is_some_and(|done| done >= until) {
            return false;
        }
        b.block_audited_until = Some(until);
        true
    }

    /// Drops the buckets of names absent from `live`, keeping
    /// [`UNKNOWN_BUCKET`].
    pub fn prune_to(&mut self, live: &[ApproverEntry]) {
        self.buckets
            .retain(|name, _| name == UNKNOWN_BUCKET || live.iter().any(|e| e.name == *name));
    }

    pub fn bucket_count(&self) -> usize {
        self.buckets.len()
    }
}

/// An authenticated approver session, bound to the unlock epoch and the
/// accepted global policy it was established under.
struct ApproverSession {
    name: String,
    fingerprint: [u8; FINGERPRINT_LEN],
    pubkey: Arc<SigningPublicKey>,
    nonce_s: [u8; 32],
    nonce_c: [u8; 32],
    /// `UnlockedState::unlock_epoch` at authentication time.
    unlock_epoch: u64,
    /// `st.accepted[SCOPE_GLOBAL]` at authentication time.
    policy_digest: [u8; 32],
}

impl ApproverSession {
    /// `"<name>/<fingerprint>"` for audit entries.
    fn label(&self) -> String {
        format!("{}/{}", self.name, format_fingerprint(&self.fingerprint))
    }
}

/// The challenge sent for `approver_auth_init{name}`.
struct PendingChallenge {
    name: String,
    nonce_s: [u8; 32],
    unlock_epoch: u64,
}

/// Where an `approver.sock` connection is past `hello`.
enum ConnState {
    Hello,
    Challenged(PendingChallenge),
    Authed(Box<ApproverSession>),
}

/// Whether the connection stays open after a request.
enum Flow {
    Continue,
    Close,
}

/// The reply to one authenticated request.
enum Outcome {
    /// Reply; the connection stays open.
    Reply(DaemonMsg),
    /// Reply, then close.
    ReplyClose(DaemonMsg),
    /// The session was revoked: close without a reply (the client sees
    /// EOF).
    Revoked,
}

/// Whether an approver scoped to `tools` (empty = all) sees `tool`.
fn in_scope(tools: &[String], tool: &str) -> bool {
    tools.is_empty() || tools.iter().any(|t| t == tool)
}

fn scoped(items: Vec<ApprovalView>, tools: &[String]) -> Vec<ApprovalView> {
    items
        .into_iter()
        .filter(|v| in_scope(tools, &v.tool))
        .collect()
}

fn error_msg(e: PvError) -> DaemonMsg {
    DaemonMsg::Error {
        code: e.code,
        message: e.message,
    }
}

/// The event half of an approver `subscribe` connection: forwards the
/// queue events in scope of `tools` until `vault_locked` (sent, then the
/// stream ends), revocation (the channel disconnects; nothing is sent), a
/// write error, daemon shutdown or the command reader finishing; then shuts
/// the socket down so the reader wakes.
fn stream_approver_events(
    shared: &DaemonShared,
    rx: &Receiver<ApprovalEvent>,
    out: &Mutex<UnixStream>,
    reader_done: &AtomicBool,
    tools: &[String],
) {
    while !shared.is_shutdown() && !reader_done.load(Ordering::SeqCst) {
        let ev = match rx.recv_timeout(SUBSCRIBE_POLL) {
            Ok(ev) => ev,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => break,
        };
        let (msg, last) = match ev {
            ApprovalEvent::Requested(approval) if in_scope(tools, &approval.tool) => {
                (DaemonMsg::ApprovalRequested { approval }, false)
            }
            ApprovalEvent::Resolved {
                id,
                outcome,
                tool,
                resolved_by,
            } if in_scope(tools, &tool) => (
                DaemonMsg::ApprovalResolved {
                    id,
                    outcome,
                    tool: Some(tool),
                    resolved_by: resolved_by.map(|b| b.wire()),
                },
                false,
            ),
            ApprovalEvent::ExecStarted { exec_id, tool } if in_scope(tools, &tool) => {
                (DaemonMsg::ExecStarted { exec_id, tool }, false)
            }
            ApprovalEvent::ExecFinished {
                exec_id,
                code,
                signal,
                tool,
            } if in_scope(tools, &tool) => (
                DaemonMsg::ExecFinished {
                    exec_id,
                    code,
                    signal,
                    tool: Some(tool),
                },
                false,
            ),
            ApprovalEvent::VaultLocked => (DaemonMsg::VaultLocked, true),
            // Out of scope.
            _ => continue,
        };
        if write_control(&mut *lock_ignore_poison(out), &msg).is_err() || last {
            break;
        }
    }
    let _ = lock_ignore_poison(out).shutdown(Shutdown::Both);
}

/// Serves one `approver.sock` connection. Every error closes it.
pub fn handle_approver_conn(shared: Arc<DaemonShared>, stream: UnixStream) {
    let mut writer = stream;
    let Ok(read_half) = writer.try_clone() else {
        return;
    };
    let mut conn = ApproverConn {
        shared: &shared,
        reader: FrameReader::new(read_half),
        peer: peer_info(&writer),
        state: ConnState::Hello,
    };
    if let Err(e) = conn.serve(&mut writer) {
        if e.code == ErrorCode::ProtocolViolation {
            conn.audit_violation(ErrorCode::ProtocolViolation, None);
        }
        let _ = write_control(
            &mut writer,
            &DaemonMsg::Error {
                code: e.code,
                message: e.message,
            },
        );
    }
}

fn protocol_violation(message: &str) -> PvError {
    PvError::new(ErrorCode::ProtocolViolation, message)
}

/// The [`ErrorCode`] with the same wire string as a policy deny code.
fn deny_error_code(code: DenyCode) -> ErrorCode {
    ErrorCode::ALL
        .iter()
        .copied()
        .find(|c| c.deny_code() == Some(code))
        .unwrap_or(ErrorCode::PolicySignatureInvalid)
}

fn auth_failed() -> PvError {
    PvError::new(ErrorCode::AuthFailed, "approver authentication failed")
}

/// Maps a `with_unlocked` failure: a vault that changed on disk (already
/// locked and audited) is reported as `vault_locked`.
fn locked_err(e: PvError) -> PvError {
    if e.code == ErrorCode::VaultChangedOnDisk {
        PvError::new(ErrorCode::VaultLocked, "vault is locked")
    } else {
        e
    }
}

/// The accepted global policy, if one is held in RAM.
fn accepted_global(st: &UnlockedState) -> Option<Arc<ParsedPolicy>> {
    accepted_policy(st, SCOPE_GLOBAL)
}

fn as_global(p: Option<&ParsedPolicy>) -> Option<&GlobalPolicy> {
    match p {
        Some(ParsedPolicy::Global(gp)) => Some(gp),
        _ => None,
    }
}

/// The live policy entry for session `s`, or `None` once the session is
/// revoked: the vault was re-unlocked, another global policy was accepted,
/// or the entry is gone or holds another key.
fn revalidate(st: &UnlockedState, s: &ApproverSession) -> Option<ApproverEntry> {
    if st.unlock_epoch != s.unlock_epoch || st.accepted.get(SCOPE_GLOBAL) != Some(&s.policy_digest)
    {
        return None;
    }
    let policy = accepted_global(st)?;
    let entry = as_global(Some(&policy))?
        .approvers
        .iter()
        .find(|e| e.name == s.name)?;
    let vk = decode_signing_public_key_armored(&entry.pubkey).ok()?;
    (vk.fingerprint() == s.fingerprint).then(|| entry.clone())
}

/// Result of the locked part of `approver_auth_init`.
enum InitOutcome {
    Challenge {
        nonce_s: [u8; 32],
        unlock_epoch: u64,
    },
    RateLimited(u64),
    Denied(Denial),
}

/// The key material looked up for `approver_auth_response`.
struct AuthKey {
    pubkey: Arc<SigningPublicKey>,
    fingerprint: [u8; FINGERPRINT_LEN],
    notify_only: bool,
    tools: Vec<String>,
    policy_digest: [u8; 32],
}

/// Result of the first locked part of `approver_auth_response`.
enum ResponseOutcome {
    EpochChanged,
    RateLimited(u64),
    Verify {
        bucket: String,
        key: Option<AuthKey>,
    },
}

struct ApproverConn<'a> {
    shared: &'a Arc<DaemonShared>,
    reader: FrameReader,
    peer: Option<PeerInfo>,
    state: ConnState,
}

impl ApproverConn<'_> {
    /// Audit fields shared by every entry of this connection.
    fn fields(&self, code: Option<ErrorCode>, approver: Option<String>) -> AuditFields {
        AuditFields {
            socket: Some(SOCKET.to_owned()),
            peer: self.peer.clone(),
            code: code.map(|c| c.as_str().to_owned()),
            approver,
            ..AuditFields::default()
        }
    }

    /// Records a `protocol_violation` entry (best effort) with the error
    /// `code` the client was sent.
    fn audit_violation(&self, code: ErrorCode, approver: Option<&str>) {
        let _ = audit_event(
            self.shared,
            AuditEvent::ProtocolViolation,
            &self.fields(Some(code), approver.map(str::to_owned)),
        );
    }

    /// `approver_auth` / `approver_resolve` denial fields.
    fn denied_fields(&self, code: ErrorCode, approver: String) -> AuditFields {
        AuditFields {
            decision: Some("denied".to_owned()),
            ..self.fields(Some(code), Some(approver))
        }
    }

    /// Checks both rate-limiter trackers of `bucket` under `state`; when
    /// blocked, audits `approver_auth` `rate_limited` once per block window
    /// and returns `Err(retry_after_secs)`.
    fn rate_check(
        &self,
        st: &UnlockedState,
        bucket: &str,
        name: &str,
    ) -> PvResult<Result<(), u64>> {
        let now = Instant::now();
        let (blocked, audit) = {
            let mut rl = lock_ignore_poison(&self.shared.approver_rate_limiter);
            match rl.check(bucket, now) {
                Ok(()) => return Ok(Ok(())),
                Err(secs) => (secs, rl.take_block_audit(bucket, now)),
            }
        };
        if audit {
            audit_unlocked(
                self.shared,
                st,
                AuditEvent::ApproverAuth,
                &self.denied_fields(ErrorCode::RateLimited, name.to_owned()),
            )?;
        }
        Ok(Err(blocked))
    }

    /// Reads one control message (any other frame type is a protocol
    /// violation). `Ok(None)` on EOF.
    fn next_msg(&mut self) -> PvResult<Option<ClientMsg>> {
        let Some(frame) = self.reader.read_frame(IdlePolicy::Deadline)? else {
            return Ok(None);
        };
        check_frame_allowed(SocketKind::Approver, false, frame.ty)?;
        parse_control(&frame).map(Some)
    }

    fn serve(&mut self, w: &mut UnixStream) -> PvResult<()> {
        match self.next_msg()? {
            None => return Ok(()),
            Some(ClientMsg::Hello {
                proto: PROTO_VERSION,
                role: Role::Approver,
                ..
            }) => write_control(
                w,
                &DaemonMsg::HelloOk {
                    proto: PROTO_VERSION,
                },
            )?,
            Some(_) => return Err(protocol_violation("expected approver hello")),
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

    /// One request; an `Err` is sent to the client and closes the
    /// connection.
    fn dispatch(&mut self, w: &mut UnixStream, msg: ClientMsg) -> PvResult<Flow> {
        if matches!(self.state, ConnState::Challenged(_)) {
            return match msg {
                ClientMsg::ApproverAuthResponse { nonce_c, signature }
                    if self.shared.audit_ok() =>
                {
                    self.auth_response(w, &nonce_c, &signature)
                }
                ClientMsg::ApproverAuthResponse { .. } => Err(PvError::new(
                    ErrorCode::AuditUnavailable,
                    "audit log unavailable",
                )),
                _ => Err(protocol_violation("expected approver_auth_response")),
            };
        }
        let authed = matches!(self.state, ConnState::Authed(_));
        let outcome = match msg {
            ClientMsg::Status if authed => self.status_authed(),
            ClientMsg::Status => {
                let info = {
                    let state = lock_ignore_poison(&self.shared.state);
                    self.shared.status_info_locked(&state, 0)
                };
                Outcome::Reply(DaemonMsg::StatusReply(info))
            }
            // Everything below needs a working audit log.
            msg if !self.shared.audit_ok() => {
                drop(msg);
                return Err(PvError::new(
                    ErrorCode::AuditUnavailable,
                    "audit log unavailable",
                ));
            }
            ClientMsg::ApproverAuthInit { .. } if authed => {
                return Err(PvError::new(
                    ErrorCode::InvalidRequest,
                    "already authenticated",
                ))
            }
            ClientMsg::ApproverAuthInit { name } => return self.auth_init(w, name),
            ClientMsg::ApprovalsList if authed => self.approvals_list()?,
            ClientMsg::Subscribe if authed => return self.subscribe(w),
            ClientMsg::ApproverResolve {
                id,
                approve,
                view_digest,
                signature,
            } if authed => self.approver_resolve(&id, approve, &view_digest, &signature)?,
            ClientMsg::ApproverAuthResponse { .. } if !authed => {
                return Err(PvError::new(
                    ErrorCode::InvalidRequest,
                    "no pending auth challenge",
                ))
            }
            ClientMsg::ApprovalsList | ClientMsg::Subscribe | ClientMsg::ApproverResolve { .. }
                if !authed =>
            {
                self.audit_violation(ErrorCode::AuthFailed, None);
                return Err(PvError::new(
                    ErrorCode::AuthFailed,
                    "approver authentication required",
                ));
            }
            _ => {
                return Err(protocol_violation(
                    "request not allowed on the approver socket",
                ))
            }
        };
        match outcome {
            Outcome::Reply(msg) => {
                write_control(w, &msg)?;
                Ok(Flow::Continue)
            }
            Outcome::ReplyClose(msg) => {
                write_control(w, &msg)?;
                Ok(Flow::Close)
            }
            Outcome::Revoked => Ok(Flow::Close),
        }
    }

    /// Runs `f` on the unlocked state and the live policy entry of this
    /// connection's session, under `state`. `Ok(None)` once the session is
    /// revoked; `vault_locked` if the vault is locked or its TTL expired.
    fn with_session<T>(
        &self,
        f: impl FnOnce(&UnlockedState, ApproverEntry) -> T,
    ) -> PvResult<Option<T>> {
        let ConnState::Authed(s) = &self.state else {
            return Err(protocol_violation("approver authentication required"));
        };
        admin::with_unlocked(self.shared, |st| Ok(revalidate(st, s).map(|e| f(st, e))))
            .map_err(locked_err)
    }

    /// Post-auth `status`: the pending count in scope. A locked vault gets
    /// `status_reply{locked}` and the connection closes.
    fn status_authed(&self) -> Outcome {
        let ConnState::Authed(s) = &self.state else {
            return Outcome::Revoked;
        };
        let mut guard = lock_ignore_poison(&self.shared.state);
        let expired = matches!(&*guard, VaultState::Unlocked(st) if st.deadline <= Instant::now());
        let old = expired.then(|| lock_state(self.shared, &mut guard, LockReason::TtlExpired));
        let outcome = match &*guard {
            VaultState::Locked => Outcome::ReplyClose(DaemonMsg::StatusReply(
                self.shared.status_info_locked(&guard, 0),
            )),
            VaultState::Unlocked(st) => match revalidate(st, s) {
                None => Outcome::Revoked,
                Some(entry) => {
                    let n = self.shared.approvals.pending_count_for(&entry.tools);
                    let n = u32::try_from(n).unwrap_or(u32::MAX);
                    Outcome::Reply(DaemonMsg::StatusReply(
                        self.shared.status_info_locked(&guard, n),
                    ))
                }
            },
        };
        drop(guard);
        drop(old);
        outcome
    }

    /// `approvals_list`: the pending approvals in scope.
    fn approvals_list(&self) -> PvResult<Outcome> {
        let listed =
            self.with_session(|_, entry| (self.shared.approvals.snapshot(), entry.tools))?;
        Ok(match listed {
            None => Outcome::Revoked,
            Some((items, tools)) => Outcome::Reply(DaemonMsg::ApprovalsReply {
                items: scoped(items, &tools),
            }),
        })
    }

    /// `subscribe`: the pending approvals in scope, then a live event
    /// stream until the vault locks, the session is revoked, the daemon
    /// stops or the client goes away. The same connection accepts `status`
    /// and `approver_resolve` inline; any other request ends it.
    fn subscribe(&mut self, w: &mut UnixStream) -> PvResult<Flow> {
        // Registered under `state` so a racing revocation or lock cannot
        // slip between re-validation and subscription.
        let Some(((items, rx), tools)) = self
            .with_session(|_, entry| (self.shared.approvals.subscribe_approver(), entry.tools))?
        else {
            return Ok(Flow::Close);
        };
        write_control(
            w,
            &DaemonMsg::ApprovalsReply {
                items: scoped(items, &tools),
            },
        )?;
        let out = Mutex::new(w.try_clone()?);
        let reader_done = AtomicBool::new(false);
        let shared: &DaemonShared = self.shared;
        std::thread::scope(|sc| -> PvResult<()> {
            let (out, reader_done, tools) = (&out, &reader_done, &tools);
            std::thread::Builder::new()
                .name("pvaultd-approver-subscribe".into())
                .spawn_scoped(sc, move || {
                    stream_approver_events(shared, &rx, out, reader_done, tools)
                })?;
            self.stream_commands(out);
            reader_done.store(true, Ordering::SeqCst);
            Ok(())
        })?;
        Ok(Flow::Close)
    }

    /// `approver_resolve` (spec §`approver_resolve` steps 1–6). The
    /// signature is verified with no daemon lock held; `approvals` is only
    /// ever taken under `state` and released before the rate limiter or the
    /// audit log is touched.
    fn approver_resolve(
        &self,
        id: &str,
        approve: bool,
        view_digest: &str,
        signature: &str,
    ) -> PvResult<Outcome> {
        let ConnState::Authed(s) = &self.state else {
            return Err(protocol_violation("approver authentication required"));
        };
        // 1. Re-validate the session and read the live entry.
        let Some(entry) = self.with_session(|_, entry| entry)? else {
            return Ok(Outcome::Revoked);
        };
        // 2. A legitimate engine never sends this for a notify-only key.
        if entry.notify_only {
            return Ok(self.resolve_denied(
                s,
                ErrorCode::InvalidRequest,
                "approver is notify-only",
                None,
            ));
        }
        // 3–4. Malformed fields and bad signatures are the same failure.
        let verified = is_valid_approval_id(id)
            .then(|| {
                let digest = hex_decode::<32>(view_digest).ok()?;
                let sig = decode_signature_b64(signature).ok()?;
                s.pubkey
                    .verify(
                        &decision_message(id, approve, &s.nonce_s, &s.nonce_c, &digest),
                        APPROVAL_DECISION_CTX.as_bytes(),
                        &sig,
                    )
                    .ok()?;
                Some(digest)
            })
            .flatten();
        let Some(digest) = verified else {
            return Ok(self.resolve_denied(
                s,
                ErrorCode::AuthFailed,
                "approver authentication failed",
                None,
            ));
        };
        // 5. Re-validate again, then resolve if in scope and unchanged.
        let by = ResolvedBy::Approver {
            name: s.name.clone(),
            fingerprint: format_fingerprint(&s.fingerprint),
        };
        let resolved = self.with_session(|_, entry| {
            self.shared.approvals.resolve_if(id, approve, by, |view| {
                if !in_scope(&entry.tools, &view.tool) {
                    // Indistinguishable from an unknown id.
                    return Err(ResolveIfError::NotFound);
                }
                if approval_view_digest(view) != digest {
                    return Err(ResolveIfError::DigestMismatch {
                        tool: view.tool.clone(),
                    });
                }
                Ok(())
            })
        })?;
        Ok(match resolved {
            None => Outcome::Revoked,
            // 6.
            Some(Ok(())) => {
                lock_ignore_poison(&self.shared.approver_rate_limiter)
                    .record_resolve_success(&s.name);
                Outcome::Reply(DaemonMsg::Ok)
            }
            Some(Err(ResolveIfError::NotFound)) => Outcome::Reply(DaemonMsg::Error {
                code: ErrorCode::ApprovalNotFound,
                // `id` passed `is_valid_approval_id`.
                message: format!("no pending approval {id}"),
            }),
            Some(Err(ResolveIfError::DigestMismatch { tool })) => self.resolve_denied(
                s,
                ErrorCode::InvalidRequest,
                "approval details do not match",
                Some(tool),
            ),
        })
    }

    /// A refused `approver_resolve`: counts a resolve failure, audits
    /// `approver_resolve` `denied` with `code` (and `tool` when known), and
    /// replies `error{code}` before closing.
    fn resolve_denied(
        &self,
        s: &ApproverSession,
        code: ErrorCode,
        message: &str,
        tool: Option<String>,
    ) -> Outcome {
        lock_ignore_poison(&self.shared.approver_rate_limiter)
            .record_resolve_failure(&s.name, Instant::now());
        let _ = audit_event(
            self.shared,
            AuditEvent::ApproverResolve,
            &AuditFields {
                tool,
                ..self.denied_fields(code, s.label())
            },
        );
        Outcome::ReplyClose(DaemonMsg::Error {
            code,
            message: message.to_owned(),
        })
    }

    /// The command half of a `subscribe` connection (no idle timeout).
    /// Replies are written under the event writer's lock, in request order.
    fn stream_commands(&mut self, out: &Mutex<UnixStream>) {
        loop {
            let msg = match self.reader.read_frame(IdlePolicy::NoIdleTimeout) {
                Ok(Some(frame)) => check_frame_allowed(SocketKind::Approver, false, frame.ty)
                    .and_then(|()| parse_control::<ClientMsg>(&frame)),
                Ok(None) => return,
                Err(e) if e.code == ErrorCode::ProtocolViolation => Err(e),
                Err(_) => return,
            };
            // Holding the writer while the request runs orders its reply
            // before any event it causes (e.g. `approval_resolved`).
            let mut out = lock_ignore_poison(out);
            let outcome = match msg {
                Ok(ClientMsg::Status) => Ok(self.status_authed()),
                Ok(ClientMsg::ApproverResolve {
                    id,
                    approve,
                    view_digest,
                    signature,
                }) => self
                    .shared
                    .require_audit()
                    .and_then(|()| self.approver_resolve(&id, approve, &view_digest, &signature)),
                Ok(_) => Err(protocol_violation("request not allowed while subscribed")),
                Err(e) => Err(e),
            };
            let outcome = outcome.unwrap_or_else(|e| {
                if e.code == ErrorCode::ProtocolViolation {
                    self.audit_violation(ErrorCode::ProtocolViolation, None);
                }
                Outcome::ReplyClose(error_msg(e))
            });
            match outcome {
                Outcome::Reply(msg) => {
                    if write_control(&mut *out, &msg).is_err() {
                        return;
                    }
                }
                Outcome::ReplyClose(msg) => {
                    let _ = write_control(&mut *out, &msg);
                    return;
                }
                Outcome::Revoked => return,
            }
        }
    }

    /// `approver_auth_init{name}` (spec §Authentication steps 1–5).
    fn auth_init(&mut self, w: &mut UnixStream, name: String) -> PvResult<Flow> {
        if !is_valid_approver_name(&name) {
            self.audit_violation(ErrorCode::InvalidRequest, Some("<invalid>"));
            return Err(PvError::new(
                ErrorCode::InvalidRequest,
                "invalid approver name",
            ));
        }
        let outcome = admin::with_unlocked(self.shared, |st| {
            // Pre-check before touching disk, but only against an accepted
            // policy (else a valid name would land in the unknown bucket).
            if let Some(policy) = accepted_global(st) {
                let bucket = ApproverRateLimiter::bucket_name(&name, as_global(Some(&policy)));
                if let Err(secs) = self.rate_check(st, bucket, &name)? {
                    return Ok(InitOutcome::RateLimited(secs));
                }
            }
            let policy = match verify_global_policy_pv(self.shared, st)? {
                Ok(policy) => policy,
                Err(denial) => return Ok(InitOutcome::Denied(denial)),
            };
            let bucket = ApproverRateLimiter::bucket_name(&name, Some(&policy));
            if let Err(secs) = self.rate_check(st, bucket, &name)? {
                return Ok(InitOutcome::RateLimited(secs));
            }
            Ok(InitOutcome::Challenge {
                nonce_s: random_array::<32>()?,
                unlock_epoch: st.unlock_epoch,
            })
        });
        match outcome {
            Ok(InitOutcome::Challenge {
                nonce_s,
                unlock_epoch,
            }) => {
                self.state = ConnState::Challenged(PendingChallenge {
                    name,
                    nonce_s,
                    unlock_epoch,
                });
                write_control(
                    w,
                    &DaemonMsg::ApproverChallenge {
                        nonce_s: hex_lower(&nonce_s),
                    },
                )?;
                Ok(Flow::Continue)
            }
            Ok(InitOutcome::RateLimited(retry_after_secs)) => {
                write_control(w, &DaemonMsg::RateLimited { retry_after_secs })?;
                Ok(Flow::Close)
            }
            Ok(InitOutcome::Denied(d)) => Err(PvError::new(deny_error_code(d.code), d.message)),
            // Clients poll `status` until the vault is unlocked.
            Err(e) if e.code == ErrorCode::VaultLocked => {
                write_control(
                    w,
                    &DaemonMsg::Error {
                        code: e.code,
                        message: e.message,
                    },
                )?;
                Ok(Flow::Continue)
            }
            Err(e) => Err(locked_err(e)),
        }
    }

    /// `approver_auth_response{nonce_c, signature}` (spec §Authentication
    /// steps 1–6).
    fn auth_response(
        &mut self,
        w: &mut UnixStream,
        nonce_c: &str,
        signature: &str,
    ) -> PvResult<Flow> {
        let ConnState::Challenged(ch) = std::mem::replace(&mut self.state, ConnState::Hello) else {
            return Err(PvError::new(
                ErrorCode::InvalidRequest,
                "no pending auth challenge",
            ));
        };
        let outcome = admin::with_unlocked(self.shared, |st| {
            if st.unlock_epoch != ch.unlock_epoch {
                return Ok(ResponseOutcome::EpochChanged);
            }
            let policy = accepted_global(st);
            let gp = as_global(policy.as_deref());
            let bucket = ApproverRateLimiter::bucket_name(&ch.name, gp);
            if let Err(secs) = self.rate_check(st, bucket, &ch.name)? {
                return Ok(ResponseOutcome::RateLimited(secs));
            }
            let key = gp
                .and_then(|gp| gp.approvers.iter().find(|e| e.name == ch.name))
                .zip(st.accepted.get(SCOPE_GLOBAL))
                .and_then(|(entry, digest)| {
                    let vk = decode_signing_public_key_armored(&entry.pubkey).ok()?;
                    Some(AuthKey {
                        fingerprint: vk.fingerprint(),
                        pubkey: Arc::new(vk),
                        notify_only: entry.notify_only,
                        tools: entry.tools.clone(),
                        policy_digest: *digest,
                    })
                });
            Ok(ResponseOutcome::Verify {
                bucket: bucket.to_owned(),
                key,
            })
        })
        .map_err(locked_err)?;
        let (bucket, key) = match outcome {
            ResponseOutcome::EpochChanged => {
                return Err(PvError::new(ErrorCode::VaultLocked, "vault is locked"))
            }
            ResponseOutcome::RateLimited(retry_after_secs) => {
                write_control(w, &DaemonMsg::RateLimited { retry_after_secs })?;
                return Ok(Flow::Close);
            }
            ResponseOutcome::Verify { bucket, key } => (bucket, key),
        };
        // Verified with no daemon lock held.
        let verified = key.and_then(|key| {
            let nonce_c = hex_decode::<32>(nonce_c).ok()?;
            let sig = decode_signature_b64(signature).ok()?;
            key.pubkey
                .verify(
                    &auth_message(&ch.name, &ch.nonce_s, &nonce_c),
                    APPROVER_AUTH_CTX.as_bytes(),
                    &sig,
                )
                .ok()?;
            Some((key, nonce_c))
        });
        let Some((key, nonce_c)) = verified else {
            lock_ignore_poison(&self.shared.approver_rate_limiter)
                .record_auth_failure(&bucket, Instant::now());
            let _ = audit_event(
                self.shared,
                AuditEvent::ApproverAuth,
                &self.denied_fields(ErrorCode::AuthFailed, ch.name),
            );
            return Err(auth_failed());
        };
        let session = ApproverSession {
            name: ch.name,
            fingerprint: key.fingerprint,
            pubkey: key.pubkey,
            nonce_s: ch.nonce_s,
            nonce_c,
            unlock_epoch: ch.unlock_epoch,
            policy_digest: key.policy_digest,
        };
        let still_valid = admin::with_unlocked(self.shared, |st| {
            if st.unlock_epoch != session.unlock_epoch
                || st.accepted.get(SCOPE_GLOBAL) != Some(&session.policy_digest)
            {
                return Ok(false);
            }
            audit_unlocked(
                self.shared,
                st,
                AuditEvent::ApproverAuth,
                &AuditFields {
                    decision: Some("allowed".to_owned()),
                    ..self.fields(None, Some(session.label()))
                },
            )?;
            lock_ignore_poison(&self.shared.approver_rate_limiter).record_auth_success(&bucket);
            Ok(true)
        })
        .map_err(locked_err)?;
        if !still_valid {
            // Revoked while verifying: close without a reply.
            return Ok(Flow::Close);
        }
        let reply = DaemonMsg::ApproverAuthOk {
            name: session.name.clone(),
            fingerprint: format_fingerprint(&session.fingerprint),
            notify_only: key.notify_only,
            tools: key.tools,
        };
        self.state = ConnState::Authed(Box::new(session));
        write_control(w, &reply)?;
        Ok(Flow::Continue)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn entry(name: &str) -> ApproverEntry {
        ApproverEntry {
            name: name.to_owned(),
            pubkey: String::new(),
            notify_only: false,
            tools: Vec::new(),
        }
    }

    fn policy(names: &[&str]) -> GlobalPolicy {
        GlobalPolicy {
            schema: 1,
            version: 1,
            settings: Default::default(),
            tools: Default::default(),
            agent_sockets: Vec::new(),
            approvers: names.iter().map(|n| entry(n)).collect(),
        }
    }

    /// Records failures until the auth tracker of `bucket` is blocked.
    fn block_auth(rl: &mut ApproverRateLimiter, bucket: &str, now: Instant) -> u64 {
        for _ in 0..4 {
            assert_eq!(rl.record_auth_failure(bucket, now), None);
        }
        rl.record_auth_failure(bucket, now).unwrap()
    }

    fn block_resolve(rl: &mut ApproverRateLimiter, bucket: &str, now: Instant) -> u64 {
        for _ in 0..4 {
            assert_eq!(rl.record_resolve_failure(bucket, now), None);
        }
        rl.record_resolve_failure(bucket, now).unwrap()
    }

    #[test]
    fn buckets_are_independent() {
        let mut rl = ApproverRateLimiter::new();
        let now = Instant::now();
        assert_eq!(block_auth(&mut rl, "mac", now), 30);
        assert_eq!(rl.check("mac", now), Err(30));
        assert_eq!(rl.check("phone", now), Ok(()));
        assert_eq!(rl.check(UNKNOWN_BUCKET, now), Ok(()));
        block_resolve(&mut rl, "phone", now);
        assert_eq!(rl.check("phone", now), Err(30));
        rl.record_auth_success("mac");
        assert_eq!(rl.check("mac", now), Ok(()));
        assert_eq!(rl.check("phone", now), Err(30));
    }

    #[test]
    fn auth_success_does_not_reset_resolve_tracker() {
        let mut rl = ApproverRateLimiter::new();
        let now = Instant::now();
        block_resolve(&mut rl, "mac", now);
        rl.record_auth_success("mac");
        assert_eq!(rl.check("mac", now), Err(30));
        // The consecutive-failure count survives too: one more failure
        // after the block expires doubles it.
        let later = now + Duration::from_secs(31);
        assert_eq!(rl.check("mac", later), Ok(()));
        assert_eq!(rl.record_resolve_failure("mac", later), Some(60));
    }

    #[test]
    fn resolve_success_does_not_reset_auth_tracker() {
        let mut rl = ApproverRateLimiter::new();
        let now = Instant::now();
        block_auth(&mut rl, "mac", now);
        rl.record_resolve_success("mac");
        assert_eq!(rl.check("mac", now), Err(30));
        let later = now + Duration::from_secs(31);
        assert_eq!(rl.record_auth_failure("mac", later), Some(60));
    }

    #[test]
    fn check_returns_larger_retry_after() {
        let mut rl = ApproverRateLimiter::new();
        let now = Instant::now();
        block_auth(&mut rl, "mac", now);
        // Push `resolve` to the second (60 s) block.
        block_resolve(&mut rl, "mac", now);
        assert_eq!(rl.record_resolve_failure("mac", now), Some(60));
        assert_eq!(rl.check("mac", now), Err(60));
        // And the other way round.
        let mut rl = ApproverRateLimiter::new();
        block_resolve(&mut rl, "mac", now);
        block_auth(&mut rl, "mac", now);
        assert_eq!(rl.record_auth_failure("mac", now), Some(60));
        assert_eq!(rl.record_auth_failure("mac", now), Some(120));
        assert_eq!(rl.check("mac", now), Err(120));
    }

    #[test]
    fn unknown_names_share_unknown_bucket() {
        let p = policy(&["mac", "phone"]);
        assert_eq!(ApproverRateLimiter::bucket_name("mac", Some(&p)), "mac");
        assert_eq!(ApproverRateLimiter::bucket_name("phone", Some(&p)), "phone");
        assert_eq!(
            ApproverRateLimiter::bucket_name("ghost", Some(&p)),
            UNKNOWN_BUCKET
        );
        assert_eq!(
            ApproverRateLimiter::bucket_name("mac", None),
            UNKNOWN_BUCKET
        );

        let mut rl = ApproverRateLimiter::new();
        let now = Instant::now();
        for name in ["ghost1", "ghost2", "ghost3", "ghost4", "ghost5"] {
            let bucket = ApproverRateLimiter::bucket_name(name, Some(&p));
            rl.record_auth_failure(bucket, now);
        }
        assert_eq!(rl.bucket_count(), 1);
        let bucket = ApproverRateLimiter::bucket_name("ghost6", Some(&p));
        assert_eq!(rl.check(bucket, now), Err(30));
        assert_eq!(rl.check("mac", now), Ok(()));
    }

    #[test]
    fn prune_retains_unknown_bucket() {
        let mut rl = ApproverRateLimiter::new();
        let now = Instant::now();
        block_auth(&mut rl, "mac", now);
        block_auth(&mut rl, "gone", now);
        block_auth(&mut rl, UNKNOWN_BUCKET, now);
        assert_eq!(rl.bucket_count(), 3);
        rl.prune_to(&[entry("mac"), entry("phone")]);
        assert_eq!(rl.bucket_count(), 2);
        assert_eq!(rl.check("mac", now), Err(30));
        assert_eq!(rl.check(UNKNOWN_BUCKET, now), Err(30));
        assert_eq!(rl.check("gone", now), Ok(()));
        rl.prune_to(&[]);
        assert_eq!(rl.bucket_count(), 1);
        assert_eq!(rl.check(UNKNOWN_BUCKET, now), Err(30));
    }

    #[test]
    fn block_audit_once_per_window() {
        let mut rl = ApproverRateLimiter::new();
        let now = Instant::now();
        // Not blocked (or unknown bucket): nothing to audit.
        assert!(!rl.take_block_audit("mac", now));
        rl.record_auth_failure("phone", now);
        assert!(!rl.take_block_audit("phone", now));

        block_auth(&mut rl, "mac", now);
        assert!(rl.take_block_audit("mac", now));
        assert!(!rl.take_block_audit("mac", now));
        assert!(!rl.take_block_audit("mac", now + Duration::from_secs(10)));

        // The window expires; the next failure opens a new (60 s) window.
        let later = now + Duration::from_secs(31);
        assert!(!rl.take_block_audit("mac", later));
        assert_eq!(rl.record_auth_failure("mac", later), Some(60));
        assert!(rl.take_block_audit("mac", later));
        assert!(!rl.take_block_audit("mac", later));

        // A longer block set by the other tracker is a new window too.
        block_resolve(&mut rl, "mac", later);
        assert_eq!(rl.record_resolve_failure("mac", later), Some(60));
        assert_eq!(rl.record_resolve_failure("mac", later), Some(120));
        assert!(rl.take_block_audit("mac", later));
        assert!(!rl.take_block_audit("mac", later));
    }

    #[test]
    fn bucket_count_never_exceeds_33() {
        let live: Vec<ApproverEntry> = (0..32).map(|i| entry(&format!("ap{i}"))).collect();
        let mut rl = ApproverRateLimiter::new();
        let now = Instant::now();
        for e in &live {
            rl.record_auth_failure(&e.name, now);
            rl.record_resolve_failure(&e.name, now);
        }
        for i in 0..8 {
            rl.record_auth_failure(&format!("stale{i}"), now);
        }
        rl.record_auth_failure(UNKNOWN_BUCKET, now);
        assert_eq!(rl.bucket_count(), 41);
        rl.prune_to(&live);
        assert_eq!(rl.bucket_count(), 33);
        // Successes never create buckets.
        rl.record_auth_success("never-seen");
        rl.record_resolve_success("never-seen-either");
        assert_eq!(rl.bucket_count(), 33);
    }
}
