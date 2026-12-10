//! `approver.sock`: remote approver connections and their dedicated
//! per-name rate limiter.
//!
//! Connection states: `[NEW]` accepts only `hello{proto: 1, role:
//! approver}`. `[HELLO]` (before authentication) answers `status` with
//! `pending_approvals: 0`; `approvals_list` / `subscribe` /
//! `approver_resolve` get `auth_failed` and every other request is a
//! `protocol_violation`. Every error is audited (`socket: "approver"`)
//! where applicable and closes the connection.

use std::collections::HashMap;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::Instant;

use super::{admin, audit_event, lock_ignore_poison, peer_info, DaemonShared};
use crate::audit::{AuditEvent, AuditFields};
use crate::ipc::frame::{
    check_frame_allowed, parse_control, write_control, FrameReader, IdlePolicy, SocketKind,
};
use crate::ipc::proto::{ClientMsg, DaemonMsg, Role, PROTO_VERSION};
use crate::policy::schema::{ApproverEntry, GlobalPolicy};
use crate::{ErrorCode, PvError, PvResult};

/// The `socket` audit field of every `approver.sock` entry.
const SOCKET: &str = "approver";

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

/// Serves one `approver.sock` connection. Every error closes it.
pub fn handle_approver_conn(shared: Arc<DaemonShared>, stream: UnixStream) {
    let mut writer = stream;
    let Ok(read_half) = writer.try_clone() else {
        return;
    };
    let mut conn = ApproverConn {
        shared: &shared,
        reader: FrameReader::new(read_half),
    };
    if let Err(e) = conn.serve(&mut writer) {
        if e.code == ErrorCode::ProtocolViolation {
            audit_violation(&shared, &writer, ErrorCode::ProtocolViolation);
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

/// Records a `protocol_violation` entry (best effort) for `approver.sock`
/// with the error `code` the client was sent.
fn audit_violation(shared: &DaemonShared, stream: &UnixStream, code: ErrorCode) {
    let _ = audit_event(
        shared,
        AuditEvent::ProtocolViolation,
        &AuditFields {
            socket: Some(SOCKET.to_owned()),
            peer: peer_info(stream),
            code: Some(code.as_str().to_owned()),
            ..AuditFields::default()
        },
    );
}

fn protocol_violation(message: &str) -> PvError {
    PvError::new(ErrorCode::ProtocolViolation, message)
}

struct ApproverConn<'a> {
    shared: &'a Arc<DaemonShared>,
    reader: FrameReader,
}

impl ApproverConn<'_> {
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
            self.dispatch(w, msg)?;
        }
    }

    /// One `[HELLO]` request; an `Err` closes the connection.
    fn dispatch(&mut self, w: &mut UnixStream, msg: ClientMsg) -> PvResult<()> {
        match msg {
            ClientMsg::Status => {
                let info = {
                    let state = lock_ignore_poison(&self.shared.state);
                    self.shared.status_info_locked(&state, 0)
                };
                write_control(w, &DaemonMsg::StatusReply(info))
            }
            // Everything below needs a working audit log.
            msg if !self.shared.audit_ok() => {
                drop(msg);
                Err(PvError::new(
                    ErrorCode::AuditUnavailable,
                    "audit log unavailable",
                ))
            }
            ClientMsg::ApprovalsList | ClientMsg::Subscribe | ClientMsg::ApproverResolve { .. } => {
                audit_violation(self.shared, w, ErrorCode::AuthFailed);
                Err(PvError::new(
                    ErrorCode::AuthFailed,
                    "approver authentication required",
                ))
            }
            _ => Err(protocol_violation(
                "request not allowed on the approver socket",
            )),
        }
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
