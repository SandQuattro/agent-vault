//! Operator approval queue: pending `exec` requests awaiting `pvault approve`.
//!
//! Every pending entry owns a shared waiter (`Mutex<Option<Decision>>` +
//! `Condvar`) that the requesting connection blocks on via
//! [`ApprovalQueue::wait`]. The queue itself publishes the lifecycle events:
//! [`ApprovalQueue::enqueue`] publishes [`ApprovalEvent::Requested`], and
//! `resolve` / `cancel*` / a `wait` timeout publish [`ApprovalEvent::Resolved`].
//! Callers only publish `ExecStarted` / `ExecFinished` / `VaultLocked`.
//!
//! Lock order: queue mutex → waiter mutex. Waiter state is only ever written
//! while the queue mutex is held, and events are sent under the queue mutex so
//! that [`ApprovalQueue::subscribe`]'s snapshot and its live stream never miss
//! or duplicate an event. Admin (`watch`) and remote-approver subscribers are
//! kept in separate lists so approver streams can be revoked on their own.

use std::collections::HashMap;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use super::agent::{evaluate_unlocked, under_state, EvalFailure};
use super::{DaemonShared, SocketLabel};
use crate::audit::PeerInfo;
use crate::ipc::proto::{
    ApprovalOutcome, ApprovalView, ConfigDigestView, DenyCode, EnvSecretRef, ExecRequest, PeerView,
};
use crate::policy::eval::{Denial, ExecPlan, SocketScope};
use crate::sys::PeerCred;
use crate::tty::escape_display;
use crate::{hex_lower, now_unix, random_array, sys, ErrorCode, PvError, PvResult};

/// Length of an approval id in Crockford base32 characters (40 bits).
pub const APPROVAL_ID_LEN: usize = 8;

/// Crockford base32 alphabet (no `I`, `L`, `O`, `U`).
pub const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Workspace config files whose digests are shown with each approval.
pub const CONFIG_DIGEST_FILES: [&str; 6] = [
    "wrangler.toml",
    "wrangler.json",
    "wrangler.jsonc",
    ".git/config",
    ".env",
    ".dev.vars",
];

/// Config files larger than this are digested as non-regular.
pub const MAX_CONFIG_FILE_LEN: usize = 1024 * 1024;

/// Hashed in place of the content of a symlink, non-regular, oversize or
/// unreadable config file.
const NON_REGULAR_DOMAIN: &[u8] = b"pvault:non-regular";

/// Attempts at drawing an id that does not collide with a pending one.
const MAX_ID_ATTEMPTS: usize = 16;

/// Formats `APPROVAL_ID_LEN` random bytes into an 8-character Crockford base32 id.
fn format_approval_id(bytes: [u8; APPROVAL_ID_LEN]) -> String {
    bytes
        .iter()
        .map(|b| char::from(CROCKFORD_ALPHABET[usize::from(b & 0x1f)]))
        .collect()
}

/// Returns a fresh 8-character Crockford base32 id from the OS CSPRNG.
pub fn new_approval_id() -> PvResult<String> {
    Ok(format_approval_id(random_array::<APPROVAL_ID_LEN>()?))
}

/// Digest of one candidate config file at approval time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigDigest {
    pub path: PathBuf,
    /// `None` when the file is absent.
    pub digest: Option<[u8; 32]>,
    pub changed_since_last_approval: bool,
}

fn non_regular_digest() -> [u8; 32] {
    *blake3::hash(NON_REGULAR_DOMAIN).as_bytes()
}

/// Digests an opened candidate file: regular and within the size limit →
/// content hash; anything else → the non-regular digest.
fn digest_open_file(file: std::fs::File) -> [u8; 32] {
    let regular = file.metadata().map(|m| m.file_type().is_file());
    if !matches!(regular, Ok(true)) {
        return non_regular_digest();
    }
    let limit = u64::try_from(MAX_CONFIG_FILE_LEN)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Vec::new();
    match file.take(limit).read_to_end(&mut buf) {
        Ok(_) if buf.len() <= MAX_CONFIG_FILE_LEN => *blake3::hash(&buf).as_bytes(),
        _ => non_regular_digest(),
    }
}

fn digest_open_result(r: io::Result<std::fs::File>) -> Option<[u8; 32]> {
    match r {
        Ok(f) => Some(digest_open_file(f)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(_) => Some(non_regular_digest()),
    }
}

/// `.git/config` under `dir`: the `.git` directory is opened without following
/// a symlink and `config` is opened relative to it, so a symlinked `.git` (or
/// one swapped for a symlink mid-walk) digests as non-regular.
fn digest_git_config(dir: &Path) -> Option<[u8; 32]> {
    let git = dir.join(".git");
    let dirfd = match sys::open_dir_nofollow(&git) {
        Ok(fd) => fd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
        Err(e) if e.raw_os_error() == Some(rustix::io::Errno::NOTDIR.raw_os_error()) => {
            // `.git` is a plain file (e.g. a worktree gitfile): no config here.
            // A symlink reported as ENOTDIR is still non-regular.
            return match std::fs::symlink_metadata(&git) {
                Ok(m) if m.file_type().is_symlink() => Some(non_regular_digest()),
                Ok(_) => None,
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(_) => Some(non_regular_digest()),
            };
        }
        Err(_) => return Some(non_regular_digest()),
    };
    let opened = rustix::fs::openat(
        &dirfd,
        "config",
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map(std::fs::File::from)
    .map_err(io::Error::from);
    digest_open_result(opened)
}

/// Digests [`CONFIG_DIGEST_FILES`] in `canonical_cwd` and each ancestor up to
/// and including `canonical_workspace` (only `canonical_cwd` when it is not
/// under the workspace). Order: directories cwd → workspace, files in
/// [`CONFIG_DIGEST_FILES`] order. Missing files digest to `None`; symlinks,
/// non-regular, oversize or unreadable files to `blake3("pvault:non-regular")`.
pub fn compute_config_digests(
    canonical_cwd: &Path,
    canonical_workspace: &Path,
) -> Vec<ConfigDigest> {
    let dirs: Vec<&Path> = if canonical_cwd.starts_with(canonical_workspace) {
        canonical_cwd
            .ancestors()
            .take_while(|d| d.starts_with(canonical_workspace))
            .collect()
    } else {
        vec![canonical_cwd]
    };
    let mut out = Vec::with_capacity(dirs.len() * CONFIG_DIGEST_FILES.len());
    for dir in dirs {
        for name in CONFIG_DIGEST_FILES {
            let path = dir.join(name);
            let digest = if name == ".git/config" {
                digest_git_config(dir)
            } else {
                digest_open_result(sys::open_read_nofollow_nonblock(&path))
            };
            out.push(ConfigDigest {
                path,
                digest,
                changed_since_last_approval: false,
            });
        }
    }
    out
}

/// True iff both lists have the same paths and digests in the same order
/// (`changed_since_last_approval` is ignored).
pub fn digests_equal(a: &[ConfigDigest], b: &[ConfigDigest]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b.iter())
            .all(|(x, y)| x.path == y.path && x.digest == y.digest)
}

/// Why a pending approval was cancelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelReason {
    Disconnect,
    VaultLocked,
    PolicyResigned,
}

/// Final state of an approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolution {
    Approved,
    Denied,
    Timeout,
    Cancelled(CancelReason),
}

impl Resolution {
    fn outcome(self) -> ApprovalOutcome {
        match self {
            Resolution::Approved => ApprovalOutcome::Approved,
            Resolution::Denied => ApprovalOutcome::Denied,
            Resolution::Timeout => ApprovalOutcome::Timeout,
            Resolution::Cancelled(_) => ApprovalOutcome::Cancelled,
        }
    }
}

/// Who approved or denied an approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedBy {
    /// An admin socket (`pvault approve` / `deny` / `watch`).
    Admin,
    /// A remote approver authenticated on `approver.sock`.
    Approver { name: String, fingerprint: String },
}

impl ResolvedBy {
    /// Wire form for `approval_resolved.resolved_by`: `"admin"` or
    /// `"approver:<name>"`.
    pub fn wire(&self) -> String {
        match self {
            ResolvedBy::Admin => "admin".to_owned(),
            ResolvedBy::Approver { name, .. } => format!("approver:{name}"),
        }
    }

    /// Audit form for the `approver` field: `"admin"` or
    /// `"<name>/<fingerprint>"`.
    pub fn audit(&self) -> String {
        match self {
            ResolvedBy::Admin => "admin".to_owned(),
            ResolvedBy::Approver { name, fingerprint } => format!("{name}/{fingerprint}"),
        }
    }
}

/// Failure returned by [`ApprovalQueue::resolve_if`] and its check closure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveIfError {
    NotFound,
    DigestMismatch { tool: String },
}

/// What [`ApprovalQueue::wait`] returns: the resolution and, for an approval
/// or denial, who made it (`None` on timeout or cancel).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub resolution: Resolution,
    pub by: Option<ResolvedBy>,
}

impl Decision {
    fn unattributed(resolution: Resolution) -> Self {
        Self {
            resolution,
            by: None,
        }
    }
}

/// An `exec` awaiting operator approval.
#[derive(Debug, Clone)]
pub struct ApprovalRequest {
    pub exec_id: String,
    pub tool: String,
    pub exec: PathBuf,
    pub argv: Vec<String>,
    /// `(env var, secret name)` pairs.
    pub env_secrets: Vec<(String, String)>,
    pub cwd: PathBuf,
    pub workspace: PathBuf,
    pub socket: String,
    pub peer: PeerInfo,
    pub matched_rule: String,
    pub config_digests: Vec<ConfigDigest>,
    /// Policy scopes the request depends on (`"global"`, project scopes).
    pub scopes: Vec<String>,
    pub timeout: Duration,
}

#[derive(Debug, Default)]
struct Waiter {
    state: Mutex<Option<Decision>>,
    cv: Condvar,
}

impl Waiter {
    fn state(&self) -> MutexGuard<'_, Option<Decision>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Sets the decision if none is set yet. Caller holds the queue mutex.
    fn set(&self, d: Decision) {
        let mut st = self.state();
        if st.is_none() {
            *st = Some(d);
        }
        drop(st);
        self.cv.notify_all();
    }
}

/// Handle returned by [`ApprovalQueue::enqueue`] to wait on.
#[derive(Debug)]
pub struct ApprovalTicket {
    pub id: String,
    pub deadline_unix: u64,
    deadline: Instant,
    waiter: Arc<Waiter>,
}

/// Events streamed to `watch` subscribers.
// `Requested(ApprovalView)` is the locked (C15) shape; events are short-lived
// channel messages, so boxing the view buys nothing.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
pub enum ApprovalEvent {
    Requested(ApprovalView),
    Resolved {
        id: String,
        outcome: ApprovalOutcome,
        tool: String,
        /// `None` on timeout or cancel.
        resolved_by: Option<ResolvedBy>,
    },
    ExecStarted {
        exec_id: String,
        tool: String,
    },
    ExecFinished {
        exec_id: String,
        code: Option<i32>,
        signal: Option<i32>,
        tool: String,
    },
    VaultLocked,
}

struct Entry {
    seq: u64,
    view: ApprovalView,
    socket: String,
    scopes: Vec<String>,
    digests: Vec<ConfigDigest>,
    waiter: Arc<Waiter>,
}

#[derive(Default)]
struct Inner {
    pending: HashMap<String, Entry>,
    subscribers: Vec<Sender<ApprovalEvent>>,
    approver_subscribers: Vec<Sender<ApprovalEvent>>,
    last_approved: HashMap<PathBuf, Option<[u8; 32]>>,
    next_seq: u64,
}

impl Inner {
    fn publish(&mut self, ev: &ApprovalEvent) {
        self.subscribers.retain(|tx| tx.send(ev.clone()).is_ok());
        self.approver_subscribers
            .retain(|tx| tx.send(ev.clone()).is_ok());
    }

    fn snapshot(&self) -> Vec<ApprovalView> {
        let mut entries: Vec<&Entry> = self.pending.values().collect();
        entries.sort_by_key(|e| (e.view.created_unix, e.seq));
        entries.into_iter().map(|e| e.view.clone()).collect()
    }

    /// Removes `id` (if pending), resolves its waiter and publishes `Resolved`.
    fn finish(&mut self, id: &str, d: Decision) -> Option<Entry> {
        let entry = self.pending.remove(id)?;
        let ev = ApprovalEvent::Resolved {
            id: id.to_string(),
            outcome: d.resolution.outcome(),
            tool: entry.view.tool.clone(),
            resolved_by: d.by.clone(),
        };
        entry.waiter.set(d);
        self.publish(&ev);
        Some(entry)
    }

    /// Approves or denies pending entry `id` (which must exist), recording
    /// its config digests as the `changed_since_last_approval` baseline on
    /// approval.
    fn decide(&mut self, id: &str, approve: bool, by: ResolvedBy) {
        let resolution = if approve {
            Resolution::Approved
        } else {
            Resolution::Denied
        };
        let decision = Decision {
            resolution,
            by: Some(by),
        };
        if let Some(entry) = self.finish(id, decision) {
            if approve {
                for d in entry.digests {
                    self.last_approved.insert(d.path, d.digest);
                }
            }
        }
    }

    fn cancel_where(&mut self, reason: CancelReason, pred: impl Fn(&Entry) -> bool) {
        let mut ids: Vec<(u64, String)> = self
            .pending
            .iter()
            .filter(|(_, e)| pred(e))
            .map(|(id, e)| (e.seq, id.clone()))
            .collect();
        ids.sort();
        for (_, id) in ids {
            self.finish(&id, Decision::unattributed(Resolution::Cancelled(reason)));
        }
    }
}

fn opt_escape(s: Option<&str>) -> Option<String> {
    s.map(escape_display)
}

fn path_display(p: &Path) -> String {
    escape_display(&p.to_string_lossy())
}

fn build_view(
    id: &str,
    req: &ApprovalRequest,
    digests: &[ConfigDigest],
    created_unix: u64,
    deadline_unix: u64,
) -> ApprovalView {
    ApprovalView {
        id: id.to_string(),
        tool: escape_display(&req.tool),
        exec: path_display(&req.exec),
        argv: req.argv.iter().map(|t| escape_display(t)).collect(),
        env_secrets: req
            .env_secrets
            .iter()
            .map(|(var, secret)| EnvSecretRef {
                var: escape_display(var),
                secret: escape_display(secret),
            })
            .collect(),
        cwd: path_display(&req.cwd),
        workspace: path_display(&req.workspace),
        socket: escape_display(&req.socket),
        peer: PeerView {
            pid: req.peer.pid,
            uid: req.peer.uid,
            exe: opt_escape(req.peer.exe.as_deref()),
        },
        matched_rule: escape_display(&req.matched_rule),
        config_digests: digests
            .iter()
            .map(|d| ConfigDigestView {
                path: path_display(&d.path),
                digest: d.digest.map(|b| hex_lower(&b)),
                changed_since_last_approval: d.changed_since_last_approval,
            })
            .collect(),
        created_unix,
        deadline_unix,
    }
}

fn queue_full(message: impl Into<String>) -> Denial {
    Denial {
        code: DenyCode::ApprovalQueueFull,
        message: message.into(),
    }
}

/// The daemon-wide approval queue.
#[derive(Default)]
pub struct ApprovalQueue {
    inner: Mutex<Inner>,
}

impl ApprovalQueue {
    pub fn new() -> Self {
        Self::default()
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queues `req` and publishes [`ApprovalEvent::Requested`].
    ///
    /// `approval_queue_full` when `max_global` entries are pending, or
    /// `max_per_socket` entries from `req.socket`.
    pub fn enqueue(
        &self,
        req: ApprovalRequest,
        max_global: usize,
        max_per_socket: usize,
    ) -> Result<ApprovalTicket, Denial> {
        let mut inner = self.inner();
        if inner.pending.len() >= max_global {
            return Err(queue_full(format!(
                "approval queue full ({max_global} pending)"
            )));
        }
        let on_socket = inner
            .pending
            .values()
            .filter(|e| e.socket == req.socket)
            .count();
        if on_socket >= max_per_socket {
            return Err(queue_full(format!(
                "approval queue full for this socket ({max_per_socket} pending)"
            )));
        }
        let mut id = None;
        for _ in 0..MAX_ID_ATTEMPTS {
            let candidate = new_approval_id().map_err(|e| Denial {
                code: DenyCode::SpawnFailed,
                message: format!("cannot generate approval id: {}", e.message),
            })?;
            if !inner.pending.contains_key(&candidate) {
                id = Some(candidate);
                break;
            }
        }
        let id = id.ok_or_else(|| queue_full("cannot allocate a unique approval id"))?;

        let created_unix = now_unix();
        let deadline_unix = created_unix.saturating_add(req.timeout.as_secs());
        let now = Instant::now();
        let deadline = now.checked_add(req.timeout).unwrap_or_else(|| {
            now.checked_add(Duration::from_secs(u64::from(u32::MAX)))
                .unwrap_or(now)
        });

        let mut digests = req.config_digests.clone();
        for d in &mut digests {
            if let Some(prev) = inner.last_approved.get(&d.path) {
                d.changed_since_last_approval = *prev != d.digest;
            }
        }
        let view = build_view(&id, &req, &digests, created_unix, deadline_unix);
        let waiter = Arc::new(Waiter::default());
        let seq = inner.next_seq;
        inner.next_seq = inner.next_seq.wrapping_add(1);
        inner.pending.insert(
            id.clone(),
            Entry {
                seq,
                view: view.clone(),
                socket: req.socket,
                scopes: req.scopes,
                digests,
                waiter: Arc::clone(&waiter),
            },
        );
        inner.publish(&ApprovalEvent::Requested(view));
        Ok(ApprovalTicket {
            id,
            deadline_unix,
            deadline,
            waiter,
        })
    }

    /// Blocks until the ticket is resolved or its deadline passes. On timeout
    /// the entry is removed and `Resolved { outcome: Timeout }` is published.
    /// Timeout and cancel give `by: None`.
    pub fn wait(&self, ticket: &ApprovalTicket) -> Decision {
        let w = &ticket.waiter;
        {
            let mut st = w.state();
            loop {
                if let Some(d) = &*st {
                    return d.clone();
                }
                let now = Instant::now();
                if now >= ticket.deadline {
                    break;
                }
                st =
                    w.cv.wait_timeout(st, ticket.deadline.saturating_duration_since(now))
                        .unwrap_or_else(PoisonError::into_inner)
                        .0;
            }
        }
        let mut inner = self.inner();
        // A resolver that won the race already set the waiter (under this lock).
        let timeout = Decision::unattributed(Resolution::Timeout);
        if inner.pending.contains_key(&ticket.id) {
            inner.finish(&ticket.id, timeout.clone());
        } else {
            w.set(timeout.clone());
        }
        drop(inner);
        let d = w.state().clone();
        d.unwrap_or(timeout)
    }

    /// Approves or denies pending approval `id` (`approval_not_found` if it
    /// is not pending). Approval records its config digests as the baseline
    /// for `changed_since_last_approval`. `by` reaches [`Self::wait`] and the
    /// `Resolved` event.
    pub fn resolve(&self, id: &str, approve: bool, by: ResolvedBy) -> PvResult<()> {
        let mut inner = self.inner();
        if !inner.pending.contains_key(id) {
            return Err(PvError::new(
                ErrorCode::ApprovalNotFound,
                format!("no pending approval {}", escape_display(id)),
            ));
        }
        inner.decide(id, approve, by);
        Ok(())
    }

    /// Like [`Self::resolve`], but first runs `check` on the pending entry's
    /// view under the queue lock, resolving only if it passes. A missing
    /// entry is `NotFound` without calling `check`; a failed check leaves
    /// the entry pending. `check` must not do I/O or take other locks.
    pub fn resolve_if(
        &self,
        id: &str,
        approve: bool,
        by: ResolvedBy,
        check: impl FnOnce(&ApprovalView) -> Result<(), ResolveIfError>,
    ) -> Result<(), ResolveIfError> {
        let mut inner = self.inner();
        let entry = inner.pending.get(id).ok_or(ResolveIfError::NotFound)?;
        check(&entry.view)?;
        inner.decide(id, approve, by);
        Ok(())
    }

    /// Cancels pending approval `id`; a no-op if it is not pending.
    pub fn cancel(&self, id: &str, reason: CancelReason) {
        self.inner()
            .finish(id, Decision::unattributed(Resolution::Cancelled(reason)));
    }

    /// Cancels every pending approval.
    pub fn cancel_all(&self, reason: CancelReason) {
        self.inner().cancel_where(reason, |_| true);
    }

    /// Cancels (as `PolicyResigned`) every approval depending on `scope`;
    /// `"global"` cancels all.
    pub fn cancel_matching_scope(&self, scope: &str) {
        let all = scope == "global";
        self.inner()
            .cancel_where(CancelReason::PolicyResigned, |e| {
                all || e.scopes.iter().any(|s| s == scope)
            });
    }

    /// Pending approvals, oldest first.
    pub fn snapshot(&self) -> Vec<ApprovalView> {
        self.inner().snapshot()
    }

    pub fn pending_count(&self) -> usize {
        self.inner().pending.len()
    }

    /// Pending approvals whose tool is in `tools`; all of them when `tools`
    /// is empty.
    pub fn pending_count_for(&self, tools: &[String]) -> usize {
        let inner = self.inner();
        if tools.is_empty() {
            return inner.pending.len();
        }
        inner
            .pending
            .values()
            .filter(|e| tools.contains(&e.view.tool))
            .count()
    }

    /// Atomically snapshots the pending approvals and registers a live event
    /// stream starting right after that snapshot.
    pub fn subscribe(&self) -> (Vec<ApprovalView>, Receiver<ApprovalEvent>) {
        let mut inner = self.inner();
        let snap = inner.snapshot();
        let (tx, rx) = mpsc::channel();
        inner.subscribers.push(tx);
        (snap, rx)
    }

    /// [`Self::subscribe`] for a remote approver: the stream is registered
    /// on the approver list so [`Self::revoke_approver_subscribers`] can end
    /// it.
    pub fn subscribe_approver(&self) -> (Vec<ApprovalView>, Receiver<ApprovalEvent>) {
        let mut inner = self.inner();
        let snap = inner.snapshot();
        let (tx, rx) = mpsc::channel();
        inner.approver_subscribers.push(tx);
        (snap, rx)
    }

    /// Drops every approver stream's sender: each receiver drains what was
    /// already sent, then sees `Disconnected`. Admin streams are untouched.
    pub fn revoke_approver_subscribers(&self) {
        self.inner().approver_subscribers.clear();
    }

    /// Sends `ev` to every live subscriber, dropping disconnected ones.
    pub fn publish(&self, ev: ApprovalEvent) {
        self.inner().publish(&ev);
    }
}

/// Re-verifies an approved exec on fresh filesystem state (spec "After
/// approval"): step 1 (a locked vault or an expired TTL is `vault_locked`),
/// the verified global policy (a changed `vault.pv` locks the vault), steps
/// 2–7 via [`crate::policy::eval::evaluate`] — Mode H with the peer's cwd
/// read again from `peer.pid`, Mode C with the socket entry looked up again
/// in the verified policy — persisting any advanced manifest counters, and
/// step 8a: the config digests must still equal `approved_digests`
/// (`workspace_config_changed` otherwise).
///
/// The returned plan carries a fresh `exec_id`; the caller restores the
/// original one. Steps 9–13 (child environment, pin re-verification, cwd
/// `dirfd`, `exec_start`, spawn) follow in the normal exec path. Denials are
/// not audited here.
pub fn reverify_after_approval(
    shared: &DaemonShared,
    req: &ExecRequest,
    scope: &SocketScope,
    peer: &PeerCred,
    approved_digests: &[ConfigDigest],
) -> Result<ExecPlan, Denial> {
    let socket = match scope {
        SocketScope::Host => SocketLabel::Host,
        SocketScope::Named { name, .. } => SocketLabel::Named(name.clone()),
    };
    let evaluated = under_state(shared, |st| {
        evaluate_unlocked(shared, st, req, &socket, peer.pid).map_err(EvalFailure::unaudited)
    })?;
    let plan = evaluated.plan;
    let fresh = compute_config_digests(&plan.canonical_cwd, &plan.canonical_workspace);
    if !digests_equal(approved_digests, &fresh) {
        return Err(Denial {
            code: DenyCode::WorkspaceConfigChanged,
            message: "workspace config files changed during approval wait".to_string(),
        });
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::sync::mpsc::TryRecvError;
    use std::sync::Arc;
    use std::thread;

    fn req(socket: &str, scopes: &[&str], timeout: Duration) -> ApprovalRequest {
        ApprovalRequest {
            exec_id: "exec-1".to_string(),
            tool: "wrangler".to_string(),
            exec: PathBuf::from("/usr/bin/wrangler"),
            argv: vec!["deploy".to_string()],
            env_secrets: vec![("CF_TOKEN".to_string(), "cf/token".to_string())],
            cwd: PathBuf::from("/w/proj"),
            workspace: PathBuf::from("/w"),
            socket: socket.to_string(),
            peer: PeerInfo {
                pid: Some(42),
                uid: 1000,
                exe: Some("/usr/bin/node".to_string()),
            },
            matched_rule: "rule-1".to_string(),
            config_digests: Vec::new(),
            scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
            timeout,
        }
    }

    const LONG: Duration = Duration::from_secs(600);

    fn outcome_of(ev: ApprovalEvent) -> (String, ApprovalOutcome) {
        match ev {
            ApprovalEvent::Resolved { id, outcome, .. } => (id, outcome),
            other => panic!("expected Resolved, got {other:?}"),
        }
    }

    fn drain_resolved(rx: &mpsc::Receiver<ApprovalEvent>) -> Vec<(String, ApprovalOutcome)> {
        let mut out = Vec::new();
        loop {
            match rx.try_recv() {
                Ok(ApprovalEvent::Resolved { id, outcome, .. }) => out.push((id, outcome)),
                Ok(_) => {}
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => return out,
            }
        }
    }

    #[test]
    fn ids_are_8_crockford_and_well_distributed() {
        // Alphabet invariants: 32 distinct symbols and no ambiguous letters.
        let alpha: HashSet<u8> = CROCKFORD_ALPHABET.iter().copied().collect();
        assert_eq!(alpha.len(), 32);
        for b in *b"ILOU" {
            assert!(!CROCKFORD_ALPHABET.contains(&b));
        }

        // Deterministic mapping: every 5-bit value 0..32 maps to its exact
        // Crockford symbol (including high-bit masking via `& 0x1f`).
        for i in 0..32u8 {
            let id = format_approval_id([i; APPROVAL_ID_LEN]);
            assert_eq!(id.len(), APPROVAL_ID_LEN);
            assert!(id.bytes().all(|b| b == CROCKFORD_ALPHABET[usize::from(i)]));
            assert_eq!(id, format_approval_id([i | 0xe0; APPROVAL_ID_LEN]));
        }

        // CSPRNG sanity check: 4096 draws from a 40-bit space have expected
        // collisions ~0.0076; allowing at most 2 collisions makes a genuine
        // birthday collision virtually impossible (< 1e-7) while still catching
        // a stuck or low-entropy RNG.
        let mut seen = HashSet::with_capacity(4_096);
        let mut collisions = 0usize;
        for _ in 0..4_096 {
            let id = new_approval_id().unwrap();
            assert_eq!(id.len(), APPROVAL_ID_LEN);
            assert!(id.bytes().all(|b| CROCKFORD_ALPHABET.contains(&b)), "{id}");
            if !seen.insert(id) {
                collisions += 1;
            }
        }
        assert!(
            collisions <= 2,
            "unexpectedly many approval id collisions: {collisions}"
        );
    }

    #[test]
    fn global_cap_and_per_socket_cap() {
        let q = ApprovalQueue::new();
        let _a1 = q.enqueue(req("a", &[], LONG), 3, 2).unwrap();
        let _a2 = q.enqueue(req("a", &[], LONG), 3, 2).unwrap();
        let e = q.enqueue(req("a", &[], LONG), 3, 2).err().unwrap();
        assert_eq!(e.code, DenyCode::ApprovalQueueFull);
        let b1 = q.enqueue(req("b", &[], LONG), 3, 2).unwrap();
        // Global cap of 3 reached even though socket "c" is empty.
        let e = q.enqueue(req("c", &[], LONG), 3, 2).err().unwrap();
        assert_eq!(e.code, DenyCode::ApprovalQueueFull);
        assert_eq!(q.pending_count(), 3);
        // Freeing a slot admits again.
        q.resolve(&b1.id, false, ResolvedBy::Admin).unwrap();
        assert_eq!(q.pending_count(), 2);
        q.enqueue(req("c", &[], LONG), 3, 2).unwrap();
        assert_eq!(q.pending_count(), 3);
    }

    #[test]
    fn timeout_resolves_timeout() {
        let q = ApprovalQueue::new();
        let (_, rx) = q.subscribe();
        let t = q
            .enqueue(req("a", &[], Duration::from_millis(50)), 8, 8)
            .unwrap();
        assert!(matches!(rx.try_recv().unwrap(), ApprovalEvent::Requested(v) if v.id == t.id));
        let started = Instant::now();
        assert_eq!(q.wait(&t).resolution, Resolution::Timeout);
        assert!(started.elapsed() >= Duration::from_millis(40));
        assert_eq!(q.pending_count(), 0);
        assert_eq!(
            outcome_of(rx.try_recv().unwrap()),
            (t.id.clone(), ApprovalOutcome::Timeout)
        );
        // Late resolve: not found; waiting again stays Timeout.
        assert_eq!(
            q.resolve(&t.id, true, ResolvedBy::Admin).unwrap_err().code,
            ErrorCode::ApprovalNotFound
        );
        assert_eq!(q.wait(&t).resolution, Resolution::Timeout);
        assert!(drain_resolved(&rx).is_empty());
    }

    #[test]
    fn resolve_approve_and_deny() {
        let q = Arc::new(ApprovalQueue::new());
        let t1 = q.enqueue(req("a", &[], LONG), 8, 8).unwrap();
        let t2 = q.enqueue(req("a", &[], LONG), 8, 8).unwrap();
        assert!(t1.deadline_unix >= now_unix() + 590);
        let (_, rx) = q.subscribe();

        let q2 = Arc::clone(&q);
        let h = thread::spawn(move || q2.wait(&t1));
        thread::sleep(Duration::from_millis(20));
        let id1 = q
            .snapshot()
            .into_iter()
            .map(|v| v.id)
            .find(|id| *id != t2.id);
        let id1 = id1.unwrap();
        q.resolve(&id1, true, ResolvedBy::Admin).unwrap();
        assert_eq!(h.join().unwrap().resolution, Resolution::Approved);

        q.resolve(&t2.id, false, ResolvedBy::Admin).unwrap();
        assert_eq!(q.wait(&t2).resolution, Resolution::Denied);
        assert_eq!(q.pending_count(), 0);

        assert_eq!(
            drain_resolved(&rx),
            vec![
                (id1.clone(), ApprovalOutcome::Approved),
                (t2.id.clone(), ApprovalOutcome::Denied)
            ]
        );
        assert_eq!(
            q.resolve(&id1, true, ResolvedBy::Admin).unwrap_err().code,
            ErrorCode::ApprovalNotFound
        );
        assert_eq!(
            q.resolve("ZZZZZZZZ", false, ResolvedBy::Admin)
                .unwrap_err()
                .code,
            ErrorCode::ApprovalNotFound
        );
    }

    #[test]
    fn cancel_on_disconnect_lock_resign() {
        let q = ApprovalQueue::new();
        let (_, rx) = q.subscribe();
        let t1 = q.enqueue(req("a", &[], LONG), 8, 8).unwrap();
        let t2 = q.enqueue(req("a", &[], LONG), 8, 8).unwrap();
        let t3 = q.enqueue(req("b", &[], LONG), 8, 8).unwrap();

        q.cancel(&t1.id, CancelReason::Disconnect);
        assert_eq!(
            q.wait(&t1).resolution,
            Resolution::Cancelled(CancelReason::Disconnect)
        );
        assert_eq!(q.pending_count(), 2);
        // Cancelling an unknown / already-resolved id is a no-op.
        q.cancel(&t1.id, CancelReason::VaultLocked);
        assert_eq!(
            q.wait(&t1).resolution,
            Resolution::Cancelled(CancelReason::Disconnect)
        );

        q.cancel_all(CancelReason::VaultLocked);
        assert_eq!(
            q.wait(&t2).resolution,
            Resolution::Cancelled(CancelReason::VaultLocked)
        );
        assert_eq!(
            q.wait(&t3).resolution,
            Resolution::Cancelled(CancelReason::VaultLocked)
        );
        assert_eq!(q.pending_count(), 0);

        let t4 = q.enqueue(req("a", &["p:abc"], LONG), 8, 8).unwrap();
        q.cancel_matching_scope("global");
        assert_eq!(
            q.wait(&t4).resolution,
            Resolution::Cancelled(CancelReason::PolicyResigned)
        );

        let mut resolved = drain_resolved(&rx);
        resolved.sort_by(|a, b| a.0.cmp(&b.0));
        let mut want = vec![
            (t1.id.clone(), ApprovalOutcome::Cancelled),
            (t2.id.clone(), ApprovalOutcome::Cancelled),
            (t3.id.clone(), ApprovalOutcome::Cancelled),
            (t4.id.clone(), ApprovalOutcome::Cancelled),
        ];
        want.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(resolved, want);
    }

    #[test]
    fn cancel_matching_scope_project_only() {
        let q = ApprovalQueue::new();
        let ta = q
            .enqueue(req("s", &["global", "p:aaa"], LONG), 8, 8)
            .unwrap();
        let tb = q
            .enqueue(req("s", &["global", "p:bbb"], LONG), 8, 8)
            .unwrap();
        let tg = q.enqueue(req("s", &["global"], LONG), 8, 8).unwrap();
        q.cancel_matching_scope("p:aaa");
        assert_eq!(
            q.wait(&ta).resolution,
            Resolution::Cancelled(CancelReason::PolicyResigned)
        );
        let left: HashSet<String> = q.snapshot().into_iter().map(|v| v.id).collect();
        assert_eq!(left, HashSet::from([tb.id.clone(), tg.id.clone()]));
        // A scope nobody uses is a no-op.
        q.cancel_matching_scope("p:zzz");
        assert_eq!(q.pending_count(), 2);
        q.cancel_matching_scope("global");
        assert_eq!(q.pending_count(), 0);
        assert_eq!(
            q.wait(&tb).resolution,
            Resolution::Cancelled(CancelReason::PolicyResigned)
        );
    }

    #[test]
    fn subscribe_initial_snapshot_then_events() {
        let q = ApprovalQueue::new();
        let t1 = q.enqueue(req("a", &[], LONG), 8, 8).unwrap();
        let t2 = q.enqueue(req("a", &[], LONG), 8, 8).unwrap();
        let (snap, rx) = q.subscribe();
        let ids: Vec<String> = snap.iter().map(|v| v.id.clone()).collect();
        assert_eq!(ids, vec![t1.id.clone(), t2.id.clone()]);
        assert_eq!(snap, q.snapshot());
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));

        let t3 = q.enqueue(req("b", &[], LONG), 8, 8).unwrap();
        match rx.try_recv().unwrap() {
            ApprovalEvent::Requested(v) => {
                assert_eq!(v.id, t3.id);
                assert_eq!(v.socket, "b");
                assert_eq!(v.deadline_unix, t3.deadline_unix);
            }
            other => panic!("unexpected {other:?}"),
        }
        q.resolve(&t1.id, true, ResolvedBy::Admin).unwrap();
        assert_eq!(
            outcome_of(rx.try_recv().unwrap()),
            (t1.id.clone(), ApprovalOutcome::Approved)
        );
        q.publish(ApprovalEvent::ExecStarted {
            exec_id: "e1".into(),
            tool: "wrangler".into(),
        });
        q.publish(ApprovalEvent::ExecFinished {
            exec_id: "e1".into(),
            code: Some(0),
            signal: None,
            tool: "wrangler".into(),
        });
        q.publish(ApprovalEvent::VaultLocked);
        assert!(matches!(
            rx.try_recv().unwrap(),
            ApprovalEvent::ExecStarted { ref exec_id, .. } if exec_id == "e1"
        ));
        assert!(matches!(
            rx.try_recv().unwrap(),
            ApprovalEvent::ExecFinished {
                code: Some(0),
                signal: None,
                ..
            }
        ));
        assert!(matches!(rx.try_recv().unwrap(), ApprovalEvent::VaultLocked));
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));

        // Dropped subscribers are pruned; live ones keep receiving.
        let (_, rx2) = q.subscribe();
        drop(rx);
        q.publish(ApprovalEvent::VaultLocked);
        assert!(matches!(
            rx2.try_recv().unwrap(),
            ApprovalEvent::VaultLocked
        ));
        assert_eq!(q.inner().subscribers.len(), 1);
    }

    fn make_fifo(path: &Path) {
        #[cfg(not(target_vendor = "apple"))]
        rustix::fs::mknodat(
            rustix::fs::CWD,
            path,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        #[cfg(target_vendor = "apple")]
        assert!(std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .unwrap()
            .success());
    }

    fn canon(p: &Path) -> PathBuf {
        std::fs::canonicalize(p).unwrap()
    }

    #[test]
    fn config_digests_walk_cwd_to_workspace() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let root = canon(tmp.path());
        let ws = root.join("ws");
        let cwd = ws.join("a").join("b");
        std::fs::create_dir_all(&cwd).unwrap();
        std::fs::write(cwd.join("wrangler.toml"), b"name = \"x\"\n").unwrap();
        std::fs::write(ws.join(".env"), b"A=1\n").unwrap();
        std::fs::create_dir(ws.join(".git")).unwrap();
        std::fs::write(ws.join(".git").join("config"), b"[core]\n").unwrap();
        // Above the workspace: must not be visited.
        std::fs::write(root.join("wrangler.toml"), b"outside").unwrap();
        // Non-regular entries.
        std::fs::create_dir(ws.join("a").join("wrangler.json")).unwrap();
        symlink(ws.join(".env"), ws.join("a").join(".env")).unwrap();
        make_fifo(&ws.join(".dev.vars"));
        // Symlinked .git directory in cwd.
        std::fs::create_dir(root.join("realgit")).unwrap();
        std::fs::write(root.join("realgit").join("config"), b"x").unwrap();
        symlink(root.join("realgit"), cwd.join(".git")).unwrap();

        let ds = compute_config_digests(&cwd, &ws);
        let dirs = [cwd.clone(), ws.join("a"), ws.clone()];
        assert_eq!(ds.len(), dirs.len() * CONFIG_DIGEST_FILES.len());
        let mut i = 0;
        for d in &dirs {
            for f in CONFIG_DIGEST_FILES {
                assert_eq!(ds[i].path, d.join(f));
                assert!(!ds[i].changed_since_last_approval);
                i += 1;
            }
        }
        let get = |p: PathBuf| ds.iter().find(|d| d.path == p).unwrap().digest;
        let nonreg = Some(*blake3::hash(NON_REGULAR_DOMAIN).as_bytes());
        assert_eq!(
            get(cwd.join("wrangler.toml")),
            Some(*blake3::hash(b"name = \"x\"\n").as_bytes())
        );
        assert_eq!(get(cwd.join(".env")), None);
        assert_eq!(get(cwd.join(".git/config")), nonreg);
        assert_eq!(get(ws.join("a").join("wrangler.json")), nonreg);
        assert_eq!(get(ws.join("a").join(".env")), nonreg);
        assert_eq!(get(ws.join("a").join(".git/config")), None);
        assert_eq!(
            get(ws.join(".env")),
            Some(*blake3::hash(b"A=1\n").as_bytes())
        );
        assert_eq!(
            get(ws.join(".git/config")),
            Some(*blake3::hash(b"[core]\n").as_bytes())
        );
        assert_eq!(get(ws.join(".dev.vars")), nonreg);
        assert!(ds.iter().all(|d| d.path.starts_with(&ws)));

        // Deterministic; digests_equal ignores the flag but not content.
        let again = compute_config_digests(&cwd, &ws);
        assert_eq!(ds, again);
        let mut flagged = again.clone();
        flagged[0].changed_since_last_approval = true;
        assert!(digests_equal(&ds, &flagged));
        std::fs::write(cwd.join("wrangler.toml"), b"changed").unwrap();
        assert!(!digests_equal(&ds, &compute_config_digests(&cwd, &ws)));
        assert!(!digests_equal(&ds, &ds[1..]));

        // Oversize files are non-regular.
        std::fs::write(
            ws.join("wrangler.jsonc"),
            vec![b'x'; MAX_CONFIG_FILE_LEN + 1],
        )
        .unwrap();
        assert_eq!(
            compute_config_digests(&cwd, &ws)
                .iter()
                .find(|d| d.path == ws.join("wrangler.jsonc"))
                .unwrap()
                .digest,
            nonreg
        );

        // cwd outside the workspace: only cwd itself.
        let other = root.join("other");
        std::fs::create_dir(&other).unwrap();
        let ds = compute_config_digests(&other, &ws);
        assert_eq!(ds.len(), CONFIG_DIGEST_FILES.len());
        assert!(ds.iter().all(|d| d.path.parent() == Some(other.as_path())
            || d.path.parent() == Some(other.join(".git").as_path())));
        // cwd == workspace: one directory.
        assert_eq!(
            compute_config_digests(&ws, &ws).len(),
            CONFIG_DIGEST_FILES.len()
        );
    }

    #[test]
    fn changed_since_last_approval_flag() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = canon(tmp.path());
        std::fs::write(ws.join("wrangler.toml"), b"v1").unwrap();
        let q = ApprovalQueue::new();
        let mk = || {
            let mut r = req("a", &[], LONG);
            r.config_digests = compute_config_digests(&ws, &ws);
            r
        };
        let flags = |v: &ApprovalView| -> Vec<(String, bool)> {
            v.config_digests
                .iter()
                .filter(|d| d.changed_since_last_approval)
                .map(|d| (d.path.clone(), d.changed_since_last_approval))
                .collect()
        };

        // Nothing approved yet: no flags.
        let t1 = q.enqueue(mk(), 8, 8).unwrap();
        let v1 = q.snapshot().into_iter().find(|v| v.id == t1.id).unwrap();
        assert!(flags(&v1).is_empty());
        let toml = v1
            .config_digests
            .iter()
            .find(|d| d.path.ends_with("wrangler.toml"))
            .unwrap();
        assert_eq!(
            toml.digest.as_deref(),
            Some(hex_lower(blake3::hash(b"v1").as_bytes()).as_str())
        );
        // Denial records nothing.
        q.resolve(&t1.id, false, ResolvedBy::Admin).unwrap();
        std::fs::write(ws.join("wrangler.toml"), b"v0").unwrap();
        let t = q.enqueue(mk(), 8, 8).unwrap();
        assert!(flags(&q.snapshot()[0]).is_empty());
        q.resolve(&t.id, true, ResolvedBy::Admin).unwrap(); // approved with v0

        // Same content: no flag.
        let t = q.enqueue(mk(), 8, 8).unwrap();
        assert!(flags(&q.snapshot()[0]).is_empty());
        q.cancel(&t.id, CancelReason::Disconnect);

        // Changed content and a newly-created file: both flagged.
        std::fs::write(ws.join("wrangler.toml"), b"v2").unwrap();
        std::fs::write(ws.join(".env"), b"NEW=1").unwrap();
        let t = q.enqueue(mk(), 8, 8).unwrap();
        let mut got: Vec<String> = flags(&q.snapshot()[0]).into_iter().map(|f| f.0).collect();
        got.sort();
        let mut want = vec![
            ws.join(".env").to_string_lossy().into_owned(),
            ws.join("wrangler.toml").to_string_lossy().into_owned(),
        ];
        want.sort();
        assert_eq!(got, want);
        q.resolve(&t.id, true, ResolvedBy::Admin).unwrap();

        // Approval of v2 resets the baseline.
        let _t = q.enqueue(mk(), 8, 8).unwrap();
        assert!(flags(&q.snapshot()[0]).is_empty());
    }

    #[test]
    fn view_escapes_ansi_and_bidi() {
        let q = ApprovalQueue::new();
        let evil = "x\u{1b}[31mred\u{202e}cba\u{2066}\u{7}";
        let mut r = req(evil, &[], LONG);
        r.tool = evil.to_string();
        r.exec = PathBuf::from(format!("/bin/{evil}"));
        r.argv = vec![evil.to_string(), "plain".to_string()];
        r.env_secrets = vec![(evil.to_string(), evil.to_string())];
        r.cwd = PathBuf::from(format!("/w/{evil}"));
        r.workspace = PathBuf::from(format!("/w{evil}"));
        r.matched_rule = evil.to_string();
        r.peer.exe = Some(evil.to_string());
        r.config_digests = vec![ConfigDigest {
            path: PathBuf::from(format!("/w/{evil}/.env")),
            digest: Some([0xab; 32]),
            changed_since_last_approval: false,
        }];
        let (_, rx) = q.subscribe();
        q.enqueue(r, 8, 8).unwrap();
        let ApprovalEvent::Requested(v) = rx.try_recv().unwrap() else {
            panic!("expected Requested");
        };
        assert_eq!(q.snapshot(), vec![v.clone()]);

        let mut all: Vec<String> = vec![
            v.tool.clone(),
            v.exec.clone(),
            v.cwd.clone(),
            v.workspace.clone(),
            v.socket.clone(),
            v.matched_rule.clone(),
            v.peer.exe.clone().unwrap(),
        ];
        all.extend(v.argv.iter().cloned());
        for e in &v.env_secrets {
            all.push(e.var.clone());
            all.push(e.secret.clone());
        }
        for d in &v.config_digests {
            all.push(d.path.clone());
        }
        for s in &all {
            assert!(
                !s.chars().any(|c| c.is_control()
                    || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')),
                "unescaped control in {s:?}"
            );
        }
        assert_eq!(v.tool, crate::tty::escape_display(evil));
        assert!(v.tool.contains("\\x1b[31m") && v.tool.contains("\\u{202e}"));
        assert_eq!(v.argv[1], "plain");
        assert_eq!(v.exec, format!("/bin/{}", crate::tty::escape_display(evil)));
        assert_eq!(v.peer.pid, Some(42));
        assert_eq!(v.peer.uid, 1000);
        assert_eq!(
            v.config_digests[0].digest.as_deref(),
            Some("ab".repeat(32).as_str())
        );
    }

    fn approver(name: &str) -> ResolvedBy {
        ResolvedBy::Approver {
            name: name.to_string(),
            fingerprint: "1A2B-3C4D-5E6F-7081-92A3-B4C5-D6E7-F809".to_string(),
        }
    }

    fn req_tool(tool: &str) -> ApprovalRequest {
        let mut r = req("a", &[], LONG);
        r.tool = tool.to_string();
        r
    }

    #[test]
    fn resolve_by_reaches_wait_as_decision() {
        let q = Arc::new(ApprovalQueue::new());
        let t1 = q.enqueue(req("a", &[], LONG), 8, 8).unwrap();
        let t2 = q.enqueue(req("a", &[], LONG), 8, 8).unwrap();
        let t3 = q.enqueue(req("a", &[], LONG), 8, 8).unwrap();
        let t4 = q
            .enqueue(req("a", &[], Duration::from_millis(20)), 8, 8)
            .unwrap();

        let id1 = t1.id.clone();
        let q2 = Arc::clone(&q);
        let h = thread::spawn(move || q2.wait(&t1));
        thread::sleep(Duration::from_millis(20));
        q.resolve(&id1, true, approver("macbook")).unwrap();
        assert_eq!(
            h.join().unwrap(),
            Decision {
                resolution: Resolution::Approved,
                by: Some(approver("macbook")),
            }
        );

        q.resolve(&t2.id, false, ResolvedBy::Admin).unwrap();
        assert_eq!(
            q.wait(&t2),
            Decision {
                resolution: Resolution::Denied,
                by: Some(ResolvedBy::Admin),
            }
        );

        // Cancel and timeout carry no attribution.
        q.cancel(&t3.id, CancelReason::Disconnect);
        assert_eq!(
            q.wait(&t3),
            Decision {
                resolution: Resolution::Cancelled(CancelReason::Disconnect),
                by: None,
            }
        );
        assert_eq!(
            q.wait(&t4),
            Decision {
                resolution: Resolution::Timeout,
                by: None,
            }
        );
    }

    #[test]
    fn resolve_if_missing_entry_is_not_found_without_check() {
        let q = ApprovalQueue::new();
        let mut called = false;
        let r = q.resolve_if("ZZZZZZZZ", true, approver("m"), |_| {
            called = true;
            Ok(())
        });
        assert_eq!(r, Err(ResolveIfError::NotFound));
        assert!(!called);

        // A resolved entry is gone too.
        let t = q.enqueue(req("a", &[], LONG), 8, 8).unwrap();
        q.resolve(&t.id, false, ResolvedBy::Admin).unwrap();
        let r = q.resolve_if(&t.id, true, approver("m"), |_| {
            called = true;
            Ok(())
        });
        assert_eq!(r, Err(ResolveIfError::NotFound));
        assert!(!called);
    }

    #[test]
    fn resolve_if_check_failure_leaves_entry_pending() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = canon(tmp.path());
        std::fs::write(ws.join("wrangler.toml"), b"v1").unwrap();
        let q = ApprovalQueue::new();
        let (_, rx) = q.subscribe();
        let mut r = req_tool("gh");
        r.config_digests = compute_config_digests(&ws, &ws);
        let t = q.enqueue(r, 8, 8).unwrap();
        let _ = rx.try_recv().unwrap(); // Requested

        let mut seen = None;
        let res = q.resolve_if(&t.id, true, approver("m"), |v| {
            seen = Some(v.clone());
            Err(ResolveIfError::DigestMismatch {
                tool: v.tool.clone(),
            })
        });
        assert_eq!(
            res,
            Err(ResolveIfError::DigestMismatch {
                tool: "gh".to_string()
            })
        );
        assert_eq!(seen.unwrap().id, t.id);
        assert_eq!(q.pending_count(), 1);
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));

        // A passing check resolves like `resolve`, including the baseline.
        q.resolve_if(&t.id, true, approver("m"), |v| {
            assert_eq!(v.id, t.id);
            Ok(())
        })
        .unwrap();
        assert_eq!(
            q.wait(&t),
            Decision {
                resolution: Resolution::Approved,
                by: Some(approver("m")),
            }
        );
        match rx.try_recv().unwrap() {
            ApprovalEvent::Resolved {
                id,
                outcome,
                tool,
                resolved_by,
            } => {
                assert_eq!(id, t.id);
                assert_eq!(outcome, ApprovalOutcome::Approved);
                assert_eq!(tool, "gh");
                assert_eq!(resolved_by, Some(approver("m")));
            }
            other => panic!("unexpected {other:?}"),
        }
        std::fs::write(ws.join("wrangler.toml"), b"v2").unwrap();
        let mut r = req_tool("gh");
        r.config_digests = compute_config_digests(&ws, &ws);
        q.enqueue(r, 8, 8).unwrap();
        let flagged: Vec<String> = q.snapshot()[0]
            .config_digests
            .iter()
            .filter(|d| d.changed_since_last_approval)
            .map(|d| d.path.clone())
            .collect();
        assert_eq!(
            flagged,
            vec![ws.join("wrangler.toml").to_string_lossy().into_owned()]
        );
    }

    #[test]
    fn revoke_approver_subscribers_drains_then_disconnects_only_approvers() {
        let q = ApprovalQueue::new();
        let t = q.enqueue(req("a", &[], LONG), 8, 8).unwrap();
        let (admin_snap, admin_rx) = q.subscribe();
        let (snap, appr_rx) = q.subscribe_approver();
        assert_eq!(snap, admin_snap);
        assert_eq!(snap.len(), 1);

        q.cancel(&t.id, CancelReason::VaultLocked);
        q.revoke_approver_subscribers();
        assert_eq!(
            outcome_of(appr_rx.try_recv().unwrap()),
            (t.id.clone(), ApprovalOutcome::Cancelled)
        );
        assert!(matches!(
            appr_rx.try_recv(),
            Err(TryRecvError::Disconnected)
        ));
        assert_eq!(q.inner().approver_subscribers.len(), 0);

        // The admin stream is untouched and keeps receiving later events.
        assert_eq!(
            outcome_of(admin_rx.try_recv().unwrap()),
            (t.id.clone(), ApprovalOutcome::Cancelled)
        );
        q.publish(ApprovalEvent::VaultLocked);
        assert!(matches!(
            admin_rx.try_recv().unwrap(),
            ApprovalEvent::VaultLocked
        ));

        // A new approver subscription after revocation receives events.
        let (_, appr2) = q.subscribe_approver();
        q.publish(ApprovalEvent::VaultLocked);
        assert!(matches!(
            appr2.try_recv().unwrap(),
            ApprovalEvent::VaultLocked
        ));
        assert!(matches!(
            admin_rx.try_recv().unwrap(),
            ApprovalEvent::VaultLocked
        ));
    }

    #[test]
    fn resolved_event_carries_tool() {
        let q = ApprovalQueue::new();
        let (_, rx) = q.subscribe();
        let (_, arx) = q.subscribe_approver();
        let t1 = q.enqueue(req_tool("gh"), 8, 8).unwrap();
        let t2 = q
            .enqueue(
                {
                    let mut r = req_tool("wrangler");
                    r.timeout = Duration::from_millis(10);
                    r
                },
                8,
                8,
            )
            .unwrap();
        q.resolve(&t1.id, false, ResolvedBy::Admin).unwrap();
        q.wait(&t2);
        let resolved = |rx: &Receiver<ApprovalEvent>| -> Vec<(String, String, Option<ResolvedBy>)> {
            let mut out = Vec::new();
            while let Ok(ev) = rx.try_recv() {
                if let ApprovalEvent::Resolved {
                    id,
                    tool,
                    resolved_by,
                    ..
                } = ev
                {
                    out.push((id, tool, resolved_by));
                }
            }
            out
        };
        let want = vec![
            (t1.id.clone(), "gh".to_string(), Some(ResolvedBy::Admin)),
            (t2.id.clone(), "wrangler".to_string(), None),
        ];
        assert_eq!(resolved(&rx), want);
        assert_eq!(resolved(&arx), want);
    }

    #[test]
    fn pending_count_for_scopes_by_tool() {
        let q = ApprovalQueue::new();
        q.enqueue(req_tool("gh"), 8, 8).unwrap();
        q.enqueue(req_tool("gh"), 8, 8).unwrap();
        let w = q.enqueue(req_tool("wrangler"), 8, 8).unwrap();
        q.enqueue(req_tool("npm"), 8, 8).unwrap();
        assert_eq!(q.pending_count_for(&[]), 4);
        assert_eq!(q.pending_count_for(&["gh".to_string()]), 2);
        assert_eq!(
            q.pending_count_for(&["gh".to_string(), "wrangler".to_string()]),
            3
        );
        assert_eq!(q.pending_count_for(&["cargo".to_string()]), 0);
        q.cancel(&w.id, CancelReason::Disconnect);
        assert_eq!(
            q.pending_count_for(&["gh".to_string(), "wrangler".to_string()]),
            2
        );
    }

    #[test]
    fn resolved_by_wire_and_audit_strings() {
        assert_eq!(ResolvedBy::Admin.wire(), "admin");
        assert_eq!(ResolvedBy::Admin.audit(), "admin");
        let b = approver("macbook");
        assert_eq!(b.wire(), "approver:macbook");
        assert_eq!(b.audit(), "macbook/1A2B-3C4D-5E6F-7081-92A3-B4C5-D6E7-F809");
    }
}
