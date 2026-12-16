//! `pvaultd`: daemon lifecycle, listeners, accept loops and shared state.
//!
//! Startup order: refuse loader-injection env vars, create the layout, harden
//! the process, refuse a tracer, take the pidfile lock (the lock fd lives until
//! the process exits), write the pidfile metadata, and only then recover stale
//! sockets and bind `admin.sock` / `agent.sock` / `approver.sock`.

pub mod admin;
pub mod agent;
pub mod approval;
pub mod approver;
pub mod ctl;
pub mod exec;
pub mod notify;
pub mod policy_edit;

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use pentimento_core::crypto::pqc::MlKem1024EncapsulationKey;
use pentimento_core::{format_fingerprint, SigningSecretKey};

use crate::audit::{AuditEvent, AuditFields, AuditLog, MacKey, PeerInfo, CHECKPOINT_INTERVAL};
use crate::ipc::proto::{DenyCode, StatusInfo};
use crate::paths::{check_socket_path_len, ensure_dir_0700, PvPaths};
use crate::policy::eval::Denial;
use crate::policy::schema::{
    parse_global_policy, ApproverEntry, GlobalPolicy, ValidationContext, MAX_GLOBAL_POLICY_LEN,
};
use crate::policy::sign::{
    check_rollback, pair_digest, read_policy_pair, verify_policy_pair, ParsedPolicy, PolicyCache,
    PolicyScope, RollbackVerdict,
};
use crate::scrub::Scrubber;
use zeroize::Zeroizing;

use crate::sys::PeerCred;
use crate::vault::format::{
    check_disk_unchanged, check_write_size, file_digest, seal_write, KdfId,
};
use crate::vault::store::{LockedBuf, MlockState, VaultBody, FLAG_WEAK_PASSWORD, SCOPE_GLOBAL};
use crate::{fs_io, now_unix, sys, ErrorCode, PvError, PvResult};

/// Maximum concurrent connections on one agent socket.
pub const MAX_CONN_PER_AGENT_SOCKET: usize = 32;
/// Maximum concurrent connections across all agent sockets.
pub const MAX_AGENT_CONNS: usize = 64;
/// Maximum concurrent admin connections.
pub const MAX_ADMIN_CONNS: usize = 16;
/// Maximum concurrent `approver.sock` connections.
pub const MAX_APPROVER_CONNS: usize = 16;
/// Maximum concurrently brokered child processes.
pub const MAX_CHILDREN: usize = 16;
/// Environment variables the daemon keeps for itself.
pub const DAEMON_ENV_ALLOWLIST: &[&str] = &[
    "HOME",
    "PVAULT_HOME",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "LANG",
];

/// How often blocked accept loops / the TTL timer re-check for shutdown.
const POLL_INTERVAL: Duration = Duration::from_millis(50);
/// Upper bound on a single TTL timer wait.
const TTL_TICK: Duration = Duration::from_millis(500);

/// JSON contents of `run/pvaultd.pid`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PidfileMeta {
    pub pid: u32,
    pub linux_starttime_ticks: Option<u64>,
    pub macos_start_tvsec: Option<u64>,
    pub macos_start_tvusec: Option<u64>,
    pub exe_dev: u64,
    pub exe_ino: u64,
}

/// Rejects any environment variable whose name starts with `"LD_"` or
/// `"DYLD_"`, returning `Err(var_name)`.
pub fn refuse_loader_env(
    mut vars: impl Iterator<Item = (OsString, OsString)>,
) -> Result<(), String> {
    match vars.find(|(k, _)| {
        let b = k.as_bytes();
        b.starts_with(b"LD_") || b.starts_with(b"DYLD_")
    }) {
        Some((k, _)) => Err(k.to_string_lossy().into_owned()),
        None => Ok(()),
    }
}

/// Vault state held by the daemon.
pub enum VaultState {
    Locked,
    Unlocked(Box<UnlockedState>),
}

impl fmt::Debug for VaultState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VaultState::Locked => f.write_str("Locked"),
            VaultState::Unlocked(s) => f.debug_tuple("Unlocked").field(s).finish(),
        }
    }
}

/// Key material and decrypted body of an unlocked vault. Every
/// [`LockedBuf`] is zeroized when this is dropped.
pub struct UnlockedState {
    pub salt: [u8; 16],
    pub kdf_id: KdfId,
    pub k_auth: LockedBuf,
    pub k_pwbody: LockedBuf,
    pub dk: LockedBuf,
    pub body: LockedBuf,
    pub ek: MlKem1024EncapsulationKey,
    pub stable_prefix: Vec<u8>,
    pub generation: u64,
    pub last_vault_digest: [u8; 32],
    pub last_write_unix: u64,
    pub signing_key: SigningSecretKey,
    pub audit_mac_key: LockedBuf,
    pub deadline: Instant,
    /// Verified, parsed policies keyed by pair digest.
    pub policy_cache: PolicyCache,
    /// Last accepted (verified + rollback-checked) pair digest per scope
    /// string; the entry's parsed policy is in `policy_cache`.
    pub accepted: BTreeMap<String, [u8; 32]>,
    /// Output / message scrubber over every stored secret; rebuilt by
    /// [`rebuild_scrubber`] whenever the secret set changes.
    pub scrubber: Arc<Scrubber>,
    /// [`DaemonShared::unlock_epoch`] of this unlock (never `0`); approver
    /// sessions and challenges bind to it so none survives lock → unlock.
    pub unlock_epoch: u64,
}

impl fmt::Debug for UnlockedState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockedState")
            .field("kdf_id", &self.kdf_id)
            .field("generation", &self.generation)
            .field("unlock_epoch", &self.unlock_epoch)
            .field("last_write_unix", &self.last_write_unix)
            .field("body_len", &self.body.len())
            .field("keys", &format_args!("<redacted>"))
            .finish_non_exhaustive()
    }
}

impl UnlockedState {
    /// `Locked` only if every key / body [`LockedBuf`] is pinned.
    pub fn mlock_state(&self) -> MlockState {
        let all = [
            &self.k_auth,
            &self.k_pwbody,
            &self.dk,
            &self.body,
            &self.audit_mac_key,
        ]
        .iter()
        .all(|b| b.mlock_state() == MlockState::Locked);
        if all {
            MlockState::Locked
        } else {
            MlockState::Unavailable
        }
    }
}

/// Recompiles `st.scrubber` from every secret in the latched body. Called on
/// unlock and after every change to the secret set.
pub fn rebuild_scrubber(st: &mut UnlockedState) -> PvResult<()> {
    let body = VaultBody::decode(st.body.as_slice())?;
    let secrets: Vec<(&str, &[u8])> = body
        .secrets
        .iter()
        .map(|s| (s.name.as_str(), s.value.as_slice()))
        .collect();
    st.scrubber = Arc::new(Scrubber::build(&secrets));
    Ok(())
}

/// Copies a 32-byte key out of a [`LockedBuf`] into a zeroizing array.
pub(crate) fn key32(buf: &LockedBuf) -> PvResult<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0u8; 32]);
    if buf.len() != out.len() {
        return Err(PvError::new(
            ErrorCode::CryptoError,
            "latched key has wrong length",
        ));
    }
    out.copy_from_slice(buf.as_slice());
    Ok(out)
}

/// Atomically persists an updated [`VaultBody`] to `vault.pv` while the
/// caller holds the unlocked state lock (zero Argon2id: reuses the latched
/// stable prefix and `K_pwbody`).
///
/// Fails with [`ErrorCode::VaultChangedOnDisk`] if `vault.pv` no longer
/// matches the last digest seen; the caller holding `state` MUST then set
/// it to [`VaultState::Locked`] (zeroizing every key) and wake the TTL timer.
/// `st` is only updated after the atomic write succeeded.
pub fn persist_body(
    shared: &DaemonShared,
    st: &mut UnlockedState,
    new_body: &VaultBody,
) -> PvResult<()> {
    let path = shared.paths.vault_pv();
    check_disk_unchanged(&path, &st.last_vault_digest)?;
    let now = now_unix();
    let plain = {
        let mut body = new_body.clone();
        body.last_write_unix = now;
        body.encode()
    };
    check_write_size(plain.len())?;
    let generation = st
        .generation
        .checked_add(1)
        .ok_or_else(|| PvError::new(ErrorCode::VaultFull, "generation overflow"))?;
    let k_pwbody = key32(&st.k_pwbody)?;
    let sealed = seal_write(
        &st.stable_prefix,
        &st.ek,
        &k_pwbody,
        generation,
        &plain,
        &mut getrandom::SysRng,
    )?;
    drop(k_pwbody);
    // Allocate before writing so nothing can fail after the file changed.
    let body_buf = LockedBuf::from_slice(&plain)?;
    // Publish (`rename`) first, then reconcile RAM state + scrubber BEFORE
    // `fsync_dir` so a post-rename durability failure never leaves `pvaultd`
    // serving stale pre-mutation state or an outdated scrubber.
    fs_io::write_atomic_no_dirsync(&path, &sealed, 0o600, true)?;
    st.generation = generation;
    st.last_vault_digest = file_digest(&sealed);
    st.last_write_unix = now;
    st.body = body_buf;
    rebuild_scrubber(st)?;
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    fs_io::fsync_dir(dir)?;
    Ok(())
}

/// Session TTL cap when no verified global policy is accepted.
pub const DEFAULT_SESSION_TTL_CAP: u64 = 86_400;

fn denial(code: DenyCode, message: impl Into<String>) -> Denial {
    Denial {
        code,
        message: message.into(),
    }
}

/// [`ValidationContext`] for this daemon's paths.
pub(crate) fn validation_context(paths: &PvPaths) -> ValidationContext {
    ValidationContext {
        user_home: paths.user_home(),
        pvault_home: paths.home(),
    }
}

/// [`verify_global_policy`] that keeps persistence failures apart: the outer
/// error is a failed `vault.pv` write (e.g. `vault_changed_on_disk`, which
/// the caller holding `state` must handle by locking), the inner one a
/// policy denial.
pub(crate) fn verify_global_policy_pv(
    shared: &DaemonShared,
    st: &mut UnlockedState,
) -> PvResult<Result<Arc<GlobalPolicy>, Denial>> {
    Ok(verify_global_policy_pv_with_bytes(shared, st)?.map(|(gp, _, _)| gp))
}

/// A verified global policy with a copy of its `policy.toml` bytes and its
/// pair digest.
pub(crate) type VerifiedGlobalPolicy = (Arc<GlobalPolicy>, Vec<u8>, [u8; 32]);

/// [`verify_global_policy_pv`] that also returns a copy of the verified
/// `policy.toml` bytes and the pair digest, both from its single
/// [`read_policy_pair`].
pub(crate) fn verify_global_policy_pv_with_bytes(
    shared: &DaemonShared,
    st: &mut UnlockedState,
) -> PvResult<Result<VerifiedGlobalPolicy, Denial>> {
    let invalid = |msg: String| denial(DenyCode::PolicySignatureInvalid, msg);
    let paths = &shared.paths;
    let pair = match read_policy_pair(
        &paths.policy_toml(),
        &paths.policy_sig(),
        MAX_GLOBAL_POLICY_LEN,
    ) {
        Ok(Some(pair)) => pair,
        Ok(None) => {
            return Ok(Err(invalid(format!(
                "{} and its signature are missing",
                paths.policy_toml().display()
            ))))
        }
        Err(e) => return Ok(Err(invalid(e.message))),
    };
    let (file_bytes, sig_bytes) = pair;
    let vk = st.signing_key.public_key();
    let version = match verify_policy_pair(&vk, &PolicyScope::Global, &file_bytes, &sig_bytes) {
        Ok(v) => v,
        Err(e) => return Ok(Err(invalid(e.message))),
    };
    let digest = pair_digest(&file_bytes, &sig_bytes);
    let mut body = VaultBody::decode(st.body.as_slice())?;
    let verdict = match check_rollback(body.counter(SCOPE_GLOBAL), version, &digest) {
        Ok(v) => v,
        Err(e) => return Ok(Err(denial(DenyCode::PolicyRollback, e.message))),
    };
    let policy = match st.policy_cache.get(&digest).as_deref() {
        Some(ParsedPolicy::Global(gp)) => Arc::new(gp.clone()),
        _ => match parse_global_policy(&file_bytes, &validation_context(paths)) {
            Ok(gp) => {
                st.policy_cache
                    .insert(digest, ParsedPolicy::Global(gp.clone()));
                Arc::new(gp)
            }
            // Validly signed but content-invalid (C11).
            Err(e) => {
                return Ok(Err(invalid(format!(
                    "policy.toml: {}: {}",
                    e.code.as_str(),
                    e.message
                ))))
            }
        },
    };
    if let RollbackVerdict::Advance { version, digest } = verdict {
        body.set_counter(SCOPE_GLOBAL, version, digest);
        persist_body(shared, st, &body)?;
    }
    accept_global(shared, st, digest);
    Ok(Ok((policy, file_bytes.to_vec(), digest)))
}

/// Records `digest` (whose parsed global policy the caller has already put
/// in `st.policy_cache`) as the accepted global policy; see
/// [`accept_global_digest`]. The caller holds `state`.
pub(crate) fn accept_global(shared: &DaemonShared, st: &mut UnlockedState, digest: [u8; 32]) {
    let policy = st.policy_cache.get(&digest);
    let live: &[ApproverEntry] = match policy.as_deref() {
        Some(ParsedPolicy::Global(gp)) => &gp.approvers,
        _ => &[],
    };
    accept_global_digest(shared, &mut st.accepted, digest, live);
}

/// Sets `accepted[global] = digest`, prunes the approver rate-limiter
/// buckets to `live_approvers` (keeping [`approver::UNKNOWN_BUCKET`]) and,
/// when a different global digest was accepted before, revokes every
/// approver event stream (admin streams are untouched).
pub(crate) fn accept_global_digest(
    shared: &DaemonShared,
    accepted: &mut BTreeMap<String, [u8; 32]>,
    digest: [u8; 32],
    live_approvers: &[ApproverEntry],
) {
    let previous = accepted.insert(SCOPE_GLOBAL.to_owned(), digest);
    lock_ignore_poison(&shared.approver_rate_limiter).prune_to(live_approvers);
    if previous.is_some_and(|p| p != digest) {
        shared.approvals.revoke_approver_subscribers();
    }
}

/// Verifies on-disk `policy.toml` / `.sig` against the in-vault signing key,
/// applies the rollback / committed-digest check against counter `global`
/// (persisting an advanced counter), caches the parsed policy and records it
/// as the accepted global policy.
///
/// Any failure — including a failed `vault.pv` write while advancing the
/// counter — is a fail-closed `policy_signature_invalid` /
/// `policy_rollback` denial.
pub fn verify_global_policy(
    shared: &DaemonShared,
    st: &mut UnlockedState,
) -> Result<Arc<GlobalPolicy>, Denial> {
    verify_global_policy_pv(shared, st).unwrap_or_else(|e| {
        Err(denial(
            DenyCode::PolicySignatureInvalid,
            format!(
                "cannot record the policy counter: {}: {}",
                e.code.as_str(),
                e.message
            ),
        ))
    })
}

/// The accepted parsed policy for `scope`, if one is held in RAM.
pub(crate) fn accepted_policy(st: &UnlockedState, scope: &str) -> Option<Arc<ParsedPolicy>> {
    st.accepted
        .get(scope)
        .and_then(|digest| st.policy_cache.get(digest))
}

/// Maximum session TTL: the accepted global policy's
/// `session_ttl_max_secs`, else [`DEFAULT_SESSION_TTL_CAP`].
pub fn session_ttl_cap(st: &UnlockedState) -> u64 {
    match accepted_policy(st, SCOPE_GLOBAL).as_deref() {
        Some(ParsedPolicy::Global(gp)) => gp.settings.session_ttl_max_secs,
        _ => DEFAULT_SESSION_TTL_CAP,
    }
}

/// Why the vault was locked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockReason {
    Command,
    TtlExpired,
    DiskChanged,
    Stop,
}

/// Which agent socket a connection arrived on.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SocketLabel {
    Host,
    Named(String),
}

impl SocketLabel {
    /// `"host"` or the named socket's name.
    pub fn as_str(&self) -> &str {
        match self {
            SocketLabel::Host => "host",
            SocketLabel::Named(n) => n,
        }
    }
}

#[derive(Debug, Default)]
struct ConnCounts {
    admin: usize,
    approver: usize,
    agent: usize,
    per_socket: HashMap<SocketLabel, usize>,
}

/// One bound named agent socket (`run/sockets/<name>/agent.sock`).
#[derive(Debug)]
struct NamedListener {
    /// Asks this socket's accept thread to exit (checked every
    /// [`POLL_INTERVAL`]).
    stop: Arc<AtomicBool>,
    path: PathBuf,
    thread: JoinHandle<()>,
}

impl NamedListener {
    /// Stops and joins the accept thread, then unlinks the socket.
    fn close(self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = self.thread.join();
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Live named-socket listeners keyed by socket name.
#[derive(Debug, Default)]
struct NamedRegistry {
    listeners: HashMap<String, NamedListener>,
    /// Set at daemon shutdown; no socket is bound afterwards.
    closed: bool,
}

/// State shared by every daemon thread.
///
/// Lock order: `state` -> (`rate_limiter` | `approver_rate_limiter`) ->
/// `audit`, and `state` -> `approvals` (a leaf: no other lock is taken under
/// it). The two rate limiters are never held together. Nothing may acquire
/// `state` (or a rate limiter) while holding `audit`. `named` is never held
/// together with `state`: named-socket accept threads (joined under `named`)
/// lock `state` to audit. `approvals` (its internal mutex) never locks
/// `state` itself; nobody waits on an approval while holding `state`.
pub struct DaemonShared {
    pub paths: PvPaths,
    pub state: Mutex<VaultState>,
    /// Global admin authentication failure backoff.
    pub rate_limiter: Mutex<admin::RateLimiter>,
    /// Approver authentication & resolve backoff; never touches
    /// `rate_limiter`.
    pub approver_rate_limiter: Mutex<approver::ApproverRateLimiter>,
    /// The audit chain writer; `None` if `audit.log` could not be opened.
    pub audit: Mutex<Option<AuditLog>>,
    /// Cleared on the first audit failure; while false every admin op except
    /// `hello` / `status` / `lock` / `stop` fails with `audit_unavailable`.
    pub audit_healthy: AtomicBool,
    /// Set once a `daemon_stop` entry has been attempted.
    stop_audited: AtomicBool,
    conns: Mutex<ConnCounts>,
    shutdown: AtomicBool,
    shutdown_mx: Mutex<()>,
    shutdown_cv: Condvar,
    /// Paired with `state`; notified on lock/unlock/shutdown.
    ttl_cv: Condvar,
    mlock_probe: MlockState,
    /// Memoized binary pin digests.
    pub pins: exec::PinCache,
    /// Concurrently running brokered children (at most [`MAX_CHILDREN`]).
    pub slots: exec::ChildSlots,
    /// Bound named agent sockets (see [`reconcile_named_sockets`]).
    named: Mutex<NamedRegistry>,
    /// Pending operator approvals and the `watch` event stream.
    pub approvals: approval::ApprovalQueue,
    /// Incremented on every successful unlock (starts at `0`); see
    /// [`UnlockedState::unlock_epoch`].
    pub unlock_epoch: AtomicU64,
    /// Serializes `ctl_inbox_drop` dedup + cap checks; never held together
    /// with `state` or `audit`.
    pub inbox_drop_lock: Mutex<()>,
}

impl fmt::Debug for DaemonShared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonShared")
            .field("paths", &self.paths)
            .field("shutdown", &self.is_shutdown())
            .finish_non_exhaustive()
    }
}

fn lock_ignore_poison<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Which socket a [`ConnSlot`] counts against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SlotKind {
    Admin,
    Approver,
    Agent(SocketLabel),
}

/// RAII connection slot; releases its counters on drop.
#[derive(Debug)]
pub(crate) struct ConnSlot {
    shared: Arc<DaemonShared>,
    kind: SlotKind,
}

impl Drop for ConnSlot {
    fn drop(&mut self) {
        let mut c = lock_ignore_poison(&self.shared.conns);
        match &self.kind {
            SlotKind::Admin => c.admin = c.admin.saturating_sub(1),
            SlotKind::Approver => c.approver = c.approver.saturating_sub(1),
            SlotKind::Agent(label) => {
                c.agent = c.agent.saturating_sub(1);
                if let Some(n) = c.per_socket.get_mut(label) {
                    *n = n.saturating_sub(1);
                    if *n == 0 {
                        c.per_socket.remove(label);
                    }
                }
            }
        }
    }
}

impl DaemonShared {
    /// Locked state, no listeners; usable in unit tests.
    pub fn new(paths: PvPaths) -> Self {
        let mlock_probe = LockedBuf::new(1)
            .map(|b| b.mlock_state())
            .unwrap_or(MlockState::Unavailable);
        let audit = AuditLog::open(&paths.home()).ok();
        let audit_healthy = AtomicBool::new(audit.is_some());
        Self {
            paths,
            state: Mutex::new(VaultState::Locked),
            rate_limiter: Mutex::new(admin::RateLimiter::new()),
            approver_rate_limiter: Mutex::new(approver::ApproverRateLimiter::new()),
            audit: Mutex::new(audit),
            audit_healthy,
            stop_audited: AtomicBool::new(false),
            conns: Mutex::new(ConnCounts::default()),
            shutdown: AtomicBool::new(false),
            shutdown_mx: Mutex::new(()),
            shutdown_cv: Condvar::new(),
            ttl_cv: Condvar::new(),
            mlock_probe,
            pins: exec::PinCache::new(),
            slots: exec::ChildSlots::new(),
            named: Mutex::new(NamedRegistry::default()),
            approvals: approval::ApprovalQueue::new(),
            unlock_epoch: AtomicU64::new(0),
            inbox_drop_lock: Mutex::new(()),
        }
    }

    pub fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst)
    }

    pub fn request_shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        {
            let _g = lock_ignore_poison(&self.shutdown_mx);
            self.shutdown_cv.notify_all();
        }
        let _g = lock_ignore_poison(&self.state);
        self.ttl_cv.notify_all();
    }

    /// Sleeps up to `timeout`, waking early on shutdown.
    fn wait_shutdown(&self, timeout: Duration) {
        let g = lock_ignore_poison(&self.shutdown_mx);
        if self.is_shutdown() {
            return;
        }
        let _ = self
            .shutdown_cv
            .wait_timeout(g, timeout)
            .unwrap_or_else(PoisonError::into_inner);
    }

    /// Wakes the TTL timer (call after changing the unlock deadline).
    pub fn notify_ttl(&self) {
        self.ttl_cv.notify_all();
    }

    pub fn status_info(&self) -> StatusInfo {
        let state = lock_ignore_poison(&self.state);
        let pending_approvals = u32::try_from(self.approvals.pending_count()).unwrap_or(u32::MAX);
        self.status_info_locked(&state, pending_approvals)
    }

    /// [`Self::status_info`] for a caller already holding `state` (`state`
    /// is never re-locked) with an explicit pending-approval count.
    pub fn status_info_locked(&self, state: &VaultState, pending_approvals: u32) -> StatusInfo {
        match state {
            VaultState::Locked => StatusInfo {
                locked: true,
                ttl_remaining_secs: None,
                mlock: self.mlock_probe,
                pending_approvals,
                kdf_id: None,
                weak_password: None,
                signer_fingerprint: None,
                generation: None,
                daemon_pid: std::process::id(),
                session_ttl_cap_secs: None,
            },
            VaultState::Unlocked(s) => self.status_info_unlocked(s, pending_approvals),
        }
    }

    /// The unlocked arm of [`Self::status_info_locked`]; never sets
    /// `session_ttl_cap_secs`, so `approver.sock` replies keep their bytes.
    pub(crate) fn status_info_unlocked(
        &self,
        st: &UnlockedState,
        pending_approvals: u32,
    ) -> StatusInfo {
        StatusInfo {
            locked: false,
            ttl_remaining_secs: Some(
                st.deadline
                    .saturating_duration_since(Instant::now())
                    .as_secs(),
            ),
            mlock: st.mlock_state(),
            pending_approvals,
            kdf_id: Some(st.kdf_id.as_byte()),
            weak_password: st
                .body
                .as_slice()
                .get(1)
                .map(|flags| flags & FLAG_WEAK_PASSWORD != 0),
            signer_fingerprint: Some(format_fingerprint(
                &st.signing_key.public_key().fingerprint(),
            )),
            generation: Some(st.generation),
            daemon_pid: std::process::id(),
            session_ttl_cap_secs: None,
        }
    }

    /// `admin.sock` status of an unlocked vault: [`Self::status_info_unlocked`]
    /// plus the session TTL cap. The caller holds `state`; this takes
    /// `approvals` (lock order `state` → `approvals`).
    pub(crate) fn admin_status_info_unlocked(&self, st: &UnlockedState) -> StatusInfo {
        let pending = u32::try_from(self.approvals.pending_count()).unwrap_or(u32::MAX);
        StatusInfo {
            session_ttl_cap_secs: Some(session_ttl_cap(st)),
            ..self.status_info_unlocked(st, pending)
        }
    }

    /// `admin.sock` status: [`Self::status_info`] plus the session TTL cap
    /// while unlocked.
    pub(crate) fn admin_status_info(&self) -> StatusInfo {
        let state = lock_ignore_poison(&self.state);
        match &*state {
            VaultState::Unlocked(st) => self.admin_status_info_unlocked(st),
            VaultState::Locked => {
                let pending = u32::try_from(self.approvals.pending_count()).unwrap_or(u32::MAX);
                self.status_info_locked(&state, pending)
            }
        }
    }

    /// Reserves an admin connection slot, or `None` at [`MAX_ADMIN_CONNS`].
    pub(crate) fn try_admin_slot(self: &Arc<Self>) -> Option<ConnSlot> {
        let mut c = lock_ignore_poison(&self.conns);
        if c.admin >= MAX_ADMIN_CONNS {
            return None;
        }
        c.admin += 1;
        Some(ConnSlot {
            shared: Arc::clone(self),
            kind: SlotKind::Admin,
        })
    }

    /// Reserves an `approver.sock` connection slot, or `None` at
    /// [`MAX_APPROVER_CONNS`].
    pub(crate) fn try_approver_slot(self: &Arc<Self>) -> Option<ConnSlot> {
        let mut c = lock_ignore_poison(&self.conns);
        if c.approver >= MAX_APPROVER_CONNS {
            return None;
        }
        c.approver += 1;
        Some(ConnSlot {
            shared: Arc::clone(self),
            kind: SlotKind::Approver,
        })
    }

    /// Reserves an agent connection slot on `label`, or `None` at
    /// [`MAX_AGENT_CONNS`] / [`MAX_CONN_PER_AGENT_SOCKET`].
    pub(crate) fn try_agent_slot(self: &Arc<Self>, label: &SocketLabel) -> Option<ConnSlot> {
        let mut c = lock_ignore_poison(&self.conns);
        let on_socket = c.per_socket.get(label).copied().unwrap_or(0);
        if c.agent >= MAX_AGENT_CONNS || on_socket >= MAX_CONN_PER_AGENT_SOCKET {
            return None;
        }
        c.agent += 1;
        c.per_socket.insert(label.clone(), on_socket + 1);
        Some(ConnSlot {
            shared: Arc::clone(self),
            kind: SlotKind::Agent(label.clone()),
        })
    }
}

fn audit_unavailable(message: impl Into<String>) -> PvError {
    PvError::new(ErrorCode::AuditUnavailable, message)
}

impl DaemonShared {
    /// Whether audit entries can still be written.
    pub fn audit_ok(&self) -> bool {
        self.audit_healthy.load(Ordering::Acquire)
    }

    /// `Err(audit_unavailable)` once the audit log has failed.
    pub fn require_audit(&self) -> PvResult<()> {
        if self.audit_ok() {
            Ok(())
        } else {
            Err(audit_unavailable("audit log unavailable"))
        }
    }

    fn mark_audit_failed(&self) {
        self.audit_healthy.store(false, Ordering::Release);
    }
}

/// Appends one audit entry with the MAC key of the unlocked state, or
/// `MacKey::Null` while locked (allowlisted events only; other events are
/// skipped while locked). Appends a signed checkpoint once
/// [`CHECKPOINT_INTERVAL`] entries are uncovered.
///
/// Locks `state` then `audit`; callers already holding `state` must use
/// [`audit_in_state`]. Any failure clears `audit_healthy` and yields
/// `audit_unavailable`.
pub fn audit_event(shared: &DaemonShared, event: AuditEvent, fields: &AuditFields) -> PvResult<()> {
    shared.require_audit()?;
    let state = lock_ignore_poison(&shared.state);
    audit_in_state(shared, &state, event, fields)
}

/// [`audit_event`] for a caller that already holds the `state` lock.
pub(crate) fn audit_in_state(
    shared: &DaemonShared,
    state: &VaultState,
    event: AuditEvent,
    fields: &AuditFields,
) -> PvResult<()> {
    match state {
        VaultState::Unlocked(st) => audit_unlocked(shared, st, event, fields),
        VaultState::Locked => {
            if !event.null_mac_allowed() {
                // Needs a MAC key: not written while locked (C14).
                return Ok(());
            }
            with_audit_log(shared, |log| {
                log.append(event, fields, MacKey::Null).map(drop)
            })
        }
    }
}

/// Appends a MACed entry for the unlocked state `st` (caller holds `state`).
pub(crate) fn audit_unlocked(
    shared: &DaemonShared,
    st: &UnlockedState,
    event: AuditEvent,
    fields: &AuditFields,
) -> PvResult<()> {
    let key = key32(&st.audit_mac_key)?;
    with_audit_log(shared, |log| {
        log.append(event, fields, MacKey::Keyed(&key))?;
        if log.entries_since_checkpoint() >= CHECKPOINT_INTERVAL {
            log.append_checkpoint(&st.signing_key, &key)?;
        }
        Ok(())
    })
}

/// Signs a checkpoint over any uncovered entries (caller holds `state`).
fn audit_checkpoint(shared: &DaemonShared, st: &UnlockedState) -> PvResult<()> {
    let key = key32(&st.audit_mac_key)?;
    with_audit_log(shared, |log| {
        if log.entries_since_checkpoint() > 0 {
            log.append_checkpoint(&st.signing_key, &key)?;
        }
        Ok(())
    })
}

/// Runs `f` on the open audit log under the `audit` lock; any failure marks
/// the log unhealthy.
fn with_audit_log(
    shared: &DaemonShared,
    f: impl FnOnce(&mut AuditLog) -> PvResult<()>,
) -> PvResult<()> {
    shared.require_audit()?;
    let mut guard = lock_ignore_poison(&shared.audit);
    let result = match guard.as_mut() {
        Some(log) => f(log),
        None => Err(audit_unavailable("audit log is not open")),
    };
    result.map_err(|e| {
        shared.mark_audit_failed();
        if e.code == ErrorCode::AuditUnavailable {
            e
        } else {
            audit_unavailable(format!("audit write failed: {}", e.message))
        }
    })
}

/// `Ok` for a peer running as `daemon_uid`; otherwise the rejected peer (for
/// the `peer_uid_rejected` entry).
pub fn check_peer_uid(cred: &PeerCred, daemon_uid: u32) -> Result<(), PeerInfo> {
    if cred.uid == daemon_uid {
        Ok(())
    } else {
        Err(PeerInfo {
            pid: cred.pid,
            uid: cred.uid,
            exe: None,
        })
    }
}

/// [`PeerInfo`] of a connected stream, when the platform reports it.
pub(crate) fn peer_info(stream: &UnixStream) -> Option<PeerInfo> {
    sys::peer_cred(stream).ok().map(|c| PeerInfo {
        pid: c.pid,
        uid: c.uid,
        exe: None,
    })
}

/// Records a `protocol_violation` (best effort) for `socket`.
pub(crate) fn audit_protocol_violation(
    shared: &DaemonShared,
    socket: &str,
    peer: Option<PeerInfo>,
) {
    let _ = audit_event(
        shared,
        AuditEvent::ProtocolViolation,
        &AuditFields {
            socket: Some(socket.to_owned()),
            peer,
            ..AuditFields::default()
        },
    );
}

/// Locks `state` (whose lock the caller holds) and returns the old state for
/// the caller to drop (zeroizing every key).
///
/// While still unlocked, the reason's audit entries (`vault_changed_on_disk`
/// for [`LockReason::DiskChanged`], then `lock`, or `daemon_stop` for
/// [`LockReason::Stop`]) and a final checkpoint are written with the latched
/// keys. Audit failures are ignored: locking always succeeds. A stop while
/// already locked writes `daemon_stop` with `mac: null`.
///
/// Every pending approval is then cancelled (`vault_locked`) and, if the
/// vault was unlocked, `watch` subscribers get [`approval::ApprovalEvent::VaultLocked`].
/// Both happen under the caller's `state` lock, so an approval enqueued by a
/// racing agent is either cancelled here or sees the locked state itself.
pub(crate) fn lock_state(
    shared: &DaemonShared,
    state: &mut VaultState,
    reason: LockReason,
) -> VaultState {
    let first_stop =
        reason == LockReason::Stop && !shared.stop_audited.swap(true, Ordering::AcqRel);
    match &*state {
        VaultState::Unlocked(st) => {
            if reason == LockReason::DiskChanged {
                let _ = audit_unlocked(
                    shared,
                    st,
                    AuditEvent::VaultChangedOnDisk,
                    &AuditFields {
                        code: Some(ErrorCode::VaultChangedOnDisk.as_str().to_owned()),
                        ..AuditFields::default()
                    },
                );
            }
            let entry = match reason {
                LockReason::Stop if first_stop => Some((AuditEvent::DaemonStop, None)),
                LockReason::Stop => None,
                LockReason::TtlExpired => Some((AuditEvent::Lock, Some("ttl_expired"))),
                LockReason::Command | LockReason::DiskChanged => Some((AuditEvent::Lock, None)),
            };
            if let Some((event, code)) = entry {
                let fields = AuditFields {
                    code: code.map(str::to_owned),
                    ..AuditFields::default()
                };
                let _ = audit_unlocked(shared, st, event, &fields);
            }
            let _ = audit_checkpoint(shared, st);
        }
        VaultState::Locked => {
            if first_stop {
                let _ = audit_in_state(
                    shared,
                    state,
                    AuditEvent::DaemonStop,
                    &AuditFields::default(),
                );
            }
        }
    }
    let old = std::mem::replace(state, VaultState::Locked);
    shared.ttl_cv.notify_all();
    shared
        .approvals
        .cancel_all(approval::CancelReason::VaultLocked);
    if matches!(old, VaultState::Unlocked(_)) {
        shared
            .approvals
            .publish(approval::ApprovalEvent::VaultLocked);
    }
    old
}

/// Replaces an unlocked state with [`VaultState::Locked`] (see
/// [`lock_state`]); the dropped state zeroizes every [`LockedBuf`].
pub fn lock_now(shared: &DaemonShared, reason: LockReason) {
    let old = {
        let mut state = lock_ignore_poison(&shared.state);
        lock_state(shared, &mut state, reason)
    };
    drop(old);
}

fn usage(msg: impl Into<String>) -> PvError {
    PvError::new(ErrorCode::Usage, msg)
}

fn remove_if_exists(path: &Path) -> PvResult<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(PvError::new(
            ErrorCode::IoError,
            format!("cannot remove stale socket {}: {e}", path.display()),
        )),
    }
}

/// Unlinks `admin.sock`, `agent.sock`, `approver.sock` and every
/// `run/sockets/*/agent.sock`.
fn remove_stale_sockets(paths: &PvPaths) -> PvResult<()> {
    remove_if_exists(&paths.admin_sock())?;
    remove_if_exists(&paths.agent_sock())?;
    remove_if_exists(&paths.approver_sock())?;
    let entries = match std::fs::read_dir(paths.sockets_dir()) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    for entry in entries {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            remove_if_exists(&entry.path().join("agent.sock"))?;
        }
    }
    Ok(())
}

fn bind_socket(path: &Path) -> PvResult<UnixListener> {
    check_socket_path_len(path)?;
    let listener = UnixListener::bind(path).map_err(|e| {
        PvError::new(
            ErrorCode::IoError,
            format!("cannot bind {}: {e}", path.display()),
        )
    })?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

fn open_pidfile(path: &Path) -> PvResult<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(
            rustix::fs::OFlags::NOFOLLOW.bits() as i32 | rustix::fs::OFlags::CLOEXEC.bits() as i32,
        )
        .open(path)
        .map_err(|e| {
            PvError::new(
                ErrorCode::IoError,
                format!("cannot open pidfile {}: {e}", path.display()),
            )
        })
}

fn pidfile_meta() -> PvResult<PidfileMeta> {
    let pid = std::process::id();
    let raw_pid =
        i32::try_from(pid).map_err(|_| PvError::new(ErrorCode::IoError, "pid out of range"))?;
    let (mut linux, mut tvsec, mut tvusec) = (None, None, None);
    match sys::process_start_time(raw_pid)? {
        sys::ProcStartTime::LinuxTicks(t) => linux = Some(t),
        sys::ProcStartTime::MacOs {
            tvsec: s,
            tvusec: u,
        } => {
            tvsec = Some(s);
            tvusec = Some(u);
        }
    }
    let (exe_dev, exe_ino) = sys::exe_dev_ino(&std::env::current_exe()?)?;
    Ok(PidfileMeta {
        pid,
        linux_starttime_ticks: linux,
        macos_start_tvsec: tvsec,
        macos_start_tvusec: tvusec,
        exe_dev,
        exe_ino,
    })
}

/// Accepts connections until shutdown (or until `stop`, when given). Each
/// accepted stream must come from this UID and get a connection slot before
/// a handler thread is spawned.
fn accept_loop<F>(
    shared: Arc<DaemonShared>,
    listener: UnixListener,
    socket: &str,
    stop: Option<&AtomicBool>,
    mut dispatch: F,
) where
    F: FnMut(&Arc<DaemonShared>, UnixStream),
{
    let uid = sys::current_uid();
    let stopped = || stop.is_some_and(|s| s.load(Ordering::SeqCst));
    while !shared.is_shutdown() && !stopped() {
        match listener.accept() {
            Ok((stream, _)) => {
                // macOS: accepted sockets inherit O_NONBLOCK from the listener.
                if stream.set_nonblocking(false).is_err() {
                    continue;
                }
                let Ok(cred) = sys::peer_cred(&stream) else {
                    continue;
                };
                match check_peer_uid(&cred, uid) {
                    Ok(()) => dispatch(&shared, stream),
                    Err(peer) => {
                        drop(stream);
                        let _ = audit_event(
                            &shared,
                            AuditEvent::PeerUidRejected,
                            &AuditFields {
                                socket: Some(socket.to_owned()),
                                peer: Some(peer),
                                ..AuditFields::default()
                            },
                        );
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            // WouldBlock, or a transient error such as EMFILE: back off.
            Err(_) => shared.wait_shutdown(POLL_INTERVAL),
        }
    }
}

/// Spawns the accept thread `pvaultd-<socket>-accept` of a single-instance
/// socket (`admin` / `approver`): each connection needs a slot from
/// `try_slot`, then `handle` serves it on a `pvaultd-<socket>` thread.
fn spawn_role_accept(
    shared: &Arc<DaemonShared>,
    listener: UnixListener,
    socket: &'static str,
    try_slot: fn(&Arc<DaemonShared>) -> Option<ConnSlot>,
    handle: fn(Arc<DaemonShared>, UnixStream),
) -> PvResult<JoinHandle<()>> {
    let shared = Arc::clone(shared);
    Ok(std::thread::Builder::new()
        .name(format!("pvaultd-{socket}-accept"))
        .spawn(move || {
            accept_loop(shared, listener, socket, None, |shared, stream| {
                let Some(slot) = try_slot(shared) else {
                    return;
                };
                let shared = Arc::clone(shared);
                let _ = std::thread::Builder::new()
                    .name(format!("pvaultd-{socket}"))
                    .spawn(move || {
                        let _slot = slot;
                        handle(shared, stream);
                    });
            })
        })?)
}

/// Spawns the accept thread of an agent socket. The C10 caps (per socket
/// and global) are enforced before a handler thread is spawned; `stop`
/// (named sockets) ends the loop without a daemon shutdown.
fn spawn_agent_accept(
    shared: &Arc<DaemonShared>,
    listener: UnixListener,
    label: SocketLabel,
    stop: Option<Arc<AtomicBool>>,
) -> PvResult<JoinHandle<()>> {
    let shared = Arc::clone(shared);
    Ok(std::thread::Builder::new()
        .name(format!("pvaultd-agent-accept-{}", label.as_str()))
        .spawn(move || {
            let socket = label.as_str().to_owned();
            accept_loop(
                shared,
                listener,
                &socket,
                stop.as_deref(),
                |shared, stream| {
                    let Some(slot) = shared.try_agent_slot(&label) else {
                        return;
                    };
                    let shared = Arc::clone(shared);
                    let label = label.clone();
                    let _ = std::thread::Builder::new()
                        .name("pvaultd-agent".into())
                        .spawn(move || {
                            let _slot = slot;
                            agent::handle_agent_conn(shared, stream, label);
                        });
                },
            )
        })?)
}

/// Binds one named agent socket and spawns its accept thread.
fn bind_named(shared: &Arc<DaemonShared>, name: &str) -> PvResult<NamedListener> {
    let dir = shared.paths.named_socket_dir(name)?;
    ensure_dir_0700(&dir)?;
    let path = shared.paths.named_agent_sock(name)?;
    check_socket_path_len(&path)?;
    remove_if_exists(&path)?;
    let listener = match bind_socket(&path) {
        Ok(l) => l,
        Err(e) => {
            let _ = std::fs::remove_file(&path);
            return Err(e);
        }
    };
    let stop = Arc::new(AtomicBool::new(false));
    let label = SocketLabel::Named(name.to_owned());
    match spawn_agent_accept(shared, listener, label, Some(Arc::clone(&stop))) {
        Ok(thread) => Ok(NamedListener { stop, path, thread }),
        Err(e) => {
            let _ = std::fs::remove_file(&path);
            Err(e)
        }
    }
}

/// Makes the bound named agent sockets match `policy.agent_sockets`:
/// sockets already bound keep running, missing ones are bound
/// (`run/sockets/<name>/agent.sock`, dir `0700`, socket `0600`), and sockets
/// no longer in the policy are stopped, joined and unlinked.
///
/// Called only with a verified global policy (unlock step 7 and a global
/// `policy_commit`), never at startup, and never while holding `state`.
/// Listeners stay bound across `lock`. Every socket is attempted; the first
/// failure is returned.
pub fn reconcile_named_sockets(shared: &Arc<DaemonShared>, policy: &GlobalPolicy) -> PvResult<()> {
    let mut reg = lock_ignore_poison(&shared.named);
    if reg.closed || shared.is_shutdown() {
        return Ok(());
    }
    let stale: Vec<String> = reg
        .listeners
        .keys()
        .filter(|n| !policy.agent_sockets.iter().any(|s| s.name == **n))
        .cloned()
        .collect();
    for name in stale {
        if let Some(l) = reg.listeners.remove(&name) {
            l.close();
        }
    }
    let mut first_err = None;
    for sock in &policy.agent_sockets {
        if reg.listeners.contains_key(&sock.name) {
            continue;
        }
        match bind_named(shared, &sock.name) {
            Ok(l) => {
                reg.listeners.insert(sock.name.clone(), l);
            }
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }
    }
    first_err.map_or(Ok(()), Err)
}

/// Daemon shutdown: stops, joins and unlinks every named agent socket; no
/// socket is bound afterwards.
fn close_named_sockets(shared: &DaemonShared) {
    let mut reg = lock_ignore_poison(&shared.named);
    reg.closed = true;
    for (_, l) in reg.listeners.drain() {
        l.close();
    }
}

/// Locks the vault when the unlock deadline passes; exits on shutdown.
fn ttl_loop(shared: Arc<DaemonShared>) {
    let mut state = lock_ignore_poison(&shared.state);
    while !shared.is_shutdown() {
        let wait = match &*state {
            VaultState::Locked => TTL_TICK,
            VaultState::Unlocked(s) => {
                let rem = s.deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    let old = lock_state(&shared, &mut state, LockReason::TtlExpired);
                    drop(old);
                    continue;
                }
                rem.min(TTL_TICK)
            }
        };
        state = shared
            .ttl_cv
            .wait_timeout(state, wait)
            .unwrap_or_else(PoisonError::into_inner)
            .0;
    }
}

/// Runs the daemon in the foreground until `stop`.
pub fn run_daemon(paths: PvPaths) -> PvResult<()> {
    refuse_loader_env(std::env::vars_os())
        .map_err(|var| usage(format!("refusing to start with loader variable {var} set")))?;
    paths.ensure_layout()?;
    sys::harden_process()?;
    if sys::tracer_pid()?.is_some() {
        return Err(usage("debugger attached"));
    }

    // Held (and never reopened) until the process exits: closing ANY fd of
    // this process for the pidfile would drop the POSIX record lock.
    let pidfile = open_pidfile(&paths.pidfile())?;
    if !sys::pidfile_try_lock(&pidfile)? {
        return Err(PvError::new(
            ErrorCode::DaemonRunning,
            "daemon already running",
        ));
    }
    let meta = pidfile_meta()?;
    let json = serde_json::to_vec(&meta)
        .map_err(|e| PvError::new(ErrorCode::IoError, format!("pidfile encode failed: {e}")))?;
    sys::write_pidfile_meta(&pidfile, &json)?;

    remove_stale_sockets(&paths)?;
    let admin_path = paths.admin_sock();
    let agent_path = paths.agent_sock();
    // `approver.sock` is longer than `agent.sock`: an install whose
    // `PVAULT_HOME` only just fits keeps working, without remote approvals.
    let approver_path = paths.approver_sock();
    let approver_enabled = check_socket_path_len(&approver_path).is_ok();
    if !approver_enabled {
        eprintln!("pvaultd: warning: approver.sock path too long; remote approvals disabled");
    }
    let mut socket_paths = vec![admin_path.clone(), agent_path.clone()];
    if approver_enabled {
        socket_paths.push(approver_path.clone());
    }
    let cleanup = || {
        for p in &socket_paths {
            let _ = std::fs::remove_file(p);
        }
    };

    let shared = Arc::new(DaemonShared::new(paths));
    let result = (|| -> PvResult<Vec<JoinHandle<()>>> {
        let admin_listener = bind_socket(&admin_path)?;
        let agent_listener = bind_socket(&agent_path)?;
        let approver_listener = if approver_enabled {
            Some(bind_socket(&approver_path)?)
        } else {
            None
        };
        let mut threads = Vec::with_capacity(4);
        threads.push(spawn_role_accept(
            &shared,
            admin_listener,
            "admin",
            DaemonShared::try_admin_slot,
            admin::handle_admin_conn,
        )?);
        threads.push(spawn_agent_accept(
            &shared,
            agent_listener,
            SocketLabel::Host,
            None,
        )?);
        if let Some(listener) = approver_listener {
            threads.push(spawn_role_accept(
                &shared,
                listener,
                "approver",
                DaemonShared::try_approver_slot,
                approver::handle_approver_conn,
            )?);
        }
        let ttl_shared = Arc::clone(&shared);
        threads.push(
            std::thread::Builder::new()
                .name("pvaultd-ttl".into())
                .spawn(move || ttl_loop(ttl_shared))?,
        );
        Ok(threads)
    })();
    let threads = match result {
        Ok(t) => t,
        Err(e) => {
            shared.request_shutdown();
            close_named_sockets(&shared);
            cleanup();
            return Err(e);
        }
    };

    for t in threads {
        let _ = t.join();
    }
    close_named_sockets(&shared);
    lock_now(&shared, LockReason::Stop);
    cleanup();
    drop(pidfile);
    Ok(())
}

/// Unit-test fixtures shared by daemon modules.
#[cfg(test)]
pub(crate) mod test_support {
    use std::os::unix::fs::DirBuilderExt;

    use pentimento_core::crypto::pqc::ml_kem_1024_keygen;
    use pentimento_core::{SigningAlgorithm, SigningSecretKey};

    use super::*;
    use crate::vault::format::{derive_root, open_vault, read_vault_file, seal_full};

    pub(crate) const TEST_PASSWORD: &str = "pw";
    pub(crate) const TEST_SALT: [u8; 16] = [7; 16];

    /// A [`DaemonShared`] over a fresh fast-KDF vault, unlocked until
    /// `deadline` exactly as `auth_unlock` would leave it.
    pub(crate) fn unlocked_shared(deadline: Instant) -> (tempfile::TempDir, Arc<DaemonShared>) {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("pv");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&home)
            .unwrap();
        let paths = PvPaths::new(home, dir.path().to_path_buf());
        let root = derive_root(TEST_PASSWORD, &TEST_SALT, KdfId::FastTest).unwrap();
        let (ek, dk) = ml_kem_1024_keygen(&mut getrandom::SysRng).unwrap();
        let body = VaultBody::new([3; 32], [5; 32], false, 0).encode();
        let file = seal_full(
            &root,
            KdfId::FastTest,
            &TEST_SALT,
            &ek,
            &dk,
            1,
            &body,
            &mut getrandom::SysRng,
        )
        .unwrap();
        std::fs::write(paths.vault_pv(), file).unwrap();
        let bytes = read_vault_file(&paths.vault_pv()).unwrap();
        let opened = open_vault(&bytes, root).unwrap();
        let body = VaultBody::decode(&opened.body_plain).unwrap();
        let shared = Arc::new(DaemonShared::new(paths));
        let st = UnlockedState {
            salt: opened.header.salt,
            kdf_id: opened.header.kdf_id,
            k_auth: LockedBuf::from_slice(&*opened.k_auth).unwrap(),
            k_pwbody: LockedBuf::from_slice(&*opened.k_pwbody).unwrap(),
            dk: LockedBuf::from_slice(opened.dk.as_bytes()).unwrap(),
            body: LockedBuf::from_slice(&opened.body_plain).unwrap(),
            ek: opened.header.ek.clone(),
            stable_prefix: opened.stable_prefix.clone(),
            generation: opened.header.generation,
            last_vault_digest: opened.file_digest,
            last_write_unix: body.last_write_unix,
            signing_key: SigningSecretKey::from_seed(SigningAlgorithm::MlDsa87, *body.signer_seed),
            audit_mac_key: LockedBuf::from_slice(&*body.audit_mac_key).unwrap(),
            deadline,
            policy_cache: Default::default(),
            accepted: BTreeMap::new(),
            scrubber: Arc::new(Scrubber::empty()),
            unlock_epoch: 1,
        };
        shared.unlock_epoch.store(1, Ordering::SeqCst);
        *lock_ignore_poison(&shared.state) = VaultState::Unlocked(Box::new(st));
        (dir, shared)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(k: &str) -> (OsString, OsString) {
        (OsString::from(k), OsString::from("x"))
    }

    #[test]
    fn refuse_loader_env_detects_ld_and_dyld() {
        assert_eq!(refuse_loader_env(std::iter::empty()), Ok(()));
        assert_eq!(
            refuse_loader_env(vec![os("HOME"), os("PATH"), os("OLD_PRELOAD")].into_iter()),
            Ok(())
        );
        assert_eq!(
            refuse_loader_env(vec![os("HOME"), os("LD_PRELOAD")].into_iter()),
            Err("LD_PRELOAD".to_owned())
        );
        assert_eq!(
            refuse_loader_env(vec![os("LD_LIBRARY_PATH")].into_iter()),
            Err("LD_LIBRARY_PATH".to_owned())
        );
        assert_eq!(
            refuse_loader_env(vec![os("DYLD_INSERT_LIBRARIES")].into_iter()),
            Err("DYLD_INSERT_LIBRARIES".to_owned())
        );
        // Case-sensitive prefix match.
        assert_eq!(
            refuse_loader_env(vec![os("ld_preload")].into_iter()),
            Ok(())
        );
        // Non-UTF-8 names are reported lossily, never panic.
        use std::os::unix::ffi::OsStringExt;
        let bad = OsString::from_vec(b"LD_\xff".to_vec());
        assert!(refuse_loader_env(vec![(bad, OsString::new())].into_iter()).is_err());
    }

    fn shared() -> Arc<DaemonShared> {
        Arc::new(DaemonShared::new(PvPaths::new(
            PathBuf::from("/nonexistent/pv"),
            PathBuf::from("/nonexistent"),
        )))
    }

    #[test]
    fn daemon_shared_starts_locked_and_shuts_down() {
        let s = shared();
        let st = s.status_info();
        assert!(st.locked);
        assert_eq!(st.daemon_pid, std::process::id());
        assert_eq!(st.ttl_remaining_secs, None);
        assert!(!s.is_shutdown());
        lock_now(&s, LockReason::Command);
        assert!(matches!(*s.state.lock().unwrap(), VaultState::Locked));
        s.request_shutdown();
        assert!(s.is_shutdown());
        // Returns immediately once shut down.
        let t = Instant::now();
        s.wait_shutdown(Duration::from_secs(5));
        assert!(t.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn status_info_locked_matches_status_info() {
        let s = shared();
        let pending = u32::try_from(s.approvals.pending_count()).unwrap();
        let from_locked = {
            let state = lock_ignore_poison(&s.state);
            s.status_info_locked(&state, pending)
        };
        assert_eq!(from_locked, s.status_info());
        assert!(from_locked.locked);
        let state = lock_ignore_poison(&s.state);
        assert_eq!(s.status_info_locked(&state, 7).pending_approvals, 7);
        assert_eq!(s.unlock_epoch.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn status_info_locked_has_no_ttl_cap() {
        let s = shared();
        assert_eq!(s.status_info().session_ttl_cap_secs, None);
        assert_eq!(s.admin_status_info().session_ttl_cap_secs, None);
        let state = lock_ignore_poison(&s.state);
        assert_eq!(s.status_info_locked(&state, 3).session_ttl_cap_secs, None);
    }

    #[test]
    fn admin_status_info_fills_ttl_cap_only_while_unlocked() {
        let (_dir, s) = test_support::unlocked_shared(Instant::now() + Duration::from_secs(3600));
        let admin = s.admin_status_info();
        assert!(!admin.locked);
        assert_eq!(admin.session_ttl_cap_secs, Some(DEFAULT_SESSION_TTL_CAP));
        let plain = s.status_info();
        assert!(!plain.locked);
        assert_eq!(plain.session_ttl_cap_secs, None);
        // Apart from the cap, both views agree (the TTL may tick by a second).
        assert_eq!(
            StatusInfo {
                session_ttl_cap_secs: None,
                ttl_remaining_secs: plain.ttl_remaining_secs,
                ..admin
            },
            plain
        );
        lock_now(&s, LockReason::Command);
        assert!(s.admin_status_info().locked);
        assert_eq!(s.admin_status_info().session_ttl_cap_secs, None);
        assert_eq!(s.status_info().session_ttl_cap_secs, None);
    }

    #[test]
    fn status_info_unlocked_matches_locked_arm() {
        let (_dir, s) = test_support::unlocked_shared(Instant::now() + Duration::from_secs(3600));
        let state = lock_ignore_poison(&s.state);
        let VaultState::Unlocked(st) = &*state else {
            panic!("fixture is locked");
        };
        let mut via_state = s.status_info_locked(&state, 3);
        let mut direct = s.status_info_unlocked(st, 3);
        // The two calls may straddle a second boundary.
        assert!(
            via_state
                .ttl_remaining_secs
                .unwrap()
                .abs_diff(direct.ttl_remaining_secs.unwrap())
                <= 1
        );
        via_state.ttl_remaining_secs = None;
        direct.ttl_remaining_secs = None;
        assert_eq!(via_state, direct);
        assert_eq!(direct.pending_approvals, 3);
        assert_eq!(direct.session_ttl_cap_secs, None);
        assert_eq!(direct.generation, Some(1));
        assert!(!direct.locked);
        let admin = s.admin_status_info_unlocked(st);
        assert_eq!(admin.session_ttl_cap_secs, Some(DEFAULT_SESSION_TTL_CAP));
        assert_eq!(admin.pending_approvals, 0);
    }

    fn approver_entry(name: &str) -> crate::policy::schema::ApproverEntry {
        crate::policy::schema::ApproverEntry {
            name: name.to_owned(),
            pubkey: String::new(),
            notify_only: false,
            tools: Vec::new(),
        }
    }

    #[test]
    fn accept_global_revokes_only_on_digest_change() {
        use std::sync::mpsc::TryRecvError;
        let s = shared();
        let mut accepted = BTreeMap::new();
        let live = [approver_entry("mac")];
        let (_, admin_rx) = s.approvals.subscribe();
        let (_, approver_rx) = s.approvals.subscribe_approver();

        // First accept: nothing to revoke.
        accept_global_digest(&s, &mut accepted, [1; 32], &live);
        assert_eq!(accepted.get(SCOPE_GLOBAL), Some(&[1; 32]));
        assert!(matches!(approver_rx.try_recv(), Err(TryRecvError::Empty)));

        // The same digest again (e.g. re-verified on use): still live.
        accept_global_digest(&s, &mut accepted, [1; 32], &live);
        assert!(matches!(approver_rx.try_recv(), Err(TryRecvError::Empty)));

        // A new digest revokes approver streams only.
        accept_global_digest(&s, &mut accepted, [2; 32], &live);
        assert_eq!(accepted.get(SCOPE_GLOBAL), Some(&[2; 32]));
        assert!(matches!(
            approver_rx.try_recv(),
            Err(TryRecvError::Disconnected)
        ));
        assert!(matches!(admin_rx.try_recv(), Err(TryRecvError::Empty)));
        s.approvals.publish(approval::ApprovalEvent::VaultLocked);
        assert!(matches!(
            admin_rx.try_recv(),
            Ok(approval::ApprovalEvent::VaultLocked)
        ));
    }

    #[test]
    fn accept_global_prunes_removed_approver_buckets() {
        let s = shared();
        let now = Instant::now();
        {
            let mut rl = lock_ignore_poison(&s.approver_rate_limiter);
            for bucket in ["mac", "gone", approver::UNKNOWN_BUCKET] {
                for _ in 0..5 {
                    rl.record_auth_failure(bucket, now);
                }
            }
            assert_eq!(rl.bucket_count(), 3);
        }
        let mut accepted = BTreeMap::new();
        accept_global_digest(
            &s,
            &mut accepted,
            [1; 32],
            &[approver_entry("mac"), approver_entry("phone")],
        );
        let rl = lock_ignore_poison(&s.approver_rate_limiter);
        assert_eq!(rl.bucket_count(), 2);
        assert!(rl.check("mac", now).is_err());
        assert!(rl.check(approver::UNKNOWN_BUCKET, now).is_err());
        assert_eq!(rl.check("gone", now), Ok(()));
        // The admin limiter is untouched.
        assert_eq!(lock_ignore_poison(&s.rate_limiter).check(now), Ok(()));
    }

    #[test]
    fn socket_label_strings() {
        assert_eq!(SocketLabel::Host.as_str(), "host");
        assert_eq!(SocketLabel::Named("ci".into()).as_str(), "ci");
    }

    #[test]
    fn connection_caps_enforced_and_released() {
        let s = shared();
        let admin: Vec<_> = (0..MAX_ADMIN_CONNS)
            .map(|_| s.try_admin_slot().unwrap())
            .collect();
        assert!(s.try_admin_slot().is_none());
        drop(admin);
        assert!(s.try_admin_slot().is_some());

        let host = SocketLabel::Host;
        let a = SocketLabel::Named("a".into());
        let b = SocketLabel::Named("b".into());
        let mut held: Vec<_> = (0..MAX_CONN_PER_AGENT_SOCKET)
            .map(|_| s.try_agent_slot(&host).unwrap())
            .collect();
        assert!(s.try_agent_slot(&host).is_none());
        held.extend((0..MAX_CONN_PER_AGENT_SOCKET).map(|_| s.try_agent_slot(&a).unwrap()));
        // Global agent cap reached even though socket `b` is empty.
        assert!(s.try_agent_slot(&b).is_none());
        held.pop();
        assert!(s.try_agent_slot(&b).is_some());
        drop(held);
        assert!(s.try_agent_slot(&host).is_some());
        assert!(lock_ignore_poison(&s.conns).per_socket.is_empty());
    }

    #[test]
    fn approver_conn_cap_is_16() {
        assert_eq!(MAX_APPROVER_CONNS, 16);
        let s = shared();
        let approvers: Vec<_> = (0..MAX_APPROVER_CONNS)
            .map(|_| s.try_approver_slot().unwrap())
            .collect();
        assert!(s.try_approver_slot().is_none());
        // Independent of the admin and agent caps.
        let admin = s.try_admin_slot().unwrap();
        let agent = s.try_agent_slot(&SocketLabel::Host).unwrap();
        drop((admin, agent));
        drop(approvers);
        assert!(s.try_approver_slot().is_some());
        let c = lock_ignore_poison(&s.conns);
        assert_eq!((c.admin, c.agent, c.approver), (0, 0, 0));
        assert!(c.per_socket.is_empty());
    }

    #[test]
    fn check_peer_uid_rejects_other_uid() {
        let uid = sys::current_uid();
        assert_eq!(check_peer_uid(&PeerCred { uid, pid: Some(7) }, uid), Ok(()));
        let other = uid.wrapping_add(1);
        assert_eq!(
            check_peer_uid(
                &PeerCred {
                    uid: other,
                    pid: Some(1)
                },
                uid
            ),
            Err(PeerInfo {
                pid: Some(1),
                uid: other,
                exe: None
            })
        );
    }

    #[test]
    fn audit_unavailable_without_home() {
        let s = shared();
        assert!(!s.audit_healthy.load(Ordering::Acquire));
        let err =
            audit_event(&s, AuditEvent::PeerUidRejected, &AuditFields::default()).unwrap_err();
        assert_eq!(err.code, ErrorCode::AuditUnavailable);
        // Lock and stop still work.
        lock_now(&s, LockReason::Stop);
    }

    #[test]
    fn peer_uid_rejected_entry_written_with_null_mac_when_locked() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("pv");
        std::fs::create_dir(&home).unwrap();
        let s = DaemonShared::new(PvPaths::new(home.clone(), tmp.path().to_path_buf()));
        assert!(s.audit_healthy.load(Ordering::Acquire));
        let peer = PeerInfo {
            pid: Some(4242),
            uid: 12345,
            exe: None,
        };
        audit_event(
            &s,
            AuditEvent::PeerUidRejected,
            &AuditFields {
                socket: Some("admin".into()),
                peer: Some(peer),
                ..AuditFields::default()
            },
        )
        .unwrap();
        // Events that need a MAC key are skipped while locked.
        audit_event(&s, AuditEvent::SecretGet, &AuditFields::default()).unwrap();

        let text = std::fs::read_to_string(home.join(crate::audit::AUDIT_LOG_NAME)).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 1, "{text}");
        assert!(lines[0].contains("\"event\":\"peer_uid_rejected\""));
        assert!(lines[0].contains("\"uid\":12345"));
        assert!(lines[0].ends_with(",\"mac\":null}"));

        let sk = SigningSecretKey::from_seed(pentimento_core::SigningAlgorithm::MlDsa87, [9u8; 32]);
        let report = crate::audit::verify_audit(&home, &[1u8; 32], &sk.public_key());
        assert!(report.ok, "{:?}", report.error);
        assert_eq!(report.entries, 1);
    }
}
