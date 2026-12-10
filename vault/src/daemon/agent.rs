//! Agent socket handler: handshake, the brokered `exec` flow (spec
//! "Evaluation order"), the operator approval wait and full-duplex child I/O
//! with output scrubbing.
//!
//! The `state` lock is held only for step 1 (vault state, global policy,
//! evaluation, counter persistence, child environment). Pin verification,
//! the concurrency cap, the cwd `dirfd`, spawning and the whole child run
//! happen after it is released, so `lock`, `status` and every other request
//! are never blocked by a running child or by disk I/O.
//!
//! An approval-gated exec releases `state` before it is queued and while it
//! waits; once approved, steps 1–8 run again on fresh filesystem state
//! ([`reverify_after_approval`]) before the child environment is built.

use std::io::{self, Read};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::process::{ChildStdin, ExitStatus};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use super::approval::{
    compute_config_digests, reverify_after_approval, ApprovalEvent, ApprovalRequest,
    ApprovalTicket, CancelReason, ConfigDigest, Decision, Resolution, ResolvedBy,
};
use super::exec::{self, ChildEnv, ChildHandle, ExecHome, SlotGuard};
use super::{
    accepted_policy, audit_event, audit_protocol_violation, audit_unlocked, check_peer_uid,
    lock_ignore_poison, lock_state, notify, persist_body, verify_global_policy_pv, DaemonShared,
    LockReason, SocketLabel, UnlockedState, VaultState,
};
use crate::audit::{AuditEvent, AuditFields, PeerInfo};
use crate::ipc::frame::{
    check_frame_allowed, parse_control, write_control, write_frame, Frame, FrameReader, FrameType,
    IdlePolicy, SocketKind, MAX_FRAME_LEN,
};
use crate::ipc::proto::{ClientMsg, DaemonMsg, DenyCode, ExecRequest, Role, PROTO_VERSION};
use crate::policy::eval::{evaluate, Denial, EvalEnv, ExecPlan, ModeKind, SocketScope};
use crate::policy::schema::{EnvValue, GlobalPolicy, Settings};
use crate::policy::sign::{ParsedPolicy, PolicyScope};
use crate::scrub::Scrubber;
use crate::sys::PeerCred;
use crate::vault::store::{VaultBody, SCOPE_GLOBAL};
use crate::{sys, ErrorCode};

/// Child-exit / cancel / timeout poll interval.
const WAIT_POLL: Duration = Duration::from_millis(10);
/// How often the approval-wait watcher re-checks whether the wait is over.
const WATCH_POLL: Duration = Duration::from_millis(50);
/// Read size for the child's stdout / stderr pipes.
const PIPE_CHUNK: usize = 65_536;
/// Largest body of one `Stdout` / `Stderr` frame.
const MAX_OUTPUT_BODY: usize = MAX_FRAME_LEN - 1;

fn denial(code: DenyCode, message: impl Into<String>) -> Denial {
    Denial {
        code,
        message: message.into(),
    }
}

fn vault_locked() -> Denial {
    denial(DenyCode::VaultLocked, "vault is locked")
}

/// One agent connection's reader plus what is needed to audit violations.
struct AgentReader<'a> {
    shared: &'a DaemonShared,
    socket: &'a SocketLabel,
    peer: Option<PeerInfo>,
    reader: FrameReader,
}

impl AgentReader<'_> {
    /// Reads one pre-`started` agent frame; `None` on EOF, error, or a frame
    /// type the agent socket does not accept (the caller then closes).
    /// Protocol violations are audited.
    fn next_frame(&mut self) -> Option<Frame> {
        let result = self
            .reader
            .read_frame(IdlePolicy::Deadline)
            .and_then(|f| match f {
                Some(frame) => {
                    check_frame_allowed(SocketKind::Agent, false, frame.ty)?;
                    Ok(Some(frame))
                }
                None => Ok(None),
            });
        match result {
            Ok(frame) => frame,
            Err(e) => {
                if e.code == ErrorCode::ProtocolViolation {
                    self.violation();
                }
                None
            }
        }
    }

    fn violation(&self) {
        audit_protocol_violation(self.shared, self.socket.as_str(), self.peer.clone());
    }
}

/// Serves one agent connection: `hello`, one `exec`, then (if allowed) the
/// child run. Protocol violations close the connection without a reply.
pub fn handle_agent_conn(shared: Arc<DaemonShared>, stream: UnixStream, socket: SocketLabel) {
    // Re-checked here (the accept loop already did) so the handler never
    // serves a foreign UID even if dispatched some other way.
    let Ok(cred) = sys::peer_cred(&stream) else {
        return;
    };
    if check_peer_uid(&cred, sys::current_uid()).is_err() {
        return;
    }
    let peer = PeerInfo {
        pid: cred.pid,
        uid: cred.uid,
        exe: None,
    };
    let mut writer = stream;
    let Ok(read_half) = writer.try_clone() else {
        return;
    };
    let mut reader = AgentReader {
        shared: &shared,
        socket: &socket,
        peer: Some(peer.clone()),
        reader: FrameReader::new(read_half),
    };

    // Handshake deadline.
    let Some(frame) = reader.next_frame() else {
        return;
    };
    match parse_control::<ClientMsg>(&frame) {
        Ok(ClientMsg::Hello {
            proto: PROTO_VERSION,
            role: Role::Agent,
            ..
        }) => {}
        _ => {
            reader.violation();
            return;
        }
    }
    drop(frame);
    if write_control(
        &mut writer,
        &DaemonMsg::HelloOk {
            proto: PROTO_VERSION,
        },
    )
    .is_err()
    {
        return;
    }

    // Pre-`exec` deadline.
    let Some(frame) = reader.next_frame() else {
        return;
    };
    let req = match parse_control::<ClientMsg>(&frame) {
        Ok(ClientMsg::Exec(req)) => req,
        _ => {
            reader.violation();
            return;
        }
    };
    drop(frame);

    let ctx = ExecCtx {
        shared: &shared,
        socket: &socket,
        peer,
        req: &req,
    };
    match prepare(&ctx, cred.pid) {
        Ok(Step1::Ready(prepared)) => run_exec(&ctx, writer, reader.reader, *prepared),
        Ok(Step1::Approval(pending)) => run_approval(&ctx, &cred, writer, reader.reader, *pending),
        Err(d) => {
            let _ = write_control(
                &mut writer,
                &DaemonMsg::Denied {
                    code: d.code,
                    message: d.message,
                },
            );
        }
    }
}

/// The request being served and where it came from.
struct ExecCtx<'a> {
    shared: &'a DaemonShared,
    socket: &'a SocketLabel,
    peer: PeerInfo,
    req: &'a ExecRequest,
}

impl ExecCtx<'_> {
    /// `exec_start` / `exec_exit` fields; every agent-supplied string is
    /// scrubbed.
    fn fields(&self, scrubber: &Scrubber, plan: Option<&ExecPlan>) -> AuditFields {
        AuditFields {
            exec_id: plan.map(|p| p.exec_id.clone()),
            tool: Some(scrubber.scrub_str(&self.req.tool)),
            argv: Some(
                self.req
                    .argv
                    .iter()
                    .map(|a| scrubber.scrub_str(a))
                    .collect(),
            ),
            cwd: Some(match plan {
                Some(p) => scrubber.scrub_str(&p.canonical_cwd.to_string_lossy()),
                None => scrubber.scrub_str(&self.req.cwd),
            }),
            workspace: plan.map(|p| scrubber.scrub_str(&p.canonical_workspace.to_string_lossy())),
            socket: Some(self.socket.as_str().to_owned()),
            peer: Some(self.peer.clone()),
            ..AuditFields::default()
        }
    }

    fn denied_fields(
        &self,
        scrubber: &Scrubber,
        plan: Option<&ExecPlan>,
        d: &Denial,
    ) -> AuditFields {
        AuditFields {
            decision: Some("denied".to_owned()),
            code: Some(d.code.as_str().to_owned()),
            ..self.fields(scrubber, plan)
        }
    }

    /// Audits a denial while the caller holds `state` (unlocked) and returns
    /// it with a scrubbed message.
    fn deny_unlocked(
        &self,
        st: &UnlockedState,
        scrubber: &Scrubber,
        plan: Option<&ExecPlan>,
        d: Denial,
    ) -> Refusal {
        let _ = audit_unlocked(
            self.shared,
            st,
            AuditEvent::ExecStart,
            &self.denied_fields(scrubber, plan, &d),
        );
        Refusal::Deny(scrub_denial(scrubber, d))
    }

    /// Audits a denial after `state` was released (skipped while locked,
    /// C14) and returns the scrubbed reply.
    fn deny_later(&self, scrubber: &Scrubber, plan: &ExecPlan, d: Denial) -> DaemonMsg {
        {
            let state = lock_ignore_poison(&self.shared.state);
            if let VaultState::Unlocked(st) = &*state {
                let _ = audit_unlocked(
                    self.shared,
                    st,
                    AuditEvent::ExecStart,
                    &self.denied_fields(scrubber, Some(plan), &d),
                );
            }
        }
        let d = scrub_denial(scrubber, d);
        DaemonMsg::Denied {
            code: d.code,
            message: d.message,
        }
    }

    /// The `approval` entry for `decision` (skipped while locked, C14).
    /// The `approval` entry; `approver` is set for an approval or denial.
    fn audit_approval(
        &self,
        scrubber: &Scrubber,
        plan: &ExecPlan,
        decision: &str,
        approver: Option<&ResolvedBy>,
    ) {
        let _ = audit_event(
            self.shared,
            AuditEvent::Approval,
            &AuditFields {
                decision: Some(decision.to_owned()),
                approver: approver.map(ResolvedBy::audit),
                ..self.fields(scrubber, Some(plan))
            },
        );
    }

    /// Step 12: the `exec_start` `allowed` entry. Fails closed: a locked or
    /// expired vault or a failed audit write means no spawn.
    fn audit_allowed(&self, scrubber: &Scrubber, plan: &ExecPlan) -> Result<(), Denial> {
        let mut state = lock_ignore_poison(&self.shared.state);
        if let VaultState::Unlocked(st) = &*state {
            if Instant::now() >= st.deadline {
                lock_state(self.shared, &mut state, LockReason::TtlExpired);
                return Err(vault_locked());
            }
        }
        let VaultState::Unlocked(st) = &*state else {
            return Err(vault_locked());
        };
        let fields = AuditFields {
            decision: Some("allowed".to_owned()),
            ..self.fields(scrubber, Some(plan))
        };
        audit_unlocked(self.shared, st, AuditEvent::ExecStart, &fields).map_err(|e| {
            denial(
                DenyCode::AuditUnavailable,
                format!("cannot write the exec_start audit entry: {}", e.message),
            )
        })
    }
}

fn scrub_denial(scrubber: &Scrubber, d: Denial) -> Denial {
    Denial {
        code: d.code,
        message: scrubber.scrub_str(&d.message),
    }
}

/// Why work under the `state` lock did not produce its result.
pub(crate) enum Refusal {
    /// Reply with this (already audited where required, scrubbed) denial.
    Deny(Denial),
    /// Lock the vault for this reason, then reply `vault_locked`.
    Lock(LockReason),
}

/// Runs `f` on the unlocked state under the `state` lock. A locked vault is
/// `vault_locked`; an expired TTL or a [`Refusal::Lock`] locks the vault
/// (zeroizing every key) and is `vault_locked` too. Denials while locked are
/// not audited (C14).
pub(crate) fn under_state<T>(
    shared: &DaemonShared,
    f: impl FnOnce(&mut UnlockedState) -> Result<T, Refusal>,
) -> Result<T, Denial> {
    let mut guard = lock_ignore_poison(&shared.state);
    let outcome = match &mut *guard {
        VaultState::Locked => return Err(vault_locked()),
        // The TTL timer has not fired yet; the session is over regardless.
        VaultState::Unlocked(st) if st.deadline <= Instant::now() => {
            Err(Refusal::Lock(LockReason::TtlExpired))
        }
        VaultState::Unlocked(st) => f(st),
    };
    match outcome {
        Ok(v) => Ok(v),
        Err(Refusal::Deny(d)) => Err(d),
        Err(Refusal::Lock(reason)) => {
            let old = lock_state(shared, &mut guard, reason);
            drop(guard);
            drop(old);
            Err(vault_locked())
        }
    }
}

/// Everything step 1 produced while `state` was held.
struct Prepared {
    plan: ExecPlan,
    child_env: ChildEnv,
    exec_home: ExecHome,
    exec_timeout_secs: u64,
    scrubber: Arc<Scrubber>,
}

/// An approval-gated exec after step 8, before it is queued.
struct PendingExec {
    plan: ExecPlan,
    scope: SocketScope,
    settings: Settings,
    scrubber: Arc<Scrubber>,
}

/// What step 1 decided for an allowed request.
enum Step1 {
    /// Ready to run (steps 10–13).
    Ready(Box<Prepared>),
    /// Must wait for operator approval first.
    Approval(Box<PendingExec>),
}

/// Steps 1–8 evaluated under `state`.
pub(crate) struct Evaluated {
    pub plan: ExecPlan,
    pub global: Arc<GlobalPolicy>,
    pub scope: SocketScope,
}

/// Why [`evaluate_unlocked`] failed.
pub(crate) enum EvalFailure {
    /// A denial, not yet audited, with the plan when evaluation got that far.
    Deny(Denial, Option<Box<ExecPlan>>),
    /// Lock the vault for this reason, then reply `vault_locked`.
    Lock(LockReason),
}

impl EvalFailure {
    /// The [`Refusal`] for a caller that audits the denial itself later.
    pub(crate) fn unaudited(self) -> Refusal {
        match self {
            EvalFailure::Deny(d, _) => Refusal::Deny(d),
            EvalFailure::Lock(reason) => Refusal::Lock(reason),
        }
    }
}

/// Steps 1–8 for `req` arriving on `socket` while the caller holds the
/// unlocked `state`: audit health, the verified global policy, the socket
/// scope (a named socket's entry is looked up in that policy), the peer's
/// cwd (Mode H, read now from `peer_pid`), [`evaluate`], and persisting any
/// advanced manifest counters. Denials are returned unaudited.
pub(crate) fn evaluate_unlocked(
    shared: &DaemonShared,
    st: &mut UnlockedState,
    req: &ExecRequest,
    socket: &SocketLabel,
    peer_pid: Option<i32>,
) -> Result<Evaluated, EvalFailure> {
    let deny = |d: Denial, plan: Option<&ExecPlan>| {
        EvalFailure::Deny(d, plan.map(|p| Box::new(p.clone())))
    };
    if !shared.audit_ok() {
        return Err(deny(
            denial(DenyCode::AuditUnavailable, "audit log unavailable"),
            None,
        ));
    }

    let global = match verify_global_policy_pv(shared, st) {
        Ok(Ok(global)) => global,
        Ok(Err(d)) => return Err(deny(d, None)),
        Err(e) if e.code == ErrorCode::VaultChangedOnDisk => {
            return Err(EvalFailure::Lock(LockReason::DiskChanged))
        }
        Err(e) => {
            let d = denial(
                DenyCode::PolicySignatureInvalid,
                format!(
                    "cannot record the policy counter: {}: {}",
                    e.code.as_str(),
                    e.message
                ),
            );
            return Err(deny(d, None));
        }
    };

    let (scope, peer_cwd) = match socket {
        SocketLabel::Host => (
            SocketScope::Host,
            peer_pid.and_then(|p| sys::process_cwd(p).ok()),
        ),
        SocketLabel::Named(name) => match global.agent_sockets.iter().find(|s| s.name == *name) {
            Some(s) => (
                SocketScope::Named {
                    name: s.name.clone(),
                    workspace: s.workspace.clone(),
                    container_root: s.container_root.clone(),
                    tools: s.tools.clone(),
                },
                None,
            ),
            None => {
                let d = denial(
                    DenyCode::ToolNotConfigured,
                    format!("agent socket '{name}' is not configured"),
                );
                return Err(deny(d, None));
            }
        },
    };

    let mut body = match VaultBody::decode(st.body.as_slice()) {
        Ok(b) => b,
        Err(e) => {
            let d = denial(
                DenyCode::SpawnFailed,
                format!("cannot decode the vault body: {}", e.message),
            );
            return Err(deny(d, None));
        }
    };
    let user_home = shared.paths.user_home();
    let pvault_home = shared.paths.home();
    let vk = st.signing_key.public_key();
    let evaluated = evaluate(
        req,
        &EvalEnv {
            scope: &scope,
            peer_cwd: peer_cwd.as_deref(),
            user_home: &user_home,
            pvault_home: &pvault_home,
            global: &global,
            vk: &vk,
            counters: &body.counters,
        },
    );
    let plan = match evaluated {
        Ok(plan) => plan,
        Err(d) => return Err(deny(d, None)),
    };

    if !plan.counter_advances.is_empty() {
        for (scope, version, digest) in &plan.counter_advances {
            body.set_counter(scope, *version, *digest);
        }
        if let Err(e) = persist_body(shared, st, &body) {
            if e.code == ErrorCode::VaultChangedOnDisk {
                return Err(EvalFailure::Lock(LockReason::DiskChanged));
            }
            if e.code == ErrorCode::VaultFull {
                let _ = audit_unlocked(
                    shared,
                    st,
                    AuditEvent::VaultFull,
                    &AuditFields {
                        code: Some(ErrorCode::VaultFull.as_str().to_owned()),
                        ..AuditFields::default()
                    },
                );
            }
            let d = denial(
                DenyCode::SpawnFailed,
                format!(
                    "cannot record the manifest counter: {}: {}",
                    e.code.as_str(),
                    e.message
                ),
            );
            return Err(deny(d, Some(&plan)));
        }
    }
    Ok(Evaluated {
        plan,
        global,
        scope,
    })
}

/// Step 1 (and evaluation steps 2–9) under the `state` lock. Denials while
/// locked are not audited (C14).
fn prepare(ctx: &ExecCtx<'_>, peer_pid: Option<i32>) -> Result<Step1, Denial> {
    under_state(ctx.shared, |st| prepare_unlocked(ctx, st, peer_pid))
}

fn prepare_unlocked(
    ctx: &ExecCtx<'_>,
    st: &mut UnlockedState,
    peer_pid: Option<i32>,
) -> Result<Step1, Refusal> {
    let scrubber = Arc::clone(&st.scrubber);
    let ev = match evaluate_unlocked(ctx.shared, st, ctx.req, ctx.socket, peer_pid) {
        Ok(ev) => ev,
        Err(EvalFailure::Lock(reason)) => return Err(Refusal::Lock(reason)),
        Err(EvalFailure::Deny(d, plan)) => {
            return Err(ctx.deny_unlocked(st, &scrubber, plan.as_deref(), d))
        }
    };
    if ev.plan.approval.is_some() {
        return Ok(Step1::Approval(Box::new(PendingExec {
            plan: ev.plan,
            scope: ev.scope,
            settings: ev.global.settings.clone(),
            scrubber,
        })));
    }
    let timeout = ev.global.settings.exec_timeout_secs;
    build_prepared(ctx, st, ev.plan, timeout).map(|p| Step1::Ready(Box::new(p)))
}

/// Step 9 under `state`: the per-exec home and the child environment, with
/// secrets read from the latched body now.
fn build_prepared(
    ctx: &ExecCtx<'_>,
    st: &UnlockedState,
    plan: ExecPlan,
    exec_timeout_secs: u64,
) -> Result<Prepared, Refusal> {
    let shared = ctx.shared;
    let scrubber = Arc::clone(&st.scrubber);
    let body = match VaultBody::decode(st.body.as_slice()) {
        Ok(b) => b,
        Err(e) => {
            let d = denial(
                DenyCode::SpawnFailed,
                format!("cannot decode the vault body: {}", e.message),
            );
            return Err(ctx.deny_unlocked(st, &scrubber, Some(&plan), d));
        }
    };
    let exec_home = match ExecHome::create(&shared.paths, &plan.exec_id) {
        Ok(h) => h,
        Err(e) => {
            let d = denial(
                DenyCode::SpawnFailed,
                format!("cannot create the exec home: {}", e.message),
            );
            return Err(ctx.deny_unlocked(st, &scrubber, Some(&plan), d));
        }
    };
    let user_home = shared.paths.user_home();
    let built = {
        let home = exec::select_home(&plan, &exec_home, &user_home);
        exec::build_child_env(&plan, &body, home, &exec_home.tmp())
    };
    drop(body);
    let child_env = match built {
        Ok(env) => env,
        Err(d) => return Err(ctx.deny_unlocked(st, &scrubber, Some(&plan), d)),
    };
    Ok(Prepared {
        exec_timeout_secs,
        plan,
        child_env,
        exec_home,
        scrubber,
    })
}

/// Step 9 for a re-verified, approved plan, under a fresh `state` lock. The
/// child timeout comes from the just-verified global policy.
fn prepare_approved(
    ctx: &ExecCtx<'_>,
    plan: ExecPlan,
    fallback_timeout_secs: u64,
) -> Result<Prepared, Denial> {
    under_state(ctx.shared, |st| {
        let timeout = match accepted_policy(st, SCOPE_GLOBAL).as_deref() {
            Some(ParsedPolicy::Global(gp)) => gp.settings.exec_timeout_secs,
            _ => fallback_timeout_secs,
        };
        build_prepared(ctx, st, plan, timeout)
    })
}

/// The queue entry for an approval-gated `plan`. Secret values are scrubbed
/// out of the argv shown to the operator.
fn approval_request(
    ctx: &ExecCtx<'_>,
    plan: &ExecPlan,
    scrubber: &Scrubber,
    digests: &[ConfigDigest],
    settings: &Settings,
) -> ApprovalRequest {
    let scopes = std::iter::once(SCOPE_GLOBAL.to_owned())
        .chain(
            plan.manifest_dirs
                .iter()
                .map(|d| PolicyScope::Project(d.clone()).as_scope_string()),
        )
        .collect();
    let mut env_secrets: Vec<(String, String)> = plan
        .rules
        .env
        .iter()
        .filter_map(|(var, v)| match v {
            EnvValue::Secret(name) => Some((var.clone(), name.clone())),
            EnvValue::Literal(_) => None,
        })
        .collect();
    env_secrets.sort();
    ApprovalRequest {
        exec_id: plan.exec_id.clone(),
        tool: plan.tool.clone(),
        exec: plan.rule.exec.clone(),
        argv: plan.argv.iter().map(|a| scrubber.scrub_str(a)).collect(),
        env_secrets,
        cwd: plan.canonical_cwd.clone(),
        workspace: plan.canonical_workspace.clone(),
        socket: ctx.socket.as_str().to_owned(),
        peer: ctx.peer.clone(),
        matched_rule: plan.approval.clone().unwrap_or_default(),
        config_digests: digests.to_vec(),
        scopes,
        timeout: Duration::from_secs(settings.approval_timeout_secs),
    }
}

fn cap(n: u32) -> usize {
    usize::try_from(n).unwrap_or(usize::MAX)
}

/// Queues an approval-gated exec, waits for the operator (watching the
/// client meanwhile), then — once approved — re-verifies it on fresh state
/// and runs it. `state` is never held while waiting.
fn run_approval(
    ctx: &ExecCtx<'_>,
    cred: &PeerCred,
    mut writer: UnixStream,
    reader: FrameReader,
    pending: PendingExec,
) {
    let shared = ctx.shared;
    let PendingExec {
        plan,
        settings,
        scrubber,
        ..
    } = &pending;
    // For Mode H `canonical_workspace` is already the C12 approval root.
    let digests = compute_config_digests(&plan.canonical_cwd, &plan.canonical_workspace);
    let request = approval_request(ctx, plan, scrubber, &digests, settings);
    let ticket = match shared.approvals.enqueue(
        request,
        cap(settings.max_pending_approvals),
        cap(settings.max_pending_per_socket),
    ) {
        Ok(t) => t,
        Err(d) => {
            let msg = ctx.deny_later(scrubber, plan, d);
            let _ = write_control(&mut writer, &msg);
            return;
        }
    };
    // A `lock` that ran between evaluation and the enqueue cancelled
    // nothing; cancel here. (`lock_state` cancels under `state`, so one of
    // the two always sees the other.)
    if !matches!(&*lock_ignore_poison(&shared.state), VaultState::Unlocked(_)) {
        shared
            .approvals
            .cancel(&ticket.id, CancelReason::VaultLocked);
    }
    let announced = write_control(
        &mut writer,
        &DaemonMsg::PendingApproval {
            approval_id: ticket.id.clone(),
            timeout_secs: settings.approval_timeout_secs,
        },
    );
    if announced.is_err() {
        shared
            .approvals
            .cancel(&ticket.id, CancelReason::Disconnect);
    } else {
        let argv: Vec<String> = plan.argv.iter().map(|a| scrubber.scrub_str(a)).collect();
        notify::notify(
            settings.notify,
            &notify::notification_text(&ticket.id, &plan.tool, &argv),
        );
    }

    let (decision, client_gone) = wait_watching(ctx, &writer, &ticket);
    let resolution = decision.resolution;
    let (label, approver) = match resolution {
        Resolution::Approved => ("approved", decision.by.as_ref()),
        Resolution::Denied => ("denied", decision.by.as_ref()),
        Resolution::Timeout => ("timeout", None),
        Resolution::Cancelled(_) => ("cancelled", None),
    };
    ctx.audit_approval(scrubber, plan, label, approver);
    if client_gone {
        // Disconnected, cancelled or violated the protocol: close silently.
        return;
    }
    let (code, message) = match resolution {
        Resolution::Approved => return run_approved(ctx, cred, writer, reader, pending, &digests),
        Resolution::Cancelled(CancelReason::Disconnect) => return,
        Resolution::Denied => (DenyCode::ApprovalDenied, "denied by user"),
        Resolution::Timeout => (DenyCode::ApprovalTimeout, "approval timed out"),
        Resolution::Cancelled(CancelReason::VaultLocked) => (DenyCode::VaultLocked, "vault locked"),
        Resolution::Cancelled(CancelReason::PolicyResigned) => {
            (DenyCode::ApprovalDenied, "cancelled: policy re-signed")
        }
    };
    let _ = write_control(
        &mut writer,
        &DaemonMsg::Denied {
            code,
            message: message.to_owned(),
        },
    );
}

/// Post-approval: re-runs steps 1–8a on fresh state, restores the original
/// exec id (so `approval`, `exec_start` and `exec_exit` share it), builds
/// the child environment and runs steps 10–13.
fn run_approved(
    ctx: &ExecCtx<'_>,
    cred: &PeerCred,
    mut writer: UnixStream,
    reader: FrameReader,
    pending: PendingExec,
    digests: &[ConfigDigest],
) {
    let PendingExec {
        plan,
        scope,
        settings,
        scrubber,
    } = pending;
    let mut fresh = match reverify_after_approval(ctx.shared, ctx.req, &scope, cred, digests) {
        Ok(p) => p,
        Err(d) => {
            let msg = ctx.deny_later(&scrubber, &plan, d);
            let _ = write_control(&mut writer, &msg);
            return;
        }
    };
    fresh.exec_id = plan.exec_id;
    match prepare_approved(ctx, fresh, settings.exec_timeout_secs) {
        Ok(prepared) => run_exec(ctx, writer, reader, prepared),
        Err(d) => {
            // Already audited (if unlocked) and scrubbed.
            let _ = write_control(
                &mut writer,
                &DaemonMsg::Denied {
                    code: d.code,
                    message: d.message,
                },
            );
        }
    }
}

/// Waits for `ticket` while a watcher thread cancels it if the client
/// disconnects, sends `cancel` or violates the protocol. Returns the
/// decision and whether the client is gone (then nothing may be sent or
/// run). The watcher leaves the socket open and blocking for the run.
fn wait_watching(
    ctx: &ExecCtx<'_>,
    stream: &UnixStream,
    ticket: &ApprovalTicket,
) -> (Decision, bool) {
    let shared = ctx.shared;
    let Ok(watch) = stream.try_clone() else {
        shared
            .approvals
            .cancel(&ticket.id, CancelReason::Disconnect);
        return (shared.approvals.wait(ticket), true);
    };
    let done = AtomicBool::new(false);
    std::thread::scope(|s| {
        let watcher = std::thread::Builder::new()
            .name("pvaultd-approval-watch".into())
            .spawn_scoped(s, || watch_client(ctx, &watch, &ticket.id, &done));
        let Ok(watcher) = watcher else {
            // Fail closed: without a watcher a vanished client could still
            // get its exec approved.
            shared
                .approvals
                .cancel(&ticket.id, CancelReason::Disconnect);
            return (shared.approvals.wait(ticket), true);
        };
        let decision = shared.approvals.wait(ticket);
        done.store(true, Ordering::SeqCst);
        let gone = watcher.join().unwrap_or(true);
        (decision, gone)
    })
}

/// Polls the agent connection (every [`WATCH_POLL`]) until `done`. EOF, a
/// read error, `cancel`, or any other frame (a protocol violation before
/// `started`, audited) cancels approval `id`; returns whether that happened.
fn watch_client(ctx: &ExecCtx<'_>, stream: &UnixStream, id: &str, done: &AtomicBool) -> bool {
    let gone = watch_until_done(ctx, stream, done);
    if gone {
        ctx.shared.approvals.cancel(id, CancelReason::Disconnect);
    }
    let _ = stream.set_read_timeout(None);
    gone
}

fn watch_until_done(ctx: &ExecCtx<'_>, stream: &UnixStream, done: &AtomicBool) -> bool {
    if stream.set_read_timeout(Some(WATCH_POLL)).is_err() {
        return true;
    }
    let mut byte = [0u8; 1];
    while !done.load(Ordering::SeqCst) {
        match rustix::net::recv(stream, &mut byte[..], rustix::net::RecvFlags::PEEK) {
            Ok((0, _)) => return true,
            Ok(_) => return read_during_wait(ctx, stream),
            Err(e) if e == rustix::io::Errno::AGAIN || e == rustix::io::Errno::INTR => {}
            Err(_) => return true,
        }
    }
    false
}

/// Consumes the frame that arrived during the approval wait. Only `cancel`
/// is allowed; anything else is an audited protocol violation.
fn read_during_wait(ctx: &ExecCtx<'_>, stream: &UnixStream) -> bool {
    let violation =
        || audit_protocol_violation(ctx.shared, ctx.socket.as_str(), Some(ctx.peer.clone()));
    let Ok(clone) = stream.try_clone() else {
        return true;
    };
    let mut reader = FrameReader::new(clone);
    match reader.read_frame(IdlePolicy::Deadline) {
        Ok(Some(frame)) => {
            let cancel = frame.ty == FrameType::Control
                && matches!(parse_control::<ClientMsg>(&frame), Ok(ClientMsg::Cancel));
            if !cancel {
                violation();
            }
        }
        Ok(None) => {}
        Err(e) => {
            if e.code == ErrorCode::ProtocolViolation {
                violation();
            }
        }
    }
    true
}

/// Step 10: the pinned executable and (if any) interpreter.
fn verify_pins(plan: &ExecPlan, pins: &exec::PinCache) -> Result<(), Denial> {
    exec::verify_pin(&plan.rule.exec, &plan.rule.sha256, pins)?;
    if let Some(interp) = &plan.rule.interpreter {
        let Some(sha) = &plan.rule.interpreter_sha256 else {
            return Err(denial(
                DenyCode::BinaryHashMismatch,
                format!("{}: interpreter is not pinned", interp.display()),
            ));
        };
        exec::verify_pin(interp, sha, pins)?;
    }
    Ok(())
}

/// Step 11: a no-symlink directory fd for the child's working directory.
fn open_cwd(plan: &ExecPlan) -> Result<OwnedFd, Denial> {
    let cwd = &plan.canonical_cwd;
    let opened = match plan.mode {
        ModeKind::ContainerC => match cwd.strip_prefix(&plan.canonical_workspace) {
            Ok(rel) => sys::open_dir_beneath(&plan.canonical_workspace, rel),
            Err(_) => {
                return Err(denial(
                    DenyCode::CwdMismatch,
                    format!("cwd {} is outside the workspace", cwd.display()),
                ))
            }
        },
        ModeKind::HostH => sys::open_dir_components_nofollow(cwd),
    };
    opened.map_err(|e| {
        denial(
            DenyCode::CwdMismatch,
            format!("cannot open cwd {}: {e}", cwd.display()),
        )
    })
}

/// Steps 10–13 after `state` was released.
fn run_exec(ctx: &ExecCtx<'_>, mut writer: UnixStream, reader: FrameReader, prepared: Prepared) {
    let Prepared {
        plan,
        child_env,
        exec_home,
        exec_timeout_secs,
        scrubber,
    } = prepared;
    let mut reply_denied = |d: Denial| {
        let msg = ctx.deny_later(&scrubber, &plan, d);
        let _ = write_control(&mut writer, &msg);
    };

    let slot = match ctx.shared.slots.acquire() {
        Ok(slot) => slot,
        Err(d) => return reply_denied(d),
    };
    if let Err(d) = verify_pins(&plan, &ctx.shared.pins) {
        return reply_denied(d);
    }
    let dirfd = match open_cwd(&plan) {
        Ok(fd) => fd,
        Err(d) => return reply_denied(d),
    };
    if let Err(d) = ctx.audit_allowed(&scrubber, &plan) {
        // Not audited: either locked (C14) or the audit log just failed.
        let _ = write_control(
            &mut writer,
            &DaemonMsg::Denied {
                code: d.code,
                message: scrubber.scrub_str(&d.message),
            },
        );
        return;
    }
    let spawned = exec::spawn_child(&plan, &child_env, dirfd, plan.stdin);
    drop(child_env);
    let handle = match spawned {
        Ok(h) => h,
        Err(d) => return reply_denied(d),
    };
    ctx.shared.approvals.publish(ApprovalEvent::ExecStarted {
        exec_id: plan.exec_id.clone(),
        tool: plan.tool.clone(),
    });
    let run = ChildRun {
        ctx,
        plan: &plan,
        scrubber: &scrubber,
        exec_timeout_secs,
    };
    run.stream(writer, reader, handle, exec_home, slot);
}

/// One spawned child and the parameters of its run.
struct ChildRun<'a> {
    ctx: &'a ExecCtx<'a>,
    plan: &'a ExecPlan,
    scrubber: &'a Arc<Scrubber>,
    exec_timeout_secs: u64,
}

impl ChildRun<'_> {
    /// Step 13: `started`, full-duplex streaming, cancel / timeout handling,
    /// `exec_exit` and `exited`.
    fn stream(
        &self,
        writer: UnixStream,
        mut reader: FrameReader,
        mut handle: ChildHandle,
        exec_home: ExecHome,
        slot: SlotGuard,
    ) {
        let child_stdin = handle.child.stdin.take();
        let child_stdout = handle.child.stdout.take();
        let child_stderr = handle.child.stderr.take();
        let out = Mutex::new(writer);
        let cancel = AtomicBool::new(false);
        let done = AtomicBool::new(false);
        let pumps_done = AtomicUsize::new(0);

        if write_control(&mut *lock_ignore_poison(&out), &DaemonMsg::Started).is_err() {
            cancel.store(true, Ordering::SeqCst);
        }

        std::thread::scope(|s| {
            let (out, cancel, done, pumps_done) = (&out, &cancel, &done, &pumps_done);
            s.spawn(move || self.socket_to_child(&mut reader, child_stdin, cancel, done));
            let out_pump = s.spawn(move || {
                pump_output(
                    child_stdout,
                    FrameType::Stdout,
                    self.scrubber,
                    out,
                    cancel,
                    pumps_done,
                )
            });
            let err_pump = s.spawn(move || {
                pump_output(
                    child_stderr,
                    FrameType::Stderr,
                    self.scrubber,
                    out,
                    cancel,
                    pumps_done,
                )
            });
            let status = self.wait_child(&mut handle, cancel, pumps_done);
            let redactions = [out_pump.join(), err_pump.join()]
                .into_iter()
                .map(|r| r.unwrap_or(0))
                .fold(0u64, u64::saturating_add);
            let duration_ms =
                u64::try_from(handle.started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let (code, signal) = match status {
                Some(st) => (st.code(), st.signal()),
                None => (None, None),
            };
            // Remove the exec home and free the slot before the client can
            // observe the exit.
            drop(exec_home);
            drop(slot);
            let _ = audit_event(
                self.ctx.shared,
                AuditEvent::ExecExit,
                &AuditFields {
                    exec_id: Some(self.plan.exec_id.clone()),
                    tool: Some(self.scrubber.scrub_str(&self.plan.tool)),
                    socket: Some(self.ctx.socket.as_str().to_owned()),
                    peer: Some(self.ctx.peer.clone()),
                    exit: code,
                    signal,
                    duration_ms: Some(duration_ms),
                    redactions: Some(redactions),
                    ..AuditFields::default()
                },
            );
            self.ctx
                .shared
                .approvals
                .publish(ApprovalEvent::ExecFinished {
                    exec_id: self.plan.exec_id.clone(),
                    code,
                    signal,
                    tool: self.plan.tool.clone(),
                });
            done.store(true, Ordering::SeqCst);
            let mut w = lock_ignore_poison(out);
            let _ = write_control(
                &mut *w,
                &DaemonMsg::Exited {
                    code,
                    signal,
                    redactions,
                    duration_ms,
                },
            );
            // Wakes the socket reader so the scope can end.
            let _ = w.shutdown(Shutdown::Both);
        });
    }

    /// Waits for the child, terminating its process group on cancel (client
    /// gone, `cancel`, protocol violation) or `exec_timeout_secs`. Returns
    /// once the child is reaped and both output pumps have finished.
    fn wait_child(
        &self,
        handle: &mut ChildHandle,
        cancel: &AtomicBool,
        pumps_done: &AtomicUsize,
    ) -> Option<ExitStatus> {
        let timeout =
            (self.exec_timeout_secs > 0).then(|| Duration::from_secs(self.exec_timeout_secs));
        let mut status: Option<ExitStatus> = None;
        let mut reaped = false;
        let mut killed_rest = false;
        loop {
            if !reaped {
                match handle.child.try_wait() {
                    Ok(Some(st)) => {
                        status = Some(st);
                        reaped = true;
                    }
                    Ok(None) => {}
                    Err(_) => {
                        exec::terminate_group(handle);
                        status = handle.child.wait().ok();
                        reaped = true;
                    }
                }
            }
            let stop = cancel.load(Ordering::SeqCst)
                || timeout.is_some_and(|t| handle.started.elapsed() >= t);
            if stop && !reaped {
                exec::terminate_group(handle);
                status = handle.child.wait().ok();
                reaped = true;
            }
            if reaped && pumps_done.load(Ordering::SeqCst) >= 2 {
                return status;
            }
            if stop && reaped && !killed_rest {
                // Descendants still hold the output pipes open.
                let _ = sys::kill_process_group(handle.pgid, sys::KillSignal::Kill);
                killed_rest = true;
            }
            std::thread::sleep(WAIT_POLL);
        }
    }

    /// Socket reader after `started` (no idle timeout: a silent child may
    /// run for as long as the policy allows). Forwards stdin, honors
    /// `stdin_eof` and `cancel`; EOF, a read error or a protocol violation
    /// requests termination.
    fn socket_to_child(
        &self,
        reader: &mut FrameReader,
        mut stdin: Option<ChildStdin>,
        cancel: &AtomicBool,
        done: &AtomicBool,
    ) {
        use std::io::Write as _;
        let shared = self.ctx.shared;
        let violation = || {
            if !done.load(Ordering::SeqCst) {
                audit_protocol_violation(
                    shared,
                    self.ctx.socket.as_str(),
                    Some(self.ctx.peer.clone()),
                );
            }
            cancel.store(true, Ordering::SeqCst);
        };
        loop {
            let frame = match reader.read_frame(IdlePolicy::NoIdleTimeout) {
                Ok(Some(frame)) => frame,
                Ok(None) => {
                    cancel.store(true, Ordering::SeqCst);
                    return;
                }
                Err(e) => {
                    if e.code == ErrorCode::ProtocolViolation {
                        violation();
                    } else {
                        cancel.store(true, Ordering::SeqCst);
                    }
                    return;
                }
            };
            if check_frame_allowed(SocketKind::Agent, true, frame.ty).is_err() {
                return violation();
            }
            match frame.ty {
                FrameType::Stdin => {
                    // A child that closed its stdin just stops receiving it.
                    if let Some(w) = stdin.as_mut() {
                        if w.write_all(&frame.body).and_then(|()| w.flush()).is_err() {
                            stdin = None;
                        }
                    }
                }
                FrameType::StdinEof => stdin = None,
                FrameType::Control => match parse_control::<ClientMsg>(&frame) {
                    Ok(ClientMsg::Cancel) => {
                        stdin = None;
                        cancel.store(true, Ordering::SeqCst);
                    }
                    _ => return violation(),
                },
                _ => return violation(),
            }
        }
    }
}

/// Copies one child output pipe to the client through a [`ScrubStream`],
/// as `ty` frames. Keeps draining (discarding) after the client is gone so
/// the child never blocks on a full pipe. Returns the redaction count.
///
/// [`ScrubStream`]: crate::scrub::ScrubStream
fn pump_output(
    src: Option<impl Read>,
    ty: FrameType,
    scrubber: &Arc<Scrubber>,
    out: &Mutex<UnixStream>,
    cancel: &AtomicBool,
    finished: &AtomicUsize,
) -> u64 {
    /// Counts this pump as finished even if it unwinds.
    struct Finished<'a>(&'a AtomicUsize);
    impl Drop for Finished<'_> {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let _finished = Finished(finished);
    let mut stream = scrubber.stream();
    if let Some(mut src) = src {
        let mut buf = Zeroizing::new(vec![0u8; PIPE_CHUNK]);
        let mut client_ok = true;
        loop {
            let n = match src.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            };
            let clean = stream.push(buf.get(..n).unwrap_or_default());
            if client_ok && !send_output(out, ty, &clean) {
                client_ok = false;
                cancel.store(true, Ordering::SeqCst);
            }
        }
        let tail = stream.finish();
        if client_ok && !send_output(out, ty, &tail) {
            cancel.store(true, Ordering::SeqCst);
        }
    }
    stream.redactions()
}

/// Writes `data` as one or more `ty` frames; `false` if the client is gone.
fn send_output(out: &Mutex<UnixStream>, ty: FrameType, data: &[u8]) -> bool {
    data.chunks(MAX_OUTPUT_BODY).all(|piece| {
        let mut w = lock_ignore_poison(out);
        write_frame(&mut *w, ty, piece).is_ok()
    })
}
