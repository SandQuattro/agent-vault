//! Policy-edit sessions on `admin.sock`: the `PNAVPEDT` mutual
//! authentication (`policy_edit_auth_init` / `policy_edit_auth_response`),
//! the scope guard for an active session and the MAC'd, sequenced
//! `policy_edit` operations (`ping`, `read`, `preview`, `commit`).
//!
//! A policy-edit session never sets [`AdminConn::authenticated`]: it can
//! only reach the handlers in this module. Once authenticated, every
//! operation failure is answered with a MAC'd `{"op":"error",…}` reply and
//! the connection closes; framing failures (seq, Base64, MAC) are plain
//! `protocol_violation` errors.

#[cfg(test)]
use std::cell::Cell;
use std::os::unix::net::UnixStream;
use std::path::Path;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use pentimento_core::format_fingerprint;
use zeroize::Zeroizing;

use super::admin::{
    auth_fields, commit_policy, denial_err, prepare_policy_sign, with_unlocked, AdminConn, Flow,
    PendingPolicySign,
};
use super::{
    audit_unlocked, key32, reconcile_named_sockets, verify_global_policy_pv_with_bytes,
    DaemonShared, UnlockedState,
};
use crate::audit::AuditEvent;
use crate::ipc::frame::{write_control, MAX_FRAME_LEN};
use crate::ipc::proto::{ClientMsg, DaemonMsg};
use crate::policy::schema::MAX_GLOBAL_POLICY_LEN;
use crate::policy::sign::{pair_digest, read_policy_pair, sign_policy, PolicyScope};
use crate::policy_edit::wire::{
    self, pe_client_mac, pe_server_mac, session_key, PeReply, PeRequest, MAX_SECRET_NAMES,
};
use crate::vault::format::macs_equal;
use crate::vault::store::{VaultBody, SCOPE_GLOBAL};
use crate::{fs_io, hex_decode, hex_lower, random_array, ErrorCode, PvError, PvResult};

/// An authenticated policy-edit session on one admin connection.
pub(crate) struct PolicyEditSession {
    k_sess: Zeroizing<[u8; 32]>,
    /// The `seq` the next request must carry (`1` after authentication).
    next_seq: u64,
    /// [`UnlockedState::unlock_epoch`] at authentication.
    unlock_epoch: u64,
    pending: Option<PolicyEditPending>,
}

/// A previewed candidate awaiting `commit`, with the base it was built on.
pub(crate) struct PolicyEditPending {
    sign: PendingPolicySign,
    base_pair_digest: [u8; 32],
}

/// The result of a `policy_edit_auth_response` under the `state` lock.
enum PeAuthOutcome {
    RateLimited(u64),
    Authenticated {
        server_mac: [u8; 32],
        k_sess: Zeroizing<[u8; 32]>,
        unlock_epoch: u64,
    },
}

fn err(code: ErrorCode, message: &str) -> PvError {
    PvError::new(code, message)
}

/// `vault_locked` unless `st` is the unlock the session authenticated in.
pub(crate) fn check_epoch(st: &UnlockedState, epoch: u64) -> PvResult<()> {
    if st.unlock_epoch != epoch {
        return Err(err(
            ErrorCode::VaultLocked,
            "vault was locked since this session started",
        ));
    }
    Ok(())
}

/// Whether `msg` fits in one frame (`+ 1` for the frame type byte).
pub(crate) fn reply_fits(msg: &DaemonMsg, max_frame_len: usize) -> PvResult<bool> {
    let len = serde_json::to_vec(msg)
        .map_err(|e| {
            PvError::new(
                ErrorCode::ProtocolError,
                format!("cannot encode reply: {e}"),
            )
        })?
        .len();
    Ok(len.saturating_add(1) <= max_frame_len)
}

/// Verifies that `base` is still the accepted global pair and that the
/// files on disk are exactly that pair; returns the current `policy.toml`
/// bytes (what a failed `.sig` write restores). Anything else is
/// `policy_conflict`. The caller holds `state`.
fn base_check(
    shared: &DaemonShared,
    st: &UnlockedState,
    base: &[u8; 32],
) -> PvResult<Zeroizing<Vec<u8>>> {
    let conflict = || {
        err(
            ErrorCode::PolicyConflict,
            "the global policy changed since it was loaded; reload",
        )
    };
    if st.accepted.get(SCOPE_GLOBAL).copied() != Some(*base) {
        return Err(conflict());
    }
    let paths = &shared.paths;
    match read_policy_pair(
        &paths.policy_toml(),
        &paths.policy_sig(),
        MAX_GLOBAL_POLICY_LEN,
    ) {
        Ok(Some((file, sig))) if pair_digest(&file, &sig) == *base => Ok(file),
        _ => Err(conflict()),
    }
}

#[cfg(test)]
thread_local! {
    /// `(fail the .sig write, fail the policy.toml restore)`.
    static WRITE_FAULTS: Cell<(bool, bool)> = const { Cell::new((false, false)) };
}

/// Whether the test fault hook fails this write (`restore` selects the
/// flag of `WRITE_FAULTS`).
#[cfg(test)]
fn injected_fault(restore: bool) -> bool {
    let (fail_sig, fail_restore) = WRITE_FAULTS.with(Cell::get);
    if restore {
        fail_restore
    } else {
        fail_sig
    }
}

#[cfg(not(test))]
fn injected_fault(_restore: bool) -> bool {
    false
}

/// `write_atomic(path, data, 0o600, overwrite)` behind the test fault hook.
fn write_file(path: &Path, data: &[u8], restore: bool) -> PvResult<()> {
    if injected_fault(restore) {
        return Err(err(ErrorCode::IoError, "injected write failure"));
    }
    fs_io::write_atomic(path, data, 0o600, true)
}

/// Writes the policy file, then its `.sig`. If the signature cannot be
/// written, the `previous` policy bytes are written back (for the daemon
/// editor that is the old valid pair; for `sign_flow` it is the pre-signing
/// file). Error messages name both files by their file names (`policy.toml`
/// or `.pvault.toml`, and the `.sig` next to it).
pub(crate) fn write_policy_pair(
    policy: &Path,
    sig: &Path,
    candidate: &[u8],
    sig_text: &[u8],
    previous: &[u8],
) -> PvResult<()> {
    fs_io::write_atomic(policy, candidate, 0o600, true)?;
    let Err(e) = write_file(sig, sig_text, false) else {
        return Ok(());
    };
    let sig_name = sig.file_name().unwrap_or(sig.as_os_str()).to_string_lossy();
    let policy_name = policy
        .file_name()
        .unwrap_or(policy.as_os_str())
        .to_string_lossy();
    match write_file(policy, previous, true) {
        Ok(()) => Err(PvError::new(
            ErrorCode::IoError,
            format!(
                "cannot write {sig_name}: {}; previous {policy_name} restored",
                e.message
            ),
        )),
        Err(e2) => Err(PvError::new(
            ErrorCode::IoError,
            format!(
                "cannot write {sig_name}: {}; restoring {policy_name} also failed: {}; \
                 run pvault policy verify on the host",
                e.message, e2.message
            ),
        )),
    }
}

impl AdminConn<'_> {
    /// Dispatch while a policy-edit session is active: only `policy_edit`
    /// is served.
    pub(crate) fn pe_session_dispatch(
        &mut self,
        w: &mut UnixStream,
        msg: ClientMsg,
    ) -> PvResult<Flow> {
        match msg {
            ClientMsg::PolicyEdit { seq, body_b64, mac } => {
                if !self.shared.audit_ok() {
                    return Err(err(ErrorCode::AuditUnavailable, "audit log unavailable"));
                }
                self.pe_op(w, seq, &body_b64, &mac)
            }
            ClientMsg::Status
            | ClientMsg::Lock
            | ClientMsg::Stop
            | ClientMsg::AuthInit
            | ClientMsg::AuthResponse { .. }
            | ClientMsg::AuthUnlock { .. }
            | ClientMsg::PolicyEditAuthInit
            | ClientMsg::PolicyEditAuthResponse { .. }
            | ClientMsg::CtlAuthInit
            | ClientMsg::CtlAuthResponse { .. }
            | ClientMsg::CtlUnlock { .. }
            | ClientMsg::Ctl { .. }
            | ClientMsg::CtlInboxDrop { .. } => Err(err(
                ErrorCode::ProtocolViolation,
                "request not allowed in a policy-edit session",
            )),
            _ => Err(err(
                ErrorCode::AuthFailed,
                "not allowed in a policy-edit session",
            )),
        }
    }

    /// `policy_edit_auth_init`: a challenge bound to the current unlock.
    pub(crate) fn policy_edit_auth_init(&mut self, w: &mut UnixStream) -> PvResult<Flow> {
        if self.authenticated {
            return Err(err(ErrorCode::InvalidRequest, "already authenticated"));
        }
        if let Err(retry_after_secs) = self.rate_check() {
            return self.rate_limited(w, retry_after_secs);
        }
        let nonce_s: [u8; 32] = random_array()?;
        let (salt, kdf_id, epoch) = with_unlocked(self.shared, |st| {
            Ok((st.salt, st.kdf_id.as_byte(), st.unlock_epoch))
        })?;
        self.pending_pe_challenge = Some((nonce_s, epoch));
        write_control(
            w,
            &DaemonMsg::PolicyEditChallenge {
                nonce_s: hex_lower(&nonce_s),
                salt: hex_lower(&salt),
                kdf_id,
            },
        )?;
        Ok(Flow::Continue)
    }

    /// `policy_edit_auth_response`: verifies the `PNAVPEDT-C` MAC and opens
    /// the session.
    pub(crate) fn policy_edit_auth_response(
        &mut self,
        w: &mut UnixStream,
        nonce_c: &str,
        client_mac: &str,
    ) -> PvResult<Flow> {
        if self.authenticated {
            return Err(err(ErrorCode::InvalidRequest, "already authenticated"));
        }
        let (nonce_s, ch_epoch) = self.pending_pe_challenge.take().ok_or_else(|| {
            err(
                ErrorCode::InvalidRequest,
                "no pending policy-edit challenge",
            )
        })?;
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
                return Ok(PeAuthOutcome::RateLimited(retry));
            }
            if st.unlock_epoch != ch_epoch {
                return Err(err(
                    ErrorCode::VaultLocked,
                    "vault was locked since the challenge was issued",
                ));
            }
            let k_auth = key32(&st.k_auth)?;
            if !macs_equal(&mac, &pe_client_mac(&k_auth, &nonce_s, &nonce_c)) {
                this.record_failure();
                let _ = audit_unlocked(
                    shared,
                    st,
                    AuditEvent::PolicyEditAuth,
                    &auth_fields(Some(ErrorCode::AuthFailed)),
                );
                return Err(err(ErrorCode::AuthFailed, "authentication failed"));
            }
            // Fail closed: no session without its audit entry.
            audit_unlocked(shared, st, AuditEvent::PolicyEditAuth, &auth_fields(None))?;
            Ok(PeAuthOutcome::Authenticated {
                server_mac: pe_server_mac(&k_auth, &nonce_s, &nonce_c),
                k_sess: session_key(&k_auth, &nonce_s, &nonce_c),
                unlock_epoch: st.unlock_epoch,
            })
        })?;
        match outcome {
            PeAuthOutcome::RateLimited(retry_after_secs) => {
                write_control(w, &DaemonMsg::RateLimited { retry_after_secs })?;
                Ok(Flow::Close)
            }
            PeAuthOutcome::Authenticated {
                server_mac,
                k_sess,
                unlock_epoch,
            } => {
                self.record_success();
                self.policy_edit = Some(PolicyEditSession {
                    k_sess,
                    next_seq: 1,
                    unlock_epoch,
                    pending: None,
                });
                write_control(
                    w,
                    &DaemonMsg::PolicyEditAuthOk {
                        server_mac: hex_lower(&server_mac),
                    },
                )?;
                Ok(Flow::Continue)
            }
        }
    }

    fn pe_session(&mut self) -> PvResult<&mut PolicyEditSession> {
        self.policy_edit
            .as_mut()
            .ok_or_else(|| err(ErrorCode::InvalidRequest, "no policy-edit session"))
    }

    /// Sends `e` as a MAC'd `{"op":"error",…}` reply for `seq` and closes.
    fn pe_fail(&mut self, w: &mut UnixStream, seq: u64, e: PvError) -> PvResult<Flow> {
        let session = self.pe_session()?;
        let reply = wire::seal_reply(
            &session.k_sess,
            seq,
            &PeReply::Error {
                code: e.code,
                message: e.message,
            },
        )?;
        write_control(w, &reply)?;
        Ok(Flow::Close)
    }

    /// One `policy_edit` request: authenticate, sequence, parse, run.
    fn pe_op(&mut self, w: &mut UnixStream, seq: u64, body_b64: &str, mac: &str) -> PvResult<Flow> {
        let session = self.pe_session()?;
        let body = wire::open_request(&session.k_sess, session.next_seq, seq, body_b64, mac)?;
        session.next_seq += 1;
        let Ok(req) = serde_json::from_slice::<PeRequest>(&body) else {
            return self.pe_fail(
                w,
                seq,
                err(
                    ErrorCode::InvalidRequest,
                    "unknown or malformed policy-edit op",
                ),
            );
        };
        drop(body);
        let result = match req {
            PeRequest::Ping {} => self.pe_ping(seq),
            PeRequest::Read {} => self.pe_read(seq),
            PeRequest::Preview {
                base_pair_digest,
                candidate_b64,
            } => self.pe_preview(seq, &base_pair_digest, &candidate_b64),
            PeRequest::Commit { digest } => self.pe_commit(seq, &digest),
        };
        match result {
            Ok(reply) => {
                write_control(w, &reply)?;
                Ok(Flow::Continue)
            }
            Err(e) => self.pe_fail(w, seq, e),
        }
    }

    /// `ping` → `pong` (keepalive; still requires the same unlock).
    fn pe_ping(&mut self, seq: u64) -> PvResult<DaemonMsg> {
        let shared = self.shared;
        let session = self.pe_session()?;
        let epoch = session.unlock_epoch;
        with_unlocked(shared, |st| check_epoch(st, epoch))?;
        wire::seal_reply(&session.k_sess, seq, &PeReply::Pong {})
    }

    /// `read`: the verified global policy bytes, pair digest, counter,
    /// signer and secret names (never values).
    fn pe_read(&mut self, seq: u64) -> PvResult<DaemonMsg> {
        let shared = self.shared;
        let session = self.pe_session()?;
        let epoch = session.unlock_epoch;
        let reply = with_unlocked(shared, |st| {
            check_epoch(st, epoch)?;
            let (gp, bytes, digest) =
                verify_global_policy_pv_with_bytes(shared, st)?.map_err(denial_err)?;
            let body = VaultBody::decode(st.body.as_slice())?;
            let stored_counter = body.counter(SCOPE_GLOBAL).map_or(0, |c| c.version);
            let mut secrets: Vec<String> = body.secrets.iter().map(|s| s.name.clone()).collect();
            drop(body);
            secrets.sort();
            let secrets_truncated = secrets.len() > MAX_SECRET_NAMES;
            secrets.truncate(MAX_SECRET_NAMES);
            Ok(PeReply::Read {
                policy_b64: BASE64_STANDARD.encode(&bytes),
                pair_digest: hex_lower(&digest),
                version: gp.version,
                stored_counter,
                signer: format_fingerprint(&st.signing_key.public_key().fingerprint()),
                secrets,
                secrets_truncated,
            })
        })?;
        wire::seal_reply(&session.k_sess, seq, &reply)
    }

    /// `preview`: base check, then `prepare_policy_sign`; the candidate is
    /// held for `commit` only if its reply fits in one frame.
    fn pe_preview(&mut self, seq: u64, base_hex: &str, candidate_b64: &str) -> PvResult<DaemonMsg> {
        let shared = self.shared;
        let session = self.pe_session()?;
        session.pending = None;
        let base = hex_decode::<32>(base_hex)?;
        let bytes = BASE64_STANDARD.decode(candidate_b64).map_err(|_| {
            err(
                ErrorCode::InvalidRequest,
                "candidate_b64 is not valid Base64",
            )
        })?;
        if bytes.len() > MAX_GLOBAL_POLICY_LEN {
            return Err(PvError::new(
                ErrorCode::PolicyInvalid,
                format!("policy exceeds {MAX_GLOBAL_POLICY_LEN} bytes"),
            ));
        }
        let epoch = session.unlock_epoch;
        let (sign, preview) = with_unlocked(shared, |st| {
            check_epoch(st, epoch)?;
            base_check(shared, st, &base)?;
            prepare_policy_sign(shared, st, PolicyScope::Global, bytes)
        })?;
        let DaemonMsg::PolicySignPreview {
            digest,
            version,
            baseline,
            diff,
            warnings,
            ..
        } = preview
        else {
            return Err(err(ErrorCode::ProtocolError, "unexpected preview reply"));
        };
        let sealed = wire::seal_reply(
            &session.k_sess,
            seq,
            &PeReply::Preview {
                digest,
                version,
                baseline,
                diff,
                warnings,
            },
        )?;
        if !reply_fits(&sealed, MAX_FRAME_LEN)? {
            return Err(err(
                ErrorCode::PolicyInvalid,
                "preview exceeds IPC frame limit; edit policy.toml by hand",
            ));
        }
        session.pending = Some(PolicyEditPending {
            sign,
            base_pair_digest: base,
        });
        Ok(sealed)
    }

    /// `commit`: under one `state` lock, re-check the base, sign, write the
    /// pair and record the commit.
    fn pe_commit(&mut self, seq: u64, digest_hex: &str) -> PvResult<DaemonMsg> {
        let shared = self.shared;
        let session = self.pe_session()?;
        let want = hex_decode::<32>(digest_hex)?;
        let pending = session
            .pending
            .as_ref()
            .filter(|p| macs_equal(&p.sign.candidate_digest, &want))
            .ok_or_else(|| {
                err(
                    ErrorCode::InvalidRequest,
                    "no pending preview with this digest",
                )
            })?;
        let epoch = session.unlock_epoch;
        let (version, new_pair, policy) = with_unlocked(shared, |st| {
            check_epoch(st, epoch)?;
            let previous = base_check(shared, st, &pending.base_pair_digest)?;
            let candidate = &pending.sign.candidate_bytes;
            let version = pending.sign.version;
            let sig_text = sign_policy(
                &st.signing_key,
                &PolicyScope::Global,
                candidate,
                version,
                &mut getrandom::SysRng,
            )?;
            let paths = &shared.paths;
            write_policy_pair(
                &paths.policy_toml(),
                &paths.policy_sig(),
                candidate,
                sig_text.as_bytes(),
                &previous,
            )?;
            // A failure from here on leaves a valid newer signed pair on
            // disk, which the next verify self-heals: no restore.
            let policy = commit_policy(shared, st, &pending.sign, Some("policy_edit"))?;
            Ok((version, pair_digest(candidate, sig_text.as_bytes()), policy))
        })?;
        // `state` is released: rebind the named sockets (best effort; the
        // commit itself already succeeded).
        if let Some(policy) = policy {
            let _ = reconcile_named_sockets(shared, &policy);
        }
        session.pending = None;
        wire::seal_reply(
            &session.k_sess,
            seq,
            &PeReply::Commit {
                version,
                pair_digest: hex_lower(&new_pair),
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs `f` with `WRITE_FAULTS` set, resetting them afterwards.
    fn with_faults<T>(faults: (bool, bool), f: impl FnOnce() -> T) -> T {
        WRITE_FAULTS.with(|c| c.set(faults));
        let out = f();
        WRITE_FAULTS.with(|c| c.set((false, false)));
        out
    }

    fn pair_in(dir: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
        let policy = dir.join("policy.toml");
        let sig = dir.join("policy.toml.sig");
        std::fs::write(&policy, b"old policy").unwrap();
        std::fs::write(&sig, b"old sig").unwrap();
        (policy, sig)
    }

    #[test]
    fn write_pair_restores_policy_on_sig_failure() {
        let dir = tempfile::tempdir().unwrap();
        let (policy, sig) = pair_in(dir.path());
        let e = with_faults((true, false), || {
            write_policy_pair(&policy, &sig, b"new policy", b"new sig", b"old policy")
        })
        .unwrap_err();
        assert_eq!(e.code, ErrorCode::IoError);
        assert!(
            e.message.starts_with("cannot write policy.toml.sig: ")
                && e.message.ends_with("; previous policy.toml restored"),
            "{}",
            e.message
        );
        assert_eq!(std::fs::read(&policy).unwrap(), b"old policy");
        assert_eq!(std::fs::read(&sig).unwrap(), b"old sig");

        // Without faults both files are replaced.
        write_policy_pair(&policy, &sig, b"new policy", b"new sig", b"old policy").unwrap();
        assert_eq!(std::fs::read(&policy).unwrap(), b"new policy");
        assert_eq!(std::fs::read(&sig).unwrap(), b"new sig");
    }

    #[test]
    fn write_pair_restore_failure_mentions_policy_verify() {
        let dir = tempfile::tempdir().unwrap();
        let (policy, sig) = pair_in(dir.path());
        let e = with_faults((true, true), || {
            write_policy_pair(&policy, &sig, b"new policy", b"new sig", b"old policy")
        })
        .unwrap_err();
        assert_eq!(e.code, ErrorCode::IoError);
        assert!(
            e.message.starts_with("cannot write policy.toml.sig: ")
                && e.message.contains("; restoring policy.toml also failed: ")
                && e.message
                    .ends_with("; run pvault policy verify on the host"),
            "{}",
            e.message
        );
        // The restore failed: the candidate is left next to the old sig.
        assert_eq!(std::fs::read(&policy).unwrap(), b"new policy");
        assert_eq!(std::fs::read(&sig).unwrap(), b"old sig");
    }

    #[test]
    fn reply_fits_counts_type_byte() {
        let msg = DaemonMsg::PolicyEditReply {
            seq: 1,
            body_b64: "e30=".into(),
            mac: "00".repeat(32),
        };
        let len = serde_json::to_vec(&msg).unwrap().len();
        assert!(reply_fits(&msg, len + 1).unwrap());
        assert!(!reply_fits(&msg, len).unwrap());
        assert!(reply_fits(&msg, MAX_FRAME_LEN).unwrap());
    }
}
