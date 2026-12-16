//! Session client of `pvault ctl-client`: the transport (local `admin.sock`
//! or `ssh … ctl-stdio [--control-only]`), `hello`, the control challenge,
//! the KDF check, the `PNAVCTRL` session and unlock handshakes, MAC'd and
//! sequenced ops, plain `status` / `lock`, and the single coordinator loop
//! that serves NDJSON commands.
//!
//! The password, `ROOT`, `K_auth` and [`DerivedKeys`] exist only inside
//! [`open_session`] / [`unlock_or_session`] and are zeroized before they
//! return; a session keeps only `K_sess`. `ROOT` is sent (in one `RootKey`
//! frame) only on the unlock path of a first-line `unlock` command and only
//! after a `locked: true` challenge.
//!
//! [`DerivedKeys`]: crate::vault::format::DerivedKeys

use std::io::{BufRead, Write};
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use pentimento_core::crypto::keyfile::decode_public_key_armored;
use pentimento_core::crypto::pqc::{ek_fingerprint, MlKem1024EncapsulationKey};
use zeroize::{Zeroize, Zeroizing};

use crate::commands::ctl::CONTROL_ONLY_STALE_WARNING;
use crate::ctl::ndjson::{
    ctl_event_line, parse_ctl_command, CtlClientCmd, CtlClientEvent, ReadyAuth,
    COMMAND_NOT_ALLOWED, CTL_MAX_COMMAND_LINE, CTL_SESSION_EXPIRED_MESSAGE, EK_PIN_MISMATCH,
    FIRST_COMMAND_MUST_BE_INIT_OR_UNLOCK,
};
use crate::ctl::wire::{
    ctl_client_mac, ctl_server_mac, ctl_session_key, ctl_unlock_client_mac, ctl_unlock_server_mac,
    open_ctl_reply, seal_ctl_request, CtlInboxAcceptEntry, CtlReply, CtlRequest, EkPin,
    SecretPutMode, CTL_MAX_AUDIT_TAIL,
};
use crate::ipc::proto::{ClientMsg, DaemonMsg, StatusInfo};
use crate::policy_edit::client::{
    check_kdf_params, decode_password_hex, hello, read_bounded_line, write_ndjson_line,
    ClientError, ClientTiming, Conn, Transport,
};
use crate::policy_edit::ndjson::{INVALID_COMMAND, SESSION_EXPIRED};
use crate::policy_edit::wire::KdfPin;
use crate::shim::{self, PeerTrust, STALE_BINARY_MESSAGE};
use crate::vault::format::{derive_keys, derive_root, macs_equal};
use crate::vault::inbox::{
    is_valid_inbox_filename, seal_ctl_secret, seal_inbox_item, InboxItem, CTL_SEAL_MODE_CREATE,
    CTL_SEAL_MODE_ROTATE,
};
use crate::vault::store::validate_secret_name;
use crate::{hex_decode, hex_lower, now_unix, random_array, ErrorCode, PvError, PvResult};

/// Reply deadline of a plain `lock` (a daemon `audit_verify` scan may be
/// finishing).
pub const CTL_LOCK_REPLY_SECS: u64 = 60;
/// Reply deadline of a MAC'd `audit_verify`.
pub const CTL_VERIFY_REPLY_SECS: u64 = 300;
/// A pre-control daemon answered `ctl_auth_init` with "unknown variant".
pub const CTL_STALE_DAEMON_MESSAGE: &str =
    "daemon does not support vault control; upgrade and restart pvaultd on the host";

fn pv(code: ErrorCode, message: impl Into<String>) -> ClientError {
    ClientError::Pv(PvError::new(code, message))
}

fn protocol_error(message: &str) -> ClientError {
    pv(ErrorCode::ProtocolError, message)
}

/// Which relay a connection uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayMode {
    /// `ctl-stdio`: `Control` + `RootKey`, trusted daemon binary only.
    Strict,
    /// `ctl-stdio --control-only`: `Control` only, a stale daemon binary is
    /// tolerated (plain `status` / `lock`).
    ControlOnly,
}

/// Connects (verifying the local daemon peer per `mode`) and says `hello`.
pub fn open_ctl(transport: &Transport, mode: RelayMode, timing: ClientTiming) -> PvResult<Conn> {
    let mut conn = match transport {
        Transport::Local { paths } => {
            let sock = paths.admin_sock();
            let stream = UnixStream::connect(&sock).map_err(|e| {
                PvError::new(
                    ErrorCode::DaemonUnreachable,
                    format!("cannot connect to {}: {e}", sock.display()),
                )
            })?;
            let exe = std::env::current_exe().map_err(|e| {
                PvError::new(
                    ErrorCode::IoError,
                    format!("cannot locate own executable: {e}"),
                )
            })?;
            match (shim::verify_admin_peer(&stream, paths, &exe)?, mode) {
                (PeerTrust::Trusted, _) => {}
                (PeerTrust::StaleBinary, RelayMode::Strict) => {
                    return Err(PvError::new(
                        ErrorCode::DaemonStaleBinary,
                        STALE_BINARY_MESSAGE,
                    ))
                }
                (PeerTrust::StaleBinary, RelayMode::ControlOnly) => {
                    eprintln!("{CONTROL_ONLY_STALE_WARNING}");
                }
            }
            Conn::from_stream(stream, timing)?
        }
        Transport::Ssh { target, remote_bin } => {
            let args: &[&str] = match mode {
                RelayMode::Strict => &["ctl-stdio"],
                RelayMode::ControlOnly => &["ctl-stdio", "--control-only"],
            };
            Conn::ssh(target, remote_bin, args, timing)?
        }
    };
    hello(&mut conn)?;
    Ok(conn)
}

/// A control challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CtlChallenge {
    pub nonce_s: [u8; 32],
    pub salt: [u8; 16],
    pub kdf_id: u8,
    pub locked: bool,
}

/// `ctl_auth_init` → the challenge.
pub fn ctl_auth_init(conn: &mut Conn) -> Result<CtlChallenge, ClientError> {
    conn.send(&ClientMsg::CtlAuthInit)?;
    match conn.recv()? {
        DaemonMsg::CtlChallenge {
            nonce_s,
            salt,
            kdf_id,
            locked,
        } => {
            let bad = |_| protocol_error("malformed control challenge");
            Ok(CtlChallenge {
                nonce_s: hex_decode::<32>(&nonce_s).map_err(bad)?,
                salt: hex_decode::<16>(&salt).map_err(bad)?,
                kdf_id,
                locked,
            })
        }
        DaemonMsg::RateLimited { retry_after_secs } => {
            Err(ClientError::RateLimited { retry_after_secs })
        }
        DaemonMsg::Error {
            code: ErrorCode::ProtocolViolation,
            message,
        } if message.contains("unknown variant") => {
            Err(pv(ErrorCode::DaemonStaleBinary, CTL_STALE_DAEMON_MESSAGE))
        }
        DaemonMsg::Error { code, message } => Err(pv(code, message)),
        _ => Err(protocol_error("unexpected reply to ctl_auth_init")),
    }
}

/// An authenticated control session.
pub struct CtlSession {
    conn: Conn,
    k_sess: Zeroizing<[u8; 32]>,
    next_seq: u64,
    ready_at: Instant,
    timing: ClientTiming,
    /// Verified vault ML-KEM-1024 encapsulation key obtained from a MAC'd
    /// `secret_list` reply in this session.
    session_ek: Option<Box<MlKem1024EncapsulationKey>>,
}

impl std::fmt::Debug for CtlSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CtlSession")
            .field("next_seq", &self.next_seq)
            .field("k_sess", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl CtlSession {
    /// One MAC'd round-trip with the next `seq`; `deadline` overrides the
    /// connection's reply deadline.
    fn call(
        &mut self,
        req: &CtlRequest,
        deadline: Option<Duration>,
    ) -> Result<CtlReply, ClientError> {
        let msg = seal_ctl_request(&self.k_sess, self.next_seq, req)?;
        self.conn.send(&msg)?;
        let got = match deadline {
            Some(d) => self.conn.recv_within(d)?,
            None => self.conn.recv()?,
        };
        let reply = match got {
            DaemonMsg::CtlReply { seq, body_b64, mac } => {
                open_ctl_reply(&self.k_sess, self.next_seq, seq, &body_b64, &mac)?
            }
            DaemonMsg::Error { code, message } => {
                return Err(ClientError::Unauthenticated { code, message })
            }
            DaemonMsg::RateLimited { retry_after_secs } => {
                return Err(ClientError::RateLimited { retry_after_secs })
            }
            _ => {
                return Err(protocol_error(
                    "unexpected daemon message in a control session",
                ))
            }
        };
        self.next_seq += 1;
        match reply {
            CtlReply::Error { code, message } => Err(pv(code, message)),
            other => Ok(other),
        }
    }

    /// Op `ping` (keepalive).
    pub fn ping(&mut self) -> Result<(), ClientError> {
        match self.call(&CtlRequest::Ping {}, None)? {
            CtlReply::Pong {} => Ok(()),
            _ => Err(protocol_error("unexpected reply to control ping")),
        }
    }

    /// Op `status`.
    pub fn status(&mut self) -> Result<StatusInfo, ClientError> {
        match self.call(&CtlRequest::Status {}, None)? {
            CtlReply::Status { status } => Ok(status),
            _ => Err(protocol_error("unexpected reply to control status")),
        }
    }

    /// Op `extend_ttl`: the clamped TTL and the new status.
    pub fn extend_ttl(&mut self, ttl_secs: u64) -> Result<(u64, StatusInfo), ClientError> {
        match self.call(&CtlRequest::ExtendTtl { ttl_secs }, None)? {
            CtlReply::ExtendTtl { ttl_secs, status } => Ok((ttl_secs, status)),
            _ => Err(protocol_error("unexpected reply to control extend_ttl")),
        }
    }

    /// Op `audit_tail` as the `audit_tail` event.
    pub fn audit_tail(&mut self, n: usize) -> Result<CtlClientEvent, ClientError> {
        match self.call(&CtlRequest::AuditTail { n }, None)? {
            CtlReply::AuditTail {
                lines,
                cut,
                requested,
                truncated,
            } => Ok(CtlClientEvent::AuditTail {
                lines,
                cut,
                requested,
                truncated,
            }),
            _ => Err(protocol_error("unexpected reply to control audit_tail")),
        }
    }

    /// Op `audit_verify` as the `audit_verify` event (reply deadline
    /// [`CTL_VERIFY_REPLY_SECS`]).
    pub fn audit_verify(&mut self) -> Result<CtlClientEvent, ClientError> {
        let deadline = Duration::from_secs(CTL_VERIFY_REPLY_SECS);
        match self.call(&CtlRequest::AuditVerify {}, Some(deadline))? {
            CtlReply::AuditVerify {
                ok,
                files,
                entries,
                checkpoints,
                info,
                warnings,
                error,
                info_truncated,
                warnings_truncated,
            } => Ok(CtlClientEvent::AuditVerify {
                ok,
                files,
                entries,
                checkpoints,
                info,
                warnings,
                error,
                info_truncated,
                warnings_truncated,
            }),
            _ => Err(protocol_error("unexpected reply to control audit_verify")),
        }
    }

    /// Op `secret_list`: decodes and cross-checks `vault_pub_armored` against
    /// `ek_fingerprint` and optional `ek_pin`, latching `session_ek` on match.
    pub fn secret_list(&mut self, ek_pin: Option<&EkPin>) -> Result<CtlClientEvent, ClientError> {
        match self.call(&CtlRequest::SecretList {}, None)? {
            CtlReply::SecretList {
                secrets,
                truncated,
                ek_fingerprint: rep_fp,
                vault_pub_armored,
                inbox_count,
            } => {
                let ek = decode_public_key_armored(&vault_pub_armored)
                    .map_err(|_| protocol_error("invalid vault_pub_armored in secret_list"))?;
                let computed_fp = ek_fingerprint(&ek);
                if hex_lower(&computed_fp) != rep_fp {
                    return Err(protocol_error(
                        "ek_fingerprint does not match vault_pub_armored",
                    ));
                }
                if let Some(pin) = ek_pin {
                    if computed_fp != pin.0 {
                        return Err(ClientError::EkPinMismatch {
                            ek_fingerprint: computed_fp,
                        });
                    }
                }
                self.session_ek = Some(Box::new(ek));
                Ok(CtlClientEvent::SecretList {
                    secrets,
                    truncated,
                    ek_fingerprint: rep_fp,
                    vault_pub_armored,
                    inbox_count,
                })
            }
            _ => Err(protocol_error("unexpected reply to control secret_list")),
        }
    }

    /// Op `secret_put`: requires `session_ek` or `ek_pin`, seals `PNAI` v2
    /// locally to the verified EK, and sends `CtlRequest::SecretPut`.
    pub fn secret_put(
        &mut self,
        name: &str,
        value_hex: Zeroizing<String>,
        mode: SecretPutMode,
        vault_pub_armored: Option<&str>,
        ek_pin: Option<&EkPin>,
    ) -> Result<CtlClientEvent, ClientError> {
        if self.session_ek.is_none() && ek_pin.is_none() {
            return Err(pv(
                ErrorCode::InvalidRequest,
                "secret_put requires a verified session EK or --ek-pin",
            ));
        }
        let provided = vault_pub_armored.filter(|s| !s.is_empty());
        let decoded_ek;
        let ek: &MlKem1024EncapsulationKey = match provided {
            None => self.session_ek.as_deref().ok_or_else(|| {
                pv(
                    ErrorCode::InvalidRequest,
                    "secret_put requires vault_pub_armored or a prior secret_list in this session",
                )
            })?,
            Some(armored) => {
                let parsed = decode_public_key_armored(armored)
                    .map_err(|_| pv(ErrorCode::InvalidRequest, "invalid vault_pub_armored"))?;
                let fp = ek_fingerprint(&parsed);
                if let Some(pin) = ek_pin {
                    if fp != pin.0 {
                        return Err(ClientError::EkPinMismatch { ek_fingerprint: fp });
                    }
                }
                if let Some(ref sess_ek) = self.session_ek {
                    if fp != ek_fingerprint(sess_ek) {
                        return Err(ClientError::EkPinMismatch { ek_fingerprint: fp });
                    }
                }
                decoded_ek = parsed;
                &decoded_ek
            }
        };
        let value = decode_password_hex(&value_hex)
            .ok_or_else(|| pv(ErrorCode::InvalidRequest, "value_hex is not valid hex"))?;
        drop(value_hex);
        let item = InboxItem {
            name: name.to_owned(),
            value,
            created_unix: now_unix(),
        };
        let mode_byte = match mode {
            SecretPutMode::Create => CTL_SEAL_MODE_CREATE,
            SecretPutMode::Rotate => CTL_SEAL_MODE_ROTATE,
        };
        let sealed = seal_ctl_secret(ek, &item, mode_byte)?;
        drop(item);
        let sealed_b64 = STANDARD.encode(&sealed);
        match self.call(&CtlRequest::SecretPut { sealed_b64, mode }, None)? {
            CtlReply::SecretPut { item, created } => {
                Ok(CtlClientEvent::SecretPut { item, created })
            }
            _ => Err(protocol_error("unexpected reply to control secret_put")),
        }
    }

    /// Op `secret_rm`.
    pub fn secret_rm(&mut self, name: &str) -> Result<CtlClientEvent, ClientError> {
        validate_secret_name(name)?;
        match self.call(
            &CtlRequest::SecretRm {
                name: name.to_owned(),
            },
            None,
        )? {
            CtlReply::SecretRm { name } => Ok(CtlClientEvent::SecretRm { name }),
            _ => Err(protocol_error("unexpected reply to control secret_rm")),
        }
    }

    /// Op `inbox_list`.
    pub fn inbox_list(&mut self) -> Result<CtlClientEvent, ClientError> {
        match self.call(&CtlRequest::InboxList {}, None)? {
            CtlReply::InboxList {
                items,
                truncated,
                vault_generation,
            } => Ok(CtlClientEvent::InboxList {
                items,
                truncated,
                vault_generation,
            }),
            _ => Err(protocol_error("unexpected reply to control inbox_list")),
        }
    }

    /// Op `inbox_accept`.
    pub fn inbox_accept(
        &mut self,
        entries: Vec<CtlInboxAcceptEntry>,
        overwrite: bool,
        expected_vault_generation: u64,
    ) -> Result<CtlClientEvent, ClientError> {
        match self.call(
            &CtlRequest::InboxAccept {
                entries,
                overwrite,
                expected_vault_generation,
            },
            None,
        )? {
            CtlReply::InboxAccept { imported, skipped } => {
                Ok(CtlClientEvent::InboxAccepted { imported, skipped })
            }
            _ => Err(protocol_error("unexpected reply to control inbox_accept")),
        }
    }

    /// Op `inbox_reject`.
    pub fn inbox_reject(&mut self, id: &str) -> Result<CtlClientEvent, ClientError> {
        match self.call(&CtlRequest::InboxReject { id: id.to_owned() }, None)? {
            CtlReply::InboxReject { id } => Ok(CtlClientEvent::InboxRejected { id }),
            _ => Err(protocol_error("unexpected reply to control inbox_reject")),
        }
    }

    /// Whether the session lifetime has passed at `now`.
    pub fn expired(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.ready_at) >= self.timing.session_max
    }

    /// Time until expiry at `now`.
    pub fn time_left(&self, now: Instant) -> Duration {
        self.timing
            .session_max
            .saturating_sub(now.saturating_duration_since(self.ready_at))
    }
}

/// `ROOT` for `password` under the challenge's salt, after the KDF check.
/// The password is dropped as soon as `ROOT` exists.
fn derive_checked_root(
    ch: &CtlChallenge,
    pin: Option<&KdfPin>,
    password: Zeroizing<Vec<u8>>,
) -> Result<crate::vault::format::RootKey, ClientError> {
    let kdf = check_kdf_params(&ch.salt, ch.kdf_id, pin)?;
    let root = {
        let pw = std::str::from_utf8(&password)
            .map_err(|_| pv(ErrorCode::InvalidRequest, "password is not UTF-8"))?;
        derive_root(pw, &ch.salt, kdf)?
    };
    drop(password);
    Ok(root)
}

/// Control-session authentication. A `locked: true` challenge is refused
/// before any KDF check or derivation (spec C3). The password, `ROOT` and
/// [`DerivedKeys`] are zeroized before this returns.
///
/// [`DerivedKeys`]: crate::vault::format::DerivedKeys
pub fn open_session(
    mut conn: Conn,
    ch: &CtlChallenge,
    pin: Option<&KdfPin>,
    password: Zeroizing<Vec<u8>>,
    timing: ClientTiming,
) -> Result<CtlSession, ClientError> {
    if ch.locked {
        return Err(pv(ErrorCode::VaultLocked, "vault is locked"));
    }
    let keys = {
        let root = derive_checked_root(ch, pin, password)?;
        derive_keys(&root)
    };
    let nonce_c: [u8; 32] = random_array()?;
    let client_mac = ctl_client_mac(&keys.k_auth, &ch.nonce_s, &nonce_c);
    conn.send(&ClientMsg::CtlAuthResponse {
        nonce_c: hex_lower(&nonce_c),
        client_mac: hex_lower(&client_mac),
    })?;
    let untrusted = || {
        pv(
            ErrorCode::AdminSocketUntrusted,
            "daemon failed control authentication",
        )
    };
    match conn.recv()? {
        DaemonMsg::CtlAuthOk { server_mac } => {
            let got = hex_decode::<32>(&server_mac).map_err(|_| untrusted())?;
            if !macs_equal(&got, &ctl_server_mac(&keys.k_auth, &ch.nonce_s, &nonce_c)) {
                return Err(untrusted());
            }
        }
        DaemonMsg::RateLimited { retry_after_secs } => {
            return Err(ClientError::RateLimited { retry_after_secs })
        }
        DaemonMsg::Error { code, message } => return Err(pv(code, message)),
        _ => return Err(protocol_error("unexpected reply to ctl_auth_response")),
    }
    let k_sess = ctl_session_key(&keys.k_auth, &ch.nonce_s, &nonce_c);
    drop(keys);
    Ok(CtlSession {
        conn,
        k_sess,
        next_seq: 1,
        ready_at: Instant::now(),
        timing,
        session_ek: None,
    })
}

/// The result of [`unlock_or_session`].
#[derive(Debug)]
pub enum UnlockOutcome {
    /// The vault was locked and is now unlocked; the connection stays
    /// unauthenticated (plain `status` / `lock`).
    Unlocked { ttl_secs: u64, conn: Conn },
    /// The vault was already unlocked: a MAC'd session (no `ROOT` sent).
    AlreadyUnlocked {
        session: CtlSession,
        status: StatusInfo,
    },
}

/// The `unlock` handshake. On a locked challenge: `ctl_unlock` (MAC over
/// the requested TTL) and one `RootKey` frame, then the `PNAVCTRL-V` MAC
/// over the returned (clamped) TTL. On an unlocked challenge: a MAC'd
/// session and op `status`; no `RootKey` frame is ever written.
pub fn unlock_or_session(
    mut conn: Conn,
    ch: &CtlChallenge,
    pin: Option<&KdfPin>,
    password: Zeroizing<Vec<u8>>,
    ttl_secs: u64,
    timing: ClientTiming,
) -> Result<UnlockOutcome, ClientError> {
    if !ch.locked {
        let mut session = open_session(conn, ch, pin, password, timing)?;
        let status = session.status()?;
        return Ok(UnlockOutcome::AlreadyUnlocked { session, status });
    }
    let root = derive_checked_root(ch, pin, password)?;
    let keys = derive_keys(&root);
    let nonce_c: [u8; 32] = random_array()?;
    let client_mac = ctl_unlock_client_mac(&keys.k_auth, &ch.nonce_s, &nonce_c, ttl_secs);
    conn.send(&ClientMsg::CtlUnlock {
        nonce_c: hex_lower(&nonce_c),
        client_mac: hex_lower(&client_mac),
        ttl_secs,
    })?;
    let sent = conn.send_root(root.as_bytes());
    drop(root);
    sent?;
    let untrusted = || {
        pv(
            ErrorCode::AdminSocketUntrusted,
            "daemon failed unlock authentication; the vault may be unlocked",
        )
    };
    match conn.recv()? {
        DaemonMsg::CtlUnlockOk {
            server_mac,
            ttl_secs: t,
        } => {
            let got = hex_decode::<32>(&server_mac).map_err(|_| untrusted())?;
            let want = ctl_unlock_server_mac(&keys.k_auth, &ch.nonce_s, &nonce_c, t);
            drop(keys);
            if !macs_equal(&got, &want) {
                return Err(untrusted());
            }
            Ok(UnlockOutcome::Unlocked { ttl_secs: t, conn })
        }
        DaemonMsg::RateLimited { retry_after_secs } => {
            Err(ClientError::RateLimited { retry_after_secs })
        }
        DaemonMsg::Error { code, message } => Err(pv(code, message)),
        _ => Err(protocol_error("unexpected reply to ctl_unlock")),
    }
}

/// Plain (unauthenticated) `status`.
pub fn plain_status(conn: &mut Conn) -> Result<StatusInfo, ClientError> {
    conn.send(&ClientMsg::Status)?;
    match conn.recv()? {
        DaemonMsg::StatusReply(st) => Ok(st),
        DaemonMsg::Error { code, message } => Err(pv(code, message)),
        _ => Err(protocol_error("unexpected reply to status")),
    }
}

/// Plain (unauthenticated) `lock` (reply deadline [`CTL_LOCK_REPLY_SECS`]).
pub fn plain_lock(conn: &mut Conn) -> Result<(), ClientError> {
    conn.send(&ClientMsg::Lock)?;
    match conn.recv_within(Duration::from_secs(CTL_LOCK_REPLY_SECS))? {
        DaemonMsg::Ok => Ok(()),
        DaemonMsg::Error { code, message } => Err(pv(code, message)),
        _ => Err(protocol_error("unexpected reply to lock")),
    }
}

/// Plain (unauthenticated) `ctl_inbox_drop` (`ReadyAuth::None` only).
/// Requires `--ek-pin`, seals `PNAI` v1 locally, and verifies the returned
/// filename id and `blake3` digest against the sealed blob.
pub fn plain_inbox_drop(
    conn: &mut Conn,
    name: &str,
    value_hex: Zeroizing<String>,
    vault_pub_armored: &str,
    ek_pin: Option<&EkPin>,
) -> Result<CtlClientEvent, ClientError> {
    let Some(pin) = ek_pin else {
        return Err(pv(
            ErrorCode::InvalidRequest,
            "inbox_drop requires --ek-pin",
        ));
    };
    let ek = decode_public_key_armored(vault_pub_armored)
        .map_err(|_| pv(ErrorCode::InvalidRequest, "invalid vault_pub_armored"))?;
    let fp = ek_fingerprint(&ek);
    if fp != pin.0 {
        return Err(ClientError::EkPinMismatch { ek_fingerprint: fp });
    }
    let value = decode_password_hex(&value_hex)
        .ok_or_else(|| pv(ErrorCode::InvalidRequest, "value_hex is not valid hex"))?;
    drop(value_hex);
    let item = InboxItem {
        name: name.to_owned(),
        value,
        created_unix: now_unix(),
    };
    let sealed = seal_inbox_item(&ek, &item)?;
    drop(item);
    let expected_digest = hex_lower(blake3::hash(&sealed).as_bytes());
    let sealed_b64 = STANDARD.encode(&sealed);
    conn.send(&ClientMsg::CtlInboxDrop { sealed_b64 })?;
    match conn.recv()? {
        DaemonMsg::CtlInboxDropOk { id, digest } => {
            if !is_valid_inbox_filename(&format!("{id}.pvin")) {
                return Err(protocol_error("malformed inbox id in ctl_inbox_drop_ok"));
            }
            if digest != expected_digest {
                return Err(protocol_error("inbox drop digest mismatch"));
            }
            Ok(CtlClientEvent::InboxDropped { id, digest })
        }
        DaemonMsg::Error {
            code: ErrorCode::ProtocolViolation,
            message,
        } if message.contains("unknown variant") => {
            Err(pv(ErrorCode::DaemonStaleBinary, CTL_STALE_DAEMON_MESSAGE))
        }
        DaemonMsg::Error { code, message } => Err(pv(code, message)),
        _ => Err(protocol_error("unexpected reply to ctl_inbox_drop")),
    }
}

/// The NDJSON `error` event for `e`.
pub fn ctl_error_event(e: &ClientError) -> CtlClientEvent {
    match e {
        ClientError::Pv(e) => CtlClientEvent::error(e.code.as_str(), &e.message),
        ClientError::RateLimited { retry_after_secs } => CtlClientEvent::Error {
            code: ErrorCode::RateLimited.as_str().to_owned(),
            message: format!(
                "too many failed authentication attempts; retry in {retry_after_secs}s"
            ),
            retry_after_secs: Some(*retry_after_secs),
            salt: None,
            kdf_id: None,
            ek_fingerprint: None,
        },
        ClientError::KdfPinMismatch { salt, kdf_id } => CtlClientEvent::Error {
            code: ErrorCode::KdfPinMismatch.as_str().to_owned(),
            message: "host KDF parameters differ from the pinned values".to_owned(),
            retry_after_secs: None,
            salt: Some(hex_lower(salt)),
            kdf_id: Some(*kdf_id),
            ek_fingerprint: None,
        },
        ClientError::EkPinMismatch { ek_fingerprint } => CtlClientEvent::Error {
            code: EK_PIN_MISMATCH.to_owned(),
            message: "host vault public key differs from the pinned fingerprint".to_owned(),
            retry_after_secs: None,
            salt: None,
            kdf_id: None,
            ek_fingerprint: Some(hex_lower(ek_fingerprint)),
        },
        ClientError::SessionExpired => {
            CtlClientEvent::error(SESSION_EXPIRED, CTL_SESSION_EXPIRED_MESSAGE)
        }
        ClientError::Unauthenticated { code, message } => CtlClientEvent::error(
            code.as_str(),
            &format!("connection error (unauthenticated): {message}"),
        ),
    }
}

// ---------------------------------------------------------------------------
// Coordinator.
// ---------------------------------------------------------------------------

/// One stdin item for the coordinator.
type CmdItem = Result<CtlClientCmd, CtlClientEvent>;

fn invalid_request(message: &str) -> CtlClientEvent {
    CtlClientEvent::error(ErrorCode::InvalidRequest.as_str(), message)
}

/// Argument checks, before anything is sent.
#[allow(clippy::result_large_err)] // The error is the ready-to-print event.
fn check_args(cmd: &CtlClientCmd) -> Result<(), CtlClientEvent> {
    match cmd {
        CtlClientCmd::Unlock { ttl_secs: 0, .. } | CtlClientCmd::ExtendTtl { ttl_secs: 0 } => {
            Err(invalid_request("ttl_secs must be at least 1"))
        }
        CtlClientCmd::AuditTail { n } if !(1..=CTL_MAX_AUDIT_TAIL).contains(n) => {
            Err(invalid_request("n must be in 1..=2000"))
        }
        _ => Ok(()),
    }
}

/// Writes `ev` as one NDJSON line and flushes.
fn emit(out: &mut impl Write, ev: &CtlClientEvent) -> bool {
    write_ndjson_line(out, &ctl_event_line(ev))
}

/// Emits the fatal `error` event; the exit code is `1`.
fn fail(out: &mut impl Write, ev: &CtlClientEvent) -> u8 {
    emit(out, ev);
    1
}

/// Hex of the password, or the `invalid_request` event.
#[allow(clippy::result_large_err)] // The error is the ready-to-print event.
fn decode_password(password_hex: Zeroizing<String>) -> Result<Zeroizing<Vec<u8>>, CtlClientEvent> {
    decode_password_hex(&password_hex)
        .ok_or_else(|| invalid_request("password_hex is not valid hex"))
}

/// The `ctl-client` loop: the first command picks plain, session or unlock
/// mode; then commands until stdin EOF (`0`) or the first `error` event
/// (`1`). One loop owns the transport and `seq`; idle sessions send `ping`.
pub fn run_ctl_coordinator(
    transport: Transport,
    pin: Option<KdfPin>,
    ek_pin: Option<EkPin>,
    timing: ClientTiming,
    input: impl BufRead + Send + 'static,
    out: &mut impl Write,
) -> u8 {
    coordinate_ctl(
        |mode| open_ctl(&transport, mode, timing),
        pin,
        ek_pin,
        timing,
        input,
        out,
    )
}

fn coordinate_ctl(
    mut connect: impl FnMut(RelayMode) -> PvResult<Conn>,
    pin: Option<KdfPin>,
    ek_pin: Option<EkPin>,
    timing: ClientTiming,
    mut input: impl BufRead + Send + 'static,
    out: &mut impl Write,
) -> u8 {
    let (tx, rx) = mpsc::sync_channel::<CmdItem>(8);
    let reader = std::thread::Builder::new()
        .name("pvault-ctl-stdin".to_owned())
        .spawn(move || {
            let mut buf = Zeroizing::new(Vec::with_capacity(CTL_MAX_COMMAND_LINE + 1));
            while let Some(fits) = read_bounded_line(&mut input, &mut buf, CTL_MAX_COMMAND_LINE) {
                let item = if fits {
                    std::str::from_utf8(&buf)
                        .map_err(|_| invalid_request(INVALID_COMMAND))
                        .and_then(parse_ctl_command)
                } else {
                    Err(invalid_request(INVALID_COMMAND))
                };
                buf.zeroize();
                let fatal = item.is_err();
                if tx.send(item).is_err() || fatal {
                    return;
                }
            }
        });
    if let Err(e) = reader {
        return fail(
            out,
            &CtlClientEvent::error(
                ErrorCode::IoError.as_str(),
                &format!("cannot spawn thread: {e}"),
            ),
        );
    }

    let first = match rx.recv() {
        Err(_) => return 0,
        Ok(Err(ev)) => return fail(out, &ev),
        Ok(Ok(cmd)) => cmd,
    };
    if let Err(ev) = check_args(&first) {
        return fail(out, &ev);
    }
    match first {
        CtlClientCmd::Init { password_hex: None } => {
            let conn = match connect(RelayMode::ControlOnly) {
                Ok(c) => c,
                Err(e) => return fail(out, &ctl_error_event(&e.into())),
            };
            if !emit(
                out,
                &CtlClientEvent::Ready {
                    auth: ReadyAuth::None,
                },
            ) {
                return 1;
            }
            plain_loop(conn, ek_pin, &rx, out)
        }
        CtlClientCmd::Init {
            password_hex: Some(h),
        } => {
            let password = match decode_password(h) {
                Ok(p) => p,
                Err(ev) => return fail(out, &ev),
            };
            let session = match session_handshake(&mut connect, pin, password, timing, out) {
                Ok(s) => s,
                Err(e) => return fail(out, &ctl_error_event(&e)),
            };
            if !emit(
                out,
                &CtlClientEvent::Ready {
                    auth: ReadyAuth::Session,
                },
            ) {
                return 1;
            }
            session_loop(session, ek_pin, &rx, out)
        }
        CtlClientCmd::Unlock {
            password_hex,
            ttl_secs,
        } => {
            let password = match decode_password(password_hex) {
                Ok(p) => p,
                Err(ev) => return fail(out, &ev),
            };
            match unlock_handshake(&mut connect, pin, password, ttl_secs, timing, out) {
                Ok(UnlockOutcome::Unlocked { ttl_secs, mut conn }) => {
                    // A failing follow-up never hides the completed unlock.
                    let status = plain_status(&mut conn).ok();
                    if !emit(out, &CtlClientEvent::Unlocked { ttl_secs, status }) {
                        return 1;
                    }
                    plain_loop(conn, ek_pin, &rx, out)
                }
                Ok(UnlockOutcome::AlreadyUnlocked { session, status }) => {
                    if !emit(out, &CtlClientEvent::AlreadyUnlocked { status }) {
                        return 1;
                    }
                    session_loop(session, ek_pin, &rx, out)
                }
                Err(e) => fail(out, &ctl_error_event(&e)),
            }
        }
        _ => fail(out, &invalid_request(FIRST_COMMAND_MUST_BE_INIT_OR_UNLOCK)),
    }
}

/// Connect (strict relay), challenge, `kdf` event.
fn strict_challenge(
    connect: &mut impl FnMut(RelayMode) -> PvResult<Conn>,
    out: &mut impl Write,
) -> Result<(Conn, CtlChallenge), ClientError> {
    let mut conn = connect(RelayMode::Strict)?;
    let ch = ctl_auth_init(&mut conn)?;
    emit(
        out,
        &CtlClientEvent::Kdf {
            salt: hex_lower(&ch.salt),
            kdf_id: ch.kdf_id,
            locked: ch.locked,
        },
    );
    Ok((conn, ch))
}

/// Session mode: challenge, `kdf`, then [`open_session`].
fn session_handshake(
    connect: &mut impl FnMut(RelayMode) -> PvResult<Conn>,
    pin: Option<KdfPin>,
    password: Zeroizing<Vec<u8>>,
    timing: ClientTiming,
    out: &mut impl Write,
) -> Result<CtlSession, ClientError> {
    let (conn, ch) = strict_challenge(connect, out)?;
    open_session(conn, &ch, pin.as_ref(), password, timing)
}

/// Unlock mode: challenge, `kdf`, then [`unlock_or_session`].
fn unlock_handshake(
    connect: &mut impl FnMut(RelayMode) -> PvResult<Conn>,
    pin: Option<KdfPin>,
    password: Zeroizing<Vec<u8>>,
    ttl_secs: u64,
    timing: ClientTiming,
    out: &mut impl Write,
) -> Result<UnlockOutcome, ClientError> {
    let (conn, ch) = strict_challenge(connect, out)?;
    unlock_or_session(conn, &ch, pin.as_ref(), password, ttl_secs, timing)
}

/// Plain mode (no keepalive): `status`, `lock`, and `inbox_drop`.
fn plain_loop(
    mut conn: Conn,
    ek_pin: Option<EkPin>,
    rx: &Receiver<CmdItem>,
    out: &mut impl Write,
) -> u8 {
    loop {
        let cmd = match rx.recv() {
            Err(_) => return 0,
            Ok(Err(ev)) => return fail(out, &ev),
            Ok(Ok(cmd)) => cmd,
        };
        if let Err(ev) = check_args(&cmd) {
            return fail(out, &ev);
        }
        let result = match cmd {
            CtlClientCmd::Status {} => {
                plain_status(&mut conn).map(|status| CtlClientEvent::Status {
                    status,
                    authenticated: false,
                })
            }
            CtlClientCmd::Lock {} => plain_lock(&mut conn).map(|()| CtlClientEvent::Locked {
                // A failing follow-up never turns the completed lock into an error.
                status: plain_status(&mut conn).ok(),
            }),
            CtlClientCmd::InboxDrop {
                name,
                value_hex,
                vault_pub_armored,
            } => plain_inbox_drop(
                &mut conn,
                &name,
                value_hex,
                &vault_pub_armored,
                ek_pin.as_ref(),
            ),
            _ => return fail(out, &invalid_request(COMMAND_NOT_ALLOWED)),
        };
        match result {
            Ok(ev) => {
                if !emit(out, &ev) {
                    return 1;
                }
            }
            Err(e) => return fail(out, &ctl_error_event(&e)),
        }
    }
}

/// Session mode: MAC'd ops, `ping` while idle, expiry checked only between
/// commands.
fn session_loop(
    mut session: CtlSession,
    ek_pin: Option<EkPin>,
    rx: &Receiver<CmdItem>,
    out: &mut impl Write,
) -> u8 {
    loop {
        let now = Instant::now();
        if session.expired(now) {
            return fail(out, &ctl_error_event(&ClientError::SessionExpired));
        }
        let wait = session.timing.keepalive.min(session.time_left(now));
        let result = match rx.recv_timeout(wait) {
            Ok(Ok(cmd)) => {
                if let Err(ev) = check_args(&cmd) {
                    return fail(out, &ev);
                }
                match cmd {
                    CtlClientCmd::Status {} => {
                        session.status().map(|status| CtlClientEvent::Status {
                            status,
                            authenticated: true,
                        })
                    }
                    CtlClientCmd::ExtendTtl { ttl_secs } => session
                        .extend_ttl(ttl_secs)
                        .map(|(ttl_secs, status)| CtlClientEvent::TtlExtended { ttl_secs, status }),
                    CtlClientCmd::AuditTail { n } => session.audit_tail(n),
                    CtlClientCmd::AuditVerify {} => session.audit_verify(),
                    CtlClientCmd::SecretList {} => session.secret_list(ek_pin.as_ref()),
                    CtlClientCmd::SecretPut {
                        name,
                        value_hex,
                        mode,
                        vault_pub_armored,
                    } => session.secret_put(
                        &name,
                        value_hex,
                        mode,
                        vault_pub_armored.as_deref(),
                        ek_pin.as_ref(),
                    ),
                    CtlClientCmd::SecretRm { name } => session.secret_rm(&name),
                    CtlClientCmd::InboxList {} => session.inbox_list(),
                    CtlClientCmd::InboxAccept {
                        entries,
                        overwrite,
                        expected_vault_generation,
                    } => session.inbox_accept(entries, overwrite, expected_vault_generation),
                    CtlClientCmd::InboxReject { id } => session.inbox_reject(&id),
                    CtlClientCmd::Lock {}
                    | CtlClientCmd::Init { .. }
                    | CtlClientCmd::Unlock { .. }
                    | CtlClientCmd::InboxDrop { .. } => {
                        return fail(out, &invalid_request(COMMAND_NOT_ALLOWED))
                    }
                }
                .map(Some)
            }
            Ok(Err(ev)) => return fail(out, &ev),
            Err(RecvTimeoutError::Timeout) => {
                if session.expired(Instant::now()) {
                    continue;
                }
                session.ping().map(|()| None)
            }
            Err(RecvTimeoutError::Disconnected) => return 0,
        };
        match result {
            Ok(Some(ev)) => {
                if !emit(out, &ev) {
                    return 1;
                }
            }
            Ok(None) => {}
            Err(e) => return fail(out, &ctl_error_event(&e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::thread::JoinHandle;

    use super::*;
    use crate::ctl::ndjson::tests::{FIXTURE, FIXTURE_EK_FP, FIXTURE_PIN_SALT};
    use crate::ctl::wire::{open_ctl_request, seal_ctl_reply};
    use crate::ipc::frame::{parse_control, read_frame_blocking, write_control, FrameType};
    use crate::ipc::proto::PROTO_VERSION;
    use crate::vault::format::KdfId;
    use crate::vault::store::MlockState;

    const SALT: [u8; 16] = [0x5a; 16];
    const FAST: u8 = 0xFE;
    const NONCE_S: [u8; 32] = [0x77; 32];

    fn timing() -> ClientTiming {
        ClientTiming {
            keepalive: Duration::from_secs(10),
            session_max: Duration::from_secs(300),
            reply_deadline: Duration::from_secs(10),
        }
    }

    fn status_info(locked: bool) -> StatusInfo {
        StatusInfo {
            locked,
            ttl_remaining_secs: (!locked).then_some(3600),
            mlock: MlockState::Locked,
            pending_approvals: 0,
            kdf_id: (!locked).then_some(FAST),
            weak_password: None,
            signer_fingerprint: None,
            generation: None,
            daemon_pid: 4242,
            session_ttl_cap_secs: (!locked).then_some(86400),
        }
    }

    fn root_key() -> crate::vault::format::RootKey {
        derive_root("pw", &SALT, KdfId::FastTest).unwrap()
    }

    /// The scripted daemon end of a `UnixStream::pair()`.
    struct Mock {
        s: UnixStream,
        k_auth: Zeroizing<[u8; 32]>,
        k_sess: Option<Zeroizing<[u8; 32]>>,
        seq: u64,
    }

    impl Mock {
        fn new(s: UnixStream) -> Self {
            Self {
                s,
                k_auth: derive_keys(&root_key()).k_auth,
                k_sess: None,
                seq: 1,
            }
        }

        /// The next raw frame, `None` at EOF.
        fn frame(&mut self) -> Option<crate::ipc::frame::Frame> {
            read_frame_blocking(&mut self.s).unwrap()
        }

        /// The next client message, `None` at EOF.
        fn try_recv(&mut self) -> Option<ClientMsg> {
            self.frame().map(|f| {
                assert_eq!(f.ty, FrameType::Control);
                parse_control(&f).unwrap()
            })
        }

        fn recv(&mut self) -> ClientMsg {
            self.try_recv().expect("client closed")
        }

        fn send(&mut self, m: &DaemonMsg) {
            write_control(&mut self.s, m).unwrap();
        }

        fn hello(&mut self) {
            assert!(matches!(self.recv(), ClientMsg::Hello { .. }));
            self.send(&DaemonMsg::HelloOk {
                proto: PROTO_VERSION,
            });
        }

        /// `hello` and a control challenge.
        fn challenge(&mut self, kdf_id: u8, locked: bool) {
            self.hello();
            assert!(matches!(self.recv(), ClientMsg::CtlAuthInit));
            self.send(&DaemonMsg::CtlChallenge {
                nonce_s: hex_lower(&NONCE_S),
                salt: hex_lower(&SALT),
                kdf_id,
                locked,
            });
        }

        /// Verifies the session client MAC; answers with `server_mac`
        /// (tampered when `tamper`). The next frame must be `Control`.
        fn accept(&mut self, tamper: bool) {
            let ClientMsg::CtlAuthResponse {
                nonce_c,
                client_mac,
            } = self.recv()
            else {
                panic!("expected ctl_auth_response");
            };
            let nonce_c = hex_decode::<32>(&nonce_c).unwrap();
            assert_eq!(
                hex_decode::<32>(&client_mac).unwrap(),
                ctl_client_mac(&self.k_auth, &NONCE_S, &nonce_c)
            );
            let mut mac = ctl_server_mac(&self.k_auth, &NONCE_S, &nonce_c);
            if tamper {
                mac[0] ^= 1;
            }
            self.k_sess = Some(ctl_session_key(&self.k_auth, &NONCE_S, &nonce_c));
            self.send(&DaemonMsg::CtlAuthOk {
                server_mac: hex_lower(&mac),
            });
        }

        fn handshake(&mut self) {
            self.challenge(FAST, false);
            self.accept(false);
        }

        /// Reads `ctl_unlock` (checking the `PNAVCTRL-U` MAC over
        /// `want_ttl`) and the `RootKey` frame; returns `nonce_c`.
        fn read_unlock(&mut self, want_ttl: u64) -> [u8; 32] {
            let ClientMsg::CtlUnlock {
                nonce_c,
                client_mac,
                ttl_secs,
            } = self.recv()
            else {
                panic!("expected ctl_unlock");
            };
            assert_eq!(ttl_secs, want_ttl);
            let nonce_c = hex_decode::<32>(&nonce_c).unwrap();
            assert_eq!(
                hex_decode::<32>(&client_mac).unwrap(),
                ctl_unlock_client_mac(&self.k_auth, &NONCE_S, &nonce_c, want_ttl)
            );
            let f = self.frame().expect("root key frame");
            assert_eq!(f.ty, FrameType::RootKey);
            assert_eq!(f.body.as_slice(), root_key().as_bytes());
            nonce_c
        }

        /// `ctl_unlock_ok{ttl_secs: reply_ttl}` with a V MAC over `mac_ttl`.
        fn unlock_ok(&mut self, nonce_c: [u8; 32], reply_ttl: u64, mac_ttl: u64) {
            let mac = ctl_unlock_server_mac(&self.k_auth, &NONCE_S, &nonce_c, mac_ttl);
            self.send(&DaemonMsg::CtlUnlockOk {
                server_mac: hex_lower(&mac),
                ttl_secs: reply_ttl,
            });
        }

        fn k(&self) -> [u8; 32] {
            **self.k_sess.as_ref().unwrap()
        }

        /// The next MAC-verified request.
        fn req(&mut self) -> CtlRequest {
            let ClientMsg::Ctl { seq, body_b64, mac } = self.recv() else {
                panic!("expected ctl");
            };
            let body = open_ctl_request(&self.k(), self.seq, seq, &body_b64, &mac).unwrap();
            serde_json::from_slice(&body).unwrap()
        }

        fn reply(&mut self, r: &CtlReply) {
            let msg = seal_ctl_reply(&self.k(), self.seq, r).unwrap();
            self.seq += 1;
            self.send(&msg);
        }

        /// Asserts the client sends nothing more.
        fn expect_eof(&mut self) {
            assert!(self.frame().is_none(), "client sent another frame");
        }
    }

    /// A client connection (after `hello`) and the mock daemon running
    /// `script` (which must answer `hello` first).
    fn with_mock(script: impl FnOnce(&mut Mock) + Send + 'static) -> (Conn, JoinHandle<()>) {
        let (a, b) = UnixStream::pair().unwrap();
        let h = std::thread::spawn(move || script(&mut Mock::new(b)));
        let mut conn = Conn::from_stream(a, timing()).unwrap();
        hello(&mut conn).unwrap();
        (conn, h)
    }

    fn password() -> Zeroizing<Vec<u8>> {
        Zeroizing::new(b"pw".to_vec())
    }

    /// An authenticated session against `script` (run after the handshake).
    fn session(script: impl FnOnce(&mut Mock) + Send + 'static) -> (CtlSession, JoinHandle<()>) {
        let (mut conn, h) = with_mock(move |m| {
            m.handshake();
            script(m);
        });
        let ch = ctl_auth_init(&mut conn).unwrap();
        (
            open_session(conn, &ch, None, password(), timing()).unwrap(),
            h,
        )
    }

    fn code_of<T: std::fmt::Debug>(r: Result<T, ClientError>) -> ErrorCode {
        match r.unwrap_err() {
            ClientError::Pv(e) => e.code,
            other => panic!("expected Pv, got {other:?}"),
        }
    }

    #[test]
    fn session_auth_happy_path_and_ops() {
        let (mut s, h) = session(|m| {
            assert_eq!(m.req(), CtlRequest::Status {});
            m.reply(&CtlReply::Status {
                status: status_info(false),
            });
            assert_eq!(m.req(), CtlRequest::ExtendTtl { ttl_secs: 3600 });
            m.reply(&CtlReply::ExtendTtl {
                ttl_secs: 3000,
                status: status_info(false),
            });
            assert_eq!(m.req(), CtlRequest::AuditTail { n: 500 });
            m.reply(&CtlReply::AuditTail {
                lines: vec!["{\"seq\":1}".into()],
                cut: vec![],
                requested: 500,
                truncated: false,
            });
            assert_eq!(m.req(), CtlRequest::AuditVerify {});
            m.reply(&CtlReply::AuditVerify {
                ok: true,
                files: 1,
                entries: 3,
                checkpoints: 0,
                info: vec![],
                warnings: vec![],
                error: None,
                info_truncated: false,
                warnings_truncated: false,
            });
            assert_eq!(m.seq, 5);
            m.expect_eof();
        });
        assert_eq!(s.status().unwrap(), status_info(false));
        assert_eq!(s.extend_ttl(3600).unwrap(), (3000, status_info(false)));
        assert_eq!(
            s.audit_tail(500).unwrap(),
            CtlClientEvent::AuditTail {
                lines: vec!["{\"seq\":1}".into()],
                cut: vec![],
                requested: 500,
                truncated: false,
            }
        );
        assert!(matches!(
            s.audit_verify().unwrap(),
            CtlClientEvent::AuditVerify {
                ok: true,
                entries: 3,
                ..
            }
        ));
        assert_eq!(s.next_seq, 5);
        assert!(!format!("{s:?}").contains(&hex_lower(&*s.k_sess)));
        drop(s);
        h.join().unwrap();
    }

    #[test]
    fn locked_challenge_refused_before_derivation_in_session_mode() {
        let (mut conn, h) = with_mock(|m| {
            m.challenge(FAST, true);
            // No `ctl_auth_response` ever arrives.
            m.expect_eof();
        });
        let ch = ctl_auth_init(&mut conn).unwrap();
        assert!(ch.locked);
        // Even an unsupported KDF id is never checked: `vault_locked` first.
        let bogus = CtlChallenge { kdf_id: 0x07, ..ch };
        let err = open_session(conn, &bogus, None, password(), timing()).unwrap_err();
        assert_eq!(err, pv(ErrorCode::VaultLocked, "vault is locked"));
        h.join().unwrap();
    }

    #[test]
    fn kdf_pin_mismatch_before_derivation() {
        let (mut conn, h) = with_mock(|m| {
            m.challenge(FAST, false);
            m.expect_eof();
        });
        let ch = ctl_auth_init(&mut conn).unwrap();
        let pin = KdfPin {
            salt: [0; 16],
            kdf_id: FAST,
        };
        let err = open_session(conn, &ch, Some(&pin), password(), timing()).unwrap_err();
        assert_eq!(
            err,
            ClientError::KdfPinMismatch {
                salt: SALT,
                kdf_id: FAST
            }
        );
        h.join().unwrap();
    }

    #[test]
    fn unknown_kdf_id_invalid_request() {
        let (mut conn, h) = with_mock(|m| {
            m.challenge(0x07, false);
            m.expect_eof();
        });
        let ch = ctl_auth_init(&mut conn).unwrap();
        let err = open_session(conn, &ch, None, password(), timing()).unwrap_err();
        assert_eq!(
            err,
            pv(ErrorCode::InvalidRequest, "unsupported kdf id 0x07")
        );
        h.join().unwrap();
    }

    #[test]
    fn server_mac_mismatch_admin_socket_untrusted() {
        let (mut conn, h) = with_mock(|m| {
            m.challenge(FAST, false);
            m.accept(true);
            m.expect_eof();
        });
        let ch = ctl_auth_init(&mut conn).unwrap();
        let err = open_session(conn, &ch, None, password(), timing()).unwrap_err();
        assert_eq!(
            err,
            pv(
                ErrorCode::AdminSocketUntrusted,
                "daemon failed control authentication"
            )
        );
        h.join().unwrap();
    }

    #[test]
    fn unlock_sends_root_after_ctl_unlock_and_verifies_v_mac() {
        let (mut conn, h) = with_mock(|m| {
            m.challenge(FAST, true);
            let nonce_c = m.read_unlock(28800);
            m.unlock_ok(nonce_c, 3600, 3600);
            m.expect_eof();
        });
        let ch = ctl_auth_init(&mut conn).unwrap();
        match unlock_or_session(conn, &ch, None, password(), 28800, timing()).unwrap() {
            UnlockOutcome::Unlocked { ttl_secs, conn } => {
                assert_eq!(ttl_secs, 3600);
                drop(conn);
            }
            other => panic!("expected unlocked, got {other:?}"),
        }
        h.join().unwrap();
    }

    #[test]
    fn unlock_server_mac_over_wrong_ttl_is_admin_socket_untrusted() {
        let (mut conn, h) = with_mock(|m| {
            m.challenge(FAST, true);
            let nonce_c = m.read_unlock(28800);
            m.unlock_ok(nonce_c, 3600, 28800);
            m.expect_eof();
        });
        let ch = ctl_auth_init(&mut conn).unwrap();
        let err = unlock_or_session(conn, &ch, None, password(), 28800, timing()).unwrap_err();
        assert_eq!(
            err,
            pv(
                ErrorCode::AdminSocketUntrusted,
                "daemon failed unlock authentication; the vault may be unlocked"
            )
        );
        h.join().unwrap();
    }

    #[test]
    fn unlock_on_unlocked_challenge_uses_session_and_never_sends_root() {
        let (mut conn, h) = with_mock(|m| {
            m.challenge(FAST, false);
            // `accept` / `req` assert every frame is `Control`.
            m.accept(false);
            assert_eq!(m.req(), CtlRequest::Status {});
            m.reply(&CtlReply::Status {
                status: status_info(false),
            });
            m.expect_eof();
        });
        let ch = ctl_auth_init(&mut conn).unwrap();
        match unlock_or_session(conn, &ch, None, password(), 28800, timing()).unwrap() {
            UnlockOutcome::AlreadyUnlocked { session, status } => {
                assert_eq!(status, status_info(false));
                assert_eq!(session.next_seq, 2);
                drop(session);
            }
            other => panic!("expected already_unlocked, got {other:?}"),
        }
        h.join().unwrap();
    }

    #[test]
    fn pre_p1_unknown_variant_is_daemon_stale_binary() {
        let (mut conn, h) = with_mock(|m| {
            m.hello();
            assert!(matches!(m.recv(), ClientMsg::CtlAuthInit));
            m.send(&DaemonMsg::Error {
                code: ErrorCode::ProtocolViolation,
                message: "invalid control message: unknown variant `ctl_auth_init`, expected one of `hello`, `status`".into(),
            });
        });
        let err = ctl_auth_init(&mut conn).unwrap_err();
        assert_eq!(
            err,
            pv(ErrorCode::DaemonStaleBinary, CTL_STALE_DAEMON_MESSAGE)
        );
        drop(conn);
        h.join().unwrap();

        // Any other pre-auth error keeps its code.
        let (mut conn, h) = with_mock(|m| {
            m.hello();
            assert!(matches!(m.recv(), ClientMsg::CtlAuthInit));
            m.send(&DaemonMsg::Error {
                code: ErrorCode::ProtocolViolation,
                message: "already authenticated".into(),
            });
        });
        assert_eq!(
            code_of(ctl_auth_init(&mut conn)),
            ErrorCode::ProtocolViolation
        );
        drop(conn);
        h.join().unwrap();
    }

    #[test]
    fn reply_seq_or_mac_tamper_protocol_violation() {
        // A reply with the wrong seq.
        let (mut s, h) = session(|m| {
            assert_eq!(m.req(), CtlRequest::Ping {});
            let msg = seal_ctl_reply(&m.k(), m.seq + 1, &CtlReply::Pong {}).unwrap();
            m.send(&msg);
        });
        assert_eq!(code_of(s.ping()), ErrorCode::ProtocolViolation);
        drop(s);
        h.join().unwrap();

        // A reply with a flipped MAC byte.
        let (mut s, h) = session(|m| {
            assert_eq!(m.req(), CtlRequest::Ping {});
            let DaemonMsg::CtlReply { seq, body_b64, mac } =
                seal_ctl_reply(&m.k(), m.seq, &CtlReply::Pong {}).unwrap()
            else {
                panic!("not a reply");
            };
            let mut bad = hex_decode::<32>(&mac).unwrap();
            bad[5] ^= 0x40;
            m.send(&DaemonMsg::CtlReply {
                seq,
                body_b64,
                mac: hex_lower(&bad),
            });
        });
        assert_eq!(code_of(s.ping()), ErrorCode::ProtocolViolation);
        drop(s);
        h.join().unwrap();

        // A valid reply of the wrong op.
        let (mut s, h) = session(|m| {
            assert_eq!(m.req(), CtlRequest::Status {});
            m.reply(&CtlReply::Pong {});
        });
        assert_eq!(
            s.status().unwrap_err(),
            protocol_error("unexpected reply to control status")
        );
        drop(s);
        h.join().unwrap();
    }

    #[test]
    fn plain_error_in_session_is_unauthenticated() {
        let (mut s, h) = session(|m| {
            assert_eq!(m.req(), CtlRequest::Ping {});
            m.send(&DaemonMsg::Error {
                code: ErrorCode::ProtocolViolation,
                message: "control mac mismatch".into(),
            });
        });
        let err = s.ping().unwrap_err();
        assert_eq!(
            ctl_error_event(&err),
            CtlClientEvent::error(
                "protocol_violation",
                "connection error (unauthenticated): control mac mismatch"
            )
        );
        drop(s);
        h.join().unwrap();
    }

    #[test]
    fn macd_error_reply_keeps_daemon_code() {
        let (mut s, h) = session(|m| {
            assert_eq!(m.req(), CtlRequest::Status {});
            m.reply(&CtlReply::Error {
                code: ErrorCode::VaultLocked,
                message: "vault was locked since this session started".into(),
            });
        });
        assert_eq!(
            s.status().unwrap_err(),
            pv(
                ErrorCode::VaultLocked,
                "vault was locked since this session started"
            )
        );
        drop(s);
        h.join().unwrap();
    }

    #[test]
    fn ctl_error_event_shapes_match_fixture() {
        let lines: Vec<&str> = FIXTURE.lines().collect();
        let cases = [
            (
                ClientError::KdfPinMismatch {
                    salt: FIXTURE_PIN_SALT,
                    kdf_id: 1,
                },
                lines[33],
            ),
            (
                ClientError::EkPinMismatch {
                    ek_fingerprint: FIXTURE_EK_FP,
                },
                lines[34],
            ),
            (
                ClientError::RateLimited {
                    retry_after_secs: 30,
                },
                lines[35],
            ),
            (
                pv(
                    ErrorCode::WrongPasswordOrTampered,
                    "wrong password or tampered vault",
                ),
                lines[36],
            ),
            (ClientError::SessionExpired, lines[37]),
        ];
        for (err, line) in cases {
            assert_eq!(ctl_event_line(&ctl_error_event(&err)), format!("{line}\n"));
        }
    }

    #[test]
    fn plain_lock_and_status() {
        let (mut conn, h) = with_mock(|m| {
            m.hello();
            assert!(matches!(m.recv(), ClientMsg::Lock));
            m.send(&DaemonMsg::Ok);
            assert!(matches!(m.recv(), ClientMsg::Status));
            m.send(&DaemonMsg::StatusReply(status_info(true)));
            assert!(matches!(m.recv(), ClientMsg::Lock));
            m.send(&DaemonMsg::Error {
                code: ErrorCode::AuditUnavailable,
                message: "audit log unavailable".into(),
            });
            m.expect_eof();
        });
        plain_lock(&mut conn).unwrap();
        assert_eq!(plain_status(&mut conn).unwrap(), status_info(true));
        assert_eq!(code_of(plain_lock(&mut conn)), ErrorCode::AuditUnavailable);
        drop(conn);
        h.join().unwrap();
    }

    // ---- Coordinator. ----

    /// Runs the coordinator against `script` with stdin `lines`; returns the
    /// exit code, the events and the relay modes `connect` was called with.
    fn coordinate_lines(
        lines: &str,
        script: impl FnOnce(&mut Mock) + Send + 'static,
    ) -> (u8, Vec<serde_json::Value>, Vec<RelayMode>) {
        let (a, b) = UnixStream::pair().unwrap();
        let h = std::thread::spawn(move || script(&mut Mock::new(b)));
        let mut out = Vec::new();
        let mut stream = Some(a);
        let mut modes = Vec::new();
        let code = coordinate_ctl(
            |mode| {
                modes.push(mode);
                let mut c = Conn::from_stream(stream.take().expect("one connect"), timing())?;
                hello(&mut c)?;
                Ok(c)
            },
            None,
            None,
            timing(),
            std::io::Cursor::new(lines.as_bytes().to_vec()),
            &mut out,
        );
        // An unused connection must close too, or the mock never sees EOF.
        drop(stream);
        h.join().unwrap();
        let events = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        (code, events, modes)
    }

    fn init_pw() -> String {
        format!(
            "{{\"cmd\":\"init\",\"password_hex\":\"{}\"}}\n",
            hex_lower(b"pw")
        )
    }

    fn unlock_line(ttl: u64) -> String {
        format!(
            "{{\"cmd\":\"unlock\",\"password_hex\":\"{}\",\"ttl_secs\":{ttl}}}\n",
            hex_lower(b"pw")
        )
    }

    fn kinds(events: &[serde_json::Value]) -> Vec<&str> {
        events
            .iter()
            .map(|e| e["event"].as_str().unwrap())
            .collect()
    }

    fn error_json(message: &str) -> serde_json::Value {
        serde_json::json!({"event":"error","code":"invalid_request","message":message})
    }

    #[test]
    fn coordinator_first_command_must_be_init_or_unlock() {
        let (code, events, modes) = coordinate_lines("{\"cmd\":\"status\"}\n", |m| m.expect_eof());
        assert_eq!(code, 1);
        assert_eq!(events, [error_json(FIRST_COMMAND_MUST_BE_INIT_OR_UNLOCK)]);
        assert!(modes.is_empty());
    }

    #[test]
    fn coordinator_command_outside_mode_invalid_request() {
        let lines = "{\"cmd\":\"init\"}\n{\"cmd\":\"extend_ttl\",\"ttl_secs\":60}\n";
        let (code, events, modes) = coordinate_lines(lines, |m| {
            m.hello();
            m.expect_eof();
        });
        assert_eq!(code, 1);
        assert_eq!(modes, [RelayMode::ControlOnly]);
        assert_eq!(
            events[0],
            serde_json::json!({"event":"ready","auth":"none"})
        );
        assert_eq!(events[1], error_json(COMMAND_NOT_ALLOWED));

        let lines = format!("{}{{\"cmd\":\"lock\"}}\n", init_pw());
        let (code, events, modes) = coordinate_lines(&lines, |m| {
            m.handshake();
            m.expect_eof();
        });
        assert_eq!(code, 1);
        assert_eq!(modes, [RelayMode::Strict]);
        assert_eq!(kinds(&events), ["kdf", "ready", "error"]);
        assert_eq!(events[1]["auth"], "session");
        assert_eq!(events[0]["locked"], false);
        assert_eq!(events[2], error_json(COMMAND_NOT_ALLOWED));
    }

    #[test]
    fn coordinator_eof_exits_0() {
        let (code, events, modes) = coordinate_lines("", |m| m.expect_eof());
        assert_eq!((code, events.len(), modes.len()), (0, 0, 0));

        let (code, events, _) = coordinate_lines("{\"cmd\":\"init\"}\n", |m| {
            m.hello();
            m.expect_eof();
        });
        assert_eq!(code, 0);
        assert_eq!(kinds(&events), ["ready"]);

        let (code, events, _) = coordinate_lines(&init_pw(), |m| {
            m.handshake();
            m.expect_eof();
        });
        assert_eq!(code, 0);
        assert_eq!(kinds(&events), ["kdf", "ready"]);
    }

    #[test]
    fn coordinator_rejects_out_of_range_ttl_and_n() {
        let (code, events, modes) = coordinate_lines(&unlock_line(0), |m| m.expect_eof());
        assert_eq!(code, 1);
        assert!(modes.is_empty());
        assert_eq!(events, [error_json("ttl_secs must be at least 1")]);

        for (line, message) in [
            (
                "{\"cmd\":\"extend_ttl\",\"ttl_secs\":0}",
                "ttl_secs must be at least 1",
            ),
            ("{\"cmd\":\"audit_tail\",\"n\":0}", "n must be in 1..=2000"),
            (
                "{\"cmd\":\"audit_tail\",\"n\":2001}",
                "n must be in 1..=2000",
            ),
        ] {
            let lines = format!("{}{line}\n", init_pw());
            let (code, events, _) = coordinate_lines(&lines, |m| {
                m.handshake();
                // Nothing is sent for the rejected command.
                m.expect_eof();
            });
            assert_eq!(code, 1, "{line}");
            assert_eq!(events.last().unwrap(), &error_json(message), "{line}");
        }
    }

    #[test]
    fn coordinator_lock_then_status_failure_emits_locked_null() {
        let (code, events, _) = coordinate_lines("{\"cmd\":\"init\"}\n{\"cmd\":\"lock\"}\n", |m| {
            m.hello();
            assert!(matches!(m.recv(), ClientMsg::Lock));
            m.send(&DaemonMsg::Ok);
            // Closing now fails the follow-up `status`.
        });
        assert_eq!(code, 0);
        assert_eq!(kinds(&events), ["ready", "locked"]);
        assert_eq!(
            events[1],
            serde_json::json!({"event":"locked","status":null})
        );
    }

    #[test]
    fn coordinator_unlock_status_failure_emits_unlocked_null() {
        let (code, events, modes) = coordinate_lines(&unlock_line(28800), |m| {
            m.challenge(FAST, true);
            let nonce_c = m.read_unlock(28800);
            m.unlock_ok(nonce_c, 3600, 3600);
            // Closing now fails the follow-up `status`.
        });
        assert_eq!(code, 0);
        assert_eq!(modes, [RelayMode::Strict]);
        assert_eq!(kinds(&events), ["kdf", "unlocked"]);
        assert_eq!(events[0]["locked"], true);
        assert_eq!(
            events[1],
            serde_json::json!({"event":"unlocked","ttl_secs":3600,"status":null})
        );
    }
}
