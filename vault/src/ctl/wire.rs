//! Control-session wire contracts shared by `pvaultd` and
//! `pvault ctl-client`.
//!
//! Authentication reuses `K_auth` with its own `PNAVCTRL-*` domain prefixes
//! (never the admin `PNAVAUTH-*` or policy-edit `PNAVPEDT-*` ones). After
//! authentication every request and reply carries `seq`, a standard padded
//! Base64 `body_b64` of UTF-8 JSON and a `K_sess` MAC over
//! `prefix || u64_be(seq) || body_bytes`, verified over the decoded bytes
//! **before** they are parsed as JSON (the policy-edit framing rules).

use std::fmt;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::ipc::proto::{ClientMsg, DaemonMsg, InboxStatusView, StatusInfo};
use crate::policy_edit::wire::{keyed, open_body};
use crate::{hex_decode, hex_lower, ErrorCode, PvError, PvResult};

/// Domain prefix of the control-session client authentication MAC.
pub const CTL_CLIENT_PREFIX: &[u8] = b"PNAVCTRL-C\x01";
/// Domain prefix of the control-session server authentication MAC.
pub const CTL_SERVER_PREFIX: &[u8] = b"PNAVCTRL-S\x01";
/// Domain prefix of the per-session key `K_sess`.
pub const CTL_SESSION_PREFIX: &[u8] = b"PNAVCTRL-K\x01";
/// Domain prefix of a request MAC (client → daemon).
pub const CTL_REQUEST_PREFIX: &[u8] = b"PNAVCTRL-Q\x01";
/// Domain prefix of a reply MAC (daemon → client).
pub const CTL_REPLY_PREFIX: &[u8] = b"PNAVCTRL-R\x01";
/// Domain prefix of the `ctl_unlock` client MAC (binds the requested TTL).
pub const CTL_UNLOCK_CLIENT_PREFIX: &[u8] = b"PNAVCTRL-U\x01";
/// Domain prefix of the `ctl_unlock_ok` server MAC (binds the clamped TTL).
pub const CTL_UNLOCK_SERVER_PREFIX: &[u8] = b"PNAVCTRL-V\x01";

/// Maximum `n` of an `audit_tail` op.
pub const CTL_MAX_AUDIT_TAIL: usize = 2000;
/// Raw bytes kept per `audit_tail` line (cut on a char boundary).
pub const CTL_AUDIT_LINE_MAX: usize = 65_536;
/// Budget for the sum of `serde_json::to_string(line).len() + 1` over the
/// lines of one `audit_tail` reply.
pub const CTL_AUDIT_LINES_BUDGET: usize = 655_360;
/// Maximum entries in each of `audit_verify`'s `info` / `warnings`.
pub const CTL_VERIFY_LIST_MAX: usize = 64;
/// Maximum bytes of one `audit_verify` `info` / `warnings` entry.
pub const CTL_VERIFY_ITEM_MAX: usize = 512;
/// Maximum bytes of `audit_verify`'s `error`.
pub const CTL_VERIFY_ERROR_MAX: usize = 4096;
/// Maximum secrets returned by one `secret_list` reply.
pub const CTL_MAX_SECRETS_LIST: usize = 4096;
/// Maximum Base64 length of `sealed_b64` (`ceil(MAX_CTL_SEAL_LEN / 3) * 4`).
pub const MAX_SEALED_B64_LEN: usize = 95_576;
/// Key-derivation context for [`secret_change_tag`]'s subkey (derived from
/// `audit_mac_key`, distinct from direct audit MAC usage).
pub const SECRET_TAG_CTX: &str = "pentimento.app.agent-vault.v1.secret-tag";
/// Domain prefix of [`secret_change_tag`] (9 bytes, distinct from `AUDIT_MAC_PREFIX`).
pub const SECRET_TAG_PREFIX: &[u8] = b"PNAVSTAG\x01";

/// Expected ML-KEM-1024 `vault.pub` fingerprint (`--ek-pin`: 32 lowercase hex).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EkPin(pub [u8; 16]);

impl fmt::Display for EkPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex_lower(&self.0))
    }
}

/// Parses `<32 lowercase hex>` into an [`EkPin`]; rejects uppercase or wrong length.
pub fn parse_ek_pin(s: &str) -> PvResult<EkPin> {
    if s.len() != 32 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(PvError::new(
            ErrorCode::Usage,
            "ek-pin must be 32 lowercase hex characters",
        ));
    }
    let bytes = hex_decode::<16>(s).map_err(|_| {
        PvError::new(
            ErrorCode::Usage,
            "ek-pin must be 32 lowercase hex characters",
        )
    })?;
    Ok(EkPin(bytes))
}

/// Deterministic 8-lowercase-hex change tag for `(name, value)` keyed with a
/// subkey derived from `audit_mac_key` (zero plaintext characters exposed, no
/// offline brute-force oracle without `audit_mac_key`).
pub fn secret_change_tag(audit_mac_key: &[u8; 32], name: &str, value: &[u8]) -> String {
    let k_tag = Zeroizing::new(blake3::derive_key(SECRET_TAG_CTX, audit_mac_key));
    let mut h = blake3::Hasher::new_keyed(&k_tag);
    h.update(SECRET_TAG_PREFIX);
    h.update(&[u8::try_from(name.len()).unwrap_or(u8::MAX)]);
    h.update(name.as_bytes());
    h.update(value);
    hex_lower(&h.finalize().as_bytes()[..4])
}

/// `keyed(K_auth, "PNAVCTRL-C\x01" || nonce_s || nonce_c)`.
pub fn ctl_client_mac(k_auth: &[u8; 32], nonce_s: &[u8; 32], nonce_c: &[u8; 32]) -> [u8; 32] {
    keyed(k_auth, &[CTL_CLIENT_PREFIX, nonce_s, nonce_c])
}

/// `keyed(K_auth, "PNAVCTRL-S\x01" || nonce_s || nonce_c)`.
pub fn ctl_server_mac(k_auth: &[u8; 32], nonce_s: &[u8; 32], nonce_c: &[u8; 32]) -> [u8; 32] {
    keyed(k_auth, &[CTL_SERVER_PREFIX, nonce_s, nonce_c])
}

/// `K_sess = keyed(K_auth, "PNAVCTRL-K\x01" || nonce_s || nonce_c)`.
pub fn ctl_session_key(
    k_auth: &[u8; 32],
    nonce_s: &[u8; 32],
    nonce_c: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(keyed(k_auth, &[CTL_SESSION_PREFIX, nonce_s, nonce_c]))
}

/// `keyed(K_sess, "PNAVCTRL-Q\x01" || u64_be(seq) || body)`.
pub fn ctl_request_mac(k_sess: &[u8; 32], seq: u64, body: &[u8]) -> [u8; 32] {
    keyed(k_sess, &[CTL_REQUEST_PREFIX, &seq.to_be_bytes(), body])
}

/// `keyed(K_sess, "PNAVCTRL-R\x01" || u64_be(seq) || body)`.
pub fn ctl_reply_mac(k_sess: &[u8; 32], seq: u64, body: &[u8]) -> [u8; 32] {
    keyed(k_sess, &[CTL_REPLY_PREFIX, &seq.to_be_bytes(), body])
}

/// `keyed(K_auth, "PNAVCTRL-U\x01" || nonce_s || nonce_c || u64_be(ttl_secs))`.
pub fn ctl_unlock_client_mac(
    k_auth: &[u8; 32],
    nonce_s: &[u8; 32],
    nonce_c: &[u8; 32],
    ttl_secs: u64,
) -> [u8; 32] {
    keyed(
        k_auth,
        &[
            CTL_UNLOCK_CLIENT_PREFIX,
            nonce_s,
            nonce_c,
            &ttl_secs.to_be_bytes(),
        ],
    )
}

/// `keyed(K_auth, "PNAVCTRL-V\x01" || nonce_s || nonce_c || u64_be(clamped_ttl_secs))`.
pub fn ctl_unlock_server_mac(
    k_auth: &[u8; 32],
    nonce_s: &[u8; 32],
    nonce_c: &[u8; 32],
    clamped_ttl_secs: u64,
) -> [u8; 32] {
    keyed(
        k_auth,
        &[
            CTL_UNLOCK_SERVER_PREFIX,
            nonce_s,
            nonce_c,
            &clamped_ttl_secs.to_be_bytes(),
        ],
    )
}

/// Direct-write mode for `CtlRequest::SecretPut`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretPutMode {
    Create,
    Rotate,
}

impl SecretPutMode {
    /// Wire `mode_byte` bound in the `PNAI` v2 prefix AAD.
    pub const fn as_seal_byte(self) -> u8 {
        match self {
            SecretPutMode::Create => crate::vault::inbox::CTL_SEAL_MODE_CREATE,
            SecretPutMode::Rotate => crate::vault::inbox::CTL_SEAL_MODE_ROTATE,
        }
    }
}

/// Write-only secret metadata returned by `secret_list` / `secret_put`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CtlSecretMeta {
    pub name: String,
    pub created_unix: u64,
    pub updated_unix: u64,
    pub rotations: u32,
    pub multiline: bool,
    pub tag: String,
    pub referenced_by_tools: Vec<String>,
}

/// Strict control-session inbox entry view (includes overwrite revision info).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CtlInboxEntryView {
    pub id: String,
    pub digest: String,
    pub status: InboxStatusView,
    pub name: Option<String>,
    pub value_len: Option<u32>,
    pub created_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub existing_updated_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub existing_rotations: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub existing_tag: Option<String>,
    pub older_than_existing: bool,
}

/// Expected destination state bound when accepting an inbox entry over `ctl`.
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

/// Strict control-session inbox accept entry, pinned by `(id, digest)` and
/// destination state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CtlInboxAcceptEntry {
    pub id: String,
    pub digest: String,
    pub expected_dest: CtlInboxDestExpectation,
}

/// A control request body (`{"op": …}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum CtlRequest {
    Ping {},
    Status {},
    ExtendTtl {
        ttl_secs: u64,
    },
    AuditTail {
        n: usize,
    },
    AuditVerify {},
    SecretList {},
    SecretPut {
        sealed_b64: String,
        mode: SecretPutMode,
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
}

/// A control reply body (`{"op": …}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum CtlReply {
    Pong {},
    Status {
        status: StatusInfo,
    },
    ExtendTtl {
        ttl_secs: u64,
        status: StatusInfo,
    },
    AuditTail {
        lines: Vec<String>,
        cut: Vec<usize>,
        requested: usize,
        truncated: bool,
    },
    AuditVerify {
        ok: bool,
        files: usize,
        entries: u64,
        checkpoints: u64,
        info: Vec<String>,
        warnings: Vec<String>,
        error: Option<String>,
        info_truncated: bool,
        warnings_truncated: bool,
    },
    SecretList {
        secrets: Vec<CtlSecretMeta>,
        truncated: bool,
        ek_fingerprint: String,
        vault_pub_armored: String,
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
    Error {
        code: ErrorCode,
        message: String,
    },
}

fn to_json<T: Serialize>(value: &T) -> PvResult<Vec<u8>> {
    serde_json::to_vec(value).map_err(|e| {
        PvError::new(
            ErrorCode::ProtocolError,
            format!("cannot encode control body: {e}"),
        )
    })
}

/// Serializes `req` and wraps it as a MAC'd `ctl` message.
pub fn seal_ctl_request(k_sess: &[u8; 32], seq: u64, req: &CtlRequest) -> PvResult<ClientMsg> {
    let body = Zeroizing::new(to_json(req)?);
    Ok(ClientMsg::Ctl {
        seq,
        body_b64: BASE64_STANDARD.encode(body.as_slice()),
        mac: hex_lower(&ctl_request_mac(k_sess, seq, &body)),
    })
}

/// Verifies a `ctl` request and returns its body bytes (not parsed).
///
/// A wrong `seq`, bad Base64, an oversized or non-UTF-8 body or a MAC
/// mismatch is `protocol_violation`.
pub fn open_ctl_request(
    k_sess: &[u8; 32],
    expected_seq: u64,
    seq: u64,
    body_b64: &str,
    mac_hex: &str,
) -> PvResult<Zeroizing<Vec<u8>>> {
    open_body(
        "control",
        k_sess,
        ctl_request_mac,
        expected_seq,
        seq,
        body_b64,
        mac_hex,
    )
}

/// Serializes `reply` and wraps it as a MAC'd `ctl_reply` message.
pub fn seal_ctl_reply(k_sess: &[u8; 32], seq: u64, reply: &CtlReply) -> PvResult<DaemonMsg> {
    let body = Zeroizing::new(to_json(reply)?);
    Ok(DaemonMsg::CtlReply {
        seq,
        body_b64: BASE64_STANDARD.encode(body.as_slice()),
        mac: hex_lower(&ctl_reply_mac(k_sess, seq, &body)),
    })
}

/// Verifies a `ctl_reply` and parses its body.
///
/// Framing and MAC failures are `protocol_violation`; malformed JSON behind a
/// valid MAC is `protocol_error`.
pub fn open_ctl_reply(
    k_sess: &[u8; 32],
    expected_seq: u64,
    seq: u64,
    body_b64: &str,
    mac_hex: &str,
) -> PvResult<CtlReply> {
    let body = open_body(
        "control",
        k_sess,
        ctl_reply_mac,
        expected_seq,
        seq,
        body_b64,
        mac_hex,
    )?;
    serde_json::from_slice(&body).map_err(|e| {
        PvError::new(
            ErrorCode::ProtocolError,
            format!("malformed control reply: {e}"),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex_decode;
    use crate::ipc::frame::MAX_FRAME_LEN;
    use crate::policy_edit::wire::{
        PE_CLIENT_PREFIX, PE_REPLY_PREFIX, PE_REQUEST_PREFIX, PE_SERVER_PREFIX, PE_SESSION_PREFIX,
    };
    use crate::vault::format::{AUTH_C_PREFIX, AUTH_S_PREFIX};
    use crate::vault::store::MlockState;

    const K_AUTH: [u8; 32] = [1; 32];
    const NONCE_S: [u8; 32] = [2; 32];
    const NONCE_C: [u8; 32] = [3; 32];
    const SEQ: u64 = 7;
    const BODY: &[u8] = b"{}";
    const TTL: u64 = 3600;
    const FINGERPRINT: &str = "1A2B-3C4D-5E6F-7081-92A3-B4C5-D6E7-F809";

    const ALL_PREFIXES: [&[u8]; 7] = [
        CTL_CLIENT_PREFIX,
        CTL_SERVER_PREFIX,
        CTL_SESSION_PREFIX,
        CTL_REQUEST_PREFIX,
        CTL_REPLY_PREFIX,
        CTL_UNLOCK_CLIENT_PREFIX,
        CTL_UNLOCK_SERVER_PREFIX,
    ];

    fn cat(parts: &[&[u8]]) -> Vec<u8> {
        parts.concat()
    }

    fn message<T: std::fmt::Debug>(r: PvResult<T>) -> (ErrorCode, String) {
        let e = r.unwrap_err();
        (e.code, e.message)
    }

    fn violation(message: &str) -> (ErrorCode, String) {
        (ErrorCode::ProtocolViolation, message.to_owned())
    }

    fn status_info() -> StatusInfo {
        StatusInfo {
            locked: false,
            ttl_remaining_secs: Some(27612),
            mlock: MlockState::Locked,
            pending_approvals: 1,
            kdf_id: Some(2),
            weak_password: Some(false),
            signer_fingerprint: Some(FINGERPRINT.into()),
            generation: Some(42),
            daemon_pid: 4242,
            session_ttl_cap_secs: Some(86400),
        }
    }

    fn all_requests() -> Vec<CtlRequest> {
        vec![
            CtlRequest::Ping {},
            CtlRequest::Status {},
            CtlRequest::ExtendTtl { ttl_secs: 3600 },
            CtlRequest::AuditTail { n: 500 },
            CtlRequest::AuditVerify {},
        ]
    }

    fn all_replies() -> Vec<CtlReply> {
        vec![
            CtlReply::Pong {},
            CtlReply::Status {
                status: status_info(),
            },
            CtlReply::ExtendTtl {
                ttl_secs: 3600,
                status: status_info(),
            },
            CtlReply::AuditTail {
                lines: vec![r#"{"seq":1201,"ts":"2026-12-11T09:14:02Z"}"#.into()],
                cut: vec![0],
                requested: 500,
                truncated: true,
            },
            CtlReply::AuditVerify {
                ok: false,
                files: 2,
                entries: 12345,
                checkpoints: 41,
                info: vec!["i".into()],
                warnings: vec!["w".into()],
                error: Some("broken chain".into()),
                info_truncated: true,
                warnings_truncated: false,
            },
            CtlReply::Error {
                code: ErrorCode::VaultLocked,
                message: "vault was locked since this session started".into(),
            },
        ]
    }

    #[test]
    fn ctl_mac_known_answer_vectors() {
        let k_sess = *ctl_session_key(&K_AUTH, &NONCE_S, &NONCE_C);
        let seq = SEQ.to_be_bytes();
        let ttl = TTL.to_be_bytes();
        let cases = [
            (
                ctl_client_mac(&K_AUTH, &NONCE_S, &NONCE_C),
                &K_AUTH,
                cat(&[CTL_CLIENT_PREFIX, &NONCE_S, &NONCE_C]),
            ),
            (
                ctl_server_mac(&K_AUTH, &NONCE_S, &NONCE_C),
                &K_AUTH,
                cat(&[CTL_SERVER_PREFIX, &NONCE_S, &NONCE_C]),
            ),
            (
                k_sess,
                &K_AUTH,
                cat(&[CTL_SESSION_PREFIX, &NONCE_S, &NONCE_C]),
            ),
            (
                ctl_request_mac(&k_sess, SEQ, BODY),
                &k_sess,
                cat(&[CTL_REQUEST_PREFIX, &seq, BODY]),
            ),
            (
                ctl_reply_mac(&k_sess, SEQ, BODY),
                &k_sess,
                cat(&[CTL_REPLY_PREFIX, &seq, BODY]),
            ),
            (
                ctl_unlock_client_mac(&K_AUTH, &NONCE_S, &NONCE_C, TTL),
                &K_AUTH,
                cat(&[CTL_UNLOCK_CLIENT_PREFIX, &NONCE_S, &NONCE_C, &ttl]),
            ),
            (
                ctl_unlock_server_mac(&K_AUTH, &NONCE_S, &NONCE_C, TTL),
                &K_AUTH,
                cat(&[CTL_UNLOCK_SERVER_PREFIX, &NONCE_S, &NONCE_C, &ttl]),
            ),
        ];
        for (got, key, input) in cases {
            assert_eq!(got, *blake3::keyed_hash(key, &input).as_bytes());
        }
    }

    #[test]
    fn ctl_prefixes_distinct_and_terminated() {
        let others: [&[u8]; 7] = [
            AUTH_C_PREFIX,
            AUTH_S_PREFIX,
            PE_CLIENT_PREFIX,
            PE_SERVER_PREFIX,
            PE_SESSION_PREFIX,
            PE_REQUEST_PREFIX,
            PE_REPLY_PREFIX,
        ];
        for (i, a) in ALL_PREFIXES.iter().enumerate() {
            assert_eq!(a.len(), 11, "{a:?}");
            assert_eq!(a.last(), Some(&0x01), "{a:?}");
            assert!(a.starts_with(b"PNAVCTRL-"), "{a:?}");
            for b in &ALL_PREFIXES[i + 1..] {
                assert_ne!(a, b);
            }
            for b in &others {
                assert_ne!(a, b);
            }
        }
    }

    #[test]
    fn unlock_macs_bind_ttl() {
        let u = ctl_unlock_client_mac(&K_AUTH, &NONCE_S, &NONCE_C, TTL);
        assert_ne!(
            u,
            ctl_unlock_client_mac(&K_AUTH, &NONCE_S, &NONCE_C, TTL + 1)
        );
        assert_ne!(u, ctl_unlock_server_mac(&K_AUTH, &NONCE_S, &NONCE_C, TTL));
        assert_ne!(u, ctl_client_mac(&K_AUTH, &NONCE_S, &NONCE_C));
        let v = ctl_unlock_server_mac(&K_AUTH, &NONCE_S, &NONCE_C, TTL);
        assert_ne!(
            v,
            ctl_unlock_server_mac(&K_AUTH, &NONCE_S, &NONCE_C, TTL + 1)
        );
        assert_ne!(v, ctl_server_mac(&K_AUTH, &NONCE_S, &NONCE_C));
    }

    #[test]
    fn ctl_seal_open_round_trip_and_rejections() {
        let k = *ctl_session_key(&K_AUTH, &NONCE_S, &NONCE_C);
        for (i, req) in all_requests().into_iter().enumerate() {
            let seq = i as u64 + 1;
            let ClientMsg::Ctl {
                seq: got_seq,
                body_b64,
                mac,
            } = seal_ctl_request(&k, seq, &req).unwrap()
            else {
                panic!("not a ctl message");
            };
            assert_eq!(got_seq, seq);
            let body = open_ctl_request(&k, seq, got_seq, &body_b64, &mac).unwrap();
            assert_eq!(serde_json::from_slice::<CtlRequest>(&body).unwrap(), req);
        }
        for (i, reply) in all_replies().into_iter().enumerate() {
            let seq = i as u64 + 1;
            let DaemonMsg::CtlReply {
                seq: got_seq,
                body_b64,
                mac,
            } = seal_ctl_reply(&k, seq, &reply).unwrap()
            else {
                panic!("not a ctl_reply message");
            };
            assert_eq!(got_seq, seq);
            assert_eq!(
                open_ctl_reply(&k, seq, got_seq, &body_b64, &mac).unwrap(),
                reply
            );
        }

        let ClientMsg::Ctl { seq, body_b64, mac } =
            seal_ctl_request(&k, 3, &CtlRequest::Status {}).unwrap()
        else {
            panic!("not a ctl message");
        };
        // Wrong seq (replay / skip).
        for expected in [2, 4] {
            assert_eq!(
                message(open_ctl_request(&k, expected, seq, &body_b64, &mac)),
                violation("unexpected control seq")
            );
        }
        // Malformed MAC hex.
        assert_eq!(
            message(open_ctl_request(&k, 3, seq, &body_b64, "zz")),
            violation("malformed control mac")
        );
        // Bad Base64.
        assert_eq!(
            message(open_ctl_request(&k, 3, seq, "!!!!", &mac)),
            violation("control body is not valid Base64")
        );
        // Oversized body.
        let big = vec![b'a'; MAX_FRAME_LEN + 1];
        assert_eq!(
            message(open_ctl_request(
                &k,
                3,
                3,
                &BASE64_STANDARD.encode(&big),
                &hex_lower(&ctl_request_mac(&k, 3, &big)),
            )),
            violation("control body too large")
        );
        // Non-UTF-8 body, even under a valid MAC.
        let raw = [0xff, 0xfe, b'{'];
        assert_eq!(
            message(open_ctl_request(
                &k,
                3,
                3,
                &BASE64_STANDARD.encode(raw),
                &hex_lower(&ctl_request_mac(&k, 3, &raw)),
            )),
            violation("control body is not UTF-8")
        );
        // Flipped MAC byte.
        let mut bad = hex_decode::<32>(&mac).unwrap();
        bad[0] ^= 1;
        assert_eq!(
            message(open_ctl_request(&k, 3, seq, &body_b64, &hex_lower(&bad))),
            violation("control mac mismatch")
        );
        // A request MAC is not a reply MAC.
        assert_eq!(
            message(open_ctl_reply(&k, 3, seq, &body_b64, &mac)),
            violation("control mac mismatch")
        );
        // Policy-edit MACs never open as control MACs.
        let pe_mac = hex_lower(&crate::policy_edit::wire::request_mac(
            &k,
            3,
            br#"{"op":"status"}"#,
        ));
        assert_eq!(
            message(open_ctl_request(
                &k,
                3,
                3,
                &BASE64_STANDARD.encode(br#"{"op":"status"}"#),
                &pe_mac,
            )),
            violation("control mac mismatch")
        );
        // open_ctl_request does not parse JSON; open_ctl_reply does.
        let junk = br#"{"op":"frobnicate"}"#;
        let opened = open_ctl_request(
            &k,
            5,
            5,
            &BASE64_STANDARD.encode(junk),
            &hex_lower(&ctl_request_mac(&k, 5, junk)),
        )
        .unwrap();
        assert_eq!(opened.as_slice(), junk);
        let (code, msg) = message(open_ctl_reply(
            &k,
            5,
            5,
            &BASE64_STANDARD.encode(junk),
            &hex_lower(&ctl_reply_mac(&k, 5, junk)),
        ));
        assert_eq!(code, ErrorCode::ProtocolError);
        assert!(msg.starts_with("malformed control reply: "), "{msg}");
    }

    #[test]
    fn ctl_request_deny_unknown_fields() {
        for bad in [
            r#"{"op":"status","x":1}"#,
            r#"{"op":"nope"}"#,
            r#"{"op":"ping","x":1}"#,
            r#"{"op":"audit_verify","x":1}"#,
            r#"{"op":"extend_ttl"}"#,
            r#"{"op":"extend_ttl","ttl_secs":1,"x":1}"#,
            r#"{"op":"audit_tail","n":-1}"#,
            r#"{"op":"Status"}"#,
            r#"{}"#,
        ] {
            assert!(serde_json::from_str::<CtlRequest>(bad).is_err(), "{bad}");
        }
        for bad in [
            r#"{"op":"pong","x":1}"#,
            r#"{"op":"error","code":"not_a_code","message":""}"#,
            r#"{"op":"audit_tail","lines":[],"cut":[],"requested":1}"#,
        ] {
            assert!(serde_json::from_str::<CtlReply>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn ctl_op_json_shapes_match_spec() {
        let requests = [
            r#"{"op":"ping"}"#,
            r#"{"op":"status"}"#,
            r#"{"op":"extend_ttl","ttl_secs":3600}"#,
            r#"{"op":"audit_tail","n":500}"#,
            r#"{"op":"audit_verify"}"#,
        ];
        for (json, want) in requests.iter().zip(all_requests()) {
            let req: CtlRequest =
                serde_json::from_str(json).unwrap_or_else(|e| panic!("{json}: {e}"));
            assert_eq!(req, want);
            assert_eq!(&serde_json::to_string(&req).unwrap(), json);
        }
        let status = format!(
            r#"{{"locked":false,"ttl_remaining_secs":27612,"mlock":"locked","pending_approvals":1,"kdf_id":2,"weak_password":false,"signer_fingerprint":"{FINGERPRINT}","generation":42,"daemon_pid":4242,"session_ttl_cap_secs":86400}}"#
        );
        let replies = [
            r#"{"op":"pong"}"#.to_owned(),
            format!(r#"{{"op":"status","status":{status}}}"#),
            format!(r#"{{"op":"extend_ttl","ttl_secs":3600,"status":{status}}}"#),
            r#"{"op":"audit_tail","lines":["{\"seq\":1201,\"ts\":\"2026-12-11T09:14:02Z\",…}"],"cut":[],"requested":500,"truncated":false}"#.to_owned(),
            r#"{"op":"audit_verify","ok":true,"files":2,"entries":12345,"checkpoints":41,"info":["…"],"warnings":[],"error":null,"info_truncated":false,"warnings_truncated":false}"#.to_owned(),
            r#"{"op":"error","code":"vault_locked","message":"vault was locked since this session started"}"#.to_owned(),
        ];
        for json in &replies {
            let reply: CtlReply =
                serde_json::from_str(json).unwrap_or_else(|e| panic!("{json}: {e}"));
            assert_eq!(&serde_json::to_string(&reply).unwrap(), json);
        }
        assert_eq!(
            serde_json::from_str::<CtlReply>(&replies[1]).unwrap(),
            CtlReply::Status {
                status: status_info()
            }
        );
        assert_eq!(
            serde_json::from_str::<CtlReply>(&replies[3]).unwrap(),
            CtlReply::AuditTail {
                lines: vec![r#"{"seq":1201,"ts":"2026-12-11T09:14:02Z",…}"#.into()],
                cut: Vec::new(),
                requested: 500,
                truncated: false,
            }
        );
        assert_eq!(
            serde_json::from_str::<CtlReply>(&replies[5]).unwrap(),
            all_replies()[5]
        );
    }

    #[test]
    fn budget_constants_match_spec() {
        assert_eq!(CTL_MAX_AUDIT_TAIL, 2000);
        assert_eq!(CTL_AUDIT_LINE_MAX, 65_536);
        assert_eq!(CTL_AUDIT_LINES_BUDGET, 655_360);
        assert_eq!(CTL_VERIFY_LIST_MAX, 64);
        assert_eq!(CTL_VERIFY_ITEM_MAX, 512);
        assert_eq!(CTL_VERIFY_ERROR_MAX, 4096);
        // The worst-case single line (all control characters, each escaped
        // as `\u00XX`) still fits the budget, so the newest line always fits.
        const { assert!(CTL_AUDIT_LINE_MAX * 6 + 3 <= CTL_AUDIT_LINES_BUDGET) };
        assert_eq!(CTL_MAX_SECRETS_LIST, 4096);
        assert_eq!(
            MAX_SEALED_B64_LEN,
            crate::vault::inbox::MAX_CTL_SEAL_LEN.div_ceil(3) * 4
        );
        assert_eq!(MAX_SEALED_B64_LEN, 95_576);
    }

    #[test]
    fn secret_change_tag_domain_separation_and_determinism() {
        assert_ne!(SECRET_TAG_PREFIX, crate::audit::AUDIT_MAC_PREFIX);
        let key = [0x42u8; 32];
        let t1 = secret_change_tag(&key, "github-token", b"secret-value-1");
        let t2 = secret_change_tag(&key, "github-token", b"secret-value-1");
        let t3 = secret_change_tag(&key, "github-token", b"secret-value-2");
        let t4 = secret_change_tag(&key, "other-token", b"secret-value-1");
        assert_eq!(t1.len(), 8);
        assert!(t1
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert_eq!(t1, t2);
        assert_ne!(t1, t3);
        assert_ne!(t1, t4);
    }

    #[test]
    fn ek_pin_strict_parsing() {
        let valid = "0123456789abcdef0123456789abcdef";
        let pin = parse_ek_pin(valid).unwrap();
        assert_eq!(hex_lower(&pin.0), valid);
        for bad in [
            "",
            "0123456789abcdef",
            "0123456789ABCDEF0123456789abcdef",
            "0123456789abcdef0123456789abcdef00",
            "0123456789abcdef0123456789abcdeg",
        ] {
            assert_eq!(
                parse_ek_pin(bad).unwrap_err().code,
                ErrorCode::Usage,
                "{bad}"
            );
        }
    }

    #[test]
    fn secrets_and_inbox_wire_types_round_trip_and_deny_unknown_fields() {
        let reqs = [
            CtlRequest::SecretList {},
            CtlRequest::SecretPut {
                sealed_b64: "AAAA".into(),
                mode: SecretPutMode::Create,
            },
            CtlRequest::SecretRm {
                name: "github-token".into(),
            },
            CtlRequest::InboxList {},
            CtlRequest::InboxAccept {
                entries: vec![CtlInboxAcceptEntry {
                    id: "0123456789abcdef".into(),
                    digest: "00".repeat(32),
                    expected_dest: CtlInboxDestExpectation::Absent {},
                }],
                overwrite: false,
                expected_vault_generation: 7,
            },
            CtlRequest::InboxReject {
                id: "0123456789abcdef".into(),
            },
        ];
        for r in &reqs {
            let s = serde_json::to_string(r).unwrap();
            let got: CtlRequest = serde_json::from_str(&s).unwrap();
            assert_eq!(&got, r);
        }
        // Reject unknown fields on top-level and nested types.
        for bad in [
            r#"{"op":"secret_list","x":1}"#,
            r#"{"op":"secret_put","sealed_b64":"AA","mode":"create","x":1}"#,
            r#"{"op":"inbox_accept","entries":[{"id":"0123456789abcdef","digest":"00","expected_dest":{"state":"absent","extra":1}}],"overwrite":false,"expected_vault_generation":1}"#,
            r#"{"op":"inbox_accept","entries":[{"id":"0123456789abcdef","digest":"00","extra":1,"expected_dest":{"state":"absent"}}],"overwrite":false,"expected_vault_generation":1}"#,
        ] {
            assert!(serde_json::from_str::<CtlRequest>(bad).is_err(), "{bad}");
        }
        let bad_meta = r#"{"name":"a","created_unix":1,"updated_unix":1,"rotations":0,"multiline":false,"tag":"01234567","referenced_by_tools":[],"extra":1}"#;
        assert!(
            serde_json::from_str::<CtlSecretMeta>(bad_meta).is_err(),
            "{bad_meta}"
        );
        let bad_view = r#"{"id":"0123456789abcdef","digest":"00","status":"new","name":"a","value_len":8,"created_unix":1,"older_than_existing":false,"extra":1}"#;
        assert!(
            serde_json::from_str::<CtlInboxEntryView>(bad_view).is_err(),
            "{bad_view}"
        );
    }
}
