//! Policy-edit session wire contracts shared by `pvaultd` and
//! `pvault policy-client`.
//!
//! Authentication reuses `K_auth` with its own `PNAVPEDT-*` domain prefixes
//! (never the admin `PNAVAUTH-*` ones). After authentication every request and
//! reply carries `seq`, a standard padded Base64 `body_b64` of UTF-8 JSON and
//! a `K_sess` MAC over `prefix || u64_be(seq) || body_bytes`. The receiver
//! verifies the MAC over the decoded bytes **before** parsing them as JSON.

use std::fmt;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::ipc::frame::MAX_FRAME_LEN;
use crate::ipc::proto::{ClientMsg, DaemonMsg};
use crate::vault::format::{macs_equal, KdfId};
use crate::{hex_decode, hex_lower, ErrorCode, PvError, PvResult};

/// Domain prefix of the policy-edit client authentication MAC.
pub const PE_CLIENT_PREFIX: &[u8] = b"PNAVPEDT-C\x01";
/// Domain prefix of the policy-edit server authentication MAC.
pub const PE_SERVER_PREFIX: &[u8] = b"PNAVPEDT-S\x01";
/// Domain prefix of the per-session key `K_sess`.
pub const PE_SESSION_PREFIX: &[u8] = b"PNAVPEDT-K\x01";
/// Domain prefix of a request MAC (client → daemon).
pub const PE_REQUEST_PREFIX: &[u8] = b"PNAVPEDT-Q\x01";
/// Domain prefix of a reply MAC (daemon → client).
pub const PE_REPLY_PREFIX: &[u8] = b"PNAVPEDT-R\x01";
/// Maximum number of secret names returned by `op: "read"`.
pub const MAX_SECRET_NAMES: usize = 4096;

/// `blake3::keyed_hash(key, parts[0] || parts[1] || …)`.
pub(crate) fn keyed(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(key);
    for part in parts {
        h.update(part);
    }
    *h.finalize().as_bytes()
}

/// `keyed(K_auth, "PNAVPEDT-C\x01" || nonce_s || nonce_c)`.
pub fn pe_client_mac(k_auth: &[u8; 32], nonce_s: &[u8; 32], nonce_c: &[u8; 32]) -> [u8; 32] {
    keyed(k_auth, &[PE_CLIENT_PREFIX, nonce_s, nonce_c])
}

/// `keyed(K_auth, "PNAVPEDT-S\x01" || nonce_s || nonce_c)`.
pub fn pe_server_mac(k_auth: &[u8; 32], nonce_s: &[u8; 32], nonce_c: &[u8; 32]) -> [u8; 32] {
    keyed(k_auth, &[PE_SERVER_PREFIX, nonce_s, nonce_c])
}

/// `K_sess = keyed(K_auth, "PNAVPEDT-K\x01" || nonce_s || nonce_c)`.
pub fn session_key(
    k_auth: &[u8; 32],
    nonce_s: &[u8; 32],
    nonce_c: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(keyed(k_auth, &[PE_SESSION_PREFIX, nonce_s, nonce_c]))
}

/// `keyed(K_sess, "PNAVPEDT-Q\x01" || u64_be(seq) || body)`.
pub fn request_mac(k_sess: &[u8; 32], seq: u64, body: &[u8]) -> [u8; 32] {
    keyed(k_sess, &[PE_REQUEST_PREFIX, &seq.to_be_bytes(), body])
}

/// `keyed(K_sess, "PNAVPEDT-R\x01" || u64_be(seq) || body)`.
pub fn reply_mac(k_sess: &[u8; 32], seq: u64, body: &[u8]) -> [u8; 32] {
    keyed(k_sess, &[PE_REPLY_PREFIX, &seq.to_be_bytes(), body])
}

/// A policy-edit request body (`{"op": …}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum PeRequest {
    Read {},
    Preview {
        base_pair_digest: String,
        candidate_b64: String,
    },
    Commit {
        digest: String,
    },
    Ping {},
}

/// A policy-edit reply body (`{"op": …}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum PeReply {
    Read {
        policy_b64: String,
        pair_digest: String,
        version: u64,
        stored_counter: u64,
        signer: String,
        secrets: Vec<String>,
        secrets_truncated: bool,
    },
    Preview {
        digest: String,
        version: u64,
        baseline: String,
        diff: Vec<String>,
        warnings: Vec<String>,
    },
    Commit {
        version: u64,
        pair_digest: String,
    },
    Pong {},
    Error {
        code: ErrorCode,
        message: String,
    },
}

fn violation(message: &str) -> PvError {
    PvError::new(ErrorCode::ProtocolViolation, message)
}

fn to_json<T: Serialize>(value: &T) -> PvResult<Vec<u8>> {
    serde_json::to_vec(value).map_err(|e| {
        PvError::new(
            ErrorCode::ProtocolError,
            format!("cannot encode policy-edit body: {e}"),
        )
    })
}

/// Decodes and authenticates one framed body. Every failure is
/// `protocol_violation` with `label` in its message; the returned bytes are
/// MAC-verified UTF-8.
pub(crate) fn open_body(
    label: &str,
    k_sess: &[u8; 32],
    mac_fn: fn(&[u8; 32], u64, &[u8]) -> [u8; 32],
    expected_seq: u64,
    seq: u64,
    body_b64: &str,
    mac_hex: &str,
) -> PvResult<Zeroizing<Vec<u8>>> {
    if seq != expected_seq {
        return Err(violation(&format!("unexpected {label} seq")));
    }
    let mac =
        hex_decode::<32>(mac_hex).map_err(|_| violation(&format!("malformed {label} mac")))?;
    let body = Zeroizing::new(
        BASE64_STANDARD
            .decode(body_b64)
            .map_err(|_| violation(&format!("{label} body is not valid Base64")))?,
    );
    if body.len() > MAX_FRAME_LEN {
        return Err(violation(&format!("{label} body too large")));
    }
    if std::str::from_utf8(&body).is_err() {
        return Err(violation(&format!("{label} body is not UTF-8")));
    }
    if !macs_equal(&mac, &mac_fn(k_sess, seq, &body)) {
        return Err(violation(&format!("{label} mac mismatch")));
    }
    Ok(body)
}

/// Serializes `req` and wraps it as a MAC'd `policy_edit` message.
pub fn seal_request(k_sess: &[u8; 32], seq: u64, req: &PeRequest) -> PvResult<ClientMsg> {
    let body = Zeroizing::new(to_json(req)?);
    Ok(ClientMsg::PolicyEdit {
        seq,
        body_b64: BASE64_STANDARD.encode(body.as_slice()),
        mac: hex_lower(&request_mac(k_sess, seq, &body)),
    })
}

/// Verifies a `policy_edit` request and returns its body bytes (not parsed).
///
/// A wrong `seq`, bad Base64, an oversized or non-UTF-8 body or a MAC
/// mismatch is `protocol_violation`.
pub fn open_request(
    k_sess: &[u8; 32],
    expected_seq: u64,
    seq: u64,
    body_b64: &str,
    mac_hex: &str,
) -> PvResult<Zeroizing<Vec<u8>>> {
    open_body(
        "policy-edit",
        k_sess,
        request_mac,
        expected_seq,
        seq,
        body_b64,
        mac_hex,
    )
}

/// Serializes `reply` and wraps it as a MAC'd `policy_edit_reply` message.
pub fn seal_reply(k_sess: &[u8; 32], seq: u64, reply: &PeReply) -> PvResult<DaemonMsg> {
    let body = Zeroizing::new(to_json(reply)?);
    Ok(DaemonMsg::PolicyEditReply {
        seq,
        body_b64: BASE64_STANDARD.encode(body.as_slice()),
        mac: hex_lower(&reply_mac(k_sess, seq, &body)),
    })
}

/// Verifies a `policy_edit_reply` and parses its body.
///
/// Framing and MAC failures are `protocol_violation`; malformed JSON behind a
/// valid MAC is `protocol_error`.
pub fn open_reply(
    k_sess: &[u8; 32],
    expected_seq: u64,
    seq: u64,
    body_b64: &str,
    mac_hex: &str,
) -> PvResult<PeReply> {
    let body = open_body(
        "policy-edit",
        k_sess,
        reply_mac,
        expected_seq,
        seq,
        body_b64,
        mac_hex,
    )?;
    serde_json::from_slice(&body).map_err(|e| {
        PvError::new(
            ErrorCode::ProtocolError,
            format!("malformed policy-edit reply: {e}"),
        )
    })
}

/// A pinned vault KDF identity (`salt`, `kdf_id`), shown as
/// `<32 lowercase hex>:<decimal kdf_id>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfPin {
    pub salt: [u8; 16],
    pub kdf_id: u8,
}

impl fmt::Display for KdfPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", hex_lower(&self.salt), self.kdf_id)
    }
}

/// Parses the canonical [`KdfPin`] form. Any deviation is `usage`.
pub fn parse_kdf_pin(s: &str) -> PvResult<KdfPin> {
    let bad = || {
        PvError::new(
            ErrorCode::Usage,
            "kdf pin must be <32 lowercase hex>:<kdf id>",
        )
    };
    let (salt_hex, id) = s.split_once(':').ok_or_else(bad)?;
    if salt_hex.len() != 32
        || !salt_hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(bad());
    }
    let salt = hex_decode::<16>(salt_hex).map_err(|_| bad())?;
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    let kdf_id: u8 = id.parse().map_err(|_| bad())?;
    if id != kdf_id.to_string() {
        return Err(bad());
    }
    KdfId::from_byte(kdf_id).map_err(|_| bad())?;
    Ok(KdfPin { salt, kdf_id })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::format::{self, AUTH_C_PREFIX, AUTH_S_PREFIX};

    const K_AUTH: [u8; 32] = [0x11; 32];
    const NONCE_S: [u8; 32] = [0x22; 32];
    const NONCE_C: [u8; 32] = [0x33; 32];
    const SEQ: u64 = 7;
    const BODY: &[u8] = br#"{"op":"ping"}"#;

    fn cat(parts: &[&[u8]]) -> Vec<u8> {
        parts.concat()
    }

    fn code<T: fmt::Debug>(r: PvResult<T>) -> ErrorCode {
        r.unwrap_err().code
    }

    #[test]
    fn mac_known_answer_vectors() {
        let k_sess = *session_key(&K_AUTH, &NONCE_S, &NONCE_C);
        let seq = SEQ.to_be_bytes();
        let cases = [
            (
                pe_client_mac(&K_AUTH, &NONCE_S, &NONCE_C),
                cat(&[PE_CLIENT_PREFIX, &NONCE_S, &NONCE_C]),
                &K_AUTH,
                "c6c3c1a7637d363943aba585ee2d5555b4b01e3b1dacaa7564d3cfee962200d2",
            ),
            (
                pe_server_mac(&K_AUTH, &NONCE_S, &NONCE_C),
                cat(&[PE_SERVER_PREFIX, &NONCE_S, &NONCE_C]),
                &K_AUTH,
                "660d9665709886d31deecd50428968023e067dda3d2102dbef194c979aa46c1e",
            ),
            (
                k_sess,
                cat(&[PE_SESSION_PREFIX, &NONCE_S, &NONCE_C]),
                &K_AUTH,
                "e779251943c1ab39b4c3f1c5c29fcab9cac90f0897c453e036707a67fc1bcb2e",
            ),
            (
                request_mac(&k_sess, SEQ, BODY),
                cat(&[PE_REQUEST_PREFIX, &seq, BODY]),
                &k_sess,
                "ada80a6e9aa8940b2f5754c07ee4405f4024690d6fa2be9aac45f1c4fd914f78",
            ),
            (
                reply_mac(&k_sess, SEQ, BODY),
                cat(&[PE_REPLY_PREFIX, &seq, BODY]),
                &k_sess,
                "2f8f6a0be382a717d1c00036d27a5eb9552d87327da16d7360f72178ca306e39",
            ),
        ];
        for (got, input, key, want_hex) in cases {
            assert_eq!(got, *blake3::keyed_hash(key, &input).as_bytes());
            assert_eq!(hex_lower(&got), want_hex);
        }
    }

    #[test]
    fn prefixes_distinct_and_terminated() {
        let all = [
            PE_CLIENT_PREFIX,
            PE_SERVER_PREFIX,
            PE_SESSION_PREFIX,
            PE_REQUEST_PREFIX,
            PE_REPLY_PREFIX,
        ];
        for (i, a) in all.iter().enumerate() {
            assert_eq!(a.last(), Some(&0x01), "{a:?}");
            assert!(a.starts_with(b"PNAVPEDT-"));
            assert_ne!(*a, AUTH_C_PREFIX);
            assert_ne!(*a, AUTH_S_PREFIX);
            for b in &all[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    #[test]
    fn pe_mac_never_equals_admin_mac() {
        assert_ne!(
            pe_client_mac(&K_AUTH, &NONCE_S, &NONCE_C),
            format::client_mac(&K_AUTH, &NONCE_S, &NONCE_C)
        );
        assert_ne!(
            pe_server_mac(&K_AUTH, &NONCE_S, &NONCE_C),
            format::server_mac(&K_AUTH, &NONCE_S, &NONCE_C)
        );
        assert_ne!(
            pe_client_mac(&K_AUTH, &NONCE_S, &NONCE_C),
            pe_server_mac(&K_AUTH, &NONCE_S, &NONCE_C)
        );
        assert_ne!(
            *session_key(&K_AUTH, &NONCE_S, &NONCE_C),
            pe_client_mac(&K_AUTH, &NONCE_S, &NONCE_C)
        );
    }

    #[test]
    fn request_and_reply_macs_bind_seq_and_direction() {
        let k = *session_key(&K_AUTH, &NONCE_S, &NONCE_C);
        assert_ne!(request_mac(&k, 1, BODY), reply_mac(&k, 1, BODY));
        assert_ne!(request_mac(&k, 1, BODY), request_mac(&k, 2, BODY));
        assert_ne!(reply_mac(&k, 1, BODY), reply_mac(&k, 2, BODY));
        assert_ne!(request_mac(&k, 1, BODY), request_mac(&k, 1, b"{}"));
        let other = *session_key(&K_AUTH, &NONCE_S, &[0x44; 32]);
        assert_ne!(request_mac(&k, 1, BODY), request_mac(&other, 1, BODY));

        // A sealed request does not open as a reply, and vice versa.
        let ClientMsg::PolicyEdit { seq, body_b64, mac } =
            seal_request(&k, 1, &PeRequest::Ping {}).unwrap()
        else {
            panic!("not a policy_edit");
        };
        assert_eq!(
            code(open_reply(&k, 1, seq, &body_b64, &mac)),
            ErrorCode::ProtocolViolation
        );
        let DaemonMsg::PolicyEditReply { seq, body_b64, mac } =
            seal_reply(&k, 1, &PeReply::Pong {}).unwrap()
        else {
            panic!("not a policy_edit_reply");
        };
        assert_eq!(
            code(open_request(&k, 1, seq, &body_b64, &mac)),
            ErrorCode::ProtocolViolation
        );
    }

    #[test]
    fn seal_open_round_trip_and_rejections() {
        let k = *session_key(&K_AUTH, &NONCE_S, &NONCE_C);
        let req = PeRequest::Preview {
            base_pair_digest: "ab".repeat(32),
            candidate_b64: BASE64_STANDARD.encode(b"version = 2\n"),
        };
        let ClientMsg::PolicyEdit { seq, body_b64, mac } = seal_request(&k, 3, &req).unwrap()
        else {
            panic!("not a policy_edit");
        };
        assert_eq!(seq, 3);
        let body = open_request(&k, 3, seq, &body_b64, &mac).unwrap();
        assert_eq!(serde_json::from_slice::<PeRequest>(&body).unwrap(), req);

        let reply = PeReply::Commit {
            version: 9,
            pair_digest: "cd".repeat(32),
        };
        let DaemonMsg::PolicyEditReply {
            seq: rseq,
            body_b64: rbody,
            mac: rmac,
        } = seal_reply(&k, 3, &reply).unwrap()
        else {
            panic!("not a policy_edit_reply");
        };
        assert_eq!(open_reply(&k, 3, rseq, &rbody, &rmac).unwrap(), reply);

        let pv = ErrorCode::ProtocolViolation;
        // Wrong seq (replay / skip).
        assert_eq!(code(open_request(&k, 4, seq, &body_b64, &mac)), pv);
        assert_eq!(code(open_request(&k, 2, seq, &body_b64, &mac)), pv);
        assert_eq!(code(open_reply(&k, 4, rseq, &rbody, &rmac)), pv);
        // Flipped MAC byte.
        let mut bad = hex_decode::<32>(&mac).unwrap();
        bad[0] ^= 1;
        assert_eq!(
            code(open_request(&k, 3, seq, &body_b64, &hex_lower(&bad))),
            pv
        );
        let mut bad = hex_decode::<32>(&rmac).unwrap();
        bad[31] ^= 0x80;
        assert_eq!(code(open_reply(&k, 3, rseq, &rbody, &hex_lower(&bad))), pv);
        // Malformed MAC hex.
        assert_eq!(code(open_request(&k, 3, seq, &body_b64, "zz")), pv);
        // Wrong key.
        let other = *session_key(&K_AUTH, &NONCE_S, &[0x44; 32]);
        assert_eq!(code(open_request(&other, 3, seq, &body_b64, &mac)), pv);
        // Bad Base64 (invalid alphabet, missing padding).
        assert_eq!(code(open_request(&k, 3, seq, "!!!!", &mac)), pv);
        let unpadded = body_b64.trim_end_matches('=');
        if unpadded != body_b64 {
            assert_eq!(code(open_request(&k, 3, seq, unpadded, &mac)), pv);
        }
        // Non-UTF-8 body, even under a valid MAC.
        let raw = [0xff, 0xfe, b'{'];
        let raw_b64 = BASE64_STANDARD.encode(raw);
        let raw_mac = hex_lower(&request_mac(&k, 3, &raw));
        assert_eq!(code(open_request(&k, 3, 3, &raw_b64, &raw_mac)), pv);
        let raw_mac = hex_lower(&reply_mac(&k, 3, &raw));
        assert_eq!(code(open_reply(&k, 3, 3, &raw_b64, &raw_mac)), pv);
        // Oversized body.
        let big = vec![b'a'; MAX_FRAME_LEN + 1];
        let big_b64 = BASE64_STANDARD.encode(&big);
        let big_mac = hex_lower(&request_mac(&k, 3, &big));
        assert_eq!(code(open_request(&k, 3, 3, &big_b64, &big_mac)), pv);

        // open_request does not parse JSON: an unknown op under a valid MAC opens.
        let unknown = br#"{"op":"frobnicate"}"#;
        let body = open_request(
            &k,
            5,
            5,
            &BASE64_STANDARD.encode(unknown),
            &hex_lower(&request_mac(&k, 5, unknown)),
        )
        .unwrap();
        assert_eq!(body.as_slice(), unknown);
        // open_reply: malformed JSON behind a valid MAC is protocol_error.
        let junk = br#"{"op":"frobnicate"}"#;
        assert_eq!(
            code(open_reply(
                &k,
                5,
                5,
                &BASE64_STANDARD.encode(junk),
                &hex_lower(&reply_mac(&k, 5, junk)),
            )),
            ErrorCode::ProtocolError
        );
    }

    #[test]
    fn open_body_label_in_messages() {
        let k = *session_key(&K_AUTH, &NONCE_S, &NONCE_C);
        let body_b64 = BASE64_STANDARD.encode(BODY);
        let mac = hex_lower(&request_mac(&k, SEQ, BODY));
        let msg = |label: &str, expected_seq: u64, mac: &str| {
            open_body(label, &k, request_mac, expected_seq, SEQ, &body_b64, mac)
                .unwrap_err()
                .message
        };
        assert_eq!(msg("control", SEQ + 1, &mac), "unexpected control seq");
        assert_eq!(
            msg("policy-edit", SEQ + 1, &mac),
            "unexpected policy-edit seq"
        );
        assert_eq!(msg("control", SEQ, "zz"), "malformed control mac");
        let mut bad = hex_decode::<32>(&mac).unwrap();
        bad[0] ^= 1;
        assert_eq!(
            msg("control", SEQ, &hex_lower(&bad)),
            "control mac mismatch"
        );
        // The policy-edit wrappers keep their messages.
        assert_eq!(
            open_request(&k, SEQ + 1, SEQ, &body_b64, &mac)
                .unwrap_err()
                .message,
            "unexpected policy-edit seq"
        );
        assert_eq!(
            open_request(&k, SEQ, SEQ, "!!!!", &mac)
                .unwrap_err()
                .message,
            "policy-edit body is not valid Base64"
        );
        assert_eq!(
            open_body("control", &k, request_mac, SEQ, SEQ, &body_b64, &mac)
                .unwrap()
                .as_slice(),
            BODY
        );
    }

    #[test]
    fn kdf_pin_parsing() {
        let zeros = "0".repeat(32);
        let pin = parse_kdf_pin(&format!("{zeros}:1")).unwrap();
        assert_eq!(
            pin,
            KdfPin {
                salt: [0; 16],
                kdf_id: 1
            }
        );
        assert_eq!(pin.to_string(), format!("{zeros}:1"));
        let pin = KdfPin {
            salt: [
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
                0x32, 0x10,
            ],
            kdf_id: 2,
        };
        assert_eq!(pin.to_string(), "0123456789abcdeffedcba9876543210:2");
        assert_eq!(parse_kdf_pin(&pin.to_string()).unwrap(), pin);
        // Test builds accept the fast test KDF.
        assert_eq!(parse_kdf_pin(&format!("{zeros}:254")).unwrap().kdf_id, 0xFE);

        let upper = "0123456789ABCDEFFEDCBA9876543210";
        for bad in [
            format!("{upper}:1"),
            format!("{}:1", "0".repeat(31)),
            format!("{}:1", "0".repeat(33)),
            zeros.clone(),
            format!("{zeros}1"),
            format!("{zeros}:x"),
            format!("{zeros}:3"),
            format!("{zeros}:256"),
            format!("{zeros}:"),
            format!("{zeros}:+1"),
            format!("{zeros}:01"),
            format!("{zeros}: 1"),
            format!("{zeros}:1:1"),
            format!("{}g:1", "0".repeat(31)),
            String::new(),
        ] {
            assert_eq!(
                parse_kdf_pin(&bad).unwrap_err().code,
                ErrorCode::Usage,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn op_json_shapes_match_spec() {
        let digest = "ab".repeat(32);
        let requests = [
            r#"{"op":"read"}"#.to_owned(),
            format!(
                r#"{{"op":"preview","base_pair_digest":"{digest}","candidate_b64":"dmVyc2lvbiA9IDgK"}}"#
            ),
            format!(r#"{{"op":"commit","digest":"{digest}"}}"#),
            r#"{"op":"ping"}"#.to_owned(),
        ];
        for json in &requests {
            let req: PeRequest =
                serde_json::from_str(json).unwrap_or_else(|e| panic!("{json}: {e}"));
            assert_eq!(&serde_json::to_string(&req).unwrap(), json);
        }
        let replies = [
            format!(
                r#"{{"op":"read","policy_b64":"dmVyc2lvbiA9IDcK","pair_digest":"{digest}","version":7,"stored_counter":7,"signer":"1A2B-3C4D-5E6F-7081-92A3-B4C5-D6E7-F809","secrets":["gh-token","pg-prod"],"secrets_truncated":false}}"#
            ),
            format!(
                r#"{{"op":"preview","digest":"{digest}","version":8,"baseline":"available","diff":["~ tools.gh.args.deny_options = [\"--web\", \"-w\"] (was [\"--web\"])"],"warnings":["home = inherit for mytool"]}}"#
            ),
            format!(r#"{{"op":"commit","version":8,"pair_digest":"{digest}"}}"#),
            r#"{"op":"pong"}"#.to_owned(),
            r#"{"op":"error","code":"policy_conflict","message":"the global policy changed since it was loaded; reload"}"#.to_owned(),
        ];
        for json in &replies {
            let reply: PeReply =
                serde_json::from_str(json).unwrap_or_else(|e| panic!("{json}: {e}"));
            assert_eq!(&serde_json::to_string(&reply).unwrap(), json);
        }
        assert_eq!(
            serde_json::from_str::<PeReply>(&replies[4]).unwrap(),
            PeReply::Error {
                code: ErrorCode::PolicyConflict,
                message: "the global policy changed since it was loaded; reload".into(),
            }
        );

        // Unknown ops, missing fields and unknown fields are rejected.
        for bad in [
            r#"{"op":"frobnicate"}"#.to_owned(),
            r#"{}"#.to_owned(),
            r#"{"op":"commit"}"#.to_owned(),
            format!(r#"{{"op":"commit","digest":"{digest}","extra":1}}"#),
            r#"{"op":"read","extra":1}"#.to_owned(),
            r#"{"op":"ping","extra":1}"#.to_owned(),
            r#"{"op":"Read"}"#.to_owned(),
        ] {
            assert!(serde_json::from_str::<PeRequest>(&bad).is_err(), "{bad}");
        }
        for bad in [
            r#"{"op":"commit","version":8}"#,
            r#"{"op":"pong","extra":1}"#,
            r#"{"op":"error","code":"not_a_code","message":""}"#,
        ] {
            assert!(serde_json::from_str::<PeReply>(bad).is_err(), "{bad}");
        }
    }
}
