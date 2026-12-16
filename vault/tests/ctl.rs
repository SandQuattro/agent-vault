//! macOS daemon control: plain `status` on both sockets, and the scoped
//! control session on `admin.sock`. A child module of the `policy_edit`
//! target, so it shares that harness.

use pentimento_agent_vault::ctl::wire::{
    ctl_client_mac, ctl_request_mac, ctl_server_mac, ctl_session_key, ctl_unlock_client_mac,
    ctl_unlock_server_mac, open_ctl_reply, seal_ctl_request, CtlReply, CtlRequest,
    CTL_AUDIT_LINE_MAX,
};
use pentimento_agent_vault::daemon::admin::AUTH_FAILURE_THRESHOLD;
use pentimento_agent_vault::ipc::frame::MAX_FRAME_LEN;

use super::*;

/// Sends `status` and returns the reply.
fn status(c: &mut Conn) -> pentimento_agent_vault::ipc::proto::StatusInfo {
    c.send(&ClientMsg::Status).unwrap();
    match c.recv().unwrap() {
        DaemonMsg::StatusReply(st) => st,
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn ctl_plain_admin_status_has_ttl_cap_while_unlocked() {
    let (root, _daemon) = running();
    let mut c = Conn::hello(&root.paths().admin_sock(), Role::Admin).unwrap();
    let st = status(&mut c);
    assert!(!st.locked);
    assert!(st.session_ttl_cap_secs.is_some(), "{st:?}");
    lock(&root);
    let st = status(&mut c);
    assert!(st.locked);
    assert_eq!(st.session_ttl_cap_secs, None);
}

#[test]
fn ctl_plain_approver_status_bytes_unchanged() {
    let (root, _daemon) = running();
    let mut c = Conn::hello(&root.approver_sock(), Role::Approver).unwrap();
    c.send(&ClientMsg::Status).unwrap();
    let frame = c
        .reader
        .read_frame(IdlePolicy::Deadline)
        .unwrap()
        .expect("status reply");
    let text = std::str::from_utf8(&frame.body).unwrap().to_owned();
    assert!(!text.contains("session_ttl_cap_secs"), "{text}");
    let pid = match parse_control(&frame).unwrap() {
        DaemonMsg::StatusReply(st) => {
            assert!(!st.locked);
            st.daemon_pid
        }
        other => panic!("unexpected {other:?}"),
    };
    assert!(
        text.ends_with(&format!(r#""daemon_pid":{pid}}}"#)),
        "{text}"
    );
}

// ---------------------------------------------------------------------------
// Control-session client.
// ---------------------------------------------------------------------------

/// A `ctl_challenge`.
struct CtlCh {
    nonce_s: [u8; 32],
    salt: [u8; 16],
    kdf_id: u8,
    locked: bool,
}

impl CtlCh {
    /// `ROOT` for `password` under the challenge's salt and KDF.
    fn root_key(&self, password: &str) -> RootKey {
        derive_root(password, &self.salt, KdfId::from_byte(self.kdf_id).unwrap()).unwrap()
    }
}

/// `ctl_auth_init` on `c`: the challenge, or the daemon's reply.
#[allow(clippy::result_large_err)] // Test helpers return the raw reply.
fn ctl_challenge(c: &mut Conn) -> Result<CtlCh, DaemonMsg> {
    c.send(&ClientMsg::CtlAuthInit).unwrap();
    match c.recv().unwrap() {
        DaemonMsg::CtlChallenge {
            nonce_s,
            salt,
            kdf_id,
            locked,
        } => Ok(CtlCh {
            nonce_s: hex_decode::<32>(&nonce_s).unwrap(),
            salt: hex_decode::<16>(&salt).unwrap(),
            kdf_id,
            locked,
        }),
        other => Err(other),
    }
}

/// Answers `ch` on `c` with a `PNAVCTRL-C` MAC for `password`.
fn ctl_respond(c: &mut Conn, ch: &CtlCh, password: &str, nonce_c: [u8; 32]) -> DaemonMsg {
    let k_auth = k_auth_for(password, &ch.salt, ch.kdf_id);
    c.send(&ClientMsg::CtlAuthResponse {
        nonce_c: hex_lower(&nonce_c),
        client_mac: hex_lower(&ctl_client_mac(&k_auth, &ch.nonce_s, &nonce_c)),
    })
    .unwrap();
    c.recv().unwrap()
}

/// An authenticated control session (`next_seq` is the next request's).
struct CtlSess {
    conn: Conn,
    k_sess: Zeroizing<[u8; 32]>,
    next_seq: u64,
}

impl CtlSess {
    /// Sends `body` as request `seq` with a valid MAC.
    fn send_body(&mut self, seq: u64, body: &[u8]) {
        let msg = ClientMsg::Ctl {
            seq,
            body_b64: B64.encode(body),
            mac: hex_lower(&ctl_request_mac(&self.k_sess, seq, body)),
        };
        self.conn.send(&msg).unwrap();
    }

    fn recv_raw(&mut self) -> DaemonMsg {
        self.conn.recv().unwrap()
    }

    /// Verifies a `ctl_reply` for the current `seq` and advances it.
    #[track_caller]
    fn open(&mut self, msg: DaemonMsg) -> CtlReply {
        match msg {
            DaemonMsg::CtlReply { seq, body_b64, mac } => {
                let reply =
                    open_ctl_reply(&self.k_sess, self.next_seq, seq, &body_b64, &mac).unwrap();
                self.next_seq += 1;
                reply
            }
            other => panic!("expected ctl_reply, got {other:?}"),
        }
    }

    #[track_caller]
    fn call(&mut self, req: &CtlRequest) -> CtlReply {
        let msg = seal_ctl_request(&self.k_sess, self.next_seq, req).unwrap();
        self.conn.send(&msg).unwrap();
        let reply = self.recv_raw();
        self.open(reply)
    }
}

/// Opens a control session with `password` on the unlocked daemon; on
/// failure returns the daemon's reply.
#[allow(clippy::result_large_err)] // Test helpers return the raw reply.
fn ctl_auth(root: &TestRoot, password: &str) -> Result<CtlSess, DaemonMsg> {
    let mut c = Conn::hello(&root.paths().admin_sock(), Role::Admin).unwrap();
    let ch = ctl_challenge(&mut c)?;
    assert!(!ch.locked);
    let nonce_c = rand_nonce();
    match ctl_respond(&mut c, &ch, password, nonce_c) {
        DaemonMsg::CtlAuthOk { server_mac } => {
            let k_auth = k_auth_for(password, &ch.salt, ch.kdf_id);
            assert_eq!(
                server_mac,
                hex_lower(&ctl_server_mac(&k_auth, &ch.nonce_s, &nonce_c))
            );
            Ok(CtlSess {
                conn: c,
                k_sess: ctl_session_key(&k_auth, &ch.nonce_s, &nonce_c),
                next_seq: 1,
            })
        }
        other => Err(other),
    }
}

/// [`ctl_auth`] with the right password.
#[track_caller]
fn ctl_session(root: &TestRoot) -> CtlSess {
    match ctl_auth(root, PASSWORD) {
        Ok(s) => s,
        Err(other) => panic!("control auth failed: {other:?}"),
    }
}

/// Expects a MAC'd `{"op":"error"}` with `want`; returns its message.
#[track_caller]
fn expect_ctl_error(reply: CtlReply, want: ErrorCode) -> String {
    match reply {
        CtlReply::Error { code, message } => {
            assert_eq!(code, want, "{message}");
            message
        }
        other => panic!("expected control error {want}, got {other:?}"),
    }
}

/// A fresh vault with the daemon running and locked.
fn ctl_locked() -> (TestRoot, DaemonGuard) {
    let root = TestRoot::new();
    init_fast(&root);
    let daemon = start_daemon(&root);
    (root, daemon)
}

/// The `nonce_c` every [`ctl_unlock_raw`] sends.
const UNLOCK_NONCE_C: [u8; 32] = [0x5a; 32];

/// `ctl_unlock{ttl_secs}` with a `PNAVCTRL-U` MAC over `mac_ttl`, then the
/// `RootKey` frame; returns the reply.
fn ctl_unlock_raw(
    c: &mut Conn,
    ch: &CtlCh,
    root_key: &RootKey,
    ttl_secs: u64,
    mac_ttl: u64,
) -> DaemonMsg {
    let k_auth = derive_keys(root_key).k_auth;
    let mac = ctl_unlock_client_mac(&k_auth, &ch.nonce_s, &UNLOCK_NONCE_C, mac_ttl);
    c.send(&ClientMsg::CtlUnlock {
        nonce_c: hex_lower(&UNLOCK_NONCE_C),
        client_mac: hex_lower(&mac),
        ttl_secs,
    })
    .unwrap();
    write_frame(&mut c.stream, FrameType::RootKey, root_key.as_bytes()).unwrap();
    c.recv().unwrap()
}

#[track_caller]
fn expect_error_msg(msg: DaemonMsg, want: ErrorCode) -> String {
    match msg {
        DaemonMsg::Error { code, message } => {
            assert_eq!(code, want, "{message}");
            message
        }
        other => panic!("expected error {want}, got {other:?}"),
    }
}

fn admin_conn(root: &TestRoot) -> Conn {
    Conn::hello(&root.paths().admin_sock(), Role::Admin).unwrap()
}

// ---------------------------------------------------------------------------
// Control authentication.
// ---------------------------------------------------------------------------

#[test]
fn ctl_auth_success_audits_ctl_auth_allowed() {
    let (root, _d) = running();
    let mut s = ctl_session(&root);
    assert!(matches!(s.call(&CtlRequest::Ping {}), CtlReply::Pong {}));
    let entries = events(&root, "ctl_auth");
    let last = entries.last().expect("ctl_auth entry");
    assert_eq!(last["decision"], "allowed");
    assert!(last.get("code").is_none(), "{last:?}");
    assert!(!last["mac"].is_null());
}

#[test]
fn ctl_auth_wrong_password_auth_failed_audited_denied() {
    let (root, _d) = running();
    let mut c = admin_conn(&root);
    let ch = ctl_challenge(&mut c).unwrap();
    let message = expect_error_msg(
        ctl_respond(&mut c, &ch, "not the password", rand_nonce()),
        ErrorCode::AuthFailed,
    );
    assert_eq!(message, "control authentication failed");
    c.expect_closed();
    let entries = events(&root, "ctl_auth");
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0]["decision"], "denied");
    assert_eq!(entries[0]["code"], "auth_failed");
}

#[test]
fn ctl_auth_repeated_failures_rate_limited() {
    let (root, _d) = running();
    for _ in 0..AUTH_FAILURE_THRESHOLD {
        match ctl_auth(&root, "not the password") {
            Err(m) => {
                expect_error_msg(m, ErrorCode::AuthFailed);
            }
            Ok(_) => panic!("wrong password authenticated"),
        }
    }
    let mut c = admin_conn(&root);
    match ctl_challenge(&mut c) {
        Err(DaemonMsg::RateLimited { retry_after_secs }) => assert!(retry_after_secs >= 1),
        Err(other) => panic!("expected rate_limited, got {other:?}"),
        Ok(_) => panic!("rate limit ignored"),
    }
}

#[test]
fn ctl_auth_parallel_burst_serializes() {
    let (root, _d) = running();
    let mut pending = Vec::new();
    for _ in 0..8 {
        let mut c = admin_conn(&root);
        let ch = ctl_challenge(&mut c).unwrap();
        pending.push((c, ch));
    }
    let replies: Vec<DaemonMsg> = std::thread::scope(|s| {
        let handles: Vec<_> = pending
            .into_iter()
            .map(|(mut c, ch)| {
                s.spawn(move || ctl_respond(&mut c, &ch, "not the password", rand_nonce()))
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let failed = replies
        .iter()
        .filter(|m| {
            matches!(
                m,
                DaemonMsg::Error {
                    code: ErrorCode::AuthFailed,
                    ..
                }
            )
        })
        .count();
    let limited = replies
        .iter()
        .filter(|m| matches!(m, DaemonMsg::RateLimited { .. }))
        .count();
    assert_eq!(failed + limited, 8, "{replies:?}");
    assert!(failed <= 5, "{replies:?}");
}

#[test]
fn ctl_auth_locked_vault_challenge_locked_then_vault_locked() {
    let (root, _d) = running();
    lock(&root);
    let header = parse_header(&read_vault_file(&root.paths().vault_pv()).unwrap()).unwrap();
    let mut c = admin_conn(&root);
    let ch = ctl_challenge(&mut c).unwrap();
    assert!(ch.locked);
    assert_eq!(ch.salt, header.salt);
    assert_eq!(ch.kdf_id, header.kdf_id.as_byte());
    expect_error_msg(
        ctl_respond(&mut c, &ch, PASSWORD, rand_nonce()),
        ErrorCode::VaultLocked,
    );
    c.expect_closed();
    assert!(events(&root, "ctl_auth").is_empty());
}

#[test]
fn ctl_auth_on_authenticated_connection_invalid_request() {
    let (root, _d) = running();
    let mut c = auth(&root);
    c.send(&ClientMsg::CtlAuthInit).unwrap();
    expect_error(&mut c, ErrorCode::InvalidRequest);
    c.expect_closed();

    let mut c = auth(&root);
    c.send(&ClientMsg::CtlAuthResponse {
        nonce_c: hex_lower(&[1u8; 32]),
        client_mac: hex_lower(&[2u8; 32]),
    })
    .unwrap();
    expect_error(&mut c, ErrorCode::InvalidRequest);
    c.expect_closed();
}

#[test]
fn ctl_auth_epoch_change_between_challenge_and_response_vault_locked() {
    let (root, _d) = running();
    let mut c = admin_conn(&root);
    let ch = ctl_challenge(&mut c).unwrap();
    lock(&root);
    drop(unlock(&root));
    expect_error_msg(
        ctl_respond(&mut c, &ch, PASSWORD, rand_nonce()),
        ErrorCode::VaultLocked,
    );
    c.expect_closed();
    assert!(events(&root, "ctl_auth").is_empty());
}

#[test]
fn ctl_auth_audit_unhealthy_is_audit_unavailable() {
    let root = TestRoot::new();
    init_fast(&root);
    std::fs::create_dir(root.paths().audit_log()).unwrap();
    let _d = start_daemon(&root);
    let mut c = admin_conn(&root);
    c.send(&ClientMsg::CtlAuthInit).unwrap();
    expect_error(&mut c, ErrorCode::AuditUnavailable);
    c.expect_closed();

    let mut c = admin_conn(&root);
    assert!(status(&mut c).locked);
}

// ---------------------------------------------------------------------------
// Session scope.
// ---------------------------------------------------------------------------

#[test]
fn ctl_scope_full_admin_messages_auth_failed() {
    let (root, _d) = running();
    let forbidden = [
        ClientMsg::SecretGet { name: "tok".into() },
        ClientMsg::SecretList,
        ClientMsg::PolicySign {
            scope: "global".into(),
        },
        ClientMsg::Approve {
            id: "0000000000000000".into(),
        },
        ClientMsg::PasswdRewrap {
            new_salt: hex_lower(&[0u8; 16]),
            new_kdf_id: 254,
            weak_password: true,
        },
        ClientMsg::ExtendTtl { ttl_secs: 60 },
        ClientMsg::AuditTail { n: 5 },
    ];
    for msg in forbidden {
        let mut s = ctl_session(&root);
        s.conn.send(&msg).unwrap();
        let message = expect_error(&mut s.conn, ErrorCode::AuthFailed);
        assert!(message.contains("control session"), "{msg:?}: {message}");
        s.conn.expect_closed();
    }
}

#[test]
fn ctl_scope_lifecycle_and_auth_messages_protocol_violation() {
    let (root, _d) = running();
    let before = events(&root, "protocol_violation").len();
    let nonce = hex_lower(&[1u8; 32]);
    let mac = hex_lower(&[2u8; 32]);
    let forbidden = [
        ClientMsg::Status,
        ClientMsg::Lock,
        ClientMsg::Stop,
        ClientMsg::AuthInit,
        ClientMsg::AuthResponse {
            nonce_c: nonce.clone(),
            client_mac: mac.clone(),
        },
        ClientMsg::AuthUnlock {
            nonce_c: nonce.clone(),
            client_mac: mac.clone(),
            ttl_secs: 60,
        },
        ClientMsg::PolicyEditAuthInit,
        ClientMsg::PolicyEditAuthResponse {
            nonce_c: nonce.clone(),
            client_mac: mac.clone(),
        },
        ClientMsg::CtlAuthInit,
        ClientMsg::CtlAuthResponse {
            nonce_c: nonce.clone(),
            client_mac: mac.clone(),
        },
        ClientMsg::CtlUnlock {
            nonce_c: nonce,
            client_mac: mac,
            ttl_secs: 60,
        },
    ];
    let n = forbidden.len();
    for msg in forbidden {
        let mut s = ctl_session(&root);
        s.conn.send(&msg).unwrap();
        expect_error(&mut s.conn, ErrorCode::ProtocolViolation);
        s.conn.expect_closed();
    }
    let violations = events(&root, "protocol_violation");
    assert_eq!(violations.len(), before + n, "{violations:?}");
    assert!(violations.iter().all(|v| v["socket"] == "admin"));
    // Neither `lock` nor `stop` took effect.
    assert!(!is_locked(&root));
}

#[test]
fn ctl_scope_policy_edit_session_rejects_ctl_messages() {
    let (root, _d) = running();
    let forbidden = [
        ClientMsg::CtlAuthInit,
        ClientMsg::CtlAuthResponse {
            nonce_c: hex_lower(&[1u8; 32]),
            client_mac: hex_lower(&[2u8; 32]),
        },
        ClientMsg::CtlUnlock {
            nonce_c: hex_lower(&[1u8; 32]),
            client_mac: hex_lower(&[2u8; 32]),
            ttl_secs: 60,
        },
        ClientMsg::Ctl {
            seq: 1,
            body_b64: B64.encode(br#"{"op":"ping"}"#),
            mac: hex_lower(&[0u8; 32]),
        },
    ];
    for msg in forbidden {
        let mut s = pe_session(&root);
        s.send_raw(&msg);
        expect_error(&mut s.conn, ErrorCode::ProtocolViolation);
        s.conn.expect_closed();
    }
}

#[test]
fn ctl_scope_ctl_without_session_invalid_request() {
    let (root, _d) = running();
    let msg = ClientMsg::Ctl {
        seq: 1,
        body_b64: B64.encode(br#"{"op":"ping"}"#),
        mac: hex_lower(&[0u8; 32]),
    };
    for mut c in [admin_conn(&root), auth(&root)] {
        c.send(&msg).unwrap();
        let message = expect_error(&mut c, ErrorCode::InvalidRequest);
        assert_eq!(message, "no control session");
        c.expect_closed();
    }
}

#[test]
fn ctl_scope_unknown_or_malformed_op_macd_invalid_request() {
    let (root, _d) = running();
    let bodies: [&[u8]; 2] = [br#"{"op":"nope"}"#, br#"{"op":"status","x":1}"#];
    for body in bodies {
        let mut s = ctl_session(&root);
        assert!(matches!(s.call(&CtlRequest::Ping {}), CtlReply::Pong {}));
        let seq = s.next_seq;
        s.send_body(seq, body);
        let msg = s.recv_raw();
        let message = expect_ctl_error(s.open(msg), ErrorCode::InvalidRequest);
        assert_eq!(message, "unknown or malformed control op");
        s.conn.expect_closed();
    }
}

// ---------------------------------------------------------------------------
// Splice: MACs of one handshake never answer another.
// ---------------------------------------------------------------------------

#[test]
fn ctl_splice_ctl_client_mac_as_auth_response_fails() {
    let (root, _d) = running();
    let nonce_c = rand_nonce();
    let mut c = admin_conn(&root);
    let (nonce_s, root_key) = challenge(&mut c);
    let k_auth = derive_keys(&root_key).k_auth;
    c.send(&ClientMsg::AuthResponse {
        nonce_c: hex_lower(&nonce_c),
        client_mac: hex_lower(&ctl_client_mac(&k_auth, &nonce_s, &nonce_c)),
    })
    .unwrap();
    expect_error(&mut c, ErrorCode::AuthFailed);
    c.expect_closed();

    let mut c = admin_conn(&root);
    let (nonce_s, salt, kdf_id) = pe_challenge(&mut c).unwrap();
    let k_auth = k_auth_for(PASSWORD, &salt, kdf_id);
    c.send(&ClientMsg::PolicyEditAuthResponse {
        nonce_c: hex_lower(&nonce_c),
        client_mac: hex_lower(&ctl_client_mac(&k_auth, &nonce_s, &nonce_c)),
    })
    .unwrap();
    expect_error(&mut c, ErrorCode::AuthFailed);
    c.expect_closed();
}

#[test]
fn ctl_splice_admin_and_pe_macs_as_ctl_auth_response_fail() {
    let (root, _d) = running();
    type HandshakeMac = fn(&[u8; 32], &[u8; 32], &[u8; 32]) -> [u8; 32];
    let macs: [HandshakeMac; 2] = [client_mac, pe_client_mac];
    for mac_fn in macs {
        let mut c = admin_conn(&root);
        let ch = ctl_challenge(&mut c).unwrap();
        let k_auth = k_auth_for(PASSWORD, &ch.salt, ch.kdf_id);
        let nonce_c = rand_nonce();
        c.send(&ClientMsg::CtlAuthResponse {
            nonce_c: hex_lower(&nonce_c),
            client_mac: hex_lower(&mac_fn(&k_auth, &ch.nonce_s, &nonce_c)),
        })
        .unwrap();
        expect_error(&mut c, ErrorCode::AuthFailed);
        c.expect_closed();
    }
}

#[test]
fn ctl_splice_unlock_mac_as_ctl_auth_response_fails() {
    let (root, _d) = running();
    let mut c = admin_conn(&root);
    let ch = ctl_challenge(&mut c).unwrap();
    let k_auth = k_auth_for(PASSWORD, &ch.salt, ch.kdf_id);
    let nonce_c = rand_nonce();
    c.send(&ClientMsg::CtlAuthResponse {
        nonce_c: hex_lower(&nonce_c),
        client_mac: hex_lower(&ctl_unlock_client_mac(&k_auth, &ch.nonce_s, &nonce_c, 3600)),
    })
    .unwrap();
    expect_error(&mut c, ErrorCode::AuthFailed);
    c.expect_closed();
}

#[test]
fn ctl_splice_unlock_mac_with_tampered_ttl_wrong_password_or_tampered() {
    let (root, _d) = ctl_locked();
    let mut c = admin_conn(&root);
    let ch = ctl_challenge(&mut c).unwrap();
    assert!(ch.locked);
    let reply = ctl_unlock_raw(&mut c, &ch, &ch.root_key(PASSWORD), 3600, 7200);
    expect_error_msg(reply, ErrorCode::WrongPasswordOrTampered);
    c.expect_closed();
    assert!(is_locked(&root));
}

// ---------------------------------------------------------------------------
// Framing integrity.
// ---------------------------------------------------------------------------

/// Sends `msg` on `s` and expects a plain audited `protocol_violation` and
/// a closed connection.
#[track_caller]
fn expect_ctl_integrity_violation(root: &TestRoot, s: &mut CtlSess, msg: &ClientMsg) {
    let before = events(root, "protocol_violation").len();
    s.conn.send(msg).unwrap();
    expect_error(&mut s.conn, ErrorCode::ProtocolViolation);
    s.conn.expect_closed();
    assert_eq!(events(root, "protocol_violation").len(), before + 1);
}

#[test]
fn ctl_integrity_bad_mac() {
    let (root, _d) = running();
    let mut s = ctl_session(&root);
    let msg = match seal_ctl_request(&s.k_sess, 1, &CtlRequest::Ping {}).unwrap() {
        ClientMsg::Ctl { seq, body_b64, mac } => {
            let mut raw = hex_decode::<32>(&mac).unwrap();
            raw[0] ^= 1;
            ClientMsg::Ctl {
                seq,
                body_b64,
                mac: hex_lower(&raw),
            }
        }
        other => panic!("unexpected {other:?}"),
    };
    expect_ctl_integrity_violation(&root, &mut s, &msg);
}

#[test]
fn ctl_integrity_bad_base64() {
    let (root, _d) = running();
    let mut s = ctl_session(&root);
    let msg = ClientMsg::Ctl {
        seq: 1,
        body_b64: "!!not base64!!".into(),
        mac: hex_lower(&ctl_request_mac(&s.k_sess, 1, b"!!not base64!!")),
    };
    expect_ctl_integrity_violation(&root, &mut s, &msg);
}

#[test]
fn ctl_integrity_seq_replay() {
    let (root, _d) = running();
    let mut s = ctl_session(&root);
    let first = seal_ctl_request(&s.k_sess, 1, &CtlRequest::Ping {}).unwrap();
    s.conn.send(&first).unwrap();
    let reply = s.recv_raw();
    assert!(matches!(s.open(reply), CtlReply::Pong {}));
    expect_ctl_integrity_violation(&root, &mut s, &first);
}

#[test]
fn ctl_integrity_seq_skip() {
    let (root, _d) = running();
    let mut s = ctl_session(&root);
    let skipped = seal_ctl_request(&s.k_sess, 2, &CtlRequest::Ping {}).unwrap();
    expect_ctl_integrity_violation(&root, &mut s, &skipped);
}

// ---------------------------------------------------------------------------
// `ping` / `status` / `extend_ttl` / epoch.
// ---------------------------------------------------------------------------

#[test]
fn ctl_ops_ping_pong() {
    let (root, _d) = running();
    let mut s = ctl_session(&root);
    for want_seq in 1..=3 {
        assert_eq!(s.next_seq, want_seq);
        assert!(matches!(s.call(&CtlRequest::Ping {}), CtlReply::Pong {}));
    }
}

#[test]
fn ctl_ops_status_includes_ttl_cap() {
    let (root, _d) = running();
    let mut s = ctl_session(&root);
    match s.call(&CtlRequest::Status {}) {
        CtlReply::Status { status } => {
            assert!(!status.locked);
            assert!(status.session_ttl_cap_secs.is_some(), "{status:?}");
        }
        other => panic!("expected status, got {other:?}"),
    }
}

#[test]
fn ctl_ops_extend_ttl_clamps_and_wakes_timer() {
    let (root, _d) = running();
    let mut s = ctl_session(&root);
    match s.call(&CtlRequest::ExtendTtl {
        ttl_secs: 10_000_000,
    }) {
        CtlReply::ExtendTtl { ttl_secs, status } => {
            assert_eq!(Some(ttl_secs), status.session_ttl_cap_secs, "{status:?}");
            assert!(ttl_secs < 10_000_000);
        }
        other => panic!("expected extend_ttl, got {other:?}"),
    }
    match s.call(&CtlRequest::ExtendTtl { ttl_secs: 1 }) {
        CtlReply::ExtendTtl { ttl_secs, .. } => assert_eq!(ttl_secs, 1),
        other => panic!("expected extend_ttl, got {other:?}"),
    }
    assert!(wait_until(Duration::from_secs(5), || is_locked(&root)));
}

#[test]
fn ctl_ops_extend_ttl_zero_macd_invalid_request() {
    let (root, _d) = running();
    let mut s = ctl_session(&root);
    let message = expect_ctl_error(
        s.call(&CtlRequest::ExtendTtl { ttl_secs: 0 }),
        ErrorCode::InvalidRequest,
    );
    assert_eq!(message, "ttl_secs must be at least 1");
    s.conn.expect_closed();
}

#[test]
fn ctl_epoch_lock_unlock_between_ops_vault_locked() {
    let (root, _d) = running();
    let mut s = ctl_session(&root);
    assert!(matches!(s.call(&CtlRequest::Ping {}), CtlReply::Pong {}));
    lock(&root);
    drop(unlock(&root));
    let message = expect_ctl_error(s.call(&CtlRequest::Ping {}), ErrorCode::VaultLocked);
    assert_eq!(message, "vault was locked since this session started");
    s.conn.expect_closed();
}

// ---------------------------------------------------------------------------
// `ctl_unlock`.
// ---------------------------------------------------------------------------

/// Locks the vault and unlocks it with `ctl_unlock` on a new connection,
/// which is returned.
fn ctl_unlocked_conn(root: &TestRoot) -> Conn {
    lock(root);
    let mut c = admin_conn(root);
    let ch = ctl_challenge(&mut c).unwrap();
    assert!(ch.locked);
    match ctl_unlock_raw(&mut c, &ch, &ch.root_key(PASSWORD), 600, 600) {
        DaemonMsg::CtlUnlockOk { .. } => c,
        other => panic!("ctl_unlock failed: {other:?}"),
    }
}

#[test]
fn ctl_unlock_unlocks_audits_and_binds_sockets() {
    let (root, _d) = ctl_locked();
    let exec = tool_copy(&root, "fake");
    sign_offline(
        &root,
        PolicyScope::Global,
        &policy_text_with(&exec, &root.project(), 2, &[]),
    );
    let mut c = admin_conn(&root);
    let ch = ctl_challenge(&mut c).unwrap();
    assert!(ch.locked);
    let root_key = ch.root_key(PASSWORD);
    let k_auth = derive_keys(&root_key).k_auth;
    let ttl = match ctl_unlock_raw(&mut c, &ch, &root_key, 10_000_000, 10_000_000) {
        DaemonMsg::CtlUnlockOk {
            server_mac,
            ttl_secs,
        } => {
            assert_eq!(
                server_mac,
                hex_lower(&ctl_unlock_server_mac(
                    &k_auth,
                    &ch.nonce_s,
                    &UNLOCK_NONCE_C,
                    ttl_secs
                ))
            );
            ttl_secs
        }
        other => panic!("ctl_unlock failed: {other:?}"),
    };
    let st = status(&mut admin_conn(&root));
    assert!(!st.locked);
    assert_eq!(Some(ttl), st.session_ttl_cap_secs);
    for event in ["admin_auth", "unlock"] {
        let entries = events(&root, event);
        let last = entries.last().expect(event);
        assert_eq!(last["socket"], "admin:ctl", "{last:?}");
    }
    assert_eq!(
        events(&root, "admin_auth").last().unwrap()["decision"],
        "allowed"
    );
    assert!(wait_until(Duration::from_secs(10), || root
        .named_sock()
        .exists()));
}

#[test]
fn ctl_unlock_connection_stays_unauthenticated() {
    let (root, _d) = ctl_locked();
    let mut c = ctl_unlocked_conn(&root);
    assert!(!status(&mut c).locked);
    c.send(&ClientMsg::Ctl {
        seq: 1,
        body_b64: B64.encode(br#"{"op":"ping"}"#),
        mac: hex_lower(&[0u8; 32]),
    })
    .unwrap();
    let message = expect_error(&mut c, ErrorCode::InvalidRequest);
    assert_eq!(message, "no control session");
    c.expect_closed();

    let forbidden = [
        ClientMsg::SecretList,
        ClientMsg::ExtendTtl { ttl_secs: 60 },
        ClientMsg::AuditTail { n: 5 },
    ];
    for msg in forbidden {
        // Each error closes the connection: unlock again on a fresh one.
        let mut c = ctl_unlocked_conn(&root);
        c.send(&msg).unwrap();
        expect_error(&mut c, ErrorCode::AuthFailed);
        c.expect_closed();
    }
}

#[test]
fn ctl_unlock_with_unlocked_challenge_invalid_request() {
    let (root, _d) = running();
    let mut c = admin_conn(&root);
    let ch = ctl_challenge(&mut c).unwrap();
    assert!(!ch.locked);
    let message = expect_error_msg(
        ctl_unlock_raw(&mut c, &ch, &ch.root_key(PASSWORD), 600, 600),
        ErrorCode::InvalidRequest,
    );
    assert_eq!(message, "challenge was issued while unlocked");
    c.expect_closed();
}

#[test]
fn ctl_unlock_on_unlocked_vault_invalid_request() {
    let (root, _d) = ctl_locked();
    let mut a = admin_conn(&root);
    let ch = ctl_challenge(&mut a).unwrap();
    assert!(ch.locked);
    drop(unlock(&root));
    let message = expect_error_msg(
        ctl_unlock_raw(&mut a, &ch, &ch.root_key(PASSWORD), 600, 600),
        ErrorCode::InvalidRequest,
    );
    assert_eq!(message, "vault already unlocked");
    a.expect_closed();
}

#[test]
fn ctl_unlock_wrong_root_wrong_password_or_tampered_null_mac_audit() {
    let (root, _d) = ctl_locked();
    let mut c = admin_conn(&root);
    let ch = ctl_challenge(&mut c).unwrap();
    let reply = ctl_unlock_raw(&mut c, &ch, &ch.root_key("not the password"), 600, 600);
    expect_error_msg(reply, ErrorCode::WrongPasswordOrTampered);
    c.expect_closed();
    let entries = events(&root, "admin_auth");
    let last = entries.last().expect("admin_auth entry");
    assert_eq!(last["decision"], "denied");
    assert_eq!(last["code"], "wrong_password_or_tampered");
    assert_eq!(last["socket"], "admin:ctl");
    assert!(
        last["mac"].is_null() || last["mac"] == hex_lower(&[0u8; 32]),
        "{last:?}"
    );
    assert!(is_locked(&root));
}

#[test]
fn ctl_unlock_parallel_burst_serializes() {
    let (root, _d) = ctl_locked();
    let mut pending = Vec::new();
    for _ in 0..8 {
        let mut c = admin_conn(&root);
        let ch = ctl_challenge(&mut c).unwrap();
        assert!(ch.locked);
        pending.push((c, ch));
    }
    let replies: Vec<DaemonMsg> = std::thread::scope(|s| {
        let handles: Vec<_> = pending
            .into_iter()
            .map(|(mut c, ch)| {
                s.spawn(move || {
                    let rk = ch.root_key("not the password");
                    ctl_unlock_raw(&mut c, &ch, &rk, 600, 600)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let failed = replies
        .iter()
        .filter(|m| {
            matches!(
                m,
                DaemonMsg::Error {
                    code: ErrorCode::WrongPasswordOrTampered,
                    ..
                }
            )
        })
        .count();
    let limited = replies
        .iter()
        .filter(|m| matches!(m, DaemonMsg::RateLimited { .. }))
        .count();
    assert_eq!(failed + limited, 8, "{replies:?}");
    assert!(failed <= 5, "{replies:?}");
}

#[test]
fn ctl_unlock_on_authenticated_connection_invalid_request_without_root_frame() {
    let (root, _d) = running();
    let mut c = auth(&root);
    c.send(&ClientMsg::CtlUnlock {
        nonce_c: hex_lower(&[1u8; 32]),
        client_mac: hex_lower(&[2u8; 32]),
        ttl_secs: 600,
    })
    .unwrap();
    // No `RootKey` frame follows: the reply must not wait for one.
    let message = expect_error(&mut c, ErrorCode::InvalidRequest);
    assert_eq!(message, "already authenticated");
    c.expect_closed();
}

// ---------------------------------------------------------------------------
// `audit_tail` / `audit_verify`.
// ---------------------------------------------------------------------------

#[test]
fn ctl_ops_audit_tail_returns_raw_json_lines() {
    let (root, _d) = running();
    let mut s = ctl_session(&root);
    match s.call(&CtlRequest::AuditTail { n: 50 }) {
        CtlReply::AuditTail {
            lines,
            cut,
            requested,
            truncated,
        } => {
            assert!(!lines.is_empty());
            assert!(cut.is_empty());
            assert_eq!(requested, 50);
            assert!(!truncated);
            let mut prev = None;
            for line in &lines {
                let v: serde_json::Value = serde_json::from_str(line).unwrap();
                assert!(v.get("event").is_some(), "{line}");
                let seq = v["seq"].as_u64().unwrap();
                assert!(prev.is_none_or(|p| p < seq), "{lines:?}");
                prev = Some(seq);
            }
        }
        other => panic!("expected audit_tail, got {other:?}"),
    }
}

#[test]
fn ctl_ops_audit_tail_oversized_lines_cut_and_truncated_within_frame() {
    let (root, _d) = running();
    let mut s = ctl_session(&root);
    let mut log = std::fs::OpenOptions::new()
        .append(true)
        .open(root.paths().audit_log())
        .unwrap();
    let mut line = vec![b'x'; 100_000];
    line.push(b'\n');
    for _ in 0..15 {
        log.write_all(&line).unwrap();
    }
    drop(log);
    let req = seal_ctl_request(&s.k_sess, s.next_seq, &CtlRequest::AuditTail { n: 2000 }).unwrap();
    s.conn.send(&req).unwrap();
    let frame = s
        .conn
        .reader
        .read_frame(IdlePolicy::Deadline)
        .unwrap()
        .expect("reply");
    assert!(frame.body.len() < MAX_FRAME_LEN, "{}", frame.body.len());
    let msg = parse_control(&frame).unwrap();
    match s.open(msg) {
        CtlReply::AuditTail {
            lines,
            cut,
            requested,
            truncated,
        } => {
            assert!(truncated);
            assert_eq!(requested, 2000);
            assert!(!cut.is_empty());
            assert!(cut.windows(2).all(|w| w[0] < w[1]), "{cut:?}");
            for &i in &cut {
                assert!(lines[i].len() <= CTL_AUDIT_LINE_MAX);
            }
        }
        other => panic!("expected audit_tail, got {other:?}"),
    }
}

#[test]
fn ctl_ops_audit_tail_n_out_of_range_macd_invalid_request() {
    let (root, _d) = running();
    for n in [0, 2001] {
        let mut s = ctl_session(&root);
        let message = expect_ctl_error(
            s.call(&CtlRequest::AuditTail { n }),
            ErrorCode::InvalidRequest,
        );
        assert_eq!(message, "n must be in 1..=2000");
        s.conn.expect_closed();
    }
}

#[test]
fn ctl_ops_audit_verify_matches_admin_audit_verify() {
    let (root, _d) = running();
    let mut s = ctl_session(&root);
    let mut c = auth(&root);
    let ctl = s.call(&CtlRequest::AuditVerify {});
    c.send(&ClientMsg::AuditVerify).unwrap();
    let admin = c.recv().unwrap();
    match (ctl, admin) {
        (
            CtlReply::AuditVerify {
                ok,
                files,
                entries,
                checkpoints,
                info,
                warnings,
                error,
                ..
            },
            DaemonMsg::AuditVerifyReply {
                ok: a_ok,
                files: a_files,
                entries: a_entries,
                checkpoints: a_checkpoints,
                info: a_info,
                warnings: a_warnings,
                error: a_error,
            },
        ) => {
            assert!(ok, "{error:?}");
            assert_eq!(
                (ok, files, entries, checkpoints, &error),
                (a_ok, a_files, a_entries, a_checkpoints, &a_error)
            );
            assert!(a_info.starts_with(&info), "{info:?} vs {a_info:?}");
            assert!(
                a_warnings.starts_with(&warnings),
                "{warnings:?} vs {a_warnings:?}"
            );
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn ctl_ops_audit_verify_detects_tampered_line() {
    let (root, _d) = running();
    let mut s = ctl_session(&root);
    let path = root.paths().audit_log();
    let text = std::fs::read_to_string(&path).unwrap();
    let at = text.find("\"ts\":\"").unwrap() + 6;
    let mut bytes = text.into_bytes();
    bytes[at] = if bytes[at] == b'2' { b'3' } else { b'2' };
    std::fs::write(&path, bytes).unwrap();
    match s.call(&CtlRequest::AuditVerify {}) {
        CtlReply::AuditVerify { ok, error, .. } => {
            assert!(!ok);
            assert!(error.is_some());
        }
        other => panic!("expected audit_verify, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// `pvault ctl-stdio [--control-only]`.
// ---------------------------------------------------------------------------

const CONTROL_ONLY_WARNING: &str =
    "pvault: warning: the running daemon is a different pvault binary; relaying control frames only";

fn spawn_ctl_stdio(root: &TestRoot, exe: &Path, control_only: bool) -> Child {
    let mut cmd = pvault_at(root, exe);
    cmd.arg("ctl-stdio");
    if control_only {
        cmd.arg("--control-only");
    }
    spawn_retry(
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    )
}

/// A daemon running from copy A of the binary (initialized `root`); the
/// test gets copy B's path (a different, "newer" `pvault`).
fn stale_daemon(root: &TestRoot) -> (tempfile::TempDir, PathBuf, DaemonGuard) {
    let bins = tempfile::Builder::new()
        .prefix("pvbin")
        .tempdir_in("/tmp")
        .unwrap();
    let bin_a = copy_binary(&bins.path().join("a"));
    let bin_b = copy_binary(&bins.path().join("b"));
    let mut cmd = pvault_at(root, &bin_a);
    cmd.arg("daemon")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let child = spawn_retry(&mut cmd);
    let admin_sock = root.paths().admin_sock();
    let guard = DaemonGuard {
        child: Some(child),
        admin_sock: admin_sock.clone(),
    };
    assert!(
        wait_until(Duration::from_secs(15), || Conn::hello(
            &admin_sock,
            Role::Admin
        )
        .is_ok()),
        "daemon A did not come up"
    );
    (bins, bin_b, guard)
}

/// Waits for the relay to exit; returns its exit code, stderr and stdout.
fn relay_exit(child: &mut Child) -> (Option<i32>, String, Vec<u8>) {
    let status = wait_with_timeout(child, Duration::from_secs(10)).expect("relay hung");
    let err = child_stderr(child);
    let mut out = Vec::new();
    child.stdout.take().unwrap().read_to_end(&mut out).unwrap();
    (status.code(), err, out)
}

#[test]
fn ctl_stdio_rejects_secret_in_and_stdin_frames() {
    let (root, _d) = running();
    for ty in [FrameType::SecretIn, FrameType::Stdin] {
        let mut child = spawn_ctl_stdio(&root, Path::new(BIN), false);
        let mut w = child.stdin.take().unwrap();
        write_frame(&mut w, ty, b"not forwarded").unwrap();
        let (code, err, out) = relay_exit(&mut child);
        assert_eq!(code, Some(1), "{ty:?}: {err}");
        assert!(err.contains("pvault: protocol_violation: "), "{err}");
        assert!(!err.contains("not forwarded"), "{err}");
        assert!(out.is_empty(), "{ty:?}");
        drop(w);
    }
}

#[test]
fn ctl_stdio_relays_root_key_to_trusted_daemon() {
    let (root, _d) = running();
    lock(&root);
    let mut child = spawn_ctl_stdio(&root, Path::new(BIN), false);
    let mut w = child.stdin.take().unwrap();
    let mut r = child.stdout.take().unwrap();
    write_control(&mut w, &hello_msg(Role::Admin)).unwrap();
    assert!(matches!(recv_over(&mut r), DaemonMsg::HelloOk { proto: 1 }));
    write_control(&mut w, &ClientMsg::CtlAuthInit).unwrap();
    let ch = match recv_over(&mut r) {
        DaemonMsg::CtlChallenge {
            nonce_s,
            salt,
            kdf_id,
            locked,
        } => CtlCh {
            nonce_s: hex_decode::<32>(&nonce_s).unwrap(),
            salt: hex_decode::<16>(&salt).unwrap(),
            kdf_id,
            locked,
        },
        other => panic!("unexpected {other:?}"),
    };
    assert!(ch.locked);
    let root_key = ch.root_key(PASSWORD);
    let k_auth = derive_keys(&root_key).k_auth;
    let mac = ctl_unlock_client_mac(&k_auth, &ch.nonce_s, &UNLOCK_NONCE_C, 600);
    write_control(
        &mut w,
        &ClientMsg::CtlUnlock {
            nonce_c: hex_lower(&UNLOCK_NONCE_C),
            client_mac: hex_lower(&mac),
            ttl_secs: 600,
        },
    )
    .unwrap();
    write_frame(&mut w, FrameType::RootKey, root_key.as_bytes()).unwrap();
    match recv_over(&mut r) {
        DaemonMsg::CtlUnlockOk {
            server_mac,
            ttl_secs,
        } => assert_eq!(
            server_mac,
            hex_lower(&ctl_unlock_server_mac(
                &k_auth,
                &ch.nonce_s,
                &UNLOCK_NONCE_C,
                ttl_secs
            ))
        ),
        other => panic!("unexpected {other:?}"),
    }
    assert!(!is_locked(&root));
    drop(w);
    let status = wait_with_timeout(&mut child, Duration::from_secs(5)).expect("relay hung");
    let err = child_stderr(&mut child);
    assert_eq!(status.code(), Some(0), "{err}");
}

#[test]
fn ctl_stdio_stale_binary_exits_daemon_stale_binary() {
    let root = TestRoot::new();
    init_fast(&root);
    let (_bins, bin_b, _d) = stale_daemon(&root);
    let mut relay = spawn_ctl_stdio(&root, &bin_b, false);
    let (code, err, out) = relay_exit(&mut relay);
    assert_eq!(code, Some(1), "{err}");
    assert_eq!(
        err,
        "pvault: daemon_stale_binary: daemon is running an older build; run pvault daemon --stop\n"
    );
    assert!(out.is_empty());
}

#[test]
fn ctl_stdio_control_only_stale_relays_lock_with_warning() {
    let root = TestRoot::new();
    init_fast(&root);
    let (_bins, bin_b, _d) = stale_daemon(&root);
    drop(unlock(&root));
    assert!(!is_locked(&root));
    let mut child = spawn_ctl_stdio(&root, &bin_b, true);
    let mut w = child.stdin.take().unwrap();
    let mut r = child.stdout.take().unwrap();
    write_control(&mut w, &hello_msg(Role::Admin)).unwrap();
    assert!(matches!(recv_over(&mut r), DaemonMsg::HelloOk { proto: 1 }));
    write_control(&mut w, &ClientMsg::Lock).unwrap();
    assert!(matches!(recv_over(&mut r), DaemonMsg::Ok));
    assert!(is_locked(&root));
    drop(w);
    let status = wait_with_timeout(&mut child, Duration::from_secs(5)).expect("relay hung");
    let err = child_stderr(&mut child);
    assert_eq!(status.code(), Some(0), "{err}");
    assert!(err.starts_with(CONTROL_ONLY_WARNING), "{err}");
}

#[test]
fn ctl_stdio_control_only_rejects_root_key() {
    let (root, _d) = running();
    let mut child = spawn_ctl_stdio(&root, Path::new(BIN), true);
    let mut w = child.stdin.take().unwrap();
    write_frame(&mut w, FrameType::RootKey, &[7u8; 32]).unwrap();
    let (code, err, out) = relay_exit(&mut child);
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("pvault: protocol_violation: "), "{err}");
    assert!(out.is_empty());
    drop(w);
}

// ---------------------------------------------------------------------------
// Golden NDJSON fixture.
// ---------------------------------------------------------------------------

#[test]
fn swift_fixture_matches_ctl_client_ndjson() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let rust_fixture = manifest_dir.join("tests/fixtures/ctl-client.ndjson");
    let swift_fixture =
        manifest_dir.join("../macos/Tests/PvaultMenuBarTests/Fixtures/ctl-client.ndjson");
    let rust_bytes = std::fs::read(&rust_fixture)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", rust_fixture.display()));
    let swift_bytes = std::fs::read(&swift_fixture)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", swift_fixture.display()));
    assert!(!rust_bytes.is_empty());
    assert!(
        swift_bytes == rust_bytes,
        "{} differs from {}",
        swift_fixture.display(),
        rust_fixture.display()
    );
}

// ---------------------------------------------------------------------------
// `pvault ctl-client` with the local transport.
// ---------------------------------------------------------------------------

/// A running `pvault ctl-client`: its stdin and a channel of the NDJSON
/// events it prints.
struct CtlClientProc {
    child: Child,
    stdin: Option<std::process::ChildStdin>,
    events: std::sync::mpsc::Receiver<serde_json::Value>,
}

impl CtlClientProc {
    fn spawn(root: &TestRoot, args: &[&str], env: &[(&str, &str)]) -> Self {
        Self::spawn_at(root, Path::new(BIN), args, env)
    }

    fn spawn_at(root: &TestRoot, exe: &Path, args: &[&str], env: &[(&str, &str)]) -> Self {
        let mut cmd = pvault_at(root, exe);
        cmd.arg("ctl-client")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in env {
            cmd.env(k, v);
        }
        let mut child = spawn_retry(&mut cmd);
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().unwrap();
        let (tx, events) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            use std::io::BufRead;
            for line in std::io::BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                let v: serde_json::Value = serde_json::from_str(&line)
                    .unwrap_or_else(|e| panic!("stdout line is not JSON ({e}): {line}"));
                if tx.send(v).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            stdin,
            events,
        }
    }

    fn send(&mut self, line: &str) {
        let w = self.stdin.as_mut().unwrap();
        w.write_all(line.as_bytes()).unwrap();
        w.write_all(b"\n").unwrap();
        w.flush().unwrap();
    }

    /// The next event.
    #[track_caller]
    fn next(&self) -> serde_json::Value {
        self.events
            .recv_timeout(Duration::from_secs(30))
            .unwrap_or_else(|e| panic!("no event: {e}"))
    }

    /// Closes stdin and waits for exit; returns the exit code and stderr.
    /// No further events may follow.
    fn finish(mut self) -> (i32, String) {
        drop(self.stdin.take());
        let status = wait_with_timeout(&mut self.child, Duration::from_secs(15))
            .expect("ctl-client did not exit");
        let err = child_stderr(&mut self.child);
        let rest: Vec<_> = self.events.iter().collect();
        assert!(rest.is_empty(), "unexpected events {rest:?}");
        (status.code().expect("exit code"), err)
    }
}

fn hex(s: &str) -> String {
    hex_lower(s.as_bytes())
}

/// The next event must be of kind `kind`.
#[track_caller]
fn expect_event(c: &CtlClientProc, kind: &str) -> serde_json::Value {
    let v = c.next();
    assert_eq!(v["event"], kind, "{v}");
    v
}

/// The next event must be `error{code}`.
#[track_caller]
fn expect_ctl_client_error(c: &CtlClientProc, code: &str) -> serde_json::Value {
    let v = expect_event(c, "error");
    assert_eq!(v["code"], code, "{v}");
    v
}

fn init_line(password: &str) -> String {
    format!(
        "{{\"cmd\":\"init\",\"password_hex\":\"{}\"}}",
        hex(password)
    )
}

fn unlock_line(password: &str, ttl_secs: u64) -> String {
    format!(
        "{{\"cmd\":\"unlock\",\"password_hex\":\"{}\",\"ttl_secs\":{ttl_secs}}}",
        hex(password)
    )
}

/// `kdf` then `ready{session}`; returns the `kdf` event.
#[track_caller]
fn expect_session_ready(c: &CtlClientProc) -> serde_json::Value {
    let kdf = expect_event(c, "kdf");
    assert_eq!(kdf["locked"], false, "{kdf}");
    let ready = expect_event(c, "ready");
    assert_eq!(ready["auth"], "session", "{ready}");
    kdf
}

#[test]
fn ctl_client_plain_status_and_lock() {
    let (root, _d) = running();
    let mut c = CtlClientProc::spawn(&root, &[], &[]);
    c.send(r#"{"cmd":"init"}"#);
    assert_eq!(expect_event(&c, "ready")["auth"], "none");
    c.send(r#"{"cmd":"status"}"#);
    let st = expect_event(&c, "status");
    assert_eq!(st["authenticated"], false, "{st}");
    assert_eq!(st["status"]["locked"], false, "{st}");
    c.send(r#"{"cmd":"lock"}"#);
    let locked = expect_event(&c, "locked");
    assert_eq!(locked["status"]["locked"], true, "{locked}");
    let (code, err) = c.finish();
    assert_eq!(code, 0, "{err}");
    assert!(is_locked(&root));
}

#[test]
fn ctl_client_session_extend_tail_verify() {
    let (root, _d) = running();
    let mut c = CtlClientProc::spawn(&root, &[], &[]);
    c.send(&init_line(PASSWORD));
    let kdf = expect_session_ready(&c);
    assert_eq!(kdf["kdf_id"], 254);
    assert_eq!(kdf["salt"].as_str().unwrap().len(), 32);

    c.send(r#"{"cmd":"extend_ttl","ttl_secs":3600}"#);
    let ext = expect_event(&c, "ttl_extended");
    assert_eq!(ext["ttl_secs"], 3600, "{ext}");
    assert_eq!(ext["status"]["locked"], false, "{ext}");

    c.send(r#"{"cmd":"audit_tail","n":50}"#);
    let tail = expect_event(&c, "audit_tail");
    assert_eq!(tail["requested"], 50);
    let lines = tail["lines"].as_array().unwrap();
    assert!(!lines.is_empty());
    for line in lines {
        let v: serde_json::Value = serde_json::from_str(line.as_str().unwrap()).unwrap();
        assert!(v.get("event").is_some(), "{v}");
    }

    c.send(r#"{"cmd":"audit_verify"}"#);
    let verify = expect_event(&c, "audit_verify");
    assert_eq!(verify["ok"], true, "{verify}");

    c.send(r#"{"cmd":"status"}"#);
    let st = expect_event(&c, "status");
    assert_eq!(st["authenticated"], true, "{st}");
    assert!(st["status"]["session_ttl_cap_secs"].is_u64(), "{st}");
    let (code, err) = c.finish();
    assert_eq!(code, 0, "{err}");
}

#[test]
fn ctl_client_unlock_locked_vault() {
    let (root, _d) = running();
    lock(&root);
    let mut c = CtlClientProc::spawn(&root, &[], &[]);
    c.send(&unlock_line(PASSWORD, 3600));
    let kdf = expect_event(&c, "kdf");
    assert_eq!(kdf["locked"], true, "{kdf}");
    let unlocked = expect_event(&c, "unlocked");
    assert_eq!(unlocked["ttl_secs"], 3600, "{unlocked}");
    assert_eq!(unlocked["status"]["locked"], false, "{unlocked}");
    c.send(r#"{"cmd":"status"}"#);
    let st = expect_event(&c, "status");
    assert_eq!(st["authenticated"], false, "{st}");
    assert_eq!(st["status"]["locked"], false, "{st}");
    let (code, err) = c.finish();
    assert_eq!(code, 0, "{err}");
    assert!(!is_locked(&root));
    let last = events(&root, "unlock").pop().expect("unlock entry");
    assert_eq!(last["socket"], "admin:ctl", "{last}");
}

#[test]
fn ctl_client_unlock_already_unlocked_sends_no_root() {
    let (root, _d) = running();
    let unlocks = events(&root, "unlock").len();
    let ctl_auths = events(&root, "ctl_auth").len();
    let mut c = CtlClientProc::spawn(&root, &[], &[]);
    c.send(&unlock_line(PASSWORD, 3600));
    let kdf = expect_event(&c, "kdf");
    assert_eq!(kdf["locked"], false, "{kdf}");
    let already = expect_event(&c, "already_unlocked");
    assert_eq!(already["status"]["locked"], false, "{already}");
    let auths = events(&root, "ctl_auth");
    assert_eq!(auths.len(), ctl_auths + 1, "{auths:?}");
    assert_eq!(auths.last().unwrap()["decision"], "allowed");
    assert_eq!(events(&root, "unlock").len(), unlocks);
    c.send(r#"{"cmd":"lock"}"#);
    let err = expect_ctl_client_error(&c, "invalid_request");
    assert_eq!(err["message"], "command not allowed in this mode");
    let (code, stderr) = c.finish();
    assert_eq!(code, 1, "{stderr}");
    assert!(!is_locked(&root));
}

#[test]
fn ctl_client_init_password_on_locked_vault_is_vault_locked_without_ctl_auth() {
    let (root, _d) = running();
    lock(&root);
    let mut c = CtlClientProc::spawn(&root, &[], &[]);
    c.send(&init_line(PASSWORD));
    let kdf = expect_event(&c, "kdf");
    assert_eq!(kdf["locked"], true, "{kdf}");
    expect_ctl_client_error(&c, "vault_locked");
    let (code, stderr) = c.finish();
    assert_eq!(code, 1, "{stderr}");
    assert!(events(&root, "ctl_auth").is_empty());
}

#[test]
fn ctl_client_kdf_pin_mismatch_exits_1_before_auth() {
    let (root, _d) = running();
    let pin = format!("{}:254", "0".repeat(32));
    let mut c = CtlClientProc::spawn(&root, &["--kdf-pin", &pin], &[]);
    c.send(&init_line(PASSWORD));
    let kdf = expect_event(&c, "kdf");
    let err = expect_ctl_client_error(&c, "kdf_pin_mismatch");
    assert_eq!(err["salt"], kdf["salt"]);
    assert_ne!(err["salt"], "0".repeat(32));
    assert_eq!(err["kdf_id"], 254);
    let (code, stderr) = c.finish();
    assert_eq!(code, 1, "{stderr}");
    assert!(events(&root, "ctl_auth").is_empty());
}

#[test]
fn ctl_client_wrong_password_session_auth_failed() {
    let (root, _d) = running();
    let mut c = CtlClientProc::spawn(&root, &[], &[]);
    c.send(&init_line("not the password"));
    expect_event(&c, "kdf");
    let err = expect_ctl_client_error(&c, "auth_failed");
    assert_eq!(err["message"], "control authentication failed");
    let (code, stderr) = c.finish();
    assert_eq!(code, 1, "{stderr}");
    let auths = events(&root, "ctl_auth");
    assert_eq!(auths.len(), 1, "{auths:?}");
    assert_eq!(auths[0]["decision"], "denied");
}

#[test]
fn ctl_client_wrong_password_unlock_wrong_password_or_tampered() {
    let (root, _d) = running();
    lock(&root);
    let mut c = CtlClientProc::spawn(&root, &[], &[]);
    c.send(&unlock_line("not the password", 3600));
    assert_eq!(expect_event(&c, "kdf")["locked"], true);
    expect_ctl_client_error(&c, "wrong_password_or_tampered");
    let (code, stderr) = c.finish();
    assert_eq!(code, 1, "{stderr}");
    assert!(is_locked(&root));
}

#[test]
fn ctl_client_keepalive_survives_idle() {
    let root = TestRoot::new();
    init_fast(&root);
    let _d = start_daemon_with_env(&root, &[("PVAULT_TEST_FRAME_TIMEOUT_MS", "500")]);
    drop(unlock(&root));
    let mut c = CtlClientProc::spawn(&root, &[], &[("PVAULT_TEST_PE_KEEPALIVE_MS", "150")]);
    c.send(&init_line(PASSWORD));
    expect_session_ready(&c);
    std::thread::sleep(Duration::from_secs(2));
    c.send(r#"{"cmd":"status"}"#);
    let st = expect_event(&c, "status");
    assert_eq!(st["authenticated"], true, "{st}");
    let (code, stderr) = c.finish();
    assert_eq!(code, 0, "{stderr}");
}

#[test]
fn ctl_client_session_expired() {
    let (root, _d) = running();
    let mut c = CtlClientProc::spawn(&root, &[], &[("PVAULT_TEST_PE_SESSION_MAX_MS", "200")]);
    c.send(&init_line(PASSWORD));
    expect_session_ready(&c);
    std::thread::sleep(Duration::from_secs(1));
    let err = expect_ctl_client_error(&c, "session_expired");
    assert_eq!(err["message"], "control session expired");
    let (code, stderr) = c.finish();
    assert_eq!(code, 1, "{stderr}");
}

#[test]
fn ctl_client_first_command_must_be_init_or_unlock() {
    let root = TestRoot::new();
    init_fast(&root);
    let mut c = CtlClientProc::spawn(&root, &[], &[]);
    c.send(r#"{"cmd":"status"}"#);
    let err = expect_ctl_client_error(&c, "invalid_request");
    assert_eq!(err["message"], "first command must be init or unlock");
    let (code, stderr) = c.finish();
    assert_eq!(code, 1, "{stderr}");
}

#[test]
fn ctl_client_command_outside_mode_invalid_request() {
    let (root, _d) = running();
    let mut c = CtlClientProc::spawn(&root, &[], &[]);
    c.send(r#"{"cmd":"init"}"#);
    assert_eq!(expect_event(&c, "ready")["auth"], "none");
    c.send(r#"{"cmd":"extend_ttl","ttl_secs":60}"#);
    let err = expect_ctl_client_error(&c, "invalid_request");
    assert_eq!(err["message"], "command not allowed in this mode");
    let (code, stderr) = c.finish();
    assert_eq!(code, 1, "{stderr}");
}

#[test]
fn ctl_client_stdin_eof_exits_0() {
    let (root, _d) = running();
    // EOF before any command.
    let c = CtlClientProc::spawn(&root, &[], &[]);
    let (code, stderr) = c.finish();
    assert_eq!(code, 0, "{stderr}");
    // EOF after `ready{none}`.
    let mut c = CtlClientProc::spawn(&root, &[], &[]);
    c.send(r#"{"cmd":"init"}"#);
    expect_event(&c, "ready");
    let (code, stderr) = c.finish();
    assert_eq!(code, 0, "{stderr}");
    assert!(stderr.is_empty(), "{stderr}");
    // EOF after `ready{session}`.
    let mut c = CtlClientProc::spawn(&root, &[], &[]);
    c.send(&init_line(PASSWORD));
    expect_session_ready(&c);
    let (code, stderr) = c.finish();
    assert_eq!(code, 0, "{stderr}");
    assert!(stderr.is_empty(), "{stderr}");
}

#[test]
fn ctl_client_stale_daemon_plain_ok_unlock_refused() {
    let root = TestRoot::new();
    init_fast(&root);
    let (_bins, bin_b, _d) = stale_daemon(&root);

    let mut c = CtlClientProc::spawn_at(&root, &bin_b, &[], &[]);
    c.send(r#"{"cmd":"init"}"#);
    assert_eq!(expect_event(&c, "ready")["auth"], "none");
    c.send(r#"{"cmd":"status"}"#);
    let st = expect_event(&c, "status");
    assert_eq!(st["authenticated"], false, "{st}");
    let (code, stderr) = c.finish();
    assert_eq!(code, 0, "{stderr}");
    assert!(stderr.contains(CONTROL_ONLY_WARNING), "{stderr}");

    let mut c = CtlClientProc::spawn_at(&root, &bin_b, &[], &[]);
    c.send(&unlock_line(PASSWORD, 3600));
    // No `kdf` event: refused before any challenge or derivation.
    let err = expect_ctl_client_error(&c, "daemon_stale_binary");
    assert_eq!(
        err["message"],
        "daemon is running an older build; run pvault daemon --stop"
    );
    let (code, stderr) = c.finish();
    assert_eq!(code, 1, "{stderr}");
    assert!(is_locked(&root));
}

// ---------------------------------------------------------------------------
// Secrets Manager & Sealed Inbox over `ctl` / `ctl-client`.
// ---------------------------------------------------------------------------

#[test]
fn ctl_secrets_direct_write_list_rotate_rm_and_audit() {
    use base64::Engine as _;
    use pentimento_agent_vault::ctl::wire::{CtlReply, CtlRequest, SecretPutMode};
    use pentimento_agent_vault::vault::inbox::{
        seal_ctl_secret, InboxItem, CTL_SEAL_MODE_CREATE, CTL_SEAL_MODE_ROTATE,
    };
    use pentimento_core::crypto::keyfile::decode_public_key_armored;
    use pentimento_core::crypto::pqc::ek_fingerprint;
    use zeroize::Zeroizing;

    let (root, _d) = running();
    let mut s = ctl_session(&root);

    // 1. Initial secret_list gives authoritative EK & armored pubkey.
    let (ek, ek_fp_hex) = match s.call(&CtlRequest::SecretList {}) {
        CtlReply::SecretList {
            secrets,
            truncated,
            ek_fingerprint: fp,
            vault_pub_armored,
            inbox_count,
        } => {
            assert!(secrets.is_empty());
            assert!(!truncated);
            assert_eq!(inbox_count, 0);
            let ek = decode_public_key_armored(&vault_pub_armored).unwrap();
            assert_eq!(hex_lower(&ek_fingerprint(&ek)), fp);
            (ek, fp)
        }
        other => panic!("unexpected {other:?}"),
    };

    // 2. Direct create (`PNAI` v2 Create).
    let item1 = InboxItem {
        name: "github-token".into(),
        value: Zeroizing::new(b"ghp_first_secret_value".to_vec()),
        created_unix: 1_700_000_001,
    };
    let blob1 = seal_ctl_secret(&ek, &item1, CTL_SEAL_MODE_CREATE).unwrap();
    let tag1 = match s.call(&CtlRequest::SecretPut {
        sealed_b64: B64.encode(&blob1),
        mode: SecretPutMode::Create,
    }) {
        CtlReply::SecretPut { item, created } => {
            assert!(created);
            assert_eq!(item.name, "github-token");
            assert_eq!(item.rotations, 0);
            assert!(!item.multiline);
            assert_eq!(item.tag.len(), 8);
            item.tag
        }
        other => panic!("unexpected {other:?}"),
    };

    // 3. Duplicate create returns MAC'd `secret_exists` and closes session.
    let err_msg = expect_ctl_error(
        s.call(&CtlRequest::SecretPut {
            sealed_b64: B64.encode(&blob1),
            mode: SecretPutMode::Create,
        }),
        ErrorCode::SecretExists,
    );
    assert!(!err_msg.is_empty());
    s.conn.expect_closed();

    // 4. Reconnect & rotate with a multiline secret; tag & multiline update.
    let mut s = ctl_session(&root);
    let item2 = InboxItem {
        name: "github-token".into(),
        value: Zeroizing::new(b"line1-secret\nline2-secret".to_vec()),
        created_unix: 1_700_000_002,
    };
    let blob2 = seal_ctl_secret(&ek, &item2, CTL_SEAL_MODE_ROTATE).unwrap();
    let tag2 = match s.call(&CtlRequest::SecretPut {
        sealed_b64: B64.encode(&blob2),
        mode: SecretPutMode::Rotate,
    }) {
        CtlReply::SecretPut { item, created } => {
            assert!(!created);
            assert_eq!(item.rotations, 1);
            assert!(item.multiline);
            assert_ne!(item.tag, tag1);
            item.tag
        }
        other => panic!("unexpected {other:?}"),
    };

    // 5. secret_list reflects rotated entry.
    match s.call(&CtlRequest::SecretList {}) {
        CtlReply::SecretList {
            secrets,
            ek_fingerprint: fp,
            ..
        } => {
            assert_eq!(fp, ek_fp_hex);
            assert_eq!(secrets.len(), 1);
            assert_eq!(secrets[0].name, "github-token");
            assert_eq!(secrets[0].tag, tag2);
            assert!(secrets[0].multiline);
            assert_eq!(secrets[0].rotations, 1);
        }
        other => panic!("unexpected {other:?}"),
    }

    // 6. secret_rm deletes it.
    match s.call(&CtlRequest::SecretRm {
        name: "github-token".into(),
    }) {
        CtlReply::SecretRm { name } => assert_eq!(name, "github-token"),
        other => panic!("unexpected {other:?}"),
    }

    // 7. secret_get / raw admin SecretList are still blocked inside a ctl session.
    s.conn
        .send(&ClientMsg::SecretGet {
            name: "github-token".into(),
        })
        .unwrap();
    expect_error(&mut s.conn, ErrorCode::AuthFailed);
    s.conn.expect_closed();

    // 8. Audit trail carries `socket: "admin:ctl"` for all 3 mutations.
    for ev_name in ["secret_set", "secret_rotate", "secret_rm"] {
        let evs = events(&root, ev_name);
        assert_eq!(evs.len(), 1, "{ev_name}: {evs:?}");
        assert_eq!(evs[0]["socket"], "admin:ctl", "{ev_name}: {evs:?}");
    }
}

#[test]
fn ctl_v1_v2_cross_rejection_and_mode_mismatch() {
    use base64::Engine as _;
    use pentimento_agent_vault::ctl::wire::{CtlReply, CtlRequest, SecretPutMode};
    use pentimento_agent_vault::vault::inbox::{
        seal_ctl_secret, seal_inbox_item, InboxItem, CTL_SEAL_MODE_CREATE,
    };
    use pentimento_core::crypto::keyfile::decode_public_key_armored;
    use zeroize::Zeroizing;

    let (root, _d) = running();
    let mut s = ctl_session(&root);
    let CtlReply::SecretList {
        vault_pub_armored, ..
    } = s.call(&CtlRequest::SecretList {})
    else {
        panic!("expected secret_list");
    };
    let ek = decode_public_key_armored(&vault_pub_armored).unwrap();
    let item = InboxItem {
        name: "cross-test".into(),
        value: Zeroizing::new(b"value-for-cross-test".to_vec()),
        created_unix: 1_700_000_010,
    };
    let v1 = seal_inbox_item(&ek, &item).unwrap();
    let v2_create = seal_ctl_secret(&ek, &item, CTL_SEAL_MODE_CREATE).unwrap();

    // v1 blob sent to `secret_put` is rejected.
    expect_ctl_error(
        s.call(&CtlRequest::SecretPut {
            sealed_b64: B64.encode(&v1),
            mode: SecretPutMode::Create,
        }),
        ErrorCode::InboxEntryInvalid,
    );
    s.conn.expect_closed();

    // v2 Create blob sent as Rotate is rejected.
    let mut s = ctl_session(&root);
    expect_ctl_error(
        s.call(&CtlRequest::SecretPut {
            sealed_b64: B64.encode(&v2_create),
            mode: SecretPutMode::Rotate,
        }),
        ErrorCode::InboxEntryInvalid,
    );
    s.conn.expect_closed();

    // v2 blob sent to unauthenticated `CtlInboxDrop` is rejected.
    let mut c = admin_conn(&root);
    c.send(&ClientMsg::CtlInboxDrop {
        sealed_b64: B64.encode(&v2_create),
    })
    .unwrap();
    expect_error(&mut c, ErrorCode::InboxEntryInvalid);
    c.expect_closed();
}

#[test]
fn ctl_inbox_drop_locked_dedup_cap_and_session_guards() {
    use base64::Engine as _;
    use pentimento_agent_vault::vault::inbox::{seal_inbox_item, InboxItem, INBOX_SEAL_LIMIT};
    use pentimento_core::crypto::keyfile::decode_public_key_armored;
    use pentimento_core::crypto::pqc::ek_fingerprint;
    use zeroize::Zeroizing;

    let (root, _d) = running();
    let pub_armored = std::fs::read_to_string(root.paths().vault_pub()).unwrap();
    let ek = decode_public_key_armored(&pub_armored).unwrap();
    let ek_fp = hex_lower(&ek_fingerprint(&ek));

    // CtlInboxDrop inside active ctl and policy-edit sessions is ProtocolViolation.
    let dummy_drop = ClientMsg::CtlInboxDrop {
        sealed_b64: "AAAA".into(),
    };
    {
        let mut s = ctl_session(&root);
        s.conn.send(&dummy_drop).unwrap();
        expect_error(&mut s.conn, ErrorCode::ProtocolViolation);
        s.conn.expect_closed();
    }
    {
        let mut s = pe_session(&root);
        s.send_raw(&dummy_drop);
        expect_error(&mut s.conn, ErrorCode::ProtocolViolation);
        s.conn.expect_closed();
    }

    // Lock the vault and drop via `ctl-client` with `--ek-pin`.
    lock(&root);
    assert!(is_locked(&root));

    // Omitting `--ek-pin` on inbox_drop is rejected by ctl-client before sealing.
    {
        let mut c = CtlClientProc::spawn(&root, &[], &[]);
        c.send(r#"{"cmd":"init"}"#);
        assert_eq!(expect_event(&c, "ready")["auth"], "none");
        let cmd = serde_json::json!({
            "cmd": "inbox_drop",
            "name": "locked-secret",
            "value_hex": hex_lower(b"locked-secret-value-1"),
            "vault_pub_armored": pub_armored,
        });
        c.send(&cmd.to_string());
        let err = expect_ctl_client_error(&c, "invalid_request");
        assert!(
            err["message"].as_str().unwrap().contains("--ek-pin"),
            "{err}"
        );
        assert_eq!(c.finish().0, 1);
    }

    // With matching `--ek-pin`, locked drop succeeds and returns bare 16-hex id.
    let dropped_id = {
        let mut c = CtlClientProc::spawn(&root, &["--ek-pin", &ek_fp], &[]);
        c.send(r#"{"cmd":"init"}"#);
        assert_eq!(expect_event(&c, "ready")["auth"], "none");
        let cmd = serde_json::json!({
            "cmd": "inbox_drop",
            "name": "locked-secret",
            "value_hex": hex_lower(b"locked-secret-value-1"),
            "vault_pub_armored": pub_armored,
        });
        c.send(&cmd.to_string());
        let ev = expect_event(&c, "inbox_dropped");
        let id = ev["id"].as_str().unwrap().to_owned();
        assert_eq!(id.len(), 16, "{ev}");
        assert!(!id.ends_with(".pvin"), "{ev}");
        assert_eq!(ev["digest"].as_str().unwrap().len(), 64, "{ev}");
        assert_eq!(c.finish().0, 0);
        id
    };

    // Fill inbox up to INBOX_SEAL_LIMIT (64) directly and verify dedup still works
    // at capacity while a 65th distinct blob hits `inbox_full`.
    let first_bytes =
        std::fs::read(root.paths().inbox_dir().join(format!("{dropped_id}.pvin"))).unwrap();
    let first_digest = hex_lower(blake3::hash(&first_bytes).as_bytes());
    for i in 1..INBOX_SEAL_LIMIT {
        let item = InboxItem {
            name: format!("filler-{i}"),
            value: Zeroizing::new(format!("filler-secret-value-{i:04}").into_bytes()),
            created_unix: 1_700_000_100 + i as u64,
        };
        let blob = seal_inbox_item(&ek, &item).unwrap();
        let mut c = admin_conn(&root);
        c.send(&ClientMsg::CtlInboxDrop {
            sealed_b64: B64.encode(&blob),
        })
        .unwrap();
        assert!(matches!(
            c.recv().unwrap(),
            DaemonMsg::CtlInboxDropOk { .. }
        ));
    }

    // Re-dropping the exact first blob deduplicates idempotently even at cap 64!
    {
        let mut c = admin_conn(&root);
        c.send(&ClientMsg::CtlInboxDrop {
            sealed_b64: B64.encode(&first_bytes),
        })
        .unwrap();
        match c.recv().unwrap() {
            DaemonMsg::CtlInboxDropOk { id, digest } => {
                assert_eq!(id, dropped_id);
                assert_eq!(digest, first_digest);
            }
            other => panic!("expected dedup CtlInboxDropOk, got {other:?}"),
        }
    }

    // A 65th distinct blob hits `inbox_full`.
    {
        let extra = seal_inbox_item(
            &ek,
            &InboxItem {
                name: "overflow-key".into(),
                value: Zeroizing::new(b"overflow-secret-value".to_vec()),
                created_unix: 1_700_000_999,
            },
        )
        .unwrap();
        let mut c = admin_conn(&root);
        c.send(&ClientMsg::CtlInboxDrop {
            sealed_b64: B64.encode(&extra),
        })
        .unwrap();
        expect_error(&mut c, ErrorCode::InboxFull);
        c.expect_closed();
    }
}

#[test]
fn ctl_inbox_list_accept_reject_expectations_and_cli_compat() {
    use base64::Engine as _;
    use pentimento_agent_vault::ctl::wire::{
        CtlInboxAcceptEntry, CtlInboxDestExpectation, CtlReply, CtlRequest, SecretPutMode,
    };
    use pentimento_agent_vault::ipc::proto::InboxStatusView;
    use pentimento_agent_vault::vault::inbox::{
        seal_ctl_secret, seal_inbox_item, InboxItem, CTL_SEAL_MODE_CREATE,
    };
    use pentimento_core::crypto::keyfile::decode_public_key_armored;
    use zeroize::Zeroizing;

    let (root, _d) = running();
    let pub_armored = std::fs::read_to_string(root.paths().vault_pub()).unwrap();
    let ek = decode_public_key_armored(&pub_armored).unwrap();

    // Seed an existing secret "existing-key".
    let mut s = ctl_session(&root);
    let seed_blob = seal_ctl_secret(
        &ek,
        &InboxItem {
            name: "existing-key".into(),
            value: Zeroizing::new(b"original-secret-value".to_vec()),
            created_unix: 1_700_000_500,
        },
        CTL_SEAL_MODE_CREATE,
    )
    .unwrap();
    let CtlReply::SecretPut { item: seeded, .. } = s.call(&CtlRequest::SecretPut {
        sealed_b64: B64.encode(&seed_blob),
        mode: SecretPutMode::Create,
    }) else {
        panic!("expected SecretPut");
    };

    // Drop two inbox entries: one NEW ("fresh-key") and one OVERWRITES ("existing-key", older timestamp).
    let drop_one = |name: &str, val: &[u8], ts: u64| -> (String, String) {
        let blob = seal_inbox_item(
            &ek,
            &InboxItem {
                name: name.into(),
                value: Zeroizing::new(val.to_vec()),
                created_unix: ts,
            },
        )
        .unwrap();
        let mut c = admin_conn(&root);
        c.send(&ClientMsg::CtlInboxDrop {
            sealed_b64: B64.encode(&blob),
        })
        .unwrap();
        match c.recv().unwrap() {
            DaemonMsg::CtlInboxDropOk { id, digest } => (id, digest),
            other => panic!("unexpected {other:?}"),
        }
    };
    let (fresh_id, fresh_digest) = drop_one("fresh-key", b"fresh-secret-value-1", 1_700_000_600);
    let (over_id, over_digest) = drop_one("existing-key", b"updated-secret-value", 1_600_000_000);
    let (dup_id, dup_digest) = drop_one("fresh-key", b"fresh-secret-value-2", 1_700_000_601);

    // List inbox over ctl and inspect metadata.
    let (items, vault_gen) = match s.call(&CtlRequest::InboxList {}) {
        CtlReply::InboxList {
            items,
            truncated,
            vault_generation,
        } => {
            assert!(!truncated);
            assert_eq!(items.len(), 3);
            (items, vault_generation)
        }
        other => panic!("unexpected {other:?}"),
    };
    let over_row = items.iter().find(|i| i.id == over_id).unwrap();
    assert_eq!(over_row.status, InboxStatusView::Overwrites);
    assert!(over_row.older_than_existing);
    assert_eq!(over_row.existing_updated_unix, Some(seeded.updated_unix));
    assert_eq!(over_row.existing_rotations, Some(0));
    assert_eq!(over_row.existing_tag.as_deref(), Some(seeded.tag.as_str()));

    // 1. Stale vault_generation rejected.
    expect_ctl_error(
        s.call(&CtlRequest::InboxAccept {
            entries: vec![CtlInboxAcceptEntry {
                id: fresh_id.clone(),
                digest: fresh_digest.clone(),
                expected_dest: CtlInboxDestExpectation::Absent {},
            }],
            overwrite: false,
            expected_vault_generation: vault_gen + 1,
        }),
        ErrorCode::InboxDigestMismatch,
    );
    s.conn.expect_closed();

    // 2. Duplicate destination name in one ctl batch rejected (`invalid_request`).
    let mut s = ctl_session(&root);
    expect_ctl_error(
        s.call(&CtlRequest::InboxAccept {
            entries: vec![
                CtlInboxAcceptEntry {
                    id: fresh_id.clone(),
                    digest: fresh_digest.clone(),
                    expected_dest: CtlInboxDestExpectation::Absent {},
                },
                CtlInboxAcceptEntry {
                    id: dup_id.clone(),
                    digest: dup_digest.clone(),
                    expected_dest: CtlInboxDestExpectation::Absent {},
                },
            ],
            overwrite: true,
            expected_vault_generation: vault_gen,
        }),
        ErrorCode::InvalidRequest,
    );
    s.conn.expect_closed();

    // 3. Stale expected_dest tag on overwrite rejected (`inbox_digest_mismatch`).
    let mut s = ctl_session(&root);
    expect_ctl_error(
        s.call(&CtlRequest::InboxAccept {
            entries: vec![CtlInboxAcceptEntry {
                id: over_id.clone(),
                digest: over_digest.clone(),
                expected_dest: CtlInboxDestExpectation::Present {
                    updated_unix: seeded.updated_unix,
                    rotations: 0,
                    tag: "00000000".into(),
                },
            }],
            overwrite: true,
            expected_vault_generation: vault_gen,
        }),
        ErrorCode::InboxDigestMismatch,
    );
    s.conn.expect_closed();

    // 4. Reject duplicate entry, then accept both fresh & overwrite cleanly.
    let mut s = ctl_session(&root);
    match s.call(&CtlRequest::InboxReject { id: dup_id.clone() }) {
        CtlReply::InboxReject { id } => assert_eq!(id, dup_id),
        other => panic!("unexpected {other:?}"),
    }
    match s.call(&CtlRequest::InboxAccept {
        entries: vec![
            CtlInboxAcceptEntry {
                id: fresh_id.clone(),
                digest: fresh_digest.clone(),
                expected_dest: CtlInboxDestExpectation::Absent {},
            },
            CtlInboxAcceptEntry {
                id: over_id.clone(),
                digest: over_digest.clone(),
                expected_dest: CtlInboxDestExpectation::Present {
                    updated_unix: seeded.updated_unix,
                    rotations: 0,
                    tag: seeded.tag.clone(),
                },
            },
        ],
        overwrite: true,
        expected_vault_generation: vault_gen,
    }) {
        CtlReply::InboxAccept { imported, skipped } => {
            assert_eq!(imported, vec![fresh_id, over_id]);
            assert!(skipped.is_empty());
        }
        other => panic!("unexpected {other:?}"),
    }

    let accepts = events(&root, "inbox_accept");
    assert_eq!(accepts.len(), 2);
    assert!(accepts.iter().all(|e| e["socket"] == "admin:ctl"));
    let rejects = events(&root, "inbox_reject");
    assert_eq!(rejects.len(), 1);
    assert_eq!(rejects[0]["socket"], "admin:ctl");
}

#[test]
fn ctl_client_ek_pin_mismatch_and_session_ek_secret_put() {
    use pentimento_core::crypto::keyfile::decode_public_key_armored;
    use pentimento_core::crypto::pqc::ek_fingerprint;

    let (root, _d) = running();
    let pub_armored = std::fs::read_to_string(root.paths().vault_pub()).unwrap();
    let ek = decode_public_key_armored(&pub_armored).unwrap();
    let actual_fp = hex_lower(&ek_fingerprint(&ek));
    let wrong_fp = "00000000000000000000000000000000";
    assert_ne!(actual_fp, wrong_fp);

    // 1. Wrong `--ek-pin` on `secret_list` emits `ek_pin_mismatch` with observed fingerprint.
    {
        let mut c = CtlClientProc::spawn(&root, &["--ek-pin", wrong_fp], &[]);
        c.send(&init_line(PASSWORD));
        expect_session_ready(&c);
        c.send(r#"{"cmd":"secret_list"}"#);
        let err = expect_ctl_client_error(&c, "ek_pin_mismatch");
        assert_eq!(err["ek_fingerprint"], actual_fp, "{err}");
        assert_eq!(c.finish().0, 1);
    }

    // 2. `secret_put` without prior `secret_list` and without `--ek-pin` is rejected.
    {
        let mut c = CtlClientProc::spawn(&root, &[], &[]);
        c.send(&init_line(PASSWORD));
        expect_session_ready(&c);
        let cmd = serde_json::json!({
            "cmd": "secret_put",
            "name": "no-pin-key",
            "value_hex": hex_lower(b"secret-value-12345"),
            "mode": "create",
            "vault_pub_armored": pub_armored,
        });
        c.send(&cmd.to_string());
        let err = expect_ctl_client_error(&c, "invalid_request");
        assert!(
            err["message"]
                .as_str()
                .unwrap()
                .contains("verified session EK"),
            "{err}"
        );
        assert_eq!(c.finish().0, 1);
    }

    // 3. `secret_list` latches `session_ek`, allowing `secret_put` without `vault_pub_armored`.
    {
        let mut c = CtlClientProc::spawn(&root, &["--ek-pin", &actual_fp], &[]);
        c.send(&init_line(PASSWORD));
        expect_session_ready(&c);
        c.send(r#"{"cmd":"secret_list"}"#);
        let list = expect_event(&c, "secret_list");
        assert_eq!(list["ek_fingerprint"], actual_fp);
        let put_cmd = serde_json::json!({
            "cmd": "secret_put",
            "name": "session-ek-key",
            "value_hex": hex_lower(b"secret-value-67890"),
            "mode": "create",
        });
        c.send(&put_cmd.to_string());
        let put_ev = expect_event(&c, "secret_put");
        assert_eq!(put_ev["created"], true);
        assert_eq!(put_ev["item"]["name"], "session-ek-key");
        assert_eq!(c.finish().0, 0);
    }
}
