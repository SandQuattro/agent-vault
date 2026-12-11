//! macOS daemon control: plain `status` on both sockets, and the scoped
//! control session on `admin.sock`. A child module of the `policy_edit`
//! target, so it shares that harness.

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
