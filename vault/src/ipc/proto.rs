//! IPC control messages (C9): JSON bodies of `Control` frames.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::vault::store::MlockState;
use crate::ErrorCode;

/// Protocol version carried in `hello` / `hello_ok`.
pub const PROTO_VERSION: u32 = 1;

/// The `client` string sent in `hello`.
pub fn client_id() -> String {
    format!("pentimento-agent-vault/{}", env!("CARGO_PKG_VERSION"))
}

/// Connection role declared in `hello`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Agent,
    Admin,
    /// A remote approver on `approver.sock`.
    Approver,
}

/// Tool execution mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecMode {
    BrokeredExec,
    ReverseProxy,
}

macro_rules! deny_codes {
    ($($variant:ident => $wire:literal,)+) => {
        /// Agent-facing deny codes (same wire strings as the matching [`ErrorCode`]s).
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum DenyCode {
            $($variant,)+
        }

        impl DenyCode {
            /// Every deny code, in declaration order.
            pub const ALL: &'static [DenyCode] = &[$(DenyCode::$variant,)+];

            /// The stable wire string.
            pub fn as_str(&self) -> &'static str {
                match self {
                    $(DenyCode::$variant => $wire,)+
                }
            }
        }
    };
}

deny_codes! {
    VaultLocked => "vault_locked",
    ToolNotConfigured => "tool_not_configured",
    WorkspaceNotAllowed => "workspace_not_allowed",
    CwdMismatch => "cwd_mismatch",
    ArgDenied => "arg_denied",
    PathTokenDenied => "path_token_denied",
    ShellMetaDenied => "shell_meta_denied",
    PolicySignatureInvalid => "policy_signature_invalid",
    ManifestSignatureInvalid => "manifest_signature_invalid",
    ManifestMissing => "manifest_missing",
    AmbiguousProjectManifest => "ambiguous_project_manifest",
    PolicyRollback => "policy_rollback",
    BinaryHashMismatch => "binary_hash_mismatch",
    ApprovalDenied => "approval_denied",
    ApprovalTimeout => "approval_timeout",
    ApprovalQueueFull => "approval_queue_full",
    WorkspaceConfigChanged => "workspace_config_changed",
    AuditUnavailable => "audit_unavailable",
    ModeUnsupported => "mode_unsupported",
    TooManyExecs => "too_many_execs",
    SecretMissing => "secret_missing",
    SpawnFailed => "spawn_failed",
}

impl DenyCode {
    /// Shim process exit code: `125` infra error, `127` tool not configured,
    /// `126` policy / approval denial.
    pub fn shim_exit_code(&self) -> u8 {
        match self {
            DenyCode::VaultLocked
            | DenyCode::AuditUnavailable
            | DenyCode::SpawnFailed
            | DenyCode::TooManyExecs => 125,
            DenyCode::ToolNotConfigured => 127,
            _ => 126,
        }
    }
}

/// Body of the agent `exec` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecRequest {
    pub mode: ExecMode,
    pub tool: String,
    pub argv: Vec<String>,
    pub cwd: String,
    pub env: BTreeMap<String, String>,
    pub stdin: bool,
}

/// Secret metadata (never the value).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretMeta {
    pub name: String,
    pub created_unix: u64,
    pub updated_unix: u64,
    pub rotations: u32,
}

/// Admin `status` reply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusInfo {
    pub locked: bool,
    pub ttl_remaining_secs: Option<u64>,
    pub mlock: MlockState,
    pub pending_approvals: u32,
    pub kdf_id: Option<u8>,
    pub weak_password: Option<bool>,
    pub signer_fingerprint: Option<String>,
    pub generation: Option<u64>,
    pub daemon_pid: u32,
    /// Maximum session TTL; set only on `admin.sock` replies while unlocked,
    /// so `approver.sock` replies keep their bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_ttl_cap_secs: Option<u64>,
}

/// Peer process as seen by the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerView {
    pub pid: Option<i32>,
    pub uid: u32,
    pub exe: Option<String>,
}

/// An environment variable populated from a vault secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvSecretRef {
    pub var: String,
    pub secret: String,
}

/// Digest of a workspace config file relevant to an approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigDigestView {
    pub path: String,
    pub digest: Option<String>,
    pub changed_since_last_approval: bool,
}

/// A pending approval as shown to the operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalView {
    pub id: String,
    pub tool: String,
    pub exec: String,
    pub argv: Vec<String>,
    pub env_secrets: Vec<EnvSecretRef>,
    pub cwd: String,
    pub workspace: String,
    pub socket: String,
    pub peer: PeerView,
    pub matched_rule: String,
    pub config_digests: Vec<ConfigDigestView>,
    pub created_unix: u64,
    pub deadline_unix: u64,
}

/// How an approval was resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalOutcome {
    Approved,
    Denied,
    Timeout,
    Cancelled,
}

/// Inbox entry classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboxStatusView {
    New,
    Overwrites,
    Corrupt,
    EkMismatch,
}

/// An inbox entry (metadata only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxEntryView {
    pub id: String,
    pub digest: String,
    pub status: InboxStatusView,
    pub name: Option<String>,
    pub value_len: Option<u32>,
    pub created_unix: Option<u64>,
}

/// An inbox entry selected for import, pinned by digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxAcceptEntry {
    pub id: String,
    pub digest: String,
}

/// Client → daemon control messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMsg {
    Hello {
        proto: u32,
        role: Role,
        client: String,
    },
    Exec(ExecRequest),
    Cancel,
    Status,
    Lock,
    Stop,
    AuthInit,
    AuthResponse {
        nonce_c: String,
        client_mac: String,
    },
    AuthUnlock {
        nonce_c: String,
        client_mac: String,
        ttl_secs: u64,
    },
    ExtendTtl {
        ttl_secs: u64,
    },
    PasswdRewrap {
        new_salt: String,
        new_kdf_id: u8,
        weak_password: bool,
    },
    SecretSet {
        name: String,
    },
    SecretRotate {
        name: String,
    },
    SecretGet {
        name: String,
    },
    SecretList,
    SecretRm {
        name: String,
    },
    PolicyCounter {
        scope: String,
    },
    PolicySign {
        scope: String,
    },
    PolicySignConfirm {
        digest: String,
    },
    PolicyCommit {
        digest: String,
    },
    PolicyVerify {
        scope: String,
    },
    PolicyUnpin {
        project: String,
    },
    ApprovalsList,
    Approve {
        id: String,
    },
    Deny {
        id: String,
    },
    Subscribe,
    AuditVerify,
    AuditTail {
        n: usize,
    },
    InboxList,
    InboxAccept {
        entries: Vec<InboxAcceptEntry>,
        overwrite: bool,
    },
    InboxReject {
        id: String,
    },
    /// Approver socket: starts challenge-response auth as approver `name`.
    ApproverAuthInit {
        name: String,
    },
    /// Approver socket: hex `nonce_c` and the Base64 ML-DSA-87 signature
    /// over the auth transcript.
    ApproverAuthResponse {
        nonce_c: String,
        signature: String,
    },
    /// Approver socket: approves or denies `id`, bound to the hex digest of
    /// the view the approver saw and signed.
    ApproverResolve {
        id: String,
        approve: bool,
        view_digest: String,
        signature: String,
    },
    /// Admin socket: starts a scoped policy-edit authentication.
    PolicyEditAuthInit,
    /// Admin socket: hex `nonce_c` and the `PNAVPEDT-C` client MAC (64 hex each).
    PolicyEditAuthResponse {
        nonce_c: String,
        client_mac: String,
    },
    /// Admin socket: one MAC'd policy-edit operation. `body_b64` is standard
    /// Base64 of the UTF-8 JSON op body; `mac` is 64 hex.
    PolicyEdit {
        seq: u64,
        body_b64: String,
        mac: String,
    },
    /// Admin socket: starts a scoped control-session challenge.
    CtlAuthInit,
    /// Admin socket: hex `nonce_c` and the `PNAVCTRL-C` client MAC (64 hex each).
    CtlAuthResponse {
        nonce_c: String,
        client_mac: String,
    },
    /// Admin socket: unlocks over a control challenge with the `PNAVCTRL-U`
    /// client MAC (binds `ttl_secs`); followed by one `RootKey` frame.
    CtlUnlock {
        nonce_c: String,
        client_mac: String,
        ttl_secs: u64,
    },
    /// Admin socket: one MAC'd control operation. `body_b64` is standard
    /// Base64 of the UTF-8 JSON op body; `mac` is 64 hex.
    Ctl {
        seq: u64,
        body_b64: String,
        mac: String,
    },
    /// Admin socket: unauthenticated locked-vault write-only Sealed Inbox drop
    /// (`sealed_b64` is standard Base64 of a `PNAI` v1 envelope).
    CtlInboxDrop {
        sealed_b64: String,
    },
}

/// Daemon → client control messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DaemonMsg {
    HelloOk {
        proto: u32,
    },
    PendingApproval {
        approval_id: String,
        timeout_secs: u64,
    },
    Started,
    Denied {
        code: DenyCode,
        message: String,
    },
    Exited {
        code: Option<i32>,
        signal: Option<i32>,
        redactions: u64,
        duration_ms: u64,
    },
    AuthChallenge {
        nonce_s: String,
        salt: String,
        kdf_id: u8,
        locked: bool,
    },
    AuthOk {
        server_mac: String,
        generation: Option<u64>,
        last_write_unix: Option<u64>,
    },
    RateLimited {
        retry_after_secs: u64,
    },
    Error {
        code: ErrorCode,
        message: String,
    },
    Ok,
    StatusReply(StatusInfo),
    SecretValue {
        name: String,
    },
    SecretListReply {
        secrets: Vec<SecretMeta>,
    },
    PolicyCounterReply {
        scope: String,
        stored_counter: Option<u64>,
        baseline_available: bool,
    },
    PolicySignPreview {
        scope: String,
        digest: String,
        version: u64,
        baseline: String,
        summary: Vec<String>,
        diff: Vec<String>,
        warnings: Vec<String>,
    },
    PolicySignature {
        digest: String,
        sig_text: String,
    },
    PolicyVerifyReply {
        scope: String,
        ok: bool,
        code: Option<ErrorCode>,
        message: Option<String>,
        version: Option<u64>,
        signer: Option<String>,
        pair_digest: Option<String>,
        summary: Vec<String>,
        registered_projects: Vec<String>,
    },
    ApprovalsReply {
        items: Vec<ApprovalView>,
    },
    ApprovalRequested {
        approval: ApprovalView,
    },
    ApprovalResolved {
        id: String,
        outcome: ApprovalOutcome,
        /// Always set by the daemon; absent from older daemons.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tool: Option<String>,
        /// `"admin"` or `"approver:<name>"`; absent on timeout or cancel.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resolved_by: Option<String>,
    },
    ExecStarted {
        exec_id: String,
        tool: String,
    },
    ExecFinished {
        exec_id: String,
        code: Option<i32>,
        signal: Option<i32>,
        /// Always set by the daemon; absent from older daemons.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tool: Option<String>,
    },
    VaultLocked,
    AuditVerifyReply {
        ok: bool,
        files: usize,
        entries: u64,
        checkpoints: u64,
        info: Vec<String>,
        warnings: Vec<String>,
        error: Option<String>,
    },
    AuditTailReply {
        lines: Vec<String>,
    },
    InboxListReply {
        items: Vec<InboxEntryView>,
    },
    InboxAcceptReply {
        imported: Vec<String>,
        skipped: Vec<String>,
    },
    /// Approver socket: the server nonce (hex) for `approver_auth_init`.
    ApproverChallenge {
        nonce_s: String,
    },
    /// Approver socket: authentication succeeded.
    ApproverAuthOk {
        name: String,
        fingerprint: String,
        notify_only: bool,
        /// Tools this approver is scoped to; empty means all.
        tools: Vec<String>,
    },
    /// Admin socket: policy-edit challenge (`nonce_s` 64 hex, `salt` 32 hex).
    PolicyEditChallenge {
        nonce_s: String,
        salt: String,
        kdf_id: u8,
    },
    /// Admin socket: policy-edit authentication succeeded (`PNAVPEDT-S` MAC).
    PolicyEditAuthOk {
        server_mac: String,
    },
    /// Admin socket: the MAC'd reply to the `policy_edit` request with `seq`.
    PolicyEditReply {
        seq: u64,
        body_b64: String,
        mac: String,
    },
    /// Admin socket: control challenge (`nonce_s` 64 hex, `salt` 32 hex);
    /// `locked` tells the client whether to unlock or authenticate.
    CtlChallenge {
        nonce_s: String,
        salt: String,
        kdf_id: u8,
        locked: bool,
    },
    /// Admin socket: control authentication succeeded (`PNAVCTRL-S` MAC).
    CtlAuthOk {
        server_mac: String,
    },
    /// Admin socket: control unlock succeeded (`PNAVCTRL-V` MAC over the
    /// clamped `ttl_secs`).
    CtlUnlockOk {
        server_mac: String,
        ttl_secs: u64,
    },
    /// Admin socket: the MAC'd reply to the `ctl` request with `seq`.
    CtlReply {
        seq: u64,
        body_b64: String,
        mac: String,
    },
    /// Admin socket: `ctl_inbox_drop` persisted `inbox/<id>.pvin` with the
    /// given 64-lowercase-hex BLAKE3 `digest`.
    CtlInboxDropOk {
        id: String,
        digest: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ErrorCode;
    use std::collections::HashSet;

    const ALL_DENY: [(DenyCode, &str); 22] = [
        (DenyCode::VaultLocked, "vault_locked"),
        (DenyCode::ToolNotConfigured, "tool_not_configured"),
        (DenyCode::WorkspaceNotAllowed, "workspace_not_allowed"),
        (DenyCode::CwdMismatch, "cwd_mismatch"),
        (DenyCode::ArgDenied, "arg_denied"),
        (DenyCode::PathTokenDenied, "path_token_denied"),
        (DenyCode::ShellMetaDenied, "shell_meta_denied"),
        (DenyCode::PolicySignatureInvalid, "policy_signature_invalid"),
        (
            DenyCode::ManifestSignatureInvalid,
            "manifest_signature_invalid",
        ),
        (DenyCode::ManifestMissing, "manifest_missing"),
        (
            DenyCode::AmbiguousProjectManifest,
            "ambiguous_project_manifest",
        ),
        (DenyCode::PolicyRollback, "policy_rollback"),
        (DenyCode::BinaryHashMismatch, "binary_hash_mismatch"),
        (DenyCode::ApprovalDenied, "approval_denied"),
        (DenyCode::ApprovalTimeout, "approval_timeout"),
        (DenyCode::ApprovalQueueFull, "approval_queue_full"),
        (DenyCode::WorkspaceConfigChanged, "workspace_config_changed"),
        (DenyCode::AuditUnavailable, "audit_unavailable"),
        (DenyCode::ModeUnsupported, "mode_unsupported"),
        (DenyCode::TooManyExecs, "too_many_execs"),
        (DenyCode::SecretMissing, "secret_missing"),
        (DenyCode::SpawnFailed, "spawn_failed"),
    ];

    fn round_trip<T>(json: &str)
    where
        T: serde::Serialize + serde::de::DeserializeOwned + std::fmt::Debug,
    {
        let want: serde_json::Value = serde_json::from_str(json).unwrap();
        let msg: T = serde_json::from_str(json).unwrap_or_else(|e| panic!("{json}: {e}"));
        let got = serde_json::to_value(&msg).unwrap();
        assert_eq!(got, want, "{msg:?}");
    }

    #[test]
    fn spec_json_examples_round_trip() {
        for json in [
            r#"{"type":"hello","proto":1,"role":"agent","client":"pentimento-agent-vault/0.1.0"}"#,
            r#"{"type":"exec","mode":"brokered_exec","tool":"gh","argv":["pr","list","--limit","5"],
                "cwd":"/home/me/src/shop","env":{"TERM":"xterm-256color","COLUMNS":"120"},"stdin":true}"#,
            r#"{"type":"cancel"}"#,
            r#"{"type":"hello","proto":1,"role":"admin","client":"x"}"#,
            r#"{"type":"auth_unlock","nonce_c":"aa","client_mac":"bb","ttl_secs":900}"#,
            r#"{"type":"inbox_accept","entries":[{"id":"a","digest":"d"}],"overwrite":false}"#,
            r#"{"type":"audit_tail","n":20}"#,
            r#"{"type":"secret_list"}"#,
        ] {
            round_trip::<ClientMsg>(json);
        }
        for json in [
            r#"{"type":"hello_ok","proto":1}"#,
            r#"{"type":"pending_approval","approval_id":"k7q2m9xd","timeout_secs":60}"#,
            r#"{"type":"started"}"#,
            r#"{"type":"denied","code":"arg_denied","message":"option '--hostname' denied by preset gh"}"#,
            r#"{"type":"exited","code":0,"signal":null,"redactions":2,"duration_ms":812}"#,
            r#"{"type":"error","code":"auth_failed","message":"x"}"#,
            r#"{"type":"ok"}"#,
            r#"{"type":"vault_locked"}"#,
            r#"{"type":"status_reply","locked":true,"ttl_remaining_secs":null,"mlock":"unavailable",
                "pending_approvals":0,"kdf_id":1,"weak_password":false,"signer_fingerprint":null,
                "generation":3,"daemon_pid":42}"#,
            r#"{"type":"approval_resolved","id":"k","outcome":"timeout"}"#,
            r#"{"type":"inbox_list_reply","items":[{"id":"a","digest":"d","status":"ek_mismatch",
                "name":null,"value_len":null,"created_unix":null}]}"#,
        ] {
            round_trip::<DaemonMsg>(json);
        }
        let hello: ClientMsg =
            serde_json::from_str(r#"{"type":"hello","proto":1,"role":"agent","client":"c"}"#)
                .unwrap();
        assert_eq!(
            hello,
            ClientMsg::Hello {
                proto: PROTO_VERSION,
                role: Role::Agent,
                client: "c".into()
            }
        );
        assert!(serde_json::from_str::<ClientMsg>(r#"{"type":"bogus"}"#).is_err());
        assert!(serde_json::from_str::<DaemonMsg>(
            r#"{"type":"denied","code":"auth_failed","message":""}"#
        )
        .is_err());
        assert!(client_id().starts_with("pentimento-agent-vault/"));
    }

    fn status_info(ttl_cap: Option<u64>) -> StatusInfo {
        StatusInfo {
            locked: false,
            ttl_remaining_secs: Some(60),
            mlock: MlockState::Locked,
            pending_approvals: 1,
            kdf_id: Some(2),
            weak_password: Some(false),
            signer_fingerprint: None,
            generation: Some(42),
            daemon_pid: 4242,
            session_ttl_cap_secs: ttl_cap,
        }
    }

    #[test]
    fn status_info_ttl_cap_optional_round_trip() {
        let none = status_info(None);
        let json = serde_json::to_string(&none).unwrap();
        assert!(!json.contains("session_ttl_cap_secs"), "{json}");
        assert!(json.ends_with(r#""daemon_pid":4242}"#), "{json}");
        assert_eq!(serde_json::from_str::<StatusInfo>(&json).unwrap(), none);

        let some = status_info(Some(86400));
        let json = serde_json::to_string(&some).unwrap();
        assert!(
            json.ends_with(r#""daemon_pid":4242,"session_ttl_cap_secs":86400}"#),
            "{json}"
        );
        assert_eq!(serde_json::from_str::<StatusInfo>(&json).unwrap(), some);

        let reply = serde_json::to_string(&DaemonMsg::StatusReply(none.clone())).unwrap();
        assert!(!reply.contains("session_ttl_cap_secs"), "{reply}");
        assert_eq!(
            serde_json::from_str::<DaemonMsg>(&reply).unwrap(),
            DaemonMsg::StatusReply(none)
        );
        let reply = serde_json::to_string(&DaemonMsg::StatusReply(some.clone())).unwrap();
        assert_eq!(
            serde_json::from_str::<DaemonMsg>(&reply).unwrap(),
            DaemonMsg::StatusReply(some)
        );
    }

    #[test]
    fn deny_code_strings_and_exit_codes() {
        let mut seen = HashSet::new();
        for (code, s) in ALL_DENY {
            assert_eq!(code.as_str(), s);
            assert_eq!(serde_json::to_string(&code).unwrap(), format!("\"{s}\""));
            let back: DenyCode = serde_json::from_str(&format!("\"{s}\"")).unwrap();
            assert_eq!(back, code);
            assert!(seen.insert(s));
            let want = match code {
                DenyCode::VaultLocked
                | DenyCode::AuditUnavailable
                | DenyCode::SpawnFailed
                | DenyCode::TooManyExecs => 125,
                DenyCode::ToolNotConfigured => 127,
                _ => 126,
            };
            assert_eq!(code.shim_exit_code(), want, "{s}");
        }
        assert_eq!(DenyCode::VaultLocked.shim_exit_code(), 125);
        assert_eq!(DenyCode::ToolNotConfigured.shim_exit_code(), 127);
        assert_eq!(DenyCode::ArgDenied.shim_exit_code(), 126);
    }

    #[test]
    fn error_code_deny_code_mapping() {
        let mut mapped = 0;
        for code in ErrorCode::ALL {
            match code.deny_code() {
                Some(d) => {
                    mapped += 1;
                    assert_eq!(d.as_str(), code.as_str());
                }
                None => assert!(ALL_DENY.iter().all(|(_, s)| *s != code.as_str()), "{code}"),
            }
        }
        assert_eq!(mapped, 22);
        assert_eq!(ErrorCode::ALL.len() - mapped, 36);
    }

    #[test]
    fn exec_mode_reverse_proxy_parses() {
        let m: ExecMode = serde_json::from_str("\"reverse_proxy\"").unwrap();
        assert_eq!(m, ExecMode::ReverseProxy);
        let msg: ClientMsg = serde_json::from_str(
            r#"{"type":"exec","mode":"reverse_proxy","tool":"t","argv":[],"cwd":"/","env":{},"stdin":false}"#,
        )
        .unwrap();
        match msg {
            ClientMsg::Exec(req) => assert_eq!(req.mode, ExecMode::ReverseProxy),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn approver_messages_round_trip() {
        let sig = "Q".repeat(6172);
        let nonce_c = "a0".repeat(32);
        let nonce_s = "5b".repeat(32);
        let digest = "7e".repeat(32);
        let auth_init = r#"{"type":"approver_auth_init","name":"macbook"}"#;
        let auth_resp = format!(
            r#"{{"type":"approver_auth_response","nonce_c":"{nonce_c}","signature":"{sig}"}}"#
        );
        let resolve = format!(
            r#"{{"type":"approver_resolve","id":"K7Q2M9XD","approve":true,"view_digest":"{digest}","signature":"{sig}"}}"#
        );
        round_trip::<ClientMsg>(auth_init);
        round_trip::<ClientMsg>(&auth_resp);
        round_trip::<ClientMsg>(&resolve);
        assert_eq!(
            serde_json::from_str::<ClientMsg>(auth_init).unwrap(),
            ClientMsg::ApproverAuthInit {
                name: "macbook".into()
            }
        );
        assert_eq!(
            serde_json::from_str::<ClientMsg>(&auth_resp).unwrap(),
            ClientMsg::ApproverAuthResponse {
                nonce_c: nonce_c.clone(),
                signature: sig.clone(),
            }
        );
        assert_eq!(
            serde_json::from_str::<ClientMsg>(&resolve).unwrap(),
            ClientMsg::ApproverResolve {
                id: "K7Q2M9XD".into(),
                approve: true,
                view_digest: digest.clone(),
                signature: sig.clone(),
            }
        );

        let challenge = format!(r#"{{"type":"approver_challenge","nonce_s":"{nonce_s}"}}"#);
        let auth_ok = r#"{"type":"approver_auth_ok","name":"macbook","fingerprint":"1A2B-3C4D-5E6F-7081-92A3-B4C5-D6E7-F809","notify_only":false,"tools":[]}"#;
        round_trip::<DaemonMsg>(&challenge);
        round_trip::<DaemonMsg>(auth_ok);
        assert_eq!(
            serde_json::from_str::<DaemonMsg>(&challenge).unwrap(),
            DaemonMsg::ApproverChallenge {
                nonce_s: nonce_s.clone()
            }
        );
        assert_eq!(
            serde_json::from_str::<DaemonMsg>(auth_ok).unwrap(),
            DaemonMsg::ApproverAuthOk {
                name: "macbook".into(),
                fingerprint: "1A2B-3C4D-5E6F-7081-92A3-B4C5-D6E7-F809".into(),
                notify_only: false,
                tools: Vec::new(),
            }
        );
        round_trip::<DaemonMsg>(
            r#"{"type":"approver_auth_ok","name":"phone","fingerprint":"F","notify_only":true,"tools":["gh","wrangler"]}"#,
        );
    }

    #[test]
    fn policy_edit_messages_round_trip() {
        let nonce_c = "a0".repeat(32);
        let nonce_s = "5b".repeat(32);
        let mac = "7e".repeat(32);
        let salt = "c3".repeat(16);
        let init = r#"{"type":"policy_edit_auth_init"}"#;
        let resp = format!(
            r#"{{"type":"policy_edit_auth_response","nonce_c":"{nonce_c}","client_mac":"{mac}"}}"#
        );
        let edit = format!(
            r#"{{"type":"policy_edit","seq":1,"body_b64":"eyJvcCI6InBpbmcifQ==","mac":"{mac}"}}"#
        );
        round_trip::<ClientMsg>(init);
        round_trip::<ClientMsg>(&resp);
        round_trip::<ClientMsg>(&edit);
        assert_eq!(
            serde_json::from_str::<ClientMsg>(init).unwrap(),
            ClientMsg::PolicyEditAuthInit
        );
        assert_eq!(
            serde_json::from_str::<ClientMsg>(&resp).unwrap(),
            ClientMsg::PolicyEditAuthResponse {
                nonce_c: nonce_c.clone(),
                client_mac: mac.clone(),
            }
        );
        assert_eq!(
            serde_json::from_str::<ClientMsg>(&edit).unwrap(),
            ClientMsg::PolicyEdit {
                seq: 1,
                body_b64: "eyJvcCI6InBpbmcifQ==".into(),
                mac: mac.clone(),
            }
        );

        let challenge = format!(
            r#"{{"type":"policy_edit_challenge","nonce_s":"{nonce_s}","salt":"{salt}","kdf_id":254}}"#
        );
        let auth_ok = format!(r#"{{"type":"policy_edit_auth_ok","server_mac":"{mac}"}}"#);
        let reply = format!(
            r#"{{"type":"policy_edit_reply","seq":1,"body_b64":"eyJvcCI6InBvbmcifQ==","mac":"{mac}"}}"#
        );
        round_trip::<DaemonMsg>(&challenge);
        round_trip::<DaemonMsg>(&auth_ok);
        round_trip::<DaemonMsg>(&reply);
        assert_eq!(
            serde_json::from_str::<DaemonMsg>(&challenge).unwrap(),
            DaemonMsg::PolicyEditChallenge {
                nonce_s: nonce_s.clone(),
                salt: salt.clone(),
                kdf_id: 254,
            }
        );
        assert_eq!(
            serde_json::from_str::<DaemonMsg>(&auth_ok).unwrap(),
            DaemonMsg::PolicyEditAuthOk {
                server_mac: mac.clone()
            }
        );
        assert_eq!(
            serde_json::from_str::<DaemonMsg>(&reply).unwrap(),
            DaemonMsg::PolicyEditReply {
                seq: 1,
                body_b64: "eyJvcCI6InBvbmcifQ==".into(),
                mac: mac.clone(),
            }
        );
        assert_eq!(
            serde_json::to_string(&ClientMsg::PolicyEditAuthInit).unwrap(),
            init
        );
        assert_eq!(ErrorCode::PolicyConflict.as_str(), "policy_conflict");
        assert_eq!(ErrorCode::KdfPinMismatch.as_str(), "kdf_pin_mismatch");
        assert!(ErrorCode::PolicyConflict.deny_code().is_none());
        assert!(ErrorCode::KdfPinMismatch.deny_code().is_none());
    }

    #[test]
    fn ctl_messages_round_trip() {
        let nonce_c = "a0".repeat(32);
        let nonce_s = "5b".repeat(32);
        let mac = "7e".repeat(32);
        let salt = "c3".repeat(16);
        let client = [
            (
                r#"{"type":"ctl_auth_init"}"#.to_owned(),
                ClientMsg::CtlAuthInit,
            ),
            (
                format!(
                    r#"{{"type":"ctl_auth_response","nonce_c":"{nonce_c}","client_mac":"{mac}"}}"#
                ),
                ClientMsg::CtlAuthResponse {
                    nonce_c: nonce_c.clone(),
                    client_mac: mac.clone(),
                },
            ),
            (
                format!(
                    r#"{{"type":"ctl_unlock","nonce_c":"{nonce_c}","client_mac":"{mac}","ttl_secs":28800}}"#
                ),
                ClientMsg::CtlUnlock {
                    nonce_c: nonce_c.clone(),
                    client_mac: mac.clone(),
                    ttl_secs: 28800,
                },
            ),
            (
                format!(r#"{{"type":"ctl","seq":1,"body_b64":"e30=","mac":"{mac}"}}"#),
                ClientMsg::Ctl {
                    seq: 1,
                    body_b64: "e30=".into(),
                    mac: mac.clone(),
                },
            ),
        ];
        for (json, msg) in &client {
            assert_eq!(&serde_json::to_string(msg).unwrap(), json);
            assert_eq!(&serde_json::from_str::<ClientMsg>(json).unwrap(), msg);
        }
        let daemon = [
            (
                format!(
                    r#"{{"type":"ctl_challenge","nonce_s":"{nonce_s}","salt":"{salt}","kdf_id":2,"locked":true}}"#
                ),
                DaemonMsg::CtlChallenge {
                    nonce_s: nonce_s.clone(),
                    salt: salt.clone(),
                    kdf_id: 2,
                    locked: true,
                },
            ),
            (
                format!(r#"{{"type":"ctl_auth_ok","server_mac":"{mac}"}}"#),
                DaemonMsg::CtlAuthOk {
                    server_mac: mac.clone(),
                },
            ),
            (
                format!(r#"{{"type":"ctl_unlock_ok","server_mac":"{mac}","ttl_secs":3600}}"#),
                DaemonMsg::CtlUnlockOk {
                    server_mac: mac.clone(),
                    ttl_secs: 3600,
                },
            ),
            (
                format!(r#"{{"type":"ctl_reply","seq":1,"body_b64":"e30=","mac":"{mac}"}}"#),
                DaemonMsg::CtlReply {
                    seq: 1,
                    body_b64: "e30=".into(),
                    mac: mac.clone(),
                },
            ),
        ];
        for (json, msg) in &daemon {
            assert_eq!(&serde_json::to_string(msg).unwrap(), json);
            assert_eq!(&serde_json::from_str::<DaemonMsg>(json).unwrap(), msg);
        }
        assert_eq!(PROTO_VERSION, 1);
        assert_eq!(ErrorCode::ALL.len(), 58);
    }

    #[test]
    fn approval_resolved_without_tool_or_resolved_by_round_trips() {
        let json = r#"{"type":"approval_resolved","id":"H2N8B4QW","outcome":"cancelled"}"#;
        round_trip::<DaemonMsg>(json);
        assert_eq!(
            serde_json::from_str::<DaemonMsg>(json).unwrap(),
            DaemonMsg::ApprovalResolved {
                id: "H2N8B4QW".into(),
                outcome: ApprovalOutcome::Cancelled,
                tool: None,
                resolved_by: None,
            }
        );
        // Timeout carries `tool` but never `resolved_by`.
        let msg = DaemonMsg::ApprovalResolved {
            id: "H2N8B4QW".into(),
            outcome: ApprovalOutcome::Timeout,
            tool: Some("gh".into()),
            resolved_by: None,
        };
        assert_eq!(
            serde_json::to_string(&msg).unwrap(),
            r#"{"type":"approval_resolved","id":"H2N8B4QW","outcome":"timeout","tool":"gh"}"#
        );
    }

    #[test]
    fn approval_resolved_with_tool_and_resolved_by_round_trips() {
        let json = r#"{"type":"approval_resolved","id":"K7Q2M9XD","outcome":"approved","tool":"gh","resolved_by":"approver:macbook"}"#;
        round_trip::<DaemonMsg>(json);
        assert_eq!(
            serde_json::from_str::<DaemonMsg>(json).unwrap(),
            DaemonMsg::ApprovalResolved {
                id: "K7Q2M9XD".into(),
                outcome: ApprovalOutcome::Approved,
                tool: Some("gh".into()),
                resolved_by: Some("approver:macbook".into()),
            }
        );
        round_trip::<DaemonMsg>(
            r#"{"type":"approval_resolved","id":"K","outcome":"denied","tool":"gh","resolved_by":"admin"}"#,
        );
    }

    #[test]
    fn exec_finished_tool_optional() {
        let with = r#"{"type":"exec_finished","exec_id":"e-1","code":0,"signal":null,"tool":"gh"}"#;
        let without = r#"{"type":"exec_finished","exec_id":"e-1","code":null,"signal":9}"#;
        round_trip::<DaemonMsg>(with);
        round_trip::<DaemonMsg>(without);
        assert_eq!(
            serde_json::from_str::<DaemonMsg>(with).unwrap(),
            DaemonMsg::ExecFinished {
                exec_id: "e-1".into(),
                code: Some(0),
                signal: None,
                tool: Some("gh".into()),
            }
        );
        assert_eq!(
            serde_json::from_str::<DaemonMsg>(without).unwrap(),
            DaemonMsg::ExecFinished {
                exec_id: "e-1".into(),
                code: None,
                signal: Some(9),
                tool: None,
            }
        );
    }

    #[test]
    fn role_approver_parses() {
        let json = r#"{"type":"hello","proto":1,"role":"approver","client":"pentimento-agent-vault/0.1.0"}"#;
        round_trip::<ClientMsg>(json);
        assert_eq!(
            serde_json::from_str::<ClientMsg>(json).unwrap(),
            ClientMsg::Hello {
                proto: PROTO_VERSION,
                role: Role::Approver,
                client: "pentimento-agent-vault/0.1.0".into(),
            }
        );
        assert_eq!(
            serde_json::to_string(&Role::Approver).unwrap(),
            "\"approver\""
        );
        assert_eq!(serde_json::to_string(&Role::Agent).unwrap(), "\"agent\"");
        assert_eq!(serde_json::to_string(&Role::Admin).unwrap(), "\"admin\"");
    }
}
