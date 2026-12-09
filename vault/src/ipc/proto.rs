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
    },
    ExecStarted {
        exec_id: String,
        tool: String,
    },
    ExecFinished {
        exec_id: String,
        code: Option<i32>,
        signal: Option<i32>,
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
        assert_eq!(ErrorCode::ALL.len() - mapped, 34);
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
}
