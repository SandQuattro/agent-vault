//! NDJSON protocol of `pvault ctl-client`: commands on stdin and events on
//! stdout, one compact JSON object per line.
//!
//! The golden file `vault/tests/fixtures/ctl-client.ndjson` holds one
//! example of every command and event; the macOS app decodes a byte copy.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::ctl::wire::{CtlInboxAcceptEntry, CtlInboxEntryView, CtlSecretMeta, SecretPutMode};
use crate::ipc::proto::StatusInfo;
use crate::policy_edit::ndjson::INVALID_COMMAND;

/// Upper bound on one stdin command line (accommodates 64 KiB `value_hex` +
/// armored `vault.pub` + JSON envelope).
pub const CTL_MAX_COMMAND_LINE: usize = 262_144;
/// Client-only error code when the vault EK fingerprint differs from `--ek-pin`.
pub const EK_PIN_MISMATCH: &str = "ek_pin_mismatch";
/// `error` message when the first stdin line is neither `init` nor `unlock`.
pub const FIRST_COMMAND_MUST_BE_INIT_OR_UNLOCK: &str = "first command must be init or unlock";
/// `error` message for a command outside the current mode.
pub const COMMAND_NOT_ALLOWED: &str = "command not allowed in this mode";
/// `error` message of [`SESSION_EXPIRED`] in `ctl-client`.
///
/// [`SESSION_EXPIRED`]: crate::policy_edit::ndjson::SESSION_EXPIRED
pub const CTL_SESSION_EXPIRED_MESSAGE: &str = "control session expired";

/// One stdin command.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case", deny_unknown_fields)]
pub enum CtlClientCmd {
    /// First line only: without a password a plain (unauthenticated)
    /// connection; with the hex of the UTF-8 vault password a MAC'd session.
    Init {
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            serialize_with = "ser_opt_secret",
            deserialize_with = "de_opt_secret"
        )]
        password_hex: Option<Zeroizing<String>>,
    },
    /// First line only: unlock a locked vault (or open a session on an
    /// unlocked one).
    Unlock {
        #[serde(serialize_with = "ser_secret", deserialize_with = "de_secret")]
        password_hex: Zeroizing<String>,
        ttl_secs: u64,
    },
    /// Empty struct variants (not unit ones) so extra keys are rejected.
    Status {},
    Lock {},
    ExtendTtl {
        ttl_secs: u64,
    },
    AuditTail {
        n: usize,
    },
    AuditVerify {},
    SecretList {},
    SecretPut {
        name: String,
        #[serde(serialize_with = "ser_secret", deserialize_with = "de_secret")]
        value_hex: Zeroizing<String>,
        mode: SecretPutMode,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vault_pub_armored: Option<String>,
    },
    SecretRm {
        name: String,
    },
    InboxDrop {
        name: String,
        #[serde(serialize_with = "ser_secret", deserialize_with = "de_secret")]
        value_hex: Zeroizing<String>,
        vault_pub_armored: String,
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

impl std::fmt::Debug for CtlClientCmd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CtlClientCmd::Init { password_hex } => f
                .debug_struct("Init")
                .field("password_hex", &password_hex.as_ref().map(|_| "<redacted>"))
                .finish(),
            CtlClientCmd::Unlock { ttl_secs, .. } => f
                .debug_struct("Unlock")
                .field("password_hex", &"<redacted>")
                .field("ttl_secs", ttl_secs)
                .finish(),
            CtlClientCmd::Status {} => f.write_str("Status"),
            CtlClientCmd::Lock {} => f.write_str("Lock"),
            CtlClientCmd::ExtendTtl { ttl_secs } => f
                .debug_struct("ExtendTtl")
                .field("ttl_secs", ttl_secs)
                .finish(),
            CtlClientCmd::AuditTail { n } => f.debug_struct("AuditTail").field("n", n).finish(),
            CtlClientCmd::AuditVerify {} => f.write_str("AuditVerify"),
            CtlClientCmd::SecretList {} => f.write_str("SecretList"),
            CtlClientCmd::SecretPut {
                name,
                mode,
                vault_pub_armored,
                ..
            } => f
                .debug_struct("SecretPut")
                .field("name", name)
                .field("value_hex", &"<redacted>")
                .field("mode", mode)
                .field("vault_pub_armored", &vault_pub_armored.is_some())
                .finish(),
            CtlClientCmd::SecretRm { name } => {
                f.debug_struct("SecretRm").field("name", name).finish()
            }
            CtlClientCmd::InboxDrop { name, .. } => f
                .debug_struct("InboxDrop")
                .field("name", name)
                .field("value_hex", &"<redacted>")
                .finish(),
            CtlClientCmd::InboxList {} => f.write_str("InboxList"),
            CtlClientCmd::InboxAccept {
                entries,
                overwrite,
                expected_vault_generation,
            } => f
                .debug_struct("InboxAccept")
                .field("entries", &entries.len())
                .field("overwrite", overwrite)
                .field("expected_vault_generation", expected_vault_generation)
                .finish(),
            CtlClientCmd::InboxReject { id } => {
                f.debug_struct("InboxReject").field("id", id).finish()
            }
        }
    }
}

fn de_secret<'de, D: Deserializer<'de>>(d: D) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(d).map(Zeroizing::new)
}

fn ser_secret<S: Serializer>(v: &Zeroizing<String>, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(v.as_str())
}

fn de_opt_secret<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Zeroizing<String>>, D::Error> {
    Option::<String>::deserialize(d).map(|o| o.map(Zeroizing::new))
}

// `serialize_with` passes `&Option<…>`; `skip_serializing_if` drops `None`.
#[allow(clippy::ref_option)]
fn ser_opt_secret<S: Serializer>(v: &Option<Zeroizing<String>>, s: S) -> Result<S::Ok, S::Error> {
    match v {
        Some(v) => s.serialize_some(v.as_str()),
        None => s.serialize_none(),
    }
}

/// How a `ready` connection is authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadyAuth {
    /// Plain messages only (`status`, `lock`).
    None,
    /// A MAC'd control session.
    Session,
}

/// One stdout event.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum CtlClientEvent {
    /// The host's KDF parameters and lock state (before any derivation).
    Kdf {
        salt: String,
        kdf_id: u8,
        locked: bool,
    },
    Ready {
        auth: ReadyAuth,
    },
    /// `authenticated` is `true` only for a MAC'd status.
    Status {
        status: StatusInfo,
        authenticated: bool,
    },
    /// `status` is `null` when the follow-up plain `status` failed.
    Locked {
        status: Option<StatusInfo>,
    },
    /// `status` is `null` when the follow-up plain `status` failed.
    Unlocked {
        ttl_secs: u64,
        status: Option<StatusInfo>,
    },
    AlreadyUnlocked {
        status: StatusInfo,
    },
    TtlExtended {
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
    InboxDropped {
        id: String,
        digest: String,
    },
    InboxList {
        items: Vec<CtlInboxEntryView>,
        truncated: bool,
        vault_generation: u64,
    },
    InboxAccepted {
        imported: Vec<String>,
        skipped: Vec<String>,
    },
    InboxRejected {
        id: String,
    },
    /// Always the last event: the helper exits 1 after it.
    Error {
        /// An `ErrorCode` wire string, `"session_expired"`, or `"ek_pin_mismatch"`.
        code: String,
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        retry_after_secs: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        salt: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kdf_id: Option<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ek_fingerprint: Option<String>,
    },
}

impl CtlClientEvent {
    /// An `error` event with only `code` and `message`.
    pub fn error(code: &str, message: &str) -> Self {
        CtlClientEvent::Error {
            code: code.to_owned(),
            message: message.to_owned(),
            retry_after_secs: None,
            salt: None,
            kdf_id: None,
            ek_fingerprint: None,
        }
    }
}

/// Compact JSON for `ev` plus `\n`.
#[must_use]
pub fn ctl_event_line(ev: &CtlClientEvent) -> String {
    // Serializing these plain data types cannot fail.
    let mut line = serde_json::to_string(ev).unwrap_or_else(|_| {
        String::from(
            "{\"event\":\"error\",\"code\":\"protocol_error\",\"message\":\"event encode failed\"}",
        )
    });
    line.push('\n');
    line
}

/// Parses one stdin line (a trailing `\n` / `\r\n` is ignored). Any failure
/// is `error{code:"invalid_request", message:"invalid command"}`; the line
/// itself is never echoed.
// The error is the ready-to-print `error` event (spec contract).
#[allow(clippy::result_large_err)]
pub fn parse_ctl_command(line: &str) -> Result<CtlClientCmd, CtlClientEvent> {
    let line = line.trim_end_matches(['\n', '\r']);
    serde_json::from_str(line)
        .map_err(|_| CtlClientEvent::error("invalid_request", INVALID_COMMAND))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::hex_lower;
    use crate::policy_edit::ndjson::SESSION_EXPIRED;
    use crate::vault::store::MlockState;

    pub(crate) const FIXTURE: &str = include_str!("../../tests/fixtures/ctl-client.ndjson");
    const FIXTURE_KDF_SALT: &str = "00112233445566778899aabbccddeeff";
    pub(crate) const FIXTURE_PIN_SALT: [u8; 16] = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32,
        0x10,
    ];

    fn fixture_lines() -> Vec<&'static str> {
        FIXTURE.lines().collect()
    }

    fn is_event(line: &str) -> bool {
        line.starts_with("{\"event\":")
    }

    fn event_tag(ev: &CtlClientEvent) -> &'static str {
        match ev {
            CtlClientEvent::Kdf { .. } => "kdf",
            CtlClientEvent::Ready { .. } => "ready",
            CtlClientEvent::Status { .. } => "status",
            CtlClientEvent::Locked { .. } => "locked",
            CtlClientEvent::Unlocked { .. } => "unlocked",
            CtlClientEvent::AlreadyUnlocked { .. } => "already_unlocked",
            CtlClientEvent::TtlExtended { .. } => "ttl_extended",
            CtlClientEvent::AuditTail { .. } => "audit_tail",
            CtlClientEvent::AuditVerify { .. } => "audit_verify",
            CtlClientEvent::SecretList { .. } => "secret_list",
            CtlClientEvent::SecretPut { .. } => "secret_put",
            CtlClientEvent::SecretRm { .. } => "secret_rm",
            CtlClientEvent::InboxDropped { .. } => "inbox_dropped",
            CtlClientEvent::InboxList { .. } => "inbox_list",
            CtlClientEvent::InboxAccepted { .. } => "inbox_accepted",
            CtlClientEvent::InboxRejected { .. } => "inbox_rejected",
            CtlClientEvent::Error { .. } => "error",
        }
    }

    fn cmd_tag(cmd: &CtlClientCmd) -> &'static str {
        match cmd {
            CtlClientCmd::Init { .. } => "init",
            CtlClientCmd::Unlock { .. } => "unlock",
            CtlClientCmd::Status {} => "status",
            CtlClientCmd::Lock {} => "lock",
            CtlClientCmd::ExtendTtl { .. } => "extend_ttl",
            CtlClientCmd::AuditTail { .. } => "audit_tail",
            CtlClientCmd::AuditVerify {} => "audit_verify",
            CtlClientCmd::SecretList {} => "secret_list",
            CtlClientCmd::SecretPut { .. } => "secret_put",
            CtlClientCmd::SecretRm { .. } => "secret_rm",
            CtlClientCmd::InboxDrop { .. } => "inbox_drop",
            CtlClientCmd::InboxList {} => "inbox_list",
            CtlClientCmd::InboxAccept { .. } => "inbox_accept",
            CtlClientCmd::InboxReject { .. } => "inbox_reject",
        }
    }

    /// The spec's example status of an unlocked vault.
    fn fixture_status() -> StatusInfo {
        StatusInfo {
            locked: false,
            ttl_remaining_secs: Some(27612),
            mlock: MlockState::Locked,
            pending_approvals: 1,
            kdf_id: Some(2),
            weak_password: Some(false),
            signer_fingerprint: Some("1A2B-3C4D-5E6F-7081-92A3-B4C5-D6E7-F809".into()),
            generation: Some(42),
            daemon_pid: 4242,
            session_ttl_cap_secs: Some(86400),
        }
    }

    /// The status of a locked vault (no cap key).
    fn fixture_locked_status() -> StatusInfo {
        StatusInfo {
            locked: true,
            ttl_remaining_secs: None,
            mlock: MlockState::Locked,
            pending_approvals: 0,
            kdf_id: None,
            weak_password: None,
            signer_fingerprint: None,
            generation: None,
            daemon_pid: 4242,
            session_ttl_cap_secs: None,
        }
    }

    fn password_hex() -> Zeroizing<String> {
        Zeroizing::new(hex_lower(b"fixture-password"))
    }

    pub(crate) const FIXTURE_EK_FP: [u8; 16] = [
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x99,
    ];
    const FIXTURE_PUB_ARMORED: &str =
        "-----BEGIN PENTIMENTO PUBLIC KEY-----\nAAAA\n-----END PENTIMENTO PUBLIC KEY-----\n";

    fn fixture_secret_meta() -> CtlSecretMeta {
        CtlSecretMeta {
            name: "github-token".into(),
            created_unix: 1_700_000_000,
            updated_unix: 1_700_003_600,
            rotations: 1,
            multiline: false,
            tag: "a4f9c102".into(),
            referenced_by_tools: vec!["gh".into()],
        }
    }

    /// Every fixture line, built from the serializers.
    pub(crate) fn golden_lines() -> Vec<String> {
        use crate::ctl::wire::CtlInboxDestExpectation;
        use crate::ipc::proto::InboxStatusView;

        let cmds = [
            CtlClientCmd::Init { password_hex: None },
            CtlClientCmd::Init {
                password_hex: Some(password_hex()),
            },
            CtlClientCmd::Unlock {
                password_hex: password_hex(),
                ttl_secs: 28800,
            },
            CtlClientCmd::Status {},
            CtlClientCmd::Lock {},
            CtlClientCmd::ExtendTtl { ttl_secs: 3600 },
            CtlClientCmd::AuditTail { n: 500 },
            CtlClientCmd::AuditVerify {},
            CtlClientCmd::SecretList {},
            CtlClientCmd::SecretPut {
                name: "github-token".into(),
                value_hex: Zeroizing::new(hex_lower(b"ghp_fixture_secret_value")),
                mode: SecretPutMode::Create,
                vault_pub_armored: Some(FIXTURE_PUB_ARMORED.into()),
            },
            CtlClientCmd::SecretRm {
                name: "github-token".into(),
            },
            CtlClientCmd::InboxDrop {
                name: "github-token".into(),
                value_hex: Zeroizing::new(hex_lower(b"ghp_fixture_secret_value")),
                vault_pub_armored: FIXTURE_PUB_ARMORED.into(),
            },
            CtlClientCmd::InboxList {},
            CtlClientCmd::InboxAccept {
                entries: vec![CtlInboxAcceptEntry {
                    id: "0123456789abcdef".into(),
                    digest: "00".repeat(32),
                    expected_dest: CtlInboxDestExpectation::Present {
                        updated_unix: 1_700_003_600,
                        rotations: 1,
                        tag: "a4f9c102".into(),
                    },
                }],
                overwrite: true,
                expected_vault_generation: 42,
            },
            CtlClientCmd::InboxReject {
                id: "0123456789abcdef".into(),
            },
        ];
        let events = [
            CtlClientEvent::Kdf {
                salt: FIXTURE_KDF_SALT.into(),
                kdf_id: 2,
                locked: false,
            },
            CtlClientEvent::Ready {
                auth: ReadyAuth::None,
            },
            CtlClientEvent::Ready {
                auth: ReadyAuth::Session,
            },
            CtlClientEvent::Status {
                status: fixture_status(),
                authenticated: true,
            },
            CtlClientEvent::Locked {
                status: Some(fixture_locked_status()),
            },
            CtlClientEvent::Locked { status: None },
            CtlClientEvent::Unlocked {
                ttl_secs: 28800,
                status: Some(fixture_status()),
            },
            CtlClientEvent::AlreadyUnlocked {
                status: fixture_status(),
            },
            CtlClientEvent::TtlExtended {
                ttl_secs: 3600,
                status: fixture_status(),
            },
            CtlClientEvent::AuditTail {
                lines: vec![
                    "{\"seq\":1201,\"ts\":\"2026-12-11T09:14:02Z\",\"event\":\"exec_start\",\
                     \"tool\":\"gh\",\"argv\":[\"pr\",\"list\"],\"decision\":\"allowed\",\
                     \"x_future\":1}"
                        .into(),
                    "{\"seq\":1202,\"ts\":\"2026-12-11T09:14:05Z\",\"event\":\"ctl_auth\",\
                     \"decision\":\"denied\",\"code\":\"auth_failed\"}"
                        .into(),
                    "{\"seq\":1203,\"event\":".into(),
                    "{\"seq\":1204,\"ts\":\"2026-12-11T09:15:40Z\",\"event\":\"exec_start\",\
                     \"tool\":\"gh\",\"argv\":[\"issue\",\"view\",\"7\"],\"decision\":\"allowed\"}"
                        .into(),
                ],
                cut: vec![3],
                requested: 500,
                truncated: true,
            },
            CtlClientEvent::AuditVerify {
                ok: true,
                files: 2,
                entries: 12345,
                checkpoints: 41,
                info: vec!["checkpoint 41 verified".into()],
                warnings: vec![],
                error: None,
                info_truncated: false,
                warnings_truncated: false,
            },
            CtlClientEvent::SecretList {
                secrets: vec![fixture_secret_meta()],
                truncated: false,
                ek_fingerprint: hex_lower(&FIXTURE_EK_FP),
                vault_pub_armored: FIXTURE_PUB_ARMORED.into(),
                inbox_count: 1,
            },
            CtlClientEvent::SecretPut {
                item: fixture_secret_meta(),
                created: true,
            },
            CtlClientEvent::SecretRm {
                name: "github-token".into(),
            },
            CtlClientEvent::InboxDropped {
                id: "0123456789abcdef".into(),
                digest: "00".repeat(32),
            },
            CtlClientEvent::InboxList {
                items: vec![CtlInboxEntryView {
                    id: "0123456789abcdef".into(),
                    digest: "00".repeat(32),
                    status: InboxStatusView::Overwrites,
                    name: Some("github-token".into()),
                    value_len: Some(24),
                    created_unix: Some(1_700_003_500),
                    existing_updated_unix: Some(1_700_003_600),
                    existing_rotations: Some(1),
                    existing_tag: Some("a4f9c102".into()),
                    older_than_existing: true,
                }],
                truncated: false,
                vault_generation: 42,
            },
            CtlClientEvent::InboxAccepted {
                imported: vec!["0123456789abcdef".into()],
                skipped: vec![],
            },
            CtlClientEvent::InboxRejected {
                id: "0123456789abcdef".into(),
            },
            CtlClientEvent::Error {
                code: "kdf_pin_mismatch".into(),
                message: "host KDF parameters differ from the pinned values".into(),
                retry_after_secs: None,
                salt: Some(hex_lower(&FIXTURE_PIN_SALT)),
                kdf_id: Some(1),
                ek_fingerprint: None,
            },
            CtlClientEvent::Error {
                code: EK_PIN_MISMATCH.into(),
                message: "host vault public key differs from the pinned fingerprint".into(),
                retry_after_secs: None,
                salt: None,
                kdf_id: None,
                ek_fingerprint: Some(hex_lower(&FIXTURE_EK_FP)),
            },
            CtlClientEvent::Error {
                code: "rate_limited".into(),
                message: "too many failed authentication attempts; retry in 30s".into(),
                retry_after_secs: Some(30),
                salt: None,
                kdf_id: None,
                ek_fingerprint: None,
            },
            CtlClientEvent::error(
                "wrong_password_or_tampered",
                "wrong password or tampered vault",
            ),
            CtlClientEvent::error(SESSION_EXPIRED, CTL_SESSION_EXPIRED_MESSAGE),
        ];
        cmds.iter()
            .map(|c| format!("{}\n", serde_json::to_string(c).unwrap()))
            .chain(events.iter().map(ctl_event_line))
            .collect()
    }

    #[test]
    #[ignore = "rewrites the golden fixture and its macOS copy"]
    fn regenerate_fixture() {
        let text: String = golden_lines().concat();
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        std::fs::write(dir.join("tests/fixtures/ctl-client.ndjson"), &text).unwrap();
        std::fs::write(
            dir.join("../macos/Tests/PvaultMenuBarTests/Fixtures/ctl-client.ndjson"),
            &text,
        )
        .unwrap();
    }

    #[test]
    fn fixture_is_generated_from_serializers() {
        assert_eq!(FIXTURE, golden_lines().concat());
    }

    #[test]
    fn golden_lines_round_trip_byte_for_byte() {
        let lines = fixture_lines();
        assert_eq!(lines.len(), 38);
        assert!(FIXTURE.ends_with('\n'));
        assert!(!FIXTURE.ends_with("\n\n"));
        for line in lines {
            if is_event(line) {
                let ev: CtlClientEvent =
                    serde_json::from_str(line).unwrap_or_else(|e| panic!("{e}: {line}"));
                assert_eq!(ctl_event_line(&ev), format!("{line}\n"));
            } else {
                let cmd = parse_ctl_command(line).unwrap_or_else(|e| panic!("{e:?}: {line}"));
                assert_eq!(serde_json::to_string(&cmd).unwrap(), line);
                assert_eq!(parse_ctl_command(&format!("{line}\n")).unwrap(), cmd);
                assert_eq!(parse_ctl_command(&format!("{line}\r\n")).unwrap(), cmd);
            }
        }
    }

    #[test]
    fn fixture_covers_every_variant() {
        let mut events = BTreeSet::new();
        let mut cmds = BTreeSet::new();
        let mut auths = BTreeSet::new();
        let mut locked_forms = BTreeSet::new();
        for line in fixture_lines() {
            if is_event(line) {
                let ev: CtlClientEvent = serde_json::from_str(line).unwrap();
                match &ev {
                    CtlClientEvent::Ready { auth } => {
                        auths.insert(format!("{auth:?}"));
                    }
                    CtlClientEvent::Locked { status } => {
                        locked_forms.insert(status.is_some());
                    }
                    _ => {}
                }
                events.insert(event_tag(&ev));
            } else {
                cmds.insert(cmd_tag(&parse_ctl_command(line).unwrap()));
            }
        }
        let set = |items: &[&'static str]| items.iter().copied().collect::<BTreeSet<_>>();
        assert_eq!(
            cmds,
            set(&[
                "init",
                "unlock",
                "status",
                "lock",
                "extend_ttl",
                "audit_tail",
                "audit_verify",
                "secret_list",
                "secret_put",
                "secret_rm",
                "inbox_drop",
                "inbox_list",
                "inbox_accept",
                "inbox_reject",
            ])
        );
        assert_eq!(
            events,
            set(&[
                "kdf",
                "ready",
                "status",
                "locked",
                "unlocked",
                "already_unlocked",
                "ttl_extended",
                "audit_tail",
                "audit_verify",
                "secret_list",
                "secret_put",
                "secret_rm",
                "inbox_dropped",
                "inbox_list",
                "inbox_accepted",
                "inbox_rejected",
                "error",
            ])
        );
        assert_eq!(
            auths,
            ["None", "Session"]
                .iter()
                .map(|s| (*s).to_owned())
                .collect()
        );
        assert_eq!(locked_forms, [false, true].into_iter().collect());
        let lines = fixture_lines();
        assert_eq!(lines[0], "{\"cmd\":\"init\"}");
        assert_eq!(
            lines[1],
            "{\"cmd\":\"init\",\"password_hex\":\"666978747572652d70617373776f7264\"}"
        );
        assert_eq!(
            lines[2],
            "{\"cmd\":\"unlock\",\"password_hex\":\"666978747572652d70617373776f7264\",\"ttl_secs\":28800}"
        );
        assert_eq!(lines[16], "{\"event\":\"ready\",\"auth\":\"none\"}");
        assert_eq!(lines[20], "{\"event\":\"locked\",\"status\":null}");
        assert!(!lines[19].contains("session_ttl_cap_secs"), "{}", lines[19]);
    }

    #[test]
    fn unknown_or_malformed_commands_are_invalid_command() {
        for bad in [
            r#"{"cmd":"nope"}"#,
            r#"{"cmd":"status","x":1}"#,
            "not json",
            r#"{"cmd":"unlock","password_hex":"00"}"#,
            "",
            r#"{"cmd":"Status"}"#,
            r#"{"event":"ready","auth":"none"}"#,
        ] {
            assert_eq!(
                parse_ctl_command(bad).unwrap_err(),
                CtlClientEvent::error("invalid_request", INVALID_COMMAND),
                "{bad}"
            );
        }
        assert_eq!(CTL_MAX_COMMAND_LINE, 262_144);
    }

    #[test]
    fn password_hex_never_echoed_in_errors() {
        let secret = "deadbeefcafe";
        for line in [
            format!(r#"{{"cmd":"init","password_hex":"{secret}","extra":1}}"#),
            format!(r#"{{"cmd":"init","password_hex":"{secret}""#),
            format!(r#"{{"cmd":"init","password_hex":["{secret}"]}}"#),
            format!(r#"{{"cmd":"unlock","password_hex":"{secret}"}}"#),
            format!(r#"{{"cmd":"unlock","password_hex":"{secret}","ttl_secs":-1}}"#),
        ] {
            let ev = parse_ctl_command(&line).unwrap_err();
            let text = ctl_event_line(&ev);
            assert!(!text.contains(secret), "{text}");
            assert!(!format!("{ev:?}").contains(secret));
        }
    }

    #[test]
    fn debug_redacts_password() {
        let secret = hex_lower(b"fixture-password");
        for line in [
            format!("{{\"cmd\":\"init\",\"password_hex\":\"{secret}\"}}"),
            format!("{{\"cmd\":\"unlock\",\"password_hex\":\"{secret}\",\"ttl_secs\":60}}"),
            format!("{{\"cmd\":\"secret_put\",\"name\":\"k\",\"value_hex\":\"{secret}\",\"mode\":\"create\"}}"),
            format!("{{\"cmd\":\"inbox_drop\",\"name\":\"k\",\"value_hex\":\"{secret}\",\"vault_pub_armored\":\"p\"}}"),
        ] {
            let cmd = parse_ctl_command(&line).unwrap();
            let dbg = format!("{cmd:?}");
            assert!(!dbg.contains(&secret), "{dbg}");
            assert!(dbg.contains("redacted"), "{dbg}");
        }
        let CtlClientCmd::Init {
            password_hex: Some(z),
        } = parse_ctl_command(&format!(
            "{{\"cmd\":\"init\",\"password_hex\":\"{secret}\"}}"
        ))
        .unwrap()
        else {
            panic!("expected init with a password");
        };
        assert_eq!(z.as_str(), secret);
        assert_eq!(format!("{:?}", CtlClientCmd::Status {}), "Status");
        assert_eq!(
            format!("{:?}", CtlClientCmd::Init { password_hex: None }),
            "Init { password_hex: None }"
        );
    }
}
