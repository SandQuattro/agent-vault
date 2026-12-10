//! NDJSON protocol of `pvault policy-client`: commands on stdin and events
//! on stdout, one compact JSON object per line.
//!
//! The golden file `vault/tests/fixtures/policy-client.ndjson` holds one
//! example of every command and event; the macOS app decodes a byte copy.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::policy::edit::ToolEdit;
use crate::policy_edit::model::ToolView;

/// Upper bound on one stdin command line.
pub const MAX_COMMAND_LINE: usize = 1_048_576;
/// `error` message when the first stdin line is not `init`.
pub const FIRST_COMMAND_MUST_BE_INIT: &str = "first command must be init";
/// `error` message for an `init` after the first line.
pub const INIT_ALREADY_RECEIVED: &str = "init already received";
/// `error` message for an unparsable stdin line.
pub const INVALID_COMMAND: &str = "invalid command";
/// The only helper-local `error` code that is not an `ErrorCode`.
pub const SESSION_EXPIRED: &str = "session_expired";

/// One stdin command.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case", deny_unknown_fields)]
pub enum PolicyClientCmd {
    /// First line only: hex of the UTF-8 vault password.
    Init {
        #[serde(
            deserialize_with = "deserialize_zeroizing",
            serialize_with = "serialize_zeroizing"
        )]
        password_hex: Zeroizing<String>,
    },
    /// An empty struct variant (not a unit one) so extra keys are rejected.
    Load {},
    Preview {
        base_pair_digest: String,
        edits: Vec<ToolEdit>,
    },
    Commit {
        digest: String,
    },
}

impl std::fmt::Debug for PolicyClientCmd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PolicyClientCmd::Init { .. } => f
                .debug_struct("Init")
                .field("password_hex", &"<redacted>")
                .finish(),
            PolicyClientCmd::Load {} => f.write_str("Load"),
            PolicyClientCmd::Preview {
                base_pair_digest,
                edits,
            } => f
                .debug_struct("Preview")
                .field("base_pair_digest", base_pair_digest)
                .field("edits", edits)
                .finish(),
            PolicyClientCmd::Commit { digest } => {
                f.debug_struct("Commit").field("digest", digest).finish()
            }
        }
    }
}

fn deserialize_zeroizing<'de, D: Deserializer<'de>>(d: D) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(d).map(Zeroizing::new)
}

fn serialize_zeroizing<S: Serializer>(v: &Zeroizing<String>, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(v.as_str())
}

/// One stdout event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum PolicyClientEvent {
    /// The host's KDF parameters (before any derivation).
    Kdf {
        salt: String,
        kdf_id: u8,
    },
    /// Mutually authenticated; the password is gone.
    Ready {},
    Loaded {
        base_pair_digest: String,
        version: u64,
        stored_counter: u64,
        signer: String,
        tools: Vec<ToolView>,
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
    Committed {
        version: u64,
        pair_digest: String,
    },
    /// Always the last event: the helper exits 1 after it.
    Error {
        /// An `ErrorCode` wire string or [`SESSION_EXPIRED`].
        code: String,
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        retry_after_secs: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        salt: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kdf_id: Option<u8>,
    },
}

impl PolicyClientEvent {
    /// An `error` event with only `code` and `message`.
    pub fn error(code: &str, message: &str) -> Self {
        PolicyClientEvent::Error {
            code: code.to_owned(),
            message: message.to_owned(),
            retry_after_secs: None,
            salt: None,
            kdf_id: None,
        }
    }
}

/// Compact JSON for `ev` plus `\n`.
#[must_use]
pub fn event_line(ev: &PolicyClientEvent) -> String {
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
pub fn parse_command(line: &str) -> Result<PolicyClientCmd, PolicyClientEvent> {
    let line = line.trim_end_matches(['\n', '\r']);
    serde_json::from_str(line)
        .map_err(|_| PolicyClientEvent::error("invalid_request", INVALID_COMMAND))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::policy::toml_lines::parse_policy;
    use crate::policy_edit::model::{tool_rules_from, tool_view};
    use crate::{hex_lower, ErrorCode};

    pub(crate) const FIXTURE: &str = include_str!("../../tests/fixtures/policy-client.ndjson");

    fn fixture_lines() -> Vec<&'static str> {
        FIXTURE.lines().collect()
    }

    fn is_event(line: &str) -> bool {
        line.starts_with("{\"event\":")
    }

    fn event_tag(ev: &PolicyClientEvent) -> &'static str {
        match ev {
            PolicyClientEvent::Kdf { .. } => "kdf",
            PolicyClientEvent::Ready {} => "ready",
            PolicyClientEvent::Loaded { .. } => "loaded",
            PolicyClientEvent::Preview { .. } => "preview",
            PolicyClientEvent::Committed { .. } => "committed",
            PolicyClientEvent::Error { .. } => "error",
        }
    }

    fn cmd_tag(cmd: &PolicyClientCmd) -> &'static str {
        match cmd {
            PolicyClientCmd::Init { .. } => "init",
            PolicyClientCmd::Load {} => "load",
            PolicyClientCmd::Preview { .. } => "preview",
            PolicyClientCmd::Commit { .. } => "commit",
        }
    }

    /// The fixture's `gh` tool (preset `gh`).
    pub(crate) const FIXTURE_POLICY: &str = "schema = 1\nversion = 7\n\n[tools.gh]\n\
        exec = \"/usr/bin/gh\"\n\
        sha256 = \"0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0\"\n\
        preset = \"gh\"\n\n[tools.gh.env]\nGH_TOKEN = \"secret:gh-token\"\n\n\
        [tools.gh.args]\ndeny_options = [\"--web\"]\n";
    pub(crate) const FIXTURE_BASE: &str =
        "3b0c7a1e5f2d4986b1a0c9e8d7f6a5b4c3d2e1f00112233445566778899aabbc";
    pub(crate) const FIXTURE_DIGEST: &str =
        "9c8b7a6f5e4d3c2b1a09f8e7d6c5b4a3928170615f4e3d2c1b0a99887766554e";
    pub(crate) const FIXTURE_NEW_PAIR: &str =
        "5d4c3b2a19f8e7d6c5b4a39281706f5e4d3c2b1a0f9e8d7c6b5a493827160504";
    pub(crate) const FIXTURE_KDF_SALT: &str = "00112233445566778899aabbccddeeff";
    pub(crate) const FIXTURE_PIN_SALT: [u8; 16] = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32,
        0x10,
    ];

    /// Every fixture line, built from the serializers.
    fn golden_lines() -> Vec<String> {
        let policy = parse_policy(FIXTURE_POLICY).unwrap();
        let rule = &policy.tools["gh"];
        let mut rules = tool_rules_from(rule);
        rules.args.deny_options = vec!["--web".into(), "-w".into()];
        let cmds = [
            PolicyClientCmd::Init {
                password_hex: Zeroizing::new(hex_lower(b"fixture-password")),
            },
            PolicyClientCmd::Load {},
            PolicyClientCmd::Preview {
                base_pair_digest: FIXTURE_BASE.into(),
                edits: vec![ToolEdit {
                    tool: "gh".into(),
                    rules,
                }],
            },
            PolicyClientCmd::Commit {
                digest: FIXTURE_DIGEST.into(),
            },
        ];
        let events = [
            PolicyClientEvent::Kdf {
                salt: FIXTURE_KDF_SALT.into(),
                kdf_id: 1,
            },
            PolicyClientEvent::Ready {},
            PolicyClientEvent::Loaded {
                base_pair_digest: FIXTURE_BASE.into(),
                version: 7,
                stored_counter: 7,
                signer: "1A2B-3C4D-5E6F-7081-92A3-B4C5-D6E7-F809".into(),
                tools: vec![tool_view("gh", rule).unwrap()],
                secrets: vec!["gh-token".into()],
                secrets_truncated: false,
            },
            PolicyClientEvent::Preview {
                digest: FIXTURE_DIGEST.into(),
                version: 8,
                baseline: "available".into(),
                diff: vec![
                    "~ tools.gh.args.deny_options = [\"--web\", \"-w\"] (was [\"--web\"])".into(),
                ],
                warnings: vec![],
            },
            PolicyClientEvent::Committed {
                version: 8,
                pair_digest: FIXTURE_NEW_PAIR.into(),
            },
            PolicyClientEvent::Error {
                code: "kdf_pin_mismatch".into(),
                message: "host KDF parameters differ from the pinned values".into(),
                retry_after_secs: None,
                salt: Some(hex_lower(&FIXTURE_PIN_SALT)),
                kdf_id: Some(2),
            },
            PolicyClientEvent::Error {
                code: "rate_limited".into(),
                message: "too many failed authentication attempts; retry in 30s".into(),
                retry_after_secs: Some(30),
                salt: None,
                kdf_id: None,
            },
            PolicyClientEvent::error(SESSION_EXPIRED, "policy-edit session expired"),
            PolicyClientEvent::error(
                ErrorCode::PolicyConflict.as_str(),
                "the global policy changed since it was loaded; reload",
            ),
        ];
        cmds.iter()
            .map(|c| format!("{}\n", serde_json::to_string(c).unwrap()))
            .chain(events.iter().map(event_line))
            .collect()
    }

    #[test]
    #[ignore = "rewrites the golden fixture and its macOS copy"]
    fn regenerate_fixture() {
        let text: String = golden_lines().concat();
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        std::fs::write(dir.join("tests/fixtures/policy-client.ndjson"), &text).unwrap();
        std::fs::write(
            dir.join("../macos/Tests/PvaultMenuBarTests/Fixtures/policy-client.ndjson"),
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
        assert_eq!(lines.len(), 13);
        assert!(FIXTURE.ends_with('\n'));
        for line in lines {
            if is_event(line) {
                let ev: PolicyClientEvent =
                    serde_json::from_str(line).unwrap_or_else(|e| panic!("{e}: {line}"));
                assert_eq!(event_line(&ev), format!("{line}\n"));
            } else {
                let cmd = parse_command(line).unwrap_or_else(|e| panic!("{e:?}: {line}"));
                assert_eq!(serde_json::to_string(&cmd).unwrap(), line);
                assert_eq!(parse_command(&format!("{line}\n")).unwrap(), cmd);
                assert_eq!(parse_command(&format!("{line}\r\n")).unwrap(), cmd);
            }
        }
    }

    #[test]
    fn fixture_covers_every_variant() {
        let mut events = BTreeSet::new();
        let mut cmds = BTreeSet::new();
        let mut codes = BTreeSet::new();
        for line in fixture_lines() {
            if is_event(line) {
                let ev: PolicyClientEvent = serde_json::from_str(line).unwrap();
                if let PolicyClientEvent::Error { code, .. } = &ev {
                    codes.insert(code.clone());
                }
                events.insert(event_tag(&ev));
            } else {
                cmds.insert(cmd_tag(&parse_command(line).unwrap()));
            }
        }
        let set = |items: &[&'static str]| items.iter().copied().collect::<BTreeSet<_>>();
        assert_eq!(cmds, set(&["init", "load", "preview", "commit"]));
        assert_eq!(
            events,
            set(&["kdf", "ready", "loaded", "preview", "committed", "error"])
        );
        let want: BTreeSet<String> = [
            "kdf_pin_mismatch",
            "rate_limited",
            "session_expired",
            "policy_conflict",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        assert_eq!(codes, want);
        assert_eq!(
            fixture_lines()[0],
            format!(
                "{{\"cmd\":\"init\",\"password_hex\":\"{}\"}}",
                "666978747572652d70617373776f7264"
            )
        );
        assert_eq!(fixture_lines()[1], "{\"cmd\":\"load\"}");
        assert_eq!(fixture_lines()[5], "{\"event\":\"ready\"}");
    }

    #[test]
    fn unknown_or_malformed_commands_are_invalid_command() {
        let digest = "ab".repeat(32);
        for bad in [
            r#"{"cmd":"lock"}"#.to_owned(),
            "not json".to_owned(),
            String::new(),
            r#"{"cmd":"load","extra":1}"#.to_owned(),
            r#"{"cmd":"commit"}"#.to_owned(),
            format!(r#"{{"cmd":"commit","digest":"{digest}","extra":1}}"#),
            r#"{"cmd":"init"}"#.to_owned(),
            r#"{"cmd":"preview","base_pair_digest":"x"}"#.to_owned(),
            r#"{"event":"ready"}"#.to_owned(),
            r#"{"cmd":"Load"}"#.to_owned(),
        ] {
            assert_eq!(
                parse_command(&bad).unwrap_err(),
                PolicyClientEvent::error("invalid_request", INVALID_COMMAND),
                "{bad}"
            );
        }
        assert_eq!(
            event_line(&PolicyClientEvent::error(
                "invalid_request",
                INVALID_COMMAND
            )),
            "{\"event\":\"error\",\"code\":\"invalid_request\",\"message\":\"invalid command\"}\n"
        );
        assert_eq!(MAX_COMMAND_LINE, 1_048_576);
        assert_eq!(SESSION_EXPIRED, "session_expired");
    }

    #[test]
    fn init_line_never_echoed_in_errors() {
        let secret = hex_lower(b"hunter2-very-secret");
        for line in [
            format!(r#"{{"cmd":"init","password_hex":"{secret}","extra":1}}"#),
            format!(r#"{{"cmd":"init","password_hex":"{secret}""#),
            format!(r#"{{"cmd":"init","password_hex":["{secret}"]}}"#),
            format!(r#"{{"cmd":"bogus","password_hex":"{secret}"}}"#),
        ] {
            let ev = parse_command(&line).unwrap_err();
            let text = event_line(&ev);
            assert!(!text.contains(&secret), "{text}");
            assert!(!format!("{ev:?}").contains(&secret));
            assert_eq!(
                ev,
                PolicyClientEvent::error("invalid_request", INVALID_COMMAND)
            );
        }
    }

    #[test]
    fn debug_redacts_password() {
        let secret = hex_lower(b"fixture-password");
        let cmd = parse_command(&format!(
            "{{\"cmd\":\"init\",\"password_hex\":\"{secret}\"}}"
        ))
        .unwrap();
        let PolicyClientCmd::Init { password_hex } = &cmd else {
            panic!("expected init, got {cmd:?}");
        };
        let z: &Zeroizing<String> = password_hex;
        assert_eq!(z.as_str(), secret);
        let dbg = format!("{cmd:?}");
        assert!(!dbg.contains(&secret), "{dbg}");
        assert!(dbg.contains("redacted"), "{dbg}");
        assert_eq!(format!("{:?}", PolicyClientCmd::Load {}), "Load");
    }
}
