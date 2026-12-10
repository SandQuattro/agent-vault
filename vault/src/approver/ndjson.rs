//! NDJSON protocol of `pvault approver-client`: engine events on stdout and
//! commands on stdin, one compact JSON object per line.
//!
//! The golden file `vault/tests/fixtures/approver-client.ndjson` holds one
//! example of every event and command; the macOS app decodes the same file.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::ipc::proto::{ApprovalOutcome, ApprovalView};

/// `error` event when the first stdin line of `--init-seed-stdin` is not `init`.
pub const FIRST_COMMAND_MUST_BE_INIT: &str = "first command must be init";
/// `error` event for an `init` after the first line (it is ignored).
pub const INIT_ALREADY_RECEIVED: &str = "init already received";
/// `error` event for an unparsable stdin line (it is ignored).
pub const INVALID_COMMAND: &str = "invalid command";

/// One engine event (stdout line).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum EngineEvent {
    /// Connection state change.
    State(EngineState),
    /// Heartbeat `status_reply` while `ready`.
    Status {
        locked: bool,
        ttl_remaining_secs: Option<u64>,
        pending_approvals: u32,
    },
    /// Full set of pending approvals (replaces any earlier set).
    Snapshot { items: Vec<ApprovalView> },
    /// A new pending approval.
    Requested { approval: ApprovalView },
    /// An approval was resolved (by anyone) or expired.
    Resolved {
        id: String,
        outcome: ApprovalOutcome,
        /// Always serialized; `null` on timeout or cancel.
        resolved_by: Option<String>,
    },
    /// Outcome of an `approve` / `deny` command.
    Result {
        cmd: ResultCmd,
        id: String,
        ok: bool,
        /// An `ErrorCode` wire string or the engine-local `not_ready`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<String>,
    },
    /// A problem with the client's own input.
    Error { message: String },
}

/// Engine connection state (`{"event":"state","state":…}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum EngineState {
    Connecting,
    Locked,
    Ready {
        approver: ApproverInfo,
        ttl_remaining_secs: Option<u64>,
    },
    /// Transient or rate-limited wait (`reason: "rate_limited"`).
    Disconnected {
        reason: String,
        retry_in_secs: u64,
    },
    AuthFailed {
        reason: String,
        retry_in_secs: u64,
    },
}

/// The authenticated approver, as reported by `approver_auth_ok`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApproverInfo {
    pub name: String,
    pub fingerprint: String,
    pub notify_only: bool,
    /// Empty means every tool.
    pub tools: Vec<String>,
}

/// Which command a `result` answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultCmd {
    Approve,
    Deny,
}

/// One stdin command.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case", deny_unknown_fields)]
pub enum NdjsonCmd {
    /// `--init-seed-stdin` only, and only as the first line.
    Init {
        #[serde(
            deserialize_with = "deserialize_zeroizing",
            serialize_with = "serialize_zeroizing"
        )]
        seed_hex: Zeroizing<String>,
    },
    Approve {
        id: String,
    },
    Deny {
        id: String,
    },
    Reconnect,
}

impl std::fmt::Debug for NdjsonCmd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NdjsonCmd::Init { .. } => f
                .debug_struct("Init")
                .field("seed_hex", &"<redacted>")
                .finish(),
            NdjsonCmd::Approve { id } => f.debug_struct("Approve").field("id", id).finish(),
            NdjsonCmd::Deny { id } => f.debug_struct("Deny").field("id", id).finish(),
            NdjsonCmd::Reconnect => f.write_str("Reconnect"),
        }
    }
}

fn deserialize_zeroizing<'de, D: Deserializer<'de>>(d: D) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(d).map(Zeroizing::new)
}

fn serialize_zeroizing<S: Serializer>(v: &Zeroizing<String>, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(v.as_str())
}

/// Compact JSON for `ev` plus `\n`.
#[must_use]
pub fn event_line(ev: &EngineEvent) -> String {
    // Serializing these plain data types cannot fail.
    let mut line = serde_json::to_string(ev).unwrap_or_else(|_| {
        String::from("{\"event\":\"error\",\"message\":\"event encode failed\"}")
    });
    line.push('\n');
    line
}

/// Parses one stdin line (a trailing `\n` / `\r\n` is ignored). Anything
/// unparsable is `Err(EngineEvent::Error { message: "invalid command" })`.
// The error is the ready-to-print `error` event (spec contract).
#[allow(clippy::result_large_err)]
pub fn parse_command(line: &str) -> Result<NdjsonCmd, EngineEvent> {
    let line = line.trim_end_matches(['\n', '\r']);
    serde_json::from_str(line).map_err(|_| EngineEvent::Error {
        message: INVALID_COMMAND.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    const FIXTURE: &str = include_str!("../../tests/fixtures/approver-client.ndjson");

    fn fixture_lines() -> Vec<&'static str> {
        FIXTURE.lines().collect()
    }

    fn is_event(line: &str) -> bool {
        line.starts_with("{\"event\":")
    }

    fn event_tags(ev: &EngineEvent) -> (&'static str, Option<&'static str>) {
        match ev {
            EngineEvent::State(st) => (
                "state",
                Some(match st {
                    EngineState::Connecting => "connecting",
                    EngineState::Locked => "locked",
                    EngineState::Ready { .. } => "ready",
                    EngineState::Disconnected { .. } => "disconnected",
                    EngineState::AuthFailed { .. } => "auth_failed",
                }),
            ),
            EngineEvent::Status { .. } => ("status", None),
            EngineEvent::Snapshot { .. } => ("snapshot", None),
            EngineEvent::Requested { .. } => ("requested", None),
            EngineEvent::Resolved { .. } => ("resolved", None),
            EngineEvent::Result { .. } => ("result", None),
            EngineEvent::Error { .. } => ("error", None),
        }
    }

    fn cmd_tag(cmd: &NdjsonCmd) -> &'static str {
        match cmd {
            NdjsonCmd::Init { .. } => "init",
            NdjsonCmd::Approve { .. } => "approve",
            NdjsonCmd::Deny { .. } => "deny",
            NdjsonCmd::Reconnect => "reconnect",
        }
    }

    #[test]
    fn golden_lines_round_trip_byte_for_byte() {
        let lines = fixture_lines();
        assert_eq!(lines.len(), 17);
        assert!(FIXTURE.ends_with('\n'));
        for line in lines {
            if is_event(line) {
                let ev: EngineEvent =
                    serde_json::from_str(line).unwrap_or_else(|e| panic!("{e}: {line}"));
                assert_eq!(event_line(&ev), format!("{line}\n"));
            } else {
                let cmd = parse_command(line).unwrap_or_else(|e| panic!("{e:?}: {line}"));
                assert_eq!(serde_json::to_string(&cmd).unwrap(), line);
                // A trailing newline (as read from stdin) parses the same.
                assert_eq!(parse_command(&format!("{line}\n")).unwrap(), cmd);
            }
        }
    }

    #[test]
    fn fixture_covers_every_variant() {
        let mut events = BTreeSet::new();
        let mut states = BTreeSet::new();
        let mut cmds = BTreeSet::new();
        for line in fixture_lines() {
            if is_event(line) {
                let ev: EngineEvent = serde_json::from_str(line).unwrap();
                let (event, state) = event_tags(&ev);
                events.insert(event);
                states.extend(state);
            } else {
                cmds.insert(cmd_tag(&parse_command(line).unwrap()));
            }
        }
        let set = |items: &[&'static str]| items.iter().copied().collect::<BTreeSet<_>>();
        assert_eq!(
            events,
            set(&[
                "state",
                "status",
                "snapshot",
                "requested",
                "resolved",
                "result",
                "error"
            ])
        );
        assert_eq!(
            states,
            set(&[
                "connecting",
                "locked",
                "ready",
                "disconnected",
                "auth_failed"
            ])
        );
        assert_eq!(cmds, set(&["init", "approve", "deny", "reconnect"]));
    }

    #[test]
    fn unknown_command_is_invalid_command() {
        for bad in [
            r#"{"cmd":"lock"}"#,
            "not json",
            r#"{"cmd":"approve"}"#,
            r#"{"cmd":"approve","id":"K7Q2M9XD","extra":1}"#,
            r#"{"event":"error","message":"x"}"#,
            "",
        ] {
            assert_eq!(
                parse_command(bad).unwrap_err(),
                EngineEvent::Error {
                    message: INVALID_COMMAND.to_owned()
                },
                "{bad}"
            );
        }
        assert_eq!(INVALID_COMMAND, "invalid command");
        assert_eq!(FIRST_COMMAND_MUST_BE_INIT, "first command must be init");
        assert_eq!(INIT_ALREADY_RECEIVED, "init already received");
        assert_eq!(
            event_line(&EngineEvent::Error {
                message: INVALID_COMMAND.to_owned()
            }),
            "{\"event\":\"error\",\"message\":\"invalid command\"}\n"
        );
    }

    #[test]
    fn init_seed_hex_parses_into_zeroizing() {
        let hex = "ab".repeat(32);
        let cmd = parse_command(&format!("{{\"cmd\":\"init\",\"seed_hex\":\"{hex}\"}}")).unwrap();
        let NdjsonCmd::Init { seed_hex } = &cmd else {
            panic!("expected init, got {cmd:?}");
        };
        let z: &Zeroizing<String> = seed_hex;
        assert_eq!(z.as_str(), hex);
        // Debug output never shows the seed.
        let dbg = format!("{cmd:?}");
        assert!(!dbg.contains(&hex), "{dbg}");
        assert!(dbg.contains("redacted"), "{dbg}");
    }
}
