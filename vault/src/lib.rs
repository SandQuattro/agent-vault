//! Pentimento Agent Vault: a local secret broker that injects credentials into
//! allow-listed agent tool invocations without exposing them to the agent.
//!
//! This is the library root shared by the `pvault` CLI, the `pvaultd` daemon
//! and per-tool shims (dispatch is by `argv[0]` basename).
#![deny(unsafe_code)]
#[cfg(not(unix))]
compile_error!("pentimento-agent-vault supports only unix targets (Linux, macOS)");

pub mod approver {
    //! Remote approver protocol shared by the daemon and approver clients.
    pub mod engine;
    pub mod key;
    pub mod ndjson;
    pub mod wire;
}
pub mod audit;
pub mod cli;
pub mod commands {
    //! Subcommand implementations.
    pub mod agent;
    pub mod approve;
    pub mod approver;
    pub mod audit;
    pub mod backup;
    pub mod ctl;
    pub mod daemon;
    pub mod doctor;
    pub mod inbox;
    pub mod init;
    pub mod passwd;
    pub mod policy;
    pub mod policy_edit;
    pub mod restore;
    pub mod secret;
    pub mod shell_hook;
    pub mod shims;
    pub mod tool;
    pub mod uninstall;
    pub mod unlock;
    pub mod validation;
    pub mod watch;
}
pub mod ctl {
    //! macOS daemon control: the scoped control-session wire contracts,
    //! the `ctl-client` NDJSON protocol and its session client.
    pub mod client;
    pub mod ndjson;
    pub mod wire;
}
pub mod daemon;
pub mod fs_io;
pub mod ipc {
    //! Daemon IPC: framing and control messages.
    pub mod frame;
    pub mod proto;
}
pub mod paths;
pub mod policy {
    //! Signed policy, compiled-in presets and evaluation.
    pub mod edit;
    pub mod eval;
    pub mod presets;
    pub mod schema;
    pub mod sign;
    pub mod toml_lines;
}
pub mod policy_edit {
    //! Mac policy editor: shared JSON model, session wire contracts, the
    //! `policy-client` NDJSON protocol and its session client.
    pub mod client;
    pub mod model;
    pub mod ndjson;
    pub mod wire;
}
pub mod scrub;
pub mod shim;
#[allow(unsafe_code)]
pub mod sys;
pub mod tty;
pub mod vault {
    //! Vault body codec and on-disk container.
    pub mod backup;
    pub mod format;
    pub mod inbox;
    pub mod store;
}

use std::ffi::OsStr;
use std::fmt;
use std::path::Path;

use crate::paths::PvPaths;

/// How the multi-call binary was invoked, derived from the `argv[0]` basename.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invocation {
    /// `pvault` / `pentimento-agent-vault`: the operator CLI.
    Cli,
    /// `pvaultd`: the broker daemon.
    Daemon,
    /// Any other basename: a tool shim named after the brokered tool.
    Shim { tool: String },
}

/// Maps `argv[0]` to an [`Invocation`] using only its final path component.
///
/// `pvaultd` selects the daemon, `pvault` and `pentimento-agent-vault` select
/// the CLI, and every other basename (including non-UTF-8 names, converted
/// lossily) selects a shim for that tool name.
pub fn invocation_from_argv0(argv0: &OsStr) -> Invocation {
    let base = Path::new(argv0)
        .file_name()
        .unwrap_or(argv0)
        .to_string_lossy();
    match base.as_ref() {
        "pvaultd" => Invocation::Daemon,
        "pvault" | "pentimento-agent-vault" => Invocation::Cli,
        tool => Invocation::Shim {
            tool: tool.to_owned(),
        },
    }
}

/// Process entry point for every invocation of the multi-call binary.
///
/// Dispatches on the `argv[0]` basename (see [`invocation_from_argv0`]). CLI
/// exit codes: `0` success (and `--help` / `--version`), `1` a [`PvError`]
/// (printed as `pvault: <code>: <message>` on stderr), `2` a usage error.
pub fn run(args: Vec<std::ffi::OsString>) -> std::process::ExitCode {
    use std::process::ExitCode;

    match invocation_from_argv0(args.first().map(|s| s.as_os_str()).unwrap_or_default()) {
        Invocation::Cli => {
            let cli = match <cli::Cli as clap::Parser>::try_parse_from(&args) {
                Ok(cli) => cli,
                Err(err) => {
                    let _ = err.print();
                    return if err.exit_code() == 0 {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(2)
                    };
                }
            };
            if let cli::Command::Shim(a) = cli.command {
                return shim::run_shim(&a.tool, a.args);
            }
            if matches!(
                cli.command,
                cli::Command::Approver {
                    cmd: cli::ApproverCmd::PubkeyFromSeed
                }
            ) {
                // Needs no `HOME`, vault or daemon.
                return match commands::approver::run_pubkey_from_seed() {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(err) => {
                        eprintln!("pvault: {}: {}", err.code.as_str(), err.message);
                        ExitCode::from(1)
                    }
                };
            }
            if matches!(cli.command, cli::Command::PolicyCheck) {
                // Needs no `HOME`, vault, daemon or network.
                return match commands::policy_edit::run_check() {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(err) => {
                        eprintln!("pvault: {}: {}", err.code.as_str(), err.message);
                        ExitCode::from(1)
                    }
                };
            }
            if matches!(cli.command, cli::Command::ValidationRules) {
                // Needs no `HOME`, vault, daemon or network.
                return match commands::validation::run() {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(err) => {
                        eprintln!("pvault: {}: {}", err.code.as_str(), err.message);
                        ExitCode::from(1)
                    }
                };
            }
            if let cli::Command::PolicyClient(a) = &cli.command {
                // With `--ssh` it needs no local `HOME` or vault.
                if a.ssh.is_some() {
                    return commands::policy_edit::run_client(a, None);
                }
                return match PvPaths::resolve() {
                    Ok(paths) => commands::policy_edit::run_client(a, Some(&paths)),
                    Err(err) => {
                        eprintln!("pvault: {}: {}", err.code.as_str(), err.message);
                        ExitCode::from(1)
                    }
                };
            }
            if let cli::Command::CtlClient(a) = &cli.command {
                // With `--ssh` it needs no local `HOME` or vault.
                if a.ssh.is_some() {
                    return commands::ctl::run_client(a, None);
                }
                return match PvPaths::resolve() {
                    Ok(paths) => commands::ctl::run_client(a, Some(&paths)),
                    Err(err) => {
                        eprintln!("pvault: {}: {}", err.code.as_str(), err.message);
                        ExitCode::from(1)
                    }
                };
            }
            if let cli::Command::ApproverClient(a) = &cli.command {
                // With `--ssh` it needs no local `HOME` or vault.
                if a.ssh.is_some() {
                    return commands::approver::run_client(a, None);
                }
                return match PvPaths::resolve() {
                    Ok(paths) => commands::approver::run_client(a, Some(&paths)),
                    Err(err) => {
                        eprintln!("pvault: {}: {}", err.code.as_str(), err.message);
                        ExitCode::from(1)
                    }
                };
            }
            if matches!(cli.command, cli::Command::Doctor) {
                return match PvPaths::resolve().and_then(|paths| commands::doctor::run(&paths)) {
                    Ok(code) => code,
                    Err(err) => {
                        eprintln!("pvault: {}: {}", err.code.as_str(), err.message);
                        ExitCode::from(1)
                    }
                };
            }
            let result = PvPaths::resolve().and_then(|paths| match &cli.command {
                cli::Command::Init(a) => commands::init::run(&paths, a),
                cli::Command::Daemon(a) => commands::daemon::run(&paths, a),
                cli::Command::Unlock(a) => commands::unlock::run_unlock(&paths, a),
                cli::Command::Lock => commands::unlock::run_lock(&paths),
                cli::Command::Status => commands::unlock::run_status(&paths),
                cli::Command::Passwd(a) => commands::passwd::run(&paths, a),
                cli::Command::Secret { cmd } => commands::secret::run(&paths, cmd),
                cli::Command::Audit { cmd } => commands::audit::run(&paths, cmd),
                cli::Command::Policy { cmd } => commands::policy::run(&paths, cmd),
                cli::Command::Tool { cmd } => commands::tool::run(&paths, cmd),
                cli::Command::Shims {
                    cmd: cli::ShimsCmd::Sync(a),
                } => commands::shims::run(&paths, a),
                cli::Command::Pending => commands::approve::run_pending(&paths),
                cli::Command::Approve { id } => commands::approve::run_approve(&paths, id),
                cli::Command::Deny { id } => commands::approve::run_deny(&paths, id),
                cli::Command::Watch => commands::watch::run(&paths),
                cli::Command::Backup(a) => commands::backup::run_backup(&paths, a),
                cli::Command::BackupKeygen(a) => commands::backup::run_backup_keygen(&paths, a),
                cli::Command::Restore(a) => commands::restore::run(&paths, a),
                cli::Command::Inbox { cmd } => commands::inbox::run(&paths, cmd),
                cli::Command::Approver { cmd } => commands::approver::run(&paths, cmd),
                cli::Command::ApproverStdio => commands::approver::run_stdio(&paths),
                cli::Command::PolicyStdio => commands::policy_edit::run_stdio(&paths),
                cli::Command::CtlStdio(a) => commands::ctl::run_stdio(&paths, a.control_only),
                cli::Command::AgentEnv(a) => commands::agent::run_agent_env(&paths, a),
                cli::Command::AgentLaunch(a) => {
                    match commands::agent::run_agent_launch(&paths, a) {
                        Ok(never) => match never {},
                        Err(e) => Err(e),
                    }
                }
                cli::Command::ShellHook { cmd } => commands::shell_hook::run(&paths, cmd),
                cli::Command::Uninstall(a) => commands::uninstall::run(&paths, a),
                // Dispatched before path resolution above.
                cli::Command::Shim(_) => Err(PvError::new(ErrorCode::Usage, "shim not dispatched")),
                cli::Command::Doctor => {
                    Err(PvError::new(ErrorCode::Usage, "doctor not dispatched"))
                }
                cli::Command::ApproverClient(_) => Err(PvError::new(
                    ErrorCode::Usage,
                    "approver-client not dispatched",
                )),
                cli::Command::PolicyClient(_) => Err(PvError::new(
                    ErrorCode::Usage,
                    "policy-client not dispatched",
                )),
                cli::Command::CtlClient(_) => {
                    Err(PvError::new(ErrorCode::Usage, "ctl-client not dispatched"))
                }
                cli::Command::PolicyCheck => Err(PvError::new(
                    ErrorCode::Usage,
                    "policy-check not dispatched",
                )),
                cli::Command::ValidationRules => Err(PvError::new(
                    ErrorCode::Usage,
                    "validation-rules not dispatched",
                )),
            });
            match result {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("pvault: {}: {}", err.code.as_str(), err.message);
                    ExitCode::from(1)
                }
            }
        }
        Invocation::Daemon => match PvPaths::resolve().and_then(daemon::run_daemon) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("pvaultd: {}: {}", err.code.as_str(), err.message);
                ExitCode::from(1)
            }
        },
        Invocation::Shim { tool } => shim::run_shim(&tool, args.into_iter().skip(1).collect()),
    }
}

macro_rules! error_codes {
    ($($(#[$doc:meta])* $variant:ident => $wire:literal,)+) => {
        /// Stable machine-readable error codes. The serde wire form (snake_case)
        /// is identical to [`ErrorCode::as_str`].
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum ErrorCode {
            $($(#[$doc])* $variant,)+
        }

        impl ErrorCode {
            /// Every registered code, in declaration order.
            pub const ALL: &'static [ErrorCode] = &[$(ErrorCode::$variant,)+];

            /// The stable wire string for this code.
            pub fn as_str(&self) -> &'static str {
                match self {
                    $(ErrorCode::$variant => $wire,)+
                }
            }
        }
    };
}

error_codes! {
    // Agent deny codes.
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
    // Other spec codes.
    WrongPasswordOrTampered => "wrong_password_or_tampered",
    VaultChangedOnDisk => "vault_changed_on_disk",
    VaultFull => "vault_full",
    SecretExists => "secret_exists",
    AuthFailed => "auth_failed",
    RateLimited => "rate_limited",
    AdminSocketUntrusted => "admin_socket_untrusted",
    DaemonStaleBinary => "daemon_stale_binary",
    DaemonUnreachable => "daemon_unreachable",
    ProtocolViolation => "protocol_violation",
    PeerUidRejected => "peer_uid_rejected",
    ReservedForV2 => "reserved_for_v2",
    ForbiddenExecutable => "forbidden_executable",
    // Plan-defined codes.
    ProtocolError => "protocol_error",
    Usage => "usage",
    IoError => "io_error",
    CryptoError => "crypto_error",
    InvalidRequest => "invalid_request",
    VaultExists => "vault_exists",
    VaultNotFound => "vault_not_found",
    WeakPassword => "weak_password",
    InvalidSecretName => "invalid_secret_name",
    InvalidSecretValue => "invalid_secret_value",
    PolicyInvalid => "policy_invalid",
    ForbiddenEnv => "forbidden_env",
    ToolExists => "tool_exists",
    DaemonRunning => "daemon_running",
    NotATty => "not_a_tty",
    BundleInvalid => "bundle_invalid",
    InsufficientCapacity => "insufficient_capacity",
    InboxFull => "inbox_full",
    InboxEntryInvalid => "inbox_entry_invalid",
    InboxDigestMismatch => "inbox_digest_mismatch",
    ApprovalNotFound => "approval_not_found",
    PolicyConflict => "policy_conflict",
    KdfPinMismatch => "kdf_pin_mismatch",
}

impl ErrorCode {
    /// The agent-facing [`ipc::proto::DenyCode`] for the 22 deny codes, `None`
    /// for every other code.
    pub fn deny_code(&self) -> Option<ipc::proto::DenyCode> {
        use ipc::proto::DenyCode as D;
        Some(match self {
            ErrorCode::VaultLocked => D::VaultLocked,
            ErrorCode::ToolNotConfigured => D::ToolNotConfigured,
            ErrorCode::WorkspaceNotAllowed => D::WorkspaceNotAllowed,
            ErrorCode::CwdMismatch => D::CwdMismatch,
            ErrorCode::ArgDenied => D::ArgDenied,
            ErrorCode::PathTokenDenied => D::PathTokenDenied,
            ErrorCode::ShellMetaDenied => D::ShellMetaDenied,
            ErrorCode::PolicySignatureInvalid => D::PolicySignatureInvalid,
            ErrorCode::ManifestSignatureInvalid => D::ManifestSignatureInvalid,
            ErrorCode::ManifestMissing => D::ManifestMissing,
            ErrorCode::AmbiguousProjectManifest => D::AmbiguousProjectManifest,
            ErrorCode::PolicyRollback => D::PolicyRollback,
            ErrorCode::BinaryHashMismatch => D::BinaryHashMismatch,
            ErrorCode::ApprovalDenied => D::ApprovalDenied,
            ErrorCode::ApprovalTimeout => D::ApprovalTimeout,
            ErrorCode::ApprovalQueueFull => D::ApprovalQueueFull,
            ErrorCode::WorkspaceConfigChanged => D::WorkspaceConfigChanged,
            ErrorCode::AuditUnavailable => D::AuditUnavailable,
            ErrorCode::ModeUnsupported => D::ModeUnsupported,
            ErrorCode::TooManyExecs => D::TooManyExecs,
            ErrorCode::SecretMissing => D::SecretMissing,
            ErrorCode::SpawnFailed => D::SpawnFailed,
            _ => return None,
        })
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Crate error: a stable [`ErrorCode`] plus a human-readable, secret-free message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PvError {
    pub code: ErrorCode,
    pub message: String,
}

impl PvError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for PvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for PvError {}

impl From<std::io::Error> for PvError {
    fn from(e: std::io::Error) -> Self {
        Self::new(ErrorCode::IoError, e.to_string())
    }
}

impl From<pentimento_core::CoreError> for PvError {
    fn from(e: pentimento_core::CoreError) -> Self {
        Self::new(ErrorCode::CryptoError, e.to_string())
    }
}

pub type PvResult<T> = Result<T, PvError>;

/// Lowercase hex encoding.
pub fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    out
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Decodes exactly `2 * N` hex digits (either case) into `[u8; N]`.
///
/// Any other length or a non-hex character yields [`ErrorCode::InvalidRequest`].
pub fn hex_decode<const N: usize>(s: &str) -> PvResult<[u8; N]> {
    let bytes = s.as_bytes();
    if bytes.len() != N.saturating_mul(2) {
        return Err(PvError::new(
            ErrorCode::InvalidRequest,
            format!(
                "expected {} hex digits, got {}",
                N.saturating_mul(2),
                bytes.len()
            ),
        ));
    }
    let mut out = [0u8; N];
    let (pairs, _) = bytes.as_chunks::<2>();
    for (dst, &[hi, lo]) in out.iter_mut().zip(pairs) {
        match (hex_nibble(hi), hex_nibble(lo)) {
            (Some(hi), Some(lo)) => *dst = (hi << 4) | lo,
            _ => return Err(PvError::new(ErrorCode::InvalidRequest, "invalid hex digit")),
        }
    }
    Ok(out)
}

/// Current wall-clock time in whole seconds since the Unix epoch (0 if the
/// clock is before the epoch).
pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Fills an `N`-byte array from the OS CSPRNG.
pub fn random_array<const N: usize>() -> PvResult<[u8; N]> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out)
        .map_err(|e| PvError::new(ErrorCode::CryptoError, format!("OS RNG failure: {e}")))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::ffi::OsStr;

    #[test]
    fn invocation_maps_argv0_basenames() {
        let inv = |s: &str| invocation_from_argv0(OsStr::new(s));
        assert_eq!(inv("/x/pvaultd"), Invocation::Daemon);
        assert_eq!(inv("pvaultd"), Invocation::Daemon);
        assert_eq!(inv("pvault"), Invocation::Cli);
        assert_eq!(inv("pentimento-agent-vault"), Invocation::Cli);
        assert_eq!(inv("/usr/local/bin/pvault"), Invocation::Cli);
        assert_eq!(
            inv("gh"),
            Invocation::Shim {
                tool: "gh".to_owned()
            }
        );
        assert_eq!(
            inv("/home/me/.pvault/shims/wrangler"),
            Invocation::Shim {
                tool: "wrangler".to_owned()
            }
        );
    }

    #[test]
    fn error_code_wire_strings_round_trip() {
        assert_eq!(ErrorCode::ALL.len(), 58);
        let mut seen = HashSet::new();
        for code in ErrorCode::ALL {
            let json = serde_json::to_string(code).unwrap();
            assert_eq!(json, format!("\"{}\"", code.as_str()), "{code:?}");
            let back: ErrorCode = serde_json::from_str(&json).unwrap();
            assert_eq!(back, *code);
            assert!(seen.insert(code.as_str()), "duplicate wire string");
        }
        assert!(serde_json::from_str::<ErrorCode>("\"not_a_code\"").is_err());
    }

    #[test]
    fn pv_error_display_and_conversions() {
        let e = PvError::new(ErrorCode::VaultLocked, "unlock first");
        assert_eq!(e.to_string(), "vault_locked: unlock first");
        let io: PvError = std::io::Error::other("boom").into();
        assert_eq!(io.code, ErrorCode::IoError);
        let core: PvError = pentimento_core::CoreError::ImageDecode("x".into()).into();
        assert_eq!(core.code, ErrorCode::CryptoError);
    }

    #[test]
    fn hex_round_trip_and_rejects_bad_input() {
        let bytes = [0x00, 0x01, 0xab, 0xcd, 0xef, 0xff];
        let enc = hex_lower(&bytes);
        assert_eq!(enc, "0001abcdefff");
        assert_eq!(hex_decode::<6>(&enc).unwrap(), bytes);
        assert_eq!(hex_decode::<6>("0001ABCDEFFF").unwrap(), bytes);
        assert_eq!(hex_decode::<0>("").unwrap(), [0u8; 0]);
        // Odd length.
        assert!(hex_decode::<1>("a").is_err());
        assert!(hex_decode::<2>("abc").is_err());
        // Non-hex.
        assert!(hex_decode::<1>("zz").is_err());
        assert!(hex_decode::<1>("0g").is_err());
        // Multi-byte UTF-8 must not panic.
        assert!(hex_decode::<1>("é").is_err());
        // Wrong N.
        assert!(hex_decode::<5>(&enc).is_err());
        assert!(hex_decode::<7>(&enc).is_err());
        let err = hex_decode::<1>("x").unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidRequest);
    }

    #[test]
    fn random_array_is_not_constant() {
        let a: [u8; 32] = random_array().unwrap();
        let b: [u8; 32] = random_array().unwrap();
        assert_ne!(a, b);
        assert_ne!(a, [0u8; 32]);
    }

    #[test]
    fn now_unix_is_after_2024() {
        assert!(now_unix() > 1_700_000_000);
    }
}
