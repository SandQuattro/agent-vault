//! `pvault` command-line interface definition (clap derive).

use std::path::PathBuf;

use crate::ctl::wire::EkPin;
use crate::policy::presets::PresetName;
use crate::policy::schema::HomeMode;
use crate::policy_edit::wire::KdfPin;
use crate::vault::backup::RestoreKdf;
use crate::vault::format::KdfId;

/// Top-level `pvault` CLI.
#[derive(Debug, clap::Parser)]
#[command(name = "pvault", version)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

/// `pvault` subcommands.
// Parsed once per process; the locked interface keeps `ToolAddArgs` unboxed.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, clap::Subcommand)]
pub enum Command {
    /// Create a new vault (`vault.pv`, `vault.pub`, `signer.ppk`) and the
    /// `bin/pvault` / `bin/pvaultd` symlinks.
    Init(InitArgs),
    /// Run the broker daemon in the foreground, or stop a running one.
    Daemon(DaemonArgs),
    /// Unlock the vault in the daemon (auto-starting it), or extend the
    /// session TTL if already unlocked.
    Unlock(UnlockArgs),
    /// Lock the vault (zeroizes the daemon's keys).
    Lock,
    /// Show daemon and vault state.
    Status,
    /// Change the vault password (and optionally the KDF profile).
    Passwd(PasswdArgs),
    /// Manage secrets.
    Secret {
        #[command(subcommand)]
        cmd: SecretCmd,
    },
    /// Verify or show the tamper-evident audit log.
    Audit {
        #[command(subcommand)]
        cmd: AuditCmd,
    },
    /// Sign, verify or show the global policy or a project manifest.
    Policy {
        #[command(subcommand)]
        cmd: PolicyCmd,
    },
    /// Add, remove, list or re-pin tools in the signed global policy.
    Tool {
        #[command(subcommand)]
        cmd: ToolCmd,
    },
    /// Run a brokered tool through the daemon (what a `shims/<tool>` link
    /// does): `pvault shim <tool> -- <args>...`.
    Shim(ShimArgs),
    /// Manage the `shims/<tool>` symlinks to this binary.
    Shims {
        #[command(subcommand)]
        cmd: ShimsCmd,
    },
    /// Print shell code that puts the shims first on `PATH` and sets
    /// `PVAULT_AGENT_SOCKET` (`eval "$(pvault agent-env)"`).
    AgentEnv(AgentEnvArgs),
    /// Exec an agent harness with token env vars stripped, the shims first on
    /// `PATH` and `PVAULT_AGENT_SOCKET` set: `pvault agent-launch -- <cmd>...`.
    AgentLaunch(AgentLaunchArgs),
    /// List the pending exec approvals.
    Pending,
    /// Approve a pending exec approval.
    Approve {
        /// Approval ID (as shown by `pvault pending` / `pvault watch`).
        id: String,
    },
    /// Deny a pending exec approval.
    Deny {
        /// Approval ID (as shown by `pvault pending` / `pvault watch`).
        id: String,
    },
    /// Interactively follow and resolve approvals as they arrive.
    Watch,
    /// Seal `vault.pv`, `vault.pub`, `signer.ppk` and the signed policy into
    /// stego PNG cover image(s): one password cover, M-of-N Shamir covers
    /// (`--threshold`) or one ML-KEM recipient cover (`--recipient`).
    Backup(BackupArgs),
    /// Restore a stego backup into `$PVAULT_HOME` (the daemon must be stopped).
    Restore(RestoreArgs),
    /// Generate an ML-KEM-1024 backup recipient keypair:
    /// `<PREFIX>.pub` (0644) and passphrase-encrypted `<PREFIX>.pdk` (0600).
    BackupKeygen(BackupKeygenArgs),
    /// Sealed inbox: write-only delivery to `vault.pub` (`seal`, no password
    /// or daemon) and explicit, digest-bound import (`list|accept|reject`).
    Inbox {
        #[command(subcommand)]
        cmd: InboxCmd,
    },
    /// Audit the local setup (file modes, daemon binary, shims, tool pins,
    /// KDF, signer, manifests, audit generations, approvers). Exits 1 on any
    /// failure.
    Doctor,
    /// Manage remote approver keys and the `[[approvers]]` of the signed
    /// global policy.
    Approver {
        #[command(subcommand)]
        cmd: ApproverCmd,
    },
    /// Relay whole control frames between stdin/stdout and `approver.sock`
    /// (the remote end of `approver-client --ssh`).
    ApproverStdio,
    /// Run the approver engine: NDJSON events on stdout, commands on stdin
    /// (used by the macOS menu bar app and for scripting).
    ApproverClient(ApproverClientArgs),
    /// Relay whole control frames between stdin/stdout and admin.sock for a
    /// scoped policy-edit session (the remote end of policy-client --ssh).
    PolicyStdio,
    /// Relay a vault-control session between stdin/stdout and admin.sock
    /// (used over SSH by the Mac app).
    CtlStdio(CtlStdioArgs),
    /// Control the vault (status, lock, unlock, TTL, audit) over NDJSON on
    /// stdin/stdout (used by the macOS app).
    CtlClient(CtlClientArgs),
    /// Edit policy rules over a MAC-protected policy-edit session: NDJSON
    /// commands on stdin, events on stdout (used by the macOS Rules window).
    PolicyClient(PolicyClientArgs),
    /// Evaluate one tool's effective rules and an optional argv offline
    /// (JSON on stdin; advisory).
    PolicyCheck,
    /// Manage the idempotent `PATH` hook for `$PVAULT_HOME/bin` in shell
    /// profiles (`install`, `remove`, `status`).
    ShellHook {
        #[command(subcommand)]
        cmd: ShellHookCmd,
    },
    /// Stop `pvaultd`, remove shell hooks, managed shims/bin symlinks and
    /// runtime sockets (preserves vault data unless `--purge-vault` is set).
    Uninstall(UninstallArgs),
    /// Print canonical validation limits and forbidden env patterns as JSON
    /// (offline; no vault, daemon, or HOME needed).
    ValidationRules,
}

/// `pvault shell-hook` subcommands.
#[derive(Debug, clap::Subcommand)]
pub enum ShellHookCmd {
    /// Install or update the `# >>> pvault >>>` PATH block in shell profiles.
    Install {
        /// Modify only this specific profile file instead of auto-detected ones.
        #[arg(long, value_name = "PATH")]
        profile: Option<PathBuf>,
    },
    /// Remove the `# >>> pvault >>>` PATH block from shell profiles.
    Remove {
        /// Clean only this specific profile file instead of scanning all standard profiles.
        #[arg(long, value_name = "PATH")]
        profile: Option<PathBuf>,
    },
    /// Show which shell profiles have the `pvault` PATH hook installed.
    Status {
        /// Inspect only this specific profile file.
        #[arg(long, value_name = "PATH")]
        profile: Option<PathBuf>,
    },
}

/// Arguments for `pvault uninstall`.
#[derive(Debug, clap::Args)]
pub struct UninstallArgs {
    /// Also delete `vault.pv`, `vault.pub`, `signer.ppk`, `policy.toml`,
    /// `policy.toml.sig`, `audit.log*` and sealed `inbox/*.pvin` files.
    #[arg(long)]
    pub purge_vault: bool,
    /// Skip the interactive `/dev/tty` confirmation prompt for `--purge-vault`.
    #[arg(long, requires = "purge_vault")]
    pub yes: bool,
}

/// Arguments for `pvault policy-client`.
#[derive(Debug, clap::Args)]
pub struct PolicyClientArgs {
    /// Reach the daemon through `ssh <TARGET> <REMOTE_BIN> policy-stdio`
    /// instead of the local `admin.sock`.
    #[arg(long, value_name = "TARGET")]
    pub ssh: Option<String>,
    /// `pvault` on the SSH host (default `pvault`).
    #[arg(long, requires = "ssh", value_name = "PATH")]
    pub remote_bin: Option<String>,
    /// Expected vault KDF parameters (`<32 lowercase hex salt>:<kdf id>`),
    /// checked before any key derivation.
    #[arg(long, value_name = "SALT_HEX:KDF_ID", value_parser = parse_kdf_pin_arg)]
    pub kdf_pin: Option<KdfPin>,
}

/// Arguments for `pvault ctl-stdio`.
#[derive(Debug, clap::Args)]
pub struct CtlStdioArgs {
    /// Relay `Control` frames only (never `RootKey`), accepting a daemon
    /// that runs a different `pvault` binary (for status, lock, and
    /// `inbox_drop`).
    #[arg(long)]
    pub control_only: bool,
}

/// Arguments for `pvault ctl-client`.
#[derive(Debug, clap::Args)]
pub struct CtlClientArgs {
    /// Reach the daemon through `ssh <TARGET> <REMOTE_BIN> ctl-stdio`
    /// instead of the local `admin.sock`.
    #[arg(long, value_name = "TARGET")]
    pub ssh: Option<String>,
    /// `pvault` on the SSH host (default `pvault`).
    #[arg(long, requires = "ssh", value_name = "PATH")]
    pub remote_bin: Option<String>,
    /// Expected vault KDF parameters (`<32 lowercase hex salt>:<kdf id>`),
    /// checked before any key derivation.
    #[arg(long, value_name = "SALT_HEX:KDF_ID", value_parser = parse_kdf_pin_arg)]
    pub kdf_pin: Option<KdfPin>,
    /// Expected vault ML-KEM-1024 encapsulation key fingerprint
    /// (`<32 lowercase hex>`), checked against `secret_list` and required for
    /// locked `inbox_drop`.
    #[arg(long, value_name = "EK_FP_HEX", value_parser = parse_ek_pin_arg)]
    pub ek_pin: Option<EkPin>,
}

/// Parses `--kdf-pin` (see [`crate::policy_edit::wire::parse_kdf_pin`]).
pub fn parse_kdf_pin_arg(s: &str) -> Result<KdfPin, String> {
    crate::policy_edit::wire::parse_kdf_pin(s).map_err(|e| e.message)
}

/// Parses `--ek-pin` (see [`crate::ctl::wire::parse_ek_pin`]).
pub fn parse_ek_pin_arg(s: &str) -> Result<EkPin, String> {
    crate::ctl::wire::parse_ek_pin(s).map_err(|e| e.message)
}

/// Arguments for `pvault approver-client`.
#[derive(Debug, clap::Args)]
pub struct ApproverClientArgs {
    /// Approver name (`^[a-z0-9][a-z0-9_-]{0,63}$`).
    #[arg(long)]
    pub name: String,
    /// Reach the daemon through `ssh <TARGET> <REMOTE_BIN> approver-stdio`
    /// instead of the local `approver.sock`.
    #[arg(long, value_name = "TARGET")]
    pub ssh: Option<String>,
    /// `pvault` on the SSH host (default `pvault`).
    #[arg(long, requires = "ssh", value_name = "PATH")]
    pub remote_bin: Option<String>,
    /// Approver key file (`.seed` or `.psk`).
    #[arg(
        long,
        conflicts_with = "init_seed_stdin",
        required_unless_present = "init_seed_stdin",
        value_name = "PATH"
    )]
    pub key: Option<PathBuf>,
    /// File holding the `.psk` password.
    // `conflicts_with` too: clap drops `requires` when the required `--key`
    // itself conflicts with a present `--init-seed-stdin`.
    #[arg(
        long,
        requires = "key",
        conflicts_with = "init_seed_stdin",
        value_name = "PATH"
    )]
    pub key_password_file: Option<PathBuf>,
    /// Read the key as the first stdin line:
    /// `{"cmd":"init","seed_hex":"<64 lowercase hex>"}`.
    #[arg(long)]
    pub init_seed_stdin: bool,
}

/// `pvault approver` subcommands.
#[derive(Debug, clap::Subcommand)]
pub enum ApproverCmd {
    /// Generate an ML-DSA-87 approver key: `<PREFIX>.ppk` (0644) and the
    /// password-encrypted `<PREFIX>.psk` (0600), or `<PREFIX>.seed` (0600)
    /// with `--no-password`.
    Keygen(ApproverKeygenArgs),
    /// Read 64 lowercase hex seed characters from stdin; print the `.ppk`
    /// on stdout and its fingerprint on stderr (no vault or daemon needed).
    PubkeyFromSeed,
    /// Add an `[[approvers]]` entry to `policy.toml`, then sign it.
    Add(ApproverAddArgs),
    /// List the approvers of the verified global policy.
    List,
    /// Remove an approver's `[[approvers]]` table, then sign the policy.
    Rm(ApproverRmArgs),
}

/// Arguments for `pvault approver add`.
#[derive(Debug, clap::Args)]
pub struct ApproverAddArgs {
    /// Approver name (`^[a-z0-9][a-z0-9_-]{0,63}$`).
    pub name: String,
    /// The approver's ML-DSA-87 `.ppk` file, or `-` for stdin.
    #[arg(long, value_name = "PATH|-")]
    pub pubkey: String,
    /// The approver may list and watch approvals but never resolve them.
    #[arg(long)]
    pub notify_only: bool,
    /// Comma-separated tools this approver is limited to (default: all).
    #[arg(long, value_delimiter = ',')]
    pub tools: Vec<String>,
    /// Use an unsigned / tampered on-disk `policy.toml` as the base.
    #[arg(long)]
    pub rebase_unsigned: bool,
}

/// Arguments for `pvault approver rm`.
#[derive(Debug, clap::Args)]
pub struct ApproverRmArgs {
    /// Approver name.
    pub name: String,
    /// Use an unsigned / tampered on-disk `policy.toml` as the base.
    #[arg(long)]
    pub rebase_unsigned: bool,
}

/// Arguments for `pvault approver keygen`.
#[derive(Debug, clap::Args)]
pub struct ApproverKeygenArgs {
    /// Output prefix: writes `<PREFIX>.ppk` and `<PREFIX>.psk` (or `.seed`).
    #[arg(long)]
    pub out: PathBuf,
    /// Write an unencrypted `<PREFIX>.seed` instead of a `.psk`.
    #[arg(long, conflicts_with_all = ["password_stdin", "kdf", "weak_password"])]
    pub no_password: bool,
    /// Argon2id profile protecting the `.psk`: `vault` or `paranoid`.
    #[arg(long, default_value = "vault", value_parser = parse_kdf)]
    pub kdf: KdfId,
    /// Accept a key password below the strength policy.
    #[arg(long)]
    pub weak_password: bool,
    /// Read the key password as a single line from stdin.
    #[arg(long)]
    pub password_stdin: bool,
}

/// `pvault inbox` subcommands.
#[derive(Debug, clap::Subcommand)]
pub enum InboxCmd {
    /// Seal a secret to a `vault.pub` (no password or daemon needed).
    Seal(InboxSealArgs),
    /// List inbox entries (metadata only).
    List,
    /// Import inbox entries after confirmation on `/dev/tty`.
    Accept {
        /// Inbox entry id (16 hex digits, as shown by `pvault inbox list`).
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        id: Option<String>,
        /// Accept every new entry (collisions only with `--overwrite`).
        #[arg(long)]
        all: bool,
        /// Allow replacing existing secrets of the same name.
        #[arg(long)]
        overwrite: bool,
    },
    /// Delete an inbox entry without importing it.
    Reject {
        /// Inbox entry id (16 hex digits).
        id: String,
    },
}

/// Arguments for `pvault inbox seal`.
#[derive(Debug, clap::Args)]
pub struct InboxSealArgs {
    /// The recipient `vault.pub`.
    #[arg(long)]
    pub pubkey: PathBuf,
    /// Secret name.
    #[arg(long)]
    pub name: String,
    /// Read the value from stdin instead of `/dev/tty`.
    #[arg(long)]
    pub stdin: bool,
    /// Write the sealed entry here instead of `$PVAULT_HOME/inbox/`
    /// (never overwrites).
    #[arg(long)]
    pub out: Option<PathBuf>,
}

/// Arguments for `pvault backup`.
#[derive(Debug, clap::Args)]
pub struct BackupArgs {
    /// Hide the backup in PNG cover image(s) (required; the only format).
    #[arg(long, required = true)]
    pub stego: bool,
    /// Cover PNG (repeatable; one per Shamir share).
    #[arg(long = "cover", required = true)]
    pub covers: Vec<PathBuf>,
    /// Shamir threshold M (M-of-N, N = number of covers).
    #[arg(long)]
    pub threshold: Option<u8>,
    /// Armored ML-KEM-1024 recipient public key (`.pub`); no password.
    #[arg(long, conflicts_with_all = ["threshold"])]
    pub recipient: Option<PathBuf>,
    /// Directory for the output PNGs (`pv-<hex>-<n>.png`, mode 0600).
    #[arg(long)]
    pub out_dir: PathBuf,
    /// Argon2id profile for password / Shamir backups: `vault` or `paranoid`.
    #[arg(long, default_value = "vault", value_parser = parse_kdf)]
    pub kdf: KdfId,
    /// Accept a backup password below the strength policy.
    #[arg(long)]
    pub weak_password: bool,
    /// Read the backup password as a single line from stdin.
    #[arg(long)]
    pub password_stdin: bool,
}

/// Arguments for `pvault restore`.
#[derive(Debug, clap::Args)]
pub struct RestoreArgs {
    /// Restore from stego PNG image(s) (required; the only format).
    #[arg(long, required = true)]
    pub stego: bool,
    /// Stego PNG(s): one password / recipient image, or M Shamir shares.
    #[arg(required = true)]
    pub images: Vec<PathBuf>,
    /// ML-KEM-1024 secret keyfile (`.pdk`) for a recipient backup.
    #[arg(long)]
    pub key: Option<PathBuf>,
    /// Argon2id profile: `auto` (default), `vault` or `paranoid`.
    #[arg(long, default_value = "auto", value_parser = parse_restore_kdf)]
    pub kdf: RestoreKdf,
    /// Read the backup (or `.pdk`) password as a single line from stdin.
    #[arg(long)]
    pub password_stdin: bool,
    /// Overwrite existing vault files.
    #[arg(long)]
    pub force: bool,
}

/// Arguments for `pvault backup-keygen`.
#[derive(Debug, clap::Args)]
pub struct BackupKeygenArgs {
    /// Output prefix: writes `<PREFIX>.pub` and `<PREFIX>.pdk`.
    #[arg(long)]
    pub out: PathBuf,
    /// Argon2id profile protecting the `.pdk`: `vault` or `paranoid`.
    #[arg(long, default_value = "vault", value_parser = parse_kdf)]
    pub kdf: KdfId,
    /// Accept a passphrase below the strength policy.
    #[arg(long)]
    pub weak_password: bool,
    /// Read the passphrase as a single line from stdin.
    #[arg(long)]
    pub password_stdin: bool,
}

/// Parses `auto`, `vault`, `paranoid`, and (only under
/// `#[cfg(any(test, feature = "insecure-test-kdf"))]`) `fast-test`.
pub fn parse_restore_kdf(s: &str) -> Result<RestoreKdf, String> {
    RestoreKdf::parse_name(s).map_err(|e| e.message)
}

/// `pvault shims` subcommands.
#[derive(Debug, clap::Subcommand)]
pub enum ShimsCmd {
    /// Create missing and remove stale shim symlinks.
    Sync(ShimsSyncArgs),
}

/// Arguments for `pvault shims sync`.
#[derive(Debug, clap::Args)]
pub struct ShimsSyncArgs {
    /// Shims directory (default `$PVAULT_HOME/shims`).
    #[arg(long)]
    pub dir: Option<PathBuf>,
    /// Comma-separated tool names (default: the `[tools.*]` of `policy.toml`).
    #[arg(long, value_delimiter = ',')]
    pub tools: Vec<String>,
}

/// Arguments for `pvault agent-env`.
#[derive(Debug, clap::Args)]
pub struct AgentEnvArgs {
    /// Shell syntax: `bash`, `zsh` or `fish`.
    #[arg(long, default_value = "bash")]
    pub shell: String,
    /// Named agent socket (`run/sockets/<name>/agent.sock`) instead of the
    /// default `run/agent.sock`.
    #[arg(long)]
    pub socket: Option<String>,
}

/// Arguments for `pvault agent-launch`.
#[derive(Debug, clap::Args)]
pub struct AgentLaunchArgs {
    /// Named agent socket instead of the default `run/agent.sock`.
    #[arg(long)]
    pub socket: Option<String>,
    /// The harness command and its arguments (after `--`).
    #[arg(last = true, required = true)]
    pub harness: Vec<std::ffi::OsString>,
}

/// Arguments for `pvault shim`.
#[derive(Debug, clap::Args)]
pub struct ShimArgs {
    /// Name of the brokered tool.
    pub tool: String,
    /// Arguments passed to the tool (after `--`).
    #[arg(last = true, allow_hyphen_values = true)]
    pub args: Vec<std::ffi::OsString>,
}

/// `pvault tool` subcommands.
// Parsed once per process; the locked interface keeps `ToolAddArgs` unboxed.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, clap::Subcommand)]
pub enum ToolCmd {
    /// Pin a tool binary and add its rules to `policy.toml`, then sign it.
    Add(ToolAddArgs),
    /// Remove a tool's tables from `policy.toml`, then sign it.
    Rm {
        name: String,
        /// Use an unsigned / tampered on-disk `policy.toml` as the base.
        #[arg(long)]
        rebase_unsigned: bool,
    },
    /// List the tools of the verified global policy.
    List,
    /// Recompute a tool's pinned `sha256` (and `interpreter_sha256`), then sign.
    Rehash {
        name: String,
        /// Use an unsigned / tampered on-disk `policy.toml` as the base.
        #[arg(long)]
        rebase_unsigned: bool,
    },
}

/// Arguments for `pvault tool add` (every flag of spec "CLI UX").
#[derive(Debug, clap::Args)]
pub struct ToolAddArgs {
    /// Tool name (`^[a-z0-9][a-z0-9._-]{0,63}$`).
    pub name: String,
    /// Path of the tool binary (canonicalized and hash-pinned).
    #[arg(long)]
    pub exec: PathBuf,
    /// Optional pinned interpreter for script tools.
    #[arg(long)]
    pub interpreter: Option<PathBuf>,
    /// Built-in rule set: gh, wrangler, aws, psql or stripe.
    #[arg(long, value_parser = parse_preset)]
    pub preset: Option<PresetName>,
    /// Child `HOME`: `isolated` (default) or `inherit`.
    #[arg(long, default_value = "isolated", value_parser = parse_home)]
    pub home: HomeMode,
    /// Forward the agent's stdin to the tool (the default).
    #[arg(long, conflicts_with = "no_stdin")]
    pub stdin: bool,
    /// Do not forward stdin.
    #[arg(long)]
    pub no_stdin: bool,
    /// Extra client env name allowed through (repeatable).
    #[arg(long = "pass-env", value_name = "VAR")]
    pub pass_env: Vec<String>,
    /// `VAR=secret:S` or `VAR=literal:V` (repeatable).
    #[arg(long, value_name = "VAR=secret:S|literal:V")]
    pub env: Vec<String>,
    /// Allowed command prefix, e.g. `"pr list"` (repeatable).
    #[arg(long, value_name = "PREFIX", allow_hyphen_values = true)]
    pub allow: Vec<String>,
    /// Option valid only as the sole argument (repeatable).
    #[arg(long = "sole-opt", value_name = "OPT", allow_hyphen_values = true)]
    pub sole_opt: Vec<String>,
    /// Leading option for option-led tools (repeatable).
    #[arg(long = "leading-opt", value_name = "OPT", allow_hyphen_values = true)]
    pub leading_opt: Vec<String>,
    /// Denied command prefix (repeatable).
    #[arg(long, value_name = "PREFIX", allow_hyphen_values = true)]
    pub deny: Vec<String>,
    /// Denied option (repeatable).
    #[arg(long = "deny-opt", value_name = "OPT", allow_hyphen_values = true)]
    pub deny_opt: Vec<String>,
    /// Denied token glob (repeatable).
    #[arg(long = "deny-token", value_name = "GLOB", allow_hyphen_values = true)]
    pub deny_token: Vec<String>,
    /// Command prefix requiring approval (repeatable).
    #[arg(long = "approve-on", value_name = "PREFIX", allow_hyphen_values = true)]
    pub approve_on: Vec<String>,
    /// Token glob requiring approval (repeatable).
    #[arg(
        long = "approve-on-token",
        value_name = "GLOB",
        allow_hyphen_values = true
    )]
    pub approve_on_token: Vec<String>,
    /// Case-insensitive token glob requiring approval (repeatable).
    #[arg(
        long = "approve-on-token-ci",
        value_name = "GLOB",
        allow_hyphen_values = true
    )]
    pub approve_on_token_ci: Vec<String>,
    /// Require approval for every invocation.
    #[arg(long)]
    pub approve_all: bool,
    /// Workspace glob the tool is restricted to (repeatable).
    #[arg(long, value_name = "GLOB")]
    pub workspace: Vec<String>,
    /// Use an unsigned / tampered on-disk `policy.toml` as the base.
    #[arg(long)]
    pub rebase_unsigned: bool,
}

/// Parses an exact lowercase preset name.
pub fn parse_preset(s: &str) -> Result<PresetName, String> {
    PresetName::parse(s)
        .ok_or_else(|| format!("unknown preset '{s}' (gh|wrangler|aws|psql|stripe)"))
}

/// Parses `isolated` or `inherit`.
pub fn parse_home(s: &str) -> Result<HomeMode, String> {
    match s {
        "isolated" => Ok(HomeMode::Isolated),
        "inherit" => Ok(HomeMode::Inherit),
        _ => Err(format!("unknown home mode '{s}' (isolated|inherit)")),
    }
}

/// `pvault policy` subcommands.
#[derive(Debug, clap::Subcommand)]
pub enum PolicyCmd {
    /// Review and sign `policy.toml` (or `DIR/.pvault.toml` with `--project`).
    Sign {
        #[arg(long)]
        project: Option<PathBuf>,
    },
    /// Verify the signed policy (exit 1 with its error code on failure).
    Verify {
        #[arg(long)]
        project: Option<PathBuf>,
    },
    /// Print the semantic summary of the verified policy.
    Show {
        #[arg(long)]
        project: Option<PathBuf>,
    },
    /// Forget a registered project (allows deleting its `.pvault.toml`).
    Unpin {
        #[arg(long)]
        project: PathBuf,
    },
}

/// `pvault audit` subcommands.
#[derive(Debug, clap::Subcommand)]
pub enum AuditCmd {
    /// Verify the MAC chain and checkpoint signatures (exit 1 on failure).
    Verify,
    /// Print the last N audit lines, oldest first.
    Tail {
        #[arg(short = 'n', default_value_t = 50)]
        n: usize,
    },
}

/// Arguments for `pvault unlock`.
#[derive(Debug, clap::Args)]
pub struct UnlockArgs {
    /// Session lifetime: `<n>s`, `<n>m` or `<n>h`.
    #[arg(long, default_value = "8h", value_parser = crate::commands::unlock::parse_ttl)]
    pub ttl: u64,
    /// Read the password as a single line from stdin instead of the TTY.
    #[arg(long)]
    pub password_stdin: bool,
}

/// Arguments for `pvault passwd`.
#[derive(Debug, clap::Args)]
pub struct PasswdArgs {
    /// New Argon2id profile (default: keep the current one).
    #[arg(long, value_parser = parse_kdf)]
    pub kdf: Option<KdfId>,
    /// Accept a new password below the strength policy (recorded in the vault).
    #[arg(long)]
    pub weak_password: bool,
    /// Read only the new password from stdin (current one from the TTY).
    #[arg(long, conflicts_with = "password_stdin")]
    pub new_password_stdin: bool,
    /// Read `current\nnew\n` from stdin instead of the TTY.
    #[arg(long)]
    pub password_stdin: bool,
}

/// `pvault secret` subcommands.
#[derive(Debug, clap::Subcommand)]
pub enum SecretCmd {
    /// Add a new secret (value from the TTY, or stdin with `--stdin`).
    Set {
        name: String,
        #[arg(long)]
        stdin: bool,
    },
    /// Replace an existing secret's value.
    Rotate {
        name: String,
        #[arg(long)]
        stdin: bool,
    },
    /// Print a secret value (stdout must be a terminal).
    Get { name: String },
    /// List secret names and timestamps.
    List,
    /// Remove a secret.
    Rm { name: String },
}

/// Arguments for `pvault daemon`.
#[derive(Debug, clap::Args)]
pub struct DaemonArgs {
    /// Stop the running daemon instead of starting one.
    #[arg(long)]
    pub stop: bool,
}

/// Arguments for `pvault init`.
#[derive(Debug, clap::Args)]
pub struct InitArgs {
    /// Argon2id profile: `vault` (default) or `paranoid`.
    #[arg(long, default_value = "vault", value_parser = parse_kdf)]
    pub kdf: KdfId,
    /// Accept a password below the strength policy (recorded in the vault).
    #[arg(long)]
    pub weak_password: bool,
    /// Read the password as a single line from stdin instead of the TTY.
    #[arg(long)]
    pub password_stdin: bool,
}

/// Parses `vault`, `paranoid`, and (only under
/// `#[cfg(any(test, feature = "insecure-test-kdf"))]`) `fast-test`.
pub fn parse_kdf(s: &str) -> Result<KdfId, String> {
    KdfId::parse_name(s).map_err(|e| e.message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn cli_parses_shim_args_after_double_dash() {
        let cli =
            Cli::try_parse_from(["pvault", "shim", "gh", "--", "pr", "--limit", "-5"]).unwrap();
        let Command::Shim(a) = cli.command else {
            panic!("expected shim")
        };
        assert_eq!(a.tool, "gh");
        assert_eq!(a.args, ["pr", "--limit", "-5"]);
        let cli = Cli::try_parse_from(["pvault", "shim", "gh"]).unwrap();
        let Command::Shim(a) = cli.command else {
            panic!("expected shim")
        };
        assert!(a.args.is_empty());
        assert!(Cli::try_parse_from(["pvault", "shim"]).is_err());
    }

    #[test]
    fn cli_parses_approval_commands() {
        let cli = Cli::try_parse_from(["pvault", "pending"]).unwrap();
        assert!(matches!(cli.command, Command::Pending));
        let cli = Cli::try_parse_from(["pvault", "watch"]).unwrap();
        assert!(matches!(cli.command, Command::Watch));
        let cli = Cli::try_parse_from(["pvault", "doctor"]).unwrap();
        assert!(matches!(cli.command, Command::Doctor));
        assert!(Cli::try_parse_from(["pvault", "doctor", "extra"]).is_err());
        let cli = Cli::try_parse_from(["pvault", "approve", "ABCD1234"]).unwrap();
        assert!(matches!(cli.command, Command::Approve { id } if id == "ABCD1234"));
        let cli = Cli::try_parse_from(["pvault", "deny", "ABCD1234"]).unwrap();
        assert!(matches!(cli.command, Command::Deny { id } if id == "ABCD1234"));
        assert!(Cli::try_parse_from(["pvault", "approve"]).is_err());
        assert!(Cli::try_parse_from(["pvault", "deny"]).is_err());
    }

    #[test]
    fn cli_parses_shims_and_agent_commands() {
        let cli = Cli::try_parse_from(["pvault", "shims", "sync", "--tools", "gh,psql"]).unwrap();
        let Command::Shims {
            cmd: ShimsCmd::Sync(a),
        } = cli.command
        else {
            panic!("expected shims sync")
        };
        assert_eq!(a.tools, ["gh", "psql"]);
        assert!(a.dir.is_none());
        let cli = Cli::try_parse_from(["pvault", "agent-env"]).unwrap();
        let Command::AgentEnv(a) = cli.command else {
            panic!("expected agent-env")
        };
        assert_eq!(a.shell, "bash");
        assert!(a.socket.is_none());
        let cli = Cli::try_parse_from([
            "pvault",
            "agent-launch",
            "--socket",
            "w1",
            "--",
            "claude",
            "-p",
        ])
        .unwrap();
        let Command::AgentLaunch(a) = cli.command else {
            panic!("expected agent-launch")
        };
        assert_eq!(a.socket.as_deref(), Some("w1"));
        assert_eq!(a.harness, ["claude", "-p"]);
        assert!(Cli::try_parse_from(["pvault", "agent-launch"]).is_err());
    }

    #[test]
    fn cli_parses_backup_commands() {
        let parse = |args: &[&str]| Cli::try_parse_from(args).map(|c| c.command);
        let Command::Backup(a) = parse(&[
            "pvault",
            "backup",
            "--stego",
            "--cover",
            "a.png",
            "--cover",
            "b.png",
            "--threshold",
            "2",
            "--out-dir",
            "o",
        ])
        .unwrap() else {
            panic!("expected backup")
        };
        assert_eq!(a.covers, [PathBuf::from("a.png"), PathBuf::from("b.png")]);
        assert_eq!(a.threshold, Some(2));
        assert_eq!(a.kdf, KdfId::Vault);
        assert!(a.recipient.is_none() && !a.password_stdin && !a.weak_password);
        assert!(parse(&["pvault", "backup", "--cover", "a", "--out-dir", "o"]).is_err());
        assert!(parse(&["pvault", "backup", "--stego", "--out-dir", "o"]).is_err());
        assert!(parse(&[
            "pvault",
            "backup",
            "--stego",
            "--cover",
            "a",
            "--out-dir",
            "o",
            "--threshold",
            "2",
            "--recipient",
            "k.pub",
        ])
        .is_err());

        let Command::Restore(a) = parse(&["pvault", "restore", "--stego", "x.png"]).unwrap() else {
            panic!("expected restore")
        };
        assert_eq!(a.kdf, RestoreKdf::Auto);
        assert!(a.key.is_none() && !a.force);
        let Command::Restore(a) = parse(&[
            "pvault", "restore", "--stego", "x.png", "y.png", "--kdf", "paranoid", "--force",
        ])
        .unwrap() else {
            panic!("expected restore")
        };
        assert_eq!(a.images.len(), 2);
        assert_eq!(a.kdf, RestoreKdf::Paranoid);
        assert!(a.force);
        assert!(parse(&["pvault", "restore", "--stego"]).is_err());
        assert!(parse(&["pvault", "restore", "x.png"]).is_err());
        assert!(parse(&["pvault", "restore", "--stego", "x", "--kdf", "bogus"]).is_err());

        let Command::BackupKeygen(a) =
            parse(&["pvault", "backup-keygen", "--out", "/tmp/k"]).unwrap()
        else {
            panic!("expected backup-keygen")
        };
        assert_eq!(a.out, PathBuf::from("/tmp/k"));
        assert_eq!(a.kdf, KdfId::Vault);
        assert!(parse(&["pvault", "backup-keygen"]).is_err());
    }

    #[test]
    fn parse_restore_kdf_values() {
        assert_eq!(parse_restore_kdf("auto").unwrap(), RestoreKdf::Auto);
        assert_eq!(parse_restore_kdf("vault").unwrap(), RestoreKdf::Vault);
        assert_eq!(parse_restore_kdf("paranoid").unwrap(), RestoreKdf::Paranoid);
        assert_eq!(
            parse_restore_kdf("fast-test").unwrap(),
            RestoreKdf::FastTest
        );
        assert!(parse_restore_kdf("Auto").is_err());
        assert!(parse_restore_kdf("").is_err());
    }

    #[test]
    fn parse_kdf_values() {
        assert_eq!(parse_kdf("vault").unwrap(), KdfId::Vault);
        assert_eq!(parse_kdf("paranoid").unwrap(), KdfId::Paranoid);
        assert_eq!(parse_kdf("fast-test").unwrap(), KdfId::FastTest);
        assert!(parse_kdf("bogus").is_err());
        assert!(parse_kdf("").is_err());
        assert!(parse_kdf("Vault").is_err());
    }

    #[test]
    fn cli_parses_init_flags_and_defaults() {
        let cli = Cli::try_parse_from(["pvault", "init"]).unwrap();
        let Command::Init(a) = cli.command else {
            panic!("expected init")
        };
        assert_eq!(a.kdf, KdfId::Vault);
        assert!(!a.weak_password && !a.password_stdin);

        let cli = Cli::try_parse_from([
            "pvault",
            "init",
            "--kdf",
            "paranoid",
            "--weak-password",
            "--password-stdin",
        ])
        .unwrap();
        let Command::Init(a) = cli.command else {
            panic!("expected init")
        };
        assert_eq!(a.kdf, KdfId::Paranoid);
        assert!(a.weak_password && a.password_stdin);

        assert!(Cli::try_parse_from(["pvault", "init", "--kdf", "bogus"]).is_err());
        assert!(Cli::try_parse_from(["pvault"]).is_err());
    }

    #[test]
    fn cli_parses_daemon_flags() {
        let cli = Cli::try_parse_from(["pvault", "daemon"]).unwrap();
        let Command::Daemon(a) = cli.command else {
            panic!("expected daemon")
        };
        assert!(!a.stop);
        let cli = Cli::try_parse_from(["pvault", "daemon", "--stop"]).unwrap();
        let Command::Daemon(a) = cli.command else {
            panic!("expected daemon")
        };
        assert!(a.stop);
    }

    #[test]
    fn cli_parses_admin_commands() {
        let cli = Cli::try_parse_from(["pvault", "unlock"]).unwrap();
        let Command::Unlock(a) = cli.command else {
            panic!("expected unlock")
        };
        assert_eq!(a.ttl, 8 * 3600);
        assert!(!a.password_stdin);
        let cli =
            Cli::try_parse_from(["pvault", "unlock", "--ttl", "15m", "--password-stdin"]).unwrap();
        let Command::Unlock(a) = cli.command else {
            panic!("expected unlock")
        };
        assert_eq!(a.ttl, 900);
        assert!(a.password_stdin);
        assert!(Cli::try_parse_from(["pvault", "unlock", "--ttl", "0s"]).is_err());
        assert!(Cli::try_parse_from(["pvault", "unlock", "--ttl", "1d"]).is_err());

        assert!(matches!(
            Cli::try_parse_from(["pvault", "lock"]).unwrap().command,
            Command::Lock
        ));
        assert!(matches!(
            Cli::try_parse_from(["pvault", "status"]).unwrap().command,
            Command::Status
        ));

        let cli = Cli::try_parse_from(["pvault", "passwd"]).unwrap();
        let Command::Passwd(a) = cli.command else {
            panic!("expected passwd")
        };
        assert_eq!(a.kdf, None);
        assert!(!a.weak_password && !a.password_stdin && !a.new_password_stdin);
        let cli =
            Cli::try_parse_from(["pvault", "passwd", "--kdf", "paranoid", "--password-stdin"])
                .unwrap();
        let Command::Passwd(a) = cli.command else {
            panic!("expected passwd")
        };
        assert_eq!(a.kdf, Some(KdfId::Paranoid));
        assert!(a.password_stdin);
        assert!(Cli::try_parse_from([
            "pvault",
            "passwd",
            "--password-stdin",
            "--new-password-stdin"
        ])
        .is_err());

        let cli = Cli::try_parse_from(["pvault", "secret", "set", "gh.token", "--stdin"]).unwrap();
        let Command::Secret {
            cmd: SecretCmd::Set { name, stdin },
        } = cli.command
        else {
            panic!("expected secret set")
        };
        assert_eq!(name, "gh.token");
        assert!(stdin);
        for args in [
            &["pvault", "secret", "rotate", "x"][..],
            &["pvault", "secret", "get", "x"],
            &["pvault", "secret", "list"],
            &["pvault", "secret", "rm", "x"],
        ] {
            assert!(Cli::try_parse_from(args).is_ok(), "{args:?}");
        }
        assert!(Cli::try_parse_from(["pvault", "secret", "get", "x", "--stdin"]).is_err());
    }

    #[test]
    fn cli_parses_audit_commands() {
        assert!(matches!(
            Cli::try_parse_from(["pvault", "audit", "verify"])
                .unwrap()
                .command,
            Command::Audit {
                cmd: AuditCmd::Verify
            }
        ));
        let Command::Audit {
            cmd: AuditCmd::Tail { n },
        } = Cli::try_parse_from(["pvault", "audit", "tail"])
            .unwrap()
            .command
        else {
            panic!("expected audit tail")
        };
        assert_eq!(n, 50);
        let Command::Audit {
            cmd: AuditCmd::Tail { n },
        } = Cli::try_parse_from(["pvault", "audit", "tail", "-n", "7"])
            .unwrap()
            .command
        else {
            panic!("expected audit tail")
        };
        assert_eq!(n, 7);
        assert!(Cli::try_parse_from(["pvault", "audit"]).is_err());
        assert!(Cli::try_parse_from(["pvault", "audit", "tail", "-n", "x"]).is_err());
    }

    #[test]
    fn cli_parses_policy_commands() {
        let parse = |args: &[&str]| Cli::try_parse_from(args).map(|c| c.command);
        assert!(matches!(
            parse(&["pvault", "policy", "sign"]).unwrap(),
            Command::Policy {
                cmd: PolicyCmd::Sign { project: None }
            }
        ));
        let Command::Policy {
            cmd: PolicyCmd::Sign { project: Some(p) },
        } = parse(&["pvault", "policy", "sign", "--project", "/x/y"]).unwrap()
        else {
            panic!("expected policy sign --project")
        };
        assert_eq!(p, PathBuf::from("/x/y"));
        assert!(matches!(
            parse(&["pvault", "policy", "verify"]).unwrap(),
            Command::Policy {
                cmd: PolicyCmd::Verify { project: None }
            }
        ));
        assert!(matches!(
            parse(&["pvault", "policy", "show", "--project", "d"]).unwrap(),
            Command::Policy {
                cmd: PolicyCmd::Show { project: Some(_) }
            }
        ));
        assert!(matches!(
            parse(&["pvault", "policy", "unpin", "--project", "/d"]).unwrap(),
            Command::Policy {
                cmd: PolicyCmd::Unpin { .. }
            }
        ));
        assert!(parse(&["pvault", "policy", "unpin"]).is_err());
        assert!(parse(&["pvault", "policy"]).is_err());
    }

    #[test]
    fn cli_parses_tool_commands() {
        let parse = |args: &[&str]| Cli::try_parse_from(args).map(|c| c.command);
        let Command::Tool {
            cmd: ToolCmd::Add(a),
        } = parse(&["pvault", "tool", "add", "gh", "--exec", "/usr/bin/gh"]).unwrap()
        else {
            panic!("expected tool add")
        };
        assert_eq!(a.name, "gh");
        assert_eq!(a.exec, PathBuf::from("/usr/bin/gh"));
        assert_eq!(a.home, HomeMode::Isolated);
        assert!(a.interpreter.is_none() && a.preset.is_none());
        assert!(!a.stdin && !a.no_stdin && !a.approve_all && !a.rebase_unsigned);

        let Command::Tool {
            cmd: ToolCmd::Add(a),
        } = parse(&[
            "pvault",
            "tool",
            "add",
            "gh",
            "--exec",
            "/usr/bin/gh",
            "--interpreter",
            "/opt/node",
            "--preset",
            "gh",
            "--home",
            "inherit",
            "--no-stdin",
            "--pass-env",
            "LANG",
            "--env",
            "GH_TOKEN=secret:gh",
            "--allow",
            "pr list",
            "--sole-opt",
            "--help",
            "--leading-opt",
            "-c",
            "--deny",
            "auth",
            "--deny-opt",
            "--hostname",
            "--deny-token",
            "-*",
            "--approve-on",
            "pr merge",
            "--approve-on-token",
            "--force",
            "--approve-on-token-ci",
            "*drop*",
            "--approve-all",
            "--workspace",
            "/w/**",
            "--rebase-unsigned",
        ])
        .unwrap()
        else {
            panic!("expected tool add")
        };
        assert_eq!(a.interpreter, Some(PathBuf::from("/opt/node")));
        assert_eq!(a.preset, Some(PresetName::Gh));
        assert_eq!(a.home, HomeMode::Inherit);
        assert!(a.no_stdin && !a.stdin);
        assert_eq!(a.pass_env, vec!["LANG"]);
        assert_eq!(a.env, vec!["GH_TOKEN=secret:gh"]);
        assert_eq!(a.allow, vec!["pr list"]);
        assert_eq!(a.sole_opt, vec!["--help"]);
        assert_eq!(a.leading_opt, vec!["-c"]);
        assert_eq!(a.deny, vec!["auth"]);
        assert_eq!(a.deny_opt, vec!["--hostname"]);
        assert_eq!(a.deny_token, vec!["-*"]);
        assert_eq!(a.approve_on, vec!["pr merge"]);
        assert_eq!(a.approve_on_token, vec!["--force"]);
        assert_eq!(a.approve_on_token_ci, vec!["*drop*"]);
        assert!(a.approve_all && a.rebase_unsigned);
        assert_eq!(a.workspace, vec!["/w/**"]);

        assert!(parse(&["pvault", "tool", "add", "gh"]).is_err());
        assert!(
            parse(&["pvault", "tool", "add", "gh", "--exec", "/x", "--preset", "bogus"]).is_err()
        );
        assert!(parse(&["pvault", "tool", "add", "gh", "--exec", "/x", "--home", "x"]).is_err());
        assert!(parse(&[
            "pvault",
            "tool",
            "add",
            "gh",
            "--exec",
            "/x",
            "--stdin",
            "--no-stdin"
        ])
        .is_err());
        assert!(matches!(
            parse(&["pvault", "tool", "rm", "gh", "--rebase-unsigned"]).unwrap(),
            Command::Tool {
                cmd: ToolCmd::Rm {
                    rebase_unsigned: true,
                    ..
                }
            }
        ));
        assert!(matches!(
            parse(&["pvault", "tool", "rehash", "gh"]).unwrap(),
            Command::Tool {
                cmd: ToolCmd::Rehash {
                    rebase_unsigned: false,
                    ..
                }
            }
        ));
        assert!(matches!(
            parse(&["pvault", "tool", "list"]).unwrap(),
            Command::Tool { cmd: ToolCmd::List }
        ));
        assert!(parse(&["pvault", "tool"]).is_err());
    }

    #[test]
    fn cli_parses_approver_commands() {
        let parse = |args: &[&str]| Cli::try_parse_from(args).map(|c| c.command);
        let Command::Approver {
            cmd: ApproverCmd::Keygen(a),
        } = parse(&["pvault", "approver", "keygen", "--out", "/tmp/k"]).unwrap()
        else {
            panic!("expected approver keygen")
        };
        assert_eq!(a.out, PathBuf::from("/tmp/k"));
        assert_eq!(a.kdf, KdfId::Vault);
        assert!(!a.no_password && !a.weak_password && !a.password_stdin);
        assert!(parse(&[
            "pvault",
            "approver",
            "keygen",
            "--out",
            "k",
            "--no-password"
        ])
        .is_ok());
        for extra in [
            &["--password-stdin"][..],
            &["--weak-password"],
            &["--kdf", "paranoid"],
        ] {
            let mut args = vec![
                "pvault",
                "approver",
                "keygen",
                "--out",
                "k",
                "--no-password",
            ];
            args.extend_from_slice(extra);
            assert!(parse(&args).is_err(), "{extra:?}");
        }
        assert!(parse(&["pvault", "approver", "keygen"]).is_err());
        assert!(matches!(
            parse(&["pvault", "approver", "pubkey-from-seed"]).unwrap(),
            Command::Approver {
                cmd: ApproverCmd::PubkeyFromSeed
            }
        ));

        let Command::Approver {
            cmd: ApproverCmd::Add(a),
        } = parse(&[
            "pvault",
            "approver",
            "add",
            "mac",
            "--pubkey",
            "-",
            "--notify-only",
            "--tools",
            "gh,glab",
            "--rebase-unsigned",
        ])
        .unwrap()
        else {
            panic!("expected approver add")
        };
        assert_eq!(a.name, "mac");
        assert_eq!(a.pubkey, "-");
        assert!(a.notify_only && a.rebase_unsigned);
        assert_eq!(a.tools, ["gh", "glab"]);
        assert!(parse(&["pvault", "approver", "add", "mac"]).is_err());
        assert!(matches!(
            parse(&["pvault", "approver", "list"]).unwrap(),
            Command::Approver {
                cmd: ApproverCmd::List
            }
        ));
        let Command::Approver {
            cmd: ApproverCmd::Rm(a),
        } = parse(&["pvault", "approver", "rm", "mac"]).unwrap()
        else {
            panic!("expected approver rm")
        };
        assert_eq!(a.name, "mac");
        assert!(!a.rebase_unsigned);
        assert!(matches!(
            parse(&["pvault", "approver-stdio"]).unwrap(),
            Command::ApproverStdio
        ));
        assert!(parse(&["pvault", "approver-stdio", "x"]).is_err());
        assert!(parse(&["pvault", "approver"]).is_err());
    }

    #[test]
    fn cli_parses_approver_client() {
        let parse = |args: &[&str]| Cli::try_parse_from(args).map(|c| c.command);
        let Command::ApproverClient(a) = parse(&[
            "pvault",
            "approver-client",
            "--name",
            "mac",
            "--key",
            "k.seed",
        ])
        .unwrap() else {
            panic!("expected approver-client")
        };
        assert_eq!(a.name, "mac");
        assert_eq!(a.key, Some(PathBuf::from("k.seed")));
        assert!(a.ssh.is_none() && a.remote_bin.is_none() && a.key_password_file.is_none());
        assert!(!a.init_seed_stdin);
        let Command::ApproverClient(a) = parse(&[
            "pvault",
            "approver-client",
            "--name",
            "mac",
            "--ssh",
            "me@box",
            "--remote-bin",
            "/opt/pvault",
            "--init-seed-stdin",
        ])
        .unwrap() else {
            panic!("expected approver-client")
        };
        assert_eq!(a.ssh.as_deref(), Some("me@box"));
        assert_eq!(a.remote_bin.as_deref(), Some("/opt/pvault"));
        assert!(a.init_seed_stdin && a.key.is_none());
        let Command::ApproverClient(a) = parse(&[
            "pvault",
            "approver-client",
            "--name",
            "mac",
            "--key",
            "k.psk",
            "--key-password-file",
            "pw",
        ])
        .unwrap() else {
            panic!("expected approver-client")
        };
        assert_eq!(a.key_password_file, Some(PathBuf::from("pw")));
        for bad in [
            &["--name", "mac"][..],
            &["--key", "k"],
            &["--name", "mac", "--key", "k", "--init-seed-stdin"],
            &["--name", "mac", "--remote-bin", "x", "--key", "k"],
            &[
                "--name",
                "mac",
                "--key-password-file",
                "p",
                "--init-seed-stdin",
            ],
        ] {
            let mut args = vec!["pvault", "approver-client"];
            args.extend_from_slice(bad);
            assert!(parse(&args).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn cli_parses_policy_stdio_and_check() {
        let parse = |args: &[&str]| Cli::try_parse_from(args).map(|c| c.command);
        assert!(matches!(
            parse(&["pvault", "policy-stdio"]).unwrap(),
            Command::PolicyStdio
        ));
        assert!(matches!(
            parse(&["pvault", "policy-check"]).unwrap(),
            Command::PolicyCheck
        ));
        assert!(parse(&["pvault", "policy-stdio", "x"]).is_err());
        assert!(parse(&["pvault", "policy-check", "x"]).is_err());
        assert!(parse(&["pvault", "policy-check", "--ssh", "box"]).is_err());
    }

    #[test]
    fn cli_parses_policy_client() {
        let parse = |args: &[&str]| Cli::try_parse_from(args).map(|c| c.command);
        let Command::PolicyClient(a) = parse(&["pvault", "policy-client"]).unwrap() else {
            panic!("expected policy-client")
        };
        assert!(a.ssh.is_none() && a.remote_bin.is_none() && a.kdf_pin.is_none());

        let salt = "0123456789abcdeffedcba9876543210";
        let pin = format!("{salt}:2");
        let Command::PolicyClient(a) = parse(&[
            "pvault",
            "policy-client",
            "--ssh",
            "me@box",
            "--remote-bin",
            "/opt/pvault",
            "--kdf-pin",
            &pin,
        ])
        .unwrap() else {
            panic!("expected policy-client")
        };
        assert_eq!(a.ssh.as_deref(), Some("me@box"));
        assert_eq!(a.remote_bin.as_deref(), Some("/opt/pvault"));
        let got = a.kdf_pin.unwrap();
        assert_eq!(got.kdf_id, 2);
        assert_eq!(got.to_string(), pin);

        let bad_pins = [
            format!("{salt}:3"),
            format!("{}:1", salt.to_uppercase()),
            salt.to_owned(),
            "zz:1".to_owned(),
        ];
        for bad in &bad_pins {
            assert!(
                parse(&["pvault", "policy-client", "--kdf-pin", bad]).is_err(),
                "{bad}"
            );
        }
        let err = parse(&["pvault", "policy-client", "--kdf-pin", "x:1"]).unwrap_err();
        assert_eq!(err.exit_code(), 2);
        assert!(parse(&["pvault", "policy-client", "--remote-bin", "/opt/pvault"]).is_err());
        assert!(parse(&["pvault", "policy-client", "extra"]).is_err());
    }

    #[test]
    fn cli_parses_ctl_stdio() {
        let parse = |args: &[&str]| Cli::try_parse_from(args).map(|c| c.command);
        let Command::CtlStdio(a) = parse(&["pvault", "ctl-stdio"]).unwrap() else {
            panic!("expected ctl-stdio")
        };
        assert!(!a.control_only);
        let Command::CtlStdio(a) = parse(&["pvault", "ctl-stdio", "--control-only"]).unwrap()
        else {
            panic!("expected ctl-stdio")
        };
        assert!(a.control_only);
        assert!(parse(&["pvault", "ctl-stdio", "x"]).is_err());
    }

    #[test]
    fn cli_parses_ctl_client() {
        let parse = |args: &[&str]| Cli::try_parse_from(args).map(|c| c.command);
        let Command::CtlClient(a) = parse(&["pvault", "ctl-client"]).unwrap() else {
            panic!("expected ctl-client")
        };
        assert!(a.ssh.is_none() && a.remote_bin.is_none() && a.kdf_pin.is_none());

        let salt = "0123456789abcdeffedcba9876543210";
        let pin = format!("{salt}:2");
        let Command::CtlClient(a) = parse(&[
            "pvault",
            "ctl-client",
            "--ssh",
            "me@box",
            "--remote-bin",
            "/opt/pvault",
            "--kdf-pin",
            &pin,
        ])
        .unwrap() else {
            panic!("expected ctl-client")
        };
        assert_eq!(a.ssh.as_deref(), Some("me@box"));
        assert_eq!(a.remote_bin.as_deref(), Some("/opt/pvault"));
        assert_eq!(a.kdf_pin.unwrap().to_string(), pin);

        assert!(parse(&["pvault", "ctl-client", "--remote-bin", "/opt/pvault"]).is_err());
        for bad in [format!("{salt}:3"), "zz:1".to_owned(), salt.to_owned()] {
            assert!(
                parse(&["pvault", "ctl-client", "--kdf-pin", &bad]).is_err(),
                "{bad}"
            );
        }
        assert!(parse(&["pvault", "ctl-client", "extra"]).is_err());
    }

    #[test]
    fn cli_parses_shell_hook_uninstall_and_validation_rules() {
        let parse = |args: &[&str]| Cli::try_parse_from(args).map(|c| c.command);
        assert!(matches!(
            parse(&["pvault", "shell-hook", "install"]).unwrap(),
            Command::ShellHook {
                cmd: ShellHookCmd::Install { profile: None }
            }
        ));
        assert!(matches!(
            parse(&["pvault", "shell-hook", "remove", "--profile", "/tmp/p"]).unwrap(),
            Command::ShellHook {
                cmd: ShellHookCmd::Remove { profile: Some(_) }
            }
        ));
        assert!(matches!(
            parse(&["pvault", "shell-hook", "status"]).unwrap(),
            Command::ShellHook {
                cmd: ShellHookCmd::Status { profile: None }
            }
        ));
        let Command::Uninstall(u) = parse(&["pvault", "uninstall"]).unwrap() else {
            panic!("expected uninstall")
        };
        assert!(!u.purge_vault && !u.yes);
        let Command::Uninstall(u) =
            parse(&["pvault", "uninstall", "--purge-vault", "--yes"]).unwrap()
        else {
            panic!("expected uninstall")
        };
        assert!(u.purge_vault && u.yes);
        // `--yes` requires `--purge-vault`.
        assert!(parse(&["pvault", "uninstall", "--yes"]).is_err());
        assert!(matches!(
            parse(&["pvault", "validation-rules"]).unwrap(),
            Command::ValidationRules
        ));
        assert!(parse(&["pvault", "validation-rules", "extra"]).is_err());
    }
}
