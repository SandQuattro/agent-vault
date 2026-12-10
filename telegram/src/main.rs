//! `pvault-tg`: the Telegram approval bridge binary.
//!
//! Exit codes: `0` success (and `--help` / `--version`), `1` an error
//! (printed as `pvault-tg: <code>: <message>` on stderr), `2` a usage error.
#![deny(unsafe_code)]

use std::io::Write as _;
use std::os::unix::fs::DirBuilderExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand, ValueEnum};
use pentimento_agent_vault::approver::engine::{
    spawn_engine, EngineCmd, EngineConfig, EngineEvent, Transport, HANDSHAKE_TIMEOUT_SECS,
};
use pentimento_agent_vault::approver::key::{
    fingerprint_of, generate_approver_key, load_approver_key, read_new_key_password,
    write_psk_file, write_public_key_file, write_seed_file, KeyLoadOptions,
};
use pentimento_agent_vault::approver::ndjson::EngineState;
use pentimento_agent_vault::approver::wire::is_valid_approver_name;
use pentimento_agent_vault::paths::PvPaths;
use pentimento_agent_vault::shim::verify_daemon_peer;
use pentimento_agent_vault::{ErrorCode, PvError, PvResult};
use pentimento_core::crypto::symmetric::KdfProfile;
use pentimento_core::SigningSecretKey;
use pvault_tg::bridge::{
    drain_stale_updates, real_sleeper, run_coordinator, spawn_outbound_worker, spawn_poller,
    BridgeSettings, Coordinator, CoordinatorMsg, OutboundQueue,
};
use pvault_tg::config::{
    default_config_path, load_bot_token, load_config, write_initial_config, Config, Mode,
    BOT_TOKEN_ENV,
};
use pvault_tg::telegram::{HttpTelegram, TelegramApi, User};
use zeroize::Zeroizing;

#[derive(Debug, Parser)]
#[command(
    name = "pvault-tg",
    version,
    about = "Telegram bridge for pvault remote approvals"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create the config dir, an approver key pair and `config.toml`.
    Init(InitArgs),
    /// Check the config, key, bot token, Telegram and the daemon.
    Check(ConfigArgs),
    /// Run the bridge until terminated.
    Run(ConfigArgs),
}

#[derive(Debug, clap::Args)]
struct ConfigArgs {
    /// Config file path (default: `$XDG_CONFIG_HOME/pvault-tg/config.toml`).
    #[arg(long, value_name = "PATH")]
    config: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ModeArg {
    Approve,
    NotifyOnly,
}

impl From<ModeArg> for Mode {
    fn from(m: ModeArg) -> Self {
        match m {
            ModeArg::Approve => Mode::Approve,
            ModeArg::NotifyOnly => Mode::NotifyOnly,
        }
    }
}

#[derive(Debug, clap::Args)]
struct InitArgs {
    /// Your Telegram user id (the only user the bridge answers).
    #[arg(long, value_name = "ID")]
    user_id: i64,
    /// Approver name, also the key file stem.
    #[arg(long, default_value = "telegram")]
    name: String,
    /// Whether cards carry Approve / Deny buttons.
    #[arg(long, value_enum, default_value = "notify-only")]
    mode: ModeArg,
    /// Bot token file (default: `<config dir>/bot.token`).
    #[arg(long, value_name = "PATH")]
    bot_token_file: Option<PathBuf>,
    /// Write a password-encrypted `.psk` (prompted twice on /dev/tty)
    /// instead of a raw `.seed`.
    #[arg(long)]
    encrypted: bool,
    /// Config file path (default: `$XDG_CONFIG_HOME/pvault-tg/config.toml`).
    #[arg(long, value_name = "PATH")]
    config: Option<PathBuf>,
}

fn env_path(var: &str) -> Option<PathBuf> {
    std::env::var_os(var).map(PathBuf::from)
}

fn config_path(arg: Option<&Path>) -> PvResult<PathBuf> {
    let path = match arg {
        Some(p) => p.to_owned(),
        None => default_config_path(env_path("XDG_CONFIG_HOME"), env_path("HOME"))?,
    };
    // Paths written into the config must not depend on the working dir.
    Ok(std::path::absolute(&path)?)
}

/// Creates `dir` (and missing parents) with mode `0700`; an existing
/// directory is kept as is.
fn create_config_dir(dir: &Path) -> PvResult<()> {
    match std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
    {
        Ok(()) if dir.is_dir() => Ok(()),
        Ok(()) => Err(PvError::new(
            ErrorCode::IoError,
            format!("{} is not a directory", dir.display()),
        )),
        Err(e) => Err(PvError::new(
            ErrorCode::IoError,
            format!("cannot create {}: {e}", dir.display()),
        )),
    }
}

fn run_init(args: &InitArgs) -> PvResult<()> {
    if args.user_id <= 0 {
        return Err(PvError::new(
            ErrorCode::Usage,
            "--user-id must be a positive Telegram user id",
        ));
    }
    if !is_valid_approver_name(&args.name) {
        return Err(PvError::new(
            ErrorCode::Usage,
            "--name must match ^[a-z0-9][a-z0-9_-]{0,63}$",
        ));
    }
    let config = config_path(args.config.as_deref())?;
    let dir = config
        .parent()
        .map(Path::to_owned)
        .ok_or_else(|| PvError::new(ErrorCode::Usage, "--config has no parent directory"))?;
    let key_file = dir.join(format!(
        "{}.{}",
        args.name,
        if args.encrypted { "psk" } else { "seed" }
    ));
    let ppk = dir.join(format!("{}.ppk", args.name));
    let bot_token_file = match &args.bot_token_file {
        Some(p) => std::path::absolute(p)?,
        None => dir.join("bot.token"),
    };
    for p in [&key_file, &ppk, &config] {
        if p.symlink_metadata().is_ok() {
            return Err(PvError::new(
                ErrorCode::IoError,
                format!("{} already exists; refusing to overwrite it", p.display()),
            ));
        }
    }
    let password = if args.encrypted {
        Some(read_new_key_password(false, false)?)
    } else {
        None
    };
    create_config_dir(&dir)?;

    let sk = generate_approver_key()?;
    let vk = sk.public_key();
    write_public_key_file(&ppk, &vk)?;
    match &password {
        Some(pw) => write_psk_file(&key_file, &sk, pw, KdfProfile::Vault)?,
        None => write_seed_file(&key_file, &sk)?,
    }
    drop(password);
    drop(sk);
    let mode = Mode::from(args.mode);
    let cfg = Config {
        allowed_user_id: args.user_id,
        approver_name: args.name.clone(),
        key_file: key_file.clone(),
        key_password_file: None,
        bot_token_file: Some(bot_token_file.clone()),
        mode,
        notify_lock_events: false,
    };
    write_initial_config(&config, &cfg)?;

    let notify_flag = if mode == Mode::NotifyOnly {
        " --notify-only"
    } else {
        ""
    };
    let mut text = format!("fingerprint: {}\n", fingerprint_of(&vk));
    text.push_str(&format!("wrote {}\n", key_file.display()));
    text.push_str(&format!("wrote {}\n", ppk.display()));
    text.push_str(&format!("wrote {}\n", config.display()));
    text.push_str("\nOn the daemon host, register the approver:\n");
    text.push_str(&format!(
        "  pvault approver add {} --pubkey {}{notify_flag}\n",
        args.name,
        ppk.display()
    ));
    text.push_str("\nCreate a bot with @BotFather, then save its token:\n");
    text.push_str(&format!(
        "  (umask 077; printf '%s\\n' '<TOKEN>' > {path}) && chmod 600 {path}\n",
        path = bot_token_file.display()
    ));
    text.push_str(&format!(
        "or set {} in the bridge environment.\n",
        pvault_tg::config::BOT_TOKEN_ENV
    ));
    if args.encrypted {
        text.push_str(&format!(
            "\nThe key is encrypted: set key_password_file in {} or {} for `pvault-tg run`.\n",
            config.display(),
            pentimento_agent_vault::approver::key::APPROVER_KEY_PASSWORD_ENV
        ));
    } else {
        eprintln!(
            "pvault-tg: warning: {} is an unencrypted key; anyone who can read it can approve",
            key_file.display()
        );
    }
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes())?;
    out.flush()?;
    Ok(())
}

fn load_key(cfg: &Config) -> PvResult<SigningSecretKey> {
    load_approver_key(
        &cfg.key_file,
        &KeyLoadOptions::from_env(cfg.key_password_file.clone(), false),
    )
}

fn env_token() -> Option<String> {
    std::env::var(BOT_TOKEN_ENV).ok()
}

/// Prints one `ok <name>[ (detail)]` / `FAIL <name>: <reason>` line and
/// returns the value on success.
fn report<T>(name: &str, r: Result<(T, Option<String>), String>) -> Option<T> {
    let line = match &r {
        Ok((_, None)) => format!("ok {name}"),
        Ok((_, Some(detail))) => format!("ok {name} ({detail})"),
        Err(reason) => format!("FAIL {name}: {reason}"),
    };
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
    r.ok().map(|(v, _)| v)
}

fn pv_reason(e: &PvError) -> String {
    format!("{}: {}", e.code.as_str(), e.message)
}

/// `pvault-tg check`: one line per check, in order; `false` if any failed.
fn run_check(args: &ConfigArgs) -> bool {
    let cfg = report(
        "config",
        config_path(args.config.as_deref())
            .and_then(|p| load_config(&p))
            .map(|c| (c, None))
            .map_err(|e| pv_reason(&e)),
    );
    let Some(cfg) = cfg else {
        return false;
    };
    let token = report(
        "bot_token",
        load_bot_token(&cfg, env_token())
            .map(|t| (t, None))
            .map_err(|e| pv_reason(&e)),
    );
    let key = report(
        "key",
        load_key(&cfg)
            .map(|k| {
                let fp = fingerprint_of(&k.public_key());
                (k, Some(format!("fingerprint {fp}")))
            })
            .map_err(|e| pv_reason(&e)),
    );
    let telegram = report(
        "telegram",
        match token {
            Some(token) => HttpTelegram::new(token)
                .get_me()
                .map_err(|e| e.to_string())
                .and_then(|me| validate_bot_identity(cfg.allowed_user_id, &me))
                .map(|name| ((), Some(name))),
            None => Err("skipped: no bot token".to_owned()),
        },
    );
    let daemon = report(
        "daemon",
        match key {
            Some(key) => check_daemon(&cfg, key).map(|d| ((), Some(d))),
            None => Err("skipped: no approver key".to_owned()),
        },
    );
    telegram.is_some() && daemon.is_some()
}

fn validate_bot_identity(allowed_user_id: i64, me: &User) -> Result<String, String> {
    let name = me
        .username
        .as_deref()
        .map_or_else(|| format!("id {}", me.id), |u| format!("@{u}"));
    if allowed_user_id == me.id {
        return Err(format!(
            "allowed_user_id ({allowed_user_id}) matches the bot's own user id ({name}); \
             use your personal Telegram user id"
        ));
    }
    Ok(name)
}

/// Connects to `approver.sock` (checking the daemon peer), then lets the
/// engine probe and, when unlocked, authenticate once.
fn check_daemon(cfg: &Config, key: SigningSecretKey) -> Result<String, String> {
    let paths = PvPaths::resolve().map_err(|e| pv_reason(&e))?;
    let sock = paths.approver_sock();
    let stream = UnixStream::connect(&sock)
        .map_err(|e| format!("cannot connect to {}: {e}", sock.display()))?;
    verify_daemon_peer(&stream, &paths, None).map_err(|e| pv_reason(&e))?;
    drop(stream);
    let (engine, events) = spawn_engine(
        EngineConfig {
            name: cfg.approver_name.clone(),
            transport: Transport::Local {
                paths,
                expected_daemon_exe: None,
            },
        },
        key,
    )
    .map_err(|e| pv_reason(&e))?;
    let deadline = Instant::now() + Duration::from_secs(HANDSHAKE_TIMEOUT_SECS);
    let outcome = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match events.recv_timeout(left) {
            Ok(EngineEvent::State(EngineState::Locked)) => break Ok("locked".to_owned()),
            Ok(EngineEvent::State(EngineState::Ready { approver, .. })) => {
                break Ok(format!(
                    "authenticated as {}{}",
                    approver.name,
                    if approver.notify_only {
                        ", notify-only"
                    } else {
                        ""
                    }
                ))
            }
            Ok(EngineEvent::State(
                EngineState::Disconnected { reason, .. } | EngineState::AuthFailed { reason, .. },
            )) => break Err(reason),
            Ok(_) => {}
            Err(_) => {
                break Err(format!(
                    "no answer from the daemon within {HANDSHAKE_TIMEOUT_SECS} s"
                ))
            }
        }
    };
    let _ = engine.send(EngineCmd::Shutdown);
    outcome
}

/// `pvault-tg run`: wires the engine, the Telegram poller, the outbound
/// worker and the coordinator; returns only on a startup error.
fn run_bridge(args: &ConfigArgs) -> PvResult<()> {
    let cfg = load_config(&config_path(args.config.as_deref())?)?;
    let token: Zeroizing<String> = load_bot_token(&cfg, env_token())?;
    let key = load_key(&cfg)?;
    let paths = PvPaths::resolve()?;
    let api: Arc<dyn TelegramApi> = Arc::new(HttpTelegram::new(token));
    let sleeper = real_sleeper();
    eprintln!("pvault-tg: draining stale Telegram updates");
    let offset = drain_stale_updates(&*api, &sleeper);

    let (engine, events) = spawn_engine(
        EngineConfig {
            name: cfg.approver_name.clone(),
            transport: Transport::Local {
                paths,
                expected_daemon_exe: None,
            },
        },
        key,
    )?;
    let (tx, rx) = mpsc::channel();
    let engine_tx = tx.clone();
    std::thread::Builder::new()
        .name("pvault-tg-engine-events".to_owned())
        .spawn(move || {
            for ev in events {
                if engine_tx.send(CoordinatorMsg::Engine(ev)).is_err() {
                    return;
                }
            }
        })?;
    let queue = OutboundQueue::new();
    spawn_outbound_worker(
        queue.clone(),
        Arc::clone(&api),
        cfg.allowed_user_id,
        tx.clone(),
        sleeper.clone(),
    );
    spawn_poller(api, offset, tx, sleeper);
    let coord = Coordinator::new(
        BridgeSettings {
            allowed_user_id: cfg.allowed_user_id,
            mode: cfg.mode,
            notify_lock_events: cfg.notify_lock_events,
        },
        engine,
        queue,
    );
    eprintln!(
        "pvault-tg: running as approver {} (mode {})",
        cfg.approver_name,
        match cfg.mode {
            Mode::Approve => "approve",
            Mode::NotifyOnly => "notify-only",
        }
    );
    run_coordinator(coord, rx);
    Err(PvError::new(
        ErrorCode::IoError,
        "the bridge stopped unexpectedly",
    ))
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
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
    let result = match &cli.command {
        Command::Init(args) => run_init(args),
        Command::Check(args) => {
            return if run_check(args) {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            };
        }
        Command::Run(args) => run_bridge(args),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("pvault-tg: {}: {}", err.code.as_str(), err.message);
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_rejects_bot_own_user_id() {
        let me = User {
            id: 9_066_870_135,
            is_bot: true,
            username: Some("my_pvault_bot".into()),
        };
        let err = validate_bot_identity(me.id, &me).unwrap_err();
        assert!(err.contains("9066870135"));
        assert!(err.contains("@my_pvault_bot"));
        assert!(err.contains("personal Telegram user id"));
    }

    #[test]
    fn check_accepts_personal_user_id() {
        let me = User {
            id: 9_066_870_135,
            is_bot: true,
            username: Some("my_pvault_bot".into()),
        };
        assert_eq!(
            validate_bot_identity(138_137_157, &me).unwrap(),
            "@my_pvault_bot"
        );
    }
}
