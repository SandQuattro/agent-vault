//! `pvault-tg`: the Telegram approval bridge binary.
//!
//! Exit codes: `0` success (and `--help` / `--version`), `1` an error
//! (printed as `pvault-tg: <code>: <message>` on stderr), `2` a usage error.
#![deny(unsafe_code)]

use std::io::Write as _;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use pentimento_agent_vault::approver::key::{
    fingerprint_of, generate_approver_key, read_new_key_password, write_psk_file,
    write_public_key_file, write_seed_file,
};
use pentimento_agent_vault::approver::wire::is_valid_approver_name;
use pentimento_agent_vault::{ErrorCode, PvError, PvResult};
use pentimento_core::crypto::symmetric::KdfProfile;
use pvault_tg::config::{default_config_path, write_initial_config, Config, Mode};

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
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("pvault-tg: {}: {}", err.code.as_str(), err.message);
            ExitCode::from(1)
        }
    }
}
