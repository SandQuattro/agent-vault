//! `pvault-tg` configuration (`config.toml`).
//!
//! Every file the bridge reads secrets from (the config itself, a `.seed`
//! key, the key password file and the bot token file) must be a regular
//! file, not a symlink, owned by the effective UID with no group / other
//! permission bits. A `.psk` key only needs the ownership checks.

use std::path::{Path, PathBuf};

use pentimento_agent_vault::approver::key::{check_owned_file, check_private_file};
use pentimento_agent_vault::approver::wire::is_valid_approver_name;
use pentimento_agent_vault::{fs_io, ErrorCode, PvError, PvResult};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Environment variable that overrides `bot_token_file`.
pub const BOT_TOKEN_ENV: &str = "PVAULT_TG_BOT_TOKEN";

/// Upper bound on `config.toml`.
const MAX_CONFIG_BYTES: usize = 64 * 1024;
/// Upper bound on the bot token file.
const MAX_TOKEN_FILE_BYTES: usize = 4096;

/// What the bridge may do with approvals.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    /// Cards carry Approve / Deny buttons.
    Approve,
    /// Cards are informational only.
    #[default]
    NotifyOnly,
}

/// The parsed `config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The only Telegram user (and private chat) the bridge talks to.
    pub allowed_user_id: i64,
    /// The `[[approvers]]` name this bridge authenticates as.
    pub approver_name: String,
    /// The approver signing key: a `.seed` or a `.psk`.
    pub key_file: PathBuf,
    /// Password file for a `.psk` key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_password_file: Option<PathBuf>,
    /// Bot token file, used unless [`BOT_TOKEN_ENV`] is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bot_token_file: Option<PathBuf>,
    #[serde(default)]
    pub mode: Mode,
    /// Announce vault lock / unlock transitions in the chat.
    #[serde(default)]
    pub notify_lock_events: bool,
}

fn usage(msg: impl Into<String>) -> PvError {
    PvError::new(ErrorCode::Usage, msg)
}

/// `$XDG_CONFIG_HOME/pvault-tg/config.toml` (an absolute, non-empty
/// `XDG_CONFIG_HOME` only), else `~/.config/pvault-tg/config.toml`.
pub fn default_config_path(
    xdg_config_home: Option<PathBuf>,
    home: Option<PathBuf>,
) -> PvResult<PathBuf> {
    let base =
        match (xdg_config_home.filter(|p| p.is_absolute()), home) {
            (Some(xdg), _) => xdg,
            (None, Some(home)) if !home.as_os_str().is_empty() => home.join(".config"),
            _ => return Err(usage(
                "cannot locate the config: neither XDG_CONFIG_HOME nor HOME is set (use --config)",
            )),
        };
    Ok(base.join("pvault-tg").join("config.toml"))
}

/// Loads `path` (private-file checks, then strict TOML parsing, then
/// [`validate`]). Every error names the offending file.
pub fn load_config(path: &Path) -> PvResult<Config> {
    let named = |e: PvError| {
        let shown = path.display().to_string();
        if e.message.contains(&shown) {
            e
        } else {
            PvError::new(e.code, format!("{shown}: {}", e.message))
        }
    };
    check_private_file(path).map_err(named)?;
    let bytes = fs_io::read_regular_bounded(path, MAX_CONFIG_BYTES).map_err(named)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| named(usage("not valid UTF-8")))?;
    let cfg: Config = toml::from_str(text)
        .map_err(|e| named(usage(format!("invalid config: {}", e.message()))))?;
    validate(&cfg).map_err(named)?;
    Ok(cfg)
}

/// Semantic checks: `allowed_user_id > 0`, the approver name grammar, and
/// the file checks on `key_file`, `key_password_file` and `bot_token_file`.
pub fn validate(cfg: &Config) -> PvResult<()> {
    if cfg.allowed_user_id <= 0 {
        return Err(usage("allowed_user_id must be a positive Telegram user id"));
    }
    if !is_valid_approver_name(&cfg.approver_name) {
        return Err(usage("approver_name must match ^[a-z0-9][a-z0-9_-]{0,63}$"));
    }
    if is_seed_path(&cfg.key_file) {
        check_private_file(&cfg.key_file)?;
    } else {
        check_owned_file(&cfg.key_file)?;
    }
    for p in [&cfg.key_password_file, &cfg.bot_token_file]
        .into_iter()
        .flatten()
    {
        check_private_file(p)?;
    }
    Ok(())
}

fn is_seed_path(p: &Path) -> bool {
    p.extension().is_some_and(|e| e == "seed")
}

/// The bot token: a non-empty `env_token` (from [`BOT_TOKEN_ENV`]) wins,
/// else the first trimmed line of `bot_token_file`.
pub fn load_bot_token(cfg: &Config, env_token: Option<String>) -> PvResult<Zeroizing<String>> {
    let env_token = env_token.map(Zeroizing::new);
    if let Some(tok) = env_token
        .as_ref()
        .map(|t| t.trim())
        .filter(|t| !t.is_empty())
    {
        return Ok(Zeroizing::new(tok.to_owned()));
    }
    let Some(path) = &cfg.bot_token_file else {
        return Err(usage(
            "no bot token source (set PVAULT_TG_BOT_TOKEN or bot_token_file)",
        ));
    };
    check_private_file(path)?;
    let bytes = fs_io::read_regular_bounded(path, MAX_TOKEN_FILE_BYTES)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| usage(format!("{} is not valid UTF-8", path.display())))?;
    let tok = text.lines().next().unwrap_or_default().trim();
    if tok.is_empty() {
        return Err(usage(format!("{} holds no bot token", path.display())));
    }
    Ok(Zeroizing::new(tok.to_owned()))
}

/// Writes `cfg` to `path` with mode `0600`; never overwrites.
pub fn write_initial_config(path: &Path, cfg: &Config) -> PvResult<()> {
    let text = toml::to_string(cfg)
        .map_err(|e| PvError::new(ErrorCode::IoError, format!("cannot encode config: {e}")))?;
    fs_io::write_atomic(path, text.as_bytes(), 0o600, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};

    fn write_mode(path: &Path, data: &str, mode: u32) {
        std::fs::write(path, data).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// A config dir with a `0600` key file and token file; returns the
    /// config path (not yet written) and the minimal valid TOML.
    fn fixture(dir: &Path) -> (PathBuf, String) {
        let key = dir.join("telegram.seed");
        write_mode(&key, "dummy seed\n", 0o600);
        let token = dir.join("bot.token");
        write_mode(&token, "  123:file-token  \nsecond line\n", 0o600);
        let toml = format!(
            "allowed_user_id = 42\napprover_name = \"telegram\"\nkey_file = \"{}\"\nbot_token_file = \"{}\"\n",
            key.display(),
            token.display()
        );
        (dir.join("config.toml"), toml)
    }

    #[test]
    fn rejects_group_or_world_readable_config() {
        let dir = tempfile::tempdir().unwrap();
        let (path, toml) = fixture(dir.path());
        for mode in [0o640, 0o604, 0o660] {
            write_mode(&path, &toml, mode);
            let err = load_config(&path).unwrap_err();
            assert!(err.message.contains(&path.display().to_string()), "{err:?}");
        }
        write_mode(&path, &toml, 0o600);
        load_config(&path).unwrap();
        // A group-readable key / token file is refused too, naming that file.
        let token = dir.path().join("bot.token");
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = load_config(&path).unwrap_err();
        assert!(err.message.contains("bot.token"), "{err:?}");
    }

    #[test]
    fn rejects_symlinked_files() {
        let dir = tempfile::tempdir().unwrap();
        let (path, toml) = fixture(dir.path());
        let real = dir.path().join("real.toml");
        write_mode(&real, &toml, 0o600);
        std::os::unix::fs::symlink(&real, &path).unwrap();
        let err = load_config(&path).unwrap_err();
        assert!(err.message.contains("symlink"), "{err:?}");

        // A symlinked key file is refused even when the config is fine.
        let real_key = dir.path().join("real.seed");
        write_mode(&real_key, "dummy\n", 0o600);
        let link_key = dir.path().join("link.seed");
        std::os::unix::fs::symlink(&real_key, &link_key).unwrap();
        let cfg_path = dir.path().join("other.toml");
        let toml = toml.replace(
            &dir.path().join("telegram.seed").display().to_string(),
            &link_key.display().to_string(),
        );
        write_mode(&cfg_path, &toml, 0o600);
        let err = load_config(&cfg_path).unwrap_err();
        assert!(err.message.contains("symlink"), "{err:?}");
        assert!(err.message.contains("link.seed"), "{err:?}");
    }

    #[test]
    fn rejects_unknown_keys() {
        let dir = tempfile::tempdir().unwrap();
        let (path, toml) = fixture(dir.path());
        write_mode(&path, &format!("{toml}chat_id = 42\n"), 0o600);
        let err = load_config(&path).unwrap_err();
        assert!(err.message.contains("chat_id"), "{err:?}");
        assert!(err.message.contains(&path.display().to_string()), "{err:?}");
    }

    #[test]
    fn rejects_zero_user_id() {
        let dir = tempfile::tempdir().unwrap();
        let (path, toml) = fixture(dir.path());
        for bad in ["0", "-5"] {
            let t = toml.replace("allowed_user_id = 42", &format!("allowed_user_id = {bad}"));
            write_mode(&path, &t, 0o600);
            let err = load_config(&path).unwrap_err();
            assert!(err.message.contains("allowed_user_id"), "{err:?}");
        }
        // Telegram user ids exceed u32::MAX.
        let t = toml.replace("allowed_user_id = 42", "allowed_user_id = 7000000000");
        write_mode(&path, &t, 0o600);
        assert_eq!(load_config(&path).unwrap().allowed_user_id, 7_000_000_000);
    }

    #[test]
    fn requires_a_token_source() {
        let dir = tempfile::tempdir().unwrap();
        let (path, toml) = fixture(dir.path());
        let t: String = toml
            .lines()
            .filter(|l| !l.starts_with("bot_token_file"))
            .map(|l| format!("{l}\n"))
            .collect();
        write_mode(&path, &t, 0o600);
        let cfg = load_config(&path).unwrap();
        assert_eq!(cfg.bot_token_file, None);
        let err = load_bot_token(&cfg, None).unwrap_err();
        assert_eq!(
            err.message,
            "no bot token source (set PVAULT_TG_BOT_TOKEN or bot_token_file)"
        );
        assert_eq!(err.code, pentimento_agent_vault::ErrorCode::Usage);
        // An empty environment variable is not a source either.
        assert!(load_bot_token(&cfg, Some(String::new())).is_err());
    }

    #[test]
    fn env_token_wins_over_file() {
        let dir = tempfile::tempdir().unwrap();
        let (path, toml) = fixture(dir.path());
        write_mode(&path, &toml, 0o600);
        let cfg = load_config(&path).unwrap();
        let tok = load_bot_token(&cfg, Some("999:env-token".to_owned())).unwrap();
        assert_eq!(tok.as_str(), "999:env-token");
        let tok = load_bot_token(&cfg, None).unwrap();
        assert_eq!(tok.as_str(), "123:file-token");
        assert_eq!(BOT_TOKEN_ENV, "PVAULT_TG_BOT_TOKEN");
    }

    #[test]
    fn default_mode_is_notify_only() {
        let dir = tempfile::tempdir().unwrap();
        let (path, toml) = fixture(dir.path());
        write_mode(&path, &toml, 0o600);
        let cfg = load_config(&path).unwrap();
        assert_eq!(cfg.mode, Mode::NotifyOnly);
        assert_eq!(Mode::default(), Mode::NotifyOnly);
        assert!(!cfg.notify_lock_events);
        assert_eq!(cfg.key_password_file, None);

        write_mode(&path, &format!("{toml}mode = \"approve\"\n"), 0o600);
        assert_eq!(load_config(&path).unwrap().mode, Mode::Approve);
        write_mode(&path, &format!("{toml}mode = \"notify-only\"\n"), 0o600);
        assert_eq!(load_config(&path).unwrap().mode, Mode::NotifyOnly);
        write_mode(&path, &format!("{toml}mode = \"yolo\"\n"), 0o600);
        assert!(load_config(&path).is_err());
    }

    #[test]
    fn default_path_prefers_xdg() {
        let got = default_config_path(Some("/x/cfg".into()), Some("/home/me".into())).unwrap();
        assert_eq!(got, PathBuf::from("/x/cfg/pvault-tg/config.toml"));
        let got = default_config_path(None, Some("/home/me".into())).unwrap();
        assert_eq!(got, PathBuf::from("/home/me/.config/pvault-tg/config.toml"));
        // An empty or relative XDG_CONFIG_HOME is ignored (XDG base dir spec).
        let got = default_config_path(Some("".into()), Some("/home/me".into())).unwrap();
        assert_eq!(got, PathBuf::from("/home/me/.config/pvault-tg/config.toml"));
        let got = default_config_path(Some("rel".into()), Some("/home/me".into())).unwrap();
        assert_eq!(got, PathBuf::from("/home/me/.config/pvault-tg/config.toml"));
        assert!(default_config_path(None, None).is_err());
    }

    #[test]
    fn write_initial_config_round_trips_and_never_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let (path, _) = fixture(dir.path());
        let cfg = Config {
            allowed_user_id: 42,
            approver_name: "telegram".to_owned(),
            key_file: dir.path().join("telegram.seed"),
            key_password_file: None,
            bot_token_file: Some(dir.path().join("bot.token")),
            mode: Mode::Approve,
            notify_lock_events: false,
        };
        write_initial_config(&path, &cfg).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(load_config(&path).unwrap(), cfg);
        assert!(write_initial_config(&path, &cfg).is_err());
    }
}
