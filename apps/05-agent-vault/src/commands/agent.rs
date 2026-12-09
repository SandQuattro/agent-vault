//! `pvault agent-env [--shell bash|zsh|fish] [--socket NAME]` and
//! `pvault agent-launch [--socket NAME] -- <harness>...`.
//!
//! `agent-env` prints shell code that puts the shims directory first on `PATH`
//! and points `PVAULT_AGENT_SOCKET` at the agent socket. `agent-launch` execs
//! the harness with the same two changes and with every known token env var
//! (the common token names plus every `[tools.*.env]` name of the global
//! policy and of the project manifests above the cwd) removed, so the agent
//! never sees the raw credentials the broker injects into tools.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use crate::cli;
use crate::fs_io;
use crate::paths::PvPaths;
use crate::policy::presets::COMMON_TOKEN_ENV;
use crate::policy::schema::{MAX_GLOBAL_POLICY_LEN, MAX_MANIFEST_LEN};
use crate::{ErrorCode, PvError, PvResult};

/// Env var the shim client reads for the agent socket path.
pub const AGENT_SOCKET_ENV: &str = "PVAULT_AGENT_SOCKET";
/// Project manifest file name.
const MANIFEST_NAME: &str = ".pvault.toml";

/// Shell syntax for [`agent_env_script`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellKind {
    Bash,
    Zsh,
    Fish,
}

impl std::str::FromStr for ShellKind {
    type Err = PvError;

    fn from_str(s: &str) -> PvResult<Self> {
        match s {
            "bash" => Ok(Self::Bash),
            "zsh" => Ok(Self::Zsh),
            "fish" => Ok(Self::Fish),
            other => Err(PvError::new(
                ErrorCode::Usage,
                format!("unsupported shell {other:?} (expected bash, zsh or fish)"),
            )),
        }
    }
}

/// Shell code exporting `PATH=<shims_dir>:$PATH` and
/// `PVAULT_AGENT_SOCKET=<socket>`, with both paths quoted for `shell`.
pub fn agent_env_script(shell: ShellKind, shims_dir: &Path, socket: &Path) -> String {
    let shims = shims_dir.to_string_lossy();
    let sock = socket.to_string_lossy();
    match shell {
        ShellKind::Bash | ShellKind::Zsh => format!(
            "export PATH=\"{}:$PATH\"\nexport {AGENT_SOCKET_ENV}=\"{}\"\n",
            posix_dq_escape(&shims),
            posix_dq_escape(&sock)
        ),
        ShellKind::Fish => format!(
            "set -gx PATH {} $PATH\nset -gx {AGENT_SOCKET_ENV} {}\n",
            fish_sq_quote(&shims),
            fish_sq_quote(&sock)
        ),
    }
}

/// Escapes `s` for the inside of a POSIX double-quoted string: `\`, `"`, `$`
/// and `` ` `` get a backslash, so nothing expands or terminates the quote.
fn posix_dq_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '\\' | '"' | '$' | '`') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// `s` as a fish single-quoted string (only `\` and `'` are special inside).
fn fish_sq_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for c in s.chars() {
        if matches!(c, '\\' | '\'') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('\'');
    out
}

/// Env names `agent-launch` strips: [`COMMON_TOKEN_ENV`], every
/// `[tools.*.env]` key of the on-disk global policy, and every
/// `[tools.*.env]` key of each `.pvault.toml` from `cwd` up to the user home
/// (or `/` when `cwd` is outside it). Files are parsed best-effort and are
/// not signature-verified: this list only removes variables.
///
/// [`COMMON_TOKEN_ENV`]: crate::policy::presets::COMMON_TOKEN_ENV
pub fn strip_list(paths: &PvPaths, cwd: &Path) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = COMMON_TOKEN_ENV.iter().map(|s| (*s).to_owned()).collect();
    insert_env_names(&paths.policy_toml(), MAX_GLOBAL_POLICY_LEN, &mut out);
    let user_home = paths.user_home();
    let stop = if cwd.starts_with(&user_home) {
        user_home
    } else {
        PathBuf::from("/")
    };
    for dir in cwd.ancestors() {
        insert_env_names(&dir.join(MANIFEST_NAME), MAX_MANIFEST_LEN, &mut out);
        if dir == stop {
            break;
        }
    }
    out
}

/// Adds every `[tools.*.env]` key of the TOML file at `path` to `out`;
/// a missing, oversized, non-regular or malformed file adds nothing.
fn insert_env_names(path: &Path, max_len: usize, out: &mut BTreeSet<String>) {
    let Ok(Some(bytes)) = fs_io::read_regular_bounded_opt(path, max_len) else {
        return;
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return;
    };
    let Ok(table) = toml::from_str::<toml::Table>(text) else {
        return;
    };
    let Some(tools) = table.get("tools").and_then(toml::Value::as_table) else {
        return;
    };
    for tool in tools.values() {
        if let Some(env) = tool
            .as_table()
            .and_then(|t| t.get("env"))
            .and_then(toml::Value::as_table)
        {
            out.extend(env.keys().cloned());
        }
    }
}

/// The harness environment: `current` minus every name in `strip`, with
/// `PVAULT_AGENT_SOCKET=<socket>` and `PATH=<shims_dir>[:<old PATH>]`.
pub fn launch_env(
    current: impl Iterator<Item = (OsString, OsString)>,
    shims_dir: &Path,
    socket: &Path,
    strip: &BTreeSet<String>,
) -> Vec<(OsString, OsString)> {
    let mut old_path: Option<OsString> = None;
    let mut env: Vec<(OsString, OsString)> = Vec::new();
    for (k, v) in current {
        if k == "PATH" {
            old_path = Some(v);
            continue;
        }
        if k == AGENT_SOCKET_ENV || k.to_str().is_some_and(|n| strip.contains(n)) {
            continue;
        }
        env.push((k, v));
    }
    let mut path = shims_dir.as_os_str().to_owned();
    if let Some(old) = old_path.filter(|p| !p.is_empty()) {
        path.push(":");
        path.push(old);
    }
    env.push((OsString::from("PATH"), path));
    env.push((
        OsString::from(AGENT_SOCKET_ENV),
        socket.as_os_str().to_owned(),
    ));
    env
}

fn agent_socket(paths: &PvPaths, name: Option<&str>) -> PvResult<PathBuf> {
    match name {
        Some(name) => paths.named_agent_sock(name),
        None => Ok(paths.agent_sock()),
    }
}

/// `pvault agent-env`.
pub fn run_agent_env(paths: &PvPaths, args: &cli::AgentEnvArgs) -> PvResult<()> {
    let shell: ShellKind = args.shell.parse()?;
    let socket = agent_socket(paths, args.socket.as_deref())?;
    print!("{}", agent_env_script(shell, &paths.shims_dir(), &socket));
    std::io::stdout().flush()?;
    Ok(())
}

/// `pvault agent-launch`: replaces this process with the harness.
pub fn run_agent_launch(
    paths: &PvPaths,
    args: &cli::AgentLaunchArgs,
) -> PvResult<std::convert::Infallible> {
    use std::os::unix::process::CommandExt as _;

    let socket = agent_socket(paths, args.socket.as_deref())?;
    let (program, rest) = args
        .harness
        .split_first()
        .ok_or_else(|| PvError::new(ErrorCode::Usage, "missing harness command"))?;
    let cwd = std::env::current_dir()?;
    let strip = strip_list(paths, &cwd);
    let env = launch_env(std::env::vars_os(), &paths.shims_dir(), &socket, &strip);
    let err = std::process::Command::new(program)
        .args(rest)
        .env_clear()
        .envs(env)
        .exec();
    Err(PvError::new(
        ErrorCode::IoError,
        format!("cannot exec {}: {err}", Path::new(program).display()),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn agent_env_bash_zsh_fish_format_and_quoting() {
        let shims = Path::new("/home/u/.pvault/shims");
        let sock = Path::new("/home/u/.pvault/run/agent.sock");
        let bash = agent_env_script(ShellKind::Bash, shims, sock);
        assert_eq!(
            bash,
            "export PATH=\"/home/u/.pvault/shims:$PATH\"\n\
             export PVAULT_AGENT_SOCKET=\"/home/u/.pvault/run/agent.sock\"\n"
        );
        assert_eq!(agent_env_script(ShellKind::Zsh, shims, sock), bash);
        assert_eq!(
            agent_env_script(ShellKind::Fish, shims, sock),
            "set -gx PATH '/home/u/.pvault/shims' $PATH\n\
             set -gx PVAULT_AGENT_SOCKET '/home/u/.pvault/run/agent.sock'\n"
        );

        let nasty = Path::new("/h/a b\"$(x)`y`\\z'q");
        let bash = agent_env_script(ShellKind::Bash, nasty, nasty);
        assert_eq!(
            bash,
            "export PATH=\"/h/a b\\\"\\$(x)\\`y\\`\\\\z'q:$PATH\"\n\
             export PVAULT_AGENT_SOCKET=\"/h/a b\\\"\\$(x)\\`y\\`\\\\z'q\"\n"
        );
        assert_eq!(
            agent_env_script(ShellKind::Fish, nasty, nasty),
            "set -gx PATH '/h/a b\"$(x)`y`\\\\z\\'q' $PATH\n\
             set -gx PVAULT_AGENT_SOCKET '/h/a b\"$(x)`y`\\\\z\\'q'\n"
        );

        // The bash form round-trips through a real shell when one exists.
        if Path::new("/bin/sh").exists() {
            let script = format!(
                "{}printf '%s\\n%s' \"$PATH\" \"$PVAULT_AGENT_SOCKET\"",
                agent_env_script(ShellKind::Bash, nasty, nasty)
            );
            let out = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(&script)
                .env("PATH", "/usr/bin:/bin")
                .output()
                .unwrap();
            assert!(out.status.success());
            let text = String::from_utf8(out.stdout).unwrap();
            let (path, sock) = text.split_once('\n').unwrap();
            assert_eq!(path, format!("{}:/usr/bin:/bin", nasty.display()));
            assert_eq!(sock, nasty.to_str().unwrap());
        }

        assert_eq!("bash".parse::<ShellKind>().unwrap(), ShellKind::Bash);
        assert_eq!("zsh".parse::<ShellKind>().unwrap(), ShellKind::Zsh);
        assert_eq!("fish".parse::<ShellKind>().unwrap(), ShellKind::Fish);
        for bad in ["", "sh", "Bash", "pwsh"] {
            assert_eq!(
                bad.parse::<ShellKind>().unwrap_err().code,
                ErrorCode::Usage,
                "{bad:?}"
            );
        }
    }

    fn os(k: &str, v: &str) -> (OsString, OsString) {
        (OsString::from(k), OsString::from(v))
    }

    fn get<'a>(env: &'a [(OsString, OsString)], k: &str) -> Vec<&'a OsString> {
        env.iter().filter(|(n, _)| n == k).map(|(_, v)| v).collect()
    }

    #[test]
    fn launch_env_prefixes_path_sets_socket_strips_tokens() {
        let strip: BTreeSet<String> = ["GH_TOKEN", "MY_SECRET"]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        let current = vec![
            os("HOME", "/home/u"),
            os("GH_TOKEN", "ghp_x"),
            os("MY_SECRET", "s"),
            os("gh_token", "lower-case is a different name"),
            os("PATH", "/usr/bin:/bin"),
            os(AGENT_SOCKET_ENV, "/old/sock"),
            os("TERM", "xterm"),
        ];
        let env = launch_env(
            current.into_iter(),
            Path::new("/p/shims"),
            Path::new("/p/run/agent.sock"),
            &strip,
        );
        assert!(get(&env, "GH_TOKEN").is_empty());
        assert!(get(&env, "MY_SECRET").is_empty());
        assert_eq!(get(&env, "gh_token").len(), 1);
        assert_eq!(get(&env, "HOME"), [&OsString::from("/home/u")]);
        assert_eq!(get(&env, "TERM"), [&OsString::from("xterm")]);
        assert_eq!(
            get(&env, "PATH"),
            [&OsString::from("/p/shims:/usr/bin:/bin")]
        );
        assert_eq!(
            get(&env, AGENT_SOCKET_ENV),
            [&OsString::from("/p/run/agent.sock")]
        );

        // No / empty PATH: the shims directory alone.
        for current in [vec![os("HOME", "/h")], vec![os("PATH", "")]] {
            let env = launch_env(
                current.into_iter(),
                Path::new("/p/shims"),
                Path::new("/s"),
                &BTreeSet::new(),
            );
            assert_eq!(get(&env, "PATH"), [&OsString::from("/p/shims")]);
            assert_eq!(get(&env, AGENT_SOCKET_ENV), [&OsString::from("/s")]);
        }

        // Non-UTF-8 names and values pass through untouched.
        {
            use std::os::unix::ffi::OsStringExt;
            let k = OsString::from_vec(vec![b'X', 0xff]);
            let v = OsString::from_vec(vec![0xfe, b'v']);
            let env = launch_env(
                vec![(k.clone(), v.clone())].into_iter(),
                Path::new("/p/shims"),
                Path::new("/s"),
                &strip,
            );
            assert!(env.contains(&(k, v)));
        }
    }

    #[test]
    fn strip_list_includes_policy_and_manifest_env_names() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let user_home = root.join("h");
        let paths = PvPaths::new(root.join("p"), user_home.clone());
        let proj = user_home.join("src").join("proj");
        let sub = proj.join("sub");
        fs::create_dir_all(&sub).unwrap();
        fs::create_dir_all(paths.home()).unwrap();

        // Missing files: just the common names.
        let base: BTreeSet<String> = COMMON_TOKEN_ENV.iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(strip_list(&paths, &sub), base);

        fs::write(
            paths.policy_toml(),
            "schema = 1\nversion = 3\n\
             [tools.gh]\nexec = \"/usr/bin/gh\"\n\
             [tools.gh.env]\nGH_ENTERPRISE_TOKEN = { secret = \"gh\" }\n\
             [tools.psql.env]\nPGPASSFILE_X = \"v\"\n",
        )
        .unwrap();
        fs::write(
            proj.join(MANIFEST_NAME),
            "schema = 1\nversion = 1\nworkspace = \"x\"\n\
             [tools.gh.env]\nPROJECT_TOKEN = { secret = \"p\" }\n",
        )
        .unwrap();
        fs::write(
            user_home.join(MANIFEST_NAME),
            "[tools.wrangler.env]\nHOME_LEVEL_TOKEN = \"x\"\n",
        )
        .unwrap();
        // Above the user home: never read.
        fs::write(
            root.join(MANIFEST_NAME),
            "[tools.x.env]\nOUTSIDE_TOKEN = \"x\"\n",
        )
        .unwrap();
        // A broken manifest in between is ignored (best effort).
        fs::write(user_home.join("src").join(MANIFEST_NAME), "[[[ nope").unwrap();

        let got = strip_list(&paths, &sub);
        let mut want = base.clone();
        for n in [
            "GH_ENTERPRISE_TOKEN",
            "PGPASSFILE_X",
            "PROJECT_TOKEN",
            "HOME_LEVEL_TOKEN",
        ] {
            want.insert(n.to_owned());
        }
        assert_eq!(got, want);

        // Outside the user home the walk goes up to `/`.
        let side = root.join("side");
        fs::create_dir_all(&side).unwrap();
        let got = strip_list(&paths, &side);
        assert!(got.contains("OUTSIDE_TOKEN"), "{got:?}");
        assert!(got.contains("GH_ENTERPRISE_TOKEN"));
        assert!(!got.contains("PROJECT_TOKEN"));
    }
}
