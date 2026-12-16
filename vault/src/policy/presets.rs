//! Compiled-in tool presets (`preset_version = 1`), immutable hardening env,
//! forbidden executable / env-name lists, and harness token env lists.
//!
//! All data here is transcribed verbatim from the Stage 5 spec sections
//! "Presets", "Child environment" and "Harness integration". Multi-word
//! command prefixes are stored as token arrays (`repo view` →
//! `["repo", "view"]`).

/// Version of the compiled-in preset tables.
pub const PRESET_VERSION: u32 = 1;

/// A compiled-in preset name. The serde wire form equals [`PresetName::as_str`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PresetName {
    Gh,
    Wrangler,
    Aws,
    Psql,
    Stripe,
}

impl PresetName {
    /// Every preset, in spec table order.
    pub const ALL: [PresetName; 5] = [
        PresetName::Gh,
        PresetName::Wrangler,
        PresetName::Aws,
        PresetName::Psql,
        PresetName::Stripe,
    ];

    /// The lowercase preset name.
    pub fn as_str(&self) -> &'static str {
        match self {
            PresetName::Gh => "gh",
            PresetName::Wrangler => "wrangler",
            PresetName::Aws => "aws",
            PresetName::Psql => "psql",
            PresetName::Stripe => "stripe",
        }
    }

    /// Parses an exact (case-sensitive) lowercase preset name.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.as_str() == s)
    }
}

/// One compiled-in preset's rule table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preset {
    pub name: PresetName,
    pub allow_prefixes: &'static [&'static [&'static str]],
    pub leading_options: &'static [&'static str],
    pub max_extra_positionals: Option<u32>,
    pub deny_prefixes: &'static [&'static [&'static str]],
    pub deny_options: &'static [&'static str],
    pub deny_tokens: &'static [&'static str],
    pub approve_prefixes: &'static [&'static [&'static str]],
    pub approve_tokens_ci: &'static [&'static str],
    pub path_exempt_prefixes: &'static [&'static [&'static str]],
    pub static_env: &'static [(&'static str, &'static str)],
    pub immutable_env: &'static [(&'static str, &'static str)],
    /// Exact `[tools.X.env]` / manifest allowlist for otherwise-forbidden names
    /// (never allowed in `pass_env`).
    pub env_allowlist: &'static [&'static str],
    /// Names that must be present as static (`literal:`) env in the effective
    /// merged `env`.
    pub required_static_env: &'static [&'static str],
    pub force_stdin_false: bool,
    /// GNU `getopt_long` option parsing (single-character long-option
    /// abbreviations are accepted by the tool). True only for `psql`.
    pub getopt_long: bool,
}

static GH: Preset = Preset {
    name: PresetName::Gh,
    allow_prefixes: &[
        &["pr"],
        &["issue"],
        &["repo", "view"],
        &["repo", "delete"],
        &["release", "create"],
        &["run"],
        &["status"],
        &["search"],
        &["api"],
        &["secret"],
        &["workflow", "run"],
    ],
    leading_options: &[],
    max_extra_positionals: None,
    deny_prefixes: &[
        &["auth"],
        &["extension"],
        &["ext"],
        &["alias"],
        &["config"],
        &["codespace"],
        &["cs"],
        &["gist", "create"],
        &["ssh-key"],
        &["gpg-key"],
    ],
    deny_options: &["--hostname", "--debug"],
    deny_tokens: &[],
    approve_prefixes: &[
        &["pr", "checkout"],
        &["repo", "delete"],
        &["release", "create"],
        &["secret"],
        &["workflow", "run"],
        &["api"],
    ],
    // `gh pr merge` runs without approval; `--admin` bypasses branch protection.
    approve_tokens_ci: &["--admin", "--admin=*"],
    path_exempt_prefixes: &[&["api"]],
    static_env: &[("GH_PROMPT_DISABLED", "1"), ("GH_NO_UPDATE_NOTIFIER", "1")],
    immutable_env: &[],
    env_allowlist: &[
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "GH_REPO",
        "GH_PROMPT_DISABLED",
        "GH_NO_UPDATE_NOTIFIER",
        "GH_DEBUG",
    ],
    required_static_env: &[],
    force_stdin_false: false,
    getopt_long: false,
};

static WRANGLER: Preset = Preset {
    name: PresetName::Wrangler,
    allow_prefixes: &[
        &["whoami"],
        &["tail"],
        &["d1"],
        &["kv"],
        &["r2"],
        &["pages"],
        &["deploy"],
        &["publish"],
        &["delete"],
        &["deployments"],
        &["versions"],
        &["secret"],
        &["dev"],
    ],
    leading_options: &[],
    max_extra_positionals: None,
    deny_prefixes: &[&["login"], &["logout"], &["config"]],
    deny_options: &["--config", "-c", "--cwd", "--env-file"],
    deny_tokens: &[],
    approve_prefixes: &[
        &["deploy"],
        &["publish"],
        &["delete"],
        &["secret"],
        &["versions", "deploy"],
        &["versions", "upload"],
        &["pages", "deploy"],
        &["pages", "functions"],
        &["pages", "dev"],
        &["dev"],
    ],
    approve_tokens_ci: &[],
    path_exempt_prefixes: &[],
    static_env: &[("WRANGLER_SEND_METRICS", "false")],
    immutable_env: &[(
        "CLOUDFLARE_API_BASE_URL",
        "https://api.cloudflare.com/client/v4",
    )],
    env_allowlist: &[
        "CLOUDFLARE_API_TOKEN",
        "CLOUDFLARE_ACCOUNT_ID",
        "WRANGLER_SEND_METRICS",
    ],
    required_static_env: &[],
    force_stdin_false: false,
    getopt_long: false,
};

static AWS: Preset = Preset {
    name: PresetName::Aws,
    allow_prefixes: &[
        &["sts", "get-caller-identity"],
        &["s3", "ls"],
        &["s3", "cp"],
        &["s3", "rm"],
        &["s3", "rb"],
        &["ec2", "describe-*"],
        &["ec2", "terminate-instances"],
        &["s3api", "put-bucket-policy"],
        &["logs"],
        &["cloudformation"],
    ],
    leading_options: &[],
    max_extra_positionals: None,
    deny_prefixes: &[
        &["configure"],
        &["sts", "get-session-token"],
        &["sts", "get-federation-token"],
        &["ecr", "get-login-password"],
    ],
    deny_options: &["--endpoint-url", "--debug", "--profile"],
    deny_tokens: &[],
    approve_prefixes: &[],
    approve_tokens_ci: &["delete*", "terminate*", "put-*-policy", "rm", "rb"],
    path_exempt_prefixes: &[],
    static_env: &[("AWS_PAGER", "")],
    immutable_env: &[],
    env_allowlist: &[
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "AWS_REGION",
        "AWS_DEFAULT_REGION",
    ],
    required_static_env: &[],
    force_stdin_false: false,
    getopt_long: false,
};

static PSQL: Preset = Preset {
    name: PresetName::Psql,
    allow_prefixes: &[&["-c"], &["--command"]],
    leading_options: &["-c", "--command"],
    max_extra_positionals: Some(0),
    deny_prefixes: &[],
    deny_options: &[
        "-h",
        "--host",
        "-p",
        "--port",
        "-f",
        "--file",
        "-o",
        "--output",
        "-L",
        "--log-file",
        "-P",
        "--pset",
        "-d",
        "--dbname",
        "-U",
        "--username",
        "-v",
        "--set",
        "--variable",
        "-w",
        "-W",
    ],
    deny_tokens: &[
        "*://*",
        "*\\*",
        "*host*",
        "*service*",
        "*passfile*",
        "*sslkey*",
    ],
    approve_prefixes: &[],
    approve_tokens_ci: &[
        "*drop*",
        "*truncate*",
        "*alter*",
        "*copy*",
        "*program*",
        "*delete*",
        "*update*",
        "*insert*",
        "*grant*",
        "*revoke*",
        "*create*",
    ],
    path_exempt_prefixes: &[],
    static_env: &[],
    immutable_env: &[
        ("PGREQUIREAUTH", "scram-sha-256"),
        ("PGSSLMODE", "verify-full"),
        ("PGSSLROOTCERT", "system"),
    ],
    env_allowlist: &[
        "PGHOST",
        "PGPORT",
        "PGDATABASE",
        "PGUSER",
        "PGPASSWORD",
        "PGAPPNAME",
    ],
    required_static_env: &["PGHOST", "PGPORT", "PGDATABASE", "PGUSER"],
    force_stdin_false: true,
    getopt_long: true,
};

static STRIPE: Preset = Preset {
    name: PresetName::Stripe,
    allow_prefixes: &[
        &["customers"],
        &["products"],
        &["prices"],
        &["invoices"],
        &["events"],
        &["logs"],
        &["charges"],
        &["refunds"],
        &["payouts"],
    ],
    leading_options: &[],
    max_extra_positionals: None,
    deny_prefixes: &[&["login"], &["config"], &["listen"]],
    deny_options: &[
        "--api-key",
        "--log-level",
        "--config",
        "-c",
        "--api-base",
        "--connect-base",
    ],
    deny_tokens: &[],
    approve_prefixes: &[
        &["refunds", "create"],
        &["payouts"],
        &["charges", "capture"],
        &["customers", "delete"],
        &["products", "delete"],
        &["prices", "delete"],
    ],
    approve_tokens_ci: &[],
    path_exempt_prefixes: &[],
    static_env: &[("STRIPE_CLI_TELEMETRY_OPTOUT", "1")],
    immutable_env: &[],
    env_allowlist: &["STRIPE_API_KEY"],
    required_static_env: &[],
    force_stdin_false: false,
    getopt_long: false,
};

/// The compiled-in rule table for `name`.
pub fn preset(name: PresetName) -> &'static Preset {
    match name {
        PresetName::Gh => &GH,
        PresetName::Wrangler => &WRANGLER,
        PresetName::Aws => &AWS,
        PresetName::Psql => &PSQL,
        PresetName::Stripe => &STRIPE,
    }
}

/// Extra rules a preset gets when brokered over a Mode C (container) socket.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModeCRules {
    pub extra_deny_options: Vec<&'static str>,
    /// Command prefixes denied on a Mode C socket (unioned into `deny_prefixes`).
    pub extra_deny_prefixes: Vec<Vec<&'static str>>,
    pub extra_approve_prefixes: Vec<Vec<&'static str>>,
    pub immutable_env: Vec<(&'static str, &'static str)>,
    pub required_static_env: Vec<&'static str>,
}

/// Mode C preset rules. `allow_git_workspace` only affects `gh`.
pub fn mode_c_rules(name: PresetName, allow_git_workspace: bool) -> ModeCRules {
    match name {
        PresetName::Gh if allow_git_workspace => ModeCRules {
            extra_approve_prefixes: vec![
                vec!["run", "download"],
                vec!["pr", "create"],
                vec!["pr", "status"],
                vec!["pr", "view"],
                vec!["pr", "checks"],
                vec!["pr", "diff"],
            ],
            ..ModeCRules::default()
        },
        PresetName::Gh => ModeCRules {
            extra_approve_prefixes: vec![vec!["run", "download"]],
            immutable_env: GH_MODE_C_IMMUTABLE_ENV.to_vec(),
            required_static_env: vec!["GH_REPO"],
            ..ModeCRules::default()
        },
        PresetName::Wrangler => ModeCRules {
            extra_deny_prefixes: vec![
                vec!["deploy"],
                vec!["publish"],
                vec!["dev"],
                vec!["versions", "upload"],
                vec!["pages", "dev"],
            ],
            ..ModeCRules::default()
        },
        PresetName::Aws => ModeCRules {
            extra_deny_options: vec!["--recursive", "--follow-symlinks"],
            extra_deny_prefixes: vec![vec!["cloudformation", "package"]],
            ..ModeCRules::default()
        },
        PresetName::Psql | PresetName::Stripe => ModeCRules::default(),
    }
}

/// Mode C `gh` immutables when `allow_git_workspace = false`.
const GH_MODE_C_IMMUTABLE_ENV: [(&str, &str); 2] = [
    ("GIT_DIR", "/nonexistent"),
    ("GIT_CEILING_DIRECTORIES", "/"),
];

/// Immutable base hardening env, applied last (highest precedence).
pub const BASE_HARDENING_ENV: [(&str, &str); 28] = [
    ("GIT_CONFIG_NOSYSTEM", "1"),
    ("GIT_CONFIG_GLOBAL", "/dev/null"),
    ("GIT_EDITOR", "false"),
    ("GIT_SSH_COMMAND", "false"),
    ("GIT_ASKPASS", "false"),
    ("GIT_ALLOW_PROTOCOL", "https"),
    ("GIT_TERMINAL_PROMPT", "0"),
    ("GIT_CONFIG_COUNT", "5"),
    ("GIT_CONFIG_KEY_0", "core.hooksPath"),
    ("GIT_CONFIG_VALUE_0", "/dev/null"),
    ("GIT_CONFIG_KEY_1", "core.fsmonitor"),
    ("GIT_CONFIG_VALUE_1", ""),
    ("GIT_CONFIG_KEY_2", "core.sshCommand"),
    ("GIT_CONFIG_VALUE_2", "false"),
    ("GIT_CONFIG_KEY_3", "protocol.allow"),
    ("GIT_CONFIG_VALUE_3", "never"),
    ("GIT_CONFIG_KEY_4", "credential.helper"),
    ("GIT_CONFIG_VALUE_4", ""),
    ("PAGER", "cat"),
    ("GIT_PAGER", "cat"),
    ("GH_PAGER", "cat"),
    ("PSQL_PAGER", "cat"),
    ("AWS_PAGER", ""),
    ("BROWSER", "false"),
    ("GH_BROWSER", "false"),
    ("EDITOR", "false"),
    ("VISUAL", "false"),
    ("PSQLRC", "/dev/null"),
];

/// Hard-refused standalone `exec` basenames (`*` globs, matched
/// case-insensitively against the tool name and canonical target basename).
pub const FORBIDDEN_EXEC_PATTERNS: [&str; 73] = [
    "sh",
    "bash",
    "zsh",
    "fish",
    "dash",
    "ksh",
    "csh",
    "tcsh",
    "pwsh",
    "busybox",
    "toybox",
    "env",
    "sudo",
    "doas",
    "su",
    "xargs",
    "timeout",
    "nice",
    "nohup",
    "setsid",
    "stdbuf",
    "chroot",
    "unshare",
    "nsenter",
    "script",
    "expect",
    "tclsh",
    "python*",
    "node*",
    "nodejs*",
    "deno",
    "bun",
    "perl*",
    "ruby*",
    "php*",
    "lua*",
    "osascript",
    "npm",
    "npx",
    "pnpm",
    "yarn",
    "make",
    "git",
    "awk",
    "gawk",
    "mawk",
    "sed",
    "find",
    "rsync",
    "tar",
    "vim",
    "nvim",
    "vi",
    "nano",
    "less",
    "more",
    "docker",
    "podman",
    "kubectl",
    "gdb",
    "lldb",
    "strace",
    "ltrace",
    "curl",
    "wget",
    "nc",
    "ncat",
    "socat",
    "ssh",
    "scp",
    "pentimento-agent-vault",
    "pvault",
    "pvaultd",
];

/// True when `basename` matches any [`FORBIDDEN_EXEC_PATTERNS`] glob
/// (ASCII case-insensitive, so `Python3` on a case-insensitive filesystem is
/// still refused).
pub fn is_forbidden_executable(basename: &str) -> bool {
    FORBIDDEN_EXEC_PATTERNS
        .iter()
        .any(|p| glob_match_ci(p, basename))
}

/// Forbidden child env names (`*` globs, matched ASCII case-insensitively).
pub const FORBIDDEN_ENV_PATTERNS: [&str; 47] = [
    "LD_*",
    "DYLD_*",
    "PATH",
    "HOME",
    "SHELL",
    "TMPDIR",
    "USER",
    "LOGNAME",
    "IFS",
    "NODE_OPTIONS",
    "NODE_TLS_REJECT_UNAUTHORIZED",
    "NODE_EXTRA_CA_CERTS",
    "PYTHON*",
    "PERL*",
    "RUBY*",
    "BASH_ENV",
    "BASH_FUNC_*",
    "BASHOPTS",
    "SHELLOPTS",
    "PROMPT_COMMAND",
    "PS4",
    "CDPATH",
    "FPATH",
    "ENV",
    "ZDOTDIR",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "GIT_*",
    "PAGER",
    "BROWSER",
    "EDITOR",
    "VISUAL",
    "*_PROXY",
    "*_CA_*",
    "*TLS*",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "AWS_*",
    "CLOUDFLARE_*",
    "WRANGLER_*",
    "PG*",
    "PSQLRC",
    "PSQL_PAGER",
    "GH_*",
    "GITHUB_*",
    "STRIPE_*",
];

/// True when `name` matches a [`FORBIDDEN_ENV_PATTERNS`] glob or collides
/// (ASCII case-insensitively) with an immutable name: `PATH`, `HOME`,
/// `TMPDIR`, `SHELL`, any [`BASE_HARDENING_ENV`] key, any preset immutable,
/// or any Mode C immutable.
///
/// Per-preset [`Preset::env_allowlist`] exceptions are applied by callers.
pub fn is_forbidden_env_name(name: &str) -> bool {
    const ALWAYS_IMMUTABLE: [&str; 4] = ["PATH", "HOME", "TMPDIR", "SHELL"];
    FORBIDDEN_ENV_PATTERNS
        .iter()
        .any(|p| glob_match_ci(p, name))
        || ALWAYS_IMMUTABLE
            .iter()
            .chain(BASE_HARDENING_ENV.iter().map(|(k, _)| k))
            .chain(GH_MODE_C_IMMUTABLE_ENV.iter().map(|(k, _)| k))
            .chain(
                PresetName::ALL
                    .iter()
                    .flat_map(|n| preset(*n).immutable_env.iter().map(|(k, _)| k)),
            )
            .any(|k| k.eq_ignore_ascii_case(name))
}

/// ASCII case-insensitive `*` glob match (`*` matches any run of bytes,
/// including none; no other metacharacters).
fn glob_match_ci(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0usize, 0usize);
    // Backtrack point: (index after the last `*`, text index it is matched against).
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        match p.get(pi) {
            Some(b'*') => {
                pi += 1;
                star = Some((pi, ti));
            }
            Some(c) if c.eq_ignore_ascii_case(&t[ti]) => {
                pi += 1;
                ti += 1;
            }
            _ => match star {
                Some((sp, st)) => {
                    pi = sp;
                    ti = st + 1;
                    star = Some((sp, st + 1));
                }
                None => return false,
            },
        }
    }
    p[pi..].iter().all(|&c| c == b'*')
}

/// Common token env names stripped by `pvault agent-launch`.
pub const COMMON_TOKEN_ENV: [&str; 10] = [
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "CLOUDFLARE_API_TOKEN",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "PGPASSWORD",
    "STRIPE_API_KEY",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
];

/// Client env names forwarded (after value validation) into the child.
pub const CLIENT_ENV_BASE: [&str; 8] = [
    "TERM", "COLUMNS", "LINES", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "NO_COLOR",
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn toks(p: &[&[&str]]) -> Vec<Vec<String>> {
        p.iter()
            .map(|e| e.iter().map(|s| (*s).to_owned()).collect())
            .collect()
    }

    fn v(words: &[&str]) -> Vec<Vec<String>> {
        words
            .iter()
            .map(|w| w.split(' ').map(str::to_owned).collect())
            .collect()
    }

    #[test]
    fn base_hardening_env_exact_28_in_spec_order() {
        assert_eq!(BASE_HARDENING_ENV.len(), 28);
        // Spec text, verbatim order.
        let spec = "GIT_CONFIG_NOSYSTEM=1, GIT_CONFIG_GLOBAL=/dev/null, GIT_EDITOR=false, \
GIT_SSH_COMMAND=false, GIT_ASKPASS=false, GIT_ALLOW_PROTOCOL=https, GIT_TERMINAL_PROMPT=0, \
GIT_CONFIG_COUNT=5, GIT_CONFIG_KEY_0=core.hooksPath, GIT_CONFIG_VALUE_0=/dev/null, \
GIT_CONFIG_KEY_1=core.fsmonitor, GIT_CONFIG_VALUE_1=, GIT_CONFIG_KEY_2=core.sshCommand, \
GIT_CONFIG_VALUE_2=false, GIT_CONFIG_KEY_3=protocol.allow, GIT_CONFIG_VALUE_3=never, \
GIT_CONFIG_KEY_4=credential.helper, GIT_CONFIG_VALUE_4=, PAGER=cat, GIT_PAGER=cat, \
GH_PAGER=cat, PSQL_PAGER=cat, AWS_PAGER=, BROWSER=false, GH_BROWSER=false, EDITOR=false, \
VISUAL=false, PSQLRC=/dev/null";
        let expected: Vec<(&str, &str)> = spec
            .split(", ")
            .map(|kv| kv.split_once('=').unwrap())
            .collect();
        assert_eq!(BASE_HARDENING_ENV.to_vec(), expected);
        let keys: HashSet<_> = BASE_HARDENING_ENV.iter().map(|(k, _)| *k).collect();
        assert_eq!(keys.len(), 28, "duplicate key");
        // GIT_CONFIG_COUNT agrees with the number of KEY/VALUE pairs.
        let n = BASE_HARDENING_ENV
            .iter()
            .filter(|(k, _)| k.starts_with("GIT_CONFIG_KEY_"))
            .count();
        assert_eq!(n.to_string(), "5");
        // Every hardening name is itself forbidden as a configurable env name.
        for (k, _) in BASE_HARDENING_ENV {
            assert!(is_forbidden_env_name(k), "{k}");
        }
    }

    #[test]
    fn forbidden_exec_list_exact_73_and_globs() {
        assert_eq!(FORBIDDEN_EXEC_PATTERNS.len(), 73);
        let spec = "sh, bash, zsh, fish, dash, ksh, csh, tcsh, pwsh, busybox, toybox, env, sudo, \
doas, su, xargs, timeout, nice, nohup, setsid, stdbuf, chroot, unshare, nsenter, script, expect, \
tclsh, python*, node*, nodejs*, deno, bun, perl*, ruby*, php*, lua*, osascript, npm, npx, pnpm, \
yarn, make, git, awk, gawk, mawk, sed, find, rsync, tar, vim, nvim, vi, nano, less, more, docker, \
podman, kubectl, gdb, lldb, strace, ltrace, curl, wget, nc, ncat, socat, ssh, scp, \
pentimento-agent-vault, pvault, pvaultd";
        let expected: Vec<&str> = spec.split(", ").collect();
        assert_eq!(FORBIDDEN_EXEC_PATTERNS.to_vec(), expected);

        for bad in [
            "python3.12",
            "perl5.38",
            "nodejs18",
            "git",
            "busybox",
            "pvaultd",
            "python",
            "node",
            "ruby3.3",
            "php8",
            "luajit",
            "Python3",
            "BASH",
            "sh",
            "pvault",
            "pentimento-agent-vault",
        ] {
            assert!(is_forbidden_executable(bad), "{bad} should be forbidden");
        }
        for ok in [
            "gh",
            "wrangler",
            "pvault-fake-tool",
            "aws",
            "psql",
            "stripe",
            "shx",
            "gitx",
            "xgit",
            "",
            "envoy",
        ] {
            assert!(!is_forbidden_executable(ok), "{ok} should be allowed");
        }
        // Every exact (non-glob) entry matches itself.
        for p in FORBIDDEN_EXEC_PATTERNS {
            assert!(is_forbidden_executable(&p.replace('*', "")), "{p}");
        }
    }

    #[test]
    fn forbidden_env_patterns_exact_47() {
        assert_eq!(FORBIDDEN_ENV_PATTERNS.len(), 47);
        let spec = "LD_*, DYLD_*, PATH, HOME, SHELL, TMPDIR, USER, LOGNAME, IFS, NODE_OPTIONS, \
NODE_TLS_REJECT_UNAUTHORIZED, NODE_EXTRA_CA_CERTS, PYTHON*, PERL*, RUBY*, BASH_ENV, BASH_FUNC_*, \
BASHOPTS, SHELLOPTS, PROMPT_COMMAND, PS4, CDPATH, FPATH, ENV, ZDOTDIR, XDG_CONFIG_HOME, \
XDG_DATA_HOME, GIT_*, PAGER, BROWSER, EDITOR, VISUAL, *_PROXY, *_CA_*, *TLS*, SSL_CERT_FILE, \
SSL_CERT_DIR, REQUESTS_CA_BUNDLE, AWS_*, CLOUDFLARE_*, WRANGLER_*, PG*, PSQLRC, PSQL_PAGER, \
GH_*, GITHUB_*, STRIPE_*";
        let expected: Vec<&str> = spec.split(", ").collect();
        assert_eq!(FORBIDDEN_ENV_PATTERNS.to_vec(), expected);

        for bad in [
            "LD_PRELOAD",
            "HTTPS_PROXY",
            "https_proxy",
            "NODE_TLS_REJECT_UNAUTHORIZED",
            "GIT_SSH_COMMAND",
            "GH_HOST",
            "GH_CONFIG_DIR",
            "PGSSLMODE",
            "PGPASSFILE",
            "AWS_PROFILE",
            "CLOUDFLARE_API_BASE_URL",
            "DYLD_INSERT_LIBRARIES",
            "path",
            "Home",
            "TMPDIR",
            "SHELL",
            "IFS",
            "ifs",
            "BASH_FUNC_ls%%",
            "bash_func_foo%%",
            "BASHOPTS",
            "SHELLOPTS",
            "PROMPT_COMMAND",
            "PS4",
            "CDPATH",
            "FPATH",
            "XDG_CONFIG_HOME",
            "xdg_config_home",
            "XDG_DATA_HOME",
            "PYTHONPATH",
            "NO_PROXY",
            "CURL_CA_BUNDLE",
            "SSL_CERT_FILE",
            "GIT_DIR",
            "GIT_CEILING_DIRECTORIES",
            "PGREQUIREAUTH",
            "PGSSLROOTCERT",
            "PSQLRC",
            "GH_BROWSER",
            "STRIPE_API_KEY",
            "GITHUB_TOKEN",
            "WRANGLER_LOG",
        ] {
            assert!(is_forbidden_env_name(bad), "{bad} should be forbidden");
        }
        for ok in [
            "TERM",
            "FOO",
            "LANG",
            "NO_COLOR",
            "OPENAI_API_KEY",
            "MY_TOKEN",
            "",
        ] {
            assert!(!is_forbidden_env_name(ok), "{ok} should be allowed");
        }
    }

    #[test]
    fn preset_env_allowlists_exact() {
        let cases: [(PresetName, &[&str]); 5] = [
            (
                PresetName::Gh,
                &[
                    "GH_TOKEN",
                    "GITHUB_TOKEN",
                    "GH_REPO",
                    "GH_PROMPT_DISABLED",
                    "GH_NO_UPDATE_NOTIFIER",
                    "GH_DEBUG",
                ],
            ),
            (
                PresetName::Psql,
                &[
                    "PGHOST",
                    "PGPORT",
                    "PGDATABASE",
                    "PGUSER",
                    "PGPASSWORD",
                    "PGAPPNAME",
                ],
            ),
            (PresetName::Stripe, &["STRIPE_API_KEY"]),
            (
                PresetName::Wrangler,
                &[
                    "CLOUDFLARE_API_TOKEN",
                    "CLOUDFLARE_ACCOUNT_ID",
                    "WRANGLER_SEND_METRICS",
                ],
            ),
            (
                PresetName::Aws,
                &[
                    "AWS_ACCESS_KEY_ID",
                    "AWS_SECRET_ACCESS_KEY",
                    "AWS_SESSION_TOKEN",
                    "AWS_REGION",
                    "AWS_DEFAULT_REGION",
                ],
            ),
        ];
        for (name, list) in cases {
            let p = preset(name);
            assert_eq!(p.name, name);
            assert_eq!(p.env_allowlist, list, "{name:?}");
            // Every allowlisted name is otherwise forbidden (that is the
            // point of the allowlist) and never an immutable.
            for n in p.env_allowlist {
                assert!(is_forbidden_env_name(n), "{n}");
                assert!(!p.immutable_env.iter().any(|(k, _)| k == n), "{n}");
                assert!(!BASE_HARDENING_ENV.iter().any(|(k, _)| k == n), "{n}");
            }
        }
        // Explicitly forbidden names are not in any allowlist.
        let all: HashSet<&str> = PresetName::ALL
            .iter()
            .flat_map(|n| preset(*n).env_allowlist.iter().copied())
            .collect();
        for denied in [
            "PGPASSFILE",
            "PGSSLKEY",
            "PGSERVICE",
            "PGSSLMODE",
            "PGREQUIREAUTH",
            "PGSSLROOTCERT",
            "PSQLRC",
            "CLOUDFLARE_API_BASE_URL",
            "AWS_PROFILE",
            "AWS_DEFAULT_PROFILE",
            "AWS_ENDPOINT_URL",
            "AWS_CONFIG_FILE",
            "AWS_SHARED_CREDENTIALS_FILE",
            "AWS_CA_BUNDLE",
            "AWS_WEB_IDENTITY_TOKEN_FILE",
            "GH_HOST",
        ] {
            assert!(!all.contains(denied), "{denied}");
        }
    }

    #[test]
    fn preset_tables_match_spec() {
        for name in PresetName::ALL {
            let p = preset(name);
            assert_eq!(p.name, name);
            assert!(!p.allow_prefixes.is_empty(), "{name:?}");
            assert_eq!(PresetName::parse(name.as_str()), Some(name));
            let json = serde_json::to_string(&name).unwrap();
            assert_eq!(json, format!("\"{}\"", name.as_str()));
            assert_eq!(serde_json::from_str::<PresetName>(&json).unwrap(), name);
            assert_eq!(p.getopt_long, name == PresetName::Psql);
            assert_eq!(p.force_stdin_false, name == PresetName::Psql);
            if name != PresetName::Psql {
                assert!(p.leading_options.is_empty());
                assert_eq!(p.max_extra_positionals, None);
            }
        }
        assert_eq!(PresetName::parse("GH"), None);
        assert_eq!(PresetName::parse("git"), None);
        assert_eq!(PRESET_VERSION, 1);

        let gh = preset(PresetName::Gh);
        assert_eq!(
            toks(gh.allow_prefixes),
            v(&[
                "pr",
                "issue",
                "repo view",
                "repo delete",
                "release create",
                "run",
                "status",
                "search",
                "api",
                "secret",
                "workflow run"
            ])
        );
        assert_eq!(
            toks(gh.deny_prefixes),
            v(&[
                "auth",
                "extension",
                "ext",
                "alias",
                "config",
                "codespace",
                "cs",
                "gist create",
                "ssh-key",
                "gpg-key"
            ])
        );
        assert_eq!(gh.deny_options, ["--hostname", "--debug"]);
        assert_eq!(
            toks(gh.approve_prefixes),
            v(&[
                "pr checkout",
                "repo delete",
                "release create",
                "secret",
                "workflow run",
                "api"
            ])
        );
        assert_eq!(gh.approve_tokens_ci, ["--admin", "--admin=*"]);
        assert_eq!(toks(gh.path_exempt_prefixes), v(&["api"]));
        assert_eq!(
            gh.static_env,
            [("GH_PROMPT_DISABLED", "1"), ("GH_NO_UPDATE_NOTIFIER", "1")]
        );
        assert!(gh.immutable_env.is_empty());
        assert!(gh.required_static_env.is_empty());

        let wr = preset(PresetName::Wrangler);
        assert_eq!(
            toks(wr.allow_prefixes),
            v(&[
                "whoami",
                "tail",
                "d1",
                "kv",
                "r2",
                "pages",
                "deploy",
                "publish",
                "delete",
                "deployments",
                "versions",
                "secret",
                "dev"
            ])
        );
        assert_eq!(toks(wr.deny_prefixes), v(&["login", "logout", "config"]));
        assert_eq!(wr.deny_options, ["--config", "-c", "--cwd", "--env-file"]);
        assert_eq!(
            toks(wr.approve_prefixes),
            v(&[
                "deploy",
                "publish",
                "delete",
                "secret",
                "versions deploy",
                "versions upload",
                "pages deploy",
                "pages functions",
                "pages dev",
                "dev"
            ])
        );
        assert_eq!(
            wr.immutable_env,
            [(
                "CLOUDFLARE_API_BASE_URL",
                "https://api.cloudflare.com/client/v4"
            )]
        );
        assert_eq!(wr.static_env, [("WRANGLER_SEND_METRICS", "false")]);

        let aws = preset(PresetName::Aws);
        assert_eq!(
            toks(aws.allow_prefixes),
            v(&[
                "sts get-caller-identity",
                "s3 ls",
                "s3 cp",
                "s3 rm",
                "s3 rb",
                "ec2 describe-*",
                "ec2 terminate-instances",
                "s3api put-bucket-policy",
                "logs",
                "cloudformation"
            ])
        );
        assert_eq!(
            toks(aws.deny_prefixes),
            v(&[
                "configure",
                "sts get-session-token",
                "sts get-federation-token",
                "ecr get-login-password"
            ])
        );
        assert_eq!(aws.deny_options, ["--endpoint-url", "--debug", "--profile"]);
        assert!(aws.approve_prefixes.is_empty());
        assert_eq!(
            aws.approve_tokens_ci,
            ["delete*", "terminate*", "put-*-policy", "rm", "rb"]
        );
        assert_eq!(aws.static_env, [("AWS_PAGER", "")]);

        let psql = preset(PresetName::Psql);
        assert_eq!(psql.leading_options, ["-c", "--command"]);
        assert_eq!(toks(psql.allow_prefixes), v(&["-c", "--command"]));
        assert_eq!(psql.max_extra_positionals, Some(0));
        assert!(psql.deny_prefixes.is_empty());
        assert_eq!(
            psql.deny_options,
            [
                "-h",
                "--host",
                "-p",
                "--port",
                "-f",
                "--file",
                "-o",
                "--output",
                "-L",
                "--log-file",
                "-P",
                "--pset",
                "-d",
                "--dbname",
                "-U",
                "--username",
                "-v",
                "--set",
                "--variable",
                "-w",
                "-W"
            ]
        );
        assert_eq!(
            psql.deny_tokens,
            [
                "*://*",
                "*\\*",
                "*host*",
                "*service*",
                "*passfile*",
                "*sslkey*"
            ]
        );
        assert_eq!(
            psql.approve_tokens_ci,
            [
                "*drop*",
                "*truncate*",
                "*alter*",
                "*copy*",
                "*program*",
                "*delete*",
                "*update*",
                "*insert*",
                "*grant*",
                "*revoke*",
                "*create*"
            ]
        );

        let st = preset(PresetName::Stripe);
        assert_eq!(
            toks(st.allow_prefixes),
            v(&[
                "customers",
                "products",
                "prices",
                "invoices",
                "events",
                "logs",
                "charges",
                "refunds",
                "payouts"
            ])
        );
        assert_eq!(toks(st.deny_prefixes), v(&["login", "config", "listen"]));
        assert_eq!(
            st.deny_options,
            [
                "--api-key",
                "--log-level",
                "--config",
                "-c",
                "--api-base",
                "--connect-base"
            ]
        );
        assert_eq!(
            toks(st.approve_prefixes),
            v(&[
                "refunds create",
                "payouts",
                "charges capture",
                "customers delete",
                "products delete",
                "prices delete"
            ])
        );
        assert_eq!(st.static_env, [("STRIPE_CLI_TELEMETRY_OPTOUT", "1")]);

        // Spot checks named in the plan.
        assert!(gh.allow_prefixes.contains(&&["repo", "delete"][..]));
        assert!(wr.deny_options.contains(&"--env-file"));
        assert!(aws.approve_tokens_ci.contains(&"put-*-policy"));
        assert!(st.deny_options.contains(&"--connect-base"));
    }

    #[test]
    fn mode_c_rules_gh_and_aws() {
        let gh = mode_c_rules(PresetName::Gh, false);
        assert_eq!(
            gh.immutable_env,
            vec![
                ("GIT_DIR", "/nonexistent"),
                ("GIT_CEILING_DIRECTORIES", "/")
            ]
        );
        assert_eq!(gh.required_static_env, vec!["GH_REPO"]);
        assert_eq!(gh.extra_approve_prefixes, vec![vec!["run", "download"]]);
        assert!(gh.extra_deny_options.is_empty());
        assert!(gh.extra_deny_prefixes.is_empty());

        let ghw = mode_c_rules(PresetName::Gh, true);
        assert!(ghw.immutable_env.is_empty());
        assert!(ghw.required_static_env.is_empty());
        assert!(ghw.extra_deny_options.is_empty());
        assert!(ghw.extra_deny_prefixes.is_empty());
        assert_eq!(
            ghw.extra_approve_prefixes,
            vec![
                vec!["run", "download"],
                vec!["pr", "create"],
                vec!["pr", "status"],
                vec!["pr", "view"],
                vec!["pr", "checks"],
                vec!["pr", "diff"],
            ]
        );

        for flag in [false, true] {
            let aws = mode_c_rules(PresetName::Aws, flag);
            assert_eq!(
                aws.extra_deny_options,
                vec!["--recursive", "--follow-symlinks"]
            );
            assert_eq!(
                aws.extra_deny_prefixes,
                vec![vec!["cloudformation", "package"]]
            );
            assert!(aws.extra_approve_prefixes.is_empty());
            assert!(aws.immutable_env.is_empty());
            assert!(aws.required_static_env.is_empty());
            assert_eq!(
                mode_c_rules(PresetName::Wrangler, flag),
                ModeCRules {
                    extra_deny_prefixes: vec![
                        vec!["deploy"],
                        vec!["publish"],
                        vec!["dev"],
                        vec!["versions", "upload"],
                        vec!["pages", "dev"],
                    ],
                    ..ModeCRules::default()
                }
            );
            for other in [PresetName::Psql, PresetName::Stripe] {
                assert_eq!(
                    mode_c_rules(other, flag),
                    ModeCRules::default(),
                    "{other:?}"
                );
            }
        }
        // Mode C immutables are forbidden as configurable env names.
        for (k, _) in gh.immutable_env {
            assert!(is_forbidden_env_name(k), "{k}");
            assert!(is_forbidden_env_name(&k.to_ascii_lowercase()), "{k}");
        }
    }

    #[test]
    fn psql_forces_stdin_false_and_immutables() {
        let p = preset(PresetName::Psql);
        assert!(p.force_stdin_false);
        assert!(p.getopt_long);
        assert_eq!(
            p.immutable_env,
            [
                ("PGREQUIREAUTH", "scram-sha-256"),
                ("PGSSLMODE", "verify-full"),
                ("PGSSLROOTCERT", "system"),
            ]
        );
        assert_eq!(
            p.required_static_env,
            ["PGHOST", "PGPORT", "PGDATABASE", "PGUSER"]
        );
        assert!(p.static_env.is_empty());
        for (k, _) in p.immutable_env {
            assert!(is_forbidden_env_name(k), "{k}");
        }
        for name in PresetName::ALL {
            if name != PresetName::Psql {
                assert!(!preset(name).force_stdin_false, "{name:?}");
            }
        }
    }

    #[test]
    fn common_token_and_client_env_lists() {
        assert_eq!(
            COMMON_TOKEN_ENV,
            [
                "GH_TOKEN",
                "GITHUB_TOKEN",
                "CLOUDFLARE_API_TOKEN",
                "AWS_ACCESS_KEY_ID",
                "AWS_SECRET_ACCESS_KEY",
                "AWS_SESSION_TOKEN",
                "PGPASSWORD",
                "STRIPE_API_KEY",
                "OPENAI_API_KEY",
                "ANTHROPIC_API_KEY"
            ]
        );
        assert_eq!(
            CLIENT_ENV_BASE,
            ["TERM", "COLUMNS", "LINES", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "NO_COLOR"]
        );
        for n in CLIENT_ENV_BASE {
            assert!(!is_forbidden_env_name(n), "{n}");
        }
    }

    #[test]
    fn glob_matcher_edge_cases() {
        assert!(glob_match_ci("*", ""));
        assert!(glob_match_ci("*", "abc"));
        assert!(glob_match_ci("a*b*c", "aXXbYYc"));
        assert!(!glob_match_ci("a*b*c", "aXXbYY"));
        assert!(glob_match_ci("*_ca_*", "CURL_CA_BUNDLE"));
        assert!(glob_match_ci("PUT-*-POLICY", "put-bucket-policy"));
        assert!(!glob_match_ci("abc", "ab"));
        assert!(!glob_match_ci("", "a"));
        assert!(glob_match_ci("", ""));
        assert!(glob_match_ci("**", "x"));
        assert!(glob_match_ci("*ab", "aab"));
    }
}
