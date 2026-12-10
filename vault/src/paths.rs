//! `PVAULT_HOME` resolution and the on-disk layout under it.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::{ErrorCode, PvError, PvResult};

/// Environment variable overriding the vault home directory.
pub const PVAULT_HOME_ENV: &str = "PVAULT_HOME";

/// Maximum Unix socket path length in bytes (macOS `sun_path` is 104 bytes).
pub const MAX_UNIX_SOCKET_PATH: usize = 104;

/// Resolved vault home (`$PVAULT_HOME`, default `$HOME/.pvault`) plus the
/// user's `$HOME`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PvPaths {
    home: PathBuf,
    user_home: PathBuf,
}

/// Pure resolver used by [`PvPaths::resolve`]; takes the raw `HOME` and
/// `PVAULT_HOME` values so tests never mutate the process environment.
///
/// `HOME` must be present and absolute (it is the user home every policy
/// check compares against); `PVAULT_HOME`, when set, must be absolute.
pub fn resolve_from(
    env_home: Option<&OsStr>,
    env_pvault_home: Option<&OsStr>,
) -> PvResult<PvPaths> {
    let user_home = match env_home {
        Some(h) if Path::new(h).is_absolute() => PathBuf::from(h),
        Some(_) => {
            return Err(PvError::new(
                ErrorCode::Usage,
                "HOME must be an absolute path",
            ));
        }
        None => return Err(PvError::new(ErrorCode::Usage, "HOME is not set")),
    };
    let home = match env_pvault_home {
        Some(p) if Path::new(p).is_absolute() => PathBuf::from(p),
        Some(_) => {
            return Err(PvError::new(
                ErrorCode::Usage,
                format!("{PVAULT_HOME_ENV} must be an absolute path"),
            ));
        }
        None => user_home.join(".pvault"),
    };
    Ok(PvPaths { home, user_home })
}

impl PvPaths {
    /// Resolves from the process environment (`HOME`, `PVAULT_HOME`).
    pub fn resolve() -> PvResult<Self> {
        resolve_from(
            std::env::var_os("HOME").as_deref(),
            std::env::var_os(PVAULT_HOME_ENV).as_deref(),
        )
    }

    /// See [`resolve_from`].
    pub fn resolve_from(
        env_home: Option<&OsStr>,
        env_pvault_home: Option<&OsStr>,
    ) -> PvResult<Self> {
        resolve_from(env_home, env_pvault_home)
    }

    pub fn new(home: PathBuf, user_home: PathBuf) -> Self {
        Self { home, user_home }
    }

    pub fn home(&self) -> PathBuf {
        self.home.clone()
    }
    pub fn user_home(&self) -> PathBuf {
        self.user_home.clone()
    }
    pub fn vault_pv(&self) -> PathBuf {
        self.home.join("vault.pv")
    }
    pub fn vault_pub(&self) -> PathBuf {
        self.home.join("vault.pub")
    }
    pub fn signer_ppk(&self) -> PathBuf {
        self.home.join("signer.ppk")
    }
    pub fn policy_toml(&self) -> PathBuf {
        self.home.join("policy.toml")
    }
    pub fn policy_sig(&self) -> PathBuf {
        self.home.join("policy.toml.sig")
    }
    pub fn audit_log(&self) -> PathBuf {
        self.home.join("audit.log")
    }
    pub fn inbox_dir(&self) -> PathBuf {
        self.home.join("inbox")
    }
    pub fn run_dir(&self) -> PathBuf {
        self.home.join("run")
    }
    pub fn agent_sock(&self) -> PathBuf {
        self.run_dir().join("agent.sock")
    }
    pub fn admin_sock(&self) -> PathBuf {
        self.run_dir().join("admin.sock")
    }
    /// The remote-approver socket, next to `admin.sock`.
    pub fn approver_sock(&self) -> PathBuf {
        self.run_dir().join("approver.sock")
    }
    pub fn pidfile(&self) -> PathBuf {
        self.run_dir().join("pvaultd.pid")
    }
    pub fn sockets_dir(&self) -> PathBuf {
        self.run_dir().join("sockets")
    }

    /// `run/sockets/<name>`; `name` must satisfy [`is_valid_socket_name`].
    pub fn named_socket_dir(&self, name: &str) -> PvResult<PathBuf> {
        if !is_valid_socket_name(name) {
            return Err(PvError::new(
                ErrorCode::InvalidRequest,
                "invalid agent socket name",
            ));
        }
        Ok(self.sockets_dir().join(name))
    }

    /// `run/sockets/<name>/agent.sock`.
    pub fn named_agent_sock(&self, name: &str) -> PvResult<PathBuf> {
        Ok(self.named_socket_dir(name)?.join("agent.sock"))
    }

    pub fn exec_home_root(&self) -> PathBuf {
        self.run_dir().join("exec-home")
    }
    pub fn exec_home(&self, exec_id: &str) -> PathBuf {
        self.exec_home_root().join(exec_id)
    }
    pub fn shims_dir(&self) -> PathBuf {
        self.home.join("shims")
    }
    pub fn bin_dir(&self) -> PathBuf {
        self.home.join("bin")
    }

    /// Creates (and forces mode `0700` on) the home directory and its
    /// `run`, `run/sockets`, `run/exec-home`, `inbox`, `shims`, `bin` subdirs.
    pub fn ensure_layout(&self) -> PvResult<()> {
        for dir in [
            self.home(),
            self.run_dir(),
            self.sockets_dir(),
            self.exec_home_root(),
            self.inbox_dir(),
            self.shims_dir(),
            self.bin_dir(),
        ] {
            ensure_dir_0700(&dir)?;
        }
        Ok(())
    }
}

/// Creates `path` (and missing parents) with mode `0700`, then verifies it is
/// a real directory (not a symlink) and chmods it to `0700`.
pub fn ensure_dir_0700(path: &Path) -> PvResult<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|e| {
            PvError::new(
                ErrorCode::IoError,
                format!("cannot create directory {}: {e}", path.display()),
            )
        })?;
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_dir() {
        return Err(PvError::new(
            ErrorCode::IoError,
            format!("{} is not a directory", path.display()),
        ));
    }
    if meta.permissions().mode() & 0o7777 != 0o700 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// `^[a-z0-9][a-z0-9_-]{0,31}$`
pub fn is_valid_socket_name(name: &str) -> bool {
    let b = name.as_bytes();
    match b.split_first() {
        Some((first, rest)) => {
            b.len() <= 32
                && (first.is_ascii_lowercase() || first.is_ascii_digit())
                && rest.iter().all(|c| {
                    c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-'
                })
        }
        None => false,
    }
}

/// Rejects socket paths longer than [`MAX_UNIX_SOCKET_PATH`] bytes.
pub fn check_socket_path_len(path: &Path) -> PvResult<()> {
    let len = path.as_os_str().as_bytes().len();
    if len > MAX_UNIX_SOCKET_PATH {
        return Err(PvError::new(
            ErrorCode::IoError,
            format!(
                "socket path is {len} bytes, exceeds the {MAX_UNIX_SOCKET_PATH}-byte limit: {}",
                path.display()
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn approver_sock_is_under_run() {
        let p = PvPaths::resolve_from(Some(OsStr::new("/home/me")), Some(OsStr::new("/srv/pv")))
            .unwrap();
        assert_eq!(
            p.approver_sock(),
            PathBuf::from("/srv/pv/run/approver.sock")
        );
        assert_eq!(p.approver_sock().parent(), p.admin_sock().parent());
        assert_eq!(p.approver_sock().parent(), Some(p.run_dir().as_path()));
        assert_ne!(p.approver_sock(), p.admin_sock());
        assert_ne!(p.approver_sock(), p.agent_sock());
    }

    #[test]
    fn pvault_home_env_override() {
        let p = PvPaths::resolve_from(Some(OsStr::new("/home/me")), Some(OsStr::new("/srv/pv")))
            .unwrap();
        assert_eq!(p.home(), PathBuf::from("/srv/pv"));
        assert_eq!(p.user_home(), PathBuf::from("/home/me"));
        assert_eq!(p.vault_pv(), PathBuf::from("/srv/pv/vault.pv"));
        assert_eq!(p.policy_sig(), PathBuf::from("/srv/pv/policy.toml.sig"));
        assert_eq!(p.agent_sock(), PathBuf::from("/srv/pv/run/agent.sock"));
        assert_eq!(p.admin_sock(), PathBuf::from("/srv/pv/run/admin.sock"));
        assert_eq!(p.pidfile(), PathBuf::from("/srv/pv/run/pvaultd.pid"));
        assert_eq!(
            p.named_agent_sock("shop").unwrap(),
            PathBuf::from("/srv/pv/run/sockets/shop/agent.sock")
        );
        assert_eq!(
            p.exec_home("ab12"),
            PathBuf::from("/srv/pv/run/exec-home/ab12")
        );
        assert_eq!(p.shims_dir(), PathBuf::from("/srv/pv/shims"));
        assert_eq!(p.bin_dir(), PathBuf::from("/srv/pv/bin"));
        assert_eq!(p.inbox_dir(), PathBuf::from("/srv/pv/inbox"));
        assert_eq!(p.audit_log(), PathBuf::from("/srv/pv/audit.log"));
        assert_eq!(p.vault_pub(), PathBuf::from("/srv/pv/vault.pub"));
        assert_eq!(p.signer_ppk(), PathBuf::from("/srv/pv/signer.ppk"));
        assert_eq!(p.policy_toml(), PathBuf::from("/srv/pv/policy.toml"));
        assert_eq!(
            p.named_agent_sock("Bad").unwrap_err().code,
            ErrorCode::InvalidRequest
        );
    }

    #[test]
    fn default_home_under_user_home() {
        let p = resolve_from(Some(OsStr::new("/home/me")), None).unwrap();
        assert_eq!(p.home(), PathBuf::from("/home/me/.pvault"));
        assert_eq!(
            p,
            PvPaths::new("/home/me/.pvault".into(), "/home/me".into())
        );
        assert_eq!(resolve_from(None, None).unwrap_err().code, ErrorCode::Usage);
        assert_eq!(
            resolve_from(Some(OsStr::new("rel/home")), None)
                .unwrap_err()
                .code,
            ErrorCode::Usage
        );
    }

    #[test]
    fn relative_pvault_home_rejected() {
        for bad in ["pv", "./pv", ""] {
            let e = resolve_from(Some(OsStr::new("/home/me")), Some(OsStr::new(bad))).unwrap_err();
            assert_eq!(e.code, ErrorCode::Usage, "{bad:?}");
        }
    }

    #[test]
    fn ensure_layout_sets_0700() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("pv");
        fs::create_dir(&home).unwrap();
        fs::set_permissions(&home, fs::Permissions::from_mode(0o755)).unwrap();
        let p = PvPaths::new(home.clone(), t.path().to_path_buf());
        p.ensure_layout().unwrap();
        p.ensure_layout().unwrap(); // idempotent
        for d in [
            p.home(),
            p.run_dir(),
            p.sockets_dir(),
            p.exec_home_root(),
            p.inbox_dir(),
            p.shims_dir(),
            p.bin_dir(),
        ] {
            let m = fs::symlink_metadata(&d).unwrap();
            assert!(m.is_dir(), "{}", d.display());
            assert_eq!(m.permissions().mode() & 0o7777, 0o700, "{}", d.display());
        }
        // A regular file where a directory is expected is refused.
        let f = t.path().join("file");
        fs::write(&f, b"x").unwrap();
        assert_eq!(ensure_dir_0700(&f).unwrap_err().code, ErrorCode::IoError);
    }

    #[test]
    fn socket_name_regex() {
        for ok in ["a", "0", "shop", "a-b_c", "x1", &"a".repeat(32)] {
            assert!(is_valid_socket_name(ok), "{ok:?}");
        }
        for bad in [
            "",
            "-a",
            "_a",
            "A",
            "shoP",
            "a.b",
            "a/b",
            "..",
            "é",
            "a b",
            &"a".repeat(33),
        ] {
            assert!(!is_valid_socket_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn socket_path_len_guard() {
        let ok = format!("/{}", "a".repeat(MAX_UNIX_SOCKET_PATH - 1));
        check_socket_path_len(Path::new(&ok)).unwrap();
        let bad = format!("/{}", "a".repeat(MAX_UNIX_SOCKET_PATH));
        assert_eq!(
            check_socket_path_len(Path::new(&bad)).unwrap_err().code,
            ErrorCode::IoError
        );
        // Multi-byte chars count by bytes, not chars.
        let multi = format!("/{}", "é".repeat(52)); // 1 + 104 bytes
        assert!(check_socket_path_len(Path::new(&multi)).is_err());
    }
}
