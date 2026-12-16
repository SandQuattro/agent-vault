//! `pvault uninstall [--purge-vault] [--yes]`: cleanly stops `pvaultd`, removes
//! `pvault` shell hooks, managed shims/bin symlinks, and runtime sockets.
//!
//! By default vault data (`vault.pv`, `vault.pub`, `signer.ppk`, `policy.toml`,
//! `policy.toml.sig`, `audit.log*`, `inbox/`) is preserved so secrets are never
//! lost by accident. Pass `--purge-vault` (confirmed on `/dev/tty`, or `--yes`
//! for non-interactive use) to delete those files as well. Unrelated files are
//! never deleted, and symlinks are never followed when removing directories.

use std::fs;
use std::io::{self, Write as _};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use crate::audit::list_audit_files;
use crate::cli::UninstallArgs;
use crate::commands::shell_hook;
use crate::ipc::proto::{ClientMsg, DaemonMsg};
use crate::paths::PvPaths;
use crate::shim::{self, AdminClient};
use crate::{fs_io, tty, ErrorCode, PvError, PvResult};

const SHIM_OWN_BASENAMES: &[&str] = &["pentimento-agent-vault", "pvault"];
const BIN_OWN_BASENAMES: &[&str] = &["pentimento-agent-vault", "pvault", "pvaultd"];
const STOP_WAIT: Duration = Duration::from_secs(3);
const STOP_POLL: Duration = Duration::from_millis(50);

/// Summary of what [`uninstall`] removed and any non-fatal warnings.
#[derive(Debug, Default)]
pub struct UninstallReport {
    pub daemon_stopped: bool,
    pub removed_hooks: Vec<String>,
    pub removed_shims: usize,
    pub removed_bins: usize,
    pub removed_runtime: bool,
    pub purged_vault: bool,
    pub warnings: Vec<String>,
}

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
}

fn remove_file_if_regular_or_socket(path: &Path) -> PvResult<bool> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(PvError::new(
                ErrorCode::IoError,
                format!("cannot stat {}: {e}", path.display()),
            ))
        }
    };
    if meta.file_type().is_symlink() || meta.is_dir() {
        return Err(PvError::new(
            ErrorCode::IoError,
            format!("refusing to remove non-file entry {}", path.display()),
        ));
    }
    fs::remove_file(path).map_err(|e| {
        PvError::new(
            ErrorCode::IoError,
            format!("cannot remove {}: {e}", path.display()),
        )
    })?;
    Ok(true)
}

fn remove_dir_if_empty(dir: &Path) {
    if is_real_dir(dir) {
        let _ = fs::remove_dir(dir);
    }
}

fn stop_daemon_and_wait(paths: &PvPaths) -> PvResult<bool> {
    stop_daemon_and_wait_with(paths, STOP_WAIT)
}

fn stop_daemon_and_wait_with(paths: &PvPaths, timeout: Duration) -> PvResult<bool> {
    let mut stopped = false;
    match AdminClient::connect(paths) {
        Ok(mut client) => match client.call(&ClientMsg::Stop, None)? {
            DaemonMsg::Ok => stopped = true,
            _ => {
                return Err(PvError::new(
                    ErrorCode::ProtocolError,
                    "unexpected daemon reply to stop",
                ));
            }
        },
        Err(e) if e.code == ErrorCode::DaemonUnreachable => {}
        Err(e) => return Err(e),
    }

    // Never unlink `run/pvaultd.pid` or sockets while a daemon still holds the
    // POSIX record lock on the pidfile.
    let deadline = Instant::now() + timeout;
    loop {
        match shim::daemon_lock_holder(paths)? {
            None => return Ok(stopped),
            Some(pid) => {
                if Instant::now() >= deadline {
                    return Err(PvError::new(
                        ErrorCode::IoError,
                        format!(
                            "pvaultd (pid {pid}) is still running; stop it before uninstalling"
                        ),
                    ));
                }
                thread::sleep(STOP_POLL);
            }
        }
    }
}

fn clean_managed_symlinks(dir: &Path, own_basenames: &[&str], warnings: &mut Vec<String>) -> usize {
    if !is_real_dir(dir) {
        return 0;
    }
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => {
            warnings.push(format!("cannot list {}: {e}", dir.display()));
            return 0;
        }
    };
    let mut count = 0usize;
    for entry in entries {
        let Ok(entry) = entry else { continue };
        match fs_io::remove_symlink_if_target_basename(&entry.path(), own_basenames) {
            Ok(true) => count += 1,
            Ok(false) => {}
            Err(e) => warnings.push(e.message),
        }
    }
    remove_dir_if_empty(dir);
    count
}

fn clean_runtime_dir(paths: &PvPaths, warnings: &mut Vec<String>) -> bool {
    let run_dir = paths.run_dir();
    if !is_real_dir(&run_dir) {
        return false;
    }
    let mut touched = false;
    for path in [
        paths.agent_sock(),
        paths.admin_sock(),
        paths.approver_sock(),
        paths.pidfile(),
    ] {
        match remove_file_if_regular_or_socket(&path) {
            Ok(true) => touched = true,
            Ok(false) => {}
            Err(e) => warnings.push(e.message),
        }
    }

    // Named agent socket subdirectories (`run/sockets/<name>/agent.sock`).
    let sockets_dir = paths.sockets_dir();
    if is_real_dir(&sockets_dir) {
        if let Ok(entries) = fs::read_dir(&sockets_dir) {
            for entry in entries.flatten() {
                let sub = entry.path();
                if is_real_dir(&sub) {
                    let sock = sub.join("agent.sock");
                    match remove_file_if_regular_or_socket(&sock) {
                        Ok(true) => touched = true,
                        Ok(false) => {}
                        Err(e) => warnings.push(e.message),
                    }
                    remove_dir_if_empty(&sub);
                }
            }
        }
        remove_dir_if_empty(&sockets_dir);
    }

    let exec_home = paths.exec_home_root();
    if is_real_dir(&exec_home) {
        if let Err(e) = fs::remove_dir_all(&exec_home) {
            warnings.push(format!("cannot remove {}: {e}", exec_home.display()));
        } else {
            touched = true;
        }
    }

    remove_dir_if_empty(&run_dir);
    touched
}

fn purge_vault_files(paths: &PvPaths, warnings: &mut Vec<String>) -> bool {
    if !is_real_dir(&paths.home()) {
        return false;
    }
    let mut touched = false;
    for path in [
        paths.vault_pv(),
        paths.vault_pub(),
        paths.signer_ppk(),
        paths.policy_toml(),
        paths.policy_sig(),
    ] {
        match remove_file_if_regular_or_socket(&path) {
            Ok(true) => touched = true,
            Ok(false) => {}
            Err(e) => warnings.push(e.message),
        }
    }

    if let Ok(audit_files) = list_audit_files(&paths.home()) {
        for f in audit_files {
            match remove_file_if_regular_or_socket(&f) {
                Ok(true) => touched = true,
                Ok(false) => {}
                Err(e) => warnings.push(e.message),
            }
        }
    }

    let inbox_dir = paths.inbox_dir();
    if is_real_dir(&inbox_dir) {
        if let Ok(entries) = fs::read_dir(&inbox_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.extension().and_then(|e| e.to_str()) == Some("pvin") {
                    match remove_file_if_regular_or_socket(&p) {
                        Ok(true) => touched = true,
                        Ok(false) => {}
                        Err(e) => warnings.push(e.message),
                    }
                }
            }
        }
        remove_dir_if_empty(&inbox_dir);
    }

    remove_dir_if_empty(&paths.home());
    touched
}

/// Core uninstall logic (separated from TTY prompts for unit tests).
pub fn uninstall(paths: &PvPaths, purge_vault: bool) -> PvResult<UninstallReport> {
    let daemon_stopped = stop_daemon_and_wait(paths)?;
    let hooks = shell_hook::remove_hooks(&paths.user_home(), None);
    let mut warnings = hooks.warnings;
    let removed_hooks = hooks
        .cleaned
        .into_iter()
        .map(|p| p.display().to_string())
        .collect();
    let removed_shims =
        clean_managed_symlinks(&paths.shims_dir(), SHIM_OWN_BASENAMES, &mut warnings);
    let removed_bins = clean_managed_symlinks(&paths.bin_dir(), BIN_OWN_BASENAMES, &mut warnings);
    let removed_runtime = clean_runtime_dir(paths, &mut warnings);
    let purged_vault = if purge_vault {
        purge_vault_files(paths, &mut warnings)
    } else {
        false
    };

    Ok(UninstallReport {
        daemon_stopped,
        removed_hooks,
        removed_shims,
        removed_bins,
        removed_runtime,
        purged_vault,
        warnings,
    })
}

/// `pvault uninstall` entry point.
pub fn run(paths: &PvPaths, args: &UninstallArgs) -> PvResult<()> {
    if args.purge_vault && !args.yes {
        let prompt = format!(
            "Permanently delete vault.pv, policy, audit log and inbox in {}?",
            tty::escape_display(&paths.home().to_string_lossy())
        );
        if !tty::confirm_tty(&prompt)? {
            let mut out = io::stdout().lock();
            writeln!(out, "uninstall aborted")?;
            out.flush()?;
            return Ok(());
        }
    }

    let report = uninstall(paths, args.purge_vault)?;

    let mut out = io::stdout().lock();
    if report.daemon_stopped {
        writeln!(out, "stopped pvaultd")?;
    }
    if !report.removed_hooks.is_empty() {
        writeln!(
            out,
            "removed shell hooks: {}",
            tty::escape_display(&report.removed_hooks.join(", "))
        )?;
    }
    writeln!(
        out,
        "removed {} shim(s), {} bin link(s)",
        report.removed_shims, report.removed_bins
    )?;
    if report.removed_runtime {
        writeln!(out, "cleaned runtime directory")?;
    }
    if args.purge_vault {
        writeln!(out, "purged vault files")?;
    } else {
        writeln!(
            out,
            "vault data preserved in {} (pass --purge-vault to delete vault.pv, policy, audit log and inbox)",
            tty::escape_display(&paths.home().to_string_lossy())
        )?;
    }
    out.flush()?;

    for w in &report.warnings {
        eprintln!("pvault: warning: {}", tty::escape_display(w));
    }
    if !report.warnings.is_empty() {
        return Err(PvError::new(
            ErrorCode::IoError,
            "uninstall completed with warnings; review stderr",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn uninstall_preserves_vault_and_foreign_files_by_default() {
        let tmp = tempfile::tempdir().unwrap();
        let user_home = tmp.path().join("home");
        let pv_home = user_home.join(".pvault");
        let paths = PvPaths::new(pv_home.clone(), user_home.clone());
        paths.ensure_layout().unwrap();

        // Install a shell hook.
        let profile = user_home.join(".profile");
        shell_hook::ensure_profile_hook(&profile, &user_home, &paths.bin_dir()).unwrap();

        // Managed shims/bins + foreign files.
        symlink("/opt/pv/pvault", paths.shims_dir().join("gh")).unwrap();
        fs::write(paths.shims_dir().join("keep.txt"), b"mine").unwrap();
        symlink("/opt/pv/pvault", paths.bin_dir().join("pvault")).unwrap();
        symlink("/opt/pv/pvaultd", paths.bin_dir().join("pvaultd")).unwrap();

        // Runtime artifacts & vault files.
        fs::write(paths.pidfile(), b"{}").unwrap();
        fs::write(paths.vault_pv(), b"VAULT").unwrap();
        fs::write(paths.policy_toml(), b"schema = 1\n").unwrap();
        fs::write(paths.audit_log(), b"{}\n").unwrap();
        fs::write(paths.home().join("unrelated.txt"), b"keep").unwrap();

        let report = uninstall(&paths, false).unwrap();
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert_eq!(report.removed_hooks.len(), 1);
        assert_eq!(report.removed_shims, 1);
        assert_eq!(report.removed_bins, 2);
        assert!(report.removed_runtime);
        assert!(!report.purged_vault);

        // Hook removed, foreign shim file untouched, bin/ & run/ removed.
        assert_eq!(
            shell_hook::inspect_profile_hook(&profile),
            shell_hook::HookState::Absent
        );
        assert!(paths.shims_dir().join("keep.txt").exists());
        assert!(!paths.shims_dir().join("gh").exists());
        assert!(!paths.bin_dir().exists());
        assert!(!paths.run_dir().exists());

        // Vault files preserved!
        assert!(paths.vault_pv().exists());
        assert!(paths.policy_toml().exists());
        assert!(paths.audit_log().exists());
        assert!(paths.home().join("unrelated.txt").exists());
    }

    #[test]
    fn uninstall_purge_vault_removes_known_vault_files_only() {
        let tmp = tempfile::tempdir().unwrap();
        let user_home = tmp.path().join("home");
        let pv_home = user_home.join(".pvault");
        let paths = PvPaths::new(pv_home.clone(), user_home.clone());
        paths.ensure_layout().unwrap();

        fs::write(paths.vault_pv(), b"VAULT").unwrap();
        fs::write(paths.vault_pub(), b"PUB").unwrap();
        fs::write(paths.signer_ppk(), b"PPK").unwrap();
        fs::write(paths.policy_toml(), b"schema = 1\n").unwrap();
        fs::write(paths.policy_sig(), b"SIG").unwrap();
        fs::write(paths.audit_log(), b"{}\n").unwrap();
        fs::write(paths.inbox_dir().join("item.pvin"), b"PNAI").unwrap();
        fs::write(paths.home().join("my-backup.png"), b"PNG").unwrap();

        let report = uninstall(&paths, true).unwrap();
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert!(report.purged_vault);
        assert!(!paths.vault_pv().exists());
        assert!(!paths.policy_toml().exists());
        assert!(!paths.audit_log().exists());
        assert!(!paths.inbox_dir().exists());
        // Unrelated user file inside ~/.pvault is never deleted.
        assert!(paths.home().join("my-backup.png").exists());
    }

    #[test]
    fn uninstall_refuses_while_pidfile_lock_is_held() {
        let tmp = tempfile::tempdir().unwrap();
        let user_home = tmp.path().join("home");
        let pv_home = user_home.join(".pvault");
        let paths = PvPaths::new(pv_home, user_home);
        paths.ensure_layout().unwrap();

        // Hold the POSIX record lock on the pidfile from a child process so
        // `F_GETLK` observes a live lock holder while no admin socket exists.
        let pidfile = paths.pidfile();
        let mut child = std::process::Command::new("python3")
            .args([
                "-c",
                "import fcntl, sys, time; f = open(sys.argv[1], 'w'); \
                 fcntl.flock; fcntl.lockf(f, fcntl.LOCK_EX | fcntl.LOCK_NB); \
                 print('ready', flush=True); time.sleep(10)",
                &pidfile.to_string_lossy(),
            ])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();

        let mut line = String::new();
        {
            use std::io::BufRead as _;
            let mut reader = io::BufReader::new(child.stdout.take().unwrap());
            reader.read_line(&mut line).unwrap();
        }
        assert_eq!(line.trim(), "ready");

        let err = stop_daemon_and_wait_with(&paths, Duration::from_millis(150)).unwrap_err();
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(err.code, ErrorCode::IoError);
        assert!(err.message.contains("still running"), "{}", err.message);
    }
}
