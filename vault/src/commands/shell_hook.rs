//! `pvault shell-hook install | remove | status`: safely installs or removes an
//! idempotent, `set -x`-safe `PATH` block for `$PVAULT_HOME/bin` in user shell
//! profiles.
//!
//! Safety properties:
//! - Preserves symlinks (dotfiles / GNU stow) by updating the resolved regular
//!   file target atomically while keeping the symlink itself intact.
//! - Explicitly checks target writability (`O_WRONLY | O_APPEND`) before atomic
//!   rename so read-only (`0444`) profiles in a writable directory are never
//!   clobbered.
//! - Refuses broken symlinks, non-regular targets, and malformed or unbalanced
//!   marker blocks.
//! - Always writes the managed block with LF line endings and guards against
//!   `set -x` / `set -v` shell tracing.

use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use crate::cli::ShellHookCmd;
use crate::paths::PvPaths;
use crate::{fs_io, hex_lower, random_array, tty, ErrorCode, PvError, PvResult};

/// Start line of the managed block in a shell profile.
pub const MARKER_START: &str = "# >>> pvault >>>";
/// End line of the managed block in a shell profile.
pub const MARKER_END: &str = "# <<< pvault <<<";
/// Maximum profile size read into memory (1 MiB).
const MAX_PROFILE_BYTES: usize = 1024 * 1024;
/// Default mode when creating a new shell profile file.
const DEFAULT_PROFILE_MODE: u32 = 0o644;

/// POSIX single-quote escaping (`'` → `'\''`). Inside single quotes, shells
/// perform zero expansion (`$`, backticks, `\`, etc.).
pub fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// Builds the idempotent, `xtrace`/`verbose`-safe, duplicate-free `PATH` block
/// for `bin_dir`. Uses `"$HOME/<rel>"` when `bin_dir` is under `user_home`.
pub fn build_hook_block(user_home: &Path, bin_dir: &Path) -> String {
    let ref_expr = match bin_dir.strip_prefix(user_home) {
        Ok(rel) if !rel.as_os_str().is_empty() => {
            let rel_str = rel.to_string_lossy();
            if rel_str
                .bytes()
                .all(|b| !matches!(b, b'"' | b'$' | b'`' | b'\\' | b'\n' | b'\r'))
            {
                format!("\"$HOME/{rel_str}\"")
            } else {
                shell_quote(&bin_dir.to_string_lossy())
            }
        }
        _ => shell_quote(&bin_dir.to_string_lossy()),
    };
    let line = format!(
        r#"case "$-" in *x*|*v*) ;; *) if [ -d {ref_expr} ]; then case ":$PATH:" in *:{ref_expr}:*) ;; *) export PATH={ref_expr}:"$PATH" ;; esac; fi ;; esac"#
    );
    format!("{MARKER_START}\n{line}\n{MARKER_END}")
}

/// Target profile paths for `install` on the current platform.
pub fn active_shell_profiles(
    user_home: &Path,
    shell_env: Option<&str>,
    zsh_present: bool,
) -> Vec<PathBuf> {
    let mut profiles = Vec::new();
    #[cfg(target_os = "macos")]
    {
        let _ = (shell_env, zsh_present);
        profiles.push(user_home.join(".zshenv"));
        for name in [".bash_profile", ".bash_login", ".bashrc", ".profile"] {
            let candidate = user_home.join(name);
            if fs::symlink_metadata(&candidate).is_ok() {
                profiles.push(candidate);
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        profiles.push(user_home.join(".profile"));
        let has_zsh = zsh_present
            || shell_env.is_some_and(|s| s == "zsh" || s.ends_with("/zsh"))
            || fs::symlink_metadata(user_home.join(".zshenv")).is_ok()
            || fs::symlink_metadata(user_home.join(".zshrc")).is_ok();
        if has_zsh {
            profiles.push(user_home.join(".zshenv"));
        }
        for name in [".bash_profile", ".bash_login", ".bashrc"] {
            let candidate = user_home.join(name);
            if fs::symlink_metadata(&candidate).is_ok() {
                profiles.push(candidate);
            }
        }
    }
    profiles
}

/// Every standard profile path scanned by `remove` and `status`.
pub fn all_possible_profiles(user_home: &Path) -> Vec<PathBuf> {
    [
        ".zshenv",
        ".profile",
        ".bash_profile",
        ".bash_login",
        ".bashrc",
    ]
    .into_iter()
    .map(|name| user_home.join(name))
    .collect()
}

fn zsh_on_path() -> bool {
    let Some(path) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path).any(|dir| {
        let p = dir.join("zsh");
        fs::metadata(&p).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
    })
}

/// Resolved write target for a profile path (preserving valid symlinks).
struct ResolvedProfile {
    target: PathBuf,
    mode: u32,
    existed: bool,
}

fn resolve_profile_target(profile: &Path) -> PvResult<ResolvedProfile> {
    let meta = match fs::symlink_metadata(profile) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(ResolvedProfile {
                target: profile.to_path_buf(),
                mode: DEFAULT_PROFILE_MODE,
                existed: false,
            });
        }
        Err(e) => {
            return Err(PvError::new(
                ErrorCode::IoError,
                format!("cannot stat profile {}: {e}", profile.display()),
            ));
        }
    };

    if meta.file_type().is_symlink() {
        let resolved = fs::canonicalize(profile).map_err(|_| {
            PvError::new(
                ErrorCode::IoError,
                format!(
                    "shell profile {} is a broken symlink; refusing to replace it",
                    profile.display()
                ),
            )
        })?;
        let target_meta = fs::symlink_metadata(&resolved).map_err(|e| {
            PvError::new(
                ErrorCode::IoError,
                format!("cannot stat symlink target {}: {e}", resolved.display()),
            )
        })?;
        if !target_meta.file_type().is_file() {
            return Err(PvError::new(
                ErrorCode::IoError,
                format!(
                    "shell profile {} -> {} is not a regular file; refusing to modify",
                    profile.display(),
                    resolved.display()
                ),
            ));
        }
        return Ok(ResolvedProfile {
            target: resolved,
            mode: target_meta.permissions().mode() & 0o777,
            existed: true,
        });
    }

    if !meta.file_type().is_file() {
        return Err(PvError::new(
            ErrorCode::IoError,
            format!("shell profile {} is not a regular file", profile.display()),
        ));
    }

    Ok(ResolvedProfile {
        target: profile.to_path_buf(),
        mode: meta.permissions().mode() & 0o777,
        existed: true,
    })
}

/// Explicit writability check so Unix `rename(2)` does not silently clobber a
/// read-only (`0444`) profile in a writable directory.
fn check_writable(target: &Path, display_path: &Path) -> PvResult<()> {
    OpenOptions::new().append(true).open(target).map_err(|e| {
        PvError::new(
            ErrorCode::IoError,
            format!(
                "shell profile {} is read-only or not writable ({e}); update it manually",
                display_path.display()
            ),
        )
    })?;
    Ok(())
}

/// Writes `content` to `target` atomically, preserving exact `mode` (even under
/// a restrictive process umask) and fsyncing both file and parent directory.
fn write_profile_atomic(target: &Path, content: &[u8], mode: u32) -> PvResult<()> {
    let dir = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let rnd: [u8; 8] = random_array()?;
    let tmp = dir.join(format!(".pvault-profile-{}.tmp", hex_lower(&rnd)));
    let write_res = (|| -> PvResult<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)
            .map_err(|e| {
                PvError::new(
                    ErrorCode::IoError,
                    format!("cannot create temp profile {}: {e}", tmp.display()),
                )
            })?;
        f.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|e| {
                PvError::new(
                    ErrorCode::IoError,
                    format!("cannot set permissions on {}: {e}", tmp.display()),
                )
            })?;
        f.write_all(content).map_err(|e| {
            PvError::new(
                ErrorCode::IoError,
                format!("cannot write {}: {e}", tmp.display()),
            )
        })?;
        f.sync_all().map_err(|e| {
            PvError::new(
                ErrorCode::IoError,
                format!("cannot sync {}: {e}", tmp.display()),
            )
        })?;
        drop(f);
        fs::rename(&tmp, target).map_err(|e| {
            PvError::new(
                ErrorCode::IoError,
                format!("cannot replace {}: {e}", target.display()),
            )
        })?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
        return write_res;
    }
    fs_io::fsync_dir(dir)
}

fn split_lines_preserve_style(content: &str) -> Vec<&str> {
    if content.is_empty() {
        return Vec::new();
    }
    let trimmed = content.strip_suffix('\n').unwrap_or(content);
    trimmed.split('\n').collect()
}

/// Scans `lines` for balanced `MARKER_START`..`MARKER_END` markers.
/// Returns `Ok(None)` if absent, `Ok(Some((start, end)))` if valid and unique,
/// or `Err` if malformed/unbalanced/duplicated.
fn find_balanced_markers(lines: &[&str], profile: &Path) -> PvResult<Option<(usize, usize)>> {
    let mut start_idx: Option<usize> = None;
    let mut end_idx: Option<usize> = None;
    let mut start_count = 0usize;
    let mut end_count = 0usize;

    for (i, raw) in lines.iter().enumerate() {
        let line = raw.trim_end_matches('\r');
        if line == MARKER_START {
            start_count += 1;
            if start_idx.is_none() {
                start_idx = Some(i);
            }
        } else if line == MARKER_END {
            end_count += 1;
            if end_idx.is_none() {
                end_idx = Some(i);
            }
        }
    }

    if start_count == 0 && end_count == 0 {
        return Ok(None);
    }
    match (start_idx, end_idx) {
        (Some(s), Some(e)) if start_count == 1 && end_count == 1 && s < e => Ok(Some((s, e))),
        _ => Err(PvError::new(
            ErrorCode::IoError,
            format!(
                "{}: malformed or unbalanced pvault marker block; refusing to modify profile",
                profile.display()
            ),
        )),
    }
}

/// Inserts or updates `block` (LF endings) in `content`. Returns `(updated, changed)`.
fn upsert_marker_block(content: &str, block: &str, profile: &Path) -> PvResult<(String, bool)> {
    let lines = split_lines_preserve_style(content);
    let block_lines: Vec<&str> = block.split('\n').collect();

    if let Some((start, end)) = find_balanced_markers(&lines, profile)? {
        if lines[start..=end] == block_lines[..] && content.ends_with('\n') {
            return Ok((content.to_owned(), false));
        }
        let mut out: Vec<&str> = Vec::with_capacity(lines.len() + block_lines.len());
        out.extend_from_slice(&lines[..start]);
        out.extend_from_slice(&block_lines);
        out.extend_from_slice(&lines[end + 1..]);
        return Ok((format!("{}\n", out.join("\n")), true));
    }

    let mut out: Vec<&str> = Vec::with_capacity(lines.len() + block_lines.len() + 1);
    out.extend_from_slice(&lines);
    if out
        .last()
        .is_some_and(|l| !l.trim_end_matches('\r').is_empty())
    {
        out.push("");
    }
    out.extend_from_slice(&block_lines);
    Ok((format!("{}\n", out.join("\n")), true))
}

/// Strips the managed marker block (and one preceding blank separator line)
/// without touching any other lines. Returns `(updated, changed)`.
fn remove_marker_block(content: &str, profile: &Path) -> PvResult<(String, bool)> {
    let lines = split_lines_preserve_style(content);
    let Some((start, end)) = find_balanced_markers(&lines, profile)? else {
        return Ok((content.to_owned(), false));
    };

    let cut_start = if start > 0 && lines[start - 1].trim_end_matches('\r').is_empty() {
        start - 1
    } else {
        start
    };
    let mut out: Vec<&str> = Vec::with_capacity(lines.len());
    out.extend_from_slice(&lines[..cut_start]);
    out.extend_from_slice(&lines[end + 1..]);
    if out.is_empty() {
        return Ok((String::new(), true));
    }
    Ok((format!("{}\n", out.join("\n")), true))
}

/// Installs or updates the `pvault` PATH block in `profile`. Returns `true` if
/// the file was modified.
pub fn ensure_profile_hook(profile: &Path, user_home: &Path, bin_dir: &Path) -> PvResult<bool> {
    let block = build_hook_block(user_home, bin_dir);
    let resolved = resolve_profile_target(profile)?;
    let existing = if resolved.existed {
        let bytes = fs_io::read_regular_bounded(&resolved.target, MAX_PROFILE_BYTES)?;
        String::from_utf8(bytes.to_vec()).map_err(|_| {
            PvError::new(
                ErrorCode::IoError,
                format!("shell profile {} is not valid UTF-8", profile.display()),
            )
        })?
    } else {
        String::new()
    };

    let (updated, changed) = upsert_marker_block(&existing, &block, profile)?;
    if !changed {
        return Ok(false);
    }
    if resolved.existed {
        check_writable(&resolved.target, profile)?;
    } else if let Some(parent) = resolved.target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                PvError::new(
                    ErrorCode::IoError,
                    format!("cannot create {}: {e}", parent.display()),
                )
            })?;
        }
    }

    write_profile_atomic(&resolved.target, updated.as_bytes(), resolved.mode)?;
    Ok(true)
}

/// Cleanly removes the `pvault` marker block from `profile`. Returns `true` if
/// the file was modified.
pub fn remove_profile_hook(profile: &Path) -> PvResult<bool> {
    let resolved = resolve_profile_target(profile)?;
    if !resolved.existed {
        return Ok(false);
    }
    let bytes = fs_io::read_regular_bounded(&resolved.target, MAX_PROFILE_BYTES)?;
    let existing = String::from_utf8(bytes.to_vec()).map_err(|_| {
        PvError::new(
            ErrorCode::IoError,
            format!("shell profile {} is not valid UTF-8", profile.display()),
        )
    })?;

    let (updated, changed) = remove_marker_block(&existing, profile)?;
    if !changed {
        return Ok(false);
    }
    check_writable(&resolved.target, profile)?;
    write_profile_atomic(&resolved.target, updated.as_bytes(), resolved.mode)?;
    Ok(true)
}

/// Inspection outcome for one shell profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookState {
    Installed,
    Absent,
    Malformed(String),
}

/// Inspects `profile` for a balanced `pvault` PATH hook.
pub fn inspect_profile_hook(profile: &Path) -> HookState {
    let resolved = match resolve_profile_target(profile) {
        Ok(r) if r.existed => r,
        Ok(_) => return HookState::Absent,
        Err(e) => return HookState::Malformed(e.message),
    };
    let bytes = match fs_io::read_regular_bounded(&resolved.target, MAX_PROFILE_BYTES) {
        Ok(b) => b,
        Err(e) => return HookState::Malformed(e.message),
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return HookState::Malformed("not valid UTF-8".to_owned());
    };
    let lines = split_lines_preserve_style(text);
    match find_balanced_markers(&lines, profile) {
        Ok(Some((start, end))) => {
            if lines[start + 1..end].iter().any(|l| l.contains("PATH")) {
                HookState::Installed
            } else {
                HookState::Malformed("pvault marker block does not reference PATH".to_owned())
            }
        }
        Ok(None) => HookState::Absent,
        Err(e) => HookState::Malformed(e.message),
    }
}

/// Result of removing hooks across all candidate profiles.
#[derive(Debug, Default)]
pub struct RemoveReport {
    pub cleaned: Vec<PathBuf>,
    pub warnings: Vec<String>,
}

/// Removes the `pvault` hook from every standard profile under `user_home`
/// (or a single explicit `profile`). Collects per-file failures as warnings so
/// a single read-only secondary profile does not block cleaning the rest.
pub fn remove_hooks(user_home: &Path, explicit_profile: Option<&Path>) -> RemoveReport {
    let targets = match explicit_profile {
        Some(p) => vec![p.to_path_buf()],
        None => all_possible_profiles(user_home),
    };
    let mut report = RemoveReport::default();
    for profile in targets {
        match remove_profile_hook(&profile) {
            Ok(true) => report.cleaned.push(profile),
            Ok(false) => {}
            Err(e) => report.warnings.push(e.message),
        }
    }
    report
}

fn shorten_home(user_home: &Path, path: &Path) -> String {
    match path.strip_prefix(user_home) {
        Ok(rel) if !rel.as_os_str().is_empty() => format!("~/{}", rel.display()),
        _ => path.display().to_string(),
    }
}

/// `pvault shell-hook install | remove | status` entry point.
pub fn run(paths: &PvPaths, cmd: &ShellHookCmd) -> PvResult<()> {
    let user_home = paths.user_home();
    let bin_dir = paths.bin_dir();
    let shell_env = std::env::var("SHELL").ok();

    match cmd {
        ShellHookCmd::Install { profile } => {
            let targets = match profile {
                Some(p) => vec![p.clone()],
                None => active_shell_profiles(&user_home, shell_env.as_deref(), zsh_on_path()),
            };
            let mut updated = Vec::new();
            let mut unchanged = Vec::new();
            let mut warnings = Vec::new();
            for (idx, p) in targets.iter().enumerate() {
                match ensure_profile_hook(p, &user_home, &bin_dir) {
                    Ok(true) => updated.push(shorten_home(&user_home, p)),
                    Ok(false) => unchanged.push(shorten_home(&user_home, p)),
                    Err(e) => {
                        // Primary profile (or explicitly requested profile) is fatal;
                        // secondary profiles degrade to warnings.
                        if profile.is_some() || idx == 0 {
                            return Err(e);
                        }
                        warnings.push(e.message);
                    }
                }
            }
            let mut out = io::stdout().lock();
            if !updated.is_empty() {
                writeln!(
                    out,
                    "installed pvault PATH hook in: {}",
                    tty::escape_display(&updated.join(", "))
                )?;
            }
            if !unchanged.is_empty() {
                writeln!(
                    out,
                    "already up to date: {}",
                    tty::escape_display(&unchanged.join(", "))
                )?;
            }
            for w in &warnings {
                eprintln!("pvault: warning: {}", tty::escape_display(w));
            }
            writeln!(
                out,
                "open a new shell (or source your profile) for PATH changes to take effect"
            )?;
            out.flush()?;
            Ok(())
        }
        ShellHookCmd::Remove { profile } => {
            let report = remove_hooks(&user_home, profile.as_deref());
            let mut out = io::stdout().lock();
            if report.cleaned.is_empty() && report.warnings.is_empty() {
                writeln!(out, "no pvault shell hooks found")?;
            } else if !report.cleaned.is_empty() {
                let list: Vec<String> = report
                    .cleaned
                    .iter()
                    .map(|p| shorten_home(&user_home, p))
                    .collect();
                writeln!(
                    out,
                    "removed pvault PATH hook from: {}",
                    tty::escape_display(&list.join(", "))
                )?;
            }
            for w in &report.warnings {
                eprintln!("pvault: warning: {}", tty::escape_display(w));
            }
            out.flush()?;
            if !report.warnings.is_empty() {
                return Err(PvError::new(
                    ErrorCode::IoError,
                    "some shell profiles could not be cleaned",
                ));
            }
            Ok(())
        }
        ShellHookCmd::Status { profile } => {
            let targets = match profile {
                Some(p) => vec![p.clone()],
                None => all_possible_profiles(&user_home),
            };
            let mut out = io::stdout().lock();
            writeln!(
                out,
                "bin dir: {}",
                tty::escape_display(&shorten_home(&user_home, &bin_dir))
            )?;
            for p in targets {
                let label = tty::escape_display(&shorten_home(&user_home, &p));
                match inspect_profile_hook(&p) {
                    HookState::Installed => writeln!(out, "  installed  {label}")?,
                    HookState::Absent => {
                        if profile.is_some() || fs::symlink_metadata(&p).is_ok() {
                            writeln!(out, "  absent     {label}")?;
                        }
                    }
                    HookState::Malformed(why) => {
                        writeln!(out, "  malformed  {label}: {}", tty::escape_display(&why))?;
                    }
                }
            }
            out.flush()?;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn hook_block_uses_home_relative_or_quoted_path() {
        let home = Path::new("/home/alice");
        let block = build_hook_block(home, Path::new("/home/alice/.pvault/bin"));
        assert!(block.starts_with(MARKER_START));
        assert!(block.ends_with(MARKER_END));
        assert!(block.contains("\"$HOME/.pvault/bin\""));
        assert!(block.contains(r#"case "$-" in *x*|*v*)"#));

        let external = build_hook_block(home, Path::new("/srv/o'reilly/pv/bin"));
        assert!(external.contains(r"'/srv/o'\''reilly/pv/bin'"));
        assert!(!external.contains("$HOME/"));
    }

    #[test]
    fn install_is_idempotent_and_remove_restores_original_content() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let profile = home.join(".zshenv");
        let bin = home.join(".pvault/bin");
        fs::write(&profile, "export EDITOR=vim\n").unwrap();

        assert!(ensure_profile_hook(&profile, home, &bin).unwrap());
        assert_eq!(inspect_profile_hook(&profile), HookState::Installed);
        // Second call is a no-op.
        assert!(!ensure_profile_hook(&profile, home, &bin).unwrap());

        let after_install = fs::read_to_string(&profile).unwrap();
        assert!(after_install.starts_with("export EDITOR=vim\n\n# >>> pvault >>>\n"));
        assert!(after_install.ends_with("# <<< pvault <<<\n"));

        assert!(remove_profile_hook(&profile).unwrap());
        assert_eq!(inspect_profile_hook(&profile), HookState::Absent);
        assert_eq!(fs::read_to_string(&profile).unwrap(), "export EDITOR=vim\n");
        // Second remove is a no-op.
        assert!(!remove_profile_hook(&profile).unwrap());
    }

    #[test]
    fn preserves_symlink_and_permissions_and_rejects_broken_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let dotfiles = home.join("dotfiles");
        fs::create_dir(&dotfiles).unwrap();
        let real_file = dotfiles.join("zshenv");
        fs::write(&real_file, "# stow dotfiles\n").unwrap();
        fs::set_permissions(&real_file, fs::Permissions::from_mode(0o600)).unwrap();

        let link = home.join(".zshenv");
        symlink(&real_file, &link).unwrap();

        assert!(ensure_profile_hook(&link, home, &home.join(".pvault/bin")).unwrap());
        // Symlink itself must still be a symlink to the same dotfiles target.
        assert!(fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read_link(&link).unwrap(), real_file);
        // Permissions on the target preserved.
        assert_eq!(
            fs::metadata(&real_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(inspect_profile_hook(&link), HookState::Installed);

        // Broken symlink is refused without replacing it.
        let broken = home.join(".bashrc");
        symlink(home.join("does-not-exist"), &broken).unwrap();
        let err = ensure_profile_hook(&broken, home, &home.join(".pvault/bin")).unwrap_err();
        assert_eq!(err.code, ErrorCode::IoError);
        assert!(err.message.contains("broken symlink"), "{}", err.message);
        assert!(fs::symlink_metadata(&broken)
            .unwrap()
            .file_type()
            .is_symlink());
    }

    #[test]
    fn refuses_read_only_profile_and_malformed_markers() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let ro = home.join(".profile");
        fs::write(&ro, "# immutable\n").unwrap();
        fs::set_permissions(&ro, fs::Permissions::from_mode(0o444)).unwrap();

        let err = ensure_profile_hook(&ro, home, &home.join(".pvault/bin")).unwrap_err();
        assert_eq!(err.code, ErrorCode::IoError);
        assert!(err.message.contains("read-only"), "{}", err.message);
        assert_eq!(fs::read_to_string(&ro).unwrap(), "# immutable\n");
        // Restore permissions so tempdir cleanup succeeds everywhere.
        fs::set_permissions(&ro, fs::Permissions::from_mode(0o644)).unwrap();

        // Malformed/unbalanced markers.
        let bad = home.join(".zshenv");
        fs::write(&bad, format!("{MARKER_START}\nexport FOO=1\n")).unwrap();
        let err = ensure_profile_hook(&bad, home, &home.join(".pvault/bin")).unwrap_err();
        assert!(err.message.contains("malformed"), "{}", err.message);
        assert!(matches!(
            inspect_profile_hook(&bad),
            HookState::Malformed(_)
        ));
    }

    #[test]
    fn handles_crlf_profile_with_lf_managed_block() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let profile = home.join(".profile");
        fs::write(&profile, "export A=1\r\n").unwrap();

        assert!(ensure_profile_hook(&profile, home, &home.join(".pvault/bin")).unwrap());
        let text = fs::read_to_string(&profile).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let block_start = lines.iter().position(|l| *l == MARKER_START).unwrap();
        // Managed lines have zero trailing CR.
        for l in &lines[block_start..] {
            assert!(!l.ends_with('\r'), "unexpected CR in managed line: {l:?}");
        }
        assert_eq!(inspect_profile_hook(&profile), HookState::Installed);
    }

    #[test]
    fn hook_executes_cleanly_in_posix_sh_and_deduplicates_path() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let bin = home.join(".pvault/bin");
        fs::create_dir_all(&bin).unwrap();
        let profile = home.join(".profile");
        ensure_profile_hook(&profile, home, &bin).unwrap();

        // Source twice in /bin/sh; bin must appear exactly once at the front.
        let out = std::process::Command::new("/bin/sh")
            .env("HOME", home)
            .env("PATH", "/usr/bin:/bin")
            .args([
                "-c",
                &format!(
                    ". '{}' && . '{}' && printf '%s' \"$PATH\"",
                    profile.display(),
                    profile.display()
                ),
            ])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        assert_eq!(
            String::from_utf8(out.stdout).unwrap(),
            format!("{}:/usr/bin:/bin", bin.display())
        );
    }
}
