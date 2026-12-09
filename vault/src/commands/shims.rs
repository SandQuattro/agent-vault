//! `pvault shims sync [--dir DIR] [--tools a,b,...]`: keeps one symlink per
//! brokered tool (`<dir>/<tool>` → this binary) and removes stale ones.
//!
//! Only symlinks whose target basename is one of [`OWN_BINARY_NAMES`] are ever
//! replaced or removed; regular files and foreign symlinks are left alone.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::cli;
use crate::fs_io;
use crate::paths::{ensure_dir_0700, PvPaths};
use crate::policy::presets::is_forbidden_executable;
use crate::policy::schema::{is_valid_tool_name, MAX_GLOBAL_POLICY_LEN};
use crate::{ErrorCode, PvError, PvResult};

/// Basenames of this multi-call binary: symlinks pointing at one of these are
/// managed by `pvault`.
pub const OWN_BINARY_NAMES: [&str; 2] = ["pentimento-agent-vault", "pvault"];

/// What [`sync_shims`] changed (sorted tool names).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncReport {
    pub created: Vec<String>,
    pub removed: Vec<String>,
}

/// Validates every name in `tools`, then makes `<dir>/<tool>` a symlink to
/// the canonicalized `exe` for each of them and removes every other managed
/// symlink in `dir`.
pub fn sync_shims(dir: &Path, tools: &[String], exe: &Path) -> PvResult<SyncReport> {
    let canonical_exe = fs::canonicalize(exe).map_err(|e| {
        PvError::new(
            ErrorCode::IoError,
            format!("cannot resolve {}: {e}", exe.display()),
        )
    })?;
    // Validate everything before touching the filesystem.
    for name in tools {
        if !is_valid_tool_name(name) {
            return Err(PvError::new(
                ErrorCode::PolicyInvalid,
                format!("invalid tool name {name:?}"),
            ));
        }
        if is_forbidden_executable(name) || OWN_BINARY_NAMES.contains(&name.as_str()) {
            return Err(PvError::new(
                ErrorCode::ForbiddenExecutable,
                format!("{name:?} cannot be a brokered tool"),
            ));
        }
    }
    let desired: BTreeSet<&str> = tools.iter().map(String::as_str).collect();

    match fs::metadata(dir) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => {
            return Err(PvError::new(
                ErrorCode::IoError,
                format!("{} is not a directory", dir.display()),
            ))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => ensure_dir_0700(dir)?,
        Err(e) => {
            return Err(PvError::new(
                ErrorCode::IoError,
                format!("cannot stat {}: {e}", dir.display()),
            ))
        }
    }

    let mut report = SyncReport {
        created: Vec::new(),
        removed: Vec::new(),
    };
    for tool in &desired {
        let link = dir.join(tool);
        if fs::read_link(&link).ok().as_deref() == Some(canonical_exe.as_path()) {
            continue;
        }
        fs_io::ensure_symlink(&link, &canonical_exe, &OWN_BINARY_NAMES)?;
        report.created.push((*tool).to_owned());
    }

    let entries = fs::read_dir(dir).map_err(|e| {
        PvError::new(
            ErrorCode::IoError,
            format!("cannot list {}: {e}", dir.display()),
        )
    })?;
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_str().is_some_and(|n| desired.contains(n)) {
            continue;
        }
        if fs_io::remove_symlink_if_target_basename(&entry.path(), &OWN_BINARY_NAMES)? {
            report.removed.push(name.to_string_lossy().into_owned());
        }
    }
    report.created.sort();
    report.removed.sort();
    Ok(report)
}

/// The `[tools.*]` keys of the on-disk (unverified) `policy.toml`; empty when
/// the file is missing or has no `[tools]` table.
fn policy_tool_names(paths: &PvPaths) -> PvResult<Vec<String>> {
    let path = paths.policy_toml();
    let Some(bytes) = fs_io::read_regular_bounded_opt(&path, MAX_GLOBAL_POLICY_LEN)? else {
        return Ok(Vec::new());
    };
    let invalid = |why: String| {
        PvError::new(
            ErrorCode::PolicyInvalid,
            format!("{}: {why}", path.display()),
        )
    };
    let text = std::str::from_utf8(&bytes).map_err(|_| invalid("not UTF-8".to_owned()))?;
    let value: toml::Table = toml::from_str(text).map_err(|e| invalid(e.to_string()))?;
    Ok(match value.get("tools") {
        Some(toml::Value::Table(t)) => t.keys().cloned().collect(),
        _ => Vec::new(),
    })
}

/// `pvault shims sync`.
pub fn run(paths: &PvPaths, args: &cli::ShimsSyncArgs) -> PvResult<()> {
    let dir = match &args.dir {
        Some(d) => d.clone(),
        None => {
            let d = paths.shims_dir();
            ensure_dir_0700(&d)?;
            d
        }
    };
    let tools = if args.tools.is_empty() {
        policy_tool_names(paths)?
    } else {
        args.tools.clone()
    };
    let report = sync_shims(&dir, &tools, &std::env::current_exe()?)?;
    let list = |v: &[String]| {
        if v.is_empty() {
            String::new()
        } else {
            format!(" ({})", v.join(", "))
        }
    };
    println!(
        "shims in {}: created {}{}, removed {}{}",
        dir.display(),
        report.created.len(),
        list(&report.created),
        report.removed.len(),
        list(&report.removed)
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn names(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    /// A fake own binary (`<tmp>/bin/pvault`) and its canonical path.
    fn fake_exe(tmp: &Path) -> std::path::PathBuf {
        let bin = tmp.join("bin");
        fs::create_dir(&bin).unwrap();
        let exe = bin.join("pvault");
        fs::write(&exe, b"#!/bin/false\n").unwrap();
        fs::canonicalize(&exe).unwrap()
    }

    #[test]
    fn sync_creates_and_removes_only_own_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let exe = fake_exe(tmp.path());
        let dir = tmp.path().join("shims");

        // Creates the directory (0700) and one link per (deduplicated) tool.
        let r = sync_shims(&dir, &s(&["psql", "gh", "gh"]), &exe).unwrap();
        assert_eq!(r.created, s(&["gh", "psql"]));
        assert!(r.removed.is_empty());
        assert_eq!(names(&dir), s(&["gh", "psql"]));
        assert_eq!(fs::read_link(dir.join("gh")).unwrap(), exe);
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o7777;
            assert_eq!(mode, 0o700);
        }

        // Idempotent.
        let r = sync_shims(&dir, &s(&["gh", "psql"]), &exe).unwrap();
        assert!(r.created.is_empty() && r.removed.is_empty(), "{r:?}");

        // Foreign entries and a stale own link pointing elsewhere.
        fs::write(dir.join("notes.txt"), b"keep").unwrap();
        symlink("/usr/bin/env", dir.join("env-link")).unwrap();
        symlink("/opt/old/pentimento-agent-vault", dir.join("wrangler")).unwrap();
        fs::remove_file(dir.join("psql")).unwrap();
        symlink("/opt/old/pvault", dir.join("psql")).unwrap();

        let r = sync_shims(&dir, &s(&["gh", "psql"]), &exe).unwrap();
        assert_eq!(r.created, s(&["psql"]), "retargeted own link");
        assert_eq!(r.removed, s(&["wrangler"]));
        assert_eq!(names(&dir), s(&["env-link", "gh", "notes.txt", "psql"]));
        assert_eq!(fs::read_link(dir.join("psql")).unwrap(), exe);
        assert_eq!(
            fs::read_link(dir.join("env-link")).unwrap(),
            Path::new("/usr/bin/env")
        );
        assert_eq!(fs::read(dir.join("notes.txt")).unwrap(), b"keep");

        // Empty desired set removes every own link only.
        let r = sync_shims(&dir, &[], &exe).unwrap();
        assert!(r.created.is_empty());
        assert_eq!(r.removed, s(&["gh", "psql"]));
        assert_eq!(names(&dir), s(&["env-link", "notes.txt"]));

        // A desired name occupied by a regular file / foreign link is refused
        // and the file left intact.
        let err = sync_shims(&dir, &s(&["notes.txt"]), &exe).unwrap_err();
        assert_eq!(err.code, ErrorCode::IoError);
        assert_eq!(fs::read(dir.join("notes.txt")).unwrap(), b"keep");
        let err = sync_shims(&dir, &s(&["env-link"]), &exe).unwrap_err();
        assert_eq!(err.code, ErrorCode::IoError);

        // A missing exe is an io_error.
        let err = sync_shims(&dir, &s(&["gh"]), &tmp.path().join("nope")).unwrap_err();
        assert_eq!(err.code, ErrorCode::IoError);
    }

    #[test]
    fn sync_rejects_forbidden_or_invalid_tool_names() {
        let tmp = tempfile::tempdir().unwrap();
        let exe = fake_exe(tmp.path());
        let dir = tmp.path().join("shims");
        for bad in ["", "Gh", "../gh", "a/b", ".hidden", "-x", "gh token"] {
            let err = sync_shims(&dir, &s(&["gh", bad]), &exe).unwrap_err();
            assert_eq!(err.code, ErrorCode::PolicyInvalid, "{bad:?}");
        }
        for bad in [
            "pvault",
            "pvaultd",
            "pentimento-agent-vault",
            "bash",
            "python3",
            "env",
        ] {
            let err = sync_shims(&dir, &s(&["gh", bad]), &exe).unwrap_err();
            assert_eq!(err.code, ErrorCode::ForbiddenExecutable, "{bad:?}");
        }
        // Validation happens before any filesystem change.
        assert!(!dir.exists());
    }

    #[test]
    fn run_reads_tool_names_from_unverified_policy() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = PvPaths::new(tmp.path().join("p"), tmp.path().join("h"));
        fs::create_dir_all(paths.home()).unwrap();
        assert_eq!(policy_tool_names(&paths).unwrap(), Vec::<String>::new());
        fs::write(
            paths.policy_toml(),
            "schema = 1\nversion = 1\n[tools.gh]\nexec = \"/x\"\n[tools.psql.env]\nA = \"b\"\n",
        )
        .unwrap();
        assert_eq!(policy_tool_names(&paths).unwrap(), s(&["gh", "psql"]));
        fs::write(paths.policy_toml(), "schema = 1\nversion = 1\n").unwrap();
        assert!(policy_tool_names(&paths).unwrap().is_empty());
        fs::write(paths.policy_toml(), "not = [toml").unwrap();
        assert_eq!(
            policy_tool_names(&paths).unwrap_err().code,
            ErrorCode::PolicyInvalid
        );
    }
}
