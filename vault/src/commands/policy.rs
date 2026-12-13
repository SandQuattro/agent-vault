//! `pvault policy sign [--project DIR] | verify [--project DIR] |
//! show [--project DIR] | unpin --project DIR`.
//!
//! Signing follows the crash-safe flow of spec "Crash-safe signing flow":
//! the candidate is read into memory, its top-level `version` is rewritten to
//! `stored_counter + 1`, the daemon previews and (after `Sign? [y/N]`) signs
//! it without touching counters, the CLI writes policy then `.sig`, and only
//! then `policy_commit` advances the counter.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use crate::cli::{self, PolicyCmd};
use crate::ipc::frame::FrameType;
use crate::ipc::proto::{ClientMsg, DaemonMsg};
use crate::paths::PvPaths;
use crate::policy::schema::MAX_SIG_FILE_LEN;
use crate::policy::sign::{rewrite_top_level_version, PolicyScope};
use crate::shim::{self, AdminClient};
use crate::{fs_io, hex_lower, tty, ErrorCode, PvError, PvResult};

/// Names appended to `.git/info/exclude` by `policy sign --project`.
const EXCLUDED_FILES: [&str; 2] = [".pvault.toml", ".pvault.toml.sig"];
/// Upper bound when reading an existing `.git/info/exclude`.
const MAX_EXCLUDE_LEN: usize = 1_048_576;

/// Verifies the daemon, prompts for the vault password on `/dev/tty`, then
/// returns a freshly connected, authenticated client.
fn authed_client(paths: &PvPaths) -> PvResult<AdminClient> {
    // Peer check (and stale-binary refusal) before the password prompt.
    drop(shim::connect_trusted(paths)?);
    let password = tty::prompt_hidden("Password: ")?;
    // Fresh connection: a slow prompt must not hit the daemon's idle timeout.
    let mut client = shim::connect_trusted(paths)?;
    client.authenticate(&password)?;
    Ok(client)
}

fn unexpected() -> PvError {
    PvError::new(ErrorCode::ProtocolError, "unexpected daemon reply")
}

fn print(text: &str) -> PvResult<()> {
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes())?;
    out.flush()?;
    Ok(())
}

/// A UTF-8 rendering of `dir` (scope strings and IPC fields are UTF-8).
fn utf8_dir(dir: &Path) -> PvResult<&str> {
    dir.to_str().ok_or_else(|| {
        PvError::new(
            ErrorCode::Usage,
            format!("{} is not valid UTF-8", dir.display()),
        )
    })
}

/// `Global`, or `Project(canonical DIR)` for `--project DIR`.
fn scope_for(project: Option<&Path>) -> PvResult<PolicyScope> {
    let Some(dir) = project else {
        return Ok(PolicyScope::Global);
    };
    let canonical = std::fs::canonicalize(dir).map_err(|e| {
        PvError::new(
            ErrorCode::Usage,
            format!("cannot resolve project directory {}: {e}", dir.display()),
        )
    })?;
    if !canonical.is_dir() {
        return Err(PvError::new(
            ErrorCode::Usage,
            format!("{} is not a directory", canonical.display()),
        ));
    }
    PolicyScope::parse(&format!("project:{}", utf8_dir(&canonical)?))
}

/// `confirm(summary, diff, warnings)` callback of [`sign_flow`].
pub type SignConfirm<'a> = dyn FnMut(&[String], &[String], &[String]) -> PvResult<bool> + 'a;

/// Reads the on-disk policy bytes, then writes the signed pair with
/// `write_policy_pair` (restores them if the `.sig` write fails).
fn write_signed_pair(
    policy: &Path,
    sig: &Path,
    max_len: usize,
    rewritten: &[u8],
    sig_text: &[u8],
) -> PvResult<()> {
    let Some(previous) = fs_io::read_regular_bounded_opt(policy, max_len)? else {
        let name = policy
            .file_name()
            .unwrap_or(policy.as_os_str())
            .to_string_lossy();
        return Err(PvError::new(
            ErrorCode::IoError,
            format!("{name} disappeared during signing; nothing was written"),
        ));
    };
    crate::daemon::policy_edit::write_policy_pair(policy, sig, rewritten, sig_text, &previous)
}

/// Runs spec signing-flow steps 2–7 on an authenticated connection.
///
/// `confirm(summary, diff, warnings)` decides whether to sign; on `false`
/// nothing is written and `Ok(false)` is returned. On `true` the rewritten
/// policy and then its `.sig` are written atomically (`0600`) by
/// `write_signed_pair`, which puts the previous policy bytes back if the
/// `.sig` write fails, before `policy_commit`.
pub fn sign_flow(
    client: &mut AdminClient,
    scope: &PolicyScope,
    candidate: &[u8],
    paths: &PvPaths,
    confirm: &mut SignConfirm<'_>,
) -> PvResult<bool> {
    let scope_str = scope.as_scope_string();
    let DaemonMsg::PolicyCounterReply { stored_counter, .. } = client.call(
        &ClientMsg::PolicyCounter {
            scope: scope_str.clone(),
        },
        None,
    )?
    else {
        return Err(unexpected());
    };
    let next = stored_counter
        .unwrap_or(0)
        .checked_add(1)
        .ok_or_else(|| PvError::new(ErrorCode::PolicyInvalid, "policy version overflow"))?;
    let rewritten = rewrite_top_level_version(candidate, next)?;
    let candidate_digest = hex_lower(blake3::hash(&rewritten).as_bytes());

    let DaemonMsg::PolicySignPreview {
        digest,
        version,
        summary,
        diff,
        warnings,
        ..
    } = client.call(
        &ClientMsg::PolicySign { scope: scope_str },
        Some((FrameType::PolicyBytes, &rewritten)),
    )?
    else {
        return Err(unexpected());
    };
    if digest != candidate_digest || version != next {
        return Err(PvError::new(
            ErrorCode::ProtocolError,
            "daemon preview does not match the candidate",
        ));
    }
    if !confirm(&summary, &diff, &warnings)? {
        return Ok(false);
    }

    let DaemonMsg::PolicySignature {
        digest: signed_digest,
        sig_text,
    } = client.call(
        &ClientMsg::PolicySignConfirm {
            digest: digest.clone(),
        },
        None,
    )?
    else {
        return Err(unexpected());
    };
    if signed_digest != digest || sig_text.len() > MAX_SIG_FILE_LEN {
        return Err(PvError::new(
            ErrorCode::ProtocolError,
            "daemon signature does not match the candidate",
        ));
    }

    let (policy_path, sig_path) = scope.files(paths);
    write_signed_pair(
        &policy_path,
        &sig_path,
        scope.max_len(),
        &rewritten,
        sig_text.as_bytes(),
    )?;

    match client.call(&ClientMsg::PolicyCommit { digest }, None)? {
        DaemonMsg::Ok => Ok(true),
        _ => Err(unexpected()),
    }
}

/// Appends `.pvault.toml` and `.pvault.toml.sig` (each once) to
/// `.git/info/exclude` of the nearest ancestor of `project_dir` (inclusive)
/// that has a `.git` **directory**, creating `info/` if needed. Returns
/// whether the file changed.
///
/// A `.git` that is not a directory (worktree / submodule gitfile, symlink)
/// only prints a warning; no `.git` at all is `Ok(false)`.
pub fn append_git_exclude(project_dir: &Path) -> PvResult<bool> {
    for dir in project_dir.ancestors() {
        let git = dir.join(".git");
        let meta = match std::fs::symlink_metadata(&git) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        if !meta.is_dir() {
            eprintln!(
                "pvault: warning: {} is not a directory; add {} and {} to its exclude file manually",
                tty::escape_display(&git.to_string_lossy()),
                EXCLUDED_FILES[0],
                EXCLUDED_FILES[1]
            );
            return Ok(false);
        }
        let info = git.join("info");
        std::fs::create_dir_all(&info)?;
        let exclude = info.join("exclude");
        let existing = fs_io::read_regular_bounded_opt(&exclude, MAX_EXCLUDE_LEN)?
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();
        let mut out = existing.clone();
        let mut changed = false;
        for name in EXCLUDED_FILES {
            if existing.lines().any(|l| l.trim_end_matches('\r') == name) {
                continue;
            }
            if !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(name);
            out.push('\n');
            changed = true;
        }
        if changed {
            fs_io::write_atomic(&exclude, out.as_bytes(), 0o644, true)?;
        }
        return Ok(changed);
    }
    Ok(false)
}

/// The text shown before `Sign? [y/N]`.
pub fn format_preview(summary: &[String], diff: &[String], warnings: &[String]) -> String {
    let mut out = String::from("Policy summary:\n");
    for line in summary {
        out.push_str(&format!("  {}\n", tty::escape_display(line)));
    }
    out.push_str("Changes since the last accepted policy:\n");
    if diff.is_empty() {
        out.push_str("  (none)\n");
    }
    for line in diff {
        out.push_str(&format!("  {}\n", tty::escape_display(line)));
    }
    for line in warnings {
        out.push_str(&format!("warning: {}\n", tty::escape_display(line)));
    }
    out
}

/// `policy_verify` for `scope`; a failed verification becomes its error.
fn verified(
    client: &mut AdminClient,
    scope: &PolicyScope,
) -> PvResult<(u64, String, Vec<String>, Vec<String>)> {
    let DaemonMsg::PolicyVerifyReply {
        ok,
        code,
        message,
        version,
        signer,
        summary,
        registered_projects,
        ..
    } = client.call(
        &ClientMsg::PolicyVerify {
            scope: scope.as_scope_string(),
        },
        None,
    )?
    else {
        return Err(unexpected());
    };
    match (ok, version, signer) {
        (true, Some(version), Some(signer)) => Ok((version, signer, summary, registered_projects)),
        _ => Err(PvError::new(
            code.unwrap_or(scope.invalid_code()),
            tty::escape_display(message.as_deref().unwrap_or("policy verification failed")),
        )),
    }
}

/// `pvault policy ...` entry point. Every subcommand authenticates with the
/// vault password from `/dev/tty`.
pub fn run(paths: &PvPaths, cmd: &cli::PolicyCmd) -> PvResult<()> {
    match cmd {
        PolicyCmd::Sign { project } => {
            let scope = scope_for(project.as_deref())?;
            let (policy_path, _) = scope.files(paths);
            let candidate = fs_io::read_regular_bounded(&policy_path, scope.max_len())?;
            let mut client = authed_client(paths)?;
            let signed = sign_flow(
                &mut client,
                &scope,
                &candidate,
                paths,
                &mut |summary, diff, warnings| {
                    print(&format_preview(summary, diff, warnings))?;
                    tty::confirm_tty("Sign?")
                },
            )?;
            if !signed {
                return print("not signed; nothing was written\n");
            }
            print(&format!(
                "signed {}\n",
                tty::escape_display(&policy_path.to_string_lossy())
            ))?;
            if let PolicyScope::Project(dir) = &scope {
                if append_git_exclude(dir)? {
                    print("added .pvault.toml and .pvault.toml.sig to .git/info/exclude\n")?;
                }
            }
            Ok(())
        }
        PolicyCmd::Verify { project } => {
            let scope = scope_for(project.as_deref())?;
            let mut client = authed_client(paths)?;
            let (version, signer, _, registered) = verified(&mut client, &scope)?;
            let mut out = format!("ok version={version} signer={signer}\n");
            for p in registered {
                out.push_str(&format!(
                    "registered project: {}\n",
                    tty::escape_display(&p)
                ));
            }
            print(&out)
        }
        PolicyCmd::Show { project } => {
            let scope = scope_for(project.as_deref())?;
            let mut client = authed_client(paths)?;
            let (_, _, summary, _) = verified(&mut client, &scope)?;
            print(
                &summary
                    .iter()
                    .map(|l| format!("{}\n", tty::escape_display(l)))
                    .collect::<String>(),
            )
        }
        PolicyCmd::Unpin { project } => {
            // A deleted project directory is named by its registered path.
            let dir: PathBuf = match std::fs::canonicalize(project) {
                Ok(c) => c,
                Err(_) if project.is_absolute() => project.clone(),
                Err(e) => {
                    return Err(PvError::new(
                        ErrorCode::Usage,
                        format!(
                            "cannot resolve {} ({e}); pass the absolute registered path",
                            project.display()
                        ),
                    ))
                }
            };
            let dir_str = utf8_dir(&dir)?.to_owned();
            PolicyScope::parse(&format!("project:{dir_str}"))?;
            // Peer check before any prompt.
            drop(shim::connect_trusted(paths)?);
            if !tty::confirm_tty(&format!("Unpin project {}?", tty::escape_display(&dir_str)))? {
                return print("not unpinned\n");
            }
            let mut client = authed_client(paths)?;
            match client.call(&ClientMsg::PolicyUnpin { project: dir_str }, None)? {
                DaemonMsg::Ok => print(&format!(
                    "unpinned {}\n",
                    tty::escape_display(&dir.to_string_lossy())
                )),
                _ => Err(unexpected()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::schema::{MAX_GLOBAL_POLICY_LEN, MAX_MANIFEST_LEN};
    use std::fs;

    fn exclude_lines(repo: &Path) -> Vec<String> {
        fs::read_to_string(repo.join(".git/info/exclude"))
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn git_exclude_appended_once() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let project = repo.join("a").join("b");
        fs::create_dir_all(&project).unwrap();
        fs::create_dir(repo.join(".git")).unwrap();

        assert!(append_git_exclude(&project).unwrap());
        assert_eq!(
            exclude_lines(&repo),
            vec![".pvault.toml".to_owned(), ".pvault.toml.sig".to_owned()]
        );
        // Second run: already present, nothing appended.
        assert!(!append_git_exclude(&project).unwrap());
        assert!(!append_git_exclude(&repo).unwrap());
        assert_eq!(exclude_lines(&repo).len(), 2);

        // Existing content without a trailing newline; one name present.
        fs::write(repo.join(".git/info/exclude"), "*.log\n.pvault.toml").unwrap();
        assert!(append_git_exclude(&project).unwrap());
        assert_eq!(
            exclude_lines(&repo),
            vec![
                "*.log".to_owned(),
                ".pvault.toml".to_owned(),
                ".pvault.toml.sig".to_owned()
            ]
        );
        assert!(!append_git_exclude(&project).unwrap());

        // A `.git` file (worktree / submodule) is skipped with a warning.
        let wt = tmp.path().join("worktree");
        fs::create_dir(&wt).unwrap();
        fs::write(wt.join(".git"), "gitdir: /elsewhere\n").unwrap();
        assert!(!append_git_exclude(&wt).unwrap());
        assert!(!wt.join("info").exists());

        // No repository at all.
        let plain = tmp.path().join("plain");
        fs::create_dir(&plain).unwrap();
        assert!(!append_git_exclude(&plain).unwrap());
    }

    #[test]
    fn preview_format_escapes_and_marks_empty_diff() {
        let text = format_preview(
            &["settings.notify = \"auto\"".into()],
            &[],
            &["tool x\u{1b}[31m has no preset".into()],
        );
        assert!(text.starts_with("Policy summary:\n  settings.notify"));
        assert!(text.contains("  (none)\n"));
        assert!(!text.contains('\u{1b}'));
    }

    #[test]
    fn scope_for_canonicalizes_project() {
        assert_eq!(scope_for(None).unwrap(), PolicyScope::Global);
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("p");
        fs::create_dir(&dir).unwrap();
        let canonical = fs::canonicalize(&dir).unwrap();
        let dotted = tmp.path().join("p").join("..").join("p");
        assert_eq!(
            scope_for(Some(&dotted)).unwrap(),
            PolicyScope::Project(canonical)
        );
        assert_eq!(
            scope_for(Some(&tmp.path().join("missing")))
                .unwrap_err()
                .code,
            ErrorCode::Usage
        );
    }

    #[test]
    fn without_daemon_is_unreachable() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = PvPaths::new(tmp.path().join("pv"), tmp.path().to_path_buf());
        let err = run(&paths, &PolicyCmd::Verify { project: None }).unwrap_err();
        assert_eq!(err.code, ErrorCode::DaemonUnreachable);
    }

    #[test]
    fn write_signed_pair_restores_on_sig_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let policy = tmp.path().join(".pvault.toml");
        let sig = tmp.path().join(".pvault.toml.sig");
        fs::write(&policy, b"old manifest").unwrap();
        fs::create_dir(&sig).unwrap();
        fs::write(sig.join("keep"), b"x").unwrap();

        let err = write_signed_pair(&policy, &sig, MAX_MANIFEST_LEN, b"new manifest", b"new sig")
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::IoError);
        assert!(
            err.message.starts_with("cannot write .pvault.toml.sig: "),
            "{}",
            err.message
        );
        assert!(
            err.message.ends_with("previous .pvault.toml restored"),
            "{}",
            err.message
        );
        assert_eq!(fs::read(&policy).unwrap(), b"old manifest");
        assert!(sig.is_dir());
    }

    #[test]
    fn write_signed_pair_missing_policy_writes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let policy = tmp.path().join("policy.toml");
        let sig = tmp.path().join("policy.toml.sig");

        let err = write_signed_pair(
            &policy,
            &sig,
            MAX_GLOBAL_POLICY_LEN,
            b"new policy",
            b"new sig",
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::IoError);
        assert_eq!(
            err.message,
            "policy.toml disappeared during signing; nothing was written"
        );
        assert!(!policy.exists());
        assert!(!sig.exists());
    }

    #[test]
    fn write_signed_pair_writes_both() {
        let tmp = tempfile::tempdir().unwrap();
        let policy = tmp.path().join("policy.toml");
        let sig = tmp.path().join("policy.toml.sig");
        fs::write(&policy, b"old policy").unwrap();
        fs::write(&sig, b"old sig").unwrap();

        write_signed_pair(
            &policy,
            &sig,
            MAX_GLOBAL_POLICY_LEN,
            b"new policy",
            b"new sig",
        )
        .unwrap();
        assert_eq!(fs::read(&policy).unwrap(), b"new policy");
        assert_eq!(fs::read(&sig).unwrap(), b"new sig");
    }
}
