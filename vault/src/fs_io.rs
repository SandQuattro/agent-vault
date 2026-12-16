//! Atomic writes, bounded no-follow reads and owned-symlink management.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::{hex_lower, random_array, sys, ErrorCode, PvError, PvResult};

fn io_err(what: &str, path: &Path, e: &io::Error) -> PvError {
    PvError::new(
        ErrorCode::IoError,
        format!("{what} {}: {e}", path.display()),
    )
}

/// Parent directory of `path`, mapping a bare file name to `.`.
fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// `<dir>/.<16 hex>.tmp`
fn temp_sibling(dir: &Path) -> PvResult<PathBuf> {
    let rnd: [u8; 8] = random_array()?;
    Ok(dir.join(format!(".{}.tmp", hex_lower(&rnd))))
}

/// Writes `data` to `path` atomically via a synced `.<16 hex>.tmp` sibling
/// created with `mode` (masked by the umask), **without** fsyncing the parent
/// directory. Callers that need directory durability call [`fsync_dir`] after
/// reconciling any in-memory state with the published file.
pub fn write_atomic_no_dirsync(
    path: &Path,
    data: &[u8],
    mode: u32,
    overwrite: bool,
) -> PvResult<()> {
    let dir = parent_dir(path);
    let tmp = temp_sibling(dir)?;
    let res = write_and_publish(&tmp, path, data, mode, overwrite);
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
        return res;
    }
    Ok(())
}

/// Writes `data` to `path` atomically via a synced `.<16 hex>.tmp` sibling
/// created with `mode` (masked by the umask), then fsyncs the parent dir.
///
/// With `overwrite == false` an existing `path` is never replaced and the call
/// fails with an `io_error` mentioning "already exists".
pub fn write_atomic(path: &Path, data: &[u8], mode: u32, overwrite: bool) -> PvResult<()> {
    write_atomic_no_dirsync(path, data, mode, overwrite)?;
    fsync_dir(parent_dir(path))
}

fn write_and_publish(
    tmp: &Path,
    path: &Path,
    data: &[u8],
    mode: u32,
    overwrite: bool,
) -> PvResult<()> {
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(tmp)
            .map_err(|e| io_err("cannot create temp file", tmp, &e))?;
        f.write_all(data)
            .map_err(|e| io_err("cannot write", tmp, &e))?;
        f.sync_all().map_err(|e| io_err("cannot sync", tmp, &e))?;
    }
    if overwrite {
        fs::rename(tmp, path).map_err(|e| io_err("cannot replace", path, &e))
    } else {
        publish_no_replace(tmp, path)
    }
}

fn already_exists(path: &Path) -> PvError {
    PvError::new(
        ErrorCode::IoError,
        format!("{} already exists", path.display()),
    )
}

/// `hard_link` + `remove_file` so a concurrently created `dst` is never
/// clobbered; falls back to `rename` only on filesystems without hard links
/// when `dst` still does not exist.
fn publish_no_replace(tmp: &Path, dst: &Path) -> PvResult<()> {
    match fs::hard_link(tmp, dst) {
        Ok(()) => {
            if let Err(e) = fs::remove_file(tmp) {
                let _ = fs::remove_file(dst);
                return Err(io_err("cannot remove temp file", tmp, &e));
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(already_exists(dst)),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::Unsupported | io::ErrorKind::PermissionDenied
            ) =>
        {
            if dst.symlink_metadata().is_ok() {
                return Err(already_exists(dst));
            }
            fs::rename(tmp, dst).map_err(|e| io_err("cannot publish", dst, &e))
        }
        Err(e) => Err(io_err("cannot publish", dst, &e)),
    }
}

/// `fsync`s directory `dir` (opened without following symlinks).
pub fn fsync_dir(dir: &Path) -> PvResult<()> {
    let fd = sys::open_dir_nofollow(dir).map_err(|e| io_err("cannot open directory", dir, &e))?;
    File::from(fd)
        .sync_all()
        .map_err(|e| io_err("cannot sync directory", dir, &e))
}

/// Reads at most `max_len` bytes from regular file `path` without following a
/// final symlink and without blocking on FIFOs.
pub fn read_regular_bounded(path: &Path, max_len: usize) -> PvResult<Zeroizing<Vec<u8>>> {
    let file =
        sys::open_read_nofollow_nonblock(path).map_err(|e| io_err("cannot open", path, &e))?;
    read_open_regular(file, path, max_len)
}

fn read_open_regular(file: File, path: &Path, max_len: usize) -> PvResult<Zeroizing<Vec<u8>>> {
    let meta = file
        .metadata()
        .map_err(|e| io_err("cannot stat", path, &e))?;
    if !meta.file_type().is_file() {
        return Err(PvError::new(
            ErrorCode::IoError,
            format!("{} is not a regular file", path.display()),
        ));
    }
    let limit = u64::try_from(max_len).unwrap_or(u64::MAX).saturating_add(1);
    let mut buf = Zeroizing::new(Vec::new());
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| io_err("cannot read", path, &e))?;
    if buf.len() > max_len {
        return Err(PvError::new(
            ErrorCode::IoError,
            format!("{} is too large (limit {max_len} bytes)", path.display()),
        ));
    }
    Ok(buf)
}

/// Like [`read_regular_bounded`] but returns `Ok(None)` when `path` does not exist.
pub fn read_regular_bounded_opt(
    path: &Path,
    max_len: usize,
) -> PvResult<Option<Zeroizing<Vec<u8>>>> {
    match sys::open_read_nofollow_nonblock(path) {
        Ok(file) => read_open_regular(file, path, max_len).map(Some),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io_err("cannot open", path, &e)),
    }
}

/// Opens `path` with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` and
/// checks (via `fstat` on the open descriptor) that it is a regular file of at
/// most `max_len` bytes.
pub fn open_regular_nofollow(path: &Path, max_len: u64) -> PvResult<(File, fs::Metadata)> {
    let file =
        sys::open_read_nofollow_nonblock(path).map_err(|e| io_err("cannot open", path, &e))?;
    let meta = file
        .metadata()
        .map_err(|e| io_err("cannot stat", path, &e))?;
    if !meta.file_type().is_file() {
        return Err(PvError::new(
            ErrorCode::IoError,
            format!("{} is not a regular file", path.display()),
        ));
    }
    if meta.len() > max_len {
        return Err(too_large(path, max_len));
    }
    Ok((file, meta))
}

fn too_large(path: &Path, max_len: u64) -> PvError {
    PvError::new(
        ErrorCode::IoError,
        format!("{} is too large (limit {max_len} bytes)", path.display()),
    )
}

/// SHA-256 of an open file from offset 0, reading at most `max_len` bytes
/// (a file that grows past `max_len` while being read is rejected).
pub fn sha256_open_file(file: &File, max_len: u64) -> PvResult<[u8; 32]> {
    use sha2::Digest as _;
    let what = Path::new("open file");
    let mut reader: &File = file;
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|e| io_err("cannot seek", what, &e))?;
    let mut limited = reader.take(max_len.saturating_add(1));
    let mut hasher = sha2::Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = match limited.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(io_err("cannot read", what, &e)),
        };
        total = total.saturating_add(n as u64);
        if total > max_len {
            return Err(too_large(what, max_len));
        }
        hasher.update(&buf[..n]);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    Ok(out)
}

/// [`open_regular_nofollow`] + [`sha256_open_file`].
pub fn sha256_file_nofollow(path: &Path, max_len: u64) -> PvResult<[u8; 32]> {
    let (file, _) = open_regular_nofollow(path, max_len)?;
    sha256_open_file(&file, max_len)
}

/// `None` if `link` does not exist; `Some(true)` if it is a symlink whose
/// target basename is in `basenames`; `Some(false)` for anything else.
fn link_state(link: &Path, basenames: &[&str]) -> PvResult<Option<bool>> {
    let meta = match fs::symlink_metadata(link) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_err("cannot stat", link, &e)),
    };
    if !meta.file_type().is_symlink() {
        return Ok(Some(false));
    }
    let target = fs::read_link(link).map_err(|e| io_err("cannot read link", link, &e))?;
    let ours = target
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| basenames.contains(&n));
    Ok(Some(ours))
}

/// Removes `link` only if it is a symlink whose target basename is one of
/// `basenames`. Returns whether it was removed; missing links yield `Ok(false)`.
pub fn remove_symlink_if_target_basename(link: &Path, basenames: &[&str]) -> PvResult<bool> {
    match link_state(link, basenames)? {
        Some(true) => {
            fs::remove_file(link).map_err(|e| io_err("cannot remove", link, &e))?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// Makes `link` a symlink to `target`. An existing entry is replaced only if it
/// is a symlink whose target basename is in `own_basenames`; any other existing
/// file, directory or symlink is left untouched and an `io_error` is returned.
pub fn ensure_symlink(link: &Path, target: &Path, own_basenames: &[&str]) -> PvResult<()> {
    match link_state(link, own_basenames)? {
        None => std::os::unix::fs::symlink(target, link)
            .map_err(|e| io_err("cannot create symlink", link, &e)),
        Some(false) => Err(PvError::new(
            ErrorCode::IoError,
            format!(
                "{} already exists and is not managed by pvault; refusing to replace it",
                link.display()
            ),
        )),
        Some(true) => {
            if fs::read_link(link).ok().as_deref() == Some(target) {
                return Ok(());
            }
            let tmp = temp_sibling(parent_dir(link))?;
            std::os::unix::fs::symlink(target, &tmp)
                .map_err(|e| io_err("cannot create symlink", &tmp, &e))?;
            if let Err(e) = fs::rename(&tmp, link) {
                let _ = fs::remove_file(&tmp);
                return Err(io_err("cannot replace symlink", link, &e));
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::time::{Duration, Instant};

    fn entries(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn write_atomic_sets_mode_and_replaces() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("f");
        write_atomic(&p, b"one", 0o600, false).unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"one");
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        write_atomic(&p, b"two", 0o600, true).unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"two");
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn write_atomic_no_overwrite_refuses_existing() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("f");
        fs::write(&p, b"orig").unwrap();
        let e = write_atomic(&p, b"new", 0o600, false).unwrap_err();
        assert_eq!(e.code, ErrorCode::IoError);
        assert!(e.message.contains("already exists"), "{}", e.message);
        assert_eq!(fs::read(&p).unwrap(), b"orig");
        assert_eq!(entries(t.path()), vec!["f"]);
    }

    #[test]
    fn write_atomic_leaves_no_temp_files() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("f");
        write_atomic(&p, b"a", 0o600, false).unwrap();
        write_atomic(&p, b"b", 0o600, true).unwrap();
        let _ = write_atomic(&p, b"c", 0o600, false);
        assert_eq!(entries(t.path()), vec!["f"]);
        // Failure path: missing parent directory leaves nothing behind.
        let missing = t.path().join("nope").join("f");
        assert!(write_atomic(&missing, b"x", 0o600, true).is_err());
        assert_eq!(entries(t.path()), vec!["f"]);
    }

    #[test]
    fn read_bounded_rejects_symlink() {
        let t = tempfile::tempdir().unwrap();
        let f = t.path().join("f");
        fs::write(&f, b"secret").unwrap();
        let l = t.path().join("l");
        symlink(&f, &l).unwrap();
        assert_eq!(&**read_regular_bounded(&f, 64).unwrap(), b"secret");
        assert_eq!(
            read_regular_bounded(&l, 64).unwrap_err().code,
            ErrorCode::IoError
        );
        assert!(read_regular_bounded_opt(&l, 64).is_err());
        assert!(read_regular_bounded_opt(&t.path().join("missing"), 64)
            .unwrap()
            .is_none());
        // Directories are rejected too.
        assert!(read_regular_bounded(t.path(), 64).is_err());
        assert!(read_regular_bounded_opt(t.path(), 64).is_err());
    }

    fn make_fifo(path: &Path) {
        #[cfg(not(target_vendor = "apple"))]
        rustix::fs::mknodat(
            rustix::fs::CWD,
            path,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        #[cfg(target_vendor = "apple")]
        assert!(std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .unwrap()
            .success());
    }

    #[test]
    fn read_bounded_rejects_fifo_without_hanging() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("fifo");
        make_fifo(&p);
        let start = Instant::now();
        let e = read_regular_bounded(&p, 64).unwrap_err();
        assert!(start.elapsed() < Duration::from_secs(1));
        assert_eq!(e.code, ErrorCode::IoError);
        let start = Instant::now();
        assert!(read_regular_bounded_opt(&p, 64).is_err());
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn read_bounded_rejects_oversize_and_accepts_exact_max() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("f");
        fs::write(&p, [7u8; 16]).unwrap();
        assert_eq!(read_regular_bounded(&p, 16).unwrap().len(), 16);
        let e = read_regular_bounded(&p, 15).unwrap_err();
        assert_eq!(e.code, ErrorCode::IoError);
        assert!(e.message.contains("too large"), "{}", e.message);
        assert!(read_regular_bounded(&p, 0).is_err());
        assert_eq!(read_regular_bounded(&p, usize::MAX).unwrap().len(), 16);
        let empty = t.path().join("e");
        fs::write(&empty, b"").unwrap();
        assert!(read_regular_bounded(&empty, 0).unwrap().is_empty());
    }

    #[test]
    fn sha256_file_nofollow_rejects_symlink_and_fifo() {
        let t = tempfile::tempdir().unwrap();
        let f = t.path().join("f");
        fs::write(&f, b"abc").unwrap();
        assert_eq!(
            hex_lower(&sha256_file_nofollow(&f, 3).unwrap()),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let (file, meta) = open_regular_nofollow(&f, 3).unwrap();
        assert_eq!(meta.len(), 3);
        // Re-hashing the same open file starts from offset 0 again.
        assert_eq!(
            sha256_open_file(&file, 3).unwrap(),
            sha256_open_file(&file, 3).unwrap()
        );
        assert_eq!(
            sha256_open_file(&file, 2).unwrap_err().code,
            ErrorCode::IoError
        );
        // Oversize.
        let e = sha256_file_nofollow(&f, 2).unwrap_err();
        assert_eq!(e.code, ErrorCode::IoError);
        // Final symlink component.
        let l = t.path().join("l");
        symlink(&f, &l).unwrap();
        assert_eq!(
            sha256_file_nofollow(&l, 64).unwrap_err().code,
            ErrorCode::IoError
        );
        // Directory.
        assert!(sha256_file_nofollow(t.path(), 64).is_err());
        // FIFO: rejected without hanging.
        let p = t.path().join("fifo");
        make_fifo(&p);
        let start = Instant::now();
        assert_eq!(
            sha256_file_nofollow(&p, 64).unwrap_err().code,
            ErrorCode::IoError
        );
        assert!(start.elapsed() < Duration::from_secs(1));
        // Missing.
        assert!(sha256_file_nofollow(&t.path().join("missing"), 64).is_err());
    }

    #[test]
    fn remove_symlink_only_ours() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        let ours = d.join("gh");
        symlink("/opt/x/pvault", &ours).unwrap();
        let foreign = d.join("wrangler");
        symlink("/usr/bin/wrangler", &foreign).unwrap();
        let regular = d.join("psql");
        fs::write(&regular, b"#!/bin/sh\n").unwrap();
        let own = ["pvault", "pentimento-agent-vault"];

        assert!(!remove_symlink_if_target_basename(&d.join("missing"), &own).unwrap());
        assert!(!remove_symlink_if_target_basename(&foreign, &own).unwrap());
        assert!(!remove_symlink_if_target_basename(&regular, &own).unwrap());
        assert!(remove_symlink_if_target_basename(&ours, &own).unwrap());
        assert!(fs::symlink_metadata(&ours).is_err());
        assert!(fs::symlink_metadata(&foreign).unwrap().is_symlink());
        assert!(fs::symlink_metadata(&regular).unwrap().is_file());
    }

    #[test]
    fn ensure_symlink_refuses_foreign_file() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path();
        let own = ["pvault"];
        let target = Path::new("/opt/new/pvault");

        // Creates when missing.
        let link = d.join("gh");
        ensure_symlink(&link, target, &own).unwrap();
        assert_eq!(fs::read_link(&link).unwrap(), target);
        // Replaces our own symlink pointing elsewhere.
        fs::remove_file(&link).unwrap();
        symlink("/opt/old/pvault", &link).unwrap();
        ensure_symlink(&link, target, &own).unwrap();
        assert_eq!(fs::read_link(&link).unwrap(), target);
        ensure_symlink(&link, target, &own).unwrap(); // idempotent

        // Refuses a regular file.
        let file = d.join("psql");
        fs::write(&file, b"keep").unwrap();
        let e = ensure_symlink(&file, target, &own).unwrap_err();
        assert_eq!(e.code, ErrorCode::IoError);
        assert_eq!(fs::read(&file).unwrap(), b"keep");
        // Refuses a foreign symlink.
        let fl = d.join("wrangler");
        symlink("/usr/bin/wrangler", &fl).unwrap();
        assert!(ensure_symlink(&fl, target, &own).is_err());
        assert_eq!(fs::read_link(&fl).unwrap(), Path::new("/usr/bin/wrangler"));
        // Refuses a directory.
        let dir = d.join("stripe");
        fs::create_dir(&dir).unwrap();
        assert!(ensure_symlink(&dir, target, &own).is_err());
        assert!(fs::symlink_metadata(&dir).unwrap().is_dir());

        assert_eq!(entries(d), vec!["gh", "psql", "stripe", "wrangler"]);
    }
}
