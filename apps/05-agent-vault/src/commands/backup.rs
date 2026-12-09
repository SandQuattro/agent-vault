//! `pvault backup --stego` and `pvault backup-keygen`.
//!
//! A backup seals the five operational files (`vault.pv`, `vault.pub`,
//! `signer.ppk`, `policy.toml`, `policy.toml.sig`) as one `PNAB` bundle into
//! PNG cover image(s). The daemon is not involved: the files are read straight
//! from `$PVAULT_HOME` (`vault.pv` is already encrypted at rest).

use std::ffi::OsString;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};

use pentimento_core::crypto::keyfile::{
    decode_public_key_armored, encode_public_key_armored, encode_secret_key_armored,
    MAX_ARMORED_KEY_BYTES,
};
use pentimento_core::crypto::pqc::{ek_fingerprint, ml_kem_1024_keygen};
use pentimento_core::format_fingerprint;
use zeroize::Zeroizing;

use crate::cli::{BackupArgs, BackupKeygenArgs};
use crate::paths::PvPaths;
use crate::vault::backup::{
    decode_cover_png, neutral_png_name, preflight_covers, seal_backup, BackupBundle, BackupMode,
};
use crate::{fs_io, random_array, tty, ErrorCode, PvError, PvResult};

/// Upper bound on a cover PNG read from disk.
pub const MAX_COVER_FILE_BYTES: usize = 64 * 1024 * 1024;

/// Reads a new password: one stdin line (strength-checked) with
/// `--password-stdin`, otherwise twice, hidden, from `/dev/tty`.
pub(crate) fn read_new_password(
    password_stdin: bool,
    weak_password: bool,
) -> PvResult<Zeroizing<String>> {
    if password_stdin {
        tty::STDIN_CLAIMS.claim("password")?;
        let mut lines = tty::read_password_lines(std::io::stdin().lock(), 1)?;
        let pw = lines.pop().unwrap_or_default();
        tty::validate_password_strength(&pw, weak_password)?;
        Ok(pw)
    } else {
        Ok(tty::prompt_new_password(weak_password)?.0)
    }
}

/// Reads an existing password: one stdin line with `--password-stdin`,
/// otherwise once, hidden, from `/dev/tty` with `prompt`.
pub(crate) fn read_existing_password(
    password_stdin: bool,
    prompt: &str,
) -> PvResult<Zeroizing<String>> {
    if password_stdin {
        tty::STDIN_CLAIMS.claim("password")?;
        let mut lines = tty::read_password_lines(std::io::stdin().lock(), 1)?;
        Ok(lines.pop().unwrap_or_default())
    } else {
        tty::prompt_hidden(prompt)
    }
}

fn print(text: &str) -> PvResult<()> {
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes())?;
    out.flush()?;
    Ok(())
}

/// Uses an existing directory as is, or creates it (and missing parents)
/// with mode `0700`.
fn ensure_out_dir(dir: &Path) -> PvResult<()> {
    match fs::metadata(dir) {
        Ok(md) if md.is_dir() => Ok(()),
        Ok(_) => Err(PvError::new(
            ErrorCode::IoError,
            format!("{} is not a directory", dir.display()),
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| {
                PvError::new(
                    ErrorCode::IoError,
                    format!("cannot create directory {}: {e}", dir.display()),
                )
            }),
        Err(e) => Err(PvError::new(
            ErrorCode::IoError,
            format!("cannot access {}: {e}", dir.display()),
        )),
    }
}

fn single_cover_required(n: usize) -> PvResult<()> {
    if n == 1 {
        Ok(())
    } else {
        Err(PvError::new(
            ErrorCode::Usage,
            format!(
                "this backup mode takes exactly one --cover, got {n} (use --threshold for Shamir)"
            ),
        ))
    }
}

/// `pvault backup --stego --cover <PNG>... --out-dir <DIR>`.
pub fn run_backup(paths: &PvPaths, args: &BackupArgs) -> PvResult<()> {
    let mode = if let Some(recipient) = &args.recipient {
        single_cover_required(args.covers.len())?;
        let bytes = fs_io::read_regular_bounded(recipient, MAX_ARMORED_KEY_BYTES)?;
        let armored = std::str::from_utf8(&bytes).map_err(|_| {
            PvError::new(ErrorCode::CryptoError, "recipient public key is not UTF-8")
        })?;
        let ek = decode_public_key_armored(armored)?;
        BackupMode::Recipient { ek }
    } else if let Some(threshold) = args.threshold {
        BackupMode::Shamir {
            threshold,
            kdf: args.kdf,
        }
    } else {
        single_cover_required(args.covers.len())?;
        BackupMode::Password { kdf: args.kdf }
    };

    let bundle = BackupBundle::read_from_home(paths)?;
    let encoded_len = bundle.encode()?.len() as u64;
    let covers = args
        .covers
        .iter()
        .map(|p| decode_cover_png(&fs_io::read_regular_bounded(p, MAX_COVER_FILE_BYTES)?))
        .collect::<PvResult<Vec<_>>>()?;
    // Capacity / parameter errors fail before any password prompt.
    preflight_covers(&covers, encoded_len, &mode)?;

    let password = match mode {
        BackupMode::Recipient { .. } => None,
        BackupMode::Password { .. } | BackupMode::Shamir { .. } => {
            Some(read_new_password(args.password_stdin, args.weak_password)?)
        }
    };
    let pngs = seal_backup(
        &covers,
        &bundle,
        &mode,
        password.as_deref().map(|s| s.as_str()),
    )?;
    drop(password);

    ensure_out_dir(&args.out_dir)?;
    let rand4 = random_array::<4>()?;
    for (i, png) in pngs.iter().enumerate() {
        let path = args.out_dir.join(neutral_png_name(rand4, i + 1));
        fs_io::write_atomic(&path, png, 0o600, false)?;
        print(&format!("{}\n", path.display()))?;
    }
    Ok(())
}

/// `<prefix><suffix>` without touching any existing extension.
fn append_suffix(prefix: &Path, suffix: &str) -> PathBuf {
    let mut s = OsString::from(prefix.as_os_str());
    s.push(suffix);
    PathBuf::from(s)
}

/// `pvault backup-keygen --out <PREFIX>`: writes `<PREFIX>.pub` (0644) and the
/// passphrase-encrypted `<PREFIX>.pdk` (0600).
pub fn run_backup_keygen(_paths: &PvPaths, args: &BackupKeygenArgs) -> PvResult<()> {
    let pub_path = append_suffix(&args.out, ".pub");
    let pdk_path = append_suffix(&args.out, ".pdk");
    for p in [&pub_path, &pdk_path] {
        if p.symlink_metadata().is_ok() {
            return Err(PvError::new(
                ErrorCode::IoError,
                format!("{} already exists", p.display()),
            ));
        }
    }
    let password = read_new_password(args.password_stdin, args.weak_password)?;
    let (ek, dk) = ml_kem_1024_keygen(&mut getrandom::SysRng)?;
    let pub_armored = encode_public_key_armored(&ek);
    let pdk_armored =
        encode_secret_key_armored(&dk, &password, args.kdf.profile(), &mut getrandom::SysRng)?;
    drop(dk);
    drop(password);
    fs_io::write_atomic(&pub_path, pub_armored.as_bytes(), 0o644, false)?;
    fs_io::write_atomic(&pdk_path, pdk_armored.as_bytes(), 0o600, false)?;
    print(&format!(
        "public key:  {}\nsecret key:  {}\nfingerprint: {}\n",
        pub_path.display(),
        pdk_path.display(),
        format_fingerprint(&ek_fingerprint(&ek))
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_suffix_keeps_dots() {
        assert_eq!(
            append_suffix(Path::new("/tmp/key"), ".pub"),
            PathBuf::from("/tmp/key.pub")
        );
        assert_eq!(
            append_suffix(Path::new("a/b.v1"), ".pdk"),
            PathBuf::from("a/b.v1.pdk")
        );
    }

    #[test]
    fn single_cover_rule() {
        assert!(single_cover_required(1).is_ok());
        assert_eq!(single_cover_required(2).unwrap_err().code, ErrorCode::Usage);
        assert_eq!(single_cover_required(0).unwrap_err().code, ErrorCode::Usage);
    }

    #[test]
    fn out_dir_created_0700_and_files_rejected() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("a/b");
        ensure_out_dir(&dir).unwrap();
        let mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        ensure_out_dir(&dir).unwrap();
        let file = tmp.path().join("f");
        fs::write(&file, b"x").unwrap();
        assert_eq!(ensure_out_dir(&file).unwrap_err().code, ErrorCode::IoError);
    }
}
