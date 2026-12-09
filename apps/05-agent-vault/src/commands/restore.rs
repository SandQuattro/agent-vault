//! `pvault restore --stego <IMAGES...>`: opens a password, Shamir or ML-KEM
//! recipient stego backup and writes its five files into `$PVAULT_HOME`.
//!
//! The daemon must not be running (locked or unlocked): it holds the vault
//! and policy state in memory and would race the file replacement.

use std::io::Write as _;

use pentimento_core::crypto::keyfile::{decode_secret_key_armored, MAX_ARMORED_KEY_BYTES};
use pentimento_core::CoreError;

use crate::audit::{AuditEvent, AuditFields, AuditLog, MacKey};
use crate::cli::RestoreArgs;
use crate::commands::backup::{read_existing_password, MAX_COVER_FILE_BYTES};
use crate::paths::PvPaths;
use crate::vault::backup::{
    ensure_daemon_stopped, open_backup_kem, open_backup_password, BUNDLE_ENTRIES,
};
use crate::{fs_io, ErrorCode, PvError, PvResult};

/// `pvault restore` entry point.
pub fn run(paths: &PvPaths, args: &RestoreArgs) -> PvResult<()> {
    ensure_daemon_stopped(paths)?;

    let bundle = if let Some(key_path) = &args.key {
        let [image] = args.images.as_slice() else {
            return Err(PvError::new(
                ErrorCode::Usage,
                format!(
                    "--key restore accepts exactly one stego image, got {}",
                    args.images.len()
                ),
            ));
        };
        let img = fs_io::read_regular_bounded(image, MAX_COVER_FILE_BYTES)?;
        let pdk = fs_io::read_regular_bounded(key_path, MAX_ARMORED_KEY_BYTES)?;
        let pdk = std::str::from_utf8(&pdk)
            .map_err(|_| PvError::new(ErrorCode::CryptoError, "secret keyfile is not UTF-8"))?;
        let password = read_existing_password(args.password_stdin, "Key passphrase: ")?;
        let dk = decode_secret_key_armored(pdk, &password).map_err(|e| match e {
            CoreError::InvalidKeyFile(m) if m.contains("wrong password") => PvError::new(
                ErrorCode::WrongPasswordOrTampered,
                "wrong key passphrase or tampered keyfile",
            ),
            other => other.into(),
        })?;
        drop(password);
        open_backup_kem(&img, &dk)?
    } else {
        let images = args
            .images
            .iter()
            .map(|p| fs_io::read_regular_bounded(p, MAX_COVER_FILE_BYTES))
            .collect::<PvResult<Vec<_>>>()?;
        let slices: Vec<&[u8]> = images.iter().map(|b| b.as_slice()).collect();
        let password = read_existing_password(args.password_stdin, "Backup password: ")?;
        open_backup_password(&slices, &password, args.kdf)?
    };

    bundle.validate_ek_match()?;
    bundle.write_to_home(paths, args.force)?;

    // Resets the audit generation baseline (null-MAC allowlisted event).
    let mut audit = AuditLog::open(&paths.home())?;
    audit.append(
        AuditEvent::VaultRestore,
        &AuditFields::default(),
        MacKey::Null,
    )?;

    let mut out = std::io::stdout().lock();
    writeln!(out, "restored into {}:", paths.home().display())?;
    for (name, _) in BUNDLE_ENTRIES {
        writeln!(out, "  {name}")?;
    }
    out.flush()?;
    Ok(())
}
