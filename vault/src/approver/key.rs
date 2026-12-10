//! Approver key files: loading `.seed` / `.psk` keys with their file checks
//! and password sources, plus generation and writing for `keygen`.
//!
//! | File | Format | Mode on write | Check on read |
//! |---|---|---|---|
//! | `.ppk` | `PNVK` public key | `0644` | none |
//! | `.psk` | `PNDK` encrypted secret key | `0600` | regular, no symlink, owner = euid |
//! | `.seed` | `PNRS` raw seed | `0600` | as `.psk`, plus `mode & 0o077 == 0` |

use std::io::IsTerminal as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use pentimento_core::crypto::symmetric::KdfProfile;
use pentimento_core::{
    decode_signing_secret_key_armored, decode_signing_seed_armored,
    encode_signing_public_key_armored, encode_signing_secret_key_armored,
    encode_signing_seed_armored, format_fingerprint, inspect_signing_secret_key_armored,
    SigningAlgorithm, SigningPublicKey, SigningSecretKey, MAX_ARMORED_DSA_KEY_BYTES,
};
use zeroize::Zeroizing;

use crate::{fs_io, sys, tty, ErrorCode, PvError, PvResult};

/// Environment variable holding a `.psk` password for headless approvers.
pub const APPROVER_KEY_PASSWORD_ENV: &str = "PVAULT_APPROVER_KEY_PASSWORD";

const BEGIN_APPROVER_SEED: &str = "-----BEGIN PENTIMENTO APPROVER SEED-----";
const BEGIN_SIGNING_SECRET_KEY: &str = "-----BEGIN PENTIMENTO ENCRYPTED SIGNING KEY-----";
/// Upper bound on a key password file.
const MAX_PASSWORD_FILE_BYTES: usize = tty::MAX_PASSWORD_INPUT;
const SEED_HEX_LEN: usize = 64;

/// Where a `.psk` password may come from, in order: `password_file`, then
/// `env_password`, then a `/dev/tty` prompt (only with `allow_tty_prompt`).
pub struct KeyLoadOptions {
    pub password_file: Option<PathBuf>,
    pub env_password: Option<Zeroizing<String>>,
    pub allow_tty_prompt: bool,
}

impl std::fmt::Debug for KeyLoadOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyLoadOptions")
            .field("password_file", &self.password_file)
            .field(
                "env_password",
                &self.env_password.as_ref().map(|_| "<redacted>"),
            )
            .field("allow_tty_prompt", &self.allow_tty_prompt)
            .finish()
    }
}

impl KeyLoadOptions {
    /// Options with the password taken from [`APPROVER_KEY_PASSWORD_ENV`]
    /// (an unset or empty variable counts as absent).
    pub fn from_env(password_file: Option<PathBuf>, allow_tty_prompt: bool) -> Self {
        let env_password = std::env::var(APPROVER_KEY_PASSWORD_ENV)
            .ok()
            .map(Zeroizing::new)
            .filter(|p| !p.is_empty());
        Self {
            password_file,
            env_password,
            allow_tty_prompt,
        }
    }
}

fn invalid_request(msg: impl Into<String>) -> PvError {
    PvError::new(ErrorCode::InvalidRequest, msg)
}

fn not_ml_dsa_87() -> PvError {
    invalid_request("approver key must be ML-DSA-87")
}

/// `lstat` checks shared by [`check_owned_file`] and [`check_private_file`];
/// returns the metadata.
fn owned_regular(path: &Path) -> PvResult<std::fs::Metadata> {
    let md = std::fs::symlink_metadata(path).map_err(|e| {
        PvError::new(
            ErrorCode::IoError,
            format!("cannot stat {}: {e}", path.display()),
        )
    })?;
    if md.file_type().is_symlink() {
        return Err(invalid_request(format!(
            "{} is a symlink; refusing to use it",
            path.display()
        )));
    }
    if !md.file_type().is_file() {
        return Err(invalid_request(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    if md.uid() != sys::current_uid() {
        return Err(invalid_request(format!(
            "{} is not owned by the current user",
            path.display()
        )));
    }
    Ok(md)
}

/// A regular file (not a symlink, by `lstat`) owned by the effective UID.
pub fn check_owned_file(path: &Path) -> PvResult<()> {
    owned_regular(path).map(drop)
}

/// [`check_owned_file`] plus no group / other permission bits
/// (`mode & 0o077 == 0`).
pub fn check_private_file(path: &Path) -> PvResult<()> {
    let md = owned_regular(path)?;
    let mode = md.mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(invalid_request(format!(
            "{} is accessible by group or others (mode {mode:04o}); run chmod 600 on it",
            path.display()
        )));
    }
    Ok(())
}

/// Exactly 64 lowercase hex characters plus an optional single trailing `\n`.
pub fn parse_seed_hex(line: &str) -> PvResult<Zeroizing<[u8; 32]>> {
    let bad = || invalid_request("expected 64 lowercase hex characters");
    let body = line.strip_suffix('\n').unwrap_or(line).as_bytes();
    if body.len() != SEED_HEX_LEN {
        return Err(bad());
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut seed = Zeroizing::new([0u8; 32]);
    let (pairs, _) = body.as_chunks::<2>();
    for (dst, &[hi, lo]) in seed.iter_mut().zip(pairs) {
        match (nibble(hi), nibble(lo)) {
            (Some(hi), Some(lo)) => *dst = (hi << 4) | lo,
            _ => return Err(bad()),
        }
    }
    Ok(seed)
}

/// First line of a private password file (one trailing `\r` stripped).
fn read_password_file(path: &Path) -> PvResult<Zeroizing<String>> {
    check_private_file(path)?;
    let bytes = fs_io::read_regular_bounded(path, MAX_PASSWORD_FILE_BYTES)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| {
        PvError::new(
            ErrorCode::Usage,
            format!("{} is not valid UTF-8", path.display()),
        )
    })?;
    let line = text.split('\n').next().unwrap_or_default();
    let line = line.strip_suffix('\r').unwrap_or(line);
    if line.is_empty() {
        return Err(PvError::new(
            ErrorCode::Usage,
            format!("{} holds an empty password", path.display()),
        ));
    }
    Ok(Zeroizing::new(line.to_owned()))
}

fn terminal_available() -> bool {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .is_ok_and(|f| f.is_terminal())
}

fn key_password(opts: &KeyLoadOptions) -> PvResult<Zeroizing<String>> {
    if let Some(path) = &opts.password_file {
        return read_password_file(path);
    }
    if let Some(pw) = &opts.env_password {
        return Ok(pw.clone());
    }
    if opts.allow_tty_prompt && terminal_available() {
        return tty::prompt_hidden("Approver key password: ");
    }
    Err(PvError::new(
        ErrorCode::Usage,
        "approver key password required",
    ))
}

/// The BEGIN marker of an armored file: its first non-blank line.
fn begin_marker(text: &str) -> &str {
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or_default()
}

/// Loads an approver signing key, choosing the codec from the BEGIN marker:
/// a `PNRS` seed (private-file checks) or a `PNDK` encrypted key (owner
/// checks, then a password from [`KeyLoadOptions`]). Anything else is
/// `invalid_request`, as is a key that is not ML-DSA-87.
pub fn load_approver_key(path: &Path, opts: &KeyLoadOptions) -> PvResult<SigningSecretKey> {
    check_owned_file(path)?;
    let bytes = fs_io::read_regular_bounded(path, MAX_ARMORED_DSA_KEY_BYTES)?;
    let unrecognised = || invalid_request("unrecognised approver key file");
    let text = std::str::from_utf8(&bytes).map_err(|_| unrecognised())?;
    let sk = match begin_marker(text) {
        BEGIN_APPROVER_SEED => {
            check_private_file(path)?;
            decode_signing_seed_armored(text)?
        }
        BEGIN_SIGNING_SECRET_KEY => {
            // Refuse a non-ML-DSA-87 key before asking for its password.
            if inspect_signing_secret_key_armored(text)?.algorithm != SigningAlgorithm::MlDsa87 {
                return Err(not_ml_dsa_87());
            }
            let password = key_password(opts)?;
            decode_signing_secret_key_armored(text, &password)?
        }
        _ => return Err(unrecognised()),
    };
    if sk.algorithm() != SigningAlgorithm::MlDsa87 {
        return Err(not_ml_dsa_87());
    }
    Ok(sk)
}

/// A fresh ML-DSA-87 approver key from the OS CSPRNG.
pub fn generate_approver_key() -> PvResult<SigningSecretKey> {
    Ok(SigningSecretKey::generate(
        SigningAlgorithm::MlDsa87,
        &mut getrandom::SysRng,
    )?)
}

/// `format_fingerprint` of the key's fingerprint.
pub fn fingerprint_of(vk: &SigningPublicKey) -> String {
    format_fingerprint(&vk.fingerprint())
}

/// Writes the armored `.ppk` (`0644`); never overwrites.
pub fn write_public_key_file(path: &Path, vk: &SigningPublicKey) -> PvResult<()> {
    let armored = encode_signing_public_key_armored(vk);
    fs_io::write_atomic(path, armored.as_bytes(), 0o644, false)
}

/// Writes the unencrypted `.seed` (`0600`); never overwrites.
pub fn write_seed_file(path: &Path, sk: &SigningSecretKey) -> PvResult<()> {
    let armored = encode_signing_seed_armored(sk)?;
    fs_io::write_atomic(path, armored.as_bytes(), 0o600, false)
}

/// Writes the password-encrypted `.psk` (`0600`); never overwrites.
pub fn write_psk_file(
    path: &Path,
    sk: &SigningSecretKey,
    password: &str,
    kdf: KdfProfile,
) -> PvResult<()> {
    if sk.algorithm() != SigningAlgorithm::MlDsa87 {
        return Err(not_ml_dsa_87());
    }
    let armored = encode_signing_secret_key_armored(sk, password, kdf, &mut getrandom::SysRng)?;
    fs_io::write_atomic(path, armored.as_bytes(), 0o600, false)
}

/// A new key password: one strength-checked stdin line with
/// `password_stdin`, otherwise twice from `/dev/tty`.
pub fn read_new_key_password(
    password_stdin: bool,
    weak_password: bool,
) -> PvResult<Zeroizing<String>> {
    crate::commands::backup::read_new_password(password_stdin, weak_password)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    use pentimento_core::decode_signing_public_key_armored;

    use crate::ErrorCode;

    fn sk87(b: u8) -> SigningSecretKey {
        SigningSecretKey::from_seed(SigningAlgorithm::MlDsa87, [b; 32])
    }

    fn write_mode(path: &Path, data: &[u8], mode: u32) {
        std::fs::write(path, data).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn no_password() -> KeyLoadOptions {
        KeyLoadOptions {
            password_file: None,
            env_password: None,
            allow_tty_prompt: false,
        }
    }

    #[test]
    fn seed_0600_loads() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("k.seed");
        let sk = sk87(7);
        write_mode(
            &p,
            encode_signing_seed_armored(&sk).unwrap().as_bytes(),
            0o600,
        );
        let got = load_approver_key(&p, &no_password()).unwrap();
        assert_eq!(got.seed_bytes(), sk.seed_bytes());
        assert_eq!(got.algorithm(), SigningAlgorithm::MlDsa87);
    }

    #[test]
    fn seed_mode_0640_refused() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("k.seed");
        write_mode(
            &p,
            encode_signing_seed_armored(&sk87(7)).unwrap().as_bytes(),
            0o640,
        );
        let err = load_approver_key(&p, &no_password()).err().unwrap();
        assert!(err.message.contains("k.seed"), "{err}");
        let err = check_private_file(&p).unwrap_err();
        assert!(err.message.contains("k.seed"), "{err}");
        // The owned-file check alone does not look at the mode.
        check_owned_file(&p).unwrap();
    }

    #[test]
    fn seed_symlink_refused() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real.seed");
        write_mode(
            &target,
            encode_signing_seed_armored(&sk87(7)).unwrap().as_bytes(),
            0o600,
        );
        let link = dir.path().join("link.seed");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = load_approver_key(&link, &no_password()).err().unwrap();
        assert!(err.message.contains("link.seed"), "{err}");
        assert!(check_private_file(&link).is_err());
        assert!(check_owned_file(&link).is_err());
        // A directory is not a regular file either.
        assert!(check_private_file(dir.path()).is_err());
    }

    #[test]
    fn psk_with_password_file_loads() {
        let dir = tempfile::tempdir().unwrap();
        let sk = sk87(9);
        let p = dir.path().join("k.psk");
        write_psk_file(&p, &sk, "correct horse", KdfProfile::FastTest).unwrap();
        let pw = dir.path().join("pw");
        write_mode(&pw, b"correct horse\nignored second line\n", 0o600);
        let opts = KeyLoadOptions {
            password_file: Some(pw.clone()),
            env_password: Some(Zeroizing::new("wrong".to_owned())),
            allow_tty_prompt: false,
        };
        let got = load_approver_key(&p, &opts).unwrap();
        assert_eq!(got.seed_bytes(), sk.seed_bytes());

        // The env password is used when there is no password file.
        let opts = KeyLoadOptions {
            password_file: None,
            env_password: Some(Zeroizing::new("correct horse".to_owned())),
            allow_tty_prompt: false,
        };
        assert_eq!(
            load_approver_key(&p, &opts).unwrap().seed_bytes(),
            sk.seed_bytes()
        );

        // A group-readable password file is refused.
        std::fs::set_permissions(&pw, std::fs::Permissions::from_mode(0o640)).unwrap();
        let opts = KeyLoadOptions {
            password_file: Some(pw),
            env_password: None,
            allow_tty_prompt: false,
        };
        assert!(load_approver_key(&p, &opts).is_err());
        // A `.psk` needs only owner checks, not mode 0600.
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        let opts = KeyLoadOptions {
            password_file: None,
            env_password: Some(Zeroizing::new("correct horse".to_owned())),
            allow_tty_prompt: false,
        };
        assert!(load_approver_key(&p, &opts).is_ok());
    }

    #[test]
    fn psk_without_any_password_source_is_usage() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("k.psk");
        write_psk_file(&p, &sk87(3), "pw", KdfProfile::FastTest).unwrap();
        let err = load_approver_key(&p, &no_password()).err().unwrap();
        assert_eq!(err.code, ErrorCode::Usage);
        assert_eq!(err.message, "approver key password required");
    }

    #[test]
    fn unknown_marker_refused() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("k.ppk");
        write_mode(
            &p,
            pentimento_core::encode_signing_public_key_armored(&sk87(1).public_key()).as_bytes(),
            0o600,
        );
        let err = load_approver_key(&p, &no_password()).err().unwrap();
        assert_eq!(err.code, ErrorCode::InvalidRequest);
        assert_eq!(err.message, "unrecognised approver key file");
        write_mode(&p, b"\xff\xfe not text", 0o600);
        let err = load_approver_key(&p, &no_password()).err().unwrap();
        assert_eq!(err.code, ErrorCode::InvalidRequest);
    }

    #[test]
    fn non_ml_dsa_87_key_refused() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("k.psk");
        let sk65 = SigningSecretKey::from_seed(SigningAlgorithm::MlDsa65, [5; 32]);
        let armored = encode_signing_secret_key_armored(
            &sk65,
            "pw",
            KdfProfile::FastTest,
            &mut getrandom::SysRng,
        )
        .unwrap();
        write_mode(&p, armored.as_bytes(), 0o600);
        let opts = KeyLoadOptions {
            password_file: None,
            env_password: Some(Zeroizing::new("pw".to_owned())),
            allow_tty_prompt: false,
        };
        let err = load_approver_key(&p, &opts).err().unwrap();
        assert_eq!(err.code, ErrorCode::InvalidRequest);
        assert_eq!(err.message, "approver key must be ML-DSA-87");
        // Refused before any password is needed.
        let err = load_approver_key(&p, &no_password()).err().unwrap();
        assert_eq!(err.code, ErrorCode::InvalidRequest);
    }

    #[test]
    fn parse_seed_hex_strict() {
        let hex = "0123456789abcdef".repeat(4);
        let want: [u8; 32] = crate::hex_decode(&hex).unwrap();
        assert_eq!(*parse_seed_hex(&hex).unwrap(), want);
        assert_eq!(*parse_seed_hex(&format!("{hex}\n")).unwrap(), want);
        let bad = [
            hex.to_uppercase(),
            hex[..63].to_owned(),
            format!("{hex}0"),
            format!("{hex} "),
            format!("{hex}\n\n"),
            format!("{hex}\r\n"),
            format!(" {hex}"),
            format!("{}g", &hex[..63]),
            String::new(),
        ];
        for b in bad {
            let err = parse_seed_hex(&b).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidRequest, "{b:?}");
            assert_eq!(err.message, "expected 64 lowercase hex characters");
        }
    }

    #[test]
    fn write_files_refuse_overwrite_and_set_modes() {
        let dir = tempfile::tempdir().unwrap();
        let sk = generate_approver_key().unwrap();
        assert_eq!(sk.algorithm(), SigningAlgorithm::MlDsa87);
        let vk = sk.public_key();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;

        let ppk = dir.path().join("a.ppk");
        write_public_key_file(&ppk, &vk).unwrap();
        assert_eq!(mode(&ppk), 0o644);
        let text = std::fs::read_to_string(&ppk).unwrap();
        assert_eq!(decode_signing_public_key_armored(&text).unwrap(), vk);
        assert!(write_public_key_file(&ppk, &vk).is_err());
        assert_eq!(std::fs::read_to_string(&ppk).unwrap(), text);

        let seed = dir.path().join("a.seed");
        write_seed_file(&seed, &sk).unwrap();
        assert_eq!(mode(&seed), 0o600);
        assert!(write_seed_file(&seed, &sk87(1)).is_err());
        let got = load_approver_key(&seed, &no_password()).unwrap();
        assert_eq!(got.seed_bytes(), sk.seed_bytes());

        let psk = dir.path().join("a.psk");
        write_psk_file(&psk, &sk, "pw", KdfProfile::FastTest).unwrap();
        assert_eq!(mode(&psk), 0o600);
        let before = std::fs::read(&psk).unwrap();
        assert!(write_psk_file(&psk, &sk87(1), "pw", KdfProfile::FastTest).is_err());
        assert_eq!(std::fs::read(&psk).unwrap(), before);

        assert_eq!(
            fingerprint_of(&vk),
            pentimento_core::format_fingerprint(&vk.fingerprint())
        );
    }
}
