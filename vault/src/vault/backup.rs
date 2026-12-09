//! Stego backup & restore: the strict `PNAB` bundle codec, cover capacity
//! preflight, and thin wrappers over the core `v1` password / Shamir and `v2`
//! ML-KEM-1024 PNG containers (always sealed with `keep_exif = false`).
//!
//! `PNAB` layout (big-endian integers):
//!
//! ```text
//! "PNAB" || 0x01 || entry_count u8 (= 5) ||
//!   5 × (name_len u8 || name || data_len u32 || data)
//! ```
//!
//! The five names are exactly [`BUNDLE_ENTRIES`] (no duplicates, unknowns or
//! trailing bytes); [`BackupBundle::encode`] emits them in that order.

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

use pentimento_core::container::drop_format::{
    inspect_drop_capacity, open_drop_kem, open_password_container, seal_drop_kem, OpenedContainer,
};
use pentimento_core::container::format::{
    inspect_cover_capacity, seal_shamir, seal_single, KdfDecodeMode,
};
use pentimento_core::container::payload::{
    max_raw_secret_bytes, sanitize_filename, FilePayload, Payload, PAYLOAD_KIND_FILE,
};
use pentimento_core::crypto::keyfile::{decode_public_key_armored, MAX_ARMORED_KEY_BYTES};
use pentimento_core::crypto::pqc::{MlKem1024DecapsulationKey, MlKem1024EncapsulationKey};
use pentimento_core::crypto::symmetric::KdfProfile;
use pentimento_core::stego::image_io::{
    canonical_pixel_hash, decode_cover, CoverDecodeOptions, CoverImage,
};
use pentimento_core::{CoreError, MAX_ARMORED_DSA_KEY_BYTES};
use zeroize::Zeroizing;

use crate::paths::PvPaths;
use crate::policy::schema::{MAX_GLOBAL_POLICY_LEN, MAX_SIG_FILE_LEN};
use crate::vault::format::{parse_header, KdfId, MAX_VAULT_FILE_LEN};
use crate::{fs_io, hex_lower, shim, ErrorCode, PvError, PvResult};

// C16 — backup bundle contract.
pub const BUNDLE_FILENAME: &str = "pvault-backup.pnab";
pub const BUNDLE_MAGIC: [u8; 4] = *b"PNAB";
pub const BUNDLE_VERSION: u8 = 0x01;
pub const BUNDLE_ENTRIES: [(&str, u32); 5] = [
    ("vault.pv", 0o600),
    ("vault.pub", 0o644),
    ("signer.ppk", 0o644),
    ("policy.toml", 0o600),
    ("policy.toml.sig", 0o600),
];
pub const AUTO_PARANOID_HINT: &str = "if this backup used --kdf paranoid, pass --kdf paranoid";

/// `BUNDLE_ENTRIES.len()` as the on-wire `entry_count`.
const BUNDLE_ENTRY_COUNT: u8 = 5;

/// Mode-specific, pixel-count-independent fallback used to estimate a cover
/// size when a cover has no usable capacity at all.
const FALLBACK_BASE_PIXELS: u64 = 1024;

fn invalid(msg: impl Into<String>) -> PvError {
    PvError::new(ErrorCode::BundleInvalid, msg)
}

/// Maximum accepted byte length for allowlisted entry `name`.
fn max_entry_len(name: &str) -> Option<usize> {
    Some(match name {
        "vault.pv" => MAX_VAULT_FILE_LEN,
        "vault.pub" => MAX_ARMORED_KEY_BYTES,
        "signer.ppk" => MAX_ARMORED_DSA_KEY_BYTES,
        "policy.toml" => MAX_GLOBAL_POLICY_LEN,
        "policy.toml.sig" => MAX_SIG_FILE_LEN,
        _ => return None,
    })
}

/// On-disk location of allowlisted entry `name` under `paths`.
fn entry_path(paths: &PvPaths, name: &str) -> Option<PathBuf> {
    Some(match name {
        "vault.pv" => paths.vault_pv(),
        "vault.pub" => paths.vault_pub(),
        "signer.ppk" => paths.signer_ppk(),
        "policy.toml" => paths.policy_toml(),
        "policy.toml.sig" => paths.policy_sig(),
        _ => return None,
    })
}

fn entry_path_or_err(paths: &PvPaths, name: &str) -> PvResult<PathBuf> {
    entry_path(paths, name).ok_or_else(|| invalid(format!("unknown bundle entry {name:?}")))
}

/// Bounds-checked big-endian cursor.
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> PvResult<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| invalid("bundle truncated"))?;
        let out = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| invalid("bundle truncated"))?;
        self.pos = end;
        Ok(out)
    }

    fn u8(&mut self) -> PvResult<u8> {
        match self.take(1)? {
            [b] => Ok(*b),
            _ => Err(invalid("bundle truncated")),
        }
    }

    fn u32(&mut self) -> PvResult<u32> {
        let mut out = [0u8; 4];
        out.copy_from_slice(self.take(4)?);
        Ok(u32::from_be_bytes(out))
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.bytes.len()
    }
}

/// The five operational files carried by a stego backup. `Debug` lists only
/// names and lengths.
#[derive(Clone, PartialEq, Eq)]
pub struct BackupBundle {
    pub entries: BTreeMap<String, Zeroizing<Vec<u8>>>,
}

impl fmt::Debug for BackupBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map()
            .entries(self.entries.iter().map(|(k, v)| (k, v.len())))
            .finish()
    }
}

impl BackupBundle {
    /// Checks that exactly the five allowlisted entries are present and each
    /// is within its size bound.
    fn validate_entries(&self) -> PvResult<()> {
        if self.entries.len() != BUNDLE_ENTRIES.len() {
            return Err(invalid(format!(
                "bundle must hold exactly {} entries, has {}",
                BUNDLE_ENTRIES.len(),
                self.entries.len()
            )));
        }
        for (name, _) in BUNDLE_ENTRIES {
            let data = self
                .entries
                .get(name)
                .ok_or_else(|| invalid(format!("bundle is missing {name}")))?;
            let max = max_entry_len(name).ok_or_else(|| invalid("unknown bundle entry"))?;
            if data.len() > max {
                return Err(invalid(format!(
                    "{name} is too large ({} > {max} bytes)",
                    data.len()
                )));
            }
        }
        Ok(())
    }

    fn entry(&self, name: &str) -> PvResult<&[u8]> {
        self.entries
            .get(name)
            .map(|v| v.as_slice())
            .ok_or_else(|| invalid(format!("bundle is missing {name}")))
    }

    /// Reads the five files from `paths` (no-follow, non-blocking, bounded)
    /// and checks that `vault.pub` matches `vault.pv`.
    pub fn read_from_home(paths: &PvPaths) -> PvResult<Self> {
        let mut entries = BTreeMap::new();
        for (name, _) in BUNDLE_ENTRIES {
            let path = entry_path_or_err(paths, name)?;
            let max = max_entry_len(name).ok_or_else(|| invalid("unknown bundle entry"))?;
            entries.insert(name.to_owned(), fs_io::read_regular_bounded(&path, max)?);
        }
        let bundle = Self { entries };
        bundle.validate_ek_match()?;
        Ok(bundle)
    }

    /// Canonical `PNAB` encoding (entries in [`BUNDLE_ENTRIES`] order).
    pub fn encode(&self) -> PvResult<Zeroizing<Vec<u8>>> {
        self.validate_entries()?;
        let total = BUNDLE_ENTRIES.iter().try_fold(6usize, |acc, (name, _)| {
            let data = self.entries.get(*name)?;
            acc.checked_add(1 + name.len() + 4)?.checked_add(data.len())
        });
        let total = total.ok_or_else(|| invalid("bundle too large"))?;
        let mut out = Zeroizing::new(Vec::with_capacity(total));
        out.extend_from_slice(&BUNDLE_MAGIC);
        out.push(BUNDLE_VERSION);
        out.push(BUNDLE_ENTRY_COUNT);
        for (name, _) in BUNDLE_ENTRIES {
            let data = self.entry(name)?;
            let name_len = u8::try_from(name.len()).map_err(|_| invalid("name too long"))?;
            let data_len = u32::try_from(data.len()).map_err(|_| invalid("entry too large"))?;
            out.push(name_len);
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&data_len.to_be_bytes());
            out.extend_from_slice(data);
        }
        Ok(out)
    }

    /// Strict `PNAB` decoder; every violation is [`ErrorCode::BundleInvalid`].
    pub fn decode(bytes: &[u8]) -> PvResult<Self> {
        let mut r = Reader { bytes, pos: 0 };
        if r.take(4)? != BUNDLE_MAGIC {
            return Err(invalid("not a pvault backup bundle (bad magic)"));
        }
        let version = r.u8()?;
        if version != BUNDLE_VERSION {
            return Err(invalid(format!("unsupported bundle version {version}")));
        }
        let count = r.u8()?;
        if count != BUNDLE_ENTRY_COUNT {
            return Err(invalid(format!(
                "bundle entry count must be {BUNDLE_ENTRY_COUNT}, got {count}"
            )));
        }
        let mut entries = BTreeMap::new();
        for _ in 0..count {
            let name_len = usize::from(r.u8()?);
            let name = std::str::from_utf8(r.take(name_len)?)
                .map_err(|_| invalid("bundle entry name is not UTF-8"))?;
            if sanitize_filename(name).ok().as_deref() != Some(name) {
                return Err(invalid(format!("unsafe bundle entry name {name:?}")));
            }
            let max = max_entry_len(name)
                .ok_or_else(|| invalid(format!("unknown bundle entry {name:?}")))?;
            let data_len = usize::try_from(r.u32()?).map_err(|_| invalid("entry too large"))?;
            if data_len > max {
                return Err(invalid(format!(
                    "{name} is too large ({data_len} > {max} bytes)"
                )));
            }
            let data = Zeroizing::new(r.take(data_len)?.to_vec());
            if entries.insert(name.to_owned(), data).is_some() {
                return Err(invalid(format!("duplicate bundle entry {name:?}")));
            }
        }
        if !r.is_empty() {
            return Err(invalid("trailing bytes after bundle"));
        }
        let bundle = Self { entries };
        bundle.validate_entries()?;
        Ok(bundle)
    }

    /// `vault.pub`'s ML-KEM `ek` must equal the `ek` in the `vault.pv` header.
    pub fn validate_ek_match(&self) -> PvResult<()> {
        let armored = std::str::from_utf8(self.entry("vault.pub")?)
            .map_err(|_| invalid("vault.pub is not UTF-8"))?;
        let pub_ek = decode_public_key_armored(armored)
            .map_err(|e| invalid(format!("vault.pub is invalid: {e}")))?;
        let header = parse_header(self.entry("vault.pv")?)
            .map_err(|e| invalid(format!("vault.pv header is invalid: {}", e.message)))?;
        if pub_ek.0 != header.ek.0 {
            return Err(invalid("vault.pub does not match vault.pv"));
        }
        Ok(())
    }

    /// Writes all five files atomically with their [`BUNDLE_ENTRIES`] modes.
    ///
    /// Without `force`, refuses (before writing anything) with an `io_error`
    /// "already exists" if any target path is occupied.
    pub fn write_to_home(&self, paths: &PvPaths, force: bool) -> PvResult<()> {
        self.validate_entries()?;
        self.validate_ek_match()?;
        paths.ensure_layout()?;
        if !force {
            for (name, _) in BUNDLE_ENTRIES {
                let path = entry_path_or_err(paths, name)?;
                if path.symlink_metadata().is_ok() {
                    return Err(PvError::new(
                        ErrorCode::IoError,
                        format!("{} already exists", path.display()),
                    ));
                }
            }
        }
        // Public artifacts first, `vault.pv` last (mirrors `init`).
        let order = BUNDLE_ENTRIES
            .iter()
            .filter(|(n, _)| *n != "vault.pv")
            .chain(BUNDLE_ENTRIES.iter().filter(|(n, _)| *n == "vault.pv"));
        for (name, mode) in order {
            let path = entry_path_or_err(paths, name)?;
            fs_io::write_atomic(&path, self.entry(name)?, *mode, force)?;
        }
        Ok(())
    }

    /// `Payload::File { filename: BUNDLE_FILENAME, data: encode() }`.
    pub fn to_payload(&self) -> PvResult<Payload> {
        let mut encoded = self.encode()?;
        Ok(Payload::File(FilePayload {
            filename: BUNDLE_FILENAME.to_owned(),
            data: std::mem::take(&mut *encoded),
        }))
    }

    /// Inverse of [`BackupBundle::to_payload`]; the filename must be exactly
    /// [`BUNDLE_FILENAME`].
    pub fn from_payload(p: Payload) -> PvResult<Self> {
        match &p {
            Payload::File(f) if f.filename == BUNDLE_FILENAME => Self::decode(&f.data),
            Payload::File(_) => Err(invalid(format!(
                "backup payload filename must be {BUNDLE_FILENAME}"
            ))),
            _ => Err(invalid("backup payload is not a file")),
        }
    }
}

/// How a backup is sealed.
// The inline `ek` is part of the locked C16 interface; a `BackupMode` is
// built once per backup, so the variant size is irrelevant.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackupMode {
    /// `v1` single-image password container.
    Password { kdf: KdfId },
    /// `v1` M-of-N Shamir split, one distinct cover per share.
    Shamir { threshold: u8, kdf: KdfId },
    /// `v2` ML-KEM-1024 recipient drop.
    Recipient { ek: MlKem1024EncapsulationKey },
}

fn core_err(e: CoreError) -> PvError {
    match e {
        CoreError::InsufficientCapacity(m) => PvError::new(ErrorCode::InsufficientCapacity, m),
        other => other.into(),
    }
}

/// Decodes a cover PNG with strict hygiene and EXIF stripped.
pub fn decode_cover_png(bytes: &[u8]) -> PvResult<CoverImage> {
    decode_cover(
        bytes,
        CoverDecodeOptions {
            allow_detectable_cover: false,
            keep_exif: false,
        },
    )
    .map_err(core_err)
}

/// `ceil(sqrt(n))` for `u128`.
fn ceil_sqrt(n: u128) -> u128 {
    if n == 0 {
        return 0;
    }
    // Newton iteration for floor(sqrt(n)), then round up.
    let mut x = n;
    let mut y = x.div_ceil(2);
    while y < x {
        x = y;
        y = (x + n / x) / 2;
    }
    if x.saturating_mul(x) < n {
        x + 1
    } else {
        x
    }
}

fn shortfall(
    index: usize,
    needed: u64,
    available: u64,
    eligible: u64,
    base_pixels: u64,
) -> PvError {
    let pixels: u128 = if available == 0 {
        // ~3 LSB bits per pixel plus a fixed container overhead.
        u128::from(needed)
            .saturating_mul(8)
            .div_ceil(3)
            .saturating_add(u128::from(base_pixels))
    } else {
        u128::from(eligible.max(1))
            .saturating_mul(u128::from(needed))
            .div_ceil(u128::from(available))
    };
    let side = ceil_sqrt(pixels).max(1);
    PvError::new(
        ErrorCode::InsufficientCapacity,
        format!(
            "cover {}: need {needed} bytes, have {available}; use a cover of at least ~{side}x{side} px",
            index + 1
        ),
    )
}

/// Checks cover count, Shamir parameters, distinct Shamir covers and the
/// per-cover capacity for a `payload_len`-byte bundle.
pub fn preflight_covers(
    covers: &[CoverImage],
    payload_len: u64,
    mode: &BackupMode,
) -> PvResult<()> {
    let needed = payload_len.saturating_add(BUNDLE_FILENAME.len() as u64);
    match mode {
        BackupMode::Password { .. } | BackupMode::Recipient { .. } => {
            let [cover] = covers else {
                return Err(PvError::new(
                    ErrorCode::Usage,
                    format!(
                        "this backup mode takes exactly one cover, got {}",
                        covers.len()
                    ),
                ));
            };
            let (available, eligible, base) = if matches!(mode, BackupMode::Recipient { .. }) {
                let info = inspect_drop_capacity(cover).map_err(core_err)?;
                let available = info.kem_v2.map(|k| k.max_file_bytes).unwrap_or(0);
                (
                    available,
                    info.eligible_pixels,
                    pentimento_core::container::drop_format::MIN_DROP_KEM_PIXELS,
                )
            } else {
                let cap = inspect_cover_capacity(cover).map_err(core_err)?;
                (
                    cap.max_file_bytes,
                    cap.eligible_pixels,
                    FALLBACK_BASE_PIXELS,
                )
            };
            if available < needed {
                return Err(shortfall(0, needed, available, eligible, base));
            }
        }
        BackupMode::Shamir { threshold, .. } => {
            if covers.len() < 2 || covers.len() > usize::from(u8::MAX) {
                return Err(PvError::new(
                    ErrorCode::Usage,
                    format!("Shamir backups need 2..=255 covers, got {}", covers.len()),
                ));
            }
            if *threshold < 2 || usize::from(*threshold) > covers.len() {
                return Err(PvError::new(
                    ErrorCode::Usage,
                    format!(
                        "threshold must be between 2 and {} (the number of covers), got {threshold}",
                        covers.len()
                    ),
                ));
            }
            let mut seen: BTreeMap<[u8; 32], usize> = BTreeMap::new();
            for (i, cover) in covers.iter().enumerate() {
                if let Some(first) = seen.insert(canonical_pixel_hash(cover), i) {
                    return Err(PvError::new(
                        ErrorCode::Usage,
                        format!(
                            "covers {} and {} have identical pixels; each Shamir share needs its own distinct cover",
                            first + 1,
                            i + 1
                        ),
                    ));
                }
            }
            for (i, cover) in covers.iter().enumerate() {
                let cap = inspect_cover_capacity(cover).map_err(core_err)?;
                let available =
                    max_raw_secret_bytes(cap.usable_body_bytes, PAYLOAD_KIND_FILE, true);
                if available < needed {
                    return Err(shortfall(
                        i,
                        needed,
                        available,
                        cap.eligible_pixels,
                        FALLBACK_BASE_PIXELS,
                    ));
                }
            }
        }
    }
    Ok(())
}

fn require_password(password: Option<&str>) -> PvResult<&str> {
    match password {
        Some(p) if !p.is_empty() => Ok(p),
        _ => Err(PvError::new(
            ErrorCode::Usage,
            "a backup password is required for password and Shamir backups",
        )),
    }
}

/// Preflights and seals `bundle` into one PNG per cover (`keep_exif = false`).
pub fn seal_backup(
    covers: &[CoverImage],
    bundle: &BackupBundle,
    mode: &BackupMode,
    password: Option<&str>,
) -> PvResult<Vec<Vec<u8>>> {
    let payload = bundle.to_payload()?;
    let payload_len = match &payload {
        Payload::File(f) => f.data.len() as u64,
        _ => return Err(invalid("backup payload is not a file")),
    };
    preflight_covers(covers, payload_len, mode)?;
    let mut rng = getrandom::SysRng;
    match mode {
        BackupMode::Password { kdf } => {
            let pw = require_password(password)?;
            let [cover] = covers else {
                return Err(PvError::new(ErrorCode::Usage, "exactly one cover required"));
            };
            let (png, _) = seal_single(cover, &payload, pw, kdf.profile(), false, &mut rng)
                .map_err(core_err)?;
            Ok(vec![png])
        }
        BackupMode::Shamir { threshold, kdf } => {
            let pw = require_password(password)?;
            let (pngs, _, _) = seal_shamir(
                covers,
                &payload,
                pw,
                *threshold,
                kdf.profile(),
                false,
                &mut rng,
            )
            .map_err(core_err)?;
            Ok(pngs)
        }
        BackupMode::Recipient { ek } => {
            let [cover] = covers else {
                return Err(PvError::new(ErrorCode::Usage, "exactly one cover required"));
            };
            let (png, _) = seal_drop_kem(cover, ek, &payload, false, &mut rng).map_err(core_err)?;
            Ok(vec![png])
        }
    }
}

/// `pvault restore --kdf` selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreKdf {
    Auto,
    Vault,
    Paranoid,
    #[cfg(any(test, feature = "insecure-test-kdf"))]
    FastTest,
}

impl RestoreKdf {
    pub fn decode_mode(self) -> KdfDecodeMode {
        match self {
            Self::Auto => KdfDecodeMode::Auto,
            Self::Vault => KdfDecodeMode::Explicit(KdfProfile::Vault),
            Self::Paranoid => KdfDecodeMode::Explicit(KdfProfile::Paranoid),
            #[cfg(any(test, feature = "insecure-test-kdf"))]
            Self::FastTest => KdfDecodeMode::Explicit(KdfProfile::FastTest),
        }
    }

    pub fn parse_name(s: &str) -> PvResult<Self> {
        match s {
            "auto" => Ok(Self::Auto),
            "vault" => Ok(Self::Vault),
            "paranoid" => Ok(Self::Paranoid),
            #[cfg(any(test, feature = "insecure-test-kdf"))]
            "fast-test" => Ok(Self::FastTest),
            _ => Err(PvError::new(
                ErrorCode::Usage,
                "unknown kdf (expected auto, vault or paranoid)",
            )),
        }
    }
}

/// Opens a password or Shamir backup and validates the bundle.
///
/// Under [`RestoreKdf::Auto`] a wrong-password / not-a-container failure
/// carries [`AUTO_PARANOID_HINT`].
pub fn open_backup_password(
    images: &[&[u8]],
    password: &str,
    kdf: RestoreKdf,
) -> PvResult<BackupBundle> {
    let opened =
        open_password_container(images, password, kdf.decode_mode()).map_err(|e| {
            match e.error {
                CoreError::InvalidPasswordOrNotContainer => {
                    let msg = e.error.to_string();
                    PvError::new(
                        ErrorCode::WrongPasswordOrTampered,
                        if kdf == RestoreKdf::Auto {
                            format!("{msg}; {AUTO_PARANOID_HINT}")
                        } else {
                            msg
                        },
                    )
                }
                other => core_err(other),
            }
        })?;
    let payload = match opened {
        OpenedContainer::DropV2 { payload, .. } | OpenedContainer::VaultV1 { payload, .. } => {
            payload
        }
    };
    let bundle = BackupBundle::from_payload(payload)?;
    bundle.validate_ek_match()?;
    Ok(bundle)
}

/// Opens an ML-KEM-1024 recipient backup and validates the bundle.
pub fn open_backup_kem(image: &[u8], dk: &MlKem1024DecapsulationKey) -> PvResult<BackupBundle> {
    let payload = open_drop_kem(image, dk).map_err(|e| match e {
        CoreError::InvalidKeyOrNotContainer => {
            PvError::new(ErrorCode::WrongPasswordOrTampered, e.to_string())
        }
        other => core_err(other),
    })?;
    let bundle = BackupBundle::from_payload(payload)?;
    bundle.validate_ek_match()?;
    Ok(bundle)
}

/// Refuses while any process holds the daemon pidfile lock (locked or
/// unlocked daemon alike).
pub fn ensure_daemon_stopped(paths: &PvPaths) -> PvResult<()> {
    match shim::daemon_lock_holder(paths)? {
        Some(_) => Err(PvError::new(
            ErrorCode::DaemonRunning,
            "daemon is running; run pvault daemon --stop first",
        )),
        None => Ok(()),
    }
}

/// Neutral output name `pv-<8 hex>-<index>.png` (`index` is 1-based).
pub fn neutral_png_name(rand4: [u8; 4], index: usize) -> String {
    format!("pv-{}-{index}.png", hex_lower(&rand4))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::init::INITIAL_POLICY;
    use crate::vault::format::{derive_root, seal_full};
    use crate::vault::store::VaultBody;
    use pentimento_core::crypto::keyfile::encode_public_key_armored;
    use pentimento_core::crypto::pqc::ml_kem_1024_keygen;
    use pentimento_core::{encode_signing_public_key_armored, SigningAlgorithm, SigningSecretKey};
    use std::os::unix::fs::PermissionsExt;

    const PW: &str = "backup password for tests";

    struct Fixture {
        bundle: BackupBundle,
        ek: MlKem1024EncapsulationKey,
    }

    fn fixture() -> Fixture {
        let (ek, dk) = ml_kem_1024_keygen(&mut getrandom::SysRng).unwrap();
        let salt = [9u8; 16];
        let root = derive_root("master password", &salt, KdfId::FastTest).unwrap();
        let body = VaultBody::new([1u8; 32], [2u8; 32], false, 1_800_000_000).encode();
        let vault_pv = seal_full(
            &root,
            KdfId::FastTest,
            &salt,
            &ek,
            &dk,
            1,
            &body,
            &mut getrandom::SysRng,
        )
        .unwrap();
        let signer = SigningSecretKey::from_seed(SigningAlgorithm::MlDsa87, [3u8; 32]);
        let mut entries = BTreeMap::new();
        entries.insert("vault.pv".to_owned(), Zeroizing::new(vault_pv));
        entries.insert(
            "vault.pub".to_owned(),
            Zeroizing::new(encode_public_key_armored(&ek).into_bytes()),
        );
        entries.insert(
            "signer.ppk".to_owned(),
            Zeroizing::new(encode_signing_public_key_armored(&signer.public_key()).into_bytes()),
        );
        entries.insert(
            "policy.toml".to_owned(),
            Zeroizing::new(INITIAL_POLICY.as_bytes().to_vec()),
        );
        entries.insert(
            "policy.toml.sig".to_owned(),
            Zeroizing::new(vec![b's'; 4096]),
        );
        Fixture {
            bundle: BackupBundle { entries },
            ek,
        }
    }

    /// Deterministic xorshift noise RGB8 PNG, optionally with an `eXIf` chunk.
    fn noise_png(side: u32, seed: u64, exif: bool) -> Vec<u8> {
        let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let len = (side as usize) * (side as usize) * 3;
        let mut pixels = Vec::with_capacity(len);
        for _ in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            pixels.push((state >> 24) as u8);
        }
        let mut out = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut out, side, side);
            enc.set_color(png::ColorType::Rgb);
            enc.set_depth(png::BitDepth::Eight);
            let mut w = enc.write_header().unwrap();
            if exif {
                w.write_chunk(png::chunk::ChunkType(*b"eXIf"), b"Exif\0\0MM\0*\0\0\0\x08")
                    .unwrap();
            }
            w.write_image_data(&pixels).unwrap();
            w.finish().unwrap();
        }
        out
    }

    fn cover(seed: u64) -> CoverImage {
        decode_cover_png(&noise_png(320, seed, false)).unwrap()
    }

    fn raw_bundle(count: u8, entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = BUNDLE_MAGIC.to_vec();
        out.push(BUNDLE_VERSION);
        out.push(count);
        for (name, data) in entries {
            out.push(u8::try_from(name.len()).unwrap());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&u32::try_from(data.len()).unwrap().to_be_bytes());
            out.extend_from_slice(data);
        }
        out
    }

    fn entries_of(b: &BackupBundle) -> Vec<(&str, &[u8])> {
        b.entries
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_slice()))
            .collect()
    }

    fn png_chunk_types(bytes: &[u8]) -> Vec<[u8; 4]> {
        let mut pos = 8usize;
        let mut out = Vec::new();
        while pos + 12 <= bytes.len() {
            let len = u32::from_be_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
            let tag: [u8; 4] = bytes[pos + 4..pos + 8].try_into().unwrap();
            out.push(tag);
            pos += 12 + len;
            if &tag == b"IEND" {
                break;
            }
        }
        out
    }

    #[test]
    fn pnab_round_trip() {
        let fx = fixture();
        let bytes = fx.bundle.encode().unwrap();
        assert_eq!(&bytes[..4], b"PNAB");
        assert_eq!(bytes[4], BUNDLE_VERSION);
        assert_eq!(bytes[5], 5);
        let back = BackupBundle::decode(&bytes).unwrap();
        assert_eq!(back, fx.bundle);
        back.validate_ek_match().unwrap();
        // Canonical: re-encoding is byte-identical.
        assert_eq!(*back.encode().unwrap(), *bytes);
        // Payload wrapper round trip.
        let payload = fx.bundle.to_payload().unwrap();
        match &payload {
            Payload::File(f) => assert_eq!(f.filename, BUNDLE_FILENAME),
            other => panic!("unexpected payload {other:?}"),
        }
        assert_eq!(BackupBundle::from_payload(payload).unwrap(), fx.bundle);
        let wrong = Payload::File(FilePayload {
            filename: "other.bin".to_owned(),
            data: bytes.to_vec(),
        });
        assert_eq!(
            BackupBundle::from_payload(wrong).unwrap_err().code,
            ErrorCode::BundleInvalid
        );
        // Debug never prints entry bytes.
        let dbg = format!("{:?}", fx.bundle);
        assert!(dbg.contains("vault.pv"));
        assert!(!dbg.contains("schema"));
        assert_eq!(
            neutral_png_name([0xde, 0xad, 0xbe, 0xef], 1),
            "pv-deadbeef-1.png"
        );
        assert_eq!(neutral_png_name([0, 1, 2, 3], 3), "pv-00010203-3.png");
    }

    #[test]
    fn pnab_rejects_traversal_name() {
        let fx = fixture();
        let mut entries = entries_of(&fx.bundle);
        for e in &mut entries {
            if e.0 == "policy.toml" {
                e.0 = "../../.bashrc";
            }
        }
        let err = BackupBundle::decode(&raw_bundle(5, &entries)).unwrap_err();
        assert_eq!(err.code, ErrorCode::BundleInvalid);
        // Path-prefixed allowlisted name is rejected too.
        for e in &mut entries {
            if e.0 == "../../.bashrc" {
                e.0 = "x/policy.toml";
            }
        }
        let err = BackupBundle::decode(&raw_bundle(5, &entries)).unwrap_err();
        assert_eq!(err.code, ErrorCode::BundleInvalid);
    }

    #[test]
    fn pnab_rejects_unknown_duplicate_missing_trailing() {
        let fx = fixture();
        let base = entries_of(&fx.bundle);
        let bad = |bytes: &[u8]| {
            let err = BackupBundle::decode(bytes).unwrap_err();
            assert_eq!(err.code, ErrorCode::BundleInvalid, "{err}");
        };
        // Unknown name.
        let mut unknown = base.clone();
        unknown[0].0 = "extra.txt";
        bad(&raw_bundle(5, &unknown));
        // Duplicate name.
        let mut dup = base.clone();
        dup[1] = dup[0];
        bad(&raw_bundle(5, &dup));
        // Missing entry (count claims 5, only 4 present).
        bad(&raw_bundle(5, &base[..4]));
        // Trailing bytes.
        let mut trailing = raw_bundle(5, &base);
        assert!(BackupBundle::decode(&trailing).is_ok());
        trailing.push(0);
        bad(&trailing);
        // Truncations at every prefix never panic and are rejected.
        let full = raw_bundle(5, &base);
        for cut in [0, 3, 4, 5, 6, 7, 20, full.len() - 1] {
            bad(&full[..cut]);
        }
        // Bad magic / version.
        let mut magic = full.clone();
        magic[0] = b'X';
        bad(&magic);
        let mut ver = full.clone();
        ver[4] = 0x02;
        bad(&ver);
        // Oversized entry for its name.
        let big = vec![b'a'; 20_000];
        let mut oversize = base.clone();
        for e in &mut oversize {
            if e.0 == "vault.pub" {
                e.1 = &big;
            }
        }
        bad(&raw_bundle(5, &oversize));
        // data_len pointing past the end.
        let mut lying = raw_bundle(5, &base);
        let off = 7 + base[0].0.len();
        lying[off..off + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        bad(&lying);
        // encode refuses an incomplete bundle.
        let mut partial = fx.bundle.clone();
        partial.entries.remove("signer.ppk");
        assert_eq!(partial.encode().unwrap_err().code, ErrorCode::BundleInvalid);
    }

    #[test]
    fn pnab_rejects_bad_count() {
        let fx = fixture();
        let base = entries_of(&fx.bundle);
        for count in [0u8, 4, 6, 255] {
            let mut bytes = raw_bundle(5, &base);
            bytes[5] = count;
            let err = BackupBundle::decode(&bytes).unwrap_err();
            assert_eq!(err.code, ErrorCode::BundleInvalid);
        }
        let mut six = base.clone();
        six.push(("vault.pv", b"x"));
        assert_eq!(
            BackupBundle::decode(&raw_bundle(6, &six)).unwrap_err().code,
            ErrorCode::BundleInvalid
        );
    }

    #[test]
    fn pnab_ek_mismatch_rejected() {
        let mut fx = fixture();
        fx.bundle.validate_ek_match().unwrap();
        let (other_ek, _) = ml_kem_1024_keygen(&mut getrandom::SysRng).unwrap();
        assert_ne!(other_ek, fx.ek);
        fx.bundle.entries.insert(
            "vault.pub".to_owned(),
            Zeroizing::new(encode_public_key_armored(&other_ek).into_bytes()),
        );
        let err = fx.bundle.validate_ek_match().unwrap_err();
        assert_eq!(err.code, ErrorCode::BundleInvalid);
        // Structurally valid, but every restore path rejects it.
        let bytes = fx.bundle.encode().unwrap();
        let decoded = BackupBundle::decode(&bytes).unwrap();
        assert_eq!(
            decoded.validate_ek_match().unwrap_err().code,
            ErrorCode::BundleInvalid
        );
        let dir = tempfile::tempdir().unwrap();
        let paths = PvPaths::new(dir.path().join("pv"), dir.path().to_path_buf());
        assert_eq!(
            fx.bundle.write_to_home(&paths, false).unwrap_err().code,
            ErrorCode::BundleInvalid
        );
        assert!(!paths.vault_pv().exists());
        // Garbage vault.pv / vault.pub are bundle_invalid too.
        fx.bundle
            .entries
            .insert("vault.pv".to_owned(), Zeroizing::new(b"junk".to_vec()));
        assert_eq!(
            fx.bundle.validate_ek_match().unwrap_err().code,
            ErrorCode::BundleInvalid
        );
    }

    #[test]
    fn backup_restore_single_password_fasttest() {
        let fx = fixture();
        let covers = [cover(1)];
        let mode = BackupMode::Password {
            kdf: KdfId::FastTest,
        };
        let pngs = seal_backup(&covers, &fx.bundle, &mode, Some(PW)).unwrap();
        assert_eq!(pngs.len(), 1);
        let back = open_backup_password(&[&pngs[0]], PW, RestoreKdf::FastTest).unwrap();
        assert_eq!(back, fx.bundle);
        let err =
            open_backup_password(&[&pngs[0]], "wrong password!", RestoreKdf::FastTest).unwrap_err();
        assert_eq!(err.code, ErrorCode::WrongPasswordOrTampered);
        assert!(!err.message.contains(AUTO_PARANOID_HINT));
        // Password is required for password modes.
        assert_eq!(
            seal_backup(&covers, &fx.bundle, &mode, None)
                .unwrap_err()
                .code,
            ErrorCode::Usage
        );
        // Single mode takes exactly one cover.
        assert_eq!(
            seal_backup(&[cover(1), cover(2)], &fx.bundle, &mode, Some(PW))
                .unwrap_err()
                .code,
            ErrorCode::Usage
        );
    }

    #[test]
    fn backup_restore_shamir_2_of_3_fasttest() {
        let fx = fixture();
        let covers = [cover(11), cover(12), cover(13)];
        let mode = BackupMode::Shamir {
            threshold: 2,
            kdf: KdfId::FastTest,
        };
        let pngs = seal_backup(&covers, &fx.bundle, &mode, Some(PW)).unwrap();
        assert_eq!(pngs.len(), 3);
        for (a, b) in [(0, 1), (0, 2), (1, 2), (2, 0)] {
            let back =
                open_backup_password(&[&pngs[a], &pngs[b]], PW, RestoreKdf::FastTest).unwrap();
            assert_eq!(back, fx.bundle, "subset {a},{b}");
        }
        let all: Vec<&[u8]> = pngs.iter().map(Vec::as_slice).collect();
        assert_eq!(
            open_backup_password(&all, PW, RestoreKdf::FastTest).unwrap(),
            fx.bundle
        );
        assert!(open_backup_password(&[&pngs[0]], PW, RestoreKdf::FastTest).is_err());
        // Threshold bounds.
        for threshold in [0u8, 1, 4] {
            let mode = BackupMode::Shamir {
                threshold,
                kdf: KdfId::FastTest,
            };
            assert_eq!(
                preflight_covers(&covers, 100, &mode).unwrap_err().code,
                ErrorCode::Usage
            );
        }
    }

    #[test]
    fn backup_restore_kem_recipient() {
        let fx = fixture();
        let (ek, dk) = ml_kem_1024_keygen(&mut getrandom::SysRng).unwrap();
        let mode = BackupMode::Recipient { ek };
        let pngs = seal_backup(&[cover(21)], &fx.bundle, &mode, None).unwrap();
        assert_eq!(pngs.len(), 1);
        assert_eq!(open_backup_kem(&pngs[0], &dk).unwrap(), fx.bundle);
        let (_, other_dk) = ml_kem_1024_keygen(&mut getrandom::SysRng).unwrap();
        let err = open_backup_kem(&pngs[0], &other_dk).unwrap_err();
        assert_eq!(err.code, ErrorCode::WrongPasswordOrTampered);
    }

    #[test]
    fn restore_explicit_kdf_modes() {
        assert_eq!(RestoreKdf::Auto.decode_mode(), KdfDecodeMode::Auto);
        assert_eq!(
            RestoreKdf::Vault.decode_mode(),
            KdfDecodeMode::Explicit(KdfProfile::Vault)
        );
        assert_eq!(
            RestoreKdf::Paranoid.decode_mode(),
            KdfDecodeMode::Explicit(KdfProfile::Paranoid)
        );
        assert_eq!(
            RestoreKdf::FastTest.decode_mode(),
            KdfDecodeMode::Explicit(KdfProfile::FastTest)
        );
        for (name, k) in [
            ("auto", RestoreKdf::Auto),
            ("vault", RestoreKdf::Vault),
            ("paranoid", RestoreKdf::Paranoid),
            ("fast-test", RestoreKdf::FastTest),
        ] {
            assert_eq!(RestoreKdf::parse_name(name).unwrap(), k);
        }
        assert_eq!(
            RestoreKdf::parse_name("bogus").unwrap_err().code,
            ErrorCode::Usage
        );

        let fx = fixture();
        let mode = BackupMode::Password {
            kdf: KdfId::FastTest,
        };
        let pngs = seal_backup(&[cover(31)], &fx.bundle, &mode, Some(PW)).unwrap();
        assert_eq!(
            open_backup_password(&[&pngs[0]], PW, RestoreKdf::FastTest).unwrap(),
            fx.bundle
        );
        let err = open_backup_password(&[&pngs[0]], PW, RestoreKdf::Vault).unwrap_err();
        assert_eq!(err.code, ErrorCode::WrongPasswordOrTampered);
        assert!(!err.message.contains(AUTO_PARANOID_HINT));
    }

    #[test]
    fn auto_mode_hint_on_failure() {
        let fx = fixture();
        let mode = BackupMode::Password {
            kdf: KdfId::FastTest,
        };
        let pngs = seal_backup(&[cover(41)], &fx.bundle, &mode, Some(PW)).unwrap();
        // Auto tries Vault → WasmInteractive only, so a FastTest backup fails.
        let err = open_backup_password(&[&pngs[0]], PW, RestoreKdf::Auto).unwrap_err();
        assert_eq!(err.code, ErrorCode::WrongPasswordOrTampered);
        assert!(err.message.contains(AUTO_PARANOID_HINT), "{}", err.message);
    }

    #[test]
    fn capacity_preflight_reports_shortfall() {
        let fx = fixture();
        let tiny = decode_cover_png(&noise_png(16, 5, false)).unwrap();
        let len = fx.bundle.encode().unwrap().len() as u64;
        let modes = [
            BackupMode::Password {
                kdf: KdfId::FastTest,
            },
            BackupMode::Recipient { ek: fx.ek.clone() },
        ];
        for mode in &modes {
            let err = preflight_covers(std::slice::from_ref(&tiny), len, mode).unwrap_err();
            assert_eq!(err.code, ErrorCode::InsufficientCapacity, "{err}");
            assert!(err.message.starts_with("cover 1: need "), "{}", err.message);
            assert!(err.message.contains("px"), "{}", err.message);
            let side: u64 = err
                .message
                .split("~")
                .nth(1)
                .and_then(|s| s.split('x').next())
                .unwrap()
                .parse()
                .unwrap();
            assert!(side > 16, "{}", err.message);
        }
        // seal_backup runs the preflight before sealing.
        let err =
            seal_backup(std::slice::from_ref(&tiny), &fx.bundle, &modes[0], Some(PW)).unwrap_err();
        assert_eq!(err.code, ErrorCode::InsufficientCapacity);
        // Shamir: the shortfall names the (1-based) undersized cover.
        let covers = [cover(51), tiny];
        let shamir = BackupMode::Shamir {
            threshold: 2,
            kdf: KdfId::FastTest,
        };
        let err = preflight_covers(&covers, len, &shamir).unwrap_err();
        assert_eq!(err.code, ErrorCode::InsufficientCapacity);
        assert!(err.message.starts_with("cover 2: need "), "{}", err.message);
        // A 320x320 cover fits the bundle.
        preflight_covers(&[cover(52)], len, &modes[0]).unwrap();
        preflight_covers(&[cover(53)], len, &modes[1]).unwrap();
        assert_eq!(
            preflight_covers(&[], len, &modes[0]).unwrap_err().code,
            ErrorCode::Usage
        );
    }

    #[test]
    fn shamir_requires_distinct_covers() {
        let fx = fixture();
        let a = cover(61);
        let covers = [a.clone(), cover(62), a];
        let mode = BackupMode::Shamir {
            threshold: 2,
            kdf: KdfId::FastTest,
        };
        let err = preflight_covers(&covers, 100, &mode).unwrap_err();
        assert_eq!(err.code, ErrorCode::Usage);
        assert!(err.message.contains("distinct"), "{}", err.message);
        let err = seal_backup(&covers, &fx.bundle, &mode, Some(PW)).unwrap_err();
        assert_eq!(err.code, ErrorCode::Usage);
        // Shamir needs at least two covers.
        assert_eq!(
            preflight_covers(&covers[..1], 100, &mode).unwrap_err().code,
            ErrorCode::Usage
        );
    }

    #[test]
    fn sealed_pngs_have_no_exif() {
        let fx = fixture();
        let src = noise_png(320, 71, true);
        assert!(png_chunk_types(&src).contains(b"eXIf"));
        let c = decode_cover_png(&src).unwrap();
        assert!(c.chunks.exif.is_none());
        let (ek, _) = ml_kem_1024_keygen(&mut getrandom::SysRng).unwrap();
        let single = seal_backup(
            std::slice::from_ref(&c),
            &fx.bundle,
            &BackupMode::Password {
                kdf: KdfId::FastTest,
            },
            Some(PW),
        )
        .unwrap();
        let kem = seal_backup(
            std::slice::from_ref(&c),
            &fx.bundle,
            &BackupMode::Recipient { ek },
            None,
        )
        .unwrap();
        for png in single.iter().chain(kem.iter()) {
            let tags = png_chunk_types(png);
            assert!(tags.contains(b"IEND"));
            assert!(!tags.contains(b"eXIf"));
        }
    }

    #[test]
    fn write_to_home_refuses_existing_without_force() {
        let fx = fixture();
        let dir = tempfile::tempdir().unwrap();
        let paths = PvPaths::new(dir.path().join("pv"), dir.path().to_path_buf());
        ensure_daemon_stopped(&paths).unwrap();
        fx.bundle.write_to_home(&paths, false).unwrap();
        for (name, mode) in BUNDLE_ENTRIES {
            let p = paths.home().join(name);
            let meta = std::fs::symlink_metadata(&p).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, mode, "{name}");
            assert_eq!(
                std::fs::read(&p).unwrap(),
                fx.bundle.entries[name].as_slice()
            );
        }
        assert_eq!(BackupBundle::read_from_home(&paths).unwrap(), fx.bundle);

        let other = fixture();
        let err = other.bundle.write_to_home(&paths, false).unwrap_err();
        assert_eq!(err.code, ErrorCode::IoError);
        assert!(err.message.contains("already exists"), "{}", err.message);
        // Nothing was touched.
        assert_eq!(BackupBundle::read_from_home(&paths).unwrap(), fx.bundle);
        // Partial pre-existing state is also refused without force.
        std::fs::remove_file(paths.vault_pv()).unwrap();
        let err = other.bundle.write_to_home(&paths, false).unwrap_err();
        assert!(err.message.contains("already exists"));
        assert!(!paths.vault_pv().exists());

        other.bundle.write_to_home(&paths, true).unwrap();
        assert_eq!(BackupBundle::read_from_home(&paths).unwrap(), other.bundle);
        assert_eq!(
            std::fs::symlink_metadata(paths.vault_pv())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        // read_from_home refuses a symlinked entry.
        std::fs::remove_file(paths.policy_toml()).unwrap();
        std::os::unix::fs::symlink(paths.vault_pub(), paths.policy_toml()).unwrap();
        assert_eq!(
            BackupBundle::read_from_home(&paths).unwrap_err().code,
            ErrorCode::IoError
        );
    }
}
