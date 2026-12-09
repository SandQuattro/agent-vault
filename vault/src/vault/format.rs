//! `vault.pv` (`PNAV`) container: key hierarchy, unlock, sealed writes,
//! password rewrap, size preflight and disk-change guard.
//!
//! Layout (big-endian integers):
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 4 | magic `PNAV` |
//! | 4 | 1 | version `0x01` |
//! | 5 | 1 | `kdf_id` |
//! | 6 | 2 | reserved `0x0000` |
//! | 8 | 16 | Argon2id salt |
//! | 24 | 1568 | ML-KEM-1024 `ek` |
//! | 1592 | 24 | `dk_nonce` |
//! | 1616 | 3184 | `dk_ct` (AAD = `file[0..1616]`) |
//! | 4800 | 8 | `generation` |
//! | 4808 | 1568 | `kem_ct` |
//! | 6376 | 24 | `body_nonce` |
//! | 6400 | 4 | `body_ct_len` |
//! | 6404 | N | `body_ct` (AAD = `file[0..6404]`) |

use std::fmt;
use std::path::Path;

use pentimento_core::crypto::pqc::{
    ml_kem_1024_decapsulate, ml_kem_1024_encapsulate, MlKem1024Ciphertext,
    MlKem1024DecapsulationKey, MlKem1024EncapsulationKey, ML_KEM_1024_CT_LEN, ML_KEM_1024_DK_LEN,
    ML_KEM_1024_EK_LEN,
};
use pentimento_core::crypto::symmetric::{
    decrypt_aead, derive_domain_key, encrypt_aead, KdfProfile,
};
use zeroize::Zeroizing;

use crate::{fs_io, ErrorCode, PvError, PvResult};

// C5 — crypto constants.
pub const CTX_ROOT: &str = "pentimento.app.agent-vault.v1.root";
pub const CTX_ADMIN_AUTH: &str = "pentimento.app.agent-vault.v1.admin-auth";
pub const CTX_DK_WRAP: &str = "pentimento.app.agent-vault.v1.dk-wrap";
pub const CTX_BODY_PW: &str = "pentimento.app.agent-vault.v1.body-pw";
pub const CTX_BODY: &str = "pentimento.app.agent-vault.v1.body";
pub const AUTH_C_PREFIX: &[u8] = b"PNAVAUTH-C\x01";
pub const AUTH_S_PREFIX: &[u8] = b"PNAVAUTH-S\x01";

// C6 — binary layout.
pub const MAGIC: [u8; 4] = *b"PNAV";
pub const FORMAT_VERSION: u8 = 0x01;
pub const OFF_KDF_ID: usize = 5;
pub const OFF_RESERVED: usize = 6;
pub const OFF_SALT: usize = 8;
pub const OFF_EK: usize = 24;
pub const OFF_DK_NONCE: usize = 1592;
pub const OFF_DK_CT: usize = 1616;
pub const DK_CT_LEN: usize = 3184;
pub const OFF_GENERATION: usize = 4800;
pub const OFF_KEM_CT: usize = 4808;
pub const OFF_BODY_NONCE: usize = 6376;
pub const OFF_BODY_CT_LEN: usize = 6400;
pub const HEADER_LEN: usize = 6404;
pub const STABLE_PREFIX_LEN: usize = 4800;
pub const MAX_VAULT_FILE_LEN: usize = 16_777_216;
pub const AEAD_TAG_LEN: usize = 16;

const OFF_VERSION: usize = 4;
const NONCE_LEN: usize = 24;

// Compile-time layout consistency checks.
const _: () = {
    assert!(OFF_EK + ML_KEM_1024_EK_LEN == OFF_DK_NONCE);
    assert!(OFF_DK_NONCE + NONCE_LEN == OFF_DK_CT);
    assert!(ML_KEM_1024_DK_LEN + AEAD_TAG_LEN == DK_CT_LEN);
    assert!(OFF_DK_CT + DK_CT_LEN == OFF_GENERATION);
    assert!(OFF_GENERATION == STABLE_PREFIX_LEN);
    assert!(OFF_GENERATION + 8 == OFF_KEM_CT);
    assert!(OFF_KEM_CT + ML_KEM_1024_CT_LEN == OFF_BODY_NONCE);
    assert!(OFF_BODY_NONCE + NONCE_LEN == OFF_BODY_CT_LEN);
    assert!(OFF_BODY_CT_LEN + 4 == HEADER_LEN);
};

fn tampered() -> PvError {
    PvError::new(
        ErrorCode::WrongPasswordOrTampered,
        "wrong password or vault file tampered",
    )
}

/// Argon2id profile identifier stored in the `kdf_id` header byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum KdfId {
    Vault = 0x01,
    Paranoid = 0x02,
    #[cfg(any(test, feature = "insecure-test-kdf"))]
    FastTest = 0xFE,
}

impl KdfId {
    /// Parses a header byte; unknown ids are rejected.
    pub fn from_byte(b: u8) -> PvResult<Self> {
        match b {
            0x01 => Ok(Self::Vault),
            0x02 => Ok(Self::Paranoid),
            #[cfg(any(test, feature = "insecure-test-kdf"))]
            0xFE => Ok(Self::FastTest),
            _ => Err(PvError::new(
                ErrorCode::InvalidRequest,
                format!("unsupported kdf id 0x{b:02x}"),
            )),
        }
    }

    pub const fn as_byte(self) -> u8 {
        self as u8
    }

    pub fn profile(self) -> KdfProfile {
        match self {
            Self::Vault => KdfProfile::Vault,
            Self::Paranoid => KdfProfile::Paranoid,
            #[cfg(any(test, feature = "insecure-test-kdf"))]
            Self::FastTest => KdfProfile::FastTest,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Vault => "vault",
            Self::Paranoid => "paranoid",
            #[cfg(any(test, feature = "insecure-test-kdf"))]
            Self::FastTest => "fast-test",
        }
    }

    pub fn parse_name(s: &str) -> PvResult<Self> {
        match s {
            "vault" => Ok(Self::Vault),
            "paranoid" => Ok(Self::Paranoid),
            #[cfg(any(test, feature = "insecure-test-kdf"))]
            "fast-test" => Ok(Self::FastTest),
            _ => Err(PvError::new(
                ErrorCode::Usage,
                "unknown kdf (expected vault or paranoid)",
            )),
        }
    }
}

/// 32-byte password-derived `ROOT`. `Debug` is redacted.
pub struct RootKey(Zeroizing<[u8; 32]>);

impl RootKey {
    pub fn from_bytes(b: [u8; 32]) -> Self {
        Self(Zeroizing::new(b))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for RootKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RootKey(<redacted>)")
    }
}

/// `ROOT = blake3::derive_key(CTX_ROOT, Argon2id(NFC(password), salt, kdf))`.
pub fn derive_root(password: &str, salt: &[u8; 16], kdf: KdfId) -> PvResult<RootKey> {
    let key = derive_domain_key(password, salt, kdf.profile(), CTX_ROOT)?;
    Ok(RootKey(key))
}

/// Subkeys derived from `ROOT`. `Debug` is redacted.
pub struct DerivedKeys {
    pub k_auth: Zeroizing<[u8; 32]>,
    pub k_dkwrap: Zeroizing<[u8; 32]>,
    pub k_pwbody: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for DerivedKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DerivedKeys")
            .field("k_auth", &format_args!("<redacted>"))
            .field("k_dkwrap", &format_args!("<redacted>"))
            .field("k_pwbody", &format_args!("<redacted>"))
            .finish()
    }
}

pub fn derive_keys(root: &RootKey) -> DerivedKeys {
    let r = root.as_bytes();
    DerivedKeys {
        k_auth: Zeroizing::new(blake3::derive_key(CTX_ADMIN_AUTH, r)),
        k_dkwrap: Zeroizing::new(blake3::derive_key(CTX_DK_WRAP, r)),
        k_pwbody: Zeroizing::new(blake3::derive_key(CTX_BODY_PW, r)),
    }
}

fn auth_mac(prefix: &[u8], k_auth: &[u8; 32], nonce_s: &[u8; 32], nonce_c: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(k_auth);
    h.update(prefix);
    h.update(nonce_s);
    h.update(nonce_c);
    *h.finalize().as_bytes()
}

/// `blake3::keyed_hash(K_auth, "PNAVAUTH-C\x01" || nonce_s || nonce_c)`.
pub fn client_mac(k_auth: &[u8; 32], nonce_s: &[u8; 32], nonce_c: &[u8; 32]) -> [u8; 32] {
    auth_mac(AUTH_C_PREFIX, k_auth, nonce_s, nonce_c)
}

/// `blake3::keyed_hash(K_auth, "PNAVAUTH-S\x01" || nonce_s || nonce_c)`.
pub fn server_mac(k_auth: &[u8; 32], nonce_s: &[u8; 32], nonce_c: &[u8; 32]) -> [u8; 32] {
    auth_mac(AUTH_S_PREFIX, k_auth, nonce_s, nonce_c)
}

/// Constant-time 32-byte comparison (via `blake3::Hash`'s constant-time `Eq`).
pub fn macs_equal(a: &[u8; 32], b: &[u8; 32]) -> bool {
    blake3::Hash::from(*a) == blake3::Hash::from(*b)
}

/// Parsed public header fields.
#[derive(Debug, Clone)]
pub struct VaultHeader {
    pub kdf_id: KdfId,
    pub salt: [u8; 16],
    pub ek: MlKem1024EncapsulationKey,
    pub generation: u64,
}

fn array_at<const N: usize>(file: &[u8], off: usize) -> PvResult<[u8; N]> {
    let end = off.checked_add(N).ok_or_else(tampered)?;
    let src = file.get(off..end).ok_or_else(tampered)?;
    let mut out = [0u8; N];
    out.copy_from_slice(src);
    Ok(out)
}

fn slice_range(file: &[u8], start: usize, end: usize) -> PvResult<&[u8]> {
    file.get(start..end).ok_or_else(tampered)
}

/// Checks magic, version, kdf, reserved == 0, len >= 6404 + 16,
/// body_ct_len == len - 6404, len <= 16 MiB, and valid ML-KEM ek.
pub fn parse_header(file: &[u8]) -> PvResult<VaultHeader> {
    if file.len() > MAX_VAULT_FILE_LEN || file.len() < HEADER_LEN + AEAD_TAG_LEN {
        return Err(tampered());
    }
    if array_at::<4>(file, 0)? != MAGIC {
        return Err(tampered());
    }
    if array_at::<1>(file, OFF_VERSION)? != [FORMAT_VERSION] {
        return Err(tampered());
    }
    let [kdf_byte] = array_at::<1>(file, OFF_KDF_ID)?;
    let kdf_id = KdfId::from_byte(kdf_byte).map_err(|_| tampered())?;
    if array_at::<2>(file, OFF_RESERVED)? != [0, 0] {
        return Err(tampered());
    }
    let salt = array_at::<16>(file, OFF_SALT)?;
    let ek = MlKem1024EncapsulationKey(array_at::<ML_KEM_1024_EK_LEN>(file, OFF_EK)?);
    let generation = u64::from_be_bytes(array_at::<8>(file, OFF_GENERATION)?);
    let body_ct_len = u32::from_be_bytes(array_at::<4>(file, OFF_BODY_CT_LEN)?);
    let expected = file.len() - HEADER_LEN;
    if usize::try_from(body_ct_len).ok() != Some(expected) {
        return Err(tampered());
    }
    // FIPS 203 §7.2 modulus check on the public ek.
    validate_ek(&ek)?;
    Ok(VaultHeader {
        kdf_id,
        salt,
        ek,
        generation,
    })
}

/// Deterministic RNG used only to drive `ml_kem_1024_encapsulate`'s ek
/// validation; its output is discarded.
struct ZeroRng;

impl rand_core::TryRng for ZeroRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(0)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(0)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        dst.fill(0);
        Ok(())
    }
}

impl rand_core::TryCryptoRng for ZeroRng {}

fn validate_ek(ek: &MlKem1024EncapsulationKey) -> PvResult<()> {
    ml_kem_1024_encapsulate(ek, &mut ZeroRng)
        .map(|_| ())
        .map_err(|_| tampered())
}

/// `DEK = blake3::derive_key(CTX_BODY, ss || K_pwbody || blake3(file[0..6376]))`.
pub fn derive_dek(
    ss: &[u8; 32],
    k_pwbody: &[u8; 32],
    file_prefix_6376: &[u8],
) -> Zeroizing<[u8; 32]> {
    let mut input = Zeroizing::new([0u8; 96]);
    let prefix_hash = blake3::hash(file_prefix_6376);
    for (dst, src) in input.iter_mut().zip(
        ss.iter()
            .chain(k_pwbody.iter())
            .chain(prefix_hash.as_bytes()),
    ) {
        *dst = *src;
    }
    Zeroizing::new(blake3::derive_key(CTX_BODY, &*input))
}

/// Result of a successful unlock. `Debug` redacts key material and the body.
pub struct OpenedVault {
    pub header: VaultHeader,
    pub k_auth: Zeroizing<[u8; 32]>,
    pub k_pwbody: Zeroizing<[u8; 32]>,
    pub dk: MlKem1024DecapsulationKey,
    pub body_plain: Zeroizing<Vec<u8>>,
    pub stable_prefix: Vec<u8>,
    pub file_digest: [u8; 32],
}

impl fmt::Debug for OpenedVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedVault")
            .field("header", &self.header)
            .field("k_auth", &format_args!("<redacted>"))
            .field("k_pwbody", &format_args!("<redacted>"))
            .field("dk", &format_args!("<redacted>"))
            .field("body_plain", &format_args!("<redacted>"))
            .field("stable_prefix_len", &self.stable_prefix.len())
            .field("file_digest", &crate::hex_lower(&self.file_digest))
            .finish()
    }
}

/// Unlock steps 1–5 (except `client_mac` verification). Consumes `root`.
/// Any AEAD / dk / ek failure returns [`ErrorCode::WrongPasswordOrTampered`].
pub fn open_vault(file: &[u8], root: RootKey) -> PvResult<OpenedVault> {
    let header = parse_header(file)?;
    let DerivedKeys {
        k_auth,
        k_dkwrap,
        k_pwbody,
    } = derive_keys(&root);
    drop(root);

    let dk_nonce = array_at::<NONCE_LEN>(file, OFF_DK_NONCE)?;
    let dk_aad = slice_range(file, 0, OFF_DK_CT)?;
    let dk_ct = slice_range(file, OFF_DK_CT, OFF_GENERATION)?;
    let dk_plain = decrypt_aead(&k_dkwrap, &dk_nonce, dk_aad, dk_ct).map_err(|_| tampered())?;
    drop(k_dkwrap);
    if dk_plain.len() != ML_KEM_1024_DK_LEN {
        return Err(tampered());
    }
    let mut dk_bytes = Zeroizing::new([0u8; ML_KEM_1024_DK_LEN]);
    dk_bytes.copy_from_slice(&dk_plain);
    drop(dk_plain);
    let dk = MlKem1024DecapsulationKey::from_bytes(*dk_bytes);
    drop(dk_bytes);

    let derived_ek = dk.encapsulation_key().map_err(|_| tampered())?;
    if derived_ek.0 != header.ek.0 {
        return Err(tampered());
    }

    let kem_ct = MlKem1024Ciphertext(array_at::<ML_KEM_1024_CT_LEN>(file, OFF_KEM_CT)?);
    let ss = ml_kem_1024_decapsulate(&dk, &kem_ct).map_err(|_| tampered())?;
    let dek = derive_dek(
        ss.as_bytes(),
        &k_pwbody,
        slice_range(file, 0, OFF_BODY_NONCE)?,
    );
    drop(ss);

    let body_nonce = array_at::<NONCE_LEN>(file, OFF_BODY_NONCE)?;
    let body_aad = slice_range(file, 0, HEADER_LEN)?;
    let body_ct = slice_range(file, HEADER_LEN, file.len())?;
    let body_plain = decrypt_aead(&dek, &body_nonce, body_aad, body_ct).map_err(|_| tampered())?;

    let stable_prefix = slice_range(file, 0, STABLE_PREFIX_LEN)?.to_vec();
    Ok(OpenedVault {
        header,
        k_auth,
        k_pwbody,
        dk,
        body_plain,
        stable_prefix,
        file_digest: file_digest(file),
    })
}

fn random_nonce(rng: &mut (impl rand_core::TryCryptoRng + ?Sized)) -> PvResult<[u8; NONCE_LEN]> {
    let mut n = [0u8; NONCE_LEN];
    rng.try_fill_bytes(&mut n)
        .map_err(|e| PvError::new(ErrorCode::CryptoError, format!("RNG failure: {e}")))?;
    Ok(n)
}

/// Full seal (for `init` and `passwd` rewrap): derives keys from `root`,
/// wraps `dk_ct`, encapsulates `kem_ct`, seals `body_ct`.
#[allow(clippy::too_many_arguments)]
pub fn seal_full(
    root: &RootKey,
    kdf_id: KdfId,
    salt: &[u8; 16],
    ek: &MlKem1024EncapsulationKey,
    dk: &MlKem1024DecapsulationKey,
    generation: u64,
    body_plain: &[u8],
    rng: &mut (impl rand_core::TryCryptoRng + ?Sized),
) -> PvResult<Vec<u8>> {
    check_write_size(body_plain.len())?;
    let DerivedKeys {
        k_auth,
        k_dkwrap,
        k_pwbody,
    } = derive_keys(root);
    drop(k_auth);

    let mut prefix = Vec::with_capacity(STABLE_PREFIX_LEN);
    prefix.extend_from_slice(&MAGIC);
    prefix.push(FORMAT_VERSION);
    prefix.push(kdf_id.as_byte());
    prefix.extend_from_slice(&[0, 0]);
    prefix.extend_from_slice(salt);
    prefix.extend_from_slice(&ek.0);
    let dk_nonce = random_nonce(rng)?;
    prefix.extend_from_slice(&dk_nonce);
    let dk_ct = encrypt_aead(&k_dkwrap, &dk_nonce, &prefix, dk.as_bytes())?;
    drop(k_dkwrap);
    prefix.extend_from_slice(&dk_ct);
    if prefix.len() != STABLE_PREFIX_LEN {
        return Err(PvError::new(
            ErrorCode::CryptoError,
            "stable prefix length mismatch",
        ));
    }
    seal_write(&prefix, ek, &k_pwbody, generation, body_plain, rng)
}

/// Fast unlocked write (zero Argon2id): reuses `stable_prefix` (exactly 4800
/// bytes), encapsulates a fresh `kem_ct`, derives the DEK, seals `body_ct`.
pub fn seal_write(
    stable_prefix: &[u8],
    ek: &MlKem1024EncapsulationKey,
    k_pwbody: &[u8; 32],
    generation: u64,
    body_plain: &[u8],
    rng: &mut (impl rand_core::TryCryptoRng + ?Sized),
) -> PvResult<Vec<u8>> {
    check_write_size(body_plain.len())?;
    if stable_prefix.len() != STABLE_PREFIX_LEN
        || stable_prefix.get(OFF_EK..OFF_DK_NONCE) != Some(&ek.0[..])
    {
        return Err(PvError::new(
            ErrorCode::CryptoError,
            "stable prefix does not match encapsulation key",
        ));
    }
    let body_ct_len = u32::try_from(body_plain.len() + AEAD_TAG_LEN)
        .map_err(|_| PvError::new(ErrorCode::VaultFull, "vault body too large"))?;

    let mut out = Vec::with_capacity(HEADER_LEN + body_plain.len() + AEAD_TAG_LEN);
    out.extend_from_slice(stable_prefix);
    out.extend_from_slice(&generation.to_be_bytes());
    let (kem_ct, ss) = ml_kem_1024_encapsulate(ek, rng)?;
    out.extend_from_slice(&kem_ct.0);
    let dek = derive_dek(ss.as_bytes(), k_pwbody, &out);
    drop(ss);
    let body_nonce = random_nonce(rng)?;
    out.extend_from_slice(&body_nonce);
    out.extend_from_slice(&body_ct_len.to_be_bytes());
    let body_ct = encrypt_aead(&dek, &body_nonce, &out, body_plain)?;
    out.extend_from_slice(&body_ct);
    Ok(out)
}

/// Size preflight: `HEADER_LEN + body_plain_len + AEAD_TAG_LEN <= MAX_VAULT_FILE_LEN`.
pub fn check_write_size(body_plain_len: usize) -> PvResult<()> {
    match body_plain_len
        .checked_add(HEADER_LEN + AEAD_TAG_LEN)
        .filter(|&total| total <= MAX_VAULT_FILE_LEN)
    {
        Some(_) => Ok(()),
        None => Err(PvError::new(
            ErrorCode::VaultFull,
            format!("vault would exceed {MAX_VAULT_FILE_LEN} bytes"),
        )),
    }
}

/// Reads `vault.pv` (regular file, no symlinks, at most 16 MiB).
pub fn read_vault_file(path: &Path) -> PvResult<Zeroizing<Vec<u8>>> {
    fs_io::read_regular_bounded_opt(path, MAX_VAULT_FILE_LEN)?.ok_or_else(|| {
        PvError::new(
            ErrorCode::VaultNotFound,
            format!("no vault at {}", path.display()),
        )
    })
}

/// Full BLAKE3 digest of the vault file bytes.
pub fn file_digest(bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(bytes).as_bytes()
}

/// Fails with [`ErrorCode::VaultChangedOnDisk`] unless the on-disk file still
/// hashes to `last_vault_digest`.
pub fn check_disk_unchanged(path: &Path, last_vault_digest: &[u8; 32]) -> PvResult<()> {
    let changed = || {
        PvError::new(
            ErrorCode::VaultChangedOnDisk,
            "vault.pv changed on disk since it was unlocked",
        )
    };
    let bytes = read_vault_file(path).map_err(|_| changed())?;
    if macs_equal(&file_digest(&bytes), last_vault_digest) {
        Ok(())
    } else {
        Err(changed())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::store::VaultBody;
    use pentimento_core::crypto::pqc::ml_kem_1024_keygen;

    const PW: &str = "correct horse battery staple";

    fn rng() -> getrandom::SysRng {
        getrandom::SysRng
    }

    struct Fixture {
        root: RootKey,
        salt: [u8; 16],
        ek: MlKem1024EncapsulationKey,
        dk: MlKem1024DecapsulationKey,
    }

    fn fixture(pw: &str) -> Fixture {
        let salt = [7u8; 16];
        let root = derive_root(pw, &salt, KdfId::FastTest).unwrap();
        let (ek, dk) = ml_kem_1024_keygen(&mut rng()).unwrap();
        Fixture { root, salt, ek, dk }
    }

    fn seal(fx: &Fixture, generation: u64, body: &[u8]) -> Vec<u8> {
        seal_full(
            &fx.root,
            KdfId::FastTest,
            &fx.salt,
            &fx.ek,
            &fx.dk,
            generation,
            body,
            &mut rng(),
        )
        .unwrap()
    }

    fn root_copy(fx: &Fixture) -> RootKey {
        RootKey::from_bytes(*fx.root.as_bytes())
    }

    fn sample_body(weak: bool) -> Zeroizing<Vec<u8>> {
        VaultBody::new([1u8; 32], [2u8; 32], weak, 1_800_000_000).encode()
    }

    #[test]
    fn seal_open_round_trip() {
        let fx = fixture(PW);
        let body = sample_body(false);
        let file = seal(&fx, 1, &body);
        assert_eq!(file.len(), HEADER_LEN + body.len() + AEAD_TAG_LEN);
        let opened = open_vault(&file, root_copy(&fx)).unwrap();
        assert_eq!(&*opened.body_plain, &*body);
        assert_eq!(opened.header.generation, 1);
        assert_eq!(opened.header.kdf_id, KdfId::FastTest);
        assert_eq!(opened.header.salt, fx.salt);
        assert_eq!(opened.header.ek, fx.ek);
        assert_eq!(opened.dk.as_bytes(), fx.dk.as_bytes());
        assert_eq!(opened.stable_prefix.as_slice(), &file[..STABLE_PREFIX_LEN]);
        assert_eq!(opened.file_digest, file_digest(&file));
        let keys = derive_keys(&fx.root);
        assert_eq!(*opened.k_auth, *keys.k_auth);
        assert_eq!(*opened.k_pwbody, *keys.k_pwbody);
        // Debug output is redacted.
        let dbg = format!("{opened:?} {:?} {keys:?}", fx.root);
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains(&crate::hex_lower(&keys.k_auth[..4])));
        // Distinct subkeys.
        assert_ne!(*keys.k_auth, *keys.k_dkwrap);
        assert_ne!(*keys.k_auth, *keys.k_pwbody);
        assert_ne!(*keys.k_dkwrap, *keys.k_pwbody);
        // kdf names round trip.
        for k in [KdfId::Vault, KdfId::Paranoid, KdfId::FastTest] {
            assert_eq!(KdfId::parse_name(k.name()).unwrap(), k);
            assert_eq!(KdfId::from_byte(k.as_byte()).unwrap(), k);
        }
        assert!(KdfId::parse_name("bogus").is_err());
        assert!(KdfId::from_byte(0x00).is_err());
    }

    #[test]
    fn client_and_server_mac_verify() {
        let fx = fixture(PW);
        let keys = derive_keys(&fx.root);
        let ns = [3u8; 32];
        let nc = [4u8; 32];
        let cm = client_mac(&keys.k_auth, &ns, &nc);
        let sm = server_mac(&keys.k_auth, &ns, &nc);
        assert_ne!(cm, sm);
        assert!(macs_equal(&cm, &client_mac(&keys.k_auth, &ns, &nc)));
        assert!(macs_equal(&sm, &server_mac(&keys.k_auth, &ns, &nc)));
        let mut expected = blake3::Hasher::new_keyed(&keys.k_auth);
        expected.update(b"PNAVAUTH-C\x01");
        expected.update(&ns);
        expected.update(&nc);
        assert_eq!(cm, *expected.finalize().as_bytes());
        let wrong = [9u8; 32];
        assert!(!macs_equal(&cm, &client_mac(&wrong, &ns, &nc)));
        assert!(!macs_equal(&sm, &server_mac(&wrong, &ns, &nc)));
        assert!(!macs_equal(&cm, &client_mac(&keys.k_auth, &nc, &ns)));
    }

    #[test]
    fn wrong_password_is_wrong_password_or_tampered() {
        let fx = fixture(PW);
        let file = seal(&fx, 1, &sample_body(false));
        let bad = derive_root("wrong password entirely", &fx.salt, KdfId::FastTest).unwrap();
        let err = open_vault(&file, bad).unwrap_err();
        assert_eq!(err.code, ErrorCode::WrongPasswordOrTampered);
    }

    #[test]
    fn byte_flip_in_every_region_fails() {
        let fx = fixture(PW);
        let file = seal(&fx, 1, &sample_body(false));
        let regions = [
            ("magic", 0),
            ("version", 4),
            ("kdf", OFF_KDF_ID),
            ("reserved", OFF_RESERVED + 1),
            ("salt", OFF_SALT + 3),
            ("ek", OFF_EK + 100),
            ("dk_nonce", OFF_DK_NONCE + 5),
            ("dk_ct", OFF_DK_CT + 1000),
            ("dk_tag", OFF_GENERATION - 1),
            ("generation", OFF_GENERATION + 7),
            ("kem_ct", OFF_KEM_CT + 50),
            ("body_nonce", OFF_BODY_NONCE + 2),
            ("body_ct_len", OFF_BODY_CT_LEN + 3),
            ("body_ct", HEADER_LEN + 1),
            ("body_tag", file.len() - 1),
        ];
        for (name, off) in regions {
            for mask in [0x01u8, 0x80, 0xff] {
                let mut f = file.clone();
                f[off] ^= mask;
                assert!(
                    open_vault(&f, root_copy(&fx)).is_err(),
                    "flip in {name} (mask {mask:#x}) not detected"
                );
            }
        }
        // Truncation / extension never panic.
        for len in [0, 1, 4, OFF_EK, HEADER_LEN, HEADER_LEN + 15, file.len() - 1] {
            assert!(open_vault(&file[..len], root_copy(&fx)).is_err());
        }
        let mut longer = file.clone();
        longer.push(0);
        assert!(open_vault(&longer, root_copy(&fx)).is_err());
        // Untouched file still opens.
        assert!(open_vault(&file, root_copy(&fx)).is_ok());
    }

    #[test]
    fn swapped_ek_fails_full_equality() {
        let fx = fixture(PW);
        let (ek2, _dk2) = ml_kem_1024_keygen(&mut rng()).unwrap();
        let file = seal_full(
            &fx.root,
            KdfId::FastTest,
            &fx.salt,
            &ek2,
            &fx.dk,
            1,
            &sample_body(false),
            &mut rng(),
        )
        .unwrap();
        let err = open_vault(&file, root_copy(&fx)).unwrap_err();
        assert_eq!(err.code, ErrorCode::WrongPasswordOrTampered);
    }

    #[test]
    fn generation_increments_per_write() {
        let fx = fixture(PW);
        let body = sample_body(false);
        let mut file = seal(&fx, 1, &body);
        for expected in 1..=4u64 {
            let opened = open_vault(&file, root_copy(&fx)).unwrap();
            assert_eq!(opened.header.generation, expected);
            file = seal_write(
                &opened.stable_prefix,
                &opened.header.ek,
                &opened.k_pwbody,
                opened.header.generation + 1,
                &opened.body_plain,
                &mut rng(),
            )
            .unwrap();
            // Stable prefix preserved verbatim; generation field updated.
            assert_eq!(&file[..STABLE_PREFIX_LEN], opened.stable_prefix.as_slice());
            assert_eq!(parse_header(&file).unwrap().generation, expected + 1);
        }
        // seal_write rejects a prefix of the wrong length or with a foreign ek.
        let opened = open_vault(&file, root_copy(&fx)).unwrap();
        assert!(seal_write(
            &opened.stable_prefix[1..],
            &opened.header.ek,
            &opened.k_pwbody,
            9,
            &body,
            &mut rng()
        )
        .is_err());
        let (ek2, _) = ml_kem_1024_keygen(&mut rng()).unwrap();
        assert!(seal_write(
            &opened.stable_prefix,
            &ek2,
            &opened.k_pwbody,
            9,
            &body,
            &mut rng()
        )
        .is_err());
    }

    #[test]
    fn same_generation_disk_swap_detected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.pv");
        let fx = fixture(PW);
        let a = seal(&fx, 5, &sample_body(false));
        let b = seal(&fx, 5, &sample_body(true));
        assert_ne!(a, b);
        assert_eq!(parse_header(&a).unwrap().generation, 5);
        assert_eq!(parse_header(&b).unwrap().generation, 5);
        fs_io::write_atomic(&path, &a, 0o600, true).unwrap();
        let digest = file_digest(&read_vault_file(&path).unwrap());
        check_disk_unchanged(&path, &digest).unwrap();
        fs_io::write_atomic(&path, &b, 0o600, true).unwrap();
        let err = check_disk_unchanged(&path, &digest).unwrap_err();
        assert_eq!(err.code, ErrorCode::VaultChangedOnDisk);
        // A missing file also counts as changed.
        std::fs::remove_file(&path).unwrap();
        let err = check_disk_unchanged(&path, &digest).unwrap_err();
        assert_eq!(err.code, ErrorCode::VaultChangedOnDisk);
        assert_eq!(
            read_vault_file(&path).unwrap_err().code,
            ErrorCode::VaultNotFound
        );
    }

    #[test]
    fn vault_full_preflight_boundary() {
        let max_body = MAX_VAULT_FILE_LEN - HEADER_LEN - AEAD_TAG_LEN;
        check_write_size(max_body).unwrap();
        assert_eq!(
            check_write_size(max_body + 1).unwrap_err().code,
            ErrorCode::VaultFull
        );
        assert_eq!(
            check_write_size(usize::MAX).unwrap_err().code,
            ErrorCode::VaultFull
        );

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.pv");
        let fx = fixture(PW);
        let file = seal(&fx, 1, &sample_body(false));
        fs_io::write_atomic(&path, &file, 0o600, false).unwrap();
        let digest = file_digest(&file);
        let opened = open_vault(&file, root_copy(&fx)).unwrap();

        // Exact maximum-size body seals to exactly 16 MiB and parses.
        let big = vec![0xA5u8; max_body];
        let max_file = seal_write(
            &opened.stable_prefix,
            &opened.header.ek,
            &opened.k_pwbody,
            2,
            &big,
            &mut rng(),
        )
        .unwrap();
        assert_eq!(max_file.len(), MAX_VAULT_FILE_LEN);
        parse_header(&max_file).unwrap();

        // One byte over → VaultFull from both seal paths; disk untouched.
        let over = vec![0xA5u8; max_body + 1];
        let err = seal_write(
            &opened.stable_prefix,
            &opened.header.ek,
            &opened.k_pwbody,
            2,
            &over,
            &mut rng(),
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::VaultFull);
        let err = seal_full(
            &fx.root,
            KdfId::FastTest,
            &fx.salt,
            &fx.ek,
            &fx.dk,
            2,
            &over,
            &mut rng(),
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::VaultFull);
        check_disk_unchanged(&path, &digest).unwrap();
        assert_eq!(file_digest(&read_vault_file(&path).unwrap()), digest);
    }

    #[test]
    fn passwd_rewrap_changes_salt_kdf_and_clears_weak_flag() {
        let fx = fixture("weakpw");
        let file = seal(&fx, 3, &sample_body(true));
        let opened = open_vault(&file, root_copy(&fx)).unwrap();
        let mut body = VaultBody::decode(&opened.body_plain).unwrap();
        assert!(body.weak_password());

        // Rewrap under a new password, salt and kdf (Vault id; root derived
        // with FastTest parameters to keep the test fast — format only
        // records the id).
        let new_salt = [42u8; 16];
        let new_root = derive_root(PW, &new_salt, KdfId::FastTest).unwrap();
        body.set_weak_password(false);
        let rewrapped = seal_full(
            &new_root,
            KdfId::Vault,
            &new_salt,
            &opened.header.ek,
            &opened.dk,
            opened.header.generation + 1,
            &body.encode(),
            &mut rng(),
        )
        .unwrap();

        let hdr = parse_header(&rewrapped).unwrap();
        assert_eq!(hdr.salt, new_salt);
        assert_eq!(hdr.kdf_id, KdfId::Vault);
        assert_ne!(hdr.salt, opened.header.salt);
        assert_ne!(hdr.kdf_id, opened.header.kdf_id);
        assert_eq!(hdr.generation, 4);

        // Old root fails, new root opens.
        assert_eq!(
            open_vault(&rewrapped, root_copy(&fx)).unwrap_err().code,
            ErrorCode::WrongPasswordOrTampered
        );
        let reopened = open_vault(&rewrapped, RootKey::from_bytes(*new_root.as_bytes())).unwrap();
        let body2 = VaultBody::decode(&reopened.body_plain).unwrap();
        assert!(!body2.weak_password());
        let new_keys = derive_keys(&new_root);
        assert_eq!(*reopened.k_auth, *new_keys.k_auth);
        assert_ne!(*reopened.k_auth, *opened.k_auth);
        assert_ne!(*reopened.k_pwbody, *opened.k_pwbody);
        assert_eq!(reopened.dk.as_bytes(), opened.dk.as_bytes());
    }

    #[test]
    fn rejects_file_over_16_mib_before_parse() {
        // A structurally valid-looking header followed by > 16 MiB is rejected
        // by parse_header on length alone.
        let fx = fixture(PW);
        let mut file = seal(&fx, 1, &sample_body(false));
        file.resize(MAX_VAULT_FILE_LEN + 1, 0);
        assert!(parse_header(&file).is_err());
        assert!(open_vault(&file, root_copy(&fx)).is_err());

        // On disk, the bounded reader refuses before any parse.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.pv");
        std::fs::write(&path, &file).unwrap();
        let err = read_vault_file(&path).unwrap_err();
        assert_ne!(err.code, ErrorCode::VaultNotFound);
        assert!(read_vault_file(&path).is_err());
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore)]
    fn unlocked_write_under_10ms() {
        let fx = fixture(PW);
        let mut body = VaultBody::new([1u8; 32], [2u8; 32], false, 1_800_000_000);
        for i in 0..64 {
            body.secret_set(&format!("secret-{i:02}"), &[b'x'; 64], 1_800_000_000)
                .unwrap();
        }
        let plain = body.encode();
        let file = seal(&fx, 1, &plain);
        let opened = open_vault(&file, root_copy(&fx)).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.pv");
        fs_io::write_atomic(&path, &file, 0o600, false).unwrap();

        let mut best = std::time::Duration::MAX;
        for gen in 2..7u64 {
            let start = std::time::Instant::now();
            let out = seal_write(
                &opened.stable_prefix,
                &opened.header.ek,
                &opened.k_pwbody,
                gen,
                &opened.body_plain,
                &mut rng(),
            )
            .unwrap();
            fs_io::write_atomic(&path, &out, 0o600, true).unwrap();
            best = best.min(start.elapsed());
        }
        assert!(
            best < std::time::Duration::from_millis(10),
            "unlocked write took {best:?}"
        );
    }
}
