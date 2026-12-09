//! `v2` Password, Plausible-Deniability, and ML-KEM-1024 Drop Containers, plus
//! unified `v1`+`v2` password open and strict verification APIs.
//!
//! Wire layout (Spec §4.2.5 – §4.2.8):
//! - **Password / Deniable Bootstrap (40 bytes / 320 bits across 107 deterministic eligible pixels; slot 320 untouched):**
//!   Reuses `v1`'s exact `bootstrap_slots(width, height, P_u64)` (`salt (16 B) || nonce (24 B)`).
//! - **Disjoint equal-half pixel pools (`P_u64 >= 363`, `R = P_u64 - 107 >= 256`):**
//!   Partitioned in `O(1)` memory via a 6-round SipHash-2-4 cycle-walking unbalanced Feistel
//!   bijection keyed by `blake3::derive_key("pentimento.v2.drop.pool-partition", &bootstrap)`:
//!   - `Pool 0` (Primary / Decoy, `R0 = ceil(R / 2)`): even Feistel inputs `2 * u`.
//!   - `Pool 1` (Hidden / Real, `R1 = floor(R / 2)`): odd Feistel inputs `2 * v + 1`.
//! - **Per-layer Stage A + Stage B framing (`layer_tag = 0x00` Primary, `0x01` Hidden):**
//!   - Stage A (32 B = 256 bits, first 86 keyed pixels; G & B of draw 85 start Stage B):
//!     XChaCha20-Poly1305(`k_hdr`, `nonce`, AAD = `bootstrap(40) || w(4) || h(4) || P(8) || layer_tag(1)`).
//!   - Stage B (`body_len + 16` B):
//!     XChaCha20-Poly1305(`k_body`, `nonce`, AAD = `stage_a_aad(57) || stage_a_ct(32)`).
//! - **Deniability hardening:** Single-layer `seal_drop_password` embeds `48 + chaff_body_len`
//!   CSPRNG bytes into `Pool 1` using an ephemeral `chaff_stego_key` and `PixelShuffle` + ±1 LSB
//!   matching, with `chaff_body_len` uniformly sampled in `0..=deniable_chaff_max_body_bytes(P)`.
//! - **ML-KEM-1024 Drop (`#[cfg(feature = "pq-kem")]`, `P_u64 >= 5184`):**
//!   Recipient-keyed 1896-byte bootstrap (`kemeleon_ct(1872) || nonce(24)` across 5056 exact pixels),
//!   key-committing KDF (`ss || H(ek) || H(ct) || nonce`), Stage A AAD binding `blake3(&kem_bootstrap)`,
//!   and contiguous `Stage A || Stage B` over `P - 5056` remaining pixels.

use core::fmt;
use std::io::{Read, Write};

use flate2::{bufread::DeflateDecoder, write::DeflateEncoder, Compression};
use rand_core::TryCryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::container::format::{
    finish_v1_open, reconstruct_shamir_shares_indexed, try_v1_stage_a,
    validate_partial_shares_indexed, KdfDecodeMode, MultiImageError, PartialShareInfo,
    CONTAINER_MAGIC, CONTAINER_VERSION, MAX_UNCOMPRESSED_LEN,
};
use crate::container::payload::{
    max_raw_secret_bytes, Payload, PAYLOAD_KIND_FILE, PAYLOAD_KIND_TEXT, PAYLOAD_KIND_WALLET,
};
#[cfg(feature = "pq-kem")]
use crate::crypto::pqc::{
    ml_kem_1024_decapsulate, ml_kem_1024_decode_uniform, ml_kem_1024_encapsulate_uniform,
    validate_ml_kem_1024_ek, MlKem1024Ciphertext, MlKem1024DecapsulationKey,
    MlKem1024EncapsulationKey, MlKemSharedSecret, KEMELEON_CT_LEN,
};
use crate::crypto::symmetric::{
    decrypt_aead, derive_master_key, encrypt_aead, normalize_password_nfc, vault_keys_from_master,
    KdfProfile,
};
use crate::stego::image_io::{
    decode_vault_png, encode_cover_png, validate_cover_image, CoverImage,
};
use crate::stego::scatter::{
    bootstrap_slots, embed_lsb_match, extract_lsb, feistel_permute, feistel_round_keys,
    map_remaining_slice, usable_body_bytes, ChaCha20WordStream, EligibleIndexMap, PixelShuffle,
    BOOTSTRAP_BYTES, BOOTSTRAP_PIXELS, MIN_ELIGIBLE_PIXELS,
};
use crate::wallet::{entropy_to_mnemonic, WordCount};
use crate::{CoreError, CoreResult};

/// `v2` drop container format version.
pub const DROP_VERSION: u8 = 2;

/// Cipher suite identifier for `v2` password / plausible-deniability drops.
pub const SUITE_V2_PASSWORD: u8 = 0x02;

/// Cipher suite identifier for `v2` post-quantum ML-KEM-1024 public-key drops.
#[cfg(feature = "pq-kem")]
pub const SUITE_V2_ML_KEM: u8 = 0x03;

/// Minimum eligible pixels required for a `v2` password or deniable drop (`107 + 256`).
pub const MIN_DROP_PASSWORD_PIXELS: u64 = 363;

/// Byte length of the `v2` ML-KEM-1024 bootstrap (`kemeleon_ct (1872 B) || nonce (24 B)`).
#[cfg(feature = "pq-kem")]
pub const KEM_BOOTSTRAP_BYTES: usize = KEMELEON_CT_LEN + 24;

/// Exact number of eligible pixels consumed by the `v2` ML-KEM-1024 bootstrap (`1896 * 8 / 3 = 5056`).
#[cfg(feature = "pq-kem")]
pub const KEM_BOOTSTRAP_PIXELS: usize = 5056;

/// Minimum eligible pixels required for a `v2` ML-KEM-1024 drop (`5056 + 128`).
#[cfg(feature = "pq-kem")]
pub const MIN_DROP_KEM_PIXELS: u64 = 5184;

/// Hard upper cap (64 KiB) on Pool 1 chaff Stage B body length for single-layer drops.
pub const MAX_CHAFF_BODY_BYTES: u64 = 65_536;

/// Stage A header plaintext byte length.
const STAGE_A_PLAINTEXT_LEN: usize = 16;

/// Stage A header ciphertext + Poly1305 tag byte length.
const STAGE_A_CIPHERTEXT_LEN: usize = 32;

/// Stage A header bit count (`32 * 8 = 256`).
const STAGE_A_BITS: usize = STAGE_A_CIPHERTEXT_LEN * 8;

/// Number of keyed pixels drawn to recover Stage A (`ceil(256 / 3) = 86`; 258 slots).
const STAGE_A_PIXELS: usize = 86;

/// XChaCha20-Poly1305 authentication tag length in bytes.
const AEAD_TAG_LEN: usize = 16;

/// Fixed per-layer Stage A (32 B) + Stage B Poly1305 tag (16 B) overhead in bytes.
const FIXED_LAYER_OVERHEAD_BYTES: u64 = 48;

/// Fixed per-layer Stage A + Stage B tag overhead in bits (`48 * 8 = 384`).
const FIXED_LAYER_OVERHEAD_BITS: u64 = FIXED_LAYER_OVERHEAD_BYTES * 8;

/// Password-mode Stage A AAD length: `bootstrap(40) || w(4) || h(4) || P_u64(8) || layer_tag(1)`.
const PW_STAGE_A_AAD_LEN: usize = 57;

/// Password-mode Stage B AAD length: `stage_a_aad(57) || stage_a_ct(32)`.
const PW_STAGE_B_AAD_LEN: usize = 89;

/// Authenticated layer tag for `Pool 0` (Primary / Decoy).
const LAYER_TAG_PRIMARY: u8 = 0x00;

/// Authenticated layer tag for `Pool 1` (Hidden / Real).
const LAYER_TAG_HIDDEN: u8 = 0x01;

/// Stage A `flags` bit 0: Stage B body is compressed with raw RFC 1951 DEFLATE (level 6).
const FLAG_COMPRESSED_DEFLATE: u8 = 0x01;

/// Domain-separation context for deriving the Feistel pool-partition key from `bootstrap`.
const CTX_POOL_PARTITION: &str = "pentimento.v2.drop.pool-partition";

/// Domain-separation contexts for `v2` password drop Primary (`Pool 0`) subkeys.
const CTX_PRIMARY_STEGO: &str = "pentimento.v2.drop.primary.stego";
const CTX_PRIMARY_HDR: &str = "pentimento.v2.drop.primary.header-aead";
const CTX_PRIMARY_BODY: &str = "pentimento.v2.drop.primary.body-aead";

/// Domain-separation contexts for `v2` password drop Hidden (`Pool 1`) subkeys.
const CTX_HIDDEN_STEGO: &str = "pentimento.v2.drop.hidden.stego";
const CTX_HIDDEN_HDR: &str = "pentimento.v2.drop.hidden.header-aead";
const CTX_HIDDEN_BODY: &str = "pentimento.v2.drop.hidden.body-aead";

/// Bit length of the `v2` ML-KEM-1024 bootstrap (`1896 * 8 = 15,168` bits across 5,056 exact pixels).
#[cfg(feature = "pq-kem")]
const KEM_BOOTSTRAP_BITS: u64 = (KEM_BOOTSTRAP_BYTES as u64) * 8;

/// ML-KEM Stage A AAD length: `blake3::hash(&kem_bootstrap_1896)(32) || w(4) || h(4) || P_u64(8)`.
#[cfg(feature = "pq-kem")]
const KEM_STAGE_A_AAD_LEN: usize = 48;

/// ML-KEM Stage B AAD length: `stage_a_aad(48) || stage_a_ct(32)`.
#[cfg(feature = "pq-kem")]
const KEM_STAGE_B_AAD_LEN: usize = 80;

/// Domain-separation contexts for `v2` ML-KEM-1024 bootstrap and subkey derivation.
#[cfg(feature = "pq-kem")]
const CTX_KEM_BOOTSTRAP_POS: &str = "pentimento.v2.kem.bootstrap-pos";
#[cfg(feature = "pq-kem")]
const CTX_KEM_STEGO: &str = "pentimento.v2.kem.stego";
#[cfg(feature = "pq-kem")]
const CTX_KEM_HDR: &str = "pentimento.v2.kem.header-aead";
#[cfg(feature = "pq-kem")]
const CTX_KEM_BODY: &str = "pentimento.v2.kem.body-aead";

/// Exact capacity metrics for a `v2` password or plausible-deniability drop cover image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordDropCapacity {
    /// Exact usable Stage B body bytes in `Pool 0` (primary / decoy layer).
    pub primary_usable_bytes: u64,
    /// Exact usable Stage B body bytes in `Pool 1` (hidden / real layer).
    pub hidden_usable_bytes: u64,
    /// Maximum uncompressed raw `SecretText` bytes fitting in `Pool 0`.
    pub primary_max_text_bytes: u64,
    /// Maximum uncompressed raw `File` bytes fitting in `Pool 0`.
    pub primary_max_file_bytes: u64,
    /// Maximum uncompressed raw `SecretText` bytes fitting in `Pool 1`.
    pub hidden_max_text_bytes: u64,
    /// Maximum uncompressed raw `File` bytes fitting in `Pool 1`.
    pub hidden_max_file_bytes: u64,
    /// Deniable-safe hidden Stage B body limit (`min(hidden_usable_bytes, 5% of Pool 1, 64 KiB)`).
    pub chaff_max_body_bytes: u64,
}

impl PasswordDropCapacity {
    /// Compute `v2` password drop capacity metrics for `eligible_pixels`, or `None` if unsupported.
    #[must_use]
    pub fn from_eligible_pixels(eligible_pixels: u64) -> Option<Self> {
        let primary_usable_bytes = usable_drop_primary_bytes(eligible_pixels)?;
        let hidden_usable_bytes = usable_drop_hidden_bytes(eligible_pixels)?;
        let chaff_max_body_bytes = deniable_chaff_max_body_bytes(eligible_pixels)?;
        Some(Self {
            primary_usable_bytes,
            hidden_usable_bytes,
            primary_max_text_bytes: max_raw_secret_bytes(
                primary_usable_bytes,
                PAYLOAD_KIND_TEXT,
                false,
            ),
            primary_max_file_bytes: max_raw_secret_bytes(
                primary_usable_bytes,
                PAYLOAD_KIND_FILE,
                false,
            ),
            hidden_max_text_bytes: max_raw_secret_bytes(
                hidden_usable_bytes,
                PAYLOAD_KIND_TEXT,
                false,
            ),
            hidden_max_file_bytes: max_raw_secret_bytes(
                hidden_usable_bytes,
                PAYLOAD_KIND_FILE,
                false,
            ),
            chaff_max_body_bytes,
        })
    }
}

/// Exact capacity metrics for a `v2` ML-KEM-1024 public-key drop cover image.
#[cfg(feature = "pq-kem")]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct KemDropCapacity {
    /// Exact usable Stage B body bytes (excluding the 5,056-pixel bootstrap and 48 B Stage A+tag).
    pub usable_body_bytes: u64,
    /// Maximum uncompressed raw `SecretText` bytes fitting in this cover.
    pub max_text_bytes: u64,
    /// Maximum uncompressed raw `File` bytes fitting in this cover.
    pub max_file_bytes: u64,
    /// Baseline fill rate contributed by the 15,168-bit ML-KEM bootstrap (`15_168 / (3 * P)`).
    pub baseline_fill_rate: f64,
}

#[cfg(feature = "pq-kem")]
impl KemDropCapacity {
    /// Compute `v2` ML-KEM-1024 drop capacity metrics for `eligible_pixels`, or `None` if unsupported.
    #[must_use]
    pub fn from_eligible_pixels(eligible_pixels: u64) -> Option<Self> {
        let usable_body_bytes = usable_kem_body_bytes(eligible_pixels)?;
        let total_slots = eligible_pixels.checked_mul(3)?;
        Some(Self {
            usable_body_bytes,
            max_text_bytes: max_raw_secret_bytes(usable_body_bytes, PAYLOAD_KIND_TEXT, false),
            max_file_bytes: max_raw_secret_bytes(usable_body_bytes, PAYLOAD_KIND_FILE, false),
            baseline_fill_rate: (KEM_BOOTSTRAP_BITS as f64) / (total_slots as f64),
        })
    }
}

/// Complete `v2` drop capacity report for a decoded cover image.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DropCapacityInfo {
    /// Cover image width in pixels.
    pub width: u32,
    /// Cover image height in pixels.
    pub height: u32,
    /// Count of eligible (`RGB8` or `RGBA8` with `alpha != 0`) pixels.
    pub eligible_pixels: u64,
    /// `v2` password / deniable drop capacity (`None` when `eligible_pixels < 363`).
    pub password_v2: Option<PasswordDropCapacity>,
    /// `v2` ML-KEM-1024 drop capacity (`None` when `eligible_pixels < 5184`).
    #[cfg(feature = "pq-kem")]
    pub kem_v2: Option<KemDropCapacity>,
}

/// Inspect exact `v2` drop capacities for any valid decoded [`CoverImage`].
pub fn inspect_drop_capacity(cover: &CoverImage) -> CoreResult<DropCapacityInfo> {
    validate_cover_image(cover)?;
    let index_map = EligibleIndexMap::from_cover(cover);
    let eligible_pixels = index_map.eligible_count();
    Ok(DropCapacityInfo {
        width: cover.width,
        height: cover.height,
        eligible_pixels,
        password_v2: PasswordDropCapacity::from_eligible_pixels(eligible_pixels),
        #[cfg(feature = "pq-kem")]
        kem_v2: KemDropCapacity::from_eligible_pixels(eligible_pixels),
    })
}

/// Result of opening one or more password-protected containers (`v2` drop, `v1` single vault,
/// or `v1` M-of-N Shamir vault) via [`open_password_container`].
#[derive(Debug, PartialEq, Eq)]
pub enum OpenedContainer {
    /// Authenticated `v2` password or plausible-deniability drop (layer identity is never disclosed).
    DropV2 {
        /// Decrypted inner payload (`SecretText` or `File`).
        payload: Payload,
        /// Argon2id KDF profile committed by Stage A authentication.
        kdf_profile: KdfProfile,
    },
    /// Authenticated `v1` single-image vault or reconstructed M-of-N Shamir vault.
    VaultV1 {
        /// Decrypted inner payload (`Bip39Wallet`, `SecretText`, or `File`).
        payload: Payload,
        /// Argon2id KDF profile committed by the first decoded image.
        kdf_profile: KdfProfile,
        /// Number of valid authenticated Shamir shares used (`0` for a single-image vault).
        valid_share_count: usize,
        /// Shamir split metadata (`None` for a single-image vault).
        share_meta: Option<PartialShareInfo>,
        /// Zero-based indices and errors of any bad extra images skipped during Shamir recovery.
        skipped_images: Vec<(usize, CoreError)>,
    },
}

/// Non-secret verification metadata returned by [`verify_password_container`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifiedContainer {
    /// Full container verification succeeded (`v2` drop, `v1` single vault, or `k >= M` Shamir shares).
    Full {
        /// Container format version (`1` for `v1` vault, `2` for `v2` drop).
        format_version: u8,
        /// Inner payload kind tag (`1` = wallet, `2` = text, `3` = file).
        payload_kind: u8,
        /// Optional non-empty human-readable label (`Bip39Wallet` or `SecretText`).
        label: Option<String>,
        /// Sanitized basename for `File` payloads (`None` for wallet/text).
        filename: Option<String>,
        /// Validated BIP-39 mnemonic word count for `v1` `Bip39Wallet` payloads (`None` otherwise).
        word_count: Option<usize>,
        /// Argon2id KDF profile committed by the first verified image.
        kdf_profile: KdfProfile,
        /// Shamir split metadata (`None` for single-image containers).
        share_meta: Option<PartialShareInfo>,
        /// Number of valid Shamir shares verified (`0` for single-image containers).
        valid_share_count: usize,
    },
    /// Partial Shamir share verification succeeded (`1 <= k < M` shares).
    PartialShares {
        /// Verified per-share non-secret metadata in input order.
        shares: Vec<PartialShareInfo>,
        /// Argon2id KDF profile committed by the first verified share.
        kdf_profile: KdfProfile,
    },
}

/// Summary metrics reported after sealing a `v2` drop cover image.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DropSealReport {
    /// Combined cover fill rate (`used_total_slots / (3 * eligible_pixels)`).
    pub fill_rate: f64,
    /// Primary (`Pool 0`) fill rate for password/deniable drops (`None` for ML-KEM drops).
    pub primary_pool_fill_rate: Option<f64>,
    /// Hidden (`Pool 1`) fill rate for password/deniable drops (chaff for single-layer, real
    /// payload for deniable; `None` for ML-KEM drops).
    pub hidden_pool_fill_rate: Option<f64>,
    /// For deniable drops, `Some(body_len_real <= deniable_chaff_max_body_bytes(P))`;
    /// `None` for single-layer password and ML-KEM drops.
    pub deniable_within_chaff_range: Option<bool>,
    /// Count of eligible pixels (`P_u64`) in the cover image.
    pub eligible_pixels: u64,
    /// Argon2id KDF profile used for password/deniable drops (`None` for ML-KEM drops).
    pub kdf_profile: Option<KdfProfile>,
    /// Whether outer Stage B DEFLATE compression was applied to the primary (or KEM) payload.
    pub compressed: bool,
    /// Whether outer Stage B DEFLATE compression was applied to the hidden payload
    /// (`Some(_)` for deniable drops; `None` for single-layer password and ML-KEM drops).
    pub hidden_compressed: Option<bool>,
}

/// Decoded single-image password container result distinguishing `v2` drops from `v1` vaults
/// without disclosing primary vs. hidden layer identity.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SingleDecoded {
    DropV2(Payload),
    VaultV1(Payload),
}

/// Domain-separated 256-bit symmetric subkeys for one `v2` drop layer (Primary or Hidden).
#[derive(Zeroize, ZeroizeOnDrop)]
struct DropLayerKeys {
    k_stego: [u8; 32],
    k_hdr: [u8; 32],
    k_body: [u8; 32],
}

impl DropLayerKeys {
    fn primary_from_master(ikm: &[u8; 32]) -> Self {
        Self {
            k_stego: blake3::derive_key(CTX_PRIMARY_STEGO, ikm),
            k_hdr: blake3::derive_key(CTX_PRIMARY_HDR, ikm),
            k_body: blake3::derive_key(CTX_PRIMARY_BODY, ikm),
        }
    }

    fn hidden_from_master(ikm: &[u8; 32]) -> Self {
        Self {
            k_stego: blake3::derive_key(CTX_HIDDEN_STEGO, ikm),
            k_hdr: blake3::derive_key(CTX_HIDDEN_HDR, ikm),
            k_body: blake3::derive_key(CTX_HIDDEN_BODY, ikm),
        }
    }

    #[cfg(feature = "pq-kem")]
    fn kem_from_shared(
        ss: &MlKemSharedSecret,
        ek: &MlKem1024EncapsulationKey,
        ct: &MlKem1024Ciphertext,
        nonce: &[u8; 24],
    ) -> Self {
        let ek_hash = blake3::hash(&ek.0);
        let ct_hash = blake3::hash(&ct.0);
        let mut kdf_input = Zeroizing::new([0u8; 120]);
        kdf_input[0..32].copy_from_slice(ss.as_bytes());
        kdf_input[32..64].copy_from_slice(ek_hash.as_bytes());
        kdf_input[64..96].copy_from_slice(ct_hash.as_bytes());
        kdf_input[96..120].copy_from_slice(nonce);
        Self {
            k_stego: blake3::derive_key(CTX_KEM_STEGO, &*kdf_input),
            k_hdr: blake3::derive_key(CTX_KEM_HDR, &*kdf_input),
            k_body: blake3::derive_key(CTX_KEM_BODY, &*kdf_input),
        }
    }
}

impl fmt::Debug for DropLayerKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DropLayerKeys")
            .field("k_stego", &"[REDACTED]")
            .field("k_hdr", &"[REDACTED]")
            .field("k_body", &"[REDACTED]")
            .finish()
    }
}

/// Pre-encoded and optionally DEFLATE-compressed Stage B payload ready for `v2` sealing.
struct PreparedDropBody {
    payload_kind: u8,
    flags: u8,
    body_len: u32,
    uncompressed_len: u32,
    body_bytes: Zeroizing<Vec<u8>>,
}

/// Decoded and validated `v2` Stage A header fields.
#[derive(Debug)]
struct DropStageAHeader {
    payload_kind: u8,
    flags: u8,
    body_len: u32,
    uncompressed_len: u32,
}

/// Authenticated Stage A state for a committed `v2` password drop layer.
struct V2PasswordStageACommitted {
    k_body: Zeroizing<[u8; 32]>,
    nonce: [u8; 24],
    stage_a_aad: [u8; PW_STAGE_A_AAD_LEN],
    layer_tag: u8,
    pool_size: u32,
    shuffle: PixelShuffle,
    stage_a_ct: [u8; STAGE_A_CIPHERTEXT_LEN],
    first_two_b_bits: [u8; 2],
    stage_a_pt: Zeroizing<Vec<u8>>,
}

/// Precomputed `v2` pool partitioning parameters for a decoded cover with `P >= 363`.
struct V2PoolContext {
    remaining_pixels: u32,
    r0: u32,
    r1: u32,
    round_keys: [(u64, u64); 6],
    usable_primary: u64,
    usable_hidden: u64,
}

/// Compute exact usable Stage B body bytes in `Pool 0` (primary / decoy) for `eligible_pixels`.
///
/// Returns `None` if `eligible_pixels < MIN_DROP_PASSWORD_PIXELS (363)` or if `R0 * 3` overflows `u64`.
#[must_use]
pub fn usable_drop_primary_bytes(eligible_pixels: u64) -> Option<u64> {
    if eligible_pixels < MIN_DROP_PASSWORD_PIXELS {
        return None;
    }
    let remaining = eligible_pixels - (BOOTSTRAP_PIXELS as u64);
    let r0 = remaining.div_ceil(2);
    let bits = r0.checked_mul(3)?;
    Some(bits / 8 - FIXED_LAYER_OVERHEAD_BYTES)
}

/// Compute exact usable Stage B body bytes in `Pool 1` (hidden / real) for `eligible_pixels`.
///
/// Returns `None` if `eligible_pixels < MIN_DROP_PASSWORD_PIXELS (363)` or if `R1 * 3` overflows `u64`.
#[must_use]
pub fn usable_drop_hidden_bytes(eligible_pixels: u64) -> Option<u64> {
    if eligible_pixels < MIN_DROP_PASSWORD_PIXELS {
        return None;
    }
    let remaining = eligible_pixels - (BOOTSTRAP_PIXELS as u64);
    let r1 = remaining / 2;
    let bits = r1.checked_mul(3)?;
    Some(bits / 8 - FIXED_LAYER_OVERHEAD_BYTES)
}

/// Compute the deniable-safe hidden Stage B body limit (`min(usable_hidden, 5% of Pool 1, 64 KiB)`).
///
/// Returns `None` whenever [`usable_drop_hidden_bytes`] returns `None`.
#[must_use]
pub fn deniable_chaff_max_body_bytes(eligible_pixels: u64) -> Option<u64> {
    let usable_hidden = usable_drop_hidden_bytes(eligible_pixels)?;
    let r1 = (eligible_pixels - (BOOTSTRAP_PIXELS as u64)) / 2;
    let pool1_slots = r1.checked_mul(3)?;
    let five_pct_body = (pool1_slots / 20).saturating_sub(FIXED_LAYER_OVERHEAD_BITS) / 8;
    Some(usable_hidden.min(five_pct_body).min(MAX_CHAFF_BODY_BYTES))
}

/// Compute exact usable Stage B body bytes for a `v2` ML-KEM-1024 drop cover image.
///
/// Returns `None` if `eligible_pixels < MIN_DROP_KEM_PIXELS (5184)` or if
/// `(eligible_pixels - 5056) * 3` overflows `u64`.
#[cfg(feature = "pq-kem")]
#[must_use]
pub fn usable_kem_body_bytes(eligible_pixels: u64) -> Option<u64> {
    if eligible_pixels < MIN_DROP_KEM_PIXELS {
        return None;
    }
    let remaining = eligible_pixels - (KEM_BOOTSTRAP_PIXELS as u64);
    let bits = remaining.checked_mul(3)?;
    Some(bits / 8 - FIXED_LAYER_OVERHEAD_BYTES)
}

fn prepare_drop_payload(payload: &Payload) -> CoreResult<PreparedDropBody> {
    let payload_kind = payload.kind();
    if payload_kind != PAYLOAD_KIND_TEXT && payload_kind != PAYLOAD_KIND_FILE {
        return Err(CoreError::InvalidPayload(
            "v2 drop containers only support SecretText and File payloads".into(),
        ));
    }

    let raw_bytes = payload.encode()?;
    let raw_len_u64 = raw_bytes.len() as u64;
    if raw_len_u64 > u64::from(MAX_UNCOMPRESSED_LEN) {
        return Err(CoreError::PayloadTooLarge {
            size: raw_len_u64,
            max: u64::from(MAX_UNCOMPRESSED_LEN),
        });
    }
    let uncompressed_len =
        u32::try_from(raw_bytes.len()).map_err(|_| CoreError::PayloadTooLarge {
            size: raw_len_u64,
            max: u64::from(MAX_UNCOMPRESSED_LEN),
        })?;

    let mut compressed = Zeroizing::new(Vec::new());
    {
        let mut encoder = DeflateEncoder::new(&mut *compressed, Compression::new(6));
        encoder.write_all(&raw_bytes).map_err(|e| {
            CoreError::CryptoError(format!("Stage B deflate compression failed: {e}"))
        })?;
        encoder
            .finish()
            .map_err(|e| CoreError::CryptoError(format!("Stage B deflate finish failed: {e}")))?;
    }

    let (flags, body_bytes) = if compressed.len() < raw_bytes.len() {
        (FLAG_COMPRESSED_DEFLATE, compressed)
    } else {
        (0u8, raw_bytes)
    };

    let body_len = u32::try_from(body_bytes.len()).map_err(|_| CoreError::PayloadTooLarge {
        size: body_bytes.len() as u64,
        max: u64::from(MAX_UNCOMPRESSED_LEN),
    })?;

    Ok(PreparedDropBody {
        payload_kind,
        flags,
        body_len,
        uncompressed_len,
        body_bytes,
    })
}

/// Compute the exact pre-seal Stage B `body_len` (after `v2` payload validation, encoding,
/// and optional RFC 1951 DEFLATE compression) without running Argon2id or PNG encoding.
pub fn estimate_drop_body_len(payload: &Payload) -> CoreResult<u64> {
    let prepared = prepare_drop_payload(payload)?;
    Ok(u64::from(prepared.body_len))
}

fn build_pw_stage_a_aad(
    bootstrap: &[u8; BOOTSTRAP_BYTES],
    width: u32,
    height: u32,
    eligible_pixels: u64,
    layer_tag: u8,
) -> [u8; PW_STAGE_A_AAD_LEN] {
    let mut aad = [0u8; PW_STAGE_A_AAD_LEN];
    aad[0..40].copy_from_slice(bootstrap);
    aad[40..44].copy_from_slice(&width.to_le_bytes());
    aad[44..48].copy_from_slice(&height.to_le_bytes());
    aad[48..56].copy_from_slice(&eligible_pixels.to_le_bytes());
    aad[56] = layer_tag;
    aad
}

fn build_pw_stage_b_aad(
    stage_a_aad: &[u8; PW_STAGE_A_AAD_LEN],
    stage_a_ct: &[u8; STAGE_A_CIPHERTEXT_LEN],
) -> [u8; PW_STAGE_B_AAD_LEN] {
    let mut aad = [0u8; PW_STAGE_B_AAD_LEN];
    aad[0..PW_STAGE_A_AAD_LEN].copy_from_slice(stage_a_aad);
    aad[PW_STAGE_A_AAD_LEN..PW_STAGE_B_AAD_LEN].copy_from_slice(stage_a_ct);
    aad
}

fn encode_drop_stage_a_plaintext(
    suite: u8,
    payload_kind: u8,
    flags: u8,
    body_len: u32,
    uncompressed_len: u32,
) -> Zeroizing<[u8; STAGE_A_PLAINTEXT_LEN]> {
    let mut hdr = Zeroizing::new([0u8; STAGE_A_PLAINTEXT_LEN]);
    hdr[0..4].copy_from_slice(&CONTAINER_MAGIC);
    hdr[4] = DROP_VERSION;
    hdr[5] = suite;
    hdr[6] = payload_kind;
    hdr[7] = flags;
    hdr[8..12].copy_from_slice(&body_len.to_le_bytes());
    hdr[12..16].copy_from_slice(&uncompressed_len.to_le_bytes());
    hdr
}

fn parse_and_validate_drop_stage_a(
    plaintext: &[u8],
    expected_suite: u8,
    usable_layer_bytes: u64,
) -> CoreResult<DropStageAHeader> {
    if plaintext.len() != STAGE_A_PLAINTEXT_LEN {
        return Err(CoreError::CorruptedContainer(format!(
            "invalid Stage A plaintext length: expected {STAGE_A_PLAINTEXT_LEN}, got {}",
            plaintext.len()
        )));
    }

    if plaintext[0..4] != CONTAINER_MAGIC {
        return Err(CoreError::CorruptedContainer(
            "invalid Stage A container magic".into(),
        ));
    }

    let version = plaintext[4];
    let suite = plaintext[5];
    if version != DROP_VERSION || suite != expected_suite {
        return Err(CoreError::UnsupportedVersion { version, suite });
    }

    let payload_kind = plaintext[6];
    if payload_kind != PAYLOAD_KIND_TEXT && payload_kind != PAYLOAD_KIND_FILE {
        return Err(CoreError::CorruptedContainer(format!(
            "invalid v2 Stage A payload_kind: {payload_kind}"
        )));
    }

    let flags = plaintext[7];
    if (flags & !FLAG_COMPRESSED_DEFLATE) != 0 {
        return Err(CoreError::CorruptedContainer(format!(
            "unsupported reserved Stage A flags: 0x{flags:02x}"
        )));
    }

    let body_len = u32::from_le_bytes([plaintext[8], plaintext[9], plaintext[10], plaintext[11]]);
    let uncompressed_len =
        u32::from_le_bytes([plaintext[12], plaintext[13], plaintext[14], plaintext[15]]);

    if u64::from(body_len) > usable_layer_bytes {
        return Err(CoreError::CorruptedContainer(format!(
            "Stage A body_len ({body_len}) exceeds layer capacity ({usable_layer_bytes})"
        )));
    }

    if uncompressed_len > MAX_UNCOMPRESSED_LEN {
        return Err(CoreError::CorruptedContainer(format!(
            "Stage A uncompressed_len ({uncompressed_len}) exceeds maximum ({MAX_UNCOMPRESSED_LEN})"
        )));
    }

    if (flags & FLAG_COMPRESSED_DEFLATE) == 0 && uncompressed_len != body_len {
        return Err(CoreError::CorruptedContainer(format!(
            "uncompressed Stage A length mismatch: body_len={body_len}, uncompressed_len={uncompressed_len}"
        )));
    }

    Ok(DropStageAHeader {
        payload_kind,
        flags,
        body_len,
        uncompressed_len,
    })
}

fn decode_stage_b_body(
    stage_b_pt: Zeroizing<Vec<u8>>,
    flags: u8,
    body_len: u32,
    uncompressed_len: u32,
) -> CoreResult<Zeroizing<Vec<u8>>> {
    if (flags & FLAG_COMPRESSED_DEFLATE) == 0 {
        return Ok(stage_b_pt);
    }

    let expected_len = usize::try_from(uncompressed_len).map_err(|_| {
        CoreError::CorruptedContainer(
            "Stage A uncompressed_len overflows platform address space".into(),
        )
    })?;
    let mut inflated = Zeroizing::new(Vec::new());
    inflated.try_reserve_exact(expected_len).map_err(|_| {
        CoreError::CorruptedContainer(format!(
            "failed to allocate Stage B inflate buffer ({expected_len} bytes)"
        ))
    })?;
    inflated.resize(expected_len, 0u8);

    let mut decoder = DeflateDecoder::new(stage_b_pt.as_slice());
    let mut filled = 0usize;
    while filled < expected_len {
        match decoder.read(&mut inflated[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(CoreError::CorruptedContainer(format!(
                    "Stage B deflate decode failed: {e}"
                )));
            }
        }
    }

    if filled != expected_len {
        return Err(CoreError::CorruptedContainer(format!(
            "Stage B inflated length mismatch: expected {uncompressed_len}, got {filled}"
        )));
    }

    let mut extra = Zeroizing::new([0u8; 1]);
    loop {
        match decoder.read(&mut *extra) {
            Ok(0) => break,
            Ok(_) => {
                return Err(CoreError::CorruptedContainer(format!(
                    "Stage B inflated stream exceeds expected {uncompressed_len} bytes"
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(CoreError::CorruptedContainer(format!(
                    "Stage B deflate decode failed: {e}"
                )));
            }
        }
    }

    if decoder.total_in() != u64::from(body_len) {
        return Err(CoreError::CorruptedContainer(format!(
            "Stage B deflate stream did not consume all input bytes: consumed {}, expected {body_len}",
            decoder.total_in()
        )));
    }

    Ok(inflated)
}

#[inline]
fn pool_logical_index(
    pool_idx: u32,
    layer_tag: u8,
    remaining_pixels: u32,
    round_keys: &[(u64, u64); 6],
    sorted_bs: &[u32; BOOTSTRAP_PIXELS],
) -> u32 {
    let domain_idx = if layer_tag == LAYER_TAG_PRIMARY {
        pool_idx * 2
    } else {
        pool_idx * 2 + 1
    };
    let rem = feistel_permute(domain_idx, remaining_pixels, round_keys);
    map_remaining_slice(rem, sorted_bs)
}

#[allow(clippy::too_many_arguments)]
fn encrypt_pw_layer(
    keys: &DropLayerKeys,
    bootstrap: &[u8; BOOTSTRAP_BYTES],
    nonce: &[u8; 24],
    width: u32,
    height: u32,
    eligible_pixels: u64,
    layer_tag: u8,
    prepared: &PreparedDropBody,
) -> CoreResult<([u8; STAGE_A_CIPHERTEXT_LEN], Vec<u8>)> {
    let stage_a_aad = build_pw_stage_a_aad(bootstrap, width, height, eligible_pixels, layer_tag);
    let stage_a_pt = encode_drop_stage_a_plaintext(
        SUITE_V2_PASSWORD,
        prepared.payload_kind,
        prepared.flags,
        prepared.body_len,
        prepared.uncompressed_len,
    );
    let stage_a_ct_vec = encrypt_aead(&keys.k_hdr, nonce, &stage_a_aad, &*stage_a_pt)?;
    let stage_a_ct: [u8; STAGE_A_CIPHERTEXT_LEN] = stage_a_ct_vec
        .try_into()
        .map_err(|_| CoreError::CryptoError("unexpected Stage A ciphertext length".into()))?;

    let stage_b_aad = build_pw_stage_b_aad(&stage_a_aad, &stage_a_ct);
    let stage_b_ct = encrypt_aead(&keys.k_body, nonce, &stage_b_aad, &prepared.body_bytes)?;
    debug_assert_eq!(
        stage_b_ct.len(),
        (prepared.body_len as usize) + AEAD_TAG_LEN
    );

    Ok((stage_a_ct, stage_b_ct))
}

fn embed_bootstrap(
    stego_img: &mut CoverImage,
    index_map: &EligibleIndexMap,
    bs_slots: &[u32; BOOTSTRAP_PIXELS],
    bootstrap: &[u8; BOOTSTRAP_BYTES],
    tb_stream: &mut ChaCha20WordStream,
) {
    for bit_idx in 0..(BOOTSTRAP_BYTES * 8) {
        let target_bit = (bootstrap[bit_idx / 8] >> (7 - (bit_idx % 8))) & 1;
        let pixel_slot = bs_slots[bit_idx / 3];
        let ch = bit_idx % 3;
        let off = index_map.pixel_offset(pixel_slot) + ch;
        stego_img.pixels[off] = embed_lsb_match(stego_img.pixels[off], target_bit, tb_stream);
    }
}

#[allow(clippy::too_many_arguments)]
fn embed_pool_stream(
    stego_img: &mut CoverImage,
    index_map: &EligibleIndexMap,
    sorted_bs: &[u32; BOOTSTRAP_PIXELS],
    remaining_pixels: u32,
    pool_size: u32,
    round_keys: &[(u64, u64); 6],
    layer_tag: u8,
    k_stego: &[u8; 32],
    first_part: &[u8],
    second_part: &[u8],
    tb_stream: &mut ChaCha20WordStream,
) {
    let first_len = first_part.len();
    let total_bytes = (first_len as u64) + (second_part.len() as u64);
    let total_bits = total_bytes * 8;
    let needed_pixels = total_bits.div_ceil(3) as u32;

    let mut shuffle = PixelShuffle::new_for_count(pool_size, needed_pixels, k_stego);
    let mut bit_cursor: u64 = 0;

    for _ in 0..needed_pixels {
        let pool_idx = shuffle.next_index();
        let logical_idx =
            pool_logical_index(pool_idx, layer_tag, remaining_pixels, round_keys, sorted_bs);
        let off = index_map.pixel_offset(logical_idx);
        for ch in 0..3 {
            if bit_cursor >= total_bits {
                break;
            }
            let byte_idx = (bit_cursor / 8) as usize;
            let bit_in_byte = (bit_cursor % 8) as u8;
            let byte = if byte_idx < first_len {
                first_part[byte_idx]
            } else {
                second_part[byte_idx - first_len]
            };
            let target_bit = (byte >> (7 - bit_in_byte)) & 1;
            stego_img.pixels[off + ch] =
                embed_lsb_match(stego_img.pixels[off + ch], target_bit, tb_stream);
            bit_cursor += 1;
        }
    }
}

/// Seal a single-layer `v2` password drop into a modified [`CoverImage`] (`Pool 0` payload with
/// CSPRNG chaff in `Pool 1`) without PNG encoding.
///
/// Normative CSPRNG draw order (Spec §4.2.6):
/// `salt (16 B)` → `nonce (24 B)` → `tiebreak_seed (32 B)` → `chaff_stego_key (32 B)` →
/// rejection-sampled `chaff_body_len` in `0..=deniable_chaff_max_body_bytes(P)` →
/// `chaff_bytes (48 + chaff_body_len B)`.
pub fn seal_drop_password_cover(
    cover: &CoverImage,
    payload: &Payload,
    password: &str,
    kdf: KdfProfile,
    rng: &mut (impl TryCryptoRng + ?Sized),
) -> CoreResult<(CoverImage, DropSealReport)> {
    // 1. Validate upfront before RNG draws or Argon2id.
    if password.is_empty() {
        return Err(CoreError::InvalidPasswordOrNotContainer);
    }
    validate_cover_image(cover)?;

    let index_map = EligibleIndexMap::from_cover(cover);
    let eligible_pixels = index_map.eligible_count();
    let usable_primary = usable_drop_primary_bytes(eligible_pixels).ok_or_else(|| {
        CoreError::InsufficientCapacity(format!(
            "cover image has {eligible_pixels} eligible pixels; minimum required for v2 password drop is {MIN_DROP_PASSWORD_PIXELS}"
        ))
    })?;
    let chaff_upper_u64 = deniable_chaff_max_body_bytes(eligible_pixels).ok_or_else(|| {
        CoreError::InsufficientCapacity(format!(
            "cover image has {eligible_pixels} eligible pixels; minimum required for v2 password drop is {MIN_DROP_PASSWORD_PIXELS}"
        ))
    })?;

    let prepared = prepare_drop_payload(payload)?;
    if u64::from(prepared.body_len) > usable_primary {
        return Err(CoreError::InsufficientCapacity(format!(
            "encoded payload requires {} Stage B bytes, cover Pool 0 holds at most {usable_primary} bytes",
            prepared.body_len
        )));
    }

    // 2. Normative CSPRNG draws.
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    let mut tiebreak_seed = Zeroizing::new([0u8; 32]);
    let mut chaff_stego_key = Zeroizing::new([0u8; 32]);

    rng.try_fill_bytes(&mut salt)
        .map_err(|e| CoreError::CryptoError(format!("CSPRNG failed drawing salt: {e}")))?;
    rng.try_fill_bytes(&mut nonce)
        .map_err(|e| CoreError::CryptoError(format!("CSPRNG failed drawing nonce: {e}")))?;
    rng.try_fill_bytes(&mut *tiebreak_seed)
        .map_err(|e| CoreError::CryptoError(format!("CSPRNG failed drawing tiebreak_seed: {e}")))?;
    rng.try_fill_bytes(&mut *chaff_stego_key).map_err(|e| {
        CoreError::CryptoError(format!("CSPRNG failed drawing chaff_stego_key: {e}"))
    })?;

    let chaff_upper = chaff_upper_u64 as u32;
    let range = chaff_upper + 1;
    let threshold = range.wrapping_neg() % range;
    let chaff_body_len = loop {
        let x = rng.try_next_u32().map_err(|e| {
            CoreError::CryptoError(format!("CSPRNG failed drawing chaff_body_len: {e}"))
        })?;
        if x >= threshold {
            break x % range;
        }
    };

    let chaff_total_len = (FIXED_LAYER_OVERHEAD_BYTES as usize) + (chaff_body_len as usize);
    let mut chaff_bytes = Zeroizing::new(vec![0u8; chaff_total_len]);
    rng.try_fill_bytes(&mut chaff_bytes)
        .map_err(|e| CoreError::CryptoError(format!("CSPRNG failed drawing chaff_bytes: {e}")))?;

    // 3. Key derivation and Stage A / Stage B encryption.
    let mut bootstrap = [0u8; BOOTSTRAP_BYTES];
    bootstrap[0..16].copy_from_slice(&salt);
    bootstrap[16..40].copy_from_slice(&nonce);

    let ikm = derive_master_key(password, &salt, kdf)?;
    let primary_keys = DropLayerKeys::primary_from_master(&ikm);
    let (stage_a_ct, stage_b_ct) = encrypt_pw_layer(
        &primary_keys,
        &bootstrap,
        &nonce,
        cover.width,
        cover.height,
        eligible_pixels,
        LAYER_TAG_PRIMARY,
        &prepared,
    )?;

    // 4. Embed in normative order: bootstrap -> Pool 0 (primary) -> Pool 1 (chaff).
    let mut stego_img = cover.clone();
    let mut tb_stream = ChaCha20WordStream::new(&tiebreak_seed);

    let bs_slots = bootstrap_slots(stego_img.width, stego_img.height, eligible_pixels);
    embed_bootstrap(
        &mut stego_img,
        &index_map,
        &bs_slots,
        &bootstrap,
        &mut tb_stream,
    );

    let mut sorted_bs = bs_slots;
    sorted_bs.sort_unstable();
    let remaining_pixels = (eligible_pixels - (BOOTSTRAP_PIXELS as u64)) as u32;
    let r0 = remaining_pixels.div_ceil(2);
    let r1 = remaining_pixels / 2;

    let partition_key = blake3::derive_key(CTX_POOL_PARTITION, &bootstrap);
    let round_keys = feistel_round_keys(&partition_key);

    embed_pool_stream(
        &mut stego_img,
        &index_map,
        &sorted_bs,
        remaining_pixels,
        r0,
        &round_keys,
        LAYER_TAG_PRIMARY,
        &primary_keys.k_stego,
        &stage_a_ct,
        &stage_b_ct,
        &mut tb_stream,
    );

    embed_pool_stream(
        &mut stego_img,
        &index_map,
        &sorted_bs,
        remaining_pixels,
        r1,
        &round_keys,
        LAYER_TAG_HIDDEN,
        &chaff_stego_key,
        &chaff_bytes,
        &[],
        &mut tb_stream,
    );

    let primary_bits = (FIXED_LAYER_OVERHEAD_BYTES + u64::from(prepared.body_len)) * 8;
    let pool1_bits = (FIXED_LAYER_OVERHEAD_BYTES + u64::from(chaff_body_len)) * 8;
    let report = DropSealReport {
        fill_rate: (320u64 + primary_bits + pool1_bits) as f64 / (3 * eligible_pixels) as f64,
        primary_pool_fill_rate: Some(primary_bits as f64 / (3 * u64::from(r0)) as f64),
        hidden_pool_fill_rate: Some(pool1_bits as f64 / (3 * u64::from(r1)) as f64),
        deniable_within_chaff_range: None,
        eligible_pixels,
        kdf_profile: Some(kdf),
        compressed: (prepared.flags & FLAG_COMPRESSED_DEFLATE) != 0,
        hidden_compressed: None,
    };

    Ok((stego_img, report))
}

/// Seal a single-layer `v2` password drop into `Pool 0` with CSPRNG chaff in `Pool 1`.
///
/// Normative CSPRNG draw order (Spec §4.2.6):
/// `salt (16 B)` → `nonce (24 B)` → `tiebreak_seed (32 B)` → `chaff_stego_key (32 B)` →
/// rejection-sampled `chaff_body_len` in `0..=deniable_chaff_max_body_bytes(P)` →
/// `chaff_bytes (48 + chaff_body_len B)`.
pub fn seal_drop_password(
    cover: &CoverImage,
    payload: &Payload,
    password: &str,
    kdf: KdfProfile,
    keep_exif: bool,
    rng: &mut (impl TryCryptoRng + ?Sized),
) -> CoreResult<(Vec<u8>, DropSealReport)> {
    let (stego_img, report) = seal_drop_password_cover(cover, payload, password, kdf, rng)?;
    let png_bytes = encode_cover_png(&stego_img, keep_exif)?;
    Ok((png_bytes, report))
}

/// Seal a dual-layer plausible-deniability `v2` drop (`decoy_payload` in `Pool 0`,
/// `real_payload` in `Pool 1`) into a modified [`CoverImage`] without PNG encoding.
///
/// Normative CSPRNG draw order (Spec §4.2.6):
/// `salt (16 B)` → `nonce (24 B)` → `tiebreak_seed (32 B)`.
pub fn seal_drop_deniable_cover(
    cover: &CoverImage,
    decoy_payload: &Payload,
    decoy_password: &str,
    real_payload: &Payload,
    real_password: &str,
    kdf: KdfProfile,
    rng: &mut (impl TryCryptoRng + ?Sized),
) -> CoreResult<(CoverImage, DropSealReport)> {
    // 1. Validate both passwords, cover, payload kinds, and both capacities upfront before Argon2id.
    if decoy_password.is_empty() || real_password.is_empty() {
        return Err(CoreError::InvalidPasswordOrNotContainer);
    }
    if normalize_password_nfc(decoy_password) == normalize_password_nfc(real_password) {
        return Err(CoreError::InvalidPayload(
            "decoy and real passwords must be distinct after NFC normalization".into(),
        ));
    }
    validate_cover_image(cover)?;

    let index_map = EligibleIndexMap::from_cover(cover);
    let eligible_pixels = index_map.eligible_count();
    let usable_primary = usable_drop_primary_bytes(eligible_pixels).ok_or_else(|| {
        CoreError::InsufficientCapacity(format!(
            "cover image has {eligible_pixels} eligible pixels; minimum required for v2 deniable drop is {MIN_DROP_PASSWORD_PIXELS}"
        ))
    })?;
    let usable_hidden = usable_drop_hidden_bytes(eligible_pixels).ok_or_else(|| {
        CoreError::InsufficientCapacity(format!(
            "cover image has {eligible_pixels} eligible pixels; minimum required for v2 deniable drop is {MIN_DROP_PASSWORD_PIXELS}"
        ))
    })?;
    let chaff_max = deniable_chaff_max_body_bytes(eligible_pixels).ok_or_else(|| {
        CoreError::InsufficientCapacity(format!(
            "cover image has {eligible_pixels} eligible pixels; minimum required for v2 deniable drop is {MIN_DROP_PASSWORD_PIXELS}"
        ))
    })?;

    let prepared_decoy = prepare_drop_payload(decoy_payload)?;
    let prepared_real = prepare_drop_payload(real_payload)?;

    if u64::from(prepared_decoy.body_len) > usable_primary {
        return Err(CoreError::InsufficientCapacity(format!(
            "encoded decoy payload requires {} Stage B bytes, cover Pool 0 holds at most {usable_primary} bytes",
            prepared_decoy.body_len
        )));
    }
    if u64::from(prepared_real.body_len) > usable_hidden {
        return Err(CoreError::InsufficientCapacity(format!(
            "encoded real payload requires {} Stage B bytes, cover Pool 1 holds at most {usable_hidden} bytes",
            prepared_real.body_len
        )));
    }

    // 2. Normative CSPRNG draws: salt (16 B), nonce (24 B), tiebreak_seed (32 B).
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    let mut tiebreak_seed = Zeroizing::new([0u8; 32]);
    rng.try_fill_bytes(&mut salt)
        .map_err(|e| CoreError::CryptoError(format!("CSPRNG failed drawing salt: {e}")))?;
    rng.try_fill_bytes(&mut nonce)
        .map_err(|e| CoreError::CryptoError(format!("CSPRNG failed drawing nonce: {e}")))?;
    rng.try_fill_bytes(&mut *tiebreak_seed)
        .map_err(|e| CoreError::CryptoError(format!("CSPRNG failed drawing tiebreak_seed: {e}")))?;

    // 3. Key derivation and Stage A / Stage B encryption for both layers.
    let mut bootstrap = [0u8; BOOTSTRAP_BYTES];
    bootstrap[0..16].copy_from_slice(&salt);
    bootstrap[16..40].copy_from_slice(&nonce);

    let ikm_decoy = derive_master_key(decoy_password, &salt, kdf)?;
    let decoy_keys = DropLayerKeys::primary_from_master(&ikm_decoy);
    let ikm_real = derive_master_key(real_password, &salt, kdf)?;
    let real_keys = DropLayerKeys::hidden_from_master(&ikm_real);

    let (decoy_stage_a_ct, decoy_stage_b_ct) = encrypt_pw_layer(
        &decoy_keys,
        &bootstrap,
        &nonce,
        cover.width,
        cover.height,
        eligible_pixels,
        LAYER_TAG_PRIMARY,
        &prepared_decoy,
    )?;
    let (real_stage_a_ct, real_stage_b_ct) = encrypt_pw_layer(
        &real_keys,
        &bootstrap,
        &nonce,
        cover.width,
        cover.height,
        eligible_pixels,
        LAYER_TAG_HIDDEN,
        &prepared_real,
    )?;

    // 4. Embed in normative order: bootstrap -> Pool 0 (decoy) -> Pool 1 (real).
    let mut stego_img = cover.clone();
    let mut tb_stream = ChaCha20WordStream::new(&tiebreak_seed);

    let bs_slots = bootstrap_slots(stego_img.width, stego_img.height, eligible_pixels);
    embed_bootstrap(
        &mut stego_img,
        &index_map,
        &bs_slots,
        &bootstrap,
        &mut tb_stream,
    );

    let mut sorted_bs = bs_slots;
    sorted_bs.sort_unstable();
    let remaining_pixels = (eligible_pixels - (BOOTSTRAP_PIXELS as u64)) as u32;
    let r0 = remaining_pixels.div_ceil(2);
    let r1 = remaining_pixels / 2;

    let partition_key = blake3::derive_key(CTX_POOL_PARTITION, &bootstrap);
    let round_keys = feistel_round_keys(&partition_key);

    embed_pool_stream(
        &mut stego_img,
        &index_map,
        &sorted_bs,
        remaining_pixels,
        r0,
        &round_keys,
        LAYER_TAG_PRIMARY,
        &decoy_keys.k_stego,
        &decoy_stage_a_ct,
        &decoy_stage_b_ct,
        &mut tb_stream,
    );

    embed_pool_stream(
        &mut stego_img,
        &index_map,
        &sorted_bs,
        remaining_pixels,
        r1,
        &round_keys,
        LAYER_TAG_HIDDEN,
        &real_keys.k_stego,
        &real_stage_a_ct,
        &real_stage_b_ct,
        &mut tb_stream,
    );

    let decoy_bits = (FIXED_LAYER_OVERHEAD_BYTES + u64::from(prepared_decoy.body_len)) * 8;
    let real_bits = (FIXED_LAYER_OVERHEAD_BYTES + u64::from(prepared_real.body_len)) * 8;
    let report = DropSealReport {
        fill_rate: (320u64 + decoy_bits + real_bits) as f64 / (3 * eligible_pixels) as f64,
        primary_pool_fill_rate: Some(decoy_bits as f64 / (3 * u64::from(r0)) as f64),
        hidden_pool_fill_rate: Some(real_bits as f64 / (3 * u64::from(r1)) as f64),
        deniable_within_chaff_range: Some(u64::from(prepared_real.body_len) <= chaff_max),
        eligible_pixels,
        kdf_profile: Some(kdf),
        compressed: (prepared_decoy.flags & FLAG_COMPRESSED_DEFLATE) != 0,
        hidden_compressed: Some((prepared_real.flags & FLAG_COMPRESSED_DEFLATE) != 0),
    };

    Ok((stego_img, report))
}

/// Seal a dual-layer plausible-deniability `v2` drop (`decoy_payload` in `Pool 0`,
/// `real_payload` in `Pool 1`) under two distinct passwords.
///
/// Normative CSPRNG draw order (Spec §4.2.6):
/// `salt (16 B)` → `nonce (24 B)` → `tiebreak_seed (32 B)`.
#[allow(clippy::too_many_arguments)]
pub fn seal_drop_deniable(
    cover: &CoverImage,
    decoy_payload: &Payload,
    decoy_password: &str,
    real_payload: &Payload,
    real_password: &str,
    kdf: KdfProfile,
    keep_exif: bool,
    rng: &mut (impl TryCryptoRng + ?Sized),
) -> CoreResult<(Vec<u8>, DropSealReport)> {
    let (stego_img, report) = seal_drop_deniable_cover(
        cover,
        decoy_payload,
        decoy_password,
        real_payload,
        real_password,
        kdf,
        rng,
    )?;
    let png_bytes = encode_cover_png(&stego_img, keep_exif)?;
    Ok((png_bytes, report))
}

#[allow(clippy::too_many_arguments)]
fn try_v2_password_stage_a(
    cover: &CoverImage,
    index_map: &EligibleIndexMap,
    bootstrap: &[u8; BOOTSTRAP_BYTES],
    sorted_bs: &[u32; BOOTSTRAP_PIXELS],
    remaining_pixels: u32,
    pool_size: u32,
    round_keys: &[(u64, u64); 6],
    layer_tag: u8,
    keys: &DropLayerKeys,
) -> Option<V2PasswordStageACommitted> {
    let eligible_pixels = index_map.eligible_count();
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&bootstrap[16..40]);
    let stage_a_aad = build_pw_stage_a_aad(
        bootstrap,
        cover.width,
        cover.height,
        eligible_pixels,
        layer_tag,
    );

    let mut shuffle = PixelShuffle::new(pool_size, &keys.k_stego);
    let mut stage_a_ct = [0u8; STAGE_A_CIPHERTEXT_LEN];
    let mut first_two_b_bits = [0u8; 2];

    for step in 0..STAGE_A_PIXELS {
        let pool_idx = shuffle.next_index();
        let logical_idx =
            pool_logical_index(pool_idx, layer_tag, remaining_pixels, round_keys, sorted_bs);
        let off = index_map.pixel_offset(logical_idx);
        for ch in 0..3 {
            let slot_bit = step * 3 + ch;
            let bit = extract_lsb(cover.pixels[off + ch]);
            if slot_bit < STAGE_A_BITS {
                stage_a_ct[slot_bit / 8] |= bit << (7 - (slot_bit % 8));
            } else {
                first_two_b_bits[slot_bit - STAGE_A_BITS] = bit;
            }
        }
    }

    let stage_a_pt = decrypt_aead(&keys.k_hdr, &nonce, &stage_a_aad, &stage_a_ct).ok()?;

    Some(V2PasswordStageACommitted {
        k_body: Zeroizing::new(keys.k_body),
        nonce,
        stage_a_aad,
        layer_tag,
        pool_size,
        shuffle,
        stage_a_ct,
        first_two_b_bits,
        stage_a_pt,
    })
}

fn finish_v2_password_open(
    cover: &CoverImage,
    index_map: &EligibleIndexMap,
    sorted_bs: &[u32; BOOTSTRAP_PIXELS],
    remaining_pixels: u32,
    round_keys: &[(u64, u64); 6],
    usable_layer_bytes: u64,
    committed: V2PasswordStageACommitted,
) -> CoreResult<Payload> {
    let V2PasswordStageACommitted {
        k_body,
        nonce,
        stage_a_aad,
        layer_tag,
        pool_size,
        mut shuffle,
        stage_a_ct,
        first_two_b_bits,
        stage_a_pt,
    } = committed;

    let header =
        parse_and_validate_drop_stage_a(&stage_a_pt, SUITE_V2_PASSWORD, usable_layer_bytes)?;

    let stage_b_ct_len = (header.body_len as usize) + AEAD_TAG_LEN;
    let total_keyed_bits =
        ((STAGE_A_CIPHERTEXT_LEN as u64) + u64::from(header.body_len) + (AEAD_TAG_LEN as u64)) * 8;
    let needed_keyed_pixels = total_keyed_bits.div_ceil(3) as u32;

    if needed_keyed_pixels > pool_size / 16 {
        shuffle.switch_to_dense();
    }

    let mut stage_b_ct = vec![0u8; stage_b_ct_len];
    stage_b_ct[0] |= (first_two_b_bits[0] << 7) | (first_two_b_bits[1] << 6);

    let mut b_bit_idx: usize = 2;
    let total_stage_b_bits = stage_b_ct_len * 8;

    for _ in STAGE_A_PIXELS..(needed_keyed_pixels as usize) {
        let pool_idx = shuffle.next_index();
        let logical_idx =
            pool_logical_index(pool_idx, layer_tag, remaining_pixels, round_keys, sorted_bs);
        let off = index_map.pixel_offset(logical_idx);
        for ch in 0..3 {
            if b_bit_idx >= total_stage_b_bits {
                break;
            }
            let bit = extract_lsb(cover.pixels[off + ch]);
            stage_b_ct[b_bit_idx / 8] |= bit << (7 - (b_bit_idx % 8));
            b_bit_idx += 1;
        }
    }

    let stage_b_aad = build_pw_stage_b_aad(&stage_a_aad, &stage_a_ct);
    let stage_b_pt = decrypt_aead(&k_body, &nonce, &stage_b_aad, &stage_b_ct)
        .map_err(|_| CoreError::CorruptedContainer("Stage B authentication failed".into()))?;

    let payload_bytes = decode_stage_b_body(
        stage_b_pt,
        header.flags,
        header.body_len,
        header.uncompressed_len,
    )?;

    Payload::decode(header.payload_kind, &payload_bytes)
}

/// Decode a single already-decoded PNG [`CoverImage`] using a single Argon2id derivation per
/// candidate KDF profile, checking `v2` Primary (`Pool 0`) → `v2` Hidden (`Pool 1`) → `v1` Vault,
/// committing on the first Stage A AEAD authentication success.
pub(crate) fn decode_single_password_image(
    cover: &CoverImage,
    password: &str,
    kdf_mode: KdfDecodeMode,
) -> CoreResult<(SingleDecoded, KdfProfile)> {
    if password.is_empty() {
        return Err(CoreError::InvalidPasswordOrNotContainer);
    }
    validate_cover_image(cover)?;

    let index_map = EligibleIndexMap::from_cover(cover);
    let eligible_pixels = index_map.eligible_count();
    if eligible_pixels < MIN_ELIGIBLE_PIXELS {
        return Err(CoreError::InvalidPasswordOrNotContainer);
    }

    // Extract 40-byte shared bootstrap from first 320 channel slots of bootstrap_slots[0..107].
    let bs_slots = bootstrap_slots(cover.width, cover.height, eligible_pixels);
    let mut bootstrap = [0u8; BOOTSTRAP_BYTES];
    for bit_idx in 0..(BOOTSTRAP_BYTES * 8) {
        let pixel_slot = bs_slots[bit_idx / 3];
        let ch = bit_idx % 3;
        let off = index_map.pixel_offset(pixel_slot) + ch;
        let bit = extract_lsb(cover.pixels[off]);
        bootstrap[bit_idx / 8] |= bit << (7 - (bit_idx % 8));
    }

    let mut salt = [0u8; 16];
    salt.copy_from_slice(&bootstrap[0..16]);

    let mut sorted_bs = bs_slots;
    sorted_bs.sort_unstable();

    let v2_ctx = if eligible_pixels >= MIN_DROP_PASSWORD_PIXELS {
        let remaining_pixels = u32::try_from(eligible_pixels - (BOOTSTRAP_PIXELS as u64))
            .map_err(|_| CoreError::InvalidPasswordOrNotContainer)?;
        let r0 = remaining_pixels.div_ceil(2);
        let r1 = remaining_pixels / 2;
        let partition_key = blake3::derive_key(CTX_POOL_PARTITION, &bootstrap);
        let round_keys = feistel_round_keys(&partition_key);
        let usable_primary = usable_drop_primary_bytes(eligible_pixels)
            .ok_or(CoreError::InvalidPasswordOrNotContainer)?;
        let usable_hidden = usable_drop_hidden_bytes(eligible_pixels)
            .ok_or(CoreError::InvalidPasswordOrNotContainer)?;
        Some(V2PoolContext {
            remaining_pixels,
            r0,
            r1,
            round_keys,
            usable_primary,
            usable_hidden,
        })
    } else {
        None
    };

    let explicit_profile;
    let profiles: &[KdfProfile] = match kdf_mode {
        KdfDecodeMode::Auto => &[KdfProfile::Vault, KdfProfile::WasmInteractive],
        KdfDecodeMode::Explicit(p) => {
            explicit_profile = [p];
            &explicit_profile
        }
    };

    for &profile in profiles {
        let ikm = derive_master_key(password, &salt, profile)?;

        if let Some(ref ctx) = v2_ctx {
            let primary_keys = DropLayerKeys::primary_from_master(&ikm);
            if let Some(committed) = try_v2_password_stage_a(
                cover,
                &index_map,
                &bootstrap,
                &sorted_bs,
                ctx.remaining_pixels,
                ctx.r0,
                &ctx.round_keys,
                LAYER_TAG_PRIMARY,
                &primary_keys,
            ) {
                let payload = finish_v2_password_open(
                    cover,
                    &index_map,
                    &sorted_bs,
                    ctx.remaining_pixels,
                    &ctx.round_keys,
                    ctx.usable_primary,
                    committed,
                )?;
                return Ok((SingleDecoded::DropV2(payload), profile));
            }

            let hidden_keys = DropLayerKeys::hidden_from_master(&ikm);
            if let Some(committed) = try_v2_password_stage_a(
                cover,
                &index_map,
                &bootstrap,
                &sorted_bs,
                ctx.remaining_pixels,
                ctx.r1,
                &ctx.round_keys,
                LAYER_TAG_HIDDEN,
                &hidden_keys,
            ) {
                let payload = finish_v2_password_open(
                    cover,
                    &index_map,
                    &sorted_bs,
                    ctx.remaining_pixels,
                    &ctx.round_keys,
                    ctx.usable_hidden,
                    committed,
                )?;
                return Ok((SingleDecoded::DropV2(payload), profile));
            }
        }

        let v1_keys = vault_keys_from_master(&ikm);
        if let Some(committed) = try_v1_stage_a(cover, &index_map, &bootstrap, &sorted_bs, &v1_keys)
        {
            let usable_v1 = usable_body_bytes(eligible_pixels)?;
            let payload = finish_v1_open(cover, &index_map, &sorted_bs, usable_v1, committed)?;
            return Ok((SingleDecoded::VaultV1(payload), profile));
        }
    }

    Err(CoreError::InvalidPasswordOrNotContainer)
}

// ============================================================================
// `v2` Post-Quantum ML-KEM-1024 Public-Key Drop (`pq-kem`)
// ============================================================================

#[cfg(feature = "pq-kem")]
fn kem_bootstrap_slots(
    width: u32,
    height: u32,
    eligible_pixels: u64,
    ek: &MlKem1024EncapsulationKey,
) -> Vec<u32> {
    assert!(
        eligible_pixels >= KEM_BOOTSTRAP_PIXELS as u64,
        "kem_bootstrap_slots requires eligible_pixels >= {KEM_BOOTSTRAP_PIXELS}"
    );
    let ek_hash = blake3::hash(&ek.0);
    let mut seed_input = [0u8; 48];
    seed_input[0..4].copy_from_slice(&width.to_le_bytes());
    seed_input[4..8].copy_from_slice(&height.to_le_bytes());
    seed_input[8..16].copy_from_slice(&eligible_pixels.to_le_bytes());
    seed_input[16..48].copy_from_slice(ek_hash.as_bytes());

    let kem_bs_seed = blake3::derive_key(CTX_KEM_BOOTSTRAP_POS, &seed_input);
    let mut shuffle = PixelShuffle::new_for_count(
        eligible_pixels as u32,
        KEM_BOOTSTRAP_PIXELS as u32,
        &kem_bs_seed,
    );
    let mut slots = Vec::with_capacity(KEM_BOOTSTRAP_PIXELS);
    for _ in 0..KEM_BOOTSTRAP_PIXELS {
        slots.push(shuffle.next_index());
    }
    slots
}

#[cfg(feature = "pq-kem")]
fn build_kem_stage_a_aad(
    kem_bootstrap: &[u8; KEM_BOOTSTRAP_BYTES],
    width: u32,
    height: u32,
    eligible_pixels: u64,
) -> [u8; KEM_STAGE_A_AAD_LEN] {
    let bs_hash = blake3::hash(kem_bootstrap);
    let mut aad = [0u8; KEM_STAGE_A_AAD_LEN];
    aad[0..32].copy_from_slice(bs_hash.as_bytes());
    aad[32..36].copy_from_slice(&width.to_le_bytes());
    aad[36..40].copy_from_slice(&height.to_le_bytes());
    aad[40..48].copy_from_slice(&eligible_pixels.to_le_bytes());
    aad
}

#[cfg(feature = "pq-kem")]
fn build_kem_stage_b_aad(
    stage_a_aad: &[u8; KEM_STAGE_A_AAD_LEN],
    stage_a_ct: &[u8; STAGE_A_CIPHERTEXT_LEN],
) -> [u8; KEM_STAGE_B_AAD_LEN] {
    let mut aad = [0u8; KEM_STAGE_B_AAD_LEN];
    aad[0..KEM_STAGE_A_AAD_LEN].copy_from_slice(stage_a_aad);
    aad[KEM_STAGE_A_AAD_LEN..KEM_STAGE_B_AAD_LEN].copy_from_slice(stage_a_ct);
    aad
}

/// Seal a `v2` post-quantum ML-KEM-1024 public-key drop into a modified [`CoverImage`]
/// without PNG encoding.
///
/// Normative CSPRNG draw order (Spec §4.2.7):
/// `ml_kem_1024_encapsulate_uniform(recipient_ek, rng)` → `nonce (24 B)` → `tiebreak_seed (32 B)`.
#[cfg(feature = "pq-kem")]
pub fn seal_drop_kem_cover(
    cover: &CoverImage,
    recipient_ek: &MlKem1024EncapsulationKey,
    payload: &Payload,
    rng: &mut (impl TryCryptoRng + ?Sized),
) -> CoreResult<(CoverImage, DropSealReport)> {
    // 1. Validate cover, capacity, payload kind/size, and recipient encapsulation key upfront.
    validate_cover_image(cover)?;

    let index_map = EligibleIndexMap::from_cover(cover);
    let eligible_pixels = index_map.eligible_count();
    let usable = usable_kem_body_bytes(eligible_pixels).ok_or_else(|| {
        CoreError::InsufficientCapacity(format!(
            "cover image has {eligible_pixels} eligible pixels; minimum required for v2 ML-KEM-1024 drop is {MIN_DROP_KEM_PIXELS}"
        ))
    })?;

    let prepared = prepare_drop_payload(payload)?;
    if u64::from(prepared.body_len) > usable {
        return Err(CoreError::InsufficientCapacity(format!(
            "encoded payload requires {} Stage B bytes, cover holds at most {usable} bytes for ML-KEM-1024 drop",
            prepared.body_len
        )));
    }

    validate_ml_kem_1024_ek(recipient_ek)?;

    // 2. Normative CSPRNG draw order: Kemeleon encapsulation -> nonce (24 B) -> tiebreak_seed (32 B).
    let (kemeleon_ct, ct, ss) = ml_kem_1024_encapsulate_uniform(recipient_ek, rng)?;

    let mut nonce = [0u8; 24];
    let mut tiebreak_seed = Zeroizing::new([0u8; 32]);
    rng.try_fill_bytes(&mut nonce)
        .map_err(|e| CoreError::CryptoError(format!("CSPRNG failed drawing nonce: {e}")))?;
    rng.try_fill_bytes(&mut *tiebreak_seed)
        .map_err(|e| CoreError::CryptoError(format!("CSPRNG failed drawing tiebreak_seed: {e}")))?;

    let mut kem_bootstrap = [0u8; KEM_BOOTSTRAP_BYTES];
    kem_bootstrap[..KEMELEON_CT_LEN].copy_from_slice(&kemeleon_ct);
    kem_bootstrap[KEMELEON_CT_LEN..].copy_from_slice(&nonce);

    // 3. Key-committing subkey derivation and Stage A / Stage B encryption.
    let keys = DropLayerKeys::kem_from_shared(&ss, recipient_ek, &ct, &nonce);

    let stage_a_aad =
        build_kem_stage_a_aad(&kem_bootstrap, cover.width, cover.height, eligible_pixels);
    let stage_a_pt = encode_drop_stage_a_plaintext(
        SUITE_V2_ML_KEM,
        prepared.payload_kind,
        prepared.flags,
        prepared.body_len,
        prepared.uncompressed_len,
    );
    let stage_a_ct_vec = encrypt_aead(&keys.k_hdr, &nonce, &stage_a_aad, &*stage_a_pt)?;
    let stage_a_ct: [u8; STAGE_A_CIPHERTEXT_LEN] = stage_a_ct_vec
        .try_into()
        .map_err(|_| CoreError::CryptoError("unexpected Stage A ciphertext length".into()))?;

    let stage_b_aad = build_kem_stage_b_aad(&stage_a_aad, &stage_a_ct);
    let stage_b_ct = encrypt_aead(&keys.k_body, &nonce, &stage_b_aad, &prepared.body_bytes)?;
    debug_assert_eq!(
        stage_b_ct.len(),
        (prepared.body_len as usize) + AEAD_TAG_LEN
    );

    // 4. Embed kem_bootstrap (5056 exact pixels) then Stage A || Stage B over remaining pixels.
    let mut stego_img = cover.clone();
    let mut tb_stream = ChaCha20WordStream::new(&tiebreak_seed);

    let kem_bs_slots = kem_bootstrap_slots(
        stego_img.width,
        stego_img.height,
        eligible_pixels,
        recipient_ek,
    );
    for bit_idx in 0..(KEM_BOOTSTRAP_BYTES * 8) {
        let target_bit = (kem_bootstrap[bit_idx / 8] >> (7 - (bit_idx % 8))) & 1;
        let pixel_slot = kem_bs_slots[bit_idx / 3];
        let ch = bit_idx % 3;
        let off = index_map.pixel_offset(pixel_slot) + ch;
        stego_img.pixels[off] = embed_lsb_match(stego_img.pixels[off], target_bit, &mut tb_stream);
    }

    let mut sorted_kem_bs = kem_bs_slots;
    sorted_kem_bs.sort_unstable();

    let remaining_pixels = (eligible_pixels - (KEM_BOOTSTRAP_PIXELS as u64)) as u32;
    let total_keyed_bits = (FIXED_LAYER_OVERHEAD_BYTES + u64::from(prepared.body_len)) * 8;
    let needed_keyed_pixels = total_keyed_bits.div_ceil(3) as u32;
    let mut shuffle =
        PixelShuffle::new_for_count(remaining_pixels, needed_keyed_pixels, &keys.k_stego);

    let mut bit_cursor: u64 = 0;
    for _ in 0..needed_keyed_pixels {
        let rem_idx = shuffle.next_index();
        let logical_idx = map_remaining_slice(rem_idx, &sorted_kem_bs);
        let off = index_map.pixel_offset(logical_idx);
        for ch in 0..3 {
            if bit_cursor >= total_keyed_bits {
                break;
            }
            let byte_idx = (bit_cursor / 8) as usize;
            let bit_in_byte = (bit_cursor % 8) as u8;
            let byte = if byte_idx < STAGE_A_CIPHERTEXT_LEN {
                stage_a_ct[byte_idx]
            } else {
                stage_b_ct[byte_idx - STAGE_A_CIPHERTEXT_LEN]
            };
            let target_bit = (byte >> (7 - bit_in_byte)) & 1;
            stego_img.pixels[off + ch] =
                embed_lsb_match(stego_img.pixels[off + ch], target_bit, &mut tb_stream);
            bit_cursor += 1;
        }
    }

    let used_total_slots = KEM_BOOTSTRAP_BITS + total_keyed_bits;
    let report = DropSealReport {
        fill_rate: (used_total_slots as f64) / ((3 * eligible_pixels) as f64),
        primary_pool_fill_rate: None,
        hidden_pool_fill_rate: None,
        deniable_within_chaff_range: None,
        eligible_pixels,
        kdf_profile: None,
        compressed: (prepared.flags & FLAG_COMPRESSED_DEFLATE) != 0,
        hidden_compressed: None,
    };

    Ok((stego_img, report))
}

/// Seal a `v2` post-quantum ML-KEM-1024 public-key drop into `cover`.
///
/// Normative CSPRNG draw order (Spec §4.2.7):
/// `ml_kem_1024_encapsulate_uniform(recipient_ek, rng)` → `nonce (24 B)` → `tiebreak_seed (32 B)`.
#[cfg(feature = "pq-kem")]
pub fn seal_drop_kem(
    cover: &CoverImage,
    recipient_ek: &MlKem1024EncapsulationKey,
    payload: &Payload,
    keep_exif: bool,
    rng: &mut (impl TryCryptoRng + ?Sized),
) -> CoreResult<(Vec<u8>, DropSealReport)> {
    let (stego_img, report) = seal_drop_kem_cover(cover, recipient_ek, payload, rng)?;
    let png_bytes = encode_cover_png(&stego_img, keep_exif)?;
    Ok((png_bytes, report))
}

/// Open a `v2` post-quantum ML-KEM-1024 public-key drop PNG using the recipient's decapsulation key.
#[cfg(feature = "pq-kem")]
pub fn open_drop_kem(png_bytes: &[u8], dk: &MlKem1024DecapsulationKey) -> CoreResult<Payload> {
    let cover = decode_vault_png(png_bytes)?;
    let ek = dk.encapsulation_key()?;

    let index_map = EligibleIndexMap::from_cover(&cover);
    let eligible_pixels = index_map.eligible_count();
    let Some(usable) = usable_kem_body_bytes(eligible_pixels) else {
        return Err(CoreError::InvalidKeyOrNotContainer);
    };

    let kem_bs_slots = kem_bootstrap_slots(cover.width, cover.height, eligible_pixels, &ek);
    let mut kem_bootstrap = [0u8; KEM_BOOTSTRAP_BYTES];
    for bit_idx in 0..(KEM_BOOTSTRAP_BYTES * 8) {
        let pixel_slot = kem_bs_slots[bit_idx / 3];
        let ch = bit_idx % 3;
        let off = index_map.pixel_offset(pixel_slot) + ch;
        let bit = extract_lsb(cover.pixels[off]);
        kem_bootstrap[bit_idx / 8] |= bit << (7 - (bit_idx % 8));
    }

    let kemeleon_ct: &[u8; KEMELEON_CT_LEN] = kem_bootstrap[..KEMELEON_CT_LEN]
        .try_into()
        .expect("KEM bootstrap prefix is 1872 bytes");
    let nonce: &[u8; 24] = kem_bootstrap[KEMELEON_CT_LEN..]
        .try_into()
        .expect("KEM bootstrap suffix is 24 bytes");

    let ct = ml_kem_1024_decode_uniform(kemeleon_ct);
    let ss = ml_kem_1024_decapsulate(dk, &ct)?;
    let keys = DropLayerKeys::kem_from_shared(&ss, &ek, &ct, nonce);

    let mut sorted_kem_bs = kem_bs_slots;
    sorted_kem_bs.sort_unstable();

    let remaining_pixels = u32::try_from(eligible_pixels - (KEM_BOOTSTRAP_PIXELS as u64))
        .map_err(|_| CoreError::InvalidKeyOrNotContainer)?;
    let mut shuffle = PixelShuffle::new(remaining_pixels, &keys.k_stego);

    let mut stage_a_ct = [0u8; STAGE_A_CIPHERTEXT_LEN];
    let mut first_two_b_bits = [0u8; 2];
    for step in 0..STAGE_A_PIXELS {
        let rem_idx = shuffle.next_index();
        let logical_idx = map_remaining_slice(rem_idx, &sorted_kem_bs);
        let off = index_map.pixel_offset(logical_idx);
        for ch in 0..3 {
            let slot_bit = step * 3 + ch;
            let bit = extract_lsb(cover.pixels[off + ch]);
            if slot_bit < STAGE_A_BITS {
                stage_a_ct[slot_bit / 8] |= bit << (7 - (slot_bit % 8));
            } else {
                first_two_b_bits[slot_bit - STAGE_A_BITS] = bit;
            }
        }
    }

    let stage_a_aad =
        build_kem_stage_a_aad(&kem_bootstrap, cover.width, cover.height, eligible_pixels);
    let stage_a_pt = decrypt_aead(&keys.k_hdr, nonce, &stage_a_aad, &stage_a_ct)
        .map_err(|_| CoreError::InvalidKeyOrNotContainer)?;

    let header = parse_and_validate_drop_stage_a(&stage_a_pt, SUITE_V2_ML_KEM, usable)?;

    let stage_b_ct_len = (header.body_len as usize) + AEAD_TAG_LEN;
    let total_keyed_bits =
        ((STAGE_A_CIPHERTEXT_LEN as u64) + u64::from(header.body_len) + (AEAD_TAG_LEN as u64)) * 8;
    let needed_keyed_pixels = total_keyed_bits.div_ceil(3) as u32;
    if needed_keyed_pixels > remaining_pixels / 16 {
        shuffle.switch_to_dense();
    }

    let mut stage_b_ct = vec![0u8; stage_b_ct_len];
    stage_b_ct[0] |= (first_two_b_bits[0] << 7) | (first_two_b_bits[1] << 6);

    let mut b_bit_idx = 2usize;
    let total_stage_b_bits = stage_b_ct_len * 8;
    for _ in STAGE_A_PIXELS..(needed_keyed_pixels as usize) {
        let rem_idx = shuffle.next_index();
        let logical_idx = map_remaining_slice(rem_idx, &sorted_kem_bs);
        let off = index_map.pixel_offset(logical_idx);
        for ch in 0..3 {
            if b_bit_idx >= total_stage_b_bits {
                break;
            }
            let bit = extract_lsb(cover.pixels[off + ch]);
            stage_b_ct[b_bit_idx / 8] |= bit << (7 - (b_bit_idx % 8));
            b_bit_idx += 1;
        }
    }

    let stage_b_aad = build_kem_stage_b_aad(&stage_a_aad, &stage_a_ct);
    let stage_b_pt = decrypt_aead(&keys.k_body, nonce, &stage_b_aad, &stage_b_ct)
        .map_err(|_| CoreError::CorruptedContainer("Stage B authentication failed".into()))?;

    let payload_bytes = decode_stage_b_body(
        stage_b_pt,
        header.flags,
        header.body_len,
        header.uncompressed_len,
    )?;

    Payload::decode(header.payload_kind, &payload_bytes)
}

// ============================================================================
// Unified `v1` + `v2` Password Open & Strict Verification (Spec §4.2.8)
// ============================================================================

fn build_verified_full(
    format_version: u8,
    payload: &Payload,
    kdf_profile: KdfProfile,
    share_meta: Option<PartialShareInfo>,
    valid_share_count: usize,
) -> CoreResult<VerifiedContainer> {
    match payload {
        Payload::Bip39Wallet(wallet) => {
            let _mnemonic_check = entropy_to_mnemonic(&wallet.entropy)?;
            let word_count =
                WordCount::from_entropy_len(wallet.entropy.len()).map(WordCount::word_count);
            Ok(VerifiedContainer::Full {
                format_version,
                payload_kind: PAYLOAD_KIND_WALLET,
                label: if wallet.label.is_empty() {
                    None
                } else {
                    Some(wallet.label.clone())
                },
                filename: None,
                word_count,
                kdf_profile,
                share_meta,
                valid_share_count,
            })
        }
        Payload::SecretText(secret) => Ok(VerifiedContainer::Full {
            format_version,
            payload_kind: PAYLOAD_KIND_TEXT,
            label: if secret.label.is_empty() {
                None
            } else {
                Some(secret.label.clone())
            },
            filename: None,
            word_count: None,
            kdf_profile,
            share_meta,
            valid_share_count,
        }),
        Payload::File(file) => Ok(VerifiedContainer::Full {
            format_version,
            payload_kind: PAYLOAD_KIND_FILE,
            label: None,
            filename: Some(file.filename.clone()),
            word_count: None,
            kdf_profile,
            share_meta,
            valid_share_count,
        }),
        Payload::ShamirShare(_) => Err(CoreError::CorruptedContainer(
            "unexpected unresolved ShamirShare payload".into(),
        )),
    }
}

/// Unified password container opener supporting `v2` single/deniable drops, `v1` single vaults,
/// and `v1` M-of-N Shamir split vaults (with resilient recovery when `>= M` valid shares remain).
///
/// Never discloses primary/decoy vs. hidden layer identity for `v2` drops, and executes Argon2id
/// at most once per candidate KDF profile per image.
pub fn open_password_container(
    images: &[&[u8]],
    password: &str,
    kdf_mode: KdfDecodeMode,
) -> Result<OpenedContainer, MultiImageError> {
    if images.is_empty() {
        return Err(MultiImageError {
            error: CoreError::InvalidPayload("at least one container image is required".into()),
            image_errors: Vec::new(),
        });
    }
    if password.is_empty() {
        return Err(MultiImageError {
            error: CoreError::InvalidPasswordOrNotContainer,
            image_errors: Vec::new(),
        });
    }

    if images.len() == 1 {
        let cover = decode_vault_png(images[0]).map_err(|err| MultiImageError {
            image_errors: vec![(0, err.clone())],
            error: err,
        })?;
        let (decoded, kdf_profile) = decode_single_password_image(&cover, password, kdf_mode)
            .map_err(|err| MultiImageError {
                image_errors: vec![(0, err.clone())],
                error: err,
            })?;
        return match decoded {
            SingleDecoded::DropV2(payload) => Ok(OpenedContainer::DropV2 {
                payload,
                kdf_profile,
            }),
            SingleDecoded::VaultV1(Payload::ShamirShare(ref s)) => Err(MultiImageError {
                error: CoreError::InsufficientShares {
                    provided: 1,
                    required: s.threshold,
                },
                image_errors: Vec::new(),
            }),
            SingleDecoded::VaultV1(payload) => Ok(OpenedContainer::VaultV1 {
                payload,
                kdf_profile,
                valid_share_count: 0,
                share_meta: None,
                skipped_images: Vec::new(),
            }),
        };
    }

    let mut decoded_shares: Vec<(usize, Payload)> = Vec::with_capacity(images.len());
    let mut failed: Vec<(usize, CoreError)> = Vec::new();
    let mut first_kdf_profile: Option<KdfProfile> = None;

    for (idx, img_bytes) in images.iter().enumerate() {
        let cover = match decode_vault_png(img_bytes) {
            Ok(c) => c,
            Err(err) => {
                failed.push((idx, err));
                continue;
            }
        };
        match decode_single_password_image(&cover, password, kdf_mode) {
            Ok((SingleDecoded::VaultV1(payload @ Payload::ShamirShare(_)), profile)) => {
                first_kdf_profile.get_or_insert(profile);
                decoded_shares.push((idx, payload));
            }
            Ok((SingleDecoded::DropV2(_), _)) | Ok((SingleDecoded::VaultV1(_), _)) => {
                let err = CoreError::ShamirMetadataMismatch(
                    "multi-image password open is only for v1 Shamir splits; \
                     open single drops/vaults one image at a time"
                        .into(),
                );
                let mut image_errors = failed;
                image_errors.push((idx, err.clone()));
                image_errors.sort_by_key(|(i, _)| *i);
                return Err(MultiImageError {
                    error: err,
                    image_errors,
                });
            }
            Err(err) => failed.push((idx, err)),
        }
    }

    if decoded_shares.is_empty() {
        let primary = failed[0].1.clone();
        return Err(MultiImageError {
            error: primary,
            image_errors: failed,
        });
    }

    let indexed_decoded: Vec<(usize, &Payload)> =
        decoded_shares.iter().map(|(idx, p)| (*idx, p)).collect();
    let valid_share_count = indexed_decoded.len();
    let (payload, first_info) = match reconstruct_shamir_shares_indexed(&indexed_decoded) {
        Ok(res) => res,
        Err(mut err) => {
            err.image_errors.extend(failed);
            err.image_errors.sort_by_key(|(idx, _)| *idx);
            return Err(err);
        }
    };

    Ok(OpenedContainer::VaultV1 {
        payload,
        kdf_profile: first_kdf_profile.expect("at least one decoded share sets kdf_profile"),
        valid_share_count,
        share_meta: Some(first_info),
        skipped_images: failed,
    })
}

/// Strictly verifies one or more password-protected containers (`v2` drop, `v1` single vault,
/// or `v1` Shamir split shares) without returning secret payload contents or disclosing
/// primary/decoy vs. hidden layer identity.
///
/// Runs strict two-phase validation: Phase 1 validates ALL PNG headers via [`decode_vault_png`]
/// before running any Argon2id, and Phase 2 decodes EVERY image via
/// [`decode_single_password_image`] (failing immediately if any image is invalid).
pub fn verify_password_container(
    images: &[&[u8]],
    password: &str,
    kdf_mode: KdfDecodeMode,
    partial: bool,
) -> Result<VerifiedContainer, MultiImageError> {
    if images.is_empty() {
        return Err(MultiImageError {
            error: CoreError::InvalidPayload("at least one container image is required".into()),
            image_errors: Vec::new(),
        });
    }
    if password.is_empty() {
        return Err(MultiImageError {
            error: CoreError::InvalidPasswordOrNotContainer,
            image_errors: Vec::new(),
        });
    }

    // Phase 1: strict lossless PNG validation on ALL inputs BEFORE running any Argon2id.
    let mut covers = Vec::with_capacity(images.len());
    let mut png_errors = Vec::new();
    for (idx, img_bytes) in images.iter().enumerate() {
        match decode_vault_png(img_bytes) {
            Ok(cover) => covers.push((idx, cover)),
            Err(err) => png_errors.push((idx, err)),
        }
    }
    if !png_errors.is_empty() {
        let primary = png_errors[0].1.clone();
        return Err(MultiImageError {
            error: primary,
            image_errors: png_errors,
        });
    }

    // Phase 2: strictly decode EVERY image (zero silent skipping).
    let mut decoded: Vec<(usize, SingleDecoded, KdfProfile)> = Vec::with_capacity(covers.len());
    let mut decode_errors = Vec::new();
    for (idx, cover) in &covers {
        match decode_single_password_image(cover, password, kdf_mode) {
            Ok((item, profile)) => decoded.push((*idx, item, profile)),
            Err(err) => decode_errors.push((*idx, err)),
        }
    }
    if !decode_errors.is_empty() {
        let primary = decode_errors[0].1.clone();
        return Err(MultiImageError {
            error: primary,
            image_errors: decode_errors,
        });
    }

    let first_kdf_profile = decoded[0].2;

    if partial {
        let mut indexed_v1: Vec<(usize, &Payload)> = Vec::with_capacity(decoded.len());
        for (idx, item, _) in &decoded {
            match item {
                SingleDecoded::DropV2(_) => {
                    let err = CoreError::ShamirMetadataMismatch(
                        "v2 drop container cannot be verified with --partial; \
                         re-run verify without --partial"
                            .into(),
                    );
                    return Err(MultiImageError {
                        image_errors: vec![(*idx, err.clone())],
                        error: err,
                    });
                }
                SingleDecoded::VaultV1(payload) => {
                    if !matches!(payload, Payload::ShamirShare(_)) {
                        let err = CoreError::ShamirMetadataMismatch(
                            "single-image (non-Shamir) vault cannot be verified with --partial; \
                             re-run verify without --partial"
                                .into(),
                        );
                        return Err(MultiImageError {
                            image_errors: vec![(*idx, err.clone())],
                            error: err,
                        });
                    }
                    indexed_v1.push((*idx, payload));
                }
            }
        }
        let shares = validate_partial_shares_indexed(&indexed_v1)?;
        return Ok(VerifiedContainer::PartialShares {
            shares,
            kdf_profile: first_kdf_profile,
        });
    }

    if decoded.len() == 1 {
        let (_, item, kdf_profile) = decoded.into_iter().next().expect("length checked to be 1");
        return match item {
            SingleDecoded::DropV2(payload) => {
                build_verified_full(DROP_VERSION, &payload, kdf_profile, None, 0).map_err(|error| {
                    MultiImageError {
                        error,
                        image_errors: Vec::new(),
                    }
                })
            }
            SingleDecoded::VaultV1(Payload::ShamirShare(ref s)) => Err(MultiImageError {
                error: CoreError::InsufficientShares {
                    provided: 1,
                    required: s.threshold,
                },
                image_errors: Vec::new(),
            }),
            SingleDecoded::VaultV1(payload) => {
                build_verified_full(CONTAINER_VERSION, &payload, kdf_profile, None, 0).map_err(
                    |error| MultiImageError {
                        error,
                        image_errors: Vec::new(),
                    },
                )
            }
        };
    }

    let mut indexed_v1: Vec<(usize, &Payload)> = Vec::with_capacity(decoded.len());
    for (idx, item, _) in &decoded {
        match item {
            SingleDecoded::VaultV1(payload @ Payload::ShamirShare(_)) => {
                indexed_v1.push((*idx, payload));
            }
            SingleDecoded::DropV2(_) | SingleDecoded::VaultV1(_) => {
                let err = CoreError::ShamirMetadataMismatch(
                    "multi-image password verify is only for v1 Shamir splits; \
                     verify single drops/vaults one image at a time"
                        .into(),
                );
                return Err(MultiImageError {
                    image_errors: vec![(*idx, err.clone())],
                    error: err,
                });
            }
        }
    }

    let valid_share_count = indexed_v1.len();
    let (payload, first_info) = reconstruct_shamir_shares_indexed(&indexed_v1)?;
    build_verified_full(
        CONTAINER_VERSION,
        &payload,
        first_kdf_profile,
        Some(first_info),
        valid_share_count,
    )
    .map_err(|error| MultiImageError {
        error,
        image_errors: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::format::seal_single;
    use crate::container::payload::{
        Bip39WalletPayload, FilePayload, SecretTextPayload, ShamirSharePayload,
    };
    use crate::crypto::shamir::PNSH_OVERHEAD;
    use crate::crypto::symmetric::{argon2_call_count, reset_argon2_call_count};
    use crate::stego::image_io::{
        canonical_pixel_hash, decode_vault_png, CoverColorType, PreservedPngChunks,
    };
    use rand_core::{Infallible, TryRng};

    struct DeterministicTestRng {
        stream: ChaCha20WordStream,
    }

    impl DeterministicTestRng {
        fn new(seed: [u8; 32]) -> Self {
            Self {
                stream: ChaCha20WordStream::new(&seed),
            }
        }
    }

    impl TryRng for DeterministicTestRng {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(self.stream.next_u32())
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            let lo = u64::from(self.stream.next_u32());
            let hi = u64::from(self.stream.next_u32());
            Ok(lo | (hi << 32))
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            let (chunks, rem) = dst.as_chunks_mut::<4>();
            for chunk in chunks {
                *chunk = self.stream.next_u32().to_le_bytes();
            }
            if !rem.is_empty() {
                let word = self.stream.next_u32().to_le_bytes();
                rem.copy_from_slice(&word[..rem.len()]);
            }
            Ok(())
        }
    }

    impl TryCryptoRng for DeterministicTestRng {}

    fn synthetic_rgb_cover(width: u32, height: u32, variant: u8) -> CoverImage {
        let mut pixels = Vec::with_capacity((width as usize) * (height as usize) * 3);
        for y in 0..height {
            for x in 0..width {
                pixels.push(
                    ((x.wrapping_mul(17) ^ y.wrapping_mul(31) ^ u32::from(variant)) & 0xFF) as u8,
                );
                pixels.push(
                    ((x.wrapping_mul(23).wrapping_add(y.wrapping_mul(13))
                        ^ u32::from(variant).wrapping_mul(7))
                        & 0xFF) as u8,
                );
                pixels.push(
                    ((x.wrapping_mul(41).wrapping_add(y.wrapping_mul(59))
                        ^ u32::from(variant).wrapping_mul(19))
                        & 0xFF) as u8,
                );
            }
        }
        CoverImage {
            width,
            height,
            color_type: CoverColorType::Rgb8,
            pixels,
            chunks: PreservedPngChunks::default(),
            warnings: Vec::new(),
        }
    }

    fn incompressible_bytes(seed: [u8; 32], len: usize) -> Vec<u8> {
        let mut stream = ChaCha20WordStream::new(&seed);
        let mut out = vec![0u8; len];
        let (chunks, rem) = out.as_chunks_mut::<4>();
        for chunk in chunks {
            *chunk = stream.next_u32().to_le_bytes();
        }
        if !rem.is_empty() {
            let w = stream.next_u32().to_le_bytes();
            rem.copy_from_slice(&w[..rem.len()]);
        }
        out
    }

    fn extract_bootstrap(
        cover: &CoverImage,
        index_map: &EligibleIndexMap,
    ) -> ([u8; BOOTSTRAP_BYTES], [u32; BOOTSTRAP_PIXELS]) {
        let eligible = index_map.eligible_count();
        let bs_slots = bootstrap_slots(cover.width, cover.height, eligible);
        let mut bootstrap = [0u8; BOOTSTRAP_BYTES];
        for bit_idx in 0..(BOOTSTRAP_BYTES * 8) {
            let pixel_slot = bs_slots[bit_idx / 3];
            let ch = bit_idx % 3;
            let off = index_map.pixel_offset(pixel_slot) + ch;
            let bit = extract_lsb(cover.pixels[off]);
            bootstrap[bit_idx / 8] |= bit << (7 - (bit_idx % 8));
        }
        (bootstrap, bs_slots)
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn test_v2_password_capacity_boundaries_and_overflow() {
        assert_eq!(usable_drop_primary_bytes(0), None);
        assert_eq!(usable_drop_hidden_bytes(0), None);
        assert_eq!(deniable_chaff_max_body_bytes(0), None);

        assert_eq!(usable_drop_primary_bytes(235), None);
        assert_eq!(usable_drop_hidden_bytes(235), None);
        assert_eq!(deniable_chaff_max_body_bytes(235), None);

        assert_eq!(usable_drop_primary_bytes(362), None);
        assert_eq!(usable_drop_hidden_bytes(362), None);
        assert_eq!(deniable_chaff_max_body_bytes(362), None);
        assert_eq!(PasswordDropCapacity::from_eligible_pixels(362), None);

        // Exact minimum P = 363 -> R = 256, R0 = 128, R1 = 128 -> 0 usable body bytes each.
        assert_eq!(usable_drop_primary_bytes(363), Some(0));
        assert_eq!(usable_drop_hidden_bytes(363), Some(0));
        assert_eq!(deniable_chaff_max_body_bytes(363), Some(0));
        assert_eq!(
            PasswordDropCapacity::from_eligible_pixels(363),
            Some(PasswordDropCapacity {
                primary_usable_bytes: 0,
                hidden_usable_bytes: 0,
                primary_max_text_bytes: 0,
                primary_max_file_bytes: 0,
                hidden_max_text_bytes: 0,
                hidden_max_file_bytes: 0,
                chaff_max_body_bytes: 0,
            })
        );

        // Asymmetric odd R: P = 368 -> R = 261, R0 = 131 (393/8 - 48 = 1), R1 = 130 (390/8 - 48 = 0).
        assert_eq!(usable_drop_primary_bytes(368), Some(1));
        assert_eq!(usable_drop_hidden_bytes(368), Some(0));

        // Overflow guard on u64::MAX (checked_mul(3)).
        assert_eq!(usable_drop_primary_bytes(u64::MAX), None);
        assert_eq!(usable_drop_hidden_bytes(u64::MAX), None);
        assert_eq!(deniable_chaff_max_body_bytes(u64::MAX), None);

        // Chaff cap checks: 0 on P = 400, capped at 65_536 on P = 12_000_000.
        assert_eq!(deniable_chaff_max_body_bytes(400), Some(0));
        assert_eq!(
            deniable_chaff_max_body_bytes(12_000_000),
            Some(MAX_CHAFF_BODY_BYTES)
        );
        assert_eq!(MAX_CHAFF_BODY_BYTES, 65_536);

        // Sealing on P = 362 cover must return InsufficientCapacity.
        let mut pixels = vec![128u8; 20 * 19 * 4]; // 380 pixels
        for p in 0..18 {
            pixels[p * 4 + 3] = 0; // 380 - 18 = 362 eligible pixels
        }
        let small_cover = CoverImage {
            width: 20,
            height: 19,
            color_type: CoverColorType::Rgba8,
            pixels,
            chunks: PreservedPngChunks::default(),
            warnings: Vec::new(),
        };
        let payload = Payload::SecretText(SecretTextPayload {
            label: String::new(),
            text: String::new(),
        });
        let mut rng = DeterministicTestRng::new([0x10u8; 32]);
        let err = seal_drop_password(
            &small_cover,
            &payload,
            "strong-pass",
            KdfProfile::FastTest,
            false,
            &mut rng,
        )
        .expect_err("P = 362 cover must fail");
        assert!(matches!(err, CoreError::InsufficientCapacity(_)));
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn test_estimate_drop_body_len_matches_sealed_and_compressible_chaff_bound() {
        // 1. Compressible 200 KiB repeated text compresses to < 1 KiB.
        let compressible = Payload::SecretText(SecretTextPayload {
            label: "compressible".into(),
            text: "A".repeat(200 * 1024),
        });
        let est_compressible =
            estimate_drop_body_len(&compressible).expect("estimate compressible should succeed");
        assert!(
            est_compressible < 1024,
            "expected 200 KiB repeated text to compress below 1 KiB, got {est_compressible}"
        );

        let cover = synthetic_rgb_cover(256, 256, 7);
        let eligible = 256u64 * 256u64;
        let chaff_max = deniable_chaff_max_body_bytes(eligible).expect("chaff max");
        assert!(
            est_compressible <= chaff_max,
            "compressed 200 KiB payload ({est_compressible} B) should fit inside 256x256 chaff max ({chaff_max} B)"
        );

        let decoy = Payload::SecretText(SecretTextPayload {
            label: "decoy".into(),
            text: "just a grocery list".into(),
        });
        let est_decoy = estimate_drop_body_len(&decoy).expect("estimate decoy");

        let mut rng = DeterministicTestRng::new([0x21u8; 32]);
        let (png_bytes, report) = seal_drop_deniable(
            &cover,
            &decoy,
            "decoy-password-1",
            &compressible,
            "real-password-2",
            KdfProfile::FastTest,
            false,
            &mut rng,
        )
        .expect("sealing 200 KiB compressible hidden payload on 256x256 should succeed");

        assert_eq!(report.deniable_within_chaff_range, Some(true));
        assert_eq!(report.hidden_compressed, Some(true));

        let r = eligible - (BOOTSTRAP_PIXELS as u64);
        let r0 = r.div_ceil(2);
        let r1 = r / 2;
        let expected_primary_rate = ((48 + est_decoy) * 8) as f64 / (3 * r0) as f64;
        let expected_hidden_rate = ((48 + est_compressible) * 8) as f64 / (3 * r1) as f64;
        assert_eq!(report.primary_pool_fill_rate, Some(expected_primary_rate));
        assert_eq!(report.hidden_pool_fill_rate, Some(expected_hidden_rate));

        let decoded_cover = decode_vault_png(&png_bytes).expect("decode png");
        let (decoded, profile) = decode_single_password_image(
            &decoded_cover,
            "real-password-2",
            KdfDecodeMode::Explicit(KdfProfile::FastTest),
        )
        .expect("open hidden 200 KiB payload");
        assert_eq!(profile, KdfProfile::FastTest);
        assert_eq!(decoded, SingleDecoded::DropV2(compressible));

        // 2. Incompressible file payload: estimate equals raw encoded length, compressed == false.
        let random_data = incompressible_bytes([0x99u8; 32], 300);
        let incompressible = Payload::File(FilePayload {
            filename: "blob.bin".into(),
            data: random_data,
        });
        let raw_encoded_len = incompressible.encode().expect("encode").len() as u64;
        let est_incomp = estimate_drop_body_len(&incompressible).expect("estimate incompressible");
        assert_eq!(est_incomp, raw_encoded_len);

        let mut rng2 = DeterministicTestRng::new([0x22u8; 32]);
        let (_png2, report2) = seal_drop_password(
            &cover,
            &incompressible,
            "pw-incompressible",
            KdfProfile::FastTest,
            false,
            &mut rng2,
        )
        .expect("seal incompressible");
        assert!(!report2.compressed);
        assert_eq!(
            report2.primary_pool_fill_rate,
            Some(((48 + est_incomp) * 8) as f64 / (3 * r0) as f64)
        );

        // 3. Bip39Wallet and ShamirShare rejected by estimate_drop_body_len.
        let wallet = Payload::Bip39Wallet(Bip39WalletPayload {
            entropy: vec![0x11; 16],
            passphrase: None,
            label: String::new(),
            notes: String::new(),
        });
        assert!(matches!(
            estimate_drop_body_len(&wallet),
            Err(CoreError::InvalidPayload(_))
        ));
        let share = Payload::ShamirShare(ShamirSharePayload {
            vault_id: [0x22; 16],
            threshold: 2,
            total: 3,
            index: 1,
            share_bytes: vec![0x33; PNSH_OVERHEAD],
        });
        assert!(matches!(
            estimate_drop_body_len(&share),
            Err(CoreError::InvalidPayload(_))
        ));
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn test_seal_drop_password_roundtrip_and_pool1_chaff() {
        let cover = synthetic_rgb_cover(128, 128, 3);
        let text_payload = Payload::SecretText(SecretTextPayload {
            label: "note".into(),
            text: "single-layer v2 password drop message".into(),
        });
        let file_raw = Payload::File(FilePayload {
            filename: "rand.dat".into(),
            data: incompressible_bytes([0x55u8; 32], 256),
        });
        let file_comp = Payload::File(FilePayload {
            filename: "log.txt".into(),
            data: b"pentimento-repeated-log-entry\n".repeat(40),
        });

        for (idx, payload) in [&text_payload, &file_raw, &file_comp].iter().enumerate() {
            let mut rng = DeterministicTestRng::new([0x30u8 + idx as u8; 32]);
            let mut replay_rng = DeterministicTestRng::new([0x30u8 + idx as u8; 32]);

            let (png_bytes, report) = seal_drop_password(
                &cover,
                payload,
                "single-drop-pw",
                KdfProfile::FastTest,
                false,
                &mut rng,
            )
            .expect("seal_drop_password should succeed");

            assert_eq!(report.deniable_within_chaff_range, None);
            assert_eq!(report.hidden_compressed, None);
            assert_eq!(report.kdf_profile, Some(KdfProfile::FastTest));
            assert_eq!(report.eligible_pixels, 128 * 128);

            let decoded_cover = decode_vault_png(&png_bytes).expect("decode png");
            let (opened, kdf) = decode_single_password_image(
                &decoded_cover,
                "single-drop-pw",
                KdfDecodeMode::Explicit(KdfProfile::FastTest),
            )
            .expect("decode single password drop");
            assert_eq!(kdf, KdfProfile::FastTest);
            assert_eq!(opened, SingleDecoded::DropV2((*payload).clone()));

            // Wrong password -> InvalidPasswordOrNotContainer.
            let wrong_err = decode_single_password_image(
                &decoded_cover,
                "wrong-password",
                KdfDecodeMode::Explicit(KdfProfile::FastTest),
            )
            .expect_err("wrong password must fail");
            assert_eq!(wrong_err, CoreError::InvalidPasswordOrNotContainer);

            // Replay exact normative CSPRNG draws to verify Pool 1 chaff placement & Pool 0 isolation.
            let mut salt = [0u8; 16];
            let mut nonce = [0u8; 24];
            let mut tb_seed = [0u8; 32];
            let mut chaff_key = [0u8; 32];
            replay_rng.try_fill_bytes(&mut salt).unwrap();
            replay_rng.try_fill_bytes(&mut nonce).unwrap();
            replay_rng.try_fill_bytes(&mut tb_seed).unwrap();
            replay_rng.try_fill_bytes(&mut chaff_key).unwrap();
            let chaff_upper = deniable_chaff_max_body_bytes(128 * 128).unwrap() as u32;
            let range = chaff_upper + 1;
            let threshold = range.wrapping_neg() % range;
            let chaff_body_len = loop {
                let x = replay_rng.try_next_u32().unwrap();
                if x >= threshold {
                    break x % range;
                }
            };

            let index_map = EligibleIndexMap::from_cover(&decoded_cover);
            let (bootstrap, bs_slots) = extract_bootstrap(&decoded_cover, &index_map);
            assert_eq!(&bootstrap[0..16], &salt);
            assert_eq!(&bootstrap[16..40], &nonce);

            let mut sorted_bs = bs_slots;
            sorted_bs.sort_unstable();
            let rem_pixels = (128u32 * 128u32) - (BOOTSTRAP_PIXELS as u32);
            let r0 = rem_pixels.div_ceil(2);
            let r1 = rem_pixels / 2;
            let part_key = blake3::derive_key(CTX_POOL_PARTITION, &bootstrap);
            let round_keys = feistel_round_keys(&part_key);

            let chaff_bits = 384u64 + 8 * u64::from(chaff_body_len);
            let needed_chaff_pixels = chaff_bits.div_ceil(3) as u32;
            let mut chaff_shuffle =
                PixelShuffle::new_for_count(r1, needed_chaff_pixels, &chaff_key);
            let mut expected_chaff_logical = std::collections::HashSet::new();
            for _ in 0..needed_chaff_pixels {
                let v = chaff_shuffle.next_index();
                let rem = feistel_permute(2 * v + 1, rem_pixels, &round_keys);
                expected_chaff_logical.insert(map_remaining_slice(rem, &sorted_bs));
            }

            let est_primary = estimate_drop_body_len(payload).unwrap();
            let primary_bits = (FIXED_LAYER_OVERHEAD_BYTES + est_primary) * 8;
            let needed_primary_pixels = primary_bits.div_ceil(3) as u32;
            let ikm_primary =
                derive_master_key("single-drop-pw", &salt, KdfProfile::FastTest).unwrap();
            let primary_keys = DropLayerKeys::primary_from_master(&ikm_primary);
            let mut primary_shuffle =
                PixelShuffle::new_for_count(r0, needed_primary_pixels, &primary_keys.k_stego);
            let mut expected_primary_logical = std::collections::HashSet::new();
            for _ in 0..needed_primary_pixels {
                let u = primary_shuffle.next_index();
                let rem = feistel_permute(2 * u, rem_pixels, &round_keys);
                expected_primary_logical.insert(map_remaining_slice(rem, &sorted_bs));
            }

            // Build exact Pool 0 and Pool 1 logical pixel sets.
            let mut pool0_set = std::collections::HashSet::new();
            for u in 0..r0 {
                let rem = feistel_permute(2 * u, rem_pixels, &round_keys);
                pool0_set.insert(map_remaining_slice(rem, &sorted_bs));
            }
            let mut pool1_set = std::collections::HashSet::new();
            for v in 0..r1 {
                let rem = feistel_permute(2 * v + 1, rem_pixels, &round_keys);
                pool1_set.insert(map_remaining_slice(rem, &sorted_bs));
            }

            // Every chaff logical index MUST be in Pool 1 and NEVER in Pool 0.
            for &chaff_logical in &expected_chaff_logical {
                assert!(pool1_set.contains(&chaff_logical));
                assert!(!pool0_set.contains(&chaff_logical));
            }

            // Verify unused Pool 0 pixels are completely untouched (chaff never leaks into Pool 0).
            for &logical in &pool0_set {
                let off = index_map.pixel_offset(logical);
                for ch in 0..3 {
                    let orig = cover.pixels[off + ch];
                    let stego = decoded_cover.pixels[off + ch];
                    let diff = orig.abs_diff(stego);
                    assert!(diff <= 1, "LSB matching must only modify by ±1, got {diff}");
                    if !expected_primary_logical.contains(&logical) {
                        assert_eq!(
                            orig, stego,
                            "unused Pool 0 pixel {logical} must remain completely untouched"
                        );
                    }
                }
            }

            // Verify Pool 1 receives ±1 modifications ONLY inside expected_chaff_logical,
            // and actually modifies a substantial fraction of those pixels.
            let mut pool1_modified_channels = 0usize;
            for &logical in &pool1_set {
                let off = index_map.pixel_offset(logical);
                let mut px_diff = false;
                for ch in 0..3 {
                    let orig = cover.pixels[off + ch];
                    let stego = decoded_cover.pixels[off + ch];
                    let diff = orig.abs_diff(stego);
                    assert!(diff <= 1, "LSB matching must only modify by ±1, got {diff}");
                    if diff == 1 {
                        px_diff = true;
                        pool1_modified_channels += 1;
                    }
                }
                if !expected_chaff_logical.contains(&logical) {
                    assert!(
                        !px_diff,
                        "unused Pool 1 pixel {logical} must remain completely untouched"
                    );
                }
            }
            assert!(
                pool1_modified_channels > 100,
                "Pool 1 chaff must actually modify channels (got {pool1_modified_channels})"
            );

            // Check reported hidden_pool_fill_rate and combined fill_rate match chaff_body_len.
            assert_eq!(
                report.hidden_pool_fill_rate,
                Some(chaff_bits as f64 / (3 * u64::from(r1)) as f64)
            );
            let expected_combined = (320 + (48 + est_primary + 48 + u64::from(chaff_body_len)) * 8)
                as f64
                / (3 * 128u64 * 128u64) as f64;
            assert_eq!(report.fill_rate, expected_combined);
        }

        // Empty password rejected on seal and decode.
        let mut rng = DeterministicTestRng::new([0x39u8; 32]);
        assert_eq!(
            seal_drop_password(
                &cover,
                &text_payload,
                "",
                KdfProfile::FastTest,
                false,
                &mut rng
            )
            .expect_err("empty password must fail"),
            CoreError::InvalidPasswordOrNotContainer
        );
        assert_eq!(
            decode_single_password_image(&cover, "", KdfDecodeMode::Explicit(KdfProfile::FastTest))
                .expect_err("empty password on decode must fail"),
            CoreError::InvalidPasswordOrNotContainer
        );

        // Bip39Wallet and ShamirShare rejected with InvalidPayload.
        let wallet = Payload::Bip39Wallet(Bip39WalletPayload {
            entropy: vec![0xAA; 16],
            passphrase: None,
            label: String::new(),
            notes: String::new(),
        });
        assert!(matches!(
            seal_drop_password(
                &cover,
                &wallet,
                "valid-pw",
                KdfProfile::FastTest,
                false,
                &mut rng
            ),
            Err(CoreError::InvalidPayload(_))
        ));
        let share = Payload::ShamirShare(ShamirSharePayload {
            vault_id: [0xBB; 16],
            threshold: 2,
            total: 3,
            index: 1,
            share_bytes: vec![0xCC; PNSH_OVERHEAD],
        });
        assert!(matches!(
            seal_drop_password(
                &cover,
                &share,
                "valid-pw",
                KdfProfile::FastTest,
                false,
                &mut rng
            ),
            Err(CoreError::InvalidPayload(_))
        ));
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn test_seal_drop_deniable_roundtrip_chaff_bounds_and_tamper() {
        let cover = synthetic_rgb_cover(128, 128, 9);
        let decoy = Payload::SecretText(SecretTextPayload {
            label: "recipes".into(),
            text: "pancakes: flour, eggs, milk".into(),
        });
        let real = Payload::File(FilePayload {
            filename: "secret.bin".into(),
            data: incompressible_bytes([0x77u8; 32], 64),
        });

        let mut rng = DeterministicTestRng::new([0x40u8; 32]);
        let (png_bytes, report) = seal_drop_deniable(
            &cover,
            &decoy,
            "decoy-pw-alpha",
            &real,
            "real-pw-omega",
            KdfProfile::FastTest,
            false,
            &mut rng,
        )
        .expect("seal_drop_deniable should succeed");

        assert_eq!(report.kdf_profile, Some(KdfProfile::FastTest));
        assert_eq!(report.deniable_within_chaff_range, Some(true));
        assert_eq!(report.hidden_compressed, Some(false));

        let decoded_cover = decode_vault_png(&png_bytes).expect("decode png");

        // Opening with decoy_pw returns decoy; real_pw returns real; wrong pw fails.
        let (d_out, d_kdf) = decode_single_password_image(
            &decoded_cover,
            "decoy-pw-alpha",
            KdfDecodeMode::Explicit(KdfProfile::FastTest),
        )
        .expect("open decoy");
        assert_eq!(d_kdf, KdfProfile::FastTest);
        assert_eq!(d_out, SingleDecoded::DropV2(decoy.clone()));

        let (r_out, r_kdf) = decode_single_password_image(
            &decoded_cover,
            "real-pw-omega",
            KdfDecodeMode::Explicit(KdfProfile::FastTest),
        )
        .expect("open real");
        assert_eq!(r_kdf, KdfProfile::FastTest);
        assert_eq!(r_out, SingleDecoded::DropV2(real.clone()));

        assert_eq!(
            decode_single_password_image(
                &decoded_cover,
                "neither-password",
                KdfDecodeMode::Explicit(KdfProfile::FastTest),
            )
            .expect_err("wrong password must fail"),
            CoreError::InvalidPasswordOrNotContainer
        );

        // NFC vs NFD equal decoy & real passwords MUST be rejected with InvalidPayload BEFORE Argon2id.
        reset_argon2_call_count();
        let nfc_err = seal_drop_deniable(
            &cover,
            &decoy,
            "caf\u{00E9}",
            &real,
            "cafe\u{0301}",
            KdfProfile::FastTest,
            false,
            &mut rng,
        )
        .expect_err("NFC/NFD-equal decoy and real passwords must be rejected");
        assert!(matches!(nfc_err, CoreError::InvalidPayload(_)));
        assert_eq!(argon2_call_count(), 0);

        // Exact chaff_upper vs chaff_upper + 1 boundary test.
        let chaff_upper = deniable_chaff_max_body_bytes(128 * 128).unwrap() as usize;
        assert!(chaff_upper > 20);
        // File with 1-byte filename "a" has 9-byte overhead (4 + 1 + 4).
        let exact_fit_file = Payload::File(FilePayload {
            filename: "a".into(),
            data: incompressible_bytes([0x81u8; 32], chaff_upper - 9),
        });
        assert_eq!(
            estimate_drop_body_len(&exact_fit_file).unwrap() as usize,
            chaff_upper
        );
        let over_by_one_file = Payload::File(FilePayload {
            filename: "a".into(),
            data: incompressible_bytes([0x82u8; 32], chaff_upper + 1 - 9),
        });
        assert_eq!(
            estimate_drop_body_len(&over_by_one_file).unwrap() as usize,
            chaff_upper + 1
        );

        let (_, rep_eq) = seal_drop_deniable(
            &cover,
            &decoy,
            "decoy-bound",
            &exact_fit_file,
            "real-bound",
            KdfProfile::FastTest,
            false,
            &mut rng,
        )
        .expect("exact chaff_upper seal should succeed");
        assert_eq!(rep_eq.deniable_within_chaff_range, Some(true));

        let (_, rep_over) = seal_drop_deniable(
            &cover,
            &decoy,
            "decoy-bound",
            &over_by_one_file,
            "real-bound",
            KdfProfile::FastTest,
            false,
            &mut rng,
        )
        .expect("chaff_upper + 1 seal should succeed with warning flag");
        assert_eq!(rep_over.deniable_within_chaff_range, Some(false));

        // Single-bit tamper checks: bootstrap, Pool 0 (Stage A & Stage B), and Pool 1 (Stage A & Stage B).
        let index_map = EligibleIndexMap::from_cover(&decoded_cover);
        let (bootstrap, bs_slots) = extract_bootstrap(&decoded_cover, &index_map);
        let mut sorted_bs = bs_slots;
        sorted_bs.sort_unstable();
        let rem_pixels = (128u32 * 128u32) - (BOOTSTRAP_PIXELS as u32);
        let r0 = rem_pixels.div_ceil(2);
        let r1 = rem_pixels / 2;
        let part_key = blake3::derive_key(CTX_POOL_PARTITION, &bootstrap);
        let round_keys = feistel_round_keys(&part_key);

        // (a) Flip 1 LSB in bootstrap pixel -> both passwords fail AEAD.
        let mut tamper_bs = decoded_cover.clone();
        let bs_off = index_map.pixel_offset(bs_slots[0]);
        tamper_bs.pixels[bs_off] ^= 1;
        assert_eq!(
            decode_single_password_image(
                &tamper_bs,
                "decoy-pw-alpha",
                KdfDecodeMode::Explicit(KdfProfile::FastTest),
            )
            .expect_err("bootstrap tamper must break decoy"),
            CoreError::InvalidPasswordOrNotContainer
        );
        assert_eq!(
            decode_single_password_image(
                &tamper_bs,
                "real-pw-omega",
                KdfDecodeMode::Explicit(KdfProfile::FastTest),
            )
            .expect_err("bootstrap tamper must break real"),
            CoreError::InvalidPasswordOrNotContainer
        );

        // (b) Flip 1 LSB in Stage A and Stage B of Pool 0 -> decoy fails, real STILL succeeds.
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&bootstrap[0..16]);
        let ikm_decoy = derive_master_key("decoy-pw-alpha", &salt, KdfProfile::FastTest).unwrap();
        let k_stego_decoy = blake3::derive_key(CTX_PRIMARY_STEGO, &*ikm_decoy);
        let mut s0 = PixelShuffle::new(r0, &k_stego_decoy);
        let p0_draws: Vec<u32> = (0..90).map(|_| s0.next_index()).collect();
        let p0_stage_a_logical = pool_logical_index(
            p0_draws[0],
            LAYER_TAG_PRIMARY,
            rem_pixels,
            &round_keys,
            &sorted_bs,
        );
        let p0_stage_b_logical = pool_logical_index(
            p0_draws[STAGE_A_PIXELS],
            LAYER_TAG_PRIMARY,
            rem_pixels,
            &round_keys,
            &sorted_bs,
        );

        let mut tamper_p0_a = decoded_cover.clone();
        tamper_p0_a.pixels[index_map.pixel_offset(p0_stage_a_logical)] ^= 1;
        assert_eq!(
            decode_single_password_image(
                &tamper_p0_a,
                "decoy-pw-alpha",
                KdfDecodeMode::Explicit(KdfProfile::FastTest),
            )
            .expect_err("Pool 0 Stage A tamper must break decoy"),
            CoreError::InvalidPasswordOrNotContainer
        );
        assert_eq!(
            decode_single_password_image(
                &tamper_p0_a,
                "real-pw-omega",
                KdfDecodeMode::Explicit(KdfProfile::FastTest),
            )
            .expect("Pool 0 tamper must not affect Pool 1 real payload")
            .0,
            SingleDecoded::DropV2(real.clone())
        );

        let mut tamper_p0_b = decoded_cover.clone();
        tamper_p0_b.pixels[index_map.pixel_offset(p0_stage_b_logical)] ^= 1;
        assert!(matches!(
            decode_single_password_image(
                &tamper_p0_b,
                "decoy-pw-alpha",
                KdfDecodeMode::Explicit(KdfProfile::FastTest),
            ),
            Err(CoreError::CorruptedContainer(_))
        ));

        // (c) Flip 1 LSB in Stage A and Stage B of Pool 1 -> real fails, decoy STILL succeeds.
        let ikm_real = derive_master_key("real-pw-omega", &salt, KdfProfile::FastTest).unwrap();
        let k_stego_real = blake3::derive_key(CTX_HIDDEN_STEGO, &*ikm_real);
        let mut s1 = PixelShuffle::new(r1, &k_stego_real);
        let p1_draws: Vec<u32> = (0..90).map(|_| s1.next_index()).collect();
        let p1_stage_a_logical = pool_logical_index(
            p1_draws[0],
            LAYER_TAG_HIDDEN,
            rem_pixels,
            &round_keys,
            &sorted_bs,
        );
        let p1_stage_b_logical = pool_logical_index(
            p1_draws[STAGE_A_PIXELS],
            LAYER_TAG_HIDDEN,
            rem_pixels,
            &round_keys,
            &sorted_bs,
        );

        let mut tamper_p1_a = decoded_cover.clone();
        tamper_p1_a.pixels[index_map.pixel_offset(p1_stage_a_logical)] ^= 1;
        assert_eq!(
            decode_single_password_image(
                &tamper_p1_a,
                "real-pw-omega",
                KdfDecodeMode::Explicit(KdfProfile::FastTest),
            )
            .expect_err("Pool 1 Stage A tamper must break real"),
            CoreError::InvalidPasswordOrNotContainer
        );
        assert_eq!(
            decode_single_password_image(
                &tamper_p1_a,
                "decoy-pw-alpha",
                KdfDecodeMode::Explicit(KdfProfile::FastTest),
            )
            .expect("Pool 1 tamper must not affect Pool 0 decoy payload")
            .0,
            SingleDecoded::DropV2(decoy)
        );

        let mut tamper_p1_b = decoded_cover.clone();
        tamper_p1_b.pixels[index_map.pixel_offset(p1_stage_b_logical)] ^= 1;
        assert!(matches!(
            decode_single_password_image(
                &tamper_p1_b,
                "real-pw-omega",
                KdfDecodeMode::Explicit(KdfProfile::FastTest),
            ),
            Err(CoreError::CorruptedContainer(_))
        ));
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn test_decode_single_password_image_v1_single_argon2_pass() {
        let cover = synthetic_rgb_cover(64, 64, 5);
        let payload = Payload::SecretText(SecretTextPayload {
            label: "v1-compat".into(),
            text: "legacy v1 vault opened through v2 unified decoder".into(),
        });
        let mut rng = DeterministicTestRng::new([0x55u8; 32]);
        let (png_bytes, _) = seal_single(
            &cover,
            &payload,
            "v1-vault-pw",
            KdfProfile::FastTest,
            false,
            &mut rng,
        )
        .expect("seal_single v1");
        let decoded_cover = decode_vault_png(&png_bytes).expect("decode v1 png");

        reset_argon2_call_count();
        let (opened, kdf) = decode_single_password_image(
            &decoded_cover,
            "v1-vault-pw",
            KdfDecodeMode::Explicit(KdfProfile::FastTest),
        )
        .expect("decode v1 via decode_single_password_image");
        assert_eq!(argon2_call_count(), 1, "Argon2id must run exactly once");
        assert_eq!(kdf, KdfProfile::FastTest);
        assert_eq!(opened, SingleDecoded::VaultV1(payload));
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn test_v2_password_and_deniable_cross_arch_determinism() {
        let cover = synthetic_rgb_cover(64, 64, 11);
        let payload = Payload::SecretText(SecretTextPayload {
            label: "det".into(),
            text: "deterministic v2 drop test".into(),
        });
        let mut rng_a = DeterministicTestRng::new([0x61u8; 32]);
        let mut rng_b = DeterministicTestRng::new([0x61u8; 32]);

        let (png_a, rep_a) = seal_drop_password(
            &cover,
            &payload,
            "det-pw",
            KdfProfile::FastTest,
            false,
            &mut rng_a,
        )
        .expect("seal a");
        let (png_b, rep_b) = seal_drop_password(
            &cover,
            &payload,
            "det-pw",
            KdfProfile::FastTest,
            false,
            &mut rng_b,
        )
        .expect("seal b");
        assert_eq!(rep_a, rep_b);
        let hash_pw = canonical_pixel_hash(&decode_vault_png(&png_a).unwrap());
        assert_eq!(
            hash_pw,
            canonical_pixel_hash(&decode_vault_png(&png_b).unwrap())
        );

        let decoy = Payload::SecretText(SecretTextPayload {
            label: "d".into(),
            text: "decoy deterministic".into(),
        });
        let real = Payload::SecretText(SecretTextPayload {
            label: "r".into(),
            text: "real deterministic".into(),
        });
        let mut rng_c = DeterministicTestRng::new([0x62u8; 32]);
        let (png_den, _) = seal_drop_deniable(
            &cover,
            &decoy,
            "det-decoy-pw",
            &real,
            "det-real-pw",
            KdfProfile::FastTest,
            false,
            &mut rng_c,
        )
        .expect("seal deniable");
        let hash_den = canonical_pixel_hash(&decode_vault_png(&png_den).unwrap());
        assert_ne!(hash_pw, hash_den);

        // Pin exact golden canonical pixel hashes so native 64-bit and wasm32 32-bit match bit-for-bit.
        const EXPECTED_HASH_PW: [u8; 32] = [
            0x31, 0x6c, 0x13, 0x19, 0xe0, 0xec, 0xf2, 0xbf, 0x72, 0x39, 0x95, 0x7c, 0x81, 0x31,
            0xd5, 0x23, 0x82, 0xfb, 0xc2, 0x90, 0xa8, 0x5b, 0x68, 0xee, 0x73, 0xf9, 0x89, 0xb5,
            0x21, 0xf3, 0x44, 0x49,
        ];
        const EXPECTED_HASH_DEN: [u8; 32] = [
            0x41, 0x7b, 0xe8, 0x57, 0xa0, 0x0a, 0xd2, 0xcb, 0xc4, 0x64, 0x82, 0x40, 0x51, 0xf6,
            0x1a, 0x9b, 0x60, 0x98, 0x3f, 0x2f, 0x1c, 0x6d, 0xc1, 0x94, 0x92, 0x6c, 0x1a, 0x27,
            0x7e, 0xcd, 0x7d, 0xf6,
        ];
        assert_eq!(hash_pw, EXPECTED_HASH_PW);
        assert_eq!(hash_den, EXPECTED_HASH_DEN);
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn test_dense_shuffle_crossover_and_stage_a_header_validation() {
        // 21x20 = 420 eligible pixels -> R = 313, R0 = 157, R1 = 156.
        // Needed keyed pixels (~150) >> pool_size / 16 (9), exercising dense PixelShuffle on both seal & open.
        let cover = synthetic_rgb_cover(21, 20, 15);
        let decoy = Payload::SecretText(SecretTextPayload {
            label: String::new(),
            text: String::new(),
        });
        let real = Payload::SecretText(SecretTextPayload {
            label: String::new(),
            text: "hi".into(),
        });
        let mut rng = DeterministicTestRng::new([0x77u8; 32]);
        let (png_bytes, report) = seal_drop_deniable(
            &cover,
            &decoy,
            "dense-decoy",
            &real,
            "dense-real",
            KdfProfile::FastTest,
            false,
            &mut rng,
        )
        .expect("dense deniable seal on 21x20 cover should succeed");
        assert!(report.primary_pool_fill_rate.unwrap() > 0.9);
        assert!(report.hidden_pool_fill_rate.unwrap() > 0.9);
        assert_eq!(report.deniable_within_chaff_range, Some(false));

        let decoded = decode_vault_png(&png_bytes).expect("decode dense png");
        assert_eq!(
            decode_single_password_image(
                &decoded,
                "dense-decoy",
                KdfDecodeMode::Explicit(KdfProfile::FastTest),
            )
            .expect("decode dense decoy")
            .0,
            SingleDecoded::DropV2(decoy)
        );
        assert_eq!(
            decode_single_password_image(
                &decoded,
                "dense-real",
                KdfDecodeMode::Explicit(KdfProfile::FastTest),
            )
            .expect("decode dense real")
            .0,
            SingleDecoded::DropV2(real)
        );

        // Stage A post-AEAD header validation checks.
        let valid_hdr =
            encode_drop_stage_a_plaintext(SUITE_V2_PASSWORD, PAYLOAD_KIND_TEXT, 0, 10, 10);
        assert!(parse_and_validate_drop_stage_a(&*valid_hdr, SUITE_V2_PASSWORD, 10).is_ok());

        let mut bad_magic = *valid_hdr;
        bad_magic[0] = b'X';
        assert!(matches!(
            parse_and_validate_drop_stage_a(&bad_magic, SUITE_V2_PASSWORD, 10),
            Err(CoreError::CorruptedContainer(_))
        ));

        let mut bad_ver = *valid_hdr;
        bad_ver[4] = 3;
        assert_eq!(
            parse_and_validate_drop_stage_a(&bad_ver, SUITE_V2_PASSWORD, 10).unwrap_err(),
            CoreError::UnsupportedVersion {
                version: 3,
                suite: SUITE_V2_PASSWORD
            }
        );

        let mut bad_suite = *valid_hdr;
        bad_suite[5] = 0x03;
        assert_eq!(
            parse_and_validate_drop_stage_a(&bad_suite, SUITE_V2_PASSWORD, 10).unwrap_err(),
            CoreError::UnsupportedVersion {
                version: DROP_VERSION,
                suite: 0x03
            }
        );

        // Wallet (1) and Shamir (4) kinds rejected in v2 drop header.
        let bad_kind_wallet = encode_drop_stage_a_plaintext(SUITE_V2_PASSWORD, 1, 0, 10, 10);
        assert!(matches!(
            parse_and_validate_drop_stage_a(&*bad_kind_wallet, SUITE_V2_PASSWORD, 10),
            Err(CoreError::CorruptedContainer(_))
        ));
        let bad_kind_shamir = encode_drop_stage_a_plaintext(SUITE_V2_PASSWORD, 4, 0, 10, 10);
        assert!(matches!(
            parse_and_validate_drop_stage_a(&*bad_kind_shamir, SUITE_V2_PASSWORD, 10),
            Err(CoreError::CorruptedContainer(_))
        ));

        // Reserved flags rejected.
        let bad_flags =
            encode_drop_stage_a_plaintext(SUITE_V2_PASSWORD, PAYLOAD_KIND_TEXT, 0x02, 10, 10);
        assert!(matches!(
            parse_and_validate_drop_stage_a(&*bad_flags, SUITE_V2_PASSWORD, 10),
            Err(CoreError::CorruptedContainer(_))
        ));

        // body_len > usable rejected.
        assert!(matches!(
            parse_and_validate_drop_stage_a(&*valid_hdr, SUITE_V2_PASSWORD, 9),
            Err(CoreError::CorruptedContainer(_))
        ));

        // uncompressed_len != body_len when flags == 0 rejected.
        let bad_uncomp_eq =
            encode_drop_stage_a_plaintext(SUITE_V2_PASSWORD, PAYLOAD_KIND_TEXT, 0, 10, 11);
        assert!(matches!(
            parse_and_validate_drop_stage_a(&*bad_uncomp_eq, SUITE_V2_PASSWORD, 100),
            Err(CoreError::CorruptedContainer(_))
        ));

        // uncompressed_len > MAX_UNCOMPRESSED_LEN rejected.
        let bad_max_uncomp = encode_drop_stage_a_plaintext(
            SUITE_V2_PASSWORD,
            PAYLOAD_KIND_TEXT,
            FLAG_COMPRESSED_DEFLATE,
            10,
            MAX_UNCOMPRESSED_LEN + 1,
        );
        assert!(matches!(
            parse_and_validate_drop_stage_a(&*bad_max_uncomp, SUITE_V2_PASSWORD, 100),
            Err(CoreError::CorruptedContainer(_))
        ));

        // Bounded DEFLATE inflate rejects trailing bytes (total_in < body_len) and length mismatches.
        let mut comp = Vec::new();
        {
            let mut enc = DeflateEncoder::new(&mut comp, Compression::new(6));
            enc.write_all(b"hello deflate world").unwrap();
            enc.finish().unwrap();
        }
        let exact_comp_len = comp.len() as u32;
        assert_eq!(
            &*decode_stage_b_body(
                Zeroizing::new(comp.clone()),
                FLAG_COMPRESSED_DEFLATE,
                exact_comp_len,
                19
            )
            .expect("exact deflate decode should succeed"),
            b"hello deflate world"
        );
        // Trailing garbage byte after valid deflate stream -> total_in != body_len.
        let mut with_trailing = comp.clone();
        with_trailing.push(0xFF);
        assert!(matches!(
            decode_stage_b_body(
                Zeroizing::new(with_trailing),
                FLAG_COMPRESSED_DEFLATE,
                exact_comp_len + 1,
                19
            ),
            Err(CoreError::CorruptedContainer(_))
        ));
        // Under-reported uncompressed_len -> extra decompressed byte detected.
        assert!(matches!(
            decode_stage_b_body(
                Zeroizing::new(comp.clone()),
                FLAG_COMPRESSED_DEFLATE,
                exact_comp_len,
                18
            ),
            Err(CoreError::CorruptedContainer(_))
        ));
        // Over-reported uncompressed_len -> filled < expected detected.
        assert!(matches!(
            decode_stage_b_body(
                Zeroizing::new(comp),
                FLAG_COMPRESSED_DEFLATE,
                exact_comp_len,
                20
            ),
            Err(CoreError::CorruptedContainer(_))
        ));
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn test_rgba_transparent_pixels_untouched_in_v2_drop() {
        let mut pixels = Vec::with_capacity(64 * 64 * 4);
        for y in 0..64u32 {
            for x in 0..64u32 {
                let is_transparent = (x + y) % 5 == 0;
                pixels.push(((x * 7 + y * 11) & 0xFF) as u8);
                pixels.push(((x * 13 + y * 17) & 0xFF) as u8);
                pixels.push(((x * 19 + y * 23) & 0xFF) as u8);
                pixels.push(if is_transparent { 0 } else { 200 });
            }
        }
        let cover = CoverImage {
            width: 64,
            height: 64,
            color_type: CoverColorType::Rgba8,
            pixels: pixels.clone(),
            chunks: PreservedPngChunks::default(),
            warnings: Vec::new(),
        };
        let decoy = Payload::SecretText(SecretTextPayload {
            label: "rgba-d".into(),
            text: "decoy rgba".into(),
        });
        let real = Payload::SecretText(SecretTextPayload {
            label: "rgba-r".into(),
            text: "real rgba".into(),
        });
        let mut rng = DeterministicTestRng::new([0x71u8; 32]);
        let (png_bytes, _) = seal_drop_deniable(
            &cover,
            &decoy,
            "rgba-decoy-pw",
            &real,
            "rgba-real-pw",
            KdfProfile::FastTest,
            false,
            &mut rng,
        )
        .expect("seal RGBA deniable drop");

        let decoded = decode_vault_png(&png_bytes).expect("decode RGBA png");
        for i in 0..(64 * 64) {
            let off = i * 4;
            // Alpha channel must never change.
            assert_eq!(decoded.pixels[off + 3], pixels[off + 3]);
            // Fully transparent pixels must remain completely untouched.
            if pixels[off + 3] == 0 {
                assert_eq!(&decoded.pixels[off..off + 4], &pixels[off..off + 4]);
            }
        }

        assert_eq!(
            decode_single_password_image(
                &decoded,
                "rgba-decoy-pw",
                KdfDecodeMode::Explicit(KdfProfile::FastTest),
            )
            .expect("open RGBA decoy")
            .0,
            SingleDecoded::DropV2(decoy)
        );
        assert_eq!(
            decode_single_password_image(
                &decoded,
                "rgba-real-pw",
                KdfDecodeMode::Explicit(KdfProfile::FastTest),
            )
            .expect("open RGBA real")
            .0,
            SingleDecoded::DropV2(real)
        );
    }

    #[cfg(feature = "pq-kem")]
    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn test_v2_kem_capacity_roundtrip_malleability_and_keyless_stealth() {
        use crate::crypto::pqc::{
            ml_kem_1024_decode_uniform, ml_kem_1024_keygen, MlKem1024DecapsulationKey,
            MlKem1024EncapsulationKey, KEMELEON_CT_LEN, ML_KEM_1024_DK_LEN, ML_KEM_1024_EK_LEN,
        };

        // 1. Capacity boundary and overflow checks.
        assert_eq!(SUITE_V2_ML_KEM, 0x03);
        assert_eq!(KEM_BOOTSTRAP_BYTES, 1896);
        assert_eq!(KEM_BOOTSTRAP_PIXELS, 5056);
        assert_eq!(MIN_DROP_KEM_PIXELS, 5184);

        assert_eq!(usable_kem_body_bytes(0), None);
        assert_eq!(usable_kem_body_bytes(5183), None);
        assert_eq!(usable_kem_body_bytes(5184), Some(0));
        assert_eq!(usable_kem_body_bytes(u64::MAX), None);
        assert_eq!(KemDropCapacity::from_eligible_pixels(5183), None);
        assert_eq!(KemDropCapacity::from_eligible_pixels(u64::MAX), None);

        let cap_256 = KemDropCapacity::from_eligible_pixels(256 * 256).expect("256x256 KEM cap");
        assert_eq!(
            cap_256.usable_body_bytes,
            ((65_536 - 5056) * 3) / 8 - FIXED_LAYER_OVERHEAD_BYTES
        );
        assert!((cap_256.baseline_fill_rate - (15_168.0 / 196_608.0)).abs() < 1e-12);

        // inspect_drop_capacity across < 363, 363..5183, and >= 5184 covers.
        let tiny_cover = synthetic_rgb_cover(18, 20, 1); // 360 < 363
        let tiny_info = inspect_drop_capacity(&tiny_cover).expect("inspect tiny cover");
        assert_eq!(tiny_info.eligible_pixels, 360);
        assert!(tiny_info.password_v2.is_none());
        assert!(tiny_info.kem_v2.is_none());

        let med_cover = synthetic_rgb_cover(64, 64, 2); // 4096 in [363, 5183]
        let med_info = inspect_drop_capacity(&med_cover).expect("inspect medium cover");
        assert_eq!(med_info.eligible_pixels, 4096);
        assert!(med_info.password_v2.is_some());
        assert!(med_info.kem_v2.is_none());

        let large_cover = synthetic_rgb_cover(128, 128, 3); // 16384 >= 5184
        let large_info = inspect_drop_capacity(&large_cover).expect("inspect large cover");
        assert_eq!(large_info.eligible_pixels, 16_384);
        assert!(large_info.password_v2.is_some());
        assert_eq!(
            large_info.kem_v2,
            KemDropCapacity::from_eligible_pixels(16_384)
        );

        // 2. Round-trip SecretText, File (raw), and File (compressed).
        let mut rng = DeterministicTestRng::new([0xA1u8; 32]);
        let (ek1, dk1) = ml_kem_1024_keygen(&mut rng).expect("keygen 1");
        let (ek2, dk2) = ml_kem_1024_keygen(&mut rng).expect("keygen 2");

        // Cover < 5184 pixels rejected on seal with InsufficientCapacity, and on open with InvalidKeyOrNotContainer.
        let text_payload = Payload::SecretText(SecretTextPayload {
            label: "kem-note".into(),
            text: "post-quantum covert message".into(),
        });
        assert!(matches!(
            seal_drop_kem(&med_cover, &ek1, &text_payload, false, &mut rng),
            Err(CoreError::InsufficientCapacity(_))
        ));
        let med_png = encode_cover_png(&med_cover, false).unwrap();
        assert_eq!(
            open_drop_kem(&med_png, &dk1),
            Err(CoreError::InvalidKeyOrNotContainer)
        );

        // Invalid ek rejected with PqcError; malformed dk rejected with PqcError.
        let bad_ek = MlKem1024EncapsulationKey([0xFFu8; ML_KEM_1024_EK_LEN]);
        assert!(matches!(
            seal_drop_kem(&large_cover, &bad_ek, &text_payload, false, &mut rng),
            Err(CoreError::PqcError(_))
        ));

        let file_raw = Payload::File(FilePayload {
            filename: "rand.bin".into(),
            data: incompressible_bytes([0xB2u8; 32], 256),
        });
        let file_comp = Payload::File(FilePayload {
            filename: "log.txt".into(),
            data: b"pentimento-ml-kem-compressible-line\n".repeat(40),
        });

        let mut text_png_saved = Vec::new();
        for (idx, (payload, expect_comp)) in [
            (&text_payload, false),
            (&file_raw, false),
            (&file_comp, true),
        ]
        .iter()
        .enumerate()
        {
            let (png, report) =
                seal_drop_kem(&large_cover, &ek1, payload, false, &mut rng).expect("seal_drop_kem");
            assert_eq!(report.compressed, *expect_comp);
            assert_eq!(report.primary_pool_fill_rate, None);
            assert_eq!(report.hidden_pool_fill_rate, None);
            assert_eq!(report.deniable_within_chaff_range, None);
            assert_eq!(report.kdf_profile, None);
            assert_eq!(report.hidden_compressed, None);
            assert_eq!(report.eligible_pixels, 16_384);

            let est_body = estimate_drop_body_len(payload).unwrap();
            let expected_fill = (15_168u64 + (FIXED_LAYER_OVERHEAD_BYTES + est_body) * 8) as f64
                / (3 * 16_384u64) as f64;
            assert!((report.fill_rate - expected_fill).abs() < 1e-12);

            let opened = open_drop_kem(&png, &dk1).expect("open_drop_kem");
            assert_eq!(opened, (*payload).clone());

            // Wrong dk -> InvalidKeyOrNotContainer.
            assert_eq!(
                open_drop_kem(&png, &dk2),
                Err(CoreError::InvalidKeyOrNotContainer)
            );

            if idx == 0 {
                text_png_saved = png;
            }
        }

        // Malformed dk -> PqcError.
        let malformed_dk = MlKem1024DecapsulationKey::from_bytes([0xFFu8; ML_KEM_1024_DK_LEN]);
        assert!(matches!(
            open_drop_kem(&text_png_saved, &malformed_dk),
            Err(CoreError::PqcError(_))
        ));

        // Bip39Wallet and ShamirShare rejected on seal_drop_kem.
        let wallet = Payload::Bip39Wallet(Bip39WalletPayload {
            entropy: vec![0x44; 16],
            passphrase: None,
            label: String::new(),
            notes: String::new(),
        });
        assert!(matches!(
            seal_drop_kem(&large_cover, &ek1, &wallet, false, &mut rng),
            Err(CoreError::InvalidPayload(_))
        ));
        let share = Payload::ShamirShare(ShamirSharePayload {
            vault_id: [0x11; 16],
            threshold: 2,
            total: 3,
            index: 1,
            share_bytes: vec![0x22; PNSH_OVERHEAD],
        });
        assert!(matches!(
            seal_drop_kem(&large_cover, &ek1, &share, false, &mut rng),
            Err(CoreError::InvalidPayload(_))
        ));

        // 3. Malleability test: flip a lifted S_11 preimage in kemeleon_ct so
        //    ml_kem_1024_decode_uniform produces the EXACT SAME 1568-byte ct, re-embed,
        //    and assert open_drop_kem STILL fails with InvalidKeyOrNotContainer (AAD binding!).
        let mut malleated_cover = decode_vault_png(&text_png_saved).expect("decode kem png");
        let index_map = EligibleIndexMap::from_cover(&malleated_cover);
        let eligible = index_map.eligible_count();
        let bs_slots = kem_bootstrap_slots(
            malleated_cover.width,
            malleated_cover.height,
            eligible,
            &ek1,
        );
        let mut kem_bs = [0u8; KEM_BOOTSTRAP_BYTES];
        for bit_idx in 0..(KEM_BOOTSTRAP_BYTES * 8) {
            let off = index_map.pixel_offset(bs_slots[bit_idx / 3]) + (bit_idx % 3);
            let bit = extract_lsb(malleated_cover.pixels[off]);
            kem_bs[bit_idx / 8] |= bit << (7 - (bit_idx % 8));
        }

        let orig_kemeleon: [u8; KEMELEON_CT_LEN] = kem_bs[..KEMELEON_CT_LEN].try_into().unwrap();
        let orig_ct = ml_kem_1024_decode_uniform(&orig_kemeleon);

        // Unpack base-3329 coefficients from orig_kemeleon.
        let mut limbs = [0u32; 468];
        for (limb, chunk) in limbs.iter_mut().zip(orig_kemeleon.as_chunks::<4>().0) {
            *limb = u32::from_le_bytes(*chunk);
        }
        let mut coeffs = [0u16; 1280];
        for c in &mut coeffs {
            let mut rem = 0u64;
            for limb in limbs.iter_mut().rev() {
                let acc = (rem << 32) | u64::from(*limb);
                *limb = (acc / 3329) as u32;
                rem = acc % 3329;
            }
            *c = rem as u16;
        }

        // Find a u-coefficient whose Compress_11 preimage set has size 2 and replace with its
        // smaller preimage so the repacked integer is guaranteed < 2^14976 (limbs[468] == 0).
        let compress_11 =
            |x: u16| -> u16 { ((((u32::from(x) << 11) + 1664) / 3329) as u16) & 0x7FF };
        let mut flipped = false;
        for c in coeffs.iter_mut().take(1024) {
            let target_u = compress_11(*c);
            let mut smaller_alt = None;
            for cand in 0..*c {
                if compress_11(cand) == target_u {
                    smaller_alt = Some(cand);
                    break;
                }
            }
            if let Some(alt) = smaller_alt {
                *c = alt;
                flipped = true;
                break;
            }
        }
        assert!(flipped, "must find a 2-preimage S_11 coefficient to flip");

        // Repack modified coefficients into kemeleon_ct_alt via Horner base-3329.
        let mut repacked = [0u32; 469];
        for &coeff in coeffs.iter().rev() {
            let mut carry = u64::from(coeff);
            for limb in &mut repacked {
                let acc = u64::from(*limb) * 3329 + carry;
                *limb = acc as u32;
                carry = acc >> 32;
            }
            assert_eq!(carry, 0);
        }
        assert_eq!(
            repacked[468], 0,
            "decreasing a coefficient must stay below 2^14976"
        );
        let mut kemeleon_alt = [0u8; KEMELEON_CT_LEN];
        for (dst, &limb) in kemeleon_alt
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(&repacked[..468])
        {
            *dst = limb.to_le_bytes();
        }

        assert_ne!(kemeleon_alt, orig_kemeleon);
        assert_eq!(
            ml_kem_1024_decode_uniform(&kemeleon_alt),
            orig_ct,
            "flipped S_11 preimage must decode to the exact same 1568-byte FIPS 203 ct"
        );

        let mut kem_bs_alt = kem_bs;
        kem_bs_alt[..KEMELEON_CT_LEN].copy_from_slice(&kemeleon_alt);
        for bit_idx in 0..(KEM_BOOTSTRAP_BYTES * 8) {
            let target_bit = (kem_bs_alt[bit_idx / 8] >> (7 - (bit_idx % 8))) & 1;
            let off = index_map.pixel_offset(bs_slots[bit_idx / 3]) + (bit_idx % 3);
            malleated_cover.pixels[off] = (malleated_cover.pixels[off] & !1) | target_bit;
        }
        let malleated_png = encode_cover_png(&malleated_cover, false).expect("encode malleated");
        assert_eq!(
            open_drop_kem(&malleated_png, &dk1),
            Err(CoreError::InvalidKeyOrNotContainer),
            "Stage A AAD must reject same-ct kemeleon_ct malleation"
        );

        // 4. Keyless stealth checks:
        //    (a) Distinct recipient keys produce distinct bootstrap coordinates.
        let bs_ek1 = kem_bootstrap_slots(256, 256, 256 * 256, &ek1);
        let bs_ek2 = kem_bootstrap_slots(256, 256, 256 * 256, &ek2);
        assert_ne!(bs_ek1, bs_ek2);

        //    (b) Residual variance at kem_bootstrap_slots(..., &ek_unrelated) on a stego cover
        //        matches clean cover random positions.
        let mut textured_pixels = Vec::with_capacity(256 * 256 * 3);
        let mut noise_stream = ChaCha20WordStream::new(&[0xE5u8; 32]);
        for _ in 0..(256 * 256) {
            let w = noise_stream.next_u32();
            // Moderate natural-like pixel noise centered around 128 (±16).
            let r = (112 + (w & 31)) as u8;
            let g = (112 + ((w >> 8) & 31)) as u8;
            let b = (112 + ((w >> 16) & 31)) as u8;
            textured_pixels.extend_from_slice(&[r, g, b]);
        }
        let clean_cover = CoverImage {
            width: 256,
            height: 256,
            color_type: CoverColorType::Rgb8,
            pixels: textured_pixels,
            chunks: PreservedPngChunks::default(),
            warnings: Vec::new(),
        };
        let (stego_png, _) = seal_drop_kem(&clean_cover, &ek1, &text_payload, false, &mut rng)
            .expect("seal stealth");
        let stego_cover = decode_vault_png(&stego_png).expect("decode stealth png");

        let residual_variance = |img: &CoverImage, slots: &[u32]| -> f64 {
            let mut sum = 0.0f64;
            let mut sum_sq = 0.0f64;
            let mut n = 0.0f64;
            let w = img.width;
            for &slot in slots {
                let x = slot % w;
                if x == 0 {
                    continue;
                }
                let off = (slot as usize) * 3;
                let prev_off = ((slot - 1) as usize) * 3;
                for ch in 0..3 {
                    let diff =
                        f64::from(img.pixels[off + ch]) - f64::from(img.pixels[prev_off + ch]);
                    sum += diff;
                    sum_sq += diff * diff;
                    n += 1.0;
                }
            }
            let mean = sum / n;
            (sum_sq / n) - mean * mean
        };

        // Random reference positions on the clean cover.
        let mut rand_shuffle = PixelShuffle::new(256 * 256, &[0x9Cu8; 32]);
        let rand_slots: Vec<u32> = (0..KEM_BOOTSTRAP_PIXELS)
            .map(|_| rand_shuffle.next_index())
            .collect();

        let var_stego_unrelated = residual_variance(&stego_cover, &bs_ek2);
        let var_clean_random = residual_variance(&clean_cover, &rand_slots);
        let rel_diff = (var_stego_unrelated - var_clean_random).abs() / var_clean_random;
        assert!(
            rel_diff < 0.05,
            "unrelated-key bootstrap residual variance ({var_stego_unrelated:.4}) should match clean cover random positions ({var_clean_random:.4}), rel_diff={rel_diff:.4}"
        );

        // Also check direct LSB-change rate on stego cover vs clean cover:
        // at bs_ek1 ~50% of channels changed, whereas at bs_ek2 change rate matches background (~fill_rate/2).
        let change_rate = |slots: &[u32]| -> f64 {
            let mut changed = 0usize;
            for &slot in slots {
                let off = (slot as usize) * 3;
                for ch in 0..3 {
                    if stego_cover.pixels[off + ch] != clean_cover.pixels[off + ch] {
                        changed += 1;
                    }
                }
            }
            (changed as f64) / ((slots.len() * 3) as f64)
        };
        let rate_true = change_rate(&bs_ek1);
        let rate_unrelated = change_rate(&bs_ek2);
        let rate_random = change_rate(&rand_slots);
        assert!(
            rate_true > 0.45 && rate_true < 0.55,
            "true recipient bootstrap slots should have ~50% channel changes, got {rate_true:.4}"
        );
        assert!(
            (rate_unrelated - rate_random).abs() < 0.02,
            "unrelated recipient slots ({rate_unrelated:.4}) must match random background ({rate_random:.4})"
        );
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn test_unified_open_and_strict_verify_single_argon2_and_shamir_rules() {
        use crate::container::format::seal_shamir;

        let cover_a = synthetic_rgb_cover(64, 64, 1);
        let cover_b = synthetic_rgb_cover(64, 64, 2);
        let cover_c = synthetic_rgb_cover(64, 64, 3);
        let plain_png = encode_cover_png(&synthetic_rgb_cover(64, 64, 4), false).unwrap();
        let pw = "unified-open-verify-pw";
        let mut rng = DeterministicTestRng::new([0xC1u8; 32]);

        // 0. Upfront guards (zero Argon2id calls).
        reset_argon2_call_count();
        let empty_err =
            open_password_container(&[], pw, KdfDecodeMode::Explicit(KdfProfile::FastTest))
                .expect_err("empty images must fail");
        assert!(matches!(empty_err.error, CoreError::InvalidPayload(_)));
        assert_eq!(argon2_call_count(), 0);

        let empty_pw_err = open_password_container(
            &[plain_png.as_slice()],
            "",
            KdfDecodeMode::Explicit(KdfProfile::FastTest),
        )
        .expect_err("empty password must fail");
        assert_eq!(empty_pw_err.error, CoreError::InvalidPasswordOrNotContainer);
        assert_eq!(argon2_call_count(), 0);

        assert!(matches!(
            verify_password_container(
                &[],
                pw,
                KdfDecodeMode::Explicit(KdfProfile::FastTest),
                false
            )
            .unwrap_err()
            .error,
            CoreError::InvalidPayload(_)
        ));
        assert_eq!(
            verify_password_container(
                &[plain_png.as_slice()],
                "",
                KdfDecodeMode::Explicit(KdfProfile::FastTest),
                false
            )
            .unwrap_err()
            .error,
            CoreError::InvalidPasswordOrNotContainer
        );
        assert_eq!(argon2_call_count(), 0);

        // 1. Open & verify v1 single vaults (Bip39Wallet, SecretText, File) with single Argon2 pass.
        let v1_wallet = Payload::Bip39Wallet(Bip39WalletPayload {
            entropy: vec![0x2A; 32], // 24 words
            passphrase: Some("25th-word".into()),
            label: "cold-wallet".into(),
            notes: "stored".into(),
        });
        let v1_text = Payload::SecretText(SecretTextPayload {
            label: "v1-note".into(),
            text: "legacy v1 secret".into(),
        });
        let v1_file = Payload::File(FilePayload {
            filename: "backup.bin".into(),
            data: vec![0x55; 128],
        });

        let (v1_wallet_png, _) = seal_single(
            &cover_a,
            &v1_wallet,
            pw,
            KdfProfile::FastTest,
            false,
            &mut rng,
        )
        .unwrap();
        let (v1_text_png, _) = seal_single(
            &cover_a,
            &v1_text,
            pw,
            KdfProfile::FastTest,
            false,
            &mut rng,
        )
        .unwrap();
        let (v1_file_png, _) = seal_single(
            &cover_a,
            &v1_file,
            pw,
            KdfProfile::FastTest,
            false,
            &mut rng,
        )
        .unwrap();

        for (png, expected_payload) in [
            (&v1_wallet_png, &v1_wallet),
            (&v1_text_png, &v1_text),
            (&v1_file_png, &v1_file),
        ] {
            reset_argon2_call_count();
            let opened = open_password_container(
                &[png.as_slice()],
                pw,
                KdfDecodeMode::Explicit(KdfProfile::FastTest),
            )
            .expect("open v1 single via unified open");
            assert_eq!(
                argon2_call_count(),
                1,
                "single-image open must run Argon2id exactly once"
            );
            assert_eq!(
                opened,
                OpenedContainer::VaultV1 {
                    payload: expected_payload.clone(),
                    kdf_profile: KdfProfile::FastTest,
                    valid_share_count: 0,
                    share_meta: None,
                    skipped_images: Vec::new(),
                }
            );
        }

        // Verify v1 single wallet reports format_version=1, word_count=Some(24), label=Some("cold-wallet").
        let verified_wallet = verify_password_container(
            &[v1_wallet_png.as_slice()],
            pw,
            KdfDecodeMode::Explicit(KdfProfile::FastTest),
            false,
        )
        .expect("verify v1 wallet");
        assert_eq!(
            verified_wallet,
            VerifiedContainer::Full {
                format_version: 1,
                payload_kind: crate::container::payload::PAYLOAD_KIND_WALLET,
                label: Some("cold-wallet".into()),
                filename: None,
                word_count: Some(24),
                kdf_profile: KdfProfile::FastTest,
                share_meta: None,
                valid_share_count: 0,
            }
        );

        // 2. Open & verify v2 single and v2 deniable drops (no layer disclosure).
        let decoy = Payload::SecretText(SecretTextPayload {
            label: "pub-note".into(),
            text: "decoy text".into(),
        });
        let real = Payload::File(FilePayload {
            filename: "real.dat".into(),
            data: vec![0x99; 40],
        });
        let (v2_den_png, _) = seal_drop_deniable(
            &cover_a,
            &decoy,
            pw,
            &real,
            "real-hidden-pw",
            KdfProfile::FastTest,
            false,
            &mut rng,
        )
        .unwrap();

        reset_argon2_call_count();
        let opened_decoy = open_password_container(
            &[v2_den_png.as_slice()],
            pw,
            KdfDecodeMode::Explicit(KdfProfile::FastTest),
        )
        .expect("open v2 decoy");
        assert_eq!(argon2_call_count(), 1);
        assert_eq!(
            opened_decoy,
            OpenedContainer::DropV2 {
                payload: decoy.clone(),
                kdf_profile: KdfProfile::FastTest,
            }
        );

        reset_argon2_call_count();
        let opened_real = open_password_container(
            &[v2_den_png.as_slice()],
            "real-hidden-pw",
            KdfDecodeMode::Explicit(KdfProfile::FastTest),
        )
        .expect("open v2 real");
        assert_eq!(argon2_call_count(), 1);
        assert_eq!(
            opened_real,
            OpenedContainer::DropV2 {
                payload: real.clone(),
                kdf_profile: KdfProfile::FastTest,
            }
        );

        assert_eq!(
            verify_password_container(
                &[v2_den_png.as_slice()],
                "real-hidden-pw",
                KdfDecodeMode::Explicit(KdfProfile::FastTest),
                false,
            )
            .expect("verify v2 hidden"),
            VerifiedContainer::Full {
                format_version: 2,
                payload_kind: PAYLOAD_KIND_FILE,
                label: None,
                filename: Some("real.dat".into()),
                word_count: None,
                kdf_profile: KdfProfile::FastTest,
                share_meta: None,
                valid_share_count: 0,
            }
        );

        // 3. v1 Shamir 2-of-3 rules: lone share, resilient open, strict verify, partial verify.
        let (share_pngs, vault_id, _) = seal_shamir(
            &[cover_a.clone(), cover_b.clone(), cover_c.clone()],
            &v1_wallet,
            pw,
            2,
            KdfProfile::FastTest,
            false,
            &mut rng,
        )
        .expect("seal 2-of-3 shamir");

        // Lone share -> InsufficientShares { provided: 1, required: 2 } on open & non-partial verify.
        let lone_open = open_password_container(
            &[share_pngs[0].as_slice()],
            pw,
            KdfDecodeMode::Explicit(KdfProfile::FastTest),
        )
        .expect_err("lone share must fail open");
        assert_eq!(
            lone_open.error,
            CoreError::InsufficientShares {
                provided: 1,
                required: 2
            }
        );

        let lone_verify = verify_password_container(
            &[share_pngs[0].as_slice()],
            pw,
            KdfDecodeMode::Explicit(KdfProfile::FastTest),
            false,
        )
        .expect_err("lone share must fail non-partial verify");
        assert_eq!(
            lone_verify.error,
            CoreError::InsufficientShares {
                provided: 1,
                required: 2
            }
        );

        // Resilient open: 2 valid shares + 1 plain cover succeeds and reports skipped index 2.
        let resilient = open_password_container(
            &[
                share_pngs[0].as_slice(),
                share_pngs[1].as_slice(),
                plain_png.as_slice(),
            ],
            pw,
            KdfDecodeMode::Explicit(KdfProfile::FastTest),
        )
        .expect("resilient shamir open should skip bad extra image");
        match resilient {
            OpenedContainer::VaultV1 {
                payload,
                kdf_profile,
                valid_share_count,
                share_meta,
                skipped_images,
            } => {
                assert_eq!(payload, v1_wallet);
                assert_eq!(kdf_profile, KdfProfile::FastTest);
                assert_eq!(valid_share_count, 2);
                let meta = share_meta.expect("share_meta");
                assert_eq!(meta.vault_id, vault_id);
                assert_eq!(meta.threshold, 2);
                assert_eq!(meta.total, 3);
                assert_eq!(
                    skipped_images,
                    vec![(2, CoreError::InvalidPasswordOrNotContainer)]
                );
            }
            other => panic!("expected VaultV1, got {other:?}"),
        }

        // Strict verify fails when any extra image is plain/corrupted.
        let strict_fail = verify_password_container(
            &[
                share_pngs[0].as_slice(),
                share_pngs[1].as_slice(),
                plain_png.as_slice(),
            ],
            pw,
            KdfDecodeMode::Explicit(KdfProfile::FastTest),
            false,
        )
        .expect_err("strict verify must reject any bad extra image");
        assert_eq!(strict_fail.error, CoreError::InvalidPasswordOrNotContainer);
        assert_eq!(
            strict_fail.image_errors,
            vec![(2, CoreError::InvalidPasswordOrNotContainer)]
        );

        // Phase 1 strict PNG check: non-PNG at index 1 aborts BEFORE any Argon2id call on index 0.
        reset_argon2_call_count();
        let phase1_err = verify_password_container(
            &[share_pngs[0].as_slice(), b"not-a-png"],
            pw,
            KdfDecodeMode::Explicit(KdfProfile::FastTest),
            false,
        )
        .expect_err("Phase 1 must reject non-PNG before Argon2id");
        assert_eq!(argon2_call_count(), 0);
        assert!(matches!(
            phase1_err.error,
            CoreError::LossyOrUnsupportedVaultImage(_)
        ));
        assert_eq!(phase1_err.image_errors.len(), 1);
        assert_eq!(phase1_err.image_errors[0].0, 1);

        // Full multi-image verify succeeds on 3 valid shares.
        let verified_shamir = verify_password_container(
            &[
                share_pngs[0].as_slice(),
                share_pngs[1].as_slice(),
                share_pngs[2].as_slice(),
            ],
            pw,
            KdfDecodeMode::Explicit(KdfProfile::FastTest),
            false,
        )
        .expect("full verify 3-of-3");
        match verified_shamir {
            VerifiedContainer::Full {
                format_version,
                payload_kind,
                label,
                filename,
                word_count,
                kdf_profile,
                share_meta,
                valid_share_count,
            } => {
                assert_eq!(format_version, 1);
                assert_eq!(payload_kind, crate::container::payload::PAYLOAD_KIND_WALLET);
                assert_eq!(label.as_deref(), Some("cold-wallet"));
                assert_eq!(filename, None);
                assert_eq!(word_count, Some(24));
                assert_eq!(kdf_profile, KdfProfile::FastTest);
                assert_eq!(valid_share_count, 3);
                assert_eq!(share_meta.expect("share_meta").vault_id, vault_id);
            }
            other => panic!("expected Full, got {other:?}"),
        }

        // partial == true on 1 share returns PartialShares; partial == true on 2 shares (>= M) fails.
        let partial_ok = verify_password_container(
            &[share_pngs[1].as_slice()],
            pw,
            KdfDecodeMode::Explicit(KdfProfile::FastTest),
            true,
        )
        .expect("partial verify on 1 share");
        assert_eq!(
            partial_ok,
            VerifiedContainer::PartialShares {
                shares: vec![PartialShareInfo {
                    vault_id,
                    threshold: 2,
                    total: 3,
                    index: 2,
                }],
                kdf_profile: KdfProfile::FastTest,
            }
        );

        let partial_ge_m = verify_password_container(
            &[share_pngs[0].as_slice(), share_pngs[1].as_slice()],
            pw,
            KdfDecodeMode::Explicit(KdfProfile::FastTest),
            true,
        )
        .expect_err("partial verify with k >= M must fail");
        assert!(matches!(
            partial_ge_m.error,
            CoreError::ShamirMetadataMismatch(_)
        ));

        // 4. Multi-image call containing a v2 drop -> ShamirMetadataMismatch with exact offending index.
        let multi_v2_open = open_password_container(
            &[share_pngs[0].as_slice(), v2_den_png.as_slice()],
            pw,
            KdfDecodeMode::Explicit(KdfProfile::FastTest),
        )
        .expect_err("multi-image open containing v2 drop must fail");
        assert!(matches!(
            multi_v2_open.error,
            CoreError::ShamirMetadataMismatch(_)
        ));
        assert_eq!(multi_v2_open.image_errors.len(), 1);
        assert_eq!(multi_v2_open.image_errors[0].0, 1);

        let multi_v2_verify = verify_password_container(
            &[share_pngs[0].as_slice(), v2_den_png.as_slice()],
            pw,
            KdfDecodeMode::Explicit(KdfProfile::FastTest),
            false,
        )
        .expect_err("multi-image verify containing v2 drop must fail");
        assert!(matches!(
            multi_v2_verify.error,
            CoreError::ShamirMetadataMismatch(_)
        ));
        assert_eq!(multi_v2_verify.image_errors.len(), 1);
        assert_eq!(multi_v2_verify.image_errors[0].0, 1);

        // partial == true on v2 drop or non-Shamir v1 vault -> ShamirMetadataMismatch with exact index.
        let partial_v2 = verify_password_container(
            &[v2_den_png.as_slice()],
            pw,
            KdfDecodeMode::Explicit(KdfProfile::FastTest),
            true,
        )
        .expect_err("partial verify on v2 drop must fail");
        assert!(matches!(
            partial_v2.error,
            CoreError::ShamirMetadataMismatch(_)
        ));
        assert_eq!(partial_v2.image_errors.len(), 1);
        assert_eq!(partial_v2.image_errors[0].0, 0);

        let partial_v1_single = verify_password_container(
            &[v1_text_png.as_slice()],
            pw,
            KdfDecodeMode::Explicit(KdfProfile::FastTest),
            true,
        )
        .expect_err("partial verify on non-Shamir v1 vault must fail");
        assert!(matches!(
            partial_v1_single.error,
            CoreError::ShamirMetadataMismatch(_)
        ));
        assert_eq!(partial_v1_single.image_errors.len(), 1);
        assert_eq!(partial_v1_single.image_errors[0].0, 0);
    }

    #[test]
    fn test_seal_drop_cover_helpers_match_png_wrappers() {
        let cover = synthetic_rgb_cover(32, 32, 7);
        let primary_payload = Payload::SecretText(SecretTextPayload {
            label: "lab".into(),
            text: "cover helper parity payload".into(),
        });
        let hidden_payload = Payload::SecretText(SecretTextPayload {
            label: String::new(),
            text: "hidden deniable parity payload".into(),
        });

        // 1. seal_drop_password_cover vs seal_drop_password
        let mut rng_a = DeterministicTestRng::new([0x11u8; 32]);
        let mut rng_b = DeterministicTestRng::new([0x11u8; 32]);
        let (stego_pw, report_pw_cover) = seal_drop_password_cover(
            &cover,
            &primary_payload,
            "pw-parity-1",
            KdfProfile::FastTest,
            &mut rng_a,
        )
        .expect("seal_drop_password_cover");
        let (png_pw, report_pw_png) = seal_drop_password(
            &cover,
            &primary_payload,
            "pw-parity-1",
            KdfProfile::FastTest,
            false,
            &mut rng_b,
        )
        .expect("seal_drop_password");
        assert_eq!(
            encode_cover_png(&stego_pw, false).expect("encode pw cover"),
            png_pw
        );
        assert_eq!(report_pw_cover, report_pw_png);

        // 2. seal_drop_deniable_cover vs seal_drop_deniable
        let mut rng_c = DeterministicTestRng::new([0x22u8; 32]);
        let mut rng_d = DeterministicTestRng::new([0x22u8; 32]);
        let (stego_den, report_den_cover) = seal_drop_deniable_cover(
            &cover,
            &primary_payload,
            "decoy-parity",
            &hidden_payload,
            "real-parity",
            KdfProfile::FastTest,
            &mut rng_c,
        )
        .expect("seal_drop_deniable_cover");
        let (png_den, report_den_png) = seal_drop_deniable(
            &cover,
            &primary_payload,
            "decoy-parity",
            &hidden_payload,
            "real-parity",
            KdfProfile::FastTest,
            false,
            &mut rng_d,
        )
        .expect("seal_drop_deniable");
        assert_eq!(
            encode_cover_png(&stego_den, false).expect("encode deniable cover"),
            png_den
        );
        assert_eq!(report_den_cover, report_den_png);

        // 3. seal_drop_kem_cover vs seal_drop_kem
        #[cfg(feature = "pq-kem")]
        {
            let kem_cover = synthetic_rgb_cover(90, 90, 9);
            let mut keygen_rng = DeterministicTestRng::new([0x33u8; 32]);
            let (ek, _dk) =
                crate::crypto::pqc::ml_kem_1024_keygen(&mut keygen_rng).expect("ml-kem keygen");

            let mut rng_e = DeterministicTestRng::new([0x44u8; 32]);
            let mut rng_f = DeterministicTestRng::new([0x44u8; 32]);
            let (stego_kem, report_kem_cover) =
                seal_drop_kem_cover(&kem_cover, &ek, &primary_payload, &mut rng_e)
                    .expect("seal_drop_kem_cover");
            let (png_kem, report_kem_png) =
                seal_drop_kem(&kem_cover, &ek, &primary_payload, false, &mut rng_f)
                    .expect("seal_drop_kem");
            assert_eq!(
                encode_cover_png(&stego_kem, false).expect("encode kem cover"),
                png_kem
            );
            assert_eq!(report_kem_cover, report_kem_png);
        }
    }
}
