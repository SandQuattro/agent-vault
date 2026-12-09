//! Frozen `v1` two-stage authenticated Pentimento vault container format.
//!
//! Wire layout (spec §4.2 & §4.3):
//! - **Bootstrap (40 bytes / 320 bits across 107 deterministic eligible pixels; slot 320 untouched):**
//!   `salt (16 B) || nonce (24 B)` — pure CSPRNG, zero plaintext magic or metadata.
//! - **Keyed bitstream (contiguous across remaining `P - 107` eligible pixels via `PixelShuffle`):**
//!   - **Stage A (32 bytes / 256 bits, first 86 keyed pixels; G & B of draw index 85 start Stage B):**
//!     XChaCha20-Poly1305(`k_hdr`, `nonce`, AAD = `bootstrap(40) || w(4) || h(4) || P(8)`) of 16-byte LE header:
//!     `magic("PNTM") || version(1) || suite(0x01) || payload_kind || flags || body_len(u32) || uncompressed_len(u32)`.
//!   - **Stage B (`body_len + 16` bytes):**
//!     XChaCha20-Poly1305(`k_body`, `nonce`, AAD = `stage_a_aad(56) || stage_a_ct(32)`) of raw or
//!     level-6 RFC 1951 DEFLATE compressed payload (outer compression disabled on `ShamirShare`).

use std::collections::HashSet;
use std::fmt;
use std::io::{Read, Write};

use flate2::{bufread::DeflateDecoder, write::DeflateEncoder, Compression};
use rand_core::TryCryptoRng;
use zeroize::Zeroizing;

use crate::container::payload::{
    max_raw_secret_bytes, Payload, ShamirSharePayload, PAYLOAD_KIND_FILE, PAYLOAD_KIND_SHAMIR,
    PAYLOAD_KIND_TEXT, PAYLOAD_KIND_WALLET, SHAMIR_PAYLOAD_OVERHEAD,
};
use crate::crypto::shamir::{
    combine_shares, decode_pnsh_envelope, encode_pnsh_envelope, split_secret, Share, PNSH_OVERHEAD,
};
use crate::crypto::symmetric::{
    decrypt_aead, derive_vault_keys, encrypt_aead, KdfProfile, VaultKeys,
};
use crate::stego::image_io::{
    canonical_pixel_hash, decode_vault_png, encode_cover_png, validate_cover_image, CoverImage,
};
use crate::stego::scatter::{
    bootstrap_slots, compute_fill_rate, embed_lsb_match, extract_lsb, map_remaining,
    usable_body_bytes, ChaCha20WordStream, EligibleIndexMap, PixelShuffle, BOOTSTRAP_BYTES,
    BOOTSTRAP_PIXELS, MIN_ELIGIBLE_PIXELS,
};
use crate::{CoreError, CoreResult};

/// Frozen `v1` inner encrypted container magic bytes (`"PNTM"`).
///
/// Appears strictly inside Stage A ciphertext — never in plaintext.
pub const CONTAINER_MAGIC: [u8; 4] = *b"PNTM";

/// Frozen `v1` container format version.
pub const CONTAINER_VERSION: u8 = 1;

/// Cipher suite identifier for Argon2id (`Version::V0x13`) + XChaCha20-Poly1305.
pub const SUITE_ARGON2_XCHACHA20: u8 = 0x01;

/// Maximum uncompressed payload byte length accepted by `v1` containers (64 MiB).
pub const MAX_UNCOMPRESSED_LEN: u32 = crate::MAX_UNCOMPRESSED_LEN;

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

/// Stage A AAD length: `bootstrap (40) || width (4) || height (4) || P_u64 (8)`.
const STAGE_A_AAD_LEN: usize = 56;

/// Stage B AAD length: `stage_a_aad (56) || stage_a_ciphertext (32)`.
const STAGE_B_AAD_LEN: usize = 88;

/// Stage A `flags` bit 0: Stage B body is compressed with raw RFC 1951 DEFLATE (level 6).
const FLAG_COMPRESSED_DEFLATE: u8 = 0x01;

/// KDF selection mode when opening or verifying a vault image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KdfDecodeMode {
    /// Try production interactive profiles in order: `[KdfProfile::Vault, KdfProfile::WasmInteractive]`.
    ///
    /// Once Stage A AEAD succeeds under a profile, that profile is committed for all subsequent
    /// validation and Stage B decryption (never retrying another profile).
    Auto,
    /// Try only the explicitly specified KDF profile (required for [`KdfProfile::Paranoid`]).
    Explicit(KdfProfile),
}

/// Summary metrics reported after sealing a cover image.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SealReport {
    /// Canonical v1 fill-rate metric `used_keyed_slots / total_keyed_slots`.
    pub fill_rate: f64,
    /// Count of eligible pixels (`P_u64`) in the cover image.
    pub eligible_pixels: u64,
    /// Argon2id KDF profile used to seal the image.
    pub kdf_profile: KdfProfile,
    /// Whether outer Stage B DEFLATE compression was applied (`false` for `ShamirShare`,
    /// which compresses inside the inner `PNSH` envelope instead).
    pub compressed: bool,
}

/// Non-secret metadata recovered from an authenticated Shamir split vault share.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PartialShareInfo {
    /// 16-byte CSPRNG vault identifier shared across all shares of a split.
    pub vault_id: [u8; 16],
    /// Minimum threshold `M` required to reconstruct (`2 <= M <= N <= 255`).
    pub threshold: u8,
    /// Total shares `N` created in the split (`M <= N <= 255`).
    pub total: u8,
    /// 1-based evaluation index of this share (`1..=N`).
    pub index: u8,
}

/// Exact capacity metrics for a decoded cover image (reusable by CLI `capacity` and callers).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapacityInfo {
    /// Cover width in pixels.
    pub width: u32,
    /// Cover height in pixels.
    pub height: u32,
    /// Eligible pixel count (`P_u64`, excluding `alpha == 0` on RGBA8).
    pub eligible_pixels: u64,
    /// Exact usable Stage B body bytes before the 16-byte Poly1305 tag.
    pub usable_body_bytes: u64,
    /// Maximum raw payload bytes for a single-image `Bip39Wallet` (after minimal framing).
    pub max_wallet_bytes: u64,
    /// Maximum raw payload bytes for a single-image `SecretText` (after minimal framing).
    pub max_text_bytes: u64,
    /// Maximum raw payload bytes for a single-image `File` (after minimal framing).
    pub max_file_bytes: u64,
    /// Maximum raw payload bytes for a Shamir-split `Bip39Wallet` share in this cover.
    pub max_shamir_wallet_bytes: u64,
    /// Maximum raw payload bytes for a Shamir-split `SecretText` share in this cover.
    pub max_shamir_text_bytes: u64,
    /// Maximum raw payload bytes for a Shamir-split `File` share in this cover.
    pub max_shamir_file_bytes: u64,
}

/// Decoded and validated Stage A header fields.
struct StageAHeader {
    payload_kind: u8,
    flags: u8,
    body_len: u32,
    uncompressed_len: u32,
}

/// Compute exact v1 capacity metrics for a decoded [`CoverImage`].
pub fn inspect_cover_capacity(cover: &CoverImage) -> CoreResult<CapacityInfo> {
    validate_cover_image(cover)?;
    let eligible_pixels = EligibleIndexMap::from_cover(cover).eligible_count();
    let usable = usable_body_bytes(eligible_pixels)?;
    Ok(CapacityInfo {
        width: cover.width,
        height: cover.height,
        eligible_pixels,
        usable_body_bytes: usable,
        max_wallet_bytes: max_raw_secret_bytes(usable, PAYLOAD_KIND_WALLET, false),
        max_text_bytes: max_raw_secret_bytes(usable, PAYLOAD_KIND_TEXT, false),
        max_file_bytes: max_raw_secret_bytes(usable, PAYLOAD_KIND_FILE, false),
        max_shamir_wallet_bytes: max_raw_secret_bytes(usable, PAYLOAD_KIND_WALLET, true),
        max_shamir_text_bytes: max_raw_secret_bytes(usable, PAYLOAD_KIND_TEXT, true),
        max_shamir_file_bytes: max_raw_secret_bytes(usable, PAYLOAD_KIND_FILE, true),
    })
}

fn build_stage_a_aad(
    bootstrap: &[u8; BOOTSTRAP_BYTES],
    width: u32,
    height: u32,
    eligible_pixels: u64,
) -> [u8; STAGE_A_AAD_LEN] {
    let mut aad = [0u8; STAGE_A_AAD_LEN];
    aad[0..40].copy_from_slice(bootstrap);
    aad[40..44].copy_from_slice(&width.to_le_bytes());
    aad[44..48].copy_from_slice(&height.to_le_bytes());
    aad[48..56].copy_from_slice(&eligible_pixels.to_le_bytes());
    aad
}

fn build_stage_b_aad(
    stage_a_aad: &[u8; STAGE_A_AAD_LEN],
    stage_a_ct: &[u8; STAGE_A_CIPHERTEXT_LEN],
) -> [u8; STAGE_B_AAD_LEN] {
    let mut aad = [0u8; STAGE_B_AAD_LEN];
    aad[0..STAGE_A_AAD_LEN].copy_from_slice(stage_a_aad);
    aad[STAGE_A_AAD_LEN..STAGE_B_AAD_LEN].copy_from_slice(stage_a_ct);
    aad
}

fn encode_stage_a_plaintext(
    payload_kind: u8,
    flags: u8,
    body_len: u32,
    uncompressed_len: u32,
) -> Zeroizing<[u8; STAGE_A_PLAINTEXT_LEN]> {
    let mut hdr = Zeroizing::new([0u8; STAGE_A_PLAINTEXT_LEN]);
    hdr[0..4].copy_from_slice(&CONTAINER_MAGIC);
    hdr[4] = CONTAINER_VERSION;
    hdr[5] = SUITE_ARGON2_XCHACHA20;
    hdr[6] = payload_kind;
    hdr[7] = flags;
    hdr[8..12].copy_from_slice(&body_len.to_le_bytes());
    hdr[12..16].copy_from_slice(&uncompressed_len.to_le_bytes());
    hdr
}

fn parse_and_validate_stage_a(plaintext: &[u8], usable_body: u64) -> CoreResult<StageAHeader> {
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
    if version != CONTAINER_VERSION || suite != SUITE_ARGON2_XCHACHA20 {
        return Err(CoreError::UnsupportedVersion { version, suite });
    }

    let payload_kind = plaintext[6];
    if !(PAYLOAD_KIND_WALLET..=PAYLOAD_KIND_SHAMIR).contains(&payload_kind) {
        return Err(CoreError::CorruptedContainer(format!(
            "invalid Stage A payload_kind: {payload_kind}"
        )));
    }

    let flags = plaintext[7];
    if (flags & !FLAG_COMPRESSED_DEFLATE) != 0 {
        return Err(CoreError::CorruptedContainer(format!(
            "unsupported reserved Stage A flags: 0x{flags:02x}"
        )));
    }
    if payload_kind == PAYLOAD_KIND_SHAMIR && (flags & FLAG_COMPRESSED_DEFLATE) != 0 {
        return Err(CoreError::CorruptedContainer(
            "outer DEFLATE compression is forbidden on ShamirShare containers".into(),
        ));
    }

    let body_len = u32::from_le_bytes([plaintext[8], plaintext[9], plaintext[10], plaintext[11]]);
    let uncompressed_len =
        u32::from_le_bytes([plaintext[12], plaintext[13], plaintext[14], plaintext[15]]);

    if u64::from(body_len) > usable_body {
        return Err(CoreError::CorruptedContainer(format!(
            "Stage A body_len ({body_len}) exceeds cover capacity ({usable_body})"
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

    Ok(StageAHeader {
        payload_kind,
        flags,
        body_len,
        uncompressed_len,
    })
}

/// Internal sealing primitive shared by [`seal_single`] (kinds `1..=3`) and [`seal_shamir`] (kind `4`).
fn seal_image_with_payload(
    cover: &CoverImage,
    payload: &Payload,
    password: &str,
    kdf: KdfProfile,
    keep_exif: bool,
    rng: &mut (impl TryCryptoRng + ?Sized),
) -> CoreResult<(Vec<u8>, SealReport)> {
    if password.is_empty() {
        return Err(CoreError::InvalidPasswordOrNotContainer);
    }

    validate_cover_image(cover)?;

    let index_map = EligibleIndexMap::from_cover(cover);
    let eligible_pixels = index_map.eligible_count();
    let usable = usable_body_bytes(eligible_pixels)?;

    let payload_kind = payload.kind();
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

    // Outer DEFLATE compression is applied iff strictly smaller on kinds 1..=3, and disabled on ShamirShare (kind 4).
    let (flags, body_bytes): (u8, Zeroizing<Vec<u8>>) = if payload_kind == PAYLOAD_KIND_SHAMIR {
        (0u8, raw_bytes)
    } else {
        let mut compressed = Zeroizing::new(Vec::new());
        {
            let mut encoder = DeflateEncoder::new(&mut *compressed, Compression::new(6));
            encoder.write_all(&raw_bytes).map_err(|e| {
                CoreError::CryptoError(format!("Stage B deflate compression failed: {e}"))
            })?;
            encoder.finish().map_err(|e| {
                CoreError::CryptoError(format!("Stage B deflate finish failed: {e}"))
            })?;
        }
        if compressed.len() < raw_bytes.len() {
            (FLAG_COMPRESSED_DEFLATE, compressed)
        } else {
            (0u8, raw_bytes)
        }
    };

    let body_len_u64 = body_bytes.len() as u64;
    if body_len_u64 > usable {
        return Err(CoreError::InsufficientCapacity(format!(
            "encoded payload requires {body_len_u64} Stage B bytes, cover holds at most {usable} bytes"
        )));
    }
    let body_len = u32::try_from(body_bytes.len()).map_err(|_| CoreError::PayloadTooLarge {
        size: body_len_u64,
        max: usable,
    })?;

    // Draw CSPRNG parameters in the normative v1 order: salt (16), nonce (24), tiebreak_seed (32).
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    let mut tiebreak_seed = Zeroizing::new([0u8; 32]);
    rng.try_fill_bytes(&mut salt)
        .map_err(|e| CoreError::CryptoError(format!("CSPRNG failed drawing salt: {e}")))?;
    rng.try_fill_bytes(&mut nonce)
        .map_err(|e| CoreError::CryptoError(format!("CSPRNG failed drawing nonce: {e}")))?;
    rng.try_fill_bytes(&mut *tiebreak_seed)
        .map_err(|e| CoreError::CryptoError(format!("CSPRNG failed drawing tiebreak_seed: {e}")))?;

    let mut bootstrap = [0u8; BOOTSTRAP_BYTES];
    bootstrap[0..16].copy_from_slice(&salt);
    bootstrap[16..40].copy_from_slice(&nonce);

    let keys = derive_vault_keys(password, &salt, kdf)?;

    let stage_a_aad = build_stage_a_aad(&bootstrap, cover.width, cover.height, eligible_pixels);
    let stage_a_pt = encode_stage_a_plaintext(payload_kind, flags, body_len, uncompressed_len);
    let stage_a_ct_vec = encrypt_aead(keys.k_hdr(), &nonce, &stage_a_aad, &*stage_a_pt)?;
    let stage_a_ct: [u8; STAGE_A_CIPHERTEXT_LEN] = stage_a_ct_vec
        .try_into()
        .map_err(|_| CoreError::CryptoError("unexpected Stage A ciphertext length".into()))?;

    let stage_b_aad = build_stage_b_aad(&stage_a_aad, &stage_a_ct);
    let stage_b_ct = encrypt_aead(keys.k_body(), &nonce, &stage_b_aad, &body_bytes)?;
    debug_assert_eq!(stage_b_ct.len(), (body_len as usize) + AEAD_TAG_LEN);

    let mut stego_img = cover.clone();
    let mut tb_stream = ChaCha20WordStream::new(&tiebreak_seed);

    // 1. Embed 40-byte bootstrap across first 320 channel slots of bootstrap_slots[0..107];
    //    slot 320 (B channel of draw index 106) is left untouched.
    let bs_slots = bootstrap_slots(stego_img.width, stego_img.height, eligible_pixels);
    for bit_idx in 0..(BOOTSTRAP_BYTES * 8) {
        let target_bit = (bootstrap[bit_idx / 8] >> (7 - (bit_idx % 8))) & 1;
        let pixel_slot = bs_slots[bit_idx / 3];
        let ch = bit_idx % 3;
        let off = index_map.pixel_offset(pixel_slot) + ch;
        stego_img.pixels[off] = embed_lsb_match(stego_img.pixels[off], target_bit, &mut tb_stream);
    }

    // 2. Embed contiguous Stage A || Stage B ciphertext across remaining P - 107 eligible pixels.
    let mut sorted_bs = bs_slots;
    sorted_bs.sort_unstable();
    let remaining_pixels = (eligible_pixels - (BOOTSTRAP_PIXELS as u64)) as u32;
    let total_keyed_bytes = (STAGE_A_CIPHERTEXT_LEN as u64) + (stage_b_ct.len() as u64);
    let total_keyed_bits = total_keyed_bytes * 8;
    let needed_keyed_pixels = total_keyed_bits.div_ceil(3) as u32;

    let mut shuffle =
        PixelShuffle::new_for_count(remaining_pixels, needed_keyed_pixels, keys.k_stego());
    let mut bit_cursor: u64 = 0;

    for _ in 0..needed_keyed_pixels {
        let rem_idx = shuffle.next_index();
        let logical_idx = map_remaining(rem_idx, &sorted_bs);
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

    let png_bytes = encode_cover_png(&stego_img, keep_exif)?;
    let report = SealReport {
        fill_rate: compute_fill_rate(eligible_pixels, body_len),
        eligible_pixels,
        kdf_profile: kdf,
        compressed: (flags & FLAG_COMPRESSED_DEFLATE) != 0,
    };

    Ok((png_bytes, report))
}

/// Seals a single non-split [`Payload`] (`Bip39Wallet`, `SecretText`, or `File`) into `cover`
/// and encodes the resulting lossless 8-bit RGB/RGBA vault PNG.
///
/// Rejects empty passwords unconditionally and rejects [`Payload::ShamirShare`] directly
/// (use [`seal_shamir`] to create Shamir split vaults).
pub fn seal_single(
    cover: &CoverImage,
    payload: &Payload,
    password: &str,
    kdf: KdfProfile,
    keep_exif: bool,
    rng: &mut (impl TryCryptoRng + ?Sized),
) -> CoreResult<(Vec<u8>, SealReport)> {
    if password.is_empty() {
        return Err(CoreError::InvalidPasswordOrNotContainer);
    }
    if matches!(payload, Payload::ShamirShare(_)) {
        return Err(CoreError::InvalidPayload(
            "cannot seal ShamirShare directly with seal_single; use seal_shamir".into(),
        ));
    }
    seal_image_with_payload(cover, payload, password, kdf, keep_exif, rng)
}

/// Output tuple returned by [`seal_shamir`]: `(share_pngs, vault_id, seal_reports)`.
pub type ShamirSealOutput = (Vec<Vec<u8>>, [u8; 16], Vec<SealReport>);

/// Seals `payload` (`Bip39Wallet`, `SecretText`, or `File`) into `covers.len()` distinct cover
/// images using `threshold`-of-`N` GF(256) Shamir Secret Sharing wrapped in a self-verifying
/// `PNSH` inner envelope.
///
/// Pre-flight validates all `N` covers (format bounds, unique canonical pixel hashes, and
/// exact per-share capacity) before splitting or encoding any PNG.
///
/// Returns `(share_pngs, vault_id, seal_reports)`.
pub fn seal_shamir(
    covers: &[CoverImage],
    payload: &Payload,
    password: &str,
    threshold: u8,
    kdf: KdfProfile,
    keep_exif: bool,
    rng: &mut (impl TryCryptoRng + ?Sized),
) -> CoreResult<ShamirSealOutput> {
    if password.is_empty() {
        return Err(CoreError::InvalidPasswordOrNotContainer);
    }
    if matches!(payload, Payload::ShamirShare(_)) {
        return Err(CoreError::InvalidPayload(
            "cannot Shamir-split a ShamirShare payload".into(),
        ));
    }
    if covers.len() > usize::from(u8::MAX) {
        return Err(CoreError::InvalidShamirParams {
            threshold,
            total: u8::MAX,
        });
    }
    let total = covers.len() as u8;
    if threshold < 2 || threshold > total {
        return Err(CoreError::InvalidShamirParams { threshold, total });
    }

    // Pre-flight validate every cover's bounds and reject duplicate pixel content.
    let mut seen_hashes = HashSet::with_capacity(covers.len());
    let mut cover_usables = Vec::with_capacity(covers.len());
    for (idx, cover) in covers.iter().enumerate() {
        validate_cover_image(cover)?;
        let hash = canonical_pixel_hash(cover);
        if !seen_hashes.insert(hash) {
            return Err(CoreError::InvalidPayload(format!(
                "duplicate cover image pixel content detected at cover index {idx}"
            )));
        }
        let eligible = EligibleIndexMap::from_cover(cover).eligible_count();
        cover_usables.push(usable_body_bytes(eligible)?);
    }

    // Encode inner payload and pack self-verifying PNSH envelope once.
    let inner_raw = payload.encode()?;
    let pnsh_envelope = encode_pnsh_envelope(payload.kind(), &inner_raw)?;

    let share_payload_len = (SHAMIR_PAYLOAD_OVERHEAD as u64)
        .checked_add(pnsh_envelope.len() as u64)
        .ok_or_else(|| CoreError::PayloadTooLarge {
            size: u64::MAX,
            max: u64::from(MAX_UNCOMPRESSED_LEN),
        })?;
    if share_payload_len > u64::from(MAX_UNCOMPRESSED_LEN) {
        return Err(CoreError::PayloadTooLarge {
            size: share_payload_len,
            max: u64::from(MAX_UNCOMPRESSED_LEN),
        });
    }

    // Pre-flight capacity validation across ALL N covers before spending RNG/Argon2id/PNG work.
    for (idx, &usable) in cover_usables.iter().enumerate() {
        if share_payload_len > usable {
            return Err(CoreError::InsufficientCapacity(format!(
                "cover {idx} holds {usable} Stage B bytes, but each Shamir share requires {share_payload_len} bytes"
            )));
        }
    }

    // Draw CSPRNG vault_id once per split (independent of secret bytes).
    let mut vault_id = [0u8; 16];
    rng.try_fill_bytes(&mut vault_id)
        .map_err(|e| CoreError::CryptoError(format!("CSPRNG failed drawing vault_id: {e}")))?;

    let shares = split_secret(&pnsh_envelope, threshold, total, rng)?;

    let mut pngs = Vec::with_capacity(covers.len());
    let mut reports = Vec::with_capacity(covers.len());

    for (cover, share) in covers.iter().zip(shares.iter()) {
        let share_payload = Payload::ShamirShare(ShamirSharePayload {
            vault_id,
            threshold,
            total,
            index: share.index,
            share_bytes: share.data.clone(),
        });
        let (png, report) =
            seal_image_with_payload(cover, &share_payload, password, kdf, keep_exif, rng)?;
        pngs.push(png);
        reports.push(report);
    }

    Ok((pngs, vault_id, reports))
}

/// Authenticated Stage A state for a committed `v1` vault candidate, ready for [`finish_v1_open`].
pub(crate) struct V1StageACommitted {
    k_body: Zeroizing<[u8; 32]>,
    nonce: [u8; 24],
    stage_a_aad: [u8; STAGE_A_AAD_LEN],
    remaining_pixels: u32,
    shuffle: PixelShuffle,
    stage_a_ct: [u8; STAGE_A_CIPHERTEXT_LEN],
    first_two_b_bits: [u8; 2],
    stage_a_pt: Zeroizing<Vec<u8>>,
}

/// Attempts `v1` Stage A extraction and AEAD authentication using pre-derived [`VaultKeys`].
///
/// Returns `Some(V1StageACommitted)` iff Stage A AEAD succeeds, committing the caller to
/// finish opening this `v1` container via [`finish_v1_open`].
pub(crate) fn try_v1_stage_a(
    cover: &CoverImage,
    index_map: &EligibleIndexMap,
    bootstrap: &[u8; BOOTSTRAP_BYTES],
    sorted_bs: &[u32; BOOTSTRAP_PIXELS],
    keys: &VaultKeys,
) -> Option<V1StageACommitted> {
    let eligible_pixels = index_map.eligible_count();
    if eligible_pixels < MIN_ELIGIBLE_PIXELS {
        return None;
    }
    let remaining_pixels = u32::try_from(eligible_pixels - (BOOTSTRAP_PIXELS as u64)).ok()?;

    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&bootstrap[16..40]);
    let stage_a_aad = build_stage_a_aad(bootstrap, cover.width, cover.height, eligible_pixels);

    let mut shuffle = PixelShuffle::new(remaining_pixels, keys.k_stego());
    let mut stage_a_ct = [0u8; STAGE_A_CIPHERTEXT_LEN];
    let mut first_two_b_bits = [0u8; 2];

    for step in 0..STAGE_A_PIXELS {
        let rem_idx = shuffle.next_index();
        let logical_idx = map_remaining(rem_idx, sorted_bs);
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

    let stage_a_pt = decrypt_aead(keys.k_hdr(), &nonce, &stage_a_aad, &stage_a_ct).ok()?;

    Some(V1StageACommitted {
        k_body: Zeroizing::new(*keys.k_body()),
        nonce,
        stage_a_aad,
        remaining_pixels,
        shuffle,
        stage_a_ct,
        first_two_b_bits,
        stage_a_pt,
    })
}

/// Validates a committed `v1` Stage A header, extracts and authenticates Stage B, optionally
/// inflates bounded raw RFC 1951 DEFLATE, and decodes the inner [`Payload`].
pub(crate) fn finish_v1_open(
    cover: &CoverImage,
    index_map: &EligibleIndexMap,
    sorted_bs: &[u32; BOOTSTRAP_PIXELS],
    usable: u64,
    committed: V1StageACommitted,
) -> CoreResult<Payload> {
    let V1StageACommitted {
        k_body,
        nonce,
        stage_a_aad,
        remaining_pixels,
        mut shuffle,
        stage_a_ct,
        first_two_b_bits,
        stage_a_pt,
    } = committed;

    // 3. Validate committed Stage A header (all errors from here on are UnsupportedVersion or CorruptedContainer).
    let header = parse_and_validate_stage_a(&stage_a_pt, usable)?;

    // 4. Continue extracting Stage B from the exact same PixelShuffle instance, switching to dense
    //    when total keyed pixel draws exceed remaining_pixels / 16.
    let stage_b_ct_len = (header.body_len as usize) + AEAD_TAG_LEN;
    let total_keyed_bits =
        ((STAGE_A_CIPHERTEXT_LEN as u64) + u64::from(header.body_len) + (AEAD_TAG_LEN as u64)) * 8;
    let needed_keyed_pixels = total_keyed_bits.div_ceil(3) as u32;

    if needed_keyed_pixels > remaining_pixels / 16 {
        shuffle.switch_to_dense();
    }

    let mut stage_b_ct = vec![0u8; stage_b_ct_len];
    stage_b_ct[0] |= (first_two_b_bits[0] << 7) | (first_two_b_bits[1] << 6);

    let mut b_bit_idx: usize = 2;
    let total_stage_b_bits = stage_b_ct_len * 8;

    for _ in STAGE_A_PIXELS..(needed_keyed_pixels as usize) {
        let rem_idx = shuffle.next_index();
        let logical_idx = map_remaining(rem_idx, sorted_bs);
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

    // 5. Decrypt & authenticate Stage B.
    let stage_b_aad = build_stage_b_aad(&stage_a_aad, &stage_a_ct);
    let stage_b_pt = decrypt_aead(&k_body, &nonce, &stage_b_aad, &stage_b_ct)
        .map_err(|_| CoreError::CorruptedContainer("Stage B authentication failed".into()))?;

    // 6. Optional bounded raw RFC 1951 DEFLATE inflation + exact total_in check.
    let payload_bytes: Zeroizing<Vec<u8>> = if (header.flags & FLAG_COMPRESSED_DEFLATE) == 0 {
        stage_b_pt
    } else {
        let expected_len = usize::try_from(header.uncompressed_len).map_err(|_| {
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
                "Stage B inflated length mismatch: expected {}, got {filled}",
                header.uncompressed_len
            )));
        }

        let mut extra = Zeroizing::new([0u8; 1]);
        loop {
            match decoder.read(&mut *extra) {
                Ok(0) => break,
                Ok(_) => {
                    return Err(CoreError::CorruptedContainer(format!(
                        "Stage B inflated stream exceeds expected {} bytes",
                        header.uncompressed_len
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

        if decoder.total_in() != u64::from(header.body_len) {
            return Err(CoreError::CorruptedContainer(format!(
                "Stage B deflate stream did not consume all input bytes: consumed {}, expected {}",
                decoder.total_in(),
                header.body_len
            )));
        }
        inflated
    };

    Payload::decode(header.payload_kind, &payload_bytes)
}

/// Extracts and decrypts a single already-decoded vault PNG [`CoverImage`].
fn open_cover_image(
    cover: &CoverImage,
    password: &str,
    kdf_mode: KdfDecodeMode,
) -> CoreResult<Payload> {
    let index_map = EligibleIndexMap::from_cover(cover);
    let eligible_pixels = index_map.eligible_count();
    if eligible_pixels < MIN_ELIGIBLE_PIXELS {
        return Err(CoreError::InvalidPasswordOrNotContainer);
    }
    let usable = usable_body_bytes(eligible_pixels)?;

    // 1. Extract 40-byte bootstrap from the first 320 channel slots of bootstrap_slots[0..107].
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

    let explicit_profile;
    let profiles: &[KdfProfile] = match kdf_mode {
        KdfDecodeMode::Auto => &[KdfProfile::Vault, KdfProfile::WasmInteractive],
        KdfDecodeMode::Explicit(p) => {
            explicit_profile = [p];
            &explicit_profile
        }
    };

    // 2. Try Stage A extraction + AEAD under candidate KDF profiles.
    //    Once Stage A AEAD succeeds, COMMIT that profile and never retry another profile!
    let mut committed = None;
    for &profile in profiles {
        let keys = derive_vault_keys(password, &salt, profile)?;
        if let Some(state) = try_v1_stage_a(cover, &index_map, &bootstrap, &sorted_bs, &keys) {
            committed = Some(state);
            break;
        }
    }

    let Some(committed) = committed else {
        return Err(CoreError::InvalidPasswordOrNotContainer);
    };

    finish_v1_open(cover, &index_map, &sorted_bs, usable, committed)
}

/// Result of opening one or more vault images with per-image diagnostics.
///
/// When `images.len() >= 2` and some images fail to decode (e.g., plain cover,
/// JPEG-recompressed, wrong password, or corrupted), if at least `M` valid authenticated
/// shares of the same Shamir split remain and pass full `k - M` polynomial consistency
/// validation, the vault is recovered and each failing image is recorded in
/// [`Self::skipped_images`] as `(input_index, CoreError)`.
#[derive(Debug)]
pub struct OpenVaultDiagnostics {
    /// Decrypted inner vault payload (`Bip39Wallet`, `SecretText`, or `File`).
    pub payload: Payload,
    /// Non-secret Shamir split metadata when reconstructed from Shamir shares (`None` for a single-image vault).
    pub share_meta: Option<PartialShareInfo>,
    /// Number of valid authenticated shares used to reconstruct a Shamir vault (`0` for a single-image vault).
    pub valid_share_count: usize,
    /// Zero-based input indices and exact errors for any supplied images that failed to decode.
    pub skipped_images: Vec<(usize, CoreError)>,
}

/// Error returned by diagnostic multi-image vault operations, pairing the primary
/// [`CoreError`] with per-image `(input_index, CoreError)` failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiImageError {
    /// Primary error explaining why the overall operation failed.
    pub error: CoreError,
    /// Per-image decode or metadata failures keyed by zero-based input index.
    pub image_errors: Vec<(usize, CoreError)>,
}

impl fmt::Display for MultiImageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.error)
    }
}

impl std::error::Error for MultiImageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// Decodes and decrypts a single vault PNG image independently.
///
/// Strictly validates that `image` is a static lossless 8-bit RGB/RGBA PNG without `tRNS`
/// before running Argon2id, returning the inner [`Payload`] (which may be
/// [`Payload::ShamirShare`] for a Shamir split image).
pub fn decode_individual_vault_image(
    image: &[u8],
    password: &str,
    kdf_mode: KdfDecodeMode,
) -> CoreResult<Payload> {
    if password.is_empty() {
        return Err(CoreError::InvalidPasswordOrNotContainer);
    }
    let cover = decode_vault_png(image)?;
    open_cover_image(&cover, password, kdf_mode)
}

/// Validates that all indexed `payloads` are [`Payload::ShamirShare`] belonging to the same split
/// (`vault_id`, `threshold`, `total`, `share_bytes.len()`, valid unique `1..=total` indices),
/// returning their [`PartialShareInfo`] list and [`Share`] objects.
fn validate_shamir_share_set_indexed(
    payloads: &[(usize, &Payload)],
    partial: bool,
) -> Result<(Vec<PartialShareInfo>, Vec<Share>), MultiImageError> {
    let mut infos = Vec::with_capacity(payloads.len());
    let mut shares = Vec::with_capacity(payloads.len());
    let mut seen = [false; 256];

    let mut expected: Option<([u8; 16], u8, u8, usize)> = None;

    for &(idx, payload) in payloads {
        let Payload::ShamirShare(ref s) = *payload else {
            let err = if partial {
                CoreError::ShamirMetadataMismatch(
                    "single-image (non-Shamir) vault cannot be verified with --partial; \
                     re-run verify without --partial"
                        .into(),
                )
            } else {
                CoreError::ShamirMetadataMismatch(
                    "non-Shamir vault image cannot be combined as a Shamir share".into(),
                )
            };
            return Err(MultiImageError {
                image_errors: vec![(idx, err.clone())],
                error: err,
            });
        };

        if s.threshold < 2 || s.threshold > s.total {
            let err = CoreError::InvalidShamirParams {
                threshold: s.threshold,
                total: s.total,
            };
            return Err(MultiImageError {
                image_errors: vec![(idx, err.clone())],
                error: err,
            });
        }
        if s.index == 0 || s.index > s.total {
            let err = CoreError::ShamirMetadataMismatch(format!(
                "Shamir share index {} out of valid range 1..={}",
                s.index, s.total
            ));
            return Err(MultiImageError {
                image_errors: vec![(idx, err.clone())],
                error: err,
            });
        }
        if s.share_bytes.len() < PNSH_OVERHEAD {
            let err = CoreError::CorruptedContainer(format!(
                "Shamir share length {} is shorter than PNSH minimum ({PNSH_OVERHEAD})",
                s.share_bytes.len()
            ));
            return Err(MultiImageError {
                image_errors: vec![(idx, err.clone())],
                error: err,
            });
        }

        if let Some((vault_id, threshold, total, share_len)) = expected {
            if s.vault_id != vault_id {
                let err = CoreError::ShamirMetadataMismatch(
                    "vault_id mismatch across supplied Shamir shares".into(),
                );
                return Err(MultiImageError {
                    image_errors: vec![(idx, err.clone())],
                    error: err,
                });
            }
            if s.threshold != threshold {
                let err = CoreError::ShamirMetadataMismatch(format!(
                    "threshold mismatch across shares: expected {threshold}, got {}",
                    s.threshold
                ));
                return Err(MultiImageError {
                    image_errors: vec![(idx, err.clone())],
                    error: err,
                });
            }
            if s.total != total {
                let err = CoreError::ShamirMetadataMismatch(format!(
                    "total share count mismatch across shares: expected {total}, got {}",
                    s.total
                ));
                return Err(MultiImageError {
                    image_errors: vec![(idx, err.clone())],
                    error: err,
                });
            }
            if s.share_bytes.len() != share_len {
                let err = CoreError::ShamirMetadataMismatch(format!(
                    "share byte length mismatch across shares: expected {share_len}, got {}",
                    s.share_bytes.len()
                ));
                return Err(MultiImageError {
                    image_errors: vec![(idx, err.clone())],
                    error: err,
                });
            }
        } else {
            expected = Some((s.vault_id, s.threshold, s.total, s.share_bytes.len()));
        }

        let slot = usize::from(s.index);
        if seen[slot] {
            let err = CoreError::DuplicateShareIndex(s.index);
            return Err(MultiImageError {
                image_errors: vec![(idx, err.clone())],
                error: err,
            });
        }
        seen[slot] = true;

        infos.push(PartialShareInfo {
            vault_id: s.vault_id,
            threshold: s.threshold,
            total: s.total,
            index: s.index,
        });
        shares.push(Share {
            index: s.index,
            data: s.share_bytes.clone(),
        });
    }

    Ok((infos, shares))
}

/// Validates an indexed set of Shamir share payloads (`(original_input_index, &Payload)`),
/// checks `k >= M` threshold and full `k - M` polynomial consistency, decodes the `PNSH`
/// envelope, and returns the reconstructed inner [`Payload`] alongside the first share's
/// [`PartialShareInfo`].
pub(crate) fn reconstruct_shamir_shares_indexed(
    shares: &[(usize, &Payload)],
) -> Result<(Payload, PartialShareInfo), MultiImageError> {
    if shares.is_empty() {
        return Err(MultiImageError {
            error: CoreError::InvalidPayload("at least one Shamir share is required".into()),
            image_errors: Vec::new(),
        });
    }

    let (infos, shamir_shares) = validate_shamir_share_set_indexed(shares, false)?;
    let first_info = infos[0];
    if shamir_shares.len() < usize::from(first_info.threshold) {
        return Err(MultiImageError {
            error: CoreError::InsufficientShares {
                provided: shamir_shares.len(),
                required: first_info.threshold,
            },
            image_errors: Vec::new(),
        });
    }

    let reconstructed =
        combine_shares(&shamir_shares, first_info.threshold).map_err(|error| MultiImageError {
            error,
            image_errors: Vec::new(),
        })?;
    let (inner_kind, inner_raw) =
        decode_pnsh_envelope(&reconstructed).map_err(|error| MultiImageError {
            error,
            image_errors: Vec::new(),
        })?;
    let inner_payload =
        Payload::decode(inner_kind, &inner_raw).map_err(|error| MultiImageError {
            error,
            image_errors: Vec::new(),
        })?;

    Ok((inner_payload, first_info))
}

/// Validates an indexed set of `1 <= k < M` partial Shamir share payloads, preserving original
/// zero-based input indices in [`MultiImageError::image_errors`] and rejecting `k >= M`.
pub(crate) fn validate_partial_shares_indexed(
    shares: &[(usize, &Payload)],
) -> Result<Vec<PartialShareInfo>, MultiImageError> {
    if shares.is_empty() {
        return Err(MultiImageError {
            error: CoreError::InvalidPayload("at least one Shamir share is required".into()),
            image_errors: Vec::new(),
        });
    }

    let (infos, _shamir_shares) = validate_shamir_share_set_indexed(shares, true)?;
    let threshold = infos[0].threshold;
    if infos.len() >= usize::from(threshold) {
        return Err(MultiImageError {
            error: CoreError::ShamirMetadataMismatch(format!(
                "supplied {} shares which meets or exceeds threshold {threshold}; run full verify instead of partial verification",
                infos.len()
            )),
            image_errors: Vec::new(),
        });
    }

    Ok(infos)
}

/// Decodes and decrypts all supplied images strictly (validating every lossless PNG before
/// running Argon2id on any image), collecting all per-image failures for diagnostic reporting.
fn decode_all_strict(
    images: &[&[u8]],
    password: &str,
    kdf_mode: KdfDecodeMode,
) -> Result<Vec<(usize, Payload)>, MultiImageError> {
    if password.is_empty() {
        return Err(MultiImageError {
            error: CoreError::InvalidPasswordOrNotContainer,
            image_errors: Vec::new(),
        });
    }
    if images.is_empty() {
        return Err(MultiImageError {
            error: CoreError::InvalidPayload("at least one vault image is required".into()),
            image_errors: Vec::new(),
        });
    }

    // Phase 1: strict lossless PNG validation on ALL inputs BEFORE running Argon2id.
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

    // Phase 2: decrypt every PNG independently so every failing image is reported.
    let mut payloads = Vec::with_capacity(covers.len());
    let mut open_errors = Vec::new();
    for (idx, cover) in &covers {
        match open_cover_image(cover, password, kdf_mode) {
            Ok(payload) => payloads.push((*idx, payload)),
            Err(err) => open_errors.push((*idx, err)),
        }
    }
    if !open_errors.is_empty() {
        let primary = open_errors[0].1.clone();
        return Err(MultiImageError {
            error: primary,
            image_errors: open_errors,
        });
    }

    Ok(payloads)
}

/// Opens either a single non-split vault image or `k >= M` Shamir split share images, returning
/// per-image diagnostics for any failing files.
///
/// - When `images.len() == 1`, decodes that image and fails with per-image context on error.
/// - When `images.len() >= 2`, decodes each image independently. If some image(s) fail (e.g.,
///   plain cover, JPEG-recompressed, wrong password, corrupted) AND at least `M` valid
///   authenticated shares of the same Shamir split remain, validates strict `k - M` polynomial
///   consistency across all decrypted shares, reconstructs the secret, and returns the skipped
///   `(input_index, CoreError)` entries in [`OpenVaultDiagnostics::skipped_images`].
/// - If fewer than `M` valid shares remain (or validation fails), returns [`MultiImageError`]
///   containing every per-image failure.
pub fn open_vault_with_diagnostics(
    images: &[&[u8]],
    password: &str,
    kdf_mode: KdfDecodeMode,
) -> Result<OpenVaultDiagnostics, MultiImageError> {
    if password.is_empty() {
        return Err(MultiImageError {
            error: CoreError::InvalidPasswordOrNotContainer,
            image_errors: Vec::new(),
        });
    }
    if images.is_empty() {
        return Err(MultiImageError {
            error: CoreError::InvalidPayload("at least one vault image is required".into()),
            image_errors: Vec::new(),
        });
    }

    if images.len() == 1 {
        let single =
            decode_individual_vault_image(images[0], password, kdf_mode).map_err(|err| {
                MultiImageError {
                    image_errors: vec![(0, err.clone())],
                    error: err,
                }
            })?;
        if let Payload::ShamirShare(ref s) = single {
            return Err(MultiImageError {
                error: CoreError::InsufficientShares {
                    provided: 1,
                    required: s.threshold,
                },
                image_errors: Vec::new(),
            });
        }
        return Ok(OpenVaultDiagnostics {
            payload: single,
            share_meta: None,
            valid_share_count: 0,
            skipped_images: Vec::new(),
        });
    }

    let mut decoded: Vec<(usize, Payload)> = Vec::with_capacity(images.len());
    let mut failed: Vec<(usize, CoreError)> = Vec::new();

    for (idx, img_bytes) in images.iter().enumerate() {
        match decode_individual_vault_image(img_bytes, password, kdf_mode) {
            Ok(payload) => decoded.push((idx, payload)),
            Err(err) => failed.push((idx, err)),
        }
    }

    if decoded.is_empty() {
        let primary = failed[0].1.clone();
        return Err(MultiImageError {
            error: primary,
            image_errors: failed,
        });
    }

    let indexed_decoded: Vec<(usize, &Payload)> =
        decoded.iter().map(|(idx, p)| (*idx, p)).collect();
    let valid_share_count = indexed_decoded.len();
    let (inner_payload, first_info) = match reconstruct_shamir_shares_indexed(&indexed_decoded) {
        Ok(res) => res,
        Err(mut err) => {
            err.image_errors.extend(failed);
            err.image_errors.sort_by_key(|(idx, _)| *idx);
            return Err(err);
        }
    };

    Ok(OpenVaultDiagnostics {
        payload: inner_payload,
        share_meta: Some(first_info),
        valid_share_count,
        skipped_images: failed,
    })
}

/// Strictly verifies a single vault image or `k >= M` Shamir shares, failing if ANY supplied
/// image is invalid and reporting every failing image index and exact [`CoreError`].
pub fn verify_vault_with_diagnostics(
    images: &[&[u8]],
    password: &str,
    kdf_mode: KdfDecodeMode,
) -> Result<(Payload, Option<PartialShareInfo>), MultiImageError> {
    let payloads = decode_all_strict(images, password, kdf_mode)?;

    if payloads.len() == 1 {
        let (_, single) = payloads.into_iter().next().expect("length checked to be 1");
        if let Payload::ShamirShare(ref s) = single {
            return Err(MultiImageError {
                error: CoreError::InsufficientShares {
                    provided: 1,
                    required: s.threshold,
                },
                image_errors: Vec::new(),
            });
        }
        return Ok((single, None));
    }

    let indexed_payloads: Vec<(usize, &Payload)> =
        payloads.iter().map(|(idx, p)| (*idx, p)).collect();
    let (inner_payload, first_info) = reconstruct_shamir_shares_indexed(&indexed_payloads)?;

    Ok((inner_payload, Some(first_info)))
}

/// Strictly verifies `1 <= k < M` partial Shamir shares, failing if ANY supplied image is
/// invalid and reporting every failing image index and exact [`CoreError`].
pub fn verify_partial_shares_with_diagnostics(
    images: &[&[u8]],
    password: &str,
    kdf_mode: KdfDecodeMode,
) -> Result<Vec<PartialShareInfo>, MultiImageError> {
    let payloads = decode_all_strict(images, password, kdf_mode)?;
    let indexed_payloads: Vec<(usize, &Payload)> =
        payloads.iter().map(|(idx, p)| (*idx, p)).collect();
    validate_partial_shares_indexed(&indexed_payloads)
}

/// Opens either a single non-split vault image or `k >= M` Shamir split share images.
///
/// Strictly decodes every input image via [`decode_vault_png`] before running Argon2id.
/// For Shamir splits, validates metadata agreement, unique indices, all `k - M` extra shares
/// against the reconstructed polynomial, and the inner `PNSH` BLAKE3 envelope.
///
/// Returns `(payload, None)` for a single non-split vault or `(payload, Some(share_meta))`
/// for a reconstructed Shamir vault.
pub fn open_vault(
    images: &[&[u8]],
    password: &str,
    kdf_mode: KdfDecodeMode,
) -> CoreResult<(Payload, Option<PartialShareInfo>)> {
    if password.is_empty() {
        return Err(CoreError::InvalidPasswordOrNotContainer);
    }
    if images.is_empty() {
        return Err(CoreError::InvalidPayload(
            "at least one vault image is required".into(),
        ));
    }

    // Strict lossless PNG validation on ALL inputs BEFORE running Argon2id.
    let mut covers = Vec::with_capacity(images.len());
    for img_bytes in images {
        covers.push(decode_vault_png(img_bytes)?);
    }

    let mut payloads = Vec::with_capacity(covers.len());
    for cover in &covers {
        payloads.push(open_cover_image(cover, password, kdf_mode)?);
    }

    if payloads.len() == 1 {
        let single = payloads.into_iter().next().expect("length checked to be 1");
        if let Payload::ShamirShare(ref s) = single {
            return Err(CoreError::InsufficientShares {
                provided: 1,
                required: s.threshold,
            });
        }
        return Ok((single, None));
    }

    let indexed: Vec<(usize, &Payload)> = payloads.iter().enumerate().collect();
    let (inner_payload, first_info) =
        reconstruct_shamir_shares_indexed(&indexed).map_err(|e| e.error)?;

    Ok((inner_payload, Some(first_info)))
}

/// Verifies `1 <= k < M` individual Shamir share images independently without reconstructing
/// the secret payload.
///
/// Strictly decodes every input image via [`decode_vault_png`] before running Argon2id,
/// rejects non-split vault images, validates matching split metadata and unique share indices,
/// and rejects `k >= M` (instructing the caller to run full verification/open instead).
pub fn verify_partial_shares(
    images: &[&[u8]],
    password: &str,
    kdf_mode: KdfDecodeMode,
) -> CoreResult<Vec<PartialShareInfo>> {
    if password.is_empty() {
        return Err(CoreError::InvalidPasswordOrNotContainer);
    }
    if images.is_empty() {
        return Err(CoreError::InvalidPayload(
            "at least one Shamir share image is required".into(),
        ));
    }

    // Strict lossless PNG validation on ALL inputs BEFORE running Argon2id.
    let mut covers = Vec::with_capacity(images.len());
    for img_bytes in images {
        covers.push(decode_vault_png(img_bytes)?);
    }

    let mut payloads = Vec::with_capacity(covers.len());
    for cover in &covers {
        payloads.push(open_cover_image(cover, password, kdf_mode)?);
    }

    let indexed: Vec<(usize, &Payload)> = payloads.iter().enumerate().collect();
    validate_partial_shares_indexed(&indexed).map_err(|e| e.error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::payload::SecretTextPayload;
    use crate::crypto::symmetric::{
        argon2_call_count, derive_master_key, reset_argon2_call_count, vault_keys_from_master,
    };
    use crate::stego::image_io::{CoverColorType, PreservedPngChunks};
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

    #[test]
    fn test_v1_pre_derived_ikm_bridge_roundtrip() {
        let cover = synthetic_rgb_cover(64, 64, 1);
        let payload = Payload::SecretText(SecretTextPayload {
            label: "bridge-note".into(),
            text: "hello v1 pre-derived ikm bridge".into(),
        });
        let password = "correct-horse-battery-staple";
        let mut rng = DeterministicTestRng::new([0x33u8; 32]);

        let (png_bytes, _report) = seal_single(
            &cover,
            &payload,
            password,
            KdfProfile::FastTest,
            false,
            &mut rng,
        )
        .expect("seal_single should succeed");

        let decoded_cover = decode_vault_png(&png_bytes).expect("decode_vault_png should succeed");
        let index_map = EligibleIndexMap::from_cover(&decoded_cover);
        let eligible_pixels = index_map.eligible_count();
        let usable = usable_body_bytes(eligible_pixels).expect("usable_body_bytes should succeed");

        let bs_slots = bootstrap_slots(decoded_cover.width, decoded_cover.height, eligible_pixels);
        let mut bootstrap = [0u8; BOOTSTRAP_BYTES];
        for bit_idx in 0..(BOOTSTRAP_BYTES * 8) {
            let pixel_slot = bs_slots[bit_idx / 3];
            let ch = bit_idx % 3;
            let off = index_map.pixel_offset(pixel_slot) + ch;
            let bit = extract_lsb(decoded_cover.pixels[off]);
            bootstrap[bit_idx / 8] |= bit << (7 - (bit_idx % 8));
        }

        let mut salt = [0u8; 16];
        salt.copy_from_slice(&bootstrap[0..16]);
        let mut sorted_bs = bs_slots;
        sorted_bs.sort_unstable();

        // Wrong key must not commit Stage A.
        let wrong_keys = vault_keys_from_master(&[0xFFu8; 32]);
        assert!(try_v1_stage_a(
            &decoded_cover,
            &index_map,
            &bootstrap,
            &sorted_bs,
            &wrong_keys
        )
        .is_none());

        // Derive master key once and recover full payload through the bridge.
        reset_argon2_call_count();
        let ikm = derive_master_key(password, &salt, KdfProfile::FastTest)
            .expect("derive_master_key should succeed");
        assert_eq!(argon2_call_count(), 1);

        let keys = vault_keys_from_master(&ikm);
        let committed = try_v1_stage_a(&decoded_cover, &index_map, &bootstrap, &sorted_bs, &keys)
            .expect("try_v1_stage_a should authenticate valid v1 header");
        let recovered = finish_v1_open(&decoded_cover, &index_map, &sorted_bs, usable, committed)
            .expect("finish_v1_open should recover v1 payload");

        assert_eq!(recovered, payload);
        assert_eq!(argon2_call_count(), 1);
    }

    #[test]
    fn test_indexed_shamir_helpers_roundtrip_and_partial() {
        let covers = [
            synthetic_rgb_cover(64, 64, 10),
            synthetic_rgb_cover(64, 64, 20),
            synthetic_rgb_cover(64, 64, 30),
        ];
        let payload = Payload::SecretText(SecretTextPayload {
            label: "shamir-bridge".into(),
            text: "secret split through indexed helpers".into(),
        });
        let password = "shamir-bridge-password";
        let mut rng = DeterministicTestRng::new([0x44u8; 32]);

        let (pngs, vault_id, _reports) = seal_shamir(
            &covers,
            &payload,
            password,
            2,
            KdfProfile::FastTest,
            false,
            &mut rng,
        )
        .expect("seal_shamir should succeed");

        let p0 = decode_individual_vault_image(
            &pngs[0],
            password,
            KdfDecodeMode::Explicit(KdfProfile::FastTest),
        )
        .expect("share 0 decode");
        let p2 = decode_individual_vault_image(
            &pngs[2],
            password,
            KdfDecodeMode::Explicit(KdfProfile::FastTest),
        )
        .expect("share 2 decode");

        // Partial verification on 1 share with original index 5.
        let partial_infos = validate_partial_shares_indexed(&[(5, &p0)])
            .expect("partial validation of 1-of-2 share should succeed");
        assert_eq!(partial_infos.len(), 1);
        assert_eq!(partial_infos[0].vault_id, vault_id);
        assert_eq!(partial_infos[0].threshold, 2);
        assert_eq!(partial_infos[0].total, 3);

        // Reconstruction on 2 shares with non-contiguous caller indices.
        let (reconstructed, info) = reconstruct_shamir_shares_indexed(&[(0, &p0), (2, &p2)])
            .expect("reconstruct_shamir_shares_indexed should succeed");
        assert_eq!(reconstructed, payload);
        assert_eq!(info.vault_id, vault_id);

        // Non-Shamir payload preserves exact caller index in MultiImageError.image_errors.
        let err = reconstruct_shamir_shares_indexed(&[(7, &payload)])
            .expect_err("non-Shamir payload must fail");
        assert!(matches!(err.error, CoreError::ShamirMetadataMismatch(_)));
        assert_eq!(err.image_errors.len(), 1);
        assert_eq!(err.image_errors[0].0, 7);

        // Empty slice rejected cleanly without panicking.
        let empty_reconstruct =
            reconstruct_shamir_shares_indexed(&[]).expect_err("empty slice must fail reconstruct");
        assert!(matches!(
            empty_reconstruct.error,
            CoreError::InvalidPayload(_)
        ));
        let empty_partial =
            validate_partial_shares_indexed(&[]).expect_err("empty slice must fail partial");
        assert!(matches!(empty_partial.error, CoreError::InvalidPayload(_)));
    }
}
