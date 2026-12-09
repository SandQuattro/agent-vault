//! Track A (`PNPR` v1) exact lossless PNG provenance embedding, detached `.pcert` (`PNRC` v1)
//! armored receipts, unified `inspect_image` / `verify_image`, and `simulate_jpeg_survival`.

use rand_core::TryCryptoRng;
use unicode_normalization::UnicodeNormalization;

use crate::crypto::armor::{decode_armored, encode_armored};
use crate::crypto::pqc::{SigningAlgorithm, SigningPublicKey, SigningSecretKey, FINGERPRINT_LEN};
use crate::provenance::perceptual::{
    compare_block_luma_cropped, compare_block_luma_full, compute_block_luma, compute_phash64,
    phash_hamming_distance, BlockDiffReport, CropMatchReport,
};
use crate::provenance::watermark::{
    embed_watermark_cover, extract_watermark_cover, extract_watermark_rescaled, ExtractedWatermark,
    WatermarkStrength,
};
use crate::stego::image_io::{
    decode_cover, encode_cover_png, filter_safe_png_chunks, inspect_png_rendering_chunks,
    is_lossless_image_container, is_png_bytes, validate_cover_image, CoverColorType,
    CoverDecodeOptions, CoverImage, PngRenderingChunks, PreservedPngChunks, MAX_PIXELS,
};
use crate::stego::scatter::{map_remaining_slice, EligibleIndexMap, PixelShuffle};
use crate::{CoreError, CoreResult};

/// FIPS 204 domain-separation context for ML-DSA provenance signatures (29 bytes).
const CTX_PROVENANCE_SIGN: &[u8] = b"pentimento.v1.provenance.sign";

/// BLAKE3 derive-key context for safe PNG chunk digest.
const CTX_PROVENANCE_CHUNKS: &str = "pentimento.v1.provenance.chunks";

/// BLAKE3 derive-key context for zero-unauthenticated-bit pixel digest.
const CTX_PROVENANCE_PIXELS: &str = "pentimento.v1.provenance.pixels";

/// BLAKE3 derive-key context for the 4-byte Track A header integrity tag.
const CTX_PROVENANCE_HDR_CHECK: &str = "pentimento.v1.provenance.hdr-check";

/// BLAKE3 derive-key context for Track A header pixel shuffle seed.
const CTX_PROVENANCE_HEADER_POS: &str = "pentimento.v1.provenance.header-pos";

/// BLAKE3 derive-key context for Track A body pixel shuffle seed.
const CTX_PROVENANCE_BODY_POS: &str = "pentimento.v1.provenance.body-pos";

/// Fixed byte overhead of canonical `ProvenanceClaims` wire encoding (excluding variable author/claim UTF-8).
const CLAIMS_FIXED_BYTES: usize = 385;

/// Reserved bits mask for `ProvenanceClaims::flags` (bits 5..15 must be zero).
const FLAG_RESERVED_MASK: u16 = 0xFFE0;

/// Minimum cropped axis size in pixels for `simulate_jpeg_survival`.
const SIM_MIN_CROP_DIM: u32 = 256;

/// Minimum resized axis size in pixels for `simulate_jpeg_survival`.
const SIM_MIN_RESIZE_DIM: u32 = 192;

/// Maximum permitted aspect ratio drift (`3%`) for resized derivative / simulation checks.
const ASPECT_RATIO_TOLERANCE: f64 = 0.03;

/// Low-contrast original threshold (`orig_luma_range < 12`) for `pHash64` bypass.
const LOW_CONTRAST_LUMA_RANGE_THRESHOLD: u8 = 12;

/// Canonical `ProvenanceClaims` wire format version (`1`).
pub const PROVENANCE_CLAIMS_VERSION: u8 = 1;

/// Track A `PNPR` magic bytes.
pub const TRACK_A_MAGIC: [u8; 4] = *b"PNPR";

/// Track A `PNPR` format version (`1`).
pub const TRACK_A_VERSION: u8 = 1;

/// Track A header byte length (`32` bytes = `256` bits → `86` eligible pixels).
pub const TRACK_A_HEADER_BYTES: usize = 32;

/// Number of eligible pixels consumed by the 32-byte Track A header (`ceil(256 / 3) = 86`).
pub const TRACK_A_HEADER_PIXELS: usize = 86;

/// Maximum permitted Track A body length in bytes (`16_384`).
pub const MAX_PROVENANCE_BODY_BYTES: usize = 16_384;

/// Detached receipt (`PNRC`) magic bytes.
pub const RECEIPT_MAGIC: [u8; 4] = *b"PNRC";

/// Detached receipt (`PNRC`) format version (`1`).
pub const RECEIPT_VERSION: u8 = 1;

/// PEM-like BEGIN marker for armored `.pcert` provenance receipts.
pub const RECEIPT_ARMOR_BEGIN: &str = "-----BEGIN PENTIMENTO PROVENANCE RECEIPT-----";

/// PEM-like END marker for armored `.pcert` provenance receipts.
pub const RECEIPT_ARMOR_END: &str = "-----END PENTIMENTO PROVENANCE RECEIPT-----";

/// Maximum permitted armored `.pcert` receipt length in bytes (`32_768`).
pub const MAX_ARMORED_RECEIPT_BYTES: usize = 32_768;

/// Maximum post-NFC UTF-8 byte length of `author` (`128`).
pub const MAX_AUTHOR_BYTES: usize = 128;

/// Maximum post-NFC UTF-8 byte length of `claim` (`512`).
pub const MAX_CLAIM_BYTES: usize = 512;

/// Maximum safe IEEE-754 integer timestamp (`2^53 - 1 = 9_007_199_254_740_991`).
pub const MAX_CREATED_UTC: u64 = 9_007_199_254_740_991;

/// Flag bit 0 (`0x0001`): public verifying key embedded in Track A body & `.pcert` receipt.
pub const FLAG_EMBEDDED_PUBKEY: u16 = 0x0001;

/// Flag bit 1 (`0x0002`): Track A lossless `PNPR` signature embedded in PNG pixels.
pub const FLAG_TRACK_A_EMBEDDED: u16 = 0x0002;

/// Flag bit 2 (`0x0004`): Track B tiled 8×8 Y-DCT watermark embedded in image.
pub const FLAG_TRACK_B_EMBEDDED: u16 = 0x0004;

/// Flag bits 3..4 (`0x0018`): Track B strength (`0` = none, `1` = subtle, `2` = balanced, `3` = strong).
pub const FLAG_TRACK_B_STRENGTH_MASK: u16 = 0x0018;

/// Provenance signing mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ProvenanceMode {
    /// Embed both Track B (lossy-resilient watermark) and Track A (exact lossless ML-DSA).
    #[default]
    Dual,
    /// Embed Track A exact lossless ML-DSA only (no visual watermark modification).
    Lossless,
    /// Embed Track B lossy-resilient watermark only (requires `.pcert` receipt to verify).
    Watermark,
}

/// Cryptographic trust status returned by [`verify_image`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrustStatus {
    /// ML-DSA signature verified against caller-supplied external `.ppk` public key.
    VerifiedTrustedKey,
    /// ML-DSA signature mathematically valid against embedded public key; NO external `.ppk` supplied.
    ValidUntrustedEmbeddedKey,
    /// Valid provenance structure/claims found, but no external `.ppk` and no embedded public key.
    KeyRequired,
    /// Supplied `.ppk` algorithm or fingerprint does not match claimed author (or embedded key).
    KeyFingerprintMismatch,
    /// Cryptographic signature, digest, chunk, flag, or receipt check failed, or Track A missing on lossless.
    SignatureInvalid,
    /// Track B `provenance_id` extracted, but no `.pcert` receipt provided.
    WatermarkOnlyNoReceipt,
    /// Receipt provided (signature checked separately), but neither Track A nor Track B matched image.
    NotFoundInImage,
    /// Neither Track A nor Track B found and no receipt provided.
    NotSigned,
}

/// Content integrity level returned by [`verify_image`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IntegrityLevel {
    /// PNG-only: Track A exact pixel+chunk verified, or Watermark-only exact pixel+chunk verified.
    ExactLossless,
    /// Track B + `.pcert` verified, full-frame, coarse-luminance high perceptual match.
    LossyDerivativeHighMatch,
    /// Track B + `.pcert` verified, cropped (`>= 25%` per axis), crop-aligned perceptual match.
    LossyDerivativeCropped,
    /// Track B + `.pcert` verified, extreme crop (`< 25%` on an axis), coarse native match only.
    CroppedWeakBinding,
    /// Track B + `.pcert` verified, regional/visual modification detected.
    LossyDerivativeModified,
    /// Track B + `.pcert` matched ID, but perceptual comparison failed (or image oversized).
    VisualMismatch,
    /// Exact-dimension lossless PNG or static lossless WebP missing Track A when `.pcert` claims Track A.
    TrackAMissingOnLossless,
    /// Track A pixel/chunk/body/sig failed, unbound PNG chunk injected, or same-size lossless mismatch.
    Tampered,
    /// No verified integrity level (`NotSigned`, `KeyRequired`, `WatermarkOnlyNoReceipt`, `KeyFingerprintMismatch`, `NotFoundInImage`).
    None,
}

/// Canonical signed provenance claims shared identically between Track A and `.pcert` receipts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvenanceClaims {
    /// Claims format version (`1`).
    pub version: u8,
    /// ML-DSA parameter set used to sign these claims.
    pub algorithm: SigningAlgorithm,
    /// Provenance capability/mode flags bitfield.
    pub flags: u16,
    /// 128-bit CSPRNG provenance identifier.
    pub provenance_id: [u8; 16],
    /// 128-bit BLAKE3 fingerprint of the author's ML-DSA verifying key.
    pub author_fingerprint: [u8; FINGERPRINT_LEN],
    /// Claimed Unix timestamp in seconds (`0` if omitted; never TSA-verified).
    pub created_utc: u64,
    /// Original signed image width in pixels.
    pub orig_width: u32,
    /// Original signed image height in pixels.
    pub orig_height: u32,
    /// Original signed image color type tag (`3` = `Rgb8`, `4` = `Rgba8`).
    pub orig_color_type: u8,
    /// Deterministic 64-bit DCT perceptual hash of the pre-Track-A signed image.
    pub phash64: u64,
    /// Canonical `16×16` regional luminance grid of the pre-Track-A signed image.
    pub block_luma: [u8; 256],
    /// Keyed BLAKE3 pixel digest (0-unauthenticated-bit masking on Track A slots, full 8 bits elsewhere).
    pub pixel_digest: [u8; 32],
    /// Keyed BLAKE3 digest over filtered `SAFE_PNG_CHUNKS`.
    pub chunk_digest: [u8; 32],
    /// NFC-normalized author string (`<= 128` UTF-8 bytes).
    pub author: String,
    /// NFC-normalized claim string (`<= 512` UTF-8 bytes).
    pub claim: String,
}

impl ProvenanceClaims {
    /// Returns `true` if `FLAG_EMBEDDED_PUBKEY` is set.
    #[must_use]
    pub const fn has_embedded_pubkey(&self) -> bool {
        (self.flags & FLAG_EMBEDDED_PUBKEY) != 0
    }

    /// Returns `true` if `FLAG_TRACK_A_EMBEDDED` is set.
    #[must_use]
    pub const fn has_track_a(&self) -> bool {
        (self.flags & FLAG_TRACK_A_EMBEDDED) != 0
    }

    /// Returns `true` if `FLAG_TRACK_B_EMBEDDED` is set.
    #[must_use]
    pub const fn has_track_b(&self) -> bool {
        (self.flags & FLAG_TRACK_B_EMBEDDED) != 0
    }

    /// Returns the Track B watermark strength encoded in `flags`, or `None` if Track B is absent.
    #[must_use]
    pub const fn watermark_strength(&self) -> Option<WatermarkStrength> {
        match (self.flags & FLAG_TRACK_B_STRENGTH_MASK) >> 3 {
            1 => Some(WatermarkStrength::Subtle),
            2 => Some(WatermarkStrength::Balanced),
            3 => Some(WatermarkStrength::Strong),
            _ => None,
        }
    }

    /// Encodes `self` into its canonical little-endian wire representation after enforcing all
    /// invariants (NFC, byte limits, forbidden control/bidi characters, flags, dimensions, timestamp).
    pub fn encode(&self) -> CoreResult<Vec<u8>> {
        validate_claims_invariants(self).map_err(CoreError::InvalidInput)?;

        let total_len = CLAIMS_FIXED_BYTES + self.author.len() + self.claim.len();
        let mut out = Vec::with_capacity(total_len);
        out.push(self.version);
        out.push(self.algorithm.wire_id());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.provenance_id);
        out.extend_from_slice(&self.author_fingerprint);
        out.extend_from_slice(&self.created_utc.to_le_bytes());
        out.extend_from_slice(&self.orig_width.to_le_bytes());
        out.extend_from_slice(&self.orig_height.to_le_bytes());
        out.push(self.orig_color_type);
        out.extend_from_slice(&self.phash64.to_le_bytes());
        out.extend_from_slice(&self.block_luma);
        out.extend_from_slice(&self.pixel_digest);
        out.extend_from_slice(&self.chunk_digest);
        out.extend_from_slice(&(self.author.len() as u16).to_le_bytes());
        out.extend_from_slice(self.author.as_bytes());
        out.extend_from_slice(&(self.claim.len() as u16).to_le_bytes());
        out.extend_from_slice(self.claim.as_bytes());
        debug_assert_eq!(out.len(), total_len);
        Ok(out)
    }

    /// Strictly decodes canonical little-endian `ProvenanceClaims` wire bytes (rejecting non-NFC
    /// strings, forbidden characters, invalid flags/dimensions/timestamps, and trailing bytes).
    pub fn decode(bytes: &[u8]) -> CoreResult<Self> {
        decode_claims_raw(bytes).map_err(CoreError::ProvenanceError)
    }
}

/// Decoded detached `.pcert` (`PNRC` v1) provenance receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedReceipt {
    /// Receipt format version (`1`).
    pub version: u8,
    /// ML-DSA algorithm.
    pub algorithm: SigningAlgorithm,
    /// Provenance flags bitfield (guaranteed equal to `claims.flags`).
    pub flags: u16,
    /// Parsed canonical provenance claims.
    pub claims: ProvenanceClaims,
    /// Exact canonical wire encoding of `claims` verified under ML-DSA.
    pub claims_bytes: Vec<u8>,
    /// Optional embedded verifying key (present iff `FLAG_EMBEDDED_PUBKEY` is set).
    pub embedded_vk: Option<SigningPublicKey>,
    /// Raw FIPS 204 ML-DSA signature bytes.
    pub signature: Vec<u8>,
}

/// Options for [`sign_cover_image`] and [`sign_image`].
#[derive(Debug, Clone)]
pub struct SignOptions {
    /// Signing mode (`Dual` by default).
    pub mode: ProvenanceMode,
    /// Track B watermark strength (`Balanced` by default; ignored in `Lossless` mode).
    pub watermark_strength: WatermarkStrength,
    /// Author name (NFC-normalized on sign, `<= 128` UTF-8 bytes).
    pub author: String,
    /// Claim / caption text (NFC-normalized on sign, `<= 512` UTF-8 bytes).
    pub claim: String,
    /// Claimed Unix timestamp in seconds (`0` if omitted, must be `<= 2^53 - 1`).
    pub created_utc: u64,
    /// Whether to embed the author's verifying key in Track A & `.pcert` (`false` by default).
    pub embed_pubkey: bool,
    /// Allow detectable lossy/palette/16-bit covers (`true` by default; `eXIf` is always stripped).
    pub allow_detectable_cover: bool,
}

impl Default for SignOptions {
    fn default() -> Self {
        Self {
            mode: ProvenanceMode::Dual,
            watermark_strength: WatermarkStrength::Balanced,
            author: String::new(),
            claim: String::new(),
            created_utc: 0,
            embed_pubkey: false,
            allow_detectable_cover: true,
        }
    }
}

/// Summary report returned by [`sign_cover_image`] and [`sign_image`].
#[derive(Debug, Clone)]
pub struct SignReport {
    /// 128-bit provenance identifier embedded in Track A/B and `.pcert`.
    pub provenance_id: [u8; 16],
    /// ML-DSA algorithm used.
    pub algorithm: SigningAlgorithm,
    /// 128-bit BLAKE3 fingerprint of the signing public key.
    pub author_fingerprint: [u8; FINGERPRINT_LEN],
    /// Provenance signing mode used.
    pub mode: ProvenanceMode,
    /// Track B watermark strength used (`None` in `Lossless` mode).
    pub watermark_strength: Option<WatermarkStrength>,
    /// Signed image width in pixels.
    pub width: u32,
    /// Signed image height in pixels.
    pub height: u32,
    /// Deterministic 64-bit perceptual hash of the pre-Track-A signed image.
    pub phash64: u64,
    /// RGB PSNR (dB) between input cover and final signed image (`None` if bit-identical).
    pub psnr_db: Option<f64>,
    /// Non-fatal warnings collected during decoding/signing.
    pub warnings: Vec<String>,
}

/// Options for keyless [`inspect_image`].
#[derive(Debug, Clone, Copy)]
pub struct InspectOptions {
    /// Enable Stage 2 blind arbitrary-crop Track B search (`true` by default).
    pub enable_crop_search: bool,
}

impl Default for InspectOptions {
    fn default() -> Self {
        Self {
            enable_crop_search: true,
        }
    }
}

/// Keyless inspection report returned by [`inspect_image`].
#[derive(Debug, Clone)]
pub struct InspectReport {
    /// Decoded image width in pixels.
    pub width: u32,
    /// Decoded image height in pixels.
    pub height: u32,
    /// Normalized pixel color type.
    pub color_type: CoverColorType,
    /// Deterministic 64-bit perceptual hash of the image.
    pub phash64: u64,
    /// Unverified Track A claims if a valid Track A payload was parsed.
    pub track_a: Option<ProvenanceClaims>,
    /// `true` iff Track A payload carries an embedded public key.
    pub track_a_has_embedded_pubkey: bool,
    /// `true` iff `eligible_pixels >= 86` and `header[0..4] == b"PNPR"` with failed version/tag or body/claims parse.
    pub track_a_header_corrupted: bool,
    /// Extracted Track B watermark metadata if present.
    pub track_b: Option<ExtractedWatermark>,
    /// Non-fatal diagnostic warnings.
    pub warnings: Vec<String>,
}

/// Options for [`verify_image`].
#[derive(Debug, Clone, Copy)]
pub struct VerifyOptions {
    /// Enable Stage 2 blind arbitrary-crop Track B search (`true` by default).
    pub enable_crop_search: bool,
    /// Allow fallback to perceptual/lossy verification when Track A or exact chunks fail on a lossless container (`false` by default).
    pub allow_lossy_fallback_on_png: bool,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        Self {
            enable_crop_search: true,
            allow_lossy_fallback_on_png: false,
        }
    }
}

/// Unified verification report returned by [`verify_image`].
#[derive(Debug, Clone)]
pub struct VerificationReport {
    /// Cryptographic key trust status.
    pub trust_status: TrustStatus,
    /// Content integrity classification.
    pub integrity_level: IntegrityLevel,
    /// Track used to verify (`Some(1)` for Track A, `Some(2)` for Track B, `None` if unverified).
    pub verified_via_track: Option<u8>,
    /// Provenance claims (unverified unless `trust_status == TrustStatus::VerifiedTrustedKey`).
    pub claims: Option<ProvenanceClaims>,
    /// Extracted Track B watermark metadata, if found.
    pub track_b: Option<ExtractedWatermark>,
    /// Hamming distance between claimed `phash64` and current image `phash64`, when computed.
    pub phash_distance: Option<u32>,
    /// Full-frame `16×16` luminance comparison report, when computed.
    pub block_diff: Option<BlockDiffReport>,
    /// Crop-aligned luminance comparison report, when computed.
    pub crop_match: Option<CropMatchReport>,
    /// Whether the supplied `.pcert` receipt signature verified (`None` if no receipt was supplied or its signature was not evaluated).
    pub receipt_signature_valid: Option<bool>,
    /// Human-readable verification summary/diagnostic detail.
    pub detail: String,
    /// Non-fatal warnings (e.g. alpha flattening, low-contrast pHash bypass, fallback flags).
    pub warnings: Vec<String>,
}

/// Result of [`simulate_jpeg_survival`].
#[derive(Debug, Clone)]
pub struct JpegSurvivalReport {
    /// Encoded JPEG bytes produced by the simulation.
    pub jpeg_bytes: Vec<u8>,
    /// JPEG quality parameter (`20..=100`).
    pub quality: u8,
    /// Crop margin percentage (`0..=20`).
    pub crop_margin_pct: u8,
    /// Resize percentage (`75..=100`).
    pub resize_pct: u8,
    /// Output JPEG width in pixels.
    pub out_width: u32,
    /// Output JPEG height in pixels.
    pub out_height: u32,
    /// RGB PSNR (dB) of the decoded JPEG against the pre-JPEG RGB image (`None` if identical).
    pub psnr_db: Option<f64>,
    /// Full [`verify_image`] result on the simulated JPEG derivative.
    pub verification: VerificationReport,
}

// ============================================================================
// Validation, Digests, Track A Scatter & Internal Helpers
// ============================================================================

#[inline]
fn is_forbidden_text_char(c: char, allow_newline: bool) -> bool {
    match c {
        '\n' => !allow_newline,
        '\u{0000}'..='\u{001F}' => true,
        '\u{007F}'..='\u{009F}' => true,
        '\u{2028}' | '\u{2029}' => true,
        '\u{202A}'..='\u{202E}' => true,
        '\u{2066}'..='\u{2069}' => true,
        '\u{200E}' | '\u{200F}' | '\u{061C}' => true,
        _ => false,
    }
}

fn validate_claim_text(
    s: &str,
    max_bytes: usize,
    allow_newline: bool,
    field: &str,
) -> Result<(), String> {
    if s.len() > max_bytes {
        return Err(format!(
            "{field} exceeds maximum length of {max_bytes} UTF-8 bytes (got {})",
            s.len()
        ));
    }
    if !s.nfc().eq(s.chars()) {
        return Err(format!("{field} is not in canonical Unicode NFC form"));
    }
    if s.chars().any(|c| is_forbidden_text_char(c, allow_newline)) {
        return Err(format!(
            "{field} contains forbidden control, line-separator, or bidi character"
        ));
    }
    Ok(())
}

fn validate_flags_invariants(flags: u16) -> Result<(), String> {
    if (flags & FLAG_RESERVED_MASK) != 0 {
        return Err(format!("reserved provenance flag bits set: 0x{flags:04x}"));
    }
    if (flags & (FLAG_TRACK_A_EMBEDDED | FLAG_TRACK_B_EMBEDDED)) == 0 {
        return Err("provenance flags must enable at least Track A or Track B".into());
    }
    let has_track_b = (flags & FLAG_TRACK_B_EMBEDDED) != 0;
    let strength_bits = (flags & FLAG_TRACK_B_STRENGTH_MASK) >> 3;
    if has_track_b != (strength_bits != 0) {
        return Err(format!(
            "inconsistent Track B flag/strength bits in flags 0x{flags:04x}"
        ));
    }
    Ok(())
}

fn validate_claims_invariants(claims: &ProvenanceClaims) -> Result<(), String> {
    if claims.version != PROVENANCE_CLAIMS_VERSION {
        return Err(format!(
            "unsupported provenance claims version: {}",
            claims.version
        ));
    }
    validate_flags_invariants(claims.flags)?;
    if claims.created_utc > MAX_CREATED_UTC {
        return Err(format!(
            "created_utc ({}) exceeds maximum safe integer ({MAX_CREATED_UTC})",
            claims.created_utc
        ));
    }
    if claims.orig_width == 0 || claims.orig_height == 0 {
        return Err(format!(
            "invalid zero original dimensions: {}x{}",
            claims.orig_width, claims.orig_height
        ));
    }
    let total_pixels = u64::from(claims.orig_width) * u64::from(claims.orig_height);
    if total_pixels > MAX_PIXELS {
        return Err(format!(
            "original dimensions {}x{} exceed MAX_PIXELS ({MAX_PIXELS})",
            claims.orig_width, claims.orig_height
        ));
    }
    if claims.orig_color_type != 3 && claims.orig_color_type != 4 {
        return Err(format!(
            "unsupported original color type tag: {}",
            claims.orig_color_type
        ));
    }
    validate_claim_text(&claims.author, MAX_AUTHOR_BYTES, false, "author")?;
    validate_claim_text(&claims.claim, MAX_CLAIM_BYTES, true, "claim")?;
    Ok(())
}

fn decode_claims_raw(bytes: &[u8]) -> Result<ProvenanceClaims, String> {
    if bytes.len() < CLAIMS_FIXED_BYTES {
        return Err(format!(
            "truncated provenance claims: got {} bytes, need at least {CLAIMS_FIXED_BYTES}",
            bytes.len()
        ));
    }

    let version = bytes[0];
    let algorithm = SigningAlgorithm::from_wire_id(bytes[1])
        .ok_or_else(|| format!("unsupported signing algorithm id: 0x{:02x}", bytes[1]))?;
    let flags = u16::from_le_bytes([bytes[2], bytes[3]]);

    let mut provenance_id = [0u8; 16];
    provenance_id.copy_from_slice(&bytes[4..20]);

    let mut author_fingerprint = [0u8; FINGERPRINT_LEN];
    author_fingerprint.copy_from_slice(&bytes[20..36]);

    let created_utc = u64::from_le_bytes([
        bytes[36], bytes[37], bytes[38], bytes[39], bytes[40], bytes[41], bytes[42], bytes[43],
    ]);
    let orig_width = u32::from_le_bytes([bytes[44], bytes[45], bytes[46], bytes[47]]);
    let orig_height = u32::from_le_bytes([bytes[48], bytes[49], bytes[50], bytes[51]]);
    let orig_color_type = bytes[52];
    let phash64 = u64::from_le_bytes([
        bytes[53], bytes[54], bytes[55], bytes[56], bytes[57], bytes[58], bytes[59], bytes[60],
    ]);

    let mut block_luma = [0u8; 256];
    block_luma.copy_from_slice(&bytes[61..317]);

    let mut pixel_digest = [0u8; 32];
    pixel_digest.copy_from_slice(&bytes[317..349]);

    let mut chunk_digest = [0u8; 32];
    chunk_digest.copy_from_slice(&bytes[349..381]);

    let author_len = u16::from_le_bytes([bytes[381], bytes[382]]) as usize;
    let author_end = 383usize
        .checked_add(author_len)
        .filter(|&e| e + 2 <= bytes.len())
        .ok_or_else(|| "truncated provenance claims author field".to_string())?;
    let author_str = core::str::from_utf8(&bytes[383..author_end])
        .map_err(|_| "invalid UTF-8 in provenance claims author".to_string())?;

    let claim_len = u16::from_le_bytes([bytes[author_end], bytes[author_end + 1]]) as usize;
    let claim_start = author_end + 2;
    let claim_end = claim_start
        .checked_add(claim_len)
        .filter(|&e| e <= bytes.len())
        .ok_or_else(|| "truncated provenance claims claim field".to_string())?;
    if claim_end != bytes.len() {
        return Err(format!(
            "unexpected trailing bytes in provenance claims: {} trailing byte(s)",
            bytes.len() - claim_end
        ));
    }
    let claim_str = core::str::from_utf8(&bytes[claim_start..claim_end])
        .map_err(|_| "invalid UTF-8 in provenance claims claim".to_string())?;

    let claims = ProvenanceClaims {
        version,
        algorithm,
        flags,
        provenance_id,
        author_fingerprint,
        created_utc,
        orig_width,
        orig_height,
        orig_color_type,
        phash64,
        block_luma,
        pixel_digest,
        chunk_digest,
        author: author_str.to_string(),
        claim: claim_str.to_string(),
    };

    validate_claims_invariants(&claims)?;
    Ok(claims)
}

#[must_use]
fn compute_chunk_digest(safe_chunks: &[([u8; 4], Vec<u8>)]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(CTX_PROVENANCE_CHUNKS);
    hasher.update(&(safe_chunks.len() as u32).to_le_bytes());
    for (tag, data) in safe_chunks {
        hasher.update(tag);
        hasher.update(&(data.len() as u32).to_le_bytes());
        hasher.update(data);
    }
    *hasher.finalize().as_bytes()
}

#[must_use]
fn compute_full_pixel_digest(img: &CoverImage) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(CTX_PROVENANCE_PIXELS);
    hasher.update(&img.width.to_le_bytes());
    hasher.update(&img.height.to_le_bytes());
    hasher.update(&[img.color_type.tag_byte()]);
    hasher.update(&img.pixels);
    *hasher.finalize().as_bytes()
}

#[must_use]
fn derive_track_a_header_indices(
    width: u32,
    height: u32,
    color_type: CoverColorType,
    eligible_pixels: u64,
) -> [u32; TRACK_A_HEADER_PIXELS] {
    let mut seed_in = [0u8; 9];
    seed_in[0..4].copy_from_slice(&width.to_le_bytes());
    seed_in[4..8].copy_from_slice(&height.to_le_bytes());
    seed_in[8] = color_type.tag_byte();
    let seed = blake3::derive_key(CTX_PROVENANCE_HEADER_POS, &seed_in);
    let mut shuffle = PixelShuffle::new(eligible_pixels as u32, &seed);
    let mut out = [0u32; TRACK_A_HEADER_PIXELS];
    for slot in &mut out {
        *slot = shuffle.next_index();
    }
    out
}

#[must_use]
fn derive_track_a_body_indices(
    header_indices: &[u32; TRACK_A_HEADER_PIXELS],
    provenance_id: &[u8; 16],
    width: u32,
    height: u32,
    color_type: CoverColorType,
    eligible_pixels: u64,
    body_pixels: usize,
) -> Vec<u32> {
    let mut sorted_header = *header_indices;
    sorted_header.sort_unstable();

    let mut seed_in = [0u8; 25];
    seed_in[0..16].copy_from_slice(provenance_id);
    seed_in[16..20].copy_from_slice(&width.to_le_bytes());
    seed_in[20..24].copy_from_slice(&height.to_le_bytes());
    seed_in[24] = color_type.tag_byte();
    let seed = blake3::derive_key(CTX_PROVENANCE_BODY_POS, &seed_in);

    let remaining = (eligible_pixels - TRACK_A_HEADER_PIXELS as u64) as u32;
    let mut shuffle = PixelShuffle::new_for_count(remaining, body_pixels as u32, &seed);
    let mut out = Vec::with_capacity(body_pixels);
    for _ in 0..body_pixels {
        out.push(map_remaining_slice(shuffle.next_index(), &sorted_header));
    }
    out
}

#[must_use]
fn compute_track_a_pixel_digest(
    img: &CoverImage,
    index_map: &EligibleIndexMap,
    header_indices: &[u32; TRACK_A_HEADER_PIXELS],
    body_indices: &[u32],
    body_len: usize,
) -> [u8; 32] {
    let mut masked: Vec<(usize, u8)> =
        Vec::with_capacity(TRACK_A_HEADER_PIXELS + body_indices.len());

    // Header: exact first 256 channel slots (pixels 0..85 use R,G,B; pixel 85 uses R only).
    for (k, &logical) in header_indices.iter().enumerate() {
        let px_off = index_map.pixel_offset(logical);
        let mask = if k + 1 < TRACK_A_HEADER_PIXELS {
            0b111u8
        } else {
            0b001u8
        };
        masked.push((px_off, mask));
    }

    // Body: exact `body_len * 8` channel slots; trailing 1-2 channels on last pixel remain unmasked.
    let total_body_bits = body_len * 8;
    let rem_bits = total_body_bits % 3;
    for (k, &logical) in body_indices.iter().enumerate() {
        let px_off = index_map.pixel_offset(logical);
        let mask = if k + 1 < body_indices.len() || rem_bits == 0 {
            0b111u8
        } else if rem_bits == 1 {
            0b001u8
        } else {
            0b011u8
        };
        masked.push((px_off, mask));
    }

    masked.sort_unstable_by_key(|&(off, _)| off);

    let mut hasher = blake3::Hasher::new_derive_key(CTX_PROVENANCE_PIXELS);
    hasher.update(&img.width.to_le_bytes());
    hasher.update(&img.height.to_le_bytes());
    hasher.update(&[img.color_type.tag_byte()]);

    let mut cursor = 0usize;
    for (off, ch_mask) in masked {
        if off > cursor {
            hasher.update(&img.pixels[cursor..off]);
        }
        let mut rgb = [img.pixels[off], img.pixels[off + 1], img.pixels[off + 2]];
        if (ch_mask & 0b001) != 0 {
            rgb[0] &= 0xFE;
        }
        if (ch_mask & 0b010) != 0 {
            rgb[1] &= 0xFE;
        }
        if (ch_mask & 0b100) != 0 {
            rgb[2] &= 0xFE;
        }
        hasher.update(&rgb);
        cursor = off + 3;
    }
    if cursor < img.pixels.len() {
        hasher.update(&img.pixels[cursor..]);
    }

    *hasher.finalize().as_bytes()
}

fn embed_msb_bits_lsb_replace(
    pixels: &mut [u8],
    index_map: &EligibleIndexMap,
    logical_indices: &[u32],
    data: &[u8],
) {
    let total_bits = data.len() * 8;
    for bit_idx in 0..total_bits {
        let bit = (data[bit_idx / 8] >> (7 - (bit_idx % 8))) & 1;
        let off = index_map.pixel_offset(logical_indices[bit_idx / 3]) + (bit_idx % 3);
        pixels[off] = (pixels[off] & 0xFE) | bit;
    }
}

fn extract_msb_bits_lsb(
    pixels: &[u8],
    index_map: &EligibleIndexMap,
    logical_indices: &[u32],
    out: &mut [u8],
) {
    out.fill(0);
    let total_bits = out.len() * 8;
    for bit_idx in 0..total_bits {
        let off = index_map.pixel_offset(logical_indices[bit_idx / 3]) + (bit_idx % 3);
        let bit = pixels[off] & 1;
        out[bit_idx / 8] |= bit << (7 - (bit_idx % 8));
    }
}

#[must_use]
fn compute_header_tag(header_prefix_28: &[u8]) -> [u8; 4] {
    let full = blake3::derive_key(CTX_PROVENANCE_HDR_CHECK, header_prefix_28);
    [full[0], full[1], full[2], full[3]]
}

#[must_use]
fn compute_rgb_psnr_db(orig: &CoverImage, modified: &CoverImage) -> Option<f64> {
    if orig.width != modified.width
        || orig.height != modified.height
        || orig.color_type != modified.color_type
    {
        return None;
    }
    let ch = orig.color_type.channels();
    let total_pixels = u64::from(orig.width) * u64::from(orig.height);
    if total_pixels == 0 {
        return None;
    }
    let mut sum_sq = 0u64;
    for (a, b) in orig
        .pixels
        .chunks_exact(ch)
        .zip(modified.pixels.chunks_exact(ch))
    {
        for c in 0..3 {
            let d = i64::from(a[c]) - i64::from(b[c]);
            sum_sq += (d * d) as u64;
        }
    }
    if sum_sq == 0 {
        None
    } else {
        let mse = (sum_sq as f64) / (3.0 * (total_pixels as f64));
        Some(10.0 * (255.0_f64 * 255.0_f64 / mse).log10())
    }
}

struct TrackAHeader {
    header_indices: [u32; TRACK_A_HEADER_PIXELS],
    alg_byte: u8,
    flags: u16,
    body_len: u32,
    provenance_id: [u8; 16],
}

enum TrackAProbe {
    InsufficientPixels,
    Absent,
    HeaderCorrupted,
    ValidHeader(Box<TrackAHeader>),
}

fn probe_track_a_header(img: &CoverImage, index_map: &EligibleIndexMap) -> TrackAProbe {
    let eligible = index_map.eligible_count();
    if eligible < TRACK_A_HEADER_PIXELS as u64 {
        return TrackAProbe::InsufficientPixels;
    }
    let header_indices =
        derive_track_a_header_indices(img.width, img.height, img.color_type, eligible);
    let mut hdr = [0u8; TRACK_A_HEADER_BYTES];
    extract_msb_bits_lsb(&img.pixels, index_map, &header_indices, &mut hdr);

    if hdr[0..4] != TRACK_A_MAGIC {
        return TrackAProbe::Absent;
    }
    let version = hdr[4];
    let expected_tag = compute_header_tag(&hdr[0..28]);
    if version != TRACK_A_VERSION || hdr[28..32] != expected_tag {
        return TrackAProbe::HeaderCorrupted;
    }

    let alg_byte = hdr[5];
    let flags = u16::from_le_bytes([hdr[6], hdr[7]]);
    let body_len = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
    let mut provenance_id = [0u8; 16];
    provenance_id.copy_from_slice(&hdr[12..28]);

    TrackAProbe::ValidHeader(Box::new(TrackAHeader {
        header_indices,
        alg_byte,
        flags,
        body_len,
        provenance_id,
    }))
}

struct ParsedTrackABody {
    claims: ProvenanceClaims,
    claims_bytes: Vec<u8>,
    embedded_vk: Option<SigningPublicKey>,
    signature: Vec<u8>,
    body_indices: Vec<u32>,
    body_len: usize,
}

fn parse_track_a_body(
    img: &CoverImage,
    index_map: &EligibleIndexMap,
    hdr: &TrackAHeader,
) -> Result<ParsedTrackABody, String> {
    let header_alg = SigningAlgorithm::from_wire_id(hdr.alg_byte).ok_or_else(|| {
        format!(
            "unsupported Track A header algorithm id: 0x{:02x}",
            hdr.alg_byte
        )
    })?;
    let body_len = hdr.body_len as usize;
    if body_len > MAX_PROVENANCE_BODY_BYTES {
        return Err(format!(
            "Track A body length ({body_len}) exceeds maximum ({MAX_PROVENANCE_BODY_BYTES})"
        ));
    }

    let body_bits = (hdr.body_len as u64)
        .checked_mul(8)
        .ok_or_else(|| "Track A body bit length overflow".to_string())?;
    let body_pixels_u64 = body_bits.div_ceil(3);
    let eligible = index_map.eligible_count();
    let needed = (TRACK_A_HEADER_PIXELS as u64)
        .checked_add(body_pixels_u64)
        .ok_or_else(|| "Track A pixel count overflow".to_string())?;
    if needed > eligible {
        return Err(format!(
            "Track A body requires {needed} eligible pixels, but image only has {eligible}"
        ));
    }

    let body_pixels = body_pixels_u64 as usize;
    let body_indices = derive_track_a_body_indices(
        &hdr.header_indices,
        &hdr.provenance_id,
        img.width,
        img.height,
        img.color_type,
        eligible,
        body_pixels,
    );
    let mut body_bytes = vec![0u8; body_len];
    extract_msb_bits_lsb(&img.pixels, index_map, &body_indices, &mut body_bytes);

    if body_bytes.len() < 4 {
        return Err("Track A body shorter than 4-byte claims_len prefix".into());
    }
    let claims_len =
        u32::from_le_bytes([body_bytes[0], body_bytes[1], body_bytes[2], body_bytes[3]]) as usize;
    let claims_end = 4usize
        .checked_add(claims_len)
        .filter(|&e| e <= body_bytes.len())
        .ok_or_else(|| "Track A body claims_len out of bounds".to_string())?;
    let claims_bytes = body_bytes[4..claims_end].to_vec();
    let claims = decode_claims_raw(&claims_bytes)?;

    if !claims.has_track_a() {
        return Err("Track A claims missing TRACK_A_EMBEDDED flag".into());
    }
    if hdr.flags != claims.flags {
        return Err("Track A header flags do not match claims flags".into());
    }
    if header_alg != claims.algorithm {
        return Err("Track A header algorithm does not match claims algorithm".into());
    }
    if hdr.provenance_id != claims.provenance_id {
        return Err("Track A header provenance_id does not match claims provenance_id".into());
    }

    let vk_len = if claims.has_embedded_pubkey() {
        claims.algorithm.verifying_key_len()
    } else {
        0
    };
    let sig_len = claims.algorithm.signature_len();
    let expected_body_len = 4usize
        .checked_add(claims_len)
        .and_then(|v| v.checked_add(vk_len))
        .and_then(|v| v.checked_add(sig_len))
        .ok_or_else(|| "Track A body length arithmetic overflow".to_string())?;
    if body_len != expected_body_len {
        return Err(format!(
            "Track A body length mismatch: header declares {body_len}, exact expected {expected_body_len}"
        ));
    }

    let vk_end = claims_end + vk_len;
    let embedded_vk = if vk_len > 0 {
        let vk = SigningPublicKey::from_bytes(claims.algorithm, &body_bytes[claims_end..vk_end])
            .map_err(|e| format!("invalid embedded verifying key in Track A body: {e}"))?;
        Some(vk)
    } else {
        None
    };
    let signature = body_bytes[vk_end..vk_end + sig_len].to_vec();

    Ok(ParsedTrackABody {
        claims,
        claims_bytes,
        embedded_vk,
        signature,
        body_indices,
        body_len,
    })
}

enum KeyVerifyOutcome {
    VerifiedTrustedKey,
    ValidUntrustedEmbeddedKey,
    KeyRequired,
    KeyFingerprintMismatch(String),
    SignatureInvalid(String),
}

fn verify_signature_with_key_rules(
    claims: &ProvenanceClaims,
    claims_bytes: &[u8],
    embedded_vk: Option<&SigningPublicKey>,
    signature: &[u8],
    pubkey: Option<&SigningPublicKey>,
) -> KeyVerifyOutcome {
    if let Some(pk) = pubkey {
        if pk.algorithm() != claims.algorithm {
            return KeyVerifyOutcome::KeyFingerprintMismatch(format!(
                "supplied public key algorithm ({}) does not match claimed algorithm ({})",
                pk.algorithm().name(),
                claims.algorithm.name()
            ));
        }
        if pk.fingerprint() != claims.author_fingerprint {
            return KeyVerifyOutcome::KeyFingerprintMismatch(
                "supplied public key fingerprint does not match claimed author fingerprint".into(),
            );
        }
        if let Some(evk) = embedded_vk {
            if evk != pk {
                return KeyVerifyOutcome::KeyFingerprintMismatch(
                    "supplied public key bytes do not match embedded verifying key".into(),
                );
            }
        }
        match pk.verify(claims_bytes, CTX_PROVENANCE_SIGN, signature) {
            Ok(()) => KeyVerifyOutcome::VerifiedTrustedKey,
            Err(_) => {
                KeyVerifyOutcome::SignatureInvalid("ML-DSA signature verification failed".into())
            }
        }
    } else if let Some(evk) = embedded_vk {
        if evk.algorithm() != claims.algorithm || evk.fingerprint() != claims.author_fingerprint {
            return KeyVerifyOutcome::SignatureInvalid(
                "embedded verifying key fingerprint/algorithm does not match claimed author".into(),
            );
        }
        match evk.verify(claims_bytes, CTX_PROVENANCE_SIGN, signature) {
            Ok(()) => KeyVerifyOutcome::ValidUntrustedEmbeddedKey,
            Err(_) => KeyVerifyOutcome::SignatureInvalid(
                "ML-DSA signature verification against embedded key failed".into(),
            ),
        }
    } else {
        KeyVerifyOutcome::KeyRequired
    }
}

fn check_png_chunks_strict(
    png_chunks: &PngRenderingChunks,
    img: &CoverImage,
    expected_chunk_digest: &[u8; 32],
) -> Result<(), String> {
    if png_chunks.ihdr_bit_depth != 8 {
        return Err(format!(
            "PNG IHDR bit depth is {} (expected 8-bit lossless PNG)",
            png_chunks.ihdr_bit_depth
        ));
    }
    let color_ok = (png_chunks.ihdr_color_type == 2 && img.color_type == CoverColorType::Rgb8)
        || (png_chunks.ihdr_color_type == 6 && img.color_type == CoverColorType::Rgba8);
    if !color_ok {
        return Err(format!(
            "PNG IHDR color type ({}) does not match canonical 8-bit RGB/RGBA ({:?})",
            png_chunks.ihdr_color_type, img.color_type
        ));
    }
    if png_chunks.has_plte {
        return Err("PNG contains PLTE palette chunk".into());
    }
    if png_chunks.has_trns {
        return Err("PNG contains tRNS transparency chunk".into());
    }
    if png_chunks.has_unbound_rendering_chunk {
        return Err(
            "PNG contains unbound rendering/orientation chunk (e.g. eXIf, cICP, mDCv, cLLI, sBIT, bKGD, or unknown pre-IDAT ancillary chunk)".into(),
        );
    }
    let actual_digest = compute_chunk_digest(&png_chunks.safe_chunks);
    if &actual_digest != expected_chunk_digest {
        return Err("PNG safe rendering chunks digest mismatch".into());
    }
    Ok(())
}

// ============================================================================
// Public Entry Points
// ============================================================================

/// Decodes an armored `.pcert` (`PNRC` v1) provenance receipt.
pub fn decode_receipt_armored(armored: &str) -> CoreResult<DecodedReceipt> {
    let raw = decode_armored(
        armored,
        RECEIPT_ARMOR_BEGIN,
        RECEIPT_ARMOR_END,
        MAX_ARMORED_RECEIPT_BYTES,
    )
    .map_err(CoreError::InvalidReceipt)?;

    if raw.len() < 12 {
        return Err(CoreError::InvalidReceipt(
            "truncated provenance receipt header".into(),
        ));
    }
    if raw[0..4] != RECEIPT_MAGIC {
        return Err(CoreError::InvalidReceipt(
            "invalid provenance receipt magic (expected PNRC)".into(),
        ));
    }
    let version = raw[4];
    if version != RECEIPT_VERSION {
        return Err(CoreError::InvalidReceipt(format!(
            "unsupported provenance receipt version: {version}"
        )));
    }
    let algorithm = SigningAlgorithm::from_wire_id(raw[5]).ok_or_else(|| {
        CoreError::InvalidReceipt(format!(
            "unsupported provenance receipt algorithm id: 0x{:02x}",
            raw[5]
        ))
    })?;
    let flags = u16::from_le_bytes([raw[6], raw[7]]);
    let claims_len = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;

    let claims_end = 12usize
        .checked_add(claims_len)
        .filter(|&e| e <= raw.len())
        .ok_or_else(|| {
            CoreError::InvalidReceipt("provenance receipt claims_len exceeds receipt size".into())
        })?;
    let claims_bytes = raw[12..claims_end].to_vec();
    let claims = decode_claims_raw(&claims_bytes).map_err(CoreError::InvalidReceipt)?;

    if claims.algorithm != algorithm {
        return Err(CoreError::InvalidReceipt(
            "receipt header algorithm does not match claims algorithm".into(),
        ));
    }
    if claims.flags != flags {
        return Err(CoreError::InvalidReceipt(
            "receipt header flags do not match claims flags".into(),
        ));
    }

    let vk_len = if claims.has_embedded_pubkey() {
        algorithm.verifying_key_len()
    } else {
        0
    };
    let sig_len = algorithm.signature_len();
    let expected_len = 12usize
        .checked_add(claims_len)
        .and_then(|v| v.checked_add(vk_len))
        .and_then(|v| v.checked_add(sig_len))
        .ok_or_else(|| CoreError::InvalidReceipt("receipt length arithmetic overflow".into()))?;
    if raw.len() != expected_len {
        return Err(CoreError::InvalidReceipt(format!(
            "provenance receipt byte length mismatch: got {}, expected {expected_len}",
            raw.len()
        )));
    }

    let vk_end = claims_end + vk_len;
    let embedded_vk = if vk_len > 0 {
        let vk =
            SigningPublicKey::from_bytes(algorithm, &raw[claims_end..vk_end]).map_err(|e| {
                CoreError::InvalidReceipt(format!("invalid embedded public key in receipt: {e}"))
            })?;
        Some(vk)
    } else {
        None
    };
    let signature = raw[vk_end..vk_end + sig_len].to_vec();

    Ok(DecodedReceipt {
        version,
        algorithm,
        flags,
        claims,
        claims_bytes,
        embedded_vk,
        signature,
    })
}

/// Signs an already-decoded [`CoverImage`] without PNG encoding.
pub fn sign_cover_image(
    cover: &CoverImage,
    sk: &SigningSecretKey,
    opts: &SignOptions,
    rng: &mut (impl TryCryptoRng + ?Sized),
) -> CoreResult<(CoverImage, String, SignReport)> {
    validate_cover_image(cover)?;

    if opts.created_utc > MAX_CREATED_UTC {
        return Err(CoreError::InvalidInput(format!(
            "created_utc ({}) exceeds maximum safe integer ({MAX_CREATED_UTC})",
            opts.created_utc
        )));
    }

    let norm_author: String = opts.author.nfc().collect();
    let norm_claim: String = opts.claim.nfc().collect();
    validate_claim_text(&norm_author, MAX_AUTHOR_BYTES, false, "author")
        .map_err(CoreError::InvalidInput)?;
    validate_claim_text(&norm_claim, MAX_CLAIM_BYTES, true, "claim")
        .map_err(CoreError::InvalidInput)?;

    let has_track_a = matches!(opts.mode, ProvenanceMode::Dual | ProvenanceMode::Lossless);
    let has_track_b = matches!(opts.mode, ProvenanceMode::Dual | ProvenanceMode::Watermark);
    let wm_strength = if has_track_b {
        Some(opts.watermark_strength)
    } else {
        None
    };

    let mut flags = 0u16;
    if opts.embed_pubkey {
        flags |= FLAG_EMBEDDED_PUBKEY;
    }
    if has_track_a {
        flags |= FLAG_TRACK_A_EMBEDDED;
    }
    if let Some(strength) = wm_strength {
        flags |= FLAG_TRACK_B_EMBEDDED | ((strength as u16) << 3);
    }

    let alg = sk.algorithm();
    let pk = sk.public_key();
    let author_fingerprint = pk.fingerprint();

    let claims_len = CLAIMS_FIXED_BYTES + norm_author.len() + norm_claim.len();
    let vk_len = if opts.embed_pubkey {
        alg.verifying_key_len()
    } else {
        0
    };
    let sig_len = alg.signature_len();
    let body_len = 4 + claims_len + vk_len + sig_len;
    if body_len > MAX_PROVENANCE_BODY_BYTES {
        return Err(CoreError::ProvenanceError(format!(
            "Track A body length ({body_len}) exceeds maximum ({MAX_PROVENANCE_BODY_BYTES})"
        )));
    }

    // Upfront Track A capacity check before modifying pixels or drawing RNG.
    let index_map = if has_track_a {
        let map = EligibleIndexMap::from_cover(cover);
        let eligible = map.eligible_count();
        let body_pixels = ((body_len as u64) * 8).div_ceil(3);
        let required_pixels = (TRACK_A_HEADER_PIXELS as u64) + body_pixels;
        if eligible < TRACK_A_HEADER_PIXELS as u64 || eligible < required_pixels {
            return Err(CoreError::InsufficientCapacity(format!(
                "cover image has {eligible} eligible pixels; Track A requires {required_pixels} eligible pixels"
            )));
        }
        Some(map)
    } else {
        None
    };

    // Prepare working signed cover: filter safe chunks identically to encode_cover_png(_, false).
    let mut signed = cover.clone();
    signed.chunks = PreservedPngChunks {
        safe_chunks: filter_safe_png_chunks(&cover.chunks.safe_chunks),
        exif: None,
    };
    signed.warnings.clear();

    // Normative CSPRNG draw #1: 16-byte provenance_id (in ALL modes including Lossless).
    let mut provenance_id = [0u8; 16];
    rng.try_fill_bytes(&mut provenance_id)
        .map_err(|e| CoreError::ProvenanceError(format!("CSPRNG failed: {e}")))?;

    // Embed Track B first if enabled (modifies RGB of strictly-opaque 8x8 blocks; alpha untouched).
    if let Some(strength) = wm_strength {
        embed_watermark_cover(&mut signed, &provenance_id, strength)?;
    }

    // Compute perceptual hashes and chunk digest on the exact pre-Track-A signing image.
    let phash64 = compute_phash64(&signed);
    let block_luma = compute_block_luma(&signed);
    let chunk_digest = compute_chunk_digest(&signed.chunks.safe_chunks);

    // Derive Track A positions and compute exact zero-unauthenticated-bit pixel_digest.
    let (track_a_plan, pixel_digest) = if let Some(ref map) = index_map {
        let eligible = map.eligible_count();
        let header_indices =
            derive_track_a_header_indices(signed.width, signed.height, signed.color_type, eligible);
        let body_pixels = (body_len * 8).div_ceil(3);
        let body_indices = derive_track_a_body_indices(
            &header_indices,
            &provenance_id,
            signed.width,
            signed.height,
            signed.color_type,
            eligible,
            body_pixels,
        );
        let digest =
            compute_track_a_pixel_digest(&signed, map, &header_indices, &body_indices, body_len);
        (Some((header_indices, body_indices)), digest)
    } else {
        (None, compute_full_pixel_digest(&signed))
    };

    let claims = ProvenanceClaims {
        version: PROVENANCE_CLAIMS_VERSION,
        algorithm: alg,
        flags,
        provenance_id,
        author_fingerprint,
        created_utc: opts.created_utc,
        orig_width: signed.width,
        orig_height: signed.height,
        orig_color_type: signed.color_type.tag_byte(),
        phash64,
        block_luma,
        pixel_digest,
        chunk_digest,
        author: norm_author,
        claim: norm_claim,
    };
    let claims_bytes = claims.encode()?;
    debug_assert_eq!(claims_bytes.len(), claims_len);

    // Normative CSPRNG draw #2: FIPS 204 ML-DSA hedged signing with 29-byte context.
    let signature = sk.sign(&claims_bytes, CTX_PROVENANCE_SIGN, rng)?;
    if signature.len() != sig_len {
        return Err(CoreError::ProvenanceError(format!(
            "unexpected ML-DSA signature length: got {}, expected {sig_len}",
            signature.len()
        )));
    }

    // Embed Track A header + body via MSB-first 1-bit LSB replacement if enabled.
    if let (Some(ref map), Some((header_indices, body_indices))) = (&index_map, track_a_plan) {
        let mut hdr = [0u8; TRACK_A_HEADER_BYTES];
        hdr[0..4].copy_from_slice(&TRACK_A_MAGIC);
        hdr[4] = TRACK_A_VERSION;
        hdr[5] = alg.wire_id();
        hdr[6..8].copy_from_slice(&flags.to_le_bytes());
        hdr[8..12].copy_from_slice(&(body_len as u32).to_le_bytes());
        hdr[12..28].copy_from_slice(&provenance_id);
        let tag = compute_header_tag(&hdr[0..28]);
        hdr[28..32].copy_from_slice(&tag);

        let mut body = Vec::with_capacity(body_len);
        body.extend_from_slice(&(claims_bytes.len() as u32).to_le_bytes());
        body.extend_from_slice(&claims_bytes);
        if opts.embed_pubkey {
            body.extend_from_slice(pk.as_bytes());
        }
        body.extend_from_slice(&signature);
        debug_assert_eq!(body.len(), body_len);

        embed_msb_bits_lsb_replace(&mut signed.pixels, map, &header_indices, &hdr);
        embed_msb_bits_lsb_replace(&mut signed.pixels, map, &body_indices, &body);
    }

    // Build detached .pcert (PNRC v1) armored receipt.
    let receipt_raw_len = 12 + claims_bytes.len() + vk_len + signature.len();
    let mut receipt_raw = Vec::with_capacity(receipt_raw_len);
    receipt_raw.extend_from_slice(&RECEIPT_MAGIC);
    receipt_raw.push(RECEIPT_VERSION);
    receipt_raw.push(alg.wire_id());
    receipt_raw.extend_from_slice(&flags.to_le_bytes());
    receipt_raw.extend_from_slice(&(claims_bytes.len() as u32).to_le_bytes());
    receipt_raw.extend_from_slice(&claims_bytes);
    if opts.embed_pubkey {
        receipt_raw.extend_from_slice(pk.as_bytes());
    }
    receipt_raw.extend_from_slice(&signature);
    let receipt_armored = encode_armored(RECEIPT_ARMOR_BEGIN, RECEIPT_ARMOR_END, &receipt_raw);

    let psnr_db = compute_rgb_psnr_db(cover, &signed);
    let report = SignReport {
        provenance_id,
        algorithm: alg,
        author_fingerprint,
        mode: opts.mode,
        watermark_strength: wm_strength,
        width: signed.width,
        height: signed.height,
        phash64,
        psnr_db,
        warnings: cover.warnings.clone(),
    };

    Ok((signed, receipt_armored, report))
}

/// Decodes `cover_bytes`, signs it according to `opts`, and encodes the resulting lossless PNG.
pub fn sign_image(
    cover_bytes: &[u8],
    sk: &SigningSecretKey,
    opts: &SignOptions,
    rng: &mut (impl TryCryptoRng + ?Sized),
) -> CoreResult<(Vec<u8>, String, SignReport)> {
    let cover = decode_cover(
        cover_bytes,
        CoverDecodeOptions {
            allow_detectable_cover: opts.allow_detectable_cover,
            keep_exif: false,
        },
    )?;
    let (signed_cover, receipt_armored, report) = sign_cover_image(&cover, sk, opts, rng)?;
    let png_bytes = encode_cover_png(&signed_cover, false)?;
    Ok((png_bytes, receipt_armored, report))
}

/// Performs keyless inspection of Track A claims and Track B watermark metadata.
pub fn inspect_image(image_bytes: &[u8], opts: &InspectOptions) -> CoreResult<InspectReport> {
    let img = decode_cover(
        image_bytes,
        CoverDecodeOptions {
            allow_detectable_cover: true,
            keep_exif: false,
        },
    )?;
    let phash64 = compute_phash64(&img);
    let index_map = EligibleIndexMap::from_cover(&img);

    let mut warnings = Vec::new();
    let (track_a, track_a_has_embedded_pubkey, track_a_header_corrupted) =
        match probe_track_a_header(&img, &index_map) {
            TrackAProbe::InsufficientPixels => {
                warnings.push(format!(
                    "Image has fewer than {TRACK_A_HEADER_PIXELS} eligible non-transparent pixels; Track A inspection skipped"
                ));
                (None, false, false)
            }
            TrackAProbe::Absent => (None, false, false),
            TrackAProbe::HeaderCorrupted => (None, false, true),
            TrackAProbe::ValidHeader(hdr) => match parse_track_a_body(&img, &index_map, &hdr) {
                Ok(parsed) => (Some(parsed.claims), parsed.embedded_vk.is_some(), false),
                Err(_) => (None, false, true),
            },
        };

    let track_b = extract_watermark_cover(&img, opts.enable_crop_search);

    Ok(InspectReport {
        width: img.width,
        height: img.height,
        color_type: img.color_type,
        phash64,
        track_a,
        track_a_has_embedded_pubkey,
        track_a_header_corrupted,
        track_b,
        warnings,
    })
}

/// Verifies an image via Track A (Path 1) or Track B + `.pcert` receipt (Path 2).
pub fn verify_image(
    image_bytes: &[u8],
    pubkey: Option<&SigningPublicKey>,
    receipt_armored: Option<&str>,
    opts: &VerifyOptions,
) -> CoreResult<VerificationReport> {
    // Decode receipt upfront; malformed receipts always return Err(CoreError::InvalidReceipt).
    let receipt = match receipt_armored {
        Some(text) => Some(decode_receipt_armored(text)?),
        None => None,
    };

    // Inspect raw container format and PNG rendering chunks BEFORE decoding pixels.
    let is_png = is_png_bytes(image_bytes);
    let is_lossless = is_lossless_image_container(image_bytes);
    let png_chunks = if is_png {
        Some(inspect_png_rendering_chunks(image_bytes)?)
    } else {
        None
    };

    let img = decode_cover(
        image_bytes,
        CoverDecodeOptions {
            allow_detectable_cover: true,
            keep_exif: false,
        },
    )?;

    let index_map = EligibleIndexMap::from_cover(&img);

    // ========================================================================
    // Path 1: Valid `PNPR` header found (`magic + version + header_tag` match)
    // Hard rule: NEVER fall through to Path 2 on body, flag, digest, chunk, receipt, or sig failure.
    // ========================================================================
    if let TrackAProbe::ValidHeader(hdr) = probe_track_a_header(&img, &index_map) {
        let mut warnings = Vec::new();
        let parsed = match parse_track_a_body(&img, &index_map, &hdr) {
            Ok(p) => p,
            Err(reason) => {
                return Ok(VerificationReport {
                    trust_status: TrustStatus::SignatureInvalid,
                    integrity_level: IntegrityLevel::Tampered,
                    verified_via_track: None,
                    claims: None,
                    track_b: None,
                    phash_distance: None,
                    block_diff: None,
                    crop_match: None,
                    receipt_signature_valid: None,
                    detail: format!("Track A payload tampered or malformed: {reason}"),
                    warnings,
                });
            }
        };

        // If detached receipt supplied, assert exact match across claims, embedded_vk, and signature.
        if let Some(ref rcpt) = receipt {
            if rcpt.claims != parsed.claims
                || rcpt.claims_bytes != parsed.claims_bytes
                || rcpt.embedded_vk != parsed.embedded_vk
                || rcpt.signature != parsed.signature
            {
                return Ok(VerificationReport {
                    trust_status: TrustStatus::SignatureInvalid,
                    integrity_level: IntegrityLevel::Tampered,
                    verified_via_track: None,
                    claims: Some(parsed.claims),
                    track_b: None,
                    phash_distance: None,
                    block_diff: None,
                    crop_match: None,
                    receipt_signature_valid: None,
                    detail:
                        "Supplied .pcert receipt does not match embedded Track A provenance payload"
                            .into(),
                    warnings,
                });
            }
        }

        // Recompute zero-unauthenticated-bit pixel_digest.
        let computed_pixel_digest = compute_track_a_pixel_digest(
            &img,
            &index_map,
            &hdr.header_indices,
            &parsed.body_indices,
            parsed.body_len,
        );
        if computed_pixel_digest != parsed.claims.pixel_digest {
            return Ok(VerificationReport {
                trust_status: TrustStatus::SignatureInvalid,
                integrity_level: IntegrityLevel::Tampered,
                verified_via_track: None,
                claims: Some(parsed.claims),
                track_b: None,
                phash_distance: None,
                block_diff: None,
                crop_match: None,
                receipt_signature_valid: None,
                detail: "Track A pixel digest mismatch: image pixels were modified after signing"
                    .into(),
                warnings,
            });
        }

        // PNG IHDR & rendering-chunk authentication (ExactLossless is strictly PNG-only).
        let mut capped_to_lossy_high_match = false;
        if let Some(ref chunks) = png_chunks {
            if let Err(reason) = check_png_chunks_strict(chunks, &img, &parsed.claims.chunk_digest)
            {
                if !opts.allow_lossy_fallback_on_png {
                    return Ok(VerificationReport {
                        trust_status: TrustStatus::SignatureInvalid,
                        integrity_level: IntegrityLevel::Tampered,
                        verified_via_track: None,
                        claims: Some(parsed.claims),
                        track_b: None,
                        phash_distance: None,
                        block_diff: None,
                        crop_match: None,
                        receipt_signature_valid: None,
                        detail: format!(
                            "Track A PNG header/rendering-chunk check failed: {reason}"
                        ),
                        warnings,
                    });
                }
                warnings.push(format!(
                    "PNG IHDR/rendering-chunk mismatch bypassed due to allow_lossy_fallback_on_png: {reason}"
                ));
                capped_to_lossy_high_match = true;
            }
        } else if !opts.allow_lossy_fallback_on_png {
            return Ok(VerificationReport {
                trust_status: TrustStatus::SignatureInvalid,
                integrity_level: IntegrityLevel::Tampered,
                verified_via_track: None,
                claims: Some(parsed.claims),
                track_b: None,
                phash_distance: None,
                block_diff: None,
                crop_match: None,
                receipt_signature_valid: None,
                detail: "Non-PNG container cannot verify PNG IHDR/rendering chunks; supply original PNG or pass --allow-lossy-fallback".into(),
                warnings,
            });
        } else {
            warnings.push("IHDR and rendering chunks unverified on non-PNG container".into());
            capped_to_lossy_high_match = true;
        }

        // Verify ML-DSA signature under key-resolution rules.
        let trust_status = match verify_signature_with_key_rules(
            &parsed.claims,
            &parsed.claims_bytes,
            parsed.embedded_vk.as_ref(),
            &parsed.signature,
            pubkey,
        ) {
            KeyVerifyOutcome::VerifiedTrustedKey => TrustStatus::VerifiedTrustedKey,
            KeyVerifyOutcome::ValidUntrustedEmbeddedKey => TrustStatus::ValidUntrustedEmbeddedKey,
            KeyVerifyOutcome::KeyRequired => {
                return Ok(VerificationReport {
                    trust_status: TrustStatus::KeyRequired,
                    integrity_level: IntegrityLevel::None,
                    verified_via_track: None,
                    claims: Some(parsed.claims),
                    track_b: None,
                    phash_distance: None,
                    block_diff: None,
                    crop_match: None,
                    receipt_signature_valid: None,
                    detail: "Track A signature requires author's public key (.ppk) to verify"
                        .into(),
                    warnings,
                });
            }
            KeyVerifyOutcome::KeyFingerprintMismatch(reason) => {
                return Ok(VerificationReport {
                    trust_status: TrustStatus::KeyFingerprintMismatch,
                    integrity_level: IntegrityLevel::None,
                    verified_via_track: None,
                    claims: Some(parsed.claims),
                    track_b: None,
                    phash_distance: None,
                    block_diff: None,
                    crop_match: None,
                    receipt_signature_valid: receipt.as_ref().map(|_| false),
                    detail: reason,
                    warnings,
                });
            }
            KeyVerifyOutcome::SignatureInvalid(reason) => {
                return Ok(VerificationReport {
                    trust_status: TrustStatus::SignatureInvalid,
                    integrity_level: IntegrityLevel::Tampered,
                    verified_via_track: None,
                    claims: Some(parsed.claims),
                    track_b: None,
                    phash_distance: None,
                    block_diff: None,
                    crop_match: None,
                    receipt_signature_valid: receipt.as_ref().map(|_| false),
                    detail: reason,
                    warnings,
                });
            }
        };

        let track_b = if parsed.claims.has_track_b() {
            extract_watermark_cover(&img, false)
        } else {
            None
        };
        let integrity_level = if capped_to_lossy_high_match {
            IntegrityLevel::LossyDerivativeHighMatch
        } else {
            IntegrityLevel::ExactLossless
        };
        let detail = if capped_to_lossy_high_match {
            "Track A pixel signature verified, but PNG IHDR/rendering chunks were not strictly verified (capped below ExactLossless)".into()
        } else {
            "Track A ML-DSA signature, exact pixel digest, and PNG rendering chunks verified".into()
        };

        return Ok(VerificationReport {
            trust_status,
            integrity_level,
            verified_via_track: Some(1),
            claims: Some(parsed.claims),
            track_b,
            phash_distance: None,
            block_diff: None,
            crop_match: None,
            receipt_signature_valid: receipt.as_ref().map(|_| true),
            detail,
            warnings,
        });
    }

    // ========================================================================
    // Path 2: No valid `PNPR` header found
    // ========================================================================
    let mut warnings = Vec::new();

    // Helper closure for informational receipt signature check when returning early.
    let eval_receipt_sig =
        |rcpt: &DecodedReceipt| -> Option<bool> {
            match verify_signature_with_key_rules(
                &rcpt.claims,
                &rcpt.claims_bytes,
                rcpt.embedded_vk.as_ref(),
                &rcpt.signature,
                pubkey,
            ) {
                KeyVerifyOutcome::VerifiedTrustedKey
                | KeyVerifyOutcome::ValidUntrustedEmbeddedKey => Some(true),
                KeyVerifyOutcome::KeyRequired => None,
                KeyVerifyOutcome::KeyFingerprintMismatch(_)
                | KeyVerifyOutcome::SignatureInvalid(_) => Some(false),
            }
        };

    // If receipt provided AND receipt does NOT claim Track B (`Lossless`-only receipt):
    // never run Stage 3 resize or accept Track B matches.
    if let Some(ref rcpt) = receipt {
        if !rcpt.claims.has_track_b() {
            let sig_valid = eval_receipt_sig(rcpt);
            if is_lossless
                && (img.width, img.height) == (rcpt.claims.orig_width, rcpt.claims.orig_height)
                && !opts.allow_lossy_fallback_on_png
            {
                return Ok(VerificationReport {
                    trust_status: TrustStatus::SignatureInvalid,
                    integrity_level: IntegrityLevel::TrackAMissingOnLossless,
                    verified_via_track: None,
                    claims: Some(rcpt.claims.clone()),
                    track_b: None,
                    phash_distance: None,
                    block_diff: None,
                    crop_match: None,
                    receipt_signature_valid: sig_valid,
                    detail: "Track A lossless signature is missing on exact-dimension lossless container".into(),
                    warnings,
                });
            }
            let phash_dist = phash_hamming_distance(rcpt.claims.phash64, compute_phash64(&img));
            return Ok(VerificationReport {
                trust_status: TrustStatus::NotFoundInImage,
                integrity_level: IntegrityLevel::None,
                verified_via_track: None,
                claims: Some(rcpt.claims.clone()),
                track_b: None,
                phash_distance: Some(phash_dist),
                block_diff: None,
                crop_match: None,
                receipt_signature_valid: sig_valid,
                detail: "Receipt is Lossless-only (no Track B watermark) and Track A was not found in image".into(),
                warnings,
            });
        }
    }

    // Run Track B extraction: Stage 1 -> Stage 2 (if enabled) -> Stage 3 (ONLY if receipt has TRACK_B_EMBEDDED).
    let mut track_b = extract_watermark_cover(&img, opts.enable_crop_search);
    if track_b.is_none() {
        if let Some(ref rcpt) = receipt {
            if rcpt.claims.has_track_b() {
                track_b = extract_watermark_rescaled(
                    &img,
                    rcpt.claims.orig_width,
                    rcpt.claims.orig_height,
                );
            }
        }
    }

    // Anti-downgrade guard on lossless containers (PNG & static lossless WebP VP8L/VP8X+VP8L).
    if let Some(ref rcpt) = receipt {
        if rcpt.claims.has_track_a()
            && is_lossless
            && (img.width, img.height) == (rcpt.claims.orig_width, rcpt.claims.orig_height)
        {
            if !opts.allow_lossy_fallback_on_png {
                let sig_valid = eval_receipt_sig(rcpt);
                return Ok(VerificationReport {
                    trust_status: TrustStatus::SignatureInvalid,
                    integrity_level: IntegrityLevel::TrackAMissingOnLossless,
                    verified_via_track: None,
                    claims: Some(rcpt.claims.clone()),
                    track_b,
                    phash_distance: None,
                    block_diff: None,
                    crop_match: None,
                    receipt_signature_valid: sig_valid,
                    detail: "Track A lossless signature missing on exact-dimension lossless container (possible anti-downgrade tamper)".into(),
                    warnings,
                });
            }
            warnings.push(
                "Track A signature missing on exact-dimension lossless container; continuing via Track B due to allow_lossy_fallback_on_png".into(),
            );
        }
    }

    match (track_b, receipt) {
        (Some(wm), Some(rcpt)) => {
            if wm.provenance_id != rcpt.claims.provenance_id {
                let sig_valid = eval_receipt_sig(&rcpt);
                return Ok(VerificationReport {
                    trust_status: TrustStatus::SignatureInvalid,
                    integrity_level: IntegrityLevel::None,
                    verified_via_track: None,
                    claims: Some(rcpt.claims),
                    track_b: Some(wm),
                    phash_distance: None,
                    block_diff: None,
                    crop_match: None,
                    receipt_signature_valid: sig_valid,
                    detail: "Track B watermark provenance_id does not match supplied .pcert receipt"
                        .into(),
                    warnings,
                });
            }

            let trust_status = match verify_signature_with_key_rules(
                &rcpt.claims,
                &rcpt.claims_bytes,
                rcpt.embedded_vk.as_ref(),
                &rcpt.signature,
                pubkey,
            ) {
                KeyVerifyOutcome::VerifiedTrustedKey => TrustStatus::VerifiedTrustedKey,
                KeyVerifyOutcome::ValidUntrustedEmbeddedKey => {
                    TrustStatus::ValidUntrustedEmbeddedKey
                }
                KeyVerifyOutcome::KeyRequired => {
                    return Ok(VerificationReport {
                        trust_status: TrustStatus::KeyRequired,
                        integrity_level: IntegrityLevel::None,
                        verified_via_track: None,
                        claims: Some(rcpt.claims),
                        track_b: Some(wm),
                        phash_distance: None,
                        block_diff: None,
                        crop_match: None,
                        receipt_signature_valid: None,
                        detail: "Receipt signature requires author's public key (.ppk) to verify"
                            .into(),
                        warnings,
                    });
                }
                KeyVerifyOutcome::KeyFingerprintMismatch(reason) => {
                    return Ok(VerificationReport {
                        trust_status: TrustStatus::KeyFingerprintMismatch,
                        integrity_level: IntegrityLevel::None,
                        verified_via_track: None,
                        claims: Some(rcpt.claims),
                        track_b: Some(wm),
                        phash_distance: None,
                        block_diff: None,
                        crop_match: None,
                        receipt_signature_valid: Some(false),
                        detail: reason,
                        warnings,
                    });
                }
                KeyVerifyOutcome::SignatureInvalid(reason) => {
                    return Ok(VerificationReport {
                        trust_status: TrustStatus::SignatureInvalid,
                        integrity_level: IntegrityLevel::None,
                        verified_via_track: None,
                        claims: Some(rcpt.claims),
                        track_b: Some(wm),
                        phash_distance: None,
                        block_diff: None,
                        crop_match: None,
                        receipt_signature_valid: Some(false),
                        detail: reason,
                        warnings,
                    });
                }
            };

            let orig_w = rcpt.claims.orig_width;
            let orig_h = rcpt.claims.orig_height;
            let cur_w = img.width;
            let cur_h = img.height;

            // Step 1: Watermark-only exact lossless check on same-size lossless container.
            let mut force_full_frame_perceptual = false;
            if !rcpt.claims.has_track_a() && is_lossless && (cur_w, cur_h) == (orig_w, orig_h) {
                let exact_err = if let Some(ref chunks) = png_chunks {
                    if img.color_type.tag_byte() != rcpt.claims.orig_color_type {
                        Some(format!(
                            "image color type ({:?}) does not match signed original color type tag ({})",
                            img.color_type, rcpt.claims.orig_color_type
                        ))
                    } else if compute_full_pixel_digest(&img) != rcpt.claims.pixel_digest {
                        Some("exact pixel digest mismatch on same-size lossless PNG".into())
                    } else {
                        check_png_chunks_strict(chunks, &img, &rcpt.claims.chunk_digest).err()
                    }
                } else {
                    Some("non-PNG lossless container cannot satisfy ExactLossless verification".into())
                };

                if let Some(reason) = exact_err {
                    if !opts.allow_lossy_fallback_on_png {
                        return Ok(VerificationReport {
                            trust_status: TrustStatus::SignatureInvalid,
                            integrity_level: IntegrityLevel::Tampered,
                            verified_via_track: None,
                            claims: Some(rcpt.claims),
                            track_b: Some(wm),
                            phash_distance: None,
                            block_diff: None,
                            crop_match: None,
                            receipt_signature_valid: Some(true),
                            detail: format!(
                                "Watermark-only same-size lossless integrity check failed: {reason}"
                            ),
                            warnings,
                        });
                    }
                    warnings.push(format!(
                        "Exact pixel/chunk check failed on same-size lossless container (falling back to perceptual check): {reason}"
                    ));
                    force_full_frame_perceptual = true;
                } else {
                    return Ok(VerificationReport {
                        trust_status,
                        integrity_level: IntegrityLevel::ExactLossless,
                        verified_via_track: Some(2),
                        claims: Some(rcpt.claims),
                        track_b: Some(wm),
                        phash_distance: None,
                        block_diff: None,
                        crop_match: None,
                        receipt_signature_valid: Some(true),
                        detail: "Watermark-only exact pixel digest, PNG IHDR/rendering chunks, and .pcert ML-DSA signature verified".into(),
                        warnings,
                    });
                }
            }

            // Step 2: Oversized rejection (when not Stage 3 rescaled).
            if !force_full_frame_perceptual
                && !wm.rescaled_from_receipt
                && (cur_w > orig_w || cur_h > orig_h)
            {
                return Ok(VerificationReport {
                    trust_status,
                    integrity_level: IntegrityLevel::VisualMismatch,
                    verified_via_track: Some(2),
                    claims: Some(rcpt.claims),
                    track_b: Some(wm),
                    phash_distance: None,
                    block_diff: None,
                    crop_match: None,
                    receipt_signature_valid: Some(true),
                    detail: format!(
                        "Image dimensions ({cur_w}x{cur_h}) exceed signed original ({orig_w}x{orig_h}) without rescale match"
                    ),
                    warnings,
                });
            }

            // Step 3: Cropped derivative check.
            let orig_aspect = f64::from(orig_w) / f64::from(orig_h);
            let cur_aspect = f64::from(cur_w) / f64::from(cur_h);
            let aspect_diff = ((cur_aspect / orig_aspect) - 1.0).abs();
            let is_cropped = !force_full_frame_perceptual
                && (wm.crop_offset != (0, 0)
                    || (!wm.rescaled_from_receipt
                        && (aspect_diff > ASPECT_RATIO_TOLERANCE
                            || cur_w < orig_w
                            || cur_h < orig_h)));

            if rcpt.claims.orig_color_type == 4 {
                warnings.push(
                    "Original image had an alpha channel (Rgba8); external JPEG converters flattening transparency over white/black instead of mid-gray 128 may shift transparent-region block_luma cells".into(),
                );
            }

            if is_cropped {
                let best_opt = compare_block_luma_cropped(
                    &rcpt.claims.block_luma,
                    orig_w,
                    orig_h,
                    &img,
                    wm.crop_offset,
                );
                let Some(best) = best_opt else {
                    return Ok(VerificationReport {
                        trust_status,
                        integrity_level: IntegrityLevel::VisualMismatch,
                        verified_via_track: Some(2),
                        claims: Some(rcpt.claims),
                        track_b: Some(wm),
                        phash_distance: None,
                        block_diff: None,
                        crop_match: None,
                        receipt_signature_valid: Some(true),
                        detail: "No valid crop alignment found within original image bounds".into(),
                        warnings,
                    });
                };

                let (integrity_level, detail) = if best.diff.mean_delta > 18.0 {
                    (
                        IntegrityLevel::VisualMismatch,
                        format!(
                            "Crop-aligned coarse-luminance mean delta ({:.2}) exceeds 18.0 threshold",
                            best.diff.mean_delta
                        ),
                    )
                } else if !best.strong_binding {
                    (
                        IntegrityLevel::CroppedWeakBinding,
                        format!(
                            "Extreme crop (< 25% of an original axis; {}x{} native cells) matches coarse luminance at origin ({}, {}) with mean delta {:.2}",
                            best.diff.grid_w,
                            best.diff.grid_h,
                            best.origin.0,
                            best.origin.1,
                            best.diff.mean_delta
                        ),
                    )
                } else if best.diff.max_delta >= 32 {
                    (
                        IntegrityLevel::LossyDerivativeModified,
                        format!(
                            "Cropped derivative at origin ({}, {}) shows regional luminance change (max delta {} >= 32, mean {:.2})",
                            best.origin.0,
                            best.origin.1,
                            best.diff.max_delta,
                            best.diff.mean_delta
                        ),
                    )
                } else {
                    (
                        IntegrityLevel::LossyDerivativeCropped,
                        format!(
                            "Provenance linked via cropped coarse-luminance match at origin ({}, {}) (mean delta {:.2}, max delta {})",
                            best.origin.0,
                            best.origin.1,
                            best.diff.mean_delta,
                            best.diff.max_delta
                        ),
                    )
                };

                return Ok(VerificationReport {
                    trust_status,
                    integrity_level,
                    verified_via_track: Some(2),
                    claims: Some(rcpt.claims),
                    track_b: Some(wm),
                    phash_distance: None,
                    block_diff: None,
                    crop_match: Some(best),
                    receipt_signature_valid: Some(true),
                    detail,
                    warnings,
                });
            }

            // Step 4: Full-frame / aspect-matched derivative perceptual comparison.
            let cur_phash = compute_phash64(&img);
            let phash_dist = phash_hamming_distance(rcpt.claims.phash64, cur_phash);
            let cur_block_luma = compute_block_luma(&img);
            let block_diff = compare_block_luma_full(&rcpt.claims.block_luma, &cur_block_luma);

            let min_luma = rcpt.claims.block_luma.iter().copied().min().unwrap_or(0);
            let max_luma = rcpt.claims.block_luma.iter().copied().max().unwrap_or(0);
            let orig_luma_range = max_luma.saturating_sub(min_luma);

            let (integrity_level, detail) = if orig_luma_range < LOW_CONTRAST_LUMA_RANGE_THRESHOLD {
                warnings
                    .push("pHash64 threshold bypassed: near-uniform low-contrast original".into());
                if block_diff.mean_delta > 25.0 || block_diff.max_delta >= 40 {
                    (
                        IntegrityLevel::VisualMismatch,
                        format!(
                            "Low-contrast original block_luma mismatch (mean delta {:.2}, max delta {})",
                            block_diff.mean_delta, block_diff.max_delta
                        ),
                    )
                } else if block_diff.mean_delta <= 8.0 && block_diff.max_delta < 25 {
                    (
                        IntegrityLevel::LossyDerivativeHighMatch,
                        format!(
                            "Provenance linked via coarse-luminance match on near-uniform original (mean delta {:.2}, max delta {})",
                            block_diff.mean_delta, block_diff.max_delta
                        ),
                    )
                } else {
                    (
                        IntegrityLevel::LossyDerivativeModified,
                        format!(
                            "Low-contrast derivative shows regional luminance change (mean delta {:.2}, max delta {})",
                            block_diff.mean_delta, block_diff.max_delta
                        ),
                    )
                }
            } else if phash_dist > 14 || block_diff.mean_delta > 25.0 {
                (
                    IntegrityLevel::VisualMismatch,
                    format!(
                        "Visual content mismatch against signed receipt (pHash distance {phash_dist}, mean block delta {:.2})",
                        block_diff.mean_delta
                    ),
                )
            } else if phash_dist <= 6 && block_diff.mean_delta <= 8.0 && block_diff.max_delta < 25 {
                (
                    IntegrityLevel::LossyDerivativeHighMatch,
                    format!(
                        "Provenance linked via coarse-luminance perceptual match (pHash distance {phash_dist}, mean delta {:.2}, max delta {})",
                        block_diff.mean_delta, block_diff.max_delta
                    ),
                )
            } else {
                (
                    IntegrityLevel::LossyDerivativeModified,
                    format!(
                        "Provenance linked with visual/regional modifications (pHash distance {phash_dist}, mean delta {:.2}, max delta {})",
                        block_diff.mean_delta, block_diff.max_delta
                    ),
                )
            };

            Ok(VerificationReport {
                trust_status,
                integrity_level,
                verified_via_track: Some(2),
                claims: Some(rcpt.claims),
                track_b: Some(wm),
                phash_distance: Some(phash_dist),
                block_diff: Some(block_diff),
                crop_match: None,
                receipt_signature_valid: Some(true),
                detail,
                warnings,
            })
        }
        (Some(wm), None) => Ok(VerificationReport {
            trust_status: TrustStatus::WatermarkOnlyNoReceipt,
            integrity_level: IntegrityLevel::None,
            verified_via_track: None,
            claims: None,
            track_b: Some(wm),
            phash_distance: None,
            block_diff: None,
            crop_match: None,
            receipt_signature_valid: None,
            detail: "Track B watermark provenance_id extracted; supply detached .pcert receipt to verify authorship and perceptual linkage".into(),
            warnings,
        }),
        (None, Some(rcpt)) => {
            let sig_valid = eval_receipt_sig(&rcpt);
            let phash_dist = phash_hamming_distance(rcpt.claims.phash64, compute_phash64(&img));
            Ok(VerificationReport {
                trust_status: TrustStatus::NotFoundInImage,
                integrity_level: IntegrityLevel::None,
                verified_via_track: None,
                claims: Some(rcpt.claims),
                track_b: None,
                phash_distance: Some(phash_dist),
                block_diff: None,
                crop_match: None,
                receipt_signature_valid: sig_valid,
                detail: "Neither Track A signature nor Track B watermark found in image".into(),
                warnings,
            })
        }
        (None, None) => Ok(VerificationReport {
            trust_status: TrustStatus::NotSigned,
            integrity_level: IntegrityLevel::None,
            verified_via_track: None,
            claims: None,
            track_b: None,
            phash_distance: None,
            block_diff: None,
            crop_match: None,
            receipt_signature_valid: None,
            detail: "Image does not contain a Pentimento Track A signature or Track B watermark"
                .into(),
            warnings,
        }),
    }
}

fn flatten_to_midgray_rgb(cover: &CoverImage) -> CoverImage {
    match cover.color_type {
        CoverColorType::Rgb8 => CoverImage {
            width: cover.width,
            height: cover.height,
            color_type: CoverColorType::Rgb8,
            pixels: cover.pixels.clone(),
            chunks: PreservedPngChunks::default(),
            warnings: Vec::new(),
        },
        CoverColorType::Rgba8 => {
            let total = (cover.width as usize) * (cover.height as usize);
            let mut rgb = Vec::with_capacity(total * 3);
            for px in cover.pixels.as_chunks::<4>().0 {
                let a = u32::from(px[3]);
                let inv_a = 255 - a;
                for &c in &px[0..3] {
                    rgb.push(((u32::from(c) * a + 128 * inv_a + 127) / 255) as u8);
                }
            }
            CoverImage {
                width: cover.width,
                height: cover.height,
                color_type: CoverColorType::Rgb8,
                pixels: rgb,
                chunks: PreservedPngChunks::default(),
                warnings: Vec::new(),
            }
        }
    }
}

fn crop_rgb_cover(src: &CoverImage, left: u32, top: u32, new_w: u32, new_h: u32) -> CoverImage {
    let src_w = src.width as usize;
    let dst_w = new_w as usize;
    let dst_h = new_h as usize;
    let mut pixels = Vec::with_capacity(dst_w * dst_h * 3);
    for dy in 0..dst_h {
        let row_start = (((top as usize) + dy) * src_w + (left as usize)) * 3;
        pixels.extend_from_slice(&src.pixels[row_start..row_start + dst_w * 3]);
    }
    CoverImage {
        width: new_w,
        height: new_h,
        color_type: CoverColorType::Rgb8,
        pixels,
        chunks: PreservedPngChunks::default(),
        warnings: Vec::new(),
    }
}

fn resize_rgb_bilinear(src: &CoverImage, new_w: u32, new_h: u32) -> CoverImage {
    let src_w = src.width as usize;
    let src_h = src.height as usize;
    let dst_w = new_w as usize;
    let dst_h = new_h as usize;
    let src_w_f = f64::from(src.width);
    let src_h_f = f64::from(src.height);
    let dst_w_f = f64::from(new_w);
    let dst_h_f = f64::from(new_h);
    let max_x = src_w - 1;
    let max_y = src_h - 1;
    let max_x_f = max_x as f64;
    let max_y_f = max_y as f64;

    let mut pixels = Vec::with_capacity(dst_w * dst_h * 3);
    for dy in 0..dst_h {
        let sy = (((dy as f64) + 0.5) * src_h_f / dst_h_f - 0.5).clamp(0.0, max_y_f);
        let y0 = sy.floor() as usize;
        let y1 = (y0 + 1).min(max_y);
        let fy = sy - (y0 as f64);
        for dx in 0..dst_w {
            let sx = (((dx as f64) + 0.5) * src_w_f / dst_w_f - 0.5).clamp(0.0, max_x_f);
            let x0 = sx.floor() as usize;
            let x1 = (x0 + 1).min(max_x);
            let fx = sx - (x0 as f64);

            let i00 = (y0 * src_w + x0) * 3;
            let i10 = (y0 * src_w + x1) * 3;
            let i01 = (y1 * src_w + x0) * 3;
            let i11 = (y1 * src_w + x1) * 3;

            for c in 0..3 {
                let v00 = f64::from(src.pixels[i00 + c]);
                let v10 = f64::from(src.pixels[i10 + c]);
                let v01 = f64::from(src.pixels[i01 + c]);
                let v11 = f64::from(src.pixels[i11 + c]);
                let top = v00 + (v10 - v00) * fx;
                let bot = v01 + (v11 - v01) * fx;
                let val = (top + (bot - top) * fy).round().clamp(0.0, 255.0) as u8;
                pixels.push(val);
            }
        }
    }

    CoverImage {
        width: new_w,
        height: new_h,
        color_type: CoverColorType::Rgb8,
        pixels,
        chunks: PreservedPngChunks::default(),
        warnings: Vec::new(),
    }
}

/// Simulates JPEG recompression (with optional mutually exclusive crop or resize) and verifies
/// Track B + `.pcert` survival on the resulting JPEG derivative.
pub fn simulate_jpeg_survival(
    signed_png_bytes: &[u8],
    pubkey: &SigningPublicKey,
    receipt_armored: &str,
    quality: u8,
    crop_margin_pct: u8,
    resize_pct: u8,
) -> CoreResult<JpegSurvivalReport> {
    if !(20..=100).contains(&quality) {
        return Err(CoreError::InvalidInput(format!(
            "JPEG quality ({quality}) must be in 20..=100"
        )));
    }
    if crop_margin_pct > 20 {
        return Err(CoreError::InvalidInput(format!(
            "crop_margin_pct ({crop_margin_pct}) must be in 0..=20"
        )));
    }
    if !(75..=100).contains(&resize_pct) {
        return Err(CoreError::InvalidInput(format!(
            "resize_pct ({resize_pct}) must be in 75..=100"
        )));
    }
    if crop_margin_pct > 0 && resize_pct < 100 {
        return Err(CoreError::InvalidInput(
            "crop_margin_pct and resize_pct are mutually exclusive (cannot crop and resize simultaneously)".into(),
        ));
    }

    // Validate receipt upfront before image processing.
    let _ = decode_receipt_armored(receipt_armored)?;

    let decoded = decode_cover(
        signed_png_bytes,
        CoverDecodeOptions {
            allow_detectable_cover: true,
            keep_exif: false,
        },
    )?;

    // Flatten Rgba8 over mid-gray 128 BEFORE any crop/resize so transparent RGB garbage never bleeds.
    let flat_rgb = flatten_to_midgray_rgb(&decoded);
    let w = flat_rgb.width;
    let h = flat_rgb.height;

    let pre_jpeg_rgb = if crop_margin_pct > 0 {
        let margin_x = ((u64::from(w) * u64::from(crop_margin_pct)) / 100) as u32;
        let margin_y = ((u64::from(h) * u64::from(crop_margin_pct)) / 100) as u32;
        let new_w = w.saturating_sub(margin_x);
        let new_h = h.saturating_sub(margin_y);
        if new_w < SIM_MIN_CROP_DIM || new_h < SIM_MIN_CROP_DIM {
            return Err(CoreError::InvalidInput(format!(
                "cropped dimensions ({new_w}x{new_h}) are smaller than minimum {SIM_MIN_CROP_DIM}x{SIM_MIN_CROP_DIM}"
            )));
        }
        let left = if margin_x >= 2 {
            ((margin_x / 2) | 1).min(margin_x)
        } else {
            margin_x
        };
        let top = if margin_y >= 2 {
            ((margin_y / 2) | 1).min(margin_y)
        } else {
            margin_y
        };
        crop_rgb_cover(&flat_rgb, left, top, new_w, new_h)
    } else if resize_pct < 100 {
        let new_w = ((u64::from(w) * u64::from(resize_pct)) / 100) as u32;
        let new_h = ((u64::from(h) * u64::from(resize_pct)) / 100) as u32;
        if new_w < SIM_MIN_RESIZE_DIM || new_h < SIM_MIN_RESIZE_DIM {
            return Err(CoreError::InvalidInput(format!(
                "resized dimensions ({new_w}x{new_h}) are smaller than minimum {SIM_MIN_RESIZE_DIM}x{SIM_MIN_RESIZE_DIM}"
            )));
        }
        let orig_aspect = f64::from(w) / f64::from(h);
        let new_aspect = f64::from(new_w) / f64::from(new_h);
        if ((new_aspect / orig_aspect) - 1.0).abs() > ASPECT_RATIO_TOLERANCE {
            return Err(CoreError::InvalidInput(format!(
                "resized dimensions ({new_w}x{new_h}) exceed 3% aspect ratio drift"
            )));
        }
        resize_rgb_bilinear(&flat_rgb, new_w, new_h)
    } else {
        flat_rgb
    };

    let out_width = pre_jpeg_rgb.width;
    let out_height = pre_jpeg_rgb.height;

    let mut jpeg_bytes = Vec::new();
    let mut enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpeg_bytes, quality);
    enc.encode(
        &pre_jpeg_rgb.pixels,
        out_width,
        out_height,
        image::ExtendedColorType::Rgb8,
    )
    .map_err(|e| CoreError::ImageEncode(format!("JPEG encode failed: {e}")))?;

    let decoded_jpeg = decode_cover(
        &jpeg_bytes,
        CoverDecodeOptions {
            allow_detectable_cover: true,
            keep_exif: false,
        },
    )?;
    let psnr_db = compute_rgb_psnr_db(&pre_jpeg_rgb, &decoded_jpeg);

    let verification = verify_image(
        &jpeg_bytes,
        Some(pubkey),
        Some(receipt_armored),
        &VerifyOptions::default(),
    )?;

    Ok(JpegSurvivalReport {
        jpeg_bytes,
        quality,
        crop_margin_pct,
        resize_pct,
        out_width,
        out_height,
        psnr_db,
        verification,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::convert::Infallible;
    use rand_core::TryRng;

    use crate::crypto::armor::{decode_armored, encode_armored};
    use crate::provenance::watermark::embed_watermark_cover;
    #[cfg(not(target_arch = "wasm32"))]
    use crate::stego::image_io::{decode_cover, CoverDecodeOptions};
    use crate::stego::image_io::{encode_cover_png, PreservedPngChunks};
    use crate::stego::scatter::{
        map_remaining_slice, ChaCha20WordStream, EligibleIndexMap, PixelShuffle,
    };
    use crate::CoreError;

    struct TestRng {
        stream: ChaCha20WordStream,
    }

    impl TestRng {
        fn new(seed: [u8; 32]) -> Self {
            Self {
                stream: ChaCha20WordStream::new(&seed),
            }
        }
    }

    impl TryRng for TestRng {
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

    impl TryCryptoRng for TestRng {}

    /// Rich synthetic textured RGB cover with strong spatial variation across all 16×16 cells.
    fn make_textured_rgb_cover(width: u32, height: u32, variant: u8) -> CoverImage {
        let mut pixels = Vec::with_capacity((width as usize) * (height as usize) * 3);
        let wf = f64::from(width.max(1));
        let hf = f64::from(height.max(1));
        for y in 0..height {
            let yn = f64::from(y) / hf;
            for x in 0..width {
                let xn = f64::from(x) / wf;
                let region = ((((x * 4) / width) + ((y * 4) / height) * 3) % 5) as i32;
                let base = 40 + region * 40;
                let wave = (((xn * 6.0).sin() + (yn * 5.0).cos()) * 28.0) as i32;
                let tex = ((x.wrapping_mul(17) ^ y.wrapping_mul(29) ^ (u32::from(variant) * 37))
                    & 0x1F) as i32
                    - 16;
                let r = (base + wave + tex).clamp(12, 244) as u8;
                let g =
                    (base - wave / 2 + tex + ((x * 200 / width) as i32) / 4).clamp(12, 244) as u8;
                let b = (220 - base / 2 + wave / 3 - tex).clamp(12, 244) as u8;
                pixels.extend_from_slice(&[r, g, b]);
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

    /// Rich synthetic RGBA8 cover with transparent border/patches while preserving >=1 opaque 8×8
    /// block in every 16×16 macro-tile slot.
    fn make_textured_rgba_cover(width: u32, height: u32) -> CoverImage {
        let base = make_textured_rgb_cover(width, height, 7);
        let mut pixels = Vec::with_capacity((width as usize) * (height as usize) * 4);
        for y in 0..height {
            for x in 0..width {
                let i = ((y * width + x) as usize) * 3;
                // Make top-left 64×64 corner transparent (with alpha=0) and a band translucent
                // (alpha=128) while keeping the rest strictly opaque so all 256 tile slots exist.
                let a = if x < 64 && y < 64 {
                    0u8
                } else if x < 96 && y < 64 {
                    128u8
                } else {
                    255u8
                };
                pixels.extend_from_slice(&[
                    base.pixels[i],
                    base.pixels[i + 1],
                    base.pixels[i + 2],
                    a,
                ]);
            }
        }
        CoverImage {
            width,
            height,
            color_type: CoverColorType::Rgba8,
            pixels,
            chunks: PreservedPngChunks::default(),
            warnings: Vec::new(),
        }
    }

    fn make_solid_rgb_cover(width: u32, height: u32, rgb: [u8; 3]) -> CoverImage {
        let mut pixels = Vec::with_capacity((width as usize) * (height as usize) * 3);
        for _ in 0..(width as usize) * (height as usize) {
            pixels.extend_from_slice(&rgb);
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

    #[cfg(not(target_arch = "wasm32"))]
    fn crop_cover(src: &CoverImage, x0: u32, y0: u32, w: u32, h: u32) -> CoverImage {
        let ch = src.color_type.channels();
        let src_w = src.width as usize;
        let mut pixels = Vec::with_capacity((w as usize) * (h as usize) * ch);
        for y in 0..(h as usize) {
            let row_start = (((y0 as usize) + y) * src_w + (x0 as usize)) * ch;
            pixels.extend_from_slice(&src.pixels[row_start..row_start + (w as usize) * ch]);
        }
        CoverImage {
            width: w,
            height: h,
            color_type: src.color_type,
            pixels,
            chunks: PreservedPngChunks::default(),
            warnings: Vec::new(),
        }
    }

    fn encode_jpeg_rgb(cover: &CoverImage, quality: u8) -> Vec<u8> {
        assert_eq!(cover.color_type, CoverColorType::Rgb8);
        let mut out = Vec::new();
        let mut enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, quality);
        enc.encode(
            &cover.pixels,
            cover.width,
            cover.height,
            image::ExtendedColorType::Rgb8,
        )
        .expect("encode jpeg");
        out
    }

    fn encode_webp_vp8x_vp8l(cover: &CoverImage) -> Vec<u8> {
        let mut vp8l_riff = Vec::new();
        let color = match cover.color_type {
            CoverColorType::Rgb8 => image_webp::ColorType::Rgb8,
            CoverColorType::Rgba8 => image_webp::ColorType::Rgba8,
        };
        image_webp::WebPEncoder::new(&mut vp8l_riff)
            .encode(&cover.pixels, cover.width, cover.height, color)
            .expect("encode vp8l webp");

        // Extract raw VP8L chunk payload from simple RIFF container.
        assert_eq!(&vp8l_riff[0..4], b"RIFF");
        assert_eq!(&vp8l_riff[8..12], b"WEBP");
        assert_eq!(&vp8l_riff[12..16], b"VP8L");
        let vp8l_len = u32::from_le_bytes(vp8l_riff[16..20].try_into().unwrap()) as usize;
        let vp8l_payload = &vp8l_riff[20..20 + vp8l_len];

        // Wrap in VP8X (EXIF flag set) + VP8L + EXIF chunk.
        let mut vp8x = [0u8; 10];
        vp8x[0] = 0x08; // EXIF flag
        if cover.color_type == CoverColorType::Rgba8 {
            vp8x[0] |= 0x10; // Alpha flag
        }
        let w_m1 = cover.width - 1;
        let h_m1 = cover.height - 1;
        vp8x[4..7].copy_from_slice(&w_m1.to_le_bytes()[..3]);
        vp8x[7..10].copy_from_slice(&h_m1.to_le_bytes()[..3]);
        let exif = b"Exif\0\0MM\0*\0\0\0\x08";

        let mut body = Vec::new();
        body.extend_from_slice(b"WEBP");
        for (tag, data) in [
            (*b"VP8X", vp8x.as_slice()),
            (*b"VP8L", vp8l_payload),
            (*b"EXIF", exif.as_slice()),
        ] {
            body.extend_from_slice(&tag);
            body.extend_from_slice(&(data.len() as u32).to_le_bytes());
            body.extend_from_slice(data);
            if data.len() % 2 == 1 {
                body.push(0);
            }
        }
        let mut riff = Vec::with_capacity(8 + body.len());
        riff.extend_from_slice(b"RIFF");
        riff.extend_from_slice(&(body.len() as u32).to_le_bytes());
        riff.extend_from_slice(&body);
        riff
    }

    fn make_png_chunk(tag: [u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + data.len());
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(&tag);
        out.extend_from_slice(data);
        let mut crc = flate2::Crc::new();
        crc.update(&tag);
        crc.update(data);
        out.extend_from_slice(&crc.sum().to_be_bytes());
        out
    }

    fn inject_png_chunk_before_idat(png_bytes: &[u8], tag: [u8; 4], data: &[u8]) -> Vec<u8> {
        // Find first IDAT chunk offset.
        let mut pos = 8usize;
        while pos + 12 <= png_bytes.len() {
            let len = u32::from_be_bytes(png_bytes[pos..pos + 4].try_into().unwrap()) as usize;
            let cur_tag: [u8; 4] = png_bytes[pos + 4..pos + 8].try_into().unwrap();
            if &cur_tag == b"IDAT" {
                let mut out = Vec::with_capacity(png_bytes.len() + 12 + data.len());
                out.extend_from_slice(&png_bytes[..pos]);
                out.extend_from_slice(&make_png_chunk(tag, data));
                out.extend_from_slice(&png_bytes[pos..]);
                return out;
            }
            pos += 12 + len;
        }
        panic!("IDAT not found");
    }

    fn track_a_header_indices(img: &CoverImage, index_map: &EligibleIndexMap) -> [u32; 86] {
        let mut seed_in = [0u8; 9];
        seed_in[0..4].copy_from_slice(&img.width.to_le_bytes());
        seed_in[4..8].copy_from_slice(&img.height.to_le_bytes());
        seed_in[8] = img.color_type.tag_byte();
        let seed = blake3::derive_key("pentimento.v1.provenance.header-pos", &seed_in);
        let mut shuffle = PixelShuffle::new(index_map.eligible_count() as u32, &seed);
        let mut out = [0u32; 86];
        for slot in &mut out {
            *slot = shuffle.next_index();
        }
        out
    }

    fn read_track_a_header_bytes(
        img: &CoverImage,
        index_map: &EligibleIndexMap,
        hdr_indices: &[u32; 86],
    ) -> [u8; 32] {
        let mut hdr = [0u8; 32];
        for bit_idx in 0..256usize {
            let off = index_map.pixel_offset(hdr_indices[bit_idx / 3]) + (bit_idx % 3);
            let bit = img.pixels[off] & 1;
            hdr[bit_idx / 8] |= bit << (7 - (bit_idx % 8));
        }
        hdr
    }

    fn write_track_a_header_bytes(
        img: &mut CoverImage,
        index_map: &EligibleIndexMap,
        hdr_indices: &[u32; 86],
        hdr: &[u8; 32],
    ) {
        for bit_idx in 0..256usize {
            let off = index_map.pixel_offset(hdr_indices[bit_idx / 3]) + (bit_idx % 3);
            let bit = (hdr[bit_idx / 8] >> (7 - (bit_idx % 8))) & 1;
            img.pixels[off] = (img.pixels[off] & 0xFE) | bit;
        }
    }

    fn track_a_first_body_pixel(
        img: &CoverImage,
        index_map: &EligibleIndexMap,
        hdr_indices: &[u32; 86],
        provenance_id: &[u8; 16],
    ) -> u32 {
        let mut sorted = *hdr_indices;
        sorted.sort_unstable();
        let mut seed_in = [0u8; 25];
        seed_in[0..16].copy_from_slice(provenance_id);
        seed_in[16..20].copy_from_slice(&img.width.to_le_bytes());
        seed_in[20..24].copy_from_slice(&img.height.to_le_bytes());
        seed_in[24] = img.color_type.tag_byte();
        let seed = blake3::derive_key("pentimento.v1.provenance.body-pos", &seed_in);
        let mut shuffle = PixelShuffle::new((index_map.eligible_count() - 86) as u32, &seed);
        map_remaining_slice(shuffle.next_index(), &sorted)
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn load_kungfutze_bytes() -> Vec<u8> {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/kungfutze.png");
        std::fs::read(&path).expect("read assets/kungfutze.png")
    }

    #[test]
    fn test_sign_verify_inspect_all_three_modes_and_embedded_pubkey_trust_semantics() {
        let cover = make_textured_rgb_cover(256, 256, 3);
        let cover_png = encode_cover_png(&cover, false).expect("encode cover");
        let mut rng = TestRng::new([0x11; 32]);

        let sk87 = SigningSecretKey::from_seed(SigningAlgorithm::MlDsa87, [0x21; 32]);
        let pk87 = sk87.public_key();
        let sk65 = SigningSecretKey::from_seed(SigningAlgorithm::MlDsa65, [0x22; 32]);
        let pk65 = sk65.public_key();

        // 1. Dual mode (ML-DSA-87, embed_pubkey = false):
        let opts_dual = SignOptions {
            mode: ProvenanceMode::Dual,
            watermark_strength: WatermarkStrength::Balanced,
            author: "Alice Studio".into(),
            claim: "Original photograph\nEdition 1/1".into(),
            created_utc: 1_765_000_000,
            embed_pubkey: false,
            allow_detectable_cover: true,
        };
        let (dual_png, dual_rcpt, dual_rep) =
            sign_image(&cover_png, &sk87, &opts_dual, &mut rng).expect("sign Dual ML-DSA-87");
        assert_eq!(dual_rep.mode, ProvenanceMode::Dual);
        assert_eq!(dual_rep.algorithm, SigningAlgorithm::MlDsa87);
        assert_eq!(
            dual_rep.watermark_strength,
            Some(WatermarkStrength::Balanced)
        );
        assert!(dual_rep.psnr_db.is_some());

        // Inspect Dual PNG
        let insp = inspect_image(&dual_png, &InspectOptions::default()).expect("inspect Dual");
        assert_eq!(insp.width, 256);
        assert_eq!(insp.height, 256);
        assert!(insp.track_a.is_some());
        assert!(!insp.track_a_has_embedded_pubkey);
        assert!(!insp.track_a_header_corrupted);
        assert!(insp.track_b.is_some());
        assert_eq!(
            insp.track_b.as_ref().unwrap().provenance_id,
            dual_rep.provenance_id
        );

        // Verify with trusted external .ppk -> VerifiedTrustedKey + ExactLossless
        let v_ok = verify_image(&dual_png, Some(&pk87), None, &VerifyOptions::default())
            .expect("verify Dual trusted");
        assert_eq!(v_ok.trust_status, TrustStatus::VerifiedTrustedKey);
        assert_eq!(v_ok.integrity_level, IntegrityLevel::ExactLossless);
        assert_eq!(v_ok.verified_via_track, Some(1));
        assert!(v_ok.track_b.is_some());

        // Verify with matching .pcert + trusted .ppk -> VerifiedTrustedKey + ExactLossless
        let v_both = verify_image(
            &dual_png,
            Some(&pk87),
            Some(&dual_rcpt),
            &VerifyOptions::default(),
        )
        .expect("verify Dual + receipt");
        assert_eq!(v_both.trust_status, TrustStatus::VerifiedTrustedKey);
        assert_eq!(v_both.integrity_level, IntegrityLevel::ExactLossless);
        assert_eq!(v_both.receipt_signature_valid, Some(true));

        // Verify without pubkey & without embedded pubkey -> KeyRequired
        let v_keyreq = verify_image(&dual_png, None, None, &VerifyOptions::default())
            .expect("verify KeyRequired");
        assert_eq!(v_keyreq.trust_status, TrustStatus::KeyRequired);
        assert_eq!(v_keyreq.integrity_level, IntegrityLevel::None);

        // Verify with wrong pubkey -> KeyFingerprintMismatch
        let v_mismatch = verify_image(&dual_png, Some(&pk65), None, &VerifyOptions::default())
            .expect("verify KeyFingerprintMismatch");
        assert_eq!(v_mismatch.trust_status, TrustStatus::KeyFingerprintMismatch);
        assert_eq!(v_mismatch.integrity_level, IntegrityLevel::None);

        // 2. Lossless mode (ML-DSA-65, embed_pubkey = true):
        let opts_lossless = SignOptions {
            mode: ProvenanceMode::Lossless,
            watermark_strength: WatermarkStrength::Strong, // ignored in Lossless
            author: "Bob".into(),
            claim: "Lossless archival scan".into(),
            created_utc: 0,
            embed_pubkey: true,
            allow_detectable_cover: true,
        };
        let (ll_png, ll_rcpt, ll_rep) = sign_image(&cover_png, &sk65, &opts_lossless, &mut rng)
            .expect("sign Lossless ML-DSA-65");
        assert_eq!(ll_rep.watermark_strength, None);
        let decoded_ll_rcpt = decode_receipt_armored(&ll_rcpt).expect("decode lossless receipt");
        assert!(decoded_ll_rcpt.embedded_vk.is_some());
        assert!(!decoded_ll_rcpt.claims.has_track_b());
        assert!(decoded_ll_rcpt.claims.has_track_a());

        // Without external pubkey -> ValidUntrustedEmbeddedKey (NEVER VerifiedTrustedKey!)
        let v_untrusted = verify_image(&ll_png, None, None, &VerifyOptions::default())
            .expect("verify embedded key");
        assert_eq!(
            v_untrusted.trust_status,
            TrustStatus::ValidUntrustedEmbeddedKey
        );
        assert_eq!(v_untrusted.integrity_level, IntegrityLevel::ExactLossless);
        assert_eq!(v_untrusted.verified_via_track, Some(1));

        // With matching external pubkey -> VerifiedTrustedKey
        let v_trusted65 = verify_image(&ll_png, Some(&pk65), None, &VerifyOptions::default())
            .expect("verify trusted ML-DSA-65");
        assert_eq!(v_trusted65.trust_status, TrustStatus::VerifiedTrustedKey);
        assert_eq!(v_trusted65.integrity_level, IntegrityLevel::ExactLossless);

        // 3. Watermark-only mode (ML-DSA-87, embed_pubkey = false):
        let opts_wm = SignOptions {
            mode: ProvenanceMode::Watermark,
            watermark_strength: WatermarkStrength::Balanced,
            author: "Carol".into(),
            claim: "Watermark only".into(),
            created_utc: 1_700_000_000,
            embed_pubkey: false,
            allow_detectable_cover: true,
        };
        let (wm_png, wm_rcpt, wm_rep) =
            sign_image(&cover_png, &sk87, &opts_wm, &mut rng).expect("sign Watermark");
        assert_eq!(wm_rep.mode, ProvenanceMode::Watermark);

        // No receipt -> WatermarkOnlyNoReceipt
        let v_wm_no_rcpt = verify_image(&wm_png, Some(&pk87), None, &VerifyOptions::default())
            .expect("verify WatermarkOnlyNoReceipt");
        assert_eq!(
            v_wm_no_rcpt.trust_status,
            TrustStatus::WatermarkOnlyNoReceipt
        );
        assert_eq!(v_wm_no_rcpt.integrity_level, IntegrityLevel::None);

        // Exact PNG + receipt + trusted key -> VerifiedTrustedKey + ExactLossless
        let v_wm_exact = verify_image(
            &wm_png,
            Some(&pk87),
            Some(&wm_rcpt),
            &VerifyOptions::default(),
        )
        .expect("verify Watermark exact PNG");
        assert_eq!(v_wm_exact.trust_status, TrustStatus::VerifiedTrustedKey);
        assert_eq!(v_wm_exact.integrity_level, IntegrityLevel::ExactLossless);
        assert_eq!(v_wm_exact.verified_via_track, Some(2));

        // 4. Unsigned image: NotSigned (without receipt), NotFoundInImage (with receipt)
        let v_unsigned = verify_image(&cover_png, Some(&pk87), None, &VerifyOptions::default())
            .expect("verify unsigned");
        assert_eq!(v_unsigned.trust_status, TrustStatus::NotSigned);
        assert_eq!(v_unsigned.integrity_level, IntegrityLevel::None);

        let v_not_found = verify_image(
            &cover_png,
            Some(&pk87),
            Some(&wm_rcpt),
            &VerifyOptions::default(),
        )
        .expect("verify NotFoundInImage");
        assert_eq!(v_not_found.trust_status, TrustStatus::NotFoundInImage);
        assert_eq!(v_not_found.integrity_level, IntegrityLevel::None);
        assert_eq!(v_not_found.receipt_signature_valid, Some(true));
        assert!(v_not_found.phash_distance.is_some());
    }

    #[test]
    fn test_track_a_zero_unauthenticated_bits_pixels_chunks_and_ihdr() {
        let mut cover = make_textured_rgba_cover(256, 256);
        cover
            .chunks
            .safe_chunks
            .push((*b"gAMA", 45_455u32.to_be_bytes().to_vec()));
        let mut rng = TestRng::new([0x33; 32]);
        let sk = SigningSecretKey::from_seed(SigningAlgorithm::MlDsa87, [0x44; 32]);
        let pk = sk.public_key();

        let opts = SignOptions {
            mode: ProvenanceMode::Lossless,
            author: "ZeroUnauth".into(),
            claim: "Every pixel bit and rendering chunk authenticated".into(),
            embed_pubkey: false,
            ..SignOptions::default()
        };
        let (signed_img, _rcpt, report) =
            sign_cover_image(&cover, &sk, &opts, &mut rng).expect("sign RGBA lossless");
        let signed_png = encode_cover_png(&signed_img, false).expect("encode signed PNG");

        // Baseline verifies cleanly.
        let base = verify_image(&signed_png, Some(&pk), None, &VerifyOptions::default()).unwrap();
        assert_eq!(base.trust_status, TrustStatus::VerifiedTrustedKey);
        assert_eq!(base.integrity_level, IntegrityLevel::ExactLossless);

        let index_map = EligibleIndexMap::from_cover(&signed_img);
        let hdr_indices = track_a_header_indices(&signed_img, &index_map);
        let first_body_logical =
            track_a_first_body_pixel(&signed_img, &index_map, &hdr_indices, &report.provenance_id);

        let assert_tampered = |png: &[u8], label: &str| {
            let v = verify_image(png, Some(&pk), None, &VerifyOptions::default())
                .unwrap_or_else(|e| panic!("{label}: unexpected Err({e})"));
            assert_eq!(
                (v.trust_status, v.integrity_level),
                (TrustStatus::SignatureInvalid, IntegrityLevel::Tampered),
                "{label}: expected SignatureInvalid/Tampered, got {:?}/{:?} ({})",
                v.trust_status,
                v.integrity_level,
                v.detail
            );
        };

        // 1. Single-bit flip in Track A payload LSB (first body pixel R LSB)
        {
            let mut m = signed_img.clone();
            let off = index_map.pixel_offset(first_body_logical);
            m.pixels[off] ^= 0x01;
            let png = encode_cover_png(&m, false).unwrap();
            assert_tampered(&png, "payload LSB flip");
        }

        // 2. Single-bit flip in Track A payload upper 7 bits (header pixel 0 R bit 1)
        {
            let mut m = signed_img.clone();
            let off = index_map.pixel_offset(hdr_indices[0]);
            m.pixels[off] ^= 0x02;
            let png = encode_cover_png(&m, false).unwrap();
            assert_tampered(&png, "payload upper-7-bits flip");
        }

        // 3. Single-bit flip in unused channel G of header pixel 85 (bit 256 is outside 256-bit header)
        {
            let mut m = signed_img.clone();
            let off = index_map.pixel_offset(hdr_indices[85]) + 1;
            m.pixels[off] ^= 0x01;
            let png = encode_cover_png(&m, false).unwrap();
            assert_tampered(&png, "unused channel of pixel 85 LSB flip");
        }

        // 4. Single-bit flip in non-payload pixel (transparent pixel (0,0) R channel)
        {
            let mut m = signed_img.clone();
            m.pixels[0] ^= 0x01;
            let png = encode_cover_png(&m, false).unwrap();
            assert_tampered(&png, "non-payload transparent pixel RGB flip");
        }

        // 5. Single-bit flip in alpha channel (opaque pixel (100,100) alpha 255 -> 254)
        {
            let mut m = signed_img.clone();
            let off = ((100 * m.width + 100) as usize) * 4 + 3;
            m.pixels[off] ^= 0x01;
            let png = encode_cover_png(&m, false).unwrap();
            assert_tampered(&png, "alpha channel flip");
        }

        // 6. PNG gAMA chunk swap
        {
            let mut m = signed_img.clone();
            m.chunks.safe_chunks = vec![(*b"gAMA", 50_000u32.to_be_bytes().to_vec())];
            let png = encode_cover_png(&m, false).unwrap();
            assert_tampered(&png, "gAMA chunk swap");
        }

        // 7. PNG iCCP chunk injection
        {
            let mut m = signed_img.clone();
            m.chunks.safe_chunks.push((
                *b"iCCP",
                b"fake-icc\0\0\x78\x9c\x03\x00\x00\x00\x00\x01".to_vec(),
            ));
            let png = encode_cover_png(&m, false).unwrap();
            assert_tampered(&png, "iCCP chunk injection");
        }

        // 8. PNG eXIf orientation injection
        {
            let png =
                inject_png_chunk_before_idat(&signed_png, *b"eXIf", b"Exif\0\0MM\0*\0\0\0\x08");
            assert_tampered(&png, "eXIf orientation injection");
        }

        // 9. PNG cICP HDR injection
        {
            let png = inject_png_chunk_before_idat(&signed_png, *b"cICP", &[9, 16, 0, 1]);
            assert_tampered(&png, "cICP HDR injection");
        }

        // 10. 16-bit PNG (STRIP_16) low-byte smuggling (same upper 8 bits, smuggled low byte!)
        {
            let mut pixels16 = Vec::with_capacity(signed_img.pixels.len() * 2);
            for (i, &b) in signed_img.pixels.iter().enumerate() {
                pixels16.push(b);
                pixels16.push(if i == 0 { 0x7F } else { b });
            }
            let mut png16 = Vec::new();
            {
                let mut enc = png::Encoder::new(&mut png16, signed_img.width, signed_img.height);
                enc.set_color(png::ColorType::Rgba);
                enc.set_depth(png::BitDepth::Sixteen);
                let mut w = enc.write_header().unwrap();
                for (tag, data) in &signed_img.chunks.safe_chunks {
                    w.write_chunk(png::chunk::ChunkType(*tag), data).unwrap();
                }
                w.write_image_data(&pixels16).unwrap();
                w.finish().unwrap();
            }
            assert_tampered(&png16, "16-bit PNG STRIP_16 low-byte smuggling");
        }

        // 11. Palette PNG re-encode of a small 2-color lossless-signed image (exact pixels match!)
        {
            let mut pal_cover = make_solid_rgb_cover(128, 128, [100, 100, 100]);
            let (pal_signed, _rcpt, _rep) =
                sign_cover_image(&pal_cover, &sk, &opts, &mut rng).expect("sign 2-color cover");
            // Build palette from all unique RGB values in pal_signed (<= 8 unique colors since LSB flips by <=1)
            let mut palette = Vec::new();
            let mut indices = Vec::with_capacity((pal_signed.width * pal_signed.height) as usize);
            for px in pal_signed.pixels.as_chunks::<3>().0 {
                let pos = palette
                    .as_chunks::<3>()
                    .0
                    .iter()
                    .position(|c| c == px)
                    .unwrap_or_else(|| {
                        let idx = palette.len() / 3;
                        palette.extend_from_slice(px);
                        idx
                    });
                indices.push(pos as u8);
            }
            assert!(palette.len() / 3 <= 256);
            let mut pal_png = Vec::new();
            {
                let mut enc = png::Encoder::new(&mut pal_png, pal_signed.width, pal_signed.height);
                enc.set_color(png::ColorType::Indexed);
                enc.set_depth(png::BitDepth::Eight);
                enc.set_palette(palette);
                let mut w = enc.write_header().unwrap();
                w.write_image_data(&indices).unwrap();
                w.finish().unwrap();
            }
            let _ = &mut pal_cover;
            assert_tampered(&pal_png, "palette PNG re-encode");
        }

        // 12. Inflated body_len in PNPR header (with recomputed valid header_tag -> enters Path 1)
        {
            let mut m = signed_img.clone();
            let mut hdr = read_track_a_header_bytes(&m, &index_map, &hdr_indices);
            let orig_body_len = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
            let inflated_body_len = orig_body_len + 4;
            hdr[8..12].copy_from_slice(&inflated_body_len.to_le_bytes());
            let new_tag = blake3::derive_key("pentimento.v1.provenance.hdr-check", &hdr[0..28]);
            hdr[28..32].copy_from_slice(&new_tag[..4]);
            write_track_a_header_bytes(&mut m, &index_map, &hdr_indices, &hdr);
            let png = encode_cover_png(&m, false).unwrap();
            assert_tampered(&png, "inflated body_len");
        }
    }

    #[test]
    fn test_anti_downgrade_png_and_vp8x_vp8l_and_lossless_receipt_forgery() {
        let cover = make_textured_rgb_cover(256, 256, 5);
        let cover_png = encode_cover_png(&cover, false).unwrap();
        let mut rng = TestRng::new([0x55; 32]);
        let sk = SigningSecretKey::from_seed(SigningAlgorithm::MlDsa87, [0x66; 32]);
        let pk = sk.public_key();

        // 1. Dual PNG: 1-bit PNPR header flip -> TrackAMissingOnLossless (on PNG AND VP8X+VP8L)
        let (dual_img, dual_rcpt, _rep) = sign_cover_image(
            &cover,
            &sk,
            &SignOptions {
                mode: ProvenanceMode::Dual,
                ..SignOptions::default()
            },
            &mut rng,
        )
        .unwrap();
        let index_map = EligibleIndexMap::from_cover(&dual_img);
        let hdr_indices = track_a_header_indices(&dual_img, &index_map);
        let mut hdr_flipped = dual_img.clone();
        let flip_off = index_map.pixel_offset(hdr_indices[0]);
        hdr_flipped.pixels[flip_off] ^= 0x01; // corrupts PNPR magic/header_tag!

        let hdr_flipped_png = encode_cover_png(&hdr_flipped, false).unwrap();
        let v_png = verify_image(
            &hdr_flipped_png,
            Some(&pk),
            Some(&dual_rcpt),
            &VerifyOptions::default(),
        )
        .unwrap();
        assert_eq!(v_png.trust_status, TrustStatus::SignatureInvalid);
        assert_eq!(
            v_png.integrity_level,
            IntegrityLevel::TrackAMissingOnLossless
        );

        let hdr_flipped_webp = encode_webp_vp8x_vp8l(&hdr_flipped);
        let v_webp = verify_image(
            &hdr_flipped_webp,
            Some(&pk),
            Some(&dual_rcpt),
            &VerifyOptions::default(),
        )
        .unwrap();
        assert_eq!(v_webp.trust_status, TrustStatus::SignatureInvalid);
        assert_eq!(
            v_webp.integrity_level,
            IntegrityLevel::TrackAMissingOnLossless
        );

        // 2. Watermark-only PNG tamper, 16-bit PNG, Rgb8->Rgba8 tamper, and VP8X+VP8L -> Tampered
        let (wm_img, wm_rcpt, _wm_rep) = sign_cover_image(
            &cover,
            &sk,
            &SignOptions {
                mode: ProvenanceMode::Watermark,
                ..SignOptions::default()
            },
            &mut rng,
        )
        .unwrap();

        // 2a. Same-size PNG single pixel tamper
        let mut wm_tampered = wm_img.clone();
        wm_tampered.pixels[0] ^= 0x01;
        let wm_tampered_png = encode_cover_png(&wm_tampered, false).unwrap();
        let v_wm_tamper = verify_image(
            &wm_tampered_png,
            Some(&pk),
            Some(&wm_rcpt),
            &VerifyOptions::default(),
        )
        .unwrap();
        assert_eq!(v_wm_tamper.trust_status, TrustStatus::SignatureInvalid);
        assert_eq!(v_wm_tamper.integrity_level, IntegrityLevel::Tampered);

        // 2b. 16-bit PNG re-encode of Watermark-only image
        let mut pixels16 = Vec::with_capacity(wm_img.pixels.len() * 2);
        for &b in &wm_img.pixels {
            pixels16.push(b);
            pixels16.push(b);
        }
        let mut wm_png16 = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut wm_png16, wm_img.width, wm_img.height);
            enc.set_color(png::ColorType::Rgb);
            enc.set_depth(png::BitDepth::Sixteen);
            let mut w = enc.write_header().unwrap();
            w.write_image_data(&pixels16).unwrap();
            w.finish().unwrap();
        }
        let v_wm_16 = verify_image(
            &wm_png16,
            Some(&pk),
            Some(&wm_rcpt),
            &VerifyOptions::default(),
        )
        .unwrap();
        assert_eq!(v_wm_16.trust_status, TrustStatus::SignatureInvalid);
        assert_eq!(v_wm_16.integrity_level, IntegrityLevel::Tampered);

        // 2c. Rgb8 -> Rgba8 color_type tamper
        let mut rgba_pixels = Vec::with_capacity((wm_img.width * wm_img.height * 4) as usize);
        for px in wm_img.pixels.as_chunks::<3>().0 {
            rgba_pixels.extend_from_slice(&[px[0], px[1], px[2], 255]);
        }
        let wm_rgba = CoverImage {
            width: wm_img.width,
            height: wm_img.height,
            color_type: CoverColorType::Rgba8,
            pixels: rgba_pixels,
            chunks: PreservedPngChunks::default(),
            warnings: Vec::new(),
        };
        let wm_rgba_png = encode_cover_png(&wm_rgba, false).unwrap();
        let v_wm_rgba = verify_image(
            &wm_rgba_png,
            Some(&pk),
            Some(&wm_rcpt),
            &VerifyOptions::default(),
        )
        .unwrap();
        assert_eq!(v_wm_rgba.trust_status, TrustStatus::SignatureInvalid);
        assert_eq!(v_wm_rgba.integrity_level, IntegrityLevel::Tampered);

        // 2d. VP8X+VP8L conversion of Watermark-only image
        let wm_webp = encode_webp_vp8x_vp8l(&wm_img);
        let v_wm_webp = verify_image(
            &wm_webp,
            Some(&pk),
            Some(&wm_rcpt),
            &VerifyOptions::default(),
        )
        .unwrap();
        assert_eq!(v_wm_webp.trust_status, TrustStatus::SignatureInvalid);
        assert_eq!(v_wm_webp.integrity_level, IntegrityLevel::Tampered);

        // 3. Lossless-only .pcert + forged Track B JPEG -> NotFoundInImage
        let (_ll_png, ll_rcpt, ll_rep) = sign_image(
            &cover_png,
            &sk,
            &SignOptions {
                mode: ProvenanceMode::Lossless,
                ..SignOptions::default()
            },
            &mut rng,
        )
        .unwrap();
        let mut forged_wm = cover.clone();
        embed_watermark_cover(
            &mut forged_wm,
            &ll_rep.provenance_id,
            WatermarkStrength::Balanced,
        )
        .unwrap();
        let forged_jpeg = encode_jpeg_rgb(&forged_wm, 80);
        let v_forged = verify_image(
            &forged_jpeg,
            Some(&pk),
            Some(&ll_rcpt),
            &VerifyOptions::default(),
        )
        .unwrap();
        assert_eq!(v_forged.trust_status, TrustStatus::NotFoundInImage);
        assert_eq!(v_forged.integrity_level, IntegrityLevel::None);
    }

    #[test]
    #[cfg(not(target_arch = "wasm32"))]
    fn test_track_b_end_to_end_kungfutze_saturated_white_black_and_rgba_warning() {
        let mut rng = TestRng::new([0x77; 32]);
        let sk = SigningSecretKey::from_seed(SigningAlgorithm::MlDsa87, [0x88; 32]);
        let pk = sk.public_key();

        // 1. assets/kungfutze.png Dual signing + JPEG Q=70 + 1200x900 crop (37,53) Q=70 + 75% resize Q=70
        let kf_bytes = load_kungfutze_bytes();
        let (kf_signed_png, kf_rcpt, _kf_rep) = sign_image(
            &kf_bytes,
            &sk,
            &SignOptions {
                mode: ProvenanceMode::Dual,
                watermark_strength: WatermarkStrength::Balanced,
                author: "Kungfutze".into(),
                claim: "Full photo test".into(),
                ..SignOptions::default()
            },
            &mut rng,
        )
        .expect("sign kungfutze Dual");
        let kf_signed = decode_cover(
            &kf_signed_png,
            CoverDecodeOptions {
                allow_detectable_cover: true,
                keep_exif: false,
            },
        )
        .unwrap();

        // 1a. JPEG Q=70 full-frame
        let kf_q70 = encode_jpeg_rgb(&kf_signed, 70);
        let v_q70 = verify_image(
            &kf_q70,
            Some(&pk),
            Some(&kf_rcpt),
            &VerifyOptions::default(),
        )
        .unwrap();
        assert_eq!(v_q70.trust_status, TrustStatus::VerifiedTrustedKey);
        assert_eq!(
            v_q70.integrity_level,
            IntegrityLevel::LossyDerivativeHighMatch
        );

        // 1b. 1200x900 crop at (37, 53) + JPEG Q=70 -> exact origin (37, 53) & crop_offset (37, 53)
        //     (Note: on high-contrast kungfutze.png, half-cell-shifted (37,53) has sub-cell edge
        //     aliasing max_delta == 34 >= 32 with mean_delta ~9.3, so strict max_delta < 32 classifies
        //     it as LossyDerivativeModified; we also verify LossyDerivativeCropped on a 10% crop below.)
        let kf_crop = crop_cover(&kf_signed, 37, 53, 1200, 900);
        let kf_crop_q70 = encode_jpeg_rgb(&kf_crop, 70);
        let v_crop = verify_image(
            &kf_crop_q70,
            Some(&pk),
            Some(&kf_rcpt),
            &VerifyOptions::default(),
        )
        .unwrap();
        assert_eq!(v_crop.trust_status, TrustStatus::VerifiedTrustedKey);
        assert!(
            matches!(
                v_crop.integrity_level,
                IntegrityLevel::LossyDerivativeCropped | IntegrityLevel::LossyDerivativeModified
            ),
            "unexpected integrity level: {:?} ({})",
            v_crop.integrity_level,
            v_crop.detail
        );
        let cm = v_crop.crop_match.expect("crop_match present");
        assert_eq!(cm.origin, (37, 53));
        assert!(cm.strong_binding);
        assert!(cm.diff.mean_delta <= 14.0);
        assert_eq!(v_crop.track_b.as_ref().unwrap().crop_offset, (37, 53));

        // 1b2. 10% cropped JPEG Q=70 on kungfutze.png -> LossyDerivativeCropped
        let sim_kf_crop = simulate_jpeg_survival(&kf_signed_png, &pk, &kf_rcpt, 70, 10, 100)
            .expect("sim 10% crop");
        assert_eq!(
            sim_kf_crop.verification.trust_status,
            TrustStatus::VerifiedTrustedKey
        );
        assert_eq!(
            sim_kf_crop.verification.integrity_level,
            IntegrityLevel::LossyDerivativeCropped,
            "10% crop detail: {}",
            sim_kf_crop.verification.detail
        );
        assert!(
            sim_kf_crop
                .verification
                .crop_match
                .as_ref()
                .unwrap()
                .strong_binding
        );

        // 1c. 75% resize + Q=70 via simulate_jpeg_survival -> LossyDerivativeHighMatch
        let sim_resize =
            simulate_jpeg_survival(&kf_signed_png, &pk, &kf_rcpt, 70, 0, 75).expect("sim 75%");
        assert_eq!(
            sim_resize.verification.trust_status,
            TrustStatus::VerifiedTrustedKey
        );
        assert_eq!(
            sim_resize.verification.integrity_level,
            IntegrityLevel::LossyDerivativeHighMatch
        );
        assert!(
            sim_resize
                .verification
                .track_b
                .as_ref()
                .unwrap()
                .rescaled_from_receipt
        );

        // 2. Pure-white (255,255,255) & pure-black (0,0,0) 512x512 Dual JPEG Q=60 -> orig_luma_range < 12 bypass
        for (label, color) in [("pure-white", [255, 255, 255]), ("pure-black", [0, 0, 0])] {
            let solid = make_solid_rgb_cover(512, 512, color);
            let (s_img, s_rcpt, _rep) = sign_cover_image(
                &solid,
                &sk,
                &SignOptions {
                    mode: ProvenanceMode::Dual,
                    watermark_strength: WatermarkStrength::Balanced,
                    ..SignOptions::default()
                },
                &mut rng,
            )
            .expect(label);
            let s_q60 = encode_jpeg_rgb(&s_img, 60);
            let v = verify_image(&s_q60, Some(&pk), Some(&s_rcpt), &VerifyOptions::default())
                .expect(label);
            assert_eq!(
                v.trust_status,
                TrustStatus::VerifiedTrustedKey,
                "{label} trust_status"
            );
            assert_eq!(
                v.integrity_level,
                IntegrityLevel::LossyDerivativeHighMatch,
                "{label} integrity_level (detail: {})",
                v.detail
            );
            assert!(
                v.warnings
                    .iter()
                    .any(|w| w.contains("pHash64 threshold bypassed")),
                "{label}: expected pHash bypass warning, got {:?}",
                v.warnings
            );
        }

        // 3. White-flattened Rgba8 JPEG emits alpha-flattening warning
        let rgba_cover = make_textured_rgba_cover(256, 256);
        let (rgba_signed, rgba_rcpt, _rep) = sign_cover_image(
            &rgba_cover,
            &sk,
            &SignOptions {
                mode: ProvenanceMode::Dual,
                ..SignOptions::default()
            },
            &mut rng,
        )
        .unwrap();
        // Flatten over white (255) like typical external JPEG converters
        let mut white_flat_pixels = Vec::with_capacity(256 * 256 * 3);
        for px in rgba_signed.pixels.as_chunks::<4>().0 {
            let a = u32::from(px[3]);
            for &ch in &px[0..3] {
                white_flat_pixels.push(((u32::from(ch) * a + 255 * (255 - a) + 127) / 255) as u8);
            }
        }
        let white_flat = CoverImage {
            width: 256,
            height: 256,
            color_type: CoverColorType::Rgb8,
            pixels: white_flat_pixels,
            chunks: PreservedPngChunks::default(),
            warnings: Vec::new(),
        };
        let white_jpeg = encode_jpeg_rgb(&white_flat, 80);
        let v_rgba_jpeg = verify_image(
            &white_jpeg,
            Some(&pk),
            Some(&rgba_rcpt),
            &VerifyOptions::default(),
        )
        .unwrap();
        assert_eq!(v_rgba_jpeg.trust_status, TrustStatus::VerifiedTrustedKey);
        assert!(
            v_rgba_jpeg
                .warnings
                .iter()
                .any(|w| w.to_lowercase().contains("alpha") || w.to_lowercase().contains("flatten")),
            "expected alpha-flattening warning, got {:?}",
            v_rgba_jpeg.warnings
        );
    }

    #[test]
    #[cfg(not(target_arch = "wasm32"))]
    fn test_high_res_12mp_crop_weak_binding_and_transplants() {
        let mut rng = TestRng::new([0x99; 32]);
        let sk = SigningSecretKey::from_seed(SigningAlgorithm::MlDsa65, [0xAA; 32]);
        let pk = sk.public_key();

        // 4000x3000 (12 MP) synthetic non-periodic landscape cover:
        // bright sky at top, smooth diagonal lighting gradient, dark foreground at bottom.
        let width = 4000u32;
        let height = 3000u32;
        let mut pixels = vec![0u8; (width as usize) * (height as usize) * 3];
        for y in 0..height as usize {
            let yn = (y as f64) / (height as f64);
            for x in 0..width as usize {
                let xn = (x as f64) / (width as f64);
                let base = if yn < 0.35 {
                    210.0 - 40.0 * xn + 20.0 * (1.0 - yn / 0.35)
                } else if yn < 0.70 {
                    95.0 + 70.0 * xn - 25.0 * ((yn - 0.35) / 0.35)
                } else {
                    35.0 + 30.0 * (1.0 - xn)
                };
                let luma = base.round().clamp(16.0, 240.0) as u8;
                let off = (y * (width as usize) + x) * 3;
                pixels[off] = luma;
                pixels[off + 1] = luma.saturating_add(((x + y) & 3) as u8);
                pixels[off + 2] = luma.saturating_sub(((x ^ y) & 3) as u8);
            }
        }
        let cover_12mp = CoverImage {
            width,
            height,
            color_type: CoverColorType::Rgb8,
            pixels,
            chunks: PreservedPngChunks::default(),
            warnings: Vec::new(),
        };

        let (signed_12mp, rcpt_12mp, rep_12mp) = sign_cover_image(
            &cover_12mp,
            &sk,
            &SignOptions {
                mode: ProvenanceMode::Dual,
                watermark_strength: WatermarkStrength::Balanced,
                ..SignOptions::default()
            },
            &mut rng,
        )
        .expect("sign 12MP Dual");

        // 1. Genuine 256x256 sub-25% crop -> CroppedWeakBinding (never VisualMismatch!)
        let genuine_256 = crop_cover(&signed_12mp, 520, 410, 256, 256);
        let genuine_256_jpg = encode_jpeg_rgb(&genuine_256, 75);
        let v_weak = verify_image(
            &genuine_256_jpg,
            Some(&pk),
            Some(&rcpt_12mp),
            &VerifyOptions::default(),
        )
        .unwrap();
        assert_eq!(v_weak.trust_status, TrustStatus::VerifiedTrustedKey);
        assert_eq!(v_weak.integrity_level, IntegrityLevel::CroppedWeakBinding);
        assert!(!v_weak.crop_match.as_ref().unwrap().strong_binding);

        // 2. Brightness-matched 256x256 transplant -> NEVER LossyDerivativeCropped / HighMatch!
        //    (Must be CroppedWeakBinding or VisualMismatch.)
        let mut flat_transplant = make_solid_rgb_cover(256, 256, [120, 120, 120]);
        embed_watermark_cover(
            &mut flat_transplant,
            &rep_12mp.provenance_id,
            WatermarkStrength::Balanced,
        )
        .unwrap();
        let flat_transplant_jpg = encode_jpeg_rgb(&flat_transplant, 75);
        let v_flat_tr = verify_image(
            &flat_transplant_jpg,
            Some(&pk),
            Some(&rcpt_12mp),
            &VerifyOptions::default(),
        )
        .unwrap();
        assert!(
            matches!(
                v_flat_tr.integrity_level,
                IntegrityLevel::VisualMismatch | IntegrityLevel::CroppedWeakBinding
            ),
            "brightness-matched transplant must NEVER return Cropped/HighMatch, got {:?}",
            v_flat_tr.integrity_level
        );

        // 3. Inverted (spanning sky-to-hills horizon so dark is on top & bright on bottom)
        //    and XOR-gradient 1200x900 (>=25% axis) transplants -> VisualMismatch!
        let mut inverted = crop_cover(&cover_12mp, 800, 600, 1200, 900);
        for p in &mut inverted.pixels {
            *p = 255 - *p;
        }
        embed_watermark_cover(
            &mut inverted,
            &rep_12mp.provenance_id,
            WatermarkStrength::Balanced,
        )
        .unwrap();
        let v_inv = verify_image(
            &encode_jpeg_rgb(&inverted, 75),
            Some(&pk),
            Some(&rcpt_12mp),
            &VerifyOptions::default(),
        )
        .unwrap();
        assert_eq!(
            v_inv.integrity_level,
            IntegrityLevel::VisualMismatch,
            "v_inv detail={}, crop_match={:?}",
            v_inv.detail,
            v_inv.crop_match
        );

        let mut grad_pixels = Vec::with_capacity(1200 * 900 * 3);
        for y in 0..900u32 {
            for x in 0..1200u32 {
                let v = (((x * 255) / 1200) ^ ((y * 255) / 900)) as u8;
                grad_pixels.extend_from_slice(&[v, v, v]);
            }
        }
        let mut grad_transplant = CoverImage {
            width: 1200,
            height: 900,
            color_type: CoverColorType::Rgb8,
            pixels: grad_pixels,
            chunks: PreservedPngChunks::default(),
            warnings: Vec::new(),
        };
        embed_watermark_cover(
            &mut grad_transplant,
            &rep_12mp.provenance_id,
            WatermarkStrength::Balanced,
        )
        .unwrap();
        let v_grad = verify_image(
            &encode_jpeg_rgb(&grad_transplant, 75),
            Some(&pk),
            Some(&rcpt_12mp),
            &VerifyOptions::default(),
        )
        .unwrap();
        assert_eq!(
            v_grad.integrity_level,
            IntegrityLevel::VisualMismatch,
            "v_grad detail={}, crop_match={:?}",
            v_grad.detail,
            v_grad.crop_match
        );

        // 4. Oversized (orig_w + 1) shifted transplant on smaller 512x512 cover -> VisualMismatch
        let cover_512 = make_textured_rgb_cover(512, 512, 9);
        let (signed_512, rcpt_512, rep_512) = sign_cover_image(
            &cover_512,
            &sk,
            &SignOptions {
                mode: ProvenanceMode::Dual,
                ..SignOptions::default()
            },
            &mut rng,
        )
        .unwrap();
        let mut oversized = make_textured_rgb_cover(513, 512, 9);
        embed_watermark_cover(
            &mut oversized,
            &rep_512.provenance_id,
            WatermarkStrength::Balanced,
        )
        .unwrap();
        let v_over = verify_image(
            &encode_jpeg_rgb(&oversized, 80),
            Some(&pk),
            Some(&rcpt_512),
            &VerifyOptions::default(),
        )
        .unwrap();
        assert_eq!(v_over.integrity_level, IntegrityLevel::VisualMismatch);

        // 5. Genuine 1200x900 crop -> LossyDerivativeCropped; 200x200 edited patch on it -> LossyDerivativeModified
        let genuine_1200 = crop_cover(&signed_12mp, 200, 1200, 1200, 900);
        let v_gen_crop = verify_image(
            &encode_jpeg_rgb(&genuine_1200, 75),
            Some(&pk),
            Some(&rcpt_12mp),
            &VerifyOptions::default(),
        )
        .unwrap();
        assert_eq!(v_gen_crop.trust_status, TrustStatus::VerifiedTrustedKey);
        assert_eq!(
            v_gen_crop.integrity_level,
            IntegrityLevel::LossyDerivativeCropped,
            "v_gen_crop detail: {}",
            v_gen_crop.detail
        );

        let mut patched_crop = genuine_1200;
        for y in 300..500usize {
            for x in 400..600usize {
                let off = (y * 1200 + x) * 3;
                patched_crop.pixels[off] = 255;
                patched_crop.pixels[off + 1] = 255;
                patched_crop.pixels[off + 2] = 255;
            }
        }
        let v_patch = verify_image(
            &encode_jpeg_rgb(&patched_crop, 75),
            Some(&pk),
            Some(&rcpt_12mp),
            &VerifyOptions::default(),
        )
        .unwrap();
        assert_eq!(v_patch.trust_status, TrustStatus::VerifiedTrustedKey);
        assert_eq!(
            v_patch.integrity_level,
            IntegrityLevel::LossyDerivativeModified,
            "v_patch detail: {}",
            v_patch.detail
        );

        // 6. Adaptive low-pass-matched transplant explicitly documenting the coarse-luminance threat-model boundary:
        //    an adversary who knows the 16x16/32x32 low-pass luminance and re-embeds the public provenance_id
        //    into chroma-altered / fine-detail-altered content with matching coarse luminance achieves perceptual match.
        let mut adaptive = signed_512.clone();
        // Flip fine-detail checkerboard (±6 alternating per pixel) & swap chroma while preserving BT.601 luma
        for y in 0..512usize {
            for x in 0..512usize {
                let off = (y * 512 + x) * 3;
                let y_luma = (0.299 * f64::from(adaptive.pixels[off])
                    + 0.587 * f64::from(adaptive.pixels[off + 1])
                    + 0.114 * f64::from(adaptive.pixels[off + 2]))
                .round()
                .clamp(0.0, 255.0) as u8;
                // Monochrome same-luma content completely discards original color while keeping coarse luminance identical
                adaptive.pixels[off] = y_luma;
                adaptive.pixels[off + 1] = y_luma;
                adaptive.pixels[off + 2] = y_luma;
            }
        }
        embed_watermark_cover(
            &mut adaptive,
            &rep_512.provenance_id,
            WatermarkStrength::Balanced,
        )
        .unwrap();
        let v_adaptive = verify_image(
            &encode_jpeg_rgb(&adaptive, 80),
            Some(&pk),
            Some(&rcpt_512),
            &VerifyOptions::default(),
        )
        .unwrap();
        // Documents threat-model boundary: coarse-luminance match is NOT exact pixel authentication.
        assert_eq!(v_adaptive.trust_status, TrustStatus::VerifiedTrustedKey);
        assert_eq!(
            v_adaptive.integrity_level,
            IntegrityLevel::LossyDerivativeHighMatch
        );
    }

    #[test]
    fn test_validation_guards_all_transparent_non_nfc_created_utc_and_jpeg_sim() {
        let mut rng = TestRng::new([0xBB; 32]);
        let sk = SigningSecretKey::from_seed(SigningAlgorithm::MlDsa65, [0xCC; 32]);
        let pk = sk.public_key();

        // 1. All-transparent Rgba8 inspect_image degrades cleanly (track_a: None + warning, no panic)
        let all_trans = CoverImage {
            width: 64,
            height: 64,
            color_type: CoverColorType::Rgba8,
            pixels: vec![0u8; 64 * 64 * 4],
            chunks: PreservedPngChunks::default(),
            warnings: Vec::new(),
        };
        let all_trans_png = encode_cover_png(&all_trans, false).unwrap();
        let insp = inspect_image(&all_trans_png, &InspectOptions::default())
            .expect("all-transparent inspect must not error or panic");
        assert!(insp.track_a.is_none());
        assert!(!insp.track_a_header_corrupted);
        assert!(insp.track_b.is_none());
        assert!(!insp.warnings.is_empty());

        // Sign on all-transparent fails with InsufficientCapacity
        assert!(matches!(
            sign_image(
                &all_trans_png,
                &sk,
                &SignOptions {
                    mode: ProvenanceMode::Lossless,
                    ..SignOptions::default()
                },
                &mut rng
            ),
            Err(CoreError::InsufficientCapacity(_))
        ));

        // 2. created_utc > 9_007_199_254_740_991 rejected on BOTH sign and decode
        let cover = make_textured_rgb_cover(256, 256, 2);
        let cover_png = encode_cover_png(&cover, false).unwrap();
        assert!(matches!(
            sign_image(
                &cover_png,
                &sk,
                &SignOptions {
                    mode: ProvenanceMode::Lossless,
                    created_utc: MAX_CREATED_UTC + 1,
                    ..SignOptions::default()
                },
                &mut rng
            ),
            Err(CoreError::InvalidInput(_))
        ));

        // Sign with valid NFD author -> normalized to NFC on sign; then tamper wire receipt to non-NFC & bad created_utc
        let (signed_png, valid_rcpt, _rep) = sign_image(
            &cover_png,
            &sk,
            &SignOptions {
                mode: ProvenanceMode::Dual,
                author: "Cafe\u{0301}".into(), // NFD -> NFC "Café"
                claim: "Valid claim".into(),
                created_utc: MAX_CREATED_UTC,
                ..SignOptions::default()
            },
            &mut rng,
        )
        .expect("sign valid NFD + max safe created_utc");
        let decoded = decode_receipt_armored(&valid_rcpt).expect("decode valid receipt");
        assert_eq!(decoded.claims.author, "Caf\u{00E9}");

        // 2a. Non-NFC wire claims rejected on decode
        let mut raw_rcpt = decode_armored(
            &valid_rcpt,
            RECEIPT_ARMOR_BEGIN,
            RECEIPT_ARMOR_END,
            MAX_ARMORED_RECEIPT_BYTES,
        )
        .unwrap();
        let claims_len = u32::from_le_bytes(raw_rcpt[8..12].try_into().unwrap()) as usize;
        let orig_claims = raw_rcpt[12..12 + claims_len].to_vec();
        // Rebuild claims with NFD "Cafe\u{0301}" (length 6 instead of NFC length 5)
        let mut bad_nfc_claims = orig_claims[..381].to_vec();
        let nfd_author = "Cafe\u{0301}".as_bytes();
        bad_nfc_claims.extend_from_slice(&(nfd_author.len() as u16).to_le_bytes());
        bad_nfc_claims.extend_from_slice(nfd_author);
        let claim_bytes = b"Valid claim";
        bad_nfc_claims.extend_from_slice(&(claim_bytes.len() as u16).to_le_bytes());
        bad_nfc_claims.extend_from_slice(claim_bytes);
        assert!(ProvenanceClaims::decode(&bad_nfc_claims).is_err());

        let mut bad_nfc_rcpt = Vec::new();
        bad_nfc_rcpt.extend_from_slice(&raw_rcpt[0..8]);
        bad_nfc_rcpt.extend_from_slice(&(bad_nfc_claims.len() as u32).to_le_bytes());
        bad_nfc_rcpt.extend_from_slice(&bad_nfc_claims);
        bad_nfc_rcpt.extend_from_slice(&raw_rcpt[12 + claims_len..]);
        let bad_nfc_armored = encode_armored(RECEIPT_ARMOR_BEGIN, RECEIPT_ARMOR_END, &bad_nfc_rcpt);
        assert!(matches!(
            decode_receipt_armored(&bad_nfc_armored),
            Err(CoreError::InvalidReceipt(_))
        ));

        // 2b. created_utc > MAX_CREATED_UTC rejected on decode
        let mut bad_ts_claims = orig_claims.clone();
        bad_ts_claims[36..44].copy_from_slice(&(MAX_CREATED_UTC + 1).to_le_bytes());
        assert!(ProvenanceClaims::decode(&bad_ts_claims).is_err());
        raw_rcpt[12 + 36..12 + 44].copy_from_slice(&(MAX_CREATED_UTC + 1).to_le_bytes());
        let bad_ts_armored = encode_armored(RECEIPT_ARMOR_BEGIN, RECEIPT_ARMOR_END, &raw_rcpt);
        assert!(matches!(
            decode_receipt_armored(&bad_ts_armored),
            Err(CoreError::InvalidReceipt(_))
        ));

        // 2c. Bidi & control chars rejected on sign
        assert!(matches!(
            sign_image(
                &cover_png,
                &sk,
                &SignOptions {
                    mode: ProvenanceMode::Lossless,
                    author: "bad\nauthor".into(),
                    ..SignOptions::default()
                },
                &mut rng
            ),
            Err(CoreError::InvalidInput(_))
        ));
        assert!(matches!(
            sign_image(
                &cover_png,
                &sk,
                &SignOptions {
                    mode: ProvenanceMode::Lossless,
                    claim: "bidi \u{202E} override".into(),
                    ..SignOptions::default()
                },
                &mut rng
            ),
            Err(CoreError::InvalidInput(_))
        ));

        // 3. simulate_jpeg_survival rejects simultaneous crop > 0 && resize < 100
        assert!(matches!(
            simulate_jpeg_survival(&signed_png, &pk, &valid_rcpt, 70, 8, 75),
            Err(CoreError::InvalidInput(_))
        ));

        // 3b. simulate_jpeg_survival succeeds on Q=70 + 8% crop (on 384x384 so cropped >= 256)
        let cover_384 = make_textured_rgb_cover(384, 384, 4);
        let cover_384_png = encode_cover_png(&cover_384, false).unwrap();
        let (signed_384_png, rcpt_384, _) = sign_image(
            &cover_384_png,
            &sk,
            &SignOptions {
                mode: ProvenanceMode::Dual,
                ..SignOptions::default()
            },
            &mut rng,
        )
        .unwrap();

        let sim_crop = simulate_jpeg_survival(&signed_384_png, &pk, &rcpt_384, 70, 8, 100)
            .expect("sim Q=70 + 8% crop");
        assert_eq!(
            sim_crop.verification.trust_status,
            TrustStatus::VerifiedTrustedKey
        );
        assert_eq!(
            sim_crop.verification.integrity_level,
            IntegrityLevel::LossyDerivativeCropped
        );
        assert!(sim_crop.psnr_db.is_some());

        // 3c. simulate_jpeg_survival succeeds on Q=70 + 75% resize
        let sim_resize = simulate_jpeg_survival(&signed_384_png, &pk, &rcpt_384, 70, 0, 75)
            .expect("sim Q=70 + 75% resize");
        assert_eq!(
            sim_resize.verification.trust_status,
            TrustStatus::VerifiedTrustedKey
        );
        assert_eq!(
            sim_resize.verification.integrity_level,
            IntegrityLevel::LossyDerivativeHighMatch
        );
        assert!(sim_resize.psnr_db.is_some());
    }
}
