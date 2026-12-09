//! Post-quantum content provenance primitives (`pq-dsa`).
//!
//! Includes streamed deterministic perceptual hashing (`pHash64`), `16×16` regional
//! luminance grids (`block_luma`), pure-Rust `GF(256)` Reed–Solomon `RS(32, 18)` +
//! CRC-16/CCITT-FALSE, and the Track B tiled `128×128` 8×8 Y-DCT lossy-resilient
//! watermark engine.

pub mod format;
pub mod perceptual;
pub mod reed_solomon;
pub mod watermark;

pub use format::{
    decode_receipt_armored, inspect_image, sign_cover_image, sign_image, simulate_jpeg_survival,
    verify_image, DecodedReceipt, InspectOptions, InspectReport, IntegrityLevel,
    JpegSurvivalReport, ProvenanceClaims, ProvenanceMode, SignOptions, SignReport, TrustStatus,
    VerificationReport, VerifyOptions, FLAG_EMBEDDED_PUBKEY, FLAG_TRACK_A_EMBEDDED,
    FLAG_TRACK_B_EMBEDDED, FLAG_TRACK_B_STRENGTH_MASK, MAX_ARMORED_RECEIPT_BYTES, MAX_AUTHOR_BYTES,
    MAX_CLAIM_BYTES, MAX_CREATED_UTC, MAX_PROVENANCE_BODY_BYTES, PROVENANCE_CLAIMS_VERSION,
    RECEIPT_ARMOR_BEGIN, RECEIPT_ARMOR_END, RECEIPT_MAGIC, RECEIPT_VERSION, TRACK_A_HEADER_BYTES,
    TRACK_A_HEADER_PIXELS, TRACK_A_MAGIC, TRACK_A_VERSION,
};
pub use perceptual::{
    compare_block_luma_cropped, compare_block_luma_full, compute_block_luma, compute_phash64,
    phash_hamming_distance, pixel_luma_f64, resample_cover_luma_box, BlockDiffReport,
    CropMatchReport,
};
pub use reed_solomon::{crc16_ccitt, rs_decode_32_18, rs_encode_32_18, whiten_codeword};
pub use watermark::{
    embed_watermark_cover, extract_watermark_cover, extract_watermark_rescaled, ExtractedWatermark,
    WatermarkStrength,
};
