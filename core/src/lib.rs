//! Pure-Rust, WASM-clean cryptography, steganography, container, and BIP-39 wallet core
//! for the Pentimento suite.
//!
//! This crate performs zero filesystem or terminal I/O: all APIs operate on in-memory byte
//! slices, pixel buffers, and caller-supplied cryptographic RNGs.

pub mod container;
pub mod crypto;
pub mod error;
#[cfg(feature = "pq-dsa")]
pub mod provenance;
pub mod stego;
pub mod wallet;

pub use error::{CoreError, CoreResult};

#[cfg(feature = "pq-dsa")]
pub use crypto::dsa_keyfile::{
    decode_signing_public_key_armored, decode_signing_secret_key_armored,
    decode_signing_seed_armored, encode_signing_public_key_armored,
    encode_signing_secret_key_armored, encode_signing_seed_armored,
    inspect_signing_secret_key_armored, SigningSecretKeyInfo, MAX_ARMORED_DSA_KEY_BYTES,
};
#[cfg(any(feature = "pq-kem", feature = "pq-dsa"))]
pub use crypto::pqc::{format_fingerprint, FINGERPRINT_LEN};
#[cfg(feature = "pq-dsa")]
pub use crypto::pqc::{SigningAlgorithm, SigningPublicKey, SigningSecretKey};
#[cfg(feature = "pq-dsa")]
pub use provenance::{
    decode_receipt_armored, inspect_image, sign_cover_image, sign_image, simulate_jpeg_survival,
    verify_image, BlockDiffReport, CropMatchReport, DecodedReceipt, ExtractedWatermark,
    InspectOptions, InspectReport, IntegrityLevel, JpegSurvivalReport, ProvenanceClaims,
    ProvenanceMode, SignOptions, SignReport, TrustStatus, VerificationReport, VerifyOptions,
    WatermarkStrength,
};

/// Maximum uncompressed payload size accepted by Pentimento v1 containers and PNSH envelopes
/// (64 MiB = `67_108_864` bytes).
pub const MAX_UNCOMPRESSED_LEN: u32 = 67_108_864;
