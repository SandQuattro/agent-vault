//! Error types for `pentimento-core`.
//!
//! All error messages must remain free of secret material (passwords, keys,
//! BIP-39 mnemonics/passphrases, Shamir shares, or decrypted payloads).

use thiserror::Error;

/// Unified result alias for `pentimento-core` operations.
pub type CoreResult<T> = Result<T, CoreError>;

/// Errors returned by `pentimento-core`.
///
/// Diagnostic strings carried by variants must never include secret material
/// such as passwords, cryptographic keys, mnemonic words, or payload contents.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CoreError {
    /// The cover image does not have enough eligible pixel capacity for the payload.
    #[error("insufficient cover capacity: {0}")]
    InsufficientCapacity(String),

    /// The image exceeds the maximum supported pixel count (`MAX_PIXELS`).
    #[error("image dimensions {width}x{height} exceed maximum allowed pixel count ({max_pixels})")]
    ImageTooLarge {
        width: u32,
        height: u32,
        max_pixels: u64,
    },

    /// The supplied cover image uses a format or color mode rejected by default hygiene rules.
    #[error("unsupported cover image format: {0}")]
    UnsupportedCoverFormat(String),

    /// The input vault image is not a valid static lossless 8-bit RGB/RGBA PNG without `tRNS`.
    #[error("lossy or unsupported vault image: {0}")]
    LossyOrUnsupportedVaultImage(String),

    /// Decoding the input image failed.
    #[error("failed to decode image: {0}")]
    ImageDecode(String),

    /// Encoding the output PNG image failed.
    #[error("failed to encode image: {0}")]
    ImageEncode(String),

    /// Authentication failed during Stage A header decryption (wrong password, wrong KDF profile,
    /// or image does not contain a Pentimento vault).
    #[error("invalid password or image does not contain a valid vault")]
    InvalidPasswordOrNotContainer,

    /// Authentication failed during Stage A header decryption for a key-encrypted container
    /// (wrong recipient secret key or image does not contain a valid key-encrypted container).
    #[error("invalid key or image does not contain a valid container")]
    InvalidKeyOrNotContainer,

    /// Armored public or secret keyfile failed parsing, validation, or decryption.
    #[error("invalid keyfile: {0}")]
    InvalidKeyFile(String),

    /// Decrypted Stage A header specifies an unsupported container version or cipher suite.
    #[error("unsupported vault container version ({version}) or cipher suite (0x{suite:02x})")]
    UnsupportedVersion { version: u8, suite: u8 },

    /// Stage A succeeded but subsequent container metadata, Stage B ciphertext, decompression,
    /// or inner envelope validation failed.
    #[error("corrupted vault container: {0}")]
    CorruptedContainer(String),

    /// A payload exceeds the maximum permitted byte length.
    #[error("payload size ({size} bytes) exceeds maximum allowed ({max} bytes)")]
    PayloadTooLarge { size: u64, max: u64 },

    /// Payload wire encoding or decoding failed validation.
    #[error("invalid payload: {0}")]
    InvalidPayload(String),

    /// Embedded or user-supplied filename failed security sanitization.
    #[error("invalid filename: {0}")]
    InvalidFilename(String),

    /// Invalid Shamir threshold/total parameters (must satisfy `2 <= threshold <= total <= 255`).
    #[error("invalid Shamir parameters: threshold {threshold} of {total}")]
    InvalidShamirParams { threshold: u8, total: u8 },

    /// An extra Shamir share (`k > threshold`) disagrees with the reconstructed polynomial.
    #[error("Shamir share is inconsistent with the reconstructed secret polynomial")]
    InconsistentShare,

    /// Fewer than `threshold` Shamir shares were supplied.
    #[error("insufficient Shamir shares: provided {provided}, required {required}")]
    InsufficientShares { provided: usize, required: u8 },

    /// Supplied Shamir shares disagree on vault ID, threshold, total, length, or mix with non-shares.
    #[error("Shamir share metadata mismatch: {0}")]
    ShamirMetadataMismatch(String),

    /// Two or more supplied Shamir shares carry the same share index.
    #[error("duplicate Shamir share index: {0}")]
    DuplicateShareIndex(u8),

    /// BIP-39 mnemonic parsing, wordlist lookup, or checksum validation failed.
    #[error("invalid BIP-39 mnemonic: {0}")]
    InvalidMnemonic(String),

    /// Symmetric cryptographic operation (KDF or AEAD) failed.
    #[error("cryptographic operation failed: {0}")]
    CryptoError(String),

    /// Caller-supplied parameter or input failed validation.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// Post-quantum cryptographic operation (ML-KEM or ML-DSA) failed.
    #[error("post-quantum cryptographic operation failed: {0}")]
    PqcError(String),

    /// Armored provenance receipt (`.pcert`) failed parsing or validation.
    #[error("invalid provenance receipt: {0}")]
    InvalidReceipt(String),

    /// Provenance signing, watermarking, or verification operation failed.
    #[error("provenance error: {0}")]
    ProvenanceError(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_variants_are_send_sync_and_descriptive() {
        fn assert_send_sync_error<T: std::error::Error + Send + Sync + 'static>() {}
        assert_send_sync_error::<CoreError>();

        let samples = [
            CoreError::InsufficientCapacity("need 235 pixels, got 234".into()),
            CoreError::ImageTooLarge {
                width: 10_000,
                height: 10_000,
                max_pixels: 1 << 26,
            },
            CoreError::UnsupportedCoverFormat("JPEG rejected by default".into()),
            CoreError::LossyOrUnsupportedVaultImage("expected static 8-bit PNG".into()),
            CoreError::ImageDecode("truncated header".into()),
            CoreError::ImageEncode("writer failure".into()),
            CoreError::InvalidPasswordOrNotContainer,
            CoreError::InvalidKeyOrNotContainer,
            CoreError::InvalidKeyFile("invalid armor".into()),
            CoreError::UnsupportedVersion {
                version: 2,
                suite: 0x01,
            },
            CoreError::CorruptedContainer("Stage B authentication failed".into()),
            CoreError::PayloadTooLarge {
                size: 70_000_000,
                max: u64::from(crate::MAX_UNCOMPRESSED_LEN),
            },
            CoreError::InvalidPayload("trailing bytes".into()),
            CoreError::InvalidFilename("path traversal rejected".into()),
            CoreError::InvalidShamirParams {
                threshold: 4,
                total: 3,
            },
            CoreError::InconsistentShare,
            CoreError::InsufficientShares {
                provided: 1,
                required: 2,
            },
            CoreError::ShamirMetadataMismatch("vault_id mismatch".into()),
            CoreError::DuplicateShareIndex(2),
            CoreError::InvalidMnemonic("invalid checksum".into()),
            CoreError::CryptoError("invalid Argon2 parameters".into()),
            CoreError::InvalidInput("bit plane must be in 0..=7".into()),
            CoreError::PqcError("context exceeds 255 bytes".into()),
            CoreError::InvalidReceipt("invalid receipt magic".into()),
            CoreError::ProvenanceError("watermark capacity too small".into()),
        ];

        for err in &samples {
            let rendered = err.to_string();
            assert!(!rendered.is_empty(), "empty Display for {err:?}");
        }
    }

    #[test]
    fn invalid_password_error_does_not_leak_distinguishing_oracle() {
        let msg = CoreError::InvalidPasswordOrNotContainer.to_string();
        assert!(!msg.is_empty());
        assert!(msg.contains("invalid password"));
        assert!(msg.contains("valid vault"));

        let key_msg = CoreError::InvalidKeyOrNotContainer.to_string();
        assert!(!key_msg.is_empty());
        assert!(key_msg.contains("invalid key"));
        assert!(key_msg.contains("valid container"));
    }

    #[test]
    fn max_uncompressed_len_is_64_mib() {
        assert_eq!(crate::MAX_UNCOMPRESSED_LEN, 64 * 1024 * 1024);
        assert_eq!(crate::MAX_UNCOMPRESSED_LEN, 67_108_864);
    }
}
