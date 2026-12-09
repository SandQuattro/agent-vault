//! Shared 64-column PEM-like ASCII armor and KDF-profile wire-ID helpers.
//!
//! Used by ML-KEM keyfiles (`pq-kem`), ML-DSA keyfiles (`pq-dsa`), and detached provenance
//! receipts (`pq-dsa`).

#![cfg(any(feature = "pq-kem", feature = "pq-dsa"))]

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;

use crate::crypto::symmetric::KdfProfile;
use crate::{CoreError, CoreResult};

/// Fixed line width for standard Base64 PEM-like ASCII armor.
pub(crate) const ARMOR_LINE_WIDTH: usize = 64;

/// Encodes `raw` bytes into 64-column standard Base64 wrapped with `begin` and `end` markers.
#[must_use]
pub(crate) fn encode_armored(begin: &str, end: &str, raw: &[u8]) -> String {
    let b64 = BASE64_STANDARD.encode(raw);
    let line_count = b64.len().div_ceil(ARMOR_LINE_WIDTH);
    let capacity = begin.len() + 1 + b64.len() + line_count + end.len() + 1;
    let mut out = String::with_capacity(capacity);
    out.push_str(begin);
    out.push('\n');
    for chunk in b64.as_bytes().chunks(ARMOR_LINE_WIDTH) {
        let line = core::str::from_utf8(chunk).expect("standard Base64 output is ASCII");
        out.push_str(line);
        out.push('\n');
    }
    out.push_str(end);
    out.push('\n');
    out
}

/// Decodes a bounded 64-column PEM-like ASCII-armored block wrapped with `begin` and `end`.
///
/// Accepts CRLF or LF line endings and leading/trailing whitespace outside the markers.
/// Rejects any non-newline whitespace or invalid Base64 inside the body, or input exceeding
/// `max_bytes`.
pub(crate) fn decode_armored(
    armored: &str,
    begin: &str,
    end: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if armored.len() > max_bytes {
        return Err(format!(
            "armored data exceeds maximum size of {max_bytes} bytes"
        ));
    }

    let trimmed = armored.trim();
    let after_begin = trimmed
        .strip_prefix(begin)
        .ok_or_else(|| "missing or invalid armor BEGIN marker".to_string())?;
    let after_begin = after_begin
        .strip_prefix("\r\n")
        .or_else(|| after_begin.strip_prefix('\n'))
        .ok_or_else(|| "missing line break after armor BEGIN marker".to_string())?;
    let before_end = after_begin
        .strip_suffix(end)
        .ok_or_else(|| "missing or invalid armor END marker".to_string())?;
    let body = before_end
        .strip_suffix("\r\n")
        .or_else(|| before_end.strip_suffix('\n'))
        .ok_or_else(|| "missing line break before armor END marker".to_string())?;

    // Strip only ASCII '\r' and '\n'; any other whitespace or non-Base64 byte is rejected.
    let mut compact = Vec::with_capacity(body.len());
    for &b in body.as_bytes() {
        if b != b'\r' && b != b'\n' {
            compact.push(b);
        }
    }

    BASE64_STANDARD
        .decode(&compact)
        .map_err(|_| "invalid Base64 body in armored data".to_string())
}

/// Maps a [`KdfProfile`] to its canonical 1-byte keyfile wire identifier.
#[must_use]
pub(crate) fn kdf_id_from_profile(profile: KdfProfile) -> u8 {
    match profile {
        KdfProfile::Vault => 1,
        KdfProfile::WasmInteractive => 2,
        KdfProfile::Paranoid => 3,
        #[cfg(any(test, feature = "test-utils"))]
        KdfProfile::FastTest => 0xFF,
    }
}

/// Maps a 1-byte keyfile wire KDF identifier to a [`KdfProfile`], with explicit control over
/// whether `0xFF` (`FastTest`) is permitted.
pub(crate) fn kdf_profile_from_id_inner(
    kdf_id: u8,
    allow_fast_test: bool,
) -> CoreResult<KdfProfile> {
    match kdf_id {
        1 => Ok(KdfProfile::Vault),
        2 => Ok(KdfProfile::WasmInteractive),
        3 => Ok(KdfProfile::Paranoid),
        #[cfg(any(test, feature = "test-utils"))]
        0xFF if allow_fast_test => Ok(KdfProfile::FastTest),
        _ => {
            let _ = allow_fast_test;
            Err(CoreError::InvalidKeyFile(format!(
                "unsupported keyfile KDF profile id: 0x{kdf_id:02x}"
            )))
        }
    }
}

/// Maps a 1-byte keyfile wire KDF identifier to a [`KdfProfile`].
pub(crate) fn kdf_profile_from_id(kdf_id: u8) -> CoreResult<KdfProfile> {
    kdf_profile_from_id_inner(kdf_id, cfg!(any(test, feature = "test-utils")))
}
