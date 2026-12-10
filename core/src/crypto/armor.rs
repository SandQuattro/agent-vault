//! Shared 64-column PEM-like ASCII armor and KDF-profile wire-ID helpers.
//!
//! Used by ML-KEM keyfiles (`pq-kem`), ML-DSA keyfiles (`pq-dsa`), and detached provenance
//! receipts (`pq-dsa`).

#![cfg(any(feature = "pq-kem", feature = "pq-dsa"))]

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
#[cfg(feature = "pq-dsa")]
use zeroize::Zeroizing;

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
    let body = armored_body(armored, begin, end, max_bytes)?;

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

/// Encodes secret `raw` bytes exactly like [`encode_armored`], keeping the Base64 body and the
/// armored result in zeroize-on-drop buffers.
#[cfg(feature = "pq-dsa")]
#[must_use]
pub(crate) fn encode_armored_secret(begin: &str, end: &str, raw: &[u8]) -> Zeroizing<String> {
    let mut b64 = Zeroizing::new(String::with_capacity(
        base64::encoded_len(raw.len(), true).expect("armored secret length overflow"),
    ));
    BASE64_STANDARD.encode_string(raw, &mut b64);
    let line_count = b64.len().div_ceil(ARMOR_LINE_WIDTH);
    let capacity = begin.len() + 1 + b64.len() + line_count + end.len() + 1;
    // Preallocated to the exact final length so no reallocation leaves secret copies behind.
    let mut out = Zeroizing::new(String::with_capacity(capacity));
    out.push_str(begin);
    out.push('\n');
    for chunk in b64.as_bytes().chunks(ARMOR_LINE_WIDTH) {
        let line = core::str::from_utf8(chunk).expect("standard Base64 output is ASCII");
        out.push_str(line);
        out.push('\n');
    }
    out.push_str(end);
    out.push('\n');
    debug_assert_eq!(out.len(), capacity);
    out
}

/// Decodes a secret armored block with the same acceptance rules and error strings as
/// [`decode_armored`]; the collected Base64 body and the decoded bytes are zeroize-on-drop.
#[cfg(feature = "pq-dsa")]
pub(crate) fn decode_armored_secret(
    armored: &str,
    begin: &str,
    end: &str,
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let body = armored_body(armored, begin, end, max_bytes)?;

    // Strip only ASCII '\r' and '\n'; any other whitespace or non-Base64 byte is rejected.
    let mut compact = Zeroizing::new(Vec::with_capacity(body.len()));
    for &b in body.as_bytes() {
        if b != b'\r' && b != b'\n' {
            compact.push(b);
        }
    }

    let mut decoded = Zeroizing::new(vec![0u8; base64::decoded_len_estimate(compact.len())]);
    let len = BASE64_STANDARD
        .decode_slice(&compact, &mut decoded[..])
        .map_err(|_| "invalid Base64 body in armored data".to_string())?;
    decoded.truncate(len);
    Ok(decoded)
}

/// Validates size and markers of an armored block and returns the body between them.
fn armored_body<'a>(
    armored: &'a str,
    begin: &str,
    end: &str,
    max_bytes: usize,
) -> Result<&'a str, String> {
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
    before_end
        .strip_suffix("\r\n")
        .or_else(|| before_end.strip_suffix('\n'))
        .ok_or_else(|| "missing line break before armor END marker".to_string())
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

#[cfg(all(test, feature = "pq-dsa"))]
mod tests {
    use super::*;

    const BEGIN: &str = "-----BEGIN PENTIMENTO TEST SECRET-----";
    const END: &str = "-----END PENTIMENTO TEST SECRET-----";

    #[test]
    fn armor_secret_round_trip_matches_public_codec() {
        for len in [1usize, 37, 47, 48, 49, 200] {
            let raw: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
            let public = encode_armored(BEGIN, END, &raw);
            let secret = encode_armored_secret(BEGIN, END, &raw);
            assert_eq!(secret.as_str(), public.as_str(), "len {len}");

            let decoded = decode_armored_secret(&secret, BEGIN, END, 16_384).expect("decode");
            assert_eq!(decoded.as_slice(), raw.as_slice());
            assert_eq!(
                decoded.as_slice(),
                decode_armored(&public, BEGIN, END, 16_384)
                    .expect("public decode")
                    .as_slice()
            );

            // CRLF line endings and surrounding whitespace are accepted as by `decode_armored`.
            let crlf = format!("  \n{}\n", public.replace('\n', "\r\n"));
            let decoded = decode_armored_secret(&crlf, BEGIN, END, 16_384).expect("crlf");
            assert_eq!(decoded.as_slice(), raw.as_slice());
        }
    }

    #[test]
    fn armor_secret_rejects_bad_markers_and_oversize() {
        let raw = [0xA5u8; 37];
        let armored = encode_armored(BEGIN, END, &raw);
        let other_begin = "-----BEGIN PENTIMENTO OTHER-----";
        let other_end = "-----END PENTIMENTO OTHER-----";

        let cases: Vec<(String, usize)> = vec![
            (armored.replace(BEGIN, other_begin), 16_384),
            (armored.replace(END, other_end), 16_384),
            (armored.replacen('\n', "", 1), 16_384),
            (armored.replacen("\n-----END", "-----END", 1), 16_384),
            (armored.replacen('\n', "\n \t", 1), 16_384),
            (armored.replacen('\n', "\n!!!!", 1), 16_384),
            (armored.clone(), armored.len() - 1),
        ];
        for (input, max) in cases {
            let expected = decode_armored(&input, BEGIN, END, max).expect_err("public rejects");
            let got = decode_armored_secret(&input, BEGIN, END, max).expect_err("secret rejects");
            assert_eq!(got, expected, "input {input:?}");
        }
        assert_eq!(
            decode_armored_secret(&armored, BEGIN, END, armored.len() - 1).unwrap_err(),
            format!(
                "armored data exceeds maximum size of {} bytes",
                armored.len() - 1
            )
        );
        assert_eq!(
            decode_armored_secret(&armored, other_begin, END, 16_384).unwrap_err(),
            "missing or invalid armor BEGIN marker"
        );
        assert_eq!(
            decode_armored_secret(&armored, BEGIN, other_end, 16_384).unwrap_err(),
            "missing or invalid armor END marker"
        );
        // Exactly at the limit is accepted.
        assert!(decode_armored_secret(&armored, BEGIN, END, armored.len()).is_ok());
    }
}
