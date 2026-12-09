//! Constant-time GF(256) Shamir Secret Sharing and self-verifying `PNSH` inner envelopes.
//!
//! Field arithmetic operates in `GF(2)[t] / (t^8 + t^4 + t^3 + t + 1)` (`0x11B`) using
//! branchless Russian-peasant multiplication and fixed-chain Fermat inversion (`x^254`),
//! with zero secret-indexed lookup tables.

use core::fmt;
use std::io::{Read, Write};

use flate2::{bufread::DeflateDecoder, write::DeflateEncoder, Compression};
use rand_core::TryCryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{CoreError, CoreResult, MAX_UNCOMPRESSED_LEN};

/// Magic header bytes for the self-verifying Shamir inner envelope (`"PNSH"`).
pub const PNSH_MAGIC: [u8; 4] = *b"PNSH";

/// Byte length of the fixed `PNSH` header (`magic || kind || flags || uncompressed_len || data_len`).
const PNSH_HEADER_LEN: usize = 14;

/// Byte length of the trailing BLAKE3 digest in a `PNSH` envelope.
const PNSH_DIGEST_LEN: usize = 32;

/// Fixed byte overhead of a `PNSH` envelope: 14-byte header + 32-byte trailing BLAKE3 digest.
pub const PNSH_OVERHEAD: usize = PNSH_HEADER_LEN + PNSH_DIGEST_LEN;

/// `inner_flags` bit 0: `inner_data` is compressed with raw RFC 1951 DEFLATE (level 6).
const PNSH_FLAG_COMPRESSED_DEFLATE: u8 = 0x01;

/// Batch size (in secret bytes) for drawing random polynomial coefficients in [`split_secret`].
const COEFF_CHUNK_BYTES: usize = 1024;

/// A single Shamir secret share carrying its 1-based evaluation index (`1..=total`)
/// and share payload bytes.
///
/// Share bytes are zeroized on drop and redacted in [`fmt::Debug`] output.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Share {
    /// 1-based x-coordinate in `GF(256)` (`1..=total`).
    pub index: u8,
    /// Share bytes evaluated at `x = index`.
    pub data: Vec<u8>,
}

impl fmt::Debug for Share {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Share")
            .field("index", &self.index)
            .field("data_len", &self.data.len())
            .field("data", &"[REDACTED]")
            .finish()
    }
}

/// Branchless constant-time multiplication in `GF(256)` modulo `0x11B`.
///
/// Uses an 8-iteration Russian-peasant shift-and-XOR loop with zero table lookups.
#[inline]
const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut acc: u8 = 0;
    let mut i = 0;
    while i < 8 {
        // 0xFF when LSB of `b` is 1, else 0x00 (branchless).
        let b_mask = (b & 1).wrapping_neg();
        acc ^= a & b_mask;

        // 0xFF when MSB of `a` is 1, else 0x00 (branchless).
        let hi_mask = (a >> 7).wrapping_neg();
        a = (a << 1) ^ (0x1B & hi_mask);

        b >>= 1;
        i += 1;
    }
    acc
}

/// Branchless constant-time multiplicative inverse in `GF(256)` via Fermat's theorem (`a^254`).
///
/// Uses a fixed 11-multiply squaring/multiplication addition chain with zero table lookups.
/// Returns `0` for input `0`.
#[inline]
const fn gf_inv(a: u8) -> u8 {
    let a2 = gf_mul(a, a);
    let a3 = gf_mul(a2, a);
    let a6 = gf_mul(a3, a3);
    let a7 = gf_mul(a6, a);
    let a14 = gf_mul(a7, a7);
    let a28 = gf_mul(a14, a14);
    let a56 = gf_mul(a28, a28);
    let a63 = gf_mul(a56, a7);
    let a126 = gf_mul(a63, a63);
    let a252 = gf_mul(a126, a126);
    gf_mul(a252, a2)
}

/// Evaluates the Lagrange basis weights `L_i(target_x)` for `basis_shares` given their
/// precomputed inverse denominators `inv_denoms`.
fn lagrange_weights(basis_shares: &[Share], inv_denoms: &[u8], target_x: u8) -> Vec<u8> {
    let mut weights = Vec::with_capacity(basis_shares.len());
    for (i, &inv_denom) in inv_denoms.iter().enumerate() {
        let mut numer = 1u8;
        for (r, sr) in basis_shares.iter().enumerate() {
            if i != r {
                numer = gf_mul(numer, target_x ^ sr.index);
            }
        }
        weights.push(gf_mul(numer, inv_denom));
    }
    weights
}

/// Splits `secret` into `total` Shamir shares requiring `threshold` shares to reconstruct
/// (`2 <= threshold <= total <= 255`).
///
/// For each byte position `j`, constructs a random degree `< threshold` polynomial `f_j` over
/// `GF(256)` with `f_j(0) = secret[j]` and evaluates `share_i.data[j] = f_j(i)` for
/// `i in 1..=total`.
pub fn split_secret(
    secret: &[u8],
    threshold: u8,
    total: u8,
    rng: &mut (impl TryCryptoRng + ?Sized),
) -> CoreResult<Vec<Share>> {
    if threshold < 2 || threshold > total {
        return Err(CoreError::InvalidShamirParams { threshold, total });
    }

    let mut shares: Vec<Share> = (1..=total)
        .map(|index| Share {
            index,
            data: Vec::with_capacity(secret.len()),
        })
        .collect();

    if secret.is_empty() {
        return Ok(shares);
    }

    let degree = usize::from(threshold - 1);
    let batch_secret_bytes = secret.len().min(COEFF_CHUNK_BYTES);
    let mut rand_buf = Zeroizing::new(vec![0u8; batch_secret_bytes * degree]);

    for chunk in secret.chunks(COEFF_CHUNK_BYTES) {
        let coeff_slice = &mut rand_buf[..chunk.len() * degree];
        rng.try_fill_bytes(coeff_slice).map_err(|e| {
            CoreError::CryptoError(format!("CSPRNG failed during Shamir split: {e}"))
        })?;

        for (offset, &secret_byte) in chunk.iter().enumerate() {
            let byte_coeffs = &coeff_slice[offset * degree..(offset + 1) * degree];
            for share in &mut shares {
                let x = share.index;
                let mut y = 0u8;
                for &coeff in byte_coeffs.iter().rev() {
                    y = gf_mul(y, x) ^ coeff;
                }
                y = gf_mul(y, x) ^ secret_byte;
                share.data.push(y);
            }
        }
    }

    Ok(shares)
}

/// Reconstructs a secret from `k >= threshold` Shamir shares and verifies that all
/// `k - threshold` extra shares lie identically on the reconstructed degree `< threshold`
/// polynomial.
pub fn combine_shares(shares: &[Share], threshold: u8) -> CoreResult<Zeroizing<Vec<u8>>> {
    if threshold < 2 {
        return Err(CoreError::InvalidShamirParams {
            threshold,
            total: shares.len().min(usize::from(u8::MAX)) as u8,
        });
    }

    let m = usize::from(threshold);
    if shares.len() < m {
        return Err(CoreError::InsufficientShares {
            provided: shares.len(),
            required: threshold,
        });
    }

    let secret_len = shares[0].data.len();
    let mut seen = [false; 256];
    for share in shares {
        if share.index == 0 {
            return Err(CoreError::ShamirMetadataMismatch(
                "share index 0 is invalid (must be 1..=255)".into(),
            ));
        }
        let slot = usize::from(share.index);
        if seen[slot] {
            return Err(CoreError::DuplicateShareIndex(share.index));
        }
        seen[slot] = true;
        if share.data.len() != secret_len {
            return Err(CoreError::ShamirMetadataMismatch(format!(
                "share length mismatch: expected {secret_len}, got {}",
                share.data.len()
            )));
        }
    }

    let basis_shares = &shares[..m];
    let mut inv_denoms = Vec::with_capacity(m);
    for (i, si) in basis_shares.iter().enumerate() {
        let mut denom = 1u8;
        for (r, sr) in basis_shares.iter().enumerate() {
            if i != r {
                denom = gf_mul(denom, si.index ^ sr.index);
            }
        }
        inv_denoms.push(gf_inv(denom));
    }

    // Over-threshold consistency verification: every extra share must evaluate identically
    // on the unique degree < threshold polynomial defined by the first `threshold` shares.
    for extra in &shares[m..] {
        let weights = lagrange_weights(basis_shares, &inv_denoms, extra.index);
        let mut diff = 0u8;
        for j in 0..secret_len {
            let mut expected = 0u8;
            for (share, &w) in basis_shares.iter().zip(&weights) {
                expected ^= gf_mul(share.data[j], w);
            }
            diff |= expected ^ extra.data[j];
        }
        if diff != 0 {
            return Err(CoreError::InconsistentShare);
        }
    }

    // Evaluate the reconstructed polynomial at x = 0 to recover the secret bytes.
    let zero_weights = lagrange_weights(basis_shares, &inv_denoms, 0);
    let mut secret = Zeroizing::new(vec![0u8; secret_len]);
    for (j, out_byte) in secret.iter_mut().enumerate() {
        let mut acc = 0u8;
        for (share, &w) in basis_shares.iter().zip(&zero_weights) {
            acc ^= gf_mul(share.data[j], w);
        }
        *out_byte = acc;
    }

    Ok(secret)
}

/// Packs `raw_payload` (with `inner_kind` in `1..=3`) into a self-verifying `PNSH` envelope,
/// compressing with raw RFC 1951 DEFLATE (level 6) if and only if strictly smaller.
pub fn encode_pnsh_envelope(inner_kind: u8, raw_payload: &[u8]) -> CoreResult<Zeroizing<Vec<u8>>> {
    if !(1..=3).contains(&inner_kind) {
        return Err(CoreError::InvalidPayload(format!(
            "invalid PNSH inner_kind: {inner_kind} (expected 1..=3)"
        )));
    }

    let raw_len_u64 = raw_payload.len() as u64;
    if raw_len_u64 > u64::from(MAX_UNCOMPRESSED_LEN) {
        return Err(CoreError::PayloadTooLarge {
            size: raw_len_u64,
            max: u64::from(MAX_UNCOMPRESSED_LEN),
        });
    }
    let raw_len_u32 = u32::try_from(raw_payload.len()).map_err(|_| CoreError::PayloadTooLarge {
        size: raw_len_u64,
        max: u64::from(MAX_UNCOMPRESSED_LEN),
    })?;

    let mut compressed = Zeroizing::new(Vec::new());
    {
        let mut encoder = DeflateEncoder::new(&mut *compressed, Compression::new(6));
        encoder
            .write_all(raw_payload)
            .map_err(|e| CoreError::CryptoError(format!("PNSH deflate encode failed: {e}")))?;
        encoder
            .finish()
            .map_err(|e| CoreError::CryptoError(format!("PNSH deflate finish failed: {e}")))?;
    }

    let (inner_flags, inner_data): (u8, &[u8]) = if compressed.len() < raw_payload.len() {
        (PNSH_FLAG_COMPRESSED_DEFLATE, compressed.as_slice())
    } else {
        (0x00, raw_payload)
    };

    let inner_data_len_u32 =
        u32::try_from(inner_data.len()).map_err(|_| CoreError::PayloadTooLarge {
            size: inner_data.len() as u64,
            max: u64::from(MAX_UNCOMPRESSED_LEN),
        })?;

    let total_len =
        PNSH_OVERHEAD
            .checked_add(inner_data.len())
            .ok_or_else(|| CoreError::PayloadTooLarge {
                size: (PNSH_OVERHEAD as u64).saturating_add(inner_data.len() as u64),
                max: u64::from(MAX_UNCOMPRESSED_LEN),
            })?;

    let mut envelope = Zeroizing::new(Vec::with_capacity(total_len));
    envelope.extend_from_slice(&PNSH_MAGIC);
    envelope.push(inner_kind);
    envelope.push(inner_flags);
    envelope.extend_from_slice(&raw_len_u32.to_le_bytes());
    envelope.extend_from_slice(&inner_data_len_u32.to_le_bytes());
    envelope.extend_from_slice(inner_data);

    let digest = blake3::hash(&envelope);
    envelope.extend_from_slice(digest.as_bytes());

    Ok(envelope)
}

/// Validates and unpacks a reconstructed `PNSH` envelope, returning `(inner_kind, raw_payload)`.
pub fn decode_pnsh_envelope(reconstructed: &[u8]) -> CoreResult<(u8, Zeroizing<Vec<u8>>)> {
    if reconstructed.len() < PNSH_OVERHEAD {
        return Err(CoreError::CorruptedContainer(
            "PNSH envelope shorter than 46-byte minimum".into(),
        ));
    }

    if reconstructed[0..4] != PNSH_MAGIC {
        return Err(CoreError::CorruptedContainer(
            "invalid PNSH envelope magic".into(),
        ));
    }

    let inner_kind = reconstructed[4];
    if !(1..=3).contains(&inner_kind) {
        return Err(CoreError::CorruptedContainer(format!(
            "invalid PNSH inner_kind: {inner_kind}"
        )));
    }

    let inner_flags = reconstructed[5];
    if (inner_flags & !PNSH_FLAG_COMPRESSED_DEFLATE) != 0 {
        return Err(CoreError::CorruptedContainer(format!(
            "unsupported PNSH inner_flags: 0x{inner_flags:02x}"
        )));
    }

    let inner_uncompressed_len = u32::from_le_bytes([
        reconstructed[6],
        reconstructed[7],
        reconstructed[8],
        reconstructed[9],
    ]);
    let inner_data_len = u32::from_le_bytes([
        reconstructed[10],
        reconstructed[11],
        reconstructed[12],
        reconstructed[13],
    ]);

    if inner_uncompressed_len > MAX_UNCOMPRESSED_LEN {
        return Err(CoreError::CorruptedContainer(format!(
            "PNSH inner_uncompressed_len ({inner_uncompressed_len}) exceeds limit ({MAX_UNCOMPRESSED_LEN})"
        )));
    }

    // Use u64 arithmetic so 32-bit wasm32 cannot overflow on malicious inner_data_len.
    let expected_total_len = (PNSH_OVERHEAD as u64) + u64::from(inner_data_len);
    if (reconstructed.len() as u64) != expected_total_len {
        return Err(CoreError::CorruptedContainer(format!(
            "PNSH envelope length mismatch: expected {expected_total_len}, got {}",
            reconstructed.len()
        )));
    }

    let digest_offset = reconstructed.len() - PNSH_DIGEST_LEN;
    let computed_digest = blake3::hash(&reconstructed[..digest_offset]);
    let stored_digest: [u8; PNSH_DIGEST_LEN] = reconstructed[digest_offset..]
        .try_into()
        .map_err(|_| CoreError::CorruptedContainer("PNSH digest slice length error".into()))?;
    if computed_digest != blake3::Hash::from_bytes(stored_digest) {
        return Err(CoreError::CorruptedContainer(
            "PNSH envelope BLAKE3 digest mismatch".into(),
        ));
    }

    let inner_data = &reconstructed[PNSH_HEADER_LEN..digest_offset];

    if (inner_flags & PNSH_FLAG_COMPRESSED_DEFLATE) == 0 {
        if inner_uncompressed_len != inner_data_len {
            return Err(CoreError::CorruptedContainer(format!(
                "uncompressed PNSH length mismatch: uncompressed_len={inner_uncompressed_len}, data_len={inner_data_len}"
            )));
        }
        return Ok((inner_kind, Zeroizing::new(inner_data.to_vec())));
    }

    let expected_len = usize::try_from(inner_uncompressed_len).map_err(|_| {
        CoreError::CorruptedContainer(
            "PNSH inner_uncompressed_len overflows platform address space".into(),
        )
    })?;
    let mut inflated = Zeroizing::new(Vec::new());
    inflated.try_reserve_exact(expected_len).map_err(|_| {
        CoreError::CorruptedContainer(format!(
            "failed to allocate PNSH inflate buffer ({expected_len} bytes)"
        ))
    })?;
    inflated.resize(expected_len, 0u8);

    let mut decoder = DeflateDecoder::new(inner_data);
    let mut filled = 0usize;
    while filled < expected_len {
        match decoder.read(&mut inflated[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(CoreError::CorruptedContainer(format!(
                    "PNSH deflate decode failed: {e}"
                )));
            }
        }
    }

    if filled != expected_len {
        return Err(CoreError::CorruptedContainer(format!(
            "PNSH inflated length mismatch: expected {inner_uncompressed_len}, got {filled}"
        )));
    }

    // Probe for any trailing decompressed bytes beyond inner_uncompressed_len (and drain EOF).
    let mut extra = Zeroizing::new([0u8; 1]);
    loop {
        match decoder.read(&mut *extra) {
            Ok(0) => break,
            Ok(_) => {
                return Err(CoreError::CorruptedContainer(format!(
                    "PNSH inflated stream exceeds expected {inner_uncompressed_len} bytes"
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(CoreError::CorruptedContainer(format!(
                    "PNSH deflate decode failed: {e}"
                )));
            }
        }
    }

    if decoder.total_in() != u64::from(inner_data_len) {
        return Err(CoreError::CorruptedContainer(format!(
            "PNSH deflate stream did not consume all input bytes: consumed {}, expected {inner_data_len}",
            decoder.total_in()
        )));
    }

    Ok((inner_kind, inflated))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CoreError, MAX_UNCOMPRESSED_LEN};
    use flate2::{write::DeflateEncoder, Compression};
    use rand_core::{Infallible, TryRng};
    use std::io::Write;

    /// Deterministic CSPRNG backed by BLAKE3 XOF for reproducible unit tests.
    struct DeterministicTestRng {
        xof: blake3::OutputReader,
    }

    impl DeterministicTestRng {
        fn from_seed(seed: &[u8]) -> Self {
            let mut hasher = blake3::Hasher::new();
            hasher.update(seed);
            Self {
                xof: hasher.finalize_xof(),
            }
        }
    }

    impl TryRng for DeterministicTestRng {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            let mut buf = [0u8; 4];
            self.xof.fill(&mut buf);
            Ok(u32::from_le_bytes(buf))
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            let mut buf = [0u8; 8];
            self.xof.fill(&mut buf);
            Ok(u64::from_le_bytes(buf))
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            self.xof.fill(dst);
            Ok(())
        }
    }

    impl TryCryptoRng for DeterministicTestRng {}

    /// Fallible CSPRNG stub verifying error propagation from `TryCryptoRng`.
    #[derive(Debug)]
    struct FailingRngError;

    impl fmt::Display for FailingRngError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("simulated entropy failure")
        }
    }

    impl core::error::Error for FailingRngError {}

    struct FailingTestRng;

    impl TryRng for FailingTestRng {
        type Error = FailingRngError;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Err(FailingRngError)
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Err(FailingRngError)
        }

        fn try_fill_bytes(&mut self, _dst: &mut [u8]) -> Result<(), Self::Error> {
            Err(FailingRngError)
        }
    }

    impl TryCryptoRng for FailingTestRng {}

    /// Generates all `k`-element index combinations from `0..n`.
    fn combinations(n: usize, k: usize) -> Vec<Vec<usize>> {
        fn rec(start: usize, n: usize, k: usize, cur: &mut Vec<usize>, out: &mut Vec<Vec<usize>>) {
            if cur.len() == k {
                out.push(cur.clone());
                return;
            }
            let remaining = k - cur.len();
            for i in start..=(n - remaining) {
                cur.push(i);
                rec(i + 1, n, k, cur, out);
                cur.pop();
            }
        }
        let mut out = Vec::new();
        rec(0, n, k, &mut Vec::new(), &mut out);
        out
    }

    fn recompute_pnsh_digest(env: &mut [u8]) {
        let split = env.len() - PNSH_DIGEST_LEN;
        let digest = blake3::hash(&env[..split]);
        env[split..].copy_from_slice(digest.as_bytes());
    }

    fn to_hex_lower(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use core::fmt::Write as _;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }

    #[test]
    fn test_gf256_field_axioms() {
        // FIPS 197 AES polynomial 0x11B test vector.
        assert_eq!(gf_mul(0x57, 0x83), 0xC1);
        assert_eq!(gf_mul(0x83, 0x57), 0xC1);

        // Zero and identity handling.
        assert_eq!(gf_inv(0), 0);
        for a in 0u8..=255 {
            assert_eq!(gf_mul(a, 0), 0);
            assert_eq!(gf_mul(0, a), 0);
            assert_eq!(gf_mul(a, 1), a);
            assert_eq!(gf_mul(1, a), a);
        }

        // Multiplicative inverse for every nonzero element in GF(256).
        for a in 1u8..=255 {
            let inv = gf_inv(a);
            assert_ne!(inv, 0, "inverse of {a:#04x} must be nonzero");
            assert_eq!(
                gf_mul(a, inv),
                1,
                "a * inv(a) must be 1 for a={a:#04x}, inv={inv:#04x}"
            );
            assert_eq!(gf_mul(inv, a), 1);
            assert_eq!(gf_inv(inv), a);
        }

        // Sampled commutativity, associativity, and distributivity checks.
        let sample = [0x00u8, 0x01, 0x02, 0x03, 0x1B, 0x57, 0x83, 0xC1, 0xFE, 0xFF];
        for &a in &sample {
            for &b in &sample {
                assert_eq!(gf_mul(a, b), gf_mul(b, a));
                for &c in &sample {
                    assert_eq!(gf_mul(gf_mul(a, b), c), gf_mul(a, gf_mul(b, c)));
                    assert_eq!(gf_mul(a, b ^ c), gf_mul(a, b) ^ gf_mul(a, c));
                }
            }
        }
    }

    #[test]
    fn test_shamir_roundtrip_thresholds() {
        let mut rng = DeterministicTestRng::from_seed(b"pentimento-shamir-thresholds-v1");
        let secret =
            b"abandon ability able about above absent absorb abstract absurd abuse access accident";

        // Invalid parameters rejected.
        assert_eq!(
            split_secret(secret, 0, 3, &mut rng),
            Err(CoreError::InvalidShamirParams {
                threshold: 0,
                total: 3
            })
        );
        assert_eq!(
            split_secret(secret, 1, 3, &mut rng),
            Err(CoreError::InvalidShamirParams {
                threshold: 1,
                total: 3
            })
        );
        assert_eq!(
            split_secret(secret, 4, 3, &mut rng),
            Err(CoreError::InvalidShamirParams {
                threshold: 4,
                total: 3
            })
        );

        // Fallible CSPRNG error propagates cleanly.
        let mut failing_rng = FailingTestRng;
        assert!(matches!(
            split_secret(secret, 2, 3, &mut failing_rng),
            Err(CoreError::CryptoError(_))
        ));

        for (threshold, total) in [(2u8, 2u8), (2, 3), (3, 5), (5, 10)] {
            let shares = split_secret(secret, threshold, total, &mut rng)
                .expect("valid Shamir split should succeed");
            assert_eq!(shares.len(), usize::from(total));
            for (idx, share) in shares.iter().enumerate() {
                assert_eq!(share.index, (idx + 1) as u8);
                assert_eq!(share.data.len(), secret.len());
            }

            // Every M-subset must recover the exact secret.
            for combo in combinations(usize::from(total), usize::from(threshold)) {
                let subset: Vec<Share> = combo.iter().map(|&i| shares[i].clone()).collect();
                let recovered =
                    combine_shares(&subset, threshold).expect("M-subset combine should succeed");
                assert_eq!(
                    &*recovered, secret,
                    "failed for {threshold}-of-{total} subset {combo:?}"
                );
            }

            // M-1 shares must return InsufficientShares.
            let too_few = &shares[..usize::from(threshold - 1)];
            assert_eq!(
                combine_shares(too_few, threshold),
                Err(CoreError::InsufficientShares {
                    provided: usize::from(threshold - 1),
                    required: threshold,
                })
            );

            // Duplicate share indices must return DuplicateShareIndex.
            let mut dup_shares: Vec<Share> = shares[..usize::from(threshold)].to_vec();
            dup_shares[1].index = dup_shares[0].index;
            assert_eq!(
                combine_shares(&dup_shares, threshold),
                Err(CoreError::DuplicateShareIndex(dup_shares[0].index))
            );

            // Mismatched lengths must return ShamirMetadataMismatch.
            let mut bad_len_shares: Vec<Share> = shares[..usize::from(threshold)].to_vec();
            bad_len_shares[1].data.pop();
            assert!(matches!(
                combine_shares(&bad_len_shares, threshold),
                Err(CoreError::ShamirMetadataMismatch(_))
            ));
        }

        // Index 0 and invalid threshold (< 2) must be rejected on combine.
        let shares = split_secret(secret, 2, 3, &mut rng).expect("split 2-of-3");
        assert!(matches!(
            combine_shares(&shares, 1),
            Err(CoreError::InvalidShamirParams { threshold: 1, .. })
        ));
        let mut zero_idx = shares[..2].to_vec();
        zero_idx[0].index = 0;
        assert!(matches!(
            combine_shares(&zero_idx, 2),
            Err(CoreError::ShamirMetadataMismatch(_))
        ));

        // Multi-chunk secret (> COEFF_CHUNK_BYTES) round-trip.
        let mut large_secret = vec![0u8; COEFF_CHUNK_BYTES * 2 + 137];
        rng.try_fill_bytes(&mut large_secret).unwrap();
        let large_shares = split_secret(&large_secret, 3, 5, &mut rng).expect("large split");
        let large_recovered = combine_shares(
            &[
                large_shares[0].clone(),
                large_shares[2].clone(),
                large_shares[4].clone(),
            ],
            3,
        )
        .expect("large combine");
        assert_eq!(&*large_recovered, &large_secret);

        // Empty secret round-trip.
        let empty_shares = split_secret(b"", 2, 3, &mut rng).expect("empty split");
        let empty_recovered = combine_shares(&empty_shares, 2).expect("empty combine");
        assert!(empty_recovered.is_empty());
    }

    #[test]
    fn test_shamir_over_threshold_detects_inconsistent_extra_share() {
        let mut rng = DeterministicTestRng::from_seed(b"pentimento-over-threshold-v1");
        let secret = b"super-secret-seed-material-for-over-threshold-verification";

        let shares = split_secret(secret, 2, 3, &mut rng).expect("2-of-3 split");

        // Passing all 3 unmodified shares succeeds.
        let recovered = combine_shares(&shares, 2).expect("3 unmodified shares should succeed");
        assert_eq!(&*recovered, secret);

        // Flip 1 bit in share 3 (the extra share) -> must fail with InconsistentShare.
        let mut tampered_3 = shares.clone();
        tampered_3[2].data[0] ^= 0x01;
        assert_eq!(
            combine_shares(&tampered_3, 2),
            Err(CoreError::InconsistentShare)
        );

        // Flip 1 bit in the last byte of share 3 -> must also fail with InconsistentShare.
        let mut tampered_3_end = shares.clone();
        let last_idx = tampered_3_end[2].data.len() - 1;
        tampered_3_end[2].data[last_idx] ^= 0x80;
        assert_eq!(
            combine_shares(&tampered_3_end, 2),
            Err(CoreError::InconsistentShare)
        );

        // Flip 1 bit in share 1 (among first M) while passing all 3 -> must also fail.
        let mut tampered_1 = shares.clone();
        tampered_1[0].data[7] ^= 0x04;
        assert_eq!(
            combine_shares(&tampered_1, 2),
            Err(CoreError::InconsistentShare)
        );

        // Also test 3-of-5 with all 5 shares.
        let shares_3_5 = split_secret(secret, 3, 5, &mut rng).expect("3-of-5 split");
        assert_eq!(
            &*combine_shares(&shares_3_5, 3).expect("all 5 shares should succeed"),
            secret
        );
        let mut tampered_5 = shares_3_5.clone();
        tampered_5[4].data[12] ^= 0x20;
        assert_eq!(
            combine_shares(&tampered_5, 3),
            Err(CoreError::InconsistentShare)
        );
    }

    #[test]
    fn test_pnsh_envelope_roundtrip_compressed_and_raw() {
        // 1. Highly compressible payload -> inner_flags = 1.
        let compressible = vec![b'A'; 4096];
        let env_comp = encode_pnsh_envelope(1, &compressible).expect("encode compressible payload");
        assert_eq!(&env_comp[0..4], &PNSH_MAGIC);
        assert_eq!(env_comp[4], 1);
        assert_eq!(
            env_comp[5], 0x01,
            "compressible payload must set flag bit 0"
        );
        assert!(env_comp.len() < PNSH_OVERHEAD + compressible.len());

        let (kind, decoded) =
            decode_pnsh_envelope(&env_comp).expect("decode compressed PNSH envelope");
        assert_eq!(kind, 1);
        assert_eq!(&*decoded, &compressible);

        // End-to-end PNSH + Shamir split & combine.
        let mut rng = DeterministicTestRng::from_seed(b"pentimento-pnsh-e2e-v1");
        let env_shares = split_secret(&env_comp, 2, 3, &mut rng).expect("split PNSH envelope");
        let rebuilt = combine_shares(&env_shares, 2).expect("combine PNSH shares");
        let (e2e_kind, e2e_payload) =
            decode_pnsh_envelope(&rebuilt).expect("decode reconstructed PNSH");
        assert_eq!(e2e_kind, 1);
        assert_eq!(&*e2e_payload, &compressible);

        // 2. Incompressible random payload -> inner_flags = 0.
        let mut incompressible = vec![0u8; 512];
        rng.try_fill_bytes(&mut incompressible).unwrap();

        let env_raw =
            encode_pnsh_envelope(3, &incompressible).expect("encode incompressible payload");
        assert_eq!(&env_raw[0..4], &PNSH_MAGIC);
        assert_eq!(env_raw[4], 3);
        assert_eq!(
            env_raw[5], 0x00,
            "incompressible payload must store raw (flags = 0)"
        );
        assert_eq!(env_raw.len(), PNSH_OVERHEAD + incompressible.len());

        let (kind_raw, decoded_raw) =
            decode_pnsh_envelope(&env_raw).expect("decode raw PNSH envelope");
        assert_eq!(kind_raw, 3);
        assert_eq!(&*decoded_raw, &incompressible);

        // Empty payload -> inner_flags = 0 and round-trips cleanly.
        let env_empty = encode_pnsh_envelope(2, b"").expect("encode empty payload");
        assert_eq!(env_empty.len(), PNSH_OVERHEAD);
        assert_eq!(env_empty[5], 0x00);
        let (kind_empty, decoded_empty) =
            decode_pnsh_envelope(&env_empty).expect("decode empty PNSH");
        assert_eq!(kind_empty, 2);
        assert!(decoded_empty.is_empty());

        // 3. Reject inner_kind outside 1..=3 on encode and decode.
        assert!(matches!(
            encode_pnsh_envelope(0, b"hello"),
            Err(CoreError::InvalidPayload(_))
        ));
        assert!(matches!(
            encode_pnsh_envelope(4, b"hello"),
            Err(CoreError::InvalidPayload(_))
        ));

        let mut bad_kind_env = env_raw.to_vec();
        bad_kind_env[4] = 4;
        recompute_pnsh_digest(&mut bad_kind_env);
        assert!(matches!(
            decode_pnsh_envelope(&bad_kind_env),
            Err(CoreError::CorruptedContainer(_))
        ));

        // 4. Reject non-zero reserved flags (bits 1..7) even with valid BLAKE3 digest.
        let mut bad_flags_env = env_raw.to_vec();
        bad_flags_env[5] = 0x02;
        recompute_pnsh_digest(&mut bad_flags_env);
        assert!(matches!(
            decode_pnsh_envelope(&bad_flags_env),
            Err(CoreError::CorruptedContainer(_))
        ));

        // 5. Reject tampered BLAKE3 digest.
        let mut bad_digest_env = env_comp.to_vec();
        let last = bad_digest_env.len() - 1;
        bad_digest_env[last] ^= 0x01;
        assert!(matches!(
            decode_pnsh_envelope(&bad_digest_env),
            Err(CoreError::CorruptedContainer(_))
        ));

        // 6. Reject trailing deflate garbage (total_in < inner_data_len) even with valid digest.
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::new(6));
        encoder.write_all(&compressible).unwrap();
        let mut compressed_with_garbage = encoder.finish().unwrap();
        compressed_with_garbage.extend_from_slice(b"GARBAGE");

        let mut garbage_env = Vec::new();
        garbage_env.extend_from_slice(&PNSH_MAGIC);
        garbage_env.push(2); // SecretText
        garbage_env.push(0x01); // compressed
        garbage_env.extend_from_slice(&(compressible.len() as u32).to_le_bytes());
        garbage_env.extend_from_slice(&(compressed_with_garbage.len() as u32).to_le_bytes());
        garbage_env.extend_from_slice(&compressed_with_garbage);
        let digest = blake3::hash(&garbage_env);
        garbage_env.extend_from_slice(digest.as_bytes());
        assert!(matches!(
            decode_pnsh_envelope(&garbage_env),
            Err(CoreError::CorruptedContainer(_))
        ));

        // 7. Reject compressed payload claiming a smaller inner_uncompressed_len (bounded inflate).
        let mut short_claim_env = env_comp.to_vec();
        let fake_len: u32 = 100;
        short_claim_env[6..10].copy_from_slice(&fake_len.to_le_bytes());
        recompute_pnsh_digest(&mut short_claim_env);
        assert!(matches!(
            decode_pnsh_envelope(&short_claim_env),
            Err(CoreError::CorruptedContainer(_))
        ));

        // 8. Reject uncompressed envelope with inner_uncompressed_len != inner_data_len,
        //    outer length mismatch, and inner_uncompressed_len > MAX_UNCOMPRESSED_LEN.
        let mut bad_uncomp_len = env_raw.to_vec();
        let wrong_len: u32 = (incompressible.len() as u32) - 1;
        bad_uncomp_len[6..10].copy_from_slice(&wrong_len.to_le_bytes());
        recompute_pnsh_digest(&mut bad_uncomp_len);
        assert!(matches!(
            decode_pnsh_envelope(&bad_uncomp_len),
            Err(CoreError::CorruptedContainer(_))
        ));

        let mut bad_outer_len = env_raw.to_vec();
        bad_outer_len[10..14].copy_from_slice(&u32::MAX.to_le_bytes());
        recompute_pnsh_digest(&mut bad_outer_len);
        assert!(matches!(
            decode_pnsh_envelope(&bad_outer_len),
            Err(CoreError::CorruptedContainer(_))
        ));

        let mut over_limit_claim = env_comp.to_vec();
        over_limit_claim[6..10].copy_from_slice(&(MAX_UNCOMPRESSED_LEN + 1).to_le_bytes());
        recompute_pnsh_digest(&mut over_limit_claim);
        assert!(matches!(
            decode_pnsh_envelope(&over_limit_claim),
            Err(CoreError::CorruptedContainer(_))
        ));

        // 9. Reject truncated envelope (< 46 bytes) and bad magic.
        assert!(matches!(
            decode_pnsh_envelope(&env_raw[..45]),
            Err(CoreError::CorruptedContainer(_))
        ));
        let mut bad_magic = env_raw.to_vec();
        bad_magic[0] = b'X';
        recompute_pnsh_digest(&mut bad_magic);
        assert!(matches!(
            decode_pnsh_envelope(&bad_magic),
            Err(CoreError::CorruptedContainer(_))
        ));

        // 10. Reject oversized raw_payload > MAX_UNCOMPRESSED_LEN on encode.
        let oversized_len = (MAX_UNCOMPRESSED_LEN as usize) + 1;
        let oversized = vec![0u8; oversized_len];
        assert_eq!(
            encode_pnsh_envelope(2, &oversized),
            Err(CoreError::PayloadTooLarge {
                size: oversized_len as u64,
                max: u64::from(MAX_UNCOMPRESSED_LEN),
            })
        );
    }

    #[test]
    fn test_share_debug_redacted() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<Share>();

        let secret_bytes = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x13, 0x37, 0xCA, 0xFE];
        let share = Share {
            index: 3,
            data: secret_bytes.clone(),
        };

        let rendered = format!("{share:?}");
        assert!(
            rendered.contains("REDACTED"),
            "Debug output must contain REDACTED, got: {rendered}"
        );
        assert!(rendered.contains("index: 3"));
        assert!(rendered.contains("data_len: 8"));

        let hex_lower = to_hex_lower(&secret_bytes);
        let hex_upper = hex_lower.to_uppercase();
        assert!(!rendered.contains(&hex_lower));
        assert!(!rendered.contains(&hex_upper));
        assert!(!rendered.contains(&hex_lower[..8]));
        assert!(!rendered.contains("222, 173, 190"));
    }
}
