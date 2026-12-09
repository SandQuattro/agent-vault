//! Opt-in pure-Rust post-quantum cryptographic primitives:
//! - `pq-kem`: NIST FIPS 203 ML-KEM-1024 (Category 5)
//! - `pq-dsa`: NIST FIPS 204 ML-DSA-87 (Category 5) and ML-DSA-65 (Category 3)
//!
//! All APIs use standard FIPS 203/204 byte encodings and caller-supplied cryptographic RNGs.
//! `ZeroizeOnDrop` and redacted [`core::fmt::Debug`] are applied to secret types only.

#[cfg(any(feature = "pq-kem", feature = "pq-dsa"))]
use core::fmt;

#[cfg(any(feature = "pq-kem", feature = "pq-dsa"))]
use rand_core::TryCryptoRng;
#[cfg(any(feature = "pq-kem", feature = "pq-dsa"))]
use zeroize::Zeroizing;
#[cfg(any(feature = "pq-kem", feature = "pq-dsa"))]
use zeroize::{Zeroize, ZeroizeOnDrop};

#[cfg(any(feature = "pq-kem", feature = "pq-dsa"))]
use crate::{CoreError, CoreResult};

// ============================================================================
// NIST FIPS 203 — ML-KEM-1024 (`pq-kem`)
// ============================================================================

/// Encoded byte length of an ML-KEM-1024 encapsulation (public) key.
#[cfg(feature = "pq-kem")]
pub const ML_KEM_1024_EK_LEN: usize = 1568;

/// Encoded byte length of an ML-KEM-1024 expanded decapsulation (secret) key.
#[cfg(feature = "pq-kem")]
pub const ML_KEM_1024_DK_LEN: usize = 3168;

/// Encoded byte length of an ML-KEM-1024 ciphertext.
#[cfg(feature = "pq-kem")]
pub const ML_KEM_1024_CT_LEN: usize = 1568;

/// Byte length of an ML-KEM shared secret.
#[cfg(feature = "pq-kem")]
pub const ML_KEM_SHARED_SECRET_LEN: usize = 32;

/// Byte length of a Kemeleon-encoded uniform ML-KEM-1024 ciphertext (`468 * 4 = 1872` bytes).
#[cfg(feature = "pq-kem")]
pub const KEMELEON_CT_LEN: usize = 1872;

/// Maximum rejection-sampling encapsulation attempts for Kemeleon uniform encoding.
#[cfg(feature = "pq-kem")]
pub const MAX_KEMELEON_ATTEMPTS: usize = 256;

/// Byte length of the BLAKE3 public-key fingerprint (`128` bits).
#[cfg(any(feature = "pq-kem", feature = "pq-dsa"))]
pub const FINGERPRINT_LEN: usize = 16;

/// Preserved `02-drop` alias for the 128-bit ML-KEM public-key fingerprint length.
#[cfg(feature = "pq-kem")]
pub const ML_KEM_FINGERPRINT_LEN: usize = FINGERPRINT_LEN;

/// NIST FIPS 203 ML-KEM-1024 encapsulation (public) key (1568 bytes).
#[cfg(feature = "pq-kem")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlKem1024EncapsulationKey(pub [u8; ML_KEM_1024_EK_LEN]);

/// NIST FIPS 203 ML-KEM-1024 expanded decapsulation (secret) key (3168 bytes).
///
/// Key bytes are zeroized on drop and redacted in [`fmt::Debug`] output.
#[cfg(feature = "pq-kem")]
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MlKem1024DecapsulationKey([u8; ML_KEM_1024_DK_LEN]);

#[cfg(feature = "pq-kem")]
impl MlKem1024DecapsulationKey {
    /// Constructs a decapsulation key wrapper from FIPS 203 expanded key bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; ML_KEM_1024_DK_LEN]) -> Self {
        Self(bytes)
    }

    /// Borrows the FIPS 203 expanded decapsulation key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ML_KEM_1024_DK_LEN] {
        &self.0
    }

    /// Copies a 3168-byte slice directly into a zeroized decapsulation key wrapper.
    pub(crate) fn try_from_slice(slice: &[u8]) -> CoreResult<Self> {
        if slice.len() != ML_KEM_1024_DK_LEN {
            return Err(CoreError::PqcError(
                "invalid ML-KEM-1024 decapsulation key length".into(),
            ));
        }
        let mut dk = Self([0u8; ML_KEM_1024_DK_LEN]);
        dk.0.copy_from_slice(slice);
        Ok(dk)
    }

    /// Validates this decapsulation key per FIPS 203 Section 7.3 and extracts its
    /// canonical 1568-byte encapsulation (public) key.
    pub fn encapsulation_key(&self) -> CoreResult<MlKem1024EncapsulationKey> {
        use ml_kem::{DecapsulationKey, ExpandedDecapsulationKey, KeyExport, MlKem1024};

        let mut dk_arr = ExpandedDecapsulationKey::<MlKem1024>::try_from(self.0.as_slice())
            .map_err(|_| {
                CoreError::PqcError("invalid ML-KEM-1024 decapsulation key length".into())
            })?;
        #[allow(deprecated)]
        let parsed_dk_res = {
            use ml_kem::ExpandedKeyEncoding;
            DecapsulationKey::<MlKem1024>::from_expanded_bytes(&dk_arr)
        };
        dk_arr.as_mut_slice().zeroize();
        let parsed_dk = parsed_dk_res
            .map_err(|_| CoreError::PqcError("invalid ML-KEM-1024 decapsulation key".into()))?;

        let mut ek = MlKem1024EncapsulationKey([0u8; ML_KEM_1024_EK_LEN]);
        let ek_arr = parsed_dk.encapsulation_key().to_bytes();
        ek.0.copy_from_slice(ek_arr.as_slice());
        Ok(ek)
    }
}

#[cfg(feature = "pq-kem")]
impl fmt::Debug for MlKem1024DecapsulationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlKem1024DecapsulationKey")
            .field("bytes", &"[REDACTED]")
            .finish()
    }
}

/// NIST FIPS 203 ML-KEM-1024 ciphertext (1568 bytes).
#[cfg(feature = "pq-kem")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlKem1024Ciphertext(pub [u8; ML_KEM_1024_CT_LEN]);

/// NIST FIPS 203 ML-KEM shared secret (32 bytes).
///
/// Secret bytes are zeroized on drop and redacted in [`fmt::Debug`] output.
#[cfg(feature = "pq-kem")]
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MlKemSharedSecret([u8; ML_KEM_SHARED_SECRET_LEN]);

#[cfg(feature = "pq-kem")]
impl MlKemSharedSecret {
    /// Borrows the 32-byte shared secret.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ML_KEM_SHARED_SECRET_LEN] {
        &self.0
    }
}

#[cfg(feature = "pq-kem")]
impl fmt::Debug for MlKemSharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlKemSharedSecret")
            .field("bytes", &"[REDACTED]")
            .finish()
    }
}

/// Generates a fresh NIST FIPS 203 ML-KEM-1024 keypair using `rng`.
#[cfg(feature = "pq-kem")]
pub fn ml_kem_1024_keygen(
    rng: &mut (impl TryCryptoRng + ?Sized),
) -> CoreResult<(MlKem1024EncapsulationKey, MlKem1024DecapsulationKey)> {
    use ml_kem::{DecapsulationKey, Generate, KeyExport, MlKem1024};

    let raw_dk = DecapsulationKey::<MlKem1024>::try_generate_from_rng(rng).map_err(|e| {
        CoreError::PqcError(format!("CSPRNG failed during ML-KEM-1024 keygen: {e}"))
    })?;

    let mut ek = MlKem1024EncapsulationKey([0u8; ML_KEM_1024_EK_LEN]);
    let ek_arr = raw_dk.encapsulation_key().to_bytes();
    ek.0.copy_from_slice(ek_arr.as_slice());

    let mut dk = MlKem1024DecapsulationKey([0u8; ML_KEM_1024_DK_LEN]);
    #[allow(deprecated)]
    {
        use ml_kem::ExpandedKeyEncoding;
        let mut dk_arr = raw_dk.to_expanded_bytes();
        dk.0.copy_from_slice(dk_arr.as_slice());
        dk_arr.as_mut_slice().zeroize();
    }

    Ok((ek, dk))
}

/// Encapsulates a fresh 32-byte shared secret to `ek` using `rng`.
///
/// Validates `ek` according to FIPS 203 Section 7.2 (modulus check) before encapsulating.
#[cfg(feature = "pq-kem")]
pub fn ml_kem_1024_encapsulate(
    ek: &MlKem1024EncapsulationKey,
    rng: &mut (impl TryCryptoRng + ?Sized),
) -> CoreResult<(MlKem1024Ciphertext, MlKemSharedSecret)> {
    use ml_kem::{EncapsulationKey, Key, MlKem1024, B32};

    let ek_arr = Key::<EncapsulationKey<MlKem1024>>::try_from(ek.0.as_slice())
        .map_err(|_| CoreError::PqcError("invalid ML-KEM-1024 encapsulation key length".into()))?;
    let parsed_ek = EncapsulationKey::<MlKem1024>::new(&ek_arr)
        .map_err(|_| CoreError::PqcError("invalid ML-KEM-1024 encapsulation key".into()))?;

    let mut m_raw = Zeroizing::new([0u8; 32]);
    rng.try_fill_bytes(&mut *m_raw).map_err(|e| {
        CoreError::PqcError(format!(
            "CSPRNG failed during ML-KEM-1024 encapsulation: {e}"
        ))
    })?;

    let mut m = B32::from(*m_raw);
    let (ct_arr, mut ss_arr) = parsed_ek.encapsulate_deterministic(&m);
    m.as_mut_slice().zeroize();

    let mut ct = MlKem1024Ciphertext([0u8; ML_KEM_1024_CT_LEN]);
    ct.0.copy_from_slice(ct_arr.as_slice());

    let mut ss = MlKemSharedSecret([0u8; ML_KEM_SHARED_SECRET_LEN]);
    ss.0.copy_from_slice(ss_arr.as_slice());
    ss_arr.as_mut_slice().zeroize();

    Ok((ct, ss))
}

/// Decapsulates `ct` using `dk`, applying FIPS 203 implicit rejection for tampered ciphertexts.
///
/// Returns [`CoreError::PqcError`] if `dk` fails FIPS 203 Section 7.3 validation (e.g., invalid
/// embedded encapsulation key or mismatched `H(ek)` hash).
#[cfg(feature = "pq-kem")]
pub fn ml_kem_1024_decapsulate(
    dk: &MlKem1024DecapsulationKey,
    ct: &MlKem1024Ciphertext,
) -> CoreResult<MlKemSharedSecret> {
    use ml_kem::{Ciphertext, Decapsulate, DecapsulationKey, ExpandedDecapsulationKey, MlKem1024};

    let mut dk_arr = ExpandedDecapsulationKey::<MlKem1024>::try_from(dk.0.as_slice())
        .map_err(|_| CoreError::PqcError("invalid ML-KEM-1024 decapsulation key length".into()))?;
    #[allow(deprecated)]
    let parsed_dk_res = {
        use ml_kem::ExpandedKeyEncoding;
        DecapsulationKey::<MlKem1024>::from_expanded_bytes(&dk_arr)
    };
    dk_arr.as_mut_slice().zeroize();
    let parsed_dk = parsed_dk_res
        .map_err(|_| CoreError::PqcError("invalid ML-KEM-1024 decapsulation key".into()))?;

    let ct_arr = Ciphertext::<MlKem1024>::try_from(ct.0.as_slice())
        .map_err(|_| CoreError::PqcError("invalid ML-KEM-1024 ciphertext length".into()))?;

    let mut ss_arr = parsed_dk.decapsulate(&ct_arr);
    let mut ss = MlKemSharedSecret([0u8; ML_KEM_SHARED_SECRET_LEN]);
    ss.0.copy_from_slice(ss_arr.as_slice());
    ss_arr.as_mut_slice().zeroize();

    Ok(ss)
}

/// Domain-separation context for the 128-bit ML-KEM-1024 public-key fingerprint.
#[cfg(feature = "pq-kem")]
const CTX_KEM_PK_FINGERPRINT: &str = "pentimento.v2.kem.pk-fingerprint";

/// ML-KEM modulus `q = 3329`.
#[cfg(feature = "pq-kem")]
const KEMELEON_Q: u16 = 3329;

/// Validates an ML-KEM-1024 encapsulation key according to FIPS 203 Section 7.2 (modulus check).
#[cfg(feature = "pq-kem")]
pub(crate) fn validate_ml_kem_1024_ek(ek: &MlKem1024EncapsulationKey) -> CoreResult<()> {
    use ml_kem::{EncapsulationKey, Key, MlKem1024};

    let ek_arr = Key::<EncapsulationKey<MlKem1024>>::try_from(ek.0.as_slice())
        .map_err(|_| CoreError::PqcError("invalid ML-KEM-1024 encapsulation key length".into()))?;
    EncapsulationKey::<MlKem1024>::new(&ek_arr)
        .map_err(|_| CoreError::PqcError("invalid ML-KEM-1024 encapsulation key".into()))?;
    Ok(())
}

/// Computes the 128-bit BLAKE3 key fingerprint for an ML-KEM-1024 encapsulation key.
#[cfg(feature = "pq-kem")]
#[must_use]
pub fn ek_fingerprint(ek: &MlKem1024EncapsulationKey) -> [u8; ML_KEM_FINGERPRINT_LEN] {
    let full = blake3::derive_key(CTX_KEM_PK_FINGERPRINT, &ek.0);
    let mut fp = [0u8; ML_KEM_FINGERPRINT_LEN];
    fp.copy_from_slice(&full[..ML_KEM_FINGERPRINT_LEN]);
    fp
}

/// Formats a 16-byte public-key fingerprint as 8 uppercase 4-hex-char groups separated by `-`.
#[cfg(any(feature = "pq-kem", feature = "pq-dsa"))]
#[must_use]
pub fn format_fingerprint(fp: &[u8; FINGERPRINT_LEN]) -> String {
    use core::fmt::Write;
    let mut out = String::with_capacity(39);
    for (i, chunk) in fp.as_chunks::<2>().0.iter().enumerate() {
        if i > 0 {
            out.push('-');
        }
        let _ = write!(&mut out, "{:02X}{:02X}", chunk[0], chunk[1]);
    }
    out
}

/// FIPS 203 `Compress_d(x)` for `q = 3329`.
#[cfg(feature = "pq-kem")]
const fn compress_d(x: u16, d: u32) -> u16 {
    ((((x as u32) << d) + 1664) / (KEMELEON_Q as u32)) as u16 & ((1u16 << d) - 1)
}

#[cfg(feature = "pq-kem")]
#[derive(Clone, Copy)]
struct Preimage11 {
    vals: [u16; 2],
    len: u8,
}

#[cfg(feature = "pq-kem")]
const S11_TABLE: [Preimage11; 2048] = {
    let mut table = [Preimage11 {
        vals: [0, 0],
        len: 0,
    }; 2048];
    let mut x: u16 = 0;
    while x < KEMELEON_Q {
        let u = compress_d(x, 11) as usize;
        let idx = table[u].len as usize;
        table[u].vals[idx] = x;
        table[u].len += 1;
        x += 1;
    }
    table
};

#[cfg(feature = "pq-kem")]
#[derive(Clone, Copy)]
struct Preimage5 {
    vals: [u16; 105],
    len: u8,
}

#[cfg(feature = "pq-kem")]
const S5_TABLE: [Preimage5; 32] = {
    let mut table = [Preimage5 {
        vals: [0; 105],
        len: 0,
    }; 32];
    let mut x: u16 = 0;
    while x < KEMELEON_Q {
        let v = compress_d(x, 5) as usize;
        let idx = table[v].len as usize;
        table[v].vals[idx] = x;
        table[v].len += 1;
        x += 1;
    }
    table
};

/// FIPS 203 `ByteEncode_11` (LSB-first packing of 1024 11-bit coefficients into 1408 bytes).
#[cfg(feature = "pq-kem")]
fn byte_encode_11(u: &[u16; 1024], out: &mut [u8; 1408]) {
    for (coeffs, dst) in u
        .as_chunks::<8>()
        .0
        .iter()
        .zip(out.as_chunks_mut::<11>().0.iter_mut())
    {
        let mut acc = 0u128;
        for (j, &c) in coeffs.iter().enumerate() {
            acc |= u128::from(c & 0x7FF) << (11 * j);
        }
        for (k, b) in dst.iter_mut().enumerate() {
            *b = (acc >> (8 * k)) as u8;
        }
    }
}

/// FIPS 203 `ByteDecode_11` (LSB-first unpacking of 1408 bytes into 1024 11-bit coefficients).
#[cfg(feature = "pq-kem")]
fn byte_decode_11(bytes: &[u8; 1408]) -> [u16; 1024] {
    let mut out = [0u16; 1024];
    for (src, dst) in bytes
        .as_chunks::<11>()
        .0
        .iter()
        .zip(out.as_chunks_mut::<8>().0.iter_mut())
    {
        let mut acc = 0u128;
        for (k, &b) in src.iter().enumerate() {
            acc |= u128::from(b) << (8 * k);
        }
        for (j, slot) in dst.iter_mut().enumerate() {
            *slot = ((acc >> (11 * j)) & 0x7FF) as u16;
        }
    }
    out
}

/// FIPS 203 `ByteEncode_5` (LSB-first packing of 256 5-bit coefficients into 160 bytes).
#[cfg(feature = "pq-kem")]
fn byte_encode_5(v: &[u16; 256], out: &mut [u8; 160]) {
    for (coeffs, dst) in v
        .as_chunks::<8>()
        .0
        .iter()
        .zip(out.as_chunks_mut::<5>().0.iter_mut())
    {
        let mut acc = 0u64;
        for (j, &c) in coeffs.iter().enumerate() {
            acc |= u64::from(c & 0x1F) << (5 * j);
        }
        for (k, b) in dst.iter_mut().enumerate() {
            *b = (acc >> (8 * k)) as u8;
        }
    }
}

/// FIPS 203 `ByteDecode_5` (LSB-first unpacking of 160 bytes into 256 5-bit coefficients).
#[cfg(feature = "pq-kem")]
fn byte_decode_5(bytes: &[u8; 160]) -> [u16; 256] {
    let mut out = [0u16; 256];
    for (src, dst) in bytes
        .as_chunks::<5>()
        .0
        .iter()
        .zip(out.as_chunks_mut::<8>().0.iter_mut())
    {
        let mut acc = 0u64;
        for (k, &b) in src.iter().enumerate() {
            acc |= u64::from(b) << (8 * k);
        }
        for (j, slot) in dst.iter_mut().enumerate() {
            *slot = ((acc >> (5 * j)) & 0x1F) as u16;
        }
    }
    out
}

/// Divides a 468-limb little-endian unsigned integer in place by `divisor` and returns the remainder.
#[cfg(feature = "pq-kem")]
fn divmod_u32(limbs: &mut [u32; 468], divisor: u32) -> u16 {
    let div = u64::from(divisor);
    let mut rem = 0u64;
    for limb in limbs.iter_mut().rev() {
        let acc = (rem << 32) | u64::from(*limb);
        *limb = (acc / div) as u32;
        rem = acc % div;
    }
    rem as u16
}

/// Encapsulates a fresh shared secret to `ek` and encodes the ciphertext via Kemeleon-style
/// base-`q` uniform encoding into `KEMELEON_CT_LEN` (`1872`) computationally uniform bytes.
#[cfg(feature = "pq-kem")]
pub fn ml_kem_1024_encapsulate_uniform(
    ek: &MlKem1024EncapsulationKey,
    rng: &mut (impl TryCryptoRng + ?Sized),
) -> CoreResult<(
    [u8; KEMELEON_CT_LEN],
    MlKem1024Ciphertext,
    MlKemSharedSecret,
)> {
    for _ in 0..MAX_KEMELEON_ATTEMPTS {
        let (ct, ss) = ml_kem_1024_encapsulate(ek, rng)?;

        let u_bytes: &[u8; 1408] = ct.0[..1408]
            .try_into()
            .expect("ML-KEM-1024 ciphertext u slice is 1408 bytes");
        let v_bytes: &[u8; 160] = ct.0[1408..]
            .try_into()
            .expect("ML-KEM-1024 ciphertext v slice is 160 bytes");
        let u = byte_decode_11(u_bytes);
        let v = byte_decode_5(v_bytes);

        let mut coeffs = [0u16; 1280];

        // Step (c): Lift u[0..1024] into Z_q using a fresh per-attempt u32 LSB-first bit buffer.
        {
            let mut buf = 0u32;
            let mut bits_left = 0u32;
            for (i, &u_i) in u.iter().enumerate() {
                let entry = &S11_TABLE[usize::from(u_i)];
                coeffs[i] = if entry.len == 1 {
                    entry.vals[0]
                } else {
                    if bits_left == 0 {
                        buf = rng.try_next_u32().map_err(|e| {
                            CoreError::PqcError(format!(
                                "CSPRNG failed during Kemeleon uniform encoding: {e}"
                            ))
                        })?;
                        bits_left = 32;
                    }
                    let bit = (buf & 1) as usize;
                    buf >>= 1;
                    bits_left -= 1;
                    entry.vals[bit]
                };
            }
            // Any 0..31 residual bits in `buf` are explicitly discarded here before step (d).
        }

        // Step (d): Lift v[0..256] into Z_q using fresh unbiased rejection-sampled u32 words.
        for (j, &v_j) in v.iter().enumerate() {
            let entry = &S5_TABLE[usize::from(v_j)];
            let len = u32::from(entry.len);
            let threshold = len.wrapping_neg() % len;
            let idx = loop {
                let x = rng.try_next_u32().map_err(|e| {
                    CoreError::PqcError(format!(
                        "CSPRNG failed during Kemeleon uniform encoding: {e}"
                    ))
                })?;
                if x >= threshold {
                    break (x % len) as usize;
                }
            };
            coeffs[1024 + j] = entry.vals[idx];
        }

        // Step (e): Horner base-3329 pack into 469 little-endian u32 limbs.
        let mut limbs = [0u32; 469];
        for &coeff in coeffs.iter().rev() {
            let mut carry = u64::from(coeff);
            for limb in &mut limbs {
                let acc = u64::from(*limb) * u64::from(KEMELEON_Q) + carry;
                *limb = acc as u32;
                carry = acc >> 32;
            }
            debug_assert_eq!(carry, 0);
        }

        // Step (f): Accept iff value < 2^14976 (overflow limb == 0).
        if limbs[468] == 0 {
            let mut kemeleon_ct = [0u8; KEMELEON_CT_LEN];
            for (dst, &limb) in kemeleon_ct
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .zip(&limbs[..468])
            {
                *dst = limb.to_le_bytes();
            }
            return Ok((kemeleon_ct, ct, ss));
        }
    }

    Err(CoreError::PqcError(
        "Kemeleon uniform encoding exceeded retry limit".into(),
    ))
}

/// Decodes a Kemeleon-encoded uniform ciphertext back into a canonical FIPS 203 ML-KEM-1024 ciphertext.
#[cfg(feature = "pq-kem")]
#[must_use]
pub fn ml_kem_1024_decode_uniform(kemeleon_ct: &[u8; KEMELEON_CT_LEN]) -> MlKem1024Ciphertext {
    let mut limbs = [0u32; 468];
    for (limb, &chunk) in limbs.iter_mut().zip(kemeleon_ct.as_chunks::<4>().0) {
        *limb = u32::from_le_bytes(chunk);
    }

    let mut coeffs = [0u16; 1280];
    for coeff in &mut coeffs {
        *coeff = divmod_u32(&mut limbs, u32::from(KEMELEON_Q));
    }
    debug_assert!(limbs.iter().all(|&l| l == 0));

    let mut u = [0u16; 1024];
    for (dst, &c) in u.iter_mut().zip(&coeffs[..1024]) {
        *dst = compress_d(c, 11);
    }

    let mut v = [0u16; 256];
    for (dst, &c) in v.iter_mut().zip(&coeffs[1024..]) {
        *dst = compress_d(c, 5);
    }

    let mut ct_bytes = [0u8; ML_KEM_1024_CT_LEN];
    let (u_out, v_out) = ct_bytes.split_at_mut(1408);
    byte_encode_11(
        &u,
        u_out
            .try_into()
            .expect("ML-KEM-1024 ciphertext u slice is 1408 bytes"),
    );
    byte_encode_5(
        &v,
        v_out
            .try_into()
            .expect("ML-KEM-1024 ciphertext v slice is 160 bytes"),
    );

    MlKem1024Ciphertext(ct_bytes)
}

// ============================================================================
// NIST FIPS 204 — ML-DSA-87 & ML-DSA-65 (`pq-dsa`)
// ============================================================================

/// Maximum FIPS 204 domain-separation context length in bytes (`255`).
#[cfg(feature = "pq-dsa")]
pub const ML_DSA_MAX_CTX_LEN: usize = 255;

/// Encoded byte length of an ML-DSA-87 verifying (public) key.
#[cfg(feature = "pq-dsa")]
pub const ML_DSA_87_VK_LEN: usize = 2592;

/// Encoded byte length of an ML-DSA-87 expanded signing (secret) key.
#[cfg(feature = "pq-dsa")]
pub const ML_DSA_87_SK_LEN: usize = 4896;

/// Encoded byte length of an ML-DSA-87 signature.
#[cfg(feature = "pq-dsa")]
pub const ML_DSA_87_SIG_LEN: usize = 4627;

/// Encoded byte length of an ML-DSA-65 verifying (public) key.
#[cfg(feature = "pq-dsa")]
pub const ML_DSA_65_VK_LEN: usize = 1952;

/// Encoded byte length of an ML-DSA-65 expanded signing (secret) key.
#[cfg(feature = "pq-dsa")]
pub const ML_DSA_65_SK_LEN: usize = 4032;

/// Encoded byte length of an ML-DSA-65 signature.
#[cfg(feature = "pq-dsa")]
pub const ML_DSA_65_SIG_LEN: usize = 3309;

/// NIST FIPS 204 ML-DSA-87 verifying (public) key (2592 bytes).
#[cfg(feature = "pq-dsa")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlDsa87VerifyingKey(pub [u8; ML_DSA_87_VK_LEN]);

/// NIST FIPS 204 ML-DSA-87 expanded signing (secret) key (4896 bytes).
///
/// Key bytes are zeroized on drop and redacted in [`fmt::Debug`] output.
#[cfg(feature = "pq-dsa")]
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MlDsa87SigningKey([u8; ML_DSA_87_SK_LEN]);

#[cfg(feature = "pq-dsa")]
impl MlDsa87SigningKey {
    /// Constructs a signing key wrapper from FIPS 204 expanded key bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; ML_DSA_87_SK_LEN]) -> Self {
        Self(bytes)
    }

    /// Borrows the FIPS 204 expanded signing key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ML_DSA_87_SK_LEN] {
        &self.0
    }
}

#[cfg(feature = "pq-dsa")]
impl fmt::Debug for MlDsa87SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa87SigningKey")
            .field("bytes", &"[REDACTED]")
            .finish()
    }
}

/// NIST FIPS 204 ML-DSA-87 signature (4627 bytes).
#[cfg(feature = "pq-dsa")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlDsa87Signature(pub [u8; ML_DSA_87_SIG_LEN]);

/// NIST FIPS 204 ML-DSA-65 verifying (public) key (1952 bytes).
#[cfg(feature = "pq-dsa")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlDsa65VerifyingKey(pub [u8; ML_DSA_65_VK_LEN]);

/// NIST FIPS 204 ML-DSA-65 expanded signing (secret) key (4032 bytes).
///
/// Key bytes are zeroized on drop and redacted in [`fmt::Debug`] output.
#[cfg(feature = "pq-dsa")]
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MlDsa65SigningKey([u8; ML_DSA_65_SK_LEN]);

#[cfg(feature = "pq-dsa")]
impl MlDsa65SigningKey {
    /// Constructs a signing key wrapper from FIPS 204 expanded key bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; ML_DSA_65_SK_LEN]) -> Self {
        Self(bytes)
    }

    /// Borrows the FIPS 204 expanded signing key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ML_DSA_65_SK_LEN] {
        &self.0
    }
}

#[cfg(feature = "pq-dsa")]
impl fmt::Debug for MlDsa65SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa65SigningKey")
            .field("bytes", &"[REDACTED]")
            .finish()
    }
}

/// NIST FIPS 204 ML-DSA-65 signature (3309 bytes).
#[cfg(feature = "pq-dsa")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlDsa65Signature(pub [u8; ML_DSA_65_SIG_LEN]);

#[cfg(feature = "pq-dsa")]
fn check_ml_dsa_ctx(ctx: &[u8]) -> CoreResult<()> {
    if ctx.len() > ML_DSA_MAX_CTX_LEN {
        return Err(CoreError::PqcError(format!(
            "ML-DSA context length ({}) exceeds maximum of {ML_DSA_MAX_CTX_LEN} bytes",
            ctx.len()
        )));
    }
    Ok(())
}

/// Validates that all 3-bit packed `s1`/`s2` coefficients in an ML-DSA-87 expanded signing key
/// lie in `0..=4` (`2 * eta` for `eta = 2`), preventing panics inside `ExpandedSigningKey::from_expanded`.
#[cfg(feature = "pq-dsa")]
fn validate_mldsa87_sk_coeffs(sk_bytes: &[u8; ML_DSA_87_SK_LEN]) -> CoreResult<()> {
    // Layout: rho (32) || K (32) || tr (64) || s1 (7 * 96 = 672) || s2 (8 * 96 = 768) || t0 (3328)
    for chunk in sk_bytes[128..1568].as_chunks::<3>().0 {
        let bits = u32::from(chunk[0]) | (u32::from(chunk[1]) << 8) | (u32::from(chunk[2]) << 16);
        for j in 0..8 {
            if ((bits >> (3 * j)) & 0x07) > 4 {
                return Err(CoreError::PqcError(
                    "invalid ML-DSA-87 signing key coefficient encoding".into(),
                ));
            }
        }
    }
    Ok(())
}

/// Validates that all 4-bit packed `s1`/`s2` coefficients in an ML-DSA-65 expanded signing key
/// lie in `0..=8` (`2 * eta` for `eta = 4`), preventing panics inside `ExpandedSigningKey::from_expanded`.
#[cfg(feature = "pq-dsa")]
fn validate_mldsa65_sk_coeffs(sk_bytes: &[u8; ML_DSA_65_SK_LEN]) -> CoreResult<()> {
    // Layout: rho (32) || K (32) || tr (64) || s1 (5 * 128 = 640) || s2 (6 * 128 = 768) || t0 (2496)
    for &byte in &sk_bytes[128..1536] {
        if (byte & 0x0F) > 8 || (byte >> 4) > 8 {
            return Err(CoreError::PqcError(
                "invalid ML-DSA-65 signing key coefficient encoding".into(),
            ));
        }
    }
    Ok(())
}

#[cfg(feature = "pq-dsa")]
fn ml_dsa_keygen_into<P: ml_dsa::MlDsaParams>(
    rng: &mut (impl TryCryptoRng + ?Sized),
    vk_out: &mut [u8],
    sk_out: &mut [u8],
    alg_name: &str,
) -> CoreResult<()> {
    use ml_dsa::{Generate, SigningKey, VerifyingKey};

    let keypair = SigningKey::<P>::try_generate_from_rng(rng)
        .map_err(|e| CoreError::PqcError(format!("CSPRNG failed during {alg_name} keygen: {e}")))?;

    let vk_ref: &VerifyingKey<P> = keypair.as_ref();
    let vk_arr = vk_ref.encode();
    vk_out.copy_from_slice(vk_arr.as_slice());

    #[allow(deprecated)]
    let mut sk_arr = keypair.expanded_key().to_expanded();
    sk_out.copy_from_slice(sk_arr.as_slice());
    sk_arr.as_mut_slice().zeroize();

    Ok(())
}

#[cfg(feature = "pq-dsa")]
fn ml_dsa_sign_into<P: ml_dsa::MlDsaParams>(
    sk_bytes: &[u8],
    msg: &[u8],
    ctx: &[u8],
    rng: &mut (impl TryCryptoRng + ?Sized),
    sig_out: &mut [u8],
    alg_name: &str,
) -> CoreResult<()> {
    use ml_dsa::{ExpandedSigningKey, ExpandedSigningKeyBytes};

    check_ml_dsa_ctx(ctx)?;

    let mut sk_arr = ExpandedSigningKeyBytes::<P>::try_from(sk_bytes)
        .map_err(|_| CoreError::PqcError(format!("invalid {alg_name} signing key length")))?;
    #[allow(deprecated)]
    let parsed_sk = ExpandedSigningKey::<P>::from_expanded(&sk_arr);
    sk_arr.as_mut_slice().zeroize();

    let sig = parsed_sk
        .sign_randomized(msg, ctx, rng)
        .map_err(|_| CoreError::PqcError(format!("{alg_name} signing failed")))?;
    let sig_arr = sig.encode();
    sig_out.copy_from_slice(sig_arr.as_slice());

    Ok(())
}

#[cfg(feature = "pq-dsa")]
fn ml_dsa_verify_raw<P: ml_dsa::MlDsaParams>(
    vk_bytes: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig_bytes: &[u8],
    alg_name: &str,
) -> CoreResult<()> {
    use ml_dsa::{EncodedSignature, EncodedVerifyingKey, Signature, VerifyingKey};

    check_ml_dsa_ctx(ctx)?;

    let vk_arr = EncodedVerifyingKey::<P>::try_from(vk_bytes)
        .map_err(|_| CoreError::PqcError(format!("invalid {alg_name} verifying key length")))?;
    let parsed_vk = VerifyingKey::<P>::decode(&vk_arr);

    let sig_arr = EncodedSignature::<P>::try_from(sig_bytes)
        .map_err(|_| CoreError::PqcError(format!("invalid {alg_name} signature length")))?;
    let parsed_sig = Signature::<P>::decode(&sig_arr)
        .ok_or_else(|| CoreError::PqcError(format!("invalid {alg_name} signature encoding")))?;

    if parsed_vk.verify_with_context(msg, ctx, &parsed_sig) {
        Ok(())
    } else {
        Err(CoreError::PqcError(format!(
            "{alg_name} signature verification failed"
        )))
    }
}

/// Generates a fresh NIST FIPS 204 ML-DSA-87 keypair using `rng`.
#[cfg(feature = "pq-dsa")]
pub fn ml_dsa_87_keygen(
    rng: &mut (impl TryCryptoRng + ?Sized),
) -> CoreResult<(MlDsa87VerifyingKey, MlDsa87SigningKey)> {
    let mut vk = MlDsa87VerifyingKey([0u8; ML_DSA_87_VK_LEN]);
    let mut sk = MlDsa87SigningKey([0u8; ML_DSA_87_SK_LEN]);
    ml_dsa_keygen_into::<ml_dsa::MlDsa87>(rng, &mut vk.0, &mut sk.0, "ML-DSA-87")?;
    Ok((vk, sk))
}

/// Signs `msg` with `sk` under FIPS 204 domain context `ctx` (`<= 255` bytes) using hedged signing.
#[cfg(feature = "pq-dsa")]
pub fn ml_dsa_87_sign(
    sk: &MlDsa87SigningKey,
    msg: &[u8],
    ctx: &[u8],
    rng: &mut (impl TryCryptoRng + ?Sized),
) -> CoreResult<MlDsa87Signature> {
    check_ml_dsa_ctx(ctx)?;
    validate_mldsa87_sk_coeffs(&sk.0)?;
    let mut sig = MlDsa87Signature([0u8; ML_DSA_87_SIG_LEN]);
    ml_dsa_sign_into::<ml_dsa::MlDsa87>(&sk.0, msg, ctx, rng, &mut sig.0, "ML-DSA-87")?;
    Ok(sig)
}

/// Verifies `sig` over `msg` under FIPS 204 domain context `ctx` (`<= 255` bytes) with `vk`.
#[cfg(feature = "pq-dsa")]
pub fn ml_dsa_87_verify(
    vk: &MlDsa87VerifyingKey,
    msg: &[u8],
    ctx: &[u8],
    sig: &MlDsa87Signature,
) -> CoreResult<()> {
    ml_dsa_verify_raw::<ml_dsa::MlDsa87>(&vk.0, msg, ctx, &sig.0, "ML-DSA-87")
}

/// Generates a fresh NIST FIPS 204 ML-DSA-65 keypair using `rng`.
#[cfg(feature = "pq-dsa")]
pub fn ml_dsa_65_keygen(
    rng: &mut (impl TryCryptoRng + ?Sized),
) -> CoreResult<(MlDsa65VerifyingKey, MlDsa65SigningKey)> {
    let mut vk = MlDsa65VerifyingKey([0u8; ML_DSA_65_VK_LEN]);
    let mut sk = MlDsa65SigningKey([0u8; ML_DSA_65_SK_LEN]);
    ml_dsa_keygen_into::<ml_dsa::MlDsa65>(rng, &mut vk.0, &mut sk.0, "ML-DSA-65")?;
    Ok((vk, sk))
}

/// Signs `msg` with `sk` under FIPS 204 domain context `ctx` (`<= 255` bytes) using hedged signing.
#[cfg(feature = "pq-dsa")]
pub fn ml_dsa_65_sign(
    sk: &MlDsa65SigningKey,
    msg: &[u8],
    ctx: &[u8],
    rng: &mut (impl TryCryptoRng + ?Sized),
) -> CoreResult<MlDsa65Signature> {
    check_ml_dsa_ctx(ctx)?;
    validate_mldsa65_sk_coeffs(&sk.0)?;
    let mut sig = MlDsa65Signature([0u8; ML_DSA_65_SIG_LEN]);
    ml_dsa_sign_into::<ml_dsa::MlDsa65>(&sk.0, msg, ctx, rng, &mut sig.0, "ML-DSA-65")?;
    Ok(sig)
}

/// Verifies `sig` over `msg` under FIPS 204 domain context `ctx` (`<= 255` bytes) with `vk`.
#[cfg(feature = "pq-dsa")]
pub fn ml_dsa_65_verify(
    vk: &MlDsa65VerifyingKey,
    msg: &[u8],
    ctx: &[u8],
    sig: &MlDsa65Signature,
) -> CoreResult<()> {
    ml_dsa_verify_raw::<ml_dsa::MlDsa65>(&vk.0, msg, ctx, &sig.0, "ML-DSA-65")
}

/// Byte length of a canonical NIST FIPS 204 ML-DSA 32-byte signing key seed (`xi`).
#[cfg(feature = "pq-dsa")]
pub const ML_DSA_SEED_LEN: usize = 32;

/// Domain-separation context for 128-bit ML-DSA verifying-key fingerprints.
#[cfg(feature = "pq-dsa")]
const CTX_MLDSA_VK_FINGERPRINT: &str = "pentimento.v1.mldsa.vk-fingerprint";

/// Supported NIST FIPS 204 ML-DSA parameter sets for provenance signing.
#[cfg(feature = "pq-dsa")]
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SigningAlgorithm {
    /// NIST FIPS 204 ML-DSA-87 (Category 5: seed = 32 B, vk = 2592 B, sig = 4627 B).
    MlDsa87 = 0x02,
    /// NIST FIPS 204 ML-DSA-65 (Category 3: seed = 32 B, vk = 1952 B, sig = 3309 B).
    MlDsa65 = 0x03,
}

#[cfg(feature = "pq-dsa")]
impl SigningAlgorithm {
    /// Parses a 1-byte wire algorithm identifier (`0x02` = ML-DSA-87, `0x03` = ML-DSA-65).
    #[must_use]
    pub const fn from_wire_id(id: u8) -> Option<Self> {
        match id {
            0x02 => Some(Self::MlDsa87),
            0x03 => Some(Self::MlDsa65),
            _ => None,
        }
    }

    /// Returns the canonical 1-byte wire algorithm identifier.
    #[must_use]
    pub const fn wire_id(self) -> u8 {
        self as u8
    }

    /// Encoded byte length of a verifying (public) key for this algorithm.
    #[must_use]
    pub const fn verifying_key_len(self) -> usize {
        match self {
            Self::MlDsa87 => ML_DSA_87_VK_LEN,
            Self::MlDsa65 => ML_DSA_65_VK_LEN,
        }
    }

    /// Encoded byte length of a signature for this algorithm.
    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa87 => ML_DSA_87_SIG_LEN,
            Self::MlDsa65 => ML_DSA_65_SIG_LEN,
        }
    }

    /// Canonical human-readable algorithm name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa87 => "ML-DSA-87",
            Self::MlDsa65 => "ML-DSA-65",
        }
    }
}

/// Algorithm-tagged NIST FIPS 204 ML-DSA verifying (public) key.
#[cfg(feature = "pq-dsa")]
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SigningPublicKey {
    /// NIST FIPS 204 ML-DSA-87 verifying key (2592 bytes).
    MlDsa87(MlDsa87VerifyingKey),
    /// NIST FIPS 204 ML-DSA-65 verifying key (1952 bytes).
    MlDsa65(MlDsa65VerifyingKey),
}

#[cfg(feature = "pq-dsa")]
impl SigningPublicKey {
    /// Returns the ML-DSA parameter set of this verifying key.
    #[must_use]
    pub const fn algorithm(&self) -> SigningAlgorithm {
        match self {
            Self::MlDsa87(_) => SigningAlgorithm::MlDsa87,
            Self::MlDsa65(_) => SigningAlgorithm::MlDsa65,
        }
    }

    /// Borrows the canonical FIPS 204 verifying key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::MlDsa87(vk) => &vk.0,
            Self::MlDsa65(vk) => &vk.0,
        }
    }

    /// Computes the 128-bit BLAKE3 fingerprint
    /// `BLAKE3::derive_key("pentimento.v1.mldsa.vk-fingerprint", &[alg as u8, vk_bytes...])[..16]`.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; FINGERPRINT_LEN] {
        let mut hasher = blake3::Hasher::new_derive_key(CTX_MLDSA_VK_FINGERPRINT);
        hasher.update(&[self.algorithm().wire_id()]);
        hasher.update(self.as_bytes());
        let full = hasher.finalize();
        let mut fp = [0u8; FINGERPRINT_LEN];
        fp.copy_from_slice(&full.as_bytes()[..FINGERPRINT_LEN]);
        fp
    }

    /// Parses and validates canonical FIPS 204 verifying key bytes for `alg`.
    pub fn from_bytes(alg: SigningAlgorithm, bytes: &[u8]) -> CoreResult<Self> {
        use ml_dsa::{EncodedVerifyingKey, VerifyingKey};

        match alg {
            SigningAlgorithm::MlDsa87 => {
                let vk_arr =
                    EncodedVerifyingKey::<ml_dsa::MlDsa87>::try_from(bytes).map_err(|_| {
                        CoreError::PqcError(format!(
                            "invalid ML-DSA-87 verifying key length: expected {ML_DSA_87_VK_LEN}, got {}",
                            bytes.len()
                        ))
                    })?;
                let _ = VerifyingKey::<ml_dsa::MlDsa87>::decode(&vk_arr);
                let mut raw = [0u8; ML_DSA_87_VK_LEN];
                raw.copy_from_slice(bytes);
                Ok(Self::MlDsa87(MlDsa87VerifyingKey(raw)))
            }
            SigningAlgorithm::MlDsa65 => {
                let vk_arr =
                    EncodedVerifyingKey::<ml_dsa::MlDsa65>::try_from(bytes).map_err(|_| {
                        CoreError::PqcError(format!(
                            "invalid ML-DSA-65 verifying key length: expected {ML_DSA_65_VK_LEN}, got {}",
                            bytes.len()
                        ))
                    })?;
                let _ = VerifyingKey::<ml_dsa::MlDsa65>::decode(&vk_arr);
                let mut raw = [0u8; ML_DSA_65_VK_LEN];
                raw.copy_from_slice(bytes);
                Ok(Self::MlDsa65(MlDsa65VerifyingKey(raw)))
            }
        }
    }

    /// Verifies `sig` over `msg` under FIPS 204 domain context `ctx` (`<= 255` bytes).
    pub fn verify(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> CoreResult<()> {
        match self {
            Self::MlDsa87(vk) => {
                ml_dsa_verify_raw::<ml_dsa::MlDsa87>(&vk.0, msg, ctx, sig, "ML-DSA-87")
            }
            Self::MlDsa65(vk) => {
                ml_dsa_verify_raw::<ml_dsa::MlDsa65>(&vk.0, msg, ctx, sig, "ML-DSA-65")
            }
        }
    }
}

#[cfg(feature = "pq-dsa")]
fn derive_vk_from_seed<P: ml_dsa::MlDsaParams>(seed: &[u8; ML_DSA_SEED_LEN], out: &mut [u8]) {
    use ml_dsa::{SigningKey, VerifyingKey};

    let mut ml_seed = ml_dsa::Seed::from(*seed);
    let keypair = SigningKey::<P>::from_seed(&ml_seed);
    ml_seed.as_mut_slice().zeroize();

    let vk_ref: &VerifyingKey<P> = keypair.as_ref();
    let vk_arr = vk_ref.encode();
    out.copy_from_slice(vk_arr.as_slice());
}

#[cfg(feature = "pq-dsa")]
fn sign_from_seed<P: ml_dsa::MlDsaParams>(
    seed: &[u8; ML_DSA_SEED_LEN],
    msg: &[u8],
    ctx: &[u8],
    rng: &mut (impl TryCryptoRng + ?Sized),
    alg_name: &str,
) -> CoreResult<Vec<u8>> {
    use ml_dsa::SigningKey;

    check_ml_dsa_ctx(ctx)?;

    let mut ml_seed = ml_dsa::Seed::from(*seed);
    let keypair = SigningKey::<P>::from_seed(&ml_seed);
    ml_seed.as_mut_slice().zeroize();

    let sig = keypair
        .expanded_key()
        .sign_randomized(msg, ctx, rng)
        .map_err(|_| CoreError::PqcError(format!("{alg_name} signing failed")))?;
    Ok(sig.encode().as_slice().to_vec())
}

/// Seed-backed NIST FIPS 204 ML-DSA signing (secret) key.
///
/// Stores the canonical 32-byte FIPS 204 seed (`xi`) alongside its derived verifying key.
/// Secret seed bytes are zeroized on drop and redacted in [`fmt::Debug`] output.
#[cfg(feature = "pq-dsa")]
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SigningSecretKey {
    #[zeroize(skip)]
    alg: SigningAlgorithm,
    seed: [u8; ML_DSA_SEED_LEN],
    #[zeroize(skip)]
    vk: SigningPublicKey,
}

#[cfg(feature = "pq-dsa")]
impl SigningSecretKey {
    /// Generates a fresh seed-backed ML-DSA signing key using `rng`.
    pub fn generate(
        alg: SigningAlgorithm,
        rng: &mut (impl TryCryptoRng + ?Sized),
    ) -> CoreResult<Self> {
        let mut seed = Zeroizing::new([0u8; ML_DSA_SEED_LEN]);
        rng.try_fill_bytes(&mut *seed).map_err(|e| {
            CoreError::PqcError(format!("CSPRNG failed during {} keygen: {e}", alg.name()))
        })?;
        Ok(Self::from_seed(alg, *seed))
    }

    /// Deterministically constructs an ML-DSA signing keypair from a canonical 32-byte FIPS 204 seed.
    #[must_use]
    pub fn from_seed(alg: SigningAlgorithm, seed: [u8; ML_DSA_SEED_LEN]) -> Self {
        let vk = match alg {
            SigningAlgorithm::MlDsa87 => {
                let mut raw = [0u8; ML_DSA_87_VK_LEN];
                derive_vk_from_seed::<ml_dsa::MlDsa87>(&seed, &mut raw);
                SigningPublicKey::MlDsa87(MlDsa87VerifyingKey(raw))
            }
            SigningAlgorithm::MlDsa65 => {
                let mut raw = [0u8; ML_DSA_65_VK_LEN];
                derive_vk_from_seed::<ml_dsa::MlDsa65>(&seed, &mut raw);
                SigningPublicKey::MlDsa65(MlDsa65VerifyingKey(raw))
            }
        };
        Self { alg, seed, vk }
    }

    /// Borrows the canonical 32-byte FIPS 204 seed.
    #[must_use]
    pub fn seed_bytes(&self) -> &[u8; ML_DSA_SEED_LEN] {
        &self.seed
    }

    /// Returns the ML-DSA parameter set of this signing key.
    #[must_use]
    pub const fn algorithm(&self) -> SigningAlgorithm {
        self.alg
    }

    /// Returns the derived verifying (public) key corresponding to this signing key.
    #[must_use]
    pub fn public_key(&self) -> SigningPublicKey {
        self.vk.clone()
    }

    /// Signs `msg` under FIPS 204 domain context `ctx` (`<= 255` bytes) using hedged signing.
    pub fn sign(
        &self,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut (impl TryCryptoRng + ?Sized),
    ) -> CoreResult<Vec<u8>> {
        match self.alg {
            SigningAlgorithm::MlDsa87 => {
                sign_from_seed::<ml_dsa::MlDsa87>(&self.seed, msg, ctx, rng, "ML-DSA-87")
            }
            SigningAlgorithm::MlDsa65 => {
                sign_from_seed::<ml_dsa::MlDsa65>(&self.seed, msg, ctx, rng, "ML-DSA-65")
            }
        }
    }
}

#[cfg(feature = "pq-dsa")]
impl fmt::Debug for SigningSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningSecretKey")
            .field("algorithm", &self.alg)
            .field("seed", &"[REDACTED]")
            .finish()
    }
}

#[cfg(all(test, any(feature = "pq-kem", feature = "pq-dsa")))]
mod tests {
    use core::convert::Infallible;
    use core::fmt;

    use rand_core::{TryCryptoRng, TryRng};

    use super::*;
    use crate::CoreError;

    /// Deterministic BLAKE3-XOF-backed CSPRNG stub for reproducible unit tests only.
    struct DeterministicTestRng {
        xof: blake3::OutputReader,
    }

    impl DeterministicTestRng {
        fn new(seed: &[u8]) -> Self {
            Self {
                xof: blake3::Hasher::new().update(seed).finalize_xof(),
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

    fn assert_debug_redacted<T: fmt::Debug>(val: &T, secret_bytes: &[u8]) {
        let rendered = format!("{val:?}");
        assert!(
            rendered.contains("REDACTED"),
            "Debug output must contain REDACTED, got: {rendered}"
        );

        let mut hex_lower = String::with_capacity(secret_bytes.len().min(32) * 2);
        for &b in secret_bytes.iter().take(32) {
            use core::fmt::Write;
            let _ = write!(&mut hex_lower, "{b:02x}");
        }
        let hex_upper = hex_lower.to_uppercase();
        assert!(!rendered.contains(&hex_lower[..8]));
        assert!(!rendered.contains(&hex_upper[..8]));

        let dec_prefix = format!(
            "{}, {}, {}",
            secret_bytes[0], secret_bytes[1], secret_bytes[2]
        );
        assert!(!rendered.contains(&dec_prefix));
    }

    #[cfg(feature = "pq-kem")]
    #[test]
    fn test_ml_kem_1024_roundtrip() {
        let mut rng = DeterministicTestRng::new(b"pentimento-ml-kem-1024-roundtrip");
        let (ek, dk) = ml_kem_1024_keygen(&mut rng).expect("ML-KEM-1024 keygen should succeed");
        assert_eq!(ek.0.len(), 1568);
        assert_eq!(dk.as_bytes().len(), 3168);

        let (ct, ss_enc) =
            ml_kem_1024_encapsulate(&ek, &mut rng).expect("ML-KEM-1024 encapsulate should succeed");
        assert_eq!(ct.0.len(), 1568);
        assert_eq!(ss_enc.as_bytes().len(), 32);

        let ss_dec = ml_kem_1024_decapsulate(&dk, &ct).expect("ML-KEM-1024 decapsulate");
        assert_eq!(ss_enc.as_bytes(), ss_dec.as_bytes());

        // Round-trip decapsulation key bytes via from_bytes / as_bytes.
        let dk_reloaded = MlKem1024DecapsulationKey::from_bytes(*dk.as_bytes());
        let ss_reloaded =
            ml_kem_1024_decapsulate(&dk_reloaded, &ct).expect("reloaded dk decapsulate");
        assert_eq!(ss_enc.as_bytes(), ss_reloaded.as_bytes());

        // Tampered ciphertext must trigger FIPS 203 implicit rejection (distinct shared secret).
        let mut tampered_ct = ct.clone();
        tampered_ct.0[0] ^= 0x01;
        let ss_tampered =
            ml_kem_1024_decapsulate(&dk, &tampered_ct).expect("implicit rejection returns Ok");
        assert_ne!(ss_tampered.as_bytes(), ss_enc.as_bytes());

        // Non-canonical encapsulation key (coefficients >= q = 3329) must be rejected.
        let invalid_ek = MlKem1024EncapsulationKey([0xFF; 1568]);
        assert!(matches!(
            ml_kem_1024_encapsulate(&invalid_ek, &mut rng),
            Err(CoreError::PqcError(_))
        ));

        // Corrupted decapsulation key (invalid H(ek) hash) must be rejected.
        let mut bad_dk_bytes = *dk.as_bytes();
        bad_dk_bytes[3168 - 64] ^= 0xFF;
        let bad_dk = MlKem1024DecapsulationKey::from_bytes(bad_dk_bytes);
        assert!(matches!(
            ml_kem_1024_decapsulate(&bad_dk, &ct),
            Err(CoreError::PqcError(_))
        ));

        // Failing RNG must propagate CoreError::PqcError.
        let mut failing_rng = FailingTestRng;
        assert!(matches!(
            ml_kem_1024_keygen(&mut failing_rng),
            Err(CoreError::PqcError(_))
        ));
        assert!(matches!(
            ml_kem_1024_encapsulate(&ek, &mut failing_rng),
            Err(CoreError::PqcError(_))
        ));
    }

    #[cfg(feature = "pq-dsa")]
    #[test]
    fn test_ml_dsa_87_and_65_sign_verify() {
        let mut rng = DeterministicTestRng::new(b"pentimento-ml-dsa-sign-verify");
        let msg = b"pentimento post-quantum provenance payload";
        let ctx = b"pentimento.v1";
        let max_ctx = [0x5Au8; 255];
        let oversized_ctx = [0x5Au8; 256];

        // --- ML-DSA-87 ---
        let (vk87, sk87) = ml_dsa_87_keygen(&mut rng).expect("ML-DSA-87 keygen");
        assert_eq!(vk87.0.len(), 2592);
        assert_eq!(sk87.as_bytes().len(), 4896);

        let sk87_reloaded = MlDsa87SigningKey::from_bytes(*sk87.as_bytes());
        let sig87_a = ml_dsa_87_sign(&sk87_reloaded, msg, ctx, &mut rng).expect("ML-DSA-87 sign A");
        let sig87_b = ml_dsa_87_sign(&sk87_reloaded, msg, ctx, &mut rng).expect("ML-DSA-87 sign B");
        assert_eq!(sig87_a.0.len(), 4627);
        // Hedged signing uses fresh randomness on each call.
        assert_ne!(sig87_a, sig87_b);

        ml_dsa_87_verify(&vk87, msg, ctx, &sig87_a).expect("ML-DSA-87 verify A");
        ml_dsa_87_verify(&vk87, msg, ctx, &sig87_b).expect("ML-DSA-87 verify B");

        // Empty and 255-byte contexts are valid per FIPS 204.
        let sig87_empty_ctx =
            ml_dsa_87_sign(&sk87, msg, b"", &mut rng).expect("ML-DSA-87 empty ctx sign");
        ml_dsa_87_verify(&vk87, msg, b"", &sig87_empty_ctx).expect("ML-DSA-87 empty ctx verify");

        let sig87_max_ctx =
            ml_dsa_87_sign(&sk87, msg, &max_ctx, &mut rng).expect("ML-DSA-87 255-byte ctx sign");
        ml_dsa_87_verify(&vk87, msg, &max_ctx, &sig87_max_ctx)
            .expect("ML-DSA-87 255-byte ctx verify");

        // Tampered message fails.
        let mut tampered_msg = msg.to_vec();
        tampered_msg[0] ^= 0x01;
        assert!(matches!(
            ml_dsa_87_verify(&vk87, &tampered_msg, ctx, &sig87_a),
            Err(CoreError::PqcError(_))
        ));

        // Wrong context fails.
        assert!(matches!(
            ml_dsa_87_verify(&vk87, msg, b"pentimento.v2", &sig87_a),
            Err(CoreError::PqcError(_))
        ));

        // Tampered signature and malformed signature encoding fail.
        let mut tampered_sig87 = sig87_a.clone();
        tampered_sig87.0[0] ^= 0x80;
        assert!(matches!(
            ml_dsa_87_verify(&vk87, msg, ctx, &tampered_sig87),
            Err(CoreError::PqcError(_))
        ));
        assert!(matches!(
            ml_dsa_87_verify(&vk87, msg, ctx, &MlDsa87Signature([0xFF; 4627])),
            Err(CoreError::PqcError(_))
        ));

        // Wrong verifying key fails.
        let (other_vk87, _) = ml_dsa_87_keygen(&mut rng).expect("second ML-DSA-87 keygen");
        assert!(matches!(
            ml_dsa_87_verify(&other_vk87, msg, ctx, &sig87_a),
            Err(CoreError::PqcError(_))
        ));

        // Context length 256 rejected on both sign and verify.
        assert!(matches!(
            ml_dsa_87_sign(&sk87, msg, &oversized_ctx, &mut rng),
            Err(CoreError::PqcError(_))
        ));
        assert!(matches!(
            ml_dsa_87_verify(&vk87, msg, &oversized_ctx, &sig87_a),
            Err(CoreError::PqcError(_))
        ));

        // Malformed expanded signing key rejected without panicking.
        let bad_sk87 = MlDsa87SigningKey::from_bytes([0xFF; 4896]);
        assert!(matches!(
            ml_dsa_87_sign(&bad_sk87, msg, ctx, &mut rng),
            Err(CoreError::PqcError(_))
        ));

        // --- ML-DSA-65 ---
        let (vk65, sk65) = ml_dsa_65_keygen(&mut rng).expect("ML-DSA-65 keygen");
        assert_eq!(vk65.0.len(), 1952);
        assert_eq!(sk65.as_bytes().len(), 4032);

        let sk65_reloaded = MlDsa65SigningKey::from_bytes(*sk65.as_bytes());
        let sig65_a = ml_dsa_65_sign(&sk65_reloaded, msg, ctx, &mut rng).expect("ML-DSA-65 sign A");
        let sig65_b = ml_dsa_65_sign(&sk65_reloaded, msg, ctx, &mut rng).expect("ML-DSA-65 sign B");
        assert_eq!(sig65_a.0.len(), 3309);
        assert_ne!(sig65_a, sig65_b);

        ml_dsa_65_verify(&vk65, msg, ctx, &sig65_a).expect("ML-DSA-65 verify A");
        ml_dsa_65_verify(&vk65, msg, ctx, &sig65_b).expect("ML-DSA-65 verify B");

        let sig65_max_ctx =
            ml_dsa_65_sign(&sk65, msg, &max_ctx, &mut rng).expect("ML-DSA-65 255-byte ctx sign");
        ml_dsa_65_verify(&vk65, msg, &max_ctx, &sig65_max_ctx)
            .expect("ML-DSA-65 255-byte ctx verify");

        // Tampered message fails.
        assert!(matches!(
            ml_dsa_65_verify(&vk65, &tampered_msg, ctx, &sig65_a),
            Err(CoreError::PqcError(_))
        ));

        // Wrong context fails.
        assert!(matches!(
            ml_dsa_65_verify(&vk65, msg, b"wrong-ctx", &sig65_a),
            Err(CoreError::PqcError(_))
        ));

        // Tampered signature and malformed signature encoding fail.
        let mut tampered_sig65 = sig65_a.clone();
        tampered_sig65.0[0] ^= 0x80;
        assert!(matches!(
            ml_dsa_65_verify(&vk65, msg, ctx, &tampered_sig65),
            Err(CoreError::PqcError(_))
        ));
        assert!(matches!(
            ml_dsa_65_verify(&vk65, msg, ctx, &MlDsa65Signature([0xFF; 3309])),
            Err(CoreError::PqcError(_))
        ));

        // Wrong verifying key fails.
        let (other_vk65, _) = ml_dsa_65_keygen(&mut rng).expect("second ML-DSA-65 keygen");
        assert!(matches!(
            ml_dsa_65_verify(&other_vk65, msg, ctx, &sig65_a),
            Err(CoreError::PqcError(_))
        ));

        // Context length 256 rejected on both sign and verify.
        assert!(matches!(
            ml_dsa_65_sign(&sk65, msg, &oversized_ctx, &mut rng),
            Err(CoreError::PqcError(_))
        ));
        assert!(matches!(
            ml_dsa_65_verify(&vk65, msg, &oversized_ctx, &sig65_a),
            Err(CoreError::PqcError(_))
        ));

        // Malformed expanded signing key rejected without panicking.
        let bad_sk65 = MlDsa65SigningKey::from_bytes([0xFF; 4032]);
        assert!(matches!(
            ml_dsa_65_sign(&bad_sk65, msg, ctx, &mut rng),
            Err(CoreError::PqcError(_))
        ));

        // Failing RNG must propagate CoreError::PqcError.
        let mut failing_rng = FailingTestRng;
        assert!(matches!(
            ml_dsa_87_keygen(&mut failing_rng),
            Err(CoreError::PqcError(_))
        ));
        assert!(matches!(
            ml_dsa_87_sign(&sk87, msg, ctx, &mut failing_rng),
            Err(CoreError::PqcError(_))
        ));
        assert!(matches!(
            ml_dsa_65_keygen(&mut failing_rng),
            Err(CoreError::PqcError(_))
        ));
        assert!(matches!(
            ml_dsa_65_sign(&sk65, msg, ctx, &mut failing_rng),
            Err(CoreError::PqcError(_))
        ));
    }

    #[test]
    fn test_pqc_secret_debug_redacted() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        let mut rng = DeterministicTestRng::new(b"pentimento-pqc-debug-redacted");

        #[cfg(feature = "pq-kem")]
        {
            assert_zeroize_on_drop::<MlKem1024DecapsulationKey>();
            assert_zeroize_on_drop::<MlKemSharedSecret>();

            let (ek, dk) = ml_kem_1024_keygen(&mut rng).expect("ML-KEM-1024 keygen");
            let (_ct, ss) = ml_kem_1024_encapsulate(&ek, &mut rng).expect("ML-KEM-1024 encaps");

            assert_debug_redacted(&dk, dk.as_bytes());
            assert_debug_redacted(&ss, ss.as_bytes());
        }

        #[cfg(feature = "pq-dsa")]
        {
            assert_zeroize_on_drop::<MlDsa87SigningKey>();
            assert_zeroize_on_drop::<MlDsa65SigningKey>();

            let (_vk87, sk87) = ml_dsa_87_keygen(&mut rng).expect("ML-DSA-87 keygen");
            let (_vk65, sk65) = ml_dsa_65_keygen(&mut rng).expect("ML-DSA-65 keygen");

            assert_debug_redacted(&sk87, sk87.as_bytes());
            assert_debug_redacted(&sk65, sk65.as_bytes());
        }
    }

    #[cfg(feature = "pq-kem")]
    struct StuckAllFfRng {
        calls: usize,
    }

    #[cfg(feature = "pq-kem")]
    impl TryRng for StuckAllFfRng {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            self.calls += 1;
            Ok(u32::MAX)
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            self.calls += 1;
            Ok(u64::MAX)
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            self.calls += 1;
            dst.fill(0xFF);
            Ok(())
        }
    }

    #[cfg(feature = "pq-kem")]
    impl TryCryptoRng for StuckAllFfRng {}

    #[cfg(feature = "pq-kem")]
    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn test_kemeleon_compress_preimages_exhaustive() {
        let mut s11: Vec<Vec<u16>> = vec![Vec::new(); 2048];
        let mut s5: Vec<Vec<u16>> = vec![Vec::new(); 32];

        for x in 0u16..3329 {
            let u = compress_d(x, 11);
            assert!(u < 2048);
            s11[usize::from(u)].push(x);

            let v = compress_d(x, 5);
            assert!(v < 32);
            s5[usize::from(v)].push(x);
        }

        // Exact S_11 bucket counts: 767 size-1 + 1281 size-2 = 3329, matching const S11_TABLE.
        let mut size1 = 0usize;
        let mut size2 = 0usize;
        for (u, bucket) in s11.iter().enumerate() {
            match bucket.len() {
                1 => size1 += 1,
                2 => size2 += 1,
                other => panic!("unexpected S_11 bucket size {other} for u={u}"),
            }
            assert_eq!(usize::from(S11_TABLE[u].len), bucket.len());
            assert_eq!(&S11_TABLE[u].vals[..bucket.len()], bucket.as_slice());
            for &x in bucket {
                assert_eq!(compress_d(x, 11), u as u16);
            }
        }
        assert_eq!(size1, 767);
        assert_eq!(size2, 1281);
        assert_eq!(size1 + 2 * size2, 3329);

        // Exact S_5 bucket counts: 1 size-105 (v=0) + 31 size-104 (v=1..31) = 3329, matching S5_TABLE.
        let mut size105 = 0usize;
        let mut size104 = 0usize;
        for (v, bucket) in s5.iter().enumerate() {
            match bucket.len() {
                105 => {
                    assert_eq!(v, 0);
                    size105 += 1;
                }
                104 => {
                    assert!(v >= 1);
                    size104 += 1;
                }
                other => panic!("unexpected S_5 bucket size {other} for v={v}"),
            }
            assert_eq!(usize::from(S5_TABLE[v].len), bucket.len());
            assert_eq!(&S5_TABLE[v].vals[..bucket.len()], bucket.as_slice());
            for &x in bucket {
                assert_eq!(compress_d(x, 5), v as u16);
            }
        }
        assert_eq!(size105, 1);
        assert_eq!(size104, 31);
        assert_eq!(size105 * 105 + size104 * 104, 3329);

        // Verify FIPS 203 LSB-first bit order on explicit vectors.
        let mut u_vec = [0u16; 1024];
        u_vec[0] = 0x5A3; // low 8 bits = 0xA3, top 3 bits = 0b101
        u_vec[1] = 0x001; // bit 0 placed at bit 11 -> byte 1 bit 3 = 0x08
        let mut u_vec_bytes = [0u8; 1408];
        byte_encode_11(&u_vec, &mut u_vec_bytes);
        assert_eq!(u_vec_bytes[0], 0xA3);
        assert_eq!(u_vec_bytes[1], 0x05 | 0x08);
        assert_eq!(byte_decode_11(&u_vec_bytes), u_vec);

        let mut v_vec = [0u16; 256];
        v_vec[0] = 0x15; // bits 0..5 = 0b10101
        v_vec[1] = 0x03; // bits 5..10 = 0b00011 -> byte 0 top 3 bits = 0b011 (0x60), byte 1 low 2 bits = 0
        let mut v_vec_bytes = [0u8; 160];
        byte_encode_5(&v_vec, &mut v_vec_bytes);
        assert_eq!(v_vec_bytes[0], 0x15 | (0x03 << 5));
        assert_eq!(v_vec_bytes[1], 0x00);
        assert_eq!(byte_decode_5(&v_vec_bytes), v_vec);

        // Exact ByteEncode_11 / ByteDecode_11 roundtrip across all 2048 values.
        for half in 0..2 {
            let mut u = [0u16; 1024];
            for (i, slot) in u.iter_mut().enumerate() {
                *slot = (half * 1024 + i) as u16;
            }
            let mut encoded = [0u8; 1408];
            byte_encode_11(&u, &mut encoded);
            let decoded = byte_decode_11(&encoded);
            assert_eq!(decoded, u);
        }

        // Exact ByteEncode_5 / ByteDecode_5 roundtrip across all 32 values.
        let mut v = [0u16; 256];
        for (i, slot) in v.iter_mut().enumerate() {
            *slot = (i % 32) as u16;
        }
        let mut encoded_v = [0u8; 160];
        byte_encode_5(&v, &mut encoded_v);
        let decoded_v = byte_decode_5(&encoded_v);
        assert_eq!(decoded_v, v);
    }

    #[cfg(feature = "pq-kem")]
    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn test_kemeleon_uniform_encapsulate_decode_roundtrip_and_uniformity() {
        let mut rng = DeterministicTestRng::new(b"pentimento-kemeleon-uniform-roundtrip");
        let (ek, dk) = ml_kem_1024_keygen(&mut rng).expect("ML-KEM-1024 keygen");

        // encapsulation_key() must extract the exact ek and reject corrupted dk.
        assert_eq!(dk.encapsulation_key().expect("encapsulation_key"), ek);
        let mut bad_dk_bytes = *dk.as_bytes();
        bad_dk_bytes[3168 - 64] ^= 0xFF;
        let bad_dk = MlKem1024DecapsulationKey::from_bytes(bad_dk_bytes);
        assert!(matches!(
            bad_dk.encapsulation_key(),
            Err(CoreError::PqcError(_))
        ));

        // ek_fingerprint and format_fingerprint checks.
        let fp = ek_fingerprint(&ek);
        let expected_full = blake3::derive_key("pentimento.v2.kem.pk-fingerprint", &ek.0);
        assert_eq!(fp, expected_full[..16]);
        let formatted = format_fingerprint(&fp);
        let parts: Vec<&str> = formatted.split('-').collect();
        assert_eq!(parts.len(), 8);
        for part in &parts {
            assert_eq!(part.len(), 4);
            assert!(part
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase()));
        }
        assert_eq!(
            format_fingerprint(&[
                0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18, 0x9A, 0x0B, 0x1C, 0x2D, 0x3E, 0x4F,
                0x50, 0x61
            ]),
            "A1B2-C3D4-E5F6-0718-9A0B-1C2D-3E4F-5061"
        );

        // Boundary inputs (0 and 2^14976 - 1) decode cleanly without overflow.
        assert_eq!(
            ml_kem_1024_decode_uniform(&[0x00; KEMELEON_CT_LEN]),
            MlKem1024Ciphertext([0x00; ML_KEM_1024_CT_LEN])
        );
        let max_decoded = ml_kem_1024_decode_uniform(&[0xFF; KEMELEON_CT_LEN]);
        assert_eq!(max_decoded.0.len(), ML_KEM_1024_CT_LEN);

        // Round-trip 20 encapsulations.
        for _ in 0..20 {
            let (k_ct, ct, ss_enc) =
                ml_kem_1024_encapsulate_uniform(&ek, &mut rng).expect("uniform encapsulate");
            assert_eq!(k_ct.len(), KEMELEON_CT_LEN);
            assert_eq!(ml_kem_1024_decode_uniform(&k_ct), ct);
            let ss_dec = ml_kem_1024_decapsulate(&dk, &ct).expect("decapsulate");
            assert_eq!(ss_dec.as_bytes(), ss_enc.as_bytes());
        }

        // Invalid ek rejected.
        let invalid_ek = MlKem1024EncapsulationKey([0xFF; ML_KEM_1024_EK_LEN]);
        assert!(matches!(
            ml_kem_1024_encapsulate_uniform(&invalid_ek, &mut rng),
            Err(CoreError::PqcError(_))
        ));

        // Failing RNG returns CoreError::PqcError.
        let mut failing_rng = FailingTestRng;
        assert!(matches!(
            ml_kem_1024_encapsulate_uniform(&ek, &mut failing_rng),
            Err(CoreError::PqcError(_))
        ));

        // Stuck-all-0xFF RNG exceeding 256 attempts returns CoreError::PqcError.
        let mut hit_retry_limit = false;
        for _ in 0..16 {
            let (candidate_ek, _) = ml_kem_1024_keygen(&mut rng).expect("keygen");
            let mut stuck_rng = StuckAllFfRng { calls: 0 };
            if let Err(CoreError::PqcError(msg)) =
                ml_kem_1024_encapsulate_uniform(&candidate_ek, &mut stuck_rng)
            {
                assert!(
                    stuck_rng.calls >= MAX_KEMELEON_ATTEMPTS,
                    "stuck RNG must exhaust MAX_KEMELEON_ATTEMPTS, calls={}",
                    stuck_rng.calls
                );
                assert!(msg.contains("retry limit"), "unexpected error: {msg}");
                hit_retry_limit = true;
                break;
            }
        }
        assert!(
            hit_retry_limit,
            "expected at least one key to trigger MAX_KEMELEON_ATTEMPTS with stuck 0xFF RNG"
        );

        // Statistical check over 32 Kemeleon outputs vs 32 raw ML-KEM-1024 ciphertexts.
        let mut is_size2 = [false; 2048];
        let mut counts_s11 = [0u8; 2048];
        for x in 0u16..3329 {
            counts_s11[usize::from(compress_d(x, 11))] += 1;
        }
        for u in 0..2048 {
            is_size2[u] = counts_s11[u] == 2;
        }

        let mut raw_size2_hits = 0usize;
        let mut kem_size2_hits = 0usize;
        let mut byte_hist = [0usize; 256];
        let samples = 32usize;
        for _ in 0..samples {
            let (k_ct, ct, _ss) =
                ml_kem_1024_encapsulate_uniform(&ek, &mut rng).expect("uniform encapsulate");
            for &b in &k_ct {
                byte_hist[usize::from(b)] += 1;
            }
            let raw_u = byte_decode_11(ct.0[..1408].try_into().expect("1408 bytes"));
            let kem_u = byte_decode_11(k_ct[..1408].try_into().expect("1408 bytes"));
            raw_size2_hits += raw_u.iter().filter(|&&u| is_size2[usize::from(u)]).count();
            kem_size2_hits += kem_u.iter().filter(|&&u| is_size2[usize::from(u)]).count();
        }

        // Byte-level chi-square over 32 * 1872 = 59,904 bytes (df = 255, mean = 255, sigma = 22.58).
        let total_bytes = (samples * KEMELEON_CT_LEN) as f64;
        let expected_per_byte = total_bytes / 256.0;
        let chi2: f64 = byte_hist
            .iter()
            .map(|&c| {
                let d = c as f64 - expected_per_byte;
                (d * d) / expected_per_byte
            })
            .sum();
        let chi2_sigma = (2.0 * 255.0_f64).sqrt();
        assert!(
            (chi2 - 255.0).abs() <= 5.0 * chi2_sigma,
            "Kemeleon byte chi-square out of ±5σ uniform bounds: chi2={chi2}"
        );

        // 11-bit preimage LLR check: raw ct triggers LLR >> 20, Kemeleon is within ±5σ of uniform.
        let n = (samples * 1024) as f64;
        let p0 = 1281.0 / 2048.0;
        let p1 = 2562.0 / 3329.0;

        let g_test_llr = |hits: usize| -> f64 {
            let k = hits as f64;
            let e1 = n * p0;
            let e0 = n * (1.0 - p0);
            2.0 * (k * (k / e1).ln() + (n - k) * ((n - k) / e0).ln())
        };
        let binary_llr = |hits: usize| -> f64 {
            let k = hits as f64;
            k * (p1 / p0).ln() + (n - k) * ((1.0 - p1) / (1.0 - p0)).ln()
        };

        let raw_g = g_test_llr(raw_size2_hits);
        let kem_g = g_test_llr(kem_size2_hits);
        assert!(
            raw_g > 1000.0,
            "raw ct G-test LLR should be >> 20, got {raw_g}"
        );
        assert!(
            binary_llr(raw_size2_hits) > 20.0,
            "raw ct binary LLR should be >> 20, got {}",
            binary_llr(raw_size2_hits)
        );
        assert!(
            kem_g < 25.0,
            "Kemeleon G-test LLR should be near 0 (within ±5σ), got {kem_g}"
        );
        let sigma_hits = (n * p0 * (1.0 - p0)).sqrt();
        let kem_z = (kem_size2_hits as f64 - n * p0) / sigma_hits;
        assert!(
            kem_z.abs() <= 5.0,
            "Kemeleon 11-bit preimage z-score out of ±5σ uniform bounds: z={kem_z}"
        );
    }
}
