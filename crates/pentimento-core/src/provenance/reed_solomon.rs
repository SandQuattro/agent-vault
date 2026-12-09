//! Pure-Rust `GF(2^8)` (`0x11D`) Reed–Solomon `RS(32, 18)`, CRC-16/CCITT-FALSE, and codeword whitening.
//!
//! Polynomial coefficient ordering is frozen highest-degree first (`codeword[0]` is `x^{31}`)
//! with FCR = 0 (`g(x) = ∏_{i=0}^{13} (x - α^i)`), so Forney error magnitudes use the
//! explicit FCR = 0 formula `e_j = X_j · Ω(X_j⁻¹) / Λ'(X_j⁻¹)`.

use std::sync::OnceLock;

/// Primitive polynomial for `GF(2^8)`: `x^8 + x^4 + x^3 + x^2 + 1`.
const GF_PRIM_POLY: u16 = 0x11D;

/// Number of RS parity bytes (`2t = 14`, error correction capability `t = 7`).
const RS_PARITY_LEN: usize = 14;

/// Maximum number of arbitrary byte errors correctable by `RS(32, 18)`.
const RS_MAX_ERRORS: usize = RS_PARITY_LEN / 2;

/// Domain-separation context for deriving the 32-byte Track B whitening mask.
const CTX_WHITEN_MASK: &str = "pentimento.v1.wm.whiten";

const fn build_gf_tables() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0usize;
    while i < 255 {
        exp[i] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x >= 256 {
            x ^= GF_PRIM_POLY;
        }
        i += 1;
    }
    while i < 512 {
        exp[i] = exp[i - 255];
        i += 1;
    }
    (exp, log)
}

const GF_TABLES: ([u8; 512], [u8; 256]) = build_gf_tables();
const GF_EXP: [u8; 512] = GF_TABLES.0;
const GF_LOG: [u8; 256] = GF_TABLES.1;

#[inline]
const fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        GF_EXP[GF_LOG[a as usize] as usize + GF_LOG[b as usize] as usize]
    }
}

#[inline]
const fn gf_div(a: u8, b: u8) -> Option<u8> {
    if b == 0 {
        return None;
    }
    if a == 0 {
        return Some(0);
    }
    Some(GF_EXP[GF_LOG[a as usize] as usize + 255 - GF_LOG[b as usize] as usize])
}

/// Build the generator polynomial `g(x) = ∏_{i=0}^{13} (x + α^i)` in highest-degree-first order.
const fn build_rs_generator() -> [u8; RS_PARITY_LEN + 1] {
    let mut g = [0u8; RS_PARITY_LEN + 1];
    g[0] = 1;
    let mut deg = 0usize;
    while deg < RS_PARITY_LEN {
        let root = GF_EXP[deg];
        let mut next = [0u8; RS_PARITY_LEN + 1];
        next[0] = g[0];
        let mut k = 1usize;
        while k <= deg {
            next[k] = g[k] ^ gf_mul(g[k - 1], root);
            k += 1;
        }
        next[deg + 1] = gf_mul(g[deg], root);
        g = next;
        deg += 1;
    }
    g
}

const RS_GEN: [u8; RS_PARITY_LEN + 1] = build_rs_generator();

fn whiten_mask() -> &'static [u8; 32] {
    static MASK: OnceLock<[u8; 32]> = OnceLock::new();
    MASK.get_or_init(|| blake3::derive_key(CTX_WHITEN_MASK, b"rs-32-18"))
}

/// Compute CRC-16/CCITT-FALSE (polynomial `0x1021`, init `0xFFFF`, no reflection, final XOR `0x0000`).
#[must_use]
pub fn crc16_ccitt(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in data {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Systematic `RS(32, 18)` encoder over `GF(2^8)` (`0x11D`, FCR = 0, `codeword[0]` = `x^{31}`).
#[must_use]
pub fn rs_encode_32_18(data: &[u8; 18]) -> [u8; 32] {
    let mut cw = [0u8; 32];
    cw[..18].copy_from_slice(data);

    let mut rem = [0u8; RS_PARITY_LEN];
    for &b in data {
        let factor = b ^ rem[0];
        for k in 0..(RS_PARITY_LEN - 1) {
            rem[k] = rem[k + 1] ^ gf_mul(RS_GEN[k + 1], factor);
        }
        rem[RS_PARITY_LEN - 1] = gf_mul(RS_GEN[RS_PARITY_LEN], factor);
    }

    cw[18..32].copy_from_slice(&rem);
    cw
}

fn compute_syndromes(codeword: &[u8; 32]) -> [u8; RS_PARITY_LEN] {
    let mut syndromes = [0u8; RS_PARITY_LEN];
    for (i, slot) in syndromes.iter_mut().enumerate() {
        let alpha_i = GF_EXP[i];
        let mut s = 0u8;
        for &byte in codeword {
            s = gf_mul(s, alpha_i) ^ byte;
        }
        *slot = s;
    }
    syndromes
}

/// Decode a 32-byte `RS(32, 18)` codeword, correcting up to `7` arbitrary byte errors.
///
/// Returns `Ok((data_18, errors_corrected))` when decoding and post-correction syndrome
/// verification succeed, or `Err(())` when uncorrectable.
#[allow(clippy::result_unit_err)]
pub fn rs_decode_32_18(codeword: &[u8; 32]) -> Result<([u8; 18], u8), ()> {
    let syndromes = compute_syndromes(codeword);
    if syndromes.iter().all(|&s| s == 0) {
        let mut data = [0u8; 18];
        data.copy_from_slice(&codeword[..18]);
        return Ok((data, 0));
    }

    // Berlekamp–Massey for error locator polynomial Λ(x) = 1 + c[1]x + ... + c[l]x^l.
    let mut c = [0u8; RS_PARITY_LEN + 1];
    let mut b = [0u8; RS_PARITY_LEN + 1];
    c[0] = 1;
    b[0] = 1;
    let mut l: usize = 0;
    let mut m: usize = 1;
    let mut bb: u8 = 1;

    for n in 0..RS_PARITY_LEN {
        let mut d = syndromes[n];
        for i in 1..=l {
            d ^= gf_mul(c[i], syndromes[n - i]);
        }
        if d == 0 {
            m += 1;
        } else {
            let t = c;
            let coef = gf_div(d, bb).ok_or(())?;
            for i in 0..=(RS_PARITY_LEN - m) {
                if b[i] != 0 {
                    c[i + m] ^= gf_mul(coef, b[i]);
                }
            }
            if 2 * l <= n {
                l = n + 1 - l;
                b = t;
                bb = d;
                m = 1;
            } else {
                m += 1;
            }
        }
    }

    if l == 0 || l > RS_MAX_ERRORS || c[l] == 0 {
        return Err(());
    }

    // Chien search over X_j^{-1} = α^{-(31 - j)} = α^{224 + j} for j in 0..32.
    let mut err_positions = [0usize; RS_MAX_ERRORS];
    let mut err_count = 0usize;
    for j in 0..32usize {
        let x_inv = GF_EXP[224 + j];
        let mut val = c[0];
        let mut x_pow = x_inv;
        for &coeff in &c[1..=l] {
            val ^= gf_mul(coeff, x_pow);
            x_pow = gf_mul(x_pow, x_inv);
        }
        if val == 0 {
            if err_count >= l {
                return Err(());
            }
            err_positions[err_count] = j;
            err_count += 1;
        }
    }

    if err_count != l {
        return Err(());
    }

    // Error evaluator polynomial Ω(x) = S(x) · Λ(x) mod x^{14}.
    let mut omega = [0u8; RS_PARITY_LEN];
    for (i, slot) in omega.iter_mut().enumerate() {
        let mut acc = 0u8;
        let max_k = l.min(i);
        for k in 0..=max_k {
            acc ^= gf_mul(c[k], syndromes[i - k]);
        }
        *slot = acc;
    }

    // FCR = 0 Forney: e_j = X_j · Ω(X_j⁻¹) / Λ'(X_j⁻¹), where X_j = α^{31 - j}.
    let mut corrected = *codeword;
    for &j in &err_positions[..err_count] {
        let x_j = GF_EXP[31 - j];
        let x_inv = GF_EXP[224 + j];

        let mut omega_val = 0u8;
        let mut x_pow = 1u8;
        for &w in &omega {
            omega_val ^= gf_mul(w, x_pow);
            x_pow = gf_mul(x_pow, x_inv);
        }

        // Formal derivative Λ'(x) in GF(2^8): odd terms c[1] + c[3]x^2 + c[5]x^4 + ...
        let x_inv_sq = gf_mul(x_inv, x_inv);
        let mut lambda_prime = 0u8;
        let mut even_pow = 1u8;
        let mut k = 1usize;
        while k <= l {
            lambda_prime ^= gf_mul(c[k], even_pow);
            even_pow = gf_mul(even_pow, x_inv_sq);
            k += 2;
        }

        let frac = gf_div(omega_val, lambda_prime).ok_or(())?;
        let e_j = gf_mul(x_j, frac);
        corrected[j] ^= e_j;
    }

    // Re-verify all 14 syndromes are zero to guard against decoder miscorrection.
    if compute_syndromes(&corrected).iter().any(|&s| s != 0) {
        return Err(());
    }

    let mut data = [0u8; 18];
    data.copy_from_slice(&corrected[..18]);
    Ok((data, err_count as u8))
}

/// XOR a 32-byte RS codeword with the deterministic Track B whitening mask
/// (`BLAKE3::derive_key("pentimento.v1.wm.whiten", b"rs-32-18")`).
#[must_use]
pub fn whiten_codeword(codeword: &[u8; 32]) -> [u8; 32] {
    let mask = whiten_mask();
    let mut out = *codeword;
    for (b, &m) in out.iter_mut().zip(mask.iter()) {
        *b ^= m;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stego::scatter::ChaCha20WordStream;

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn test_rs_32_18_golden_single_random_and_overflow() {
        // Standard CRC-16/CCITT-FALSE check vector.
        assert_eq!(crc16_ccitt(b"123456789"), 0x29B1);

        // Pinned golden RS(32, 18) codeword with codeword[0] = x^31 and FCR = 0 over GF(2^8) 0x11D.
        let msg: [u8; 18] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D,
            0x0E, 0x0F, 0x10, 0x11,
        ];
        let expected_cw: [u8; 32] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D,
            0x0E, 0x0F, 0x10, 0x11, 0x38, 0xCC, 0x93, 0x74, 0x90, 0x6B, 0xB4, 0x92, 0x54, 0xEA,
            0x87, 0x40, 0xF1, 0x47,
        ];
        let cw = rs_encode_32_18(&msg);
        assert_eq!(cw, expected_cw);
        assert_eq!(rs_decode_32_18(&cw), Ok((msg, 0)));

        // Whitening is a non-trivial involution.
        let whitened = whiten_codeword(&cw);
        assert_ne!(whitened, cw);
        assert_eq!(whiten_codeword(&whitened), cw);

        // Exhaustive all 32 * 255 single-byte errors decode cleanly with errors == 1.
        for pos in 0..32 {
            for err_val in 1u8..=255 {
                let mut corrupted = cw;
                corrupted[pos] ^= err_val;
                assert_eq!(
                    rs_decode_32_18(&corrupted),
                    Ok((msg, 1)),
                    "single-byte error failed at pos={pos}, val={err_val:#x}"
                );
            }
        }

        // 100 seeded random error patterns per weight 2..=7 decode cleanly (proving FCR=0 Forney).
        let mut rng = ChaCha20WordStream::new(&[0x42; 32]);
        for weight in 2usize..=7 {
            for trial in 0..100 {
                let mut corrupted = cw;
                let mut used = [false; 32];
                let mut placed = 0;
                while placed < weight {
                    let pos = (rng.next_u32() as usize) % 32;
                    if !used[pos] {
                        used[pos] = true;
                        let mag = ((rng.next_u32() % 255) + 1) as u8;
                        corrupted[pos] ^= mag;
                        placed += 1;
                    }
                }
                assert_eq!(
                    rs_decode_32_18(&corrupted),
                    Ok((msg, weight as u8)),
                    "random error decode failed for weight={weight}, trial={trial}"
                );
            }
        }

        // 8-byte errors must return Err(()) (or never misdecode with matching CRC-16).
        let mut payload_with_crc = [0u8; 18];
        payload_with_crc[..16].copy_from_slice(&msg[..16]);
        let crc = crc16_ccitt(&payload_with_crc[..16]);
        payload_with_crc[16..18].copy_from_slice(&crc.to_be_bytes());
        let cw_crc = rs_encode_32_18(&payload_with_crc);

        let mut rejected_count = 0usize;
        for trial in 0..200 {
            let mut corrupted = cw_crc;
            let mut used = [false; 32];
            let mut placed = 0;
            while placed < 8 {
                let pos = (rng.next_u32() as usize) % 32;
                if !used[pos] {
                    used[pos] = true;
                    let mag = ((rng.next_u32() % 255) + 1) as u8;
                    corrupted[pos] ^= mag;
                    placed += 1;
                }
            }
            match rs_decode_32_18(&corrupted) {
                Err(()) => rejected_count += 1,
                Ok((decoded, _)) => {
                    let dec_crc = u16::from_be_bytes([decoded[16], decoded[17]]);
                    assert!(
                        decoded == payload_with_crc || crc16_ccitt(&decoded[..16]) != dec_crc,
                        "8-byte error trial {trial} silently misdecoded with matching CRC-16!"
                    );
                }
            }
        }
        assert_eq!(
            rejected_count, 200,
            "all 200 8-byte error trials should fail RS decoding"
        );
    }
}
