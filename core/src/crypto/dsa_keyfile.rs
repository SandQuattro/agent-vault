//! Armored NIST FIPS 204 ML-DSA-87 / ML-DSA-65 public (`.ppk`) and seed-backed
//! password-encrypted secret (`.psk`) keyfile codecs (`pq-dsa`).
//!
//! Wire formats (Stage 4 Spec §4.2):
//! - Public signing key (`PNVK`, `6 + vk_len` bytes):
//!   `magic("PNVK") || version(1) || alg(0x02 | 0x03) || vk(2592 | 1952)`
//!   wrapped in `-----BEGIN PENTIMENTO SIGNING PUBLIC KEY-----` / `-----END PENTIMENTO SIGNING PUBLIC KEY-----`.
//! - Encrypted secret signing key (`PNDK`, 111 bytes):
//!   `magic("PNDK") || version(1) || alg(0x02 | 0x03) || kdf_id(1) || fingerprint(16) || salt(16) || nonce(24) || ciphertext(48)`
//!   where `ciphertext = XChaCha20-Poly1305(k_keyfile, nonce, AAD = bytes[0..63], plaintext = seed[32])`
//!   wrapped in `-----BEGIN PENTIMENTO ENCRYPTED SIGNING KEY-----` / `-----END PENTIMENTO ENCRYPTED SIGNING KEY-----`.

#![cfg(feature = "pq-dsa")]

use rand_core::TryCryptoRng;
use zeroize::Zeroizing;

use crate::crypto::armor::{
    decode_armored, encode_armored, kdf_id_from_profile, kdf_profile_from_id,
};
use crate::crypto::pqc::{
    SigningAlgorithm, SigningPublicKey, SigningSecretKey, FINGERPRINT_LEN, ML_DSA_SEED_LEN,
};
use crate::crypto::symmetric::{decrypt_aead, derive_master_key, encrypt_aead, KdfProfile};
use crate::{CoreError, CoreResult};

/// Maximum permitted byte length of an armored ML-DSA public or secret keyfile (`16 KiB`).
pub const MAX_ARMORED_DSA_KEY_BYTES: usize = 16_384;

const BEGIN_SIGNING_PUBLIC_KEY: &str = "-----BEGIN PENTIMENTO SIGNING PUBLIC KEY-----";
const END_SIGNING_PUBLIC_KEY: &str = "-----END PENTIMENTO SIGNING PUBLIC KEY-----";

const BEGIN_SIGNING_SECRET_KEY: &str = "-----BEGIN PENTIMENTO ENCRYPTED SIGNING KEY-----";
const END_SIGNING_SECRET_KEY: &str = "-----END PENTIMENTO ENCRYPTED SIGNING KEY-----";

const PUBLIC_KEY_MAGIC: [u8; 4] = *b"PNVK";
const SECRET_KEY_MAGIC: [u8; 4] = *b"PNDK";

const KEYFILE_VERSION: u8 = 1;

const PUBLIC_KEY_HEADER_LEN: usize = 6;
const SECRET_KEY_HEADER_LEN: usize = 63;
const SECRET_KEY_AEAD_TAG_LEN: usize = 16;
const SECRET_KEY_CIPHERTEXT_LEN: usize = ML_DSA_SEED_LEN + SECRET_KEY_AEAD_TAG_LEN; // 48
const SECRET_KEY_BINARY_LEN: usize = SECRET_KEY_HEADER_LEN + SECRET_KEY_CIPHERTEXT_LEN; // 111

const CTX_DSA_KEYFILE_AEAD: &str = "pentimento.v1.dsa-keyfile.aead";

/// Non-secret metadata inspected from an armored encrypted ML-DSA signing secret keyfile header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigningSecretKeyInfo {
    /// Keyfile format version (`1`).
    pub version: u8,
    /// Signing algorithm (`MlDsa87` = `0x02` or `MlDsa65` = `0x03`).
    pub algorithm: SigningAlgorithm,
    /// Argon2id KDF profile used to protect the secret key seed.
    pub kdf_profile: KdfProfile,
    /// 128-bit BLAKE3 fingerprint of the corresponding verifying (public) key.
    pub fingerprint: [u8; FINGERPRINT_LEN],
}

struct ParsedSigningSecretHeader {
    info: SigningSecretKeyInfo,
    salt: [u8; 16],
    nonce: [u8; 24],
}

fn parse_signing_secret_header(bytes: &[u8]) -> CoreResult<ParsedSigningSecretHeader> {
    if bytes.len() != SECRET_KEY_BINARY_LEN {
        return Err(CoreError::InvalidKeyFile(format!(
            "unexpected signing secret keyfile binary length: expected {SECRET_KEY_BINARY_LEN}, got {}",
            bytes.len()
        )));
    }

    if bytes[0..4] != SECRET_KEY_MAGIC {
        return Err(CoreError::InvalidKeyFile(
            "invalid signing secret keyfile magic bytes".into(),
        ));
    }

    let version = bytes[4];
    if version != KEYFILE_VERSION {
        return Err(CoreError::InvalidKeyFile(format!(
            "unsupported signing secret keyfile version: {version}"
        )));
    }

    let algorithm = SigningAlgorithm::from_wire_id(bytes[5]).ok_or_else(|| {
        CoreError::InvalidKeyFile(format!(
            "unsupported signing secret keyfile algorithm: 0x{:02x}",
            bytes[5]
        ))
    })?;

    let kdf_profile = kdf_profile_from_id(bytes[6])?;

    let mut fingerprint = [0u8; FINGERPRINT_LEN];
    fingerprint.copy_from_slice(&bytes[7..23]);

    let mut salt = [0u8; 16];
    salt.copy_from_slice(&bytes[23..39]);

    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&bytes[39..63]);

    Ok(ParsedSigningSecretHeader {
        info: SigningSecretKeyInfo {
            version,
            algorithm,
            kdf_profile,
            fingerprint,
        },
        salt,
        nonce,
    })
}

/// Encodes an ML-DSA verifying (public) key into an ASCII-armored `PNVK` (`.ppk`) keyfile.
#[must_use]
pub fn encode_signing_public_key_armored(vk: &SigningPublicKey) -> String {
    let vk_bytes = vk.as_bytes();
    let mut raw = Vec::with_capacity(PUBLIC_KEY_HEADER_LEN + vk_bytes.len());
    raw.extend_from_slice(&PUBLIC_KEY_MAGIC);
    raw.push(KEYFILE_VERSION);
    raw.push(vk.algorithm().wire_id());
    raw.extend_from_slice(vk_bytes);
    encode_armored(BEGIN_SIGNING_PUBLIC_KEY, END_SIGNING_PUBLIC_KEY, &raw)
}

/// Decodes and validates an ASCII-armored `PNVK` (`.ppk`) ML-DSA public keyfile.
pub fn decode_signing_public_key_armored(armored: &str) -> CoreResult<SigningPublicKey> {
    let raw = decode_armored(
        armored,
        BEGIN_SIGNING_PUBLIC_KEY,
        END_SIGNING_PUBLIC_KEY,
        MAX_ARMORED_DSA_KEY_BYTES,
    )
    .map_err(CoreError::InvalidKeyFile)?;

    if raw.len() < PUBLIC_KEY_HEADER_LEN {
        return Err(CoreError::InvalidKeyFile(
            "signing public keyfile binary payload is truncated".into(),
        ));
    }

    if raw[0..4] != PUBLIC_KEY_MAGIC {
        return Err(CoreError::InvalidKeyFile(
            "invalid signing public keyfile magic bytes".into(),
        ));
    }

    let version = raw[4];
    if version != KEYFILE_VERSION {
        return Err(CoreError::InvalidKeyFile(format!(
            "unsupported signing public keyfile version: {version}"
        )));
    }

    let algorithm = SigningAlgorithm::from_wire_id(raw[5]).ok_or_else(|| {
        CoreError::InvalidKeyFile(format!(
            "unsupported signing public keyfile algorithm: 0x{:02x}",
            raw[5]
        ))
    })?;

    let expected_len = PUBLIC_KEY_HEADER_LEN + algorithm.verifying_key_len();
    if raw.len() != expected_len {
        return Err(CoreError::InvalidKeyFile(format!(
            "unexpected signing public keyfile binary length: expected {expected_len}, got {}",
            raw.len()
        )));
    }

    SigningPublicKey::from_bytes(algorithm, &raw[PUBLIC_KEY_HEADER_LEN..]).map_err(|_| {
        CoreError::InvalidKeyFile("signing public keyfile failed FIPS 204 validation".into())
    })
}

/// Encrypts and ASCII-armors a seed-backed ML-DSA signing secret key into a `PNDK` (`.psk`) keyfile.
///
/// Normative CSPRNG draw order: `salt (16 B)` then `nonce (24 B)`.
pub fn encode_signing_secret_key_armored(
    sk: &SigningSecretKey,
    password: &str,
    kdf: KdfProfile,
    rng: &mut (impl TryCryptoRng + ?Sized),
) -> CoreResult<Zeroizing<String>> {
    if password.is_empty() {
        return Err(CoreError::InvalidKeyFile(
            "signing secret keyfile password must not be empty".into(),
        ));
    }

    let fingerprint = sk.public_key().fingerprint();

    let mut salt = [0u8; 16];
    rng.try_fill_bytes(&mut salt).map_err(|e| {
        CoreError::CryptoError(format!("CSPRNG failed drawing signing keyfile salt: {e}"))
    })?;

    let mut nonce = [0u8; 24];
    rng.try_fill_bytes(&mut nonce).map_err(|e| {
        CoreError::CryptoError(format!("CSPRNG failed drawing signing keyfile nonce: {e}"))
    })?;

    let master = derive_master_key(password, &salt, kdf)?;
    let k_keyfile = Zeroizing::new(blake3::derive_key(CTX_DSA_KEYFILE_AEAD, &*master));

    let mut header = [0u8; SECRET_KEY_HEADER_LEN];
    header[0..4].copy_from_slice(&SECRET_KEY_MAGIC);
    header[4] = KEYFILE_VERSION;
    header[5] = sk.algorithm().wire_id();
    header[6] = kdf_id_from_profile(kdf);
    header[7..23].copy_from_slice(&fingerprint);
    header[23..39].copy_from_slice(&salt);
    header[39..63].copy_from_slice(&nonce);

    let ciphertext = encrypt_aead(&k_keyfile, &nonce, &header, sk.seed_bytes())?;
    debug_assert_eq!(ciphertext.len(), SECRET_KEY_CIPHERTEXT_LEN);

    let mut raw = Vec::with_capacity(SECRET_KEY_BINARY_LEN);
    raw.extend_from_slice(&header);
    raw.extend_from_slice(&ciphertext);
    debug_assert_eq!(raw.len(), SECRET_KEY_BINARY_LEN);

    Ok(Zeroizing::new(encode_armored(
        BEGIN_SIGNING_SECRET_KEY,
        END_SIGNING_SECRET_KEY,
        &raw,
    )))
}

/// Parses non-secret header metadata from an ASCII-armored `PNDK` (`.psk`) signing secret keyfile
/// without requiring a password or running Argon2id.
pub fn inspect_signing_secret_key_armored(armored: &str) -> CoreResult<SigningSecretKeyInfo> {
    let raw = decode_armored(
        armored,
        BEGIN_SIGNING_SECRET_KEY,
        END_SIGNING_SECRET_KEY,
        MAX_ARMORED_DSA_KEY_BYTES,
    )
    .map_err(CoreError::InvalidKeyFile)?;
    let header = parse_signing_secret_header(&raw)?;
    Ok(header.info)
}

/// Decrypts and validates an ASCII-armored `PNDK` (`.psk`) ML-DSA signing secret keyfile.
pub fn decode_signing_secret_key_armored(
    armored: &str,
    password: &str,
) -> CoreResult<SigningSecretKey> {
    if armored.len() > MAX_ARMORED_DSA_KEY_BYTES {
        return Err(CoreError::InvalidKeyFile(format!(
            "armored signing keyfile exceeds maximum size of {MAX_ARMORED_DSA_KEY_BYTES} bytes"
        )));
    }
    if password.is_empty() {
        return Err(CoreError::InvalidKeyFile(
            "signing secret keyfile password must not be empty".into(),
        ));
    }

    let raw = decode_armored(
        armored,
        BEGIN_SIGNING_SECRET_KEY,
        END_SIGNING_SECRET_KEY,
        MAX_ARMORED_DSA_KEY_BYTES,
    )
    .map_err(CoreError::InvalidKeyFile)?;
    let header = parse_signing_secret_header(&raw)?;

    let master = derive_master_key(password, &header.salt, header.info.kdf_profile)?;
    let k_keyfile = Zeroizing::new(blake3::derive_key(CTX_DSA_KEYFILE_AEAD, &*master));

    let aad = &raw[..SECRET_KEY_HEADER_LEN];
    let ciphertext = &raw[SECRET_KEY_HEADER_LEN..];
    let plaintext = decrypt_aead(&k_keyfile, &header.nonce, aad, ciphertext).map_err(|_| {
        CoreError::InvalidKeyFile(
            "failed to decrypt signing secret keyfile: wrong password or tampered data".into(),
        )
    })?;

    if plaintext.len() != ML_DSA_SEED_LEN {
        return Err(CoreError::InvalidKeyFile(
            "decrypted signing secret key seed has unexpected length".into(),
        ));
    }
    let mut seed = Zeroizing::new([0u8; ML_DSA_SEED_LEN]);
    seed.copy_from_slice(&plaintext);
    drop(plaintext);

    let sk = SigningSecretKey::from_seed(header.info.algorithm, *seed);
    if sk.public_key().fingerprint() != header.info.fingerprint {
        return Err(CoreError::InvalidKeyFile(
            "decrypted signing secret key fingerprint does not match keyfile header".into(),
        ));
    }

    Ok(sk)
}

#[cfg(test)]
mod tests {
    use core::convert::Infallible;
    use core::fmt;

    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use base64::Engine;
    use rand_core::{TryCryptoRng, TryRng};
    use zeroize::Zeroizing;

    use super::*;
    use crate::crypto::pqc::{
        format_fingerprint, SigningAlgorithm, SigningPublicKey, SigningSecretKey,
        ML_DSA_65_SIG_LEN, ML_DSA_65_VK_LEN, ML_DSA_87_SIG_LEN, ML_DSA_87_VK_LEN,
    };
    use crate::crypto::symmetric::{
        argon2_call_count, derive_master_key, encrypt_aead, reset_argon2_call_count, KdfProfile,
    };
    use crate::CoreError;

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

    fn wrap_pem(begin: &str, end: &str, raw: &[u8]) -> String {
        let b64 = BASE64_STANDARD.encode(raw);
        let mut out = String::new();
        out.push_str(begin);
        out.push('\n');
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(core::str::from_utf8(chunk).expect("ascii base64"));
            out.push('\n');
        }
        out.push_str(end);
        out.push('\n');
        out
    }

    fn unwrap_pem_raw(armored: &str, begin: &str, end: &str) -> Vec<u8> {
        let trimmed = armored.trim();
        let body = trimmed
            .strip_prefix(begin)
            .expect("begin marker")
            .strip_suffix(end)
            .expect("end marker");
        let compact: String = body.chars().filter(|&c| c != '\r' && c != '\n').collect();
        BASE64_STANDARD.decode(compact).expect("valid base64")
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn test_dsa_keyfile_roundtrip_mldsa87_and_mldsa65() {
        const BEGIN_PK: &str = "-----BEGIN PENTIMENTO SIGNING PUBLIC KEY-----";
        const END_PK: &str = "-----END PENTIMENTO SIGNING PUBLIC KEY-----";
        const BEGIN_SK: &str = "-----BEGIN PENTIMENTO ENCRYPTED SIGNING KEY-----";
        const END_SK: &str = "-----END PENTIMENTO ENCRYPTED SIGNING KEY-----";
        const PROV_CTX: &[u8] = b"pentimento.v1.provenance.sign";

        let mut rng = DeterministicTestRng::new(b"pentimento-dsa-keyfile-roundtrip");

        for (alg, expected_wire_id, expected_vk_len, expected_sig_len) in [
            (
                SigningAlgorithm::MlDsa87,
                0x02u8,
                ML_DSA_87_VK_LEN,
                ML_DSA_87_SIG_LEN,
            ),
            (
                SigningAlgorithm::MlDsa65,
                0x03u8,
                ML_DSA_65_VK_LEN,
                ML_DSA_65_SIG_LEN,
            ),
        ] {
            let sk = SigningSecretKey::generate(alg, &mut rng).expect("generate signing key");
            assert_eq!(sk.algorithm(), alg);
            let vk = sk.public_key();
            assert_eq!(vk.algorithm(), alg);
            assert_eq!(vk.as_bytes().len(), expected_vk_len);

            // Deterministic from_seed parity.
            let sk_from_seed = SigningSecretKey::from_seed(alg, *sk.seed_bytes());
            assert_eq!(sk_from_seed.public_key(), vk);
            assert_eq!(sk_from_seed.public_key().fingerprint(), vk.fingerprint());
            assert_eq!(sk_from_seed.seed_bytes(), sk.seed_bytes());

            // Verify BLAKE3 fingerprint derivation & uppercase formatting.
            let mut fp_hasher =
                blake3::Hasher::new_derive_key("pentimento.v1.mldsa.vk-fingerprint");
            fp_hasher.update(&[expected_wire_id]);
            fp_hasher.update(vk.as_bytes());
            let expected_fp = fp_hasher.finalize();
            let fp = vk.fingerprint();
            assert_eq!(fp, expected_fp.as_bytes()[..16]);
            let fp_str = format_fingerprint(&fp);
            assert_eq!(fp_str.len(), 39);
            assert!(fp_str.split('-').all(|g| g.len() == 4
                && g.chars()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase())));

            // Public key (.ppk) armor & exact wire layout.
            let ppk = encode_signing_public_key_armored(&vk);
            assert!(ppk.starts_with(&format!("{BEGIN_PK}\n")));
            assert!(ppk.ends_with(&format!("{END_PK}\n")));
            for line in ppk.lines().skip(1) {
                if line == END_PK {
                    break;
                }
                assert!(line.len() <= 64);
            }
            let raw_ppk = unwrap_pem_raw(&ppk, BEGIN_PK, END_PK);
            assert_eq!(raw_ppk.len(), 6 + expected_vk_len);
            assert_eq!(&raw_ppk[0..4], b"PNVK");
            assert_eq!(raw_ppk[4], 1);
            assert_eq!(raw_ppk[5], expected_wire_id);
            assert_eq!(&raw_ppk[6..], vk.as_bytes());

            let decoded_vk = decode_signing_public_key_armored(&ppk).expect("decode ppk");
            assert_eq!(decoded_vk, vk);

            // Secret key (.psk) armor, normative CSPRNG draw order (salt[16] -> nonce[24]), 111 bytes.
            let mut encode_rng = DeterministicTestRng::new(b"pentimento-dsa-psk-csprng-order");
            let mut check_rng = DeterministicTestRng::new(b"pentimento-dsa-psk-csprng-order");
            let mut expected_salt = [0u8; 16];
            let mut expected_nonce = [0u8; 24];
            check_rng.try_fill_bytes(&mut expected_salt).expect("salt");
            check_rng
                .try_fill_bytes(&mut expected_nonce)
                .expect("nonce");

            let psk = encode_signing_secret_key_armored(
                &sk,
                "caf\u{00E9}-signing-pass",
                KdfProfile::FastTest,
                &mut encode_rng,
            )
            .expect("encode psk");
            assert!(psk.starts_with(&format!("{BEGIN_SK}\n")));
            assert!(psk.ends_with(&format!("{END_SK}\n")));

            let raw_psk = unwrap_pem_raw(&psk, BEGIN_SK, END_SK);
            assert_eq!(raw_psk.len(), 111);
            assert_eq!(&raw_psk[0..4], b"PNDK");
            assert_eq!(raw_psk[4], 1);
            assert_eq!(raw_psk[5], expected_wire_id);
            assert_eq!(raw_psk[6], 0xFF);
            assert_eq!(&raw_psk[7..23], &fp);
            assert_eq!(&raw_psk[23..39], &expected_salt);
            assert_eq!(&raw_psk[39..63], &expected_nonce);

            // Passwordless inspection does not invoke Argon2id.
            reset_argon2_call_count();
            let info = inspect_signing_secret_key_armored(&psk).expect("inspect psk");
            assert_eq!(argon2_call_count(), 0);
            assert_eq!(
                info,
                SigningSecretKeyInfo {
                    version: 1,
                    algorithm: alg,
                    kdf_profile: KdfProfile::FastTest,
                    fingerprint: fp,
                }
            );

            // Decode with NFD equivalent password.
            let decoded_sk = decode_signing_secret_key_armored(&psk, "cafe\u{0301}-signing-pass")
                .expect("decode psk");
            assert_eq!(decoded_sk.algorithm(), alg);
            assert_eq!(decoded_sk.seed_bytes(), sk.seed_bytes());
            assert_eq!(decoded_sk.public_key(), vk);

            // Sign and verify with provenance context.
            let msg = b"pentimento stage4 provenance canonical claims";
            let sig = decoded_sk
                .sign(msg, PROV_CTX, &mut rng)
                .expect("sign provenance message");
            assert_eq!(sig.len(), expected_sig_len);
            decoded_vk
                .verify(msg, PROV_CTX, &sig)
                .expect("verify provenance signature");

            // Wrong context or tampered message fails.
            assert!(matches!(
                decoded_vk.verify(msg, b"wrong.ctx", &sig),
                Err(CoreError::PqcError(_))
            ));
            assert!(matches!(
                decoded_vk.verify(b"tampered", PROV_CTX, &sig),
                Err(CoreError::PqcError(_))
            ));
        }
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn test_dsa_keyfile_rejects_empty_password_tampered_fingerprint_and_wrong_password() {
        const BEGIN_SK: &str = "-----BEGIN PENTIMENTO ENCRYPTED SIGNING KEY-----";
        const END_SK: &str = "-----END PENTIMENTO ENCRYPTED SIGNING KEY-----";

        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<SigningSecretKey>();

        let mut rng = DeterministicTestRng::new(b"pentimento-dsa-keyfile-negative");
        let sk = SigningSecretKey::generate(SigningAlgorithm::MlDsa87, &mut rng).expect("keygen");
        let fp = sk.public_key().fingerprint();

        // Debug output must be redacted and never leak seed bytes.
        let debug_str = format!("{sk:?}");
        assert!(
            debug_str.contains("[REDACTED]"),
            "Debug output must contain [REDACTED], got: {debug_str}"
        );
        let seed = sk.seed_bytes();
        let hex_lower: String = seed.iter().take(8).map(|b| format!("{b:02x}")).collect();
        let hex_upper = hex_lower.to_uppercase();
        assert!(!debug_str.contains(&hex_lower[..8]));
        assert!(!debug_str.contains(&hex_upper[..8]));
        let dec_prefix = format!("{}, {}, {}", seed[0], seed[1], seed[2]);
        assert!(!debug_str.contains(&dec_prefix));

        let psk = encode_signing_secret_key_armored(
            &sk,
            "strong-passphrase",
            KdfProfile::FastTest,
            &mut rng,
        )
        .expect("encode psk");
        let raw_psk = unwrap_pem_raw(&psk, BEGIN_SK, END_SK);

        // Empty password rejected upfront BEFORE Argon2id on both encode and decode.
        reset_argon2_call_count();
        assert!(matches!(
            encode_signing_secret_key_armored(&sk, "", KdfProfile::FastTest, &mut rng),
            Err(CoreError::InvalidKeyFile(_))
        ));
        assert!(matches!(
            decode_signing_secret_key_armored(&psk, ""),
            Err(CoreError::InvalidKeyFile(_))
        ));
        assert_eq!(
            argon2_call_count(),
            0,
            "empty password must not invoke Argon2id"
        );

        // Wrong password rejected.
        assert!(matches!(
            decode_signing_secret_key_armored(&psk, "wrong-passphrase"),
            Err(CoreError::InvalidKeyFile(_))
        ));

        // Tampered header fingerprint rejected (AAD coverage).
        let mut tampered_fp = raw_psk.clone();
        tampered_fp[7] ^= 0x01;
        assert!(matches!(
            decode_signing_secret_key_armored(
                &wrap_pem(BEGIN_SK, END_SK, &tampered_fp),
                "strong-passphrase"
            ),
            Err(CoreError::InvalidKeyFile(_))
        ));

        // Tampered ciphertext rejected.
        let mut tampered_ct = raw_psk.clone();
        tampered_ct[63] ^= 0x80;
        assert!(matches!(
            decode_signing_secret_key_armored(
                &wrap_pem(BEGIN_SK, END_SK, &tampered_ct),
                "strong-passphrase"
            ),
            Err(CoreError::InvalidKeyFile(_))
        ));

        // Defense-in-depth: valid AEAD payload whose header fingerprint disagrees with decrypted seed is rejected.
        let salt = [0x33u8; 16];
        let nonce = [0x44u8; 24];
        let mut forged_header = [0u8; 63];
        forged_header[0..4].copy_from_slice(b"PNDK");
        forged_header[4] = 1;
        forged_header[5] = 0x02;
        forged_header[6] = 0xFF;
        let mut wrong_fp = fp;
        wrong_fp[0] ^= 0xFF;
        forged_header[7..23].copy_from_slice(&wrong_fp);
        forged_header[23..39].copy_from_slice(&salt);
        forged_header[39..63].copy_from_slice(&nonce);
        let ikm = derive_master_key("forged-pass", &salt, KdfProfile::FastTest).expect("ikm");
        let k_keyfile = Zeroizing::new(blake3::derive_key("pentimento.v1.dsa-keyfile.aead", &*ikm));
        let ct = encrypt_aead(&k_keyfile, &nonce, &forged_header, sk.seed_bytes()).expect("aead");
        let mut forged_raw = Vec::with_capacity(111);
        forged_raw.extend_from_slice(&forged_header);
        forged_raw.extend_from_slice(&ct);
        assert!(matches!(
            decode_signing_secret_key_armored(
                &wrap_pem(BEGIN_SK, END_SK, &forged_raw),
                "forged-pass"
            ),
            Err(CoreError::InvalidKeyFile(_))
        ));

        // Oversized input rejected upfront without invoking Argon2id.
        let oversized = format!(
            "{}{}",
            " ".repeat(MAX_ARMORED_DSA_KEY_BYTES + 1 - psk.len()),
            psk.as_str()
        );
        reset_argon2_call_count();
        assert!(matches!(
            inspect_signing_secret_key_armored(&oversized),
            Err(CoreError::InvalidKeyFile(_))
        ));
        assert!(matches!(
            decode_signing_secret_key_armored(&oversized, "strong-passphrase"),
            Err(CoreError::InvalidKeyFile(_))
        ));
        assert_eq!(argon2_call_count(), 0);

        // Failing RNG on encode propagates error.
        let mut failing_rng = FailingTestRng;
        assert!(encode_signing_secret_key_armored(
            &sk,
            "valid-pass",
            KdfProfile::FastTest,
            &mut failing_rng
        )
        .is_err());

        // SigningPublicKey::from_bytes rejects wrong lengths.
        assert!(matches!(
            SigningPublicKey::from_bytes(SigningAlgorithm::MlDsa87, &[0u8; 10]),
            Err(CoreError::PqcError(_))
        ));
    }
}
