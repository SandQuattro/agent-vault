//! Armored ML-KEM-1024 public and password-encrypted secret keyfile codecs (`pq-kem`).
//!
//! Wire formats (Spec §4.2.2):
//! - Public key (`PNPK`, 1574 bytes):
//!   `magic("PNPK") || version(1) || alg(0x01) || ek(1568)`
//!   wrapped in `-----BEGIN PENTIMENTO PUBLIC KEY-----` / `-----END PENTIMENTO PUBLIC KEY-----`.
//! - Encrypted secret key (`PNSK`, 3247 bytes):
//!   `magic("PNSK") || version(1) || alg(0x01) || kdf_id(1) || fingerprint(16) || salt(16) || nonce(24) || ciphertext(3184)`
//!   where `ciphertext = XChaCha20-Poly1305(k_keyfile, nonce, AAD = bytes[0..63], plaintext = dk[3168])`
//!   wrapped in `-----BEGIN PENTIMENTO ENCRYPTED SECRET KEY-----` / `-----END PENTIMENTO ENCRYPTED SECRET KEY-----`.

#![cfg(feature = "pq-kem")]

use rand_core::TryCryptoRng;
use zeroize::Zeroizing;

use crate::crypto::armor::{
    decode_armored, encode_armored, kdf_id_from_profile, kdf_profile_from_id,
};
use crate::crypto::pqc::{
    ek_fingerprint, validate_ml_kem_1024_ek, MlKem1024DecapsulationKey, MlKem1024EncapsulationKey,
    ML_KEM_1024_DK_LEN, ML_KEM_1024_EK_LEN, ML_KEM_FINGERPRINT_LEN,
};
use crate::crypto::symmetric::{decrypt_aead, derive_master_key, encrypt_aead, KdfProfile};
use crate::{CoreError, CoreResult};

/// Maximum permitted byte length of an armored public or secret keyfile (`16 KiB`).
pub const MAX_ARMORED_KEY_BYTES: usize = 16_384;

const BEGIN_PUBLIC_KEY: &str = "-----BEGIN PENTIMENTO PUBLIC KEY-----";
const END_PUBLIC_KEY: &str = "-----END PENTIMENTO PUBLIC KEY-----";

const BEGIN_SECRET_KEY: &str = "-----BEGIN PENTIMENTO ENCRYPTED SECRET KEY-----";
const END_SECRET_KEY: &str = "-----END PENTIMENTO ENCRYPTED SECRET KEY-----";

const PUBLIC_KEY_MAGIC: [u8; 4] = *b"PNPK";
const SECRET_KEY_MAGIC: [u8; 4] = *b"PNSK";

const KEYFILE_VERSION: u8 = 1;
const KEYFILE_ALG_ML_KEM_1024: u8 = 0x01;

const PUBLIC_KEY_HEADER_LEN: usize = 6;
const PUBLIC_KEY_BINARY_LEN: usize = PUBLIC_KEY_HEADER_LEN + ML_KEM_1024_EK_LEN; // 1574

const SECRET_KEY_HEADER_LEN: usize = 63;
const SECRET_KEY_AEAD_TAG_LEN: usize = 16;
const SECRET_KEY_CIPHERTEXT_LEN: usize = ML_KEM_1024_DK_LEN + SECRET_KEY_AEAD_TAG_LEN; // 3184
const SECRET_KEY_BINARY_LEN: usize = SECRET_KEY_HEADER_LEN + SECRET_KEY_CIPHERTEXT_LEN; // 3247

const CTX_KEYFILE_AEAD: &str = "pentimento.v2.keyfile.aead";

/// Non-secret metadata inspected from an armored encrypted secret keyfile header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecretKeyInfo {
    /// Keyfile format version (`1`).
    pub version: u8,
    /// Algorithm identifier (`0x01` = NIST FIPS 203 ML-KEM-1024).
    pub alg: u8,
    /// Argon2id KDF profile used to protect the secret key.
    pub kdf_profile: KdfProfile,
    /// 128-bit BLAKE3 fingerprint of the corresponding encapsulation (public) key.
    pub fingerprint: [u8; ML_KEM_FINGERPRINT_LEN],
}

fn armor_decode(armored: &str, begin: &str, end: &str) -> CoreResult<Vec<u8>> {
    decode_armored(armored, begin, end, MAX_ARMORED_KEY_BYTES).map_err(CoreError::InvalidKeyFile)
}

struct ParsedSecretHeader {
    info: SecretKeyInfo,
    salt: [u8; 16],
    nonce: [u8; 24],
}

fn parse_secret_key_header(bytes: &[u8]) -> CoreResult<ParsedSecretHeader> {
    if bytes.len() != SECRET_KEY_BINARY_LEN {
        return Err(CoreError::InvalidKeyFile(format!(
            "unexpected secret keyfile binary length: expected {SECRET_KEY_BINARY_LEN}, got {}",
            bytes.len()
        )));
    }

    if bytes[0..4] != SECRET_KEY_MAGIC {
        return Err(CoreError::InvalidKeyFile(
            "invalid secret keyfile magic bytes".into(),
        ));
    }

    let version = bytes[4];
    if version != KEYFILE_VERSION {
        return Err(CoreError::InvalidKeyFile(format!(
            "unsupported secret keyfile version: {version}"
        )));
    }

    let alg = bytes[5];
    if alg != KEYFILE_ALG_ML_KEM_1024 {
        return Err(CoreError::InvalidKeyFile(format!(
            "unsupported secret keyfile algorithm: 0x{alg:02x}"
        )));
    }

    let kdf_profile = kdf_profile_from_id(bytes[6])?;

    let mut fingerprint = [0u8; ML_KEM_FINGERPRINT_LEN];
    fingerprint.copy_from_slice(&bytes[7..23]);

    let mut salt = [0u8; 16];
    salt.copy_from_slice(&bytes[23..39]);

    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&bytes[39..63]);

    Ok(ParsedSecretHeader {
        info: SecretKeyInfo {
            version,
            alg,
            kdf_profile,
            fingerprint,
        },
        salt,
        nonce,
    })
}

/// Encodes an ML-KEM-1024 public (encapsulation) key into an ASCII-armored `PNPK` keyfile.
#[must_use]
pub fn encode_public_key_armored(ek: &MlKem1024EncapsulationKey) -> String {
    let mut raw = [0u8; PUBLIC_KEY_BINARY_LEN];
    raw[0..4].copy_from_slice(&PUBLIC_KEY_MAGIC);
    raw[4] = KEYFILE_VERSION;
    raw[5] = KEYFILE_ALG_ML_KEM_1024;
    raw[6..PUBLIC_KEY_BINARY_LEN].copy_from_slice(&ek.0);
    encode_armored(BEGIN_PUBLIC_KEY, END_PUBLIC_KEY, &raw)
}

/// Decodes and validates an ASCII-armored `PNPK` ML-KEM-1024 public keyfile.
pub fn decode_public_key_armored(armored: &str) -> CoreResult<MlKem1024EncapsulationKey> {
    let raw = armor_decode(armored, BEGIN_PUBLIC_KEY, END_PUBLIC_KEY)?;
    if raw.len() != PUBLIC_KEY_BINARY_LEN {
        return Err(CoreError::InvalidKeyFile(format!(
            "unexpected public keyfile binary length: expected {PUBLIC_KEY_BINARY_LEN}, got {}",
            raw.len()
        )));
    }

    if raw[0..4] != PUBLIC_KEY_MAGIC {
        return Err(CoreError::InvalidKeyFile(
            "invalid public keyfile magic bytes".into(),
        ));
    }

    let version = raw[4];
    if version != KEYFILE_VERSION {
        return Err(CoreError::InvalidKeyFile(format!(
            "unsupported public keyfile version: {version}"
        )));
    }

    let alg = raw[5];
    if alg != KEYFILE_ALG_ML_KEM_1024 {
        return Err(CoreError::InvalidKeyFile(format!(
            "unsupported public keyfile algorithm: 0x{alg:02x}"
        )));
    }

    let mut ek_bytes = [0u8; ML_KEM_1024_EK_LEN];
    ek_bytes.copy_from_slice(&raw[6..PUBLIC_KEY_BINARY_LEN]);
    let ek = MlKem1024EncapsulationKey(ek_bytes);

    validate_ml_kem_1024_ek(&ek).map_err(|_| {
        CoreError::InvalidKeyFile("public keyfile failed FIPS 203 modulus validation".into())
    })?;

    Ok(ek)
}

/// Encrypts and ASCII-armors an ML-KEM-1024 decapsulation (secret) key into a `PNSK` keyfile.
///
/// Normative CSPRNG draw order: `salt (16 B)` then `nonce (24 B)`.
pub fn encode_secret_key_armored(
    dk: &MlKem1024DecapsulationKey,
    password: &str,
    kdf: KdfProfile,
    rng: &mut (impl TryCryptoRng + ?Sized),
) -> CoreResult<Zeroizing<String>> {
    if password.is_empty() {
        return Err(CoreError::InvalidKeyFile(
            "secret keyfile password must not be empty".into(),
        ));
    }

    let ek = dk.encapsulation_key()?;
    let fingerprint = ek_fingerprint(&ek);

    let mut salt = [0u8; 16];
    rng.try_fill_bytes(&mut salt)
        .map_err(|e| CoreError::CryptoError(format!("CSPRNG failed drawing keyfile salt: {e}")))?;

    let mut nonce = [0u8; 24];
    rng.try_fill_bytes(&mut nonce)
        .map_err(|e| CoreError::CryptoError(format!("CSPRNG failed drawing keyfile nonce: {e}")))?;

    let ikm = derive_master_key(password, &salt, kdf)?;
    let k_keyfile = Zeroizing::new(blake3::derive_key(CTX_KEYFILE_AEAD, &*ikm));

    let mut header = [0u8; SECRET_KEY_HEADER_LEN];
    header[0..4].copy_from_slice(&SECRET_KEY_MAGIC);
    header[4] = KEYFILE_VERSION;
    header[5] = KEYFILE_ALG_ML_KEM_1024;
    header[6] = kdf_id_from_profile(kdf);
    header[7..23].copy_from_slice(&fingerprint);
    header[23..39].copy_from_slice(&salt);
    header[39..63].copy_from_slice(&nonce);

    let ciphertext = encrypt_aead(&k_keyfile, &nonce, &header, dk.as_bytes())?;
    debug_assert_eq!(ciphertext.len(), SECRET_KEY_CIPHERTEXT_LEN);

    let mut raw = Vec::with_capacity(SECRET_KEY_BINARY_LEN);
    raw.extend_from_slice(&header);
    raw.extend_from_slice(&ciphertext);
    debug_assert_eq!(raw.len(), SECRET_KEY_BINARY_LEN);

    Ok(Zeroizing::new(encode_armored(
        BEGIN_SECRET_KEY,
        END_SECRET_KEY,
        &raw,
    )))
}

/// Parses non-secret header metadata from an ASCII-armored `PNSK` secret keyfile without a password.
pub fn inspect_secret_key_armored(armored: &str) -> CoreResult<SecretKeyInfo> {
    let raw = armor_decode(armored, BEGIN_SECRET_KEY, END_SECRET_KEY)?;
    let header = parse_secret_key_header(&raw)?;
    Ok(header.info)
}

/// Decrypts and validates an ASCII-armored `PNSK` ML-KEM-1024 secret keyfile.
pub fn decode_secret_key_armored(
    armored: &str,
    password: &str,
) -> CoreResult<MlKem1024DecapsulationKey> {
    if armored.len() > MAX_ARMORED_KEY_BYTES {
        return Err(CoreError::InvalidKeyFile(format!(
            "armored keyfile exceeds maximum size of {MAX_ARMORED_KEY_BYTES} bytes"
        )));
    }
    if password.is_empty() {
        return Err(CoreError::InvalidKeyFile(
            "secret keyfile password must not be empty".into(),
        ));
    }

    let raw = armor_decode(armored, BEGIN_SECRET_KEY, END_SECRET_KEY)?;
    let header = parse_secret_key_header(&raw)?;

    let ikm = derive_master_key(password, &header.salt, header.info.kdf_profile)?;
    let k_keyfile = Zeroizing::new(blake3::derive_key(CTX_KEYFILE_AEAD, &*ikm));

    let aad = &raw[..SECRET_KEY_HEADER_LEN];
    let ciphertext = &raw[SECRET_KEY_HEADER_LEN..];
    let plaintext = decrypt_aead(&k_keyfile, &header.nonce, aad, ciphertext).map_err(|_| {
        CoreError::InvalidKeyFile(
            "failed to decrypt secret keyfile: wrong password or tampered data".into(),
        )
    })?;

    let dk = MlKem1024DecapsulationKey::try_from_slice(&plaintext).map_err(|_| {
        CoreError::InvalidKeyFile("decrypted secret key has unexpected length".into())
    })?;
    drop(plaintext);

    let ek = dk.encapsulation_key().map_err(|_| {
        CoreError::InvalidKeyFile("decrypted secret key failed FIPS 203 validation".into())
    })?;
    if ek_fingerprint(&ek) != header.info.fingerprint {
        return Err(CoreError::InvalidKeyFile(
            "decrypted secret key fingerprint does not match keyfile header".into(),
        ));
    }

    Ok(dk)
}

#[cfg(test)]
mod tests {
    use core::convert::Infallible;
    use core::fmt;

    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use base64::Engine;
    use rand_core::{TryCryptoRng, TryRng};

    use super::*;
    use crate::crypto::armor::kdf_profile_from_id_inner;
    use crate::crypto::pqc::{ek_fingerprint, ml_kem_1024_keygen, ML_KEM_1024_EK_LEN};
    use crate::crypto::symmetric::{argon2_call_count, reset_argon2_call_count};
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
    fn test_public_key_armor_roundtrip_and_validation() {
        const BEGIN_PK: &str = "-----BEGIN PENTIMENTO PUBLIC KEY-----";
        const END_PK: &str = "-----END PENTIMENTO PUBLIC KEY-----";

        let mut rng = DeterministicTestRng::new(b"pentimento-keyfile-public-test");
        let (ek, _dk) = ml_kem_1024_keygen(&mut rng).expect("keygen");

        let armored = encode_public_key_armored(&ek);
        assert!(armored.starts_with("-----BEGIN PENTIMENTO PUBLIC KEY-----\n"));
        assert!(armored.ends_with("-----END PENTIMENTO PUBLIC KEY-----\n"));
        for line in armored.lines().skip(1) {
            if line == END_PK {
                break;
            }
            assert!(
                line.len() <= 64,
                "base64 line exceeded 64 chars: {}",
                line.len()
            );
        }

        // Exact wire payload layout (1574 bytes).
        let raw = unwrap_pem_raw(&armored, BEGIN_PK, END_PK);
        assert_eq!(raw.len(), 1574);
        assert_eq!(&raw[0..4], b"PNPK");
        assert_eq!(raw[4], 1);
        assert_eq!(raw[5], 0x01);
        assert_eq!(&raw[6..1574], &ek.0);

        // Clean round-trip.
        assert_eq!(decode_public_key_armored(&armored).expect("decode"), ek);

        // CRLF line endings + leading/trailing whitespace outside markers accepted.
        let crlf_armored = format!("  \r\n{}\r\n\t ", armored.replace('\n', "\r\n"));
        assert_eq!(
            decode_public_key_armored(&crlf_armored).expect("decode CRLF"),
            ek
        );

        // Reject > 16 KiB input.
        let oversized = format!(
            "{}{}",
            " ".repeat(MAX_ARMORED_KEY_BYTES + 1 - armored.len()),
            armored
        );
        assert_eq!(oversized.len(), MAX_ARMORED_KEY_BYTES + 1);
        assert!(matches!(
            decode_public_key_armored(&oversized),
            Err(CoreError::InvalidKeyFile(_))
        ));

        // Reject trailing / leading garbage outside armor markers.
        assert!(matches!(
            decode_public_key_armored(&format!("{armored}trailing-junk")),
            Err(CoreError::InvalidKeyFile(_))
        ));
        assert!(matches!(
            decode_public_key_armored(&format!("leading-junk{armored}")),
            Err(CoreError::InvalidKeyFile(_))
        ));

        // Reject interior spaces inside Base64 body.
        let with_space = armored.replacen('\n', "\n ", 2);
        assert!(matches!(
            decode_public_key_armored(&with_space),
            Err(CoreError::InvalidKeyFile(_))
        ));

        // Reject wrong magic / version / alg.
        let mut bad_magic = raw.clone();
        bad_magic[0] = b'X';
        assert!(matches!(
            decode_public_key_armored(&wrap_pem(BEGIN_PK, END_PK, &bad_magic)),
            Err(CoreError::InvalidKeyFile(_))
        ));

        let mut bad_ver = raw.clone();
        bad_ver[4] = 2;
        assert!(matches!(
            decode_public_key_armored(&wrap_pem(BEGIN_PK, END_PK, &bad_ver)),
            Err(CoreError::InvalidKeyFile(_))
        ));

        let mut bad_alg = raw.clone();
        bad_alg[5] = 0x02;
        assert!(matches!(
            decode_public_key_armored(&wrap_pem(BEGIN_PK, END_PK, &bad_alg)),
            Err(CoreError::InvalidKeyFile(_))
        ));

        // Reject wrong decoded length (too short and too long).
        assert!(matches!(
            decode_public_key_armored(&wrap_pem(BEGIN_PK, END_PK, &raw[..1573])),
            Err(CoreError::InvalidKeyFile(_))
        ));
        let mut too_long = raw.clone();
        too_long.push(0);
        assert!(matches!(
            decode_public_key_armored(&wrap_pem(BEGIN_PK, END_PK, &too_long)),
            Err(CoreError::InvalidKeyFile(_))
        ));

        // Reject FIPS 203 non-canonical ek ([0xFF; 1568]).
        let mut non_canonical = Vec::with_capacity(1574);
        non_canonical.extend_from_slice(b"PNPK");
        non_canonical.push(1);
        non_canonical.push(0x01);
        non_canonical.extend_from_slice(&[0xFF; ML_KEM_1024_EK_LEN]);
        assert!(matches!(
            decode_public_key_armored(&wrap_pem(BEGIN_PK, END_PK, &non_canonical)),
            Err(CoreError::InvalidKeyFile(_))
        ));
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn test_secret_key_armor_roundtrip_inspect_and_tamper() {
        const BEGIN_SK: &str = "-----BEGIN PENTIMENTO ENCRYPTED SECRET KEY-----";
        const END_SK: &str = "-----END PENTIMENTO ENCRYPTED SECRET KEY-----";

        let mut rng = DeterministicTestRng::new(b"pentimento-keyfile-secret-test");
        let (ek, dk) = ml_kem_1024_keygen(&mut rng).expect("keygen");
        let fp = ek_fingerprint(&ek);

        // Verify normative CSPRNG draw order: salt (16 B) then nonce (24 B).
        let mut encode_rng = DeterministicTestRng::new(b"pentimento-keyfile-csprng-order");
        let mut check_rng = DeterministicTestRng::new(b"pentimento-keyfile-csprng-order");
        let mut expected_salt = [0u8; 16];
        let mut expected_nonce = [0u8; 24];
        check_rng.try_fill_bytes(&mut expected_salt).expect("salt");
        check_rng
            .try_fill_bytes(&mut expected_nonce)
            .expect("nonce");

        let armored_fast = encode_secret_key_armored(
            &dk,
            "caf\u{00E9}-secret-pass",
            KdfProfile::FastTest,
            &mut encode_rng,
        )
        .expect("encode FastTest secret key");
        assert!(armored_fast.starts_with("-----BEGIN PENTIMENTO ENCRYPTED SECRET KEY-----\n"));
        assert!(armored_fast.ends_with("-----END PENTIMENTO ENCRYPTED SECRET KEY-----\n"));

        let raw = unwrap_pem_raw(&armored_fast, BEGIN_SK, END_SK);
        assert_eq!(raw.len(), 3247);
        assert_eq!(&raw[0..4], b"PNSK");
        assert_eq!(raw[4], 1);
        assert_eq!(raw[5], 0x01);
        assert_eq!(raw[6], 0xFF);
        assert_eq!(&raw[7..23], &fp);
        assert_eq!(&raw[23..39], &expected_salt);
        assert_eq!(&raw[39..63], &expected_nonce);

        // Inspect without password and without running Argon2id.
        reset_argon2_call_count();
        let info = inspect_secret_key_armored(&armored_fast).expect("inspect FastTest");
        assert_eq!(argon2_call_count(), 0);
        assert_eq!(
            info,
            SecretKeyInfo {
                version: 1,
                alg: 0x01,
                kdf_profile: KdfProfile::FastTest,
                fingerprint: fp,
            }
        );

        // Round-trip decode (including NFD/NFC password equivalence).
        let decoded_fast =
            decode_secret_key_armored(&armored_fast, "cafe\u{0301}-secret-pass").expect("decode");
        assert_eq!(decoded_fast.as_bytes(), dk.as_bytes());
        assert_eq!(decoded_fast.encapsulation_key().expect("ek"), ek);

        // Round-trip with production KdfProfile::WasmInteractive.
        let armored_wasm = encode_secret_key_armored(
            &dk,
            "wasm-interactive-pass",
            KdfProfile::WasmInteractive,
            &mut rng,
        )
        .expect("encode WasmInteractive");
        let info_wasm = inspect_secret_key_armored(&armored_wasm).expect("inspect WasmInteractive");
        assert_eq!(info_wasm.kdf_profile, KdfProfile::WasmInteractive);
        assert_eq!(info_wasm.fingerprint, fp);
        let decoded_wasm = decode_secret_key_armored(&armored_wasm, "wasm-interactive-pass")
            .expect("decode WasmInteractive");
        assert_eq!(decoded_wasm.as_bytes(), dk.as_bytes());

        // Wrong password fails with InvalidKeyFile.
        assert!(matches!(
            decode_secret_key_armored(&armored_fast, "wrong-password"),
            Err(CoreError::InvalidKeyFile(_))
        ));

        // Empty password rejected unconditionally on BOTH encode AND decode BEFORE Argon2id.
        reset_argon2_call_count();
        assert!(matches!(
            encode_secret_key_armored(&dk, "", KdfProfile::FastTest, &mut rng),
            Err(CoreError::InvalidKeyFile(_))
        ));
        assert!(matches!(
            decode_secret_key_armored(&armored_fast, ""),
            Err(CoreError::InvalidKeyFile(_))
        ));
        assert_eq!(
            argon2_call_count(),
            0,
            "empty password must be rejected before running Argon2id"
        );

        // Tampered header fingerprint fails (covered by AAD = bytes[0..63]).
        let mut tampered_fp = raw.clone();
        tampered_fp[7] ^= 0x01;
        assert!(matches!(
            decode_secret_key_armored(
                &wrap_pem(BEGIN_SK, END_SK, &tampered_fp),
                "caf\u{00E9}-secret-pass"
            ),
            Err(CoreError::InvalidKeyFile(_))
        ));

        // Tampered ciphertext bit fails with InvalidKeyFile.
        let mut tampered_ct = raw.clone();
        tampered_ct[63] ^= 0x80;
        assert!(matches!(
            decode_secret_key_armored(
                &wrap_pem(BEGIN_SK, END_SK, &tampered_ct),
                "caf\u{00E9}-secret-pass"
            ),
            Err(CoreError::InvalidKeyFile(_))
        ));

        // > 16 KiB input rejected upfront before Argon2id.
        let oversized = format!(
            "{}{}",
            " ".repeat(MAX_ARMORED_KEY_BYTES + 1 - armored_fast.len()),
            armored_fast.as_str()
        );
        assert_eq!(oversized.len(), MAX_ARMORED_KEY_BYTES + 1);
        reset_argon2_call_count();
        assert!(matches!(
            inspect_secret_key_armored(&oversized),
            Err(CoreError::InvalidKeyFile(_))
        ));
        assert!(matches!(
            decode_secret_key_armored(&oversized, "caf\u{00E9}-secret-pass"),
            Err(CoreError::InvalidKeyFile(_))
        ));
        assert_eq!(argon2_call_count(), 0);

        // kdf_id = 0xFF must be rejected upfront when FastTest is disallowed (non-test release builds).
        reset_argon2_call_count();
        assert!(matches!(
            kdf_profile_from_id_inner(0xFF, false),
            Err(CoreError::InvalidKeyFile(_))
        ));
        assert_eq!(
            kdf_profile_from_id_inner(0xFF, true),
            Ok(KdfProfile::FastTest)
        );
        assert_eq!(kdf_profile_from_id_inner(1, false), Ok(KdfProfile::Vault));
        assert_eq!(
            kdf_profile_from_id_inner(2, false),
            Ok(KdfProfile::WasmInteractive)
        );
        assert_eq!(
            kdf_profile_from_id_inner(3, false),
            Ok(KdfProfile::Paranoid)
        );
        assert!(matches!(
            kdf_profile_from_id_inner(0x04, true),
            Err(CoreError::InvalidKeyFile(_))
        ));
        assert_eq!(argon2_call_count(), 0);

        // Failing RNG on encode propagates error.
        let mut failing_rng = FailingTestRng;
        assert!(encode_secret_key_armored(
            &dk,
            "valid-pass",
            KdfProfile::FastTest,
            &mut failing_rng
        )
        .is_err());

        // Defense-in-depth: valid AEAD payload whose header fingerprint disagrees with decrypted dk is rejected.
        let salt = [0x11u8; 16];
        let nonce = [0x22u8; 24];
        let mut forged_header = [0u8; SECRET_KEY_HEADER_LEN];
        forged_header[0..4].copy_from_slice(&SECRET_KEY_MAGIC);
        forged_header[4] = KEYFILE_VERSION;
        forged_header[5] = KEYFILE_ALG_ML_KEM_1024;
        forged_header[6] = 0xFF;
        let mut wrong_fp = fp;
        wrong_fp[0] ^= 0xFF;
        forged_header[7..23].copy_from_slice(&wrong_fp);
        forged_header[23..39].copy_from_slice(&salt);
        forged_header[39..63].copy_from_slice(&nonce);
        let ikm = derive_master_key("forged-pass", &salt, KdfProfile::FastTest).expect("ikm");
        let k_keyfile = Zeroizing::new(blake3::derive_key(CTX_KEYFILE_AEAD, &*ikm));
        let ct = encrypt_aead(&k_keyfile, &nonce, &forged_header, dk.as_bytes()).expect("aead");
        let mut forged_raw = Vec::with_capacity(SECRET_KEY_BINARY_LEN);
        forged_raw.extend_from_slice(&forged_header);
        forged_raw.extend_from_slice(&ct);
        assert!(matches!(
            decode_secret_key_armored(&wrap_pem(BEGIN_SK, END_SK, &forged_raw), "forged-pass"),
            Err(CoreError::InvalidKeyFile(_))
        ));
    }
}
