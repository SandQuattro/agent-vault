//! Password normalization, Argon2id (`Version::V0x13`) key derivation with BLAKE3
//! domain-separated subkeys, and XChaCha20-Poly1305 authenticated encryption.

use core::fmt;
#[cfg(test)]
use core::sync::atomic::{AtomicUsize, Ordering};

use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305};
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{CoreError, CoreResult};

/// Domain-separation context for the 32-byte ChaCha20 pixel-scatter key.
const CTX_STEGO: &str = "pentimento.v1.stego";
/// Domain-separation context for the 32-byte Stage A framing header AEAD key.
const CTX_HEADER_AEAD: &str = "pentimento.v1.header-aead";
/// Domain-separation context for the 32-byte Stage B payload body AEAD key.
const CTX_BODY_AEAD: &str = "pentimento.v1.body-aead";

/// Poly1305 authentication tag length in bytes for XChaCha20-Poly1305.
const AEAD_TAG_LEN: usize = 16;

/// Argon2id master key (`IKM`) output length in bytes.
const MASTER_KEY_LEN: usize = 32;

/// Required prefix for [`derive_domain_key`] BLAKE3 contexts.
const DOMAIN_KEY_PREFIX: &str = "pentimento.app.";

/// Maximum byte length of a [`derive_domain_key`] BLAKE3 context.
const MAX_DOMAIN_CONTEXT_LEN: usize = 128;

#[cfg(test)]
thread_local! {
    static ARGON2_CALL_COUNT: AtomicUsize = const { AtomicUsize::new(0) };
}

/// Resets the thread-local test counter tracking [`derive_master_key`] Argon2id invocations.
#[cfg(test)]
pub(crate) fn reset_argon2_call_count() {
    ARGON2_CALL_COUNT.with(|c| c.store(0, Ordering::Relaxed));
}

/// Returns the number of [`derive_master_key`] Argon2id invocations since the last reset on this thread.
#[cfg(test)]
pub(crate) fn argon2_call_count() -> usize {
    ARGON2_CALL_COUNT.with(|c| c.load(Ordering::Relaxed))
}

/// Named Argon2id (`Version::V0x13`) key derivation profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KdfProfile {
    /// Default CLI vault profile: 64 MiB memory, 3 iterations, 1 lane.
    Vault,
    /// Browser/WASM interactive profile: 19 MiB memory, 2 iterations, 1 lane.
    WasmInteractive,
    /// High-memory paranoid profile: 256 MiB memory, 4 iterations, 1 lane.
    Paranoid,
    /// Minimal parameters for fast unit and integration tests only.
    #[cfg(any(test, feature = "test-utils"))]
    FastTest,
}

impl KdfProfile {
    /// Memory cost in KiB (`m_cost`).
    #[must_use]
    pub const fn memory_kib(self) -> u32 {
        match self {
            Self::Vault => 65_536,
            Self::WasmInteractive => 19_456,
            Self::Paranoid => 262_144,
            #[cfg(any(test, feature = "test-utils"))]
            Self::FastTest => 64,
        }
    }

    /// Iteration count (`t_cost`).
    #[must_use]
    pub const fn iterations(self) -> u32 {
        match self {
            Self::Vault => 3,
            Self::WasmInteractive => 2,
            Self::Paranoid => 4,
            #[cfg(any(test, feature = "test-utils"))]
            Self::FastTest => 1,
        }
    }

    /// Parallelism / lane count (`p_cost`).
    #[must_use]
    pub const fn parallelism(self) -> u32 {
        match self {
            Self::Vault | Self::WasmInteractive | Self::Paranoid => 1,
            #[cfg(any(test, feature = "test-utils"))]
            Self::FastTest => 1,
        }
    }

    /// Returns the pinned Argon2id algorithm, version (`V0x13`), and parameters.
    pub(crate) fn argon2_config(self) -> CoreResult<(Algorithm, Version, Params)> {
        let params = Params::new(
            self.memory_kib(),
            self.iterations(),
            self.parallelism(),
            Some(MASTER_KEY_LEN),
        )
        .map_err(|e| CoreError::CryptoError(format!("invalid Argon2id parameters: {e}")))?;

        Ok((Algorithm::Argon2id, Version::V0x13, params))
    }
}

/// Domain-separated 256-bit symmetric subkeys derived from a vault password and salt.
///
/// All key bytes are zeroized on drop and redacted in [`fmt::Debug`] output.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct VaultKeys {
    k_stego: [u8; 32],
    k_hdr: [u8; 32],
    k_body: [u8; 32],
}

impl VaultKeys {
    /// 32-byte ChaCha20 pixel-scatter key (`"pentimento.v1.stego"`).
    #[must_use]
    pub fn k_stego(&self) -> &[u8; 32] {
        &self.k_stego
    }

    /// 32-byte XChaCha20-Poly1305 Stage A header key (`"pentimento.v1.header-aead"`).
    #[must_use]
    pub fn k_hdr(&self) -> &[u8; 32] {
        &self.k_hdr
    }

    /// 32-byte XChaCha20-Poly1305 Stage B body key (`"pentimento.v1.body-aead"`).
    #[must_use]
    pub fn k_body(&self) -> &[u8; 32] {
        &self.k_body
    }
}

impl fmt::Debug for VaultKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultKeys")
            .field("k_stego", &"[REDACTED]")
            .field("k_hdr", &"[REDACTED]")
            .field("k_body", &"[REDACTED]")
            .finish()
    }
}

/// Converts a password string into Unicode NFC-normalized UTF-8 bytes without whitespace trimming.
#[must_use]
pub fn normalize_password_nfc(password: &str) -> Zeroizing<Vec<u8>> {
    let nfc_byte_len: usize = password.nfc().map(char::len_utf8).sum();
    let mut out = Zeroizing::new(Vec::with_capacity(nfc_byte_len));
    let mut encoded = Zeroizing::new([0u8; 4]);
    for ch in password.nfc() {
        let utf8 = ch.encode_utf8(&mut *encoded);
        out.extend_from_slice(utf8.as_bytes());
    }
    debug_assert_eq!(out.len(), nfc_byte_len);
    out
}

/// Counts Unicode scalar values (`chars().count()`) in `password` after NFC normalization.
#[must_use]
pub fn password_scalar_len_nfc(password: &str) -> usize {
    password.nfc().count()
}

/// Derives the 32-byte Argon2id (`Version::V0x13`) master key (`IKM`) from `password`
/// (NFC-normalized UTF-8) and `salt` using explicitly zeroized working memory.
pub(crate) fn derive_master_key(
    password: &str,
    salt: &[u8; 16],
    profile: KdfProfile,
) -> CoreResult<Zeroizing<[u8; MASTER_KEY_LEN]>> {
    let normalized = normalize_password_nfc(password);
    let (algorithm, version, params) = profile.argon2_config()?;
    let block_count = params.block_count();
    let argon2 = Argon2::new(algorithm, version, params);

    // Allocate Argon2id working memory explicitly inside Zeroizing so all 64–256 MiB of
    // intermediate state (including the final block) are wiped on success, error, or unwind.
    let mut blocks = Zeroizing::new(Vec::new());
    blocks.try_reserve_exact(block_count).map_err(|_| {
        CoreError::CryptoError(format!(
            "failed to allocate Argon2id working memory ({block_count} KiB)"
        ))
    })?;
    blocks.resize(block_count, Block::new());

    #[cfg(test)]
    ARGON2_CALL_COUNT.with(|c| c.fetch_add(1, Ordering::Relaxed));

    let mut ikm = Zeroizing::new([0u8; MASTER_KEY_LEN]);
    argon2
        .hash_password_into_with_memory(&normalized, salt, &mut *ikm, blocks.as_mut_slice())
        .map_err(|e| CoreError::CryptoError(format!("Argon2id key derivation failed: {e}")))?;
    drop(blocks);

    Ok(ikm)
}

/// Derives domain-separated `v1` [`VaultKeys`] from a 32-byte Argon2id master key (`IKM`).
#[must_use]
pub(crate) fn vault_keys_from_master(ikm: &[u8; MASTER_KEY_LEN]) -> VaultKeys {
    let k_stego = blake3::derive_key(CTX_STEGO, ikm);
    let k_hdr = blake3::derive_key(CTX_HEADER_AEAD, ikm);
    let k_body = blake3::derive_key(CTX_BODY_AEAD, ikm);

    VaultKeys {
        k_stego,
        k_hdr,
        k_body,
    }
}

/// Derives domain-separated [`VaultKeys`] from `password` (NFC-normalized UTF-8) and `salt`
/// using Argon2id (`Version::V0x13`) and BLAKE3 `derive_key`.
pub fn derive_vault_keys(
    password: &str,
    salt: &[u8; 16],
    profile: KdfProfile,
) -> CoreResult<VaultKeys> {
    let ikm = derive_master_key(password, salt, profile)?;
    Ok(vault_keys_from_master(&ikm))
}

/// Derives a 32-byte domain-separated key:
/// BLAKE3-derive_key(context, Argon2id(NFC(password), salt, profile)).
/// `context` must start with "pentimento.app.", have a non-empty suffix
/// (`context.len() > "pentimento.app.".len()`), and be <= 128 bytes;
/// otherwise returns `CoreError::CryptoError`.
pub fn derive_domain_key(
    password: &str,
    salt: &[u8; 16],
    profile: KdfProfile,
    context: &str,
) -> CoreResult<Zeroizing<[u8; 32]>> {
    if !context.starts_with(DOMAIN_KEY_PREFIX) || context.len() <= DOMAIN_KEY_PREFIX.len() {
        return Err(CoreError::CryptoError(format!(
            "domain key context must start with \"{DOMAIN_KEY_PREFIX}\" and have a non-empty suffix"
        )));
    }
    if context.len() > MAX_DOMAIN_CONTEXT_LEN {
        return Err(CoreError::CryptoError(format!(
            "domain key context exceeds {MAX_DOMAIN_CONTEXT_LEN} bytes"
        )));
    }
    if password.is_empty() {
        return Err(CoreError::CryptoError(
            "domain key password must not be empty".to_string(),
        ));
    }

    let ikm = derive_master_key(password, salt, profile)?;
    Ok(Zeroizing::new(blake3::derive_key(context, &*ikm)))
}

/// Encrypts `plaintext` with XChaCha20-Poly1305, binding `aad`, returning ciphertext || 16-byte tag.
pub fn encrypt_aead(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    plaintext: &[u8],
) -> CoreResult<Vec<u8>> {
    let total_len = plaintext
        .len()
        .checked_add(AEAD_TAG_LEN)
        .ok_or_else(|| CoreError::CryptoError("AEAD plaintext length overflow".into()))?;

    let cipher = XChaCha20Poly1305::new(key.into());
    let mut buffer = Vec::with_capacity(total_len);
    buffer.extend_from_slice(plaintext);

    cipher
        .encrypt_in_place(nonce.into(), aad, &mut buffer)
        .map_err(|_| CoreError::CryptoError("AEAD encryption failed".into()))?;

    Ok(buffer)
}

/// Decrypts and authenticates XChaCha20-Poly1305 `ciphertext` (including trailing 16-byte tag)
/// with `aad`. Returns [`CoreError::CryptoError`] on authentication failure.
pub fn decrypt_aead(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    ciphertext: &[u8],
) -> CoreResult<Zeroizing<Vec<u8>>> {
    if ciphertext.len() < AEAD_TAG_LEN {
        return Err(CoreError::CryptoError("AEAD authentication failed".into()));
    }

    let cipher = XChaCha20Poly1305::new(key.into());
    let mut buffer = Zeroizing::new(ciphertext.to_vec());

    cipher
        .decrypt_in_place(nonce.into(), aad, &mut *buffer)
        .map_err(|_| CoreError::CryptoError("AEAD authentication failed".into()))?;

    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CoreError;

    fn to_hex_lower(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use core::fmt::Write;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }

    #[test]
    fn test_argon2_nfc_nfd_equivalence() {
        let nfc_pw = "caf\u{00E9}-password";
        let nfd_pw = "cafe\u{0301}-password";
        assert_ne!(nfc_pw.as_bytes(), nfd_pw.as_bytes());

        assert_eq!(password_scalar_len_nfc(nfc_pw), 13);
        assert_eq!(password_scalar_len_nfc(nfd_pw), 13);

        let norm_nfc = normalize_password_nfc(nfc_pw);
        let norm_nfd = normalize_password_nfc(nfd_pw);
        assert_eq!(&*norm_nfc, &*norm_nfd);
        assert_eq!(&*norm_nfc, nfc_pw.as_bytes());

        // NFC byte-length expansion (U+0344 is 2 UTF-8 bytes -> U+0308 U+0301 is 4 UTF-8 bytes)
        // must pre-size accurately without reallocating.
        let expanding = "\u{0344}\u{0344}\u{0344}";
        let norm_expanding = normalize_password_nfc(expanding);
        assert_eq!(norm_expanding.len(), 12);
        assert_eq!(norm_expanding.capacity(), norm_expanding.len());

        // Whitespace must NOT be trimmed.
        let padded = "  caf\u{00E9}-password \n";
        assert_eq!(&*normalize_password_nfc(padded), padded.as_bytes());

        let salt = [0x42u8; 16];
        let keys_nfc = derive_vault_keys(nfc_pw, &salt, KdfProfile::FastTest)
            .expect("NFC key derivation should succeed");
        let keys_nfd = derive_vault_keys(nfd_pw, &salt, KdfProfile::FastTest)
            .expect("NFD key derivation should succeed");

        assert_eq!(keys_nfc.k_stego(), keys_nfd.k_stego());
        assert_eq!(keys_nfc.k_hdr(), keys_nfd.k_hdr());
        assert_eq!(keys_nfc.k_body(), keys_nfd.k_body());

        // Padded password must derive distinct keys (no trimming).
        let keys_padded = derive_vault_keys(padded, &salt, KdfProfile::FastTest)
            .expect("padded key derivation should succeed");
        assert_ne!(keys_nfc.k_hdr(), keys_padded.k_hdr());
    }

    #[test]
    fn test_domain_separated_subkeys_distinct() {
        let salt = [0xA5u8; 16];
        let keys = derive_vault_keys("correct horse battery staple", &salt, KdfProfile::FastTest)
            .expect("key derivation should succeed");

        assert_ne!(keys.k_stego(), keys.k_hdr());
        assert_ne!(keys.k_hdr(), keys.k_body());
        assert_ne!(keys.k_stego(), keys.k_body());

        assert_ne!(keys.k_stego(), &[0u8; 32]);
        assert_ne!(keys.k_hdr(), &[0u8; 32]);
        assert_ne!(keys.k_body(), &[0u8; 32]);

        // Cross-check exact Argon2id V0x13 + BLAKE3 derive_key domain contexts.
        let (alg, ver, params) = KdfProfile::FastTest
            .argon2_config()
            .expect("FastTest config must be valid");
        let argon = argon2::Argon2::new(alg, ver, params);
        let mut expected_ikm = [0u8; 32];
        argon
            .hash_password_into(b"correct horse battery staple", &salt, &mut expected_ikm)
            .expect("raw argon2 should succeed");

        assert_eq!(
            keys.k_stego(),
            &blake3::derive_key("pentimento.v1.stego", &expected_ikm)
        );
        assert_eq!(
            keys.k_hdr(),
            &blake3::derive_key("pentimento.v1.header-aead", &expected_ikm)
        );
        assert_eq!(
            keys.k_body(),
            &blake3::derive_key("pentimento.v1.body-aead", &expected_ikm)
        );

        // Changing salt produces different keys.
        let mut other_salt = salt;
        other_salt[0] ^= 0x01;
        let other_keys = derive_vault_keys(
            "correct horse battery staple",
            &other_salt,
            KdfProfile::FastTest,
        )
        .expect("key derivation with different salt should succeed");
        assert_ne!(keys.k_stego(), other_keys.k_stego());
        assert_ne!(keys.k_hdr(), other_keys.k_hdr());
        assert_ne!(keys.k_body(), other_keys.k_body());
    }

    #[test]
    fn test_aead_roundtrip_and_aad_tamper_rejected() {
        let key = [0x11u8; 32];
        let nonce = [0x22u8; 24];
        let aad = b"pentimento-stage-a-aad-56-bytes-context";
        let plaintext = b"secret vault payload bytes";

        let ciphertext =
            encrypt_aead(&key, &nonce, aad, plaintext).expect("AEAD encryption should succeed");
        assert_eq!(ciphertext.len(), plaintext.len() + 16);
        assert_ne!(&ciphertext[..plaintext.len()], plaintext);

        let decrypted =
            decrypt_aead(&key, &nonce, aad, &ciphertext).expect("AEAD decryption should succeed");
        assert_eq!(&*decrypted, plaintext);

        // Empty plaintext + empty AAD roundtrip.
        let empty_ct = encrypt_aead(&key, &nonce, b"", b"").expect("empty AEAD encrypt");
        assert_eq!(empty_ct.len(), 16);
        let empty_pt = decrypt_aead(&key, &nonce, b"", &empty_ct).expect("empty AEAD decrypt");
        assert!(empty_pt.is_empty());

        // Flip 1 bit in ciphertext body.
        let mut tampered_ct = ciphertext.clone();
        tampered_ct[0] ^= 0x01;
        assert!(matches!(
            decrypt_aead(&key, &nonce, aad, &tampered_ct),
            Err(CoreError::CryptoError(_))
        ));

        // Flip 1 bit in authentication tag.
        let mut tampered_tag = ciphertext.clone();
        let last = tampered_tag.len() - 1;
        tampered_tag[last] ^= 0x80;
        assert!(matches!(
            decrypt_aead(&key, &nonce, aad, &tampered_tag),
            Err(CoreError::CryptoError(_))
        ));

        // Flip 1 bit in AAD.
        let mut tampered_aad = aad.to_vec();
        tampered_aad[5] ^= 0x04;
        assert!(matches!(
            decrypt_aead(&key, &nonce, &tampered_aad, &ciphertext),
            Err(CoreError::CryptoError(_))
        ));

        // Wrong key.
        let mut wrong_key = key;
        wrong_key[31] ^= 0x01;
        assert!(matches!(
            decrypt_aead(&wrong_key, &nonce, aad, &ciphertext),
            Err(CoreError::CryptoError(_))
        ));

        // Wrong nonce.
        let mut wrong_nonce = nonce;
        wrong_nonce[0] ^= 0x01;
        assert!(matches!(
            decrypt_aead(&key, &wrong_nonce, aad, &ciphertext),
            Err(CoreError::CryptoError(_))
        ));

        // Truncated ciphertext shorter than 16-byte tag.
        assert!(matches!(
            decrypt_aead(&key, &nonce, aad, &ciphertext[..15]),
            Err(CoreError::CryptoError(_))
        ));
    }

    #[test]
    fn test_vault_keys_debug_redacted() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<VaultKeys>();

        let salt = [0x77u8; 16];
        let keys = derive_vault_keys("redaction-check-pw", &salt, KdfProfile::FastTest)
            .expect("key derivation should succeed");

        let rendered = format!("{keys:?}");
        assert!(
            rendered.contains("REDACTED"),
            "Debug output must contain REDACTED, got: {rendered}"
        );

        for subkey in [keys.k_stego(), keys.k_hdr(), keys.k_body()] {
            let hex_lower = to_hex_lower(subkey);
            let hex_upper = hex_lower.to_uppercase();
            assert!(!rendered.contains(&hex_lower));
            assert!(!rendered.contains(&hex_upper));
            // Also ensure no 8-hex-char prefix leaks.
            assert!(!rendered.contains(&hex_lower[..8]));
            assert!(!rendered.contains(&hex_upper[..8]));
            // Ensure raw decimal array representation isn't printed either.
            let dec_prefix = format!("{}, {}, {}", subkey[0], subkey[1], subkey[2]);
            assert!(!rendered.contains(&dec_prefix));
        }
    }

    #[test]
    fn test_kdf_profile_params() {
        let cases = [
            (KdfProfile::Vault, 65_536u32, 3u32, 1u32),
            (KdfProfile::WasmInteractive, 19_456u32, 2u32, 1u32),
            (KdfProfile::Paranoid, 262_144u32, 4u32, 1u32),
        ];

        for (profile, expected_m, expected_t, expected_p) in cases {
            assert_eq!(profile.memory_kib(), expected_m);
            assert_eq!(profile.iterations(), expected_t);
            assert_eq!(profile.parallelism(), expected_p);

            let (alg, ver, params) = profile
                .argon2_config()
                .expect("production KdfProfile must yield valid Argon2 params");
            assert_eq!(alg, Algorithm::Argon2id);
            assert_eq!(ver, Version::V0x13);
            assert_eq!(params.m_cost(), expected_m);
            assert_eq!(params.t_cost(), expected_t);
            assert_eq!(params.p_cost(), expected_p);
            assert_eq!(params.output_len(), Some(32));
        }

        // FastTest must also pin Argon2id V0x13 with 32-byte output.
        let (alg, ver, params) = KdfProfile::FastTest
            .argon2_config()
            .expect("FastTest KdfProfile must yield valid Argon2 params");
        assert_eq!(alg, Algorithm::Argon2id);
        assert_eq!(ver, Version::V0x13);
        assert_eq!(params.output_len(), Some(32));

        // Verify a real production profile (WasmInteractive) derives distinct keys from FastTest.
        let salt = [0x99u8; 16];
        let wasm_keys =
            derive_vault_keys("profile-commit-test", &salt, KdfProfile::WasmInteractive)
                .expect("WasmInteractive derivation should succeed");
        let fast_keys = derive_vault_keys("profile-commit-test", &salt, KdfProfile::FastTest)
            .expect("FastTest derivation should succeed");
        assert_ne!(wasm_keys.k_hdr(), fast_keys.k_hdr());
    }

    #[test]
    fn test_derive_vault_keys_zeroized_memory_matches_raw_argon2() {
        fn assert_zeroize<T: Zeroize>() {}
        assert_zeroize::<Block>();
        assert_zeroize::<Vec<Block>>();

        let password = "correct-horse-battery-staple-92!";
        let salt = [0x3Cu8; 16];

        for profile in [KdfProfile::FastTest, KdfProfile::WasmInteractive] {
            let keys = derive_vault_keys(password, &salt, profile)
                .expect("derive_vault_keys should succeed");

            let (alg, ver, params) = profile
                .argon2_config()
                .expect("profile must yield valid Argon2 params");
            let argon = Argon2::new(alg, ver, params);
            let mut raw_ikm = [0u8; MASTER_KEY_LEN];
            argon
                .hash_password_into(password.as_bytes(), &salt, &mut raw_ikm)
                .expect("raw argon2 hash_password_into should succeed");

            assert_eq!(
                keys.k_stego(),
                &blake3::derive_key(CTX_STEGO, &raw_ikm),
                "k_stego mismatch for {profile:?}"
            );
            assert_eq!(
                keys.k_hdr(),
                &blake3::derive_key(CTX_HEADER_AEAD, &raw_ikm),
                "k_hdr mismatch for {profile:?}"
            );
            assert_eq!(
                keys.k_body(),
                &blake3::derive_key(CTX_BODY_AEAD, &raw_ikm),
                "k_body mismatch for {profile:?}"
            );
        }
    }

    #[test]
    fn test_derive_master_key_and_vault_keys_parity() {
        let password = "bridge-master-key-parity-pw";
        let salt = [0x5Au8; 16];

        reset_argon2_call_count();
        assert_eq!(argon2_call_count(), 0);

        let ikm = derive_master_key(password, &salt, KdfProfile::FastTest)
            .expect("derive_master_key should succeed");
        assert_eq!(argon2_call_count(), 1);

        let split_keys = vault_keys_from_master(&ikm);
        assert_eq!(argon2_call_count(), 1);

        let direct_keys = derive_vault_keys(password, &salt, KdfProfile::FastTest)
            .expect("derive_vault_keys should succeed");
        assert_eq!(argon2_call_count(), 2);

        assert_eq!(split_keys.k_stego(), direct_keys.k_stego());
        assert_eq!(split_keys.k_hdr(), direct_keys.k_hdr());
        assert_eq!(split_keys.k_body(), direct_keys.k_body());
    }

    #[test]
    fn test_derive_domain_key_deterministic() {
        let salt = [0x11u8; 16];
        let a = derive_domain_key(
            "domain-pw",
            &salt,
            KdfProfile::FastTest,
            "pentimento.app.vault",
        )
        .expect("derive_domain_key should succeed");
        let b = derive_domain_key(
            "domain-pw",
            &salt,
            KdfProfile::FastTest,
            "pentimento.app.vault",
        )
        .expect("derive_domain_key should succeed");
        assert_eq!(*a, *b);
        assert_ne!(*a, [0u8; 32]);
    }

    #[test]
    fn test_derive_domain_key_context_and_salt_separation() {
        let salt_a = [0x22u8; 16];
        let salt_b = [0x23u8; 16];
        let base = derive_domain_key(
            "domain-pw",
            &salt_a,
            KdfProfile::FastTest,
            "pentimento.app.a",
        )
        .expect("derive_domain_key should succeed");
        let other_ctx = derive_domain_key(
            "domain-pw",
            &salt_a,
            KdfProfile::FastTest,
            "pentimento.app.b",
        )
        .expect("derive_domain_key should succeed");
        let other_salt = derive_domain_key(
            "domain-pw",
            &salt_b,
            KdfProfile::FastTest,
            "pentimento.app.a",
        )
        .expect("derive_domain_key should succeed");
        let other_pw = derive_domain_key(
            "domain-pw2",
            &salt_a,
            KdfProfile::FastTest,
            "pentimento.app.a",
        )
        .expect("derive_domain_key should succeed");
        assert_ne!(*base, *other_ctx);
        assert_ne!(*base, *other_salt);
        assert_ne!(*base, *other_pw);
        assert_ne!(*other_ctx, *other_salt);
    }

    #[test]
    fn test_derive_domain_key_rejects_bad_context() {
        let salt = [0x33u8; 16];
        let prefix = "pentimento.app.";

        let too_long = format!("{prefix}{}", "x".repeat(129 - prefix.len()));
        assert_eq!(too_long.len(), 129);
        let max_len = format!("{prefix}{}", "x".repeat(128 - prefix.len()));
        assert_eq!(max_len.len(), 128);

        for bad in [
            "other.app.x",
            prefix,
            "",
            "pentimento.app",
            too_long.as_str(),
        ] {
            let res = derive_domain_key("pw", &salt, KdfProfile::FastTest, bad);
            assert!(
                matches!(res, Err(CoreError::CryptoError(_))),
                "context {bad:?} must be rejected"
            );
        }

        derive_domain_key("pw", &salt, KdfProfile::FastTest, &max_len)
            .expect("128-byte context must be accepted");
    }

    #[test]
    fn test_derive_domain_key_rejects_empty_password() {
        let salt = [0x44u8; 16];
        let res = derive_domain_key("", &salt, KdfProfile::FastTest, "pentimento.app.vault");
        assert!(matches!(res, Err(CoreError::CryptoError(_))));
    }

    #[test]
    fn test_derive_domain_key_differs_from_v1_body_key() {
        let salt = [0x55u8; 16];
        let password = "domain-vs-v1-pw";
        let domain = derive_domain_key(
            password,
            &salt,
            KdfProfile::FastTest,
            "pentimento.app.vault",
        )
        .expect("derive_domain_key should succeed");
        let v1 = derive_vault_keys(password, &salt, KdfProfile::FastTest)
            .expect("derive_vault_keys should succeed");
        assert_ne!(&*domain, v1.k_body());
        assert_ne!(&*domain, v1.k_hdr());
        assert_ne!(&*domain, v1.k_stego());
    }

    #[test]
    fn test_derive_domain_key_single_argon2_call() {
        let salt = [0x66u8; 16];

        reset_argon2_call_count();
        let _ = derive_domain_key("pw", &salt, KdfProfile::FastTest, "other.app.x");
        let _ = derive_domain_key("pw", &salt, KdfProfile::FastTest, "pentimento.app.");
        let _ = derive_domain_key("", &salt, KdfProfile::FastTest, "pentimento.app.vault");
        let long = format!("pentimento.app.{}", "x".repeat(200));
        let _ = derive_domain_key("pw", &salt, KdfProfile::FastTest, &long);
        assert_eq!(
            argon2_call_count(),
            0,
            "rejected inputs must not run Argon2id"
        );

        derive_domain_key("pw", &salt, KdfProfile::FastTest, "pentimento.app.vault")
            .expect("derive_domain_key should succeed");
        assert_eq!(argon2_call_count(), 1);
    }
}
