//! Cryptographic primitives for `pentimento-core`.

#[cfg(any(feature = "pq-kem", feature = "pq-dsa"))]
pub(crate) mod armor;
#[cfg(feature = "pq-dsa")]
pub mod dsa_keyfile;
#[cfg(feature = "pq-kem")]
pub mod keyfile;
pub mod pqc;
pub mod shamir;
pub mod symmetric;

#[cfg(feature = "pq-dsa")]
pub use dsa_keyfile::{
    decode_signing_public_key_armored, decode_signing_secret_key_armored,
    decode_signing_seed_armored, encode_signing_public_key_armored,
    encode_signing_secret_key_armored, encode_signing_seed_armored,
    inspect_signing_secret_key_armored, SigningSecretKeyInfo, MAX_ARMORED_DSA_KEY_BYTES,
};
#[cfg(any(feature = "pq-kem", feature = "pq-dsa"))]
pub use pqc::{format_fingerprint, FINGERPRINT_LEN};
#[cfg(feature = "pq-dsa")]
pub use pqc::{SigningAlgorithm, SigningPublicKey, SigningSecretKey};
