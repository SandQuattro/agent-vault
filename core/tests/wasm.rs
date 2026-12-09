//! Real 32-bit `wasm32-unknown-unknown` integration tests executed under `node`
//! via `wasm-bindgen-test-runner`.
//!
//! Verifies bit-for-bit cross-architecture parity of the frozen `v1` vault container
//! golden vector, single-image round-trip, Shamir M-of-N + `k > M` consistency,
//! and pure-Rust FIPS 203 ML-KEM-1024 / FIPS 204 ML-DSA-87 primitives.

#![cfg(target_arch = "wasm32")]

mod common;

use wasm_bindgen_test::wasm_bindgen_test;

#[cfg(any(feature = "pq-kem", feature = "pq-dsa"))]
use common::SeededChaCha20Rng;
use common::{
    run_shamir_roundtrip_and_partial_verify, run_single_roundtrip_smoke,
    run_v1_cross_arch_golden_vector,
};

#[wasm_bindgen_test]
fn wasm_v1_cross_arch_golden_vector() {
    run_v1_cross_arch_golden_vector();
}

#[wasm_bindgen_test]
fn wasm_single_vault_roundtrip() {
    run_single_roundtrip_smoke();
}

#[wasm_bindgen_test]
fn wasm_shamir_vault_roundtrip_and_partial_verify() {
    run_shamir_roundtrip_and_partial_verify();
}

#[cfg(feature = "pq-kem")]
#[wasm_bindgen_test]
fn wasm_ml_kem_1024_roundtrip() {
    use pentimento_core::crypto::pqc::{
        ml_kem_1024_decapsulate, ml_kem_1024_encapsulate, ml_kem_1024_keygen,
    };

    let mut rng = SeededChaCha20Rng::from_seed([0xA1; 32]);
    let (ek, dk) = ml_kem_1024_keygen(&mut rng).expect("ML-KEM-1024 keygen on wasm32");
    let (ct, ss_enc) =
        ml_kem_1024_encapsulate(&ek, &mut rng).expect("ML-KEM-1024 encapsulate on wasm32");
    let ss_dec = ml_kem_1024_decapsulate(&dk, &ct).expect("ML-KEM-1024 decapsulate on wasm32");
    assert_eq!(ss_enc.as_bytes(), ss_dec.as_bytes());
}

#[cfg(feature = "pq-dsa")]
#[wasm_bindgen_test]
fn wasm_ml_dsa_87_roundtrip() {
    use pentimento_core::crypto::pqc::{ml_dsa_87_keygen, ml_dsa_87_sign, ml_dsa_87_verify};

    let mut rng = SeededChaCha20Rng::from_seed([0xB2; 32]);
    let (vk, sk) = ml_dsa_87_keygen(&mut rng).expect("ML-DSA-87 keygen on wasm32");
    let msg = b"pentimento wasm32 FIPS 204 ML-DSA-87 test message";
    let ctx = b"pentimento.v1.wasm-test";
    let sig = ml_dsa_87_sign(&sk, msg, ctx, &mut rng).expect("ML-DSA-87 sign on wasm32");
    ml_dsa_87_verify(&vk, msg, ctx, &sig).expect("ML-DSA-87 verify on wasm32");
    assert!(
        ml_dsa_87_verify(&vk, msg, b"wrong-ctx", &sig).is_err(),
        "wrong context must fail verification on wasm32"
    );
}

#[wasm_bindgen_test]
fn wasm_v2_password_cross_arch_golden_vector() {
    common::run_v2_password_cross_arch_golden_vector();
}

#[wasm_bindgen_test]
fn wasm_v2_deniable_cross_arch_golden_vector() {
    common::run_v2_deniable_cross_arch_golden_vector();
}

#[cfg(feature = "pq-kem")]
#[wasm_bindgen_test]
fn wasm_v2_kem_cross_arch_golden_vector() {
    common::run_v2_kem_cross_arch_golden_vector();
}

#[wasm_bindgen_test]
fn wasm_unified_v1_v2_open_and_verify_parity() {
    common::run_unified_v1_v2_open_and_verify_parity();
}

#[cfg(feature = "pq-kem")]
#[wasm_bindgen_test]
fn wasm_armored_keyfile_roundtrip_parity() {
    common::run_armored_keyfile_roundtrip_parity();
}

#[wasm_bindgen_test]
fn test_wasm_analysis_and_presets_golden_parity() {
    common::run_analysis_and_presets_golden_parity();
}

#[cfg(feature = "pq-dsa")]
#[wasm_bindgen_test]
fn test_wasm_provenance_golden_parity() {
    common::run_provenance_golden_parity();
}
