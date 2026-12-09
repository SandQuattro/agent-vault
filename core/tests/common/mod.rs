//! Shared deterministic fixtures, helpers, and cross-arch golden vector assertions
//! used by both native (`tests/golden_vectors.rs`) and 32-bit WASM (`tests/wasm.rs`) tests.

#![allow(dead_code)]

use std::io::Write;

use flate2::{write::DeflateEncoder, Compression};
use rand_core::{Infallible, TryCryptoRng, TryRng};

use pentimento_core::container::format::{
    open_vault, seal_shamir, seal_single, verify_partial_shares, KdfDecodeMode, CONTAINER_MAGIC,
    CONTAINER_VERSION, SUITE_ARGON2_XCHACHA20,
};
use pentimento_core::container::payload::{
    Bip39WalletPayload, FilePayload, Payload, SecretTextPayload, PAYLOAD_KIND_SHAMIR,
    PAYLOAD_KIND_TEXT, PAYLOAD_KIND_WALLET,
};
use pentimento_core::crypto::symmetric::{derive_vault_keys, encrypt_aead, KdfProfile};
use pentimento_core::stego::image_io::{
    canonical_pixel_hash, decode_vault_png, encode_cover_png, CoverColorType, CoverImage,
    PreservedPngChunks,
};
use pentimento_core::stego::scatter::{
    bootstrap_slots, embed_lsb_match, extract_lsb, map_remaining, ChaCha20WordStream,
    EligibleIndexMap, PixelShuffle, BOOTSTRAP_BYTES, BOOTSTRAP_PIXELS,
};
use pentimento_core::CoreError;

/// Fast KDF profile for general tests when `test-utils` is enabled; falls back to
/// `WasmInteractive` under default features so tests compile in all feature combinations.
#[cfg(feature = "test-utils")]
pub const FAST_KDF: KdfProfile = KdfProfile::FastTest;
#[cfg(not(feature = "test-utils"))]
pub const FAST_KDF: KdfProfile = KdfProfile::WasmInteractive;

/// Cross-architecture deterministic RFC 8439 ChaCha20 CSPRNG backed by `ChaCha20WordStream`.
pub struct SeededChaCha20Rng {
    stream: ChaCha20WordStream,
}

impl SeededChaCha20Rng {
    #[must_use]
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            stream: ChaCha20WordStream::new(&seed),
        }
    }
}

impl TryRng for SeededChaCha20Rng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.stream.next_u32())
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let lo = u64::from(self.stream.next_u32());
        let hi = u64::from(self.stream.next_u32());
        Ok(lo | (hi << 32))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        let (chunks, rem) = dst.as_chunks_mut::<4>();
        for chunk in chunks {
            *chunk = self.stream.next_u32().to_le_bytes();
        }
        if !rem.is_empty() {
            let word = self.stream.next_u32().to_le_bytes();
            rem.copy_from_slice(&word[..rem.len()]);
        }
        Ok(())
    }
}

impl TryCryptoRng for SeededChaCha20Rng {}

/// Deterministically generates a synthetic RGB8 cover image with rich non-flat pixel values.
#[must_use]
pub fn make_rgb_cover(width: u32, height: u32, variant: u8) -> CoverImage {
    let total = (width as usize) * (height as usize);
    let mut pixels = Vec::with_capacity(total * 3);
    for y in 0..height {
        for x in 0..width {
            let r =
                ((x.wrapping_mul(17) ^ y.wrapping_mul(31) ^ u32::from(variant).wrapping_mul(53))
                    & 0xFF) as u8;
            let g = ((x.wrapping_mul(23).wrapping_add(y.wrapping_mul(13))
                ^ u32::from(variant).wrapping_mul(97))
                & 0xFF) as u8;
            let b = ((x.wrapping_mul(7).wrapping_add(y.wrapping_mul(41))
                ^ u32::from(variant).wrapping_mul(19))
                & 0xFF) as u8;
            pixels.extend_from_slice(&[r, g, b]);
        }
    }
    CoverImage {
        width,
        height,
        color_type: CoverColorType::Rgb8,
        pixels,
        chunks: PreservedPngChunks::default(),
        warnings: Vec::new(),
    }
}

/// Deterministically generates a synthetic RGBA8 cover image where some pixels have `alpha == 0`.
#[must_use]
pub fn make_rgba_cover_with_transparency(width: u32, height: u32, variant: u8) -> CoverImage {
    let total = (width as usize) * (height as usize);
    let mut pixels = Vec::with_capacity(total * 4);
    for y in 0..height {
        for x in 0..width {
            let linear = y * width + x;
            let r =
                ((x.wrapping_mul(19) ^ y.wrapping_mul(29) ^ u32::from(variant).wrapping_mul(43))
                    & 0xFF) as u8;
            let g = ((x.wrapping_mul(11).wrapping_add(y.wrapping_mul(37))
                ^ u32::from(variant).wrapping_mul(71))
                & 0xFF) as u8;
            let b = ((x.wrapping_mul(5).wrapping_add(y.wrapping_mul(47))
                ^ u32::from(variant).wrapping_mul(13))
                & 0xFF) as u8;
            // Make ~20% of pixels fully transparent (alpha == 0).
            let a = if linear.is_multiple_of(5) {
                0
            } else if linear.is_multiple_of(7) {
                128
            } else {
                255
            };
            pixels.extend_from_slice(&[r, g, b, a]);
        }
    }
    CoverImage {
        width,
        height,
        color_type: CoverColorType::Rgba8,
        pixels,
        chunks: PreservedPngChunks::default(),
        warnings: Vec::new(),
    }
}

#[must_use]
pub fn to_hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use core::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Helper: extract raw `(bootstrap_bytes, stage_a_ct, stage_b_ct)` directly from a decoded
/// vault `CoverImage` given the vault password and KDF profile, using the normative spec layout.
pub fn extract_raw_container_bitstream(
    img: &CoverImage,
    password: &str,
    kdf: KdfProfile,
) -> ([u8; BOOTSTRAP_BYTES], [u8; 32], Vec<u8>) {
    let index_map = EligibleIndexMap::from_cover(img);
    let eligible = index_map.eligible_count();
    let bs_slots = bootstrap_slots(img.width, img.height, eligible);

    let mut bootstrap = [0u8; BOOTSTRAP_BYTES];
    for bit_idx in 0..(BOOTSTRAP_BYTES * 8) {
        let off = index_map.pixel_offset(bs_slots[bit_idx / 3]) + (bit_idx % 3);
        let bit = extract_lsb(img.pixels[off]);
        bootstrap[bit_idx / 8] |= bit << (7 - (bit_idx % 8));
    }

    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    salt.copy_from_slice(&bootstrap[0..16]);
    nonce.copy_from_slice(&bootstrap[16..40]);

    let keys = derive_vault_keys(password, &salt, kdf).expect("derive keys");
    let mut sorted_bs = bs_slots;
    sorted_bs.sort_unstable();
    let remaining = (eligible - BOOTSTRAP_PIXELS as u64) as u32;
    let mut shuffle = PixelShuffle::new(remaining, keys.k_stego());

    let mut stage_a_ct = [0u8; 32];
    let mut first_two_b_bits = [0u8; 2];
    for step in 0..86usize {
        let logical = map_remaining(shuffle.next_index(), &sorted_bs);
        let off = index_map.pixel_offset(logical);
        for ch in 0..3usize {
            let slot_bit = step * 3 + ch;
            let bit = extract_lsb(img.pixels[off + ch]);
            if slot_bit < 256 {
                stage_a_ct[slot_bit / 8] |= bit << (7 - (slot_bit % 8));
            } else {
                first_two_b_bits[slot_bit - 256] = bit;
            }
        }
    }

    let mut stage_a_aad = [0u8; 56];
    stage_a_aad[0..40].copy_from_slice(&bootstrap);
    stage_a_aad[40..44].copy_from_slice(&img.width.to_le_bytes());
    stage_a_aad[44..48].copy_from_slice(&img.height.to_le_bytes());
    stage_a_aad[48..56].copy_from_slice(&eligible.to_le_bytes());

    let stage_a_pt = pentimento_core::crypto::symmetric::decrypt_aead(
        keys.k_hdr(),
        &nonce,
        &stage_a_aad,
        &stage_a_ct,
    )
    .expect("Stage A decrypt");
    let body_len =
        u32::from_le_bytes([stage_a_pt[8], stage_a_pt[9], stage_a_pt[10], stage_a_pt[11]]);

    let stage_b_ct_len = (body_len as usize) + 16;
    let total_keyed_bits = (32u64 + u64::from(body_len) + 16u64) * 8;
    let needed_pixels = total_keyed_bits.div_ceil(3) as usize;
    let mut stage_b_ct = vec![0u8; stage_b_ct_len];
    stage_b_ct[0] |= (first_two_b_bits[0] << 7) | (first_two_b_bits[1] << 6);

    let mut b_bit = 2usize;
    let total_b_bits = stage_b_ct_len * 8;
    for _ in 86..needed_pixels {
        let logical = map_remaining(shuffle.next_index(), &sorted_bs);
        let off = index_map.pixel_offset(logical);
        for ch in 0..3usize {
            if b_bit >= total_b_bits {
                break;
            }
            let bit = extract_lsb(img.pixels[off + ch]);
            stage_b_ct[b_bit / 8] |= bit << (7 - (b_bit % 8));
            b_bit += 1;
        }
    }

    (bootstrap, stage_a_ct, stage_b_ct)
}

/// Helper: forge a raw v1 vault PNG with custom Stage A header bytes and Stage B plaintext bytes.
/// Used to test `UnsupportedVersion`, reserved flags, decompression bombs, and trailing deflate bytes.
pub fn forge_custom_container_png(
    cover: &CoverImage,
    password: &str,
    kdf: KdfProfile,
    stage_a_plaintext: [u8; 16],
    stage_b_plaintext: &[u8],
    seed: [u8; 32],
) -> Vec<u8> {
    let mut rng = SeededChaCha20Rng::from_seed(seed);
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    let mut tb_seed = [0u8; 32];
    rng.try_fill_bytes(&mut salt).unwrap();
    rng.try_fill_bytes(&mut nonce).unwrap();
    rng.try_fill_bytes(&mut tb_seed).unwrap();

    let mut bootstrap = [0u8; BOOTSTRAP_BYTES];
    bootstrap[0..16].copy_from_slice(&salt);
    bootstrap[16..40].copy_from_slice(&nonce);

    let keys = derive_vault_keys(password, &salt, kdf).expect("derive keys");
    let mut img = cover.clone();
    let index_map = EligibleIndexMap::from_cover(&img);
    let eligible = index_map.eligible_count();

    let mut stage_a_aad = [0u8; 56];
    stage_a_aad[0..40].copy_from_slice(&bootstrap);
    stage_a_aad[40..44].copy_from_slice(&img.width.to_le_bytes());
    stage_a_aad[44..48].copy_from_slice(&img.height.to_le_bytes());
    stage_a_aad[48..56].copy_from_slice(&eligible.to_le_bytes());

    let stage_a_ct =
        encrypt_aead(keys.k_hdr(), &nonce, &stage_a_aad, &stage_a_plaintext).expect("enc A");
    assert_eq!(stage_a_ct.len(), 32);

    let mut stage_b_aad = [0u8; 88];
    stage_b_aad[0..56].copy_from_slice(&stage_a_aad);
    stage_b_aad[56..88].copy_from_slice(&stage_a_ct);

    let stage_b_ct =
        encrypt_aead(keys.k_body(), &nonce, &stage_b_aad, stage_b_plaintext).expect("enc B");

    let mut tb = ChaCha20WordStream::new(&tb_seed);
    let bs_slots = bootstrap_slots(img.width, img.height, eligible);
    for bit_idx in 0..(BOOTSTRAP_BYTES * 8) {
        let target = (bootstrap[bit_idx / 8] >> (7 - (bit_idx % 8))) & 1;
        let off = index_map.pixel_offset(bs_slots[bit_idx / 3]) + (bit_idx % 3);
        img.pixels[off] = embed_lsb_match(img.pixels[off], target, &mut tb);
    }

    let mut sorted_bs = bs_slots;
    sorted_bs.sort_unstable();
    let remaining = (eligible - BOOTSTRAP_PIXELS as u64) as u32;
    let mut keyed_bytes = Vec::with_capacity(stage_a_ct.len() + stage_b_ct.len());
    keyed_bytes.extend_from_slice(&stage_a_ct);
    keyed_bytes.extend_from_slice(&stage_b_ct);

    let total_bits = keyed_bytes.len() * 8;
    let needed_pixels = total_bits.div_ceil(3) as u32;
    let mut shuffle = PixelShuffle::new_for_count(remaining, needed_pixels, keys.k_stego());
    let mut bit_idx = 0usize;
    for _ in 0..needed_pixels {
        let logical = map_remaining(shuffle.next_index(), &sorted_bs);
        let off = index_map.pixel_offset(logical);
        for ch in 0..3 {
            if bit_idx >= total_bits {
                break;
            }
            let target = (keyed_bytes[bit_idx / 8] >> (7 - (bit_idx % 8))) & 1;
            img.pixels[off + ch] = embed_lsb_match(img.pixels[off + ch], target, &mut tb);
            bit_idx += 1;
        }
    }

    encode_cover_png(&img, false).expect("encode forged PNG")
}

/// Helper: flip the LSB of a specific keyed draw pixel/channel in an encoded vault PNG.
pub fn flip_keyed_pixel_lsb(
    png_bytes: &[u8],
    password: &str,
    kdf: KdfProfile,
    keyed_draw_index: usize,
    channel: usize,
) -> Vec<u8> {
    let mut img = decode_vault_png(png_bytes).expect("decode vault PNG");
    let index_map = EligibleIndexMap::from_cover(&img);
    let eligible = index_map.eligible_count();
    let bs_slots = bootstrap_slots(img.width, img.height, eligible);

    let mut bootstrap = [0u8; BOOTSTRAP_BYTES];
    for bit_idx in 0..(BOOTSTRAP_BYTES * 8) {
        let off = index_map.pixel_offset(bs_slots[bit_idx / 3]) + (bit_idx % 3);
        let bit = extract_lsb(img.pixels[off]);
        bootstrap[bit_idx / 8] |= bit << (7 - (bit_idx % 8));
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&bootstrap[0..16]);

    let keys = derive_vault_keys(password, &salt, kdf).expect("derive keys");
    let mut sorted_bs = bs_slots;
    sorted_bs.sort_unstable();
    let remaining = (eligible - BOOTSTRAP_PIXELS as u64) as u32;
    let mut shuffle = PixelShuffle::new(remaining, keys.k_stego());

    let mut target_logical = 0u32;
    for step in 0..=keyed_draw_index {
        let rem = shuffle.next_index();
        if step == keyed_draw_index {
            target_logical = map_remaining(rem, &sorted_bs);
        }
    }
    let off = index_map.pixel_offset(target_logical) + channel;
    img.pixels[off] ^= 1;
    encode_cover_png(&img, false).expect("re-encode tampered PNG")
}

// ============================================================================
// Shared Cross-Arch Golden Vector & Container Assertions (Native + 32-bit WASM)
// ============================================================================

/// Pinned cross-architecture golden vector BLAKE3 hash of the decoded canonical pixel buffer
/// (`width || height || color_type || pixels`) for `run_v1_cross_arch_golden_vector`.
///
/// Computed with `KdfProfile::WasmInteractive`, seeded RFC 8439 ChaCha20 RNG (`[0x42; 32]`),
/// synthetic 20x20 RGB8 cover (`variant = 7`), and canonical 24-word `Bip39Wallet`.
pub const GOLDEN_PIXEL_BUFFER_BLAKE3_HEX: &str =
    "ff2c62b093220d100106d82e0f8f05bf1e91e680f4d2b249bd669d31ff1f7696";

/// Pinned cross-architecture golden vector Stage A ciphertext (32 bytes = 64 hex chars).
pub const GOLDEN_STAGE_A_CT_HEX: &str =
    "b06d8bd11bded5b377193abe3d876c40c6423d39e2a1236d8a4949dc36656190";

/// Pinned cross-architecture golden vector Stage B ciphertext (65 bytes = 130 hex chars).
pub const GOLDEN_STAGE_B_CT_HEX: &str =
    "90ebc459ba013d48eeee44ba1530b313624c3e0dd02c153cf3b6deac211068c2b29a23f61897dfa782d4788cfa1c9a291264337a5ceb0d1b5c996452852da74c53";

/// Executes the frozen `v1` cross-architecture golden vector test.
/// Runs identically on 64-bit native and 32-bit `wasm32-unknown-unknown`.
pub fn run_v1_cross_arch_golden_vector() {
    let cover = make_rgb_cover(20, 20, 7);
    // 24-word high-entropy BIP-39 wallet (4 + 32 + 1 + 4 + 2 + 4 + 2 = 49 bytes <= 61-byte 20x20 capacity).
    // Incompressible so the pinned Stage A/B bytes are completely independent of DEFLATE/PNG encoder versions.
    let entropy = *blake3::hash(b"pentimento-v1-golden-wallet-entropy").as_bytes();
    let payload = Payload::Bip39Wallet(Bip39WalletPayload {
        entropy: entropy.to_vec(),
        passphrase: None,
        label: "k9".into(),
        notes: "z3".into(),
    });
    let password = "correct-horse-battery-staple-v1";
    let seed = [0x42u8; 32];
    let mut rng = SeededChaCha20Rng::from_seed(seed);

    let (png_bytes, report) = seal_single(
        &cover,
        &payload,
        password,
        KdfProfile::WasmInteractive,
        false,
        &mut rng,
    )
    .expect("golden vector seal_single must succeed");

    assert_eq!(report.eligible_pixels, 400);
    assert_eq!(report.kdf_profile, KdfProfile::WasmInteractive);
    assert!(
        !report.compressed,
        "high-entropy 49-byte wallet payload must remain uncompressed (DEFLATE-version independent)"
    );

    // Independent spec verification of Stage A and Stage B ciphertexts from the same seeded RNG.
    let mut ref_rng = SeededChaCha20Rng::from_seed(seed);
    let mut ref_salt = [0u8; 16];
    let mut ref_nonce = [0u8; 24];
    let mut ref_tb = [0u8; 32];
    ref_rng.try_fill_bytes(&mut ref_salt).unwrap();
    ref_rng.try_fill_bytes(&mut ref_nonce).unwrap();
    ref_rng.try_fill_bytes(&mut ref_tb).unwrap();

    let mut ref_bootstrap = [0u8; BOOTSTRAP_BYTES];
    ref_bootstrap[0..16].copy_from_slice(&ref_salt);
    ref_bootstrap[16..40].copy_from_slice(&ref_nonce);

    let ref_keys =
        derive_vault_keys(password, &ref_salt, KdfProfile::WasmInteractive).expect("ref keys");
    let ref_raw = payload.encode().expect("ref encode");
    assert_eq!(ref_raw.len(), 49);

    let mut ref_aad_a = [0u8; 56];
    ref_aad_a[0..40].copy_from_slice(&ref_bootstrap);
    ref_aad_a[40..44].copy_from_slice(&20u32.to_le_bytes());
    ref_aad_a[44..48].copy_from_slice(&20u32.to_le_bytes());
    ref_aad_a[48..56].copy_from_slice(&400u64.to_le_bytes());

    let ref_hdr = build_stage_a_header(
        CONTAINER_VERSION,
        SUITE_ARGON2_XCHACHA20,
        PAYLOAD_KIND_WALLET,
        0,
        49,
        49,
    );
    let ref_stage_a_ct =
        encrypt_aead(ref_keys.k_hdr(), &ref_nonce, &ref_aad_a, &ref_hdr).expect("ref enc A");

    let mut ref_aad_b = [0u8; 88];
    ref_aad_b[0..56].copy_from_slice(&ref_aad_a);
    ref_aad_b[56..88].copy_from_slice(&ref_stage_a_ct);
    let ref_stage_b_ct =
        encrypt_aead(ref_keys.k_body(), &ref_nonce, &ref_aad_b, &ref_raw).expect("ref enc B");

    // Decode PNG back to raw pixels (independent of PNG encoder zlib framing).
    let decoded_img = decode_vault_png(&png_bytes).expect("decode golden PNG");
    assert_eq!(decoded_img.width, 20);
    assert_eq!(decoded_img.height, 20);
    assert_eq!(decoded_img.color_type, CoverColorType::Rgb8);

    // Verify extracted bootstrap, Stage A, and Stage B match independent spec calculation.
    let (bootstrap, stage_a_ct, stage_b_ct) =
        extract_raw_container_bitstream(&decoded_img, password, KdfProfile::WasmInteractive);
    assert_eq!(bootstrap, ref_bootstrap);
    assert_eq!(stage_a_ct.as_slice(), ref_stage_a_ct.as_slice());
    assert_eq!(stage_b_ct.as_slice(), ref_stage_b_ct.as_slice());

    // Verify exact decoded pixel-buffer BLAKE3 hash and pinned Stage A / Stage B hex constants.
    let pixel_hash_hex = to_hex_lower(&canonical_pixel_hash(&decoded_img));
    let stage_a_hex = to_hex_lower(&stage_a_ct);
    let stage_b_hex = to_hex_lower(&stage_b_ct);
    assert_eq!(
        pixel_hash_hex, GOLDEN_PIXEL_BUFFER_BLAKE3_HEX,
        "decoded pixel-buffer BLAKE3 hash mismatch\n  pixel_hash = {pixel_hash_hex}\n  stage_a    = {stage_a_hex}\n  stage_b    = {stage_b_hex}"
    );
    assert_eq!(
        stage_a_hex, GOLDEN_STAGE_A_CT_HEX,
        "Stage A ciphertext mismatch (got {stage_a_hex})"
    );
    assert_eq!(
        stage_b_hex, GOLDEN_STAGE_B_CT_HEX,
        "Stage B ciphertext mismatch (got {stage_b_hex})"
    );

    // Verify slot 320 (B channel of 107th bootstrap pixel, draw index 106) is left untouched.
    let bs_slots = bootstrap_slots(cover.width, cover.height, 400);
    let slot_320_off = EligibleIndexMap::from_cover(&cover).pixel_offset(bs_slots[106]) + 2;
    assert_eq!(
        decoded_img.pixels[slot_320_off], cover.pixels[slot_320_off],
        "bootstrap slot 320 (B channel of draw index 106) must remain untouched"
    );

    // Verify every channel in the entire image changed by at most ±1 (1LSB matching only).
    for (orig, stego) in cover.pixels.iter().zip(decoded_img.pixels.iter()) {
        assert!(
            orig.abs_diff(*stego) <= 1,
            "±1 LSB matching must never change a channel by more than 1"
        );
    }

    // Round-trip open via Explicit(WasmInteractive).
    let (opened, shamir_info) = open_vault(
        &[png_bytes.as_slice()],
        password,
        KdfDecodeMode::Explicit(KdfProfile::WasmInteractive),
    )
    .expect("open golden vault with explicit WasmInteractive");
    assert_eq!(opened, payload);
    assert!(shamir_info.is_none());
}

/// Executes single-image round-trip across all payload kinds (`Bip39Wallet`, `SecretText`, `File`).
pub fn run_single_roundtrip_smoke() {
    let cover = make_rgb_cover(64, 64, 1);
    let password = "smoke-test-password-1234";
    let mut rng = SeededChaCha20Rng::from_seed([0x11; 32]);

    let high_entropy = *blake3::hash(b"smoke-wallet-entropy").as_bytes();
    let mut random_file_data = vec![0u8; 128];
    rng.try_fill_bytes(&mut random_file_data).unwrap();

    let cases = [
        (
            Payload::Bip39Wallet(Bip39WalletPayload {
                entropy: high_entropy.to_vec(),
                passphrase: None,
                label: "w24".into(),
                notes: "ok".into(),
            }),
            false,
        ),
        (
            Payload::SecretText(SecretTextPayload {
                label: "note".into(),
                text: "short".into(),
            }),
            false,
        ),
        (
            Payload::File(FilePayload {
                filename: "compressible.txt".into(),
                data: vec![b'Z'; 1024],
            }),
            true,
        ),
        (
            Payload::File(FilePayload {
                filename: "incompressible.bin".into(),
                data: random_file_data,
            }),
            false,
        ),
    ];

    for (payload, expect_compressed) in cases {
        let (png, report) = seal_single(&cover, &payload, password, FAST_KDF, false, &mut rng)
            .expect("seal_single smoke");
        assert_eq!(report.compressed, expect_compressed);
        let (opened, info) = open_vault(
            &[png.as_slice()],
            password,
            KdfDecodeMode::Explicit(FAST_KDF),
        )
        .expect("open_vault smoke");
        assert_eq!(opened, payload);
        assert!(info.is_none());
    }
}

/// Executes 2-of-3 Shamir vault round-trip, over-threshold `k > M` inconsistency detection,
/// and `verify_partial_shares` checks.
pub fn run_shamir_roundtrip_and_partial_verify() {
    let covers = vec![
        make_rgb_cover(40, 40, 10),
        make_rgb_cover(40, 40, 20),
        make_rgb_cover(40, 40, 30),
    ];
    let payload = Payload::Bip39Wallet(Bip39WalletPayload {
        entropy: vec![0x55; 24],
        passphrase: Some("shamir-25th".into()),
        label: "split-vault".into(),
        notes: "2-of-3 split across covers".into(),
    });
    let password = "shamir-vault-password-2026";
    let mut rng = SeededChaCha20Rng::from_seed([0x33; 32]);

    let (share_pngs, vault_id, reports) =
        seal_shamir(&covers, &payload, password, 2, FAST_KDF, false, &mut rng)
            .expect("seal_shamir 2-of-3 must succeed");
    assert_eq!(share_pngs.len(), 3);
    assert_eq!(reports.len(), 3);
    for r in &reports {
        assert!(
            !r.compressed,
            "outer Stage B compression must be disabled on ShamirShare"
        );
        assert_eq!(r.eligible_pixels, 1600);
    }

    // Any 2 of 3 shares recover exact payload.
    for (a, b) in [(0, 1), (0, 2), (1, 2)] {
        let (opened, meta) = open_vault(
            &[share_pngs[a].as_slice(), share_pngs[b].as_slice()],
            password,
            KdfDecodeMode::Explicit(FAST_KDF),
        )
        .expect("2-of-3 open_vault must succeed");
        assert_eq!(opened, payload);
        let info = meta.expect("Shamir open must return PartialShareInfo metadata");
        assert_eq!(info.vault_id, vault_id);
        assert_eq!(info.threshold, 2);
        assert_eq!(info.total, 3);
    }

    // All 3 shares recover exact payload.
    let (opened_all, _) = open_vault(
        &[
            share_pngs[0].as_slice(),
            share_pngs[1].as_slice(),
            share_pngs[2].as_slice(),
        ],
        password,
        KdfDecodeMode::Explicit(FAST_KDF),
    )
    .expect("3-of-3 open_vault must succeed");
    assert_eq!(opened_all, payload);

    // 1 share alone fails open_vault with InsufficientShares.
    assert_eq!(
        open_vault(
            &[share_pngs[0].as_slice()],
            password,
            KdfDecodeMode::Explicit(FAST_KDF)
        ),
        Err(CoreError::InsufficientShares {
            provided: 1,
            required: 2,
        })
    );

    // verify_partial_shares succeeds on 1 share.
    let partial = verify_partial_shares(
        &[share_pngs[1].as_slice()],
        password,
        KdfDecodeMode::Explicit(FAST_KDF),
    )
    .expect("verify_partial_shares on 1 share must succeed");
    assert_eq!(partial.len(), 1);
    assert_eq!(partial[0].vault_id, vault_id);
    assert_eq!(partial[0].threshold, 2);
    assert_eq!(partial[0].total, 3);
    assert_eq!(partial[0].index, 2);

    // verify_partial_shares rejects k >= M (2 shares for threshold 2).
    assert!(matches!(
        verify_partial_shares(
            &[share_pngs[0].as_slice(), share_pngs[1].as_slice()],
            password,
            KdfDecodeMode::Explicit(FAST_KDF)
        ),
        Err(CoreError::ShamirMetadataMismatch(_))
    ));

    // verify_partial_shares rejects a non-split vault image.
    let (single_png, _) =
        seal_single(&covers[0], &payload, password, FAST_KDF, false, &mut rng).unwrap();
    assert!(matches!(
        verify_partial_shares(
            &[single_png.as_slice()],
            password,
            KdfDecodeMode::Explicit(FAST_KDF)
        ),
        Err(CoreError::ShamirMetadataMismatch(_))
    ));

    // Corrupt share 3's inner share_bytes while keeping its own AEAD valid -> 3-share open MUST fail with InconsistentShare!
    let mut forged_share_3 = open_raw_shamir_share(&share_pngs[2], password, FAST_KDF);
    forged_share_3.share_bytes[0] ^= 0x01;
    let forged_raw = Payload::ShamirShare(forged_share_3).encode().unwrap();
    let mut hdr = [0u8; 16];
    hdr[0..4].copy_from_slice(&CONTAINER_MAGIC);
    hdr[4] = CONTAINER_VERSION;
    hdr[5] = SUITE_ARGON2_XCHACHA20;
    hdr[6] = PAYLOAD_KIND_SHAMIR;
    hdr[7] = 0;
    hdr[8..12].copy_from_slice(&(forged_raw.len() as u32).to_le_bytes());
    hdr[12..16].copy_from_slice(&(forged_raw.len() as u32).to_le_bytes());
    let inconsistent_png =
        forge_custom_container_png(&covers[2], password, FAST_KDF, hdr, &forged_raw, [0x99; 32]);

    assert_eq!(
        open_vault(
            &[
                share_pngs[0].as_slice(),
                share_pngs[1].as_slice(),
                inconsistent_png.as_slice(),
            ],
            password,
            KdfDecodeMode::Explicit(FAST_KDF),
        ),
        Err(CoreError::InconsistentShare)
    );
}

/// Helper: extract & decrypt a single ShamirSharePayload from a vault PNG for forging tests.
fn open_raw_shamir_share(
    png_bytes: &[u8],
    password: &str,
    kdf: KdfProfile,
) -> pentimento_core::container::payload::ShamirSharePayload {
    let img = decode_vault_png(png_bytes).expect("decode share PNG");
    let (bootstrap, stage_a_ct, stage_b_ct) = extract_raw_container_bitstream(&img, password, kdf);
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    salt.copy_from_slice(&bootstrap[0..16]);
    nonce.copy_from_slice(&bootstrap[16..40]);
    let keys = derive_vault_keys(password, &salt, kdf).expect("derive keys");
    let eligible = EligibleIndexMap::from_cover(&img).eligible_count();

    let mut stage_b_aad = [0u8; 88];
    stage_b_aad[0..40].copy_from_slice(&bootstrap);
    stage_b_aad[40..44].copy_from_slice(&img.width.to_le_bytes());
    stage_b_aad[44..48].copy_from_slice(&img.height.to_le_bytes());
    stage_b_aad[48..56].copy_from_slice(&eligible.to_le_bytes());
    stage_b_aad[56..88].copy_from_slice(&stage_a_ct);

    let pt = pentimento_core::crypto::symmetric::decrypt_aead(
        keys.k_body(),
        &nonce,
        &stage_b_aad,
        &stage_b_ct,
    )
    .expect("decrypt share Stage B");
    match Payload::decode(PAYLOAD_KIND_SHAMIR, &pt).expect("decode share payload") {
        Payload::ShamirShare(ref s) => s.clone(),
        _ => panic!("expected ShamirShare"),
    }
}

/// Helper to build a raw RFC 1951 DEFLATE stream for test fixtures.
pub fn deflate_raw(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut enc = DeflateEncoder::new(&mut out, Compression::new(6));
    enc.write_all(input).unwrap();
    enc.finish().unwrap();
    out
}

/// Helper to build a valid Stage A header plaintext array.
#[must_use]
pub fn build_stage_a_header(
    version: u8,
    suite: u8,
    payload_kind: u8,
    flags: u8,
    body_len: u32,
    uncompressed_len: u32,
) -> [u8; 16] {
    let mut hdr = [0u8; 16];
    hdr[0..4].copy_from_slice(&CONTAINER_MAGIC);
    hdr[4] = version;
    hdr[5] = suite;
    hdr[6] = payload_kind;
    hdr[7] = flags;
    hdr[8..12].copy_from_slice(&body_len.to_le_bytes());
    hdr[12..16].copy_from_slice(&uncompressed_len.to_le_bytes());
    hdr
}

/// Helper to build a simple valid SecretText raw wire payload.
#[must_use]
pub fn sample_text_raw(text: &str) -> Vec<u8> {
    Payload::SecretText(SecretTextPayload {
        label: "lbl".into(),
        text: text.into(),
    })
    .encode()
    .unwrap()
    .to_vec()
}

pub const SAMPLE_TEXT_KIND: u8 = PAYLOAD_KIND_TEXT;
pub const SAMPLE_WALLET_KIND: u8 = PAYLOAD_KIND_WALLET;

// ============================================================================
// Stage 2 (`v2`) Cross-Arch Golden Vectors & Unified Parity Helpers
// ============================================================================

/// Pinned cross-architecture golden canonical pixel hash for `v2` single password drop.
pub const GOLDEN_V2_PASSWORD_PIXEL_BLAKE3_HEX: &str =
    "420c15bec4a019d6eba71606651b6170cb9904fbf1f7f53091ed7b259d103e32";

/// Pinned cross-architecture golden canonical pixel hash for `v2` deniable dual-layer drop.
pub const GOLDEN_V2_DENIABLE_PIXEL_BLAKE3_HEX: &str =
    "46abf114f0f7296137cbbbebb6ba524da014bf3f53031b810a5cae395919e4ae";

/// Pinned cross-architecture golden canonical pixel hash for `v2` ML-KEM-1024 drop.
#[cfg(feature = "pq-kem")]
pub const GOLDEN_V2_KEM_PIXEL_BLAKE3_HEX: &str =
    "fc357637f6aea5c5cd08ebe708fc9ea5d4876488226fdb79bbf22a91f2def00e";

/// Executes the `v2` password single-layer cross-architecture golden vector test.
/// Runs identically on 64-bit native and 32-bit `wasm32-unknown-unknown` under all feature sets.
pub fn run_v2_password_cross_arch_golden_vector() {
    use pentimento_core::container::drop_format::{
        open_password_container, seal_drop_password, verify_password_container, OpenedContainer,
        VerifiedContainer,
    };

    let cover = make_rgb_cover(64, 64, 17);
    let payload = Payload::SecretText(SecretTextPayload {
        label: "v2g".into(),
        text: "v2-password-golden-incompressible-x9q7".into(),
    });
    let password = "v2-golden-password-2026";
    let mut rng = SeededChaCha20Rng::from_seed([0x51u8; 32]);

    let (png_bytes, report) = seal_drop_password(
        &cover,
        &payload,
        password,
        KdfProfile::WasmInteractive,
        false,
        &mut rng,
    )
    .expect("seal v2 password golden");
    assert!(!report.compressed);
    assert_eq!(report.eligible_pixels, 64 * 64);

    let decoded_img = decode_vault_png(&png_bytes).expect("decode v2 password golden PNG");
    let pixel_hash_hex = to_hex_lower(&canonical_pixel_hash(&decoded_img));
    assert_eq!(
        pixel_hash_hex, GOLDEN_V2_PASSWORD_PIXEL_BLAKE3_HEX,
        "v2 password golden pixel hash mismatch (got {pixel_hash_hex})"
    );

    let opened = open_password_container(
        &[png_bytes.as_slice()],
        password,
        KdfDecodeMode::Explicit(KdfProfile::WasmInteractive),
    )
    .expect("open v2 password golden");
    assert_eq!(
        opened,
        OpenedContainer::DropV2 {
            payload,
            kdf_profile: KdfProfile::WasmInteractive,
        }
    );

    let verified = verify_password_container(
        &[png_bytes.as_slice()],
        password,
        KdfDecodeMode::Explicit(KdfProfile::WasmInteractive),
        false,
    )
    .expect("verify v2 password golden");
    assert_eq!(
        verified,
        VerifiedContainer::Full {
            format_version: 2,
            payload_kind: PAYLOAD_KIND_TEXT,
            label: Some("v2g".into()),
            filename: None,
            word_count: None,
            kdf_profile: KdfProfile::WasmInteractive,
            share_meta: None,
            valid_share_count: 0,
        }
    );
}

/// Executes the `v2` deniable dual-layer cross-architecture golden vector test.
/// Runs identically on 64-bit native and 32-bit `wasm32-unknown-unknown` under all feature sets.
pub fn run_v2_deniable_cross_arch_golden_vector() {
    use pentimento_core::container::drop_format::{
        open_password_container, seal_drop_deniable, OpenedContainer,
    };

    let cover = make_rgb_cover(64, 64, 19);
    let decoy = Payload::SecretText(SecretTextPayload {
        label: "d1".into(),
        text: "k3m9z7q1".into(),
    });
    let real = Payload::File(FilePayload {
        filename: "r.bin".into(),
        data: blake3::hash(b"v2-deniable-golden-real-bytes")
            .as_bytes()
            .to_vec(),
    });
    let decoy_pw = "v2-golden-decoy-pw";
    let real_pw = "v2-golden-real-pw";
    let mut rng = SeededChaCha20Rng::from_seed([0x52u8; 32]);

    let (png_bytes, report) = seal_drop_deniable(
        &cover,
        &decoy,
        decoy_pw,
        &real,
        real_pw,
        KdfProfile::WasmInteractive,
        false,
        &mut rng,
    )
    .expect("seal v2 deniable golden");
    assert!(!report.compressed);
    assert_eq!(report.hidden_compressed, Some(false));

    let decoded_img = decode_vault_png(&png_bytes).expect("decode v2 deniable golden PNG");
    let pixel_hash_hex = to_hex_lower(&canonical_pixel_hash(&decoded_img));
    assert_eq!(
        pixel_hash_hex, GOLDEN_V2_DENIABLE_PIXEL_BLAKE3_HEX,
        "v2 deniable golden pixel hash mismatch (got {pixel_hash_hex})"
    );

    assert_eq!(
        open_password_container(
            &[png_bytes.as_slice()],
            decoy_pw,
            KdfDecodeMode::Explicit(KdfProfile::WasmInteractive),
        )
        .expect("open v2 deniable decoy"),
        OpenedContainer::DropV2 {
            payload: decoy,
            kdf_profile: KdfProfile::WasmInteractive,
        }
    );
    assert_eq!(
        open_password_container(
            &[png_bytes.as_slice()],
            real_pw,
            KdfDecodeMode::Explicit(KdfProfile::WasmInteractive),
        )
        .expect("open v2 deniable real"),
        OpenedContainer::DropV2 {
            payload: real,
            kdf_profile: KdfProfile::WasmInteractive,
        }
    );
}

/// Executes the `v2` ML-KEM-1024 drop cross-architecture golden vector test.
/// Runs identically on 64-bit native and 32-bit `wasm32-unknown-unknown`.
#[cfg(feature = "pq-kem")]
pub fn run_v2_kem_cross_arch_golden_vector() {
    use pentimento_core::container::drop_format::{open_drop_kem, seal_drop_kem};
    use pentimento_core::crypto::pqc::ml_kem_1024_keygen;

    let cover = make_rgb_cover(80, 80, 23); // 6400 >= 5184
    let payload = Payload::File(FilePayload {
        filename: "kem.bin".into(),
        data: blake3::hash(b"v2-kem-golden-payload-bytes")
            .as_bytes()
            .to_vec(),
    });
    let mut key_rng = SeededChaCha20Rng::from_seed([0x53u8; 32]);
    let (ek, dk) = ml_kem_1024_keygen(&mut key_rng).expect("kem golden keygen");
    let mut seal_rng = SeededChaCha20Rng::from_seed([0x54u8; 32]);

    let (png_bytes, report) =
        seal_drop_kem(&cover, &ek, &payload, false, &mut seal_rng).expect("seal v2 kem golden");
    assert!(!report.compressed);
    assert_eq!(report.eligible_pixels, 6400);

    let decoded_img = decode_vault_png(&png_bytes).expect("decode v2 kem golden PNG");
    let pixel_hash_hex = to_hex_lower(&canonical_pixel_hash(&decoded_img));
    assert_eq!(
        pixel_hash_hex, GOLDEN_V2_KEM_PIXEL_BLAKE3_HEX,
        "v2 ML-KEM golden pixel hash mismatch (got {pixel_hash_hex})"
    );

    let opened = open_drop_kem(&png_bytes, &dk).expect("open v2 kem golden");
    assert_eq!(opened, payload);
}

/// Executes unified `v1` + `v2` open/verify and `inspect_drop_capacity` parity checks.
pub fn run_unified_v1_v2_open_and_verify_parity() {
    use pentimento_core::container::drop_format::{
        inspect_drop_capacity, open_password_container, seal_drop_deniable,
        verify_password_container, OpenedContainer, VerifiedContainer,
    };

    let c1 = make_rgb_cover(48, 48, 31);
    let c2 = make_rgb_cover(48, 48, 32);
    let c3 = make_rgb_cover(48, 48, 33);
    let pw = "unified-parity-pw-2026";
    let mut rng = SeededChaCha20Rng::from_seed([0x66u8; 32]);

    let cap = inspect_drop_capacity(&c1).expect("inspect capacity");
    assert_eq!(cap.eligible_pixels, 48 * 48);
    assert!(cap.password_v2.is_some());

    // 1. v1 single Bip39Wallet via unified open & verify.
    let wallet = Payload::Bip39Wallet(Bip39WalletPayload {
        entropy: vec![0x33; 16], // 12 words
        passphrase: None,
        label: "parity-w".into(),
        notes: String::new(),
    });
    let (v1_single_png, _) = seal_single(&c1, &wallet, pw, FAST_KDF, false, &mut rng).unwrap();
    assert_eq!(
        open_password_container(
            &[v1_single_png.as_slice()],
            pw,
            KdfDecodeMode::Explicit(FAST_KDF),
        )
        .expect("open v1 single"),
        OpenedContainer::VaultV1 {
            payload: wallet.clone(),
            kdf_profile: FAST_KDF,
            valid_share_count: 0,
            share_meta: None,
            skipped_images: Vec::new(),
        }
    );
    assert_eq!(
        verify_password_container(
            &[v1_single_png.as_slice()],
            pw,
            KdfDecodeMode::Explicit(FAST_KDF),
            false,
        )
        .expect("verify v1 single"),
        VerifiedContainer::Full {
            format_version: 1,
            payload_kind: PAYLOAD_KIND_WALLET,
            label: Some("parity-w".into()),
            filename: None,
            word_count: Some(12),
            kdf_profile: FAST_KDF,
            share_meta: None,
            valid_share_count: 0,
        }
    );

    // 2. v1 2-of-3 Shamir split via unified open & partial/full verify.
    let (shares, vault_id, _) = seal_shamir(
        &[c1.clone(), c2, c3],
        &wallet,
        pw,
        2,
        FAST_KDF,
        false,
        &mut rng,
    )
    .unwrap();
    let plain_png = encode_cover_png(&make_rgb_cover(48, 48, 39), false).unwrap();

    let opened_shamir = open_password_container(
        &[
            shares[0].as_slice(),
            shares[2].as_slice(),
            plain_png.as_slice(),
        ],
        pw,
        KdfDecodeMode::Explicit(FAST_KDF),
    )
    .expect("resilient shamir open");
    match opened_shamir {
        OpenedContainer::VaultV1 {
            payload,
            valid_share_count,
            share_meta,
            skipped_images,
            ..
        } => {
            assert_eq!(payload, wallet);
            assert_eq!(valid_share_count, 2);
            assert_eq!(share_meta.expect("meta").vault_id, vault_id);
            assert_eq!(
                skipped_images,
                vec![(2, CoreError::InvalidPasswordOrNotContainer)]
            );
        }
        other => panic!("expected VaultV1, got {other:?}"),
    }

    let partial = verify_password_container(
        &[shares[0].as_slice()],
        pw,
        KdfDecodeMode::Explicit(FAST_KDF),
        true,
    )
    .expect("partial verify");
    match partial {
        VerifiedContainer::PartialShares { shares: s, .. } => {
            assert_eq!(s.len(), 1);
            assert_eq!(s[0].vault_id, vault_id);
            assert_eq!(s[0].index, 1);
        }
        other => panic!("expected PartialShares, got {other:?}"),
    }

    // 3. v2 deniable drop via unified open & verify.
    let decoy = Payload::SecretText(SecretTextPayload {
        label: "d".into(),
        text: "decoy".into(),
    });
    let real = Payload::SecretText(SecretTextPayload {
        label: "r".into(),
        text: "real".into(),
    });
    let (v2_png, _) = seal_drop_deniable(
        &c1, &decoy, pw, &real, "other-pw", FAST_KDF, false, &mut rng,
    )
    .unwrap();
    assert_eq!(
        open_password_container(
            &[v2_png.as_slice()],
            "other-pw",
            KdfDecodeMode::Explicit(FAST_KDF)
        )
        .expect("open v2 real"),
        OpenedContainer::DropV2 {
            payload: real,
            kdf_profile: FAST_KDF,
        }
    );
    assert_eq!(
        verify_password_container(
            &[v2_png.as_slice()],
            pw,
            KdfDecodeMode::Explicit(FAST_KDF),
            false,
        )
        .expect("verify v2 decoy"),
        VerifiedContainer::Full {
            format_version: 2,
            payload_kind: PAYLOAD_KIND_TEXT,
            label: Some("d".into()),
            filename: None,
            word_count: None,
            kdf_profile: FAST_KDF,
            share_meta: None,
            valid_share_count: 0,
        }
    );
}

/// Executes armored ML-KEM-1024 public & encrypted secret keyfile round-trip checks.
#[cfg(feature = "pq-kem")]
pub fn run_armored_keyfile_roundtrip_parity() {
    use pentimento_core::crypto::keyfile::{
        decode_public_key_armored, decode_secret_key_armored, encode_public_key_armored,
        encode_secret_key_armored, inspect_secret_key_armored,
    };
    use pentimento_core::crypto::pqc::{ek_fingerprint, format_fingerprint, ml_kem_1024_keygen};

    let mut rng = SeededChaCha20Rng::from_seed([0x7Au8; 32]);
    let (ek, dk) = ml_kem_1024_keygen(&mut rng).expect("keygen");
    let fp = ek_fingerprint(&ek);
    assert_eq!(format_fingerprint(&fp).len(), 39);

    let pub_armored = encode_public_key_armored(&ek);
    let ek_decoded = decode_public_key_armored(&pub_armored).expect("decode pub");
    assert_eq!(ek_decoded, ek);

    let sec_armored = encode_secret_key_armored(&dk, "keyfile-pass-2026", FAST_KDF, &mut rng)
        .expect("encode sec");
    let info = inspect_secret_key_armored(&sec_armored).expect("inspect sec");
    assert_eq!(info.kdf_profile, FAST_KDF);
    assert_eq!(info.fingerprint, fp);

    let dk_decoded =
        decode_secret_key_armored(&sec_armored, "keyfile-pass-2026").expect("decode sec");
    assert_eq!(dk_decoded.encapsulation_key().expect("ek from dk"), ek);
}

// ============================================================================
// Stage 3 Steganalysis & Synthetic Preset Cross-Arch Golden Parity
// ============================================================================

/// Pinned cross-architecture BLAKE3 digest of `384×288` `NaturalPhoto` raw RGB8 pixels.
pub const GOLDEN_NATURAL_PHOTO_384X288_BLAKE3_HEX: &str =
    "38746d4da100c7d0ce4f815660078513994758454742981f16c400d61983902d";

/// Pinned cross-architecture BLAKE3 digest of `384×288` `TransparentRgba` raw RGBA8 pixels.
pub const GOLDEN_TRANSPARENT_RGBA_384X288_BLAKE3_HEX: &str =
    "47c86bc4d7d49b14ae8be1ed987e886b665e513c23a8ba32b7ab610cea78bf44";

/// Pinned BLAKE3 digest of `RgbComposite` bit-0 plane for the 40% sequential replacement stego fixture.
pub const GOLDEN_STEGO_BIT0_PLANE_BLAKE3_HEX: &str =
    "99cfc3c77497cde570333e3a4beb7d9a078c8f1a7cfdd47e72807c5fb97e984c";

/// Pinned BLAKE3 digest of the RGBA8 diff heatmap for the 40% sequential replacement stego fixture.
pub const GOLDEN_STEGO_HEATMAP_BLAKE3_HEX: &str =
    "ce4b4cc376fc82d428035a3434b117d6b06995f4bf3a05e894eb750fa9ebd338";

/// Pinned BLAKE3 digest of the serialized 3x256 Chi-Square histograms for the stego fixture.
pub const GOLDEN_STEGO_HISTOGRAMS_BLAKE3_HEX: &str =
    "e3e5a977d223e303bd557b4b39463888a93a67b1ef212a14ff07ff18cadbac57";

/// Pinned BLAKE3 digest of the serialized 3x256 Chi-Square histograms for `TransparentRgba`.
pub const GOLDEN_TRANS_HISTOGRAMS_BLAKE3_HEX: &str =
    "9ea4e3807ecfa7c3c7796e9b2e0af7e22511a3d7aa55323e2a7ec9f97c56f1f1";

/// Exact `DiffMetrics` integer tuple for the 40% sequential replacement stego fixture.
pub const GOLDEN_STEGO_DIFF_INTS: (u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u8) = (
    110_592, 110_592, 38_594, 331_776, 331_776, 66_231, 33_184, 33_047, 0, 0, 0, 1,
);

/// Exact RS integer counts `(groups, r_m, s_m, r_neg_m, s_neg_m, r_m_inv, s_m_inv, r_neg_m_inv, s_neg_m_inv)`.
pub const GOLDEN_STEGO_RS_R: (u64, u64, u64, u64, u64, u64, u64, u64, u64) = (
    27_648, 11_065, 6_265, 14_102, 4_074, 6_607, 10_612, 18_870, 1_767,
);
pub const GOLDEN_STEGO_RS_G: (u64, u64, u64, u64, u64, u64, u64, u64, u64) = (
    27_648, 11_087, 6_377, 14_150, 4_200, 6_523, 10_740, 18_958, 1_837,
);
pub const GOLDEN_STEGO_RS_B: (u64, u64, u64, u64, u64, u64, u64, u64, u64) = (
    27_648, 11_150, 6_362, 14_156, 4_203, 6_648, 10_863, 18_916, 1_813,
);
pub const GOLDEN_TRANS_RS_R: (u64, u64, u64, u64, u64, u64, u64, u64, u64) =
    (12_312, 5_489, 2_163, 5_626, 2_203, 2_322, 5_438, 9_117, 451);

/// Exact SPA integer counts `(pairs, x, y, w, z)`.
pub const GOLDEN_STEGO_SPA_R: (u64, u64, u64, u64, u64) = (110_304, 40_135, 48_183, 20_141, 21_986);
pub const GOLDEN_STEGO_SPA_G: (u64, u64, u64, u64, u64) = (110_304, 40_284, 48_232, 20_166, 21_788);
pub const GOLDEN_STEGO_SPA_B: (u64, u64, u64, u64, u64) = (110_304, 40_340, 47_951, 19_969, 22_013);
pub const GOLDEN_TRANS_SPA_R: (u64, u64, u64, u64, u64) = (49_650, 19_965, 19_819, 8_981, 9_866);

/// Native-generated reference floating-point statistics for cross-arch tolerance checks.
pub const GOLDEN_STEGO_DIFF_FLOATS: (f64, f64, f64, f64) = (
    3.489_764_178_240_740_7e-1,
    1.996_256_510_416_666_6e-1,
    1.996_256_510_416_666_6e-1,
    5.512_864_015_348_961e1,
);
pub const GOLDEN_STEGO_CHI_FLOATS: (f64, f64, f64, f64, f64, f64) = (
    4.256_934_540_444_649e0,
    7.075_132_555_608_5e-75,
    9.164_671_359_131_084e-1,
    6.573_084_141_338_315e-1,
    9.934_149_096_738_793e0,
    5.122_796_707_469_783e-43,
);
pub const GOLDEN_STEGO_RS_FLOATS: (f64, f64, f64, f64) = (
    3.712_831_604_590_403e-1,
    3.683_049_415_526_096e-1,
    3.761_496_217_946_286e-1,
    3.693_949_180_298_825_6e-1,
);
pub const GOLDEN_STEGO_SPA_FLOATS: (f64, f64, f64, f64) = (
    3.509_451_816_132_792e-1,
    3.576_931_889_117_503e-1,
    3.573_895_305_287_25e-1,
    3.377_528_253_993_622_4e-1,
);
pub const GOLDEN_TRANS_CHI_FLOATS: (f64, f64) =
    (5.963_443_085_330_464e0, 3.410_373_036_151_474e-104);
pub const GOLDEN_TRANS_RS_AVG: f64 = 5.256_442_048_661_196e-3;
pub const GOLDEN_TRANS_SPA_AVG: f64 = 0.0;

fn hash_rgb_histograms_hex(chi: &pentimento_core::stego::analysis::ChiSquareReport) -> String {
    let mut hasher = blake3::Hasher::new();
    for hist in [
        &chi.red.histogram,
        &chi.green.histogram,
        &chi.blue.histogram,
    ] {
        for &bin in hist {
            hasher.update(&bin.to_le_bytes());
        }
    }
    to_hex_lower(hasher.finalize().as_bytes())
}

fn rs_channel_int_counts(
    ch: &pentimento_core::stego::analysis::RsChannelResult,
) -> (u64, u64, u64, u64, u64, u64, u64, u64, u64) {
    let g = ch.groups_analyzed as f64;
    (
        ch.groups_analyzed,
        (ch.r_m * g).round() as u64,
        (ch.s_m * g).round() as u64,
        (ch.r_neg_m * g).round() as u64,
        (ch.s_neg_m * g).round() as u64,
        (ch.r_m_inv * g).round() as u64,
        (ch.s_m_inv * g).round() as u64,
        (ch.r_neg_m_inv * g).round() as u64,
        (ch.s_neg_m_inv * g).round() as u64,
    )
}

fn spa_channel_int_counts(
    ch: &pentimento_core::stego::analysis::SpaChannelResult,
) -> (u64, u64, u64, u64, u64) {
    (
        ch.pairs_analyzed,
        ch.x_count,
        ch.y_count,
        ch.w_count,
        ch.z_count,
    )
}

fn assert_f64_close(actual: f64, expected: f64, label: &str) {
    assert!(
        actual.is_finite(),
        "{label}: actual is non-finite ({actual})"
    );
    let diff = (actual - expected).abs();
    let rel_tol = 1e-6 * expected.abs().max(actual.abs());
    assert!(
        diff <= 1e-9 || diff <= rel_tol,
        "{label}: actual={actual:.17e}, expected={expected:.17e}, diff={diff:.3e}"
    );
}

fn assert_p_value_close(actual: f64, expected: f64, label: &str) {
    assert!(
        actual.is_finite(),
        "{label}: actual is non-finite ({actual})"
    );
    if actual < 1e-250 && expected < 1e-250 {
        return;
    }
    assert!(
        actual > 1e-300 && expected > 1e-300,
        "{label}: p-value deep-tail mismatch: actual={actual:.17e}, expected={expected:.17e}"
    );
    let log_diff = (actual.ln() - expected.ln()).abs();
    assert!(
        log_diff <= 1e-6,
        "{label}: log-space diff {log_diff:.3e} > 1e-6 (actual={actual:.17e}, expected={expected:.17e})"
    );
}

/// Executes cross-architecture Stage 3 steganalysis & synthetic preset golden parity checks.
/// Runs identically on 64-bit native (`tests/golden_vectors.rs`) and 32-bit WASM (`tests/wasm.rs`).
pub fn run_analysis_and_presets_golden_parity() {
    use pentimento_core::stego::analysis::{
        analyze_image, compute_diff_heatmap, compute_diff_metrics, extract_bit_plane,
        generate_synthetic_cover, BitPlaneChannel, SyntheticCoverPreset,
    };
    use pentimento_core::stego::scatter::{embed_raw, BitWriteMode, RawStegoMode};

    // 1. Deterministic 384x288 synthetic covers: bit-exact BLAKE3 digests.
    let nat = generate_synthetic_cover(SyntheticCoverPreset::NaturalPhoto, 384, 288)
        .expect("generate NaturalPhoto 384x288");
    let trans = generate_synthetic_cover(SyntheticCoverPreset::TransparentRgba, 384, 288)
        .expect("generate TransparentRgba 384x288");
    let grad = generate_synthetic_cover(SyntheticCoverPreset::SmoothGradient, 384, 288)
        .expect("generate SmoothGradient 384x288");

    assert_eq!(
        to_hex_lower(blake3::hash(&nat.pixels).as_bytes()),
        GOLDEN_NATURAL_PHOTO_384X288_BLAKE3_HEX,
        "NaturalPhoto 384x288 pixel digest mismatch"
    );
    assert_eq!(
        to_hex_lower(blake3::hash(&trans.pixels).as_bytes()),
        GOLDEN_TRANSPARENT_RGBA_384X288_BLAKE3_HEX,
        "TransparentRgba 384x288 pixel digest mismatch"
    );

    // 2. Deterministic 40% SequentialLsb + LsbReplacement stego cover from NaturalPhoto.
    let payload_len = (((nat.pixel_count() * 3) / 8) * 2 / 5) as usize;
    let mut payload_stream = ChaCha20WordStream::new(&[0xC3; 32]);
    let mut payload = vec![0u8; payload_len];
    for chunk in payload.chunks_mut(4) {
        let w = payload_stream.next_u32().to_le_bytes();
        chunk.copy_from_slice(&w[..chunk.len()]);
    }
    let mut nat_stego = nat.clone();
    embed_raw(
        &mut nat_stego,
        &payload,
        RawStegoMode::SequentialLsb,
        BitWriteMode::LsbReplacement,
        None,
        None,
    )
    .expect("embed 40% sequential replacement");

    // Bit-exact bit-plane & diff heatmap RGBA digests.
    let bit0 =
        extract_bit_plane(&nat_stego, BitPlaneChannel::RgbComposite, 0).expect("extract bit 0");
    let diff_metrics = compute_diff_metrics(&nat, &nat_stego).expect("diff metrics");
    let diff_heat = compute_diff_heatmap(&nat, &nat_stego).expect("diff heatmap");
    assert_eq!(diff_metrics, diff_heat.metrics);

    assert_eq!(
        to_hex_lower(blake3::hash(&bit0).as_bytes()),
        GOLDEN_STEGO_BIT0_PLANE_BLAKE3_HEX,
        "bit-0 plane BLAKE3 digest mismatch"
    );
    assert_eq!(
        to_hex_lower(blake3::hash(&diff_heat.rgba).as_bytes()),
        GOLDEN_STEGO_HEATMAP_BLAKE3_HEX,
        "diff heatmap BLAKE3 digest mismatch"
    );

    // Bit-exact DiffMetrics integer counts & tolerance-checked floats.
    assert_eq!(
        (
            diff_metrics.total_pixels,
            diff_metrics.eligible_pixels,
            diff_metrics.modified_pixels,
            diff_metrics.total_channels,
            diff_metrics.eligible_channels,
            diff_metrics.modified_channels,
            diff_metrics.plus_one_channels,
            diff_metrics.minus_one_channels,
            diff_metrics.larger_delta_channels,
            diff_metrics.transparent_rgb_modified_pixels,
            diff_metrics.alpha_modified_pixels,
            diff_metrics.max_abs_delta,
        ),
        GOLDEN_STEGO_DIFF_INTS,
        "DiffMetrics integer parity mismatch"
    );
    assert_f64_close(
        diff_metrics.modified_pixel_ratio,
        GOLDEN_STEGO_DIFF_FLOATS.0,
        "diff.modified_pixel_ratio",
    );
    assert_f64_close(
        diff_metrics.modified_channel_ratio,
        GOLDEN_STEGO_DIFF_FLOATS.1,
        "diff.modified_channel_ratio",
    );
    assert_f64_close(diff_metrics.mse, GOLDEN_STEGO_DIFF_FLOATS.2, "diff.mse");
    assert_f64_close(
        diff_metrics.psnr_db.expect("psnr_db"),
        GOLDEN_STEGO_DIFF_FLOATS.3,
        "diff.psnr_db",
    );

    // 3. Stego analysis: bit-exact histograms, active pairs, RS & SPA integer counts, and float parity.
    let stego_report = analyze_image(&nat_stego).expect("analyze nat_stego");
    assert_eq!(stego_report.eligible_pixels, 110_592);
    assert_eq!(stego_report.chi_square.profile.len(), 32);
    assert_eq!(
        hash_rgb_histograms_hex(&stego_report.chi_square),
        GOLDEN_STEGO_HISTOGRAMS_BLAKE3_HEX,
        "stego Chi-Square histograms mismatch"
    );
    assert_eq!(
        (
            stego_report.chi_square.red.active_pairs,
            stego_report.chi_square.green.active_pairs,
            stego_report.chi_square.blue.active_pairs,
        ),
        (73, 59, 52)
    );
    assert_eq!(
        stego_report.chi_square.profile[31].cumulative_p_value,
        stego_report.chi_square.combined_p_value
    );
    assert_eq!(
        stego_report.chi_square.profile[31].cumulative_reduced_chi2,
        stego_report.chi_square.combined_reduced_chi2
    );
    assert_f64_close(
        stego_report
            .chi_square
            .combined_reduced_chi2
            .expect("chi2/df"),
        GOLDEN_STEGO_CHI_FLOATS.0,
        "stego.chi2.combined_reduced_chi2",
    );
    assert_p_value_close(
        stego_report.chi_square.combined_p_value.expect("chi2 p"),
        GOLDEN_STEGO_CHI_FLOATS.1,
        "stego.chi2.combined_p_value",
    );
    assert_f64_close(
        stego_report.chi_square.profile[0]
            .strip_reduced_chi2
            .expect("s0 chi2/df"),
        GOLDEN_STEGO_CHI_FLOATS.2,
        "stego.chi2.strip0.reduced_chi2",
    );
    assert_p_value_close(
        stego_report.chi_square.profile[0]
            .strip_p_value
            .expect("s0 p"),
        GOLDEN_STEGO_CHI_FLOATS.3,
        "stego.chi2.strip0.p_value",
    );
    assert_f64_close(
        stego_report.chi_square.profile[31]
            .strip_reduced_chi2
            .expect("s31 chi2/df"),
        GOLDEN_STEGO_CHI_FLOATS.4,
        "stego.chi2.strip31.reduced_chi2",
    );
    assert_p_value_close(
        stego_report.chi_square.profile[31]
            .strip_p_value
            .expect("s31 p"),
        GOLDEN_STEGO_CHI_FLOATS.5,
        "stego.chi2.strip31.p_value",
    );

    assert_eq!(
        rs_channel_int_counts(&stego_report.rs.red),
        GOLDEN_STEGO_RS_R
    );
    assert_eq!(
        rs_channel_int_counts(&stego_report.rs.green),
        GOLDEN_STEGO_RS_G
    );
    assert_eq!(
        rs_channel_int_counts(&stego_report.rs.blue),
        GOLDEN_STEGO_RS_B
    );
    assert_f64_close(
        stego_report.rs.average_estimated_rate.expect("rs avg"),
        GOLDEN_STEGO_RS_FLOATS.0,
        "stego.rs.avg",
    );
    assert_f64_close(
        stego_report.rs.red.estimated_rate.expect("rs r"),
        GOLDEN_STEGO_RS_FLOATS.1,
        "stego.rs.red",
    );
    assert_f64_close(
        stego_report.rs.green.estimated_rate.expect("rs g"),
        GOLDEN_STEGO_RS_FLOATS.2,
        "stego.rs.green",
    );
    assert_f64_close(
        stego_report.rs.blue.estimated_rate.expect("rs b"),
        GOLDEN_STEGO_RS_FLOATS.3,
        "stego.rs.blue",
    );

    assert_eq!(
        spa_channel_int_counts(&stego_report.spa.red),
        GOLDEN_STEGO_SPA_R
    );
    assert_eq!(
        spa_channel_int_counts(&stego_report.spa.green),
        GOLDEN_STEGO_SPA_G
    );
    assert_eq!(
        spa_channel_int_counts(&stego_report.spa.blue),
        GOLDEN_STEGO_SPA_B
    );
    assert_f64_close(
        stego_report.spa.average_estimated_rate.expect("spa avg"),
        GOLDEN_STEGO_SPA_FLOATS.0,
        "stego.spa.avg",
    );
    assert_f64_close(
        stego_report.spa.red.estimated_rate.expect("spa r"),
        GOLDEN_STEGO_SPA_FLOATS.1,
        "stego.spa.red",
    );
    assert_f64_close(
        stego_report.spa.green.estimated_rate.expect("spa g"),
        GOLDEN_STEGO_SPA_FLOATS.2,
        "stego.spa.green",
    );
    assert_f64_close(
        stego_report.spa.blue.estimated_rate.expect("spa b"),
        GOLDEN_STEGO_SPA_FLOATS.3,
        "stego.spa.blue",
    );

    // 4. TransparentRgba analysis: bit-exact α==0 skipping & float parity.
    let trans_report = analyze_image(&trans).expect("analyze trans");
    assert_eq!(trans_report.eligible_pixels, 49_868);
    assert_eq!(
        hash_rgb_histograms_hex(&trans_report.chi_square),
        GOLDEN_TRANS_HISTOGRAMS_BLAKE3_HEX,
        "TransparentRgba Chi-Square histograms mismatch"
    );
    assert_eq!(
        (
            trans_report.chi_square.red.active_pairs,
            trans_report.chi_square.green.active_pairs,
            trans_report.chi_square.blue.active_pairs,
        ),
        (67, 37, 43)
    );
    assert_f64_close(
        trans_report
            .chi_square
            .combined_reduced_chi2
            .expect("trans chi2/df"),
        GOLDEN_TRANS_CHI_FLOATS.0,
        "trans.chi2.combined_reduced_chi2",
    );
    assert_p_value_close(
        trans_report
            .chi_square
            .combined_p_value
            .expect("trans chi2 p"),
        GOLDEN_TRANS_CHI_FLOATS.1,
        "trans.chi2.combined_p_value",
    );
    assert_eq!(
        rs_channel_int_counts(&trans_report.rs.red),
        GOLDEN_TRANS_RS_R
    );
    assert_f64_close(
        trans_report
            .rs
            .average_estimated_rate
            .expect("trans rs avg"),
        GOLDEN_TRANS_RS_AVG,
        "trans.rs.avg",
    );
    assert_eq!(
        spa_channel_int_counts(&trans_report.spa.red),
        GOLDEN_TRANS_SPA_R
    );
    assert_f64_close(
        trans_report
            .spa
            .average_estimated_rate
            .expect("trans spa avg"),
        GOLDEN_TRANS_SPA_AVG,
        "trans.spa.avg",
    );

    // 5. SmoothGradient deep-tail p_value (< 1e-250) parity check.
    let grad_report = analyze_image(&grad).expect("analyze grad");
    assert_p_value_close(
        grad_report
            .chi_square
            .combined_p_value
            .expect("grad chi2 p"),
        0.0,
        "grad.chi2.deep_tail_p_value",
    );
}

// ============================================================================
// Stage 4 (`04-provenance`) Cross-Arch Golden Parity (Native + 32-bit WASM)
// ============================================================================

/// Pinned cross-architecture BLAKE3 hex digests for `run_provenance_golden_parity`.
#[cfg(feature = "pq-dsa")]
pub const GOLDEN_PROVENANCE_PPK_BLAKE3_HEX: &str =
    "e8ed4ea45c1ec4c01f0c1e2c7b182f69824ecbbf73059566d464c98f9c40d968";
#[cfg(feature = "pq-dsa")]
pub const GOLDEN_PROVENANCE_PSK_BLAKE3_HEX: &str =
    "a527e1ae26522f565d72ae912d215a63b0e4b24f2a59db12038473f6604d7da7";
#[cfg(feature = "pq-dsa")]
pub const GOLDEN_PROVENANCE_PIXEL_BLAKE3_HEX: &str =
    "2d3e73f1c27019bf2d26b0125ce7e5bf0c2a6f7e50fba496997a0b3bfb7e2a81";
#[cfg(feature = "pq-dsa")]
pub const GOLDEN_PROVENANCE_RECEIPT_BLAKE3_HEX: &str =
    "0813c04c6e4c536708dcd77aa97039a1af2aa47a9f0b26ab3a6a5a54014c4020";
#[cfg(feature = "pq-dsa")]
pub const GOLDEN_PROVENANCE_PHASH64: u64 = 0x87b1_9bdb_644e_7812;

/// Executes the Stage 4 deterministic provenance golden parity suite:
/// fixed-seed ChaCha20 `TryCryptoRng` + deterministic `256×256` RGB8 cover + ML-DSA-87 +
/// `.psk`/`.ppk` + Dual-mode Track A & Track B + `.pcert` + JPEG Q=70 survival.
/// Runs identically on 64-bit native and 32-bit `wasm32-unknown-unknown`.
#[cfg(feature = "pq-dsa")]
pub fn run_provenance_golden_parity() {
    use pentimento_core::crypto::dsa_keyfile::{
        decode_signing_public_key_armored, decode_signing_secret_key_armored,
        encode_signing_public_key_armored, encode_signing_secret_key_armored,
    };
    use pentimento_core::crypto::pqc::{SigningAlgorithm, SigningSecretKey};
    use pentimento_core::provenance::{
        decode_receipt_armored, inspect_image, sign_image, simulate_jpeg_survival, verify_image,
        InspectOptions, IntegrityLevel, ProvenanceMode, SignOptions, TrustStatus, VerifyOptions,
        WatermarkStrength,
    };
    use pentimento_core::stego::image_io::{decode_cover, CoverDecodeOptions};

    let mut rng = SeededChaCha20Rng::from_seed([0xD4; 32]);

    // 1. Deterministic ML-DSA-87 keypair + .ppk / .psk round-trip.
    let sk =
        SigningSecretKey::generate(SigningAlgorithm::MlDsa87, &mut rng).expect("ML-DSA-87 keygen");
    let pk = sk.public_key();
    let ppk_armored = encode_signing_public_key_armored(&pk);
    let psk_armored = encode_signing_secret_key_armored(
        &sk,
        "golden-provenance-passphrase",
        KdfProfile::WasmInteractive,
        &mut rng,
    )
    .expect("encode .psk");

    let ppk_hash = to_hex_lower(blake3::hash(ppk_armored.as_bytes()).as_bytes());
    let psk_hash = to_hex_lower(blake3::hash(psk_armored.as_bytes()).as_bytes());
    assert_eq!(
        ppk_hash, GOLDEN_PROVENANCE_PPK_BLAKE3_HEX,
        "golden .ppk BLAKE3 mismatch (got {ppk_hash})"
    );
    assert_eq!(
        psk_hash, GOLDEN_PROVENANCE_PSK_BLAKE3_HEX,
        "golden .psk BLAKE3 mismatch (got {psk_hash})"
    );

    let pk_dec = decode_signing_public_key_armored(&ppk_armored).expect("decode .ppk");
    let sk_dec = decode_signing_secret_key_armored(&psk_armored, "golden-provenance-passphrase")
        .expect("decode .psk");
    assert_eq!(pk_dec, pk);
    assert_eq!(sk_dec.public_key(), pk);

    // 2. Deterministic 256×256 RGB8 cover (integer arithmetic only -> exact cross-arch pixels).
    let mut pixels = Vec::with_capacity(256 * 256 * 3);
    for y in 0..256u32 {
        for x in 0..256u32 {
            let quad = (((x / 64) + (y / 64) * 3) % 5) * 42 + 24;
            let tex = ((x.wrapping_mul(17) ^ y.wrapping_mul(31)) & 0x1F) as i32 - 16;
            let r = (quad as i32 + tex).clamp(16, 240) as u8;
            let g = ((quad as i32 + (x as i32) / 4 - tex / 2) % 240).clamp(16, 240) as u8;
            let b = (240 - (quad as i32) / 2 + (y as i32) / 6).clamp(16, 240) as u8;
            pixels.extend_from_slice(&[r, g, b]);
        }
    }
    let cover = CoverImage {
        width: 256,
        height: 256,
        color_type: CoverColorType::Rgb8,
        pixels,
        chunks: PreservedPngChunks::default(),
        warnings: Vec::new(),
    };
    let cover_png = encode_cover_png(&cover, false).expect("encode cover PNG");

    // 3. Dual-mode signing with ML-DSA-87 + fixed-seed RNG.
    let opts = SignOptions {
        mode: ProvenanceMode::Dual,
        watermark_strength: WatermarkStrength::Balanced,
        author: "Pentimento Golden Author".into(),
        claim: "Cross-architecture deterministic provenance vector".into(),
        created_utc: 1_765_000_000,
        embed_pubkey: false,
        allow_detectable_cover: true,
    };
    let (signed_png, receipt_armored, sign_report) =
        sign_image(&cover_png, &sk_dec, &opts, &mut rng).expect("sign Dual");

    let signed_cover = decode_cover(
        &signed_png,
        CoverDecodeOptions {
            allow_detectable_cover: true,
            keep_exif: false,
        },
    )
    .expect("decode signed PNG");
    let pixel_hash = to_hex_lower(&canonical_pixel_hash(&signed_cover));
    let receipt_hash = to_hex_lower(blake3::hash(receipt_armored.as_bytes()).as_bytes());

    assert_eq!(
        pixel_hash, GOLDEN_PROVENANCE_PIXEL_BLAKE3_HEX,
        "golden signed pixel BLAKE3 mismatch\n  psk     = {psk_hash}\n  pixel   = {pixel_hash}\n  receipt = {receipt_hash}\n  phash64 = 0x{:016x}",
        sign_report.phash64
    );
    assert_eq!(
        receipt_hash, GOLDEN_PROVENANCE_RECEIPT_BLAKE3_HEX,
        "golden .pcert BLAKE3 mismatch (got {receipt_hash})"
    );
    assert_eq!(
        sign_report.phash64, GOLDEN_PROVENANCE_PHASH64,
        "golden phash64 mismatch (got 0x{:016x})",
        sign_report.phash64
    );

    // 4. Receipt decode + keyless inspect + Track A ExactLossless verification.
    let decoded_rcpt = decode_receipt_armored(&receipt_armored).expect("decode receipt");
    assert_eq!(decoded_rcpt.claims.provenance_id, sign_report.provenance_id);

    let insp = inspect_image(&signed_png, &InspectOptions::default()).expect("inspect signed");
    assert!(insp.track_a.is_some());
    assert!(insp.track_b.is_some());
    assert_eq!(
        insp.track_b.as_ref().unwrap().provenance_id,
        sign_report.provenance_id
    );

    let ver = verify_image(
        &signed_png,
        Some(&pk_dec),
        Some(&receipt_armored),
        &VerifyOptions::default(),
    )
    .expect("verify Dual PNG");
    assert_eq!(ver.trust_status, TrustStatus::VerifiedTrustedKey);
    assert_eq!(ver.integrity_level, IntegrityLevel::ExactLossless);
    assert_eq!(ver.verified_via_track, Some(1));

    // 5. JPEG Q=70 survival on both native and wasm32.
    let sim = simulate_jpeg_survival(&signed_png, &pk_dec, &receipt_armored, 70, 0, 100)
        .expect("simulate JPEG Q=70");
    assert_eq!(
        sim.verification.trust_status,
        TrustStatus::VerifiedTrustedKey
    );
    assert_eq!(
        sim.verification.integrity_level,
        IntegrityLevel::LossyDerivativeHighMatch
    );
    assert_eq!(sim.verification.verified_via_track, Some(2));
}
