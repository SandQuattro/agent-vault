//! Native integration tests for the frozen `v1` Pentimento vault container format
//! and cross-architecture golden vectors.

mod common;

use common::{
    build_stage_a_header, deflate_raw, flip_keyed_pixel_lsb, forge_custom_container_png,
    make_rgb_cover, make_rgba_cover_with_transparency, run_shamir_roundtrip_and_partial_verify,
    run_v1_cross_arch_golden_vector, sample_text_raw, SeededChaCha20Rng, FAST_KDF,
    SAMPLE_TEXT_KIND,
};

use pentimento_core::container::format::{
    decode_individual_vault_image, inspect_cover_capacity, open_vault, open_vault_with_diagnostics,
    seal_shamir, seal_single, verify_partial_shares, verify_partial_shares_with_diagnostics,
    verify_vault_with_diagnostics, KdfDecodeMode, CONTAINER_VERSION, SUITE_ARGON2_XCHACHA20,
};
use pentimento_core::container::payload::{
    Bip39WalletPayload, FilePayload, Payload, SecretTextPayload, ShamirSharePayload,
    PAYLOAD_KIND_SHAMIR,
};
use pentimento_core::crypto::shamir::PNSH_OVERHEAD;
use pentimento_core::crypto::symmetric::KdfProfile;
use pentimento_core::stego::image_io::{decode_vault_png, encode_cover_png};
use pentimento_core::stego::scatter::{
    bootstrap_slots, extract_lsb, EligibleIndexMap, BOOTSTRAP_BYTES,
};
use pentimento_core::CoreError;
use rand_core::TryRng;

#[test]
fn test_single_vault_roundtrip_all_kinds() {
    let cover_rgb = make_rgb_cover(64, 64, 1);
    let cover_rgba = make_rgba_cover_with_transparency(64, 64, 2);
    let password = "caf\u{00E9}-vault-password-2026";
    let password_nfd = "cafe\u{0301}-vault-password-2026";
    let mut rng = SeededChaCha20Rng::from_seed([0x01; 32]);

    // 1. Bip39Wallet round-trip (plus NFC/NFD password equivalence).
    let wallet = Payload::Bip39Wallet(Bip39WalletPayload {
        entropy: vec![0x3C; 32],
        passphrase: Some("my-25th-word".into()),
        label: "hardware-backup".into(),
        notes: "stored safely".into(),
    });
    let (wallet_png, report) =
        seal_single(&cover_rgb, &wallet, password, FAST_KDF, false, &mut rng).expect("seal wallet");
    assert_eq!(report.eligible_pixels, 64 * 64);
    assert_eq!(report.kdf_profile, FAST_KDF);
    assert!(report.fill_rate > 0.0 && report.fill_rate < 1.0);

    let (opened_wallet, shamir_meta) = open_vault(
        &[wallet_png.as_slice()],
        password_nfd,
        KdfDecodeMode::Explicit(FAST_KDF),
    )
    .expect("open wallet with NFD-equivalent password");
    assert_eq!(opened_wallet, wallet);
    assert!(shamir_meta.is_none());

    // 2. SecretText round-trip on RGBA8 with transparent (alpha == 0) pixels untouched.
    let secret_text = Payload::SecretText(SecretTextPayload {
        label: "recovery-codes".into(),
        text: "alpha-bravo-charlie-delta".into(),
    });
    let (text_png, text_report) = seal_single(
        &cover_rgba,
        &secret_text,
        password,
        FAST_KDF,
        false,
        &mut rng,
    )
    .expect("seal text into RGBA8");
    let decoded_rgba = decode_vault_png(&text_png).expect("decode sealed RGBA8");
    assert_eq!(
        text_report.eligible_pixels,
        EligibleIndexMap::from_cover(&cover_rgba).eligible_count()
    );
    // Verify alpha channel untouched everywhere AND RGB untouched where alpha == 0.
    for (orig, stego) in cover_rgba
        .pixels
        .as_chunks::<4>()
        .0
        .iter()
        .zip(decoded_rgba.pixels.as_chunks::<4>().0.iter())
    {
        assert_eq!(orig[3], stego[3], "alpha byte must never be modified");
        if orig[3] == 0 {
            assert_eq!(
                orig, stego,
                "RGB channels of alpha==0 pixels must never be modified"
            );
        }
    }
    let (opened_text, _) = open_vault(
        &[text_png.as_slice()],
        password,
        KdfDecodeMode::Explicit(FAST_KDF),
    )
    .expect("open RGBA8 secret text");
    assert_eq!(opened_text, secret_text);

    // 3. File (compressed) and File (incompressible raw).
    let file_comp = Payload::File(FilePayload {
        filename: "backup.json".into(),
        data: vec![b'A'; 2048],
    });
    let (file_comp_png, comp_report) =
        seal_single(&cover_rgb, &file_comp, password, FAST_KDF, false, &mut rng)
            .expect("seal compressible file");
    assert!(
        comp_report.compressed,
        "highly repetitive file must compress"
    );
    let (opened_comp, _) = open_vault(
        &[file_comp_png.as_slice()],
        password,
        KdfDecodeMode::Explicit(FAST_KDF),
    )
    .expect("open compressed file");
    assert_eq!(opened_comp, file_comp);

    let mut random_data = vec![0u8; 256];
    rng.try_fill_bytes(&mut random_data).unwrap();
    let file_raw = Payload::File(FilePayload {
        filename: "random.bin".into(),
        data: random_data,
    });
    let (file_raw_png, raw_report) =
        seal_single(&cover_rgb, &file_raw, password, FAST_KDF, false, &mut rng)
            .expect("seal incompressible file");
    assert!(!raw_report.compressed, "incompressible file must stay raw");
    let (opened_raw, _) = open_vault(
        &[file_raw_png.as_slice()],
        password,
        KdfDecodeMode::Explicit(FAST_KDF),
    )
    .expect("open raw file");
    assert_eq!(opened_raw, file_raw);

    // 4. Reject empty password unconditionally.
    assert_eq!(
        seal_single(&cover_rgb, &wallet, "", FAST_KDF, false, &mut rng),
        Err(CoreError::InvalidPasswordOrNotContainer)
    );
    assert_eq!(
        open_vault(
            &[wallet_png.as_slice()],
            "",
            KdfDecodeMode::Explicit(FAST_KDF)
        ),
        Err(CoreError::InvalidPasswordOrNotContainer)
    );
    assert_eq!(
        verify_partial_shares(
            &[wallet_png.as_slice()],
            "",
            KdfDecodeMode::Explicit(FAST_KDF)
        ),
        Err(CoreError::InvalidPasswordOrNotContainer)
    );

    // 5. Reject ShamirShare directly in seal_single.
    let direct_share = Payload::ShamirShare(ShamirSharePayload {
        vault_id: [0x11; 16],
        threshold: 2,
        total: 3,
        index: 1,
        share_bytes: vec![0xAA; PNSH_OVERHEAD],
    });
    assert!(matches!(
        seal_single(
            &cover_rgb,
            &direct_share,
            password,
            FAST_KDF,
            false,
            &mut rng
        ),
        Err(CoreError::InvalidPayload(_))
    ));

    // 6. Reject wrong password.
    assert_eq!(
        open_vault(
            &[wallet_png.as_slice()],
            "wrong-password",
            KdfDecodeMode::Explicit(FAST_KDF)
        ),
        Err(CoreError::InvalidPasswordOrNotContainer)
    );

    // 7. Reject non-PNG input before Argon2id.
    assert!(matches!(
        open_vault(&[b"not a png at all"], password, KdfDecodeMode::Auto),
        Err(CoreError::LossyOrUnsupportedVaultImage(_))
    ));

    // 8. Flip 1 bit in Stage A pixel -> InvalidPasswordOrNotContainer.
    let flipped_stage_a = flip_keyed_pixel_lsb(&wallet_png, password, FAST_KDF, 0, 0);
    assert_eq!(
        open_vault(
            &[flipped_stage_a.as_slice()],
            password,
            KdfDecodeMode::Explicit(FAST_KDF)
        ),
        Err(CoreError::InvalidPasswordOrNotContainer)
    );

    // 9. Flip 1 bit in Stage B pixel (draw index 85, channel G = very first bit of Stage B!) -> CorruptedContainer.
    let flipped_stage_b_bit0 = flip_keyed_pixel_lsb(&wallet_png, password, FAST_KDF, 85, 1);
    assert!(matches!(
        open_vault(
            &[flipped_stage_b_bit0.as_slice()],
            password,
            KdfDecodeMode::Explicit(FAST_KDF)
        ),
        Err(CoreError::CorruptedContainer(_))
    ));

    // 10. Flip 1 bit in bootstrap pixel -> InvalidPasswordOrNotContainer.
    let mut boot_tampered = decode_vault_png(&wallet_png).unwrap();
    let bs_slots = bootstrap_slots(boot_tampered.width, boot_tampered.height, 64 * 64);
    let bs_off = EligibleIndexMap::from_cover(&boot_tampered).pixel_offset(bs_slots[0]);
    boot_tampered.pixels[bs_off] ^= 1;
    let boot_tampered_png = encode_cover_png(&boot_tampered, false).unwrap();
    assert_eq!(
        open_vault(
            &[boot_tampered_png.as_slice()],
            password,
            KdfDecodeMode::Explicit(FAST_KDF)
        ),
        Err(CoreError::InvalidPasswordOrNotContainer)
    );

    // 11. Transplanted header AAD: copy exact 107 bootstrap pixels + 86 Stage A pixels from
    // a 64x64 sealed vault into a 65x64 image (different width/P_u64 AAD) -> fails Stage A AEAD!
    let orig_img = decode_vault_png(&wallet_png).unwrap();
    let mut larger_img = make_rgb_cover(65, 64, 9);
    // Copy bootstrap bits into larger_img's bootstrap positions and Stage A bits into larger_img's Stage A positions.
    let orig_map = EligibleIndexMap::from_cover(&orig_img);
    let larger_map = EligibleIndexMap::from_cover(&larger_img);
    let orig_bs = bootstrap_slots(orig_img.width, orig_img.height, orig_map.eligible_count());
    let larger_bs = bootstrap_slots(
        larger_img.width,
        larger_img.height,
        larger_map.eligible_count(),
    );
    let mut bootstrap = [0u8; BOOTSTRAP_BYTES];
    for bit_idx in 0..(BOOTSTRAP_BYTES * 8) {
        let bit = extract_lsb(
            orig_img.pixels[orig_map.pixel_offset(orig_bs[bit_idx / 3]) + (bit_idx % 3)],
        );
        bootstrap[bit_idx / 8] |= bit << (7 - (bit_idx % 8));
        let dst_off = larger_map.pixel_offset(larger_bs[bit_idx / 3]) + (bit_idx % 3);
        larger_img.pixels[dst_off] = (larger_img.pixels[dst_off] & !1) | bit;
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&bootstrap[0..16]);
    let keys =
        pentimento_core::crypto::symmetric::derive_vault_keys(password, &salt, FAST_KDF).unwrap();
    let mut orig_sorted = orig_bs;
    orig_sorted.sort_unstable();
    let mut larger_sorted = larger_bs;
    larger_sorted.sort_unstable();
    let mut orig_shuf = pentimento_core::stego::scatter::PixelShuffle::new(
        (orig_map.eligible_count() - 107) as u32,
        keys.k_stego(),
    );
    let mut larger_shuf = pentimento_core::stego::scatter::PixelShuffle::new(
        (larger_map.eligible_count() - 107) as u32,
        keys.k_stego(),
    );
    for _ in 0..86 {
        let src_log =
            pentimento_core::stego::scatter::map_remaining(orig_shuf.next_index(), &orig_sorted);
        let dst_log = pentimento_core::stego::scatter::map_remaining(
            larger_shuf.next_index(),
            &larger_sorted,
        );
        let src_off = orig_map.pixel_offset(src_log);
        let dst_off = larger_map.pixel_offset(dst_log);
        for ch in 0..3 {
            let bit = extract_lsb(orig_img.pixels[src_off + ch]);
            larger_img.pixels[dst_off + ch] = (larger_img.pixels[dst_off + ch] & !1) | bit;
        }
    }
    let transplanted_png = encode_cover_png(&larger_img, false).unwrap();
    assert_eq!(
        open_vault(
            &[transplanted_png.as_slice()],
            password,
            KdfDecodeMode::Explicit(FAST_KDF)
        ),
        Err(CoreError::InvalidPasswordOrNotContainer),
        "transplanted header into different dimensions must fail Stage A AAD check"
    );

    // 12. inspect_cover_capacity helper check and < 235 pixel boundary.
    let cap = inspect_cover_capacity(&cover_rgb).expect("inspect capacity");
    assert_eq!(cap.width, 64);
    assert_eq!(cap.height, 64);
    assert_eq!(cap.eligible_pixels, 4096);
    assert_eq!(cap.usable_body_bytes, ((4096 - 107) * 3) / 8 - 48);

    let tiny_cover = make_rgb_cover(18, 13, 4); // 234 pixels (< 235)
    assert!(matches!(
        seal_single(&tiny_cover, &wallet, password, FAST_KDF, false, &mut rng),
        Err(CoreError::InsufficientCapacity(_))
    ));
    let tiny_png = encode_cover_png(&tiny_cover, false).unwrap();
    assert_eq!(
        open_vault(
            &[tiny_png.as_slice()],
            password,
            KdfDecodeMode::Explicit(FAST_KDF)
        ),
        Err(CoreError::InvalidPasswordOrNotContainer)
    );

    // 13. PayloadTooLarge above MAX_UNCOMPRESSED_LEN (64 MiB).
    let oversized = Payload::File(FilePayload {
        filename: "huge.bin".into(),
        data: vec![0u8; (pentimento_core::MAX_UNCOMPRESSED_LEN as usize) + 1],
    });
    assert!(matches!(
        seal_single(&cover_rgb, &oversized, password, FAST_KDF, false, &mut rng),
        Err(CoreError::PayloadTooLarge { .. })
    ));

    // 14. Safe PNG chunks preserved and eXIf stripped unless keep_exif = true.
    let mut chunked_cover = make_rgb_cover(32, 32, 11);
    chunked_cover
        .chunks
        .safe_chunks
        .push((*b"gAMA", 45_455u32.to_be_bytes().to_vec()));
    chunked_cover.chunks.exif = Some(b"Exif\0\0MM".to_vec());

    let (png_no_exif, _) = seal_single(
        &chunked_cover,
        &secret_text,
        password,
        FAST_KDF,
        false,
        &mut rng,
    )
    .unwrap();
    assert!(png_no_exif.windows(4).any(|w| w == b"gAMA"));
    assert!(!png_no_exif.windows(4).any(|w| w == b"eXIf"));

    let (png_with_exif, _) = seal_single(
        &chunked_cover,
        &secret_text,
        password,
        FAST_KDF,
        true,
        &mut rng,
    )
    .unwrap();
    assert!(png_with_exif.windows(4).any(|w| w == b"gAMA"));
    assert!(png_with_exif.windows(4).any(|w| w == b"eXIf"));
    let (opened_chunked, _) = open_vault(
        &[png_with_exif.as_slice()],
        password,
        KdfDecodeMode::Explicit(FAST_KDF),
    )
    .unwrap();
    assert_eq!(opened_chunked, secret_text);
}

#[test]
fn test_stage_a_commits_kdf_stage_b_corrupt_error() {
    // Seal with real production WasmInteractive (2nd profile tried by KdfDecodeMode::Auto).
    let cover = make_rgb_cover(32, 32, 5);
    let payload = Payload::SecretText(SecretTextPayload {
        label: "kdf-commit".into(),
        text: "stage-a-commits-profile".into(),
    });
    let password = "kdf-commit-test-password";
    let mut rng = SeededChaCha20Rng::from_seed([0x22; 32]);

    let (png, _) = seal_single(
        &cover,
        &payload,
        password,
        KdfProfile::WasmInteractive,
        false,
        &mut rng,
    )
    .expect("seal with WasmInteractive");

    // Verify Auto succeeds on unmodified image (Vault fails Stage A, WasmInteractive succeeds).
    let (opened, _) = open_vault(&[png.as_slice()], password, KdfDecodeMode::Auto)
        .expect("Auto must find WasmInteractive");
    assert_eq!(opened, payload);

    // Now flip 1 bit in a Stage B pixel (keyed draw index 90, channel R).
    let tampered = flip_keyed_pixel_lsb(&png, password, KdfProfile::WasmInteractive, 90, 0);

    // Under KdfDecodeMode::Auto, Vault fails Stage A, WasmInteractive succeeds Stage A and COMMITS,
    // then Stage B AEAD fails -> MUST return CorruptedContainer (NOT InvalidPasswordOrNotContainer).
    let err = open_vault(&[tampered.as_slice()], password, KdfDecodeMode::Auto)
        .expect_err("corrupted Stage B must fail");
    assert!(
        matches!(err, CoreError::CorruptedContainer(_)),
        "expected CorruptedContainer after Stage A KDF commit, got {err:?}"
    );
}

#[test]
fn test_unknown_decrypted_version_returns_unsupported_version() {
    let cover = make_rgb_cover(32, 32, 6);
    let password = "version-check-password";
    let raw_body = sample_text_raw("hello");

    // 1. Unknown version = 2 with valid PNTM magic and valid k_hdr -> UnsupportedVersion.
    let hdr_v2 = build_stage_a_header(
        2,
        SUITE_ARGON2_XCHACHA20,
        SAMPLE_TEXT_KIND,
        0,
        raw_body.len() as u32,
        raw_body.len() as u32,
    );
    let png_v2 =
        forge_custom_container_png(&cover, password, FAST_KDF, hdr_v2, &raw_body, [0x51; 32]);
    assert_eq!(
        open_vault(
            &[png_v2.as_slice()],
            password,
            KdfDecodeMode::Explicit(FAST_KDF)
        ),
        Err(CoreError::UnsupportedVersion {
            version: 2,
            suite: SUITE_ARGON2_XCHACHA20,
        })
    );

    // 2. Unknown suite = 0x02 with valid PNTM magic and version = 1 -> UnsupportedVersion.
    let hdr_s2 = build_stage_a_header(
        CONTAINER_VERSION,
        0x02,
        SAMPLE_TEXT_KIND,
        0,
        raw_body.len() as u32,
        raw_body.len() as u32,
    );
    let png_s2 =
        forge_custom_container_png(&cover, password, FAST_KDF, hdr_s2, &raw_body, [0x52; 32]);
    assert_eq!(
        open_vault(
            &[png_s2.as_slice()],
            password,
            KdfDecodeMode::Explicit(FAST_KDF)
        ),
        Err(CoreError::UnsupportedVersion {
            version: CONTAINER_VERSION,
            suite: 0x02,
        })
    );

    // 3. Reserved flags non-zero (bit 1 set) -> CorruptedContainer.
    let hdr_bad_flags = build_stage_a_header(
        CONTAINER_VERSION,
        SUITE_ARGON2_XCHACHA20,
        SAMPLE_TEXT_KIND,
        0x02,
        raw_body.len() as u32,
        raw_body.len() as u32,
    );
    let png_bad_flags = forge_custom_container_png(
        &cover,
        password,
        FAST_KDF,
        hdr_bad_flags,
        &raw_body,
        [0x53; 32],
    );
    assert!(matches!(
        open_vault(
            &[png_bad_flags.as_slice()],
            password,
            KdfDecodeMode::Explicit(FAST_KDF)
        ),
        Err(CoreError::CorruptedContainer(_))
    ));

    // 4. ShamirShare with outer compression flag = 1 -> CorruptedContainer.
    let hdr_shamir_comp = build_stage_a_header(
        CONTAINER_VERSION,
        SUITE_ARGON2_XCHACHA20,
        PAYLOAD_KIND_SHAMIR,
        0x01,
        raw_body.len() as u32,
        raw_body.len() as u32,
    );
    let png_shamir_comp = forge_custom_container_png(
        &cover,
        password,
        FAST_KDF,
        hdr_shamir_comp,
        &raw_body,
        [0x54; 32],
    );
    assert!(matches!(
        open_vault(
            &[png_shamir_comp.as_slice()],
            password,
            KdfDecodeMode::Explicit(FAST_KDF)
        ),
        Err(CoreError::CorruptedContainer(_))
    ));

    // 5. Decompression bomb (claimed uncompressed_len smaller than actual inflated output) -> CorruptedContainer.
    let big_raw = sample_text_raw(&"X".repeat(2048));
    let compressed_big = deflate_raw(&big_raw);
    let hdr_bomb = build_stage_a_header(
        CONTAINER_VERSION,
        SUITE_ARGON2_XCHACHA20,
        SAMPLE_TEXT_KIND,
        0x01,
        compressed_big.len() as u32,
        64, // lies: actual inflated len is > 2048
    );
    let png_bomb = forge_custom_container_png(
        &cover,
        password,
        FAST_KDF,
        hdr_bomb,
        &compressed_big,
        [0x55; 32],
    );
    assert!(matches!(
        open_vault(
            &[png_bomb.as_slice()],
            password,
            KdfDecodeMode::Explicit(FAST_KDF)
        ),
        Err(CoreError::CorruptedContainer(_))
    ));

    // 6. Unconsumed trailing bytes after valid DEFLATE stream (`total_in < body_len`) -> CorruptedContainer.
    let mut compressed_with_trailing = deflate_raw(&big_raw);
    compressed_with_trailing.extend_from_slice(&[0xDE, 0xAD]);
    let hdr_trailing = build_stage_a_header(
        CONTAINER_VERSION,
        SUITE_ARGON2_XCHACHA20,
        SAMPLE_TEXT_KIND,
        0x01,
        compressed_with_trailing.len() as u32,
        big_raw.len() as u32,
    );
    let png_trailing = forge_custom_container_png(
        &cover,
        password,
        FAST_KDF,
        hdr_trailing,
        &compressed_with_trailing,
        [0x56; 32],
    );
    assert!(matches!(
        open_vault(
            &[png_trailing.as_slice()],
            password,
            KdfDecodeMode::Explicit(FAST_KDF)
        ),
        Err(CoreError::CorruptedContainer(_))
    ));

    // 7. Bad Stage A magic under valid AEAD -> CorruptedContainer.
    let mut hdr_bad_magic = build_stage_a_header(
        CONTAINER_VERSION,
        SUITE_ARGON2_XCHACHA20,
        SAMPLE_TEXT_KIND,
        0,
        raw_body.len() as u32,
        raw_body.len() as u32,
    );
    hdr_bad_magic[0..4].copy_from_slice(b"NOPE");
    let png_bad_magic = forge_custom_container_png(
        &cover,
        password,
        FAST_KDF,
        hdr_bad_magic,
        &raw_body,
        [0x57; 32],
    );
    assert!(matches!(
        open_vault(
            &[png_bad_magic.as_slice()],
            password,
            KdfDecodeMode::Explicit(FAST_KDF)
        ),
        Err(CoreError::CorruptedContainer(_))
    ));

    // 8. Uncompressed length mismatch (flags = 0, uncompressed_len != body_len) -> CorruptedContainer.
    let hdr_len_mismatch = build_stage_a_header(
        CONTAINER_VERSION,
        SUITE_ARGON2_XCHACHA20,
        SAMPLE_TEXT_KIND,
        0,
        raw_body.len() as u32,
        (raw_body.len() as u32) + 1,
    );
    let png_len_mismatch = forge_custom_container_png(
        &cover,
        password,
        FAST_KDF,
        hdr_len_mismatch,
        &raw_body,
        [0x58; 32],
    );
    assert!(matches!(
        open_vault(
            &[png_len_mismatch.as_slice()],
            password,
            KdfDecodeMode::Explicit(FAST_KDF)
        ),
        Err(CoreError::CorruptedContainer(_))
    ));

    // 9. Stage A body_len > usable_body_bytes -> CorruptedContainer.
    let hdr_too_large_body = build_stage_a_header(
        CONTAINER_VERSION,
        SUITE_ARGON2_XCHACHA20,
        SAMPLE_TEXT_KIND,
        0,
        999_999,
        999_999,
    );
    let png_too_large_body = forge_custom_container_png(
        &cover,
        password,
        FAST_KDF,
        hdr_too_large_body,
        &raw_body,
        [0x59; 32],
    );
    assert!(matches!(
        open_vault(
            &[png_too_large_body.as_slice()],
            password,
            KdfDecodeMode::Explicit(FAST_KDF)
        ),
        Err(CoreError::CorruptedContainer(_))
    ));

    // 10. Stage A uncompressed_len > MAX_UNCOMPRESSED_LEN -> CorruptedContainer.
    let hdr_over_64mib = build_stage_a_header(
        CONTAINER_VERSION,
        SUITE_ARGON2_XCHACHA20,
        SAMPLE_TEXT_KIND,
        0x01,
        raw_body.len() as u32,
        pentimento_core::MAX_UNCOMPRESSED_LEN + 1,
    );
    let png_over_64mib = forge_custom_container_png(
        &cover,
        password,
        FAST_KDF,
        hdr_over_64mib,
        &raw_body,
        [0x5A; 32],
    );
    assert!(matches!(
        open_vault(
            &[png_over_64mib.as_slice()],
            password,
            KdfDecodeMode::Explicit(FAST_KDF)
        ),
        Err(CoreError::CorruptedContainer(_))
    ));

    // 11. Trailing bytes after valid inner payload wire bytes -> InvalidPayload.
    let mut raw_with_trailing = raw_body.clone();
    raw_with_trailing.push(0xFF);
    let hdr_inner_trailing = build_stage_a_header(
        CONTAINER_VERSION,
        SUITE_ARGON2_XCHACHA20,
        SAMPLE_TEXT_KIND,
        0,
        raw_with_trailing.len() as u32,
        raw_with_trailing.len() as u32,
    );
    let png_inner_trailing = forge_custom_container_png(
        &cover,
        password,
        FAST_KDF,
        hdr_inner_trailing,
        &raw_with_trailing,
        [0x5B; 32],
    );
    assert!(matches!(
        open_vault(
            &[png_inner_trailing.as_slice()],
            password,
            KdfDecodeMode::Explicit(FAST_KDF)
        ),
        Err(CoreError::InvalidPayload(_))
    ));
}

#[test]
fn test_shamir_vault_roundtrip_and_partial_verify() {
    run_shamir_roundtrip_and_partial_verify();

    // Additional native checks: duplicate canonical_pixel_hash across covers rejected pre-flight!
    let c1 = make_rgb_cover(40, 40, 1);
    let c1_clone = c1.clone();
    let c2 = make_rgb_cover(40, 40, 2);
    let c3 = make_rgb_cover(40, 40, 3);
    let payload = Payload::SecretText(SecretTextPayload {
        label: "dup-check".into(),
        text: "secret".into(),
    });
    let mut rng = SeededChaCha20Rng::from_seed([0x77; 32]);
    assert!(matches!(
        seal_shamir(
            &[c1.clone(), c1_clone],
            &payload,
            "pw-1234",
            2,
            FAST_KDF,
            false,
            &mut rng
        ),
        Err(CoreError::InvalidPayload(_))
    ));

    // Empty password & invalid Shamir params rejected.
    assert_eq!(
        seal_shamir(
            &[c1.clone(), c2.clone()],
            &payload,
            "",
            2,
            FAST_KDF,
            false,
            &mut rng
        ),
        Err(CoreError::InvalidPasswordOrNotContainer)
    );
    assert_eq!(
        seal_shamir(
            &[c1.clone(), c2.clone()],
            &payload,
            "pw-1234",
            1,
            FAST_KDF,
            false,
            &mut rng
        ),
        Err(CoreError::InvalidShamirParams {
            threshold: 1,
            total: 2
        })
    );
    assert_eq!(
        seal_shamir(
            &[c1.clone(), c2.clone()],
            &payload,
            "pw-1234",
            3,
            FAST_KDF,
            false,
            &mut rng
        ),
        Err(CoreError::InvalidShamirParams {
            threshold: 3,
            total: 2
        })
    );

    // Pre-flight capacity failure on 2nd cover rejects before sealing.
    let tiny_cover = make_rgb_cover(10, 10, 9); // only 100 pixels (< 235)
    assert!(matches!(
        seal_shamir(
            &[c2.clone(), tiny_cover],
            &payload,
            "pw-1234",
            2,
            FAST_KDF,
            false,
            &mut rng
        ),
        Err(CoreError::InsufficientCapacity(_))
    ));

    // Two independent splits produce distinct CSPRNG vault_ids; mixing them fails ShamirMetadataMismatch.
    let (split_a, vid_a, _) = seal_shamir(
        &[c1.clone(), c2.clone(), c3.clone()],
        &payload,
        "pw-1234",
        2,
        FAST_KDF,
        false,
        &mut rng,
    )
    .unwrap();
    let (split_b, vid_b, _) = seal_shamir(
        &[c1.clone(), c2.clone(), c3.clone()],
        &payload,
        "pw-1234",
        2,
        FAST_KDF,
        false,
        &mut rng,
    )
    .unwrap();
    assert_ne!(
        vid_a, vid_b,
        "independent Shamir splits must use distinct CSPRNG vault_ids"
    );
    assert!(matches!(
        open_vault(
            &[split_a[0].as_slice(), split_b[1].as_slice()],
            "pw-1234",
            KdfDecodeMode::Explicit(FAST_KDF)
        ),
        Err(CoreError::ShamirMetadataMismatch(_))
    ));

    // Duplicate share index rejected in open_vault and verify_partial_shares.
    assert_eq!(
        open_vault(
            &[split_a[0].as_slice(), split_a[0].as_slice()],
            "pw-1234",
            KdfDecodeMode::Explicit(FAST_KDF)
        ),
        Err(CoreError::DuplicateShareIndex(1))
    );
    assert_eq!(
        verify_partial_shares(
            &[split_a[0].as_slice(), split_a[0].as_slice()],
            "pw-1234",
            KdfDecodeMode::Explicit(FAST_KDF)
        ),
        Err(CoreError::DuplicateShareIndex(1))
    );

    // Mixing Shamir share + non-Shamir vault rejected.
    let (single_png, _) = seal_single(&c1, &payload, "pw-1234", FAST_KDF, false, &mut rng).unwrap();
    assert!(matches!(
        open_vault(
            &[split_a[0].as_slice(), single_png.as_slice()],
            "pw-1234",
            KdfDecodeMode::Explicit(FAST_KDF)
        ),
        Err(CoreError::ShamirMetadataMismatch(_))
    ));

    // Non-PNG rejected before Argon2id in verify_partial_shares.
    assert!(matches!(
        verify_partial_shares(&[b"not-a-png"], "pw-1234", KdfDecodeMode::Auto),
        Err(CoreError::LossyOrUnsupportedVaultImage(_))
    ));
}

#[test]
fn test_v1_cross_arch_golden_vector() {
    run_v1_cross_arch_golden_vector();
}

#[test]
fn test_shamir_diagnostics_partial_failure_resilience_and_strict_verify() {
    let mut rng = SeededChaCha20Rng::from_seed([0xD1; 32]);
    let c1 = make_rgb_cover(96, 96, 11);
    let c2 = make_rgb_cover(96, 96, 22);
    let c3 = make_rgb_cover(96, 96, 33);
    let c4 = make_rgb_cover(96, 96, 44);
    let plain_cover_png = encode_cover_png(&make_rgb_cover(96, 96, 55), false).unwrap();

    let payload = Payload::SecretText(SecretTextPayload {
        label: "recovery-diag".into(),
        text: "secret-survives-bad-extra-cover".into(),
    });
    let pw = "diag-test-password";

    let (shares, vault_id, _) = seal_shamir(
        &[c1.clone(), c2, c3.clone(), c4],
        &payload,
        pw,
        2,
        FAST_KDF,
        false,
        &mut rng,
    )
    .expect("seal 2-of-4");

    // 1. 3 valid shares of 2-of-4 + 1 plain cover succeeds and reports the skipped plain cover index.
    let diag = open_vault_with_diagnostics(
        &[
            shares[0].as_slice(),
            shares[1].as_slice(),
            shares[2].as_slice(),
            plain_cover_png.as_slice(),
        ],
        pw,
        KdfDecodeMode::Explicit(FAST_KDF),
    )
    .expect("3 valid shares + 1 plain cover must recover");
    assert_eq!(diag.payload, payload);
    assert_eq!(diag.valid_share_count, 3);
    assert_eq!(diag.share_meta.expect("share_meta").vault_id, vault_id);
    assert_eq!(
        diag.skipped_images,
        vec![(3, CoreError::InvalidPasswordOrNotContainer)]
    );

    // 2. Strict k - M polynomial consistency check is STILL enforced on decrypted shares even
    //    when another supplied image was skipped.
    let mut decoded_share =
        decode_individual_vault_image(&shares[2], pw, KdfDecodeMode::Explicit(FAST_KDF))
            .expect("decode share 3");
    let Payload::ShamirShare(ref mut forged_share) = decoded_share else {
        panic!("expected ShamirShare");
    };
    forged_share.share_bytes[0] ^= 0x01;
    let forged_raw = decoded_share.encode().unwrap();
    let forged_hdr = build_stage_a_header(
        CONTAINER_VERSION,
        SUITE_ARGON2_XCHACHA20,
        PAYLOAD_KIND_SHAMIR,
        0,
        forged_raw.len() as u32,
        forged_raw.len() as u32,
    );
    let forged_png =
        forge_custom_container_png(&c3, pw, FAST_KDF, forged_hdr, &forged_raw, [0xD2; 32]);
    let inconsistent = open_vault_with_diagnostics(
        &[
            shares[0].as_slice(),
            shares[1].as_slice(),
            forged_png.as_slice(),
            plain_cover_png.as_slice(),
        ],
        pw,
        KdfDecodeMode::Explicit(FAST_KDF),
    )
    .expect_err("forged 3rd share must still fail with InconsistentShare");
    assert_eq!(inconsistent.error, CoreError::InconsistentShare);
    assert_eq!(
        inconsistent.image_errors,
        vec![(3, CoreError::InvalidPasswordOrNotContainer)]
    );

    // 3. 1 valid share + 1 plain cover fails with InsufficientShares AND reports the bad plain cover index.
    let insuff = open_vault_with_diagnostics(
        &[shares[0].as_slice(), plain_cover_png.as_slice()],
        pw,
        KdfDecodeMode::Explicit(FAST_KDF),
    )
    .expect_err("1 valid share + 1 plain cover must fail");
    assert_eq!(
        insuff.error,
        CoreError::InsufficientShares {
            provided: 1,
            required: 2
        }
    );
    assert_eq!(
        insuff.image_errors,
        vec![(1, CoreError::InvalidPasswordOrNotContainer)]
    );

    // 4. Strict verify_vault_with_diagnostics fails on 3 valid shares + 1 plain cover and names index 3.
    let verify_err = verify_vault_with_diagnostics(
        &[
            shares[0].as_slice(),
            shares[1].as_slice(),
            shares[2].as_slice(),
            plain_cover_png.as_slice(),
        ],
        pw,
        KdfDecodeMode::Explicit(FAST_KDF),
    )
    .expect_err("verify must reject any bad image");
    assert_eq!(verify_err.error, CoreError::InvalidPasswordOrNotContainer);
    assert_eq!(
        verify_err.image_errors,
        vec![(3, CoreError::InvalidPasswordOrNotContainer)]
    );

    // 5. verify_partial_shares_with_diagnostics on single-image vault instructs re-running without --partial.
    let (single_png, _) = seal_single(&c1, &payload, pw, FAST_KDF, false, &mut rng).unwrap();
    let partial_err = verify_partial_shares_with_diagnostics(
        &[single_png.as_slice()],
        pw,
        KdfDecodeMode::Explicit(FAST_KDF),
    )
    .expect_err("verify --partial must reject single-image vault");
    assert!(matches!(
        partial_err.error,
        CoreError::ShamirMetadataMismatch(ref msg) if msg.contains("without --partial")
    ));
    assert_eq!(partial_err.image_errors.len(), 1);
    assert_eq!(partial_err.image_errors[0].0, 0);
}

#[test]
fn test_v2_password_cross_arch_golden_vector() {
    common::run_v2_password_cross_arch_golden_vector();
}

#[test]
fn test_v2_deniable_cross_arch_golden_vector() {
    common::run_v2_deniable_cross_arch_golden_vector();
}

#[cfg(feature = "pq-kem")]
#[test]
fn test_v2_kem_cross_arch_golden_vector() {
    common::run_v2_kem_cross_arch_golden_vector();
}

#[test]
fn test_unified_v1_v2_open_and_verify_parity() {
    common::run_unified_v1_v2_open_and_verify_parity();
}

#[cfg(feature = "pq-kem")]
#[test]
fn test_armored_keyfile_roundtrip_parity() {
    common::run_armored_keyfile_roundtrip_parity();
}

#[test]
fn test_analysis_and_presets_golden_parity() {
    common::run_analysis_and_presets_golden_parity();
}

#[cfg(feature = "pq-dsa")]
#[test]
fn test_provenance_golden_parity() {
    common::run_provenance_golden_parity();
}
