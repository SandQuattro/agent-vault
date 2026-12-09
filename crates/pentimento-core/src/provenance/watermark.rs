//! Track B tiled `128×128` 8×8 Y-DCT lossy-resilient watermark engine.
//!
//! Uses compile-time IEEE-754 `COS8_ORTHO` tables (zero runtime `cos`/`sqrt`), streamed
//! per-block luminance extraction (zero full-resolution `Vec<f64>` allocations), headroom-bounded
//! uniform DC shifting for saturated blocks, and a 3-stage extraction pipeline (direct Stage 1,
//! `128`-snapped `<= 1024×1024` blind crop sync Stage 2, and streamed `64 * orig_w`-byte strip
//! bilinear resize recovery Stage 3).

use core::cmp::Ordering;
use std::sync::OnceLock;

use crate::provenance::perceptual::pixel_luma_f64;
use crate::provenance::reed_solomon::{
    crc16_ccitt, rs_decode_32_18, rs_encode_32_18, whiten_codeword,
};
use crate::stego::image_io::{validate_cover_image, CoverColorType, CoverImage};
use crate::stego::scatter::ChaCha20WordStream;
use crate::{CoreError, CoreResult};

/// Domain-separation context for deriving the deterministic 256-bit pilot sequence.
const CTX_WM_PILOT: &str = "pentimento.v1.wm.pilot";

/// Soft-decision per-block clip magnitude (`[-14.0, +14.0]`).
const EXTRACT_CLIP: f64 = 14.0;

/// Stage 2 blind crop-sync candidate generation threshold.
const PILOT_CANDIDATE_THRESHOLD: f64 = 0.24;

/// Final pilot correlation acceptance threshold (`5.76σ` on 256 signs).
const PILOT_ACCEPT_THRESHOLD: f64 = 0.36;

/// Maximum Stage 2 search window edge length in pixels (multiple of 128).
const STAGE2_MAX_WINDOW: usize = 1024;

/// Maximum Stage 2 top candidates verified against the full image.
const STAGE2_TOP_K: usize = 4;

/// Minimum dimensions accepted for extraction (at least one `128×128` macro-tile).
const MIN_EXTRACT_DIM: u32 = 128;

/// Maximum original pixel count (`16 MP`) permitted for Stage 3 resize recovery.
const STAGE3_MAX_ORIG_PIXELS: u64 = 16_777_216;

/// Minimum original axis dimension (`256 px`) permitted for Stage 3 resize recovery.
const STAGE3_MIN_ORIG_DIM: u32 = 256;

/// Maximum aspect ratio drift (`3%`) permitted for Stage 3 resize recovery.
const STAGE3_ASPECT_TOLERANCE: f64 = 0.03;

/// Compile-time orthonormal Type-II 1D DCT-II basis (`N = 8`, `u = 0..8`, `n = 0..8`)
/// encoded as exact IEEE-754 `f64::from_bits` literals for cross-architecture determinism.
#[rustfmt::skip]
const COS8_ORTHO: [[f64; 8]; 8] = [
    [
        f64::from_bits(0x3fd6a09e667f3bcd), f64::from_bits(0x3fd6a09e667f3bcd), f64::from_bits(0x3fd6a09e667f3bcd), f64::from_bits(0x3fd6a09e667f3bcd),
        f64::from_bits(0x3fd6a09e667f3bcd), f64::from_bits(0x3fd6a09e667f3bcd), f64::from_bits(0x3fd6a09e667f3bcd), f64::from_bits(0x3fd6a09e667f3bcd),
    ],
    [
        f64::from_bits(0x3fdf6297cff75cb0), f64::from_bits(0x3fda9b66290ea1a3), f64::from_bits(0x3fd1c73b39ae68c8), f64::from_bits(0x3fb8f8b83c69a60b),
        f64::from_bits(0xbfb8f8b83c69a60b), f64::from_bits(0xbfd1c73b39ae68c8), f64::from_bits(0xbfda9b66290ea1a3), f64::from_bits(0xbfdf6297cff75cb0),
    ],
    [
        f64::from_bits(0x3fdd906bcf328d46), f64::from_bits(0x3fc87de2a6aea963), f64::from_bits(0xbfc87de2a6aea963), f64::from_bits(0xbfdd906bcf328d46),
        f64::from_bits(0xbfdd906bcf328d46), f64::from_bits(0xbfc87de2a6aea963), f64::from_bits(0x3fc87de2a6aea963), f64::from_bits(0x3fdd906bcf328d46),
    ],
    [
        f64::from_bits(0x3fda9b66290ea1a3), f64::from_bits(0xbfb8f8b83c69a60b), f64::from_bits(0xbfdf6297cff75cb0), f64::from_bits(0xbfd1c73b39ae68c8),
        f64::from_bits(0x3fd1c73b39ae68c8), f64::from_bits(0x3fdf6297cff75cb0), f64::from_bits(0x3fb8f8b83c69a60b), f64::from_bits(0xbfda9b66290ea1a3),
    ],
    [
        f64::from_bits(0x3fd6a09e667f3bcd), f64::from_bits(0xbfd6a09e667f3bcd), f64::from_bits(0xbfd6a09e667f3bcd), f64::from_bits(0x3fd6a09e667f3bcd),
        f64::from_bits(0x3fd6a09e667f3bcd), f64::from_bits(0xbfd6a09e667f3bcd), f64::from_bits(0xbfd6a09e667f3bcd), f64::from_bits(0x3fd6a09e667f3bcd),
    ],
    [
        f64::from_bits(0x3fd1c73b39ae68c8), f64::from_bits(0xbfdf6297cff75cb0), f64::from_bits(0x3fb8f8b83c69a60b), f64::from_bits(0x3fda9b66290ea1a3),
        f64::from_bits(0xbfda9b66290ea1a3), f64::from_bits(0xbfb8f8b83c69a60b), f64::from_bits(0x3fdf6297cff75cb0), f64::from_bits(0xbfd1c73b39ae68c8),
    ],
    [
        f64::from_bits(0x3fc87de2a6aea963), f64::from_bits(0xbfdd906bcf328d46), f64::from_bits(0x3fdd906bcf328d46), f64::from_bits(0xbfc87de2a6aea963),
        f64::from_bits(0xbfc87de2a6aea963), f64::from_bits(0x3fdd906bcf328d46), f64::from_bits(0xbfdd906bcf328d46), f64::from_bits(0x3fc87de2a6aea963),
    ],
    [
        f64::from_bits(0x3fb8f8b83c69a60b), f64::from_bits(0xbfd1c73b39ae68c8), f64::from_bits(0x3fda9b66290ea1a3), f64::from_bits(0xbfdf6297cff75cb0),
        f64::from_bits(0x3fdf6297cff75cb0), f64::from_bits(0xbfda9b66290ea1a3), f64::from_bits(0x3fd1c73b39ae68c8), f64::from_bits(0xbfb8f8b83c69a60b),
    ],
];

const fn build_basis_pair(u1: usize, v1: usize, u2: usize, v2: usize) -> [[f64; 8]; 8] {
    let mut out = [[0.0f64; 8]; 8];
    let mut y = 0usize;
    while y < 8 {
        let mut x = 0usize;
        while x < 8 {
            out[y][x] =
                COS8_ORTHO[u1][y] * COS8_ORTHO[v1][x] - COS8_ORTHO[u2][y] * COS8_ORTHO[v2][x];
            x += 1;
        }
        y += 1;
    }
    out
}

/// Precomputed sparse inverse basis for pilot pair `(1, 2) - (2, 1)`.
const BASIS_PILOT: [[f64; 8]; 8] = build_basis_pair(1, 2, 2, 1);

/// Precomputed sparse inverse basis for data pair `(0, 3) - (3, 0)`.
const BASIS_DATA: [[f64; 8]; 8] = build_basis_pair(0, 3, 3, 0);

/// Track B watermark strength presets.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WatermarkStrength {
    /// Subtle strength (`min 384×384`, `Δ = 14.0`, `M = 16.0`, photo PSNR ~40–43 dB, JPEG `Q >= 75`).
    Subtle = 1,
    /// Balanced strength (default, `min 256×256`, `Δ = 20.0`, `M = 22.0`, photo PSNR ~38–41 dB, JPEG `Q >= 60`).
    Balanced = 2,
    /// Strong strength (`min 256×256`, `Δ = 30.0`, `M = 32.0`, photo PSNR ~35–38 dB, JPEG `Q >= 45`).
    Strong = 3,
}

impl WatermarkStrength {
    /// Minimum cover width and height in pixels required for this strength.
    #[must_use]
    pub const fn min_dimension(self) -> u32 {
        match self {
            Self::Subtle => 384,
            Self::Balanced | Self::Strong => 256,
        }
    }

    /// Target differential DCT coefficient margin `Δ`.
    #[must_use]
    pub const fn delta(self) -> f64 {
        match self {
            Self::Subtle => 14.0,
            Self::Balanced => 20.0,
            Self::Strong => 30.0,
        }
    }

    /// Per-coefficient push cap `M`.
    #[must_use]
    pub const fn max_push(self) -> f64 {
        match self {
            Self::Subtle => 16.0,
            Self::Balanced => 22.0,
            Self::Strong => 32.0,
        }
    }
}

/// Decoded Track B watermark metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedWatermark {
    /// 128-bit provenance identifier recovered from the watermark.
    pub provenance_id: [u8; 16],
    /// Pilot correlation in milli-units (`(pilot_corr * 1000.0).round() as i32`).
    pub pilot_correlation_milli: i32,
    /// Number of RS(32, 18) byte errors corrected (`0..=7`).
    pub rs_errors_corrected: u8,
    /// Detected crop offset modulo `128` (`(0, 0)` for uncropped / Stage 1 / Stage 3).
    pub crop_offset: (u8, u8),
    /// `true` iff recovered via Stage 3 `.pcert`-assisted resize recovery.
    pub rescaled_from_receipt: bool,
}

fn pilot_bits() -> &'static [i8; 256] {
    static PILOT: OnceLock<[i8; 256]> = OnceLock::new();
    PILOT.get_or_init(|| {
        let seed = blake3::derive_key(CTX_WM_PILOT, b"tile-16x16");
        let mut stream = ChaCha20WordStream::new(&seed);
        let mut words = [0u32; 8];
        for w in &mut words {
            *w = stream.next_u32();
        }
        let mut bits = [0i8; 256];
        for (idx, slot) in bits.iter_mut().enumerate() {
            let bit = (words[idx / 32] >> (idx % 32)) & 1;
            *slot = if bit == 1 { 1 } else { -1 };
        }
        bits
    })
}

/// Check whether an `8×8` block starting at `(x0, y0)` is strictly opaque (`alpha == 255` on
/// all 64 pixels for `Rgba8`; always `true` for `Rgb8`).
#[inline]
fn is_block_strictly_opaque(cover: &CoverImage, x0: usize, y0: usize) -> bool {
    if cover.color_type == CoverColorType::Rgb8 {
        return true;
    }
    let w = cover.width as usize;
    let pixels = &cover.pixels;
    for py in 0..8 {
        let row_base = ((y0 + py) * w + x0) * 4;
        for px in 0..8 {
            if pixels[row_base + px * 4 + 3] != 255 {
                return false;
            }
        }
    }
    true
}

/// Stream an `8×8` BT.601 luma block directly from a strictly-opaque region of `cover.pixels`.
#[inline]
fn load_opaque_block_luma(cover: &CoverImage, x0: usize, y0: usize) -> [[f64; 8]; 8] {
    let w = cover.width as usize;
    let ch = cover.color_type.channels();
    let pixels = &cover.pixels;
    let mut y_block = [[0.0f64; 8]; 8];
    for (py, row_out) in y_block.iter_mut().enumerate() {
        let row_base = ((y0 + py) * w + x0) * ch;
        for (px, cell) in row_out.iter_mut().enumerate() {
            let idx = row_base + px * ch;
            *cell = 0.299 * f64::from(pixels[idx])
                + 0.587 * f64::from(pixels[idx + 1])
                + 0.114 * f64::from(pixels[idx + 2]);
        }
    }
    y_block
}

/// Compute `(d_p, d_d)` = `(C[1][2] - C[2][1], C[0][3] - C[3][0])` via exact separable inner
/// products over `COS8_ORTHO`.
#[inline]
fn block_dct_pair_diffs(y_block: &[[f64; 8]; 8]) -> (f64, f64) {
    let mut t0 = [0.0f64; 8];
    let mut t1 = [0.0f64; 8];
    let mut t2 = [0.0f64; 8];
    let mut t3 = [0.0f64; 8];

    for py in 0..8 {
        let row = &y_block[py];
        let mut a0 = 0.0f64;
        let mut a1 = 0.0f64;
        let mut a2 = 0.0f64;
        let mut a3 = 0.0f64;
        for px in 0..8 {
            let v = row[px];
            a0 += v * COS8_ORTHO[0][px];
            a1 += v * COS8_ORTHO[1][px];
            a2 += v * COS8_ORTHO[2][px];
            a3 += v * COS8_ORTHO[3][px];
        }
        t0[py] = a0;
        t1[py] = a1;
        t2[py] = a2;
        t3[py] = a3;
    }

    let mut c12 = 0.0f64;
    let mut c21 = 0.0f64;
    let mut c03 = 0.0f64;
    let mut c30 = 0.0f64;
    for py in 0..8 {
        c12 += t2[py] * COS8_ORTHO[1][py];
        c21 += t1[py] * COS8_ORTHO[2][py];
        c03 += t3[py] * COS8_ORTHO[0][py];
        c30 += t0[py] * COS8_ORTHO[3][py];
    }

    (c12 - c21, c03 - c30)
}

/// Compute pilot differential `d_p = C[1][2] - C[2][1]` via the exact same separable inner
/// product order as [`block_dct_pair_diffs`].
#[inline]
fn block_dct_pilot_diff(y_block: &[[f64; 8]; 8]) -> f64 {
    let mut c12 = 0.0f64;
    let mut c21 = 0.0f64;
    for (py, row) in y_block.iter().enumerate() {
        let mut a1 = 0.0f64;
        let mut a2 = 0.0f64;
        for px in 0..8 {
            let v = row[px];
            a1 += v * COS8_ORTHO[1][px];
            a2 += v * COS8_ORTHO[2][px];
        }
        c12 += a2 * COS8_ORTHO[1][py];
        c21 += a1 * COS8_ORTHO[2][py];
    }
    c12 - c21
}

/// Embed Track B tiled 8×8 Y-DCT watermark carrying `provenance_id` directly into `cover`.
///
/// Validates minimum dimensions for `strength` and verifies every `16×16` macro-tile slot has
/// at least one strictly-opaque `8×8` block before modifying any pixels.
pub fn embed_watermark_cover(
    cover: &mut CoverImage,
    provenance_id: &[u8; 16],
    strength: WatermarkStrength,
) -> CoreResult<()> {
    validate_cover_image(cover)?;

    let min_dim = strength.min_dimension();
    if cover.width < min_dim || cover.height < min_dim {
        let advice =
            if strength == WatermarkStrength::Subtle && cover.width >= 256 && cover.height >= 256 {
                "use --strength balanced or --mode lossless"
            } else {
                "use --mode lossless"
            };
        return Err(CoreError::InsufficientCapacity(format!(
            "cover dimensions {}x{} are smaller than Track B minimum {}x{} for {:?} strength ({advice})",
            cover.width, cover.height, min_dim, min_dim, strength
        )));
    }

    let blocks_x = (cover.width as usize) / 8;
    let blocks_y = (cover.height as usize) / 8;

    // Pre-check strictly-opaque tile-slot coverage across all 256 macro-tile slots.
    if cover.color_type == CoverColorType::Rgba8 {
        let mut slot_counts = [0u32; 256];
        for by in 0..blocks_y {
            let y0 = by * 8;
            let slot_row = (by % 16) * 16;
            for bx in 0..blocks_x {
                if is_block_strictly_opaque(cover, bx * 8, y0) {
                    slot_counts[slot_row + (bx % 16)] += 1;
                }
            }
        }
        if slot_counts.contains(&0) {
            return Err(CoreError::InsufficientCapacity(
                "cover image lacks strictly-opaque 8x8 blocks in every 16x16 macro-tile slot (use --mode lossless)".into(),
            ));
        }
    }

    // Build RS(32, 18) + CRC-16 + whitened 256-bit data sequence (LSB-first per byte).
    let mut payload_18 = [0u8; 18];
    payload_18[..16].copy_from_slice(provenance_id);
    let crc = crc16_ccitt(provenance_id);
    payload_18[16..18].copy_from_slice(&crc.to_be_bytes());
    let cw_whitened = whiten_codeword(&rs_encode_32_18(&payload_18));

    let mut data_bits = [0i8; 256];
    for (idx, slot) in data_bits.iter_mut().enumerate() {
        let bit = (cw_whitened[idx / 8] >> (idx % 8)) & 1;
        *slot = if bit == 1 { 1 } else { -1 };
    }

    let p_bits = pilot_bits();
    let delta = strength.delta();
    let max_push = strength.max_push();
    let w = cover.width as usize;
    let ch = cover.color_type.channels();

    for by in 0..blocks_y {
        let y0 = by * 8;
        let slot_row = (by % 16) * 16;
        for bx in 0..blocks_x {
            let x0 = bx * 8;
            if !is_block_strictly_opaque(cover, x0, y0) {
                continue;
            }

            let y_block = load_opaque_block_luma(cover, x0, y0);
            let (d_p, d_d) = block_dct_pair_diffs(&y_block);

            let slot = slot_row + (bx % 16);
            let s_p = f64::from(p_bits[slot]);
            let s_d = f64::from(data_bits[slot]);

            let pp = if s_p * d_p < delta {
                (0.5 * (delta - s_p * d_p)).min(max_push)
            } else {
                0.0
            };
            let pd = if s_d * d_d < delta {
                (0.5 * (delta - s_d * d_d)).min(max_push)
            } else {
                0.0
            };
            if pp == 0.0 && pd == 0.0 {
                continue;
            }

            let mut dys = [[0i32; 8]; 8];
            let mut hi_over = 0i32;
            let mut lo_over = 0i32;
            let mut min_lo_val = i32::MAX;
            let mut max_hi_val = i32::MIN;

            for py in 0..8 {
                let row_base = ((y0 + py) * w + x0) * ch;
                for px in 0..8 {
                    let dy = (s_p * pp * BASIS_PILOT[py][px] + s_d * pd * BASIS_DATA[py][px])
                        .round() as i32;
                    dys[py][px] = dy;

                    let idx = row_base + px * ch;
                    let r = i32::from(cover.pixels[idx]);
                    let g = i32::from(cover.pixels[idx + 1]);
                    let b = i32::from(cover.pixels[idx + 2]);
                    let max_c = r.max(g).max(b);
                    let min_c = r.min(g).min(b);

                    let hi_val = max_c + dy;
                    let lo_val = min_c + dy;
                    if hi_val - 255 > hi_over {
                        hi_over = hi_val - 255;
                    }
                    if -lo_val > lo_over {
                        lo_over = -lo_val;
                    }
                    if lo_val < min_lo_val {
                        min_lo_val = lo_val;
                    }
                    if hi_val > max_hi_val {
                        max_hi_val = hi_val;
                    }
                }
            }

            let lo_room = min_lo_val.max(0);
            let hi_room = (255 - max_hi_val).max(0);
            let dc_shift = if hi_over > 0 && lo_room > 0 {
                -hi_over.min(lo_room)
            } else if lo_over > 0 && hi_room > 0 {
                lo_over.min(hi_room)
            } else {
                0
            };

            for (py, dy_row) in dys.iter().enumerate() {
                let row_base = ((y0 + py) * w + x0) * ch;
                for (px, &dy) in dy_row.iter().enumerate() {
                    let shift = dy + dc_shift;
                    let idx = row_base + px * ch;
                    cover.pixels[idx] = (i32::from(cover.pixels[idx]) + shift).clamp(0, 255) as u8;
                    cover.pixels[idx + 1] =
                        (i32::from(cover.pixels[idx + 1]) + shift).clamp(0, 255) as u8;
                    cover.pixels[idx + 2] =
                        (i32::from(cover.pixels[idx + 2]) + shift).clamp(0, 255) as u8;
                }
            }
        }
    }

    Ok(())
}

fn pilot_correlation(pilot_acc: &[f64; 256]) -> f64 {
    let p_bits = pilot_bits();
    let mut sum = 0.0f64;
    for i in 0..256 {
        let s = if pilot_acc[i] > 0.0 {
            1.0
        } else if pilot_acc[i] < 0.0 {
            -1.0
        } else {
            0.0
        };
        sum += f64::from(p_bits[i]) * s;
    }
    sum / 256.0
}

fn decode_from_accumulators(
    pilot_acc: &[f64; 256],
    data_acc: &[f64; 256],
    crop_offset: (u8, u8),
    rescaled_from_receipt: bool,
) -> Option<ExtractedWatermark> {
    let corr = pilot_correlation(pilot_acc);
    if corr < PILOT_ACCEPT_THRESHOLD {
        return None;
    }

    let mut cw = [0u8; 32];
    for (i, &val) in data_acc.iter().enumerate() {
        if val >= 0.0 {
            cw[i / 8] |= 1u8 << (i % 8);
        }
    }

    let unwhitened = whiten_codeword(&cw);
    let (payload_18, rs_errors_corrected) = rs_decode_32_18(&unwhitened).ok()?;
    let expected_crc = u16::from_be_bytes([payload_18[16], payload_18[17]]);
    if crc16_ccitt(&payload_18[..16]) != expected_crc {
        return None;
    }

    let mut provenance_id = [0u8; 16];
    provenance_id.copy_from_slice(&payload_18[..16]);

    Some(ExtractedWatermark {
        provenance_id,
        pilot_correlation_milli: (corr * 1000.0).round() as i32,
        rs_errors_corrected,
        crop_offset,
        rescaled_from_receipt,
    })
}

fn accumulate_full_image(
    cover: &CoverImage,
    dx: usize,
    dy: usize,
    tx: usize,
    ty: usize,
) -> ([f64; 256], [f64; 256]) {
    let w = cover.width as usize;
    let h = cover.height as usize;
    let mut pilot_acc = [0.0f64; 256];
    let mut data_acc = [0.0f64; 256];

    if dx + 8 > w || dy + 8 > h {
        return (pilot_acc, data_acc);
    }
    let blocks_x = (w - dx) / 8;
    let blocks_y = (h - dy) / 8;

    for by in 0..blocks_y {
        let y0 = dy + by * 8;
        let slot_row = ((by + ty) % 16) * 16;
        for bx in 0..blocks_x {
            let x0 = dx + bx * 8;
            if !is_block_strictly_opaque(cover, x0, y0) {
                continue;
            }
            let y_block = load_opaque_block_luma(cover, x0, y0);
            let (d_p, d_d) = block_dct_pair_diffs(&y_block);
            let slot = slot_row + ((bx + tx) % 16);
            pilot_acc[slot] += d_p.clamp(-EXTRACT_CLIP, EXTRACT_CLIP);
            data_acc[slot] += d_d.clamp(-EXTRACT_CLIP, EXTRACT_CLIP);
        }
    }

    (pilot_acc, data_acc)
}

#[derive(Debug, Clone, Copy)]
struct CropCandidate {
    corr: f64,
    soft_corr: f64,
    dy: usize,
    dx: usize,
    ty: usize,
    tx: usize,
}

fn cmp_candidates(a: &CropCandidate, b: &CropCandidate) -> Ordering {
    b.corr
        .total_cmp(&a.corr)
        .then_with(|| b.soft_corr.total_cmp(&a.soft_corr))
        .then_with(|| (a.dy, a.dx, a.ty, a.tx).cmp(&(b.dy, b.dx, b.ty, b.tx)))
}

/// Extract a Track B watermark from `cover` via Stage 1 (direct) and optional Stage 2
/// (blind crop sync over a `128`-snapped `<= 1024×1024` central window).
#[must_use]
pub fn extract_watermark_cover(
    cover: &CoverImage,
    enable_crop_search: bool,
) -> Option<ExtractedWatermark> {
    if validate_cover_image(cover).is_err()
        || cover.width < MIN_EXTRACT_DIM
        || cover.height < MIN_EXTRACT_DIM
    {
        return None;
    }

    // Stage 1: Fast direct extraction (dx = 0, dy = 0, tx = 0, ty = 0).
    let (pilot_acc, data_acc) = accumulate_full_image(cover, 0, 0, 0, 0);
    if let Some(found) = decode_from_accumulators(&pilot_acc, &data_acc, (0, 0), false) {
        return Some(found);
    }

    if !enable_crop_search {
        return None;
    }

    // Stage 2: Blind arbitrary-crop sync inside a central <= 1024x1024 window snapped to 128 px.
    let w = cover.width as usize;
    let h = cover.height as usize;
    let win_x = (w.saturating_sub(STAGE2_MAX_WINDOW) / 2) & !127;
    let win_y = (h.saturating_sub(STAGE2_MAX_WINDOW) / 2) & !127;
    let win_w = (w - win_x).min(STAGE2_MAX_WINDOW);
    let win_h = (h - win_y).min(STAGE2_MAX_WINDOW);

    let p_bits = pilot_bits();
    let mut top: Vec<CropCandidate> = Vec::with_capacity(STAGE2_TOP_K + 1);

    for dy in 0..8usize {
        if dy + 8 > win_h {
            continue;
        }
        let blocks_y = (win_h - dy) / 8;
        for dx in 0..8usize {
            if dx + 8 > win_w {
                continue;
            }
            let blocks_x = (win_w - dx) / 8;
            let mut pilot_grid = [0.0f64; 256];

            for by in 0..blocks_y {
                let y0 = win_y + dy + by * 8;
                let gy_row = (by % 16) * 16;
                for bx in 0..blocks_x {
                    let x0 = win_x + dx + bx * 8;
                    if !is_block_strictly_opaque(cover, x0, y0) {
                        continue;
                    }
                    let y_block = load_opaque_block_luma(cover, x0, y0);
                    let d_p = block_dct_pilot_diff(&y_block);
                    pilot_grid[gy_row + (bx % 16)] += d_p.clamp(-EXTRACT_CLIP, EXTRACT_CLIP);
                }
            }

            let mut signs = [0i8; 256];
            for (dst, &v) in signs.iter_mut().zip(pilot_grid.iter()) {
                *dst = if v > 0.0 {
                    1
                } else if v < 0.0 {
                    -1
                } else {
                    0
                };
            }

            for ty in 0..16usize {
                for tx in 0..16usize {
                    let mut dot = 0i32;
                    for gy in 0..16usize {
                        let p_row = ((gy + ty) % 16) * 16;
                        let s_row = gy * 16;
                        for gx in 0..16usize {
                            dot += i32::from(p_bits[p_row + ((gx + tx) % 16)])
                                * i32::from(signs[s_row + gx]);
                        }
                    }
                    let corr = f64::from(dot) / 256.0;
                    if corr >= PILOT_CANDIDATE_THRESHOLD {
                        let mut soft_corr = 0.0f64;
                        for gy in 0..16usize {
                            let p_row = ((gy + ty) % 16) * 16;
                            let s_row = gy * 16;
                            for gx in 0..16usize {
                                soft_corr += f64::from(p_bits[p_row + ((gx + tx) % 16)])
                                    * pilot_grid[s_row + gx];
                            }
                        }
                        let cand = CropCandidate {
                            corr,
                            soft_corr,
                            dy,
                            dx,
                            ty,
                            tx,
                        };
                        top.push(cand);
                        top.sort_by(cmp_candidates);
                        if top.len() > STAGE2_TOP_K {
                            top.truncate(STAGE2_TOP_K);
                        }
                    }
                }
            }
        }
    }

    for cand in top {
        let (full_pilot, full_data) =
            accumulate_full_image(cover, cand.dx, cand.dy, cand.tx, cand.ty);
        let off_x = ((8 * (cand.tx as i32)) - (cand.dx as i32)).rem_euclid(128) as u8;
        let off_y = ((8 * (cand.ty as i32)) - (cand.dy as i32)).rem_euclid(128) as u8;
        if let Some(found) =
            decode_from_accumulators(&full_pilot, &full_data, (off_x, off_y), false)
        {
            return Some(found);
        }
    }

    None
}

/// Stage 3 `.pcert`-assisted streamed full-frame resize recovery (`64 * orig_w` bytes working
/// memory, running Stage 1 only).
#[must_use]
pub fn extract_watermark_rescaled(
    cover: &CoverImage,
    orig_w: u32,
    orig_h: u32,
) -> Option<ExtractedWatermark> {
    if validate_cover_image(cover).is_err() {
        return None;
    }

    let cur_w = cover.width;
    let cur_h = cover.height;
    if cur_w < MIN_EXTRACT_DIM
        || cur_h < MIN_EXTRACT_DIM
        || (cur_w, cur_h) == (orig_w, orig_h)
        || orig_w < STAGE3_MIN_ORIG_DIM
        || orig_h < STAGE3_MIN_ORIG_DIM
    {
        return None;
    }
    let orig_pixels = u64::from(orig_w).checked_mul(u64::from(orig_h))?;
    if orig_pixels > STAGE3_MAX_ORIG_PIXELS {
        return None;
    }

    let orig_aspect = f64::from(orig_w) / f64::from(orig_h);
    let cur_aspect = f64::from(cur_w) / f64::from(cur_h);
    if ((cur_aspect / orig_aspect) - 1.0).abs() > STAGE3_ASPECT_TOLERANCE {
        return None;
    }

    let orig_w_us = orig_w as usize;
    let blocks_x = orig_w_us / 8;
    let blocks_y = (orig_h as usize) / 8;
    let cur_w_f = f64::from(cur_w);
    let cur_h_f = f64::from(cur_h);
    let orig_w_f = f64::from(orig_w);
    let orig_h_f = f64::from(orig_h);
    let max_x = (cur_w - 1) as usize;
    let max_y = (cur_h - 1) as usize;
    let max_x_f = max_x as f64;
    let max_y_f = max_y as f64;

    // 8-row horizontal luma strip: strictly 64 * orig_w bytes (8 * orig_w * 8 bytes).
    let mut strip = vec![0.0f64; orig_w_us * 8];
    let mut pilot_acc = [0.0f64; 256];
    let mut data_acc = [0.0f64; 256];

    for by in 0..blocks_y {
        let base_y = by * 8;
        for row_off in 0..8usize {
            let dy = base_y + row_off;
            let sy = (((dy as f64) + 0.5) * cur_h_f / orig_h_f - 0.5).clamp(0.0, max_y_f);
            let y0 = sy.floor() as usize;
            let y1 = (y0 + 1).min(max_y);
            let fy = sy - (y0 as f64);
            let strip_row = &mut strip[row_off * orig_w_us..(row_off + 1) * orig_w_us];

            for (dx, dst) in strip_row.iter_mut().enumerate() {
                let sx = (((dx as f64) + 0.5) * cur_w_f / orig_w_f - 0.5).clamp(0.0, max_x_f);
                let x0 = sx.floor() as usize;
                let x1 = (x0 + 1).min(max_x);
                let fx = sx - (x0 as f64);

                let v00 = pixel_luma_f64(cover, x0, y0);
                let v10 = pixel_luma_f64(cover, x1, y0);
                let v01 = pixel_luma_f64(cover, x0, y1);
                let v11 = pixel_luma_f64(cover, x1, y1);
                let top = v00 + (v10 - v00) * fx;
                let bot = v01 + (v11 - v01) * fx;
                *dst = top + (bot - top) * fy;
            }
        }

        let slot_row = (by % 16) * 16;
        for bx in 0..blocks_x {
            let x0 = bx * 8;
            let mut y_block = [[0.0f64; 8]; 8];
            for (py, row_out) in y_block.iter_mut().enumerate() {
                let start = py * orig_w_us + x0;
                row_out.copy_from_slice(&strip[start..start + 8]);
            }
            let (d_p, d_d) = block_dct_pair_diffs(&y_block);
            let slot = slot_row + (bx % 16);
            pilot_acc[slot] += d_p.clamp(-EXTRACT_CLIP, EXTRACT_CLIP);
            data_acc[slot] += d_d.clamp(-EXTRACT_CLIP, EXTRACT_CLIP);
        }
    }

    decode_from_accumulators(&pilot_acc, &data_acc, (0, 0), true)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(target_arch = "wasm32"))]
    use crate::stego::image_io::CoverDecodeOptions;
    use crate::stego::image_io::{CoverColorType, PreservedPngChunks};
    #[cfg(not(target_arch = "wasm32"))]
    use crate::stego::scatter::ChaCha20WordStream;
    #[cfg(not(target_arch = "wasm32"))]
    use crate::CoreError;

    fn make_cover(
        width: u32,
        height: u32,
        color_type: CoverColorType,
        pixels: Vec<u8>,
    ) -> CoverImage {
        CoverImage {
            width,
            height,
            color_type,
            pixels,
            chunks: PreservedPngChunks::default(),
            warnings: Vec::new(),
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn compute_psnr_rgb(orig: &CoverImage, modified: &CoverImage) -> f64 {
        assert_eq!(orig.width, modified.width);
        assert_eq!(orig.height, modified.height);
        assert_eq!(orig.color_type, modified.color_type);
        let ch = orig.color_type.channels();
        let mut sse = 0.0f64;
        let mut count = 0u64;
        for (a, b) in orig
            .pixels
            .chunks_exact(ch)
            .zip(modified.pixels.chunks_exact(ch))
        {
            for c in 0..3 {
                let d = f64::from(a[c]) - f64::from(b[c]);
                sse += d * d;
                count += 1;
            }
        }
        if sse == 0.0 {
            return f64::INFINITY;
        }
        let mse = sse / (count as f64);
        10.0 * ((255.0 * 255.0) / mse).log10()
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn crop_cover(cover: &CoverImage, x0: u32, y0: u32, w: u32, h: u32) -> CoverImage {
        let ch = cover.color_type.channels();
        let mut pixels = Vec::with_capacity((w as usize) * (h as usize) * ch);
        for y in 0..h {
            let src_row = ((y0 + y) as usize * cover.width as usize + x0 as usize) * ch;
            pixels.extend_from_slice(&cover.pixels[src_row..src_row + (w as usize) * ch]);
        }
        make_cover(w, h, cover.color_type, pixels)
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn resize_bilinear_rgb(cover: &CoverImage, new_w: u32, new_h: u32) -> CoverImage {
        assert_eq!(cover.color_type, CoverColorType::Rgb8);
        let mut pixels = vec![0u8; (new_w as usize) * (new_h as usize) * 3];
        let src_w = cover.width as usize;
        let src_h = cover.height as usize;
        for dy in 0..new_h as usize {
            let sy = (((dy as f64) + 0.5) * (src_h as f64) / (new_h as f64) - 0.5)
                .clamp(0.0, (src_h - 1) as f64);
            let y0 = sy.floor() as usize;
            let y1 = (y0 + 1).min(src_h - 1);
            let fy = sy - (y0 as f64);
            for dx in 0..new_w as usize {
                let sx = (((dx as f64) + 0.5) * (src_w as f64) / (new_w as f64) - 0.5)
                    .clamp(0.0, (src_w - 1) as f64);
                let x0 = sx.floor() as usize;
                let x1 = (x0 + 1).min(src_w - 1);
                let fx = sx - (x0 as f64);
                let dst = (dy * (new_w as usize) + dx) * 3;
                for c in 0..3 {
                    let v00 = f64::from(cover.pixels[(y0 * src_w + x0) * 3 + c]);
                    let v10 = f64::from(cover.pixels[(y0 * src_w + x1) * 3 + c]);
                    let v01 = f64::from(cover.pixels[(y1 * src_w + x0) * 3 + c]);
                    let v11 = f64::from(cover.pixels[(y1 * src_w + x1) * 3 + c]);
                    let top = v00 + (v10 - v00) * fx;
                    let bot = v01 + (v11 - v01) * fx;
                    pixels[dst + c] = (top + (bot - top) * fy).round().clamp(0.0, 255.0) as u8;
                }
            }
        }
        make_cover(new_w, new_h, CoverColorType::Rgb8, pixels)
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn jpeg_roundtrip(cover: &CoverImage, quality: u8) -> CoverImage {
        assert_eq!(cover.color_type, CoverColorType::Rgb8);
        let mut jpeg_bytes = Vec::new();
        let mut enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpeg_bytes, quality);
        enc.encode(
            &cover.pixels,
            cover.width,
            cover.height,
            image::ExtendedColorType::Rgb8,
        )
        .expect("encode jpeg");
        crate::stego::image_io::decode_cover(
            &jpeg_bytes,
            CoverDecodeOptions {
                allow_detectable_cover: true,
                keep_exif: false,
            },
        )
        .expect("decode jpeg")
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn load_kungfutze() -> CoverImage {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/kungfutze.png");
        let bytes = std::fs::read(&path).expect("read assets/kungfutze.png");
        crate::stego::image_io::decode_cover(
            &bytes,
            CoverDecodeOptions {
                allow_detectable_cover: true,
                keep_exif: false,
            },
        )
        .expect("decode kungfutze.png")
    }

    #[test]
    #[cfg(not(target_arch = "wasm32"))]
    fn test_cos8_ortho_table_and_track_b_survival_on_kungfutze_and_saturated_covers() {
        // 1. Verify COS8_ORTHO vs reference within 1e-15.
        for (u, row) in COS8_ORTHO.iter().enumerate() {
            let alpha = if u == 0 {
                (1.0_f64 / 8.0).sqrt()
            } else {
                (2.0_f64 / 8.0).sqrt()
            };
            for (n, &entry) in row.iter().enumerate() {
                let angle = std::f64::consts::PI * (((2 * n + 1) * u) as f64) / 16.0;
                let expected = alpha * angle.cos();
                let diff = (entry - expected).abs();
                assert!(
                    diff < 1e-15,
                    "COS8_ORTHO[{u}][{n}] drift {diff:e} >= 1e-15 (got {entry}, expected {expected})"
                );
            }
        }

        let pid: [u8; 16] = [
            0xDE, 0xAD, 0xBE, 0xEF, 0x10, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23,
            0x45, 0x67,
        ];

        // 2. 512x512 crop of kungfutze.png: Balanced PSNR >= 38.0 dB, 0/32 errors at None, 85, 75, 60;
        //    Crop(37, 53) 256x256 + Q=70 recovers exact crop_offset == (37, 53);
        //    75% resize + Q=70 passes via extract_watermark_rescaled.
        let kf_full = load_kungfutze();
        let kf_512 = crop_cover(&kf_full, 800, 600, 512, 512);
        let mut kf_wm = kf_512.clone();
        embed_watermark_cover(&mut kf_wm, &pid, WatermarkStrength::Balanced)
            .expect("embed Balanced on 512x512 kungfutze");
        let psnr = compute_psnr_rgb(&kf_512, &kf_wm);
        assert!(psnr >= 38.0, "Balanced PSNR {psnr:.2} dB < 38.0 dB");

        let ext_direct =
            extract_watermark_cover(&kf_wm, false).expect("extract lossless watermark");
        assert_eq!(ext_direct.provenance_id, pid);
        assert_eq!(ext_direct.rs_errors_corrected, 0);
        assert_eq!(ext_direct.crop_offset, (0, 0));
        assert!(!ext_direct.rescaled_from_receipt);

        for q in [85u8, 75, 60] {
            let jpg = jpeg_roundtrip(&kf_wm, q);
            let ext = extract_watermark_cover(&jpg, false)
                .unwrap_or_else(|| panic!("extract Balanced at Q={q}"));
            assert_eq!(ext.provenance_id, pid, "Q={q} pid mismatch");
            assert_eq!(ext.rs_errors_corrected, 0, "Q={q} expected 0/32 RS errors");
        }

        let cropped_256 = crop_cover(&kf_wm, 37, 53, 256, 256);
        let cropped_256_q70 = jpeg_roundtrip(&cropped_256, 70);
        let ext_crop = extract_watermark_cover(&cropped_256_q70, true)
            .expect("extract Crop(37,53) 256x256 + Q=70");
        assert_eq!(ext_crop.provenance_id, pid);
        assert_eq!(ext_crop.crop_offset, (37, 53));
        assert!(!ext_crop.rescaled_from_receipt);

        let resized_75 = resize_bilinear_rgb(&kf_wm, 384, 384);
        let resized_75_q70 = jpeg_roundtrip(&resized_75, 70);
        let ext_rescaled = extract_watermark_rescaled(&resized_75_q70, 512, 512)
            .expect("extract 75% resize + Q=70");
        assert_eq!(ext_rescaled.provenance_id, pid);
        assert_eq!(ext_rescaled.crop_offset, (0, 0));
        assert!(ext_rescaled.rescaled_from_receipt);

        // 3. >1024 px kungfutze.png cropped to 1200x900 at (37, 53) + Q=70 -> Stage 2 window snap.
        let mut kf_large_wm = kf_full.clone();
        embed_watermark_cover(&mut kf_large_wm, &pid, WatermarkStrength::Balanced)
            .expect("embed Balanced on full kungfutze");
        let large_crop = crop_cover(&kf_large_wm, 37, 53, 1200, 900);
        let large_crop_q70 = jpeg_roundtrip(&large_crop, 70);
        let ext_large_crop = extract_watermark_cover(&large_crop_q70, true)
            .expect("extract 1200x900 crop at (37,53) + Q=70");
        assert_eq!(ext_large_crop.provenance_id, pid);
        assert_eq!(ext_large_crop.crop_offset, (37, 53));

        // 4. Pure-white (255,255,255) and pure-black (0,0,0) 512x512 covers:
        //    Subtle @ Q=75, Balanced @ Q=60, Strong @ Q=45 extract with 0/32 byte errors.
        for (label, fill) in [("white", 255u8), ("black", 0u8)] {
            for (strength, q) in [
                (WatermarkStrength::Subtle, 75u8),
                (WatermarkStrength::Balanced, 60u8),
                (WatermarkStrength::Strong, 45u8),
            ] {
                let mut cover =
                    make_cover(512, 512, CoverColorType::Rgb8, vec![fill; 512 * 512 * 3]);
                embed_watermark_cover(&mut cover, &pid, strength)
                    .unwrap_or_else(|e| panic!("embed {strength:?} on {label}: {e}"));
                let jpg = jpeg_roundtrip(&cover, q);
                let ext = extract_watermark_cover(&jpg, false)
                    .unwrap_or_else(|| panic!("extract {strength:?} on {label} @ Q={q}"));
                assert_eq!(
                    ext.provenance_id, pid,
                    "{label} {strength:?} Q={q} pid mismatch"
                );
                assert_eq!(
                    ext.rs_errors_corrected, 0,
                    "{label} {strength:?} Q={q} expected 0/32 byte errors"
                );
            }
        }

        // 5. Capacity & transparency guards.
        let mut small_383 = make_cover(383, 384, CoverColorType::Rgb8, vec![128u8; 383 * 384 * 3]);
        assert!(matches!(
            embed_watermark_cover(&mut small_383, &pid, WatermarkStrength::Subtle),
            Err(CoreError::InsufficientCapacity(_))
        ));
        let mut small_255 = make_cover(255, 256, CoverColorType::Rgb8, vec![128u8; 255 * 256 * 3]);
        assert!(matches!(
            embed_watermark_cover(&mut small_255, &pid, WatermarkStrength::Balanced),
            Err(CoreError::InsufficientCapacity(_))
        ));
        assert!(matches!(
            embed_watermark_cover(&mut small_255, &pid, WatermarkStrength::Strong),
            Err(CoreError::InsufficientCapacity(_))
        ));

        // Rgba8 missing strictly-opaque tile slot (0, 0) across all 4 macro-tiles of a 256x256 cover.
        let mut rgba_missing_slot =
            make_cover(256, 256, CoverColorType::Rgba8, vec![255u8; 256 * 256 * 4]);
        for ty in 0..2 {
            for tx in 0..2 {
                // Make pixel (tx*128, ty*128) semi-transparent (alpha = 254), invalidating slot (0,0).
                let idx = ((ty * 128) * 256 + (tx * 128)) * 4;
                rgba_missing_slot.pixels[idx + 3] = 254;
            }
        }
        assert!(matches!(
            embed_watermark_cover(&mut rgba_missing_slot, &pid, WatermarkStrength::Balanced),
            Err(CoreError::InsufficientCapacity(_))
        ));

        // 6. False positives: unmarked kungfutze (multiple crops), synthetic presets, random noise -> None.
        assert!(extract_watermark_cover(&kf_full, true).is_none());
        assert!(extract_watermark_cover(&crop_cover(&kf_full, 0, 0, 512, 512), true).is_none());
        assert!(extract_watermark_cover(&crop_cover(&kf_full, 123, 77, 320, 320), true).is_none());

        // Synthetic presets: flat, gradient, checkerboard.
        let flat = make_cover(256, 256, CoverColorType::Rgb8, vec![128u8; 256 * 256 * 3]);
        assert!(extract_watermark_cover(&flat, true).is_none());

        let mut grad = Vec::with_capacity(256 * 256 * 3);
        let mut checker = Vec::with_capacity(256 * 256 * 3);
        for y in 0..256u32 {
            for x in 0..256u32 {
                grad.extend_from_slice(&[x as u8, y as u8, ((x + y) / 2) as u8]);
                let c = if ((x / 8) + (y / 8)) % 2 == 0 {
                    220u8
                } else {
                    35u8
                };
                checker.extend_from_slice(&[c, c, c]);
            }
        }
        assert!(
            extract_watermark_cover(&make_cover(256, 256, CoverColorType::Rgb8, grad), true)
                .is_none()
        );
        assert!(extract_watermark_cover(
            &make_cover(256, 256, CoverColorType::Rgb8, checker),
            true
        )
        .is_none());

        let mut stream = ChaCha20WordStream::new(&[0x99; 32]);
        let mut noise = vec![0u8; 256 * 256 * 3];
        for chunk in noise.chunks_mut(4) {
            let w = stream.next_u32().to_le_bytes();
            chunk.copy_from_slice(&w[..chunk.len()]);
        }
        assert!(
            extract_watermark_cover(&make_cover(256, 256, CoverColorType::Rgb8, noise), true)
                .is_none()
        );
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn test_rgba_partial_transparency_and_stage3_guards() {
        let pid: [u8; 16] = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
            0xFF, 0x00,
        ];

        // 256x256 Rgba8 with top-left 128x128 macro-tile transparent (alpha = 0) and other 3 tiles opaque.
        let mut rgba = make_cover(256, 256, CoverColorType::Rgba8, vec![140u8; 256 * 256 * 4]);
        for y in 0..256usize {
            for x in 0..256usize {
                let idx = (y * 256 + x) * 4;
                rgba.pixels[idx + 3] = if x < 128 && y < 128 { 0 } else { 255 };
            }
        }
        let orig_corner_pixels: Vec<u8> = (0..128usize)
            .flat_map(|y| {
                let start = (y * 256) * 4;
                rgba.pixels[start..start + 128 * 4].to_vec()
            })
            .collect();

        embed_watermark_cover(&mut rgba, &pid, WatermarkStrength::Balanced)
            .expect("Rgba8 with 3 opaque macro-tiles covers all 256 slots");

        // Transparent corner must remain completely unmodified.
        let after_corner_pixels: Vec<u8> = (0..128usize)
            .flat_map(|y| {
                let start = (y * 256) * 4;
                rgba.pixels[start..start + 128 * 4].to_vec()
            })
            .collect();
        assert_eq!(orig_corner_pixels, after_corner_pixels);

        let ext = extract_watermark_cover(&rgba, false).expect("extract from partial-alpha Rgba8");
        assert_eq!(ext.provenance_id, pid);
        assert_eq!(ext.rs_errors_corrected, 0);

        // Fully transparent Rgba8 returns None cleanly without panicking.
        let transparent = make_cover(256, 256, CoverColorType::Rgba8, vec![0u8; 256 * 256 * 4]);
        assert!(extract_watermark_cover(&transparent, true).is_none());

        // Stage 3 guards: same dimensions, >16 MP orig, aspect drift >3%, too small orig/cur -> None.
        let small = make_cover(192, 192, CoverColorType::Rgb8, vec![128u8; 192 * 192 * 3]);
        assert!(extract_watermark_rescaled(&small, 192, 192).is_none());
        assert!(extract_watermark_rescaled(&small, 4097, 4097).is_none());
        assert!(extract_watermark_rescaled(&small, 256, 320).is_none());
        assert!(extract_watermark_rescaled(&small, 240, 240).is_none());
    }
}
