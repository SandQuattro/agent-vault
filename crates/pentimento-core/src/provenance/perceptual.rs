//! Streamed deterministic perceptual hash (`pHash64`) and `16×16` regional luminance grid.
//!
//! All arithmetic is deterministic IEEE-754 `f64` with zero runtime `cos`/`sqrt` calls and
//! zero full-resolution `Vec<f64>` allocations so native 64-bit and 32-bit `wasm32` outputs
//! match bit-for-bit within a tiny bounded working set.

use core::cmp::Ordering;

use crate::stego::image_io::{CoverColorType, CoverImage};

/// Threshold (`|orig - cur| >= 25`) for flagging full-frame `16×16` luminance cells.
const FULL_BLOCK_DIFF_THRESHOLD: u8 = 25;

/// Threshold (`|expected - cur| >= 32`) for flagging crop-aligned luminance cells.
const CROP_BLOCK_DIFF_THRESHOLD: u8 = 32;

/// Maximum number of `(cy, cx)` candidate crop origins evaluated in row-major order.
const MAX_CROP_CANDIDATES: usize = 4096;

/// Compile-time orthonormal Type-II 1D DCT-II basis rows (`N = 32`, `u = 0..=8`, `n = 0..32`)
/// encoded as exact IEEE-754 `f64::from_bits` literals for cross-architecture determinism.
#[rustfmt::skip]
const COS32_ORTHO: [[f64; 32]; 9] = [
    [
        f64::from_bits(0x3fc6a09e667f3bcd), f64::from_bits(0x3fc6a09e667f3bcd), f64::from_bits(0x3fc6a09e667f3bcd), f64::from_bits(0x3fc6a09e667f3bcd),
        f64::from_bits(0x3fc6a09e667f3bcd), f64::from_bits(0x3fc6a09e667f3bcd), f64::from_bits(0x3fc6a09e667f3bcd), f64::from_bits(0x3fc6a09e667f3bcd),
        f64::from_bits(0x3fc6a09e667f3bcd), f64::from_bits(0x3fc6a09e667f3bcd), f64::from_bits(0x3fc6a09e667f3bcd), f64::from_bits(0x3fc6a09e667f3bcd),
        f64::from_bits(0x3fc6a09e667f3bcd), f64::from_bits(0x3fc6a09e667f3bcd), f64::from_bits(0x3fc6a09e667f3bcd), f64::from_bits(0x3fc6a09e667f3bcd),
        f64::from_bits(0x3fc6a09e667f3bcd), f64::from_bits(0x3fc6a09e667f3bcd), f64::from_bits(0x3fc6a09e667f3bcd), f64::from_bits(0x3fc6a09e667f3bcd),
        f64::from_bits(0x3fc6a09e667f3bcd), f64::from_bits(0x3fc6a09e667f3bcd), f64::from_bits(0x3fc6a09e667f3bcd), f64::from_bits(0x3fc6a09e667f3bcd),
        f64::from_bits(0x3fc6a09e667f3bcd), f64::from_bits(0x3fc6a09e667f3bcd), f64::from_bits(0x3fc6a09e667f3bcd), f64::from_bits(0x3fc6a09e667f3bcd),
        f64::from_bits(0x3fc6a09e667f3bcd), f64::from_bits(0x3fc6a09e667f3bcd), f64::from_bits(0x3fc6a09e667f3bcd), f64::from_bits(0x3fc6a09e667f3bcd),
    ],
    [
        f64::from_bits(0x3fcff621e3796d7e), f64::from_bits(0x3fcfa7557f08a517), f64::from_bits(0x3fcf0a7efb9230d7), f64::from_bits(0x3fce212104f686e5),
        f64::from_bits(0x3fcced7af43cc773), f64::from_bits(0x3fcb728345196e3e), f64::from_bits(0x3fc9b3e047f38741), f64::from_bits(0x3fc7b5df226aafaf),
        f64::from_bits(0x3fc57d69348ceca0), f64::from_bits(0x3fc30ff7fce17035), f64::from_bits(0x3fc073879922ffee), f64::from_bits(0x3fbb5d1009e15cc0),
        f64::from_bits(0x3fb58f9a75ab1fdd), f64::from_bits(0x3faf19f97b215f1b), f64::from_bits(0x3fa2c8106e8e613a), f64::from_bits(0x3f891f65f10dd814),
        f64::from_bits(0xbf891f65f10dd814), f64::from_bits(0xbfa2c8106e8e613a), f64::from_bits(0xbfaf19f97b215f1b), f64::from_bits(0xbfb58f9a75ab1fdd),
        f64::from_bits(0xbfbb5d1009e15cc0), f64::from_bits(0xbfc073879922ffee), f64::from_bits(0xbfc30ff7fce17035), f64::from_bits(0xbfc57d69348ceca0),
        f64::from_bits(0xbfc7b5df226aafaf), f64::from_bits(0xbfc9b3e047f38741), f64::from_bits(0xbfcb728345196e3e), f64::from_bits(0xbfcced7af43cc773),
        f64::from_bits(0xbfce212104f686e5), f64::from_bits(0xbfcf0a7efb9230d7), f64::from_bits(0xbfcfa7557f08a517), f64::from_bits(0xbfcff621e3796d7e),
    ],
    [
        f64::from_bits(0x3fcfd88da3d12526), f64::from_bits(0x3fce9f4156c62dda), f64::from_bits(0x3fcc38b2f180bdb1), f64::from_bits(0x3fc8bc806b151741),
        f64::from_bits(0x3fc44cf325091dd6), f64::from_bits(0x3fbe2b5d3806f63b), f64::from_bits(0x3fb294062ed59f06), f64::from_bits(0x3f9917a6bc29b42c),
        f64::from_bits(0xbf9917a6bc29b42c), f64::from_bits(0xbfb294062ed59f06), f64::from_bits(0xbfbe2b5d3806f63b), f64::from_bits(0xbfc44cf325091dd6),
        f64::from_bits(0xbfc8bc806b151741), f64::from_bits(0xbfcc38b2f180bdb1), f64::from_bits(0xbfce9f4156c62dda), f64::from_bits(0xbfcfd88da3d12526),
        f64::from_bits(0xbfcfd88da3d12526), f64::from_bits(0xbfce9f4156c62dda), f64::from_bits(0xbfcc38b2f180bdb1), f64::from_bits(0xbfc8bc806b151741),
        f64::from_bits(0xbfc44cf325091dd6), f64::from_bits(0xbfbe2b5d3806f63b), f64::from_bits(0xbfb294062ed59f06), f64::from_bits(0xbf9917a6bc29b42c),
        f64::from_bits(0x3f9917a6bc29b42c), f64::from_bits(0x3fb294062ed59f06), f64::from_bits(0x3fbe2b5d3806f63b), f64::from_bits(0x3fc44cf325091dd6),
        f64::from_bits(0x3fc8bc806b151741), f64::from_bits(0x3fcc38b2f180bdb1), f64::from_bits(0x3fce9f4156c62dda), f64::from_bits(0x3fcfd88da3d12526),
    ],
    [
        f64::from_bits(0x3fcfa7557f08a517), f64::from_bits(0x3fcced7af43cc773), f64::from_bits(0x3fc7b5df226aafaf), f64::from_bits(0x3fc073879922ffee),
        f64::from_bits(0x3faf19f97b215f1b), f64::from_bits(0xbf891f65f10dd814), f64::from_bits(0xbfb58f9a75ab1fdd), f64::from_bits(0xbfc30ff7fce17035),
        f64::from_bits(0xbfc9b3e047f38741), f64::from_bits(0xbfce212104f686e5), f64::from_bits(0xbfcff621e3796d7e), f64::from_bits(0xbfcf0a7efb9230d7),
        f64::from_bits(0xbfcb728345196e3e), f64::from_bits(0xbfc57d69348ceca0), f64::from_bits(0xbfbb5d1009e15cc0), f64::from_bits(0xbfa2c8106e8e613a),
        f64::from_bits(0x3fa2c8106e8e613a), f64::from_bits(0x3fbb5d1009e15cc0), f64::from_bits(0x3fc57d69348ceca0), f64::from_bits(0x3fcb728345196e3e),
        f64::from_bits(0x3fcf0a7efb9230d7), f64::from_bits(0x3fcff621e3796d7e), f64::from_bits(0x3fce212104f686e5), f64::from_bits(0x3fc9b3e047f38741),
        f64::from_bits(0x3fc30ff7fce17035), f64::from_bits(0x3fb58f9a75ab1fdd), f64::from_bits(0x3f891f65f10dd814), f64::from_bits(0xbfaf19f97b215f1b),
        f64::from_bits(0xbfc073879922ffee), f64::from_bits(0xbfc7b5df226aafaf), f64::from_bits(0xbfcced7af43cc773), f64::from_bits(0xbfcfa7557f08a517),
    ],
    [
        f64::from_bits(0x3fcf6297cff75cb0), f64::from_bits(0x3fca9b66290ea1a3), f64::from_bits(0x3fc1c73b39ae68c8), f64::from_bits(0x3fa8f8b83c69a60b),
        f64::from_bits(0xbfa8f8b83c69a60b), f64::from_bits(0xbfc1c73b39ae68c8), f64::from_bits(0xbfca9b66290ea1a3), f64::from_bits(0xbfcf6297cff75cb0),
        f64::from_bits(0xbfcf6297cff75cb0), f64::from_bits(0xbfca9b66290ea1a3), f64::from_bits(0xbfc1c73b39ae68c8), f64::from_bits(0xbfa8f8b83c69a60b),
        f64::from_bits(0x3fa8f8b83c69a60b), f64::from_bits(0x3fc1c73b39ae68c8), f64::from_bits(0x3fca9b66290ea1a3), f64::from_bits(0x3fcf6297cff75cb0),
        f64::from_bits(0x3fcf6297cff75cb0), f64::from_bits(0x3fca9b66290ea1a3), f64::from_bits(0x3fc1c73b39ae68c8), f64::from_bits(0x3fa8f8b83c69a60b),
        f64::from_bits(0xbfa8f8b83c69a60b), f64::from_bits(0xbfc1c73b39ae68c8), f64::from_bits(0xbfca9b66290ea1a3), f64::from_bits(0xbfcf6297cff75cb0),
        f64::from_bits(0xbfcf6297cff75cb0), f64::from_bits(0xbfca9b66290ea1a3), f64::from_bits(0xbfc1c73b39ae68c8), f64::from_bits(0xbfa8f8b83c69a60b),
        f64::from_bits(0x3fa8f8b83c69a60b), f64::from_bits(0x3fc1c73b39ae68c8), f64::from_bits(0x3fca9b66290ea1a3), f64::from_bits(0x3fcf6297cff75cb0),
    ],
    [
        f64::from_bits(0x3fcf0a7efb9230d7), f64::from_bits(0x3fc7b5df226aafaf), f64::from_bits(0x3fb58f9a75ab1fdd), f64::from_bits(0xbfa2c8106e8e613a),
        f64::from_bits(0xbfc30ff7fce17035), f64::from_bits(0xbfcced7af43cc773), f64::from_bits(0xbfcff621e3796d7e), f64::from_bits(0xbfcb728345196e3e),
        f64::from_bits(0xbfc073879922ffee), f64::from_bits(0xbf891f65f10dd814), f64::from_bits(0x3fbb5d1009e15cc0), f64::from_bits(0x3fc9b3e047f38741),
        f64::from_bits(0x3fcfa7557f08a517), f64::from_bits(0x3fce212104f686e5), f64::from_bits(0x3fc57d69348ceca0), f64::from_bits(0x3faf19f97b215f1b),
        f64::from_bits(0xbfaf19f97b215f1b), f64::from_bits(0xbfc57d69348ceca0), f64::from_bits(0xbfce212104f686e5), f64::from_bits(0xbfcfa7557f08a517),
        f64::from_bits(0xbfc9b3e047f38741), f64::from_bits(0xbfbb5d1009e15cc0), f64::from_bits(0x3f891f65f10dd814), f64::from_bits(0x3fc073879922ffee),
        f64::from_bits(0x3fcb728345196e3e), f64::from_bits(0x3fcff621e3796d7e), f64::from_bits(0x3fcced7af43cc773), f64::from_bits(0x3fc30ff7fce17035),
        f64::from_bits(0x3fa2c8106e8e613a), f64::from_bits(0xbfb58f9a75ab1fdd), f64::from_bits(0xbfc7b5df226aafaf), f64::from_bits(0xbfcf0a7efb9230d7),
    ],
    [
        f64::from_bits(0x3fce9f4156c62dda), f64::from_bits(0x3fc44cf325091dd6), f64::from_bits(0x3f9917a6bc29b42c), f64::from_bits(0xbfbe2b5d3806f63b),
        f64::from_bits(0xbfcc38b2f180bdb1), f64::from_bits(0xbfcfd88da3d12526), f64::from_bits(0xbfc8bc806b151741), f64::from_bits(0xbfb294062ed59f06),
        f64::from_bits(0x3fb294062ed59f06), f64::from_bits(0x3fc8bc806b151741), f64::from_bits(0x3fcfd88da3d12526), f64::from_bits(0x3fcc38b2f180bdb1),
        f64::from_bits(0x3fbe2b5d3806f63b), f64::from_bits(0xbf9917a6bc29b42c), f64::from_bits(0xbfc44cf325091dd6), f64::from_bits(0xbfce9f4156c62dda),
        f64::from_bits(0xbfce9f4156c62dda), f64::from_bits(0xbfc44cf325091dd6), f64::from_bits(0xbf9917a6bc29b42c), f64::from_bits(0x3fbe2b5d3806f63b),
        f64::from_bits(0x3fcc38b2f180bdb1), f64::from_bits(0x3fcfd88da3d12526), f64::from_bits(0x3fc8bc806b151741), f64::from_bits(0x3fb294062ed59f06),
        f64::from_bits(0xbfb294062ed59f06), f64::from_bits(0xbfc8bc806b151741), f64::from_bits(0xbfcfd88da3d12526), f64::from_bits(0xbfcc38b2f180bdb1),
        f64::from_bits(0xbfbe2b5d3806f63b), f64::from_bits(0x3f9917a6bc29b42c), f64::from_bits(0x3fc44cf325091dd6), f64::from_bits(0x3fce9f4156c62dda),
    ],
    [
        f64::from_bits(0x3fce212104f686e5), f64::from_bits(0x3fc073879922ffee), f64::from_bits(0xbfa2c8106e8e613a), f64::from_bits(0xbfc7b5df226aafaf),
        f64::from_bits(0xbfcff621e3796d7e), f64::from_bits(0xbfc9b3e047f38741), f64::from_bits(0xbfaf19f97b215f1b), f64::from_bits(0x3fbb5d1009e15cc0),
        f64::from_bits(0x3fcced7af43cc773), f64::from_bits(0x3fcf0a7efb9230d7), f64::from_bits(0x3fc30ff7fce17035), f64::from_bits(0xbf891f65f10dd814),
        f64::from_bits(0xbfc57d69348ceca0), f64::from_bits(0xbfcfa7557f08a517), f64::from_bits(0xbfcb728345196e3e), f64::from_bits(0xbfb58f9a75ab1fdd),
        f64::from_bits(0x3fb58f9a75ab1fdd), f64::from_bits(0x3fcb728345196e3e), f64::from_bits(0x3fcfa7557f08a517), f64::from_bits(0x3fc57d69348ceca0),
        f64::from_bits(0x3f891f65f10dd814), f64::from_bits(0xbfc30ff7fce17035), f64::from_bits(0xbfcf0a7efb9230d7), f64::from_bits(0xbfcced7af43cc773),
        f64::from_bits(0xbfbb5d1009e15cc0), f64::from_bits(0x3faf19f97b215f1b), f64::from_bits(0x3fc9b3e047f38741), f64::from_bits(0x3fcff621e3796d7e),
        f64::from_bits(0x3fc7b5df226aafaf), f64::from_bits(0x3fa2c8106e8e613a), f64::from_bits(0xbfc073879922ffee), f64::from_bits(0xbfce212104f686e5),
    ],
    [
        f64::from_bits(0x3fcd906bcf328d46), f64::from_bits(0x3fb87de2a6aea963), f64::from_bits(0xbfb87de2a6aea963), f64::from_bits(0xbfcd906bcf328d46),
        f64::from_bits(0xbfcd906bcf328d46), f64::from_bits(0xbfb87de2a6aea963), f64::from_bits(0x3fb87de2a6aea963), f64::from_bits(0x3fcd906bcf328d46),
        f64::from_bits(0x3fcd906bcf328d46), f64::from_bits(0x3fb87de2a6aea963), f64::from_bits(0xbfb87de2a6aea963), f64::from_bits(0xbfcd906bcf328d46),
        f64::from_bits(0xbfcd906bcf328d46), f64::from_bits(0xbfb87de2a6aea963), f64::from_bits(0x3fb87de2a6aea963), f64::from_bits(0x3fcd906bcf328d46),
        f64::from_bits(0x3fcd906bcf328d46), f64::from_bits(0x3fb87de2a6aea963), f64::from_bits(0xbfb87de2a6aea963), f64::from_bits(0xbfcd906bcf328d46),
        f64::from_bits(0xbfcd906bcf328d46), f64::from_bits(0xbfb87de2a6aea963), f64::from_bits(0x3fb87de2a6aea963), f64::from_bits(0x3fcd906bcf328d46),
        f64::from_bits(0x3fcd906bcf328d46), f64::from_bits(0x3fb87de2a6aea963), f64::from_bits(0xbfb87de2a6aea963), f64::from_bits(0xbfcd906bcf328d46),
        f64::from_bits(0xbfcd906bcf328d46), f64::from_bits(0xbfb87de2a6aea963), f64::from_bits(0x3fb87de2a6aea963), f64::from_bits(0x3fcd906bcf328d46),
    ],
];

/// Regional luminance comparison report (`16×16` full-frame or `gw × gh` cropped).
#[derive(Debug, Clone, PartialEq)]
pub struct BlockDiffReport {
    /// Grid width in cells (`16` for full-frame, `1..=16` for cropped).
    pub grid_w: u8,
    /// Grid height in cells (`16` for full-frame, `1..=16` for cropped).
    pub grid_h: u8,
    /// Per-cell flagging threshold (`25` for full-frame, `32` for cropped).
    pub threshold: u8,
    /// Per-cell absolute luminance differences (length `grid_w * grid_h`).
    pub deltas: Vec<u8>,
    /// Maximum absolute cell difference across the grid.
    pub max_delta: u8,
    /// Mean absolute cell difference across the grid.
    pub mean_delta: f64,
    /// Count of cells whose delta is `>= threshold`.
    pub flagged_cells: u16,
}

/// Crop-aligned regional luminance match report.
#[derive(Debug, Clone, PartialEq)]
pub struct CropMatchReport {
    /// Estimated `(cx, cy)` top-left origin in original image coordinates.
    pub origin: (u32, u32),
    /// `true` iff the crop spans at least `25%` of each original axis (`raw_gw >= 4 && raw_gh >= 4`).
    pub strong_binding: bool,
    /// Regional luminance comparison over the native-density cropped grid.
    pub diff: BlockDiffReport,
}

/// Compute canonical alpha-safe BT.601 luminance (`f64`) for pixel `(x, y)` directly from
/// `cover.pixels` with `O(1)` memory.
///
/// For `Rgba8`, RGB channels are composited over neutral mid-gray `128.0` before BT.601 luma.
/// Returns `0.0` if `(x, y)` is out of bounds.
#[inline]
#[must_use]
pub fn pixel_luma_f64(cover: &CoverImage, x: usize, y: usize) -> f64 {
    let w = cover.width as usize;
    let h = cover.height as usize;
    if x >= w || y >= h {
        return 0.0;
    }
    match cover.color_type {
        CoverColorType::Rgb8 => {
            let idx = (y * w + x) * 3;
            let Some(px) = cover.pixels.get(idx..idx + 3) else {
                return 0.0;
            };
            0.299 * f64::from(px[0]) + 0.587 * f64::from(px[1]) + 0.114 * f64::from(px[2])
        }
        CoverColorType::Rgba8 => {
            let idx = (y * w + x) * 4;
            let Some(px) = cover.pixels.get(idx..idx + 4) else {
                return 0.0;
            };
            let a = f64::from(px[3]);
            let inv_a = 255.0 - a;
            let r = (f64::from(px[0]) * a + 128.0 * inv_a) / 255.0;
            let g = (f64::from(px[1]) * a + 128.0 * inv_a) / 255.0;
            let b = (f64::from(px[2]) * a + 128.0 * inv_a) / 255.0;
            0.299 * r + 0.587 * g + 0.114 * b
        }
    }
}

/// Streamed exact area-box resampling of `cover` luma into `dst_w × dst_h` `f64` values.
///
/// Allocates only `dst_w * dst_h` floats (never allocates a full-resolution `f64` plane).
#[must_use]
pub fn resample_cover_luma_box(cover: &CoverImage, dst_w: usize, dst_h: usize) -> Vec<f64> {
    if dst_w == 0 || dst_h == 0 {
        return Vec::new();
    }
    let mut out = vec![0.0f64; dst_w * dst_h];
    let src_w = cover.width as usize;
    let src_h = cover.height as usize;
    if src_w == 0 || src_h == 0 {
        return out;
    }

    let src_w_f = src_w as f64;
    let src_h_f = src_h as f64;
    let dst_w_f = dst_w as f64;
    let dst_h_f = dst_h as f64;

    for dy in 0..dst_h {
        let y0 = (dy as f64) * src_h_f / dst_h_f;
        let y1 = ((dy + 1) as f64) * src_h_f / dst_h_f;
        let iy0 = (y0.floor() as usize).min(src_h);
        let iy1 = (y1.ceil() as usize).min(src_h);

        for dx in 0..dst_w {
            let x0 = (dx as f64) * src_w_f / dst_w_f;
            let x1 = ((dx + 1) as f64) * src_w_f / dst_w_f;
            let ix0 = (x0.floor() as usize).min(src_w);
            let ix1 = (x1.ceil() as usize).min(src_w);

            let mut acc = 0.0f64;
            let mut wsum = 0.0f64;
            for sy in iy0..iy1 {
                let wy = y1.min((sy + 1) as f64) - y0.max(sy as f64);
                for sx in ix0..ix1 {
                    let wx = x1.min((sx + 1) as f64) - x0.max(sx as f64);
                    let wt = wx * wy;
                    acc += pixel_luma_f64(cover, sx, sy) * wt;
                    wsum += wt;
                }
            }
            out[dy * dst_w + dx] = if wsum > 0.0 { acc / wsum } else { 0.0 };
        }
    }

    out
}

/// Compute a deterministic 64-bit DCT perceptual hash (`pHash64`) directly from `cover`.
#[must_use]
pub fn compute_phash64(cover: &CoverImage) -> u64 {
    let luma32 = resample_cover_luma_box(cover, 32, 32);

    // Separable 9x9 low-frequency 2D DCT: row pass then column pass.
    let mut row_dct = [[0.0f64; 9]; 32];
    for y in 0..32 {
        let row = &luma32[y * 32..(y + 1) * 32];
        for (v, basis_row) in COS32_ORTHO.iter().enumerate() {
            let mut acc = 0.0f64;
            for x in 0..32 {
                acc += row[x] * basis_row[x];
            }
            row_dct[y][v] = acc;
        }
    }

    let mut dct = [[0.0f64; 9]; 9];
    for (u, basis_col) in COS32_ORTHO.iter().enumerate() {
        for v in 0..9 {
            let mut acc = 0.0f64;
            for y in 0..32 {
                acc += row_dct[y][v] * basis_col[y];
            }
            dct[u][v] = acc;
        }
    }

    // Collect 64 low-frequency AC coefficients: (0..8)x(0..8) \ {(0,0)} row-major, then (0, 8).
    let mut coeffs = [0.0f64; 64];
    let mut idx = 0usize;
    for (u, dct_row) in dct.iter().enumerate().take(8) {
        for (v, &val) in dct_row.iter().enumerate().take(8) {
            if u == 0 && v == 0 {
                continue;
            }
            coeffs[idx] = val;
            idx += 1;
        }
    }
    coeffs[63] = dct[0][8];

    let mut sorted = coeffs;
    sorted.sort_by(f64::total_cmp);
    let median = 0.5 * (sorted[31] + sorted[32]);

    let mut hash = 0u64;
    for (i, &c) in coeffs.iter().enumerate() {
        if c > median {
            hash |= 1u64 << i;
        }
    }
    hash
}

/// Hamming distance between two 64-bit perceptual hashes (`0..=64`).
#[must_use]
pub const fn phash_hamming_distance(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

/// Compute the canonical `16×16` regional luminance grid (`256` bytes) directly from `cover`.
#[must_use]
pub fn compute_block_luma(cover: &CoverImage) -> [u8; 256] {
    let luma16 = resample_cover_luma_box(cover, 16, 16);
    let mut grid = [0u8; 256];
    for (dst, &val) in grid.iter_mut().zip(luma16.iter()) {
        *dst = val.round().clamp(0.0, 255.0) as u8;
    }
    grid
}

/// Compare two full-frame `16×16` luminance grids using threshold `25`.
#[must_use]
pub fn compare_block_luma_full(orig: &[u8; 256], cur: &[u8; 256]) -> BlockDiffReport {
    let mut deltas = Vec::with_capacity(256);
    let mut max_delta = 0u8;
    let mut sum = 0u32;
    let mut flagged_cells = 0u16;

    for (&a, &b) in orig.iter().zip(cur.iter()) {
        let d = a.abs_diff(b);
        deltas.push(d);
        if d > max_delta {
            max_delta = d;
        }
        sum += u32::from(d);
        if d >= FULL_BLOCK_DIFF_THRESHOLD {
            flagged_cells += 1;
        }
    }

    BlockDiffReport {
        grid_w: 16,
        grid_h: 16,
        threshold: FULL_BLOCK_DIFF_THRESHOLD,
        deltas,
        max_delta,
        mean_delta: f64::from(sum) / 256.0,
        flagged_cells,
    }
}

/// Compare a cropped image against the original `16×16` luminance grid at native cell density
/// (never upsampling `orig_grid16`), searching candidate origins `(cx, cy)` aligned to
/// `crop_offset` mod `128`.
#[must_use]
pub fn compare_block_luma_cropped(
    orig_grid16: &[u8; 256],
    orig_w: u32,
    orig_h: u32,
    cur_cover: &CoverImage,
    crop_offset: (u8, u8),
) -> Option<CropMatchReport> {
    let cur_w = cur_cover.width;
    let cur_h = cur_cover.height;
    if orig_w == 0 || orig_h == 0 || cur_w == 0 || cur_h == 0 || cur_w > orig_w || cur_h > orig_h {
        return None;
    }

    let raw_gw = (16 * u64::from(cur_w)) / u64::from(orig_w);
    let raw_gh = (16 * u64::from(cur_h)) / u64::from(orig_h);
    let strong_binding = raw_gw >= 4 && raw_gh >= 4;
    let gw = raw_gw.clamp(1, 16) as usize;
    let gh = raw_gh.clamp(1, 16) as usize;

    let cur_luma_f = resample_cover_luma_box(cur_cover, gw, gh);
    let cur_grid: Vec<u8> = cur_luma_f
        .iter()
        .map(|&v| v.round().clamp(0.0, 255.0) as u8)
        .collect();

    let mut xs = Vec::new();
    if cur_w == orig_w && crop_offset.0 != 0 {
        xs.push(0u32);
    } else {
        let mut cx = u64::from(crop_offset.0);
        let cur_w_64 = u64::from(cur_w);
        let orig_w_64 = u64::from(orig_w);
        while cx + cur_w_64 <= orig_w_64 {
            xs.push(cx as u32);
            cx += 128;
        }
    }

    let mut ys = Vec::new();
    if cur_h == orig_h && crop_offset.1 != 0 {
        ys.push(0u32);
    } else {
        let mut cy = u64::from(crop_offset.1);
        let cur_h_64 = u64::from(cur_h);
        let orig_h_64 = u64::from(orig_h);
        while cy + cur_h_64 <= orig_h_64 {
            ys.push(cy as u32);
            cy += 128;
        }
    }

    if xs.is_empty() || ys.is_empty() {
        return None;
    }

    let orig_w_f = f64::from(orig_w);
    let orig_h_f = f64::from(orig_h);
    let cur_w_f = f64::from(cur_w);
    let cur_h_f = f64::from(cur_h);
    let gw_f = gw as f64;
    let gh_f = gh as f64;
    let cell_count = gw * gh;

    let mut best: Option<CropMatchReport> = None;
    let mut evaluated = 0usize;

    'outer: for &cy in &ys {
        let cy_f = f64::from(cy);
        for &cx in &xs {
            if evaluated >= MAX_CROP_CANDIDATES {
                break 'outer;
            }
            evaluated += 1;

            let cx_f = f64::from(cx);
            let mut deltas = Vec::with_capacity(cell_count);
            let mut max_delta = 0u8;
            let mut sum = 0u32;
            let mut flagged_cells = 0u16;

            for dy in 0..gh {
                let py0 = cy_f + (dy as f64) * cur_h_f / gh_f;
                let py1 = cy_f + ((dy + 1) as f64) * cur_h_f / gh_f;
                let gy0 = py0 * 16.0 / orig_h_f;
                let gy1 = py1 * 16.0 / orig_h_f;
                let iy0 = (gy0.floor() as usize).min(16);
                let iy1 = (gy1.ceil() as usize).min(16);

                for dx in 0..gw {
                    let px0 = cx_f + (dx as f64) * cur_w_f / gw_f;
                    let px1 = cx_f + ((dx + 1) as f64) * cur_w_f / gw_f;
                    let gx0 = px0 * 16.0 / orig_w_f;
                    let gx1 = px1 * 16.0 / orig_w_f;
                    let ix0 = (gx0.floor() as usize).min(16);
                    let ix1 = (gx1.ceil() as usize).min(16);

                    let mut acc = 0.0f64;
                    let mut wsum = 0.0f64;
                    for sy in iy0..iy1 {
                        let wy = gy1.min((sy + 1) as f64) - gy0.max(sy as f64);
                        for sx in ix0..ix1 {
                            let wx = gx1.min((sx + 1) as f64) - gx0.max(sx as f64);
                            let wt = wx * wy;
                            acc += f64::from(orig_grid16[sy * 16 + sx]) * wt;
                            wsum += wt;
                        }
                    }

                    let expected = if wsum > 0.0 {
                        (acc / wsum).round().clamp(0.0, 255.0) as u8
                    } else {
                        0
                    };
                    let d = expected.abs_diff(cur_grid[dy * gw + dx]);
                    deltas.push(d);
                    if d > max_delta {
                        max_delta = d;
                    }
                    sum += u32::from(d);
                    if d >= CROP_BLOCK_DIFF_THRESHOLD {
                        flagged_cells += 1;
                    }
                }
            }

            let mean_delta = f64::from(sum) / (cell_count as f64);
            let is_better = match &best {
                None => true,
                Some(prev) => {
                    mean_delta
                        .total_cmp(&prev.diff.mean_delta)
                        .then_with(|| max_delta.cmp(&prev.diff.max_delta))
                        .then_with(|| cy.cmp(&prev.origin.1))
                        .then_with(|| cx.cmp(&prev.origin.0))
                        == Ordering::Less
                }
            };

            if is_better {
                best = Some(CropMatchReport {
                    origin: (cx, cy),
                    strong_binding,
                    diff: BlockDiffReport {
                        grid_w: gw as u8,
                        grid_h: gh as u8,
                        threshold: CROP_BLOCK_DIFF_THRESHOLD,
                        deltas,
                        max_delta,
                        mean_delta,
                        flagged_cells,
                    },
                });
            }
        }
    }

    best
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(target_arch = "wasm32"))]
    use crate::stego::image_io::CoverDecodeOptions;
    use crate::stego::image_io::{CoverColorType, PreservedPngChunks};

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

    #[test]
    #[cfg(not(target_arch = "wasm32"))]
    fn test_cos32_ortho_table_accuracy_and_phash_stability() {
        // 1. Verify every entry of COS32_ORTHO against reference alpha(u) * cos(...) within 1e-15.
        for (u, row) in COS32_ORTHO.iter().enumerate() {
            let alpha = if u == 0 {
                (1.0_f64 / 32.0).sqrt()
            } else {
                (2.0_f64 / 32.0).sqrt()
            };
            for (n, &entry) in row.iter().enumerate() {
                assert!(entry != 0.0, "COS32_ORTHO[{u}][{n}] must be non-zero");
                let angle = std::f64::consts::PI * (((2 * n + 1) * u) as f64) / 64.0;
                let expected = alpha * angle.cos();
                let diff = (entry - expected).abs();
                assert!(
                    diff < 1e-15,
                    "COS32_ORTHO[{u}][{n}] drift {diff:e} >= 1e-15 (got {entry}, expected {expected})"
                );
            }
        }

        // 2. pHash64 stability on assets/kungfutze.png vs JPEG Q=70.
        let kf = load_kungfutze();
        let kf_q70 = jpeg_roundtrip(&kf, 70);
        let h_orig = compute_phash64(&kf);
        let h_q70 = compute_phash64(&kf_q70);
        let dist = phash_hamming_distance(h_orig, h_q70);
        assert!(
            dist <= 6,
            "kungfutze.png pHash64 Hamming distance vs Q=70 too high: {dist}"
        );

        // 3. Genuine 1200x900 crop at (37, 53) recovers exact origin (37, 53) with strong binding.
        let orig_grid = compute_block_luma(&kf);
        let crop = crop_cover(&kf, 37, 53, 1200, 900);
        let crop_q70 = jpeg_roundtrip(&crop, 70);
        let report =
            compare_block_luma_cropped(&orig_grid, kf.width, kf.height, &crop_q70, (37, 53))
                .expect("genuine crop should produce CropMatchReport");
        assert_eq!(report.origin, (37, 53));
        assert!(report.strong_binding);
        assert!(
            report.diff.mean_delta <= 14.0,
            "genuine crop mean_delta too high: {}",
            report.diff.mean_delta
        );

        // 4. Simulated 4000x3000 -> 256x256 crop returns strong_binding == false without upsampling.
        let mut small_pixels = vec![128u8; 256 * 256 * 3];
        for (i, px) in small_pixels.as_chunks_mut::<3>().0.iter_mut().enumerate() {
            let v = ((i % 256) as u8 / 4).saturating_add(100);
            px[0] = v;
            px[1] = v;
            px[2] = v;
        }
        let small_cover = make_cover(256, 256, CoverColorType::Rgb8, small_pixels);
        let weak = compare_block_luma_cropped(&orig_grid, 4000, 3000, &small_cover, (17, 29))
            .expect("4000x3000 -> 256x256 should return Some");
        assert!(!weak.strong_binding);
        assert_eq!(weak.diff.grid_w, 1);
        assert_eq!(weak.diff.grid_h, 1);

        // 5. Inverted and gradient transplants return mean_delta > 18.0.
        let mut inv_pixels = crop.pixels.clone();
        for b in &mut inv_pixels {
            *b = 255 - *b;
        }
        let inv_crop = make_cover(crop.width, crop.height, CoverColorType::Rgb8, inv_pixels);
        let inv_report =
            compare_block_luma_cropped(&orig_grid, kf.width, kf.height, &inv_crop, (37, 53))
                .expect("inverted crop report");
        assert!(
            inv_report.diff.mean_delta > 18.0,
            "inverted transplant should have mean_delta > 18.0, got {}",
            inv_report.diff.mean_delta
        );

        let mut grad_pixels =
            Vec::with_capacity((crop.width as usize) * (crop.height as usize) * 3);
        for y in 0..crop.height {
            for x in 0..crop.width {
                let v = (((x * 255) / crop.width) ^ ((y * 255) / crop.height)) as u8;
                grad_pixels.extend_from_slice(&[v, v, v]);
            }
        }
        let grad_crop = make_cover(crop.width, crop.height, CoverColorType::Rgb8, grad_pixels);
        let grad_report =
            compare_block_luma_cropped(&orig_grid, kf.width, kf.height, &grad_crop, (37, 53))
                .expect("gradient crop report");
        assert!(
            grad_report.diff.mean_delta > 18.0,
            "gradient transplant should have mean_delta > 18.0, got {}",
            grad_report.diff.mean_delta
        );

        // 6. cur_w == orig_w with non-zero crop_offset uses cx = 0 fallback (and similarly cy = 0).
        let full_w_crop = crop_cover(&kf, 0, 53, kf.width, 900);
        let fallback_x =
            compare_block_luma_cropped(&orig_grid, kf.width, kf.height, &full_w_crop, (19, 53))
                .expect("cur_w == orig_w with non-zero crop_offset.0 should fall back to cx = 0");
        assert_eq!(fallback_x.origin, (0, 53));
        assert!(fallback_x.diff.mean_delta <= 14.0);

        let full_h_crop = crop_cover(&kf, 37, 0, 1000, kf.height);
        let fallback_y =
            compare_block_luma_cropped(&orig_grid, kf.width, kf.height, &full_h_crop, (37, 23))
                .expect("cur_h == orig_h with non-zero crop_offset.1 should fall back to cy = 0");
        assert_eq!(fallback_y.origin, (37, 0));
        assert!(fallback_y.diff.mean_delta <= 14.0);
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn test_pixel_luma_alpha_and_block_diff_full() {
        // Verify COS32_ORTHO table accuracy within 1e-15 on both native and wasm32.
        for (u, row) in COS32_ORTHO.iter().enumerate() {
            let alpha = if u == 0 {
                (1.0_f64 / 32.0).sqrt()
            } else {
                (2.0_f64 / 32.0).sqrt()
            };
            for (n, &entry) in row.iter().enumerate() {
                assert!(entry != 0.0, "COS32_ORTHO[{u}][{n}] must be non-zero");
                let angle = std::f64::consts::PI * (((2 * n + 1) * u) as f64) / 64.0;
                let expected = alpha * angle.cos();
                assert!((entry - expected).abs() < 1e-15);
            }
        }

        let rgba = make_cover(
            2,
            1,
            CoverColorType::Rgba8,
            vec![
                255, 0, 0,
                0, // fully transparent -> composites to (128, 128, 128) -> luma 128.0
                100, 150, 200,
                255, // fully opaque -> 0.299*100 + 0.587*150 + 0.114*200 = 140.75
            ],
        );
        assert!((pixel_luma_f64(&rgba, 0, 0) - 128.0).abs() < 1e-12);
        assert!((pixel_luma_f64(&rgba, 1, 0) - 140.75).abs() < 1e-12);

        let orig = [100u8; 256];
        let mut cur = [100u8; 256];
        cur[0] = 125; // delta 25 -> flagged
        cur[1] = 124; // delta 24 -> not flagged
        let diff = compare_block_luma_full(&orig, &cur);
        assert_eq!(diff.grid_w, 16);
        assert_eq!(diff.grid_h, 16);
        assert_eq!(diff.threshold, 25);
        assert_eq!(diff.deltas.len(), 256);
        assert_eq!(diff.max_delta, 25);
        assert_eq!(diff.flagged_cells, 1);
        assert!((diff.mean_delta - 49.0 / 256.0).abs() < 1e-12);

        // Oversized current cover returns None for crop comparison.
        let oversized = make_cover(40, 40, CoverColorType::Rgb8, vec![100u8; 40 * 40 * 3]);
        assert!(compare_block_luma_cropped(&orig, 32, 32, &oversized, (0, 0)).is_none());
    }
}
