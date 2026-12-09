//! Pure-Rust, zero-C steganalysis and visualization engine for Pentimento Stage 3.
//!
//! Provides bit-plane extraction, single-pass pixel-diff metrics & heatmaps,
//! Chi-Square / Pairs-of-Values (PoV) steganalysis, pole-free Fridrich RS steganalysis,
//! Dumitrescu–Wu–Wang Sample Pairs Analysis (SPA), alpha-weighted box downscaling,
//! and IEEE-754 bit-exact deterministic synthetic covers.

use crate::stego::image_io::{
    validate_cover_image, CoverColorType, CoverImage, PreservedPngChunks, MAX_PIXELS,
};
use crate::stego::scatter::ChaCha20WordStream;
use crate::{CoreError, CoreResult};

/// Domain-separation prefix for deterministic synthetic cover PRNG seeds.
const PRESET_SEED_DOMAIN: &[u8] = b"pentimento.sandbox.preset.v1";

/// Exact IEEE-754 half-width (`1.3 * sqrt(1.5)`) for triangular zero-mean `σ = 1.3` micro-noise.
const HALF_TRI: f64 = 1.592_168_332_809_065_7_f64;

/// Heatmap palette color for unchanged `α == 0` transparent pixels.
const HEATMAP_UNCHANGED_TRANSPARENT: [u8; 4] = [12, 16, 22, 255];
/// Heatmap palette color for alpha-only modifications (no RGB delta, `Δα != 0`).
const HEATMAP_ALPHA_ONLY: [u8; 4] = [232, 121, 249, 255];
/// Heatmap palette color for any RGB channel delta `|Δ| >= 2`.
const HEATMAP_LARGER_DELTA: [u8; 4] = [250, 204, 21, 255];
/// Heatmap palette color when all non-zero RGB deltas are `+1`.
const HEATMAP_PLUS_ONE: [u8; 4] = [34, 211, 238, 255];
/// Heatmap palette color when all non-zero RGB deltas are `-1`.
const HEATMAP_MINUS_ONE: [u8; 4] = [251, 113, 133, 255];
/// Heatmap palette color for mixed `+1` and `-1` RGB deltas on the same pixel.
const HEATMAP_MIXED_PM1: [u8; 4] = [167, 139, 250, 255];

/// Channel selector for [`extract_bit_plane`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BitPlaneChannel {
    /// Red channel rendered as monochrome white/black RGBA.
    Red,
    /// Green channel rendered as monochrome white/black RGBA.
    Green,
    /// Blue channel rendered as monochrome white/black RGBA.
    Blue,
    /// Alpha channel rendered as monochrome white/black RGBA (`255` implicit for `Rgb8`).
    Alpha,
    /// Composite RGB bit plane (`[r_bit * 255, g_bit * 255, b_bit * 255, 255]`).
    RgbComposite,
}

/// Extract bit plane `bit` (`0..=7`) into a tightly packed RGBA8 buffer (`width * height * 4`)
/// suitable directly for HTML `<canvas>` `ImageData`.
pub fn extract_bit_plane(
    img: &CoverImage,
    channel: BitPlaneChannel,
    bit: u8,
) -> CoreResult<Vec<u8>> {
    validate_cover_image(img)?;
    if bit > 7 {
        return Err(CoreError::InvalidInput(format!(
            "bit plane index {bit} out of range (must be 0..=7)"
        )));
    }

    let pixel_count = usize::try_from(img.pixel_count())
        .map_err(|_| CoreError::ImageDecode("pixel count exceeds platform address space".into()))?;
    let out_len = pixel_count
        .checked_mul(4)
        .ok_or_else(|| CoreError::ImageDecode("bit-plane buffer size overflow".into()))?;
    let mut out = Vec::with_capacity(out_len);

    match img.color_type {
        CoverColorType::Rgb8 => {
            for px in img.pixels.as_chunks::<3>().0 {
                let rgba = match channel {
                    BitPlaneChannel::Red => {
                        let v = ((px[0] >> bit) & 1) * 255;
                        [v, v, v, 255]
                    }
                    BitPlaneChannel::Green => {
                        let v = ((px[1] >> bit) & 1) * 255;
                        [v, v, v, 255]
                    }
                    BitPlaneChannel::Blue => {
                        let v = ((px[2] >> bit) & 1) * 255;
                        [v, v, v, 255]
                    }
                    // Implicit alpha for Rgb8 is 255 (every bit 0..=7 is 1 -> solid white).
                    BitPlaneChannel::Alpha => [255, 255, 255, 255],
                    BitPlaneChannel::RgbComposite => [
                        ((px[0] >> bit) & 1) * 255,
                        ((px[1] >> bit) & 1) * 255,
                        ((px[2] >> bit) & 1) * 255,
                        255,
                    ],
                };
                out.extend_from_slice(&rgba);
            }
        }
        CoverColorType::Rgba8 => {
            for px in img.pixels.as_chunks::<4>().0 {
                let rgba = match channel {
                    BitPlaneChannel::Red => {
                        let v = ((px[0] >> bit) & 1) * 255;
                        [v, v, v, 255]
                    }
                    BitPlaneChannel::Green => {
                        let v = ((px[1] >> bit) & 1) * 255;
                        [v, v, v, 255]
                    }
                    BitPlaneChannel::Blue => {
                        let v = ((px[2] >> bit) & 1) * 255;
                        [v, v, v, 255]
                    }
                    BitPlaneChannel::Alpha => {
                        let v = ((px[3] >> bit) & 1) * 255;
                        [v, v, v, 255]
                    }
                    BitPlaneChannel::RgbComposite => [
                        ((px[0] >> bit) & 1) * 255,
                        ((px[1] >> bit) & 1) * 255,
                        ((px[2] >> bit) & 1) * 255,
                        255,
                    ],
                };
                out.extend_from_slice(&rgba);
            }
        }
    }

    Ok(out)
}

/// Pixel- and channel-level distortion metrics comparing an original cover image and a stego image.
#[derive(Debug, Clone, PartialEq)]
pub struct DiffMetrics {
    pub total_pixels: u64,
    /// Eligible (`α != 0` for `Rgba8`, all for `Rgb8`) pixel count of `original`.
    pub eligible_pixels: u64,
    /// Number of eligible pixels (`original` `α != 0`) with at least one modified RGB channel.
    pub modified_pixels: u64,
    /// `modified_pixels / eligible_pixels` (`0.0` if `eligible_pixels == 0`; always in `[0.0, 1.0]`).
    pub modified_pixel_ratio: f64,
    /// `3 * total_pixels` (all RGB channels; matches `mse` denominator).
    pub total_channels: u64,
    /// `3 * eligible_pixels` (RGB channels of eligible pixels in `original`).
    pub eligible_channels: u64,
    /// Modified RGB channels across eligible pixels.
    pub modified_channels: u64,
    /// `modified_channels / eligible_channels` (`0.0` if `eligible_channels == 0`).
    pub modified_channel_ratio: f64,
    /// Eligible RGB channels with `stego - orig == +1`.
    pub plus_one_channels: u64,
    /// Eligible RGB channels with `stego - orig == -1`.
    pub minus_one_channels: u64,
    /// Eligible RGB channels with `|stego - orig| >= 2`.
    pub larger_delta_channels: u64,
    /// Transparent (`original` `α == 0`) pixels whose RGB channels changed.
    pub transparent_rgb_modified_pixels: u64,
    /// Pixels whose alpha channel changed (`0` for `Rgb8` and all valid Pentimento modes).
    pub alpha_modified_pixels: u64,
    /// Maximum `|stego_c - orig_c|` across all channels (RGB + alpha if `Rgba8`).
    pub max_abs_delta: u8,
    /// Mean squared error over all `3 * total_pixels` RGB channels.
    pub mse: f64,
    /// `None` when `mse == 0.0` (identical RGB channels, infinite PSNR).
    pub psnr_db: Option<f64>,
}

/// Combined RGBA8 diff heatmap visualization and exact [`DiffMetrics`].
#[derive(Debug, Clone, PartialEq)]
pub struct DiffHeatmapResult {
    /// RGBA8 visualization buffer (`width * height * 4`).
    pub rgba: Vec<u8>,
    pub metrics: DiffMetrics,
}

fn validate_diff_pair(original: &CoverImage, stego: &CoverImage) -> CoreResult<()> {
    validate_cover_image(original)?;
    validate_cover_image(stego)?;
    if original.width != stego.width || original.height != stego.height {
        return Err(CoreError::InvalidInput(format!(
            "image dimension mismatch: original is {}x{}, stego is {}x{}",
            original.width, original.height, stego.width, stego.height
        )));
    }
    if original.color_type != stego.color_type {
        return Err(CoreError::InvalidInput(format!(
            "image color type mismatch: original is {:?}, stego is {:?}",
            original.color_type, stego.color_type
        )));
    }
    Ok(())
}

fn compute_diff_loop<const WRITE_HEATMAP: bool>(
    original: &CoverImage,
    stego: &CoverImage,
    mut heatmap: Option<&mut Vec<u8>>,
) -> DiffMetrics {
    let is_rgba = original.color_type == CoverColorType::Rgba8;
    let channels = original.color_type.channels();
    let total_pixels = original.pixel_count();

    let mut eligible_pixels = 0u64;
    let mut modified_pixels = 0u64;
    let mut modified_channels = 0u64;
    let mut plus_one_channels = 0u64;
    let mut minus_one_channels = 0u64;
    let mut larger_delta_channels = 0u64;
    let mut transparent_rgb_modified_pixels = 0u64;
    let mut alpha_modified_pixels = 0u64;
    let mut max_abs_delta = 0u8;
    let mut sum_sq_rgb = 0u64;

    for (orig_px, stego_px) in original
        .pixels
        .chunks_exact(channels)
        .zip(stego.pixels.chunks_exact(channels))
    {
        let orig_a = if is_rgba { orig_px[3] } else { 255 };
        let stego_a = if is_rgba { stego_px[3] } else { 255 };
        let is_eligible = !is_rgba || orig_a != 0;
        if is_eligible {
            eligible_pixels += 1;
        }

        let mut px_plus_one = 0u64;
        let mut px_minus_one = 0u64;
        let mut px_larger = 0u64;
        for c in 0..3 {
            let d = i16::from(stego_px[c]) - i16::from(orig_px[c]);
            if d != 0 {
                let abs_d = d.unsigned_abs() as u8;
                if abs_d > max_abs_delta {
                    max_abs_delta = abs_d;
                }
                sum_sq_rgb += u64::from(abs_d) * u64::from(abs_d);
                match d {
                    1 => px_plus_one += 1,
                    -1 => px_minus_one += 1,
                    _ => px_larger += 1,
                }
            }
        }

        let px_rgb_mod = px_plus_one + px_minus_one + px_larger;
        if is_eligible {
            if px_rgb_mod > 0 {
                modified_pixels += 1;
                modified_channels += px_rgb_mod;
                plus_one_channels += px_plus_one;
                minus_one_channels += px_minus_one;
                larger_delta_channels += px_larger;
            }
        } else if px_rgb_mod > 0 {
            transparent_rgb_modified_pixels += 1;
        }

        let alpha_delta = (i16::from(stego_a) - i16::from(orig_a)).unsigned_abs() as u8;
        if alpha_delta > 0 {
            alpha_modified_pixels += 1;
            if alpha_delta > max_abs_delta {
                max_abs_delta = alpha_delta;
            }
        }

        if WRITE_HEATMAP {
            if let Some(out) = heatmap.as_deref_mut() {
                let color = if px_rgb_mod > 0 {
                    if px_larger > 0 {
                        HEATMAP_LARGER_DELTA
                    } else if px_plus_one > 0 && px_minus_one > 0 {
                        HEATMAP_MIXED_PM1
                    } else if px_plus_one > 0 {
                        HEATMAP_PLUS_ONE
                    } else {
                        HEATMAP_MINUS_ONE
                    }
                } else if alpha_delta > 0 {
                    HEATMAP_ALPHA_ONLY
                } else if is_rgba && orig_a == 0 {
                    HEATMAP_UNCHANGED_TRANSPARENT
                } else {
                    let luma = (((77 * u32::from(orig_px[0])
                        + 150 * u32::from(orig_px[1])
                        + 29 * u32::from(orig_px[2]))
                        >> 8)
                        / 4) as u8;
                    [luma, luma, luma, 255]
                };
                out.extend_from_slice(&color);
            }
        }
    }

    let total_channels = total_pixels * 3;
    let eligible_channels = eligible_pixels * 3;
    let modified_pixel_ratio = if eligible_pixels == 0 {
        0.0
    } else {
        modified_pixels as f64 / eligible_pixels as f64
    };
    let modified_channel_ratio = if eligible_channels == 0 {
        0.0
    } else {
        modified_channels as f64 / eligible_channels as f64
    };
    let mse = sum_sq_rgb as f64 / (3.0 * total_pixels as f64);
    let psnr_db = if mse == 0.0 {
        None
    } else {
        Some(10.0 * (255.0_f64 * 255.0_f64 / mse).log10())
    };

    DiffMetrics {
        total_pixels,
        eligible_pixels,
        modified_pixels,
        modified_pixel_ratio,
        total_channels,
        eligible_channels,
        modified_channels,
        modified_channel_ratio,
        plus_one_channels,
        minus_one_channels,
        larger_delta_channels,
        transparent_rgb_modified_pixels,
        alpha_modified_pixels,
        max_abs_delta,
        mse,
        psnr_db,
    }
}

/// Compute distortion metrics between `original` and `stego` with zero heap allocations.
pub fn compute_diff_metrics(original: &CoverImage, stego: &CoverImage) -> CoreResult<DiffMetrics> {
    validate_diff_pair(original, stego)?;
    Ok(compute_diff_loop::<false>(original, stego, None))
}

/// Compute distortion metrics and a color-coded RGBA8 diff heatmap in a single pass.
pub fn compute_diff_heatmap(
    original: &CoverImage,
    stego: &CoverImage,
) -> CoreResult<DiffHeatmapResult> {
    validate_diff_pair(original, stego)?;
    let pixel_count = usize::try_from(original.pixel_count())
        .map_err(|_| CoreError::ImageDecode("pixel count exceeds platform address space".into()))?;
    let out_len = pixel_count
        .checked_mul(4)
        .ok_or_else(|| CoreError::ImageDecode("heatmap buffer size overflow".into()))?;
    let mut rgba = Vec::with_capacity(out_len);
    let metrics = compute_diff_loop::<true>(original, stego, Some(&mut rgba));
    Ok(DiffHeatmapResult { rgba, metrics })
}

/// Built-in deterministic synthetic cover image presets for the Stage 3 interactive lab.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SyntheticCoverPreset {
    /// Naturalistic sky/landscape cover with 12-bit quantized γ=2.0 tone curve and low-ISO noise.
    NaturalPhoto,
    /// Noise-free diagonal RGB gradient demonstrating smooth-graphic bit-plane fragility.
    SmoothGradient,
    /// RGBA8 centered natural-photo ellipse over `[18, 22, 30, 0]` transparent background.
    TransparentRgba,
}

#[inline]
fn smooth_wave(t: f64) -> f64 {
    let f = t - t.floor();
    let u = if f < 0.5 { 2.0 * f } else { 2.0 * (1.0 - f) };
    2.0 * (u * u * (3.0 - 2.0 * u)) - 1.0
}

#[inline]
fn next_sym_unit(stream: &mut ChaCha20WordStream) -> f64 {
    ((f64::from(stream.next_u32()) + 0.5) / 4_294_967_296.0) * 2.0 - 1.0
}

#[inline]
fn natural_photo_pixel(nx: f64, ny: f64, stream: &mut ChaCha20WordStream) -> [u8; 3] {
    let ridge = 0.42 + 0.10 * smooth_wave(nx * 0.85 + 0.12) + 0.04 * smooth_wave(nx * 2.10 + 0.37);
    let (lr, lg, lb) = if ny < ridge {
        let u = ny / ridge;
        let lr = 0.08 + 0.35 * u + 0.06 * smooth_wave(nx * 0.50);
        let lg = 0.16 + 0.42 * u + 0.04 * smooth_wave(nx * 0.45 + ny * 0.65);
        let lb = 0.38 + 0.44 * (1.0 - 0.5 * u);
        (lr, lg, lb)
    } else {
        let t = (ny - ridge) / (1.0 - ridge + 1e-9);
        let tex = 0.03 * smooth_wave(nx * 4.30 + ny * 3.10) * smooth_wave(nx * 1.75 - ny * 3.70);
        let lr = 0.06 + 0.24 * t + tex;
        let lg = 0.11 + 0.30 * (1.0 - 0.3 * t) + tex;
        let lb = 0.04 + 0.10 * t + 0.5 * tex;
        (lr, lg, lb)
    };

    let mut out = [0u8; 3];
    for (dst, lin) in out.iter_mut().zip([lr, lg, lb]) {
        let noise_c = HALF_TRI * (next_sym_unit(stream) + next_sym_unit(stream));
        let lin_c = lin.clamp(0.0, 1.0);
        let lin_q = (lin_c * 4095.0 + 0.5).floor() / 4095.0;
        let gval = lin_q.sqrt();
        *dst = (gval * 255.0 + noise_c + 0.5).floor().clamp(0.0, 255.0) as u8;
    }
    out
}

/// Generate a bit-exact deterministic synthetic cover image using pure IEEE-754 basic operations
/// (`+`, `-`, `*`, `/`, `floor`, `sqrt`) with zero `libm` transcendental calls.
pub fn generate_synthetic_cover(
    preset: SyntheticCoverPreset,
    width: u32,
    height: u32,
) -> CoreResult<CoverImage> {
    if width == 0 || height == 0 {
        return Err(CoreError::InvalidInput(format!(
            "synthetic cover dimensions must be non-zero (got {width}x{height})"
        )));
    }
    let total_pixels = u64::from(width) * u64::from(height);
    if total_pixels > MAX_PIXELS {
        return Err(CoreError::ImageTooLarge {
            width,
            height,
            max_pixels: MAX_PIXELS,
        });
    }

    let (preset_tag, color_type): (&[u8], CoverColorType) = match preset {
        SyntheticCoverPreset::NaturalPhoto => (b"natural_photo", CoverColorType::Rgb8),
        SyntheticCoverPreset::SmoothGradient => (b"smooth_gradient", CoverColorType::Rgb8),
        SyntheticCoverPreset::TransparentRgba => (b"transparent_rgba8", CoverColorType::Rgba8),
    };

    let total_bytes = total_pixels
        .checked_mul(color_type.channels() as u64)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| {
            CoreError::ImageDecode("synthetic cover buffer exceeds platform address space".into())
        })?;

    let inv_w = if width > 1 {
        1.0 / f64::from(width - 1)
    } else {
        0.0
    };
    let inv_h = if height > 1 {
        1.0 / f64::from(height - 1)
    } else {
        0.0
    };

    let mut pixels = Vec::with_capacity(total_bytes);

    let make_stream = |tag: &[u8]| {
        let mut hasher = blake3::Hasher::new();
        hasher.update(PRESET_SEED_DOMAIN);
        hasher.update(tag);
        hasher.update(&width.to_le_bytes());
        hasher.update(&height.to_le_bytes());
        let seed: [u8; 32] = *hasher.finalize().as_bytes();
        ChaCha20WordStream::new(&seed)
    };

    match preset {
        SyntheticCoverPreset::NaturalPhoto => {
            let mut stream = make_stream(preset_tag);
            for y in 0..height {
                let ny = f64::from(y) * inv_h;
                for x in 0..width {
                    let nx = f64::from(x) * inv_w;
                    let rgb = natural_photo_pixel(nx, ny, &mut stream);
                    pixels.extend_from_slice(&rgb);
                }
            }
        }
        SyntheticCoverPreset::SmoothGradient => {
            for y in 0..height {
                let ny = f64::from(y) * inv_h;
                for x in 0..width {
                    let nx = f64::from(x) * inv_w;
                    let r = ((0.15 + 0.70 * nx) * 255.0 + 0.5).floor() as u8;
                    let g = ((0.15 + 0.70 * ny) * 255.0 + 0.5).floor() as u8;
                    let b = ((0.20 + 0.60 * ((nx + ny) * 0.5)) * 255.0 + 0.5).floor() as u8;
                    pixels.extend_from_slice(&[r, g, b]);
                }
            }
        }
        SyntheticCoverPreset::TransparentRgba => {
            let mut stream = make_stream(preset_tag);
            for y in 0..height {
                let ny = f64::from(y) * inv_h;
                let dy = (ny - 0.5) / 0.38;
                let dy2 = dy * dy;
                for x in 0..width {
                    let nx = f64::from(x) * inv_w;
                    let dx = (nx - 0.5) / 0.38;
                    if dx * dx + dy2 <= 1.0 {
                        let [r, g, b] = natural_photo_pixel(nx, ny, &mut stream);
                        pixels.extend_from_slice(&[r, g, b, 255]);
                    } else {
                        pixels.extend_from_slice(&[18, 22, 30, 0]);
                    }
                }
            }
        }
    }

    Ok(CoverImage {
        width,
        height,
        color_type,
        pixels,
        chunks: PreservedPngChunks::default(),
        warnings: Vec::new(),
    })
}

/// Compute exact `u64` inclusive-exclusive source box bounds `[start, end)` for target index
/// `dst_idx` without `u32` overflow on panoramas up to `MAX_PIXELS × 1`.
#[inline]
fn box_bounds_u64(dst_idx: u64, src_dim: u64, dst_dim: u64) -> (u64, u64) {
    let start = (dst_idx * src_dim) / dst_dim;
    let end = (((dst_idx + 1) * src_dim) / dst_dim)
        .max(start + 1)
        .min(src_dim);
    (start, end)
}

/// Downscale a [`CoverImage`] using an aspect-preserving, alpha-weighted box filter so that
/// `max(dst_width, dst_height) <= max_dim`.
///
/// Intended strictly for Lab preview downscaling; never invoke in Blind Inspect mode.
pub fn downscale_cover_box(img: &CoverImage, max_dim: u32) -> CoreResult<CoverImage> {
    validate_cover_image(img)?;
    if max_dim == 0 {
        return Err(CoreError::InvalidInput(
            "max_dim must be >= 1 for downscale_cover_box".into(),
        ));
    }
    if img.width <= max_dim && img.height <= max_dim {
        return Ok(img.clone());
    }

    let src_w_u64 = u64::from(img.width);
    let src_h_u64 = u64::from(img.height);
    let max_d_u64 = u64::from(max_dim);

    let (dst_w_u64, dst_h_u64) = if src_w_u64 >= src_h_u64 {
        let dh = ((src_h_u64 * max_d_u64 + src_w_u64 / 2) / src_w_u64).clamp(1, max_d_u64);
        (max_d_u64, dh)
    } else {
        let dw = ((src_w_u64 * max_d_u64 + src_h_u64 / 2) / src_h_u64).clamp(1, max_d_u64);
        (dw, max_d_u64)
    };

    let dst_w = dst_w_u64 as u32;
    let dst_h = dst_h_u64 as u32;
    let dst_bytes = dst_w_u64
        .checked_mul(dst_h_u64)
        .and_then(|p| p.checked_mul(img.color_type.channels() as u64))
        .and_then(|b| usize::try_from(b).ok())
        .ok_or_else(|| {
            CoreError::ImageDecode("downscaled buffer exceeds platform address space".into())
        })?;
    let mut dst_pixels = Vec::with_capacity(dst_bytes);

    match img.color_type {
        CoverColorType::Rgb8 => {
            for dy in 0..dst_h_u64 {
                let (sy0, sy1) = box_bounds_u64(dy, src_h_u64, dst_h_u64);
                for dx in 0..dst_w_u64 {
                    let (sx0, sx1) = box_bounds_u64(dx, src_w_u64, dst_w_u64);
                    let mut sum_r = 0u64;
                    let mut sum_g = 0u64;
                    let mut sum_b = 0u64;
                    let mut count = 0u64;
                    for sy in sy0..sy1 {
                        let row_base = (sy * src_w_u64) as usize;
                        for sx in sx0..sx1 {
                            let off = (row_base + sx as usize) * 3;
                            sum_r += u64::from(img.pixels[off]);
                            sum_g += u64::from(img.pixels[off + 1]);
                            sum_b += u64::from(img.pixels[off + 2]);
                            count += 1;
                        }
                    }
                    let half = count / 2;
                    dst_pixels.extend_from_slice(&[
                        ((sum_r + half) / count) as u8,
                        ((sum_g + half) / count) as u8,
                        ((sum_b + half) / count) as u8,
                    ]);
                }
            }
        }
        CoverColorType::Rgba8 => {
            for dy in 0..dst_h_u64 {
                let (sy0, sy1) = box_bounds_u64(dy, src_h_u64, dst_h_u64);
                for dx in 0..dst_w_u64 {
                    let (sx0, sx1) = box_bounds_u64(dx, src_w_u64, dst_w_u64);
                    let mut sum_ra = 0u64;
                    let mut sum_ga = 0u64;
                    let mut sum_ba = 0u64;
                    let mut sum_a = 0u64;
                    let mut count = 0u64;
                    for sy in sy0..sy1 {
                        let row_base = (sy * src_w_u64) as usize;
                        for sx in sx0..sx1 {
                            let off = (row_base + sx as usize) * 4;
                            let a = u64::from(img.pixels[off + 3]);
                            sum_ra += u64::from(img.pixels[off]) * a;
                            sum_ga += u64::from(img.pixels[off + 1]) * a;
                            sum_ba += u64::from(img.pixels[off + 2]) * a;
                            sum_a += a;
                            count += 1;
                        }
                    }
                    let (r, g, b) = if sum_a > 0 {
                        let half_a = sum_a / 2;
                        (
                            ((sum_ra + half_a) / sum_a) as u8,
                            ((sum_ga + half_a) / sum_a) as u8,
                            ((sum_ba + half_a) / sum_a) as u8,
                        )
                    } else {
                        (0u8, 0u8, 0u8)
                    };
                    let a = ((sum_a + count / 2) / count) as u8;
                    dst_pixels.extend_from_slice(&[r, g, b, a]);
                }
            }
        }
    }

    Ok(CoverImage {
        width: dst_w,
        height: dst_h,
        color_type: img.color_type,
        pixels: dst_pixels,
        chunks: img.chunks.clone(),
        warnings: img.warnings.clone(),
    })
}

/// Per-channel Chi-Square / Pairs-of-Values (PoV) steganalysis result.
#[derive(Debug, Clone, PartialEq)]
pub struct ChiSquareChannelResult {
    pub chi2_stat: f64,
    pub active_pairs: u32,
    /// Reduced chi-square `chi2_stat / active_pairs` (`None` if `active_pairs < 2`).
    pub reduced_chi2: Option<f64>,
    /// Exact upper-tail probability `P(Chi2_df >= chi2_stat)` in `[0.0, 1.0]` (`None` if `active_pairs < 2`).
    pub p_value: Option<f64>,
    /// 256-bin intensity histogram `h[0..256]` over eligible (`α != 0`) pixels.
    pub histogram: [u32; 256],
}

/// Single sequential strip measurement along row-major eligible pixels for Chi-Square profiling.
#[derive(Debug, Clone, PartialEq)]
pub struct ChiSquareStripPoint {
    /// Normalized end position in `(0.0, 1.0]` along row-major eligible pixels (`end / E`).
    pub position: f64,
    /// Strip-local combined `p_value` (summed independent R + G + B statistics & dfs).
    pub strip_p_value: Option<f64>,
    /// Strip-local combined `reduced_chi2` (`(chi2_R + chi2_G + chi2_B) / (df_R + df_G + df_B)`).
    pub strip_reduced_chi2: Option<f64>,
    /// Cumulative prefix `p_value` from pixel `0` to `end` (final strip equals `combined_p_value`).
    pub cumulative_p_value: Option<f64>,
    /// Cumulative prefix `reduced_chi2` from pixel `0` to `end` (final strip equals `combined_reduced_chi2`).
    pub cumulative_reduced_chi2: Option<f64>,
}

/// Full Chi-Square / Pairs-of-Values (PoV) report across R, G, B and up to 32 sequential strips.
#[derive(Debug, Clone, PartialEq)]
pub struct ChiSquareReport {
    pub red: ChiSquareChannelResult,
    pub green: ChiSquareChannelResult,
    pub blue: ChiSquareChannelResult,
    /// Combined `p_value` computed from summed independent channel statistics
    /// (`chi2_total = chi2_R + chi2_G + chi2_B`, `df_total = df_R + df_G + df_B <= 384`, `None` if `df_total < 2`).
    pub combined_p_value: Option<f64>,
    /// Combined reduced chi-square `chi2_total / df_total` (`None` if `df_total < 2`).
    pub combined_reduced_chi2: Option<f64>,
    /// Up to 32 sequential strips along row-major eligible pixels.
    pub profile: Vec<ChiSquareStripPoint>,
}

/// Per-channel Fridrich RS steganalysis result (pole-free `u = 1 - p` formulation).
#[derive(Debug, Clone, PartialEq)]
pub struct RsChannelResult {
    pub groups_analyzed: u64,
    /// Normalized fractions `count as f64 / groups_analyzed as f64` (`0.0` if `groups_analyzed == 0`).
    pub r_m: f64,
    pub s_m: f64,
    pub r_neg_m: f64,
    pub s_neg_m: f64,
    pub r_m_inv: f64,
    pub s_m_inv: f64,
    pub r_neg_m_inv: f64,
    pub s_neg_m_inv: f64,
    /// Estimated LSB-replacement embedding rate in `[0.0, 1.0]` (`None` if insufficient groups or `a_u <= 1e-12`).
    pub estimated_rate: Option<f64>,
    /// Unclamped signed estimate `1.0 - u1` for diagnostic transparency.
    pub raw_estimate: Option<f64>,
}

/// Full pole-free Fridrich RS steganalysis report across R, G, and B channels.
#[derive(Debug, Clone, PartialEq)]
pub struct RsReport {
    pub red: RsChannelResult,
    pub green: RsChannelResult,
    pub blue: RsChannelResult,
    /// Arithmetic mean over all `Some(rate)` channels among `(red, green, blue)`, or `None` if all three are `None`.
    pub average_estimated_rate: Option<f64>,
}

/// Per-channel Dumitrescu–Wu–Wang Sample Pairs Analysis (SPA) result.
#[derive(Debug, Clone, PartialEq)]
pub struct SpaChannelResult {
    pub pairs_analyzed: u64,
    pub x_count: u64,
    pub y_count: u64,
    pub w_count: u64,
    pub z_count: u64,
    /// Estimated LSB-replacement rate in `[0.0, 1.0]` (`None` if `pairs_analyzed < 128` or `w_count + z_count == 0`).
    pub estimated_rate: Option<f64>,
    pub raw_estimate: Option<f64>,
}

/// Full Dumitrescu–Wu–Wang Sample Pairs Analysis (SPA) report across R, G, and B channels.
#[derive(Debug, Clone, PartialEq)]
pub struct SpaReport {
    pub red: SpaChannelResult,
    pub green: SpaChannelResult,
    pub blue: SpaChannelResult,
    /// Arithmetic mean over all `Some(rate)` channels among `(red, green, blue)`, or `None` if all three are `None`.
    pub average_estimated_rate: Option<f64>,
}

/// Combined blind steganalysis report returned by [`analyze_image`].
#[derive(Debug, Clone, PartialEq)]
pub struct ImageAnalysisReport {
    pub width: u32,
    pub height: u32,
    pub color_type: CoverColorType,
    pub eligible_pixels: u64,
    pub warnings: Vec<String>,
    pub chi_square: ChiSquareReport,
    pub rs: RsReport,
    pub spa: SpaReport,
    pub verdict_summary: String,
}

#[derive(Debug, Default, Clone, Copy)]
struct RsRawCounts {
    groups_analyzed: u64,
    r_m: u64,
    s_m: u64,
    r_neg_m: u64,
    s_neg_m: u64,
    r_m_inv: u64,
    s_m_inv: u64,
    r_neg_m_inv: u64,
    s_neg_m_inv: u64,
}

const LANCZOS_G: f64 = 7.0;
const LANCZOS_COEFFS: [f64; 9] = [
    0.999_999_999_999_809_9,
    676.520_368_121_885_1,
    -1_259.139_216_722_402_8,
    771.323_428_777_653_1,
    -176.615_029_162_140_6,
    12.507_343_278_686_905,
    -0.138_571_095_265_720_12,
    9.984_369_578_019_572e-6,
    1.505_632_735_149_311_6e-7,
];
const GAMMA_MAX_ITER: usize = 500;
const GAMMA_EPS: f64 = 1e-12;
const GAMMA_FPMIN: f64 = 1e-300;

fn ln_gamma(z: f64) -> f64 {
    if z < 0.5 {
        return core::f64::consts::PI.ln()
            - (core::f64::consts::PI * z).sin().ln()
            - ln_gamma(1.0 - z);
    }
    let zm1 = z - 1.0;
    let mut x = LANCZOS_COEFFS[0];
    for (i, &c) in LANCZOS_COEFFS.iter().enumerate().skip(1) {
        x += c / (zm1 + i as f64);
    }
    let t = zm1 + LANCZOS_G + 0.5;
    0.5 * (2.0 * core::f64::consts::PI).ln() + (zm1 + 0.5) * t.ln() - t + x.ln()
}

/// Pure-Rust regularized upper incomplete gamma function `Q(a, x) = Gamma(a, x) / Gamma(a)`.
///
/// Uses Lanczos `ln_gamma` (`g = 7`, 9 coefficients), series expansion for `x < a + 1`,
/// and modified Lentz continued fraction for `x >= a + 1` with explicit underflow guards.
fn regularized_gamma_q(a: f64, x: f64) -> f64 {
    if !a.is_finite() || a <= 0.0 || x.is_nan() {
        return 0.0;
    }
    if x <= 0.0 {
        return 1.0;
    }
    if x.is_infinite() {
        return 0.0;
    }

    let gln = ln_gamma(a);
    let log_pre = -x + a * x.ln() - gln;

    if x < a + 1.0 {
        if log_pre < -745.0 {
            return 1.0;
        }
        let mut ap = a;
        let mut del = 1.0 / a;
        let mut sum = del;
        for _ in 0..GAMMA_MAX_ITER {
            ap += 1.0;
            del *= x / ap;
            sum += del;
            if del.abs() < sum.abs() * GAMMA_EPS {
                break;
            }
        }
        let p = sum * log_pre.exp();
        (1.0 - p).clamp(0.0, 1.0)
    } else {
        if log_pre < -745.0 {
            return 0.0;
        }
        let mut b = x + 1.0 - a;
        let mut c = 1.0 / GAMMA_FPMIN;
        let mut d = 1.0 / b;
        let mut h = d;
        for i in 1..=GAMMA_MAX_ITER {
            let i_f = i as f64;
            let an = -i_f * (i_f - a);
            b += 2.0;
            d = an * d + b;
            if d.abs() < GAMMA_FPMIN {
                d = GAMMA_FPMIN;
            }
            c = b + an / c;
            if c.abs() < GAMMA_FPMIN {
                c = GAMMA_FPMIN;
            }
            d = 1.0 / d;
            let del = d * c;
            h *= del;
            if (del - 1.0).abs() < GAMMA_EPS {
                break;
            }
        }
        let q = log_pre.exp() * h;
        q.clamp(0.0, 1.0)
    }
}

#[inline]
fn count_eligible_pixels(img: &CoverImage) -> u64 {
    match img.color_type {
        CoverColorType::Rgb8 => img.pixel_count(),
        CoverColorType::Rgba8 => img
            .pixels
            .as_chunks::<4>()
            .0
            .iter()
            .filter(|px| px[3] != 0)
            .count() as u64,
    }
}

#[inline]
fn channel_chi2_stat(hist: &[u32; 256]) -> (f64, u32) {
    let mut chi2 = 0.0_f64;
    let mut active_pairs = 0u32;
    for k in 0..128 {
        let a = hist[2 * k];
        let b = hist[2 * k + 1];
        let n_k = u64::from(a) + u64::from(b);
        if n_k >= 10 {
            let diff = f64::from(a) - f64::from(b);
            chi2 += (diff * diff) / (n_k as f64);
            active_pairs += 1;
        }
    }
    (chi2, active_pairs)
}

fn channel_chi_square_result(histogram: [u32; 256]) -> ChiSquareChannelResult {
    let (chi2_stat, active_pairs) = channel_chi2_stat(&histogram);
    let (reduced_chi2, p_value) = if active_pairs < 2 {
        (None, None)
    } else {
        let df = f64::from(active_pairs);
        (
            Some(chi2_stat / df),
            Some(regularized_gamma_q(df / 2.0, chi2_stat / 2.0)),
        )
    };
    ChiSquareChannelResult {
        chi2_stat,
        active_pairs,
        reduced_chi2,
        p_value,
        histogram,
    }
}

/// Single-source-of-truth RGB combined Chi-Square helper summing independent per-channel
/// statistics across all channels with `active_pairs >= 1` (`df_total <= 384`).
fn combined_chi_square_from_histograms(histograms: &[[u32; 256]; 3]) -> (Option<f64>, Option<f64>) {
    let mut chi2_total = 0.0_f64;
    let mut df_total = 0u32;
    for hist in histograms {
        let (c_chi2, c_df) = channel_chi2_stat(hist);
        if c_df >= 1 {
            chi2_total += c_chi2;
            df_total += c_df;
        }
    }
    if df_total < 2 {
        (None, None)
    } else {
        let df = f64::from(df_total);
        (
            Some(regularized_gamma_q(df / 2.0, chi2_total / 2.0)),
            Some(chi2_total / df),
        )
    }
}

/// Perform exact Pearson Chi-Square / Pairs-of-Values (PoV) steganalysis with a 32-strip profile.
pub fn analyze_chi_square(img: &CoverImage) -> CoreResult<ChiSquareReport> {
    validate_cover_image(img)?;

    let eligible_pixels = count_eligible_pixels(img);
    if eligible_pixels == 0 {
        let empty = ChiSquareChannelResult {
            chi2_stat: 0.0,
            active_pairs: 0,
            reduced_chi2: None,
            p_value: None,
            histogram: [0u32; 256],
        };
        return Ok(ChiSquareReport {
            red: empty.clone(),
            green: empty.clone(),
            blue: empty,
            combined_p_value: None,
            combined_reduced_chi2: None,
            profile: Vec::new(),
        });
    }

    let k_strips = (eligible_pixels / 20).clamp(1, 32) as usize;
    let k_u64 = k_strips as u64;
    let mut profile = Vec::with_capacity(k_strips);
    let mut cum_hist = [[0u32; 256]; 3];
    let mut strip_hist = [[0u32; 256]; 3];
    let mut strip_idx = 0usize;
    let mut strip_end = eligible_pixels / k_u64;
    let mut elig_seen = 0u64;

    let is_rgba = img.color_type == CoverColorType::Rgba8;
    let bpp = img.color_type.channels();

    for px in img.pixels.chunks_exact(bpp) {
        if is_rgba && px[3] == 0 {
            continue;
        }
        let r = px[0] as usize;
        let g = px[1] as usize;
        let b = px[2] as usize;
        strip_hist[0][r] += 1;
        strip_hist[1][g] += 1;
        strip_hist[2][b] += 1;
        cum_hist[0][r] += 1;
        cum_hist[1][g] += 1;
        cum_hist[2][b] += 1;
        elig_seen += 1;

        if elig_seen == strip_end {
            let (strip_p_value, strip_reduced_chi2) =
                combined_chi_square_from_histograms(&strip_hist);
            let (cumulative_p_value, cumulative_reduced_chi2) =
                combined_chi_square_from_histograms(&cum_hist);
            profile.push(ChiSquareStripPoint {
                position: strip_end as f64 / eligible_pixels as f64,
                strip_p_value,
                strip_reduced_chi2,
                cumulative_p_value,
                cumulative_reduced_chi2,
            });
            strip_hist = [[0u32; 256]; 3];
            strip_idx += 1;
            if strip_idx < k_strips {
                strip_end = ((strip_idx as u64 + 1) * eligible_pixels) / k_u64;
            }
        }
    }

    let [hist_r, hist_g, hist_b] = cum_hist;
    let (combined_p_value, combined_reduced_chi2) = combined_chi_square_from_histograms(&cum_hist);
    let red = channel_chi_square_result(hist_r);
    let green = channel_chi_square_result(hist_g);
    let blue = channel_chi_square_result(hist_b);

    Ok(ChiSquareReport {
        red,
        green,
        blue,
        combined_p_value,
        combined_reduced_chi2,
        profile,
    })
}

#[inline]
fn rs_f_pos1(v: i32) -> i32 {
    v ^ 1
}

#[inline]
fn rs_f_neg1(v: i32) -> i32 {
    ((v + 1) ^ 1) - 1
}

#[inline]
fn rs_disc(g: [i32; 4]) -> i32 {
    (g[1] - g[0]).abs() + (g[2] - g[1]).abs() + (g[3] - g[2]).abs()
}

fn rs_channel_from_counts(counts: RsRawCounts) -> RsChannelResult {
    if counts.groups_analyzed == 0 {
        return RsChannelResult {
            groups_analyzed: 0,
            r_m: 0.0,
            s_m: 0.0,
            r_neg_m: 0.0,
            s_neg_m: 0.0,
            r_m_inv: 0.0,
            s_m_inv: 0.0,
            r_neg_m_inv: 0.0,
            s_neg_m_inv: 0.0,
            estimated_rate: None,
            raw_estimate: None,
        };
    }

    let denom = counts.groups_analyzed as f64;
    let r_m = counts.r_m as f64 / denom;
    let s_m = counts.s_m as f64 / denom;
    let r_neg_m = counts.r_neg_m as f64 / denom;
    let s_neg_m = counts.s_neg_m as f64 / denom;
    let r_m_inv = counts.r_m_inv as f64 / denom;
    let s_m_inv = counts.s_m_inv as f64 / denom;
    let r_neg_m_inv = counts.r_neg_m_inv as f64 / denom;
    let s_neg_m_inv = counts.s_neg_m_inv as f64 / denom;

    let d0 = r_m - s_m;
    let d1 = r_m_inv - s_m_inv;
    let dn0 = r_neg_m - s_neg_m;
    let dn1 = r_neg_m_inv - s_neg_m_inv;

    let a_u = dn0 + dn1;
    let (raw_estimate, estimated_rate) = if counts.groups_analyzed >= 64 && a_u > 1e-12 {
        let b_u = -(d0 - d1 + dn1 - dn0);
        let c_u = -(d0 + d1);
        let disc = b_u * b_u - 4.0 * a_u * c_u;
        let u1 = (-b_u + disc.max(0.0).sqrt()) / (2.0 * a_u);
        let raw = 1.0 - u1;
        (Some(raw), Some(raw.clamp(0.0, 1.0)))
    } else {
        (None, None)
    };

    RsChannelResult {
        groups_analyzed: counts.groups_analyzed,
        r_m,
        s_m,
        r_neg_m,
        s_neg_m,
        r_m_inv,
        s_m_inv,
        r_neg_m_inv,
        s_neg_m_inv,
        estimated_rate,
        raw_estimate,
    }
}

#[inline]
fn mean_some_rates(rates: [Option<f64>; 3]) -> Option<f64> {
    let mut sum = 0.0_f64;
    let mut n = 0u32;
    for r in rates.into_iter().flatten() {
        sum += r;
        n += 1;
    }
    if n == 0 {
        None
    } else {
        Some(sum / f64::from(n))
    }
}

/// Perform pole-free Fridrich RS steganalysis (`u = 1 - p` formulation) on horizontal 4-pixel groups.
pub fn analyze_rs(img: &CoverImage) -> CoreResult<RsReport> {
    validate_cover_image(img)?;

    let bpp = img.color_type.channels();
    let is_rgba = img.color_type == CoverColorType::Rgba8;
    let width = img.width as usize;
    let height = img.height as usize;
    let groups_per_row = width / 4;

    let mut counts = [RsRawCounts::default(); 3];

    for y in 0..height {
        let row_off = y * width * bpp;
        for gx in 0..groups_per_row {
            let base = row_off + gx * 4 * bpp;
            if is_rgba
                && (img.pixels[base + 3] == 0
                    || img.pixels[base + bpp + 3] == 0
                    || img.pixels[base + 2 * bpp + 3] == 0
                    || img.pixels[base + 3 * bpp + 3] == 0)
            {
                continue;
            }
            for (c, ch_counts) in counts.iter_mut().enumerate() {
                let g = [
                    i32::from(img.pixels[base + c]),
                    i32::from(img.pixels[base + bpp + c]),
                    i32::from(img.pixels[base + 2 * bpp + c]),
                    i32::from(img.pixels[base + 3 * bpp + c]),
                ];
                ch_counts.groups_analyzed += 1;

                // Original group under M = [0, 1, 1, 0] and -M = [0, -1, -1, 0].
                let f_orig = rs_disc(g);
                let f_m = rs_disc([g[0], rs_f_pos1(g[1]), rs_f_pos1(g[2]), g[3]]);
                match f_m.cmp(&f_orig) {
                    core::cmp::Ordering::Greater => ch_counts.r_m += 1,
                    core::cmp::Ordering::Less => ch_counts.s_m += 1,
                    core::cmp::Ordering::Equal => {}
                }
                let f_neg_m = rs_disc([g[0], rs_f_neg1(g[1]), rs_f_neg1(g[2]), g[3]]);
                match f_neg_m.cmp(&f_orig) {
                    core::cmp::Ordering::Greater => ch_counts.r_neg_m += 1,
                    core::cmp::Ordering::Less => ch_counts.s_neg_m += 1,
                    core::cmp::Ordering::Equal => {}
                }

                // Inverted-LSB group g_inv = [g[0]^1, g[1]^1, g[2]^1, g[3]^1].
                let g_inv = [g[0] ^ 1, g[1] ^ 1, g[2] ^ 1, g[3] ^ 1];
                let f_inv = rs_disc(g_inv);
                let f_inv_m =
                    rs_disc([g_inv[0], rs_f_pos1(g_inv[1]), rs_f_pos1(g_inv[2]), g_inv[3]]);
                match f_inv_m.cmp(&f_inv) {
                    core::cmp::Ordering::Greater => ch_counts.r_m_inv += 1,
                    core::cmp::Ordering::Less => ch_counts.s_m_inv += 1,
                    core::cmp::Ordering::Equal => {}
                }
                let f_inv_neg_m =
                    rs_disc([g_inv[0], rs_f_neg1(g_inv[1]), rs_f_neg1(g_inv[2]), g_inv[3]]);
                match f_inv_neg_m.cmp(&f_inv) {
                    core::cmp::Ordering::Greater => ch_counts.r_neg_m_inv += 1,
                    core::cmp::Ordering::Less => ch_counts.s_neg_m_inv += 1,
                    core::cmp::Ordering::Equal => {}
                }
            }
        }
    }

    let red = rs_channel_from_counts(counts[0]);
    let green = rs_channel_from_counts(counts[1]);
    let blue = rs_channel_from_counts(counts[2]);
    let average_estimated_rate = mean_some_rates([
        red.estimated_rate,
        green.estimated_rate,
        blue.estimated_rate,
    ]);

    Ok(RsReport {
        red,
        green,
        blue,
        average_estimated_rate,
    })
}

fn spa_channel_from_counts(
    pairs_analyzed: u64,
    x_count: u64,
    y_count: u64,
    w_count: u64,
    z_count: u64,
) -> SpaChannelResult {
    let v_count = y_count.saturating_sub(w_count);
    let a = (w_count + z_count) as f64;
    let (raw_estimate, estimated_rate) = if pairs_analyzed >= 128 && a > 0.0 {
        let b = -2.0 * (x_count as f64 - v_count as f64);
        let c = w_count as f64 - z_count as f64;
        let disc = b * b - 4.0 * a * c;
        let t1 = (-b + disc.max(0.0).sqrt()) / (2.0 * a);
        let raw = 1.0 - t1;
        (Some(raw), Some(raw.clamp(0.0, 1.0)))
    } else {
        (None, None)
    };

    SpaChannelResult {
        pairs_analyzed,
        x_count,
        y_count,
        w_count,
        z_count,
        estimated_rate,
        raw_estimate,
    }
}

/// Perform Dumitrescu–Wu–Wang Sample Pairs Analysis (SPA) on horizontal adjacent pixel pairs.
pub fn analyze_spa(img: &CoverImage) -> CoreResult<SpaReport> {
    validate_cover_image(img)?;

    let bpp = img.color_type.channels();
    let is_rgba = img.color_type == CoverColorType::Rgba8;
    let width = img.width as usize;
    let height = img.height as usize;
    let pairs_per_row = width.saturating_sub(1);

    let mut pairs = [0u64; 3];
    let mut x_cnt = [0u64; 3];
    let mut y_cnt = [0u64; 3];
    let mut w_cnt = [0u64; 3];
    let mut z_cnt = [0u64; 3];

    for row in 0..height {
        let row_off = row * width * bpp;
        for col in 0..pairs_per_row {
            let p0 = row_off + col * bpp;
            let p1 = p0 + bpp;
            if is_rgba && (img.pixels[p0 + 3] == 0 || img.pixels[p1 + 3] == 0) {
                continue;
            }
            for c in 0..3 {
                let u = img.pixels[p0 + c];
                let v = img.pixels[p1 + c];
                pairs[c] += 1;
                if u == v {
                    z_cnt[c] += 1;
                } else if ((v & 1) == 0 && u < v) || ((v & 1) == 1 && u > v) {
                    x_cnt[c] += 1;
                } else {
                    y_cnt[c] += 1;
                    if (u >> 1) == (v >> 1) {
                        w_cnt[c] += 1;
                    }
                }
            }
        }
    }

    let red = spa_channel_from_counts(pairs[0], x_cnt[0], y_cnt[0], w_cnt[0], z_cnt[0]);
    let green = spa_channel_from_counts(pairs[1], x_cnt[1], y_cnt[1], w_cnt[1], z_cnt[1]);
    let blue = spa_channel_from_counts(pairs[2], x_cnt[2], y_cnt[2], w_cnt[2], z_cnt[2]);
    let average_estimated_rate = mean_some_rates([
        red.estimated_rate,
        green.estimated_rate,
        blue.estimated_rate,
    ]);

    Ok(SpaReport {
        red,
        green,
        blue,
        average_estimated_rate,
    })
}

fn format_verdict_summary(
    eligible_pixels: u64,
    chi_square: &ChiSquareReport,
    rs: &RsReport,
    spa: &SpaReport,
) -> String {
    if eligible_pixels == 0
        || (chi_square.combined_p_value.is_none()
            && rs.average_estimated_rate.is_none()
            && spa.average_estimated_rate.is_none())
    {
        return "Insufficient eligible pixels or intensity variance to evaluate first-order LSB detectors (Chi-Square, RS, SPA).".into();
    }

    let rs_rate = rs.average_estimated_rate;
    let spa_rate = spa.average_estimated_rate;
    let chi_p = chi_square.combined_p_value;
    let chi_red = chi_square.combined_reduced_chi2;

    let rs_elevated = rs_rate.is_some_and(|r| r >= 0.10);
    let spa_elevated = spa_rate.is_some_and(|r| r >= 0.10);
    let global_pov_equalized =
        chi_p.is_some_and(|p| p > 0.05) && chi_red.is_some_and(|rc| rc <= 1.6);

    let sequential_pov_drop = if chi_square.profile.len() >= 8 {
        let early_high = chi_square.profile[..4]
            .iter()
            .filter(|s| s.strip_p_value.is_some_and(|p| p > 0.05))
            .count();
        let late_low = chi_square.profile[chi_square.profile.len() - 4..]
            .iter()
            .filter(|s| s.strip_p_value.is_some_and(|p| p < 0.01))
            .count();
        early_high >= 3 && late_low >= 3
    } else {
        false
    };

    if rs_elevated || spa_elevated || global_pov_equalized || sequential_pov_drop {
        let rs_txt = rs_rate.map_or_else(|| "N/A".into(), |r| format!("{:.1}%", r * 100.0));
        let spa_txt = spa_rate.map_or_else(|| "N/A".into(), |r| format!("{:.1}%", r * 100.0));
        let mut detail = format!(
            "Elevated first-order LSB-replacement indicators detected (RS: {rs_txt}, SPA: {spa_txt}"
        );
        if sequential_pov_drop {
            detail.push_str("; early strips show Pairs-of-Values equalization consistent with sequential embedding");
        } else if global_pov_equalized {
            detail.push_str("; global Pairs-of-Values histogram is near statistical equilibrium");
        }
        detail.push_str("). Note: smooth, synthetic, or heavily processed covers can produce extreme histogram artifacts or unrepresentative detector baselines.");
        detail
    } else {
        "No strong first-order LSB-replacement anomaly detected by Chi-Square, RS, or SPA. Caveat: passing first-order detectors does not prove absence of hidden data (for example, ±1 LSB matching with keyed scatter resists these attacks), and smooth or synthetic covers can produce unrepresentative baselines.".into()
    }
}

/// Run combined Chi-Square, RS, and SPA blind steganalysis on a [`CoverImage`].
pub fn analyze_image(img: &CoverImage) -> CoreResult<ImageAnalysisReport> {
    validate_cover_image(img)?;

    let eligible_pixels = count_eligible_pixels(img);
    let chi_square = analyze_chi_square(img)?;
    let rs = analyze_rs(img)?;
    let spa = analyze_spa(img)?;
    let verdict_summary = format_verdict_summary(eligible_pixels, &chi_square, &rs, &spa);

    Ok(ImageAnalysisReport {
        width: img.width,
        height: img.height,
        color_type: img.color_type,
        eligible_pixels,
        warnings: img.warnings.clone(),
        chi_square,
        rs,
        spa,
        verdict_summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn test_extract_bit_plane_channels_bits_and_errors() {
        let rgba = make_cover(
            2,
            1,
            CoverColorType::Rgba8,
            vec![
                0b1010_0101,
                0b0101_1010,
                0b1100_0011,
                0b0011_1100,
                0x00,
                0xFF,
                0x0F,
                0xF0,
            ],
        );

        for bit in 0..=7u8 {
            let p0 = [0b1010_0101u8, 0b0101_1010, 0b1100_0011, 0b0011_1100];
            let p1 = [0x00u8, 0xFF, 0x0F, 0xF0];

            for (ch_enum, ch_idx) in [
                (BitPlaneChannel::Red, 0usize),
                (BitPlaneChannel::Green, 1),
                (BitPlaneChannel::Blue, 2),
                (BitPlaneChannel::Alpha, 3),
            ] {
                let plane = extract_bit_plane(&rgba, ch_enum, bit).expect("valid rgba bit plane");
                let v0 = ((p0[ch_idx] >> bit) & 1) * 255;
                let v1 = ((p1[ch_idx] >> bit) & 1) * 255;
                assert_eq!(
                    plane,
                    vec![v0, v0, v0, 255, v1, v1, v1, 255],
                    "channel {ch_enum:?} bit {bit}"
                );
            }

            let comp = extract_bit_plane(&rgba, BitPlaneChannel::RgbComposite, bit)
                .expect("valid rgba rgb composite");
            assert_eq!(
                comp,
                vec![
                    ((p0[0] >> bit) & 1) * 255,
                    ((p0[1] >> bit) & 1) * 255,
                    ((p0[2] >> bit) & 1) * 255,
                    255,
                    ((p1[0] >> bit) & 1) * 255,
                    ((p1[1] >> bit) & 1) * 255,
                    ((p1[2] >> bit) & 1) * 255,
                    255,
                ],
                "rgb composite bit {bit}"
            );
        }

        let rgb = make_cover(
            2,
            1,
            CoverColorType::Rgb8,
            vec![0b1010_0101, 0b0101_1010, 0b1100_0011, 0x01, 0x02, 0x04],
        );
        for bit in 0..=7u8 {
            let alpha =
                extract_bit_plane(&rgb, BitPlaneChannel::Alpha, bit).expect("rgb8 implicit alpha");
            assert_eq!(
                alpha,
                vec![255, 255, 255, 255, 255, 255, 255, 255],
                "rgb8 implicit alpha bit {bit}"
            );
            let comp = extract_bit_plane(&rgb, BitPlaneChannel::RgbComposite, bit)
                .expect("rgb8 composite");
            assert_eq!(
                comp,
                vec![
                    ((0b1010_0101u8 >> bit) & 1) * 255,
                    ((0b0101_1010u8 >> bit) & 1) * 255,
                    ((0b1100_0011u8 >> bit) & 1) * 255,
                    255,
                    ((0x01u8 >> bit) & 1) * 255,
                    ((0x02u8 >> bit) & 1) * 255,
                    ((0x04u8 >> bit) & 1) * 255,
                    255,
                ]
            );
        }

        let err =
            extract_bit_plane(&rgba, BitPlaneChannel::Red, 8).expect_err("bit 8 must be rejected");
        assert!(matches!(err, CoreError::InvalidInput(_)), "got {err:?}");

        let err2 = extract_bit_plane(&rgb, BitPlaneChannel::RgbComposite, 255)
            .expect_err("bit 255 must be rejected");
        assert!(matches!(err2, CoreError::InvalidInput(_)), "got {err2:?}");

        // Malformed CoverImage pixel buffer length is rejected upfront.
        let malformed = make_cover(2, 2, CoverColorType::Rgb8, vec![0u8; 3]);
        assert!(extract_bit_plane(&malformed, BitPlaneChannel::Red, 0).is_err());
    }

    #[test]
    fn test_diff_metrics_and_heatmap_palette_psnr_and_alpha() {
        let orig = make_cover(
            8,
            1,
            CoverColorType::Rgba8,
            vec![
                100, 150, 200,
                255, // 0: unchanged opaque -> luma ((7700+22500+5800)>>8)/4 = 35
                18, 22, 30, 0, // 1: unchanged transparent -> [12, 16, 22, 255]
                10, 20, 30, 255, // 2: pure +1
                10, 20, 30, 255, // 3: pure -1
                10, 20, 30, 255, // 4: mixed ±1
                10, 20, 30, 255, // 5: |Δ| >= 2 (+3, -1)
                50, 60, 70, 255, // 6: alpha-only change (-5)
                18, 22, 30, 0, // 7: transparent pixel RGB modified (+1)
            ],
        );

        // Identical comparison: psnr_db == None, zero deltas.
        let ident_metrics = compute_diff_metrics(&orig, &orig).expect("identical metrics");
        let ident_heat = compute_diff_heatmap(&orig, &orig).expect("identical heatmap");
        assert_eq!(ident_metrics, ident_heat.metrics);
        assert_eq!(ident_metrics.total_pixels, 8);
        assert_eq!(ident_metrics.eligible_pixels, 6);
        assert_eq!(ident_metrics.modified_pixels, 0);
        assert_eq!(ident_metrics.modified_pixel_ratio, 0.0);
        assert_eq!(ident_metrics.mse, 0.0);
        assert_eq!(ident_metrics.psnr_db, None);

        let stego = make_cover(
            8,
            1,
            CoverColorType::Rgba8,
            vec![
                100, 150, 200, 255, // 0: unchanged opaque
                18, 22, 30, 0, // 1: unchanged transparent
                11, 20, 31, 255, // 2: +1, 0, +1 -> cyan
                9, 20, 30, 255, // 3: -1, 0, 0 -> rose
                11, 19, 30, 255, // 4: +1, -1, 0 -> violet
                10, 23, 29, 255, // 5: 0, +3, -1 -> gold
                50, 60, 70, 250, // 6: alpha-only -> magenta
                19, 22, 30, 0, // 7: transparent RGB +1 -> cyan, excluded from modified_pixels
            ],
        );

        let metrics = compute_diff_metrics(&orig, &stego).expect("diff metrics");
        let heatmap = compute_diff_heatmap(&orig, &stego).expect("diff heatmap");
        assert_eq!(metrics, heatmap.metrics);

        assert_eq!(metrics.total_pixels, 8);
        assert_eq!(metrics.eligible_pixels, 6);
        assert_eq!(metrics.modified_pixels, 4);
        assert!((metrics.modified_pixel_ratio - (4.0 / 6.0)).abs() < 1e-12);
        assert_eq!(metrics.total_channels, 24);
        assert_eq!(metrics.eligible_channels, 18);
        assert_eq!(metrics.modified_channels, 7);
        assert!((metrics.modified_channel_ratio - (7.0 / 18.0)).abs() < 1e-12);
        assert_eq!(metrics.plus_one_channels, 3);
        assert_eq!(metrics.minus_one_channels, 3);
        assert_eq!(metrics.larger_delta_channels, 1);
        assert_eq!(metrics.transparent_rgb_modified_pixels, 1);
        assert_eq!(metrics.alpha_modified_pixels, 1);
        assert_eq!(metrics.max_abs_delta, 5);

        let expected_mse = 16.0_f64 / 24.0_f64;
        assert!((metrics.mse - expected_mse).abs() < 1e-12);
        let expected_psnr = 10.0 * (255.0_f64 * 255.0_f64 / expected_mse).log10();
        let actual_psnr = metrics.psnr_db.expect("non-zero mse yields Some(psnr)");
        assert!((actual_psnr - expected_psnr).abs() < 1e-12);

        let expected_rgba: Vec<u8> = [
            [35, 35, 35, 255],    // 0: unchanged opaque dimmed luma
            [12, 16, 22, 255],    // 1: unchanged transparent
            [34, 211, 238, 255],  // 2: pure +1 cyan
            [251, 113, 133, 255], // 3: pure -1 rose
            [167, 139, 250, 255], // 4: mixed ±1 violet
            [250, 204, 21, 255],  // 5: |Δ| >= 2 gold
            [232, 121, 249, 255], // 6: alpha-only magenta
            [34, 211, 238, 255],  // 7: transparent RGB +1 cyan
        ]
        .into_iter()
        .flatten()
        .collect();
        assert_eq!(heatmap.rgba, expected_rgba);

        // Fully transparent cover: ratios must be 0.0 (not NaN) even when transparent RGB changed.
        let trans_a = make_cover(2, 1, CoverColorType::Rgba8, vec![10, 20, 30, 0, 1, 2, 3, 0]);
        let trans_b = make_cover(2, 1, CoverColorType::Rgba8, vec![11, 20, 30, 0, 1, 2, 3, 0]);
        let tm = compute_diff_metrics(&trans_a, &trans_b).expect("all-transparent metrics");
        assert_eq!(tm.eligible_pixels, 0);
        assert_eq!(tm.modified_pixels, 0);
        assert_eq!(tm.modified_pixel_ratio, 0.0);
        assert_eq!(tm.modified_channel_ratio, 0.0);
        assert_eq!(tm.transparent_rgb_modified_pixels, 1);

        // Dimension and color_type mismatches -> InvalidInput.
        let wrong_dims = make_cover(4, 2, CoverColorType::Rgba8, orig.pixels.clone());
        assert!(matches!(
            compute_diff_metrics(&orig, &wrong_dims),
            Err(CoreError::InvalidInput(_))
        ));
        let wrong_color = make_cover(8, 1, CoverColorType::Rgb8, vec![0u8; 24]);
        assert!(matches!(
            compute_diff_heatmap(&orig, &wrong_color),
            Err(CoreError::InvalidInput(_))
        ));
    }

    #[test]
    fn test_downscale_cover_box_alpha_weighting_and_u64_safety() {
        let small = make_cover(4, 3, CoverColorType::Rgb8, vec![120u8; 4 * 3 * 3]);

        // max_dim == 0 -> InvalidInput.
        assert!(matches!(
            downscale_cover_box(&small, 0),
            Err(CoreError::InvalidInput(_))
        ));

        // No-op clone when both dimensions <= max_dim.
        let cloned = downscale_cover_box(&small, 4).expect("no-op clone");
        assert_eq!(cloned, small);

        // Non-integer aspect ratio: 10x7 -> max_dim 4 => 4x3.
        let mut rect_pixels = Vec::with_capacity(10 * 7 * 3);
        for y in 0..7u8 {
            for x in 0..10u8 {
                rect_pixels.extend_from_slice(&[x * 20, y * 30, 100]);
            }
        }
        let rect = make_cover(10, 7, CoverColorType::Rgb8, rect_pixels);
        let scaled = downscale_cover_box(&rect, 4).expect("non-integer aspect downscale");
        assert_eq!(scaled.width, 4);
        assert_eq!(scaled.height, 3);
        assert_eq!(scaled.color_type, CoverColorType::Rgb8);
        assert_eq!(scaled.pixels.len(), 4 * 3 * 3);
        // Blue channel is constant 100 across all pixels -> every downscaled pixel has B == 100.
        for px in scaled.pixels.as_chunks::<3>().0 {
            assert_eq!(px[2], 100);
        }

        // Portrait non-integer aspect ratio: 7x10 -> max_dim 4 => 3x4.
        let portrait = make_cover(7, 10, CoverColorType::Rgb8, vec![90u8; 7 * 10 * 3]);
        let p_scaled = downscale_cover_box(&portrait, 4).expect("portrait downscale");
        assert_eq!(p_scaled.width, 3);
        assert_eq!(p_scaled.height, 4);
        assert!(p_scaled.pixels.iter().all(|&b| b == 90));

        // Extreme aspect ratio 1000x2 -> max_dim 100 must clamp height to >= 1.
        let strip = make_cover(1000, 2, CoverColorType::Rgb8, vec![42u8; 1000 * 2 * 3]);
        let strip_scaled = downscale_cover_box(&strip, 100).expect("1000x2 clamp");
        assert_eq!(strip_scaled.width, 100);
        assert_eq!(strip_scaled.height, 1);
        assert!(strip_scaled.pixels.iter().all(|&b| b == 42));

        // 65536x1 downscaled to max_dim 64 without u32 overflow.
        let wide = make_cover(65_536, 1, CoverColorType::Rgb8, vec![77u8; 65_536 * 3]);
        let wide_scaled = downscale_cover_box(&wide, 64).expect("65536x1 u64 safety");
        assert_eq!(wide_scaled.width, 64);
        assert_eq!(wide_scaled.height, 1);
        assert!(wide_scaled.pixels.iter().all(|&b| b == 77));

        // Direct unit test on box_bounds_u64 with MAX_PIXELS (would overflow u32!).
        assert_eq!(box_bounds_u64(0, MAX_PIXELS, 1024), (0, 65_536));
        assert_eq!(
            box_bounds_u64(1023, MAX_PIXELS, 1024),
            (MAX_PIXELS - 65_536, MAX_PIXELS)
        );

        // Alpha-weighted RGB averaging: zero RGB bleed from α == 0 [255, 0, 255, 0].
        let edge = make_cover(
            2,
            2,
            CoverColorType::Rgba8,
            vec![
                10, 20, 30, 255, // opaque
                255, 0, 255, 0, // fully transparent with bright magenta RGB
                255, 0, 255, 0, // fully transparent
                10, 20, 30, 255, // opaque
            ],
        );
        let edge_scaled = downscale_cover_box(&edge, 1).expect("alpha-weighted 2x2 -> 1x1");
        assert_eq!(edge_scaled.width, 1);
        assert_eq!(edge_scaled.height, 1);
        assert_eq!(edge_scaled.color_type, CoverColorType::Rgba8);
        // sum_a = 510, count = 4 -> dst_a = (510 + 2) / 4 = 128; RGB strictly [10, 20, 30].
        assert_eq!(edge_scaled.pixels, vec![10, 20, 30, 128]);

        // All-transparent box -> [0, 0, 0, 0].
        let empty_alpha = make_cover(
            2,
            2,
            CoverColorType::Rgba8,
            vec![255, 128, 64, 0, 10, 20, 30, 0, 1, 2, 3, 0, 99, 88, 77, 0],
        );
        let empty_scaled = downscale_cover_box(&empty_alpha, 1).expect("all-transparent box");
        assert_eq!(empty_scaled.pixels, vec![0, 0, 0, 0]);
    }

    #[test]
    fn test_synthetic_presets_totality_and_determinism() {
        for preset in [
            SyntheticCoverPreset::NaturalPhoto,
            SyntheticCoverPreset::SmoothGradient,
            SyntheticCoverPreset::TransparentRgba,
        ] {
            // Invalid zero dimensions -> InvalidInput.
            assert!(matches!(
                generate_synthetic_cover(preset, 0, 4),
                Err(CoreError::InvalidInput(_))
            ));
            assert!(matches!(
                generate_synthetic_cover(preset, 4, 0),
                Err(CoreError::InvalidInput(_))
            ));
            // Oversized -> ImageTooLarge.
            assert!(matches!(
                generate_synthetic_cover(preset, 10_000, 10_000),
                Err(CoreError::ImageTooLarge { .. })
            ));

            // 1x1, 1x2, 2x1 totality (zero panics / NaN).
            for (w, h) in [(1, 1), (1, 2), (2, 1)] {
                let img = generate_synthetic_cover(preset, w, h).expect("tiny preset succeeds");
                assert_eq!(img.width, w);
                assert_eq!(img.height, h);
                let expected_ct = match preset {
                    SyntheticCoverPreset::TransparentRgba => CoverColorType::Rgba8,
                    SyntheticCoverPreset::NaturalPhoto | SyntheticCoverPreset::SmoothGradient => {
                        CoverColorType::Rgb8
                    }
                };
                assert_eq!(img.color_type, expected_ct);
                assert_eq!(img.pixels.len(), (w * h) as usize * expected_ct.channels());
            }
        }

        // TransparentRgba outside-ellipse pixels must be exact [18, 22, 30, 0], inside alpha == 255.
        let tr = generate_synthetic_cover(SyntheticCoverPreset::TransparentRgba, 64, 64)
            .expect("transparent 64x64");
        let mut inside_count = 0usize;
        let mut outside_count = 0usize;
        for y in 0..64u32 {
            let ny = f64::from(y) / 63.0;
            for x in 0..64u32 {
                let nx = f64::from(x) / 63.0;
                let dx = (nx - 0.5) / 0.38;
                let dy = (ny - 0.5) / 0.38;
                let off = ((y * 64 + x) as usize) * 4;
                let px = &tr.pixels[off..off + 4];
                if dx * dx + dy * dy <= 1.0 {
                    assert_eq!(px[3], 255, "inside ellipse ({x}, {y}) must be opaque");
                    inside_count += 1;
                } else {
                    assert_eq!(
                        px,
                        &[18, 22, 30, 0],
                        "outside ellipse ({x}, {y}) must be exact [18, 22, 30, 0]"
                    );
                    outside_count += 1;
                }
            }
        }
        assert!(inside_count > 0 && outside_count > 0);

        // Strict determinism on default 384x288 lab covers.
        let nat1 = generate_synthetic_cover(SyntheticCoverPreset::NaturalPhoto, 384, 288)
            .expect("nat 384x288 #1");
        let nat2 = generate_synthetic_cover(SyntheticCoverPreset::NaturalPhoto, 384, 288)
            .expect("nat 384x288 #2");
        assert_eq!(nat1, nat2);

        let tr1 = generate_synthetic_cover(SyntheticCoverPreset::TransparentRgba, 384, 288)
            .expect("tr 384x288 #1");
        let tr2 = generate_synthetic_cover(SyntheticCoverPreset::TransparentRgba, 384, 288)
            .expect("tr 384x288 #2");
        assert_eq!(tr1, tr2);

        let sg1 = generate_synthetic_cover(SyntheticCoverPreset::SmoothGradient, 384, 288)
            .expect("sg 384x288 #1");
        let sg2 = generate_synthetic_cover(SyntheticCoverPreset::SmoothGradient, 384, 288)
            .expect("sg 384x288 #2");
        assert_eq!(sg1, sg2);

        assert_eq!(
            blake3::hash(&nat1.pixels).to_hex().as_str(),
            "38746d4da100c7d0ce4f815660078513994758454742981f16c400d61983902d"
        );
        assert_eq!(
            blake3::hash(&tr1.pixels).to_hex().as_str(),
            "47c86bc4d7d49b14ae8be1ed987e886b665e513c23a8ba32b7ab610cea78bf44"
        );
        assert_eq!(
            blake3::hash(&sg1.pixels).to_hex().as_str(),
            "974f1594f6f8d2da1a8cb0d9245ba62e4940250bd468dc2cf676a98eaec337c3"
        );
    }

    #[test]
    fn test_regularized_gamma_q_reference_tables_and_deep_tail() {
        // Exact reference table values for Q(df/2, chi2/2) across both series (x < a+1)
        // and continued-fraction (x >= a+1) branches at df = 1, 10, 50, 127, 384.
        let cases: [(f64, f64, f64); 19] = [
            (1.0, 0.454_936_423_119_572, 5.000_000_000_000_003e-1),
            (1.0, 3.841_458_820_694_124, 5.000_000_000_000_007e-2),
            (1.0, 10.827_566_170_662_733, 1e-3),
            (10.0, 3.940_299_136_119_060_5, 9.500_000_000_000_001e-1),
            (10.0, 9.341_817_765_591_97, 4.999_999_999_999_999e-1),
            (10.0, 18.307_038_053_275_146, 5.000_000_000_000_004e-2),
            (10.0, 29.588_298_445_074_41, 1.000_000_000_000_002e-3),
            (50.0, 34.764_251_683_501_75, 9.500_000_000_000_023e-1),
            (50.0, 49.334_935_243_173_14, 5.000_000_599_417_402e-1),
            (50.0, 67.504_806_549_541_2, 5e-2),
            (50.0, 86.660_815_061_877_8, 1.000_000_030_208_05e-3),
            (127.0, 100.0, 9.631_978_953_719_568e-1),
            (127.0, 127.0, 4.833_106_814_532_007e-1),
            (127.0, 154.301_516, 5.000_000_094_033_553e-2),
            (127.0, 200.0, 3.828_248_346_236_409e-5),
            (384.0, 340.0, 9.482_868_136_305_161e-1),
            (384.0, 384.0, 4.904_026_658_307_559e-1),
            (384.0, 430.728, 4.987_570_702_688_018e-2),
            (384.0, 520.0, 4.334_715_756_619_546e-6),
        ];

        for (df, chi2, expected) in cases {
            let actual = regularized_gamma_q(df / 2.0, chi2 / 2.0);
            assert!(
                actual.is_finite(),
                "non-finite Q at df={df}, chi2={chi2}: {actual}"
            );
            assert!(
                (actual - expected).abs() < 1e-6,
                "df={df}, chi2={chi2}: got {actual:.12e}, expected {expected:.12e}"
            );
        }

        // Deep-tail underflow -> exact 0.0 (finite, zero NaN).
        let deep = regularized_gamma_q(192.0, 5000.0);
        assert!(deep.is_finite() && deep == 0.0, "got {deep}");

        // Boundary conditions: x <= 0.0 -> 1.0, a <= 0.0 -> 0.0.
        assert_eq!(regularized_gamma_q(5.0, 0.0), 1.0);
        assert_eq!(regularized_gamma_q(5.0, -3.5), 1.0);
        assert_eq!(regularized_gamma_q(0.0, 2.0), 0.0);
        assert_eq!(regularized_gamma_q(-2.0, 2.0), 0.0);
    }

    #[test]
    fn test_rs_and_spa_hand_computed_primitives_and_degenerates() {
        // 1. f_neg1 exact involution on Z without boundary clipping.
        let expected_pairs = [(-1, 0), (0, -1), (1, 2), (2, 1), (255, 256), (256, 255)];
        for (v, fv) in expected_pairs {
            assert_eq!(rs_f_neg1(v), fv, "rs_f_neg1({v})");
            assert_eq!(rs_f_neg1(rs_f_neg1(v)), v, "involution at {v}");
        }

        // 2. Hand-computed RS counts on 4 fixed 4-pixel groups:
        // A: [10,10,10,10], B: [10,11,11,10], C: [10,9,9,10], D: [0,0,255,255]
        let seq: [u8; 16] = [10, 10, 10, 10, 10, 11, 11, 10, 10, 9, 9, 10, 0, 0, 255, 255];
        let mut rs_pixels = Vec::with_capacity(16 * 3);
        for v in seq {
            rs_pixels.extend_from_slice(&[v, v, v]);
        }
        let rs_img = make_cover(16, 1, CoverColorType::Rgb8, rs_pixels);
        let rs_rep = analyze_rs(&rs_img).expect("analyze_rs on 4 groups");
        assert_eq!(rs_rep.red.groups_analyzed, 4);
        assert!((rs_rep.red.r_m - 0.5).abs() < 1e-12);
        assert!((rs_rep.red.s_m - 0.25).abs() < 1e-12);
        assert!((rs_rep.red.r_neg_m - 0.75).abs() < 1e-12);
        assert!((rs_rep.red.s_neg_m - 0.25).abs() < 1e-12);
        assert!((rs_rep.red.r_m_inv - 0.5).abs() < 1e-12);
        assert!((rs_rep.red.s_m_inv - 0.5).abs() < 1e-12);
        assert!((rs_rep.red.r_neg_m_inv - 0.75).abs() < 1e-12);
        assert!((rs_rep.red.s_neg_m_inv - 0.0).abs() < 1e-12);
        // < 64 groups -> None.
        assert_eq!(rs_rep.red.estimated_rate, None);
        assert_eq!(rs_rep.red.raw_estimate, None);
        assert_eq!(rs_rep.average_estimated_rate, None);

        // Degenerate RS solver cases:
        // < 64 groups -> None.
        let rs_small = rs_channel_from_counts(RsRawCounts {
            groups_analyzed: 63,
            r_m: 30,
            s_m: 10,
            r_neg_m: 35,
            s_neg_m: 5,
            r_m_inv: 30,
            s_m_inv: 10,
            r_neg_m_inv: 35,
            s_neg_m_inv: 5,
        });
        assert_eq!(rs_small.estimated_rate, None);

        // a_u <= 1e-12 -> None.
        let rs_flat = rs_channel_from_counts(RsRawCounts {
            groups_analyzed: 100,
            r_m: 30,
            s_m: 10,
            r_neg_m: 20,
            s_neg_m: 20,
            r_m_inv: 30,
            s_m_inv: 10,
            r_neg_m_inv: 15,
            s_neg_m_inv: 15,
        });
        assert_eq!(rs_flat.estimated_rate, None);

        // disc < 0 least-squares vertex clamping -> finite Some in [0, 1].
        let rs_neg_disc = rs_channel_from_counts(RsRawCounts {
            groups_analyzed: 100,
            r_m: 10,
            s_m: 20, // d0 = -0.1
            r_neg_m: 50,
            s_neg_m: 10, // dn0 = +0.4
            r_m_inv: 10,
            s_m_inv: 20, // d1 = -0.1
            r_neg_m_inv: 50,
            s_neg_m_inv: 10, // dn1 = +0.4 -> a_u = 0.8, b_u = 0.0, c_u = 0.2, disc = -0.64 < 0
        });
        assert_eq!(rs_neg_disc.raw_estimate, Some(1.0));
        assert_eq!(rs_neg_disc.estimated_rate, Some(1.0));

        // 3. Hand-computed SPA X/Y/W/Z counts on fixed horizontal row [10, 10, 12, 11, 10, 13, 12]:
        // Pairs: (10,10)->Z, (10,12)->X, (12,11)->X, (11,10)->Y&W, (10,13)->Y, (13,12)->Y&W.
        let spa_row: [u8; 7] = [10, 10, 12, 11, 10, 13, 12];
        let mut spa_pixels = Vec::with_capacity(7 * 3);
        for v in spa_row {
            spa_pixels.extend_from_slice(&[v, v, v]);
        }
        let spa_img = make_cover(7, 1, CoverColorType::Rgb8, spa_pixels);
        let spa_rep = analyze_spa(&spa_img).expect("analyze_spa on 6 pairs");
        assert_eq!(spa_rep.red.pairs_analyzed, 6);
        assert_eq!(spa_rep.red.x_count, 2);
        assert_eq!(spa_rep.red.y_count, 3);
        assert_eq!(spa_rep.red.w_count, 2);
        assert_eq!(spa_rep.red.z_count, 1);
        assert_eq!(spa_rep.red.estimated_rate, None);
        assert_eq!(spa_rep.average_estimated_rate, None);

        // Degenerate SPA solver cases:
        // < 128 pairs -> None.
        let spa_small = spa_channel_from_counts(127, 40, 50, 20, 37);
        assert_eq!(spa_small.estimated_rate, None);

        // a == 0 (W + Z == 0) -> None.
        let spa_zero_a = spa_channel_from_counts(200, 100, 100, 0, 0);
        assert_eq!(spa_zero_a.estimated_rate, None);

        // Noisy W > Z case where physical root t1 = 1 + ε > 1 -> raw < 0, estimated_rate == Some(0.0).
        // W = 300, Z = 100, Y = 400 (V = 100), X = 420 -> a = 400, b = -640, c = 200 -> t1 ≈ 1.174.
        let spa_noisy = spa_channel_from_counts(920, 420, 400, 300, 100);
        assert!(spa_noisy.raw_estimate.expect("raw") < 0.0);
        assert_eq!(spa_noisy.estimated_rate, Some(0.0));

        // disc < 0 least-squares vertex clamping:
        // W = 200, Z = 100, Y = 300 (V = 100), X = 110 -> a = 300, b = -20, c = 100, disc < 0 -> t1 = 1/30.
        let spa_neg_disc = spa_channel_from_counts(510, 110, 300, 200, 100);
        let raw_nd = spa_neg_disc.raw_estimate.expect("raw_nd");
        let est_nd = spa_neg_disc.estimated_rate.expect("est_nd");
        assert!((raw_nd - (29.0 / 30.0)).abs() < 1e-12);
        assert!((est_nd - (29.0 / 30.0)).abs() < 1e-12);

        // 4. Rgba8 transparency skipping: any 4-pixel group containing α==0 is skipped in RS,
        // and any horizontal pair touching α==0 is skipped in SPA.
        let rgba_skip = make_cover(
            8,
            1,
            CoverColorType::Rgba8,
            vec![
                // Group 0 (all opaque) -> counted (1 RS group; 3 SPA pairs: (0,1),(1,2),(2,3))
                10, 10, 10, 255, 11, 11, 11, 255, 11, 11, 11, 255, 10, 10, 10, 255,
                // Group 1 (pixel 5 has α==0) -> skipped in RS;
                // SPA pairs: (3,4) valid, (4,5) skipped, (5,6) skipped, (6,7) valid -> total 5 pairs
                12, 12, 12, 255, 13, 13, 13, 0, 14, 14, 14, 255, 15, 15, 15, 255,
            ],
        );
        let rs_rgba = analyze_rs(&rgba_skip).expect("rs rgba skip");
        assert_eq!(rs_rgba.red.groups_analyzed, 1);
        let spa_rgba = analyze_spa(&rgba_skip).expect("spa rgba skip");
        assert_eq!(spa_rgba.red.pairs_analyzed, 5);
    }

    #[test]
    fn test_chi_square_strip_partition_exact_and_all_transparent() {
        // Non-divisible eligible pixel count E = 1009 (prime; 1009 x 1 RGB8).
        let img = generate_synthetic_cover(SyntheticCoverPreset::NaturalPhoto, 1009, 1)
            .expect("1009x1 natural photo");
        let chi = analyze_chi_square(&img).expect("analyze_chi_square on E=1009");
        assert_eq!(chi.profile.len(), 32);
        let last = chi.profile.last().expect("non-empty profile");
        assert!((last.position - 1.0).abs() < 1e-15);
        // Single source of truth: exact bit-for-bit equality with combined_*.
        assert_eq!(last.cumulative_p_value, chi.combined_p_value);
        assert_eq!(last.cumulative_reduced_chi2, chi.combined_reduced_chi2);

        // Sum of histogram bins equals E = 1009 per channel.
        let r_sum: u32 = chi.red.histogram.iter().sum();
        let g_sum: u32 = chi.green.histogram.iter().sum();
        let b_sum: u32 = chi.blue.histogram.iter().sum();
        assert_eq!(r_sum, 1009);
        assert_eq!(g_sum, 1009);
        assert_eq!(b_sum, 1009);

        // All-transparent Rgba8 (E == 0): profile.is_empty(), zero NaN, all rates None.
        let mut trans_px = Vec::with_capacity(32 * 32 * 4);
        for i in 0..(32 * 32) {
            trans_px.extend_from_slice(&[(i % 256) as u8, ((i * 3) % 256) as u8, 42, 0]);
        }
        let all_trans = make_cover(32, 32, CoverColorType::Rgba8, trans_px);
        let report = analyze_image(&all_trans).expect("analyze_image on all-transparent");
        assert_eq!(report.eligible_pixels, 0);
        assert!(report.chi_square.profile.is_empty());
        assert_eq!(report.chi_square.combined_p_value, None);
        assert_eq!(report.chi_square.combined_reduced_chi2, None);
        assert_eq!(report.chi_square.red.p_value, None);
        assert_eq!(report.chi_square.red.reduced_chi2, None);
        assert_eq!(report.rs.red.groups_analyzed, 0);
        assert_eq!(report.rs.average_estimated_rate, None);
        assert_eq!(report.spa.red.pairs_analyzed, 0);
        assert_eq!(report.spa.average_estimated_rate, None);
        assert!(!report.verdict_summary.is_empty());
    }

    #[test]
    fn test_statistical_discrimination_natural_photo_and_saturation() {
        use crate::stego::scatter::{embed_raw, BitWriteMode, RawStegoMode};

        let base_cover = generate_synthetic_cover(SyntheticCoverPreset::NaturalPhoto, 384, 288)
            .expect("384x288 natural photo");
        let eligible = base_cover.pixel_count();
        let max_1bit_bytes = ((eligible * 3) / 8) as usize;

        // Clean baseline checks.
        let clean = analyze_image(&base_cover).expect("clean analyze_image");
        assert!(
            clean
                .chi_square
                .combined_reduced_chi2
                .expect("clean chi2/df")
                > 4.0
        );
        assert!(clean.chi_square.combined_p_value.expect("clean p") < 1e-10);
        assert!(clean.rs.average_estimated_rate.expect("clean rs") < 0.05);
        assert!(clean.spa.average_estimated_rate.expect("clean spa") < 0.05);

        let fill_bytes = |pct: f64| -> usize { ((max_1bit_bytes as f64) * pct).round() as usize };
        let random_bytes = |tag: &[u8], seed_idx: u32, len: usize| -> Vec<u8> {
            let mut h = blake3::Hasher::new();
            h.update(tag);
            h.update(&seed_idx.to_le_bytes());
            let mut stream = ChaCha20WordStream::new(h.finalize().as_bytes());
            let mut out = vec![0u8; len];
            for chunk in out.chunks_mut(4) {
                let w = stream.next_u32().to_le_bytes();
                chunk.copy_from_slice(&w[..chunk.len()]);
            }
            out
        };

        for seed_idx in 0..4u32 {
            let payload_40 = random_bytes(b"stat-payload-40", seed_idx, fill_bytes(0.40));
            let key = *blake3::hash(&seed_idx.to_le_bytes()).as_bytes();
            let tb = *blake3::hash(&[seed_idx as u8, 0xA5]).as_bytes();

            // 1. SequentialLsb + LsbReplacement 40%.
            let mut seq_rep = base_cover.clone();
            embed_raw(
                &mut seq_rep,
                &payload_40,
                RawStegoMode::SequentialLsb,
                BitWriteMode::LsbReplacement,
                None,
                None,
            )
            .expect("seq replace 40%");
            let rep_seq = analyze_image(&seq_rep).expect("analyze seq 40%");
            assert_eq!(rep_seq.chi_square.profile.len(), 32);

            let top10_red_chi2: f64 = rep_seq.chi_square.profile[..10]
                .iter()
                .map(|s| s.strip_reduced_chi2.expect("top strip chi2/df"))
                .sum::<f64>()
                / 10.0;
            let top10_high_p = rep_seq.chi_square.profile[..10]
                .iter()
                .filter(|s| s.strip_p_value.expect("top strip p") > 0.05)
                .count();
            assert!(
                (0.6..=1.6).contains(&top10_red_chi2),
                "seed {seed_idx}: top10 mean reduced_chi2 = {top10_red_chi2}"
            );
            assert!(
                top10_high_p >= 7,
                "seed {seed_idx}: top10 high-p strips = {top10_high_p}"
            );

            let mut bot12_p: Vec<f64> = rep_seq.chi_square.profile[20..32]
                .iter()
                .map(|s| s.strip_p_value.expect("bot strip p"))
                .collect();
            bot12_p.sort_by(|a, b| a.total_cmp(b));
            let bot12_median_p = (bot12_p[5] + bot12_p[6]) * 0.5;
            let bot12_mean_red: f64 = rep_seq.chi_square.profile[20..32]
                .iter()
                .map(|s| s.strip_reduced_chi2.expect("bot strip chi2/df"))
                .sum::<f64>()
                / 12.0;
            assert!(
                bot12_median_p < 1e-6,
                "seed {seed_idx}: bot12 median p = {bot12_median_p:e}"
            );
            assert!(
                bot12_mean_red > 3.0,
                "seed {seed_idx}: bot12 mean reduced_chi2 = {bot12_mean_red}"
            );
            let rs_seq = rep_seq.rs.average_estimated_rate.expect("seq rs");
            let spa_seq = rep_seq.spa.average_estimated_rate.expect("seq spa");
            assert!(
                (0.30..=0.50).contains(&rs_seq),
                "seed {seed_idx}: seq RS = {rs_seq}"
            );
            assert!(
                (0.30..=0.50).contains(&spa_seq),
                "seed {seed_idx}: seq SPA = {spa_seq}"
            );

            // 2. KeyedLsb + LsbReplacement 40%.
            let mut keyed_rep = base_cover.clone();
            embed_raw(
                &mut keyed_rep,
                &payload_40,
                RawStegoMode::KeyedLsb,
                BitWriteMode::LsbReplacement,
                Some(&key),
                None,
            )
            .expect("keyed replace 40%");
            let rep_kr = analyze_image(&keyed_rep).expect("analyze keyed replace 40%");
            let rs_kr = rep_kr.rs.average_estimated_rate.expect("kr rs");
            let spa_kr = rep_kr.spa.average_estimated_rate.expect("kr spa");
            assert!(
                (0.30..=0.50).contains(&rs_kr),
                "seed {seed_idx}: keyed replace RS = {rs_kr}"
            );
            assert!(
                (0.30..=0.50).contains(&spa_kr),
                "seed {seed_idx}: keyed replace SPA = {spa_kr}"
            );

            // 3. KeyedLsb + LsbMatching (±1) 40%.
            let mut keyed_match = base_cover.clone();
            embed_raw(
                &mut keyed_match,
                &payload_40,
                RawStegoMode::KeyedLsb,
                BitWriteMode::LsbMatching,
                Some(&key),
                Some(&tb),
            )
            .expect("keyed match 40%");
            let rep_km = analyze_image(&keyed_match).expect("analyze keyed match 40%");
            assert!(
                rep_km.chi_square.combined_reduced_chi2.expect("km chi2/df") > 4.0,
                "seed {seed_idx}: km reduced_chi2"
            );
            assert!(
                rep_km.chi_square.combined_p_value.expect("km p") < 1e-10,
                "seed {seed_idx}: km p"
            );
            assert!(
                rep_km.rs.average_estimated_rate.expect("km rs") < 0.05,
                "seed {seed_idx}: km rs"
            );
            assert!(
                rep_km.spa.average_estimated_rate.expect("km spa") < 0.05,
                "seed {seed_idx}: km spa"
            );

            // 4. Near-saturation 95% and 100% KeyedLsb + LsbReplacement: zero None dropouts, rate >= 0.85.
            for pct in [0.95, 1.00] {
                let payload_sat = random_bytes(b"stat-payload-sat", seed_idx, fill_bytes(pct));
                let mut sat_img = base_cover.clone();
                embed_raw(
                    &mut sat_img,
                    &payload_sat,
                    RawStegoMode::KeyedLsb,
                    BitWriteMode::LsbReplacement,
                    Some(&key),
                    None,
                )
                .expect("saturation embed");
                let sat_rs = analyze_rs(&sat_img).expect("sat rs");
                let sat_spa = analyze_spa(&sat_img).expect("sat spa");
                let rs_rate = sat_rs
                    .average_estimated_rate
                    .expect("RS must not drop to None at saturation");
                let spa_rate = sat_spa
                    .average_estimated_rate
                    .expect("SPA must not drop to None at saturation");
                assert!(rs_rate >= 0.85, "seed {seed_idx} pct {pct}: RS = {rs_rate}");
                assert!(
                    spa_rate >= 0.85,
                    "seed {seed_idx} pct {pct}: SPA = {spa_rate}"
                );
            }
        }
    }

    #[test]
    fn test_smooth_gradient_and_transparent_rgba_baselines() {
        use crate::stego::scatter::{embed_raw, BitWriteMode, RawStegoMode};

        // SmoothGradient clean baseline & 5% SequentialLsb bit-0 disruption.
        let grad = generate_synthetic_cover(SyntheticCoverPreset::SmoothGradient, 384, 288)
            .expect("384x288 smooth gradient");
        let grad_chi = analyze_chi_square(&grad).expect("gradient chi2");
        assert!(
            grad_chi
                .combined_reduced_chi2
                .expect("gradient reduced chi2")
                > 10.0
        );
        let plane_before =
            extract_bit_plane(&grad, BitPlaneChannel::RgbComposite, 0).expect("plane before");

        let payload_len = (((grad.pixel_count() * 3) / 8) as f64 * 0.05).round() as usize;
        let payload = vec![0xA5u8; payload_len];
        let mut grad_stego = grad.clone();
        embed_raw(
            &mut grad_stego,
            &payload,
            RawStegoMode::SequentialLsb,
            BitWriteMode::LsbReplacement,
            None,
            None,
        )
        .expect("embed 5% into smooth gradient");
        let plane_after =
            extract_bit_plane(&grad_stego, BitPlaneChannel::RgbComposite, 0).expect("plane after");
        assert_ne!(plane_before, plane_after);

        // TransparentRgba: embedding never modifies alpha or α==0 RGB pixels.
        let trans = generate_synthetic_cover(SyntheticCoverPreset::TransparentRgba, 384, 288)
            .expect("384x288 transparent rgba");
        let mut trans_stego = trans.clone();
        let key = [0x3Cu8; 32];
        let tb = [0x5Au8; 32];
        let trans_payload = vec![0x5Au8; 2048];
        embed_raw(
            &mut trans_stego,
            &trans_payload,
            RawStegoMode::KeyedLsb,
            BitWriteMode::LsbMatching,
            Some(&key),
            Some(&tb),
        )
        .expect("embed into transparent rgba");
        let diff = compute_diff_metrics(&trans, &trans_stego).expect("transparent diff");
        assert_eq!(diff.alpha_modified_pixels, 0);
        assert_eq!(diff.transparent_rgb_modified_pixels, 0);
        assert!(diff.modified_pixels > 0);
        let trans_report = analyze_image(&trans_stego).expect("analyze transparent rgba");
        assert_eq!(trans_report.eligible_pixels, diff.eligible_pixels);
    }
}
