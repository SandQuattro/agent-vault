//! Cover image header inspection, strict lossless decoding, PNG chunk preservation,
//! and canonical pixel hashing.

use std::io::Cursor;

use image::{AnimationDecoder, DynamicImage, ImageDecoder, ImageFormat, ImageReader};

use crate::{CoreError, CoreResult};

/// Maximum permitted total pixel count (`67_108_864` pixels ≈ 67 MP, 256 MiB max RGBA8 buffer).
pub const MAX_PIXELS: u64 = 1 << 26;

/// Maximum permitted decoder allocation budget (320 MiB).
pub const MAX_IMAGE_ALLOC_BYTES: usize = 320 * 1024 * 1024;

/// Standard 8-byte PNG file signature.
const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];

/// Allowlisted safe ancillary PNG display/color chunks preserved across PNG re-encoding.
const SAFE_PNG_CHUNKS: [[u8; 4]; 5] = [*b"iCCP", *b"gAMA", *b"cHRM", *b"sRGB", *b"pHYs"];

/// Unbound PNG rendering/orientation chunks that alter visual output if injected anywhere in a PNG.
#[cfg(any(feature = "pq-dsa", test))]
const UNBOUND_RENDERING_CHUNKS: [[u8; 4]; 7] = [
    *b"eXIf", *b"cICP", *b"mDCv", *b"cLLI", *b"cLLi", *b"sBIT", *b"bKGD",
];

/// Inert metadata/timestamp PNG ancillary chunks that do not alter pixel rendering.
#[cfg(any(feature = "pq-dsa", test))]
const INERT_ANCILLARY_CHUNKS: [[u8; 4]; 4] = [*b"tEXt", *b"iTXt", *b"zTXt", *b"tIME"];

/// Normalized 8-bit truecolor cover format preserved through sealing and PNG encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CoverColorType {
    /// 8-bit RGB (3 bytes per pixel, no alpha).
    Rgb8,
    /// 8-bit RGBA (4 bytes per pixel, explicit alpha channel).
    Rgba8,
}

impl CoverColorType {
    /// Returns the number of channels (bytes per pixel).
    #[must_use]
    pub const fn channels(self) -> usize {
        match self {
            Self::Rgb8 => 3,
            Self::Rgba8 => 4,
        }
    }

    /// Canonical tag byte used in [`canonical_pixel_hash`].
    #[must_use]
    pub const fn tag_byte(self) -> u8 {
        match self {
            Self::Rgb8 => 3,
            Self::Rgba8 => 4,
        }
    }
}

/// Ancillary PNG chunks retained from a PNG cover image.
///
/// Safe display/color chunks (`iCCP`, `gAMA`, `cHRM`, `sRGB`, `pHYs`) are kept in `safe_chunks`.
/// `eXIf` is stored separately and stripped by default unless `keep_exif` is enabled.
/// Metadata/fingerprinting chunks (`tEXt`, `iTXt`, `zTXt`, `tIME`, `bKGD`, `sBIT`) are dropped.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PreservedPngChunks {
    /// Safe ancillary PNG chunks (`(chunk_type, chunk_data)`).
    pub safe_chunks: Vec<([u8; 4], Vec<u8>)>,
    /// Optional `eXIf` chunk payload, retained only when `keep_exif` is enabled.
    pub exif: Option<Vec<u8>>,
}

/// Options controlling cover image decoding and metadata handling.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CoverDecodeOptions {
    /// Allow detectable lossy/palette/grayscale/16-bit/`tRNS` static covers with conversion warnings.
    pub allow_detectable_cover: bool,
    /// Retain PNG `eXIf` metadata chunk (stripped by default for privacy).
    pub keep_exif: bool,
}

/// Decoded cover image in canonical 8-bit RGB or RGBA pixel layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverImage {
    /// Image width in pixels (`>= 1`).
    pub width: u32,
    /// Image height in pixels (`>= 1`).
    pub height: u32,
    /// Pixel color type (`Rgb8` or `Rgba8`).
    pub color_type: CoverColorType,
    /// Tightly packed row-major pixel buffer (`width * height * channels`).
    pub pixels: Vec<u8>,
    /// Preserved safe PNG chunks (and optional EXIF).
    pub chunks: PreservedPngChunks,
    /// Human-readable steganalysis or privacy warnings generated during decoding.
    pub warnings: Vec<String>,
}

impl CoverImage {
    /// Total pixel count `u64::from(width) * u64::from(height)`.
    #[must_use]
    pub const fn pixel_count(&self) -> u64 {
        (self.width as u64) * (self.height as u64)
    }
}

fn validate_dimensions(width: u32, height: u32) -> CoreResult<()> {
    if width == 0 || height == 0 {
        return Err(CoreError::ImageDecode(format!(
            "invalid zero image dimensions: {width}x{height}"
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
    Ok(())
}

fn expected_pixel_bytes(width: u32, height: u32, color_type: CoverColorType) -> CoreResult<usize> {
    let total_pixels = u64::from(width) * u64::from(height);
    let total_bytes = total_pixels
        .checked_mul(color_type.channels() as u64)
        .ok_or_else(|| CoreError::ImageDecode("pixel buffer size overflow".into()))?;
    usize::try_from(total_bytes)
        .map_err(|_| CoreError::ImageDecode("pixel buffer exceeds platform address space".into()))
}

/// Validate that a [`CoverImage`] has non-zero dimensions within [`MAX_PIXELS`] and a pixel
/// buffer whose byte length exactly matches `width * height * color_type.channels()`.
pub(crate) fn validate_cover_image(img: &CoverImage) -> CoreResult<()> {
    validate_dimensions(img.width, img.height)?;
    let expected_bytes = expected_pixel_bytes(img.width, img.height, img.color_type)?;
    if img.pixels.len() != expected_bytes {
        return Err(CoreError::ImageDecode(format!(
            "cover pixel buffer length mismatch: got {}, expected {expected_bytes}",
            img.pixels.len()
        )));
    }
    Ok(())
}

fn is_safe_png_chunk(tag: &[u8; 4]) -> bool {
    SAFE_PNG_CHUNKS.contains(tag)
}

/// Filters a list of PNG chunks down to allowlisted [`SAFE_PNG_CHUNKS`] in exact input order,
/// matching the chunks emitted by [`encode_cover_png`] when `keep_exif` is `false`.
#[cfg(any(feature = "pq-dsa", test))]
#[must_use]
pub(crate) fn filter_safe_png_chunks(chunks: &[([u8; 4], Vec<u8>)]) -> Vec<([u8; 4], Vec<u8>)> {
    chunks
        .iter()
        .filter(|(tag, _)| is_safe_png_chunk(tag))
        .cloned()
        .collect()
}

/// Returns `true` if `bytes` begins with the canonical 8-byte PNG file signature.
#[must_use]
pub(crate) fn is_png_bytes(bytes: &[u8]) -> bool {
    bytes.starts_with(&PNG_SIGNATURE)
}

/// Returns `true` if `bytes` is a PNG container or a static lossless WebP container
/// (plain `VP8L` or `VP8X`-wrapped `VP8L` with optional `ICCP`/`EXIF`/`XMP`/`ALPH`).
#[cfg(any(feature = "pq-dsa", test))]
#[must_use]
pub(crate) fn is_lossless_image_container(bytes: &[u8]) -> bool {
    if is_png_bytes(bytes) {
        return true;
    }
    if !is_webp_bytes(bytes) {
        return false;
    }
    image_webp::WebPDecoder::new(Cursor::new(bytes))
        .map(|mut d| !d.is_lossy() && !d.is_animated())
        .unwrap_or(false)
}

/// Rendering-relevant PNG header and chunk inspection summary used for Track A chunk binding.
#[cfg(any(feature = "pq-dsa", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PngRenderingChunks {
    /// `IHDR` bit depth field (e.g. `8`, `16`).
    pub ihdr_bit_depth: u8,
    /// `IHDR` color type field (`2` = RGB, `3` = Indexed, `6` = RGBA, etc.).
    pub ihdr_color_type: u8,
    /// `true` if a `PLTE` palette chunk is present.
    pub has_plte: bool,
    /// `true` if a `tRNS` transparency chunk is present.
    pub has_trns: bool,
    /// Allowlisted safe rendering chunks (`iCCP`, `gAMA`, `cHRM`, `sRGB`, `pHYs`) in file order.
    pub safe_chunks: Vec<([u8; 4], Vec<u8>)>,
    /// `true` if any unbound rendering/orientation chunk (`eXIf`, `cICP`, `mDCv`, `cLLI`, `cLLi`,
    /// `sBIT`, `bKGD`) appears anywhere in the file, OR any unknown ancillary chunk (bit 5 of
    /// byte 0 set, not in `SAFE_PNG_CHUNKS`, and not in `{tEXt, iTXt, zTXt, tIME}`) appears
    /// before the first `IDAT`.
    pub has_unbound_rendering_chunk: bool,
}

/// Walks raw PNG chunks from byte `8` through `IEND`, validating framing and CRC-32 checksums
/// without panicking, and returns rendering-relevant chunk metadata.
#[cfg(any(feature = "pq-dsa", test))]
pub(crate) fn inspect_png_rendering_chunks(bytes: &[u8]) -> CoreResult<PngRenderingChunks> {
    if !is_png_bytes(bytes) {
        return Err(CoreError::ImageDecode("invalid PNG file signature".into()));
    }

    let mut pos = PNG_SIGNATURE.len();
    let mut seen_ihdr = false;
    let mut seen_idat = false;
    let mut seen_iend = false;
    let mut ihdr_bit_depth = 0u8;
    let mut ihdr_color_type = 0u8;
    let mut has_plte = false;
    let mut has_trns = false;
    let mut safe_chunks = Vec::new();
    let mut has_unbound_rendering_chunk = false;

    while pos < bytes.len() {
        let header_end = pos
            .checked_add(8)
            .filter(|&end| end <= bytes.len())
            .ok_or_else(|| CoreError::ImageDecode("truncated PNG chunk header".into()))?;

        let len_u32 =
            u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]);
        if len_u32 > 0x7FFF_FFFF {
            return Err(CoreError::ImageDecode(
                "PNG chunk length exceeds PNG specification maximum".into(),
            ));
        }
        let len = len_u32 as usize;
        let tag = [
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ];

        let data_end = header_end
            .checked_add(len)
            .ok_or_else(|| CoreError::ImageDecode("PNG chunk length overflow".into()))?;
        let chunk_end = data_end
            .checked_add(4)
            .filter(|&end| end <= bytes.len())
            .ok_or_else(|| CoreError::ImageDecode("truncated PNG chunk data or CRC".into()))?;

        let expected_crc = u32::from_be_bytes([
            bytes[data_end],
            bytes[data_end + 1],
            bytes[data_end + 2],
            bytes[data_end + 3],
        ]);
        let mut crc = flate2::Crc::new();
        crc.update(&bytes[pos + 4..data_end]);
        if crc.sum() != expected_crc {
            return Err(CoreError::ImageDecode("PNG chunk CRC-32 mismatch".into()));
        }

        let data = &bytes[header_end..data_end];

        if !seen_ihdr {
            if &tag != b"IHDR" {
                return Err(CoreError::ImageDecode(
                    "PNG stream does not begin with IHDR chunk".into(),
                ));
            }
            if data.len() != 13 {
                return Err(CoreError::ImageDecode(format!(
                    "invalid PNG IHDR length: expected 13, got {}",
                    data.len()
                )));
            }
            ihdr_bit_depth = data[8];
            ihdr_color_type = data[9];
            seen_ihdr = true;
        } else if &tag == b"IHDR" {
            return Err(CoreError::ImageDecode("duplicate PNG IHDR chunk".into()));
        }

        if &tag == b"IDAT" {
            seen_idat = true;
        } else if &tag == b"PLTE" {
            has_plte = true;
        } else if &tag == b"tRNS" {
            has_trns = true;
        }

        if is_safe_png_chunk(&tag) {
            safe_chunks.push((tag, data.to_vec()));
        }

        if UNBOUND_RENDERING_CHUNKS.contains(&tag)
            || (!seen_idat
                && (tag[0] & 0x20) != 0
                && !is_safe_png_chunk(&tag)
                && !INERT_ANCILLARY_CHUNKS.contains(&tag))
        {
            has_unbound_rendering_chunk = true;
        }

        if &tag == b"IEND" {
            if !data.is_empty() {
                return Err(CoreError::ImageDecode(
                    "PNG IEND chunk must have zero length".into(),
                ));
            }
            seen_iend = true;
            break;
        }

        pos = chunk_end;
    }

    if !seen_ihdr || !seen_iend {
        return Err(CoreError::ImageDecode(
            "PNG stream missing required IHDR or IEND chunk".into(),
        ));
    }

    Ok(PngRenderingChunks {
        ihdr_bit_depth,
        ihdr_color_type,
        has_plte,
        has_trns,
        safe_chunks,
        has_unbound_rendering_chunk,
    })
}

/// Scan raw PNG chunk framing and extract allowlisted safe display chunks and optional `eXIf`.
fn extract_png_chunks(bytes: &[u8], keep_exif: bool) -> PreservedPngChunks {
    let mut preserved = PreservedPngChunks::default();
    if !is_png_bytes(bytes) {
        return preserved;
    }

    let mut pos = PNG_SIGNATURE.len();
    while let Some(header_end) = pos.checked_add(8) {
        if header_end > bytes.len() {
            break;
        }
        let len = u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
            as usize;
        let tag = [
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ];
        let Some(data_end) = header_end.checked_add(len) else {
            break;
        };
        let Some(chunk_end) = data_end.checked_add(4) else {
            break;
        };
        if chunk_end > bytes.len() {
            break;
        }

        if is_safe_png_chunk(&tag) {
            preserved
                .safe_chunks
                .push((tag, bytes[header_end..data_end].to_vec()));
        } else if &tag == b"eXIf" && keep_exif && preserved.exif.is_none() {
            preserved.exif = Some(bytes[header_end..data_end].to_vec());
        } else if &tag == b"IEND" {
            break;
        }

        pos = chunk_end;
    }

    preserved
}

fn image_limits() -> image::Limits {
    let mut limits = image::Limits::default();
    limits.max_alloc = Some(MAX_IMAGE_ALLOC_BYTES as u64);
    limits
}

fn is_webp_bytes(bytes: &[u8]) -> bool {
    bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP"
}

fn decode_png_cover(bytes: &[u8], opts: CoverDecodeOptions) -> CoreResult<CoverImage> {
    let mut decoder = png::Decoder::new_with_limits(
        Cursor::new(bytes),
        png::Limits {
            bytes: MAX_IMAGE_ALLOC_BYTES,
        },
    );
    decoder.set_transformations(png::Transformations::IDENTITY);

    // Inspect IHDR dimensions immediately before reading any remaining chunks or allocating buffers.
    {
        let hdr = decoder
            .read_header_info()
            .map_err(|e| CoreError::ImageDecode(format!("PNG header decode failed: {e}")))?;
        validate_dimensions(hdr.width, hdr.height)?;
    }

    let mut reader = decoder
        .read_info()
        .map_err(|e| CoreError::ImageDecode(format!("PNG header decode failed: {e}")))?;

    let (width, height, raw_color, raw_depth, has_trns, is_animated) = {
        let info = reader.info();
        (
            info.width,
            info.height,
            info.color_type,
            info.bit_depth,
            info.trns.is_some(),
            info.animation_control.is_some(),
        )
    };

    validate_dimensions(width, height)?;

    if is_animated {
        return Err(CoreError::UnsupportedCoverFormat(
            "animated PNG (APNG) covers are not supported; supply a static single-frame image"
                .into(),
        ));
    }

    let mut warnings = Vec::new();
    let mut chunks = extract_png_chunks(bytes, opts.keep_exif);
    if opts.keep_exif && chunks.exif.is_some() {
        warnings.push(
            "preserving PNG eXIf metadata (--keep-exif) may leak GPS location, device serials, or an embedded thumbnail of the unmodified cover"
                .into(),
        );
    }

    let is_clean_truecolor_8 = matches!(raw_color, png::ColorType::Rgb | png::ColorType::Rgba)
        && raw_depth == png::BitDepth::Eight
        && !has_trns;

    if is_clean_truecolor_8 {
        let buf_size = reader.output_buffer_size().ok_or_else(|| {
            CoreError::ImageDecode("PNG output buffer size exceeds addressable memory".into())
        })?;
        if buf_size > MAX_IMAGE_ALLOC_BYTES {
            return Err(CoreError::ImageDecode(format!(
                "PNG decoded buffer ({buf_size} bytes) exceeds {MAX_IMAGE_ALLOC_BYTES}-byte limit"
            )));
        }

        let mut pixels = vec![0u8; buf_size];
        let output_info = reader
            .next_frame(&mut pixels)
            .map_err(|e| CoreError::ImageDecode(format!("PNG pixel decode failed: {e}")))?;
        pixels.truncate(output_info.buffer_size());

        let color_type = match raw_color {
            png::ColorType::Rgb => CoverColorType::Rgb8,
            png::ColorType::Rgba => CoverColorType::Rgba8,
            _ => unreachable!("checked above"),
        };

        let expected = expected_pixel_bytes(width, height, color_type)?;
        if pixels.len() != expected {
            return Err(CoreError::ImageDecode(format!(
                "unexpected PNG pixel buffer length: got {}, expected {expected}",
                pixels.len()
            )));
        }

        return Ok(CoverImage {
            width,
            height,
            color_type,
            pixels,
            chunks,
            warnings,
        });
    }

    // Non-default PNG mode (indexed/palette, grayscale, grayscale+alpha, tRNS, or non-8-bit).
    let reason = describe_non_default_png(raw_color, raw_depth, has_trns);
    if !opts.allow_detectable_cover {
        return Err(CoreError::UnsupportedCoverFormat(format!(
            "{reason}; use an 8-bit RGB/RGBA PNG without tRNS or pass allow_detectable_cover to convert"
        )));
    }

    let mut conv_decoder = png::Decoder::new_with_limits(
        Cursor::new(bytes),
        png::Limits {
            bytes: MAX_IMAGE_ALLOC_BYTES,
        },
    );
    conv_decoder.set_transformations(png::Transformations::normalize_to_color8());

    let mut conv_reader = conv_decoder
        .read_info()
        .map_err(|e| CoreError::ImageDecode(format!("PNG conversion decode failed: {e}")))?;

    let buf_size = conv_reader.output_buffer_size().ok_or_else(|| {
        CoreError::ImageDecode("PNG output buffer size exceeds addressable memory".into())
    })?;
    if buf_size > MAX_IMAGE_ALLOC_BYTES {
        return Err(CoreError::ImageDecode(format!(
            "PNG decoded buffer ({buf_size} bytes) exceeds {MAX_IMAGE_ALLOC_BYTES}-byte limit"
        )));
    }

    let mut raw_pixels = vec![0u8; buf_size];
    let output_info = conv_reader
        .next_frame(&mut raw_pixels)
        .map_err(|e| CoreError::ImageDecode(format!("PNG conversion pixel decode failed: {e}")))?;
    raw_pixels.truncate(output_info.buffer_size());

    let (color_type, pixels) = match conv_reader.output_color_type() {
        (png::ColorType::Rgb, png::BitDepth::Eight) => (CoverColorType::Rgb8, raw_pixels),
        (png::ColorType::Rgba, png::BitDepth::Eight) => (CoverColorType::Rgba8, raw_pixels),
        (png::ColorType::Grayscale, png::BitDepth::Eight) => {
            let mut rgb = Vec::with_capacity(raw_pixels.len() * 3);
            for g in raw_pixels {
                rgb.extend_from_slice(&[g, g, g]);
            }
            (CoverColorType::Rgb8, rgb)
        }
        (png::ColorType::GrayscaleAlpha, png::BitDepth::Eight) => {
            let mut rgba = Vec::with_capacity(raw_pixels.len() * 2);
            for chunk in raw_pixels.as_chunks::<2>().0 {
                let g = chunk[0];
                let a = chunk[1];
                rgba.extend_from_slice(&[g, g, g, a]);
            }
            (CoverColorType::Rgba8, rgba)
        }
        (other_color, other_depth) => {
            return Err(CoreError::ImageDecode(format!(
                "unsupported normalized PNG output format: {other_color:?} {other_depth:?}"
            )));
        }
    };

    // Grayscale ICC profiles (`iCCP`) are incompatible with RGB/RGBA output color types per PNG spec.
    if matches!(
        raw_color,
        png::ColorType::Grayscale | png::ColorType::GrayscaleAlpha
    ) {
        chunks.safe_chunks.retain(|(tag, _)| tag != b"iCCP");
    }

    let expected = expected_pixel_bytes(width, height, color_type)?;
    if pixels.len() != expected {
        return Err(CoreError::ImageDecode(format!(
            "unexpected converted PNG pixel buffer length: got {}, expected {expected}",
            pixels.len()
        )));
    }

    warnings.push(format!(
        "converted {reason} to {} PNG (format conversion can leave steganalytic fingerprints)",
        match color_type {
            CoverColorType::Rgb8 => "8-bit RGB",
            CoverColorType::Rgba8 => "8-bit RGBA",
        }
    ));

    Ok(CoverImage {
        width,
        height,
        color_type,
        pixels,
        chunks,
        warnings,
    })
}

fn describe_non_default_png(color: png::ColorType, depth: png::BitDepth, has_trns: bool) -> String {
    let mut parts = Vec::new();
    match color {
        png::ColorType::Indexed => parts.push("indexed/palette PNG"),
        png::ColorType::Grayscale => parts.push("grayscale PNG"),
        png::ColorType::GrayscaleAlpha => parts.push("grayscale+alpha PNG"),
        png::ColorType::Rgb | png::ColorType::Rgba => {}
    }
    if depth != png::BitDepth::Eight {
        parts.push("non-8-bit PNG");
    }
    if has_trns {
        parts.push("PNG with tRNS transparency chunk");
    }
    if parts.is_empty() {
        "unsupported PNG color mode".into()
    } else {
        parts.join(", ")
    }
}

fn decode_webp_cover(bytes: &[u8], opts: CoverDecodeOptions) -> CoreResult<CoverImage> {
    let mut decoder = image_webp::WebPDecoder::new(Cursor::new(bytes))
        .map_err(|e| CoreError::ImageDecode(format!("WebP header decode failed: {e}")))?;
    decoder.set_memory_limit(MAX_IMAGE_ALLOC_BYTES);

    let (width, height) = decoder.dimensions();
    validate_dimensions(width, height)?;

    if decoder.is_animated() {
        return Err(CoreError::UnsupportedCoverFormat(
            "animated WebP covers are not supported; supply a static single-frame image".into(),
        ));
    }

    let is_lossy = decoder.is_lossy();
    let has_alpha = decoder.has_alpha();
    let mut warnings = Vec::new();

    if is_lossy {
        if !opts.allow_detectable_cover {
            return Err(CoreError::UnsupportedCoverFormat(
                "lossy WebP cover rejected by default: converting a lossy cover to PNG is detectable via JPEG-compatibility steganalysis at any payload size"
                    .into(),
            ));
        }
        warnings.push(
            "lossy WebP cover converted to PNG: covers derived from lossy compression are detectable via JPEG-compatibility steganalysis at any payload size regardless of fill rate"
                .into(),
        );
    }

    let buf_size = decoder.output_buffer_size().ok_or_else(|| {
        CoreError::ImageDecode("WebP output buffer size exceeds addressable memory".into())
    })?;
    if buf_size > MAX_IMAGE_ALLOC_BYTES {
        return Err(CoreError::ImageDecode(format!(
            "WebP decoded buffer ({buf_size} bytes) exceeds {MAX_IMAGE_ALLOC_BYTES}-byte limit"
        )));
    }

    let mut pixels = vec![0u8; buf_size];
    decoder
        .read_image(&mut pixels)
        .map_err(|e| CoreError::ImageDecode(format!("WebP pixel decode failed: {e}")))?;

    let color_type = if has_alpha {
        CoverColorType::Rgba8
    } else {
        CoverColorType::Rgb8
    };

    let expected = expected_pixel_bytes(width, height, color_type)?;
    if pixels.len() != expected {
        return Err(CoreError::ImageDecode(format!(
            "unexpected WebP pixel buffer length: got {}, expected {expected}",
            pixels.len()
        )));
    }

    Ok(CoverImage {
        width,
        height,
        color_type,
        pixels,
        chunks: PreservedPngChunks::default(),
        warnings,
    })
}

fn decode_jpeg_cover(bytes: &[u8], opts: CoverDecodeOptions) -> CoreResult<CoverImage> {
    if !opts.allow_detectable_cover {
        return Err(CoreError::UnsupportedCoverFormat(
            "JPEG cover rejected by default: converting a JPEG cover to PNG is detectable via JPEG-compatibility steganalysis at any payload size"
                .into(),
        ));
    }

    let mut reader = ImageReader::with_format(Cursor::new(bytes), ImageFormat::Jpeg);
    reader.limits(image_limits());
    let decoder = reader
        .into_decoder()
        .map_err(|e| CoreError::ImageDecode(format!("JPEG header decode failed: {e}")))?;

    let (width, height) = decoder.dimensions();
    validate_dimensions(width, height)?;

    let dynamic = DynamicImage::from_decoder(decoder)
        .map_err(|e| CoreError::ImageDecode(format!("JPEG pixel decode failed: {e}")))?;
    let pixels = dynamic.into_rgb8().into_raw();

    Ok(CoverImage {
        width,
        height,
        color_type: CoverColorType::Rgb8,
        pixels,
        chunks: PreservedPngChunks::default(),
        warnings: vec![
            "JPEG cover converted to 8-bit RGB PNG: JPEG covers converted to PNG are detectable via JPEG-compatibility steganalysis at any payload size regardless of fill rate"
                .into(),
        ],
    })
}

fn decode_gif_cover(bytes: &[u8], opts: CoverDecodeOptions) -> CoreResult<CoverImage> {
    let mut decoder = image::codecs::gif::GifDecoder::new(Cursor::new(bytes))
        .map_err(|e| CoreError::ImageDecode(format!("GIF header decode failed: {e}")))?;
    decoder
        .set_limits(image_limits())
        .map_err(|e| CoreError::ImageDecode(format!("GIF limits check failed: {e}")))?;

    let (width, height) = decoder.dimensions();
    validate_dimensions(width, height)?;

    if !opts.allow_detectable_cover {
        return Err(CoreError::UnsupportedCoverFormat(
            "GIF cover rejected by default: palette-indexed GIF covers converted to PNG leave detectable steganalytic artifacts"
                .into(),
        ));
    }

    let mut frames = decoder.into_frames();
    let first_frame = frames
        .next()
        .ok_or_else(|| CoreError::ImageDecode("GIF contains no image frames".into()))?
        .map_err(|e| CoreError::ImageDecode(format!("GIF frame decode failed: {e}")))?;

    match frames.next() {
        Some(Ok(_)) => {
            return Err(CoreError::UnsupportedCoverFormat(
                "animated GIF covers are not supported; supply a static single-frame image".into(),
            ));
        }
        Some(Err(e)) => {
            return Err(CoreError::ImageDecode(format!(
                "corrupted GIF trailing frame data: {e}"
            )));
        }
        None => {}
    }

    let rgba_buf = first_frame.into_buffer().into_raw();
    let has_transparency = rgba_buf.as_chunks::<4>().0.iter().any(|px| px[3] < 255);

    let (color_type, pixels) = if has_transparency {
        (CoverColorType::Rgba8, rgba_buf)
    } else {
        let mut rgb = Vec::with_capacity((rgba_buf.len() / 4) * 3);
        for px in rgba_buf.as_chunks::<4>().0 {
            rgb.extend_from_slice(&px[0..3]);
        }
        (CoverColorType::Rgb8, rgb)
    };

    Ok(CoverImage {
        width,
        height,
        color_type,
        pixels,
        chunks: PreservedPngChunks::default(),
        warnings: vec![format!(
            "GIF cover converted to {} PNG (palette-to-truecolor conversion can leave steganalytic fingerprints)",
            match color_type {
                CoverColorType::Rgb8 => "8-bit RGB",
                CoverColorType::Rgba8 => "8-bit RGBA",
            }
        )],
    })
}

fn inspect_png_dimensions(bytes: &[u8]) -> CoreResult<(u32, u32)> {
    let mut decoder = png::Decoder::new_with_limits(
        Cursor::new(bytes),
        png::Limits {
            bytes: MAX_IMAGE_ALLOC_BYTES,
        },
    );
    let hdr = decoder
        .read_header_info()
        .map_err(|e| CoreError::ImageDecode(format!("PNG header decode failed: {e}")))?;
    validate_dimensions(hdr.width, hdr.height)?;
    Ok((hdr.width, hdr.height))
}

fn inspect_webp_dimensions(bytes: &[u8]) -> CoreResult<(u32, u32)> {
    let mut decoder = image_webp::WebPDecoder::new(Cursor::new(bytes))
        .map_err(|e| CoreError::ImageDecode(format!("WebP header decode failed: {e}")))?;
    decoder.set_memory_limit(MAX_IMAGE_ALLOC_BYTES);
    let (width, height) = decoder.dimensions();
    validate_dimensions(width, height)?;
    Ok((width, height))
}

fn inspect_image_reader_dimensions(bytes: &[u8], format: ImageFormat) -> CoreResult<(u32, u32)> {
    let mut reader = ImageReader::with_format(Cursor::new(bytes), format);
    reader.limits(image_limits());
    let (width, height) = reader
        .into_dimensions()
        .map_err(|e| CoreError::ImageDecode(format!("{format:?} header decode failed: {e}")))?;
    validate_dimensions(width, height)?;
    Ok((width, height))
}

/// Inspect `(width, height)` from an encoded cover image's header without decoding full pixel
/// buffers, enforcing [`MAX_IMAGE_ALLOC_BYTES`] decoder limits and [`MAX_PIXELS`] bounds.
pub fn inspect_cover_dimensions(bytes: &[u8]) -> CoreResult<(u32, u32)> {
    if bytes.starts_with(&PNG_SIGNATURE) {
        return inspect_png_dimensions(bytes);
    }
    if is_webp_bytes(bytes) {
        return inspect_webp_dimensions(bytes);
    }

    match image::guess_format(bytes) {
        Ok(ImageFormat::Png) => inspect_png_dimensions(bytes),
        Ok(ImageFormat::WebP) => inspect_webp_dimensions(bytes),
        Ok(format @ (ImageFormat::Jpeg | ImageFormat::Gif)) => {
            inspect_image_reader_dimensions(bytes, format)
        }
        Ok(other) => Err(CoreError::UnsupportedCoverFormat(format!(
            "cover format {other:?} is not supported; supply a static 8-bit RGB/RGBA PNG or lossless WebP"
        ))),
        Err(e) => Err(CoreError::ImageDecode(format!(
            "unrecognized or corrupted cover image format: {e}"
        ))),
    }
}

/// Decode a cover image according to Pentimento v1 cover hygiene rules.
///
/// By default accepts only static 8-bit `RGB`/`RGBA` PNGs (without `tRNS`) and static lossless
/// `VP8L` WebP images. Animated images are always rejected. Dimension and allocation bounds are
/// enforced before pixel allocation.
pub fn decode_cover(bytes: &[u8], opts: CoverDecodeOptions) -> CoreResult<CoverImage> {
    if bytes.starts_with(&PNG_SIGNATURE) {
        return decode_png_cover(bytes, opts);
    }
    if is_webp_bytes(bytes) {
        return decode_webp_cover(bytes, opts);
    }

    match image::guess_format(bytes) {
        Ok(ImageFormat::Png) => decode_png_cover(bytes, opts),
        Ok(ImageFormat::WebP) => decode_webp_cover(bytes, opts),
        Ok(ImageFormat::Jpeg) => decode_jpeg_cover(bytes, opts),
        Ok(ImageFormat::Gif) => decode_gif_cover(bytes, opts),
        Ok(other) => Err(CoreError::UnsupportedCoverFormat(format!(
            "cover format {other:?} is not supported; supply a static 8-bit RGB/RGBA PNG or lossless WebP"
        ))),
        Err(e) => Err(CoreError::ImageDecode(format!(
            "unrecognized or corrupted cover image format: {e}"
        ))),
    }
}

/// Strictly decode a Pentimento vault PNG (static 8-bit RGB/RGBA without `tRNS` or animation).
///
/// Inspects raw PNG headers before pixel allocation and immediately rejects any non-PNG or
/// non-conforming image with [`CoreError::LossyOrUnsupportedVaultImage`] (or
/// [`CoreError::ImageTooLarge`] if dimensions exceed [`MAX_PIXELS`]).
pub fn decode_vault_png(bytes: &[u8]) -> CoreResult<CoverImage> {
    if !bytes.starts_with(&PNG_SIGNATURE) {
        return Err(CoreError::LossyOrUnsupportedVaultImage(
            "vault image must be a lossless 8-bit RGB/RGBA PNG (non-PNG input rejected)".into(),
        ));
    }

    let mut decoder = png::Decoder::new_with_limits(
        Cursor::new(bytes),
        png::Limits {
            bytes: MAX_IMAGE_ALLOC_BYTES,
        },
    );
    decoder.set_transformations(png::Transformations::IDENTITY);

    // Inspect IHDR dimensions immediately before reading remaining chunks or allocating buffers.
    {
        let hdr = decoder.read_header_info().map_err(|e| {
            CoreError::LossyOrUnsupportedVaultImage(format!(
                "invalid or unsupported PNG header: {e}"
            ))
        })?;
        if hdr.width == 0 || hdr.height == 0 {
            return Err(CoreError::LossyOrUnsupportedVaultImage(format!(
                "invalid zero vault image dimensions: {}x{}",
                hdr.width, hdr.height
            )));
        }
        let total_pixels = u64::from(hdr.width) * u64::from(hdr.height);
        if total_pixels > MAX_PIXELS {
            return Err(CoreError::ImageTooLarge {
                width: hdr.width,
                height: hdr.height,
                max_pixels: MAX_PIXELS,
            });
        }
    }

    let mut reader = decoder.read_info().map_err(|e| {
        CoreError::LossyOrUnsupportedVaultImage(format!("invalid or unsupported PNG header: {e}"))
    })?;

    let (width, height, raw_color, raw_depth, has_trns, is_animated) = {
        let info = reader.info();
        (
            info.width,
            info.height,
            info.color_type,
            info.bit_depth,
            info.trns.is_some(),
            info.animation_control.is_some(),
        )
    };

    if width == 0 || height == 0 {
        return Err(CoreError::LossyOrUnsupportedVaultImage(format!(
            "invalid zero vault image dimensions: {width}x{height}"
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

    if is_animated {
        return Err(CoreError::LossyOrUnsupportedVaultImage(
            "animated PNG (APNG) is not a valid Pentimento v1 vault image".into(),
        ));
    }
    if has_trns {
        return Err(CoreError::LossyOrUnsupportedVaultImage(
            "PNG with tRNS chunk is not a valid Pentimento v1 vault image".into(),
        ));
    }
    if raw_depth != png::BitDepth::Eight {
        return Err(CoreError::LossyOrUnsupportedVaultImage(format!(
            "vault PNG must use 8-bit color depth (found {raw_depth:?})"
        )));
    }

    let color_type = match raw_color {
        png::ColorType::Rgb => CoverColorType::Rgb8,
        png::ColorType::Rgba => CoverColorType::Rgba8,
        other => {
            return Err(CoreError::LossyOrUnsupportedVaultImage(format!(
                "vault PNG must be 8-bit RGB or RGBA (found {other:?})"
            )));
        }
    };

    let buf_size = reader.output_buffer_size().ok_or_else(|| {
        CoreError::LossyOrUnsupportedVaultImage(
            "PNG output buffer size exceeds addressable memory".into(),
        )
    })?;
    if buf_size > MAX_IMAGE_ALLOC_BYTES {
        return Err(CoreError::LossyOrUnsupportedVaultImage(format!(
            "PNG decoded buffer ({buf_size} bytes) exceeds {MAX_IMAGE_ALLOC_BYTES}-byte limit"
        )));
    }

    let mut pixels = vec![0u8; buf_size];
    let output_info = reader.next_frame(&mut pixels).map_err(|e| {
        CoreError::LossyOrUnsupportedVaultImage(format!("PNG pixel decode failed: {e}"))
    })?;
    pixels.truncate(output_info.buffer_size());

    let expected = expected_pixel_bytes(width, height, color_type)?;
    if pixels.len() != expected {
        return Err(CoreError::LossyOrUnsupportedVaultImage(format!(
            "unexpected vault PNG pixel buffer length: got {}, expected {expected}",
            pixels.len()
        )));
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

/// Encode a [`CoverImage`] to a lossless 8-bit RGB/RGBA PNG, injecting preserved safe chunks
/// (and `eXIf` only when `keep_exif` is `true`) between `IHDR` and the first `IDAT`.
pub fn encode_cover_png(img: &CoverImage, keep_exif: bool) -> CoreResult<Vec<u8>> {
    validate_dimensions(img.width, img.height)?;
    let expected = expected_pixel_bytes(img.width, img.height, img.color_type)?;
    if img.pixels.len() != expected {
        return Err(CoreError::ImageEncode(format!(
            "pixel buffer length mismatch: got {}, expected {expected}",
            img.pixels.len()
        )));
    }

    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, img.width, img.height);
        encoder.set_color(match img.color_type {
            CoverColorType::Rgb8 => png::ColorType::Rgb,
            CoverColorType::Rgba8 => png::ColorType::Rgba,
        });
        encoder.set_depth(png::BitDepth::Eight);

        let mut writer = encoder
            .write_header()
            .map_err(|e| CoreError::ImageEncode(format!("PNG header encode failed: {e}")))?;

        for (tag, data) in &img.chunks.safe_chunks {
            if is_safe_png_chunk(tag) {
                writer
                    .write_chunk(png::chunk::ChunkType(*tag), data)
                    .map_err(|e| {
                        CoreError::ImageEncode(format!("PNG ancillary chunk write failed: {e}"))
                    })?;
            }
        }

        if keep_exif {
            if let Some(exif) = &img.chunks.exif {
                writer
                    .write_chunk(png::chunk::ChunkType(*b"eXIf"), exif)
                    .map_err(|e| {
                        CoreError::ImageEncode(format!("PNG eXIf chunk write failed: {e}"))
                    })?;
            }
        }

        writer
            .write_image_data(&img.pixels)
            .map_err(|e| CoreError::ImageEncode(format!("PNG pixel encode failed: {e}")))?;
        writer
            .finish()
            .map_err(|e| CoreError::ImageEncode(format!("PNG finish failed: {e}")))?;
    }

    Ok(out)
}

/// Compute `BLAKE3(width_le || height_le || color_type_byte || pixels)`.
#[must_use]
pub fn canonical_pixel_hash(img: &CoverImage) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&img.width.to_le_bytes());
    hasher.update(&img.height.to_le_bytes());
    hasher.update(&[img.color_type.tag_byte()]);
    hasher.update(&img.pixels);
    *hasher.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn make_png(
        width: u32,
        height: u32,
        color: png::ColorType,
        pixels: &[u8],
        extra_chunks: &[([u8; 4], &[u8])],
        compression: png::Compression,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut out, width, height);
            enc.set_color(color);
            enc.set_depth(png::BitDepth::Eight);
            enc.set_compression(compression);
            let mut writer = enc.write_header().expect("write PNG header");
            for (tag, data) in extra_chunks {
                writer
                    .write_chunk(png::chunk::ChunkType(*tag), data)
                    .expect("write ancillary chunk");
            }
            writer.write_image_data(pixels).expect("write image data");
            writer.finish().expect("finish PNG");
        }
        out
    }

    fn list_png_chunk_types(bytes: &[u8]) -> Vec<[u8; 4]> {
        assert!(bytes.starts_with(&PNG_SIGNATURE));
        let mut pos = 8usize;
        let mut types = Vec::new();
        while pos + 12 <= bytes.len() {
            let len = u32::from_be_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
            let tag: [u8; 4] = bytes[pos + 4..pos + 8].try_into().unwrap();
            types.push(tag);
            pos += 12 + len;
            if &tag == b"IEND" {
                break;
            }
        }
        types
    }

    fn make_jpeg(width: u32, height: u32, rgb: &[u8]) -> Vec<u8> {
        let img = image::RgbImage::from_raw(width, height, rgb.to_vec()).expect("rgb image");
        let mut out = Cursor::new(Vec::new());
        DynamicImage::ImageRgb8(img)
            .write_to(&mut out, ImageFormat::Jpeg)
            .expect("encode jpeg");
        out.into_inner()
    }

    #[test]
    fn test_cover_hygiene_and_chunk_preservation() {
        let width = 8u32;
        let height = 8u32;
        let rgb: Vec<u8> = (0..(width * height * 3) as usize)
            .map(|i| (i % 251) as u8)
            .collect();
        let rgba: Vec<u8> = (0..(width * height) as usize)
            .flat_map(|i| {
                let a = if i % 5 == 0 { 0 } else { 200 };
                [
                    (i % 255) as u8,
                    ((i * 3) % 255) as u8,
                    ((i * 7) % 255) as u8,
                    a,
                ]
            })
            .collect();

        let gama = 45_455u32.to_be_bytes();
        let phys = [0, 0, 0x0b, 0x13, 0, 0, 0x0b, 0x13, 1];
        let sbit = [8u8, 8, 8];
        let exif = b"Exif\0\0MM\0*\0\0\0\x08";
        let text = b"Software\0pentimento-test";

        // 1. Synthetic RGB8 PNG with safe + unsafe + eXIf chunks
        let rgb_png = make_png(
            width,
            height,
            png::ColorType::Rgb,
            &rgb,
            &[
                (*b"gAMA", &gama),
                (*b"pHYs", &phys),
                (*b"sBIT", &sbit),
                (*b"tEXt", text),
                (*b"eXIf", exif),
            ],
            png::Compression::Fast,
        );

        let decoded_default =
            decode_cover(&rgb_png, CoverDecodeOptions::default()).expect("decode default rgb png");
        assert_eq!(decoded_default.color_type, CoverColorType::Rgb8);
        assert_eq!(decoded_default.pixels, rgb);
        assert!(decoded_default.chunks.exif.is_none());

        let reencoded_default =
            encode_cover_png(&decoded_default, false).expect("reencode default png");
        let chunk_tags = list_png_chunk_types(&reencoded_default);
        assert!(chunk_tags.contains(b"gAMA"));
        assert!(chunk_tags.contains(b"pHYs"));
        assert!(!chunk_tags.contains(b"sBIT"));
        assert!(!chunk_tags.contains(b"tEXt"));
        assert!(!chunk_tags.contains(b"eXIf"));
        // Verify preserved safe chunks appear between IHDR and IDAT
        let ihdr_idx = chunk_tags.iter().position(|t| t == b"IHDR").unwrap();
        let idat_idx = chunk_tags.iter().position(|t| t == b"IDAT").unwrap();
        let gama_idx = chunk_tags.iter().position(|t| t == b"gAMA").unwrap();
        let phys_idx = chunk_tags.iter().position(|t| t == b"pHYs").unwrap();
        assert!(ihdr_idx < gama_idx && gama_idx < idat_idx);
        assert!(ihdr_idx < phys_idx && phys_idx < idat_idx);

        // Verify keep_exif = true preserves eXIf and warns
        let decoded_exif = decode_cover(
            &rgb_png,
            CoverDecodeOptions {
                allow_detectable_cover: false,
                keep_exif: true,
            },
        )
        .expect("decode rgb png keep_exif");
        assert_eq!(decoded_exif.chunks.exif.as_deref(), Some(exif.as_slice()));
        assert!(!decoded_exif.warnings.is_empty());

        let reencoded_exif = encode_cover_png(&decoded_exif, true).expect("reencode with exif");
        let chunk_tags_exif = list_png_chunk_types(&reencoded_exif);
        assert!(chunk_tags_exif.contains(b"eXIf"));
        let reencoded_exif_off =
            encode_cover_png(&decoded_exif, false).expect("reencode suppressing exif");
        assert!(!list_png_chunk_types(&reencoded_exif_off).contains(b"eXIf"));

        // 2. Synthetic RGBA8 PNG stays RGBA8 with untouched alpha
        let rgba_png = make_png(
            width,
            height,
            png::ColorType::Rgba,
            &rgba,
            &[],
            png::Compression::Fast,
        );
        let decoded_rgba =
            decode_cover(&rgba_png, CoverDecodeOptions::default()).expect("decode rgba png");
        assert_eq!(decoded_rgba.color_type, CoverColorType::Rgba8);
        assert_eq!(decoded_rgba.pixels, rgba);

        // 3. RGB8 PNG with tRNS chunk rejected by default, mapped to RGBA8 under allow_detectable_cover
        let trns = [0u8, 10, 0, 20, 0, 30];
        let rgb_trns_png = make_png(
            width,
            height,
            png::ColorType::Rgb,
            &rgb,
            &[(*b"tRNS", &trns)],
            png::Compression::Fast,
        );
        let err = decode_cover(&rgb_trns_png, CoverDecodeOptions::default())
            .expect_err("rgb+tRNS must be rejected by default");
        assert!(matches!(err, CoreError::UnsupportedCoverFormat(_)));
        let vault_err =
            decode_vault_png(&rgb_trns_png).expect_err("decode_vault_png must reject rgb+tRNS");
        assert!(matches!(
            vault_err,
            CoreError::LossyOrUnsupportedVaultImage(_)
        ));

        let converted_trns = decode_cover(
            &rgb_trns_png,
            CoverDecodeOptions {
                allow_detectable_cover: true,
                keep_exif: false,
            },
        )
        .expect("rgb+tRNS allowed under opt-in");
        assert_eq!(converted_trns.color_type, CoverColorType::Rgba8);
        assert_eq!(converted_trns.pixels.len(), (width * height * 4) as usize);
        let reencoded_trns = encode_cover_png(&converted_trns, false).expect("encode converted");
        assert!(!list_png_chunk_types(&reencoded_trns).contains(b"tRNS"));

        // 4. JPEG rejected by default, accepted with explicit JPEG-compatibility warning under opt-in
        let jpeg_bytes = make_jpeg(width, height, &rgb);
        let jpeg_err = decode_cover(&jpeg_bytes, CoverDecodeOptions::default())
            .expect_err("jpeg must be rejected by default");
        assert!(matches!(jpeg_err, CoreError::UnsupportedCoverFormat(_)));

        let jpeg_opt_in = decode_cover(
            &jpeg_bytes,
            CoverDecodeOptions {
                allow_detectable_cover: true,
                keep_exif: false,
            },
        )
        .expect("jpeg accepted with allow_detectable_cover");
        assert_eq!(jpeg_opt_in.color_type, CoverColorType::Rgb8);
        assert!(
            jpeg_opt_in
                .warnings
                .iter()
                .any(|w| w.to_ascii_lowercase().contains("jpeg-compatibility")),
            "expected JPEG-compatibility warning, got {:?}",
            jpeg_opt_in.warnings
        );

        // 5. decode_vault_png rejects JPEG immediately
        let vault_jpeg_err =
            decode_vault_png(&jpeg_bytes).expect_err("decode_vault_png must reject JPEG");
        assert!(matches!(
            vault_jpeg_err,
            CoreError::LossyOrUnsupportedVaultImage(_)
        ));
    }

    #[test]
    fn test_canonical_pixel_hash_ignores_png_recompression() {
        let width = 16u32;
        let height = 12u32;
        let rgb: Vec<u8> = (0..(width * height * 3) as usize)
            .map(|i| ((i * 17 + 3) % 256) as u8)
            .collect();

        let fast_png = make_png(
            width,
            height,
            png::ColorType::Rgb,
            &rgb,
            &[],
            png::Compression::Fast,
        );
        let best_png = make_png(
            width,
            height,
            png::ColorType::Rgb,
            &rgb,
            &[],
            png::Compression::High,
        );

        let img_fast = decode_vault_png(&fast_png).expect("decode fast png");
        let img_best = decode_vault_png(&best_png).expect("decode best png");
        assert_eq!(
            canonical_pixel_hash(&img_fast),
            canonical_pixel_hash(&img_best)
        );

        let mut mutated = img_fast.clone();
        mutated.pixels[0] ^= 1;
        assert_ne!(
            canonical_pixel_hash(&img_fast),
            canonical_pixel_hash(&mutated)
        );
    }

    #[test]
    fn test_webp_lossless_accepted_and_animated_rejected() {
        let width = 8u32;
        let height = 8u32;
        let rgb: Vec<u8> = (0..(width * height * 3) as usize)
            .map(|i| (i % 256) as u8)
            .collect();

        // Static lossless WebP (VP8L) must be accepted by default
        let mut webp_buf = Vec::new();
        image_webp::WebPEncoder::new(&mut webp_buf)
            .encode(&rgb, width, height, image_webp::ColorType::Rgb8)
            .expect("encode lossless webp");
        let decoded = decode_cover(&webp_buf, CoverDecodeOptions::default())
            .expect("lossless static webp accepted by default");
        assert_eq!(decoded.color_type, CoverColorType::Rgb8);
        assert_eq!(decoded.pixels, rgb);
        assert!(decoded.warnings.is_empty());

        // Animated PNG (APNG) must be rejected even with allow_detectable_cover = true
        let mut apng_buf = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut apng_buf, width, height);
            enc.set_color(png::ColorType::Rgb);
            enc.set_depth(png::BitDepth::Eight);
            enc.set_animated(2, 0).expect("set animated");
            let mut w = enc.write_header().expect("write apng header");
            w.write_image_data(&rgb).expect("frame 1");
            w.write_image_data(&rgb).expect("frame 2");
            w.finish().expect("finish apng");
        }
        let apng_err = decode_cover(
            &apng_buf,
            CoverDecodeOptions {
                allow_detectable_cover: true,
                keep_exif: false,
            },
        )
        .expect_err("APNG must be rejected even under opt-in");
        assert!(matches!(apng_err, CoreError::UnsupportedCoverFormat(_)));
        let vault_apng_err =
            decode_vault_png(&apng_buf).expect_err("decode_vault_png must reject APNG");
        assert!(matches!(
            vault_apng_err,
            CoreError::LossyOrUnsupportedVaultImage(_)
        ));
    }

    #[test]
    fn test_opt_in_png_grayscale_and_gif_mappings() {
        let width = 4u32;
        let height = 4u32;
        let gray: Vec<u8> = (0..(width * height) as usize)
            .map(|i| (i * 15) as u8)
            .collect();
        let gray_png = make_png(
            width,
            height,
            png::ColorType::Grayscale,
            &gray,
            &[],
            png::Compression::Fast,
        );
        assert!(matches!(
            decode_cover(&gray_png, CoverDecodeOptions::default()),
            Err(CoreError::UnsupportedCoverFormat(_))
        ));
        let conv_gray = decode_cover(
            &gray_png,
            CoverDecodeOptions {
                allow_detectable_cover: true,
                keep_exif: false,
            },
        )
        .expect("grayscale opt-in");
        assert_eq!(conv_gray.color_type, CoverColorType::Rgb8);
        assert_eq!(conv_gray.pixels.len(), (width * height * 3) as usize);

        // Grayscale+alpha -> Rgba8 under opt-in
        let gray_alpha: Vec<u8> = gray.iter().flat_map(|&g| [g, 128]).collect();
        let ga_png = make_png(
            width,
            height,
            png::ColorType::GrayscaleAlpha,
            &gray_alpha,
            &[],
            png::Compression::Fast,
        );
        let conv_ga = decode_cover(
            &ga_png,
            CoverDecodeOptions {
                allow_detectable_cover: true,
                keep_exif: false,
            },
        )
        .expect("grayscale+alpha opt-in");
        assert_eq!(conv_ga.color_type, CoverColorType::Rgba8);

        // Static opaque GIF -> Rgb8 under opt-in; animated GIF -> rejected even under opt-in
        let mut opaque_gif = Vec::new();
        {
            let mut enc = image::codecs::gif::GifEncoder::new(&mut opaque_gif);
            let frame_img = image::RgbaImage::from_fn(width, height, |x, y| {
                image::Rgba([(x * 40) as u8, (y * 40) as u8, 100, 255])
            });
            enc.encode_frame(image::Frame::new(frame_img))
                .expect("encode opaque gif frame");
        }
        assert!(matches!(
            decode_cover(&opaque_gif, CoverDecodeOptions::default()),
            Err(CoreError::UnsupportedCoverFormat(_))
        ));
        let conv_gif = decode_cover(
            &opaque_gif,
            CoverDecodeOptions {
                allow_detectable_cover: true,
                keep_exif: false,
            },
        )
        .expect("opaque static gif opt-in");
        assert_eq!(conv_gif.color_type, CoverColorType::Rgb8);

        // Animated GIF rejected even under opt-in
        let mut anim_gif = Vec::new();
        {
            let mut enc = image::codecs::gif::GifEncoder::new(&mut anim_gif);
            let f1 = image::RgbaImage::from_pixel(width, height, image::Rgba([10, 20, 30, 255]));
            let f2 = image::RgbaImage::from_pixel(width, height, image::Rgba([40, 50, 60, 255]));
            enc.encode_frame(image::Frame::new(f1)).expect("frame 1");
            enc.encode_frame(image::Frame::new(f2)).expect("frame 2");
        }
        assert!(matches!(
            decode_cover(
                &anim_gif,
                CoverDecodeOptions {
                    allow_detectable_cover: true,
                    keep_exif: false,
                }
            ),
            Err(CoreError::UnsupportedCoverFormat(_))
        ));

        // Transparent static GIF -> Rgba8 under opt-in
        let mut trans_gif = Vec::new();
        {
            let mut enc = image::codecs::gif::GifEncoder::new(&mut trans_gif);
            let frame_img = image::RgbaImage::from_fn(width, height, |x, y| {
                if x == 0 && y == 0 {
                    image::Rgba([0, 0, 0, 0])
                } else {
                    image::Rgba([50, 100, 150, 255])
                }
            });
            enc.encode_frame(image::Frame::new(frame_img))
                .expect("encode transparent gif frame");
        }
        let conv_trans_gif = decode_cover(
            &trans_gif,
            CoverDecodeOptions {
                allow_detectable_cover: true,
                keep_exif: false,
            },
        )
        .expect("transparent static gif opt-in");
        assert_eq!(conv_trans_gif.color_type, CoverColorType::Rgba8);

        // 16-bit RGB PNG rejected by default, mapped to Rgb8 under opt-in
        let rgb16: Vec<u8> = (0..(width * height * 6) as usize)
            .map(|i| (i % 256) as u8)
            .collect();
        let mut png16 = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut png16, width, height);
            enc.set_color(png::ColorType::Rgb);
            enc.set_depth(png::BitDepth::Sixteen);
            let mut w = enc.write_header().expect("write 16-bit header");
            w.write_image_data(&rgb16).expect("write 16-bit pixels");
            w.finish().expect("finish 16-bit png");
        }
        assert!(matches!(
            decode_cover(&png16, CoverDecodeOptions::default()),
            Err(CoreError::UnsupportedCoverFormat(_))
        ));
        assert!(matches!(
            decode_vault_png(&png16),
            Err(CoreError::LossyOrUnsupportedVaultImage(_))
        ));
        let conv_16 = decode_cover(
            &png16,
            CoverDecodeOptions {
                allow_detectable_cover: true,
                keep_exif: false,
            },
        )
        .expect("16-bit rgb png opt-in");
        assert_eq!(conv_16.color_type, CoverColorType::Rgb8);

        // Lossy WebP (1x1 VP8 bitstream) rejected by default, accepted with JPEG-compatibility warning under opt-in
        #[rustfmt::skip]
        let lossy_webp: &[u8] = &[
            0x52, 0x49, 0x46, 0x46, 0x24, 0x00, 0x00, 0x00, // RIFF + size 36
            0x57, 0x45, 0x42, 0x50,                         // WEBP
            0x56, 0x50, 0x38, 0x20, 0x18, 0x00, 0x00, 0x00, // VP8  + size 24
            0x30, 0x01, 0x00, 0x9d, 0x01, 0x2a,             // VP8 keyframe + magic
            0x01, 0x00, 0x01, 0x00,                         // 1x1
            0x02, 0x00, 0x34, 0x25, 0xa4, 0x00, 0x03, 0x70,
            0x00, 0xfe, 0xfb, 0x94, 0x00, 0x00,
        ];
        let webp_lossy_err = decode_cover(lossy_webp, CoverDecodeOptions::default())
            .expect_err("lossy WebP must be rejected by default");
        assert!(matches!(
            webp_lossy_err,
            CoreError::UnsupportedCoverFormat(_)
        ));
        let webp_lossy_opt_in = decode_cover(
            lossy_webp,
            CoverDecodeOptions {
                allow_detectable_cover: true,
                keep_exif: false,
            },
        )
        .expect("lossy WebP accepted under opt-in");
        assert_eq!(webp_lossy_opt_in.color_type, CoverColorType::Rgb8);
        assert!(
            webp_lossy_opt_in
                .warnings
                .iter()
                .any(|w| w.to_ascii_lowercase().contains("jpeg-compatibility")),
            "expected JPEG-compatibility warning for lossy WebP, got {:?}",
            webp_lossy_opt_in.warnings
        );
    }

    #[test]
    fn test_max_pixels_rejected_before_allocation() {
        // Construct a minimal valid-header PNG claiming 10000x10000 pixels (> MAX_PIXELS)
        // with no pixel data allocated.
        let mut crafted = Vec::new();
        crafted.extend_from_slice(&PNG_SIGNATURE);
        let mut ihdr = Vec::with_capacity(13);
        ihdr.extend_from_slice(&10_000u32.to_be_bytes());
        ihdr.extend_from_slice(&10_000u32.to_be_bytes());
        ihdr.push(8); // bit depth
        ihdr.push(2); // color type RGB
        ihdr.push(0); // compression
        ihdr.push(0); // filter
        ihdr.push(0); // interlace
        let mut tmp = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut tmp, 1, 1);
            enc.set_color(png::ColorType::Rgb);
            enc.set_depth(png::BitDepth::Eight);
            let mut w = enc.write_header().unwrap();
            w.write_chunk(png::chunk::ChunkType(*b"IHDR"), &ihdr)
                .unwrap();
        }
        let ihdr_chunk = &tmp[8 + 25..];
        crafted.extend_from_slice(ihdr_chunk);
        crafted.extend_from_slice(&0u32.to_be_bytes());
        crafted.extend_from_slice(b"IDAT");
        crafted.extend_from_slice(&0x35af_061eu32.to_be_bytes());

        let err = decode_cover(&crafted, CoverDecodeOptions::default())
            .expect_err("oversized PNG must be rejected before allocation");
        assert_eq!(
            err,
            CoreError::ImageTooLarge {
                width: 10_000,
                height: 10_000,
                max_pixels: MAX_PIXELS,
            }
        );

        let vault_err = decode_vault_png(&crafted)
            .expect_err("oversized vault PNG must be rejected before allocation");
        assert_eq!(
            vault_err,
            CoreError::ImageTooLarge {
                width: 10_000,
                height: 10_000,
                max_pixels: MAX_PIXELS,
            }
        );
    }

    #[test]
    fn test_grayscale_conversion_strips_iccp_and_corrupted_gif_trailing_maps_to_image_decode() {
        // 1. Grayscale PNG with an iCCP chunk + pHYs chunk: opt-in conversion to RGB8 must strip
        //    the grayscale iCCP chunk while keeping pHYs.
        let phys_data: [u8; 9] = [0, 0, 0x0b, 0x13, 0, 0, 0x0b, 0x13, 1];
        let fake_iccp: &[u8] = b"GrayProfile\0\0\x78\x9c\x03\x00\x00\x00\x00\x01";
        let gray_png = make_png(
            4,
            4,
            png::ColorType::Grayscale,
            &[128u8; 16],
            &[(*b"iCCP", fake_iccp), (*b"pHYs", &phys_data)],
            png::Compression::Fast,
        );
        let decoded = decode_cover(
            &gray_png,
            CoverDecodeOptions {
                allow_detectable_cover: true,
                keep_exif: false,
            },
        )
        .expect("grayscale PNG opt-in conversion should succeed");
        assert_eq!(decoded.color_type, CoverColorType::Rgb8);
        assert!(
            !decoded
                .chunks
                .safe_chunks
                .iter()
                .any(|(tag, _)| tag == b"iCCP"),
            "grayscale->RGB conversion must strip incompatible iCCP chunk"
        );
        assert!(
            decoded
                .chunks
                .safe_chunks
                .iter()
                .any(|(tag, _)| tag == b"pHYs"),
            "non-color-space safe chunk pHYs should remain preserved"
        );

        // 2. Static 1x1 GIF with corrupted trailing frame bytes after frame 1 must return
        //    ImageDecode rather than UnsupportedCoverFormat ("animated GIF").
        #[rustfmt::skip]
        let mut gif_with_corrupt_trailer: Vec<u8> = vec![
            b'G', b'I', b'F', b'8', b'9', b'a',
            0x01, 0x00, 0x01, 0x00, // 1x1
            0x80, 0x00, 0x00,       // GCT flag, 2 colors
            0x00, 0x00, 0x00,       // color 0
            0xFF, 0xFF, 0xFF,       // color 1
            0x2C,                   // Image Descriptor (frame 1)
            0x00, 0x00, 0x00, 0x00, // left, top
            0x01, 0x00, 0x01, 0x00, // width, height
            0x00,                   // no LCT
            0x02,                   // LZW min code size
            0x02, 0x4C, 0x01,       // sub-block
            0x00,                   // block terminator
        ];
        // Truncated/corrupted second image descriptor instead of GIF trailer 0x3B.
        gif_with_corrupt_trailer.extend_from_slice(&[0x2C, 0x00, 0x00]);

        let err = decode_cover(
            &gif_with_corrupt_trailer,
            CoverDecodeOptions {
                allow_detectable_cover: true,
                keep_exif: false,
            },
        )
        .expect_err("corrupted trailing GIF frame must fail");
        assert!(
            matches!(err, CoreError::ImageDecode(_)),
            "expected CoreError::ImageDecode for corrupted trailing GIF frame, got {err:?}"
        );
    }

    #[test]
    fn test_inspect_cover_dimensions_formats_and_errors() {
        // 1. PNG (11x7)
        let png_bytes = make_png(
            11,
            7,
            png::ColorType::Rgb,
            &vec![120u8; 11 * 7 * 3],
            &[],
            png::Compression::Fast,
        );
        assert_eq!(
            inspect_cover_dimensions(&png_bytes).expect("inspect PNG"),
            (11, 7)
        );

        // 2. WebP lossless (13x9)
        let mut webp_bytes = Vec::new();
        image_webp::WebPEncoder::new(&mut webp_bytes)
            .encode(&vec![90u8; 13 * 9 * 3], 13, 9, image_webp::ColorType::Rgb8)
            .expect("encode lossless webp");
        assert_eq!(
            inspect_cover_dimensions(&webp_bytes).expect("inspect WebP"),
            (13, 9)
        );

        // 3. JPEG (15x10)
        let jpeg_bytes = make_jpeg(15, 10, &vec![200u8; 15 * 10 * 3]);
        assert_eq!(
            inspect_cover_dimensions(&jpeg_bytes).expect("inspect JPEG"),
            (15, 10)
        );

        // 4. GIF (9x6)
        let mut gif_bytes = Vec::new();
        {
            let mut enc = image::codecs::gif::GifEncoder::new(&mut gif_bytes);
            let frame_img = image::RgbaImage::from_pixel(9, 6, image::Rgba([40, 80, 120, 255]));
            enc.encode_frame(image::Frame::new(frame_img))
                .expect("encode gif");
        }
        assert_eq!(
            inspect_cover_dimensions(&gif_bytes).expect("inspect GIF"),
            (9, 6)
        );

        // 5. Empty and garbage bytes rejected
        assert!(matches!(
            inspect_cover_dimensions(&[]),
            Err(CoreError::ImageDecode(_))
        ));
        assert!(matches!(
            inspect_cover_dimensions(b"not-a-valid-image-header"),
            Err(CoreError::ImageDecode(_))
        ));

        // Helper to craft header-only PNG (IHDR + empty IDAT) without allocating pixels
        let craft_png_header = |w: u32, h: u32| -> Vec<u8> {
            let mut crafted = Vec::new();
            crafted.extend_from_slice(&PNG_SIGNATURE);
            let mut ihdr = Vec::with_capacity(13);
            ihdr.extend_from_slice(&w.to_be_bytes());
            ihdr.extend_from_slice(&h.to_be_bytes());
            ihdr.push(8); // bit depth
            ihdr.push(2); // color type RGB
            ihdr.push(0); // compression
            ihdr.push(0); // filter
            ihdr.push(0); // interlace
            let mut tmp = Vec::new();
            {
                let mut enc = png::Encoder::new(&mut tmp, 1, 1);
                enc.set_color(png::ColorType::Rgb);
                enc.set_depth(png::BitDepth::Eight);
                let mut writer = enc.write_header().unwrap();
                writer
                    .write_chunk(png::chunk::ChunkType(*b"IHDR"), &ihdr)
                    .unwrap();
            }
            crafted.extend_from_slice(&tmp[8 + 25..]);
            crafted.extend_from_slice(&0u32.to_be_bytes());
            crafted.extend_from_slice(b"IDAT");
            crafted.extend_from_slice(&0x35af_061eu32.to_be_bytes());
            crafted
        };

        // 6. Zero IHDR dimensions rejected
        let zero_png = craft_png_header(0, 8);
        assert!(matches!(
            inspect_cover_dimensions(&zero_png),
            Err(CoreError::ImageDecode(_))
        ));

        // 7. Oversized IHDR dimensions rejected without full pixel allocation
        let oversized_png = craft_png_header(10_000, 10_000);
        assert_eq!(
            inspect_cover_dimensions(&oversized_png),
            Err(CoreError::ImageTooLarge {
                width: 10_000,
                height: 10_000,
                max_pixels: MAX_PIXELS,
            })
        );
    }

    fn build_webp_riff(chunks: &[([u8; 4], &[u8])]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(b"WEBP");
        for (fourcc, data) in chunks {
            body.extend_from_slice(fourcc);
            body.extend_from_slice(&(data.len() as u32).to_le_bytes());
            body.extend_from_slice(data);
            if data.len() % 2 == 1 {
                body.push(0);
            }
        }
        let mut out = Vec::with_capacity(8 + body.len());
        out.extend_from_slice(b"RIFF");
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&body);
        out
    }

    fn make_png_chunk(tag: [u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + data.len());
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(&tag);
        out.extend_from_slice(data);
        let mut crc = flate2::Crc::new();
        crc.update(&tag);
        crc.update(data);
        out.extend_from_slice(&crc.sum().to_be_bytes());
        out
    }

    #[test]
    fn test_lossless_container_detection_png_webp_vp8x_and_jpeg() {
        let width = 8u32;
        let height = 8u32;
        let rgb: Vec<u8> = (0..(width * height * 3) as usize)
            .map(|i| (i % 251) as u8)
            .collect();

        // 1. PNG -> true
        let png_bytes = make_png(
            width,
            height,
            png::ColorType::Rgb,
            &rgb,
            &[],
            png::Compression::Fast,
        );
        assert!(is_png_bytes(&png_bytes));
        assert!(is_lossless_image_container(&png_bytes));

        // 2. Plain VP8L WebP -> true
        let mut vp8l_webp = Vec::new();
        image_webp::WebPEncoder::new(&mut vp8l_webp)
            .encode(&rgb, width, height, image_webp::ColorType::Rgb8)
            .expect("encode lossless webp");
        assert!(!is_png_bytes(&vp8l_webp));
        assert!(is_lossless_image_container(&vp8l_webp));

        // 3. VP8X + ICCP + VP8L + EXIF WebP -> true
        assert_eq!(&vp8l_webp[12..16], b"VP8L");
        let vp8l_len = u32::from_le_bytes(vp8l_webp[16..20].try_into().unwrap()) as usize;
        let vp8l_payload = &vp8l_webp[20..20 + vp8l_len];
        let mut vp8x_payload = [0u8; 10];
        // Flags: ICCP (bit 5 = 0x20) | EXIF (bit 3 = 0x08)
        vp8x_payload[0] = 0x28;
        let w_m1 = width - 1;
        let h_m1 = height - 1;
        vp8x_payload[4..7].copy_from_slice(&w_m1.to_le_bytes()[..3]);
        vp8x_payload[7..10].copy_from_slice(&h_m1.to_le_bytes()[..3]);
        let vp8x_lossless = build_webp_riff(&[
            (*b"VP8X", &vp8x_payload),
            (*b"ICCP", b"fake-icc-profile"),
            (*b"VP8L", vp8l_payload),
            (*b"EXIF", b"Exif\0\0MM\0*"),
        ]);
        assert!(!is_png_bytes(&vp8x_lossless));
        assert!(is_lossless_image_container(&vp8x_lossless));

        // 4. Lossy VP8 WebP -> false
        #[rustfmt::skip]
        let lossy_webp: &[u8] = &[
            0x52, 0x49, 0x46, 0x46, 0x24, 0x00, 0x00, 0x00,
            0x57, 0x45, 0x42, 0x50,
            0x56, 0x50, 0x38, 0x20, 0x18, 0x00, 0x00, 0x00,
            0x30, 0x01, 0x00, 0x9d, 0x01, 0x2a,
            0x01, 0x00, 0x01, 0x00,
            0x02, 0x00, 0x34, 0x25, 0xa4, 0x00, 0x03, 0x70,
            0x00, 0xfe, 0xfb, 0x94, 0x00, 0x00,
        ];
        assert!(!is_lossless_image_container(lossy_webp));

        // 5. Animated WebP (VP8X animation flag + ANIM + ANMF wrapping VP8L) -> false
        let mut anim_vp8x = [0u8; 10];
        anim_vp8x[0] = 0x02; // Animation bit (bit 1)
        anim_vp8x[4..7].copy_from_slice(&w_m1.to_le_bytes()[..3]);
        anim_vp8x[7..10].copy_from_slice(&h_m1.to_le_bytes()[..3]);
        let anim_chunk = [0u8; 6]; // bgra(4) + loop_count(2)
        let mut anmf_payload = Vec::new();
        anmf_payload.extend_from_slice(&[0u8; 6]); // x=0, y=0
        anmf_payload.extend_from_slice(&w_m1.to_le_bytes()[..3]);
        anmf_payload.extend_from_slice(&h_m1.to_le_bytes()[..3]);
        anmf_payload.extend_from_slice(&[100, 0, 0]); // duration=100ms
        anmf_payload.push(0); // flags
        anmf_payload.extend_from_slice(b"VP8L");
        anmf_payload.extend_from_slice(&(vp8l_payload.len() as u32).to_le_bytes());
        anmf_payload.extend_from_slice(vp8l_payload);
        if vp8l_payload.len() % 2 == 1 {
            anmf_payload.push(0);
        }
        let animated_webp = build_webp_riff(&[
            (*b"VP8X", &anim_vp8x),
            (*b"ANIM", &anim_chunk),
            (*b"ANMF", &anmf_payload),
        ]);
        assert!(!is_lossless_image_container(&animated_webp));

        // 6. JPEG and garbage -> false
        let jpeg_bytes = make_jpeg(width, height, &rgb);
        assert!(!is_png_bytes(&jpeg_bytes));
        assert!(!is_lossless_image_container(&jpeg_bytes));
        assert!(!is_lossless_image_container(&[]));
        assert!(!is_lossless_image_container(b"not-an-image"));
    }

    #[test]
    fn test_inspect_png_rendering_chunks_ihdr_safe_and_unbound() {
        let width = 4u32;
        let height = 4u32;
        let rgb = vec![100u8; (width * height * 3) as usize];
        let rgba = vec![150u8; (width * height * 4) as usize];
        let gama = 45_455u32.to_be_bytes();
        let phys = [0u8, 0, 0x0b, 0x13, 0, 0, 0x0b, 0x13, 1];
        let srgb = [0u8];

        // 1. Clean 8-bit RGB with safe chunks + inert tEXt/tIME -> no unbound rendering chunk
        let text = b"Software\0pentimento";
        let time = [0x07, 0xEA, 12, 7, 12, 0, 0];
        let rgb_png = make_png(
            width,
            height,
            png::ColorType::Rgb,
            &rgb,
            &[
                (*b"gAMA", &gama),
                (*b"sRGB", &srgb),
                (*b"pHYs", &phys),
                (*b"tEXt", text),
                (*b"tIME", &time),
            ],
            png::Compression::Fast,
        );
        let inspected_rgb = inspect_png_rendering_chunks(&rgb_png).expect("inspect 8-bit RGB");
        assert_eq!(inspected_rgb.ihdr_bit_depth, 8);
        assert_eq!(inspected_rgb.ihdr_color_type, 2);
        assert!(!inspected_rgb.has_plte);
        assert!(!inspected_rgb.has_trns);
        assert!(!inspected_rgb.has_unbound_rendering_chunk);
        assert_eq!(
            inspected_rgb.safe_chunks,
            vec![
                (*b"gAMA", gama.to_vec()),
                (*b"sRGB", srgb.to_vec()),
                (*b"pHYs", phys.to_vec()),
            ]
        );

        // Verify filter_safe_png_chunks matches SAFE_PNG_CHUNKS exactly.
        let filtered = filter_safe_png_chunks(&[
            (*b"gAMA", gama.to_vec()),
            (*b"eXIf", b"exif".to_vec()),
            (*b"tEXt", text.to_vec()),
            (*b"pHYs", phys.to_vec()),
        ]);
        assert_eq!(
            filtered,
            vec![(*b"gAMA", gama.to_vec()), (*b"pHYs", phys.to_vec())]
        );

        // 2. Clean 8-bit RGBA PNG
        let rgba_png = make_png(
            width,
            height,
            png::ColorType::Rgba,
            &rgba,
            &[],
            png::Compression::Fast,
        );
        let inspected_rgba = inspect_png_rendering_chunks(&rgba_png).expect("inspect 8-bit RGBA");
        assert_eq!(inspected_rgba.ihdr_bit_depth, 8);
        assert_eq!(inspected_rgba.ihdr_color_type, 6);
        assert!(!inspected_rgba.has_plte);
        assert!(!inspected_rgba.has_trns);
        assert!(!inspected_rgba.has_unbound_rendering_chunk);

        // 3. 16-bit PNG records ihdr_bit_depth == 16
        let rgb16 = vec![0u8; (width * height * 6) as usize];
        let mut png16 = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut png16, width, height);
            enc.set_color(png::ColorType::Rgb);
            enc.set_depth(png::BitDepth::Sixteen);
            let mut w = enc.write_header().expect("16-bit header");
            w.write_image_data(&rgb16).expect("16-bit data");
            w.finish().expect("16-bit finish");
        }
        let inspected_16 = inspect_png_rendering_chunks(&png16).expect("inspect 16-bit PNG");
        assert_eq!(inspected_16.ihdr_bit_depth, 16);
        assert_eq!(inspected_16.ihdr_color_type, 2);

        // 4. Palette PNG sets has_plte == true
        let mut pal_png = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut pal_png, width, height);
            enc.set_color(png::ColorType::Indexed);
            enc.set_depth(png::BitDepth::Eight);
            enc.set_palette(vec![0, 0, 0, 255, 255, 255]);
            let mut w = enc.write_header().expect("palette header");
            w.write_image_data(&vec![0u8; (width * height) as usize])
                .expect("palette data");
            w.finish().expect("palette finish");
        }
        let inspected_pal = inspect_png_rendering_chunks(&pal_png).expect("inspect palette PNG");
        assert_eq!(inspected_pal.ihdr_color_type, 3);
        assert!(inspected_pal.has_plte);

        // 5. tRNS chunk sets has_trns == true
        let trns_png = make_png(
            width,
            height,
            png::ColorType::Rgb,
            &rgb,
            &[(*b"tRNS", &[0, 10, 0, 20, 0, 30])],
            png::Compression::Fast,
        );
        let inspected_trns = inspect_png_rendering_chunks(&trns_png).expect("inspect tRNS PNG");
        assert!(inspected_trns.has_trns);

        // 6. Injecting eXIf, cICP, mDCv, cLLI, cLLi, sBIT, bKGD, or unknown ancillary before IDAT
        //    sets has_unbound_rendering_chunk == true.
        for (tag, payload) in [
            (*b"eXIf", b"Exif\0\0MM\0*".as_slice()),
            (*b"cICP", &[1, 1, 0, 1]),
            (*b"mDCv", &[0u8; 24]),
            (*b"cLLI", &[0u8; 8]),
            (*b"cLLi", &[0u8; 8]),
            (*b"sBIT", &[8, 8, 8]),
            (*b"bKGD", &[0, 0, 0, 0, 0, 0]),
            (*b"fOOx", b"unknown-ancillary"),
        ] {
            let png_with_chunk = make_png(
                width,
                height,
                png::ColorType::Rgb,
                &rgb,
                &[(tag, payload)],
                png::Compression::Fast,
            );
            let info = inspect_png_rendering_chunks(&png_with_chunk)
                .unwrap_or_else(|e| panic!("inspect {:?} failed: {e}", core::str::from_utf8(&tag)));
            assert!(
                info.has_unbound_rendering_chunk,
                "expected has_unbound_rendering_chunk == true for {:?}",
                core::str::from_utf8(&tag)
            );
        }

        // 7. eXIf placed AFTER IDAT (valid in PNG 1.5+) still sets has_unbound_rendering_chunk == true.
        let iend_offset = rgba_png.len() - 12;
        let mut post_idat_exif = Vec::new();
        post_idat_exif.extend_from_slice(&rgba_png[..iend_offset]);
        post_idat_exif.extend_from_slice(&make_png_chunk(*b"eXIf", b"Exif\0\0MM\0*"));
        post_idat_exif.extend_from_slice(&rgba_png[iend_offset..]);
        let info_post_exif =
            inspect_png_rendering_chunks(&post_idat_exif).expect("inspect post-IDAT eXIf");
        assert!(info_post_exif.has_unbound_rendering_chunk);

        // 8. Corrupted CRC-32 and truncated PNG fail cleanly with CoreError::ImageDecode.
        let mut bad_crc = rgb_png.clone();
        let last = bad_crc.len() - 1;
        bad_crc[last] ^= 0xFF;
        assert!(matches!(
            inspect_png_rendering_chunks(&bad_crc),
            Err(CoreError::ImageDecode(_))
        ));
        assert!(matches!(
            inspect_png_rendering_chunks(&rgb_png[..20]),
            Err(CoreError::ImageDecode(_))
        ));
        assert!(matches!(
            inspect_png_rendering_chunks(b"not-a-png"),
            Err(CoreError::ImageDecode(_))
        ));
    }
}
