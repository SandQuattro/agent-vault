//! Cross-architecture deterministic `u32` pixel scatter, ±1 LSB matching,
//! bounded-memory eligible-pixel indexing, and raw sandbox steganography APIs.

use core::fmt;
use std::collections::HashMap;

use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::stego::image_io::{validate_cover_image, CoverColorType, CoverImage};
use crate::{CoreError, CoreResult};

/// Bootstrap size in bytes (`salt (16) || nonce (24)`).
pub const BOOTSTRAP_BYTES: usize = 40;

/// Number of eligible pixels consumed by the 40-byte bootstrap (`ceil(320 / 3) = 107`).
pub const BOOTSTRAP_PIXELS: usize = 107;

/// Minimum eligible pixels required for a valid v1 vault container (zero-byte Stage B body).
pub const MIN_ELIGIBLE_PIXELS: u64 = 235;

/// Domain-separation context for deriving the 32-byte bootstrap scatter seed.
const CTX_BOOTSTRAP_POS: &str = "pentimento.v1.bootstrap-pos";

/// Domain-separation context for deriving Feistel SipHash-2-4 round keys.
const CTX_FEISTEL_KEYS: &[u8] = b"pentimento.v2.feistel.siphash-keys";

/// Fixed Stage A (32 B) + Stage B Poly1305 tag (16 B) overhead in bytes.
const FIXED_KEYED_OVERHEAD_BYTES: u64 = 48;

/// Block size in pixels for the bounded-memory transparent-pixel prefix index.
const INDEX_BLOCK_PIXELS: usize = 256;

/// Number of `u64` bitset words per 256-pixel block.
const INDEX_BLOCK_WORDS: usize = INDEX_BLOCK_PIXELS / 64;

/// Compute exact usable Stage B body bytes (before the 16-byte Poly1305 tag) for `eligible_pixels`.
///
/// Enforces `eligible_pixels >= MIN_ELIGIBLE_PIXELS (235)` before subtracting so `u64` never
/// underflows.
pub fn usable_body_bytes(eligible_pixels: u64) -> CoreResult<u64> {
    if eligible_pixels < MIN_ELIGIBLE_PIXELS {
        return Err(CoreError::InsufficientCapacity(format!(
            "cover image has {eligible_pixels} eligible pixels; minimum required is {MIN_ELIGIBLE_PIXELS}"
        )));
    }
    let remaining = eligible_pixels - (BOOTSTRAP_PIXELS as u64);
    let keyed_bits = remaining.checked_mul(3).ok_or_else(|| {
        CoreError::InsufficientCapacity("eligible pixel count arithmetic overflow".into())
    })?;
    Ok(keyed_bits / 8 - FIXED_KEYED_OVERHEAD_BYTES)
}

/// Compute the canonical v1 fill-rate metric `used_keyed_slots / total_keyed_slots`.
#[must_use]
pub fn compute_fill_rate(eligible_pixels: u64, body_len: u32) -> f64 {
    if eligible_pixels <= BOOTSTRAP_PIXELS as u64 {
        return f64::INFINITY;
    }
    let used_keyed_slots = (32u64 + u64::from(body_len) + 16u64) * 8;
    let total_keyed_slots = 3u64 * (eligible_pixels - BOOTSTRAP_PIXELS as u64);
    used_keyed_slots as f64 / total_keyed_slots as f64
}

/// Deterministic RFC 8439 ChaCha20 word stream (32-byte key, 12-byte zero nonce, initial counter 0).
///
/// Produces sequential little-endian `u32` words identically across 32-bit `wasm32` and 64-bit
/// native architectures. Zeroized on drop and redacted in [`fmt::Debug`].
pub struct ChaCha20WordStream {
    cipher: ChaCha20,
    buf: [u8; 64],
    pos: usize,
}

impl ChaCha20WordStream {
    /// Initialize a new RFC 8439 ChaCha20 word stream from a 32-byte seed.
    #[must_use]
    pub fn new(seed: &[u8; 32]) -> Self {
        let nonce = [0u8; 12];
        let cipher = ChaCha20::new(seed.into(), (&nonce).into());
        Self {
            cipher,
            buf: [0u8; 64],
            pos: 64,
        }
    }

    /// Read the next sequential little-endian `u32` word from the keystream.
    #[must_use]
    pub fn next_u32(&mut self) -> u32 {
        if self.pos >= self.buf.len() {
            self.buf.fill(0);
            self.cipher.apply_keystream(&mut self.buf);
            self.pos = 0;
        }
        let word = u32::from_le_bytes([
            self.buf[self.pos],
            self.buf[self.pos + 1],
            self.buf[self.pos + 2],
            self.buf[self.pos + 3],
        ]);
        self.pos += 4;
        word
    }
}

impl Drop for ChaCha20WordStream {
    fn drop(&mut self) {
        self.buf.zeroize();
        self.pos = 0;
    }
}

impl ZeroizeOnDrop for ChaCha20WordStream {}

impl fmt::Debug for ChaCha20WordStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChaCha20WordStream")
            .field("state", &"[REDACTED]")
            .finish()
    }
}

/// Draw a uniform `u32` in `[0, range)` (`range > 0`) using unbiased rejection sampling.
///
/// # Panics
/// Panics if `range == 0`.
#[must_use]
pub fn next_bounded_u32(stream: &mut ChaCha20WordStream, range: u32) -> u32 {
    assert!(range > 0, "next_bounded_u32 requires range > 0");
    let threshold = range.wrapping_neg() % range; // == 2^32 mod range
    loop {
        let x = stream.next_u32();
        if x >= threshold {
            return x % range;
        }
    }
}

#[derive(Debug, Clone)]
struct TransparentBlockIndex {
    /// Cumulative eligible pixel count at each 256-pixel block boundary (`len = ceil(W*H/256) + 1`).
    block_prefix: Vec<u32>,
    /// Compact 1-bit-per-pixel eligibility mask (`alpha != 0`), 4 `u64` words per 256-pixel block.
    eligible_bits: Vec<u64>,
}

/// Bounded-memory logical-to-physical pixel mapping excluding fully transparent (`α == 0`) pixels.
///
/// - When all pixels are eligible (`P == W * H`, i.e., all RGB8 and opaque RGBA8 images), uses a
///   zero-allocation `O(1)` direct mapping.
/// - When `α == 0` pixels exist, builds a linear 256-pixel block prefix sum (`<= 1 MiB` at
///   `MAX_PIXELS` regardless of aspect ratio) with an `O(1)` fast path inside full opaque blocks
///   and a bounded `<= 256`-pixel bit scan inside partially transparent blocks.
#[derive(Debug, Clone)]
pub struct EligibleIndexMap {
    width: u32,
    height: u32,
    bytes_per_pixel: usize,
    eligible_count: u64,
    transparent: Option<TransparentBlockIndex>,
}

impl EligibleIndexMap {
    /// Build an [`EligibleIndexMap`] from a decoded [`CoverImage`].
    #[must_use]
    pub fn from_cover(img: &CoverImage) -> Self {
        let width = img.width;
        let height = img.height;
        let bytes_per_pixel = img.color_type.channels();
        let total_pixels = (u64::from(width) * u64::from(height)) as usize;

        if img.color_type == CoverColorType::Rgb8 {
            return Self {
                width,
                height,
                bytes_per_pixel,
                eligible_count: total_pixels as u64,
                transparent: None,
            };
        }

        debug_assert_eq!(img.pixels.len(), total_pixels * 4);
        let all_opaque = img.pixels.as_chunks::<4>().0.iter().all(|px| px[3] != 0);
        if all_opaque {
            return Self {
                width,
                height,
                bytes_per_pixel,
                eligible_count: total_pixels as u64,
                transparent: None,
            };
        }

        let num_blocks = total_pixels.div_ceil(INDEX_BLOCK_PIXELS);
        let mut block_prefix = Vec::with_capacity(num_blocks + 1);
        let mut eligible_bits = vec![0u64; total_pixels.div_ceil(64)];
        block_prefix.push(0u32);

        let mut running_count = 0u32;
        for block_idx in 0..num_blocks {
            let start = block_idx * INDEX_BLOCK_PIXELS;
            let end = (start + INDEX_BLOCK_PIXELS).min(total_pixels);
            for linear in start..end {
                if img.pixels[linear * 4 + 3] != 0 {
                    eligible_bits[linear / 64] |= 1u64 << (linear % 64);
                    running_count += 1;
                }
            }
            block_prefix.push(running_count);
        }

        Self {
            width,
            height,
            bytes_per_pixel,
            eligible_count: u64::from(running_count),
            transparent: Some(TransparentBlockIndex {
                block_prefix,
                eligible_bits,
            }),
        }
    }

    /// Image width in pixels.
    #[must_use]
    pub const fn width(&self) -> u32 {
        self.width
    }

    /// Image height in pixels.
    #[must_use]
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// Total number of eligible pixels (`P_u64`).
    #[must_use]
    pub const fn eligible_count(&self) -> u64 {
        self.eligible_count
    }

    /// Row-major linear physical pixel index (`y * width + x`) for `logical_idx`.
    ///
    /// # Panics
    /// Panics if `u64::from(logical_idx) >= self.eligible_count()`.
    #[must_use]
    pub fn pixel_index(&self, logical_idx: u32) -> u32 {
        assert!(
            u64::from(logical_idx) < self.eligible_count,
            "logical pixel index {logical_idx} out of bounds (eligible_count = {})",
            self.eligible_count
        );

        let Some(tr) = &self.transparent else {
            return logical_idx;
        };

        // Find the largest block `b` such that `block_prefix[b] <= logical_idx < block_prefix[b + 1]`.
        let upper = tr
            .block_prefix
            .partition_point(|&count| count <= logical_idx);
        let b = upper - 1;
        let block_start_count = tr.block_prefix[b];
        let block_eligible = tr.block_prefix[b + 1] - block_start_count;
        let rem = logical_idx - block_start_count;

        // O(1) direct fast path for completely opaque 256-pixel blocks.
        if block_eligible == INDEX_BLOCK_PIXELS as u32 {
            return (b as u32) * (INDEX_BLOCK_PIXELS as u32) + rem;
        }

        // Bounded <= 256-pixel scan (at most 4 u64 words) inside partially transparent blocks.
        let mut remaining = rem;
        let base_word = b * INDEX_BLOCK_WORDS;
        let end_word = (base_word + INDEX_BLOCK_WORDS).min(tr.eligible_bits.len());
        for (w_off, &word) in tr.eligible_bits[base_word..end_word].iter().enumerate() {
            let ones = word.count_ones();
            if remaining < ones {
                let mut w = word;
                for _ in 0..remaining {
                    w &= w - 1;
                }
                let bit_pos = w.trailing_zeros();
                return (b as u32) * (INDEX_BLOCK_PIXELS as u32) + (w_off as u32) * 64 + bit_pos;
            }
            remaining -= ones;
        }

        unreachable!("logical_idx within block_prefix bounds must resolve to an eligible pixel")
    }

    /// Physical `(x, y)` coordinates for `logical_idx`.
    #[must_use]
    pub fn pixel_coords(&self, logical_idx: u32) -> (u32, u32) {
        let linear = self.pixel_index(logical_idx);
        (linear % self.width, linear / self.width)
    }

    /// Byte offset of the R channel of `logical_idx` in `CoverImage::pixels`.
    #[must_use]
    pub fn pixel_offset(&self, logical_idx: u32) -> usize {
        (self.pixel_index(logical_idx) as usize) * self.bytes_per_pixel
    }
}

enum ShuffleStorage {
    Sparse(HashMap<u32, u32>),
    Dense(Vec<u32>),
}

/// Forward partial Fisher–Yates shuffle over `0..n` supporting sparse `O(k)` and dense `Vec<u32>` modes.
///
/// Switching from sparse to dense via [`PixelShuffle::switch_to_dense`] materializes all existing
/// sparse swaps and produces the exact same index sequence while capping worst-case memory at
/// `4 * n` bytes (`<= 256 MiB` at `MAX_PIXELS`).
pub struct PixelShuffle {
    n: u32,
    i: u32,
    storage: ShuffleStorage,
    stream: ChaCha20WordStream,
}

impl PixelShuffle {
    /// Create a new sparse [`PixelShuffle`] over `0..n` seeded by a 32-byte key.
    #[must_use]
    pub fn new(n: u32, seed: &[u8; 32]) -> Self {
        Self {
            n,
            i: 0,
            storage: ShuffleStorage::Sparse(HashMap::new()),
            stream: ChaCha20WordStream::new(seed),
        }
    }

    /// Create a [`PixelShuffle`] that automatically starts dense when `expected_draws > n / 16`.
    #[must_use]
    pub fn new_for_count(n: u32, expected_draws: u32, seed: &[u8; 32]) -> Self {
        let mut shuffle = Self::new(n, seed);
        if expected_draws > n / 16 {
            shuffle.switch_to_dense();
        }
        shuffle
    }

    /// Number of indices drawn so far.
    #[must_use]
    pub const fn drawn(&self) -> u32 {
        self.i
    }

    /// Total domain size `n`.
    #[must_use]
    pub const fn domain_size(&self) -> u32 {
        self.n
    }

    /// Materialize existing sparse swap entries into a dense `Vec<u32>` buffer.
    pub fn switch_to_dense(&mut self) {
        if let ShuffleStorage::Sparse(ref mut swap) = self.storage {
            let mut dense: Vec<u32> = (0..self.n).collect();
            for (k, v) in swap.drain() {
                dense[k as usize] = v;
            }
            self.storage = ShuffleStorage::Dense(dense);
        }
    }

    /// Draw the next unique index in `0..n`.
    ///
    /// # Panics
    /// Panics if all `n` indices have already been drawn (`self.drawn() >= self.domain_size()`).
    #[must_use]
    pub fn next_index(&mut self) -> u32 {
        assert!(self.i < self.n, "PixelShuffle exhausted (n = {})", self.n);
        let j = self.i + next_bounded_u32(&mut self.stream, self.n - self.i);
        let out = match &mut self.storage {
            ShuffleStorage::Sparse(swap) => {
                let val_i = swap.get(&self.i).copied().unwrap_or(self.i);
                let val_j = swap.get(&j).copied().unwrap_or(j);
                if j != self.i {
                    swap.insert(j, val_i);
                }
                swap.remove(&self.i);
                val_j
            }
            ShuffleStorage::Dense(dense) => {
                dense.swap(self.i as usize, j as usize);
                dense[self.i as usize]
            }
        };
        self.i += 1;
        out
    }
}

impl Drop for PixelShuffle {
    fn drop(&mut self) {
        self.n.zeroize();
        self.i.zeroize();
        match &mut self.storage {
            ShuffleStorage::Sparse(swap) => {
                for val in swap.values_mut() {
                    val.zeroize();
                }
                swap.clear();
            }
            ShuffleStorage::Dense(dense) => {
                dense.zeroize();
            }
        }
    }
}

impl ZeroizeOnDrop for PixelShuffle {}

impl fmt::Debug for PixelShuffle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PixelShuffle")
            .field("n", &self.n)
            .field("i", &self.i)
            .field("state", &"[REDACTED]")
            .finish()
    }
}

/// Deterministically derive the 107 bootstrap logical pixel indices for `(width, height, eligible_pixels)`.
///
/// # Panics
/// Panics if `eligible_pixels < 107` or `eligible_pixels > u32::MAX as u64`.
#[must_use]
pub fn bootstrap_slots(width: u32, height: u32, eligible_pixels: u64) -> [u32; BOOTSTRAP_PIXELS] {
    assert!(
        eligible_pixels >= BOOTSTRAP_PIXELS as u64 && eligible_pixels <= u64::from(u32::MAX),
        "eligible_pixels ({eligible_pixels}) must be in {}..=u32::MAX",
        BOOTSTRAP_PIXELS
    );
    let mut seed_input = [0u8; 16];
    seed_input[0..4].copy_from_slice(&width.to_le_bytes());
    seed_input[4..8].copy_from_slice(&height.to_le_bytes());
    seed_input[8..16].copy_from_slice(&eligible_pixels.to_le_bytes());

    let bootstrap_seed = blake3::derive_key(CTX_BOOTSTRAP_POS, &seed_input);
    let mut shuffle = PixelShuffle::new(eligible_pixels as u32, &bootstrap_seed);
    let mut slots = [0u32; BOOTSTRAP_PIXELS];
    for slot in &mut slots {
        *slot = shuffle.next_index();
    }
    slots
}

/// `O(log sorted_bs.len())` bijection mapping `idx` in `0..(P - sorted_bs.len())` onto
/// `{0..P} \ sorted_bs` in ascending order.
#[must_use]
pub fn map_remaining_slice(idx: u32, sorted_bs: &[u32]) -> u32 {
    let (mut lo, mut hi) = (0usize, sorted_bs.len());
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if u64::from(sorted_bs[mid]) <= u64::from(idx) + (mid as u64) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    idx + (lo as u32)
}

/// `O(log 107)` bijection mapping `idx` in `0..(P - 107)` onto `{0..P} \ sorted_bs` in ascending order.
#[must_use]
pub fn map_remaining(idx: u32, sorted_bs: &[u32; BOOTSTRAP_PIXELS]) -> u32 {
    map_remaining_slice(idx, sorted_bs)
}

#[inline]
fn sipround(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13);
    *v1 ^= *v0;
    *v0 = v0.rotate_left(32);

    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16);
    *v3 ^= *v2;

    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21);
    *v3 ^= *v0;

    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17);
    *v1 ^= *v2;
    *v2 = v2.rotate_left(32);
}

/// Standard Aumasson–Bernstein SipHash-2-4 over an arbitrary byte slice.
#[inline]
fn siphash24_u64(k0: u64, k1: u64, msg: &[u8]) -> u64 {
    let mut v0 = 0x736f_6d65_7073_6575u64 ^ k0;
    let mut v1 = 0x646f_7261_6e64_6f6du64 ^ k1;
    let mut v2 = 0x6c79_6765_6e65_7261u64 ^ k0;
    let mut v3 = 0x7465_6462_7974_6573u64 ^ k1;

    let (chunks, rem) = msg.as_chunks::<8>();
    for &chunk in chunks {
        let m = u64::from_le_bytes(chunk);
        v3 ^= m;
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
    }

    let mut b = (msg.len() as u64) << 56;
    for (i, &byte) in rem.iter().enumerate() {
        b |= u64::from(byte) << (8 * i);
    }
    v3 ^= b;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= b;

    v2 ^= 0xff;
    for _ in 0..4 {
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    }
    v0 ^ v1 ^ v2 ^ v3
}

/// SipHash-2-4 over the 4 little-endian bytes of `val`, returning the low 32 bits.
#[inline]
fn siphash24_u32(k0: u64, k1: u64, val: u32) -> u32 {
    siphash24_u64(k0, k1, &val.to_le_bytes()) as u32
}

/// Derive 6 independent 128-bit SipHash-2-4 round keys from `partition_key` via keyed BLAKE3 XOF.
#[must_use]
pub fn feistel_round_keys(partition_key: &[u8; 32]) -> [(u64, u64); 6] {
    let mut xof = blake3::Hasher::new_keyed(partition_key)
        .update(CTX_FEISTEL_KEYS)
        .finalize_xof();
    let mut buf = Zeroizing::new([0u8; 96]);
    xof.fill(&mut *buf);
    let mut keys = [(0u64, 0u64); 6];
    for (i, slot) in keys.iter_mut().enumerate() {
        let base = i * 16;
        let k0 = u64::from_le_bytes(buf[base..base + 8].try_into().expect("8 bytes"));
        let k1 = u64::from_le_bytes(buf[base + 8..base + 16].try_into().expect("8 bytes"));
        *slot = (k0, k1);
    }
    keys
}

#[inline]
fn feistel_block(
    x: u32,
    right_bits: u32,
    left_mask: u32,
    right_mask: u32,
    round_keys: &[(u64, u64); 6],
) -> u32 {
    let mut l = (x >> right_bits) & left_mask;
    let mut r = x & right_mask;
    for (round, &(k0, k1)) in round_keys.iter().enumerate() {
        if round % 2 == 0 {
            let f = siphash24_u32(k0, k1, r);
            l ^= f & left_mask;
        } else {
            let f = siphash24_u32(k0, k1, l);
            r ^= f & right_mask;
        }
    }
    (l << right_bits) | r
}

/// Cycle-walking 6-round unbalanced Feistel bijection on `0..domain` using SipHash-2-4.
///
/// # Panics
/// Panics if `idx >= domain`.
#[must_use]
pub fn feistel_permute(idx: u32, domain: u32, round_keys: &[(u64, u64); 6]) -> u32 {
    assert!(idx < domain, "feistel_permute index out of bounds");
    if domain <= 1 {
        return 0;
    }
    let total_bits = 32 - (domain - 1).leading_zeros();
    let left_bits = total_bits / 2;
    let right_bits = total_bits - left_bits;
    let left_mask = (1u32 << left_bits) - 1;
    let right_mask = (1u32 << right_bits) - 1;
    let mut x = idx;
    loop {
        x = feistel_block(x, right_bits, left_mask, right_mask, round_keys);
        if x < domain {
            return x;
        }
    }
}

/// Embed `target_bit` (`0` or `1`) into channel value `v` via ±1 LSB matching.
///
/// Consumes a word from `tb` only when `(v & 1) != (target_bit & 1)` and `v` is strictly in `1..=254`.
#[inline]
#[must_use]
pub fn embed_lsb_match(v: u8, target_bit: u8, tb: &mut ChaCha20WordStream) -> u8 {
    let target = target_bit & 1;
    if (v & 1) == target {
        return v;
    }
    if v == 0 {
        return 1;
    }
    if v == 255 {
        return 254;
    }
    if (tb.next_u32() & 1) == 0 {
        v - 1
    } else {
        v + 1
    }
}

/// Extract the least significant bit (`v & 1`) of a channel byte.
#[inline]
#[must_use]
pub const fn extract_lsb(v: u8) -> u8 {
    v & 1
}

/// Embed a 2-bit value (`target_2bit & 0b11`) into channel byte `v` via minimum-distance ±2 matching.
#[inline]
fn embed_2lsb_match(v: u8, target_2bit: u8, tb: &mut ChaCha20WordStream) -> u8 {
    let target = target_2bit & 0x03;
    let cur = v & 0x03;
    if cur == target {
        return v;
    }
    let diff = target.wrapping_sub(cur) & 0x03;
    match diff {
        1 => {
            if v <= 254 {
                v + 1
            } else {
                v - 3
            }
        }
        3 => {
            if v >= 1 {
                v - 1
            } else {
                v + 3
            }
        }
        2 => {
            if v < 2 {
                v + 2
            } else if v > 253 || (tb.next_u32() & 1) == 0 {
                v - 2
            } else {
                v + 2
            }
        }
        _ => unreachable!(),
    }
}

/// Zero-allocation anti-diagonal pixel index iterator (`d = x + y`) yielding physical
/// row-major linear pixel indices `y * width + x`.
///
/// Uses `u64` arithmetic so `width + height` never overflows `u32`, and returns empty
/// immediately when `width == 0 || height == 0`.
#[derive(Debug, Clone)]
struct DiagonalPixelIter {
    width: u64,
    height: u64,
    d: u64,
    max_d: u64,
    y: u64,
    y_end: u64,
}

impl DiagonalPixelIter {
    #[inline]
    fn new(width: u32, height: u32) -> Self {
        if width == 0 || height == 0 {
            return Self {
                width: 0,
                height: 0,
                d: 0,
                max_d: 0,
                y: 0,
                y_end: 0,
            };
        }
        let w = u64::from(width);
        let h = u64::from(height);
        Self {
            width: w,
            height: h,
            d: 0,
            max_d: w + h - 1,
            y: 0,
            y_end: 0,
        }
    }
}

impl Iterator for DiagonalPixelIter {
    type Item = usize;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.d >= self.max_d {
            return None;
        }
        let y = self.y;
        let x = self.d - y;
        let phys = (y * self.width + x) as usize;

        if self.y < self.y_end {
            self.y += 1;
        } else {
            self.d += 1;
            if self.d < self.max_d {
                self.y = self.d.saturating_sub(self.width - 1);
                self.y_end = self.d.min(self.height - 1);
            }
        }

        Some(phys)
    }
}

/// Low-level embedding traversal modes for Stage 3 educational sandbox comparisons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RawStegoMode {
    /// Row-major sequential 1-bit LSB embedding.
    SequentialLsb,
    /// Anti-diagonal (`d = x + y`) 1-bit LSB embedding.
    Diagonal1Lsb,
    /// Anti-diagonal (`d = x + y`) 2-bit LSB embedding.
    Diagonal2Lsb,
    /// Keyed Fisher–Yates scattered 1-bit LSB embedding.
    KeyedLsb,
    /// Keyed Fisher–Yates scattered 2-bit LSB embedding.
    KeyedLsb2Lsb,
}

/// Low-level channel bit modification rule for Stage 3 educational sandbox comparisons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BitWriteMode {
    /// Direct bit overwrite (vulnerable to Pairs-of-Values steganalysis).
    LsbReplacement,
    /// Randomized ±1 (or ±2 for 2LSB) matching.
    LsbMatching,
}

#[inline]
fn embed_raw_pixel(
    pixel_rgb: &mut [u8],
    data: &[u8],
    total_bits_usize: usize,
    bit_cursor: &mut usize,
    mode: RawStegoMode,
    write_mode: BitWriteMode,
    tb_stream: &mut ChaCha20WordStream,
) {
    let next_bit = |cursor: &mut usize| -> u8 {
        let byte = data[*cursor / 8];
        let bit = (byte >> (7 - (*cursor % 8))) & 1;
        *cursor += 1;
        bit
    };

    for ch in pixel_rgb.iter_mut().take(3) {
        if *bit_cursor >= total_bits_usize {
            break;
        }
        let v = *ch;
        *ch = match mode {
            RawStegoMode::SequentialLsb | RawStegoMode::Diagonal1Lsb | RawStegoMode::KeyedLsb => {
                let bit = next_bit(bit_cursor);
                match write_mode {
                    BitWriteMode::LsbReplacement => (v & !1) | bit,
                    BitWriteMode::LsbMatching => embed_lsb_match(v, bit, tb_stream),
                }
            }
            RawStegoMode::Diagonal2Lsb | RawStegoMode::KeyedLsb2Lsb => {
                let b_hi = next_bit(bit_cursor);
                let b_lo = if *bit_cursor < total_bits_usize {
                    next_bit(bit_cursor)
                } else {
                    v & 1
                };
                let pair = (b_hi << 1) | b_lo;
                match write_mode {
                    BitWriteMode::LsbReplacement => (v & !0x03) | pair,
                    BitWriteMode::LsbMatching => embed_2lsb_match(v, pair, tb_stream),
                }
            }
        };
    }
}

#[inline]
fn extract_raw_pixel(
    pixel_rgb: &[u8],
    out: &mut [u8],
    total_bits_usize: usize,
    bit_cursor: &mut usize,
    mode: RawStegoMode,
) {
    let push_bit = |out: &mut [u8], cursor: &mut usize, bit: u8| {
        if *cursor < total_bits_usize {
            out[*cursor / 8] |= (bit & 1) << (7 - (*cursor % 8));
            *cursor += 1;
        }
    };

    for &v in pixel_rgb.iter().take(3) {
        if *bit_cursor >= total_bits_usize {
            break;
        }
        match mode {
            RawStegoMode::SequentialLsb | RawStegoMode::Diagonal1Lsb | RawStegoMode::KeyedLsb => {
                push_bit(out, bit_cursor, extract_lsb(v));
            }
            RawStegoMode::Diagonal2Lsb | RawStegoMode::KeyedLsb2Lsb => {
                push_bit(out, bit_cursor, (v >> 1) & 1);
                push_bit(out, bit_cursor, v & 1);
            }
        }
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

/// Embed raw unencrypted bytes into `img` using the requested sandbox mode.
///
/// Alpha channels and fully transparent (`α == 0`) pixels are never modified.
/// Keyed modes require `key = Some(...)`.
pub fn embed_raw(
    img: &mut CoverImage,
    data: &[u8],
    mode: RawStegoMode,
    write_mode: BitWriteMode,
    key: Option<&[u8; 32]>,
    tiebreak_seed: Option<&[u8; 32]>,
) -> CoreResult<()> {
    validate_cover_image(img)?;

    let bits_per_channel: u64 = match mode {
        RawStegoMode::SequentialLsb | RawStegoMode::Diagonal1Lsb | RawStegoMode::KeyedLsb => 1,
        RawStegoMode::Diagonal2Lsb | RawStegoMode::KeyedLsb2Lsb => 2,
    };
    let bits_per_pixel = 3 * bits_per_channel;
    let total_bits = (data.len() as u64)
        .checked_mul(8)
        .ok_or_else(|| CoreError::InsufficientCapacity("payload bit length overflow".into()))?;

    if matches!(
        mode,
        RawStegoMode::Diagonal1Lsb | RawStegoMode::Diagonal2Lsb
    ) {
        let eligible = count_eligible_pixels(img);
        let available_bits = eligible
            .checked_mul(bits_per_pixel)
            .ok_or_else(|| CoreError::InsufficientCapacity("cover bit capacity overflow".into()))?;
        if total_bits > available_bits {
            return Err(CoreError::InsufficientCapacity(format!(
                "raw embed requires {total_bits} bits, cover provides {available_bits} bits"
            )));
        }

        let default_tb = [0u8; 32];
        let mut tb_stream = ChaCha20WordStream::new(tiebreak_seed.unwrap_or(&default_tb));
        let mut bit_cursor = 0usize;
        let total_bits_usize = total_bits as usize;

        let bpp = img.color_type.channels();
        let is_rgba = img.color_type == CoverColorType::Rgba8;
        for phys in DiagonalPixelIter::new(img.width, img.height) {
            if bit_cursor >= total_bits_usize {
                break;
            }
            let off = phys * bpp;
            if is_rgba && img.pixels[off + 3] == 0 {
                continue;
            }
            embed_raw_pixel(
                &mut img.pixels[off..off + 3],
                data,
                total_bits_usize,
                &mut bit_cursor,
                mode,
                write_mode,
                &mut tb_stream,
            );
        }
        return Ok(());
    }

    let index_map = EligibleIndexMap::from_cover(img);
    let eligible = index_map.eligible_count();
    let available_bits = eligible
        .checked_mul(bits_per_pixel)
        .ok_or_else(|| CoreError::InsufficientCapacity("cover bit capacity overflow".into()))?;
    if total_bits > available_bits {
        return Err(CoreError::InsufficientCapacity(format!(
            "raw embed requires {total_bits} bits, cover provides {available_bits} bits"
        )));
    }

    let pixels_needed = total_bits.div_ceil(bits_per_pixel) as u32;
    let mut shuffle = match mode {
        RawStegoMode::SequentialLsb => None,
        RawStegoMode::KeyedLsb | RawStegoMode::KeyedLsb2Lsb => {
            let k = key.ok_or_else(|| {
                CoreError::CryptoError("keyed raw stego mode requires a 32-byte key".into())
            })?;
            Some(PixelShuffle::new_for_count(
                eligible as u32,
                pixels_needed,
                k,
            ))
        }
        RawStegoMode::Diagonal1Lsb | RawStegoMode::Diagonal2Lsb => unreachable!(),
    };

    let default_tb = [0u8; 32];
    let mut tb_stream = ChaCha20WordStream::new(tiebreak_seed.unwrap_or(&default_tb));
    let mut bit_cursor = 0usize;
    let total_bits_usize = total_bits as usize;

    for step in 0..pixels_needed {
        let logical_idx = match &mut shuffle {
            Some(s) => s.next_index(),
            None => step,
        };
        let off = index_map.pixel_offset(logical_idx);
        embed_raw_pixel(
            &mut img.pixels[off..off + 3],
            data,
            total_bits_usize,
            &mut bit_cursor,
            mode,
            write_mode,
            &mut tb_stream,
        );
    }

    Ok(())
}

/// Extract `byte_len` raw bytes from `img` using the requested sandbox mode.
///
/// Keyed modes require `key = Some(...)`.
pub fn extract_raw(
    img: &CoverImage,
    byte_len: usize,
    mode: RawStegoMode,
    key: Option<&[u8; 32]>,
) -> CoreResult<Vec<u8>> {
    validate_cover_image(img)?;

    let bits_per_channel: u64 = match mode {
        RawStegoMode::SequentialLsb | RawStegoMode::Diagonal1Lsb | RawStegoMode::KeyedLsb => 1,
        RawStegoMode::Diagonal2Lsb | RawStegoMode::KeyedLsb2Lsb => 2,
    };
    let bits_per_pixel = 3 * bits_per_channel;
    let total_bits = (byte_len as u64)
        .checked_mul(8)
        .ok_or_else(|| CoreError::InsufficientCapacity("requested bit length overflow".into()))?;

    if matches!(
        mode,
        RawStegoMode::Diagonal1Lsb | RawStegoMode::Diagonal2Lsb
    ) {
        let eligible = count_eligible_pixels(img);
        let available_bits = eligible
            .checked_mul(bits_per_pixel)
            .ok_or_else(|| CoreError::InsufficientCapacity("cover bit capacity overflow".into()))?;
        if total_bits > available_bits {
            return Err(CoreError::InsufficientCapacity(format!(
                "raw extract requires {total_bits} bits, cover provides {available_bits} bits"
            )));
        }

        let mut out = vec![0u8; byte_len];
        let mut bit_cursor = 0usize;
        let total_bits_usize = total_bits as usize;

        let bpp = img.color_type.channels();
        let is_rgba = img.color_type == CoverColorType::Rgba8;
        for phys in DiagonalPixelIter::new(img.width, img.height) {
            if bit_cursor >= total_bits_usize {
                break;
            }
            let off = phys * bpp;
            if is_rgba && img.pixels[off + 3] == 0 {
                continue;
            }
            extract_raw_pixel(
                &img.pixels[off..off + 3],
                &mut out,
                total_bits_usize,
                &mut bit_cursor,
                mode,
            );
        }
        return Ok(out);
    }

    let index_map = EligibleIndexMap::from_cover(img);
    let eligible = index_map.eligible_count();
    let available_bits = eligible
        .checked_mul(bits_per_pixel)
        .ok_or_else(|| CoreError::InsufficientCapacity("cover bit capacity overflow".into()))?;
    if total_bits > available_bits {
        return Err(CoreError::InsufficientCapacity(format!(
            "raw extract requires {total_bits} bits, cover provides {available_bits} bits"
        )));
    }

    let pixels_needed = total_bits.div_ceil(bits_per_pixel) as u32;
    let mut shuffle = match mode {
        RawStegoMode::SequentialLsb => None,
        RawStegoMode::KeyedLsb | RawStegoMode::KeyedLsb2Lsb => {
            let k = key.ok_or_else(|| {
                CoreError::CryptoError("keyed raw stego mode requires a 32-byte key".into())
            })?;
            Some(PixelShuffle::new_for_count(
                eligible as u32,
                pixels_needed,
                k,
            ))
        }
        RawStegoMode::Diagonal1Lsb | RawStegoMode::Diagonal2Lsb => unreachable!(),
    };

    let mut out = vec![0u8; byte_len];
    let mut bit_cursor = 0usize;
    let total_bits_usize = total_bits as usize;

    for step in 0..pixels_needed {
        let logical_idx = match &mut shuffle {
            Some(s) => s.next_index(),
            None => step,
        };
        let off = index_map.pixel_offset(logical_idx);
        extract_raw_pixel(
            &img.pixels[off..off + 3],
            &mut out,
            total_bits_usize,
            &mut bit_cursor,
            mode,
        );
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stego::image_io::{CoverColorType, PreservedPngChunks, MAX_PIXELS};

    #[test]
    fn test_capacity_exact_boundaries() {
        assert!(matches!(
            usable_body_bytes(0),
            Err(CoreError::InsufficientCapacity(_))
        ));
        assert!(matches!(
            usable_body_bytes(107),
            Err(CoreError::InsufficientCapacity(_))
        ));
        assert!(matches!(
            usable_body_bytes(234),
            Err(CoreError::InsufficientCapacity(_))
        ));
        assert_eq!(usable_body_bytes(235).expect("P=235"), 0);
        assert_eq!(usable_body_bytes(240).expect("P=240"), 1);
        assert_eq!(
            usable_body_bytes(MAX_PIXELS).expect("P=MAX_PIXELS"),
            25_165_735
        );

        let rate = compute_fill_rate(235, 0);
        assert!((rate - 1.0).abs() < 1e-12);
    }

    #[test]
    fn test_alpha_zero_rgb_mutation_preserves_vault() {
        let width = 32u32;
        let height = 32u32;
        let mut pixels = Vec::with_capacity((width * height * 4) as usize);
        for i in 0..(width * height) {
            let alpha = match i % 4 {
                0 => 0u8,
                1 => 128u8,
                _ => 255u8,
            };
            pixels.extend_from_slice(&[
                ((i * 13) % 256) as u8,
                ((i * 29) % 256) as u8,
                ((i * 47) % 256) as u8,
                alpha,
            ]);
        }
        let original_alphas: Vec<u8> = pixels.as_chunks::<4>().0.iter().map(|p| p[3]).collect();

        let mut img = CoverImage {
            width,
            height,
            color_type: CoverColorType::Rgba8,
            pixels,
            chunks: PreservedPngChunks::default(),
            warnings: Vec::new(),
        };

        let key = [0x42u8; 32];
        let tb = [0x99u8; 32];
        let message = b"pentimento alpha-zero immunity test payload!";
        embed_raw(
            &mut img,
            message,
            RawStegoMode::KeyedLsb,
            BitWriteMode::LsbMatching,
            Some(&key),
            Some(&tb),
        )
        .expect("embed_raw");

        // Alpha must be completely untouched
        let after_alphas: Vec<u8> = img.pixels.as_chunks::<4>().0.iter().map(|p| p[3]).collect();
        assert_eq!(original_alphas, after_alphas);

        // Mutate RGB channels on every alpha == 0 pixel aggressively
        for px in img.pixels.as_chunks_mut::<4>().0 {
            if px[3] == 0 {
                px[0] ^= 0xff;
                px[1] = px[1].wrapping_add(123);
                px[2] = 0;
            }
        }

        let extracted = extract_raw(&img, message.len(), RawStegoMode::KeyedLsb, Some(&key))
            .expect("extract_raw after alpha==0 RGB mutation");
        assert_eq!(extracted, message);
    }

    #[test]
    fn test_block_prefix_extreme_aspect_ratios() {
        for (width, height) in [(1u32, 1000u32), (1000u32, 1u32), (32u32, 32u32)] {
            let total = (width * height) as usize;
            let mut pixels = Vec::with_capacity(total * 4);
            let mut naive_offsets = Vec::new();
            for i in 0..total {
                // Mix of: fully transparent block (256..512), full opaque block (512..768),
                // and partially transparent blocks elsewhere
                let alpha = if (256..512).contains(&i) {
                    0u8
                } else if (512..768).contains(&i) {
                    255u8
                } else if i % 7 == 0 || i % 13 == 0 {
                    0u8
                } else {
                    ((i % 255) + 1) as u8
                };
                if alpha != 0 {
                    naive_offsets.push(i * 4);
                }
                pixels.extend_from_slice(&[10, 20, 30, alpha]);
            }

            let img = CoverImage {
                width,
                height,
                color_type: CoverColorType::Rgba8,
                pixels,
                chunks: PreservedPngChunks::default(),
                warnings: Vec::new(),
            };
            let map = EligibleIndexMap::from_cover(&img);
            assert_eq!(map.eligible_count(), naive_offsets.len() as u64);
            for (logical, &expected_offset) in naive_offsets.iter().enumerate() {
                assert_eq!(
                    map.pixel_offset(logical as u32),
                    expected_offset,
                    "mismatch at ({width}x{height}) logical index {logical}"
                );
            }
        }
    }

    #[test]
    fn test_sparse_vs_dense_shuffle_identical() {
        let seed = [0xA5u8; 32];
        let n = 500u32;

        let mut sparse = PixelShuffle::new(n, &seed);
        let sparse_seq: Vec<u32> = (0..n).map(|_| sparse.next_index()).collect();

        // Switch mid-stream at step 73
        let mut hybrid = PixelShuffle::new(n, &seed);
        let mut hybrid_seq = Vec::with_capacity(n as usize);
        for _ in 0..73 {
            hybrid_seq.push(hybrid.next_index());
        }
        hybrid.switch_to_dense();
        for _ in 73..n {
            hybrid_seq.push(hybrid.next_index());
        }

        // Switch immediately at step 0
        let mut dense = PixelShuffle::new(n, &seed);
        dense.switch_to_dense();
        let dense_seq: Vec<u32> = (0..n).map(|_| dense.next_index()).collect();

        assert_eq!(sparse_seq, hybrid_seq);
        assert_eq!(sparse_seq, dense_seq);

        // Must be a true permutation of 0..n
        let mut sorted = sparse_seq;
        sorted.sort_unstable();
        assert_eq!(sorted, (0..n).collect::<Vec<u32>>());
    }

    #[test]
    fn test_map_remaining_matches_naive_compaction() {
        let p = 300u64;
        let bs = bootstrap_slots(20, 15, p);
        let mut sorted_bs = bs;
        sorted_bs.sort_unstable();

        // Ensure all 107 bootstrap slots are unique and in range
        for w in sorted_bs.windows(2) {
            assert!(w[0] < w[1]);
        }
        assert!(*sorted_bs.last().unwrap() < p as u32);

        let compacted: Vec<u32> = (0..p as u32)
            .filter(|idx| sorted_bs.binary_search(idx).is_err())
            .collect();
        let r = (p as usize) - BOOTSTRAP_PIXELS;
        assert_eq!(compacted.len(), r);

        for (i, &expected) in compacted.iter().enumerate() {
            assert_eq!(map_remaining(i as u32, &sorted_bs), expected);
        }
    }

    #[test]
    fn test_chacha20_word_stream_and_redacted_debug() {
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = i as u8;
        }
        let mut stream = ChaCha20WordStream::new(&key);
        let dbg = format!("{stream:?}");
        assert!(dbg.contains("REDACTED"));

        // Verify exact match against chacha20::ChaCha20 reference (RFC 8439, counter 0)
        let mut ref_cipher = ChaCha20::new(&key.into(), &[0u8; 12].into());
        let mut expected_bytes = [0u8; 128];
        ref_cipher.apply_keystream(&mut expected_bytes);
        for chunk in expected_bytes.as_chunks::<4>().0 {
            let expected_word = u32::from_le_bytes(*chunk);
            assert_eq!(stream.next_u32(), expected_word);
        }
    }

    #[test]
    fn test_embed_lsb_match_boundaries_and_stream_consumption() {
        let seed = [0x77u8; 32];
        let mut tb = ChaCha20WordStream::new(&seed);
        let mut tb_ref = ChaCha20WordStream::new(&seed);

        // Matching parity: unchanged, does NOT consume tb
        assert_eq!(embed_lsb_match(100, 0, &mut tb), 100);
        assert_eq!(embed_lsb_match(101, 1, &mut tb), 101);
        // Boundary clamping: 0 -> 1 and 255 -> 254, does NOT consume tb
        assert_eq!(embed_lsb_match(0, 1, &mut tb), 1);
        assert_eq!(embed_lsb_match(255, 0, &mut tb), 254);

        // Next word must still equal tb_ref's very first word!
        let first_word = tb_ref.next_u32();
        let expected_120 = if (first_word & 1) == 0 { 119 } else { 121 };
        assert_eq!(embed_lsb_match(120, 1, &mut tb), expected_120);
        assert_eq!(extract_lsb(expected_120), 1);
    }

    #[test]
    fn test_raw_stego_all_modes_roundtrip() {
        let width = 16u32;
        let height = 16u32;
        let base_pixels: Vec<u8> = (0..(width * height * 3) as usize)
            .map(|i| ((i * 37 + 11) % 256) as u8)
            .collect();
        let key = [0x11u8; 32];
        let tb = [0x22u8; 32];
        let msg = b"Sandbox comparison payload 1234567890!";

        for mode in [
            RawStegoMode::SequentialLsb,
            RawStegoMode::Diagonal1Lsb,
            RawStegoMode::Diagonal2Lsb,
            RawStegoMode::KeyedLsb,
            RawStegoMode::KeyedLsb2Lsb,
        ] {
            for write_mode in [BitWriteMode::LsbReplacement, BitWriteMode::LsbMatching] {
                let mut img = CoverImage {
                    width,
                    height,
                    color_type: CoverColorType::Rgb8,
                    pixels: base_pixels.clone(),
                    chunks: PreservedPngChunks::default(),
                    warnings: Vec::new(),
                };
                let opt_key = match mode {
                    RawStegoMode::SequentialLsb
                    | RawStegoMode::Diagonal1Lsb
                    | RawStegoMode::Diagonal2Lsb => None,
                    RawStegoMode::KeyedLsb | RawStegoMode::KeyedLsb2Lsb => Some(&key),
                };
                embed_raw(&mut img, msg, mode, write_mode, opt_key, Some(&tb))
                    .expect("embed_raw roundtrip");
                let extracted =
                    extract_raw(&img, msg.len(), mode, opt_key).expect("extract_raw roundtrip");
                assert_eq!(extracted, msg, "mode={mode:?}, write_mode={write_mode:?}");
            }
        }
    }

    #[test]
    fn test_siphash24_reference_vectors() {
        let key: [u8; 16] = core::array::from_fn(|i| i as u8);
        let k0 = u64::from_le_bytes(key[0..8].try_into().unwrap());
        let k1 = u64::from_le_bytes(key[8..16].try_into().unwrap());

        // Official Aumasson-Bernstein SipHash-2-4 test vectors (lengths 0..=15).
        let expected: [u64; 16] = [
            0x726fdb47dd0e0e31,
            0x74f839c593dc67fd,
            0x0d6c8009d9a94f5a,
            0x85676696d7fb7e2d,
            0xcf2794e0277187b7,
            0x18765564cd99a68d,
            0xcbc9466e58fee3ce,
            0xab0200f58b01d137,
            0x93f5f5799a932462,
            0x9e0082df0ba9e4b0,
            0x7a5dbbc594ddb9f3,
            0xf4b32f46226bada7,
            0x751e8fbc860ee5fb,
            0x14ea5627c0843d90,
            0xf723ca908e7af2ee,
            0xa129ca6149be45e5,
        ];

        for (len, &exp) in expected.iter().enumerate() {
            let msg: Vec<u8> = (0..len as u8).collect();
            assert_eq!(
                siphash24_u64(k0, k1, &msg),
                exp,
                "SipHash-2-4 mismatch at len={len}"
            );
        }

        // 4-byte message [0x00, 0x01, 0x02, 0x03] low 32 bits.
        assert_eq!(
            siphash24_u32(k0, k1, u32::from_le_bytes([0x00, 0x01, 0x02, 0x03])),
            0x2771_87b7u32
        );
        // 15-byte message [0x00..=0x0e] low 32 bits.
        let msg15: Vec<u8> = (0..15u8).collect();
        assert_eq!(siphash24_u64(k0, k1, &msg15) as u32, 0x49be_45e5u32);
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn test_feistel_permute_exhaustive_bijection_and_disjoint_pools() {
        let partition_key: [u8; 32] =
            core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(3));
        let round_keys = feistel_round_keys(&partition_key);

        let domains = [1u32, 2, 3, 4, 5, 7, 8, 15, 16, 17, 100, 255, 256, 257, 1000];
        for domain in domains {
            let mut seen = vec![false; domain as usize];
            for i in 0..domain {
                let out = feistel_permute(i, domain, &round_keys);
                assert!(out < domain, "domain={domain}: out {out} >= domain");
                assert!(
                    !seen[out as usize],
                    "domain={domain}: duplicate output {out}"
                );
                seen[out as usize] = true;
            }
            assert!(seen.iter().all(|&s| s), "domain={domain}: missing outputs");

            if domain >= 2 {
                let pool0_len = domain.div_ceil(2);
                let pool1_len = domain / 2;
                let mut in_pool0 = vec![false; domain as usize];
                let mut in_pool1 = vec![false; domain as usize];
                for u in 0..pool0_len {
                    in_pool0[feistel_permute(2 * u, domain, &round_keys) as usize] = true;
                }
                for v in 0..pool1_len {
                    in_pool1[feistel_permute(2 * v + 1, domain, &round_keys) as usize] = true;
                }
                let count0 = in_pool0.iter().filter(|&&b| b).count() as u32;
                let count1 = in_pool1.iter().filter(|&&b| b).count() as u32;
                assert_eq!(count0, pool0_len);
                assert_eq!(count1, pool1_len);
                for slot in 0..domain as usize {
                    assert_ne!(
                        in_pool0[slot], in_pool1[slot],
                        "domain={domain}: slot {slot} not uniquely partitioned"
                    );
                }
            }
        }

        // Cross-arch deterministic golden vector on domain = 1000.
        let golden_sample: [u32; 16] =
            core::array::from_fn(|i| feistel_permute(i as u32, 1000, &round_keys));
        let expected_golden: [u32; 16] = [
            977, 475, 615, 358, 111, 331, 549, 909, 153, 122, 640, 16, 503, 544, 907, 949,
        ];
        assert_eq!(golden_sample, expected_golden);
    }

    #[test]
    fn test_map_remaining_slice_matches_naive_5056() {
        let cases = [
            (6000u32, 5056usize, [0x33u8; 32]),
            (200u32, 50usize, [0x77u8; 32]),
        ];
        for (p, bs_len, seed) in cases {
            let mut shuffle = PixelShuffle::new_for_count(p, bs_len as u32, &seed);
            let mut sorted_bs: Vec<u32> = (0..bs_len).map(|_| shuffle.next_index()).collect();
            sorted_bs.sort_unstable();
            for w in sorted_bs.windows(2) {
                assert!(w[0] < w[1]);
            }

            let compacted: Vec<u32> = (0..p)
                .filter(|idx| sorted_bs.binary_search(idx).is_err())
                .collect();
            assert_eq!(compacted.len(), (p as usize) - bs_len);

            for (i, &expected) in compacted.iter().enumerate() {
                assert_eq!(
                    map_remaining_slice(i as u32, &sorted_bs),
                    expected,
                    "p={p}, bs_len={bs_len}, i={i}"
                );
            }
        }
    }

    #[test]
    #[ignore]
    fn test_feistel_permute_1m_release_bench() {
        let partition_key = [0x99u8; 32];
        let round_keys = feistel_round_keys(&partition_key);
        let domain = 1_500_000u32;
        let lookups = 1_000_000u32;

        let start = std::time::Instant::now();
        let mut acc = 0u64;
        for i in 0..lookups {
            acc = acc.wrapping_add(u64::from(feistel_permute(
                std::hint::black_box(i),
                domain,
                &round_keys,
            )));
        }
        let elapsed = start.elapsed();
        std::hint::black_box(acc);
        assert!(
            elapsed < std::time::Duration::from_millis(1_000),
            "1M feistel_permute lookups took {elapsed:?} (expected < 1000 ms)"
        );
    }

    #[test]
    fn test_diagonal_1lsb_and_2lsb_order_roundtrip_and_alpha_immunity() {
        // 1. Exact anti-diagonal traversal order on 1x5, 5x1, 4x3, 3x4 and zero-dimension guard.
        assert_eq!(
            DiagonalPixelIter::new(1, 5).collect::<Vec<_>>(),
            vec![0, 1, 2, 3, 4]
        );
        assert_eq!(
            DiagonalPixelIter::new(5, 1).collect::<Vec<_>>(),
            vec![0, 1, 2, 3, 4]
        );
        assert_eq!(
            DiagonalPixelIter::new(4, 3).collect::<Vec<_>>(),
            vec![0, 1, 4, 2, 5, 8, 3, 6, 9, 7, 10, 11]
        );
        assert_eq!(
            DiagonalPixelIter::new(3, 4).collect::<Vec<_>>(),
            vec![0, 1, 3, 2, 4, 6, 5, 7, 9, 8, 10, 11]
        );
        assert_eq!(DiagonalPixelIter::new(0, 4).next(), None);
        assert_eq!(DiagonalPixelIter::new(4, 0).next(), None);

        // Zero-dimension CoverImage rejected upfront by embed_raw & extract_raw.
        let mut zero_img = CoverImage {
            width: 0,
            height: 4,
            color_type: CoverColorType::Rgb8,
            pixels: Vec::new(),
            chunks: PreservedPngChunks::default(),
            warnings: Vec::new(),
        };
        assert!(matches!(
            embed_raw(
                &mut zero_img,
                b"a",
                RawStegoMode::Diagonal1Lsb,
                BitWriteMode::LsbReplacement,
                None,
                None,
            ),
            Err(CoreError::ImageDecode(_))
        ));
        assert!(matches!(
            extract_raw(&zero_img, 1, RawStegoMode::Diagonal1Lsb, None),
            Err(CoreError::ImageDecode(_))
        ));

        // 2. Verify physical pixel order of Diagonal1Lsb on 4x3 (first 3 pixels: 0, 1, 4).
        let mut order_img = CoverImage {
            width: 4,
            height: 3,
            color_type: CoverColorType::Rgb8,
            pixels: vec![0u8; 4 * 3 * 3],
            chunks: PreservedPngChunks::default(),
            warnings: Vec::new(),
        };
        embed_raw(
            &mut order_img,
            &[0xFF],
            RawStegoMode::Diagonal1Lsb,
            BitWriteMode::LsbReplacement,
            None,
            None,
        )
        .expect("embed 1 byte diagonally on 4x3");
        let modified_pixels: Vec<usize> = (0..12)
            .filter(|&p| {
                order_img.pixels[p * 3] != 0
                    || order_img.pixels[p * 3 + 1] != 0
                    || order_img.pixels[p * 3 + 2] != 0
            })
            .collect();
        assert_eq!(modified_pixels, vec![0, 1, 4]);

        // 3. Preserve Hash derive on RawStegoMode.
        let mode_set: std::collections::HashSet<RawStegoMode> = [
            RawStegoMode::SequentialLsb,
            RawStegoMode::Diagonal1Lsb,
            RawStegoMode::Diagonal2Lsb,
            RawStegoMode::KeyedLsb,
            RawStegoMode::KeyedLsb2Lsb,
        ]
        .into_iter()
        .collect();
        assert_eq!(mode_set.len(), 5);

        // 4. Round-trip for Diagonal1Lsb and Diagonal2Lsb with LsbReplacement and LsbMatching (key = None).
        let width = 16u32;
        let height = 12u32;
        let base_rgb: Vec<u8> = (0..(width * height * 3) as usize)
            .map(|i| ((i * 29 + 7) % 256) as u8)
            .collect();
        let tb = [0x5Au8; 32];
        let payload = b"Diagonal 1LSB & 2LSB round-trip verification payload!";

        for mode in [RawStegoMode::Diagonal1Lsb, RawStegoMode::Diagonal2Lsb] {
            for write_mode in [BitWriteMode::LsbReplacement, BitWriteMode::LsbMatching] {
                let mut img = CoverImage {
                    width,
                    height,
                    color_type: CoverColorType::Rgb8,
                    pixels: base_rgb.clone(),
                    chunks: PreservedPngChunks::default(),
                    warnings: Vec::new(),
                };
                embed_raw(&mut img, payload, mode, write_mode, None, Some(&tb))
                    .expect("diagonal embed_raw");
                let extracted =
                    extract_raw(&img, payload.len(), mode, None).expect("diagonal extract_raw");
                assert_eq!(
                    extracted, payload,
                    "mismatch for mode={mode:?}, write_mode={write_mode:?}"
                );
            }
        }

        // 5. Alpha == 0 transparency immunity on Rgba8 for both Diagonal1Lsb and Diagonal2Lsb.
        let rgba_w = 16u32;
        let rgba_h = 16u32;
        let rgba_base: Vec<u8> = (0..(rgba_w * rgba_h) as usize)
            .flat_map(|i| {
                let alpha = if i % 3 == 0 { 0u8 } else { 220u8 };
                [
                    ((i * 11) % 256) as u8,
                    ((i * 23) % 256) as u8,
                    ((i * 41) % 256) as u8,
                    alpha,
                ]
            })
            .collect();

        for mode in [RawStegoMode::Diagonal1Lsb, RawStegoMode::Diagonal2Lsb] {
            let mut img = CoverImage {
                width: rgba_w,
                height: rgba_h,
                color_type: CoverColorType::Rgba8,
                pixels: rgba_base.clone(),
                chunks: PreservedPngChunks::default(),
                warnings: Vec::new(),
            };
            embed_raw(
                &mut img,
                payload,
                mode,
                BitWriteMode::LsbMatching,
                None,
                Some(&tb),
            )
            .expect("diagonal rgba embed");

            // Alpha and transparent-pixel RGB channels must be completely untouched.
            for (orig, after) in rgba_base
                .as_chunks::<4>()
                .0
                .iter()
                .zip(img.pixels.as_chunks::<4>().0.iter())
            {
                assert_eq!(orig[3], after[3], "alpha modified in {mode:?}");
                if orig[3] == 0 {
                    assert_eq!(orig, after, "transparent pixel RGB modified in {mode:?}");
                }
            }

            // Mutate RGB on all alpha == 0 pixels aggressively; extraction must stay intact.
            for px in img.pixels.as_chunks_mut::<4>().0 {
                if px[3] == 0 {
                    px[0] ^= 0xFF;
                    px[1] = px[1].wrapping_add(77);
                    px[2] = 0xAA;
                }
            }
            let extracted = extract_raw(&img, payload.len(), mode, None)
                .expect("diagonal rgba extract after alpha==0 RGB mutation");
            assert_eq!(extracted, payload, "alpha immunity failed for {mode:?}");
        }
    }

    #[test]
    fn test_extract_raw_validates_capacity_and_buffer_before_alloc() {
        let tiny_img = CoverImage {
            width: 4,
            height: 4,
            color_type: CoverColorType::Rgb8,
            pixels: vec![100u8; 4 * 4 * 3],
            chunks: PreservedPngChunks::default(),
            warnings: Vec::new(),
        };
        let key = [0x33u8; 32];

        // Requesting 1 GiB from a 4x4 cover must fail with InsufficientCapacity before allocating.
        for mode in [
            RawStegoMode::SequentialLsb,
            RawStegoMode::Diagonal1Lsb,
            RawStegoMode::Diagonal2Lsb,
            RawStegoMode::KeyedLsb,
            RawStegoMode::KeyedLsb2Lsb,
        ] {
            let opt_key = match mode {
                RawStegoMode::KeyedLsb | RawStegoMode::KeyedLsb2Lsb => Some(&key),
                _ => None,
            };
            assert!(
                matches!(
                    extract_raw(&tiny_img, 1 << 30, mode, opt_key),
                    Err(CoreError::InsufficientCapacity(_))
                ),
                "expected InsufficientCapacity for oversized extract_raw in {mode:?}"
            );
        }

        // Keyed extract without key fails cleanly before allocation.
        assert!(matches!(
            extract_raw(&tiny_img, 1, RawStegoMode::KeyedLsb, None),
            Err(CoreError::CryptoError(_))
        ));

        // Truncated pixel buffer rejected upfront by validate_cover_image on both embed_raw & extract_raw.
        let mut truncated = CoverImage {
            width: 4,
            height: 4,
            color_type: CoverColorType::Rgb8,
            pixels: vec![0u8; 4 * 4 * 3 - 1],
            chunks: PreservedPngChunks::default(),
            warnings: Vec::new(),
        };
        assert!(matches!(
            embed_raw(
                &mut truncated,
                b"x",
                RawStegoMode::Diagonal1Lsb,
                BitWriteMode::LsbReplacement,
                None,
                None,
            ),
            Err(CoreError::ImageDecode(_))
        ));
        assert!(matches!(
            extract_raw(&truncated, 1, RawStegoMode::Diagonal1Lsb, None),
            Err(CoreError::ImageDecode(_))
        ));
    }
}
