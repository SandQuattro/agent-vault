//! Frozen `v1` inner payload wire codecs (`Bip39Wallet`, `SecretText`, `File`, `ShamirShare`),
//! filename security sanitization, and shared capacity framing math.

use core::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::shamir::PNSH_OVERHEAD;
use crate::wallet;
use crate::{CoreError, CoreResult, MAX_UNCOMPRESSED_LEN};

/// Payload kind tag for [`Payload::Bip39Wallet`].
pub const PAYLOAD_KIND_WALLET: u8 = 1;
/// Payload kind tag for [`Payload::SecretText`].
pub const PAYLOAD_KIND_TEXT: u8 = 2;
/// Payload kind tag for [`Payload::File`].
pub const PAYLOAD_KIND_FILE: u8 = 3;
/// Payload kind tag for [`Payload::ShamirShare`].
pub const PAYLOAD_KIND_SHAMIR: u8 = 4;

/// Fixed byte overhead of [`Payload::ShamirShare`] (`vault_id(16) + threshold(1) + total(1) + index(1) + share_len(4)`).
pub const SHAMIR_PAYLOAD_OVERHEAD: usize = 23;

/// Total fixed Shamir byte overhead above `inner_data`: `SHAMIR_PAYLOAD_OVERHEAD (23) + PNSH_OVERHEAD (46) = 69`.
pub const TOTAL_SHAMIR_OVERHEAD: usize = SHAMIR_PAYLOAD_OVERHEAD + PNSH_OVERHEAD;

/// Maximum UTF-8 byte length of a BIP-39 optional passphrase.
pub const MAX_PASSPHRASE_LEN: usize = 1024;
/// Maximum UTF-8 byte length of a wallet or secret-text label.
pub const MAX_LABEL_LEN: usize = 256;
/// Maximum UTF-8 byte length of wallet notes.
pub const MAX_NOTES_LEN: usize = 16_384;
/// Maximum UTF-8 byte length of a sanitized embedded filename.
pub const MAX_FILENAME_LEN: usize = 255;

/// Minimum wire framing overhead of a `Bip39Wallet` payload (`entropy_len(4) + has_passphrase(1) + label_len(4) + notes_len(4)`).
pub const WALLET_MIN_FRAMING_OVERHEAD: u64 = 13;
/// Minimum wire framing overhead of a `SecretText` payload (`label_len(4) + text_len(4)`).
pub const TEXT_MIN_FRAMING_OVERHEAD: u64 = 8;
/// Minimum wire framing overhead of a `File` payload (`filename_len(4) + min_filename(1) + data_len(4)`).
pub const FILE_MIN_FRAMING_OVERHEAD: u64 = 9;

/// BIP-39 wallet vault payload (`kind = 1`).
///
/// All secret fields are zeroized on drop and redacted in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Bip39WalletPayload {
    /// Canonical BIP-39 entropy (`16 | 20 | 24 | 28 | 32` bytes).
    pub entropy: Vec<u8>,
    /// Optional BIP-39 25th-word passphrase, stored verbatim without NFKD mutation (`1..=1024` UTF-8 bytes when `Some`).
    pub passphrase: Option<String>,
    /// Optional human-readable label (`<= 256` UTF-8 bytes).
    pub label: String,
    /// Optional notes (`<= 16_384` UTF-8 bytes).
    pub notes: String,
}

impl fmt::Debug for Bip39WalletPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Bip39WalletPayload")
            .field("entropy_len", &self.entropy.len())
            .field("entropy", &"[REDACTED]")
            .field("has_passphrase", &self.passphrase.is_some())
            .field("passphrase", &"[REDACTED]")
            .field("label", &self.label)
            .field("notes_len", &self.notes.len())
            .field("notes", &"[REDACTED]")
            .finish()
    }
}

/// Arbitrary UTF-8 secret text payload (`kind = 2`).
///
/// Secret text is zeroized on drop and redacted in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SecretTextPayload {
    /// Optional human-readable label (`<= 256` UTF-8 bytes).
    pub label: String,
    /// Secret UTF-8 text (`<= MAX_UNCOMPRESSED_LEN` bytes).
    pub text: String,
}

impl fmt::Debug for SecretTextPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretTextPayload")
            .field("label", &self.label)
            .field("text_len", &self.text.len())
            .field("text", &"[REDACTED]")
            .finish()
    }
}

/// Arbitrary binary file payload with sanitized basename (`kind = 3`).
///
/// File bytes are zeroized on drop and redacted in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct FilePayload {
    /// Sanitized UTF-8 basename (`1..=255` bytes).
    pub filename: String,
    /// Raw file bytes (`<= MAX_UNCOMPRESSED_LEN` bytes).
    pub data: Vec<u8>,
}

impl fmt::Debug for FilePayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FilePayload")
            .field("filename", &self.filename)
            .field("data_len", &self.data.len())
            .field("data", &"[REDACTED]")
            .finish()
    }
}

/// Outer Shamir secret share payload (`kind = 4`).
///
/// Share bytes are zeroized on drop and redacted in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ShamirSharePayload {
    /// 16-byte CSPRNG vault identifier shared across all `total` shares of one split.
    pub vault_id: [u8; 16],
    /// Recovery threshold `M` (`2 <= threshold <= total <= 255`).
    pub threshold: u8,
    /// Total shares `N` (`threshold <= total <= 255`).
    pub total: u8,
    /// 1-based share evaluation index (`1 <= index <= total`).
    pub index: u8,
    /// Raw Shamir share bytes (`>= PNSH_OVERHEAD (46)`, `<= MAX_UNCOMPRESSED_LEN`).
    pub share_bytes: Vec<u8>,
}

impl fmt::Debug for ShamirSharePayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShamirSharePayload")
            .field("vault_id_len", &self.vault_id.len())
            .field("threshold", &self.threshold)
            .field("total", &self.total)
            .field("index", &self.index)
            .field("share_len", &self.share_bytes.len())
            .field("share_bytes", &"[REDACTED]")
            .finish()
    }
}

/// Frozen `v1` Pentimento inner vault payload.
///
/// Zeroized on drop and redacted in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub enum Payload {
    /// BIP-39 cryptocurrency wallet backup (`kind = 1`).
    Bip39Wallet(Bip39WalletPayload),
    /// Arbitrary UTF-8 secret text (`kind = 2`).
    SecretText(SecretTextPayload),
    /// Arbitrary binary file (`kind = 3`).
    File(FilePayload),
    /// M-of-N Shamir share wrapper (`kind = 4`).
    ShamirShare(ShamirSharePayload),
}

impl fmt::Debug for Payload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bip39Wallet(v) => f.debug_tuple("Bip39Wallet").field(v).finish(),
            Self::SecretText(v) => f.debug_tuple("SecretText").field(v).finish(),
            Self::File(v) => f.debug_tuple("File").field(v).finish(),
            Self::ShamirShare(v) => f.debug_tuple("ShamirShare").field(v).finish(),
        }
    }
}

/// Returns `true` for ASCII/C1 control characters (`U+0000..=U+001F`, `U+007F..=U+009F`)
/// and Unicode bidirectional override/isolate/mark characters used in filename spoofing.
fn is_forbidden_filename_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

/// Returns `true` if `name` (or its stem before the first `.`, ignoring trailing spaces)
/// matches a case-insensitive Windows reserved device name (`CON`, `PRN`, `AUX`, `NUL`,
/// `COM1`..=`COM9`, `LPT1`..=`LPT9`).
fn is_windows_reserved_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Validates a basename strictly (no path separators, no drive prefix, no control or bidi
/// characters, no `.`/`..`, no trailing `.` or `' '`, no Windows reserved device names,
/// and byte length in `1..=255`).
fn validate_strict_basename(name: &str) -> CoreResult<()> {
    if name.is_empty() {
        return Err(CoreError::InvalidFilename(
            "filename cannot be empty".into(),
        ));
    }
    if name.len() > MAX_FILENAME_LEN {
        return Err(CoreError::InvalidFilename(format!(
            "filename length {} exceeds maximum of {MAX_FILENAME_LEN} bytes",
            name.len()
        )));
    }
    if name == "." || name == ".." {
        return Err(CoreError::InvalidFilename(
            "relative directory names '.' and '..' are not allowed".into(),
        ));
    }
    if name.contains('/') || name.contains('\\') {
        return Err(CoreError::InvalidFilename(
            "filename must not contain '/' or '\\' path separators".into(),
        ));
    }
    if name.chars().any(is_forbidden_filename_char) {
        return Err(CoreError::InvalidFilename(
            "filename must not contain control or Unicode bidirectional characters".into(),
        ));
    }
    let bytes = name.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(CoreError::InvalidFilename(
            "filename must not contain a Windows drive prefix".into(),
        ));
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Err(CoreError::InvalidFilename(
            "filename must not end with '.' or space".into(),
        ));
    }
    if is_windows_reserved_device_name(name) {
        return Err(CoreError::InvalidFilename(
            "filename must not use a Windows reserved device name".into(),
        ));
    }
    Ok(())
}

/// Strips any `/` or `\` path prefix from `raw` and validates the resulting basename against
/// strict cross-platform filename security rules.
pub fn sanitize_filename(raw: &str) -> CoreResult<String> {
    if raw.chars().any(is_forbidden_filename_char) {
        return Err(CoreError::InvalidFilename(
            "filename must not contain control or Unicode bidirectional characters".into(),
        ));
    }
    let basename = match raw.rsplit_once(['/', '\\']) {
        Some((_, tail)) => tail,
        None => raw,
    };
    validate_strict_basename(basename)?;
    Ok(basename.to_owned())
}

/// Helper to push a `u32 LE` length-prefixed byte slice into `out`.
fn write_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) -> CoreResult<()> {
    let len = u32::try_from(bytes.len()).map_err(|_| CoreError::PayloadTooLarge {
        size: bytes.len() as u64,
        max: u64::from(MAX_UNCOMPRESSED_LEN),
    })?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// Bounds-checked little-endian wire cursor over a payload byte slice.
struct WireReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> &'a [u8] {
        &self.bytes[self.pos..]
    }

    fn read_u8(&mut self, field: &str) -> CoreResult<u8> {
        let Some(&b) = self.remaining().first() else {
            return Err(CoreError::InvalidPayload(format!(
                "unexpected end of payload while reading {field}"
            )));
        };
        self.pos += 1;
        Ok(b)
    }

    fn read_u32_le(&mut self, field: &str) -> CoreResult<u32> {
        let slice = self.read_exact(4, field)?;
        Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    fn read_array<const N: usize>(&mut self, field: &str) -> CoreResult<[u8; N]> {
        let slice = self.read_exact(N, field)?;
        let mut arr = [0u8; N];
        arr.copy_from_slice(slice);
        Ok(arr)
    }

    fn read_exact(&mut self, len: usize, field: &str) -> CoreResult<&'a [u8]> {
        let rem = self.remaining();
        if rem.len() < len {
            return Err(CoreError::InvalidPayload(format!(
                "truncated payload while reading {field}: need {len} byte(s), {} remaining",
                rem.len()
            )));
        }
        let slice = &rem[..len];
        self.pos += len;
        Ok(slice)
    }

    fn read_len_prefixed_bytes(&mut self, max_len: u32, field: &str) -> CoreResult<&'a [u8]> {
        let len_u32 = self.read_u32_le(field)?;
        if len_u32 > max_len {
            if max_len == MAX_UNCOMPRESSED_LEN {
                return Err(CoreError::PayloadTooLarge {
                    size: u64::from(len_u32),
                    max: u64::from(MAX_UNCOMPRESSED_LEN),
                });
            }
            return Err(CoreError::InvalidPayload(format!(
                "{field} length {len_u32} exceeds maximum of {max_len} bytes"
            )));
        }
        let len = usize::try_from(len_u32)
            .map_err(|_| CoreError::InvalidPayload(format!("{field} length overflows usize")))?;
        self.read_exact(len, field)
    }

    fn read_utf8(&mut self, max_len: u32, field: &str) -> CoreResult<&'a str> {
        let raw = self.read_len_prefixed_bytes(max_len, field)?;
        core::str::from_utf8(raw)
            .map_err(|_| CoreError::InvalidPayload(format!("{field} is not valid UTF-8")))
    }

    fn ensure_eof(&self) -> CoreResult<()> {
        let rem = self.remaining().len();
        if rem != 0 {
            return Err(CoreError::InvalidPayload(format!(
                "unexpected {rem} trailing byte(s) after payload"
            )));
        }
        Ok(())
    }
}

impl Payload {
    /// Returns the frozen `v1` wire payload kind tag (`1..=4`).
    #[must_use]
    pub const fn kind(&self) -> u8 {
        match self {
            Self::Bip39Wallet(_) => PAYLOAD_KIND_WALLET,
            Self::SecretText(_) => PAYLOAD_KIND_TEXT,
            Self::File(_) => PAYLOAD_KIND_FILE,
            Self::ShamirShare(_) => PAYLOAD_KIND_SHAMIR,
        }
    }

    /// Serializes this payload into its canonical frozen `v1` `u32 LE`-framed byte representation.
    pub fn encode(&self) -> CoreResult<Zeroizing<Vec<u8>>> {
        match self {
            Self::Bip39Wallet(w) => {
                if !wallet::is_valid_entropy_len(w.entropy.len()) {
                    return Err(CoreError::InvalidPayload(format!(
                        "invalid BIP-39 entropy length {} (expected 16, 20, 24, 28, or 32)",
                        w.entropy.len()
                    )));
                }
                if let Some(pp) = &w.passphrase {
                    if pp.is_empty() {
                        return Err(CoreError::InvalidPayload(
                            "BIP-39 passphrase cannot be Some(\"\"); use None when absent".into(),
                        ));
                    }
                    if pp.len() > MAX_PASSPHRASE_LEN {
                        return Err(CoreError::InvalidPayload(format!(
                            "BIP-39 passphrase length {} exceeds maximum of {MAX_PASSPHRASE_LEN} bytes",
                            pp.len()
                        )));
                    }
                }
                if w.label.len() > MAX_LABEL_LEN {
                    return Err(CoreError::InvalidPayload(format!(
                        "wallet label length {} exceeds maximum of {MAX_LABEL_LEN} bytes",
                        w.label.len()
                    )));
                }
                if w.notes.len() > MAX_NOTES_LEN {
                    return Err(CoreError::InvalidPayload(format!(
                        "wallet notes length {} exceeds maximum of {MAX_NOTES_LEN} bytes",
                        w.notes.len()
                    )));
                }

                let pp_extra = w.passphrase.as_ref().map_or(0, |pp| 4 + pp.len());
                let total_len =
                    4 + w.entropy.len() + 1 + pp_extra + 4 + w.label.len() + 4 + w.notes.len();
                let mut out = Zeroizing::new(Vec::with_capacity(total_len));
                write_len_prefixed(&mut out, &w.entropy)?;
                match &w.passphrase {
                    None => out.push(0u8),
                    Some(pp) => {
                        out.push(1u8);
                        write_len_prefixed(&mut out, pp.as_bytes())?;
                    }
                }
                write_len_prefixed(&mut out, w.label.as_bytes())?;
                write_len_prefixed(&mut out, w.notes.as_bytes())?;
                Ok(out)
            }
            Self::SecretText(t) => {
                if t.label.len() > MAX_LABEL_LEN {
                    return Err(CoreError::InvalidPayload(format!(
                        "secret text label length {} exceeds maximum of {MAX_LABEL_LEN} bytes",
                        t.label.len()
                    )));
                }
                if (t.text.len() as u64) > u64::from(MAX_UNCOMPRESSED_LEN) {
                    return Err(CoreError::PayloadTooLarge {
                        size: t.text.len() as u64,
                        max: u64::from(MAX_UNCOMPRESSED_LEN),
                    });
                }

                let mut out = Zeroizing::new(Vec::with_capacity(8 + t.label.len() + t.text.len()));
                write_len_prefixed(&mut out, t.label.as_bytes())?;
                write_len_prefixed(&mut out, t.text.as_bytes())?;
                Ok(out)
            }
            Self::File(f) => {
                validate_strict_basename(&f.filename)?;
                if (f.data.len() as u64) > u64::from(MAX_UNCOMPRESSED_LEN) {
                    return Err(CoreError::PayloadTooLarge {
                        size: f.data.len() as u64,
                        max: u64::from(MAX_UNCOMPRESSED_LEN),
                    });
                }

                let mut out =
                    Zeroizing::new(Vec::with_capacity(8 + f.filename.len() + f.data.len()));
                write_len_prefixed(&mut out, f.filename.as_bytes())?;
                write_len_prefixed(&mut out, &f.data)?;
                Ok(out)
            }
            Self::ShamirShare(s) => {
                if s.threshold < 2 || s.threshold > s.total {
                    return Err(CoreError::InvalidShamirParams {
                        threshold: s.threshold,
                        total: s.total,
                    });
                }
                if s.index == 0 || s.index > s.total {
                    return Err(CoreError::InvalidPayload(format!(
                        "invalid Shamir share index {} for total {}",
                        s.index, s.total
                    )));
                }
                if s.share_bytes.len() < PNSH_OVERHEAD {
                    return Err(CoreError::InvalidPayload(format!(
                        "Shamir share length {} is below minimum PNSH overhead ({PNSH_OVERHEAD})",
                        s.share_bytes.len()
                    )));
                }
                if (s.share_bytes.len() as u64) > u64::from(MAX_UNCOMPRESSED_LEN) {
                    return Err(CoreError::PayloadTooLarge {
                        size: s.share_bytes.len() as u64,
                        max: u64::from(MAX_UNCOMPRESSED_LEN),
                    });
                }

                let mut out = Zeroizing::new(Vec::with_capacity(
                    SHAMIR_PAYLOAD_OVERHEAD + s.share_bytes.len(),
                ));
                out.extend_from_slice(&s.vault_id);
                out.push(s.threshold);
                out.push(s.total);
                out.push(s.index);
                write_len_prefixed(&mut out, &s.share_bytes)?;
                Ok(out)
            }
        }
    }

    /// Deserializes a frozen `v1` payload of `kind`, validating all bounds, UTF-8 strings,
    /// filename security rules, and rejecting trailing bytes.
    pub fn decode(kind: u8, bytes: &[u8]) -> CoreResult<Self> {
        let mut reader = WireReader::new(bytes);

        let payload = match kind {
            PAYLOAD_KIND_WALLET => {
                let entropy_slice = reader.read_len_prefixed_bytes(32, "entropy")?;
                if !wallet::is_valid_entropy_len(entropy_slice.len()) {
                    return Err(CoreError::InvalidPayload(format!(
                        "invalid BIP-39 entropy length {} (expected 16, 20, 24, 28, or 32)",
                        entropy_slice.len()
                    )));
                }
                let has_passphrase = reader.read_u8("has_passphrase")?;
                let passphrase_slice = match has_passphrase {
                    0 => None,
                    1 => {
                        let pp = reader.read_utf8(MAX_PASSPHRASE_LEN as u32, "passphrase")?;
                        if pp.is_empty() {
                            return Err(CoreError::InvalidPayload(
                                "has_passphrase=1 requires non-empty passphrase (1..=1024 bytes)"
                                    .into(),
                            ));
                        }
                        Some(pp)
                    }
                    tag => {
                        return Err(CoreError::InvalidPayload(format!(
                            "invalid has_passphrase tag {tag} (expected 0 or 1)"
                        )));
                    }
                };
                let label_slice = reader.read_utf8(MAX_LABEL_LEN as u32, "label")?;
                let notes_slice = reader.read_utf8(MAX_NOTES_LEN as u32, "notes")?;
                reader.ensure_eof()?;

                Self::Bip39Wallet(Bip39WalletPayload {
                    entropy: entropy_slice.to_vec(),
                    passphrase: passphrase_slice.map(str::to_owned),
                    label: label_slice.to_owned(),
                    notes: notes_slice.to_owned(),
                })
            }
            PAYLOAD_KIND_TEXT => {
                let label_slice = reader.read_utf8(MAX_LABEL_LEN as u32, "label")?;
                let text_slice = reader.read_utf8(MAX_UNCOMPRESSED_LEN, "text")?;
                reader.ensure_eof()?;

                Self::SecretText(SecretTextPayload {
                    label: label_slice.to_owned(),
                    text: text_slice.to_owned(),
                })
            }
            PAYLOAD_KIND_FILE => {
                let filename_len = reader.read_u32_le("filename")?;
                if filename_len == 0 || filename_len > MAX_FILENAME_LEN as u32 {
                    return Err(CoreError::InvalidFilename(format!(
                        "filename length {filename_len} out of allowed range 1..={MAX_FILENAME_LEN}"
                    )));
                }
                let filename_len_usize = usize::try_from(filename_len).map_err(|_| {
                    CoreError::InvalidFilename("filename length overflows usize".into())
                })?;
                let filename_raw = reader.read_exact(filename_len_usize, "filename")?;
                let filename_str = core::str::from_utf8(filename_raw)
                    .map_err(|_| CoreError::InvalidPayload("filename is not valid UTF-8".into()))?;
                validate_strict_basename(filename_str)?;

                let data_slice = reader.read_len_prefixed_bytes(MAX_UNCOMPRESSED_LEN, "data")?;
                reader.ensure_eof()?;

                Self::File(FilePayload {
                    filename: filename_str.to_owned(),
                    data: data_slice.to_vec(),
                })
            }
            PAYLOAD_KIND_SHAMIR => {
                let vault_id = reader.read_array::<16>("vault_id")?;
                let threshold = reader.read_u8("threshold")?;
                let total = reader.read_u8("total")?;
                let index = reader.read_u8("index")?;
                if threshold < 2 || threshold > total {
                    return Err(CoreError::InvalidShamirParams { threshold, total });
                }
                if index == 0 || index > total {
                    return Err(CoreError::InvalidPayload(format!(
                        "invalid Shamir share index {index} for total {total}"
                    )));
                }
                let share_slice =
                    reader.read_len_prefixed_bytes(MAX_UNCOMPRESSED_LEN, "share_bytes")?;
                if share_slice.len() < PNSH_OVERHEAD {
                    return Err(CoreError::InvalidPayload(format!(
                        "Shamir share length {} is below minimum PNSH overhead ({PNSH_OVERHEAD})",
                        share_slice.len()
                    )));
                }
                reader.ensure_eof()?;

                Self::ShamirShare(ShamirSharePayload {
                    vault_id,
                    threshold,
                    total,
                    index,
                    share_bytes: share_slice.to_vec(),
                })
            }
            other => {
                return Err(CoreError::InvalidPayload(format!(
                    "unknown payload kind: {other} (expected 1..=4)"
                )));
            }
        };

        Ok(payload)
    }
}

/// Computes the maximum uncompressed raw secret byte capacity for a cover image with
/// `usable_body` Stage B bytes, target payload `kind`, and optional Shamir splitting (`shamir`).
#[must_use]
pub fn max_raw_secret_bytes(usable_body: u64, kind: u8, shamir: bool) -> u64 {
    let available = if shamir {
        if kind == PAYLOAD_KIND_SHAMIR {
            return 0;
        }
        usable_body.saturating_sub(TOTAL_SHAMIR_OVERHEAD as u64)
    } else {
        usable_body
    };

    let framing = match kind {
        PAYLOAD_KIND_WALLET => WALLET_MIN_FRAMING_OVERHEAD,
        PAYLOAD_KIND_TEXT => TEXT_MIN_FRAMING_OVERHEAD,
        PAYLOAD_KIND_FILE => FILE_MIN_FRAMING_OVERHEAD,
        PAYLOAD_KIND_SHAMIR => SHAMIR_PAYLOAD_OVERHEAD as u64,
        _ => return 0,
    };

    available
        .saturating_sub(framing)
        .min(u64::from(MAX_UNCOMPRESSED_LEN))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CoreError;

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn test_payload_golden_byte_vectors() {
        // 1. Bip39Wallet with has_passphrase = 0 (ZERO following passphrase length bytes).
        let wallet_no_pp = Payload::Bip39Wallet(Bip39WalletPayload {
            entropy: vec![0x11; 16],
            passphrase: None,
            label: "cold".into(),
            notes: "vault".into(),
        });
        let mut expected_no_pp = Vec::new();
        expected_no_pp.extend_from_slice(&16u32.to_le_bytes());
        expected_no_pp.extend_from_slice(&[0x11; 16]);
        expected_no_pp.push(0u8); // has_passphrase = 0, no length prefix follows!
        expected_no_pp.extend_from_slice(&4u32.to_le_bytes());
        expected_no_pp.extend_from_slice(b"cold");
        expected_no_pp.extend_from_slice(&5u32.to_le_bytes());
        expected_no_pp.extend_from_slice(b"vault");

        let encoded = wallet_no_pp
            .encode()
            .expect("encode wallet without passphrase");
        assert_eq!(wallet_no_pp.kind(), PAYLOAD_KIND_WALLET);
        assert_eq!(encoded.as_slice(), expected_no_pp.as_slice());
        assert_eq!(
            Payload::decode(PAYLOAD_KIND_WALLET, &encoded)
                .expect("decode wallet without passphrase"),
            wallet_no_pp
        );

        // 2. Bip39Wallet with has_passphrase = 1, stored verbatim without NFKD mutation.
        // U+00E9 (NFC 'é') must remain 2 bytes [0xC3, 0xA9], NOT NFKD decomposed [0x65, 0xCC, 0x81].
        let verbatim_pp = "caf\u{00E9}!";
        let wallet_with_pp = Payload::Bip39Wallet(Bip39WalletPayload {
            entropy: vec![0x22; 32],
            passphrase: Some(verbatim_pp.into()),
            label: String::new(),
            notes: String::new(),
        });
        let mut expected_with_pp = Vec::new();
        expected_with_pp.extend_from_slice(&32u32.to_le_bytes());
        expected_with_pp.extend_from_slice(&[0x22; 32]);
        expected_with_pp.push(1u8);
        expected_with_pp.extend_from_slice(&(verbatim_pp.len() as u32).to_le_bytes());
        expected_with_pp.extend_from_slice(verbatim_pp.as_bytes());
        expected_with_pp.extend_from_slice(&0u32.to_le_bytes());
        expected_with_pp.extend_from_slice(&0u32.to_le_bytes());

        let encoded = wallet_with_pp
            .encode()
            .expect("encode wallet with passphrase");
        assert_eq!(encoded.as_slice(), expected_with_pp.as_slice());
        let decoded =
            Payload::decode(PAYLOAD_KIND_WALLET, &encoded).expect("decode wallet with pp");
        assert_eq!(decoded, wallet_with_pp);
        if let Payload::Bip39Wallet(w) = &decoded {
            assert_eq!(w.passphrase.as_deref(), Some(verbatim_pp));
            assert_eq!(w.passphrase.as_deref().unwrap().as_bytes(), b"caf\xC3\xA9!");
        }

        // 3. SecretText golden bytes.
        let text = Payload::SecretText(SecretTextPayload {
            label: "api".into(),
            text: "top-secret-token".into(),
        });
        let mut expected_text = Vec::new();
        expected_text.extend_from_slice(&3u32.to_le_bytes());
        expected_text.extend_from_slice(b"api");
        expected_text.extend_from_slice(&16u32.to_le_bytes());
        expected_text.extend_from_slice(b"top-secret-token");

        let encoded = text.encode().expect("encode secret text");
        assert_eq!(text.kind(), PAYLOAD_KIND_TEXT);
        assert_eq!(encoded.as_slice(), expected_text.as_slice());
        assert_eq!(
            Payload::decode(PAYLOAD_KIND_TEXT, &encoded).expect("decode secret text"),
            text
        );

        // 4. File golden bytes.
        let file = Payload::File(FilePayload {
            filename: "keys.bin".into(),
            data: vec![0xDE, 0xAD, 0xBE, 0xEF],
        });
        let mut expected_file = Vec::new();
        expected_file.extend_from_slice(&8u32.to_le_bytes());
        expected_file.extend_from_slice(b"keys.bin");
        expected_file.extend_from_slice(&4u32.to_le_bytes());
        expected_file.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

        let encoded = file.encode().expect("encode file");
        assert_eq!(file.kind(), PAYLOAD_KIND_FILE);
        assert_eq!(encoded.as_slice(), expected_file.as_slice());
        assert_eq!(
            Payload::decode(PAYLOAD_KIND_FILE, &encoded).expect("decode file"),
            file
        );

        // 5. ShamirShare golden bytes (exact 23-byte fixed overhead).
        let vault_id = [0xA5u8; 16];
        let share_bytes = vec![0x5Au8; PNSH_OVERHEAD];
        let share = Payload::ShamirShare(ShamirSharePayload {
            vault_id,
            threshold: 2,
            total: 3,
            index: 2,
            share_bytes: share_bytes.clone(),
        });
        let mut expected_share = Vec::new();
        expected_share.extend_from_slice(&vault_id);
        expected_share.push(2u8);
        expected_share.push(3u8);
        expected_share.push(2u8);
        expected_share.extend_from_slice(&(PNSH_OVERHEAD as u32).to_le_bytes());
        expected_share.extend_from_slice(&share_bytes);
        assert_eq!(
            expected_share.len(),
            SHAMIR_PAYLOAD_OVERHEAD + PNSH_OVERHEAD
        );
        assert_eq!(TOTAL_SHAMIR_OVERHEAD, 69);

        let encoded = share.encode().expect("encode shamir share");
        assert_eq!(share.kind(), PAYLOAD_KIND_SHAMIR);
        assert_eq!(encoded.as_slice(), expected_share.as_slice());
        assert_eq!(
            Payload::decode(PAYLOAD_KIND_SHAMIR, &encoded).expect("decode shamir share"),
            share
        );

        // --- Negative validation cases ---

        // Reject has_passphrase > 1.
        let mut bad_tag = expected_no_pp.clone();
        bad_tag[4 + 16] = 2u8;
        assert!(matches!(
            Payload::decode(PAYLOAD_KIND_WALLET, &bad_tag),
            Err(CoreError::InvalidPayload(_))
        ));

        // Reject Some("") on encode and has_passphrase=1 with len=0 on decode.
        let empty_pp = Payload::Bip39Wallet(Bip39WalletPayload {
            entropy: vec![0x11; 16],
            passphrase: Some(String::new()),
            label: String::new(),
            notes: String::new(),
        });
        assert!(matches!(
            empty_pp.encode(),
            Err(CoreError::InvalidPayload(_))
        ));

        let mut wire_empty_pp = Vec::new();
        wire_empty_pp.extend_from_slice(&16u32.to_le_bytes());
        wire_empty_pp.extend_from_slice(&[0x11; 16]);
        wire_empty_pp.push(1u8);
        wire_empty_pp.extend_from_slice(&0u32.to_le_bytes());
        wire_empty_pp.extend_from_slice(&0u32.to_le_bytes());
        wire_empty_pp.extend_from_slice(&0u32.to_le_bytes());
        assert!(matches!(
            Payload::decode(PAYLOAD_KIND_WALLET, &wire_empty_pp),
            Err(CoreError::InvalidPayload(_))
        ));

        // Reject invalid UTF-8 on decode.
        let mut bad_utf8_text = Vec::new();
        bad_utf8_text.extend_from_slice(&0u32.to_le_bytes());
        bad_utf8_text.extend_from_slice(&2u32.to_le_bytes());
        bad_utf8_text.extend_from_slice(&[0xFF, 0xFE]);
        assert!(matches!(
            Payload::decode(PAYLOAD_KIND_TEXT, &bad_utf8_text),
            Err(CoreError::InvalidPayload(_))
        ));

        // Reject field cap violations on encode and decode: label > 256, notes > 16384, passphrase > 1024.
        let bad_label = Payload::Bip39Wallet(Bip39WalletPayload {
            entropy: vec![0x11; 16],
            passphrase: None,
            label: "a".repeat(MAX_LABEL_LEN + 1),
            notes: String::new(),
        });
        assert!(matches!(
            bad_label.encode(),
            Err(CoreError::InvalidPayload(_))
        ));

        let bad_notes = Payload::Bip39Wallet(Bip39WalletPayload {
            entropy: vec![0x11; 16],
            passphrase: None,
            label: String::new(),
            notes: "n".repeat(MAX_NOTES_LEN + 1),
        });
        assert!(matches!(
            bad_notes.encode(),
            Err(CoreError::InvalidPayload(_))
        ));

        let bad_pp = Payload::Bip39Wallet(Bip39WalletPayload {
            entropy: vec![0x11; 16],
            passphrase: Some("p".repeat(MAX_PASSPHRASE_LEN + 1)),
            label: String::new(),
            notes: String::new(),
        });
        assert!(matches!(bad_pp.encode(), Err(CoreError::InvalidPayload(_))));

        // Wire-level cap violations on decode.
        let mut wire_bad_label = Vec::new();
        wire_bad_label.extend_from_slice(&((MAX_LABEL_LEN + 1) as u32).to_le_bytes());
        wire_bad_label.extend_from_slice(&vec![b'a'; MAX_LABEL_LEN + 1]);
        wire_bad_label.extend_from_slice(&0u32.to_le_bytes());
        assert!(matches!(
            Payload::decode(PAYLOAD_KIND_TEXT, &wire_bad_label),
            Err(CoreError::InvalidPayload(_))
        ));

        let mut wire_bad_notes = Vec::new();
        wire_bad_notes.extend_from_slice(&16u32.to_le_bytes());
        wire_bad_notes.extend_from_slice(&[0x11; 16]);
        wire_bad_notes.push(0u8);
        wire_bad_notes.extend_from_slice(&0u32.to_le_bytes());
        wire_bad_notes.extend_from_slice(&((MAX_NOTES_LEN + 1) as u32).to_le_bytes());
        wire_bad_notes.extend_from_slice(&vec![b'n'; MAX_NOTES_LEN + 1]);
        assert!(matches!(
            Payload::decode(PAYLOAD_KIND_WALLET, &wire_bad_notes),
            Err(CoreError::InvalidPayload(_))
        ));

        let mut wire_bad_pp = Vec::new();
        wire_bad_pp.extend_from_slice(&16u32.to_le_bytes());
        wire_bad_pp.extend_from_slice(&[0x11; 16]);
        wire_bad_pp.push(1u8);
        wire_bad_pp.extend_from_slice(&((MAX_PASSPHRASE_LEN + 1) as u32).to_le_bytes());
        wire_bad_pp.extend_from_slice(&vec![b'p'; MAX_PASSPHRASE_LEN + 1]);
        wire_bad_pp.extend_from_slice(&0u32.to_le_bytes());
        wire_bad_pp.extend_from_slice(&0u32.to_le_bytes());
        assert!(matches!(
            Payload::decode(PAYLOAD_KIND_WALLET, &wire_bad_pp),
            Err(CoreError::InvalidPayload(_))
        ));

        // Reject trailing bytes for every payload kind.
        for (kind, mut bytes) in [
            (PAYLOAD_KIND_WALLET, expected_no_pp),
            (PAYLOAD_KIND_TEXT, expected_text),
            (PAYLOAD_KIND_FILE, expected_file),
            (PAYLOAD_KIND_SHAMIR, expected_share),
        ] {
            bytes.push(0x00);
            assert!(
                matches!(
                    Payload::decode(kind, &bytes),
                    Err(CoreError::InvalidPayload(_))
                ),
                "trailing byte must be rejected for kind {kind}"
            );
        }

        // Reject bad Shamir parameters & short share_bytes.
        let short_share = Payload::ShamirShare(ShamirSharePayload {
            vault_id,
            threshold: 2,
            total: 3,
            index: 1,
            share_bytes: vec![0u8; PNSH_OVERHEAD - 1],
        });
        assert!(matches!(
            short_share.encode(),
            Err(CoreError::InvalidPayload(_))
        ));

        let bad_threshold = Payload::ShamirShare(ShamirSharePayload {
            vault_id,
            threshold: 1,
            total: 3,
            index: 1,
            share_bytes: vec![0u8; PNSH_OVERHEAD],
        });
        assert!(matches!(
            bad_threshold.encode(),
            Err(CoreError::InvalidShamirParams {
                threshold: 1,
                total: 3
            })
        ));

        let bad_index = Payload::ShamirShare(ShamirSharePayload {
            vault_id,
            threshold: 2,
            total: 3,
            index: 4,
            share_bytes: vec![0u8; PNSH_OVERHEAD],
        });
        assert!(matches!(
            bad_index.encode(),
            Err(CoreError::InvalidPayload(_))
        ));

        // Reject unknown payload kind.
        assert!(matches!(
            Payload::decode(0, &[]),
            Err(CoreError::InvalidPayload(_))
        ));
        assert!(matches!(
            Payload::decode(5, &[]),
            Err(CoreError::InvalidPayload(_))
        ));

        // Reject non-canonical BIP-39 entropy lengths (e.g. 22 bytes) on encode and decode.
        let bad_ent = Payload::Bip39Wallet(Bip39WalletPayload {
            entropy: vec![0x33; 22],
            passphrase: None,
            label: String::new(),
            notes: String::new(),
        });
        assert!(matches!(
            bad_ent.encode(),
            Err(CoreError::InvalidPayload(_))
        ));
        let mut wire_bad_ent = Vec::new();
        wire_bad_ent.extend_from_slice(&22u32.to_le_bytes());
        wire_bad_ent.extend_from_slice(&[0x33; 22]);
        wire_bad_ent.push(0u8);
        wire_bad_ent.extend_from_slice(&0u32.to_le_bytes());
        wire_bad_ent.extend_from_slice(&0u32.to_le_bytes());
        assert!(matches!(
            Payload::decode(PAYLOAD_KIND_WALLET, &wire_bad_ent),
            Err(CoreError::InvalidPayload(_))
        ));

        // Reject malicious huge length prefixes without panicking or OOM.
        let huge_len = u32::MAX.to_le_bytes();
        let mut huge_text = Vec::new();
        huge_text.extend_from_slice(&0u32.to_le_bytes());
        huge_text.extend_from_slice(&huge_len);
        assert!(matches!(
            Payload::decode(PAYLOAD_KIND_TEXT, &huge_text),
            Err(CoreError::PayloadTooLarge { .. })
        ));
        assert!(matches!(
            Payload::decode(PAYLOAD_KIND_FILE, &huge_len),
            Err(CoreError::InvalidFilename(_))
        ));

        // Reject truncated buffers cleanly.
        assert!(matches!(
            Payload::decode(PAYLOAD_KIND_WALLET, &[16, 0, 0, 0, 1, 2]),
            Err(CoreError::InvalidPayload(_))
        ));
        assert!(matches!(
            Payload::decode(PAYLOAD_KIND_SHAMIR, &[0u8; 10]),
            Err(CoreError::InvalidPayload(_))
        ));

        // File encode rejects unsanitized path with separator.
        let unsanitized_file = Payload::File(FilePayload {
            filename: "/etc/passwd".into(),
            data: vec![1, 2, 3],
        });
        assert!(matches!(
            unsanitized_file.encode(),
            Err(CoreError::InvalidFilename(_))
        ));

        // Compile-time check that all secret-bearing payload types implement ZeroizeOnDrop.
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<Bip39WalletPayload>();
        assert_zeroize_on_drop::<SecretTextPayload>();
        assert_zeroize_on_drop::<FilePayload>();
        assert_zeroize_on_drop::<ShamirSharePayload>();
        assert_zeroize_on_drop::<Payload>();
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn test_sanitize_filename_security() {
        // Strips POSIX and Windows path prefixes cleanly.
        assert_eq!(sanitize_filename("/a/b/doc.pdf").unwrap(), "doc.pdf");
        assert_eq!(sanitize_filename(r"C:\dir\doc.pdf").unwrap(), "doc.pdf");
        assert_eq!(sanitize_filename(r"C:\doc.pdf").unwrap(), "doc.pdf");
        assert_eq!(
            sanitize_filename("C:/dir/sub/report.tar.gz").unwrap(),
            "report.tar.gz"
        );
        assert_eq!(
            sanitize_filename("../nested/secret.bin").unwrap(),
            "secret.bin"
        );
        assert_eq!(
            sanitize_filename("plain-file_01.txt").unwrap(),
            "plain-file_01.txt"
        );
        assert_eq!(sanitize_filename("console.txt").unwrap(), "console.txt");
        assert_eq!(sanitize_filename("com10.bin").unwrap(), "com10.bin");
        assert_eq!(sanitize_filename("my_nul.txt").unwrap(), "my_nul.txt");
        assert_eq!(sanitize_filename(&"x".repeat(255)).unwrap().len(), 255);

        // Rejects unsafe filenames (including C1 control chars, Unicode bidi overrides/isolates,
        // and Windows reserved device names).
        let rejected = [
            "",
            ".",
            "..",
            "/a/b/.",
            "/a/b/..",
            "/a/b/",
            r"C:\",
            "a\0b",
            "file.",
            "file ",
            "C:",
            "c:",
            "C:secret.txt",
            "bad\nname.txt",
            "bad\rname.txt",
            "bad\tname.txt",
            "bad\x1Fname.txt",
            "bad\x7Fname.txt",
            "bad\u{0085}name.txt",
            "bad\u{009F}name.txt",
            "gpj.\u{202E}exe",
            "bad\u{200E}name.txt",
            "bad\u{200F}name.txt",
            "bad\u{2066}name.txt",
            "bad\u{061C}name.txt",
            "CON",
            "con",
            "Con.txt",
            "PRN.bin",
            "AUX",
            "nul.png",
            "COM1",
            "com9.tar.gz",
            "LPT1",
            "lpt9 .bin",
            "/dir/NUL.txt",
            &"x".repeat(256),
        ];
        for bad in rejected {
            assert!(
                matches!(sanitize_filename(bad), Err(CoreError::InvalidFilename(_))),
                "expected sanitize_filename({bad:?}) to be rejected"
            );
        }

        // Strict basename check on File payload decode rejects embedded `/` or `\` or `C:`.
        for bad_wire_name in ["/a/b/doc.pdf", r"C:\dir\doc.pdf", "a/b", r"a\b", "C:", ".."] {
            let mut wire = Vec::new();
            wire.extend_from_slice(&(bad_wire_name.len() as u32).to_le_bytes());
            wire.extend_from_slice(bad_wire_name.as_bytes());
            wire.extend_from_slice(&0u32.to_le_bytes());
            assert!(
                matches!(
                    Payload::decode(PAYLOAD_KIND_FILE, &wire),
                    Err(CoreError::InvalidFilename(_))
                ),
                "expected decode to reject unsafe wire filename {bad_wire_name:?}"
            );
        }
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn test_payload_debug_redacted() {
        let wallet = Payload::Bip39Wallet(Bip39WalletPayload {
            entropy: b"SECRET_ENTROPY16".to_vec(),
            passphrase: Some("SUPER_SECRET_PASSPHRASE_25TH".into()),
            label: "visible-label".into(),
            notes: "SECRET_RECOVERY_NOTES_XYZ".into(),
        });
        let wallet_dbg = format!("{wallet:?}");
        assert!(!wallet_dbg.contains("SECRET_ENTROPY"));
        assert!(!wallet_dbg.contains("83, 69, 67")); // raw byte dump of "SEC"
        assert!(!wallet_dbg.contains("SUPER_SECRET_PASSPHRASE_25TH"));
        assert!(!wallet_dbg.contains("SECRET_RECOVERY_NOTES_XYZ"));
        assert!(wallet_dbg.contains("[REDACTED]"));

        let text = Payload::SecretText(SecretTextPayload {
            label: "my-note".into(),
            text: "ULTRA_SECRET_TEXT_BODY".into(),
        });
        let text_dbg = format!("{text:?}");
        assert!(!text_dbg.contains("ULTRA_SECRET_TEXT_BODY"));
        assert!(text_dbg.contains("[REDACTED]"));

        let file = Payload::File(FilePayload {
            filename: "backup.dat".into(),
            data: b"RAW_SECRET_FILE_BYTES".to_vec(),
        });
        let file_dbg = format!("{file:?}");
        assert!(!file_dbg.contains("RAW_SECRET_FILE_BYTES"));
        assert!(!file_dbg.contains("82, 65, 87"));
        assert!(file_dbg.contains("[REDACTED]"));

        let share = Payload::ShamirShare(ShamirSharePayload {
            vault_id: [0x11; 16],
            threshold: 2,
            total: 3,
            index: 1,
            share_bytes: vec![0xAB; PNSH_OVERHEAD],
        });
        let share_dbg = format!("{share:?}");
        assert!(!share_dbg.contains("171, 171")); // 0xAB
        assert!(share_dbg.contains("[REDACTED]"));
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn test_max_raw_secret_bytes_helper() {
        // Single-image capacities.
        assert_eq!(max_raw_secret_bytes(0, PAYLOAD_KIND_TEXT, false), 0);
        assert_eq!(max_raw_secret_bytes(8, PAYLOAD_KIND_TEXT, false), 0);
        assert_eq!(max_raw_secret_bytes(108, PAYLOAD_KIND_TEXT, false), 100);
        assert_eq!(max_raw_secret_bytes(8, PAYLOAD_KIND_FILE, false), 0);
        assert_eq!(max_raw_secret_bytes(9, PAYLOAD_KIND_FILE, false), 0);
        assert_eq!(max_raw_secret_bytes(109, PAYLOAD_KIND_FILE, false), 100);
        assert_eq!(max_raw_secret_bytes(45, PAYLOAD_KIND_WALLET, false), 32);
        assert_eq!(max_raw_secret_bytes(69, PAYLOAD_KIND_SHAMIR, false), 46);

        // Shamir-split capacities subtract TOTAL_SHAMIR_OVERHEAD (69) first.
        assert_eq!(max_raw_secret_bytes(68, PAYLOAD_KIND_TEXT, true), 0);
        assert_eq!(max_raw_secret_bytes(69 + 8, PAYLOAD_KIND_TEXT, true), 0);
        assert_eq!(
            max_raw_secret_bytes(69 + 8 + 50, PAYLOAD_KIND_TEXT, true),
            50
        );
        assert_eq!(
            max_raw_secret_bytes(69 + 9 + 50, PAYLOAD_KIND_FILE, true),
            50
        );
        assert_eq!(
            max_raw_secret_bytes(69 + 13 + 32, PAYLOAD_KIND_WALLET, true),
            32
        );

        // Nested Shamir and unknown kinds return 0.
        assert_eq!(max_raw_secret_bytes(10_000, PAYLOAD_KIND_SHAMIR, true), 0);
        assert_eq!(max_raw_secret_bytes(10_000, 0, false), 0);
        assert_eq!(max_raw_secret_bytes(10_000, 99, false), 0);

        // Clamped to MAX_UNCOMPRESSED_LEN.
        assert_eq!(
            max_raw_secret_bytes(u64::MAX, PAYLOAD_KIND_TEXT, false),
            u64::from(MAX_UNCOMPRESSED_LEN)
        );
    }
}
