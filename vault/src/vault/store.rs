//! Vault body codec (C7) and secret/counter lifecycle.
//!
//! The body is the plaintext sealed inside the vault container. Its wire form
//! is big-endian binary:
//!
//! ```text
//! body_version u8 = 1
//! flags u8                   bit 0: weak_password (bits 1..7 must be 0)
//! last_write_unix u64
//! signer_seed [32]           ML-DSA-87 FIPS 204 seed
//! audit_mac_key [32]
//! counter_count u16, then counter_count × (
//!   scope_len u16, scope_utf8, scope_id [32] = blake3(scope_utf8),
//!   version u64, committed_digest [32] = blake3(policy_bytes || sig_bytes))
//! secret_count u32, then secret_count × (
//!   name_len u8, name, created_unix u64, updated_unix u64, rotations u32,
//!   value_len u32, value)
//! ```
//!
//! Counters and secrets are encoded sorted by scope / name so the encoding
//! is deterministic.

use std::collections::HashSet;
use std::fmt;
use std::path::PathBuf;

use zeroize::Zeroizing;

use crate::{ErrorCode, PvError, PvResult};

/// Current body wire version.
pub const BODY_VERSION: u8 = 1;
/// Flag bit 0: the vault password was accepted despite failing the strength policy.
pub const FLAG_WEAK_PASSWORD: u8 = 0x01;
/// Minimum secret value length in bytes.
pub const MIN_SECRET_LEN: usize = 8;
/// Maximum secret value length in bytes.
pub const MAX_SECRET_LEN: usize = 65_536;
/// Policy counter scope for the global policy.
pub const SCOPE_GLOBAL: &str = "global";
/// Prefix of project policy counter scopes (`project:<absolute dir>`).
pub const SCOPE_PROJECT_PREFIX: &str = "project:";

/// Maximum encoded scope length accepted by the decoder.
const MAX_SCOPE_LEN: usize = 4096;
/// Maximum secret name length (regex `^[a-z0-9][a-z0-9._-]{0,63}$`).
pub const MAX_NAME_LEN: usize = 64;
/// Fixed header: version, flags, last_write_unix, signer_seed, audit_mac_key.
const HEADER_LEN: usize = 1 + 1 + 8 + 32 + 32;
/// Smallest possible encoded counter (empty scope).
const MIN_COUNTER_LEN: usize = 2 + 32 + 8 + 32;
/// Smallest possible encoded secret (empty name and value).
const MIN_SECRET_ENTRY_LEN: usize = 1 + 8 + 8 + 4 + 4;

/// Anti-rollback counter for one signed policy scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyCounter {
    pub scope: String,
    pub version: u64,
    pub committed_digest: [u8; 32],
}

/// One stored secret. `Debug` redacts the value.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretEntry {
    pub name: String,
    pub created_unix: u64,
    pub updated_unix: u64,
    pub rotations: u32,
    pub value: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for SecretEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretEntry")
            .field("name", &self.name)
            .field("created_unix", &self.created_unix)
            .field("updated_unix", &self.updated_unix)
            .field("rotations", &self.rotations)
            .field("value", &format_args!("<redacted>"))
            .finish()
    }
}

/// Decrypted vault body. `Debug` redacts key material and secret values.
#[derive(Clone, PartialEq, Eq)]
pub struct VaultBody {
    pub flags: u8,
    pub last_write_unix: u64,
    pub signer_seed: Zeroizing<[u8; 32]>,
    pub audit_mac_key: Zeroizing<[u8; 32]>,
    pub counters: Vec<PolicyCounter>,
    pub secrets: Vec<SecretEntry>,
}

impl fmt::Debug for VaultBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultBody")
            .field("flags", &self.flags)
            .field("last_write_unix", &self.last_write_unix)
            .field("signer_seed", &format_args!("<redacted>"))
            .field("audit_mac_key", &format_args!("<redacted>"))
            .field("counters", &self.counters)
            .field("secrets", &self.secrets)
            .finish()
    }
}

fn invalid_body() -> PvError {
    PvError::new(ErrorCode::CryptoError, "invalid vault body")
}

/// Bounds-checked big-endian reader over untrusted bytes.
struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> PvResult<&'a [u8]> {
        let (head, tail) = self.buf.split_at_checked(n).ok_or_else(invalid_body)?;
        self.buf = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> PvResult<[u8; N]> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn u8(&mut self) -> PvResult<u8> {
        Ok(u8::from_be_bytes(self.array()?))
    }

    fn u16(&mut self) -> PvResult<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn u32(&mut self) -> PvResult<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> PvResult<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    fn remaining(&self) -> usize {
        self.buf.len()
    }

    /// Rejects a declared item count that could not possibly fit in the
    /// remaining input, before any per-item work.
    fn check_count(&self, count: usize, min_item_len: usize) -> PvResult<()> {
        match count.checked_mul(min_item_len) {
            Some(need) if need <= self.remaining() => Ok(()),
            _ => Err(invalid_body()),
        }
    }
}

/// `blake3(scope_utf8)`: the stored identity of a counter scope.
pub fn scope_id(scope: &str) -> [u8; 32] {
    *blake3::hash(scope.as_bytes()).as_bytes()
}

fn scope_is_valid(scope: &str) -> bool {
    scope.len() <= MAX_SCOPE_LEN
        && (scope == SCOPE_GLOBAL
            || scope
                .strip_prefix(SCOPE_PROJECT_PREFIX)
                .is_some_and(|p| p.starts_with('/')))
}

/// Validates a secret name against `^[a-z0-9][a-z0-9._-]{0,63}$`.
pub fn validate_secret_name(name: &str) -> PvResult<()> {
    let bytes = name.as_bytes();
    let ok = match bytes.split_first() {
        Some((first, rest)) => {
            bytes.len() <= MAX_NAME_LEN
                && (first.is_ascii_lowercase() || first.is_ascii_digit())
                && rest.iter().all(|&c| {
                    c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
                })
        }
        None => false,
    };
    if ok {
        Ok(())
    } else {
        Err(PvError::new(
            ErrorCode::InvalidSecretName,
            "secret name must match ^[a-z0-9][a-z0-9._-]{0,63}$",
        ))
    }
}

/// Validates a secret value: 8..=65 536 bytes with no NUL byte.
pub fn validate_secret_value(value: &[u8]) -> PvResult<()> {
    if !(MIN_SECRET_LEN..=MAX_SECRET_LEN).contains(&value.len()) {
        return Err(PvError::new(
            ErrorCode::InvalidSecretValue,
            format!("secret value must be {MIN_SECRET_LEN}..={MAX_SECRET_LEN} bytes"),
        ));
    }
    if value.contains(&0) {
        return Err(PvError::new(
            ErrorCode::InvalidSecretValue,
            "secret value must not contain NUL bytes",
        ));
    }
    Ok(())
}

/// Appends `len` as a big-endian integer of type `T` followed by the bytes it
/// covers. Lengths that do not fit are clamped (and the bytes truncated) so the
/// framing stays self-consistent; the mutators never produce such lengths and
/// the decoder rejects the resulting entry.
macro_rules! put_len_prefixed {
    ($out:expr, $ty:ty, $bytes:expr) => {{
        let bytes: &[u8] = $bytes;
        let len = <$ty>::try_from(bytes.len()).unwrap_or(<$ty>::MAX);
        $out.extend_from_slice(&len.to_be_bytes());
        $out.extend_from_slice(bytes.get(..usize::from(len)).unwrap_or(&[]));
    }};
}

impl VaultBody {
    /// A fresh body with no counters or secrets.
    pub fn new(
        signer_seed: [u8; 32],
        audit_mac_key: [u8; 32],
        weak_password: bool,
        now: u64,
    ) -> Self {
        let mut body = Self {
            flags: 0,
            last_write_unix: now,
            signer_seed: Zeroizing::new(signer_seed),
            audit_mac_key: Zeroizing::new(audit_mac_key),
            counters: Vec::new(),
            secrets: Vec::new(),
        };
        body.set_weak_password(weak_password);
        body
    }

    /// Deterministic wire encoding (counters sorted by scope, secrets by name).
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut counters: Vec<&PolicyCounter> = self.counters.iter().collect();
        counters.sort_by(|a, b| a.scope.cmp(&b.scope));
        let mut secrets: Vec<&SecretEntry> = self.secrets.iter().collect();
        secrets.sort_by(|a, b| a.name.cmp(&b.name));

        // Pre-size exactly so the buffer never reallocates (which would leave
        // unzeroized copies of secret material behind).
        let cap = HEADER_LEN
            + 2
            + counters
                .iter()
                .map(|c| MIN_COUNTER_LEN + c.scope.len())
                .sum::<usize>()
            + 4
            + secrets
                .iter()
                .map(|s| MIN_SECRET_ENTRY_LEN + s.name.len() + s.value.len())
                .sum::<usize>();
        let mut out = Zeroizing::new(Vec::with_capacity(cap));

        out.push(BODY_VERSION);
        out.push(self.flags);
        out.extend_from_slice(&self.last_write_unix.to_be_bytes());
        out.extend_from_slice(self.signer_seed.as_slice());
        out.extend_from_slice(self.audit_mac_key.as_slice());

        let counter_count = u16::try_from(counters.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&counter_count.to_be_bytes());
        for c in counters.iter().take(usize::from(counter_count)) {
            put_len_prefixed!(out, u16, c.scope.as_bytes());
            out.extend_from_slice(&scope_id(&c.scope));
            out.extend_from_slice(&c.version.to_be_bytes());
            out.extend_from_slice(&c.committed_digest);
        }

        let secret_count = u32::try_from(secrets.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&secret_count.to_be_bytes());
        for s in secrets
            .iter()
            .take(usize::try_from(secret_count).unwrap_or(usize::MAX))
        {
            put_len_prefixed!(out, u8, s.name.as_bytes());
            out.extend_from_slice(&s.created_unix.to_be_bytes());
            out.extend_from_slice(&s.updated_unix.to_be_bytes());
            out.extend_from_slice(&s.rotations.to_be_bytes());
            let value_len = u32::try_from(s.value.len()).unwrap_or(u32::MAX);
            out.extend_from_slice(&value_len.to_be_bytes());
            out.extend_from_slice(
                s.value
                    .get(..usize::try_from(value_len).unwrap_or(usize::MAX))
                    .unwrap_or(&[]),
            );
        }
        out
    }

    /// Strict decoder for untrusted bytes. Any malformation yields
    /// [`ErrorCode::CryptoError`] `"invalid vault body"`.
    pub fn decode(bytes: &[u8]) -> PvResult<Self> {
        let mut r = Reader { buf: bytes };
        if r.u8()? != BODY_VERSION {
            return Err(invalid_body());
        }
        let flags = r.u8()?;
        if flags & !FLAG_WEAK_PASSWORD != 0 {
            return Err(invalid_body());
        }
        let last_write_unix = r.u64()?;
        let signer_seed = Zeroizing::new(r.array::<32>()?);
        let audit_mac_key = Zeroizing::new(r.array::<32>()?);

        let counter_count = usize::from(r.u16()?);
        r.check_count(counter_count, MIN_COUNTER_LEN)?;
        let mut counters = Vec::new();
        let mut seen_scopes = HashSet::new();
        for _ in 0..counter_count {
            let scope_len = usize::from(r.u16()?);
            if scope_len > MAX_SCOPE_LEN {
                return Err(invalid_body());
            }
            let scope = std::str::from_utf8(r.take(scope_len)?)
                .map_err(|_| invalid_body())?
                .to_owned();
            if !scope_is_valid(&scope) || r.array::<32>()? != scope_id(&scope) {
                return Err(invalid_body());
            }
            let version = r.u64()?;
            let committed_digest = r.array::<32>()?;
            if !seen_scopes.insert(scope.clone()) {
                return Err(invalid_body());
            }
            counters.push(PolicyCounter {
                scope,
                version,
                committed_digest,
            });
        }

        let secret_count = usize::try_from(r.u32()?).map_err(|_| invalid_body())?;
        r.check_count(secret_count, MIN_SECRET_ENTRY_LEN)?;
        let mut secrets: Vec<SecretEntry> = Vec::new();
        let mut seen_names = HashSet::new();
        for _ in 0..secret_count {
            let name_len = usize::from(r.u8()?);
            let name = std::str::from_utf8(r.take(name_len)?).map_err(|_| invalid_body())?;
            validate_secret_name(name).map_err(|_| invalid_body())?;
            let name = name.to_owned();
            let created_unix = r.u64()?;
            let updated_unix = r.u64()?;
            let rotations = r.u32()?;
            let value_len = usize::try_from(r.u32()?).map_err(|_| invalid_body())?;
            if value_len > MAX_SECRET_LEN {
                return Err(invalid_body());
            }
            let value = r.take(value_len)?;
            validate_secret_value(value).map_err(|_| invalid_body())?;
            if !seen_names.insert(name.clone()) {
                return Err(invalid_body());
            }
            secrets.push(SecretEntry {
                name,
                created_unix,
                updated_unix,
                rotations,
                value: Zeroizing::new(value.to_vec()),
            });
        }

        if r.remaining() != 0 {
            return Err(invalid_body());
        }
        counters.sort_by(|a, b| a.scope.cmp(&b.scope));
        secrets.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(Self {
            flags,
            last_write_unix,
            signer_seed,
            audit_mac_key,
            counters,
            secrets,
        })
    }

    /// Whether the weak-password flag is set.
    pub fn weak_password(&self) -> bool {
        self.flags & FLAG_WEAK_PASSWORD != 0
    }

    /// Sets or clears the weak-password flag.
    pub fn set_weak_password(&mut self, weak: bool) {
        if weak {
            self.flags |= FLAG_WEAK_PASSWORD;
        } else {
            self.flags &= !FLAG_WEAK_PASSWORD;
        }
    }

    fn secret_index(&self, name: &str) -> Result<usize, usize> {
        self.secrets.binary_search_by(|s| s.name.as_str().cmp(name))
    }

    fn secret_position(&self, name: &str) -> Option<usize> {
        // Linear fallback keeps lookups correct even if the public vector was
        // mutated out of order.
        match self.secret_index(name) {
            Ok(i) => Some(i),
            Err(_) => self.secrets.iter().position(|s| s.name == name),
        }
    }

    /// Looks up a secret by name.
    pub fn secret(&self, name: &str) -> Option<&SecretEntry> {
        self.secret_position(name).and_then(|i| self.secrets.get(i))
    }

    /// Creates a new secret; fails with [`ErrorCode::SecretExists`] if present.
    pub fn secret_set(&mut self, name: &str, value: &[u8], now: u64) -> PvResult<()> {
        validate_secret_name(name)?;
        validate_secret_value(value)?;
        if self.secret_position(name).is_some() {
            return Err(PvError::new(
                ErrorCode::SecretExists,
                format!("secret {name:?} already exists"),
            ));
        }
        let at = self.secret_index(name).unwrap_or_else(|i| i);
        self.secrets.insert(
            at,
            SecretEntry {
                name: name.to_owned(),
                created_unix: now,
                updated_unix: now,
                rotations: 0,
                value: Zeroizing::new(value.to_vec()),
            },
        );
        Ok(())
    }

    /// Replaces an existing secret's value, bumping `rotations` (saturating)
    /// and `updated_unix` while keeping `created_unix`.
    pub fn secret_rotate(&mut self, name: &str, value: &[u8], now: u64) -> PvResult<()> {
        validate_secret_name(name)?;
        validate_secret_value(value)?;
        let entry = self
            .secret_position(name)
            .and_then(|i| self.secrets.get_mut(i))
            .ok_or_else(|| missing(name))?;
        entry.value = Zeroizing::new(value.to_vec());
        entry.updated_unix = now;
        entry.rotations = entry.rotations.saturating_add(1);
        Ok(())
    }

    /// Removes a secret; fails with [`ErrorCode::SecretMissing`] if absent.
    pub fn secret_rm(&mut self, name: &str) -> PvResult<()> {
        let i = self.secret_position(name).ok_or_else(|| missing(name))?;
        // The removed entry's value is zeroized on drop.
        drop(self.secrets.remove(i));
        Ok(())
    }

    /// Looks up the counter for `scope`.
    pub fn counter(&self, scope: &str) -> Option<&PolicyCounter> {
        self.counters.iter().find(|c| c.scope == scope)
    }

    /// Inserts or replaces the counter for `scope`, keeping counters sorted.
    pub fn set_counter(&mut self, scope: &str, version: u64, committed_digest: [u8; 32]) {
        if let Some(c) = self.counters.iter_mut().find(|c| c.scope == scope) {
            c.version = version;
            c.committed_digest = committed_digest;
            return;
        }
        let at = self
            .counters
            .iter()
            .position(|c| c.scope.as_str() > scope)
            .unwrap_or(self.counters.len());
        self.counters.insert(
            at,
            PolicyCounter {
                scope: scope.to_owned(),
                version,
                committed_digest,
            },
        );
    }

    /// Removes the counter for `scope`; returns whether it existed.
    pub fn remove_counter(&mut self, scope: &str) -> bool {
        let before = self.counters.len();
        self.counters.retain(|c| c.scope != scope);
        self.counters.len() != before
    }

    /// Project directories that have a pinned policy counter, sorted.
    pub fn registered_projects(&self) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = self
            .counters
            .iter()
            .filter_map(|c| c.scope.strip_prefix(SCOPE_PROJECT_PREFIX))
            .map(PathBuf::from)
            .collect();
        out.sort();
        out
    }
}

/// Whether a [`LockedBuf`]'s pages are pinned in RAM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MlockState {
    Locked,
    Unavailable,
}

/// Secret bytes in their own page-aligned, best-effort `mlock`ed mapping.
///
/// The mapping is zeroized, unlocked and unmapped on drop; `Debug` is redacted.
/// An `mlock` failure never errors, it is reported by [`Self::mlock_state`].
pub struct LockedBuf {
    region: crate::sys::PageRegion,
    len: usize,
}

impl LockedBuf {
    /// A zero-filled buffer of `len` bytes (at least one page is mapped).
    pub fn new(len: usize) -> PvResult<Self> {
        Ok(Self {
            region: crate::sys::PageRegion::new(len)?,
            len,
        })
    }

    /// A buffer holding a copy of `data`.
    pub fn from_slice(data: &[u8]) -> PvResult<Self> {
        let mut buf = Self::new(data.len())?;
        buf.as_mut_slice().copy_from_slice(data);
        Ok(buf)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.region.as_slice()[..self.len]
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.region.as_mut_slice()[..self.len]
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn mlock_state(&self) -> MlockState {
        if self.region.is_mlocked() {
            MlockState::Locked
        } else {
            MlockState::Unavailable
        }
    }
}

impl fmt::Debug for LockedBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LockedBuf([REDACTED; {}])", self.len)
    }
}

fn missing(name: &str) -> PvError {
    PvError::new(
        ErrorCode::SecretMissing,
        format!("secret {name:?} does not exist"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ErrorCode;

    const SEED: [u8; 32] = [0x5a; 32];
    const MAC: [u8; 32] = [0xc3; 32];

    fn sample() -> VaultBody {
        let mut b = VaultBody::new(SEED, MAC, true, 1_700_000_000);
        b.secret_set("zeta", b"zeta-value-123", 10).unwrap();
        b.secret_set("alpha.key", b"alpha-value-xyz", 11).unwrap();
        b.set_counter("global", 3, [7u8; 32]);
        b.set_counter("project:/home/me/proj", 1, [9u8; 32]);
        b
    }

    #[test]
    fn body_round_trip() {
        let b = sample();
        let enc = b.encode();
        let dec = VaultBody::decode(&enc).unwrap();
        assert_eq!(dec, b);
        assert!(dec.weak_password());
        assert_eq!(dec.encode().as_slice(), enc.as_slice());
        assert_eq!(enc[0], BODY_VERSION);
        // Empty body round-trips too.
        let e = VaultBody::new(SEED, MAC, false, 0);
        assert_eq!(VaultBody::decode(&e.encode()).unwrap(), e);
    }

    #[test]
    fn body_decode_rejects_bad_version() {
        let mut enc = sample().encode();
        enc[0] = 2;
        let err = VaultBody::decode(&enc).unwrap_err();
        assert_eq!(err.code, ErrorCode::CryptoError);
        assert_eq!(err.message, "invalid vault body");
    }

    #[test]
    fn body_decode_rejects_reserved_flag_bits() {
        for bit in 1..8u8 {
            let mut enc = sample().encode();
            enc[1] |= 1 << bit;
            let err = VaultBody::decode(&enc).unwrap_err();
            assert_eq!(err.code, ErrorCode::CryptoError);
        }
    }

    #[test]
    fn body_decode_rejects_scope_id_mismatch() {
        let mut b = VaultBody::new(SEED, MAC, false, 5);
        b.set_counter("global", 1, [1u8; 32]);
        let mut enc = b.encode();
        // header(74) + counter_count(2) + scope_len(2) + "global"(6)
        let off = 74 + 2 + 2 + 6;
        assert_eq!(&enc[off..off + 32], &scope_id("global"));
        enc[off] ^= 0x01;
        assert_eq!(
            VaultBody::decode(&enc).unwrap_err().code,
            ErrorCode::CryptoError
        );
    }

    #[test]
    fn body_decode_rejects_invalid_scopes() {
        for scope in ["", "Global", "project:", "project:rel/path", "other"] {
            let mut b = VaultBody::new(SEED, MAC, false, 5);
            b.set_counter(scope, 1, [1u8; 32]);
            assert!(VaultBody::decode(&b.encode()).is_err(), "{scope:?}");
        }
        let long = format!("project:/{}", "a".repeat(4096));
        let mut b = VaultBody::new(SEED, MAC, false, 5);
        b.set_counter(&long, 1, [1u8; 32]);
        assert!(VaultBody::decode(&b.encode()).is_err());
    }

    #[test]
    fn body_decode_rejects_trailing_bytes() {
        let mut enc = sample().encode();
        enc.push(0);
        assert_eq!(
            VaultBody::decode(&enc).unwrap_err().code,
            ErrorCode::CryptoError
        );
    }

    #[test]
    fn body_decode_rejects_duplicates() {
        let mut b = sample();
        let dup = b.counters[0].clone();
        b.counters.push(dup);
        assert!(VaultBody::decode(&b.encode()).is_err());

        let mut b = sample();
        let dup = b.secrets[0].clone();
        b.secrets.push(dup);
        assert!(VaultBody::decode(&b.encode()).is_err());
    }

    #[test]
    fn body_decode_rejects_invalid_secret_fields() {
        let mut b = sample();
        b.secrets[0].name = "BAD".to_owned();
        assert!(VaultBody::decode(&b.encode()).is_err());
        let mut b = sample();
        b.secrets[0].value = Zeroizing::new(b"short".to_vec());
        assert!(VaultBody::decode(&b.encode()).is_err());
        let mut b = sample();
        b.secrets[0].value = Zeroizing::new(b"has\0nul-bytes".to_vec());
        assert!(VaultBody::decode(&b.encode()).is_err());
    }

    #[test]
    fn body_decode_rejects_huge_counts() {
        let mut enc = VaultBody::new(SEED, MAC, false, 5).encode();
        // counter_count = 0xffff with no counter bytes following.
        enc[74] = 0xff;
        enc[75] = 0xff;
        assert!(VaultBody::decode(&enc).is_err());
        let mut enc = VaultBody::new(SEED, MAC, false, 5).encode();
        // secret_count = u32::MAX.
        enc[76..80].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(VaultBody::decode(&enc).is_err());
    }

    #[test]
    fn body_decode_truncated_at_every_offset_errors_without_panic() {
        let enc = sample().encode();
        for len in 0..enc.len() {
            assert!(VaultBody::decode(&enc[..len]).is_err(), "len {len}");
        }
        assert!(VaultBody::decode(&enc).is_ok());
    }

    #[test]
    fn secret_set_is_create_only() {
        let mut b = VaultBody::new(SEED, MAC, false, 0);
        b.secret_set("api-token", b"value-one", 100).unwrap();
        let err = b.secret_set("api-token", b"value-two", 200).unwrap_err();
        assert_eq!(err.code, ErrorCode::SecretExists);
        let s = b.secret("api-token").unwrap();
        assert_eq!(s.value.as_slice(), b"value-one");
        assert_eq!((s.created_unix, s.updated_unix, s.rotations), (100, 100, 0));
        assert_eq!(
            b.secret_set("Bad", b"value-one", 1).unwrap_err().code,
            ErrorCode::InvalidSecretName
        );
        assert_eq!(
            b.secret_set("ok", b"short", 1).unwrap_err().code,
            ErrorCode::InvalidSecretValue
        );
        assert!(b.secret("missing").is_none());
    }

    #[test]
    fn secret_rotate_increments_and_preserves_created() {
        let mut b = VaultBody::new(SEED, MAC, false, 0);
        b.secret_set("db", b"first-value", 100).unwrap();
        b.secret_rotate("db", b"second-value", 200).unwrap();
        b.secret_rotate("db", b"third-value!", 300).unwrap();
        let s = b.secret("db").unwrap();
        assert_eq!(s.value.as_slice(), b"third-value!");
        assert_eq!((s.created_unix, s.updated_unix, s.rotations), (100, 300, 2));
        b.secrets[0].rotations = u32::MAX;
        b.secret_rotate("db", b"fourth-value", 400).unwrap();
        assert_eq!(b.secret("db").unwrap().rotations, u32::MAX);
        assert_eq!(
            b.secret_rotate("db", b"\0nul-value", 1).unwrap_err().code,
            ErrorCode::InvalidSecretValue
        );
    }

    #[test]
    fn secret_rotate_missing_errors() {
        let mut b = VaultBody::new(SEED, MAC, false, 0);
        assert_eq!(
            b.secret_rotate("nope", b"some-value", 1).unwrap_err().code,
            ErrorCode::SecretMissing
        );
    }

    #[test]
    fn secret_rm_missing_errors() {
        let mut b = VaultBody::new(SEED, MAC, false, 0);
        assert_eq!(
            b.secret_rm("nope").unwrap_err().code,
            ErrorCode::SecretMissing
        );
        b.secret_set("x", b"some-value", 1).unwrap();
        b.secret_rm("x").unwrap();
        assert!(b.secret("x").is_none());
        assert_eq!(b.secret_rm("x").unwrap_err().code, ErrorCode::SecretMissing);
    }

    #[test]
    fn secret_value_bounds_and_nul() {
        let code = |v: &[u8]| validate_secret_value(v).unwrap_err().code;
        assert_eq!(code(&[b'a'; 7]), ErrorCode::InvalidSecretValue);
        assert_eq!(code(&vec![b'a'; 65_537]), ErrorCode::InvalidSecretValue);
        assert!(validate_secret_value(&[b'a'; 8]).is_ok());
        assert!(validate_secret_value(&vec![b'a'; 65_536]).is_ok());
        assert_eq!(code(b"abcd\0efgh"), ErrorCode::InvalidSecretValue);
        assert_eq!(code(b""), ErrorCode::InvalidSecretValue);
    }

    #[test]
    fn secret_name_regex() {
        let max = format!("a{}", "b".repeat(63));
        for ok in ["a", "0", "a0._-", "gh-token", "x.y_z", max.as_str()] {
            assert!(validate_secret_name(ok).is_ok(), "{ok:?}");
        }
        let too_long = format!("a{}", "b".repeat(64));
        for bad in [
            "",
            "A",
            "aB",
            "_a",
            ".a",
            "-a",
            "a b",
            "a/b",
            "é",
            "a\0",
            too_long.as_str(),
        ] {
            assert_eq!(
                validate_secret_name(bad).unwrap_err().code,
                ErrorCode::InvalidSecretName,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn counter_set_get_remove_and_registered_projects() {
        let mut b = VaultBody::new(SEED, MAC, false, 0);
        assert!(b.counter("global").is_none());
        b.set_counter("global", 1, [1u8; 32]);
        b.set_counter("project:/b/proj", 4, [2u8; 32]);
        b.set_counter("project:/a/proj", 2, [3u8; 32]);
        b.set_counter("global", 5, [4u8; 32]);
        let g = b.counter("global").unwrap();
        assert_eq!((g.version, g.committed_digest), (5, [4u8; 32]));
        assert_eq!(b.counters.len(), 3);
        assert_eq!(
            b.registered_projects(),
            vec![
                std::path::PathBuf::from("/a/proj"),
                std::path::PathBuf::from("/b/proj")
            ]
        );
        assert!(b.remove_counter("project:/a/proj"));
        assert!(!b.remove_counter("project:/a/proj"));
        assert_eq!(
            b.registered_projects(),
            vec![std::path::PathBuf::from("/b/proj")]
        );
        assert_eq!(scope_id("global"), *blake3::hash(b"global").as_bytes());
    }

    #[test]
    fn weak_password_flag_toggles() {
        let mut b = VaultBody::new(SEED, MAC, false, 0);
        assert!(!b.weak_password());
        assert_eq!(b.flags, 0);
        b.set_weak_password(true);
        assert!(b.weak_password());
        assert_eq!(b.flags, FLAG_WEAK_PASSWORD);
        b.set_weak_password(false);
        assert_eq!(b.flags, 0);
    }

    #[test]
    fn debug_redacts_secrets() {
        let mut b = VaultBody::new(SEED, MAC, false, 0);
        b.secret_set("token", b"SUPER-SECRET-PLAINTEXT", 1).unwrap();
        let body_dbg = format!("{b:?}");
        let entry_dbg = format!("{:?}", b.secret("token").unwrap());
        for s in [&body_dbg, &entry_dbg] {
            assert!(!s.contains("SUPER-SECRET-PLAINTEXT"), "{s}");
            assert!(!s.contains(&crate::hex_lower(&SEED)), "{s}");
            assert!(!s.contains(&crate::hex_lower(&MAC)), "{s}");
            assert!(!s.contains("90, 90"), "{s}"); // 0x5a decimal bytes
            assert!(!s.contains("195, 195"), "{s}"); // 0xc3 decimal bytes
            assert!(!s.contains("83, 85, 80, 69, 82"), "{s}"); // "SUPER" bytes
            assert!(s.contains("redacted"), "{s}");
        }
        assert!(entry_dbg.contains("token"));
    }

    #[test]
    fn locked_buf_round_trip_bytes() {
        let secret = b"hunter2-super-secret-bytes";
        let mut b = LockedBuf::from_slice(secret).unwrap();
        assert_eq!(b.len(), secret.len());
        assert!(!b.is_empty());
        assert_eq!(b.as_slice(), secret);
        b.as_mut_slice()[0] = b'H';
        assert_eq!(&b.as_slice()[..7], b"Hunter2");
        let dbg = format!("{b:?}");
        assert_eq!(dbg, format!("LockedBuf([REDACTED; {}])", secret.len()));
        assert!(!dbg.contains("unter2"));

        let mut z = LockedBuf::new(5).unwrap();
        assert_eq!(z.as_slice(), &[0u8; 5]);
        z.as_mut_slice().copy_from_slice(b"abcde");
        assert_eq!(z.as_slice(), b"abcde");
    }

    #[test]
    fn locked_buf_zero_len_allocates_one_page() {
        let b = LockedBuf::new(0).unwrap();
        assert_eq!(b.len(), 0);
        assert!(b.is_empty());
        assert!(b.as_slice().is_empty());
        assert_eq!(b.region.capacity(), crate::sys::page_size());
        let e = LockedBuf::from_slice(&[]).unwrap();
        assert!(e.is_empty());
        assert_eq!(format!("{e:?}"), "LockedBuf([REDACTED; 0])");
    }

    #[test]
    fn dropping_one_buf_keeps_sibling_locked() {
        let ps = crate::sys::page_size();
        let a = LockedBuf::from_slice(&[0x11; 100]).unwrap();
        let b = LockedBuf::from_slice(&[0x22; 3000]).unwrap();
        let (a_start, a_cap) = (a.region.as_slice().as_ptr() as usize, a.region.capacity());
        let (b_start, b_cap) = (b.region.as_slice().as_ptr() as usize, b.region.capacity());
        assert_eq!(a_start % ps, 0);
        assert_eq!(b_start % ps, 0);
        assert_eq!(a_cap % ps, 0);
        assert_eq!(b_cap % ps, 0);
        assert!(
            a_start + a_cap <= b_start || b_start + b_cap <= a_start,
            "disjoint pages"
        );

        let state_before = b.mlock_state();
        drop(a);
        assert_eq!(b.as_slice(), &[0x22; 3000][..]);
        assert_eq!(b.mlock_state(), state_before);

        #[cfg(target_os = "linux")]
        if b.mlock_state() == MlockState::Locked {
            let (start, end, locked_kb) = smaps_vma_containing(b_start);
            let cap_kb = u64::try_from(b_cap / 1024).unwrap();
            // Adjacent locked anonymous mappings (e.g. from tests running in
            // parallel) may be merged into one VMA by the kernel; the whole VMA
            // is then locked. When the VMA is exactly B's region, Locked must
            // equal B's capacity.
            assert!(locked_kb >= cap_kb, "Locked {locked_kb} kB < {cap_kb} kB");
            if start == b_start && end == b_start + b_cap {
                assert_eq!(locked_kb, cap_kb);
            } else {
                assert_eq!(locked_kb, u64::try_from((end - start) / 1024).unwrap());
            }
        }
    }

    /// Returns `(start, end, Locked kB)` of the `/proc/self/smaps` VMA containing `addr`.
    #[cfg(target_os = "linux")]
    fn smaps_vma_containing(addr: usize) -> (usize, usize, u64) {
        let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
        let mut current: Option<(usize, usize)> = None;
        for line in smaps.lines() {
            let first = line.split_whitespace().next().unwrap_or("");
            if let Some((s, e)) = first.split_once('-') {
                if let (Ok(s), Ok(e)) = (usize::from_str_radix(s, 16), usize::from_str_radix(e, 16))
                {
                    current = Some((s, e));
                    continue;
                }
            }
            if let (Some((s, e)), Some(rest)) = (current, line.strip_prefix("Locked:")) {
                if (s..e).contains(&addr) {
                    let kb = rest.trim().trim_end_matches("kB").trim().parse().unwrap();
                    return (s, e, kb);
                }
            }
        }
        panic!("no smaps VMA contains {addr:#x}");
    }

    #[test]
    fn locked_buf_reports_state_without_error() {
        let bufs: Vec<LockedBuf> = (0..8).map(|i| LockedBuf::new(i * 1000).unwrap()).collect();
        for b in &bufs {
            let st = b.mlock_state();
            assert!(matches!(st, MlockState::Locked | MlockState::Unavailable));
            assert_eq!(st == MlockState::Locked, b.region.is_mlocked());
        }
        assert_eq!(
            serde_json::to_string(&MlockState::Locked).unwrap(),
            "\"locked\""
        );
        assert_eq!(
            serde_json::to_string(&MlockState::Unavailable).unwrap(),
            "\"unavailable\""
        );
    }
}
