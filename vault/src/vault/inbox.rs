//! Sealed inbox (`PNAI`): write-only delivery of a secret to `vault.pub`
//! without the master password or the daemon.
//!
//! Layout (big-endian integers):
//!
//! ```text
//! "PNAI" || 0x01 || ek_fingerprint[16] || kem_ct[1568] || nonce[24] || ct_len u32 || ct
//! key = blake3::derive_key(CTX_INBOX, ss || blake3(prefix))
//! ct  = XChaCha20-Poly1305(key, nonce, AAD = prefix,
//!                          name_len u8 || name || value_len u32 || value || created_unix u64)
//! ```
//!
//! `prefix` is every byte before `ct` (`INBOX_PREFIX_LEN` bytes, including
//! `ct_len`). Inbox ids are the 16-lowercase-hex file stem of
//! `inbox/<id>.pvin`.

use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::path::Path;

use pentimento_core::crypto::keyfile::{decode_public_key_armored, MAX_ARMORED_KEY_BYTES};
use pentimento_core::crypto::pqc::{
    ek_fingerprint, ml_kem_1024_decapsulate, ml_kem_1024_encapsulate, MlKem1024Ciphertext,
    MlKem1024DecapsulationKey, MlKem1024EncapsulationKey, ML_KEM_1024_CT_LEN,
    ML_KEM_FINGERPRINT_LEN,
};
use pentimento_core::crypto::symmetric::{decrypt_aead, encrypt_aead};
use zeroize::Zeroizing;

use crate::paths::PvPaths;
use crate::vault::format::{parse_header, read_vault_file, AEAD_TAG_LEN};
use crate::vault::store::{validate_secret_name, validate_secret_value, VaultBody};
use crate::{fs_io, hex_lower, random_array, sys, ErrorCode, PvError, PvResult};

// C5 — inbox key-derivation contexts.
pub const CTX_INBOX: &str = "pentimento.app.agent-vault.v1.inbox";
/// Key-derivation context for direct `ctl` `secret_put` envelopes (`PNAI` v2);
/// distinct from [`CTX_INBOX`] so direct-write ciphertexts can never be replayed
/// into the unauthenticated Sealed Inbox.
pub const CTX_CTL_SEAL: &str = "pentimento.app.agent-vault.v1.ctl-secret-put";

// C16 — inbox contract.
pub const INBOX_MAGIC: [u8; 4] = *b"PNAI";
pub const INBOX_VERSION: u8 = 0x01;
pub const INBOX_PREFIX_LEN: usize = 1617;
pub const MAX_INBOX_FILE_LEN: usize = 71_680;
/// `PNAI` v2 direct-write envelope version (`secret_put`).
pub const CTL_SEAL_VERSION: u8 = 0x02;
/// `PNAI` v2 prefix length (`INBOX_PREFIX_LEN + 1` for `mode_byte`).
pub const CTL_SEAL_PREFIX_LEN: usize = 1618;
/// Maximum size in bytes of a `PNAI` v2 direct-write envelope.
pub const MAX_CTL_SEAL_LEN: usize = MAX_INBOX_FILE_LEN + 1;
/// `mode_byte` for `SecretPutMode::Create` inside a `PNAI` v2 prefix.
pub const CTL_SEAL_MODE_CREATE: u8 = 0x01;
/// `mode_byte` for `SecretPutMode::Rotate` inside a `PNAI` v2 prefix.
pub const CTL_SEAL_MODE_ROTATE: u8 = 0x02;
pub const INBOX_SEAL_LIMIT: usize = 64;
pub const INBOX_LIST_LIMIT: usize = 256;

/// A decrypted inbox entry. `Debug` redacts the value.
pub struct InboxItem {
    pub name: String,
    pub value: Zeroizing<Vec<u8>>,
    pub created_unix: u64,
}

impl fmt::Debug for InboxItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboxItem")
            .field("name", &self.name)
            .field(
                "value",
                &format_args!("<redacted {} bytes>", self.value.len()),
            )
            .field("created_unix", &self.created_unix)
            .finish()
    }
}

fn entry_invalid(msg: impl Into<String>) -> PvError {
    PvError::new(ErrorCode::InboxEntryInvalid, msg)
}

/// Offsets inside the `PNAI` prefix.
const OFF_VERSION: usize = 4;
const OFF_EK_FP: usize = 5;
const OFF_KEM_CT: usize = OFF_EK_FP + ML_KEM_FINGERPRINT_LEN;
const OFF_NONCE: usize = OFF_KEM_CT + ML_KEM_1024_CT_LEN;
const NONCE_LEN: usize = 24;
const OFF_CT_LEN: usize = OFF_NONCE + NONCE_LEN;
const PVIN_SUFFIX: &str = ".pvin";
const ID_LEN: usize = 16;

/// Offsets inside the `PNAI` v2 (`secret_put`) prefix.
const OFF_V2_MODE: usize = 5;
const OFF_V2_EK_FP: usize = 6;
const OFF_V2_KEM_CT: usize = OFF_V2_EK_FP + ML_KEM_FINGERPRINT_LEN;
const OFF_V2_NONCE: usize = OFF_V2_KEM_CT + ML_KEM_1024_CT_LEN;
const OFF_V2_CT_LEN: usize = OFF_V2_NONCE + NONCE_LEN;

const _: () = {
    assert!(OFF_CT_LEN + 4 == INBOX_PREFIX_LEN);
    assert!(INBOX_PREFIX_LEN == 4 + 1 + 16 + 1568 + 24 + 4);
    assert!(OFF_V2_CT_LEN + 4 == CTL_SEAL_PREFIX_LEN);
    assert!(CTL_SEAL_PREFIX_LEN == 4 + 1 + 1 + 16 + 1568 + 24 + 4);
};

/// `blake3::derive_key(ctx, ss || blake3(prefix))`.
fn derive_sealed_key(ctx: &str, ss: &[u8; 32], prefix: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    let (a, b) = ikm.split_at_mut(32);
    a.copy_from_slice(ss);
    b.copy_from_slice(blake3::hash(prefix).as_bytes());
    Zeroizing::new(blake3::derive_key(ctx, &*ikm))
}

fn derive_inbox_key(ss: &[u8; 32], prefix: &[u8]) -> Zeroizing<[u8; 32]> {
    derive_sealed_key(CTX_INBOX, ss, prefix)
}

fn encode_inbox_payload(item: &InboxItem) -> PvResult<Zeroizing<Vec<u8>>> {
    validate_secret_name(&item.name)?;
    validate_secret_value(&item.value)?;
    let name = item.name.as_bytes();
    let name_len = u8::try_from(name.len()).map_err(|_| entry_invalid("name too long"))?;
    let value_len = u32::try_from(item.value.len()).map_err(|_| entry_invalid("value too long"))?;

    let mut plain = Zeroizing::new(Vec::with_capacity(
        1 + name.len() + 4 + item.value.len() + 8,
    ));
    plain.push(name_len);
    plain.extend_from_slice(name);
    plain.extend_from_slice(&value_len.to_be_bytes());
    plain.extend_from_slice(&item.value);
    plain.extend_from_slice(&item.created_unix.to_be_bytes());
    Ok(plain)
}

fn decode_inbox_payload(plain: &[u8]) -> PvResult<InboxItem> {
    let mut r = Reader { buf: plain };
    let [name_len] = r.array::<1>()?;
    let name = std::str::from_utf8(r.take(usize::from(name_len))?)
        .map_err(|_| entry_invalid("inbox entry name is not UTF-8"))?
        .to_owned();
    let value_len = u32::from_be_bytes(r.array()?);
    let value_len =
        usize::try_from(value_len).map_err(|_| entry_invalid("inbox value too long"))?;
    let value = Zeroizing::new(r.take(value_len)?.to_vec());
    let created_unix = u64::from_be_bytes(r.array()?);
    if !r.buf.is_empty() {
        return Err(entry_invalid("trailing bytes in inbox payload"));
    }
    validate_secret_name(&name).map_err(|e| entry_invalid(e.message))?;
    validate_secret_value(&value).map_err(|e| entry_invalid(e.message))?;
    Ok(InboxItem {
        name,
        value,
        created_unix,
    })
}

/// Seals `item` to `ek` as a complete `.pvin` file (`PNAI` v1). The name and
/// value are validated first (`invalid_secret_name` / `invalid_secret_value`).
pub fn seal_inbox_item(ek: &MlKem1024EncapsulationKey, item: &InboxItem) -> PvResult<Vec<u8>> {
    let plain = encode_inbox_payload(item)?;
    let total = INBOX_PREFIX_LEN + plain.len() + AEAD_TAG_LEN;
    if total > MAX_INBOX_FILE_LEN {
        return Err(entry_invalid("inbox entry too large"));
    }
    let ct_len = u32::try_from(plain.len() + AEAD_TAG_LEN)
        .map_err(|_| entry_invalid("inbox entry too large"))?;

    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&INBOX_MAGIC);
    out.push(INBOX_VERSION);
    out.extend_from_slice(&ek_fingerprint(ek));
    let (kem_ct, ss) = ml_kem_1024_encapsulate(ek, &mut getrandom::SysRng)?;
    out.extend_from_slice(&kem_ct.0);
    let nonce = random_array::<NONCE_LEN>()?;
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct_len.to_be_bytes());
    debug_assert_eq!(out.len(), INBOX_PREFIX_LEN);
    let key = derive_inbox_key(ss.as_bytes(), &out);
    drop(ss);
    let ct = encrypt_aead(&key, &nonce, &out, &plain)?;
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Seals `item` to `ek` as a direct-write `PNAI` v2 envelope bound to
/// `mode_byte` ([`CTL_SEAL_MODE_CREATE`] or [`CTL_SEAL_MODE_ROTATE`]).
///
/// Rejected by [`open_inbox_item`] and [`validate_inbox_v1_bytes`] so a
/// captured direct-write blob can never be replayed into the unauthenticated
/// Sealed Inbox.
pub fn seal_ctl_secret(
    ek: &MlKem1024EncapsulationKey,
    item: &InboxItem,
    mode_byte: u8,
) -> PvResult<Vec<u8>> {
    if mode_byte != CTL_SEAL_MODE_CREATE && mode_byte != CTL_SEAL_MODE_ROTATE {
        return Err(entry_invalid("invalid ctl seal mode"));
    }
    let plain = encode_inbox_payload(item)?;
    let total = CTL_SEAL_PREFIX_LEN + plain.len() + AEAD_TAG_LEN;
    if total > MAX_CTL_SEAL_LEN {
        return Err(entry_invalid("sealed secret entry too large"));
    }
    let ct_len = u32::try_from(plain.len() + AEAD_TAG_LEN)
        .map_err(|_| entry_invalid("sealed secret entry too large"))?;

    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&INBOX_MAGIC);
    out.push(CTL_SEAL_VERSION);
    out.push(mode_byte);
    out.extend_from_slice(&ek_fingerprint(ek));
    let (kem_ct, ss) = ml_kem_1024_encapsulate(ek, &mut getrandom::SysRng)?;
    out.extend_from_slice(&kem_ct.0);
    let nonce = random_array::<NONCE_LEN>()?;
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct_len.to_be_bytes());
    debug_assert_eq!(out.len(), CTL_SEAL_PREFIX_LEN);
    let key = derive_sealed_key(CTX_CTL_SEAL, ss.as_bytes(), &out);
    drop(ss);
    let ct = encrypt_aead(&key, &nonce, &out, &plain)?;
    out.extend_from_slice(&ct);
    Ok(out)
}

/// The `PNAI` header fields that need no key to inspect.
struct ParsedPrefix<'a> {
    ek_fp: [u8; ML_KEM_FINGERPRINT_LEN],
    kem_ct: [u8; ML_KEM_1024_CT_LEN],
    nonce: [u8; NONCE_LEN],
    prefix: &'a [u8],
    ct: &'a [u8],
}

fn array_at<const N: usize>(file: &[u8], off: usize) -> PvResult<[u8; N]> {
    let src = off
        .checked_add(N)
        .and_then(|end| file.get(off..end))
        .ok_or_else(|| entry_invalid("truncated inbox entry"))?;
    let mut out = [0u8; N];
    out.copy_from_slice(src);
    Ok(out)
}

/// `true` when `file` starts with `PNAI` magic and the supported version.
fn has_magic_and_version(file: &[u8]) -> bool {
    file.get(..OFF_EK_FP)
        .is_some_and(|h| h[..OFF_VERSION] == INBOX_MAGIC && h[OFF_VERSION] == INBOX_VERSION)
}

/// Strict structural parse: size bounds, magic, version, and
/// `ct_len == file.len() - INBOX_PREFIX_LEN` (no trailing bytes).
fn parse_prefix(file: &[u8]) -> PvResult<ParsedPrefix<'_>> {
    if file.len() > MAX_INBOX_FILE_LEN {
        return Err(entry_invalid("inbox entry too large"));
    }
    if file.len() < INBOX_PREFIX_LEN + AEAD_TAG_LEN || !has_magic_and_version(file) {
        return Err(entry_invalid("not a PNAI inbox entry"));
    }
    let ct_len = u32::from_be_bytes(array_at::<4>(file, OFF_CT_LEN)?);
    if usize::try_from(ct_len).ok() != Some(file.len() - INBOX_PREFIX_LEN) {
        return Err(entry_invalid("inbox entry length mismatch"));
    }
    let (prefix, ct) = file.split_at(INBOX_PREFIX_LEN);
    Ok(ParsedPrefix {
        ek_fp: array_at(file, OFF_EK_FP)?,
        kem_ct: array_at(file, OFF_KEM_CT)?,
        nonce: array_at(file, OFF_NONCE)?,
        prefix,
        ct,
    })
}

/// Bounds-checked big-endian reader over the decrypted payload.
struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> PvResult<&'a [u8]> {
        let (head, tail) = self
            .buf
            .split_at_checked(n)
            .ok_or_else(|| entry_invalid("truncated inbox payload"))?;
        self.buf = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> PvResult<[u8; N]> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }
}

/// Validates `file` as a structurally valid `PNAI` v1 inbox blob sealed to
/// `expected_ek_fp` (rejecting v2 direct-write blobs and foreign vaults).
pub(crate) fn validate_inbox_v1_bytes(
    file: &[u8],
    expected_ek_fp: &[u8; ML_KEM_FINGERPRINT_LEN],
) -> PvResult<()> {
    let parsed = parse_prefix(file)?;
    if parsed.ek_fp != *expected_ek_fp {
        return Err(entry_invalid(
            "inbox entry is sealed to a different vault.pub",
        ));
    }
    Ok(())
}

/// Opens a `.pvin` file (`PNAI` v1). Every structural, fingerprint, size, AEAD
/// and payload-validation failure is [`ErrorCode::InboxEntryInvalid`].
pub fn open_inbox_item(
    file: &[u8],
    dk: &MlKem1024DecapsulationKey,
    ek: &MlKem1024EncapsulationKey,
) -> PvResult<InboxItem> {
    let parsed = parse_prefix(file)?;
    if parsed.ek_fp != ek_fingerprint(ek) {
        return Err(entry_invalid(
            "inbox entry is sealed to a different vault.pub",
        ));
    }
    let ss = ml_kem_1024_decapsulate(dk, &MlKem1024Ciphertext(parsed.kem_ct))
        .map_err(|_| entry_invalid("inbox entry decapsulation failed"))?;
    let key = derive_inbox_key(ss.as_bytes(), parsed.prefix);
    drop(ss);
    let plain = decrypt_aead(&key, &parsed.nonce, parsed.prefix, parsed.ct)
        .map_err(|_| entry_invalid("inbox entry authentication failed"))?;
    drop(key);
    decode_inbox_payload(&plain)
}

/// Opens a direct-write `PNAI` v2 envelope (`secret_put`) and verifies that its
/// AAD-bound `mode_byte` matches `expected_mode_byte`. Rejects `PNAI` v1 blobs.
pub fn open_ctl_sealed_secret(
    file: &[u8],
    dk: &MlKem1024DecapsulationKey,
    ek: &MlKem1024EncapsulationKey,
    expected_mode_byte: u8,
) -> PvResult<InboxItem> {
    if file.len() > MAX_CTL_SEAL_LEN {
        return Err(entry_invalid("sealed secret entry too large"));
    }
    if file.len() < CTL_SEAL_PREFIX_LEN + AEAD_TAG_LEN
        || file[..OFF_VERSION] != INBOX_MAGIC
        || file[OFF_VERSION] != CTL_SEAL_VERSION
    {
        return Err(entry_invalid("not a PNAI v2 sealed secret entry"));
    }
    let mode_byte = file[OFF_V2_MODE];
    if mode_byte != expected_mode_byte {
        return Err(entry_invalid("sealed secret mode mismatch"));
    }
    let ct_len = u32::from_be_bytes(array_at::<4>(file, OFF_V2_CT_LEN)?);
    if usize::try_from(ct_len).ok() != Some(file.len() - CTL_SEAL_PREFIX_LEN) {
        return Err(entry_invalid("sealed secret entry length mismatch"));
    }
    let (prefix, ct) = file.split_at(CTL_SEAL_PREFIX_LEN);
    let ek_fp = array_at::<ML_KEM_FINGERPRINT_LEN>(file, OFF_V2_EK_FP)?;
    if ek_fp != ek_fingerprint(ek) {
        return Err(entry_invalid(
            "sealed secret entry is sealed to a different vault.pub",
        ));
    }
    let kem_ct = array_at::<ML_KEM_1024_CT_LEN>(file, OFF_V2_KEM_CT)?;
    let nonce = array_at::<NONCE_LEN>(file, OFF_V2_NONCE)?;
    let ss = ml_kem_1024_decapsulate(dk, &MlKem1024Ciphertext(kem_ct))
        .map_err(|_| entry_invalid("sealed secret decapsulation failed"))?;
    let key = derive_sealed_key(CTX_CTL_SEAL, ss.as_bytes(), prefix);
    drop(ss);
    let plain = decrypt_aead(&key, &nonce, prefix, ct)
        .map_err(|_| entry_invalid("sealed secret authentication failed"))?;
    drop(key);
    decode_inbox_payload(&plain)
}

/// `^[0-9a-f]{16}$`.
fn is_valid_inbox_id(id: &str) -> bool {
    id.len() == ID_LEN
        && id
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// `^[0-9a-f]{16}\.pvin$`.
pub fn is_valid_inbox_filename(name: &str) -> bool {
    name.strip_suffix(PVIN_SUFFIX)
        .is_some_and(is_valid_inbox_id)
}

/// A fresh random `<16 hex>.pvin` file name.
pub fn new_inbox_filename() -> PvResult<String> {
    Ok(format!("{}{PVIN_SUFFIX}", hex_lower(&random_array::<8>()?)))
}

/// Sorted ids (file stems) of every directory entry with a valid inbox file
/// name; a missing directory has none.
fn inbox_ids(dir: &Path) -> PvResult<Vec<String>> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let mut ids = Vec::new();
    for entry in entries {
        let entry = entry?;
        if let Some(id) = entry
            .file_name()
            .to_str()
            .filter(|n| is_valid_inbox_filename(n))
            .and_then(|n| n.strip_suffix(PVIN_SUFFIX))
        {
            ids.push(id.to_owned());
        }
    }
    ids.sort_unstable();
    Ok(ids)
}

/// Number of entries in `dir` with a valid inbox file name (0 if `dir` is missing).
pub fn count_inbox_entries(dir: &Path) -> PvResult<usize> {
    Ok(inbox_ids(dir)?.len())
}

/// Classification of one inbox file in [`list_inbox`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboxStatus {
    New,
    Overwrites,
    Corrupt,
    EkMismatch,
}

/// One row of [`list_inbox`]. `id` is the 16-hex file stem; `digest` is
/// `blake3(file_bytes)` (all zero when the file could not be read).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboxListing {
    pub id: String,
    pub digest: [u8; 32],
    pub status: InboxStatus,
    pub name: Option<String>,
    pub value_len: Option<u32>,
    pub created_unix: Option<u64>,
}

fn classify(
    id: String,
    file: &[u8],
    digest: [u8; 32],
    dk: &MlKem1024DecapsulationKey,
    ek: &MlKem1024EncapsulationKey,
    body: &VaultBody,
) -> InboxListing {
    let bare = |status| InboxListing {
        id: id.clone(),
        digest,
        status,
        name: None,
        value_len: None,
        created_unix: None,
    };
    let foreign = has_magic_and_version(file)
        && array_at::<ML_KEM_FINGERPRINT_LEN>(file, OFF_EK_FP)
            .is_ok_and(|fp| fp != ek_fingerprint(ek));
    if foreign {
        return bare(InboxStatus::EkMismatch);
    }
    match open_inbox_item(file, dk, ek) {
        Ok(item) => InboxListing {
            status: if body.secret(&item.name).is_some() {
                InboxStatus::Overwrites
            } else {
                InboxStatus::New
            },
            value_len: u32::try_from(item.value.len()).ok(),
            created_unix: Some(item.created_unix),
            name: Some(item.name),
            id,
            digest,
        },
        Err(_) => bare(InboxStatus::Corrupt),
    }
}

/// Like [`list_inbox`] but also reports whether more than [`INBOX_LIST_LIMIT`]
/// valid entries existed in `dir`.
pub(crate) fn list_inbox_with_truncated(
    dir: &Path,
    dk: &MlKem1024DecapsulationKey,
    ek: &MlKem1024EncapsulationKey,
    body: &VaultBody,
) -> PvResult<(Vec<InboxListing>, bool)> {
    let mut ids = inbox_ids(dir)?;
    let truncated = ids.len() > INBOX_LIST_LIMIT;
    ids.truncate(INBOX_LIST_LIMIT);
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        let path = dir.join(format!("{id}{PVIN_SUFFIX}"));
        if fs::symlink_metadata(&path).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
            continue;
        }
        match read_inbox_file(dir, &id) {
            Ok((file, digest)) => out.push(classify(id, &file, digest, dk, ek, body)),
            Err(_) => out.push(InboxListing {
                id,
                digest: [0u8; 32],
                status: InboxStatus::Corrupt,
                name: None,
                value_len: None,
                created_unix: None,
            }),
        }
    }
    Ok((out, truncated))
}

/// Lists up to [`INBOX_LIST_LIMIT`] inbox files (lowest ids first, sorted by
/// id). Unreadable, corrupt or foreign-`ek` files are reported with status
/// `Corrupt` / `EkMismatch` instead of failing the listing; a file removed
/// while listing is skipped.
pub fn list_inbox(
    dir: &Path,
    dk: &MlKem1024DecapsulationKey,
    ek: &MlKem1024EncapsulationKey,
    body: &VaultBody,
) -> PvResult<Vec<InboxListing>> {
    list_inbox_with_truncated(dir, dk, ek, body).map(|(items, _)| items)
}

/// Reads `dir/<id>.pvin` (`id` = 16 lowercase hex) with
/// `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, requiring a regular file
/// of at most [`MAX_INBOX_FILE_LEN`] bytes. Returns the bytes and their
/// BLAKE3 digest. A malformed `id` or an oversize file is `inbox_entry_invalid`.
pub fn read_inbox_file(dir: &Path, id: &str) -> PvResult<(Zeroizing<Vec<u8>>, [u8; 32])> {
    if !is_valid_inbox_id(id) {
        return Err(entry_invalid("inbox id must be 16 lowercase hex digits"));
    }
    let path = dir.join(format!("{id}{PVIN_SUFFIX}"));
    let file = sys::open_read_nofollow_nonblock(&path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(entry_invalid(format!(
            "inbox entry {id} is not a regular file"
        )));
    }
    let limit = u64::try_from(MAX_INBOX_FILE_LEN).unwrap_or(u64::MAX);
    if meta.len() > limit {
        return Err(entry_invalid(format!("inbox entry {id} is too large")));
    }
    let mut buf = Zeroizing::new(Vec::new());
    file.take(limit.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() > MAX_INBOX_FILE_LEN {
        return Err(entry_invalid(format!("inbox entry {id} is too large")));
    }
    let digest = *blake3::hash(&buf).as_bytes();
    Ok((buf, digest))
}

/// When `pubkey_path` canonically is `$PVAULT_HOME/vault.pub` and `vault.pv`
/// exists, requires `vault.pub`'s `ek` to equal the `vault.pv` header `ek`
/// (else `inbox_entry_invalid`). Any other pubkey path is not cross-checked.
pub fn check_local_pubkey(pubkey_path: &Path, paths: &PvPaths) -> PvResult<()> {
    let local = match fs::canonicalize(paths.vault_pub()) {
        Ok(p) => p,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if fs::canonicalize(pubkey_path)? != local {
        return Ok(());
    }
    let vault_pv = paths.vault_pv();
    if !vault_pv.try_exists()? {
        return Ok(());
    }
    let armored = fs_io::read_regular_bounded(&local, MAX_ARMORED_KEY_BYTES)
        .map_err(|e| entry_invalid(format!("cannot read vault.pub: {}", e.message)))?;
    let armored =
        std::str::from_utf8(&armored).map_err(|_| entry_invalid("vault.pub is not UTF-8"))?;
    let pub_ek = decode_public_key_armored(armored)
        .map_err(|e| entry_invalid(format!("vault.pub is invalid: {e}")))?;
    let vault = read_vault_file(&vault_pv)?;
    let header = parse_header(&vault)
        .map_err(|e| entry_invalid(format!("vault.pv header is invalid: {}", e.message)))?;
    if pub_ek.0 != header.ek.0 {
        return Err(entry_invalid(
            "vault.pub does not match the vault.pv encapsulation key",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::format::{derive_root, seal_full, KdfId};
    use pentimento_core::crypto::keyfile::encode_public_key_armored;
    use pentimento_core::crypto::pqc::ml_kem_1024_keygen;
    use std::fs;

    fn keys() -> (MlKem1024EncapsulationKey, MlKem1024DecapsulationKey) {
        ml_kem_1024_keygen(&mut getrandom::SysRng).unwrap()
    }

    fn item(name: &str, value: &[u8]) -> InboxItem {
        InboxItem {
            name: name.to_owned(),
            value: Zeroizing::new(value.to_vec()),
            created_unix: 1_800_000_123,
        }
    }

    fn body() -> VaultBody {
        VaultBody::new([1u8; 32], [2u8; 32], false, 1_800_000_000)
    }

    /// Encrypts an arbitrary plaintext under a valid PNAI prefix for `ek`,
    /// bypassing the sealing-side validation (to test the opener's checks).
    fn seal_raw(ek: &MlKem1024EncapsulationKey, plain: &[u8]) -> Vec<u8> {
        use pentimento_core::crypto::pqc::{ek_fingerprint, ml_kem_1024_encapsulate};
        use pentimento_core::crypto::symmetric::encrypt_aead;
        let mut out = Vec::new();
        out.extend_from_slice(&INBOX_MAGIC);
        out.push(INBOX_VERSION);
        out.extend_from_slice(&ek_fingerprint(ek));
        let (kem_ct, ss) = ml_kem_1024_encapsulate(ek, &mut getrandom::SysRng).unwrap();
        out.extend_from_slice(&kem_ct.0);
        let nonce = [7u8; 24];
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&u32::try_from(plain.len() + 16).unwrap().to_be_bytes());
        assert_eq!(out.len(), INBOX_PREFIX_LEN);
        let mut ikm = Vec::new();
        ikm.extend_from_slice(ss.as_bytes());
        ikm.extend_from_slice(blake3::hash(&out).as_bytes());
        let key = blake3::derive_key(CTX_INBOX, &ikm);
        let ct = encrypt_aead(&key, &nonce, &out, plain).unwrap();
        out.extend_from_slice(&ct);
        out
    }

    fn plaintext(name: &[u8], value: &[u8], created: u64) -> Vec<u8> {
        let mut p = vec![u8::try_from(name.len()).unwrap()];
        p.extend_from_slice(name);
        p.extend_from_slice(&u32::try_from(value.len()).unwrap().to_be_bytes());
        p.extend_from_slice(value);
        p.extend_from_slice(&created.to_be_bytes());
        p
    }

    fn assert_invalid<T: fmt::Debug>(r: PvResult<T>) {
        assert_eq!(r.unwrap_err().code, ErrorCode::InboxEntryInvalid);
    }

    #[test]
    fn pnai_round_trip() {
        let (ek, dk) = keys();
        let it = item("github-token", b"ghp_supersecretvalue");
        let file = seal_inbox_item(&ek, &it).unwrap();
        assert_eq!(&file[..4], b"PNAI");
        assert_eq!(file[4], INBOX_VERSION);
        let ct_len = u32::from_be_bytes(file[1613..1617].try_into().unwrap()) as usize;
        assert_eq!(file.len(), INBOX_PREFIX_LEN + ct_len);
        // name_len u8 + name + value_len u32 + value + created u64 + tag.
        assert_eq!(ct_len, 1 + 12 + 4 + 20 + 8 + 16);
        let opened = open_inbox_item(&file, &dk, &ek).unwrap();
        assert_eq!(opened.name, "github-token");
        assert_eq!(&opened.value[..], b"ghp_supersecretvalue");
        assert_eq!(opened.created_unix, 1_800_000_123);
        // Matches an independently built file.
        let raw = seal_raw(&ek, &plaintext(b"github-token", b"ghp_supersecretvalue", 7));
        assert_eq!(open_inbox_item(&raw, &dk, &ek).unwrap().created_unix, 7);
        // Debug never shows the value.
        let dbg = format!("{opened:?}");
        assert!(!dbg.contains("supersecret"), "{dbg}");
        // Fresh randomness per seal.
        assert_ne!(seal_inbox_item(&ek, &it).unwrap(), file);
    }

    #[test]
    fn rejects_bad_filename() {
        assert!(is_valid_inbox_filename("0123456789abcdef.pvin"));
        for bad in [
            "0123456789ABCDEF.pvin",
            "0123456789abcde.pvin",
            "0123456789abcdef0.pvin",
            "0123456789abcdeg.pvin",
            "0123456789abcdef.pvi",
            "0123456789abcdef.pvin.tmp",
            "0123456789abcdef.PVIN",
            "../23456789abcdef.pvin",
            ".0123456789abcdef.pvin",
            "0123456789abcdef",
            "",
            "é123456789abcdef.pvin",
        ] {
            assert!(!is_valid_inbox_filename(bad), "{bad:?}");
        }
        for _ in 0..8 {
            let n = new_inbox_filename().unwrap();
            assert!(is_valid_inbox_filename(&n), "{n}");
        }
        assert_ne!(new_inbox_filename().unwrap(), new_inbox_filename().unwrap());

        let dir = tempfile::tempdir().unwrap();
        assert_eq!(count_inbox_entries(&dir.path().join("missing")).unwrap(), 0);
        fs::write(dir.path().join("0123456789abcdef.pvin"), b"x").unwrap();
        fs::write(dir.path().join("0123456789ABCDEF.pvin"), b"x").unwrap();
        fs::write(dir.path().join("notes.txt"), b"x").unwrap();
        assert_eq!(count_inbox_entries(dir.path()).unwrap(), 1);
        // read_inbox_file takes the 16-hex id and rejects anything else.
        for bad_id in [
            "0123456789abcdef.pvin",
            "0123456789ABCDEF",
            "../x",
            "0123456789abcde",
        ] {
            assert_invalid(read_inbox_file(dir.path(), bad_id));
        }
        let (bytes, digest) = read_inbox_file(dir.path(), "0123456789abcdef").unwrap();
        assert_eq!(&bytes[..], b"x");
        assert_eq!(digest, *blake3::hash(b"x").as_bytes());
        // Symlinks are not followed.
        std::os::unix::fs::symlink(
            dir.path().join("0123456789abcdef.pvin"),
            dir.path().join("aaaaaaaaaaaaaaaa.pvin"),
        )
        .unwrap();
        assert!(read_inbox_file(dir.path(), "aaaaaaaaaaaaaaaa").is_err());
    }

    #[test]
    fn rejects_fingerprint_mismatch() {
        let (ek, _dk) = keys();
        let (ek2, dk2) = keys();
        let file = seal_inbox_item(&ek, &item("api-key", b"value-12345")).unwrap();
        assert_invalid(open_inbox_item(&file, &dk2, &ek2));
        // A forged fingerprint for the right key also fails (AEAD binds the prefix).
        let mut forged = seal_inbox_item(&ek2, &item("api-key", b"value-12345")).unwrap();
        forged[5] ^= 0x01;
        assert_invalid(open_inbox_item(&forged, &dk2, &ek2));
    }

    #[test]
    fn rejects_tampered_ct() {
        let (ek, dk) = keys();
        let file = seal_inbox_item(&ek, &item("api-key", b"value-12345")).unwrap();
        for idx in [
            0,
            4,
            30,
            1000,
            1600,
            1612,
            1616,
            INBOX_PREFIX_LEN + 3,
            file.len() - 1,
        ] {
            let mut t = file.clone();
            t[idx] ^= 0x40;
            assert_invalid(open_inbox_item(&t, &dk, &ek));
        }
        assert_invalid(open_inbox_item(&file[..file.len() - 1], &dk, &ek));
        assert_invalid(open_inbox_item(&file[..INBOX_PREFIX_LEN], &dk, &ek));
        assert_invalid(open_inbox_item(&[], &dk, &ek));
    }

    #[test]
    fn rejects_trailing_bytes() {
        let (ek, dk) = keys();
        // Trailing bytes after ct.
        let mut file = seal_inbox_item(&ek, &item("api-key", b"value-12345")).unwrap();
        file.push(0);
        assert_invalid(open_inbox_item(&file, &dk, &ek));
        // Trailing bytes inside the authenticated plaintext.
        let mut plain = plaintext(b"api-key", b"value-12345", 1);
        plain.push(0);
        assert_invalid(open_inbox_item(&seal_raw(&ek, &plain), &dk, &ek));
        // Truncated plaintext.
        let plain = plaintext(b"api-key", b"value-12345", 1);
        assert_invalid(open_inbox_item(
            &seal_raw(&ek, &plain[..plain.len() - 1]),
            &dk,
            &ek,
        ));
    }

    #[test]
    fn rejects_nul_in_value() {
        let (ek, dk) = keys();
        let err = seal_inbox_item(&ek, &item("api-key", b"value\0with-nul")).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidSecretValue);
        let raw = seal_raw(&ek, &plaintext(b"api-key", b"value\0with-nul", 1));
        assert_invalid(open_inbox_item(&raw, &dk, &ek));
    }

    #[test]
    fn rejects_size_limits() {
        let (ek, dk) = keys();
        for len in [7usize, 65_537] {
            let v = vec![b'a'; len];
            let err = seal_inbox_item(&ek, &item("api-key", &v)).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidSecretValue, "len {len}");
            let raw = seal_raw(&ek, &plaintext(b"api-key", &v, 1));
            assert_invalid(open_inbox_item(&raw, &dk, &ek));
        }
        for len in [8usize, 65_536] {
            let v = vec![b'a'; len];
            let file = seal_inbox_item(&ek, &item("api-key", &v)).unwrap();
            assert!(file.len() <= MAX_INBOX_FILE_LEN);
            assert_eq!(open_inbox_item(&file, &dk, &ek).unwrap().value.len(), len);
        }
        // A well-formed but oversize file (> 70 KiB) is rejected.
        let big = seal_raw(&ek, &plaintext(b"api-key", &vec![b'a'; 70_100], 1));
        assert!(big.len() > MAX_INBOX_FILE_LEN);
        assert_invalid(open_inbox_item(&big, &dk, &ek));
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("00000000000000aa.pvin"), &big).unwrap();
        assert!(read_inbox_file(dir.path(), "00000000000000aa").is_err());
    }

    #[test]
    fn rejects_bad_name_inside() {
        let (ek, dk) = keys();
        for bad in ["Upper", "", "-lead", "has space", &"a".repeat(65)] {
            let err = seal_inbox_item(&ek, &item(bad, b"value-12345")).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidSecretName, "{bad:?}");
            let raw = seal_raw(&ek, &plaintext(bad.as_bytes(), b"value-12345", 1));
            assert_invalid(open_inbox_item(&raw, &dk, &ek));
        }
        // Invalid UTF-8 name.
        let raw = seal_raw(&ek, &plaintext(&[0xff, 0xfe], b"value-12345", 1));
        assert_invalid(open_inbox_item(&raw, &dk, &ek));
    }

    #[test]
    fn list_handles_over_64_and_corrupt_files() {
        let (ek, dk) = keys();
        let (ek2, _) = keys();
        let dir = tempfile::tempdir().unwrap();
        for i in 0..70u64 {
            let file = seal_inbox_item(&ek, &item(&format!("item-{i}"), b"value-12345")).unwrap();
            fs::write(dir.path().join(format!("{i:016x}.pvin")), file).unwrap();
        }
        fs::write(dir.path().join("cccccccccccccccc.pvin"), b"garbage").unwrap();
        let foreign = seal_inbox_item(&ek2, &item("foreign", b"value-12345")).unwrap();
        fs::write(dir.path().join("ffffffffffffffff.pvin"), &foreign).unwrap();
        // Ignored: bad names and a directory.
        fs::write(dir.path().join("README"), b"x").unwrap();
        fs::create_dir(dir.path().join("dddddddddddddddd.tmp")).unwrap();
        assert_eq!(count_inbox_entries(dir.path()).unwrap(), 72);

        let list = list_inbox(dir.path(), &dk, &ek, &body()).unwrap();
        assert_eq!(list.len(), 72);
        let ids: Vec<&str> = list.iter().map(|l| l.id.as_str()).collect();
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        assert_eq!(ids, sorted);
        for l in &list[..70] {
            assert_eq!(l.status, InboxStatus::New, "{}", l.id);
            assert!(l.name.as_deref().unwrap().starts_with("item-"));
            assert_eq!(l.value_len, Some(11));
            assert_eq!(l.created_unix, Some(1_800_000_123));
        }
        let corrupt = &list[70];
        assert_eq!(corrupt.id, "cccccccccccccccc");
        assert_eq!(corrupt.status, InboxStatus::Corrupt);
        assert_eq!(corrupt.digest, *blake3::hash(b"garbage").as_bytes());
        assert_eq!((corrupt.name.clone(), corrupt.value_len), (None, None));
        let mismatch = &list[71];
        assert_eq!(mismatch.id, "ffffffffffffffff");
        assert_eq!(mismatch.status, InboxStatus::EkMismatch);
        assert_eq!(mismatch.digest, *blake3::hash(&foreign).as_bytes());
        assert_eq!(mismatch.name, None);

        // Missing directory lists as empty.
        assert!(list_inbox(&dir.path().join("nope"), &dk, &ek, &body())
            .unwrap()
            .is_empty());
    }

    #[test]
    fn list_caps_at_list_limit() {
        let (ek, dk) = keys();
        let dir = tempfile::tempdir().unwrap();
        for i in 0..(INBOX_LIST_LIMIT as u64 + 3) {
            fs::write(dir.path().join(format!("{i:016x}.pvin")), b"junk").unwrap();
        }
        let list = list_inbox(dir.path(), &dk, &ek, &body()).unwrap();
        assert_eq!(list.len(), INBOX_LIST_LIMIT);
        assert_eq!(list[0].id, "0000000000000000");
        assert!(list.iter().all(|l| l.status == InboxStatus::Corrupt));
    }

    #[test]
    fn list_marks_overwrites() {
        let (ek, dk) = keys();
        let dir = tempfile::tempdir().unwrap();
        let mut b = body();
        b.secret_set("github-token", b"old-value-123", 1).unwrap();
        let a = seal_inbox_item(&ek, &item("github-token", b"new-value-456")).unwrap();
        let n = seal_inbox_item(&ek, &item("fresh-key", b"new-value-789")).unwrap();
        fs::write(dir.path().join("000000000000000a.pvin"), &a).unwrap();
        fs::write(dir.path().join("000000000000000b.pvin"), &n).unwrap();
        let list = list_inbox(dir.path(), &dk, &ek, &b).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].status, InboxStatus::Overwrites);
        assert_eq!(list[0].name.as_deref(), Some("github-token"));
        assert_eq!(list[0].digest, *blake3::hash(&a).as_bytes());
        assert_eq!(list[1].status, InboxStatus::New);
        assert_eq!(list[1].name.as_deref(), Some("fresh-key"));
        assert_eq!(list[1].value_len, Some(13));
    }

    #[test]
    fn local_pubkey_ek_mismatch_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("pv");
        fs::create_dir(&home).unwrap();
        let paths = PvPaths::new(home.clone(), tmp.path().to_path_buf());
        let (ek, dk) = keys();
        let (ek2, _) = keys();
        let salt = [9u8; 16];
        let root = derive_root("master password", &salt, KdfId::FastTest).unwrap();
        let vault = seal_full(
            &root,
            KdfId::FastTest,
            &salt,
            &ek,
            &dk,
            1,
            &body().encode(),
            &mut getrandom::SysRng,
        )
        .unwrap();

        // vault.pub without vault.pv: nothing to cross-check.
        fs::write(paths.vault_pub(), encode_public_key_armored(&ek2)).unwrap();
        check_local_pubkey(&paths.vault_pub(), &paths).unwrap();

        fs::write(paths.vault_pv(), &vault).unwrap();
        // Mismatched ek, via the direct path and via a non-canonical alias.
        assert_invalid(check_local_pubkey(&paths.vault_pub(), &paths));
        let alias = home.join(".").join("vault.pub");
        assert_invalid(check_local_pubkey(&alias, &paths));
        // A copy elsewhere is not the local vault.pub and is not cross-checked.
        let elsewhere = tmp.path().join("other.pub");
        fs::write(&elsewhere, encode_public_key_armored(&ek2)).unwrap();
        check_local_pubkey(&elsewhere, &paths).unwrap();

        // Matching ek passes.
        fs::write(paths.vault_pub(), encode_public_key_armored(&ek)).unwrap();
        check_local_pubkey(&paths.vault_pub(), &paths).unwrap();
        // Garbage local vault.pub is rejected.
        fs::write(paths.vault_pub(), b"not a key").unwrap();
        assert_invalid(check_local_pubkey(&paths.vault_pub(), &paths));
    }

    #[test]
    fn pnai_v2_round_trip_and_domain_separation() {
        let (ek, dk) = keys();
        let (ek2, _dk2) = keys();
        let secret_item = item("api-key", b"super-secret-value-123");

        let v1 = seal_inbox_item(&ek, &secret_item).unwrap();
        let v2_create = seal_ctl_secret(&ek, &secret_item, CTL_SEAL_MODE_CREATE).unwrap();
        let v2_rotate = seal_ctl_secret(&ek, &secret_item, CTL_SEAL_MODE_ROTATE).unwrap();

        assert_eq!(v2_create.len(), v1.len() + 1);
        assert_eq!(v2_create[OFF_VERSION], CTL_SEAL_VERSION);
        assert_eq!(v2_create[OFF_V2_MODE], CTL_SEAL_MODE_CREATE);
        assert_eq!(v2_rotate[OFF_V2_MODE], CTL_SEAL_MODE_ROTATE);

        // Happy paths.
        let opened_create =
            open_ctl_sealed_secret(&v2_create, &dk, &ek, CTL_SEAL_MODE_CREATE).unwrap();
        assert_eq!(opened_create.name, "api-key");
        assert_eq!(opened_create.value.as_slice(), b"super-secret-value-123");
        let opened_rotate =
            open_ctl_sealed_secret(&v2_rotate, &dk, &ek, CTL_SEAL_MODE_ROTATE).unwrap();
        assert_eq!(opened_rotate.value.as_slice(), b"super-secret-value-123");

        // Strict v1 <-> v2 cross-rejection.
        assert_invalid(open_inbox_item(&v2_create, &dk, &ek));
        assert_invalid(validate_inbox_v1_bytes(&v2_create, &ek_fingerprint(&ek)));
        assert_invalid(open_ctl_sealed_secret(&v1, &dk, &ek, CTL_SEAL_MODE_CREATE));

        // Mode mismatch & foreign EK rejection.
        assert_invalid(open_ctl_sealed_secret(
            &v2_create,
            &dk,
            &ek,
            CTL_SEAL_MODE_ROTATE,
        ));
        assert_invalid(open_ctl_sealed_secret(
            &v2_rotate,
            &dk,
            &ek,
            CTL_SEAL_MODE_CREATE,
        ));
        assert_invalid(seal_ctl_secret(&ek, &secret_item, 0x03));

        // validate_inbox_v1_bytes accepts matching v1 and rejects foreign EK.
        validate_inbox_v1_bytes(&v1, &ek_fingerprint(&ek)).unwrap();
        assert_invalid(validate_inbox_v1_bytes(&v1, &ek_fingerprint(&ek2)));
        let v2_foreign = seal_ctl_secret(&ek2, &secret_item, CTL_SEAL_MODE_CREATE).unwrap();
        assert_invalid(open_ctl_sealed_secret(
            &v2_foreign,
            &dk,
            &ek,
            CTL_SEAL_MODE_CREATE,
        ));
    }
}
