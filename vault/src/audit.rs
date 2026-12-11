//! Tamper-evident audit log (`~/.pvault/audit.log`).
//!
//! JSON lines, `0600`, append-only. Every line carries `seq`, `ts`, `prev`
//! (lowercase hex BLAKE3 of the previous full line without `\n`, or
//! [`ZERO_PREV`] for `seq == 1`) and a final `mac` field:
//! `hex(blake3::keyed_hash(audit_mac_key, AUDIT_MAC_PREFIX || prefix))`, where
//! `prefix` is the serialized record without `mac`, up to (excluding) its
//! closing `}`. `"mac": null` is written only for the locked/offline events
//! listed by [`AuditEvent::null_mac_allowed`].
//!
//! On open the writer recovers `(seq, prev)` from the last complete line of
//! `audit.log` (truncating a torn trailing line), or from the rotated file
//! with the highest numeric `<last_seq>` when `audit.log` is missing or empty.
//! At [`ROTATE_AT_BYTES`] the active file is renamed to
//! `audit.<unix>-<last_seq>.log` and the chain continues in a fresh file.

use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use base64::prelude::{Engine as _, BASE64_STANDARD};
use pentimento_core::{SigningPublicKey, SigningSecretKey};
use rustix::fs::{Mode, OFlags};
use serde::{Deserialize, Serialize};

use crate::vault::format::macs_equal;
use crate::{fs_io, hex_decode, hex_lower, now_unix, sys, tty, ErrorCode, PvError, PvResult};

/// Domain prefix of every line MAC.
pub const AUDIT_MAC_PREFIX: &[u8] = b"PNAVMAC\x01";
/// Domain prefix of the ML-DSA-87 checkpoint message.
pub const AUDIT_CKPT_PREFIX: &[u8] = b"PNAVAUD\x01";
/// ML-DSA-87 context string for checkpoint signatures.
pub const AUDIT_DSA_CTX: &[u8] = b"pentimento.app.agent-vault.audit.v1";
/// A checkpoint is due after this many entries.
pub const CHECKPOINT_INTERVAL: u64 = 64;
/// Rotate the active file once it reaches this size (64 MiB).
pub const ROTATE_AT_BYTES: u64 = 67_108_864;
/// `prev` of the first entry (`seq == 1`): 64 × `'0'`.
pub const ZERO_PREV: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// File name of the active audit log inside `PVAULT_HOME`.
pub const AUDIT_LOG_NAME: &str = "audit.log";
/// Maximum byte length of an escaped audit token before the `…` marker.
pub const AUDIT_TOKEN_MAX_BYTES: usize = 256;
/// Upper bound on a single recovered line (sanity limit for tail recovery).
const MAX_LINE_BYTES: u64 = 16 * 1024 * 1024;
/// Backward-scan chunk size for tail recovery.
const SCAN_CHUNK: usize = 8192;

macro_rules! audit_events {
    ($($variant:ident => $wire:literal,)+) => {
        /// Audit event types (C14 wire names, snake_case).
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum AuditEvent {
            $($variant,)+
        }

        impl AuditEvent {
            /// Every event, in declaration order.
            pub const ALL: [AuditEvent; 27] = [$(AuditEvent::$variant,)+];

            /// The stable wire string (identical to the serde form).
            pub fn as_str(&self) -> &'static str {
                match self {
                    $(AuditEvent::$variant => $wire,)+
                }
            }
        }
    };
}

audit_events! {
    ExecStart => "exec_start",
    ExecExit => "exec_exit",
    Approval => "approval",
    AdminAuth => "admin_auth",
    Unlock => "unlock",
    Lock => "lock",
    DaemonStop => "daemon_stop",
    VaultPasswd => "vault_passwd",
    VaultRestore => "vault_restore",
    VaultChangedOnDisk => "vault_changed_on_disk",
    VaultFull => "vault_full",
    SecretSet => "secret_set",
    SecretGet => "secret_get",
    SecretRm => "secret_rm",
    SecretRotate => "secret_rotate",
    PolicySign => "policy_sign",
    PolicyUnpin => "policy_unpin",
    PolicyReject => "policy_reject",
    ProtocolViolation => "protocol_violation",
    PeerUidRejected => "peer_uid_rejected",
    InboxAccept => "inbox_accept",
    InboxReject => "inbox_reject",
    Checkpoint => "checkpoint",
    ApproverAuth => "approver_auth",
    ApproverResolve => "approver_resolve",
    PolicyEditAuth => "policy_edit_auth",
    CtlAuth => "ctl_auth",
}

impl AuditEvent {
    /// Whether `"mac": null` may be written for this event (locked/offline only).
    pub fn null_mac_allowed(&self) -> bool {
        matches!(
            self,
            AuditEvent::AdminAuth
                | AuditEvent::DaemonStop
                | AuditEvent::VaultRestore
                | AuditEvent::PeerUidRejected
                | AuditEvent::ProtocolViolation
        )
    }
}

impl std::fmt::Display for AuditEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The connecting process of an audited event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<i32>,
    pub uid: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
}

/// Optional per-event fields; `None` fields are omitted from the line.
///
/// `argv` elements, `cwd`, `peer.exe` and `approver` are passed through
/// [`audit_token`] when written.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditFields {
    pub exec_id: Option<String>,
    pub generation: Option<u64>,
    pub tool: Option<String>,
    pub argv: Option<Vec<String>>,
    pub cwd: Option<String>,
    pub workspace: Option<String>,
    pub socket: Option<String>,
    pub peer: Option<PeerInfo>,
    pub decision: Option<String>,
    pub code: Option<String>,
    pub exit: Option<i32>,
    pub signal: Option<i32>,
    pub duration_ms: Option<u64>,
    pub redactions: Option<u64>,
    /// `"<name>/<fingerprint>"` of a remote approver (or `"admin"`).
    pub approver: Option<String>,
}

/// The MAC key for a line, or `Null` while locked (allowlisted events only).
#[derive(Clone, Copy)]
pub enum MacKey<'a> {
    Keyed(&'a [u8; 32]),
    Null,
}

/// One line without `mac`, in C14 field order.
#[derive(Serialize)]
struct Record<'a> {
    seq: u64,
    ts: &'a str,
    prev: &'a str,
    event: AuditEvent,
    #[serde(skip_serializing_if = "Option::is_none")]
    exec_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    generation: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tool: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    argv: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cwd: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    workspace: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    socket: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    peer: Option<PeerInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    decision: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exit: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signal: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    redactions: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    approver: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    head: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sig: Option<&'a str>,
}

/// Only `seq` is needed to resume the chain.
#[derive(Deserialize)]
struct SeqOnly {
    seq: u64,
}

fn unavailable(message: impl Into<String>) -> PvError {
    PvError::new(ErrorCode::AuditUnavailable, message)
}

fn io_unavailable(what: &str, path: &Path, e: &io::Error) -> PvError {
    unavailable(format!("{what} {}: {e}", path.display()))
}

/// Append-only writer for the audit chain.
pub struct AuditLog {
    dir: PathBuf,
    file: File,
    next_seq: u64,
    prev_hex: String,
    since_checkpoint: u64,
    bytes: u64,
    rotate_at: u64,
}

impl AuditLog {
    /// Opens (creating if needed) `<pvault_home>/audit.log` and recovers the chain.
    pub fn open(pvault_home: &Path) -> PvResult<Self> {
        Self::open_with_rotate_at(pvault_home, ROTATE_AT_BYTES)
    }

    /// [`AuditLog::open`] with a custom rotation threshold (tests).
    pub fn open_with_rotate_at(pvault_home: &Path, rotate_at: u64) -> PvResult<Self> {
        let dir = pvault_home.to_path_buf();
        let path = dir.join(AUDIT_LOG_NAME);
        let file = open_active(&path)?;
        let size = file
            .metadata()
            .map_err(|e| io_unavailable("cannot stat", &path, &e))?
            .len();
        let (complete_len, last_line) =
            read_tail(&file, size).map_err(|e| io_unavailable("cannot read", &path, &e))?;
        if complete_len < size {
            file.set_len(complete_len)
                .and_then(|()| file.sync_data())
                .map_err(|e| io_unavailable("cannot truncate torn tail of", &path, &e))?;
        }
        let (next_seq, prev_hex) = match last_line {
            Some(line) => resume_from_line(&line, &path)?,
            None => match recover_from_rotated(&dir)? {
                Some(resumed) => resumed,
                None => (1, ZERO_PREV.to_owned()),
            },
        };
        Ok(Self {
            dir,
            file,
            next_seq,
            prev_hex,
            since_checkpoint: 0,
            bytes: complete_len,
            rotate_at,
        })
    }

    /// Appends one entry and returns its `seq`.
    ///
    /// `MacKey::Null` on an event outside [`AuditEvent::null_mac_allowed`] is
    /// refused with `audit_unavailable` and nothing is written.
    pub fn append(
        &mut self,
        event: AuditEvent,
        fields: &AuditFields,
        mac: MacKey<'_>,
    ) -> PvResult<u64> {
        self.append_record(event, fields, None, None, mac)
    }

    /// Appends a signed checkpoint and returns its `seq`.
    ///
    /// `head` is the current `prev`; `sig` is the base64 (standard) ML-DSA
    /// signature over `AUDIT_CKPT_PREFIX || seq_be || prev_raw` under
    /// [`AUDIT_DSA_CTX`]. Resets [`AuditLog::entries_since_checkpoint`].
    pub fn append_checkpoint(
        &mut self,
        sk: &SigningSecretKey,
        audit_mac_key: &[u8; 32],
    ) -> PvResult<u64> {
        let head = self.prev_hex.clone();
        let prev_raw: [u8; 32] = hex_decode(&head)?;
        let msg = checkpoint_message(self.next_seq, &prev_raw);
        let sig = sk.sign(&msg, AUDIT_DSA_CTX, &mut getrandom::SysRng)?;
        let sig_b64 = BASE64_STANDARD.encode(sig);
        self.append_record(
            AuditEvent::Checkpoint,
            &AuditFields::default(),
            Some(&head),
            Some(&sig_b64),
            MacKey::Keyed(audit_mac_key),
        )
    }

    /// Writes one chained line; `head`/`sig` are set only by checkpoints.
    fn append_record(
        &mut self,
        event: AuditEvent,
        fields: &AuditFields,
        head: Option<&str>,
        sig: Option<&str>,
        mac: MacKey<'_>,
    ) -> PvResult<u64> {
        if matches!(mac, MacKey::Null) && !event.null_mac_allowed() {
            return Err(unavailable(format!(
                "\"mac\": null is not allowed for {event}"
            )));
        }
        let seq = self.next_seq;
        let next_seq = seq
            .checked_add(1)
            .ok_or_else(|| unavailable("audit seq overflow"))?;
        self.rotate_if_needed()?;

        let ts = rfc3339_utc(now_unix());
        let record = Record {
            seq,
            ts: &ts,
            prev: &self.prev_hex,
            event,
            exec_id: fields.exec_id.as_deref(),
            generation: fields.generation,
            tool: fields.tool.as_deref(),
            argv: fields
                .argv
                .as_ref()
                .map(|a| a.iter().map(|t| audit_token(t)).collect()),
            cwd: fields.cwd.as_deref().map(audit_token),
            workspace: fields.workspace.as_deref(),
            socket: fields.socket.as_deref(),
            peer: fields.peer.as_ref().map(|p| PeerInfo {
                pid: p.pid,
                uid: p.uid,
                exe: p.exe.as_deref().map(audit_token),
            }),
            decision: fields.decision.as_deref(),
            code: fields.code.as_deref(),
            exit: fields.exit,
            signal: fields.signal,
            duration_ms: fields.duration_ms,
            redactions: fields.redactions,
            approver: fields.approver.as_deref().map(audit_token),
            head,
            sig,
        };
        let mut line = build_line(&record, mac)?;
        let prev_hex = hex_lower(blake3::hash(&line).as_bytes());
        line.push(b'\n');

        let path = self.dir.join(AUDIT_LOG_NAME);
        if let Err(e) = self
            .file
            .write_all(&line)
            .and_then(|()| self.file.sync_data())
        {
            // Roll back a partially written line so the chain stays parseable.
            let _ = self.file.set_len(self.bytes);
            return Err(io_unavailable("cannot write", &path, &e));
        }
        self.bytes = self.bytes.saturating_add(line.len() as u64);
        self.next_seq = next_seq;
        self.prev_hex = prev_hex;
        self.since_checkpoint = if event == AuditEvent::Checkpoint {
            0
        } else {
            self.since_checkpoint.saturating_add(1)
        };
        Ok(seq)
    }

    /// Renames a full `audit.log` to `audit.<unix>-<last_seq>.log` and opens a
    /// fresh one; `seq`/`prev` carry over unchanged.
    fn rotate_if_needed(&mut self) -> PvResult<()> {
        if self.bytes < self.rotate_at || self.next_seq <= 1 {
            return Ok(());
        }
        let last_seq = self.next_seq - 1;
        let active = self.dir.join(AUDIT_LOG_NAME);
        let rotated = self.dir.join(rotated_name(now_unix(), last_seq));
        if rotated.symlink_metadata().is_ok() {
            return Err(unavailable(format!(
                "rotation target {} already exists",
                rotated.display()
            )));
        }
        fs::rename(&active, &rotated).map_err(|e| io_unavailable("cannot rotate", &active, &e))?;
        fs_io::fsync_dir(&self.dir).map_err(|e| unavailable(e.message))?;
        let file = open_active(&active)?;
        let bytes = file
            .metadata()
            .map_err(|e| io_unavailable("cannot stat", &active, &e))?
            .len();
        if bytes != 0 {
            return Err(unavailable(format!(
                "{} reappeared non-empty during rotation",
                active.display()
            )));
        }
        self.file = file;
        self.bytes = 0;
        Ok(())
    }

    /// The `seq` the next entry will receive.
    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Lowercase hex BLAKE3 of the last written line ([`ZERO_PREV`] if none).
    pub fn prev_hex(&self) -> &str {
        &self.prev_hex
    }

    /// Entries appended since the last checkpoint (or since open).
    pub fn entries_since_checkpoint(&self) -> u64 {
        self.since_checkpoint
    }
}

/// Opens the active log `0600` with `O_RDWR | O_CREAT | O_APPEND | O_NOFOLLOW
/// | O_NONBLOCK | O_CLOEXEC` and refuses anything but a regular file.
fn open_active(path: &Path) -> PvResult<File> {
    let fd = rustix::fs::open(
        path,
        OFlags::RDWR
            | OFlags::CREATE
            | OFlags::APPEND
            | OFlags::NOFOLLOW
            | OFlags::NONBLOCK
            | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(|e| io_unavailable("cannot open", path, &io::Error::from(e)))?;
    let file = File::from(fd);
    let meta = file
        .metadata()
        .map_err(|e| io_unavailable("cannot stat", path, &e))?;
    if !meta.is_file() {
        return Err(unavailable(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    Ok(file)
}

/// Serializes `record`, strips its closing `}` (the MAC prefix) and appends
/// `,"mac":"<64 hex>"}` or `,"mac":null}`. No trailing `\n`.
fn build_line(record: &Record<'_>, mac: MacKey<'_>) -> PvResult<Vec<u8>> {
    let mut buf = serde_json::to_vec(record)
        .map_err(|e| unavailable(format!("cannot serialize audit record: {e}")))?;
    if buf.pop() != Some(b'}') {
        return Err(unavailable("audit record is not a JSON object"));
    }
    match mac {
        MacKey::Keyed(key) => {
            let tag = line_mac(key, &buf);
            buf.extend_from_slice(b",\"mac\":\"");
            buf.extend_from_slice(hex_lower(&tag).as_bytes());
            buf.extend_from_slice(b"\"}");
        }
        MacKey::Null => buf.extend_from_slice(b",\"mac\":null}"),
    }
    Ok(buf)
}

/// Offset of the last `\n` strictly before `end`.
fn rfind_newline(file: &File, end: u64) -> io::Result<Option<u64>> {
    let mut buf = [0u8; SCAN_CHUNK];
    let mut end = end;
    while end > 0 {
        let start = end.saturating_sub(SCAN_CHUNK as u64);
        let chunk = &mut buf[..(end - start) as usize];
        file.read_exact_at(chunk, start)?;
        if let Some(i) = chunk.iter().rposition(|&b| b == b'\n') {
            return Ok(Some(start + i as u64));
        }
        end = start;
    }
    Ok(None)
}

/// `(length up to and including the last '\n', last complete line without '\n')`.
fn read_tail(file: &File, size: u64) -> io::Result<(u64, Option<Vec<u8>>)> {
    let Some(last_nl) = rfind_newline(file, size)? else {
        return Ok((0, None));
    };
    let start = rfind_newline(file, last_nl)?.map_or(0, |p| p + 1);
    let len = last_nl - start;
    if len > MAX_LINE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "last audit line exceeds 16 MiB",
        ));
    }
    let mut line = vec![0u8; len as usize];
    file.read_exact_at(&mut line, start)?;
    Ok((last_nl + 1, Some(line)))
}

/// `(seq + 1, blake3_hex(line))` from the last complete line.
fn resume_from_line(line: &[u8], path: &Path) -> PvResult<(u64, String)> {
    let parsed: SeqOnly = serde_json::from_slice(line)
        .map_err(|e| unavailable(format!("cannot parse last line of {}: {e}", path.display())))?;
    let next = parsed
        .seq
        .checked_add(1)
        .ok_or_else(|| unavailable("audit seq overflow"))?;
    Ok((next, hex_lower(blake3::hash(line).as_bytes())))
}

/// Parses `audit.<unix>-<last_seq>.log` into `(unix, last_seq)`.
pub fn parse_rotated_name(name: &str) -> Option<(u64, u64)> {
    let rest = name.strip_prefix("audit.")?.strip_suffix(".log")?;
    let (unix, last) = rest.split_once('-')?;
    let num = |s: &str| {
        if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
            s.parse::<u64>().ok()
        } else {
            None
        }
    };
    Some((num(unix)?, num(last)?))
}

/// Resumes from the rotated file with the highest numeric `last_seq`, if any.
fn recover_from_rotated(dir: &Path) -> PvResult<Option<(u64, String)>> {
    let entries = fs::read_dir(dir).map_err(|e| io_unavailable("cannot list", dir, &e))?;
    let mut newest: Option<(u64, PathBuf)> = None;
    for entry in entries {
        let entry = entry.map_err(|e| io_unavailable("cannot list", dir, &e))?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Some((_, last_seq)) = parse_rotated_name(&name) else {
            continue;
        };
        if newest.as_ref().is_none_or(|(best, _)| last_seq > *best) {
            newest = Some((last_seq, entry.path()));
        }
    }
    let Some((_, path)) = newest else {
        return Ok(None);
    };
    let file = sys::open_read_nofollow_nonblock(&path)
        .map_err(|e| io_unavailable("cannot open", &path, &e))?;
    let meta = file
        .metadata()
        .map_err(|e| io_unavailable("cannot stat", &path, &e))?;
    if !meta.is_file() {
        return Err(unavailable(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    let (_, last_line) =
        read_tail(&file, meta.len()).map_err(|e| io_unavailable("cannot read", &path, &e))?;
    let line =
        last_line.ok_or_else(|| unavailable(format!("{} has no complete line", path.display())))?;
    resume_from_line(&line, &path).map(Some)
}

/// Escapes an untrusted token for the audit log ([`tty::escape_display`]) and
/// caps it at [`AUDIT_TOKEN_MAX_BYTES`] bytes, cut on a char boundary and
/// followed by `…`.
pub fn audit_token(token: &str) -> String {
    let escaped = tty::escape_display(token);
    if escaped.len() <= AUDIT_TOKEN_MAX_BYTES {
        return escaped;
    }
    let mut cut = AUDIT_TOKEN_MAX_BYTES;
    while !escaped.is_char_boundary(cut) {
        cut -= 1;
    }
    let mut out = String::with_capacity(cut + '…'.len_utf8());
    out.push_str(&escaped[..cut]);
    out.push('…');
    out
}

/// `blake3::keyed_hash(audit_mac_key, AUDIT_MAC_PREFIX || prefix)`.
pub fn line_mac(audit_mac_key: &[u8; 32], prefix: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(audit_mac_key);
    hasher.update(AUDIT_MAC_PREFIX);
    hasher.update(prefix);
    *hasher.finalize().as_bytes()
}

/// Formats Unix seconds as RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn rfc3339_utc(unix_secs: u64) -> String {
    let days = unix_secs / 86_400;
    let rem = unix_secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Days since 1970-01-01 → proleptic Gregorian `(year, month, day)`
/// (Hinnant's `civil_from_days`, non-negative domain).
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    (y, m, d)
}

/// `audit.<unix>-<last_seq>.log`
pub fn rotated_name(unix: u64, last_seq: u64) -> String {
    format!("audit.{unix}-{last_seq}.log")
}

/// `AUDIT_CKPT_PREFIX || seq.to_be_bytes() || prev_raw`.
fn checkpoint_message(seq: u64, prev_raw: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(AUDIT_CKPT_PREFIX.len() + 8 + 32);
    msg.extend_from_slice(AUDIT_CKPT_PREFIX);
    msg.extend_from_slice(&seq.to_be_bytes());
    msg.extend_from_slice(prev_raw);
    msg
}

/// Result of [`verify_audit`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifyReport {
    /// `true` iff the whole chain verified.
    pub ok: bool,
    /// Number of audit files examined.
    pub files: usize,
    /// Entries verified before the first failure (all entries when `ok`).
    pub entries: u64,
    /// Checkpoints whose signature verified.
    pub checkpoints: u64,
    pub info: Vec<String>,
    pub warnings: Vec<String>,
    /// The first failure, when `!ok`.
    pub error: Option<String>,
}

/// One parsed line: the record without `mac` (unknown or duplicate fields are
/// rejected, so `mac` cannot hide inside the MAC'd prefix).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)] // Fields are parsed for strictness, not all are read.
struct LineRecord {
    seq: u64,
    ts: String,
    prev: String,
    event: AuditEvent,
    exec_id: Option<String>,
    generation: Option<u64>,
    tool: Option<String>,
    argv: Option<Vec<String>>,
    cwd: Option<String>,
    workspace: Option<String>,
    socket: Option<String>,
    peer: Option<LinePeer>,
    decision: Option<String>,
    code: Option<String>,
    exit: Option<i32>,
    signal: Option<i32>,
    duration_ms: Option<u64>,
    redactions: Option<u64>,
    approver: Option<String>,
    head: Option<String>,
    sig: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct LinePeer {
    pid: Option<i32>,
    uid: u32,
    exe: Option<String>,
}

/// `Some(raw)` for exactly 64 lowercase hex digits.
fn lower_hex32(s: &str) -> Option<[u8; 32]> {
    let raw: [u8; 32] = hex_decode(s).ok()?;
    (hex_lower(&raw) == s).then_some(raw)
}

/// Chain state carried across lines and files.
struct ChainState<'a> {
    key: &'a [u8; 32],
    vk: &'a SigningPublicKey,
    expected_seq: u64,
    prev: String,
    last_generation: Option<u64>,
    since_checkpoint: u64,
}

impl ChainState<'_> {
    /// Verifies one line (without `\n`); `Err` describes the first violation.
    fn check_line(&mut self, line: &str, report: &mut VerifyReport) -> Result<(), String> {
        let seq_hint = self.expected_seq;
        let body = line
            .strip_suffix('}')
            .ok_or_else(|| format!("seq {seq_hint}: line is not a JSON object"))?;
        let idx = body
            .rfind(",\"mac\":")
            .ok_or_else(|| format!("seq {seq_hint}: missing final \"mac\" field"))?;
        let prefix = &body[..idx];
        let mac_value = &body[idx + ",\"mac\":".len()..];
        let mac = if mac_value == "null" {
            None
        } else {
            let hex = mac_value
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .and_then(lower_hex32)
                .ok_or_else(|| {
                    format!(
                        "seq {seq_hint}: \"mac\" is not the final field or not 64 lowercase hex"
                    )
                })?;
            Some(hex)
        };
        let rec: LineRecord = serde_json::from_str(&format!("{prefix}}}"))
            .map_err(|e| format!("seq {seq_hint}: malformed record: {e}"))?;

        if rec.seq != self.expected_seq {
            return Err(format!(
                "seq mismatch: expected {}, found {} (deleted, inserted or reordered lines)",
                self.expected_seq, rec.seq
            ));
        }
        let seq = rec.seq;
        if rec.prev != self.prev {
            return Err(format!("seq {seq}: prev does not match the previous line"));
        }
        match mac {
            None if !rec.event.null_mac_allowed() => {
                return Err(format!(
                    "seq {seq}: \"mac\": null is not allowed for {}",
                    rec.event
                ));
            }
            None => {}
            Some(tag) if !macs_equal(&tag, &line_mac(self.key, prefix.as_bytes())) => {
                return Err(format!("seq {seq}: mac mismatch"));
            }
            Some(_) => {}
        }

        if rec.event == AuditEvent::Checkpoint {
            self.check_checkpoint(&rec)?;
            report.checkpoints += 1;
            self.since_checkpoint = 0;
        } else {
            if rec.head.is_some() || rec.sig.is_some() {
                return Err(format!(
                    "seq {seq}: head/sig are only allowed on checkpoint lines"
                ));
            }
            self.since_checkpoint += 1;
        }

        match rec.event {
            AuditEvent::VaultRestore => {
                self.last_generation = None;
                report.info.push(format!(
                    "generation baseline reset after vault_restore at seq {seq}"
                ));
            }
            AuditEvent::Unlock | AuditEvent::VaultPasswd => {
                if let Some(g) = rec.generation {
                    if let Some(prev_g) = self.last_generation {
                        if g < prev_g {
                            return Err(format!(
                                "seq {seq}: unexplained generation decrease \
                                 ({prev_g} -> {g}) on {}",
                                rec.event
                            ));
                        }
                    }
                    self.last_generation = Some(g);
                }
            }
            _ => {}
        }

        self.prev = hex_lower(blake3::hash(line.as_bytes()).as_bytes());
        self.expected_seq = seq
            .checked_add(1)
            .ok_or_else(|| format!("seq {seq}: seq overflow"))?;
        report.entries += 1;
        Ok(())
    }

    fn check_checkpoint(&self, rec: &LineRecord) -> Result<(), String> {
        let seq = rec.seq;
        let head = rec
            .head
            .as_deref()
            .ok_or_else(|| format!("seq {seq}: checkpoint without head"))?;
        if head != rec.prev {
            return Err(format!("seq {seq}: checkpoint head does not equal prev"));
        }
        let prev_raw = lower_hex32(head)
            .ok_or_else(|| format!("seq {seq}: checkpoint head is not 64 lowercase hex"))?;
        let sig = rec
            .sig
            .as_deref()
            .ok_or_else(|| format!("seq {seq}: checkpoint without sig"))?;
        let sig = BASE64_STANDARD
            .decode(sig)
            .map_err(|e| format!("seq {seq}: checkpoint sig is not base64: {e}"))?;
        self.vk
            .verify(&checkpoint_message(seq, &prev_raw), AUDIT_DSA_CTX, &sig)
            .map_err(|e| format!("seq {seq}: checkpoint signature invalid: {e}"))
    }
}

/// Reads a whole audit file, refusing symlinks, FIFOs and other non-regular files.
fn read_audit_file(path: &Path) -> PvResult<Vec<u8>> {
    let mut file = sys::open_read_nofollow_nonblock(path)
        .map_err(|e| io_unavailable("cannot open", path, &e))?;
    let meta = file
        .metadata()
        .map_err(|e| io_unavailable("cannot stat", path, &e))?;
    if !meta.is_file() {
        return Err(unavailable(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    io::Read::read_to_end(&mut file, &mut buf)
        .map_err(|e| io_unavailable("cannot read", path, &e))?;
    Ok(buf)
}

/// Verifies the whole chain (rotated files, then `audit.log`): contiguous
/// `seq` from 1, the `prev` chain, final-field line MACs (`null` only for
/// allowlisted events), checkpoint signatures, and that `unlock` /
/// `vault_passwd` generations never decrease except across `vault_restore`.
/// Stops at the first violation.
pub fn verify_audit(
    pvault_home: &Path,
    audit_mac_key: &[u8; 32],
    vk: &SigningPublicKey,
) -> VerifyReport {
    let mut report = VerifyReport::default();
    let files = match list_audit_files(pvault_home) {
        Ok(files) => files,
        Err(e) => {
            report.error = Some(e.message);
            return report;
        }
    };
    report.files = files.len();
    let mut state = ChainState {
        key: audit_mac_key,
        vk,
        expected_seq: 1,
        prev: ZERO_PREV.to_owned(),
        last_generation: None,
        since_checkpoint: 0,
    };
    let active = pvault_home.join(AUDIT_LOG_NAME);
    for path in &files {
        if let Err(e) = verify_file(path, path == &active, &mut state, &mut report) {
            report.error = Some(e);
            return report;
        }
    }
    if state.since_checkpoint > 0 {
        report.warnings.push(format!(
            "{} trailing entries are not covered by a checkpoint signature",
            state.since_checkpoint
        ));
    }
    report.ok = true;
    report
}

fn verify_file(
    path: &Path,
    is_active: bool,
    state: &mut ChainState<'_>,
    report: &mut VerifyReport,
) -> Result<(), String> {
    let bytes = read_audit_file(path).map_err(|e| e.message)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|e| format!("{}: not valid UTF-8: {e}", path.display()))?;
    let mut rest = text;
    let mut last_seq = None;
    while !rest.is_empty() {
        let Some((line, tail)) = rest.split_once('\n') else {
            if is_active {
                report.warnings.push(format!(
                    "{}: ignoring torn trailing line ({} bytes)",
                    path.display(),
                    rest.len()
                ));
                break;
            }
            return Err(format!("{}: torn trailing line", path.display()));
        };
        state
            .check_line(line, report)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        last_seq = Some(state.expected_seq - 1);
        rest = tail;
    }
    if !is_active {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        let named = parse_rotated_name(name).map(|(_, s)| s);
        if last_seq.is_none() || named != last_seq {
            return Err(format!(
                "{}: last seq {last_seq:?} does not match the file name",
                path.display()
            ));
        }
    }
    Ok(())
}

/// Rotated files sorted by numeric `<last_seq>` (then `<unix>`), then
/// `audit.log` if present. A missing `pvault_home` yields no files.
pub fn list_audit_files(pvault_home: &Path) -> PvResult<Vec<PathBuf>> {
    let entries = match fs::read_dir(pvault_home) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io_unavailable("cannot list", pvault_home, &e)),
    };
    let mut rotated: Vec<(u64, u64, PathBuf)> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| io_unavailable("cannot list", pvault_home, &e))?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if let Some((unix, last_seq)) = parse_rotated_name(&name) {
            rotated.push((last_seq, unix, entry.path()));
        }
    }
    rotated.sort();
    let mut out: Vec<PathBuf> = rotated.into_iter().map(|(_, _, p)| p).collect();
    let active = pvault_home.join(AUDIT_LOG_NAME);
    if active.symlink_metadata().is_ok() {
        out.push(active);
    }
    Ok(out)
}

/// [`tty::escape_display`] over the whole line: it is applied per 256-scalar
/// chunk so long audit lines are escaped in full instead of summarized.
fn escape_line(line: &str) -> String {
    const CHUNK: usize = 256;
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while !rest.is_empty() {
        let cut = rest
            .char_indices()
            .nth(CHUNK)
            .map_or(rest.len(), |(i, _)| i);
        out.push_str(&tty::escape_display(&rest[..cut]));
        rest = &rest[cut..];
    }
    out
}

/// Calls `visit` on every complete line across `audit.log` and the rotated
/// files, newest first, until it returns `false`. A torn trailing line is
/// skipped.
fn walk_tail_newest_first(
    pvault_home: &Path,
    mut visit: impl FnMut(&[u8]) -> bool,
) -> PvResult<()> {
    for path in list_audit_files(pvault_home)?.iter().rev() {
        let bytes = read_audit_file(path)?;
        let complete = match bytes.iter().rposition(|&b| b == b'\n') {
            Some(i) => &bytes[..i],
            None => continue,
        };
        for line in complete.split(|&b| b == b'\n').rev() {
            if !visit(line) {
                return Ok(());
            }
        }
    }
    Ok(())
}

/// The last `n` complete lines across rotated files and `audit.log`, oldest
/// first, each escaped for terminal display. A torn trailing line is skipped.
pub fn tail_lines(pvault_home: &Path, n: usize) -> PvResult<Vec<String>> {
    if n == 0 {
        return Ok(Vec::new());
    }
    let mut out: Vec<String> = Vec::new();
    walk_tail_newest_first(pvault_home, |line| {
        out.push(escape_line(&String::from_utf8_lossy(line)));
        out.len() < n
    })?;
    out.reverse();
    Ok(out)
}

/// Raw (unescaped) audit lines returned by [`tail_raw`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawTail {
    /// Lines oldest first, decoded with `String::from_utf8_lossy`.
    pub lines: Vec<String>,
    /// Ascending indices into `lines` of lines cut to `line_max` bytes.
    pub cut: Vec<usize>,
    /// Whether older lines were dropped to fit the byte budget.
    pub truncated: bool,
}

/// Truncates `s` to the largest char boundary `<= max_bytes`. Returns
/// whether anything was removed.
pub(crate) fn truncate_at_char_boundary(s: &mut String, max_bytes: usize) -> bool {
    if s.len() <= max_bytes {
        return false;
    }
    let mut end = max_bytes;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    true
}

/// The last `n` complete lines like [`tail_lines`], but raw: never escaped.
/// A line above `line_max` bytes is cut on a char boundary and listed in
/// `cut`. Each line costs its JSON string length plus one; the walk stops
/// before the line that would push the total above `budget` and then sets
/// `truncated`.
pub fn tail_raw(pvault_home: &Path, n: usize, line_max: usize, budget: usize) -> PvResult<RawTail> {
    let mut picked: Vec<(String, bool)> = Vec::new();
    let mut truncated = false;
    if n > 0 {
        let mut used = 0usize;
        let mut failure = None;
        walk_tail_newest_first(pvault_home, |raw| {
            let mut line = String::from_utf8_lossy(raw).into_owned();
            let was_cut = truncate_at_char_boundary(&mut line, line_max);
            let cost = match serde_json::to_string(&line) {
                Ok(json) => json.len() + 1,
                Err(e) => {
                    failure = Some(unavailable(format!("cannot encode audit line: {e}")));
                    return false;
                }
            };
            match used.checked_add(cost) {
                Some(total) if total <= budget => used = total,
                _ => {
                    truncated = true;
                    return false;
                }
            }
            picked.push((line, was_cut));
            picked.len() < n
        })?;
        if let Some(e) = failure {
            return Err(e);
        }
    }
    picked.reverse();
    let mut lines = Vec::with_capacity(picked.len());
    let mut cut = Vec::new();
    for (i, (line, was_cut)) in picked.into_iter().enumerate() {
        if was_cut {
            cut.push(i);
        }
        lines.push(line);
    }
    Ok(RawTail {
        lines,
        cut,
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctl::wire::{CTL_AUDIT_LINES_BUDGET, CTL_AUDIT_LINE_MAX, CTL_MAX_AUDIT_TAIL};
    use crate::{hex_lower, ErrorCode};
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    const KEY: [u8; 32] = [7u8; 32];

    fn active(dir: &Path) -> PathBuf {
        dir.join(AUDIT_LOG_NAME)
    }

    fn read_lines(path: &Path) -> Vec<String> {
        fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn json(line: &str) -> serde_json::Value {
        serde_json::from_str(line).unwrap()
    }

    fn b3hex(line: &str) -> String {
        hex_lower(blake3::hash(line.as_bytes()).as_bytes())
    }

    fn keyed(log: &mut AuditLog, event: AuditEvent, fields: &AuditFields) -> u64 {
        log.append(event, fields, MacKey::Keyed(&KEY)).unwrap()
    }

    /// Rotated files sorted by numeric `last_seq`, then `audit.log`.
    fn chain_files(dir: &Path) -> Vec<PathBuf> {
        let mut rotated: Vec<(u64, PathBuf)> = fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| {
                let e = e.unwrap();
                let name = e.file_name().into_string().unwrap();
                let rest = name.strip_prefix("audit.")?.strip_suffix(".log")?;
                let (_, last) = rest.split_once('-')?;
                Some((last.parse().unwrap(), e.path()))
            })
            .collect();
        rotated.sort();
        let mut out: Vec<PathBuf> = rotated.into_iter().map(|(_, p)| p).collect();
        if active(dir).exists() {
            out.push(active(dir));
        }
        out
    }

    fn assert_chain(lines: &[String]) {
        let mut prev = ZERO_PREV.to_owned();
        for (i, line) in lines.iter().enumerate() {
            let v = json(line);
            assert_eq!(v["seq"], (i + 1) as u64, "seq of line {i}");
            assert_eq!(v["prev"], prev.as_str(), "prev of line {i}");
            prev = b3hex(line);
        }
    }

    #[test]
    fn first_entry_has_zero_prev_and_seq1() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = AuditLog::open(dir.path()).unwrap();
        assert_eq!(log.next_seq(), 1);
        assert_eq!(log.prev_hex(), ZERO_PREV);
        assert_eq!(log.entries_since_checkpoint(), 0);
        let fields = AuditFields {
            generation: Some(3),
            ..Default::default()
        };
        assert_eq!(keyed(&mut log, AuditEvent::Unlock, &fields), 1);

        let lines = read_lines(&active(dir.path()));
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("{\"seq\":1,\"ts\":\""), "{}", lines[0]);
        let v = json(&lines[0]);
        assert_eq!(v["seq"], 1);
        assert_eq!(v["prev"], ZERO_PREV);
        assert_eq!(v["event"], "unlock");
        assert_eq!(v["generation"], 3);
        assert!(v.get("exec_id").is_none());
        assert!(v.get("argv").is_none());
        assert!(v.get("head").is_none());
        let ts = v["ts"].as_str().unwrap();
        assert_eq!(ts.len(), 20);
        assert!(ts.ends_with('Z') && ts.as_bytes()[10] == b'T');

        assert_eq!(log.next_seq(), 2);
        assert_eq!(log.prev_hex(), b3hex(&lines[0]));
        assert_eq!(log.entries_since_checkpoint(), 1);
        let mode = fs::metadata(active(dir.path()))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn prev_is_blake3_of_previous_line() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = AuditLog::open(dir.path()).unwrap();
        for i in 0..4u64 {
            let fields = AuditFields {
                argv: Some(vec![format!("NAME_{i}")]),
                ..Default::default()
            };
            assert_eq!(keyed(&mut log, AuditEvent::SecretSet, &fields), i + 1);
        }
        let lines = read_lines(&active(dir.path()));
        assert_eq!(lines.len(), 4);
        assert_chain(&lines);
        assert_eq!(log.prev_hex(), b3hex(&lines[3]));
    }

    #[test]
    fn mac_is_final_field_and_matches_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = AuditLog::open(dir.path()).unwrap();
        let fields = AuditFields {
            exec_id: Some("e1".into()),
            generation: Some(9),
            tool: Some("gh".into()),
            argv: Some(vec!["gh".into(), "pr".into()]),
            cwd: Some("/w".into()),
            workspace: Some("/w".into()),
            socket: Some("host".into()),
            peer: Some(PeerInfo {
                pid: Some(42),
                uid: 1000,
                exe: Some("/usr/bin/x".into()),
            }),
            decision: Some("allowed".into()),
            code: Some("none".into()),
            exit: Some(0),
            signal: Some(15),
            duration_ms: Some(12),
            redactions: Some(2),
            approver: Some("macbook/1A2B-3C4D-5E6F-7081-92A3-B4C5-D6E7-F809".into()),
        };
        keyed(&mut log, AuditEvent::ExecStart, &fields);
        let line = read_lines(&active(dir.path())).remove(0);

        let order = [
            "seq",
            "ts",
            "prev",
            "event",
            "exec_id",
            "generation",
            "tool",
            "argv",
            "cwd",
            "workspace",
            "socket",
            "peer",
            "decision",
            "code",
            "exit",
            "signal",
            "duration_ms",
            "redactions",
            "approver",
            "mac",
        ];
        let mut last = 0;
        for key in order {
            let pos = line
                .find(&format!("\"{key}\":"))
                .unwrap_or_else(|| panic!("missing {key}: {line}"));
            assert!(pos >= last, "{key} out of order: {line}");
            last = pos;
        }
        assert!(line.contains("\"peer\":{\"pid\":42,\"uid\":1000,\"exe\":\"/usr/bin/x\"}"));

        let idx = line.rfind(",\"mac\":\"").unwrap();
        assert!(line.ends_with("\"}"));
        let prefix = &line[..idx];
        let mac_hex = &line[idx + 8..line.len() - 2];
        assert_eq!(mac_hex.len(), 64);
        assert_eq!(mac_hex, hex_lower(&line_mac(&KEY, prefix.as_bytes())));
        let mut msg = AUDIT_MAC_PREFIX.to_vec();
        msg.extend_from_slice(prefix.as_bytes());
        assert_eq!(
            line_mac(&KEY, prefix.as_bytes()),
            *blake3::keyed_hash(&KEY, &msg).as_bytes()
        );
        // The prefix is the complete record without `mac`, minus its `}`.
        let without_mac = json(&format!("{prefix}}}"));
        assert!(without_mac.get("mac").is_none());
        assert_eq!(without_mac["seq"], 1);
        assert_eq!(without_mac["redactions"], 2);
        assert_eq!(
            without_mac["approver"],
            "macbook/1A2B-3C4D-5E6F-7081-92A3-B4C5-D6E7-F809"
        );
    }

    #[test]
    fn approver_events_have_wire_names() {
        assert_eq!(AuditEvent::ALL.len(), 27);
        assert_eq!(AuditEvent::ApproverAuth.as_str(), "approver_auth");
        assert_eq!(AuditEvent::ApproverResolve.as_str(), "approver_resolve");
        for e in AuditEvent::ALL {
            assert_eq!(
                serde_json::to_string(&e).unwrap(),
                format!("\"{}\"", e.as_str())
            );
        }
    }

    #[test]
    fn ctl_auth_event_wire_name_and_mac_policy() {
        assert_eq!(AuditEvent::CtlAuth.as_str(), "ctl_auth");
        assert_eq!(
            serde_json::to_string(&AuditEvent::CtlAuth).unwrap(),
            "\"ctl_auth\""
        );
        assert!(!AuditEvent::CtlAuth.null_mac_allowed());
        let i = AuditEvent::ALL
            .iter()
            .position(|e| *e == AuditEvent::CtlAuth)
            .unwrap();
        assert_eq!(AuditEvent::ALL[i - 1], AuditEvent::PolicyEditAuth);
    }

    #[test]
    fn policy_edit_auth_event_wire_name_and_mac_policy() {
        assert_eq!(AuditEvent::PolicyEditAuth.as_str(), "policy_edit_auth");
        assert_eq!(
            serde_json::to_string(&AuditEvent::PolicyEditAuth).unwrap(),
            "\"policy_edit_auth\""
        );
        assert!(!AuditEvent::PolicyEditAuth.null_mac_allowed());
    }

    #[test]
    fn null_mac_rejected_for_unlocked_only_events() {
        let allowed: Vec<_> = AuditEvent::ALL
            .iter()
            .filter(|e| e.null_mac_allowed())
            .map(|e| e.as_str())
            .collect();
        assert_eq!(
            allowed,
            [
                "admin_auth",
                "daemon_stop",
                "vault_restore",
                "protocol_violation",
                "peer_uid_rejected"
            ]
        );
        let dir = tempfile::tempdir().unwrap();
        let mut log = AuditLog::open(dir.path()).unwrap();
        for event in AuditEvent::ALL.iter().filter(|e| !e.null_mac_allowed()) {
            let err = log
                .append(*event, &AuditFields::default(), MacKey::Null)
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::AuditUnavailable, "{event:?}");
        }
        assert_eq!(log.next_seq(), 1);
        assert_eq!(log.prev_hex(), ZERO_PREV);
        assert_eq!(fs::read(active(dir.path())).unwrap(), b"");
    }

    #[test]
    fn null_mac_written_for_allowlisted_events() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = AuditLog::open(dir.path()).unwrap();
        let allowed: Vec<_> = AuditEvent::ALL
            .into_iter()
            .filter(AuditEvent::null_mac_allowed)
            .collect();
        for event in &allowed {
            log.append(*event, &AuditFields::default(), MacKey::Null)
                .unwrap();
        }
        let lines = read_lines(&active(dir.path()));
        assert_eq!(lines.len(), allowed.len());
        for (line, event) in lines.iter().zip(&allowed) {
            assert!(line.ends_with(",\"mac\":null}"), "{line}");
            let v = json(line);
            assert!(v["mac"].is_null());
            assert_eq!(v["event"], event.as_str());
        }
        assert_chain(&lines);
    }

    #[test]
    fn tail_recovery_resumes_seq_and_prev() {
        let dir = tempfile::tempdir().unwrap();
        {
            let mut log = AuditLog::open(dir.path()).unwrap();
            for _ in 0..3 {
                keyed(&mut log, AuditEvent::Lock, &AuditFields::default());
            }
        }
        let lines = read_lines(&active(dir.path()));
        let mut log = AuditLog::open(dir.path()).unwrap();
        assert_eq!(log.next_seq(), 4);
        assert_eq!(log.prev_hex(), b3hex(&lines[2]));
        assert_eq!(
            keyed(&mut log, AuditEvent::Unlock, &AuditFields::default()),
            4
        );
        assert_chain(&read_lines(&active(dir.path())));
    }

    #[test]
    fn partial_trailing_line_truncated_on_open() {
        let dir = tempfile::tempdir().unwrap();
        {
            let mut log = AuditLog::open(dir.path()).unwrap();
            keyed(&mut log, AuditEvent::Lock, &AuditFields::default());
            keyed(&mut log, AuditEvent::Lock, &AuditFields::default());
        }
        let good = fs::read(active(dir.path())).unwrap();
        let lines = read_lines(&active(dir.path()));
        fs::OpenOptions::new()
            .append(true)
            .open(active(dir.path()))
            .unwrap()
            .write_all(b"{\"seq\":3,\"ts\":\"19")
            .unwrap();

        let mut log = AuditLog::open(dir.path()).unwrap();
        assert_eq!(fs::read(active(dir.path())).unwrap(), good);
        assert_eq!(log.next_seq(), 3);
        assert_eq!(log.prev_hex(), b3hex(&lines[1]));
        keyed(&mut log, AuditEvent::Unlock, &AuditFields::default());
        let lines = read_lines(&active(dir.path()));
        assert_eq!(lines.len(), 3);
        assert_chain(&lines);

        // A file holding only a torn line is truncated to empty.
        let dir2 = tempfile::tempdir().unwrap();
        fs::write(active(dir2.path()), b"{\"seq\":1,\"t").unwrap();
        let log = AuditLog::open(dir2.path()).unwrap();
        assert_eq!(log.next_seq(), 1);
        assert_eq!(log.prev_hex(), ZERO_PREV);
        assert_eq!(fs::read(active(dir2.path())).unwrap(), b"");
    }

    #[test]
    fn rotation_renames_and_continues_chain() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = AuditLog::open_with_rotate_at(dir.path(), 512).unwrap();
        for i in 1..=20u64 {
            let fields = AuditFields {
                argv: Some(vec!["x".repeat(40)]),
                ..Default::default()
            };
            assert_eq!(keyed(&mut log, AuditEvent::SecretGet, &fields), i);
        }
        let files = chain_files(dir.path());
        assert!(files.len() >= 3, "{files:?}");
        let mut all = Vec::new();
        for (i, path) in files.iter().enumerate() {
            let lines = read_lines(path);
            assert!(!lines.is_empty());
            let mode = fs::metadata(path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{path:?}");
            if i + 1 < files.len() {
                let name = path.file_name().unwrap().to_str().unwrap().to_owned();
                let last_seq = json(lines.last().unwrap())["seq"].as_u64().unwrap();
                assert!(name.ends_with(&format!("-{last_seq}.log")), "{name}");
                // Rotated at the first append that started at >= 512 bytes.
                let size = fs::metadata(path).unwrap().len();
                let last_len = lines.last().unwrap().len() as u64 + 1;
                assert!(size >= 512 && size - last_len < 512, "{name}: {size}");
            }
            all.extend(lines);
        }
        assert_eq!(all.len(), 20);
        assert_chain(&all);
        assert_eq!(log.prev_hex(), b3hex(all.last().unwrap()));
        assert!(rotated_name(1_700_000_000, 7) == "audit.1700000000-7.log");
    }

    #[test]
    fn recovery_from_rotated_when_active_missing() {
        let dir = tempfile::tempdir().unwrap();
        {
            let mut log = AuditLog::open_with_rotate_at(dir.path(), 512).unwrap();
            for _ in 0..40 {
                keyed(&mut log, AuditEvent::Lock, &AuditFields::default());
            }
        }
        let files = chain_files(dir.path());
        // Rotated `last_seq` values cross a digit boundary (numeric sort).
        assert!(files.len() >= 4, "{files:?}");
        fs::remove_file(active(dir.path())).unwrap();
        let newest = chain_files(dir.path()).pop().unwrap();
        let tail = read_lines(&newest).pop().unwrap();
        let last_seq = json(&tail)["seq"].as_u64().unwrap();
        assert!(last_seq >= 10);

        let log = AuditLog::open_with_rotate_at(dir.path(), 512).unwrap();
        assert_eq!(log.next_seq(), last_seq + 1);
        assert_eq!(log.prev_hex(), b3hex(&tail));
        drop(log);

        // An empty active file also falls back to the newest rotated file.
        fs::write(active(dir.path()), b"").unwrap();
        let mut log = AuditLog::open_with_rotate_at(dir.path(), 512).unwrap();
        assert_eq!(log.next_seq(), last_seq + 1);
        assert_eq!(log.prev_hex(), b3hex(&tail));
        keyed(&mut log, AuditEvent::Unlock, &AuditFields::default());
        let mut all = Vec::new();
        for p in chain_files(dir.path()) {
            all.extend(read_lines(&p));
        }
        assert_eq!(all.len() as u64, last_seq + 1);
        assert_chain(&all);
    }

    #[test]
    fn rfc3339_known_vectors() {
        assert_eq!(rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339_utc(4_102_444_800), "2100-01-01T00:00:00Z");
        assert_eq!(rfc3339_utc(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(rfc3339_utc(86_399), "1970-01-01T23:59:59Z");
    }

    #[test]
    fn argv_tokens_escaped_and_capped() {
        assert_eq!(audit_token("plain"), "plain");
        assert_eq!(audit_token(&"a".repeat(256)), "a".repeat(256));
        assert_eq!(
            audit_token(&"a".repeat(300)),
            format!("{}…", "a".repeat(256))
        );
        let multi = audit_token(&"é".repeat(300));
        let body = multi.strip_suffix('…').unwrap();
        assert!(body.len() <= AUDIT_TOKEN_MAX_BYTES && body.len() >= 254);
        assert!(body.chars().all(|c| c == 'é'));

        let dir = tempfile::tempdir().unwrap();
        let mut log = AuditLog::open(dir.path()).unwrap();
        let fields = AuditFields {
            argv: Some(vec![
                "ok".into(),
                "a\x1bb".into(),
                "\u{202e}x".into(),
                "é".repeat(300),
            ]),
            cwd: Some("/tmp/\x07".into()),
            peer: Some(PeerInfo {
                pid: None,
                uid: 1,
                exe: Some("/bin/\x1b[31m".into()),
            }),
            ..Default::default()
        };
        keyed(&mut log, AuditEvent::ExecStart, &fields);
        let v = json(&read_lines(&active(dir.path()))[0]);
        assert_eq!(v["argv"][0], "ok");
        assert_eq!(v["argv"][1], "a\\x1bb");
        assert_eq!(v["argv"][2], "\\u{202e}x");
        assert_eq!(v["argv"][3], multi.as_str());
        assert_eq!(v["cwd"], "/tmp/\\x07");
        assert_eq!(v["peer"]["exe"], "/bin/\\x1b[31m");
        assert!(v["peer"].get("pid").is_none());
    }

    #[test]
    fn open_refuses_symlink_and_non_regular() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("elsewhere");
        fs::write(&target, b"").unwrap();
        std::os::unix::fs::symlink(&target, active(dir.path())).unwrap();
        let err = AuditLog::open(dir.path()).err().unwrap();
        assert_eq!(err.code, ErrorCode::AuditUnavailable);

        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(active(dir.path())).unwrap();
        let err = AuditLog::open(dir.path()).err().unwrap();
        assert_eq!(err.code, ErrorCode::AuditUnavailable);
    }

    // ---- T3.2: checkpoints, verify, tail ----

    use pentimento_core::SigningAlgorithm;

    fn signer(seed: u8) -> SigningSecretKey {
        SigningSecretKey::from_seed(SigningAlgorithm::MlDsa87, [seed; 32])
    }

    fn gen_fields(g: u64) -> AuditFields {
        AuditFields {
            generation: Some(g),
            ..Default::default()
        }
    }

    /// A clean log: 3 entries, a checkpoint, 2 more entries.
    fn clean_log(dir: &Path, sk: &SigningSecretKey) {
        let mut log = AuditLog::open(dir).unwrap();
        keyed(&mut log, AuditEvent::Unlock, &gen_fields(1));
        keyed(&mut log, AuditEvent::SecretSet, &AuditFields::default());
        log.append(AuditEvent::AdminAuth, &AuditFields::default(), MacKey::Null)
            .unwrap();
        assert_eq!(log.append_checkpoint(sk, &KEY).unwrap(), 4);
        assert_eq!(log.entries_since_checkpoint(), 0);
        keyed(&mut log, AuditEvent::SecretGet, &AuditFields::default());
        keyed(&mut log, AuditEvent::Lock, &AuditFields::default());
    }

    fn write_lines(path: &Path, lines: &[String]) {
        let mut body = lines.join("\n");
        body.push('\n');
        fs::write(path, body).unwrap();
    }

    /// Re-MACs a (possibly edited) line with `key`, as an attacker holding it would.
    fn remac(line: &str, key: &[u8; 32]) -> String {
        let idx = line.rfind(",\"mac\":").unwrap();
        let prefix = &line[..idx];
        format!(
            "{prefix},\"mac\":\"{}\"}}",
            hex_lower(&line_mac(key, prefix.as_bytes()))
        )
    }

    fn verify(dir: &Path, sk: &SigningSecretKey) -> VerifyReport {
        verify_audit(dir, &KEY, &sk.public_key())
    }

    fn assert_fails(report: &VerifyReport, needle: &str) {
        assert!(!report.ok, "{report:?}");
        let err = report.error.as_deref().unwrap_or_default();
        assert!(err.contains(needle), "expected {needle:?} in {err:?}");
    }

    #[test]
    fn verify_ok_on_clean_log() {
        let dir = tempfile::tempdir().unwrap();
        let sk = signer(1);
        clean_log(dir.path(), &sk);
        let report = verify(dir.path(), &sk);
        assert!(report.ok, "{report:?}");
        assert_eq!(report.error, None);
        assert_eq!(report.files, 1);
        assert_eq!(report.entries, 6);
        assert_eq!(report.checkpoints, 1);

        let ckpt = json(&read_lines(&active(dir.path()))[3]);
        assert_eq!(ckpt["event"], "checkpoint");
        assert_eq!(ckpt["head"], ckpt["prev"]);
        assert!(ckpt["mac"].is_string());
        assert!(ckpt["sig"].is_string());

        // No files at all is a clean, empty chain.
        let empty = tempfile::tempdir().unwrap();
        let report = verify(empty.path(), &sk);
        assert!(report.ok, "{report:?}");
        assert_eq!(
            (report.files, report.entries, report.checkpoints),
            (0, 0, 0)
        );
    }

    #[test]
    fn verify_detects_edited_line() {
        let dir = tempfile::tempdir().unwrap();
        let sk = signer(1);
        clean_log(dir.path(), &sk);
        let mut lines = read_lines(&active(dir.path()));
        lines[1] = lines[1].replace("secret_set", "secret_rm");
        write_lines(&active(dir.path()), &lines);
        assert_fails(&verify(dir.path(), &sk), "mac");

        // Re-MACing the edit (key compromise) still breaks the `prev` chain.
        lines[1] = remac(&lines[1], &KEY);
        write_lines(&active(dir.path()), &lines);
        assert_fails(&verify(dir.path(), &sk), "prev");
    }

    #[test]
    fn verify_detects_deleted_line() {
        let dir = tempfile::tempdir().unwrap();
        let sk = signer(1);
        clean_log(dir.path(), &sk);
        let mut lines = read_lines(&active(dir.path()));
        lines.remove(2);
        write_lines(&active(dir.path()), &lines);
        assert_fails(&verify(dir.path(), &sk), "seq");

        // Deleting the first line is caught too.
        let mut lines = read_lines(&active(dir.path()));
        lines.remove(0);
        write_lines(&active(dir.path()), &lines);
        assert_fails(&verify(dir.path(), &sk), "seq");
    }

    #[test]
    fn verify_detects_reordered_lines() {
        let dir = tempfile::tempdir().unwrap();
        let sk = signer(1);
        clean_log(dir.path(), &sk);
        let mut lines = read_lines(&active(dir.path()));
        lines.swap(4, 5);
        write_lines(&active(dir.path()), &lines);
        assert_fails(&verify(dir.path(), &sk), "seq");
    }

    #[test]
    fn verify_detects_forged_mac() {
        let dir = tempfile::tempdir().unwrap();
        let sk = signer(1);
        clean_log(dir.path(), &sk);
        let mut lines = read_lines(&active(dir.path()));
        // Last line: no successor `prev` to break, only the MAC protects it.
        let last = lines.len() - 1;
        lines[last] = remac(&lines[last].replace("\"lock\"", "\"unlock\""), &[9u8; 32]);
        write_lines(&active(dir.path()), &lines);
        assert_fails(&verify(dir.path(), &sk), "mac");

        // A `mac` that is not the final field is rejected.
        let mut lines = read_lines(&active(dir.path()));
        lines.pop();
        let orig = read_lines(&active(dir.path()))[last].clone();
        let trailing = format!("{},\"x\":1}}", &orig[..orig.len() - 1]);
        lines.push(trailing);
        write_lines(&active(dir.path()), &lines);
        assert!(!verify(dir.path(), &sk).ok);

        // A second `mac` hidden inside the MAC'd prefix is rejected.
        let mut lines = read_lines(&active(dir.path()));
        lines.pop();
        let idx = orig.rfind(",\"mac\":").unwrap();
        let hidden = format!("{},\"mac\":null", &orig[..idx]);
        let tag = hex_lower(&line_mac(&KEY, hidden.as_bytes()));
        lines.push(format!("{hidden},\"mac\":\"{tag}\"}}"));
        write_lines(&active(dir.path()), &lines);
        assert_fails(&verify(dir.path(), &sk), "malformed");

        // Uppercase hex is not the canonical encoding.
        let mut lines = read_lines(&active(dir.path()));
        lines.pop();
        let idx = orig.rfind(",\"mac\":\"").unwrap();
        let upper = format!(
            "{},\"mac\":\"{}\"}}",
            &orig[..idx],
            orig[idx + 8..orig.len() - 2].to_ascii_uppercase()
        );
        if upper != orig {
            lines.push(upper);
            write_lines(&active(dir.path()), &lines);
            assert!(!verify(dir.path(), &sk).ok);
        }
    }

    #[test]
    fn verify_rejects_null_mac_on_unlocked_event() {
        let dir = tempfile::tempdir().unwrap();
        let sk = signer(1);
        clean_log(dir.path(), &sk);
        let mut lines = read_lines(&active(dir.path()));
        let last = lines.len() - 1;
        let idx = lines[last].rfind(",\"mac\":").unwrap();
        lines[last] = format!("{},\"mac\":null}}", &lines[last][..idx]);
        write_lines(&active(dir.path()), &lines);
        assert_fails(&verify(dir.path(), &sk), "null");
    }

    #[test]
    fn verify_detects_bad_checkpoint_sig() {
        let dir = tempfile::tempdir().unwrap();
        let sk = signer(1);
        clean_log(dir.path(), &sk);
        // Wrong verifying key.
        assert_fails(&verify(dir.path(), &signer(2)), "checkpoint");

        // Signature bytes tampered and the line re-MACed (MAC key compromise).
        let mut lines = read_lines(&active(dir.path()));
        let v = json(&lines[3]);
        let sig = v["sig"].as_str().unwrap();
        let mut forged = sig.as_bytes().to_vec();
        forged[10] = if forged[10] == b'A' { b'B' } else { b'A' };
        let forged = String::from_utf8(forged).unwrap();
        lines[3] = remac(&lines[3].replace(sig, &forged), &KEY);
        // Keep the chain intact so only the signature is wrong.
        let mut prev = b3hex(&lines[3]);
        for line in lines.iter_mut().skip(4) {
            let old = json(line)["prev"].as_str().unwrap().to_owned();
            *line = remac(&line.replace(&old, &prev), &KEY);
            prev = b3hex(line);
        }
        write_lines(&active(dir.path()), &lines);
        assert_fails(&verify(dir.path(), &sk), "checkpoint");

        // `head` that does not equal `prev`.
        let dir = tempfile::tempdir().unwrap();
        clean_log(dir.path(), &sk);
        let mut lines = read_lines(&active(dir.path()));
        lines.truncate(4);
        let head = json(&lines[3])["head"].as_str().unwrap().to_owned();
        lines[3] = remac(
            &lines[3].replace(
                &format!("\"head\":\"{head}\""),
                &format!("\"head\":\"{ZERO_PREV}\""),
            ),
            &KEY,
        );
        write_lines(&active(dir.path()), &lines);
        assert_fails(&verify(dir.path(), &sk), "head");
    }

    #[test]
    fn verify_flags_generation_decrease() {
        let dir = tempfile::tempdir().unwrap();
        let sk = signer(1);
        let mut log = AuditLog::open(dir.path()).unwrap();
        keyed(&mut log, AuditEvent::Unlock, &gen_fields(5));
        keyed(&mut log, AuditEvent::VaultPasswd, &gen_fields(6));
        keyed(&mut log, AuditEvent::Lock, &AuditFields::default());
        // Other events' generations are not tracked.
        keyed(&mut log, AuditEvent::ExecStart, &gen_fields(1));
        assert!(verify(dir.path(), &sk).ok);
        keyed(&mut log, AuditEvent::Unlock, &gen_fields(4));
        assert_fails(&verify(dir.path(), &sk), "generation");
    }

    #[test]
    fn verify_resets_generation_after_vault_restore() {
        let dir = tempfile::tempdir().unwrap();
        let sk = signer(1);
        let mut log = AuditLog::open(dir.path()).unwrap();
        keyed(&mut log, AuditEvent::Unlock, &gen_fields(5));
        log.append(
            AuditEvent::VaultRestore,
            &AuditFields::default(),
            MacKey::Null,
        )
        .unwrap();
        keyed(&mut log, AuditEvent::Unlock, &gen_fields(2));
        keyed(&mut log, AuditEvent::VaultPasswd, &gen_fields(3));
        let report = verify(dir.path(), &sk);
        assert!(report.ok, "{report:?}");
        assert!(
            report
                .info
                .contains(&"generation baseline reset after vault_restore at seq 2".to_owned()),
            "{report:?}"
        );
        keyed(&mut log, AuditEvent::Unlock, &gen_fields(2));
        assert_fails(&verify(dir.path(), &sk), "generation");
    }

    #[test]
    fn verify_sorts_rotated_numerically() {
        let dir = tempfile::tempdir().unwrap();
        let sk = signer(1);
        {
            let mut log = AuditLog::open(dir.path()).unwrap();
            for _ in 0..11 {
                keyed(&mut log, AuditEvent::Lock, &AuditFields::default());
            }
        }
        let lines = read_lines(&active(dir.path()));
        // Lexical order would put `-10` before `-9`; unix timestamps run backwards.
        let a = dir.path().join(rotated_name(300, 9));
        let b = dir.path().join(rotated_name(200, 10));
        write_lines(&a, &lines[..9]);
        write_lines(&b, &lines[9..10]);
        write_lines(&active(dir.path()), &lines[10..]);
        fs::write(dir.path().join("audit.junk.log"), b"x\n").unwrap();

        let files = list_audit_files(dir.path()).unwrap();
        assert_eq!(files, vec![a, b, active(dir.path())]);
        let report = verify(dir.path(), &sk);
        assert!(report.ok, "{report:?}");
        assert_eq!((report.files, report.entries), (3, 11));

        // A rotated file that is a symlink fails cleanly.
        let target = dir.path().join("elsewhere");
        fs::rename(dir.path().join(rotated_name(200, 10)), &target).unwrap();
        std::os::unix::fs::symlink(&target, dir.path().join(rotated_name(200, 10))).unwrap();
        assert!(!verify(dir.path(), &sk).ok);
    }

    #[test]
    fn tail_lines_escapes() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(tail_lines(dir.path(), 5).unwrap(), Vec::<String>::new());
        fs::write(dir.path().join(rotated_name(1, 2)), b"one\ntwo\n").unwrap();
        fs::write(active(dir.path()), b"three \x1b[31mred\nfour\\x\ntorn").unwrap();
        assert_eq!(tail_lines(dir.path(), 0).unwrap(), Vec::<String>::new());
        assert_eq!(
            tail_lines(dir.path(), 2).unwrap(),
            vec!["three \\x1b[31mred".to_owned(), "four\\\\x".to_owned()]
        );
        assert_eq!(
            tail_lines(dir.path(), 3).unwrap(),
            vec![
                "two".to_owned(),
                "three \\x1b[31mred".to_owned(),
                "four\\\\x".to_owned()
            ]
        );
        assert_eq!(tail_lines(dir.path(), 100).unwrap().len(), 4);

        // Long lines are escaped in full, not cut at 256 scalars.
        let long = "x".repeat(600);
        fs::write(active(dir.path()), format!("{long}\n")).unwrap();
        assert_eq!(tail_lines(dir.path(), 1).unwrap(), vec![long]);
    }

    fn raw_tail(dir: &Path, n: usize, line_max: usize, budget: usize) -> RawTail {
        tail_raw(dir, n, line_max, budget).unwrap()
    }

    #[test]
    fn tail_raw_returns_unescaped_lines_oldest_first() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            raw_tail(dir.path(), 5, 100, 1000),
            RawTail {
                lines: Vec::new(),
                cut: Vec::new(),
                truncated: false,
            }
        );
        fs::write(dir.path().join(rotated_name(1, 2)), b"one \\ \"q\"\ntwo\n").unwrap();
        fs::write(active(dir.path()), b"three \x1b[31mred\nfour\\x\n").unwrap();
        let tail = raw_tail(dir.path(), 3, 100, 1000);
        assert_eq!(
            tail.lines,
            vec![
                "two".to_owned(),
                "three \x1b[31mred".to_owned(),
                "four\\x".to_owned()
            ]
        );
        assert!(tail.cut.is_empty());
        assert!(!tail.truncated);
        let all = raw_tail(dir.path(), 100, 100, 1000);
        assert_eq!(all.lines[0], "one \\ \"q\"");
        assert_eq!(all.lines.len(), 4);
        assert!(!all.truncated);
    }

    #[test]
    fn tail_raw_cuts_long_lines_on_char_boundary_with_ascending_cut() {
        let dir = tempfile::tempdir().unwrap();
        // '€' is 3 bytes at 9..12, straddling the 10-byte limit.
        let long = format!("{}€tail", "a".repeat(9));
        fs::write(active(dir.path()), format!("{long}\nshort\n{long}\n")).unwrap();
        let tail = raw_tail(dir.path(), 10, 10, 10_000);
        assert_eq!(tail.cut, vec![0, 2]);
        assert_eq!(tail.lines.len(), 3);
        assert_eq!(tail.lines[0], "a".repeat(9));
        assert_eq!(tail.lines[1], "short");
        assert_eq!(tail.lines[2], "a".repeat(9));
        for line in &tail.lines {
            assert!(line.len() <= 10);
        }
        assert!(!tail.truncated);
        // Only the newest line requested: its index is 0.
        let tail = raw_tail(dir.path(), 1, 10, 10_000);
        assert_eq!(tail.cut, vec![0]);
        assert_eq!(tail.lines.len(), 1);
    }

    #[test]
    fn tail_raw_budget_stops_before_overflow_and_sets_truncated() {
        let dir = tempfile::tempdir().unwrap();
        let mut text = String::new();
        for i in 0..50 {
            text.push_str(&format!("{i:03}{}\n", "x".repeat(97)));
        }
        fs::write(active(dir.path()), text).unwrap();
        // Each line costs 100 + 2 quotes + 1 = 103; 9 × 103 = 927 <= 1000.
        let tail = raw_tail(dir.path(), 500, CTL_AUDIT_LINE_MAX, 1000);
        assert_eq!(tail.lines.len(), 9);
        assert!(tail.truncated);
        assert!(tail.cut.is_empty());
        let first: Vec<String> = tail.lines.iter().map(|l| l[..3].to_owned()).collect();
        let want: Vec<String> = (41..50).map(|i| format!("{i:03}")).collect();
        assert_eq!(first, want);
        // Exactly `n` lines within budget is not truncated.
        let tail = raw_tail(dir.path(), 9, CTL_AUDIT_LINE_MAX, 1000);
        assert_eq!(tail.lines.len(), 9);
        assert!(!tail.truncated);
    }

    #[test]
    fn tail_raw_max_control_line_fits_budget() {
        let dir = tempfile::tempdir().unwrap();
        let mut bytes = vec![0x01u8; CTL_AUDIT_LINE_MAX];
        bytes.push(b'\n');
        fs::write(active(dir.path()), &bytes).unwrap();
        let tail = raw_tail(
            dir.path(),
            CTL_MAX_AUDIT_TAIL,
            CTL_AUDIT_LINE_MAX,
            CTL_AUDIT_LINES_BUDGET,
        );
        assert_eq!(tail.lines.len(), 1);
        assert_eq!(tail.lines[0].len(), CTL_AUDIT_LINE_MAX);
        assert!(tail.cut.is_empty());
        assert!(!tail.truncated);
    }

    #[test]
    fn tail_raw_skips_torn_trailing_line() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(active(dir.path()), b"one\ntwo\ntorn").unwrap();
        let tail = raw_tail(dir.path(), 5, 100, 1000);
        assert_eq!(tail.lines, vec!["one".to_owned(), "two".to_owned()]);
        assert!(!tail.truncated);
        fs::write(active(dir.path()), b"only torn").unwrap();
        assert!(raw_tail(dir.path(), 5, 100, 1000).lines.is_empty());
    }

    #[test]
    fn tail_raw_zero_n_is_empty() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(active(dir.path()), b"one\ntwo\n").unwrap();
        assert_eq!(
            raw_tail(dir.path(), 0, 100, 1000),
            RawTail {
                lines: Vec::new(),
                cut: Vec::new(),
                truncated: false,
            }
        );
    }

    #[test]
    fn tail_raw_short_log_is_not_truncated() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(active(dir.path()), b"a\nb\nc\n").unwrap();
        let tail = raw_tail(dir.path(), 500, CTL_AUDIT_LINE_MAX, CTL_AUDIT_LINES_BUDGET);
        assert_eq!(tail.lines, vec!["a", "b", "c"]);
        assert!(tail.cut.is_empty());
        assert!(!tail.truncated);
    }

    #[test]
    fn truncate_at_char_boundary_cases() {
        let mut s = "abcdef".to_owned();
        assert!(truncate_at_char_boundary(&mut s, 4));
        assert_eq!(s, "abcd");
        // '€' (3 bytes) at 2..5: cutting at 3 or 4 backs off to 2.
        for max in [3, 4] {
            let mut s = "ab€c".to_owned();
            assert!(truncate_at_char_boundary(&mut s, max));
            assert_eq!(s, "ab");
        }
        let mut s = "ab€c".to_owned();
        assert!(truncate_at_char_boundary(&mut s, 5));
        assert_eq!(s, "ab€");
        let mut s = "ab€c".to_owned();
        assert!(!truncate_at_char_boundary(&mut s, 6));
        assert!(!truncate_at_char_boundary(&mut s, 100));
        assert_eq!(s, "ab€c");
        let mut s = "€".to_owned();
        assert!(truncate_at_char_boundary(&mut s, 0));
        assert_eq!(s, "");
    }

    #[test]
    fn approver_field_written_in_order_and_verifies() {
        let dir = tempfile::tempdir().unwrap();
        let sk = signer(1);
        let approver = "macbook/1A2B-3C4D-5E6F-7081-92A3-B4C5-D6E7-F809";
        {
            let mut log = AuditLog::open(dir.path()).unwrap();
            keyed(&mut log, AuditEvent::Unlock, &gen_fields(1));
            let fields = AuditFields {
                exec_id: Some("e-1".into()),
                tool: Some("gh".into()),
                argv: Some(vec!["pr".into(), "merge".into()]),
                socket: Some("host".into()),
                peer: Some(PeerInfo {
                    pid: Some(7),
                    uid: 1000,
                    exe: None,
                }),
                decision: Some("approved".into()),
                redactions: Some(1),
                approver: Some(approver.into()),
                ..Default::default()
            };
            keyed(&mut log, AuditEvent::Approval, &fields);
            log.append_checkpoint(&sk, &KEY).unwrap();
        }
        let lines = read_lines(&active(dir.path()));
        let line = &lines[1];
        let v = json(line);
        assert_eq!(v["event"], "approval");
        assert_eq!(v["approver"], approver);
        let pos = |k: &str| {
            line.find(&format!("\"{k}\":"))
                .unwrap_or_else(|| panic!("missing {k}: {line}"))
        };
        assert!(pos("decision") < pos("redactions"), "{line}");
        assert!(pos("redactions") < pos("approver"), "{line}");
        assert!(pos("approver") < pos("mac"), "{line}");
        // `head` (checkpoints only) comes after `approver`.
        let ckpt = &lines[2];
        assert!(ckpt.find("\"head\":").is_some() && !ckpt.contains("\"approver\":"));

        let report = verify(dir.path(), &sk);
        assert!(report.ok, "{report:?}");
        assert_eq!(report.entries, 3);

        // The value is passed through `audit_token` (control chars escaped).
        let dir2 = tempfile::tempdir().unwrap();
        let mut log = AuditLog::open(dir2.path()).unwrap();
        let fields = AuditFields {
            approver: Some("evil\u{1b}[2J".into()),
            ..Default::default()
        };
        keyed(&mut log, AuditEvent::ApproverAuth, &fields);
        let line = read_lines(&active(dir2.path())).remove(0);
        assert_eq!(json(&line)["approver"], audit_token("evil\u{1b}[2J"));
        assert!(!line.contains('\u{1b}'), "{line}");
    }

    #[test]
    fn approver_events_never_accept_null_mac() {
        for event in [AuditEvent::ApproverAuth, AuditEvent::ApproverResolve] {
            assert!(!event.null_mac_allowed());
            // The writer refuses.
            let dir = tempfile::tempdir().unwrap();
            let mut log = AuditLog::open(dir.path()).unwrap();
            let err = log
                .append(event, &AuditFields::default(), MacKey::Null)
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::AuditUnavailable);
            drop(log);

            // A hand-appended unMACed line is rejected by the verifier.
            let sk = signer(1);
            clean_log(dir.path(), &sk);
            let mut lines = read_lines(&active(dir.path()));
            let seq = lines.len() + 1;
            let prev = b3hex(lines.last().unwrap());
            lines.push(format!(
                "{{\"seq\":{seq},\"ts\":\"2026-12-10T14:05:01Z\",\"prev\":\"{prev}\",\
                 \"event\":\"{}\",\"socket\":\"approver\",\"decision\":\"allowed\",\
                 \"approver\":\"macbook/1A2B\",\"mac\":null}}",
                event.as_str()
            ));
            write_lines(&active(dir.path()), &lines);
            assert_fails(&verify(dir.path(), &sk), "null");
        }
    }
}
