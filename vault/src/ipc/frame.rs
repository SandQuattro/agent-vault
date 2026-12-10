//! IPC frame codec (C9).
//!
//! Wire format: `len: u32 BE (type + body, 1..=MAX_FRAME_LEN) || type: u8 || body`.
//! Every byte read from the peer is untrusted: lengths and types are validated
//! before allocation, and all failures are reported as [`PvError`]s, never panics.

use std::fmt;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::{ErrorCode, PvError, PvResult};

/// Maximum value of the `len` field (type byte + body).
pub const MAX_FRAME_LEN: usize = 1_048_576;
/// Maximum body size of a single `Stdin` frame.
pub const MAX_STDIN_CHUNK: usize = 65_536;
/// Default handshake / idle / intra-frame read timeout.
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(30);
/// Test-only override (milliseconds) for [`io_timeout`]; ignored in release builds.
pub const TEST_TIMEOUT_ENV: &str = "PVAULT_TEST_FRAME_TIMEOUT_MS";

/// The frame read timeout: [`DEFAULT_IO_TIMEOUT`], or (only in test builds and
/// with the `insecure-test-kdf` feature) a positive millisecond value from
/// [`TEST_TIMEOUT_ENV`].
pub fn io_timeout() -> Duration {
    #[cfg(any(test, feature = "insecure-test-kdf"))]
    if let Some(d) = parse_timeout_ms(std::env::var(TEST_TIMEOUT_ENV).ok().as_deref()) {
        return d;
    }
    DEFAULT_IO_TIMEOUT
}

#[cfg(any(test, feature = "insecure-test-kdf"))]
fn parse_timeout_ms(raw: Option<&str>) -> Option<Duration> {
    match raw?.trim().parse::<u64>() {
        Ok(ms) if ms > 0 => Some(Duration::from_millis(ms)),
        _ => None,
    }
}

/// Frame type byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FrameType {
    /// JSON control message (both directions).
    Control = 0x01,
    /// Child stdin bytes (client → daemon, after `started`).
    Stdin = 0x02,
    /// Child stdin EOF (client → daemon, after `started`, empty body).
    StdinEof = 0x03,
    /// Scrubbed child stdout (daemon → client).
    Stdout = 0x04,
    /// Scrubbed child stderr (daemon → client).
    Stderr = 0x05,
    /// Derived 32-byte `ROOT` (admin client → daemon).
    RootKey = 0x10,
    /// Secret value bytes (admin client → daemon).
    SecretIn = 0x11,
    /// Secret value bytes (daemon → admin client).
    SecretOut = 0x12,
    /// Policy file bytes (admin client → daemon).
    PolicyBytes = 0x13,
}

impl FrameType {
    /// Parses a wire type byte; unknown values yield `None`.
    pub fn from_byte(b: u8) -> Option<Self> {
        Some(match b {
            0x01 => Self::Control,
            0x02 => Self::Stdin,
            0x03 => Self::StdinEof,
            0x04 => Self::Stdout,
            0x05 => Self::Stderr,
            0x10 => Self::RootKey,
            0x11 => Self::SecretIn,
            0x12 => Self::SecretOut,
            0x13 => Self::PolicyBytes,
            _ => return None,
        })
    }
}

/// One decoded frame. The body is zeroized on drop; `Debug` omits its bytes.
pub struct Frame {
    pub ty: FrameType,
    pub body: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for Frame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Frame")
            .field("ty", &self.ty)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// Which daemon socket a connection arrived on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketKind {
    Agent,
    Admin,
    /// `approver.sock`: control frames only.
    Approver,
}

/// Whether waiting for the first byte of a frame is bounded by the timeout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdlePolicy {
    /// The first byte must arrive within the timeout.
    Deadline,
    /// Wait indefinitely for the first byte (the rest of the frame is still bounded).
    NoIdleTimeout,
}

/// Reads frames from a Unix stream with per-frame deadlines.
pub struct FrameReader {
    stream: UnixStream,
    timeout: Duration,
}

fn timeout_err() -> PvError {
    PvError::new(ErrorCode::IoError, "read timeout")
}

fn truncated_err() -> PvError {
    PvError::new(ErrorCode::ProtocolViolation, "truncated frame")
}

/// [`UnixStream::set_read_timeout`] that also works after the peer closed.
///
/// On macOS `setsockopt` fails with `EINVAL` once both directions of a socket
/// are shut down, which happens as soon as the peer closes a Unix socket. The
/// receive side is then closed for good, so `read` cannot block: it returns
/// the buffered bytes and then EOF. The timeout is not needed in that state.
fn set_read_timeout(stream: &UnixStream, timeout: Option<Duration>) -> io::Result<()> {
    match stream.set_read_timeout(timeout) {
        #[cfg(target_os = "macos")]
        Err(e) if e.raw_os_error() == Some(libc::EINVAL) => Ok(()),
        other => other,
    }
}

impl FrameReader {
    /// A reader using [`io_timeout`].
    pub fn new(stream: UnixStream) -> Self {
        Self::with_timeout(stream, io_timeout())
    }

    /// A reader with an explicit timeout.
    pub fn with_timeout(stream: UnixStream, timeout: Duration) -> Self {
        Self { stream, timeout }
    }

    /// The underlying stream (e.g. for peer credentials or cloning a writer).
    pub fn get_ref(&self) -> &UnixStream {
        &self.stream
    }

    fn deadline_from_now(&self) -> Option<Instant> {
        Instant::now().checked_add(self.timeout)
    }

    /// One `read` into `buf` honoring `deadline` (`None` = block). Returns the
    /// byte count (0 = EOF). Timeouts map to `io_error` "read timeout".
    fn read_some(&mut self, buf: &mut [u8], deadline: Option<Instant>) -> PvResult<usize> {
        loop {
            let to = match deadline {
                Some(d) => {
                    let rem = d.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return Err(timeout_err());
                    }
                    Some(rem)
                }
                None => None,
            };
            set_read_timeout(&self.stream, to)?;
            match self.stream.read(buf) {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err(timeout_err());
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    fn read_exact_by(&mut self, mut buf: &mut [u8], deadline: Option<Instant>) -> PvResult<()> {
        while !buf.is_empty() {
            let n = self.read_some(buf, deadline)?;
            if n == 0 {
                return Err(truncated_err());
            }
            buf = buf.get_mut(n..).ok_or_else(truncated_err)?;
        }
        Ok(())
    }

    /// Reads one frame.
    ///
    /// Returns `Ok(None)` on clean EOF at a frame boundary. With
    /// [`IdlePolicy::Deadline`] the first byte must arrive within the timeout;
    /// once it has, the whole frame must complete within the timeout regardless
    /// of `idle`. Timeout → `io_error` "read timeout"; EOF mid-frame →
    /// `protocol_violation` "truncated frame"; `len == 0`, `len > MAX_FRAME_LEN`
    /// or an unknown type → `protocol_violation`.
    pub fn read_frame(&mut self, idle: IdlePolicy) -> PvResult<Option<Frame>> {
        let mut len_buf = [0u8; 4];
        let first_deadline = match idle {
            IdlePolicy::Deadline => self.deadline_from_now(),
            IdlePolicy::NoIdleTimeout => None,
        };
        let result = match self.read_some(&mut len_buf[..1], first_deadline) {
            Ok(0) => Ok(None),
            Ok(_) => {
                let deadline = self.deadline_from_now();
                self.read_rest(len_buf, deadline).map(Some)
            }
            Err(e) => Err(e),
        };
        // Leave the socket in the blocking idle state between frames.
        set_read_timeout(&self.stream, None)?;
        result
    }

    fn read_rest(&mut self, mut len_buf: [u8; 4], deadline: Option<Instant>) -> PvResult<Frame> {
        self.read_exact_by(&mut len_buf[1..], deadline)?;
        let len = check_frame_len(len_buf)?;
        let mut ty_buf = [0u8; 1];
        self.read_exact_by(&mut ty_buf, deadline)?;
        let ty = check_frame_type(ty_buf[0])?;
        let mut body = Zeroizing::new(vec![0u8; len - 1]);
        self.read_exact_by(&mut body[..], deadline)?;
        Ok(Frame { ty, body })
    }
}

/// Decodes and bounds-checks the `len` field (`1..=MAX_FRAME_LEN`).
fn check_frame_len(len_buf: [u8; 4]) -> PvResult<usize> {
    let len = usize::try_from(u32::from_be_bytes(len_buf)).unwrap_or(usize::MAX);
    if len == 0 {
        return Err(PvError::new(
            ErrorCode::ProtocolViolation,
            "frame length 0 rejected",
        ));
    }
    if len > MAX_FRAME_LEN {
        return Err(PvError::new(
            ErrorCode::ProtocolViolation,
            format!("frame length {len} exceeds {MAX_FRAME_LEN}"),
        ));
    }
    Ok(len)
}

fn check_frame_type(b: u8) -> PvResult<FrameType> {
    FrameType::from_byte(b).ok_or_else(|| {
        PvError::new(
            ErrorCode::ProtocolViolation,
            format!("unknown frame type {b:#04x}"),
        )
    })
}

/// `read`, retrying on `EINTR`.
fn read_retrying<R: Read>(r: &mut R, buf: &mut [u8]) -> PvResult<usize> {
    loop {
        match r.read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
}

/// Fills `buf`; EOF before it is full is a truncated frame.
fn read_exact_blocking<R: Read>(r: &mut R, mut buf: &mut [u8]) -> PvResult<()> {
    while !buf.is_empty() {
        let n = read_retrying(r, buf)?;
        if n == 0 {
            return Err(truncated_err());
        }
        buf = buf.get_mut(n..).ok_or_else(truncated_err)?;
    }
    Ok(())
}

/// Reads one frame from any blocking reader, with no deadlines (for clients
/// that hold a long-lived connection, such as remote approvers).
///
/// `Ok(None)` on clean EOF before the first header byte. EOF anywhere later
/// is `protocol_violation` "truncated frame"; `len == 0`,
/// `len > MAX_FRAME_LEN` and an unknown type are `protocol_violation` too,
/// all detected before the body is allocated.
pub fn read_frame_blocking<R: Read>(r: &mut R) -> PvResult<Option<Frame>> {
    let mut len_buf = [0u8; 4];
    if read_retrying(r, &mut len_buf[..1])? == 0 {
        return Ok(None);
    }
    read_exact_blocking(r, &mut len_buf[1..])?;
    let len = check_frame_len(len_buf)?;
    let mut ty_buf = [0u8; 1];
    read_exact_blocking(r, &mut ty_buf)?;
    let ty = check_frame_type(ty_buf[0])?;
    let mut body = Zeroizing::new(vec![0u8; len - 1]);
    read_exact_blocking(r, &mut body[..])?;
    Ok(Some(Frame { ty, body }))
}

/// Writes one frame. Bodies longer than `MAX_FRAME_LEN - 1` are rejected with
/// `protocol_violation` before anything is written.
pub fn write_frame(w: &mut impl Write, ty: FrameType, body: &[u8]) -> PvResult<()> {
    let len = body
        .len()
        .checked_add(1)
        .filter(|&l| l <= MAX_FRAME_LEN)
        .and_then(|l| u32::try_from(l).ok())
        .ok_or_else(|| {
            PvError::new(
                ErrorCode::ProtocolViolation,
                format!("frame body of {} bytes too large", body.len()),
            )
        })?;
    let len = len.to_be_bytes();
    let header = [len[0], len[1], len[2], len[3], ty as u8];
    w.write_all(&header)?;
    w.write_all(body)?;
    w.flush()?;
    Ok(())
}

/// Serializes `msg` as JSON and writes it as a `Control` frame.
pub fn write_control<T: serde::Serialize>(w: &mut impl Write, msg: &T) -> PvResult<()> {
    let body = Zeroizing::new(serde_json::to_vec(msg).map_err(|e| {
        PvError::new(
            ErrorCode::InvalidRequest,
            format!("control encode failed: {e}"),
        )
    })?);
    write_frame(w, FrameType::Control, &body)
}

/// Parses a `Control` frame's JSON body. Any other frame type or invalid JSON
/// is a `protocol_violation`.
pub fn parse_control<T: serde::de::DeserializeOwned>(frame: &Frame) -> PvResult<T> {
    if frame.ty != FrameType::Control {
        return Err(PvError::new(
            ErrorCode::ProtocolViolation,
            format!("expected control frame, got {:?}", frame.ty),
        ));
    }
    serde_json::from_slice(&frame.body).map_err(|e| {
        PvError::new(
            ErrorCode::ProtocolViolation,
            format!("invalid control message: {e}"),
        )
    })
}

/// Enforces which client→daemon frame types a socket accepts.
///
/// Agent sockets: `Control` always, `Stdin`/`StdinEof` only once `started`.
/// Admin sockets: `Control`, `RootKey`, `SecretIn`, `PolicyBytes`.
/// Approver sockets: `Control` only.
/// Anything else is a `protocol_violation`.
pub fn check_frame_allowed(kind: SocketKind, started: bool, ty: FrameType) -> PvResult<()> {
    let ok = match (kind, ty) {
        (_, FrameType::Control) => true,
        (SocketKind::Agent, FrameType::Stdin | FrameType::StdinEof) => started,
        (SocketKind::Admin, FrameType::RootKey | FrameType::SecretIn | FrameType::PolicyBytes) => {
            true
        }
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err(PvError::new(
            ErrorCode::ProtocolViolation,
            format!(
                "frame {ty:?} not allowed on {} socket{}",
                match kind {
                    SocketKind::Agent => "agent",
                    SocketKind::Admin => "admin",
                    SocketKind::Approver => "approver",
                },
                if kind == SocketKind::Agent && !started {
                    " before started"
                } else {
                    ""
                }
            ),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ErrorCode;
    use std::io::Write;
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    const ALL_TYPES: [FrameType; 9] = [
        FrameType::Control,
        FrameType::Stdin,
        FrameType::StdinEof,
        FrameType::Stdout,
        FrameType::Stderr,
        FrameType::RootKey,
        FrameType::SecretIn,
        FrameType::SecretOut,
        FrameType::PolicyBytes,
    ];

    fn reader_with(bytes: &[u8], timeout: Duration) -> (FrameReader, UnixStream) {
        let (a, mut b) = UnixStream::pair().unwrap();
        b.write_all(bytes).unwrap();
        (FrameReader::with_timeout(a, timeout), b)
    }

    #[test]
    fn frame_round_trip_all_types() {
        let (a, mut b) = UnixStream::pair().unwrap();
        // Write from another thread: a 1 MiB frame exceeds the socket buffer.
        let writer = std::thread::spawn(move || {
            for (i, ty) in ALL_TYPES.iter().enumerate() {
                let body = vec![u8::try_from(i).unwrap(); i * 7];
                write_frame(&mut b, *ty, &body).unwrap();
            }
            let big = vec![0xa5u8; MAX_FRAME_LEN - 1];
            write_frame(&mut b, FrameType::Stdout, &big).unwrap();
        });
        for ty in ALL_TYPES {
            assert_eq!(FrameType::from_byte(ty as u8), Some(ty));
        }
        let mut r = FrameReader::with_timeout(a, Duration::from_secs(5));
        for (i, ty) in ALL_TYPES.iter().enumerate() {
            let f = r.read_frame(IdlePolicy::Deadline).unwrap().unwrap();
            assert_eq!(f.ty, *ty);
            assert_eq!(&f.body[..], &vec![u8::try_from(i).unwrap(); i * 7][..]);
        }
        let f = r.read_frame(IdlePolicy::Deadline).unwrap().unwrap();
        assert_eq!(f.body.len(), MAX_FRAME_LEN - 1);
        writer.join().unwrap();
        assert!(r.read_frame(IdlePolicy::Deadline).unwrap().is_none());

        // Writer refuses oversize bodies.
        let mut sink = Vec::new();
        let err = write_frame(&mut sink, FrameType::Stdout, &vec![0u8; MAX_FRAME_LEN]).unwrap_err();
        assert_eq!(err.code, ErrorCode::ProtocolViolation);
        assert!(sink.is_empty());

        // Control helpers and redacted Debug.
        let mut buf = Vec::new();
        write_control(&mut buf, &serde_json::json!({"type": "cancel"})).unwrap();
        assert_eq!(&buf[..5], &[0, 0, 0, 18, 0x01]);
        let frame = Frame {
            ty: FrameType::Control,
            body: zeroize::Zeroizing::new(buf[5..].to_vec()),
        };
        let v: serde_json::Value = parse_control(&frame).unwrap();
        assert_eq!(v, serde_json::json!({"type": "cancel"}));
        let secret = Frame {
            ty: FrameType::SecretIn,
            body: zeroize::Zeroizing::new(b"hunter2".to_vec()),
        };
        let dbg = format!("{secret:?}");
        assert!(!dbg.contains("hunter2") && !dbg.contains("104"), "{dbg}");
        assert!(dbg.contains("SecretIn") && dbg.contains('7'), "{dbg}");
        let bad = Frame {
            ty: FrameType::Stdin,
            body: zeroize::Zeroizing::new(b"{}".to_vec()),
        };
        assert_eq!(
            parse_control::<serde_json::Value>(&bad).unwrap_err().code,
            ErrorCode::ProtocolViolation
        );
        let junk = Frame {
            ty: FrameType::Control,
            body: zeroize::Zeroizing::new(b"{not json".to_vec()),
        };
        assert_eq!(
            parse_control::<serde_json::Value>(&junk).unwrap_err().code,
            ErrorCode::ProtocolViolation
        );
    }

    #[test]
    fn frame_rejects_len_zero() {
        let (mut r, _b) = reader_with(&[0, 0, 0, 0, 0x01], Duration::from_secs(5));
        let err = r.read_frame(IdlePolicy::Deadline).unwrap_err();
        assert_eq!(err.code, ErrorCode::ProtocolViolation);
    }

    #[test]
    fn frame_rejects_len_over_1mib() {
        let len = u32::try_from(MAX_FRAME_LEN + 1).unwrap().to_be_bytes();
        let (mut r, _b) = reader_with(
            &[len[0], len[1], len[2], len[3], 0x04],
            Duration::from_secs(5),
        );
        let err = r.read_frame(IdlePolicy::Deadline).unwrap_err();
        assert_eq!(err.code, ErrorCode::ProtocolViolation);
        let (mut r, _b) = reader_with(&[0xff, 0xff, 0xff, 0xff], Duration::from_secs(5));
        let err = r.read_frame(IdlePolicy::Deadline).unwrap_err();
        assert_eq!(err.code, ErrorCode::ProtocolViolation);
    }

    #[test]
    fn frame_rejects_unknown_type() {
        for b in [0x00u8, 0x06, 0x0f, 0x14, 0xff] {
            assert_eq!(FrameType::from_byte(b), None);
            let (mut r, _b) = reader_with(&[0, 0, 0, 1, b], Duration::from_secs(5));
            let err = r.read_frame(IdlePolicy::Deadline).unwrap_err();
            assert_eq!(err.code, ErrorCode::ProtocolViolation, "type {b:#x}");
        }
    }

    #[test]
    fn agent_rejects_admin_frames() {
        for b in 0x10u8..=0x13 {
            let ty = FrameType::from_byte(b).unwrap();
            for started in [false, true] {
                let err = check_frame_allowed(SocketKind::Agent, started, ty).unwrap_err();
                assert_eq!(err.code, ErrorCode::ProtocolViolation);
            }
        }
        for started in [false, true] {
            for ty in [FrameType::Stdout, FrameType::Stderr] {
                assert!(check_frame_allowed(SocketKind::Agent, started, ty).is_err());
            }
            check_frame_allowed(SocketKind::Agent, started, FrameType::Control).unwrap();
        }
    }

    #[test]
    fn agent_rejects_stdin_before_started_allows_after() {
        for ty in [FrameType::Stdin, FrameType::StdinEof] {
            let err = check_frame_allowed(SocketKind::Agent, false, ty).unwrap_err();
            assert_eq!(err.code, ErrorCode::ProtocolViolation);
            check_frame_allowed(SocketKind::Agent, true, ty).unwrap();
        }
    }

    #[test]
    fn admin_rejects_stdio_frames() {
        for started in [false, true] {
            for ty in [
                FrameType::Stdin,
                FrameType::StdinEof,
                FrameType::Stdout,
                FrameType::Stderr,
                FrameType::SecretOut,
            ] {
                let err = check_frame_allowed(SocketKind::Admin, started, ty).unwrap_err();
                assert_eq!(err.code, ErrorCode::ProtocolViolation);
            }
            for ty in [
                FrameType::Control,
                FrameType::RootKey,
                FrameType::SecretIn,
                FrameType::PolicyBytes,
            ] {
                check_frame_allowed(SocketKind::Admin, started, ty).unwrap();
            }
        }
    }

    #[test]
    fn partial_frame_times_out() {
        let (mut r, _b) = reader_with(&[0, 0, 0], Duration::from_millis(200));
        let t0 = Instant::now();
        // Partial frames time out even when idle reads are unbounded.
        let err = r.read_frame(IdlePolicy::NoIdleTimeout).unwrap_err();
        assert_eq!(err.code, ErrorCode::IoError);
        assert!(err.message.contains("read timeout"), "{}", err.message);
        let el = t0.elapsed();
        assert!(
            el >= Duration::from_millis(150) && el < Duration::from_secs(3),
            "{el:?}"
        );

        // A trickling writer cannot extend the per-frame deadline.
        let (a, mut b) = UnixStream::pair().unwrap();
        let writer = std::thread::spawn(move || {
            let _ = b.write_all(&[0, 0, 0, 10, 0x04]);
            for _ in 0..20 {
                std::thread::sleep(Duration::from_millis(50));
                if b.write_all(&[0]).is_err() {
                    break;
                }
            }
        });
        let mut r = FrameReader::with_timeout(a, Duration::from_millis(200));
        let t0 = Instant::now();
        let err = r.read_frame(IdlePolicy::NoIdleTimeout).unwrap_err();
        assert_eq!(err.code, ErrorCode::IoError);
        assert!(t0.elapsed() < Duration::from_millis(900));
        drop(r);
        writer.join().unwrap();
    }

    #[test]
    fn deadline_idle_times_out_but_no_idle_waits() {
        let timeout = Duration::from_millis(150);
        let (a, _b) = UnixStream::pair().unwrap();
        let mut r = FrameReader::with_timeout(a, timeout);
        let err = r.read_frame(IdlePolicy::Deadline).unwrap_err();
        assert_eq!(err.code, ErrorCode::IoError);
        assert!(err.message.contains("read timeout"));

        let (a, mut b) = UnixStream::pair().unwrap();
        let writer = std::thread::spawn(move || {
            std::thread::sleep(timeout * 2);
            write_frame(&mut b, FrameType::Control, b"{}").unwrap();
            b
        });
        let mut r = FrameReader::with_timeout(a, timeout);
        let f = r.read_frame(IdlePolicy::NoIdleTimeout).unwrap().unwrap();
        assert_eq!(f.ty, FrameType::Control);
        assert_eq!(&f.body[..], b"{}");
        drop(writer.join().unwrap());
        assert!(r.read_frame(IdlePolicy::NoIdleTimeout).unwrap().is_none());
    }

    #[test]
    fn clean_eof_returns_none() {
        let (a, b) = UnixStream::pair().unwrap();
        drop(b);
        let mut r = FrameReader::with_timeout(a, Duration::from_secs(5));
        assert!(r.read_frame(IdlePolicy::Deadline).unwrap().is_none());

        // EOF mid-header and mid-body is an error, not a clean EOF.
        for bytes in [&[0u8, 0][..], &[0, 0, 0, 5, 0x04, 1, 2][..]] {
            let (a, mut b) = UnixStream::pair().unwrap();
            b.write_all(bytes).unwrap();
            drop(b);
            let mut r = FrameReader::with_timeout(a, Duration::from_secs(5));
            let err = r.read_frame(IdlePolicy::Deadline).unwrap_err();
            assert!(
                matches!(err.code, ErrorCode::ProtocolViolation | ErrorCode::IoError),
                "{err}"
            );
            assert!(err.message.contains("truncated frame"), "{err}");
        }
    }

    #[test]
    fn frame_buffered_before_peer_close_is_read_then_eof() {
        // The peer writes a whole frame and closes before the reader starts:
        // the buffered frame is still delivered, then a clean EOF follows.
        let (a, mut b) = UnixStream::pair().unwrap();
        write_frame(&mut b, FrameType::Control, b"{}").unwrap();
        drop(b);
        let mut r = FrameReader::with_timeout(a, Duration::from_secs(5));
        let f = r.read_frame(IdlePolicy::Deadline).unwrap().unwrap();
        assert_eq!(f.ty, FrameType::Control);
        assert_eq!(&f.body[..], b"{}");
        assert!(r.read_frame(IdlePolicy::Deadline).unwrap().is_none());
    }

    #[test]
    fn io_timeout_default_and_test_override() {
        assert_eq!(DEFAULT_IO_TIMEOUT, Duration::from_secs(30));
        assert_eq!(MAX_STDIN_CHUNK, 65_536);
        assert_eq!(TEST_TIMEOUT_ENV, "PVAULT_TEST_FRAME_TIMEOUT_MS");
        assert_eq!(parse_timeout_ms(None), None);
        assert_eq!(
            parse_timeout_ms(Some("250")),
            Some(Duration::from_millis(250))
        );
        assert_eq!(parse_timeout_ms(Some("0")), None);
        assert_eq!(parse_timeout_ms(Some("-1")), None);
        assert_eq!(parse_timeout_ms(Some("abc")), None);
    }

    #[test]
    fn approver_socket_allows_only_control() {
        for started in [false, true] {
            for ty in ALL_TYPES {
                let r = check_frame_allowed(SocketKind::Approver, started, ty);
                if ty == FrameType::Control {
                    r.unwrap();
                } else {
                    let err = r.unwrap_err();
                    assert_eq!(err.code, ErrorCode::ProtocolViolation, "{ty:?}");
                    assert!(err.message.contains("approver socket"), "{err}");
                }
            }
        }
    }

    fn encoded(ty: FrameType, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        write_frame(&mut out, ty, body).unwrap();
        out
    }

    #[test]
    fn read_frame_blocking_reads_control_frame() {
        let mut bytes = encoded(FrameType::Control, br#"{"type":"status"}"#);
        bytes.extend(encoded(FrameType::Control, br#"{"type":"ok"}"#));
        let mut r = std::io::Cursor::new(bytes);
        let f = read_frame_blocking(&mut r).unwrap().unwrap();
        assert_eq!(f.ty, FrameType::Control);
        assert_eq!(&f.body[..], br#"{"type":"status"}"#);
        let f = read_frame_blocking(&mut r).unwrap().unwrap();
        assert_eq!(&f.body[..], br#"{"type":"ok"}"#);
        assert!(read_frame_blocking(&mut r).unwrap().is_none());

        // Over a socket, with the writer delivering in pieces.
        let (mut a, mut b) = UnixStream::pair().unwrap();
        let frame = encoded(FrameType::Control, br#"{"type":"cancel"}"#);
        let h = std::thread::spawn(move || {
            for chunk in frame.chunks(3) {
                b.write_all(chunk).unwrap();
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        let f = read_frame_blocking(&mut a).unwrap().unwrap();
        assert_eq!(f.ty, FrameType::Control);
        assert_eq!(&f.body[..], br#"{"type":"cancel"}"#);
        h.join().unwrap();
        assert!(read_frame_blocking(&mut a).unwrap().is_none());
    }

    #[test]
    fn read_frame_blocking_clean_eof_is_none() {
        let mut r = std::io::Cursor::new(Vec::<u8>::new());
        assert!(read_frame_blocking(&mut r).unwrap().is_none());
        let (mut a, b) = UnixStream::pair().unwrap();
        drop(b);
        assert!(read_frame_blocking(&mut a).unwrap().is_none());
    }

    #[test]
    fn read_frame_blocking_rejects_zero_len() {
        let mut r = std::io::Cursor::new(vec![0u8, 0, 0, 0, 0x01]);
        let err = read_frame_blocking(&mut r).unwrap_err();
        assert_eq!(err.code, ErrorCode::ProtocolViolation);
    }

    #[test]
    fn read_frame_blocking_rejects_oversize() {
        let len = u32::try_from(MAX_FRAME_LEN + 1).unwrap().to_be_bytes();
        let mut r = std::io::Cursor::new(vec![len[0], len[1], len[2], len[3], 0x01]);
        let err = read_frame_blocking(&mut r).unwrap_err();
        assert_eq!(err.code, ErrorCode::ProtocolViolation);
        let mut r = std::io::Cursor::new(vec![0xff, 0xff, 0xff, 0xff, 0x01]);
        let err = read_frame_blocking(&mut r).unwrap_err();
        assert_eq!(err.code, ErrorCode::ProtocolViolation);
        // Exactly MAX_FRAME_LEN is accepted.
        let body = vec![b'x'; MAX_FRAME_LEN - 1];
        let mut r = std::io::Cursor::new(encoded(FrameType::Control, &body));
        let f = read_frame_blocking(&mut r).unwrap().unwrap();
        assert_eq!(f.body.len(), MAX_FRAME_LEN - 1);
    }

    #[test]
    fn read_frame_blocking_rejects_unknown_type() {
        for b in [0x00u8, 0x06, 0x0f, 0x14, 0xff] {
            let mut r = std::io::Cursor::new(vec![0, 0, 0, 1, b]);
            let err = read_frame_blocking(&mut r).unwrap_err();
            assert_eq!(err.code, ErrorCode::ProtocolViolation, "{b:#04x}");
        }
    }

    #[test]
    fn read_frame_blocking_rejects_truncation() {
        let full = encoded(FrameType::Control, br#"{"type":"status"}"#);
        // Every proper non-empty prefix: truncated header, missing type or
        // short body.
        for cut in 1..full.len() {
            let mut r = std::io::Cursor::new(full[..cut].to_vec());
            let err = read_frame_blocking(&mut r).unwrap_err();
            assert_eq!(err.code, ErrorCode::ProtocolViolation, "cut at {cut}");
        }
    }
}
