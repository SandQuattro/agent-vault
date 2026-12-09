//! Thin OS helpers. This is the only module allowed to contain `unsafe`
//! (it is `#[allow(unsafe_code)]` in `lib.rs`); every `unsafe` block carries a
//! `// SAFETY:` justification.

use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::ptr::NonNull;

use rustix::fs::{Mode, OFlags};
use rustix::mm::{MapFlags, ProtFlags};
use zeroize::Zeroize;

/// Opens `path` read-only with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`: a final
/// symlink component fails (`ELOOP`) and a FIFO cannot block the open.
pub fn open_read_nofollow_nonblock(path: &Path) -> std::io::Result<File> {
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    Ok(File::from(fd))
}

/// Opens directory `path` with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
pub fn open_dir_nofollow(path: &Path) -> std::io::Result<OwnedFd> {
    Ok(rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
}

/// Opens absolute directory `path` by walking it from `/` one component at a
/// time with `openat(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`, so a symlink in
/// ANY component fails (`ELOOP` / `ENOTDIR`). Relative paths, `..` and NUL
/// bytes are `InvalidInput`.
pub fn open_dir_components_nofollow(path: &Path) -> io::Result<OwnedFd> {
    use std::path::Component;
    if !path.is_absolute() {
        return Err(invalid_input("directory path must be absolute"));
    }
    reject_nul(path)?;
    let mut cur = rustix::fs::open("/", DIR_FLAGS, Mode::empty())?;
    for comp in path.components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) => {
                cur = rustix::fs::openat(&cur, name, DIR_FLAGS | OFlags::NOFOLLOW, Mode::empty())?;
            }
            Component::ParentDir | Component::Prefix(_) => {
                return Err(invalid_input("directory path must not contain '..'"));
            }
        }
    }
    Ok(cur)
}

const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

fn invalid_input(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

fn reject_nul(path: &Path) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    if path.as_os_str().as_bytes().contains(&0) {
        return Err(invalid_input("path contains a NUL byte"));
    }
    Ok(())
}

/// Walks the `Normal` components of the (validated, relative) `rel` beneath
/// `root` with `openat(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`.
fn walk_beneath(root: OwnedFd, rel: &Path) -> io::Result<OwnedFd> {
    use std::path::Component;
    let mut cur = root;
    for comp in rel.components() {
        if let Component::Normal(name) = comp {
            cur = rustix::fs::openat(&cur, name, DIR_FLAGS | OFlags::NOFOLLOW, Mode::empty())?;
        }
    }
    Ok(cur)
}

/// Opens directory `rel` beneath directory `root` (itself opened with
/// [`open_dir_components_nofollow`]) without following any symlink and
/// without escaping `root`. Linux: `openat2(RESOLVE_BENEATH |
/// RESOLVE_NO_SYMLINKS)` (component walk if the kernel lacks `openat2`);
/// elsewhere: a `O_NOFOLLOW` component walk. Empty or `.` `rel` returns the
/// root; absolute `rel`, `..` and NUL are `InvalidInput`.
pub fn open_dir_beneath(root: &Path, rel: &Path) -> io::Result<OwnedFd> {
    use std::path::Component;
    reject_nul(rel)?;
    let mut has_normal = false;
    for comp in rel.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(_) => has_normal = true,
            Component::RootDir | Component::Prefix(_) => {
                return Err(invalid_input("relative directory must not be absolute"));
            }
            Component::ParentDir => {
                return Err(invalid_input("relative directory must not contain '..'"));
            }
        }
    }
    let root_fd = open_dir_components_nofollow(root)?;
    if !has_normal {
        return Ok(root_fd);
    }
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::ResolveFlags;
        use rustix::io::Errno;
        let resolve = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS;
        let mut attempts = 0;
        loop {
            match rustix::fs::openat2(&root_fd, rel, DIR_FLAGS, Mode::empty(), resolve) {
                Ok(fd) => return Ok(fd),
                // Pre-5.6 kernel (or seccomp-filtered): portable walk.
                Err(Errno::NOSYS) => return walk_beneath(root_fd, rel),
                // A concurrent rename raced the lookup; retry a few times.
                Err(Errno::AGAIN) if attempts < 3 => attempts += 1,
                Err(e) => return Err(e.into()),
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        walk_beneath(root_fd, rel)
    }
}

/// Makes `cmd`'s child `fchdir(dir)` between `fork` and `exec`. This is the
/// only `pre_exec` hook in the codebase.
///
/// `dir` must be an `O_CLOEXEC` descriptor (every opener in this module sets
/// it): the child inherits it across `fork`, `fchdir`s, and the kernel closes
/// it at `exec`, so nothing leaks into the brokered program. The parent's copy
/// is closed when `cmd` (which owns the closure) is dropped.
pub fn set_pre_exec_fchdir(cmd: &mut std::process::Command, dir: OwnedFd) {
    use std::os::unix::process::CommandExt;
    // SAFETY: the hook runs in the forked child before `exec`, where only
    // async-signal-safe work is allowed. It performs a single `fchdir(2)`
    // syscall on an fd it already owns, and converts a failure with
    // `io::Error::from(Errno)` (a raw OS error code, no allocation). It takes
    // no locks, does not allocate, and touches no shared state; `dir` is
    // `O_CLOEXEC`, so it is closed by the kernel at `exec`.
    unsafe {
        cmd.pre_exec(move || rustix::process::fchdir(&dir).map_err(io::Error::from));
    }
}

/// Signal for [`kill_process_group`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KillSignal {
    /// `SIGTERM`.
    Term,
    /// `SIGKILL`.
    Kill,
}

/// `kill(-pgid, sig)`. `pgid` must be positive: `0` (own group) and negative
/// values (`-1` = every process) are `InvalidInput`.
pub fn kill_process_group(pgid: i32, sig: KillSignal) -> io::Result<()> {
    use rustix::process::{Pid, Signal};
    // Check the sign first: `Pid::from_raw` panics on negative values.
    let pid = (pgid > 0)
        .then(|| Pid::from_raw(pgid))
        .flatten()
        .ok_or_else(|| invalid_input("process group id must be positive"))?;
    let signal = match sig {
        KillSignal::Term => Signal::TERM,
        KillSignal::Kill => Signal::KILL,
    };
    Ok(rustix::process::kill_process_group(pid, signal)?)
}

/// The system page size in bytes.
pub fn page_size() -> usize {
    rustix::param::page_size()
}

/// An owned, page-aligned anonymous private mapping, best-effort `mlock`ed.
///
/// The whole region is zeroized before it is unlocked and unmapped on drop.
pub struct PageRegion {
    ptr: NonNull<u8>,
    cap: usize,
    mlocked: bool,
}

// SAFETY: PageRegion owns an exclusive anonymous private mmap region; no
// interior aliasing. Shared access only hands out `&[u8]` and mutation needs
// `&mut self`, so the usual borrow rules make cross-thread use sound.
#[allow(unsafe_code)]
unsafe impl Send for PageRegion {}
// SAFETY: see the `Send` impl above; `&PageRegion` exposes no interior mutability.
#[allow(unsafe_code)]
unsafe impl Sync for PageRegion {}

impl PageRegion {
    /// Maps `len.max(1)` bytes rounded up to whole pages and tries to `mlock`
    /// them. A failing `mlock` is not an error; see [`Self::is_mlocked`].
    pub fn new(len: usize) -> io::Result<Self> {
        let ps = page_size();
        let cap = len
            .max(1)
            .checked_next_multiple_of(ps)
            .filter(|&c| c <= isize::MAX as usize)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "locked region size overflows")
            })?;
        // SAFETY: a null hint with no MAP_FIXED lets the kernel pick a fresh
        // address, so no existing mapping is replaced. `cap` is non-zero.
        let raw = unsafe {
            rustix::mm::mmap_anonymous(
                core::ptr::null_mut(),
                cap,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::PRIVATE,
            )
        }?;
        let ptr = NonNull::new(raw.cast::<u8>())
            .ok_or_else(|| io::Error::other("mmap returned a null pointer"))?;
        // SAFETY: `ptr..ptr+cap` is the mapping just created and owned by us.
        let mlocked = unsafe { rustix::mm::mlock(ptr.as_ptr().cast(), cap) }.is_ok();
        Ok(Self { ptr, cap, mlocked })
    }

    /// The whole region (`capacity()` bytes).
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: `ptr` is valid for reads of `cap` initialized (zero-filled
        // by the kernel) bytes for the life of `self`, and no `&mut` alias can
        // coexist with `&self`.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.cap) }
    }

    /// The whole region (`capacity()` bytes), mutably.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `ptr` is valid for reads and writes of `cap` bytes for the
        // life of `self`, and `&mut self` guarantees exclusive access.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.cap) }
    }

    /// Mapped size in bytes: a non-zero multiple of [`page_size`].
    pub fn capacity(&self) -> usize {
        self.cap
    }

    /// Whether the best-effort `mlock` succeeded.
    pub fn is_mlocked(&self) -> bool {
        self.mlocked
    }
}

impl std::fmt::Debug for PageRegion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PageRegion")
            .field("cap", &self.cap)
            .field("mlocked", &self.mlocked)
            .finish_non_exhaustive()
    }
}

impl Drop for PageRegion {
    fn drop(&mut self) {
        // Scrub the whole region before it is unlocked (and may be swapped)
        // or returned to the kernel.
        self.as_mut_slice().zeroize();
        if self.mlocked {
            // SAFETY: the range is exactly the mapping we locked in `new`.
            let _ = unsafe { rustix::mm::munlock(self.ptr.as_ptr().cast(), self.cap) };
        }
        // SAFETY: the range is exactly the mapping created in `new`; it is
        // unmapped once, here, and no borrow of it outlives `self`.
        let _ = unsafe { rustix::mm::munmap(self.ptr.as_ptr().cast(), self.cap) };
    }
}

/// Credentials of the process at the other end of a Unix stream socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCred {
    /// Effective UID of the peer.
    pub uid: u32,
    /// PID of the peer, when the platform reports it.
    pub pid: Option<i32>,
}

/// Peer credentials of a connected Unix stream socket.
///
/// Linux: `SO_PEERCRED`. macOS: `getpeereid` plus `LOCAL_PEERPID`.
#[cfg(target_os = "linux")]
pub fn peer_cred(stream: &std::os::unix::net::UnixStream) -> io::Result<PeerCred> {
    let cred = rustix::net::sockopt::socket_peercred(stream)?;
    Ok(PeerCred {
        uid: cred.uid.as_raw(),
        pid: Some(cred.pid.as_raw_nonzero().get()),
    })
}

/// Peer credentials of a connected Unix stream socket.
///
/// Linux: `SO_PEERCRED`. macOS: `getpeereid` plus `LOCAL_PEERPID`.
#[cfg(target_os = "macos")]
pub fn peer_cred(stream: &std::os::unix::net::UnixStream) -> io::Result<PeerCred> {
    use std::os::fd::AsRawFd;
    let fd = stream.as_raw_fd();
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    // SAFETY: `fd` is a valid open socket borrowed from `stream` for the
    // duration of the call; `uid`/`gid` are valid, writable out-pointers.
    if unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut pid: libc::pid_t = 0;
    let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: `fd` is a valid open socket; `pid` is a writable buffer of
    // exactly `len` bytes and `len` is a valid in/out length pointer.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&mut pid as *mut libc::pid_t).cast::<libc::c_void>(),
            &mut len,
        )
    };
    let pid =
        (rc == 0 && len as usize == std::mem::size_of::<libc::pid_t>() && pid > 0).then_some(pid);
    Ok(PeerCred { uid, pid })
}

/// Current working directory of process `pid`.
#[cfg(target_os = "linux")]
pub fn process_cwd(pid: i32) -> io::Result<std::path::PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/cwd"))
}

/// Current working directory of process `pid`.
#[cfg(target_os = "macos")]
pub fn process_cwd(pid: i32) -> io::Result<std::path::PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    // SAFETY: `proc_vnodepathinfo` is a plain-old-data C struct for which the
    // all-zero bit pattern is valid.
    let mut info: libc::proc_vnodepathinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_vnodepathinfo>();
    let size_c = libc::c_int::try_from(size).map_err(io::Error::other)?;
    // SAFETY: `info` is a writable buffer of exactly `size` bytes, which is
    // what PROC_PIDVNODEPATHINFO fills in.
    let n = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDVNODEPATHINFO,
            0,
            (&mut info as *mut libc::proc_vnodepathinfo).cast::<libc::c_void>(),
            size_c,
        )
    };
    if n <= 0 {
        return Err(io::Error::last_os_error());
    }
    if n != size_c {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short proc_pidinfo(PROC_PIDVNODEPATHINFO) result",
        ));
    }
    let bytes: Vec<u8> = info
        .pvi_cdir
        .vip_path
        .iter()
        .flatten()
        .map(|&c| c as u8)
        .take_while(|&b| b != 0)
        .collect();
    if bytes.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "process has no current directory path",
        ));
    }
    Ok(std::path::PathBuf::from(std::ffi::OsString::from_vec(
        bytes,
    )))
}

/// Executable path of process `pid`, if it can be determined.
#[cfg(target_os = "linux")]
pub fn process_exe(pid: i32) -> Option<std::path::PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/exe")).ok()
}

/// Executable path of process `pid`, if it can be determined.
#[cfg(target_os = "macos")]
pub fn process_exe(pid: i32) -> Option<std::path::PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    let cap = usize::try_from(libc::PROC_PIDPATHINFO_MAXSIZE).ok()?;
    let mut buf = vec![0u8; cap];
    // SAFETY: `buf` is a writable buffer of exactly `cap` bytes.
    let n = unsafe {
        libc::proc_pidpath(
            pid,
            buf.as_mut_ptr().cast::<libc::c_void>(),
            u32::try_from(cap).ok()?,
        )
    };
    let n = usize::try_from(n).ok().filter(|&n| n > 0 && n <= cap)?;
    buf.truncate(n);
    if let Some(nul) = buf.iter().position(|&b| b == 0) {
        buf.truncate(nul);
    }
    (!buf.is_empty()).then(|| std::path::PathBuf::from(std::ffi::OsString::from_vec(buf)))
}

/// Platform-specific process start time, used to detect PID reuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcStartTime {
    /// `/proc/<pid>/stat` field 22, in clock ticks since boot.
    LinuxTicks(u64),
    /// `proc_bsdinfo.pbi_start_tv{sec,usec}`.
    MacOs {
        /// Seconds since the epoch.
        tvsec: u64,
        /// Microseconds.
        tvusec: u64,
    },
}

/// Start time of process `pid`.
#[cfg(target_os = "linux")]
pub fn process_start_time(pid: i32) -> io::Result<ProcStartTime> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    parse_proc_stat_starttime(&stat)
        .map(ProcStartTime::LinuxTicks)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed /proc/<pid>/stat"))
}

/// Start time of process `pid`.
#[cfg(target_os = "macos")]
pub fn process_start_time(pid: i32) -> io::Result<ProcStartTime> {
    // SAFETY: `proc_bsdinfo` is a plain-old-data C struct for which the
    // all-zero bit pattern is valid.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size_c = libc::c_int::try_from(std::mem::size_of::<libc::proc_bsdinfo>())
        .map_err(io::Error::other)?;
    // SAFETY: `info` is a writable buffer of exactly `size_c` bytes, which is
    // what PROC_PIDTBSDINFO fills in.
    let n = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo).cast::<libc::c_void>(),
            size_c,
        )
    };
    if n <= 0 {
        return Err(io::Error::last_os_error());
    }
    if n != size_c {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short proc_pidinfo(PROC_PIDTBSDINFO) result",
        ));
    }
    Ok(ProcStartTime::MacOs {
        tvsec: info.pbi_start_tvsec,
        tvusec: info.pbi_start_tvusec,
    })
}

/// Parses field 22 (`starttime`) of a Linux `/proc/<pid>/stat` line.
///
/// `comm` (field 2) may contain spaces and parentheses, so parsing starts
/// after the LAST `')'`; field 3 is then index 0, so field 22 is index 19.
pub fn parse_proc_stat_starttime(stat: &str) -> Option<u64> {
    let close = stat.rfind(')')?;
    stat[close + 1..].split_whitespace().nth(19)?.parse().ok()
}

/// Tries to take a non-blocking POSIX `fcntl(F_SETLK, F_WRLCK)` whole-file
/// record lock (`SEEK_SET`, start 0, len 0) on `file`.
///
/// Unlike BSD `flock(2)`, a record lock is visible to `F_GETLK` along with the
/// holder's PID (see [`pidfile_lock_holder`]). The lock is owned by this
/// process and dropped when ANY fd of this process for the file is closed.
///
/// Returns `Ok(false)` if another process holds a conflicting lock.
pub fn pidfile_try_lock(file: &File) -> io::Result<bool> {
    use rustix::fs::{fcntl_lock, FlockOperation};
    use rustix::io::Errno;
    // rustix's `fcntl_lock` issues `fcntl(F_SETLK)` with a `struct flock` of
    // `{F_WRLCK, SEEK_SET, 0, 0}` for `NonBlockingLockExclusive`.
    match fcntl_lock(file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(true),
        Err(e) if e == Errno::ACCESS || e == Errno::AGAIN || e == Errno::WOULDBLOCK => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// POSIX `fcntl(F_GETLK)` query for a whole-file write lock on `file`.
///
/// Returns `Ok(Some(pid))` if another process holds a conflicting lock and
/// `Ok(None)` if the file is unlocked (locks held by this process never
/// conflict with itself). A conflicting lock whose holder PID is not reported
/// (e.g. held from another PID namespace) is an error rather than a bogus PID.
pub fn pidfile_lock_holder(file: &File) -> io::Result<Option<i32>> {
    use rustix::process::{fcntl_getlk, Flock, FlockType};
    match fcntl_getlk(file, &Flock::from(FlockType::WriteLock))? {
        None => Ok(None),
        Some(fl) => match fl.pid {
            Some(pid) => Ok(Some(pid.as_raw_nonzero().get())),
            None => Err(io::Error::other(
                "pidfile is locked but the holder's PID is unknown",
            )),
        },
    }
}

/// Replaces the contents of `file` with `json`: `ftruncate(0)`, positional
/// writes from offset 0, then `fsync`.
///
/// Everything happens on the same open fd, so the POSIX record lock taken by
/// [`pidfile_try_lock`] is never released by a close.
pub fn write_pidfile_meta(file: &File, json: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.set_len(0)?;
    file.write_all_at(json, 0)?;
    file.sync_all()
}

/// What [`harden_process`] managed to apply beyond umask and `RLIMIT_CORE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardeningReport {
    /// Linux `PR_SET_DUMPABLE(0)` applied.
    pub dumpable_disabled: bool,
    /// macOS `PT_DENY_ATTACH` applied.
    pub deny_attach: bool,
}

/// Process hardening: `umask(0o077)`, `RLIMIT_CORE` soft limit 0, and
/// `PR_SET_DUMPABLE(0)` (Linux) or `PT_DENY_ATTACH` (macOS).
pub fn harden_process() -> io::Result<HardeningReport> {
    use rustix::process::{getrlimit, setrlimit, umask, Resource, Rlimit};
    umask(Mode::from_raw_mode(0o077));
    let cur = getrlimit(Resource::Core);
    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: cur.maximum,
        },
    )?;
    platform_harden()
}

#[cfg(target_os = "linux")]
fn platform_harden() -> io::Result<HardeningReport> {
    use rustix::process::{set_dumpable_behavior, DumpableBehavior};
    set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    Ok(HardeningReport {
        dumpable_disabled: true,
        deny_attach: false,
    })
}

#[cfg(target_os = "macos")]
fn platform_harden() -> io::Result<HardeningReport> {
    // SAFETY: PT_DENY_ATTACH ignores pid/addr/data; a null `addr` is the
    // documented calling convention and nothing is read or written through it.
    if unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(HardeningReport {
        dumpable_disabled: false,
        deny_attach: true,
    })
}

/// PID of the process tracing us (Linux `TracerPid:`), or `None`.
#[cfg(target_os = "linux")]
pub fn tracer_pid() -> io::Result<Option<i32>> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    parse_tracer_pid(&status)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no TracerPid in status"))
}

#[cfg(target_os = "linux")]
fn parse_tracer_pid(status: &str) -> Option<Option<i32>> {
    let v: i32 = status
        .lines()
        .find_map(|l| l.strip_prefix("TracerPid:"))?
        .trim()
        .parse()
        .ok()?;
    Some((v != 0).then_some(v))
}

/// PID of the process tracing us; not detectable on macOS, always `None`.
#[cfg(target_os = "macos")]
pub fn tracer_pid() -> io::Result<Option<i32>> {
    Ok(None)
}

/// Effective UID of this process.
pub fn current_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// `(st_dev, st_ino)` of `path` after canonicalization.
pub fn exe_dev_ino(path: &Path) -> io::Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let md = std::fs::metadata(path.canonicalize()?)?;
    Ok((md.dev(), md.ino()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn page_region_is_page_aligned_and_rounded() {
        let ps = page_size();
        assert!(ps.is_power_of_two());
        for len in [0usize, 1, ps - 1, ps, ps + 1, 3 * ps + 7] {
            let mut r = PageRegion::new(len).unwrap();
            assert_eq!(r.as_slice().as_ptr() as usize % ps, 0, "len {len}");
            assert!(r.capacity() >= len.max(1));
            assert_eq!(r.capacity() % ps, 0);
            assert!(r.capacity() - len.max(1) < ps, "minimal rounding for {len}");
            assert_eq!(r.as_slice().len(), r.capacity());
            assert!(
                r.as_slice().iter().all(|&b| b == 0),
                "fresh mapping is zeroed"
            );
            r.as_mut_slice().fill(0xa5);
            assert!(r.as_slice().iter().all(|&b| b == 0xa5));
            let _ = r.is_mlocked();
        }
        let err = PageRegion::new(usize::MAX).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn sys_open_helpers_refuse_symlinks() {
        let t = tempfile::tempdir().unwrap();
        let f = t.path().join("f");
        std::fs::write(&f, b"hi").unwrap();
        let mut s = String::new();
        open_read_nofollow_nonblock(&f)
            .unwrap()
            .read_to_string(&mut s)
            .unwrap();
        assert_eq!(s, "hi");
        let link = t.path().join("l");
        std::os::unix::fs::symlink(&f, &link).unwrap();
        assert!(open_read_nofollow_nonblock(&link).is_err());

        open_dir_nofollow(t.path()).unwrap();
        assert!(open_dir_nofollow(&f).is_err());
        let dlink = t.path().join("dl");
        std::os::unix::fs::symlink(t.path(), &dlink).unwrap();
        assert!(open_dir_nofollow(&dlink).is_err());
    }

    #[test]
    fn parse_proc_stat_handles_parens_and_spaces_in_comm() {
        // Fields after ')': 3=state(idx0) .. 22=starttime(idx19).
        let rest: Vec<String> = (3..=30).map(|n| format!("{n}")).collect();
        let stat = format!("123 (a) b) c) S {}", rest[1..].join(" "));
        // field 3 is "S", then fields 4..=30 are their own numbers.
        assert_eq!(parse_proc_stat_starttime(&stat), Some(22));
        let stat2 =
            "4242 (we ird (x)) R 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 987654321 20 21\n";
        assert_eq!(parse_proc_stat_starttime(stat2), Some(987_654_321));
        assert_eq!(parse_proc_stat_starttime("1 (x) S 1 2 3"), None);
        assert_eq!(parse_proc_stat_starttime("no paren here"), None);
        assert_eq!(
            parse_proc_stat_starttime("1 (x) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 nan"),
            None
        );
    }

    #[test]
    fn self_start_time_is_stable() {
        let pid = std::process::id() as i32;
        let a = process_start_time(pid).unwrap();
        let b = process_start_time(pid).unwrap();
        assert_eq!(a, b);
        #[cfg(target_os = "linux")]
        assert!(matches!(a, ProcStartTime::LinuxTicks(_)));
        #[cfg(target_os = "macos")]
        assert!(matches!(a, ProcStartTime::MacOs { .. }));
    }

    #[test]
    fn peer_cred_on_socketpair_is_self() {
        let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
        for s in [&a, &b] {
            let pc = peer_cred(s).unwrap();
            assert_eq!(pc.uid, current_uid());
            assert_eq!(pc.pid, Some(std::process::id() as i32));
        }
    }

    #[test]
    fn process_cwd_of_self_matches_current_dir() {
        let cwd = process_cwd(std::process::id() as i32).unwrap();
        assert_eq!(
            cwd.canonicalize().unwrap(),
            std::env::current_dir().unwrap().canonicalize().unwrap()
        );
    }

    #[test]
    fn process_exe_of_self_matches_current_exe() {
        let exe = process_exe(std::process::id() as i32).unwrap();
        assert_eq!(
            exe_dev_ino(&exe).unwrap(),
            exe_dev_ino(&std::env::current_exe().unwrap()).unwrap()
        );
    }

    #[test]
    fn tracer_pid_none_when_not_traced() {
        assert_eq!(tracer_pid().unwrap(), None);
    }

    #[test]
    fn exe_dev_ino_of_current_exe() {
        use std::os::unix::fs::MetadataExt;
        let exe = std::env::current_exe().unwrap();
        let md = std::fs::metadata(&exe).unwrap();
        assert_eq!(exe_dev_ino(&exe).unwrap(), (md.dev(), md.ino()));
        let t = tempfile::tempdir().unwrap();
        assert!(exe_dev_ino(&t.path().join("missing")).is_err());
    }

    #[test]
    fn current_uid_matches_rustix() {
        assert_eq!(current_uid(), rustix::process::geteuid().as_raw());
    }

    #[test]
    fn pidfile_lock_and_meta_on_single_fd() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("agent.pid");
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&p)
            .unwrap();
        assert!(pidfile_try_lock(&f).unwrap());
        // Our own lock never conflicts with ourselves under F_GETLK.
        assert_eq!(pidfile_lock_holder(&f).unwrap(), None);
        // Re-locking from the same process is idempotent for POSIX record locks.
        assert!(pidfile_try_lock(&f).unwrap());

        write_pidfile_meta(&f, br#"{"pid":1,"long":"xxxxxxxxxxxxxxxx"}"#).unwrap();
        assert_eq!(
            std::fs::read(&p).unwrap(),
            br#"{"pid":1,"long":"xxxxxxxxxxxxxxxx"}"#
        );
        write_pidfile_meta(&f, br#"{"pid":2}"#).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), br#"{"pid":2}"#);
        write_pidfile_meta(&f, b"").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"");
        // The lock is still held after rewriting (we can still re-acquire it).
        assert!(pidfile_try_lock(&f).unwrap());
    }

    #[test]
    fn pidfile_lock_holder_none_when_unlocked() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("agent.pid");
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&p)
            .unwrap();
        assert_eq!(pidfile_lock_holder(&f).unwrap(), None);
    }

    const LOCK_CHILD_ENV: &str = "PENTIMENTO_SYS_TEST_LOCK_CHILD";

    /// Child half of `pidfile_lock_holder_reports_other_process`: a no-op
    /// unless spawned by it with `LOCK_CHILD_ENV` set.
    #[test]
    fn pidfile_lock_child_helper() {
        let Some(path) = std::env::var_os(LOCK_CHILD_ENV) else {
            return;
        };
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        assert!(pidfile_try_lock(&f).unwrap());
        // Write straight to the fd: `println!` would be captured by libtest.
        let mut out = std::io::stdout().lock();
        std::io::Write::write_all(&mut out, b"\nPENTIMENTO_CHILD_LOCKED\n").unwrap();
        std::io::Write::flush(&mut out).unwrap();
        drop(out);
        let mut sink = Vec::new();
        std::io::stdin().read_to_end(&mut sink).unwrap();
    }

    #[test]
    fn pidfile_lock_holder_reports_other_process() {
        use std::io::{BufRead, Write};
        use std::process::{Command, Stdio};
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("agent.pid");
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&p)
            .unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "sys::tests::pidfile_lock_child_helper",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(LOCK_CHILD_ENV, &p)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
        let mut locked = false;
        let mut line = String::new();
        while out.read_line(&mut line).unwrap() > 0 {
            if line.trim_end() == "PENTIMENTO_CHILD_LOCKED" {
                locked = true;
                break;
            }
            line.clear();
        }
        assert!(locked, "child never reported the lock");
        let child_pid = child.id() as i32;
        assert_eq!(pidfile_lock_holder(&f).unwrap(), Some(child_pid));
        assert!(!pidfile_try_lock(&f).unwrap());
        let mut stdin = child.stdin.take().unwrap();
        let _ = stdin.write_all(b"bye");
        drop(stdin);
        assert!(child.wait().unwrap().success());
        assert_eq!(pidfile_lock_holder(&f).unwrap(), None);
        assert!(pidfile_try_lock(&f).unwrap());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parse_tracer_pid_lines() {
        assert_eq!(
            parse_tracer_pid("Name:\tx\nTracerPid:\t0\nUid:\t1\n"),
            Some(None)
        );
        assert_eq!(parse_tracer_pid("TracerPid:\t4321\n"), Some(Some(4321)));
        assert_eq!(parse_tracer_pid("Name:\tx\n"), None);
    }
}
