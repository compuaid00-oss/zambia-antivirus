//! Linux on-access blocking via fanotify.
//!
//! Permission events are always answered. If something panics or the verdict
//! is uncertain, the answer is allow, so a bug cannot freeze the machine.

use std::ffi::CString;
use std::fs;
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use tracing::{info, warn};

use crate::{append_detection, Action, Engine, WatchOptions, MAX_SCAN};

pub enum WatchEnd {
    Stopped,
    Fallback(String),
}

#[repr(C)]
struct Response {
    fd: i32,
    response: u32,
}

struct Permit {
    fan: i32,
    fd: i32,
    needed: bool,
    done: bool,
}

impl Drop for Permit {
    fn drop(&mut self) {
        if self.fd < 0 {
            return;
        }
        if self.needed && !self.done {
            let _ = write_response(self.fan, self.fd, true);
        } else {
            unsafe { libc::close(self.fd) };
        }
        self.fd = -1;
        self.done = true;
    }
}

impl Permit {
    fn answer(&mut self, deny: bool) {
        if self.fd < 0 || self.done {
            return;
        }
        if self.needed {
            let _ = write_response(self.fan, self.fd, !deny);
        } else {
            unsafe { libc::close(self.fd) };
        }
        self.fd = -1;
        self.done = true;
    }
}

struct FdRead(i32);

impl Read for FdRead {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let n = unsafe { libc::read(self.0, buf.as_mut_ptr() as *mut _, buf.len()) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            return Ok(n as usize);
        }
    }
}

pub fn run(engine: &mut Engine, options: &WatchOptions) -> Result<WatchEnd> {
    let fan = unsafe {
        libc::fanotify_init(
            libc::FAN_CLOEXEC
                | libc::FAN_NONBLOCK
                | libc::FAN_CLASS_CONTENT
                | libc::FAN_UNLIMITED_QUEUE,
            (libc::O_RDONLY | libc::O_CLOEXEC) as u32,
        )
    };
    if fan < 0 {
        let err = io::Error::last_os_error();
        return Ok(WatchEnd::Fallback(format!(
            "fanotify is unavailable ({err}); quarantining on write instead. Blocking needs root (CAP_SYS_ADMIN)."
        )));
    }
    let mut marked = 0u32;
    for path in &options.paths {
        match mark_tree(fan, path, options.allow_root) {
            Ok(count) => marked += count,
            Err(err) => {
                unsafe { libc::close(fan) };
                return Ok(WatchEnd::Fallback(format!(
                    "fanotify could not watch {} ({err:#}); quarantining on write instead",
                    path.display()
                )));
            }
        }
    }
    if marked == 0 {
        unsafe { libc::close(fan) };
        return Ok(WatchEnd::Fallback(
            "fanotify marked no directories; quarantining on write instead".into(),
        ));
    }
    info!("blocking real-time protection is on ({marked} directories)");
    let result = loop_events(fan, engine, options);
    unsafe { libc::close(fan) };
    result?;
    Ok(WatchEnd::Stopped)
}

fn loop_events(fan: i32, engine: &mut Engine, options: &WatchOptions) -> Result<()> {
    let mut buf = vec![0u8; 8192];
    let self_pid = std::process::id() as i32;
    while !options.stop.load(std::sync::atomic::Ordering::SeqCst) {
        let n = unsafe { libc::read(fan, buf.as_mut_ptr() as *mut _, buf.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            match err.kind() {
                io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(150));
                    continue;
                }
                io::ErrorKind::Interrupted => continue,
                _ => return Err(err).context("fanotify read"),
            }
        }
        if n == 0 {
            continue;
        }
        dispatch(fan, engine, options, &buf[..n as usize], self_pid)?;
    }
    Ok(())
}

fn dispatch(
    fan: i32,
    engine: &mut Engine,
    options: &WatchOptions,
    buf: &[u8],
    self_pid: i32,
) -> Result<()> {
    let mut offset = 0usize;
    while offset + 24 <= buf.len() {
        let event_len = u32::from_ne_bytes(buf[offset..offset + 4].try_into().unwrap()) as usize;
        if event_len < 24 || offset + event_len > buf.len() {
            break;
        }
        let mask = u64::from_ne_bytes(buf[offset + 8..offset + 16].try_into().unwrap());
        let fd = i32::from_ne_bytes(buf[offset + 16..offset + 20].try_into().unwrap());
        let pid = i32::from_ne_bytes(buf[offset + 20..offset + 24].try_into().unwrap());
        offset += event_len;

        if mask & libc::FAN_Q_OVERFLOW != 0 {
            warn!("fanotify queue overflowed; some file events were missed");
            continue;
        }
        if fd < 0 {
            continue;
        }
        let mut permit = Permit {
            fan,
            fd,
            needed: mask & libc::FAN_OPEN_PERM != 0,
            done: false,
        };
        if pid == self_pid {
            permit.answer(false);
            continue;
        }
        if mask & libc::FAN_CREATE != 0 && mask & libc::FAN_ONDIR != 0 {
            if let Some(path) = fd_path(fd) {
                if path.is_dir() {
                    let _ = mark_dir(fan, &path);
                }
            }
        }
        let Some(path) = fd_path(fd) else {
            permit.answer(false);
            continue;
        };
        if engine.quarantine.contains(&path) || virtual_path(&path) {
            permit.answer(false);
            continue;
        }
        let meta = file_meta(fd);
        if meta.as_ref().map(|item| item.is_dir).unwrap_or(true) {
            permit.answer(false);
            continue;
        }
        let size = meta.map(|item| item.size).unwrap_or(0);
        let _ = unsafe { libc::lseek(fd, 0, libc::SEEK_SET) };
        let scan = engine.inspect_reader(FdRead(fd), 64 * 1024, MAX_SCAN);
        match scan {
            Ok((Some(verdict), _)) => {
                if options.action == Action::Quarantine {
                    match engine.quarantine.isolate(&path, &verdict, size) {
                        Ok(record) => {
                            if let Err(err) = append_detection(engine.quarantine_dir(), &record) {
                                warn!("detection log: {err:#}");
                            }
                        }
                        Err(err) => warn!("could not quarantine {}: {err:#}", path.display()),
                    }
                    permit.answer(true);
                } else {
                    warn!("threat {} at {}", verdict.signature_name, path.display());
                    permit.answer(false);
                }
            }
            Ok((None, _)) => permit.answer(false),
            Err(err) => {
                warn!("scan {}: {err:#}", path.display());
                permit.answer(false);
            }
        }
    }
    Ok(())
}

fn write_response(fan: i32, fd: i32, allow: bool) -> io::Result<()> {
    let response = Response {
        fd,
        response: if allow {
            libc::FAN_ALLOW
        } else {
            libc::FAN_DENY
        },
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(
            &response as *const Response as *const u8,
            std::mem::size_of::<Response>(),
        )
    };
    let mut offset = 0;
    while offset < bytes.len() {
        let n = unsafe {
            libc::write(
                fan,
                bytes[offset..].as_ptr() as *const _,
                bytes.len() - offset,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            unsafe { libc::close(fd) };
            return Err(err);
        }
        if n == 0 {
            unsafe { libc::close(fd) };
            return Err(io::Error::other("empty fanotify response write"));
        }
        offset += n as usize;
    }
    unsafe { libc::close(fd) };
    Ok(())
}

struct Meta {
    is_dir: bool,
    size: u64,
}

fn file_meta(fd: i32) -> Option<Meta> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut stat) } != 0 {
        return None;
    }
    Some(Meta {
        is_dir: (stat.st_mode & libc::S_IFMT) == libc::S_IFDIR,
        size: stat.st_size as u64,
    })
}

fn fd_path(fd: i32) -> Option<PathBuf> {
    let path = fs::read_link(format!("/proc/self/fd/{fd}")).ok()?;
    let text = path.to_string_lossy();
    Some(PathBuf::from(text.trim_end_matches(" (deleted)")))
}

fn mark_tree(fan: i32, root: &Path, allow_root: bool) -> Result<u32> {
    crate::ensure_safe(root, allow_root)?;
    mark_dir(fan, root).with_context(|| format!("mark {}", root.display()))?;
    let mut count = 1u32;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if count >= 20_000 {
            warn!("stopped at 20000 directories; narrow the watch path");
            break;
        }
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if !file_type.is_dir() || file_type.is_symlink() {
                continue;
            }
            let path = entry.path();
            if virtual_path(&path) {
                continue;
            }
            if let Err(err) = mark_dir(fan, &path) {
                warn!("not marking {}: {err:#}", path.display());
                continue;
            }
            count += 1;
            stack.push(path);
        }
    }
    Ok(count)
}

fn mark_dir(fan: i32, path: &Path) -> Result<()> {
    if virtual_path(path) {
        return Ok(());
    }
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| anyhow!("path contains a nul: {}", path.display()))?;
    let mask = libc::FAN_OPEN_PERM
        | libc::FAN_CLOSE_WRITE
        | libc::FAN_EVENT_ON_CHILD
        | libc::FAN_ONDIR
        | libc::FAN_CREATE;
    let rc = unsafe {
        libc::fanotify_mark(
            fan,
            libc::FAN_MARK_ADD,
            mask,
            libc::AT_FDCWD,
            c_path.as_ptr(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("fanotify_mark {}", path.display()));
    }
    Ok(())
}

fn virtual_path(path: &Path) -> bool {
    let text = path.to_string_lossy();
    text.starts_with("/proc")
        || text.starts_with("/sys")
        || text.starts_with("/dev")
        || text.starts_with("/run")
}
