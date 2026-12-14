//! Linux host-side binding of a per-boot approval to one executing process image.
#![cfg(target_os = "linux")]

use crate::artifact::{Artifact, ArtifactId, BuildEvidence, MAX_ELF_BYTES};
use perf_event_open_sys::{bindings as perf, perf_event_open};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Component, Path, PathBuf},
    ptr,
};

type Result<T> = std::result::Result<T, &'static str>;

pub fn open_trusted(path: &Path, directory: bool) -> Result<File> {
    let absolute = std::path::absolute(path).map_err(|_| "untrusted_path")?;
    let mut parent = File::open("/").map_err(|_| "open_failed")?;
    let mut components = absolute.components().peekable();
    while let Some(component) = components.next() {
        let name = match component {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(name) => name,
            _ => return Err("untrusted_path"),
        };
        let last = components.peek().is_none();
        let want_dir = !last || directory;
        let at = PathBuf::from(format!("/proc/self/fd/{}", parent.as_raw_fd())).join(name);
        let flags =
            libc::O_NOFOLLOW | libc::O_NONBLOCK | if want_dir { libc::O_DIRECTORY } else { 0 };
        parent = OpenOptions::new()
            .read(true)
            .custom_flags(flags)
            .open(at)
            .map_err(|e| match e.raw_os_error() {
                Some(libc::ELOOP | libc::ENOTDIR) => "untrusted_path",
                _ => "open_failed",
            })?;
        let meta = parent.metadata().map_err(|_| "read_failed")?;
        let sticky_ancestor = !last && meta.is_dir() && meta.mode() & 0o1000 != 0;
        if meta.uid() != 0 || meta.mode() & 0o022 != 0 && !sticky_ancestor {
            return Err("untrusted_path");
        }
    }
    Ok(parent)
}

fn protected_file(path: &Path, limit: usize) -> Result<File> {
    let file = open_trusted(path, false)?;
    let meta = file.metadata().map_err(|_| "read_failed")?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err("untrusted_file");
    }
    if meta.len() > limit as u64 {
        return Err("file_too_large");
    }
    Ok(file)
}

pub fn protected(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = protected_file(path, limit)?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "read_failed")?;
    if bytes.len() > limit {
        return Err("file_too_large");
    }
    Ok(bytes)
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DebugFile {
    pub path: PathBuf,
    pub sha256: String,
}

/// Issued by the host administrator and never accepted from diagnostic clients.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    pub boot_id: String,
    pub pid: u32,
    pub uid: u32,
    pub start_time_ticks: u64,
    /// Required real, effective, saved and filesystem GID. Without it the four must be
    /// equal, so a UID-only approval never covers a set-group-ID elevated process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
    pub artifact: ArtifactId,
    #[serde(
        default,
        deserialize_with = "debug_file",
        skip_serializing_if = "Option::is_none"
    )]
    pub debug_file: Option<DebugFile>,
    #[serde(default)]
    pub build_evidence: Option<BuildEvidence>,
}

// Only omission opts into embedded DWARF. An explicit null is a policy error.
fn debug_file<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<DebugFile>, D::Error> {
    DebugFile::deserialize(d).map(Some)
}

impl Approval {
    pub fn debug_digest(&self) -> Option<&str> {
        self.debug_file.as_ref().map(|d| d.sha256.as_str())
    }
}

enum Image {
    Embedded(Vec<u8>),
    Paired {
        file: File,
        mapping: usize,
        len: usize,
    },
}

impl Drop for Image {
    fn drop(&mut self) {
        if let Self::Paired { mapping, len, .. } = self {
            // SAFETY: this image owns the mapping and all borrows have ended.
            unsafe {
                libc::munmap(*mapping as *mut _, *len);
            }
        }
    }
}

// Preserve the worker's three-descriptor sandbox. Its read-only stdin contains
// the target followed by the approved debug bytes, with a trusted split point.
fn snapshot(elf: Vec<u8>, debug: &DebugFile) -> Result<Image> {
    let mut data = protected_file(&debug.path, MAX_ELF_BYTES).map_err(|e| match e {
        "untrusted_path" | "untrusted_file" => "unauthorized",
        "file_too_large" => "resolver_limit",
        _ => "read_failed",
    })?;
    // SAFETY: the name is NUL terminated and the returned descriptor is new.
    let fd = unsafe {
        libc::memfd_create(
            c"ald-pair".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if fd < 0 {
        return Err("resolver_unavailable");
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    let len = elf.len();
    file.write_all(&elf).map_err(|_| "resolver_limit")?;
    drop(elf);
    // Recheck the limit while copying in case the file grew after stat.
    let mut remaining = MAX_ELF_BYTES;
    let mut buffer = [0; 16384];
    loop {
        let n = match data.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err("read_failed"),
        };
        remaining = remaining.checked_sub(n).ok_or("resolver_limit")?;
        file.write_all(&buffer[..n]).map_err(|_| "resolver_limit")?;
    }
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
    // SAFETY: file owns fd and F_ADD_SEALS takes an integer mask.
    if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) } < 0 {
        return Err("resolver_unavailable");
    }
    // SAFETY: the sealed file contains len validated ELF bytes at offset zero.
    let mapping = unsafe {
        libc::mmap(
            ptr::null_mut(),
            len,
            libc::PROT_READ,
            libc::MAP_PRIVATE,
            fd,
            0,
        )
    };
    if mapping == libc::MAP_FAILED {
        return Err("resolver_unavailable");
    }
    if mapping.is_null() {
        // SAFETY: address zero is a valid mmap result but cannot back a Rust slice.
        unsafe {
            libc::munmap(mapping, len);
        }
        return Err("resolver_unavailable");
    }
    Ok(Image::Paired {
        file,
        mapping: mapping as usize,
        len,
    })
}

/// Held for the full lifetime of a registration, including any active probes.
pub struct Target {
    approval: Approval,
    process: File,
    executable: File,
    image: Image,
    exec_marker: ExecMarker,
}

impl Target {
    pub fn register(approval: Approval) -> Result<Self> {
        if approval.pid == 0 || approval.pid > i32::MAX as u32 {
            return Err("unauthorized");
        }
        if fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map_err(proc_error)?
            .trim_end()
            != approval.boot_id
        {
            return Err("unauthorized");
        }
        let process = File::open(format!("/proc/{}", approval.pid)).map_err(proc_error)?;
        let dir = fd_path(&process);
        check_process(&dir, &approval)?;
        // The marker latches exec even if the task executes the same inode again.
        let exec_marker = ExecMarker::open(approval.pid)?;
        let executable = File::open(dir.join("exe")).map_err(proc_error)?;
        let metadata = executable.metadata().map_err(proc_error)?;
        if !metadata.is_file() || metadata.len() > MAX_ELF_BYTES as u64 {
            return Err("artifact_too_large");
        }
        let mut bytes = Vec::new();
        (&executable)
            .take(MAX_ELF_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(proc_error)?;
        Artifact::target(&bytes, &approval.artifact, approval.debug_file.is_some())?;
        let image = match &approval.debug_file {
            Some(debug) => snapshot(bytes, debug)?,
            None => Image::Embedded(bytes),
        };
        let target = Self {
            approval,
            process,
            executable,
            image,
            exec_marker,
        };
        if target.approval.debug_file.is_some() {
            crate::parser_guard::validate_pair(&target)?;
        }
        target.revalidate_for_attach()?;
        Ok(target)
    }

    /// Call around attach, before exposing any result, and from the session watchdog.
    pub fn revalidate(&self) -> Result<()> {
        let dir = fd_path(&self.process);
        check_process(&dir, &self.approval)?;
        let current = fs::metadata(dir.join("exe")).map_err(proc_error)?;
        let pinned = self.executable.metadata().map_err(proc_error)?;
        if (current.dev(), current.ino()) != (pinned.dev(), pinned.ino()) {
            return Err("build_mismatch");
        }
        self.exec_marker.check()
    }

    /// The kernel credential-change hook must be installed before the final call.
    /// Threads inherit credentials; a previously altered sibling may differ from the leader.
    pub fn revalidate_for_attach(&self) -> Result<()> {
        self.revalidate()?;
        let task_dir = fd_path(&self.process).join("task");
        let before = thread_ids(&task_dir)?;
        for tid in &before {
            check_owner(
                &fs::read(task_dir.join(tid.to_string()).join("status")).map_err(proc_error)?,
                &self.approval,
            )?;
        }
        if before != thread_ids(&task_dir)? {
            return Err("target_unavailable");
        }
        self.revalidate()
    }

    pub fn approval(&self) -> &Approval {
        &self.approval
    }
    pub fn executable(&self) -> &File {
        &self.executable
    }
    pub fn executable_path(&self) -> PathBuf {
        fd_path(&self.executable)
    }
    pub(crate) fn parser_input(&self) -> Result<File> {
        let input = match &self.image {
            Image::Embedded(_) => &self.executable,
            Image::Paired { file, .. } => file,
        };
        File::open(fd_path(input)).map_err(|_| "target_exited")
    }
    pub fn artifact_bytes(&self) -> &[u8] {
        match &self.image {
            Image::Embedded(bytes) => bytes,
            // SAFETY: seals prevent writes and truncation. The read-only ELF
            // mapping covers only the target and lives as long as the borrow.
            Image::Paired { mapping, len, .. } => unsafe {
                std::slice::from_raw_parts(*mapping as *const u8, *len)
            },
        }
    }
}

fn fd_path(file: &File) -> PathBuf {
    format!("/proc/self/fd/{}", file.as_raw_fd()).into()
}

fn proc_error(err: io::Error) -> &'static str {
    match err.raw_os_error() {
        Some(libc::ENOENT | libc::ESRCH) => "target_exited",
        Some(libc::EACCES | libc::EPERM) => "unauthorized",
        _ => "target_unavailable",
    }
}

fn start_ticks(stat: &[u8]) -> Result<u64> {
    // comm is arbitrary bytes and may contain spaces, newlines and right parentheses.
    let close = stat
        .iter()
        .rposition(|b| *b == b')')
        .ok_or("target_unavailable")?;
    let tail = std::str::from_utf8(&stat[close + 1..]).map_err(|_| "target_unavailable")?;
    let mut fields = tail.split_ascii_whitespace();
    match fields.next() {
        Some("Z" | "X" | "x") => return Err("target_exited"),
        None => return Err("target_unavailable"),
        _ => {}
    }
    // The tail starts at field 3 (state). starttime is field 22.
    fields
        .nth(18)
        .and_then(|n| n.parse().ok())
        .ok_or("target_unavailable")
}

fn check_process(dir: &Path, approval: &Approval) -> Result<()> {
    if start_ticks(&fs::read(dir.join("stat")).map_err(proc_error)?)? != approval.start_time_ticks {
        return Err("target_exited");
    }
    let status = fs::read(dir.join("status")).map_err(proc_error)?;
    check_owner(&status, approval)
}

fn thread_ids(dir: &Path) -> Result<Vec<u32>> {
    let mut tids = Vec::new();
    for entry in fs::read_dir(dir).map_err(proc_error)? {
        if tids.len() == 4096 {
            return Err("quota_exceeded");
        }
        let tid = entry
            .map_err(proc_error)?
            .file_name()
            .to_str()
            .and_then(|v| v.parse().ok())
            .ok_or("target_unavailable")?;
        tids.push(tid);
    }
    if tids.is_empty() {
        return Err("target_exited");
    }
    tids.sort_unstable();
    Ok(tids)
}

fn check_owner(status: &[u8], approval: &Approval) -> Result<()> {
    let field = |key: &[u8]| {
        status
            .split(|b| *b == b'\n')
            .find_map(|line| line.strip_prefix(key))
            .and_then(|v| std::str::from_utf8(v).ok())
    };
    if field(b"Tgid:").and_then(|v| v.trim().parse::<u32>().ok()) != Some(approval.pid) {
        return Err("unauthorized");
    }
    let mut ids = field(b"Uid:")
        .ok_or("unauthorized")?
        .split_ascii_whitespace();
    for _ in 0..4 {
        if ids.next().and_then(|v| v.parse::<u32>().ok()) != Some(approval.uid) {
            return Err("unauthorized");
        }
    }
    if ids.next().is_some() {
        return Err("unauthorized");
    }
    let gids = field(b"Gid:")
        .ok_or("unauthorized")?
        .split_ascii_whitespace()
        .map(|v| v.parse::<u32>().ok())
        .collect::<Option<Vec<_>>>()
        .ok_or("unauthorized")?;
    let expected = approval.gid.or(gids.first().copied());
    if gids.len() != 4 || gids.iter().any(|g| Some(*g) != expected) {
        return Err("unauthorized");
    }
    Ok(())
}

// perf removes this task-scoped event on exec (including identical-image exec)
// or task exit. Its disabled dummy counter collects no process values.
struct ExecMarker {
    event: File,
    mapping: usize,
    length: usize,
}

impl ExecMarker {
    fn open(pid: u32) -> Result<Self> {
        let mut attr = perf::perf_event_attr {
            type_: perf::PERF_TYPE_SOFTWARE,
            size: size_of::<perf::perf_event_attr>() as u32,
            config: perf::PERF_COUNT_SW_DUMMY.into(),
            ..Default::default()
        };
        attr.set_disabled(1);
        attr.set_exclude_kernel(1);
        attr.set_exclude_hv(1);
        attr.set_remove_on_exec(1);
        // SAFETY: initialized kernel ABI structure, single target PID, no group.
        let fd = unsafe {
            perf_event_open(
                &mut attr,
                pid as i32,
                -1,
                -1,
                perf::PERF_FLAG_FD_CLOEXEC.into(),
            )
        };
        if fd < 0 {
            return Err(proc_error(io::Error::last_os_error()));
        }
        // SAFETY: successful perf_event_open yielded a newly owned file descriptor.
        let event = unsafe { File::from_raw_fd(fd) };
        // Without a mapping Linux 6.6 reports POLLHUP even for a live counter.
        // SAFETY: no pointer arguments and _SC_PAGESIZE is a valid selector.
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let length = usize::try_from(page_size)
            .ok()
            .filter(|n| *n > 0)
            .ok_or("target_unavailable")?;
        // SAFETY: the kernel selects an address for this read-only metadata page.
        let mapping = unsafe {
            libc::mmap(
                ptr::null_mut(),
                length,
                libc::PROT_READ,
                libc::MAP_SHARED,
                event.as_raw_fd(),
                0,
            )
        };
        if mapping == libc::MAP_FAILED {
            return Err(proc_error(io::Error::last_os_error()));
        }
        Ok(Self {
            event,
            mapping: mapping as usize,
            length,
        })
    }

    fn check(&self) -> Result<()> {
        let mut fd = libc::pollfd {
            fd: self.event.as_raw_fd(),
            events: 0,
            revents: 0,
        };
        // SAFETY: fd is a valid writable pollfd, the timeout is nonblocking.
        match unsafe { libc::poll(&mut fd, 1, 0) } {
            0 => Ok(()),
            1 if fd.revents & libc::POLLHUP != 0 => Err("target_exited"),
            _ => Err("target_unavailable"),
        }
    }
}

impl Drop for ExecMarker {
    fn drop(&mut self) {
        // SAFETY: this exact mapping is owned by this guard and was never dereferenced.
        unsafe {
            libc::munmap(self.mapping as *mut _, self.length);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_requires_uids_and_unelevated_or_approved_gids() {
        let mut approval: Approval = serde_json::from_value(serde_json::json!({
            "boot_id": "b", "pid": 7, "uid": 1001, "start_time_ticks": 1,
            "artifact": {"build_id": "i", "sha256": "d"}
        }))
        .unwrap();
        let status = |gid: &str| format!("Tgid:\t7\nUid:\t1001\t1001\t1001\t1001\nGid:\t{gid}\n");
        let check = |a: &Approval, gid| check_owner(status(gid).as_bytes(), a);
        assert_eq!(check(&approval, "1001\t1001\t1001\t1001"), Ok(()));
        // A set-group-ID image raises the effective, saved and filesystem GIDs.
        assert_eq!(check(&approval, "1001\t42\t42\t42"), Err("unauthorized"));
        assert_eq!(check(&approval, "1001\t1001\t1001"), Err("unauthorized"));
        assert_eq!(
            check_owner(b"Tgid:\t7\nUid:\t1001\t1001\t1001\t1001\n", &approval),
            Err("unauthorized")
        );
        approval.gid = Some(42);
        assert_eq!(check(&approval, "42\t42\t42\t42"), Ok(()));
        assert_eq!(
            check(&approval, "1001\t1001\t1001\t1001"),
            Err("unauthorized")
        );
    }

    #[test]
    fn stat_parses_opaque_comm_and_rejects_zombies() {
        let mut stat = b"1 (x) \xff\n()".to_vec();
        stat.extend_from_slice(b" S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 987 0");
        assert_eq!(start_ticks(&stat), Ok(987));
        assert_eq!(start_ticks(b"1 (x) Z"), Err("target_exited"));
    }
}
