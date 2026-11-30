//! A separate process releases kernel-owned resources by killing a stalled agent.
use super::Result;
use std::{
    io::{Read, Write},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    os::unix::net::UnixStream,
    process::{Command, Stdio},
    time::Duration,
};

pub fn start() -> Result<()> {
    let (mut sender, receiver) = UnixStream::pair().map_err(|_| "watchdog_unavailable")?;
    let input = OwnedFd::from(receiver);
    let mut child = Command::new("/proc/self/exe")
        .arg("--watchdog")
        .stdin(Stdio::from(input))
        .stdout(Stdio::null())
        .spawn()
        .map_err(|_| "watchdog_unavailable")?;
    sender
        .set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|_| "watchdog_unavailable")?;
    let mut ready = [0; 1];
    sender
        .read_exact(&mut ready)
        .map_err(|_| "watchdog_unavailable")?;
    if ready != [1] {
        return Err("watchdog_unavailable");
    }
    sender
        .set_nonblocking(true)
        .map_err(|_| "watchdog_unavailable")?;
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(250)).await;
            if child.try_wait().ok() != Some(None) || sender.write_all(&[1]).is_err() {
                eprintln!("agent_failed: watchdog lost");
                std::process::abort();
            }
        }
    });
    Ok(())
}

pub(crate) fn monitor() -> Result<()> {
    // SAFETY: getppid takes no pointers. pidfd_open returns a new owned FD for that task.
    let parent = unsafe { libc::getppid() };
    if parent <= 1 {
        return Err("watchdog_unavailable");
    }
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, parent, 0) };
    if fd < 0 {
        return Err("watchdog_unavailable");
    }
    let parent_fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    let mut channel = UnixStream::from(
        std::io::stdin()
            .as_fd()
            .try_clone_to_owned()
            .map_err(|_| "watchdog_unavailable")?,
    );
    let mut cred = std::mem::MaybeUninit::<libc::ucred>::uninit();
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // The connected socket must have been created by this process's original parent.
    if unsafe {
        libc::getsockopt(
            channel.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            cred.as_mut_ptr().cast(),
            &mut length,
        )
    } != 0
        || unsafe { cred.assume_init() }.pid != parent
        || unsafe { libc::getppid() } != parent
    {
        return Err("watchdog_unavailable");
    }
    channel
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|_| "watchdog_unavailable")?;
    channel
        .write_all(&[1])
        .map_err(|_| "watchdog_unavailable")?;
    loop {
        let mut buffer = [0; 64];
        match channel.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(_) => (),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                // pidfd remains bound to the original task through PID reuse.
                eprintln!("agent_failed: watchdog killed a stalled agent");
                unsafe {
                    libc::syscall(
                        libc::SYS_pidfd_send_signal,
                        parent_fd.as_raw_fd(),
                        libc::SIGKILL,
                        std::ptr::null::<libc::siginfo_t>(),
                        0,
                    );
                }
                return Ok(());
            }
        }
    }
}
use std::os::fd::AsFd;
